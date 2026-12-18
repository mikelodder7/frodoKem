/*
    Copyright Michael Lodder. All Rights Reserved.
    SPDX-License-Identifier: Apache-2.0
*/
use crate::hazmat::{
    Ciphertext, CiphertextRef, DecryptionKey, DecryptionKeyRef, EncryptionKey, EncryptionKeyRef,
    SharedSecret,
};
use ctutils::{Choice, CtAssign, CtEq};
use rand_core::CryptoRng;
use shake::digest::{ExtendableOutput, ExtendableOutputReset, Update};
use zeroize::{Zeroize, Zeroizing};

/// Trait for implementing the FrodoKEM sampling algorithm
///
/// See Algorithm 5 and 6 in the [spec](https://frodokem.org/files/FrodoKEM-specification-20210604.pdf)
/// or Algorithm 7.4 and 7.5 in the [iso](https://frodokem.org/files/FrodoKEM-standard_proposal-20230314.pdf).
pub trait Sample: Default {
    /// The method used to sample.
    ///
    /// s is the input that will be modified in place with the noise
    fn sample(&self, s: &mut [u16]);
}

/// Trait for implementing equivalents to
/// Algorithm 7 and 8 in the [spec](https://frodokem.org/files/FrodoKEM-specification-20210604.pdf)
/// or Algorithm 7.6 in the [iso](https://frodokem.org/files/FrodoKEM-standard_proposal-20230314.pdf).
///
/// Expand the seed to produce the matrix A
pub trait Expanded: Default {
    /// The method used to expand the seed
    const METHOD: &'static str;
    /// Visit the rows of matrix A (`n` x `n`) in order without requiring the
    /// full matrix to be materialized.
    ///
    /// `f` is called with the index of the first row in the block and a slice
    /// containing one or more whole rows (`rows.len()` is a multiple of `n`).
    /// This is the method the KEM uses; streaming row blocks keeps peak memory
    /// at a few rows instead of `2 * n * n` bytes.
    fn expand_a_rows(&self, seed_a: &[u8], n: usize, f: &mut dyn FnMut(usize, &[u16]));

    /// Expand the seed to produce the full matrix A (`N x N`) row-wise.
    ///
    /// `a.len()` must be a square; the default collects the blocks produced
    /// by [`Expanded::expand_a_rows`].
    fn expand_a(&self, seed_a: &[u8], a: &mut [u16]) {
        let n = a.len().isqrt();
        debug_assert_eq!(n * n, a.len());
        self.expand_a_rows(seed_a, n, &mut |i0, rows| {
            a[i0 * n..i0 * n + rows.len()].copy_from_slice(rows);
        });
    }
}

/// The base FrodoKEM parameters for either eFrodo or Frodo
pub trait Params: Sized + Default {
    /// The SHAKE method
    type Shake: Default + ExtendableOutput + ExtendableOutputReset + Update;
    /// The number of elements in the ring
    const N: usize;
    /// The number of rows in the matrix
    const N_BAR: usize = 8;
    /// The log of the modulus
    const LOG_Q: usize;
    /// The number of bits to extract when packing/unpacking
    /// encoding/decoding
    const EXTRACTED_BITS: usize;
    /// The number of steps for striping
    const STRIPE_STEP: usize = 8;
    /// The number of bytes in the seed for generating the matrix A
    const BYTES_SEED_A: usize = 16;
    /// The number of bytes in the public key hash
    const BYTES_PK_HASH: usize = Self::SHARED_SECRET_LENGTH;
    /// The CDF table
    const CDF_TABLE: &'static [u16];
    /// The claimed NIST level
    const CLAIMED_NIST_LEVEL: usize;
    /// The length of the shared secret
    const SHARED_SECRET_LENGTH: usize;
    /// The number of bytes in µ
    const BYTES_MU: usize = (Self::EXTRACTED_BITS * Self::N_BAR_X_N_BAR) / 8;
    /// The number of bytes in seedSE
    const BYTES_SEED_SE: usize = 2 * Self::SHARED_SECRET_LENGTH;
    /// The number of bytes in the salt
    const BYTES_SALT: usize = 2 * Self::SHARED_SECRET_LENGTH;
    /// = len(s) + len(seedSE) + len(z)
    const KEY_SEED_SIZE: usize =
        Self::SHARED_SECRET_LENGTH + Self::BYTES_SEED_A + Self::BYTES_SEED_SE;
    /// 2 * N
    #[allow(dead_code)]
    const TWO_N: usize = 2 * Self::N;
    /// 2 + SEED_A
    const TWO_PLUS_BYTES_SEED_A: usize = 2 + Self::BYTES_SEED_A;
    /// N * N
    const N_X_N: usize = Self::N * Self::N;
    /// N * N_BAR
    const N_X_N_BAR: usize = Self::N * Self::N_BAR;
    /// N_BAR * N
    const N_BAR_X_N: usize = Self::N_BAR * Self::N;
    /// N_BAR * N_BAR
    const N_BAR_X_N_BAR: usize = Self::N_BAR * Self::N_BAR;
    /// 2 * N * N_BAR
    const TWO_N_X_N_BAR: usize = 2 * Self::N_X_N_BAR;
    /// The number of bits to extract
    const EXTRACTED_BITS_MASK: u16 = (1 << Self::EXTRACTED_BITS) - 1;
    /// The number of bits to shift when encoding and decoding
    const SHIFT: usize = Self::LOG_Q - Self::EXTRACTED_BITS;
    /// The modulus
    const Q: usize = 1 << Self::LOG_Q;
    /// The mask for the modulus
    const Q_MASK: u16 = (Self::Q - 1) as u16;
    /// LOG_Q * N * N_BAR / 8
    const LOG_Q_X_N_X_N_BAR_DIV_8: usize = (Self::LOG_Q * Self::N_X_N_BAR) / 8;
    /// The public key length
    const PUBLIC_KEY_LENGTH: usize = Self::LOG_Q_X_N_X_N_BAR_DIV_8 + Self::BYTES_SEED_A;
    /// The secret key length
    const SECRET_KEY_LENGTH: usize = Self::PUBLIC_KEY_LENGTH
        + Self::TWO_N_X_N_BAR
        + Self::BYTES_PK_HASH
        + Self::SHARED_SECRET_LENGTH;
    /// The ciphertext length
    const CIPHERTEXT_LENGTH: usize =
        Self::LOG_Q_X_N_X_N_BAR_DIV_8 + (Self::LOG_Q * Self::N_BAR_X_N_BAR) / 8 + Self::BYTES_SALT;
}

/// The base FrodoKEM methods
pub trait Kem: Params + Expanded + Sample {
    /// The name of the FrodoKEM algorithm
    const NAME: &'static str;

    /// Generate a keypair
    ///
    /// Implements `Frodo.KeyGen` from Clause 14 of
    /// [ISO/IEC 18033-2:2006/Amd 2:2026](https://www.iso.org/standard/86890.html).
    fn generate_keypair(
        &self,
        mut rng: impl CryptoRng,
    ) -> (EncryptionKey<Self>, DecryptionKey<Self>) {
        let mut seed = vec![0u8; Self::KEY_SEED_SIZE];
        rng.fill_bytes(&mut seed);
        self.generate_keypair_from_seed(&mut seed)
    }

    /// Generate a keypair from a seed.
    ///
    /// The seed is used as the randomness part of the keypair
    /// and will be zeroized after the keypair is generated.
    ///
    /// # Panics
    ///
    /// Panics if `randomness.len() != Self::KEY_SEED_SIZE`. The checked
    /// [`crate::Algorithm::generate_keypair_from_seed`] returns an error instead.
    fn generate_keypair_from_seed(
        &self,
        randomness: &mut [u8],
    ) -> (EncryptionKey<Self>, DecryptionKey<Self>) {
        assert_eq!(randomness.len(), Self::KEY_SEED_SIZE);
        let mut sk = DecryptionKey::default();
        let mut pk = EncryptionKey::default();

        sk.random_s_mut()
            .copy_from_slice(&randomness[..Self::SHARED_SECRET_LENGTH]);
        let randomness_seed_se = &randomness
            [Self::SHARED_SECRET_LENGTH..Self::SHARED_SECRET_LENGTH + Self::BYTES_SEED_SE];
        let randomness_z = &randomness[Self::SHARED_SECRET_LENGTH + Self::BYTES_SEED_SE..];

        let mut shake = Self::Shake::default();
        shake.update(randomness_z);
        shake.finalize_xof_reset_into(pk.seed_a_mut());

        shake.update(&[0x5F]);
        shake.update(randomness_seed_se);
        // 1st half is matrix S
        // 2nd half is matrix E
        let mut bytes_se = vec![0u16; Self::TWO_N_X_N_BAR];
        {
            let bytes_se = unsafe {
                std::slice::from_raw_parts_mut(bytes_se.as_mut_ptr() as *mut u8, bytes_se.len() * 2)
            };
            shake.finalize_xof_reset_into(bytes_se);
        }
        #[cfg(target_endian = "big")]
        {
            for b in bytes_se.iter_mut() {
                *b = b.swap_bytes();
            }
        }

        self.sample(&mut bytes_se);

        let mut matrix_b = vec![0u16; Self::N_X_N_BAR];
        self.mul_add_as_plus_e_from_seed(
            pk.seed_a(),
            &bytes_se[..Self::N_X_N_BAR],
            &bytes_se[Self::N_X_N_BAR..],
            &mut matrix_b,
        );

        self.pack(&matrix_b, pk.matrix_b_mut());

        for (out, s) in sk
            .matrix_s_mut()
            .as_chunks_mut::<2>()
            .0
            .iter_mut()
            .zip(&bytes_se[..Self::N_X_N_BAR])
        {
            *out = s.to_le_bytes();
        }

        shake.update(&pk.0);
        shake.finalize_xof_into(sk.hpk_mut());
        sk.public_key_mut().copy_from_slice(&pk.0);

        bytes_se.zeroize();
        randomness.zeroize();

        (pk, sk)
    }

    /// Encapsulate a random message into a ciphertext.
    ///
    /// Implements randomized `Frodo.Encaps` from Clause 14 of
    /// [ISO/IEC 18033-2:2006/Amd 2:2026](https://www.iso.org/standard/86890.html).
    fn encapsulate_with_rng<'a, P: Into<EncryptionKeyRef<'a, Self>>>(
        &self,
        public_key: P,
        mut rng: impl CryptoRng,
    ) -> (Ciphertext<Self>, SharedSecret<Self>) {
        let mut mu = vec![0u8; Self::BYTES_MU + Self::BYTES_SALT];
        rng.fill_bytes(&mut mu);
        let res = self.encapsulate(public_key, &mu[..Self::BYTES_MU], &mu[Self::BYTES_MU..]);
        mu.zeroize();
        res
    }

    /// Encapsulate a message into a ciphertext.
    ///
    /// Implements deterministic `Frodo.Encaps` from Clause 14 of
    /// [ISO/IEC 18033-2:2006/Amd 2:2026](https://www.iso.org/standard/86890.html).
    ///
    /// # Panics
    ///
    /// Panics if `mu.len() != Self::BYTES_MU` or `salt.len() != Self::BYTES_SALT`.
    /// The checked [`crate::Algorithm::encapsulate`] returns an error instead.
    fn encapsulate<'a, P: Into<EncryptionKeyRef<'a, Self>>>(
        &self,
        public_key: P,
        mu: &[u8],
        salt: &[u8],
    ) -> (Ciphertext<Self>, SharedSecret<Self>) {
        assert_eq!(mu.len(), Self::BYTES_MU);
        assert_eq!(salt.len(), Self::BYTES_SALT);
        let public_key = public_key.into();
        let mut ct = Ciphertext::default();
        let mut ss = SharedSecret::default();

        let mut shake = Self::Shake::default();
        let mut g2_in = vec![0u8; Self::BYTES_PK_HASH + Self::BYTES_MU + Self::BYTES_SALT];

        shake.update(public_key.0);
        shake.finalize_xof_reset_into(&mut g2_in[..Self::BYTES_PK_HASH]);
        g2_in[Self::BYTES_PK_HASH..Self::BYTES_PK_HASH + Self::BYTES_MU].copy_from_slice(mu);
        g2_in[Self::BYTES_PK_HASH + Self::BYTES_MU..].copy_from_slice(salt);
        let mut g2_out = vec![0u8; Self::SHARED_SECRET_LENGTH + Self::BYTES_SEED_SE];
        shake.update(&g2_in);
        shake.finalize_xof_reset_into(&mut g2_out);

        let mut sp = vec![0u16; (2 * Self::N + Self::N_BAR) * Self::N_BAR];
        shake.update(&[0x96]);
        shake.update(&g2_out[..Self::BYTES_SEED_SE]);
        {
            let bytes_sp =
                unsafe { std::slice::from_raw_parts_mut(sp.as_mut_ptr() as *mut u8, sp.len() * 2) };
            shake.finalize_xof_reset_into(bytes_sp);
        }
        #[cfg(target_endian = "big")]
        {
            for b in sp.iter_mut() {
                *b = b.swap_bytes();
            }
        }

        self.sample(&mut sp);

        let s = &sp[..Self::N_X_N_BAR];
        let ep = &sp[Self::N_X_N_BAR..2 * Self::N_X_N_BAR];
        let epp = &sp[2 * Self::N_X_N_BAR..];

        let mut matrix_b = vec![0u16; Self::N_X_N_BAR];
        self.mul_add_sa_plus_e_from_seed(public_key.seed_a(), s, ep, &mut matrix_b);

        self.pack(&matrix_b, ct.c1_mut());

        let mut pk_matrix_b = vec![0u16; Self::N_X_N_BAR];
        self.unpack(public_key.matrix_b(), &mut pk_matrix_b);

        let mut matrix_v = vec![0u16; Self::N_BAR_X_N_BAR];
        self.mul_add_sb_plus_e(s, &pk_matrix_b, epp, &mut matrix_v);

        let mut matrix_c = vec![0u16; Self::N_BAR_X_N_BAR];

        self.encode_message(
            &g2_in[Self::BYTES_PK_HASH..Self::BYTES_PK_HASH + Self::BYTES_MU],
            &mut matrix_c,
        );

        self.add(&matrix_v, &mut matrix_c);

        self.pack(&matrix_c, ct.c2_mut());

        ct.salt_mut()
            .copy_from_slice(&g2_in[g2_in.len() - Self::BYTES_SALT..]);

        shake.update(&ct.0);
        shake.update(&g2_out[Self::BYTES_SEED_SE..]);
        shake.finalize_xof_into(&mut ss.0);

        matrix_v.zeroize();
        sp.zeroize();
        g2_in[Self::BYTES_PK_HASH..].zeroize();
        g2_out.zeroize();

        (ct, ss)
    }

    /// Decapsulate the ciphertext into a shared secret and the recovered message.
    ///
    /// Implements `Frodo.Decaps` from Clause 14 of
    /// [ISO/IEC 18033-2:2006/Amd 2:2026](https://www.iso.org/standard/86890.html).
    ///
    /// If the ciphertext is rejected, both the shared secret and the message are
    /// pseudorandom values derived from the secret key and the ciphertext
    /// (implicit rejection), so a rejection is indistinguishable to the caller.
    ///
    /// The recovered message is secret and is zeroized when dropped.
    fn decapsulate<
        'a,
        'b,
        S: Into<DecryptionKeyRef<'a, Self>>,
        C: Into<CiphertextRef<'b, Self>>,
    >(
        &self,
        secret_key: S,
        ciphertext: C,
    ) -> (SharedSecret<Self>, Zeroizing<Vec<u8>>) {
        self.decapsulate_inner(secret_key, ciphertext, true)
    }

    /// Decapsulate a ciphertext when only the shared secret is needed.
    ///
    /// This avoids allocating and copying the recovered message.
    fn decapsulate_shared_secret<
        'a,
        'b,
        S: Into<DecryptionKeyRef<'a, Self>>,
        C: Into<CiphertextRef<'b, Self>>,
    >(
        &self,
        secret_key: S,
        ciphertext: C,
    ) -> SharedSecret<Self> {
        self.decapsulate_inner(secret_key, ciphertext, false).0
    }

    /// Internal decapsulation implementation with optional message recovery.
    #[doc(hidden)]
    fn decapsulate_inner<
        'a,
        'b,
        S: Into<DecryptionKeyRef<'a, Self>>,
        C: Into<CiphertextRef<'b, Self>>,
    >(
        &self,
        secret_key: S,
        ciphertext: C,
        recover_message: bool,
    ) -> (SharedSecret<Self>, Zeroizing<Vec<u8>>) {
        let secret_key = secret_key.into();
        let ciphertext = ciphertext.into();

        let mut ss = SharedSecret::default();
        let mut matrix_s = vec![0u16; Self::N_X_N_BAR];
        let pk = EncryptionKeyRef::<Self>::from_validated_slice(secret_key.public_key());

        for (b, bytes) in matrix_s
            .iter_mut()
            .zip(secret_key.matrix_s().as_chunks::<2>().0)
        {
            *b = u16::from_le_bytes(*bytes);
        }

        let mut matrix_bp = vec![0u16; Self::N_X_N_BAR];
        self.unpack(ciphertext.c1(), &mut matrix_bp);

        let mut matrix_c = vec![0u16; Self::N_BAR_X_N_BAR];
        self.unpack(ciphertext.c2(), &mut matrix_c);

        // W = C - Bp*S mod q
        let mut matrix_w = vec![0u16; Self::N_BAR_X_N_BAR];
        self.mul_bs(&matrix_bp, &matrix_s, &mut matrix_w);
        self.sub(&matrix_c, &mut matrix_w);

        let mut g2_in = vec![0u8; Self::BYTES_PK_HASH + Self::BYTES_MU + Self::BYTES_SALT];
        let mut g2_out = vec![0u8; Self::SHARED_SECRET_LENGTH + Self::BYTES_SEED_SE];

        g2_in[..Self::BYTES_PK_HASH].copy_from_slice(secret_key.hpk());
        // µ'
        self.decode_message(
            &matrix_w,
            &mut g2_in[Self::BYTES_PK_HASH..Self::BYTES_PK_HASH + Self::BYTES_MU],
        );
        g2_in[Self::BYTES_PK_HASH + Self::BYTES_MU..].copy_from_slice(ciphertext.salt());

        let mut shake = Self::Shake::default();
        shake.update(&g2_in);
        shake.finalize_xof_reset_into(&mut g2_out);

        let mut sp = vec![0u16; (2 * Self::N + Self::N_BAR) * Self::N_BAR];
        shake.update(&[0x96]);
        shake.update(&g2_out[..Self::BYTES_SEED_SE]);
        {
            let bytes_sp =
                unsafe { std::slice::from_raw_parts_mut(sp.as_mut_ptr() as *mut u8, sp.len() * 2) };
            shake.finalize_xof_reset_into(bytes_sp);
        }
        #[cfg(target_endian = "big")]
        {
            for b in sp.iter_mut() {
                *b = b.swap_bytes();
            }
        }

        self.sample(&mut sp);

        let s = &sp[..Self::N_X_N_BAR];
        let ep = &sp[Self::N_X_N_BAR..2 * Self::N_X_N_BAR];
        let epp = &sp[2 * Self::N_X_N_BAR..];

        let mut matrix_bpp = vec![0u16; Self::N_X_N_BAR];
        self.mul_add_sa_plus_e_from_seed(pk.seed_a(), s, ep, &mut matrix_bpp);
        // BB mod q
        matrix_bpp.iter_mut().for_each(|b| *b &= Self::Q_MASK);

        let mut matrix_b = vec![0u16; Self::N_X_N_BAR];
        self.unpack(pk.matrix_b(), &mut matrix_b);

        // W = Sp*B + Epp
        self.mul_add_sb_plus_e(s, &matrix_b, epp, &mut matrix_w);

        // CC = W + enc(µ') mod q
        let mut matrix_cc = vec![0u16; Self::N_BAR_X_N_BAR];
        self.encode_message(
            &g2_in[Self::BYTES_PK_HASH..Self::BYTES_PK_HASH + Self::BYTES_MU],
            &mut matrix_cc,
        );
        self.add(&matrix_w, &mut matrix_cc);

        shake.update(ciphertext.0);
        // If (Bp == BBp & C == CC) then ss = F(ct || k'), else ss = F(ct || s)
        // Needs to avoid branching on secret data as per:
        //     Qian Guo, Thomas Johansson, Alexander Nilsson. A key-recovery timing attack on post-quantum
        //     primitives using the Fujisaki-Okamoto transformation and its application on FrodoKEM. In CRYPTO 2020.
        let choice =
            self.ct_verify(&matrix_bp, &matrix_bpp) & self.ct_verify(&matrix_c, &matrix_cc);

        let mut fin_k = vec![0u8; Self::SHARED_SECRET_LENGTH];
        // `choice` is TRUE when the re-encryption matches: take k'. Otherwise take s.
        self.ct_select(
            choice,
            &g2_out[Self::BYTES_SEED_SE..],
            secret_key.random_s(),
            &mut fin_k,
        );

        shake.update(&fin_k);
        shake.finalize_xof_into(&mut ss.0);
        fin_k.zeroize();
        let mu_prime = if recover_message {
            // Release µ' only when the re-encryption check passed. Otherwise µ' is
            // PKE.Decrypt of an attacker-chosen ciphertext, a decryption oracle that
            // recovers S. On rejection return a pseudorandom value bound to s and the
            // ciphertext, selected in constant time, so rejection stays implicit.
            let mut out = Zeroizing::new(vec![0u8; Self::BYTES_MU]);
            let mut prf = Self::Shake::default();
            prf.update(&[0x97]);
            prf.update(secret_key.random_s());
            prf.update(ciphertext.0);
            prf.finalize_xof_into(&mut out);
            out.ct_assign(
                &g2_in[Self::BYTES_PK_HASH..Self::BYTES_PK_HASH + Self::BYTES_MU],
                choice,
            );
            out
        } else {
            Zeroizing::new(Vec::new())
        };

        matrix_s.zeroize();
        matrix_w.zeroize();
        matrix_bpp.zeroize();
        matrix_cc.zeroize();
        sp.zeroize();
        g2_out.zeroize();
        g2_in[Self::BYTES_PK_HASH..Self::BYTES_PK_HASH + Self::BYTES_MU].zeroize();

        (ss, mu_prime)
    }

    /// Get the algorithm name
    fn algorithm(&self) -> String {
        format!("{}-{}-{}", Self::NAME, Self::N, Self::METHOD)
    }

    /// Multiply by s on the right.
    ///
    /// Uses matrix A row-wise
    /// Inputs: s, e (N x N_BAR)
    /// Output: out = A*s + e (N x N_BAR)
    fn mul_add_as_plus_e(&self, a: &[u16], s: &[u16], e: &[u16], b: &mut [u16]) {
        debug_assert_eq!(a.len(), Self::N_X_N);
        debug_assert_eq!(s.len(), Self::N_X_N_BAR);
        debug_assert_eq!(e.len(), Self::N_X_N_BAR);
        debug_assert_eq!(b.len(), Self::N_X_N_BAR);

        for i in 0..Self::N {
            let i_bar = i * Self::N_BAR;
            let i_n = i * Self::N;

            let mut sum = [
                e[i_bar],
                e[i_bar + 1],
                e[i_bar + 2],
                e[i_bar + 3],
                e[i_bar + 4],
                e[i_bar + 5],
                e[i_bar + 6],
                e[i_bar + 7],
            ];

            for j in 0..Self::N {
                let aij = a[i_n + j];
                sum[0] = sum[0].wrapping_add(aij.wrapping_mul(s[j]));
                sum[1] = sum[1].wrapping_add(aij.wrapping_mul(s[Self::N + j]));
                sum[2] = sum[2].wrapping_add(aij.wrapping_mul(s[2 * Self::N + j]));
                sum[3] = sum[3].wrapping_add(aij.wrapping_mul(s[3 * Self::N + j]));
                sum[4] = sum[4].wrapping_add(aij.wrapping_mul(s[4 * Self::N + j]));
                sum[5] = sum[5].wrapping_add(aij.wrapping_mul(s[5 * Self::N + j]));
                sum[6] = sum[6].wrapping_add(aij.wrapping_mul(s[6 * Self::N + j]));
                sum[7] = sum[7].wrapping_add(aij.wrapping_mul(s[7 * Self::N + j]));
            }

            b[i_bar] = b[i_bar].wrapping_add(sum[0]);
            b[i_bar + 1] = b[i_bar + 1].wrapping_add(sum[1]);
            b[i_bar + 2] = b[i_bar + 2].wrapping_add(sum[2]);
            b[i_bar + 3] = b[i_bar + 3].wrapping_add(sum[3]);
            b[i_bar + 4] = b[i_bar + 4].wrapping_add(sum[4]);
            b[i_bar + 5] = b[i_bar + 5].wrapping_add(sum[5]);
            b[i_bar + 6] = b[i_bar + 6].wrapping_add(sum[6]);
            b[i_bar + 7] = b[i_bar + 7].wrapping_add(sum[7]);
        }
    }

    /// Compute `b = A*s + e`, generating the rows of A on the fly from `seed_a`.
    ///
    /// Computes the same product as [`Kem::mul_add_as_plus_e`] with an expanded
    /// A, but never materializes the full `N x N` matrix, reducing peak memory
    /// from `2 * N * N` bytes to a small row-block buffer. Unlike
    /// [`Kem::mul_add_as_plus_e`], which accumulates into `b`, this method
    /// overwrites `b`.
    fn mul_add_as_plus_e_from_seed(&self, seed_a: &[u8], s: &[u16], e: &[u16], b: &mut [u16]) {
        debug_assert_eq!(s.len(), Self::N_X_N_BAR);
        debug_assert_eq!(e.len(), Self::N_X_N_BAR);
        debug_assert_eq!(b.len(), Self::N_X_N_BAR);

        // Split `s` into its N_BAR rows up front so every index in the hot loop
        // is provably in bounds. Indexing `s[k * N + j]` directly leaves a bounds
        // check per access, which under fat LTO defeated vectorization and made
        // key generation ~8x slower.
        let n = Self::N;
        let [s0, s1, s2, s3, s4, s5, s6, s7] = [
            &s[..n],
            &s[n..2 * n],
            &s[2 * n..3 * n],
            &s[3 * n..4 * n],
            &s[4 * n..5 * n],
            &s[5 * n..6 * n],
            &s[6 * n..7 * n],
            &s[7 * n..8 * n],
        ];

        self.expand_a_rows(seed_a, n, &mut |i0, rows| {
            debug_assert_eq!(rows.len() % n, 0);
            // Re-slice to exactly `n` inside the closure: the captured slices are
            // loaded from the closure environment, so without this the compiler
            // cannot see `len == n` and keeps a bounds check per access.
            let (s0, s1, s2, s3, s4, s5, s6, s7) = (
                &s0[..n],
                &s1[..n],
                &s2[..n],
                &s3[..n],
                &s4[..n],
                &s5[..n],
                &s6[..n],
                &s7[..n],
            );
            for (r, row) in rows.chunks_exact(n).enumerate() {
                let row = &row[..n];
                let i_bar = (i0 + r) * Self::N_BAR;
                let mut sum = [0u16; 8];

                for j in 0..n {
                    let aij = row[j];
                    sum[0] = sum[0].wrapping_add(aij.wrapping_mul(s0[j]));
                    sum[1] = sum[1].wrapping_add(aij.wrapping_mul(s1[j]));
                    sum[2] = sum[2].wrapping_add(aij.wrapping_mul(s2[j]));
                    sum[3] = sum[3].wrapping_add(aij.wrapping_mul(s3[j]));
                    sum[4] = sum[4].wrapping_add(aij.wrapping_mul(s4[j]));
                    sum[5] = sum[5].wrapping_add(aij.wrapping_mul(s5[j]));
                    sum[6] = sum[6].wrapping_add(aij.wrapping_mul(s6[j]));
                    sum[7] = sum[7].wrapping_add(aij.wrapping_mul(s7[j]));
                }

                for ((out, acc), err) in b[i_bar..i_bar + Self::N_BAR]
                    .iter_mut()
                    .zip(sum)
                    .zip(&e[i_bar..i_bar + Self::N_BAR])
                {
                    *out = err.wrapping_add(acc);
                }
            }
        });
    }

    /// Compute `out = s'*A + e'`, generating the rows of A on the fly from `seed_a`.
    ///
    /// Computes the same product as [`Kem::mul_add_sa_plus_e`] with an expanded
    /// A, but never materializes the full `N x N` matrix. Each generated row
    /// `j` contributes a rank-1 update `out[k] += A[j] * s'[k][j]`, which keeps
    /// all accesses sequential instead of striding columns through the full
    /// matrix. Unlike [`Kem::mul_add_sa_plus_e`], which accumulates into `out`,
    /// this method overwrites `out`.
    fn mul_add_sa_plus_e_from_seed(&self, seed_a: &[u8], s: &[u16], e: &[u16], out: &mut [u16]) {
        debug_assert_eq!(s.len(), Self::N_X_N_BAR);
        debug_assert_eq!(e.len(), Self::N_X_N_BAR);
        debug_assert_eq!(out.len(), Self::N_BAR_X_N);

        out.copy_from_slice(e);
        let n = Self::N;
        self.expand_a_rows(seed_a, n, &mut |j0, rows| {
            debug_assert_eq!(rows.len() % n, 0);
            // Consume A eight rows at a time: each output element is then read
            // and written once per eight rows instead of once per row, which
            // cuts memory traffic on `out` 8x and measured ~25% faster.
            let (blocks, rest) = rows.split_at(rows.len() - rows.len() % (8 * n));
            for (g, block) in blocks.chunks_exact(8 * n).enumerate() {
                let j = j0 + g * 8;
                // Re-slice to exactly `n` so the compiler can drop the bounds
                // checks in the inner loop.
                let (r0, x) = block.split_at(n);
                let (r1, x) = x.split_at(n);
                let (r2, x) = x.split_at(n);
                let (r3, x) = x.split_at(n);
                let (r4, x) = x.split_at(n);
                let (r5, x) = x.split_at(n);
                let (r6, r7) = x.split_at(n);
                let (r0, r1, r2, r3, r4, r5, r6, r7) = (
                    &r0[..n],
                    &r1[..n],
                    &r2[..n],
                    &r3[..n],
                    &r4[..n],
                    &r5[..n],
                    &r6[..n],
                    &r7[..n],
                );
                for (s_k, out_k) in s.chunks_exact(n).zip(out.chunks_exact_mut(n)) {
                    let sk = &s_k[j..j + 8];
                    let out_k = &mut out_k[..n];
                    for q in 0..n {
                        out_k[q] = out_k[q]
                            .wrapping_add(sk[0].wrapping_mul(r0[q]))
                            .wrapping_add(sk[1].wrapping_mul(r1[q]))
                            .wrapping_add(sk[2].wrapping_mul(r2[q]))
                            .wrapping_add(sk[3].wrapping_mul(r3[q]))
                            .wrapping_add(sk[4].wrapping_mul(r4[q]))
                            .wrapping_add(sk[5].wrapping_mul(r5[q]))
                            .wrapping_add(sk[6].wrapping_mul(r6[q]))
                            .wrapping_add(sk[7].wrapping_mul(r7[q]));
                    }
                }
            }

            // Leftover rows, one rank-1 update each. SHAKE expansion delivers A
            // one row at a time, so it always takes this path.
            let j_rest = j0 + blocks.len() / n;
            for (r, row) in rest.chunks_exact(n).enumerate() {
                let j = j_rest + r;
                for (s_k, out_k) in s.chunks_exact(n).zip(out.chunks_exact_mut(n)) {
                    let sp = s_k[j];
                    for (o, aji) in out_k.iter_mut().zip(row) {
                        *o = o.wrapping_add(aji.wrapping_mul(sp));
                    }
                }
            }
        });
    }

    /// Multiply by s' on the left.
    ///
    /// Uses matrix A column-wise
    /// Inputs: s', e' (N_BAR x N)
    /// Output: out = s'*A + e' (N_BAR x N)
    fn mul_add_sa_plus_e(&self, s: &[u16], a: &[u16], e: &[u16], out: &mut [u16]) {
        debug_assert_eq!(a.len(), Self::N_X_N);
        debug_assert_eq!(s.len(), Self::N_X_N_BAR);
        debug_assert_eq!(e.len(), Self::N_X_N_BAR);
        debug_assert_eq!(out.len(), Self::N_BAR_X_N);

        // Reference implementation
        // for i in 0..Self::N {
        //     for k in 0..Self::N_BAR {
        //         let mut sum = e[k * Self::N + i];
        //         let k_n = k * Self::N;
        //         for j in 0..Self::N {
        //             sum = sum.wrapping_add(a[j * Self::N + i].wrapping_mul(s[k_n + j]));
        //         }
        //         out[k_n + i] = out[k_n + i].wrapping_add(sum);
        //     }
        // }

        // Unroll to process 8 columns at a time
        for i in (0..Self::N).step_by(8) {
            for k in 0..Self::N_BAR {
                let k_n = k * Self::N;
                let mut sum = [
                    e[k_n + i],
                    e[k_n + i + 1],
                    e[k_n + i + 2],
                    e[k_n + i + 3],
                    e[k_n + i + 4],
                    e[k_n + i + 5],
                    e[k_n + i + 6],
                    e[k_n + i + 7],
                ];

                for j in 0..Self::N {
                    let sp = s[k_n + j];
                    sum[0] = sum[0].wrapping_add(a[j * Self::N + i].wrapping_mul(sp));
                    sum[1] = sum[1].wrapping_add(a[j * Self::N + i + 1].wrapping_mul(sp));
                    sum[2] = sum[2].wrapping_add(a[j * Self::N + i + 2].wrapping_mul(sp));
                    sum[3] = sum[3].wrapping_add(a[j * Self::N + i + 3].wrapping_mul(sp));
                    sum[4] = sum[4].wrapping_add(a[j * Self::N + i + 4].wrapping_mul(sp));
                    sum[5] = sum[5].wrapping_add(a[j * Self::N + i + 5].wrapping_mul(sp));
                    sum[6] = sum[6].wrapping_add(a[j * Self::N + i + 6].wrapping_mul(sp));
                    sum[7] = sum[7].wrapping_add(a[j * Self::N + i + 7].wrapping_mul(sp));
                }

                out[k_n + i] = out[k_n + i].wrapping_add(sum[0]);
                out[k_n + i + 1] = out[k_n + i + 1].wrapping_add(sum[1]);
                out[k_n + i + 2] = out[k_n + i + 2].wrapping_add(sum[2]);
                out[k_n + i + 3] = out[k_n + i + 3].wrapping_add(sum[3]);
                out[k_n + i + 4] = out[k_n + i + 4].wrapping_add(sum[4]);
                out[k_n + i + 5] = out[k_n + i + 5].wrapping_add(sum[5]);
                out[k_n + i + 6] = out[k_n + i + 6].wrapping_add(sum[6]);
                out[k_n + i + 7] = out[k_n + i + 7].wrapping_add(sum[7]);
            }
        }
    }

    /// Multiply by s on the left
    /// Inputs: b (N x N_BAR), s (N_BAR x N), e (N_BAR x N_BAR)
    /// Output: out = s*b + e (N_BAR x N_BAR)
    fn mul_add_sb_plus_e(&self, s: &[u16], b: &[u16], e: &[u16], out: &mut [u16]) {
        debug_assert_eq!(b.len(), Self::N_X_N_BAR);
        debug_assert_eq!(s.len(), Self::N_BAR_X_N);
        debug_assert_eq!(e.len(), Self::N_BAR_X_N_BAR);
        debug_assert_eq!(out.len(), Self::N_BAR_X_N_BAR);

        // Reference implementation
        // for k in 0..Self::N_BAR {
        //     let k_n = k * Self::N;
        //     let k_bar = k * Self::N_BAR;
        //     for i in 0..Self::N_BAR {
        //         let mut sum = e[k_bar + i];
        //         for j in 0..Self::N {
        //             sum = sum.wrapping_add(s[k_n + j].wrapping_mul(b[j * Self::N_BAR + i]));
        //         }
        //         out[k_bar + i] = sum & Self::Q_MASK;
        //     }
        // }

        // Unroll to process 8 columns at a time
        for k in 0..Self::N_BAR {
            let k_n = k * Self::N;
            let k_bar = k * Self::N_BAR;

            let mut sum = [
                e[k_bar],
                e[k_bar + 1],
                e[k_bar + 2],
                e[k_bar + 3],
                e[k_bar + 4],
                e[k_bar + 5],
                e[k_bar + 6],
                e[k_bar + 7],
            ];

            for j in 0..Self::N {
                let sp = s[k_n + j];
                sum[0] = sum[0].wrapping_add(sp.wrapping_mul(b[j * Self::N_BAR]));
                sum[1] = sum[1].wrapping_add(sp.wrapping_mul(b[j * Self::N_BAR + 1]));
                sum[2] = sum[2].wrapping_add(sp.wrapping_mul(b[j * Self::N_BAR + 2]));
                sum[3] = sum[3].wrapping_add(sp.wrapping_mul(b[j * Self::N_BAR + 3]));
                sum[4] = sum[4].wrapping_add(sp.wrapping_mul(b[j * Self::N_BAR + 4]));
                sum[5] = sum[5].wrapping_add(sp.wrapping_mul(b[j * Self::N_BAR + 5]));
                sum[6] = sum[6].wrapping_add(sp.wrapping_mul(b[j * Self::N_BAR + 6]));
                sum[7] = sum[7].wrapping_add(sp.wrapping_mul(b[j * Self::N_BAR + 7]));
            }

            out[k_bar] = sum[0] & Self::Q_MASK;
            out[k_bar + 1] = sum[1] & Self::Q_MASK;
            out[k_bar + 2] = sum[2] & Self::Q_MASK;
            out[k_bar + 3] = sum[3] & Self::Q_MASK;
            out[k_bar + 4] = sum[4] & Self::Q_MASK;
            out[k_bar + 5] = sum[5] & Self::Q_MASK;
            out[k_bar + 6] = sum[6] & Self::Q_MASK;
            out[k_bar + 7] = sum[7] & Self::Q_MASK;
        }
    }

    /// Matrix multiply B on the lhs and S on the rhs
    fn mul_bs(&self, b: &[u16], s: &[u16], out: &mut [u16]) {
        debug_assert_eq!(b.len(), Self::N_BAR_X_N);
        debug_assert_eq!(s.len(), Self::N_X_N_BAR);
        debug_assert_eq!(out.len(), Self::N_BAR_X_N_BAR);

        for i in 0..Self::N_BAR {
            let i_n = i * Self::N;
            let i_bar = i * Self::N_BAR;

            let mut sum = [0u16; 8];

            for k in 0..Self::N {
                let bik = b[i_n + k];
                sum[0] = sum[0].wrapping_add(bik.wrapping_mul(s[k]));
                sum[1] = sum[1].wrapping_add(bik.wrapping_mul(s[Self::N + k]));
                sum[2] = sum[2].wrapping_add(bik.wrapping_mul(s[2 * Self::N + k]));
                sum[3] = sum[3].wrapping_add(bik.wrapping_mul(s[3 * Self::N + k]));
                sum[4] = sum[4].wrapping_add(bik.wrapping_mul(s[4 * Self::N + k]));
                sum[5] = sum[5].wrapping_add(bik.wrapping_mul(s[5 * Self::N + k]));
                sum[6] = sum[6].wrapping_add(bik.wrapping_mul(s[6 * Self::N + k]));
                sum[7] = sum[7].wrapping_add(bik.wrapping_mul(s[7 * Self::N + k]));
            }

            out[i_bar] = sum[0] & Self::Q_MASK;
            out[i_bar + 1] = sum[1] & Self::Q_MASK;
            out[i_bar + 2] = sum[2] & Self::Q_MASK;
            out[i_bar + 3] = sum[3] & Self::Q_MASK;
            out[i_bar + 4] = sum[4] & Self::Q_MASK;
            out[i_bar + 5] = sum[5] & Self::Q_MASK;
            out[i_bar + 6] = sum[6] & Self::Q_MASK;
            out[i_bar + 7] = sum[7] & Self::Q_MASK;
        }
    }

    /// Matrix addition
    fn add(&self, rhs: &[u16], out: &mut [u16]) {
        debug_assert_eq!(rhs.len(), Self::N_BAR_X_N_BAR);
        debug_assert_eq!(out.len(), Self::N_BAR_X_N_BAR);
        for i in 0..Self::N_BAR_X_N_BAR {
            out[i] = out[i].wrapping_add(rhs[i]) & Self::Q_MASK;
        }
    }

    /// Matrix subtraction
    fn sub(&self, lhs: &[u16], out: &mut [u16]) {
        debug_assert_eq!(lhs.len(), Self::N_BAR_X_N_BAR);
        debug_assert_eq!(out.len(), Self::N_BAR_X_N_BAR);
        for i in 0..Self::N_BAR_X_N_BAR {
            out[i] = lhs[i].wrapping_sub(out[i]) & Self::Q_MASK;
        }
    }

    /// Matrix encoding into a bit sequence
    ///
    /// See Algorithm 1 in the [spec](https://frodokem.org/files/FrodoKEM-specification-20210604.pdf).
    fn encode_message(&self, msg: &[u8], output: &mut [u16]) {
        debug_assert_eq!(msg.len(), Self::SHARED_SECRET_LENGTH);
        debug_assert_eq!(output.len(), Self::N_BAR_X_N_BAR);
        let n_words = Self::N_BAR_X_N_BAR / 8;
        let mask = (1u64 << Self::EXTRACTED_BITS) - 1;
        let mut pos = 0;

        for i in 0..n_words {
            let mut temp = 0;
            let ii = i * Self::EXTRACTED_BITS;
            for j in 0..Self::EXTRACTED_BITS {
                let t = msg[ii + j] as u64;
                temp |= t << (8 * j);
            }
            for _ in 0..8 {
                output[pos] = ((temp & mask) << Self::SHIFT) as u16;
                temp >>= Self::EXTRACTED_BITS;
                pos += 1;
            }
        }
    }

    /// Matrix decoding from a bit sequence
    ///
    /// See Algorithm 2 in the [spec](https://frodokem.org/files/FrodoKEM-specification-20210604.pdf).
    fn decode_message(&self, input: &[u16], output: &mut [u8]) {
        debug_assert_eq!(input.len(), Self::N_BAR_X_N_BAR);
        debug_assert_eq!(output.len(), Self::SHARED_SECRET_LENGTH);

        let n_words = Self::N_BAR_X_N_BAR / 8;
        let mut index = 0;
        let add = 1u16 << (Self::SHIFT - 1);

        for i in 0..n_words {
            let mut temp = 0u64;
            for j in 0..8 {
                let mut t = (input[index] & Self::Q_MASK).wrapping_add(add);
                t >>= Self::SHIFT;
                temp |= ((t & Self::EXTRACTED_BITS_MASK) as u64) << (Self::EXTRACTED_BITS * j);
                index += 1;
            }
            let ii = i * Self::EXTRACTED_BITS;
            for j in 0..Self::EXTRACTED_BITS {
                output[ii + j] = (temp >> (8 * j)) as u8;
            }
        }
    }

    /// Pack the matrix input into the output byte sequence
    ///
    /// See Algorithm 3 in the [spec](https://frodokem.org/files/FrodoKEM-specification-20210604.pdf).
    fn pack(&self, input: &[u16], output: &mut [u8]) {
        if Self::LOG_Q == 16 {
            debug_assert_eq!(output.len(), input.len() * 2);
            for (word, out) in input.iter().zip(output.as_chunks_mut::<2>().0) {
                *out = word.to_be_bytes();
            }
            return;
        }

        if Self::LOG_Q == 15 {
            debug_assert_eq!(input.len() % 8, 0);
            debug_assert_eq!(output.len(), (input.len() * 15) / 8);

            for (input, output) in input
                .as_chunks::<8>()
                .0
                .iter()
                .zip(output.as_chunks_mut::<15>().0)
            {
                let mut acc = 0u128;
                for word in input {
                    acc = (acc << 15) | u128::from(word & Self::Q_MASK);
                }
                for (i, out) in output.iter_mut().enumerate() {
                    *out = (acc >> (8 * (14 - i))) as u8;
                }
            }
            return;
        }

        let mut i = 0;
        let mut j = 0;
        let mut w = 0u16;
        let mut bits = 0u8;
        let lsb = Self::LOG_Q as u8;

        let outlen = output.len();
        let inlen = input.len();

        while i < outlen && (j < inlen || (j == inlen && bits > 0)) {
            let mut b = 0u8;

            while b < 8 {
                let nbits = std::cmp::min(8 - b, bits);
                let mask = (1u16 << nbits).wrapping_sub(1);

                let w_shifted = w >> (bits - nbits);

                let t = (w_shifted & mask) as u32;

                let t_shifted = (t << (8 - b - nbits)) as u8;

                output[i] = output[i].wrapping_add(t_shifted);
                b = b.wrapping_add(nbits);
                bits = bits.wrapping_sub(nbits);

                let mask_shifted = !(mask << bits);

                w &= mask_shifted;

                if bits == 0 {
                    if j < inlen {
                        w = input[j];
                        bits = lsb;
                        j += 1;
                    } else {
                        break;
                    }
                }
            }
            if b == 8 {
                i += 1;
            }
        }
    }

    /// Unpack the input byte sequence into the output matrix
    ///
    /// See Algorithm 4 in the [spec](https://frodokem.org/files/FrodoKEM-specification-20210604.pdf).
    fn unpack(&self, input: &[u8], output: &mut [u16]) {
        if Self::LOG_Q == 16 {
            debug_assert_eq!(input.len(), output.len() * 2);
            for (input, out) in input.as_chunks::<2>().0.iter().zip(output.iter_mut()) {
                *out = u16::from_be_bytes(*input);
            }
            return;
        }

        if Self::LOG_Q == 15 {
            debug_assert_eq!(input.len() % 15, 0);
            debug_assert_eq!(output.len(), (input.len() * 8) / 15);

            for (input, output) in input
                .as_chunks::<15>()
                .0
                .iter()
                .zip(output.as_chunks_mut::<8>().0)
            {
                let mut acc = 0u128;
                for byte in input {
                    acc = (acc << 8) | u128::from(*byte);
                }
                for (i, out) in output.iter_mut().enumerate() {
                    *out = ((acc >> (15 * (7 - i))) as u16) & Self::Q_MASK;
                }
            }
            return;
        }

        let mut i = 0;
        let mut j = 0;
        let mut w = 0u8;
        let mut bits = 0u8;
        let lsb = Self::LOG_Q as u8;

        let outlen = output.len();
        let inlen = input.len();

        while i < outlen && (j < inlen || (j == inlen && bits > 0)) {
            let mut b = 0u8;

            while b < lsb {
                let nbits = std::cmp::min(lsb - b, bits);
                let mask = (1u16 << nbits).wrapping_sub(1);

                let w_shifted = w >> (bits.wrapping_sub(nbits));

                let t = w_shifted & (mask as u8);

                let t_shifted = ((t as u32) << (lsb - b - nbits)) as u16;

                output[i] = output[i].wrapping_add(t_shifted);
                b = b.wrapping_add(nbits);
                bits = bits.wrapping_sub(nbits);

                let mask_shifted = !(mask << bits);

                w &= mask_shifted as u8;

                if bits == 0 {
                    if j < inlen {
                        w = input[j];
                        j += 1;
                        bits = 8;
                    } else {
                        break;
                    }
                } else {
                    break;
                }
            }
            if b == lsb {
                i += 1;
            }
        }
    }

    /// Constant-time verify for a u16 array
    fn ct_verify(&self, a: &[u16], b: &[u16]) -> Choice {
        a.ct_eq(b)
    }

    /// Constant-time select: `out = a` if `choice` is TRUE, otherwise `out = b`
    fn ct_select(&self, choice: Choice, a: &[u8], b: &[u8], out: &mut [u8]) {
        out.copy_from_slice(b);
        out.ct_assign(a, choice);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Default)]
    struct GenericPacking;

    impl Params for GenericPacking {
        type Shake = shake::Shake128;

        const CDF_TABLE: &'static [u16] = &[];
        const CLAIMED_NIST_LEVEL: usize = 0;
        const EXTRACTED_BITS: usize = 2;
        const LOG_Q: usize = 14;
        const N: usize = 8;
        const SHARED_SECRET_LENGTH: usize = 16;
    }

    impl Expanded for GenericPacking {
        const METHOD: &'static str = "test";

        fn expand_a_rows(&self, _seed_a: &[u8], _n: usize, _f: &mut dyn FnMut(usize, &[u16])) {}
    }

    impl Sample for GenericPacking {
        fn sample(&self, _s: &mut [u16]) {}
    }

    impl Kem for GenericPacking {
        const NAME: &'static str = "test";
    }

    #[test]
    fn generic_pack_and_unpack_round_trip() {
        let input = [0, 1, 0x123, 0x2345, 0x3FFF, 7, 42, 9000];
        let mut packed = [0; 14];
        let mut unpacked = [0; 8];

        GenericPacking.pack(&input, &mut packed);
        GenericPacking.unpack(&packed, &mut unpacked);

        assert_eq!(unpacked, input);
    }
}
