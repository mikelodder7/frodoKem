/*
    Copyright Michael Lodder. All Rights Reserved.
    SPDX-License-Identifier: Apache-2.0
*/
//! **EXPERIMENTAL.** Katana, a forward-secure ratcheting KEM (RKEM), instantiated on
//! FrodoKEM's plain LWE.
//!
//! Katana comes from Dodis, Jost, Katsumata, Prest and Schmidt, *Triple Ratchet: A
//! Bandwidth Efficient Hybrid-Secure Signal Protocol* \[DJKPS25\], Section 6. The paper
//! builds it on Kyber \[SAB+22\]. This module ports the same construction to unstructured
//! LWE with FrodoKEM's \[FrodoKEM\] dimension `n`, modulus `q` and error distribution.
//!
//! The idea of reusing the sender's fresh key as its next public key goes back to the
//! FrodoKEM-based ratchet of \[ACD19\] and the Kyber-style one of \[LKS23\]. \[DJKPS25\] shows
//! both of their proofs are flawed and repairs them with hint-MLWE \[KLSS23\], \[EEN+24\].
//! Ratcheting the stored secret forward follows \[BFG+22a\].
//!
//! # What it is for
//!
//! An RKEM is the post-quantum half of a continuous key agreement inside a double
//! ratchet. On every send, a party samples a fresh key pair and encapsulates to the
//! peer's latest public key *using its fresh secret as the encryption randomness*. The
//! fresh public key therefore travels with the ciphertext and also becomes the
//! sender's next public key (\[DJKPS25\], Section 1.2). A ratchet message is one
//! public matrix plus a small `n̄ × n̄` matrix, instead of a full FrodoKEM public key
//! plus a full ciphertext.
//!
//! Both sides then ratchet forward. The sender adds a hash-derived secret to its own
//! key, and the receiver adds the matching public offset to the sender's public key.
//!
//! | Set | n | n̄ | bits/entry | message bytes | FrodoKEM pk + ct bytes |
//! |-----|---|----|------------|---------------|------------------------|
//! | [`Katana640Params`]  | 640  | 12 | 1 | 14 670 | 19 336 |
//! | [`Katana976Params`]  | 976  | 10 | 2 | 19 720 | 31 376 |
//! | [`Katana1344Params`] | 1344 | 10 | 3 | 27 080 | 43 152 |
//!
//! # Security status
//!
//! This is **not** FrodoKEM and carries none of FrodoKEM's standardization or review.
//! Do not use it in production.
//!
//! * The scheme is FS-IND-CPA, not IND-CCA. There is no Fujisaki–Okamoto transform, so
//!   it must sit inside an authenticated ratchet, exactly as in the paper
//!   (\[DJKPS25\], Definitions 5.1 and 5.4 and the CKA of Section 5.2).
//! * The paper proves security from MLWE plus hint-MLWE (\[DJKPS25\], Theorems 6.2 and
//!   6.3; hint-MLWE from \[KLSS23\], generalized in \[EEN+24\]). Plain LWE is the rank-`n`,
//!   degree-1 case. Under the paper's Heuristics 1 and 2, hardness reduces to LWE with
//!   FrodoKEM's `n` and `q` and error width `σ/√2`. That is weaker than FrodoKEM at the
//!   same `n`. No figure from the lattice estimator \[APS15\] has been computed for these
//!   sets yet.
//! * The ratchet-simulatability proof (the paper's Theorem 6.3, requirement R4) needs
//!   hint noise `χ̃` wide enough to mask the leakage `ŜᵀS + ÊᵀE`. It is sized from
//!   `σ·σ̂·(√(2n) + √n̄)`, the high-probability largest singular value of a random
//!   `n̄ × 2n` matrix (Gordon's bound, see \[Ver12\]), rather than the paper's
//!   average-case Heuristic 3 (\[DJKPS25\], Section 6.4.3). The `σ/√2` figure above
//!   then covers both FS-IND-CPA (R3) and ratchet simulatability (R4), still only
//!   under Heuristic 2.
//! * FrodoKEM's `n̄ = 8` cannot meet a `2^-λ` decryption-failure rate here, because
//!   ratcheted secrets are a sum of two samples. The sets widen `n̄` and lower the bits
//!   per entry instead. The failure bounds follow \[DJKPS25\] Lemma 6.1 and are checked
//!   by a Chernoff test over the exact distributions.
//! * The hint noise is a sum of uniforms, as in Raccoon \[dPEK+23\] and \[DJKPS25\]
//!   Section 6.4.4.
//!
//! # Auditing against the paper
//!
//! The source carries plain `//` comments that transcribe the paper next to the code
//! that implements it: Fig. 18 (`RSetup`, `RKeyGen`, `REnc`, `RDec`), the `H`,
//! `Encode` and `Decode` definitions of Section 6.1, Lemma 6.1 (correctness),
//! Definition 2.2 and Theorem 2.3 (hint-MLWE), Eq. (6)–(9) (parameter requirements),
//! and the distributions of Section 6.4.4. Inside each function, `// Fig. 18 REnc l.6`
//! style tags mark which line of the algorithm the next statement implements. Page and
//! line numbers follow the ePrint 2025/078 version dated March 13, 2025.
//!
//! Every stepped algorithm in \[DJKPS25\] that this module touches, and where it lives:
//!
//! | Paper algorithm | Steps | Implemented by |
//! |---|---|---|
//! | Fig. 18 `RSetup` | 1–2 | [`Katana::generate_public_parameters`] |
//! | Fig. 18 `RKeyGen-P` | 1–13 | [`Katana::generate_keypair`] and `add_product` |
//! | Fig. 18 `REnc-P` | 1–9 | [`Katana::encapsulate`] |
//! | Fig. 18 `RDec-P` | 1–8 | [`Katana::decapsulate`] and `add_product` |
//! | Fig. 25 `REnc-P` l.7, `RDec-P` l.1 | 2 | not implemented (no bit-dropping) |
//! | Fig. 14 CKA from an RKEM | all | test `ratchet_agrees_over_alternating_epochs` only |
//!
//! The other figures are protocol layers above the RKEM (Fig. 6–9, the Triple Ratchet
//! itself; Fig. 26–30, other RKEMs) or proof games and simulators (Fig. 1–5, 10–12,
//! 15–17, 19–24), and are not part of this module.
//!
//! Notation map from the paper's module-LWE setting to this plain-LWE port:
//!
//! | Paper (Kyber-style)               | Here (FrodoKEM-style)                          |
//! |-----------------------------------|------------------------------------------------|
//! | `R_q = Z_q[X]/(X^n + 1)`          | `Z_q`, `q = 2^LOG_Q` (no ring structure)       |
//! | module rank `k`                   | LWE dimension `n`                              |
//! | `D ∈ R_q^{k×k}`                   | `D ∈ Z_q^{n×n}`, expanded from a 16-byte seed  |
//! | `s, e ∈ R_q^k` (one secret)       | `S, E ∈ Z_q^{n×n̄}` (`n̄` independent secrets)   |
//! | `u = D·s + e ∈ R_q^k`             | `U = D·S + E ∈ Z_q^{n×n̄}`, stored as `Uᵀ`      |
//! | `v = uᵀ·s + ẽ + m ∈ R_q`          | `V = SᵀU + Ẽ + M ∈ Z_q^{n̄×n̄}`                 |
//! | `Encode`: 1 bit per coefficient   | `B` bits in each of the first `⌈λ/B⌉` entries  |
//! | party A / party B                 | [`Role::Initiator`] / [`Role::Responder`]      |
//! | `mode = ⊥` / `mode = updated`     | [`KeyMode::Fresh`] / [`KeyMode::Updated`]      |
//!
//! # References
//!
//! * \[DJKPS25\] Y. Dodis, D. Jost, S. Katsumata, T. Prest, R. Schmidt. *Triple Ratchet:
//!   A Bandwidth Efficient Hybrid-Secure Signal Protocol.* EUROCRYPT 2025. Full version:
//!   Cryptology ePrint Archive, Paper 2025/078, <https://eprint.iacr.org/2025/078>.
//! * \[ACD19\] J. Alwen, S. Coretti, Y. Dodis. *The Double Ratchet: Security Notions,
//!   Proofs, and Modularization for the Signal Protocol.* EUROCRYPT 2019, LNCS 11476,
//!   pp. 129–158.
//! * \[LKS23\] J. Lee, J. Kwon, J. S. Shin. *Efficient Continuous Key Agreement With
//!   Reduced Bandwidth From a Decomposable KEM.* IEEE Access 11, pp. 33224–33235, 2023.
//! * \[BFG+22a\] A. Bienstock, J. Fairoze, S. Garg, P. Mukherjee, S. Raghuraman. *A More
//!   Complete Analysis of the Signal Double Ratchet Algorithm.* CRYPTO 2022, LNCS 13507,
//!   pp. 784–813.
//! * \[KLSS23\] D. Kim, D. Lee, J. Seo, Y. Song. *Toward Practical Lattice-Based Proof of
//!   Knowledge from Hint-MLWE.* CRYPTO 2023, LNCS 14085, pp. 549–580.
//! * \[EEN+24\] M. F. Esgin, T. Espitau, G. Niot, T. Prest, A. Sakzad, R. Steinfeld.
//!   *Plover: Masking-Friendly Hash-and-Sign Lattice Signatures.* EUROCRYPT 2024,
//!   LNCS 14657, pp. 316–345.
//! * \[dPEK+23\] R. del Pino, T. Espitau, S. Katsumata, M. Maller, F. Mouhartem,
//!   T. Prest, M. Rossi, M.-J. Saarinen. *Raccoon.* NIST additional signatures,
//!   round 1, 2023.
//! * \[SAB+22\] P. Schwabe et al. *CRYSTALS-KYBER.* NIST PQC selected algorithms, 2022.
//! * \[FrodoKEM\] E. Alkim et al. *FrodoKEM: Learning With Errors Key Encapsulation.*
//!   Specification, 2021, <https://frodokem.org/files/FrodoKEM-specification-20210604.pdf>.
//! * \[APS15\] M. R. Albrecht, R. Player, S. Scott. *On the Concrete Hardness of
//!   Learning with Errors.* J. Math. Cryptol. 9(3), 2015. Tool:
//!   <https://github.com/malb/lattice-estimator>.
//! * \[Ver12\] R. Vershynin. *Introduction to the Non-Asymptotic Analysis of Random
//!   Matrices.* In Compressed Sensing, Cambridge University Press, 2012.
//!   <https://arxiv.org/abs/1011.3027>.
//!
//! # Example
//!
//! ```
//! use frodo_kem_rs::katana::{Katana640Shake, KeyMode, Role};
//! use rand::rngs::SysRng;
//! use rand_core::UnwrapErr;
//!
//! let katana = Katana640Shake::default();
//! let mut rng = UnwrapErr(SysRng);
//! let params = katana.generate_public_parameters(&mut rng);
//!
//! // Setup: the responder's first key is distributed out of band.
//! let responder = katana.generate_keypair(&params, Role::Responder, KeyMode::Updated, &mut rng);
//! let (responder_pk, responder_sk) = (responder.public_key, responder.secret_key);
//!
//! // The initiator sends the first ratchet message.
//! let fresh = katana.generate_keypair(&params, Role::Initiator, KeyMode::Fresh, &mut rng);
//! let sent = katana.encapsulate(&params, &responder_pk, fresh, &mut rng);
//!
//! // Roles travel inside secret keys, so neither call takes one.
//! let received = katana.decapsulate(&params, responder_sk, &sent.message);
//! assert_eq!(sent.shared_secret, received.shared_secret);
//! ```

use crate::hazmat::{Expanded, FrodoCdfSample, FrodoKem, Kem, Params, Sample};
use crate::hazmat::{Frodo640, Frodo976, Frodo1344, FrodoAes, FrodoShake};
use crate::{Error, FrodoResult};
use ctutils::{Choice, CtEq};
use rand_core::CryptoRng;
use shake::digest::{ExtendableOutput, Update};
use std::marker::PhantomData;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// Domain separation tag for the ratchet hash `H`.
const HASH_DOMAIN: u8 = 0x4B;

// ---- [DJKPS25] Section 6.4, "Concrete Parameter Selection" ----------------------------
// The paper lists four requirements every parameter set must meet:
//
//   (R1) The correctness error is below 2^-λ (Lemma 6.4, Eq. (3)).
//   (R2) The MLWE_{q,k,χ} and MLWE_{q,k,χ̃} problems are hard.
//   (R3) The hint-MLWE_{q,k,2k,χ,χ,F_cpa} problem is hard, where F_cpa always outputs
//        the identity matrix I_{2k×2k}.                     (FS-IND-CPA, Theorem 6.2)
//   (R4) The hint-MLWE_{q,k,1,χ,χ̃,F_sim} problem is hard, where F_sim outputs
//        [ŝᵀ | êᵀ] with ŝ, ê ← χ̂.                  (ratchet simulatability, Theorem 6.3)
//
// How each is met here:
//
//   (R1) Checked by `tests::decryption_failure_below_two_to_minus_lambda`.
//   (R2) n, q and χ are FrodoKEM's own, so this is FrodoKEM's LWE assumption.
//   (R3) Eq. (6) with Heuristics 1 and 2 gives σ₀ = σ/√2: LWE with FrodoKEM's n, q and
//        half the error variance. No lattice-estimator figure has been computed.
//   (R4) Eq. (7) needs σ̃ ≥ σ·s₁(M). `HINT_UNIFORM_BITS` and `HINT_TERMS` are chosen so
//        that holds with s₁(M) = σ̂·(√(2n) + √n̄), checked by
//        `tests::hint_noise_covers_worst_case_singular_value`. Then σ₀ = σ/√2 again.
//
// For comparison, the paper's Kyber-based Table 4 uses (n, k, q) = (256, 2, 7681),
// (256, 3, 10753) and (256, 4, 15361) with χ = CBD(4) and χ̃ = SU(7, 4).
// -------------------------------------------------------------------------------------

/// Parameters for a Katana parameter set.
///
/// `n`, `q` and the error distribution come from the underlying FrodoKEM set.
pub trait KatanaParams: Copy + Default + std::fmt::Debug {
    /// The FrodoKEM parameter set supplying `n`, `q`, `χ` and SHAKE.
    type Frodo: Params;
    /// Columns in each secret and public matrix.
    const N_BAR: usize;
    /// Message bits encoded in each entry of `V`.
    const EXTRACTED_BITS: usize;
    /// Bit width `u` of each uniform term in the hint noise `χ̃ = SU(u, T)`.
    const HINT_UNIFORM_BITS: usize;
    /// Number of uniform terms `T` summed for each hint-noise entry.
    const HINT_TERMS: usize;

    /// Shared secret and seed length in bytes (`λ / 8`).
    const SHARED_SECRET_LENGTH: usize = <Self::Frodo as Params>::SHARED_SECRET_LENGTH;
    /// The security parameter `λ` in bits.
    const SECURITY_BITS: usize = 8 * Self::SHARED_SECRET_LENGTH;
    /// `n · n̄`.
    const N_X_N_BAR: usize = <Self::Frodo as Params>::N * Self::N_BAR;
    /// `n̄ · n̄`.
    const N_BAR_X_N_BAR: usize = Self::N_BAR * Self::N_BAR;
    /// Entries of `V` that carry message bits.
    const MESSAGE_ENTRIES: usize = Self::SECURITY_BITS.div_ceil(Self::EXTRACTED_BITS);
    /// Public parameter (seed for the shared matrix `D`) length in bytes.
    const PUBLIC_PARAMETERS_LENGTH: usize = <Self::Frodo as Params>::BYTES_SEED_A;
    /// Packed public key length in bytes.
    const PUBLIC_KEY_LENGTH: usize = <Self::Frodo as Params>::LOG_Q * Self::N_X_N_BAR / 8;
    /// Secret key length in bytes: a role tag, then `n̄ × n` little-endian `u16`.
    const SECRET_KEY_LENGTH: usize = 1 + 2 * Self::N_X_N_BAR;
    /// Packed ciphertext (`V`) length in bytes.
    const CIPHERTEXT_LENGTH: usize = <Self::Frodo as Params>::LOG_Q * Self::N_BAR_X_N_BAR / 8;
    /// Ratchet message length in bytes: public key followed by ciphertext.
    const MESSAGE_LENGTH: usize = Self::PUBLIC_KEY_LENGTH + Self::CIPHERTEXT_LENGTH;

    /// Compile-time check of the parameter invariants the encoder and packer rely on.
    /// A set that breaks one fails to build instead of silently weakening.
    const VALID: () = {
        let log_q = <Self::Frodo as Params>::LOG_Q;
        assert!(Self::EXTRACTED_BITS >= 1 && Self::EXTRACTED_BITS < log_q);
        assert!(Self::MESSAGE_ENTRIES <= Self::N_BAR_X_N_BAR);
        assert!(log_q == 16 || (Self::N_X_N_BAR % 8 == 0 && Self::N_BAR_X_N_BAR % 8 == 0));
        assert!(Self::HINT_UNIFORM_BITS >= 1 && Self::HINT_UNIFORM_BITS <= 15);
        assert!(Self::HINT_TERMS >= 1);
    };
}

/// Katana over FrodoKEM-640 (`λ = 128`).
#[derive(Copy, Clone, Default, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct Katana640Params;

impl KatanaParams for Katana640Params {
    type Frodo = Frodo640;
    const N_BAR: usize = 12;
    const EXTRACTED_BITS: usize = 1;
    const HINT_UNIFORM_BITS: usize = 9;
    const HINT_TERMS: usize = 9;
}

/// Katana over FrodoKEM-976 (`λ = 192`).
#[derive(Copy, Clone, Default, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct Katana976Params;

impl KatanaParams for Katana976Params {
    type Frodo = Frodo976;
    const N_BAR: usize = 10;
    const EXTRACTED_BITS: usize = 2;
    const HINT_UNIFORM_BITS: usize = 9;
    const HINT_TERMS: usize = 6;
}

/// Katana over FrodoKEM-1344 (`λ = 256`).
#[derive(Copy, Clone, Default, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct Katana1344Params;

impl KatanaParams for Katana1344Params {
    type Frodo = Frodo1344;
    const N_BAR: usize = 10;
    const EXTRACTED_BITS: usize = 3;
    const HINT_UNIFORM_BITS: usize = 8;
    const HINT_TERMS: usize = 5;
}

/// Katana-640 with the shared matrix expanded by AES-128.
pub type Katana640Aes = Katana<Katana640Params, FrodoAes<Frodo640>>;
/// Katana-640 with the shared matrix expanded by SHAKE-128.
pub type Katana640Shake = Katana<Katana640Params, FrodoShake<Frodo640>>;
/// Katana-976 with the shared matrix expanded by AES-128.
pub type Katana976Aes = Katana<Katana976Params, FrodoAes<Frodo976>>;
/// Katana-976 with the shared matrix expanded by SHAKE-128.
pub type Katana976Shake = Katana<Katana976Params, FrodoShake<Frodo976>>;
/// Katana-1344 with the shared matrix expanded by AES-128.
pub type Katana1344Aes = Katana<Katana1344Params, FrodoAes<Frodo1344>>;
/// Katana-1344 with the shared matrix expanded by SHAKE-128.
pub type Katana1344Shake = Katana<Katana1344Params, FrodoShake<Frodo1344>>;

// [DJKPS25] Fig. 18 caption: "(P, P̄) ∈ {(A, B), (B, A)}". Party A's key uses D and
// party B's uses Dᵀ (RKeyGen-P l.5–8). The asymmetry is what makes the two sides'
// products agree: (D·ŝ_A)ᵀ·s_B = ŝ_Aᵀ·Dᵀ·s_B = ŝ_Aᵀ·(Dᵀ·s_B). In the CKA of Fig. 14,
// A sends first and B's key is distributed by CKA-Init-KeyGen.

/// Which side of the ratchet a party is on.
///
/// The initiator's public matrix is `D·S + E` and the responder's is `Dᵀ·S + E`, so the
/// two sides must never swap roles within a session.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum Role {
    /// Party A in the paper. Sends the first ratchet message.
    Initiator,
    /// Party B in the paper. Its first key is distributed during setup.
    Responder,
}

impl Role {
    /// The role of the other party.
    pub const fn peer(self) -> Self {
        match self {
            Self::Initiator => Self::Responder,
            Self::Responder => Self::Initiator,
        }
    }

    const fn tag(self) -> u8 {
        match self {
            Self::Initiator => b'A',
            Self::Responder => b'B',
        }
    }

    const fn from_tag(tag: u8) -> Option<Self> {
        match tag {
            b'A' => Some(Self::Initiator),
            b'B' => Some(Self::Responder),
            _ => None,
        }
    }
}

// [DJKPS25] Section 5.1, Definition 5.1: RKeyGen-P takes `mode ∈ {⊥, updated}`.
// Footnote 12: "RKeyGen-P with mode = updated is mainly used for security analysis and
// will otherwise only appear in the setup of our construction." Fig. 14,
// CKA-Init-KeyGen l.2: (êk_B, d̂k_B) ← RKeyGen-B(par, updated).
// Table 2: χ̂ := [2]·χ, the convolution of two independent copies of χ.

/// Which secret distribution a key pair is sampled from.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum KeyMode {
    /// A fresh per-message key with secrets from `χ`.
    Fresh,
    /// A key distributed like a ratcheted key, with secrets from `χ̂ = χ + χ`.
    /// Use this for the responder's initial setup key.
    Updated,
}

macro_rules! byte_type {
    ($(#[$meta:meta])* $name:ident, $len:ident, $err:ident) => {
        byte_type!($(#[$meta])* $name, $len, $err, |_| Ok(()));
    };
    ($(#[$meta:meta])* $name:ident, $len:ident, $err:ident, $check:expr) => {
        $(#[$meta])*
        pub struct $name<P: KatanaParams>(Vec<u8>, PhantomData<P>);

        impl<P: KatanaParams> AsRef<[u8]> for $name<P> {
            fn as_ref(&self) -> &[u8] {
                &self.0
            }
        }

        impl<P: KatanaParams> $name<P> {
            /// Parse from bytes, checking the length.
            pub fn from_slice(bytes: &[u8]) -> FrodoResult<Self> {
                if bytes.len() != P::$len {
                    return Err(Error::$err(bytes.len()));
                }
                let check: fn(&[u8]) -> FrodoResult<()> = $check;
                check(bytes)?;
                Ok(Self(bytes.to_vec(), PhantomData))
            }
        }

        impl<P: KatanaParams> TryFrom<&[u8]> for $name<P> {
            type Error = Error;

            fn try_from(bytes: &[u8]) -> FrodoResult<Self> {
                Self::from_slice(bytes)
            }
        }

        #[cfg(feature = "serde")]
        impl<P: KatanaParams> serde::Serialize for $name<P> {
            fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
            where
                S: serde::Serializer,
            {
                serdect::slice::serialize_hex_lower_or_bin(&self.0, serializer)
            }
        }

        #[cfg(feature = "serde")]
        impl<'de, P: KatanaParams> serde::Deserialize<'de> for $name<P> {
            fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
            where
                D: serde::Deserializer<'de>,
            {
                let bytes = Zeroizing::new(serdect::slice::deserialize_hex_or_bin_vec(
                    deserializer,
                )?);
                Self::from_slice(&bytes).map_err(serde::de::Error::custom)
            }
        }
    };
}

macro_rules! public_impls {
    ($name:ident) => {
        impl<P: KatanaParams> Clone for $name<P> {
            fn clone(&self) -> Self {
                Self(self.0.clone(), PhantomData)
            }
        }

        impl<P: KatanaParams> std::fmt::Debug for $name<P> {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.debug_tuple(stringify!($name)).field(&self.0).finish()
            }
        }

        impl<P: KatanaParams> PartialEq for $name<P> {
            fn eq(&self, other: &Self) -> bool {
                self.0 == other.0
            }
        }

        impl<P: KatanaParams> Eq for $name<P> {}
    };
}

macro_rules! secret_impls {
    ($name:ident) => {
        impl<P: KatanaParams> std::fmt::Debug for $name<P> {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.debug_struct(stringify!($name)).finish_non_exhaustive()
            }
        }

        impl<P: KatanaParams> CtEq for $name<P> {
            fn ct_eq(&self, other: &Self) -> Choice {
                self.0.ct_eq(&other.0)
            }
        }

        impl<P: KatanaParams> PartialEq for $name<P> {
            fn eq(&self, other: &Self) -> bool {
                self.ct_eq(other).into()
            }
        }

        impl<P: KatanaParams> Eq for $name<P> {}

        impl<P: KatanaParams> Zeroize for $name<P> {
            fn zeroize(&mut self) {
                self.0.zeroize();
            }
        }

        impl<P: KatanaParams> ZeroizeOnDrop for $name<P> {}

        impl<P: KatanaParams> Drop for $name<P> {
            fn drop(&mut self) {
                self.zeroize();
            }
        }
    };
}

byte_type!(
    /// The public parameter: a seed for the shared `n × n` matrix `D` (`RSetup`).
    PublicParameters,
    PUBLIC_PARAMETERS_LENGTH,
    InvalidSeedLength
);
public_impls!(PublicParameters);

byte_type!(
    /// A ratchet public key: the packed `n × n̄` matrix `D·S + E` or `Dᵀ·S + E`.
    RatchetPublicKey,
    PUBLIC_KEY_LENGTH,
    InvalidPublicKeyLength
);
public_impls!(RatchetPublicKey);

byte_type!(
    /// A ratchet ciphertext: the packed `n̄ × n̄` matrix `V`.
    RatchetCiphertext,
    CIPHERTEXT_LENGTH,
    InvalidCiphertextLength
);
public_impls!(RatchetCiphertext);

byte_type!(
    /// A ratchet secret key: the owner's role and the secret matrix `S`, stored
    /// transposed.
    ///
    /// Parsing rejects a wrong length or an unknown role tag, both with
    /// [`Error::InvalidSecretKeyLength`].
    RatchetSecretKey,
    SECRET_KEY_LENGTH,
    InvalidSecretKeyLength,
    |bytes| match Role::from_tag(bytes[0]) {
        Some(_) => Ok(()),
        // An unknown role tag means the bytes are not a Katana secret key.
        None => Err(Error::InvalidSecretKeyLength(bytes.len())),
    }
);
secret_impls!(RatchetSecretKey);

byte_type!(
    /// The shared secret derived by one ratchet step.
    RatchetSharedSecret,
    SHARED_SECRET_LENGTH,
    InvalidSharedSecretLength
);
secret_impls!(RatchetSharedSecret);

impl<P: KatanaParams> RatchetSecretKey<P> {
    fn from_matrix(role: Role, matrix: &[u16]) -> Self {
        let mut bytes = Vec::with_capacity(P::SECRET_KEY_LENGTH);
        bytes.push(role.tag());
        bytes.extend(matrix.iter().flat_map(|x| x.to_le_bytes()));
        Self(bytes, PhantomData)
    }

    /// The role of the party that owns this key.
    pub fn role(&self) -> Role {
        // The tag is validated on every construction path.
        if self.0[0] == Role::Initiator.tag() {
            Role::Initiator
        } else {
            Role::Responder
        }
    }

    fn matrix(&self) -> Zeroizing<Vec<u16>> {
        Zeroizing::new(
            self.0[1..]
                .as_chunks::<2>()
                .0
                .iter()
                .map(|b| u16::from_le_bytes(*b))
                .collect(),
        )
    }
}

/// A key pair from [`Katana::generate_keypair`].
#[derive(Debug)]
pub struct RatchetKeyPair<P: KatanaParams> {
    /// The public key.
    pub public_key: RatchetPublicKey<P>,
    /// The secret key.
    pub secret_key: RatchetSecretKey<P>,
}

/// One ratchet message: the sender's fresh public key and the ciphertext.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(bound = ""))]
pub struct RatchetMessage<P: KatanaParams> {
    /// The sender's fresh public key, which becomes its next public key.
    pub public_key: RatchetPublicKey<P>,
    /// The ciphertext `V`.
    pub ciphertext: RatchetCiphertext<P>,
}

impl<P: KatanaParams> RatchetMessage<P> {
    /// Serialize as the public key followed by the ciphertext.
    pub fn to_bytes(&self) -> Vec<u8> {
        [self.public_key.as_ref(), self.ciphertext.as_ref()].concat()
    }

    /// Parse the format written by [`RatchetMessage::to_bytes`].
    pub fn from_slice(bytes: &[u8]) -> FrodoResult<Self> {
        if bytes.len() != P::MESSAGE_LENGTH {
            return Err(Error::InvalidCiphertextLength(bytes.len()));
        }
        let (public_key, ciphertext) = bytes.split_at(P::PUBLIC_KEY_LENGTH);
        Ok(Self {
            public_key: RatchetPublicKey::from_slice(public_key)?,
            ciphertext: RatchetCiphertext::from_slice(ciphertext)?,
        })
    }
}

/// The result of [`Katana::encapsulate`].
#[derive(Debug)]
pub struct Encapsulation<P: KatanaParams> {
    /// The message to send to the peer.
    pub message: RatchetMessage<P>,
    /// The shared secret for this step.
    pub shared_secret: RatchetSharedSecret<P>,
    /// The sender's ratcheted secret key. Keep it to decapsulate the peer's reply.
    pub secret_key: RatchetSecretKey<P>,
}

/// The result of [`Katana::decapsulate`].
#[derive(Debug)]
pub struct Decapsulation<P: KatanaParams> {
    /// The shared secret for this step.
    pub shared_secret: RatchetSharedSecret<P>,
    /// The sender's ratcheted public key. Encapsulate the reply to it.
    pub peer_public_key: RatchetPublicKey<P>,
}

/// The Katana ratcheting KEM for parameter set `P`, with `D` expanded by `E`.
#[derive(Copy, Clone, Default, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct Katana<P: KatanaParams, E: Expanded>(pub PhantomData<(P, E)>);

type Base<P, E> =
    FrodoKem<<P as KatanaParams>::Frodo, E, FrodoCdfSample<<P as KatanaParams>::Frodo>>;

impl<P: KatanaParams, E: Expanded> Katana<P, E> {
    const N: usize = <P::Frodo as Params>::N;
    const LOG_Q: usize = <P::Frodo as Params>::LOG_Q;
    const SHIFT: usize = Self::LOG_Q - P::EXTRACTED_BITS;

    fn base() -> Base<P, E> {
        let () = P::VALID;
        FrodoKem(PhantomData)
    }

    // ---- [DJKPS25] Fig. 18, RSetup(1^λ) ----------------------------------------------
    //   Paper step                                 Code
    //   1: par := D ←$ R_q^{k×k}                   → `rng.fill_bytes(&mut seed)` (D is
    //                                                 expanded later in `add_product`)
    //   2: return par                              → `PublicParameters(seed, ..)`
    //
    // Port: par is a 16-byte seed and D ∈ Z_q^{n×n} is expanded from it on demand with
    // FrodoKEM's AES-128 or SHAKE-128 generator ([FrodoKEM] Algorithms 7 and 8), as
    // FrodoKEM does for its matrix A.
    // ---------------------------------------------------------------------------------

    /// Sample a fresh seed for the shared matrix `D` (`RSetup`, \[DJKPS25\] Fig. 18).
    pub fn generate_public_parameters(&self, mut rng: impl CryptoRng) -> PublicParameters<P> {
        // Fig. 18 RSetup l.1: D ←$ R_q^{k×k}, sampled as the seed that expands to D
        let mut seed = vec![0u8; P::PUBLIC_PARAMETERS_LENGTH];
        rng.fill_bytes(&mut seed);
        // Fig. 18 RSetup l.2: return par
        PublicParameters(seed, PhantomData)
    }

    // ---- [DJKPS25] Fig. 18, RKeyGen-P(par, mode) -------------------------------------
    //   Paper step                                 Code
    //    1: if mode = ⊥ then                       → `if mode == KeyMode::Updated` (inverted)
    //    2:   (s_P, e_P) ←$ χ × χ                  → `sample_chi(.., 2 * N_X_N_BAR)`
    //    3: else // mode = updated                 → same `if`
    //    4:   (s_P, e_P) ←$ χ̂ × χ̂                  → second `sample_chi` + `add_into`
    //    5: if P = A then                          → `match role` in `add_product`
    //    6:   u_A := D·s_A + e_A ∈ R_q^k           → `add_product`, `Role::Initiator` arm
    //    7: else // P = B                          → same `match`
    //    8:   u_B := Dᵀ·s_B + e_B ∈ R_q^k          → `add_product`, `Role::Responder` arm
    //    9: if mode = ⊥ then                       → no branch: both modes store (U, S)
    //   10:   (ek_P, dk_P) := (u_P, (u_P, s_P))    → `RatchetKeyPair { public_key, secret_key }`
    //   11: else // mode = updated                 → no branch
    //   12:   (ek_P, dk_P) := (u_P, s_P)           → `RatchetKeyPair { public_key, secret_key }`
    //   13: return (ek_P, dk_P)                    → `RatchetKeyPair { .. }`
    //
    // Port: in mode ⊥ the paper's dk_P also carries u_P because REnc l.4 hashes it. Here
    // the fresh public key travels next to the secret in `RatchetKeyPair`, and
    // `encapsulate` reads it from there. The secret key additionally records P (the role
    // tag) so REnc and RDec cannot be called with the wrong party.
    // ---------------------------------------------------------------------------------

    /// Generate a key pair (`RKeyGen`, \[DJKPS25\] Fig. 18).
    pub fn generate_keypair(
        &self,
        params: &PublicParameters<P>,
        role: Role,
        mode: KeyMode,
        mut rng: impl CryptoRng,
    ) -> RatchetKeyPair<P> {
        // Fig. 18 RKeyGen l.1–2: (S, E) ←$ χ × χ (always drawn; l.1's branch is below)
        let mut se = Self::sample_chi(&mut rng, 2 * P::N_X_N_BAR);
        if mode == KeyMode::Updated {
            // Fig. 18 RKeyGen l.3–4: (S, E) ←$ χ̂ × χ̂, sampled as the sum of two χ draws
            let extra = Self::sample_chi(&mut rng, 2 * P::N_X_N_BAR);
            add_into(&mut se, &extra);
        }
        let (s, e) = se.split_at(P::N_X_N_BAR);
        // Fig. 18 RKeyGen l.5–8: U := D·S + E (l.6, A) or Dᵀ·S + E (l.8, B)
        let public = self.public_matrix(params, role, s, e);
        // Fig. 18 RKeyGen l.9–13: (ek, dk) := (U, S) in both modes; l.10's extra copy of
        // u_P is the `public_key` field kept next to the secret
        RatchetKeyPair {
            public_key: self.pack_public_key(&public),
            secret_key: RatchetSecretKey::from_matrix(role, s),
        }
    }

    // ---- [DJKPS25] Fig. 18, REnc-P(ek_P̄, dk_P) ----------------------------------------
    //   Paper step                                 Code
    //   1: (u_P, s_P) := dk_P                      → destructure `fresh`; `secret_key.matrix()`
    //   2: seed ←$ {0,1}^λ                         → `rng.fill_bytes(&mut seed)`
    //   3: m := Encode(seed)            // m ∈ R_q → `Self::encode(&seed)`
    //   4: (K, s, e) := H(u_P, seed)               → `Self::ratchet_hash(..)`
    //   5: ẽ_P ←$ χ̃                                → `Self::sample_hint(&mut rng)`
    //   6: v_P̄ := ek_P̄ᵀ·s_P + ẽ_P + m ∈ R_q       → `mul_rows(&s, &peer, N)` + two `add_into`
    //   7: ct_P̄ := v_P̄                             → `Self::base().pack(&v, ..)`
    //   8: d̂k_P := s_P + s ∈ R_q^k  // Update and  → `add_into(&mut s_hat, ..)`; drops zeroize
    //                                  erase dk_P
    //   9: return (ct_P̄, K, d̂k_P)                  → `Encapsulation { .. }`
    //
    // ---- [DJKPS25] Fig. 25, the bit-dropping variant: NOT IMPLEMENTED ----------------
    // Fig. 25 changes two steps of Fig. 18 and keeps RSetup and RKeyGen as they are:
    //   REnc-P l.7:  ct_P̄ := Compress_q(v_P̄, d) ∈ R_q             → not implemented;
    //                                                               l.7 above packs v as is
    //   RDec-P l.1:  ct'_P := Decompress_q(ct_P, d) ∈ R_q          → not implemented
    //          l.2:  m := ct'_P − ek_P̄ᵀ·d̂k_P ∈ R_q                → Fig. 18 RDec l.1 below
    //          l.3–9: as Fig. 18 RDec l.2–8                        → as below
    // V is n̄² entries, under 2% of a message, so compression would save little. Lemma 6.4
    // shows it only adds a rounding term δ with ‖δ‖∞ ≤ ⌈q/2^(d+1)⌋ to the correctness bound.
    // ---------------------------------------------------------------------------------
    //
    // Matrix form: V := S_Pᵀ·U_P̄ + Ẽ + M ∈ Z_q^{n̄×n̄}. With every matrix stored transposed
    // as n̄ rows of length n, entry V[k][l] = ⟨row k of S_Pᵀ, row l of U_P̄ᵀ⟩, which is
    // exactly `mul_rows(S_Pᵀ, U_P̄ᵀ)`.
    //
    // Note what l.6 uses as encryption randomness: the sender's *own fresh secret* s_P,
    // not a separate ephemeral r. That is why u_P = D·s_P + e_P (or Dᵀ·s_P + e_P) can be
    // sent once and serve both as this ciphertext's first half and as the sender's next
    // public key ([DJKPS25] Section 1.2).
    // ---------------------------------------------------------------------------------

    /// Encapsulate to the peer and ratchet the sender's key forward (`REnc`, \[DJKPS25\]
    /// Fig. 18, without the bit-dropping of Fig. 25).
    ///
    /// `fresh` is a [`KeyMode::Fresh`] key pair generated for this message, and its
    /// role is the sender's. The fresh secret is consumed and only its ratcheted form is
    /// returned, which gives forward secrecy for this step.
    pub fn encapsulate(
        &self,
        params: &PublicParameters<P>,
        peer_public_key: &RatchetPublicKey<P>,
        fresh: RatchetKeyPair<P>,
        mut rng: impl CryptoRng,
    ) -> Encapsulation<P> {
        let RatchetKeyPair {
            public_key,
            secret_key,
        } = fresh;
        // Fig. 18 REnc l.1: (u_P, s_P) := dk_P
        let role = secret_key.role();
        let s = secret_key.matrix();
        let peer = self.unpack(peer_public_key.as_ref(), P::N_X_N_BAR);

        // Fig. 18 REnc l.2: seed ←$ {0,1}^λ
        let mut seed = Zeroizing::new(vec![0u8; P::SHARED_SECRET_LENGTH]);
        rng.fill_bytes(&mut seed);
        // Fig. 18 REnc l.4: (K, s, e) := H(u_P, seed)
        let (shared_secret, se_hash) = Self::ratchet_hash(params, role, public_key.as_ref(), &seed);

        // Fig. 18 REnc l.6: v := ek_P̄ᵀ·s_P + ẽ_P + m, here V := S_Pᵀ·U_P̄ + Ẽ + M
        let mut v = Zeroizing::new(mul_rows(&s, &peer, Self::N));
        // Fig. 18 REnc l.5: ẽ_P ←$ χ̃
        add_into(&mut v, &Self::sample_hint(&mut rng));
        // Fig. 18 REnc l.3: m := Encode(seed)
        add_into(&mut v, &Self::encode(&seed));
        // Fig. 18 REnc l.7: ct := v (packed at log q bits per entry, no bit-dropping)
        let mut ciphertext = RatchetCiphertext(vec![0u8; P::CIPHERTEXT_LENGTH], PhantomData);
        Self::base().pack(&v, &mut ciphertext.0);

        // Fig. 18 REnc l.8: d̂k_P := s_P + s, "update and erase dk_P". s_P is overwritten
        // in place, and both its buffer and the consumed `secret_key` zeroize on drop.
        let mut s_hat = s;
        add_into(&mut s_hat, &se_hash[..P::N_X_N_BAR]);

        // Fig. 18 REnc l.9: return (ct, K, d̂k_P), plus u_P which the CKA sends with ct
        // (Fig. 14, CKA-Send-A l.6: ρ := (t_A, ek_A, ct_B)).
        Encapsulation {
            message: RatchetMessage {
                public_key,
                ciphertext,
            },
            shared_secret,
            secret_key: RatchetSecretKey::from_matrix(role, &s_hat),
        }
    }

    // ---- [DJKPS25] Fig. 18, RDec-P(d̂k_P, ct_P, ek_P̄) ----------------------------------
    //   Paper step                                 Code
    //   1: m := ct_P − ek_P̄ᵀ·d̂k_P ∈ R_q           → `mul_rows(&sender, &s_hat, N)` then
    //                                                 `wrapping_sub` into `w`
    //   2: seed := Decode(m)                       → `Self::decode(&w)`
    //   3: (K, s, e) := H(ek_P̄, seed)              → `Self::ratchet_hash(..)`
    //      // Update ek_P̄
    //   4: if P = A then                           → `match role` in `add_product`, called
    //                                                 with `sender_role = role.peer()`
    //   5:   êk_B := ek_B + Dᵀ·s + e               → `add_into(e)`, then `add_product` (B arm)
    //   6: else // P = B                           → same `match`
    //   7:   êk_A := ek_A + D·s + e                → `add_into(e)`, then `add_product` (A arm)
    //   8: return (K, êk_P̄)                        → `Decapsulation { .. }`
    //
    // Correctness, [DJKPS25] Lemma 6.1 and its proof, for P = A receiving from B. With
    // ŝ_A, ê_A ← χ̂ (A's updated key) and s_B, e_B, ẽ_B ← χ × χ × χ̃ (B's fresh key):
    //
    //   ct_A − ek_Bᵀ·d̂k_A = (D·ŝ_A + ê_A)ᵀ·s_B + ẽ_B + m − (Dᵀ·s_B + e_B)ᵀ·ŝ_A
    //                     = m + ê_Aᵀ·s_B − e_Bᵀ·ŝ_A + ẽ_B
    //                     = m + z
    //
    // "If each coefficient of z ∈ R_q is smaller than q/4 (i.e., ‖z‖∞ ≤ q/4), Decode will
    // correctly decode to m as desired." With B bits per entry the bound becomes
    // q/2^(B+1). Each entry of z is a sum of 2n independent χ·χ̂ products plus one χ̃
    // draw, which is the model `tests::log2_failure_bound` evaluates exactly.
    //
    // Updated-key consistency ("correctness of update key distribution", Definition 5.3):
    // l.5/l.7 add D(ᵀ)·s + e to the sender's public key, and the sender's REnc l.8 adds s
    // to its secret, so the pair stays an LWE pair with secret s_P + s ~ χ̂ and error
    // e_P + e ~ χ̂. `tests::ratcheted_keys_stay_a_valid_lwe_pair` checks this.
    // ---------------------------------------------------------------------------------

    /// Decapsulate a ratchet message and ratchet the sender's public key forward (`RDec`,
    /// \[DJKPS25\] Fig. 18).
    ///
    /// The receiver's role comes from its secret key, which is consumed: a party's ratcheted
    /// secret is used for exactly one received message.
    pub fn decapsulate(
        &self,
        params: &PublicParameters<P>,
        secret_key: RatchetSecretKey<P>,
        message: &RatchetMessage<P>,
    ) -> Decapsulation<P> {
        let role = secret_key.role();
        let s_hat = secret_key.matrix();
        let sender = self.unpack(message.public_key.as_ref(), P::N_X_N_BAR);
        let v = self.unpack(message.ciphertext.as_ref(), P::N_BAR_X_N_BAR);

        // Fig. 18 RDec l.1: m := ct_P − ek_P̄ᵀ·d̂k_P, here W := V − U_P̄ᵀ·Ŝ_P = M + Z.
        // U_P̄ᵀ·Ŝ_P together with the public V reveals the seed, so it is wiped too.
        let mask = Zeroizing::new(mul_rows(&sender, &s_hat, Self::N));
        let w = Zeroizing::new(
            v.iter()
                .zip(mask.iter())
                .map(|(v, us)| v.wrapping_sub(*us))
                .collect::<Vec<u16>>(),
        );
        // Fig. 18 RDec l.2: seed := Decode(m)
        let seed = Self::decode(&w);
        // Fig. 18 RDec l.3: (K, s, e) := H(ek_P̄, seed), the sender's key as in REnc l.4
        let sender_role = role.peer();
        let (shared_secret, se_hash) =
            Self::ratchet_hash(params, sender_role, message.public_key.as_ref(), &seed);

        // Fig. 18 RDec l.4–7: êk_P̄ := ek_P̄ + D·s + e (sender A)
        //                    or ek_P̄ + Dᵀ·s + e (sender B)
        let (s, e) = se_hash.split_at(P::N_X_N_BAR);
        let mut updated = sender;
        add_into(&mut updated, e);
        self.add_product(params, sender_role, s, &mut updated);

        // Fig. 18 RDec l.8: return (K, êk_P̄). The receiver's d̂k_P was consumed and
        // zeroizes on drop, as the CKA requires: Fig. 14, CKA-Rec-B l.7 stores
        // (t_B, K, êk_A, par) and no secret key.
        Decapsulation {
            shared_secret,
            peer_public_key: self.pack_public_key(&updated),
        }
    }

    // ---- [DJKPS25] Section 6.1, the function H ---------------------------------------
    // "H is a function which on input (u, seed) ∈ R_q^k × {0,1}^λ, outputs a tuple
    // (K, s, e) distributed over {0,1}^λ × χ × χ. This function is modeled as a random
    // oracle in the security proof. In practice, H can output randomness used to sample
    // from the target distributions."
    //
    // Port: SHAKE (FrodoKEM's SHAKE-128 or SHAKE-256 for the set) absorbs a domain tag,
    // the sender's role, the D seed, the set's shape (n, n̄, B), then u and seed. The
    // first λ/8 output bytes are K. The next 4·n·n̄ bytes feed FrodoKEM's CDF sampler
    // ([FrodoKEM] Algorithm 5) to give S, E ∈ χ^{n×n̄}. The extra inputs beyond (u, seed)
    // are domain separation only; the proof treats H as a random oracle either way.
    // ---------------------------------------------------------------------------------

    /// `H(D seed, parameter set, role, U, seed) → (K, S, E)`, with `S` and `E` sampled
    /// from `χ`. Every input has a fixed length, so the concatenation is unambiguous.
    fn ratchet_hash(
        params: &PublicParameters<P>,
        sender: Role,
        sender_public_key: &[u8],
        seed: &[u8],
    ) -> (RatchetSharedSecret<P>, Zeroizing<Vec<u16>>) {
        let mut shake = <P::Frodo as Params>::Shake::default();
        shake.update(&[HASH_DOMAIN, sender.tag()]);
        shake.update(params.as_ref());
        shake.update(&(Self::N as u16).to_le_bytes());
        shake.update(&[P::N_BAR as u8, P::EXTRACTED_BITS as u8]);
        shake.update(sender_public_key);
        shake.update(seed);
        let mut out = Zeroizing::new(vec![0u8; P::SHARED_SECRET_LENGTH + 4 * P::N_X_N_BAR]);
        shake.finalize_xof_into(&mut out);

        let (key, randomness) = out.split_at(P::SHARED_SECRET_LENGTH);
        let mut se = le_u16s(randomness);
        Self::base().sample(&mut se);
        (RatchetSharedSecret(key.to_vec(), PhantomData), se)
    }

    /// Sample `count` entries from `χ`.
    fn sample_chi(rng: &mut impl CryptoRng, count: usize) -> Zeroizing<Vec<u16>> {
        let mut bytes = Zeroizing::new(vec![0u8; 2 * count]);
        rng.fill_bytes(&mut bytes);
        let mut out = le_u16s(&bytes);
        Self::base().sample(&mut out);
        out
    }

    // ---- [DJKPS25] Section 6.4.4, error distributions --------------------------------
    // "χ̃ = SU(u, T) is the sum of T uniformly random variates over
    // {−2^(u−1), ..., 2^(u−1) − 1}, that is SU(u, T) = [T]·U({−2^(u−1), ..., 2^(u−1) − 1}).
    // This distribution is used in Raccoon [dPEK+23]."
    // "These distributions were chosen because they are easy to implement in a
    // constant-time manner, unlike Gaussian distributions."
    //
    // Port: each uniform term is the low u bits of a fresh u16 minus 2^(u−1); T terms are
    // summed with wrapping arithmetic. Variance is T·(4^u − 1)/12. The paper's χ = CBD(η)
    // is replaced by FrodoKEM's own CDF-sampled χ.
    // ---------------------------------------------------------------------------------

    /// Sample the `n̄ × n̄` hint noise `Ẽ` from `SU(u, T)` (\[DJKPS25\] Section 6.4.4).
    fn sample_hint(rng: &mut impl CryptoRng) -> Zeroizing<Vec<u16>> {
        let mut raw = Zeroizing::new(vec![0u8; 2 * P::N_BAR_X_N_BAR * P::HINT_TERMS]);
        rng.fill_bytes(&mut raw);
        let mask = (1u16 << P::HINT_UNIFORM_BITS) - 1;
        let half = 1u16 << (P::HINT_UNIFORM_BITS - 1);
        Zeroizing::new(
            le_u16s(&raw)
                .chunks_exact(P::HINT_TERMS)
                .map(|terms| {
                    terms.iter().fold(0u16, |acc, r| {
                        acc.wrapping_add((r & mask).wrapping_sub(half))
                    })
                })
                .collect(),
        )
    }

    // ---- [DJKPS25] Section 6.1, Encode and Decode -------------------------------------
    // "Let Encode : {0,1}^λ → R_q be a function that maps seed ∈ {0,1}^λ ⊂ R_q to
    // ⌊q/2⌉·seed, where seed is viewed as a degree λ − 1 polynomial in R_q with binary
    // coefficients. Let Decode : R_q → {0,1}^λ be a function that maps each coefficient
    // w ∈ R_q to 0 (resp. 1) if it is close to 0 (resp. ⌊q/2⌉) in absolute value."
    //
    // Port: FrodoKEM-style multi-bit encoding ([FrodoKEM] Algorithms 1 and 2). Seed bit i
    // (little-endian within bytes) is bit (i mod B) of entry ⌊i/B⌋, and each entry is
    // value·q/2^B. Decode rounds to the nearest multiple of q/2^B, so it is correct iff
    // the noise lies in [−q/2^(B+1), q/2^(B+1)). For B = 1 this is the paper's map. The
    // last message entry may carry fewer than B bits (1344: 256 = 85·3 + 1), and entries
    // past ⌈λ/B⌉ carry 0.
    // ---------------------------------------------------------------------------------

    /// Spread the `λ` seed bits over the first entries of an `n̄ × n̄` matrix.
    fn encode(seed: &[u8]) -> Zeroizing<Vec<u16>> {
        let mut out = Zeroizing::new(vec![0u16; P::N_BAR_X_N_BAR]);
        for (j, entry) in out.iter_mut().take(P::MESSAGE_ENTRIES).enumerate() {
            let value = (0..P::EXTRACTED_BITS)
                .map(|b| (j * P::EXTRACTED_BITS + b, b))
                .filter(|(bit, _)| *bit < P::SECURITY_BITS)
                .fold(0u16, |acc, (bit, b)| {
                    acc | (u16::from((seed[bit / 8] >> (bit % 8)) & 1) << b)
                });
            *entry = value << Self::SHIFT;
        }
        out
    }

    /// Round each message entry to the nearest multiple of `q / 2^B` and read the bits.
    fn decode(input: &[u16]) -> Zeroizing<Vec<u8>> {
        let q_mask = <P::Frodo as Params>::Q_MASK;
        let bits_mask = (1u16 << P::EXTRACTED_BITS) - 1;
        let round = 1u16 << (Self::SHIFT - 1);
        let mut seed = Zeroizing::new(vec![0u8; P::SHARED_SECRET_LENGTH]);
        for (j, w) in input.iter().take(P::MESSAGE_ENTRIES).enumerate() {
            let value = ((w & q_mask).wrapping_add(round) >> Self::SHIFT) & bits_mask;
            for b in 0..P::EXTRACTED_BITS {
                let bit = j * P::EXTRACTED_BITS + b;
                if bit < P::SECURITY_BITS {
                    seed[bit / 8] |= (((value >> b) & 1) as u8) << (bit % 8);
                }
            }
        }
        seed
    }

    // Implements Fig. 18 RKeyGen l.5–8 (u := D·s + e or Dᵀ·s + e) via `add_product`, which
    // `decapsulate` also calls directly for the update offsets of RDec l.5 and l.7.
    // Column k of S is row k of the stored Sᵀ, so the initiator's entry
    // (D·S)[i][k] = ⟨row i of D, row k of Sᵀ⟩, and the responder's row k of
    // (DᵀS)ᵀ = Σ_i Sᵀ[k][i]·(row i of D).

    /// The public matrix for `role`, stored transposed as `n̄` rows of length `n`.
    ///
    /// The initiator computes `D·S + E` and the responder `Dᵀ·S + E`. Rows of `D` are
    /// streamed from the seed so the `n × n` matrix is never materialized.
    fn public_matrix(
        &self,
        params: &PublicParameters<P>,
        role: Role,
        s: &[u16],
        e: &[u16],
    ) -> Vec<u16> {
        let mut out = e.to_vec();
        self.add_product(params, role, s, &mut out);
        out
    }

    /// `out += D·S` (initiator) or `out += Dᵀ·S` (responder), all stored transposed.
    ///
    /// Secrets are processed four at a time so each streamed row of `D` is read once per
    /// group instead of once per secret, with a one-at-a-time tail for `n̄ mod 4`.
    fn add_product(&self, params: &PublicParameters<P>, role: Role, s: &[u16], out: &mut [u16]) {
        let n = Self::N;
        let blocked = (P::N_BAR / 4) * 4 * n;
        let (s_blocks, s_tail) = s.split_at(blocked);
        Self::base().expand_a_rows(params.as_ref(), n, &mut |first_row, rows| {
            let (out_blocks, out_tail) = out.split_at_mut(blocked);
            for (r, d_row) in rows.chunks_exact(n).enumerate() {
                let i = first_row + r;
                match role {
                    // Fig. 18 RKeyGen l.6 / RDec l.7: (D·s_k)[i] = ⟨D_i, s_k⟩
                    Role::Initiator => {
                        for (s4, o4) in s_blocks
                            .chunks_exact(4 * n)
                            .zip(out_blocks.chunks_exact_mut(4 * n))
                        {
                            let sums = dot4(d_row, s4, n);
                            for (o_k, sum) in o4.chunks_exact_mut(n).zip(sums) {
                                o_k[i] = o_k[i].wrapping_add(sum);
                            }
                        }
                        for (s_k, o_k) in s_tail.chunks_exact(n).zip(out_tail.chunks_exact_mut(n)) {
                            o_k[i] = o_k[i].wrapping_add(dot(d_row, s_k));
                        }
                    }
                    // Fig. 18 RKeyGen l.8 / RDec l.5: Dᵀ·s_k = Σ_i s_k[i]·D_i
                    Role::Responder => {
                        for (s4, o4) in s_blocks
                            .chunks_exact(4 * n)
                            .zip(out_blocks.chunks_exact_mut(4 * n))
                        {
                            let c = [s4[i], s4[n + i], s4[2 * n + i], s4[3 * n + i]];
                            axpy4(d_row, c, o4, n);
                        }
                        for (s_k, o_k) in s_tail.chunks_exact(n).zip(out_tail.chunks_exact_mut(n)) {
                            let c = s_k[i];
                            for (o, d) in o_k.iter_mut().zip(d_row) {
                                *o = o.wrapping_add(d.wrapping_mul(c));
                            }
                        }
                    }
                }
            }
        });
    }

    fn pack_public_key(&self, matrix: &[u16]) -> RatchetPublicKey<P> {
        let mut out = RatchetPublicKey(vec![0u8; P::PUBLIC_KEY_LENGTH], PhantomData);
        Self::base().pack(matrix, &mut out.0);
        out
    }

    fn unpack(&self, bytes: &[u8], entries: usize) -> Vec<u16> {
        let mut out = vec![0u16; entries];
        Self::base().unpack(bytes, &mut out);
        out
    }
}

/// `out[k][l] = ⟨a_k, b_l⟩` for row-major matrices with rows of length `n`.
///
/// The output is allocated once at its final size, so no secret-bearing partial buffer
/// is ever freed by a reallocation.
fn mul_rows(a: &[u16], b: &[u16], n: usize) -> Vec<u16> {
    let mut out = Vec::with_capacity((a.len() / n) * (b.len() / n));
    out.extend(
        a.chunks_exact(n)
            .flat_map(|a_k| b.chunks_exact(n).map(move |b_l| dot(a_k, b_l))),
    );
    out
}

/// Four dot products `⟨d, s_k⟩` for the four length-`n` rows of `s`, in one pass over `d`.
fn dot4(d: &[u16], s: &[u16], n: usize) -> [u16; 4] {
    let (s0, rest) = s.split_at(n);
    let (s1, rest) = rest.split_at(n);
    let (s2, s3) = rest.split_at(n);
    // Four scalar accumulators, not an array fold: LLVM keeps these in separate vector
    // registers, while folding an array state defeated vectorization (13x slower).
    let (mut a0, mut a1, mut a2, mut a3) = (0u16, 0u16, 0u16, 0u16);
    for ((((d, x0), x1), x2), x3) in d.iter().zip(s0).zip(s1).zip(s2).zip(s3) {
        a0 = a0.wrapping_add(d.wrapping_mul(*x0));
        a1 = a1.wrapping_add(d.wrapping_mul(*x1));
        a2 = a2.wrapping_add(d.wrapping_mul(*x2));
        a3 = a3.wrapping_add(d.wrapping_mul(*x3));
    }
    [a0, a1, a2, a3]
}

/// `o_k += c[k]·d` for the four length-`n` rows of `out`, in one pass over `d`.
fn axpy4(d: &[u16], c: [u16; 4], out: &mut [u16], n: usize) {
    let (o0, rest) = out.split_at_mut(n);
    let (o1, rest) = rest.split_at_mut(n);
    let (o2, o3) = rest.split_at_mut(n);
    for ((((d, y0), y1), y2), y3) in d
        .iter()
        .zip(o0.iter_mut())
        .zip(o1.iter_mut())
        .zip(o2.iter_mut())
        .zip(o3.iter_mut())
    {
        *y0 = y0.wrapping_add(d.wrapping_mul(c[0]));
        *y1 = y1.wrapping_add(d.wrapping_mul(c[1]));
        *y2 = y2.wrapping_add(d.wrapping_mul(c[2]));
        *y3 = y3.wrapping_add(d.wrapping_mul(c[3]));
    }
}

fn dot(a: &[u16], b: &[u16]) -> u16 {
    a.iter()
        .zip(b)
        .fold(0u16, |acc, (x, y)| acc.wrapping_add(x.wrapping_mul(*y)))
}

fn add_into(out: &mut [u16], rhs: &[u16]) {
    out.iter_mut()
        .zip(rhs)
        .for_each(|(o, r)| *o = o.wrapping_add(*r));
}

fn le_u16s(bytes: &[u8]) -> Zeroizing<Vec<u16>> {
    Zeroizing::new(
        bytes
            .as_chunks::<2>()
            .0
            .iter()
            .map(|b| u16::from_le_bytes(*b))
            .collect(),
    )
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use rand_core::{Rng, SeedableRng};
    use rstest::*;
    use std::collections::BTreeMap;

    type Pmf = BTreeMap<i64, f64>;

    fn rng() -> rand_chacha::ChaCha8Rng {
        rand_chacha::ChaCha8Rng::from_seed([9u8; 32])
    }

    fn centered<P: KatanaParams>(x: u16) -> i64 {
        let q = 1i64 << <P::Frodo as Params>::LOG_Q;
        let x = i64::from(x) & (q - 1);
        if x >= q / 2 { x - q } else { x }
    }

    // ---- [DJKPS25] Section 5.2, Fig. 14: a generic CKA from a ratcheting KEM --------
    // This test runs the CKA with A and B alternating and checks both sides output the
    // same K every epoch (Definition 5.3, correctness with updated keys). Fig. 13 shows
    // the first two messages of the same flow.
    //
    //   Paper step                                   Code in this test
    //   CKA-Init-KeyGen(1^λ)
    //     1: par ←$ RSetup(1^λ)                      → `generate_public_parameters`
    //     2: (êk_B, d̂k_B) ←$ RKeyGen-B(par, updated) → `generate_keypair(.., Responder,
    //                                                   KeyMode::Updated, ..)` as `setup`
    //     3: return IK := (êk_B, d̂k_B, par)          → `setup` and `params`
    //   CKA-Init-A(IK) / CKA-Init-B(IK)
    //     1: parse IK                                → (local variables)
    //     2: t_P := 0                                → not modelled; `sender` alternates
    //     3: st_A := (t_A, K, êk_B, par)             → `peer_key_of[0] = Some(setup.public_key)`
    //        st_B := (t_B, d̂k_B, K, par)            → `secret_of[1] = Some(setup.secret_key)`
    //     4: return st_P                             → (state lives in the two arrays)
    //   CKA-Send-A(st_A)                 (CKA-Send-B is the same with roles swapped)
    //     1: parse (t_A, ·, êk_B, par) ← st_A        → `peer_key_of[s].take()`
    //     2: req t_A is even                         → not modelled; loop alternates
    //     3: t_A += 1                                → not modelled
    //     4: (ek_A, dk_A) ←$ RKeyGen-A(par)          → `generate_keypair(.., KeyMode::Fresh, ..)`
    //     5: (ct_B, K, d̂k_A) ←$ REnc-A(êk_B, dk_A)   → `encapsulate`
    //     6: ρ := (t_A, ek_A, ct_B)                  → `sent.message` (no epoch counter)
    //     7: st_A := (t_A, d̂k_A, K, par)             → `secret_of[s] = Some(sent.secret_key)`
    //     8: return (K, ρ, st_A)                     → `sent`
    //   CKA-Rec-B(st_B, ρ)               (CKA-Rec-A is the same with roles swapped)
    //     1: parse (t_B, d̂k_B, ·, par) ← st_B        → `secret_of[r].take()`
    //     2: req t_B is even                         → not modelled
    //     3: parse (t_A, ek_A, ct_B) ← ρ             → `&sent.message`
    //     4: req t_A = t_B + 1                       → not modelled
    //     5: t_B += 1                                → not modelled
    //     6: (K, êk_A) ←$ RDec-B(d̂k_B, ct_B, ek_A)   → `decapsulate`
    //     7: st_B := (t_B, K, êk_A, par)             → `peer_key_of[r] = Some(..peer_public_key)`
    //     8: return (K, st_B)                        → `received`
    //
    // The epoch counters only enforce message ordering, which the RKEM itself does not
    // depend on; a real CKA built on this module must add them.
    // ---------------------------------------------------------------------------------
    #[rstest]
    #[case::aes640(Katana640Aes::default())]
    #[case::shake640(Katana640Shake::default())]
    #[case::aes976(Katana976Aes::default())]
    #[case::shake976(Katana976Shake::default())]
    #[case::aes1344(Katana1344Aes::default())]
    #[case::shake1344(Katana1344Shake::default())]
    fn ratchet_agrees_over_alternating_epochs<P: KatanaParams, E: Expanded>(
        #[case] katana: Katana<P, E>,
    ) {
        let mut rng = rng();
        // Fig. 14 CKA-Init-KeyGen l.1: par ←$ RSetup(1^λ)
        let params = katana.generate_public_parameters(&mut rng);
        // Fig. 14 CKA-Init-KeyGen l.2: (êk_B, d̂k_B) ←$ RKeyGen-B(par, updated)
        let setup = katana.generate_keypair(&params, Role::Responder, KeyMode::Updated, &mut rng);

        // Fig. 14 CKA-Init-A/B l.3: st_A holds êk_B, st_B holds d̂k_B.
        // Indexed by role: 0 = initiator, 1 = responder. Each slot holds that party's
        // view of its peer's key, and that party's own secret.
        let mut peer_key_of = [Some(setup.public_key), None];
        let mut secret_of = [None, Some(setup.secret_key)];
        let mut sender = Role::Initiator;
        let mut keys = Vec::new();

        for _ in 0..6 {
            let (s, r) = match sender {
                Role::Initiator => (0, 1),
                Role::Responder => (1, 0),
            };
            // Fig. 14 CKA-Send l.4: (ek_P, dk_P) ←$ RKeyGen-P(par)
            let fresh = katana.generate_keypair(&params, sender, KeyMode::Fresh, &mut rng);
            // Fig. 14 CKA-Send l.1: parse êk_P̄ from st_P
            let peer = peer_key_of[s].take().unwrap();
            // Fig. 14 CKA-Send l.5–6: (ct_P̄, K, d̂k_P) ←$ REnc-P(êk_P̄, dk_P); ρ := (ek_P, ct_P̄)
            let sent = katana.encapsulate(&params, &peer, fresh, &mut rng);
            // Fig. 14 CKA-Rec l.1, l.3, l.6: (K, êk_P) ←$ RDec-P̄(d̂k_P̄, ct_P̄, ek_P)
            let received = katana.decapsulate(&params, secret_of[r].take().unwrap(), &sent.message);
            // Definition 5.3: both sides output the same K
            assert_eq!(sent.shared_secret, received.shared_secret);
            keys.push(sent.shared_secret);

            // Fig. 14 CKA-Send l.7: st_P := (t_P, d̂k_P, K, par)
            secret_of[s] = Some(sent.secret_key);
            // Fig. 14 CKA-Rec l.7: st_P̄ := (t_P̄, K, êk_P, par)
            peer_key_of[r] = Some(received.peer_public_key);
            sender = sender.peer();
        }

        // Every epoch derives a distinct key.
        for (i, a) in keys.iter().enumerate() {
            assert!(keys[i + 1..].iter().all(|b| a != b));
        }
    }

    // Fig. 18 RKeyGen l.6 and l.8 against a naive product over the fully expanded D.
    // Covers the four-at-a-time kernels (n̄ = 12, 10) and the tail path (n̄ = 10).
    #[rstest]
    #[case::shake640(Katana640Shake::default())]
    #[case::aes976(Katana976Aes::default())]
    fn public_matrix_matches_naive_product<P: KatanaParams, E: Expanded>(
        #[case] katana: Katana<P, E>,
    ) {
        let n = <P::Frodo as Params>::N;
        let mut rng = rng();
        let params = katana.generate_public_parameters(&mut rng);
        let se = Katana::<P, E>::sample_chi(&mut rng, 2 * P::N_X_N_BAR);
        let (s, e) = se.split_at(P::N_X_N_BAR);
        let mut d = vec![0u16; n * n];
        Katana::<P, E>::base().expand_a(params.as_ref(), &mut d);

        for role in [Role::Initiator, Role::Responder] {
            let fast = katana.public_matrix(&params, role, s, e);
            for k in 0..P::N_BAR {
                for i in 0..n {
                    // Stored transposed: entry [k][i] is (D·S)[i][k] or (Dᵀ·S)[i][k].
                    let naive = (0..n).fold(e[k * n + i], |acc, j| {
                        let d_ij = match role {
                            Role::Initiator => d[i * n + j],
                            Role::Responder => d[j * n + i],
                        };
                        acc.wrapping_add(d_ij.wrapping_mul(s[k * n + j]))
                    });
                    assert_eq!(fast[k * n + i], naive, "{role:?} k={k} i={i}");
                }
            }
        }
    }

    #[rstest]
    #[case::shake640(Katana640Shake::default())]
    #[case::shake976(Katana976Shake::default())]
    #[case::shake1344(Katana1344Shake::default())]
    fn ratcheted_keys_stay_a_valid_lwe_pair<P: KatanaParams, E: Expanded>(
        #[case] katana: Katana<P, E>,
    ) {
        let mut rng = rng();
        let params = katana.generate_public_parameters(&mut rng);
        let setup = katana.generate_keypair(&params, Role::Responder, KeyMode::Updated, &mut rng);
        let fresh = katana.generate_keypair(&params, Role::Initiator, KeyMode::Fresh, &mut rng);
        let sent = katana.encapsulate(&params, &setup.public_key, fresh, &mut rng);
        let received = katana.decapsulate(&params, setup.secret_key, &sent.message);

        // The receiver's updated view of the sender's key minus D·Ŝ (Ŝ is the sender's
        // updated secret) must be the small error E + E_h, bounded by twice the
        // support of χ.
        let zeros = vec![0u16; P::N_X_N_BAR];
        let d_s = katana.public_matrix(&params, Role::Initiator, &sent.secret_key.matrix(), &zeros);
        let updated = katana.unpack(received.peer_public_key.as_ref(), P::N_X_N_BAR);
        let bound = 2 * (<P::Frodo as Params>::CDF_TABLE.len() as i64 - 1);
        assert!(
            updated
                .iter()
                .zip(&d_s)
                .all(|(u, ds)| centered::<P>(u.wrapping_sub(*ds)).abs() <= bound)
        );
    }

    #[rstest]
    #[case::shake640(Katana640Shake::default())]
    #[case::shake976(Katana976Shake::default())]
    #[case::shake1344(Katana1344Shake::default())]
    fn tampering_or_wrong_secret_changes_the_key<P: KatanaParams, E: Expanded>(
        #[case] katana: Katana<P, E>,
    ) {
        let mut rng = rng();
        let params = katana.generate_public_parameters(&mut rng);
        let setup = katana.generate_keypair(&params, Role::Responder, KeyMode::Updated, &mut rng);
        let other = katana.generate_keypair(&params, Role::Responder, KeyMode::Updated, &mut rng);
        let fresh = katana.generate_keypair(&params, Role::Initiator, KeyMode::Fresh, &mut rng);
        let sent = katana.encapsulate(&params, &setup.public_key, fresh, &mut rng);

        let wrong = katana.decapsulate(&params, other.secret_key, &sent.message);
        assert_ne!(sent.shared_secret, wrong.shared_secret);

        // Flipping the top bit of the first entry of V flips a message bit.
        let mut tampered = sent.message.clone();
        tampered.ciphertext.0[0] ^= 0x80;
        let flipped = katana.decapsulate(&params, setup.secret_key, &tampered);
        assert_ne!(sent.shared_secret, flipped.shared_secret);
    }

    fn encode_decode_tolerates_noise_below_threshold<P: KatanaParams, E: Expanded>() {
        let mut rng = rng();
        let t = 1u16 << (Katana::<P, E>::SHIFT - 1);
        for noise in [0u16, t - 1, t.wrapping_neg()] {
            let mut seed = vec![0u8; P::SHARED_SECRET_LENGTH];
            rng.fill_bytes(&mut seed);
            let mut w = Katana::<P, E>::encode(&seed);
            w.iter_mut().for_each(|x| *x = x.wrapping_add(noise));
            assert_eq!(*Katana::<P, E>::decode(&w), seed);
        }
        // Noise at the threshold flips every bit.
        let seed = vec![0u8; P::SHARED_SECRET_LENGTH];
        let mut w = Katana::<P, E>::encode(&seed);
        w.iter_mut().for_each(|x| *x = x.wrapping_add(t));
        assert_ne!(*Katana::<P, E>::decode(&w), seed);
    }

    #[test]
    fn encode_decode_round_trips() {
        encode_decode_tolerates_noise_below_threshold::<Katana640Params, FrodoShake<Frodo640>>();
        encode_decode_tolerates_noise_below_threshold::<Katana976Params, FrodoShake<Frodo976>>();
        encode_decode_tolerates_noise_below_threshold::<Katana1344Params, FrodoShake<Frodo1344>>();
    }

    /// The exact distribution of `χ`, read off the real sampler over every input.
    fn chi_pmf<P: KatanaParams>() -> Pmf {
        let mut inputs: Vec<u16> = (0..=u16::MAX).collect();
        FrodoCdfSample::<P::Frodo>::default().sample(&mut inputs);
        let mut pmf = Pmf::new();
        for x in inputs {
            *pmf.entry(i64::from(x as i16)).or_default() += 1.0 / 65536.0;
        }
        pmf
    }

    fn combine(a: &Pmf, b: &Pmf, op: fn(i64, i64) -> i64) -> Pmf {
        let mut out = Pmf::new();
        for (x, p) in a {
            for (y, q) in b {
                *out.entry(op(*x, *y)).or_default() += p * q;
            }
        }
        out
    }

    fn variance(pmf: &Pmf) -> f64 {
        let mean: f64 = pmf.iter().map(|(x, p)| *x as f64 * p).sum();
        pmf.iter()
            .map(|(x, p)| (*x as f64 - mean).powi(2) * p)
            .sum()
    }

    fn log_mgf(pmf: &Pmf, lambda: f64) -> f64 {
        let max = pmf
            .keys()
            .map(|x| lambda * *x as f64)
            .fold(f64::NEG_INFINITY, f64::max);
        let sum: f64 = pmf
            .iter()
            .map(|(x, p)| p * (lambda * *x as f64 - max).exp())
            .sum();
        max + sum.ln()
    }

    fn hint_pmf<P: KatanaParams>() -> Pmf {
        let half = 1i64 << (P::HINT_UNIFORM_BITS - 1);
        let uniform: Pmf = (-half..half)
            .map(|x| (x, 1.0 / (2 * half) as f64))
            .collect();
        (0..P::HINT_TERMS).fold(Pmf::from([(0, 1.0)]), |acc, _| {
            combine(&acc, &uniform, |x, y| x + y)
        })
    }

    // ---- [DJKPS25] Lemma 6.1 (Correctness) and requirement (R1) ------------------------
    // "Our RKEM Katana is correct assuming
    //    Pr[ ‖ŝᵀ·e − êᵀ·s + ẽ‖∞ ≤ q/4 ] ≥ 1 − negl(λ),
    //  where the probability is taken over the randomness to sample (s, e) ←$ χ × χ,
    //  (ŝ, ê) ←$ χ̂ × χ̂, and ẽ ←$ χ̃."
    //
    // Section 6.4.1 evaluates this with a Sage script over the exact distribution and a
    // union bound. This test does the same job with a rigorous Chernoff bound instead:
    //
    //   P(Z ≥ t) ≤ min_{λ>0} exp(log E[e^{λZ}] − λt),
    //   log E[e^{λZ}] = 2n·log E[e^{λ·XY}] + log E[e^{λ·Ẽ}],  X ~ χ, Y ~ χ̂, Ẽ ~ χ̃,
    //
    // using the exact pmf of FrodoKEM's sampler (all 2^16 inputs enumerated), both tails
    // (χ̃ is not symmetric), t = q/2^(B+1) for B bits per entry, and a union bound over the
    // ⌈λ/B⌉ message entries. The terms of one entry are independent because each entry
    // pairs 4n distinct secret coordinates.
    // -------------------------------------------------------------------------------------

    /// log2 of a Chernoff bound on `P(|z| ≥ q / 2^(B+1))` for one entry of the
    /// decryption noise `z = Σ_{2n} χ·χ̂ + χ̃`, union-bounded over the message entries.
    fn log2_failure_bound<P: KatanaParams>() -> f64 {
        let chi = chi_pmf::<P>();
        let chi_hat = combine(&chi, &chi, |x, y| x + y);
        let product = combine(&chi, &chi_hat, |x, y| x * y);
        let hint = hint_pmf::<P>();
        let n = <P::Frodo as Params>::N as f64;
        let t = (1u64 << (<P::Frodo as Params>::LOG_Q - P::EXTRACTED_BITS - 1)) as f64;

        let tail = |sign: f64| {
            let f =
                |l: f64| 2.0 * n * log_mgf(&product, sign * l) + log_mgf(&hint, sign * l) - l * t;
            let (mut lo, mut hi) = (0.0, 1.0);
            for _ in 0..200 {
                let (a, b) = (lo + (hi - lo) / 3.0, hi - (hi - lo) / 3.0);
                if f(a) < f(b) { hi = b } else { lo = a }
            }
            f((lo + hi) / 2.0)
        };
        let per_entry = tail(1.0).exp() + tail(-1.0).exp();
        (per_entry * P::MESSAGE_ENTRIES as f64).log2()
    }

    #[test]
    fn decryption_failure_below_two_to_minus_lambda() {
        fn check<P: KatanaParams>() {
            let bound = log2_failure_bound::<P>();
            assert!(
                bound <= -(P::SECURITY_BITS as f64),
                "{:?}: 2^{bound}",
                P::default()
            );
        }
        check::<Katana640Params>();
        check::<Katana976Params>();
        check::<Katana1344Params>();
    }

    #[test]
    fn frodo_width_eight_would_fail_correctness() {
        // Documents why n̄ is widened: FrodoKEM-640's own n̄ = 8, B = 2. FrodoKEM's noise
        // is Σ_{2n} χ·χ, but Katana's is Σ_{2n} χ·χ̂ + χ̃ because the receiver's key is
        // always an updated (χ̂) key (Lemma 6.1). That doubles the product variance, and
        // at q/8 the bound is only around 2^-32, far from (R1)'s 2^-128.
        #[derive(Copy, Clone, Default, Debug)]
        struct Narrow;
        impl KatanaParams for Narrow {
            type Frodo = Frodo640;
            const N_BAR: usize = 8;
            const EXTRACTED_BITS: usize = 2;
            const HINT_UNIFORM_BITS: usize = 9;
            const HINT_TERMS: usize = 9;
        }
        assert!(log2_failure_bound::<Narrow>() > -64.0);
    }

    // ---- [DJKPS25] Definition 2.2, Theorem 2.3, Eq. (7)–(9) and requirement (R4) ------
    // Definition 2.2 (hint-MLWE): distinguish (D, D·s + e, M, h) from (D, b, M, h), where
    // the hint is h = M·[s; e] + z with z ←$ χ̃.
    //
    // Theorem 2.3: with χ = D_σ₁, χ̃ = D_σ₂ and s₁(MMᵀ) ≤ B except with negligible
    // probability, hint-MLWE is as hard as MLWE with D_σ, where
    //    1/σ² = 2·(1/σ₁² + B/σ₂²).
    //
    // Section 6.4.3, Eq. (7), for ratchet simulatability (F_sim outputs M = [ŝᵀ | êᵀ]):
    //    1/σ₀² = 1/σ² + s₁(M)²/σ̃²      (after Heuristics 1 and 2)
    // The paper then applies Heuristic 3 (average case, s₁(M)² ≈ n·σ̂²) to reach Eq. (9),
    // and picks σ̃ so that σ₀ = σ/√2.
    //
    // This port skips Heuristic 3. In the matrix setting M is n̄ × 2n with entries of
    // standard deviation σ̂ = √2·σ, whose largest singular value is at most
    // σ̂·(√(2n) + √n̄) with high probability ([Ver12], Gordon's theorem, for Gaussian
    // entries). Requiring σ̃ ≥ σ·σ̂·(√(2n) + √n̄) makes s₁(M)²/σ̃² ≤ 1/σ², so σ₀ ≥ σ/√2,
    // the same target the paper uses.
    // -------------------------------------------------------------------------------------
    #[test]
    fn hint_noise_covers_worst_case_singular_value() {
        fn check<P: KatanaParams>() {
            let sigma2 = variance(&chi_pmf::<P>());
            let n = <P::Frodo as Params>::N as f64;
            let target = sigma2.sqrt()
                * (2.0 * sigma2).sqrt()
                * ((2.0 * n).sqrt() + (P::N_BAR as f64).sqrt());
            let hint = variance(&hint_pmf::<P>());
            assert!(
                hint >= target * target,
                "{:?}: {} < {target}",
                P::default(),
                hint.sqrt()
            );
        }
        check::<Katana640Params>();
        check::<Katana976Params>();
        check::<Katana1344Params>();
    }

    #[test]
    fn messages_are_smaller_than_frodo_public_key_plus_ciphertext() {
        fn check<P: KatanaParams>(expected: usize) {
            let frodo =
                <P::Frodo as Params>::PUBLIC_KEY_LENGTH + <P::Frodo as Params>::CIPHERTEXT_LENGTH;
            assert_eq!(P::MESSAGE_LENGTH, expected);
            assert!(P::MESSAGE_LENGTH < frodo);
        }
        check::<Katana640Params>(14_670);
        check::<Katana976Params>(19_720);
        check::<Katana1344Params>(27_080);
    }

    #[test]
    fn byte_types_reject_wrong_lengths() {
        type P = Katana640Params;
        assert!(RatchetPublicKey::<P>::from_slice(&[0u8; 1]).is_err());
        assert!(RatchetSecretKey::<P>::from_slice(&[0u8; 1]).is_err());
        assert!(RatchetCiphertext::<P>::from_slice(&[0u8; 1]).is_err());
        assert!(RatchetSharedSecret::<P>::from_slice(&[0u8; 1]).is_err());
        assert!(PublicParameters::<P>::from_slice(&[0u8; 1]).is_err());
        assert!(RatchetMessage::<P>::from_slice(&[0u8; 1]).is_err());
    }

    #[test]
    fn secret_keys_carry_their_role() {
        type P = Katana640Params;
        let katana = Katana640Shake::default();
        let mut rng = rng();
        let params = katana.generate_public_parameters(&mut rng);
        let peer = katana.generate_keypair(&params, Role::Responder, KeyMode::Updated, &mut rng);
        assert_eq!(peer.secret_key.role(), Role::Responder);

        let fresh = katana.generate_keypair(&params, Role::Initiator, KeyMode::Fresh, &mut rng);
        let sent = katana.encapsulate(&params, &peer.public_key, fresh, &mut rng);
        assert_eq!(sent.secret_key.role(), Role::Initiator);

        let parsed = RatchetSecretKey::<P>::from_slice(sent.secret_key.as_ref()).unwrap();
        assert_eq!(parsed.role(), Role::Initiator);

        let mut bad = sent.secret_key.as_ref().to_vec();
        bad[0] = b'C';
        assert!(matches!(
            RatchetSecretKey::<P>::from_slice(&bad),
            Err(Error::InvalidSecretKeyLength(_))
        ));
    }

    #[test]
    fn message_bytes_round_trip() {
        let katana = Katana640Shake::default();
        let mut rng = rng();
        let params = katana.generate_public_parameters(&mut rng);
        let peer = katana.generate_keypair(&params, Role::Responder, KeyMode::Updated, &mut rng);
        let fresh = katana.generate_keypair(&params, Role::Initiator, KeyMode::Fresh, &mut rng);
        let sent = katana.encapsulate(&params, &peer.public_key, fresh, &mut rng);
        let bytes = sent.message.to_bytes();
        assert_eq!(bytes.len(), Katana640Params::MESSAGE_LENGTH);
        assert_eq!(RatchetMessage::from_slice(&bytes).unwrap(), sent.message);
    }

    #[cfg(feature = "serde")]
    #[derive(Debug, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(bound = "")]
    struct Bundle<P: KatanaParams> {
        params: PublicParameters<P>,
        message: RatchetMessage<P>,
        secret_key: RatchetSecretKey<P>,
        shared_secret: RatchetSharedSecret<P>,
    }

    #[cfg(feature = "serde")]
    fn bundle() -> Bundle<Katana640Params> {
        let katana = Katana640Shake::default();
        let mut rng = rng();
        let params = katana.generate_public_parameters(&mut rng);
        let peer = katana.generate_keypair(&params, Role::Responder, KeyMode::Updated, &mut rng);
        let fresh = katana.generate_keypair(&params, Role::Initiator, KeyMode::Fresh, &mut rng);
        let sent = katana.encapsulate(&params, &peer.public_key, fresh, &mut rng);
        Bundle {
            params,
            message: sent.message,
            secret_key: sent.secret_key,
            shared_secret: sent.shared_secret,
        }
    }

    #[cfg(feature = "serde")]
    #[test]
    fn serde_round_trips() {
        let value = bundle();
        let json = serde_json::to_string(&value).unwrap();
        assert_eq!(serde_json::from_str::<Bundle<_>>(&json).unwrap(), value);
        let toml = toml::to_string(&value).unwrap();
        assert_eq!(toml::from_str::<Bundle<_>>(&toml).unwrap(), value);
        let yaml = serde_yaml::to_string(&value).unwrap();
        assert_eq!(serde_yaml::from_str::<Bundle<_>>(&yaml).unwrap(), value);
        let cbor = serde_cbor::to_vec(&value).unwrap();
        assert_eq!(serde_cbor::from_slice::<Bundle<_>>(&cbor).unwrap(), value);
        let postcard = postcard::to_stdvec(&value).unwrap();
        assert_eq!(postcard::from_bytes::<Bundle<_>>(&postcard).unwrap(), value);
    }
}
