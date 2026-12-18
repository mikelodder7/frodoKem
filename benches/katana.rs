//! Compares one Katana ratchet step with the KEM-based ratchet step it replaces.
//!
//! A KEM-based continuous key agreement sends a fresh FrodoKEM public key plus a
//! ciphertext to the peer's last key on every message, so one step is
//! keygen + encapsulate + decapsulate. A Katana step is keygen + encapsulate +
//! decapsulate as well, with the ratchet updates folded in.
use criterion::{
    BatchSize, BenchmarkGroup, Criterion, criterion_group, criterion_main, measurement::Measurement,
};
use frodo_kem_rs::Algorithm;
use frodo_kem_rs::katana::*;
use rand::rngs::SysRng;
use rand_core::{SeedableRng, UnwrapErr};

type Rng = rand_chacha::ChaCha8Rng;

fn rng() -> Rng {
    Rng::from_rng(&mut UnwrapErr(SysRng))
}

macro_rules! bench_katana {
    ($group:expr, $katana:ty) => {{
        let group = &mut *$group;
        let name = stringify!($katana);
        let katana = <$katana>::default();
        let mut rng = rng();
        let params = katana.generate_public_parameters(&mut rng);
        let peer = katana.generate_keypair(&params, Role::Responder, KeyMode::Updated, &mut rng);

        group.bench_function(format!("KeyGen {name}"), |b| {
            b.iter(|| katana.generate_keypair(&params, Role::Initiator, KeyMode::Fresh, &mut rng));
        });

        let mut setup_rng = rng.clone();
        group.bench_function(format!("Encapsulate {name}"), |b| {
            b.iter_batched(
                || {
                    katana.generate_keypair(
                        &params,
                        Role::Initiator,
                        KeyMode::Fresh,
                        &mut setup_rng,
                    )
                },
                |fresh| katana.encapsulate(&params, &peer.public_key, fresh, &mut rng),
                BatchSize::LargeInput,
            );
        });

        group.bench_function(format!("Decapsulate {name}"), |b| {
            b.iter_batched(
                || {
                    let receiver = katana.generate_keypair(
                        &params,
                        Role::Responder,
                        KeyMode::Updated,
                        &mut rng,
                    );
                    let fresh =
                        katana.generate_keypair(&params, Role::Initiator, KeyMode::Fresh, &mut rng);
                    let sent = katana.encapsulate(&params, &receiver.public_key, fresh, &mut rng);
                    (receiver.secret_key, sent.message)
                },
                |(secret_key, message)| katana.decapsulate(&params, secret_key, &message),
                BatchSize::LargeInput,
            );
        });

        group.bench_function(format!("Step {name}"), |b| {
            b.iter_batched(
                || {
                    katana.generate_keypair(
                        &params,
                        Role::Responder,
                        KeyMode::Updated,
                        &mut setup_rng,
                    )
                },
                |receiver| {
                    let fresh =
                        katana.generate_keypair(&params, Role::Initiator, KeyMode::Fresh, &mut rng);
                    let sent = katana.encapsulate(&params, &receiver.public_key, fresh, &mut rng);
                    katana.decapsulate(&params, receiver.secret_key, &sent.message)
                },
                BatchSize::LargeInput,
            );
        });
    }};
}

fn bench_frodo_step<M: Measurement>(group: &mut BenchmarkGroup<'_, M>, alg: Algorithm) {
    let mut rng = rng();
    let (peer_pk, peer_sk) = alg.generate_keypair(&mut rng);
    group.bench_function(format!("Step {alg}"), |b| {
        b.iter(|| {
            let (_fresh_pk, _fresh_sk) = alg.generate_keypair(&mut rng);
            let (ct, _ss) = alg.encapsulate_with_rng(&peer_pk, &mut rng)?;
            alg.decapsulate_shared_secret(&peer_sk, &ct)
        });
    });
}

fn criterion_benchmark(c: &mut Criterion) {
    let mut group = c.benchmark_group("Katana");
    bench_katana!(&mut group, Katana640Aes);
    bench_katana!(&mut group, Katana976Aes);
    bench_katana!(&mut group, Katana1344Aes);
    bench_katana!(&mut group, Katana640Shake);
    bench_katana!(&mut group, Katana976Shake);
    bench_katana!(&mut group, Katana1344Shake);
    group.finish();

    let mut group = c.benchmark_group("FrodoKEM ratchet step");
    for alg in [
        Algorithm::FrodoKem640Aes,
        Algorithm::FrodoKem976Aes,
        Algorithm::FrodoKem1344Aes,
        Algorithm::FrodoKem640Shake,
        Algorithm::FrodoKem976Shake,
        Algorithm::FrodoKem1344Shake,
        Algorithm::EphemeralFrodoKem640Aes,
        Algorithm::EphemeralFrodoKem976Aes,
        Algorithm::EphemeralFrodoKem1344Aes,
        Algorithm::EphemeralFrodoKem640Shake,
        Algorithm::EphemeralFrodoKem976Shake,
        Algorithm::EphemeralFrodoKem1344Shake,
    ] {
        bench_frodo_step(&mut group, alg);
    }
    group.finish();
}

criterion_group!(benches, criterion_benchmark);
criterion_main!(benches);
