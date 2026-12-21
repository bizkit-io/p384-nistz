//! Compares this crate with the published `p384` crate, for the table in the README.
//!
//! ```console
//! $ cargo bench --bench upstream --features group-digest
//! $ P384_ASM_FORCE_NOHW=1 cargo bench --bench upstream --features group-digest -- p384-nistz/
//! ```

#![allow(missing_docs, reason = "benchmark")]

use core::hint::black_box;
use criterion::{Criterion, criterion_group, criterion_main};
use hex_literal::hex;

const DST: &[u8] = b"QUUX-V01-CS02-with-P384_XMD:SHA-384_SSWU_RO_";
const SCALAR_X: [u8; 48] = hex!(
    "201b432d8df14324182d6261db3e4b3f46a8284482d52e370da41e6cbdf45ec2952f5db7ccbce3bc29449f4fb080ac97"
);
const SCALAR_Y: [u8; 48] = hex!(
    "23d9f4ea6d87b7d6163d64256e3449255db14786401a51daa7847161bf56d494325ad2ac8ba928394e01061d882c3528"
);
const LINCOMB_SIZE: usize = 25;

/// Defines a benchmark function with the same inputs and operations for the given crate.
macro_rules! bench_crate {
    ($function:ident, $krate:ident, $group:literal) => {
        fn $function(c: &mut Criterion) {
            use $krate::{
                AffinePoint, NistP384, ProjectivePoint, Scalar,
                ecdsa::{
                    Signature, SigningKey,
                    signature::{Signer, Verifier},
                },
                elliptic_curve::{
                    group::{Group, GroupEncoding, ff::PrimeField},
                    ops::LinearCombination,
                },
                hash2curve::GroupDigest,
            };

            let x = Scalar::from_repr(SCALAR_X.into()).unwrap();
            let y = Scalar::from_repr(SCALAR_Y.into()).unwrap();
            // Full-size scalars that differ from each other, the same for both crates.
            let scalars: Vec<Scalar> = core::iter::successors(Some(x), |s| Some(*s * x + y))
                .take(2 * LINCOMB_SIZE + 2)
                .collect();
            let point = ProjectivePoint::GENERATOR * scalars[0];
            let other = ProjectivePoint::GENERATOR * scalars[1];
            let compressed = point.to_affine().to_bytes();
            let points_and_scalars: Vec<(ProjectivePoint, Scalar)> = scalars[2..]
                .chunks(2)
                .map(|pair| (ProjectivePoint::GENERATOR * pair[0], pair[1]))
                .collect();
            let signing_key = SigningKey::from_bytes(&x.to_repr()).unwrap();
            let verifying_key = *signing_key.verifying_key();
            let message = b"benchmark message";
            let signature: Signature = signing_key.sign(message);

            let mut group = c.benchmark_group($group);
            group.bench_function("point * scalar", |b| {
                b.iter(|| black_box(point) * black_box(y))
            });
            group.bench_function("mul_by_generator", |b| {
                b.iter(|| ProjectivePoint::mul_by_generator(&black_box(y)))
            });
            group.bench_function("lincomb_vartime 25 points", |b| {
                b.iter(|| {
                    ProjectivePoint::lincomb_vartime(black_box(points_and_scalars.as_slice()))
                })
            });
            group.bench_function("ecdsa sign", |b| {
                b.iter(|| -> Signature { signing_key.sign(black_box(message)) })
            });
            group.bench_function("ecdsa verify", |b| {
                b.iter(|| {
                    verifying_key
                        .verify(black_box(message), &signature)
                        .unwrap()
                })
            });
            group.bench_function("hash to curve", |b| {
                b.iter(|| {
                    NistP384::hash_from_bytes(&[black_box(b"input".as_slice())], &[DST]).unwrap()
                })
            });
            group.bench_function("point add", |b| {
                b.iter(|| black_box(point) + black_box(other))
            });
            group.bench_function("point double", |b| b.iter(|| black_box(point).double()));
            group.bench_function("to affine", |b| b.iter(|| black_box(point).to_affine()));
            group.bench_function("decompress", |b| {
                b.iter(|| AffinePoint::from_bytes(black_box(&compressed)).unwrap())
            });
            group.bench_function("scalar invert", |b| b.iter(|| black_box(y).invert()));
            group.finish();
        }
    };
}

bench_crate!(bench_upstream, upstream, "p384 0.14.0");
bench_crate!(bench_nistz, p384, "p384-nistz");

criterion_group!(benches, bench_upstream, bench_nistz);
criterion_main!(benches);
