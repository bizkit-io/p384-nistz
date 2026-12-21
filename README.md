# p384-nistz: NIST P-384 (secp384r1) with BoringSSL's nistz assembly

![Apache2/MIT licensed][license-image]
![Rust Version][rustc-image]

THIS IS EXPERIMENTAL! USE IT AT YOUR OWN RISK! CREATED WITH CLAUDE!

The [RustCrypto] `p384` crate with BoringSSL's nistz P-384 assembly for field arithmetic and
scalar multiplication. It supports ECDH, ECDSA signing/verification, and general purpose curve
arithmetic implemented in terms of traits from the [`elliptic-curve`] crate, with the same API as
`p384`.

## Origin

- `p384` and `primeorder` 0.14.0 from [RustCrypto/elliptic-curves] at commit
  `42d76c29f2663c334b344ed75310259d09223a96`.
- BoringSSL's nistz P-384 assembly, base point table and test vectors from commit
  `46d3ca9522516aacd9daf995caaaa8d4fe946cf3`, see `asm/README.md`.

`primeorder` is vendored as the `primeorder` module, because the nistz backend needs two more
hooks in its `MulBackend` trait. All other dependencies are the published crates.

## Usage

The library is named `p384`, so code written for `p384` works unchanged:

```toml
[dependencies]
p384 = { package = "p384-nistz", version = "0.14" }
```

## Backends

On x86_64 and aarch64 Linux the nistz assembly is used by default. On x86_64 it picks the code for
BMI2 and ADX at runtime when the CPU has them. Other targets use the `bigint` backend.

`--cfg p384_backend="bigint"` or `--cfg p384_backend="fiat"` selects one of the upstream backends
instead, see the crate documentation.

## Performance

Median time per operation in µs, compared with the published `p384` 0.14.0 with its default
features and backend:

| Operation | `p384` 0.14.0 | `p384-nistz` | Speedup | `p384-nistz` without BMI2 and ADX |
|---|---|---|---|---|
| Point × scalar | 381 | 92.2 | 4.1× | 96.0 |
| `mul_by_generator` | 93.2 | 16.5 | 5.6× | 17.6 |
| Variable-time linear combination of 25 points | 1846 | 631 | 2.9× | 708 |
| ECDSA sign | 113 | 32.3 | 3.5× | 33.9 |
| ECDSA verify | 421 | 114 | 3.7× | 121 |
| Hash to curve | 79.8 | 34.2 | 2.3× | 36.3 |
| Point decompression | 19.9 | 11.2 | 1.8× | 10.8 |
| Point addition | 0.90 | 0.62 | 1.5× | 0.64 |
| Point doubling | 0.73 | 0.53 | 1.4× | 0.55 |

Square roots, used by point decompression and hash to curve, are an addition chain on the assembly
field multiplication. Conversion to affine coordinates and scalar inversion take the same time in
both crates. They are dominated by field and scalar inversion, which stay upstream's safegcd code:
BoringSSL has no inversion assembly, and a Fermat inversion on the assembly multiplication would
need about 400 multiplications, roughly 6.7 µs against safegcd's 4.5 µs. ECDSA verification computes
`u1·G + u2·Q` like BoringSSL: `u1·G` in variable time from the precomputed table, and `u2·Q` with
the constant-time windowed multiplication.

Measured with `benches/upstream.rs` on an Intel Core i7-1365U, pinned to one performance core
with the powersave governor, with Rust 1.100.1. Both crates used `elliptic-curve` 0.14.3 and
`crypto-bigint` 0.7.12. The numbers are the mean of two runs, which differed by up to about 11%.
The last column forces the code for CPUs without BMI2 and ADX with `P384_ASM_FORCE_NOHW=1`, from a
single run. To run the comparison:

```sh
taskset -c 2 cargo bench --bench upstream --features group-digest
P384_ASM_FORCE_NOHW=1 taskset -c 2 cargo bench --bench upstream --features group-digest -- p384-nistz/
```

## ⚠️ Security Warning

The elliptic curve arithmetic contained in this crate has never been
independently audited!

This crate has been designed with the goal of ensuring that secret-dependent
operations are performed in constant time (using the `subtle` crate and
constant-time formulas). However, it has not been thoroughly assessed to ensure
that generated assembly is constant time on common CPU architectures.

USE AT YOUR OWN RISK!

## Supported Algorithms

- [Elliptic Curve Diffie-Hellman (ECDH)][ECDH]: gated under the `ecdh` feature.
- [Elliptic Curve Digital Signature Algorithm (ECDSA)][ECDSA]: gated under the
  `ecdsa` feature.

## About P-384

NIST P-384 is a Weierstrass curve specified in [SP 800-186]:
Recommendations for Discrete Logarithm-based Cryptography:
Elliptic Curve Domain Parameters.

Also known as secp384r1 (SECG), it's included in the US National Security
Agency's "Suite B" and is widely used in protocols like TLS and the associated
X.509 PKI.

## License

The Rust code is licensed under either of

 * [Apache License, Version 2.0](http://www.apache.org/licenses/LICENSE-2.0)
 * [MIT license](http://opensource.org/licenses/MIT)

at your option.

The files from BoringSSL in `asm/` and `src/arithmetic/nistz_table.rs` are licensed under the
Apache License, Version 2.0, see `asm/LICENSE-BoringSSL`.

### Contribution

Unless you explicitly state otherwise, any contribution intentionally submitted
for inclusion in the work by you, as defined in the Apache-2.0 license, shall be
dual licensed as above, without any additional terms or conditions.

[//]: # (badges)

[license-image]: https://img.shields.io/badge/license-Apache2.0/MIT-blue.svg
[rustc-image]: https://img.shields.io/badge/rustc-1.87+-blue.svg

[//]: # (general links)

[RustCrypto]: https://github.com/rustcrypto/
[RustCrypto/elliptic-curves]: https://github.com/RustCrypto/elliptic-curves
[`elliptic-curve`]: https://github.com/RustCrypto/traits/tree/master/elliptic-curve
[ECDH]: https://en.wikipedia.org/wiki/Elliptic-curve_Diffie-Hellman
[ECDSA]: https://en.wikipedia.org/wiki/Elliptic_Curve_Digital_Signature_Algorithm
[SP 800-186]: https://csrc.nist.gov/publications/detail/sp/800-186/final
