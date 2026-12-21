# p384-nistz: NIST P-384 (secp384r1) with BoringSSL's nistz assembly

![Apache2/MIT licensed][license-image]
![Rust Version][rustc-image]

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
p384 = { package = "p384-nistz", git = "https://github.com/bizkit-io/p384-nistz" }
```

## Backends

On x86_64 and aarch64 Linux the nistz assembly is used by default. On x86_64 it picks the code for
BMI2 and ADX at runtime when the CPU has them. Other targets use the `bigint` backend.

`--cfg p384_backend="bigint"` or `--cfg p384_backend="fiat"` selects one of the upstream backends
instead, see the crate documentation.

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
