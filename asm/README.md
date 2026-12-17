# BoringSSL P-384 assembly

Generated assembly, headers and test vectors from BoringSSL commit
46d3ca9522516aacd9daf995caaaa8d4fe946cf3 ("Add nistz assembly for P-384"), unchanged:

- `p384-x86_64-asm-linux.S` and `p384-armv8-asm-linux.S` from `gen/bcm/`
- `include/openssl/asm_base.h` and `include/openssl/target.h`
- `p384-nistz_tests.txt` from `crypto/fipsmodule/ec/`

`src/arithmetic/nistz_table.rs` is BoringSSL's `crypto/fipsmodule/ec/p384-nistz-table.h`,
reformatted as Rust by `gen_table.py`:

```sh
python3 asm/gen_table.py <boringssl>/crypto/fipsmodule/ec/p384-nistz-table.h src/arithmetic/nistz_table.rs
```

They are licensed under the Apache License 2.0, see `LICENSE-BoringSSL`. With
`p384_backend = "asm"`, the field backend uses the multiplication and squaring, and
`src/arithmetic/nistz.rs` uses the point functions and the table for scalar multiplication. That
module ports the scalar multiplication from BoringSSL's `p384-nistz.cc.inc`.
