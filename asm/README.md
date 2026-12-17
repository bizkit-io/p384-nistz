# BoringSSL P-384 assembly

Generated assembly and headers from BoringSSL commit
46d3ca9522516aacd9daf995caaaa8d4fe946cf3 ("Add nistz assembly for P-384"), unchanged:

- `p384-x86_64-asm-linux.S` and `p384-armv8-asm-linux.S` from `gen/bcm/`
- `include/openssl/asm_base.h` and `include/openssl/target.h`

They are licensed under the Apache License 2.0, see `LICENSE-BoringSSL`. Only the field
multiplication and squaring are used, by the `p384_backend = "asm"` field backend.
