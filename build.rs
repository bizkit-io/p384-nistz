//! Assembles BoringSSL's P-384 code, unless `cfg(p384_backend)` selects another backend.

use std::env;
use std::fs;

fn main() {
    println!("cargo:rerun-if-changed=asm");
    println!("cargo:rerun-if-env-changed=CARGO_CFG_P384_BACKEND");
    println!("cargo:rustc-check-cfg=cfg(p384_asm)");
    // The assembly is the default. Choosing `bigint` or `fiat` turns it off.
    if env::var("CARGO_CFG_P384_BACKEND").is_ok_and(|backend| backend != "asm") {
        return;
    }
    let arch = env::var("CARGO_CFG_TARGET_ARCH").expect("cargo sets the target arch");
    let os = env::var("CARGO_CFG_TARGET_OS").expect("cargo sets the target OS");
    // Only the ELF flavors are vendored. Other targets keep the bigint backend.
    let source = match (arch.as_str(), os.as_str()) {
        ("x86_64", "linux") => "asm/p384-x86_64-asm-linux.S",
        ("aarch64", "linux") => "asm/p384-armv8-asm-linux.S",
        _ => return,
    };
    println!("cargo:rustc-cfg=p384_asm");

    let mut build = cc::Build::new();
    build.file(source).include("asm/include");
    // Every exported symbol gets a prefix, so that another copy of BoringSSL or AWS-LC in the same
    // binary cannot clash with these.
    let assembly = fs::read_to_string(source).expect("the vendored assembly is readable");
    for line in assembly.lines() {
        if let Some(symbol) = line.strip_prefix(".globl").map(str::trim) {
            build.define(symbol, Some(format!("p384_asm_{symbol}").as_str()));
        }
    }
    build.compile("p384_asm");
}
