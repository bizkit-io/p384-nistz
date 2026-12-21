//! Field arithmetic modulo p = 2^{384} − 2^{128} − 2^{96} + 2^{32} − 1
//!
//! Arithmetic implementations have been synthesized using fiat-crypto.
//!
//! # License
//!
//! Copyright (c) 2015-2020 the fiat-crypto authors
//!
//! fiat-crypto is distributed under the terms of the MIT License, the
//! Apache License (Version 2.0), and the BSD 1-Clause License;
//! users may pick which license to apply.

use elliptic_curve::{
    bigint::{U384, cpubits},
    ff::PrimeField,
    ops::BatchInvert,
    subtle::{Choice, ConstantTimeEq, CtOption},
};

// Default backend: fiat-crypto
cpubits! {
    32 => {
        #[cfg(p384_backend = "fiat")]
        use fiat_crypto::p384_32::*;
    }
    64 => {
        #[cfg(p384_backend = "fiat")]
        use fiat_crypto::p384_64::*;
    }
}

/// Constant representing the modulus
/// p = 2^{384} − 2^{128} − 2^{96} + 2^{32} − 1
const MODULUS_HEX: &str = "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000ffffffff";

primefield::monty_field_params! {
    name: FieldParams,
    modulus: MODULUS_HEX,
    uint: U384,
    byte_order: primefield::ByteOrder::BigEndian,
    multiplicative_generator: 19,
    doc: "Montgomery parameters for the NIST P-384 field modulus: `p = 2^{384} − 2^{128} − 2^{96} + 2^{32} − 1`."
}

primefield::monty_field_element! {
    name: FieldElement,
    params: FieldParams,
    uint: U384,
    doc: "Element in the finite field modulo `p = 2^{384} − 2^{128} − 2^{96} + 2^{32} − 1`."
}

// The asm backend falls back to this on targets without the vendored assembly.
#[cfg(not(any(p384_backend = "fiat", p384_asm)))]
primefield::monty_field_arithmetic! {
    name: FieldElement,
    params: FieldParams,
    uint: U384
}

#[cfg(p384_backend = "fiat")]
primefield::fiat_monty_field_arithmetic! {
    name: FieldElement,
    params: FieldParams,
    uint: U384,
    non_mont: fiat_p384_non_montgomery_domain_field_element,
    mont: fiat_p384_montgomery_domain_field_element,
    from_mont: fiat_p384_from_montgomery,
    to_mont: fiat_p384_to_montgomery,
    add: fiat_p384_add,
    sub: fiat_p384_sub,
    mul: fiat_p384_mul,
    neg: fiat_p384_opp,
    square: fiat_p384_square,
    divstep_precomp: fiat_p384_divstep_precomp,
    divstep: fiat_p384_divstep,
    msat: fiat_p384_msat,
    selectnz: fiat_p384_selectznz
}

#[cfg(p384_asm)]
#[allow(unsafe_code)]
mod asm;
#[cfg(all(p384_asm, target_arch = "x86_64"))]
pub(crate) use asm::{force_nohw, use_adx};

impl BatchInvert for FieldElement {}

#[cfg(test)]
mod tests {
    use super::{FieldElement, U384};
    #[cfg(p384_backend = "fiat")]
    use super::{
        FieldParams, fiat_p384_montgomery_domain_field_element, fiat_p384_msat,
        fiat_p384_non_montgomery_domain_field_element, fiat_p384_to_montgomery,
    };

    primefield::test_primefield!(FieldElement, U384);

    #[cfg(p384_asm)]
    mod addition_chain {
        use super::{FieldElement, U384};
        use elliptic_curve::{Field, subtle::ConstantTimeEq};

        /// 0, 1, small values, -1, -2 and pseudo-random elements.
        fn elements() -> impl Iterator<Item = FieldElement> {
            let small = (0..20u64).map(FieldElement::from_u64);
            let negative = [-FieldElement::ONE, -FieldElement::from_u64(2)];
            let pseudo_random = core::iter::successors(Some(FieldElement::from_u64(0x5eed)), |x| {
                Some(x.square() + FieldElement::from_u64(0x9e37_79b9))
            })
            .take(100);
            small.chain(negative).chain(pseudo_random)
        }

        #[test]
        fn pow_p_minus_3_over_4_matches_the_generic_exponentiation() {
            let exponent = U384::from_be_hex(
                "3fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffbfffffffc0000000000000003fffffff",
            );
            for (i, x) in elements().enumerate() {
                assert_eq!(
                    x.pow_p_minus_3_over_4(),
                    x.pow_vartime(&exponent),
                    "element {i}"
                );
            }
        }

        /// Squares, which have roots, and squares times 19, the non-residue that generates the
        /// multiplicative group, which don't.
        #[test]
        fn sqrt_with_addition_chain_matches_the_generic_sqrt() {
            let generator = FieldElement::from_u64(19);
            for (i, x) in elements().enumerate() {
                for value in [x, x.square(), x.square() * generator] {
                    let expected = Field::sqrt(&value);
                    let result = value.sqrt_with_addition_chain();
                    assert_eq!(
                        bool::from(result.is_some()),
                        bool::from(expected.is_some()),
                        "element {i}"
                    );
                    let result = Option::<FieldElement>::from(result);
                    let expected = Option::<FieldElement>::from(expected);
                    if let (Some(result), Some(expected)) = (result, expected) {
                        assert!(
                            bool::from(result.ct_eq(&expected) | result.ct_eq(&-expected)),
                            "element {i}"
                        );
                    }
                }
                assert!(
                    bool::from(x.square().sqrt_with_addition_chain().is_some()),
                    "element {i}"
                );
                assert!(
                    bool::from(
                        (x.square() * generator)
                            .sqrt_with_addition_chain()
                            .is_none()
                    ) || bool::from(x.is_zero()),
                    "element {i}"
                );
            }
        }
    }

    #[cfg(p384_backend = "fiat")]
    primefield::test_fiat_monty_field_arithmetic!(
        name: FieldElement,
        params: FieldParams,
        uint: U384,
        non_mont: fiat_p384_non_montgomery_domain_field_element,
        mont: fiat_p384_montgomery_domain_field_element,
        to_mont: fiat_p384_to_montgomery,
        msat: fiat_p384_msat
    );
}
