//! Field multiplication and squaring with BoringSSL's P-384 assembly, which dominate the time of
//! point arithmetic. The other operations stay with crypto-bigint.
//!
//! BoringSSL keeps field elements like `MontyFieldElement`: six little-endian 64-bit limbs in
//! Montgomery form with R = 2^384, fully reduced. So the limbs are passed as they are.

#[cfg(feature = "std")]
extern crate std;

use super::{FieldElement, U384};
use primefield::MontyFieldElement;

type Limbs = [u64; 6];

unsafe extern "C" {
    #[cfg(target_arch = "x86_64")]
    fn p384_asm_ecp_nistz384_mul_mont_adx(res: *mut u64, a: *const u64, b: *const u64);
    #[cfg(target_arch = "x86_64")]
    fn p384_asm_ecp_nistz384_mul_mont_nohw(res: *mut u64, a: *const u64, b: *const u64);
    #[cfg(target_arch = "x86_64")]
    fn p384_asm_ecp_nistz384_sqr_mont_adx(res: *mut u64, a: *const u64);
    #[cfg(target_arch = "x86_64")]
    fn p384_asm_ecp_nistz384_sqr_mont_nohw(res: *mut u64, a: *const u64);
    #[cfg(target_arch = "aarch64")]
    fn p384_asm_ecp_nistz384_mul_mont(res: *mut u64, a: *const u64, b: *const u64);
    #[cfg(target_arch = "aarch64")]
    fn p384_asm_ecp_nistz384_sqr_mont(res: *mut u64, a: *const u64);
}

// MULX is part of BMI2, ADCX and ADOX of ADX. The `_adx` functions need both.
#[cfg(target_arch = "x86_64")]
cpufeatures::new!(bmi2_adx, "bmi2", "adx");

/// The `_nohw` functions, also on CPUs with BMI2 and ADX. For tests and benchmarks only.
#[cfg(all(target_arch = "x86_64", feature = "std"))]
pub(crate) fn force_nohw() -> bool {
    static FORCE_NOHW: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *FORCE_NOHW.get_or_init(|| std::env::var_os("P384_ASM_FORCE_NOHW").is_some())
}

#[cfg(all(target_arch = "x86_64", not(feature = "std")))]
pub(crate) fn force_nohw() -> bool {
    false
}

/// Whether to call the `_adx` functions instead of the `_nohw` ones.
#[cfg(target_arch = "x86_64")]
pub(crate) fn use_adx() -> bool {
    bmi2_adx::get() && !force_nohw()
}

fn mul_mont(a: &Limbs, b: &Limbs) -> Limbs {
    let mut res = [0; 6];
    // SAFETY: each function reads two arrays of six limbs and writes six limbs to `res`.
    unsafe {
        #[cfg(target_arch = "x86_64")]
        if use_adx() {
            p384_asm_ecp_nistz384_mul_mont_adx(res.as_mut_ptr(), a.as_ptr(), b.as_ptr());
        } else {
            p384_asm_ecp_nistz384_mul_mont_nohw(res.as_mut_ptr(), a.as_ptr(), b.as_ptr());
        }
        #[cfg(target_arch = "aarch64")]
        p384_asm_ecp_nistz384_mul_mont(res.as_mut_ptr(), a.as_ptr(), b.as_ptr());
    }
    res
}

fn sqr_mont(a: &Limbs) -> Limbs {
    let mut res = [0; 6];
    // SAFETY: each function reads six limbs and writes six limbs to `res`.
    unsafe {
        #[cfg(target_arch = "x86_64")]
        if use_adx() {
            p384_asm_ecp_nistz384_sqr_mont_adx(res.as_mut_ptr(), a.as_ptr());
        } else {
            p384_asm_ecp_nistz384_sqr_mont_nohw(res.as_mut_ptr(), a.as_ptr());
        }
        #[cfg(target_arch = "aarch64")]
        p384_asm_ecp_nistz384_sqr_mont(res.as_mut_ptr(), a.as_ptr());
    }
    res
}

impl FieldElement {
    /// The limbs in Montgomery form, as BoringSSL's point functions take them.
    pub(crate) const fn to_montgomery_limbs(self) -> Limbs {
        self.0.to_montgomery_words()
    }

    /// The inverse of [`FieldElement::to_montgomery_limbs`]. The limbs must be fully reduced.
    pub(crate) const fn from_montgomery_limbs(limbs: Limbs) -> Self {
        Self(MontyFieldElement::from_montgomery_words(limbs))
    }
}

/// The same methods as `primefield::monty_field_arithmetic!`, except that `multiply` and `square`
/// are not `const fn`, because they call the assembly.
impl FieldElement {
    /// Decode [`FieldElement`] from [`U384`] converting it into Montgomery form.
    ///
    /// Does *not* perform a check that the field element does not overflow the order.
    #[inline]
    pub(crate) const fn from_uint_unchecked(w: U384) -> Self {
        Self(MontyFieldElement::from_uint_reduced(&w))
    }

    /// Translate [`FieldElement`] out of the Montgomery domain, returning a [`U384`] in canonical
    /// form.
    #[inline]
    pub const fn to_canonical(self) -> U384 {
        self.0.to_canonical()
    }

    /// Add elements.
    #[inline]
    pub const fn add(&self, rhs: &Self) -> Self {
        Self(self.0.add(&rhs.0))
    }

    /// Double element (add it to itself).
    #[inline]
    #[must_use]
    pub const fn double(&self) -> Self {
        Self(self.0.double())
    }

    /// Subtract elements.
    #[inline]
    pub const fn sub(&self, rhs: &Self) -> Self {
        Self(self.0.sub(&rhs.0))
    }

    /// Multiply elements.
    #[inline]
    pub fn multiply(&self, rhs: &Self) -> Self {
        let product = mul_mont(&self.0.to_montgomery_words(), &rhs.0.to_montgomery_words());
        Self(MontyFieldElement::from_montgomery_words(product))
    }

    /// Negate element.
    #[inline]
    pub const fn neg(&self) -> Self {
        Self(self.0.neg())
    }

    /// Compute modular square.
    #[inline]
    #[must_use]
    pub fn square(&self) -> Self {
        Self(MontyFieldElement::from_montgomery_words(sqr_mont(
            &self.0.to_montgomery_words(),
        )))
    }

    /// Compute [`FieldElement`] inversion: `1 / self`.
    #[inline]
    pub fn invert(&self) -> primefield::subtle::CtOption<Self> {
        self.0.invert().map(Self)
    }

    /// Compute [`FieldElement`] inversion: `1 / self` in variable-time.
    #[inline]
    pub fn invert_vartime(&self) -> primefield::subtle::CtOption<Self> {
        self.0.invert_vartime().map(Self)
    }

    /// Compute field inversion as a `const fn`. Panics if `self` is zero.
    ///
    /// This is mainly intended for inverting constants at compile time.
    pub const fn const_invert(&self) -> Self {
        Self(self.0.const_invert())
    }
}
