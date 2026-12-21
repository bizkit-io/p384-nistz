//! Scalar multiplication with BoringSSL's nistz P-384 assembly, ported from
//! `crypto/fipsmodule/ec/p384-nistz.cc.inc` (BoringSSL commit 46d3ca95, Apache-2.0).
//!
//! The assembly works on Jacobian points whose coordinates are in the same Montgomery form as
//! [`FieldElement`], so converting from and to `primeorder`'s homogeneous projective points only
//! takes a few field multiplications.

#[cfg(feature = "alloc")]
extern crate alloc;

#[path = "nistz_table.rs"]
mod table;

use super::field::FieldElement;
use crate::primeorder::MulBackend;
use crate::{NistP384, ProjectivePoint, Scalar};
use elliptic_curve::{
    ff::PrimeField,
    subtle::{Choice, ConditionallySelectable, ConstantTimeEq},
};

#[cfg(feature = "alloc")]
use alloc::vec::Vec;

type Limbs = [u64; 6];

/// A point in Jacobian coordinates, `P384_POINT` in BoringSSL. Z = 0 is the point at infinity.
///
/// The SSE2 select reads with aligned loads. 16 bytes keep the size at 144, so arrays of points
/// stay aligned too.
#[repr(C, align(16))]
#[derive(Clone, Copy, Default)]
struct JacobianPoint {
    x: Limbs,
    y: Limbs,
    z: Limbs,
}

/// A point in affine coordinates, `P384_POINT_AFFINE` in BoringSSL. (0, 0) is the point at
/// infinity. Aligned like BoringSSL's `alignas(32)` locals, which keeps the size at 96.
#[repr(C, align(32))]
#[derive(Clone, Copy, Default)]
struct AffinePoint {
    x: Limbs,
    y: Limbs,
}

/// `ecp_nistz384_precomputed` in BoringSSL. Each entry is an `AffinePoint` as twelve limbs.
#[repr(C, align(4096))]
struct PrecomputedTable([[[u64; 12]; 32]; 65]);

/// The 16 multiples that `windowed_mul` selects from, aligned like BoringSSL's `alignas(64)`.
#[repr(C, align(64))]
struct WindowTable([JacobianPoint; 16]);

const _: () = assert!(size_of::<JacobianPoint>() == 144 && size_of::<AffinePoint>() == 96);

unsafe extern "C" {
    fn p384_asm_ecp_nistz384_neg(res: *mut u64, a: *const u64);

    #[cfg(target_arch = "x86_64")]
    fn p384_asm_ecp_nistz384_select_w5_nohw(
        val: *mut JacobianPoint,
        table: *const JacobianPoint,
        index: i32,
    );
    #[cfg(target_arch = "x86_64")]
    fn p384_asm_ecp_nistz384_select_w5_avx2(
        val: *mut JacobianPoint,
        table: *const JacobianPoint,
        index: i32,
    );
    #[cfg(target_arch = "x86_64")]
    fn p384_asm_ecp_nistz384_select_w6_nohw(
        val: *mut AffinePoint,
        table: *const AffinePoint,
        index: i32,
    );
    #[cfg(target_arch = "x86_64")]
    fn p384_asm_ecp_nistz384_select_w6_avx2(
        val: *mut AffinePoint,
        table: *const AffinePoint,
        index: i32,
    );
    #[cfg(target_arch = "x86_64")]
    fn p384_asm_ecp_nistz384_point_double_nohw(r: *mut JacobianPoint, a: *const JacobianPoint);
    #[cfg(target_arch = "x86_64")]
    fn p384_asm_ecp_nistz384_point_double_adx(r: *mut JacobianPoint, a: *const JacobianPoint);
    #[cfg(target_arch = "x86_64")]
    fn p384_asm_ecp_nistz384_point_add_nohw(
        r: *mut JacobianPoint,
        a: *const JacobianPoint,
        b: *const JacobianPoint,
    );
    #[cfg(target_arch = "x86_64")]
    fn p384_asm_ecp_nistz384_point_add_adx(
        r: *mut JacobianPoint,
        a: *const JacobianPoint,
        b: *const JacobianPoint,
    );
    #[cfg(target_arch = "x86_64")]
    fn p384_asm_ecp_nistz384_point_add_affine_nohw(
        r: *mut JacobianPoint,
        a: *const JacobianPoint,
        b: *const AffinePoint,
    );
    #[cfg(target_arch = "x86_64")]
    fn p384_asm_ecp_nistz384_point_add_affine_adx(
        r: *mut JacobianPoint,
        a: *const JacobianPoint,
        b: *const AffinePoint,
    );

    #[cfg(target_arch = "aarch64")]
    fn p384_asm_ecp_nistz384_select_w5(
        val: *mut JacobianPoint,
        table: *const JacobianPoint,
        index: i32,
    );
    #[cfg(target_arch = "aarch64")]
    fn p384_asm_ecp_nistz384_select_w6(
        val: *mut AffinePoint,
        table: *const AffinePoint,
        index: i32,
    );
    #[cfg(target_arch = "aarch64")]
    fn p384_asm_ecp_nistz384_point_double(r: *mut JacobianPoint, a: *const JacobianPoint);
    #[cfg(target_arch = "aarch64")]
    fn p384_asm_ecp_nistz384_point_add(
        r: *mut JacobianPoint,
        a: *const JacobianPoint,
        b: *const JacobianPoint,
    );
    #[cfg(target_arch = "aarch64")]
    fn p384_asm_ecp_nistz384_point_add_affine(
        r: *mut JacobianPoint,
        a: *const JacobianPoint,
        b: *const AffinePoint,
    );
}

#[cfg(target_arch = "x86_64")]
cpufeatures::new!(avx2, "avx2");

#[cfg(target_arch = "x86_64")]
fn use_avx2() -> bool {
    avx2::get() && !super::field::force_nohw()
}

#[cfg(target_arch = "x86_64")]
use super::field::use_adx;

// The wrappers below take raw pointers, because BoringSSL calls the point functions with the
// output aliasing an input, which references could not express.

/// Sets `*r` to `2 * *a`.
///
/// # Safety
///
/// Both pointers must be valid for a `JacobianPoint`. They may be equal.
unsafe fn point_double(r: *mut JacobianPoint, a: *const JacobianPoint) {
    // SAFETY: the caller upholds the function's contract.
    unsafe {
        #[cfg(target_arch = "x86_64")]
        if use_adx() {
            p384_asm_ecp_nistz384_point_double_adx(r, a);
        } else {
            p384_asm_ecp_nistz384_point_double_nohw(r, a);
        }
        #[cfg(target_arch = "aarch64")]
        p384_asm_ecp_nistz384_point_double(r, a);
    }
}

/// Sets `*r` to `*a + *b`.
///
/// # Safety
///
/// All pointers must be valid for a `JacobianPoint`. They may be equal.
unsafe fn point_add(r: *mut JacobianPoint, a: *const JacobianPoint, b: *const JacobianPoint) {
    // SAFETY: the caller upholds the function's contract.
    unsafe {
        #[cfg(target_arch = "x86_64")]
        if use_adx() {
            p384_asm_ecp_nistz384_point_add_adx(r, a, b);
        } else {
            p384_asm_ecp_nistz384_point_add_nohw(r, a, b);
        }
        #[cfg(target_arch = "aarch64")]
        p384_asm_ecp_nistz384_point_add(r, a, b);
    }
}

/// Sets `*r` to `*a + *b`. Does not work when `*a` and `*b` are the same point, other than
/// infinity.
///
/// # Safety
///
/// `r` and `a` must be valid for a `JacobianPoint` and may be equal. `b` must be valid for an
/// `AffinePoint`.
unsafe fn point_add_affine(r: *mut JacobianPoint, a: *const JacobianPoint, b: *const AffinePoint) {
    // SAFETY: the caller upholds the function's contract.
    unsafe {
        #[cfg(target_arch = "x86_64")]
        if use_adx() {
            p384_asm_ecp_nistz384_point_add_affine_adx(r, a, b);
        } else {
            p384_asm_ecp_nistz384_point_add_affine_nohw(r, a, b);
        }
        #[cfg(target_arch = "aarch64")]
        p384_asm_ecp_nistz384_point_add_affine(r, a, b);
    }
}

/// Returns `table[index - 1]` for `index` in 1..=16 and infinity for 0, in constant time.
fn select_w5(table: &WindowTable, index: u64) -> JacobianPoint {
    debug_assert!(index <= 16);
    let mut point = JacobianPoint::default();
    #[allow(clippy::cast_possible_truncation, reason = "the index is at most 16")]
    let index = index as i32;
    let table = table.0.as_ptr();
    // SAFETY: `point` is writable and `table` holds the 16 aligned points the functions read.
    unsafe {
        #[cfg(target_arch = "x86_64")]
        if use_avx2() {
            p384_asm_ecp_nistz384_select_w5_avx2(&raw mut point, table, index);
        } else {
            p384_asm_ecp_nistz384_select_w5_nohw(&raw mut point, table, index);
        }
        #[cfg(target_arch = "aarch64")]
        p384_asm_ecp_nistz384_select_w5(&raw mut point, table, index);
    }
    point
}

/// Returns `row[index - 1]` for `index` in 1..=32 and infinity for 0, in constant time.
fn select_w6(row: &[[u64; 12]; 32], index: u64) -> AffinePoint {
    debug_assert!(index <= 32);
    let mut point = AffinePoint::default();
    #[allow(clippy::cast_possible_truncation, reason = "the index is at most 32")]
    let index = index as i32;
    // `AffinePoint` is two `[u64; 6]` with C layout, the size of `[u64; 12]`. The rows of the
    // 4096-aligned table are 3072 bytes, so each one meets the 32-byte alignment too.
    let row = row.as_ptr().cast::<AffinePoint>();
    // SAFETY: `point` is writable and `row` holds the 32 points the functions read.
    unsafe {
        #[cfg(target_arch = "x86_64")]
        if use_avx2() {
            p384_asm_ecp_nistz384_select_w6_avx2(&raw mut point, row, index);
        } else {
            p384_asm_ecp_nistz384_select_w6_nohw(&raw mut point, row, index);
        }
        #[cfg(target_arch = "aarch64")]
        p384_asm_ecp_nistz384_select_w6(&raw mut point, row, index);
    }
    point
}

fn neg(a: &Limbs) -> Limbs {
    let mut res = [0; 6];
    // SAFETY: the function reads six limbs from `a` and writes six limbs to `res`.
    unsafe { p384_asm_ecp_nistz384_neg(res.as_mut_ptr(), a.as_ptr()) };
    res
}

/// Negates `y` when the low bit of the recoded window `wvalue` is set, in constant time.
fn negate_if_signed(y: &mut Limbs, wvalue: u64) {
    let negated = neg(y);
    let is_negative = Choice::from((wvalue & 1) as u8);
    for (limb, negated_limb) in y.iter_mut().zip(negated) {
        limb.conditional_assign(&negated_limb, is_negative);
    }
}

/// Recodes a window of 5 bits plus the carry bit to a signed digit: the magnitude shifted left by
/// one, with the sign in the low bit. See `ec_GFp_nistp_recode_scalar_bits` in BoringSSL.
fn booth_recode_w5(window: u64) -> u64 {
    let s = !((window >> 5).wrapping_sub(1));
    let d = (1u64 << 6).wrapping_sub(window).wrapping_sub(1);
    let d = (d & s) | (window & !s);
    let d = (d >> 1) + (d & 1);
    (d << 1) + (s & 1)
}

/// [`booth_recode_w5`] for windows of 6 bits.
fn booth_recode_w6(window: u64) -> u64 {
    let s = !((window >> 6).wrapping_sub(1));
    let d = (1u64 << 7).wrapping_sub(window).wrapping_sub(1);
    let d = (d & s) | (window & !s);
    let d = (d >> 1) + (d & 1);
    (d << 1) + (s & 1)
}

/// The scalar as 48 little-endian bytes and a zero byte, which the window reads may reach.
fn scalar_bytes(scalar: &Scalar) -> [u8; 49] {
    let mut bytes = [0; 49];
    for (byte, repr_byte) in bytes.iter_mut().zip(scalar.to_repr().iter().rev()) {
        *byte = *repr_byte;
    }
    bytes
}

/// The window of `mask` bits whose lowest bit is bit `index - 1` of `bytes`.
fn window(bytes: &[u8; 49], index: usize, mask: u64) -> u64 {
    let offset = (index - 1) / 8;
    let wvalue = u64::from(bytes[offset]) | (u64::from(bytes[offset + 1]) << 8);
    (wvalue >> ((index - 1) % 8)) & mask
}

/// `ecp_nistz384_windowed_mul`: a constant-time multiplication with signed windows of 5 bits.
fn windowed_mul(point: &JacobianPoint, scalar: &Scalar) -> JacobianPoint {
    const WINDOW_SIZE: usize = 5;
    const MASK: u64 = (1 << (WINDOW_SIZE + 1)) - 1;

    // `table[i]` is `(i + 1) * point`. Index 0 of the selects means infinity.
    let mut table = WindowTable([JacobianPoint::default(); 16]);
    table.0[0] = *point;
    let t = table.0.as_mut_ptr();
    // SAFETY: every index is below 16, so all pointers are within `table`.
    unsafe {
        point_double(t.add(1), t);
        point_add(t.add(2), t.add(1), t);
        point_double(t.add(3), t.add(1));
        point_double(t.add(5), t.add(2));
        point_double(t.add(7), t.add(3));
        point_double(t.add(11), t.add(5));
        point_add(t.add(4), t.add(3), t);
        point_add(t.add(6), t.add(5), t);
        point_add(t.add(8), t.add(7), t);
        point_add(t.add(12), t.add(11), t);
        point_double(t.add(13), t.add(6));
        point_double(t.add(9), t.add(4));
        point_add(t.add(14), t.add(13), t);
        point_add(t.add(10), t.add(9), t);
        point_double(t.add(15), t.add(7));
    }

    let bytes = scalar_bytes(scalar);
    let mut index = 380;
    let first_window = (u64::from(bytes[(index - 1) / 8]) >> ((index - 1) % 8)) & MASK;
    let mut r = select_w5(&table, booth_recode_w5(first_window) >> 1);
    let r_ptr = &raw mut r;

    while index >= WINDOW_SIZE {
        if index != 380 {
            let wvalue = booth_recode_w5(window(&bytes, index, MASK));
            let mut h = select_w5(&table, wvalue >> 1);
            negate_if_signed(&mut h.y, wvalue);
            // SAFETY: `r_ptr` points to `r` and `h` is a local point.
            unsafe { point_add(r_ptr, r_ptr, &raw const h) };
        }

        index -= WINDOW_SIZE;

        for _ in 0..WINDOW_SIZE {
            // SAFETY: `r_ptr` points to `r`.
            unsafe { point_double(r_ptr, r_ptr) };
        }
    }

    let wvalue = booth_recode_w5((u64::from(bytes[0]) << 1) & MASK);
    let mut h = select_w5(&table, wvalue >> 1);
    negate_if_signed(&mut h.y, wvalue);
    // SAFETY: `r_ptr` points to `r` and `h` is a local point.
    unsafe { point_add(r_ptr, r_ptr, &raw const h) };

    r
}

/// `ecp_nistz384_point_mul_base`: a constant-time multiplication of the generator, with signed
/// windows of 6 bits and one precomputed row per window.
fn mul_base(scalar: &Scalar) -> JacobianPoint {
    const WINDOW_SIZE: usize = 6;
    const MASK: u64 = (1 << (WINDOW_SIZE + 1)) - 1;
    let rows = &table::PRECOMPUTED.0;

    let bytes = scalar_bytes(scalar);
    let wvalue = booth_recode_w6((u64::from(bytes[0]) << 1) & MASK);
    let mut t = select_w6(&rows[0], wvalue >> 1);
    negate_if_signed(&mut t.y, wvalue);

    // The selected point is infinity exactly when the digit is zero, so Z is zero then and one in
    // Montgomery form otherwise.
    let mut p = JacobianPoint {
        x: t.x,
        y: t.y,
        z: [0; 6],
    };
    let is_not_infinity = !(wvalue >> 1).ct_eq(&0);
    for (limb, one_limb) in p.z.iter_mut().zip(FieldElement::ONE.to_montgomery_limbs()) {
        limb.conditional_assign(&one_limb, is_not_infinity);
    }
    let p_ptr = &raw mut p;

    let mut index = WINDOW_SIZE;
    for row in &rows[1..] {
        let wvalue = booth_recode_w6(window(&bytes, index, MASK));
        index += WINDOW_SIZE;
        let mut t = select_w6(row, wvalue >> 1);
        negate_if_signed(&mut t.y, wvalue);
        // Like BoringSSL, this relies on `p` and `t` never being the same point other than
        // infinity: `p` sums smaller multiples of the generator than `t` holds.
        // SAFETY: `p_ptr` points to `p` and `t` is a local point.
        unsafe { point_add_affine(p_ptr, p_ptr, &raw const t) };
    }

    p
}

/// The generator part of `ecp_nistz384_points_mul_public`: [`mul_base`] in variable time, for
/// public scalars only. It reads the table entry of each window directly and skips zero windows.
fn mul_base_vartime(scalar: &Scalar) -> JacobianPoint {
    const WINDOW_SIZE: usize = 6;
    const MASK: u64 = (1 << (WINDOW_SIZE + 1)) - 1;
    let rows = &table::PRECOMPUTED.0;

    let bytes = scalar_bytes(scalar);
    let wvalue = booth_recode_w6((u64::from(bytes[0]) << 1) & MASK);
    let mut p = match table_entry(&rows[0], wvalue) {
        Some(t) => JacobianPoint {
            x: t.x,
            y: t.y,
            z: FieldElement::ONE.to_montgomery_limbs(),
        },
        None => JacobianPoint::default(),
    };
    let p_ptr = &raw mut p;

    let mut index = WINDOW_SIZE;
    for row in &rows[1..] {
        let wvalue = booth_recode_w6(window(&bytes, index, MASK));
        index += WINDOW_SIZE;
        let Some(t) = table_entry(row, wvalue) else {
            continue;
        };
        // As in `mul_base`, `p` sums smaller multiples of the generator than `t` holds, so the two
        // are never the same point other than infinity.
        // SAFETY: `p_ptr` points to `p` and `t` is a local point.
        unsafe { point_add_affine(p_ptr, p_ptr, &raw const t) };
    }

    p
}

/// The signed table entry for the recoded window `wvalue`, or `None` for a zero digit.
fn table_entry(row: &[[u64; 12]; 32], wvalue: u64) -> Option<AffinePoint> {
    let digit = usize::try_from(wvalue >> 1).expect("a recoded digit is at most 32");
    let entry = &row[digit.checked_sub(1)?];
    let (x, y) = entry.split_at(6);
    let mut point = AffinePoint {
        x: x.try_into().expect("six limbs"),
        y: y.try_into().expect("six limbs"),
    };
    if wvalue & 1 == 1 {
        point.y = neg(&point.y);
    }
    Some(point)
}

/// The window width of the digits of [`lincomb_vartime`].
#[cfg(feature = "alloc")]
const WNAF_WINDOW_SIZE: usize = 5;

/// A digit can sit at any bit of the 384-bit scalar, and its carry can add one more digit up to a
/// window above it.
#[cfg(feature = "alloc")]
const WNAF_LENGTH: usize = 384 + WNAF_WINDOW_SIZE;

/// The width-5 non-adjacent form of `scalar`, least significant digit first: odd digits in
/// `-15..=15`, each followed by at least four zeros.
#[cfg(feature = "alloc")]
fn wnaf(scalar: &Scalar) -> [i8; WNAF_LENGTH] {
    const WIDTH: i8 = 1 << WNAF_WINDOW_SIZE;
    const MASK: u64 = (1 << WNAF_WINDOW_SIZE) - 1;

    let bytes = scalar_bytes(scalar);
    // The seventh limb stays zero, for the windows above bit 384 that carries reach.
    let mut limbs = [0u64; 7];
    for (limb, chunk) in limbs.iter_mut().zip(bytes[..48].chunks_exact(8)) {
        *limb = u64::from_le_bytes(chunk.try_into().expect("chunks of eight bytes"));
    }

    let mut digits = [0i8; WNAF_LENGTH];
    let mut carry = 0;
    let mut position = 0;
    while position < WNAF_LENGTH {
        let (limb, bit) = (position / 64, position % 64);
        let mut bits = limbs[limb] >> bit;
        if bit > 64 - WNAF_WINDOW_SIZE && limb + 1 < limbs.len() {
            bits |= limbs[limb + 1] << (64 - bit);
        }
        let window = carry + (bits & MASK);
        if window & 1 == 0 {
            position += 1;
            continue;
        }
        #[allow(
            clippy::cast_possible_truncation,
            clippy::cast_possible_wrap,
            reason = "the window is below 32"
        )]
        let window = window as i8;
        if window < WIDTH / 2 {
            carry = 0;
            digits[position] = window;
        } else {
            carry = 1;
            digits[position] = window - WIDTH;
        }
        position += WNAF_WINDOW_SIZE;
    }
    digits
}

/// `(2i + 1) * point` for `i` in `0..8`, the multiples that the digits of [`wnaf`] select.
#[cfg(feature = "alloc")]
fn odd_multiples(point: &JacobianPoint) -> [JacobianPoint; 8] {
    let mut multiples = [*point; 8];
    let mut double = JacobianPoint::default();
    let m = multiples.as_mut_ptr();
    // SAFETY: every index is below 8, so all pointers are within `multiples`.
    unsafe {
        point_double(&raw mut double, m);
        for i in 1..8 {
            point_add(m.add(i), m.add(i - 1), &raw const double);
        }
    }
    multiples
}

/// `x1 * k1 + ... + xn * kn` in variable time, with interleaved width-5 wNAF digits, so all
/// points share the doublings.
///
/// It uses the full `point_add`, which is correct for every pair of inputs. The mixed addition
/// would be faster, but it fails when the sum so far equals the table point, and the inputs come
/// from the caller.
#[cfg(feature = "alloc")]
fn lincomb_vartime(points_and_scalars: &[(ProjectivePoint, Scalar)]) -> JacobianPoint {
    let tables: Vec<_> = points_and_scalars
        .iter()
        .map(|(point, _)| odd_multiples(&to_jacobian(point)))
        .collect();
    let digits: Vec<_> = points_and_scalars
        .iter()
        .map(|(_, scalar)| wnaf(scalar))
        .collect();

    let mut sum = JacobianPoint::default();
    let sum_ptr = &raw mut sum;
    let mut sum_is_infinity = true;
    for position in (0..WNAF_LENGTH).rev() {
        if !sum_is_infinity {
            // SAFETY: `sum_ptr` points to `sum`.
            unsafe { point_double(sum_ptr, sum_ptr) };
        }
        for (table, digits) in tables.iter().zip(&digits) {
            let digit = digits[position];
            if digit == 0 {
                continue;
            }
            let mut term = table[usize::from(digit.unsigned_abs() / 2)];
            if digit < 0 {
                term.y = neg(&term.y);
            }
            // SAFETY: `sum_ptr` points to `sum` and `term` is a local point.
            unsafe { point_add(sum_ptr, sum_ptr, &raw const term) };
            sum_is_infinity = false;
        }
    }
    sum
}

/// `(X : Y : Z)` with x = X/Z and y = Y/Z, to Jacobian `(X·Z, Y·Z², Z)` with x = X/Z² and
/// y = Y/Z³. The identity `(0 : 1 : 0)` becomes `(0, 0, 0)`, BoringSSL's infinity.
fn to_jacobian(point: &ProjectivePoint) -> JacobianPoint {
    let (x, y, z) = point.projective_coordinates();
    JacobianPoint {
        x: x.multiply(z).to_montgomery_limbs(),
        y: y.multiply(&z.square()).to_montgomery_limbs(),
        z: z.to_montgomery_limbs(),
    }
}

/// The inverse of [`to_jacobian`]: `(X·Z : Y : Z³)`. Infinity can come back with any X and Y, so
/// Y is set to one for `primeorder`'s identity `(0 : 1 : 0)`.
fn from_jacobian(point: &JacobianPoint) -> ProjectivePoint {
    let x = FieldElement::from_montgomery_limbs(point.x);
    let y = FieldElement::from_montgomery_limbs(point.y);
    let z = FieldElement::from_montgomery_limbs(point.z);
    let is_infinity = z.is_zero();
    ProjectivePoint::from_projective_unchecked(
        x.multiply(&z),
        FieldElement::conditional_select(&y, &FieldElement::ONE, is_infinity),
        z.square().multiply(&z),
    )
}

/// Multiplication with BoringSSL's nistz code. Constant-time linear combinations keep
/// `primeorder`'s generic code.
#[derive(Clone, Copy, Debug)]
pub struct Backend;

impl MulBackend<NistP384> for Backend {
    #[inline]
    fn mul(point: &ProjectivePoint, k: &Scalar) -> ProjectivePoint {
        from_jacobian(&windowed_mul(&to_jacobian(point), k))
    }

    #[inline]
    fn mul_by_generator(k: &Scalar) -> ProjectivePoint {
        from_jacobian(&mul_base(k))
    }

    #[inline]
    fn mul_by_generator_vartime(k: &Scalar) -> ProjectivePoint {
        from_jacobian(&mul_base_vartime(k))
    }

    /// `ecp_nistz384_points_mul_public`, which ECDSA verification uses.
    #[inline]
    fn mul_by_generator_and_mul_add_vartime(
        a: &Scalar,
        b_scalar: &Scalar,
        b_point: &ProjectivePoint,
    ) -> ProjectivePoint {
        let mut sum = mul_base_vartime(a);
        let b_term = windowed_mul(&to_jacobian(b_point), b_scalar);
        let sum_ptr = &raw mut sum;
        // `point_add` is correct for equal points and infinity, so `a * G` may be `±b * P`.
        // SAFETY: `sum_ptr` points to `sum` and `b_term` is a local point.
        unsafe { point_add(sum_ptr, sum_ptr, &raw const b_term) };
        from_jacobian(&sum)
    }

    #[cfg(feature = "alloc")]
    #[inline]
    fn lincomb_vartime(points_and_scalars: &[(ProjectivePoint, Scalar)]) -> ProjectivePoint {
        from_jacobian(&lincomb_vartime(points_and_scalars))
    }
}

#[cfg(test)]
mod tests {
    extern crate alloc;

    use super::{
        AffinePoint, FieldElement, JacobianPoint, Limbs, point_add, point_add_affine, point_double,
        table::PRECOMPUTED,
    };
    use crate::{FieldBytes, ProjectivePoint, Scalar};
    use alloc::vec::Vec;
    use elliptic_curve::{
        ff::{Field, PrimeField},
        group::Group,
        sec1::ToSec1Point,
    };

    const VECTORS: &str = include_str!("../../asm/p384-nistz_tests.txt");

    /// BoringSSL's big-endian hex of the raw limbs.
    fn parse_limbs(hex: &str) -> Limbs {
        assert_eq!(hex.len(), 96, "{hex}");
        let mut limbs = [0; 6];
        for (i, limb) in limbs.iter_mut().enumerate() {
            let start = (5 - i) * 16;
            *limb = u64::from_str_radix(&hex[start..start + 16], 16).unwrap();
        }
        limbs
    }

    /// The affine x and y in Montgomery form, (0, 0) for the identity, like `PointToAffine` in
    /// BoringSSL's tests.
    fn affine_limbs(point: &ProjectivePoint) -> [Limbs; 2] {
        if bool::from(point.is_identity()) {
            return [[0; 6]; 2];
        }
        let encoded = point.to_sec1_point(false);
        let bytes = encoded.as_bytes();
        let coordinate = |range: core::ops::Range<usize>| {
            let repr = FieldBytes::try_from(&bytes[range]).unwrap();
            FieldElement::from_repr(repr).unwrap().to_montgomery_limbs()
        };
        [coordinate(1..49), coordinate(49..97)]
    }

    fn jacobian_affine_limbs(point: &JacobianPoint) -> [Limbs; 2] {
        affine_limbs(&super::from_jacobian(point))
    }

    struct PointAddVector {
        a: JacobianPoint,
        b: JacobianPoint,
        result: [Limbs; 2],
    }

    fn point_add_vectors() -> Vec<PointAddVector> {
        let mut vectors = Vec::new();
        for block in VECTORS.split("\n\n") {
            let fields: Vec<(&str, &str)> = block
                .lines()
                .filter(|line| !line.starts_with('#'))
                .filter_map(|line| line.split_once(" = "))
                .collect();
            if fields.first() != Some(&("Test", "PointAdd")) {
                continue;
            }
            let field =
                |name: &str| parse_limbs(fields.iter().find(|(key, _)| *key == name).unwrap().1);
            vectors.push(PointAddVector {
                a: JacobianPoint {
                    x: field("A.X"),
                    y: field("A.Y"),
                    z: field("A.Z"),
                },
                b: JacobianPoint {
                    x: field("B.X"),
                    y: field("B.Y"),
                    z: field("B.Z"),
                },
                result: [field("Result.X"), field("Result.Y")],
            });
        }
        vectors
    }

    fn to_affine_point(limbs: [Limbs; 2]) -> AffinePoint {
        AffinePoint {
            x: limbs[0],
            y: limbs[1],
        }
    }

    /// The same checks as `TestPointAdd` in BoringSSL's `p384-nistz_test.cc`, including the
    /// aliased outputs.
    #[test]
    fn boringssl_point_add_vectors() {
        let vectors = point_add_vectors();
        assert_eq!(vectors.len(), 21);
        for (i, vector) in vectors.iter().enumerate() {
            let mut out = JacobianPoint::default();
            let out_ptr = &raw mut out;
            let (a, b) = (&raw const vector.a, &raw const vector.b);
            // SAFETY: every pointer points to a live `JacobianPoint` or `AffinePoint`.
            unsafe {
                point_add(out_ptr, a, b);
                assert_eq!(
                    jacobian_affine_limbs(&out),
                    vector.result,
                    "vector {i}, a + b"
                );
                point_add(out_ptr, b, a);
                assert_eq!(
                    jacobian_affine_limbs(&out),
                    vector.result,
                    "vector {i}, b + a"
                );
                out = vector.a;
                point_add(out_ptr, out_ptr, b);
                assert_eq!(
                    jacobian_affine_limbs(&out),
                    vector.result,
                    "vector {i}, out = a"
                );
                out = vector.b;
                point_add(out_ptr, a, out_ptr);
                assert_eq!(
                    jacobian_affine_limbs(&out),
                    vector.result,
                    "vector {i}, out = b"
                );

                let a_affine = to_affine_point(jacobian_affine_limbs(&vector.a));
                let b_affine = to_affine_point(jacobian_affine_limbs(&vector.b));
                let a_is_infinity = a_affine.x == [0; 6] && a_affine.y == [0; 6];
                let same = a_affine.x == b_affine.x && a_affine.y == b_affine.y;
                // `point_add_affine` does not work when a == b, unless both are infinity.
                if !same || a_is_infinity {
                    point_add_affine(out_ptr, a, &raw const b_affine);
                    assert_eq!(
                        jacobian_affine_limbs(&out),
                        vector.result,
                        "vector {i}, a + b affine"
                    );
                    out = vector.b;
                    point_add_affine(out_ptr, out_ptr, &raw const a_affine);
                    assert_eq!(
                        jacobian_affine_limbs(&out),
                        vector.result,
                        "vector {i}, b + a affine"
                    );
                }

                if vector.a.x == vector.b.x && vector.a.y == vector.b.y && vector.a.z == vector.b.z
                {
                    out = vector.a;
                    point_double(out_ptr, out_ptr);
                    assert_eq!(jacobian_affine_limbs(&out), vector.result, "vector {i}, 2a");
                }
            }
        }
    }

    /// Every table entry is `j * 2^(6i) * G`, recomputed with `primeorder`'s generic code.
    #[test]
    fn base_point_table() {
        let mut row_base = Scalar::ONE;
        for (i, row) in PRECOMPUTED.0.iter().enumerate() {
            for (j, entry) in row.iter().enumerate() {
                let multiple = row_base * Scalar::from(j as u64 + 1);
                let expected = ProjectivePoint::GENERATOR.mul_generic(&multiple);
                let [x, y] = affine_limbs(&expected);
                assert_eq!(entry[..6], x, "row {i}, entry {j}");
                assert_eq!(entry[6..], y, "row {i}, entry {j}");
            }
            row_base *= Scalar::from(64u64);
        }
    }

    /// The scalars of BoringSSL's `BoothWindows` test, both sides of a sign change, windows that
    /// span bytes and limbs, and the carry at bit 384, plus small scalars and the largest ones.
    fn edge_scalars() -> Vec<Scalar> {
        let mut scalars: Vec<Scalar> = (0..=70u64).map(Scalar::from).collect();
        for bit in [5u64, 6, 7, 8, 63, 64, 127, 128, 377, 378, 383] {
            let power = Field::pow_vartime(&Scalar::from(2u64), [bit]);
            scalars.extend([power - Scalar::ONE, power, power + Scalar::ONE]);
        }
        scalars.extend([-Scalar::ONE, -Scalar::from(2u64), -Scalar::from(3u64)]);
        let mut pseudo_random = Scalar::from(0x5eed_u64);
        for _ in 0..100 {
            pseudo_random = pseudo_random.square() + Scalar::from(0x9e37_79b9_u64);
            scalars.push(pseudo_random);
        }
        scalars
    }

    #[test]
    fn mul_matches_the_generic_code() {
        let point = ProjectivePoint::GENERATOR.mul_generic(&Scalar::from(7u64));
        for (i, scalar) in edge_scalars().iter().enumerate() {
            assert_eq!(point * scalar, point.mul_generic(scalar), "scalar {i}");
            assert_eq!(
                ProjectivePoint::mul_by_generator(scalar),
                ProjectivePoint::GENERATOR.mul_generic(scalar),
                "scalar {i}"
            );
            assert_eq!(
                ProjectivePoint::IDENTITY * scalar,
                ProjectivePoint::IDENTITY,
                "scalar {i}"
            );
        }
    }

    /// Terms that are equal, opposite or infinity, so the final `point_add` meets every special
    /// case, plus pairs of edge scalars.
    #[test]
    fn mul_by_generator_vartime_matches_the_generic_code() {
        use alloc::vec;
        use elliptic_curve::ops::MulByGeneratorVartime;

        let scalars = edge_scalars();
        for (i, scalar) in scalars.iter().enumerate() {
            assert_eq!(
                ProjectivePoint::mul_by_generator_vartime(scalar),
                ProjectivePoint::GENERATOR.mul_generic(scalar),
                "scalar {i}"
            );
        }

        let g = ProjectivePoint::GENERATOR;
        let p = g.mul_generic(&scalars[150]);
        let a = scalars[151];
        let mut cases = vec![
            (Scalar::ZERO, Scalar::ZERO, p),
            (a, Scalar::ZERO, p),
            (Scalar::ZERO, a, p),
            (a, a, ProjectivePoint::IDENTITY),
            (a, -a, g),
            (a, a, -g),
        ];
        for (i, scalar) in scalars.iter().enumerate() {
            cases.push((*scalar, scalars[scalars.len() - 1 - i], p));
            cases.push((*scalar, *scalar, g));
            cases.push((*scalar, -*scalar, g));
        }
        for (i, (a, b, point)) in cases.iter().enumerate() {
            assert_eq!(
                ProjectivePoint::mul_by_generator_and_mul_add_vartime(a, b, point),
                g.mul_generic(a) + point.mul_generic(b),
                "case {i}"
            );
        }
    }

    /// Sums that cancel out, repeated points, the identity and zero scalars, so `point_add` meets
    /// equal points, opposite points and infinity, plus a batch of the server's size.
    #[cfg(feature = "alloc")]
    #[test]
    fn lincomb_vartime_matches_the_generic_code() {
        use alloc::vec;
        use elliptic_curve::ops::LinearCombination;

        let scalars = edge_scalars();
        let point = |i: usize| ProjectivePoint::GENERATOR.mul_generic(&scalars[i + 100]);
        let p = point(0);
        let mut cases: Vec<Vec<(ProjectivePoint, Scalar)>> = vec![
            vec![],
            vec![(ProjectivePoint::IDENTITY, scalars[150])],
            vec![(p, Scalar::ZERO)],
            vec![(p, scalars[150]), (p, -scalars[150])],
            vec![(p, scalars[150]), (-p, scalars[150])],
            vec![(p, scalars[151]), (p, scalars[151])],
            vec![
                (p, Scalar::ONE),
                (p.double(), Scalar::ONE),
                (-p, Scalar::from(3u64)),
            ],
            vec![
                (ProjectivePoint::GENERATOR, -Scalar::ONE),
                (ProjectivePoint::IDENTITY, Scalar::ONE),
            ],
        ];
        for scalar in &scalars {
            cases.push(vec![(p, *scalar)]);
            cases.push(vec![(p, *scalar), (ProjectivePoint::GENERATOR, -*scalar)]);
        }
        cases.push(
            (0..25)
                .map(|i| (point(i), scalars[i * 7 % scalars.len()]))
                .collect(),
        );

        for (i, case) in cases.iter().enumerate() {
            let expected = ProjectivePoint::lincomb_vartime_generic(case);
            let result = super::from_jacobian(&super::lincomb_vartime(case));
            assert_eq!(result.to_affine(), expected.to_affine(), "case {i}");
            assert_eq!(
                ProjectivePoint::lincomb_vartime(case.as_slice()).to_affine(),
                expected.to_affine(),
                "case {i} through LinearCombination"
            );
        }
    }

    /// The identity that comes out of the assembly must work in `primeorder`'s formulas. The
    /// comparisons are affine, because projective equality holds for `(0 : 0 : 0)` and any point.
    #[test]
    fn identity_result_is_usable() {
        let generator = ProjectivePoint::GENERATOR.to_affine();
        for zero in [
            ProjectivePoint::GENERATOR * Scalar::ZERO,
            ProjectivePoint::mul_by_generator(&Scalar::ZERO),
            ProjectivePoint::IDENTITY * Scalar::from(5u64),
        ] {
            assert_eq!((zero + ProjectivePoint::GENERATOR).to_affine(), generator);
            assert_eq!(
                zero.double().to_affine(),
                ProjectivePoint::IDENTITY.to_affine()
            );
        }
    }
}
