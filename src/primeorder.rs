//! Generic prime order curve arithmetic, vendored from [`primeorder`] 0.14.0.
//!
//! [`MulBackend`] has two more hooks than upstream, `mul` and `lincomb_vartime`, and
//! [`ProjectivePoint`] has raw coordinate accessors, so that the nistz backend can replace
//! the generic multiplication. [`PrimeCurveParams::field_sqrt`] and
//! `osswu::OsswuMap::pow_c1` are hooks for faster square roots in point decompression and
//! hash to curve.
//!
//! [`primeorder`]: https://crates.io/crates/primeorder

pub mod mul_backend;
#[cfg(feature = "hash2curve")]
pub mod osswu;
pub mod point_arithmetic;

mod affine;
mod projective;
mod tables;

pub use crate::primeorder::{
    affine::AffinePoint,
    mul_backend::MulBackend,
    projective::ProjectivePoint,
    tables::{LookupTable, Radix16Decomposition, Radix16Digits},
};
pub use elliptic_curve::{
    self, Field, FieldBytes, PrimeCurve, PrimeField, Scalar,
    array::{self, ArraySize, sizes::U1},
    bigint::{ByteOrder, modular::Retrieve},
    hazmat::FieldArithmetic,
    ops::Double,
};
pub use primefield::{FieldExt, PrimeFieldExt};
pub use wnaf::{self, WnafSize};

use elliptic_curve::{Curve, CurveArithmetic, sec1};

#[cfg(feature = "precomputed-tables")]
pub use crate::primeorder::tables::BasepointTable;

/// Parameters for elliptic curves of prime order which can be described by the short Weierstrass
/// equation.
pub trait PrimeCurveParams:
    Curve<FieldBytesSize: sec1::ModulusSize>
    + CurveArithmetic<
        AffinePoint = AffinePoint<Self>,
        ProjectivePoint = ProjectivePoint<Self>,
        Scalar: PrimeFieldExt + WnafSize,
    > + FieldArithmetic<FieldElement: PrimeFieldExt>
    + PrimeCurve
{
    /// [Point arithmetic](point_arithmetic) implementation, might be optimized for this specific curve
    type PointArithmetic: point_arithmetic::PointArithmetic<Self>;

    /// Scalar arithmetic backend implementation.
    type Backend: MulBackend<Self>;

    /// Coefficient `a` in the curve equation.
    const EQUATION_A: Self::FieldElement;

    /// Coefficient `b` in the curve equation.
    const EQUATION_B: Self::FieldElement;

    /// Generator point's affine coordinates: (x, y).
    const GENERATOR: (Self::FieldElement, Self::FieldElement);

    /// Square root in the base field, which point decompression uses.
    ///
    /// This is overridable to make it possible to plug in curve-specific code.
    #[inline]
    fn field_sqrt(x: &Self::FieldElement) -> elliptic_curve::subtle::CtOption<Self::FieldElement> {
        x.sqrt()
    }
}

/// Trait for specifying a constant-time basepoint table for a given curve.
#[cfg(feature = "precomputed-tables")]
pub trait PrimeCurveWithBasepointTable<const WINDOW_SIZE: usize>:
    PrimeCurve + CurveArithmetic
{
    /// Basepoint table for this curve.
    const BASEPOINT_TABLE: &'static BasepointTable<
        <Self as CurveArithmetic>::ProjectivePoint,
        WINDOW_SIZE,
    >;
}
