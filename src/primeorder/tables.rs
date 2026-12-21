//! Precomputed tables.

#[cfg(feature = "precomputed-tables")]
mod basepoint;
mod lookup;
mod radix16;

pub use lookup::LookupTable;
pub use radix16::{Radix16Decomposition, Radix16Digits};

#[cfg(feature = "precomputed-tables")]
pub use basepoint::BasepointTable;
