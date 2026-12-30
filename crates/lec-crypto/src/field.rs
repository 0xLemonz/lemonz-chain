//! Pallas `Fp` / Vesta scalar `Fq` field and curve helpers.

use crate::error::CryptoError;
use ff::PrimeField;
use group::Curve;
use group::GroupEncoding;
use pasta_curves::{pallas, Fp, Fq};

pub use pasta_curves::{pallas as pallas_curve, vesta as vesta_curve};

/// Canonical little-endian `Fp` (Pallas base field) from 32 bytes.
pub fn fp_from_repr(bytes: &[u8; 32]) -> Result<Fp, CryptoError> {
    Option::<Fp>::from(Fp::from_repr(*bytes))
        .ok_or(CryptoError::InvalidEncoding("non-canonical Fp"))
}

/// Canonical little-endian 32-byte encoding of an `Fp` element.
pub fn fp_to_repr(f: Fp) -> [u8; 32] {
    let r = f.to_repr();
    let mut out = [0u8; 32];
    out.copy_from_slice(r.as_ref());
    out
}

/// Wide-reduction `Fp` from 64 uniform bytes.
pub fn fp_from_uniform_bytes(bytes: &[u8; 64]) -> Fp {
    use ff::FromUniformBytes;
    Fp::from_uniform_bytes(bytes)
}

/// `Fp::from(u64)`.
pub fn fp_from_u64(v: u64) -> Fp {
    Fp::from(v)
}

/// Canonical little-endian `Fq` (Pallas scalar field) from 32 bytes.
pub fn fq_from_repr(bytes: &[u8; 32]) -> Result<Fq, CryptoError> {
    Option::<Fq>::from(Fq::from_repr(*bytes)).ok_or(CryptoError::InvalidScalar)
}

/// Canonical little-endian 32-byte encoding of a scalar.
pub fn fq_to_repr(s: Fq) -> [u8; 32] {
    let r = s.to_repr();
    let mut out = [0u8; 32];
    out.copy_from_slice(r.as_ref());
    out
}

/// Wide-reduction scalar from 64 uniform bytes.
pub fn fq_from_uniform_bytes(bytes: &[u8; 64]) -> Fq {
    use ff::FromUniformBytes;
    Fq::from_uniform_bytes(bytes)
}

/// Decode a compressed Pallas point (32 bytes).
pub fn point_from_bytes(bytes: &[u8; 32]) -> Result<pallas::Point, CryptoError> {
    let affine = Option::<pallas::Affine>::from(pallas::Affine::from_bytes(bytes))
        .ok_or(CryptoError::InvalidPoint)?;
    Ok(affine.into())
}

/// Encode a Pallas point in compressed 32-byte form.
pub fn point_to_bytes(point: &pallas::Point) -> [u8; 32] {
    let mut out = [0u8; 32];
    out.copy_from_slice(point.to_affine().to_bytes().as_ref());
    out
}

/// `[scalar] · G` with the Pallas group generator.
pub fn scalar_mul_base(scalar: Fq) -> pallas::Point {
    use group::Group;
    pallas::Point::generator() * scalar
}

/// Identity check.
pub fn is_identity(point: &pallas::Point) -> bool {
    use group::Group;
    *point == pallas::Point::identity()
}
