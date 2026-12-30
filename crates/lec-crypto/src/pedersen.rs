//! Pedersen value commitment on Pallas: `cv = v·V + rcv·R` (Blueprint §3.4).
//!
//! Generators `V` and `R` are deterministically derived by hash-to-curve with the
//! domain-separated prefixes `LEC-v1-pedersen-v` and `LEC-v1-pedersen-r` (no trusted setup).

use crate::domains::{D_PEDERSEN_R, D_PEDERSEN_V};
use crate::error::CryptoError;
use crate::field::{fq_from_repr, fq_to_repr, point_from_bytes, point_to_bytes};
use pasta_curves::arithmetic::CurveExt;
use pasta_curves::{pallas, Fq};
use std::sync::OnceLock;

fn generator(domain: &'static str, msg: &[u8]) -> pallas::Point {
    let hash = pallas::Point::hash_to_curve(domain);
    hash(msg)
}

/// Generator `V` for the value component.
pub fn generator_v() -> pallas::Point {
    static CACHE: OnceLock<pallas::Point> = OnceLock::new();
    *CACHE.get_or_init(|| generator(D_PEDERSEN_V, b"V"))
}

/// Generator `R` for the blinding component.
pub fn generator_r() -> pallas::Point {
    static CACHE: OnceLock<pallas::Point> = OnceLock::new();
    *CACHE.get_or_init(|| generator(D_PEDERSEN_R, b"R"))
}

/// Pedersen value commitment `cv = v·V + rcv·R`.
pub fn value_commit(v_lem: u64, rcv: Fq) -> pallas::Point {
    generator_v() * Fq::from(v_lem) + generator_r() * rcv
}

/// Compressed 32-byte Pedersen value commitment.
pub fn value_commit_bytes(v_lem: u64, rcv: Fq) -> [u8; 32] {
    point_to_bytes(&value_commit(v_lem, rcv))
}

/// Run-time blinding scalar from 32 canonical bytes.
pub fn rcv_from_repr(bytes: &[u8; 32]) -> Result<Fq, CryptoError> {
    fq_from_repr(bytes)
}

/// Canonical bytes of a blinding scalar.
pub fn rcv_to_repr(rcv: Fq) -> [u8; 32] {
    fq_to_repr(rcv)
}

/// Verify that `cv_bytes` is a valid non-identity Pallas point.
pub fn validate_commitment(cv_bytes: &[u8; 32]) -> Result<pallas::Point, CryptoError> {
    let p = point_from_bytes(cv_bytes)?;
    if crate::field::is_identity(&p) {
        return Err(CryptoError::InvalidPoint);
    }
    Ok(p)
}
