//! RedPallas / RedDSA signatures on Pallas (Blueprint §3.1).
//!
//! * `ak = [ask]·G`; `rk = RandomizePublic(alpha, ak) = ak + [alpha]·G`.
//! * Challenge `c = H(D_REDPALLAS || R || pk || msg) → Fq` via 64-byte BLAKE3 XOF and
//!   wide reduction.
//! * Signature `(R, s)` with `s = r + c·ask`, verified by `[s]·G == R + [c]·pk`.
//! * Wire signature is 64 bytes: `R` compressed (32 B) || `s` canonical LE (32 B).

use crate::domains::xof;
use crate::error::CryptoError;
use crate::field::{
    fq_from_repr, fq_from_uniform_bytes, fq_to_repr, point_from_bytes, point_to_bytes,
    scalar_mul_base,
};
use pasta_curves::{pallas, Fq};
use rand_core06::{OsRng, RngCore};

/// Domain-separated challenge scalar.
pub fn challenge(r_bytes: &[u8; 32], pk_bytes: &[u8; 32], msg: &[u8]) -> Fq {
    let wide = xof(crate::domains::D_REDPALLAS, &[r_bytes, pk_bytes, msg], 64);
    let mut buf = [0u8; 64];
    buf.copy_from_slice(&wide);
    fq_from_uniform_bytes(&buf)
}

/// Random scalar from the OS CSPRNG.
pub fn random_scalar() -> Fq {
    let mut wide = [0u8; 64];
    OsRng.fill_bytes(&mut wide);
    fq_from_uniform_bytes(&wide)
}

/// Derive the public key `ak = [ask]·G`.
pub fn public_key(ask: Fq) -> pallas::Point {
    scalar_mul_base(ask)
}

/// `RandomizePublic(alpha, ak) = ak + [alpha]·G`.
pub fn randomize_public(ak: &pallas::Point, alpha: Fq) -> pallas::Point {
    *ak + scalar_mul_base(alpha)
}

/// `RandomizeSecret(alpha, ask) = ask + alpha` (the signer-side randomization).
pub fn randomize_secret(ask: Fq, alpha: Fq) -> Fq {
    ask + alpha
}

/// RedPallas signature.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Signature {
    pub r_bytes: [u8; 32],
    pub s: Fq,
}

impl Signature {
    /// Canonical 64-byte wire form: `R || s`.
    pub fn to_bytes(&self) -> [u8; 64] {
        let mut out = [0u8; 64];
        out[..32].copy_from_slice(&self.r_bytes);
        out[32..].copy_from_slice(&fq_to_repr(self.s));
        out
    }

    /// Strict decode: 64 bytes, valid Pallas point `R`, canonical scalar `s`.
    pub fn from_bytes(bytes: &[u8; 64]) -> Result<Self, CryptoError> {
        let mut r_bytes = [0u8; 32];
        r_bytes.copy_from_slice(&bytes[..32]);
        // R must be a valid non-identity point on Pallas.
        let r_point = point_from_bytes(&r_bytes)?;
        if crate::field::is_identity(&r_point) {
            return Err(CryptoError::InvalidPoint);
        }
        let mut s_bytes = [0u8; 32];
        s_bytes.copy_from_slice(&bytes[32..]);
        let s = fq_from_repr(&s_bytes)?;
        Ok(Signature { r_bytes, s })
    }
}

/// Sign `msg` with `ask` using OS randomness for the nonce.
pub fn sign(ask: Fq, msg: &[u8]) -> [u8; 64] {
    let mut nonce = [0u8; 64];
    OsRng.fill_bytes(&mut nonce);
    let r = fq_from_uniform_bytes(&nonce);
    sign_with_nonce(ask, msg, r).to_bytes()
}

/// Deterministic-nonce signing helper (used by tests / vectors only).
pub fn sign_with_nonce(ask: Fq, msg: &[u8], r: Fq) -> Signature {
    let r_point = scalar_mul_base(r);
    let r_bytes = point_to_bytes(&r_point);
    let ak = public_key(ask);
    let pk_bytes = point_to_bytes(&ak);
    let c = challenge(&r_bytes, &pk_bytes, msg);
    let s = r + c * ask;
    Signature { r_bytes, s }
}

/// Verify a 64-byte RedPallas signature under `pk` (compressed 32-byte Pallas point).
pub fn verify(pk_bytes: &[u8; 32], msg: &[u8], sig_bytes: &[u8; 64]) -> Result<(), CryptoError> {
    let pk = point_from_bytes(pk_bytes)?;
    if crate::field::is_identity(&pk) {
        return Err(CryptoError::InvalidPoint);
    }
    verify_point(&pk, msg, sig_bytes)
}

/// Verify a signature under a decoded Pallas point.
pub fn verify_point(
    pk: &pallas::Point,
    msg: &[u8],
    sig_bytes: &[u8; 64],
) -> Result<(), CryptoError> {
    let sig = Signature::from_bytes(sig_bytes)?;
    let pk_bytes = point_to_bytes(pk);
    let c = challenge(&sig.r_bytes, &pk_bytes, msg);
    let r_point = point_from_bytes(&sig.r_bytes)?;
    let lhs = scalar_mul_base(sig.s);
    let rhs = r_point + *pk * c;
    if lhs == rhs {
        Ok(())
    } else {
        Err(CryptoError::InvalidEncoding(
            "RedPallas signature verification failed",
        ))
    }
}
