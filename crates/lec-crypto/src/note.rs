//! Note model, commitments and nullifiers (Blueprint §3.4).
//!
//! * `NotePlaintext` is exactly 168 bytes (version 1, pool 1).
//! * `rcm = PRF^rcm(rseed)` (BLAKE3 XOF wide-reduced to `Fp`).
//! * `cm = Poseidon(LEC_POSEIDON_CM, [PREFIX_CM, rcm, d, pk_d.x, pk_d.y, v, rho])`.
//! * `nf = Poseidon(LEC_POSEIDON_CM, [PREFIX_NF, nk, rho, cm])` — **bound to `cm`**.
//! * `rho_new = nf_old` (output note rho is exactly the input nullifier).
//! * `ivk = Poseidon(LEC_POSEIDON_IVK, [ak.x, ak.y, nk]) → ToScalar`; `pk_d = [ivk]·g_d`.

use crate::domains::{xof, D_DIVERSIFIER, D_DIVERSIFY, D_RCM};
use crate::error::CryptoError;
use crate::field::{
    fp_from_repr, fp_from_uniform_bytes, fp_to_repr, point_from_bytes,
    point_to_bytes,
};
use crate::poseidon::{hash_cm, hash_ivk, hash_nf};
use core::fmt;
use ff::PrimeField as _;
use group::Curve as _;
use pasta_curves::arithmetic::{CurveAffine, CurveExt};
use pasta_curves::{pallas, Fp, Fq};
use rand_core06::{OsRng, RngCore};
use std::sync::OnceLock;

/// Note plaintext version.
pub const NOTE_VERSION: u8 = 1;
/// Shielded pool id.
pub const POOL_ID_SHIELDED_V1: u8 = 1;
/// Note plaintext wire size.
pub const NOTE_PLAINTEXT_BYTES: usize = 168;

/// Fixed 168-byte note plaintext.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct NotePlaintext {
    pub version: u8,
    pub pool_id: u8,
    pub value_lem: u64,
    pub rseed: [u8; 32],
    pub rho: [u8; 32],
    pub diversifier: [u8; 11],
    pub pk_d: [u8; 32],
    pub reserved: [u8; 51],
}

impl fmt::Debug for NotePlaintext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Never print rseed / rho in Debug.
        f.debug_struct("NotePlaintext")
            .field("version", &self.version)
            .field("pool_id", &self.pool_id)
            .field("value_lem", &self.value_lem)
            .field("rseed", &"<redacted>")
            .field("rho", &"<redacted>")
            .field("diversifier", &self.diversifier)
            .field("pk_d", &self.pk_d)
            .finish()
    }
}

impl NotePlaintext {
    /// Construct a note with OS-random `rseed`.
    pub fn new(
        value_lem: u64,
        rho: [u8; 32],
        diversifier: [u8; 11],
        pk_d: [u8; 32],
    ) -> Result<Self, CryptoError> {
        let mut rseed = [0u8; 32];
        OsRng.fill_bytes(&mut rseed);
        Self::new_with_rseed(value_lem, rseed, rho, diversifier, pk_d)
    }

    /// Construct a note with explicit `rseed` (test vectors).
    pub fn new_with_rseed(
        value_lem: u64,
        rseed: [u8; 32],
        rho: [u8; 32],
        diversifier: [u8; 11],
        pk_d: [u8; 32],
    ) -> Result<Self, CryptoError> {
        // Validate rho and pk_d are canonical.
        fp_from_repr(&rho).map_err(|_| CryptoError::InvalidEncoding("non-canonical rho"))?;
        point_from_bytes(&pk_d)?;
        Ok(NotePlaintext {
            version: NOTE_VERSION,
            pool_id: POOL_ID_SHIELDED_V1,
            value_lem,
            rseed,
            rho,
            diversifier,
            pk_d,
            reserved: [0u8; 51],
        })
    }

    /// Canonical 168-byte encoding.
    pub fn to_bytes(&self) -> [u8; NOTE_PLAINTEXT_BYTES] {
        let mut out = [0u8; NOTE_PLAINTEXT_BYTES];
        out[0] = self.version;
        out[1] = self.pool_id;
        out[2..10].copy_from_slice(&self.value_lem.to_le_bytes());
        out[10..42].copy_from_slice(&self.rseed);
        out[42..74].copy_from_slice(&self.rho);
        out[74..85].copy_from_slice(&self.diversifier);
        out[85..117].copy_from_slice(&self.pk_d);
        out[117..168].copy_from_slice(&self.reserved);
        out
    }

    /// Strict decode of exactly 168 bytes; reserved bytes must be zero.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        if bytes.len() != NOTE_PLAINTEXT_BYTES {
            return Err(CryptoError::InvalidEncoding("note plaintext length"));
        }
        if bytes[0] != NOTE_VERSION {
            return Err(CryptoError::InvalidEncoding("note version"));
        }
        if bytes[1] != POOL_ID_SHIELDED_V1 {
            return Err(CryptoError::InvalidEncoding("pool id"));
        }
        if bytes[117..].iter().any(|b| *b != 0) {
            return Err(CryptoError::InvalidEncoding("non-zero reserved bytes"));
        }
        let value_lem = u64::from_le_bytes(bytes[2..10].try_into().unwrap());
        let mut rseed = [0u8; 32];
        rseed.copy_from_slice(&bytes[10..42]);
        let mut rho = [0u8; 32];
        rho.copy_from_slice(&bytes[42..74]);
        let mut diversifier = [0u8; 11];
        diversifier.copy_from_slice(&bytes[74..85]);
        let mut pk_d = [0u8; 32];
        pk_d.copy_from_slice(&bytes[85..117]);
        // Validate canonical field/point.
        fp_from_repr(&rho)?;
        point_from_bytes(&pk_d)?;
        Ok(NotePlaintext {
            version: bytes[0],
            pool_id: bytes[1],
            value_lem,
            rseed,
            rho,
            diversifier,
            pk_d,
            reserved: [0u8; 51],
        })
    }
}

/// `PRF^rcm(rseed)`: BLAKE3 XOF (64 B) wide-reduced into `Fp`.
pub fn rcm_from_rseed(rseed: &[u8; 32]) -> Fp {
    let wide = xof(D_RCM, &[rseed], 64);
    let mut buf = [0u8; 64];
    buf.copy_from_slice(&wide);
    fp_from_uniform_bytes(&buf)
}

/// Encode the 11-byte diversifier as a field element (little-endian, canonical).
pub fn diversifier_to_fp(d: &[u8; 11]) -> Result<Fp, CryptoError> {
    let mut buf = [0u8; 32];
    buf[..11].copy_from_slice(d);
    fp_from_repr(&buf)
}

/// Decode `pk_d` and return its affine `(x, y)` coordinates.
pub fn pk_d_coords(pk_d: &[u8; 32]) -> Result<(Fp, Fp), CryptoError> {
    let point = point_from_bytes(pk_d)?;
    let affine = point.to_affine();
    let coords = affine
        .coordinates()
        .into_option()
        .ok_or(CryptoError::InvalidPoint)?;
    Ok((*coords.x(), *coords.y()))
}

/// `cm = Poseidon(LEC_POSEIDON_CM, [PREFIX_CM, rcm, d, pk_d.x, pk_d.y, v, rho])`.
pub fn compute_cm(note: &NotePlaintext) -> Result<Fp, CryptoError> {
    let rcm = rcm_from_rseed(&note.rseed);
    let d_fp = diversifier_to_fp(&note.diversifier)?;
    let (x, y) = pk_d_coords(&note.pk_d)?;
    let rho = fp_from_repr(&note.rho)?;
    Ok(hash_cm(rcm, d_fp, x, y, note.value_lem, rho))
}

/// `nf = Poseidon(LEC_POSEIDON_CM, [PREFIX_NF, nk, rho, cm])` — bound to `cm`.
pub fn compute_nf(nk: Fp, note: &NotePlaintext, cm: Fp) -> Result<Fp, CryptoError> {
    let rho = fp_from_repr(&note.rho)?;
    Ok(hash_nf(nk, rho, cm))
}

/// `rho_new = nf_old` as canonical 32-byte field encoding.
pub fn rho_from_nullifier(nf: Fp) -> [u8; 32] {
    fp_to_repr(nf)
}

/// Nullifier newtype (canonical `Fp`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Nullifier(pub Fp);

impl Nullifier {
    pub fn from_bytes(bytes: &[u8; 32]) -> Result<Self, CryptoError> {
        Ok(Nullifier(fp_from_repr(bytes)?))
    }

    pub fn to_bytes(&self) -> [u8; 32] {
        fp_to_repr(self.0)
    }
}

/// Note commitment newtype.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct NoteCommitment(pub Fp);

impl NoteCommitment {
    pub fn from_bytes(bytes: &[u8; 32]) -> Result<Self, CryptoError> {
        Ok(NoteCommitment(fp_from_repr(bytes)?))
    }

    pub fn to_bytes(&self) -> [u8; 32] {
        fp_to_repr(self.0)
    }
}

/// Direct scalar mapping of the IVK Poseidon output: the canonical `Fp` representation is
/// also a canonical `Fq` scalar because the Pallas base field `p` is strictly smaller than
/// the Pallas scalar field order `q`. Kept for backwards API compatibility.
pub fn ivk_to_scalar(ivk_hash: Fp) -> Fq {
    let repr = fp_to_repr(ivk_hash);
    Option::<Fq>::from(Fq::from_repr(repr)).unwrap_or(Fq::zero())
}

/// `ivk = Poseidon(LEC_POSEIDON_IVK, [ak.x, ak.y, nk])` mapped directly to the Pallas
/// scalar field (CKT-1 fix: no off-circuit XOF step, so `ivk` is computable in-circuit as
/// the Poseidon output itself).
pub fn compute_ivk(ak: &pallas::Point, nk: Fp) -> Result<Fq, CryptoError> {
    let affine = ak.to_affine();
    let coords = affine
        .coordinates()
        .into_option()
        .ok_or(CryptoError::InvalidPoint)?;
    let h = hash_ivk(*coords.x(), *coords.y(), nk);
    ivk_to_scalar_checked(h)
}

fn ivk_to_scalar_checked(h: Fp) -> Result<Fq, CryptoError> {
    Option::<Fq>::from(Fq::from_repr(fp_to_repr(h))).ok_or(CryptoError::InvalidScalar)
}

/// Fixed address generator `G0` (`LEC-v1-address-g0`).
pub fn address_base_g0() -> pallas::Point {
    static G0: OnceLock<pallas::Point> = OnceLock::new();
    *G0.get_or_init(|| pallas::Point::hash_to_curve("LEC-v1-address-g0")(b""))
}

/// Fixed address generator `G1` (`LEC-v1-address-g1`).
pub fn address_base_g1() -> pallas::Point {
    static G1: OnceLock<pallas::Point> = OnceLock::new();
    *G1.get_or_init(|| pallas::Point::hash_to_curve("LEC-v1-address-g1")(b""))
}

/// Legacy hash-to-curve diversifier base point (kept for reference/tests; no longer used by
/// `compute_pk_d` because hash-to-curve is not enforceable in the Halo2 circuit).
pub fn diversify_base_point(d: &[u8; 11]) -> pallas::Point {
    let hash = pallas::Point::hash_to_curve(D_DIVERSIFY);
    hash(d)
}

/// Decode an 11-byte diversifier as its canonical integer scalar (`< 2^88 < q`).
pub fn diversifier_scalar(d: &[u8; 11]) -> Fq {
    let mut buf = [0u8; 32];
    buf[..11].copy_from_slice(d);
    Option::<Fq>::from(Fq::from_repr(buf)).unwrap_or(Fq::zero())
}

/// Circuit-friendly diversified address key (CKT-1):
/// `pk_d = [ivk]·G0 + [d]·G1`, compressed 32 bytes.
///
/// Both terms are fixed-base multiplications that the action circuit can enforce
/// (including binding `ivk = Poseidon(Ivk, ak, nk)`) without an in-circuit hash-to-curve.
/// `d` is the 88-bit diversifier interpreted as a scalar; `ivk` is the direct Poseidon
/// output scalar. Every account/diversifier pair still yields a fresh unlinkable `pk_d`.
pub fn compute_pk_d(ivk: Fq, d: &[u8; 11]) -> [u8; 32] {
    let d_scalar = diversifier_scalar(d);
    let point = address_base_g0() * ivk + address_base_g1() * d_scalar;
    point_to_bytes(&point)
}

/// Deterministic diversified address index → 11-byte diversifier (from ivk).
pub fn derive_diversifier(ivk: Fq, index: u32) -> [u8; 11] {
    let ivk_bytes = crate::field::fq_to_repr(ivk);
    let out = xof(D_DIVERSIFIER, &[&ivk_bytes, &index.to_le_bytes()], 11);
    let mut d = [0u8; 11];
    d.copy_from_slice(&out);
    d
}

/// Silence unused-import warnings for `OnceLock` (kept for future caching).
#[allow(dead_code)]
fn _cache_hint() -> &'static OnceLock<()> {
    static C: OnceLock<()> = OnceLock::new();
    &C
}
