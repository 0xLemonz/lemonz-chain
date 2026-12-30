//! Device-bound authentication for mobile cloud-miner workers.
//!
//! * Android Keystore devices sign with **ECDSA P-256** (hardware-backed keypair,
//!   SEC1 uncompressed or compressed public key); desktop/CLI workers may use
//!   **Ed25519**. Both schemes are verified server-side against the public key recorded
//!   at `RegisterDevice` time — the pool never sees or stores a private key.
//! * Every signed request binds `method`, `path`, `BLAKE3(body)`, a strictly
//!   monotonically increasing per-device `nonce`, and a UNIX `timestamp`.
//! * Replay protection = monotonic nonce **and** ±`TIMESTAMP_WINDOW_SECONDS` clock window.
//! * Per-device and global sliding-window rate limits plus device/quota caps.

use crate::error::PoolError;
use core::fmt;
use lec_primitives::constants::Network;
use lec_primitives::hash;
use std::collections::{HashMap, VecDeque};

/// Clock skew window accepted for signed requests (±300 s).
pub const TIMESTAMP_WINDOW_SECONDS: u64 = 300;
/// Default per-device request budget per 60 s window.
pub const DEFAULT_DEVICE_RPS: u32 = 60;
/// Default global request budget per 60 s window.
pub const DEFAULT_GLOBAL_RPS: u32 = 6_000;
/// Default maximum number of registered devices.
pub const DEFAULT_MAX_DEVICES: usize = 10_000;
/// Maximum accepted public key size (uncompressed P-256 SEC1 = 65 bytes).
pub const MAX_PUBLIC_KEY_BYTES: usize = 65;
/// Maximum device-name length.
pub const MAX_DEVICE_NAME_LEN: usize = 64;

/// Signature scheme bound to a device identity.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeviceScheme {
    /// Ed25519 (desktop / CLI workers).
    Ed25519,
    /// ECDSA over NIST P-256 with SHA-256 (Android Keystore hardware keypair).
    EcdsaP256,
}

impl DeviceScheme {
    pub const fn tag(self) -> &'static str {
        match self {
            DeviceScheme::Ed25519 => "ed25519",
            DeviceScheme::EcdsaP256 => "ecdsa-p256",
        }
    }

    pub const fn byte(self) -> u8 {
        match self {
            DeviceScheme::Ed25519 => 1,
            DeviceScheme::EcdsaP256 => 2,
        }
    }

    pub fn parse(s: &str) -> Result<Self, PoolError> {
        match s.to_ascii_lowercase().as_str() {
            "ed25519" => Ok(DeviceScheme::Ed25519),
            "ecdsa-p256" | "ecdsa_p256" | "ecdsa" | "p256" => Ok(DeviceScheme::EcdsaP256),
            _ => Err(PoolError::InvalidRequest("unknown device signature scheme")),
        }
    }
}

impl fmt::Display for DeviceScheme {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.tag())
    }
}

/// Public device identity (the pool stores only this).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceIdentity {
    pub device_id: String,
    pub scheme: DeviceScheme,
    pub public_key: Vec<u8>,
}

/// Validate a device public key's encoding for its scheme.
pub fn validate_public_key(scheme: DeviceScheme, public_key: &[u8]) -> Result<(), PoolError> {
    if public_key.is_empty() || public_key.len() > MAX_PUBLIC_KEY_BYTES {
        return Err(PoolError::InvalidRequest(
            "device public key length invalid",
        ));
    }
    match scheme {
        DeviceScheme::Ed25519 => {
            if public_key.len() != 32 {
                return Err(PoolError::InvalidRequest(
                    "ed25519 public key must be 32 bytes",
                ));
            }
            ed25519_dalek::VerifyingKey::from_bytes(
                public_key
                    .try_into()
                    .map_err(|_| PoolError::InvalidRequest("ed25519 key length"))?,
            )
            .map_err(|_| PoolError::InvalidRequest("invalid ed25519 public key"))?;
            Ok(())
        }
        DeviceScheme::EcdsaP256 => {
            if public_key.len() != 33 && public_key.len() != 65 {
                return Err(PoolError::InvalidRequest(
                    "ecdsa-p256 public key must be 33 (compressed) or 65 (uncompressed) SEC1 bytes",
                ));
            }
            p256::PublicKey::from_sec1_bytes(public_key)
                .map_err(|_| PoolError::InvalidRequest("invalid p256 public key"))?;
            Ok(())
        }
    }
}

/// Derive the stable device id: `hex(BLAKE3("LEC-pool-v1-device" || scheme || pk)[0..16])`.
pub fn derive_device_id(scheme: DeviceScheme, public_key: &[u8]) -> String {
    let h = hash::domain_hash("LEC-pool-v1-device", &[&[scheme.byte()], public_key]);
    hex::encode(&h[..16])
}

/// Canonical registration digest signed by the device key.
pub fn registration_digest(
    network: Network,
    scheme: DeviceScheme,
    public_key: &[u8],
    payout_address: &str,
    device_name: &str,
    nonce: u64,
    timestamp: u64,
) -> [u8; 32] {
    hash::domain_hash(
        "LEC-pool-v1-register",
        &[
            &[network.network_id(), scheme.byte()],
            public_key,
            payout_address.as_bytes(),
            device_name.as_bytes(),
            &nonce.to_le_bytes(),
            &timestamp.to_le_bytes(),
        ],
    )
}

/// Canonical per-request digest: binds method, path, body hash, nonce and timestamp.
pub fn request_digest(
    method: &str,
    path: &str,
    body: &[u8],
    nonce: u64,
    timestamp: u64,
) -> [u8; 32] {
    let body_hash = blake3::hash(body);
    hash::domain_hash(
        "LEC-pool-v1-request",
        &[
            method.as_bytes(),
            path.as_bytes(),
            body_hash.as_bytes(),
            &nonce.to_le_bytes(),
            &timestamp.to_le_bytes(),
        ],
    )
}

/// Verify a raw signature over a 32-byte digest for `scheme`.
pub fn verify_digest_signature(
    scheme: DeviceScheme,
    public_key: &[u8],
    digest: &[u8; 32],
    signature: &[u8],
) -> bool {
    match scheme {
        DeviceScheme::Ed25519 => verify_ed25519(public_key, digest, signature),
        DeviceScheme::EcdsaP256 => verify_ecdsa_p256(public_key, digest, signature),
    }
}

fn verify_ed25519(public_key: &[u8], digest: &[u8; 32], signature: &[u8]) -> bool {
    use ed25519_dalek::{Signature, VerifyingKey};
    let Ok(pk_bytes): Result<[u8; 32], _> = public_key.try_into() else {
        return false;
    };
    let Ok(vk) = VerifyingKey::from_bytes(&pk_bytes) else {
        return false;
    };
    let Ok(sig_bytes): Result<[u8; 64], _> = signature.try_into() else {
        return false;
    };
    let sig = Signature::from_bytes(&sig_bytes);
    vk.verify_strict(digest, &sig).is_ok()
}

/// Pure-Rust ECDSA P-256 (SHA-256) verification built on `p256` curve arithmetic.
///
/// Accepts fixed-width 64-byte `r || s` signatures (as produced by the Android client
/// wrapper around `Signature` DER) and also DER-encoded ECDSA signatures.
fn verify_ecdsa_p256(public_key: &[u8], digest: &[u8; 32], signature: &[u8]) -> bool {
    let Ok(pk) = p256::PublicKey::from_sec1_bytes(public_key) else {
        return false;
    };
    let Some((r_bytes, s_bytes)) = parse_ecdsa_signature(signature) else {
        return false;
    };
    ecdsa_p256_verify_raw(pk.as_affine(), digest, &r_bytes, &s_bytes)
}

fn parse_ecdsa_signature(signature: &[u8]) -> Option<([u8; 32], [u8; 32])> {
    if signature.len() == 64 {
        let mut r = [0u8; 32];
        let mut s = [0u8; 32];
        r.copy_from_slice(&signature[..32]);
        s.copy_from_slice(&signature[32..]);
        return Some((r, s));
    }
    // Minimal strict DER: SEQUENCE { INTEGER r, INTEGER s }.
    if signature.len() < 8 || signature[0] != 0x30 {
        return None;
    }
    let seq_len = signature[1] as usize;
    if seq_len + 2 != signature.len() {
        return None;
    }
    let mut pos = 2usize;
    let mut out = [[0u8; 32]; 2];
    for slot in &mut out {
        if pos + 2 > signature.len() || signature[pos] != 0x02 {
            return None;
        }
        let len = signature[pos + 1] as usize;
        pos += 2;
        if len == 0 || len > 33 || pos + len > signature.len() {
            return None;
        }
        let int = &signature[pos..pos + len];
        pos += len;
        let int = if int[0] == 0x00 && int.len() > 1 {
            &int[1..]
        } else {
            int
        };
        if int.len() > 32 {
            return None;
        }
        slot[32 - int.len()..].copy_from_slice(int);
    }
    if pos != signature.len() {
        return None;
    }
    Some((out[0], out[1]))
}

fn ecdsa_p256_verify_raw(
    pk: &p256::AffinePoint,
    digest: &[u8; 32],
    r_bytes: &[u8; 32],
    s_bytes: &[u8; 32],
) -> bool {
    use p256::elliptic_curve::ff::{Field as _, PrimeField};
    use p256::{FieldBytes, ProjectivePoint, Scalar};
    use sha2::{Digest, Sha256};

    // Convert to a `Scalar` only for canonical values in [1, n-1].
    let Ok(r_arr) = FieldBytes::try_from(r_bytes.as_slice()) else {
        return false;
    };
    let Ok(s_arr) = FieldBytes::try_from(s_bytes.as_slice()) else {
        return false;
    };
    let Some(r) = Option::<Scalar>::from(Scalar::from_repr(r_arr)) else {
        return false;
    };
    let Some(s) = Option::<Scalar>::from(Scalar::from_repr(s_arr)) else {
        return false;
    };
    if bool::from(r.is_zero()) || bool::from(s.is_zero()) {
        return false;
    }

    // z = SHA-256(digest) reduced mod n (n is close to 2^256; subtract n at most twice).
    let hash_bytes = Sha256::digest(digest);
    let z_scalar = match scalar_from_be_mod_n(&hash_bytes) {
        Some(v) => v,
        None => return false,
    };

    let Some(s_inv) = Option::<Scalar>::from(s.invert()) else {
        return false;
    };
    let u1 = z_scalar * s_inv;
    let u2 = r * s_inv;

    // R = u1·G + u2·Q
    let q = ProjectivePoint::from(*pk);
    let point = ProjectivePoint::GENERATOR * u1 + q * u2;
    let affine = point.to_affine();
    if bool::from(affine.is_identity()) {
        return false;
    }
    let x_bytes = p256::elliptic_curve::sec1::ToSec1Point::to_sec1_point(&affine, false);
    let encoded = x_bytes.as_bytes();
    if encoded.len() != 65 {
        return false;
    }
    let x: [u8; 32] = encoded[1..33].try_into().unwrap_or([0u8; 32]);
    let x_mod_n = match scalar_from_be_mod_n(&x) {
        Some(v) => v,
        None => return false,
    };
    x_mod_n == r
}

/// Parse a big-endian 256-bit integer and reduce modulo the P-256 group order `n`.
fn scalar_from_be_mod_n(bytes: &[u8]) -> Option<p256::Scalar> {
    use p256::elliptic_curve::ff::PrimeField;
    use p256::{FieldBytes, Scalar};

    const N: [u8; 32] = [
        0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84, 0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63,
        0x25, 0x51,
    ];
    if bytes.len() != 32 {
        return None;
    }
    let mut v = [0u8; 32];
    v.copy_from_slice(bytes);
    // Reduction: subtract n while v >= n (at most 1 time since v < 2^256 < 2n).
    if ge_be(&v, &N) {
        v = sub_be(&v, &N);
    }
    let arr = FieldBytes::try_from(v.as_slice()).ok()?;
    Option::<Scalar>::from(Scalar::from_repr(arr))
}

fn ge_be(a: &[u8; 32], b: &[u8; 32]) -> bool {
    for i in 0..32 {
        if a[i] != b[i] {
            return a[i] > b[i];
        }
    }
    true
}

fn sub_be(a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
    let mut out = [0u8; 32];
    let mut borrow = 0i16;
    for i in (0..32).rev() {
        let d = a[i] as i16 - b[i] as i16 - borrow;
        if d < 0 {
            out[i] = (d + 256) as u8;
            borrow = 1;
        } else {
            out[i] = d as u8;
            borrow = 0;
        }
    }
    out
}

/// A signed device request envelope (JSON-friendly).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedRequestAuth {
    pub device_id: String,
    pub nonce: u64,
    pub timestamp: u64,
    /// Hex-encoded signature over [`request_digest`].
    pub signature: String,
}

/// Per-device replay state (monotonic nonce).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DeviceNonceState {
    pub last_nonce: u64,
    pub last_seen_at: u64,
}

impl DeviceNonceState {
    /// Validate & record a signed request nonce. Rejects reused or out-of-window requests.
    pub fn check_and_record(
        &mut self,
        nonce: u64,
        timestamp: u64,
        now: u64,
        window: u64,
    ) -> Result<(), PoolError> {
        if timestamp > now.saturating_add(window) {
            return Err(PoolError::ReplayDetected);
        }
        if now > timestamp && now - timestamp > window {
            return Err(PoolError::ReplayDetected);
        }
        if self.last_nonce != 0 && nonce <= self.last_nonce {
            return Err(PoolError::ReplayDetected);
        }
        if nonce == 0 {
            return Err(PoolError::ReplayDetected);
        }
        self.last_nonce = nonce;
        self.last_seen_at = now;
        Ok(())
    }
}

/// Sliding-window rate limiter (per device + global).
#[derive(Clone, Debug)]
pub struct RateLimiter {
    pub window_seconds: u64,
    pub max_per_device: u32,
    pub max_global: u32,
    per_device: HashMap<String, VecDeque<u64>>,
    global: VecDeque<u64>,
}

impl RateLimiter {
    pub fn new(window_seconds: u64, max_per_device: u32, max_global: u32) -> Self {
        RateLimiter {
            window_seconds,
            max_per_device,
            max_global,
            per_device: HashMap::new(),
            global: VecDeque::new(),
        }
    }

    fn prune(q: &mut VecDeque<u64>, now: u64, window: u64) {
        let cutoff = now.saturating_sub(window);
        while q.front().is_some_and(|t| *t < cutoff) {
            q.pop_front();
        }
    }

    /// Count and allow one request for `key` at time `now`.
    pub fn check(&mut self, key: &str, now: u64) -> Result<(), PoolError> {
        Self::prune(&mut self.global, now, self.window_seconds);
        if self.global.len() as u32 >= self.max_global {
            return Err(PoolError::RateLimited);
        }
        let entry = self.per_device.entry(key.to_string()).or_default();
        Self::prune(entry, now, self.window_seconds);
        if entry.len() as u32 >= self.max_per_device {
            return Err(PoolError::RateLimited);
        }
        entry.push_back(now);
        self.global.push_back(now);
        Ok(())
    }

    pub fn device_count(&self, now: u64) -> usize {
        let cutoff = now.saturating_sub(self.window_seconds);
        self.per_device
            .values()
            .map(|q| q.iter().filter(|t| **t >= cutoff).count())
            .sum()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn device_id_is_stable_and_scheme_bound() {
        let pk = [7u8; 32];
        assert_eq!(
            derive_device_id(DeviceScheme::Ed25519, &pk),
            derive_device_id(DeviceScheme::Ed25519, &pk)
        );
        assert_ne!(
            derive_device_id(DeviceScheme::Ed25519, &pk),
            derive_device_id(DeviceScheme::EcdsaP256, &pk)
        );
        assert_eq!(derive_device_id(DeviceScheme::Ed25519, &pk).len(), 32);
    }

    #[test]
    fn nonce_guard_rejects_replay_and_out_of_window() {
        let mut s = DeviceNonceState::default();
        assert!(s.check_and_record(1, 1_000, 1_000, 300).is_ok());
        assert_eq!(
            s.check_and_record(1, 1_000, 1_000, 300),
            Err(PoolError::ReplayDetected)
        );
        // A higher nonce is accepted…
        assert!(s.check_and_record(2, 1_000, 1_000, 300).is_ok());
        // …and an older nonce is rejected even with a fresh timestamp.
        assert_eq!(
            s.check_and_record(1, 1_100, 1_100, 300),
            Err(PoolError::ReplayDetected)
        );
        assert!(s.check_and_record(3, 1_500, 1_500, 300).is_ok());
        // Out-of-window timestamp rejected.
        assert_eq!(
            s.check_and_record(4, 1_000 - 400, 1_000, 300),
            Err(PoolError::ReplayDetected)
        );
    }

    #[test]
    fn rate_limiter_caps_device_and_global() {
        let mut rl = RateLimiter::new(60, 2, 3);
        assert!(rl.check("a", 100).is_ok());
        assert!(rl.check("a", 101).is_ok());
        assert_eq!(rl.check("a", 102), Err(PoolError::RateLimited));
        assert!(rl.check("b", 102).is_ok());
        assert_eq!(rl.check("c", 103), Err(PoolError::RateLimited));
        // Window slides.
        assert!(rl.check("a", 161).is_ok());
    }
}
