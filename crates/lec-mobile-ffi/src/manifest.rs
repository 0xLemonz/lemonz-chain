//! Ed25519 verification of the signed pin manifest for the Android Cloud Miner
//! (Blueprint §8.6.3; exact byte match with Kotlin `PinnedConfig.verificationDigest()`).
//!
//! Digest layout (all integers little-endian, `str = u32 len || UTF-8`):
//! ```text
//! "LEC-pool-v1-pin-manifest"
//! u64 config_sequence, u64 valid_until, str min_app_version, str network, str root_key_id
//! u32 tls_spki_pins.len(); for p in pins: u64 epoch, [32] spki_sha256, u64 not_before, u64 not_after
//! u32 ohttp_hpke_configs.len(); for c in configs: u8 config_id, u32 key_len, key, u64 not_after
//! u32 gateway_urls.len(); for s: str s
//! u32 relay_urls.len(); for s: str s
//! digest = BLAKE3(above)
//! ```
//! The Ed25519 signature (64 bytes, hex) covers `digest` and must verify with
//! `verify_strict` under the pinned root public key.

use crate::ohttp_ffi::FfiError;
use ed25519_dalek::{Signature, VerifyingKey};
use lec_json::{parse as json_parse, JsonValue};

/// Verify a raw Ed25519 signature (`verify_strict`, rejects small-order keys/R).
pub fn verify_ed25519(
    public_key: &[u8; 32],
    message: &[u8],
    signature: &[u8; 64],
) -> Result<(), FfiError> {
    let vk = VerifyingKey::from_bytes(public_key)
        .map_err(|_| FfiError::new("E-0510", "invalid Ed25519 public key"))?;
    let sig = Signature::from_bytes(signature);
    vk.verify_strict(message, &sig)
        .map_err(|_| FfiError::new("E-0510", "Ed25519 signature mismatch"))
}

fn push_u32(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_le_bytes());
}

fn push_u64(out: &mut Vec<u8>, v: u64) {
    out.extend_from_slice(&v.to_le_bytes());
}

fn push_str(out: &mut Vec<u8>, s: &str) {
    push_u32(out, s.len() as u32);
    out.extend_from_slice(s.as_bytes());
}

fn req<'a>(v: &'a JsonValue, key: &str) -> Result<&'a JsonValue, FfiError> {
    v.get(key)
        .ok_or(FfiError::new("E-0510", "pin manifest missing field"))
}

fn req_str<'a>(v: &'a JsonValue, key: &str) -> Result<&'a str, FfiError> {
    req(v, key)?.as_str().ok_or(FfiError::new(
        "E-0510",
        "pin manifest field is not a string",
    ))
}

fn req_u64(v: &JsonValue, key: &str) -> Result<u64, FfiError> {
    req(v, key)?
        .as_u64()
        .ok_or(FfiError::new("E-0510", "pin manifest field is not a u64"))
}

fn decode_hex32(s: &str) -> Result<[u8; 32], FfiError> {
    let b = hex::decode(s).map_err(|_| FfiError::new("E-0510", "invalid hex"))?;
    if b.len() != 32 {
        return Err(FfiError::new("E-0510", "expected 32-byte hex"));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&b);
    Ok(out)
}

/// Parsed, minimal manifest fields needed for the signing digest.
pub struct ParsedManifest {
    pub digest: [u8; 32],
    pub signature: [u8; 64],
    pub config_sequence: u64,
    pub valid_until: u64,
    pub tls_pin_count: usize,
    pub ohttp_config_count: usize,
}

fn array<'a>(v: &'a JsonValue, key: &str) -> Result<&'a [JsonValue], FfiError> {
    req(v, key)?.as_array().ok_or(FfiError::new(
        "E-0510",
        "pin manifest field is not an array",
    ))
}

/// Parse the manifest JSON and compute `signing_digest` byte-for-byte identical to the
/// Kotlin `PinnedConfig.verificationDigest()`.
pub fn manifest_signing_digest(json: &str) -> Result<ParsedManifest, FfiError> {
    let v =
        json_parse(json).map_err(|_| FfiError::new("E-0510", "pin manifest is not valid JSON"))?;
    let mut out = Vec::new();
    out.extend_from_slice(b"LEC-pool-v1-pin-manifest");
    let config_sequence = req_u64(&v, "config_sequence")?;
    let valid_until = req_u64(&v, "valid_until")?;
    push_u64(&mut out, config_sequence);
    push_u64(&mut out, valid_until);
    push_str(&mut out, req_str(&v, "min_app_version")?);
    push_str(&mut out, req_str(&v, "network")?);
    push_str(&mut out, req_str(&v, "root_key_id")?);

    let pins = array(&v, "tls_spki_pins")?;
    push_u32(&mut out, pins.len() as u32);
    for p in pins {
        push_u64(&mut out, req_u64(p, "epoch")?);
        out.extend_from_slice(&decode_hex32(req_str(p, "spki_sha256")?)?);
        push_u64(&mut out, req_u64(p, "not_before")?);
        push_u64(&mut out, req_u64(p, "not_after")?);
    }

    let configs = array(&v, "ohttp_hpke_configs")?;
    push_u32(&mut out, configs.len() as u32);
    for c in configs {
        let config_id = req_u64(c, "config_id")?;
        out.push((config_id & 0xff) as u8);
        let kb = hex::decode(req_str(c, "hpke_key_hex")?)
            .map_err(|_| FfiError::new("E-0510", "invalid hpke_key_hex"))?;
        push_u32(&mut out, kb.len() as u32);
        out.extend_from_slice(&kb);
        push_u64(&mut out, req_u64(c, "not_after")?);
    }

    for list_key in ["gateway_urls", "relay_urls"] {
        let list = array(&v, list_key)?;
        push_u32(&mut out, list.len() as u32);
        for item in list {
            let s = item
                .as_str()
                .ok_or(FfiError::new("E-0510", "manifest URL is not a string"))?;
            push_str(&mut out, s);
        }
    }

    let digest = *blake3::hash(&out).as_bytes();
    let sig_bytes = hex::decode(req_str(&v, "signature")?)
        .map_err(|_| FfiError::new("E-0510", "malformed manifest signature"))?;
    if sig_bytes.len() != 64 {
        return Err(FfiError::new("E-0510", "malformed manifest signature"));
    }
    let mut signature = [0u8; 64];
    signature.copy_from_slice(&sig_bytes);
    Ok(ParsedManifest {
        digest,
        signature,
        config_sequence,
        valid_until,
        tls_pin_count: pins.len(),
        ohttp_config_count: configs.len(),
    })
}

/// Verify the manifest signature with the pinned root Ed25519 public key.
/// Returns the 32-byte signing digest on success.
pub fn verify_manifest_json(
    json: &str,
    root_pubkey: &[u8; 32],
) -> Result<ParsedManifest, FfiError> {
    let parsed = manifest_signing_digest(json)?;
    verify_ed25519(root_pubkey, &parsed.digest, &parsed.signature)?;
    Ok(parsed)
}
