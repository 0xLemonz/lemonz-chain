//! Off-circuit shielded key / note-commitment helpers (blueprint §3.4 + §3.6).
//!
//! ⚠️ Blueprint §3.6: these derivations are **off-circuit** in circuit v1 (the circuit
//! does not bind `owner_pk ↔ nk`; see audit P0-B) and the derivation strings/tags are
//! the wallet convention pending team sign-off. They exist so the wallet + shielded
//! faucet share one deterministic chain implemented in Rust:
//!
//! ```text
//! okm       = HKDF-SHA256(ikm = seed, salt = none,
//!                         info = "LEC_SHIELDED_BN254_KEYS_V1" || account_u32 LE)
//! nsk       = Fr::from_le_bytes_mod_order(okm[0..32])          // reduced mod q
//! nk        = Poseidon1(Ivk, [nsk, 0])
//! owner_pk  = Poseidon1(Ivk, [nk,  1])
//! cm        = Poseidon1(Cm,  [value_lem, owner_pk, rho, rcm])
//! ```

use crate::error::{e1113, ProverError};
use ark_bn254::Fr;
use ark_ff::{PrimeField, Zero};
use hkdf::Hkdf;
use lec_groth16_shielded::{fr_to_le_bytes, hash_cm, hash_ivk, parse_public_input};
use sha2::Sha256;
use zeroize::Zeroize;

/// HKDF info label (blueprint §3.6).
pub const SHIELDED_KEYS_INFO_LABEL: &[u8] = b"LEC_SHIELDED_BN254_KEYS_V1";

/// Decode a hex string (optional `0x` prefix) into bytes.
fn decode_hex(input: &str, what: &str) -> Result<Vec<u8>, ProverError> {
    let s = input.trim();
    let s = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")).unwrap_or(s);
    hex::decode(s).map_err(|e| e1113("WITNESS_INVALID", format!("{what}: invalid hex ({e})")))
}

/// Decode a 32-byte canonical `Fr` given as hex (LE, `< q`).
fn parse_fr_hex(input: &str, what: &str) -> Result<Fr, ProverError> {
    let bytes = decode_hex(input, what)?;
    if bytes.len() != 32 {
        return Err(e1113(
            "WITNESS_INVALID",
            format!("{what}: expected 32 bytes (64 hex chars), got {} bytes", bytes.len()),
        ));
    }
    parse_public_input(&bytes).ok_or_else(|| {
        e1113(
            "WITNESS_INVALID",
            format!("{what}: not a canonical BN254 Fr element (< q required)"),
        )
    })
}

/// `derive_shielded_keys(seed_hex, account)` → JSON `{"nk":"<hex>","owner_pk":"<hex>"}`
/// where each value is the 32-byte little-endian canonical `Fr` as 64 lowercase hex
/// chars (no `0x`).
pub fn derive_shielded_keys(seed_hex: &str, account: u32) -> Result<String, ProverError> {
    let seed = decode_hex(seed_hex, "seed_hex")?;
    if seed.len() < 16 || seed.len() > 64 {
        return Err(e1113(
            "WITNESS_INVALID",
            format!("seed_hex must decode to 16..=64 bytes, got {} bytes", seed.len()),
        ));
    }
    let hk = Hkdf::<Sha256>::new(None, &seed);
    let mut info = Vec::with_capacity(SHIELDED_KEYS_INFO_LABEL.len() + 4);
    info.extend_from_slice(SHIELDED_KEYS_INFO_LABEL);
    info.extend_from_slice(&account.to_le_bytes());
    let mut okm = [0u8; 64];
    hk.expand(&info, &mut okm)
        .map_err(|_| e1113("WITNESS_INVALID", "HKDF-SHA256 expand failed"))?;
    let mut nsk = Fr::from_le_bytes_mod_order(&okm[..32]);
    okm.zeroize();

    let nk = hash_ivk(nsk, Fr::zero());
    let owner_pk = hash_ivk(nk, Fr::from(1u64));
    crate::witness::wipe_fr(&mut nsk);

    Ok(format!(
        "{{\"nk\":\"{}\",\"owner_pk\":\"{}\"}}",
        hex::encode(fr_to_le_bytes(&nk)),
        hex::encode(fr_to_le_bytes(&owner_pk))
    ))
}

/// `note_cm(value_lem, owner_pk_hex, rho_hex, rcm_hex)` → 32-byte LE `cm` as 64
/// lowercase hex chars: `Poseidon1(Cm, [value_lem, owner_pk, rho, rcm])`.
pub fn note_cm(
    value_lem: u64,
    owner_pk_hex: &str,
    rho_hex: &str,
    rcm_hex: &str,
) -> Result<String, ProverError> {
    let owner_pk = parse_fr_hex(owner_pk_hex, "owner_pk_hex")?;
    let rho = parse_fr_hex(rho_hex, "rho_hex")?;
    let rcm = parse_fr_hex(rcm_hex, "rcm_hex")?;
    let cm = hash_cm(Fr::from(value_lem), owner_pk, rho, rcm);
    Ok(hex::encode(fr_to_le_bytes(&cm)))
}
