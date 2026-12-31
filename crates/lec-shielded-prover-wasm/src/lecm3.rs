//! Phase 14B **`LECM3`** faucet mint bundle support for the wasm prover (388 B):
//! strict parse + faucet voucher policy against a caller-supplied `genesis_hash` +
//! local self-verification against the **embedded, pinned** `vk_mint_v3.bin`.

use crate::error::{e1109, e1113, ProverError};
use crate::pk_store::ct_eq_hex;
use crate::pk_store_v3::{verify_vk_pin_v3, VK_MINT_V3_BYTES, VK_MINT_V3_SHA256};
use lec_groth16_shielded::v3::lecm3::Lecm3Error;
use lec_groth16_shielded::{deserialize_proof, deserialize_vk, serialize_vk, sha256, ShieldedVerifier};
pub use lec_groth16_shielded::v3::lecm3::{
    check_lecm3_faucet_policy, compute_lecm3_txid, encode_lecm3, parse_lecm3,
    voucher_sign_message_v3, ParsedLecm3, LECM3_BYTES, LECM3_FAUCET_DRIP_LEM, LECM3_MAGIC,
    LECM3_MAX_BUNDLE_BYTES, LECM3_PROOF_BYTES, LECM3_TXID_DOMAIN, LECM3_WIRE_VERSION,
};

/// Public-input count of `MintNoteCircuit`: `6`.
pub const LECM3_PUBLIC_INPUTS: usize = 6;

fn map_lecm3_error(err: Lecm3Error) -> ProverError {
    e1113(err.kind, err.detail)
}

/// Parse a 388-byte `LECM3` bundle and enforce the faucet voucher policy.
pub fn parse_lecm3_faucet(
    bytes: &[u8],
    genesis_hash: &[u8; 32],
) -> Result<ParsedLecm3, ProverError> {
    let parsed = parse_lecm3(bytes).map_err(map_lecm3_error)?;
    check_lecm3_faucet_policy(&parsed, genesis_hash).map_err(map_lecm3_error)?;
    Ok(parsed)
}

/// Decode a 64-hex-char genesis hash into 32 bytes.
pub fn decode_genesis_hash_hex(hex_str: &str) -> Result<[u8; 32], ProverError> {
    let s = hex_str.trim();
    let s = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")).unwrap_or(s);
    let bytes = hex::decode(s).map_err(|e| {
        e1113(
            "WITNESS_INVALID",
            format!("genesis_hash_hex: invalid hex ({e})"),
        )
    })?;
    if bytes.len() != 32 {
        return Err(e1113(
            "WITNESS_INVALID",
            format!("genesis_hash_hex: expected 32 bytes, got {}", bytes.len()),
        ));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(out)
}

/// Local self-check of a `LECM3` faucet mint bundle against the **embedded, pinned**
/// `vk_mint_v3.bin` and the chain `genesis_hash`. Never panics.
pub fn verify_lecm3_with_genesis(bundle: &[u8], genesis_hash: &[u8; 32]) -> bool {
    verify_lecm3_result(bundle, genesis_hash).is_ok()
}

/// Detailed variant of [`verify_lecm3_with_genesis`].
pub fn verify_lecm3_result(bundle: &[u8], genesis_hash: &[u8; 32]) -> Result<(), ProverError> {
    verify_vk_pin_v3(1)?;
    let parsed = parse_lecm3_faucet(bundle, genesis_hash)?;
    let vk = deserialize_vk(VK_MINT_V3_BYTES)
        .ok_or_else(|| e1109("VK_PIN_MISMATCH", "embedded vk_mint_v3.bin failed to deserialize"))?;
    let vk_sha = sha256(&serialize_vk(&vk));
    if !ct_eq_hex(&vk_sha, VK_MINT_V3_SHA256) {
        return Err(e1109("VK_PIN_MISMATCH", "embedded vk_mint_v3 SHA-256 != pinned value"));
    }
    let proof = deserialize_proof(&parsed.proof)
        .ok_or_else(|| e1113("WITNESS_INVALID", "proof bytes are not a canonical BN254 proof"))?;
    let verifier = ShieldedVerifier::from_vk(&vk);
    if verifier.n_public_inputs() != LECM3_PUBLIC_INPUTS {
        return Err(e1109("VK_PIN_MISMATCH", "embedded vk_mint_v3 public-input count != 6"));
    }
    let ok = verifier
        .verify(&proof, &parsed.public_inputs)
        .map_err(|e| e1113("UNSATISFIABLE", format!("verification error: {e}")))?;
    if !ok {
        return Err(e1113("PROOF_INVALID", "Groth16 mint pairing check failed"));
    }
    Ok(())
}
