//! Phase 14B **`LECS3`** MASP v3 bundle support for the wasm prover (K = 2 only):
//! strict parse + v3 policy classification + local self-verification against the
//! **embedded, pinned** `vk2_v3.bin`.

use crate::error::{e1109, e1113, ProverError};
use crate::pk_store::ct_eq_hex;
use crate::pk_store_v3::{verify_vk_pin_v3, VK2_V3_BYTES, VK2_V3_SHA256};
use lec_groth16_shielded::v3::lecs3::Lecs3Error;
use lec_groth16_shielded::{deserialize_proof, deserialize_vk, serialize_vk, sha256, ShieldedVerifier};
pub use lec_groth16_shielded::v3::lecs3::{
    check_lecs3_policy, classify_lecs3, compute_lecs3_txid, encode_lecs3, parse_lecs3,
    spend_nullifiers, Lecs3Kind, ParsedLecs3, LECS3_ACTION_BYTES, LECS3_HEADER_BYTES,
    LECS3_K2_BYTES, LECS3_MAGIC, LECS3_MAX_BUNDLE_BYTES, LECS3_MAX_SUPPLY_LEM, LECS3_PROOF_BYTES,
    LECS3_TRAILER_BYTES, LECS3_TXID_DOMAIN, LECS3_WIRE_VERSION,
};

/// Public-input count of the K = 2 v3 circuit: `3K + 4 = 10`.
pub const LECS3_PUBLIC_INPUTS_K2: usize = 10;

fn map_lecs3_error(err: Lecs3Error) -> ProverError {
    e1113(err.kind, err.detail)
}

/// Parse a K = 2 `LECS3` bundle (420 B) and enforce the standalone policy
/// (TRANSFER or BURN; FEE_BURN rejected with `FEE_BURN_REQUIRES_CREATE`).
pub fn parse_lecs3_k2(bytes: &[u8]) -> Result<ParsedLecs3, ProverError> {
    let parsed = parse_lecs3(bytes).map_err(map_lecs3_error)?;
    check_lecs3_policy(&parsed).map_err(map_lecs3_error)?;
    Ok(parsed)
}

/// Parse + classification that also accepts the fee-burn shape for self-checking a
/// freshly proved fee bundle (its `feeExt` create binding is checked by the cloud).
pub fn parse_lecs3_k2_any_shape(bytes: &[u8]) -> Result<(ParsedLecs3, Lecs3Kind), ProverError> {
    let parsed = parse_lecs3(bytes).map_err(map_lecs3_error)?;
    let kind = classify_lecs3(&parsed).map_err(map_lecs3_error)?;
    Ok((parsed, kind))
}

/// Encode a canonical 420-byte `LECS3` K = 2 bundle from the proof, the 10 public
/// inputs, the 32-byte `asset_id` and `deadline_height`.
pub fn encode_lecs3_k2(
    fee_lem: u64,
    proof_bytes: &[u8],
    public_inputs: &[ark_bn254::Fr],
    asset_id: &[u8; 32],
    deadline_height: u64,
) -> Result<Vec<u8>, ProverError> {
    if public_inputs.len() != LECS3_PUBLIC_INPUTS_K2 {
        return Err(e1113(
            "WITNESS_INVALID",
            format!(
                "K=2 LECS3 needs {LECS3_PUBLIC_INPUTS_K2} public inputs, got {}",
                public_inputs.len()
            ),
        ));
    }
    let bundle = encode_lecs3(fee_lem, proof_bytes, public_inputs, asset_id, deadline_height)
        .map_err(map_lecs3_error)?;
    debug_assert_eq!(bundle.len(), LECS3_K2_BYTES);
    Ok(bundle)
}

/// Local self-check of a `LECS3` K = 2 bundle against the **embedded, pinned**
/// `vk2_v3.bin` + v3 policy (TRANSFER / BURN; FEE_BURN shape accepted — the cloud
/// checks `ext == feeExt`). Never panics.
pub fn verify_lecs3(bundle: &[u8]) -> bool {
    verify_lecs3_result(bundle).is_ok()
}

/// Detailed variant of [`verify_lecs3`].
pub fn verify_lecs3_result(bundle: &[u8]) -> Result<(), ProverError> {
    verify_vk_pin_v3(0)?;
    let (parsed, _kind) = parse_lecs3_k2_any_shape(bundle)?;
    let vk = deserialize_vk(VK2_V3_BYTES)
        .ok_or_else(|| e1109("VK_PIN_MISMATCH", "embedded vk2_v3.bin failed to deserialize"))?;
    let vk_sha = sha256(&serialize_vk(&vk));
    if !ct_eq_hex(&vk_sha, VK2_V3_SHA256) {
        return Err(e1109("VK_PIN_MISMATCH", "embedded vk2_v3 SHA-256 != pinned value"));
    }
    let proof = deserialize_proof(&parsed.proof)
        .ok_or_else(|| e1113("WITNESS_INVALID", "proof bytes are not a canonical BN254 proof"))?;
    let verifier = ShieldedVerifier::from_vk(&vk);
    if verifier.n_public_inputs() != LECS3_PUBLIC_INPUTS_K2 {
        return Err(e1109("VK_PIN_MISMATCH", "embedded vk2_v3 public-input count != 10"));
    }
    let ok = verifier
        .verify(&proof, &parsed.public_inputs)
        .map_err(|e| e1113("UNSATISFIABLE", format!("verification error: {e}")))?;
    if !ok {
        return Err(e1113("PROOF_INVALID", "Groth16 v3 pairing check failed"));
    }
    Ok(())
}
