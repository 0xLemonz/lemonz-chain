//! Phase 9B **`LECS2`** v2 bundle support for the wasm prover (K = 2 only):
//! strict parse + `checkShieldedV2Policy` + local self-verification against the
//! **embedded, pinned** `vk2_v2_shielded.bin`.
//!
//! The canonical wire codec lives in `lec_groth16_shielded::v2::lecs2` (shared with the
//! cloud gate and the fixture exporter).

use crate::error::{e1109, e1113, ProverError};
use crate::pk_store::ct_eq_hex;
use crate::pk_store_v2::{verify_vk_pin_v2, VK2_V2_BYTES, VK2_V2_SHA256};
use lec_groth16_shielded::v2::lecs2::Lecs2Error;
use lec_groth16_shielded::{
    deserialize_proof, deserialize_vk, serialize_vk, sha256, ShieldedVerifier,
};
pub use lec_groth16_shielded::v2::lecs2::{
    check_lecs2_policy, compute_lecs2_txid, encode_lecs2, parse_lecs2, spend_nullifiers, ParsedLecs2,
    LECS2_ACTION_BYTES, LECS2_EXIT_META_BYTES, LECS2_HEADER_BYTES, LECS2_K2_BYTES, LECS2_K8_BYTES,
    LECS2_MAGIC, LECS2_MAX_BUNDLE_BYTES, LECS2_MAX_SUPPLY_LEM, LECS2_PROOF_BYTES,
    LECS2_TRAILER_BYTES, LECS2_TXID_DOMAIN, LECS2_WIRE_VERSION,
};

/// Public-input count of the K = 2 v2 circuit: `4K + 2 = 10`.
pub const LECS2_PUBLIC_INPUTS_K2: usize = 10;

fn map_lecs2_error(err: Lecs2Error) -> ProverError {
    e1113(err.kind, err.detail)
}

/// Parse a K = 2 `LECS2` bundle (484 B) and run the full `checkShieldedV2Policy`
/// (domain 5,505,026, signed-64 `Σ vb == unshield_amount`, canonical exit / z→z rules,
/// testnet `fee == 0`, `ext_data_hash` recompute). K = 8 is rejected (browser prover is
/// K = 2 only).
pub fn parse_lecs2_k2(bytes: &[u8]) -> Result<ParsedLecs2, ProverError> {
    let parsed = parse_lecs2(bytes).map_err(map_lecs2_error)?;
    if parsed.kind != 2 {
        return Err(e1113(
            "WITNESS_INVALID",
            format!("LECS2 bundle kind {} is not supported by this K=2 build", parsed.kind),
        ));
    }
    check_lecs2_policy(&parsed).map_err(map_lecs2_error)?;
    Ok(parsed)
}

/// Encode a canonical 484-byte `LECS2` K = 2 bundle from the proof and the 10 circuit
/// public inputs `[domain_id_v2, (anchor, nf, cm_out, value_balance)×2, ext_data_hash]`.
pub fn encode_lecs2_k2(
    fee_lem: u64,
    proof_bytes: &[u8],
    public_inputs: &[ark_bn254::Fr],
    recipient_pkh_32: &[u8; 32],
    unshield_amount_lem: u64,
    deadline_height: u64,
) -> Result<Vec<u8>, ProverError> {
    if public_inputs.len() != LECS2_PUBLIC_INPUTS_K2 {
        return Err(e1113(
            "WITNESS_INVALID",
            format!(
                "K=2 LECS2 needs {LECS2_PUBLIC_INPUTS_K2} public inputs, got {}",
                public_inputs.len()
            ),
        ));
    }
    let bundle = encode_lecs2(
        fee_lem,
        proof_bytes,
        public_inputs,
        recipient_pkh_32,
        unshield_amount_lem,
        deadline_height,
    )
    .map_err(map_lecs2_error)?;
    debug_assert_eq!(bundle.len(), LECS2_K2_BYTES);
    Ok(bundle)
}

/// Local self-check of a `LECS2` K = 2 bundle against the **embedded, pinned**
/// `vk2_v2_shielded.bin` + v2 policy. Never panics.
pub fn verify_lecs2(bundle: &[u8]) -> bool {
    verify_lecs2_result(bundle).is_ok()
}

/// Detailed variant of [`verify_lecs2`].
pub fn verify_lecs2_result(bundle: &[u8]) -> Result<(), ProverError> {
    verify_vk_pin_v2()?;
    let parsed = parse_lecs2_k2(bundle)?;
    let vk = deserialize_vk(VK2_V2_BYTES)
        .ok_or_else(|| e1109("VK_PIN_MISMATCH", "embedded vk2_v2_shielded.bin failed to deserialize"))?;
    let vk_sha = sha256(&serialize_vk(&vk));
    if !ct_eq_hex(&vk_sha, VK2_V2_SHA256) {
        return Err(e1109("VK_PIN_MISMATCH", "embedded vk2_v2 SHA-256 != pinned value"));
    }
    let proof = deserialize_proof(&parsed.proof)
        .ok_or_else(|| e1113("WITNESS_INVALID", "proof bytes are not a canonical BN254 proof"))?;
    let verifier = ShieldedVerifier::from_vk(&vk);
    if verifier.n_public_inputs() != LECS2_PUBLIC_INPUTS_K2 {
        return Err(e1109("VK_PIN_MISMATCH", "embedded vk2_v2 public-input count != 10"));
    }
    let ok = verifier
        .verify(&proof, &parsed.public_inputs)
        .map_err(|e| e1113("UNSATISFIABLE", format!("verification error: {e}")))?;
    if !ok {
        return Err(e1113("PROOF_INVALID", "Groth16 v2 pairing check failed"));
    }
    Ok(())
}
