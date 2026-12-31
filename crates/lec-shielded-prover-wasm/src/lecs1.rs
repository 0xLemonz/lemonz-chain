//! Canonical **404-byte `LECS1`** K = 2 bundle encoder + strict self-verifier.
//!
//! Wire layout (little-endian, byte-identical to `apps/cloud/src/shielded-v1.ts`
//! `parseShieldedBundle` and `apps/web/apps/wallet-pwa/src/shielded.ts`
//! `parseLecs1Wire`):
//!
//! ```text
//! "LECS1" (5) | wire_version u8 = 1 | bundle_kind u8 = 2 | flags u8 = 0
//!   | fee_lem u64 LE | proof (128) | K x [anchor(32)|nf(32)|cm_out(32)|value_balance(32)]
//!   | total_len u32 LE = 404
//! ```
//!
//! Public inputs are `1 + 4*K = 9` canonical 32-byte LE words:
//! `[domain_id = 5,505,025, (anchor, nf, cm_out, value_balance) x 2]`.

use crate::error::{e1113, ProverError};
use crate::pk_store::{ct_eq_hex, verify_vk_pin, VK2_BYTES, VK2_SHA256};
use ark_bn254::Fr;
use ark_ff::Zero;
use lec_groth16_shielded::{
    deserialize_proof, deserialize_vk, fr_to_le_bytes, public_inputs_from_bytes, serialize_vk,
    sha256, ShieldedVerifier,
};
use lec_groth16_shielded::{testnet_domain_id, LEC_TESTNET_CHAIN_ID, SHIELDED_CIRCUIT_VERSION};

/// `LECS1` magic.
pub const LECS1_MAGIC: &[u8; 5] = b"LECS1";
/// Wire version byte.
pub const LECS1_WIRE_VERSION: u8 = 1;
/// Bundle kind byte for K = 2.
pub const LECS1_KIND_K2: u8 = 2;
/// Fixed header: magic(5) + version(1) + kind(1) + flags(1) + fee(8) = 16.
pub const LECS1_HEADER_BYTES: usize = 16;
/// Compressed BN254 Groth16 proof size.
pub const LECS1_PROOF_BYTES: usize = 128;
/// Per-action public input block.
pub const LECS1_ACTION_BYTES: usize = 128;
/// Trailer `u32 LE total_len`.
pub const LECS1_TRAILER_BYTES: usize = 4;
/// Exact canonical K = 2 bundle size: `16 + 128 + 2*128 + 4 = 404`.
pub const LECS1_K2_BYTES: usize =
    LECS1_HEADER_BYTES + LECS1_PROOF_BYTES + 2 * LECS1_ACTION_BYTES + LECS1_TRAILER_BYTES;
/// `domain_id = chain_id (0x54) << 16 | circuit_version (1) = 5,505,025`.
pub const LECS1_DOMAIN_ID: u64 =
    (LEC_TESTNET_CHAIN_ID << 16) | SHIELDED_CIRCUIT_VERSION as u64;
/// Expected number of public inputs for K = 2.
pub const LECS1_PUBLIC_INPUTS_K2: usize = 1 + 4 * 2;

const _: () = assert!(LECS1_K2_BYTES == 404);
const _: () = assert!(LECS1_DOMAIN_ID == 5_505_025);

/// Encode a canonical 404-byte `LECS1` K = 2 bundle from the serialized proof and
/// the 9 circuit public inputs (`[domain_id, (anchor, nf, cm_out, value_balance)*2]`).
pub fn encode_lecs1_k2(
    fee_lem: u64,
    proof_bytes: &[u8],
    public_inputs: &[Fr],
) -> Result<Vec<u8>, ProverError> {
    if proof_bytes.len() != LECS1_PROOF_BYTES {
        return Err(e1113(
            "WITNESS_INVALID",
            format!("proof must be {LECS1_PROOF_BYTES} B, got {}", proof_bytes.len()),
        ));
    }
    if public_inputs.len() != LECS1_PUBLIC_INPUTS_K2 {
        return Err(e1113(
            "WITNESS_INVALID",
            format!(
                "K=2 bundle needs {LECS1_PUBLIC_INPUTS_K2} public inputs, got {}",
                public_inputs.len()
            ),
        ));
    }
    if public_inputs[0] != testnet_domain_id() {
        return Err(e1113(
            "WITNESS_INVALID",
            format!(
                "public_inputs[0] != LEC testnet domain id {LECS1_DOMAIN_ID} ({} {})",
                LEC_TESTNET_CHAIN_ID, SHIELDED_CIRCUIT_VERSION
            ),
        ));
    }
    let mut out = Vec::with_capacity(LECS1_K2_BYTES);
    out.extend_from_slice(LECS1_MAGIC);
    out.push(LECS1_WIRE_VERSION);
    out.push(LECS1_KIND_K2);
    out.push(0); // flags
    out.extend_from_slice(&fee_lem.to_le_bytes());
    out.extend_from_slice(proof_bytes);
    for input in public_inputs.iter().skip(1) {
        out.extend_from_slice(&fr_to_le_bytes(input));
    }
    out.extend_from_slice(&(LECS1_K2_BYTES as u32).to_le_bytes());
    debug_assert_eq!(out.len(), LECS1_K2_BYTES);
    Ok(out)
}

/// Result of a strict `LECS1` parse.
#[derive(Clone, Debug)]
pub struct ParsedLecs1 {
    /// Public fee from the bundle header.
    pub fee_lem: u64,
    /// Compressed proof bytes (128).
    pub proof: [u8; LECS1_PROOF_BYTES],
    /// `1 + 4*K` canonical public inputs.
    pub public_inputs: Vec<Fr>,
    /// Per-action `value_balance` (already reduced mod q).
    pub value_balances: [Fr; 2],
    /// Per-action nullifiers (0 ⇒ dummy action).
    pub nullifiers: [Fr; 2],
}

fn read_u32_le(b: &[u8]) -> u32 {
    u32::from_le_bytes([b[0], b[1], b[2], b[3]])
}

/// Strict `LECS1` K = 2 wire parser mirroring `parseShieldedBundle` + the policy
/// checks `checkShieldedPolicy` (magic, versions, kind, flags, exact length, trailer,
/// canonical `Fr < q`, domain id, `Σ value_balance mod q == fee_lem`).
pub fn parse_lecs1_k2(bytes: &[u8]) -> Result<ParsedLecs1, ProverError> {
    if bytes.len() != LECS1_K2_BYTES {
        return Err(e1113(
            "WITNESS_INVALID",
            format!(
                "LECS1 K=2 bundle must be exactly {LECS1_K2_BYTES} B, got {} B",
                bytes.len()
            ),
        ));
    }
    if &bytes[0..5] != LECS1_MAGIC {
        return Err(e1113("WITNESS_INVALID", "invalid LECS1 magic"));
    }
    if bytes[5] != LECS1_WIRE_VERSION {
        return Err(e1113(
            "WITNESS_INVALID",
            format!("LECS1 wire version {} != {LECS1_WIRE_VERSION}", bytes[5]),
        ));
    }
    if bytes[6] != LECS1_KIND_K2 {
        return Err(e1113(
            "WITNESS_INVALID",
            format!("LECS1 bundle kind {} != K=2", bytes[6]),
        ));
    }
    if bytes[7] != 0 {
        return Err(e1113(
            "WITNESS_INVALID",
            format!("LECS1 reserved flags byte must be 0, got {}", bytes[7]),
        ));
    }
    let declared = read_u32_le(&bytes[LECS1_K2_BYTES - 4..]);
    if declared as usize != LECS1_K2_BYTES {
        return Err(e1113(
            "WITNESS_INVALID",
            format!("LECS1 total_len trailer {declared} != {LECS1_K2_BYTES}"),
        ));
    }
    let mut fee_arr = [0u8; 8];
    fee_arr.copy_from_slice(&bytes[8..16]);
    let fee_lem = u64::from_le_bytes(fee_arr);
    let mut proof = [0u8; LECS1_PROOF_BYTES];
    proof.copy_from_slice(&bytes[LECS1_HEADER_BYTES..LECS1_HEADER_BYTES + LECS1_PROOF_BYTES]);

    let mut action_words: Vec<u8> = Vec::with_capacity(LECS1_PUBLIC_INPUTS_K2 * 32);
    action_words.extend_from_slice(&fr_to_le_bytes(&testnet_domain_id()));
    action_words.extend_from_slice(
        &bytes[LECS1_HEADER_BYTES + LECS1_PROOF_BYTES..LECS1_K2_BYTES - LECS1_TRAILER_BYTES],
    );
    let public_inputs = public_inputs_from_bytes(&action_words).ok_or_else(|| {
        e1113(
            "WITNESS_INVALID",
            "LECS1 action public input is not a canonical BN254 Fr element (< q required)",
        )
    })?;
    if public_inputs[0] != testnet_domain_id() {
        return Err(e1113("WITNESS_INVALID", "LECS1 domain id mismatch"));
    }
    let mut value_balances = [Fr::zero(); 2];
    let mut nullifiers = [Fr::zero(); 2];
    let mut sum = Fr::zero();
    for i in 0..2 {
        let base = 1 + 4 * i;
        nullifiers[i] = public_inputs[base + 1];
        value_balances[i] = public_inputs[base + 3];
        sum += value_balances[i];
    }
    if sum != Fr::from(fee_lem) {
        return Err(e1113(
            "VALUE_BALANCE",
            format!("Σ value_balance mod q != fee_lem {fee_lem}"),
        ));
    }
    Ok(ParsedLecs1 {
        fee_lem,
        proof,
        public_inputs,
        value_balances,
        nullifiers,
    })
}

/// Verify a canonical 404-byte `LECS1` K = 2 bundle against the **embedded, pinned**
/// `vk2_shielded.bin` (single-party testnet setup) + policy checks.
///
/// Returns `Ok(())` only if every check passes; never panics.
pub fn verify_lecs1(bundle: &[u8]) -> bool {
    verify_lecs1_result(bundle).is_ok()
}

/// Detailed variant of [`verify_lecs1`].
pub fn verify_lecs1_result(bundle: &[u8]) -> Result<(), ProverError> {
    verify_vk_pin()?;
    let parsed = parse_lecs1_k2(bundle)?;
    let vk = deserialize_vk(VK2_BYTES).ok_or_else(|| {
        e1109_vk("embedded vk2_shielded.bin failed to deserialize")
    })?;
    let vk_sha = sha256(&serialize_vk(&vk));
    if !ct_eq_hex(&vk_sha, VK2_SHA256) {
        return Err(e1109_vk("embedded vk2 SHA-256 != pinned value"));
    }
    let proof = deserialize_proof(&parsed.proof)
        .ok_or_else(|| e1113("WITNESS_INVALID", "proof bytes are not a canonical BN254 proof"))?;
    let verifier = ShieldedVerifier::from_vk(&vk);
    if verifier.n_public_inputs() != LECS1_PUBLIC_INPUTS_K2 {
        return Err(e1109_vk("embedded vk2 public-input count != 9"));
    }
    let ok = verifier
        .verify(&proof, &parsed.public_inputs)
        .map_err(|e| e1113("UNSATISFIABLE", format!("verification error: {e}")))?;
    if !ok {
        return Err(e1113("PROOF_INVALID", "Groth16 pairing check failed"));
    }
    Ok(())
}

fn e1109_vk(detail: &str) -> ProverError {
    ProverError::new("E-1109", "VK_PIN_MISMATCH", detail)
}
