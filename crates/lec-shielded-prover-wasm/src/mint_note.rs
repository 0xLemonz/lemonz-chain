//! Phase 14F — generic **embedded 264-byte `LECMA1` mint bundle** support for the
//! wasm prover: strict parse + encoder + local self-verification against the
//! **embedded, pinned** `vk_mint_v3.bin` (`66cb9bee…b30f`).
//!
//! Wire layout (identical to `parseMintNoteBundle` in `apps/cloud/src/shielded-v3.ts`
//! and `parse_and_check_mint_note` in `crates/lec-groth16-gate-v3/src/lib.rs`):
//!
//! ```text
//! 0    8   pool_in u64le (0 < pool_in <= LECS3_MAX_SUPPLY_LEM)
//! 8    128 proof (compressed BN254 Groth16)
//! 136  32  cm_out_0   = P(0x11, [asset_tag, v0, owner_pk0, 0, rcm0])
//! 168  32  cm_out_1   = P(0x11, [asset_tag, v1, owner_pk1, 0, rcm1])
//! 200  32  asset_id   = LE32(asset_tag)  (canonical Fr)
//! 232  32  ext_data_hash (< 2^253, canonical Fr)
//! ```
//!
//! Public inputs (6 words): `[domain_mint, le32ToFr(asset_id), pool_in, ext_data_hash,
//! cm_out_0, cm_out_1]`. The `ext_mint(...)` policy binding, asset registry and
//! supply caps stay consensus policy in the cloud (`checkLecma1MintPolicy`), exactly
//! like the gate.

use crate::error::{e1109, e1113, ProverError};
use crate::pk_store::ct_eq_hex;
use crate::pk_store_v3::{verify_vk_pin_v3, SLOT_MINT, VK_MINT_V3_BYTES, VK_MINT_V3_SHA256};
use ark_bn254::Fr;
use lec_groth16_shielded::v3::mint::{domain_id_mint, MINT_PUBLIC_INPUTS};
use lec_groth16_shielded::{
    deserialize_proof, deserialize_vk, fr_to_le_bytes, parse_public_input, serialize_vk, sha256,
    ShieldedVerifier,
};

/// Exact embedded `LECMA1` mint bundle length.
pub const MINT_NOTE_BYTES: usize = 264;
/// Maximum supply bound (`21,000,000 LEC × 10^8`), same as the gate-v3 cap.
pub const LECS3_MAX_SUPPLY_LEM: u64 = 21_000_000 * 100_000_000;

/// Parsed embedded 264-byte `MintNoteCircuit` bundle.
#[derive(Clone, Debug)]
pub struct ParsedMintNote {
    /// Public total minted amount (`0 < pool_in <= LECS3_MAX_SUPPLY_LEM`).
    pub pool_in: u64,
    /// 128-byte compressed BN254 Groth16 proof.
    pub proof: [u8; 128],
    /// `cm_out_0` 32-byte LE canonical Fr.
    pub cm_out_0: [u8; 32],
    /// `cm_out_1` 32-byte LE canonical Fr.
    pub cm_out_1: [u8; 32],
    /// 32-byte LE canonical Fr asset id.
    pub asset_id: [u8; 32],
    /// 32-byte LE canonical Fr (< 2^253) `ext_data_hash`.
    pub ext_data_hash: [u8; 32],
    /// `6` canonical public-input words:
    /// `[domain_mint, asset_tag, pool_in, ext_data_hash, cm_out_0, cm_out_1]`.
    pub public_inputs: Vec<Fr>,
}

/// Strict parse of a 264-byte embedded mint bundle (canonical `Fr`, `ext < 2^253`,
/// `0 < pool_in <= LECS3_MAX_SUPPLY_LEM`). Fails closed with a [`ProverError`].
pub fn parse_mint_note(bytes: &[u8]) -> Result<ParsedMintNote, ProverError> {
    if bytes.len() != MINT_NOTE_BYTES {
        return Err(e1113(
            "WITNESS_INVALID",
            format!(
                "embedded mint bundle must be exactly {MINT_NOTE_BYTES} B, got {} B",
                bytes.len()
            ),
        ));
    }
    let pool_in = u64::from_le_bytes(bytes[0..8].try_into().expect("8 bytes"));
    if pool_in == 0 || pool_in > LECS3_MAX_SUPPLY_LEM {
        return Err(e1113(
            "VALUE_BALANCE",
            format!("embedded mint pool_in {pool_in} must be in 1..={LECS3_MAX_SUPPLY_LEM}"),
        ));
    }
    let mut proof = [0u8; 128];
    proof.copy_from_slice(&bytes[8..136]);
    let mut cm_out_0 = [0u8; 32];
    cm_out_0.copy_from_slice(&bytes[136..168]);
    let mut cm_out_1 = [0u8; 32];
    cm_out_1.copy_from_slice(&bytes[168..200]);
    let cm_out_0_fr = parse_public_input(&cm_out_0).ok_or_else(|| {
        e1113(
            "WITNESS_INVALID",
            "mint cm_out_0 is not a canonical BN254 Fr element (< q required)",
        )
    })?;
    let cm_out_1_fr = parse_public_input(&cm_out_1).ok_or_else(|| {
        e1113(
            "WITNESS_INVALID",
            "mint cm_out_1 is not a canonical BN254 Fr element (< q required)",
        )
    })?;
    let mut asset_id = [0u8; 32];
    asset_id.copy_from_slice(&bytes[200..232]);
    let asset_tag = parse_public_input(&asset_id).ok_or_else(|| {
        e1113(
            "WITNESS_INVALID",
            "mint asset_id is not a canonical BN254 Fr element (< q required)",
        )
    })?;
    let mut ext_data_hash = [0u8; 32];
    ext_data_hash.copy_from_slice(&bytes[232..264]);
    if ext_data_hash[31] & 0xe0 != 0 {
        return Err(e1113(
            "WITNESS_INVALID",
            "mint ext_data_hash must be < 2^253 (top 3 bits zero)",
        ));
    }
    let ext_fr = parse_public_input(&ext_data_hash).ok_or_else(|| {
        e1113(
            "WITNESS_INVALID",
            "mint ext_data_hash is not a canonical BN254 Fr element (< q required)",
        )
    })?;
    let public_inputs = vec![
        domain_id_mint(),
        asset_tag,
        Fr::from(pool_in),
        ext_fr,
        cm_out_0_fr,
        cm_out_1_fr,
    ];
    Ok(ParsedMintNote {
        pool_in,
        proof,
        cm_out_0,
        cm_out_1,
        asset_id,
        ext_data_hash,
        public_inputs,
    })
}

/// Encode a canonical 264-byte embedded mint bundle.
#[allow(clippy::too_many_arguments)]
pub fn encode_mint_note(
    pool_in: u64,
    proof: &[u8],
    cm_out_0: &Fr,
    cm_out_1: &Fr,
    asset_id: &[u8; 32],
    ext_data_hash: &Fr,
) -> Result<Vec<u8>, ProverError> {
    if pool_in == 0 || pool_in > LECS3_MAX_SUPPLY_LEM {
        return Err(e1113(
            "VALUE_BALANCE",
            format!("embedded mint pool_in {pool_in} must be in 1..={LECS3_MAX_SUPPLY_LEM}"),
        ));
    }
    if proof.len() != 128 {
        return Err(e1113(
            "WITNESS_INVALID",
            format!("mint proof must be exactly 128 B, got {} B", proof.len()),
        ));
    }
    let ext = fr_to_le_bytes(ext_data_hash);
    if ext[31] & 0xe0 != 0 {
        return Err(e1113(
            "WITNESS_INVALID",
            "mint ext_data_hash must be < 2^253 (top 3 bits zero)",
        ));
    }
    let mut out = Vec::with_capacity(MINT_NOTE_BYTES);
    out.extend_from_slice(&pool_in.to_le_bytes());
    out.extend_from_slice(proof);
    out.extend_from_slice(&fr_to_le_bytes(cm_out_0));
    out.extend_from_slice(&fr_to_le_bytes(cm_out_1));
    out.extend_from_slice(asset_id);
    out.extend_from_slice(&ext);
    debug_assert_eq!(out.len(), MINT_NOTE_BYTES);
    Ok(out)
}

/// Local self-check of a 264-byte embedded mint bundle against the **embedded,
/// pinned** `vk_mint_v3.bin`. Never panics.
pub fn verify_mint_note(bundle: &[u8]) -> bool {
    verify_mint_note_result(bundle).is_ok()
}

/// Detailed variant of [`verify_mint_note`].
pub fn verify_mint_note_result(bundle: &[u8]) -> Result<(), ProverError> {
    verify_vk_pin_v3(SLOT_MINT)?;
    let parsed = parse_mint_note(bundle)?;
    let vk = deserialize_vk(VK_MINT_V3_BYTES).ok_or_else(|| {
        e1109(
            "VK_PIN_MISMATCH",
            "embedded vk_mint_v3.bin failed to deserialize",
        )
    })?;
    let vk_sha = sha256(&serialize_vk(&vk));
    if !ct_eq_hex(&vk_sha, VK_MINT_V3_SHA256) {
        return Err(e1109(
            "VK_PIN_MISMATCH",
            "embedded vk_mint_v3 SHA-256 != pinned value",
        ));
    }
    let proof = deserialize_proof(&parsed.proof).ok_or_else(|| {
        e1113(
            "WITNESS_INVALID",
            "mint proof bytes are not a canonical BN254 proof",
        )
    })?;
    let verifier = ShieldedVerifier::from_vk(&vk);
    if verifier.n_public_inputs() != MINT_PUBLIC_INPUTS {
        return Err(e1109(
            "VK_PIN_MISMATCH",
            "embedded vk_mint_v3 public-input count != 6",
        ));
    }
    let ok = verifier
        .verify(&proof, &parsed.public_inputs)
        .map_err(|e| e1113("UNSATISFIABLE", format!("verification error: {e}")))?;
    if !ok {
        return Err(e1113("PROOF_INVALID", "Groth16 mint pairing check failed"));
    }
    Ok(())
}
