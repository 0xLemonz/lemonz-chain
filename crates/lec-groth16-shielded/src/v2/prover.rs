//! Phase 9B circuit **v2** prover helpers: canonical `ext_data_hash`, deterministic
//! single-party testnet setup, prove/verify and structural counts.
//!
//! ⚠️ **single-party testnet setup (NOT mainnet MPC ceremony)** — fresh public seeds
//! (`0x4C45_435F_5348_0201/0202/0208`), never reusing v1 keys.

use crate::prover::{
    parse_public_input, verify_bundle, CircuitStats, DevSetup, ProveError, ShieldedVerifier,
};
use crate::v2::circuit::{ShieldedActionCircuitV2, SHIELDED_V2_CHAIN_ID};
use ark_bn254::{Bn254, Fr};
use ark_groth16::{Groth16, PreparedVerifyingKey, Proof, ProvingKey, VerifyingKey};
use ark_relations::r1cs::{ConstraintSynthesizer, ConstraintSystem, SynthesisError};
use ark_snark::SNARK;
use rand::rngs::StdRng;
use rand::{RngCore, SeedableRng};
use sha2::{Digest, Sha256};

/// Domain string of the canonical v2 `ext_data_hash` preimage (15 B, NO trailing NUL).
pub const EXT_DATA_DOMAIN_V2: &[u8] = b"LEC_EXT_DATA_V2";
/// `action_kind` for a shielded → shielded transfer (`unshield_amount_lem == 0`).
pub const ACTION_KIND_SHIELDED_TRANSFER: u8 = 0x00;
/// `action_kind` for an Unshield exit (`unshield_amount_lem > 0`).
pub const ACTION_KIND_UNSHIELD: u8 = 0x01;
/// `ext_data_hash` keeps the low 253 bits of the SHA-256 digest (`< 2^253 < q`).
pub const EXT_DATA_HASH_BITS: usize = 253;

/// Deterministic dev/testnet setup seed for `K = 1` v2.
pub const DEV_SETUP_SEED_K1_V2: u64 = 0x4C45_435F_5348_0201;
/// Deterministic dev/testnet setup seed for `K = 2` v2.
pub const DEV_SETUP_SEED_K2_V2: u64 = 0x4C45_435F_5348_0202;
/// Deterministic dev/testnet setup seed for `K = 8` v2.
pub const DEV_SETUP_SEED_K8_V2: u64 = 0x4C45_435F_5348_0208;

/// Fixed per-arity v2 dev/testnet setup seed (`K ∈ {1, 2, 8}`).
pub fn dev_setup_seed_v2<const K: usize>() -> Option<u64> {
    match K {
        1 => Some(DEV_SETUP_SEED_K1_V2),
        2 => Some(DEV_SETUP_SEED_K2_V2),
        8 => Some(DEV_SETUP_SEED_K8_V2),
        _ => None,
    }
}

/// Canonical 74-byte `ext_data_hash` preimage (Jack `#755` order, D-6):
///
/// ```text
/// utf8("LEC_EXT_DATA_V2") ‖ u8(chain_id_len) ‖ u8(chain_id) ‖ u8(action_kind)
///   ‖ recipient_pkh_32[32] ‖ u64le(unshield_lem) ‖ u64le(fee_lem) ‖ u64le(deadline_height)
/// ```
pub fn ext_data_preimage_v2(
    chain_id_len: u8,
    chain_id: u8,
    action_kind: u8,
    recipient_pkh_32: &[u8; 32],
    unshield_lem: u64,
    fee_lem: u64,
    deadline_height: u64,
) -> Vec<u8> {
    let mut pre = Vec::with_capacity(74);
    pre.extend_from_slice(EXT_DATA_DOMAIN_V2);
    pre.push(chain_id_len);
    pre.push(chain_id);
    pre.push(action_kind);
    pre.extend_from_slice(recipient_pkh_32);
    pre.extend_from_slice(&unshield_lem.to_le_bytes());
    pre.extend_from_slice(&fee_lem.to_le_bytes());
    pre.extend_from_slice(&deadline_height.to_le_bytes());
    pre
}

/// Raw 32-byte SHA-256 digest of the canonical preimage (before the 253-bit mask).
pub fn ext_data_digest_v2(
    chain_id_len: u8,
    chain_id: u8,
    action_kind: u8,
    recipient_pkh_32: &[u8; 32],
    unshield_lem: u64,
    fee_lem: u64,
    deadline_height: u64,
) -> [u8; 32] {
    let pre = ext_data_preimage_v2(
        chain_id_len,
        chain_id,
        action_kind,
        recipient_pkh_32,
        unshield_lem,
        fee_lem,
        deadline_height,
    );
    let digest = Sha256::digest(&pre);
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

/// **Canonical `ext_data_hash` (v2, Jack `#755`):**
/// `int_le(SHA-256(preimage)) & ((1 << 253) - 1)` — always `< 2^253 < q`.
pub fn compute_ext_data_hash_v2(
    chain_id_len: u8,
    chain_id: u8,
    action_kind: u8,
    recipient_pkh_32: &[u8; 32],
    unshield_lem: u64,
    fee_lem: u64,
    deadline_height: u64,
) -> Fr {
    let mut masked = ext_data_digest_v2(
        chain_id_len,
        chain_id,
        action_kind,
        recipient_pkh_32,
        unshield_lem,
        fee_lem,
        deadline_height,
    );
    // Keep the low 253 bits: clear the top 3 bits of the 256-bit LE integer.
    masked[31] &= 0x1F;
    parse_public_input(&masked).expect("masked 253-bit digest is always < 2^253 < q")
}

/// Convenience: `ext_data_hash` of a bundle with the fixed LEC testnet chain id
/// (`chain_id_len = 1`, `chain_id = 0x54`) and the action kind derived from
/// `unshield_lem > 0` (`0x01` UNSHIELD / `0x00` SHIELDED_TRANSFER).
pub fn ext_data_hash_for_bundle_v2(
    unshield_lem: u64,
    fee_lem: u64,
    deadline_height: u64,
    recipient_pkh_32: &[u8; 32],
) -> Fr {
    let action_kind = if unshield_lem > 0 {
        ACTION_KIND_UNSHIELD
    } else {
        ACTION_KIND_SHIELDED_TRANSFER
    };
    compute_ext_data_hash_v2(
        1,
        SHIELDED_V2_CHAIN_ID as u8,
        action_kind,
        recipient_pkh_32,
        unshield_lem,
        fee_lem,
        deadline_height,
    )
}

/// Run the **deterministic single-party testnet setup** for `ShieldedActionCircuitV2<K>`
/// at the given `domain_id` (`domain_id_v2()` = 5,505,026 for the LEC testnet).
///
/// ⚠️ `single-party testnet setup (NOT mainnet MPC ceremony)` — public seed ⇒ public
/// toxic waste. **DEV/TESTNET ONLY.** Never reuse v1 keys.
pub fn dev_setup_v2<const K: usize>(
    seed: u64,
    domain_id: Fr,
) -> Result<DevSetup, SynthesisError> {
    let circuit = ShieldedActionCircuitV2::<K>::setup_shape(domain_id);
    let mut rng = StdRng::seed_from_u64(seed);
    let (pk, vk) = Groth16::<Bn254>::circuit_specific_setup(circuit, &mut rng)?;
    let pvk = PreparedVerifyingKey::from(vk.clone());
    Ok(DevSetup { pk, vk, pvk })
}

/// Synthesize a v2 circuit and return its exact structural counts + satisfaction.
pub fn circuit_stats_v2<const K: usize>(
    circuit: &ShieldedActionCircuitV2<K>,
) -> Result<(CircuitStats, bool), SynthesisError> {
    let cs = ConstraintSystem::<Fr>::new_ref();
    circuit.clone().generate_constraints(cs.clone())?;
    let satisfied = cs.is_satisfied()?;
    let stats = CircuitStats {
        constraints: cs.num_constraints(),
        witness_variables: cs.num_witness_variables(),
        instance_variables: cs.num_instance_variables(),
    };
    Ok((stats, satisfied))
}

/// Prove a v2 shielded bundle (satisfaction-checked before proving — a release build
/// never emits a garbage proof for an unsatisfiable witness).
pub fn prove_bundle_v2<const K: usize>(
    pk: &ProvingKey<Bn254>,
    circuit: &ShieldedActionCircuitV2<K>,
    rng: &mut (impl RngCore + rand::CryptoRng),
) -> Result<Proof<Bn254>, ProveError> {
    let cs = ConstraintSystem::<Fr>::new_ref();
    circuit.clone().generate_constraints(cs.clone())?;
    if !cs.is_satisfied()? {
        return Err(ProveError::Unsatisfiable);
    }
    drop(cs);
    let proof = Groth16::<Bn254>::prove(pk, circuit.clone(), rng)?;
    Ok(proof)
}

/// [`prove_bundle_v2`] with a deterministic RNG seed (fixtures/tests only).
pub fn prove_bundle_v2_seeded<const K: usize>(
    pk: &ProvingKey<Bn254>,
    circuit: &ShieldedActionCircuitV2<K>,
    seed: u64,
) -> Result<Proof<Bn254>, ProveError> {
    let mut rng = StdRng::seed_from_u64(seed);
    prove_bundle_v2(pk, circuit, &mut rng)
}

/// Verify a v2 proof against its `4K + 2` canonical public inputs.
pub fn verify_bundle_v2(
    vk: &VerifyingKey<Bn254>,
    proof: &Proof<Bn254>,
    public_inputs: &[Fr],
) -> Result<bool, SynthesisError> {
    verify_bundle(vk, proof, public_inputs)
}

/// Build a [`ShieldedVerifier`] for a v2 VK (kept for symmetry with v1).
pub fn shielded_v2_verifier(vk: &VerifyingKey<Bn254>) -> ShieldedVerifier {
    ShieldedVerifier::from_vk(vk)
}
