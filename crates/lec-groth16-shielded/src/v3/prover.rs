//! Phase 14B **MASP v3** prover helpers: deterministic single-party testnet setup,
//! prove / verify and structural counts for `ShieldedActionCircuitV3<K>` and
//! `MintNoteCircuit`.
//!
//! ⚠️ **single-party testnet setup (NOT mainnet MPC ceremony)** — fresh public seeds
//! (`0x4C45_435F_5348_0303` for v3, `0x4C45_435F_5348_0304` for the mint circuit),
//! never reusing v1 (`…0001/0002/0008`) or v2 (`…0201/0202/0208`) keys.

use crate::prover::{
    verify_bundle, CircuitStats, DevSetup, ProveError, ShieldedVerifier,
};
use crate::v3::circuit::ShieldedActionCircuitV3;
use crate::v3::mint::MintNoteCircuit;
use ark_bn254::{Bn254, Fr};
use ark_groth16::{Groth16, PreparedVerifyingKey, Proof, ProvingKey, VerifyingKey};
use ark_relations::r1cs::{ConstraintSynthesizer, ConstraintSystem, SynthesisError};
use ark_snark::SNARK;
use rand::rngs::StdRng;
use rand::{RngCore, SeedableRng};

/// Deterministic dev/testnet setup seed for `ShieldedActionCircuitV3<2>`.
pub const DEV_SETUP_SEED_K2_V3: u64 = 0x4C45_435F_5348_0303;
/// Deterministic dev/testnet setup seed for `MintNoteCircuit`.
pub const DEV_SETUP_SEED_MINT_V3: u64 = 0x4C45_435F_5348_0304;

/// Fixed per-arity v3 dev/testnet setup seed (`K = 2` canonical only).
pub fn dev_setup_seed_v3<const K: usize>() -> Option<u64> {
    match K {
        2 => Some(DEV_SETUP_SEED_K2_V3),
        _ => None,
    }
}

/// Run the **deterministic single-party testnet setup** for
/// `ShieldedActionCircuitV3<K>` at `domain_id` (`domain_id_v3()` = 5,505,027).
///
/// ⚠️ `single-party testnet setup (NOT mainnet MPC ceremony)` — public seed ⇒ public
/// toxic waste. **DEV/TESTNET ONLY.**
pub fn dev_setup_v3<const K: usize>(
    seed: u64,
    domain_id: Fr,
) -> Result<DevSetup, SynthesisError> {
    let circuit = ShieldedActionCircuitV3::<K>::setup_shape(domain_id);
    let mut rng = StdRng::seed_from_u64(seed);
    let (pk, vk) = Groth16::<Bn254>::circuit_specific_setup(circuit, &mut rng)?;
    let pvk = PreparedVerifyingKey::from(vk.clone());
    Ok(DevSetup { pk, vk, pvk })
}

/// Deterministic single-party testnet setup for `MintNoteCircuit` at
/// `domain_id_mint()` = 5,505,028.
pub fn dev_setup_mint_v3(seed: u64, domain_id: Fr) -> Result<DevSetup, SynthesisError> {
    let circuit = MintNoteCircuit::setup_shape(domain_id);
    let mut rng = StdRng::seed_from_u64(seed);
    let (pk, vk) = Groth16::<Bn254>::circuit_specific_setup(circuit, &mut rng)?;
    let pvk = PreparedVerifyingKey::from(vk.clone());
    Ok(DevSetup { pk, vk, pvk })
}

/// Synthesize a v3 circuit and return its exact structural counts + satisfaction.
pub fn circuit_stats_v3<const K: usize>(
    circuit: &ShieldedActionCircuitV3<K>,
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

/// Synthesize a `MintNoteCircuit` and return its exact structural counts +
/// satisfaction.
pub fn circuit_stats_mint_v3(
    circuit: &MintNoteCircuit,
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

/// Prove a v3 shielded bundle (satisfaction-checked before proving).
pub fn prove_bundle_v3<const K: usize>(
    pk: &ProvingKey<Bn254>,
    circuit: &ShieldedActionCircuitV3<K>,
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

/// [`prove_bundle_v3`] with a deterministic RNG seed (fixtures/tests only).
pub fn prove_bundle_v3_seeded<const K: usize>(
    pk: &ProvingKey<Bn254>,
    circuit: &ShieldedActionCircuitV3<K>,
    seed: u64,
) -> Result<Proof<Bn254>, ProveError> {
    let mut rng = StdRng::seed_from_u64(seed);
    prove_bundle_v3(pk, circuit, &mut rng)
}

/// Prove a `MintNoteCircuit` (satisfaction-checked before proving).
pub fn prove_mint_v3(
    pk: &ProvingKey<Bn254>,
    circuit: &MintNoteCircuit,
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

/// [`prove_mint_v3`] with a deterministic RNG seed (fixtures/tests only).
pub fn prove_mint_v3_seeded(
    pk: &ProvingKey<Bn254>,
    circuit: &MintNoteCircuit,
    seed: u64,
) -> Result<Proof<Bn254>, ProveError> {
    let mut rng = StdRng::seed_from_u64(seed);
    prove_mint_v3(pk, circuit, &mut rng)
}

/// Verify a v3 proof against its `3K + 4` canonical public inputs.
pub fn verify_bundle_v3(
    vk: &VerifyingKey<Bn254>,
    proof: &Proof<Bn254>,
    public_inputs: &[Fr],
) -> Result<bool, SynthesisError> {
    verify_bundle(vk, proof, public_inputs)
}

/// Verify a `MintNoteCircuit` proof against its `6` canonical public inputs.
pub fn verify_mint_v3(
    vk: &VerifyingKey<Bn254>,
    proof: &Proof<Bn254>,
    public_inputs: &[Fr],
) -> Result<bool, SynthesisError> {
    verify_bundle(vk, proof, public_inputs)
}

/// Build a [`ShieldedVerifier`] for a v3 VK.
pub fn shielded_v3_verifier(vk: &VerifyingKey<Bn254>) -> ShieldedVerifier {
    ShieldedVerifier::from_vk(vk)
}
