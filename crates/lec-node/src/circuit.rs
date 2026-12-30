//! Thin node-side wiring to the real Halo2 IPA bundle verifier (`lec-circuits`).
//!
//! Phase B nodes may run proof verification for shielded bundles at submission time.
//! This wrapper performs deterministic `Params::<EqAffine>::new(k)` setup (no trusted
//! setup), exposes the pinned VK_ID, and verifies real proof bytes against canonical
//! public inputs.

use halo2_proofs::pasta::{EqAffine, Fp};
use halo2_proofs::plonk::VerifyingKey;
use halo2_proofs::poly::commitment::Params;
use lec_circuits::prover::{
    params_for, prove, setup, verify, vk_digest, CircuitError, VkDigest, ACTION_BUNDLE_2_NAME,
    ACTION_BUNDLE_8_NAME, CIRCUIT_VERSION,
};
use lec_circuits::{BundleWitness, HEADER_INSTANCE_FIELDS, NUM_ACTION_INSTANCE_FIELDS};

/// Loaded 2-action bundle verifier (k = 13, `action_bundle_2_v1`).
pub struct CircuitVerifier2 {
    pub params: Params<EqAffine>,
    pub vk: VerifyingKey<EqAffine>,
    pub vk_id: VkDigest,
}

impl CircuitVerifier2 {
    /// Deterministic setup (real VK/PK, no trusted setup) for `action_bundle_2_v1`.
    pub fn load() -> Result<Self, CircuitError> {
        let (params, vk, _pk) = setup::<2>(13)?;
        let vk_id = vk_digest(&vk, ACTION_BUNDLE_2_NAME, CIRCUIT_VERSION, 13)?;
        Ok(CircuitVerifier2 { params, vk, vk_id })
    }

    /// Number of public inputs expected for a 2-action bundle.
    pub fn instance_len(&self) -> usize {
        HEADER_INSTANCE_FIELDS + 2 * NUM_ACTION_INSTANCE_FIELDS
    }

    /// Verify a real Halo2 IPA proof against its canonical public inputs.
    pub fn verify(&self, instances: &[Fp], proof: &[u8]) -> Result<(), CircuitError> {
        verify::<2>(&self.params, &self.vk, instances, proof)
    }
}

/// Loaded 8-action batch verifier (k = 15, `action_bundle_8_v1`). Setup is expensive
/// (k=15 IPA params), so construct it on demand.
pub struct CircuitVerifier8 {
    pub params: Params<EqAffine>,
    pub vk: VerifyingKey<EqAffine>,
    pub vk_id: VkDigest,
}

impl CircuitVerifier8 {
    pub fn load() -> Result<Self, CircuitError> {
        let (params, vk, _pk) = setup::<8>(15)?;
        let vk_id = vk_digest(&vk, ACTION_BUNDLE_8_NAME, CIRCUIT_VERSION, 15)?;
        Ok(CircuitVerifier8 { params, vk, vk_id })
    }

    pub fn instance_len(&self) -> usize {
        HEADER_INSTANCE_FIELDS + 8 * NUM_ACTION_INSTANCE_FIELDS
    }

    pub fn verify(&self, instances: &[Fp], proof: &[u8]) -> Result<(), CircuitError> {
        verify::<8>(&self.params, &self.vk, instances, proof)
    }
}

/// Helper for tests/tooling: build deterministic params + keypair for the 2-action circuit
/// and produce a proof from a witness (real Halo2 IPA, no trusted setup).
pub fn prove_bundle_2(
    witness: BundleWitness,
) -> Result<(Vec<Fp>, Vec<u8>, VkDigest), CircuitError> {
    let params = params_for::<2>(13);
    let (_p, vk, pk) = setup::<2>(13)?;
    let instances = witness.instance_values();
    let proof = prove::<2>(&params, &pk, witness)?;
    let vk_id = vk_digest(&vk, ACTION_BUNDLE_2_NAME, CIRCUIT_VERSION, 13)?;
    Ok((instances, proof, vk_id))
}

/// Helper for tests/tooling around 8-action bundles.
pub fn prove_bundle_8(
    witness: BundleWitness,
) -> Result<(Vec<Fp>, Vec<u8>, VkDigest), CircuitError> {
    let params = params_for::<8>(15);
    let (_p, vk, pk) = setup::<8>(15)?;
    let instances = witness.instance_values();
    let proof = prove::<8>(&params, &pk, witness)?;
    let vk_id = vk_digest(&vk, ACTION_BUNDLE_8_NAME, CIRCUIT_VERSION, 15)?;
    Ok((instances, proof, vk_id))
}
