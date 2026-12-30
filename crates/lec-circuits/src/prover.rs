//! Halo2 IPA setup / proving / verification helpers (no trusted setup).
//!
//! Parameters are generated deterministically by `halo2_proofs::poly::commitment::Params::new(k)`
//! which uses the fixed public hash-to-curve domain `"Halo2-Parameters"` on Vesta (no toxic
//! waste, reproducible across builds). `VK_ID` mixes the LEC parameter seed
//! `BLAKE3("LEC-Halo2-IPA-v1")`, the circuit name, the circuit version and the VK content.

use crate::action::{
    ActionBundleCircuit, BundleWitness, HEADER_INSTANCE_FIELDS, NUM_ACTION_INSTANCE_FIELDS,
};
use halo2_proofs::pasta::{EqAffine, Fp};
use halo2_proofs::plonk::{
    create_proof, keygen_pk, keygen_vk, verify_proof, ProvingKey, SingleVerifier, VerifyingKey,
};
use halo2_proofs::poly::commitment::Params;
use halo2_proofs::transcript::{Blake2bRead, Blake2bWrite, Challenge255};
use lec_primitives::hash;
use rand10::rngs::SysRng;
use rand_core10::UnwrapErr;
use std::fmt;

/// Domain for the LEC parameter seed (public, no secret).
pub const PARAM_SEED_DOMAIN: &str = "LEC-Halo2-IPA-v1";
/// Domain for VK_ID derivation.
pub const VK_DIGEST_DOMAIN: &str = "LEC-v1-vk-digest";
/// Circuit name: 2-Action.
pub const ACTION_BUNDLE_2_NAME: &str = "action_bundle_2_v1";
/// Circuit name: 8-Action batch.
pub const ACTION_BUNDLE_8_NAME: &str = "action_bundle_8_v1";
/// Circuit version (bump on any circuit change = hard fork).
/// v2: in-circuit Pedersen `cv = [out_value]·V + [out_rcv]·R` ECC gadget (Phase F).
pub const CIRCUIT_VERSION: u16 = 3; // v3: CKT-1 key-chain constraints (ivk/pk_d/rk/nk)
/// VK_ID registry entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VkDigest {
    pub circuit_name: &'static str,
    pub version: u16,
    pub k: u32,
    /// `BLAKE3("LEC-v1-vk-digest" || name || version || param_seed || transcript_repr)`
    pub vk_id: [u8; 32],
}

/// Result of a circuit setup: `(params, verifying key, proving key)`.
pub type CircuitSetup = (
    Params<EqAffine>,
    VerifyingKey<EqAffine>,
    ProvingKey<EqAffine>,
);

/// Circuit error.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CircuitError {
    /// Key generation failed.
    Keygen,
    /// Proof generation failed.
    Proof,
    /// Proof verification failed.
    Verify,
    /// Witness / instance shape mismatch.
    Shape(&'static str),
}

impl CircuitError {
    pub const fn code(&self) -> &'static str {
        match self {
            CircuitError::Keygen => "E-0501",
            CircuitError::Proof => "E-0502",
            CircuitError::Verify => "E-0503",
            CircuitError::Shape(_) => "E-0504",
        }
    }
}

impl fmt::Display for CircuitError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CircuitError::Keygen => write!(f, "E-0501: Halo2 key generation failed"),
            CircuitError::Proof => write!(f, "E-0502: Halo2 proof generation failed"),
            CircuitError::Verify => write!(f, "E-0503: Halo2 proof verification failed"),
            CircuitError::Shape(s) => write!(f, "E-0504: shape mismatch: {s}"),
        }
    }
}

impl std::error::Error for CircuitError {}

impl From<halo2_proofs::plonk::Error> for CircuitError {
    fn from(_: halo2_proofs::plonk::Error) -> Self {
        CircuitError::Verify
    }
}

/// `param_seed = BLAKE3("LEC-Halo2-IPA-v1")`.
pub fn param_seed() -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(PARAM_SEED_DOMAIN.as_bytes());
    *h.finalize().as_bytes()
}

/// The number of public inputs for `N` actions.
pub const fn num_instances<const N: usize>() -> usize {
    HEADER_INSTANCE_FIELDS + N * NUM_ACTION_INSTANCE_FIELDS
}

/// Deterministic IPA parameters for circuit `N` at `k`.
pub fn params_for<const N: usize>(k: u32) -> Params<EqAffine> {
    let _ = N;
    Params::<EqAffine>::new(k)
}

/// Real `ProvingKey` / `VerifyingKey` setup from the empty circuit (no trusted setup).
pub fn setup<const N: usize>(k: u32) -> Result<CircuitSetup, CircuitError> {
    let params = params_for::<N>(k);
    let empty = ActionBundleCircuit::<N>::empty();
    let vk = keygen_vk(&params, &empty).map_err(|_| CircuitError::Keygen)?;
    let pk = keygen_pk(&params, vk.clone(), &empty).map_err(|_| CircuitError::Keygen)?;
    Ok((params, vk, pk))
}

/// Generate a real Halo2 IPA proof for `witness`. Returns the raw proof bytes.
pub fn prove<const N: usize>(
    params: &Params<EqAffine>,
    pk: &ProvingKey<EqAffine>,
    witness: BundleWitness,
) -> Result<Vec<u8>, CircuitError> {
    if witness.actions.len() != N {
        return Err(CircuitError::Shape("witness.actions.len() != N"));
    }
    if witness.padded_count != N as u8 {
        return Err(CircuitError::Shape("witness.padded_count != N"));
    }
    let instances = witness.instance_values();
    let circuit = ActionBundleCircuit::<N>::new(witness);
    let mut transcript = Blake2bWrite::<_, EqAffine, Challenge255<EqAffine>>::init(Vec::new());
    let rng = UnwrapErr(SysRng);
    let column: &[Fp] = &instances;
    let proof_instances: &[&[Fp]] = &[column];
    let instances_arg: &[&[&[Fp]]] = &[proof_instances];
    create_proof(params, pk, &[circuit], instances_arg, rng, &mut transcript)
        .map_err(|_| CircuitError::Proof)?;
    Ok(transcript.finalize())
}

/// Verify a proof against the public inputs and VK.
pub fn verify<const N: usize>(
    params: &Params<EqAffine>,
    vk: &VerifyingKey<EqAffine>,
    instances: &[Fp],
    proof: &[u8],
) -> Result<(), CircuitError> {
    if instances.len() != num_instances::<N>() {
        return Err(CircuitError::Shape("wrong number of public inputs"));
    }
    let strategy = SingleVerifier::new(params);
    // P1 (#536): reject trailing bytes after a valid proof (proof malleability / txid
    // dedup games). We wrap the proof in a Cursor and check it was fully consumed.
    let mut cursor = std::io::Cursor::new(proof);
    let mut transcript = Blake2bRead::<_, EqAffine, Challenge255<EqAffine>>::init(&mut cursor);
    let proof_instances: &[&[Fp]] = &[instances];
    let instances_arg: &[&[&[Fp]]] = &[proof_instances];
    verify_proof(params, vk, strategy, instances_arg, &mut transcript)
        .map_err(|_| CircuitError::Verify)?;
    if cursor.position() as usize != proof.len() {
        return Err(CircuitError::Shape("trailing bytes in proof"));
    }
    Ok(())
}

/// Compute the `VK_ID` for a verifying key (pinned in genesis/activation registry).
pub fn vk_digest(
    vk: &VerifyingKey<EqAffine>,
    circuit_name: &'static str,
    version: u16,
    k: u32,
) -> Result<VkDigest, CircuitError> {
    let mut transcript = Blake2bWrite::<_, EqAffine, Challenge255<EqAffine>>::init(Vec::new());
    vk.hash_into(&mut transcript)
        .map_err(|_| CircuitError::Keygen)?;
    let vk_commit = transcript.finalize();
    let version_bytes = version.to_le_bytes();
    let seed = param_seed();
    let vk_id = hash::domain_hash(
        VK_DIGEST_DOMAIN,
        &[
            circuit_name.as_bytes(),
            &version_bytes,
            &crate::prover::k_bytes(k),
            &seed,
            &vk_commit,
        ],
    );
    Ok(VkDigest {
        circuit_name,
        version,
        k,
        vk_id,
    })
}

fn k_bytes(k: u32) -> [u8; 4] {
    k.to_le_bytes()
}
