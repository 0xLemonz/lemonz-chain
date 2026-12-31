//! **DEV/TESTNET setup**, prover, verifier and serialization helpers for
//! [`ShieldedActionCircuit<K>`].
//!
//! # ⚠️ single-party testnet setup (NOT mainnet MPC ceremony)
//!
//! [`dev_setup`] runs `ark-groth16`'s `circuit_specific_setup` on the **real**
//! `ShieldedActionCircuit<K>` from a single party using a **deterministic, public RNG
//! seed**. It produces real, working `pk`/`vk` for testnet fixtures — but whoever knows
//! the seed knows the toxic waste (`α, β, γ, δ, τ`) and could forge proofs. This is a
//! **single-party testnet setup (NOT mainnet MPC ceremony)**; a mainnet deployment
//! requires a multi-party trusted-setup ceremony
//! (see `research/PHASE8-REAL-TRANSFER-BLUEPRINT.md` §9.3).

use crate::circuit::ShieldedActionCircuit;
use ark_bn254::{Bn254, Fr};
use ark_ff::{BigInteger, PrimeField};
use ark_groth16::{Groth16, PreparedVerifyingKey, Proof, ProvingKey, VerifyingKey};
use ark_relations::r1cs::{ConstraintSynthesizer, ConstraintSystem, SynthesisError};
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};
use ark_snark::SNARK;
use rand::rngs::StdRng;
use rand::SeedableRng;
use sha2::{Digest, Sha256};
use std::fmt;
use std::io::Cursor;
use std::time::{Duration, Instant};

/// Banner that MUST accompany every dev/testnet setup artifact.
pub const DEV_SETUP_BANNER: &str =
    "single-party testnet setup (NOT mainnet MPC ceremony) — deterministic public seed; testnet/dev fixtures only";

/// Deterministic dev/testnet setup seeds (public; **not** secret — see module docs).
pub const DEV_SETUP_SEED_K1: u64 = 0x4C45_435F_5348_0001; // "LEC_SHIELDED" K=1
/// Seed for the `K = 2` bundle circuit.
pub const DEV_SETUP_SEED_K2: u64 = 0x4C45_435F_5348_0002;
/// Seed for the `K = 8` bundle circuit.
pub const DEV_SETUP_SEED_K8: u64 = 0x4C45_435F_5348_0008;

/// Fixed per-arity dev/testnet setup seed (`K ∈ {1, 2, 8}`).
pub fn dev_setup_seed<const K: usize>() -> Option<u64> {
    match K {
        1 => Some(DEV_SETUP_SEED_K1),
        2 => Some(DEV_SETUP_SEED_K2),
        8 => Some(DEV_SETUP_SEED_K8),
        _ => None,
    }
}

/// A complete dev/testnet Groth16 key set for `ShieldedActionCircuit<K>`.
pub struct DevSetup {
    /// Proving key (large; never shipped to the edge verifier).
    pub pk: ProvingKey<Bn254>,
    /// Verifying key (the artifact pinned by `lec-groth16-gate`, compressed ≈ few KB).
    pub vk: VerifyingKey<Bn254>,
    /// Prepared verifying key derived from `vk` (pairing precomputation).
    pub pvk: PreparedVerifyingKey<Bn254>,
}

/// Run the **deterministic single-party testnet setup** for `ShieldedActionCircuit<K>`
/// at the given `domain_id` (`chain_id || circuit_version`).
///
/// The constraint shape is independent of witness values, but the circuit binds
/// `domain_id` as a **constant** in the public-input-0 equality constraint, so the R1CS
/// matrices (and therefore the verifying key) depend on `domain_id`: the resulting VK is
/// only valid for circuits configured with this same `domain_id`. A chain/circuit-version
/// bump therefore requires a fresh setup (and a new VK pin).
///
/// ⚠️ `single-party testnet setup (NOT mainnet MPC ceremony)`: public seed ⇒ public toxic
/// waste. **DEV/TESTNET ONLY.**
pub fn dev_setup<const K: usize>(seed: u64, domain_id: Fr) -> Result<DevSetup, SynthesisError> {
    let circuit = ShieldedActionCircuit::<K>::setup_shape(domain_id);
    let mut rng = StdRng::seed_from_u64(seed);
    let (pk, vk) = Groth16::<Bn254>::circuit_specific_setup(circuit, &mut rng)?;
    let pvk = PreparedVerifyingKey::from(vk.clone());
    Ok(DevSetup { pk, vk, pvk })
}

/// Errors returned by [`prove_bundle`].
#[derive(Debug)]
pub enum ProveError {
    /// Constraint synthesis failed (e.g. missing witness assignment).
    Synthesis(SynthesisError),
    /// The witness does **not** satisfy the circuit (forged anchor, wrong `nk`,
    /// range-check overflow, tampered public input, …). No proof is produced.
    Unsatisfiable,
}

impl fmt::Display for ProveError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ProveError::Synthesis(e) => write!(f, "witness synthesis failed: {e}"),
            ProveError::Unsatisfiable => {
                write!(f, "witness is unsatisfiable (circuit constraints not met)")
            }
        }
    }
}

impl std::error::Error for ProveError {}

impl From<SynthesisError> for ProveError {
    fn from(e: SynthesisError) -> Self {
        ProveError::Synthesis(e)
    }
}

/// Structural counts of a synthesized circuit (measured, not estimated).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CircuitStats {
    /// `cs.num_constraints()`
    pub constraints: usize,
    /// `cs.num_witness_variables()`
    pub witness_variables: usize,
    /// `cs.num_instance_variables()` (includes the leading `Variable::One` ⇒ `4*K + 1`)
    pub instance_variables: usize,
}

/// Synthesize the circuit and return its exact structural counts. Also reports
/// [`CircuitStats::satisfied`] via the returned tuple's second element.
pub fn circuit_stats<const K: usize>(
    circuit: &ShieldedActionCircuit<K>,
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

/// Prove a shielded action bundle.
///
/// Before proving, the witness is synthesized into a fresh constraint system and
/// **checked for satisfaction** (ark-groth16's own `prove` only `debug_assert!`s this,
/// so a release build would silently produce a garbage proof for an unsatisfiable
/// witness). Returns [`ProveError::Unsatisfiable`] if any constraint fails.
pub fn prove_bundle<const K: usize>(
    pk: &ProvingKey<Bn254>,
    circuit: &ShieldedActionCircuit<K>,
    rng: &mut (impl rand::RngCore + rand::CryptoRng),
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

/// [`prove_bundle`] with a deterministic RNG seed (used for fixtures/tests).
pub fn prove_bundle_seeded<const K: usize>(
    pk: &ProvingKey<Bn254>,
    circuit: &ShieldedActionCircuit<K>,
    seed: u64,
) -> Result<Proof<Bn254>, ProveError> {
    let mut rng = StdRng::seed_from_u64(seed);
    prove_bundle(pk, circuit, &mut rng)
}

/// A verifier holding a prepared verifying key for `ShieldedActionCircuit<K>`
/// (`4 * K` public inputs).
#[derive(Clone)]
pub struct ShieldedVerifier {
    pvk: PreparedVerifyingKey<Bn254>,
    n_public_inputs: usize,
}

impl ShieldedVerifier {
    /// Build from a verifying key (recomputes the prepared key from `vk`).
    pub fn from_vk(vk: &VerifyingKey<Bn254>) -> Self {
        Self {
            pvk: PreparedVerifyingKey::from(vk.clone()),
            n_public_inputs: vk.gamma_abc_g1.len().saturating_sub(1),
        }
    }

    /// Expected number of public inputs (`4 * K` for a valid `ShieldedActionCircuit<K>` VK).
    pub fn n_public_inputs(&self) -> usize {
        self.n_public_inputs
    }

    /// Verify `proof` against the canonical public inputs. Returns `Ok(false)` for a
    /// wrong input count or a failed pairing check.
    pub fn verify(
        &self,
        proof: &Proof<Bn254>,
        public_inputs: &[Fr],
    ) -> Result<bool, SynthesisError> {
        if public_inputs.len() != self.n_public_inputs {
            return Ok(false);
        }
        Groth16::<Bn254>::verify_proof(&self.pvk, proof, public_inputs)
    }
}

/// Convenience one-shot verification (builds the prepared key each call).
pub fn verify_bundle(
    vk: &VerifyingKey<Bn254>,
    proof: &Proof<Bn254>,
    public_inputs: &[Fr],
) -> Result<bool, SynthesisError> {
    ShieldedVerifier::from_vk(vk).verify(proof, public_inputs)
}

/// Canonical 32-byte little-endian encoding of an `Fr` (gate public-input wire format).
pub fn fr_to_le_bytes(fr: &Fr) -> [u8; 32] {
    let mut out = [0u8; 32];
    out.copy_from_slice(&fr.into_bigint().to_bytes_le());
    out
}

/// Concatenate public inputs as `32 * n` little-endian bytes.
pub fn public_inputs_to_bytes(inputs: &[Fr]) -> Vec<u8> {
    let mut out = Vec::with_capacity(inputs.len() * 32);
    for i in inputs {
        out.extend_from_slice(&fr_to_le_bytes(i));
    }
    out
}

/// Parse **one** public input from exactly 32 little-endian bytes with an explicit
/// canonical check: `Fr::from_bigint` returns `None` for any integer `≥ q` (we never
/// call `from_le_bytes_mod_order`, which would silently alias `x + q` to `x`).
pub fn parse_public_input(bytes: &[u8]) -> Option<Fr> {
    if bytes.len() != 32 {
        return None;
    }
    let mut limbs = [0u64; 4];
    for (i, limb) in limbs.iter_mut().enumerate() {
        *limb = u64::from_le_bytes(bytes[i * 8..(i + 1) * 8].try_into().ok()?);
    }
    Fr::from_bigint(ark_ff::BigInteger256::new(limbs))
}

/// Decode `32 * n` little-endian bytes into canonical `Fr` values (rejects `≥ q` or
/// wrong length — `from_bigint`, never `from_le_bytes_mod_order`).
pub fn public_inputs_from_bytes(bytes: &[u8]) -> Option<Vec<Fr>> {
    if bytes.len() % 32 != 0 {
        return None;
    }
    let mut out = Vec::with_capacity(bytes.len() / 32);
    let (chunks, _rest) = bytes.as_chunks::<32>();
    for chunk in chunks {
        out.push(parse_public_input(chunk)?);
    }
    Some(out)
}

/// SHA-256 of a byte slice.
pub fn sha256(bytes: &[u8]) -> [u8; 32] {
    let d = Sha256::digest(bytes);
    let mut out = [0u8; 32];
    out.copy_from_slice(&d);
    out
}

/// Compressed canonical serialization of a verifying key.
pub fn serialize_vk(vk: &VerifyingKey<Bn254>) -> Vec<u8> {
    let mut out = Vec::new();
    vk.serialize_compressed(&mut out).expect("vk serialize");
    out
}

/// Compressed canonical serialization of a prepared verifying key.
pub fn serialize_pvk(pvk: &PreparedVerifyingKey<Bn254>) -> Vec<u8> {
    let mut out = Vec::new();
    pvk.serialize_compressed(&mut out).expect("pvk serialize");
    out
}

/// Compressed canonical serialization of a Groth16 proof (exactly 128 bytes for BN254).
pub fn serialize_proof(proof: &Proof<Bn254>) -> Vec<u8> {
    let mut out = Vec::new();
    proof
        .serialize_compressed(&mut out)
        .expect("proof serialize");
    out
}

/// Strictly deserialize a compressed verifying key (canonical, no trailing bytes).
pub fn deserialize_vk(bytes: &[u8]) -> Option<VerifyingKey<Bn254>> {
    let mut cur = Cursor::new(bytes);
    let vk = VerifyingKey::<Bn254>::deserialize_compressed(&mut cur).ok()?;
    if cur.position() as usize != bytes.len() {
        return None;
    }
    Some(vk)
}

/// Strictly deserialize a compressed proof (canonical, no trailing bytes).
pub fn deserialize_proof(bytes: &[u8]) -> Option<Proof<Bn254>> {
    let mut cur = Cursor::new(bytes);
    let proof = Proof::<Bn254>::deserialize_compressed(&mut cur).ok()?;
    if cur.position() as usize != bytes.len() {
        return None;
    }
    Some(proof)
}

/// Timed measurement of a full prove + verify round-trip for a satisfiable circuit.
#[derive(Clone, Debug)]
pub struct RoundTripMeasurement {
    pub constraints: usize,
    pub witness_variables: usize,
    pub instance_variables: usize,
    pub prove_time: Duration,
    pub verify_time: Duration,
    pub proof_bytes: usize,
}

/// Measure real prove and verify latency for a satisfiable bundle circuit.
pub fn measure_roundtrip<const K: usize>(
    pk: &ProvingKey<Bn254>,
    vk: &VerifyingKey<Bn254>,
    circuit: &ShieldedActionCircuit<K>,
    prove_seed: u64,
) -> Result<RoundTripMeasurement, Box<dyn std::error::Error>> {
    let cs = ConstraintSystem::<Fr>::new_ref();
    circuit.clone().generate_constraints(cs.clone())?;
    let constraints = cs.num_constraints();
    let witness_variables = cs.num_witness_variables();
    let instance_variables = cs.num_instance_variables();
    drop(cs);

    let t0 = Instant::now();
    let proof = prove_bundle_seeded(pk, circuit, prove_seed)?;
    let prove_time = t0.elapsed();

    let verifier = ShieldedVerifier::from_vk(vk);
    let inputs = circuit.public_inputs();
    let t1 = Instant::now();
    let ok = verifier.verify(&proof, &inputs)?;
    let verify_time = t1.elapsed();
    if !ok {
        return Err("generated proof did not verify".into());
    }
    Ok(RoundTripMeasurement {
        constraints,
        witness_variables,
        instance_variables,
        prove_time,
        verify_time,
        proof_bytes: serialize_proof(&proof).len(),
    })
}
