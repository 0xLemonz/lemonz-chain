//! # `lec-groth16-shielded` — Phase 8B Wave 1
//!
//! **Real private shielded `Shielded (zu…)` BN254 Groth16 circuit crate** for Cloud-LEC
//! (Bob `#693` + Suçuk `#694` + Jack `#695` constraints incorporated):
//!
//! * [`poseidon`] — **Poseidon1-BN254** (width 3, rate 2, α = 5, `R_F = 8`, `R_P = 56`,
//!   Cauchy MDS, SHAKE256-derived round constants from `"LEC_POSEIDON_BN254_V1"`) with
//!   5 domain tags: `Cm = 0x01`, `Nf = 0x02`, `Merkle = 0x03`, `Ivk = 0x04`, `Imt = 0x05`.
//! * [`merkle`] — depth-32 **level-bound** Poseidon NCT helpers and the canonical
//!   `EMPTY_ROOTS_BN254[0..=32]` vector (JSON + Rust export).
//! * [`circuit`] — [`ShieldedActionCircuit`]`<K>`: a real 1-spend + 1-output shielded
//!   action (dummy flag for mint/shield/change outputs), depth-32 Merkle membership,
//!   `pos`/`rho_out` binding, strict 64-bit boolean range checks, value conservation,
//!   and **`1 + 4·K` public inputs** (`[domain_id, (anchor, nf, cm_out, value_balance)·K]`).
//!   Works for `K = 1, 2, 8` bundle shapes.
//! * [`prover`] — deterministic **`single-party testnet setup (NOT mainnet MPC ceremony)`**,
//!   prover with an explicit satisfaction check, verifier, canonical `from_bigint`
//!   public-input parsing and measurement helpers.
//!
//! The fixture exporter (`cargo run -p lec-groth16-shielded --example export_shielded_vk`)
//! writes `fixtures/vk2_shielded.bin`, `vk8_shielded.bin`, their SHA-256 pins, a real
//! valid proof + public inputs and adversarial negative proofs/inputs for Wave 2
//! integration into `lec-groth16-gate` (WASM) and `apps/cloud`.
//!
//! See `crates/lec-groth16-shielded/README.md` for the complete spec, measurements and
//! the Wave 2 integration checklist.

pub mod circuit;
pub mod merkle;
pub mod poseidon;
pub mod prover;
pub mod v2;
pub mod v3;

pub use circuit::{
    bundle_public_inputs, domain_id, public_inputs_len, testnet_domain_id, ActionWitness,
    ShieldedActionCircuit, LEC_TESTNET_CHAIN_ID, PUBLIC_INPUTS_HEADER, PUBLIC_INPUTS_PER_ACTION,
    PUBLIC_INPUT_LABELS, SHIELDED_CIRCUIT_VERSION, VALUE_BITS,
};
pub use merkle::{
    empty_merkle_root, empty_roots_json, empty_roots_rust, empty_roots_sha256, empty_subtree_roots,
    merkle_root_from_path, single_leaf_merkle_path, MERKLE_DEPTH,
};
pub use poseidon::{
    compress, hash_cm, hash_diversified_pk, hash_imt_node, hash_ivk, hash_nf, hash_owner_pk,
    mds_sha256, merkle_node, params as poseidon_params, params_json, params_sha256,
    permute as poseidon_permute, poseidon_hash_2, poseidon_hash_domain, DomainTag, PoseidonParams,
    ALPHA, CAPACITY, FULL_ROUNDS, PARTIAL_ROUNDS, RATE, TAG_DIV, TAG_PK, TOTAL_ROUNDS, WIDTH,
};
pub use prover::{
    circuit_stats, deserialize_proof, deserialize_vk, dev_setup, dev_setup_seed, fr_to_le_bytes,
    measure_roundtrip, parse_public_input, prove_bundle, prove_bundle_seeded,
    public_inputs_from_bytes, public_inputs_to_bytes, serialize_proof, serialize_pvk, serialize_vk,
    sha256, verify_bundle, CircuitStats, DevSetup, ProveError, RoundTripMeasurement,
    ShieldedVerifier, DEV_SETUP_BANNER, DEV_SETUP_SEED_K1, DEV_SETUP_SEED_K2, DEV_SETUP_SEED_K8,
};
