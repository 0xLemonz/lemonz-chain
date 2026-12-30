#![forbid(unsafe_code)]
//! `lec-circuits` — Lemonz Chain Halo2 IPA circuits on Pallas/Vesta (Blueprint §3.10, D-02).
//!
//! * `ActionBundleCircuit<2>` (`action_bundle_2_v1`, 2-Action) and
//!   `ActionBundleCircuit<8>` (`action_bundle_8_v1`, 8-Action batch).
//! * Real `Halo2 IPA` over `Pallas/Vesta` via `halo2_proofs` with deterministic public
//!   parameters (`Params::<EqAffine>::new(k)`, hash-to-curve `"Halo2-Parameters"`, no trusted
//!   setup), real `VerifyingKey` / `ProvingKey`, real proof generation and verification.
//! * Constraints: unified Poseidon `cm`/`nf` (`rho_new = nf_old`), 64-bit range checks,
//!   value equation with signed `value_balance`, dummy enforcement, depth-32 NCT membership
//!   against the anchor root, in-circuit Pedersen `cv = [out_value]·V + [out_rcv]·R` ECC
//!   gadget (complete affine addition over Pallas, canonical `1 <= rcv < q`, non-identity
//!   `cv`), and public-input binding of all header/action fields.

pub mod action;
pub mod prover;

pub use action::{
    ActionBundleCircuit, ActionCircuit, ActionPublic, ActionWitness, BatchActionCircuit,
    BundleWitness, EccConfig, HEADER_INSTANCE_FIELDS, NUM_ACTION_INSTANCE_FIELDS, RCV_SCALAR_BITS,
};
pub use prover::{CircuitError, VkDigest, PARAM_SEED_DOMAIN};
