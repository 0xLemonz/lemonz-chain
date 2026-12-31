//! **Phase 9B circuit v2** module — additive to the untouched v1 (`crate::circuit`).
//!
//! * [`circuit`] — [`ShieldedActionCircuitV2`]: ownership binding
//!   `owner_pk_in == Poseidon1(TAG_PK=0x04, [nk])` (static) or
//!   `Poseidon1(TAG_DIV=0x07, [nk, d])` (one-time) on the **single shared `nk` wire**
//!   with `nf`; `ext_data_hash` public input `4K + 1` bound by a square constraint +
//!   253-bit range check; H-2 `(value_in ≠ 0) == ¬is_dummy`.
//! * [`prover`] — canonical `ext_data_hash` (`LEC_EXT_DATA_V2`), deterministic
//!   testnet setup (`DEV_SETUP_SEED_K{1,2,8}_V2`), `prove_bundle_v2`, `verify_bundle_v2`.
//! * [`lecs2`] — `LECS2` wire codec (484 B K=2 / 1,252 B K=8) + `check_lecs2_policy`
//!   (`Σ vb_signed == unshield_amount_lem`, canonical exit/z→z rules, `fee == 0`,
//!   `ext_data_hash` recompute, domain `5,505,026`).
//!
//! Cross-wave contract names (blueprint §5.6):
//! `v2::{domain_id_v2, public_inputs_v2, ActionWitnessV2, ExtWitness,
//! ShieldedActionCircuitV2, compute_ext_data_hash_v2, dev_setup_v2, prove_bundle_v2,
//! verify_bundle_v2, hash_owner_pk, hash_diversified_pk}`.

pub mod circuit;
pub mod fixtures;
pub mod lecs2;
pub mod prover;
pub mod witness;

pub use crate::poseidon::{hash_diversified_pk, hash_owner_pk, TAG_DIV, TAG_PK};

pub use circuit::{
    domain_id_v2, public_inputs_len_v2, public_inputs_v2, range_check_bits, ActionWitnessV2,
    ExtWitness, ShieldedActionCircuitV2, EXT_DATA_HASH_BITS as V2_EXT_DATA_HASH_BITS,
    SHIELDED_V2_CHAIN_ID, SHIELDED_V2_CIRCUIT_VERSION, V2_PUBLIC_INPUTS_HEADER,
    V2_PUBLIC_INPUTS_PER_ACTION,
};
pub use lecs2::{
    check_lecs2_policy, compute_lecs2_txid, encode_lecs2, parse_lecs2, spend_nullifiers,
    value_balance_signed_64, Lecs2ActionPublic, Lecs2Error, ParsedLecs2, LECS2_ACTION_BYTES,
    LECS2_EXIT_META_BYTES, LECS2_HEADER_BYTES, LECS2_K2_BYTES, LECS2_K8_BYTES, LECS2_MAGIC,
    LECS2_MAX_BUNDLE_BYTES, LECS2_MAX_SUPPLY_LEM, LECS2_PROOF_BYTES, LECS2_TRAILER_BYTES,
    LECS2_TXID_DOMAIN, LECS2_WIRE_VERSION,
};
pub use prover::{
    circuit_stats_v2, compute_ext_data_hash_v2, dev_setup_seed_v2, dev_setup_v2,
    ext_data_digest_v2, ext_data_hash_for_bundle_v2, ext_data_preimage_v2, prove_bundle_v2,
    prove_bundle_v2_seeded, shielded_v2_verifier, verify_bundle_v2, ACTION_KIND_SHIELDED_TRANSFER,
    ACTION_KIND_UNSHIELD, DEV_SETUP_SEED_K1_V2, DEV_SETUP_SEED_K2_V2, DEV_SETUP_SEED_K8_V2,
    EXT_DATA_DOMAIN_V2, EXT_DATA_HASH_BITS as V2_PROVER_EXT_DATA_HASH_BITS,
};
pub use witness::{
    encode_lecw2_k2, parse_lecw2_k2, wipe_action_witness_v2, wipe_bytes, wipe_fr_v2, Lecw2Error,
    ParsedWitnessV2, LECW2_ACTION_BYTES, LECW2_HEADER_BYTES, LECW2_K2_BYTES, LECW2_KIND_K2,
    LECW2_MAGIC, LECW2_VERSION,
};
