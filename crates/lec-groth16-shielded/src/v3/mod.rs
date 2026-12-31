//! **Phase 14B — MASP v3** module (`ShieldedActionCircuitV3<2>`, `MintNoteCircuit`,
//! `LECS3` / `LECM3` wires, `LECW3` / `LECW3F` / `LEMW3` witnesses,
//! `ext_data_hash_v3` / `feeExt` / `ext_mint` / voucher digest bindings).
//!
//! Additive to the untouched v1 (`crate::circuit`) and v2 (`crate::v2`) modules.
//! Cross-wave contract names:
//! `v3::{domain_id_v3, domain_id_mint, public_inputs_v3, ActionWitnessV3,
//! ExtWitnessV3, ShieldedActionCircuitV3, MintNoteCircuit, MintOutputWitness,
//! ext_data_hash_v3, ext_data_hash_transfer_v3, ext_data_hash_burn_v3,
//! compute_fee_ext_hash_v3, compute_mint_ext_hash_v3, voucher_digest_v3,
//! derive_asset_tag_v3, dev_setup_v3, dev_setup_mint_v3, prove_bundle_v3,
//! prove_mint_v3, verify_bundle_v3, verify_mint_v3, parse_lecw3_k2,
//! parse_lecw3_fee_k2, parse_lemw3, parse_lecs3, check_lecs3_policy,
//! check_lecs3_fee_burn_policy, parse_lecm3, check_lecm3_faucet_policy}`.

pub mod circuit;
pub mod ext;
pub mod fixtures;
pub mod lecm3;
pub mod lecs3;
pub mod mint;
pub mod prover;
pub mod witness;

pub use circuit::{
    domain_id_v3, public_inputs_len_v3, public_inputs_v3, range_check_bits, ActionWitnessV3,
    ExtWitnessV3, ShieldedActionCircuitV3, EXT_DATA_HASH_BITS as V3_EXT_DATA_HASH_BITS,
    SHIELDED_V3_CHAIN_ID, SHIELDED_V3_CIRCUIT_VERSION, V3_PUBLIC_INPUTS_HEADER,
    V3_PUBLIC_INPUTS_PER_ACTION, V3_PUBLIC_INPUTS_TRAILER,
};
pub use ext::{
    asset_id_from_tag, asset_tag_from_id, compute_ext_data_hash_v3, compute_fee_ext_hash_v3,
    compute_mint_ext_hash_v3, derive_asset_tag_v3, ext_data_digest_v3, ext_data_hash_burn_v3,
    ext_data_hash_transfer_v3, ext_data_hash_v3, ext_data_preimage_v3, fee_ext_digest_v3,
    fee_ext_preimage_v3, is_canonical_fr_word, lp_asset_tag_v3, mask253_bytes, mask253_fr,
    mint_ext_digest_v3, mint_ext_preimage_v3, voucher_digest_preimage_v3, voucher_digest_v3,
    AssetTagError, ACTION_KIND_BURN, ACTION_KIND_FEE_BURN, ACTION_KIND_TRANSFER,
    EXT_DATA_DOMAIN_V3, EXT_DATA_HASH_BITS_V3, FEE_BURN_DOMAIN_V3, FEE_BURN_LEM,
    MINT_DOMAIN_V3, SHIELDED_FAUCET_DRIP_LEM,
};
pub use lecm3::{
    check_lecm3_faucet_policy, compute_lecm3_txid, encode_lecm3, parse_lecm3,
    voucher_sign_message_v3, Lecm3Error, ParsedLecm3, FAUCET_VOUCHER_SIGN_DOMAIN_V3,
    LECM3_BYTES, LECM3_FAUCET_DRIP_LEM, LECM3_KIND_K2, LECM3_MAGIC, LECM3_MAX_BUNDLE_BYTES,
    LECM3_PROOF_BYTES, LECM3_TXID_DOMAIN, LECM3_WIRE_VERSION,
};
pub use lecs3::{
    action_kind_name, check_lecs3_fee_burn_policy, check_lecs3_policy, classify_lecs3,
    compute_lecs3_txid, encode_lecs3, ext_is_masked, parse_lecs3, spend_nullifiers, Lecs3ActionPublic,
    Lecs3Error, Lecs3Kind, ParsedLecs3, LECS3_ACTION_BYTES, LECS3_HEADER_BYTES, LECS3_K2_BYTES,
    LECS3_KIND_K2, LECS3_MAGIC, LECS3_MAX_BUNDLE_BYTES, LECS3_MAX_SUPPLY_LEM, LECS3_PROOF_BYTES,
    LECS3_TRAILER_BYTES, LECS3_TXID_DOMAIN, LECS3_WIRE_VERSION,
};
pub use mint::{
    domain_id_mint, mint_note_cm, zero_output_witness, MintNoteCircuit, MintOutputWitness,
    MINT_CIRCUIT_VERSION, MINT_CHAIN_ID, MINT_OUTPUTS, MINT_PUBLIC_INPUTS,
};
pub use prover::{
    circuit_stats_mint_v3, circuit_stats_v3, dev_setup_mint_v3, dev_setup_seed_v3, dev_setup_v3,
    prove_bundle_v3, prove_bundle_v3_seeded, prove_mint_v3, prove_mint_v3_seeded,
    shielded_v3_verifier, verify_bundle_v3, verify_mint_v3, DEV_SETUP_SEED_K2_V3,
    DEV_SETUP_SEED_MINT_V3,
};
pub use witness::{
    encode_lecw3_fee_k2, encode_lecw3_k2, encode_lemw3, parse_lecw3_any, parse_lecw3_fee_k2,
    parse_lecw3_k2, parse_lemw3, wipe_action_witness_v3, wipe_bytes, wipe_fr_v3, Lecw3Error,
    ParsedMintWitness, ParsedWitnessV3, LECW3F_HEADER_BYTES, LECW3F_K2_BYTES, LECW3F_MAGIC,
    LECW3_ACTION_BYTES, LECW3_HEADER_BYTES, LECW3_K2_BYTES, LECW3_KIND_K2, LECW3_MAGIC,
    LECW3_VERSION, LEMW3_BYTES, LEMW3_KIND_K2, LEMW3_MAGIC, LEMW3_VERSION,
};
