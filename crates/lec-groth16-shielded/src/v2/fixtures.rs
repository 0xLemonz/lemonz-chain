//! Canonical Phase 9B circuit-v2 fixtures (witnesses + golden vectors), shared by the
//! exporter (`examples/export_shielded_v2.rs`), the Rust test suite and the wasm
//! prover's native tests so every consumer reproduces the exact same bytes.
//!
//! All fixture notes belong to wallet `nk = 7` (static `owner_pk = Poseidon1(TAG_PK,
//! [7])`, diversified `pk_d = Poseidon1(TAG_DIV, [7, d])` with the golden 11-byte `d`).

use crate::merkle::{empty_merkle_root, single_leaf_merkle_path};
use crate::poseidon::{hash_cm, hash_diversified_pk, hash_owner_pk};
use crate::v2::circuit::ActionWitnessV2;
use crate::v2::prover::ext_data_hash_for_bundle_v2;
use ark_bn254::Fr;
use ark_ff::PrimeField;

/// 1 LEC in lemoni.
pub const UNIT: u64 = 100_000_000;
/// Fixture wallet nullifier key `nk`.
pub const FIXTURE_NK: u64 = 7;
/// Golden 11-byte diversifier `d_i = 01 02 03 04 05 06 07 08 09 0a 0b`.
pub const FIXTURE_D_11: [u8; 11] = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11];
/// Golden recipient account_id (20 B) = `SHA-256("LEC_TU_ED25519_V1" ‖ 0x01×32)[0..20]`.
pub const FIXTURE_ACCOUNT_ID_HEX: &str = "1c6ec113335b3bf68f8bafab38fdfeed384aafc2";
/// Unshield fixture exit amount: `7 LEC = 700,000,000 lemoni`.
pub const FIXTURE_UNSHIELD_LEM: u64 = 700_000_000;
/// K=8 unshield fixture exit amount: `3.5 LEC = 350,000,000 lemoni`.
pub const FIXTURE_K8_UNSHIELD_LEM: u64 = 350_000_000;

/// Golden `hash_owner_pk(7)` (32-byte LE hex) — equals `hash_ivk(7, 1)` and `P(0x04,[7])`.
pub const GOLDEN_OWNER_PK_NK7_LE_HEX: &str =
    "94771768cd5542ab6bf691c59b0ad87293cbec2444863c9bc1932b9a9bf58f18";
/// Golden `hash_diversified_pk(7, int_le(0102…0b))` (32-byte LE hex).
pub const GOLDEN_DIV_PK_NK7_LE_HEX: &str =
    "12220cd312173ed973ffa6a5dcd4d70e347eac6e0594f670422bb6f1e7cc8526";
/// Golden `d_fr = int_le(0102030405060708090a0b)`.
pub const GOLDEN_D_FR_DECIMAL: &str = "13345574279723976512176641";
/// Golden exit `ext_data_hash` (recipient pkh sample, 7 LEC, fee 0, deadline 0, kind 0x01).
pub const GOLDEN_EXIT_EXT_LE_HEX: &str =
    "50adefea2835c6c4e75f0b637067a5728bb660ff8e274057550f58e5a5f8a617";
/// Golden exit digest (unmasked SHA-256) of the same preimage.
pub const GOLDEN_EXIT_DIGEST_HEX: &str =
    "50adefea2835c6c4e75f0b637067a5728bb660ff8e274057550f58e5a5f8a6b7";
/// Golden z→z null-exit `ext_data_hash`.
pub const GOLDEN_ZZ_EXT_LE_HEX: &str =
    "fb7becc01088aa7bf7c24dc8b126511bf7b0993fd6d80e273975439047b6b91f";
/// Golden z→z null-exit digest (unmasked SHA-256).
pub const GOLDEN_ZZ_DIGEST_HEX: &str =
    "fb7becc01088aa7bf7c24dc8b126511bf7b0993fd6d80e273975439047b6b93f";
/// Golden deadline-1234 exit `ext_data_hash`.
pub const GOLDEN_EXIT_DEADLINE1234_EXT_LE_HEX: &str =
    "909ef4658a4bd58d9de74082d78f4425f2ed6b422a72d49b08528811497cf407";
/// Golden `domain_id_v2` (5,505,026) 32-byte LE hex.
pub const GOLDEN_DOMAIN_V2_LE_HEX: &str =
    "0200540000000000000000000000000000000000000000000000000000000000";

/// `recipient_pkh_32` fixture: `account_id[20] ‖ 0^12`.
pub fn fixture_recipient_pkh_32() -> [u8; 32] {
    let mut out = [0u8; 32];
    let acct = hex::decode(FIXTURE_ACCOUNT_ID_HEX).expect("golden account id hex");
    out[..20].copy_from_slice(&acct);
    out
}

/// Golden `d_fr = int_le(0102030405060708090a0b)`.
pub fn fixture_d_fr() -> Fr {
    let mut limbs = [0u64; 4];
    for (i, b) in FIXTURE_D_11.iter().enumerate() {
        limbs[i / 8] |= (*b as u64) << (8 * (i % 8));
    }
    Fr::from_bigint(ark_ff::BigInteger256::new(limbs)).expect("11-byte d < 2^88 < q")
}

/// Fixture wallet static owner key `hash_owner_pk(7)`.
pub fn fixture_owner_pk() -> Fr {
    hash_owner_pk(Fr::from(FIXTURE_NK))
}

/// Fixture wallet diversified key `hash_diversified_pk(7, d_fr)`.
pub fn fixture_div_pk() -> Fr {
    hash_diversified_pk(Fr::from(FIXTURE_NK), fixture_d_fr())
}

/// Exit `ext_data_hash` of the fixture (recipient sample, 7 LEC, fee 0, deadline 0).
pub fn fixture_exit_ext() -> Fr {
    ext_data_hash_for_bundle_v2(
        FIXTURE_UNSHIELD_LEM,
        0,
        0,
        &fixture_recipient_pkh_32(),
    )
}

/// Null z→z `ext_data_hash` of the fixture.
pub fn fixture_zz_ext() -> Fr {
    ext_data_hash_for_bundle_v2(0, 0, 0, &[0u8; 32])
}

fn spend_static_fixture(
    value_in: u64,
    value_out: u64,
    index: u32,
    rcm_in: u64,
    rho: u64,
    rcm_out: u64,
) -> ActionWitnessV2 {
    let owner_pk = fixture_owner_pk();
    let nk = Fr::from(FIXTURE_NK);
    let rho = Fr::from(rho);
    let rcm_in = Fr::from(rcm_in);
    let cm_in = hash_cm(Fr::from(value_in), owner_pk, rho, rcm_in);
    let (anchor, path) = single_leaf_merkle_path(cm_in, index);
    ActionWitnessV2::spend_static(
        anchor,
        value_in,
        rcm_in,
        owner_pk,
        nk,
        rho,
        path,
        index,
        value_out,
        Fr::from(rcm_out),
        owner_pk,
    )
}

/// **K=2 Unshield fixture (V2-03):** action0 static spend 10 LEC → 3 LEC change to self
/// (`vb = +7 LEC`); action1 dummy `value_out = 0` (`vb = 0`); exit = 7 LEC to the sample
/// `recipient_pkh_32`, fee 0, deadline 0.
pub fn fixture_unshield_actions() -> [ActionWitnessV2; 2] {
    [
        spend_static_fixture(10 * UNIT, 300_000_000, 7, 1001, 4001, 5001),
        ActionWitnessV2::dummy(empty_merkle_root(), 0, Fr::from(5002u64), fixture_owner_pk()),
    ]
}

/// **K=2 z→z static fixture (V2-04):** action0 static spend 10 LEC → 6.5 LEC change
/// (`vb = +3.5 LEC`); action1 dummy 3.5 LEC (`vb = −3.5 LEC`); null exit.
pub fn fixture_zz_actions() -> [ActionWitnessV2; 2] {
    [
        spend_static_fixture(10 * UNIT, 650_000_000, 7, 1012, 4012, 5012),
        ActionWitnessV2::dummy(empty_merkle_root(), 350_000_000, Fr::from(5013u64), fixture_owner_pk()),
    ]
}

/// **K=2 diversified-branch (B) z→z fixture (V2-02):** action0 spends the one-time
/// note `owner_pk_in = hash_diversified_pk(7, d)` (golden `12220cd3…8526`), 10 LEC →
/// 6.5 LEC; action1 dummy 3.5 LEC; null exit.
pub fn fixture_diversified_zz_actions() -> [ActionWitnessV2; 2] {
    let owner_pk = fixture_owner_pk();
    let nk = Fr::from(FIXTURE_NK);
    let d = fixture_d_fr();
    let pk_d = fixture_div_pk();
    let value_in = 10 * UNIT;
    let value_out = 650_000_000;
    let rcm_in = Fr::from(1022u64);
    let rho = Fr::from(4022u64);
    let cm_in = hash_cm(Fr::from(value_in), pk_d, rho, rcm_in);
    let (anchor, path) = single_leaf_merkle_path(cm_in, 7);
    [
        ActionWitnessV2::spend_diversified(
            anchor,
            value_in,
            rcm_in,
            pk_d,
            nk,
            rho,
            d,
            path,
            7,
            value_out,
            Fr::from(5022u64),
            owner_pk,
        ),
        ActionWitnessV2::dummy(empty_merkle_root(), 350_000_000, Fr::from(5023u64), owner_pk),
    ]
}

/// **K=8 Unshield fixture:** 7 static spends of 2 LEC → 1.5 LEC change (`+0.5 LEC`
/// each = 3.5 LEC) + 1 dummy `value_out = 0`; exit 3.5 LEC to the sample recipient.
pub fn fixture_k8_unshield_actions() -> [ActionWitnessV2; 8] {
    let owner_pk = fixture_owner_pk();
    let mut actions = Vec::with_capacity(8);
    for i in 0..7u64 {
        actions.push(spend_static_fixture(
            2 * UNIT,
            150_000_000,
            (i as u32) * 3 + 1,
            2001 + i,
            4501 + i,
            6501 + i,
        ));
    }
    actions.push(ActionWitnessV2::dummy(
        empty_merkle_root(),
        0,
        Fr::from(6508u64),
        owner_pk,
    ));
    actions.try_into().expect("8 actions")
}

/// Alternate valid unshield witness with a **different** spend key `nk = 8` (used for
/// `bad_proof2_v2_wrong_nk.bin`: a valid proof for another note must not verify against
/// the fixture public inputs).
pub fn fixture_alt_wrong_nk_unshield_actions() -> [ActionWitnessV2; 2] {
    let nk_b = Fr::from(8u64);
    let owner_pk_b = hash_owner_pk(nk_b);
    let value_in = 10 * UNIT;
    let value_out = 300_000_000;
    let rcm_in = Fr::from(1101u64);
    let rho = Fr::from(4101u64);
    let cm_in = hash_cm(Fr::from(value_in), owner_pk_b, rho, rcm_in);
    let (anchor, path) = single_leaf_merkle_path(cm_in, 7);
    [
        ActionWitnessV2::spend_static(
            anchor,
            value_in,
            rcm_in,
            owner_pk_b,
            nk_b,
            rho,
            path,
            7,
            value_out,
            Fr::from(5101u64),
            owner_pk_b,
        ),
        ActionWitnessV2::dummy(empty_merkle_root(), 0, Fr::from(5102u64), owner_pk_b),
    ]
}
