//! Canonical Phase 14B **MASP v3** fixtures and golden vectors (§3.11), shared by the
//! exporter (`examples/export_shielded_v3.rs`), the Rust test suite and the wasm
//! prover's native tests so every consumer reproduces the exact same bytes.
//!
//! Fixture wallet: `nk = 7`, static `owner_pk = P(0x04,[7])` (golden
//! `94771768…8f18`), diversified `pk_d = P(0x07,[7, d])` from v2's golden 11-byte
//! diversifier. The sample private token uses `creator_ot_pk_fr = mask253(SHA-256(
//! "LEC_SAMPLE_OT_PK_V3"))`, `creation_salt_fr = mask253(SHA-256("LEC_SAMPLE_SALT_V3"))`,
//! `metadata_hash_fr = mask253(SHA-256("LEC_ASSET_META_V1\0sample"))` ⇒
//! `asset_tag = e2da5a66…7912` (§3.11).

use crate::merkle::{empty_merkle_root, single_leaf_merkle_path};
use crate::poseidon::{
    hash_cm, hash_cm_v3, hash_diversified_pk, hash_nf, hash_owner_pk,
};
use crate::v2::fixtures::{fixture_d_fr, GOLDEN_DIV_PK_NK7_LE_HEX, GOLDEN_OWNER_PK_NK7_LE_HEX};
use crate::v3::circuit::ActionWitnessV3;
use crate::v3::ext::{
    asset_id_from_tag, compute_fee_ext_hash_v3, compute_mint_ext_hash_v3, derive_asset_tag_v3,
    mask253_fr, sha256_bytes, voucher_digest_v3,
    SHIELDED_FAUCET_DRIP_LEM,
};
use crate::v3::mint::MintOutputWitness;
use ark_bn254::Fr;

/// 1 LEC in lemoni.
pub const UNIT: u64 = 100_000_000;
/// Fixture wallet nullifier key `nk`.
pub const FIXTURE_NK: u64 = 7;
/// Golden `owner_pk(7)` (shared with v1/v2).
pub const GOLDEN_OWNER_PK_HEX: &str = GOLDEN_OWNER_PK_NK7_LE_HEX;
/// Golden diversified `pk_d(7, d)` (shared with v2).
pub const GOLDEN_DIV_PK_HEX: &str = GOLDEN_DIV_PK_NK7_LE_HEX;

/// §3.11 golden `hash_cm(1000, owner_pk(7), 5, 6)` (legacy `P(0x01, …)`).
pub const GOLDEN_LEGACY_CM_LE_HEX: &str =
    "63510a2206718dfcbb2e34bd46edf5374bb3855c5cc2342b37afe86fa5560f03";
/// §3.11 golden `hash_cm_v3(0, 1000, owner_pk(7), 5, 6)` (v3 LEC note).
pub const GOLDEN_V3_CM_LEC_LE_HEX: &str =
    "bc833719693ff2eda88c3921f21fb2db602ef891d7f1a99e1e61f3e139547f17";
/// §3.11 golden sample `creator_ot_pk_fr = mask253(SHA-256("LEC_SAMPLE_OT_PK_V3"))`.
pub const GOLDEN_SAMPLE_OT_PK_FR_LE_HEX: &str =
    "ce6c84c7888efda730c2219913a20f560259cf29d10d77d71b5b756ecbab4310";
/// §3.11 golden sample `creation_salt_fr = mask253(SHA-256("LEC_SAMPLE_SALT_V3"))`.
pub const GOLDEN_SAMPLE_SALT_FR_LE_HEX: &str =
    "c17d0b4e4d962c5ab46beba32a67767a50eff305cc5182b7374b4e6e5ecda516";
/// §3.11 golden sample `metadata_hash_fr = mask253(SHA-256("LEC_ASSET_META_V1\0sample"))`.
pub const GOLDEN_SAMPLE_META_FR_LE_HEX: &str =
    "72601aff99a65f4723bcc3e5aabfab3eee42f63ce33f83874d20aece300b7b0e";
/// §3.11 golden sample `asset_tag_fr = P(0x12,[pk_fr,salt_fr,meta_fr])` (⇒ `asset_id = LE32`).
pub const GOLDEN_SAMPLE_ASSET_TAG_LE_HEX: &str =
    "e2da5a665287526fba7149ea9ef1a32daa53ef20562055b42014446b359e7912";
/// §3.11 golden `hash_cm_v3(sample asset, 1000, owner_pk(7), 5, 6)` (v3 token note).
pub const GOLDEN_V3_CM_TOKEN_LE_HEX: &str =
    "9fc4fa69706f7368dd02acff02805625cdb49a185c3c05411e7c00c08fd4ab2e";
/// §3.11 golden `nf(7, 5, 2) = P(0x02,[7,5,2])`.
pub const GOLDEN_NF_7_5_2_LE_HEX: &str =
    "a21c9ea56832ac09c1fdc09f16d392d03e486c61e2bf6958cd76baa9ee74be28";
/// §3.11 golden `ext_data_hash_v3` TRANSFER null (`a2ea8d74…4714`).
pub const GOLDEN_EXT_TRANSFER_LE_HEX: &str =
    "a2ea8d746addc4f8d5c9223f58db927952466f0b873a2059ff961b42b8114714";
/// §3.11 golden `ext_data_hash_v3` FEE_BURN sample (kind 2, asset 0, 500,000,000).
pub const GOLDEN_EXT_FEE_BURN_SAMPLE_LE_HEX: &str =
    "08dca8217c6fc873f0a65215c1201b837d0d3eac6603c176d0a687801b3c4d0f";
/// §3.11 golden `ext_data_hash_v3` BURN sample (kind 1, sample asset, 250,000,000).
pub const GOLDEN_EXT_BURN_SAMPLE_LE_HEX: &str =
    "62b71735e179d613e2548fd0af1778de8acba1826944fc1f5c55c94411805b1a";
/// §3.11 golden `lp_asset_tag = P(0x13,[0, sample asset])`.
pub const GOLDEN_LP_ASSET_TAG_SAMPLE_LE_HEX: &str =
    "f335252786a06e13f4af0e7f585d276fddb5b38b2fa961a503efc543bcc6862f";
/// §3.11 golden `nf(7, 9, 3)`.
pub const GOLDEN_NF_7_9_3_LE_HEX: &str =
    "12b240ddf46f286405a7273a6a767fd6b5a8e8d47ee6237773d7cbc2a787cb12";
/// §3.11 golden swap position `P(0x14,[1, 0, sample asset, 7, 500, 0, owner_pk(7),
/// nf(7,9,3), 0, 11, 12, 13])`.
pub const GOLDEN_POS_SWAP_SAMPLE_LE_HEX: &str =
    "256a1f65d8ffc3760bef43f2483118284b735505f9bf8f1eeb2162c989b53c2b";
/// §3.11 golden add-liquidity position `P(0x14,[2, 0, sample asset, 7, 500, 700,
/// owner_pk(7), nf(7,9,3), nf(7,10,4), 11, 12, 13])`.
pub const GOLDEN_POS_ADD_LIQ_SAMPLE_LE_HEX: &str =
    "c714382a9f803276b3e98c9126217cf132d8facb7eae79e261010664d47c8e21";
/// §3.11 golden `domain_id_v3 = 5,505,027` (32-byte LE hex).
pub const GOLDEN_DOMAIN_V3_LE_HEX: &str =
    "0300540000000000000000000000000000000000000000000000000000000000";
/// §3.11 golden `domain_id_mint = 5,505,028` (32-byte LE hex).
pub const GOLDEN_DOMAIN_MINT_LE_HEX: &str =
    "0400540000000000000000000000000000000000000000000000000000000000";
/// Live LEC testnet genesis hash (public chain context used by fixtures).
pub const FIXTURE_GENESIS_HASH_HEX: &str =
    "997ac206c5c151922e4346b7c9fa77787a9c9d9ef393688d62cccc7503ba0c64";
/// Fixture faucet voucher nonce.
pub const FIXTURE_VOUCHER_NONCE: u64 = 42;
/// Fixture faucet voucher expiry height.
pub const FIXTURE_VOUCHER_EXPIRY: u64 = 10_000;

/// Raw 32-byte sample creator Ed25519 one-time key (`SHA-256("LEC_SAMPLE_OT_PK_V3")`).
pub fn fixture_sample_ot_pk_bytes() -> [u8; 32] {
    sha256_bytes(b"LEC_SAMPLE_OT_PK_V3")
}
/// Raw 32-byte sample creation salt (`SHA-256("LEC_SAMPLE_SALT_V3")`).
pub fn fixture_sample_salt_bytes() -> [u8; 32] {
    sha256_bytes(b"LEC_SAMPLE_SALT_V3")
}
/// Raw 32-byte sample metadata hash (`SHA-256("LEC_ASSET_META_V1\0sample")`).
pub fn fixture_sample_metadata_bytes() -> [u8; 32] {
    sha256_bytes(b"LEC_ASSET_META_V1\0sample")
}
/// Raw 32-byte alternate salt for the second fixture token (`asset B`).
pub fn fixture_alt_salt_bytes() -> [u8; 32] {
    sha256_bytes(b"LEC_SAMPLE_SALT_B_V3")
}
/// Sample private token `asset_tag` (golden `e2da5a66…7912`).
pub fn fixture_sample_asset_tag() -> Fr {
    derive_asset_tag_v3(
        &fixture_sample_ot_pk_bytes(),
        &fixture_sample_salt_bytes(),
        &fixture_sample_metadata_bytes(),
    )
    .expect("sample asset tag is non-zero")
}
/// Sample private token `asset_id = LE32(asset_tag)`.
pub fn fixture_sample_asset_id() -> [u8; 32] {
    asset_id_from_tag(fixture_sample_asset_tag())
}
/// Alternate token `asset_tag` (for mixed-asset negative tests).
pub fn fixture_alt_asset_tag() -> Fr {
    derive_asset_tag_v3(
        &fixture_sample_ot_pk_bytes(),
        &fixture_alt_salt_bytes(),
        &fixture_sample_metadata_bytes(),
    )
    .expect("alt asset tag is non-zero")
}
/// Alternate token `asset_id`.
pub fn fixture_alt_asset_id() -> [u8; 32] {
    asset_id_from_tag(fixture_alt_asset_tag())
}
/// Fixture genesis hash bytes (hex-decoded in written order).
pub fn fixture_genesis_hash() -> [u8; 32] {
    let mut out = [0u8; 32];
    out.copy_from_slice(&hex::decode(FIXTURE_GENESIS_HASH_HEX).expect("genesis hex"));
    out
}
/// Sample create digest (`SHA-256("LEC_SAMPLE_CREATE_DIGEST_V3")`).
pub fn fixture_create_digest() -> [u8; 32] {
    sha256_bytes(b"LEC_SAMPLE_CREATE_DIGEST_V3")
}
/// Sample icon SHA-256 (`SHA-256("LEC_SAMPLE_ICON_V3")`).
pub fn fixture_icon_sha256() -> [u8; 32] {
    sha256_bytes(b"LEC_SAMPLE_ICON_V3")
}
/// Sample faucet Ed25519 public key (`SHA-256("LEC_SAMPLE_FAUCET_PK_V3")`).
pub fn fixture_faucet_pk() -> [u8; 32] {
    sha256_bytes(b"LEC_SAMPLE_FAUCET_PK_V3")
}
/// Deterministic 64-byte fixture voucher signature (`SHA-256(A) ‖ SHA-256(B)`).
pub fn fixture_voucher_sig() -> [u8; 64] {
    let mut out = [0u8; 64];
    out[..32].copy_from_slice(&sha256_bytes(b"LEC_SAMPLE_VOUCHER_SIG_V3_A"));
    out[32..].copy_from_slice(&sha256_bytes(b"LEC_SAMPLE_VOUCHER_SIG_V3_B"));
    out
}
/// Sample faucet voucher digest for `(nonce 42, drip 10 LEC, expiry 10,000)`.
pub fn fixture_voucher_digest() -> [u8; 32] {
    voucher_digest_v3(
        &fixture_genesis_hash(),
        FIXTURE_VOUCHER_NONCE,
        SHIELDED_FAUCET_DRIP_LEM,
        FIXTURE_VOUCHER_EXPIRY,
    )
}
/// `ext_mint` of the fixture faucet voucher (asset 0 = LEC, 10 LEC).
pub fn fixture_mint_ext() -> Fr {
    compute_mint_ext_hash_v3(
        &fixture_genesis_hash(),
        &fixture_voucher_digest(),
        &[0u8; 32],
        SHIELDED_FAUCET_DRIP_LEM,
    )
}
/// `ext_mint` of the fixture private-token initial supply (1,000 units, auth =
/// sample create digest).
pub fn fixture_mint_token_ext() -> Fr {
    compute_mint_ext_hash_v3(
        &fixture_genesis_hash(),
        &fixture_create_digest(),
        &fixture_sample_asset_id(),
        1_000,
    )
}
/// Fixture faucet mint outputs (6 LEC + 4 LEC = 10 LEC) to the fixture owner.
pub fn fixture_mint_outputs_lec() -> [MintOutputWitness; 2] {
    let owner = fixture_owner_pk();
    [
        MintOutputWitness::new(600_000_000, owner, Fr::from(7011u64)),
        MintOutputWitness::new(400_000_000, owner, Fr::from(7012u64)),
    ]
}
/// Fixture token mint outputs (600 + 400 = 1,000 sample token units).
pub fn fixture_mint_outputs_token() -> [MintOutputWitness; 2] {
    let owner = fixture_owner_pk();
    [
        MintOutputWitness::new(600, owner, Fr::from(7021u64)),
        MintOutputWitness::new(400, owner, Fr::from(7022u64)),
    ]
}
/// `feeExt(create_digest, created_asset_id = sample asset, icon_sha256)`.
pub fn fixture_fee_ext() -> Fr {
    compute_fee_ext_hash_v3(
        &fixture_create_digest(),
        &fixture_sample_asset_id(),
        &fixture_icon_sha256(),
    )
}
/// Fixture wallet static owner key `hash_owner_pk(7)`.
pub fn fixture_owner_pk() -> Fr {
    hash_owner_pk(Fr::from(FIXTURE_NK))
}
/// Fixture wallet diversified key `hash_diversified_pk(7, d_fr)`.
pub fn fixture_div_pk() -> Fr {
    hash_diversified_pk(Fr::from(FIXTURE_NK), fixture_d_fr())
}

/// Build a v3 static spend action over a single-leaf tree at `index` (public helper
/// for adversarial tests).
#[allow(clippy::too_many_arguments)]
pub fn spend_v3_fixture(
    asset_tag: Fr,
    value_in: u64,
    value_out: u64,
    index: u32,
    rcm_in: u64,
    rho: u64,
    rcm_out: u64,
) -> ActionWitnessV3 {
    let owner_pk = fixture_owner_pk();
    let nk = Fr::from(FIXTURE_NK);
    let rho_fr = Fr::from(rho);
    let rcm_in_fr = Fr::from(rcm_in);
    let cm_in = hash_cm_v3(asset_tag, Fr::from(value_in), owner_pk, rho_fr, rcm_in_fr);
    let (anchor, path) = single_leaf_merkle_path(cm_in, index);
    ActionWitnessV3::spend_static(
        anchor,
        asset_tag,
        value_in,
        rcm_in_fr,
        owner_pk,
        nk,
        rho_fr,
        path,
        index,
        asset_tag,
        value_out,
        Fr::from(rcm_out),
        owner_pk,
    )
}

/// **LEC `z→z` fixture (MASP-01):** action0 static v3 spend 10 LEC → 6.5 LEC change;
/// action1 dummy 3.5 LEC; `pool_out = 0`, `boundary = 0`, TRANSFER null ext hash.
pub fn fixture_v3_zz_actions() -> [ActionWitnessV3; 2] {
    [
        spend_v3_fixture(Fr::from(0u64), 10 * UNIT, 650_000_000, 7, 2011, 4011, 5011),
        ActionWitnessV3::dummy(
            empty_merkle_root(),
            Fr::from(0u64),
            350_000_000,
            Fr::from(5012u64),
            fixture_owner_pk(),
        ),
    ]
}

/// **Token `z→z` fixture (MASP-02):** same shape as [`fixture_v3_zz_actions`] but with
/// the sample private token `asset_tag` (`e2da5a66…7912`).
pub fn fixture_v3_token_zz_actions() -> [ActionWitnessV3; 2] {
    let tag = fixture_sample_asset_tag();
    [
        spend_v3_fixture(tag, 10 * UNIT, 650_000_000, 7, 2021, 4021, 5021),
        ActionWitnessV3::dummy(
            empty_merkle_root(),
            tag,
            350_000_000,
            Fr::from(5022u64),
            fixture_owner_pk(),
        ),
    ]
}

/// **Second token `z→z` fixture:** alternate token `asset_tag` (asset B) for mixed
/// asset negative tests.
pub fn fixture_v3_alt_token_zz_actions() -> [ActionWitnessV3; 2] {
    let tag = fixture_alt_asset_tag();
    [
        spend_v3_fixture(tag, 10 * UNIT, 650_000_000, 7, 2031, 4031, 5031),
        ActionWitnessV3::dummy(
            empty_merkle_root(),
            tag,
            350_000_000,
            Fr::from(5032u64),
            fixture_owner_pk(),
        ),
    ]
}

/// **Diversified-branch token `z→z` fixture:** action0 spends a note owned by
/// `pk_d = P(0x07,[7, d])`; outputs go to the static `owner_pk`.
pub fn fixture_v3_diversified_zz_actions() -> [ActionWitnessV3; 2] {
    let owner_pk = fixture_owner_pk();
    let nk = Fr::from(FIXTURE_NK);
    let d = fixture_d_fr();
    let pk_d = fixture_div_pk();
    let tag = fixture_sample_asset_tag();
    let value_in = 10 * UNIT;
    let value_out = 650_000_000;
    let rcm_in = Fr::from(2041u64);
    let rho = Fr::from(4041u64);
    let cm_in = hash_cm_v3(tag, Fr::from(value_in), pk_d, rho, rcm_in);
    let (anchor, path) = single_leaf_merkle_path(cm_in, 7);
    [
        ActionWitnessV3::spend_diversified(
            anchor,
            tag,
            value_in,
            rcm_in,
            pk_d,
            nk,
            rho,
            d,
            path,
            7,
            tag,
            value_out,
            Fr::from(5041u64),
            owner_pk,
        ),
        ActionWitnessV3::dummy(empty_merkle_root(), tag, 350_000_000, Fr::from(5042u64), owner_pk),
    ]
}

/// **BURN fixture (MASP-05):** action0 static spend 10 LEC of the sample token →
/// 7.5 LEC change; action1 dummy value 0; `pool_out = 2.5 LEC = 250,000,000`,
/// `boundary_asset_tag = sample asset tag`.
pub fn fixture_v3_burn_actions() -> [ActionWitnessV3; 2] {
    let tag = fixture_sample_asset_tag();
    [
        spend_v3_fixture(tag, 10 * UNIT, 750_000_000, 7, 2051, 4051, 5051),
        ActionWitnessV3::dummy(empty_merkle_root(), tag, 0, Fr::from(5052u64), fixture_owner_pk()),
    ]
}

/// **FEE_BURN fixture (MASP-16/17):** LEC spend 10 LEC → 5 LEC change; action1 dummy
/// value 0; `pool_out = 500,000,000`; `boundary = 0`; `ext = feeExt(create_digest,
/// created_asset_id, icon_sha256)`.
pub fn fixture_v3_fee_burn_actions() -> [ActionWitnessV3; 2] {
    [
        spend_v3_fixture(Fr::from(0u64), 10 * UNIT, 500_000_000, 7, 2061, 4061, 5061),
        ActionWitnessV3::dummy(empty_merkle_root(), Fr::from(0u64), 0, Fr::from(5062u64), fixture_owner_pk()),
    ]
}

/// **Legacy v1 note spend fixture (MASP-09):** action0 spends a legacy
/// `P(0x01,[v,owner,rho,rcm])` LEC note of 10 LEC and emits a v3 `cm3` change note of
/// 6.5 LEC; action1 dummy 3.5 LEC; `pool_out = 0`.
pub fn fixture_v3_legacy_spend_actions() -> [ActionWitnessV3; 2] {
    let owner_pk = fixture_owner_pk();
    let nk = Fr::from(FIXTURE_NK);
    let value_in = 10 * UNIT;
    let value_out = 650_000_000;
    let rcm_in = Fr::from(2071u64);
    let rho = Fr::from(4071u64);
    let cm_legacy = hash_cm(Fr::from(value_in), owner_pk, rho, rcm_in);
    let (anchor, path) = single_leaf_merkle_path(cm_legacy, 7);
    [
        ActionWitnessV3::spend_legacy(
            anchor,
            value_in,
            rcm_in,
            owner_pk,
            nk,
            rho,
            Fr::from(0u64),
            path,
            7,
            Fr::from(0u64),
            value_out,
            Fr::from(5071u64),
            owner_pk,
        ),
        ActionWitnessV3::dummy(empty_merkle_root(), Fr::from(0u64), 350_000_000, Fr::from(5072u64), owner_pk),
    ]
}

/// Golden `cm` of the legacy fixture note (action0 of [`fixture_v3_legacy_spend_actions`]).
pub fn fixture_v3_legacy_cm_in() -> Fr {
    hash_cm(
        Fr::from(10 * UNIT),
        fixture_owner_pk(),
        Fr::from(4071u64),
        Fr::from(2071u64),
    )
}

/// Golden `nf(7, 5, 2)` helper.
pub fn fixture_nf_7_5_2() -> Fr {
    hash_nf(Fr::from(7u64), Fr::from(5u64), Fr::from(2u64))
}

/// `mask253` of the sample `ot_pk` bytes as `Fr` (golden `ce6c84c7…4310`).
pub fn fixture_sample_ot_pk_fr() -> Fr {
    mask253_fr(&fixture_sample_ot_pk_bytes())
}
/// `mask253` of the sample `salt` bytes as `Fr`.
pub fn fixture_sample_salt_fr() -> Fr {
    mask253_fr(&fixture_sample_salt_bytes())
}
/// `mask253` of the sample `metadata_hash` bytes as `Fr`.
pub fn fixture_sample_metadata_fr() -> Fr {
    mask253_fr(&fixture_sample_metadata_bytes())
}
