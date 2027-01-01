//! Phase 14B — **MASP v3** adversarial & soundness test suite
//! (`ShieldedActionCircuitV3<2>`, `MintNoteCircuit`, `LECW3`/`LECW3F`/`LEMW3`,
//! `LECS3`, `LECM3`, `ext_data_hash_v3` / `feeExt` / `ext_mint`, MASP-01 … MASP-20,
//! MASP-34/42/46/49, MASP-80).
//!
//! Run with: `cargo test -p lec-groth16-shielded --release --offline --test shielded_v3`
//! Every v1 test (`tests/shielded.rs`), every v2 test (`tests/shielded_v2.rs`) and
//! every v1/v2 fixture stays byte-identical.

use ark_bn254::Fr;
use ark_ec::AffineRepr;
use ark_ff::{Field, One, Zero};
use ark_groth16::VerifyingKey;
use lec_groth16_shielded::poseidon::{hash_cm, hash_cm_v3, hash_nf};
use lec_groth16_shielded::v2::fixtures::fixture_d_fr;
use lec_groth16_shielded::v3::fixtures::*;
use lec_groth16_shielded::v3::*;
use lec_groth16_shielded::*;
use std::fs;
use std::path::PathBuf;
use std::sync::OnceLock;

fn fixtures_dir() -> PathBuf {
    let mut p = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    p.push("fixtures");
    p
}

fn read_fixture(name: &str) -> Vec<u8> {
    fs::read(fixtures_dir().join(name)).unwrap_or_else(|e| panic!("fixture {name}: {e}"))
}

fn hex32(b: &[u8]) -> String {
    hex::encode(b)
}

fn le_hex(v: &Fr) -> String {
    hex32(&fr_to_le_bytes(v))
}

fn two_pow(bit: u32) -> Fr {
    let mut v = Fr::one();
    for _ in 0..bit {
        v += v;
    }
    v
}

// ---------------------------------------------------------------------------
// Cached deterministic single-party testnet setups (v3 seeds)
// ---------------------------------------------------------------------------

fn setup_v3() -> &'static DevSetup {
    static S: OnceLock<DevSetup> = OnceLock::new();
    S.get_or_init(|| dev_setup_v3::<2>(DEV_SETUP_SEED_K2_V3, domain_id_v3()).expect("v3 setup"))
}

fn setup_mint_v3() -> &'static DevSetup {
    static S: OnceLock<DevSetup> = OnceLock::new();
    S.get_or_init(|| dev_setup_mint_v3(DEV_SETUP_SEED_MINT_V3, domain_id_mint()).expect("mint setup"))
}

// ---------------------------------------------------------------------------
// Circuit builders for the fixture shapes
// ---------------------------------------------------------------------------

fn circuit_zz_lec() -> ShieldedActionCircuitV3<2> {
    ShieldedActionCircuitV3::<2>::new(
        domain_id_v3(),
        fixture_v3_zz_actions().to_vec(),
        Fr::zero(),
        Fr::zero(),
        ExtWitnessV3::new(ext_data_hash_transfer_v3()),
        Fr::zero(),
    )
}

fn circuit_zz_token() -> ShieldedActionCircuitV3<2> {
    ShieldedActionCircuitV3::<2>::new(
        domain_id_v3(),
        fixture_v3_token_zz_actions().to_vec(),
        Fr::zero(),
        Fr::zero(),
        ExtWitnessV3::new(ext_data_hash_transfer_v3()),
        fixture_sample_asset_tag(),
    )
}

fn circuit_zz_diversified() -> ShieldedActionCircuitV3<2> {
    ShieldedActionCircuitV3::<2>::new(
        domain_id_v3(),
        fixture_v3_diversified_zz_actions().to_vec(),
        Fr::zero(),
        Fr::zero(),
        ExtWitnessV3::new(ext_data_hash_transfer_v3()),
        fixture_sample_asset_tag(),
    )
}

fn circuit_burn() -> ShieldedActionCircuitV3<2> {
    ShieldedActionCircuitV3::<2>::new(
        domain_id_v3(),
        fixture_v3_burn_actions().to_vec(),
        fixture_sample_asset_tag(),
        Fr::from(250_000_000u64),
        ExtWitnessV3::new(ext_data_hash_burn_v3(&fixture_sample_asset_id(), 250_000_000, 0)),
        fixture_sample_asset_tag(),
    )
}

fn circuit_fee_burn() -> ShieldedActionCircuitV3<2> {
    ShieldedActionCircuitV3::<2>::new(
        domain_id_v3(),
        fixture_v3_fee_burn_actions().to_vec(),
        Fr::zero(),
        Fr::from(FEE_BURN_LEM),
        ExtWitnessV3::new(fixture_fee_ext()),
        Fr::zero(),
    )
}

fn circuit_legacy() -> ShieldedActionCircuitV3<2> {
    ShieldedActionCircuitV3::<2>::new(
        domain_id_v3(),
        fixture_v3_legacy_spend_actions().to_vec(),
        Fr::zero(),
        Fr::zero(),
        ExtWitnessV3::new(ext_data_hash_transfer_v3()),
        Fr::zero(),
    )
}

fn circuit_mint_faucet() -> MintNoteCircuit {
    MintNoteCircuit::new(
        domain_id_mint(),
        Fr::zero(),
        Fr::from(SHIELDED_FAUCET_DRIP_LEM),
        fixture_mint_ext(),
        Fr::zero(),
        fixture_mint_outputs_lec(),
    )
}

fn circuit_mint_token() -> MintNoteCircuit {
    MintNoteCircuit::new(
        domain_id_mint(),
        fixture_sample_asset_tag(),
        Fr::from(1_000u64),
        fixture_mint_token_ext(),
        fixture_sample_asset_tag(),
        fixture_mint_outputs_token(),
    )
}

fn is_satisfied_v3(c: &ShieldedActionCircuitV3<2>) -> bool {
    circuit_stats_v3(c).expect("synthesis").1
}

fn is_satisfied_mint(c: &MintNoteCircuit) -> bool {
    circuit_stats_mint_v3(c).expect("synthesis").1
}

fn fixture_vk_v3() -> VerifyingKey<ark_bn254::Bn254> {
    deserialize_vk(&read_fixture("vk2_v3.bin")).expect("vk2_v3.bin")
}

fn fixture_vk_mint() -> VerifyingKey<ark_bn254::Bn254> {
    deserialize_vk(&read_fixture("vk_mint_v3.bin")).expect("vk_mint_v3.bin")
}

fn verify_fixture_v3(proof: &str, inputs: &str) -> bool {
    let vk = fixture_vk_v3();
    let proof = deserialize_proof(&read_fixture(proof)).expect("proof");
    let inputs = public_inputs_from_bytes(&read_fixture(inputs)).expect("inputs");
    verify_bundle_v3(&vk, &proof, &inputs).expect("verify")
}

fn verify_fixture_mint(proof: &str, inputs: &str) -> bool {
    let vk = fixture_vk_mint();
    let proof = deserialize_proof(&read_fixture(proof)).expect("proof");
    let inputs = public_inputs_from_bytes(&read_fixture(inputs)).expect("inputs");
    verify_mint_v3(&vk, &proof, &inputs).expect("verify")
}

// ===========================================================================
// Golden vectors & layout (§3.11)
// ===========================================================================

#[test]
fn golden_poseidon_v3_vectors_match_blueprint() {
    assert_eq!(domain_id_v3(), Fr::from(5_505_027u64));
    assert_eq!(domain_id_mint(), Fr::from(5_505_028u64));
    assert_eq!(le_hex(&domain_id_v3()), GOLDEN_DOMAIN_V3_LE_HEX);
    assert_eq!(le_hex(&domain_id_mint()), GOLDEN_DOMAIN_MINT_LE_HEX);
    assert_eq!(domain_id_v3(), lec_groth16_shielded::domain_id(0x54, 3));
    assert_eq!(domain_id_mint(), lec_groth16_shielded::domain_id(0x54, 4));
    assert_ne!(domain_id_v3(), domain_id_v2());
    assert_ne!(domain_id_mint(), domain_id_v3());

    // Tags are capacity-slot values, not part of DomainTag::ALL / params pin.
    assert_eq!(DomainTag::Cm3 as u64, 0x11);
    assert_eq!(DomainTag::AssetV3 as u64, 0x12);
    assert_eq!(DomainTag::LpAssetV3 as u64, 0x13);
    assert_eq!(DomainTag::PosV3 as u64, 0x14);
    assert_eq!(DomainTag::Cm3.name(), "LEC_POSEIDON_BN254_CM_V3");
    assert_eq!(DomainTag::AssetV3.name(), "LEC_POSEIDON_BN254_ASSET_V3");
    assert_eq!(DomainTag::LpAssetV3.name(), "LEC_POSEIDON_BN254_LP_ASSET_V3");
    assert_eq!(DomainTag::PosV3.name(), "LEC_POSEIDON_BN254_POS_V3");
    assert_eq!(DomainTag::ALL.len(), 5);

    assert_eq!(le_hex(&fixture_owner_pk()), GOLDEN_OWNER_PK_HEX);
    assert_eq!(le_hex(&fixture_div_pk()), GOLDEN_DIV_PK_HEX);
    let owner7 = fixture_owner_pk();
    assert_eq!(
        le_hex(&hash_cm(Fr::from(1000u64), owner7, Fr::from(5u64), Fr::from(6u64))),
        GOLDEN_LEGACY_CM_LE_HEX
    );
    assert_eq!(
        le_hex(&hash_cm_v3(
            Fr::zero(),
            Fr::from(1000u64),
            owner7,
            Fr::from(5u64),
            Fr::from(6u64)
        )),
        GOLDEN_V3_CM_LEC_LE_HEX
    );
    assert_eq!(le_hex(&fixture_sample_ot_pk_fr()), GOLDEN_SAMPLE_OT_PK_FR_LE_HEX);
    assert_eq!(le_hex(&fixture_sample_salt_fr()), GOLDEN_SAMPLE_SALT_FR_LE_HEX);
    assert_eq!(le_hex(&fixture_sample_metadata_fr()), GOLDEN_SAMPLE_META_FR_LE_HEX);
    assert_eq!(le_hex(&fixture_sample_asset_tag()), GOLDEN_SAMPLE_ASSET_TAG_LE_HEX);
    assert_eq!(
        hex32(&fixture_sample_asset_id()),
        GOLDEN_SAMPLE_ASSET_TAG_LE_HEX
    );
    assert_eq!(
        le_hex(&hash_cm_v3(
            fixture_sample_asset_tag(),
            Fr::from(1000u64),
            owner7,
            Fr::from(5u64),
            Fr::from(6u64)
        )),
        GOLDEN_V3_CM_TOKEN_LE_HEX
    );
    assert_eq!(le_hex(&fixture_nf_7_5_2()), GOLDEN_NF_7_5_2_LE_HEX);
    assert_eq!(le_hex(&ext_data_hash_transfer_v3()), GOLDEN_EXT_TRANSFER_LE_HEX);
    assert_eq!(
        le_hex(&ext_data_hash_v3(ACTION_KIND_FEE_BURN, &[0u8; 32], FEE_BURN_LEM, 0, 0)),
        GOLDEN_EXT_FEE_BURN_SAMPLE_LE_HEX
    );
    assert_eq!(
        le_hex(&ext_data_hash_burn_v3(&fixture_sample_asset_id(), 250_000_000, 0)),
        GOLDEN_EXT_BURN_SAMPLE_LE_HEX
    );
    assert_eq!(
        le_hex(&lp_asset_tag_v3(Fr::zero(), fixture_sample_asset_tag())),
        GOLDEN_LP_ASSET_TAG_SAMPLE_LE_HEX
    );
    let nf_7_9_3 = hash_nf(Fr::from(7u64), Fr::from(9u64), Fr::from(3u64));
    let nf_7_10_4 = hash_nf(Fr::from(7u64), Fr::from(10u64), Fr::from(4u64));
    assert_eq!(le_hex(&nf_7_9_3), GOLDEN_NF_7_9_3_LE_HEX);
    assert_eq!(
        le_hex(&poseidon::hash_pos_v3(
            Fr::from(1u64),
            Fr::zero(),
            fixture_sample_asset_tag(),
            Fr::from(7u64),
            Fr::from(500u64),
            Fr::zero(),
            owner7,
            nf_7_9_3,
            Fr::zero(),
            Fr::from(11u64),
            Fr::from(12u64),
            Fr::from(13u64),
        )),
        GOLDEN_POS_SWAP_SAMPLE_LE_HEX
    );
    assert_eq!(
        le_hex(&poseidon::hash_pos_v3(
            Fr::from(2u64),
            Fr::zero(),
            fixture_sample_asset_tag(),
            Fr::from(7u64),
            Fr::from(500u64),
            Fr::from(700u64),
            owner7,
            nf_7_9_3,
            nf_7_10_4,
            Fr::from(11u64),
            Fr::from(12u64),
            Fr::from(13u64),
        )),
        GOLDEN_POS_ADD_LIQ_SAMPLE_LE_HEX
    );
    // Alternate token is a distinct non-zero canonical tag.
    assert_ne!(fixture_alt_asset_tag(), Fr::zero());
    assert_ne!(fixture_alt_asset_tag(), fixture_sample_asset_tag());
    // feeExt is deterministic & 253-bit masked.
    assert!(ext_is_masked(&fixture_fee_ext()));
    assert!(ext_is_masked(&fixture_mint_ext()));
    assert!(ext_is_masked(&fixture_mint_token_ext()));
}

#[test]
fn golden_wire_sizes_and_manifest_pins() {
    assert_eq!(LECS3_K2_BYTES, 420);
    assert_eq!(LECM3_BYTES, 388);
    assert_eq!(LECW3_K2_BYTES, 2_795);
    assert_eq!(LECW3F_K2_BYTES, 2_859);
    assert_eq!(LEMW3_BYTES, 368);
    assert_eq!(public_inputs_len_v3(2), 10);
    assert_eq!(MINT_PUBLIC_INPUTS, 6);
    assert_eq!(fixture_v3_zz_actions().len(), 2);

    // Pinned fixture artifacts exist with the exact sizes.
    assert_eq!(read_fixture("vk2_v3.bin").len(), 584);
    assert_eq!(read_fixture("vk_mint_v3.bin").len(), 456);
    assert_eq!(read_fixture("lecs3_k2_transfer_lec.bin").len(), 420);
    assert_eq!(read_fixture("lecs3_k2_transfer_token.bin").len(), 420);
    assert_eq!(read_fixture("lecs3_k2_burn_sample.bin").len(), 420);
    assert_eq!(read_fixture("lecs3_k2_fee_burn.bin").len(), 420);
    assert_eq!(read_fixture("lecs3_k2_transfer_legacy.bin").len(), 420);
    assert_eq!(read_fixture("lecm3_faucet.bin").len(), 388);
    assert_eq!(
        hex::decode(
            fs::read_to_string(fixtures_dir().join("lecw3_k2_transfer_lec.hex"))
                .unwrap()
                .trim()
        )
        .unwrap()
        .len(),
        2_795
    );
    assert_eq!(
        hex::decode(
            fs::read_to_string(fixtures_dir().join("lecw3f_k2_fee_burn.hex"))
                .unwrap()
                .trim()
        )
        .unwrap()
        .len(),
        2_859
    );
    assert_eq!(
        hex::decode(
            fs::read_to_string(fixtures_dir().join("lemw3_faucet.hex"))
                .unwrap()
                .trim()
        )
        .unwrap()
        .len(),
        368
    );

    // manifest_v3.json pins match the fixture bytes.
    let manifest = fs::read_to_string(fixtures_dir().join("manifest_v3.json")).expect("manifest_v3");
    let vk_sha = hex32(&sha256(&read_fixture("vk2_v3.bin")));
    assert_eq!(vk_sha, "03d137e3d88bc53eab026e46530b69a521b3db2cc5fa91023a2da6e17e7bf315");
    assert!(manifest.contains(&vk_sha));
    let vk_mint_sha = hex32(&sha256(&read_fixture("vk_mint_v3.bin")));
    assert_eq!(vk_mint_sha, "66cb9bee914c71a6c1188e8928393caedcc2c543648039d12541c614cd20b30f");
    assert!(manifest.contains(&vk_mint_sha));
    assert!(manifest.contains("single-party testnet setup (NOT mainnet MPC ceremony)"));
    assert!(manifest.contains("\"n_constraints\": 36867"));
    assert!(manifest.contains("\"n_constraints\": 1889"));

    // PK pins match the git-tracked wallet PWA copy (apps/web/apps/wallet-pwa/public/prover/)
    // that CI checks out, or the research build output when present.
    let repo_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf();
    let pk_v3_candidates = [
        repo_root.join("apps/web/apps/wallet-pwa/public/prover/pk2_v3_compressed.bin"),
        repo_root.join("research/params/proving_key/pk2_v3_compressed.bin"),
    ];
    if let Some(pk_v3) = pk_v3_candidates.iter().find(|p| p.exists()) {
        let bytes = fs::read(pk_v3).unwrap();
        assert_eq!(bytes.len(), 8_007_376);
        assert_eq!(
            hex32(&sha256(&bytes)),
            "0f0d17c9f92c8c999256a055fb9e088881d9c922075a53f5dede9b026c37146d"
        );
    }
    let pk_mint_candidates = [
        repo_root.join("apps/web/apps/wallet-pwa/public/prover/pk_mint_v3_compressed.bin"),
        repo_root.join("research/params/proving_key/pk_mint_v3_compressed.bin"),
    ];
    if let Some(pk_mint) = pk_mint_candidates.iter().find(|p| p.exists()) {
        let bytes = fs::read(pk_mint).unwrap();
        assert_eq!(bytes.len(), 368_880);
        assert_eq!(
            hex32(&sha256(&bytes)),
            "c154469935e0cfce7897d0984e894c16cfae8bf1d4ed75cb60f4be3e31834b18"
        );
    }
}

// ===========================================================================
// Constraint counts (measured)
// ===========================================================================

#[test]
fn constraint_counts_v3_are_pinned() {
    let k1 = ShieldedActionCircuitV3::<1>::setup_shape(domain_id_v3());
    let (s1, ok1) = circuit_stats_v3(&k1).unwrap();
    assert!(ok1, "v3 setup shape must be satisfiable");
    assert_eq!(k1.n_public_inputs(), 7);
    assert_eq!(public_inputs_len_v3(1), 7);
    let (s2, ok2) = circuit_stats_v3(&circuit_zz_lec()).unwrap();
    assert!(ok2);
    assert_eq!(s1.constraints, 18_597, "K=1 v3 constraints = 18,270 + 327");
    assert_eq!(s2.constraints, 36_867, "K=2 v3 constraints");
    assert_eq!(s2.constraints - s1.constraints, 18_270, "per-action v3 increment");
    assert_eq!(s2.instance_variables, 11);
    assert_eq!(s2.witness_variables, 36_926);
    assert_eq!(circuit_zz_lec().n_public_inputs(), 10);

    // Token / burn / legacy / fee circuits share the exact same shape.
    let (s_burn, ok_burn) = circuit_stats_v3(&circuit_burn()).unwrap();
    assert!(ok_burn);
    assert_eq!(s_burn.constraints, 36_867);
    let (s_legacy, ok_legacy) = circuit_stats_v3(&circuit_legacy()).unwrap();
    assert!(ok_legacy);
    assert_eq!(s_legacy.constraints, 36_867);

    // MintNoteCircuit: 2 × 783 + 323 = 1,889 constraints.
    let (m_setup, ok_m) = circuit_stats_mint_v3(&MintNoteCircuit::setup_shape(domain_id_mint())).unwrap();
    assert!(ok_m);
    assert_eq!(m_setup.constraints, 1_889);
    let (m_real, ok_mr) = circuit_stats_mint_v3(&circuit_mint_faucet()).unwrap();
    assert!(ok_mr);
    assert_eq!(m_real.constraints, 1_889);
    assert_eq!(m_real.instance_variables, 7);
    assert_eq!(m_real.witness_variables, 1_887);
    assert_eq!(circuit_mint_faucet().n_public_inputs(), 6);
}

// ===========================================================================
// A. Circuit v3 soundness (MASP-01 … MASP-18)
// ===========================================================================

#[test]
fn masp01_valid_zz_lec_bundle_satisfied_and_verifies() {
    let c = circuit_zz_lec();
    let (stats, ok) = circuit_stats_v3(&c).unwrap();
    assert!(ok && stats.constraints == 36_867);
    let inputs = c.public_inputs();
    assert_eq!(inputs, public_inputs_v3(
        domain_id_v3(),
        &fixture_v3_zz_actions(),
        Fr::zero(),
        Fr::zero(),
        ext_data_hash_transfer_v3()
    ));
    assert_eq!(inputs[0], domain_id_v3());
    assert_eq!(inputs[7], Fr::zero());
    assert_eq!(inputs[8], Fr::zero());
    assert_eq!(inputs[9], ext_data_hash_transfer_v3());
    assert!(verify_fixture_v3("proof2_v3_zz.bin", "inputs2_v3_zz.bin"));
    // The fixture inputs equal the circuit's public inputs.
    assert_eq!(
        public_inputs_to_bytes(&inputs),
        read_fixture("inputs2_v3_zz.bin")
    );

    // Diversified (zuot1) branch also satisfies.
    let div = circuit_zz_diversified();
    assert!(is_satisfied_v3(&div));
}

#[test]
fn masp02_valid_zz_token_bundle_satisfied_and_no_public_asset_amount() {
    let c = circuit_zz_token();
    let (stats, ok) = circuit_stats_v3(&c).unwrap();
    assert!(ok && stats.constraints == 36_867);
    let inputs = c.public_inputs();
    assert_eq!(inputs.len(), 10);
    // Instance: [domain, anchor0, nf0, cm_out0, anchor1, nf1, cm_out1, boundary, pool_out, ext]
    assert_eq!(inputs[0], domain_id_v3());
    assert_eq!(inputs[7], Fr::zero(), "boundary_asset_tag hidden on z→z");
    assert_eq!(inputs[8], Fr::zero(), "pool_out hidden on z→z");
    assert_eq!(inputs[9], ext_data_hash_transfer_v3());
    // The private token tag never appears in the public instance.
    let tag = fixture_sample_asset_tag();
    assert!(inputs.iter().all(|x| *x != tag));
    // Non-dummy action hashes differ from the LEC fixture (different cm3).
    let lec_inputs = circuit_zz_lec().public_inputs();
    assert_ne!(inputs[1], lec_inputs[1]);
    assert_ne!(inputs[3], lec_inputs[3]);
    // token fixture proof verifies & swap-output dummy is a real cm3.
    assert!(verify_fixture_v3("proof2_v3_token_zz.bin", "inputs2_v3_token_zz.bin"));
    // Wire has no asset field on a transfer.
    let wire = read_fixture("lecs3_k2_transfer_token.bin");
    assert!(wire[336..368].iter().all(|&b| b == 0));
    assert!(wire[368..384].iter().all(|&b| b == 0));
    let p = parse_lecs3(&wire).unwrap();
    assert_eq!(check_lecs3_policy(&p).unwrap(), Lecs3Kind::Transfer);
    assert_eq!(p.asset_tag, Fr::zero());
}

#[test]
fn masp03_mixed_asset_bundle_unsatisfiable() {
    let tag_a = fixture_sample_asset_tag();
    let tag_b = fixture_alt_asset_tag();
    // action0: 10 → 6.5 of asset A (diff 3.5); action1: 5 → 3.5 of asset B (diff 1.5);
    // Σ diff = 5.0 = pool_out.
    let a0 = fixture_v3_token_zz_actions()[0].clone();
    let a1 = spend_v3_fixture(tag_b, 5 * UNIT, 350_000_000, 9, 2111, 4111, 5111);
    let pool_out = 500_000_000u64;
    let ext = ext_data_hash_burn_v3(&fixture_sample_asset_id(), pool_out, 0);
    let c_a = ShieldedActionCircuitV3::<2>::new(
        domain_id_v3(),
        vec![a0.clone(), a1.clone()],
        tag_a,
        Fr::from(pool_out),
        ExtWitnessV3::new(ext),
        tag_a,
    );
    assert!(!is_satisfied_v3(&c_a), "mixed assets with asset_common = A must fail");
    let c_b = ShieldedActionCircuitV3::<2>::new(
        domain_id_v3(),
        vec![a0, a1],
        tag_a,
        Fr::from(pool_out),
        ExtWitnessV3::new(ext),
        tag_b,
    );
    assert!(!is_satisfied_v3(&c_b), "mixed assets with asset_common = B must fail");
}

#[test]
fn masp04_asset_out_mismatch_unsatisfiable() {
    let tag_a = fixture_sample_asset_tag();
    let tag_b = fixture_alt_asset_tag();
    let mut actions = fixture_v3_token_zz_actions();
    // Recompute a consistent cm_out for the wrong asset so ONLY the
    // `asset_out == asset_common` gate fails.
    actions[0].asset_out = tag_b;
    actions[0].cm_out = hash_cm_v3(
        tag_b,
        actions[0].value_out,
        actions[0].owner_pk_out,
        actions[0].nf,
        actions[0].rcm_out,
    );
    let c = ShieldedActionCircuitV3::<2>::new(
        domain_id_v3(),
        actions.to_vec(),
        Fr::zero(),
        Fr::zero(),
        ExtWitnessV3::new(ext_data_hash_transfer_v3()),
        tag_a,
    );
    assert!(!is_satisfied_v3(&c), "asset_out != asset_common must be unsatisfiable");
}

#[test]
fn masp05_revealed_boundary_asset_mismatch_unsatisfiable() {
    let tag_a = fixture_sample_asset_tag();
    let tag_b = fixture_alt_asset_tag();
    let mut c = circuit_burn();
    assert!(is_satisfied_v3(&c));
    // boundary_asset_tag != asset_common with pool_out > 0
    c.boundary_asset_tag = tag_b;
    assert!(!is_satisfied_v3(&c));
    // boundary 0 with pool_out > 0 must also fail for a non-LEC asset
    c.boundary_asset_tag = Fr::zero();
    assert!(!is_satisfied_v3(&c));
    // LEC burn (asset_common = 0, boundary = 0) is the canonical positive case.
    let lec_burn = ShieldedActionCircuitV3::<2>::new(
        domain_id_v3(),
        {
            let mut acts = fixture_v3_burn_actions();
            // Rebuild the same burn shape but on native LEC (asset 0):
            // action0 spends 10 LEC → 7.5 change; action1 dummy 0; pool_out 2.5 LEC.
            let owner = fixture_owner_pk();
            let nk = Fr::from(FIXTURE_NK);
            let rcm_in = Fr::from(2551u64);
            let rho = Fr::from(4551u64);
            let cm = hash_cm_v3(Fr::zero(), Fr::from(10 * UNIT), owner, rho, rcm_in);
            let (anchor, path) = single_leaf_merkle_path(cm, 7);
            acts[0] = ActionWitnessV3::spend_static(
                anchor,
                Fr::zero(),
                10 * UNIT,
                rcm_in,
                owner,
                nk,
                rho,
                path,
                7,
                Fr::zero(),
                750_000_000,
                Fr::from(5551u64),
                owner,
            );
            acts[1] = ActionWitnessV3::dummy(
                empty_merkle_root_pub(),
                Fr::zero(),
                0,
                Fr::from(5552u64),
                owner,
            );
            acts.to_vec()
        },
        Fr::zero(),
        Fr::from(250_000_000u64),
        ExtWitnessV3::new(ext_data_hash_v3(ACTION_KIND_BURN, &[0u8; 32], 250_000_000, 0, 0)),
        Fr::zero(),
    );
    assert!(is_satisfied_v3(&lec_burn), "LEC burn with boundary 0 is valid");
    let _ = tag_a;
}

#[test]
fn masp06_masp07_pool_out_must_equal_value_sum() {
    // MASP-06: pool_out > Σ(v_in − v_out): z→z actions have Σ = 0, pool_out = 1.
    let mut c = circuit_zz_lec();
    c.pool_out = Fr::from(1u64);
    assert!(!is_satisfied_v3(&c));
    // MASP-07: pool_out < Σ(v_in − v_out): burn has Σ = 250,000,000, pool_out − 1.
    let mut c = circuit_burn();
    c.pool_out = Fr::from(249_999_999u64);
    assert!(!is_satisfied_v3(&c));
    // pool_out + 1 also fails.
    let mut c = circuit_burn();
    c.pool_out = Fr::from(250_000_001u64);
    assert!(!is_satisfied_v3(&c));
}

#[test]
fn masp08_value_range_check_64_bits_enforced() {
    // value_in = value_out = 2^64 ⇒ Σ diff = 0 = pool_out, so ONLY the 64-bit range
    // checks can fail. Both are unsatisfiable.
    let owner = fixture_owner_pk();
    let nk = Fr::from(FIXTURE_NK);
    let rcm_in = Fr::from(2601u64);
    let rho = Fr::from(4601u64);
    let v64 = two_pow(64);
    let cm_in = hash_cm_v3(Fr::zero(), v64, owner, rho, rcm_in);
    let (anchor, path) = single_leaf_merkle_path(cm_in, 5);
    let a0 = ActionWitnessV3::from_raw_parts(
        anchor,
        false,
        true,
        false,
        Fr::zero(),
        v64,
        rcm_in,
        owner,
        rho,
        nk,
        Fr::zero(),
        path,
        5,
        v64,
        Fr::from(5601u64),
        owner,
        Fr::zero(),
    );
    let a1 = ActionWitnessV3::dummy(
        empty_merkle_root_pub(),
        Fr::zero(),
        0,
        Fr::from(5602u64),
        owner,
    );
    let c = ShieldedActionCircuitV3::<2>::new(
        domain_id_v3(),
        vec![a0, a1],
        Fr::zero(),
        Fr::zero(),
        ExtWitnessV3::new(ext_data_hash_transfer_v3()),
        Fr::zero(),
    );
    assert!(!is_satisfied_v3(&c), "value = 2^64 must fail the 64-bit range check");

    // Honest 0 ≤ v < 2^64 control with the same shape is satisfiable.
    let a0_ok = ActionWitnessV3::from_raw_parts(
        anchor_for_value(10 * UNIT, owner, rho, rcm_in).0,
        false,
        true,
        false,
        Fr::zero(),
        Fr::from(10 * UNIT),
        rcm_in,
        owner,
        rho,
        nk,
        Fr::zero(),
        anchor_for_value(10 * UNIT, owner, rho, rcm_in).1,
        5,
        Fr::from(10 * UNIT),
        Fr::from(5601u64),
        owner,
        Fr::zero(),
    );
    let c_ok = ShieldedActionCircuitV3::<2>::new(
        domain_id_v3(),
        vec![
            a0_ok,
            ActionWitnessV3::dummy(empty_merkle_root_pub(), Fr::zero(), 0, Fr::from(5602u64), owner),
        ],
        Fr::zero(),
        Fr::zero(),
        ExtWitnessV3::new(ext_data_hash_transfer_v3()),
        Fr::zero(),
    );
    assert!(is_satisfied_v3(&c_ok));
}

fn anchor_for_value(
    value: u64,
    owner: Fr,
    rho: Fr,
    rcm_in: Fr,
) -> (Fr, [Fr; MERKLE_DEPTH]) {
    let cm = hash_cm_v3(Fr::zero(), Fr::from(value), owner, rho, rcm_in);
    single_leaf_merkle_path(cm, 5)
}

fn empty_merkle_root_pub() -> Fr {
    empty_merkle_root()
}

#[test]
fn masp09_legacy_v1_note_spend_succeeds() {
    let c = circuit_legacy();
    let (stats, ok) = circuit_stats_v3(&c).unwrap();
    assert!(ok && stats.constraints == 36_867);
    let inputs = c.public_inputs();
    assert_eq!(inputs[7], Fr::zero());
    assert_eq!(inputs[8], Fr::zero());
    assert_eq!(inputs[9], ext_data_hash_transfer_v3());
    assert!(verify_fixture_v3("proof2_v3_legacy_spend.bin", "inputs2_v3_legacy_spend.bin"));
    // The legacy note commitment is P(0x01, …), distinct from its v3 cm3.
    let a0 = &fixture_v3_legacy_spend_actions()[0];
    assert!(a0.is_legacy && !a0.is_dummy && a0.asset_in.is_zero());
    assert_eq!(a0.cm_in_legacy(), fixture_v3_legacy_cm_in());
    assert_ne!(a0.cm_in_legacy(), a0.cm_in_v3());
    // Outputs are cm3 with asset 0.
    assert!(a0.asset_out.is_zero());
}

#[test]
fn masp10_masp11_masp12_legacy_branch_isolation() {
    // MASP-10: is_legacy = 1 with asset_in != 0 → asset_in·is_legacy == 0 fails.
    let mut c = circuit_legacy();
    let mut actions = fixture_v3_legacy_spend_actions();
    actions[0].asset_in = fixture_sample_asset_tag();
    c.actions = actions.clone();
    assert!(!is_satisfied_v3(&c));

    // MASP-11: legacy path (is_legacy = 1) against a cm3 leaf path (wrong preimage).
    let zz = fixture_v3_token_zz_actions();
    let mut bad = fixture_v3_legacy_spend_actions();
    let a = &mut bad[0];
    // Point the Merkle path/anchor at the cm3 token note leaf, and rebind nf/cm_out
    // to the new position so only the legacy preimage mismatch can fail.
    a.anchor = zz[0].anchor;
    a.merkle_path = zz[0].merkle_path;
    a.merkle_index = zz[0].merkle_index;
    a.nf = hash_nf(a.nk, a.rho, Fr::from(zz[0].merkle_index as u64));
    a.cm_out = hash_cm_v3(
        a.asset_out,
        a.value_out,
        a.owner_pk_out,
        a.nf,
        a.rcm_out,
    );
    let c11 = ShieldedActionCircuitV3::<2>::new(
        domain_id_v3(),
        bad.to_vec(),
        Fr::zero(),
        Fr::zero(),
        ExtWitnessV3::new(ext_data_hash_transfer_v3()),
        Fr::zero(),
    );
    assert!(!is_satisfied_v3(&c11), "legacy preimage cannot open a cm3 leaf");

    // MASP-12: v3 path (is_legacy = 0) with a legacy leaf → cm3 preimage mismatch.
    let mut bad12 = fixture_v3_legacy_spend_actions();
    bad12[0].is_legacy = false;
    let c12 = ShieldedActionCircuitV3::<2>::new(
        domain_id_v3(),
        bad12.to_vec(),
        Fr::zero(),
        Fr::zero(),
        ExtWitnessV3::new(ext_data_hash_transfer_v3()),
        Fr::zero(),
    );
    assert!(!is_satisfied_v3(&c12), "v3 preimage cannot open a legacy cm leaf");
}

#[test]
fn masp13_dummy_action_rules() {
    // Dummy with value_in != 0 → dummy · value_in == 0 fails.
    let mut c = circuit_zz_lec();
    c.actions[1].value_in = Fr::from(1u64);
    assert!(!is_satisfied_v3(&c));
    // Dummy with nonzero nf → nf_pub = nf_calc · 0 fails.
    let mut c = circuit_zz_lec();
    c.actions[1].nf = Fr::from(1u64);
    assert!(!is_satisfied_v3(&c));
    // Dummy with nonzero asset_in → fails as well (asset_in gate inactive for dummy,
    // but parser rejects; circuit-wise dummy asset_in isn't gated — assert parser).
    let mut w = encode_lecw3_k2(0, 0, &[0u8; 32], &fixture_v3_zz_actions());
    // action1 dummy starts at 65 + 1365; flags bit0=1; value_in at +1+32+32 = +65
    let dummy_value_in_off = 65 + LECW3_ACTION_BYTES + 1 + 32 + 32;
    w[dummy_value_in_off] = 1;
    let err = parse_lecw3_k2(&w).expect_err("dummy value_in != 0 must be rejected");
    assert_eq!(err.kind, "WITNESS_INVALID");
    // Dummy with nonzero asset_in: +1+32 = +33 (asset_in starts right after anchor)
    let mut w = encode_lecw3_k2(0, 0, &[0u8; 32], &fixture_v3_zz_actions());
    let dummy_asset_in_off = 65 + LECW3_ACTION_BYTES + 1 + 32;
    w[dummy_asset_in_off] = 1;
    let err = parse_lecw3_k2(&w).expect_err("dummy asset_in != 0 must be rejected");
    assert_eq!(err.kind, "WITNESS_INVALID");
}

#[test]
fn masp15_ext_data_hash_is_bound() {
    // Public-input bit flip on a valid proof fails verification.
    let vk = fixture_vk_v3();
    let proof = deserialize_proof(&read_fixture("proof2_v3_zz.bin")).unwrap();
    let good = public_inputs_from_bytes(&read_fixture("inputs2_v3_zz.bin")).unwrap();
    assert!(verify_bundle_v3(&vk, &proof, &good).unwrap());
    let bad = public_inputs_from_bytes(&read_fixture("bad_inputs2_v3_ext_plus1.bin")).unwrap();
    assert_ne!(bad[9], good[9]);
    assert!(!verify_bundle_v3(&vk, &proof, &bad).unwrap());
    // Wrong square witness (ext_sq != ext²) is unsatisfiable in-circuit.
    let mut c = circuit_zz_lec();
    let ext = c.ext.ext_data_hash;
    c.ext = ExtWitnessV3 {
        ext_data_hash: ext,
        ext_sq: ext.square() + Fr::one(),
    };
    assert!(!is_satisfied_v3(&c));
    // ext range check: ext >= 2^253 is unsatisfiable.
    let mut c = circuit_zz_lec();
    let huge = two_pow(253);
    c.ext = ExtWitnessV3::new(huge);
    // also set pool_out/boundary consistent (sum is 0, so only range check fails)
    assert!(!is_satisfied_v3(&c));
}

#[test]
fn masp16_masp17_fee_burn_rules() {
    // Fee burn circuit is satisfiable with boundary 0 / pool_out 500M / feeExt.
    let c = circuit_fee_burn();
    assert!(is_satisfied_v3(&c));
    let inputs = c.public_inputs();
    assert_eq!(inputs[7], Fr::zero());
    assert_eq!(inputs[8], Fr::from(FEE_BURN_LEM));
    assert_eq!(inputs[9], fixture_fee_ext());

    // MASP-17: revealed bundle (pool_out = 500M) with asset_common != 0 (token) and
    // boundary 0 is unsatisfiable — even when every other constraint is consistent.
    let tag = fixture_sample_asset_tag();
    let mut actions = fixture_v3_token_zz_actions();
    actions[0].value_out = Fr::from(FEE_BURN_LEM);
    actions[0].cm_out = hash_cm_v3(
        tag,
        actions[0].value_out,
        actions[0].owner_pk_out,
        actions[0].nf,
        actions[0].rcm_out,
    );
    let dummy_val = actions[1].value_out; // 350M → must become 0 so Σ diff == 500M
    let _ = dummy_val;
    actions[1].value_out = Fr::zero();
    actions[1].cm_out = hash_cm_v3(
        tag,
        Fr::zero(),
        actions[1].owner_pk_out,
        actions[1].nf,
        actions[1].rcm_out,
    );
    // action0: 10 LEC − 5 LEC = 5 LEC; action1 dummy 0 ⇒ Σ = 500,000,000 = pool_out.
    let c_tok = ShieldedActionCircuitV3::<2>::new(
        domain_id_v3(),
        actions.to_vec(),
        Fr::zero(), // boundary_asset_tag = 0 (pretending LEC)
        Fr::from(FEE_BURN_LEM),
        ExtWitnessV3::new(fixture_fee_ext()),
        tag, // asset_common != 0
    );
    assert!(!is_satisfied_v3(&c_tok), "FEE_BURN with asset_common != 0 must fail");

    // Fee burn with wrong pool_out (e.g. 499,999,999) is unsatisfiable.
    let mut c_bad = circuit_fee_burn();
    c_bad.pool_out = Fr::from(499_999_999u64);
    assert!(!is_satisfied_v3(&c_bad));
    // Fee burn with asset_common != 0 while actions are LEC fails the asset gates.
    let mut c_bad2 = circuit_fee_burn();
    c_bad2.asset_common = tag;
    assert!(!is_satisfied_v3(&c_bad2));
}

#[test]
fn masp18_ic_is_nonzero_for_every_public_input() {
    // vk2_v3: 10 public inputs ⇒ gamma_abc_g1 has 11 non-zero points.
    let vk = fixture_vk_v3();
    assert_eq!(vk.gamma_abc_g1.len(), 11);
    for (i, p) in vk.gamma_abc_g1.iter().enumerate() {
        assert!(!p.is_zero(), "vk2_v3.gamma_abc_g1[{i}] must be non-zero");
    }
    // vk_mint_v3: 6 public inputs ⇒ 7 non-zero points.
    let vk_m = fixture_vk_mint();
    assert_eq!(vk_m.gamma_abc_g1.len(), 7);
    for (i, p) in vk_m.gamma_abc_g1.iter().enumerate() {
        assert!(!p.is_zero(), "vk_mint_v3.gamma_abc_g1[{i}] must be non-zero");
    }
    // Setup keys match the pinned fixture VKs byte-for-byte.
    let setup = setup_v3();
    assert_eq!(serialize_vk(&setup.vk), read_fixture("vk2_v3.bin"));
    let setup_m = setup_mint_v3();
    assert_eq!(serialize_vk(&setup_m.vk), read_fixture("vk_mint_v3.bin"));
}

#[test]
fn domain_replay_and_public_input_tamper_matrix() {
    let vk = fixture_vk_v3();
    let proof = deserialize_proof(&read_fixture("proof2_v3_zz.bin")).unwrap();
    let good = public_inputs_from_bytes(&read_fixture("inputs2_v3_zz.bin")).unwrap();
    for i in 0..good.len() {
        let mut t = good.clone();
        t[i] += Fr::one();
        assert!(
            !verify_bundle_v3(&vk, &proof, &t).unwrap(),
            "public input index {i} + 1 must fail verification"
        );
    }
    // wrong public-input count is rejected
    assert!(!verify_bundle_v3(&vk, &proof, &good[..9]).unwrap());
    // Fixture negative inputs (from the exporter)
    for (inp, bad) in [
        ("inputs2_v3_zz.bin", "bad_inputs2_v3_pool_out_plus1.bin"),
        ("inputs2_v3_zz.bin", "bad_inputs2_v3_cm_out_plus1.bin"),
        ("inputs2_v3_burn.bin", "bad_inputs2_v3_burn_boundary_plus1.bin"),
    ] {
        let proof = deserialize_proof(&read_fixture(if inp.contains("burn") {
            "proof2_v3_burn.bin"
        } else {
            "proof2_v3_zz.bin"
        }))
        .unwrap();
        let t = public_inputs_from_bytes(&read_fixture(bad)).unwrap();
        assert!(!verify_bundle_v3(&vk, &proof, &t).unwrap(), "{bad} must fail");
    }
    // Token proof against LEC z→z inputs (cross-asset isolation)
    let token_proof = deserialize_proof(&read_fixture("proof2_v3_token_zz.bin")).unwrap();
    assert!(!verify_bundle_v3(&vk, &token_proof, &good).unwrap());
    let legacy_proof = deserialize_proof(&read_fixture("proof2_v3_legacy_spend.bin")).unwrap();
    assert!(!verify_bundle_v3(&vk, &legacy_proof, &good).unwrap());
}

#[test]
fn fixture_bad_proofs_are_rejected() {
    let vk = fixture_vk_v3();
    let inputs = public_inputs_from_bytes(&read_fixture("inputs2_v3_zz.bin")).unwrap();
    // Canonical-decodable but wrong proofs fail the pairing check.
    for name in [
        "bad_proof2_v3_neg_c.bin",
        "bad_proof2_v3_token_against_lec_inputs.bin",
        "bad_proof2_v3_legacy_against_v3_inputs.bin",
    ] {
        let p = deserialize_proof(&read_fixture(name)).expect("canonical proof");
        assert!(!verify_bundle_v3(&vk, &p, &inputs).unwrap(), "{name}");
    }
    // Bit-flipped / truncated / trailing proofs are rejected by canonical decode.
    let bit = read_fixture("bad_proof2_v3_bitflip.bin");
    if let Some(p) = deserialize_proof(&bit) {
        assert!(!verify_bundle_v3(&vk, &p, &inputs).unwrap());
    }
    assert!(deserialize_proof(&read_fixture("bad_proof2_v3_truncated.bin")).is_none());
    assert!(deserialize_proof(&read_fixture("bad_proof2_v3_trailing_byte.bin")).is_none());
    // Mint negative fixtures.
    let vk_m = fixture_vk_mint();
    let faucet_inputs = public_inputs_from_bytes(&read_fixture("inputs_mint_v3_faucet.bin")).unwrap();
    let token_mint_proof = deserialize_proof(&read_fixture("proof_mint_v3_token.bin")).unwrap();
    assert!(!verify_mint_v3(&vk_m, &token_mint_proof, &faucet_inputs).unwrap());
    for name in [
        "bad_inputs_mint_v3_asset_flip.bin",
        "bad_inputs_mint_v3_pool_in_plus1.bin",
    ] {
        let t = public_inputs_from_bytes(&read_fixture(name)).unwrap();
        let faucet_proof = deserialize_proof(&read_fixture("proof_mint_v3_faucet.bin")).unwrap();
        assert!(!verify_mint_v3(&vk_m, &faucet_proof, &t).unwrap(), "{name}");
    }
}

// ===========================================================================
// MintNoteCircuit positive + adversarial (MASP-34, 42, 46, 49)
// ===========================================================================

#[test]
fn mint_faucet_and_token_satisfied_and_verify() {
    let c = circuit_mint_faucet();
    assert!(is_satisfied_mint(&c));
    let inputs = c.public_inputs();
    assert_eq!(inputs.len(), 6);
    assert_eq!(inputs[0], domain_id_mint());
    assert_eq!(inputs[1], Fr::zero());
    assert_eq!(inputs[2], Fr::from(SHIELDED_FAUCET_DRIP_LEM));
    assert_eq!(inputs[3], fixture_mint_ext());
    assert_eq!(inputs[4], fixture_mint_outputs_lec()[0].cm_out(Fr::zero()));
    assert_eq!(inputs[5], fixture_mint_outputs_lec()[1].cm_out(Fr::zero()));
    assert!(verify_fixture_mint("proof_mint_v3_faucet.bin", "inputs_mint_v3_faucet.bin"));
    assert_eq!(
        public_inputs_to_bytes(&inputs),
        read_fixture("inputs_mint_v3_faucet.bin")
    );

    let c_tok = circuit_mint_token();
    assert!(is_satisfied_mint(&c_tok));
    let ti = c_tok.public_inputs();
    assert_eq!(ti[1], fixture_sample_asset_tag());
    assert_eq!(ti[2], Fr::from(1_000u64));
    assert_eq!(ti[3], fixture_mint_token_ext());
    assert!(verify_fixture_mint("proof_mint_v3_token.bin", "inputs_mint_v3_token.bin"));
}

#[test]
fn masp46_mint_forged_outputs_unsatisfiable() {
    // outputs sum != pool_in (with cm_out recomputed honestly so ONLY the sum fails).
    let mut outs = fixture_mint_outputs_lec();
    outs[0].value += Fr::one();
    let cm0 = outs[0].cm_out(Fr::zero());
    let mut c = circuit_mint_faucet();
    c.outputs = outs;
    c.cm_out[0] = cm0;
    assert!(!is_satisfied_mint(&c), "v0 + v1 != pool_in must be unsatisfiable");

    // asset_common != boundary_asset_tag (with cm_out recomputed for the new asset).
    let tag = fixture_sample_asset_tag();
    let c = MintNoteCircuit::new(
        domain_id_mint(),
        Fr::zero(), // boundary says LEC
        Fr::from(SHIELDED_FAUCET_DRIP_LEM),
        fixture_mint_ext(),
        tag, // private asset_common
        fixture_mint_outputs_lec(),
    );
    assert!(!is_satisfied_mint(&c), "asset_common != boundary_asset_tag must fail");

    // pool_in > 2^64-1 or value = 2^64 fails the range check.
    let mut outs = fixture_mint_outputs_lec();
    outs[0].value = two_pow(64);
    outs[1].value = Fr::zero();
    let cm0 = outs[0].cm_out(Fr::zero());
    let cm1 = outs[1].cm_out(Fr::zero());
    let mut c = circuit_mint_faucet();
    c.outputs = outs;
    c.pool_in = two_pow(64);
    c.cm_out = [cm0, cm1];
    assert!(!is_satisfied_mint(&c));
}

#[test]
fn masp42_masp49_mint_binding_and_faucet_policy() {
    // The token mint proof does not verify against faucet public inputs (asset/ext
    // binding) — it is bound to a different asset & ext_mint.
    let vk_m = fixture_vk_mint();
    let token_proof = deserialize_proof(&read_fixture("proof_mint_v3_token.bin")).unwrap();
    let faucet_inputs = public_inputs_from_bytes(&read_fixture("inputs_mint_v3_faucet.bin")).unwrap();
    assert!(!verify_mint_v3(&vk_m, &token_proof, &faucet_inputs).unwrap());
    // A token-asset mint proof with the faucet ext also fails (ext ∈ public inputs).
    let mut tampered = faucet_inputs.clone();
    tampered[1] = fixture_sample_asset_tag();
    let faucet_proof = deserialize_proof(&read_fixture("proof_mint_v3_faucet.bin")).unwrap();
    assert!(!verify_mint_v3(&vk_m, &faucet_proof, &tampered).unwrap());

    // MASP-49: LECM3 wire with token asset id is rejected by faucet policy.
    let wire = read_fixture("lecm3_faucet.bin");
    let mut bad = wire.clone();
    bad[208..240].copy_from_slice(&fixture_sample_asset_id());
    let p = parse_lecm3(&bad).expect("still parses (canonical asset id)");
    let err = check_lecm3_faucet_policy(&p, &fixture_genesis_hash()).expect_err("token asset");
    assert_eq!(err.kind, "ASSET_ID_INVALID");
}

// ===========================================================================
// MASP-80: z→z wire leaks neither asset nor amount
// ===========================================================================

#[test]
fn masp80_zz_transfer_wire_hides_asset_and_amount() {
    let lec_wire = read_fixture("lecs3_k2_transfer_lec.bin");
    let tok_wire = read_fixture("lecs3_k2_transfer_token.bin");
    for w in [&lec_wire, &tok_wire] {
        assert_eq!(w.len(), 420);
        assert!(&w[0..5] == b"LECS3");
        assert_eq!(w[5], 1); // ver
        assert_eq!(w[6], 2); // kind
        assert_eq!(w[7], 0); // flags
        assert!(w[8..16].iter().all(|&b| b == 0)); // fee = 0
        assert!(w[336..368].iter().all(|&b| b == 0)); // asset_id = 0^32
        assert!(w[368..376].iter().all(|&b| b == 0)); // pool_out = 0
        assert!(w[376..384].iter().all(|&b| b == 0)); // deadline = 0
        assert_eq!(hex32(&w[384..416]), GOLDEN_EXT_TRANSFER_LE_HEX);
    }
    // The two transfer wires differ only in the proof + commitment-derived words;
    // the token asset tag never appears in the wire.
    let tag_bytes = fixture_sample_asset_id();
    assert!(!tok_wire.windows(32).any(|win| win == tag_bytes.as_slice()));
    let parsed_lec = parse_lecs3(&lec_wire).unwrap();
    let parsed_tok = parse_lecs3(&tok_wire).unwrap();
    assert_eq!(parsed_lec.public_inputs.len(), 10);
    assert_eq!(parsed_tok.public_inputs.len(), 10);
    assert_eq!(parsed_lec.public_inputs[7], Fr::zero());
    assert_eq!(parsed_tok.public_inputs[7], Fr::zero());
    assert_eq!(parsed_lec.public_inputs[8], Fr::zero());
    assert_eq!(parsed_tok.public_inputs[8], Fr::zero());
    assert_eq!(parsed_lec.public_inputs[9], ext_data_hash_transfer_v3());
    assert_eq!(parsed_tok.public_inputs[9], ext_data_hash_transfer_v3());
    // Public instance of both bundles contains no asset tag field on a z→z.
    assert!(parsed_tok
        .public_inputs
        .iter()
        .all(|x| *x != fixture_sample_asset_tag()));
    // Burn reveals asset + amount by design (contrast).
    let burn_wire = read_fixture("lecs3_k2_burn_sample.bin");
    assert_eq!(&burn_wire[336..368], &tag_bytes[..]);
    assert_eq!(
        u64::from_le_bytes(burn_wire[368..376].try_into().unwrap()),
        250_000_000
    );
}

// ===========================================================================
// LECS3 wire codec & policy
// ===========================================================================

#[test]
fn lecs3_roundtrip_txid_and_policy() {
    let cases: [(&str, Lecs3Kind); 4] = [
        ("lecs3_k2_transfer_lec.bin", Lecs3Kind::Transfer),
        ("lecs3_k2_transfer_token.bin", Lecs3Kind::Transfer),
        ("lecs3_k2_burn_sample.bin", Lecs3Kind::Burn),
        ("lecs3_k2_transfer_legacy.bin", Lecs3Kind::Transfer),
    ];
    for (name, kind) in cases {
        let wire = read_fixture(name);
        let p = parse_lecs3(&wire).expect("parse");
        assert_eq!(check_lecs3_policy(&p).expect("policy"), kind);
        assert_eq!(p.action_kind, if kind == Lecs3Kind::Transfer { 0 } else { 1 });
        assert_eq!(p.public_inputs.len(), 10);
        assert_eq!(p.public_inputs[0], domain_id_v3());
        // txid domain separation
        let mut h = sha2::Sha256::new();
        use sha2::Digest;
        Digest::update(&mut h, b"LECS3_TXID_V1");
        Digest::update(&mut h, &wire);
        let mut expect = [0u8; 32];
        expect.copy_from_slice(&h.finalize());
        assert_eq!(compute_lecs3_txid(&wire), expect);
        // re-encode produces the exact same 420 bytes
        let re = encode_lecs3(
            p.fee_lem,
            &p.proof,
            &p.public_inputs,
            &p.asset_id,
            p.deadline_height,
        )
        .expect("encode");
        assert_eq!(re, wire, "roundtrip {name}");
        // nullifiers: one real action, one dummy (nf == 0)
        let nfs = spend_nullifiers(&p);
        assert_eq!(nfs.len(), 1);
        assert_eq!(nfs[0], p.actions[0].nf);
        assert!(p.actions[1].nf.is_zero());
    }
    // Fee-burn bundle classifies as FeeBurnShape and is rejected standalone.
    let fee_wire = read_fixture("lecs3_k2_fee_burn.bin");
    let p = parse_lecs3(&fee_wire).unwrap();
    assert_eq!(classify_lecs3(&p).unwrap(), Lecs3Kind::FeeBurnShape);
    assert_eq!(
        check_lecs3_policy(&p).unwrap_err().kind,
        "FEE_BURN_REQUIRES_CREATE"
    );
    check_lecs3_fee_burn_policy(
        &p,
        &fixture_create_digest(),
        &fixture_sample_asset_id(),
        &fixture_icon_sha256(),
    )
    .expect("fee burn inside create");
    // Wrong create context / zero created asset id are rejected.
    let mut other_digest = fixture_create_digest();
    other_digest[0] ^= 1;
    assert_eq!(
        check_lecs3_fee_burn_policy(&p, &other_digest, &fixture_sample_asset_id(), &fixture_icon_sha256())
            .unwrap_err()
            .kind,
        "EXT_DATA_MISMATCH"
    );
    assert_eq!(
        check_lecs3_fee_burn_policy(&p, &fixture_create_digest(), &fixture_alt_asset_id(), &fixture_icon_sha256())
            .unwrap_err()
            .kind,
        "EXT_DATA_MISMATCH"
    );
    assert_eq!(
        check_lecs3_fee_burn_policy(&p, &fixture_create_digest(), &[0u8; 32], &fixture_icon_sha256())
            .unwrap_err()
            .kind,
        "ASSET_ID_INVALID"
    );
    // Encoding a fee bundle back reproduces the exact bytes.
    let re = encode_lecs3(0, &p.proof, &p.public_inputs, &[0u8; 32], 0).unwrap();
    assert_eq!(re, fee_wire);
}

#[test]
fn lecs3_rejects_malformed_and_policy_violations() {
    let good = read_fixture("lecs3_k2_transfer_lec.bin");
    // length / magic / version / kind / flags / trailer
    assert_eq!(parse_lecs3(&good[..419]).unwrap_err().kind, "WIRE_LEN_INVALID");
    let mut bad = good.clone();
    bad.push(0);
    assert_eq!(parse_lecs3(&bad).unwrap_err().kind, "WIRE_LEN_INVALID");
    let mut bad = good.clone();
    bad[0] = b'X';
    assert_eq!(parse_lecs3(&bad).unwrap_err().kind, "WIRE_LEN_INVALID");
    let mut bad = good.clone();
    bad[5] = 2;
    assert_eq!(parse_lecs3(&bad).unwrap_err().kind, "WIRE_LEN_INVALID");
    let mut bad = good.clone();
    bad[6] = 8;
    assert_eq!(parse_lecs3(&bad).unwrap_err().kind, "WIRE_LEN_INVALID");
    let mut bad = good.clone();
    bad[7] = 1;
    assert_eq!(parse_lecs3(&bad).unwrap_err().kind, "WIRE_LEN_INVALID");
    let mut bad = good.clone();
    bad[416] = 0;
    assert_eq!(parse_lecs3(&bad).unwrap_err().kind, "WIRE_LEN_INVALID");
    // non-canonical Fr word (q in action0 anchor)
    let mut q_bytes = fr_to_le_bytes(&(-Fr::one()));
    // add 1 with carry over 32 LE bytes → q
    for b in q_bytes.iter_mut() {
        let (v, carry) = b.overflowing_add(1);
        *b = v;
        if !carry {
            break;
        }
    }
    let mut bad = good.clone();
    bad[144..176].copy_from_slice(&q_bytes);
    assert_eq!(parse_lecs3(&bad).unwrap_err().kind, "NON_CANONICAL");
    // non-canonical asset id
    let mut bad = good.clone();
    bad[336..368].copy_from_slice(&q_bytes);
    assert_eq!(parse_lecs3(&bad).unwrap_err().kind, "NON_CANONICAL");
    // ext top 3 bits set
    let mut bad = good.clone();
    bad[384 + 31] |= 0x20;
    assert_eq!(parse_lecs3(&bad).unwrap_err().kind, "NON_CANONICAL");
    // fee != 0
    let mut bad = good.clone();
    bad[8] = 1;
    let p = parse_lecs3(&bad).unwrap();
    assert_eq!(check_lecs3_policy(&p).unwrap_err().kind, "FEE_NONZERO");
    // transfer with deadline != 0
    let mut bad = good.clone();
    bad[376] = 1;
    let p = parse_lecs3(&bad).unwrap();
    assert_eq!(check_lecs3_policy(&p).unwrap_err().kind, "DEADLINE_INVALID");
    // transfer with asset_id != 0 (MASP-14: transfer policy is canonical-only)
    let mut bad = good.clone();
    bad[336..368].copy_from_slice(&fixture_sample_asset_id());
    let p = parse_lecs3(&bad).unwrap();
    assert_eq!(check_lecs3_policy(&p).unwrap_err().kind, "ASSET_ID_INVALID");
    // transfer ext flipped
    let mut bad = good.clone();
    bad[384] ^= 1;
    let p = parse_lecs3(&bad).unwrap();
    assert_eq!(check_lecs3_policy(&p).unwrap_err().kind, "EXT_DATA_MISMATCH");
    // MASP-14: valid BURN proof cannot pass a TRANSFER policy (pool_out > 0 with
    // transfer null ext). Take burn wire, set pool_out = 0 (ext stays burn ext).
    let burn = read_fixture("lecs3_k2_burn_sample.bin");
    let mut bad = burn.clone();
    bad[368..376].copy_from_slice(&0u64.to_le_bytes());
    let p = parse_lecs3(&bad).unwrap();
    assert_eq!(check_lecs3_policy(&p).unwrap_err().kind, "ASSET_ID_INVALID");
    // MASP-16: fee bundle with pool_out != 500,000,000 (ext = feeExt) → not burn ext,
    // not fee shape → EXT_DATA_MISMATCH.
    let fee_wire = read_fixture("lecs3_k2_fee_burn.bin");
    let mut bad = fee_wire.clone();
    bad[368..376].copy_from_slice(&499_999_999u64.to_le_bytes());
    let p = parse_lecs3(&bad).unwrap();
    assert_eq!(check_lecs3_policy(&p).unwrap_err().kind, "EXT_DATA_MISMATCH");
    assert_eq!(classify_lecs3(&p).unwrap_err().kind, "EXT_DATA_MISMATCH");
    // MASP-16: fee bundle with asset_id != 0^32 → EXT_DATA_MISMATCH.
    let mut bad = fee_wire.clone();
    bad[336..368].copy_from_slice(&fixture_sample_asset_id());
    let p = parse_lecs3(&bad).unwrap();
    assert_eq!(check_lecs3_policy(&p).unwrap_err().kind, "EXT_DATA_MISMATCH");
    // MASP-33: burn with non-canonical asset_id rejected at parse (before gate).
    let mut bad = burn.clone();
    bad[336..368].copy_from_slice(&q_bytes);
    assert_eq!(parse_lecs3(&bad).unwrap_err().kind, "NON_CANONICAL");
    // encode rejects mismatching boundary tag / wrong input count / non-u64 pool.
    let p = parse_lecs3(&good).unwrap();
    let mut wrong_tag = [0u8; 32];
    wrong_tag[0] = 1;
    assert_eq!(
        encode_lecs3(0, &p.proof, &p.public_inputs, &wrong_tag, 0)
            .unwrap_err()
            .kind,
        "ASSET_ID_INVALID"
    );
    assert_eq!(
        encode_lecs3(0, &p.proof, &p.public_inputs[..9], &p.asset_id, 0)
            .unwrap_err()
            .kind,
        "WIRE_LEN_INVALID"
    );
    let mut bad_inputs = p.public_inputs.clone();
    bad_inputs[8] = two_pow(64);
    assert_eq!(
        encode_lecs3(0, &p.proof, &bad_inputs, &p.asset_id, 0)
            .unwrap_err()
            .kind,
        "VALUE_BALANCE"
    );
    // Wire proof bitflip still parses & passes policy but fails verification.
    let mut bad = good.clone();
    bad[16] ^= 0x01;
    let p = parse_lecs3(&bad).unwrap();
    check_lecs3_policy(&p).unwrap();
    assert!(!verify_bundle_v3(
        &fixture_vk_v3(),
        &deserialize_proof(&p.proof).unwrap(),
        &p.public_inputs
    )
    .unwrap());
    assert_eq!(
        hex32(&sha256(&read_fixture("bad_lecs3_k2_transfer_proof_bitflip.bin"))),
        hex32(&sha256(&bad))
    );
}

// ===========================================================================
// LECM3 wire codec & faucet policy
// ===========================================================================

#[test]
fn lecm3_roundtrip_txid_and_faucet_policy() {
    let wire = read_fixture("lecm3_faucet.bin");
    assert_eq!(wire.len(), 388);
    let p = parse_lecm3(&wire).expect("parse");
    check_lecm3_faucet_policy(&p, &fixture_genesis_hash()).expect("faucet policy");
    assert_eq!(p.public_inputs.len(), 6);
    assert_eq!(p.public_inputs[0], domain_id_mint());
    assert_eq!(p.public_inputs[1], Fr::zero());
    assert_eq!(p.public_inputs[2], Fr::from(SHIELDED_FAUCET_DRIP_LEM));
    assert_eq!(p.public_inputs[3], fixture_mint_ext());
    assert_eq!(p.nonce, FIXTURE_VOUCHER_NONCE);
    assert_eq!(p.expiry_height, FIXTURE_VOUCHER_EXPIRY);
    assert_eq!(p.faucet_pk, fixture_faucet_pk());
    assert_eq!(p.voucher_sig, fixture_voucher_sig());
    // txid domain
    use sha2::Digest;
    let mut h = sha2::Sha256::new();
    Digest::update(&mut h, b"LECM3_TXID_V1");
    Digest::update(&mut h, &wire);
    let mut expect = [0u8; 32];
    expect.copy_from_slice(&h.finalize());
    assert_eq!(compute_lecm3_txid(&wire), expect);
    // re-encode exact bytes
    let re = encode_lecm3(
        &p.proof,
        &p.public_inputs,
        p.nonce,
        p.expiry_height,
        &p.faucet_pk,
        &p.voucher_sig,
    )
    .unwrap();
    assert_eq!(re, wire);
    // wrong genesis hash → EXT_DATA_MISMATCH
    let mut other_genesis = fixture_genesis_hash();
    other_genesis[0] ^= 1;
    assert_eq!(
        check_lecm3_faucet_policy(&p, &other_genesis).unwrap_err().kind,
        "EXT_DATA_MISMATCH"
    );
}

#[test]
fn lecm3_rejects_malformed_and_policy_violations() {
    let good = read_fixture("lecm3_faucet.bin");
    assert_eq!(parse_lecm3(&good[..387]).unwrap_err().kind, "WIRE_LEN_INVALID");
    let mut bad = good.clone();
    bad.push(0);
    assert_eq!(parse_lecm3(&bad).unwrap_err().kind, "WIRE_LEN_INVALID");
    for (off, val) in [(0usize, b'X'), (5, 2), (6, 3), (7, 1)] {
        let mut bad = good.clone();
        bad[off] = val;
        assert_eq!(parse_lecm3(&bad).unwrap_err().kind, "WIRE_LEN_INVALID");
    }
    let mut bad = good.clone();
    bad[384] = 0;
    assert_eq!(parse_lecm3(&bad).unwrap_err().kind, "WIRE_LEN_INVALID");
    // ext top bits
    let mut bad = good.clone();
    bad[240 + 31] |= 0x20;
    assert_eq!(parse_lecm3(&bad).unwrap_err().kind, "NON_CANONICAL");
    // non-canonical cm_out
    let q_bytes = modulus_le_bytes();
    let mut bad = good.clone();
    bad[144..176].copy_from_slice(&q_bytes);
    assert_eq!(parse_lecm3(&bad).unwrap_err().kind, "NON_CANONICAL");
    // MASP-50: pool_in != drip → VALUE_BALANCE
    let mut bad = good.clone();
    bad[8..16].copy_from_slice(&(SHIELDED_FAUCET_DRIP_LEM + 1).to_le_bytes());
    let p = parse_lecm3(&bad).unwrap();
    assert_eq!(
        check_lecm3_faucet_policy(&p, &fixture_genesis_hash()).unwrap_err().kind,
        "VALUE_BALANCE"
    );
    // ext flip → EXT_DATA_MISMATCH
    let mut bad = good.clone();
    bad[240] ^= 1;
    let p = parse_lecm3(&bad).unwrap();
    assert_eq!(
        check_lecm3_faucet_policy(&p, &fixture_genesis_hash()).unwrap_err().kind,
        "EXT_DATA_MISMATCH"
    );
    // nonce flip → voucher digest changes → EXT_DATA_MISMATCH
    let mut bad = good.clone();
    bad[272] ^= 1;
    let p = parse_lecm3(&bad).unwrap();
    assert_eq!(
        check_lecm3_faucet_policy(&p, &fixture_genesis_hash()).unwrap_err().kind,
        "EXT_DATA_MISMATCH"
    );
    // expiry flip → EXT_DATA_MISMATCH
    let mut bad = good.clone();
    bad[280] ^= 1;
    let p = parse_lecm3(&bad).unwrap();
    assert_eq!(
        check_lecm3_faucet_policy(&p, &fixture_genesis_hash()).unwrap_err().kind,
        "EXT_DATA_MISMATCH"
    );
    // zero faucet pk → WITNESS_INVALID
    let mut bad = good.clone();
    bad[288..320].fill(0);
    let p = parse_lecm3(&bad).unwrap();
    assert_eq!(
        check_lecm3_faucet_policy(&p, &fixture_genesis_hash()).unwrap_err().kind,
        "WITNESS_INVALID"
    );
    // token asset id → ASSET_ID_INVALID (MASP-49)
    let mut bad = good.clone();
    bad[208..240].copy_from_slice(&fixture_sample_asset_id());
    let p = parse_lecm3(&bad).unwrap();
    assert_eq!(
        check_lecm3_faucet_policy(&p, &fixture_genesis_hash()).unwrap_err().kind,
        "ASSET_ID_INVALID"
    );
    // wire with a token-mint proof → parses + policy passes (ext matches faucet)
    // but verification fails.
    let token_proof = read_fixture("proof_mint_v3_token.bin");
    let mut bad = good.clone();
    bad[16..144].copy_from_slice(&token_proof);
    let p = parse_lecm3(&bad).unwrap();
    check_lecm3_faucet_policy(&p, &fixture_genesis_hash()).unwrap();
    assert!(!verify_mint_v3(
        &fixture_vk_mint(),
        &deserialize_proof(&p.proof).unwrap(),
        &p.public_inputs
    )
    .unwrap());
}

fn modulus_le_bytes() -> [u8; 32] {
    // q = 0x30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001 (BE)
    let q_be = "30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001";
    let bytes = hex::decode(q_be).unwrap();
    let mut out = [0u8; 32];
    for (i, b) in bytes.iter().rev().enumerate() {
        out[i] = *b;
    }
    out
}

// ===========================================================================
// LECW3 / LECW3F / LEMW3 witness codecs
// ===========================================================================

#[test]
fn lecw3_parse_roundtrip_and_all_rules() {
    // Fixture witness hex ↔ parsed actions ↔ public inputs
    let w = hex::decode(
        fs::read_to_string(fixtures_dir().join("lecw3_k2_transfer_lec.hex"))
            .unwrap()
            .trim(),
    )
    .unwrap();
    assert_eq!(w.len(), 2795);
    let p = parse_lecw3_k2(&w).expect("parse LECW3");
    assert_eq!(p.action_kind, ACTION_KIND_TRANSFER);
    assert_eq!(p.pool_out, 0);
    assert_eq!(p.asset_id, [0u8; 32]);
    assert_eq!(p.boundary_asset_tag, Fr::zero());
    assert_eq!(p.asset_common, Fr::zero());
    assert_eq!(p.ext_data_hash, ext_data_hash_transfer_v3());
    assert_eq!(encode_lecw3_k2(0, 0, &[0u8; 32], &p.actions), w);

    // Token transfer witness
    let tw = hex::decode(
        fs::read_to_string(fixtures_dir().join("lecw3_k2_transfer_token.hex"))
            .unwrap()
            .trim(),
    )
    .unwrap();
    let tp = parse_lecw3_k2(&tw).expect("parse token LECW3");
    assert_eq!(tp.action_kind, ACTION_KIND_TRANSFER);
    assert_eq!(tp.asset_common, fixture_sample_asset_tag());
    assert_eq!(tp.actions[0].asset_in, fixture_sample_asset_tag());

    // Burn witness
    let bw = hex::decode(
        fs::read_to_string(fixtures_dir().join("lecw3_k2_burn_sample.hex"))
            .unwrap()
            .trim(),
    )
    .unwrap();
    let bp = parse_lecw3_k2(&bw).expect("parse burn LECW3");
    assert_eq!(bp.action_kind, ACTION_KIND_BURN);
    assert_eq!(bp.pool_out, 250_000_000);
    assert_eq!(bp.asset_id, fixture_sample_asset_id());
    assert_eq!(bp.boundary_asset_tag, fixture_sample_asset_tag());
    assert_eq!(
        bp.ext_data_hash,
        ext_data_hash_burn_v3(&fixture_sample_asset_id(), 250_000_000, 0)
    );
    assert_eq!(encode_lecw3_k2(250_000_000, 0, &fixture_sample_asset_id(), &bp.actions), bw);

    // Legacy witness
    let lw = hex::decode(
        fs::read_to_string(fixtures_dir().join("lecw3_k2_transfer_legacy.hex"))
            .unwrap()
            .trim(),
    )
    .unwrap();
    let lp = parse_lecw3_k2(&lw).expect("parse legacy LECW3");
    assert!(lp.actions[0].is_legacy);
    assert!(lp.actions[0].asset_in.is_zero());
    assert_eq!(lp.action_kind, ACTION_KIND_TRANSFER);

    // Fee burn witness extension (2,859 B, kind 0x02)
    let fw = hex::decode(
        fs::read_to_string(fixtures_dir().join("lecw3f_k2_fee_burn.hex"))
            .unwrap()
            .trim(),
    )
    .unwrap();
    assert_eq!(fw.len(), 2859);
    let fp = parse_lecw3_fee_k2(&fw).expect("parse LECW3F");
    assert_eq!(fp.action_kind, ACTION_KIND_FEE_BURN);
    assert_eq!(fp.pool_out, FEE_BURN_LEM);
    assert_eq!(fp.asset_id, [0u8; 32]);
    assert_eq!(fp.asset_common, Fr::zero());
    assert_eq!(fp.ext_data_hash, fixture_fee_ext());
    assert_eq!(
        encode_lecw3_fee_k2(
            0,
            &fixture_create_digest(),
            &fixture_sample_asset_id(),
            &fixture_icon_sha256(),
            &fp.actions
        ),
        fw
    );
    assert_eq!(parse_lecw3_any(&fw).unwrap().action_kind, ACTION_KIND_FEE_BURN);
    assert_eq!(parse_lecw3_any(&w).unwrap().action_kind, ACTION_KIND_TRANSFER);

    // ---- parser rejections ------------------------------------------------------
    assert_eq!(parse_lecw3_k2(&w[..2794]).unwrap_err().kind, "WITNESS_INVALID");
    let mut bad = w.clone();
    bad[0] = b'X';
    assert_eq!(parse_lecw3_k2(&bad).unwrap_err().kind, "WITNESS_INVALID");
    let mut bad = w.clone();
    bad[5] = 2;
    assert_eq!(parse_lecw3_k2(&bad).unwrap_err().kind, "WITNESS_INVALID");
    let mut bad = w.clone();
    bad[6] = 1;
    assert_eq!(parse_lecw3_k2(&bad).unwrap_err().kind, "WITNESS_INVALID");
    let mut bad = w.clone();
    bad[7] = 1;
    assert_eq!(parse_lecw3_k2(&bad).unwrap_err().kind, "WITNESS_INVALID");
    let mut bad = w.clone();
    bad[9] = 1;
    assert_eq!(parse_lecw3_k2(&bad).unwrap_err().kind, "FEE_NONZERO");
    // reserved flag bit 3
    let mut bad = w.clone();
    bad[65] |= 0x08;
    assert_eq!(parse_lecw3_k2(&bad).unwrap_err().kind, "WITNESS_INVALID");
    // non-dummy value_in == 0 (action0)
    let mut bad = w.clone();
    let action0_value_in = 65 + 1 + 32 + 32;
    bad[action0_value_in..action0_value_in + 8].copy_from_slice(&0u64.to_le_bytes());
    assert_eq!(parse_lecw3_k2(&bad).unwrap_err().kind, "WITNESS_INVALID");
    // static with d != 0
    let mut bad = w.clone();
    let action0_d = 65 + LECW3_ACTION_BYTES - 32;
    bad[action0_d] = 1;
    assert_eq!(parse_lecw3_k2(&bad).unwrap_err().kind, "WITNESS_INVALID");
    // diversified (flags bit1 clear) with d == 0
    let mut bad = w.clone();
    bad[65] &= !0x02;
    assert_eq!(parse_lecw3_k2(&bad).unwrap_err().kind, "WITNESS_INVALID");
    // legacy with nonzero asset_in: take legacy witness and set asset_in to sample tag
    let mut bad = lw.clone();
    let action0_asset_in = 65 + 1 + 32;
    bad[action0_asset_in..action0_asset_in + 32].copy_from_slice(&fixture_sample_asset_id());
    assert_eq!(parse_lecw3_k2(&bad).unwrap_err().kind, "WITNESS_INVALID");
    // non-canonical Fr in owner_pk_in
    let mut bad = w.clone();
    let action0_owner = 65 + 1 + 32 + 32 + 8 + 8 + 32;
    bad[action0_owner..action0_owner + 32].copy_from_slice(&modulus_le_bytes());
    assert_eq!(parse_lecw3_k2(&bad).unwrap_err().kind, "WITNESS_INVALID");
    // mixed assets: token action0 + LEC dummy asset_out (dummy mismatch → ASSET_MISMATCH)
    let mut bad = tw.clone();
    let dummy_asset_out = 65 + LECW3_ACTION_BYTES + LECW3_ACTION_BYTES - 64;
    bad[dummy_asset_out..dummy_asset_out + 32].copy_from_slice(&[0u8; 32]);
    assert_eq!(parse_lecw3_k2(&bad).unwrap_err().kind, "ASSET_MISMATCH");
    // sum mismatch: bump pool_out by 1 on burn witness (pool_out at header offset 17)
    let mut bad = bw.clone();
    bad[17..25].copy_from_slice(&250_000_001u64.to_le_bytes());
    assert_eq!(parse_lecw3_k2(&bad).unwrap_err().kind, "VALUE_BALANCE");
    // transfer with deadline != 0 (deadline at header offset 25)
    let mut bad = w.clone();
    bad[25..33].copy_from_slice(&1u64.to_le_bytes());
    assert_eq!(parse_lecw3_k2(&bad).unwrap_err().kind, "WITNESS_INVALID");
    // transfer with asset_id != 0 (asset_id at header offset 33)
    let mut bad = w.clone();
    bad[33..65].copy_from_slice(&fixture_sample_asset_id());
    assert_eq!(parse_lecw3_k2(&bad).unwrap_err().kind, "ASSET_ID_INVALID");
    // LECW3F with created_asset_id == 0^32
    let mut bad = fw.clone();
    let created_off = 6 + 3 + 8 + 8 + 8 + 32;
    bad[created_off..created_off + 32].fill(0);
    assert_eq!(parse_lecw3_fee_k2(&bad).unwrap_err().kind, "ASSET_ID_INVALID");
    // LECW3F with pool_out != 500M (pool_out at offset 17..25)
    let mut bad = fw.clone();
    bad[17..25].copy_from_slice(&499_999_999u64.to_le_bytes());
    assert_eq!(parse_lecw3_fee_k2(&bad).unwrap_err().kind, "VALUE_BALANCE");
    // LECW3F with wrong magic / short
    assert_eq!(parse_lecw3_fee_k2(&fw[..2858]).unwrap_err().kind, "WITNESS_INVALID");
    let mut bad = fw.clone();
    bad[0] = b'X';
    assert_eq!(parse_lecw3_fee_k2(&bad).unwrap_err().kind, "WITNESS_INVALID");
}

#[test]
fn lemw3_parse_roundtrip_and_rules() {
    let w = hex::decode(
        fs::read_to_string(fixtures_dir().join("lemw3_faucet.hex"))
            .unwrap()
            .trim(),
    )
    .unwrap();
    assert_eq!(w.len(), 368);
    let p = parse_lemw3(&w).expect("parse LEMW3");
    assert_eq!(p.pool_in, SHIELDED_FAUCET_DRIP_LEM);
    assert_eq!(p.asset_id, [0u8; 32]);
    assert_eq!(p.asset_tag, Fr::zero());
    assert_eq!(p.genesis_hash, fixture_genesis_hash());
    assert_eq!(p.auth_digest, fixture_voucher_digest());
    assert_eq!(p.nonce, FIXTURE_VOUCHER_NONCE);
    assert_eq!(p.expiry_height, FIXTURE_VOUCHER_EXPIRY);
    assert_eq!(p.faucet_pk, fixture_faucet_pk());
    assert_eq!(p.voucher_sig, fixture_voucher_sig());
    assert_eq!(compute_mint_ext_hash_v3(
        &p.genesis_hash,
        &p.auth_digest,
        &p.asset_id,
        p.pool_in
    ), fixture_mint_ext());
    assert_eq!(
        encode_lemw3(
            p.pool_in,
            &p.asset_id,
            &p.genesis_hash,
            &p.auth_digest,
            p.nonce,
            p.expiry_height,
            &p.faucet_pk,
            &p.voucher_sig,
            &p.outputs
        ),
        w
    );
    let tw = hex::decode(
        fs::read_to_string(fixtures_dir().join("lemw3_token.hex"))
            .unwrap()
            .trim(),
    )
    .unwrap();
    let tp = parse_lemw3(&tw).expect("parse token LEMW3");
    assert_eq!(tp.pool_in, 1_000);
    assert_eq!(tp.asset_tag, fixture_sample_asset_tag());
    assert_eq!(tp.auth_digest, fixture_create_digest());

    // rejections
    assert_eq!(parse_lemw3(&w[..367]).unwrap_err().kind, "WITNESS_INVALID");
    let mut bad = w.clone();
    bad[0] = b'X';
    assert_eq!(parse_lemw3(&bad).unwrap_err().kind, "WITNESS_INVALID");
    let mut bad = w.clone();
    bad[5] = 2;
    assert_eq!(parse_lemw3(&bad).unwrap_err().kind, "WITNESS_INVALID");
    // pool_in == 0
    let mut bad = w.clone();
    bad[8..16].copy_from_slice(&0u64.to_le_bytes());
    assert_eq!(parse_lemw3(&bad).unwrap_err().kind, "VALUE_BALANCE");
    // output sum mismatch: out0 value u64 at offset 224
    let mut bad = w.clone();
    bad[224..232].copy_from_slice(&(600_000_001u64).to_le_bytes());
    assert_eq!(parse_lemw3(&bad).unwrap_err().kind, "VALUE_BALANCE");
    // non-canonical asset_id
    let mut bad = w.clone();
    bad[16..48].copy_from_slice(&modulus_le_bytes());
    assert_eq!(parse_lemw3(&bad).unwrap_err().kind, "WITNESS_INVALID");
    // non-canonical owner_pk in output0
    let mut bad = w.clone();
    bad[232..264].copy_from_slice(&modulus_le_bytes());
    assert_eq!(parse_lemw3(&bad).unwrap_err().kind, "WITNESS_INVALID");
}

// ===========================================================================
// Native prove round-trip (CSPRNG-independent deterministic test helper)
// ===========================================================================

#[test]
fn v3_native_prove_and_verify_roundtrip() {
    let setup = setup_v3();
    let circuit = circuit_zz_lec();
    let inputs = circuit.public_inputs();
    let p1 = prove_bundle_v3_seeded(&setup.pk, &circuit, 0xA11CE).expect("prove 1");
    let p2 = prove_bundle_v3_seeded(&setup.pk, &circuit, 0xB0B).expect("prove 2");
    assert!(verify_bundle_v3(&setup.vk, &p1, &inputs).unwrap());
    assert!(verify_bundle_v3(&setup.vk, &p2, &inputs).unwrap());
    assert_ne!(serialize_proof(&p1), serialize_proof(&p2));
    // Unsatisfiable witness never produces a proof.
    let mut bad = circuit.clone();
    bad.pool_out = Fr::from(1u64);
    assert!(matches!(
        prove_bundle_v3_seeded(&setup.pk, &bad, 1),
        Err(ProveError::Unsatisfiable)
    ));

    let setup_m = setup_mint_v3();
    let mc = circuit_mint_faucet();
    let mi = mc.public_inputs();
    let mp = prove_mint_v3_seeded(&setup_m.pk, &mc, 0xC0FFEE).expect("mint prove");
    assert!(verify_mint_v3(&setup_m.vk, &mp, &mi).unwrap());
    let mut mbad = mc.clone();
    mbad.pool_in = Fr::from(SHIELDED_FAUCET_DRIP_LEM + 1);
    assert!(matches!(
        prove_mint_v3_seeded(&setup_m.pk, &mbad, 1),
        Err(ProveError::Unsatisfiable)
    ));

    // Seeded setup matches the fixture VKs.
    assert_eq!(setup.vk.gamma_abc_g1.len(), 11);
    assert_eq!(setup_m.vk.gamma_abc_g1.len(), 7);
    // dev_setup_seed_v3 only defines K=2
    assert_eq!(dev_setup_seed_v3::<2>(), Some(DEV_SETUP_SEED_K2_V3));
    assert_eq!(dev_setup_seed_v3::<8>(), None);
    let _ = fixture_d_fr();
}

// ===========================================================================
// v1 / v2 untouched regression
// ===========================================================================

#[test]
fn v1_v2_fixtures_and_pins_are_untouched() {
    // v1 VKs
    assert_eq!(
        hex32(&sha256(&read_fixture("vk2_shielded.bin"))),
        "7fb92c5dcfbf6657d96036c28fd5aee784115a0a827a439d43b601c91a02832f"
    );
    assert_eq!(
        hex32(&sha256(&read_fixture("vk8_shielded.bin"))),
        "f558bf1b1341844e48958cc7da1e91013a92e21f63a4ade2e14d13ab3e733f1b"
    );
    // v2 VKs
    assert_eq!(
        hex32(&sha256(&read_fixture("vk2_v2_shielded.bin"))),
        "0e246ab99253f8ee3a744965a3aba9e3b1fad00fef994dd307b539e1121ef6d4"
    );
    assert_eq!(
        hex32(&sha256(&read_fixture("vk8_v2_shielded.bin"))),
        "1c84a90c019a49088b91dca3ee681f0600b2a515a84af6304c646bd74bd19dd1"
    );
    // v1 manifest untouched
    assert_eq!(
        hex32(&sha256(&read_fixture("manifest.json"))),
        "d298cf3bebc042e72d9b12fc006129255de7be24f14ec65347a41b9d74bc2703"
    );
    // v2 constraint counts unchanged
    let k2 = ShieldedActionCircuitV2::<2>::new(
        domain_id_v2(),
        fixture_zz_actions_v2().to_vec(),
        ExtWitness2::new(fixture_zz_ext_v2()),
    );
    let (stats, ok) = circuit_stats_v2(&k2).unwrap();
    assert!(ok);
    assert_eq!(stats.constraints, 34_874);
    assert_eq!(stats.witness_variables, 34_936);
    assert_eq!(stats.instance_variables, 11);
    assert_eq!(domain_id_v2(), Fr::from(5_505_026u64));
    // v2 fixture proof still verifies under the pinned vk2_v2 fixture.
    let vk2_v2 = deserialize_vk(&read_fixture("vk2_v2_shielded.bin")).unwrap();
    let proof = deserialize_proof(&read_fixture("proof2_v2_shielded.bin")).unwrap();
    let inputs = public_inputs_from_bytes(&read_fixture("inputs2_v2_shielded.bin")).unwrap();
    assert!(verify_bundle_v2(&vk2_v2, &proof, &inputs).unwrap());
    // v1 fixture proof still verifies under the v1 setup.
    let v1_setup = dev_setup::<2>(DEV_SETUP_SEED_K2, testnet_domain_id()).unwrap();
    let proof1 = deserialize_proof(&read_fixture("proof2_shielded.bin")).unwrap();
    let inputs1 = public_inputs_from_bytes(&read_fixture("inputs2_shielded.bin")).unwrap();
    assert!(ShieldedVerifier::from_vk(&v1_setup.vk).verify(&proof1, &inputs1).unwrap());
    // Poseidon params pin unchanged by the additive 0x11..0x14 tags.
    let params_pin = hex32(&lec_groth16_shielded::poseidon::params_sha256());
    let json = lec_groth16_shielded::poseidon::params_json();
    assert!(json.contains(&params_pin));
    assert!(json.contains(&format!("\"params_sha256\": \"{params_pin}\"")));
}

// aliases to avoid name collisions in the v1/v2 regression block
use lec_groth16_shielded::v2::circuit::{
    domain_id_v2, ExtWitness as ExtWitness2, ShieldedActionCircuitV2,
};
use lec_groth16_shielded::v2::fixtures::{
    fixture_zz_actions as fixture_zz_actions_v2, fixture_zz_ext as fixture_zz_ext_v2,
};
use lec_groth16_shielded::v2::prover::{circuit_stats_v2, verify_bundle_v2};
