//! **Phase 14B fixture exporter** — writes the MASP **v3** testnet artifacts without
//! touching a single v1 or v2 fixture:
//!
//! * `vk2_v3.bin` / `.sha256`, `pvk2_v3.bin` / `.sha256`
//! * `vk_mint_v3.bin` / `.sha256`, `pvk_mint_v3.bin` / `.sha256`
//! * `research/params/proving_key/pk2_v3_compressed.bin` (+ `.sha256`)
//! * `research/params/proving_key/pk_mint_v3_compressed.bin` (+ `.sha256`)
//! * positive fixtures: `proof2_v3_*.bin` + `inputs2_v3_*.bin`, `LECS3` golden wires
//!   (`lecs3_k2_transfer_lec.bin`, `lecs3_k2_transfer_token.bin`,
//!   `lecs3_k2_burn_sample.bin`, `lecs3_k2_fee_burn.bin`,
//!   `lecs3_k2_transfer_legacy.bin`), `LECW3`/`LECW3F` witnesses,
//!   `proof_mint_v3_*.bin` + `inputs_mint_v3_*.bin`, `lecm3_faucet.bin`,
//!   `lemw3_faucet.hex`, `lemw3_token.hex`
//! * adversarial samples: `bad_inputs2_v3_*.bin`, `bad_proof2_v3_*.bin`,
//!   `bad_lecs3_*.bin`, `bad_proof_mint_v3_*.bin`
//! * `manifest_v3.json` — pins, sizes, counts, measured timings, golden vectors
//!
//! Usage:
//! ```sh
//! cargo run -p lec-groth16-shielded --release --offline --example export_shielded_v3 -- [out_dir]
//! ```
//!
//! ⚠️ **single-party testnet setup (NOT mainnet MPC ceremony)** — fresh public v3
//! seeds `0x4C45_435F_5348_0303` (v3) and `0x4C45_435F_5348_0304` (mint).

use ark_bn254::{Bn254, Fr, G1Projective};
use ark_ec::{AffineRepr, CurveGroup};
use ark_ff::{One, PrimeField, Zero};
use ark_groth16::{Proof, ProvingKey, VerifyingKey};
use ark_serialize::{CanonicalSerialize, Compress};
use lec_groth16_shielded::v3::fixtures::*;
use lec_groth16_shielded::v3::*;
use lec_groth16_shielded::*;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;

fn hex32(b: &[u8]) -> String {
    hex::encode(b)
}

fn le_hex(v: &Fr) -> String {
    hex32(&fr_to_le_bytes(v))
}

fn write(dir: &Path, name: &str, bytes: &[u8]) -> String {
    fs::write(dir.join(name), bytes).expect("write fixture");
    hex32(&sha256(bytes))
}

struct V3Fixture {
    proof: Proof<Bn254>,
    inputs: Vec<Fr>,
    n_constraints: usize,
    n_witness: usize,
    n_instance: usize,
    prove_ms: f64,
    verify_ms: f64,
}

fn prove_fixture(
    pk: &ProvingKey<Bn254>,
    vk: &VerifyingKey<Bn254>,
    circuit: ShieldedActionCircuitV3<2>,
    prove_seed: u64,
) -> V3Fixture {
    let inputs = circuit.public_inputs();
    let (stats, satisfied) = circuit_stats_v3(&circuit).expect("v3 stats");
    assert!(satisfied, "v3 fixture circuit must be satisfiable");
    let t_prove = Instant::now();
    let proof = prove_bundle_v3_seeded(pk, &circuit, prove_seed).expect("v3 prove");
    let prove_ms = t_prove.elapsed().as_secs_f64() * 1e3;
    let t_ver = Instant::now();
    let ok = verify_bundle_v3(vk, &proof, &inputs).expect("v3 verify");
    let verify_ms = t_ver.elapsed().as_secs_f64() * 1e3;
    assert!(ok, "v3 fixture proof must verify");
    V3Fixture {
        proof,
        inputs,
        n_constraints: stats.constraints,
        n_witness: stats.witness_variables,
        n_instance: stats.instance_variables,
        prove_ms,
        verify_ms,
    }
}

struct MintFixture {
    proof: Proof<Bn254>,
    inputs: Vec<Fr>,
    n_constraints: usize,
    n_witness: usize,
    n_instance: usize,
    prove_ms: f64,
    verify_ms: f64,
}

fn prove_mint_fixture(
    pk: &ProvingKey<Bn254>,
    vk: &VerifyingKey<Bn254>,
    circuit: MintNoteCircuit,
    prove_seed: u64,
) -> MintFixture {
    let inputs = circuit.public_inputs();
    let (stats, satisfied) = circuit_stats_mint_v3(&circuit).expect("mint stats");
    assert!(satisfied, "mint fixture circuit must be satisfiable");
    let t_prove = Instant::now();
    let proof = prove_mint_v3_seeded(pk, &circuit, prove_seed).expect("mint prove");
    let prove_ms = t_prove.elapsed().as_secs_f64() * 1e3;
    let t_ver = Instant::now();
    let ok = verify_mint_v3(vk, &proof, &inputs).expect("mint verify");
    let verify_ms = t_ver.elapsed().as_secs_f64() * 1e3;
    assert!(ok, "mint fixture proof must verify");
    MintFixture {
        proof,
        inputs,
        n_constraints: stats.constraints,
        n_witness: stats.witness_variables,
        n_instance: stats.instance_variables,
        prove_ms,
        verify_ms,
    }
}

fn pk_compressed(pk: &ProvingKey<Bn254>) -> Vec<u8> {
    let mut out = Vec::new();
    pk.serialize_with_mode(&mut out, Compress::Yes)
        .expect("pk compressed serialize");
    out
}

fn pk_uncompressed(pk: &ProvingKey<Bn254>) -> Vec<u8> {
    let mut out = Vec::new();
    pk.serialize_with_mode(&mut out, Compress::No)
        .expect("pk uncompressed serialize");
    out
}

fn main() {
    let out = std::env::args()
        .nth(1)
        .unwrap_or_else(|| format!("{}/fixtures", env!("CARGO_MANIFEST_DIR")));
    let dir = PathBuf::from(out);
    fs::create_dir_all(&dir).expect("create fixtures dir");
    let repo_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(|p| p.parent())
        .expect("repo root")
        .to_path_buf();
    let pk_dir = repo_root.join("research/params/proving_key");
    fs::create_dir_all(&pk_dir).expect("create pk dir");

    println!("=== lec-groth16-shielded export_shielded_v3 ===");
    println!("setup: {DEV_SETUP_BANNER}");
    println!("out_dir: {}", dir.display());

    // ---- golden vector sanity (§3.11) ---------------------------------------------
    assert_eq!(le_hex(&domain_id_v3()), GOLDEN_DOMAIN_V3_LE_HEX);
    assert_eq!(le_hex(&domain_id_mint()), GOLDEN_DOMAIN_MINT_LE_HEX);
    assert_eq!(le_hex(&fixture_owner_pk()), GOLDEN_OWNER_PK_HEX);
    assert_eq!(le_hex(&fixture_div_pk()), GOLDEN_DIV_PK_HEX);
    let owner7 = fixture_owner_pk();
    assert_eq!(
        le_hex(&lec_groth16_shielded::poseidon::hash_cm(
            Fr::from(1000u64),
            owner7,
            Fr::from(5u64),
            Fr::from(6u64)
        )),
        GOLDEN_LEGACY_CM_LE_HEX
    );
    assert_eq!(
        le_hex(&lec_groth16_shielded::poseidon::hash_cm_v3(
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
        le_hex(&lec_groth16_shielded::poseidon::hash_cm_v3(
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
    assert_eq!(
        le_hex(&lec_groth16_shielded::poseidon::hash_nf(Fr::from(7u64), Fr::from(9u64), Fr::from(3u64))),
        GOLDEN_NF_7_9_3_LE_HEX
    );
    let nf_7_9_3 = lec_groth16_shielded::poseidon::hash_nf(Fr::from(7u64), Fr::from(9u64), Fr::from(3u64));
    let nf_7_10_4 = lec_groth16_shielded::poseidon::hash_nf(Fr::from(7u64), Fr::from(10u64), Fr::from(4u64));
    assert_eq!(
        le_hex(&lec_groth16_shielded::poseidon::hash_pos_v3(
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
        le_hex(&lec_groth16_shielded::poseidon::hash_pos_v3(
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
    println!("golden vectors OK (§3.11: cm v1/v3, asset tag, lp tag, pos swap/add, ext transfer/fee/burn, domains)");

    // =============================== v3 K = 2 setup ================================
    let domain = domain_id_v3();
    let t_setup = Instant::now();
    let setup = dev_setup_v3::<2>(DEV_SETUP_SEED_K2_V3, domain).expect("v3 K=2 dev setup");
    let setup_ms = t_setup.elapsed().as_secs_f64() * 1e3;
    let vk_bytes = serialize_vk(&setup.vk);
    let pvk_bytes = serialize_pvk(&setup.pvk);
    let pk = pk_compressed(&setup.pk);
    let pk_unc = pk_uncompressed(&setup.pk);
    let vk_sha = write(&dir, "vk2_v3.bin", &vk_bytes);
    write(&dir, "vk2_v3.sha256", format!("{vk_sha}\n").as_bytes());
    let pvk_sha = write(&dir, "pvk2_v3.bin", &pvk_bytes);
    write(&dir, "pvk2_v3.sha256", format!("{pvk_sha}\n").as_bytes());
    let pk_sha = write(&pk_dir, "pk2_v3_compressed.bin", &pk);
    write(&pk_dir, "pk2_v3_compressed.sha256", format!("{pk_sha}\n").as_bytes());
    let pk_unc_sha = hex32(&sha256(&pk_unc));
    println!(
        "vk2_v3 {} B sha256={vk_sha}\npvk2_v3 {} B sha256={pvk_sha}\npk2_v3 compressed {} B sha256={pk_sha}\npk2_v3 uncompressed {} B sha256={pk_unc_sha}",
        vk_bytes.len(),
        pvk_bytes.len(),
        pk.len(),
        pk_unc.len()
    );

    // =============================== Mint setup ===================================
    let mint_domain = domain_id_mint();
    let t_setup_mint = Instant::now();
    let mint_setup =
        dev_setup_mint_v3(DEV_SETUP_SEED_MINT_V3, mint_domain).expect("mint dev setup");
    let setup_mint_ms = t_setup_mint.elapsed().as_secs_f64() * 1e3;
    let vk_mint_bytes = serialize_vk(&mint_setup.vk);
    let pvk_mint_bytes = serialize_pvk(&mint_setup.pvk);
    let pk_mint = pk_compressed(&mint_setup.pk);
    let pk_mint_unc = pk_uncompressed(&mint_setup.pk);
    let vk_mint_sha = write(&dir, "vk_mint_v3.bin", &vk_mint_bytes);
    write(&dir, "vk_mint_v3.sha256", format!("{vk_mint_sha}\n").as_bytes());
    let pvk_mint_sha = write(&dir, "pvk_mint_v3.bin", &pvk_mint_bytes);
    write(&dir, "pvk_mint_v3.sha256", format!("{pvk_mint_sha}\n").as_bytes());
    let pk_mint_sha = write(&pk_dir, "pk_mint_v3_compressed.bin", &pk_mint);
    write(&pk_dir, "pk_mint_v3_compressed.sha256", format!("{pk_mint_sha}\n").as_bytes());
    let pk_mint_unc_sha = hex32(&sha256(&pk_mint_unc));
    println!(
        "vk_mint_v3 {} B sha256={vk_mint_sha}\npvk_mint_v3 {} B sha256={pvk_mint_sha}\npk_mint_v3 compressed {} B sha256={pk_mint_sha}\npk_mint_v3 uncompressed {} B sha256={pk_mint_unc_sha}",
        vk_mint_bytes.len(),
        pvk_mint_bytes.len(),
        pk_mint.len(),
        pk_mint_unc.len()
    );

    let mut neg_files: Vec<(String, String)> = Vec::new();
    let verifier = shielded_v3_verifier(&setup.vk);
    let mint_verifier = shielded_v3_verifier(&mint_setup.vk);

    // =============================== v3 fixtures ==================================
    // (1) LEC z→z TRANSFER
    let lec_actions = fixture_v3_zz_actions();
    let lec_circuit = ShieldedActionCircuitV3::<2>::new(
        domain,
        lec_actions.to_vec(),
        Fr::zero(),
        Fr::zero(),
        ExtWitnessV3::new(ext_data_hash_transfer_v3()),
        Fr::zero(),
    );
    let lec_fx = prove_fixture(&setup.pk, &setup.vk, lec_circuit.clone(), 0x5EED_0301);
    let lec_proof = serialize_proof(&lec_fx.proof);
    let lec_inputs = public_inputs_to_bytes(&lec_fx.inputs);
    write(&dir, "proof2_v3_zz.bin", &lec_proof);
    write(&dir, "inputs2_v3_zz.bin", &lec_inputs);
    let lecs3_zz = encode_lecs3(0, &lec_proof, &lec_fx.inputs, &[0u8; 32], 0).expect("encode zz");
    let parsed_zz = parse_lecs3(&lecs3_zz).expect("parse zz");
    assert_eq!(check_lecs3_policy(&parsed_zz).expect("zz policy"), Lecs3Kind::Transfer);
    assert_eq!(lecs3_zz.len(), 420);
    write(&dir, "lecs3_k2_transfer_lec.bin", &lecs3_zz);
    let lecw3_zz = encode_lecw3_k2(0, 0, &[0u8; 32], &lec_actions);
    assert_eq!(lecw3_zz.len(), 2795);
    write(&dir, "lecw3_k2_transfer_lec.hex", hex::encode(&lecw3_zz).as_bytes());
    println!(
        "v3 LEC z→z: constraints={} witness={} instance={} setup={:.1} ms prove={:.1} ms verify={:.1} ms",
        lec_fx.n_constraints, lec_fx.n_witness, lec_fx.n_instance, setup_ms, lec_fx.prove_ms, lec_fx.verify_ms
    );

    // (2) token z→z TRANSFER
    let token_actions = fixture_v3_token_zz_actions();
    let token_circuit = ShieldedActionCircuitV3::<2>::new(
        domain,
        token_actions.to_vec(),
        Fr::zero(),
        Fr::zero(),
        ExtWitnessV3::new(ext_data_hash_transfer_v3()),
        fixture_sample_asset_tag(),
    );
    let token_fx = prove_fixture(&setup.pk, &setup.vk, token_circuit.clone(), 0x5EED_0302);
    let token_proof = serialize_proof(&token_fx.proof);
    write(&dir, "proof2_v3_token_zz.bin", &token_proof);
    write(&dir, "inputs2_v3_token_zz.bin", &public_inputs_to_bytes(&token_fx.inputs));
    let lecs3_token = encode_lecs3(0, &token_proof, &token_fx.inputs, &[0u8; 32], 0)
        .expect("encode token zz");
    let parsed_token = parse_lecs3(&lecs3_token).expect("parse token zz");
    assert_eq!(check_lecs3_policy(&parsed_token).expect("token zz policy"), Lecs3Kind::Transfer);
    write(&dir, "lecs3_k2_transfer_token.bin", &lecs3_token);
    let lecw3_token = encode_lecw3_k2(0, 0, &[0u8; 32], &token_actions);
    write(&dir, "lecw3_k2_transfer_token.hex", hex::encode(&lecw3_token).as_bytes());
    println!("v3 token z→z: prove={:.1} ms verify={:.1} ms", token_fx.prove_ms, token_fx.verify_ms);

    // (3) BURN sample token 2.5 LEC
    let burn_actions = fixture_v3_burn_actions();
    let burn_ext = ext_data_hash_burn_v3(&fixture_sample_asset_id(), 250_000_000, 0);
    let burn_circuit = ShieldedActionCircuitV3::<2>::new(
        domain,
        burn_actions.to_vec(),
        fixture_sample_asset_tag(),
        Fr::from(250_000_000u64),
        ExtWitnessV3::new(burn_ext),
        fixture_sample_asset_tag(),
    );
    let burn_fx = prove_fixture(&setup.pk, &setup.vk, burn_circuit.clone(), 0x5EED_0303);
    let burn_proof = serialize_proof(&burn_fx.proof);
    write(&dir, "proof2_v3_burn.bin", &burn_proof);
    write(&dir, "inputs2_v3_burn.bin", &public_inputs_to_bytes(&burn_fx.inputs));
    let lecs3_burn = encode_lecs3(0, &burn_proof, &burn_fx.inputs, &fixture_sample_asset_id(), 0)
        .expect("encode burn");
    let parsed_burn = parse_lecs3(&lecs3_burn).expect("parse burn");
    assert_eq!(check_lecs3_policy(&parsed_burn).expect("burn policy"), Lecs3Kind::Burn);
    write(&dir, "lecs3_k2_burn_sample.bin", &lecs3_burn);
    let lecw3_burn = encode_lecw3_k2(250_000_000, 0, &fixture_sample_asset_id(), &burn_actions);
    write(&dir, "lecw3_k2_burn_sample.hex", hex::encode(&lecw3_burn).as_bytes());
    println!("v3 BURN: prove={:.1} ms verify={:.1} ms", burn_fx.prove_ms, burn_fx.verify_ms);

    // (4) FEE_BURN 5 LEC (feeExt binding)
    let fee_actions = fixture_v3_fee_burn_actions();
    let fee_circuit = ShieldedActionCircuitV3::<2>::new(
        domain,
        fee_actions.to_vec(),
        Fr::zero(),
        Fr::from(FEE_BURN_LEM),
        ExtWitnessV3::new(fixture_fee_ext()),
        Fr::zero(),
    );
    let fee_fx = prove_fixture(&setup.pk, &setup.vk, fee_circuit.clone(), 0x5EED_0304);
    let fee_proof = serialize_proof(&fee_fx.proof);
    write(&dir, "proof2_v3_fee_burn.bin", &fee_proof);
    write(&dir, "inputs2_v3_fee_burn.bin", &public_inputs_to_bytes(&fee_fx.inputs));
    let lecs3_fee = encode_lecs3(0, &fee_proof, &fee_fx.inputs, &[0u8; 32], 0)
        .expect("encode fee burn");
    let parsed_fee = parse_lecs3(&lecs3_fee).expect("parse fee burn");
    assert_eq!(classify_lecs3(&parsed_fee).expect("fee classify"), Lecs3Kind::FeeBurnShape);
    assert_eq!(
        check_lecs3_policy(&parsed_fee).expect_err("standalone fee must reject").kind,
        "FEE_BURN_REQUIRES_CREATE"
    );
    check_lecs3_fee_burn_policy(
        &parsed_fee,
        &fixture_create_digest(),
        &fixture_sample_asset_id(),
        &fixture_icon_sha256(),
    )
    .expect("fee burn policy inside create");
    write(&dir, "lecs3_k2_fee_burn.bin", &lecs3_fee);
    let lecw3f_fee = encode_lecw3_fee_k2(
        0,
        &fixture_create_digest(),
        &fixture_sample_asset_id(),
        &fixture_icon_sha256(),
        &fee_actions,
    );
    assert_eq!(lecw3f_fee.len(), 2859);
    write(&dir, "lecw3f_k2_fee_burn.hex", hex::encode(&lecw3f_fee).as_bytes());
    println!("v3 FEE_BURN: prove={:.1} ms verify={:.1} ms", fee_fx.prove_ms, fee_fx.verify_ms);

    // (5) legacy v1 note spend → v3 outputs
    let legacy_actions = fixture_v3_legacy_spend_actions();
    let legacy_circuit = ShieldedActionCircuitV3::<2>::new(
        domain,
        legacy_actions.to_vec(),
        Fr::zero(),
        Fr::zero(),
        ExtWitnessV3::new(ext_data_hash_transfer_v3()),
        Fr::zero(),
    );
    let legacy_fx = prove_fixture(&setup.pk, &setup.vk, legacy_circuit.clone(), 0x5EED_0305);
    let legacy_proof = serialize_proof(&legacy_fx.proof);
    write(&dir, "proof2_v3_legacy_spend.bin", &legacy_proof);
    write(&dir, "inputs2_v3_legacy_spend.bin", &public_inputs_to_bytes(&legacy_fx.inputs));
    let lecs3_legacy = encode_lecs3(0, &legacy_proof, &legacy_fx.inputs, &[0u8; 32], 0)
        .expect("encode legacy");
    write(&dir, "lecs3_k2_transfer_legacy.bin", &lecs3_legacy);
    let lecw3_legacy = encode_lecw3_k2(0, 0, &[0u8; 32], &legacy_actions);
    write(&dir, "lecw3_k2_transfer_legacy.hex", hex::encode(&lecw3_legacy).as_bytes());
    println!("v3 legacy spend: prove={:.1} ms verify={:.1} ms", legacy_fx.prove_ms, legacy_fx.verify_ms);

    // =============================== Mint fixtures ================================
    // (6) faucet voucher mint (LEC 10 LEC)
    let faucet_circuit = MintNoteCircuit::new(
        mint_domain,
        Fr::zero(),
        Fr::from(SHIELDED_FAUCET_DRIP_LEM),
        fixture_mint_ext(),
        Fr::zero(),
        fixture_mint_outputs_lec(),
    );
    let faucet_fx = prove_mint_fixture(&mint_setup.pk, &mint_setup.vk, faucet_circuit.clone(), 0x5EED_0311);
    let faucet_proof = serialize_proof(&faucet_fx.proof);
    write(&dir, "proof_mint_v3_faucet.bin", &faucet_proof);
    write(&dir, "inputs_mint_v3_faucet.bin", &public_inputs_to_bytes(&faucet_fx.inputs));
    let lecm3 = encode_lecm3(
        &faucet_proof,
        &faucet_fx.inputs,
        FIXTURE_VOUCHER_NONCE,
        FIXTURE_VOUCHER_EXPIRY,
        &fixture_faucet_pk(),
        &fixture_voucher_sig(),
    )
    .expect("encode lecm3");
    assert_eq!(lecm3.len(), 388);
    let parsed_lecm3 = parse_lecm3(&lecm3).expect("parse lecm3");
    check_lecm3_faucet_policy(&parsed_lecm3, &fixture_genesis_hash()).expect("faucet policy");
    write(&dir, "lecm3_faucet.bin", &lecm3);
    let lemw3_faucet = encode_lemw3(
        SHIELDED_FAUCET_DRIP_LEM,
        &[0u8; 32],
        &fixture_genesis_hash(),
        &fixture_voucher_digest(),
        FIXTURE_VOUCHER_NONCE,
        FIXTURE_VOUCHER_EXPIRY,
        &fixture_faucet_pk(),
        &fixture_voucher_sig(),
        &fixture_mint_outputs_lec(),
    );
    assert_eq!(lemw3_faucet.len(), 368);
    write(&dir, "lemw3_faucet.hex", hex::encode(&lemw3_faucet).as_bytes());
    println!(
        "mint faucet: constraints={} witness={} instance={} setup={:.1} ms prove={:.1} ms verify={:.1} ms",
        faucet_fx.n_constraints, faucet_fx.n_witness, faucet_fx.n_instance, setup_mint_ms, faucet_fx.prove_ms, faucet_fx.verify_ms
    );

    // (7) token initial-supply mint (sample token, 1,000 units)
    let token_mint_circuit = MintNoteCircuit::new(
        mint_domain,
        fixture_sample_asset_tag(),
        Fr::from(1_000u64),
        fixture_mint_token_ext(),
        fixture_sample_asset_tag(),
        fixture_mint_outputs_token(),
    );
    let token_mint_fx = prove_mint_fixture(&mint_setup.pk, &mint_setup.vk, token_mint_circuit.clone(), 0x5EED_0312);
    let token_mint_proof = serialize_proof(&token_mint_fx.proof);
    write(&dir, "proof_mint_v3_token.bin", &token_mint_proof);
    write(&dir, "inputs_mint_v3_token.bin", &public_inputs_to_bytes(&token_mint_fx.inputs));
    let lemw3_token = encode_lemw3(
        1_000,
        &fixture_sample_asset_id(),
        &fixture_genesis_hash(),
        &fixture_create_digest(),
        0,
        0,
        &[0u8; 32],
        &[0u8; 64],
        &fixture_mint_outputs_token(),
    );
    write(&dir, "lemw3_token.hex", hex::encode(&lemw3_token).as_bytes());
    println!(
        "mint token: prove={:.1} ms verify={:.1} ms",
        token_mint_fx.prove_ms, token_mint_fx.verify_ms
    );

    // =============================== negative samples =============================
    // ext +1 as a public input on the valid LEC z→z proof
    {
        let mut t = lec_fx.inputs.clone();
        let last = t.len() - 1;
        t[last] += Fr::one();
        assert!(!verifier.verify(&lec_fx.proof, &t).expect("verify"));
        neg_files.push((
            "bad_inputs2_v3_ext_plus1.bin".into(),
            write(&dir, "bad_inputs2_v3_ext_plus1.bin", &public_inputs_to_bytes(&t)),
        ));
    }
    // pool_out +1 (sum gate / bind)
    {
        let mut t = lec_fx.inputs.clone();
        t[8] += Fr::one();
        assert!(!verifier.verify(&lec_fx.proof, &t).expect("verify"));
        neg_files.push((
            "bad_inputs2_v3_pool_out_plus1.bin".into(),
            write(&dir, "bad_inputs2_v3_pool_out_plus1.bin", &public_inputs_to_bytes(&t)),
        ));
    }
    // boundary_asset_tag +1 on the burn proof
    {
        let mut t = burn_fx.inputs.clone();
        t[7] += Fr::one();
        assert!(!verifier.verify(&burn_fx.proof, &t).expect("verify"));
        neg_files.push((
            "bad_inputs2_v3_burn_boundary_plus1.bin".into(),
            write(&dir, "bad_inputs2_v3_burn_boundary_plus1.bin", &public_inputs_to_bytes(&t)),
        ));
    }
    // cm_out flip on LEC z→z
    {
        let mut t = lec_fx.inputs.clone();
        t[3] += Fr::one();
        assert!(!verifier.verify(&lec_fx.proof, &t).expect("verify"));
        neg_files.push((
            "bad_inputs2_v3_cm_out_plus1.bin".into(),
            write(&dir, "bad_inputs2_v3_cm_out_plus1.bin", &public_inputs_to_bytes(&t)),
        ));
    }
    // token proof against LEC z→z inputs (cross-asset isolation)
    {
        assert!(!verifier.verify(&token_fx.proof, &lec_fx.inputs).expect("verify"));
        neg_files.push((
            "bad_proof2_v3_token_against_lec_inputs.bin".into(),
            write(&dir, "bad_proof2_v3_token_against_lec_inputs.bin", &token_proof),
        ));
    }
    // legacy proof against non-legacy inputs
    {
        assert!(!verifier.verify(&legacy_fx.proof, &lec_fx.inputs).expect("verify"));
        neg_files.push((
            "bad_proof2_v3_legacy_against_v3_inputs.bin".into(),
            write(&dir, "bad_proof2_v3_legacy_against_v3_inputs.bin", &legacy_proof),
        ));
    }
    // proof bit flips / negated C / truncated / trailing
    {
        let mut bad = lec_proof.clone();
        bad[0] ^= 0xFF;
        if let Some(p) = deserialize_proof(&bad) {
            assert!(!verifier.verify(&p, &lec_fx.inputs).expect("verify"));
        }
        neg_files.push((
            "bad_proof2_v3_bitflip.bin".into(),
            write(&dir, "bad_proof2_v3_bitflip.bin", &bad),
        ));
        let mut neg_c = lec_fx.proof.clone();
        let c_proj: G1Projective = neg_c.c.into_group();
        neg_c.c = (-c_proj).into_affine();
        let mut nb = Vec::new();
        neg_c.serialize_compressed(&mut nb).expect("serialize neg c");
        let dec = deserialize_proof(&nb).expect("neg c canonical");
        assert!(!verifier.verify(&dec, &lec_fx.inputs).expect("verify"));
        neg_files.push((
            "bad_proof2_v3_neg_c.bin".into(),
            write(&dir, "bad_proof2_v3_neg_c.bin", &nb),
        ));
        neg_files.push((
            "bad_proof2_v3_truncated.bin".into(),
            write(&dir, "bad_proof2_v3_truncated.bin", &lec_proof[..127]),
        ));
        let mut trailing = lec_proof.clone();
        trailing.push(0);
        neg_files.push((
            "bad_proof2_v3_trailing_byte.bin".into(),
            write(&dir, "bad_proof2_v3_trailing_byte.bin", &trailing),
        ));
    }
    // LECS3 wire negatives
    {
        let mut bad = lecs3_zz.clone();
        bad[16] ^= 0x01;
        let p = parse_lecs3(&bad).expect("still parses");
        check_lecs3_policy(&p).expect("policy ok");
        assert!(!verify_bundle_v3(
            &setup.vk,
            &deserialize_proof(&p.proof).expect("proof"),
            &p.public_inputs
        )
        .expect("verify"));
        neg_files.push((
            "bad_lecs3_k2_transfer_proof_bitflip.bin".into(),
            write(&dir, "bad_lecs3_k2_transfer_proof_bitflip.bin", &bad),
        ));
        let mut bad_ext = lecs3_burn.clone();
        bad_ext[384] ^= 0x01;
        let p = parse_lecs3(&bad_ext).expect("still parses");
        let err = check_lecs3_policy(&p).expect_err("ext flip must fail policy");
        assert_eq!(err.kind, "EXT_DATA_MISMATCH");
        neg_files.push((
            "bad_lecs3_k2_burn_ext_flip.bin".into(),
            write(&dir, "bad_lecs3_k2_burn_ext_flip.bin", &bad_ext),
        ));
    }
    // Mint negatives: token proof against faucet inputs; asset +1 public input
    {
        assert!(!mint_verifier.verify(&token_mint_fx.proof, &faucet_fx.inputs).expect("verify"));
        neg_files.push((
            "bad_proof_mint_v3_token_against_faucet_inputs.bin".into(),
            write(
                &dir,
                "bad_proof_mint_v3_token_against_faucet_inputs.bin",
                &token_mint_proof,
            ),
        ));
        let mut t = faucet_fx.inputs.clone();
        t[1] = fixture_sample_asset_tag();
        assert!(!mint_verifier.verify(&faucet_fx.proof, &t).expect("verify"));
        neg_files.push((
            "bad_inputs_mint_v3_asset_flip.bin".into(),
            write(&dir, "bad_inputs_mint_v3_asset_flip.bin", &public_inputs_to_bytes(&t)),
        ));
        let mut t = faucet_fx.inputs.clone();
        t[2] += Fr::one();
        assert!(!mint_verifier.verify(&faucet_fx.proof, &t).expect("verify"));
        neg_files.push((
            "bad_inputs_mint_v3_pool_in_plus1.bin".into(),
            write(&dir, "bad_inputs_mint_v3_pool_in_plus1.bin", &public_inputs_to_bytes(&t)),
        ));
    }

    // =============================== manifest_v3.json =============================
    let mut m = String::new();
    m.push_str("{\n");
    m.push_str("  \"schema\": \"lec-groth16-shielded-v3-fixtures-v1\",\n");
    m.push_str(&format!("  \"setup_label\": \"{}\",\n", DEV_SETUP_BANNER));
    m.push_str("  \"mapping_note\": \"Phase 14B scope: ShieldedActionCircuitV3<2> + MintNoteCircuit (LECS3/LECM3). Intent/swap/LP settle circuits (blueprint §5) are deferred to the next wave.\",\n");
    m.push_str("  \"v3\": {\n");
    m.push_str("    \"circuit\": \"ShieldedActionCircuitV3\",\n");
    m.push_str("    \"circuit_version\": 3,\n");
    m.push_str("    \"chain_id\": 84,\n");
    m.push_str(&format!("    \"domain_id_decimal\": \"{}\",\n", domain.into_bigint()));
    m.push_str(&format!("    \"domain_id_le_hex\": \"{}\",\n", le_hex(&domain)));
    m.push_str("    \"tag_cm_v3\": 17,\n    \"tag_asset_v3\": 18,\n    \"tag_lp_v3\": 19,\n    \"tag_pos_v3\": 20,\n");
    m.push_str("    \"ext_data_domain\": \"LEC_EXT_DATA_V3\",\n    \"ext_data_hash_bits\": 253,\n");
    m.push_str("    \"public_inputs_layout\": {\"header\": [\"domain_id\"], \"per_action\": [\"anchor\", \"nf\", \"cm_out\"], \"trailer\": [\"boundary_asset_tag\", \"pool_out\", \"ext_data_hash\"], \"count\": \"3K+4 (K=2 -> 10)\"},\n");
    m.push_str("    \"vk_file\": \"vk2_v3.bin\",\n");
    m.push_str(&format!("    \"vk_bytes\": {},\n    \"vk_sha256\": \"{vk_sha}\",\n", vk_bytes.len()));
    m.push_str("    \"pvk_file\": \"pvk2_v3.bin\",\n");
    m.push_str(&format!("    \"pvk_bytes\": {},\n    \"pvk_sha256\": \"{pvk_sha}\",\n", pvk_bytes.len()));
    m.push_str("    \"pk_file\": \"pk2_v3_compressed.bin\",\n");
    m.push_str(&format!("    \"pk_compressed_bytes\": {},\n    \"pk_compressed_sha256\": \"{pk_sha}\",\n", pk.len()));
    m.push_str(&format!("    \"pk_uncompressed_bytes\": {},\n    \"pk_uncompressed_sha256\": \"{pk_unc_sha}\",\n", pk_unc.len()));
    m.push_str(&format!("    \"n_public_inputs\": {},\n", lec_fx.inputs.len()));
    m.push_str(&format!("    \"n_constraints\": {},\n", lec_fx.n_constraints));
    m.push_str(&format!("    \"n_witness_variables\": {},\n", lec_fx.n_witness));
    m.push_str(&format!("    \"n_instance_variables\": {},\n", lec_fx.n_instance));
    m.push_str(&format!("    \"setup_time_ms\": {:.2},\n", setup_ms));
    m.push_str(&format!("    \"prove_time_ms\": {:.2},\n", lec_fx.prove_ms));
    m.push_str(&format!("    \"verify_time_ms\": {:.2},\n", lec_fx.verify_ms));
    m.push_str(&format!("    \"setup_seed\": \"0x{:016x}\",\n", DEV_SETUP_SEED_K2_V3));
    m.push_str("    \"fixtures\": {\n");
    m.push_str(&format!(
        "      \"zz_lec\": {{\"proof\": \"proof2_v3_zz.bin\", \"inputs\": \"inputs2_v3_zz.bin\", \"lecs3\": \"lecs3_k2_transfer_lec.bin\", \"lecw3_hex\": \"lecw3_k2_transfer_lec.hex\", \"lecs3_sha256\": \"{}\", \"lecw3_sha256\": \"{}\"}},\n",
        hex32(&sha256(&lecs3_zz)), hex32(&sha256(&lecw3_zz))
    ));
    m.push_str(&format!(
        "      \"zz_token\": {{\"proof\": \"proof2_v3_token_zz.bin\", \"inputs\": \"inputs2_v3_token_zz.bin\", \"lecs3\": \"lecs3_k2_transfer_token.bin\", \"lecw3_hex\": \"lecw3_k2_transfer_token.hex\", \"lecs3_sha256\": \"{}\"}},\n",
        hex32(&sha256(&lecs3_token))
    ));
    m.push_str(&format!(
        "      \"burn_sample\": {{\"proof\": \"proof2_v3_burn.bin\", \"inputs\": \"inputs2_v3_burn.bin\", \"lecs3\": \"lecs3_k2_burn_sample.bin\", \"lecw3_hex\": \"lecw3_k2_burn_sample.hex\", \"lecs3_sha256\": \"{}\"}},\n",
        hex32(&sha256(&lecs3_burn))
    ));
    m.push_str(&format!(
        "      \"fee_burn\": {{\"proof\": \"proof2_v3_fee_burn.bin\", \"inputs\": \"inputs2_v3_fee_burn.bin\", \"lecs3\": \"lecs3_k2_fee_burn.bin\", \"lecw3f_hex\": \"lecw3f_k2_fee_burn.hex\", \"lecs3_sha256\": \"{}\"}},\n",
        hex32(&sha256(&lecs3_fee))
    ));
    m.push_str(&format!(
        "      \"legacy_spend\": {{\"proof\": \"proof2_v3_legacy_spend.bin\", \"inputs\": \"inputs2_v3_legacy_spend.bin\", \"lecs3\": \"lecs3_k2_transfer_legacy.bin\", \"lecw3_hex\": \"lecw3_k2_transfer_legacy.hex\", \"lecs3_sha256\": \"{}\"}}\n",
        hex32(&sha256(&lecs3_legacy))
    ));
    m.push_str("    },\n");
    m.push_str("    \"golden_vectors\": {\n");
    m.push_str(&format!("      \"owner_pk_7_le_hex\": \"{}\",\n", GOLDEN_OWNER_PK_HEX));
    m.push_str(&format!("      \"legacy_cm_le_hex\": \"{}\",\n", GOLDEN_LEGACY_CM_LE_HEX));
    m.push_str(&format!("      \"v3_cm_lec_le_hex\": \"{}\",\n", GOLDEN_V3_CM_LEC_LE_HEX));
    m.push_str(&format!("      \"sample_ot_pk_fr_le_hex\": \"{}\",\n", GOLDEN_SAMPLE_OT_PK_FR_LE_HEX));
    m.push_str(&format!("      \"sample_salt_fr_le_hex\": \"{}\",\n", GOLDEN_SAMPLE_SALT_FR_LE_HEX));
    m.push_str(&format!("      \"sample_meta_fr_le_hex\": \"{}\",\n", GOLDEN_SAMPLE_META_FR_LE_HEX));
    m.push_str(&format!("      \"sample_asset_tag_le_hex\": \"{}\",\n", GOLDEN_SAMPLE_ASSET_TAG_LE_HEX));
    m.push_str(&format!("      \"v3_cm_token_le_hex\": \"{}\",\n", GOLDEN_V3_CM_TOKEN_LE_HEX));
    m.push_str(&format!("      \"nf_7_5_2_le_hex\": \"{}\",\n", GOLDEN_NF_7_5_2_LE_HEX));
    m.push_str(&format!("      \"ext_transfer_le_hex\": \"{}\",\n", GOLDEN_EXT_TRANSFER_LE_HEX));
    m.push_str(&format!("      \"ext_fee_burn_sample_le_hex\": \"{}\",\n", GOLDEN_EXT_FEE_BURN_SAMPLE_LE_HEX));
    m.push_str(&format!("      \"ext_burn_sample_le_hex\": \"{}\",\n", GOLDEN_EXT_BURN_SAMPLE_LE_HEX));
    m.push_str(&format!("      \"lp_asset_tag_sample_le_hex\": \"{}\",\n", GOLDEN_LP_ASSET_TAG_SAMPLE_LE_HEX));
    m.push_str(&format!("      \"nf_7_9_3_le_hex\": \"{}\",\n", GOLDEN_NF_7_9_3_LE_HEX));
    m.push_str(&format!("      \"pos_swap_sample_le_hex\": \"{}\",\n", GOLDEN_POS_SWAP_SAMPLE_LE_HEX));
    m.push_str(&format!("      \"pos_add_liq_sample_le_hex\": \"{}\"\n", GOLDEN_POS_ADD_LIQ_SAMPLE_LE_HEX));
    m.push_str("    }\n");
    m.push_str("  },\n");
    m.push_str("  \"mint\": {\n");
    m.push_str("    \"circuit\": \"MintNoteCircuit\",\n");
    m.push_str("    \"circuit_version\": 4,\n");
    m.push_str(&format!("    \"domain_id_decimal\": \"{}\",\n", mint_domain.into_bigint()));
    m.push_str(&format!("    \"domain_id_le_hex\": \"{}\",\n", le_hex(&mint_domain)));
    m.push_str("    \"public_inputs_layout\": [\"domain_id\", \"boundary_asset_tag\", \"pool_in\", \"ext_data_hash\", \"cm_out_0\", \"cm_out_1\"],\n");
    m.push_str("    \"vk_file\": \"vk_mint_v3.bin\",\n");
    m.push_str(&format!("    \"vk_bytes\": {},\n    \"vk_sha256\": \"{vk_mint_sha}\",\n", vk_mint_bytes.len()));
    m.push_str("    \"pvk_file\": \"pvk_mint_v3.bin\",\n");
    m.push_str(&format!("    \"pvk_bytes\": {},\n    \"pvk_sha256\": \"{pvk_mint_sha}\",\n", pvk_mint_bytes.len()));
    m.push_str("    \"pk_file\": \"pk_mint_v3_compressed.bin\",\n");
    m.push_str(&format!("    \"pk_compressed_bytes\": {},\n    \"pk_compressed_sha256\": \"{pk_mint_sha}\",\n", pk_mint.len()));
    m.push_str(&format!("    \"pk_uncompressed_bytes\": {},\n    \"pk_uncompressed_sha256\": \"{pk_mint_unc_sha}\",\n", pk_mint_unc.len()));
    m.push_str(&format!("    \"n_public_inputs\": {},\n", faucet_fx.inputs.len()));
    m.push_str(&format!("    \"n_constraints\": {},\n", faucet_fx.n_constraints));
    m.push_str(&format!("    \"n_witness_variables\": {},\n", faucet_fx.n_witness));
    m.push_str(&format!("    \"n_instance_variables\": {},\n", faucet_fx.n_instance));
    m.push_str(&format!("    \"setup_time_ms\": {:.2},\n", setup_mint_ms));
    m.push_str(&format!("    \"prove_time_ms\": {:.2},\n", faucet_fx.prove_ms));
    m.push_str(&format!("    \"verify_time_ms\": {:.2},\n", faucet_fx.verify_ms));
    m.push_str(&format!("    \"setup_seed\": \"0x{:016x}\",\n", DEV_SETUP_SEED_MINT_V3));
    m.push_str(&format!(
        "    \"faucet_fixture\": {{\"proof\": \"proof_mint_v3_faucet.bin\", \"inputs\": \"inputs_mint_v3_faucet.bin\", \"lecm3\": \"lecm3_faucet.bin\", \"lemw3_hex\": \"lemw3_faucet.hex\", \"lecm3_sha256\": \"{}\", \"lemw3_sha256\": \"{}\"}},\n",
        hex32(&sha256(&lecm3)), hex32(&sha256(&lemw3_faucet))
    ));
    m.push_str(&format!(
        "    \"token_fixture\": {{\"proof\": \"proof_mint_v3_token.bin\", \"inputs\": \"inputs_mint_v3_token.bin\", \"lemw3_hex\": \"lemw3_token.hex\", \"lemw3_sha256\": \"{}\"}},\n",
        hex32(&sha256(&lemw3_token))
    ));
    m.push_str("    \"lecs3_k2_bytes\": 420, \"lecw3_k2_bytes\": 2795, \"lecw3f_k2_bytes\": 2859, \"lecm3_bytes\": 388, \"lemw3_bytes\": 368,\n");
    m.push_str(&format!("    \"fixture_genesis_hash\": \"{}\",\n", FIXTURE_GENESIS_HASH_HEX));
    m.push_str(&format!("    \"fixture_voucher_digest_hex\": \"{}\",\n", hex32(&fixture_voucher_digest())));
    m.push_str(&format!("    \"fixture_mint_ext_le_hex\": \"{}\",\n", le_hex(&fixture_mint_ext())));
    m.push_str(&format!("    \"fixture_fee_ext_le_hex\": \"{}\",\n", le_hex(&fixture_fee_ext())));
    m.push_str(&format!("    \"fixture_voucher_sign_message_hex\": \"{}\"\n", hex32(&voucher_sign_message_v3(&fixture_voucher_digest()))));
    m.push_str("  },\n");
    m.push_str("  \"negative_samples\": {\n");
    for (i, (name, sha)) in neg_files.iter().enumerate() {
        let comma = if i + 1 == neg_files.len() { "" } else { "," };
        m.push_str(&format!("    \"{}\": {{\"sha256\": \"{}\"}}{}\n", name, sha, comma));
    }
    m.push_str("  }\n}\n");
    let manifest_sha = write(&dir, "manifest_v3.json", m.as_bytes());
    println!("manifest_v3.json sha256={manifest_sha}");
    println!("wrote v3 fixtures to {}", dir.display());
    println!("vk2_v3_sha256      = {vk_sha}");
    println!("vk_mint_v3_sha256  = {vk_mint_sha}");
    println!("pk2_v3_sha256      = {pk_sha}");
    println!("pk_mint_v3_sha256  = {pk_mint_sha}");
}
