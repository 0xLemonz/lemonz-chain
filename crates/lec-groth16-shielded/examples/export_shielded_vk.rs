//! **Phase 8B Wave 1 fixture exporter** — writes the real shielded BN254 Groth16
//! testnet artifacts for `lec-groth16-gate` (Wave 2) into `crates/lec-groth16-shielded/fixtures/`:
//!
//! * `vk2_shielded.bin` / `vk2_shielded.sha256` / `pvk2_shielded.bin` / `pvk2_shielded.sha256`
//! * `vk8_shielded.bin` / `vk8_shielded.sha256` / `pvk8_shielded.bin` / `pvk8_shielded.sha256`
//! * `proof2_shielded.bin`, `inputs2_shielded.bin` (9 × 32 B) — real valid K=2 proof
//! * `proof8_shielded.bin`, `inputs8_shielded.bin` (33 × 32 B) — real valid K=8 proof
//! * adversarial samples: `bad_inputs2_*.bin`, `bad_proof2_*.bin`
//! * `manifest.json` — pins, sizes, constraint counts, measured prove/verify latency
//! * `poseidon1_bn254.json`, `empty_roots_bn254.json`, `empty_roots_bn254.rs`
//!
//! Usage:
//! ```sh
//! cargo run -p lec-groth16-shielded --release --offline --example export_shielded_vk -- [out_dir]
//! ```
//!
//! ⚠️ **single-party testnet setup (NOT mainnet MPC ceremony)** — deterministic public
//! seed; testnet/dev fixtures only.

use ark_bn254::{Fr, G1Projective};
use ark_ec::{AffineRepr, CurveGroup};
use ark_ff::One;
use ark_serialize::CanonicalSerialize;
use lec_groth16_shielded::*;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;

const UNIT: u64 = 100_000_000; // LEM_PER_LEC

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

struct ProofFixture {
    vk: Vec<u8>,
    vk_sha: String,
    pvk: Vec<u8>,
    pvk_sha: String,
    vk_bytes_len: usize,
    pvk_bytes_len: usize,
    proof: Vec<u8>,
    inputs: Vec<u8>,
    n_inputs: usize,
    n_constraints: usize,
    n_witness: usize,
    n_instance: usize,
    setup_time_ms: f64,
    prove_time_ms: f64,
    verify_time_ms: f64,
    n_proof_bytes: usize,
}

fn build_fixture<const K: usize>(
    seed: u64,
    prove_seed: u64,
    build_circuit: impl Fn() -> ShieldedActionCircuit<K>,
) -> (DevSetup, ShieldedActionCircuit<K>, ProofFixture) {
    let t_setup = Instant::now();
    let setup = dev_setup::<K>(seed, testnet_domain_id()).expect("dev_setup");
    let setup_time = t_setup.elapsed();

    let circuit = build_circuit();
    let inputs = circuit.public_inputs();
    let (stats, satisfied) = circuit_stats(&circuit).expect("stats");
    assert!(satisfied, "fixture circuit must be satisfiable");

    let t_prove = Instant::now();
    let proof = prove_bundle_seeded(&setup.pk, &circuit, prove_seed).expect("prove");
    let prove_time = t_prove.elapsed();

    let verifier = ShieldedVerifier::from_vk(&setup.vk);
    let t_ver = Instant::now();
    let ok = verifier.verify(&proof, &inputs).expect("verify");
    let verify_time = t_ver.elapsed();
    assert!(ok, "fixture proof must verify");

    let vk = serialize_vk(&setup.vk);
    let pvk = serialize_pvk(&setup.pvk);
    let proof_bytes = serialize_proof(&proof);
    let in_bytes = public_inputs_to_bytes(&inputs);
    assert_eq!(in_bytes.len(), public_inputs_len(K) * 32);
    assert_eq!(proof_bytes.len(), 128);

    let fx = ProofFixture {
        vk_sha: hex32(&sha256(&vk)),
        pvk_sha: hex32(&sha256(&pvk)),
        vk_bytes_len: vk.len(),
        pvk_bytes_len: pvk.len(),
        vk,
        pvk,
        proof: proof_bytes.clone(),
        inputs: in_bytes,
        n_inputs: inputs.len(),
        n_constraints: stats.constraints,
        n_witness: stats.witness_variables,
        n_instance: stats.instance_variables,
        setup_time_ms: setup_time.as_secs_f64() * 1e3,
        prove_time_ms: prove_time.as_secs_f64() * 1e3,
        verify_time_ms: verify_time.as_secs_f64() * 1e3,
        n_proof_bytes: proof_bytes.len(),
    };
    (setup, circuit, fx)
}

fn main() {
    let out = std::env::args()
        .nth(1)
        .unwrap_or_else(|| format!("{}/fixtures", env!("CARGO_MANIFEST_DIR")));
    let dir = PathBuf::from(out);
    fs::create_dir_all(&dir).expect("create fixtures dir");

    println!("=== lec-groth16-shielded export_shielded_vk ===");
    println!("setup: {}", DEV_SETUP_BANNER);
    println!("out_dir: {}", dir.display());

    // ---- Poseidon params + canonical EMPTY_ROOTS_BN254 vector -----------------------
    let poseidon_json = params_json();
    let poseidon_sha = write(&dir, "poseidon1_bn254.json", poseidon_json.as_bytes());
    let roots_json = empty_roots_json();
    let roots_json_sha = write(&dir, "empty_roots_bn254.json", roots_json.as_bytes());
    let roots_rs = empty_roots_rust();
    let roots_rs_sha = write(&dir, "empty_roots_bn254.rs", roots_rs.as_bytes());
    println!(
        "poseidon1-bn254 params_sha256={} mds_sha256={}",
        hex32(&params_sha256()),
        hex32(&mds_sha256())
    );
    println!(
        "EMPTY_ROOTS_BN254[32] root={} vector_sha256={}",
        le_hex(&empty_merkle_root()),
        hex32(&empty_roots_sha256())
    );

    let domain = testnet_domain_id();
    println!(
        "domain_id = domain_id(chain_id=0x{:x}, circuit_version={}) = {} (le_hex {})",
        LEC_TESTNET_CHAIN_ID,
        SHIELDED_CIRCUIT_VERSION,
        domain,
        le_hex(&domain)
    );

    // ---- K = 2 fixture: spend 10 LEC → 6.5 LEC (+3.5) + dummy 3.5 LEC (−3.5), fee 0 ----
    let (setup2, circuit2, fx2) =
        build_fixture::<2>(DEV_SETUP_SEED_K2, 0x5EED_0002, build_k2_fixture);
    let vk2_sha = write(&dir, "vk2_shielded.bin", &fx2.vk);
    assert_eq!(vk2_sha, fx2.vk_sha);
    write(
        &dir,
        "vk2_shielded.sha256",
        format!("{}\n", fx2.vk_sha).as_bytes(),
    );
    let pvk2_sha = write(&dir, "pvk2_shielded.bin", &fx2.pvk);
    assert_eq!(pvk2_sha, fx2.pvk_sha);
    write(
        &dir,
        "pvk2_shielded.sha256",
        format!("{}\n", fx2.pvk_sha).as_bytes(),
    );
    write(&dir, "proof2_shielded.bin", &fx2.proof);
    write(&dir, "inputs2_shielded.bin", &fx2.inputs);

    // ---- K = 8 fixture: 7 spends (2 → 1.5 LEC, +0.5 each) + dummy 3.5 LEC, fee 0 -----
    let (setup8, circuit8, fx8) =
        build_fixture::<8>(DEV_SETUP_SEED_K8, 0x5EED_0008, build_k8_fixture);
    let vk8_sha = write(&dir, "vk8_shielded.bin", &fx8.vk);
    assert_eq!(vk8_sha, fx8.vk_sha);
    write(
        &dir,
        "vk8_shielded.sha256",
        format!("{}\n", fx8.vk_sha).as_bytes(),
    );
    let pvk8_sha = write(&dir, "pvk8_shielded.bin", &fx8.pvk);
    assert_eq!(pvk8_sha, fx8.pvk_sha);
    write(
        &dir,
        "pvk8_shielded.sha256",
        format!("{}\n", fx8.pvk_sha).as_bytes(),
    );
    write(&dir, "proof8_shielded.bin", &fx8.proof);
    write(&dir, "inputs8_shielded.bin", &fx8.inputs);

    // ---- Adversarial K=2 fixtures ----------------------------------------------------
    let inputs2 = decode_inputs(&fx2.inputs);
    let verifier2 = ShieldedVerifier::from_vk(&setup2.vk);
    let proof2 = deserialize_proof(&fx2.proof).expect("proof2 decodes");

    let mut bad_input_files: Vec<(String, String)> = Vec::new();
    let names = [
        "bad_inputs2_domain_id_plus1.bin",
        "bad_inputs2_anchor_plus1.bin",
        "bad_inputs2_nf_plus1.bin",
        "bad_inputs2_cm_out_plus1.bin",
        "bad_inputs2_value_balance_plus1.bin",
    ];
    let mut idxs = [0usize, 1, 2, 3, 4]; // action 0's 4 public inputs start at index 1
    for (name, idx) in names.iter().zip(idxs.iter_mut()) {
        let mut t = inputs2.clone();
        t[*idx] += Fr::one();
        assert!(
            !verifier2.verify(&proof2, &t).expect("verify"),
            "{name} must fail verification"
        );
        let sha = write(&dir, name, &public_inputs_to_bytes(&t));
        bad_input_files.push((name.to_string(), sha));
    }

    // Proof for a different valid witness (same VK) → must fail against inputs2.
    let alt_circuit = build_k2_fixture_alt();
    let alt_proof = prove_bundle_seeded(&setup2.pk, &alt_circuit, 0x5EED_00A1).expect("alt prove");
    assert!(!verifier2
        .verify(&alt_proof, &inputs2)
        .expect("verify must return false"));
    let bad_wrong_instance = serialize_proof(&alt_proof);
    let sha_wrong = write(&dir, "bad_proof2_wrong_instance.bin", &bad_wrong_instance);
    bad_input_files.push((
        "bad_proof2_wrong_instance.bin".to_string(),
        sha_wrong.clone(),
    ));

    // Negated C point (canonical encoding, wrong proof).
    let mut neg_c = proof2.clone();
    let c_proj: G1Projective = proof2.c.into_group();
    neg_c.c = (-c_proj).into_affine();
    let mut nb = Vec::new();
    neg_c
        .serialize_compressed(&mut nb)
        .expect("serialize neg c");
    let neg_decoded = deserialize_proof(&nb).expect("neg c canonical");
    assert!(!verifier2
        .verify(&neg_decoded, &inputs2)
        .expect("verify must return false"));
    let sha_negc = write(&dir, "bad_proof2_neg_c.bin", &nb);
    bad_input_files.push(("bad_proof2_neg_c.bin".to_string(), sha_negc));

    // Corrupt encoding (bit-flipped first byte) and truncated proof.
    let mut bad_enc = fx2.proof.clone();
    bad_enc[0] ^= 0xFF;
    let decodes = deserialize_proof(&bad_enc).is_some();
    if let Some(p) = deserialize_proof(&bad_enc) {
        assert!(!verifier2.verify(&p, &inputs2).expect("verify"));
    }
    let sha_badenc = write(&dir, "bad_proof2_bitflip.bin", &bad_enc);
    bad_input_files.push(("bad_proof2_bitflip.bin".to_string(), sha_badenc));
    let sha_trunc = write(&dir, "bad_proof2_truncated.bin", &fx2.proof[..127]);
    bad_input_files.push(("bad_proof2_truncated.bin".to_string(), sha_trunc));
    let mut trailing = fx2.proof.clone();
    trailing.push(0);
    let sha_trailing = write(&dir, "bad_proof2_trailing_byte.bin", &trailing);
    bad_input_files.push(("bad_proof2_trailing_byte.bin".to_string(), sha_trailing));

    // ---- Manifest ----------------------------------------------------------------------
    let mut m = String::new();
    m.push_str("{\n");
    m.push_str("  \"schema\": \"lec-groth16-shielded-fixtures-v1\",\n");
    m.push_str(&format!("  \"setup_label\": \"{}\",\n", DEV_SETUP_BANNER));
    m.push_str("  \"circuit\": \"ShieldedActionCircuit\",\n");
    m.push_str(&format!(
        "  \"circuit_version\": {},\n",
        SHIELDED_CIRCUIT_VERSION
    ));
    m.push_str(&format!("  \"chain_id\": {},\n", LEC_TESTNET_CHAIN_ID));
    m.push_str(&format!("  \"domain_id_decimal\": \"{}\",\n", domain));
    m.push_str(&format!(
        "  \"domain_id_le_hex\": \"{}\",\n",
        le_hex(&domain)
    ));
    m.push_str("  \"public_inputs_layout\": {\n");
    m.push_str("    \"header\": [\"domain_id\"],\n");
    m.push_str("    \"per_action\": [\"anchor\", \"nf\", \"cm_out\", \"value_balance\"],\n");
    m.push_str("    \"count\": \"1 + 4*K (K=2 -> 9, K=8 -> 33)\",\n");
    m.push_str("    \"encoding\": \"canonical BN254 Fr, 32-byte little-endian, must be < q (from_bigint; never from_le_bytes_mod_order)\"\n");
    m.push_str("  },\n");
    m.push_str("  \"value_model\": \"v1 explicit value_balance public input per action; sigma(value_balance) == fee_lem (mod q); no Pedersen cv/binding_sig in v1\",\n");
    m.push_str("  \"poseidon\": {\n");
    m.push_str("    \"params_sha256\": \"");
    m.push_str(&hex32(&params_sha256()));
    m.push_str("\",\n");
    m.push_str("    \"mds_sha256\": \"");
    m.push_str(&hex32(&mds_sha256()));
    m.push_str("\",\n");
    m.push_str("    \"params_file\": \"poseidon1_bn254.json\",\n");
    m.push_str(&format!(
        "    \"params_file_sha256\": \"{}\",\n",
        poseidon_sha
    ));
    m.push_str("    \"tags\": {\"cm\": 1, \"nf\": 2, \"merkle\": 3, \"ivk\": 4, \"imt\": 5},\n");
    m.push_str("    \"hashes\": {\"cm\": \"Poseidon1(Cm,[v,owner_pk_x,rho,rcm])\", \"nf\": \"Poseidon1(Nf,[nk,rho,pos])\", \"merkle_node\": \"Poseidon1(Merkle,[level,left,right])\", \"ivk\": \"Poseidon1(Ivk,[nk,ak_x])\", \"rho_out\": \"nf\"}\n");
    m.push_str("  },\n");
    m.push_str("  \"empty_roots\": {\n");
    m.push_str("    \"file_json\": \"empty_roots_bn254.json\",\n");
    m.push_str(&format!(
        "    \"file_json_sha256\": \"{}\",\n",
        roots_json_sha
    ));
    m.push_str("    \"file_rust\": \"empty_roots_bn254.rs\",\n");
    m.push_str(&format!(
        "    \"file_rust_sha256\": \"{}\",\n",
        roots_rs_sha
    ));
    m.push_str("    \"vector_sha256\": \"");
    m.push_str(&hex32(&empty_roots_sha256()));
    m.push_str("\",\n");
    m.push_str(&format!(
        "    \"root_le_hex\": \"{}\"\n",
        le_hex(&empty_merkle_root())
    ));
    m.push_str("  },\n");

    // K=2 block
    m.push_str("  \"k2\": {\n");
    m.push_str("    \"vk_file\": \"vk2_shielded.bin\",\n");
    m.push_str(&format!("    \"vk_bytes\": {},\n", fx2.vk_bytes_len));
    m.push_str(&format!("    \"vk_sha256\": \"{}\",\n", fx2.vk_sha));
    m.push_str("    \"pvk_file\": \"pvk2_shielded.bin\",\n");
    m.push_str(&format!("    \"pvk_bytes\": {},\n", fx2.pvk_bytes_len));
    m.push_str(&format!("    \"pvk_sha256\": \"{}\",\n", fx2.pvk_sha));
    m.push_str("    \"proof_file\": \"proof2_shielded.bin\",\n");
    m.push_str("    \"inputs_file\": \"inputs2_shielded.bin\",\n");
    m.push_str(&format!("    \"proof_bytes\": {},\n", fx2.n_proof_bytes));
    m.push_str(&format!("    \"n_public_inputs\": {},\n", fx2.n_inputs));
    m.push_str(&format!("    \"n_constraints\": {},\n", fx2.n_constraints));
    m.push_str(&format!(
        "    \"n_witness_variables\": {},\n",
        fx2.n_witness
    ));
    m.push_str(&format!(
        "    \"n_instance_variables\": {},\n",
        fx2.n_instance
    ));
    m.push_str(&format!(
        "    \"setup_time_ms\": {:.2},\n",
        fx2.setup_time_ms
    ));
    m.push_str(&format!(
        "    \"prove_time_ms\": {:.2},\n",
        fx2.prove_time_ms
    ));
    m.push_str(&format!(
        "    \"verify_time_ms\": {:.2},\n",
        fx2.verify_time_ms
    ));
    m.push_str(&format!(
        "    \"setup_seed\": \"0x{:016x}\",\n",
        DEV_SETUP_SEED_K2
    ));
    m.push_str("    \"summary\": \"action0 spend 10 LEC -> 6.5 LEC (value_balance +3.5 LEC); action1 dummy output 3.5 LEC (value_balance -3.5 LEC mod q); sum == fee 0\"\n");
    m.push_str("  },\n");

    // K=8 block
    m.push_str("  \"k8\": {\n");
    m.push_str("    \"vk_file\": \"vk8_shielded.bin\",\n");
    m.push_str(&format!("    \"vk_bytes\": {},\n", fx8.vk_bytes_len));
    m.push_str(&format!("    \"vk_sha256\": \"{}\",\n", fx8.vk_sha));
    m.push_str("    \"pvk_file\": \"pvk8_shielded.bin\",\n");
    m.push_str(&format!("    \"pvk_bytes\": {},\n", fx8.pvk_bytes_len));
    m.push_str(&format!("    \"pvk_sha256\": \"{}\",\n", fx8.pvk_sha));
    m.push_str("    \"proof_file\": \"proof8_shielded.bin\",\n");
    m.push_str("    \"inputs_file\": \"inputs8_shielded.bin\",\n");
    m.push_str(&format!("    \"proof_bytes\": {},\n", fx8.n_proof_bytes));
    m.push_str(&format!("    \"n_public_inputs\": {},\n", fx8.n_inputs));
    m.push_str(&format!("    \"n_constraints\": {},\n", fx8.n_constraints));
    m.push_str(&format!(
        "    \"n_witness_variables\": {},\n",
        fx8.n_witness
    ));
    m.push_str(&format!(
        "    \"n_instance_variables\": {},\n",
        fx8.n_instance
    ));
    m.push_str(&format!(
        "    \"setup_time_ms\": {:.2},\n",
        fx8.setup_time_ms
    ));
    m.push_str(&format!(
        "    \"prove_time_ms\": {:.2},\n",
        fx8.prove_time_ms
    ));
    m.push_str(&format!(
        "    \"verify_time_ms\": {:.2},\n",
        fx8.verify_time_ms
    ));
    m.push_str(&format!(
        "    \"setup_seed\": \"0x{:016x}\",\n",
        DEV_SETUP_SEED_K8
    ));
    m.push_str("    \"summary\": \"7 spends of 2 LEC -> 1.5 LEC (value_balance +0.5 LEC each) + 1 dummy output 3.5 LEC (value_balance -3.5 LEC mod q); sum == fee 0\"\n");
    m.push_str("  },\n");

    m.push_str("  \"negative_samples\": {\n");
    for (i, (name, sha)) in bad_input_files.iter().enumerate() {
        let comma = if i + 1 == bad_input_files.len() {
            ""
        } else {
            ","
        };
        m.push_str(&format!(
            "    \"{}\": {{\"sha256\": \"{}\"}}{}\n",
            name, sha, comma
        ));
    }
    m.push_str("  },\n");
    m.push_str(&format!(
        "  \"bad_proof2_bitflip_decodes_as_valid_point\": {},\n",
        decodes
    ));
    m.push_str("  \"prover_note\": \"Groth16 dev/testnet proving key is NOT exported here (large, never leaves the client). Wave 2/3 browser prover needs a pk artifact or an on-device setup.\"\n");
    m.push_str("}\n");
    write(&dir, "manifest.json", m.as_bytes());

    println!("--- K=2 ---");
    println!(
        "vk2={} B  pvk2={} B  proof2={} B  inputs2={} B  n_inputs={}",
        fx2.vk_bytes_len,
        fx2.pvk_bytes_len,
        fx2.n_proof_bytes,
        fx2.inputs.len(),
        fx2.n_inputs
    );
    println!(
        "constraints={} witness={} instance={}  setup={:.1} ms  prove={:.1} ms  verify={:.1} ms",
        fx2.n_constraints,
        fx2.n_witness,
        fx2.n_instance,
        fx2.setup_time_ms,
        fx2.prove_time_ms,
        fx2.verify_time_ms
    );
    println!("vk2_sha256  = {}", fx2.vk_sha);
    println!("pvk2_sha256 = {}", fx2.pvk_sha);
    println!("--- K=8 ---");
    println!(
        "vk8={} B  pvk8={} B  proof8={} B  inputs8={} B  n_inputs={}",
        fx8.vk_bytes_len,
        fx8.pvk_bytes_len,
        fx8.n_proof_bytes,
        fx8.inputs.len(),
        fx8.n_inputs
    );
    println!(
        "constraints={} witness={} instance={}  setup={:.1} ms  prove={:.1} ms  verify={:.1} ms",
        fx8.n_constraints,
        fx8.n_witness,
        fx8.n_instance,
        fx8.setup_time_ms,
        fx8.prove_time_ms,
        fx8.verify_time_ms
    );
    println!("vk8_sha256  = {}", fx8.vk_sha);
    println!("pvk8_sha256 = {}", fx8.pvk_sha);
    println!("--- inputs2 (9 × 32 B LE) ---");
    for (i, v) in inputs2.iter().enumerate() {
        println!("  [{i}] {}", le_hex(v));
    }
    let n_files = fs::read_dir(&dir).map(|r| r.count()).unwrap_or(0);
    println!("wrote {} fixtures to {}", n_files, dir.display());
    let _ = (&setup2, &setup8, &circuit2, &circuit8);
}

fn decode_inputs(bytes: &[u8]) -> Vec<Fr> {
    public_inputs_from_bytes(bytes).expect("canonical inputs")
}

// --- shared fixture witness construction (mirrors tests/shielded.rs) ----------------

fn note(seed: u64) -> (Fr, Fr, Fr, Fr, Fr, Fr) {
    (
        Fr::from(1000 + seed), // rcm_in
        Fr::from(2000 + seed), // owner_pk_in
        Fr::from(3000 + seed), // nk
        Fr::from(4000 + seed), // rho
        Fr::from(5000 + seed), // rcm_out
        Fr::from(6000 + seed), // owner_pk_out
    )
}

fn spend_witness(value_in: u64, value_out: u64, index: u32, seed: u64) -> ActionWitness {
    let (rcm_in, owner_pk_in, nk, rho, rcm_out, owner_pk_out) = note(seed);
    let cm_in = hash_cm(Fr::from(value_in), owner_pk_in, rho, rcm_in);
    let (anchor, path) = single_leaf_merkle_path(cm_in, index);
    ActionWitness::spend(
        anchor,
        value_in,
        rcm_in,
        owner_pk_in,
        nk,
        rho,
        path,
        index,
        value_out,
        rcm_out,
        owner_pk_out,
    )
}

fn dummy_witness(value_out: u64, seed: u64) -> ActionWitness {
    let (_rcm_in, _pk_in, _nk, _rho, rcm_out, owner_pk_out) = note(seed);
    ActionWitness::dummy(empty_merkle_root(), value_out, rcm_out, owner_pk_out)
}

fn build_k2_fixture() -> ShieldedActionCircuit<2> {
    ShieldedActionCircuit::<2>::new(
        testnet_domain_id(),
        vec![
            spend_witness(10 * UNIT, 650_000_000, 7, 1),
            dummy_witness(350_000_000, 2),
        ],
    )
}

fn build_k2_fixture_alt() -> ShieldedActionCircuit<2> {
    // Same public semantics, different witness (different rcm) → different valid proof.
    ShieldedActionCircuit::<2>::new(
        testnet_domain_id(),
        vec![
            spend_witness(10 * UNIT, 650_000_000, 7, 77),
            dummy_witness(350_000_000, 78),
        ],
    )
}

fn build_k8_fixture() -> ShieldedActionCircuit<8> {
    let mut actions = Vec::with_capacity(8);
    for i in 0..7u64 {
        actions.push(spend_witness(
            2 * UNIT,
            150_000_000,
            (i as u32) * 3 + 1,
            i + 10,
        ));
    }
    actions.push(dummy_witness(350_000_000, 99));
    ShieldedActionCircuit::<8>::new(testnet_domain_id(), actions)
}
