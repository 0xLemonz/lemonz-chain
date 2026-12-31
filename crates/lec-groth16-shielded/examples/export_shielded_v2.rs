//! **Phase 9B Wave 2A fixture exporter** — writes the circuit **v2** testnet artifacts
//! without touching a single v1 fixture:
//!
//! * `vk2_v2_shielded.bin` / `.sha256`, `vk8_v2_shielded.bin` / `.sha256`
//! * `pvk2_v2_shielded.bin` / `.sha256`, `pvk8_v2_shielded.bin` / `.sha256`
//! * positive fixtures: `proof2_v2_shielded.bin` + `inputs2_v2_shielded.bin` (K=2
//!   Unshield, static branch), `proof2_v2_zz_shielded.bin` + inputs (z→z static),
//!   `proof2_v2_diversified_shielded.bin` + inputs (z→z branch B), `proof8_v2_*` (K=8
//!   Unshield)
//! * `LECS2` golden wires: `lecs2_k2_unshield.bin` (484 B), `lecs2_k2_zz.bin`,
//!   `lecs2_k2_diversified.bin`, `lecs2_k8_unshield.bin` (1,252 B)
//! * `LECW2` golden witnesses: `lecw2_k2_unshield.hex`, `lecw2_k2_zz.hex`,
//!   `lecw2_k2_diversified.hex` (2,667 B each)
//! * adversarial samples: `bad_inputs2_v2_*.bin`, `bad_proof2_v2_*.bin`
//! * `manifest_v2.json` — pins, sizes, counts, measured timings
//! * `research/params/proving_key/pk2_v2_shielded_compressed.bin` + `.sha256` +
//!   `proving_key_pins_v2.json` (k2_v2 / k8_v2 pins)
//!
//! Usage:
//! ```sh
//! cargo run -p lec-groth16-shielded --release --offline --example export_shielded_v2 -- [out_dir]
//! ```
//!
//! ⚠️ **single-party testnet setup (NOT mainnet MPC ceremony)** — fresh public v2 seeds.

use ark_bn254::{Fr, G1Projective};
use ark_ec::{AffineRepr, CurveGroup};
use ark_ff::{One, PrimeField};
use ark_groth16::{Proof, VerifyingKey, ProvingKey};
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize, Compress};
use lec_groth16_shielded::v2::fixtures::*;
use lec_groth16_shielded::v2::*;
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

struct V2Fixture {
    proof: Proof<ark_bn254::Bn254>,
    inputs: Vec<Fr>,
    n_constraints: usize,
    n_witness: usize,
    n_instance: usize,
    prove_ms: f64,
    verify_ms: f64,
}

fn prove_fixture<const K: usize>(
    pk: &ProvingKey<ark_bn254::Bn254>,
    vk: &VerifyingKey<ark_bn254::Bn254>,
    circuit: ShieldedActionCircuitV2<K>,
    prove_seed: u64,
) -> V2Fixture {
    let inputs = circuit.public_inputs();
    let (stats, satisfied) = circuit_stats_v2(&circuit).expect("v2 stats");
    assert!(satisfied, "v2 fixture circuit must be satisfiable");
    let t_prove = Instant::now();
    let proof = prove_bundle_v2_seeded(pk, &circuit, prove_seed).expect("v2 prove");
    let prove_ms = t_prove.elapsed().as_secs_f64() * 1e3;
    let t_ver = Instant::now();
    let ok = verify_bundle_v2(vk, &proof, &inputs).expect("v2 verify");
    let verify_ms = t_ver.elapsed().as_secs_f64() * 1e3;
    assert!(ok, "v2 fixture proof must verify");
    V2Fixture {
        proof,
        inputs,
        n_constraints: stats.constraints,
        n_witness: stats.witness_variables,
        n_instance: stats.instance_variables,
        prove_ms,
        verify_ms,
    }
}

/// Marker type only to make the `ark_ff` trait imports explicit in this example.
fn inputs_to_bytes(inputs: &[Fr]) -> Vec<u8> {
    public_inputs_to_bytes(inputs)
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

    println!("=== lec-groth16-shielded export_shielded_v2 ===");
    println!("setup: {}", DEV_SETUP_BANNER);
    println!("out_dir: {}", dir.display());

    // ---- golden vector sanity ------------------------------------------------------
    assert_eq!(le_hex(&domain_id_v2()), GOLDEN_DOMAIN_V2_LE_HEX);
    assert_eq!(le_hex(&fixture_owner_pk()), GOLDEN_OWNER_PK_NK7_LE_HEX);
    assert_eq!(le_hex(&fixture_div_pk()), GOLDEN_DIV_PK_NK7_LE_HEX);
    assert_eq!(fixture_d_fr().into_bigint().to_string(), GOLDEN_D_FR_DECIMAL);
    assert_eq!(le_hex(&fixture_exit_ext()), GOLDEN_EXIT_EXT_LE_HEX);
    assert_eq!(le_hex(&fixture_zz_ext()), GOLDEN_ZZ_EXT_LE_HEX);
    assert_eq!(
        hex32(&ext_data_digest_v2(1, 0x54, 1, &fixture_recipient_pkh_32(), FIXTURE_UNSHIELD_LEM, 0, 0)),
        GOLDEN_EXIT_DIGEST_HEX
    );
    assert_eq!(
        hex32(&ext_data_digest_v2(1, 0x54, 0, &[0u8; 32], 0, 0, 0)),
        GOLDEN_ZZ_DIGEST_HEX
    );
    assert_eq!(
        le_hex(&compute_ext_data_hash_v2(1, 0x54, 1, &fixture_recipient_pkh_32(), FIXTURE_UNSHIELD_LEM, 0, 1234)),
        GOLDEN_EXIT_DEADLINE1234_EXT_LE_HEX
    );
    println!("golden vectors OK (owner_pk, pk_d, d_fr, ext exit/zz/deadline-1234, domain v2)");

    // =============================== K = 2 v2 setup ================================
    let domain = domain_id_v2();
    let t_setup = Instant::now();
    let setup2 = dev_setup_v2::<2>(DEV_SETUP_SEED_K2_V2, domain).expect("v2 K=2 dev setup");
    let setup2_ms = t_setup.elapsed().as_secs_f64() * 1e3;
    let vk2_bytes = serialize_vk(&setup2.vk);
    let pvk2_bytes = serialize_pvk(&setup2.pvk);
    let vk2_sha = write(&dir, "vk2_v2_shielded.bin", &vk2_bytes);
    write(&dir, "vk2_v2_shielded.sha256", format!("{vk2_sha}\n").as_bytes());
    let pvk2_sha = write(&dir, "pvk2_v2_shielded.bin", &pvk2_bytes);
    write(&dir, "pvk2_v2_shielded.sha256", format!("{pvk2_sha}\n").as_bytes());
    assert_eq!(vk2_bytes.len(), 584, "v2 K=2 VK expected 584 B");
    println!("vk2_v2 {} B sha256={vk2_sha}", vk2_bytes.len());
    println!("pvk2_v2 {} B sha256={pvk2_sha}", pvk2_bytes.len());

    // ---- K=2 Unshield (static branch) ----------------------------------------------
    let unshield_actions = fixture_unshield_actions();
    let unshield_circuit = ShieldedActionCircuitV2::<2>::new(
        domain,
        unshield_actions.to_vec(),
        ExtWitness::new(fixture_exit_ext()),
    );
    let unshield_fx = prove_fixture(&setup2.pk, &setup2.vk, unshield_circuit.clone(), 0x5EED_0202);
    let proof2_bytes = serialize_proof(&unshield_fx.proof);
    let inputs2_bytes = inputs_to_bytes(&unshield_fx.inputs);
    assert_eq!(proof2_bytes.len(), 128);
    assert_eq!(inputs2_bytes.len(), 10 * 32);
    write(&dir, "proof2_v2_shielded.bin", &proof2_bytes);
    write(&dir, "inputs2_v2_shielded.bin", &inputs2_bytes);
    let lecs2_unshield = encode_lecs2(
        0,
        &proof2_bytes,
        &unshield_fx.inputs,
        &fixture_recipient_pkh_32(),
        FIXTURE_UNSHIELD_LEM,
        0,
    )
    .expect("encode lecs2 unshield");
    assert_eq!(lecs2_unshield.len(), 484);
    let parsed = parse_lecs2(&lecs2_unshield).expect("parse lecs2 unshield");
    check_lecs2_policy(&parsed).expect("lecs2 unshield policy");
    write(&dir, "lecs2_k2_unshield.bin", &lecs2_unshield);
    let lecw2_unshield = encode_lecw2_k2(
        0,
        FIXTURE_UNSHIELD_LEM,
        0,
        &fixture_recipient_pkh_32(),
        &unshield_actions,
    );
    assert_eq!(lecw2_unshield.len(), 2667);
    write(&dir, "lecw2_k2_unshield.hex", hex::encode(&lecw2_unshield).as_bytes());
    println!(
        "K=2 unshield: constraints={} witness={} instance={} setup={:.1} ms prove={:.1} ms verify={:.1} ms",
        unshield_fx.n_constraints, unshield_fx.n_witness, unshield_fx.n_instance, setup2_ms, unshield_fx.prove_ms, unshield_fx.verify_ms
    );

    // ---- K=2 z→z static ------------------------------------------------------------
    let zz_actions = fixture_zz_actions();
    let zz_circuit = ShieldedActionCircuitV2::<2>::new(
        domain,
        zz_actions.to_vec(),
        ExtWitness::new(fixture_zz_ext()),
    );
    let zz_fx = prove_fixture(&setup2.pk, &setup2.vk, zz_circuit.clone(), 0x5EED_0222);
    let proof2_zz_bytes = serialize_proof(&zz_fx.proof);
    let inputs2_zz_bytes = inputs_to_bytes(&zz_fx.inputs);
    write(&dir, "proof2_v2_zz_shielded.bin", &proof2_zz_bytes);
    write(&dir, "inputs2_v2_zz_shielded.bin", &inputs2_zz_bytes);
    let lecs2_zz = encode_lecs2(0, &proof2_zz_bytes, &zz_fx.inputs, &[0u8; 32], 0, 0)
        .expect("encode lecs2 zz");
    check_lecs2_policy(&parse_lecs2(&lecs2_zz).expect("parse lecs2 zz")).expect("lecs2 zz policy");
    write(&dir, "lecs2_k2_zz.bin", &lecs2_zz);
    let lecw2_zz = encode_lecw2_k2(0, 0, 0, &[0u8; 32], &zz_actions);
    write(&dir, "lecw2_k2_zz.hex", hex::encode(&lecw2_zz).as_bytes());

    // ---- K=2 z→z diversified branch (B) ---------------------------------------------
    let div_actions = fixture_diversified_zz_actions();
    let div_circuit = ShieldedActionCircuitV2::<2>::new(
        domain,
        div_actions.to_vec(),
        ExtWitness::new(fixture_zz_ext()),
    );
    let div_fx = prove_fixture(&setup2.pk, &setup2.vk, div_circuit.clone(), 0x5EED_0232);
    let proof2_div_bytes = serialize_proof(&div_fx.proof);
    let inputs2_div_bytes = inputs_to_bytes(&div_fx.inputs);
    write(&dir, "proof2_v2_diversified_shielded.bin", &proof2_div_bytes);
    write(&dir, "inputs2_v2_diversified_shielded.bin", &inputs2_div_bytes);
    let lecs2_div = encode_lecs2(0, &proof2_div_bytes, &div_fx.inputs, &[0u8; 32], 0, 0)
        .expect("encode lecs2 diversified");
    check_lecs2_policy(&parse_lecs2(&lecs2_div).expect("parse lecs2 diversified"))
        .expect("lecs2 diversified policy");
    write(&dir, "lecs2_k2_diversified.bin", &lecs2_div);
    let lecw2_div = encode_lecw2_k2(0, 0, 0, &[0u8; 32], &div_actions);
    write(&dir, "lecw2_k2_diversified.hex", hex::encode(&lecw2_div).as_bytes());

    // ---- K=2 PK compressed + uncompressed pins (client prover artifact) -------------
    let mut pk2_compressed = Vec::new();
    setup2
        .pk
        .serialize_with_mode(&mut pk2_compressed, Compress::Yes)
        .expect("serialize pk2_v2 compressed");
    let pk2_compressed_sha = hex32(&sha256(&pk2_compressed));
    fs::write(pk_dir.join("pk2_v2_shielded_compressed.bin"), &pk2_compressed)
        .expect("write pk2_v2_shielded_compressed.bin");
    fs::write(
        pk_dir.join("pk2_v2_shielded_compressed.sha256"),
        format!("{pk2_compressed_sha}\n").as_bytes(),
    )
    .expect("write pk2_v2 sha256");
    let mut pk2_uncompressed = Vec::new();
    setup2
        .pk
        .serialize_with_mode(&mut pk2_uncompressed, Compress::No)
        .expect("serialize pk2_v2 uncompressed");
    let pk2_uncompressed_sha = hex32(&sha256(&pk2_uncompressed));
    println!(
        "pk2_v2 compressed {} B sha256={pk2_compressed_sha}",
        pk2_compressed.len()
    );
    println!(
        "pk2_v2 uncompressed {} B sha256={pk2_uncompressed_sha}",
        pk2_uncompressed.len()
    );
    // verify the compressed artifact round-trips and carries the pinned vk2_v2
    let reparsed = ProvingKey::<ark_bn254::Bn254>::deserialize_compressed(&pk2_compressed[..])
        .expect("pk2_v2 compressed reparse");
    assert_eq!(serialize_vk(&reparsed.vk), vk2_bytes);

    // =============================== K = 8 v2 setup ================================
    let t_setup8 = Instant::now();
    let setup8 = dev_setup_v2::<8>(DEV_SETUP_SEED_K8_V2, domain).expect("v2 K=8 dev setup");
    let setup8_ms = t_setup8.elapsed().as_secs_f64() * 1e3;
    let vk8_bytes = serialize_vk(&setup8.vk);
    let pvk8_bytes = serialize_pvk(&setup8.pvk);
    let vk8_sha = write(&dir, "vk8_v2_shielded.bin", &vk8_bytes);
    write(&dir, "vk8_v2_shielded.sha256", format!("{vk8_sha}\n").as_bytes());
    let pvk8_sha = write(&dir, "pvk8_v2_shielded.bin", &pvk8_bytes);
    write(&dir, "pvk8_v2_shielded.sha256", format!("{pvk8_sha}\n").as_bytes());
    assert_eq!(vk8_bytes.len(), 1352, "v2 K=8 VK expected 1,352 B");
    println!("vk8_v2 {} B sha256={vk8_sha}", vk8_bytes.len());
    println!("pvk8_v2 {} B sha256={pvk8_sha}", pvk8_bytes.len());

    let k8_pkh = fixture_recipient_pkh_32();
    let k8_ext = ext_data_hash_for_bundle_v2(FIXTURE_K8_UNSHIELD_LEM, 0, 0, &k8_pkh);
    let k8_actions = fixture_k8_unshield_actions();
    let k8_circuit = ShieldedActionCircuitV2::<8>::new(
        domain,
        k8_actions.to_vec(),
        ExtWitness::new(k8_ext),
    );
    let k8_fx = prove_fixture(&setup8.pk, &setup8.vk, k8_circuit, 0x5EED_0208);
    let proof8_bytes = serialize_proof(&k8_fx.proof);
    let inputs8_bytes = inputs_to_bytes(&k8_fx.inputs);
    assert_eq!(inputs8_bytes.len(), 34 * 32);
    write(&dir, "proof8_v2_shielded.bin", &proof8_bytes);
    write(&dir, "inputs8_v2_shielded.bin", &inputs8_bytes);
    let lecs2_k8 = encode_lecs2(
        0,
        &proof8_bytes,
        &k8_fx.inputs,
        &k8_pkh,
        FIXTURE_K8_UNSHIELD_LEM,
        0,
    )
    .expect("encode lecs2 k8");
    assert_eq!(lecs2_k8.len(), 1252);
    check_lecs2_policy(&parse_lecs2(&lecs2_k8).expect("parse lecs2 k8")).expect("lecs2 k8 policy");
    write(&dir, "lecs2_k8_unshield.bin", &lecs2_k8);
    println!(
        "K=8 unshield: constraints={} witness={} instance={} setup={:.1} ms prove={:.1} ms verify={:.1} ms",
        k8_fx.n_constraints, k8_fx.n_witness, k8_fx.n_instance, setup8_ms, k8_fx.prove_ms, k8_fx.verify_ms
    );

    // K=8 PK pins (not written to disk — 30 MB artifact, desktop-only K=8).
    let mut pk8_compressed = Vec::new();
    setup8
        .pk
        .serialize_with_mode(&mut pk8_compressed, Compress::Yes)
        .expect("serialize pk8_v2 compressed");
    let pk8_compressed_sha = hex32(&sha256(&pk8_compressed));
    let mut pk8_uncompressed = Vec::new();
    setup8
        .pk
        .serialize_with_mode(&mut pk8_uncompressed, Compress::No)
        .expect("serialize pk8_v2 uncompressed");
    let pk8_uncompressed_sha = hex32(&sha256(&pk8_uncompressed));
    println!(
        "pk8_v2 compressed {} B sha256={pk8_compressed_sha}",
        pk8_compressed.len()
    );
    println!(
        "pk8_v2 uncompressed {} B sha256={pk8_uncompressed_sha}",
        pk8_uncompressed.len()
    );

    // =============================== adversarial samples ===========================
    let verifier2 = shielded_v2_verifier(&setup2.vk);
    let mut neg_files: Vec<(String, String)> = Vec::new();

    // (a) ext_data_hash +1 as a public input
    {
        let mut t = unshield_fx.inputs.clone();
        let last = t.len() - 1;
        t[last] += Fr::one();
        assert!(!verifier2.verify(&unshield_fx.proof, &t).expect("verify"));
        let sha = write(&dir, "bad_inputs2_v2_ext_plus1.bin", &inputs_to_bytes(&t));
        neg_files.push(("bad_inputs2_v2_ext_plus1.bin".into(), sha));
    }
    // (b..f) 1-bit flip of one exit field → recomputed ext_data_hash (old proof invalid)
    let pkh0 = fixture_recipient_pkh_32();
    let mut pkh1 = pkh0;
    pkh1[0] ^= 0x01;
    let field_mutations: [(&str, Fr); 5] = [
        (
            "bad_inputs2_v2_recipient_plus1.bin",
            compute_ext_data_hash_v2(1, 0x54, 1, &pkh1, FIXTURE_UNSHIELD_LEM, 0, 0),
        ),
        (
            "bad_inputs2_v2_fee_plus1.bin",
            compute_ext_data_hash_v2(1, 0x54, 1, &pkh0, FIXTURE_UNSHIELD_LEM, 1, 0),
        ),
        (
            "bad_inputs2_v2_amount_plus1.bin",
            compute_ext_data_hash_v2(1, 0x54, 1, &pkh0, FIXTURE_UNSHIELD_LEM + 1, 0, 0),
        ),
        (
            "bad_inputs2_v2_deadline_plus1.bin",
            compute_ext_data_hash_v2(1, 0x54, 1, &pkh0, FIXTURE_UNSHIELD_LEM, 0, 1),
        ),
        (
            "bad_inputs2_v2_action_kind_flip.bin",
            compute_ext_data_hash_v2(1, 0x54, 0, &pkh0, FIXTURE_UNSHIELD_LEM, 0, 0),
        ),
    ];
    for (name, new_ext) in field_mutations.iter() {
        let mut t = unshield_fx.inputs.clone();
        let last = t.len() - 1;
        t[last] = *new_ext;
        assert_ne!(t[last], unshield_fx.inputs[last]);
        assert!(
            !verifier2.verify(&unshield_fx.proof, &t).expect("verify"),
            "{name} must fail verification"
        );
        let sha = write(&dir, name, &inputs_to_bytes(&t));
        neg_files.push((name.to_string(), sha));
    }

    // (g) proof for another valid witness with nk_B = 8
    {
        let alt_actions = fixture_alt_wrong_nk_unshield_actions();
        let alt_circuit = ShieldedActionCircuitV2::<2>::new(
            domain,
            alt_actions.to_vec(),
            ExtWitness::new(fixture_exit_ext()),
        );
        let alt_proof = prove_bundle_v2_seeded(&setup2.pk, &alt_circuit, 0x5EED_02A1).expect("alt prove");
        assert!(
            !verifier2.verify(&alt_proof, &unshield_fx.inputs).expect("verify"),
            "wrong-nk proof must not verify against the fixture inputs"
        );
        let sha = write(&dir, "bad_proof2_v2_wrong_nk.bin", &serialize_proof(&alt_proof));
        neg_files.push(("bad_proof2_v2_wrong_nk.bin".into(), sha));
    }
    // (h) diversified-branch proof (static flag false) presented against the z→z static inputs
    {
        assert!(
            !verifier2.verify(&div_fx.proof, &zz_fx.inputs).expect("verify"),
            "diversified-branch proof must not verify against static-branch inputs"
        );
        let sha = write(&dir, "bad_proof2_v2_static_flag.bin", &proof2_div_bytes);
        neg_files.push(("bad_proof2_v2_static_flag.bin".into(), sha));
    }
    // (i) negated C point
    {
        let mut neg_c = unshield_fx.proof.clone();
        let c_proj: G1Projective = neg_c.c.into_group();
        neg_c.c = (-c_proj).into_affine();
        let mut nb = Vec::new();
        neg_c.serialize_compressed(&mut nb).expect("serialize neg c");
        let dec = deserialize_proof(&nb).expect("neg c canonical");
        assert!(!verifier2.verify(&dec, &unshield_fx.inputs).expect("verify"));
        let sha = write(&dir, "bad_proof2_v2_neg_c.bin", &nb);
        neg_files.push(("bad_proof2_v2_neg_c.bin".into(), sha));
    }
    // (j) bit-flipped proof encoding
    {
        let mut bad = proof2_bytes.clone();
        bad[0] ^= 0xFF;
        if let Some(p) = deserialize_proof(&bad) {
            assert!(!verifier2.verify(&p, &unshield_fx.inputs).expect("verify"));
        }
        let sha = write(&dir, "bad_proof2_v2_bitflip.bin", &bad);
        neg_files.push(("bad_proof2_v2_bitflip.bin".into(), sha));
    }
    // (k) truncated / trailing
    {
        let sha = write(&dir, "bad_proof2_v2_truncated.bin", &proof2_bytes[..127]);
        neg_files.push(("bad_proof2_v2_truncated.bin".into(), sha));
        let mut trailing = proof2_bytes.clone();
        trailing.push(0);
        let sha = write(&dir, "bad_proof2_v2_trailing_byte.bin", &trailing);
        neg_files.push(("bad_proof2_v2_trailing_byte.bin".into(), sha));
    }
    // (l) lecs2 wire negatives derived from the valid unshield bundle
    {
        let mut bad = lecs2_unshield.clone();
        bad[16] ^= 0x01; // proof bit flip
        let p = parse_lecs2(&bad).expect("still parses");
        check_lecs2_policy(&p).expect("policy ok");
        assert!(!verify_bundle_v2(
            &setup2.vk,
            &deserialize_proof(&p.proof).expect("proof"),
            &p.public_inputs
        )
        .expect("verify"));
        write(&dir, "bad_lecs2_k2_unshield_proof_bitflip.bin", &bad);
        // flip 1 bit in recipient_pkh_32 → policy EXT_DATA_MISMATCH
        let mut bad_rcpt = lecs2_unshield.clone();
        bad_rcpt[432] ^= 0x01; // recipient_pkh_32 starts at 144+256+32 = 432
        let p = parse_lecs2(&bad_rcpt).expect("still parses");
        let err = check_lecs2_policy(&p).expect_err("recipient flip must fail policy");
        assert_eq!(err.kind, "EXT_DATA_MISMATCH");
        write(&dir, "bad_lecs2_k2_unshield_recipient_flip.bin", &bad_rcpt);
    }

    // =============================== manifest_v2.json ==============================
    let mut m = String::new();
    m.push_str("{\n");
    m.push_str("  \"schema\": \"lec-groth16-shielded-v2-fixtures-v1\",\n");
    m.push_str(&format!("  \"setup_label\": \"{}\",\n", DEV_SETUP_BANNER));
    m.push_str("  \"circuit\": \"ShieldedActionCircuitV2\",\n");
    m.push_str(&format!("  \"circuit_version\": {},\n", SHIELDED_V2_CIRCUIT_VERSION));
    m.push_str(&format!("  \"chain_id\": {},\n", SHIELDED_V2_CHAIN_ID));
    m.push_str(&format!("  \"domain_id_decimal\": \"{}\",\n", domain));
    m.push_str(&format!("  \"domain_id_le_hex\": \"{}\",\n", le_hex(&domain)));
    m.push_str("  \"tag_pk\": 4,\n  \"tag_div\": 7,\n  \"ext_data_domain\": \"LEC_EXT_DATA_V2\",\n");
    m.push_str("  \"ext_data_hash_bits\": 253,\n");
    m.push_str("  \"public_inputs_layout\": {\"header\": [\"domain_id\"], \"per_action\": [\"anchor\", \"nf\", \"cm_out\", \"value_balance\"], \"trailer\": [\"ext_data_hash\"], \"count\": \"4K+2 (K=2 -> 10, K=8 -> 34)\"},\n");
    m.push_str("  \"golden_vectors\": {\n");
    m.push_str(&format!("    \"hash_owner_pk(nk=7)_le_hex\": \"{}\",\n", GOLDEN_OWNER_PK_NK7_LE_HEX));
    m.push_str(&format!("    \"hash_diversified_pk(nk=7,d=0102..0b)_le_hex\": \"{}\",\n", GOLDEN_DIV_PK_NK7_LE_HEX));
    m.push_str(&format!("    \"d_fr_decimal\": \"{}\",\n", GOLDEN_D_FR_DECIMAL));
    m.push_str(&format!("    \"ext_exit_le_hex\": \"{}\",\n", GOLDEN_EXIT_EXT_LE_HEX));
    m.push_str(&format!("    \"ext_exit_digest_hex\": \"{}\",\n", GOLDEN_EXIT_DIGEST_HEX));
    m.push_str(&format!("    \"ext_zz_le_hex\": \"{}\",\n", GOLDEN_ZZ_EXT_LE_HEX));
    m.push_str(&format!("    \"ext_zz_digest_hex\": \"{}\",\n", GOLDEN_ZZ_DIGEST_HEX));
    m.push_str(&format!("    \"ext_exit_deadline1234_le_hex\": \"{}\"\n", GOLDEN_EXIT_DEADLINE1234_EXT_LE_HEX));
    m.push_str("  },\n");
    m.push_str("  \"k2\": {\n");
    m.push_str("    \"vk_file\": \"vk2_v2_shielded.bin\",\n");
    m.push_str(&format!("    \"vk_bytes\": {},\n", vk2_bytes.len()));
    m.push_str(&format!("    \"vk_sha256\": \"{vk2_sha}\",\n"));
    m.push_str("    \"pvk_file\": \"pvk2_v2_shielded.bin\",\n");
    m.push_str(&format!("    \"pvk_bytes\": {},\n", pvk2_bytes.len()));
    m.push_str(&format!("    \"pvk_sha256\": \"{pvk2_sha}\",\n"));
    m.push_str(&format!("    \"pk_compressed_bytes\": {},\n", pk2_compressed.len()));
    m.push_str(&format!("    \"pk_compressed_sha256\": \"{pk2_compressed_sha}\",\n"));
    m.push_str(&format!("    \"pk_uncompressed_bytes\": {},\n", pk2_uncompressed.len()));
    m.push_str(&format!("    \"pk_uncompressed_sha256\": \"{pk2_uncompressed_sha}\",\n"));
    m.push_str(&format!("    \"n_public_inputs\": {},\n", unshield_fx.inputs.len()));
    m.push_str(&format!("    \"n_constraints\": {},\n", unshield_fx.n_constraints));
    m.push_str(&format!("    \"n_witness_variables\": {},\n", unshield_fx.n_witness));
    m.push_str(&format!("    \"n_instance_variables\": {},\n", unshield_fx.n_instance));
    m.push_str(&format!("    \"setup_time_ms\": {:.2},\n", setup2_ms));
    m.push_str(&format!("    \"prove_time_ms\": {:.2},\n", unshield_fx.prove_ms));
    m.push_str(&format!("    \"verify_time_ms\": {:.2},\n", unshield_fx.verify_ms));
    m.push_str(&format!("    \"setup_seed\": \"0x{:016x}\",\n", DEV_SETUP_SEED_K2_V2));
    m.push_str("    \"unshield_fixture\": {\"proof\": \"proof2_v2_shielded.bin\", \"inputs\": \"inputs2_v2_shielded.bin\", \"lecs2\": \"lecs2_k2_unshield.bin\", \"lecw2_hex\": \"lecw2_k2_unshield.hex\", \"lecs2_sha256\": \"");
    m.push_str(&hex32(&sha256(&lecs2_unshield)));
    m.push_str("\", \"lecw2_sha256\": \"");
    m.push_str(&hex32(&sha256(&lecw2_unshield)));
    m.push_str("\"},\n");
    m.push_str("    \"zz_static_fixture\": {\"proof\": \"proof2_v2_zz_shielded.bin\", \"inputs\": \"inputs2_v2_zz_shielded.bin\", \"lecs2\": \"lecs2_k2_zz.bin\", \"lecw2_hex\": \"lecw2_k2_zz.hex\", \"lecs2_sha256\": \"");
    m.push_str(&hex32(&sha256(&lecs2_zz)));
    m.push_str("\"},\n");
    m.push_str("    \"zz_diversified_fixture\": {\"proof\": \"proof2_v2_diversified_shielded.bin\", \"inputs\": \"inputs2_v2_diversified_shielded.bin\", \"lecs2\": \"lecs2_k2_diversified.bin\", \"lecw2_hex\": \"lecw2_k2_diversified.hex\", \"lecs2_sha256\": \"");
    m.push_str(&hex32(&sha256(&lecs2_div)));
    m.push_str("\"},\n");
    m.push_str(&format!("    \"lecs2_k2_bytes\": {}, \"lecw2_k2_bytes\": {}\n", lecs2_unshield.len(), lecw2_unshield.len()));
    m.push_str("  },\n");
    m.push_str("  \"k8\": {\n");
    m.push_str("    \"vk_file\": \"vk8_v2_shielded.bin\",\n");
    m.push_str(&format!("    \"vk_bytes\": {},\n", vk8_bytes.len()));
    m.push_str(&format!("    \"vk_sha256\": \"{vk8_sha}\",\n"));
    m.push_str("    \"pvk_file\": \"pvk8_v2_shielded.bin\",\n");
    m.push_str(&format!("    \"pvk_bytes\": {},\n", pvk8_bytes.len()));
    m.push_str(&format!("    \"pvk_sha256\": \"{pvk8_sha}\",\n"));
    m.push_str(&format!("    \"pk_compressed_bytes\": {},\n", pk8_compressed.len()));
    m.push_str(&format!("    \"pk_compressed_sha256\": \"{pk8_compressed_sha}\",\n"));
    m.push_str(&format!("    \"pk_uncompressed_bytes\": {},\n", pk8_uncompressed.len()));
    m.push_str(&format!("    \"pk_uncompressed_sha256\": \"{pk8_uncompressed_sha}\",\n"));
    m.push_str(&format!("    \"n_public_inputs\": {},\n", k8_fx.inputs.len()));
    m.push_str(&format!("    \"n_constraints\": {},\n", k8_fx.n_constraints));
    m.push_str(&format!("    \"n_witness_variables\": {},\n", k8_fx.n_witness));
    m.push_str(&format!("    \"n_instance_variables\": {},\n", k8_fx.n_instance));
    m.push_str(&format!("    \"setup_time_ms\": {:.2},\n", setup8_ms));
    m.push_str(&format!("    \"prove_time_ms\": {:.2},\n", k8_fx.prove_ms));
    m.push_str(&format!("    \"verify_time_ms\": {:.2},\n", k8_fx.verify_ms));
    m.push_str(&format!("    \"setup_seed\": \"0x{:016x}\",\n", DEV_SETUP_SEED_K8_V2));
    m.push_str(&format!("    \"lecs2_k8_bytes\": {}\n", lecs2_k8.len()));
    m.push_str("  },\n");
    m.push_str("  \"negative_samples\": {\n");
    for (i, (name, sha)) in neg_files.iter().enumerate() {
        let comma = if i + 1 == neg_files.len() { "" } else { "," };
        m.push_str(&format!("    \"{}\": {{\"sha256\": \"{}\"}}{}\n", name, sha, comma));
    }
    m.push_str("  }\n}\n");
    write(&dir, "manifest_v2.json", m.as_bytes());

    // ---- research/params/proving_key/proving_key_pins_v2.json -----------------------
    let mut p = String::new();
    p.push_str("{\n");
    p.push_str("  \"schema\": \"lec-groth16-shielded-proving-keys-v2\",\n");
    p.push_str("  \"circuit\": \"ShieldedActionCircuitV2\",\n");
    p.push_str("  \"circuit_version\": 2,\n");
    p.push_str(&format!("  \"chain_id\": {},\n", SHIELDED_V2_CHAIN_ID));
    p.push_str(&format!("  \"domain_id\": {},\n", domain));
    p.push_str(&format!("  \"setup_label\": \"{}\",\n", DEV_SETUP_BANNER.trim()));
    p.push_str(&format!("  \"setup_seed_k2\": \"0x{:016x}\",\n", DEV_SETUP_SEED_K2_V2));
    p.push_str(&format!("  \"setup_seed_k8\": \"0x{:016x}\",\n", DEV_SETUP_SEED_K8_V2));
    p.push_str("  \"k2_v2\": {\n");
    p.push_str("    \"vk_file\": \"vk2_v2_shielded.bin\",\n");
    p.push_str(&format!("    \"vk_bytes\": {},\n", vk2_bytes.len()));
    p.push_str(&format!("    \"vk_sha256\": \"{vk2_sha}\",\n"));
    p.push_str("    \"pk_file\": \"pk2_v2_shielded_compressed.bin\",\n");
    p.push_str(&format!("    \"pk_compressed_bytes\": {},\n", pk2_compressed.len()));
    p.push_str(&format!("    \"pk_compressed_sha256\": \"{pk2_compressed_sha}\",\n"));
    p.push_str(&format!("    \"pk_uncompressed_bytes\": {},\n", pk2_uncompressed.len()));
    p.push_str(&format!("    \"pk_uncompressed_sha256\": \"{pk2_uncompressed_sha}\",\n"));
    p.push_str(&format!("    \"n_constraints\": {},\n", unshield_fx.n_constraints));
    p.push_str(&format!("    \"n_witness_variables\": {},\n", unshield_fx.n_witness));
    p.push_str(&format!("    \"n_instance_variables\": {},\n", unshield_fx.n_instance));
    p.push_str(&format!("    \"native_setup_ms\": {:.1},\n", setup2_ms));
    p.push_str(&format!("    \"native_prove_ms\": {:.1},\n", unshield_fx.prove_ms));
    p.push_str(&format!("    \"native_verify_ms\": {:.1}\n", unshield_fx.verify_ms));
    p.push_str("  },\n");
    p.push_str("  \"k8_v2\": {\n");
    p.push_str("    \"vk_file\": \"vk8_v2_shielded.bin\",\n");
    p.push_str(&format!("    \"vk_bytes\": {},\n", vk8_bytes.len()));
    p.push_str(&format!("    \"vk_sha256\": \"{vk8_sha}\",\n"));
    p.push_str(&format!("    \"pk_compressed_bytes\": {},\n", pk8_compressed.len()));
    p.push_str(&format!("    \"pk_compressed_sha256\": \"{pk8_compressed_sha}\",\n"));
    p.push_str(&format!("    \"pk_uncompressed_bytes\": {},\n", pk8_uncompressed.len()));
    p.push_str(&format!("    \"pk_uncompressed_sha256\": \"{pk8_uncompressed_sha}\",\n"));
    p.push_str(&format!("    \"n_constraints\": {},\n", k8_fx.n_constraints));
    p.push_str(&format!("    \"n_witness_variables\": {},\n", k8_fx.n_witness));
    p.push_str(&format!("    \"n_instance_variables\": {},\n", k8_fx.n_instance));
    p.push_str(&format!("    \"native_setup_ms\": {:.1},\n", setup8_ms));
    p.push_str(&format!("    \"native_prove_ms\": {:.1},\n", k8_fx.prove_ms));
    p.push_str(&format!("    \"native_verify_ms\": {:.1}\n", k8_fx.verify_ms));
    p.push_str("  }\n}\n");
    fs::write(pk_dir.join("proving_key_pins_v2.json"), p.as_bytes()).expect("write pins v2");

    println!("wrote v2 fixtures to {}", dir.display());
    println!("vk2_v2_sha256  = {vk2_sha}");
    println!("vk8_v2_sha256  = {vk8_sha}");
    println!("pk2_v2_sha256  = {pk2_compressed_sha}");
    println!("pk2_v2_unc_sha = {pk2_uncompressed_sha}");
}
