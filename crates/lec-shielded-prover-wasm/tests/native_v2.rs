//! Native (host-target) tests for the Phase 9B **v2** wasm prover code paths:
//! pinned `pk2_v2`/`vk2_v2` artifacts, `LECW2` parser, canonical 484-byte `LECS2`
//! encoder/verifier, and a **real K = 2 v2 Groth16 proof** through
//! `prover_init_pk_v2` → `prove_shielded_bundle_lecs2` → `verify_lecs2`.
//!
//! Every v1 test (`tests/native.rs`) stays untouched and green.

use ark_bn254::Fr;
use ark_ff::Zero;
use lec_groth16_shielded::v2::fixtures::{
    FIXTURE_UNSHIELD_LEM, GOLDEN_DIV_PK_NK7_LE_HEX, GOLDEN_EXIT_EXT_LE_HEX,
    GOLDEN_ZZ_EXT_LE_HEX,
};
use lec_groth16_shielded::{
    deserialize_proof, deserialize_vk, fr_to_le_bytes, public_inputs_from_bytes,
    testnet_domain_id, ShieldedVerifier,
};
use lec_shielded_prover_wasm::*;
use std::fs;
use std::path::PathBuf;
use std::time::Instant;

fn repo_path(rel: &str) -> PathBuf {
    let mut p = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    p.push("../..");
    p.push(rel);
    p
}

fn fixtures_dir() -> PathBuf {
    repo_path("crates/lec-groth16-shielded/fixtures")
}

/// Resolve a proving-key artifact. The same pinned bytes are tracked for the
/// browser wallet under `apps/web/apps/wallet-pwa/public/prover/` (what CI checks
/// out); `research/params/proving_key/` is the untracked build output from the
/// export examples. Prefer the tracked copy so local runs test the exact artifact
/// shipped to browsers; every caller still asserts byte length + SHA-256 pin.
fn pk_path(file: &str) -> PathBuf {
    let tracked = repo_path(&format!("apps/web/apps/wallet-pwa/public/prover/{file}"));
    if tracked.exists() {
        return tracked;
    }
    let local = repo_path(&format!("research/params/proving_key/{file}"));
    if local.exists() {
        return local;
    }
    panic!(
        "proving key {file} not found at {} or {} (run the export example or check out the tracked wallet prover assets)",
        tracked.display(),
        local.display()
    );
}

fn read_fixture(name: &str) -> Vec<u8> {
    fs::read(fixtures_dir().join(name)).unwrap_or_else(|e| panic!("fixture {name}: {e}"))
}

fn lecw2(name: &str) -> Vec<u8> {
    let s = fs::read_to_string(fixtures_dir().join(name)).unwrap_or_else(|e| panic!("{name}: {e}"));
    hex::decode(s.trim()).unwrap()
}

fn hex32(b: &[u8]) -> String {
    hex::encode(b)
}

fn le_hex(v: &Fr) -> String {
    hex32(&fr_to_le_bytes(v))
}

/// Build the canonical v1 `LECS1` 404-byte bundle from the untouched v1 fixtures.
fn v1_fixture_bundle() -> Vec<u8> {
    let proof2 = read_fixture("proof2_shielded.bin");
    let inputs2 = read_fixture("inputs2_shielded.bin");
    let inputs = public_inputs_from_bytes(&inputs2).unwrap();
    encode_lecs1_k2(0, &proof2, &inputs).unwrap()
}

#[test]
fn v2_pins_and_constants() {
    assert_eq!(
        pk_sha256_pin_v2(),
        "205fa4b3ce2272b5e8f3aa0fbdbce7574fb5ce1ad0fde7be2803441b3b36a457"
    );
    assert_eq!(
        vk2_sha256_pin_v2(),
        "0e246ab99253f8ee3a744965a3aba9e3b1fad00fef994dd307b539e1121ef6d4"
    );
    assert_eq!(
        pk_uncompressed_sha256_pin_v2(),
        "aba98ca24675b618b849484f774f599a06f972f4a2c4b48eb5ba694c92904e6e"
    );
    assert_eq!(PK2_V2_BYTES, 7_688_976);
    assert_eq!(PK2_V2_UNCOMPRESSED_BYTES, 15_377_904);
    assert_eq!(VK2_V2_BYTES.len(), 584);
    assert_eq!(SHIELDED_V2_DOMAIN_ID, 5_505_026);
    assert_eq!(LECS2_K2_BYTES, 484);
    assert_eq!(LECS2_K8_BYTES, 1_252);
    assert_eq!(LECW2_K2_BYTES, 2_667);
    assert_eq!(LECW2_ACTION_BYTES, 1_301);
    assert_eq!(LECW2_HEADER_BYTES, 65);
    assert_eq!(pk_compressed_bytes_v2(), 7_688_976);
    assert_eq!(pk_uncompressed_bytes_v2(), 15_377_904);
    verify_vk_pin_v2().expect("embedded vk2_v2 pin must match");
    assert_eq!(sha256_hex(VK2_V2_BYTES), VK2_V2_SHA256);
    // the embedded vk2_v2 equals the exported fixture bytes
    assert_eq!(VK2_V2_BYTES, read_fixture("vk2_v2_shielded.bin").as_slice());
    let version = prover_version_v2();
    assert!(
        version.starts_with("lec-shielded-prover-wasm/2 (K=2 v2, vk 0e246ab9"),
        "{version}"
    );
    // v1 pins untouched
    assert_eq!(
        pk_sha256_pin(),
        "e7107e874cc0e02bfab63bc7450a7fb7e704290343dc6951d7358e31e94cf877"
    );
    assert_eq!(
        vk2_sha256_pin(),
        "7fb92c5dcfbf6657d96036c28fd5aee784115a0a827a439d43b601c91a02832f"
    );
    verify_vk_pin().expect("v1 vk pin still matches");
    assert_ne!(vk2_sha256_pin_v2(), vk2_sha256_pin());
    assert!(prover_version().starts_with("lec-shielded-prover-wasm/1"));
}

#[test]
fn derive_diversified_pk_golden_and_errors() {
    let nk7 = hex::encode(fr_to_le_bytes(&Fr::from(7u64)));
    let d11 = hex::encode([1u8, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11]);
    assert_eq!(d11.len(), 22);
    // golden vector §4.10 / V2-42: diversify(nk=7, d=0102..0b) == 12220cd3…8526
    let pk_d = derive_diversified_pk(&nk7, &d11).unwrap();
    assert_eq!(pk_d, GOLDEN_DIV_PK_NK7_LE_HEX);
    assert_eq!(pk_d.len(), 64);
    // 0x-prefixed inputs accepted
    assert_eq!(
        derive_diversified_pk(&format!("0x{nk7}"), &format!("0x{d11}")).unwrap(),
        pk_d
    );
    // 32-byte canonical Fr form of d yields the same key
    let d_fr = lec_groth16_shielded::v2::fixtures::fixture_d_fr();
    let d32 = hex::encode(fr_to_le_bytes(&d_fr));
    assert_eq!(derive_diversified_pk(&nk7, &d32).unwrap(), pk_d);

    // d = 0^11 / 0^32 rejected (diversifier must be non-zero)
    let err = derive_diversified_pk(&nk7, &"00".repeat(11)).unwrap_err();
    assert_eq!((err.code, err.kind), ("E-1113", "WITNESS_INVALID"));
    let err = derive_diversified_pk(&nk7, &"00".repeat(32)).unwrap_err();
    assert_eq!(err.kind, "WITNESS_INVALID");
    // bad lengths
    assert_eq!(derive_diversified_pk(&nk7, "0102").unwrap_err().kind, "WITNESS_INVALID");
    assert_eq!(derive_diversified_pk(&nk7, &"11".repeat(12)).unwrap_err().kind, "WITNESS_INVALID");
    // bad nk: non-canonical (q) and wrong length
    let mut q_le = hex::decode("30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001").unwrap();
    q_le.reverse();
    assert_eq!(
        derive_diversified_pk(&hex::encode(&q_le), &d11).unwrap_err().kind,
        "WITNESS_INVALID"
    );
    assert_eq!(
        derive_diversified_pk("00112233", &d11).unwrap_err().kind,
        "WITNESS_INVALID"
    );
    assert_eq!(
        derive_diversified_pk("zz", &d11).unwrap_err().kind,
        "WITNESS_INVALID"
    );
}

#[test]
fn lecs2_fixture_verify_and_tamper_matrix() {
    // Valid K=2 fixtures verify against the embedded pinned vk2_v2
    for name in ["lecs2_k2_unshield.bin", "lecs2_k2_zz.bin", "lecs2_k2_diversified.bin"] {
        let bundle = read_fixture(name);
        assert_eq!(bundle.len(), 484);
        assert!(verify_lecs2(&bundle), "{name} must verify");
        verify_lecs2_result(&bundle).unwrap_or_else(|e| panic!("{name}: {e}"));
    }
    let good = read_fixture("lecs2_k2_unshield.bin");
    let parsed = parse_lecs2_k2(&good).unwrap();
    assert_eq!(parsed.fee_lem, 0);
    assert_eq!(parsed.unshield_amount_lem, FIXTURE_UNSHIELD_LEM);
    assert_eq!(parsed.action_kind, 1);
    assert_eq!(parsed.public_inputs.len(), 10);
    assert_eq!(parsed.public_inputs[9], lec_groth16_shielded::v2::fixtures::fixture_exit_ext());
    assert_eq!(le_hex(&parsed.ext_data_hash), GOLDEN_EXIT_EXT_LE_HEX);
    // z→z has the null exit tuple + golden null ext
    let zz = parse_lecs2_k2(&read_fixture("lecs2_k2_zz.bin")).unwrap();
    assert_eq!(zz.unshield_amount_lem, 0);
    assert_eq!(zz.action_kind, 0);
    assert_eq!(le_hex(&zz.ext_data_hash), GOLDEN_ZZ_EXT_LE_HEX);
    assert_eq!(zz.recipient_pkh_32, [0u8; 32]);
    assert_eq!(zz.deadline_height, 0);

    // K=8 bundle is rejected by the K=2 browser verifier
    assert!(!verify_lecs2(&read_fixture("lecs2_k8_unshield.bin")));

    // Single-bit mutations all fail closed
    for byte in [16usize, 20, 143, 144, 160, 400, 410, 432, 440, 464, 480] {
        let mut bad = good.clone();
        bad[byte] ^= 0x01;
        assert!(!verify_lecs2(&bad), "byte {byte} bit flip must fail");
    }
    // structural mutations
    let mut bad = good.clone();
    bad[7] = 1; // flags
    assert!(!verify_lecs2(&bad));
    let mut bad = good.clone();
    bad[6] = 8; // kind
    assert!(!verify_lecs2(&bad));
    let mut bad = good.clone();
    bad[5] = 2; // version
    assert!(!verify_lecs2(&bad));
    let mut bad = good.clone();
    bad[0] = b'X'; // magic
    assert!(!verify_lecs2(&bad));
    let mut bad = good.clone();
    bad[483] ^= 0x01; // trailer
    assert!(!verify_lecs2(&bad));
    assert!(!verify_lecs2(&good[..483]));
    let mut longer = good.clone();
    longer.push(0);
    assert!(!verify_lecs2(&longer));

    // v1 LECS1 bundle never verifies as LECS2 (anti-downgrade)
    let v1_bundle = v1_fixture_bundle();
    assert_eq!(v1_bundle.len(), 404);
    assert!(!verify_lecs2(&v1_bundle));
    assert!(verify_lecs1(&v1_bundle), "v1 path must still verify the v1 fixture");
    // v1 proof bytes inside a LECS2-size buffer fail
    let mut shell = good.clone();
    shell[16..144].copy_from_slice(&v1_bundle[16..144]);
    assert!(!verify_lecs2(&shell));
    // LECW1 witness bytes are not a LECS2 bundle
    assert!(!verify_lecs2(&encode_lecw1_k2(
        0,
        &[
            lec_groth16_shielded::ActionWitness::dummy(Fr::zero(), 0, Fr::zero(), Fr::zero()),
            lec_groth16_shielded::ActionWitness::dummy(Fr::zero(), 0, Fr::zero(), Fr::zero()),
        ]
    )));
}

#[test]
fn lecs2_parse_k2_policy_error_kinds() {
    let good = read_fixture("lecs2_k2_unshield.bin");
    // fee != 0
    let mut bad = good.clone();
    bad[8] = 1;
    assert_eq!(parse_lecs2_k2(&bad).unwrap_err().kind, "FEE_NONZERO");
    // ext flipped → EXT_DATA_MISMATCH
    let mut bad = good.clone();
    bad[400] ^= 0x01;
    assert_eq!(parse_lecs2_k2(&bad).unwrap_err().kind, "EXT_DATA_MISMATCH");
    // amount bumped → Σvb mismatch → VALUE_BALANCE
    let mut bad = good.clone();
    bad[464] = bad[464].wrapping_add(1);
    assert_eq!(parse_lecs2_k2(&bad).unwrap_err().kind, "VALUE_BALANCE");
    // recipient tail non-zero → RECIPIENT_INVALID
    let mut bad = good.clone();
    bad[432 + 20] = 1;
    assert_eq!(parse_lecs2_k2(&bad).unwrap_err().kind, "RECIPIENT_INVALID");
    // recipient zero account on an exit → RECIPIENT_INVALID
    let mut bad = good.clone();
    for b in bad[432..452].iter_mut() {
        *b = 0;
    }
    assert_eq!(parse_lecs2_k2(&bad).unwrap_err().kind, "RECIPIENT_INVALID");
    // truncated → WITNESS_INVALID
    assert_eq!(parse_lecs2_k2(&good[..483]).unwrap_err().kind, "WITNESS_INVALID");
    // non-canonical ext (q) → NON_CANONICAL
    let mut q_le = hex::decode("30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001").unwrap();
    q_le.reverse();
    let mut bad = good.clone();
    bad[400..432].copy_from_slice(&q_le);
    assert_eq!(parse_lecs2_k2(&bad).unwrap_err().kind, "NON_CANONICAL");
}

#[test]
fn lecw2_parser_prover_error_kinds() {
    // LECW1 bytes → WITNESS_INVALID (V2-50)
    let lecw1 = encode_lecw1_k2(
        0,
        &[
            lec_groth16_shielded::ActionWitness::dummy(Fr::zero(), 0, Fr::zero(), Fr::zero()),
            lec_groth16_shielded::ActionWitness::dummy(Fr::zero(), 0, Fr::zero(), Fr::zero()),
        ],
    );
    let err = parse_lecw2_k2(&lecw1).unwrap_err();
    assert_eq!((err.code, err.kind), ("E-1113", "WITNESS_INVALID"));
    let good = lecw2("lecw2_k2_unshield.hex");
    assert_eq!(good.len(), 2667);
    let parsed = parse_lecw2_k2(&good).unwrap();
    assert_eq!(parsed.unshield_amount_lem, FIXTURE_UNSHIELD_LEM);
    assert_eq!(parsed.action_kind(), 1);
    assert!(parsed.actions[0].is_static);
    assert!(!parsed.actions[0].is_dummy);
    assert!(parsed.actions[1].is_dummy);

    // fee != 0 → FEE_NONZERO (header fee at bytes 9..17)
    let mut bad = good.clone();
    bad[9] = 1;
    assert_eq!(parse_lecw2_k2(&bad).unwrap_err().kind, "FEE_NONZERO");
    // recipient tail non-zero → WITNESS_INVALID (header recipient at 33..65)
    let mut bad = good.clone();
    bad[33 + 20] = 1;
    assert_eq!(parse_lecw2_k2(&bad).unwrap_err().kind, "WITNESS_INVALID");
    // Σvb != amount → VALUE_BALANCE (amount at 17..25)
    let mut bad = good.clone();
    bad[17] = bad[17].wrapping_add(1);
    assert_eq!(parse_lecw2_k2(&bad).unwrap_err().kind, "VALUE_BALANCE");
    // zz and diversified golden witnesses parse too
    assert_eq!(parse_lecw2_k2(&lecw2("lecw2_k2_zz.hex")).unwrap().action_kind(), 0);
    let div = parse_lecw2_k2(&lecw2("lecw2_k2_diversified.hex")).unwrap();
    assert!(!div.actions[0].is_static);
    assert!(!div.actions[0].d.is_zero());
    assert_eq!(
        lec_groth16_shielded::hash_diversified_pk(Fr::from(7u64), div.actions[0].d),
        lec_groth16_shielded::v2::fixtures::fixture_div_pk()
    );
}

#[test]
fn real_k2_v2_prove_flow_with_pinned_pk2_v2() {
    let compressed = fs::read(pk_path("pk2_v2_shielded_compressed.bin"))
        .expect("pk2_v2_shielded_compressed.bin must be readable from research/params/proving_key/ or apps/web/apps/wallet-pwa/public/prover/");
    assert_eq!(compressed.len(), PK2_V2_BYTES);
    assert_eq!(sha256_hex(&compressed), PK2_V2_SHA256);

    prover_drop_pk_v2(2);
    assert!(!pk_is_loaded_v2());

    // --- fail-closed pin checks & uninitialized errors before arkworks ---
    let unshield_w = lecw2("lecw2_k2_unshield.hex");
    let err = prove_shielded_bundle_lecs2(&unshield_w).unwrap_err();
    assert_eq!((err.code, err.kind), ("E-1109", "PK_NOT_INITIALIZED"), "{err}");
    let mut bad = compressed.clone();
    bad[1234] ^= 0x01;
    let err = prover_init_pk_v2(2, &bad, true).unwrap_err();
    assert_eq!((err.code, err.kind), ("E-1109", "PK_PIN_MISMATCH"), "{err}");
    let err = prover_init_pk_v2(2, &compressed[..PK2_V2_BYTES - 1], true).unwrap_err();
    assert_eq!(err.kind, "PK_PIN_MISMATCH");
    let err = load_pk_uncompressed_unchecked_v2(&compressed).unwrap_err();
    assert_eq!(err.kind, "PK_PIN_MISMATCH");
    assert!(!pk_is_loaded_v2(), "failed loads must not leave a v2 PK in the handle");
    // K=8 unsupported in the browser prover
    assert_eq!(prover_init_pk_v2(8, &[], true).unwrap_err().kind, "UNSUPPORTED_KIND");
    assert_eq!(prover_pk_uncompressed_v2(3).unwrap_err().kind, "UNSUPPORTED_KIND");
    assert_eq!(prover_pk_uncompressed_v2(2).unwrap_err().kind, "PK_NOT_INITIALIZED");

    // --- cold path: compressed → validated deserialize (native ~4 s) ---
    let t_cold = Instant::now();
    let json = prover_init_pk_v2(2, &compressed, true).unwrap();
    let cold_ms = t_cold.elapsed().as_secs_f64() * 1000.0;
    assert!(json.contains("\"ok\":true") && json.contains("\"mode\":\"compressed\""), "{json}");
    assert!(pk_is_loaded_v2());
    let uncompressed = prover_pk_uncompressed_v2(2).unwrap();
    assert_eq!(uncompressed.len(), PK2_V2_UNCOMPRESSED_BYTES);
    assert_eq!(sha256_hex(&uncompressed), PK2_V2_UNCOMPRESSED_SHA256);

    // --- drop, then warm path ---
    prover_drop_pk_v2(2);
    assert!(!pk_is_loaded_v2());
    let mut bad = uncompressed.clone();
    bad[0] ^= 0x01;
    assert_eq!(load_pk_uncompressed_unchecked_v2(&bad).unwrap_err().kind, "PK_PIN_MISMATCH");
    let t_warm = Instant::now();
    let json = prover_init_pk_v2(2, &uncompressed, false).unwrap();
    let warm_ms = t_warm.elapsed().as_secs_f64() * 1000.0;
    assert!(json.contains("\"ok\":true") && json.contains("\"mode\":\"cache\""), "{json}");
    assert!(pk_is_loaded_v2());

    // --- real K = 2 v2 prove: Unshield fixture (static branch, exit) ---
    let t_prove = Instant::now();
    let bundle = prove_shielded_bundle_lecs2(&unshield_w).unwrap();
    let prove_ms = t_prove.elapsed().as_secs_f64() * 1000.0;
    assert_eq!(bundle.len(), 484);
    assert_eq!(&bundle[0..5], b"LECS2");
    assert_eq!(bundle[5], 1);
    assert_eq!(bundle[6], 2);
    assert_eq!(bundle[7], 0);
    assert_eq!(&bundle[8..16], &0u64.to_le_bytes());
    assert_eq!(&bundle[480..484], &484u32.to_le_bytes());
    assert!(verify_lecs2(&bundle), "self-verify must accept the generated LECS2 bundle");
    let parsed = parse_lecs2_k2(&bundle).unwrap();
    assert_eq!(parsed.unshield_amount_lem, FIXTURE_UNSHIELD_LEM);
    assert_eq!(parsed.deadline_height, 0);
    assert_eq!(parsed.fee_lem, 0);
    assert_eq!(parsed.recipient_pkh_32, lec_groth16_shielded::v2::fixtures::fixture_recipient_pkh_32());
    assert_eq!(le_hex(&parsed.ext_data_hash), GOLDEN_EXIT_EXT_LE_HEX);
    // action public words match the deterministic fixture inputs (same witness!)
    let inputs2 = read_fixture("inputs2_v2_shielded.bin");
    assert_eq!(&bundle[144..400], &inputs2[32..288]);
    assert_eq!(&bundle[400..432], &inputs2[288..320]);
    // real proof via ShieldedVerifier against embedded vk2_v2
    let vk = deserialize_vk(VK2_V2_BYTES).unwrap();
    let proof = deserialize_proof(&bundle[16..144]).unwrap();
    let verifier = ShieldedVerifier::from_vk(&vk);
    assert_eq!(verifier.n_public_inputs(), 10);
    assert!(verifier.verify(&proof, &parsed.public_inputs).unwrap());
    // fixture proof differs from the CSPRNG proof but also verifies
    let fixture_proof = read_fixture("proof2_v2_shielded.bin");
    assert_ne!(&bundle[16..144], &fixture_proof[..]);

    // --- second prove: fresh CSPRNG randomness → different proof, same public inputs ---
    let bundle2 = prove_shielded_bundle_lecs2(&unshield_w).unwrap();
    assert_eq!(bundle2.len(), 484);
    assert_ne!(&bundle[16..144], &bundle2[16..144]);
    assert_eq!(&bundle[144..484], &bundle2[144..484]);
    assert!(verify_lecs2(&bundle2));

    // tampered bundle rejected
    let mut tampered = bundle.clone();
    tampered[20] ^= 0x01;
    assert!(!verify_lecs2(&tampered));

    // --- z→z witness (kind 0x00, null exit) and diversified branch witness ---
    let zz_bundle = prove_shielded_bundle_lecs2(&lecw2("lecw2_k2_zz.hex")).unwrap();
    assert_eq!(zz_bundle.len(), 484);
    assert!(verify_lecs2(&zz_bundle));
    assert_eq!(le_hex(&parse_lecs2_k2(&zz_bundle).unwrap().ext_data_hash), GOLDEN_ZZ_EXT_LE_HEX);
    let div_bundle = prove_shielded_bundle_lecs2(&lecw2("lecw2_k2_diversified.hex")).unwrap();
    assert_eq!(div_bundle.len(), 484);
    assert!(verify_lecs2(&div_bundle));
    assert_eq!(&div_bundle[144..400], &read_fixture("inputs2_v2_diversified_shielded.bin")[32..288]);

    // --- nk_B != nk_A: edit the witness nk field (action0 nk at 65+113 = 178) ---
    // and recompute nothing → circuit ownership/nf mismatch → E-1113 UNSATISFIABLE.
    let mut wrong_nk = unshield_w.clone();
    wrong_nk[178] = 8; // nk 7 → 8 (canonical small Fr)
    let t_unsat = Instant::now();
    let err = prove_shielded_bundle_lecs2(&wrong_nk).unwrap_err();
    let unsat_ms = t_unsat.elapsed().as_secs_f64() * 1000.0;
    assert_eq!((err.code, err.kind), ("E-1113", "UNSATISFIABLE"), "{err}");

    // forged anchor → UNSATISFIABLE as well
    let mut forged = unshield_w.clone();
    forged[65 + 1] ^= 0x01; // action0 anchor first byte
    let err = prove_shielded_bundle_lecs2(&forged).unwrap_err();
    assert_eq!((err.code, err.kind), ("E-1113", "UNSATISFIABLE"), "{err}");

    // --- witness-level errors are caught before proving ---
    let mut fee_bad = unshield_w.clone();
    fee_bad[9] = 1;
    assert_eq!(prove_shielded_bundle_lecs2(&fee_bad).unwrap_err().kind, "FEE_NONZERO");
    let mut tail_bad = unshield_w.clone();
    tail_bad[33 + 20] = 1;
    assert_eq!(prove_shielded_bundle_lecs2(&tail_bad).unwrap_err().kind, "WITNESS_INVALID");
    let mut sum_bad = unshield_w.clone();
    sum_bad[17] = sum_bad[17].wrapping_add(1);
    assert_eq!(prove_shielded_bundle_lecs2(&sum_bad).unwrap_err().kind, "VALUE_BALANCE");
    // LECW1 witness passed to prove_lecs2 → WITNESS_INVALID
    let lecw1 = encode_lecw1_k2(
        0,
        &[
            lec_groth16_shielded::ActionWitness::dummy(Fr::zero(), 0, Fr::zero(), Fr::zero()),
            lec_groth16_shielded::ActionWitness::dummy(Fr::zero(), 0, Fr::zero(), Fr::zero()),
        ],
    );
    assert_eq!(prove_lecs2(&lecw1).unwrap_err().kind, "WITNESS_INVALID");

    // --- drop semantics ---
    prover_drop_pk_v2(2);
    assert!(!pk_is_loaded_v2());
    let err = prove_shielded_bundle_lecs2(&unshield_w).unwrap_err();
    assert_eq!(err.kind, "PK_NOT_INITIALIZED");

    // --- v1 flow still green in the same process (untouched exports) ---
    let v1_bundle = v1_fixture_bundle();
    assert!(verify_lecs1(&v1_bundle));

    println!(
        "native K=2 v2: cold(compress+validated deserialize) {cold_ms:.0} ms, warm(init_pk_v2 cache) {warm_ms:.0} ms, prove#1 {prove_ms:.0} ms, nk_B!=nk_A reject {unsat_ms:.0} ms, v1+LECS1 still ok, wasm not measured here"
    );
    let _ = testnet_domain_id();
    let _ = GOLDEN_DIV_PK_NK7_LE_HEX;
}
