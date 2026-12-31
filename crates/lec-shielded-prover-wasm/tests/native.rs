//! Native (host-target) tests for `lec-shielded-prover-wasm`.
//!
//! These exercise the exact code paths compiled into the `.wasm`:
//! pinned `pk2`/`vk2` artifacts from `research/params/proving_key/` + the
//! `lec-groth16-shielded` fixtures, the `LECW1` parser, the canonical 404-byte
//! `LECS1` encoder/verifier, and a **real K = 2 Groth16 proof** produced through
//! `decompress_and_serialize_pk` → `prover_pk_uncompressed` → warm
//! `load_pk_uncompressed_unchecked` → `prove_shielded_bundle_lecs1`.

use ark_bn254::Fr;
use ark_ff::Zero;
use lec_groth16_shielded::{
    deserialize_proof, deserialize_vk, empty_merkle_root, fr_to_le_bytes, hash_cm, hash_ivk,
    public_inputs_from_bytes, serialize_proof, single_leaf_merkle_path, testnet_domain_id,
    ActionWitness, ShieldedActionCircuit, ShieldedVerifier,
};
use lec_shielded_prover_wasm::*;
use std::fs;
use std::path::PathBuf;
use std::time::Instant;

const UNIT: u64 = 100_000_000;

fn repo_path(rel: &str) -> PathBuf {
    let mut p = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    p.push("../..");
    p.push(rel);
    p
}

fn fixtures_dir() -> PathBuf {
    repo_path("crates/lec-groth16-shielded/fixtures")
}

fn note(seed: u64) -> (Fr, Fr, Fr, Fr, Fr, Fr) {
    (
        Fr::from(1000 + seed),
        Fr::from(2000 + seed),
        Fr::from(3000 + seed),
        Fr::from(4000 + seed),
        Fr::from(5000 + seed),
        Fr::from(6000 + seed),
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

/// The exact K = 2 fixture witness (`manifest.json`: action0 spend 10 LEC → 6.5 LEC,
/// action1 dummy output 3.5 LEC, fee 0).
fn fixture_actions() -> [ActionWitness; 2] {
    [
        spend_witness(10 * UNIT, 650_000_000, 7, 1),
        dummy_witness(350_000_000, 2),
    ]
}

#[test]
fn pins_embedded_vk_and_fixture_bundle_verify() {
    assert_eq!(
        pk_sha256_pin(),
        "e7107e874cc0e02bfab63bc7450a7fb7e704290343dc6951d7358e31e94cf877"
    );
    assert_eq!(
        vk2_sha256_pin(),
        "7fb92c5dcfbf6657d96036c28fd5aee784115a0a827a439d43b601c91a02832f"
    );
    assert_eq!(
        pk_uncompressed_sha256_pin(),
        "c3a0658a5f5dc8297a64b4cac531549ce46bede99876209e8f30c776ac09da0a"
    );
    assert_eq!(PK2_BYTES, 7_496_816);
    assert_eq!(PK2_UNCOMPRESSED_BYTES, 14_993_584);
    assert_eq!(VK2_BYTES.len(), 552);
    assert_eq!(LECW1_K2_BYTES, 2_555);
    assert_eq!(LECS1_K2_BYTES, 404);
    assert_eq!(LECS1_DOMAIN_ID, 5_505_025);
    assert_eq!(SHIELDED_DOMAIN_ID, 5_505_025);
    verify_vk_pin().expect("embedded vk2 pin must match");
    assert_eq!(sha256_hex(VK2_BYTES), VK2_SHA256);
    assert_eq!(
        sha256_hex(b"abc"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    let version = prover_version();
    assert!(version.starts_with("lec-shielded-prover-wasm/1 (K=2, vk 7fb92c5d"), "{version}");

    // The existing Rust fixture proof + public inputs `(proof2_shielded.bin,
    // inputs2_shielded.bin)` re-encoded by our canonical encoder must verify, and must
    // be byte-identical to `shieldedFixtureToBundle` in apps/cloud/src/shielded-v1.ts.
    let proof2 = fs::read(fixtures_dir().join("proof2_shielded.bin")).unwrap();
    let inputs2 = fs::read(fixtures_dir().join("inputs2_shielded.bin")).unwrap();
    assert_eq!(proof2.len(), 128);
    assert_eq!(inputs2.len(), 9 * 32);
    let inputs: Vec<Fr> = public_inputs_from_bytes(&inputs2).unwrap();
    let bundle = encode_lecs1_k2(0, &proof2, &inputs).unwrap();
    assert_eq!(bundle.len(), 404);
    assert_eq!(&bundle[0..5], b"LECS1");
    assert_eq!(bundle[5], 1);
    assert_eq!(bundle[6], 2);
    assert_eq!(bundle[7], 0);
    assert_eq!(&bundle[8..16], &0u64.to_le_bytes());
    assert_eq!(&bundle[16..144], &proof2[..]);
    // action public words = fixture inputs without the domain_id header word
    assert_eq!(&bundle[144..400], &inputs2[32..288]);
    assert_eq!(&bundle[400..404], &404u32.to_le_bytes());
    assert!(verify_lecs1(&bundle), "fixture LECS1 must verify against pinned vk2");
    let parsed = parse_lecs1_k2(&bundle).unwrap();
    assert_eq!(parsed.fee_lem, 0);
    assert_eq!(parsed.public_inputs, inputs);

    // Negative mutations of the fixture bundle must all fail closed.
    let mut bad = bundle.clone();
    bad[16] ^= 0x01; // proof bit-flip
    assert!(!verify_lecs1(&bad));
    let mut bad = bundle.clone();
    bad[8] = 1; // fee_lem != Σ value_balance
    let err = parse_lecs1_k2(&bad).unwrap_err();
    assert_eq!((err.code, err.kind), ("E-1113", "VALUE_BALANCE"));
    assert!(!verify_lecs1(&bad));
    let mut bad = bundle.clone();
    bad[5] = 2; // wire version
    assert!(!verify_lecs1(&bad));
    let mut bad = bundle.clone();
    bad[6] = 8; // bundle kind K=8
    assert!(!verify_lecs1(&bad));
    let mut bad = bundle.clone();
    bad[7] = 1; // reserved flags
    assert!(!verify_lecs1(&bad));
    let mut bad = bundle.clone();
    *bad.last_mut().unwrap() ^= 0x01; // total_len trailer
    assert!(!verify_lecs1(&bad));
    let mut bad = bundle.clone();
    bad[200] ^= 0x01; // action public input tamper
    assert!(!verify_lecs1(&bad));
    assert!(!verify_lecs1(&bundle[..403]));
    let mut long = bundle.clone();
    long.push(0);
    assert!(!verify_lecs1(&long));
}

#[test]
fn lecw1_parser_is_strict_and_matches_fixture_public_inputs() {
    let actions = fixture_actions();
    let witness = encode_lecw1_k2(0, &actions);
    assert_eq!(witness.len(), LECW1_K2_BYTES);
    assert_eq!(witness.len(), 2_555);
    let parsed = parse_lecw1_k2(&witness).unwrap();
    assert_eq!(parsed.fee_lem, 0);
    assert_eq!(parsed.actions[0].nf, actions[0].nf);
    assert_eq!(parsed.actions[0].cm_out, actions[0].cm_out);
    assert_eq!(parsed.actions[1].nf, Fr::zero());
    assert!(parsed.actions[1].is_dummy);
    assert_eq!(parsed.actions[1].cm_out, actions[1].cm_out);

    // The parsed witness reproduces the fixture public inputs byte-for-byte.
    let circuit = ShieldedActionCircuit::<2>::new(
        testnet_domain_id(),
        vec![parsed.actions[0].clone(), parsed.actions[1].clone()],
    );
    let inputs2 = fs::read(fixtures_dir().join("inputs2_shielded.bin")).unwrap();
    assert_eq!(public_inputs_bytes(&circuit.public_inputs()), inputs2);

    // Header mutations.
    let invalid = |bytes: &[u8]| {
        let err = parse_lecw1_k2(bytes).err().expect("must reject");
        assert_eq!((err.code, err.kind), ("E-1113", "WITNESS_INVALID"), "{err}");
    };
    let mut bad = witness.clone();
    bad[0] = b'X';
    invalid(&bad);
    let mut bad = witness.clone();
    bad[5] = 2;
    invalid(&bad);
    let mut bad = witness.clone();
    bad[6] = 8;
    invalid(&bad);
    let mut bad = witness.clone();
    bad[7] = 1; // reserved u16 != 0
    invalid(&bad);
    let mut bad = witness.clone();
    bad.push(0);
    invalid(&bad);
    invalid(&witness[..witness.len() - 1]);

    // Action flag bit 1 set → reserved flag bits must be 0.
    let mut bad = witness.clone();
    bad[17] |= 0x02;
    invalid(&bad);

    // Non-canonical Fr (>= q): overwrite action[0].anchor with q itself (LE).
    let mut q_le = hex::decode("30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001")
        .unwrap();
    q_le.reverse();
    let mut bad = witness.clone();
    bad[18..50].copy_from_slice(&q_le);
    invalid(&bad);
    // q + 1 also rejected.
    let mut bad = witness.clone();
    let mut q_plus_1 = q_le.clone();
    q_plus_1[0] = q_plus_1[0].wrapping_add(1);
    bad[18..50].copy_from_slice(&q_plus_1);
    invalid(&bad);

    // Dummy action must carry zeroed unused witness fields: set value_in = 1.
    let dummy_off = 17 + LECW1_ACTION_BYTES;
    let mut bad = witness.clone();
    bad[dummy_off + 1 + 32] = 1;
    invalid(&bad);
    // Dummy merkle_index != 0 (offset: flags1 + anchor32 + 8 + 8 + 32*4 + 32*32).
    let dummy_index_off = dummy_off + 1 + 32 + 8 + 8 + 128 + 1024;
    let mut bad = witness.clone();
    bad[dummy_index_off] = 1;
    invalid(&bad);

    // VALUE_BALANCE is checked before the (expensive) prove and does not need a PK.
    prover_drop_pk(2);
    let mut bad = witness.clone();
    bad[9] = 1; // fee_lem = 1, Σ value_balance = 0
    let err = prove_shielded_bundle_lecs1(&bad).unwrap_err();
    assert_eq!((err.code, err.kind), ("E-1113", "VALUE_BALANCE"), "{err}");

    // Prove without a loaded PK → E-1109 PK_NOT_INITIALIZED.
    let err = prove_shielded_bundle_lecs1(&witness).unwrap_err();
    assert_eq!((err.code, err.kind), ("E-1109", "PK_NOT_INITIALIZED"), "{err}");
    // K=8 is not supported by this build.
    assert_eq!(
        prover_init_pk(8, &[], true).unwrap_err().kind,
        "UNSUPPORTED_KIND"
    );
    assert_eq!(prover_pk_uncompressed(3).unwrap_err().kind, "UNSUPPORTED_KIND");
    // No PK → prover_pk_uncompressed fails closed too.
    assert_eq!(prover_pk_uncompressed(2).unwrap_err().kind, "PK_NOT_INITIALIZED");
}

#[test]
fn derive_shielded_keys_and_note_cm_follow_blueprint() {
    use hkdf::Hkdf;
    use sha2::Sha256;

    let seed = [0x11u8; 32];
    let seed_hex = hex::encode(seed);
    let out = derive_shielded_keys(&seed_hex, 0).unwrap();
    let out2 = derive_shielded_keys(&seed_hex, 0).unwrap();
    assert_eq!(out, out2, "deterministic");
    let out_acct1 = derive_shielded_keys(&seed_hex, 1).unwrap();
    assert_ne!(out, out_acct1, "account is bound into HKDF info");

    // Independent recomputation of blueprint §3.6.
    let hk = Hkdf::<Sha256>::new(None, &seed);
    let mut info = b"LEC_SHIELDED_BN254_KEYS_V1".to_vec();
    info.extend_from_slice(&0u32.to_le_bytes());
    let mut okm = [0u8; 64];
    hk.expand(&info, &mut okm).unwrap();
    let nsk = <Fr as ark_ff::PrimeField>::from_le_bytes_mod_order(&okm[..32]);
    let nk = hash_ivk(nsk, Fr::zero());
    let owner_pk = hash_ivk(nk, Fr::from(1u64));
    let expected = format!(
        "{{\"nk\":\"{}\",\"owner_pk\":\"{}\"}}",
        hex::encode(fr_to_le_bytes(&nk)),
        hex::encode(fr_to_le_bytes(&owner_pk))
    );
    assert_eq!(out, expected);

    // 0x-prefixed seed accepted.
    assert_eq!(derive_shielded_keys(&format!("0x{seed_hex}"), 0).unwrap(), expected);
    // Bad seeds rejected.
    assert_eq!(
        derive_shielded_keys("zz", 0).unwrap_err().kind,
        "WITNESS_INVALID"
    );
    assert_eq!(
        derive_shielded_keys("00112233", 0).unwrap_err().kind,
        "WITNESS_INVALID"
    );

    // note_cm = Poseidon1(Cm, [value, owner_pk, rho, rcm]) as 32-byte LE hex.
    let rho = fr_to_le_bytes(&Fr::from(42u64));
    let rcm = fr_to_le_bytes(&Fr::from(77u64));
    let cm_hex = note_cm(123_456, &hex::encode(fr_to_le_bytes(&owner_pk)), &hex::encode(rho), &hex::encode(rcm)).unwrap();
    let cm = hash_cm(Fr::from(123_456u64), owner_pk, Fr::from(42u64), Fr::from(77u64));
    assert_eq!(cm_hex, hex::encode(fr_to_le_bytes(&cm)));
    // non-canonical owner_pk (q) rejected
    let q_be = "30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001";
    let mut q_bytes = hex::decode(q_be).unwrap();
    q_bytes.reverse();
    let err = note_cm(1, &hex::encode(&q_bytes), &hex::encode(rho), &hex::encode(rcm)).unwrap_err();
    assert_eq!(err.kind, "WITNESS_INVALID");
}

#[test]
fn real_k2_prove_flow_with_pinned_pk2_and_lecs1_verification() {
    let compressed = fs::read(repo_path(
        "research/params/proving_key/pk2_shielded_compressed.bin",
    ))
    .expect("pk2_shielded_compressed.bin must exist in research/params/proving_key/");
    assert_eq!(compressed.len(), PK2_BYTES);
    assert_eq!(sha256_hex(&compressed), PK2_SHA256);

    prover_drop_pk(2);
    assert!(!pk_is_loaded());

    // --- pin checks fail closed before touching arkworks ---
    let mut bad = compressed.clone();
    bad[1234] ^= 0x01;
    let err = decompress_and_serialize_pk(&bad).unwrap_err();
    assert_eq!((err.code, err.kind), ("E-1109", "PK_PIN_MISMATCH"), "{err}");
    let err = decompress_and_serialize_pk(&compressed[..PK2_BYTES - 1]).unwrap_err();
    assert_eq!(err.kind, "PK_PIN_MISMATCH");
    let err = load_pk_uncompressed_unchecked(&compressed).unwrap_err();
    assert_eq!(err.kind, "PK_PIN_MISMATCH");
    assert!(!pk_is_loaded(), "failed loads must not leave a PK in the handle");

    // --- cold path: compressed → validated deserialize → uncompressed bytes ---
    let t_cold = Instant::now();
    let uncompressed = decompress_and_serialize_pk(&compressed).unwrap();
    let cold_ms = t_cold.elapsed().as_secs_f64() * 1000.0;
    assert_eq!(uncompressed.len(), PK2_UNCOMPRESSED_BYTES);
    assert_eq!(sha256_hex(&uncompressed), PK2_UNCOMPRESSED_SHA256);
    assert!(pk_is_loaded());

    // prover_pk_uncompressed(kind=2) returns the same canonical bytes (Cache API frame).
    let export = prover_pk_uncompressed(2).unwrap();
    assert_eq!(export.len(), PK2_UNCOMPRESSED_BYTES);
    assert_eq!(sha256_hex(&export), PK2_UNCOMPRESSED_SHA256);
    assert_eq!(export, uncompressed);

    // --- drop, then warm path (~53 ms in wasm): pin-checked unchecked load ---
    prover_drop_pk(2);
    assert!(!pk_is_loaded());
    let mut bad = uncompressed.clone();
    bad[0] ^= 0x01;
    let err = load_pk_uncompressed_unchecked(&bad).unwrap_err();
    assert_eq!(err.kind, "PK_PIN_MISMATCH");
    let t_warm = Instant::now();
    let json = prover_init_pk(2, &uncompressed, false).unwrap();
    let warm_ms = t_warm.elapsed().as_secs_f64() * 1000.0;
    assert!(json.contains("\"ok\":true") && json.contains("\"mode\":\"cache\""), "{json}");
    assert!(pk_is_loaded());

    // --- real K = 2 prove through the public wasm API ---
    let actions = fixture_actions();
    let witness = encode_lecw1_k2(0, &actions);
    let t_prove = Instant::now();
    let bundle = prove_shielded_bundle_lecs1(&witness).unwrap();
    let prove_ms = t_prove.elapsed().as_secs_f64() * 1000.0;
    assert_eq!(bundle.len(), 404);
    assert!(verify_lecs1(&bundle), "self-verify must accept the generated bundle");

    // canonical wire: action public inputs are byte-identical to the fixture inputs
    let inputs2 = fs::read(fixtures_dir().join("inputs2_shielded.bin")).unwrap();
    assert_eq!(&bundle[144..400], &inputs2[32..288]);

    // real proof (fresh CSPRNG) differs from the deterministic fixture proof but
    // verifies directly through `lec-groth16-shielded::ShieldedVerifier`.
    let proof_fixture = fs::read(fixtures_dir().join("proof2_shielded.bin")).unwrap();
    assert_ne!(&bundle[16..144], &proof_fixture[..]);
    let parsed = parse_lecs1_k2(&bundle).unwrap();
    assert_eq!(parsed.fee_lem, 0);
    let vk = deserialize_vk(VK2_BYTES).unwrap();
    let proof = deserialize_proof(&bundle[16..144]).unwrap();
    assert_eq!(serialize_proof(&proof), bundle[16..144]);
    let verifier = ShieldedVerifier::from_vk(&vk);
    assert_eq!(verifier.n_public_inputs(), 9);
    assert!(verifier.verify(&proof, &parsed.public_inputs).unwrap());
    // Wrong public input must fail.
    let mut tampered_inputs = parsed.public_inputs.clone();
    tampered_inputs[2] += Fr::from(1u64);
    assert!(!verifier.verify(&proof, &tampered_inputs).unwrap());

    // --- CSPRNG: a second proof of the identical witness differs and verifies ---
    let bundle2 = prove_shielded_bundle_lecs1(&witness).unwrap();
    assert_eq!(bundle2.len(), 404);
    assert_ne!(
        &bundle[16..144],
        &bundle2[16..144],
        "two proofs of the same witness must not share proof bytes (r, s must be fresh)"
    );
    assert!(verify_lecs1(&bundle2));

    // --- cold-path JSON API + drop semantics ---
    prover_drop_pk(2);
    let t_init = Instant::now();
    let json = prover_init_pk(2, &compressed, true).unwrap();
    let init_ms = t_init.elapsed().as_secs_f64() * 1000.0;
    assert!(json.contains("\"ok\":true") && json.contains("\"mode\":\"compressed\""), "{json}");
    assert!(pk_is_loaded());
    prover_drop_pk(2);
    let err = prove_shielded_bundle_lecs1(&witness).unwrap_err();
    assert_eq!(err.kind, "PK_NOT_INITIALIZED");

    // --- unsatisfiable witness (forged anchor) → E-1113 UNSATISFIABLE ---
    load_pk_uncompressed_unchecked(&uncompressed).unwrap();
    let mut forged = actions[0].clone();
    forged.anchor += Fr::from(1u64);
    let forged_witness = encode_lecw1_k2(0, &[forged, actions[1].clone()]);
    let t_forged = Instant::now();
    let err = prove_shielded_bundle_lecs1(&forged_witness).unwrap_err();
    let forged_ms = t_forged.elapsed().as_secs_f64() * 1000.0;
    assert_eq!((err.code, err.kind), ("E-1113", "UNSATISFIABLE"), "{err}");
    prover_drop_pk(2);

    println!(
        "native K=2: cold(compress+validated deserialize+uncompressed export) {cold_ms:.0} ms, warm(init_pk unchecked) {warm_ms:.0} ms, compressed init_pk {init_ms:.0} ms, prove#1 {prove_ms:.0} ms, forged-reject {forged_ms:.0} ms, wasm not measured here"
    );
}
