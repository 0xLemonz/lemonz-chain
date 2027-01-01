//! Native (host-target) tests for the Phase 14B **MASP v3** prover code paths:
//! pinned `pk2_v3` / `pk_mint_v3` / `vk2_v3` / `vk_mint_v3` artifacts, `LECW3`/
//! `LECW3F`/`LEMW3` parsers, canonical 420-byte `LECS3` + 388-byte `LECM3`
//! encoder/verifier, and **real Groth16 proofs** through `prover_init_pk_v3` →
//! `prove_lecs3` / `prove_lecm3` → `verify_lecs3` / `verify_lecm3`.
//!
//! Every v1 (`tests/native.rs`) and v2 (`tests/native_v2.rs`) test stays untouched.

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

fn hex_fixture(name: &str) -> Vec<u8> {
    let s = fs::read_to_string(fixtures_dir().join(name)).unwrap_or_else(|e| panic!("{name}: {e}"));
    hex::decode(s.trim()).unwrap()
}

const GENESIS_HEX: &str = "997ac206c5c151922e4346b7c9fa77787a9c9d9ef393688d62cccc7503ba0c64";

fn genesis() -> [u8; 32] {
    let mut out = [0u8; 32];
    out.copy_from_slice(&hex::decode(GENESIS_HEX).unwrap());
    out
}

#[test]
fn v3_pins_and_constants() {
    assert_eq!(
        pk_v3_sha256_pin(SLOT_V3).unwrap(),
        "0f0d17c9f92c8c999256a055fb9e088881d9c922075a53f5dede9b026c37146d"
    );
    assert_eq!(
        pk_v3_uncompressed_sha256_pin(SLOT_V3).unwrap(),
        "6ca1403065d3cd2fa6bdad115d3eb2934ffe3142061a12938c19c48fb6dc2852"
    );
    assert_eq!(
        vk_v3_sha256_pin(SLOT_V3).unwrap(),
        "03d137e3d88bc53eab026e46530b69a521b3db2cc5fa91023a2da6e17e7bf315"
    );
    assert_eq!(
        pk_v3_sha256_pin(SLOT_MINT).unwrap(),
        "c154469935e0cfce7897d0984e894c16cfae8bf1d4ed75cb60f4be3e31834b18"
    );
    assert_eq!(
        pk_v3_uncompressed_sha256_pin(SLOT_MINT).unwrap(),
        "8ba0ef2071bd048485eb9e1ee25f7b1da0838b9ab3a5b8c3fbc6d3e7b03e0b4f"
    );
    assert_eq!(
        vk_v3_sha256_pin(SLOT_MINT).unwrap(),
        "66cb9bee914c71a6c1188e8928393caedcc2c543648039d12541c614cd20b30f"
    );
    assert_eq!(PK2_V3_BYTES, 8_007_376);
    assert_eq!(PK2_V3_UNCOMPRESSED_BYTES, 16_014_704);
    assert_eq!(PK_MINT_V3_BYTES, 368_880);
    assert_eq!(PK_MINT_V3_UNCOMPRESSED_BYTES, 737_712);
    assert_eq!(VK2_V3_BYTES.len(), 584);
    assert_eq!(VK_MINT_V3_BYTES.len(), 456);
    assert_eq!(SHIELDED_V3_DOMAIN_ID, 5_505_027);
    assert_eq!(SHIELDED_MINT_V3_DOMAIN_ID, 5_505_028);
    assert_eq!(pk_v3_compressed_bytes(SLOT_V3).unwrap(), 8_007_376);
    assert_eq!(pk_v3_compressed_bytes(SLOT_MINT).unwrap(), 368_880);
    assert_eq!(pk_v3_uncompressed_bytes(SLOT_V3).unwrap(), 16_014_704);
    assert_eq!(pk_v3_uncompressed_bytes(SLOT_MINT).unwrap(), 737_712);
    verify_vk_pin_v3(SLOT_V3).expect("embedded vk2_v3 pin");
    verify_vk_pin_v3(SLOT_MINT).expect("embedded vk_mint_v3 pin");
    assert_eq!(VK2_V3_BYTES, read_fixture("vk2_v3.bin").as_slice());
    assert_eq!(VK_MINT_V3_BYTES, read_fixture("vk_mint_v3.bin").as_slice());
    assert_eq!(sha256_hex(VK2_V3_BYTES), VK2_V3_SHA256);
    assert_eq!(sha256_hex(VK_MINT_V3_BYTES), VK_MINT_V3_SHA256);
    let version = prover_version_v3();
    assert!(
        version.starts_with("lec-shielded-prover-wasm/3 (v3 K=2 vk 03d137e3"),
        "{version}"
    );
    // unsupported slot fails closed
    assert_eq!(pk_v3_sha256_pin(2).unwrap_err().kind, "UNSUPPORTED_KIND");
    assert_eq!(verify_vk_pin_v3(9).unwrap_err().kind, "UNSUPPORTED_KIND");
    // v1 / v2 pins untouched
    assert_eq!(
        pk_sha256_pin_v2(),
        "205fa4b3ce2272b5e8f3aa0fbdbce7574fb5ce1ad0fde7be2803441b3b36a457"
    );
    assert_eq!(
        vk2_sha256_pin_v2(),
        "0e246ab99253f8ee3a744965a3aba9e3b1fad00fef994dd307b539e1121ef6d4"
    );
    assert_eq!(
        pk_sha256_pin(),
        "e7107e874cc0e02bfab63bc7450a7fb7e704290343dc6951d7358e31e94cf877"
    );
    verify_vk_pin_v2().expect("v2 vk pin still matches");
    verify_vk_pin().expect("v1 vk pin still matches");
    assert!(prover_version_v2().starts_with("lec-shielded-prover-wasm/2"));
    assert!(prover_version().starts_with("lec-shielded-prover-wasm/1"));
    assert_eq!(LECS3_K2_BYTES, 420);
    assert_eq!(LECM3_BYTES, 388);
}

#[test]
fn lecs3_fixture_verify_and_tamper_matrix() {
    for name in [
        "lecs3_k2_transfer_lec.bin",
        "lecs3_k2_transfer_token.bin",
        "lecs3_k2_transfer_legacy.bin",
        "lecs3_k2_burn_sample.bin",
        "lecs3_k2_fee_burn.bin",
    ] {
        let bundle = read_fixture(name);
        assert_eq!(bundle.len(), 420);
        assert!(verify_lecs3(&bundle), "{name} must verify");
        verify_lecs3_result(&bundle).unwrap_or_else(|e| panic!("{name}: {e}"));
    }
    let good = read_fixture("lecs3_k2_transfer_lec.bin");
    let parsed = parse_lecs3_k2(&good).unwrap();
    assert_eq!(parsed.action_kind, 0);
    assert_eq!(parsed.pool_out, 0);
    assert_eq!(parsed.asset_id, [0u8; 32]);
    assert_eq!(parsed.public_inputs.len(), 10);
    // fee bundle is rejected by the strict standalone parser but accepted by the
    // self-check (fee shape) — cloud enforces the feeExt create binding.
    let fee = read_fixture("lecs3_k2_fee_burn.bin");
    assert_eq!(
        parse_lecs3_k2(&fee).unwrap_err().kind,
        "FEE_BURN_REQUIRES_CREATE"
    );
    assert_eq!(
        parse_lecs3_k2_any_shape(&fee).unwrap().1,
        Lecs3Kind::FeeBurnShape
    );
    assert!(verify_lecs3(&fee));
    // encode roundtrip: rebuild the exact fixture from parsed fields
    let re = encode_lecs3_k2(
        parsed.fee_lem,
        &parsed.proof,
        &parsed.public_inputs,
        &parsed.asset_id,
        parsed.deadline_height,
    )
    .unwrap();
    assert_eq!(re, good);
    // single-bit mutations fail closed
    for byte in [16usize, 24, 100, 144, 160, 336, 368, 376, 384, 416] {
        let mut bad = good.clone();
        bad[byte] ^= 0x01;
        assert!(!verify_lecs3(&bad), "flip at {byte} must fail");
    }
    assert!(!verify_lecs3(&good[..419]));
    let mut trailing = good.clone();
    trailing.push(0);
    assert!(!verify_lecs3(&trailing));
    // v2 / v1 bundles rejected
    assert!(!verify_lecs3(&read_fixture("lecs2_k2_zz.bin")));
    assert!(!verify_lecs3(&read_fixture("bad_lecs3_k2_transfer_proof_bitflip.bin")));
    assert!(!verify_lecs3(&read_fixture("bad_lecs3_k2_burn_ext_flip.bin")));
    // wrong lengths / bad args
    assert_eq!(
        encode_lecs3_k2(0, &[0u8; 127], &parsed.public_inputs, &[0u8; 32], 0)
            .unwrap_err()
            .kind,
        "WIRE_LEN_INVALID"
    );
    assert_eq!(
        encode_lecs3_k2(0, &parsed.proof, &parsed.public_inputs[..9], &[0u8; 32], 0)
            .unwrap_err()
            .kind,
        "WITNESS_INVALID"
    );
}

#[test]
fn lecm3_fixture_verify_and_tamper_matrix() {
    let good = read_fixture("lecm3_faucet.bin");
    assert_eq!(good.len(), 388);
    let g = genesis();
    assert!(verify_lecm3_with_genesis(&good, &g));
    verify_lecm3_result(&good, &g).expect("lecm3 faucet");
    let parsed = parse_lecm3_faucet(&good, &g).unwrap();
    assert_eq!(parsed.public_inputs.len(), 6);
    assert_eq!(parsed.pool_in, 1_000_000_000);
    assert_eq!(parsed.nonce, 42);
    // wrong genesis hash fails
    let mut g2 = g;
    g2[0] ^= 1;
    assert!(!verify_lecm3_with_genesis(&good, &g2));
    // invalid genesis hex string decodes to an error (JS wrapper returns false)
    assert!(decode_genesis_hash_hex("zz").is_err());
    assert!(decode_genesis_hash_hex("00112233").is_err());
    assert!(decode_genesis_hash_hex(GENESIS_HEX).is_ok());
    assert!(decode_genesis_hash_hex(&format!("0x{GENESIS_HEX}")).is_ok());
    // tamper matrix
    // (faucet_pk / voucher_sig bytes are signature-envelope fields verified by the cloud;
    // they are not public inputs of MintNoteCircuit.)
    for byte in [16usize, 100, 144, 176, 208, 240, 272, 280, 384] {
        let mut bad = good.clone();
        bad[byte] ^= 0x01;
        assert!(!verify_lecm3_with_genesis(&bad, &g), "flip at {byte} must fail");
    }
    assert!(!verify_lecm3_with_genesis(&good[..387], &g));
    let mut trailing = good.clone();
    trailing.push(0);
    assert!(!verify_lecm3_with_genesis(&trailing, &g));
    // token proof inside the faucet wire fails verification
    let mut bad = good.clone();
    bad[16..144].copy_from_slice(&read_fixture("proof_mint_v3_token.bin"));
    assert!(!verify_lecm3_with_genesis(&bad, &g));
}

#[test]
fn v3_witness_parsers_reject_and_roundtrip() {
    let w = hex_fixture("lecw3_k2_transfer_lec.hex");
    assert_eq!(w.len(), 2_795);
    let p = lec_groth16_shielded::v3::parse_lecw3_k2(&w).unwrap();
    assert_eq!(p.action_kind, 0);
    let fw = hex_fixture("lecw3f_k2_fee_burn.hex");
    assert_eq!(fw.len(), 2_859);
    let fp = lec_groth16_shielded::v3::parse_lecw3_fee_k2(&fw).unwrap();
    assert_eq!(fp.action_kind, 2);
    assert_eq!(fp.pool_out, 500_000_000);
    let mw = hex_fixture("lemw3_faucet.hex");
    assert_eq!(mw.len(), 368);
    let mp = lec_groth16_shielded::v3::parse_lemw3(&mw).unwrap();
    assert_eq!(mp.pool_in, 1_000_000_000);
    assert_eq!(mp.auth_digest, lec_groth16_shielded::v3::voucher_digest_v3(
        &mp.genesis_hash,
        mp.nonce,
        mp.pool_in,
        mp.expiry_height
    ));
    // wrong-size / wrong-magic witnesses error with E-1113-class kinds through the prover
    let err = prove_lecs3(&w[..100]).unwrap_err();
    assert_eq!((err.code, err.kind), ("E-1113", "WITNESS_INVALID"));
    let err = prove_lecm3(&mw[..367]).unwrap_err();
    assert_eq!((err.code, err.kind), ("E-1113", "WITNESS_INVALID"));
}

#[test]
fn v3_real_prove_and_verify_lec_bundle() {
    // No PK loaded yet → PK_NOT_INITIALIZED before any prove work.
    prover_drop_pk_v3(SLOT_V3);
    prover_drop_pk_v3(SLOT_MINT);
    let w = hex_fixture("lecw3_k2_transfer_lec.hex");
    let err = prove_lecs3(&w).unwrap_err();
    assert_eq!((err.code, err.kind), ("E-1109", "PK_NOT_INITIALIZED"));
    assert!(!pk_is_loaded_v3(SLOT_V3));
    assert!(!pk_is_loaded_v3(SLOT_MINT));

    let pk_path = pk_path("pk2_v3_compressed.bin");
    let compressed = fs::read(&pk_path).expect("pk2_v3_compressed.bin");
    assert_eq!(compressed.len(), PK2_V3_BYTES);
    assert_eq!(sha256_hex(&compressed), PK2_V3_SHA256);
    // pin mismatch / truncated PK fails closed
    let mut bad_pk = compressed.clone();
    bad_pk[1234] ^= 1;
    assert_eq!(
        prover_init_pk_v3(SLOT_V3, &bad_pk, true).unwrap_err().kind,
        "PK_PIN_MISMATCH"
    );
    assert_eq!(
        prover_init_pk_v3(SLOT_V3, &compressed[..PK2_V3_BYTES - 1], true)
            .unwrap_err()
            .kind,
        "PK_PIN_MISMATCH"
    );
    let t0 = Instant::now();
    let json = prover_init_pk_v3(SLOT_V3, &compressed, true).expect("init slot 0");
    let init_ms = t0.elapsed().as_secs_f64() * 1e3;
    assert!(json.contains("\"ok\":true") && json.contains("\"slot\":0") && json.contains("\"v\":3"), "{json}");
    assert!(pk_is_loaded_v3(SLOT_V3));
    // uncompressed export + hash pin
    let unc = prover_pk_uncompressed_v3(SLOT_V3).expect("uncompressed export");
    assert_eq!(unc.len(), PK2_V3_UNCOMPRESSED_BYTES);
    assert_eq!(sha256_hex(&unc), PK2_V3_UNCOMPRESSED_SHA256);
    // warm cache path (unchecked deserialize) after drop
    prover_drop_pk_v3(SLOT_V3);
    assert!(!pk_is_loaded_v3(SLOT_V3));
    let t1 = Instant::now();
    let json2 = prover_init_pk_v3(SLOT_V3, &unc, false).expect("warm init slot 0");
    let warm_ms = t1.elapsed().as_secs_f64() * 1e3;
    assert!(json2.contains("\"mode\":\"cache\""), "{json2}");
    // another slot stays independent
    assert!(!pk_is_loaded_v3(SLOT_MINT));

    // real prove #1: LEC z→z TRANSFER witness → 420 B LECS3
    let t2 = Instant::now();
    let bundle = prove_lecs3(&w).expect("prove lecs3");
    let prove_ms = t2.elapsed().as_secs_f64() * 1e3;
    assert_eq!(bundle.len(), 420);
    assert_eq!(&bundle[0..5], b"LECS3");
    assert_eq!(bundle[5], 1);
    assert_eq!(bundle[6], 2);
    assert_eq!(bundle[7], 0);
    assert!(verify_lecs3(&bundle));
    assert_eq!(
        hex::encode(&bundle[384..416]),
        "a2ea8d746addc4f8d5c9223f58db927952466f0b873a2059ff961b42b8114714"
    );
    // real prove #2: fresh CSPRNG randomness differs, same public words
    let bundle2 = prove_lecs3(&w).expect("prove lecs3 #2");
    assert!(verify_lecs3(&bundle2));
    assert_ne!(&bundle[16..144], &bundle2[16..144]);
    assert_eq!(&bundle[144..420], &bundle2[144..420]);

    // fee-burn witness (LECW3F) → fee-shape LECS3 accepted by verify_lecs3
    let fw = hex_fixture("lecw3f_k2_fee_burn.hex");
    let fee_bundle = prove_lecs3(&fw).expect("prove fee burn");
    assert_eq!(fee_bundle.len(), 420);
    assert!(verify_lecs3(&fee_bundle));
    assert_eq!(
        hex::encode(&fee_bundle[384..416]),
        hex::encode(lec_groth16_shielded::fr_to_le_bytes(
            &lec_groth16_shielded::v3::fixtures::fixture_fee_ext()
        ))
    );
    // burn witness → asset + amount revealed
    let bw = hex_fixture("lecw3_k2_burn_sample.hex");
    let burn_bundle = prove_lecs3(&bw).expect("prove burn");
    assert!(verify_lecs3(&burn_bundle));
    assert_eq!(
        hex::encode(&burn_bundle[336..368]),
        hex::encode(lec_groth16_shielded::v3::fixtures::fixture_sample_asset_id())
    );
    assert_eq!(
        u64::from_le_bytes(burn_bundle[368..376].try_into().unwrap()),
        250_000_000
    );

    // tampered witness (nk 7 → 8) is unsatisfiable before proving
    let mut wrong_nk = w.clone();
    let action0_nk_off = 65 + 1 + 32 + 32 + 8 + 8 + 32 + 32;
    wrong_nk[action0_nk_off] = 8;
    let t3 = Instant::now();
    let err = prove_lecs3(&wrong_nk).unwrap_err();
    let reject_ms = t3.elapsed().as_secs_f64() * 1e3;
    assert_eq!((err.code, err.kind), ("E-1113", "UNSATISFIABLE"));
    // witness-level error (fee_lem != 0)
    let mut fee_bad = w.clone();
    fee_bad[9] = 1;
    assert_eq!(prove_lecs3(&fee_bad).unwrap_err().kind, "FEE_NONZERO");

    // drop → PK_NOT_INITIALIZED
    prover_drop_pk_v3(SLOT_V3);
    assert_eq!(
        prove_lecs3(&w).unwrap_err().kind,
        "PK_NOT_INITIALIZED"
    );
    println!(
        "native v3 prove timings: init_cold={init_ms:.0} ms warm={warm_ms:.0} ms prove={prove_ms:.0} ms reject_wrong_nk={reject_ms:.0} ms"
    );
}

#[test]
fn v3_real_prove_and_verify_mint_bundle() {
    prover_drop_pk_v3(SLOT_MINT);
    let mw = hex_fixture("lemw3_faucet.hex");
    // Without PK → PK_NOT_INITIALIZED (after witness parse? no: pin check first then
    // csprng then parse then with_pk → verify the error emerges from with_pk)
    let pk_path = pk_path("pk_mint_v3_compressed.bin");
    let compressed = fs::read(&pk_path).expect("pk_mint_v3_compressed.bin");
    assert_eq!(compressed.len(), PK_MINT_V3_BYTES);
    assert_eq!(sha256_hex(&compressed), PK_MINT_V3_SHA256);
    let t0 = Instant::now();
    let json = prover_init_pk_v3(SLOT_MINT, &compressed, true).expect("init mint slot");
    let init_ms = t0.elapsed().as_secs_f64() * 1e3;
    assert!(json.contains("\"slot\":1"), "{json}");
    assert!(pk_is_loaded_v3(SLOT_MINT));
    let unc = prover_pk_uncompressed_v3(SLOT_MINT).unwrap();
    assert_eq!(unc.len(), PK_MINT_V3_UNCOMPRESSED_BYTES);
    assert_eq!(sha256_hex(&unc), PK_MINT_V3_UNCOMPRESSED_SHA256);

    let t1 = Instant::now();
    let bundle = prove_lecm3(&mw).expect("prove lecm3");
    let prove_ms = t1.elapsed().as_secs_f64() * 1e3;
    assert_eq!(bundle.len(), 388);
    assert_eq!(&bundle[0..5], b"LECM3");
    assert!(lecm3::check_lecm3_faucet_policy(
        &lec_groth16_shielded::v3::parse_lecm3(&bundle).unwrap(),
        &genesis()
    )
    .is_ok());
    assert!(verify_lecm3_with_genesis(&bundle, &genesis()));
    // fresh randomness → two proofs differ on proof bytes only
    let bundle2 = prove_lecm3(&mw).expect("prove lecm3 #2");
    assert!(verify_lecm3_with_genesis(&bundle2, &genesis()));
    assert_ne!(&bundle[16..144], &bundle2[16..144]);
    assert_eq!(&bundle[144..388], &bundle2[144..388]);

    // tampered auth_digest → WITNESS_INVALID
    let mut bad_auth = mw.clone();
    let auth_off = 80; // 8 header + 8 pool_in + 32 asset_id + 32 genesis_hash
    bad_auth[auth_off] ^= 1;
    assert_eq!(prove_lecm3(&bad_auth).unwrap_err().kind, "WITNESS_INVALID");
    // token asset mint witness rejected (faucet is LEC-only)
    let token_w = hex_fixture("lemw3_token.hex");
    assert_eq!(prove_lecm3(&token_w).unwrap_err().kind, "ASSET_ID_INVALID");
    // pool_in != drip rejected
    let mut wrong_pool = mw.clone();
    wrong_pool[8..16].copy_from_slice(&(1_000_000_001u64).to_le_bytes());
    assert_eq!(prove_lecm3(&wrong_pool).unwrap_err().kind, "VALUE_BALANCE");

    prover_drop_pk_v3(SLOT_MINT);
    assert!(prove_lecm3(&mw).is_err());
    println!("native mint timings: init={init_ms:.0} ms prove={prove_ms:.0} ms");
    // v1/v2 proof functions still work (smoke, no PK needed for verify)
    let lecs2 = read_fixture("lecs2_k2_zz.bin");
    assert!(verify_lecs2(&lecs2));
}

#[test]
fn v3_real_prove_and_verify_generic_mint_note_token_bundle() {
    prover_drop_pk_v3(SLOT_MINT);
    let pk_path = pk_path("pk_mint_v3_compressed.bin");
    let compressed = fs::read(&pk_path).expect("pk_mint_v3_compressed.bin");
    assert_eq!(compressed.len(), PK_MINT_V3_BYTES);
    assert_eq!(sha256_hex(&compressed), PK_MINT_V3_SHA256);
    prover_init_pk_v3(SLOT_MINT, &compressed, true).expect("init mint slot");

    // `verify_mint_note` accepts the cloud Phase 14F fixture (LECMA1 MINT op 2) and
    // rejects single-bit tampering in proof / cm / asset / ext and zero pool_in.
    let lemon = fs::read(repo_path("apps/cloud/tests/fixtures/masp-v3/mint_note_lemon.bin"))
        .expect("mint_note_lemon.bin");
    assert_eq!(lemon.len(), MINT_NOTE_BYTES);
    assert!(verify_mint_note(&lemon));
    for pos in [8usize, 136, 168, 200, 232] {
        let mut t = lemon.clone();
        t[pos] ^= 0x01;
        assert!(!verify_mint_note(&t), "tamper at {pos} must be rejected");
    }
    let mut zero_pool = lemon.clone();
    zero_pool[0..8].fill(0);
    assert!(!verify_mint_note(&zero_pool));
    let mut bad_ext = lemon.clone();
    bad_ext[263] |= 0x20; // top 3 bits must be zero (< 2^253)
    assert!(!verify_mint_note(&bad_ext));
    assert!(!verify_mint_note(&lemon[..MINT_NOTE_BYTES - 1]));

    // Generic token mint witness (`asset_id != 0`, pool_in = 1,000, auth = create_digest).
    let token_w = hex_fixture("lemw3_token.hex");
    assert_eq!(token_w.len(), 368);
    let t1 = Instant::now();
    let bundle = prove_mint_note(&token_w).expect("prove generic mint note (token)");
    let prove_ms = t1.elapsed().as_secs_f64() * 1e3;
    assert_eq!(bundle.len(), MINT_NOTE_BYTES);
    assert!(verify_mint_note(&bundle));
    assert_eq!(u64::from_le_bytes(bundle[0..8].try_into().unwrap()), 1_000);
    assert_eq!(&bundle[200..232], &token_w[16..48]);
    let genesis: [u8; 32] = token_w[48..80].try_into().unwrap();
    let auth: [u8; 32] = token_w[80..112].try_into().unwrap();
    let asset_id: [u8; 32] = token_w[16..48].try_into().unwrap();
    let expected_ext =
        lec_groth16_shielded::v3::compute_mint_ext_hash_v3(&genesis, &auth, &asset_id, 1_000);
    assert_eq!(
        &bundle[232..264],
        &lec_groth16_shielded::fr_to_le_bytes(&expected_ext)
    );
    // Fresh CSPRNG randomness → proofs differ only in the 128 proof bytes.
    let bundle2 = prove_mint_note(&token_w).expect("prove generic mint note #2");
    assert!(verify_mint_note(&bundle2));
    assert_ne!(&bundle[8..136], &bundle2[8..136]);
    assert_eq!(&bundle[136..264], &bundle2[136..264]);
    // cm_out_0 recomputed natively from the token witness outputs.
    let cm0_expected = lec_groth16_shielded::v3::mint_note_cm(
        lec_groth16_shielded::v3::ext::asset_tag_from_id(&asset_id).unwrap(),
        ark_bn254::Fr::from(600u64),
        lec_groth16_shielded::parse_public_input(&token_w[232..264]).unwrap(),
        lec_groth16_shielded::parse_public_input(&token_w[264..296]).unwrap(),
    );
    assert_eq!(
        &bundle[136..168],
        &lec_groth16_shielded::fr_to_le_bytes(&cm0_expected)
    );

    // The faucet LEMW3 witness also proves through the generic path.
    let faucet_w = hex_fixture("lemw3_faucet.hex");
    let fb = prove_mint_note(&faucet_w).expect("prove generic mint note (faucet)");
    assert_eq!(fb.len(), MINT_NOTE_BYTES);
    assert!(verify_mint_note(&fb));
    assert_eq!(
        u64::from_le_bytes(fb[0..8].try_into().unwrap()),
        lec_groth16_shielded::v3::ext::SHIELDED_FAUCET_DRIP_LEM
    );
    assert!(fb[200..232].iter().all(|&b| b == 0));

    // Output sum mismatch / truncated witness fail closed before proving.
    let mut bad_sum = token_w.clone();
    bad_sum[224..232].copy_from_slice(&999u64.to_le_bytes());
    assert_eq!(prove_mint_note(&bad_sum).unwrap_err().kind, "VALUE_BALANCE");
    assert_eq!(
        prove_mint_note(&token_w[..360]).unwrap_err().kind,
        "WITNESS_INVALID"
    );

    prover_drop_pk_v3(SLOT_MINT);
    assert!(prove_mint_note(&token_w).is_err());
    println!("native generic mint_note prove timing: {prove_ms:.0} ms (264 B bundle)");
}
