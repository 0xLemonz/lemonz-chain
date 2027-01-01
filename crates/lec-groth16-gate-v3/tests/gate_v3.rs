//! Phase 14B — native tests for `lec-groth16-gate-v3` (embedded `vk2_v3` + `vk_mint_v3`
//! pins, `LECS3`/`LECM3` policy and tamper rejection). The wasm-level test is
//! `scripts/test_gate_v3.mjs` (Node 22 V8).

use lec_groth16_gate_v3::*;
use std::fs;
use std::path::PathBuf;

fn fixtures_dir() -> PathBuf {
    let mut p = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    p.pop();
    p.push("lec-groth16-shielded/fixtures");
    p
}

fn read_fixture(name: &str) -> Vec<u8> {
    fs::read(fixtures_dir().join(name)).unwrap_or_else(|e| panic!("fixture {name}: {e}"))
}

fn genesis() -> [u8; 32] {
    let bytes =
        hex::decode("997ac206c5c151922e4346b7c9fa77787a9c9d9ef393688d62cccc7503ba0c64").unwrap();
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    out
}

#[test]
fn embedded_pins_and_counts() {
    assert!(embedded_pins_ok());
    let gate = GateV3::from_embedded().expect("embedded gate");
    assert_eq!(gate.input_count(0), Some(10));
    assert_eq!(gate.input_count(1), Some(6));
    assert_eq!(gate.input_count(2), None);
    // Wrong pin fails closed.
    let wrong = [0u8; 32];
    assert!(GateV3::from_bytes(VK2_V3_BYTES, wrong, VK_MINT_V3_BYTES, wrong).is_err());
}

#[test]
fn valid_v3_fixtures_verify() {
    for name in [
        "lecs3_k2_transfer_lec.bin",
        "lecs3_k2_transfer_token.bin",
        "lecs3_k2_transfer_legacy.bin",
        "lecs3_k2_burn_sample.bin",
        "lecs3_k2_fee_burn.bin", // fee-burn shape: ext binding is cloud-side
    ] {
        let code = verify_lecs3_bundle(&read_fixture(name));
        assert_eq!(code, CODE_OK, "{name} rejected with {code}");
    }
    let code = verify_lecm3_bundle(&read_fixture("lecm3_faucet.bin"), &genesis());
    assert_eq!(code, CODE_OK, "lecm3_faucet.bin rejected with {code}");
}

#[test]
fn lecs3_tamper_matrix() {
    let good = read_fixture("lecs3_k2_transfer_lec.bin");
    // every single-byte flip in the proof or body must fail
    for pos in [
        16usize, 24, 60, 100, 143, 144, 160, 200, 240, 300, 336, 368, 376, 384, 416,
    ] {
        let mut b = good.clone();
        b[pos] ^= 0x01;
        let code = verify_lecs3_bundle(&b);
        assert!(code < 0, "flip at {pos} was accepted");
    }
    // structural errors → -26
    assert_eq!(verify_lecs3_bundle(&good[..419]), CODE_WITNESS_INVALID);
    let mut b = good.clone();
    b.push(0);
    assert_eq!(verify_lecs3_bundle(&b), CODE_WITNESS_INVALID);
    for (off, val) in [(0usize, b'X'), (5, 2), (6, 8), (7, 1)] {
        let mut b = good.clone();
        b[off] = val;
        assert_eq!(verify_lecs3_bundle(&b), CODE_WITNESS_INVALID, "off {off}");
    }
    let mut b = good.clone();
    b[416] = 0;
    assert_eq!(verify_lecs3_bundle(&b), CODE_WITNESS_INVALID);
    // fee != 0 → -23
    let mut b = good.clone();
    b[8] = 1;
    assert_eq!(verify_lecs3_bundle(&b), CODE_FEE_NONZERO);
    // non-canonical action word → -25
    let q_bytes = modulus_le_bytes();
    let mut b = good.clone();
    b[144..176].copy_from_slice(&q_bytes);
    assert_eq!(verify_lecs3_bundle(&b), CODE_NON_CANONICAL);
    // non-canonical asset id → -25
    let mut b = good.clone();
    b[336..368].copy_from_slice(&q_bytes);
    assert_eq!(verify_lecs3_bundle(&b), CODE_NON_CANONICAL);
    // ext top bits → -25
    let mut b = good.clone();
    b[384 + 31] |= 0x20;
    assert_eq!(verify_lecs3_bundle(&b), CODE_NON_CANONICAL);
    // transfer deadline != 0 → -27
    let mut b = good.clone();
    b[376] = 1;
    assert_eq!(verify_lecs3_bundle(&b), CODE_DEADLINE_INVALID);
    // transfer asset_id != 0 → -24
    let mut b = good.clone();
    b[336] = 1;
    assert_eq!(verify_lecs3_bundle(&b), CODE_ASSET_ID_INVALID);
    // transfer ext flip → -21
    let mut b = good.clone();
    b[384] ^= 1;
    assert_eq!(verify_lecs3_bundle(&b), CODE_EXT_DATA_MISMATCH);
    // burn ext flip → -21
    let mut burn = read_fixture("lecs3_k2_burn_sample.bin");
    burn[384] ^= 1;
    assert_eq!(verify_lecs3_bundle(&burn), CODE_EXT_DATA_MISMATCH);
    // fee-burn-shaped wire with pool_out != 500,000,000 (ext still feeExt) → -21
    let mut fee = read_fixture("lecs3_k2_fee_burn.bin");
    fee[368..376].copy_from_slice(&499_999_999u64.to_le_bytes());
    assert_eq!(verify_lecs3_bundle(&fee), CODE_EXT_DATA_MISMATCH);
    // fee-burn-shaped wire with asset_id != 0 → -21 (not transfer/burn/fee shape)
    let mut fee = read_fixture("lecs3_k2_fee_burn.bin");
    fee[336] = 1;
    assert_eq!(verify_lecs3_bundle(&fee), CODE_EXT_DATA_MISMATCH);
    // proof bit flip on a valid wire → pairing failure
    let mut b = good.clone();
    b[16] ^= 0x01;
    let code = verify_lecs3_bundle(&b);
    assert!(code < 0 && code != CODE_OK);
    // v1 / v2 bundles and proofs are rejected in a LECS3 shell
    for other in ["lecs2_k2_zz.bin", "lecw3_k2_transfer_lec.hex"] {
        let _ = other;
    }
    let v2 = read_fixture("lecs2_k2_zz.bin");
    assert!(verify_lecs3_bundle(&v2) < 0);
    let mut shell = good.clone();
    shell[16..144].copy_from_slice(&read_fixture("proof2_v2_shielded.bin"));
    assert!(verify_lecs3_bundle(&shell) < 0);
    // bad fixtures from the exporter
    let bad_proof_bitflip = read_fixture("bad_lecs3_k2_transfer_proof_bitflip.bin");
    assert!(verify_lecs3_bundle(&bad_proof_bitflip) < 0);
    let bad_burn_ext = read_fixture("bad_lecs3_k2_burn_ext_flip.bin");
    assert_eq!(verify_lecs3_bundle(&bad_burn_ext), CODE_EXT_DATA_MISMATCH);
    // bad length argument / empty
    assert_eq!(verify_lecs3_bundle(&[]), CODE_BAD_ARGUMENT);
    let mut too_big = good.clone();
    too_big.resize(MAX_LECS3_BYTES + 1, 0);
    assert_eq!(verify_lecs3_bundle(&too_big), CODE_BAD_ARGUMENT);
}

#[test]
fn lecm3_tamper_matrix() {
    let good = read_fixture("lecm3_faucet.bin");
    let g = genesis();
    assert_eq!(verify_lecm3_bundle(&good, &g), CODE_OK);
    // wrong genesis hash → -21
    let mut g2 = g;
    g2[0] ^= 1;
    assert_eq!(verify_lecm3_bundle(&good, &g2), CODE_EXT_DATA_MISMATCH);
    // structural errors → -26
    assert_eq!(verify_lecm3_bundle(&good[..387], &g), CODE_WITNESS_INVALID);
    let mut b = good.clone();
    b.push(0);
    assert_eq!(verify_lecm3_bundle(&b, &g), CODE_WITNESS_INVALID);
    for (off, val) in [(0usize, b'X'), (5, 2), (6, 3), (7, 1)] {
        let mut b = good.clone();
        b[off] = val;
        assert_eq!(
            verify_lecm3_bundle(&b, &g),
            CODE_WITNESS_INVALID,
            "off {off}"
        );
    }
    let mut b = good.clone();
    b[384] = 0;
    assert_eq!(verify_lecm3_bundle(&b, &g), CODE_WITNESS_INVALID);
    // pool_in != drip → -22
    let mut b = good.clone();
    b[8..16].copy_from_slice(&(SHIELDED_FAUCET_DRIP_LEM + 1).to_le_bytes());
    assert_eq!(verify_lecm3_bundle(&b, &g), CODE_VALUE_BALANCE);
    // asset_id != 0 → -24
    let mut b = good.clone();
    b[208] = 1;
    assert_eq!(verify_lecm3_bundle(&b, &g), CODE_ASSET_ID_INVALID);
    // zero faucet_pk → -26
    let mut b = good.clone();
    b[288..320].fill(0);
    assert_eq!(verify_lecm3_bundle(&b, &g), CODE_WITNESS_INVALID);
    // non-canonical cm out → -25
    let mut b = good.clone();
    b[144..176].copy_from_slice(&modulus_le_bytes());
    assert_eq!(verify_lecm3_bundle(&b, &g), CODE_NON_CANONICAL);
    // ext / nonce / expiry flip → -21
    for off in [240usize, 272, 280] {
        let mut b = good.clone();
        b[off] ^= 0x01;
        assert_eq!(
            verify_lecm3_bundle(&b, &g),
            CODE_EXT_DATA_MISMATCH,
            "off {off}"
        );
    }
    // proof bit flip → verification failure
    let mut b = good.clone();
    b[16] ^= 0x01;
    let code = verify_lecm3_bundle(&b, &g);
    assert!(code < 0 && code != CODE_OK);
    // token mint proof inside the faucet wire → rejected
    let mut b = good.clone();
    b[16..144].copy_from_slice(&read_fixture("proof_mint_v3_token.bin"));
    assert!(verify_lecm3_bundle(&b, &g) < 0);
    // empty / oversize
    assert_eq!(verify_lecm3_bundle(&[], &g), CODE_BAD_ARGUMENT);
}

fn modulus_le_bytes() -> [u8; 32] {
    let q_be = "30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001";
    let bytes = hex::decode(q_be).unwrap();
    let mut out = [0u8; 32];
    for (i, b) in bytes.iter().rev().enumerate() {
        out[i] = *b;
    }
    out
}

/// Build the canonical 264-byte embedded mint bundle from the Phase 14B token mint
/// fixture (`proof_mint_v3_token.bin` + its 6 public-input words):
/// `pool_in u64le(8) | proof(128) | cm_out_0[32] | cm_out_1[32] | asset_id[32] | ext[32]`.
fn mint_note_token_bundle() -> Vec<u8> {
    let proof = read_fixture("proof_mint_v3_token.bin");
    let inputs = read_fixture("inputs_mint_v3_token.bin");
    assert_eq!(proof.len(), 128);
    assert_eq!(inputs.len(), 6 * 32);
    let mut out = Vec::with_capacity(MINT_NOTE_BYTES);
    out.extend_from_slice(&inputs[2 * 32..2 * 32 + 8]); // pool_in u64le (1000)
    out.extend_from_slice(&proof);
    out.extend_from_slice(&inputs[4 * 32..5 * 32]); // cm_out_0
    out.extend_from_slice(&inputs[5 * 32..6 * 32]); // cm_out_1
    out.extend_from_slice(&inputs[32..64]); // asset_id (= boundary_asset_tag)
    out.extend_from_slice(&inputs[3 * 32..4 * 32]); // ext_data_hash
    assert_eq!(out.len(), MINT_NOTE_BYTES);
    out
}

#[test]
fn mint_note_bundle_valid_and_tamper_matrix() {
    let good = mint_note_token_bundle();
    let ok_code = verify_mint_note_bundle(&good);
    assert_eq!(
        ok_code, CODE_OK,
        "valid mint note bundle rejected with {ok_code}"
    );

    // 1-bit flip anywhere in the proof, pool_in, cm_out_0/1, asset_id or ext must fail.
    for pos in [
        0usize, 7, 8, 20, 70, 135, 136, 150, 167, 168, 199, 200, 220, 231, 232, 263,
    ] {
        let mut b = good.clone();
        b[pos] ^= 0x01;
        let code = verify_mint_note_bundle(&b);
        assert!(code < 0, "flip at {pos} was accepted ({code})");
    }
    // Proof-only flip → negative (canonical decode or pairing failure).
    let mut b = good.clone();
    b[8] ^= 0x01;
    let flip_code = verify_mint_note_bundle(&b);
    assert!(flip_code < 0, "proof bitflip accepted ({flip_code})");

    // Structural errors → -26 (truncated); oversize argument → -14.
    assert_eq!(verify_mint_note_bundle(&good[..263]), CODE_WITNESS_INVALID);
    let mut b = good.clone();
    b.push(0);
    assert_eq!(verify_mint_note_bundle(&b), CODE_BAD_ARGUMENT);

    // Non-canonical Fr words → -25.
    let q = modulus_le_bytes();
    for range in [136usize..168, 168..200, 200..232, 232..264] {
        let mut b = good.clone();
        b[range.clone()].copy_from_slice(&q);
        assert_eq!(
            verify_mint_note_bundle(&b),
            CODE_NON_CANONICAL,
            "range {range:?}"
        );
    }
    // ext top 3 bits must be zero → -25.
    let mut b = good.clone();
    b[232 + 31] |= 0x20;
    assert_eq!(verify_mint_note_bundle(&b), CODE_NON_CANONICAL);

    // pool_in 0 or > MAX_SUPPLY_LEM → -22 (cheap value policy).
    let mut b = good.clone();
    b[0..8].copy_from_slice(&0u64.to_le_bytes());
    assert_eq!(verify_mint_note_bundle(&b), CODE_VALUE_BALANCE);
    let mut b = good.clone();
    b[0..8].copy_from_slice(&(LECS3_MAX_SUPPLY_LEM + 1).to_le_bytes());
    assert_eq!(verify_mint_note_bundle(&b), CODE_VALUE_BALANCE);

    // Faucet LECM3 wire is not a mint-note bundle; the faucet proof does not verify
    // against token public inputs (cross-circuit replay) → negative.
    assert!(verify_mint_note_bundle(&read_fixture("lecm3_faucet.bin")) < 0);
    let mut b = good.clone();
    b[8..136].copy_from_slice(&read_fixture("proof_mint_v3_faucet.bin"));
    assert_eq!(verify_mint_note_bundle(&b), CODE_VERIFICATION_FAILED);
    let mut b = good.clone();
    b[8..136].copy_from_slice(&read_fixture("proof2_v3_token_zz.bin"));
    assert!(verify_mint_note_bundle(&b) < 0);

    // Empty / oversize argument → -14.
    assert_eq!(verify_mint_note_bundle(&[]), CODE_BAD_ARGUMENT);
    let mut big = good.clone();
    big.resize(MAX_MINT_NOTE_BYTES + 1, 0);
    assert_eq!(verify_mint_note_bundle(&big), CODE_BAD_ARGUMENT);
}
