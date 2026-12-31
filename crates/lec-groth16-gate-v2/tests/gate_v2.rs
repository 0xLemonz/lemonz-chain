//! Native tests for the standalone `LECS2` v2 gate (`lec-groth16-gate-v2`).

use lec_groth16_gate_v2::*;
use std::fs;
use std::path::PathBuf;

fn fixtures_dir() -> PathBuf {
    let mut p = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    p.push("../lec-groth16-shielded/fixtures");
    p
}

fn fixture(name: &str) -> Vec<u8> {
    fs::read(fixtures_dir().join(name)).unwrap_or_else(|e| panic!("{name}: {e}"))
}

#[test]
fn embedded_v2_vks_are_pinned() {
    assert!(embedded_pins_ok());
    let gate = GateV2::from_embedded().expect("embedded v2 gates must init");
    assert_eq!(gate.input_count(2), Some(10));
    assert_eq!(gate.input_count(8), Some(34));
    assert_eq!(gate.input_count(3), None);
    // pin drift fails closed
    let bad_pin = [0u8; 32];
    assert!(GateV2::from_bytes(VK2_V2_BYTES, bad_pin, VK8_V2_BYTES, bad_pin).is_err());
    // the embedded vk2_v2 is the exported fixture and distinct from the v1 vk
    assert_eq!(VK2_V2_BYTES, fixture("vk2_v2_shielded.bin").as_slice());
    assert_eq!(VK8_V2_BYTES, fixture("vk8_v2_shielded.bin").as_slice());
    assert_ne!(VK2_V2_BYTES, fixture("vk2_shielded.bin").as_slice());
}

#[test]
fn valid_lecs2_bundles_verify() {
    let gate = GateV2::from_embedded().unwrap();
    for name in [
        "lecs2_k2_unshield.bin",
        "lecs2_k2_zz.bin",
        "lecs2_k2_diversified.bin",
        "lecs2_k8_unshield.bin",
    ] {
        let bundle = fixture(name);
        assert_eq!(gate.verify_lecs2(&bundle), Ok(()), "{name} must verify");
        assert_eq!(verify_lecs2_bundle(&bundle), CODE_OK, "{name}");
    }
}

#[test]
fn tampered_and_wrong_version_bundles_fail() {
    let gate = GateV2::from_embedded().unwrap();
    let good = fixture("lecs2_k2_unshield.bin");
    // proof bit flip → pairing failure (or encoding failure if a flag bit is hit)
    let mut bad = good.clone();
    bad[16] ^= 0x01;
    let code = gate.verify_lecs2(&bad).unwrap_err();
    assert!(code < 0, "proof bitflip must fail ({code})");
    // ext_data_hash 1-bit flip → EXT_DATA_MISMATCH
    let mut bad = good.clone();
    bad[400] ^= 0x01;
    assert_eq!(gate.verify_lecs2(&bad), Err(CODE_EXT_DATA_MISMATCH));
    // recipient flip → EXT_DATA_MISMATCH (ext no longer matches the fields)
    let mut bad = good.clone();
    bad[432] ^= 0x01;
    assert_eq!(gate.verify_lecs2(&bad), Err(CODE_EXT_DATA_MISMATCH));
    // amount bump → Σvb mismatch → VALUE_BALANCE
    let mut bad = good.clone();
    bad[464] = bad[464].wrapping_add(1);
    assert_eq!(gate.verify_lecs2(&bad), Err(CODE_VALUE_BALANCE));
    // fee != 0 → FEE_NONZERO
    let mut bad = good.clone();
    bad[8] = 1;
    assert_eq!(gate.verify_lecs2(&bad), Err(CODE_FEE_NONZERO));
    // flags / version / magic / trailer / truncation
    let mut bad = good.clone();
    bad[7] = 1;
    assert_eq!(gate.verify_lecs2(&bad), Err(CODE_WITNESS_INVALID));
    let mut bad = good.clone();
    bad[5] = 2;
    assert_eq!(gate.verify_lecs2(&bad), Err(CODE_WITNESS_INVALID));
    let mut bad = good.clone();
    bad[0] = b'X';
    assert_eq!(gate.verify_lecs2(&bad), Err(CODE_WITNESS_INVALID));
    let mut bad = good.clone();
    bad[483] ^= 0x01;
    assert_eq!(gate.verify_lecs2(&bad), Err(CODE_WITNESS_INVALID));
    assert_eq!(gate.verify_lecs2(&good[..483]), Err(CODE_WITNESS_INVALID));
    let mut longer = good.clone();
    longer.push(0);
    assert_eq!(gate.verify_lecs2(&longer), Err(CODE_WITNESS_INVALID));
    // non-canonical q in an action word
    let mut q_le = hex::decode("30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001").unwrap();
    q_le.reverse();
    let mut bad = good.clone();
    bad[144..176].copy_from_slice(&q_le);
    assert_eq!(gate.verify_lecs2(&bad), Err(CODE_NON_CANONICAL));
    // ext >= 2^253
    let mut bad = good.clone();
    bad[400 + 31] |= 0x20;
    assert_eq!(gate.verify_lecs2(&bad), Err(CODE_NON_CANONICAL));
    // empty / oversized
    assert_eq!(gate.verify_lecs2(&[]), Err(CODE_BAD_ARGUMENT));
    assert_eq!(gate.verify_lecs2(&vec![0u8; 1253]), Err(CODE_BAD_ARGUMENT));
}

#[test]
fn v1_bundles_and_cross_version_proofs_are_rejected() {
    let gate = GateV2::from_embedded().unwrap();
    // v1 LECS1 bundle (404 B) → structural reject
    let mut v1 = vec![0u8; 404];
    v1[0..5].copy_from_slice(b"LECS1");
    v1[5] = 1;
    v1[6] = 2;
    v1[7] = 0;
    // proof + action words from the v1 fixtures wrapped in a LECS1-shaped buffer
    let proof1 = fixture("proof2_shielded.bin");
    let inputs1 = fixture("inputs2_shielded.bin");
    v1[16..144].copy_from_slice(&proof1);
    v1[144..400].copy_from_slice(&inputs1[32..288]);
    v1[400..404].copy_from_slice(&404u32.to_le_bytes());
    assert_eq!(gate.verify_lecs2(&v1), Err(CODE_WITNESS_INVALID));

    // v1 proof bytes swapped into a valid LECS2 shell → pairing failure
    let good = fixture("lecs2_k2_unshield.bin");
    let mut shell = good.clone();
    shell[16..144].copy_from_slice(&proof1);
    let code = gate.verify_lecs2(&shell).unwrap_err();
    assert!(code < 0);

    // v2 K=8 proof with K=2 public inputs? K=8 bundle tampered in its ext → rejected
    let k8 = fixture("lecs2_k8_unshield.bin");
    let mut bad_k8 = k8.clone();
    bad_k8[144 + 128 * 8] ^= 0x01; // ext field in the K=8 bundle (offset 144+128K)
    assert_eq!(gate.verify_lecs2(&bad_k8), Err(CODE_EXT_DATA_MISMATCH));
}
