//! Phase 9B Wave 2A — circuit **v2** adversarial & soundness test suite
//! (`ShieldedActionCircuitV2`, `LECW2`, `LECS2`, `ext_data_hash`).
//!
//! Run with: `cargo test -p lec-groth16-shielded --release --offline`
//! Every v1 test (`tests/shielded.rs`) and every v1 fixture stays byte-identical.

use ark_bn254::Fr;
use ark_ec::AffineRepr;
use ark_ff::{BigInteger, One, PrimeField, Zero};
use lec_groth16_shielded::v2::fixtures::*;
use lec_groth16_shielded::v2::*;
use lec_groth16_shielded::*;
use std::fs;
use std::path::PathBuf;
use std::sync::OnceLock;

const UNIT: u64 = 100_000_000;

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
// Cached deterministic single-party testnet setups (v2 seeds)
// ---------------------------------------------------------------------------

fn setup1_v2() -> &'static DevSetup {
    static S: OnceLock<DevSetup> = OnceLock::new();
    S.get_or_init(|| dev_setup_v2::<1>(DEV_SETUP_SEED_K1_V2, domain_id_v2()).expect("v2 setup K=1"))
}

fn setup2_v2() -> &'static DevSetup {
    static S: OnceLock<DevSetup> = OnceLock::new();
    S.get_or_init(|| dev_setup_v2::<2>(DEV_SETUP_SEED_K2_V2, domain_id_v2()).expect("v2 setup K=2"))
}

fn setup8_v2() -> &'static DevSetup {
    static S: OnceLock<DevSetup> = OnceLock::new();
    S.get_or_init(|| dev_setup_v2::<8>(DEV_SETUP_SEED_K8_V2, domain_id_v2()).expect("v2 setup K=8"))
}

// ---------------------------------------------------------------------------
// Circuit builders for the fixture shapes
// ---------------------------------------------------------------------------

fn circuit_unshield_k2() -> ShieldedActionCircuitV2<2> {
    ShieldedActionCircuitV2::<2>::new(
        domain_id_v2(),
        fixture_unshield_actions().to_vec(),
        ExtWitness::new(fixture_exit_ext()),
    )
}

fn circuit_zz_k2() -> ShieldedActionCircuitV2<2> {
    ShieldedActionCircuitV2::<2>::new(
        domain_id_v2(),
        fixture_zz_actions().to_vec(),
        ExtWitness::new(fixture_zz_ext()),
    )
}

fn circuit_div_k2() -> ShieldedActionCircuitV2<2> {
    ShieldedActionCircuitV2::<2>::new(
        domain_id_v2(),
        fixture_diversified_zz_actions().to_vec(),
        ExtWitness::new(fixture_zz_ext()),
    )
}

fn circuit_k8_unshield() -> ShieldedActionCircuitV2<8> {
    ShieldedActionCircuitV2::<8>::new(
        domain_id_v2(),
        fixture_k8_unshield_actions().to_vec(),
        ExtWitness::new(ext_data_hash_for_bundle_v2(
            FIXTURE_K8_UNSHIELD_LEM,
            0,
            0,
            &fixture_recipient_pkh_32(),
        )),
    )
}

fn is_satisfied_v2<const K: usize>(circuit: &ShieldedActionCircuitV2<K>) -> bool {
    let (_, ok) = circuit_stats_v2(circuit).expect("synthesis");
    ok
}

// ===========================================================================
// Golden vectors & parity (V2-17, 2A-1)
// ===========================================================================

#[test]
fn golden_poseidon_v2_vectors_and_tag_layout() {
    assert_eq!(TAG_PK, 0x04);
    assert_eq!(TAG_DIV, 0x07);
    assert_eq!(DomainTag::Div as u64, 0x07);
    assert_eq!(DomainTag::Div.name(), "LEC_POSEIDON_BN254_DIV_V2");
    assert_eq!(DomainTag::Ivk as u64, TAG_PK);
    // v1 tag list / params stay untouched (five tags; params sha unchanged)
    assert_eq!(DomainTag::ALL.len(), 5);
    assert_eq!(
        hex32(&params_sha256()),
        "1bfa5f1379b5ba72dfed97670b8c4d75599a5dac26fad7e68c01775c791fdcb5"
    );

    let nk = Fr::from(7u64);
    // D-2: P(TAG_PK,[nk]) == hash_ivk(nk, 1) == golden vector
    assert_eq!(le_hex(&hash_owner_pk(nk)), GOLDEN_OWNER_PK_NK7_LE_HEX);
    assert_eq!(hash_owner_pk(nk), hash_ivk(nk, Fr::from(1u64)));
    // ladder separation: P(0x04,[7,0]) != P(0x04,[7])
    assert_ne!(hash_ivk(nk, Fr::zero()), hash_owner_pk(nk));

    // D-17: d_fr = int_le(0102…0b); pk_d = P(TAG_DIV,[7,d]) == golden vector
    let d = fixture_d_fr();
    assert_eq!(d.into_bigint().to_string(), GOLDEN_D_FR_DECIMAL);
    assert_eq!(le_hex(&hash_diversified_pk(nk, d)), GOLDEN_DIV_PK_NK7_LE_HEX);
    assert_eq!(hash_diversified_pk(nk, d), fixture_div_pk());
    assert_ne!(hash_diversified_pk(nk, d), hash_owner_pk(nk));

    // domain v2 = 5,505,026 = 0x540002
    assert_eq!(domain_id_v2(), Fr::from(5_505_026u64));
    assert_eq!(le_hex(&domain_id_v2()), GOLDEN_DOMAIN_V2_LE_HEX);

    // setup seeds are fresh and distinct from v1
    assert_eq!(DEV_SETUP_SEED_K2_V2, 0x4C45_435F_5348_0202);
    assert_eq!(DEV_SETUP_SEED_K8_V2, 0x4C45_435F_5348_0208);
    assert_ne!(DEV_SETUP_SEED_K2_V2, DEV_SETUP_SEED_K2);
    assert_ne!(DEV_SETUP_SEED_K8_V2, DEV_SETUP_SEED_K8);
    assert_eq!(dev_setup_seed_v2::<2>(), Some(DEV_SETUP_SEED_K2_V2));
    assert_eq!(dev_setup_seed_v2::<8>(), Some(DEV_SETUP_SEED_K8_V2));
    assert_eq!(dev_setup_seed_v2::<7>(), None);
}

#[test]
fn golden_ext_data_hash_v2_vectors_match() {
    let pkh = fixture_recipient_pkh_32();
    assert_eq!(
        hex::encode(&pkh[..20]),
        FIXTURE_ACCOUNT_ID_HEX
    );
    assert!(pkh[20..].iter().all(|&b| b == 0));

    // exit golden vector: kind 0x01, pkh sample, 700,000,000, fee 0, deadline 0
    let pre = ext_data_preimage_v2(1, 0x54, 1, &pkh, FIXTURE_UNSHIELD_LEM, 0, 0);
    assert_eq!(pre.len(), 74);
    assert_eq!(&pre[..15], b"LEC_EXT_DATA_V2");
    assert_eq!(pre[15], 0x01);
    assert_eq!(pre[16], 0x54);
    assert_eq!(pre[17], 0x01);
    let digest = ext_data_digest_v2(1, 0x54, 1, &pkh, FIXTURE_UNSHIELD_LEM, 0, 0);
    assert_eq!(hex32(&digest), GOLDEN_EXIT_DIGEST_HEX);
    let ext = compute_ext_data_hash_v2(1, 0x54, 1, &pkh, FIXTURE_UNSHIELD_LEM, 0, 0);
    assert_eq!(le_hex(&ext), GOLDEN_EXIT_EXT_LE_HEX);
    assert_eq!(
        ext.into_bigint().to_string(),
        "10698208235806283403096485264153908351399152938850563116054127181716205317456"
    );
    assert_eq!(ext, ext_data_hash_for_bundle_v2(FIXTURE_UNSHIELD_LEM, 0, 0, &pkh));
    // masking: e = int_le(digest) & ((1<<253)-1)
    let mut masked = digest;
    masked[31] &= 0x1F;
    assert_eq!(fr_to_le_bytes(&ext), masked);
    assert_eq!(ext.into_bigint().num_bits(), 253);

    // z→z null golden vector: kind 0x00, pkh 0^32, 0,0,0
    let zz_digest = ext_data_digest_v2(1, 0x54, 0, &[0u8; 32], 0, 0, 0);
    assert_eq!(hex32(&zz_digest), GOLDEN_ZZ_DIGEST_HEX);
    let zz = compute_ext_data_hash_v2(1, 0x54, 0, &[0u8; 32], 0, 0, 0);
    assert_eq!(le_hex(&zz), GOLDEN_ZZ_EXT_LE_HEX);
    assert_eq!(
        zz.into_bigint().to_string(),
        "14349823060249308962961739134485134919735617366864767554444537780280228609019"
    );
    assert_eq!(zz, fixture_zz_ext());
    assert_eq!(zz, ext_data_hash_for_bundle_v2(0, 0, 0, &[0u8; 32]));

    // exit with deadline 1234
    let dl = compute_ext_data_hash_v2(1, 0x54, 1, &pkh, FIXTURE_UNSHIELD_LEM, 0, 1234);
    assert_eq!(le_hex(&dl), GOLDEN_EXIT_DEADLINE1234_EXT_LE_HEX);
    assert_eq!(
        dl.into_bigint().to_string(),
        "3598158410358287163209714153015452103912023337794106561405193678583433043600"
    );
    assert_ne!(dl, ext);
}

#[test]
fn ext_data_hash_is_always_under_2_253_and_field_sensitive() {
    let pkh = fixture_recipient_pkh_32();
    let mut seen = std::collections::BTreeSet::new();
    for i in 0u64..64 {
        let e = compute_ext_data_hash_v2(1, 0x54, 1, &pkh, FIXTURE_UNSHIELD_LEM + i, 0, i);
        assert!(e.into_bigint().num_bits() <= 253);
        assert!(e < two_pow(253));
        assert_eq!(fr_to_le_bytes(&e)[31] & 0xE0, 0);
        let _ = seen.insert(fr_to_le_bytes(&e));
    }
    // every single one of the 5 exit fields changes the hash
    let base = compute_ext_data_hash_v2(1, 0x54, 1, &pkh, FIXTURE_UNSHIELD_LEM, 0, 0);
    let mut pkh2 = pkh;
    pkh2[19] ^= 0x01;
    let variants = [
        compute_ext_data_hash_v2(2, 0x54, 1, &pkh, FIXTURE_UNSHIELD_LEM, 0, 0),
        compute_ext_data_hash_v2(1, 0x55, 1, &pkh, FIXTURE_UNSHIELD_LEM, 0, 0),
        compute_ext_data_hash_v2(1, 0x54, 0, &pkh, FIXTURE_UNSHIELD_LEM, 0, 0),
        compute_ext_data_hash_v2(1, 0x54, 1, &pkh2, FIXTURE_UNSHIELD_LEM, 0, 0),
        compute_ext_data_hash_v2(1, 0x54, 1, &pkh, FIXTURE_UNSHIELD_LEM + 1, 0, 0),
        compute_ext_data_hash_v2(1, 0x54, 1, &pkh, FIXTURE_UNSHIELD_LEM, 1, 0),
        compute_ext_data_hash_v2(1, 0x54, 1, &pkh, FIXTURE_UNSHIELD_LEM, 0, 1),
    ];
    for v in variants {
        assert_ne!(v, base);
    }
}

// ===========================================================================
// Structure, constraint counts & single-nk wire (2A-2, V2-07c)
// ===========================================================================

#[test]
fn constraint_counts_v2_are_as_documented() {
    // K=1 dummy placeholder (setup shape) and the real fixture circuits.
    let k1 = ShieldedActionCircuitV2::<1>::setup_shape(domain_id_v2());
    let (s1, ok1) = circuit_stats_v2(&k1).unwrap();
    assert!(ok1);
    let (s2, ok2) = circuit_stats_v2(&circuit_unshield_k2()).unwrap();
    assert!(ok2);
    let (s8, ok8) = circuit_stats_v2(&circuit_k8_unshield()).unwrap();
    assert!(ok8);

    assert_eq!(s1.constraints, 17_565, "K=1 v2 constraints");
    assert_eq!(s2.constraints, 34_874, "K=2 v2 constraints");
    assert_eq!(s8.constraints, 138_728, "K=8 v2 constraints");
    // per-action increment 17,309 (16,835 v1 + 474 ownership block)
    assert_eq!(s2.constraints - s1.constraints, 17_309);
    assert_eq!((s8.constraints - s1.constraints) / 7, 17_309);
    assert_eq!(s2.instance_variables, 11);
    assert_eq!(s8.instance_variables, 35);
    assert_eq!(s2.witness_variables, 34_936);
    assert_eq!(s8.witness_variables, 138_982);
    assert_eq!(k1.n_public_inputs(), 6);
    assert_eq!(circuit_unshield_k2().n_public_inputs(), 10);
    assert_eq!(circuit_k8_unshield().n_public_inputs(), 34);
    assert_eq!(public_inputs_len_v2(2), 10);
    assert_eq!(public_inputs_len_v2(8), 34);

    // Ordering: [domain_id, (anchor, nf, cm_out, vb)×K, ext_data_hash]
    let circuit = circuit_unshield_k2();
    let inputs = circuit.public_inputs();
    assert_eq!(inputs.len(), 10);
    assert_eq!(inputs[0], domain_id_v2());
    assert_eq!(inputs[9], fixture_exit_ext());
    assert_eq!(public_inputs_v2(domain_id_v2(), &circuit.actions, fixture_exit_ext()), inputs);
}

#[test]
fn single_nk_wire_is_shared() {
    // V2-07c: exactly one nk witness per action (structural witness count: v1 33,736 →
    // v2 34,936 for K=2, i.e. +2·(469) for the new per-action witness fields:
    // is_static(1) + d(1) + nk unchanged, plus ext_sq(1) at bundle level). The decisive
    // check is semantic: owner_pk from nk_B + nf from nk_A is unsatisfiable with EITHER
    // nk assignment (a two-wire circuit would accept the mixed witness).
    let nk_a = Fr::from(7u64);
    let nk_b = Fr::from(8u64);
    let p = fixture_zz_actions();
    let a0 = &p[0];
    assert!(a0.value_in == Fr::from(10 * UNIT));
    let nf_a = a0.nf;
    let anchor = a0.anchor;
    let rho = a0.rho;
    let rcm_in = a0.rcm_in;
    let cm_in = hash_cm(a0.value_in, a0.owner_pk_in, rho, rcm_in);
    let (anchor_check, path) = single_leaf_merkle_path(cm_in, 7);
    assert_eq!(anchor_check, anchor);
    let dummy = p[1].clone();

    // Mixed witness: claimant owner_pk = H(nk_b) but nf computed from nk_a.
    let mut mixed = a0.clone();
    mixed.nk = nk_b;
    mixed.owner_pk_in = hash_owner_pk(nk_b);
    mixed.nf = nf_a;
    mixed.cm_out = hash_cm(mixed.value_out, mixed.owner_pk_out, nf_a, mixed.rcm_out);
    mixed.value_balance = mixed.value_in - mixed.value_out;
    let c_mixed_b = ShieldedActionCircuitV2::<2>::new(
        domain_id_v2(),
        vec![mixed.clone(), dummy.clone()],
        ExtWitness::new(fixture_zz_ext()),
    );
    assert!(!is_satisfied_v2(&c_mixed_b), "owner(nk_B)+nf(nk_A) with nk=nk_B must be unsatisfiable");

    // Same witness with nk = nk_a: nf ok, ownership fails.
    let mut mixed_a = mixed;
    mixed_a.nk = nk_a;
    let c_mixed_a = ShieldedActionCircuitV2::<2>::new(
        domain_id_v2(),
        vec![mixed_a, dummy.clone()],
        ExtWitness::new(fixture_zz_ext()),
    );
    assert!(!is_satisfied_v2(&c_mixed_a), "owner(nk_B)+nf(nk_A) with nk=nk_A must be unsatisfiable");

    // Consistent witness with nk_b (owner = H(nk_b), nf from nk_b) is satisfiable —
    // proves the failure above is the shared-wire equality, not the key choice.
    let mut honest_b = a0.clone();
    honest_b.nk = nk_b;
    honest_b.owner_pk_in = hash_owner_pk(nk_b);
    honest_b.nf = hash_nf(nk_b, rho, Fr::from(a0.merkle_index as u64));
    honest_b.cm_out = hash_cm(honest_b.value_out, honest_b.owner_pk_out, honest_b.nf, honest_b.rcm_out);
    // the note itself is owned by nk_b: recompute cm_in and its Merkle path/anchor
    let cm_in_b = hash_cm(honest_b.value_in, honest_b.owner_pk_in, honest_b.rho, honest_b.rcm_in);
    let (anchor_b, path_b) = single_leaf_merkle_path(cm_in_b, honest_b.merkle_index);
    honest_b.anchor = anchor_b;
    honest_b.merkle_path = path_b;
    let c_honest_b = ShieldedActionCircuitV2::<2>::new(
        domain_id_v2(),
        vec![honest_b, dummy],
        ExtWitness::new(fixture_zz_ext()),
    );
    assert!(is_satisfied_v2(&c_honest_b));
    let _ = path;
}

#[test]
fn ext_public_input_ic_is_nonzero() {
    // V2-09 structural: vk.gamma_abc_g1.len() == n_public_inputs + 1 == 11 and
    // gamma_abc_g1[10] (public input index 4K+1 = 9 → index 10) is a non-zero curve point.
    let setup = dev_setup_v2::<2>(DEV_SETUP_SEED_K2_V2, domain_id_v2()).unwrap();
    assert_eq!(setup.vk.gamma_abc_g1.len(), 11);
    assert!(!setup.vk.gamma_abc_g1[10].is_zero());
    for (i, p) in setup.vk.gamma_abc_g1.iter().enumerate() {
        assert!(!p.is_zero(), "gamma_abc_g1[{i}] must be non-zero");
    }
    let vk = deserialize_vk(&serialize_vk(&setup.vk)).unwrap();
    assert_eq!(vk.gamma_abc_g1.len(), 11);
}

// ===========================================================================
// Positive round trips (V2-01 … V2-04) + fixtures
// ===========================================================================

#[test]
fn v2_static_spend_proves_and_verifies_k2() {
    let circuit = circuit_zz_k2();
    let inputs = circuit.public_inputs();
    let proof = prove_bundle_v2_seeded(&setup2_v2().pk, &circuit, 0x5EED_2201).expect("prove");
    let verifier = shielded_v2_verifier(&setup2_v2().vk);
    assert_eq!(verifier.n_public_inputs(), 10);
    assert!(verifier.verify(&proof, &inputs).expect("verify"));
    assert!(verify_bundle_v2(&setup2_v2().vk, &proof, &inputs).unwrap());
    assert_eq!(serialize_proof(&proof).len(), 128);
}

#[test]
fn v2_diversified_spend_proves_and_verifies_k2() {
    let circuit = circuit_div_k2();
    let actions = fixture_diversified_zz_actions();
    assert!(!actions[0].is_static);
    assert_eq!(actions[0].owner_pk_in, fixture_div_pk());
    assert_eq!(actions[0].d, fixture_d_fr());
    let inputs = circuit.public_inputs();
    let proof = prove_bundle_v2_seeded(&setup2_v2().pk, &circuit, 0x5EED_2202).expect("prove");
    let verifier = shielded_v2_verifier(&setup2_v2().vk);
    assert!(verifier.verify(&proof, &inputs).expect("verify"));
}

#[test]
fn v2_unshield_shape_proves_and_verifies_k2() {
    let circuit = circuit_unshield_k2();
    let inputs = circuit.public_inputs();
    assert_eq!(inputs.len(), 10);
    assert_eq!(inputs[9], fixture_exit_ext());
    // action0 spend 10 LEC -> 3 LEC change (vb = +7 LEC); action1 dummy value_out = 0
    assert_eq!(inputs[4], Fr::from(700_000_000u64));
    assert_eq!(inputs[8], Fr::zero());
    assert_ne!(inputs[2], Fr::zero(), "action0 nf must be non-zero");
    assert_eq!(inputs[6], Fr::zero(), "action1 (dummy) nf must be zero");
    let proof = prove_bundle_v2_seeded(&setup2_v2().pk, &circuit, 0x5EED_0202).expect("prove");
    assert!(shielded_v2_verifier(&setup2_v2().vk).verify(&proof, &inputs).unwrap());
}

#[test]
fn v2_zz_shape_proves_and_verifies_k2() {
    let circuit = circuit_zz_k2();
    let inputs = circuit.public_inputs();
    assert_eq!(inputs.len(), 10);
    assert_eq!(inputs[9], fixture_zz_ext());
    assert_eq!(inputs[9].into_bigint().num_bits(), 253);
    let proof = prove_bundle_v2_seeded(&setup2_v2().pk, &circuit, 0x5EED_0222).expect("prove");
    assert!(shielded_v2_verifier(&setup2_v2().vk).verify(&proof, &inputs).unwrap());
}

#[test]
fn v2_k8_unshield_proves_and_verifies() {
    let circuit = circuit_k8_unshield();
    let inputs = circuit.public_inputs();
    assert_eq!(inputs.len(), 34);
    let proof = prove_bundle_v2_seeded(&setup8_v2().pk, &circuit, 0x5EED_0208).expect("prove K=8");
    assert!(shielded_v2_verifier(&setup8_v2().vk).verify(&proof, &inputs).unwrap());
    // v2 K=8 proof does not verify on the K=2 v2 VK
    assert!(!shielded_v2_verifier(&setup2_v2().vk).verify(&proof, &inputs).unwrap());
}

#[test]
fn v2_fixture_proofs_verify_against_pinned_vks() {
    let vk2 = read_fixture("vk2_v2_shielded.bin");
    let vk8 = read_fixture("vk8_v2_shielded.bin");
    assert_eq!(vk2.len(), 584);
    assert_eq!(vk8.len(), 1352);
    assert_eq!(
        hex32(&sha256(&vk2)),
        "0e246ab99253f8ee3a744965a3aba9e3b1fad00fef994dd307b539e1121ef6d4"
    );
    assert_eq!(
        hex32(&sha256(&vk8)),
        "1c84a90c019a49088b91dca3ee681f0600b2a515a84af6304c646bd74bd19dd1"
    );
    assert_eq!(fs::read_to_string(fixtures_dir().join("vk2_v2_shielded.sha256")).unwrap().trim(), hex32(&sha256(&vk2)));
    assert_eq!(fs::read_to_string(fixtures_dir().join("vk8_v2_shielded.sha256")).unwrap().trim(), hex32(&sha256(&vk8)));

    let vk2 = deserialize_vk(&vk2).unwrap();
    let vk8 = deserialize_vk(&vk8).unwrap();
    let ver2 = shielded_v2_verifier(&vk2);
    let ver8 = shielded_v2_verifier(&vk8);
    assert_eq!(ver2.n_public_inputs(), 10);
    assert_eq!(ver8.n_public_inputs(), 34);

    for (proof_file, inputs_file) in [
        ("proof2_v2_shielded.bin", "inputs2_v2_shielded.bin"),
        ("proof2_v2_zz_shielded.bin", "inputs2_v2_zz_shielded.bin"),
        ("proof2_v2_diversified_shielded.bin", "inputs2_v2_diversified_shielded.bin"),
    ] {
        let proof = deserialize_proof(&read_fixture(proof_file)).unwrap();
        let inputs = public_inputs_from_bytes(&read_fixture(inputs_file)).unwrap();
        assert_eq!(inputs.len(), 10);
        assert_eq!(inputs[0], domain_id_v2());
        assert!(ver2.verify(&proof, &inputs).expect("verify fixture"), "{proof_file}");
    }
    let proof8 = deserialize_proof(&read_fixture("proof8_v2_shielded.bin")).unwrap();
    let inputs8 = public_inputs_from_bytes(&read_fixture("inputs8_v2_shielded.bin")).unwrap();
    assert_eq!(inputs8.len(), 34);
    assert!(ver8.verify(&proof8, &inputs8).unwrap());

    // Each fixture's LECS2 wire verifies against the pinned vk
    for (bundle_file, k, expect_amount) in [
        ("lecs2_k2_unshield.bin", 2usize, FIXTURE_UNSHIELD_LEM),
        ("lecs2_k2_zz.bin", 2, 0),
        ("lecs2_k2_diversified.bin", 2, 0),
        ("lecs2_k8_unshield.bin", 8, FIXTURE_K8_UNSHIELD_LEM),
    ] {
        let raw = read_fixture(bundle_file);
        let parsed = parse_lecs2(&raw).expect("parse lecs2 fixture");
        assert_eq!(parsed.action_weight, k);
        assert_eq!(parsed.unshield_amount_lem, expect_amount);
        check_lecs2_policy(&parsed).expect("policy");
        let proof = deserialize_proof(&parsed.proof).unwrap();
        let ok = if k == 2 {
            ver2.verify(&proof, &parsed.public_inputs).unwrap()
        } else {
            ver8.verify(&proof, &parsed.public_inputs).unwrap()
        };
        assert!(ok, "{bundle_file} must verify");
    }
}

// ===========================================================================
// Adversarial satisfaction matrix (V2-05 … V2-16)
// ===========================================================================

#[test]
fn static_owner_pk_mismatch_is_unsatisfiable() {
    // V2-05
    let actions = fixture_zz_actions();
    let mut a0 = actions[0].clone();
    a0.owner_pk_in += Fr::one();
    // keep cm_in consistent with the tampered owner so only ownership can fail
    let cm_in = hash_cm(a0.value_in, a0.owner_pk_in, a0.rho, a0.rcm_in);
    let (anchor, path) = single_leaf_merkle_path(cm_in, a0.merkle_index);
    a0.anchor = anchor;
    a0.merkle_path = path;
    let circuit = ShieldedActionCircuitV2::<2>::new(
        domain_id_v2(),
        vec![a0, actions[1].clone()],
        ExtWitness::new(fixture_zz_ext()),
    );
    assert!(!is_satisfied_v2(&circuit));
    let err = prove_bundle_v2_seeded(&setup2_v2().pk, &circuit, 0xBAD5).unwrap_err();
    assert!(matches!(err, ProveError::Unsatisfiable));
}

#[test]
fn diversified_owner_pk_mismatch_is_unsatisfiable() {
    // V2-06: wrong `d` and +1 on pk_d
    let actions = fixture_diversified_zz_actions();
    let mut wrong_d = actions[0].clone();
    wrong_d.d += Fr::one();
    let c = ShieldedActionCircuitV2::<2>::new(
        domain_id_v2(),
        vec![wrong_d, actions[1].clone()],
        ExtWitness::new(fixture_zz_ext()),
    );
    assert!(!is_satisfied_v2(&c));

    let mut wrong_pk = actions[0].clone();
    wrong_pk.owner_pk_in += Fr::one();
    let cm_in = hash_cm(wrong_pk.value_in, wrong_pk.owner_pk_in, wrong_pk.rho, wrong_pk.rcm_in);
    let (anchor, path) = single_leaf_merkle_path(cm_in, wrong_pk.merkle_index);
    wrong_pk.anchor = anchor;
    wrong_pk.merkle_path = path;
    let c = ShieldedActionCircuitV2::<2>::new(
        domain_id_v2(),
        vec![wrong_pk, actions[1].clone()],
        ExtWitness::new(fixture_zz_ext()),
    );
    assert!(!is_satisfied_v2(&c));
}

#[test]
fn valid_note_of_a_with_nk_b_is_unsatisfiable() {
    // V2-07 (Bob #754 #1): note owned by A (owner_pk_A = H(nk_A)) presented with nk_B
    let actions = fixture_zz_actions();
    let nk_b = Fr::from(8u64);
    for is_static in [true, false] {
        let mut a0 = actions[0].clone();
        a0.nk = nk_b;
        a0.is_static = is_static;
        if !is_static {
            // diversified branch uses the same owner_pk_A but a different d
            a0.d = fixture_d_fr();
        }
        a0.nf = hash_nf(nk_b, a0.rho, Fr::from(a0.merkle_index as u64));
        a0.cm_out = hash_cm(a0.value_out, a0.owner_pk_out, a0.nf, a0.rcm_out);
        a0.value_balance = a0.value_in - a0.value_out;
        // keep the note's cm_in/merkle membership (owner_pk_A is inside cm_in)
        let circuit = ShieldedActionCircuitV2::<2>::new(
            domain_id_v2(),
            vec![a0, actions[1].clone()],
            ExtWitness::new(fixture_zz_ext()),
        );
        assert!(
            !is_satisfied_v2(&circuit),
            "note of A with nk_B must be unsatisfiable (is_static={is_static})"
        );
    }
}

#[test]
fn v1_attack_replay_is_unsatisfiable() {
    // V2-08: the v1 ownership gap attack — sender knows the victim note preimage
    // (value, owner_pk_v, rho, rcm) and picks an attacker-chosen nk' != nk_v.
    let victim_nk = Fr::from(7u64);
    let owner_pk_v = hash_owner_pk(victim_nk);
    let attacker_nk = Fr::from(99u64);
    let value_in = 10 * UNIT;
    let value_out = 10 * UNIT;
    let rcm_in = Fr::from(1001u64);
    let rho = Fr::from(4001u64);
    let cm_in = hash_cm(Fr::from(value_in), owner_pk_v, rho, rcm_in);
    let (anchor, path) = single_leaf_merkle_path(cm_in, 3);

    // (a) attacker keeps owner_pk_v but uses attacker_nk → v1 would accept, v2 rejects.
    let attack = ActionWitnessV2::spend_static(
        anchor,
        value_in,
        rcm_in,
        owner_pk_v,
        attacker_nk,
        rho,
        path,
        3,
        value_out,
        Fr::from(5001u64),
        owner_pk_v,
    );
    let dummy = ActionWitnessV2::dummy(empty_merkle_root(), 0, Fr::from(5002u64), owner_pk_v);
    let circuit = ShieldedActionCircuitV2::<2>::new(
        domain_id_v2(),
        vec![attack, dummy],
        ExtWitness::new(fixture_zz_ext()),
    );
    assert!(!is_satisfied_v2(&circuit), "attack with owner_pk_v + nk' must be rejected");

    // (b) attacker also tries the diversified branch with attacker-chosen d.
    let attack_div = ActionWitnessV2::spend_diversified(
        anchor,
        value_in,
        rcm_in,
        owner_pk_v,
        attacker_nk,
        rho,
        Fr::from(12345u64),
        path,
        3,
        value_out,
        Fr::from(5001u64),
        owner_pk_v,
    );
    let dummy2 = ActionWitnessV2::dummy(empty_merkle_root(), 0, Fr::from(5002u64), owner_pk_v);
    let circuit = ShieldedActionCircuitV2::<2>::new(
        domain_id_v2(),
        vec![attack_div, dummy2],
        ExtWitness::new(fixture_zz_ext()),
    );
    assert!(!is_satisfied_v2(&circuit), "diversified branch attack must be rejected");

    // (c) the true owner (owner_pk_v + nk_v) satisfies the same note.
    let honest = ActionWitnessV2::spend_static(
        anchor,
        value_in,
        rcm_in,
        owner_pk_v,
        victim_nk,
        rho,
        path,
        3,
        value_out,
        Fr::from(5001u64),
        owner_pk_v,
    );
    let dummy3 = ActionWitnessV2::dummy(empty_merkle_root(), 0, Fr::from(5002u64), owner_pk_v);
    let circuit = ShieldedActionCircuitV2::<2>::new(
        domain_id_v2(),
        vec![honest, dummy3],
        ExtWitness::new(fixture_zz_ext()),
    );
    assert!(is_satisfied_v2(&circuit));
}

#[test]
fn ext_public_input_bitflip_fails_verify() {
    // V2-09
    let circuit = circuit_unshield_k2();
    let proof = prove_bundle_v2_seeded(&setup2_v2().pk, &circuit, 0x5EED_0909).unwrap();
    let inputs = circuit.public_inputs();
    let verifier = shielded_v2_verifier(&setup2_v2().vk);
    assert!(verifier.verify(&proof, &inputs).unwrap());
    for bit in [0u32, 1, 7, 63, 127, 200, 252] {
        let mut t = inputs.clone();
        t[9] += two_pow(bit);
        assert!(!verifier.verify(&proof, &t).unwrap(), "ext bit {bit} flip must fail");
    }
    // Also bit 253 set (range overflow) as a raw input value is non-canonical? (2^253 < q)
    let mut t = inputs.clone();
    t[9] = two_pow(253);
    assert!(!verifier.verify(&proof, &t).unwrap());
}

#[test]
fn field_flip_recomputed_ext_fails_verify() {
    // V2-10a/b/c: flipping ANY of recipient_pkh / fee_lem / unshield_lem /
    // deadline_height / action_kind recomputes ext_data_hash → old proof invalid.
    let circuit = circuit_unshield_k2();
    let proof = prove_bundle_v2_seeded(&setup2_v2().pk, &circuit, 0x5EED_0210).unwrap();
    let inputs = circuit.public_inputs();
    let verifier = shielded_v2_verifier(&setup2_v2().vk);
    assert!(verifier.verify(&proof, &inputs).unwrap());
    let pkh = fixture_recipient_pkh_32();

    // (a) old proof vs recomputed public input
    let mut pkh_flip = pkh;
    pkh_flip[2] ^= 0x01;
    let mutations = [
        ("recipient", compute_ext_data_hash_v2(1, 0x54, 1, &pkh_flip, FIXTURE_UNSHIELD_LEM, 0, 0)),
        ("fee", compute_ext_data_hash_v2(1, 0x54, 1, &pkh, FIXTURE_UNSHIELD_LEM, 1, 0)),
        ("amount", compute_ext_data_hash_v2(1, 0x54, 1, &pkh, FIXTURE_UNSHIELD_LEM + 1, 0, 0)),
        ("deadline", compute_ext_data_hash_v2(1, 0x54, 1, &pkh, FIXTURE_UNSHIELD_LEM, 0, 1)),
        ("action_kind", compute_ext_data_hash_v2(1, 0x54, 0, &pkh, FIXTURE_UNSHIELD_LEM, 0, 0)),
    ];
    for (name, ext) in mutations {
        let mut t = inputs.clone();
        t[9] = ext;
        assert!(!verifier.verify(&proof, &t).unwrap(), "field {name} flip must fail verify");
        // (c) bit-flipped hash directly
        let mut t3 = inputs.clone();
        t3[9] += Fr::one();
        assert!(!verifier.verify(&proof, &t3).unwrap(), "hash {name}+1 must fail verify");
    }

    // (b) fixture negative inputs files agree
    for file in [
        "bad_inputs2_v2_ext_plus1.bin",
        "bad_inputs2_v2_recipient_plus1.bin",
        "bad_inputs2_v2_fee_plus1.bin",
        "bad_inputs2_v2_amount_plus1.bin",
        "bad_inputs2_v2_deadline_plus1.bin",
        "bad_inputs2_v2_action_kind_flip.bin",
    ] {
        let raw = read_fixture(file);
        assert_eq!(raw.len(), 320, "{file}");
        let t = public_inputs_from_bytes(&raw).unwrap();
        assert!(!verifier.verify(&proof, &t).unwrap(), "{file} must fail verification");
    }
    for file in [
        "bad_proof2_v2_wrong_nk.bin",
        "bad_proof2_v2_static_flag.bin",
        "bad_proof2_v2_neg_c.bin",
        "bad_proof2_v2_bitflip.bin",
        "bad_proof2_v2_truncated.bin",
        "bad_proof2_v2_trailing_byte.bin",
    ] {
        let raw = read_fixture(file);
        if let Some(p) = deserialize_proof(&raw) {
            // a decodable but wrong proof must fail; invalid encodings are rejected earlier
            assert!(!verifier.verify(&p, &inputs).unwrap(), "{file} must fail verify");
        }
    }
}

#[test]
fn ext_sq_mismatch_is_unsatisfiable() {
    // V2-11
    let actions = fixture_unshield_actions();
    let ext = fixture_exit_ext();
    let bad_ext = ExtWitness {
        ext_data_hash: ext,
        ext_sq: ext * ext + Fr::one(),
    };
    let circuit = ShieldedActionCircuitV2::<2>::new(domain_id_v2(), actions.to_vec(), bad_ext);
    assert!(!is_satisfied_v2(&circuit));
    let err = prove_bundle_v2_seeded(&setup2_v2().pk, &circuit, 0xBAD11).unwrap_err();
    assert!(matches!(err, ProveError::Unsatisfiable));
}

#[test]
fn ext_253_bit_range_check_enforced() {
    // V2-12: 2^253 (bit 253 set) → unsatisfiable; 2^253 − 1 accepted.
    let actions = fixture_unshield_actions();
    let overflow = two_pow(253);
    let circ_over = ShieldedActionCircuitV2::<2>::new(
        domain_id_v2(),
        actions.to_vec(),
        ExtWitness::new(overflow),
    );
    assert!(!is_satisfied_v2(&circ_over));
    // 2^253 + small still sets bit 253 → unsatisfiable
    let circ_over2 = ShieldedActionCircuitV2::<2>::new(
        domain_id_v2(),
        actions.to_vec(),
        ExtWitness::new(two_pow(253) + Fr::from(12345u64)),
    );
    assert!(!is_satisfied_v2(&circ_over2));

    // 2^253 − 1 is accepted by the circuit (range only; consensus checks the digest).
    let max = two_pow(253) - Fr::one();
    let circ_max = ShieldedActionCircuitV2::<2>::new(
        domain_id_v2(),
        actions.to_vec(),
        ExtWitness::new(max),
    );
    let (_, ok) = circuit_stats_v2(&circ_max).unwrap();
    assert!(ok);
    let proof = prove_bundle_v2_seeded(&setup2_v2().pk, &circ_max, 0x5EED_0212).unwrap();
    let inputs = circ_max.public_inputs();
    assert!(shielded_v2_verifier(&setup2_v2().vk).verify(&proof, &inputs).unwrap());
}

#[test]
fn non_dummy_value_in_zero_is_unsatisfiable() {
    // V2-13 (H-2, D-20): a non-dummy action with value_in = 0 can no longer skip Merkle
    // membership and inject a free arbitrary nullifier.
    let nk = Fr::from(7u64);
    let owner = hash_owner_pk(nk);
    let rho = Fr::from(77u64);
    let rcm_in = Fr::from(88u64);
    // Even with a valid leaf cm for value 0 and a correct Merkle path:
    let cm_in = hash_cm(Fr::zero(), owner, rho, rcm_in);
    let (anchor, path) = single_leaf_merkle_path(cm_in, 0);
    let a0 = ActionWitnessV2::spend_static(
        anchor,
        0,
        rcm_in,
        owner,
        nk,
        rho,
        path,
        0,
        0,
        Fr::from(5013u64),
        owner,
    );
    let dummy = ActionWitnessV2::dummy(empty_merkle_root(), 0, Fr::from(5014u64), owner);
    let circuit = ShieldedActionCircuitV2::<2>::new(
        domain_id_v2(),
        vec![a0, dummy],
        ExtWitness::new(fixture_zz_ext()),
    );
    assert!(!is_satisfied_v2(&circuit), "H-2: non-dummy value_in = 0 must be rejected");

    // Also with a bogus anchor (the v1 free-nullifier attack shape)
    let bad_anchor = Fr::from(123u64);
    let a0 = ActionWitnessV2::spend_static(
        bad_anchor,
        0,
        rcm_in,
        owner,
        nk,
        rho,
        [Fr::zero(); MERKLE_DEPTH],
        0,
        0,
        Fr::from(5013u64),
        owner,
    );
    let dummy = ActionWitnessV2::dummy(empty_merkle_root(), 0, Fr::from(5014u64), owner);
    let circuit = ShieldedActionCircuitV2::<2>::new(
        domain_id_v2(),
        vec![a0, dummy],
        ExtWitness::new(fixture_zz_ext()),
    );
    assert!(!is_satisfied_v2(&circuit), "H-2: arbitrary anchor with value_in=0 must be rejected");
}

#[test]
fn dummy_with_nonzero_value_in_is_unsatisfiable() {
    // V2-14 (circuit half): a dummy claiming value_in != 0 violates dummy safety.
    let actions = fixture_zz_actions();
    let mut dummy = actions[1].clone();
    dummy.value_in = Fr::from(1u64);
    dummy.value_balance = dummy.value_in - dummy.value_out;
    let circuit = ShieldedActionCircuitV2::<2>::new(
        domain_id_v2(),
        vec![actions[0].clone(), dummy],
        ExtWitness::new(fixture_zz_ext()),
    );
    assert!(!is_satisfied_v2(&circuit));
}

#[test]
fn domain_and_version_replay_matrix() {
    // V2-15: v1 proof on v2 VK, v2 proof on v1 VK, and a wrong-domain v2 setup.
    let v1_setup = dev_setup::<2>(DEV_SETUP_SEED_K2, testnet_domain_id()).unwrap();
    let v2_setup = setup2_v2();

    // v1 fixture proof + inputs
    let proof1 = deserialize_proof(&read_fixture("proof2_shielded.bin")).unwrap();
    let inputs1 = public_inputs_from_bytes(&read_fixture("inputs2_shielded.bin")).unwrap();
    // v2 fixture proof + inputs
    let proof2 = deserialize_proof(&read_fixture("proof2_v2_shielded.bin")).unwrap();
    let inputs2 = public_inputs_from_bytes(&read_fixture("inputs2_v2_shielded.bin")).unwrap();

    assert!(ShieldedVerifier::from_vk(&v1_setup.vk).verify(&proof1, &inputs1).unwrap());
    assert!(ShieldedVerifier::from_vk(&v2_setup.vk).verify(&proof2, &inputs2).unwrap());

    // cross-version: v1 proof on v2 VK (10 vs 9 inputs) → false; v2 proof on v1 VK → false
    assert!(!ShieldedVerifier::from_vk(&v2_setup.vk).verify(&proof1, &inputs1).unwrap());
    assert!(!ShieldedVerifier::from_vk(&v1_setup.vk).verify(&proof2, &inputs2).unwrap());
    // Pad the v1 inputs to 10 words and try anyway — still false.
    let mut padded = inputs1.clone();
    padded.push(Fr::zero());
    assert!(!ShieldedVerifier::from_vk(&v2_setup.vk).verify(&proof1, &padded).unwrap());
    // Truncate v2 inputs to 9 words — still false.
    assert!(!ShieldedVerifier::from_vk(&v1_setup.vk).verify(&proof2, &inputs2[..9]).unwrap());
    // v1 proof with v2 domain word swapped into [0] — still false (different VK).
    let mut swapped = inputs1.clone();
    swapped[0] = domain_id_v2();
    swapped.push(fixture_exit_ext());
    assert!(!ShieldedVerifier::from_vk(&v2_setup.vk).verify(&proof1, &swapped).unwrap());

    // A v2 setup for a different chain id (0x55 instead of 0x54) yields a different VK;
    // the LEC v2 fixture proof does not verify under it.
    let wrong_domain = domain_id(0x55, 2);
    let wrong_setup = dev_setup_v2::<2>(DEV_SETUP_SEED_K2_V2, wrong_domain).unwrap();
    assert_ne!(serialize_vk(&wrong_setup.vk), serialize_vk(&v2_setup.vk));
    assert!(!ShieldedVerifier::from_vk(&wrong_setup.vk).verify(&proof2, &inputs2).unwrap());

    // The LEC v2 VK and v1 VK are distinct artifacts.
    assert_ne!(
        hex32(&sha256(&serialize_vk(&v2_setup.vk))),
        hex32(&sha256(&serialize_vk(&v1_setup.vk)))
    );
    let _ = setup1_v2(); // cached K=1 v2 setup is constructible and domain-bound
}

#[test]
fn exhaustive_single_bit_tamper_of_public_inputs() {
    // V2-16: all 10 public inputs × 12 bit positions → verify == false.
    let circuit = circuit_unshield_k2();
    let proof = prove_bundle_v2_seeded(&setup2_v2().pk, &circuit, 0x5EED_0216).unwrap();
    let inputs = circuit.public_inputs();
    let verifier = shielded_v2_verifier(&setup2_v2().vk);
    assert!(verifier.verify(&proof, &inputs).unwrap());
    let bits = [0u32, 1, 2, 7, 31, 63, 100, 150, 200, 250, 253, 254];
    for i in 0..inputs.len() {
        for bit in bits {
            let mut t = inputs.clone();
            t[i] += two_pow(bit);
            assert!(
                !verifier.verify(&proof, &t).unwrap(),
                "public input {i} bit {bit} flip must fail verification"
            );
        }
    }
}

// ===========================================================================
// v1 untouched regression (V2-38 / Jack #755)
// ===========================================================================

#[test]
fn v1_keys_fixtures_and_counts_are_untouched() {
    let vk2 = read_fixture("vk2_shielded.bin");
    let vk8 = read_fixture("vk8_shielded.bin");
    assert_eq!(
        hex32(&sha256(&vk2)),
        "7fb92c5dcfbf6657d96036c28fd5aee784115a0a827a439d43b601c91a02832f"
    );
    assert_eq!(
        hex32(&sha256(&vk8)),
        "f558bf1b1341844e48958cc7da1e91013a92e21f63a4ade2e14d13ab3e733f1b"
    );
    assert_eq!(
        hex32(&sha256(&read_fixture("manifest.json"))),
        "d298cf3bebc042e72d9b12fc006129255de7be24f14ec65347a41b9d74bc2703"
    );
    // v1 constraint counts unchanged
    let v1_k2 = ShieldedActionCircuit::<2>::new(
        testnet_domain_id(),
        vec![
            ActionWitness::dummy(Fr::zero(), 0, Fr::zero(), Fr::zero()),
            ActionWitness::dummy(Fr::zero(), 0, Fr::zero(), Fr::zero()),
        ],
    );
    let (stats, ok) = circuit_stats(&v1_k2).unwrap();
    assert!(ok);
    assert_eq!(stats.constraints, 33_671);
    assert_eq!(stats.witness_variables, 33_736);
    assert_eq!(stats.instance_variables, 10);
    // v1 domain id stays 5,505,025 and distinct from v2
    assert_eq!(testnet_domain_id(), Fr::from(5_505_025u64));
    assert_ne!(testnet_domain_id(), domain_id_v2());
    // v1 proof still verifies under v1 VK after v2 module is linked in
    let v1_setup = dev_setup::<2>(DEV_SETUP_SEED_K2, testnet_domain_id()).unwrap();
    let proof1 = deserialize_proof(&read_fixture("proof2_shielded.bin")).unwrap();
    let inputs1 = public_inputs_from_bytes(&read_fixture("inputs2_shielded.bin")).unwrap();
    assert!(ShieldedVerifier::from_vk(&v1_setup.vk).verify(&proof1, &inputs1).unwrap());
    assert_eq!(vk2.len(), 552);
    assert_eq!(vk8.len(), 1320);
}

// ===========================================================================
// LECS2 wire codec & policy (V2-18 … V2-24, Rust half)
// ===========================================================================

#[test]
fn lecs2_wire_k2_and_k8_roundtrip() {
    // V2-18: encode → parse identity; offsets; derived action_kind; exact sizes.
    for (file, k, amount, kind) in [
        ("lecs2_k2_unshield.bin", 2usize, FIXTURE_UNSHIELD_LEM, 1u8),
        ("lecs2_k2_zz.bin", 2, 0, 0),
        ("lecs2_k2_diversified.bin", 2, 0, 0),
        ("lecs2_k8_unshield.bin", 8, FIXTURE_K8_UNSHIELD_LEM, 1),
    ] {
        let raw = read_fixture(file);
        assert_eq!(raw.len(), if k == 2 { LECS2_K2_BYTES } else { LECS2_K8_BYTES });
        assert_eq!(raw.len(), if k == 2 { 484 } else { 1252 });
        assert_eq!(&raw[0..5], b"LECS2");
        assert_eq!(raw[5], 1);
        assert_eq!(raw[6] as usize, k);
        assert_eq!(raw[7], 0);
        assert_eq!(&raw[8..16], &0u64.to_le_bytes());
        let trailer = u32::from_le_bytes(raw[raw.len() - 4..].try_into().unwrap());
        assert_eq!(trailer as usize, raw.len());
        let parsed = parse_lecs2(&raw).expect("parse");
        assert_eq!(parsed.kind as usize, k);
        assert_eq!(parsed.action_weight, k);
        assert_eq!(parsed.fee_lem, 0);
        assert_eq!(parsed.unshield_amount_lem, amount);
        assert_eq!(parsed.deadline_height, 0);
        assert_eq!(parsed.action_kind, kind);
        assert_eq!(parsed.public_inputs.len(), 4 * k + 2);
        assert_eq!(parsed.public_inputs[0], domain_id_v2());
        assert_eq!(parsed.public_inputs[4 * k + 1], parsed.ext_data_hash);
        // offsets: ext at 144+128K, pkh at 176+128K, amount 208+128K, deadline 216+128K
        let ext_off = 144 + 128 * k;
        assert_eq!(&raw[ext_off..ext_off + 32], fr_to_le_bytes(&parsed.ext_data_hash));
        assert_eq!(&raw[ext_off + 32..ext_off + 64], &parsed.recipient_pkh_32);
        assert_eq!(
            u64::from_le_bytes(raw[ext_off + 64..ext_off + 72].try_into().unwrap()),
            amount
        );
        assert_eq!(
            u64::from_le_bytes(raw[ext_off + 72..ext_off + 80].try_into().unwrap()),
            0
        );
        check_lecs2_policy(&parsed).expect("fixture policy");
        // canonical re-encode is byte-identical
        let re = encode_lecs2(
            parsed.fee_lem,
            &parsed.proof,
            &parsed.public_inputs,
            &parsed.recipient_pkh_32,
            parsed.unshield_amount_lem,
            parsed.deadline_height,
        )
        .unwrap();
        assert_eq!(re, raw, "{file} re-encode identity");
        // txid domain separation
        let txid = compute_lecs2_txid(&raw);
        assert_eq!(txid.len(), 32);
        assert_ne!(txid, sha256(&raw));
    }
}

#[test]
fn lecs2_parse_rejects_malformed() {
    // V2-19 / V2-20
    let good = read_fixture("lecs2_k2_unshield.bin");
    let err = parse_lecs2(&good[..483]).unwrap_err();
    assert_eq!(err.kind, "WITNESS_INVALID");
    let mut trailing = good.clone();
    trailing.push(0);
    assert_eq!(parse_lecs2(&trailing).unwrap_err().kind, "WITNESS_INVALID");
    let mut bad = good.clone();
    let n = bad.len();
    bad[n - 1] ^= 0x01; // total_len
    assert_eq!(parse_lecs2(&bad).unwrap_err().kind, "WITNESS_INVALID");
    let mut bad = good.clone();
    bad[7] = 1; // flags
    assert_eq!(parse_lecs2(&bad).unwrap_err().kind, "WITNESS_INVALID");
    let mut bad = good.clone();
    bad[5] = 2; // wire version
    assert_eq!(parse_lecs2(&bad).unwrap_err().kind, "WITNESS_INVALID");
    let mut bad = good.clone();
    bad[0] = b'X'; // magic
    assert_eq!(parse_lecs2(&bad).unwrap_err().kind, "WITNESS_INVALID");
    let mut bad = good.clone();
    bad[6] = 3; // kind
    assert_eq!(parse_lecs2(&bad).unwrap_err().kind, "WITNESS_INVALID");
    let mut bad = good.clone();
    bad[6] = 8; // K=8 kind on a 484 B bundle
    assert_eq!(parse_lecs2(&bad).unwrap_err().kind, "WITNESS_INVALID");
    // non-canonical Fr (q) in an action word (action0 anchor at offset 144)
    let mut q_le = hex::decode("30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001").unwrap();
    q_le.reverse();
    let mut bad = good.clone();
    bad[144..176].copy_from_slice(&q_le);
    assert_eq!(parse_lecs2(&bad).unwrap_err().kind, "NON_CANONICAL");
    // ext >= 2^253 (set bit 253 → byte 31 |= 0x20)
    let mut bad = good.clone();
    bad[144 + 256 + 31] |= 0x20;
    assert_eq!(parse_lecs2(&bad).unwrap_err().kind, "NON_CANONICAL");
    // ext = q (non-canonical)
    let mut bad = good.clone();
    bad[400..432].copy_from_slice(&q_le);
    assert_eq!(parse_lecs2(&bad).unwrap_err().kind, "NON_CANONICAL");
}

#[test]
fn lecs2_policy_matrix() {
    // V2-21 … V2-24
    let good = read_fixture("lecs2_k2_unshield.bin");
    let ext_off = 400usize;
    let pkh_off = 432usize;
    let amt_off = 464usize;

    // z→z bundle (lecs2_k2_zz.bin) canonical null-exit rules
    let zz = read_fixture("lecs2_k2_zz.bin");
    let mut bad = zz.clone();
    bad[pkh_off] = 1; // nonzero recipient on z→z
    assert_eq!(check_lecs2_policy(&parse_lecs2(&bad).unwrap()).unwrap_err().kind, "RECIPIENT_INVALID");
    let mut bad = zz.clone();
    bad[ext_off + 72] = 1; // deadline != 0 on z→z
    assert_eq!(check_lecs2_policy(&parse_lecs2(&bad).unwrap()).unwrap_err().kind, "RECIPIENT_INVALID");

    // exit bundle mutations
    let mut bad = good.clone();
    bad[8] = 1; // fee = 1
    assert_eq!(check_lecs2_policy(&parse_lecs2(&bad).unwrap()).unwrap_err().kind, "FEE_NONZERO");
    let mut bad = good.clone();
    bad[amt_off] = bad[amt_off].wrapping_add(1); // amount 700,000,001 != Σvb
    assert_eq!(check_lecs2_policy(&parse_lecs2(&bad).unwrap()).unwrap_err().kind, "VALUE_BALANCE");
    let mut bad = good.clone();
    for b in bad[pkh_off..pkh_off + 20].iter_mut() {
        *b = 0; // recipient_pkh[0..20] == 0^20
    }
    assert_eq!(check_lecs2_policy(&parse_lecs2(&bad).unwrap()).unwrap_err().kind, "RECIPIENT_INVALID");
    let mut bad = good.clone();
    bad[pkh_off + 20] = 1; // tail not zero
    assert_eq!(check_lecs2_policy(&parse_lecs2(&bad).unwrap()).unwrap_err().kind, "RECIPIENT_INVALID");
    let mut bad = good.clone();
    bad[ext_off] ^= 0x01; // ext_data_hash mismatch
    assert_eq!(check_lecs2_policy(&parse_lecs2(&bad).unwrap()).unwrap_err().kind, "EXT_DATA_MISMATCH");

    // amount > MAX_SUPPLY_LEM with a matching (recomputed) ext & vb: build via encode
    let parsed = parse_lecs2(&good).unwrap();
    let big_amount = LECS2_MAX_SUPPLY_LEM + 1;
    let mut p2 = parsed.clone();
    p2.unshield_amount_lem = big_amount;
    // recompute ext so only the MAX_SUPPLY rule can fire
    p2.ext_data_hash = ext_data_hash_for_bundle_v2(big_amount, 0, 0, &p2.recipient_pkh_32);
    p2.public_inputs[9] = p2.ext_data_hash;
    // signed sum still 7 LEC → VALUE_BALANCE first; construct one where sum matches is
    // impossible in-circuit, so assert the check fails closed as VALUE_BALANCE.
    assert_eq!(check_lecs2_policy(&p2).unwrap_err().kind, "VALUE_BALANCE");

    // encode rejects a wrong domain id
    let mut wrong_domain_inputs = parsed.public_inputs.clone();
    wrong_domain_inputs[0] = testnet_domain_id();
    let err = encode_lecs2(0, &parsed.proof, &wrong_domain_inputs, &parsed.recipient_pkh_32, FIXTURE_UNSHIELD_LEM, 0).unwrap_err();
    assert_eq!(err.kind, "DOMAIN_ID");
    // encode rejects unsupported kind (K=1 → 6 public inputs)
    let err = encode_lecs2(0, &parsed.proof, &parsed.public_inputs[..6], &parsed.recipient_pkh_32, 0, 0).unwrap_err();
    assert_eq!(err.kind, "WITNESS_INVALID");
    // encode rejects ext with top bits set
    let mut bad_inputs = parsed.public_inputs.clone();
    bad_inputs[9] = two_pow(253);
    let err = encode_lecs2(0, &parsed.proof, &bad_inputs, &parsed.recipient_pkh_32, FIXTURE_UNSHIELD_LEM, 0).unwrap_err();
    assert_eq!(err.kind, "NON_CANONICAL");
    // encode rejects wrong proof length
    let err = encode_lecs2(0, &parsed.proof[..127], &parsed.public_inputs, &parsed.recipient_pkh_32, FIXTURE_UNSHIELD_LEM, 0).unwrap_err();
    assert_eq!(err.kind, "WITNESS_INVALID");
}

#[test]
fn lecs2_value_balance_signed_64_edges() {
    assert_eq!(value_balance_signed_64(&Fr::zero()), Some(0));
    assert_eq!(value_balance_signed_64(&Fr::from(1u64)), Some(1));
    assert_eq!(value_balance_signed_64(&Fr::from(i64::MAX as u64)), Some(i64::MAX as i128));
    // q - 1 ≡ -1, q - 5 ≡ -5
    let q_minus_1 = Fr::zero() - Fr::one();
    assert_eq!(value_balance_signed_64(&q_minus_1), Some(-1));
    let neg5 = Fr::zero() - Fr::from(5u64);
    assert_eq!(value_balance_signed_64(&neg5), Some(-5));
    // -2^63 is the negative bound
    let min_i64_as_fr = Fr::zero() - Fr::from(1u64 << 63);
    assert_eq!(value_balance_signed_64(&min_i64_as_fr), Some(-(1i128 << 63)));
    // -(2^63 + 1) does not fit signed 64
    let too_small = Fr::zero() - Fr::from((1u64 << 63) + 1);
    assert_eq!(value_balance_signed_64(&too_small), None);
    // 2^64 (via a value that big) is not a valid signed-64 positive
    let big = Fr::from(1u128 << 64);
    assert_eq!(value_balance_signed_64(&big), None);
}

#[test]
fn lecs2_spend_nullifiers_and_txid() {
    let parsed = parse_lecs2(&read_fixture("lecs2_k2_unshield.bin")).unwrap();
    let nfs = spend_nullifiers(&parsed);
    // action0 is a real spend (nf != 0); action1 dummy (nf == 0)
    assert_eq!(nfs.len(), 1);
    assert_eq!(nfs[0], parsed.actions[0].nf);
    assert!(parsed.actions[1].nf.is_zero());
    let zz = parse_lecs2(&read_fixture("lecs2_k2_zz.bin")).unwrap();
    assert_eq!(spend_nullifiers(&zz).len(), 1);
    assert!(zz.actions[1].nf.is_zero());
    // txid = SHA-256("LECS2_TXID_V1" || raw)
    let raw = read_fixture("lecs2_k2_unshield.bin");
    let mut pre = b"LECS2_TXID_V1".to_vec();
    pre.extend_from_slice(&raw);
    assert_eq!(compute_lecs2_txid(&raw), sha256(&pre));
}

// ===========================================================================
// LECW2 witness codec (2A-6, V2-50 Rust half)
// ===========================================================================

#[test]
fn lecw2_encode_parse_roundtrip_matches_fixture_public_inputs() {
    // golden witnesses exported by export_shielded_v2
    let cases = [
        ("lecw2_k2_unshield.hex", "inputs2_v2_shielded.bin", "lecs2_k2_unshield.bin"),
        ("lecw2_k2_zz.hex", "inputs2_v2_zz_shielded.bin", "lecs2_k2_zz.bin"),
        ("lecw2_k2_diversified.hex", "inputs2_v2_diversified_shielded.bin", "lecs2_k2_diversified.bin"),
    ];
    for (hexfile, inputsfile, lecsfile) in cases {
        let raw = hex::decode(fs::read_to_string(fixtures_dir().join(hexfile)).unwrap().trim()).unwrap();
        assert_eq!(raw.len(), LECW2_K2_BYTES);
        assert_eq!(raw.len(), 2667);
        let parsed = parse_lecw2_k2(&raw).expect("parse lecw2");
        let circuit = ShieldedActionCircuitV2::<2>::new(
            domain_id_v2(),
            vec![parsed.actions[0].clone(), parsed.actions[1].clone()],
            ExtWitness::new(ext_data_hash_for_bundle_v2(
                parsed.unshield_amount_lem,
                parsed.fee_lem,
                parsed.deadline_height,
                &parsed.recipient_pkh_32,
            )),
        );
        let expected_inputs = read_fixture(inputsfile);
        assert_eq!(public_inputs_to_bytes(&circuit.public_inputs()), expected_inputs, "{hexfile}");
        let lecs_raw = read_fixture(lecsfile);
        let lecs = parse_lecs2(&lecs_raw).unwrap();
        assert_eq!(lecs.public_inputs, circuit.public_inputs());
        // re-encode identity
        let re = encode_lecw2_k2(
            parsed.fee_lem,
            parsed.unshield_amount_lem,
            parsed.deadline_height,
            &parsed.recipient_pkh_32,
            &parsed.actions,
        );
        assert_eq!(re, raw, "{hexfile} re-encode identity");
    }
}

#[test]
fn lecw2_parser_rejects_noncanonical_and_bad_rules() {
    let good = hex::decode(fs::read_to_string(fixtures_dir().join("lecw2_k2_unshield.hex")).unwrap().trim()).unwrap();
    assert_eq!(good.len(), 2667);
    let assert_err = |bytes: &[u8], kind: &str| {
        let err = parse_lecw2_k2(bytes).expect_err("must reject");
        assert_eq!(err.kind, kind, "{err}");
    };
    // header
    let mut b = good.clone();
    b[0] = b'X';
    assert_err(&b, "WITNESS_INVALID");
    let mut b = good.clone();
    b[5] = 2;
    assert_err(&b, "WITNESS_INVALID");
    let mut b = good.clone();
    b[6] = 8;
    assert_err(&b, "WITNESS_INVALID");
    let mut b = good.clone();
    b[7] = 1; // reserved u16
    assert_err(&b, "WITNESS_INVALID");
    let mut b = good.clone();
    b.push(0);
    assert_err(&b, "WITNESS_INVALID");
    assert_err(&good[..good.len() - 1], "WITNESS_INVALID");
    // fee != 0 → FEE_NONZERO (bytes 9..17 = fee; byte 9 is first byte of u64? header:
    // magic 5 + ver 1 + kind 1 + reserved 2 = 9 → fee at 9..17)
    let mut b = good.clone();
    b[9] = 1;
    assert_err(&b, "FEE_NONZERO");
    // recipient_pkh tail non-zero on an exit (recipient starts at offset 33)
    let mut b = good.clone();
    b[33 + 20] = 1;
    assert_err(&b, "WITNESS_INVALID");
    // exit with zero account
    let mut b = good.clone();
    for x in b[33..53].iter_mut() {
        *x = 0;
    }
    assert_err(&b, "WITNESS_INVALID");
    // action0 begins at 65
    let a0 = 65usize;
    // flags bits 2..7 set
    let mut b = good.clone();
    b[a0] |= 0x04;
    assert_err(&b, "WITNESS_INVALID");
    // non-canonical Fr (q) in action0 anchor (a0 + 1..33)
    let mut q_le = hex::decode("30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001").unwrap();
    q_le.reverse();
    let mut b = good.clone();
    b[a0 + 1..a0 + 33].copy_from_slice(&q_le);
    assert_err(&b, "WITNESS_INVALID");
    // non-dummy with value_in = 0 (value_in at a0 + 33 .. +41)
    let mut b = good.clone();
    for x in b[a0 + 33..a0 + 41].iter_mut() {
        *x = 0;
    }
    assert_err(&b, "WITNESS_INVALID");
    // static spend with d != 0: d is the last 32 B of the action
    let d_off = a0 + LECW2_ACTION_BYTES - 32;
    let mut b = good.clone();
    b[d_off] = 1;
    assert_err(&b, "WITNESS_INVALID");
    // non-dummy static with nk = 0 (nk at a0 + 1 + 32 + 16 + 32*3 ... computed below)
    // layout: flags(1) anchor(32) vin(8) vout(8) rcm_in(32) owner_pk_in(32) nk(32)
    let nk_off = a0 + 1 + 32 + 8 + 8 + 32 + 32;
    let mut b = good.clone();
    for x in b[nk_off..nk_off + 32].iter_mut() {
        *x = 0;
    }
    assert_err(&b, "WITNESS_INVALID");
    // Σ vb != amount: bump deadline (header deadline at 25..33) — sum stays 7e8, amount
    // unchanged; instead bump amount (17..25) by 1 → VALUE_BALANCE
    let mut b = good.clone();
    b[17] = b[17].wrapping_add(1);
    assert_err(&b, "VALUE_BALANCE");
    // dummy action1 with nonzero nk or d or value_in (a1 = 65 + 1301)
    let a1 = 65 + LECW2_ACTION_BYTES;
    let mut b = good.clone();
    b[a1 + 33] = 1; // value_in = 1 on dummy
    assert_err(&b, "WITNESS_INVALID");
    let mut b = good.clone();
    b[a1 + 1 + 32 + 8 + 8 + 32 + 32 + 32] = 1; // rho byte on dummy
    assert_err(&b, "WITNESS_INVALID");
    let mut b = good.clone();
    b[a1 + LECW2_ACTION_BYTES - 32] = 1; // d on dummy
    assert_err(&b, "WITNESS_INVALID");
    let mut b = good.clone();
    b[a1] |= 0x02; // is_static on dummy
    assert_err(&b, "WITNESS_INVALID");

    // z→z witness with nonzero recipient rejected; diversified witness requires d != 0
    let zz = hex::decode(fs::read_to_string(fixtures_dir().join("lecw2_k2_zz.hex")).unwrap().trim()).unwrap();
    let mut b = zz.clone();
    b[33] = 1;
    assert_err(&b, "WITNESS_INVALID");
    let div = hex::decode(fs::read_to_string(fixtures_dir().join("lecw2_k2_diversified.hex")).unwrap().trim()).unwrap();
    let mut b = div.clone();
    for x in b[d_off..d_off + 32].iter_mut() {
        *x = 0;
    }
    assert_err(&b, "WITNESS_INVALID");
    // wiping zeroes private fields
    let mut parsed = parse_lecw2_k2(&good).unwrap();
    parsed.wipe();
    assert!(parsed.actions[0].nk.is_zero());
    assert!(parsed.actions[0].rcm_in.is_zero());
    assert!(parsed.recipient_pkh_32.iter().all(|&x| x == 0));
    assert_eq!(parsed.unshield_amount_lem, 0);
}
