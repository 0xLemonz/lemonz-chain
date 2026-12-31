//! Phase 8B Wave 1 — real shielded BN254 Groth16 adversarial & soundness test suite
//! (Bob `#693` + Suçuk `#694` + Jack `#695` constraints).
//!
//! Run with: `cargo test -p lec-groth16-shielded --release --offline`

use ark_bn254::Fr;
use ark_ff::{BigInteger, One, PrimeField, Zero};
use lec_groth16_shielded::*;
use std::sync::OnceLock;

/// 1 LEC = 1e8 lems (same as `lec_primitives::constants::LEM_PER_LEC`).
const UNIT: u64 = 100_000_000;

fn test_domain() -> Fr {
    testnet_domain_id()
}

/// `2^bit` as an `Fr` element (`bit <= 253`, below the BN254 Fr modulus).
fn two_pow(bit: u32) -> Fr {
    let mut v = Fr::one();
    for _ in 0..bit {
        v += v;
    }
    v
}

// ---------------------------------------------------------------------------
// Cached deterministic single-party testnet setups (one per arity)
// ---------------------------------------------------------------------------

fn setup1() -> &'static DevSetup {
    static S: OnceLock<DevSetup> = OnceLock::new();
    S.get_or_init(|| dev_setup::<1>(DEV_SETUP_SEED_K1, test_domain()).expect("dev setup K=1"))
}

fn setup2() -> &'static DevSetup {
    static S: OnceLock<DevSetup> = OnceLock::new();
    S.get_or_init(|| dev_setup::<2>(DEV_SETUP_SEED_K2, test_domain()).expect("dev setup K=2"))
}

fn setup8() -> &'static DevSetup {
    static S: OnceLock<DevSetup> = OnceLock::new();
    S.get_or_init(|| dev_setup::<8>(DEV_SETUP_SEED_K8, test_domain()).expect("dev setup K=8"))
}

// ---------------------------------------------------------------------------
// Witness builders
// ---------------------------------------------------------------------------

struct NoteParams {
    rcm_in: Fr,
    owner_pk_in: Fr,
    nk: Fr,
    rho: Fr,
    rcm_out: Fr,
    owner_pk_out: Fr,
}

impl NoteParams {
    fn new(seed: u64) -> Self {
        Self {
            rcm_in: Fr::from(1000 + seed),
            owner_pk_in: Fr::from(2000 + seed),
            nk: Fr::from(3000 + seed),
            rho: Fr::from(4000 + seed),
            rcm_out: Fr::from(5000 + seed),
            owner_pk_out: Fr::from(6000 + seed),
        }
    }
}

/// Real spend witness for a single-leaf tree at position `index`.
fn spend_witness(value_in: u64, value_out: u64, index: u32, seed: u64) -> ActionWitness {
    let p = NoteParams::new(seed);
    let cm_in = hash_cm(Fr::from(value_in), p.owner_pk_in, p.rho, p.rcm_in);
    let (anchor, path) = single_leaf_merkle_path(cm_in, index);
    ActionWitness::spend(
        anchor,
        value_in,
        p.rcm_in,
        p.owner_pk_in,
        p.nk,
        p.rho,
        path,
        index,
        value_out,
        p.rcm_out,
        p.owner_pk_out,
    )
}

fn dummy_witness(value_out: u64, seed: u64) -> ActionWitness {
    let p = NoteParams::new(seed);
    ActionWitness::dummy(empty_merkle_root(), value_out, p.rcm_out, p.owner_pk_out)
}

fn bundle2_spend_spend() -> ShieldedActionCircuit<2> {
    // 10 LEC → 6.5 LEC (balance +3.5 LEC) and 5 LEC → 5 LEC (balance 0).
    ShieldedActionCircuit::<2>::new(
        test_domain(),
        vec![
            spend_witness(10 * UNIT, 650_000_000, 7, 1),
            spend_witness(5 * UNIT, 5 * UNIT, 21, 2),
        ],
    )
}

fn bundle2_spend_dummy() -> ShieldedActionCircuit<2> {
    // 10 LEC → 6.5 LEC (+3.5 LEC) and a 3.5 LEC output-only dummy (−3.5 LEC): fee 0.
    ShieldedActionCircuit::<2>::new(
        test_domain(),
        vec![
            spend_witness(10 * UNIT, 650_000_000, 7, 1),
            dummy_witness(350_000_000, 2),
        ],
    )
}

// ---------------------------------------------------------------------------
// Positive tests
// ---------------------------------------------------------------------------

#[test]
fn valid_real_spend_proves_and_verifies_k1() {
    let circuit = ShieldedActionCircuit::<1>::new(
        test_domain(),
        vec![spend_witness(10 * UNIT, 650_000_000, 7, 1)],
    );
    let inputs = circuit.public_inputs();
    assert_eq!(inputs.len(), 5);
    assert_eq!(inputs[0], test_domain());
    assert_eq!(inputs[4], Fr::from(350_000_000)); // 3.5 LEC = value_in − value_out

    let setup = setup1();
    let verifier = ShieldedVerifier::from_vk(&setup.vk);
    assert_eq!(verifier.n_public_inputs(), 5);

    let proof = prove_bundle_seeded(&setup.pk, &circuit, 0xA11CE).expect("valid spend must prove");
    assert!(verifier.verify(&proof, &inputs).expect("verify"));

    // Wire round-trip: canonical 32-byte LE public inputs.
    let bytes = public_inputs_to_bytes(&inputs);
    assert_eq!(bytes.len(), 5 * 32);
    assert_eq!(public_inputs_from_bytes(&bytes).unwrap(), inputs);
}

#[test]
fn valid_bundle_k2_spend_spend_proves_and_verifies() {
    let circuit = bundle2_spend_spend();
    let inputs = circuit.public_inputs();
    assert_eq!(inputs.len(), 9);
    assert_eq!(inputs[4], Fr::from(350_000_000)); // action 0: +3.5 LEC
    assert_eq!(inputs[8], Fr::from(0)); // action 1: 0
                                        // Σ value_balance == 3.5 LEC (mod q)
    let sum = inputs[4] + inputs[8];
    assert_eq!(sum, Fr::from(350_000_000));

    let setup = setup2();
    let verifier = ShieldedVerifier::from_vk(&setup.vk);
    assert_eq!(verifier.n_public_inputs(), 9);
    let proof = prove_bundle_seeded(&setup.pk, &circuit, 0xB0B).expect("prove");
    assert!(verifier.verify(&proof, &inputs).unwrap());
    assert_eq!(serialize_proof(&proof).len(), 128);
}

#[test]
fn valid_dummy_output_only_action_k1_proves_and_verifies() {
    // value_in = 0, value_out = 10 LEC, is_dummy = 1.
    let w = dummy_witness(10 * UNIT, 3);
    assert!(w.is_dummy);
    assert_eq!(w.value_in, Fr::zero());
    assert_eq!(w.nf, Fr::zero());
    assert_eq!(w.value_balance, Fr::zero() - Fr::from(10 * UNIT));
    // canonical negative balance: q − 10 LEC
    assert_eq!(
        w.value_balance + Fr::from(10 * UNIT),
        Fr::zero(),
        "value_balance must be −value_out mod q"
    );

    let circuit = ShieldedActionCircuit::<1>::new(test_domain(), vec![w]);
    let inputs = circuit.public_inputs();
    let setup = setup1();
    let proof = prove_bundle_seeded(&setup.pk, &circuit, 0xD00D).expect("dummy must prove");
    assert!(verify_bundle(&setup.vk, &proof, &inputs).unwrap());
}

#[test]
fn valid_bundle_k2_spend_dummy_conserves_value() {
    let circuit = bundle2_spend_dummy();
    let inputs = circuit.public_inputs();
    assert_eq!(inputs[4], Fr::from(350_000_000)); // +3.5
    assert_eq!(inputs[8], Fr::zero() - Fr::from(350_000_000)); // −3.5 (mod q)
    assert_eq!(inputs[4] + inputs[8], Fr::zero()); // fee = 0
    assert_eq!(inputs[6], Fr::zero(), "dummy nf must be 0");

    let setup = setup2();
    let proof = prove_bundle_seeded(&setup.pk, &circuit, 0xCAFE).expect("prove");
    assert!(verify_bundle(&setup.vk, &proof, &inputs).unwrap());
}

#[test]
fn valid_bundle_k8_spend_shape_proves_and_verifies() {
    // 7 spends (2 LEC → 1.5 LEC each, +0.5 LEC) + 1 dummy 3.5 LEC (−3.5 LEC): fee 0.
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
    let circuit = ShieldedActionCircuit::<8>::new(test_domain(), actions);
    let inputs = circuit.public_inputs();
    assert_eq!(inputs.len(), 33);
    let mut sum = Fr::zero();
    for i in 0..8 {
        sum += inputs[1 + 4 * i + 3];
    }
    assert_eq!(sum, Fr::zero(), "7×0.5 LEC − 3.5 LEC = 0");

    let (s8, ok8) = circuit_stats(&circuit).unwrap();
    assert!(ok8);
    assert_eq!(s8.constraints, 134_681, "header 1 + 8 × 16,835 per action");
    assert_eq!(
        s8.instance_variables,
        1 + 33,
        "leading One + 33 public inputs"
    );

    let setup = setup8();
    let verifier = ShieldedVerifier::from_vk(&setup.vk);
    assert_eq!(verifier.n_public_inputs(), 33);
    let proof = prove_bundle_seeded(&setup.pk, &circuit, 0x8888).expect("K=8 prove");
    assert!(verifier.verify(&proof, &inputs).unwrap());
}

// ---------------------------------------------------------------------------
// Structural / documented constraint counts
// ---------------------------------------------------------------------------

#[test]
fn constraint_count_is_as_documented() {
    let c1 = ShieldedActionCircuit::<1>::new(
        test_domain(),
        vec![spend_witness(10 * UNIT, 650_000_000, 7, 1)],
    );
    let (s1, ok1) = circuit_stats(&c1).unwrap();
    assert!(ok1);
    assert_eq!(
        s1.instance_variables,
        1 + 5,
        "leading One + 5 public inputs"
    );
    assert_eq!(s1.constraints, 16_836, "header 1 + 1 × 16,835 per action");

    let c2 = bundle2_spend_dummy();
    let (s2, ok2) = circuit_stats(&c2).unwrap();
    assert!(ok2);
    assert_eq!(
        s2.instance_variables,
        1 + 9,
        "leading One + 9 public inputs"
    );
    assert_eq!(s2.constraints, 33_671, "header 1 + 2 × 16,835 per action");

    // A dummy action has the exact same shape as a real spend (no witness-dependent
    // branching ⇒ deterministic VK).
    let c2b = bundle2_spend_spend();
    let (s2b, _) = circuit_stats(&c2b).unwrap();
    assert_eq!(s2.constraints, s2b.constraints);
    assert_eq!(s2.witness_variables, s2b.witness_variables);
}

#[test]
fn setup_is_deterministic_and_proofs_are_seeded_deterministic() {
    // Re-run the K=1 setup with the same seed → byte-identical VK.
    let again = dev_setup::<1>(DEV_SETUP_SEED_K1, test_domain()).unwrap();
    assert_eq!(
        serialize_vk(&again.vk),
        serialize_vk(&setup1().vk),
        "dev setup must be deterministic for a fixed seed"
    );
    let circuit = ShieldedActionCircuit::<1>::new(
        test_domain(),
        vec![spend_witness(10 * UNIT, 650_000_000, 7, 1)],
    );
    let p1 = prove_bundle_seeded(&setup1().pk, &circuit, 42).unwrap();
    let p2 = prove_bundle_seeded(&setup1().pk, &circuit, 42).unwrap();
    assert_eq!(serialize_proof(&p1), serialize_proof(&p2));
}

#[test]
fn vk_and_proof_serialization_roundtrip() {
    let setup = setup1();
    let vk_bytes = serialize_vk(&setup.vk);
    let vk2 = deserialize_vk(&vk_bytes).expect("vk must decode canonically");
    assert_eq!(serialize_vk(&vk2), vk_bytes);

    let pvk_bytes = serialize_pvk(&setup.pvk);
    assert!(!pvk_bytes.is_empty());

    let circuit = ShieldedActionCircuit::<1>::new(
        test_domain(),
        vec![spend_witness(10 * UNIT, 650_000_000, 7, 1)],
    );
    let proof = prove_bundle_seeded(&setup.pk, &circuit, 7).unwrap();
    let pb = serialize_proof(&proof);
    assert_eq!(pb.len(), 128);
    let proof2 = deserialize_proof(&pb).expect("proof must decode canonically");
    assert!(verify_bundle(&vk2, &proof2, &circuit.public_inputs()).unwrap());
    assert!(verify_bundle(&vk2, &proof, &circuit.public_inputs()).unwrap());
}

// ---------------------------------------------------------------------------
// Negative tests — circuit soundness (witness tampering ⇒ unsatisfiable)
// ---------------------------------------------------------------------------

fn assert_unsatisfiable_1(w: ActionWitness, what: &str) {
    let circuit = ShieldedActionCircuit::<1>::new(test_domain(), vec![w]);
    let (stats, ok) = circuit_stats(&circuit).expect("synthesis must complete");
    assert!(
        !ok,
        "{what}: tampered witness must be UNSATISFIABLE (constraints = {})",
        stats.constraints
    );
    // The prover wrapper must refuse (it checks satisfaction before calling ark-groth16).
    match prove_bundle_seeded(&setup1().pk, &circuit, 1) {
        Err(ProveError::Unsatisfiable) => {}
        other => panic!("{what}: expected ProveError::Unsatisfiable, got {other:?}"),
    }
}

#[test]
fn reject_wrong_merkle_sibling() {
    let mut w = spend_witness(10 * UNIT, 650_000_000, 7, 1);
    w.merkle_path[3] += Fr::one();
    assert_unsatisfiable_1(w, "wrong Merkle sibling");

    let mut w = spend_witness(10 * UNIT, 650_000_000, 7, 1);
    w.merkle_path[31] += Fr::one();
    assert_unsatisfiable_1(w, "wrong top Merkle sibling");
}

#[test]
fn reject_forged_anchor() {
    let mut w = spend_witness(10 * UNIT, 650_000_000, 7, 1);
    w.anchor += Fr::one();
    assert_unsatisfiable_1(w, "forged anchor");

    // Another anchor: the empty tree root.
    let mut w = spend_witness(10 * UNIT, 650_000_000, 7, 1);
    w.anchor = empty_merkle_root();
    assert_unsatisfiable_1(w, "anchor = empty root");
}

#[test]
fn reject_wrong_nk_for_nf() {
    let mut w = spend_witness(10 * UNIT, 650_000_000, 7, 1);
    let original_nf = w.nf;
    w.nk += Fr::one();
    // claimed nf still the one derived from the original nk
    assert_eq!(w.nf, original_nf);
    assert_unsatisfiable_1(w, "wrong nk for nf");
}

#[test]
fn reject_overflow_value_out_2_pow_64() {
    // 2^64 as a field element (u64::MAX + 1): not representable by 64 bits.
    let two_64 = Fr::from(u64::MAX) + Fr::from(1u64);
    let p = NoteParams::new(1);
    let cm_in = hash_cm(Fr::from(10 * UNIT), p.owner_pk_in, p.rho, p.rcm_in);
    let (anchor, path) = single_leaf_merkle_path(cm_in, 7);
    let w = ActionWitness::from_raw_parts(
        anchor,
        false,
        Fr::from(10 * UNIT),
        p.rcm_in,
        p.owner_pk_in,
        p.rho,
        p.nk,
        path,
        7,
        two_64, // value_out = 2^64  (field-wraparound attack)
        p.rcm_out,
        p.owner_pk_out,
    );
    assert_unsatisfiable_1(w, "value_out = 2^64 overflow");
}

#[test]
fn reject_overflow_value_in_2_pow_64() {
    let two_64 = Fr::from(u64::MAX) + Fr::from(1u64);
    let w = spend_witness(10 * UNIT, 650_000_000, 7, 1);
    let w = ActionWitness::from_raw_parts(
        w.anchor,
        false,
        two_64, // value_in = 2^64
        w.rcm_in,
        w.owner_pk_in,
        w.rho,
        w.nk,
        w.merkle_path,
        w.merkle_index,
        w.value_out,
        w.rcm_out,
        w.owner_pk_out,
    );
    assert_unsatisfiable_1(w, "value_in = 2^64 overflow");
}

#[test]
fn reject_value_in_gt_2_pow_63_and_max_plus() {
    // Still inside 64 bits: 2^64 − 1 is valid range-wise but breaks nf/cm_out claims
    // when tampered without re-deriving the public inputs.
    let mut w = spend_witness(10 * UNIT, 650_000_000, 7, 1);
    w.value_in += Fr::from(1u64 << 63);
    assert_unsatisfiable_1(w, "tampered value_in bit 63");

    let mut w = spend_witness(10 * UNIT, 650_000_000, 7, 1);
    w.value_out += Fr::from(1u64 << 63);
    assert_unsatisfiable_1(w, "tampered value_out bit 63");
}

#[test]
fn reject_tampered_rho_out_binding() {
    // cm_out must use rho_out = nf (Suçuk #694). A cm_out computed with a different rho_out
    // fails the cm_out equality constraint.
    let mut w = spend_witness(10 * UNIT, 650_000_000, 7, 1);
    assert_eq!(
        w.cm_out,
        hash_cm(w.value_out, w.owner_pk_out, w.nf, w.rcm_out),
        "output note rho must equal the action nullifier"
    );
    w.cm_out = hash_cm(w.value_out, w.owner_pk_out, w.nf + Fr::one(), w.rcm_out);
    assert_unsatisfiable_1(w, "rho_out ≠ nf");

    // Tampering rho_in (input note rho) changes both cm_in and nf → nf claim mismatch.
    let mut w = spend_witness(10 * UNIT, 650_000_000, 7, 1);
    w.rho += Fr::one();
    assert_unsatisfiable_1(w, "tampered rho_in");
}

#[test]
fn reject_tampered_pos_bits() {
    // (a) flip a bit of the leaf position: path directions & pos change, nf claim stays.
    let mut w = spend_witness(10 * UNIT, 650_000_000, 7, 1);
    w.merkle_index ^= 1;
    assert_unsatisfiable_1(w, "pos bit 0 flipped");

    let mut w = spend_witness(10 * UNIT, 650_000_000, 7, 1);
    w.merkle_index ^= 1 << 17;
    assert_unsatisfiable_1(w, "pos bit 17 flipped");

    // (b) forge nf for pos+1 while the path still commits to the original position.
    let mut w = spend_witness(10 * UNIT, 650_000_000, 7, 1);
    w.nf = hash_nf(w.nk, w.rho, Fr::from(w.merkle_index as u64 + 1));
    assert_unsatisfiable_1(w, "nf for pos+1");
}

#[test]
fn reject_dummy_claiming_value_or_nonboolean() {
    // is_dummy = 1 with value_in != 0 violates is_dummy · value_in == 0.
    let p = NoteParams::new(1);
    let w = ActionWitness::from_raw_parts(
        empty_merkle_root(),
        true,
        Fr::from(10 * UNIT), // claimed input value on a dummy
        p.rcm_in,
        p.owner_pk_in,
        p.rho,
        p.nk,
        [Fr::zero(); MERKLE_DEPTH],
        0,
        Fr::from(10 * UNIT),
        p.rcm_out,
        p.owner_pk_out,
    );
    assert_unsatisfiable_1(w, "dummy with value_in != 0");

    // A non-dummy, non-zero input note with a fake nf = 0 (dummy nullifier on a spend).
    let mut w = spend_witness(10 * UNIT, 650_000_000, 7, 1);
    w.nf = Fr::zero();
    assert_unsatisfiable_1(w, "spend with zero nf");
}

#[test]
fn reject_tampered_value_conservation() {
    let mut w = spend_witness(10 * UNIT, 650_000_000, 7, 1);
    w.value_balance += Fr::one();
    assert_unsatisfiable_1(w, "value_balance + 1");

    let mut w = spend_witness(10 * UNIT, 650_000_000, 7, 1);
    w.cm_out += Fr::one();
    assert_unsatisfiable_1(w, "cm_out + 1");

    let mut w = spend_witness(10 * UNIT, 650_000_000, 7, 1);
    w.nf += Fr::one();
    assert_unsatisfiable_1(w, "nf + 1");
}

/// Suçuk #694 matrix: **tampering any single bit** of `v_in`, `v_out`, `anchor`,
/// `nf`, `rho_out` (`= nf`), `pos`, `rho_in`, `cm_out`, `value_balance` fails.
#[test]
fn reject_tampering_any_single_bit_of_critical_inputs() {
    let base = spend_witness(10 * UNIT, 650_000_000, 7, 1);

    // every bit of v_in (0..64)
    for bit in 0..64u32 {
        let mut w = base.clone();
        w.value_in += two_pow(bit);
        let c = ShieldedActionCircuit::<1>::new(test_domain(), vec![w]);
        let (_, ok) = circuit_stats(&c).unwrap();
        assert!(!ok, "v_in bit {bit} tamper must be unsatisfiable");
    }
    // every bit of v_out (0..64)
    for bit in 0..64u32 {
        let mut w = base.clone();
        w.value_out += two_pow(bit);
        let c = ShieldedActionCircuit::<1>::new(test_domain(), vec![w]);
        let (_, ok) = circuit_stats(&c).unwrap();
        assert!(!ok, "v_out bit {bit} tamper must be unsatisfiable");
    }
    // every bit of pos / merkle_index (path directions + pos preimage)
    for bit in 0..32u32 {
        let mut w = base.clone();
        w.merkle_index ^= 1 << bit;
        let c = ShieldedActionCircuit::<1>::new(test_domain(), vec![w]);
        let (_, ok) = circuit_stats(&c).unwrap();
        assert!(!ok, "pos bit {bit} tamper must be unsatisfiable");
    }
    // anchor, nf (= rho_out), cm_out, value_balance: selected bit positions incl. high bits
    for bit in [0u32, 1, 7, 31, 63, 64, 127, 200, 253] {
        for field in 0..4 {
            let mut w = base.clone();
            match field {
                0 => w.anchor += two_pow(bit),
                1 => w.nf += two_pow(bit), // the action's nullifier = output rho_out
                2 => w.cm_out += two_pow(bit), // output commitment
                _ => w.value_balance += two_pow(bit),
            }
            let c = ShieldedActionCircuit::<1>::new(test_domain(), vec![w]);
            let (_, ok) = circuit_stats(&c).unwrap();
            assert!(
                !ok,
                "public-field {field} bit {bit} tamper must be unsatisfiable"
            );
        }
    }
    // rho_in of the input note (witness, changes cm_in and nf)
    for bit in [0u32, 3, 63, 200] {
        let mut w = base.clone();
        w.rho += two_pow(bit);
        let c = ShieldedActionCircuit::<1>::new(test_domain(), vec![w]);
        let (_, ok) = circuit_stats(&c).unwrap();
        assert!(!ok, "rho_in bit {bit} tamper must be unsatisfiable");
    }
}

// ---------------------------------------------------------------------------
// Negative tests — verifier side (tampered public inputs / proofs / keys)
// ---------------------------------------------------------------------------

#[test]
fn reject_tampering_any_public_input_bit() {
    let circuit = bundle2_spend_dummy();
    let inputs = circuit.public_inputs();
    let setup = setup2();
    let verifier = ShieldedVerifier::from_vk(&setup.vk);
    let proof = prove_bundle_seeded(&setup.pk, &circuit, 0x1234).unwrap();
    assert!(verifier.verify(&proof, &inputs).unwrap());

    // Every public input (domain_id + anchor/nf/cm_out/value_balance per action):
    // flipping any single bit → verification must fail.
    for i in 0..inputs.len() {
        for bit in [0u32, 1, 5, 16, 31, 63, 64, 100, 127, 200, 253] {
            let mut t = inputs.clone();
            t[i] += two_pow(bit);
            assert!(
                !verifier.verify(&proof, &t).unwrap(),
                "public input {i} bit-{bit} flip must fail verification"
            );
        }
    }

    // Wrong input count ⇒ false.
    assert!(!verifier
        .verify(&proof, &inputs[..inputs.len() - 1])
        .unwrap());
}

#[test]
fn reject_domain_id_replay_across_chains_or_versions() {
    let circuit = ShieldedActionCircuit::<2>::new(
        domain_id(LEC_TESTNET_CHAIN_ID, SHIELDED_CIRCUIT_VERSION),
        bundle2_spend_dummy().actions.to_vec(),
    );
    let inputs = circuit.public_inputs();
    let setup = setup2();
    let proof = prove_bundle_seeded(&setup.pk, &circuit, 0x55AA).unwrap();
    assert!(verify_bundle(&setup.vk, &proof, &inputs).unwrap());

    // Another chain id (0x55) with the same actions: same proof must NOT verify.
    let mut other = inputs.clone();
    other[0] = domain_id(LEC_TESTNET_CHAIN_ID + 1, SHIELDED_CIRCUIT_VERSION);
    assert!(!verify_bundle(&setup.vk, &proof, &other).unwrap());

    // Another circuit version (v2) on the same chain: must NOT verify.
    let mut other_ver = inputs.clone();
    other_ver[0] = domain_id(LEC_TESTNET_CHAIN_ID, SHIELDED_CIRCUIT_VERSION + 1);
    assert!(!verify_bundle(&setup.vk, &proof, &other_ver).unwrap());

    // A proof built with the same proving key but a circuit configured for another
    // domain id must not verify on this chain's inputs. The VK itself also pins the
    // configured domain_id (it is a constant inside public input 0's constraint), so a
    // separate setup is required for the other domain.
    let other_domain = domain_id(LEC_TESTNET_CHAIN_ID + 1, SHIELDED_CIRCUIT_VERSION);
    let circuit_other =
        ShieldedActionCircuit::<2>::new(other_domain, bundle2_spend_dummy().actions.to_vec());
    let proof_other = prove_bundle_seeded(&setup.pk, &circuit_other, 0x55AB).unwrap();
    assert!(!verify_bundle(&setup.vk, &proof_other, &inputs).unwrap());
    assert!(!verify_bundle(&setup.vk, &proof_other, &circuit_other.public_inputs()).unwrap());

    // The other-domain setup accepts its own circuit and rejects the testnet inputs.
    let setup_other = dev_setup::<2>(DEV_SETUP_SEED_K2, other_domain).unwrap();
    let other_inputs = circuit_other.public_inputs();
    let proof_other_ok = prove_bundle_seeded(&setup_other.pk, &circuit_other, 0x55AC).unwrap();
    assert!(verify_bundle(&setup_other.vk, &proof_other_ok, &other_inputs).unwrap());
    assert!(!verify_bundle(&setup_other.vk, &proof_other_ok, &inputs).unwrap());
    assert_ne!(serialize_vk(&setup_other.vk), serialize_vk(&setup.vk));
}

#[test]
fn reject_wrong_proof_wrong_key_and_corrupt_proof() {
    let circuit = bundle2_spend_spend();
    let inputs = circuit.public_inputs();
    let setup = setup2();
    let proof = prove_bundle_seeded(&setup.pk, &circuit, 0x7777).unwrap();
    assert!(verify_bundle(&setup.vk, &proof, &inputs).unwrap());

    // A valid proof for a *different* witness (same VK) fails against these inputs.
    let other_circuit = bundle2_spend_dummy();
    let other_proof = prove_bundle_seeded(&setup.pk, &other_circuit, 0x7778).unwrap();
    assert!(!verify_bundle(&setup.vk, &other_proof, &inputs).unwrap());

    // A proof from a different (alt-seed) setup fails under this VK.
    let alt = dev_setup::<2>(DEV_SETUP_SEED_K2 ^ 0xDEAD_BEEF, test_domain()).unwrap();
    let alt_proof = prove_bundle_seeded(&alt.pk, &circuit, 0x9999).unwrap();
    assert!(!verify_bundle(&setup.vk, &alt_proof, &inputs).unwrap());
    assert!(verify_bundle(&alt.vk, &alt_proof, &inputs).unwrap());

    // Corrupt proof encodings are rejected by strict canonical deserialization.
    let mut pb = serialize_proof(&proof);
    pb[0] ^= 0xFF;
    if let Some(p) = deserialize_proof(&pb) {
        // If it still decodes as a valid curve point, verification must be false.
        assert!(!verify_bundle(&setup.vk, &p, &inputs).unwrap());
    }
    // Truncated / trailing-bytes proofs are rejected by deserialize_proof.
    assert!(deserialize_proof(&serialize_proof(&proof)[..127]).is_none());
    let mut trailing = serialize_proof(&proof);
    trailing.push(0);
    assert!(deserialize_proof(&trailing).is_none());

    // Negated C point: canonical encoding, wrong proof.
    use ark_ec::{AffineRepr, CurveGroup};
    use ark_serialize::CanonicalSerialize;
    let mut neg_c = proof.clone();
    let c_proj: ark_bn254::G1Projective = proof.c.into_group();
    neg_c.c = (-c_proj).into_affine();
    let mut nb = Vec::new();
    neg_c.serialize_compressed(&mut nb).unwrap();
    let neg_c2 = deserialize_proof(&nb).expect("negated c is a canonical point");
    assert!(!verify_bundle(&setup.vk, &neg_c2, &inputs).unwrap());
}

// ---------------------------------------------------------------------------
// Native ↔ gadget parity
// ---------------------------------------------------------------------------

#[test]
fn native_vs_gadget_hash_parity() {
    use ark_r1cs_std::alloc::AllocVar;
    use ark_r1cs_std::fields::fp::FpVar;
    use ark_r1cs_std::R1CSVar;
    use ark_relations::r1cs::ConstraintSystem;
    use lec_groth16_shielded::circuit::{
        hash_cm_gadget, hash_nf_gadget, merkle_node_gadget, poseidon_hash_2_gadget,
        poseidon_hash_domain_gadget,
    };

    let a = Fr::from(11u64);
    let b = Fr::from(22u64);
    let c = Fr::from(33u64);
    let d = Fr::from(44u64);
    let v = Fr::from(123_456u64);

    let cs = ConstraintSystem::<Fr>::new_ref();
    let a_v = FpVar::<Fr>::new_witness(cs.clone(), || Ok(a)).unwrap();
    let b_v = FpVar::<Fr>::new_witness(cs.clone(), || Ok(b)).unwrap();
    let c_v = FpVar::<Fr>::new_witness(cs.clone(), || Ok(c)).unwrap();
    let d_v = FpVar::<Fr>::new_witness(cs.clone(), || Ok(d)).unwrap();
    let v_v = FpVar::<Fr>::new_witness(cs.clone(), || Ok(v)).unwrap();

    // poseidon_hash_2
    let g = poseidon_hash_2_gadget(a_v.clone(), b_v.clone()).unwrap();
    assert_eq!(g.value().unwrap(), poseidon_hash_2(a, b));

    // hash_cm(v, owner_pk_x, rho, rcm)
    let g = hash_cm_gadget(v_v.clone(), a_v.clone(), b_v.clone(), c_v.clone()).unwrap();
    assert_eq!(g.value().unwrap(), hash_cm(v, a, b, c));

    // hash_nf(nk, rho, pos)
    let g = hash_nf_gadget(a_v.clone(), b_v.clone(), v_v.clone()).unwrap();
    assert_eq!(g.value().unwrap(), hash_nf(a, b, v));

    // level-bound Merkle node for several levels
    for level in [0usize, 1, 17, 31] {
        let g = merkle_node_gadget(level, a_v.clone(), b_v.clone()).unwrap();
        assert_eq!(
            g.value().unwrap(),
            merkle_node(level, a, b),
            "merkle_node parity at level {level}"
        );
    }

    // ivk = Poseidon1(Ivk, [nk, ak_x])
    let g = poseidon_hash_domain_gadget(DomainTag::Ivk, &[a_v.clone(), b_v.clone()]).unwrap();
    assert_eq!(g.value().unwrap(), hash_ivk(a, b));

    // odd / empty input lengths
    let g = poseidon_hash_domain_gadget(DomainTag::Imt, &[a_v.clone(), b_v.clone(), c_v.clone()])
        .unwrap();
    assert_eq!(
        g.value().unwrap(),
        poseidon_hash_domain(DomainTag::Imt, &[a, b, c])
    );
    let g = poseidon_hash_domain_gadget(DomainTag::Cm, &[]).unwrap();
    assert_eq!(g.value().unwrap(), poseidon_hash_domain(DomainTag::Cm, &[]));

    // And the full gadget hash of a 4-input block with 5 inputs (odd padding)
    let g = poseidon_hash_domain_gadget(
        DomainTag::Cm,
        &[
            a_v.clone(),
            b_v.clone(),
            c_v.clone(),
            d_v.clone(),
            v_v.clone(),
        ],
    )
    .unwrap();
    assert_eq!(
        g.value().unwrap(),
        poseidon_hash_domain(DomainTag::Cm, &[a, b, c, d, v])
    );

    assert!(cs.is_satisfied().unwrap());
}

// ---------------------------------------------------------------------------
// Canonical public input parsing (from_bigint, no from_le_bytes_mod_order)
// ---------------------------------------------------------------------------

#[test]
fn non_canonical_public_inputs_are_rejected() {
    // x = 5 is canonical.
    let x = Fr::from(5u64);
    let xb = fr_to_le_bytes(&x);
    assert_eq!(parse_public_input(&xb), Some(x));
    assert!(parse_public_input(&xb[..31]).is_none());
    assert!(parse_public_input(&[0u8; 33]).is_none());

    // The modulus q itself (≡ 0 mod q) must be rejected, not reduced to zero.
    let q_bytes = Fr::MODULUS.to_bytes_le();
    assert_eq!(q_bytes.len(), 32);
    assert_eq!(parse_public_input(&q_bytes), None, "q must be rejected");
    assert_eq!(public_inputs_from_bytes(&q_bytes), None);

    // x + q (low 256-bit arithmetic on limbs) must be rejected too: from_le_bytes_mod_order
    // would silently alias it to x, from_bigint returns None.
    let xb_arr: [u8; 32] = xb;
    let mut sum = [0u8; 32];
    let mut carry = 0u16;
    for i in 0..32 {
        let s = xb_arr[i] as u16 + q_bytes[i] as u16 + carry;
        sum[i] = (s & 0xFF) as u8;
        carry = s >> 8;
    }
    assert_eq!(carry, 0, "5 + q fits in 256 bits");
    assert_eq!(parse_public_input(&sum), None, "x + q must be rejected");
    assert_eq!(public_inputs_from_bytes(&sum), None);
}

// ---------------------------------------------------------------------------
// Canonical EMPTY_ROOTS_BN254 vector (Jack #695)
// ---------------------------------------------------------------------------

#[test]
fn empty_roots_vector_is_canonical_and_matches_export() {
    let roots = empty_subtree_roots();
    assert_eq!(roots.len(), 33);
    assert!(roots[0].is_zero());
    // roots[1] = merkle_node(0, 0, 0) — level-bound
    assert_eq!(roots[1], merkle_node(0, Fr::zero(), Fr::zero()));
    // roots[2] = merkle_node(1, roots[1], roots[1])
    assert_eq!(roots[2], merkle_node(1, roots[1], roots[1]));
    assert_eq!(roots[32], empty_merkle_root());

    // JSON export carries all 33 entries + the SHA-256 pin.
    let json = empty_roots_json();
    assert!(json.contains(&hex::encode(empty_roots_sha256())));
    assert!(json.matches("\",\n").count() >= 33);
    let rust = empty_roots_rust();
    assert!(rust.contains("EMPTY_ROOTS_BN254_LE_HEX"));
    assert!(rust.contains(&hex::encode(fr_to_le_bytes(&roots[32]))));

    // Every entry is a canonical Fr (< q): parse from its 32-byte LE encoding.
    for r in roots.iter() {
        let b = fr_to_le_bytes(r);
        assert_eq!(parse_public_input(&b), Some(*r));
    }
}

// ---------------------------------------------------------------------------
// Value-balance modular sum semantics (v1 explicit value_balance)
// ---------------------------------------------------------------------------

#[test]
fn value_balance_sum_is_signed_and_unambiguous() {
    // +3.5 LEC and −3.5 LEC in canonical Fr: sum == 0 (fee 0).
    let circuit = bundle2_spend_dummy();
    let inputs = circuit.public_inputs();
    let vb0 = inputs[4];
    let vb1 = inputs[8];
    assert_eq!(vb0, Fr::from(350_000_000));
    assert_eq!(vb1, Fr::zero() - Fr::from(350_000_000));
    assert!(vb1 > Fr::from(u64::MAX), "negative balance is near q");
    assert_eq!(vb0 + vb1, Fr::zero(), "Σ value_balance == fee_lem (0)");

    // A 1-lem fee: Σ must equal Fr::from(1) only if v_balance total is 1 lem.
    let circuit2 = ShieldedActionCircuit::<2>::new(
        test_domain(),
        vec![
            spend_witness(10 * UNIT, 10 * UNIT - 1, 3, 21), // vb = +1 lem
            spend_witness(5 * UNIT, 5 * UNIT, 4, 22),       // vb = 0
        ],
    );
    let in2 = circuit2.public_inputs();
    assert_eq!(in2[4] + in2[8], Fr::from(1u64));
    let setup = setup2();
    let proof = prove_bundle_seeded(&setup.pk, &circuit2, 0xFEE).unwrap();
    assert!(verify_bundle(&setup.vk, &proof, &in2).unwrap());
}

// ---------------------------------------------------------------------------
// Exported fixtures (Wave 2 integration artifacts) verify against their pins
// ---------------------------------------------------------------------------

#[test]
fn exported_fixtures_verify_against_pinned_vks() {
    use std::path::Path;
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures");
    let read = |name: &str| std::fs::read(dir.join(name)).expect(name);

    // ---- K=2 ----
    let vk2 = deserialize_vk(&read("vk2_shielded.bin")).expect("vk2 canonical");
    assert_eq!(
        hex::encode(sha256(&read("vk2_shielded.bin"))),
        String::from_utf8(read("vk2_shielded.sha256"))
            .unwrap()
            .trim()
    );
    let verifier2 = ShieldedVerifier::from_vk(&vk2);
    assert_eq!(verifier2.n_public_inputs(), 9);
    let proof2 = deserialize_proof(&read("proof2_shielded.bin")).expect("proof2 canonical");
    let inputs2 = public_inputs_from_bytes(&read("inputs2_shielded.bin")).unwrap();
    assert_eq!(inputs2.len(), 9);
    assert!(verifier2.verify(&proof2, &inputs2).unwrap());

    for name in [
        "bad_inputs2_domain_id_plus1.bin",
        "bad_inputs2_anchor_plus1.bin",
        "bad_inputs2_nf_plus1.bin",
        "bad_inputs2_cm_out_plus1.bin",
        "bad_inputs2_value_balance_plus1.bin",
    ] {
        let ins = public_inputs_from_bytes(&read(name)).unwrap();
        assert!(
            !verifier2.verify(&proof2, &ins).unwrap(),
            "{name} must not verify"
        );
    }
    let wrong = deserialize_proof(&read("bad_proof2_wrong_instance.bin")).unwrap();
    assert!(!verifier2.verify(&wrong, &inputs2).unwrap());
    let negc = deserialize_proof(&read("bad_proof2_neg_c.bin")).unwrap();
    assert!(!verifier2.verify(&negc, &inputs2).unwrap());
    let bitflip = read("bad_proof2_bitflip.bin");
    if let Some(p) = deserialize_proof(&bitflip) {
        assert!(!verifier2.verify(&p, &inputs2).unwrap());
    }
    assert!(deserialize_proof(&read("bad_proof2_truncated.bin")).is_none());
    assert!(deserialize_proof(&read("bad_proof2_trailing_byte.bin")).is_none());

    // ---- K=8 ----
    let vk8 = deserialize_vk(&read("vk8_shielded.bin")).expect("vk8 canonical");
    assert_eq!(
        hex::encode(sha256(&read("vk8_shielded.bin"))),
        String::from_utf8(read("vk8_shielded.sha256"))
            .unwrap()
            .trim()
    );
    let verifier8 = ShieldedVerifier::from_vk(&vk8);
    assert_eq!(verifier8.n_public_inputs(), 33);
    let proof8 = deserialize_proof(&read("proof8_shielded.bin")).expect("proof8 canonical");
    let inputs8 = public_inputs_from_bytes(&read("inputs8_shielded.bin")).unwrap();
    assert_eq!(inputs8.len(), 33);
    assert!(verifier8.verify(&proof8, &inputs8).unwrap());

    // ---- semantic checks on the K=2 valid inputs ----
    assert_eq!(inputs2[0], testnet_domain_id());
    assert_eq!(inputs2[4], Fr::from(350_000_000)); // action 0: +3.5 LEC
    assert_eq!(inputs2[4] + inputs2[8], Fr::zero()); // +3.5 − 3.5 = fee 0
    assert_eq!(inputs2[6], Fr::zero()); // dummy nf
    assert_eq!(inputs2[5], empty_merkle_root()); // dummy anchor = empty root
    assert_ne!(inputs2[1], empty_merkle_root()); // real spend anchor

    // ---- pinned exports ----
    let roots_json = std::fs::read_to_string(dir.join("empty_roots_bn254.json")).unwrap();
    assert!(roots_json.contains(&hex::encode(empty_roots_sha256())));
    assert!(roots_json.contains(&hex::encode(fr_to_le_bytes(&empty_merkle_root()))));
    let roots_rs = std::fs::read_to_string(dir.join("empty_roots_bn254.rs")).unwrap();
    assert!(roots_rs.contains("EMPTY_ROOTS_BN254_LE_HEX"));
    let pjson = std::fs::read_to_string(dir.join("poseidon1_bn254.json")).unwrap();
    assert!(pjson.contains(&hex::encode(params_sha256())));
    assert!(pjson.contains("hash_cm"));
    let manifest = std::fs::read_to_string(dir.join("manifest.json")).unwrap();
    assert!(manifest.contains("single-party testnet setup (NOT mainnet MPC ceremony)"));
    assert!(manifest.contains(&hex::encode(sha256(&read("vk2_shielded.bin")))));
    assert!(manifest.contains(&hex::encode(sha256(&read("vk8_shielded.bin")))));
    assert!(manifest.contains(&hex::encode(params_sha256())));
}
