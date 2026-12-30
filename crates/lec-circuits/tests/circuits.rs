use group::{Curve as _, Group as _};
use lec_circuits::action::{
    ActionBundleCircuit, ActionPublic, ActionWitness, BundleWitness, HEADER_INSTANCE_FIELDS,
    NUM_ACTION_INSTANCE_FIELDS,
};
use lec_circuits::prover::{
    num_instances, prove, setup, verify, vk_digest, ACTION_BUNDLE_2_NAME, ACTION_BUNDLE_8_NAME,
    CIRCUIT_VERSION,
};
use lec_crypto::field::fp_to_repr;
use lec_crypto::pedersen::{generator_r, generator_v, value_commit};
use lec_crypto::poseidon::{hash_cm, hash_nf};
use lec_state::merkle::NoteCommitmentTree;
use pasta_curves::arithmetic::CurveAffine as _;
use pasta_curves::{pallas, Fp, Fq};
use std::sync::OnceLock;

const K2: u32 = 13;
const K8: u32 = 15;

type Keys2 = (
    halo2_proofs::poly::commitment::Params<halo2_proofs::pasta::EqAffine>,
    halo2_proofs::plonk::VerifyingKey<halo2_proofs::pasta::EqAffine>,
    halo2_proofs::plonk::ProvingKey<halo2_proofs::pasta::EqAffine>,
);
type Keys8 = Keys2;

fn keys2() -> &'static Keys2 {
    static K: OnceLock<Keys2> = OnceLock::new();
    K.get_or_init(|| setup::<2>(K2).expect("setup 2-action"))
}

fn keys8() -> &'static Keys8 {
    static K: OnceLock<Keys8> = OnceLock::new();
    K.get_or_init(|| setup::<8>(K8).expect("setup 8-action"))
}

fn f(v: u64) -> Fp {
    Fp::from(v)
}

struct TestAction {
    in_value: u64,
    out_value: u64,
    is_dummy: bool,
    cm_in: Fp,
    rcm_in: Fp,
    d_in: Fp,
    pkd_x_in: Fp,
    pkd_y_in: Fp,
    rho_in: Fp,
    rcm_out: Fp,
    d_out: Fp,
    pkd_x_out: Fp,
    pkd_y_out: Fp,
    nf: Fp,
    cm_out: Fp,
    cv_x: Fp,
    cv_y: Fp,
    out_rcv: Fq,
}

/// Build `N` actions with real Poseidon cm/nf and a real depth-32 NCT membership path.
fn build_witness<const N: usize>(
    fee_lem: u64,
    in_values: &[u64],
    out_values: &[u64],
) -> BundleWitness {
    assert_eq!(in_values.len(), N);
    assert_eq!(out_values.len(), N);
    let nk = f(0xDEAD_BEEF);
    let mut acts = Vec::with_capacity(N);
    for i in 0..N {
        let b = (i as u64 + 1) * 17;
        let rcm_in = f(1_000 + b);
        let d_in = f(2_000 + b);
        let pkd_x_in = f(3_000 + b);
        let pkd_y_in = f(4_000 + b);
        let rho_in = f(5_000 + b);
        let rcm_out = f(6_000 + b);
        let d_out = f(7_000 + b);
        let pkd_x_out = f(8_000 + b);
        let pkd_y_out = f(9_000 + b);
        let in_value = in_values[i];
        let out_value = out_values[i];
        let cm_in = hash_cm(rcm_in, d_in, pkd_x_in, pkd_y_in, in_value, rho_in);
        let nf = hash_nf(nk, rho_in, cm_in);
        let cm_out = hash_cm(rcm_out, d_out, pkd_x_out, pkd_y_out, out_value, nf);
        let out_rcv = Fq::from(10_000u64 + b);
        let cv = value_commit(out_value, out_rcv).to_affine();
        let cv_coords = cv.coordinates().expect("cv is non-identity");
        acts.push(TestAction {
            in_value,
            out_value,
            is_dummy: in_value == 0 && out_value == 0,
            cm_in,
            rcm_in,
            d_in,
            pkd_x_in,
            pkd_y_in,
            rho_in,
            rcm_out,
            d_out,
            pkd_x_out,
            pkd_y_out,
            nf,
            cm_out,
            cv_x: *cv_coords.x(),
            cv_y: *cv_coords.y(),
            out_rcv,
        });
    }
    // Real NCT with all input note commitments as leaves.
    let mut tree = NoteCommitmentTree::new();
    for a in &acts {
        tree.append(fp_to_repr(a.cm_in)).unwrap();
    }
    let anchor = tree.root_fp();

    let actions: Vec<ActionWitness> = acts
        .iter()
        .enumerate()
        .map(|(i, a)| {
            let path = tree.witness(i as u64).unwrap();
            ActionWitness {
                public: ActionPublic {
                    cv_x: a.cv_x,
                    cv_y: a.cv_y,
                    nullifier: a.nf,
                    rk_x: f(13_000 + i as u64),
                    rk_y: f(14_000 + i as u64),
                    cmx: a.cm_out,
                    epk_x: f(15_000 + i as u64),
                    view_tag: f((i as u64) % 256),
                },
                in_value: a.in_value,
                in_rcm: a.rcm_in,
                in_d: a.d_in,
                in_pk_d_x: a.pkd_x_in,
                in_pk_d_y: a.pkd_y_in,
                in_rho: a.rho_in,
                nk,
                merkle_path: path.siblings,
                merkle_index: i as u64,
                out_value: a.out_value,
                out_rcm: a.rcm_out,
                out_d: a.d_out,
                out_pk_d_x: a.pkd_x_out,
                out_pk_d_y: a.pkd_y_out,
                out_rcv: a.out_rcv,
                is_dummy: a.is_dummy,
            }
        })
        .collect();

    // value_balance = Σin - Σout - fee (signed).
    let sum_in: i128 = in_values.iter().map(|v| *v as i128).sum();
    let sum_out: i128 = out_values.iter().map(|v| *v as i128).sum();
    let vb = sum_in - sum_out - fee_lem as i128;
    let (mag, neg) = if vb >= 0 {
        (vb as u64, false)
    } else {
        ((-vb) as u64, true)
    };
    BundleWitness {
        network_id: 0x4C,
        consensus_branch: 1,
        padded_count: N as u8,
        anchor,
        fee_lem,
        value_balance_mag: mag,
        value_balance_neg: neg,
        actions,
    }
}

fn witness2() -> BundleWitness {
    // 2 actions, 1 real + 1 dummy, positive value_balance 100,000,000 (shield flow).
    build_witness::<2>(320_000, &[110_000_000, 0], &[9_680_000, 0])
}

fn witness8() -> BundleWitness {
    // 8 actions: action 0 real, 7 dummies, vb = 0: 8,000,000 - 4,800,000 - 3,200,000 = 0.
    build_witness::<8>(
        3_200_000,
        &[8_000_000, 0, 0, 0, 0, 0, 0, 0],
        &[4_800_000, 0, 0, 0, 0, 0, 0, 0],
    )
}

#[test]
fn action_circuit_2_real_proof_size_and_frame_fit() {
    let (params, vk, pk) = keys2();
    let w = witness2();
    let instances = w.instance_values();
    assert_eq!(
        instances.len(),
        HEADER_INSTANCE_FIELDS + 2 * NUM_ACTION_INSTANCE_FIELDS
    );
    assert_eq!(instances.len(), num_instances::<2>());

    let proof = prove::<2>(params, pk, w.clone()).expect("prove 2-action");
    println!("PROOF_SIZE_2_ACTION_BYTES={}", proof.len());
    verify::<2>(params, vk, &instances, &proof).expect("verify 2-action");

    // Frame accounting with the real proof: 300 envelope + 78 bundle fixed + 2×2,393 actions
    // + 1,042 memo + proof ≤ 16,384.
    let used = 300 + 78 + 2 * 2_393 + 1_042 + proof.len();
    println!("FRAME_USED_2_ACTION_BYTES={used}");
    assert!(proof.len() <= lec_primitives::frame::MAX_PROOF_2_ACTION_BYTES);
    assert!(used <= 16_384);

    // 2-action proof must fit the 16,384 B bucket (it is far smaller than 8,192 anyway).
    assert!(used <= 16_384);
}

#[test]
fn action_circuit_8_batch_real_proof_size_and_frame_fit() {
    let (params, vk, pk) = keys8();
    let w = witness8();
    let instances = w.instance_values();
    assert_eq!(instances.len(), num_instances::<8>());

    let proof = prove::<8>(params, pk, w.clone()).expect("prove 8-action");
    println!("PROOF_SIZE_8_ACTION_BYTES={}", proof.len());
    verify::<8>(params, vk, &instances, &proof).expect("verify 8-action");

    let used = 300 + 78 + 8 * 2_393 + 4_114 + proof.len();
    println!("FRAME_USED_8_ACTION_BYTES={used}");
    assert!(proof.len() <= lec_primitives::frame::MAX_PROOF_8_ACTION_BYTES);
    assert!(used <= 32_768);
}

#[test]
fn action_circuit_negative_value_balance_and_tamper_checks() {
    let (params, vk, pk) = keys2();
    // Negative value_balance: in 8,000,000, out 8,000,000, fee 320,000 → vb = -320,000.
    let w_neg = build_witness::<2>(320_000, &[8_000_000, 0], &[8_000_000, 0]);
    assert!(w_neg.value_balance_neg);
    assert_eq!(w_neg.value_balance_mag, 320_000);
    let inst_neg = w_neg.instance_values();
    let proof_neg = prove::<2>(params, pk, w_neg).expect("prove neg vb");
    verify::<2>(params, vk, &inst_neg, &proof_neg).expect("verify neg vb");

    // Wrong public instance (tampered anchor) fails.
    let w = witness2();
    let instances = w.instance_values();
    let proof = prove::<2>(params, pk, w.clone()).expect("prove");
    let mut bad_instances = instances.clone();
    bad_instances[3] += Fp::one(); // anchor
    assert!(verify::<2>(params, vk, &bad_instances, &proof).is_err());
    // Wrong padded_count in public inputs fails (circuit fixes it to N = 2).
    let mut bad_instances = instances.clone();
    bad_instances[2] = Fp::from(8u64);
    assert!(verify::<2>(params, vk, &bad_instances, &proof).is_err());
    // Wrong fee fails.
    let mut bad_instances = instances.clone();
    bad_instances[4] += Fp::one();
    assert!(verify::<2>(params, vk, &bad_instances, &proof).is_err());
    // Wrong cmx fails.
    let mut bad_instances = instances.clone();
    bad_instances[HEADER_INSTANCE_FIELDS + 5] += Fp::one();
    assert!(verify::<2>(params, vk, &bad_instances, &proof).is_err());
    // Wrong nullifier fails.
    let mut bad_instances = instances.clone();
    bad_instances[HEADER_INSTANCE_FIELDS + 2] += Fp::one();
    assert!(verify::<2>(params, vk, &bad_instances, &proof).is_err());
    // Tampered proof bytes fail.
    let mut bad_proof = proof.clone();
    let mid = bad_proof.len() / 2;
    bad_proof[mid] ^= 0x01;
    assert!(verify::<2>(params, vk, &instances, &bad_proof).is_err());
    // Wrong instance count rejected.
    let mut short = instances.clone();
    short.pop();
    assert!(verify::<2>(params, vk, &short, &proof).is_err());

    // Tampered witness (value changed after cm/nf computed) → proof must not verify.
    let mut w_bad = witness2();
    w_bad.actions[0].in_value += 1;
    let bad_inst = w_bad.instance_values();
    let bad_proof = prove::<2>(params, pk, w_bad.clone());
    let ok = match bad_proof {
        Ok(p) => verify::<2>(params, vk, &bad_inst, &p).is_ok(),
        Err(_) => false,
    };
    assert!(!ok, "tampered witness must not verify");

    // Dummy with non-zero value violates the dummy gate.
    let mut w_bad_dummy = witness2();
    w_bad_dummy.actions[0].is_dummy = true; // action 0 has value 110,000,000
    let bad_inst = w_bad_dummy.instance_values();
    let bad_proof = prove::<2>(params, pk, w_bad_dummy);
    let ok = match bad_proof {
        Ok(p) => verify::<2>(params, vk, &bad_inst, &p).is_ok(),
        Err(_) => false,
    };
    assert!(!ok, "dummy action with non-zero value must not verify");

    // Wrong merkle path (break membership) must not verify.
    let mut w_bad_path = witness2();
    w_bad_path.actions[0].merkle_path[7] += Fp::one();
    let bad_inst = w_bad_path.instance_values();
    let bad_proof = prove::<2>(params, pk, w_bad_path);
    let ok = match bad_proof {
        Ok(p) => verify::<2>(params, vk, &bad_inst, &p).is_ok(),
        Err(_) => false,
    };
    assert!(!ok, "wrong membership path must not verify");
}

#[test]
fn vk_digest_is_deterministic_and_bound_to_circuit_identity() {
    let (params, vk, _pk) = keys2();
    let d1 = vk_digest(vk, ACTION_BUNDLE_2_NAME, CIRCUIT_VERSION, K2).unwrap();
    // Recompute keygen_vk on the empty circuit: deterministic VK and digest.
    let empty = ActionBundleCircuit::<2>::empty();
    let vk_again = halo2_proofs::plonk::keygen_vk(params, &empty).expect("keygen_vk again");
    let d2 = vk_digest(&vk_again, ACTION_BUNDLE_2_NAME, CIRCUIT_VERSION, K2).unwrap();
    assert_eq!(d1.vk_id, d2.vk_id);
    assert_eq!(d1.k, K2);
    assert_eq!(d1.circuit_name, ACTION_BUNDLE_2_NAME);
    assert_eq!(d1.version, CIRCUIT_VERSION);

    // Different circuit identity → different VK_ID.
    let d_other_name = vk_digest(vk, ACTION_BUNDLE_8_NAME, CIRCUIT_VERSION, K2).unwrap();
    assert_ne!(d1.vk_id, d_other_name.vk_id);
    let d_other_version = vk_digest(vk, ACTION_BUNDLE_2_NAME, CIRCUIT_VERSION + 1, K2).unwrap();
    assert_ne!(d1.vk_id, d_other_version.vk_id);
    let d_other_k = vk_digest(vk, ACTION_BUNDLE_2_NAME, CIRCUIT_VERSION, K2 + 1).unwrap();
    assert_ne!(d1.vk_id, d_other_k.vk_id);
    // Different circuit (8-action) VK → different digest.
    let (_, vk8, _) = keys8();
    let d8 = vk_digest(vk8, ACTION_BUNDLE_8_NAME, CIRCUIT_VERSION, K8).unwrap();
    assert_ne!(d1.vk_id, d8.vk_id);
}

// ---------------------------------------------------------------------------------------------
// Pedersen cv = [out_value]·V + [out_rcv]·R — in-circuit ECC gadget negative tests
// ---------------------------------------------------------------------------------------------

fn set_cv(w: &mut BundleWitness, idx: usize, point: pallas::Point) {
    let aff = point.to_affine();
    let coords = aff.coordinates().expect("test cv point is non-identity");
    w.actions[idx].public.cv_x = *coords.x();
    w.actions[idx].public.cv_y = *coords.y();
}

fn try_prove_verify_2(w: BundleWitness) -> bool {
    let (params, vk, pk) = keys2();
    let instances = w.instance_values();
    match prove::<2>(params, pk, w) {
        Ok(proof) => verify::<2>(params, vk, &instances, &proof).is_ok(),
        Err(_) => false,
    }
}

fn try_prove_verify_8(w: BundleWitness) -> bool {
    let (params, vk, pk) = keys8();
    let instances = w.instance_values();
    match prove::<8>(params, pk, w) {
        Ok(proof) => verify::<8>(params, vk, &instances, &proof).is_ok(),
        Err(_) => false,
    }
}

#[test]
fn pedersen_cv_rejects_zero_rcv_and_identity_point() {
    let base = witness2();
    assert!(
        try_prove_verify_2(base.clone()),
        "honest 2-action witness must verify"
    );

    // 1) rcv = 0 with cv recomputed as [out_value]·V → rejected by the canonical non-zero rcv check.
    let mut w = base.clone();
    w.actions[0].out_rcv = Fq::zero();
    let cv0 = value_commit(w.actions[0].out_value, Fq::zero());
    set_cv(&mut w, 0, cv0);
    assert!(!try_prove_verify_2(w), "rcv = 0 must be rejected");

    // 2) rcv = 0 on the zero-value dummy action gives cv = identity (0, 0) → rejected.
    let mut w = base.clone();
    assert_eq!(w.actions[1].out_value, 0);
    w.actions[1].out_rcv = Fq::zero();
    w.actions[1].public.cv_x = Fp::zero();
    w.actions[1].public.cv_y = Fp::zero();
    assert!(
        !try_prove_verify_2(w),
        "identity cv (out_value = 0, rcv = 0) must be rejected"
    );

    // 3) Identity public cv against an otherwise honest witness → rejected by `cv_x != 0`.
    let mut w = base.clone();
    w.actions[0].public.cv_x = Fp::zero();
    w.actions[0].public.cv_y = Fp::zero();
    assert!(
        !try_prove_verify_2(w),
        "identity public cv must be rejected"
    );

    // 4) The 8-action (k=15) circuit enforces the same rcv != 0 rule.
    let mut w8 = witness8();
    w8.actions[0].out_rcv = Fq::zero();
    let cv0 = value_commit(w8.actions[0].out_value, Fq::zero());
    set_cv(&mut w8, 0, cv0);
    assert!(!try_prove_verify_8(w8), "8-action rcv = 0 must be rejected");
}

#[test]
fn pedersen_cv_rejects_overflow_tampered_base_and_tampered_rcv() {
    let base = witness2();

    // 5) cv built from a 65-bit value `2^64` (beyond the 64-bit range check of out_value) → rejected.
    let mut two64 = Fq::one();
    for _ in 0..64 {
        two64 = two64 + two64;
    }
    let mut w = base.clone();
    let cv = generator_v() * two64 + generator_r() * w.actions[0].out_rcv;
    set_cv(&mut w, 0, cv);
    assert!(
        !try_prove_verify_2(w),
        "cv built from v = 2^64 must be rejected"
    );

    // 6) Tampered generator base: V/R swapped (R for value, V for blinding) → rejected.
    let mut w = base.clone();
    let cv =
        generator_r() * Fq::from(w.actions[0].out_value) + generator_v() * w.actions[0].out_rcv;
    set_cv(&mut w, 0, cv);
    assert!(
        !try_prove_verify_2(w),
        "swapped V/R generator base must be rejected"
    );

    // 7) Tampered generator base: the standard Pallas group generator instead of V → rejected.
    let mut w = base.clone();
    let cv = pallas::Point::generator() * Fq::from(w.actions[0].out_value)
        + generator_r() * w.actions[0].out_rcv;
    set_cv(&mut w, 0, cv);
    assert!(
        !try_prove_verify_2(w),
        "unpinned Pallas generator base must be rejected"
    );

    // 8) Tampered blinding witness: out_rcv changed after cv was computed → rejected.
    let mut w = base.clone();
    w.actions[0].out_rcv += Fq::one();
    assert!(
        !try_prove_verify_2(w),
        "tampered rcv witness must be rejected"
    );

    // 9) Tampered out_value witness with cmx and value balance recomputed consistently:
    //    proves the Pedersen cv binding itself rejects the value change.
    let mut w = base.clone();
    let new_out = w.actions[0].out_value + 1;
    w.actions[0].out_value = new_out;
    w.actions[0].public.cmx = hash_cm(
        w.actions[0].out_rcm,
        w.actions[0].out_d,
        w.actions[0].out_pk_d_x,
        w.actions[0].out_pk_d_y,
        new_out,
        w.actions[0].public.nullifier,
    );
    let vb: i128 = w.actions[0].in_value as i128 - new_out as i128 - w.fee_lem as i128;
    assert!(vb >= 0);
    w.value_balance_mag = vb as u64;
    w.value_balance_neg = false;
    assert!(
        !try_prove_verify_2(w),
        "tampered out_value (with recomputed cmx/vb) must fail the Pedersen cv binding"
    );

    // 10) Boundary blinding scalars rcv = 1 and rcv = q - 1 are valid with honest cv.
    for rcv in [Fq::one(), -Fq::one()] {
        let mut w = base.clone();
        w.actions[0].out_rcv = rcv;
        let cv = value_commit(w.actions[0].out_value, rcv);
        set_cv(&mut w, 0, cv);
        assert!(try_prove_verify_2(w), "boundary rcv must verify");
    }
}

#[test]
fn action_circuit_rejects_tampered_nullifier_cmx_anchor_and_index() {
    let base = witness2();
    assert!(
        try_prove_verify_2(base.clone()),
        "honest witness must verify"
    );

    // Tampered note spending key witness → in-circuit nullifier changes but the public
    // nullifier instance does not (Poseidon nullifier mismatch).
    let mut w = base.clone();
    w.actions[0].nk += Fp::one();
    assert!(
        !try_prove_verify_2(w),
        "tampered nk/nullifier witness must fail"
    );

    // Tampered public nullifier instance.
    let mut w = base.clone();
    w.actions[0].public.nullifier += Fp::one();
    assert!(
        !try_prove_verify_2(w),
        "tampered public nullifier must fail"
    );

    // Tampered output note randomness → cmx mismatch (in-circuit Poseidon cm_out).
    let mut w = base.clone();
    w.actions[0].out_rcm += Fp::one();
    assert!(
        !try_prove_verify_2(w),
        "tampered out_rcm/cmx witness must fail"
    );

    // Tampered public cmx instance.
    let mut w = base.clone();
    w.actions[0].public.cmx += Fp::one();
    assert!(!try_prove_verify_2(w), "tampered public cmx must fail");

    // Tampered anchor in both witness and public instance (not the membership root).
    let mut w = base.clone();
    w.anchor += Fp::one();
    assert!(!try_prove_verify_2(w), "tampered anchor must fail");

    // Tampered Merkle leaf index flips the path direction bit → root mismatch.
    let mut w = base.clone();
    w.actions[0].merkle_index ^= 1;
    assert!(!try_prove_verify_2(w), "tampered merkle index must fail");

    // Tampered Merkle sibling flips the recomputed root.
    let mut w = base.clone();
    w.actions[0].merkle_path[3] += Fp::one();
    assert!(!try_prove_verify_2(w), "tampered merkle path must fail");

    // Public instance tampering of rk / epk / view_tag against an honest proof fails
    // (public input binding in the verifier's instance column).
    let (params, vk, pk) = keys2();
    let w_ok = witness2();
    let instances = w_ok.instance_values();
    let proof = prove::<2>(params, pk, w_ok).expect("prove");
    for off in [3usize, 4, 6, 7] {
        let mut bad = instances.clone();
        bad[HEADER_INSTANCE_FIELDS + off] += Fp::one();
        assert!(
            verify::<2>(params, vk, &bad, &proof).is_err(),
            "tampered public instance field {off} must fail"
        );
    }
    verify::<2>(params, vk, &instances, &proof).expect("honest instance verifies");
}
