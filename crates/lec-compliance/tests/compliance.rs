//! Integration tests for `lec-compliance`: ZIP-311 disclosures, TransactionPerspective,
//! ZK-PoR, ASP/PPOI + ragequit separation, PTLC adaptor/DLEQ/timelock and Shielded Intents.

use lec_compliance::asp::{
    poseidon_label_leaf, AspPlugin, AspPolicy, AspVerifier, Attestation, AttestationStatus,
    RagequitTx, RagequitVerifier, MAX_RELAYER_FEE_BPS, N_ASP_ROOTS,
};
use lec_compliance::disclosure::{
    reject_ovk_only_proof, ActionView, AuthorizedDisclosureKey, DisclosureSigScheme,
    DisclosureSigner, DisclosureVerifier, DisclosureVerifyContext, PaymentDisclosureV1,
    TransactionViewV1, VisibleAction,
};
use lec_compliance::error::ComplianceError;
use lec_compliance::intents::{
    leakage_warnings, IntentEnvelope, IntentEscrow, IntentEvent, IntentState, RelayerQuote,
    RelayerSide,
};
use lec_compliance::por::{
    prove_range, prove_reserves, verify_range, verify_reserves, ReserveNoteSpec, ReserveProof,
};
use lec_compliance::swap::{
    adaptor_point, adaptor_roundtrip, check_secret, dleq_base1, dleq_base2, dleq_prove,
    dleq_verify, secret_hash, AdaptorPreSignature, SwapEscrowNote, SwapEvent, SwapMachine,
    SwapState, MIN_TIMELOCK_MARGIN_BLOCKS,
};
use lec_crypto::field::{fp_from_uniform_bytes, fp_to_repr, fq_from_uniform_bytes, fq_to_repr};
use lec_crypto::note::{compute_cm, compute_nf, NotePlaintext};
use lec_crypto::pedersen::{rcv_to_repr, value_commit_bytes};
use lec_crypto::redpallas;
use lec_primitives::address::UnifiedAddress;
use lec_primitives::constants::Network;
use lec_primitives::hash;
use lec_state::anchor::AnchorRef;
use lec_state::imt::IndexedMerkleTree;
use lec_state::merkle::NoteCommitmentTree;
use pasta_curves::Fq;

#[allow(dead_code)]
fn fp_from_uniform(label: &str) -> pasta_curves::Fp {
    let h1 = hash::domain_hash("lec-test-fp", &[label.as_bytes(), b"1"]);
    let h2 = hash::domain_hash("lec-test-fp", &[label.as_bytes(), b"2"]);
    let mut wide = [0u8; 64];
    wide[..32].copy_from_slice(&h1);
    wide[32..].copy_from_slice(&h2);
    fp_from_uniform_bytes(&wide)
}

fn fq_from_seed(label: &str) -> Fq {
    let h1 = hash::domain_hash("lec-test-fq", &[label.as_bytes(), b"1"]);
    let h2 = hash::domain_hash("lec-test-fq", &[label.as_bytes(), b"2"]);
    let mut wide = [0u8; 64];
    wide[..32].copy_from_slice(&h1);
    wide[32..].copy_from_slice(&h2);
    fq_from_uniform_bytes(&wide)
}

fn receiver(
    seed: u8,
) -> (
    lec_primitives::address::OrchardReceiver,
    UnifiedAddress,
    [u8; 32],
) {
    use lec_crypto::keys::derive_account_keys;
    let keys = derive_account_keys(&[seed; 32]).unwrap();
    let ua = keys.unified_address(Network::Devnet, 0).unwrap();
    (ua.orchard, ua, keys.viewing.x25519_pk)
}

fn make_note(seed: u8, value: u64, rho_seed: &[u8]) -> (NotePlaintext, [u8; 32], UnifiedAddress) {
    let (orchard, ua, _) = receiver(seed);
    let rseed = hash::domain_hash("lec-test-rseed", &[&[seed], rho_seed]);
    let r1 = hash::domain_hash("lec-test-rho1", &[&[seed], rho_seed]);
    let r2 = hash::domain_hash("lec-test-rho2", &[&[seed], rho_seed]);
    let mut rwide = [0u8; 64];
    rwide[..32].copy_from_slice(&r1);
    rwide[32..].copy_from_slice(&r2);
    let rho = fp_to_repr(fp_from_uniform_bytes(&rwide));
    let note = NotePlaintext::new_with_rseed(value, rseed, rho, orchard.d, orchard.pk_d).unwrap();
    let cmx = fp_to_repr(compute_cm(&note).unwrap());
    (note, cmx, ua)
}

// =============================================================================================
// ZIP-311 disclosure & TransactionPerspective
// =============================================================================================

fn disclosure_fixture() -> (
    PaymentDisclosureV1,
    AnchorRef,
    NotePlaintext,
    [u8; 32],
    [u8; 32],
    lec_state::merkle::MerklePath,
    ed25519_dalek::SigningKey,
) {
    let value = 1_250_000_000u64; // 12.5 LEC
    let (note, cmx, ua) = make_note(11, value, b"disc");
    let mut tree = NoteCommitmentTree::new();
    let idx = tree.append(cmx).unwrap();
    let path = tree.witness(idx).unwrap();
    let anchor = AnchorRef {
        root: tree.root(),
        height: 0,
        block_time: 1_700_000_000,
    };
    let txid = hash::domain_hash("lec-test-txid", &[&cmx]);
    let nonce = hash::domain_hash("lec-test-nonce", &[&[7u8]]);
    let zu = ua.encode(Network::Devnet).unwrap();
    let mut d = PaymentDisclosureV1::new(
        Network::Devnet,
        txid,
        0,
        cmx,
        idx,
        anchor,
        value,
        b"invoice #42".to_vec(),
        zu,
        nonce,
    )
    .unwrap();
    let sk = ed25519_dalek::SigningKey::from_bytes(&[33u8; 32]);
    d.sign(&DisclosureSigner::Ed25519(sk.clone())).unwrap();
    (d, anchor, note, cmx, txid, path, sk)
}

#[test]
fn zip311_signed_disclosure_verifies_and_rejects_ovk_only_and_replay() {
    let (d, _anchor, note, cmx, txid, path, sk) = disclosure_fixture();
    let keys = vec![AuthorizedDisclosureKey::ed25519(&sk.verifying_key())];
    let ctx = DisclosureVerifyContext {
        network: Network::Devnet,
        expected_txid: txid,
        action_cmxs: &[cmx],
        note_root: _anchor.root,
        merkle_path: &path,
        tip_height: 0,
        tip_time: 1_700_000_000,
        now: 1_700_000_000,
        authorized_keys: &keys,
        note_opening: &note,
    };
    let mut verifier = DisclosureVerifier::new();
    verifier.verify(&d, &ctx).expect("valid signed disclosure");

    // Replay rejected.
    assert_eq!(
        verifier.verify(&d, &ctx),
        Err(ComplianceError::DisclosureReplay)
    );

    // All-zero / fake OVK is rejected, and OVK-only is never an audit proof.
    let mut d_zero_ovk = d.clone();
    d_zero_ovk.ovk = Some([0u8; 32]);
    d_zero_ovk.disclosure_nonce = hash::domain_hash("lec-test-nonce", &[&[8u8]]);
    d_zero_ovk.disclosure_id = PaymentDisclosureV1::compute_id(
        d_zero_ovk.network_id,
        &d_zero_ovk.txid,
        d_zero_ovk.action_index,
        &d_zero_ovk.note_commitment,
        d_zero_ovk.leaf_index,
        &d_zero_ovk.anchor,
        d_zero_ovk.value_lem,
        &d_zero_ovk.recipient_zu,
        &d_zero_ovk.disclosure_nonce,
    );
    d_zero_ovk
        .sign(&DisclosureSigner::Ed25519(sk.clone()))
        .unwrap();
    let mut v2 = DisclosureVerifier::new();
    assert_eq!(
        v2.verify(&d_zero_ovk, &ctx),
        Err(ComplianceError::ZeroOrFakeOvk)
    );
    assert_eq!(
        reject_ovk_only_proof(&[0u8; 32]),
        Err(ComplianceError::ZeroOrFakeOvk)
    );
    assert_eq!(
        reject_ovk_only_proof(&[9u8; 32]),
        Err(ComplianceError::InvalidDisclosureSignature)
    );

    // Tampered value breaks signature/id.
    let mut d_tampered = d.clone();
    d_tampered.disclosure_nonce = hash::domain_hash("lec-test-nonce", &[&[9u8]]);
    d_tampered.value_lem = 9_999_999_999;
    d_tampered.disclosure_id = PaymentDisclosureV1::compute_id(
        d_tampered.network_id,
        &d_tampered.txid,
        d_tampered.action_index,
        &d_tampered.note_commitment,
        d_tampered.leaf_index,
        &d_tampered.anchor,
        d_tampered.value_lem,
        &d_tampered.recipient_zu,
        &d_tampered.disclosure_nonce,
    );
    let mut v3 = DisclosureVerifier::new();
    assert!(v3.verify(&d_tampered, &ctx).is_err());

    // Unauthorized key rejected.
    let other = ed25519_dalek::SigningKey::from_bytes(&[44u8; 32]);
    let mut d_unauth = d.clone();
    d_unauth.disclosure_nonce = hash::domain_hash("lec-test-nonce", &[&[10u8]]);
    d_unauth.disclosure_id = PaymentDisclosureV1::compute_id(
        d_unauth.network_id,
        &d_unauth.txid,
        d_unauth.action_index,
        &d_unauth.note_commitment,
        d_unauth.leaf_index,
        &d_unauth.anchor,
        d_unauth.value_lem,
        &d_unauth.recipient_zu,
        &d_unauth.disclosure_nonce,
    );
    d_unauth.sign(&DisclosureSigner::Ed25519(other)).unwrap();
    let mut v4 = DisclosureVerifier::new();
    assert_eq!(
        v4.verify(&d_unauth, &ctx),
        Err(ComplianceError::InvalidDisclosureSignature)
    );
}

#[test]
fn zip311_redpallas_signer_verifies() {
    let (mut d, anchor, note, cmx, txid, path, _sk) = disclosure_fixture();
    let ask = fq_from_seed("redpallas-disclosure");
    let ak = redpallas::public_key(ask);
    d.sign(&DisclosureSigner::RedPallas(ask)).unwrap();
    assert_eq!(d.scheme, DisclosureSigScheme::RedPallas);
    let keys = vec![AuthorizedDisclosureKey::redpallas_ak(&ak)];
    let ctx = DisclosureVerifyContext {
        network: Network::Devnet,
        expected_txid: txid,
        action_cmxs: &[cmx],
        note_root: anchor.root,
        merkle_path: &path,
        tip_height: 0,
        tip_time: 1_700_000_000,
        now: 1_700_000_000,
        authorized_keys: &keys,
        note_opening: &note,
    };
    let mut v = DisclosureVerifier::new();
    v.verify(&d, &ctx).expect("redpallas disclosure valid");
}

#[test]
fn transaction_perspective_roundtrips_and_checks_disclosure_refs() {
    let (d, _anchor, _note, cmx, txid, _path, _sk) = disclosure_fixture();
    let view = TransactionViewV1 {
        version: 1,
        network_id: Network::Devnet.network_id(),
        txid,
        fee_lem: 320_000,
        value_balance: -1_250_000_000,
        action_views: vec![ActionView {
            action_index: 0,
            cv: [1u8; 32],
            nullifier: [2u8; 32],
            rk: [3u8; 32],
            cmx,
            view_tag: 7,
            visible: Some(VisibleAction {
                value_lem: Some(d.value_lem),
                recipient_zu: Some(d.recipient_zu.clone()),
                memo: Some(d.memo.clone()),
            }),
        }],
        memo_refs: vec![],
        disclosure_refs: vec![d.disclosure_id],
        witness: None,
    };
    let bytes = view.encode();
    let back = TransactionViewV1::decode(&bytes).unwrap();
    assert_eq!(back, view);
    assert_eq!(view.digest(), back.digest());
    view.verify_disclosure_refs(std::slice::from_ref(&d))
        .unwrap();

    // Tampered visible value fails ref verification.
    let mut bad = view.clone();
    bad.action_views[0].visible.as_mut().unwrap().value_lem = Some(1);
    assert!(bad
        .verify_disclosure_refs(std::slice::from_ref(&d))
        .is_err());

    // Missing referenced disclosure fails.
    assert!(view.verify_disclosure_refs(&[]).is_err());

    // Trailing bytes rejected.
    let mut extra = bytes.clone();
    extra.push(0);
    assert!(TransactionViewV1::decode(&extra).is_err());
}

// =============================================================================================
// ZK-PoR
// =============================================================================================

struct PorFixture {
    tree: NoteCommitmentTree,
    imt: IndexedMerkleTree,
    specs: Vec<ReserveNoteSpec>,
    nullifiers: Vec<[u8; 32]>,
}

fn por_fixture(insert_spent_nullifier: bool) -> PorFixture {
    let mut tree = NoteCommitmentTree::new();
    let mut imt = IndexedMerkleTree::new();
    let mut specs = Vec::new();
    let mut nullifiers = Vec::new();
    let values = vec![500_000_000u64, 300_000_000, 200_000_000]; // 5 + 3 + 2 = 10 LEC
    for (i, v) in values.iter().enumerate() {
        let (note, cmx, _) = make_note((20 + i) as u8, *v, &[i as u8; 8]);
        let leaf_index = tree.append(cmx).unwrap();
        // CM-1: nullifier must be derived from (nk, rho, cm), never arbitrary.
        let keys = lec_crypto::keys::derive_account_keys(&[(20 + i) as u8; 32]).unwrap();
        let nk_fp = keys.spending.nk;
        let cm_fp = lec_crypto::field::fp_from_repr(&cmx).unwrap();
        let nf_fp = compute_nf(nk_fp, &note, cm_fp).unwrap();
        let nf = fp_to_repr(nf_fp);
        if insert_spent_nullifier && i == 0 {
            imt.insert(nf_fp).unwrap();
        }
        let blinding = fq_from_seed(&format!("por-blinding-{i}"));
        specs.push(ReserveNoteSpec {
            value_lem: *v,
            rseed: note.rseed,
            rho: note.rho,
            diversifier: note.diversifier,
            pk_d: note.pk_d,
            nk: fp_to_repr(nk_fp),
            nullifier: nf,
            pedersen_blinding: rcv_to_repr(blinding),
            leaf_index,
        });
        nullifiers.push(nf);
    }
    let _ = values;
    PorFixture {
        tree,
        imt,
        specs,
        nullifiers,
    }
}

fn build_valid_por(f: &PorFixture, liability_lem: u64, now: u64) -> ReserveProof {
    let liability_blinding = fq_from_seed("por-liability");
    prove_reserves(
        7,
        hash::domain_hash("lec-test-exchange", &[b"dex-1"]),
        &f.tree,
        &f.imt,
        &f.specs,
        liability_lem,
        liability_blinding,
        hash::domain_hash("lec-test-auditor-nonce", &[b"nonce-1"]),
        now - 60,
        now + 3_600,
        hash::domain_hash("lec-test-por-range", &[b"seed"]),
    )
    .unwrap()
}

#[test]
fn zkpor_valid_proof_verifies_and_public_statement_leaks_no_nullifier() {
    let now = 1_800_000_000u64;
    let f = por_fixture(false);
    let proof = build_valid_por(&f, 800_000_000, now);
    verify_reserves(&proof, now).expect("valid ZK-PoR");
    assert_eq!(proof.statement.note_count, 3);

    // Public transcript must not contain any nullifier/key_image/txid bytes.
    let public = proof.statement.encode();
    for nf in &f.nullifiers {
        assert!(
            !public.windows(32).any(|w| w == nf),
            "public statement leaked a nullifier"
        );
    }
    // It also must not contain a txid field string.
    let text = String::from_utf8_lossy(&public);
    assert!(!text.contains("txid"));
    assert!(!text.contains("nullifier"));
    assert!(!text.contains("key_image"));

    // Expired statement rejected.
    assert_eq!(
        verify_reserves(&proof, now + 4_000),
        Err(ComplianceError::PorExpired)
    );
}

#[test]
fn zkpor_negative_inflation_and_spent_note_rejected() {
    let now = 1_800_000_000u64;
    let f = por_fixture(false);
    let mut proof = build_valid_por(&f, 800_000_000, now);

    // 1. Inflation: C_res replaced with commitment to (total + 1 LEC) breaks Σ C_i == C_res.
    let inflated = value_commit_bytes(1_100_000_000, fq_from_seed("inflation"));
    let mut p_infl = proof.clone();
    p_infl.statement.c_res = inflated;
    assert!(matches!(
        verify_reserves(&p_infl, now),
        Err(ComplianceError::InvalidPor(_))
    ));

    // 2. Inflating a note value breaks its cmx binding.
    let mut p_note_infl = proof.clone();
    p_note_infl.notes[0].value_lem += 1_000_000;
    assert!(matches!(
        verify_reserves(&p_note_infl, now),
        Err(ComplianceError::InvalidPor(_))
    ));

    // 3. Insolvency: liabilities above reserves fail at proving time and in the verifier.
    let liability_blinding = fq_from_seed("por-liability");
    let insolvent = prove_reserves(
        7,
        hash::domain_hash("lec-test-exchange", &[b"dex-1"]),
        &f.tree,
        &f.imt,
        &f.specs,
        1_500_000_000,
        liability_blinding,
        hash::domain_hash("lec-test-auditor-nonce", &[b"nonce-1"]),
        now - 60,
        now + 3_600,
        hash::domain_hash("lec-test-por-range", &[b"seed"]),
    );
    assert!(
        matches!(insolvent, Err(ComplianceError::Insolvent)),
        "got {:?}",
        insolvent
    );

    // 4. Tampered liability opening above reserves is Insolvent in the verifier.
    let mut p_liab = proof.clone();
    p_liab.liability_opening = Some((2_000_000_000, fq_to_repr(liability_blinding)));
    assert_eq!(
        verify_reserves(&p_liab, now),
        Err(ComplianceError::Insolvent)
    );

    // 5. Range proof tamper rejected.
    proof.surplus_range_proof.z0[0][0] ^= 0x01;
    assert_eq!(
        verify_reserves(&proof, now),
        Err(ComplianceError::InvalidRangeProof)
    );

    // 6. Spent note: a nullifier present in the IMT cannot obtain a non-membership proof.
    let spent = por_fixture(true);
    let liability_blinding = fq_from_seed("por-liability");
    let res = prove_reserves(
        7,
        hash::domain_hash("lec-test-exchange", &[b"dex-1"]),
        &spent.tree,
        &spent.imt,
        &spent.specs,
        800_000_000,
        liability_blinding,
        hash::domain_hash("lec-test-auditor-nonce", &[b"nonce-1"]),
        now - 60,
        now + 3_600,
        hash::domain_hash("lec-test-por-range", &[b"seed"]),
    );
    assert_eq!(res, Err(ComplianceError::SpentNote));

    // 7. Verifier-side spent-note rejection: replace nullifier_root with the spent IMT root.
    let f_valid = por_fixture(false);
    let mut p_spent = build_valid_por(&f_valid, 800_000_000, now);
    p_spent.statement.nullifier_root = spent.imt.root();
    assert_eq!(
        verify_reserves(&p_spent, now),
        Err(ComplianceError::SpentNote)
    );
}

#[test]
fn range_proof_roundtrip_and_tamper() {
    let v = 123_456_789u64;
    let r = fq_from_seed("range-blinding");
    let proof = prove_range(v, r, hash::domain_hash("range-seed", &[b"x"]));
    let c = value_commit_bytes(v, r);
    verify_range(&c, &proof).unwrap();
    // Wrong commitment rejected.
    let other = value_commit_bytes(v + 1, r);
    assert_eq!(
        verify_range(&other, &proof),
        Err(ComplianceError::InvalidRangeProof)
    );
    // Encoding roundtrip.
    let enc = proof.encode();
    let dec = lec_compliance::por::RangeProof::decode(&enc).unwrap();
    assert_eq!(dec, proof);
}

// =============================================================================================
// ASP / PPOI + Ragequit
// =============================================================================================

fn asp_policy() -> AspPolicy {
    AspPolicy {
        asp_id: "asp-test-1".into(),
        policy_version: 1,
        scope: "sanctions-list-v1".into(),
        set_root: [0x11; 32],
        root_expiry_seconds: 86_400,
        min_deposit_age_seconds: 60,
        relayer_fee_bps: 100,
    }
}

#[test]
fn asp_policy_fee_cap_501_rejected_and_root_ring_rate_limit() {
    let mut policy = asp_policy();
    policy.relayer_fee_bps = MAX_RELAYER_FEE_BPS;
    policy.validate().unwrap();
    policy.relayer_fee_bps = 501;
    assert_eq!(
        policy.validate(),
        Err(ComplianceError::RelayerFeeTooHigh { fee_bps: 501 })
    );
    policy.relayer_fee_bps = 100;
    policy.root_expiry_seconds = 86_401;
    assert!(matches!(
        policy.validate(),
        Err(ComplianceError::InvalidPolicy(_))
    ));

    let mut policy = asp_policy();
    let key = ed25519_dalek::SigningKey::from_bytes(&[55u8; 32]);
    let mut plugin = AspPlugin::new(policy.clone(), key.clone()).unwrap();
    let now = 1_800_000_000u64;
    // First update allowed after the initial policy root (no last update recorded).
    plugin.publish_root([0x22; 32], now).unwrap();
    // Second update inside 1 hour → rate limited.
    assert_eq!(
        plugin.publish_root([0x23; 32], now + 100),
        Err(ComplianceError::AspRateLimited)
    );
    // 17 roots over 17 hours → ring keeps the 16 most recent.
    let mut t = now + 3_600;
    for i in 0..(N_ASP_ROOTS as u64) {
        let mut r = [0u8; 32];
        r[0] = 0x30 + i as u8;
        plugin.publish_root(r, t).unwrap();
        t += 3_600;
    }
    assert_eq!(plugin.recent_roots.len(), N_ASP_ROOTS);
    // Oldest roots were evicted.
    let key2 = key.verifying_key();
    let roots: Vec<_> = plugin.recent_roots.iter().cloned().collect();
    let verifier = AspVerifier {
        policy: &plugin.policy,
        recent_roots: &roots,
        attestation_key: &key2,
        now: t - 60,
    };
    assert_eq!(
        verifier.verify_root(&[0x22; 32]),
        Err(ComplianceError::AspRootExpired)
    );
    let newest = plugin.recent_roots.back().unwrap().root;
    assert!(verifier.verify_root(&newest).is_ok());
    // Root expiry: advance beyond the root expiry (24h) → expired.
    let late = AspVerifier {
        policy: &plugin.policy,
        recent_roots: &roots,
        attestation_key: &key2,
        now: t + 86_400,
    };
    assert_eq!(
        late.verify_root(&newest),
        Err(ComplianceError::AspRootExpired)
    );
    // The policy field was mutated; keep the unused variable warning-free.
    policy.set_root = plugin.policy.set_root;
}

#[test]
fn asp_attestation_and_ragequit_remains_valid_after_asp_removed() {
    let policy = asp_policy();
    let key = ed25519_dalek::SigningKey::from_bytes(&[55u8; 32]);
    let mut plugin = AspPlugin::new(policy, key.clone()).unwrap();
    let now = 1_800_000_000u64;
    let dep = plugin
        .register_deposit(
            b"label-abc",
            [0x44; 32],
            [0x77; 32],
            1_000_000,
            now - 120,
            100,
        )
        .unwrap();
    let root = plugin.current_set_root().unwrap();
    plugin.publish_root(root, now - 3_600).unwrap();
    let att = plugin
        .attest(&[0x44; 32], AttestationStatus::Approved, now, 3_600)
        .unwrap();
    plugin.verify_attestation(&att, now + 10).unwrap();
    // 501 bps attestation relayer fee rejected by policy.
    let mut bad_policy = plugin.policy.clone();
    bad_policy.relayer_fee_bps = 501;
    assert!(bad_policy.validate().is_err());

    // Build the ASP verifier snapshot and confirm normal evaluation.
    let roots: Vec<_> = plugin.recent_roots.iter().cloned().collect();
    let vk = key.verifying_key();
    let av = AspVerifier {
        policy: &plugin.policy,
        recent_roots: &roots,
        attestation_key: &vk,
        now: now + 10,
    };
    assert_eq!(
        av.evaluate(&dep.label_leaf, &plugin.policy.set_root, &att)
            .unwrap(),
        AttestationStatus::Approved
    );

    // Remove the ASP entirely: no roots, no attestations, disabled.
    plugin.disable();
    assert_eq!(
        plugin.verify_attestation(&att, now + 10),
        Err(ComplianceError::AspRootExpired)
    );
    // The separate RagequitVerifier still verifies the exit (no ASP dependency).
    let rq = RagequitTx {
        deposit_commitment: dep.commitment,
        label_leaf: dep.label_leaf,
        owner_nullifier: dep.owner_nullifier,
        relayer_fee_bps: MAX_RELAYER_FEE_BPS,
        relayer_id: Some([0x99; 32]),
        created_at: now + 20,
    };
    let used = std::collections::HashSet::new();
    RagequitVerifier::new(now + 20)
        .verify(&rq, &dep, &used)
        .expect("ragequit must work after ASP removal");
    // 501 bps relayer fee rejected (AW-L-03).
    let mut rq_fee = rq.clone();
    rq_fee.relayer_fee_bps = 501;
    assert_eq!(
        RagequitVerifier::new(now + 20).verify(&rq_fee, &dep, &used),
        Err(ComplianceError::RelayerFeeTooHigh { fee_bps: 501 })
    );
    // Ragequit through the disabled plugin still works and records the nullifier.
    let (rq2, nullifier) = plugin
        .ragequit(&dep.commitment, 100, None, now + 30)
        .unwrap();
    assert_eq!(nullifier, dep.owner_nullifier);
    assert!(plugin.ragequit_nullifiers.contains(&nullifier));
    // Double ragequit rejected (nullifier already registered).
    assert!(matches!(
        plugin.ragequit(&dep.commitment, 100, None, now + 31),
        Err(ComplianceError::InvalidRagequit(_))
    ));
    // Fake rangequit for someone else's deposit fails.
    let mut fake = rq2.clone();
    fake.owner_nullifier = [0x01; 32];
    assert!(matches!(
        RagequitVerifier::new(now).verify(&fake, &dep, &used),
        Err(ComplianceError::InvalidRagequit(_))
    ));
    let _ = poseidon_label_leaf(b"label-abc");
    let _ = Attestation::digest;
}

// =============================================================================================
// PTLC adaptor + DLEQ + timelock + swap state machine
// =============================================================================================

#[test]
fn ptlc_adaptor_roundtrip_and_extraction() {
    let x = fq_from_seed("ptlc-signer");
    let r = fq_from_seed("ptlc-nonce");
    let t = fq_from_seed("ptlc-secret");
    let msg = b"claim-source-note-v1";
    let (pre, sig, extracted) = adaptor_roundtrip(x, r, t, msg).unwrap();
    assert_eq!(extracted, t);
    assert!(!sig.r_effective.iter().all(|b| *b == 0));
    // Wrong message fails pre-signature verification.
    let t_point = adaptor_point(t);
    let pk = lec_crypto::field::point_to_bytes(&lec_crypto::field::scalar_mul_base(x));
    assert!(!lec_compliance::swap::verify_pre_signature(
        &pre, &t_point, &pk, b"other"
    ));
    // Wrong adaptor secret cannot adapt.
    let other_t = fq_from_seed("not-the-secret");
    assert!(lec_compliance::swap::adapt(&pre, other_t, msg).is_err());
    // Secret hash check.
    let sh = secret_hash(t);
    assert!(check_secret(t, &sh));
    assert!(!check_secret(other_t, &sh));
    let _: AdaptorPreSignature = pre;
}

#[test]
fn ptlc_dleq_proves_same_secret_across_generators() {
    let t = fq_from_seed("dleq-secret");
    let r = fq_from_seed("dleq-nonce");
    let proof = dleq_prove(t, r, &dleq_base1(), &dleq_base2());
    assert!(dleq_verify(&dleq_base1(), &dleq_base2(), &proof));
    // Tampered proof fails.
    let mut bad = proof.clone();
    bad.z[0] ^= 0x01;
    assert!(!dleq_verify(&dleq_base1(), &dleq_base2(), &bad));
    // Encoded roundtrip.
    let back = lec_compliance::swap::DleqProof::decode(&proof.encode()).unwrap();
    assert!(dleq_verify(&dleq_base1(), &dleq_base2(), &back));
}

fn escrow_note() -> SwapEscrowNote {
    SwapEscrowNote {
        swap_id: hash::domain_hash("lec-test-swap", &[b"id"]),
        secret_hash: secret_hash(fq_from_seed("swap-secret")),
        claim_key: [0x21; 32],
        refund_key: [0x22; 32],
        timeout_height: 1_000,
        refund_delay_blocks: 24,
        amount_lem: 500_000_000,
        counter_chain_id: 2,
        anti_spam_bond_lem: 1_000_000,
    }
}

#[test]
fn ptlc_timelock_bounds_refund_less_than_punish() {
    let note = escrow_note();
    // refund_height = 1_024.
    assert_eq!(note.refund_height(), 1_024);
    // Valid with counter timeout closing ≥ margin before refund & punish ≥ refund+margin.
    note.validate(500, Some(1_012), Some(1_036)).unwrap();
    note.validate(500, Some(1_012), None).unwrap();
    // Latest allowed counter timeout: 1_012 (1_024 - 12).
    note.validate(500, Some(1_014), None).unwrap_err();
    // Punish too close: 1_035 < 1_024 + 12.
    assert!(matches!(
        note.validate(500, None, Some(1_035)),
        Err(ComplianceError::TimelockViolation(_))
    ));
    // Refund delay below the safety margin.
    let mut short = note.clone();
    short.refund_delay_blocks = MIN_TIMELOCK_MARGIN_BLOCKS - 1;
    assert!(matches!(
        short.validate(500, None, None),
        Err(ComplianceError::TimelockViolation(_))
    ));
    // Anti-spam bond below the minimum.
    let mut no_bond = note.clone();
    no_bond.anti_spam_bond_lem = 1;
    assert!(matches!(
        no_bond.validate(500, None, None),
        Err(ComplianceError::TimelockViolation(_))
    ));
    // Timeout in the past.
    assert!(matches!(
        note.validate(1_000, None, None),
        Err(ComplianceError::TimelockViolation(_))
    ));
    // Cancelling before refund_height forfeits the bond; after it is returned.
    assert_eq!(note.bond_forfeit_lem(500), note.anti_spam_bond_lem);
    assert_eq!(note.bond_forfeit_lem(1_024), 0);
}

#[test]
fn ptlc_swap_state_machine_claim_refund_and_dispute() {
    let note = escrow_note();
    let secret = fq_from_seed("swap-secret");
    // Claim path.
    let mut m = SwapMachine::new(note.clone(), 500, Some(1_012), Some(1_036)).unwrap();
    assert_eq!(m.state, SwapState::Init);
    m.advance(SwapEvent::AgreeTerms).unwrap();
    m.advance(SwapEvent::LockLec { height: 600 }).unwrap();
    m.advance(SwapEvent::LockCounter {
        height: 610,
        chain_id: 2,
    })
    .unwrap();
    // Wrong secret rejected.
    assert!(m
        .advance(SwapEvent::RevealSecret {
            secret: fq_from_seed("wrong"),
            height: 620
        })
        .is_err());
    m.advance(SwapEvent::RevealSecret {
        secret,
        height: 620,
    })
    .unwrap();
    assert_eq!(m.state, SwapState::SecretRevealed);
    assert_eq!(
        m.advance(SwapEvent::Claim { height: 700 }).unwrap(),
        SwapState::Claimed
    );
    assert!(m.advance(SwapEvent::Claim { height: 701 }).is_err());

    // Refund path.
    let mut r = SwapMachine::new(note.clone(), 500, Some(1_012), Some(1_036)).unwrap();
    r.advance(SwapEvent::AgreeTerms).unwrap();
    r.advance(SwapEvent::LockLec { height: 600 }).unwrap();
    assert!(r.advance(SwapEvent::BeginRefund { height: 900 }).is_err());
    assert_eq!(
        r.advance(SwapEvent::BeginRefund { height: 1_024 }).unwrap(),
        SwapState::RefundPending
    );
    assert_eq!(
        r.advance(SwapEvent::CompleteRefund { height: 1_030 })
            .unwrap(),
        SwapState::Refunded
    );

    // Dispute timeout only after refund_height + margin.
    let mut d = SwapMachine::new(note.clone(), 500, Some(1_012), Some(1_036)).unwrap();
    d.advance(SwapEvent::AgreeTerms).unwrap();
    d.advance(SwapEvent::LockLec { height: 600 }).unwrap();
    assert!(d
        .advance(SwapEvent::DisputeTimeout { height: 1_030 })
        .is_err());
    assert_eq!(
        d.advance(SwapEvent::DisputeTimeout { height: 1_037 })
            .unwrap(),
        SwapState::DisputedTimeout
    );

    // Illegal ordering.
    let mut bad = SwapMachine::new(note.clone(), 500, None, None).unwrap();
    assert!(bad.advance(SwapEvent::LockLec { height: 600 }).is_err());

    // Claim via adaptor signature extraction.
    let x = fq_from_seed("counterparty-claim");
    let nonce = fq_from_seed("counterparty-nonce");
    let msg = b"swap-claim-adaptive-sig";
    let (pre, sig, _t) = adaptor_roundtrip(x, nonce, secret, msg).unwrap();
    let mut a = SwapMachine::new(note, 500, Some(1_012), Some(1_036)).unwrap();
    a.advance(SwapEvent::AgreeTerms).unwrap();
    a.advance(SwapEvent::LockLec { height: 600 }).unwrap();
    a.advance(SwapEvent::LockCounter {
        height: 610,
        chain_id: 2,
    })
    .unwrap();
    let extracted = a.claim_with_adaptor(&pre, &sig, 620).unwrap();
    assert_eq!(extracted, secret);
    assert_eq!(a.state, SwapState::Claimed);
}

// =============================================================================================
// Shielded Intents
// =============================================================================================

fn intent_env() -> (IntentEnvelope, Fq) {
    let secret = fq_from_seed("intent-secret");
    let nf = [0x5au8; 32];
    let env = IntentEnvelope::build(
        &nf,
        secret_hash(secret),
        [0x11; 32],
        [0x22; 32],
        *b"LEC\0\0\0\0\0",
        100_000_000,
        2,
        500_000,
        10_000,
        [0x33; 32],
    )
    .unwrap();
    (env, secret)
}

fn quote(id: u8, side: RelayerSide) -> RelayerQuote {
    RelayerQuote {
        relayer_id: [id; 32],
        side,
        fee_bps: 100,
        fee_lem: 5_000,
        expiry_height: 9_000,
    }
}

#[test]
fn shielded_intent_envelope_commit_and_dual_relayer_rules() {
    let (env, secret) = intent_env();
    assert!(env.verify_commit(&[0x5au8; 32]));
    assert!(!env.verify_commit(&[0x5bu8; 32]));
    // nf is not in the public encoding.
    assert!(!env.encode().windows(32).any(|w| w == [0x5au8; 32]));

    // Same relayer on both sides is rejected (dual-relayer).
    assert!(matches!(
        IntentEscrow::create(
            env.clone(),
            quote(1, RelayerSide::Source),
            quote(1, RelayerSide::Dest),
            100
        ),
        Err(ComplianceError::InvalidIntent(_))
    ));
    // Wrong side rejected.
    assert!(IntentEscrow::create(
        env.clone(),
        quote(1, RelayerSide::Dest),
        quote(2, RelayerSide::Dest),
        100
    )
    .is_err());
    // 501 bps quote rejected (AW-L-03).
    let mut expensive = quote(1, RelayerSide::Source);
    expensive.fee_bps = 501;
    assert_eq!(
        IntentEscrow::create(env.clone(), expensive, quote(2, RelayerSide::Dest), 100),
        Err(ComplianceError::RelayerFeeTooHigh { fee_bps: 501 })
    );
    // Expired envelope rejected.
    assert!(IntentEscrow::create(
        env.clone(),
        quote(1, RelayerSide::Source),
        quote(2, RelayerSide::Dest),
        10_000
    )
    .is_err());

    // Full happy path.
    let mut esc = IntentEscrow::create(
        env.clone(),
        quote(1, RelayerSide::Source),
        quote(2, RelayerSide::Dest),
        100,
    )
    .unwrap();
    assert_eq!(esc.state, IntentState::Created);
    esc.advance(IntentEvent::EscrowSource { height: 110 })
        .unwrap();
    assert!(esc.advance(IntentEvent::EscrowDest { height: 120 }).is_ok());
    // Wrong secret rejected.
    assert!(esc
        .advance(IntentEvent::RevealSecret {
            secret: fq_from_seed("wrong-secret"),
            height: 130
        })
        .is_err());
    esc.advance(IntentEvent::RevealSecret {
        secret,
        height: 130,
    })
    .unwrap();
    assert_eq!(esc.state, IntentState::SecretRevealed);
    esc.advance(IntentEvent::SettleSource { height: 140 })
        .unwrap();
    assert_eq!(esc.state, IntentState::SettledSource);
    assert!(!esc.is_fully_settled());
    esc.advance(IntentEvent::SettleDest { height: 150 })
        .unwrap();
    assert_eq!(esc.state, IntentState::Completed);
    assert!(esc.is_fully_settled());
    // Terminal.
    assert!(esc.advance(IntentEvent::Expire { height: 20_000 }).is_err());

    // Cancel only before escrow; expiry after expiry_height.
    let mut c = IntentEscrow::create(
        env.clone(),
        quote(1, RelayerSide::Source),
        quote(2, RelayerSide::Dest),
        100,
    )
    .unwrap();
    assert_eq!(
        c.advance(IntentEvent::Cancel { height: 150 }).unwrap(),
        IntentState::Cancelled
    );

    let mut e = IntentEscrow::create(
        env.clone(),
        quote(1, RelayerSide::Source),
        quote(2, RelayerSide::Dest),
        100,
    )
    .unwrap();
    assert!(e.advance(IntentEvent::Expire { height: 9_999 }).is_err());
    assert_eq!(
        e.advance(IntentEvent::Expire { height: 10_000 }).unwrap(),
        IntentState::Expired
    );

    // Honest leakage warnings exist and include the no-privacy-in-flight note.
    let warnings = leakage_warnings();
    assert!(warnings.len() >= 4);
    assert!(warnings.iter().any(|w| w.contains("no privacy-in-flight")));
}
