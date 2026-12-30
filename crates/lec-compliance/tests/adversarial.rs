//! Phase F adversarial / fuzz tests for `lec-compliance`:
//! ZK-PoR public-statement zero leakage + statement/witness/range-proof tampering,
//! and optional ASP policy fee cap / root ring rate limit / attestation / ragequit checks.

use lec_compliance::asp::{
    poseidon_label_leaf, AspPlugin, AspPolicy, AspRootEntry, AspVerifier, AttestationStatus,
    RagequitTx, RagequitVerifier, ASP_ROOT_UPDATE_INTERVAL_SECONDS, MAX_RELAYER_FEE_BPS,
    N_ASP_ROOTS,
};
use lec_compliance::error::ComplianceError;
use lec_compliance::por::{
    prove_range, prove_reserves, verify_range, verify_reserves, RangeProof, ReserveNoteSpec,
    ReserveProof,
};
use lec_crypto::field::{fp_from_uniform_bytes, fp_to_repr, fq_from_uniform_bytes};
use lec_crypto::note::{compute_cm, compute_nf, NotePlaintext};
use lec_crypto::pedersen::{rcv_to_repr, value_commit_bytes};
use lec_primitives::constants::Network;
use lec_primitives::hash;
use lec_state::imt::IndexedMerkleTree;
use lec_state::merkle::NoteCommitmentTree;
use pasta_curves::Fq;
use std::collections::HashSet;

fn fp_from_uniform(label: &str) -> pasta_curves::Fp {
    let h1 = hash::domain_hash("lec-adv-fp", &[label.as_bytes(), b"1"]);
    let h2 = hash::domain_hash("lec-adv-fp", &[label.as_bytes(), b"2"]);
    let mut wide = [0u8; 64];
    wide[..32].copy_from_slice(&h1);
    wide[32..].copy_from_slice(&h2);
    fp_from_uniform_bytes(&wide)
}

fn fq_from_seed(label: &str) -> Fq {
    let h1 = hash::domain_hash("lec-adv-fq", &[label.as_bytes(), b"1"]);
    let h2 = hash::domain_hash("lec-adv-fq", &[label.as_bytes(), b"2"]);
    let mut wide = [0u8; 64];
    wide[..32].copy_from_slice(&h1);
    wide[32..].copy_from_slice(&h2);
    fq_from_uniform_bytes(&wide)
}

fn make_note(seed: u8, value: u64, rho_seed: &[u8]) -> (NotePlaintext, [u8; 32]) {
    use lec_crypto::keys::derive_account_keys;
    let keys = derive_account_keys(&[seed; 32]).unwrap();
    let ua = keys.unified_address(Network::Devnet, 0).unwrap();
    let rseed = hash::domain_hash("lec-adv-rseed", &[&[seed], rho_seed]);
    let r1 = hash::domain_hash("lec-adv-rho1", &[&[seed], rho_seed]);
    let r2 = hash::domain_hash("lec-adv-rho2", &[&[seed], rho_seed]);
    let mut rwide = [0u8; 64];
    rwide[..32].copy_from_slice(&r1);
    rwide[32..].copy_from_slice(&r2);
    let rho = fp_to_repr(fp_from_uniform_bytes(&rwide));
    let note =
        NotePlaintext::new_with_rseed(value, rseed, rho, ua.orchard.d, ua.orchard.pk_d).unwrap();
    let cmx = fp_to_repr(compute_cm(&note).unwrap());
    (note, cmx)
}

type PorTamper = Box<dyn Fn(&mut ReserveProof)>;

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
    let values = [500_000_000u64, 300_000_000, 200_000_000];
    for (i, v) in values.iter().enumerate() {
        let (note, cmx) = make_note((20 + i) as u8, *v, &[i as u8; 8]);
        let leaf_index = tree.append(cmx).unwrap();
        // CM-1: derive the nullifier from the note's own nk (same seed as make_note).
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
        hash::domain_hash("lec-adv-exchange", &[b"dex-1"]),
        &f.tree,
        &f.imt,
        &f.specs,
        liability_lem,
        liability_blinding,
        hash::domain_hash("lec-adv-auditor-nonce", &[b"nonce-1"]),
        now - 60,
        now + 3_600,
        hash::domain_hash("lec-adv-por-range", &[b"seed"]),
    )
    .unwrap()
}

#[test]
fn zkpor_zero_leakage_and_tamper_fuzz() {
    let now = 1_800_000_000u64;
    let f = por_fixture(false);
    let proof = build_valid_por(&f, 800_000_000, now);
    verify_reserves(&proof, now).unwrap();
    // Expiry boundaries: now == expires_at accepted, now == issued_at accepted.
    verify_reserves(&proof, proof.statement.expires_at).unwrap();
    verify_reserves(&proof, proof.statement.issued_at).unwrap();
    assert_eq!(
        verify_reserves(&proof, proof.statement.expires_at + 1),
        Err(ComplianceError::PorExpired)
    );
    assert_eq!(
        verify_reserves(&proof, proof.statement.issued_at - 1),
        Err(ComplianceError::PorExpired)
    );

    // ---- Public statement must leak zero secret material ----
    let public = proof.statement.encode();
    assert_eq!(
        public.len(),
        8 + 2 + 8 + 32 + 1 + 32 + 32 * 4 + 8 + 8 + 8 + 32
    );
    assert_eq!(public, proof.statement.encode());
    let mut forbidden: Vec<Vec<u8>> = Vec::new();
    for (i, w) in proof.notes.iter().enumerate() {
        forbidden.push(w.nullifier.to_vec());
        forbidden.push(w.rseed.to_vec());
        forbidden.push(w.rho.to_vec());
        forbidden.push(w.pk_d.to_vec());
        forbidden.push(w.diversifier.to_vec());
        forbidden.push(w.pedersen_blinding.to_vec());
        let _ = i;
    }
    forbidden.push(proof.reserve_blinding.to_vec());
    if let Some((_, r)) = &proof.liability_opening {
        forbidden.push(r.to_vec());
    }
    for secret in &forbidden {
        assert!(
            !public.windows(secret.len()).any(|w| w == secret.as_slice()),
            "public statement leaked secret bytes"
        );
    }
    let text = String::from_utf8_lossy(&public).to_ascii_lowercase();
    for kw in [
        "txid",
        "nullifier",
        "key_image",
        "rseed",
        "spending",
        "view_key",
        "seed",
    ] {
        assert!(!text.contains(kw), "public statement contains {kw}");
    }
    for nf in &f.nullifiers {
        assert!(!public.windows(32).any(|w| w == nf.as_slice()));
    }

    // ---- Statement tampering ----
    let tamper_cases: Vec<PorTamper> = vec![
        Box::new(|p| p.statement.version += 1),
        Box::new(|p| p.statement.pool_id = 9),
        Box::new(|p| p.statement.auditor_nonce = [0u8; 32]),
        Box::new(|p| p.statement.issued_at = p.statement.expires_at),
        Box::new(|p| p.statement.expires_at = p.statement.issued_at),
        Box::new(|p| p.statement.note_root[0] ^= 1),
        Box::new(|p| p.statement.nullifier_root[0] ^= 1),
        Box::new(|p| p.statement.c_res[0] ^= 1),
        Box::new(|p| p.statement.c_liab[0] ^= 1),
        Box::new(|p| p.statement.notes_digest[0] ^= 1),
        Box::new(|p| p.statement.note_count += 1),
        Box::new(|p| p.statement.note_count = 0),
        Box::new(|p| p.statement.notes_digest = [0u8; 32]),
    ];
    for (idx, tamper) in tamper_cases.iter().enumerate() {
        let mut p = proof.clone();
        tamper(&mut p);
        // Some mutations only fail by time window; others fail verification. None may pass
        // unless the tampered field is genuinely unauthenticated (none of these are).
        let r = verify_reserves(&p, now);
        assert!(r.is_err(), "statement tamper case {idx} still verified");
    }

    // ---- Witness tampering ----
    let witness_cases: Vec<PorTamper> = vec![
        Box::new(|p| p.notes[0].value_lem += 1),
        Box::new(|p| p.notes[0].cmx[0] ^= 1),
        Box::new(|p| p.notes[0].rseed[0] ^= 1),
        Box::new(|p| p.notes[0].rho[0] ^= 1),
        Box::new(|p| p.notes[0].nullifier = [0xFFu8; 32]),
        Box::new(|p| p.notes[0].nf_proof.low_leaf.next_index += 1),
        Box::new(|p| {
            p.notes[0].nf_proof.low_leaf.value += fp_from_uniform("tamper-imt");
        }),
        Box::new(|p| p.notes[0].leaf_index = p.notes[1].leaf_index),
        Box::new(|p| {
            p.notes[0].merkle_path.siblings[0] += fp_from_uniform("tamper-sib");
        }),
        Box::new(|p| p.notes[0].merkle_path.leaf_index += 1),
        Box::new(|p| p.notes[0].pedersen_blinding[0] ^= 1),
        Box::new(|p| p.reserve_blinding[0] ^= 1),
        Box::new(|p| {
            let (v, r) = p.liability_opening.unwrap();
            p.liability_opening = Some((v + 1, r));
        }),
        Box::new(|p| {
            p.liability_opening = Some((2_000_000_000, p.reserve_blinding));
        }),
        Box::new(|p| p.surplus_range_proof.bit_commitments[0][0] ^= 1),
        Box::new(|p| p.surplus_range_proof.e0[0][0] ^= 1),
        Box::new(|p| p.surplus_range_proof.z0[0][0] ^= 1),
        Box::new(|p| p.surplus_range_proof.e1[0][0] ^= 1),
        Box::new(|p| p.surplus_range_proof.z1[0][0] ^= 1),
        Box::new(|p| {
            p.surplus_range_proof.bit_commitments.pop();
        }),
        Box::new(|p| {
            p.notes.pop();
        }),
        Box::new(|p| p.notes[1] = p.notes[0].clone()),
    ];
    for (idx, tamper) in witness_cases.iter().enumerate() {
        let mut p = proof.clone();
        tamper(&mut p);
        let r = verify_reserves(&p, now);
        assert!(r.is_err(), "witness tamper case {idx} still verified");
    }

    // Spent note: nullifier inserted in the IMT → proving and verifying both reject.
    let spent = por_fixture(true);
    let liability_blinding = fq_from_seed("por-liability");
    let res = prove_reserves(
        7,
        hash::domain_hash("lec-adv-exchange", &[b"dex-1"]),
        &spent.tree,
        &spent.imt,
        &spent.specs,
        800_000_000,
        liability_blinding,
        hash::domain_hash("lec-adv-auditor-nonce", &[b"nonce-1"]),
        now - 60,
        now + 3_600,
        hash::domain_hash("lec-adv-por-range", &[b"seed"]),
    );
    assert_eq!(res, Err(ComplianceError::SpentNote));
    // Verifier-side: swap nullifier_root to the spent IMT root → SpentNote.
    let mut p_spent = proof.clone();
    p_spent.statement.nullifier_root = spent.imt.root();
    assert_eq!(
        verify_reserves(&p_spent, now),
        Err(ComplianceError::SpentNote)
    );
    // Duplicate leaf / empty notes / too many notes.
    let mut p_dup = proof.clone();
    p_dup.notes[0].leaf_index = p_dup.notes[1].leaf_index;
    assert!(verify_reserves(&p_dup, now).is_err());
    let mut p_empty = proof.clone();
    p_empty.notes.clear();
    assert!(verify_reserves(&p_empty, now).is_err());
    let mut p_many = proof.clone();
    let n = proof.notes.len() as u64;
    p_many.notes = vec![proof.notes[0].clone(); 100_001];
    p_many.statement.note_count = 100_001;
    let _ = n;
    assert!(verify_reserves(&p_many, now).is_err());

    // ---- Range proof boundaries + malformed codec ----
    for (v, seed_byte) in [(0u64, 1u8), (1u64, 2), (u64::MAX, 3), (1u64 << 63, 4)] {
        let r = fq_from_seed(&format!("range-{seed_byte}"));
        let rp = prove_range(v, r, [seed_byte; 32]);
        let c = value_commit_bytes(v, r);
        verify_range(&c, &rp).unwrap();
        // Wrong value commitment rejected.
        let wrong = value_commit_bytes(v.wrapping_add(1), r);
        assert_eq!(
            verify_range(&wrong, &rp),
            Err(ComplianceError::InvalidRangeProof)
        );
        // Codec roundtrip and truncation/extension rejection.
        let enc = rp.encode();
        assert_eq!(RangeProof::decode(&enc).unwrap(), rp);
        assert!(RangeProof::decode(&enc[..enc.len() - 1]).is_err());
        let mut ext = enc.clone();
        ext.push(0);
        assert!(RangeProof::decode(&ext).is_err());
        let mut bad_magic = enc.clone();
        bad_magic[0] ^= 1;
        assert!(RangeProof::decode(&bad_magic).is_err());
    }
    assert!(RangeProof::decode(&[]).is_err());
    assert!(RangeProof::decode(b"LECRNG01").is_err());
    // Random byte fuzz on range proofs: verify never panics and never accepts.
    let mut state = 0xABCD_EF01_2345_6789u64;
    for _ in 0..32 {
        let mut bytes = vec![0u8; 64 * 5 * 32];
        for b in bytes.iter_mut() {
            state = state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            *b = (state >> 33) as u8;
        }
        let rp = RangeProof::decode(&{
            let mut e = b"LECRNG01".to_vec();
            e.push(64);
            e.extend_from_slice(&bytes);
            e
        })
        .unwrap();
        assert!(verify_range(&[0u8; 32], &rp).is_err());
    }
}

fn asp_policy() -> AspPolicy {
    AspPolicy {
        asp_id: "asp-adv-1".into(),
        policy_version: 1,
        scope: "sanctions-list-v1".into(),
        set_root: [0x11; 32],
        root_expiry_seconds: 86_400,
        min_deposit_age_seconds: 60,
        relayer_fee_bps: 100,
    }
}

#[test]
fn asp_rate_fee_and_attestation_adversarial() {
    // ---- Policy validation boundaries ----
    let mut p = asp_policy();
    p.validate().unwrap();
    p.relayer_fee_bps = MAX_RELAYER_FEE_BPS; // 500 ok
    p.validate().unwrap();
    p.relayer_fee_bps = MAX_RELAYER_FEE_BPS + 1;
    assert_eq!(
        p.validate(),
        Err(ComplianceError::RelayerFeeTooHigh { fee_bps: 501 })
    );
    let mut p = asp_policy();
    p.asp_id = String::new();
    assert!(p.validate().is_err());
    let mut p = asp_policy();
    p.asp_id = "a".repeat(129);
    assert!(p.validate().is_err());
    let mut p = asp_policy();
    p.policy_version = 0;
    assert!(p.validate().is_err());
    let mut p = asp_policy();
    p.root_expiry_seconds = 0;
    assert!(p.validate().is_err());
    let mut p = asp_policy();
    p.root_expiry_seconds = 86_401;
    assert!(p.validate().is_err());
    let mut p = asp_policy();
    p.set_root = [0u8; 32];
    assert!(p.validate().is_err());

    // ---- Root ring rate limit + expiry ----
    let key = ed25519_dalek::SigningKey::from_bytes(&[55u8; 32]);
    let mut plugin = AspPlugin::new(asp_policy(), key.clone()).unwrap();
    let now = 1_800_000_000u64;
    // First publish allowed (initial policy root has no last update timestamp).
    plugin.publish_root([0x22; 32], now).unwrap();
    for delta in [0u64, 1, 100, 3_599] {
        assert_eq!(
            plugin.publish_root([0x23; 32], now + delta),
            Err(ComplianceError::AspRateLimited),
            "delta {delta}"
        );
    }
    // Exactly 1 hour later is allowed.
    plugin
        .publish_root([0x23; 32], now + ASP_ROOT_UPDATE_INTERVAL_SECONDS)
        .unwrap();

    // 20 further hourly publishes: the ring keeps only the last 16 roots.
    let mut t = now + 2 * ASP_ROOT_UPDATE_INTERVAL_SECONDS;
    let mut published = Vec::new();
    for i in 0..(N_ASP_ROOTS + 4) {
        let mut root = [0u8; 32];
        root[0] = 0x40 + i as u8;
        plugin.publish_root(root, t).unwrap();
        published.push((root, t));
        t += ASP_ROOT_UPDATE_INTERVAL_SECONDS;
    }
    assert_eq!(plugin.recent_roots.len(), N_ASP_ROOTS);
    let key_vk = key.verifying_key();
    let roots: Vec<AspRootEntry> = plugin.recent_roots.iter().cloned().collect();
    let verifier = AspVerifier {
        policy: &plugin.policy,
        recent_roots: &roots,
        attestation_key: &key_vk,
        now: t - 60,
    };
    // Every evicted root is rejected; every retained non-expired root is accepted.
    for (root, _) in &published[..4] {
        assert_eq!(
            verifier.verify_root(root),
            Err(ComplianceError::AspRootExpired)
        );
    }
    let newest = roots.last().unwrap().root;
    assert!(verifier.verify_root(&newest).is_ok());

    // Root expiry: at exactly expires_at rejected, one second before accepted.
    let newest_entry = roots.last().unwrap().clone();
    let v_exp = AspVerifier {
        policy: &plugin.policy,
        recent_roots: &roots,
        attestation_key: &key_vk,
        now: newest_entry.expires_at,
    };
    assert_eq!(
        v_exp.verify_root(&newest),
        Err(ComplianceError::AspRootExpired)
    );
    let v_before = AspVerifier {
        policy: &plugin.policy,
        recent_roots: &roots,
        attestation_key: &key_vk,
        now: newest_entry.expires_at - 1,
    };
    assert!(v_before.verify_root(&newest).is_ok());

    // Over-long root lifetime entry (> 24 h) is rejected by verify_root.
    let mut bad_entry = newest_entry.clone();
    bad_entry.published_at = now;
    bad_entry.expires_at = now + 86_401;
    let long_only = vec![bad_entry.clone()];
    let v_long = AspVerifier {
        policy: &plugin.policy,
        recent_roots: &long_only,
        attestation_key: &key_vk,
        now: now + 60,
    };
    assert_eq!(
        v_long.verify_root(&bad_entry.root),
        Err(ComplianceError::AspRootExpired)
    );
    // More than N_ASP_ROOTS entries in the ring snapshot → rejected.
    let mut too_many = roots.clone();
    while too_many.len() <= N_ASP_ROOTS {
        too_many.push(newest_entry.clone());
    }
    let v_many = AspVerifier {
        policy: &plugin.policy,
        recent_roots: &too_many,
        attestation_key: &key_vk,
        now: now + 60,
    };
    assert_eq!(
        v_many.verify_root(&newest),
        Err(ComplianceError::AspRootExpired)
    );

    // ---- Attestation adversarial checks ----
    let mut plugin = AspPlugin::new(asp_policy(), key.clone()).unwrap();
    let now = 1_800_000_000u64;
    // Zero owner nullifier rejected.
    assert!(plugin
        .register_deposit(b"label-zero", [0x01; 32], [0u8; 32], 1_000, now - 100, 1)
        .is_err());
    let dep = plugin
        .register_deposit(b"label-ok", [0x44; 32], [0x77; 32], 1_000_000, now - 120, 1)
        .unwrap();
    assert_eq!(dep.commitment, [0x44; 32]);
    assert_eq!(dep.label_leaf, poseidon_label_leaf(b"label-ok"));
    // Attestation too young → rejected.
    assert!(plugin
        .attest(&[0x44; 32], AttestationStatus::Approved, now - 100, 3_600)
        .is_err());
    // Unknown deposit → rejected.
    assert!(plugin
        .attest(&[0x99; 32], AttestationStatus::Approved, now, 3_600)
        .is_err());
    let root = plugin.current_set_root().unwrap();
    plugin.publish_root(root, now - 3_600).unwrap();
    let att = plugin
        .attest(&[0x44; 32], AttestationStatus::Approved, now, 999_999)
        .unwrap();
    // TTL is clamped to policy.root_expiry_seconds.
    assert!(att.expires_at <= att.issued_at + 86_400);
    assert_eq!(att.label_leaf, poseidon_label_leaf(b"label-ok"));
    assert!(plugin.verify_attestation(&att, now).is_ok());

    // Tampered attestation fields must all fail verification.
    let mut bad = att.clone();
    bad.signature[0] ^= 1;
    assert!(plugin.verify_attestation(&bad, now).is_err());
    let mut bad = att.clone();
    bad.status = AttestationStatus::Denied;
    assert!(plugin.verify_attestation(&bad, now).is_err());
    let mut bad = att.clone();
    bad.label_leaf[0] ^= 1;
    assert!(plugin.verify_attestation(&bad, now).is_err());
    let mut bad = att.clone();
    bad.asp_id = "other".into();
    assert!(plugin.verify_attestation(&bad, now).is_err());
    let mut bad = att.clone();
    bad.policy_version += 1;
    assert!(plugin.verify_attestation(&bad, now).is_err());
    let mut bad = att.clone();
    bad.set_root[0] ^= 1;
    assert!(plugin.verify_attestation(&bad, now).is_err());
    let mut bad = att.clone();
    bad.expires_at = att.issued_at; // now > expires_at
    assert!(plugin.verify_attestation(&bad, now).is_err());
    // Attestation verified before issued_at.
    assert!(plugin.verify_attestation(&att, att.issued_at - 1).is_err());
    // Wrong attestation key.
    let other_key = ed25519_dalek::SigningKey::from_bytes(&[56u8; 32]);
    let mut bad = att.clone();
    bad.sign(&other_key);
    assert!(plugin.verify_attestation(&bad, now).is_err());
    // Signature length tamper.
    let mut bad = att.clone();
    bad.signature.truncate(10);
    assert!(bad.verify(&key.verifying_key()).is_err());
    // Disabled plugin rejects everything and clears roots/attestations.
    plugin.disable();
    assert!(!plugin.enabled);
    assert!(plugin.recent_roots.is_empty());
    assert!(plugin.verify_attestation(&att, now).is_err());
    // PPOI score is clamped to 1000.
    plugin.set_ppoi(att.label_leaf, 65_535, "source", now);
    assert_eq!(plugin.ppoi.get(&att.label_leaf).unwrap().score, 1000);

    // ---- Ragequit independent-verifier adversarial checks ----
    let mut plugin = AspPlugin::new(asp_policy(), key.clone()).unwrap();
    let dep = plugin
        .register_deposit(b"rage", [0x44; 32], [0x77; 32], 1_000_000, now - 120, 1)
        .unwrap();
    let (rq, nf) = plugin.ragequit(&[0x44; 32], 100, None, now).unwrap();
    assert_eq!(nf, [0x77; 32]);
    let verifier = RagequitVerifier::new(now);
    let mut used = HashSet::new();
    verifier.verify(&rq, &dep, &used).unwrap();
    used.insert(nf);
    // Double-spend rejected.
    assert!(verifier.verify(&rq, &dep, &used).is_err());
    // Fee above cap rejected even with a clean nullifier set.
    let mut bad_fee = rq.clone();
    bad_fee.relayer_fee_bps = MAX_RELAYER_FEE_BPS + 1;
    assert_eq!(
        verifier.verify(&bad_fee, &dep, &HashSet::new()),
        Err(ComplianceError::RelayerFeeTooHigh { fee_bps: 501 })
    );
    // Field tampering rejected.
    let tampers: [fn(&mut RagequitTx); 4] = [
        |r| r.deposit_commitment[0] ^= 1,
        |r| r.label_leaf[0] ^= 1,
        |r| r.owner_nullifier = [0u8; 32],
        |r| r.owner_nullifier[0] ^= 1,
    ];
    for tamper in tampers {
        let mut bad = rq.clone();
        tamper(&mut bad);
        assert!(verifier.verify(&bad, &dep, &HashSet::new()).is_err());
    }
    // Second ragequit for the same deposit is rejected (nullifier already spent).
    let mut plugin2 = AspPlugin::new(asp_policy(), key.clone()).unwrap();
    plugin2
        .register_deposit(b"rage", [0x44; 32], [0x77; 32], 1_000_000, now - 120, 1)
        .unwrap();
    plugin2.ragequit(&[0x44; 32], 100, None, now).unwrap();
    assert!(plugin2.ragequit(&[0x44; 32], 100, None, now).is_err());
    // Ragequit for an unknown deposit is rejected.
    assert!(plugin2.ragequit(&[0xAA; 32], 100, None, now).is_err());
    let _ = dep;
}

/// CM-1 regression: a note's nullifier must be derived from (nk, rho, cm). Replacing the
/// nullifier with any other unspent value (and supplying a genuine IMT non-membership proof
/// for it) must fail with `NullifierMismatch` instead of forging solvency for a spent note.
#[test]
fn test_por_reject_unbound_nullifier() {
    let now = 1_800_000_000u64;
    let f = por_fixture(false);
    let proof = build_valid_por(&f, 800_000_000, now);
    verify_reserves(&proof, now).expect("honest proof verifies");

    // Attack 1: arbitrary unspent nullifier with a REAL non-membership proof from the IMT.
    let forged_fp = fp_from_uniform("lec-adv-forged-nf-unspent");
    let forged_nf = fp_to_repr(forged_fp);
    let forged_proof = f.imt.non_membership(forged_fp).expect("unspent value");
    let mut p = proof.clone();
    p.notes[0].nullifier = forged_nf;
    p.notes[0].nf_proof = forged_proof;
    assert_eq!(
        verify_reserves(&p, now),
        Err(ComplianceError::NullifierMismatch),
        "nullifier not bound to (nk, rho, cm) must be rejected"
    );

    // Attack 2: tampered nk (keeping the original nullifier) must also fail the binding.
    let mut p = proof.clone();
    p.notes[0].nk[0] ^= 0x01;
    assert!(matches!(
        verify_reserves(&p, now),
        Err(ComplianceError::NullifierMismatch) | Err(ComplianceError::InvalidPor(_))
    ));

    // Attack 3 (full CM-1+CM-2 scenario): spend note 0 (its true nullifier is inserted in a
    // clone of the IMT so the statement commits to the spent root), then forge a fresh
    // nullifier + non-membership proof for that spent note.
    let mut spent_imt = f.imt.clone();
    let spent_fp = lec_crypto::field::fp_from_repr(&f.nullifiers[0]).unwrap();
    spent_imt.insert(spent_fp).unwrap();
    let spent_root = spent_imt.root();
    // The honest proof (true nullifier, original unspent-root proof) now fails SpentNote.
    let mut p_truth = proof.clone();
    p_truth.statement.nullifier_root = spent_root;
    assert_eq!(
        verify_reserves(&p_truth, now),
        Err(ComplianceError::SpentNote)
    );
    // Forged nullifier with a genuine non-membership proof under the SPENT root: CM-1
    // rejects it because the nullifier is not derived from (nk, rho, cm).
    let unspent_fp = fp_from_uniform("lec-adv-forged-nf-2");
    let mut p_forged = proof.clone();
    p_forged.statement.nullifier_root = spent_root;
    p_forged.notes[0].nullifier = fp_to_repr(unspent_fp);
    p_forged.notes[0].nf_proof = spent_imt.non_membership(unspent_fp).unwrap();
    assert_eq!(
        verify_reserves(&p_forged, now),
        Err(ComplianceError::NullifierMismatch)
    );
}

#[test]
fn test_swap_reject_mismatched_adaptor_point() {
    use lec_compliance::swap::{
        adaptor_point, pre_sign, verify_pre_signature, verify_pre_signature_checked,
    };
    let wide = |a: &str, b: &str| -> [u8; 64] {
        let mut w = [0u8; 64];
        w[..32].copy_from_slice(&hash::domain_hash(a, &[b.as_bytes()]));
        w[32..].copy_from_slice(&hash::domain_hash(b, &[a.as_bytes()]));
        w
    };
    let w_s = wide("swap-adv-sk", "swap-adv-sk2");
    let w_n = wide("swap-adv-n", "swap-adv-n2");
    let secret_fq = lec_crypto::field::fq_from_uniform_bytes(&w_s);
    let nonce = lec_crypto::field::fq_from_uniform_bytes(&w_n);
    let t_pt = adaptor_point(secret_fq);
    let other_pt = adaptor_point(secret_fq + pasta_curves::Fq::one());
    let pk = lec_crypto::redpallas::public_key(secret_fq);
    let pk_bytes = lec_crypto::field::point_to_bytes(&pk);
    let msg = b"swap-adv-message";
    let pre = pre_sign(secret_fq, nonce, &t_pt, msg);
    // Honest pre-signature verifies.
    assert!(verify_pre_signature(&pre, &t_pt, &pk_bytes, msg));
    assert!(verify_pre_signature_checked(&pre, &t_pt, &pk_bytes, msg).is_ok());
    // SW-1: a pre-signature whose adaptor_pubkey is a different point must be rejected even
    // if that other point is passed as the argument (previously `pre.adaptor_pubkey` was
    // never compared with the argument).
    let mut forged = pre.clone();
    forged.adaptor_pubkey = lec_crypto::field::point_to_bytes(&other_pt);
    assert!(
        verify_pre_signature_checked(&forged, &other_pt, &pk_bytes, msg).is_err(),
        "pre-signature bound to a different adaptor point must fail"
    );
    assert!(!verify_pre_signature(&forged, &other_pt, &pk_bytes, msg));
    assert_eq!(
        verify_pre_signature_checked(&forged, &t_pt, &pk_bytes, msg),
        Err(ComplianceError::AdaptorMismatch)
    );
    // Identity adaptor point must be rejected (IdentityPoint).
    use group::Group as _;
    let id = pasta_curves::pallas::Point::identity();
    let id_bytes = lec_crypto::field::point_to_bytes(&id);
    let mut id_pre = pre.clone();
    id_pre.adaptor_pubkey = id_bytes;
    assert_eq!(
        verify_pre_signature_checked(&id_pre, &id, &pk_bytes, msg),
        Err(ComplianceError::IdentityPoint)
    );
}

#[test]
fn test_dleq_reject_identity_points() {
    use lec_compliance::swap::{dleq_base1, dleq_base2, dleq_prove, dleq_verify_checked};
    let wide = |a: &str, b: &str| -> [u8; 64] {
        let mut w = [0u8; 64];
        w[..32].copy_from_slice(&hash::domain_hash(a, &[b.as_bytes()]));
        w[32..].copy_from_slice(&hash::domain_hash(b, &[a.as_bytes()]));
        w
    };
    let w_s = wide("dleq-adv-s", "dleq-adv-s2");
    let w_r = wide("dleq-adv-r", "dleq-adv-r2");
    let secret = lec_crypto::field::fq_from_uniform_bytes(&w_s);
    let r = lec_crypto::field::fq_from_uniform_bytes(&w_r);
    let b1 = dleq_base1();
    let b2 = dleq_base2();
    let proof = dleq_prove(secret, r, &b1, &b2);
    assert!(dleq_verify_checked(&b1, &b2, &proof).is_ok());
    use group::Group as _;
    let id = pasta_curves::pallas::Point::identity();
    let id_bytes = lec_crypto::field::point_to_bytes(&id);
    // Identity base rejected.
    assert_eq!(
        dleq_verify_checked(&id, &b2, &proof),
        Err(ComplianceError::IdentityPoint)
    );
    assert_eq!(
        dleq_verify_checked(&b1, &id, &proof),
        Err(ComplianceError::IdentityPoint)
    );
    // Identity in any of t1/t2/a1/a2 rejected.
    for field in 0..4 {
        let mut bad = proof.clone();
        match field {
            0 => bad.t1 = id_bytes,
            1 => bad.t2 = id_bytes,
            2 => bad.a1 = id_bytes,
            _ => bad.a2 = id_bytes,
        }
        assert_eq!(
            dleq_verify_checked(&b1, &b2, &bad),
            Err(ComplianceError::IdentityPoint),
            "identity field {field} must be rejected"
        );
    }
    // The old all-identity / z=0 forgery (t1=t2=a1=a2=O, z=0) is rejected.
    let forged = lec_compliance::swap::DleqProof {
        t1: id_bytes,
        t2: id_bytes,
        a1: id_bytes,
        a2: id_bytes,
        z: [0u8; 32],
    };
    assert_eq!(
        dleq_verify_checked(&b1, &b2, &forged),
        Err(ComplianceError::IdentityPoint)
    );
    // Equal base points are degenerate (a proof over (G, G) proves no cross-domain link).
    assert_eq!(
        dleq_verify_checked(&b1, &b1, &proof),
        Err(ComplianceError::Adaptor("DLEQ base points must be distinct"))
    );
    assert!(!lec_compliance::swap::dleq_verify(&b1, &b1, &proof));
}

/// SW-1c: `extract_adaptor_secret` must bind the completed signature's `r_effective`
/// to `R + T` (not only check the scalar difference `s − s'`), and must reject identity
/// nonce/adaptor points.
#[test]
fn test_extract_adaptor_secret_binds_r_effective() {
    use group::Group as _;
    use lec_compliance::swap::{
        adaptor_point, adaptor_roundtrip, extract_adaptor_secret,
    };
    let signer_secret = fq_from_seed("extract-secret");
    let nonce = fq_from_seed("extract-nonce");
    let adaptor_secret = fq_from_seed("extract-t");
    let msg = b"extract-adaptor-message";
    let (pre, sig, extracted) =
        adaptor_roundtrip(signer_secret, nonce, adaptor_secret, msg).unwrap();
    assert_eq!(extracted, adaptor_secret);
    assert_eq!(extract_adaptor_secret(&pre, &sig).unwrap(), adaptor_secret);

    // Keep the scalar difference s − s' = t intact (so the old t·G == T check would have
    // passed) but replace R* with R (an unrelated valid point).
    let mut forged = sig.clone();
    forged.r_effective = pre.r;
    assert_eq!(
        extract_adaptor_secret(&pre, &forged),
        Err(ComplianceError::Adaptor("r_effective does not match R + T"))
    );

    // Also reject a wrong-but-valid r_effective pointing at another multiple of G.
    let mut forged2 = sig.clone();
    forged2.r_effective = lec_crypto::field::point_to_bytes(&adaptor_point(adaptor_secret + Fq::one()));
    assert!(matches!(
        extract_adaptor_secret(&pre, &forged2),
        Err(ComplianceError::Adaptor(_))
    ));

    // Identity R (nonce point) is rejected even when s − s' = t.
    let id = pasta_curves::pallas::Point::identity();
    let id_bytes = lec_crypto::field::point_to_bytes(&id);
    let mut id_pre = pre.clone();
    id_pre.r = id_bytes;
    assert_eq!(
        extract_adaptor_secret(&id_pre, &sig),
        Err(ComplianceError::IdentityPoint)
    );
    let mut id_t = pre.clone();
    id_t.adaptor_pubkey = id_bytes;
    assert_eq!(
        extract_adaptor_secret(&id_t, &sig),
        Err(ComplianceError::IdentityPoint)
    );
}
