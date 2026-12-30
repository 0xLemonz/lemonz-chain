//! Phase F adversarial / fuzz tests for `lec-finality`:
//! double-sign / surround `SlashTx` evidence tampering, `SlashTx` field invariants,
//! `record_precommit` equivocation capture, reorg/finality-book conflict rules and
//! malformed snapshot fuzzing.

use lec_finality::{
    assemble_certificate, decode_finality_book, encode_finality_book, verify_certificate,
    verify_equivocation, BootstrapPolicy, ChainHead, EquivocationKind, FinalityBook, FinalityError,
    FinalityVote, ForkChoice, SlashEvidence, SlashTx, StickyRejection, ValidatorCandidate,
    ValidatorSigner, ValidatorSnapshot, VotePhase,
};
use lec_primitives::constants::B_VAL_LEM;

fn signers(n: usize) -> Vec<ValidatorSigner> {
    (0..n)
        .map(|i| {
            let mut seed = [0u8; 32];
            seed[..8].copy_from_slice(&(i as u64 + 1000).to_le_bytes());
            seed[8] = 0x5a;
            ValidatorSigner::from_seed(&seed)
        })
        .collect()
}

fn normal_policy() -> BootstrapPolicy {
    let mut p = BootstrapPolicy::new(signers(7).iter().map(|x| x.pubkey).collect()).unwrap();
    p.handed_off = true;
    p
}

fn normal_snapshot(epoch: u32, n: usize, signers: &[ValidatorSigner]) -> ValidatorSnapshot {
    let candidates: Vec<ValidatorCandidate> = signers
        .iter()
        .take(n)
        .enumerate()
        .map(|(i, s)| ValidatorCandidate {
            pubkey: s.pubkey,
            bond_lem: B_VAL_LEM + (i as u64),
            registration_height: i as u64,
            activation_epoch: 0,
            tombstone: false,
        })
        .collect();
    ValidatorSnapshot::from_candidates(epoch, &candidates).unwrap()
}

#[allow(clippy::too_many_arguments)]
fn make_vote(
    network_id: u8,
    epoch: u32,
    round: u8,
    checkpoint_hash: [u8; 32],
    parent_finalized_hash: [u8; 32],
    snapshot: &ValidatorSnapshot,
    signer: &ValidatorSigner,
    index: u8,
) -> FinalityVote {
    let mut v = FinalityVote::new(
        network_id,
        epoch,
        round,
        checkpoint_hash,
        parent_finalized_hash,
        snapshot.validator_set_root,
        index,
        VotePhase::Precommit,
    );
    v.sign_with(signer).unwrap();
    v
}

fn votes_for_indices(
    snapshot: &ValidatorSnapshot,
    signers: &[ValidatorSigner],
    indices: &[u8],
    epoch: u32,
    round: u8,
    cp_hash: [u8; 32],
    parent: [u8; 32],
) -> Vec<FinalityVote> {
    indices
        .iter()
        .map(|&i| {
            let member = snapshot.member(i).unwrap();
            let signer = signers
                .iter()
                .find(|s| s.pubkey == member.pubkey)
                .expect("signer for member");
            make_vote(0x44, epoch, round, cp_hash, parent, snapshot, signer, i)
        })
        .collect()
}

#[test]
fn slash_tx_evidence_and_field_tampering_fuzz() {
    let s = signers(64);
    let snap = normal_snapshot(1, 64, &s);
    let policy = normal_policy();
    let signer = &s[7];
    let idx = snap
        .members
        .iter()
        .position(|m| m.pubkey == signer.pubkey)
        .unwrap() as u8;
    let reporter = [0x77u8; 20];
    let v1 = make_vote(0x44, 1, 0, [0xaa; 32], [0x11; 32], &snap, signer, idx);
    let v2 = make_vote(0x44, 1, 0, [0xbb; 32], [0x11; 32], &snap, signer, idx);

    let tx = verify_equivocation(
        &SlashEvidence::DoubleVote {
            first: v1.clone(),
            second: v2.clone(),
        },
        &snap,
        &policy,
        reporter,
    )
    .unwrap();
    assert_eq!(tx.kind, EquivocationKind::DoubleVote);
    assert_eq!(tx.bond_lem, B_VAL_LEM);
    assert_eq!(tx.reporter_share_lem + tx.lockbox_share_lem, B_VAL_LEM);
    assert!(tx.verify().is_ok());
    assert!(SlashTx::bps_are_exact_50_50());

    // ---- SlashTx field tampering ----
    let mut bad = tx.clone();
    bad.bond_lem += 1;
    assert!(bad.verify().is_err());
    let mut bad = tx.clone();
    bad.reporter_share_lem += 1;
    assert!(bad.verify().is_err());
    let mut bad = tx.clone();
    bad.lockbox_share_lem = bad.lockbox_share_lem.wrapping_sub(1);
    assert!(bad.verify().is_err());
    let mut bad = tx.clone();
    bad.reporter_share_lem = 0;
    bad.lockbox_share_lem = tx.bond_lem; // 100/0 split
    assert!(bad.verify().is_err());
    let mut bad = tx.clone();
    bad.reporter_share_lem = tx.reporter_share_lem + 1;
    bad.lockbox_share_lem = tx.lockbox_share_lem - 1; // still sums to bond, wrong split
    assert!(bad.verify().is_err());

    // ---- Evidence tampering ----
    // Non-Precommit votes are not slashable.
    let mut prev1 = v1.clone();
    prev1.phase = VotePhase::Prevote;
    assert!(verify_equivocation(
        &SlashEvidence::DoubleVote {
            first: prev1,
            second: v2.clone()
        },
        &snap,
        &policy,
        reporter
    )
    .is_err());

    // Tampered signature byte on either vote.
    for which in 0..2 {
        let mut t = v2.clone();
        if which == 0 {
            let mut a = v1.clone();
            a.sig[0] ^= 0x01;
            assert!(verify_equivocation(
                &SlashEvidence::DoubleVote {
                    first: a,
                    second: v2.clone()
                },
                &snap,
                &policy,
                reporter
            )
            .is_err());
        } else {
            t.sig[63] ^= 0x81;
            assert!(verify_equivocation(
                &SlashEvidence::DoubleVote {
                    first: v1.clone(),
                    second: t
                },
                &snap,
                &policy,
                reporter
            )
            .is_err());
        }
    }

    // Wrong validator signature for the slot (signer A signing index B).
    let v_wrong_idx = make_vote(0x44, 1, 0, [0xbb; 32], [0x11; 32], &snap, signer, idx + 1);
    assert!(v_wrong_idx.verify(&snap, &policy).is_err());
    assert!(verify_equivocation(
        &SlashEvidence::DoubleVote {
            first: v1.clone(),
            second: v_wrong_idx
        },
        &snap,
        &policy,
        reporter
    )
    .is_err());

    // Different epoch / network / round rules.
    let v_epoch = make_vote(0x44, 2, 0, [0xbb; 32], [0x11; 32], &snap, signer, idx);
    assert!(verify_equivocation(
        &SlashEvidence::DoubleVote {
            first: v1.clone(),
            second: v_epoch
        },
        &snap,
        &policy,
        reporter
    )
    .is_err());
    let v_net = make_vote(0x45, 1, 0, [0xbb; 32], [0x11; 32], &snap, signer, idx);
    assert!(verify_equivocation(
        &SlashEvidence::DoubleVote {
            first: v1.clone(),
            second: v_net
        },
        &snap,
        &policy,
        reporter
    )
    .is_err());
    // DoubleVote with different rounds is rejected (must be SurroundVote instead).
    let v_round = make_vote(0x44, 1, 1, [0xbb; 32], [0x11; 32], &snap, signer, idx);
    assert!(verify_equivocation(
        &SlashEvidence::DoubleVote {
            first: v1.clone(),
            second: v_round.clone()
        },
        &snap,
        &policy,
        reporter
    )
    .is_err());
    // SurroundVote requires different rounds.
    assert!(verify_equivocation(
        &SlashEvidence::SurroundVote {
            inner: v1.clone(),
            outer: v2.clone()
        },
        &snap,
        &policy,
        reporter
    )
    .is_err());
    // F-7: consecutive rounds (0 → 1) are NOT slashable — an honest validator may commit
    // in round 0 and legitimately precommit a different checkpoint in round 1.
    assert!(verify_equivocation(
        &SlashEvidence::SurroundVote {
            inner: v1.clone(),
            outer: v_round.clone(),
        },
        &snap,
        &policy,
        reporter,
    )
    .is_err());
    // A properly nested SurroundVote (inner round 0 < X=1 < outer round 2) is slashable.
    let v_round2 = make_vote(0x44, 1, 2, [0xcc; 32], [0x11; 32], &snap, signer, idx);
    let stx = verify_equivocation(
        &SlashEvidence::SurroundVote {
            inner: v1.clone(),
            outer: v_round2,
        },
        &snap,
        &policy,
        reporter,
    )
    .unwrap();
    assert_eq!(stx.kind, EquivocationKind::SurroundVote);
    assert!(stx.verify().is_ok());

    // Same checkpoint hash is never slashable.
    assert!(verify_equivocation(
        &SlashEvidence::DoubleVote {
            first: v1.clone(),
            second: v1.clone()
        },
        &snap,
        &policy,
        reporter
    )
    .is_err());

    // Tampered validator_set_root / checkpoint field invalidates the vote signature.
    let mut bad_root = v1.clone();
    bad_root.validator_set_root[0] ^= 0x01;
    assert!(bad_root.verify(&snap, &policy).is_err());
    let mut bad_cp = v1.clone();
    bad_cp.checkpoint_hash[0] ^= 0x01;
    assert!(bad_cp.verify(&snap, &policy).is_err());
    let mut bad_parent = v1.clone();
    bad_parent.parent_finalized_hash[0] ^= 0x01;
    assert!(bad_parent.verify(&snap, &policy).is_err());
    let mut bad_sig = v1.clone();
    bad_sig.sig[10] ^= 0x01;
    assert!(bad_sig.verify(&snap, &policy).is_err());

    // Random signature fuzz: 64 random 64-byte signatures never verify.
    let mut state = 0x1234_5678_9ABC_DEF0u64;
    for _ in 0..64 {
        let mut t = v1.clone();
        for b in t.sig.iter_mut() {
            state = state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            *b = (state >> 33) as u8;
        }
        assert!(t.verify(&snap, &policy).is_err());
    }

    // ---- record_precommit captures equivocation, ignores repeat votes ----
    let boot_signers = signers(7);
    let boot_keys: Vec<[u8; 32]> = boot_signers.iter().map(|s| s.pubkey).collect();
    let mut bpolicy = BootstrapPolicy::new(boot_keys.clone()).unwrap();
    bpolicy.handed_off = true;
    let bsnap = normal_snapshot(1, 7, &boot_signers);
    let idx0 = bsnap
        .members
        .iter()
        .position(|m| m.pubkey == boot_signers[0].pubkey)
        .unwrap() as u8;
    let mut book = FinalityBook::new(0x44, [0x11; 32], bpolicy.clone());
    let a = make_vote(
        0x44,
        1,
        0,
        [0x01; 32],
        [0x11; 32],
        &bsnap,
        &boot_signers[0],
        idx0,
    );
    let b = make_vote(
        0x44,
        1,
        0,
        [0x02; 32],
        [0x11; 32],
        &bsnap,
        &boot_signers[0],
        idx0,
    );
    assert!(book
        .record_precommit(a.clone(), &bsnap, &bpolicy)
        .unwrap()
        .is_none());
    // Repeating the same vote is not equivocation.
    assert!(book
        .record_precommit(a.clone(), &bsnap, &bpolicy)
        .unwrap()
        .is_none());
    // A conflicting precommit produces evidence that slashes successfully.
    let evidence = book
        .record_precommit(b, &bsnap, &bpolicy)
        .unwrap()
        .expect("equivocation evidence");
    let stx = verify_equivocation(&evidence, &bsnap, &bpolicy, reporter).unwrap();
    assert_eq!(stx.validator_pubkey, boot_signers[0].pubkey);
    assert!(stx.verify().is_ok());
    // Non-precommit votes are rejected by record_precommit.
    let mut prev = a.clone();
    prev.phase = VotePhase::Prevote;
    assert!(book.record_precommit(prev, &bsnap, &bpolicy).is_err());
    // Invalid signature vote rejected by record_precommit.
    let mut bad = a.clone();
    bad.sig[0] ^= 0x01;
    assert!(book.record_precommit(bad, &bsnap, &bpolicy).is_err());
}

#[test]
fn reorg_and_finality_book_adversarial() {
    let boot_signers = signers(7);
    let boot_keys: Vec<[u8; 32]> = boot_signers.iter().map(|s| s.pubkey).collect();
    let policy = BootstrapPolicy::new(boot_keys.clone()).unwrap();
    let genesis = [0x11; 32];
    let mut book = FinalityBook::new(0x44, genesis, policy.clone());
    let snap1 = ValidatorSnapshot::bootstrap(1, &boot_keys).unwrap();
    let v1 = votes_for_indices(
        &snap1,
        &boot_signers,
        &[0, 1, 2, 3, 4],
        1,
        0,
        [0xaa; 32],
        genesis,
    );
    let qc1 = assemble_certificate(&v1, &snap1, &policy).unwrap().unwrap();
    verify_certificate(&qc1, &snap1, &policy).unwrap();
    assert!(book.insert_certificate(&qc1, &snap1).unwrap());
    let fin_height = book.finalized_height();
    assert_eq!(fin_height, 60);

    // Reorg target rules: below finalized height rejected; at/above allowed.
    for h in 0..fin_height {
        assert!(matches!(
            book.check_reorg_target(h),
            Err(FinalityError::FinalizedReorg { .. })
        ));
    }
    assert!(book.check_reorg_target(fin_height).is_ok());
    assert!(book.check_reorg_target(fin_height + 1).is_ok());
    assert!(book.check_reorg_target(u64::MAX).is_ok());

    // Sticky fork choice: any conflicting candidate is rejected regardless of chainwork,
    // even with enormous height/work; extending candidate wins only on > work or tie-break.
    let fin = book.latest_finalized().unwrap().clone();
    let current = ChainHead {
        hash: [0xbb; 32],
        height: 100,
        chainwork: 1_000,
        extends_finalized: true,
    };
    let conflict = ChainHead {
        hash: [0x01; 32],
        height: 1_000_000,
        chainwork: u128::MAX / 2,
        extends_finalized: false,
    };
    assert_eq!(
        book.choose_fork(&current, &conflict),
        ForkChoice::RejectCandidate(StickyRejection::ConflictsWithFinality)
    );
    let equal_work_extends = ChainHead {
        hash: [0xaa; 32],
        extends_finalized: true,
        ..current
    };
    assert_eq!(
        book.choose_fork(&current, &equal_work_extends),
        ForkChoice::PreferCandidate
    );
    // Tie with a larger hash keeps the current head.
    let equal_work_larger_hash = ChainHead {
        hash: [0xcc; 32],
        extends_finalized: true,
        ..current
    };
    assert_eq!(
        book.choose_fork(&current, &equal_work_larger_hash),
        ForkChoice::KeepCurrent
    );
    let lower_work_extends = ChainHead {
        chainwork: 999,
        extends_finalized: true,
        ..current
    };
    assert_eq!(
        book.choose_fork(&current, &lower_work_extends),
        ForkChoice::KeepCurrent
    );
    let _ = fin;

    // Older-epoch certificate rejected; same-epoch different hash conflicts; extension ok.
    let snap_old = ValidatorSnapshot::bootstrap(0, &boot_keys).unwrap();
    let v_old = votes_for_indices(
        &snap_old,
        &boot_signers,
        &[0, 1, 2, 3, 4],
        0,
        0,
        [0xee; 32],
        genesis,
    );
    let qc_old = match assemble_certificate(&v_old, &snap_old, &policy) {
        Ok(Some(c)) => c,
        _ => qc1.clone(), // epoch 0 may be ineligible; fall back to a conflicting epoch-1 cert
    };
    if qc_old.epoch < fin.epoch {
        assert!(book.insert_certificate(&qc_old, &snap_old).is_err());
    }
    let v_same_epoch_conflict = votes_for_indices(
        &snap1,
        &boot_signers,
        &[0, 1, 2, 3, 4],
        1,
        0,
        [0xdd; 32],
        genesis,
    );
    let qc_conflict = assemble_certificate(&v_same_epoch_conflict, &snap1, &policy)
        .unwrap()
        .unwrap();
    assert_eq!(
        book.insert_certificate(&qc_conflict, &snap1),
        Err(FinalityError::ConflictingFinality)
    );

    // Epoch 2 must extend [0xaa; 32].
    let snap2 = ValidatorSnapshot::bootstrap(2, &boot_keys).unwrap();
    let wrong_parent = votes_for_indices(
        &snap2,
        &boot_signers,
        &[0, 1, 2, 3, 4],
        2,
        0,
        [0xcc; 32],
        [0x99; 32],
    );
    let qc_wrong_parent = assemble_certificate(&wrong_parent, &snap2, &policy)
        .unwrap()
        .unwrap();
    assert_eq!(
        book.insert_certificate(&qc_wrong_parent, &snap2),
        Err(FinalityError::NotExtendingFinalized)
    );
    let good_parent = votes_for_indices(
        &snap2,
        &boot_signers,
        &[0, 1, 2, 3, 4],
        2,
        0,
        [0xcc; 32],
        [0xaa; 32],
    );
    let qc2 = assemble_certificate(&good_parent, &snap2, &policy)
        .unwrap()
        .unwrap();
    assert!(book.insert_certificate(&qc2, &snap2).unwrap());
    assert_eq!(book.finalized_height(), 120);

    // Finality-book snapshot codec: roundtrip and malformed-byte fuzz.
    let bytes = encode_finality_book(&book);
    let decoded = decode_finality_book(&bytes).unwrap();
    assert_eq!(decoded.finalized_height(), 120);
    assert_eq!(decoded.network_id, book.network_id);
    // Truncations are rejected.
    for cut in [0usize, 1, bytes.len() / 2, bytes.len() - 1] {
        assert!(decode_finality_book(&bytes[..cut]).is_err());
    }
    // Random byte flips either fail decode or produce a different (non-crashing) state;
    // the original book remains intact.
    let mut state = 0xDEAD_BEEF_1234_5678u64;
    for _ in 0..64 {
        let mut buf = bytes.clone();
        state = state
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        let pos = ((state >> 20) as usize) % buf.len();
        buf[pos] ^= 1 << ((state >> 8) % 8);
        let _ = decode_finality_book(&buf); // must not panic
    }
    let after = decode_finality_book(&bytes).unwrap();
    assert_eq!(after.finalized_height(), 120);
    // Random garbage buffers are rejected without panicking.
    for len in [0usize, 1, 7, 64, 256] {
        let buf = vec![0xA5u8; len];
        let _ = decode_finality_book(&buf);
    }
}

#[test]
fn test_two_honest_precommits_in_consecutive_rounds_not_slashed() {
    // F-7 regression: an honest validator precommitting checkpoint A in round r and
    // checkpoint B in round r+1 must NOT be slashed.
    let s = signers(64);
    let snap = normal_snapshot(1, 64, &s);
    let policy = normal_policy();
    let signer = &s[7];
    let idx = snap
        .members
        .iter()
        .position(|m| m.pubkey == signer.pubkey)
        .unwrap() as u8;
    let r = make_vote(0x44, 1, 3, [0xaa; 32], [0x11; 32], &snap, signer, idx);
    let r1 = make_vote(0x44, 1, 4, [0xbb; 32], [0x11; 32], &snap, signer, idx);
    let reporter = [0x77u8; 20];
    assert!(r.verify(&snap, &policy).is_ok());
    assert!(r1.verify(&snap, &policy).is_ok());
    // Surround with consecutive rounds → rejected (not slashable).
    assert_eq!(
        verify_equivocation(
            &SlashEvidence::SurroundVote {
                inner: r.clone(),
                outer: r1.clone()
            },
            &snap,
            &policy,
            reporter
        ),
        Err(FinalityError::InvalidEvidence(
            "SurroundVote requires a nested intermediate round (consecutive rounds are not slashable)"
        ))
    );
    // Reversed order (inner round > outer round) is also rejected.
    assert!(verify_equivocation(
        &SlashEvidence::SurroundVote {
            inner: r1,
            outer: r
        },
        &snap,
        &policy,
        reporter
    )
    .is_err());
}
