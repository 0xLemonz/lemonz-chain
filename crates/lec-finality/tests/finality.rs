use lec_finality::bootstrap::bootstrap_constants_ok;
use lec_finality::{
    assemble_certificate, checkpoint_eligible_for_vote, quorum_for_active, sticky_fork_choice,
    verify_certificate, verify_equivocation, BootstrapPolicy, ChainHead, EquivocationKind,
    FinalityBook, FinalityError, FinalityVote, ForkChoice, HandoffOutcome, SlashEvidence,
    StickyRejection, ValidatorCandidate, ValidatorSigner, ValidatorSnapshot, VotePhase,
    BOOTSTRAP_QUORUM,
};
use lec_primitives::constants::{B_VAL_LEM, EPOCH_BLOCKS};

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
fn quorum_43_of_64_qc_construction_and_verification() {
    let s = signers(64);
    let snap = normal_snapshot(1, 64, &s);
    assert_eq!(snap.len(), 64);
    let policy = normal_policy();
    assert_eq!(snap.quorum(&policy), 43);
    assert_eq!(quorum_for_active(64), 43);

    let cp = [0xaa; 32];
    let parent = [0x01; 32];
    let v42 = votes_for_indices(&snap, &s, &(0u8..42).collect::<Vec<_>>(), 1, 0, cp, parent);
    assert!(assemble_certificate(&v42, &snap, &policy)
        .unwrap()
        .is_none());

    let v43 = votes_for_indices(&snap, &s, &(0u8..43).collect::<Vec<_>>(), 1, 0, cp, parent);
    let qc = assemble_certificate(&v43, &snap, &policy)
        .unwrap()
        .expect("43 votes reach quorum");
    assert_eq!(qc.signer_count(), 43);
    assert_eq!(qc.signatures.len(), 43);
    assert_eq!(qc.checkpoint_height, EPOCH_BLOCKS);
    verify_certificate(&qc, &snap, &policy).expect("valid QC");

    // Tampering with bitmap / signature / aggregate must fail.
    let mut bad_bitmap = qc.clone();
    bad_bitmap.signer_bitmap &= !(1u64 << 42);
    assert!(verify_certificate(&bad_bitmap, &snap, &policy).is_err());
    let mut bad_sig = qc.clone();
    bad_sig.signatures[0].sig[0] ^= 1;
    assert!(verify_certificate(&bad_sig, &snap, &policy).is_err());
    let mut bad_agg = qc.clone();
    bad_agg.aggregate_sig[0] ^= 1;
    assert!(verify_certificate(&bad_agg, &snap, &policy).is_err());
    let mut bad_digest = qc.clone();
    bad_digest.vote_digest[0] ^= 1;
    assert!(verify_certificate(&bad_digest, &snap, &policy).is_err());

    // Wrong validator_set_root rejected at vote level.
    let mut wrong_root = v43[0].clone();
    wrong_root.validator_set_root[0] ^= 1;
    assert!(wrong_root.verify(&snap, &policy).is_err());
}

#[test]
fn trailing_depth_two_blocks() {
    assert_eq!(
        checkpoint_eligible_for_vote(60, 61),
        Err(FinalityError::TrailingDepthNotMet {
            checkpoint_height: 60,
            tip_height: 61
        })
    );
    assert!(checkpoint_eligible_for_vote(60, 62).is_ok());
    assert!(checkpoint_eligible_for_vote(0, 100).is_err());
}

#[test]
fn sticky_fork_choice_rejects_heavier_conflicting_chain() {
    let policy = BootstrapPolicy::new(signers(7).iter().map(|x| x.pubkey).collect()).unwrap();
    let mut book = FinalityBook::new(0x44, [0x11; 32], policy);
    // Inject a finalized checkpoint at height 60.
    let fin = lec_finality::FinalityCheckpoint {
        epoch: 1,
        height: 60,
        hash: [0xaa; 32],
        parent_finalized_hash: [0x11; 32],
        validator_set_root: [0x22; 32],
        certificate_digest: [0x33; 32],
    };
    book.finalized = Some(fin.clone());
    let current = ChainHead {
        hash: [0xbb; 32],
        height: 100,
        chainwork: 1_000,
        extends_finalized: true,
    };
    let heavier_conflict = ChainHead {
        hash: [0x01; 32],
        height: 140,
        chainwork: 999_999_999,
        extends_finalized: false,
    };
    assert_eq!(
        sticky_fork_choice(&current, &heavier_conflict, Some(&fin)),
        ForkChoice::RejectCandidate(StickyRejection::ConflictsWithFinality)
    );
    assert_eq!(
        book.choose_fork(&current, &heavier_conflict),
        ForkChoice::RejectCandidate(StickyRejection::ConflictsWithFinality)
    );
    let heavier_extends = ChainHead {
        hash: [0xcc; 32],
        height: 150,
        chainwork: 2_000,
        extends_finalized: true,
    };
    assert_eq!(
        sticky_fork_choice(&current, &heavier_extends, Some(&fin)),
        ForkChoice::PreferCandidate
    );
    let tie_smaller_hash = ChainHead {
        hash: [0xaa; 32],
        height: 100,
        chainwork: 1_000,
        extends_finalized: true,
    };
    assert_eq!(
        sticky_fork_choice(&current, &tie_smaller_hash, Some(&fin)),
        ForkChoice::PreferCandidate
    );
    // Reorg below finalized rejected; at finalized height accepted for check.
    assert!(matches!(
        book.check_reorg_target(59),
        Err(FinalityError::FinalizedReorg { .. })
    ));
    assert!(book.check_reorg_target(60).is_ok());
    assert!(book.check_reorg_target(61).is_ok());
    // A current head that conflicts while candidate extends finalized: finalized wins.
    let current_bad = ChainHead {
        extends_finalized: false,
        ..current
    };
    assert_eq!(
        sticky_fork_choice(&current_bad, &heavier_extends, Some(&fin)),
        ForkChoice::PreferCandidate
    );
}

#[test]
fn bootstrap_auto_sunset_and_permanent_key_rejection() {
    assert!(bootstrap_constants_ok());
    let boot_signers = signers(7);
    let boot_keys: Vec<[u8; 32]> = boot_signers.iter().map(|s| s.pubkey).collect();
    let mut policy = BootstrapPolicy::new(boot_keys.clone()).unwrap();
    assert_eq!(BOOTSTRAP_QUORUM, 5);
    assert_eq!(policy.quorum_for(0, 7), 5);
    assert_eq!(policy.quorum_for(719, 7), 5);
    assert_eq!(
        policy.reward_destination(100),
        lec_finality::ValidatorRewardDestination::Lockbox
    );
    assert_eq!(
        policy.evaluate_handoff(719, 64),
        HandoffOutcome::StillBootstrap
    );
    // Fewer than 4 bonded validators at epoch 720 => extend +120 epochs.
    assert_eq!(
        policy.evaluate_handoff(720, 3),
        HandoffOutcome::Extended { new_end_epoch: 840 }
    );
    assert!(policy.is_bootstrap_epoch(720));
    assert!(policy.is_bootstrap_epoch(839));
    assert_eq!(
        policy.reward_destination(721),
        lec_finality::ValidatorRewardDestination::Lockbox
    );
    // Handoff succeeds at 840 if >= 4 bonded validators.
    assert_eq!(policy.evaluate_handoff(840, 4), HandoffOutcome::HandedOff);
    assert!(!policy.is_bootstrap_epoch(840));
    assert_eq!(
        policy.reward_destination(840),
        lec_finality::ValidatorRewardDestination::Validators
    );
    assert_eq!(policy.quorum_for(840, 4), 3);
    for k in &boot_keys {
        assert!(!policy.bootstrap_vote_authorized(k, 840));
        assert!(!policy.bootstrap_vote_authorized(k, 900));
    }

    // Bootstrap snapshot: 5/7 quorum works, 4/7 does not.
    let policy_still = BootstrapPolicy::new(boot_keys.clone()).unwrap();
    let snap = ValidatorSnapshot::bootstrap(1, &boot_keys).unwrap();
    assert!(snap.is_bootstrap());
    assert_eq!(snap.quorum(&policy_still), 5);
    let cp = [0x42; 32];
    let parent = [0x11; 32];
    let v4 = votes_for_indices(&snap, &boot_signers, &[0, 1, 2, 3], 1, 0, cp, parent);
    assert!(assemble_certificate(&v4, &snap, &policy_still)
        .unwrap()
        .is_none());
    let v5 = votes_for_indices(&snap, &boot_signers, &[0, 1, 2, 3, 4], 1, 0, cp, parent);
    let qc = assemble_certificate(&v5, &snap, &policy_still)
        .unwrap()
        .unwrap();
    verify_certificate(&qc, &snap, &policy_still).unwrap();

    // After handoff: bootstrap keys permanently rejected (negative test).
    let mut policy_after = BootstrapPolicy::new(boot_keys.clone()).unwrap();
    assert_eq!(
        policy_after.evaluate_handoff(720, 4),
        HandoffOutcome::HandedOff
    );
    let boot_snap_after = ValidatorSnapshot::bootstrap(840, &boot_keys).unwrap();
    assert!(matches!(
        boot_snap_after.validate_against_policy(&policy_after),
        Err(FinalityError::BootstrapKeyRejected)
    ));
    let v5_after = votes_for_indices(
        &boot_snap_after,
        &boot_signers,
        &[0, 1, 2, 3, 4],
        840,
        0,
        cp,
        parent,
    );
    assert!(matches!(
        assemble_certificate(&v5_after, &boot_snap_after, &policy_after),
        Err(FinalityError::BootstrapKeyRejected)
    ));
}

#[test]
fn bootstrap_reward_routing_20pct_to_lockbox_zero_personal_reward() {
    use lec_primitives::turnstile::TurnstileState;
    let boot_keys: Vec<[u8; 32]> = signers(7).iter().map(|s| s.pubkey).collect();
    let policy = BootstrapPolicy::new(boot_keys).unwrap();
    let mut boot = TurnstileState::genesis([0u8; 32]);
    let subsidy = boot.settle_block_with_bft_lockbox(1, true).unwrap();
    assert_eq!(subsidy, 500_000_000);
    // 70% miner transparent, 20% BFT routed to Lockbox, 10% lockbox => 30% lockbox.
    assert_eq!(boot.transparent_supply, 350_000_000);
    assert_eq!(boot.lockbox_supply, 150_000_000);
    assert_eq!(boot.total_supply, 500_000_000);
    assert!(boot.invariant().is_ok());
    assert_eq!(
        policy.reward_destination(1),
        lec_finality::ValidatorRewardDestination::Lockbox
    );

    let mut normal = TurnstileState::genesis([0u8; 32]);
    normal.settle_block_with_bft_lockbox(1, false).unwrap();
    assert_eq!(normal.transparent_supply, 450_000_000);
    assert_eq!(normal.lockbox_supply, 50_000_000);
    assert!(normal.invariant().is_ok());
}

#[test]
fn double_vote_and_surround_slashing_50_50() {
    let s = signers(64);
    let snap = normal_snapshot(1, 64, &s);
    let policy = normal_policy();
    let signer = &s[7];
    let idx = snap
        .members
        .iter()
        .position(|m| m.pubkey == signer.pubkey)
        .unwrap() as u8;
    let v1 = make_vote(0x44, 1, 0, [0xaa; 32], [0x11; 32], &snap, signer, idx);
    let v2 = make_vote(0x44, 1, 0, [0xbb; 32], [0x11; 32], &snap, signer, idx);
    let reporter = [0x77u8; 20];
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
    assert_eq!(tx.reporter_share_lem, B_VAL_LEM / 2);
    assert_eq!(tx.lockbox_share_lem, B_VAL_LEM / 2);
    assert_eq!(tx.reporter_account, reporter);
    assert_eq!(tx.validator_pubkey, signer.pubkey);
    assert!(tx.verify().is_ok());

    // Same checkpoint hash is not slashable.
    let v_same = make_vote(0x44, 1, 0, [0xaa; 32], [0x11; 32], &snap, signer, idx);
    assert!(verify_equivocation(
        &SlashEvidence::DoubleVote {
            first: v1.clone(),
            second: v_same
        },
        &snap,
        &policy,
        reporter
    )
    .is_err());
    // Different validator is not slashable.
    let other = &s[8];
    let idx_other = snap
        .members
        .iter()
        .position(|m| m.pubkey == other.pubkey)
        .unwrap() as u8;
    let v_other = make_vote(0x44, 1, 0, [0xbb; 32], [0x11; 32], &snap, other, idx_other);
    assert!(verify_equivocation(
        &SlashEvidence::DoubleVote {
            first: v1.clone(),
            second: v_other
        },
        &snap,
        &policy,
        reporter
    )
    .is_err());
    // F-7: consecutive rounds are not slashable; a nested (round 0 < 1 < 2) surround is.
    let v_round_consecutive = make_vote(0x44, 1, 1, [0xcc; 32], [0x11; 32], &snap, signer, idx);
    assert!(verify_equivocation(
        &SlashEvidence::SurroundVote {
            inner: v1.clone(),
            outer: v_round_consecutive,
        },
        &snap,
        &policy,
        reporter,
    )
    .is_err());
    let v_round = make_vote(0x44, 1, 2, [0xcc; 32], [0x11; 32], &snap, signer, idx);
    let stx = verify_equivocation(
        &SlashEvidence::SurroundVote {
            inner: v1.clone(),
            outer: v_round,
        },
        &snap,
        &policy,
        reporter,
    )
    .unwrap();
    assert_eq!(stx.kind, EquivocationKind::SurroundVote);
    assert!(stx.verify().is_ok());
}

#[test]
fn finality_book_extends_conflicts_and_snapshot_roundtrip() {
    let boot_signers = signers(7);
    let boot_keys: Vec<[u8; 32]> = boot_signers.iter().map(|s| s.pubkey).collect();
    let policy = BootstrapPolicy::new(boot_keys.clone()).unwrap();
    let genesis_hash = [0x11; 32];
    let mut book = FinalityBook::new(0x44, genesis_hash, policy.clone());
    let snap1 = ValidatorSnapshot::bootstrap(1, &boot_keys).unwrap();
    let v1 = votes_for_indices(
        &snap1,
        &boot_signers,
        &[0, 1, 2, 3, 4],
        1,
        0,
        [0xaa; 32],
        genesis_hash,
    );
    let qc1 = assemble_certificate(&v1, &snap1, &policy).unwrap().unwrap();
    assert!(book.insert_certificate(&qc1, &snap1).unwrap());
    assert_eq!(book.finalized_height(), 60);
    // Duplicate certificate is idempotent (not advancing).
    assert!(!book.insert_certificate(&qc1, &snap1).unwrap());
    // Conflicting finality at same epoch rejected.
    let v1_conflict = votes_for_indices(
        &snap1,
        &boot_signers,
        &[0, 1, 2, 3, 4],
        1,
        0,
        [0xbb; 32],
        genesis_hash,
    );
    let qc1_conflict = assemble_certificate(&v1_conflict, &snap1, &policy)
        .unwrap()
        .unwrap();
    assert_eq!(
        book.insert_certificate(&qc1_conflict, &snap1),
        Err(FinalityError::ConflictingFinality)
    );
    // Epoch 2 certificate must extend finalized hash.
    let snap2 = ValidatorSnapshot::bootstrap(2, &boot_keys).unwrap();
    let v2_bad = votes_for_indices(
        &snap2,
        &boot_signers,
        &[0, 1, 2, 3, 4],
        2,
        0,
        [0xcc; 32],
        [0x99; 32],
    );
    let qc2_bad = assemble_certificate(&v2_bad, &snap2, &policy)
        .unwrap()
        .unwrap();
    assert_eq!(
        book.insert_certificate(&qc2_bad, &snap2),
        Err(FinalityError::NotExtendingFinalized)
    );
    let v2 = votes_for_indices(
        &snap2,
        &boot_signers,
        &[0, 1, 2, 3, 4],
        2,
        0,
        [0xcc; 32],
        [0xaa; 32],
    );
    let qc2 = assemble_certificate(&v2, &snap2, &policy).unwrap().unwrap();
    assert!(book.insert_certificate(&qc2, &snap2).unwrap());
    assert_eq!(book.finalized_height(), 120);

    // Snapshot roundtrip preserves policy, finalized checkpoint, certs and precommits.
    book.record_precommit(v1[0].clone(), &snap1, &policy)
        .unwrap();
    let bytes = book.snapshot_bytes();
    let decoded = FinalityBook::from_snapshot_bytes(&bytes).unwrap();
    assert_eq!(decoded, book);
}
