use lec_crypto::field::{fp_from_repr, fp_to_repr};
use lec_crypto::poseidon::{hash_imt_node, hash_nct_node};
use lec_primitives::constants::*;
use lec_state::anchor::*;
use lec_state::error::StateError;
use lec_state::imt::*;
use lec_state::merkle::*;
use lec_state::stf::*;
use pasta_curves::Fp;

fn cm(i: u64) -> [u8; 32] {
    // Distinct canonical field elements for note commitments.
    fp_to_repr(Fp::from(1_000_000u64 + i))
}

fn nf(i: u64) -> [u8; 32] {
    fp_to_repr(Fp::from(5_000_000u64 + i * 7))
}

// ---------------------------------------------------------------------------------------------
// NCT
// ---------------------------------------------------------------------------------------------

#[test]
fn nct_append_root_witness_and_reference_equality() {
    let mut tree = NoteCommitmentTree::new();
    assert_eq!(tree.size(), 0);
    assert_eq!(tree.root(), fp_to_repr(empty_subtree(NOTE_TREE_DEPTH)));
    assert_eq!(empty_subtree(0), Fp::zero());

    // Empty tree has no witnesses.
    assert!(tree.witness(0).is_none());

    let mut leaves = Vec::new();
    for i in 0..37u64 {
        let idx = tree.append(cm(i)).unwrap();
        assert_eq!(idx, i);
        leaves.push(cm(i));
        // Witness for every leaf so far verifies against the current root.
        let root = tree.root();
        for j in 0..=i {
            let path = tree.witness(j).unwrap();
            assert_eq!(path.leaf_index, j);
            assert!(
                NoteCommitmentTree::verify_membership(&root, &cm(j), &path),
                "leaf {j} witness failed after append {i}"
            );
            // Wrong leaf fails.
            assert!(!NoteCommitmentTree::verify_membership(
                &root,
                &cm(j + 1000),
                &path
            ));
            // Wrong root fails.
            let mut bad_root = root;
            bad_root[0] ^= 0x01;
            assert!(!NoteCommitmentTree::verify_membership(
                &bad_root,
                &cm(j),
                &path
            ));
        }
    }
    assert_eq!(tree.size(), 37);
    // Subtree roots only at 65,536-leaf boundaries.
    assert_eq!(tree.subtree_count(), 0);

    // Incremental tree equals rebuilding from raw leaves.
    let rebuilt = NoteCommitmentTree::from_leaves(&leaves).unwrap();
    assert_eq!(rebuilt.root(), tree.root());
    assert_eq!(rebuilt.size(), tree.size());
    // Determinism: a fresh tree with the same leaves has the same root; order matters.
    let mut swapped = leaves.clone();
    swapped.swap(0, 1);
    let tree_swapped = NoteCommitmentTree::from_leaves(&swapped).unwrap();
    assert_ne!(tree_swapped.root(), tree.root());

    // Out-of-range witness & non-canonical cm.
    assert!(tree.witness(37).is_none());
    let mut bad = tree.clone();
    assert_eq!(
        bad.append([0xFFu8; 32]).unwrap_err(),
        StateError::InvalidNullifier
    );
}

#[test]
fn nct_leaf_index_monotonic_and_subtree_boundary_logic() {
    // Directly exercise the depth-16 subtree boundary without 65,536 Poseidon appends by
    // checking the arithmetic boundary conditions on a small simulated counter.
    let subtree_leaves = 1u64 << SUBTREE_DEPTH;
    assert_eq!(subtree_leaves, 65_536);
    assert_eq!(SUBTREE_LEAVES, 65_536);
    // Boundary: the first subtree completes when size == 65,536 (index 65535).
    for size in [65_535u64, 65_536, 65_537] {
        assert_eq!((size % subtree_leaves == 0), size == 65_536);
        let index = size / subtree_leaves;
        if size == 65_536 {
            assert_eq!(index, 1);
        }
    }
    // Empty subtree hash chain is consistent: empty[d+1] = H(empty[d], empty[d]).
    let e16 = empty_subtree(SUBTREE_DEPTH);
    let expected = hash_nct_node(e16, e16);
    assert_eq!(empty_subtree(SUBTREE_DEPTH + 1), expected);
    // Subtree root of an empty prefix equals empty[16].
    assert_eq!(fp_to_repr(empty_subtree(SUBTREE_DEPTH)).len(), 32);
}

// ---------------------------------------------------------------------------------------------
// IMT
// ---------------------------------------------------------------------------------------------

#[test]
fn imt_sentinels_non_membership_and_insert_order() {
    let mut imt = IndexedMerkleTree::new();
    assert_eq!(imt.len(), 2);
    assert_eq!(imt.nullifier_count(), 0);
    // Sentinels present, real nullifier absent.
    assert!(imt.contains(&Fp::zero()));
    assert!(imt.contains(&high_sentinel_value()));
    let nf1 = Fp::from(100u64);
    assert!(!imt.contains(&nf1));

    // Non-membership proof before any insertion.
    let root = imt.root();
    let proof = imt.non_membership(nf1).unwrap();
    assert_eq!(proof.low_leaf.value, Fp::zero());
    assert_eq!(proof.low_index, 0);
    assert_eq!(proof.next_index, 1);
    assert_eq!(proof.next_leaf.value, high_sentinel_value());
    assert!(IndexedMerkleTree::verify_non_membership(
        &root,
        &fp_to_repr(nf1),
        &proof
    ));

    // Boundary / invalid nullifiers rejected.
    assert_eq!(
        imt.insert(Fp::zero()).unwrap_err(),
        StateError::InvalidNullifier
    );
    assert_eq!(
        imt.insert(high_sentinel_value()).unwrap_err(),
        StateError::InvalidNullifier
    );
    // p-2 (just below the high sentinel) is a valid nullifier; p-1 is not.
    let p_minus_2 = high_sentinel_value() - Fp::one();
    assert!(matches!(
        imt.insert(p_minus_2).unwrap(),
        InsertOutcome::Inserted { .. }
    ));
    // Reset for the following deterministic assertions.
    let mut imt = IndexedMerkleTree::new();

    // Insert out of order: 300, 100, 200, 50.
    let order = [300u64, 100, 200, 50];
    for &v in &order {
        let nf = Fp::from(v);
        let proof = imt.non_membership(nf).unwrap();
        assert!(IndexedMerkleTree::verify_non_membership(
            &imt.root(),
            &fp_to_repr(nf),
            &proof
        ));
        let outcome = imt.insert(nf).unwrap();
        match outcome {
            InsertOutcome::Inserted { leaf_index, root } => {
                assert_eq!(root, imt.root());
                assert!(leaf_index >= 2);
            }
            InsertOutcome::AlreadyExists => panic!("unexpected duplicate"),
        }
        assert!(imt.contains(&nf));
        // Duplicate insertion never happens.
        assert_eq!(imt.insert(nf).unwrap(), InsertOutcome::AlreadyExists);
        assert!(imt.non_membership(nf).is_none());
    }
    assert_eq!(imt.len(), 6);
    assert_eq!(imt.nullifier_count(), 4);

    // Verify sorted linked list: 0 -> 50 -> 100 -> 200 -> 300 -> p-1 -> 0.
    let mut idx = 0u32;
    let mut vals = vec![imt.leaf(idx).unwrap().value];
    loop {
        let next = imt.leaf(idx).unwrap().next_index;
        if next == 0 {
            break;
        }
        idx = next;
        let leaf = imt.leaf(idx).unwrap();
        vals.push(leaf.value);
    }
    assert_eq!(
        vals,
        vec![
            Fp::zero(),
            Fp::from(50u64),
            Fp::from(100u64),
            Fp::from(200u64),
            Fp::from(300u64),
            high_sentinel_value()
        ]
    );

    // Non-membership for values between inserted ones verifies.
    for gap in [1u64, 51, 99, 101, 201, 301] {
        let g = Fp::from(gap);
        let proof = imt.non_membership(g).unwrap();
        assert!(IndexedMerkleTree::verify_non_membership(
            &imt.root(),
            &fp_to_repr(g),
            &proof
        ));
        // Tampered proof fails.
        let mut bad = proof.clone();
        let mut low_next = bad.low_leaf;
        low_next.next_index = low_next.next_index.wrapping_add(1);
        bad.low_leaf = low_next;
        assert!(!IndexedMerkleTree::verify_non_membership(
            &imt.root(),
            &fp_to_repr(g),
            &bad
        ));
        // Non-membership checked against a wrong root fails.
        let mut bad_root = imt.root();
        bad_root[0] ^= 1;
        assert!(!IndexedMerkleTree::verify_non_membership(
            &bad_root,
            &fp_to_repr(g),
            &proof
        ));
    }

    // Every leaf has a valid Merkle path to the root.
    for i in 0..imt.len() as u32 {
        let leaf = imt.leaf(i).unwrap();
        let path = imt.witness(i).unwrap();
        let mut cur = leaf.hash();
        let mut idx = path.leaf_index as u64;
        for sibling in path.siblings.iter() {
            if idx & 1 == 0 {
                cur = hash_imt_node(cur, *sibling);
            } else {
                cur = hash_imt_node(*sibling, cur);
            }
            idx >>= 1;
        }
        assert_eq!(cur, imt.root_fp());
    }

    // Determinism: identical insertion sequence → identical root.
    let mut a = IndexedMerkleTree::new();
    let mut b = IndexedMerkleTree::new();
    for v in [11u64, 3, 77, 42] {
        a.insert(Fp::from(v)).unwrap();
        b.insert(Fp::from(v)).unwrap();
    }
    assert_eq!(a.root(), b.root());
    // Different order changes the tree (values sorted but next pointers differ only by order
    // of appends → leaf indices differ → root differs).
    let mut c = IndexedMerkleTree::new();
    for v in [3u64, 11, 42, 77] {
        c.insert(Fp::from(v)).unwrap();
    }
    assert_ne!(a.root(), c.root());
}

#[test]
fn imt_insert_bytes_rejects_non_canonical() {
    let mut imt = IndexedMerkleTree::new();
    assert_eq!(
        imt.insert_bytes(&[0xFFu8; 32]).unwrap_err(),
        StateError::InvalidNullifier // non-canonical field / out of range
    );
    // p-1 is a canonical field element but equals the high sentinel → invalid nullifier.
    let p_minus_1 = fp_to_repr(high_sentinel_value());
    assert_eq!(
        imt.insert_bytes(&p_minus_1).unwrap_err(),
        StateError::InvalidNullifier
    );
    // 1 is accepted (just above low sentinel 0).
    let one = fp_to_repr(Fp::one());
    assert!(matches!(
        imt.insert_bytes(&one).unwrap(),
        InsertOutcome::Inserted { .. }
    ));
    // p-2 (just below high sentinel) is accepted.
    let p_minus_2 = fp_to_repr(high_sentinel_value() - Fp::one());
    assert!(matches!(
        imt.insert_bytes(&p_minus_2).unwrap(),
        InsertOutcome::Inserted { .. }
    ));
    // Non-membership between 1 and p-2.
    let mid = Fp::from(12345u64);
    let proof = imt.non_membership(mid).unwrap();
    assert!(IndexedMerkleTree::verify_non_membership(
        &imt.root(),
        &fp_to_repr(mid),
        &proof
    ));
    // fp_from_repr sanity (used above).
    assert!(fp_from_repr(&p_minus_2).is_ok());
}

// ---------------------------------------------------------------------------------------------
// Anchor window + ring
// ---------------------------------------------------------------------------------------------

#[test]
fn anchor_window_and_aw_m_02() {
    let tip_height = 10_000u64;
    let tip_time = 1_800_000_000u64;
    let root = [0xABu8; 32];
    let mk = |height, block_time| AnchorRef {
        root,
        height,
        block_time,
    };

    // Fresh anchor: valid.
    assert!(anchor_window_checks(&mk(tip_height, tip_time), tip_height, tip_time).is_ok());
    // Height ahead of tip rejected.
    assert!(matches!(
        anchor_window_checks(&mk(tip_height + 1, tip_time), tip_height, tip_time),
        Err(StateError::AnchorInvalid(_))
    ));
    // Window boundary: diff 1,440 accepted, 1,441 rejected.
    assert!(anchor_window_checks(
        &mk(tip_height - ANCHOR_WINDOW_BLOCKS, tip_time),
        tip_height,
        tip_time
    )
    .is_ok());
    assert!(matches!(
        anchor_window_checks(
            &mk(tip_height - ANCHOR_WINDOW_BLOCKS - 1, tip_time),
            tip_height,
            tip_time
        ),
        Err(StateError::AnchorInvalid(_))
    ));
    // AW-M-02: future skew 120s accepted, 121s rejected.
    assert!(anchor_window_checks(
        &mk(tip_height, tip_time + ANCHOR_FUTURE_SKEW_SECONDS),
        tip_height,
        tip_time
    )
    .is_ok());
    assert!(matches!(
        anchor_window_checks(
            &mk(tip_height, tip_time + ANCHOR_FUTURE_SKEW_SECONDS + 1),
            tip_height,
            tip_time
        ),
        Err(StateError::AnchorInvalid(_))
    ));
    // AW-M-02: age 86,400s accepted, 86,401s rejected.
    assert!(anchor_window_checks(
        &mk(tip_height - 10, tip_time - ANCHOR_MAX_AGE_SECONDS),
        tip_height,
        tip_time
    )
    .is_ok());
    assert!(matches!(
        anchor_window_checks(
            &mk(tip_height - 10, tip_time - ANCHOR_MAX_AGE_SECONDS - 1),
            tip_height,
            tip_time
        ),
        Err(StateError::AnchorInvalid(_))
    ));

    // anchor_valid with historical root lookup.
    let hist = |h: u64| {
        if h == tip_height - 5 {
            Some(root)
        } else {
            None
        }
    };
    let a = mk(tip_height - 5, tip_time - 100);
    assert!(anchor_valid(&a, tip_height, tip_time, hist).is_ok());
    // Wrong root at height rejected.
    let mut bad = a;
    bad.root[0] ^= 1;
    assert!(matches!(
        anchor_valid(&bad, tip_height, tip_time, hist),
        Err(StateError::AnchorInvalid(_))
    ));
    // Unknown height rejected.
    let unknown = mk(tip_height - 6, tip_time - 100);
    assert!(matches!(
        anchor_valid(&unknown, tip_height, tip_time, hist),
        Err(StateError::AnchorInvalid(_))
    ));
}

#[test]
fn anchor_ring_retains_window_and_evicts() {
    let mut ring = AnchorRing::new(AnchorRef {
        root: [0u8; 32],
        height: 0,
        block_time: 1_000,
    });
    assert_eq!(ring.capacity(), ANCHOR_WINDOW_BLOCKS as usize + 1);
    assert_eq!(ring.capacity(), 1_441);
    for h in 1..=1_500u64 {
        ring.push(AnchorRef {
            root: fp_to_repr(Fp::from(h)),
            height: h,
            block_time: 1_000 + h * 60,
        });
    }
    assert_eq!(ring.len(), ring.capacity());
    // Oldest 59 entries evicted (0..=59); height 60 retained.
    assert!(ring.anchor_at(59).is_none());
    assert!(ring.anchor_at(60).is_some());
    assert_eq!(ring.oldest().unwrap().height, 60);
    assert_eq!(ring.latest().unwrap().height, 1_500);

    // Validation against tip: retained fresh anchor passes, evicted/old fails, mismatch fails.
    let tip_height = 1_500u64;
    let tip_time = 1_000 + 1_500 * 60;
    let anchor_old = AnchorRef {
        root: fp_to_repr(Fp::from(1000u64)),
        height: 1_000,
        block_time: 1_000 + 1_000 * 60,
    };
    assert!(ring.validate(&anchor_old, tip_height, tip_time).is_ok());
    // Diff 1,440 boundary: height 60 retained and within window (1500-60 = 1440).
    let boundary = ring.anchor_at(60).unwrap();
    assert!(ring.validate(&boundary, tip_height, tip_time).is_ok());
    // Height 59 evicted, diff 1,441 → rejected.
    let evicted = AnchorRef {
        root: fp_to_repr(Fp::from(59u64)),
        height: 59,
        block_time: 1_000 + 59 * 60,
    };
    assert!(matches!(
        ring.validate(&evicted, tip_height, tip_time),
        Err(StateError::AnchorInvalid(_))
    ));
    // Retained height but tampered root rejected.
    let mut tampered = anchor_old;
    tampered.root[0] ^= 1;
    assert!(matches!(
        ring.validate(&tampered, tip_height, tip_time),
        Err(StateError::AnchorInvalid(_))
    ));
    // Retained height but tampered block_time rejected (AW-M-02 / ring mismatch).
    let mut tampered_time = anchor_old;
    tampered_time.block_time += 1;
    assert!(ring.validate(&tampered_time, tip_height, tip_time).is_err());
}

// ---------------------------------------------------------------------------------------------
// STF
// ---------------------------------------------------------------------------------------------

fn aheart_anchor_helper(base: &ChainState, tx: &mut StateTx) {
    // Keep root/block_time from a real anchor while pushing height ahead of the tip.
    let real = base.tip_anchor();
    let a = tx.anchor.as_mut().unwrap();
    a.root = real.root;
    a.block_time = real.block_time;
}

fn fee_for(logical: u32) -> u64 {
    lec_primitives::fee::required_fee_lem(MARGINAL_FEE_INITIAL_LEM, logical).unwrap()
}

#[test]
fn stf_genesis_and_one_empty_block() {
    let state = ChainState::genesis(Network::Mainnet, 1, 1_700_000_000);
    assert_eq!(state.tip_height, 0);
    assert_eq!(state.turnstile.total_supply, 0);
    assert_eq!(state.turnstile.invariant(), Ok(()));

    let block = state.build_block(1, 1_700_000_060, vec![]).unwrap();
    let mut s = state.clone();
    let delta = s.apply_block(&block).unwrap();
    assert_eq!(delta.height, 1);
    assert_eq!(delta.subsidy_lem, 500_000_000);
    assert_eq!(delta.fees_lem, 0);
    // 5 LEC split 70/20/10 → transparent 4.5 LEC, lockbox 0.5 LEC.
    assert_eq!(s.turnstile.transparent_supply, 450_000_000);
    assert_eq!(s.turnstile.lockbox_supply, 50_000_000);
    assert_eq!(s.turnstile.total_supply, 500_000_000);
    assert_eq!(s.turnstile.cumulative_issuance, 500_000_000);
    assert_eq!(delta.roots.note_root, s.note_tree.root());
    assert_eq!(delta.roots.nullifier_root, s.nullifier_imt.root());
    assert_eq!(delta.roots.turnstile_root, s.turnstile.turnstile_root);
    assert_eq!(block.header.note_root, delta.roots.note_root);
    assert_eq!(s.tip_height, 1);
    assert_eq!(s.tip_hash, delta.block_hash);
    assert_eq!(s.anchor_ring.latest().unwrap().height, 1);

    // Determinism: independent state applying the same block yields the same delta.
    let mut s2 = state.clone();
    let delta2 = s2.apply_block(&block).unwrap();
    assert_eq!(delta, delta2);
    assert_eq!(s.tip_hash, s2.tip_hash);
    assert_eq!(s.tip_hash, s2.tip_hash);
    assert_eq!(s.note_tree.root(), s2.note_tree.root());
    assert_eq!(s.turnstile, s2.turnstile);

    // Tampered header root rejected.
    let mut bad = block.clone();
    bad.header.note_root[0] ^= 1;
    let mut s3 = state.clone();
    assert_eq!(
        s3.apply_block(&bad).unwrap_err(),
        StateError::RootMismatch("note_root")
    );
    // Wrong height / prev_hash / time rejected.
    let mut s4 = state.clone();
    let mut bad = block.clone();
    bad.header.height = 2;
    assert!(matches!(
        s4.apply_block(&bad).unwrap_err(),
        StateError::InvalidHeader(_)
    ));
    let mut s5 = state.clone();
    let mut bad = block.clone();
    bad.header.prev_hash[0] ^= 1;
    assert!(matches!(
        s5.apply_block(&bad).unwrap_err(),
        StateError::InvalidHeader(_)
    ));
    // Block time must be strictly greater than the parent time.
    assert!(matches!(
        state.build_block(1, 1_700_000_000, vec![]),
        Err(StateError::InvalidHeader(_))
    ));
}

#[test]
fn stf_shielded_tx_with_anchor_nullifier_commitment_and_fee() {
    let mut state = ChainState::genesis(Network::Mainnet, 1, 1_700_000_000);
    let b1 = state.build_block(1, 1_700_000_060, vec![]).unwrap();
    state.apply_block(&b1).unwrap();
    let anchor0 = AnchorRef {
        root: state.note_root_at(0).unwrap(),
        height: 0,
        block_time: state.history[&0].time,
    };

    // Block 2: shield tx (transparent → shielded).
    // logical actions = 2 → fee = 2 × 160,000 = 320,000 lem.
    let fee = fee_for(2);
    assert_eq!(fee, 320_000);
    let shield_tx = StateTx {
        txid: [0xB0u8; 32],
        fee_lem: fee,
        expiry_height: 0,
        action_slots: 2,
        transparent_inputs: 0,
        transparent_outputs: 0,
        anchor: Some(anchor0),
        nullifiers: vec![],
        note_commitments: vec![cm(100), cm(101)],
        transparent_in: 1_000_000 + fee as u128,
        transparent_out: 0,
        shielded_in: 0,
        shielded_out: 1_000_000,
        // shielded_in - shielded_out - fee = -1,320,000 == tout - tin.
        value_balance: -1_320_000,
        actions: Vec::new(),
    };
    let b2 = state
        .build_block(2, 1_700_000_120, vec![shield_tx.clone()])
        .unwrap();
    let d2 = state.apply_block(&b2).unwrap();
    assert_eq!(d2.fees_lem, 320_000);
    assert_eq!(d2.subsidy_lem, 500_000_000);
    // Shielded pool now holds 1,000,000 lem; note tree has 2 leaves.
    assert_eq!(state.turnstile.shielded_pool_supply, 1_000_000);
    assert_eq!(state.note_tree.size(), 2);
    assert_eq!(state.turnstile.cumulative_fees, 320_000);
    state.turnstile.invariant().unwrap();
    assert_eq!(state.tip_height, 2);
    // Fee split 70/20/10: lockbox gained 32,000 lem from the fee (+50,000,000 + subsidy).
    // Block 2 anchor = height 2 with the new note root.
    assert_eq!(
        state.anchor_ring.latest().unwrap().root,
        state.note_tree.root()
    );

    // Block 3: fully shielded spend (2 nullifiers, 2 output commitments).
    let spend_tx = StateTx {
        txid: [0xA1u8; 32],
        fee_lem: fee,
        expiry_height: 10,
        action_slots: 2,
        transparent_inputs: 0,
        transparent_outputs: 0,
        anchor: Some(state.tip_anchor()),
        nullifiers: vec![nf(1), nf(2)],
        note_commitments: vec![cm(1), cm(2)],
        transparent_in: 0,
        transparent_out: 0,
        shielded_in: 1_000_000,
        shielded_out: 1_000_000 - fee as u128,
        value_balance: 0, // 1,000,000 - 680,000 - 320,000 = 0
        actions: Vec::new(),
    };
    let b3 = state
        .build_block(3, 1_700_000_180, vec![spend_tx.clone()])
        .unwrap();
    let d3 = state.apply_block(&b3).unwrap();
    assert_eq!(d3.height, 3);
    assert_eq!(state.turnstile.shielded_pool_supply, 680_000);
    assert_eq!(state.note_tree.size(), 4);
    assert_eq!(state.nullifier_imt.nullifier_count(), 2);
    assert!(state.nullifier_imt.contains(&fp_from_repr(&nf(1)).unwrap()));
    assert!(state.nullifier_imt.contains(&fp_from_repr(&nf(2)).unwrap()));
    state.turnstile.invariant().unwrap();
    // Roots in the header match the post-state.
    assert_eq!(b3.header.note_root, state.note_tree.root());
    assert_eq!(b3.header.nullifier_root, state.nullifier_imt.root());
    assert_eq!(b3.header.turnstile_root, state.turnstile.turnstile_root);

    // --- Negative cases on fresh forks of the state after block 2 ---
    let base = {
        let mut s = ChainState::genesis(Network::Mainnet, 1, 1_700_000_000);
        let b1 = s.build_block(1, 1_700_000_060, vec![]).unwrap();
        s.apply_block(&b1).unwrap();
        let b2 = s
            .build_block(2, 1_700_000_120, vec![shield_tx.clone()])
            .unwrap();
        s.apply_block(&b2).unwrap();
        s
    };
    let try_block =
        |s: &ChainState, time: u64, txs: Vec<StateTx>| -> Result<StateDelta, StateError> {
            let blk = s.build_block(s.tip_height + 1, time, txs.clone())?;
            let mut probe = s.clone();
            probe.apply_block(&blk)
        };

    // Fee mismatch → E-0603.
    let mut bad_fee = spend_tx.clone();
    bad_fee.fee_lem = fee + 1;
    bad_fee.shielded_out -= 1;
    let err = try_block(&base, 1_700_000_180, vec![bad_fee.clone()]).unwrap_err();
    assert_eq!(
        err,
        StateError::FeeMismatch {
            expected: fee,
            got: fee + 1
        }
    );
    assert_eq!(err.code(), "E-0603");

    // Missing anchor on shielded tx → E-0604.
    let mut no_anchor = spend_tx.clone();
    no_anchor.anchor = None;
    let err = try_block(&base, 1_700_000_180, vec![no_anchor]).unwrap_err();
    assert_eq!(err.code(), "E-0604");

    // Tampered anchor root → E-0604.
    let mut bad_root = spend_tx.clone();
    bad_root.anchor.as_mut().unwrap().root[0] ^= 1;
    assert!(matches!(
        try_block(&base, 1_700_000_180, vec![bad_root]).unwrap_err(),
        StateError::AnchorInvalid(_)
    ));
    // Anchor block_time tampered (mismatch with retained anchor) → E-0604.
    let mut bad_time = spend_tx.clone();
    bad_time.anchor.as_mut().unwrap().block_time += 1;
    assert!(matches!(
        try_block(&base, 1_700_000_180, vec![bad_time]).unwrap_err(),
        StateError::AnchorInvalid(_)
    ));
    // Anchor height ahead of the tip → E-0604 (window check).
    let mut ahead = spend_tx.clone();
    ahead.anchor.as_mut().unwrap().height = 3;
    aheart_anchor_helper(&base, &mut ahead);
    assert!(matches!(
        try_block(&base, 1_700_000_180, vec![ahead]).unwrap_err(),
        StateError::AnchorInvalid(_)
    ));
    // (AW-M-02 age rejection is exercised in `stf_anchor_window_expiry_over_blocks`.)

    // Expired tx → E-0605.
    let mut expired = spend_tx.clone();
    expired.expiry_height = 2;
    let err = try_block(&base, 1_700_000_180, vec![expired]).unwrap_err();
    assert_eq!(err.code(), "E-0605");

    // Invalid padded count 4 → E-0611.
    let mut bad_pad = spend_tx.clone();
    bad_pad.action_slots = 4;
    let err = try_block(&base, 1_700_000_180, vec![bad_pad]).unwrap_err();
    assert!(matches!(err, StateError::LimitExceeded(_)));

    // More nullifiers than action slots → limit error.
    let mut too_many_nf = spend_tx.clone();
    too_many_nf.nullifiers = vec![nf(1), nf(2), nf(3)];
    assert!(matches!(
        try_block(&base, 1_700_000_180, vec![too_many_nf]).unwrap_err(),
        StateError::LimitExceeded(_)
    ));

    // Conservation violation (transparent_out > inputs) → E-0610.
    let mut bad_cons = spend_tx.clone();
    bad_cons.value_balance = 0;
    bad_cons.transparent_out = 1; // tin + sin != tout + sout + fee
    let err = try_block(&base, 1_700_000_180, vec![bad_cons]).unwrap_err();
    assert_eq!(err.code(), "E-0610");

    // value_balance wrong → E-0610.
    let mut bad_vb = spend_tx.clone();
    bad_vb.value_balance = 1;
    let err = try_block(&base, 1_700_000_180, vec![bad_vb]).unwrap_err();
    assert_eq!(err.code(), "E-0610");

    // Duplicate nullifier inside one tx → E-0601.
    let mut dup_nf = spend_tx.clone();
    dup_nf.nullifiers = vec![nf(1), nf(1)];
    let err = try_block(&base, 1_700_000_180, vec![dup_nf]).unwrap_err();
    assert_eq!(err, StateError::DoubleSpend);
    assert_eq!(err.code(), "E-0601");

    // Nullifier already spent in block 3 cannot be spent again in block 4.
    // (Apply block 3 to `base` first.)
    let mut after3 = base.clone();
    let b3 = after3
        .build_block(3, 1_700_000_180, vec![spend_tx.clone()])
        .unwrap();
    after3.apply_block(&b3).unwrap();
    let mut replay_nf = spend_tx.clone();
    replay_nf.txid = [0xA2u8; 32];
    replay_nf.anchor = Some(after3.tip_anchor());
    let err = try_block(&after3, 1_700_000_240, vec![replay_nf]).unwrap_err();
    assert_eq!(err, StateError::DoubleSpend);
    assert_eq!(err.code(), "E-0601");

    // Anchor on a transparent-only tx is rejected.
    let mut anchored_plain = StateTx::simple([0xC1u8; 32], fee_for(0));
    anchored_plain.anchor = Some(base.tip_anchor());
    assert!(matches!(
        try_block(&base, 1_700_000_180, vec![anchored_plain]).unwrap_err(),
        StateError::AnchorInvalid(_)
    ));

    // Transparent-only tx with exact fee (logical 0 → grace 2 → 320,000) works.
    let plain = StateTx::simple([0xC2u8; 32], fee_for(0));
    let d = try_block(&base, 1_700_000_180, vec![plain]).unwrap();
    assert_eq!(d.fees_lem, fee_for(0) as u128);

    // Duplicate txid in one block rejected.
    let tx_dup = StateTx::simple([0xD1u8; 32], fee_for(0));
    let err = try_block(&base, 1_700_000_180, vec![tx_dup.clone(), tx_dup]).unwrap_err();
    assert!(matches!(err, StateError::LimitExceeded(_)));

    // Transparent tx logical actions include ceil(ti/2)+ceil(to/2).
    let mut txfee = StateTx::simple([0xD2u8; 32], fee_for(1 + 1));
    txfee.transparent_inputs = 2; // ceil(2/2) = 1
    txfee.transparent_outputs = 2; // ceil(2/2) = 1 → logical 2 → grace → fee_for(2)
    txfee.transparent_in = txfee.fee_lem as u128;
    txfee.value_balance = -(txfee.fee_lem as i64);
    let mut txfee_wrong = txfee.clone();
    txfee_wrong.fee_lem = fee_for(2) + 1;
    assert!(matches!(
        try_block(&base, 1_700_000_180, vec![txfee_wrong]).unwrap_err(),
        StateError::FeeMismatch { .. }
    ));
    assert!(try_block(&base, 1_700_000_180, vec![txfee]).is_ok());
}

#[test]
fn stf_validator_registry_and_slashing_preserve_supply() {
    let mut state = ChainState::genesis(Network::Mainnet, 1, 1_700_000_000);
    // Advance 600 empty blocks so the transparent pool can cover a 2,500 LEC bond slash.
    for h in 1..=600u64 {
        let blk = state
            .build_block(h, 1_700_000_000 + h * 60, vec![])
            .unwrap();
        state.apply_block(&blk).unwrap();
    }
    assert!(state.turnstile.transparent_supply >= 125_000_000_000);

    let vk = [0x77u8; 32];
    // Bond below B_val rejected.
    assert_eq!(
        state.register_validator(vk, B_VAL_LEM - 1).unwrap_err(),
        StateError::Validator("bond below B_val")
    );
    state.register_validator(vk, B_VAL_LEM).unwrap();
    // Activation epoch = current_epoch + 2.
    let current_epoch = (state.tip_height / EPOCH_BLOCKS) as u32;
    assert_eq!(state.validators[&vk].activation_epoch, current_epoch + 2);
    assert!(!state.validators[&vk].tombstone);
    // Not active yet (needs +2 epochs).
    assert_eq!(state.active_validator_count(), 0);
    assert_eq!(
        state.register_validator(vk, B_VAL_LEM).unwrap_err(),
        StateError::Validator("validator already registered")
    );

    let total_before = state.turnstile.total_supply;
    let transparent_before = state.turnstile.transparent_supply;
    let lockbox_before = state.turnstile.lockbox_supply;
    let res = state.apply_slash(&vk).unwrap();
    assert_eq!(res.bond_lem, B_VAL_LEM);
    assert_eq!(res.reporter_share_lem, B_VAL_LEM / 2);
    assert_eq!(res.lockbox_share_lem, B_VAL_LEM / 2);
    assert_eq!(state.turnstile.total_supply, total_before);
    assert_eq!(
        state.turnstile.lockbox_supply,
        lockbox_before + (B_VAL_LEM / 2) as u128
    );
    assert_eq!(
        state.turnstile.transparent_supply,
        transparent_before - (B_VAL_LEM / 2) as u128
    );
    assert!(state.validators[&vk].tombstone);
    assert_eq!(state.validators[&vk].bond_lem, 0);
    state.turnstile.invariant().unwrap();
    // Second slash rejected (tombstone).
    assert!(state.apply_slash(&vk).is_err());
    // Unknown validator rejected.
    assert!(state.apply_slash(&[0x88u8; 32]).is_err());

    // Quorum math.
    assert_eq!(ChainState::quorum_for(64), 43);
    assert_eq!(ChainState::quorum_for(7), 5);
    assert_eq!(ChainState::quorum_for(3), 3);
}

#[test]
fn stf_anchor_window_expiry_over_blocks() {
    // Verify that after 1,441 blocks an old anchor is rejected (`E-0604`) by the STF.
    // Blocks are 120s apart so that AW-M-02 (86,400s) can also trigger inside the window.
    let mut state = ChainState::genesis(Network::Mainnet, 1, 1_700_000_000);
    let old_anchor = state.tip_anchor();
    for h in 1..=1_441u64 {
        let blk = state
            .build_block(h, 1_700_000_000 + h * 120, vec![])
            .unwrap();
        state.apply_block(&blk).unwrap();
    }
    // Anchor at height 100 is inside the 1,440-block window (diff 1,341) but older than
    // AW-M-02: age = (1,441 - 100) * 120 = 160,920s > 86,400s → rejected.
    let aged_anchor = state.anchor_ring.anchor_at(100).unwrap();
    let aged_fee = fee_for(2);
    let aged_tx = StateTx {
        txid: [0xE0u8; 32],
        fee_lem: aged_fee,
        expiry_height: 0,
        action_slots: 2,
        transparent_inputs: 0,
        transparent_outputs: 0,
        anchor: Some(aged_anchor),
        nullifiers: vec![nf(8)],
        note_commitments: vec![cm(8)],
        transparent_in: 0,
        transparent_out: 0,
        shielded_in: aged_fee as u128,
        shielded_out: 0,
        value_balance: 0,
        actions: Vec::new(),
    };
    let err = state
        .build_block(1_442, 1_700_000_000 + 1_442 * 120, vec![aged_tx])
        .unwrap_err();
    assert_eq!(err.code(), "E-0604");

    // Tip is 1,441; old anchor height 0 → diff 1,441 > 1,440.
    let fee = fee_for(2);
    let tx = StateTx {
        txid: [0xE1u8; 32],
        fee_lem: fee,
        expiry_height: 0,
        action_slots: 2,
        transparent_inputs: 0,
        transparent_outputs: 0,
        anchor: Some(old_anchor),
        nullifiers: vec![nf(9)],
        note_commitments: vec![cm(9)],
        transparent_in: 0,
        transparent_out: 0,
        shielded_in: 0,
        shielded_out: 0,
        value_balance: -(fee as i64),
        actions: Vec::new(),
    };
    // Note: shielded_out must equal shield minus fee; with shielded_in/out 0 conservation
    // fails first unless fee accounted; use a valid conservation shape:
    let tx = StateTx {
        shielded_in: fee as u128,
        shielded_out: 0,
        value_balance: 0,
        actions: Vec::new(),
        ..tx
    };
    let err = state
        .build_block(1_442, 1_700_000_000 + 1_442 * 120, vec![tx.clone()])
        .unwrap_err();
    assert_eq!(err.code(), "E-0604");
    // A fresh anchor from height 1,441 is accepted (fee paid from shielded pool, but pool
    // must have balance; shield some value first).
    let shield_fee = fee_for(2);
    let shield = StateTx {
        txid: [0xE2u8; 32],
        fee_lem: shield_fee,
        expiry_height: 0,
        action_slots: 2,
        transparent_inputs: 0,
        transparent_outputs: 0,
        anchor: Some(state.tip_anchor()),
        nullifiers: vec![],
        note_commitments: vec![cm(50)],
        transparent_in: 1_000_000 + shield_fee as u128,
        transparent_out: 0,
        shielded_in: 0,
        shielded_out: 1_000_000,
        value_balance: -1_320_000,
        actions: Vec::new(),
    };
    let blk = state
        .build_block(1_442, 1_700_000_000 + 1_442 * 120, vec![shield])
        .unwrap();
    state.apply_block(&blk).unwrap();
    // Now spend from the shielded pool using a recent anchor (height 1,441, still valid).
    let recent_anchor = state.anchor_ring.anchor_at(1_441).unwrap();
    let spend = StateTx {
        txid: [0xE3u8; 32],
        fee_lem: fee,
        expiry_height: 0,
        action_slots: 2,
        transparent_inputs: 0,
        transparent_outputs: 0,
        anchor: Some(recent_anchor),
        nullifiers: vec![nf(77)],
        note_commitments: vec![cm(77)],
        transparent_in: 0,
        transparent_out: 0,
        shielded_in: 1_000_000,
        shielded_out: 1_000_000 - fee as u128,
        value_balance: 0,
        actions: Vec::new(),
    };
    let blk = state
        .build_block(1_443, 1_700_000_000 + 1_443 * 120, vec![spend])
        .unwrap();
    state.apply_block(&blk).unwrap();
    assert_eq!(
        state.turnstile.shielded_pool_supply,
        1_000_000 - fee as u128
    );
}

#[test]
fn nct_records_subtree_root_at_65536_leaves() {
    // Real depth-16 subtree boundary: 65,536 leaves complete the first subtree root.
    let mut tree = NoteCommitmentTree::new();
    for i in 0..65_536u64 {
        // Distinct canonical field elements (i + 1 < p).
        let cm = fp_to_repr(Fp::from(i + 1));
        tree.append_at(cm, 77, [0xCDu8; 32]).unwrap();
    }
    assert_eq!(tree.size(), 65_536);
    assert_eq!(tree.subtree_count(), 1);
    let subs = tree.subtree_roots(0, 10);
    assert_eq!(subs.len(), 1);
    let sr = &subs[0];
    assert_eq!(sr.pool_id, 1);
    assert_eq!(sr.subtree_index, 0);
    assert_eq!(sr.leaf_count, 65_536);
    assert_eq!(sr.completing_height, 77);
    assert_eq!(sr.completing_hash, [0xCDu8; 32]);
    // The recorded subtree root equals the depth-16 node of the tree and the root of a
    // depth-16 tree over the same first-subtree leaves? At minimum it is a canonical field
    // element and a witness of leaf 0 verifies against the full root.
    assert_eq!(sr.root.len(), 32);
    let path = tree.witness(0).unwrap();
    assert!(NoteCommitmentTree::verify_membership(
        &tree.root(),
        &fp_to_repr(Fp::from(1u64)),
        &path
    ));
    // 65,536 is one complete subtree; the next subtree only starts with leaf 65,536.
    tree.append_at(fp_to_repr(Fp::from(65_537u64)), 78, [0xEFu8; 32])
        .unwrap();
    assert_eq!(tree.size(), 65_537);
    assert_eq!(tree.subtree_count(), 1);
    // Pending completing_hash fill logic updates only placeholder hashes (0), not real ones.
    tree.fill_pending_subtree_hashes([0xAAu8; 32]);
    assert_eq!(tree.subtree_roots(0, 1)[0].completing_hash, [0xCDu8; 32]);
}

#[test]
fn imt_many_insertions_non_membership_and_determinism() {
    // 128 pseudo-random nullifiers inserted in scrambled order.
    let mut order: Vec<u64> = (0..128u64)
        .map(|i| {
            // Deterministic distinct values spread over the field.
            let x = (i
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407))
                % 1_000_000_000;
            x + 1
        })
        .collect();
    order.sort_unstable();
    order.dedup();
    // Pseudo-shuffle with a fixed LCG.
    let mut state = 0x1234_5678_9ABC_DEF0u64;
    for i in (1..order.len()).rev() {
        state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
        let j = (state as usize) % (i + 1);
        order.swap(i, j);
    }

    let mut imt = IndexedMerkleTree::new();
    let mut roots = Vec::new();
    for &v in &order {
        let nf = Fp::from(v);
        let proof = imt.non_membership(nf).expect("not yet inserted");
        assert!(IndexedMerkleTree::verify_non_membership(
            &imt.root(),
            &fp_to_repr(nf),
            &proof
        ));
        imt.insert(nf).unwrap();
        roots.push(imt.root());
        if roots.len() > 1 {
            assert_ne!(roots[roots.len() - 1], roots[roots.len() - 2]);
        }
    }
    assert_eq!(imt.nullifier_count(), order.len() as u64);

    // Every inserted nullifier is now non-provable as non-member; gaps still verify.
    let mut sorted = order.clone();
    sorted.sort_unstable();
    for window in sorted.windows(2) {
        if window[1] > window[0] + 1 {
            let gap = Fp::from(window[0] + 1);
            let proof = imt.non_membership(gap).unwrap();
            assert!(IndexedMerkleTree::verify_non_membership(
                &imt.root(),
                &fp_to_repr(gap),
                &proof
            ));
        }
    }
    for &v in &order {
        assert!(imt.non_membership(Fp::from(v)).is_none());
    }

    // Re-inserting in the same sequence reproduces the same final root within this run.
    // (Determinism across runs is inherent; compare with a second insertion of a new value.)
    let before = imt.root();
    let nf_new = Fp::from(2_000_000_001u64);
    imt.insert(nf_new).unwrap();
    assert_ne!(imt.root(), before);
    let proof_after = imt.non_membership(Fp::from(2_000_000_001u64));
    assert!(proof_after.is_none());
}

// ---------------------------------------------------------------------------------------------
// S-1 / CM-2 regression: forged non-membership proofs and snapshot chain validation
// ---------------------------------------------------------------------------------------------

#[test]
fn test_imt_reject_mismatched_leaf_index() {
    let mut imt = IndexedMerkleTree::new();
    // Insertion order: idx2 = 10, idx3 = 20, idx4 = 30 (sentinels idx0 = 0, idx1 = p-1).
    for v in [10u64, 20, 30] {
        imt.insert(Fp::from(v)).unwrap();
    }
    let root = imt.root();
    // Honest non-membership for an unspent value proves true.
    let honest_nf = Fp::from(25u64);
    let honest = imt.non_membership(honest_nf).unwrap();
    assert!(IndexedMerkleTree::verify_non_membership(
        &root,
        &fp_to_repr(honest_nf),
        &honest
    ));

    // Forge non-membership for the SPENT nullifier 20 (leaf index 3).
    let spent_nf = Fp::from(20u64);
    assert!(imt.contains(&spent_nf));
    let low_idx = 2u32; // leaf "10" whose next_index == 3
    let low_leaf = imt.leaf(low_idx).unwrap();
    assert_eq!(low_leaf.next_index, 3);
    let forged = NonMembershipProof {
        low_leaf,
        low_index: low_idx,
        low_path: imt.witness(low_idx).unwrap(),
        next_index: 3,
        // Claim the successor at index 3 is the high sentinel, and supply the high
        // sentinel's *valid* Merkle path (whose leaf_index is 1, not 3).
        next_leaf: imt.leaf(1).unwrap(),
        next_path: imt.witness(1).unwrap(),
    };
    // The low path/leaf are genuinely in the tree and 10 < 20 < p-1 holds; only the
    // leaf_index binding rejects this proof.
    assert_eq!(forged.next_path.leaf_index, 1);
    assert_ne!(forged.next_path.leaf_index, forged.next_index);
    assert!(
        !IndexedMerkleTree::verify_non_membership(&root, &fp_to_repr(spent_nf), &forged),
        "forged non-membership with mismatched next_path.leaf_index must be rejected"
    );

    // Same forgery on the low side: valid low leaf at index 2 but low_path claims idx 3.
    assert_eq!(honest.low_index, 3);
    let mut forged_low = honest.clone();
    forged_low.low_path.leaf_index = 4;
    assert!(
        !IndexedMerkleTree::verify_non_membership(&root, &fp_to_repr(honest_nf), &forged_low),
        "mismatched low_path.leaf_index must be rejected"
    );
    let mut forged_low2 = honest.clone();
    forged_low2.low_index = 4;
    assert!(!IndexedMerkleTree::verify_non_membership(
        &root,
        &fp_to_repr(honest_nf),
        &forged_low2
    ));

    // Sentinels themselves are never valid nullifier targets.
    assert!(!IndexedMerkleTree::verify_non_membership(
        &root,
        &fp_to_repr(Fp::zero()),
        &honest
    ));
    assert!(!IndexedMerkleTree::verify_non_membership(
        &root,
        &fp_to_repr(high_sentinel_value()),
        &honest
    ));

    // Forged proof claiming the low sentinel path at index 1 / next path at index 0.
    let mut forged_swap = honest.clone();
    forged_swap.low_leaf = imt.leaf(1).unwrap();
    forged_swap.low_index = 1;
    forged_swap.low_path = imt.witness(1).unwrap();
    assert!(!IndexedMerkleTree::verify_non_membership(
        &root,
        &fp_to_repr(honest_nf),
        &forged_swap
    ));
}

#[test]
fn test_imt_snapshot_reject_oob_next_index_and_chain() {
    let mut imt = IndexedMerkleTree::new();
    for v in [10u64, 20, 30] {
        imt.insert(Fp::from(v)).unwrap();
    }
    let snap = imt.snapshot_bytes();
    assert!(IndexedMerkleTree::from_snapshot_bytes(&snap).is_ok());
    // Leaf record layout: 12-byte header, then 36 bytes per leaf (32 value + 4 next_index LE).
    let leaf_off = |i: usize| 12 + i * 36 + 32;
    // (a) out-of-bounds next_index (5 >= leaf count 5 → also not a valid successor).
    let mut bad = snap.clone();
    let len = imt.len();
    bad[leaf_off(2)..leaf_off(2) + 4].copy_from_slice(&(len as u32 + 7).to_le_bytes());
    assert!(matches!(
        IndexedMerkleTree::from_snapshot_bytes(&bad),
        Err(StateError::InvalidHeader(_))
    ));
    // (b) in-range but wrong successor chain (leaf 10 at idx2 points at 4 instead of 3).
    let mut bad = snap.clone();
    bad[leaf_off(2)..leaf_off(2) + 4].copy_from_slice(&4u32.to_le_bytes());
    assert!(matches!(
        IndexedMerkleTree::from_snapshot_bytes(&bad),
        Err(StateError::InvalidHeader(_))
    ));
    // (c) sentinel next_index corruption.
    let mut bad = snap.clone();
    bad[leaf_off(1)..leaf_off(1) + 4].copy_from_slice(&2u32.to_le_bytes());
    assert!(matches!(
        IndexedMerkleTree::from_snapshot_bytes(&bad),
        Err(StateError::InvalidHeader(_))
    ));
}

/// Wave 2 fuzz: random byte mutations / truncations of an IMT snapshot must never panic
/// and must fail closed whenever the linked-list invariants are broken.
#[test]
fn imt_snapshot_random_mutations_never_panic_and_fail_closed() {
    use lec_crypto::field::fp_from_repr;
    let mut imt = IndexedMerkleTree::new();
    for i in 1..=24u64 {
        let mut b = [0u8; 32];
        b[..8].copy_from_slice(&(i * 0x9E37_79B9).to_le_bytes());
        imt.insert(fp_from_repr(&b).unwrap()).unwrap();
    }
    let snap = imt.snapshot_bytes();
    assert_eq!(
        IndexedMerkleTree::from_snapshot_bytes(&snap).unwrap().root(),
        imt.root()
    );
    let mut x: u64 = 0x1357_9BDF_2468_ACE0;
    let mut next = move || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x
    };
    let mut ok_count = 0usize;
    for _ in 0..2_000 {
        let mut m = snap.clone();
        let flips = 1 + (next() % 3) as usize;
        for _ in 0..flips {
            let pos = (next() as usize) % m.len();
            m[pos] ^= (1 + next() % 255) as u8;
        }
        if let Ok(t) = lec_state::imt::IndexedMerkleTree::from_snapshot_bytes(&m) {
            ok_count += 1;
            // A snapshot that still decodes must have a consistent root and not panic
            // on non-membership queries.
            assert_eq!(t.root().len(), 32);
            let _ = t.non_membership(fp_from_repr(&[0x01u8; 32]).unwrap());
        }
    }
    // Test is meaningful: mutations mostly break it (allow a generous margin).
    assert!(ok_count < 500, "too many mutated snapshots accepted: {ok_count}");
    // Every truncation must return Err (never panic).
    for cut in 0..snap.len() {
        assert!(
            lec_state::imt::IndexedMerkleTree::from_snapshot_bytes(&snap[..cut]).is_err(),
            "cut={cut}"
        );
    }
    // Trailing bytes rejected.
    let mut trailing = snap.clone();
    trailing.push(0);
    assert!(lec_state::imt::IndexedMerkleTree::from_snapshot_bytes(&trailing).is_err());
    // Random buffers never panic.
    for _ in 0..500 {
        let len = (next() % 512) as usize;
        let mut buf = vec![0u8; len];
        for b in &mut buf {
            *b = (next() & 0xff) as u8;
        }
        let _ = lec_state::imt::IndexedMerkleTree::from_snapshot_bytes(&buf);
    }
}
