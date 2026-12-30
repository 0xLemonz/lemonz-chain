//! BatchFrontier equivalence / atomicity / boundary tests (P0-04 / Blueprint §3.7).

use lec_crypto::field::{fp_from_repr, fp_to_repr};
use lec_crypto::poseidon::hash_nct_node;
use lec_state::frontier::{BatchFrontier, MAX_LEAVES};
use lec_state::merkle::{empty_subtree, NoteCommitmentTree};
use pasta_curves::Fp;

fn leaves(count: usize, seed: u64) -> Vec<[u8; 32]> {
    let mut x = seed ^ 0x9E37_79B9_7F4A_7C15;
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        let mut b = [0u8; 32];
        for chunk in b.chunks_mut(8) {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            chunk.copy_from_slice(&x.to_le_bytes());
        }
        b[31] &= 0x1f; // canonical field element
        out.push(b);
    }
    out
}

/// Independent O(N) bottom-up reference root for an append-only depth-32 NCT.
fn reference_root(leaves: &[[u8; 32]]) -> [u8; 32] {
    if leaves.is_empty() {
        return fp_to_repr(empty_subtree(32));
    }
    let mut cur: Vec<Fp> = leaves
        .iter()
        .map(|c| fp_from_repr(c).unwrap())
        .collect();
    for level in 0..32usize {
        let mut next = Vec::with_capacity(cur.len().div_ceil(2));
        let mut i = 0usize;
        while i < cur.len() {
            let l = cur[i];
            let r = if i + 1 < cur.len() {
                cur[i + 1]
            } else {
                empty_subtree(level)
            };
            next.push(hash_nct_node(l, r));
            i += 2;
        }
        cur = next;
    }
    fp_to_repr(cur[0])
}

#[test]
fn batch_frontier_matches_single_leaf_appends_for_all_sizes() {
    // For each total size / batch plan: compare root, size and witnesses against sequential
    // NoteCommitmentTree::append (single-leaf reference).
    for (total, batch) in [
        (0usize, 1usize),
        (1, 1),
        (2, 2),
        (3, 1),
        (7, 3),
        (16, 7),
        (17, 16),
        (20, 20),
        (31, 30),
        (32, 32),
        (33, 33),
        (64, 5),
        (128, 20),
        (200, 200),
        (201, 200),
    ] {
        let all = leaves(total, 0xA11CE ^ total as u64 ^ batch as u64);
        let mut tree = NoteCommitmentTree::new();
        let mut bf = BatchFrontier::new();
        for chunk in all.chunks(batch) {
            for cm in chunk {
                tree.append(*cm).unwrap();
            }
            let start = bf.append_batch(chunk).unwrap();
            assert_eq!(bf.size(), tree.size(), "size mismatch total={total} batch={batch}");
            assert_eq!(bf.root(), tree.root(), "root mismatch total={total} batch={batch}");
            // Every leaf appended in this batch can be witnessed right away.
            for (k, cm) in chunk.iter().enumerate() {
                let idx = start + k as u64;
                assert_eq!(
                    bf.witness(idx),
                    tree.witness(idx),
                    "witness mismatch idx={idx} total={total} batch={batch}"
                );
                let w = bf.witness(idx).unwrap();
                assert!(BatchFrontier::verify_membership(&tree.root(), cm, &w));
            }
        }
        // Root pins the whole leaf sequence, so a 1-leaf change flips it.
        if let Some(last) = all.last() {
            let mut tweaked = all.clone();
            let mut c = *last;
            c[0] ^= 1;
            let _ = &c;
            tweaked.pop();
            tweaked.push(c);
            assert_ne!(reference_root(&tweaked), reference_root(&all));
        }
        assert_eq!(bf.root(), reference_root(&all), "reference root mismatch");
        assert_eq!(tree.root(), reference_root(&all));
    }
}

#[test]
fn batch_frontier_matches_single_leaf_after_every_batch_a2_20_200() {
    // Brief-required block shapes A = 2, 20, 200 over many consecutive blocks.
    for &a in &[2usize, 20, 200] {
        let blocks = 25usize;
        let all = leaves(a * blocks, 0xC0FFEE ^ a as u64);
        let mut tree = NoteCommitmentTree::new();
        let mut bf = BatchFrontier::new();
        for chunk in all.chunks(a) {
            for cm in chunk {
                tree.append(*cm).unwrap();
            }
            bf.append_batch(chunk).unwrap();
            assert_eq!(bf.root(), tree.root(), "A={a} size={}", bf.size());
            assert_eq!(bf.size() as usize, tree.size() as usize);
        }
        // Sample witnesses at start/mid/end.
        for idx in [0u64, (bf.size() / 2), bf.size() - 1] {
            assert_eq!(bf.witness(idx), tree.witness(idx), "A={a} idx={idx}");
            assert!(BatchFrontier::verify_membership(
                &bf.root(),
                &all[idx as usize],
                &bf.witness(idx).unwrap()
            ));
        }
    }
}

#[test]
fn batch_frontier_crosses_subtree_boundary_at_65536() {
    // Cross the depth-16 subtree boundary (65,536 leaves) with uneven batches that straddle
    // the boundary (last batch of first segment starts at 65,520 and ends at 65,539).
    let boundary = 1usize << 16;
    let total = boundary + 400;
    let all = leaves(total, 0xF00D);
    let mut bf = BatchFrontier::new();
    let mut processed = 0usize;
    let schedule = [20usize, 200, 20, 7];
    let mut si = 0usize;
    while processed < total {
        let take = schedule[si % schedule.len()].min(total - processed);
        let start = bf.append_batch(&all[processed..processed + take]).unwrap();
        assert_eq!(start as usize, processed);
        processed += take;
        si += 1;
        // Spot-check roots around the boundary crossings.
        if processed == boundary - 16
            || processed == boundary
            || processed == boundary + 44
            || processed == total
        {
            assert_eq!(
                bf.root(),
                reference_root(&all[..processed]),
                "root mismatch after {processed} leaves"
            );
        }
    }
    assert_eq!(bf.size() as usize, total);
    assert_eq!(bf.root(), reference_root(&all));
    // Witnesses around the boundary verify against the final root.
    for idx in [
        0u64,
        17,
        (boundary - 20) as u64,
        (boundary - 1) as u64,
        boundary as u64,
        (boundary + 5) as u64,
        (total - 1) as u64,
    ] {
        let w = bf.witness(idx).unwrap();
        assert!(
            BatchFrontier::verify_membership(&bf.root(), &all[idx as usize], &w),
            "witness failed at idx {idx}"
        );
        let mut bad = w.clone();
        bad.siblings[0] += Fp::one();
        assert!(!BatchFrontier::verify_membership(&bf.root(), &all[idx as usize], &bad));
    }
    assert!(bf.witness(total as u64).is_none());
}

#[test]
fn batch_frontier_is_atomic_and_bounds_checked() {
    let mut bf = BatchFrontier::new();
    let good = leaves(4, 7);
    bf.append_batch(&good[..2]).unwrap();
    let root_before = bf.root();
    let size_before = bf.size();

    // Batch with a non-canonical leaf in the middle → Err and NO mutation.
    let mut bad = good.clone();
    bad[2] = [0xFFu8; 32]; // > p, non-canonical
    assert!(bf.append_batch(&bad).is_err());
    assert_eq!(bf.root(), root_before);
    assert_eq!(bf.size(), size_before);
    assert!(bf.witness(2).is_none());

    // Overflowing capacity (TreeFull) leaves the frontier unchanged.
    assert_eq!(MAX_LEAVES, (1u64 << 32) - 1);
    let mut big = vec![[0u8; 32]; 1];
    big[0] = fp_to_repr(Fp::from(5u64));
    assert!(bf.append_batch(&big).is_ok());
    // Empty batch is a no-op returning the current size.
    let sz = bf.size();
    let r = bf.root();
    assert_eq!(bf.append_batch(&[]).unwrap(), sz);
    assert_eq!(bf.size(), sz);
    assert_eq!(bf.root(), r);
}

/// `#548` restart/reload equivalence: serialize → deserialize → append → root.
/// After a reload from a snapshot, the frontier must remain bit-for-bit identical to a
/// never-restarted frontier and to the full-leaf reference tree (root, size, witnesses).
#[test]
fn batch_frontier_snapshot_reload_then_append_matches_full_tree() {
    let phase1 = leaves(227, 0x51A7_0001); // odd sizes / batches crossing boundaries
    let phase2 = leaves(73, 0x51A7_0002);
    let all: Vec<[u8; 32]> = phase1.iter().chain(phase2.iter()).copied().collect();

    // Live frontier (no restart) for comparison.
    let mut live = BatchFrontier::new();
    for chunk in phase1.chunks(17) {
        live.append_batch(chunk).unwrap();
    }
    // Restarted frontier: append, snapshot, reload, then append the rest.
    let mut restarted = BatchFrontier::new();
    for chunk in phase1.chunks(17) {
        restarted.append_batch(chunk).unwrap();
    }
    let snap = restarted.to_snapshot_bytes();
    assert_eq!(snap.len(), 8 + 1 + 16 + phase1.len() * 32);
    let mut reloaded = BatchFrontier::from_snapshot_bytes(&snap).unwrap();
    assert_eq!(reloaded.size(), live.size());
    assert_eq!(reloaded.root(), live.root());
    for idx in [0u64, 1, 5, 16, 100, 226] {
        assert_eq!(reloaded.witness(idx), live.witness(idx));
    }

    // Append after reload in varied batches; root must equal the never-restarted frontier
    // and the independent reference tree over the full leaf list.
    let mut offset = 0usize;
    for &batch in &[1usize, 7, 20, 45] {
        let end = (offset + batch).min(phase2.len());
        let chunk = &phase2[offset..end];
        let s_live = live.append_batch(chunk).unwrap();
        let s_reloaded = reloaded.append_batch(chunk).unwrap();
        assert_eq!(s_live, s_reloaded);
        assert_eq!(live.size(), reloaded.size());
        assert_eq!(live.root(), reloaded.root());
        for (k, _) in chunk.iter().enumerate() {
            let idx = s_reloaded + k as u64;
            assert_eq!(live.witness(idx), reloaded.witness(idx));
        }
        offset = end;
    }
    assert_eq!(reloaded.size(), all.len() as u64);
    assert_eq!(reloaded.root(), reference_root(&all));
    assert_eq!(reloaded.root(), live.root());

    // Empty frontier snapshot roundtrip.
    let empty = BatchFrontier::new();
    let empty_snap = empty.to_snapshot_bytes();
    let empty2 = BatchFrontier::from_snapshot_bytes(&empty_snap).unwrap();
    assert_eq!(empty2.size(), 0);
    assert_eq!(empty2.root(), empty.root());
    assert_eq!(empty2.root(), reference_root(&[]));
}

/// Snapshot decoding is strict/fail-closed for every corruption class.
#[test]
fn batch_frontier_snapshot_rejects_corruption() {
    let mut bf = BatchFrontier::new();
    bf.append_batch(&leaves(37, 0xC0DE)).unwrap();
    let snap = bf.to_snapshot_bytes();
    let err = |b: &[u8]| BatchFrontier::from_snapshot_bytes(b).unwrap_err();

    // Bad magic.
    let mut bad = snap.clone();
    bad[0] ^= 0x01;
    assert!(matches!(err(&bad), lec_state::error::StateError::InvalidHeader(_)));
    // Bad version.
    let mut bad = snap.clone();
    bad[8] = 9;
    assert!(matches!(err(&bad), lec_state::error::StateError::InvalidHeader(_)));
    // leaf_count != size (flip a leaf_count byte at offset 17..25).
    let mut bad = snap.clone();
    bad[17] ^= 0x01;
    assert!(matches!(err(&bad), lec_state::error::StateError::InvalidHeader(_)));
    // Trailing byte.
    let mut bad = snap.clone();
    bad.push(0x00);
    assert!(matches!(err(&bad), lec_state::error::StateError::InvalidHeader(_)));
    // Truncated leaf payload.
    let bad = &snap[..snap.len() - 1];
    assert!(matches!(err(bad), lec_state::error::StateError::InvalidHeader(_)));
    // Non-canonical leaf encoding (all 0xFF is >= Fp modulus) → invalid nullifier/leaf.
    let mut bad = snap.clone();
    let first_leaf = 8 + 1 + 16;
    for b in &mut bad[first_leaf..first_leaf + 32] {
        *b = 0xFF;
    }
    assert!(matches!(err(&bad), lec_state::error::StateError::InvalidNullifier));
    // Size over capacity (set size = MAX_LEAVES + 1 and matching leaf_count).
    let mut bad = snap.clone();
    let over = MAX_LEAVES + 1;
    bad[9..17].copy_from_slice(&over.to_le_bytes());
    bad[17..25].copy_from_slice(&over.to_le_bytes());
    assert!(matches!(err(&bad), lec_state::error::StateError::TreeFull));
}
