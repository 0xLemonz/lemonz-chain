use lec_storage::{
    FinalizedRecord, SnapshotPayload, Storage, StorageError, StoredBlock, SubtreeRootRecord,
};
use std::sync::atomic::{AtomicU64, Ordering};

static C: AtomicU64 = AtomicU64::new(0);

fn tmp_dir(name: &str) -> std::path::PathBuf {
    let n = C.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::current_dir().unwrap().join(format!(
        ".test-storage-{}-{}-{}",
        name,
        std::process::id(),
        n
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn make_block(
    height: u64,
    hash_byte: u8,
    txids: Vec<[u8; 32]>,
    subtree_roots: Vec<SubtreeRootRecord>,
) -> StoredBlock {
    StoredBlock {
        height,
        hash: [hash_byte; 32],
        epoch: (height / 60) as u32,
        timestamp: 1_800_000_000 + height * 60,
        chainwork: 100 + height as u128,
        header_bytes: vec![hash_byte; 419],
        body_bytes: vec![hash_byte; 32],
        txids,
        subtree_roots,
        snapshot: None,
    }
}

fn snapshot(height: u64, hash: [u8; 32], tag: u8) -> SnapshotPayload {
    SnapshotPayload {
        height,
        hash,
        state_blob: vec![tag; 128],
        finality_blob: vec![tag.wrapping_add(1); 64],
    }
}

#[test]
fn crash_safe_wal_snapshots_txindex_subtrees_and_atomic_rollback() {
    let dir = tmp_dir("rollback");
    let txids: Vec<[u8; 32]> = (0u8..4).map(|i| [0x10 + i; 32]).collect();
    let wtxid0 = [0xee; 32];
    let sr3 = SubtreeRootRecord {
        pool_id: 1,
        subtree_index: 0,
        root: [0x99; 32],
        completing_height: 3,
        completing_hash: [0x03; 32],
        leaf_count: 65_536,
    };
    {
        let mut s = Storage::open(&dir).unwrap();
        for h in 0..4u64 {
            let hash = [0xa0 + h as u8; 32];
            let srs = if h == 3 {
                vec![sr3.clone()]
            } else {
                Vec::new()
            };
            let b = make_block(h, 0xa0 + h as u8, vec![txids[h as usize]], srs);
            s.commit_block(b, Some(snapshot(h, hash, h as u8))).unwrap();
        }
        s.set_finalized(FinalizedRecord {
            epoch: 0,
            height: 1,
            hash: [0xa1; 32],
            certificate_digest: [0x55; 32],
        })
        .unwrap();
        assert_eq!(s.tx_height(&txids[0]), Some(0));
        assert_eq!(s.tx_height(&txids[2]), Some(2));
        assert!(
            !s.has_txid(&wtxid0),
            "index must use txid only, never wtxid"
        );
        assert_eq!(s.subtree_roots(0, 10).len(), 1);
        assert!(s.verify_integrity().is_ok());
    }
    // Reopen: everything persisted.
    let mut s = Storage::open(&dir).unwrap();
    assert!(!s.repaired_tail());
    assert_eq!(s.tip_height(), Some(3));
    assert_eq!(s.block_count(), 4);
    assert_eq!(s.finalized_height(), 1);
    assert_eq!(s.tx_height(&txids[3]), Some(3));
    assert_eq!(
        s.load_snapshot(2).unwrap().unwrap().state_blob,
        vec![2u8; 128]
    );
    assert_eq!(s.subtree_roots(0, 10)[0].root, [0x99; 32]);

    // Rollback below finalized is rejected.
    assert!(matches!(
        s.rollback_to(0),
        Err(StorageError::FinalizedReorg {
            finalized_height: 1,
            target_height: 0
        })
    ));

    // Rollback to height 2 (above finalized) atomically frees block 3's txid + subtree.
    let rb = s.rollback_to(2).unwrap();
    assert_eq!(rb.removed_heights, vec![3]);
    assert_eq!(rb.freed_txids, 1);
    assert_eq!(rb.removed_subtree_roots, 1);
    assert_eq!(rb.removed_snapshots, 1);
    assert_eq!(rb.new_tip_height, Some(2));
    assert_eq!(s.tip_height(), Some(2));
    assert!(
        !s.has_txid(&txids[3]),
        "rolled-back txid must not remain indexed"
    );
    assert_eq!(s.tx_height(&txids[2]), Some(2));
    assert!(
        s.subtree_roots(0, 10).is_empty(),
        "subtree index rolled back"
    );
    assert!(s.load_snapshot(3).unwrap().is_none());
    assert!(s.load_snapshot(2).unwrap().is_some());
    assert!(s.verify_integrity().is_ok());

    // Rollback to the finalized height itself is allowed when hash matches.
    let rb1 = s.rollback_to(1).unwrap();
    assert_eq!(rb1.removed_heights, vec![2]);
    assert!(!s.has_txid(&txids[2]));
    assert_eq!(s.tip_height(), Some(1));
    assert!(s.load_snapshot(1).unwrap().is_some());
    assert_eq!(s.finalized_height(), 1);
    drop(s);

    // Reopen after rollback: rollback is durable and no ghost entries remain.
    let mut reopened = Storage::open(&dir).unwrap();
    assert_eq!(reopened.tip_height(), Some(1));
    assert!(!reopened.has_txid(&txids[2]));
    assert!(!reopened.has_txid(&txids[3]));
    assert!(reopened.load_snapshot(2).unwrap().is_none());
    reopened.rollback_to(0).unwrap_err();
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn torn_wal_tail_is_ignored_and_snapshot_checksum_checked() {
    let dir = tmp_dir("torn");
    let mut s = Storage::open(&dir).unwrap();
    for h in 0..2u64 {
        let hash = [0x70 + h as u8; 32];
        let b = make_block(h, 0x70 + h as u8, vec![[0x30 + h as u8; 32]], vec![]);
        s.commit_block(b, Some(snapshot(h, hash, h as u8))).unwrap();
    }
    let wal_path = s.wal_path().to_path_buf();
    drop(s);
    // Simulate a crash mid-append: garbage/truncated tail.
    {
        use std::io::Write;
        let mut f = std::fs::OpenOptions::new()
            .append(true)
            .open(&wal_path)
            .unwrap();
        f.write_all(&[0xde, 0xad, 0xbe, 0xef, 0x01, 0x02]).unwrap();
        f.sync_all().unwrap();
    }
    let s = Storage::open(&dir).unwrap();
    assert!(s.repaired_tail(), "torn tail must be detected and ignored");
    assert_eq!(s.tip_height(), Some(1));
    assert_eq!(s.block_count(), 2);
    assert_eq!(s.tx_height(&[0x31; 32]), Some(1));

    // Snapshot checksum mismatch must fail closed.
    let snap_path = dir.join("snapshots").join(
        s.load_snapshot(1)
            .unwrap()
            .map(|_| {
                // filename is deterministic for height 1 / hash [0x71;32]
                format!("snap-{:020}-{}.lecstate", 1, hex::encode([0x71u8; 8]))
            })
            .unwrap(),
    );
    let mut bytes = std::fs::read(&snap_path).unwrap();
    bytes[60] ^= 0xff;
    std::fs::write(&snap_path, bytes).unwrap();
    assert!(matches!(
        s.load_snapshot(1),
        Err(StorageError::SnapshotMismatch(_))
    ));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn non_contiguous_append_rejected() {
    let dir = tmp_dir("contig");
    let mut s = Storage::open(&dir).unwrap();
    let b = make_block(1, 0x11, vec![], vec![]);
    assert!(matches!(
        s.commit_block(b, None),
        Err(StorageError::NonContiguousBlock {
            height: 1,
            tip: None
        })
    ));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn torn_tail_then_append_and_reopen() {
    // ST-1 regression: torn tail → reopen (truncates) → append block 2 → reopen again must
    // retain block 2 and its snapshot (previously block 2 + snapshot were silently lost).
    let dir = tmp_dir("st1-torn-append");
    {
        let mut s = Storage::open(&dir).unwrap();
        for h in 0..2u64 {
            let hash = [0x60 + h as u8; 32];
            let b = make_block(h, 0x60 + h as u8, vec![[0x40 + h as u8; 32]], vec![]);
            s.commit_block(b, Some(snapshot(h, hash, h as u8))).unwrap();
        }
        assert_eq!(s.tip_height(), Some(1));
    }
    let wal_path = dir.join("blocks.wal");
    let valid_len = std::fs::metadata(&wal_path).unwrap().len();
    // Simulate a crash mid-append: partial record header claiming len=200 with 2 payload bytes.
    {
        use std::io::Write;
        let mut f = std::fs::OpenOptions::new().append(true).open(&wal_path).unwrap();
        let mut garbage = Vec::new();
        garbage.extend_from_slice(&200u32.to_le_bytes());
        garbage.push(1u8); // KIND_BLOCK
        garbage.extend_from_slice(&[0xAA, 0xBB]);
        f.write_all(&garbage).unwrap();
        f.sync_all().unwrap();
    }
    // Reopen #1: torn tail detected, truncated to the last good offset.
    let mut s = Storage::open(&dir).unwrap();
    assert!(s.repaired_tail());
    assert_eq!(s.tip_height(), Some(1));
    assert_eq!(s.block_count(), 2);
    assert_eq!(
        std::fs::metadata(&wal_path).unwrap().len(),
        valid_len,
        "WAL must be truncated back to the last valid record on recovery"
    );
    // Append block 2 on the recovered tip, with a snapshot.
    let b2 = make_block(2, 0x62, vec![[0x42; 32]], vec![]);
    s.commit_block(b2, Some(snapshot(2, [0x62; 32], 2))).unwrap();
    assert_eq!(s.tip_height(), Some(2));
    assert_eq!(s.block_count(), 3);
    drop(s);
    // Reopen #2: block 2 and its snapshot must still be there (no garbage in front of them).
    let s = Storage::open(&dir).unwrap();
    assert!(!s.repaired_tail(), "clean file after truncation must not re-detect a tail");
    assert_eq!(s.tip_height(), Some(2), "block 2 must survive the second reopen");
    assert_eq!(s.block_count(), 3);
    assert!(s.tip_block().is_some());
    assert!(s.tip_block().unwrap().snapshot.is_some(), "snap2 must survive");
    assert!(s.load_snapshot(2).unwrap().is_some(), "snap2 must load after reopen");
    assert_eq!(s.tx_height(&[0x42; 32]), Some(2));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn wal_mid_log_corruption_fails_closed_and_huge_length_is_rejected() {
    let dir = tmp_dir("st1-midlog");
    let mut s = Storage::open(&dir).unwrap();
    for h in 0..3u64 {
        let b = make_block(h, 0x80 + h as u8, vec![[0x50 + h as u8; 32]], vec![]);
        s.commit_block(b, Some(snapshot(h, [0x80 + h as u8; 32], h as u8))).unwrap();
    }
    let wal_path = s.wal_path().to_path_buf();
    drop(s);
    // Flip one bit in the payload of frame 2 (there is a valid frame 3 after it).
    let mut bytes = std::fs::read(&wal_path).unwrap();
    // Find the start of the second record after the magic: parse frame 1 length.
    let len1 = u32::from_le_bytes(bytes[8..12].try_into().unwrap()) as usize;
    let frame1_end = 8 + 4 + 1 + len1 + 4;
    let flip_off = frame1_end + 4 + 1 + 8; // inside frame 2 payload
    bytes[flip_off] ^= 0x01;
    std::fs::write(&wal_path, &bytes).unwrap();
    let err = Storage::open(&dir).err().expect("mid-log corruption must fail closed");
    assert!(
        matches!(&err, StorageError::Corrupt(m) if m.contains("mid-log")),
        "unexpected error: {err:?}"
    );
    let _ = std::fs::remove_dir_all(&dir);

    // Huge declared length header at EOF is treated as torn tail and truncated (no OOM).
    let dir2 = tmp_dir("st1-hugelen");
    {
        let mut s = Storage::open(&dir2).unwrap();
        let b = make_block(0, 0x90, vec![], vec![]);
        s.commit_block(b, None).unwrap();
    }
    let wal2 = dir2.join("blocks.wal");
    let good_len = std::fs::metadata(&wal2).unwrap().len();
    {
        use std::io::Write;
        let mut f = std::fs::OpenOptions::new().append(true).open(&wal2).unwrap();
        f.write_all(&u32::MAX.to_le_bytes()).unwrap();
        f.write_all(&[1u8]).unwrap();
        f.write_all(&[0u8; 16]).unwrap();
        f.sync_all().unwrap();
    }
    let s2 = Storage::open(&dir2).unwrap();
    assert!(s2.repaired_tail());
    assert_eq!(s2.tip_height(), Some(0));
    assert_eq!(std::fs::metadata(&wal2).unwrap().len(), good_len);
    let _ = std::fs::remove_dir_all(&dir2);
}
