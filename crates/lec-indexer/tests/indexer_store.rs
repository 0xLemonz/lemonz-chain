use lec_indexer::model::{FinalityState, SubtreeRootEntry};
use lec_indexer::source::BlockSource;
use lec_indexer::{parity_check, BlockRecord, IndexError, IndexStore, Provenance};
use lec_node::node::IndexBlockData as NodeIndexBlockData;
use lec_primitives::fee::FeeSchedule;
use lec_primitives::turnstile::TurnstileState;
use lec_storage::{FinalizedRecord, SubtreeRootRecord};
use std::time::Instant;

fn dummy_data(
    height: u64,
    prev_hash: [u8; 32],
    subtrees: Vec<SubtreeRootRecord>,
) -> NodeIndexBlockData {
    let mut hash = [0u8; 32];
    hash[0] = height as u8;
    hash[1] = 0xD0;
    NodeIndexBlockData {
        height,
        hash,
        prev_hash,
        timestamp: 1_700_000_000 + height * 60,
        epoch: (height / 60) as u32,
        tx_commitment: [0u8; 32],
        note_root: [0x11u8; 32],
        nullifier_root: [0x22u8; 32],
        turnstile_root: TurnstileState::genesis([0u8; 32]).turnstile_root,
        value_pools_root: [0x33u8; 32],
        validator_set_root: [0x44u8; 32],
        subtree_roots_digest: [0x55u8; 32],
        finalized_epoch: 0,
        finalized_hash: [0u8; 32],
        note_tree_size: 0,
        nullifier_tree_size: 0,
        txs: Vec::new(),
        subtree_roots: subtrees,
        turnstile: TurnstileState::genesis([0u8; 32]),
        fee_schedule: FeeSchedule::initial(),
        finalized_record: None,
        header_bytes: vec![0u8; 519],
    }
}

#[test]
fn subtree_roots_indexed_10k_under_200ms_zero_n_plus_one() {
    // One synthetic block carrying 10,000 depth-16 subtree roots (pool 1).
    let subtrees: Vec<SubtreeRootRecord> = (0..10_000u32)
        .map(|i| SubtreeRootRecord {
            pool_id: 1,
            subtree_index: i,
            root: [(i & 0xff) as u8; 32],
            completing_height: 0,
            completing_hash: [0xCC; 32],
            leaf_count: (i as u64 + 1) * 65_536,
        })
        .collect();
    let data = dummy_data(0, [0u8; 32], subtrees);
    let rec = BlockRecord::from_index_data(data, Provenance::State).unwrap();
    let mut store = IndexStore::new();
    store.push_block(rec).unwrap();
    assert_eq!(store.subtree_count(), 10_000);
    assert_eq!(store.block_count(), 1);

    // Read all 10,000 in 256-entry pages: 40 direct BTreeMap range queries (no N+1).
    let t0 = Instant::now();
    let mut read = 0usize;
    let mut start = 0u32;
    while read < 10_000 {
        let page = store.subtree_roots(1, start, 256).unwrap();
        if page.is_empty() {
            break;
        }
        assert!(page.len() <= 256);
        let last = page.last().unwrap().subtree_index;
        for (j, e) in page.iter().enumerate() {
            assert_eq!(e.subtree_index, start + j as u32);
        }
        read += page.len();
        start = last + 1;
    }
    let elapsed = t0.elapsed();
    assert_eq!(read, 10_000);
    assert_eq!(store.subtree_queries(), 40);
    assert!(
        elapsed.as_millis() < 200,
        "indexed 10k subtree lookup took {} ms (>=200 ms)",
        elapsed.as_millis()
    );

    // Direct O(1) key lookup without scanning.
    let entry: SubtreeRootEntry = store.subtree_roots_readonly(1, 9_999, 1).pop().unwrap();
    assert_eq!(entry.leaf_count, 10_000 * 65_536);
    // Page limits enforced.
    assert_eq!(store.subtree_roots(1, 0, 257).unwrap_err().code(), "E-0903");
    assert_eq!(store.compact_blocks(0, 257).unwrap_err().code(), "E-0903");
}

#[test]
fn finality_state_explicit_for_unfinalized_and_finalized_blocks() {
    let d0 = dummy_data(0, [0u8; 32], Vec::new());
    let rec0 = BlockRecord::from_index_data(d0, Provenance::State).unwrap();
    assert_eq!(rec0.finality_state, FinalityState::PowUnfinalized);
    let mut store = IndexStore::new();
    store.push_block(rec0.clone()).unwrap();
    assert_eq!(
        store.tip().unwrap().finality_state.as_str(),
        "POW_UNFINALIZED"
    );

    // Block 1 before any QC is PoW-only.
    let d1 = dummy_data(1, rec0.hash, Vec::new());
    let rec1 = BlockRecord::from_index_data(d1, Provenance::State).unwrap();
    let h1 = rec1.hash;
    store.push_block(rec1).unwrap();
    assert_eq!(
        store.tip().unwrap().finality_state,
        FinalityState::PowUnfinalized
    );

    // Finalized checkpoint at height 1 → blocks 0 and 1 are FINALIZED_QC.
    store.apply_finalized(Some(&FinalizedRecord {
        epoch: 1,
        height: 1,
        hash: h1,
        certificate_digest: [0xCD; 32],
    }));
    assert_eq!(store.tip().unwrap().finality_state.as_str(), "FINALIZED_QC");
    assert_eq!(
        store.block(0).unwrap().finality_state.as_str(),
        "FINALIZED_QC"
    );
    assert_eq!(store.finalized_epoch(), 1);
    assert_eq!(store.finalized_height(), 1);

    // Block 2 above finalized height stays POW_UNFINALIZED.
    let d2 = dummy_data(2, h1, Vec::new());
    let rec2 = BlockRecord::from_index_data(d2, Provenance::State).unwrap();
    store.push_block(rec2).unwrap();
    assert_eq!(
        store.tip().unwrap().finality_state,
        FinalityState::PowUnfinalized
    );
    // Rollback drops height 2; finalized blocks keep FINALIZED_QC.
    store.rollback_to(1).unwrap();
    assert_eq!(store.block_count(), 2);
    assert_eq!(
        store.block(0).unwrap().finality_state,
        FinalityState::FinalizedQc
    );
    assert_eq!(
        store.block(1).unwrap().finality_state,
        FinalityState::FinalizedQc
    );
    assert_eq!(rec0.finality_state_byte(), 0);
}

struct FakeSource {
    blocks: Vec<NodeIndexBlockData>,
    calls: std::sync::atomic::AtomicU64,
}

impl BlockSource for FakeSource {
    fn provenance(&self) -> Provenance {
        Provenance::Fetch
    }
    fn tip_height(&self) -> Result<u64, IndexError> {
        Ok(self.blocks.len() as u64 - 1)
    }
    fn fetch_block(&self, height: u64) -> Result<NodeIndexBlockData, IndexError> {
        self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        self.blocks
            .get(height as usize)
            .cloned()
            .ok_or_else(|| IndexError::NotFound(format!("block {height}")))
    }
    fn rpc_calls(&self) -> u64 {
        self.calls.load(std::sync::atomic::Ordering::SeqCst)
    }
}

#[test]
fn parity_gate_fails_with_e0801_on_any_field_mismatch() {
    use lec_node::{Node, NodeConfig};
    use lec_pow::header::BlockHeader;
    use lec_primitives::constants::Network;
    let dir = std::env::current_dir().unwrap().join(format!(
        ".test-parity-fake-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let node = Node::init(NodeConfig::new(Network::Devnet, &dir).with_genesis_time(1_700_000_000))
        .unwrap();
    let a0 = node.index_block_data(0).unwrap();

    let fa = FakeSource {
        blocks: vec![a0.clone()],
        calls: std::sync::atomic::AtomicU64::new(0),
    };
    let sb = FakeSource {
        blocks: vec![a0.clone()],
        calls: std::sync::atomic::AtomicU64::new(0),
    };
    let rep = parity_check(&fa, &sb, 0, 0).unwrap();
    assert_eq!(rep.heights_compared, 1);
    assert!(rep.fetch_rpc_calls >= 1);
    assert!(rep.state_rpc_calls >= 1);

    // Mutate note_root consistently in both header and data (genesis has no PoW).
    let mut bad0 = a0.clone();
    let mut header = BlockHeader::from_bytes(&a0.header_bytes).unwrap();
    header.note_root[0] ^= 0x01;
    bad0.note_root = header.note_root;
    bad0.hash = header.hash();
    bad0.header_bytes = header.to_bytes();
    let fb = FakeSource {
        blocks: vec![bad0],
        calls: std::sync::atomic::AtomicU64::new(0),
    };
    let err = parity_check(&fb, &sb, 0, 0).unwrap_err();
    assert_eq!(err.code(), "E-0801");
    assert!(matches!(err, IndexError::ParityMismatch { height: 0, .. }));

    // Mutate compact block metadata only (note_tree_size) → E-0801.
    let mut bad_tx = a0.clone();
    bad_tx.note_tree_size = 1;
    let fb2 = FakeSource {
        blocks: vec![bad_tx],
        calls: std::sync::atomic::AtomicU64::new(0),
    };
    let err = parity_check(&fb2, &sb, 0, 0).unwrap_err();
    assert_eq!(err.code(), "E-0801");
    let _ = std::fs::remove_dir_all(&dir);
}
