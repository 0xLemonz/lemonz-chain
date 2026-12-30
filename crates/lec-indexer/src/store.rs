//! In-memory indexed chain store (pure Rust, snapshot pinned, zero N+1 lookups).

use crate::error::IndexError;
use crate::model::{
    BlockRecord, CompactBlock, FinalityState, NullifierEntry, Provenance, SnapshotInfo,
    SubtreeRootEntry, TxRecord, COMPACT_PAGE_MAX, SUBTREE_PAGE_MAX,
};
use lec_primitives::fee::FeeSchedule;
use lec_primitives::turnstile::TurnstileState;
use lec_storage::FinalizedRecord;
use std::collections::{BTreeMap, HashMap, HashSet};

fn compute_state(
    finalized_height: u64,
    finalized_hash: Option<[u8; 32]>,
    height: u64,
    hash: &[u8; 32],
) -> FinalityState {
    if finalized_height > 0
        && height <= finalized_height
        && (height < finalized_height || finalized_hash.map(|h| &h == hash).unwrap_or(false))
    {
        FinalityState::FinalizedQc
    } else {
        FinalityState::PowUnfinalized
    }
}

#[derive(Clone, Debug, Default)]
pub struct IndexStore {
    records: Vec<BlockRecord>,
    by_hash: HashMap<[u8; 32], u64>,
    /// Directly indexed `(pool_id, subtree_index) -> SubtreeRootEntry` (O(log n + k)).
    subtree_index: BTreeMap<(u8, u32), SubtreeRootEntry>,
    next_subtree: HashMap<u8, u32>,
    nullifiers: Vec<NullifierEntry>,
    nullifier_set: HashSet<[u8; 32]>,
    /// txid -> (height, tx_index). Never wtxid-keyed (confirmation index by txid only).
    tx_index: HashMap<[u8; 32], (u64, u32)>,
    finalized_epoch: u32,
    finalized_height: u64,
    finalized_hash: Option<[u8; 32]>,
    finalized_cert_digest: Option<[u8; 32]>,
    finalized_record: Option<FinalizedRecord>,
    /// Instrumentation: number of subtree range queries (proves no N+1 per-entry lookup).
    subtree_queries: u64,
}

impl IndexStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn clear(&mut self) {
        *self = IndexStore::new();
    }

    pub fn tip_height(&self) -> Option<u64> {
        self.records.last().map(|r| r.height)
    }

    pub fn tip(&self) -> Option<&BlockRecord> {
        self.records.last()
    }

    pub fn block(&self, height: u64) -> Option<&BlockRecord> {
        self.records
            .get(height as usize)
            .filter(|r| r.height == height)
    }

    pub fn block_by_hash(&self, hash: &[u8; 32]) -> Option<&BlockRecord> {
        self.by_hash
            .get(hash)
            .and_then(|h| self.records.get(*h as usize))
    }

    pub fn block_count(&self) -> usize {
        self.records.len()
    }

    pub fn finalized_epoch(&self) -> u32 {
        self.finalized_epoch
    }

    pub fn finalized_height(&self) -> u64 {
        self.finalized_height
    }

    pub fn finalized_hash(&self) -> Option<[u8; 32]> {
        self.finalized_hash
    }

    pub fn finalized_record(&self) -> Option<&FinalizedRecord> {
        self.finalized_record.as_ref()
    }

    pub fn subtree_count(&self) -> usize {
        self.subtree_index.len()
    }

    pub fn nullifier_count(&self) -> usize {
        self.nullifiers.len()
    }

    pub fn subtree_queries(&self) -> u64 {
        self.subtree_queries
    }

    pub fn next_subtree_index(&self, pool_id: u8) -> u32 {
        self.next_subtree.get(&pool_id).copied().unwrap_or(0)
    }

    /// Indexer holds **no** mempool or stempool data (strict stempool exclusion).
    pub fn mempool_entries(&self) -> Vec<crate::model::CompactTx> {
        Vec::new()
    }

    pub fn snapshot_info(&self, provenance: Provenance) -> Result<SnapshotInfo, IndexError> {
        let tip = self
            .tip()
            .ok_or_else(|| IndexError::NotFound("indexer has no blocks yet".into()))?;
        Ok(SnapshotInfo {
            height: tip.height,
            hash: tip.hash,
            tree_size: tip.note_tree_size,
            checkpoint_epoch: if self.finalized_epoch > 0 {
                self.finalized_epoch
            } else {
                tip.epoch
            },
            provenance,
        })
    }

    /// Append a validated block record. Enforces:
    /// * contiguous height and `prev_hash` linkage;
    /// * sequential per-pool `SubtreeRoot` indices with `leaf_count == (idx+1)*65536`;
    /// * no duplicate nullifier / txid.
    pub fn push_block(&mut self, mut rec: BlockRecord) -> Result<(), IndexError> {
        let expected = self.records.len() as u64;
        if rec.height != expected {
            return Err(IndexError::InvalidBlock {
                height: rec.height,
                reason: format!("non-contiguous height (expected {expected})"),
            });
        }
        if let Some(prev) = self.records.last() {
            if rec.prev_hash != prev.hash {
                return Err(IndexError::InvalidBlock {
                    height: rec.height,
                    reason: "prev_hash does not link to previous block".into(),
                });
            }
        } else if rec.height == 0 && rec.prev_hash != [0u8; 32] {
            return Err(IndexError::InvalidBlock {
                height: 0,
                reason: "genesis prev_hash must be zero".into(),
            });
        }
        // Validate & stage subtree roots before mutating.
        let mut next_subtree = self.next_subtree.clone();
        for sr in &rec.subtree_roots {
            let expected_idx = next_subtree.get(&sr.pool_id).copied().unwrap_or(0);
            if sr.subtree_index != expected_idx {
                return Err(IndexError::InvalidBlock {
                    height: rec.height,
                    reason: format!(
                        "subtree index {} != expected {expected_idx}",
                        sr.subtree_index
                    ),
                });
            }
            let expected_leaf_count = (sr.subtree_index as u64 + 1) * 65_536;
            if sr.leaf_count != expected_leaf_count {
                return Err(IndexError::InvalidBlock {
                    height: rec.height,
                    reason: format!(
                        "subtree {} leaf_count {} != {expected_leaf_count}",
                        sr.subtree_index, sr.leaf_count
                    ),
                });
            }
            if sr.completing_height != rec.height {
                return Err(IndexError::InvalidBlock {
                    height: rec.height,
                    reason: "subtree completing_height != block height".into(),
                });
            }
            next_subtree.insert(sr.pool_id, sr.subtree_index + 1);
        }
        // Validate tx ids/nullifiers.
        let mut new_nfs = Vec::new();
        for (ti, tx) in rec.compact.txs.iter().enumerate() {
            if self.tx_index.contains_key(&tx.txid) {
                return Err(IndexError::InvalidBlock {
                    height: rec.height,
                    reason: "duplicate confirmed txid".into(),
                });
            }
            for (ai, nf) in tx.nullifiers.iter().enumerate() {
                if self.nullifier_set.contains(nf)
                    || new_nfs
                        .iter()
                        .any(|(n, _, _): &([u8; 32], u32, u32)| n == nf)
                {
                    return Err(IndexError::InvalidBlock {
                        height: rec.height,
                        reason: "duplicate nullifier".into(),
                    });
                }
                new_nfs.push((*nf, ti as u32, ai as u32));
            }
        }
        // Commit indexes.
        self.next_subtree = next_subtree;
        for sr in &rec.subtree_roots {
            self.subtree_index
                .insert((sr.pool_id, sr.subtree_index), sr.clone());
        }
        for (ti, tx) in rec.compact.txs.iter().enumerate() {
            self.tx_index.insert(tx.txid, (rec.height, ti as u32));
        }
        for (nf, ti, ai) in new_nfs {
            self.nullifier_set.insert(nf);
            self.nullifiers.push(NullifierEntry {
                nullifier: nf,
                height: rec.height,
                tx_index: ti,
                action_index: ai,
            });
        }
        self.by_hash.insert(rec.hash, rec.height);
        if let Some(fr) = rec.finalized_record.clone() {
            self.apply_finalized(Some(&fr));
        }
        rec.finality_state = self.compute_finality_state(rec.height, &rec.hash);
        self.records.push(rec);
        Ok(())
    }

    /// Update finalized checkpoint metadata and recompute every record's finality_state.
    pub fn apply_finalized(&mut self, rec: Option<&FinalizedRecord>) {
        if let Some(f) = rec {
            if self.finalized_record.is_none() || f.epoch >= self.finalized_epoch {
                self.finalized_epoch = f.epoch;
                self.finalized_height = f.height;
                self.finalized_hash = Some(f.hash);
                self.finalized_cert_digest = Some(f.certificate_digest);
                self.finalized_record = Some(f.clone());
            }
        }
        let fh = self.finalized_height;
        let fhash = self.finalized_hash;
        for r in self.records.iter_mut() {
            r.finality_state = compute_state(fh, fhash, r.height, &r.hash);
        }
    }

    fn compute_finality_state(&self, height: u64, hash: &[u8; 32]) -> FinalityState {
        compute_state(self.finalized_height, self.finalized_hash, height, hash)
    }

    /// Roll back non-finalized suffix and rebuild indexes deterministically.
    pub fn rollback_to(&mut self, height: u64) -> Result<(), IndexError> {
        if height as usize >= self.records.len() {
            return Ok(());
        }
        let keep: Vec<BlockRecord> = self.records[..=height as usize].to_vec();
        let finalized_record = self.finalized_record.clone();
        self.clear();
        for rec in keep {
            let mut r = rec;
            r.finalized_record = None;
            self.push_block(r)?;
        }
        self.apply_finalized(finalized_record.as_ref());
        Ok(())
    }

    /// CompactBlocks page (`count <= 256`, pinned to the current tip snapshot).
    pub fn compact_blocks(
        &self,
        start: u64,
        count: usize,
    ) -> Result<Vec<CompactBlock>, IndexError> {
        if count > COMPACT_PAGE_MAX {
            return Err(IndexError::InvalidArgument(format!(
                "compact count {count} > max {COMPACT_PAGE_MAX}"
            )));
        }
        if start as usize >= self.records.len() {
            return Ok(Vec::new());
        }
        let end = ((start as usize) + count).min(self.records.len());
        Ok(self.records[start as usize..end]
            .iter()
            .map(|r| r.compact.clone())
            .collect())
    }

    pub fn header(&self, height: u64) -> Result<&BlockRecord, IndexError> {
        self.block(height)
            .ok_or_else(|| IndexError::NotFound(format!("block {height}")))
    }

    /// **Directly indexed** SubtreeRoots lookup: single BTreeMap range scan
    /// (`O(log n + k)`), never a per-subtree node RPC / N+1 loop.
    pub fn subtree_roots(
        &mut self,
        pool_id: u8,
        start_index: u32,
        max_entries: u16,
    ) -> Result<Vec<SubtreeRootEntry>, IndexError> {
        if max_entries > SUBTREE_PAGE_MAX {
            return Err(IndexError::InvalidArgument(format!(
                "subtree max_entries {max_entries} > {SUBTREE_PAGE_MAX}"
            )));
        }
        self.subtree_queries += 1;
        let range = self
            .subtree_index
            .range((pool_id, start_index)..=(pool_id, u32::MAX));
        Ok(range
            .take(max_entries as usize)
            .map(|(_, v)| v.clone())
            .collect())
    }

    /// Read-only subtree lookup (does not bump instrumentation counter).
    pub fn subtree_roots_readonly(
        &self,
        pool_id: u8,
        start_index: u32,
        max_entries: u16,
    ) -> Vec<SubtreeRootEntry> {
        self.subtree_index
            .range((pool_id, start_index)..=(pool_id, u32::MAX))
            .take(max_entries as usize)
            .map(|(_, v)| v.clone())
            .collect()
    }

    pub fn nullifiers(
        &self,
        start: usize,
        count: usize,
    ) -> Result<Vec<NullifierEntry>, IndexError> {
        if count > 1_024 {
            return Err(IndexError::InvalidArgument("nullifier count > 1024".into()));
        }
        if start >= self.nullifiers.len() {
            return Ok(Vec::new());
        }
        let end = (start + count).min(self.nullifiers.len());
        Ok(self.nullifiers[start..end].to_vec())
    }

    pub fn nullifiers_at_height(&self, height: u64) -> Vec<NullifierEntry> {
        self.nullifiers
            .iter()
            .filter(|n| n.height == height)
            .cloned()
            .collect()
    }

    pub fn fee_schedule(&self) -> Result<FeeSchedule, IndexError> {
        self.tip()
            .map(|r| r.fee_schedule)
            .ok_or_else(|| IndexError::NotFound("no fee schedule yet".into()))
    }

    pub fn turnstile(&self) -> Result<&TurnstileState, IndexError> {
        self.tip()
            .map(|r| &r.turnstile)
            .ok_or_else(|| IndexError::NotFound("no turnstile yet".into()))
    }

    pub fn tx(&self, txid: &[u8; 32]) -> Result<TxRecord, IndexError> {
        let (height, tx_index) = self
            .tx_index
            .get(txid)
            .copied()
            .ok_or_else(|| IndexError::NotFound(format!("tx {}", hex::encode(txid))))?;
        let rec = self
            .block(height)
            .ok_or_else(|| IndexError::NotFound("corrupt tx index".into()))?;
        let tx = rec
            .compact
            .txs
            .get(tx_index as usize)
            .ok_or_else(|| IndexError::NotFound("corrupt tx index".into()))?;
        Ok(TxRecord {
            txid: tx.txid,
            wtxid: tx.wtxid,
            block_height: height,
            block_hash: rec.hash,
            tx_index,
            fee_lem: tx.fee_lem,
            action_slots: tx.action_slots,
            actions: tx.actions.clone(),
            finality_state: rec.finality_state,
        })
    }

    pub fn finality_for_epoch(&self, epoch: u32) -> Option<&FinalizedRecord> {
        self.finalized_record.as_ref().filter(|f| f.epoch >= epoch)
    }

    pub fn finalized_cert_digest(&self) -> Option<[u8; 32]> {
        self.finalized_cert_digest
    }

    /// All block records (for parity/tests).
    pub fn records(&self) -> &[BlockRecord] {
        &self.records
    }
}
