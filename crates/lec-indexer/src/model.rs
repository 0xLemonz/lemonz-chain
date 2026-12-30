//! Indexer data model: CompactBlock, indexed SubtreeRoots, tx records and explicit
//! `finality_state` (`FINALIZED_QC` vs `POW_UNFINALIZED`).

use crate::error::IndexError;
use lec_node::mempool::wtxid64_for_tx;
use lec_node::node::IndexBlockData;
use lec_primitives::fee::FeeSchedule;
use lec_primitives::turnstile::TurnstileState;

pub const COMPACT_PAGE_MAX: usize = 256;
pub const SUBTREE_PAGE_MAX: u16 = 256;

/// Explicit finality marker for block and transaction responses (Steering #303/#305):
/// wallet/explorer must never conflate PoW-only blocks with QC-finalized blocks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FinalityState {
    /// Covered by a verified BFT quorum certificate (finalized checkpoint).
    FinalizedQc,
    /// PoW-only: not finalized by QC yet.
    PowUnfinalized,
}

impl FinalityState {
    pub const fn as_str(self) -> &'static str {
        match self {
            FinalityState::FinalizedQc => "FINALIZED_QC",
            FinalityState::PowUnfinalized => "POW_UNFINALIZED",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Provenance {
    State,
    Fetch,
    Hybrid,
}

impl Provenance {
    pub const fn as_str(self) -> &'static str {
        match self {
            Provenance::State => "state",
            Provenance::Fetch => "fetch",
            Provenance::Hybrid => "hybrid",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompactAction {
    pub cmx: [u8; 32],
    pub nullifier: [u8; 32],
    pub ephemeral_key: [u8; 32],
    pub view_tag: u8,
    pub enc_ciphertext_prefix: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompactTx {
    pub txid: [u8; 32],
    pub wtxid: [u8; 32],
    pub fee_lem: u64,
    pub action_slots: u32,
    pub actions: Vec<CompactAction>,
    /// All nullifiers spent by this tx (authoritative from the StateTx summary).
    pub nullifiers: Vec<[u8; 32]>,
    pub transparent_inputs: u32,
    pub transparent_outputs: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompactBlock {
    pub height: u64,
    pub hash: [u8; 32],
    pub prev_hash: [u8; 32],
    pub timestamp: u64,
    pub note_tree_size: u64,
    pub nullifier_tree_size: u64,
    pub note_root: [u8; 32],
    pub nullifier_root: [u8; 32],
    pub value_pools_root: [u8; 32],
    pub turnstile_root: [u8; 32],
    pub validator_set_root: [u8; 32],
    pub txs: Vec<CompactTx>,
}

impl CompactBlock {
    /// Canonical bytes used for byte-for-byte `Fetch == State` parity checks.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(b"LECCMP1\0");
        out.extend_from_slice(&self.height.to_le_bytes());
        out.extend_from_slice(&self.hash);
        out.extend_from_slice(&self.prev_hash);
        out.extend_from_slice(&self.timestamp.to_le_bytes());
        out.extend_from_slice(&self.note_tree_size.to_le_bytes());
        out.extend_from_slice(&self.nullifier_tree_size.to_le_bytes());
        out.extend_from_slice(&self.note_root);
        out.extend_from_slice(&self.nullifier_root);
        out.extend_from_slice(&self.value_pools_root);
        out.extend_from_slice(&self.turnstile_root);
        out.extend_from_slice(&self.validator_set_root);
        out.extend_from_slice(&(self.txs.len() as u32).to_le_bytes());
        for tx in &self.txs {
            out.extend_from_slice(&tx.txid);
            out.extend_from_slice(&tx.wtxid);
            out.extend_from_slice(&tx.fee_lem.to_le_bytes());
            out.extend_from_slice(&tx.action_slots.to_le_bytes());
            out.extend_from_slice(&tx.transparent_inputs.to_le_bytes());
            out.extend_from_slice(&tx.transparent_outputs.to_le_bytes());
            out.extend_from_slice(&(tx.actions.len() as u16).to_le_bytes());
            for a in &tx.actions {
                out.extend_from_slice(&a.cmx);
                out.extend_from_slice(&a.nullifier);
                out.extend_from_slice(&a.ephemeral_key);
                out.push(a.view_tag);
                out.extend_from_slice(&(a.enc_ciphertext_prefix.len() as u16).to_le_bytes());
                out.extend_from_slice(&a.enc_ciphertext_prefix);
            }
            out.extend_from_slice(&(tx.nullifiers.len() as u16).to_le_bytes());
            for nf in &tx.nullifiers {
                out.extend_from_slice(nf);
            }
        }
        out
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SubtreeRootEntry {
    pub pool_id: u8,
    pub subtree_index: u32,
    pub root: [u8; 32],
    pub completing_height: u64,
    pub completing_hash: [u8; 32],
    pub leaf_count: u64,
}

impl SubtreeRootEntry {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(85);
        out.push(self.pool_id);
        out.extend_from_slice(&self.subtree_index.to_le_bytes());
        out.extend_from_slice(&self.root);
        out.extend_from_slice(&self.completing_height.to_le_bytes());
        out.extend_from_slice(&self.completing_hash);
        out.extend_from_slice(&self.leaf_count.to_le_bytes());
        out
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NullifierEntry {
    pub nullifier: [u8; 32],
    pub height: u64,
    pub tx_index: u32,
    pub action_index: u32,
}

/// One indexed block. Everything needed for state-pinned responses and parity gates.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlockRecord {
    pub height: u64,
    pub hash: [u8; 32],
    pub prev_hash: [u8; 32],
    pub timestamp: u64,
    pub epoch: u32,
    pub tx_commitment: [u8; 32],
    pub note_root: [u8; 32],
    pub nullifier_root: [u8; 32],
    pub turnstile_root: [u8; 32],
    pub value_pools_root: [u8; 32],
    pub validator_set_root: [u8; 32],
    pub subtree_roots_digest: [u8; 32],
    pub finalized_epoch: u32,
    pub finalized_hash: [u8; 32],
    pub note_tree_size: u64,
    pub nullifier_tree_size: u64,
    pub compact: CompactBlock,
    pub subtree_roots: Vec<SubtreeRootEntry>,
    pub turnstile: TurnstileState,
    pub fee_schedule: FeeSchedule,
    pub header_bytes: Vec<u8>,
    pub finality_state: FinalityState,
    pub provenance: Provenance,
    /// Source's latest finalized checkpoint at ingest time (for indexer finality state).
    pub finalized_record: Option<lec_storage::FinalizedRecord>,
}

impl BlockRecord {
    pub fn from_index_data(d: IndexBlockData, provenance: Provenance) -> Result<Self, IndexError> {
        let mut compact_txs = Vec::with_capacity(d.txs.len());
        for tx in &d.txs {
            let key = wtxid64_for_tx(tx);
            let actions: Vec<CompactAction> = tx
                .actions
                .iter()
                .map(|a| CompactAction {
                    cmx: a.cmx,
                    nullifier: a.nullifier,
                    ephemeral_key: a.ephemeral_key,
                    view_tag: a.view_tag,
                    enc_ciphertext_prefix: a.enc_ciphertext_prefix.clone(),
                })
                .collect();
            let mut nullifiers = tx.nullifiers.clone();
            if nullifiers.is_empty() {
                for a in &actions {
                    if a.nullifier != [0u8; 32] {
                        nullifiers.push(a.nullifier);
                    }
                }
            }
            compact_txs.push(CompactTx {
                txid: tx.txid,
                wtxid: key.wtxid(),
                fee_lem: tx.fee_lem,
                action_slots: tx.action_slots,
                actions,
                nullifiers,
                transparent_inputs: tx.transparent_inputs,
                transparent_outputs: tx.transparent_outputs,
            });
        }
        let compact = CompactBlock {
            height: d.height,
            hash: d.hash,
            prev_hash: d.prev_hash,
            timestamp: d.timestamp,
            note_tree_size: d.note_tree_size,
            nullifier_tree_size: d.nullifier_tree_size,
            note_root: d.note_root,
            nullifier_root: d.nullifier_root,
            value_pools_root: d.value_pools_root,
            turnstile_root: d.turnstile_root,
            validator_set_root: d.validator_set_root,
            txs: compact_txs,
        };
        let subtree_roots: Vec<SubtreeRootEntry> = d
            .subtree_roots
            .into_iter()
            .map(|s| SubtreeRootEntry {
                pool_id: s.pool_id,
                subtree_index: s.subtree_index,
                root: s.root,
                completing_height: s.completing_height,
                completing_hash: s.completing_hash,
                leaf_count: s.leaf_count,
            })
            .collect();
        Ok(BlockRecord {
            height: d.height,
            hash: d.hash,
            prev_hash: d.prev_hash,
            timestamp: d.timestamp,
            epoch: d.epoch,
            tx_commitment: d.tx_commitment,
            note_root: d.note_root,
            nullifier_root: d.nullifier_root,
            turnstile_root: d.turnstile_root,
            value_pools_root: d.value_pools_root,
            validator_set_root: d.validator_set_root,
            subtree_roots_digest: d.subtree_roots_digest,
            finalized_epoch: d.finalized_epoch,
            finalized_hash: d.finalized_hash,
            note_tree_size: d.note_tree_size,
            nullifier_tree_size: d.nullifier_tree_size,
            compact,
            subtree_roots,
            turnstile: d.turnstile,
            fee_schedule: d.fee_schedule,
            header_bytes: d.header_bytes,
            finality_state: FinalityState::PowUnfinalized,
            provenance,
            finalized_record: d.finalized_record,
        })
    }

    /// Canonical bytes for parity comparison (all consensus/indexed fields except the
    /// provenance label itself).
    pub fn parity_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(b"LECREC1\0");
        out.extend_from_slice(&self.header_bytes);
        out.extend_from_slice(&self.compact.encode());
        out.extend_from_slice(&(self.subtree_roots.len() as u32).to_le_bytes());
        for s in &self.subtree_roots {
            out.extend_from_slice(&s.encode());
        }
        out.extend_from_slice(&self.turnstile.transparent_supply.to_le_bytes());
        out.extend_from_slice(&self.turnstile.shielded_pool_supply.to_le_bytes());
        out.extend_from_slice(&self.turnstile.lockbox_supply.to_le_bytes());
        out.extend_from_slice(&self.turnstile.total_supply.to_le_bytes());
        out.extend_from_slice(&self.turnstile.cumulative_issuance.to_le_bytes());
        out.extend_from_slice(&self.turnstile.cumulative_fees.to_le_bytes());
        out.extend_from_slice(&self.turnstile.epoch_enc_key_commitment);
        out.extend_from_slice(&self.turnstile.turnstile_root);
        out.extend_from_slice(&self.turnstile.height.to_le_bytes());
        out.extend_from_slice(&self.turnstile.epoch.to_le_bytes());
        out.push(self.fee_schedule.step());
        out.extend_from_slice(&self.fee_schedule.marginal_fee_lem().to_le_bytes());
        out.extend_from_slice(&self.fee_schedule.blocks_in_interval().to_le_bytes());
        out.extend_from_slice(&self.finalized_epoch.to_le_bytes());
        out.extend_from_slice(&self.finalized_hash);
        out.extend_from_slice(&self.subtree_roots_digest);
        out.push(self.finality_state_byte());
        match &self.finalized_record {
            Some(f) => {
                out.push(1);
                out.extend_from_slice(&f.epoch.to_le_bytes());
                out.extend_from_slice(&f.height.to_le_bytes());
                out.extend_from_slice(&f.hash);
                out.extend_from_slice(&f.certificate_digest);
            }
            None => out.push(0),
        }
        out
    }

    pub fn finality_state_byte(&self) -> u8 {
        match self.finality_state {
            FinalityState::FinalizedQc => 1,
            FinalityState::PowUnfinalized => 0,
        }
    }
}

/// Transaction response record (never from mempool/stempool; block-confirmed only).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TxRecord {
    pub txid: [u8; 32],
    pub wtxid: [u8; 32],
    pub block_height: u64,
    pub block_hash: [u8; 32],
    pub tx_index: u32,
    pub fee_lem: u64,
    pub action_slots: u32,
    pub actions: Vec<CompactAction>,
    pub finality_state: FinalityState,
}

/// Pinned snapshot metadata attached to every response.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SnapshotInfo {
    pub height: u64,
    pub hash: [u8; 32],
    pub tree_size: u64,
    pub checkpoint_epoch: u32,
    pub provenance: Provenance,
}
