//! Full node engine tying `lec-state`, `lec-pow`, `lec-finality`, `lec-storage` and
//! `lec-circuits` (verification helper) together.

use crate::config::{initial_target, NodeConfig};
use crate::error::NodeError;
use crate::mempool::{
    default_embargo_deadline, wtxid64_for_tx, EncryptedEnvelope, EncryptedMempool, Stempool,
    StempoolEntry,
};
use crate::tx_codec::{decode_txs, encode_txs};
use lec_finality::{
    sticky_fork_choice, ChainHead, FinalityBook, ForkChoice, QuorumCertificate, ValidatorCandidate,
    ValidatorSnapshot,
};
use lec_net::Wtxid64;
use lec_pow::difficulty::difficulty_from_target;
use lec_pow::header::{BlockHeader, MTP_WINDOW};
use lec_pow::{lwma1_next_target, validate_header_timestamp, work_for_target, SOLUTION_BYTES};
use lec_primitives::constants::{B_VAL_LEM, EPOCH_BLOCKS, FINALITY_LAG_BLOCKS, LEM_PER_LEC};
use lec_primitives::fee::logical_actions;
use lec_primitives::fee::FeeSchedule;
use lec_primitives::hash;
use lec_primitives::turnstile::TurnstileState;
use lec_state::stf::{Block as StateBlock, ChainState, StateTx};
use lec_storage::{FinalizedRecord, SnapshotPayload, Storage, StoredBlock, SubtreeRootRecord};
use std::collections::BTreeMap;
use std::time::{SystemTime, UNIX_EPOCH};

const D_SUBTREE_DIGEST: &str = "LEC-v1-subtree-roots-digest";
const D_VALUE_POOLS: &str = "LEC-v1-value-pools";
const D_BLOCK_AUTH: &str = "LEC-v1-block-auth";
pub const VERSION_STRING: &str = "0.1.0-phase-b";

/// Result of submitting a valid block.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SubmitResult {
    pub accepted: bool,
    pub height: u64,
    pub hash: [u8; 32],
    pub pow_hash: [u8; 32],
    pub tx_count: usize,
    pub subsidy_lem: u64,
}

/// Mining block template returned by `getblocktemplate`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlockTemplate {
    pub height: u64,
    pub epoch: u32,
    pub timestamp: u64,
    pub target: [u8; 32],
    pub prev_hash: [u8; 32],
    pub header_prefix: Vec<u8>,
    pub nonce_offset: usize,
    pub txs: Vec<StateTx>,
    pub txs_hex: Vec<String>,
    pub payout_address: Option<String>,
    pub subsidy_lem: u64,
    pub bft_to_lockbox: bool,
}

/// All indexer-facing data for one block (state-pinned). Used by the indexer's
/// `StateBackend` (direct storage) and `FetchBackend` (JSON-RPC `getindexdata`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IndexBlockData {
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
    pub txs: Vec<StateTx>,
    pub subtree_roots: Vec<SubtreeRootRecord>,
    pub turnstile: TurnstileState,
    pub fee_schedule: FeeSchedule,
    /// Node storage's latest finalized checkpoint record (if any).
    pub finalized_record: Option<FinalizedRecord>,
    /// Canonical full consensus header bytes (for indexer PoW/header validation).
    pub header_bytes: Vec<u8>,
}

/// Full node state.
pub struct Node {
    pub config: NodeConfig,
    pub state: ChainState,
    pub finality: FinalityBook,
    pub storage: Storage,
    /// Public fluffed mempool only: RPC, block templates and P2P `/lec/tx/v1` read this.
    pub mempool: Vec<StateTx>,
    /// Private Dandelion++ stempool: RAM only, never exposed over RPC/indexer/template.
    pub stempool: Stempool,
    /// Threshold-sealed encrypted mempool queue (DEX/Intent lane, ≤32,768 B envelopes).
    pub encrypted_mempool: EncryptedMempool,
    pub version: &'static str,
    recent_headers: BTreeMap<u64, BlockHeader>,
}

impl Node {
    /// Initialize a brand-new data directory with the deterministic genesis block.
    pub fn init(config: NodeConfig) -> Result<Self, NodeError> {
        std::fs::create_dir_all(&config.data_dir).map_err(|e| NodeError::Io(e.to_string()))?;
        let store_dir = config.data_dir.join("store");
        let mut storage = Storage::open(&store_dir)?;
        if storage.tip_height().is_some() {
            return Err(NodeError::AlreadyInitialized);
        }
        let bootstrap_keys = config.resolved_bootstrap_keys()?;
        let policy = lec_finality::BootstrapPolicy::new(bootstrap_keys)
            .map_err(|_| NodeError::InvalidConfig("invalid bootstrap keys"))?;
        let genesis_time = config.genesis_time.unwrap_or_else(now_unix);
        let state = ChainState::genesis(config.network, config.consensus_branch, genesis_time);
        let boot_snap = ValidatorSnapshot::bootstrap(0, &policy.genesis_keys)?;
        let tx_commitment = ChainState::tx_commitment(&[]);
        let body = encode_txs(&[]);
        let block_auth = block_auth_commitment(&tx_commitment, &body);
        let header = BlockHeader {
            version: 1,
            network_id: config.network.network_id(),
            consensus_branch: config.consensus_branch,
            height: 0,
            epoch: 0,
            prev_hash: [0u8; 32],
            tx_commitment,
            block_auth_commitment: block_auth,
            note_root: state.note_tree.root(),
            nullifier_root: state.nullifier_imt.root(),
            subtree_roots_digest: subtree_roots_digest(&state)?,
            value_pools_root: value_pools_root(&state.turnstile),
            turnstile_root: state.turnstile.turnstile_root,
            validator_set_root: boot_snap.validator_set_root,
            finalized_epoch: 0,
            finalized_hash: [0u8; 32],
            timestamp: genesis_time,
            target: initial_target(config.network),
            nonce: [0u8; 32],
            equihash_solution: vec![0u8; SOLUTION_BYTES],
        };
        let genesis_hash = header.hash();
        let genesis_work = work_for_target(&header.target)?;
        let finality = FinalityBook::new(config.network.network_id(), genesis_hash, policy);
        let snapshot = SnapshotPayload {
            height: 0,
            hash: genesis_hash,
            state_blob: state.snapshot_bytes(),
            finality_blob: finality.snapshot_bytes(),
        };
        let stored = StoredBlock {
            height: 0,
            hash: genesis_hash,
            epoch: 0,
            timestamp: genesis_time,
            chainwork: genesis_work,
            header_bytes: header.to_bytes(),
            body_bytes: body,
            txids: Vec::new(),
            subtree_roots: Vec::new(),
            snapshot: None,
        };
        storage.commit_block(stored, Some(snapshot))?;
        let mut recent_headers = BTreeMap::new();
        recent_headers.insert(0, header);
        Ok(Node {
            config,
            state,
            finality,
            storage,
            mempool: Vec::new(),
            stempool: Stempool::default(),
            encrypted_mempool: EncryptedMempool::default(),
            version: VERSION_STRING,
            recent_headers,
        })
    }

    /// Open an initialized node from its data dir, restoring the latest snapshot and
    /// replaying any blocks committed after it.
    pub fn open(config: NodeConfig) -> Result<Self, NodeError> {
        let store_dir = config.data_dir.join("store");
        let storage = Storage::open(&store_dir)?;
        let tip = storage.tip_height().ok_or(NodeError::NotInitialized)?;
        let (state, finality) = decode_snapshot_at_or_below(&storage, tip)?;
        let (state, finality) = replay_blocks(&storage, state, finality, tip)?;
        if state.network != config.network || state.consensus_branch != config.consensus_branch {
            return Err(NodeError::InvalidConfig(
                "data dir network/branch != config",
            ));
        }
        let recent_headers = load_recent_headers(&storage, tip, 200)?;
        Ok(Node {
            config,
            state,
            finality,
            storage,
            mempool: Vec::new(),
            stempool: Stempool::default(),
            encrypted_mempool: EncryptedMempool::default(),
            version: VERSION_STRING,
            recent_headers,
        })
    }

    /// Recent cached header by height (for RPC/tests).
    pub fn recent_header(&self, height: u64) -> Option<&BlockHeader> {
        self.recent_headers.get(&height)
    }

    /// Current tip consensus header.
    pub fn tip_header(&self) -> Result<BlockHeader, NodeError> {
        let b = self.storage.tip_block().ok_or(NodeError::NotInitialized)?;
        Ok(BlockHeader::from_bytes(&b.header_bytes)?)
    }

    /// Current tip block record.
    pub fn tip_block(&self) -> Result<&StoredBlock, NodeError> {
        self.storage.tip_block().ok_or(NodeError::NotInitialized)
    }

    /// Current chainwork.
    pub fn chainwork(&self) -> u128 {
        self.storage.tip_block().map(|b| b.chainwork).unwrap_or(0)
    }

    /// Build a block template for the miner. `payout_address` is an **address only**
    /// (never a spend/view key); the node binds it to template metadata.
    pub fn get_block_template(
        &mut self,
        payout_address: Option<String>,
    ) -> Result<BlockTemplate, NodeError> {
        let parent_stored = self
            .storage
            .tip_block()
            .ok_or(NodeError::NotInitialized)?
            .clone();
        let parent = BlockHeader::from_bytes(&parent_stored.header_bytes)?;
        let height = parent.height + 1;
        let epoch = (height / EPOCH_BLOCKS) as u32;
        let now = now_unix();
        let parent_time = parent.timestamp;
        let mut timestamp = now.max(parent_time.saturating_add(1));
        let times = recent_timestamps(&self.storage, parent.height, MTP_WINDOW)?;
        // Stay within future drift. If parent+1 would exceed local+90 (clock skew),
        // fail closed instead of emitting an invalid template.
        if timestamp > now.saturating_add(lec_pow::MAX_FUTURE_DRIFT_SECONDS) {
            timestamp = now;
        }
        validate_header_timestamp(timestamp, &times, now)?;

        // Deterministic epoch-boundary bootstrap handoff (Steering #298).
        let mut book = self.finality.clone();
        if height % EPOCH_BLOCKS == 0 {
            evaluate_epoch_boundary(&self.state, epoch, &mut book);
        }

        let target = expected_next_target(&self.storage, &parent)?;
        let policy_lockbox = book.policy.is_bootstrap_epoch(epoch);

        // Select mempool transactions sequentially against a probe state.
        let selected = self.select_mempool_txs(height, timestamp, policy_lockbox)?;
        let mut post = self.state.clone();
        let state_block =
            post.build_block_with_policy(height, timestamp, selected.clone(), policy_lockbox)?;
        post.apply_block_with_policy(&state_block, policy_lockbox)?;

        let validator_root = expected_validator_set_root(epoch, &self.state, &book)?;
        let (fin_epoch, fin_hash) = match &book.finalized {
            Some(f) => (f.epoch, f.hash),
            None => (0, [0u8; 32]),
        };
        let txs_hex: Vec<String> = selected
            .iter()
            .map(crate::tx_codec::encode_tx_hex)
            .collect();
        let body = encode_txs(&selected);
        let header = BlockHeader {
            version: 1,
            network_id: self.config.network.network_id(),
            consensus_branch: self.config.consensus_branch,
            height,
            epoch,
            prev_hash: parent.hash(),
            tx_commitment: state_block.header.tx_root,
            block_auth_commitment: block_auth_commitment(&state_block.header.tx_root, &body),
            note_root: post.note_tree.root(),
            nullifier_root: post.nullifier_imt.root(),
            subtree_roots_digest: subtree_roots_digest(&post)?,
            value_pools_root: value_pools_root(&post.turnstile),
            turnstile_root: post.turnstile.turnstile_root,
            validator_set_root: validator_root,
            finalized_epoch: fin_epoch,
            finalized_hash: fin_hash,
            timestamp,
            target,
            nonce: [0u8; 32],
            equihash_solution: vec![0u8; SOLUTION_BYTES],
        };
        Ok(BlockTemplate {
            height,
            epoch,
            timestamp,
            target,
            prev_hash: parent.hash(),
            header_prefix: header.header_without_solution_bytes(),
            nonce_offset: lec_pow::header::NONCE_OFFSET,
            txs: selected,
            txs_hex,
            payout_address,
            subsidy_lem: lec_primitives::tokenomics::block_subsidy_lem(height),
            bft_to_lockbox: policy_lockbox,
        })
    }

    fn select_mempool_txs(
        &self,
        height: u64,
        timestamp: u64,
        bft_to_lockbox: bool,
    ) -> Result<Vec<StateTx>, NodeError> {
        let mut selected: Vec<StateTx> = Vec::new();
        let mut probe = self.state.clone();
        for tx in &self.mempool {
            let mut trial = selected.clone();
            trial.push(tx.clone());
            let Ok(block) =
                probe.build_block_with_policy(height, timestamp, trial.clone(), bft_to_lockbox)
            else {
                continue;
            };
            if probe
                .apply_block_with_policy(&block, bft_to_lockbox)
                .is_ok()
            {
                selected = trial;
            }
        }
        Ok(selected)
    }

    /// Validate and apply a submitted block. Enforces PoW, LWMA-1 target, MTP(11) /
    /// future drift, finalized-checkpoint linkage, bootstrap validator set, state roots,
    /// and Turnstile invariants.
    pub fn submit_block(
        &mut self,
        header: &BlockHeader,
        txs: Vec<StateTx>,
    ) -> Result<SubmitResult, NodeError> {
        let parent_stored = self
            .storage
            .tip_block()
            .ok_or(NodeError::NotInitialized)?
            .clone();
        let parent = BlockHeader::from_bytes(&parent_stored.header_bytes)?;
        header.validate_link(&parent)?;
        if header.version != 1 {
            return Err(NodeError::InvalidRequest(
                "unsupported block header version",
            ));
        }
        if header.network_id != self.config.network.network_id()
            || header.consensus_branch != self.config.consensus_branch
        {
            return Err(NodeError::Header(lec_pow::HeaderError::WrongNetwork));
        }
        // Timestamp: MTP(11) + local+90s.
        let times = recent_timestamps(&self.storage, parent.height, MTP_WINDOW)?;
        header.validate_timestamp(&times, now_unix())?;

        // Epoch-boundary bootstrap handoff on a clone.
        let epoch = header.epoch;
        let mut book = self.finality.clone();
        if header.height.is_multiple_of(EPOCH_BLOCKS) {
            evaluate_epoch_boundary(&self.state, epoch, &mut book);
        }

        // LWMA-1 expected target + Equihash PoW.
        let expected_target = expected_next_target(&self.storage, &parent)?;
        let pow_hash = header.validate_pow(&expected_target)?;

        // Finalized checkpoint linkage.
        let (fin_epoch, fin_hash) = match &book.finalized {
            Some(f) => (f.epoch, f.hash),
            None => (0, [0u8; 32]),
        };
        if header.finalized_epoch != fin_epoch || header.finalized_hash != fin_hash {
            return Err(NodeError::InvalidRequest(
                "header finalized checkpoint != node finality",
            ));
        }
        // Bootstrap / post-handoff validator set root.
        let validator_root = expected_validator_set_root(epoch, &self.state, &book)?;
        if header.validator_set_root != validator_root {
            return Err(NodeError::InvalidRequest("validator_set_root mismatch"));
        }

        // Transaction commitment + block auth commitment.
        let computed_tx = ChainState::tx_commitment(&txs);
        if header.tx_commitment != computed_tx {
            return Err(NodeError::InvalidRequest("tx_commitment mismatch"));
        }
        let body = encode_txs(&txs);
        if header.block_auth_commitment != block_auth_commitment(&computed_tx, &body) {
            return Err(NodeError::InvalidRequest("block_auth_commitment mismatch"));
        }

        // Rebuild the STF block on a probe state and compare every root.
        let policy_lockbox = book.policy.is_bootstrap_epoch(epoch);
        let mut post = self.state.clone();
        let state_block = post.build_block_with_policy(
            header.height,
            header.timestamp,
            txs.clone(),
            policy_lockbox,
        )?;
        if state_block.header.tx_root != header.tx_commitment
            || state_block.header.note_root != header.note_root
            || state_block.header.nullifier_root != header.nullifier_root
            || state_block.header.turnstile_root != header.turnstile_root
        {
            return Err(NodeError::InvalidRequest("state root mismatch"));
        }
        let delta = post.apply_block_with_policy(&state_block, policy_lockbox)?;
        if subtree_roots_digest(&post)? != header.subtree_roots_digest {
            return Err(NodeError::InvalidRequest("subtree_roots_digest mismatch"));
        }
        if value_pools_root(&post.turnstile) != header.value_pools_root {
            return Err(NodeError::InvalidRequest("value_pools_root mismatch"));
        }
        if post.turnstile.turnstile_root != header.turnstile_root
            || post.note_tree.root() != header.note_root
            || post.nullifier_imt.root() != header.nullifier_root
        {
            return Err(NodeError::InvalidRequest("post-state root mismatch"));
        }

        // New depth-16 subtree roots completed by this block.
        let before_count = self.state.note_tree.subtree_count();
        let new_roots: Vec<SubtreeRootRecord> = post
            .note_tree
            .subtree_roots(before_count, u16::MAX)
            .into_iter()
            .map(|sr| SubtreeRootRecord {
                pool_id: sr.pool_id,
                subtree_index: sr.subtree_index,
                root: sr.root,
                completing_height: sr.completing_height,
                completing_hash: sr.completing_hash,
                leaf_count: sr.leaf_count,
            })
            .collect();

        let block_hash = header.hash();
        let chainwork = parent_stored
            .chainwork
            .saturating_add(work_for_target(&header.target)?);
        let txids: Vec<[u8; 32]> = txs.iter().map(|t| t.txid).collect();
        let snapshot = if header
            .height
            .is_multiple_of(self.config.snapshot_every.max(1))
        {
            Some(SnapshotPayload {
                height: header.height,
                hash: block_hash,
                state_blob: post.snapshot_bytes(),
                finality_blob: book.snapshot_bytes(),
            })
        } else {
            None
        };
        let stored = StoredBlock {
            height: header.height,
            hash: block_hash,
            epoch: header.epoch,
            timestamp: header.timestamp,
            chainwork,
            header_bytes: header.to_bytes(),
            body_bytes: body,
            txids: txids.clone(),
            subtree_roots: new_roots,
            snapshot: None,
        };
        self.storage.commit_block(stored, snapshot)?;

        // Commit in-memory state.
        self.state = post;
        self.finality = book;
        self.mempool.retain(|tx| !txids.contains(&tx.txid));
        self.recent_headers.insert(header.height, header.clone());
        let cutoff = header.height.saturating_sub(200);
        self.recent_headers.retain(|h, _| *h >= cutoff);

        Ok(SubmitResult {
            accepted: true,
            height: header.height,
            hash: block_hash,
            pow_hash,
            tx_count: txs.len(),
            subsidy_lem: delta.subsidy_lem,
        })
    }

    /// Add a raw tx summary to the mempool (txid must be unique, fee exact, not expired).
    pub fn send_raw_transaction(&mut self, tx: StateTx) -> Result<[u8; 32], NodeError> {
        if tx.txid == [0u8; 32] {
            return Err(NodeError::InvalidRequest("zero txid"));
        }
        if self.storage.has_txid(&tx.txid)
            || self.mempool.iter().any(|existing| existing.txid == tx.txid)
        {
            return Err(NodeError::InvalidRequest("duplicate txid"));
        }
        let next_height = self.state.tip_height + 1;
        if tx.expiry_height != 0 && next_height > tx.expiry_height {
            return Err(NodeError::State(lec_state::StateError::TransactionExpired));
        }
        let logical = logical_actions(
            tx.action_slots,
            tx.transparent_inputs,
            tx.transparent_outputs,
        );
        self.state
            .fee_schedule
            .check_exact_fee(tx.fee_lem, logical)
            .map_err(|_| NodeError::InvalidRequest("fee != exact ZIP-317 fee"))?;
        self.mempool.push(tx.clone());
        Ok(tx.txid)
    }

    /// Validate a transaction's fee/expiry/duplicate rules without adding it to the
    /// public mempool (shared by private/stem paths).
    fn validate_tx_locally(&self, tx: &StateTx) -> Result<(), NodeError> {
        if tx.txid == [0u8; 32] {
            return Err(NodeError::InvalidRequest("zero txid"));
        }
        if self.storage.has_txid(&tx.txid)
            || self.mempool.iter().any(|existing| existing.txid == tx.txid)
        {
            return Err(NodeError::InvalidRequest("duplicate txid"));
        }
        let next_height = self.state.tip_height + 1;
        if tx.expiry_height != 0 && next_height > tx.expiry_height {
            return Err(NodeError::State(lec_state::StateError::TransactionExpired));
        }
        let logical = logical_actions(
            tx.action_slots,
            tx.transparent_inputs,
            tx.transparent_outputs,
        );
        self.state
            .fee_schedule
            .check_exact_fee(tx.fee_lem, logical)
            .map_err(|_| NodeError::InvalidRequest("fee != exact ZIP-317 fee"))?;
        Ok(())
    }

    /// Submit a private transaction to the Dandelion++ stempool. Stem transactions are
    /// **never** inserted into the public mempool, never returned by RPC, never used in
    /// block templates and never sent on `/lec/tx/v1`. They enter the public path only
    /// after embargo expiry via `fluff_due_stempool`.
    pub fn submit_private_transaction(
        &mut self,
        tx: StateTx,
        now: u64,
    ) -> Result<Wtxid64, NodeError> {
        self.validate_tx_locally(&tx)?;
        let key = wtxid64_for_tx(&tx);
        if self.stempool.contains(&key) || self.stempool.contains_txid(&tx.txid) {
            return Err(NodeError::InvalidRequest("duplicate stempool tx"));
        }
        let tx_bytes = crate::tx_codec::encode_tx(&tx);
        let deadline = default_embargo_deadline(&key, now);
        self.stempool.insert(StempoolEntry {
            key,
            tx,
            tx_bytes,
            received_at: now,
            embargo_deadline: deadline,
            stem_epoch: now / 600,
            hop_count: 0,
        });
        Ok(key)
    }

    /// Accept an inbound Dandelion StemTx (received over `/lec/dandelion/v1`). Stores
    /// the tx in the private stempool only; never in public mempool.
    pub fn receive_stem_transaction(
        &mut self,
        tx: StateTx,
        stem_epoch: u64,
        hop_count: u8,
        embargo_deadline: u64,
        now: u64,
    ) -> Result<Wtxid64, NodeError> {
        self.validate_tx_locally(&tx)?;
        let key = wtxid64_for_tx(&tx);
        if self.stempool.contains(&key) || self.stempool.contains_txid(&tx.txid) {
            return Ok(key);
        }
        let tx_bytes = crate::tx_codec::encode_tx(&tx);
        let deadline = if embargo_deadline == 0 {
            default_embargo_deadline(&key, now)
        } else {
            embargo_deadline
        };
        self.stempool.insert(StempoolEntry {
            key,
            tx,
            tx_bytes,
            received_at: now,
            embargo_deadline: deadline,
            stem_epoch,
            hop_count,
        });
        Ok(key)
    }

    /// Expire stempool embargoes: due stem txs are fluffed into the public mempool
    /// (validated with exact-fee/dedup rules). Returns keys that entered public mempool.
    pub fn fluff_due_stempool(&mut self, now: u64) -> Vec<Wtxid64> {
        let due = self.stempool.drain_due(now);
        let mut out = Vec::new();
        for entry in due {
            if self.send_raw_transaction(entry.tx).is_ok() {
                out.push(entry.key);
            }
        }
        out
    }

    /// Public mempool txids only (never stempool).
    pub fn public_mempool_txids(&self) -> Vec<[u8; 32]> {
        self.mempool.iter().map(|tx| tx.txid).collect()
    }

    /// Public mempool stats only (count/bytes); stempool is deliberately excluded.
    pub fn public_mempool_stats(&self) -> (usize, u64) {
        let bytes: usize = self
            .mempool
            .iter()
            .map(|tx| crate::tx_codec::encode_tx(tx).len())
            .sum();
        (self.mempool.len(), bytes as u64)
    }

    /// Enqueue an encrypted lane envelope (DEX/Intent) for `current_epoch`.
    pub fn submit_encrypted_envelope(
        &mut self,
        envelope: EncryptedEnvelope,
        current_epoch: u32,
    ) -> Result<[u8; 32], NodeError> {
        Ok(self.encrypted_mempool.submit(envelope, current_epoch)?)
    }

    /// Indexer-facing state-pinned data for a committed block.
    pub fn index_block_data(&self, height: u64) -> Result<IndexBlockData, NodeError> {
        index_block_data_from_storage(&self.storage, height)
    }

    /// Atomic reorg rollback to `target_height` (inclusive). Rejected below finalized.
    /// Restores ChainState (NCT, IMT, AnchorRing, Turnstile, validators) from the latest
    /// snapshot at or below the target and replays the remaining blocks.
    pub fn rollback_to(
        &mut self,
        target_height: u64,
    ) -> Result<lec_storage::RollbackSummary, NodeError> {
        let summary = self.storage.rollback_to(target_height)?;
        let (state, finality) = decode_snapshot_at_or_below(&self.storage, target_height)?;
        let (state, finality) = replay_blocks(&self.storage, state, finality, target_height)?;
        self.state = state;
        self.finality = finality;
        // Stempool and encrypted mempool are RAM-only privacy state and are deliberately
        // preserved across non-finalized reorgs (no leak, no premature loss).
        let new_tip = self.storage.tip_height().unwrap_or(0);
        self.recent_headers = load_recent_headers(&self.storage, new_tip, 200)?;
        Ok(summary)
    }

    /// Sticky fork-choice wrapper against the latest finality certificate.
    pub fn fork_choice_for(&self, candidate: &ChainHead) -> ForkChoice {
        let tip = self
            .storage
            .tip_block()
            .map(|b| ChainHead {
                hash: b.hash,
                height: b.height,
                chainwork: b.chainwork,
                extends_finalized: true,
            })
            .unwrap_or(ChainHead {
                hash: [0u8; 32],
                height: 0,
                chainwork: 0,
                extends_finalized: true,
            });
        sticky_fork_choice(&tip, candidate, self.finality.finalized.as_ref())
    }

    /// Verify and insert a finality certificate that extends the current finalized
    /// checkpoint. Persists the finalized record in storage.
    pub fn finalize_with_certificate(
        &mut self,
        cert: &QuorumCertificate,
    ) -> Result<bool, NodeError> {
        let snapshot = committee_snapshot(cert.epoch, &self.state, &self.finality)?;
        let advanced = self.finality.insert_certificate(cert, &snapshot)?;
        if advanced {
            if let Some(fin) = &self.finality.finalized {
                self.storage.set_finalized(FinalizedRecord {
                    epoch: fin.epoch,
                    height: fin.height,
                    hash: fin.hash,
                    certificate_digest: fin.certificate_digest,
                })?;
            }
        }
        Ok(advanced)
    }

    /// Number of active bonded validators (`bond >= B_val`, non-tombstone, activation
    /// epoch reached) at `epoch`.
    pub fn bonded_validator_count(&self, epoch: u32) -> usize {
        self.state
            .validators
            .values()
            .filter(|v| !v.tombstone && v.bond_lem >= B_VAL_LEM && v.activation_epoch <= epoch)
            .count()
    }

    /// Convenience info snapshot for RPC/CLI.
    pub fn info_map(&self) -> Vec<(&'static str, String)> {
        let tip_h = self.storage.tip_height().unwrap_or(0);
        let tip_hash = self
            .storage
            .tip_block()
            .map(|b| hex::encode(b.hash))
            .unwrap_or_default();
        let (fin_epoch, fin_height, fin_hash) = match &self.finality.finalized {
            Some(f) => (f.epoch, f.height, hex::encode(f.hash)),
            None => (0, 0, String::new()),
        };
        vec![
            ("version", self.version.to_string()),
            ("network", format!("{:?}", self.config.network)),
            ("height", tip_h.to_string()),
            ("hash", tip_hash),
            ("finalized_epoch", fin_epoch.to_string()),
            ("finalized_height", fin_height.to_string()),
            ("finalized_hash", fin_hash),
            ("mempool_count", self.mempool.len().to_string()),
            (
                "bootstrap",
                self.finality
                    .policy
                    .is_bootstrap_epoch((tip_h / EPOCH_BLOCKS) as u32)
                    .to_string(),
            ),
            (
                "bootstrap_end_epoch",
                self.finality.policy.bootstrap_end_epoch.to_string(),
            ),
            (
                "bootstrap_handed_off",
                self.finality.policy.handed_off.to_string(),
            ),
            ("rpc_bind", self.config.rpc_bind.to_string()),
            ("lec_per_lem", LEM_PER_LEC.to_string()),
        ]
    }
}

// ---------------------------------------------------------------------------------------------
// Pure helper functions
// ---------------------------------------------------------------------------------------------

pub fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub fn block_auth_commitment(tx_commitment: &[u8; 32], body: &[u8]) -> [u8; 32] {
    let body_hash = blake3::hash(body);
    hash::domain_hash(D_BLOCK_AUTH, &[tx_commitment, body_hash.as_bytes()])
}

/// Iterate all depth-16 subtree roots in pages.
pub fn all_subtree_roots(
    tree: &lec_state::merkle::NoteCommitmentTree,
) -> Vec<lec_state::merkle::SubtreeRoot> {
    let mut out = Vec::new();
    let mut start = 0u32;
    loop {
        let page = tree.subtree_roots(start, 512);
        if page.is_empty() {
            break;
        }
        let last = page.last().unwrap().subtree_index;
        out.extend(page);
        if last == u32::MAX {
            break;
        }
        start = last.saturating_add(1);
    }
    out
}

pub fn subtree_roots_digest(state: &ChainState) -> Result<[u8; 32], NodeError> {
    let roots = all_subtree_roots(&state.note_tree);
    let mut parts: Vec<Vec<u8>> = Vec::with_capacity(roots.len() + 1);
    parts.push((roots.len() as u32).to_le_bytes().to_vec());
    for sr in &roots {
        let mut b = Vec::with_capacity(1 + 4 + 32 + 8 + 32 + 8);
        b.push(sr.pool_id);
        b.extend_from_slice(&sr.subtree_index.to_le_bytes());
        b.extend_from_slice(&sr.root);
        b.extend_from_slice(&sr.completing_height.to_le_bytes());
        b.extend_from_slice(&sr.completing_hash);
        b.extend_from_slice(&sr.leaf_count.to_le_bytes());
        parts.push(b);
    }
    let refs: Vec<&[u8]> = parts.iter().map(|p| p.as_slice()).collect();
    Ok(hash::domain_hash(D_SUBTREE_DIGEST, &refs))
}

pub fn value_pools_root(t: &lec_primitives::turnstile::TurnstileState) -> [u8; 32] {
    let transparent = t.transparent_supply.to_le_bytes();
    let shielded = t.shielded_pool_supply.to_le_bytes();
    let lockbox = t.lockbox_supply.to_le_bytes();
    let total = t.total_supply.to_le_bytes();
    let issued = t.cumulative_issuance.to_le_bytes();
    let fees = t.cumulative_fees.to_le_bytes();
    hash::domain_hash(
        D_VALUE_POOLS,
        &[
            &transparent,
            &shielded,
            &lockbox,
            &total,
            &issued,
            &fees,
            &t.turnstile_root,
        ],
    )
}

pub fn validator_candidates(state: &ChainState) -> Vec<ValidatorCandidate> {
    state
        .validators
        .values()
        .map(|v| ValidatorCandidate {
            pubkey: v.pubkey,
            bond_lem: v.bond_lem,
            registration_height: v.activation_epoch as u64 * EPOCH_BLOCKS,
            activation_epoch: v.activation_epoch,
            tombstone: v.tombstone,
        })
        .collect()
}

/// Build the canonical validator snapshot for `epoch`: bootstrap keys during genesis
/// bootstrap; bonded validators (with genesis bootstrap keys permanently excluded) after
/// handoff.
pub fn committee_snapshot(
    epoch: u32,
    state: &ChainState,
    book: &FinalityBook,
) -> Result<ValidatorSnapshot, NodeError> {
    if book.policy.is_bootstrap_epoch(epoch) {
        Ok(ValidatorSnapshot::bootstrap(
            epoch,
            &book.policy.genesis_keys,
        )?)
    } else {
        let mut candidates = validator_candidates(state);
        candidates.retain(|c| !book.policy.is_genesis_bootstrap_key(&c.pubkey));
        Ok(ValidatorSnapshot::from_candidates(epoch, &candidates)?)
    }
}

/// Expected validator-set root at `epoch` under the bootstrap policy.
pub fn expected_validator_set_root(
    epoch: u32,
    state: &ChainState,
    book: &FinalityBook,
) -> Result<[u8; 32], NodeError> {
    Ok(committee_snapshot(epoch, state, book)?.validator_set_root)
}

/// Evaluate the auto-sunset handoff at an epoch boundary on a cloned policy.
pub fn evaluate_epoch_boundary(state: &ChainState, epoch: u32, book: &mut FinalityBook) {
    if book.policy.handed_off || epoch < book.policy.bootstrap_end_epoch {
        return;
    }
    let bonded = state
        .validators
        .values()
        .filter(|v| !v.tombstone && v.bond_lem >= B_VAL_LEM && v.activation_epoch <= epoch)
        .count();
    let outcome = book.evaluate_bootstrap_handoff(epoch, bonded);
    let _ = outcome;
}

fn recent_timestamps(
    storage: &Storage,
    tip_height: u64,
    count: usize,
) -> Result<Vec<u64>, NodeError> {
    let start = tip_height.saturating_sub(count as u64 - 1);
    let mut out = Vec::new();
    for h in start..=tip_height {
        if let Some(b) = storage.block_by_height(h) {
            let header = BlockHeader::from_bytes(&b.header_bytes)?;
            out.push(header.timestamp);
        }
    }
    Ok(out)
}

fn expected_next_target(storage: &Storage, parent: &BlockHeader) -> Result<[u8; 32], NodeError> {
    let parent_diff = difficulty_from_target(&parent.target)?;
    // LWMA-1 uses at most N+1 = 61 timestamps ending at the parent.
    let count = (lec_primitives::constants::LWMA1_N as usize) + 1;
    let times = recent_timestamps(storage, parent.height, count)?;
    Ok(lwma1_next_target(parent_diff, &times)?)
}

fn decode_snapshot_at_or_below(
    storage: &Storage,
    height: u64,
) -> Result<(ChainState, FinalityBook), NodeError> {
    let Some(snap) = storage.latest_snapshot_at_or_below(height)? else {
        return Err(NodeError::Storage(lec_storage::StorageError::Corrupt(
            "no state snapshot available for replay".into(),
        )));
    };
    let state = ChainState::from_snapshot_bytes(&snap.state_blob)?;
    let finality = FinalityBook::from_snapshot_bytes(&snap.finality_blob)?;
    Ok((state, finality))
}

fn replay_blocks(
    storage: &Storage,
    mut state: ChainState,
    mut finality: FinalityBook,
    target_height: u64,
) -> Result<(ChainState, FinalityBook), NodeError> {
    let start = state.tip_height.saturating_add(1);
    if start > target_height {
        return Ok((state, finality));
    }
    for h in start..=target_height {
        let stored = storage.block_by_height(h).ok_or_else(|| {
            NodeError::Storage(lec_storage::StorageError::Corrupt(format!(
                "missing block {h} during replay"
            )))
        })?;
        let header = BlockHeader::from_bytes(&stored.header_bytes)?;
        let txs = decode_txs(&stored.body_bytes)?;
        let epoch = header.epoch;
        if h % EPOCH_BLOCKS == 0 {
            evaluate_epoch_boundary(&state, epoch, &mut finality);
        }
        let policy_lockbox = finality.policy.is_bootstrap_epoch(epoch);
        let mut post = state.clone();
        let state_block: StateBlock =
            post.build_block_with_policy(h, header.timestamp, txs, policy_lockbox)?;
        if state_block.header.tx_root != header.tx_commitment
            || state_block.header.note_root != header.note_root
            || state_block.header.turnstile_root != header.turnstile_root
            || state_block.header.nullifier_root != header.nullifier_root
        {
            return Err(NodeError::Storage(lec_storage::StorageError::Corrupt(
                "replay state root mismatch".into(),
            )));
        }
        post.apply_block_with_policy(&state_block, policy_lockbox)?;
        state = post;
    }
    Ok((state, finality))
}

fn load_recent_headers(
    storage: &Storage,
    tip: u64,
    count: u64,
) -> Result<BTreeMap<u64, BlockHeader>, NodeError> {
    let start = tip.saturating_sub(count.saturating_sub(1));
    let mut out = BTreeMap::new();
    for h in start..=tip {
        if let Some(b) = storage.block_by_height(h) {
            out.insert(h, BlockHeader::from_bytes(&b.header_bytes)?);
        }
    }
    Ok(out)
}

/// Reconstruct `ChainState` at `height` from the latest snapshot ≤ height and replay.
pub fn state_at_height(storage: &Storage, height: u64) -> Result<ChainState, NodeError> {
    let snap = storage
        .latest_snapshot_at_or_below(height)?
        .ok_or_else(|| {
            NodeError::Storage(lec_storage::StorageError::Corrupt(
                "no state snapshot available for index height".into(),
            ))
        })?;
    let state = ChainState::from_snapshot_bytes(&snap.state_blob)?;
    let finality = FinalityBook::from_snapshot_bytes(&snap.finality_blob)?;
    if state.tip_height >= height {
        return Ok(state);
    }
    let (state, _) = replay_blocks(storage, state, finality, height)?;
    Ok(state)
}

/// Build indexer data for a block directly from storage (StateBackend / RPC helper).
pub fn index_block_data_from_storage(
    storage: &Storage,
    height: u64,
) -> Result<IndexBlockData, NodeError> {
    let block = storage
        .block_by_height(height)
        .ok_or(NodeError::InvalidRequest("block not found"))?;
    let header = BlockHeader::from_bytes(&block.header_bytes)?;
    let txs = decode_txs(&block.body_bytes)?;
    let state = state_at_height(storage, height)?;
    Ok(IndexBlockData {
        height: header.height,
        hash: block.hash,
        prev_hash: header.prev_hash,
        timestamp: header.timestamp,
        epoch: header.epoch,
        tx_commitment: header.tx_commitment,
        note_root: header.note_root,
        nullifier_root: header.nullifier_root,
        turnstile_root: header.turnstile_root,
        value_pools_root: header.value_pools_root,
        validator_set_root: header.validator_set_root,
        subtree_roots_digest: header.subtree_roots_digest,
        finalized_epoch: header.finalized_epoch,
        finalized_hash: header.finalized_hash,
        note_tree_size: state.note_tree.size(),
        nullifier_tree_size: state.nullifier_imt.nullifier_count(),
        txs,
        subtree_roots: block.subtree_roots.clone(),
        turnstile: state.turnstile.clone(),
        fee_schedule: state.fee_schedule,
        finalized_record: storage.finalized().cloned(),
        header_bytes: block.header_bytes.clone(),
    })
}

// Keep FINALITY_LAG_BLOCKS referenced for tests/metrics.
pub const FINALITY_TRAILING_LAG: u64 = FINALITY_LAG_BLOCKS;
