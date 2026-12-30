//! Deterministic State Transition Function (Blueprint §4.6) with Turnstile invariants.
//!
//! `apply_block` executes in a fixed order:
//! 1. header pre-check (height, prev_hash, monotonically increasing time, limits);
//! 2. per-tx: expiry → exact ZIP-317 fee → anchor (`anchor_valid` + `AnchorRing` + AW-M-02)
//!    → nullifier IMT non-membership/insertion (`E-0601`) → note commitments append →
//!    value conservation + `value_balance` → Turnstile pool update + fee split;
//! 3. subsidy settlement (`0.25 LEC` tail from Halving 5, no lockbox jump);
//! 4. roots checked against the header (`note_root`, `nullifier_root`, `turnstile_root`),
//!    anchor ring update, header history archive, tip update.
//!
//! No wall clock and no network access: the block timestamp is the only time input.

use crate::anchor::{anchor_valid, AnchorRef, AnchorRing};
use crate::error::StateError;
use crate::imt::{IndexedMerkleTree, InsertOutcome};
use crate::merkle::NoteCommitmentTree;
use lec_crypto::field::fp_from_repr;
use lec_crypto::poseidon::hash_imt_node;
use lec_primitives::constants::*;
use lec_primitives::fee::{logical_actions, FeeError, FeeSchedule};
use lec_primitives::hash;
use lec_primitives::tokenomics::slash_split;
use lec_primitives::turnstile::{TurnstileError, TurnstileState, TxValueDelta};
use pasta_curves::Fp;
use std::collections::{BTreeMap, HashSet};

/// Roots committed in a block header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HeaderRoots {
    pub note_root: [u8; 32],
    pub nullifier_root: [u8; 32],
    pub turnstile_root: [u8; 32],
}

/// Block header (Phase A state reference subset).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BlockHeader {
    pub height: u64,
    pub time: u64,
    pub prev_hash: [u8; 32],
    pub tx_root: [u8; 32],
    pub note_root: [u8; 32],
    pub nullifier_root: [u8; 32],
    pub turnstile_root: [u8; 32],
}

/// Compact per-action data retained for block-level indexing/CompactBlock responses.
/// The STF itself operates on the nullifier/commitment summary; wallets/indexer use
/// these canonical fields (already present in the Phase A `Action` wire format).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StateAction {
    pub cmx: [u8; 32],
    pub nullifier: [u8; 32],
    pub ephemeral_key: [u8; 32],
    pub view_tag: u8,
    pub enc_ciphertext_prefix: Vec<u8>,
}

/// Maximum `enc_ciphertext_prefix` bytes carried in a `StateAction`.
pub const STATE_ACTION_CIPHERTEXT_PREFIX_MAX: usize = 256;

/// Executed transaction summary consumed by the STF (proof verification happens before
/// the STF, in `lec-verifier`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StateTx {
    pub txid: [u8; 32],
    pub fee_lem: u64,
    /// `0` means no expiry; otherwise the tx is invalid when `height > expiry_height`.
    pub expiry_height: u64,
    /// Padded action count: only `0`, `2` or `8`.
    pub action_slots: u32,
    pub transparent_inputs: u32,
    pub transparent_outputs: u32,
    pub anchor: Option<AnchorRef>,
    /// Nullifiers of spent shielded notes.
    pub nullifiers: Vec<[u8; 32]>,
    /// Note commitments of created shielded notes.
    pub note_commitments: Vec<[u8; 32]>,
    pub transparent_in: u128,
    pub transparent_out: u128,
    pub shielded_in: u128,
    pub shielded_out: u128,
    pub value_balance: i64,
    /// Optional compact action metadata for indexer CompactBlocks.
    pub actions: Vec<StateAction>,
}

impl StateTx {
    /// Empty free-form test tx with the given fee.
    pub fn simple(txid: [u8; 32], fee_lem: u64) -> Self {
        StateTx {
            txid,
            fee_lem,
            expiry_height: 0,
            action_slots: 0,
            transparent_inputs: 0,
            transparent_outputs: 0,
            anchor: None,
            nullifiers: Vec::new(),
            note_commitments: Vec::new(),
            // A fee-paying transparent-only summary spends the fee from transparent inputs.
            transparent_in: fee_lem as u128,
            transparent_out: 0,
            shielded_in: 0,
            shielded_out: 0,
            value_balance: -(fee_lem as i64),
            actions: Vec::new(),
        }
    }
}

/// A block: header + ordered transactions.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Block {
    pub header: BlockHeader,
    pub txs: Vec<StateTx>,
}

/// Result of applying a block.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StateDelta {
    pub height: u64,
    pub subsidy_lem: u64,
    pub fees_lem: u128,
    pub roots: HeaderRoots,
    pub block_hash: [u8; 32],
}

/// Historical header record retained by the archive (root lookup for anchors).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HeaderRecord {
    pub height: u64,
    pub hash: [u8; 32],
    pub time: u64,
    pub note_root: [u8; 32],
    pub nullifier_root: [u8; 32],
}

/// Validator registry entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ValidatorEntry {
    pub pubkey: [u8; 32],
    pub bond_lem: u64,
    /// Activation is delayed: `epoch + 2` rule.
    pub activation_epoch: u32,
    pub tombstone: bool,
}

/// Result of a slashing operation (`SlashTx` 50% reporter + 50% Lockbox).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SlashResult {
    pub validator: [u8; 32],
    pub bond_lem: u64,
    pub reporter_share_lem: u64,
    pub lockbox_share_lem: u64,
}

/// Complete deterministic chain state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChainState {
    pub network: Network,
    pub consensus_branch: u32,
    pub tip_height: u64,
    pub tip_time: u64,
    pub tip_hash: [u8; 32],
    pub note_tree: NoteCommitmentTree,
    pub nullifier_imt: IndexedMerkleTree,
    pub anchor_ring: AnchorRing,
    pub turnstile: TurnstileState,
    pub fee_schedule: FeeSchedule,
    pub validators: BTreeMap<[u8; 32], ValidatorEntry>,
    pub history: BTreeMap<u64, HeaderRecord>,
    pub last_block_txids: HashSet<[u8; 32]>,
}

impl ChainState {
    /// Genesis state: zero supply, empty note tree, IMT sentinels only, anchor at height 0.
    pub fn genesis(network: Network, consensus_branch: u32, genesis_time: u64) -> Self {
        let note_tree = NoteCommitmentTree::new();
        let nullifier_imt = IndexedMerkleTree::new();
        let turnstile = TurnstileState::genesis([0u8; 32]);
        let genesis_anchor = AnchorRef {
            root: note_tree.root(),
            height: 0,
            block_time: genesis_time,
        };
        let anchor_ring = AnchorRing::new(genesis_anchor);
        let tip_hash = genesis_hash(
            network,
            consensus_branch,
            genesis_time,
            &note_tree.root(),
            &nullifier_imt.root(),
        );
        let mut history = BTreeMap::new();
        history.insert(
            0,
            HeaderRecord {
                height: 0,
                hash: tip_hash,
                time: genesis_time,
                note_root: note_tree.root(),
                nullifier_root: nullifier_imt.root(),
            },
        );
        ChainState {
            network,
            consensus_branch,
            tip_height: 0,
            tip_time: genesis_time,
            tip_hash,
            note_tree,
            nullifier_imt,
            anchor_ring,
            turnstile,
            fee_schedule: FeeSchedule::initial(),
            validators: BTreeMap::new(),
            history,
            last_block_txids: HashSet::new(),
        }
    }

    /// Current roots.
    pub fn roots(&self) -> HeaderRoots {
        HeaderRoots {
            note_root: self.note_tree.root(),
            nullifier_root: self.nullifier_imt.root(),
            turnstile_root: self.turnstile.turnstile_root,
        }
    }

    /// Current anchor at the tip (for wallet transaction construction).
    pub fn tip_anchor(&self) -> AnchorRef {
        AnchorRef {
            root: self.note_tree.root(),
            height: self.tip_height,
            block_time: self.tip_time,
        }
    }

    /// Historical note root at `height` (archive).
    pub fn note_root_at(&self, height: u64) -> Option<[u8; 32]> {
        self.history.get(&height).map(|h| h.note_root)
    }

    fn tx_root(txs: &[StateTx]) -> [u8; 32] {
        let mut parts: Vec<Vec<u8>> = Vec::with_capacity(txs.len() + 1);
        parts.push((txs.len() as u32).to_le_bytes().to_vec());
        for tx in txs {
            parts.push(tx.txid.to_vec());
        }
        let refs: Vec<&[u8]> = parts.iter().map(|p| p.as_slice()).collect();
        hash::domain_hash("LEC-v1-tx-root", &refs)
    }

    fn block_hash(header_without_hash: &BlockHeader) -> [u8; 32] {
        let height = header_without_hash.height.to_le_bytes();
        let time = header_without_hash.time.to_le_bytes();
        hash::domain_hash(
            "LEC-v1-block-hash",
            &[
                &height,
                &time,
                &header_without_hash.prev_hash,
                &header_without_hash.tx_root,
                &header_without_hash.note_root,
                &header_without_hash.nullifier_root,
                &header_without_hash.turnstile_root,
            ],
        )
    }

    /// Validate and apply `block` on top of this state. Header roots must match the roots
    /// derived by the STF, otherwise the block is rejected (`E-0606`).
    pub fn apply_block(&mut self, block: &Block) -> Result<StateDelta, StateError> {
        self.apply_block_with_policy(block, false)
    }

    /// Validate and apply `block`, routing the 20% BFT subsidy share to the Lockbox when
    /// `bft_to_lockbox` is true (genesis bootstrap epochs, Steering #298).
    pub fn apply_block_with_policy(
        &mut self,
        block: &Block,
        bft_to_lockbox: bool,
    ) -> Result<StateDelta, StateError> {
        let txs = block.txs.clone();
        let header = block.header;
        let (delta, _) = self.apply_block_inner(&header, &txs, true, bft_to_lockbox)?;
        Ok(delta)
    }

    /// Build a valid block (correct roots and `tx_root`) on top of the current state without
    /// mutating it. The returned block can be passed to `apply_block`.
    pub fn build_block(
        &self,
        height: u64,
        time: u64,
        txs: Vec<StateTx>,
    ) -> Result<Block, StateError> {
        self.build_block_with_policy(height, time, txs, false)
    }

    /// Build a valid block with an explicit bootstrap BFT reward routing policy.
    pub fn build_block_with_policy(
        &self,
        height: u64,
        time: u64,
        txs: Vec<StateTx>,
        bft_to_lockbox: bool,
    ) -> Result<Block, StateError> {
        let tx_root = Self::tx_root(&txs);
        let placeholder = BlockHeader {
            height,
            time,
            prev_hash: self.tip_hash,
            tx_root,
            note_root: [0u8; 32],
            nullifier_root: [0u8; 32],
            turnstile_root: [0u8; 32],
        };
        let mut probe = self.clone();
        let (_, roots) = probe.apply_block_inner(&placeholder, &txs, false, bft_to_lockbox)?;
        let mut header = placeholder;
        header.note_root = roots.note_root;
        header.nullifier_root = roots.nullifier_root;
        header.turnstile_root = roots.turnstile_root;
        Ok(Block { header, txs })
    }

    fn apply_block_inner(
        &mut self,
        header: &BlockHeader,
        txs: &[StateTx],
        check_roots: bool,
        bft_to_lockbox: bool,
    ) -> Result<(StateDelta, HeaderRoots), StateError> {
        // 1. Header pre-checks.
        if header.height != self.tip_height + 1 {
            return Err(StateError::InvalidHeader("height != parent.height + 1"));
        }
        if header.prev_hash != self.tip_hash {
            return Err(StateError::InvalidHeader("prev_hash mismatch"));
        }
        if header.time <= self.tip_time {
            return Err(StateError::InvalidHeader("timestamp must be > parent time"));
        }
        if txs.len() > MAX_BLOCK_ACTIONS {
            return Err(StateError::LimitExceeded("too many txs in block"));
        }
        let parent_height = self.tip_height;
        let parent_time = self.tip_time;
        let computed_tx_root = Self::tx_root(txs);
        if check_roots && header.tx_root != computed_tx_root {
            return Err(StateError::RootMismatch("tx_root"));
        }

        let mut seen_txids: HashSet<[u8; 32]> = HashSet::new();
        let mut block_fees: u128 = 0;

        // 2. Transactions.
        for tx in txs {
            // Duplicate txid inside the block.
            if !seen_txids.insert(tx.txid) {
                return Err(StateError::LimitExceeded("duplicate txid in block"));
            }
            // Expiry.
            if tx.expiry_height != 0 && header.height > tx.expiry_height {
                return Err(StateError::TransactionExpired);
            }
            // Padded action count rules: only 0, 2, 8.
            if !matches!(tx.action_slots, 0 | 2 | 8) {
                return Err(StateError::LimitExceeded(
                    "padded action count not in {0,2,8}",
                ));
            }
            if tx.action_slots as usize > MAX_ACTION_SLOTS {
                return Err(StateError::LimitExceeded("more than 8 action slots"));
            }
            if tx.nullifiers.len() > tx.action_slots as usize
                || tx.note_commitments.len() > tx.action_slots as usize
            {
                return Err(StateError::LimitExceeded(
                    "more nullifiers/commitments than action slots",
                ));
            }
            if tx.transparent_inputs as usize > MAX_TRANSPARENT_INPUTS
                || tx.transparent_outputs as usize > MAX_TRANSPARENT_OUTPUTS
            {
                return Err(StateError::LimitExceeded("transparent bundle caps"));
            }

            // Exact ZIP-317 fee (no custom/priority fee).
            let logical = logical_actions(
                tx.action_slots,
                tx.transparent_inputs,
                tx.transparent_outputs,
            );
            self.fee_schedule
                .check_exact_fee(tx.fee_lem, logical)
                .map_err(|e| match e {
                    FeeError::FeeMismatch { expected, got } => {
                        StateError::FeeMismatch { expected, got }
                    }
                    _ => StateError::Overflow,
                })?;

            // Anchor validation for shielded activity.
            let has_shielded = tx.action_slots > 0
                || !tx.nullifiers.is_empty()
                || !tx.note_commitments.is_empty()
                || tx.shielded_in > 0
                || tx.shielded_out > 0;
            if has_shielded {
                let anchor = tx
                    .anchor
                    .ok_or(StateError::AnchorInvalid("shielded tx requires an anchor"))?;
                // Anchor window + AW-M-02 + historical note root on this branch.
                anchor_valid(&anchor, parent_height, parent_time, |h| {
                    self.note_root_at(h)
                })?;
                // Anchor must be retained by the rolling ring (no permanent per-block KV).
                self.anchor_ring
                    .validate(&anchor, parent_height, parent_time)?;
            } else if tx.anchor.is_some() {
                // Transparent-only tx must not carry an anchor (deterministic canonical form).
                return Err(StateError::AnchorInvalid(
                    "anchor present on transparent-only tx",
                ));
            }

            // Nullifiers: intra-block duplicate + IMT non-membership/insertion.
            let mut block_nfs: HashSet<[u8; 32]> = HashSet::new();
            for nf_bytes in &tx.nullifiers {
                if !block_nfs.insert(*nf_bytes) {
                    return Err(StateError::DoubleSpend);
                }
                let nf = fp_from_repr(nf_bytes).map_err(|_| StateError::InvalidNullifier)?;
                if self.nullifier_imt.contains(&nf) {
                    return Err(StateError::DoubleSpend);
                }
                match self.nullifier_imt.insert(nf)? {
                    InsertOutcome::Inserted { .. } => {}
                    InsertOutcome::AlreadyExists => return Err(StateError::DoubleSpend),
                }
            }

            // Note commitments: append to NCT (recording subtree roots at 2^16 boundaries).
            for cm in &tx.note_commitments {
                self.note_tree.append_at(*cm, header.height, [0u8; 32])?;
            }

            // Value conservation + value_balance.
            let vb_from_shielded =
                (tx.shielded_in as i128) - (tx.shielded_out as i128) - (tx.fee_lem as i128);
            let vb_from_transparent = (tx.transparent_out as i128) - (tx.transparent_in as i128);
            if tx.value_balance as i128 != vb_from_shielded
                || tx.value_balance as i128 != vb_from_transparent
            {
                return Err(StateError::Turnstile("value_balance mismatch"));
            }

            // Turnstile pool update + fee split 70/20/10.
            let delta = TxValueDelta {
                transparent_in: tx.transparent_in,
                transparent_out: tx.transparent_out,
                shielded_in: tx.shielded_in,
                shielded_out: tx.shielded_out,
                fee_lem: tx.fee_lem,
            };
            self.turnstile.apply_tx(&delta).map_err(|e| match e {
                TurnstileError::Conservation { .. } => StateError::Turnstile("conservation"),
                TurnstileError::PoolUnderflow(_) => StateError::Turnstile("pool underflow"),
                TurnstileError::Overflow => StateError::Overflow,
                _ => StateError::Turnstile("turnstile invariant"),
            })?;
            block_fees = block_fees
                .checked_add(tx.fee_lem as u128)
                .ok_or(StateError::Overflow)?;
        }

        // 3. Subsidy settlement (round 3 lock: natural tail at Halving 5, no jump).
        let subsidy = self
            .turnstile
            .settle_block_with_bft_lockbox(header.height, bft_to_lockbox)
            .map_err(|_| StateError::Turnstile("settle_block"))?;

        // 4. Roots and final checks.
        let roots = self.roots();
        if check_roots {
            if header.note_root != roots.note_root {
                return Err(StateError::RootMismatch("note_root"));
            }
            if header.nullifier_root != roots.nullifier_root {
                return Err(StateError::RootMismatch("nullifier_root"));
            }
            if header.turnstile_root != roots.turnstile_root {
                return Err(StateError::RootMismatch("turnstile_root"));
            }
        }
        let final_header = BlockHeader {
            height: header.height,
            time: header.time,
            prev_hash: header.prev_hash,
            tx_root: computed_tx_root,
            note_root: roots.note_root,
            nullifier_root: roots.nullifier_root,
            turnstile_root: roots.turnstile_root,
        };
        let block_hash = Self::block_hash(&final_header);

        // Complete subtree-root metadata with the block hash.
        self.note_tree.fill_pending_subtree_hashes(block_hash);

        // Update anchor ring + archive + tip.
        self.anchor_ring.push(AnchorRef {
            root: roots.note_root,
            height: header.height,
            block_time: header.time,
        });
        self.history.insert(
            header.height,
            HeaderRecord {
                height: header.height,
                hash: block_hash,
                time: header.time,
                note_root: roots.note_root,
                nullifier_root: roots.nullifier_root,
            },
        );
        self.tip_height = header.height;
        self.tip_time = header.time;
        self.tip_hash = block_hash;
        self.last_block_txids = seen_txids;

        // Final Turnstile invariants after every block.
        self.turnstile
            .invariant()
            .map_err(|_| StateError::Turnstile("invariant"))?;

        let delta = StateDelta {
            height: header.height,
            subsidy_lem: subsidy,
            fees_lem: block_fees,
            roots,
            block_hash,
        };
        Ok((delta, roots))
    }

    // -----------------------------------------------------------------------------------------
    // Validator registry / slashing
    // -----------------------------------------------------------------------------------------

    /// Register a validator with bond >= `B_val` (2,500 LEC). Activation is scheduled at
    /// `current_epoch + 2`.
    pub fn register_validator(
        &mut self,
        pubkey: [u8; 32],
        bond_lem: u64,
    ) -> Result<(), StateError> {
        if bond_lem < B_VAL_LEM {
            return Err(StateError::Validator("bond below B_val"));
        }
        if self.validators.contains_key(&pubkey) {
            return Err(StateError::Validator("validator already registered"));
        }
        let current_epoch = (self.tip_height / EPOCH_BLOCKS) as u32;
        self.validators.insert(
            pubkey,
            ValidatorEntry {
                pubkey,
                bond_lem,
                activation_epoch: current_epoch + 2,
                tombstone: false,
            },
        );
        Ok(())
    }

    /// Slash a validator: full `B_val` bond is seized — 50% reporter `tu`, 50% Lockbox —
    /// validator tombstoned. Turnstile total supply is preserved (no silent burn).
    pub fn apply_slash(&mut self, validator: &[u8; 32]) -> Result<SlashResult, StateError> {
        let entry = self
            .validators
            .get_mut(validator)
            .ok_or(StateError::Validator("unknown validator"))?;
        if entry.tombstone {
            return Err(StateError::Validator("validator already tombstoned"));
        }
        if entry.bond_lem < B_VAL_LEM {
            return Err(StateError::Validator("bond below B_val"));
        }
        entry.bond_lem -= B_VAL_LEM;
        entry.tombstone = true;
        self.turnstile
            .apply_slash(B_VAL_LEM)
            .map_err(|_| StateError::Turnstile("slash"))?;
        let (reporter_share_lem, lockbox_share_lem) = slash_split(B_VAL_LEM);
        Ok(SlashResult {
            validator: *validator,
            bond_lem: B_VAL_LEM,
            reporter_share_lem,
            lockbox_share_lem,
        })
    }

    /// Number of active (non-tombstoned, activated) validators at the current epoch.
    pub fn active_validator_count(&self) -> usize {
        let current_epoch = (self.tip_height / EPOCH_BLOCKS) as u32;
        self.validators
            .values()
            .filter(|v| {
                !v.tombstone && v.activation_epoch <= current_epoch && v.bond_lem >= B_VAL_LEM
            })
            .count()
    }

    /// Quorum for `n_active` validators: `floor(2n/3) + 1`.
    pub fn quorum_for(n_active: u32) -> u32 {
        (2 * n_active) / 3 + 1
    }
}

/// Persistent state snapshot envelope. Each field is an independently decodable section
/// so storage can persist / audit Turnstile, ValidatorRegistry, AnchorRing, NCT, IMT,
/// fee schedule and indexes as first-class artifacts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChainStateSnapshot {
    pub network_id: u8,
    pub consensus_branch: u32,
    pub tip_height: u64,
    pub tip_time: u64,
    pub tip_hash: [u8; 32],
    pub note_tree: Vec<u8>,
    pub nullifier_imt: Vec<u8>,
    pub anchor_ring: Vec<u8>,
    pub turnstile: Vec<u8>,
    pub fee_schedule: Vec<u8>,
    pub validators: Vec<u8>,
    pub history: Vec<u8>,
    pub last_block_txids: Vec<u8>,
}

impl ChainStateSnapshot {
    /// Encode all sections into a single canonical blob (magic `LECCSS1`).
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(b"LECCSS1\0");
        out.push(self.network_id);
        out.extend_from_slice(&self.consensus_branch.to_le_bytes());
        out.extend_from_slice(&self.tip_height.to_le_bytes());
        out.extend_from_slice(&self.tip_time.to_le_bytes());
        out.extend_from_slice(&self.tip_hash);
        for section in [
            &self.note_tree,
            &self.nullifier_imt,
            &self.anchor_ring,
            &self.turnstile,
            &self.fee_schedule,
            &self.validators,
            &self.history,
            &self.last_block_txids,
        ] {
            out.extend_from_slice(&(section.len() as u32).to_le_bytes());
            out.extend_from_slice(section);
        }
        out
    }

    /// Decode a canonical blob.
    pub fn decode(bytes: &[u8]) -> Result<Self, StateError> {
        const HEADER: usize = 8 + 1 + 4 + 8 + 8 + 32;
        if bytes.len() < HEADER || &bytes[..8] != b"LECCSS1\0" {
            return Err(StateError::InvalidHeader("bad state snapshot magic"));
        }
        let network_id = bytes[8];
        let consensus_branch = u32::from_le_bytes(bytes[9..13].try_into().unwrap());
        let tip_height = u64::from_le_bytes(bytes[13..21].try_into().unwrap());
        let tip_time = u64::from_le_bytes(bytes[21..29].try_into().unwrap());
        let mut tip_hash = [0u8; 32];
        tip_hash.copy_from_slice(&bytes[29..61]);
        let mut pos = HEADER;
        let mut sections: Vec<Vec<u8>> = Vec::with_capacity(8);
        for _ in 0..8 {
            if pos + 4 > bytes.len() {
                return Err(StateError::InvalidHeader("state snapshot truncated"));
            }
            let len = u32::from_le_bytes(bytes[pos..pos + 4].try_into().unwrap()) as usize;
            pos += 4;
            if pos + len > bytes.len() {
                return Err(StateError::InvalidHeader(
                    "state snapshot section truncated",
                ));
            }
            sections.push(bytes[pos..pos + len].to_vec());
            pos += len;
        }
        if pos != bytes.len() {
            return Err(StateError::InvalidHeader("trailing state snapshot bytes"));
        }
        Ok(ChainStateSnapshot {
            network_id,
            consensus_branch,
            tip_height,
            tip_time,
            tip_hash,
            note_tree: sections.remove(0),
            nullifier_imt: sections.remove(0),
            anchor_ring: sections.remove(0),
            turnstile: sections.remove(0),
            fee_schedule: sections.remove(0),
            validators: sections.remove(0),
            history: sections.remove(0),
            last_block_txids: sections.remove(0),
        })
    }
}

fn network_from_id(id: u8) -> Result<Network, StateError> {
    match id {
        0x4C => Ok(Network::Mainnet),
        0x54 => Ok(Network::Testnet),
        0x44 => Ok(Network::Devnet),
        0x52 => Ok(Network::Regtest),
        _ => Err(StateError::InvalidHeader("unknown network id in snapshot")),
    }
}

fn encode_validators(map: &BTreeMap<[u8; 32], ValidatorEntry>) -> Vec<u8> {
    let mut out = Vec::with_capacity(8 + 4 + map.len() * 45);
    out.extend_from_slice(b"LECVAL1\0");
    out.extend_from_slice(&(map.len() as u32).to_le_bytes());
    for v in map.values() {
        out.extend_from_slice(&v.pubkey);
        out.extend_from_slice(&v.bond_lem.to_le_bytes());
        out.extend_from_slice(&v.activation_epoch.to_le_bytes());
        out.push(v.tombstone as u8);
    }
    out
}

fn decode_validators(bytes: &[u8]) -> Result<BTreeMap<[u8; 32], ValidatorEntry>, StateError> {
    if bytes.len() < 12 || &bytes[..8] != b"LECVAL1\0" {
        return Err(StateError::InvalidHeader("bad validator snapshot magic"));
    }
    let count = u32::from_le_bytes(bytes[8..12].try_into().unwrap()) as usize;
    if bytes.len() != 12 + count * 45 {
        return Err(StateError::InvalidHeader(
            "validator snapshot length mismatch",
        ));
    }
    let mut map = BTreeMap::new();
    for i in 0..count {
        let p = 12 + i * 45;
        let mut pubkey = [0u8; 32];
        pubkey.copy_from_slice(&bytes[p..p + 32]);
        let bond_lem = u64::from_le_bytes(bytes[p + 32..p + 40].try_into().unwrap());
        let activation_epoch = u32::from_le_bytes(bytes[p + 40..p + 44].try_into().unwrap());
        let tombstone = match bytes[p + 44] {
            0 => false,
            1 => true,
            _ => return Err(StateError::InvalidHeader("non-canonical tombstone bool")),
        };
        if map
            .insert(
                pubkey,
                ValidatorEntry {
                    pubkey,
                    bond_lem,
                    activation_epoch,
                    tombstone,
                },
            )
            .is_some()
        {
            return Err(StateError::InvalidHeader(
                "duplicate validator snapshot entry",
            ));
        }
    }
    Ok(map)
}

fn encode_history(history: &BTreeMap<u64, HeaderRecord>) -> Vec<u8> {
    let mut out = Vec::with_capacity(8 + 4 + history.len() * 112);
    out.extend_from_slice(b"LECHIS1\0");
    out.extend_from_slice(&(history.len() as u32).to_le_bytes());
    for h in history.values() {
        out.extend_from_slice(&h.height.to_le_bytes());
        out.extend_from_slice(&h.hash);
        out.extend_from_slice(&h.time.to_le_bytes());
        out.extend_from_slice(&h.note_root);
        out.extend_from_slice(&h.nullifier_root);
    }
    out
}

fn decode_history(bytes: &[u8]) -> Result<BTreeMap<u64, HeaderRecord>, StateError> {
    if bytes.len() < 12 || &bytes[..8] != b"LECHIS1\0" {
        return Err(StateError::InvalidHeader("bad history snapshot magic"));
    }
    let count = u32::from_le_bytes(bytes[8..12].try_into().unwrap()) as usize;
    if bytes.len() != 12 + count * 112 {
        return Err(StateError::InvalidHeader(
            "history snapshot length mismatch",
        ));
    }
    let mut map = BTreeMap::new();
    for i in 0..count {
        let p = 12 + i * 112;
        let height = u64::from_le_bytes(bytes[p..p + 8].try_into().unwrap());
        let mut hash = [0u8; 32];
        hash.copy_from_slice(&bytes[p + 8..p + 40]);
        let time = u64::from_le_bytes(bytes[p + 40..p + 48].try_into().unwrap());
        let mut note_root = [0u8; 32];
        note_root.copy_from_slice(&bytes[p + 48..p + 80]);
        let mut nullifier_root = [0u8; 32];
        nullifier_root.copy_from_slice(&bytes[p + 80..p + 112]);
        map.insert(
            height,
            HeaderRecord {
                height,
                hash,
                time,
                note_root,
                nullifier_root,
            },
        );
    }
    Ok(map)
}

fn encode_txids(set: &HashSet<[u8; 32]>) -> Vec<u8> {
    let mut ids: Vec<&[u8; 32]> = set.iter().collect();
    ids.sort_unstable();
    let mut out = Vec::with_capacity(8 + 4 + ids.len() * 32);
    out.extend_from_slice(b"LECBLK1\0");
    out.extend_from_slice(&(ids.len() as u32).to_le_bytes());
    for id in ids {
        out.extend_from_slice(id);
    }
    out
}

fn decode_txids(bytes: &[u8]) -> Result<HashSet<[u8; 32]>, StateError> {
    if bytes.len() < 12 || &bytes[..8] != b"LECBLK1\0" {
        return Err(StateError::InvalidHeader("bad txid snapshot magic"));
    }
    let count = u32::from_le_bytes(bytes[8..12].try_into().unwrap()) as usize;
    if bytes.len() != 12 + count * 32 {
        return Err(StateError::InvalidHeader("txid snapshot length mismatch"));
    }
    let mut set = HashSet::with_capacity(count);
    for i in 0..count {
        let p = 12 + i * 32;
        let mut id = [0u8; 32];
        id.copy_from_slice(&bytes[p..p + 32]);
        if !set.insert(id) {
            return Err(StateError::InvalidHeader("duplicate txid snapshot entry"));
        }
    }
    Ok(set)
}

impl ChainState {
    /// Export all persistent sections.
    pub fn to_snapshot(&self) -> ChainStateSnapshot {
        ChainStateSnapshot {
            network_id: self.network.network_id(),
            consensus_branch: self.consensus_branch,
            tip_height: self.tip_height,
            tip_time: self.tip_time,
            tip_hash: self.tip_hash,
            note_tree: self.note_tree.snapshot_bytes(),
            nullifier_imt: self.nullifier_imt.snapshot_bytes(),
            anchor_ring: self.anchor_ring.snapshot_bytes(),
            turnstile: self.turnstile.snapshot_bytes(),
            fee_schedule: self.fee_schedule.snapshot_bytes(),
            validators: encode_validators(&self.validators),
            history: encode_history(&self.history),
            last_block_txids: encode_txids(&self.last_block_txids),
        }
    }

    /// Rebuild the exact state from a snapshot envelope.
    pub fn from_snapshot(snapshot: &ChainStateSnapshot) -> Result<Self, StateError> {
        let network = network_from_id(snapshot.network_id)?;
        let note_tree = NoteCommitmentTree::from_snapshot_bytes(&snapshot.note_tree)?;
        let nullifier_imt = IndexedMerkleTree::from_snapshot_bytes(&snapshot.nullifier_imt)?;
        let anchor_ring = AnchorRing::from_snapshot_bytes(&snapshot.anchor_ring)?;
        let turnstile = TurnstileState::from_snapshot_bytes(&snapshot.turnstile)
            .map_err(|_| StateError::Turnstile("turnstile snapshot decode"))?;
        let fee_schedule = FeeSchedule::from_snapshot_bytes(&snapshot.fee_schedule)
            .map_err(|_| StateError::Overflow)?;
        let validators = decode_validators(&snapshot.validators)?;
        let history = decode_history(&snapshot.history)?;
        let last_block_txids = decode_txids(&snapshot.last_block_txids)?;
        let state = ChainState {
            network,
            consensus_branch: snapshot.consensus_branch,
            tip_height: snapshot.tip_height,
            tip_time: snapshot.tip_time,
            tip_hash: snapshot.tip_hash,
            note_tree,
            nullifier_imt,
            anchor_ring,
            turnstile,
            fee_schedule,
            validators,
            history,
            last_block_txids,
        };
        state
            .turnstile
            .invariant()
            .map_err(|_| StateError::Turnstile("snapshot invariant"))?;
        Ok(state)
    }

    /// Convenience: encode snapshot directly.
    pub fn snapshot_bytes(&self) -> Vec<u8> {
        self.to_snapshot().encode()
    }

    /// Convenience: decode snapshot bytes.
    pub fn from_snapshot_bytes(bytes: &[u8]) -> Result<Self, StateError> {
        let snap = ChainStateSnapshot::decode(bytes)?;
        Self::from_snapshot(&snap)
    }

    /// Public canonical tx-root helper used by node header commitment checks.
    pub fn tx_commitment(txs: &[StateTx]) -> [u8; 32] {
        Self::tx_root(txs)
    }
}

/// Genesis hash domain-separated.
pub fn genesis_hash(
    network: Network,
    branch: u32,
    time: u64,
    note_root: &[u8; 32],
    nullifier_root: &[u8; 32],
) -> [u8; 32] {
    hash::domain_hash(
        "LEC-v1-genesis",
        &[
            &[network.network_id()],
            &branch.to_le_bytes(),
            &time.to_le_bytes(),
            note_root,
            nullifier_root,
        ],
    )
}

/// Silence unused imports (`hash_imt_node` re-used by tests through this module path).
#[allow(dead_code)]
fn _imt_node_ref() -> Fp {
    hash_imt_node(Fp::zero(), Fp::zero())
}
