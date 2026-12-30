//! **BatchFrontier** — batch-append NCT frontier (Blueprint §3.7 / R5 §2.8, `P0-04`).
//!
//! Sequential `NoteCommitmentTree::append` performs 32 Poseidon hashes per leaf. When a
//! block appends `A` note commitments at once (A = 2, 4 or 8, up to hundreds for wallet
//! scans) the shared upper parents are recomputed over and over. `BatchFrontier` performs
//! a **bottom-up batch recompute**: only parents whose children changed are hashed once
//! per level (≈ 2A + (32 − log2 A) hashes in total, empirically 2.00× / 13.07× / 28.08×
//! fewer hashes for A = 2 / 20 / 200 in the R5 benchmark).
//!
//! Invariants (all covered by `tests/batch_frontier.rs`):
//! * `root()`, `size()` and `witness(i)` are **bit-for-bit identical** to appending the
//!   same leaves one by one to [`crate::merkle::NoteCommitmentTree`], including batches
//!   that cross the depth-16 subtree boundary (`65,536` leaves) at any alignment.
//! * **Atomic**: capacity / canonical-encoding checks happen before any mutation, so a
//!   rejected batch leaves the frontier untouched.
//! * Append-only: the tree is never pruned; max size is `2^32 - 1` leaves (same as NCT).

use crate::error::StateError;
use crate::merkle::{empty_subtree, MerklePath, NoteCommitmentTree};
use lec_crypto::field::{fp_from_repr, fp_to_repr};
use lec_crypto::poseidon::hash_nct_node;
use lec_primitives::constants::NOTE_TREE_DEPTH;
use pasta_curves::Fp;
use std::collections::HashMap;

/// Tree depth (identical to the NCT depth 32).
pub const TREE_DEPTH: usize = NOTE_TREE_DEPTH;
/// Maximum number of leaves (`2^32 - 1`, mirroring `NoteCommitmentTree::append_at`).
pub const MAX_LEAVES: u64 = (1u64 << TREE_DEPTH) - 1;

/// Batch-append note commitment tree frontier (depth 32).
#[derive(Clone, Debug)]
pub struct BatchFrontier {
    size: u64,
    layers: Vec<HashMap<u64, Fp>>,
    root: Fp,
}

impl Default for BatchFrontier {
    fn default() -> Self {
        Self::new()
    }
}

impl BatchFrontier {
    /// Empty frontier (root = empty depth-32 NCT hash).
    pub fn new() -> Self {
        let mut layers = Vec::with_capacity(TREE_DEPTH + 1);
        for _ in 0..=TREE_DEPTH {
            layers.push(HashMap::new());
        }
        BatchFrontier {
            size: 0,
            layers,
            root: empty_subtree(TREE_DEPTH),
        }
    }

    /// Number of leaves represented by the frontier.
    pub fn size(&self) -> u64 {
        self.size
    }

    /// Current root as canonical `Fp`.
    pub fn root_fp(&self) -> Fp {
        self.root
    }

    /// Current root as 32-byte canonical little-endian encoding.
    pub fn root(&self) -> [u8; 32] {
        fp_to_repr(self.root)
    }

    /// Node value at `(depth, index)` under the post-batch size `size` (cache-first).
    fn node_value(&self, depth: usize, index: u64, size: u64) -> Fp {
        if let Some(v) = self.layers[depth].get(&index) {
            return *v;
        }
        if depth == 0 {
            return Fp::zero();
        }
        match index.checked_shl(depth as u32) {
            Some(start) if start < size => {}
            _ => return empty_subtree(depth),
        }
        let left = self.node_value(depth - 1, index * 2, size);
        let right = self.node_value(depth - 1, index * 2 + 1, size);
        hash_nct_node(left, right)
    }

    /// Append `leaves` in order, returning the leaf index of the first one.
    ///
    /// Atomic: if the batch would overflow capacity or contains a non-canonical
    /// commitment, returns `Err` and leaves the frontier unchanged.
    pub fn append_batch(&mut self, leaves: &[[u8; 32]]) -> Result<u64, StateError> {
        let start = self.size;
        let n = leaves.len() as u64;
        let end = start.checked_add(n).ok_or(StateError::TreeFull)?;
        if end > MAX_LEAVES {
            return Err(StateError::TreeFull);
        }
        if leaves.is_empty() {
            return Ok(start);
        }
        // Validate every leaf BEFORE mutating (atomicity).
        let mut parsed: Vec<Fp> = Vec::with_capacity(leaves.len());
        for cm in leaves {
            parsed.push(fp_from_repr(cm).map_err(|_| StateError::InvalidNullifier)?);
        }

        // 1. Write level-0 leaves and collect the changed node indices.
        let mut changed: Vec<u64> = Vec::with_capacity(parsed.len());
        for (i, v) in parsed.into_iter().enumerate() {
            let idx = start + i as u64;
            self.layers[0].insert(idx, v);
            changed.push(idx);
        }

        // 2. Bottom-up: at each level, dedupe the parents of changed nodes, rehash each
        //    parent exactly once, and continue with those parents as the changed set.
        //    This handles arbitrary batch sizes and any alignment (including batches that
        //    cross a subtree boundary) without recomputing unchanged ancestors.
        let new_size = end;
        for depth in 0..TREE_DEPTH {
            if changed.is_empty() {
                break;
            }
            let mut parents: Vec<u64> = changed.iter().map(|i| i >> 1).collect();
            parents.sort_unstable();
            parents.dedup();
            let mut next: Vec<u64> = Vec::with_capacity(parents.len());
            for p in parents {
                let l = self.node_value(depth, p * 2, new_size);
                let r = self.node_value(depth, p * 2 + 1, new_size);
                let h = hash_nct_node(l, r);
                self.layers[depth + 1].insert(p, h);
                next.push(p);
            }
            changed = next;
        }
        self.size = new_size;
        self.root = self
            .layers[TREE_DEPTH]
            .get(&0)
            .copied()
            .unwrap_or_else(|| empty_subtree(TREE_DEPTH));
        Ok(start)
    }

    /// Convenience single-leaf append (equivalent to a 1-element batch).
    pub fn append_leaf(&mut self, cm: [u8; 32]) -> Result<u64, StateError> {
        self.append_batch(std::slice::from_ref(&cm))
    }

    /// Merkle authentication path for `leaf_index` (identical to `NoteCommitmentTree::witness`).
    pub fn witness(&self, leaf_index: u64) -> Option<MerklePath> {
        if leaf_index >= self.size {
            return None;
        }
        let mut siblings = [Fp::from(0u64); TREE_DEPTH];
        let mut idx = leaf_index;
        for (d, sibling) in siblings.iter_mut().enumerate() {
            *sibling = self.node_value(d, idx ^ 1, self.size);
            idx >>= 1;
        }
        Some(MerklePath {
            leaf_index,
            siblings,
        })
    }

    /// Verify a membership path against `root` (same rule as the NCT / circuit).
    pub fn verify_membership(root: &[u8; 32], cm: &[u8; 32], path: &MerklePath) -> bool {
        NoteCommitmentTree::verify_membership(root, cm, path)
    }

    /// Canonical restart/reload snapshot (`#548`):
    /// `magic(8) = "LECBFS01" || version(1) || size(8 LE) || leaf_count(8 LE) || leaf(32) * leaf_count`.
    ///
    /// The snapshot stores the full ordered leaf list so deserialization rebuilds the exact
    /// cached node layers via [`BatchFrontier::append_batch`] — after a reload the `root`,
    /// `size` and every `witness(i)` are bit-for-bit identical to a never-restarted frontier.
    pub fn to_snapshot_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(SNAPSHOT_MAGIC.len() + 1 + 16 + self.size as usize * 32);
        out.extend_from_slice(SNAPSHOT_MAGIC);
        out.push(SNAPSHOT_VERSION);
        out.extend_from_slice(&self.size.to_le_bytes());
        out.extend_from_slice(&self.size.to_le_bytes());
        for i in 0..self.size {
            let leaf = self.layers[0].get(&i).copied().unwrap_or_else(Fp::zero);
            out.extend_from_slice(&fp_to_repr(leaf));
        }
        out
    }

    /// Strict decode of a [`BatchFrontier::to_snapshot_bytes`] snapshot.
    /// Rejects bad magic/version, `leaf_count != size`, size over capacity, truncation,
    /// trailing bytes and non-canonical leaf encodings — all fail-closed (`InvalidHeader`
    /// / `TreeFull` / `InvalidNullifier`).
    pub fn from_snapshot_bytes(bytes: &[u8]) -> Result<Self, StateError> {
        let mut p = 0usize;
        let take = |p: &mut usize, n: usize| -> Result<&[u8], StateError> {
            let end = p
                .checked_add(n)
                .ok_or(StateError::InvalidHeader("frontier snapshot length overflow"))?;
            if end > bytes.len() {
                return Err(StateError::InvalidHeader("truncated frontier snapshot"));
            }
            let s = &bytes[*p..end];
            *p = end;
            Ok(s)
        };
        if take(&mut p, SNAPSHOT_MAGIC.len())? != SNAPSHOT_MAGIC {
            return Err(StateError::InvalidHeader("bad frontier snapshot magic"));
        }
        if take(&mut p, 1)?[0] != SNAPSHOT_VERSION {
            return Err(StateError::InvalidHeader("unsupported frontier snapshot version"));
        }
        let size = u64::from_le_bytes(take(&mut p, 8)?.try_into().unwrap());
        let leaf_count = u64::from_le_bytes(take(&mut p, 8)?.try_into().unwrap());
        if leaf_count != size {
            return Err(StateError::InvalidHeader(
                "frontier snapshot leaf_count != size",
            ));
        }
        if size > MAX_LEAVES {
            return Err(StateError::TreeFull);
        }
        let need = usize::try_from(size)
            .ok()
            .and_then(|n| n.checked_mul(32))
            .ok_or(StateError::InvalidHeader("frontier snapshot size overflow"))?;
        if bytes.len().saturating_sub(p) != need {
            return Err(StateError::InvalidHeader(
                "frontier snapshot trailing or missing bytes",
            ));
        }
        let mut frontier = BatchFrontier::new();
        const CHUNK: usize = 1024;
        let mut chunk: Vec<[u8; 32]> = Vec::with_capacity((size as usize).min(CHUNK));
        for i in 0..size as usize {
            let mut leaf = [0u8; 32];
            leaf.copy_from_slice(&bytes[p + i * 32..p + (i + 1) * 32]);
            chunk.push(leaf);
            if chunk.len() == CHUNK {
                frontier.append_batch(&chunk)?;
                chunk.clear();
            }
        }
        if !chunk.is_empty() {
            frontier.append_batch(&chunk)?;
        }
        if frontier.size != size {
            return Err(StateError::InvalidHeader(
                "frontier snapshot rebuild size mismatch",
            ));
        }
        Ok(frontier)
    }
}

/// Snapshot magic (8 bytes).
pub const SNAPSHOT_MAGIC: &[u8; 8] = b"LECBFS01";
/// Snapshot format version.
pub const SNAPSHOT_VERSION: u8 = 1;
