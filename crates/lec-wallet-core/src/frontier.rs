//! Wallet Note Commitment Tree frontier with **Subtree Grafting** (`VERIFY_EVERY=16`,
//! Blueprint §7.5, D-13) and **Spend-before-Sync** witness support.
//!
//! * The tree is depth 32 (`LEC_POSEIDON_NCT` node hashing, identical to the node's
//!   `NoteCommitmentTree`).
//! * Complete depth-16 subtrees (`2^16 = 65,536` leaves) can be *grafted* from
//!   `SubtreeRoots` returned by `/v1/subtrees` **only when empty of our notes**.
//! * Every **16th** subtree (`index % 16 == 0`) is never trusted: it must be fully
//!   recomputed from its leaves and compared to the server root (`ensure!` →
//!   `E-0402` on mismatch).
//! * Witnesses (`witness(leaf_index)`) work over both locally appended leaves and
//!   grafted subtree roots, enabling `Spend-before-Sync` while the scan is still behind
//!   the tip.

use crate::error::WalletError;
use lec_crypto::field::{fp_from_repr, fp_to_repr};
use lec_crypto::poseidon::hash_nct_node;
use lec_state::merkle::{empty_subtree, MerklePath};
use pasta_curves::Fp;
use std::collections::{BTreeMap, BTreeSet, HashMap};

/// Every Nth subtree must be fully verified from leaves (`VERIFY_EVERY = 16`).
pub const VERIFY_EVERY: u32 = 16;
/// Note Commitment Tree depth.
pub const TREE_DEPTH: usize = 32;
/// Default subtree depth (depth-16 → 65,536 leaves).
pub const DEFAULT_SUBTREE_DEPTH: usize = 16;

/// A subtree root returned by the indexer `/v1/subtrees` endpoint.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SubtreeRootEntry {
    pub pool_id: u8,
    pub subtree_index: u32,
    pub root: [u8; 32],
    pub completing_height: u64,
    pub completing_hash: [u8; 32],
    pub leaf_count: u64,
}

/// Report from applying a page of subtree roots.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct GraftReport {
    /// Subtree indexes grafted without full leaf verification (`index % 16 != 0`).
    pub grafted: Vec<u32>,
    /// Subtree indexes fully verified from leaves (`index % 16 == 0`).
    pub verified: Vec<u32>,
    /// Total complete subtrees after applying the page.
    pub total_complete: u32,
    /// Total grafts applied so far.
    pub total_grafted: u32,
    /// Total verified subtrees so far.
    pub total_verified: u32,
}

macro_rules! ensure {
    ($cond:expr, $($arg:tt)*) => {
        if !$cond {
            return Err(WalletError::GraftMismatch($($arg)*));
        }
    };
}

/// Wallet NCT frontier parameterized by subtree depth (16 in production; smaller depths
/// are used only in tests to exercise the 65,536-leaf boundary cheaply).
#[derive(Clone, Debug)]
pub struct GraftFrontierT<const SUBTREE_D: usize = DEFAULT_SUBTREE_DEPTH> {
    size: u64,
    layers: Vec<HashMap<u64, Fp>>,
    root: Fp,
    grafted: BTreeSet<u32>,
    verified: BTreeSet<u32>,
    subtree_roots: BTreeMap<u32, [u8; 32]>,
}

/// Production frontier: depth-32 NCT, depth-16 subtree grafting, `VERIFY_EVERY=16`.
pub type GraftFrontier = GraftFrontierT<DEFAULT_SUBTREE_DEPTH>;

/// Number of leaves per subtree for a given subtree depth.
pub const fn subtree_leaves<const SUBTREE_D: usize>() -> u64 {
    1u64 << SUBTREE_D
}

impl<const SUBTREE_D: usize> Default for GraftFrontierT<SUBTREE_D> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const SUBTREE_D: usize> GraftFrontierT<SUBTREE_D> {
    /// Empty frontier at tree size 0.
    pub fn new() -> Self {
        let mut layers = Vec::with_capacity(TREE_DEPTH + 1);
        for _ in 0..=TREE_DEPTH {
            layers.push(HashMap::new());
        }
        GraftFrontierT {
            size: 0,
            layers,
            root: empty_subtree(TREE_DEPTH),
            grafted: BTreeSet::new(),
            verified: BTreeSet::new(),
            subtree_roots: BTreeMap::new(),
        }
    }

    /// Number of leaves represented by the frontier (including grafted subtrees).
    pub fn size(&self) -> u64 {
        self.size
    }

    /// Current NCT root as a canonical field element.
    pub fn root_fp(&self) -> Fp {
        self.root
    }

    /// Current NCT root bytes.
    pub fn root(&self) -> [u8; 32] {
        fp_to_repr(self.root)
    }

    /// Leaves per complete subtree at this depth.
    pub fn leaves_per_subtree(&self) -> u64 {
        subtree_leaves::<SUBTREE_D>()
    }

    /// Next complete subtree index (the only index that may be grafted next).
    pub fn next_subtree_index(&self) -> u32 {
        (self.size / self.leaves_per_subtree()) as u32
    }

    /// Number of complete subtrees represented.
    pub fn complete_subtrees(&self) -> u32 {
        self.next_subtree_index()
    }

    /// Whether subtree `index` was accepted as a graft (not locally complete).
    pub fn is_grafted(&self, index: u32) -> bool {
        self.grafted.contains(&index)
    }

    /// Whether subtree `index` was locally computed or leaf-verified.
    pub fn is_verified(&self, index: u32) -> bool {
        self.verified.contains(&index)
    }

    /// Stored root of a complete subtree.
    pub fn subtree_root_at(&self, index: u32) -> Option<[u8; 32]> {
        self.subtree_roots.get(&index).copied()
    }

    /// Number of grafted subtrees.
    pub fn grafted_count(&self) -> usize {
        self.grafted.len()
    }

    /// Number of verified subtrees.
    pub fn verified_count(&self) -> usize {
        self.verified.len()
    }

    fn node_value_at(&self, depth: usize, index: u64, size: u64) -> Fp {
        if let Some(v) = self.layers[depth].get(&index) {
            return *v;
        }
        if depth == 0 {
            return Fp::from(0u64);
        }
        let start = index.checked_shl(depth as u32);
        if start.map(|s| s >= size).unwrap_or(true) {
            return empty_subtree(depth);
        }
        let left = self.node_value_at(depth - 1, index * 2, size);
        let right = self.node_value_at(depth - 1, index * 2 + 1, size);
        hash_nct_node(left, right)
    }

    fn node_value(&self, depth: usize, index: u64) -> Fp {
        self.node_value_at(depth, index, self.size)
    }

    /// Insert `value` at `(d0, i0)` and re-hash the path to the root, caching each
    /// ancestor so witnesses stay O(depth).
    fn set_and_rehash(&mut self, d0: usize, i0: u64, value: Fp) {
        self.layers[d0].insert(i0, value);
        let mut cur = value;
        let mut idx = i0;
        for d in d0..TREE_DEPTH {
            let sibling = self.node_value(d, idx ^ 1);
            cur = if idx & 1 == 0 {
                hash_nct_node(cur, sibling)
            } else {
                hash_nct_node(sibling, cur)
            };
            idx >>= 1;
            self.layers[d + 1].insert(idx, cur);
        }
        self.root = cur;
    }

    /// Append a batch of note commitments in order, returning the leaf index of the first.
    ///
    /// Uses the same bottom-up batch recompute as `lec_state::frontier::BatchFrontier`:
    /// at each level only the parents of changed nodes are hashed (once each), so a block
    /// with `A` actions costs `≈ 2A + (32 − log2 A)` Poseidon hashes instead of `32·A`
    /// single-leaf `append_leaf` calls. Atomic: every leaf is validated before mutation.
    /// `root()`, `size()`, `witness(i)` and newly completed subtree roots are identical to
    /// appending the same leaves one-by-one via [`Self::append_leaf`].
    pub fn append_batch(&mut self, cms: &[[u8; 32]]) -> Result<u64, WalletError> {
        let start = self.size;
        let n = cms.len() as u64;
        let end = start
            .checked_add(n)
            .ok_or(WalletError::Build("note commitment tree is full"))?;
        if end > (1u64 << TREE_DEPTH) - 1 {
            return Err(WalletError::Build("note commitment tree is full"));
        }
        if cms.is_empty() {
            return Ok(start);
        }
        // Validate every leaf BEFORE mutating (atomicity).
        let mut parsed: Vec<Fp> = Vec::with_capacity(cms.len());
        for cm in cms {
            parsed.push(
                fp_from_repr(cm).map_err(|_| WalletError::Codec("non-canonical note commitment"))?,
            );
        }
        let mut changed: Vec<u64> = Vec::with_capacity(parsed.len());
        for (i, v) in parsed.into_iter().enumerate() {
            let idx = start + i as u64;
            self.layers[0].insert(idx, v);
            changed.push(idx);
        }
        // Bottom-up: dedupe parents of changed nodes per level, hash each parent once.
        let new_size = end;
        let mut depth = 0usize;
        while depth < TREE_DEPTH && !changed.is_empty() {
            let mut parents: Vec<u64> = changed.iter().map(|i| i >> 1).collect();
            parents.sort_unstable();
            parents.dedup();
            let mut next: Vec<u64> = Vec::with_capacity(parents.len());
            for p in parents {
                let l = self.node_value_at(depth, p * 2, new_size);
                let r = self.node_value_at(depth, p * 2 + 1, new_size);
                self.layers[depth + 1].insert(p, hash_nct_node(l, r));
                next.push(p);
            }
            changed = next;
            depth += 1;
        }
        self.size = new_size;
        self.root = self.node_value_at(TREE_DEPTH, 0, new_size);
        // Record every subtree completed by this batch (same effect as `append_leaf`).
        let leaves = self.leaves_per_subtree();
        let mut si = (start / leaves) as u32;
        while ((si as u64) + 1).saturating_mul(leaves) <= new_size {
            if !self.subtree_roots.contains_key(&si) {
                let sub = self.layers[SUBTREE_D]
                    .get(&(si as u64))
                    .copied()
                    .unwrap_or_else(|| self.node_value_at(SUBTREE_D, si as u64, new_size));
                self.subtree_roots.insert(si, fp_to_repr(sub));
                self.verified.insert(si);
            }
            si = si
                .checked_add(1)
                .ok_or(WalletError::Build("subtree index overflow"))?;
        }
        Ok(start)
    }

    /// Append one note commitment leaf, returning its leaf index.
    pub fn append_leaf(&mut self, cm: [u8; 32]) -> Result<u64, WalletError> {
        let leaf =
            fp_from_repr(&cm).map_err(|_| WalletError::Codec("non-canonical note commitment"))?;
        let index = self.size;
        if index >= (1u64 << TREE_DEPTH) - 1 {
            return Err(WalletError::Build("note commitment tree is full"));
        }
        self.set_and_rehash(0, index, leaf);
        self.size += 1;
        if self.size.is_multiple_of(self.leaves_per_subtree()) {
            let si = (self.size / self.leaves_per_subtree() - 1) as u32;
            let sub = self.layers[SUBTREE_D]
                .get(&(si as u64))
                .copied()
                .unwrap_or_else(|| self.node_value(SUBTREE_D, si as u64));
            self.subtree_roots.insert(si, fp_to_repr(sub));
            self.verified.insert(si);
        }
        Ok(index)
    }

    /// Low-level graft of the next complete subtree root.
    ///
    /// `verified_by_leaves` must be `true` for every 16th subtree
    /// (`index % VERIFY_EVERY == 0`), otherwise the graft is rejected with `E-0402`.
    pub fn graft_subtree(
        &mut self,
        index: u32,
        root: [u8; 32],
        verified_by_leaves: bool,
    ) -> Result<(), WalletError> {
        let leaves = self.leaves_per_subtree();
        ensure!(
            self.size.is_multiple_of(leaves),
            "cannot graft while the current subtree is partially filled"
        );
        let expected = (self.size / leaves) as u32;
        ensure!(
            index == expected,
            "subtree index is not the next boundary (out-of-order graft)"
        );
        if index.is_multiple_of(VERIFY_EVERY) && !verified_by_leaves {
            return Err(WalletError::GraftMismatch(
                "every 16th subtree must be verified from its leaves before grafting",
            ));
        }
        let root_fp = fp_from_repr(&root)
            .map_err(|_| WalletError::GraftMismatch("non-canonical subtree root"))?;
        self.set_and_rehash(SUBTREE_D, index as u64, root_fp);
        self.size += leaves;
        self.subtree_roots.insert(index, root);
        if verified_by_leaves {
            self.verified.insert(index);
        } else {
            self.grafted.insert(index);
        }
        Ok(())
    }

    /// Apply a page of `/v1/subtrees` entries.
    ///
    /// * `dirty`: subtree indexes that contain at least one wallet note — these can
    ///   never be grafted; their leaves must be scanned.
    /// * `local_leaves`: leaves available locally for verified subtrees. Every 16th
    ///   subtree (`index % 16 == 0`) **must** have its full leaf set here and its
    ///   locally computed root must equal the server root; any mismatch returns
    ///   `E-0402` (`ensure!`).
    pub fn apply_subtree_roots(
        &mut self,
        entries: &[SubtreeRootEntry],
        dirty: &BTreeSet<u32>,
        local_leaves: &BTreeMap<u32, Vec<[u8; 32]>>,
    ) -> Result<GraftReport, WalletError> {
        let mut report = GraftReport::default();
        for entry in entries {
            let idx = entry.subtree_index;
            let expected = self.next_subtree_index();
            ensure!(
                idx == expected,
                "subtree entries must be contiguous and start at the frontier boundary"
            );
            ensure!(
                !dirty.contains(&idx),
                "subtree contains wallet notes — scan its leaves instead of grafting"
            );
            if idx.is_multiple_of(VERIFY_EVERY) {
                let leaves = local_leaves.get(&idx).ok_or(WalletError::GraftMismatch(
                    "missing leaves for a mandatory VERIFY_EVERY subtree",
                ))?;
                ensure!(
                    leaves.len() as u64 == self.leaves_per_subtree(),
                    "VERIFY_EVERY subtree leaf set has the wrong length"
                );
                let computed = compute_subtree_root::<SUBTREE_D>(leaves)?;
                ensure!(
                    computed == entry.root,
                    "VERIFY_EVERY subtree root mismatch — rescan required"
                );
                self.graft_subtree(idx, entry.root, true)?;
                report.verified.push(idx);
            } else {
                self.graft_subtree(idx, entry.root, false)?;
                report.grafted.push(idx);
            }
        }
        report.total_complete = self.complete_subtrees();
        report.total_grafted = self.grafted.len() as u32;
        report.total_verified = self.verified.len() as u32;
        Ok(report)
    }

    /// Merkle witness for a locally appended leaf (index < size). Works even when
    /// the scan is still behind the tip (`Spend-before-Sync`).
    pub fn witness(&self, leaf_index: u64) -> Option<MerklePath> {
        if leaf_index >= self.size {
            return None;
        }
        let mut siblings = [Fp::from(0u64); TREE_DEPTH];
        let mut idx = leaf_index;
        for (d, sibling) in siblings.iter_mut().enumerate() {
            *sibling = self.node_value(d, idx ^ 1);
            idx >>= 1;
        }
        Some(MerklePath {
            leaf_index,
            siblings,
        })
    }

    /// Verify a membership path against `root` (same rule as the circuit).
    pub fn verify_membership(root: &[u8; 32], cm: &[u8; 32], path: &MerklePath) -> bool {
        let Ok(root_fp) = fp_from_repr(root) else {
            return false;
        };
        let Ok(cm_fp) = fp_from_repr(cm) else {
            return false;
        };
        if path.leaf_index >= (1u64 << TREE_DEPTH) {
            return false;
        }
        let mut cur = cm_fp;
        let mut idx = path.leaf_index;
        for sibling in path.siblings.iter() {
            cur = if idx & 1 == 0 {
                hash_nct_node(cur, *sibling)
            } else {
                hash_nct_node(*sibling, cur)
            };
            idx >>= 1;
        }
        cur == root_fp
    }
}

/// Recompute a complete depth-`SUBTREE_D` subtree root from all of its leaves.
pub fn compute_subtree_root<const SUBTREE_D: usize>(
    leaves: &[[u8; 32]],
) -> Result<[u8; 32], WalletError> {
    let expected = 1usize << SUBTREE_D;
    if leaves.len() != expected {
        return Err(WalletError::GraftMismatch(
            "subtree leaf count does not match the subtree depth",
        ));
    }
    let mut level: Vec<Fp> = Vec::with_capacity(expected);
    for leaf in leaves {
        level.push(
            fp_from_repr(leaf).map_err(|_| WalletError::GraftMismatch("non-canonical leaf"))?,
        );
    }
    for _ in 0..SUBTREE_D {
        let mut next = Vec::with_capacity(level.len() / 2);
        for pair in level.as_chunks::<2>().0 {
            next.push(hash_nct_node(pair[0], pair[1]));
        }
        level = next;
    }
    Ok(fp_to_repr(level[0]))
}

/// Build a complete depth-`SUBTREE_D` leaf set from a list of note commitments
/// (right-padded with the empty leaf `0`), useful for tests and local verification.
pub fn padded_subtree_leaves<const SUBTREE_D: usize>(cms: &[[u8; 32]]) -> Vec<[u8; 32]> {
    let expected = 1usize << SUBTREE_D;
    let mut out = vec![[0u8; 32]; expected];
    for (i, cm) in cms.iter().take(expected).enumerate() {
        out[i] = *cm;
    }
    out
}
