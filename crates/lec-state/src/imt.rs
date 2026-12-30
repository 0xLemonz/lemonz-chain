//! Nullifier Indexed Merkle Tree (IMT), depth 32 (Blueprint §4.3).
//!
//! * Leaves: `(value: Fp, next_index: u32)` sorted ascending by `value`.
//! * Mandatory sentinels: `low = 0` (index 0, next → index 1) and `high = p-1`
//!   (index 1, next → 0). Real nullifiers live in `[1, p-2]`.
//! * Leaf hash = `Poseidon(LEC_POSEIDON_IMT, [value, next_index])`
//!   == `compress(Imt, value, Fp::from(next_index))`.
//! * Node hash = `compress(Imt, left, right)`.
//! * Non-membership proof = predecessor leaf + successor leaf + both Merkle paths.
//! * Never prunes; duplicate insertion never happens.

use crate::error::StateError;
use lec_crypto::field::{fp_from_repr, fp_to_repr};
use lec_crypto::poseidon::{hash_imt_leaf, hash_imt_node};
use lec_primitives::constants::NULLIFIER_TREE_DEPTH;
use pasta_curves::Fp;
use std::collections::{BTreeMap, HashMap};
use std::sync::OnceLock;

/// Maximum number of real nullifiers the tree can hold (`2^32 - 2`).
pub const IMT_MAX_LEAVES: u64 = (1u64 << 32) - 2;

/// High sentinel value `p - 1` (`-1` in the field).
pub fn high_sentinel_value() -> Fp {
    -Fp::one()
}

/// Empty IMT subtree hashes: base is the hash of the "empty" leaf `(0, 0)`.
fn imt_empty(depth: usize) -> Fp {
    static EMPTY: OnceLock<Vec<Fp>> = OnceLock::new();
    let empties = EMPTY.get_or_init(|| {
        let mut v = Vec::with_capacity(NULLIFIER_TREE_DEPTH + 1);
        v.push(hash_imt_leaf(Fp::zero(), 0));
        for d in 1..=NULLIFIER_TREE_DEPTH {
            let prev = v[d - 1];
            v.push(hash_imt_node(prev, prev));
        }
        v
    });
    empties[depth]
}

/// IMT leaf.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ImtLeaf {
    pub value: Fp,
    pub next_index: u32,
}

impl ImtLeaf {
    pub fn hash(&self) -> Fp {
        hash_imt_leaf(self.value, self.next_index)
    }
}

/// Merkle path inside the IMT.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ImtPath {
    pub leaf_index: u32,
    pub siblings: [Fp; NULLIFIER_TREE_DEPTH],
}

/// Non-membership proof for a nullifier: predecessor and successor leaves with paths.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NonMembershipProof {
    pub low_leaf: ImtLeaf,
    pub low_index: u32,
    pub low_path: ImtPath,
    pub next_index: u32,
    pub next_leaf: ImtLeaf,
    pub next_path: ImtPath,
}

/// Insertion outcome.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InsertOutcome {
    Inserted { leaf_index: u32, root: [u8; 32] },
    AlreadyExists,
}

/// Nullifier Indexed Merkle Tree state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IndexedMerkleTree {
    leaves: Vec<ImtLeaf>,
    layers: Vec<HashMap<u64, Fp>>,
    ordered: BTreeMap<Fp, u32>,
    root: Fp,
}

impl Default for IndexedMerkleTree {
    fn default() -> Self {
        Self::new()
    }
}

impl IndexedMerkleTree {
    /// New tree with the two mandatory sentinels.
    pub fn new() -> Self {
        let mut layers = Vec::with_capacity(NULLIFIER_TREE_DEPTH + 1);
        for _ in 0..=NULLIFIER_TREE_DEPTH {
            layers.push(HashMap::new());
        }
        let low = ImtLeaf {
            value: Fp::zero(),
            next_index: 1,
        };
        let high = ImtLeaf {
            value: high_sentinel_value(),
            next_index: 0,
        };
        let mut ordered = BTreeMap::new();
        ordered.insert(low.value, 0u32);
        ordered.insert(high.value, 1u32);
        let mut tree = IndexedMerkleTree {
            leaves: vec![low, high],
            layers,
            ordered,
            root: Fp::zero(),
        };
        tree.layers[0].insert(0, low.hash());
        tree.layers[0].insert(1, high.hash());
        tree.root = tree.recompute_path(0);
        tree
    }

    /// Number of leaves including the two sentinels.
    pub fn len(&self) -> usize {
        self.leaves.len()
    }

    /// True if only sentinels are present.
    pub fn is_empty(&self) -> bool {
        self.leaves.len() <= 2
    }

    /// Number of inserted real nullifiers.
    pub fn nullifier_count(&self) -> u64 {
        self.leaves.len() as u64 - 2
    }

    /// Root as canonical field element.
    pub fn root_fp(&self) -> Fp {
        self.root
    }

    /// Root as canonical 32-byte little-endian encoding.
    pub fn root(&self) -> [u8; 32] {
        fp_to_repr(self.root)
    }

    /// Leaf by index.
    pub fn leaf(&self, index: u32) -> Option<ImtLeaf> {
        self.leaves.get(index as usize).copied()
    }

    /// True if `nf` has been inserted.
    pub fn contains(&self, nf: &Fp) -> bool {
        self.ordered.contains_key(nf)
    }

    /// Snapshot bytes for persistent storage (IMT leaves in exact insertion order).
    pub fn snapshot_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(8 + 4 + self.leaves.len() * 36);
        out.extend_from_slice(b"LECIMT1\0");
        out.extend_from_slice(&(self.leaves.len() as u32).to_le_bytes());
        for leaf in &self.leaves {
            out.extend_from_slice(&fp_to_repr(leaf.value));
            out.extend_from_slice(&leaf.next_index.to_le_bytes());
        }
        out
    }

    /// Decode an IMT snapshot and rebuild exact leaf positions / paths / root.
    pub fn from_snapshot_bytes(bytes: &[u8]) -> Result<Self, StateError> {
        if bytes.len() < 12 || &bytes[..8] != b"LECIMT1\0" {
            return Err(StateError::InvalidHeader("bad IMT snapshot magic"));
        }
        let count = u32::from_le_bytes(bytes[8..12].try_into().unwrap()) as usize;
        if count < 2 || count as u64 > IMT_MAX_LEAVES + 2 {
            return Err(StateError::InvalidHeader("IMT snapshot leaf count"));
        }
        if bytes.len() != 12 + count * 36 {
            return Err(StateError::InvalidHeader("IMT snapshot length mismatch"));
        }
        let mut leaves = Vec::with_capacity(count);
        for i in 0..count {
            let start = 12 + i * 36;
            let mut value_bytes = [0u8; 32];
            value_bytes.copy_from_slice(&bytes[start..start + 32]);
            let value = fp_from_repr(&value_bytes).map_err(|_| StateError::InvalidNullifier)?;
            let next_index = u32::from_le_bytes(bytes[start + 32..start + 36].try_into().unwrap());
            leaves.push(ImtLeaf { value, next_index });
        }
        if leaves[0].value != Fp::zero() || leaves[1].value != high_sentinel_value() {
            return Err(StateError::InvalidHeader("IMT sentinel mismatch"));
        }
        if leaves[0].next_index == 0 || leaves[1].next_index != 0 {
            return Err(StateError::InvalidHeader("IMT sentinel next_index"));
        }
        let mut ordered = BTreeMap::new();
        for (i, leaf) in leaves.iter().enumerate() {
            if ordered.insert(leaf.value, i as u32).is_some() {
                return Err(StateError::InvalidHeader("duplicate IMT leaf"));
            }
            if i >= 2 && (leaf.value <= Fp::zero() || leaf.value >= high_sentinel_value()) {
                return Err(StateError::InvalidHeader("IMT nullifier out of range"));
            }
            if leaf.next_index as usize >= leaves.len() {
                return Err(StateError::InvalidHeader("IMT next_index out of range"));
            }
        }
        // Validate the sorted linked-list chain: every leaf's next_index must point at the
        // next-greater value (or the high sentinel); the high sentinel points back to 0.
        let sorted: Vec<(Fp, u32)> = ordered.iter().map(|(v, i)| (*v, *i)).collect();
        for w in sorted.windows(2) {
            let (v, idx) = w[0];
            let (v_next, idx_next) = w[1];
            if v_next <= v || leaves[idx as usize].next_index != idx_next {
                return Err(StateError::InvalidHeader("IMT next_index chain mismatch"));
            }
        }
        if sorted.len() < 2
            || sorted[0].1 != 0
            || sorted[sorted.len() - 1].1 != 1
            || leaves[1].next_index != 0
        {
            return Err(StateError::InvalidHeader("IMT sentinel chain mismatch"));
        }
        let mut layers: Vec<HashMap<u64, Fp>> = Vec::with_capacity(NULLIFIER_TREE_DEPTH + 1);
        for _ in 0..=NULLIFIER_TREE_DEPTH {
            layers.push(HashMap::new());
        }
        for (i, leaf) in leaves.iter().enumerate() {
            layers[0].insert(i as u64, leaf.hash());
        }
        for d in 1..=NULLIFIER_TREE_DEPTH {
            let span = 1u64 << d;
            let nodes = (leaves.len() as u64).div_ceil(span);
            for idx in 0..nodes {
                let left = layers[d - 1]
                    .get(&(idx * 2))
                    .copied()
                    .unwrap_or_else(|| imt_empty(d - 1));
                let right = layers[d - 1]
                    .get(&(idx * 2 + 1))
                    .copied()
                    .unwrap_or_else(|| imt_empty(d - 1));
                layers[d].insert(idx, hash_imt_node(left, right));
            }
        }
        let root = layers[NULLIFIER_TREE_DEPTH]
            .get(&0)
            .copied()
            .unwrap_or_else(|| imt_empty(NULLIFIER_TREE_DEPTH));
        Ok(IndexedMerkleTree {
            leaves,
            layers,
            ordered,
            root,
        })
    }

    fn node_value(&self, depth: usize, index: u64) -> Fp {
        if let Some(v) = self.layers[depth].get(&index) {
            return *v;
        }
        if depth == 0 {
            return imt_empty(0);
        }
        let start = index << depth;
        if start >= self.leaves.len() as u64 {
            return imt_empty(depth);
        }
        let l = self.node_value(depth - 1, index * 2);
        let r = self.node_value(depth - 1, index * 2 + 1);
        hash_imt_node(l, r)
    }

    fn recompute_path(&mut self, index: u64) -> Fp {
        let mut idx = index;
        let mut cur = self.node_value(0, idx);
        for d in 0..NULLIFIER_TREE_DEPTH {
            let sib = self.node_value(d, idx ^ 1);
            let parent = if idx & 1 == 0 {
                hash_imt_node(cur, sib)
            } else {
                hash_imt_node(sib, cur)
            };
            self.layers[d + 1].insert(idx >> 1, parent);
            cur = parent;
            idx >>= 1;
        }
        cur
    }

    /// Authentication path for the leaf at `leaf_index`.
    pub fn witness(&self, leaf_index: u32) -> Option<ImtPath> {
        if leaf_index as usize >= self.leaves.len() {
            return None;
        }
        let mut siblings = [Fp::zero(); NULLIFIER_TREE_DEPTH];
        let mut idx = leaf_index as u64;
        for (d, sibling) in siblings.iter_mut().enumerate() {
            *sibling = self.node_value(d, idx ^ 1);
            idx >>= 1;
        }
        Some(ImtPath {
            leaf_index,
            siblings,
        })
    }

    /// Insert a nullifier; enforces ordering and non-duplication.
    pub fn insert(&mut self, nf: Fp) -> Result<InsertOutcome, StateError> {
        // Nullifiers must lie strictly inside the sentinels: 1 <= nf <= p-2.
        if nf <= Fp::zero() || nf >= high_sentinel_value() {
            return Err(StateError::InvalidNullifier);
        }
        if self.ordered.contains_key(&nf) {
            return Ok(InsertOutcome::AlreadyExists);
        }
        if self.nullifier_count() >= IMT_MAX_LEAVES {
            return Err(StateError::TreeFull);
        }
        // Predecessor (greatest existing value < nf).
        let (&low_val, &low_idx) = self
            .ordered
            .range(..nf)
            .next_back()
            .ok_or(StateError::InvalidNullifier)?;
        let old_next = self.leaves[low_idx as usize].next_index;
        debug_assert!(self.leaves[low_idx as usize].value == low_val);
        // New leaf index.
        let new_index = self.leaves.len() as u32;

        // 1. Update predecessor's next_index to the new leaf.
        self.leaves[low_idx as usize].next_index = new_index;
        let low_hash = self.leaves[low_idx as usize].hash();
        self.layers[0].insert(low_idx as u64, low_hash);
        let _ = self.recompute_path(low_idx as u64);

        // 2. Append the new leaf (nf, old_next).
        let new_leaf = ImtLeaf {
            value: nf,
            next_index: old_next,
        };
        self.leaves.push(new_leaf);
        self.layers[0].insert(new_index as u64, new_leaf.hash());
        self.root = self.recompute_path(new_index as u64);
        self.ordered.insert(nf, new_index);

        Ok(InsertOutcome::Inserted {
            leaf_index: new_index,
            root: self.root(),
        })
    }

    /// Insert a nullifier given as canonical 32-byte encoding.
    pub fn insert_bytes(&mut self, nf: &[u8; 32]) -> Result<InsertOutcome, StateError> {
        let f = fp_from_repr(nf).map_err(|_| StateError::InvalidNullifier)?;
        self.insert(f)
    }

    fn verify_path(root: Fp, leaf_hash: Fp, path: &ImtPath) -> bool {
        let mut cur = leaf_hash;
        let mut idx = path.leaf_index as u64;
        for sibling in path.siblings.iter() {
            if idx & 1 == 0 {
                cur = hash_imt_node(cur, *sibling);
            } else {
                cur = hash_imt_node(*sibling, cur);
            }
            idx >>= 1;
        }
        cur == root
    }

    /// Produce a non-membership proof for a nullifier not in the tree.
    pub fn non_membership(&self, nf: Fp) -> Option<NonMembershipProof> {
        if self.ordered.contains_key(&nf) {
            return None;
        }
        if nf <= Fp::zero() || nf >= high_sentinel_value() {
            return None;
        }
        let (&low_val, &low_idx) = self.ordered.range(..nf).next_back()?;
        let low_leaf = self.leaves[low_idx as usize];
        debug_assert_eq!(low_leaf.value, low_val);
        let next_index = low_leaf.next_index;
        let next_leaf = *self.leaves.get(next_index as usize)?;
        if !(low_leaf.value < nf && nf < next_leaf.value) {
            return None;
        }
        let low_path = self.witness(low_idx)?;
        let next_path = self.witness(next_index)?;
        Some(NonMembershipProof {
            low_leaf,
            low_index: low_idx,
            low_path,
            next_index,
            next_leaf,
            next_path,
        })
    }

    /// Verify a non-membership proof against `root`.
    ///
    /// S-1 fix: every path's `leaf_index` must equal the index bound in the proof
    /// (`low_path.leaf_index == low_index`, `next_path.leaf_index == next_index`). Without
    /// these bindings a forged proof could claim `next_index` points at the spent leaf while
    /// supplying the high sentinel's (valid) path for a different index, making any spent
    /// nullifier look absent (`verify_non_membership == true`). Sentinel shapes and bounds
    /// are also enforced explicitly.
    pub fn verify_non_membership(
        root: &[u8; 32],
        nf: &[u8; 32],
        proof: &NonMembershipProof,
    ) -> bool {
        let Ok(root_fp) = fp_from_repr(root) else {
            return false;
        };
        let Ok(nf_fp) = fp_from_repr(nf) else {
            return false;
        };
        // Nullifiers must lie strictly inside the sentinels: 1 <= nf <= p-2.
        if nf_fp <= Fp::zero() || nf_fp >= high_sentinel_value() {
            return false;
        }
        if proof.low_index == proof.next_index {
            return false;
        }
        // S-1: bind the Merkle paths to the proof's leaf indexes.
        if proof.low_path.leaf_index != proof.low_index
            || proof.next_path.leaf_index != proof.next_index
        {
            return false;
        }
        if proof.low_leaf.next_index != proof.next_index {
            return false;
        }
        if !(proof.low_leaf.value < nf_fp && nf_fp < proof.next_leaf.value) {
            return false;
        }
        // Sentinel shape checks: index 0 is the low sentinel (value 0, next 1); index 1 is
        // the high sentinel (value p-1, next 0). The high sentinel can never be a predecessor
        // of a valid nf (< p-1) and the low sentinel can never be a successor.
        if proof.low_index == 1 || proof.next_index == 0 {
            return false;
        }
        if proof.low_index == 0 {
            if proof.low_leaf.value != Fp::zero() {
                return false;
            }
        } else if proof.low_leaf.value <= Fp::zero() || proof.low_leaf.value >= high_sentinel_value()
        {
            return false;
        }
        if proof.next_index == 1 {
            if proof.next_leaf.value != high_sentinel_value() || proof.next_leaf.next_index != 0 {
                return false;
            }
        } else if proof.next_leaf.value <= Fp::zero()
            || proof.next_leaf.value >= high_sentinel_value()
        {
            return false;
        }
        Self::verify_path(root_fp, proof.low_leaf.hash(), &proof.low_path)
            && Self::verify_path(root_fp, proof.next_leaf.hash(), &proof.next_path)
    }
}
