//! Note Commitment Tree (NCT), depth 32, append-only (Blueprint §4.2).
//!
//! * Leaf = `cm` (`Fp`).
//! * Node = `Poseidon(LEC_POSEIDON_NCT, left, right)` == `compress(Nct, left, right)`.
//! * Empty subtree hashes are precomputed; `leaf 0` / left-most path uses them.
//! * `SubtreeRoot` is recorded at every `2^16 = 65,536` leaves boundary.

use crate::error::StateError;
use lec_crypto::field::{fp_from_repr, fp_to_repr};
use lec_crypto::poseidon::hash_nct_node;
use lec_primitives::constants::{NOTE_TREE_DEPTH, SUBTREE_DEPTH};
use pasta_curves::Fp;
use std::collections::HashMap;
use std::sync::OnceLock;

/// Number of leaves per subtree (`2^16`).
pub const SUBTREE_LEAVES: u64 = 1u64 << SUBTREE_DEPTH;

/// Precomputed empty subtree hashes: `EMPTY[d]` is the root of an empty subtree of height `d`.
pub fn empty_subtree(depth: usize) -> Fp {
    static EMPTY: OnceLock<Vec<Fp>> = OnceLock::new();
    let empties = EMPTY.get_or_init(|| {
        let mut v = Vec::with_capacity(NOTE_TREE_DEPTH + 1);
        v.push(Fp::from(0u64));
        for d in 1..=NOTE_TREE_DEPTH {
            let prev = v[d - 1];
            v.push(hash_nct_node(prev, prev));
        }
        v
    });
    empties[depth]
}

/// Merkle authentication path for a leaf.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MerklePath {
    pub leaf_index: u64,
    pub siblings: [Fp; NOTE_TREE_DEPTH],
}

/// Recorded subtree root at a depth-16 boundary.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SubtreeRoot {
    pub pool_id: u8,
    pub subtree_index: u32,
    pub root: [u8; 32],
    pub completing_height: u64,
    pub completing_hash: [u8; 32],
    pub leaf_count: u64,
}

/// Append-only Note Commitment Tree state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NoteCommitmentTree {
    size: u64,
    root: Fp,
    /// Stored nodes: `layers[d][i]` = hash of the node at level `d`, index `i`.
    /// Missing nodes are empty subtrees.
    layers: Vec<HashMap<u64, Fp>>,
    subtree_roots: Vec<SubtreeRoot>,
}

impl Default for NoteCommitmentTree {
    fn default() -> Self {
        Self::new()
    }
}

impl NoteCommitmentTree {
    /// Empty tree.
    pub fn new() -> Self {
        let mut layers = Vec::with_capacity(NOTE_TREE_DEPTH + 1);
        for _ in 0..=NOTE_TREE_DEPTH {
            layers.push(HashMap::new());
        }
        NoteCommitmentTree {
            size: 0,
            root: empty_subtree(NOTE_TREE_DEPTH),
            layers,
            subtree_roots: Vec::new(),
        }
    }

    /// Number of appended leaves.
    pub fn size(&self) -> u64 {
        self.size
    }

    /// Root as canonical field element.
    pub fn root_fp(&self) -> Fp {
        self.root
    }

    /// Root as canonical 32-byte little-endian encoding.
    pub fn root(&self) -> [u8; 32] {
        fp_to_repr(self.root)
    }

    /// Append a note commitment at `leaf 0` of the next free index.
    pub fn append(&mut self, cm: [u8; 32]) -> Result<u64, StateError> {
        self.append_at(cm, 0, [0u8; 32])
    }

    /// Append a note commitment, recording subtree metadata when a subtree completes.
    pub fn append_at(
        &mut self,
        cm: [u8; 32],
        completing_height: u64,
        completing_hash: [u8; 32],
    ) -> Result<u64, StateError> {
        let leaf = fp_from_repr(&cm).map_err(|_| StateError::InvalidNullifier)?;
        let index = self.size;
        if index >= (1u64 << NOTE_TREE_DEPTH) - 1 {
            return Err(StateError::TreeFull);
        }
        self.set_layer_node(0, index, leaf);

        let mut cur = leaf;
        let mut idx = index;
        for d in 0..NOTE_TREE_DEPTH {
            if idx & 1 == 0 {
                // Left child: right sibling is empty.
                cur = hash_nct_node(cur, empty_subtree(d));
            } else {
                let left = self.node_value(d, idx - 1);
                cur = hash_nct_node(left, cur);
                self.set_layer_node(d + 1, idx >> 1, cur);
            }
            idx >>= 1;
        }
        self.root = cur;
        self.size += 1;

        // Record a SubtreeRoot whenever a depth-16 subtree completes.
        if self.size.is_multiple_of(SUBTREE_LEAVES) {
            let subtree_index = (self.size / SUBTREE_LEAVES - 1) as u32;
            let sub_root = self
                .layer_node(SUBTREE_DEPTH, subtree_index as u64)
                .ok_or(StateError::InvalidHeader("missing subtree root"))?;
            self.subtree_roots.push(SubtreeRoot {
                pool_id: 1,
                subtree_index,
                root: fp_to_repr(sub_root),
                completing_height,
                completing_hash,
                leaf_count: self.size,
            });
        }
        Ok(index)
    }

    fn set_layer_node(&mut self, depth: usize, index: u64, value: Fp) {
        self.layers[depth].insert(index, value);
    }

    /// Value of the node at `(depth, index)`: stored value if completed, `empty_subtree`
    /// if entirely beyond `size`, or recursively computed for a partially filled subtree.
    fn node_value(&self, depth: usize, index: u64) -> Fp {
        if let Some(v) = self.layers[depth].get(&index) {
            return *v;
        }
        if depth == 0 {
            return empty_subtree(0);
        }
        let start = index << depth;
        if start >= self.size {
            return empty_subtree(depth);
        }
        let l = self.node_value(depth - 1, index * 2);
        let r = self.node_value(depth - 1, index * 2 + 1);
        hash_nct_node(l, r)
    }

    fn layer_node(&self, depth: usize, index: u64) -> Option<Fp> {
        if self.layers[depth].contains_key(&index) || (index << depth) < self.size {
            Some(self.node_value(depth, index))
        } else {
            None
        }
    }

    fn sibling(&self, depth: usize, index: u64) -> Fp {
        self.node_value(depth, index)
    }

    /// Authentication path for `leaf_index`, or `None` if the index is out of range.
    pub fn witness(&self, leaf_index: u64) -> Option<MerklePath> {
        if leaf_index >= self.size {
            return None;
        }
        let mut siblings = [Fp::from(0u64); NOTE_TREE_DEPTH];
        let mut idx = leaf_index;
        for (d, sibling) in siblings.iter_mut().enumerate() {
            *sibling = self.sibling(d, idx ^ 1);
            idx >>= 1;
        }
        Some(MerklePath {
            leaf_index,
            siblings,
        })
    }

    /// Verify a membership path against `root`.
    pub fn verify_membership(root: &[u8; 32], cm: &[u8; 32], path: &MerklePath) -> bool {
        let Ok(root_fp) = fp_from_repr(root) else {
            return false;
        };
        let Ok(cm_fp) = fp_from_repr(cm) else {
            return false;
        };
        if path.leaf_index >= (1u64 << NOTE_TREE_DEPTH) {
            return false;
        }
        let mut cur = cm_fp;
        let mut idx = path.leaf_index;
        for sibling in path.siblings.iter() {
            if idx & 1 == 0 {
                cur = hash_nct_node(cur, *sibling);
            } else {
                cur = hash_nct_node(*sibling, cur);
            }
            idx >>= 1;
        }
        cur == root_fp
    }

    /// Fill `completing_hash` for any subtree root recorded with a zero placeholder hash
    /// (called once the final block hash is known).
    pub fn fill_pending_subtree_hashes(&mut self, block_hash: [u8; 32]) {
        for sr in self.subtree_roots.iter_mut() {
            if sr.completing_hash == [0u8; 32] {
                sr.completing_hash = block_hash;
            }
        }
    }

    /// All recorded subtree roots (or a page of them).
    pub fn subtree_roots(&self, start: u32, max: u16) -> Vec<SubtreeRoot> {
        self.subtree_roots
            .iter()
            .filter(|s| s.subtree_index >= start)
            .take(max as usize)
            .cloned()
            .collect()
    }

    /// Number of completed subtrees recorded.
    pub fn subtree_count(&self) -> u32 {
        self.subtree_roots.len() as u32
    }

    /// Snapshot bytes for persistent storage (NCT section: leaves + depth-16 subtree
    /// roots metadata). Sparse internal layers are rebuilt deterministically.
    pub fn snapshot_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(8 + 8 + self.size as usize * 32 + 4);
        out.extend_from_slice(b"LECNCT1\0");
        out.extend_from_slice(&self.size.to_le_bytes());
        for i in 0..self.size {
            let leaf = self.layers[0].get(&i).copied().unwrap_or(empty_subtree(0));
            out.extend_from_slice(&fp_to_repr(leaf));
        }
        out.extend_from_slice(&(self.subtree_roots.len() as u32).to_le_bytes());
        for sr in &self.subtree_roots {
            out.push(sr.pool_id);
            out.extend_from_slice(&sr.subtree_index.to_le_bytes());
            out.extend_from_slice(&sr.root);
            out.extend_from_slice(&sr.completing_height.to_le_bytes());
            out.extend_from_slice(&sr.completing_hash);
            out.extend_from_slice(&sr.leaf_count.to_le_bytes());
        }
        out
    }

    /// Decode an NCT snapshot section and rebuild the exact append-only tree.
    pub fn from_snapshot_bytes(bytes: &[u8]) -> Result<Self, StateError> {
        if bytes.len() < 16 || &bytes[..8] != b"LECNCT1\0" {
            return Err(StateError::InvalidHeader("bad NCT snapshot magic"));
        }
        let size = u64::from_le_bytes(bytes[8..16].try_into().unwrap());
        if size > (1u64 << NOTE_TREE_DEPTH) - 1 {
            return Err(StateError::TreeFull);
        }
        let leaves_end = 16usize
            .checked_add(
                (size as usize)
                    .checked_mul(32)
                    .ok_or(StateError::Overflow)?,
            )
            .ok_or(StateError::Overflow)?;
        if leaves_end + 4 > bytes.len() {
            return Err(StateError::InvalidHeader("NCT snapshot truncated"));
        }
        let subtree_count =
            u32::from_le_bytes(bytes[leaves_end..leaves_end + 4].try_into().unwrap()) as usize;
        let expected = leaves_end + 4 + subtree_count * 85;
        if bytes.len() != expected {
            return Err(StateError::InvalidHeader("NCT snapshot length mismatch"));
        }
        let mut meta: HashMap<u32, SubtreeRoot> = HashMap::new();
        let mut pos = leaves_end + 4;
        for _ in 0..subtree_count {
            let pool_id = bytes[pos];
            pos += 1;
            let subtree_index = u32::from_le_bytes(bytes[pos..pos + 4].try_into().unwrap());
            pos += 4;
            let mut root = [0u8; 32];
            root.copy_from_slice(&bytes[pos..pos + 32]);
            pos += 32;
            let completing_height = u64::from_le_bytes(bytes[pos..pos + 8].try_into().unwrap());
            pos += 8;
            let mut completing_hash = [0u8; 32];
            completing_hash.copy_from_slice(&bytes[pos..pos + 32]);
            pos += 32;
            let leaf_count = u64::from_le_bytes(bytes[pos..pos + 8].try_into().unwrap());
            pos += 8;
            meta.insert(
                subtree_index,
                SubtreeRoot {
                    pool_id,
                    subtree_index,
                    root,
                    completing_height,
                    completing_hash,
                    leaf_count,
                },
            );
        }
        let mut tree = Self::new();
        for i in 0..size {
            let start = 16 + i as usize * 32;
            let mut cm = [0u8; 32];
            cm.copy_from_slice(&bytes[start..start + 32]);
            let (h, hash) = if (i + 1) % SUBTREE_LEAVES == 0 {
                let si = (i / SUBTREE_LEAVES) as u32;
                let m = meta
                    .get(&si)
                    .ok_or(StateError::InvalidHeader("missing subtree metadata"))?;
                (m.completing_height, m.completing_hash)
            } else {
                (0u64, [0u8; 32])
            };
            tree.append_at(cm, h, hash)?;
            if (i + 1) % SUBTREE_LEAVES == 0 {
                let si = (i / SUBTREE_LEAVES) as u32;
                let m = meta.get(&si).unwrap();
                let built = tree.subtree_roots.last().unwrap();
                if built.root != m.root || built.leaf_count != m.leaf_count {
                    return Err(StateError::RootMismatch("NCT subtree snapshot"));
                }
            }
        }
        if tree.subtree_roots.len() != meta.len() {
            return Err(StateError::RootMismatch("NCT subtree count"));
        }
        Ok(tree)
    }

    /// Rebuild a tree from raw leaves (archive reference; O(n·32)).
    pub fn from_leaves(leaves: &[[u8; 32]]) -> Result<Self, StateError> {
        let mut tree = Self::new();
        for (i, cm) in leaves.iter().enumerate() {
            tree.append_at(*cm, 0, [0u8; 32])?;
            let _ = i;
        }
        Ok(tree)
    }
}

/// Convenience: test whether a subtree root entry matches expected values.
impl SubtreeRoot {
    pub fn matches(&self, root: &[u8; 32], index: u32, leaf_count: u64) -> bool {
        self.root == *root && self.subtree_index == index && self.leaf_count == leaf_count
    }
}
