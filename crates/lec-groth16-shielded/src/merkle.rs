//! Depth-32 Poseidon1-BN254 **Note Commitment Tree** (NCT) helpers — the native mirror
//! of the in-circuit Merkle membership gadget in [`crate::circuit`].
//!
//! * Depth: `MERKLE_DEPTH = 32` levels (2³² leaves).
//! * Leaf value: `cm` itself (an `Fr` produced by [`crate::poseidon::hash_cm`]).
//! * Internal node at height `level` (Bob `#693`, level included):
//!   `merkle_node(level, left, right) = Poseidon1(Merkle, [level, left, right])`,
//!   where `level ∈ 0..32` is the **height of the two children** (0 = two leaves →
//!   height-1 node; 31 = two height-31 nodes → root at height 32).
//! * Empty leaf: `Fr::zero()`; empty subtree roots `EMPTY_ROOTS_BN254[0] = 0`,
//!   `EMPTY_ROOTS_BN254[level+1] = merkle_node(level, roots[level], roots[level])`.
//!   `EMPTY_ROOTS_BN254[32]` is the root of the all-empty tree.
//! * Path index: 32-bit leaf position `pos`, **LSB first** — bit `level` of `pos`
//!   selects the side at level `level`: `0` = current node is the left child,
//!   `1` = current node is the right child. The circuit binds `pos` to both the path
//!   directions and the nullifier preimage (`nf = Poseidon1(Nf, [nk, rho, pos])`).
//!
//! `EMPTY_ROOTS_BN254[0..=32]` is exported canonically (JSON + Rust vector) into
//! `fixtures/empty_roots_bn254.json` / `fixtures/empty_roots_bn254.rs` by the
//! `export_shielded_vk` example so Rust ↔ TS ↔ WASM never mismatch (`E-0402`).

use crate::poseidon::merkle_node;
use ark_bn254::Fr;
use ark_ff::{BigInteger, PrimeField, Zero};
use sha2::{Digest, Sha256};
use std::sync::OnceLock;

/// Depth of the note commitment tree.
pub const MERKLE_DEPTH: usize = 32;

static EMPTY_ROOTS: OnceLock<[Fr; MERKLE_DEPTH + 1]> = OnceLock::new();

/// `EMPTY_ROOTS_BN254[level]` = root of a fully empty subtree of height `level`
/// (`roots[0] = 0` leaf; `roots[level+1] = merkle_node(level, roots[level], roots[level])`;
/// `roots[32]` = empty tree root). 33 entries: `[0..=32]`.
pub fn empty_subtree_roots() -> &'static [Fr; MERKLE_DEPTH + 1] {
    EMPTY_ROOTS.get_or_init(|| {
        let mut roots = [Fr::zero(); MERKLE_DEPTH + 1];
        for level in 0..MERKLE_DEPTH {
            roots[level + 1] = merkle_node(level, roots[level], roots[level]);
        }
        roots
    })
}

/// Root of the all-empty depth-32 tree (`EMPTY_ROOTS_BN254[32]`).
pub fn empty_merkle_root() -> Fr {
    empty_subtree_roots()[MERKLE_DEPTH]
}

/// Native Merkle root from a leaf, its 32-bit position (LSB-first) and sibling path.
pub fn merkle_root_from_path(leaf: Fr, pos: u32, path: &[Fr; MERKLE_DEPTH]) -> Fr {
    let mut cur = leaf;
    for (level, sibling) in path.iter().enumerate() {
        let bit = (pos >> level) & 1;
        cur = if bit == 0 {
            merkle_node(level, cur, *sibling)
        } else {
            merkle_node(level, *sibling, cur)
        };
    }
    cur
}

/// Path and anchor for a tree whose only non-zero leaf is `leaf` at `pos`
/// (every sibling subtree is an empty subtree of the matching height).
pub fn single_leaf_merkle_path(leaf: Fr, pos: u32) -> (Fr, [Fr; MERKLE_DEPTH]) {
    let roots = empty_subtree_roots();
    let mut path = [Fr::zero(); MERKLE_DEPTH];
    path.copy_from_slice(&roots[..MERKLE_DEPTH]);
    let anchor = merkle_root_from_path(leaf, pos, &path);
    (anchor, path)
}

/// `fr` to 32-byte little-endian hex.
fn le_hex(v: &Fr) -> String {
    let mut out = [0u8; 32];
    out.copy_from_slice(&v.into_bigint().to_bytes_le());
    hex::encode(out)
}

fn dec(v: &Fr) -> String {
    v.into_bigint().to_string()
}

/// Canonical SHA-256 pin of the `EMPTY_ROOTS_BN254[0..=32]` vector:
/// `SHA-256("LEC_EMPTY_ROOTS_BN254_V1" || 33 × 32-byte LE values)`.
pub fn empty_roots_sha256() -> [u8; 32] {
    let roots = empty_subtree_roots();
    let mut h = Sha256::new();
    h.update(b"LEC_EMPTY_ROOTS_BN254_V1");
    for r in roots.iter() {
        let mut b = [0u8; 32];
        b.copy_from_slice(&r.into_bigint().to_bytes_le());
        h.update(b);
    }
    let d = h.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&d);
    out
}

/// Canonical JSON export of `EMPTY_ROOTS_BN254[0..=32]` (Jack `#695`):
/// values in 32-byte little-endian hex and decimal, with the vector SHA-256 pin.
pub fn empty_roots_json() -> String {
    let roots = empty_subtree_roots();
    let mut s = String::new();
    s.push_str("{\n");
    s.push_str("  \"name\": \"EMPTY_ROOTS_BN254\",\n");
    s.push_str("  \"note\": \"roots[level] = empty subtree root of height `level`; roots[0] = 0 (empty leaf); roots[level+1] = Poseidon1(Merkle, [level, roots[level], roots[level]]); roots[32] = empty tree root. Values are canonical BN254 Fr, little-endian 32 bytes.\",\n");
    s.push_str(&format!(
        "  \"sha256\": \"{}\",\n",
        hex::encode(empty_roots_sha256())
    ));
    s.push_str("  \"length\": 33,\n");
    s.push_str("  \"le_hex\": [\n");
    for (i, r) in roots.iter().enumerate() {
        let comma = if i + 1 == roots.len() { "" } else { "," };
        s.push_str(&format!("    \"{}\"{}\n", le_hex(r), comma));
    }
    s.push_str("  ],\n");
    s.push_str("  \"decimal\": [\n");
    for (i, r) in roots.iter().enumerate() {
        let comma = if i + 1 == roots.len() { "" } else { "," };
        s.push_str(&format!("    \"{}\"{}\n", dec(r), comma));
    }
    s.push_str("  ]\n");
    s.push_str("}\n");
    s
}

/// Canonical Rust export of `EMPTY_ROOTS_BN254[0..=32]` (32-byte LE hex constants).
pub fn empty_roots_rust() -> String {
    let roots = empty_subtree_roots();
    let mut s = String::new();
    s.push_str(
        "// Canonical EMPTY_ROOTS_BN254[0..=32] (generated by export_shielded_vk; do not edit)\n",
    );
    s.push_str(
        "// roots[level] = empty subtree root of height `level`; roots[32] = empty tree root.\n",
    );
    s.push_str(
        "// Each value is the 32-byte little-endian canonical encoding of an Fr element.\n\n",
    );
    s.push_str(&format!(
        "pub const EMPTY_ROOTS_BN254_SHA256: &str = \"{}\";\n\n",
        hex::encode(empty_roots_sha256())
    ));
    s.push_str("pub const EMPTY_ROOTS_BN254_LE_HEX: [&str; 33] = [\n");
    for r in roots.iter() {
        s.push_str(&format!("    \"{}\",\n", le_hex(r)));
    }
    s.push_str("];\n");
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_roots_are_33_and_pinned() {
        let roots = empty_subtree_roots();
        assert_eq!(roots.len(), 33);
        assert!(roots[0].is_zero());
        assert_ne!(roots[1], roots[0]);
        assert_ne!(roots[32], roots[31]);
        assert_eq!(empty_merkle_root(), roots[32]);
        assert_eq!(empty_roots_sha256(), empty_roots_sha256());
    }

    #[test]
    fn single_leaf_path_reproduces_anchor() {
        let leaf = crate::poseidon::hash_cm(
            Fr::from(10u64),
            Fr::from(42u64),
            Fr::from(99u64),
            Fr::from(1234u64),
        );
        let (anchor, path) = single_leaf_merkle_path(leaf, 5);
        assert_eq!(anchor, merkle_root_from_path(leaf, 5, &path));
        assert_ne!(anchor, merkle_root_from_path(leaf, 6, &path));
        assert_ne!(anchor, empty_merkle_root());
    }
}
