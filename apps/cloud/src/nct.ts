/**
 * Phase 8B Wave 2 — **real depth-32 Poseidon1-BN254 Note Commitment Tree (NCT)**
 * frontier (`32 × 32 B = 1,024 B`), batch append in `O(K + 32)` Merkle hashes,
 * `2^16`-leaf subtree checkpoints, per-block undo journal and canonical anchor
 * history (`valid_anchors`).
 *
 * Mirrors `crates/lec-groth16-shielded/src/merkle.rs`:
 *   - leaf = `cm` (canonical BN254 Fr)
 *   - `merkle_node(level, left, right) = Poseidon1(Merkle, [level, left, right])`
 *     where `level ∈ 0..31` is the height of the two children
 *   - leaf positions are `pos`, LSB-first: bit `level` selects the side
 *   - empty leaf = 0, `EMPTY_ROOTS_BN254[0..=32]` (root `690b7d6d…3308`)
 *   - `EMPTY_ROOTS_BN254[32]` is the empty-tree root.
 *
 * Frontier layout (invariant after `treeSize` appended leaves):
 *   for every level `l` with bit `l` of `treeSize` == 1, `frontier[l]` holds the
 *   root of the completed height-`l` subtree that is the left sibling on the path
 *   of the next leaf (`treeSize`). Levels with bit 0 are canonically stored as
 *   `EMPTY_ROOTS_BN254[l]`. This lets a batch of K leaves advance the frontier with
 *   O(K + 32) node hashes (amortized O(1) per leaf plus a 32-hash root fold).
 *
 * The tree root is NOT stored as a redundant mutable cache in JS: `nctRootFromFrontier`
 * derives it from `(treeSize, frontier)` deterministically.
 */

import { sha256, toBlob, toBytes, toHex } from './crypto';
import { queryAll, queryOne, type SqlStorageLike } from './sql';
import {
  emptyRootsBn254,
  frToLe32,
  frToLeHex,
  le32ToFrCanonical,
  merkleNode,
  BN254_FR_MODULUS,
} from './poseidon-bn254';

export const NCT_DEPTH = 32;
/** `32 levels × 32 bytes` = 1,024-byte frontier blob. */
export const NCT_FRONTIER_BYTES = NCT_DEPTH * 32;
/** A `2^16 = 65,536`-leaf subtree is checkpointed in `nct_subtrees`. */
export const NCT_SUBTREE_HEIGHT = 16;
export const NCT_SUBTREE_LEAVES = 1 << NCT_SUBTREE_HEIGHT; // 65,536
export const NCT_MAX_LEAVES = 2 ** NCT_DEPTH; // 2^32 leaves (4294967296)

export interface NctState {
  /** Number of leaves appended (leaf positions are `0 .. treeSize-1`). */
  treeSize: number;
  /** 32 frontier entries (see invariant above); length always 32. */
  frontier: bigint[];
}

export interface CompletedSubtree {
  /** 0-based index of the completed `2^16` subtree (`leafCount / 65536 - 1`). */
  index: number;
  /** Subtree root of height 16 (BN254 Fr). */
  root: bigint;
  /** Number of leaves the subtree covers (always 65,536). */
  leafCount: number;
  /** Tree size right after the completing leaf. */
  completedTreeSize: number;
}

export interface NctAppendResult {
  state: NctState;
  completedSubtrees: CompletedSubtree[];
  /** Number of `merkle_node` hashes performed by this batch (O(K + 32)). */
  hashes: number;
}

/** Canonical empty NCT state: `treeSize = 0`, frontier = `EMPTY_ROOTS_BN254[0..31]`. */
export function emptyNctState(): NctState {
  const roots = emptyRootsBn254();
  const frontier = new Array<bigint>(NCT_DEPTH);
  for (let l = 0; l < NCT_DEPTH; l++) frontier[l] = roots[l]!;
  return { treeSize: 0, frontier };
}

function bitAt(value: number, level: number): number {
  return Math.floor(value / 2 ** level) & 1;
}

/**
 * Recompute the depth-32 tree root from `(treeSize, frontier)` with 32 hashes
 * (mirror of `merkle_root_from_path(EMPTY_LEAF, treeSize, frontier)`).
 */
export function nctRootFromFrontier(treeSize: number, frontier: readonly bigint[]): bigint {
  if (!Number.isSafeInteger(treeSize) || treeSize < 0 || treeSize > NCT_MAX_LEAVES) {
    throw new RangeError(`nctRootFromFrontier: bad treeSize ${String(treeSize)}`);
  }
  if (frontier.length !== NCT_DEPTH) {
    throw new RangeError(`nctRootFromFrontier: frontier must have ${NCT_DEPTH} entries`);
  }
  const roots = emptyRootsBn254();
  let cur = 0n;
  for (let l = 0; l < NCT_DEPTH; l++) {
    if (bitAt(treeSize, l) === 1) {
      cur = merkleNode(l, frontier[l]!, cur);
    } else {
      cur = merkleNode(l, cur, roots[l]!);
    }
  }
  return cur;
}

/** Current root of an NCT state. */
export function nctRoot(state: NctState): bigint {
  return nctRootFromFrontier(state.treeSize, state.frontier);
}

/** Current root as 32-byte LE hex. */
export function nctRootHex(state: NctState): string {
  return frToLeHex(nctRoot(state));
}

/**
 * Append a batch of `cm_out` leaves to the frontier.
 *
 * Each leaf is placed at the next sequential position. The update consumes the
 * trailing-1 bits of the position (each consuming one stored left-sibling node),
 * stores the resulting completed node at the first 0 bit and clears the consumed
 * levels — amortized one node hash per leaf. Total hashes for K leaves (not
 * straddling many power-of-two boundaries) ≤ K + 31, plus 32 for the root fold.
 *
 * A `2^16` subtree checkpoint is emitted right when its last leaf is appended
 * (`treeSize % 65536 === 0`); the completed root is `frontier[16]`.
 */
export function appendNctLeaves(state: NctState, leaves: readonly bigint[]): NctAppendResult {
  const roots = emptyRootsBn254();
  const frontier = state.frontier.slice();
  let size = state.treeSize;
  let hashes = 0;
  const completedSubtrees: CompletedSubtree[] = [];

  for (const leaf of leaves) {
    if (typeof leaf !== 'bigint' || leaf < 0n || leaf >= BN254_FR_MODULUS) {
      throw new RangeError('appendNctLeaves: leaf is not a canonical BN254 Fr element');
    }
    if (size >= NCT_MAX_LEAVES) {
      throw new RangeError('appendNctLeaves: tree is full (2^32 leaves)');
    }
    let cur = leaf;
    let l = 0;
    let pos = size;
    while (l < NCT_DEPTH && bitAt(pos, l) === 1) {
      const left = frontier[l]!;
      if (left >= BN254_FR_MODULUS) {
        throw new Error(`appendNctLeaves: frontier[${l}] is not a canonical Fr element`);
      }
      cur = merkleNode(l, left, cur);
      hashes += 1;
      l += 1;
    }
    if (l >= NCT_DEPTH) throw new Error('appendNctLeaves: tree overflow');
    frontier[l] = cur;
    for (let k = 0; k < l; k++) frontier[k] = roots[k]!;
    pos += 1;
    size = pos;
    if (size % NCT_SUBTREE_LEAVES === 0) {
      completedSubtrees.push({
        index: size / NCT_SUBTREE_LEAVES - 1,
        root: frontier[NCT_SUBTREE_HEIGHT]!,
        leafCount: NCT_SUBTREE_LEAVES,
        completedTreeSize: size,
      });
    }
  }
  // Fold the frontier into the current root (32 hashes; not stored in the frontier).
  nctRootFromFrontier(size, frontier);
  hashes += NCT_DEPTH;
  return { state: { treeSize: size, frontier }, completedSubtrees, hashes };
}

/** Serialize the 32 frontier entries as `32 × 32 B = 1,024 B` (canonical LE Fr). */
export function encodeNctFrontier(frontier: readonly bigint[]): Uint8Array {
  if (frontier.length !== NCT_DEPTH) {
    throw new RangeError(`encodeNctFrontier: expected ${NCT_DEPTH} entries`);
  }
  const out = new Uint8Array(NCT_FRONTIER_BYTES);
  for (let l = 0; l < NCT_DEPTH; l++) out.set(frToLe32(frontier[l]!), l * 32);
  return out;
}

/** Decode a 1,024-byte frontier blob; rejects wrong length and non-canonical (`>= q`) words. */
export function decodeNctFrontier(blob: Uint8Array): bigint[] {
  if (blob.length !== NCT_FRONTIER_BYTES) {
    throw new RangeError(`decodeNctFrontier: expected ${NCT_FRONTIER_BYTES} B, got ${blob.length} B`);
  }
  const frontier = new Array<bigint>(NCT_DEPTH);
  for (let l = 0; l < NCT_DEPTH; l++) {
    const v = le32ToFrCanonical(blob.subarray(l * 32, l * 32 + 32));
    if (v === null) {
      throw new RangeError(`decodeNctFrontier: frontier[${l}] is not a canonical BN254 Fr element`);
    }
    frontier[l] = v;
  }
  return frontier;
}

/** 32-byte LE hex of the current frontier (diagnostics/tests). */
export function nctStateFrontierHex(state: NctState): string[] {
  return state.frontier.map((v) => frToLeHex(v));
}

/** A pure snapshot/undo record mirroring the `nct_undo` row. */
export interface NctUndoSnapshot {
  prevTreeSize: number;
  prevFrontierBlob: Uint8Array;
  prevNoteRoot: string;
}

export function snapshotNctState(state: NctState): NctUndoSnapshot {
  return {
    prevTreeSize: state.treeSize,
    prevFrontierBlob: encodeNctFrontier(state.frontier),
    prevNoteRoot: nctRootHex(state),
  };
}

export function restoreNctState(snap: NctUndoSnapshot): NctState {
  return {
    treeSize: snap.prevTreeSize,
    frontier: decodeNctFrontier(snap.prevFrontierBlob),
  };
}

/** Single-leaf Merkle anchor (only `leaf` at `pos`, all siblings empty) — mirrors
 * `single_leaf_merkle_path(leaf, pos).0` in the Rust crate. */
export function singleLeafAnchor(leaf: bigint, pos: number): bigint {
  if (!Number.isSafeInteger(pos) || pos < 0 || pos >= NCT_MAX_LEAVES) {
    throw new RangeError('singleLeafAnchor: bad pos');
  }
  const roots = emptyRootsBn254();
  let cur = leaf;
  for (let l = 0; l < NCT_DEPTH; l++) {
    if (bitAt(pos, l) === 0) cur = merkleNode(l, cur, roots[l]!);
    else cur = merkleNode(l, roots[l]!, cur);
  }
  return cur;
}

// ───────────────────────────── SQLite persistence (ChainDO) ─────────────────────────────

/** Canonical empty BN254 NCT root hex (`EMPTY_ROOTS_BN254[32]`). */
export const EMPTY_NCT_ROOT_HEX = frToLeHex(emptyRootsBn254()[32]!);

/** DDL statements added to `CHAIN_SCHEMA_STATEMENTS` (additive, zero re-genesis). */
export const NCT_SCHEMA_STATEMENTS: readonly string[] = [
  `CREATE TABLE IF NOT EXISTS nct_frontier (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    tree_size INTEGER NOT NULL,
    note_root TEXT NOT NULL,
    frontier BLOB NOT NULL CHECK(length(frontier) = 1024),
    updated_height INTEGER NOT NULL
  ) WITHOUT ROWID`,
  `CREATE TABLE IF NOT EXISTS nct_subtrees (
    subtree_index INTEGER PRIMARY KEY,
    root TEXT NOT NULL,
    leaf_count INTEGER NOT NULL,
    completing_height INTEGER NOT NULL,
    completing_hash TEXT NOT NULL
  ) WITHOUT ROWID`,
  `CREATE TABLE IF NOT EXISTS shielded_nullifiers (
    nf BLOB PRIMARY KEY,
    height INTEGER NOT NULL,
    block_hash BLOB NOT NULL,
    leaf_index INTEGER NOT NULL
  ) WITHOUT ROWID`,
  `CREATE TABLE IF NOT EXISTS valid_anchors (
    anchor TEXT PRIMARY KEY,
    height INTEGER NOT NULL,
    tree_size INTEGER NOT NULL
  ) WITHOUT ROWID`,
  // Phase 8B Wave 7C-3 — every appended BN254 note commitment (leaf cell) with its
  // provenance. Phase 14C extended the CHECK vocabulary to all MASP v3 sources
  // (`masp_tx` = LECS3 outputs, `mint_v3` = LECM3 faucet / LECMA1 mint outputs,
  // `swap_lp` / `coinbase_shielded` reserved) so a brand-new DB created purely from
  // this base DDL accepts the same values as `migrateNctLeavesForMasp()`. Legacy
  // sources: `mint` = client-blind shielded faucet mint record, `shielded_tx` =
  // `LECS1` bundle `cm_out`, `shield` = Phase 9 `LECT1 kind=3` deposit. Rolled back
  // with the NCT on reorg (`height > forkHeight`). `UNIQUE(cm)` (nct_leaves_cm_unique)
  // closes Faerie-Gold: one commitment can only ever occupy one leaf position.
  `CREATE TABLE IF NOT EXISTS nct_leaves (
    leaf_index INTEGER PRIMARY KEY,
    cm BLOB NOT NULL CHECK(length(cm) = 32),
    height INTEGER NOT NULL,
    source TEXT NOT NULL CHECK(source IN ('mint','shielded_tx','shield','masp_tx','mint_v3','swap_lp','coinbase_shielded')),
    txid BLOB NOT NULL CHECK(length(txid) = 32)
  ) WITHOUT ROWID`,
  `CREATE INDEX IF NOT EXISTS nct_leaves_height ON nct_leaves(height)`,
  `CREATE UNIQUE INDEX IF NOT EXISTS nct_leaves_cm_unique ON nct_leaves(cm)`,
  `CREATE TABLE IF NOT EXISTS nct_undo (
    height INTEGER PRIMARY KEY,
    prev_tree_size INTEGER NOT NULL,
    prev_frontier_blob BLOB NOT NULL CHECK(length(prev_frontier_blob) = 1024),
    prev_note_root TEXT NOT NULL,
    prev_nullifier_root TEXT NOT NULL,
    added_nfs_blob BLOB
  ) WITHOUT ROWID`,
  `CREATE TABLE IF NOT EXISTS shielded_txs (
    txid BLOB PRIMARY KEY,
    kind INTEGER NOT NULL,
    height INTEGER NOT NULL,
    raw BLOB NOT NULL CHECK(length(raw) <= 32768),
    received_at INTEGER NOT NULL,
    bundle_version INTEGER NOT NULL DEFAULT 1
  )`,
  `CREATE INDEX IF NOT EXISTS shielded_txs_height ON shielded_txs(height)`,
  `CREATE TABLE IF NOT EXISTS shielded_pending (
    txid BLOB PRIMARY KEY,
    kind INTEGER NOT NULL,
    fee_lem TEXT NOT NULL,
    raw BLOB NOT NULL CHECK(length(raw) <= 32768),
    received_at INTEGER NOT NULL,
    verified INTEGER NOT NULL DEFAULT 0 CHECK (verified IN (0,1)),
    bundle_version INTEGER NOT NULL DEFAULT 1
  ) WITHOUT ROWID`,
  `CREATE TABLE IF NOT EXISTS pending_shielded_nullifiers (
    nf BLOB PRIMARY KEY,
    txid BLOB NOT NULL,
    expires_at INTEGER NOT NULL
  ) WITHOUT ROWID`,
];

/** Row shape of the loaded shield NCT state (before first shielded bundle: empty). */
export interface NctStoredState extends NctState {
  rootHex: string;
  updatedHeight: number;
  exists: boolean;
}

export function loadNctState(sql: SqlStorageLike): NctStoredState {
  const row = queryOne<{ tree_size: number; note_root: string; frontier: unknown; updated_height: number }>(
    sql,
    `SELECT tree_size, note_root, frontier, updated_height FROM nct_frontier WHERE id = 1`,
  );
  if (!row) {
    const st = emptyNctState();
    return {
      ...st,
      rootHex: EMPTY_NCT_ROOT_HEX,
      updatedHeight: 0,
      exists: false,
    };
  }
  const frontier = decodeNctFrontier(toBytes(row.frontier));
  const state: NctState = { treeSize: Number(row.tree_size), frontier };
  const derived = nctRootHex(state);
  if (derived !== String(row.note_root).toLowerCase()) {
    throw new Error(
      `nct_frontier corrupt: stored note_root ${String(row.note_root)} != frontier-derived ${derived}`,
    );
  }
  return { ...state, rootHex: derived, updatedHeight: Number(row.updated_height), exists: true };
}

export function writeNctState(sql: SqlStorageLike, state: NctState, height: number): string {
  const rootHex = nctRootHex(state);
  const blob = toBlob(encodeNctFrontier(state.frontier));
  sql.exec(
    `INSERT INTO nct_frontier (id, tree_size, note_root, frontier, updated_height) VALUES (1, ?1, ?2, ?3, ?4)
     ON CONFLICT(id) DO UPDATE SET tree_size = excluded.tree_size, note_root = excluded.note_root,
       frontier = excluded.frontier, updated_height = excluded.updated_height`,
    state.treeSize,
    rootHex,
    blob,
    height,
  );
  return rootHex;
}

export function recordNctSubtree(
  sql: SqlStorageLike,
  sub: CompletedSubtree,
  height: number,
  blockHashHex: string,
): void {
  sql.exec(
    `INSERT INTO nct_subtrees (subtree_index, root, leaf_count, completing_height, completing_hash)
     VALUES (?1, ?2, ?3, ?4, ?5) ON CONFLICT(subtree_index) DO NOTHING`,
    sub.index,
    frToLeHex(sub.root),
    sub.leafCount,
    height,
    blockHashHex,
  );
}

/** Record one appended NCT leaf (`nct_leaves` row). */
/**
 * Phase 14C — extended leaf provenance. Legacy (`mint`, `shielded_tx`, `shield`) plus
 * MASP v3 (`masp_tx` = LECS3 outputs, `mint_v3` = LECM3 faucet / LECMA1 mint outputs,
 * `swap_lp` = future batch-AMM outputs, `coinbase_shielded` = reserved future subsidy).
 */
export type NctLeafSource =
  | 'mint'
  | 'shielded_tx'
  | 'shield'
  | 'masp_tx'
  | 'mint_v3'
  | 'swap_lp'
  | 'coinbase_shielded';

/** Canonical `nct_leaves.source` CHECK value list (mirrors the atomic migration DDL). */
export const NCT_LEAF_SOURCES: readonly NctLeafSource[] = [
  'mint',
  'shielded_tx',
  'shield',
  'masp_tx',
  'mint_v3',
  'swap_lp',
  'coinbase_shielded',
] as const;

export function isNctLeafSource(v: unknown): v is NctLeafSource {
  return typeof v === 'string' && (NCT_LEAF_SOURCES as readonly string[]).includes(v);
}

export function recordNctLeaf(
  sql: SqlStorageLike,
  leaf: { leafIndex: number; cm: Uint8Array; height: number; source: NctLeafSource; txid: Uint8Array },
): void {
  if (!Number.isSafeInteger(leaf.leafIndex) || leaf.leafIndex < 0 || leaf.leafIndex >= NCT_MAX_LEAVES) {
    throw new RangeError(`recordNctLeaf: bad leafIndex ${String(leaf.leafIndex)}`);
  }
  if (leaf.cm.length !== 32) throw new RangeError('recordNctLeaf: cm must be 32 bytes');
  if (leaf.txid.length !== 32) throw new RangeError('recordNctLeaf: txid must be 32 bytes');
  if (!isNctLeafSource(leaf.source)) {
    throw new RangeError('recordNctLeaf: bad source');
  }
  sql.exec(
    `INSERT INTO nct_leaves (leaf_index, cm, height, source, txid) VALUES (?1, ?2, ?3, ?4, ?5)`,
    leaf.leafIndex,
    toBlob(leaf.cm),
    leaf.height,
    leaf.source,
    toBlob(leaf.txid),
  );
}

export interface NctLeafRow {
  leaf_index: number;
  cm_hex: string;
  height: number;
  source: NctLeafSource;
  txid_hex: string;
}

/** Page through `nct_leaves` in canonical leaf order (`leaf_index ≥ from`). */
export function listNctLeaves(sql: SqlStorageLike, from: number, limit: number): NctLeafRow[] {
  const rows = queryAll<{ leaf_index: number; cm: unknown; height: number; source: string; txid: unknown }>(
    sql,
    `SELECT leaf_index, cm, height, source, txid FROM nct_leaves
      WHERE leaf_index >= ?1 ORDER BY leaf_index ASC LIMIT ?2`,
    from,
    limit,
  );
  return rows.map((r) => ({
    leaf_index: Number(r.leaf_index),
    cm_hex: toHex(toBytes(r.cm)),
    height: Number(r.height),
    source: isNctLeafSource(r.source) ? r.source : 'shielded_tx',
    txid_hex: toHex(toBytes(r.txid)),
  }));
}

/**
 * Phase 9 Wave 2A — leaf provenance counters. The three legacy keys (`mint`,
 * `shielded_tx`, `shield`) are always present (including zero); MASP v3 keys appear only
 * when non-zero so legacy views keep their exact shape.
 */
export function countNctLeavesBySource(
  sql: SqlStorageLike,
): { mint: number; shielded_tx: number; shield: number } & Partial<Record<NctLeafSource, number>> {
  const out = { mint: 0, shielded_tx: 0, shield: 0 } as { mint: number; shielded_tx: number; shield: number } & Partial<
    Record<NctLeafSource, number>
  >;
  for (const r of queryAll<{ source: string; c: number }>(
    sql,
    `SELECT source, COUNT(*) AS c FROM nct_leaves GROUP BY source`,
  )) {
    if (isNctLeafSource(r.source) && Number(r.c) > 0) out[r.source] = Number(r.c);
  }
  return out;
}

export function countNctLeaves(sql: SqlStorageLike): number {
  return Number(queryOne<{ c: number }>(sql, `SELECT COUNT(*) AS c FROM nct_leaves`)?.c ?? 0);
}

/** Whether a commitment already exists as an NCT leaf (any height). */
export function nctLeafExists(sql: SqlStorageLike, cm: Uint8Array): boolean {
  return queryOne<{ leaf_index: number }>(sql, `SELECT leaf_index FROM nct_leaves WHERE cm = ?1 LIMIT 1`, toBlob(cm)) !== null;
}

export function recordValidAnchor(sql: SqlStorageLike, anchorHex: string, height: number, treeSize: number): void {
  sql.exec(
    `INSERT INTO valid_anchors (anchor, height, tree_size) VALUES (?1, ?2, ?3) ON CONFLICT(anchor) DO NOTHING`,
    anchorHex.toLowerCase(),
    height,
    treeSize,
  );
}

/** Canonical anchor history check: the BN254 empty root and every root ever committed
 * on the canonical chain (`valid_anchors`) are valid; anything else is forged/side-branch. */
export function isValidAnchor(sql: SqlStorageLike, anchorHex: string): boolean {
  const a = anchorHex.toLowerCase();
  if (a === EMPTY_NCT_ROOT_HEX) return true;
  const row = queryOne<{ anchor: string }>(sql, `SELECT anchor FROM valid_anchors WHERE anchor = ?1`, a);
  return row !== null;
}

/** List `valid_anchors` rows (diagnostics/tests). */
export function listValidAnchors(sql: SqlStorageLike): Array<{ anchor: string; height: number; tree_size: number }> {
  return queryAll<{ anchor: string; height: number; tree_size: number }>(
    sql,
    `SELECT anchor, height, tree_size FROM valid_anchors ORDER BY height ASC, anchor ASC`,
  );
}

/**
 * Roll back shielded state above `forkHeight` inside an already-open transaction:
 * restore the NCT frontier from the lowest orphan `nct_undo` row (state before the
 * first orphaned shielded block), delete orphan `nct_subtrees`, `shielded_nullifiers`,
 * `valid_anchors` (height > forkHeight), `shielded_txs`, `nct_undo`, and return the
 * previous `note_root` / `nullifier_root` that must be written into chain_meta.
 */
export function rollbackShieldedState(
  sql: SqlStorageLike,
  forkHeight: number,
): { restored: boolean; prevNoteRoot: string | null; prevNullifierRoot: string | null } {
  const undoRow = queryOne<{
    height: number;
    prev_tree_size: number;
    prev_frontier_blob: unknown;
    prev_note_root: string;
    prev_nullifier_root: string;
    added_nfs_blob: unknown;
  }>(
    sql,
    `SELECT height, prev_tree_size, prev_frontier_blob, prev_note_root, prev_nullifier_root, added_nfs_blob
       FROM nct_undo WHERE height > ?1 ORDER BY height ASC LIMIT 1`,
    forkHeight,
  );
  // Remove orphan tables regardless (blocks above forkHeight are re-admitted fresh).
  sql.exec(`DELETE FROM nct_subtrees WHERE completing_height > ?1`, forkHeight);
  sql.exec(`DELETE FROM shielded_nullifiers WHERE height > ?1`, forkHeight);
  sql.exec(`DELETE FROM valid_anchors WHERE height > ?1 AND height > 0`, forkHeight);
  sql.exec(`DELETE FROM shielded_txs WHERE height > ?1`, forkHeight);
  sql.exec(`DELETE FROM nct_leaves WHERE height > ?1`, forkHeight);
  sql.exec(`DELETE FROM nct_undo WHERE height > ?1`, forkHeight);
  if (!undoRow) {
    return { restored: false, prevNoteRoot: null, prevNullifierRoot: null };
  }
  const state: NctState = {
    treeSize: Number(undoRow.prev_tree_size),
    frontier: decodeNctFrontier(toBytes(undoRow.prev_frontier_blob)),
  };
  const rootHex = nctRootHex(state);
  // `prev_note_root` is the chain_meta note_root before the block. Once a real
  // shielded leaf exists it equals the BN254 frontier root; at tree size 0 the
  // untouched legacy chain may still carry the legacy Pallas empty root.
  if (state.treeSize > 0 && rootHex !== String(undoRow.prev_note_root).toLowerCase()) {
    throw new Error('nct_undo corrupt: prev_note_root does not match prev_frontier_blob');
  }
  const blob = toBlob(encodeNctFrontier(state.frontier));
  sql.exec(
    `INSERT INTO nct_frontier (id, tree_size, note_root, frontier, updated_height) VALUES (1, ?1, ?2, ?3, ?4)
     ON CONFLICT(id) DO UPDATE SET tree_size = excluded.tree_size, note_root = excluded.note_root,
       frontier = excluded.frontier, updated_height = excluded.updated_height`,
    state.treeSize,
    rootHex,
    blob,
    forkHeight,
  );
  return {
    restored: true,
    prevNoteRoot: String(undoRow.prev_note_root).toLowerCase(),
    prevNullifierRoot: String(undoRow.prev_nullifier_root).toLowerCase(),
  };
}

/** Build the `added_nfs_blob`: concatenated 32-byte non-zero nullifiers (0 B if none). */
export function encodeAddedNullifiers(nfs: readonly Uint8Array[]): Uint8Array {
  const out = new Uint8Array(nfs.length * 32);
  for (let i = 0; i < nfs.length; i++) {
    if (nfs[i]!.length !== 32) throw new Error('encodeAddedNullifiers: nf must be 32 bytes');
    out.set(nfs[i]!, i * 32);
  }
  return out;
}

export function decodeAddedNullifiers(blob: Uint8Array): Uint8Array[] {
  if (blob.length % 32 !== 0) throw new Error('decodeAddedNullifiers: length must be a multiple of 32');
  const out: Uint8Array[] = [];
  for (let off = 0; off < blob.length; off += 32) out.push(blob.slice(off, off + 32));
  return out;
}

/** `txid` of a shielded bundle = SHA-256("LECS1_TXID_V1" || raw bundle bytes). */
export function computeShieldedTxid(raw: Uint8Array): Uint8Array {
  const domain = new TextEncoder().encode('LECS1_TXID_V1');
  const buf = new Uint8Array(domain.length + raw.length);
  buf.set(domain, 0);
  buf.set(raw, domain.length);
  return sha256(buf);
}
