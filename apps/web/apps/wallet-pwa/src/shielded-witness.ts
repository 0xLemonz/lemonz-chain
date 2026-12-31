/**
 * Phase 8B Wave 7C-4 — canonical `LECW1` K=2 witness builder (2,555 B) for real
 * `LECS1` shielded spends, plus NCT leaf sync for the encrypted shielded note store.
 *
 * Layout (mirrors `crates/lec-shielded-prover-wasm/src/witness.rs`):
 *
 *   "LECW1"(5) | ver 1 | kind 2 | reserved u16 0 | fee_lem u64 LE
 *     | action[0] spend (1,269 B) | action[1] dummy output (1,269 B)
 *
 * Action 0 spends one confirmed note `value_in` and pays `value_out` to the
 * recipient's `owner_pk` (output rho = `nf`, circuit-enforced).
 * Action 1 is the change output back to `owner_pk_out = self` (dummy: `nf = 0`,
 * output rho = 0, `value_balance = −change mod q`). With fee 0:
 * `Σ value_balance = (V − A) + (−(V − A)) = 0 == fee_lem`.
 */
import type { ShieldedLeafRow, ShieldedNoteRecord } from '@lec/core';
import {
  NCT_DEPTH,
  buildMerklePath,
  frToLe32,
  frToLeHex,
  hashCm,
  hashNf,
  leHexToFrCanonical,
} from './shielded-poseidon';
import { SHIELDED_FAUCET_DRIP_LEM, noteCommitmentHex, randomFrHex } from './shielded-keys';

export const LECW1_MAGIC = 'LECW1';
export const LECW1_VERSION = 1;
export const LECW1_KIND_K2 = 2;
export const LECW1_HEADER_BYTES = 17;
export const LECW1_ACTION_BYTES = 1269;
export const LECW1_K2_BYTES = LECW1_HEADER_BYTES + 2 * LECW1_ACTION_BYTES; // 2,555

export class ShieldedWitnessError extends Error {
  constructor(
    readonly code: string,
    message: string,
  ) {
    super(`${code}: ${message}`);
    this.name = 'ShieldedWitnessError';
  }
}

function writeU64LE(out: Uint8Array, off: number, v: bigint): void {
  if (v < 0n || v >= 1n << 64n) throw new ShieldedWitnessError('E-1103', 'u64 out of range');
  let x = v;
  for (let i = 0; i < 8; i++) {
    out[off + i] = Number(x & 0xffn);
    x >>= 8n;
  }
}

function writeU32LE(out: Uint8Array, off: number, v: number): void {
  if (!Number.isInteger(v) || v < 0 || v > 0xffffffff) throw new ShieldedWitnessError('E-1103', 'u32 out of range');
  out[off] = v & 0xff;
  out[off + 1] = (v >>> 8) & 0xff;
  out[off + 2] = (v >>> 16) & 0xff;
  out[off + 3] = (v >>> 24) & 0xff;
}

function frBytes(hex: string, what: string): { bytes: Uint8Array; value: bigint } {
  const value = leHexToFrCanonical(hex);
  if (value === null) throw new ShieldedWitnessError('E-1103', `${what} must be a canonical BN254 Fr hex`);
  return { bytes: frToLe32(value), value };
}

/** Convert canonical NCT leaf rows (`cm_hex` 32-byte LE hex) to Fr bigints (order preserved). */
export function leavesHexToFr(leavesHex: readonly string[]): bigint[] {
  return leavesHex.map((cm, i) => {
    const v = leHexToFrCanonical(cm);
    if (v === null) throw new ShieldedWitnessError('E-1103', `leaf[${i}] is not a canonical BN254 Fr hex`);
    return v;
  });
}

export interface ShieldedSpendWitnessResult {
  /** Exact 2,555 B canonical `LECW1` witness (zero it after proving). */
  witness: Uint8Array;
  anchorHex: string;
  nullifierHex: string;
  /** Output note paid to the recipient (rho = nf) — share out-of-band with them. */
  recipientNote: ShieldedNoteRecord;
  /** Change note back to self (rho = 0, nf = 0 dummy output) — pending until observed in leaves. */
  changeNote: ShieldedNoteRecord;
  feeLem: bigint;
  changeLem: bigint;
}

export interface BuildShieldedSpendWitnessArgs {
  /** Confirmed local note to spend (must have `leaf_index`). */
  note: ShieldedNoteRecord;
  /** Wallet's `nk` and `owner_pk` (32-byte LE hex). */
  nkHex: string;
  ownerPkHex: string;
  /** Canonical leaves ordered by `leaf_index` (0 .. N-1) as 32-byte LE hex. */
  leavesHex: readonly string[];
  /** `note_root` returned by `/v1/shielded/leaves` (32-byte LE hex). */
  expectedRootHex: string;
  recipientOwnerPkHex: string;
  amountLem: bigint;
  /** v1: fee is pinned to 0 in this wallet flow. */
  feeLem?: bigint;
  nowSec?: number;
}

/**
 * Build the real K=2 `LECW1` witness from a confirmed note + the canonical leaf list.
 * Fails closed when the note is not confirmed / not in the leaves / the rebuilt
 * depth-32 Poseidon root disagrees with the chain `note_root`.
 */
export function buildShieldedSpendWitness(args: BuildShieldedSpendWitnessArgs): ShieldedSpendWitnessResult {
  const { note, nkHex, ownerPkHex, leavesHex, expectedRootHex, recipientOwnerPkHex, amountLem } = args;
  const feeLem = args.feeLem ?? 0n;
  if (feeLem !== 0n) throw new ShieldedWitnessError('E-1103', 'this wallet flow only supports fee 0');
  if (note.status !== 'confirmed' || typeof note.leaf_index !== 'number' || note.leaf_index < 0) {
    throw new ShieldedWitnessError('E-1103', 'note must be confirmed with a leaf_index before spending');
  }
  if (typeof amountLem !== 'bigint' || amountLem <= 0n) {
    throw new ShieldedWitnessError('E-1103', 'amount must be > 0');
  }
  const valueIn = BigInt(note.value_lem);
  if (amountLem > valueIn) throw new ShieldedWitnessError('E-1103', 'amount exceeds note value');
  const changeLem = valueIn - amountLem - feeLem;
  if (changeLem < 0n) throw new ShieldedWitnessError('E-1103', 'note cannot cover amount + fee');

  const nk = frBytes(nkHex, 'nk');
  const ownerSelf = frBytes(ownerPkHex, 'owner_pk');
  const recipientPk = frBytes(recipientOwnerPkHex, 'recipient owner_pk');
  if (recipientPk.value === 0n) throw new ShieldedWitnessError('E-1103', 'recipient owner_pk must not be zero');
  const noteOwner = frBytes(note.owner_pk_hex, 'note owner_pk');
  if (noteOwner.value !== ownerSelf.value) {
    throw new ShieldedWitnessError('E-1103', 'note owner_pk does not match this wallet');
  }
  const rhoIn = frBytes(note.rho_hex, 'note rho');
  const rcmIn = frBytes(note.rcm_hex, 'note rcm');
  const noteCm = frBytes(note.cm_hex, 'note cm');

  if (leavesHex.length === 0) throw new ShieldedWitnessError('E-1103', 'no shielded leaves available');
  if (note.leaf_index >= leavesHex.length) {
    throw new ShieldedWitnessError('E-1109', `leaf_index ${note.leaf_index} is beyond the fetched leaf list (${leavesHex.length})`);
  }
  const leaves = leavesHexToFr(leavesHex);
  if (leaves[note.leaf_index] !== noteCm.value) {
    throw new ShieldedWitnessError('E-1109', 'note cm does not match the leaf at leaf_index');
  }
  const expectedRoot = leHexToFrCanonical(expectedRootHex);
  if (expectedRoot === null) throw new ShieldedWitnessError('E-1103', 'expectedRootHex is not a canonical Fr');
  const { path, root } = buildMerklePath(leaves, note.leaf_index);
  if (root !== expectedRoot) {
    throw new ShieldedWitnessError(
      'E-1109',
      `rebuilt Merkle root ${frToLeHex(root).slice(0, 16)}… != chain note_root ${expectedRootHex.slice(0, 16)}…`,
    );
  }
  const anchorHex = frToLeHex(root);

  // nf = Poseidon1(Nf, [nk, rho_in, leaf_index]); output rho_out = nf.
  const nf = hashNf(nk.value, rhoIn.value, BigInt(note.leaf_index));
  const nfHex = frToLeHex(nf);

  // Fresh CSPRNG output blinding seeds.
  const rcmOutHex = randomFrHex();
  const rcmChangeHex = randomFrHex();
  const rcmOut = leHexToFrCanonical(rcmOutHex)!;
  const rcmChange = leHexToFrCanonical(rcmChangeHex)!;

  // Recipient output note: cm_out0 = Poseidon1(Cm, [amount, recipient_pk, nf, rcm_out]).
  const recipientCm = hashCm(amountLem, recipientPk.value, nf, rcmOut);
  // Change dummy output note: cm_out1 = Poseidon1(Cm, [change, self_pk, 0, rcm_change]).
  const changeCm = hashCm(changeLem, ownerSelf.value, 0n, rcmChange);

  const out = new Uint8Array(LECW1_K2_BYTES);
  // ---- Header (17 B) ----
  for (let i = 0; i < LECW1_MAGIC.length; i++) out[i] = LECW1_MAGIC.charCodeAt(i);
  out[5] = LECW1_VERSION;
  out[6] = LECW1_KIND_K2;
  out[7] = 0;
  out[8] = 0;
  writeU64LE(out, 9, feeLem);

  // ---- Action 0: real spend (flags = 0) ----
  let off = LECW1_HEADER_BYTES;
  out[off] = 0;
  off += 1;
  out.set(frToLe32(root), off);
  off += 32;
  writeU64LE(out, off, valueIn);
  off += 8;
  writeU64LE(out, off, amountLem);
  off += 8;
  out.set(rcmIn.bytes, off);
  off += 32;
  out.set(noteOwner.bytes, off);
  off += 32;
  out.set(nk.bytes, off);
  off += 32;
  out.set(rhoIn.bytes, off);
  off += 32;
  for (let level = 0; level < NCT_DEPTH; level++) {
    out.set(frToLe32(path[level]!), off);
    off += 32;
  }
  writeU32LE(out, off, note.leaf_index);
  off += 4;
  out.set(frToLe32(rcmOut), off);
  off += 32;
  out.set(recipientPk.bytes, off);
  off += 32;
  if (off !== LECW1_HEADER_BYTES + LECW1_ACTION_BYTES) {
    throw new ShieldedWitnessError('E-1103', 'internal witness action[0] length drift');
  }

  // ---- Action 1: dummy change output (flags = 1; unused fields zeroed) ----
  out[off] = 1;
  off += 1;
  out.set(frToLe32(root), off);
  off += 32;
  // value_in = 0 (8 zero bytes), value_out = change (8 bytes)
  off += 8;
  writeU64LE(out, off, changeLem);
  off += 8;
  // rcm_in, owner_pk_in, nk, rho, merkle_path[32]: already zero (1,152 B)
  off += 32 * 4 + 32 * NCT_DEPTH;
  // merkle_index u32 = 0 (4 zero bytes)
  off += 4;
  out.set(frToLe32(rcmChange), off);
  off += 32;
  out.set(ownerSelf.bytes, off);
  off += 32;
  if (off !== LECW1_K2_BYTES) {
    throw new ShieldedWitnessError('E-1103', 'internal witness total length drift');
  }

  const nowSec = args.nowSec ?? Math.floor(Date.now() / 1000);
  const zeroHex = frToLeHex(0n);
  const recipientNote: ShieldedNoteRecord = {
    cm_hex: frToLeHex(recipientCm),
    value_lem: amountLem.toString(),
    rho_hex: nfHex,
    rcm_hex: rcmOutHex,
    owner_pk_hex: frToLeHex(recipientPk.value),
    leaf_index: null,
    height: null,
    status: 'pending',
    created_at: nowSec,
  };
  const changeNote: ShieldedNoteRecord = {
    cm_hex: frToLeHex(changeCm),
    value_lem: changeLem.toString(),
    rho_hex: zeroHex,
    rcm_hex: rcmChangeHex,
    owner_pk_hex: frToLeHex(ownerSelf.value),
    leaf_index: null,
    height: null,
    status: 'pending',
    created_at: nowSec,
  };
  return { witness: out, anchorHex, nullifierHex: nfHex, recipientNote, changeNote, feeLem, changeLem };
}

// ---------------------------------------------------------------------------------------------
// NCT leaf sync (encrypted note store ↔ GET /v1/shielded/leaves)
// ---------------------------------------------------------------------------------------------

export interface ShieldedNoteSyncResult {
  notes: ShieldedNoteRecord[];
  changed: boolean;
  /** Newly matched notes (pending → confirmed). */
  matched: number;
  /** Sum of confirmed (spendable) notes in lemoni. */
  spendableLem: bigint;
  noteRootHex: string | null;
}

/**
 * Match local notes against canonical leaves. A note whose `cm_hex` appears in
 * the leaves becomes `confirmed` with its exact `leaf_index` + `height`; nothing
 * is ever marked spendable before the chain actually shows the leaf.
 */
export function syncShieldedNotesWithLeaves(
  notes: readonly ShieldedNoteRecord[],
  leaves: readonly ShieldedLeafRow[],
  noteRootHex: string | null = null,
): ShieldedNoteSyncResult {
  const byCm = new Map<string, ShieldedLeafRow>();
  for (const l of leaves) {
    if (typeof l?.cm_hex === 'string') byCm.set(l.cm_hex.toLowerCase(), l);
  }
  let changed = false;
  let matched = 0;
  const out: ShieldedNoteRecord[] = notes.map((n) => {
    if (n.status === 'spent') return n;
    const hit = byCm.get(n.cm_hex.toLowerCase());
    if (!hit) return n;
    const leafIndex = Number.isSafeInteger(hit.leaf_index) && hit.leaf_index >= 0 ? Math.floor(hit.leaf_index) : null;
    const height = Number.isSafeInteger(hit.height) && hit.height >= 0 ? Math.floor(hit.height) : null;
    if (leafIndex === null) return n;
    if (n.status === 'confirmed' && n.leaf_index === leafIndex && n.height === height) return n;
    if (n.status !== 'confirmed') matched += 1;
    changed = true;
    return { ...n, status: 'confirmed', leaf_index: leafIndex, height };
  });
  return { notes: out, changed, matched, spendableLem: shieldedSpendableLem(out), noteRootHex };
}

/** Confirmed and not spent — the real shielded spendable balance. */
export function shieldedSpendableLem(notes: readonly ShieldedNoteRecord[]): bigint {
  let sum = 0n;
  for (const n of notes) {
    if (n.status !== 'confirmed') continue;
    try {
      const v = BigInt(n.value_lem);
      if (v > 0n) sum += v;
    } catch {
      /* malformed notes are never counted */
    }
  }
  return sum;
}

/** Pending shielded notes (minted / change / pending_shield deposits not yet seen in the canonical NCT leaves). */
export function shieldedPendingLem(notes: readonly ShieldedNoteRecord[]): bigint {
  let sum = 0n;
  for (const n of notes) {
    if (n.status !== 'pending' && n.status !== 'pending_shield') continue;
    try {
      const v = BigInt(n.value_lem);
      if (v > 0n) sum += v;
    } catch {
      /* malformed notes are never counted */
    }
  }
  return sum;
}

/** Count shielded notes by status (confirmed / pending incl. `pending_shield` / spent). */
export function shieldedNoteCounts(notes: readonly ShieldedNoteRecord[]): {
  confirmed: number;
  pending: number;
  spent: number;
} {
  let confirmed = 0;
  let pending = 0;
  let spent = 0;
  for (const n of notes) {
    if (n.status === 'confirmed') confirmed += 1;
    else if (n.status === 'pending' || n.status === 'pending_shield') pending += 1;
    else if (n.status === 'spent') spent += 1;
  }
  return { confirmed, pending, spent };
}

/**
 * Fresh pending faucet-mint note: `rho` / `rcm` are generated locally and
 * `cm = Poseidon1(Cm, [value, owner_pk, rho, rcm])` is computed here — only
 * `cm_hex` leaves the device, and the full note is persisted ENCRYPTED before POST.
 */
export function createShieldedMintNote(args: {
  ownerPkHex: string;
  valueLem?: bigint;
  rhoHex?: string;
  rcmHex?: string;
  nowSec?: number;
}): ShieldedNoteRecord {
  const valueLem = args.valueLem ?? SHIELDED_FAUCET_DRIP_LEM;
  const rhoHex = args.rhoHex ?? randomFrHex();
  const rcmHex = args.rcmHex ?? randomFrHex();
  const cmHex = noteCommitmentHex(valueLem, args.ownerPkHex, rhoHex, rcmHex);
  return {
    cm_hex: cmHex,
    value_lem: valueLem.toString(),
    rho_hex: rhoHex,
    rcm_hex: rcmHex,
    owner_pk_hex: args.ownerPkHex,
    leaf_index: null,
    height: null,
    status: 'pending',
    created_at: args.nowSec ?? Math.floor(Date.now() / 1000),
  };
}

/**
 * Phase 9 Wave 2B — fresh `pending_shield` note for the `Shield (Public → Private)`
 * bridge. `rho` / `rcm` are generated locally with CSPRNG and
 * `cm = Poseidon1(Cm, [value, owner_pk, rho, rcm])` is computed here; only the
 * commitment (`cm_out` inside the signed LECT1 kind=3 tx) leaves the device.
 *
 * CRITICAL (Suçuk #721 / #741, D-20): this note MUST be persisted ENCRYPTED in the
 * IndexedDB vault body with `status: 'pending_shield'` BEFORE `POST /v1/submit`.
 */
export function createShieldNote(args: {
  ownerPkHex: string;
  valueLem: bigint;
  rhoHex?: string;
  rcmHex?: string;
  nowSec?: number;
}): ShieldedNoteRecord {
  if (typeof args.valueLem !== 'bigint' || args.valueLem <= 0n) {
    throw new ShieldedWitnessError('E-1103', 'shield note value must be > 0');
  }
  const rhoHex = args.rhoHex ?? randomFrHex();
  const rcmHex = args.rcmHex ?? randomFrHex();
  const cmHex = noteCommitmentHex(args.valueLem, args.ownerPkHex, rhoHex, rcmHex);
  return {
    cm_hex: cmHex,
    value_lem: args.valueLem.toString(),
    rho_hex: rhoHex,
    rcm_hex: rcmHex,
    owner_pk_hex: args.ownerPkHex,
    leaf_index: null,
    height: null,
    status: 'pending_shield',
    source: 'shield',
    created_at: args.nowSec ?? Math.floor(Date.now() / 1000),
  };
}
