/**
 * `lec-action-bundle` (`LECB1`) wire parser + block shape gate.
 *
 * Wire layout (blueprint §5.5):
 *   "LECB1" (5) | u8 version=2 | u16 LE circuit_version | u8 bundle_kind (2|8) | u8 reserved=0   [10 B]
 *   anchor[32] | ext_data_hash[32]                                                             [64 B]
 *   proof[128]                                                                                 [128 B]
 *   action × bundle_kind  (each ACTION_V1_WIRE = 1,529 B)
 *   memo[ ≤ 1,024 (kind=2) | ≤ 4,096 (kind=8) ]
 *   u32 LE bundle_len == total byte length                                                     [4 B]
 *
 * P0-04 gate: allowed block shapes are `[2]`, `[2,2]`, `[8]` (plus empty).
 * `[2,8]` (weight 10), `[8,8]` (weight 16) and any `kind > 8` are rejected
 * with `413 E-1112 BUNDLE_WEIGHT_EXCEEDED` *before* any proof verification.
 */

import {
  ACTION_V1_NF_BYTES,
  ACTION_V1_NF_OFFSET,
  ACTION_V1_WIRE,
  BUNDLE_2_MAX_MEMO,
  BUNDLE_8_MAX_MEMO,
  BUNDLE_8_MAX_BYTES,
  BUNDLE_ANCHOR_BYTES,
  BUNDLE_EXT_DATA_HASH_BYTES,
  BUNDLE_HEADER_BYTES,
  BUNDLE_KIND_2,
  BUNDLE_KIND_8,
  BUNDLE_MAGIC,
  BUNDLE_OVERHEAD_BYTES,
  BUNDLE_PROOF_BYTES,
  BUNDLE_TRAILER_BYTES,
  BUNDLE_VERSION,
  MAX_ACTION_WEIGHT,
  MAX_BUNDLES_PER_BLOCK,
  MAX_TX_BODY_BYTES,
  LecError,
} from './types';
import { sha256, utf8Encode } from './crypto';

export interface ParsedBundle {
  version: number;
  circuitVersion: number;
  kind: 2 | 8;
  actionWeight: 2 | 8;
  anchor: Uint8Array;
  extDataHash: Uint8Array;
  proof: Uint8Array;
  actions: Uint8Array[];
  nullifiers: Uint8Array[];
  memo: Uint8Array;
  sha256: Uint8Array;
  /** Exact wire bytes parsed (kept for outbox/archive use). */
  raw: Uint8Array;
  totalBytes: number;
}

export interface BundleHeaderPeek {
  version: number;
  circuitVersion: number;
  kind: number;
  reserved: number;
}

const MAGIC_BYTES = Array.from(BUNDLE_MAGIC, (c) => c.charCodeAt(0));

export function peekBundleHeader(bytes: Uint8Array): BundleHeaderPeek {
  if (bytes.length < BUNDLE_HEADER_BYTES) {
    throw new LecError('E-1103', `bundle header truncated: need ${BUNDLE_HEADER_BYTES} bytes, got ${bytes.length}`);
  }
  for (let i = 0; i < MAGIC_BYTES.length; i++) {
    if (bytes[i] !== MAGIC_BYTES[i]) {
      throw new LecError('E-1103', 'invalid bundle magic: expected LECB1');
    }
  }
  const version = bytes[5]!;
  const circuitVersion = bytes[6]! | (bytes[7]! << 8);
  const kind = bytes[8]!;
  const reserved = bytes[9]!;
  return { version, circuitVersion, kind, reserved };
}

/** P0-04: shape gate applied to the raw header *before* any proof verification. */
export function assertBundleWeightAllowed(kind: number): asserts kind is 2 | 8 {
  if (kind > MAX_ACTION_WEIGHT) {
    throw new LecError('E-1112', `bundle action weight ${kind} exceeds MAX_ACTION_WEIGHT=${MAX_ACTION_WEIGHT}`);
  }
  if (kind !== BUNDLE_KIND_2 && kind !== BUNDLE_KIND_8) {
    throw new LecError('E-1112', `bundle kind ${kind} is not an allowed shape (only 2 or 8)`);
  }
}

export function bundleMaxBytes(kind: 2 | 8): number {
  return (
    BUNDLE_OVERHEAD_BYTES +
    kind * ACTION_V1_WIRE +
    (kind === BUNDLE_KIND_2 ? BUNDLE_2_MAX_MEMO : BUNDLE_8_MAX_MEMO)
  );
}

/** Full structural parse. Rejects malformed wire with E-1103/E-1106/E-1112. */
export function parseBundle(bytes: Uint8Array): ParsedBundle {
  if (bytes.length > MAX_TX_BODY_BYTES) {
    throw new LecError('E-1106', `tx body ${bytes.length} B exceeds ${MAX_TX_BODY_BYTES} B`);
  }
  const header = peekBundleHeader(bytes);
  assertBundleWeightAllowed(header.kind);
  if (header.version !== BUNDLE_VERSION) {
    throw new LecError('E-1103', `unsupported bundle version ${header.version} (expected ${BUNDLE_VERSION})`);
  }
  if (header.reserved !== 0) {
    throw new LecError('E-1103', `bundle reserved byte must be 0, got ${header.reserved}`);
  }
  const kind = header.kind;
  const minLen = BUNDLE_OVERHEAD_BYTES + kind * ACTION_V1_WIRE;
  const maxLen = bundleMaxBytes(kind);
  if (bytes.length < minLen) {
    const actionBytes = bytes.length - BUNDLE_OVERHEAD_BYTES;
    throw new LecError(
      'E-1103',
      `invalid ACTION_V1_WIRE length: bundle of kind ${kind} needs ${kind * ACTION_V1_WIRE} B of actions (${ACTION_V1_WIRE} B each), got ${actionBytes} B`,
    );
  }
  if (bytes.length > maxLen) {
    throw new LecError('E-1103', `bundle of kind ${kind} is ${bytes.length} B, max ${maxLen} B (memo cap exceeded)`);
  }
  // Trailing u32 LE bundle_len must equal total length.
  const lenOffset = bytes.length - BUNDLE_TRAILER_BYTES;
  const declared =
    (bytes[lenOffset]! | (bytes[lenOffset + 1]! << 8) | (bytes[lenOffset + 2]! << 16) | (bytes[lenOffset + 3]! << 24)) >>> 0;
  if (declared !== bytes.length) {
    throw new LecError('E-1103', `bundle_len trailer ${declared} does not match byte length ${bytes.length}`);
  }

  const anchorStart = BUNDLE_HEADER_BYTES;
  const anchor = bytes.slice(anchorStart, anchorStart + BUNDLE_ANCHOR_BYTES);
  let cursor = anchorStart + BUNDLE_ANCHOR_BYTES + BUNDLE_EXT_DATA_HASH_BYTES;
  const extDataHash = bytes.slice(cursor - BUNDLE_EXT_DATA_HASH_BYTES, cursor);
  const proof = bytes.slice(cursor, cursor + BUNDLE_PROOF_BYTES);
  cursor += BUNDLE_PROOF_BYTES;

  const actions: Uint8Array[] = [];
  const nullifiers: Uint8Array[] = [];
  for (let i = 0; i < kind; i++) {
    const action = bytes.slice(cursor, cursor + ACTION_V1_WIRE);
    // Defensive: slice length must be exact even though bounds were pre-checked.
    if (action.length !== ACTION_V1_WIRE) {
      throw new LecError('E-1103', `invalid ACTION_V1_WIRE length at action ${i}: got ${action.length}, expected ${ACTION_V1_WIRE}`);
    }
    actions.push(action);
    nullifiers.push(action.slice(ACTION_V1_NF_OFFSET, ACTION_V1_NF_OFFSET + ACTION_V1_NF_BYTES));
    cursor += ACTION_V1_WIRE;
  }
  const memo = bytes.slice(cursor, lenOffset);
  return {
    version: header.version,
    circuitVersion: header.circuitVersion,
    kind,
    actionWeight: kind,
    anchor,
    extDataHash,
    proof,
    actions,
    nullifiers,
    memo,
    sha256: sha256(bytes),
    raw: bytes,
    totalBytes: bytes.length,
  };
}

/**
 * Validate the aggregate block shape (P0-04): at most 2 bundles and total
 * `MAX_ACTION_WEIGHT = 8`. Allowed: `[]`, `[2]`, `[2,2]`, `[8]`.
 */
export function assertBlockShape(bundles: ReadonlyArray<{ kind: number }>): number {
  if (bundles.length > MAX_BUNDLES_PER_BLOCK) {
    throw new LecError(
      'E-1112',
      `block carries ${bundles.length} bundles; MAX_BUNDLES_PER_BLOCK=${MAX_BUNDLES_PER_BLOCK}`,
    );
  }
  let weight = 0;
  for (const b of bundles) {
    if (b.kind > MAX_ACTION_WEIGHT) {
      throw new LecError('E-1112', `bundle action weight ${b.kind} exceeds MAX_ACTION_WEIGHT=${MAX_ACTION_WEIGHT}`);
    }
    if (b.kind !== BUNDLE_KIND_2 && b.kind !== BUNDLE_KIND_8) {
      throw new LecError('E-1112', `bundle kind ${b.kind} is not an allowed shape (only 2 or 8)`);
    }
    weight += b.kind;
  }
  if (weight > MAX_ACTION_WEIGHT) {
    throw new LecError(
      'E-1112',
      `block action weight ${weight} exceeds MAX_ACTION_WEIGHT=${MAX_ACTION_WEIGHT} (shapes like [2,8] and [8,8] are rejected)`,
    );
  }
  return weight;
}

export function blockMaxBytes(): number {
  // Worst allowed block: [2,2] = 2 * 4,288 = 8,576 B << MAX_BLOCK_BYTES.
  return Math.max(BUNDLE_8_MAX_BYTES, 2 * (BUNDLE_OVERHEAD_BYTES + 2 * ACTION_V1_WIRE + BUNDLE_2_MAX_MEMO));
}

function concatBytes(parts: Uint8Array[]): Uint8Array {
  let total = 0;
  for (const p of parts) total += p.length;
  const out = new Uint8Array(total);
  let pos = 0;
  for (const p of parts) {
    out.set(p, pos);
    pos += p.length;
  }
  return out;
}

/**
 * Canonical effecting `txid` = SHA-256("LEC_TXID_V1" || anchor || ext_data_hash ||
 * action[0..160] for every action). It deliberately EXCLUDES the proof, memo and
 * bundle_len, so the txid is never a proof hash (blueprint §5.5 / LP-3 gate).
 */
export function computeTxid(bundle: ParsedBundle): Uint8Array {
  const parts: Uint8Array[] = [utf8Encode('LEC_TXID_V1'), bundle.anchor, bundle.extDataHash];
  for (const action of bundle.actions) {
    parts.push(action.slice(0, 160));
  }
  return sha256(concatBytes(parts));
}
