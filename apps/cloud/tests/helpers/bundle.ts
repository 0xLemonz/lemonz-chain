/**
 * Deterministic builders for canonical `LECB1` bundles used across the
 * adversarial test suites. Every bundle is a real wire-format byte string:
 * 10-byte header + anchor(32) + ext_data_hash(32) + proof(128) +
 * kind × 1,529-byte actions + memo + u32 LE trailer.
 */

import { ACTION_V1_WIRE, BUNDLE_HEADER_BYTES, BUNDLE_VERSION, MAX_TX_BODY_BYTES } from '../../src/types';

function writeU16LE(buf: Uint8Array, off: number, v: number): void {
  buf[off] = v & 0xff;
  buf[off + 1] = (v >>> 8) & 0xff;
}

function writeU32LE(buf: Uint8Array, off: number, v: number): void {
  buf[off] = v & 0xff;
  buf[off + 1] = (v >>> 8) & 0xff;
  buf[off + 2] = (v >>> 16) & 0xff;
  buf[off + 3] = (v >>> 24) & 0xff;
}

export interface BuildBundleOptions {
  circuitVersion?: number;
  memoLen?: number;
  /** Deterministic seed so every bundle has distinct nullifiers. */
  seed?: number;
  anchorFill?: number;
  version?: number;
  reserved?: number;
  /** Override the wire bytes of a single action (to test non-1529 lengths). */
  actionLengthOverride?: number;
}

export function buildBundle(kind: 2 | 8, opts: BuildBundleOptions = {}): Uint8Array {
  const circuitVersion = opts.circuitVersion ?? 3;
  const seed = opts.seed ?? 1;
  const memoLen = opts.memoLen ?? 0;
  const anchorFill = opts.anchorFill ?? 0x11;
  const actionLen = opts.actionLengthOverride ?? ACTION_V1_WIRE;
  const total = BUNDLE_HEADER_BYTES + 32 + 32 + 128 + kind * actionLen + memoLen + 4;
  if (total > MAX_TX_BODY_BYTES) throw new Error('bundle exceeds MAX_TX_BODY_BYTES');
  const buf = new Uint8Array(total);
  // magic "LECB1"
  buf[0] = 0x4c;
  buf[1] = 0x45;
  buf[2] = 0x43;
  buf[3] = 0x42;
  buf[4] = 0x31;
  buf[5] = opts.version ?? BUNDLE_VERSION;
  writeU16LE(buf, 6, circuitVersion);
  buf[8] = kind;
  buf[9] = opts.reserved ?? 0;
  // anchor
  for (let i = 0; i < 32; i++) buf[10 + i] = anchorFill;
  // ext_data_hash
  for (let i = 0; i < 32; i++) buf[42 + i] = 0x22;
  // proof (128 bytes, non-zero)
  for (let i = 0; i < 128; i++) buf[74 + i] = (i * 7 + 3) & 0xff;
  // actions
  let off = BUNDLE_HEADER_BYTES + 32 + 32 + 128;
  for (let a = 0; a < kind; a++) {
    const action = buf.subarray(off, off + actionLen);
    for (let i = 0; i < action.length; i++) action[i] = (i + a * 13 + seed * 7) & 0xff;
    // cmx at 0..31 (distinct), nf at 32..63 (unique per seed+action)
    for (let i = 0; i < 32; i++) action[i] = (seed + i) & 0xff;
    for (let i = 0; i < 32; i++) action[32 + i] = ((seed * 31 + a * 17 + i) & 0xff) || 1;
    off += actionLen;
  }
  // memo
  for (let i = 0; i < memoLen; i++) buf[off + i] = (i + 1) & 0xff;
  off += memoLen;
  writeU32LE(buf, off, total);
  return buf;
}

/** Flip a byte inside the action area without updating the trailer (corruption). */
export function corruptTrailer(buf: Uint8Array): Uint8Array {
  const out = buf.slice();
  out[out.length - 1] = (out[out.length - 1]! ^ 0xff) & 0xff;
  return out;
}

/** Truncate one action byte and fix the trailer so only the wire-length check can catch it. */
export function buildTruncatedActionBundle(seed = 1): Uint8Array {
  // kind 2 with 2 × 1,528 B actions and a matching trailer ⇒ below minimum wire length.
  return buildBundle(2, { actionLengthOverride: ACTION_V1_WIRE - 1, seed });
}

export function toHexStr(bytes: Uint8Array): string {
  let s = '';
  for (const b of bytes) s += b.toString(16).padStart(2, '0');
  return s;
}
