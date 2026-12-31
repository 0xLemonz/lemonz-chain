/**
 * `LEC-Light-PoW` + LWMA-1 + canonical 316-byte header + block wire (Cloud-LEC v2,
 * blueprint §4.3–§4.4, hardened by audit P1-06 and Suçuk `#559`).
 *
 * **Model (locked for Cloud-LEC v2):**
 * - The 316-byte canonical header carries `target` as a **u64** (blueprint byte table
 *   sums to exactly 316 B). It is the top 64 bits of the 256-bit threshold:
 *   `target256 = target_u64 << 192`. Equivalently `pow_hash < target256` ⇔
 *   `pow_hash >> 192 < target_u64`.
 * - `MAX_TARGET_U64 = 2^52` (easiest allowed difficulty: expected 2^12 = 4,096 hashes
 *   per block, equal to the genesis difficulty `GENESIS_TARGET_U64`); difficulty only
 *   ever gets harder except through the LWMA clamp back up to `MAX_TARGET_U64`.
 * - `pow_hash = BLAKE3_256("LEC_LPOW_V1" || genesis_hash[32] || chain_id[utf8] ||
 *   header[0..308] || nonce_le64[8])`. The nonce is the last 8 bytes of the header, so
 *   the prefix (domain + genesis + chain_id + header without nonce) is fixed while a
 *   miner iterates the nonce.
 * - `cumulative_work += floor(2^256 / (target256 + 1))` — identical to
 *   `ChainDO.admitBlock` (`(1n << 256n) / (candidate.target + 1n)` with
 *   `candidate.target` as the decimal `target256`).
 * - LWMA-1 (`N = 60`, `T = 60 s`): each interval is clamped to `[1, 360]` seconds
 *   (**`clamp(dt, 1, 6*T)` per Suçuk `#559`** — non-monotonic/negative deltas become
 *   `1`, huge deltas become `360`; no panic, no zero/negative solve time), newest
 *   interval weight `L`, oldest weight `1`, and the next target is clamped to
 *   `[ceil(3/4·prev), floor(5/4·prev)]` (±25 % per step) then to
 *   `[1, MAX_TARGET_U64]`.
 * - Timestamp: `timestamp > max(parent.timestamp, MTP(11))` (strict) and
 *   `timestamp <= now + 90 s` (blueprint L-09; stricter than the `now + 120 s` ceiling
 *   requested in `#559`, so it satisfies both). MTP(11) with a broken window
 *   (non-increasing timestamps) is rejected.
 * - Empty-block guard: an empty block is allowed while the mempool has no verified
 *   pending transaction; once `verified_pending > 0` and
 *   `EMPTY_BLOCK_STARVATION_LIMIT = 3` consecutive empty blocks were already admitted,
 *   further empty blocks fail with `E-1110 EMPTY_BLOCK_GUARD`.
 */

import { blake3, Blake3Hasher } from './blake3';
import { fromHex, toHex, utf8Encode } from './crypto';
import {
  LECBLK2_MAGIC,
  LECBLK3_MAGIC,
  LECBLK4_MAGIC,
  LECBLK5_MAGIC,
  LECT1_MAX_TX_BYTES,
  LecError,
  MAX_BLOCK_BYTES,
  MAX_BUNDLES_PER_BLOCK,
  MAX_MASP_PROOFS_PER_BLOCK,
  MAX_TX_BODY_BYTES,
  PUBLIC_BLOCK_MAX_TXS,
} from './types';
import {
  SHIELDED_MAX_ACTION_WEIGHT,
  SHIELDED_MAX_BUNDLE_BYTES,
  SHIELDED_MAX_BUNDLES_PER_BLOCK,
  parseShieldedBundle,
} from './shielded-v1';
import {
  SHIELDED_V2_MAX_BUNDLE_BYTES,
  hasShieldedV2Magic,
  parseShieldedBundleV2,
} from './shielded-v2';
import {
  SHIELDED_MAX_MINTS_WIRE,
  SHIELDED_MINT_RECORD_BYTES,
  parseShieldedMintRecord,
} from './shielded-mint';
import {
  LECMA1_MAX_BYTES,
  hasLecma1Magic,
  hasLecm3Magic,
  hasLecs3Magic,
  parseLecma1,
  parseLecm3,
  parseLecs3,
} from './shielded-v3';

// ───────────────────────────── Locked constants ─────────────────────────────

export const CLOUD_HEADER_BYTES = 316;
export const CLOUD_HEADER_PREFIX_BYTES = 308; // everything except the trailing nonce (u64)
export const CLOUD_HEADER_VERSION = 1;

export const CLOUD_BLOCK_MAGIC = 'LECBLK1';
export const CLOUD_BLOCK_MAGIC_BYTES = 7;
/** `magic(7) + header(316) + bundle_count(1) + trailer(4)`. */
export const CLOUD_BLOCK_MIN_BYTES = CLOUD_BLOCK_MAGIC_BYTES + CLOUD_HEADER_BYTES + 1 + 4;

/** `pow_hash = BLAKE3_256("LEC_LPOW_V1" || genesis_hash || chain_id || header[0..308] || nonce)`. */
export const LIGHT_POW_DOMAIN = 'LEC_LPOW_V1';

export const LWMA1_N = 60;
export const LWMA1_T = 60n;
/** `clamp(dt, 1, 6*T)` — Suçuk `#559`. */
export const LWMA1_MIN_STEP = 1n;
export const LWMA1_MAX_STEP = 360n;
/** ±25 % clamp per step: `[ceil(3/4·prev), floor(5/4·prev)]`. */
export const LWMA1_CLAMP_NUM = 4n;
export const LWMA1_CLAMP_DEN = 3n;

export const MTP_WINDOW = 11;
/** Blueprint L-09: future timestamps rejected beyond `now + 90 s` (also satisfies `#559` +120 s). */
export const MAX_FUTURE_DRIFT_SECONDS = 90;

export const U64_MAX = (1n << 64n) - 1n;
export const MAX_TARGET_U64 = 1n << 52n;
export const GENESIS_TARGET_U64 = MAX_TARGET_U64;
export const MAX_TARGET_256 = MAX_TARGET_U64 << 192n;

/** Consecutive empty blocks tolerated while verified transactions wait in the mempool. */
export const EMPTY_BLOCK_STARVATION_LIMIT = 3;

// ───────────────────────────── u64 helpers ─────────────────────────────

export function isU64(v: bigint): boolean {
  return v >= 0n && v <= U64_MAX;
}

export function isU8(v: number): boolean {
  return Number.isInteger(v) && v >= 0 && v <= 255;
}

export function isU16(v: number): boolean {
  return Number.isInteger(v) && v >= 0 && v <= 0xffff;
}

function writeU64LE(dv: DataView, off: number, v: bigint): void {
  dv.setUint32(off, Number(v & 0xffffffffn), true);
  dv.setUint32(off + 4, Number((v >> 32n) & 0xffffffffn), true);
}

function readU64LE(dv: DataView, off: number): bigint {
  const lo = BigInt(dv.getUint32(off, true));
  const hi = BigInt(dv.getUint32(off + 4, true));
  return lo | (hi << 32n);
}

export function u64ToLE(v: bigint): Uint8Array {
  const out = new Uint8Array(8);
  writeU64LE(new DataView(out.buffer), 0, v);
  return out;
}

// ───────────────────────────── Canonical header ─────────────────────────────

export interface LightPowHeader {
  version: number;
  networkId: number;
  height: bigint;
  prevHash: Uint8Array;
  timestamp: bigint;
  noteRoot: Uint8Array;
  nullifierRoot: Uint8Array;
  valuePoolsRoot: Uint8Array;
  turnstileRoot: Uint8Array;
  validatorSetRoot: Uint8Array;
  noteTreeSize: bigint;
  nullifierTreeSize: bigint;
  feeStep: bigint;
  circuitVersion: number;
  minerPk: Uint8Array;
  payoutAddrHash: Uint8Array;
  /** Compact target (top 64 bits of the 256-bit threshold: `target256 = target << 192`). */
  target: bigint;
  nonce: bigint;
}

function assertBytes32(v: Uint8Array, name: string): void {
  if (!(v instanceof Uint8Array) || v.length !== 32) throw new Error(`${name} must be 32 bytes`);
}

/** Encode the canonical 316-byte header (little-endian integers, exact field order). */
export function encodeLightPowHeader(h: LightPowHeader): Uint8Array {
  if (!isU8(h.version)) throw new Error('header.version must be u8');
  if (!isU8(h.networkId)) throw new Error('header.networkId must be u8');
  if (!isU64(h.height)) throw new Error('header.height must be u64');
  if (!isU64(h.timestamp)) throw new Error('header.timestamp must be u64');
  if (!isU64(h.noteTreeSize)) throw new Error('header.noteTreeSize must be u64');
  if (!isU64(h.nullifierTreeSize)) throw new Error('header.nullifierTreeSize must be u64');
  if (!isU64(h.feeStep)) throw new Error('header.feeStep must be u64');
  if (!isU16(h.circuitVersion)) throw new Error('header.circuitVersion must be u16');
  if (!isU64(h.target)) throw new Error('header.target must be u64');
  if (!isU64(h.nonce)) throw new Error('header.nonce must be u64');
  assertBytes32(h.prevHash, 'prevHash');
  assertBytes32(h.noteRoot, 'noteRoot');
  assertBytes32(h.nullifierRoot, 'nullifierRoot');
  assertBytes32(h.valuePoolsRoot, 'valuePoolsRoot');
  assertBytes32(h.turnstileRoot, 'turnstileRoot');
  assertBytes32(h.validatorSetRoot, 'validatorSetRoot');
  assertBytes32(h.minerPk, 'minerPk');
  assertBytes32(h.payoutAddrHash, 'payoutAddrHash');

  const out = new Uint8Array(CLOUD_HEADER_BYTES);
  const dv = new DataView(out.buffer);
  let o = 0;
  out[o++] = h.version;
  out[o++] = h.networkId;
  writeU64LE(dv, o, h.height);
  o += 8;
  out.set(h.prevHash, o);
  o += 32;
  writeU64LE(dv, o, h.timestamp);
  o += 8;
  out.set(h.noteRoot, o);
  o += 32;
  out.set(h.nullifierRoot, o);
  o += 32;
  out.set(h.valuePoolsRoot, o);
  o += 32;
  out.set(h.turnstileRoot, o);
  o += 32;
  out.set(h.validatorSetRoot, o);
  o += 32;
  writeU64LE(dv, o, h.noteTreeSize);
  o += 8;
  writeU64LE(dv, o, h.nullifierTreeSize);
  o += 8;
  writeU64LE(dv, o, h.feeStep);
  o += 8;
  dv.setUint16(o, h.circuitVersion, true);
  o += 2;
  out.set(h.minerPk, o);
  o += 32;
  out.set(h.payoutAddrHash, o);
  o += 32;
  writeU64LE(dv, o, h.target);
  o += 8;
  writeU64LE(dv, o, h.nonce);
  o += 8;
  if (o !== CLOUD_HEADER_BYTES) throw new Error(`header encoder drift: ${o} != ${CLOUD_HEADER_BYTES}`);
  return out;
}

/** Strictly decode a canonical 316-byte header. Rejects wrong length/version. */
export function decodeLightPowHeader(bytes: Uint8Array): LightPowHeader {
  if (bytes.length !== CLOUD_HEADER_BYTES) {
    throw new LecError(
      'E-1103',
      `CANONICAL_HEADER: header must be exactly ${CLOUD_HEADER_BYTES} bytes, got ${bytes.length}`,
    );
  }
  const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  let o = 0;
  const version = bytes[o++]!;
  if (version !== CLOUD_HEADER_VERSION) {
    throw new LecError('E-1103', `CANONICAL_HEADER: unsupported version ${version} (expected ${CLOUD_HEADER_VERSION})`);
  }
  const networkId = bytes[o++]!;
  const height = readU64LE(dv, o);
  o += 8;
  const prevHash = bytes.slice(o, o + 32);
  o += 32;
  const timestamp = readU64LE(dv, o);
  o += 8;
  const noteRoot = bytes.slice(o, o + 32);
  o += 32;
  const nullifierRoot = bytes.slice(o, o + 32);
  o += 32;
  const valuePoolsRoot = bytes.slice(o, o + 32);
  o += 32;
  const turnstileRoot = bytes.slice(o, o + 32);
  o += 32;
  const validatorSetRoot = bytes.slice(o, o + 32);
  o += 32;
  const noteTreeSize = readU64LE(dv, o);
  o += 8;
  const nullifierTreeSize = readU64LE(dv, o);
  o += 8;
  const feeStep = readU64LE(dv, o);
  o += 8;
  const circuitVersion = dv.getUint16(o, true);
  o += 2;
  const minerPk = bytes.slice(o, o + 32);
  o += 32;
  const payoutAddrHash = bytes.slice(o, o + 32);
  o += 32;
  const target = readU64LE(dv, o);
  o += 8;
  const nonce = readU64LE(dv, o);
  o += 8;
  if (o !== CLOUD_HEADER_BYTES) throw new LecError('E-1103', 'CANONICAL_HEADER: decode drift');
  return {
    version,
    networkId,
    height,
    prevHash,
    timestamp,
    noteRoot,
    nullifierRoot,
    valuePoolsRoot,
    turnstileRoot,
    validatorSetRoot,
    noteTreeSize,
    nullifierTreeSize,
    feeStep,
    circuitVersion,
    minerPk,
    payoutAddrHash,
    target,
    nonce,
  };
}

// ───────────────────────────── PoW hash ─────────────────────────────

export interface PowDomain {
  /** 32-byte genesis hash (hex 64 chars or raw bytes). */
  genesisHash: string | Uint8Array;
  chainId: string;
}

function domainPrefix(domain: PowDomain): Uint8Array {
  const genesis = typeof domain.genesisHash === 'string' ? fromHex(domain.genesisHash) : domain.genesisHash;
  if (genesis.length !== 32) throw new Error('genesisHash must be 32 bytes');
  const domainTag = utf8Encode(LIGHT_POW_DOMAIN);
  const chainId = utf8Encode(domain.chainId);
  const out = new Uint8Array(domainTag.length + 32 + chainId.length);
  out.set(domainTag, 0);
  out.set(genesis, domainTag.length);
  out.set(chainId, domainTag.length + 32);
  return out;
}

/** The fixed hash prefix: `"LEC_LPOW_V1" || genesis_hash || chain_id || header[0..308]`. */
export function powHashPrefix(headerBytes: Uint8Array, domain: PowDomain): Uint8Array {
  if (headerBytes.length !== CLOUD_HEADER_BYTES) throw new Error('header must be 316 bytes');
  const dom = domainPrefix(domain);
  const out = new Uint8Array(dom.length + CLOUD_HEADER_PREFIX_BYTES);
  out.set(dom, 0);
  out.set(headerBytes.subarray(0, CLOUD_HEADER_PREFIX_BYTES), dom.length);
  return out;
}

/** A reusable BLAKE3 hasher positioned after the fixed prefix; clone per nonce. */
export function powPrefixHasher(headerBytes: Uint8Array, domain: PowDomain): Blake3Hasher {
  return new Blake3Hasher().update(powHashPrefix(headerBytes, domain));
}

/** `pow_hash = BLAKE3_256(prefix || nonce_le64)`. Returns the 32-byte hash. */
export function powHash(headerBytes: Uint8Array, nonce: bigint, domain: PowDomain): Uint8Array {
  if (!isU64(nonce)) throw new Error('nonce must be u64');
  const h = powPrefixHasher(headerBytes, domain);
  h.update(u64ToLE(nonce));
  return h.finalize(32);
}

export function bytesToBigIntBE(bytes: Uint8Array): bigint {
  let v = 0n;
  for (const b of bytes) v = (v << 8n) | BigInt(b);
  return v;
}

export function target256FromCompact(targetU64: bigint): bigint {
  if (!isU64(targetU64) || targetU64 < 1n || targetU64 > MAX_TARGET_U64) {
    throw new LecError(
      'E-1110',
      `POW_INVALID: target ${targetU64.toString()} is outside [1, MAX_TARGET=${MAX_TARGET_U64.toString()}]`,
    );
  }
  return targetU64 << 192n;
}

/** Canonical block hash = `pow_hash` recomputed from the header bytes (never trusted from input). */
export function canonicalHeaderHash(headerBytes: Uint8Array, domain: PowDomain): { hash: Uint8Array; hashHex: string } {
  const h = decodeLightPowHeader(headerBytes);
  const hash = powHash(headerBytes, h.nonce, domain);
  return { hash, hashHex: toHex(hash) };
}

export interface PowVerification {
  powHash: Uint8Array;
  powHashHex: string;
  target256: bigint;
}

/**
 * Verify `pow_hash < target256` where `target256 = header.target << 192`.
 * Rejects `target == 0` / `target > MAX_TARGET_U64` and an invalid nonce
 * (outside u64 is impossible after decode; any nonce that fails the inequality is
 * rejected). Throws `E-1110 POW_INVALID`.
 */
export function verifyLightPow(header: LightPowHeader, headerBytes: Uint8Array, domain: PowDomain): PowVerification {
  const target256 = target256FromCompact(header.target);
  if (header.nonce < 0n || header.nonce > U64_MAX) {
    throw new LecError('E-1110', 'POW_INVALID: nonce outside u64');
  }
  const reencoded = encodeLightPowHeader(header);
  if (reencoded.length !== headerBytes.length) throw new LecError('E-1103', 'CANONICAL_HEADER: re-encode length mismatch');
  for (let i = 0; i < CLOUD_HEADER_BYTES; i++) {
    if (reencoded[i] !== headerBytes[i]) {
      throw new LecError('E-1110', `CANONICAL_HEADER: non-canonical header byte at offset ${i}`);
    }
  }
  const powHashBytes = powHash(headerBytes, header.nonce, domain);
  const powHashInt = bytesToBigIntBE(powHashBytes);
  if (!(powHashInt < target256)) {
    throw new LecError(
      'E-1110',
      `POW_INVALID: pow_hash ${toHex(powHashBytes).slice(0, 16)}… >= target ${target256.toString(16).slice(0, 16)}…`,
    );
  }
  return { powHash: powHashBytes, powHashHex: toHex(powHashBytes), target256 };
}

// ───────────────────────────── LWMA-1 ─────────────────────────────

/**
 * LWMA-1 next compact target (u64) from the parent target and the ascending timestamps
 * of up to `N + 1` most recent blocks (ending at the parent block).
 *
 * Hardened per Suçuk `#559`:
 * - every interval `dt` is `clamp(dt, 1, 6*T)` — a negative/zero delta (out-of-order
 *   or duplicate timestamps) contributes `1 s`, a huge delta contributes `360 s`;
 *   no panic, no division by zero, no overflow (BigInt arithmetic);
 * - the result is clamped to `±25 %` of the previous target per step and to
 *   `[1, MAX_TARGET_U64]`.
 */
export function lwma1NextTarget(prevTarget: bigint, timestampsAsc: readonly bigint[]): bigint {
  if (!isU64(prevTarget) || prevTarget < 1n || prevTarget > MAX_TARGET_U64) {
    throw new LecError(
      'E-1110',
      `POW_INVALID: LWMA prevTarget ${prevTarget.toString()} outside [1, ${MAX_TARGET_U64.toString()}]`,
    );
  }
  if (timestampsAsc.length < 2) return prevTarget;
  const l = Math.min(LWMA1_N, timestampsAsc.length - 1);
  let weightedSum = 0n;
  let weightSum = 0n;
  for (let i = 1; i <= l; i++) {
    const newer = timestampsAsc[timestampsAsc.length - i]!;
    const older = timestampsAsc[timestampsAsc.length - i - 1]!;
    const raw = newer - older;
    const dt = raw < LWMA1_MIN_STEP ? LWMA1_MIN_STEP : raw > LWMA1_MAX_STEP ? LWMA1_MAX_STEP : raw;
    const weight = BigInt(l - i + 1); // newest interval gets weight L, oldest weight 1
    weightedSum += dt * weight;
    weightSum += weight;
  }
  const avg = weightedSum / weightSum;
  if (avg <= 0n) return prevTarget;
  const rawNext = (prevTarget * avg) / LWMA1_T;
  const lower = (prevTarget * LWMA1_CLAMP_DEN + (LWMA1_CLAMP_NUM - 1n)) / LWMA1_CLAMP_NUM; // ceil(3/4·p)
  const upper = (prevTarget * (LWMA1_CLAMP_NUM + 1n)) / LWMA1_CLAMP_NUM; // floor(5/4·p)
  let next = rawNext < lower ? lower : rawNext > upper ? upper : rawNext;
  if (next < 1n) next = 1n;
  if (next > MAX_TARGET_U64) next = MAX_TARGET_U64;
  return next;
}

/** Averages the LWMA-1 clamped interval for a window (diagnostics/tests). */
export function lwma1AverageInterval(timestampsAsc: readonly bigint[]): bigint {
  if (timestampsAsc.length < 2) return LWMA1_T;
  const l = Math.min(LWMA1_N, timestampsAsc.length - 1);
  let weightedSum = 0n;
  let weightSum = 0n;
  for (let i = 1; i <= l; i++) {
    const raw = timestampsAsc[timestampsAsc.length - i]! - timestampsAsc[timestampsAsc.length - i - 1]!;
    const dt = raw < LWMA1_MIN_STEP ? LWMA1_MIN_STEP : raw > LWMA1_MAX_STEP ? LWMA1_MAX_STEP : raw;
    const weight = BigInt(l - i + 1);
    weightedSum += dt * weight;
    weightSum += weight;
  }
  return weightedSum / weightSum;
}

// ───────────────────────────── Cumulative work / fork choice ─────────────────────────────

/** `floor(2^256 / (target256 + 1))` — identical to `ChainDO.admitBlock`. */
export function workForTarget(targetU64: bigint): bigint {
  const target256 = target256FromCompact(targetU64);
  return (1n << 256n) / (target256 + 1n);
}

export function nextCumulativeWork(prevCumulative: bigint, targetU64: bigint): bigint {
  if (prevCumulative < 0n) throw new Error('cumulative work must be >= 0');
  return prevCumulative + workForTarget(targetU64);
}

export interface ForkCandidate {
  hash: string;
  height: number;
  cumulativeWork: bigint;
  /** True when this candidate descends from the latest FINALIZED_QC checkpoint. */
  stickyFinalized?: boolean;
}

/**
 * Heaviest-work fork choice (not longest chain). Sticky only on the latest
 * `FINALIZED_QC` branch; ties on `cumulativeWork` break deterministically on the
 * lexicographically smaller (lowercase) block hash.
 */
export function chooseForkTip(candidates: readonly ForkCandidate[]): ForkCandidate | null {
  if (candidates.length === 0) return null;
  const sticky = candidates.filter((c) => c.stickyFinalized === true);
  const pool = sticky.length > 0 ? sticky : candidates;
  let best = pool[0]!;
  for (let i = 1; i < pool.length; i++) {
    const c = pool[i]!;
    if (c.cumulativeWork > best.cumulativeWork) {
      best = c;
    } else if (c.cumulativeWork === best.cumulativeWork) {
      const ch = c.hash.toLowerCase();
      const bh = best.hash.toLowerCase();
      if (ch < bh) best = c;
    }
  }
  return best;
}

// ───────────────────────────── Block body commitment (Phase 8B Wave 4) ─────────────────────────────

/**
 * Domain-separated canonical block-body commitment (`body_root`).
 *
 * The 316-byte canonical PoW header is full and pinned by the Rust `lec-core`
 * `LightPowHeader` codec (and by the live chain), so `body_root` is NOT spliced
 * into the header bytes and the PoW hash preimage is unchanged. Instead the block's
 * body commitment is a standalone canonical digest + derived block identifier:
 *
 *   body_root = BLAKE3_256(
 *     "LEC_BODY_ROOT_V1" ||
 *     u32le(len(bundles))         || (u32le(len(b)) || b)*
 *     u32le(len(public_txs))      || (u32le(len(p)) || p)*
 *     u32le(len(shielded_bundles))|| (u32le(len(s)) || s)*
 *   )
 *
 *   block_id  = BLAKE3_256("LEC_BLOCK_ID_V1" || pow_hash[32] || body_root[32])
 *
 * Every section is length-prefixed (counts and per-item byte lengths are u32 LE),
 * domain-separated (a section boundary can never be re-parsed as another section's
 * items) and order-preserving (wire order is canonical). The empty body root is the
 * digest of three zero counts; legacy empty blocks therefore have a well-defined,
 * deterministic `body_root` even though they were mined before this commitment
 * existed.
 *
 * The PoW `hash` (header hash) stays the chain-linkage value (`prev_hash`), so the
 * live chain's historical blocks, `GENESIS_HASH`, the 316-byte wire header, the Rust
 * crates and every miner remain byte-compatible. `block_id` is the body-committed
 * block identity: two blocks with identical headers but different bodies always have
 * distinct `body_root` and `block_id`, and `syncBranch` never treats them as a common
 * ancestor.
 */
export const BODY_ROOT_DOMAIN = 'LEC_BODY_ROOT_V1';
/**
 * Phase 8B Wave 7C-3 — body-root domain used ONLY when a block carries
 * `LECSM1` shielded-mint records (`LECBLK4`). `LECBLK1/2/3` blocks keep
 * `LEC_BODY_ROOT_V1` so every historical `body_root` / `block_id` is unchanged.
 */
export const BODY_ROOT_DOMAIN_V2 = 'LEC_BODY_ROOT_V2';
/**
 * Phase 14C — body-root domain used ONLY when a block carries MASP v3 items
 * (`LECBLK5`). `LECBLK1..4` blocks keep `LEC_BODY_ROOT_V1/V2` byte-identical.
 */
export const BODY_ROOT_DOMAIN_V3 = 'LEC_BODY_ROOT_V3';
export const BLOCK_ID_DOMAIN = 'LEC_BLOCK_ID_V1';

function u32le(n: number): Uint8Array {
  if (!Number.isInteger(n) || n < 0 || n > 0xffffffff) throw new Error(`u32le: out of range ${n}`);
  const out = new Uint8Array(4);
  new DataView(out.buffer).setUint32(0, n, true);
  return out;
}

/** Deterministic canonical `body_root` (32 B) over the full block body. */
export function computeBodyRoot(
  bundles: readonly Uint8Array[],
  publicTxs: readonly Uint8Array[] = [],
  shieldedBundles: readonly Uint8Array[] = [],
  shieldedMints: readonly Uint8Array[] = [],
  maspItems: readonly Uint8Array[] = [],
): Uint8Array {
  const hasMasp = maspItems.length > 0;
  const hasMints = shieldedMints.length > 0;
  const domain = hasMasp ? BODY_ROOT_DOMAIN_V3 : hasMints ? BODY_ROOT_DOMAIN_V2 : BODY_ROOT_DOMAIN;
  const h = new Blake3Hasher().update(utf8Encode(domain));
  const writeSection = (items: readonly Uint8Array[]): void => {
    h.update(u32le(items.length));
    for (const item of items) {
      if (!(item instanceof Uint8Array)) throw new Error('body_root: body item must be bytes');
      h.update(u32le(item.length));
      h.update(item);
    }
  };
  writeSection(bundles);
  writeSection(publicTxs);
  writeSection(shieldedBundles);
  if (hasMasp) {
    // LECBLK5 domain: all five sections always written (empty counts included).
    writeSection(shieldedMints);
    writeSection(maspItems);
  } else if (hasMints) {
    writeSection(shieldedMints);
  }
  return h.finalize(32);
}

/** Hex (lowercase) `body_root` over the full block body. */
export function computeBodyRootHex(
  bundles: readonly Uint8Array[],
  publicTxs: readonly Uint8Array[] = [],
  shieldedBundles: readonly Uint8Array[] = [],
  shieldedMints: readonly Uint8Array[] = [],
  maspItems: readonly Uint8Array[] = [],
): string {
  return toHex(computeBodyRoot(bundles, publicTxs, shieldedBundles, shieldedMints, maspItems));
}

/** `body_root` of a block with no bundles, no public txs and no shielded bundles. */
export const EMPTY_BODY_ROOT_HEX = computeBodyRootHex([], [], []);

/** Body-committed block identifier `BLAKE3_256("LEC_BLOCK_ID_V1" || pow_hash || body_root)`. */
export function computeBlockIdHex(powHashHex: string, bodyRootHex: string): string {
  const pow = fromHex(powHashHex.toLowerCase());
  const body = fromHex(bodyRootHex.toLowerCase());
  if (pow.length !== 32) throw new Error('block_id: pow hash must be 32 bytes');
  if (body.length !== 32) throw new Error('block_id: body_root must be 32 bytes');
  const domain = utf8Encode(BLOCK_ID_DOMAIN);
  const out = new Uint8Array(domain.length + 64);
  out.set(domain, 0);
  out.set(pow, domain.length);
  out.set(body, domain.length + 32);
  return toHex(blake3(out));
}

// ───────────────────────────── Timestamp rules ─────────────────────────────

/** MTP(11): median of the last ≤11 block timestamps (ascending input). Empty ⇒ 0. */
export function medianTimePast11(recentTimestampsAsc: readonly bigint[]): bigint {
  if (recentTimestampsAsc.length === 0) return 0n;
  const window = recentTimestampsAsc.slice(-MTP_WINDOW);
  const sorted = [...window].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
  return sorted[Math.floor((sorted.length - 1) / 2)]!;
}

export interface TimestampParams {
  timestamp: bigint;
  parentTimestamp: bigint;
  /** Ascending timestamps of recent blocks (oldest → newest, ends at the parent). */
  recentTimestampsAsc: readonly bigint[];
  nowSec: number;
}

/**
 * Hard timestamp rules: `timestamp > max(parent.timestamp, MTP(11))` (strict) and
 * `timestamp <= now + 90 s`. A broken MTP window (non-increasing or out-of-range
 * timestamps) is rejected fail-closed.
 */
export function validateBlockTimestamp(p: TimestampParams): void {
  if (typeof p.timestamp !== 'bigint' || !isU64(p.timestamp)) {
    throw new LecError('E-1110', 'POW_INVALID: timestamp must be an unsigned u64 integer');
  }
  if (typeof p.parentTimestamp !== 'bigint' || !isU64(p.parentTimestamp)) {
    throw new LecError('E-1110', 'POW_INVALID: parent timestamp must be an unsigned u64 integer');
  }
  const window = p.recentTimestampsAsc;
  for (let i = 0; i < window.length; i++) {
    const t = window[i]!;
    if (typeof t !== 'bigint' || !isU64(t)) {
      throw new LecError('E-1110', 'POW_INVALID: BROKEN_MTP_WINDOW: timestamp outside u64 range');
    }
    if (i > 0 && !(t > window[i - 1]!)) {
      throw new LecError('E-1110', 'POW_INVALID: BROKEN_MTP_WINDOW: recent timestamps are not strictly increasing');
    }
  }
  const mtp = medianTimePast11(window);
  const minTs = p.parentTimestamp > mtp ? p.parentTimestamp : mtp;
  if (!(p.timestamp > minTs)) {
    throw new LecError(
      'E-1110',
      `POW_INVALID: timestamp ${p.timestamp.toString()} must exceed max(parent.timestamp=${p.parentTimestamp.toString()}, MTP(11)=${mtp.toString()}) = ${minTs.toString()}`,
    );
  }
  const maxTs = BigInt(Math.floor(p.nowSec)) + BigInt(MAX_FUTURE_DRIFT_SECONDS);
  if (p.timestamp > maxTs) {
    throw new LecError(
      'E-1110',
      `POW_INVALID: timestamp ${p.timestamp.toString()} is more than ${MAX_FUTURE_DRIFT_SECONDS}s in the future (now=${Math.floor(p.nowSec)})`,
    );
  }
}

// ───────────────────────────── Empty-block guard ─────────────────────────────

export interface EmptyBlockGuardParams {
  bundleCount: number;
  consecutiveEmptyBlocks: number;
  verifiedPendingTxs: number;
}

/**
 * Anti-griefing empty-block guard (blueprint §4.3): empty blocks remain allowed while
 * the mempool has no verified pending transaction; once verified transactions wait and
 * `EMPTY_BLOCK_STARVATION_LIMIT` consecutive empty blocks have been admitted, further
 * empty blocks are rejected with `E-1110 EMPTY_BLOCK_GUARD`.
 */
export function assertEmptyBlockAllowed(p: EmptyBlockGuardParams): void {
  if (
    p.bundleCount === 0 &&
    p.verifiedPendingTxs > 0 &&
    p.consecutiveEmptyBlocks >= EMPTY_BLOCK_STARVATION_LIMIT
  ) {
    throw new LecError(
      'E-1110',
      `EMPTY_BLOCK_GUARD: ${p.verifiedPendingTxs} verified pending tx(s) waiting and ${p.consecutiveEmptyBlocks} consecutive empty blocks already admitted (limit ${EMPTY_BLOCK_STARVATION_LIMIT}); include at least one bundle`,
    );
  }
}

// ───────────────────────────── Block wire ─────────────────────────────

export interface ParsedBlockWire {
  header: LightPowHeader;
  headerBytes: Uint8Array;
  bundles: Uint8Array[];
  /** `LECT1` public txs (empty for LECBLK1 blocks). */
  publicTxs: Uint8Array[];
  /** `LECS1` shielded bundles (empty for LECBLK1/LECBLK2 blocks). */
  shieldedBundles: Uint8Array[];
  /** Phase 8B Wave 7C-3: `LECSM1` shielded-mint records (empty unless `LECBLK4`). */
  shieldedMints: Uint8Array[];
  /** Phase 14C — MASP v3 items (`LECS3` / `LECM3` / `LECMA1`; non-empty only for `LECBLK5`). */
  maspItems: Uint8Array[];
  /** Number of Groth16 proof-bearing MASP items in the block (≤ `MAX_MASP_PROOFS_PER_BLOCK = 2`). */
  maspProofCount: number;
  /** `Σ actionWeight` of the shielded bundles (0 when none; always ≤ 8). */
  shieldedWeight: number;
  /** 1 = `LECBLK1`, 2 = `LECBLK2`, 3 = `LECBLK3` (public + shielded), 4 = `LECBLK4` (+ mints), 5 = `LECBLK5` (MASP v3). */
  wireVersion: 1 | 2 | 3 | 4 | 5;
  totalBytes: number;
}

const MAGIC_BYTES = Array.from(CLOUD_BLOCK_MAGIC, (c) => c.charCodeAt(0));
const MAGIC_BYTES_V2 = Array.from(LECBLK2_MAGIC, (c) => c.charCodeAt(0));
const MAGIC_BYTES_V3 = Array.from(LECBLK3_MAGIC, (c) => c.charCodeAt(0));
const MAGIC_BYTES_V4 = Array.from(LECBLK4_MAGIC, (c) => c.charCodeAt(0));
const MAGIC_BYTES_V5 = Array.from(LECBLK5_MAGIC, (c) => c.charCodeAt(0));

function magicMatches(bytes: Uint8Array, magic: readonly number[]): boolean {
  for (let i = 0; i < magic.length; i++) {
    if (bytes[i] !== magic[i]) return false;
  }
  return true;
}

/**
 * Parse the canonical block wire:
 *
 *   LECBLK1: `"LECBLK1"(7) | header(316) | bundle_count(u8 ≤ 2) | (u32 LE len | bundle)* | u32 LE total_len`
 *   LECBLK2: `"LECBLK2"(7) | header(316) | bundle_count(u8 ≤ 2) | (u32 LE len | bundle)* |
 *             public_count(u8 ≤ 8) | (u32 LE len | LECT1)* | u32 LE total_len`
 *   LECBLK3: `"LECBLK3"(7) | header(316) | bundle_count(u8 ≤ 2) | (u32 LE len | bundle)* |
 *             public_count(u8 ≤ 8) | (u32 LE len | LECT1)* |
 *             shielded_count(u8 ∈ [1, 2]) | (u32 LE len | LECS1)* | u32 LE total_len`
 *   LECBLK4: `"LECBLK4"(7) | header(316) | bundle_count(u8 ≤ 2) | (u32 LE len | bundle)* |
 *             public_count(u8 ≤ 8) | (u32 LE len | LECT1)* |
 *             shielded_count(u8 ∈ [0, 2]) | (u32 LE len | LECS1)* |
 *             mint_count(u8 ∈ [1, 8]) | (u32 LE len=144 | LECSM1 record)* | u32 LE total_len`
 *
 * LECBLK1 stays byte-identical for blocks without public txs, LECBLK2 stays
 * byte-identical for public-only blocks, LECBLK3 is emitted ONLY when the block
 * carries at least one `LECS1` shielded bundle (and no mints), and `LECBLK4` is
 * emitted ONLY when the block carries at least one `LECSM1` shielded-mint record
 * (with or without public txs / shielded bundles). A LECBLK3 with zero shielded
 * bundles and a LECBLK4 with zero mint records are rejected as non-canonical.
 * Every `LECS1` bundle is run through `parseShieldedBundle` (magic, exact length,
 * trailer, canonical `< q` scalars, `fee_lem < q`), every `LECSM1` record through
 * `parseShieldedMintRecord` (exact 144 B, canonical non-zero `cm < q`, fixed drip
 * value, `nonce > 0`) and the block-wide shielded action weight must stay ≤ 8.
 */
export function parseBlockWire(bytes: Uint8Array): ParsedBlockWire {
  if (bytes.length > MAX_BLOCK_BYTES) {
    throw new LecError('E-1106', `PAYLOAD_TOO_LARGE: block body ${bytes.length} B exceeds ${MAX_BLOCK_BYTES} B`);
  }
  if (bytes.length < CLOUD_BLOCK_MIN_BYTES) {
    throw new LecError('E-1103', `BLOCK_WIRE: block truncated (${bytes.length} B < ${CLOUD_BLOCK_MIN_BYTES} B)`);
  }
  let wireVersion: 1 | 2 | 3 | 4 | 5;
  if (magicMatches(bytes, MAGIC_BYTES_V5)) {
    wireVersion = 5;
  } else if (magicMatches(bytes, MAGIC_BYTES_V4)) {
    wireVersion = 4;
  } else if (magicMatches(bytes, MAGIC_BYTES_V3)) {
    wireVersion = 3;
  } else if (magicMatches(bytes, MAGIC_BYTES_V2)) {
    wireVersion = 2;
  } else if (magicMatches(bytes, MAGIC_BYTES)) {
    wireVersion = 1;
  } else {
    throw new LecError('E-1103', 'BLOCK_WIRE: invalid magic, expected LECBLK1, LECBLK2, LECBLK3, LECBLK4 or LECBLK5');
  }
  const headerBytes = bytes.slice(CLOUD_BLOCK_MAGIC_BYTES, CLOUD_BLOCK_MAGIC_BYTES + CLOUD_HEADER_BYTES);
  const header = decodeLightPowHeader(headerBytes);
  const countOff = CLOUD_BLOCK_MAGIC_BYTES + CLOUD_HEADER_BYTES;
  const bundleCount = wireVersion === 5 ? 0 : bytes[countOff]!;
  if (bundleCount > MAX_BUNDLES_PER_BLOCK) {
    throw new LecError(
      'E-1112',
      `block carries ${bundleCount} bundles; MAX_BUNDLES_PER_BLOCK=${MAX_BUNDLES_PER_BLOCK}`,
    );
  }
  const trailerOff = bytes.length - 4;
  const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const declared = dv.getUint32(trailerOff, true);
  if (declared !== bytes.length) {
    throw new LecError('E-1103', `BLOCK_WIRE: block_len trailer ${declared} != byte length ${bytes.length}`);
  }
  // Phase 14C — `LECBLK5`: header(316) | masp_count u8 ∈ [1, 2] | (u32le len | masp item)* | u32le total_len.
  // No legacy sections: `LECBLK5` carries MASP v3 items only (pre-H legacy blocks keep LECBLK1..4).
  if (wireVersion === 5) {
    let c = countOff;
    if (c + 1 > trailerOff) throw new LecError('E-1103', 'BLOCK_WIRE: missing masp_count in LECBLK5 body');
    const maspCount = bytes[c++]!;
    if (maspCount === 0) {
      throw new LecError('E-1103', 'BLOCK_WIRE: non-canonical LECBLK5 with zero masp items (encode empty blocks as LECBLK1)');
    }
    if (maspCount > MAX_MASP_PROOFS_PER_BLOCK) {
      throw new LecError(
        'E-1115',
        `BLOCK_CPU_BUDGET: block carries ${maspCount} MASP v3 proofs > budget ${MAX_MASP_PROOFS_PER_BLOCK}`,
      );
    }
    const maspItems: Uint8Array[] = [];
    for (let i = 0; i < maspCount; i++) {
      if (c + 4 > trailerOff) throw new LecError('E-1103', `BLOCK_WIRE: truncated masp item length at index ${i}`);
      const len = dv.getUint32(c, true);
      c += 4;
      if (len > LECMA1_MAX_BYTES) {
        throw new LecError('E-1106', `PAYLOAD_TOO_LARGE: masp item ${i} is ${len} B > ${LECMA1_MAX_BYTES} B`);
      }
      if (len === 0 || c + len > trailerOff) {
        throw new LecError('E-1103', `BLOCK_WIRE: masp item ${i} length ${len} overruns the block body`);
      }
      const item = bytes.slice(c, c + len);
      c += len;
      if (hasLecs3Magic(item)) parseLecs3(item);
      else if (hasLecm3Magic(item)) parseLecm3(item);
      else if (hasLecma1Magic(item)) parseLecma1(item);
      else throw new LecError('E-1103', `BLOCK_WIRE: masp item ${i} has an unknown magic`);
      maspItems.push(item);
    }
    if (c !== trailerOff) {
      throw new LecError('E-1103', `BLOCK_WIRE: ${trailerOff - c} trailing byte(s) before the LECBLK5 trailer`);
    }
    return {
      header,
      headerBytes,
      bundles: [],
      publicTxs: [],
      shieldedBundles: [],
      shieldedMints: [],
      maspItems,
      maspProofCount: maspCount,
      shieldedWeight: 0,
      wireVersion: 5,
      totalBytes: bytes.length,
    };
  }
  let cursor = countOff + 1;
  const bundles: Uint8Array[] = [];
  for (let i = 0; i < bundleCount; i++) {
    if (cursor + 4 > trailerOff) throw new LecError('E-1103', `BLOCK_WIRE: truncated bundle length at index ${i}`);
    const len = dv.getUint32(cursor, true);
    cursor += 4;
    if (len > MAX_TX_BODY_BYTES) {
      throw new LecError('E-1106', `PAYLOAD_TOO_LARGE: bundle ${i} is ${len} B > ${MAX_TX_BODY_BYTES} B`);
    }
    if (len === 0 || cursor + len > trailerOff) {
      throw new LecError('E-1103', `BLOCK_WIRE: bundle ${i} length ${len} overruns the block body`);
    }
    bundles.push(bytes.slice(cursor, cursor + len));
    cursor += len;
  }
  const publicTxs: Uint8Array[] = [];
  if (wireVersion >= 2) {
    if (cursor + 1 > trailerOff) {
      throw new LecError('E-1103', `BLOCK_WIRE: missing public_count in ${wireVersion === 4 ? 'LECBLK4' : wireVersion === 3 ? 'LECBLK3' : 'LECBLK2'} body`);
    }
    const publicCount = bytes[cursor++]!;
    if (publicCount > PUBLIC_BLOCK_MAX_TXS) {
      throw new LecError(
        'E-1112',
        `block carries ${publicCount} public txs; max ${PUBLIC_BLOCK_MAX_TXS}`,
      );
    }
    for (let i = 0; i < publicCount; i++) {
      if (cursor + 4 > trailerOff) throw new LecError('E-1103', `BLOCK_WIRE: truncated public tx length at index ${i}`);
      const len = dv.getUint32(cursor, true);
      cursor += 4;
      if (len > LECT1_MAX_TX_BYTES) {
        throw new LecError('E-1106', `PAYLOAD_TOO_LARGE: public tx ${i} is ${len} B > ${LECT1_MAX_TX_BYTES} B`);
      }
      if (len === 0 || cursor + len > trailerOff) {
        throw new LecError('E-1103', `BLOCK_WIRE: public tx ${i} length ${len} overruns the block body`);
      }
      publicTxs.push(bytes.slice(cursor, cursor + len));
      cursor += len;
    }
  }
  const shieldedBundles: Uint8Array[] = [];
  let shieldedWeight = 0;
  if (wireVersion >= 3) {
    if (cursor + 1 > trailerOff) {
      throw new LecError('E-1103', `BLOCK_WIRE: missing shielded_count in ${wireVersion === 4 ? 'LECBLK4' : 'LECBLK3'} body`);
    }
    const shieldedCount = bytes[cursor++]!;
    if (shieldedCount === 0 && wireVersion === 3) {
      throw new LecError(
        'E-1103',
        'BLOCK_WIRE: non-canonical LECBLK3 with zero shielded bundles (encode public-only blocks as LECBLK2)',
      );
    }
    if (shieldedCount > SHIELDED_MAX_BUNDLES_PER_BLOCK) {
      throw new LecError(
        'E-1112',
        `block carries ${shieldedCount} shielded bundles; max ${SHIELDED_MAX_BUNDLES_PER_BLOCK}`,
      );
    }
    for (let i = 0; i < shieldedCount; i++) {
      if (cursor + 4 > trailerOff) {
        throw new LecError('E-1103', `BLOCK_WIRE: truncated shielded bundle length at index ${i}`);
      }
      const len = dv.getUint32(cursor, true);
      cursor += 4;
      // Phase 9B Wave 2B — dual-track length limit: an item whose first bytes are the
      // `LECS2` magic may be up to `SHIELDED_V2_MAX_BUNDLE_BYTES` (1,252 B, K=8 v2);
      // every other item stays capped at the v1 `SHIELDED_MAX_BUNDLE_BYTES` (1,172 B).
      const looksV2 =
        len >= 5 &&
        cursor + 5 <= trailerOff &&
        bytes[cursor] === 0x4c &&
        bytes[cursor + 1] === 0x45 &&
        bytes[cursor + 2] === 0x43 &&
        bytes[cursor + 3] === 0x53 &&
        bytes[cursor + 4] === 0x32;
      const itemLimit = looksV2 ? SHIELDED_V2_MAX_BUNDLE_BYTES : SHIELDED_MAX_BUNDLE_BYTES;
      if (len > itemLimit) {
        throw new LecError(
          'E-1106',
          `PAYLOAD_TOO_LARGE: shielded bundle ${i} is ${len} B > ${itemLimit} B`,
        );
      }
      if (len === 0 || cursor + len > trailerOff) {
        throw new LecError('E-1103', `BLOCK_WIRE: shielded bundle ${i} length ${len} overruns the block body`);
      }
      const rawShielded = bytes.slice(cursor, cursor + len);
      cursor += len;
      // Strict decode by magic: `LECS1` (v1) or `LECS2` (v2, Phase 9B Wave 2B) — magic,
      // exact length/trailer, canonical `< q` scalars.
      const parsedShielded = hasShieldedV2Magic(rawShielded)
        ? parseShieldedBundleV2(rawShielded)
        : parseShieldedBundle(rawShielded);
      shieldedWeight += parsedShielded.actionWeight;
      if (shieldedWeight > SHIELDED_MAX_ACTION_WEIGHT) {
        throw new LecError(
          'E-1112',
          `shielded action weight ${shieldedWeight} > MAX_ACTION_WEIGHT=${SHIELDED_MAX_ACTION_WEIGHT}`,
        );
      }
      shieldedBundles.push(rawShielded);
    }
  }
  // Phase 8B Wave 7C-3 — `LECBLK4` shielded-mint section: `mint_count(u8 ∈ [1, 8]) |
  // (u32 LE len=144 | LECSM1 record)*`. Strict structural + canonical decode; the
  // Ed25519 signature is verified asynchronously by the Worker/DO admission layer.
  const shieldedMints: Uint8Array[] = [];
  if (wireVersion === 4) {
    if (cursor + 1 > trailerOff) throw new LecError('E-1103', 'BLOCK_WIRE: missing mint_count in LECBLK4 body');
    const mintCount = bytes[cursor++]!;
    if (mintCount === 0) {
      throw new LecError(
        'E-1103',
        'BLOCK_WIRE: non-canonical LECBLK4 with zero shielded mints (encode without mints as LECBLK3/LECBLK2/LECBLK1)',
      );
    }
    if (mintCount > SHIELDED_MAX_MINTS_WIRE) {
      throw new LecError(
        'E-1112',
        `block carries ${mintCount} shielded mints; max ${SHIELDED_MAX_MINTS_WIRE}`,
      );
    }
    for (let i = 0; i < mintCount; i++) {
      if (cursor + 4 > trailerOff) throw new LecError('E-1103', `BLOCK_WIRE: truncated shielded mint length at index ${i}`);
      const len = dv.getUint32(cursor, true);
      cursor += 4;
      if (len !== SHIELDED_MINT_RECORD_BYTES) {
        throw new LecError(
          'E-1103',
          `BLOCK_WIRE: shielded mint ${i} length ${len} != ${SHIELDED_MINT_RECORD_BYTES}`,
        );
      }
      if (cursor + len > trailerOff) {
        throw new LecError('E-1103', `BLOCK_WIRE: shielded mint ${i} overruns the block body`);
      }
      const record = bytes.slice(cursor, cursor + len);
      cursor += len;
      parseShieldedMintRecord(record);
      shieldedMints.push(record);
    }
  }
  if (cursor !== trailerOff) {
    throw new LecError(
      'E-1103',
      `BLOCK_WIRE: ${trailerOff - cursor} trailing byte(s) between txs and trailer`,
    );
  }
  return {
    header,
    headerBytes,
    bundles,
    publicTxs,
    shieldedBundles,
    shieldedMints,
    maspItems: [],
    maspProofCount: 0,
    shieldedWeight,
    wireVersion,
    totalBytes: bytes.length,
  };
}

/**
 * Encode a block into canonical wire bytes:
 *  - no public txs, no shielded bundles and no mints ⇒ exact legacy `LECBLK1` layout (byte-identical);
 *  - public txs only ⇒ `LECBLK2` (byte-identical);
 *  - at least one shielded bundle, no mints ⇒ `LECBLK3` (byte-identical);
 *  - at least one shielded-mint record ⇒ `LECBLK4` (carries every section).
 */
export function encodeBlockWire(
  header: LightPowHeader,
  bundles: readonly Uint8Array[],
  publicTxs: readonly Uint8Array[] = [],
  shieldedBundles: readonly Uint8Array[] = [],
  shieldedMints: readonly Uint8Array[] = [],
  maspItems: readonly Uint8Array[] = [],
): Uint8Array {
  if (maspItems.length > 0) {
    if (bundles.length > 0 || publicTxs.length > 0 || shieldedBundles.length > 0 || shieldedMints.length > 0) {
      throw new LecError('E-1103', 'BLOCK_WIRE: LECBLK5 carries MASP v3 items only (no legacy sections)');
    }
    if (maspItems.length > MAX_MASP_PROOFS_PER_BLOCK) {
      throw new LecError(
        'E-1115',
        `BLOCK_CPU_BUDGET: block carries ${maspItems.length} MASP v3 proofs > budget ${MAX_MASP_PROOFS_PER_BLOCK}`,
      );
    }
    for (const it of maspItems) {
      if (it.length > LECMA1_MAX_BYTES) {
        throw new LecError('E-1106', `PAYLOAD_TOO_LARGE: masp item is ${it.length} B > ${LECMA1_MAX_BYTES} B`);
      }
      if (hasLecs3Magic(it)) parseLecs3(it);
      else if (hasLecm3Magic(it)) parseLecm3(it);
      else if (hasLecma1Magic(it)) parseLecma1(it);
      else throw new LecError('E-1103', 'BLOCK_WIRE: masp item has an unknown magic');
    }
    const headerBytes5 = encodeLightPowHeader(header);
    let total5 = CLOUD_BLOCK_MIN_BYTES;
    for (const it of maspItems) total5 += 4 + it.length;
    if (total5 > MAX_BLOCK_BYTES) {
      throw new LecError('E-1106', `PAYLOAD_TOO_LARGE: block is ${total5} B > ${MAX_BLOCK_BYTES} B`);
    }
    const out5 = new Uint8Array(total5);
    out5.set(MAGIC_BYTES_V5, 0);
    out5.set(headerBytes5, CLOUD_BLOCK_MAGIC_BYTES);
    let o5 = CLOUD_BLOCK_MAGIC_BYTES + CLOUD_HEADER_BYTES;
    out5[o5++] = maspItems.length;
    const dv5 = new DataView(out5.buffer);
    for (const it of maspItems) {
      dv5.setUint32(o5, it.length, true);
      o5 += 4;
      out5.set(it, o5);
      o5 += it.length;
    }
    dv5.setUint32(o5, total5, true);
    return out5;
  }
  if (bundles.length > MAX_BUNDLES_PER_BLOCK) {
    throw new LecError(
      'E-1112',
      `block carries ${bundles.length} bundles; MAX_BUNDLES_PER_BLOCK=${MAX_BUNDLES_PER_BLOCK}`,
    );
  }
  if (publicTxs.length > PUBLIC_BLOCK_MAX_TXS) {
    throw new LecError('E-1112', `block carries ${publicTxs.length} public txs; max ${PUBLIC_BLOCK_MAX_TXS}`);
  }
  if (shieldedBundles.length > SHIELDED_MAX_BUNDLES_PER_BLOCK) {
    throw new LecError(
      'E-1112',
      `block carries ${shieldedBundles.length} shielded bundles; max ${SHIELDED_MAX_BUNDLES_PER_BLOCK}`,
    );
  }
  if (shieldedMints.length > SHIELDED_MAX_MINTS_WIRE) {
    throw new LecError('E-1112', `block carries ${shieldedMints.length} shielded mints; max ${SHIELDED_MAX_MINTS_WIRE}`);
  }
  let shieldedWeight = 0;
  for (const sb of shieldedBundles) {
    const isV2 = hasShieldedV2Magic(sb);
    const itemLimit = isV2 ? SHIELDED_V2_MAX_BUNDLE_BYTES : SHIELDED_MAX_BUNDLE_BYTES;
    if (sb.length > itemLimit) {
      throw new LecError(
        'E-1106',
        `PAYLOAD_TOO_LARGE: shielded bundle is ${sb.length} B > ${itemLimit} B`,
      );
    }
    // Strict decode by magic (`LECS1` v1 / `LECS2` v2; canonical `< q` / trailers).
    shieldedWeight += isV2 ? parseShieldedBundleV2(sb).actionWeight : parseShieldedBundle(sb).actionWeight;
    if (shieldedWeight > SHIELDED_MAX_ACTION_WEIGHT) {
      throw new LecError(
        'E-1112',
        `shielded action weight ${shieldedWeight} > MAX_ACTION_WEIGHT=${SHIELDED_MAX_ACTION_WEIGHT}`,
      );
    }
  }
  for (const m of shieldedMints) {
    parseShieldedMintRecord(m);
  }
  const headerBytes = encodeLightPowHeader(header);
  const version: 1 | 2 | 3 | 4 =
    shieldedMints.length > 0 ? 4 : shieldedBundles.length > 0 ? 3 : publicTxs.length > 0 ? 2 : 1;
  let total =
    CLOUD_BLOCK_MIN_BYTES +
    (version >= 2 ? 1 : 0) +
    (version >= 3 ? 1 : 0) +
    (version === 4 ? 1 : 0);
  for (const b of bundles) {
    if (b.length > MAX_TX_BODY_BYTES) {
      throw new LecError('E-1106', `PAYLOAD_TOO_LARGE: bundle is ${b.length} B > ${MAX_TX_BODY_BYTES} B`);
    }
    total += 4 + b.length;
  }
  for (const p of publicTxs) {
    if (p.length > LECT1_MAX_TX_BYTES) {
      throw new LecError('E-1106', `PAYLOAD_TOO_LARGE: public tx is ${p.length} B > ${LECT1_MAX_TX_BYTES} B`);
    }
    total += 4 + p.length;
  }
  for (const s of shieldedBundles) {
    total += 4 + s.length;
  }
  for (const m of shieldedMints) {
    total += 4 + m.length;
  }
  if (total > MAX_BLOCK_BYTES) {
    throw new LecError('E-1106', `PAYLOAD_TOO_LARGE: block is ${total} B > ${MAX_BLOCK_BYTES} B`);
  }
  const out = new Uint8Array(total);
  out.set(
    version === 4 ? MAGIC_BYTES_V4 : version === 3 ? MAGIC_BYTES_V3 : version === 2 ? MAGIC_BYTES_V2 : MAGIC_BYTES,
    0,
  );
  out.set(headerBytes, CLOUD_BLOCK_MAGIC_BYTES);
  let o = CLOUD_BLOCK_MAGIC_BYTES + CLOUD_HEADER_BYTES;
  out[o++] = bundles.length;
  const dv = new DataView(out.buffer);
  for (const b of bundles) {
    dv.setUint32(o, b.length, true);
    o += 4;
    out.set(b, o);
    o += b.length;
  }
  if (version >= 2) {
    out[o++] = publicTxs.length;
    for (const p of publicTxs) {
      dv.setUint32(o, p.length, true);
      o += 4;
      out.set(p, o);
      o += p.length;
    }
  }
  if (version >= 3) {
    out[o++] = shieldedBundles.length;
    for (const s of shieldedBundles) {
      dv.setUint32(o, s.length, true);
      o += 4;
      out.set(s, o);
      o += s.length;
    }
  }
  if (version === 4) {
    out[o++] = shieldedMints.length;
    for (const m of shieldedMints) {
      dv.setUint32(o, m.length, true);
      o += 4;
      out.set(m, o);
      o += m.length;
    }
  }
  dv.setUint32(o, total, true);
  return out;
}

// ───────────────────────────── Header ↔ chain state checks ─────────────────────────────

export interface ChainTipSnapshot {
  height: number;
  hash: string;
  timestamp: number;
  note_root: string;
  nullifier_root: string;
  value_pools_root: string;
  turnstile_root: string;
  validator_set_root: string;
  note_tree_size: number;
  nullifier_tree_size: number;
  fee_step: number;
}

export interface ChainDomainContext extends PowDomain {
  networkId: number;
  circuitVersion: number;
}

export interface HeaderValidationParams {
  header: LightPowHeader;
  tip: ChainTipSnapshot;
  domain: ChainDomainContext;
  /** Ascending timestamps of recent blocks ending at the parent (≤61 entries). */
  recentTimestampsAsc: readonly bigint[];
  /** LWMA-1 expected compact target for `tip.height + 1`. */
  expectedTarget: bigint;
  nowSec: number;
}

/**
 * Validate a mined header against the current tip + expected LWMA target:
 * height/prev_hash linkage, domain binding (network/circuit version), state roots and
 * counters equal the tip, `target == expectedTarget`, and the timestamp rules.
 * Returns the `target256 = target << 192` decimal string expected by `ChainDO`.
 */
export function validateHeaderAgainstTip(p: HeaderValidationParams): {
  hash: string;
  target256: string;
  powHashHex: string;
} {
  const h = p.header;
  if (h.networkId !== p.domain.networkId) {
    throw new LecError(
      'E-1110',
      `POW_INVALID: header network_id ${h.networkId} != chain network_id ${p.domain.networkId}`,
    );
  }
  if (h.circuitVersion !== p.domain.circuitVersion) {
    throw new LecError(
      'E-1109',
      `CIRCUIT_VERSION_MISMATCH: header circuit_version ${h.circuitVersion} != active ${p.domain.circuitVersion}`,
    );
  }
  if (h.height !== BigInt(p.tip.height + 1)) {
    throw new LecError('E-1105', `BAD_PARENT: header height ${h.height.toString()} != tip+1 (${p.tip.height + 1})`);
  }
  if (toHex(h.prevHash) !== p.tip.hash.toLowerCase()) {
    throw new LecError('E-1105', 'BAD_PARENT: header prev_hash does not match tip hash');
  }
  const rootPairs: Array<[string, string, Uint8Array]> = [
    ['note_root', p.tip.note_root, h.noteRoot],
    ['nullifier_root', p.tip.nullifier_root, h.nullifierRoot],
    ['value_pools_root', p.tip.value_pools_root, h.valuePoolsRoot],
    ['turnstile_root', p.tip.turnstile_root, h.turnstileRoot],
    ['validator_set_root', p.tip.validator_set_root, h.validatorSetRoot],
  ];
  for (const [name, tipHex, hBytes] of rootPairs) {
    if (toHex(hBytes) !== tipHex.toLowerCase()) {
      throw new LecError('E-1105', `BAD_PARENT: header ${name} does not match the tip state`);
    }
  }
  if (h.noteTreeSize !== BigInt(p.tip.note_tree_size)) {
    throw new LecError('E-1105', 'BAD_PARENT: header note_tree_size does not match the tip state');
  }
  if (h.nullifierTreeSize !== BigInt(p.tip.nullifier_tree_size)) {
    throw new LecError('E-1105', 'BAD_PARENT: header nullifier_tree_size does not match the tip state');
  }
  if (h.feeStep !== BigInt(p.tip.fee_step)) {
    throw new LecError('E-1105', 'BAD_PARENT: header fee_step does not match the tip state');
  }
  if (h.target !== p.expectedTarget) {
    throw new LecError(
      'E-1110',
      `POW_INVALID: target ${h.target.toString()} != LWMA expected_target ${p.expectedTarget.toString()}`,
    );
  }
  const target256 = target256FromCompact(h.target);
  // Timestamp: > max(parent, MTP(11)) and <= now + 90 s.
  validateBlockTimestamp({
    timestamp: h.timestamp,
    parentTimestamp: BigInt(p.tip.timestamp),
    recentTimestampsAsc: p.recentTimestampsAsc,
    nowSec: p.nowSec,
  });
  const headerBytes = encodeLightPowHeader(h);
  const pow = verifyLightPow(h, headerBytes, p.domain);
  return { hash: pow.powHashHex, target256: target256.toString(), powHashHex: pow.powHashHex };
}

// ───────────────────────────── Solver (client-side only) ─────────────────────────────

export interface SolveResult {
  nonce: bigint;
  hash: Uint8Array;
  hashHex: string;
  iterations: number;
}

export interface SolveOptions {
  /** Starting nonce (default 0). */
  startNonce?: bigint;
  /** Max nonce attempts (default 2^64). */
  maxIterations?: bigint;
  /** Optional cooperative yield callback every `yieldEvery` attempts (browser/CLI). */
  yieldEvery?: number;
  onBatch?: () => Promise<void> | void;
}

/**
 * Solve the Light-PoW nonce for `header` (with `header.nonce` ignored/overwritten).
 * Pure client-side function — never called from the Worker. Throws `E-1110` when the
 * target is outside the allowed range.
 */
export async function solveLightPow(
  header: LightPowHeader,
  domain: PowDomain,
  opts: SolveOptions = {},
): Promise<SolveResult> {
  const target256 = target256FromCompact(header.target);
  const zeroHeader: LightPowHeader = { ...header, nonce: 0n };
  const headerBytes = encodeLightPowHeader(zeroHeader);
  const prefix = powPrefixHasher(headerBytes, domain);
  const start = opts.startNonce ?? 0n;
  const maxIter = opts.maxIterations ?? U64_MAX;
  const yieldEvery = opts.yieldEvery ?? 0;
  let nonce = start;
  let iterations = 0;
  while (iterations < maxIter) {
    const h = prefix.clone();
    h.update(u64ToLE(nonce));
    const hash = h.finalize(32);
    iterations++;
    if (bytesToBigIntBE(hash) < target256) {
      return { nonce, hash, hashHex: toHex(hash), iterations };
    }
    if (nonce === U64_MAX) break;
    nonce++;
    if (yieldEvery > 0 && iterations % yieldEvery === 0 && opts.onBatch) {
      await opts.onBatch();
    }
  }
  throw new LecError('E-1110', `POW_INVALID: no valid nonce found within ${maxIter.toString()} attempts`);
}

/** Convenience: compute `lwma1NextTarget` input window from `[{height, timestamp}]` rows. */
export function windowTimestamps(rows: ReadonlyArray<{ timestamp: number | string | bigint }>): bigint[] {
  return rows.map((r) => BigInt(r.timestamp));
}

// Keep `blake3` import referenced (re-export for callers that only import light-pow).
export { blake3 };
