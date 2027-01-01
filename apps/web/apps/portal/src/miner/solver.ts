/**
 * Phase 7 Wave 2 — `apps/portal/src/miner/solver.ts`
 *
 * Pure browser-side Light-PoW helpers used by the optional WebWorker miner
 * (blueprint §9):
 *  - canonical 316-byte header encoder (byte-for-byte identical to
 *    `apps/cloud/src/light-pow.ts#encodeLightPowHeader`);
 *  - `pow_prefix = "LEC_LPOW_V1" || genesis_hash(32) || chain_id || header[0..308]`
 *    hashed with **BLAKE3 only** (no SHA-256 PoW fallback, ever);
 *  - bounded batch solver + `LECBLK1` empty-block wire encoder and `LECBLK5` MASP v3
 *    block wire encoder (`pending.masp_hex` → LECBLK5, never silently dropped);
 *  - strict pre-hash validation of `GET /v1/work` bodies;
 *  - same-origin URL resolution (`/v1/work`, `/v1/block` only).
 */

import { Blake3Hasher } from '../../../../packages/core/src/blake3';

export const CLOUD_HEADER_BYTES = 316;
export const CLOUD_HEADER_PREFIX_BYTES = 308;
export const CLOUD_HEADER_VERSION = 1;
export const LIGHT_POW_DOMAIN = 'LEC_LPOW_V1';
export const MAX_TARGET_U64 = 1n << 52n;
export const MAX_FUTURE_DRIFT_SECONDS = 90;
export const BLOCK_MAGIC = 'LECBLK1';
export const BLOCK5_MAGIC = 'LECBLK5';
export const BLOCK_MAGIC_BYTES = 7;
export const BLOCK_MIN_BYTES = BLOCK_MAGIC_BYTES + CLOUD_HEADER_BYTES + 1 + 4;
export const WORK_HASHES_PER_BATCH = 64;
/** Phase 16D — MASP v3 block wire (`LECBLK5`) limits (mirror apps/cloud/src/shielded-v3.ts). */
export const MAX_MASP_PROOFS_PER_BLOCK = 2;
export const LECS3_BYTES = 420;
export const LECM3_BYTES = 388;
export const LECMA1_MIN_BYTES = 126;
export const LECMA1_MAX_BYTES = 4096;
export const MAX_BLOCK_BYTES = 65_536;

// ───────────────────────────── Byte helpers ─────────────────────────────

export function hexToBytes(hex: string): Uint8Array {
  if (typeof hex !== 'string' || hex.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(hex)) {
    throw new Error('invalid hex string');
  }
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return out;
}

export function bytesToHex(bytes: Uint8Array): string {
  let s = '';
  for (const b of bytes) s += b.toString(16).padStart(2, '0');
  return s;
}

export function utf8Bytes(text: string): Uint8Array {
  return new TextEncoder().encode(text);
}

export function bytesToBigIntBE(bytes: Uint8Array): bigint {
  let v = 0n;
  for (const b of bytes) v = (v << 8n) | BigInt(b);
  return v;
}

export function u64ToLE(v: bigint): Uint8Array {
  const out = new Uint8Array(8);
  const dv = new DataView(out.buffer);
  dv.setUint32(0, Number(v & 0xffff_ffffn), true);
  dv.setUint32(4, Number((v >> 32n) & 0xffff_ffffn), true);
  return out;
}

export function leBytesToBigInt(bytes: Uint8Array): bigint {
  let v = 0n;
  for (let i = bytes.length - 1; i >= 0; i--) v = (v << 8n) | BigInt(bytes[i]!);
  return v;
}

export function writeU64LE(buf: Uint8Array, off: number, v: bigint): void {
  const dv = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  dv.setUint32(off, Number(v & 0xffff_ffffn), true);
  dv.setUint32(off + 4, Number((v >> 32n) & 0xffff_ffffn), true);
}

export function concatBytes(...parts: Uint8Array[]): Uint8Array {
  let len = 0;
  for (const p of parts) len += p.length;
  const out = new Uint8Array(len);
  let off = 0;
  for (const p of parts) {
    out.set(p, off);
    off += p.length;
  }
  return out;
}

export async function sha256Bytes(data: Uint8Array): Promise<Uint8Array> {
  const digest = await crypto.subtle.digest('SHA-256', data as unknown as BufferSource);
  return new Uint8Array(digest);
}

/** Same-origin URL guard: resolves `path` against `origin` and refuses anything else. */
export function sameOriginUrl(path: string, origin: string): string {
  const base = new URL(origin);
  const url = new URL(path, base);
  if (url.origin !== base.origin) {
    throw new Error(`cross-origin request refused: ${url.origin} != ${base.origin}`);
  }
  return url.toString();
}

// ───────────────────────────── Work body ─────────────────────────────

export interface MinerWork {
  chain_id: string;
  network_id: number;
  genesis_hash: string;
  pvk_sha256: string;
  circuit_version: number;
  height: number;
  next_height: number;
  hash: string;
  prev_hash: string;
  timestamp: number;
  note_root: string;
  nullifier_root: string;
  value_pools_root: string;
  turnstile_root: string;
  validator_set_root: string;
  note_tree_size: number;
  nullifier_tree_size: number;
  fee_step: number;
  expected_target: string;
  /** Phase 16D — validated `pending.masp_hex` bytes (already lowercase hex, 1..2 items). */
  pendingMaspHex: string[];
}

export type MaspItemKind = 'LECS3' | 'LECM3' | 'LECMA1';

function readU32LE(bytes: Uint8Array, off: number): number {
  const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  return dv.getUint32(off, true);
}

/** Which MASP v3 wire magic an item carries (`LECS3` / `LECM3` / `LECMA1`), else null. */
export function maspItemKind(bytes: Uint8Array): MaspItemKind | null {
  if (bytes.length >= 5) {
    const magic5 = String.fromCharCode(bytes[0]!, bytes[1]!, bytes[2]!, bytes[3]!, bytes[4]!);
    if (magic5 === 'LECS3') return 'LECS3';
    if (magic5 === 'LECM3') return 'LECM3';
  }
  if (bytes.length >= 6) {
    const magic6 = String.fromCharCode(bytes[0]!, bytes[1]!, bytes[2]!, bytes[3]!, bytes[4]!, bytes[5]!);
    if (magic6 === 'LECMA1') return 'LECMA1';
  }
  return null;
}

/** Cheap canonical shape gate for one MASP v3 item: magic-specific length + u32 total_len trailer. */
export function maspItemShapeOk(bytes: Uint8Array, kind: MaspItemKind = maspItemKind(bytes) ?? 'LECMA1'): boolean {
  if (bytes.length < 4) return false;
  if (readU32LE(bytes, bytes.length - 4) !== bytes.length) return false;
  if (kind === 'LECS3') return bytes.length === LECS3_BYTES;
  if (kind === 'LECM3') return bytes.length === LECM3_BYTES;
  return bytes.length >= LECMA1_MIN_BYTES && bytes.length <= LECMA1_MAX_BYTES;
}

export interface ParseWorkOptions {
  expectedGenesis?: string;
  expectedPvk?: string;
  expectedChainId?: string;
  expectedCircuitVersion?: number;
  nowSec?: number;
}

const HEX64 = /^[0-9a-f]{64}$/;
const DECIMAL = /^\d{1,80}$/;

export type ParseWorkResult = { ok: true; work: MinerWork } | { ok: false; reason: string; pinMismatch?: boolean };

/** Strict pre-hash validation of a `GET /v1/work` body (mirrors cloud-miner). */
export function parseMinerWork(body: unknown, opts: ParseWorkOptions = {}): ParseWorkResult {
  if (body === null || typeof body !== 'object' || Array.isArray(body)) return { ok: false, reason: 'work_not_object' };
  const b = body as Record<string, unknown>;
  const hex = (v: unknown): v is string => typeof v === 'string' && HEX64.test(v.toLowerCase());
  const int = (v: unknown): v is number => typeof v === 'number' && Number.isSafeInteger(v) && v >= 0;
  if (typeof b.chain_id !== 'string' || b.chain_id.length === 0) return { ok: false, reason: 'bad_chain_id' };
  if (opts.expectedChainId && b.chain_id !== opts.expectedChainId) {
    return { ok: false, reason: 'chain_mismatch', pinMismatch: true };
  }
  if (!hex(b.genesis_hash)) return { ok: false, reason: 'bad_genesis_hash' };
  if (opts.expectedGenesis && b.genesis_hash.toLowerCase() !== opts.expectedGenesis.toLowerCase()) {
    return { ok: false, reason: 'genesis_mismatch', pinMismatch: true };
  }
  if (!hex(b.pvk_sha256)) return { ok: false, reason: 'bad_pvk_sha256' };
  if (opts.expectedPvk && b.pvk_sha256.toLowerCase() !== opts.expectedPvk.toLowerCase()) {
    return { ok: false, reason: 'pvk_mismatch', pinMismatch: true };
  }
  if (!int(b.circuit_version) || b.circuit_version < 1) return { ok: false, reason: 'bad_circuit_version' };
  if (opts.expectedCircuitVersion !== undefined && b.circuit_version !== opts.expectedCircuitVersion) {
    return { ok: false, reason: 'circuit_version_mismatch', pinMismatch: true };
  }
  if (!int(b.height) || !int(b.next_height) || b.next_height !== (b.height as number) + 1) {
    return { ok: false, reason: 'bad_height' };
  }
  if (!hex(b.hash) || !hex(b.prev_hash)) return { ok: false, reason: 'bad_hash' };
  if (!int(b.timestamp)) return { ok: false, reason: 'bad_timestamp' };
  if (opts.nowSec !== undefined && (b.timestamp as number) > opts.nowSec + MAX_FUTURE_DRIFT_SECONDS) {
    return { ok: false, reason: 'timestamp_too_far_future' };
  }
  for (const root of ['note_root', 'nullifier_root', 'value_pools_root', 'turnstile_root', 'validator_set_root']) {
    if (!hex(b[root])) return { ok: false, reason: `bad_${root}` };
  }
  for (const sz of ['note_tree_size', 'nullifier_tree_size', 'fee_step']) {
    if (!int(b[sz])) return { ok: false, reason: `bad_${sz}` };
  }
  if (typeof b.expected_target !== 'string' || !DECIMAL.test(b.expected_target)) {
    return { ok: false, reason: 'bad_expected_target' };
  }
  let target: bigint;
  try {
    target = BigInt(b.expected_target);
  } catch {
    return { ok: false, reason: 'bad_expected_target' };
  }
  if (target <= 0n || target > MAX_TARGET_U64) return { ok: false, reason: 'expected_target_out_of_range' };
  // Phase 16D — `pending.masp_hex` (LECBLK5): validate strictly and fail closed on any
  // malformed entry instead of silently dropping a pending MASP v3 item.
  let pendingMaspHex: string[] = [];
  if (b.pending !== undefined) {
    if (b.pending === null || typeof b.pending !== 'object' || Array.isArray(b.pending)) {
      return { ok: false, reason: 'bad_pending' };
    }
    const arr = (b.pending as Record<string, unknown>).masp_hex;
    if (arr !== undefined) {
      if (!Array.isArray(arr)) return { ok: false, reason: 'bad_pending_masp_hex' };
      if (arr.length > MAX_MASP_PROOFS_PER_BLOCK) return { ok: false, reason: 'too_many_pending_masp_items' };
      const out: string[] = [];
      for (const item of arr) {
        if (typeof item !== 'string' || item.length < 2 || item.length % 2 !== 0 || !/^[0-9a-fA-F]+$/.test(item)) {
          return { ok: false, reason: 'bad_pending_masp_hex' };
        }
        if (item.length / 2 > LECMA1_MAX_BYTES) return { ok: false, reason: 'bad_pending_masp_item_too_large' };
        const bytes = hexToBytes(item);
        const kind = maspItemKind(bytes);
        if (kind === null) return { ok: false, reason: 'bad_pending_masp_magic' };
        if (!maspItemShapeOk(bytes, kind)) return { ok: false, reason: 'bad_pending_masp_shape' };
        out.push(bytesToHex(bytes));
      }
      pendingMaspHex = out;
    }
  }
  return {
    ok: true,
    work: {
      chain_id: b.chain_id,
      network_id: typeof b.network_id === 'number' && Number.isSafeInteger(b.network_id) ? b.network_id : 1,
      genesis_hash: (b.genesis_hash as string).toLowerCase(),
      pvk_sha256: (b.pvk_sha256 as string).toLowerCase(),
      circuit_version: b.circuit_version as number,
      height: b.height as number,
      next_height: b.next_height as number,
      hash: (b.hash as string).toLowerCase(),
      prev_hash: (b.prev_hash as string).toLowerCase(),
      timestamp: b.timestamp as number,
      note_root: (b.note_root as string).toLowerCase(),
      nullifier_root: (b.nullifier_root as string).toLowerCase(),
      value_pools_root: (b.value_pools_root as string).toLowerCase(),
      turnstile_root: (b.turnstile_root as string).toLowerCase(),
      validator_set_root: (b.validator_set_root as string).toLowerCase(),
      note_tree_size: b.note_tree_size as number,
      nullifier_tree_size: b.nullifier_tree_size as number,
      fee_step: b.fee_step as number,
      expected_target: b.expected_target,
      pendingMaspHex,
    },
  };
}

// ───────────────────────────── Canonical header ─────────────────────────────

export interface HeaderInputs {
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
  target: bigint;
  nonce?: bigint;
}

function assert32(b: Uint8Array, name: string): void {
  if (!(b instanceof Uint8Array) || b.length !== 32) throw new Error(`${name} must be 32 bytes`);
}

/** Encode the canonical 316-byte header (little-endian integers, exact field order). */
export function encodeHeader(h: HeaderInputs): Uint8Array {
  const nonce = h.nonce ?? 0n;
  assert32(h.prevHash, 'prevHash');
  assert32(h.noteRoot, 'noteRoot');
  assert32(h.nullifierRoot, 'nullifierRoot');
  assert32(h.valuePoolsRoot, 'valuePoolsRoot');
  assert32(h.turnstileRoot, 'turnstileRoot');
  assert32(h.validatorSetRoot, 'validatorSetRoot');
  assert32(h.minerPk, 'minerPk');
  assert32(h.payoutAddrHash, 'payoutAddrHash');
  const out = new Uint8Array(CLOUD_HEADER_BYTES);
  const dv = new DataView(out.buffer);
  out[0] = CLOUD_HEADER_VERSION;
  out[1] = h.networkId & 0xff;
  writeU64LE(out, 2, h.height);
  out.set(h.prevHash, 10);
  writeU64LE(out, 42, h.timestamp);
  out.set(h.noteRoot, 50);
  out.set(h.nullifierRoot, 82);
  out.set(h.valuePoolsRoot, 114);
  out.set(h.turnstileRoot, 146);
  out.set(h.validatorSetRoot, 178);
  writeU64LE(out, 210, h.noteTreeSize);
  writeU64LE(out, 218, h.nullifierTreeSize);
  writeU64LE(out, 226, h.feeStep);
  dv.setUint16(234, h.circuitVersion, true);
  out.set(h.minerPk, 236);
  out.set(h.payoutAddrHash, 268);
  writeU64LE(out, 300, h.target);
  writeU64LE(out, 308, nonce);
  return out;
}

/** Return a copy of a 316-byte header with the trailing nonce replaced. */
export function setHeaderNonce(headerBytes: Uint8Array, nonce: bigint): Uint8Array {
  const out = new Uint8Array(headerBytes);
  writeU64LE(out, CLOUD_HEADER_PREFIX_BYTES, nonce);
  return out;
}

/** `"LEC_LPOW_V1" || genesis_hash(32) || chain_id || header[0..308]`. */
export function buildPowPrefix(genesisHashHex: string, chainId: string, headerBytes: Uint8Array): Uint8Array {
  const genesis = hexToBytes(genesisHashHex);
  if (genesis.length !== 32) throw new Error('genesis hash must be 32 bytes');
  if (headerBytes.length !== CLOUD_HEADER_BYTES) throw new Error('header must be 316 bytes');
  return concatBytes(
    utf8Bytes(LIGHT_POW_DOMAIN),
    genesis,
    utf8Bytes(chainId),
    headerBytes.subarray(0, CLOUD_HEADER_PREFIX_BYTES),
  );
}

export function target256FromU64(target: bigint): bigint {
  if (target <= 0n || target > MAX_TARGET_U64) throw new Error('target outside [1, 2^52]');
  return target << 192n;
}

export interface MinerHeaderResult {
  headerBytes: Uint8Array;
  target: bigint;
  target256: bigint;
}

export interface BuildHeaderOptions {
  nowSec: number;
  minerPk: Uint8Array;
  payoutAddrHash: Uint8Array;
}

/** Build the canonical 316-byte candidate header (nonce = 0) from a validated work body. */
export function buildMinerHeader(work: MinerWork, opts: BuildHeaderOptions): MinerHeaderResult {
  const timestamp = BigInt(Math.max(opts.nowSec, work.timestamp + 1));
  if (timestamp > BigInt(opts.nowSec) + BigInt(MAX_FUTURE_DRIFT_SECONDS)) {
    throw new Error('CLOCK_SKEW: parent timestamp is ahead of the local clock');
  }
  const target = BigInt(work.expected_target);
  const target256 = target256FromU64(target);
  const headerBytes = encodeHeader({
    networkId: work.network_id,
    height: BigInt(work.next_height),
    prevHash: hexToBytes(work.hash),
    timestamp,
    noteRoot: hexToBytes(work.note_root),
    nullifierRoot: hexToBytes(work.nullifier_root),
    valuePoolsRoot: hexToBytes(work.value_pools_root),
    turnstileRoot: hexToBytes(work.turnstile_root),
    validatorSetRoot: hexToBytes(work.validator_set_root),
    noteTreeSize: BigInt(work.note_tree_size),
    nullifierTreeSize: BigInt(work.nullifier_tree_size),
    feeStep: BigInt(work.fee_step),
    circuitVersion: work.circuit_version,
    minerPk: opts.minerPk,
    payoutAddrHash: opts.payoutAddrHash,
    target,
    nonce: 0n,
  });
  return { headerBytes, target, target256 };
}

// ───────────────────────────── Bounded batch solver ─────────────────────────────

export interface BatchFound {
  nonce: bigint;
  hash: Uint8Array;
}

export interface BatchResult {
  hashes: number;
  found: BatchFound | null;
}

/**
 * Scan `count` nonces starting at `nonceStart` against `target256`.
 * `baseHasher` must already be updated with the fixed PoW prefix.
 */
export function solveBatch(
  baseHasher: Blake3Hasher,
  nonceStart: bigint,
  count: number,
  target256: bigint,
): BatchResult {
  for (let i = 0; i < count; i++) {
    const nonce = (nonceStart + BigInt(i)) & 0xffff_ffff_ffff_ffffn;
    const hash = baseHasher.clone().update(u64ToLE(nonce)).finalize(32);
    if (bytesToBigIntBE(hash) < target256) {
      return { hashes: i + 1, found: { nonce, hash } };
    }
  }
  return { hashes: count, found: null };
}

export function hashForNonce(prefixBytes: Uint8Array, nonce: bigint): Uint8Array {
  const h = new Blake3Hasher().update(prefixBytes);
  h.update(u64ToLE(nonce));
  return h.finalize(32);
}

// ───────────────────────────── Block wire ─────────────────────────────

/** Encode an empty-block `LECBLK1` wire: magic(7) | header(316) | count(1)=0 | total_len(u32 LE). */
export function encodeEmptyBlockWire(headerBytes: Uint8Array): Uint8Array {
  if (headerBytes.length !== CLOUD_HEADER_BYTES) throw new Error('header must be 316 bytes');
  const total = BLOCK_MIN_BYTES;
  const out = new Uint8Array(total);
  for (let i = 0; i < BLOCK_MAGIC_BYTES; i++) out[i] = BLOCK_MAGIC.charCodeAt(i);
  out.set(headerBytes, BLOCK_MAGIC_BYTES);
  out[BLOCK_MAGIC_BYTES + CLOUD_HEADER_BYTES] = 0; // bundle_count = 0
  const dv = new DataView(out.buffer);
  dv.setUint32(total - 4, total, true);
  return out;
}

/**
 * Encode a `LECBLK5` wire carrying 1..2 validated MASP v3 items (mirrors apps/cloud
 * `encodeBlockWire(header, [], [], [], [], maspItems)`):
 * magic(7) `LECBLK5` | header(316) | masp_count(1)=1..2 | (u32le len | item)* | total_len(u32le LE).
 */
export function encodeMaspBlockWire(headerBytes: Uint8Array, maspItems: readonly Uint8Array[]): Uint8Array {
  if (headerBytes.length !== CLOUD_HEADER_BYTES) throw new Error('header must be 316 bytes');
  if (maspItems.length === 0) throw new Error('LECBLK5 requires 1..2 MASP items (encode empty blocks as LECBLK1)');
  if (maspItems.length > MAX_MASP_PROOFS_PER_BLOCK) {
    throw new Error(`LECBLK5 carries at most ${MAX_MASP_PROOFS_PER_BLOCK} MASP items`);
  }
  let total = BLOCK_MAGIC_BYTES + CLOUD_HEADER_BYTES + 1 + 4;
  for (const item of maspItems) {
    if (!(item instanceof Uint8Array)) throw new Error('MASP item must be bytes');
    const kind = maspItemKind(item);
    if (kind === null) throw new Error('MASP item has an unknown magic');
    if (!maspItemShapeOk(item, kind)) throw new Error('MASP item has an invalid length/trailer');
    total += 4 + item.length;
  }
  if (total > MAX_BLOCK_BYTES) throw new Error(`block is ${total} B > ${MAX_BLOCK_BYTES} B`);
  const out = new Uint8Array(total);
  for (let i = 0; i < BLOCK_MAGIC_BYTES; i++) out[i] = BLOCK5_MAGIC.charCodeAt(i);
  out.set(headerBytes, BLOCK_MAGIC_BYTES);
  let off = BLOCK_MAGIC_BYTES + CLOUD_HEADER_BYTES;
  out[off++] = maspItems.length;
  const dv = new DataView(out.buffer);
  for (const item of maspItems) {
    dv.setUint32(off, item.length, true);
    off += 4;
    out.set(item, off);
    off += item.length;
  }
  dv.setUint32(off, total, true);
  return out;
}

/** Parse a `LECBLK1` header back out (for tests / debugging). */
export function parseBlockHeaderBytes(wire: Uint8Array): Uint8Array {
  if (wire.length < BLOCK_MIN_BYTES) throw new Error('block wire truncated');
  for (let i = 0; i < BLOCK_MAGIC_BYTES; i++) {
    if (wire[i] !== BLOCK_MAGIC.charCodeAt(i)) throw new Error('bad block magic');
  }
  return wire.slice(BLOCK_MAGIC_BYTES, BLOCK_MAGIC_BYTES + CLOUD_HEADER_BYTES);
}

/** Derive `minerPk` / `payoutAddrHash` from an address string (same tags as byoc-miner). */
export async function deriveMinerKeys(address: string): Promise<{ minerPk: Uint8Array; payoutAddrHash: Uint8Array }> {
  return {
    minerPk: await sha256Bytes(utf8Bytes(`LEC_BYOC_MINER_PK:${address}`)),
    payoutAddrHash: await sha256Bytes(utf8Bytes(`LEC_BYOC_PAYOUT:${address}`)),
  };
}

/** Random `X-LEC-Miner-Id` (16 bytes → 32 hex chars). */
export function randomMinerId(randomBytes?: (n: number) => Uint8Array): string {
  const bytes = randomBytes ? randomBytes(16) : crypto.getRandomValues(new Uint8Array(16));
  return bytesToHex(bytes);
}

export function randomNonceBase(randomBytes?: (n: number) => Uint8Array): bigint {
  const bytes = randomBytes ? randomBytes(8) : crypto.getRandomValues(new Uint8Array(8));
  return leBytesToBigInt(bytes);
}
