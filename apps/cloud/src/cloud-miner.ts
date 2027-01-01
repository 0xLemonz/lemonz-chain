/**
 * Phase 7 Wave 2 — `src/cloud-miner.ts`
 *
 * Pure BLAKE3 (`LEC_LPOW_V1`, **no SHA-256 fallback ever**) bounded Light-PoW
 * loop for the Cloud Miner Worker (blueprint §5.1–§5.3, §6.2, §10.1).
 *
 * Per tick (cron `* * * * *` = 1,440/day, or Alarm-Boost 30 s = 2,880/day):
 *  1. `selectWorkNode` picks a verified, healthy, weighted-random peer (≤3 probes);
 *  2. `GET /v1/work` body is re-validated pre-hash;
 *  3. `nonceBase = le64(BLAKE3("LEC_MINER_NONCE_V1" ‖ MINER_SECRET_SEED(32) ‖
 *      height_le64 ‖ prev_hash(32) ‖ tick_id_le64)[0..8])` (random 8 B without seed);
 *  4. `solveBounded`: at most `HASHES_PER_INVOCATION = 96` hashes, cut off at
 *     `CPU_GUARD_MS = 6` measured from `solveStartMs` — the instant solving
 *     begins, right after `/v1/work` is fetched & validated — checked every 16
 *     hashes (network I/O never burns the 6 ms CPU solve budget);
 *  5. if `pow_hash < target << 192` → `POST /v1/block` (`LECBLK1..5`, ≤64 KiB) with
 *     `AbortSignal.timeout(3000)`, `redirect: 'error'`, `credentials: 'omit'`;
 *  6. failover (max 3 nodes per tick) on 503/429/timeout/limit/shed; 409 E-1105
 *     (stale parent) ends the tick without failover. Zero retry on the same node.
 */

import { blake3, Blake3Hasher } from './blake3';
import { fromHex, isHexOfLength, sha256, toHex, utf8Encode } from './crypto';
import {
  CLOUD_HEADER_VERSION,
  MAX_FUTURE_DRIFT_SECONDS,
  MAX_TARGET_U64,
  bytesToBigIntBE,
  encodeBlockWire,
  encodeLightPowHeader,
  powPrefixHasher,
  u64ToLE,
  type LightPowHeader,
  type PowDomain,
} from './light-pow';
import {
  MAX_PROBES,
  MAX_WORK_RESPONSE_BYTES,
  CPU_GUARD_MS,
  HASHES_PER_INVOCATION,
  LECT1_MAX_TX_BYTES,
  MINER_NONCE_DOMAIN,
  PEER_CARD_MAX_FUTURE_SKEW_SECONDS,
  PROBE_TIMEOUT_MS,
  PUBLIC_BLOCK_MAX_TXS,
  type LoadState,
} from './types';
import {
  SHIELDED_MAX_ACTION_WEIGHT,
  SHIELDED_MAX_BUNDLE_BYTES,
  SHIELDED_MAX_BUNDLES_PER_BLOCK,
  hasShieldedMagic,
  parseShieldedBundle,
} from './shielded-v1';
import {
  SHIELDED_MAX_MINTS_PER_BLOCK,
  SHIELDED_MAX_MINTS_WIRE,
  SHIELDED_MINT_RECORD_BYTES,
  parseShieldedMintRecord,
} from './shielded-mint';
import {
  LECMA1_MAX_BYTES,
  MAX_MASP_PROOFS_PER_BLOCK,
  hasLecma1Magic,
  hasLecm3Magic,
  hasLecs3Magic,
  parseLecma1,
  parseLecm3,
  parseLecs3,
} from './shielded-v3';
import {
  assertAllowedRegistryUrl,
  selectWorkNode,
  shouldFailover,
  type NodeHealth,
  type ProbeResult,
  type SelectorPins,
} from './peer-selector';
import { validatePeerCard, type PeerCard } from './peer-card';

// ───────────────────────────── Errors ─────────────────────────────

export class MinerError extends Error {
  constructor(
    readonly code: string,
    message: string,
  ) {
    super(`${code}: ${message}`);
    this.name = 'MinerError';
  }
}

// ───────────────────────────── Work body ─────────────────────────────

export interface WorkInfo {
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
  tip_target?: string;
  /** Phase 8 Wave 2A: decoded pending LECT1 txs to pack into a LECBLK2 block. */
  pendingPublic?: Uint8Array[];
  /** Phase 8B Wave 3: validated pending LECS1 shielded bundles (≤ 2, weight ≤ 8) to pack into a LECBLK3 block. */
  pendingShielded?: Uint8Array[];
  /** Phase 8B Wave 7C-3: validated `LECSM1` shielded-mint records to pack into a `LECBLK4` block. */
  pendingShieldedMints?: Uint8Array[];
  /** Phase 14C: validated MASP v3 items (`LECS3` / `LECM3` / `LECMA1`, ≤ 2) to pack into a `LECBLK5` block. */
  pendingMasp?: Uint8Array[];
}

const HEX64 = /^[0-9a-f]{64}$/;
const DECIMAL = /^\d{1,80}$/;

function hexField(b: Record<string, unknown>, name: string): string {
  const v = b[name];
  if (typeof v !== 'string' || !HEX64.test(v.toLowerCase())) {
    throw new MinerError('BAD_WORK', `${name} must be 64-char hex`);
  }
  return v.toLowerCase();
}

function intField(b: Record<string, unknown>, name: string, min = 0): number {
  const v = b[name];
  if (typeof v !== 'number' || !Number.isSafeInteger(v) || v < min) {
    throw new MinerError('BAD_WORK', `${name} must be a non-negative safe integer`);
  }
  return v;
}

/**
 * Parse and fully validate a `GET /v1/work` body before any hash is computed
 * (blueprint §5.2 #594): `expected_target != 0 && ≤ 2^52`, `next_height == height+1`,
 * `hash`/`prev_hash` 64-hex, roots/tree sizes/fee present, timestamp plausible.
 * `network_id` is never defaulted silently: the body must carry a valid u8, or it
 * must be omitted only when the pinned `pins.networkId` is supplied (and then used).
 */
export function parseWorkBody(
  body: unknown,
  nowSec?: number,
  pins?: Pick<SelectorPins, 'networkId'>,
): WorkInfo {
  if (body === null || typeof body !== 'object' || Array.isArray(body)) {
    throw new MinerError('BAD_WORK', 'work body must be a JSON object');
  }
  const b = body as Record<string, unknown>;
  const chain_id = typeof b.chain_id === 'string' && b.chain_id.length > 0 ? b.chain_id : null;
  if (!chain_id) throw new MinerError('BAD_WORK', 'chain_id missing');
  const pinnedNetworkId = pins?.networkId;
  let network_id: number;
  if (b.network_id !== undefined) {
    if (
      typeof b.network_id !== 'number' ||
      !Number.isSafeInteger(b.network_id) ||
      b.network_id < 0 ||
      b.network_id > 255
    ) {
      throw new MinerError('BAD_WORK', 'network_id must be a u8 safe integer (0..255)');
    }
    if (pinnedNetworkId !== undefined && b.network_id !== pinnedNetworkId) {
      throw new MinerError('BAD_WORK', `network_id ${b.network_id} does not match pinned network ${pinnedNetworkId}`);
    }
    network_id = b.network_id;
  } else if (
    pinnedNetworkId !== undefined &&
    Number.isSafeInteger(pinnedNetworkId) &&
    pinnedNetworkId >= 0 &&
    pinnedNetworkId <= 255
  ) {
    network_id = pinnedNetworkId;
  } else {
    throw new MinerError('BAD_WORK', 'network_id missing');
  }
  const genesis_hash = hexField(b, 'genesis_hash');
  const pvk_sha256 = hexField(b, 'pvk_sha256');
  const circuit_version = intField(b, 'circuit_version', 1);
  const height = intField(b, 'height', 0);
  const next_height = intField(b, 'next_height', 1);
  if (next_height !== height + 1) throw new MinerError('BAD_WORK', `next_height ${next_height} != height+1 (${height + 1})`);
  const hash = hexField(b, 'hash');
  const prev_hash = hexField(b, 'prev_hash');
  const timestamp = intField(b, 'timestamp', 0);
  if (nowSec !== undefined && timestamp > nowSec + MAX_FUTURE_DRIFT_SECONDS) {
    throw new MinerError('BAD_WORK', `timestamp ${timestamp} is too far in the future (now ${nowSec})`);
  }
  const note_root = hexField(b, 'note_root');
  const nullifier_root = hexField(b, 'nullifier_root');
  const value_pools_root = hexField(b, 'value_pools_root');
  const turnstile_root = hexField(b, 'turnstile_root');
  const validator_set_root = hexField(b, 'validator_set_root');
  const note_tree_size = intField(b, 'note_tree_size', 0);
  const nullifier_tree_size = intField(b, 'nullifier_tree_size', 0);
  const fee_step = intField(b, 'fee_step', 0);
  if (typeof b.expected_target !== 'string' || !DECIMAL.test(b.expected_target)) {
    throw new MinerError('BAD_WORK', 'expected_target must be a decimal string');
  }
  let target: bigint;
  try {
    target = BigInt(b.expected_target);
  } catch {
    throw new MinerError('BAD_WORK', 'expected_target is not an integer');
  }
  if (target <= 0n || target > MAX_TARGET_U64) {
    throw new MinerError('BAD_WORK', `expected_target ${target.toString()} outside [1, 2^52]`);
  }
  const tip_target =
    typeof b.tip_target === 'string' && DECIMAL.test(b.tip_target) ? b.tip_target : undefined;
  // Phase 8 Wave 2A: optional `pending.public_hex` (sanitized, ≤ 8 txs, ≤ 8192 B each).
  let pendingPublic: Uint8Array[] | undefined;
  const pend = b.pending;
  if (pend !== null && typeof pend === 'object' && !Array.isArray(pend)) {
    const arr = (pend as Record<string, unknown>).public_hex;
    if (Array.isArray(arr)) {
      const out: Uint8Array[] = [];
      for (const item of arr.slice(0, PUBLIC_BLOCK_MAX_TXS)) {
        if (typeof item !== 'string' || item.length < 2 || item.length % 2 !== 0 || !/^[0-9a-fA-F]+$/.test(item)) continue;
        if (item.length / 2 > LECT1_MAX_TX_BYTES) continue;
        try {
          out.push(fromHex(item));
        } catch {
          /* skip malformed hex entry */
        }
      }
      if (out.length > 0) pendingPublic = out;
    }
  }
  // Phase 8B Wave 3: optional `pending.shielded_hex` — verified LECS1 shielded
  // bundles. Cheap shape gate: valid hex, ≤ SHIELDED_MAX_BUNDLE_BYTES, LECS1 magic,
  // strict parse, ≤ 2 bundles and total action weight ≤ 8 (first-fit, in order).
  let pendingShielded: Uint8Array[] | undefined;
  if (pend !== null && typeof pend === 'object' && !Array.isArray(pend)) {
    const arr = (pend as Record<string, unknown>).shielded_hex;
    if (Array.isArray(arr)) {
      const out: Uint8Array[] = [];
      let weight = 0;
      for (const item of arr.slice(0, 16)) {
        if (out.length >= SHIELDED_MAX_BUNDLES_PER_BLOCK) break;
        if (typeof item !== 'string' || item.length < 2 || item.length % 2 !== 0 || !/^[0-9a-fA-F]+$/.test(item)) continue;
        if (item.length / 2 > SHIELDED_MAX_BUNDLE_BYTES) continue;
        let bytes: Uint8Array;
        try {
          bytes = fromHex(item);
        } catch {
          continue;
        }
        if (!hasShieldedMagic(bytes)) continue;
        let actionWeight: number;
        try {
          actionWeight = parseShieldedBundle(bytes).actionWeight;
        } catch {
          continue;
        }
        if (weight + actionWeight > SHIELDED_MAX_ACTION_WEIGHT) continue;
        weight += actionWeight;
        out.push(bytes);
      }
      if (out.length > 0) pendingShielded = out;
    }
  }
  // Phase 8B Wave 7C-3: optional `pending.shielded_mints_hex` — signed `LECSM1`
  // shielded-faucet mint records (144 B each). Cheap canonical shape gate: valid
  // hex, `parseShieldedMintRecord` (canonical non-zero cm, fixed drip, nonce > 0),
  // ≤ SHIELDED_MAX_MINTS_PER_BLOCK (4) records. The Ed25519 signature is verified
  // again by `/v1/block` admission.
  let pendingShieldedMints: Uint8Array[] | undefined;
  if (pend !== null && typeof pend === 'object' && !Array.isArray(pend)) {
    const arr = (pend as Record<string, unknown>).shielded_mints_hex;
    if (Array.isArray(arr)) {
      const out: Uint8Array[] = [];
      for (const item of arr.slice(0, SHIELDED_MAX_MINTS_WIRE)) {
        if (out.length >= SHIELDED_MAX_MINTS_PER_BLOCK) break;
        if (typeof item !== 'string' || item.length !== SHIELDED_MINT_RECORD_BYTES * 2 || !/^[0-9a-fA-F]+$/.test(item)) continue;
        let bytes: Uint8Array;
        try {
          bytes = fromHex(item);
          parseShieldedMintRecord(bytes);
        } catch {
          continue;
        }
        out.push(bytes);
      }
      if (out.length > 0) pendingShieldedMints = out;
    }
  }
  // Phase 14C — optional `pending.masp_hex` — verified MASP v3 items (`LECS3` 420 B /
  // `LECM3` 388 B / `LECMA1` ≤ 4,096 B) to pack into a `LECBLK5` block. Cheap canonical
  // shape gate: valid hex, ≤ LECMA1_MAX_BYTES, exact magic + strict parse, at most
  // MAX_MASP_PROOFS_PER_BLOCK (2) items. The edge gate-v3 wasm re-verifies every proof
  // at `POST /v1/block` admission.
  let pendingMasp: Uint8Array[] | undefined;
  if (pend !== null && typeof pend === 'object' && !Array.isArray(pend)) {
    const arr = (pend as Record<string, unknown>).masp_hex;
    if (Array.isArray(arr)) {
      const out: Uint8Array[] = [];
      for (const item of arr.slice(0, 16)) {
        if (out.length >= MAX_MASP_PROOFS_PER_BLOCK) break;
        if (typeof item !== 'string' || item.length < 2 || item.length % 2 !== 0 || !/^[0-9a-fA-F]+$/.test(item)) continue;
        if (item.length / 2 > LECMA1_MAX_BYTES) continue;
        let bytes: Uint8Array;
        try {
          bytes = fromHex(item);
        } catch {
          continue;
        }
        try {
          if (hasLecs3Magic(bytes)) parseLecs3(bytes);
          else if (hasLecm3Magic(bytes)) parseLecm3(bytes);
          else if (hasLecma1Magic(bytes)) parseLecma1(bytes);
          else continue;
        } catch {
          continue;
        }
        out.push(bytes);
      }
      if (out.length > 0) pendingMasp = out;
    }
  }
  return {
    chain_id,
    network_id,
    genesis_hash,
    pvk_sha256,
    circuit_version,
    height,
    next_height,
    hash,
    prev_hash,
    timestamp,
    note_root,
    nullifier_root,
    value_pools_root,
    turnstile_root,
    validator_set_root,
    note_tree_size,
    nullifier_tree_size,
    fee_step,
    expected_target: b.expected_target,
    ...(tip_target !== undefined ? { tip_target } : {}),
    ...(pendingPublic ? { pendingPublic } : {}),
    ...(pendingShielded ? { pendingShielded } : {}),
    ...(pendingShieldedMints ? { pendingShieldedMints } : {}),
    ...(pendingMasp ? { pendingMasp } : {}),
  };
}

// ───────────────────────────── Nonce derivation ─────────────────────────────

function concatBytes(...parts: Uint8Array[]): Uint8Array {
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

function leBytesToBigInt(bytes: Uint8Array): bigint {
  let v = 0n;
  for (let i = bytes.length - 1; i >= 0; i--) v = (v << 8n) | BigInt(bytes[i]!);
  return v;
}

/**
 * `nonceBase = le64(BLAKE3_256("LEC_MINER_NONCE_V1" ‖ MINER_SECRET_SEED(32B) ‖
 *                              height_le64 ‖ prev_hash(32B) ‖ tick_id_le64)[0..8])`.
 * Without a seed the fallback is 8 random bytes (`crypto.getRandomValues`, or the
 * injected `rng` in tests). Two cloud miners with different seeds never scan the
 * same 96-nonce window for the same tick.
 */
export function deriveNonceBase(
  seed: Uint8Array | null | undefined,
  height: number | bigint,
  prevHashHex: string,
  tickId: number | bigint,
  rng?: (n: number) => Uint8Array,
): bigint {
  if (seed && seed.length > 0) {
    if (seed.length !== 32) throw new MinerError('BAD_SEED', 'MINER_SECRET_SEED must be 32 bytes');
    if (!isHexOfLength(prevHashHex, 32)) throw new MinerError('BAD_SEED', 'prev_hash must be 32-byte hex');
    const input = concatBytes(
      utf8Encode(MINER_NONCE_DOMAIN),
      seed,
      u64ToLE(BigInt(height)),
      fromHex(prevHashHex),
      u64ToLE(BigInt(tickId)),
    );
    const digest = blake3(input);
    return leBytesToBigInt(digest.subarray(0, 8));
  }
  const bytes = rng ? rng(8) : crypto.getRandomValues(new Uint8Array(8));
  if (!bytes || bytes.length !== 8) throw new MinerError('BAD_SEED', 'rng(8) must return 8 bytes');
  return leBytesToBigInt(bytes);
}

/** Deterministic tick id: `floor(nowSec / periodSeconds)` (default 60 s). */
export function tickIdFor(nowSec: number, periodSeconds = 60): number {
  return Math.floor(nowSec / periodSeconds);
}

// ───────────────────────────── Header builder ─────────────────────────────

export interface BuildHeaderOptions {
  address: string;
  nowSec: number;
  /**
   * One-tap deploys never upload the raw `zu…` payout address (S-09): they upload the
   * two 32-byte SHA-256 identities instead (`MINER_PK` / `PAYOUT_ADDR_HASH`). When both
   * are supplied they are used verbatim for the header's `minerPk` / `payoutAddrHash`.
   */
  minerPkHex?: string;
  payoutAddrHashHex?: string;
}

function headerIdentityHex(
  override: string | undefined,
  domain: string,
  address: string,
  label: string,
): Uint8Array {
  if (override === undefined) return sha256(utf8Encode(`${domain}:${address}`));
  const hex = override.trim().toLowerCase();
  if (!isHexOfLength(hex, 32)) throw new MinerError('BAD_PAYOUT', `${label} must be a 32-byte hex digest`);
  return fromHex(hex);
}

/** Build the canonical 316-byte header candidate from a validated work body. */
export function buildCandidateHeader(work: WorkInfo, opts: BuildHeaderOptions): LightPowHeader {
  const timestamp = BigInt(Math.max(opts.nowSec, work.timestamp + 1));
  if (timestamp > BigInt(opts.nowSec) + BigInt(MAX_FUTURE_DRIFT_SECONDS)) {
    throw new MinerError('CLOCK_SKEW', `parent timestamp ${work.timestamp} is ahead of local clock ${opts.nowSec}`);
  }
  return {
    version: CLOUD_HEADER_VERSION,
    networkId: work.network_id,
    height: BigInt(work.next_height),
    prevHash: fromHex(work.hash),
    timestamp,
    noteRoot: fromHex(work.note_root),
    nullifierRoot: fromHex(work.nullifier_root),
    valuePoolsRoot: fromHex(work.value_pools_root),
    turnstileRoot: fromHex(work.turnstile_root),
    validatorSetRoot: fromHex(work.validator_set_root),
    noteTreeSize: BigInt(work.note_tree_size),
    nullifierTreeSize: BigInt(work.nullifier_tree_size),
    feeStep: BigInt(work.fee_step),
    circuitVersion: work.circuit_version,
    minerPk: headerIdentityHex(opts.minerPkHex, 'LEC_BYOC_MINER_PK', opts.address, 'MINER_PK'),
    payoutAddrHash: headerIdentityHex(opts.payoutAddrHashHex, 'LEC_BYOC_PAYOUT', opts.address, 'PAYOUT_ADDR_HASH'),
    target: BigInt(work.expected_target),
    nonce: 0n,
  };
}

// ───────────────────────────── Bounded solver ─────────────────────────────

export interface BoundedSolveOptions {
  /** Hard-capped to `HASHES_PER_INVOCATION = 96`. */
  maxHashes: number;
  /** Hard-capped to `CPU_GUARD_MS = 6`; measured from `solveStartMs`. */
  deadlineMs: number;
  nonceBase: bigint;
  /** Monotonic clock in ms (e.g. `performance.now`). */
  nowMs: () => number;
  /**
   * Instant solving begins (same ms clock as `nowMs`), captured right after the
   * work body was fetched & validated — the CPU guard counts from here, NOT from
   * the tick start, so a ~500 ms `/v1/work` fetch never eats the 6 ms solve budget.
   */
  solveStartMs: number;
  /** 256-bit threshold = `target_u64 << 192`; defaults from the header target. */
  targetU256?: bigint;
  /** 316-byte canonical header with `nonce = 0`. */
  headerBytes: Uint8Array;
  domain: PowDomain;
}

export interface BoundedSolveResult {
  found: boolean;
  nonce?: bigint;
  hash?: Uint8Array;
  hashes: number;
  elapsedMs: number;
  stoppedBy: 'found' | 'budget' | 'deadline';
}

/**
 * Bounded BLAKE3 Light-PoW scan: at most `min(maxHashes, 96)` hashes and cutoff at
 * `min(deadlineMs, 6)` ms from `solveStartMs` (checked every 16 hashes).
 */
export function solveBounded(opts: BoundedSolveOptions): BoundedSolveResult {
  const maxHashes = Math.max(0, Math.min(Math.floor(opts.maxHashes), HASHES_PER_INVOCATION));
  const deadlineMs = Math.max(0, Math.min(opts.deadlineMs, CPU_GUARD_MS));
  const target256 = opts.targetU256;
  const t0 = opts.solveStartMs;
  const base: Blake3Hasher = powPrefixHasher(opts.headerBytes, opts.domain);
  const elapsed = () => Math.max(0, opts.nowMs() - t0);
  if (opts.nowMs() - t0 >= deadlineMs) {
    return { found: false, hashes: 0, elapsedMs: elapsed(), stoppedBy: 'deadline' };
  }
  let hashes = 0;
  for (let i = 0; i < maxHashes; i++) {
    if (i > 0 && i % 16 === 0 && opts.nowMs() - t0 >= deadlineMs) {
      return { found: false, hashes, elapsedMs: elapsed(), stoppedBy: 'deadline' };
    }
    const nonce = (opts.nonceBase + BigInt(i)) & 0xffff_ffff_ffff_ffffn;
    const hash = base.clone().update(u64ToLE(nonce)).finalize(32);
    hashes += 1;
    const value = bytesToBigIntBE(hash);
    if (target256 !== undefined && value < target256) {
      return { found: true, nonce, hash, hashes, elapsedMs: elapsed(), stoppedBy: 'found' };
    }
  }
  return { found: false, hashes, elapsedMs: elapsed(), stoppedBy: 'budget' };
}

// ───────────────────────────── Block submission ─────────────────────────────

export interface PostBlockResult {
  status: number | null;
  ok: boolean;
  load: string | null;
  errorCode: string | null;
  body: unknown;
  retryAfterSeconds?: number;
  reason?: string;
}

async function readCapped(res: Response, maxBytes: number): Promise<string> {
  const body = (res as unknown as { body?: ReadableStream<Uint8Array> | null }).body;
  if (body && typeof body.getReader === 'function') {
    const reader = body.getReader();
    const chunks: Uint8Array[] = [];
    let total = 0;
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      if (value && value.byteLength > 0) {
        total += value.byteLength;
        if (total > maxBytes) {
          try {
            await reader.cancel();
          } catch {
            /* ignore */
          }
          break;
        }
        chunks.push(value);
      }
    }
    const out = new Uint8Array(Math.min(total, maxBytes));
    let off = 0;
    for (const c of chunks) {
      const take = Math.min(c.byteLength, out.length - off);
      if (take <= 0) break;
      out.set(c.subarray(0, take), off);
      off += take;
    }
    return new TextDecoder().decode(out);
  }
  const buf = new Uint8Array(await res.arrayBuffer());
  return new TextDecoder().decode(buf.subarray(0, Math.min(buf.length, maxBytes)));
}

/** `POST /v1/block` with the canonical `LECBLK1..5` wire. */
export async function postBlock(
  origin: string,
  wire: Uint8Array,
  minerId: string,
  opts: { fetchImpl?: (input: string, init?: RequestInit) => Promise<Response>; timeoutMs?: number } = {},
): Promise<PostBlockResult> {
  const fetchImpl = opts.fetchImpl ?? ((input: string, init?: RequestInit) => fetch(input, init));
  const timeoutMs = Math.min(Math.max(1, opts.timeoutMs ?? PROBE_TIMEOUT_MS), PROBE_TIMEOUT_MS);
  let res: Response;
  try {
    res = await fetchImpl(`${origin}/v1/block`, {
      method: 'POST',
      redirect: 'error',
      credentials: 'omit',
      headers: {
        'content-type': 'application/lec-block',
        accept: 'application/json',
        'X-LEC-Miner-Id': minerId,
      },
      body: wire as unknown as BodyInit,
      signal: AbortSignal.timeout(timeoutMs),
    });
  } catch (err) {
    const msg = err instanceof Error ? `${err.name}: ${err.message}` : String(err);
    const isRedirect = /redirect/i.test(msg);
    return {
      status: isRedirect ? 302 : null,
      ok: false,
      load: null,
      errorCode: null,
      body: null,
      reason: isRedirect ? 'redirect_forbidden' : /abort|timeout/i.test(msg) ? 'timeout' : 'network_error',
    };
  }
  const load = res.headers.get('x-lec-load');
  const ra = res.headers.get('retry-after');
  let body: unknown = null;
  try {
    const text = await readCapped(res, MAX_WORK_RESPONSE_BYTES);
    body = text.length > 0 ? JSON.parse(text) : null;
  } catch {
    body = null;
  }
  const errObj = (body as { error?: { lec_code?: string } } | null)?.error;
  const errorCode = typeof errObj?.lec_code === 'string' ? errObj.lec_code : null;
  const ok = res.status === 202 || res.status === 200;
  return {
    status: res.status,
    ok,
    load,
    errorCode,
    body,
    ...(ra && /^\d+$/.test(ra) ? { retryAfterSeconds: Number(ra) } : {}),
  };
}

// ───────────────────────────── Tick orchestration ─────────────────────────────

export interface MinerTickDeps {
  pins: SelectorPins;
  cards: readonly unknown[];
  minerId: string;
  /** 32-byte `MINER_SECRET_SEED` or null (random nonce fallback). */
  seed: Uint8Array | null;
  payoutAddress: string;
  /** Precomputed payout identities (one-tap deploy: `MINER_PK` + `PAYOUT_ADDR_HASH`). */
  minerPkHex?: string;
  payoutAddrHashHex?: string;
  nowSec: number;
  /** Monotonic ms clock (`performance.now()` in prod; injectable in tests). */
  nowMs: () => number;
  fetchImpl?: (input: string, init?: RequestInit) => Promise<Response>;
  rng?: (n: number) => Uint8Array;
  health?: Readonly<Record<string, NodeHealth>> | ReadonlyMap<string, NodeHealth>;
  logger?: (line: string) => void;
  maxHashes?: number;
  cpuGuardMs?: number;
}

export type MinerTickOutcome =
  | 'no_node'
  | 'invalid_work'
  | 'not_found'
  | 'submitted'
  | 'stale'
  | 'rejected'
  | 'failover_exhausted';

export interface MinerTickResult {
  outcome: MinerTickOutcome;
  hashes: number;
  elapsedMs: number;
  probes: number;
  nodesTried: number;
  selectedNode: string | null;
  height?: number;
  found?: boolean;
  nonce?: string;
  hash?: string;
  status?: number | null;
  errorCode?: string | null;
  stoppedBy?: 'found' | 'budget' | 'deadline';
  excluded: string[];
  probesLog?: ProbeResult[];
}

/**
 * One cron/alarm tick. Never loops outside the bounded solver; all network I/O
 * carries `AbortSignal.timeout(3000)` + `redirect: 'error'`.
 */
export async function runMinerTick(deps: MinerTickDeps): Promise<MinerTickResult> {
  const t0 = deps.nowMs();
  const excluded = new Set<string>();
  const probesLog: ProbeResult[] = [];
  const log = deps.logger ?? (() => undefined);
  let probes = 0;
  let nodesTried = 0;
  let totalHashes = 0;
  let lastHeight: number | undefined;

  const getHealth = (): MinerTickDeps['health'] => deps.health;
  const domain: PowDomain = { genesisHash: deps.pins.genesisHash, chainId: deps.pins.chainId };

  while (nodesTried < MAX_PROBES) {
    const sel = await selectWorkNode(deps.cards, deps.pins, deps.minerId, deps.nowSec, {
      ...(deps.fetchImpl ? { fetchImpl: deps.fetchImpl } : {}),
      nowMs: deps.nowMs,
      excluded,
      ...(getHealth() !== undefined ? { health: getHealth() } : {}),
      logger: log,
    });
    probes += sel.probes.length;
    probesLog.push(...sel.probes);
    if (!sel.node) {
      return {
        outcome: nodesTried === 0 ? 'no_node' : 'failover_exhausted',
        hashes: totalHashes,
        elapsedMs: Math.max(0, deps.nowMs() - t0),
        probes,
        nodesTried,
        selectedNode: null,
        ...(lastHeight !== undefined ? { height: lastHeight } : {}),
        excluded: [...excluded],
        probesLog,
      };
    }
    nodesTried += 1;
    const node: ProbeResult = sel.node;
    const nodeId = node.card.node_id;
    let work: WorkInfo;
    try {
      work = parseWorkBody(node.body, deps.nowSec, deps.pins);
    } catch (err) {
      log(JSON.stringify({ event: 'miner_invalid_work', node_id: nodeId.slice(0, 8), reason: err instanceof Error ? err.message : String(err) }));
      excluded.add(nodeId);
      continue;
    }
    lastHeight = work.height;
    let header: LightPowHeader;
    try {
      header = buildCandidateHeader(work, {
        address: deps.payoutAddress,
        nowSec: deps.nowSec,
        ...(deps.minerPkHex !== undefined ? { minerPkHex: deps.minerPkHex } : {}),
        ...(deps.payoutAddrHashHex !== undefined ? { payoutAddrHashHex: deps.payoutAddrHashHex } : {}),
      });
    } catch (err) {
      log(JSON.stringify({ event: 'miner_header_rejected', node_id: nodeId.slice(0, 8), reason: err instanceof Error ? err.message : String(err) }));
      excluded.add(nodeId);
      continue;
    }
    const tickId = tickIdFor(deps.nowSec);
    let nonceBase: bigint;
    try {
      nonceBase = deriveNonceBase(deps.seed, work.height, work.hash, tickId, deps.rng);
    } catch (err) {
      log(JSON.stringify({ event: 'miner_nonce_error', reason: err instanceof Error ? err.message : String(err) }));
      return {
        outcome: 'invalid_work',
        hashes: totalHashes,
        elapsedMs: Math.max(0, deps.nowMs() - t0),
        probes,
        nodesTried,
        selectedNode: node.card.url,
        height: work.height,
        excluded: [...excluded],
        probesLog,
      };
    }
    const headerBytes = encodeLightPowHeader(header);
    // The 6 ms CPU guard starts here — after the network probe/fetch & validation —
    // while `tickStartMs` (t0) is kept only for the total `elapsedMs` observability.
    const solveStartMs = deps.nowMs();
    const solve = solveBounded({
      maxHashes: deps.maxHashes ?? HASHES_PER_INVOCATION,
      deadlineMs: deps.cpuGuardMs ?? CPU_GUARD_MS,
      nonceBase,
      nowMs: deps.nowMs,
      solveStartMs,
      targetU256: header.target << 192n,
      headerBytes,
      domain,
    });
    totalHashes += solve.hashes;
    if (!solve.found || solve.nonce === undefined || solve.hash === undefined) {
      return {
        outcome: 'not_found',
        hashes: totalHashes,
        elapsedMs: Math.max(0, deps.nowMs() - t0),
        probes,
        nodesTried,
        selectedNode: node.card.url,
        height: work.height,
        found: false,
        stoppedBy: solve.stoppedBy,
        excluded: [...excluded],
        probesLog,
      };
    }
    const minedHeader: LightPowHeader = { ...header, nonce: solve.nonce };
    // Phase 14C — `LECBLK5` carries MASP v3 items only (no legacy sections). Pack the
    // verified pending MASP items whenever present; otherwise keep the legacy LECBLK4 /
    // LECBLK3 / LECBLK2 / LECBLK1 wire selection byte-identical.
    const pendingMasp = work.pendingMasp ?? [];
    const wire =
      pendingMasp.length > 0
        ? encodeBlockWire(minedHeader, [], [], [], [], pendingMasp)
        : encodeBlockWire(
            minedHeader,
            [],
            work.pendingPublic ?? [],
            work.pendingShielded ?? [],
            work.pendingShieldedMints ?? [],
          );
    const post = await postBlock(new URL(node.card.url).origin, wire, deps.minerId, {
      ...(deps.fetchImpl ? { fetchImpl: deps.fetchImpl } : {}),
    });
    if (post.ok) {
      log(
        JSON.stringify({
          event: 'miner_block_submitted',
          height: work.next_height,
          nonce: solve.nonce.toString(),
          hash: toHex(solve.hash),
          hashes: totalHashes,
          node: new URL(node.card.url).origin,
        }),
      );
      return {
        outcome: 'submitted',
        hashes: totalHashes,
        elapsedMs: Math.max(0, deps.nowMs() - t0),
        probes,
        nodesTried,
        selectedNode: node.card.url,
        height: work.height,
        found: true,
        nonce: solve.nonce.toString(),
        hash: toHex(solve.hash),
        status: post.status,
        errorCode: post.errorCode,
        excluded: [...excluded],
        probesLog,
      };
    }
    const decision = shouldFailover(post.status, post.load, post.errorCode);
    if (decision.stale) {
      return {
        outcome: 'stale',
        hashes: totalHashes,
        elapsedMs: Math.max(0, deps.nowMs() - t0),
        probes,
        nodesTried,
        selectedNode: node.card.url,
        height: work.height,
        found: true,
        nonce: solve.nonce.toString(),
        hash: toHex(solve.hash),
        status: post.status,
        errorCode: post.errorCode,
        excluded: [...excluded],
        probesLog,
      };
    }
    if (decision.failover) {
      excluded.add(nodeId);
      log(JSON.stringify({ event: 'miner_failover', node_id: nodeId.slice(0, 8), reason: decision.reason }));
      continue;
    }
    return {
      outcome: 'rejected',
      hashes: totalHashes,
      elapsedMs: Math.max(0, deps.nowMs() - t0),
      probes,
      nodesTried,
      selectedNode: node.card.url,
      height: work.height,
      found: true,
      nonce: solve.nonce.toString(),
      hash: toHex(solve.hash),
      status: post.status,
      errorCode: post.errorCode,
      excluded: [...excluded],
      probesLog,
    };
  }
  return {
    outcome: 'failover_exhausted',
    hashes: totalHashes,
    elapsedMs: Math.max(0, deps.nowMs() - t0),
    probes,
    nodesTried,
    selectedNode: null,
    ...(lastHeight !== undefined ? { height: lastHeight } : {}),
    excluded: [...excluded],
    probesLog,
  };
}

// ───────────────────────────── Peer card loading helpers ─────────────────────────────

export interface MinerEnvLike {
  PEERS_JSON?: string;
  PEERS_REGISTRY_URL?: string;
  EXPECTED_GENESIS_HASH?: string;
  EXPECTED_PVK_SHA256?: string;
  CHAIN_ID?: string;
  NETWORK_ID?: string;
  CIRCUIT_VERSION?: string;
  /** Raw payout address (dev / reference `wrangler.miner.toml` configs only). */
  MINER_PAYOUT_ADDRESS?: string;
  /** One-tap deploy: SHA-256 identities of the payout address (raw address never uploaded). */
  PAYOUT_ADDR_HASH?: string;
  /** One-tap deploy: sha256(`LEC_BYOC_MINER_PK:` + payout address). */
  MINER_PK?: string;
  MINER_SECRET_SEED?: string;
  MINER_ID?: string;
  /** Wave 5: optional comma-separated 64-hex node_id pubkeys allowed from the registry. */
  PINNED_PUBKEYS?: string;
  FETCH?: (input: string, init?: RequestInit) => Promise<Response>;
}

/** Payout labels that never count as a configured payout identity. */
export const PAYOUT_PLACEHOLDER_VALUES: ReadonlySet<string> = new Set(['', 'cloud-miner']);

export interface PayoutIdentity {
  /** Address string hashed into the header (placeholder fallback when unconfigured). */
  address: string;
  /** Precomputed `MINER_PK` / `PAYOUT_ADDR_HASH` hex (one-tap deploy); null ⇒ hash `address`. */
  minerPkHex: string | null;
  payoutAddrHashHex: string | null;
  configured: boolean;
  placeholder: boolean;
}

/**
 * Resolve the miner's payout identity from env.
 *
 * One-tap deploys never upload the raw `zu…` address (S-09): they send the two public
 * SHA-256 identities (`MINER_PK`, `PAYOUT_ADDR_HASH`) as plain_text bindings. The raw
 * `MINER_PAYOUT_ADDRESS` var (dev / reference wrangler configs) still wins when set to a
 * non-placeholder value, and an empty/placeholder value keeps the honest
 * `payout_is_placeholder: true` status until either form is configured.
 */
export function resolvePayoutIdentity(env: MinerEnvLike): PayoutIdentity {
  const raw = (env.MINER_PAYOUT_ADDRESS ?? '').trim();
  if (!PAYOUT_PLACEHOLDER_VALUES.has(raw)) {
    return { address: raw, minerPkHex: null, payoutAddrHashHex: null, configured: true, placeholder: false };
  }
  const hash = (env.PAYOUT_ADDR_HASH ?? '').trim().toLowerCase();
  const pk = (env.MINER_PK ?? '').trim().toLowerCase();
  if (isHexOfLength(hash, 32) && isHexOfLength(pk, 32)) {
    return { address: raw || 'cloud-miner', minerPkHex: pk, payoutAddrHashHex: hash, configured: true, placeholder: false };
  }
  return { address: raw || 'cloud-miner', minerPkHex: null, payoutAddrHashHex: null, configured: false, placeholder: true };
}

export function parseSeedFromEnv(raw: string | undefined): Uint8Array | null {
  if (!raw) return null;
  const s = raw.trim();
  if (/^[0-9a-fA-F]{64}$/.test(s)) return fromHex(s);
  const bytes = utf8Encode(s);
  if (bytes.length === 32) return bytes;
  throw new MinerError('BAD_SEED', 'MINER_SECRET_SEED must be 32 bytes (64 hex chars or 32-char text)');
}

export function pinsFromEnv(env: MinerEnvLike): SelectorPins {
  const genesisHash = (env.EXPECTED_GENESIS_HASH ?? env.CHAIN_ID ?? '').trim();
  if (!isHexOfLength(genesisHash, 32)) {
    throw new MinerError('MISSING_PINS', 'EXPECTED_GENESIS_HASH (64-hex) is required');
  }
  if (!isHexOfLength(env.EXPECTED_PVK_SHA256, 32)) {
    throw new MinerError('MISSING_PINS', 'EXPECTED_PVK_SHA256 (64-hex) is required');
  }
  let pinnedPubkeys: string[] | undefined;
  if (env.PINNED_PUBKEYS !== undefined && env.PINNED_PUBKEYS.trim() !== '') {
    const parts = env.PINNED_PUBKEYS.split(/[,\s]+/)
      .map((s) => s.trim().toLowerCase())
      .filter((s) => s.length > 0);
    if (parts.length === 0 || parts.some((p) => !isHexOfLength(p, 32))) {
      throw new MinerError('MISSING_PINS', 'PINNED_PUBKEYS must be comma-separated 64-hex node ids');
    }
    pinnedPubkeys = parts;
  }
  return {
    genesisHash: genesisHash.toLowerCase(),
    chainId: env.CHAIN_ID ?? 'lec-cloud-1',
    ...(env.NETWORK_ID !== undefined ? { networkId: Number(env.NETWORK_ID) } : {}),
    pvkSha256: env.EXPECTED_PVK_SHA256.toLowerCase(),
    circuitVersion: env.CIRCUIT_VERSION ? Number(env.CIRCUIT_VERSION) : 3,
    ...(pinnedPubkeys ? { pinnedPubkeys } : {}),
  };
}

/** Parse `PEERS_JSON` (array of signed PeerCards). Invalid JSON fails closed to []. */
export function parsePeersJson(raw: string | undefined): unknown[] {
  if (!raw) return [];
  try {
    const parsed = JSON.parse(raw) as unknown;
    if (Array.isArray(parsed)) return parsed;
    if (parsed && typeof parsed === 'object' && Array.isArray((parsed as { cards?: unknown[] }).cards)) {
      return (parsed as { cards: unknown[] }).cards;
    }
    return [];
  } catch {
    return [];
  }
}

/** Load cards from the static registry URL (fetch when `refresh` is true), fallback to env. */
export async function loadPeerCards(
  env: MinerEnvLike,
  opts: { refresh?: boolean; fetchImpl?: (input: string, init?: RequestInit) => Promise<Response> } = {},
): Promise<unknown[]> {
  const envCards = parsePeersJson(env.PEERS_JSON);
  if (!opts.refresh || !env.PEERS_REGISTRY_URL) return envCards;
  const fetchImpl = opts.fetchImpl ?? env.FETCH ?? ((input: string, init?: RequestInit) => fetch(input, init));
  try {
    const registryUrl = assertAllowedRegistryUrl(env.PEERS_REGISTRY_URL);
    const res = await fetchImpl(registryUrl.toString(), {
      method: 'GET',
      redirect: 'error',
      credentials: 'omit',
      headers: { accept: 'application/json' },
      signal: AbortSignal.timeout(PROBE_TIMEOUT_MS),
    });
    if (res.status !== 200) return envCards;
    const text = await readCapped(res, 64 * 1024);
    const parsed = JSON.parse(text) as unknown;
    const cards = Array.isArray(parsed)
      ? parsed
      : parsed && typeof parsed === 'object' && Array.isArray((parsed as { cards?: unknown[] }).cards)
        ? (parsed as { cards: unknown[] }).cards
        : null;
    if (cards && cards.length > 0) return cards;
    return envCards;
  } catch {
    return envCards;
  }
}

// ───────────────────────────── Wave 5 — self-refreshing registry ─────────────────────────────

export const REGISTRY_REFRESH_INTERVAL_S = 300;
export const REGISTRY_RETRY_BACKOFF_S = 60;
export const REGISTRY_EXPIRY_MARGIN_S = 300;

export interface RegistryCacheState {
  key: string;
  cards: unknown[];
  fetchedAtSec: number;
  freshUntilSec: number;
  minValidUntilSec: number | null;
  lastRefreshAtSec: number | null;
  lastAttemptAtSec: number | null;
  ok: boolean | null;
  error: string | null;
  seenTs: Map<string, number>;
  lastRejectedRollback: number;
}

/**
 * Per-isolate registry cache (plain module-level variable — NEVER `WeakMap(env)`;
 * workerd hands each invocation a fresh env proxy). Survives across cron ticks in
 * the same isolate and is cleared by `resetMinerRegistryState()` in tests.
 */
let registryState: RegistryCacheState | null = null;

/** Test helper: drop the cached registry cards + anti-rollback high-water marks. */
export function resetMinerRegistryState(): void {
  registryState = null;
}

function registryKey(env: MinerEnvLike, pins: SelectorPins): string {
  return [
    (env.PEERS_REGISTRY_URL ?? '').trim(),
    pins.genesisHash.toLowerCase(),
    pins.chainId,
    pins.networkId ?? '',
    pins.pvkSha256.toLowerCase(),
    (pins.pinnedPubkeys ?? []).join(','),
  ].join('|');
}

/** Structural + pin validation of one registry card (signature verified later in rankCandidates). */
export function isUsableRegistryCard(raw: unknown, pins: SelectorPins, nowSec: number): boolean {
  try {
    const card = validatePeerCard(raw, {
      now: nowSec,
      genesisHash: pins.genesisHash,
      chainId: pins.chainId,
      ...(pins.networkId !== undefined ? { expectedNetworkId: pins.networkId } : {}),
    });
    if (!isHexOfLength(card.pvk_sha256, 32) || card.pvk_sha256.toLowerCase() !== pins.pvkSha256.toLowerCase()) return false;
    if (card.solo_admission?.enabled !== true) return false;
    if (pins.pinnedPubkeys && pins.pinnedPubkeys.length > 0 && !pins.pinnedPubkeys.includes(card.node_id.toLowerCase())) {
      return false;
    }
    return true;
  } catch {
    return false;
  }
}

export interface ResolvePeerCardsOptions {
  nowSec: number;
  pins?: SelectorPins;
  fetchImpl?: (input: string, init?: RequestInit) => Promise<Response>;
}

/**
 * Auto-fetch, validate, cache and refresh PeerCards from `PEERS_REGISTRY_URL`.
 *  - refreshes when the cache is older than 5 min, empty/expired, or within 5 min
 *    of the nearest card expiry;
 *  - validates every card (structure, chain/genesis/network, pvk_sha256, solo opt-in,
 *    optional PINNED_PUBKEYS) before caching — a broken/expired registry response
 *    never replaces still-valid cached cards;
 *  - monotonic anti-rollback: a node's card with `ts` lower than a previously
 *    accepted card for the same node_id is rejected as a stale replay;
 *  - transient fetch failure retries on the next tick (60 s backoff), keeping any
 *    still-valid cached cards, and finally falls back to `PEERS_JSON` if configured.
 */
export async function resolvePeerCards(env: MinerEnvLike, opts: ResolvePeerCardsOptions): Promise<unknown[]> {
  const pins = opts.pins ?? pinsFromEnv(env);
  const now = opts.nowSec;
  const envCards = parsePeersJson(env.PEERS_JSON);
  const urlRaw = env.PEERS_REGISTRY_URL?.trim();
  if (!urlRaw) {
    registryState = null;
    return envCards;
  }
  const key = registryKey(env, pins);
  if (!registryState || registryState.key !== key) {
    registryState = {
      key,
      cards: [],
      fetchedAtSec: 0,
      freshUntilSec: 0,
      minValidUntilSec: null,
      lastRefreshAtSec: null,
      lastAttemptAtSec: null,
      ok: null,
      error: null,
      seenTs: new Map(),
      lastRejectedRollback: 0,
    };
  }
  const state = registryState;
  const usableNow = (): unknown[] => state.cards.filter((c) => isUsableRegistryCard(c, pins, now));
  const currentUsable = usableNow();
  const nearExpiry = state.minValidUntilSec !== null && now >= state.minValidUntilSec - REGISTRY_EXPIRY_MARGIN_S;
  const due =
    state.lastAttemptAtSec === null ||
    now >= state.freshUntilSec ||
    currentUsable.length === 0 ||
    nearExpiry;
  if (due) {
    state.lastAttemptAtSec = now;
    try {
      const registryUrl = assertAllowedRegistryUrl(urlRaw);
      const fetchImpl = opts.fetchImpl ?? env.FETCH ?? ((input: string, init?: RequestInit) => fetch(input, init));
      const res = await fetchImpl(registryUrl.toString(), {
        method: 'GET',
        redirect: 'error',
        credentials: 'omit',
        headers: { accept: 'application/json' },
        signal: AbortSignal.timeout(PROBE_TIMEOUT_MS),
      });
      if (res.status !== 200) throw new Error(`registry HTTP ${res.status}`);
      const text = await readCapped(res, 64 * 1024);
      const parsed = JSON.parse(text) as unknown;
      const rawCards = Array.isArray(parsed)
        ? parsed
        : parsed && typeof parsed === 'object' && Array.isArray((parsed as { cards?: unknown[] }).cards)
          ? (parsed as { cards: unknown[] }).cards
          : null;
      if (!rawCards) throw new Error('registry JSON has no cards array');
      const accepted: unknown[] = [];
      let rollbackRejected = 0;
      for (const raw of rawCards) {
        if (!isUsableRegistryCard(raw, pins, now)) continue;
        const meta = raw as { node_id: string; ts: number };
        const nodeId = meta.node_id.toLowerCase();
        const prevTs = state.seenTs.get(nodeId);
        if (prevTs !== undefined && meta.ts < prevTs) {
          rollbackRejected += 1;
          continue;
        }
        state.seenTs.set(nodeId, Math.max(prevTs ?? meta.ts, meta.ts));
        accepted.push(raw);
      }
      state.lastRejectedRollback = rollbackRejected;
      if (accepted.length === 0) {
        throw new Error(rollbackRejected > 0 ? 'registry cards rejected by anti-rollback' : 'registry returned no usable cards');
      }
      let minVu: number | null = null;
      for (const raw of accepted) {
        const vu = (raw as { valid_until?: number }).valid_until;
        if (typeof vu === 'number' && Number.isFinite(vu) && (minVu === null || vu < minVu)) minVu = vu;
      }
      state.cards = accepted;
      state.fetchedAtSec = now;
      state.freshUntilSec = now + REGISTRY_REFRESH_INTERVAL_S;
      state.minValidUntilSec = minVu;
      state.lastRefreshAtSec = now;
      state.ok = true;
      state.error = null;
    } catch (err) {
      state.ok = false;
      state.error = err instanceof Error ? err.message : String(err);
      state.freshUntilSec = now + REGISTRY_RETRY_BACKOFF_S;
    }
  }
  const usable = usableNow();
  if (usable.length > 0) return usable;
  return envCards;
}

export interface MinerRegistryStatus {
  configured: boolean;
  url_valid: boolean;
  ok: boolean | null;
  /** Phase 21B (A-04): true only when this isolate has a real registry cache state. */
  known: boolean;
  /** `'cold-isolate'` when `known` is false (the fetch isolate has never read the registry); else null. */
  note: string | null;
  last_refresh_at: number | null;
  last_attempt_at: number | null;
  last_error: string | null;
  cached_cards: number;
  refresh_due: boolean;
  rollback_rejected: number;
}

/** Honest registry state snapshot for `GET /status` (no network I/O). */
export function minerRegistryStatus(env: MinerEnvLike, nowSec: number, pins: SelectorPins | null): MinerRegistryStatus {
  const urlRaw = env.PEERS_REGISTRY_URL?.trim() ?? '';
  const configured = urlRaw.length > 0;
  let urlValid = false;
  if (configured) {
    try {
      assertAllowedRegistryUrl(urlRaw);
      urlValid = true;
    } catch {
      urlValid = false;
    }
  }
  const state = configured && pins && registryState && registryState.key === registryKey(env, pins) ? registryState : null;
  const usable = state && pins ? state.cards.filter((c) => isUsableRegistryCard(c, pins, nowSec)).length : 0;
  return {
    configured,
    url_valid: urlValid,
    ok: state ? state.ok : null,
    known: state !== null,
    note: state !== null ? null : 'cold-isolate',
    last_refresh_at: state ? state.lastRefreshAtSec : null,
    last_attempt_at: state ? state.lastAttemptAtSec : null,
    last_error: state ? state.error : null,
    cached_cards: usable,
    refresh_due: configured && (!state || usable === 0 || nowSec >= state.freshUntilSec),
    rollback_rejected: state ? state.lastRejectedRollback : 0,
  };
}

/** Which card set the miner would use right now (registry cache > PEERS_JSON). */
export function selectCardsForStatus(
  env: MinerEnvLike,
  nowSec: number,
  pins: SelectorPins | null,
): { cards: unknown[]; source: 'registry' | 'peers_json' | 'none' } {
  const envCards = parsePeersJson(env.PEERS_JSON);
  const urlRaw = env.PEERS_REGISTRY_URL?.trim();
  if (urlRaw && pins && registryState && registryState.key === registryKey(env, pins)) {
    const usable = registryState.cards.filter((c) => isUsableRegistryCard(c, pins, nowSec));
    if (usable.length > 0) return { cards: usable, source: 'registry' };
  }
  if (envCards.length > 0) return { cards: envCards, source: 'peers_json' };
  return { cards: [], source: 'none' };
}

export interface PeerCardHealth {
  total_cards: number;
  valid_cards: number;
  expired_cards: number;
  invalid_cards: number;
  nearest_card_valid_until: number | null;
  card_valid_until: number | null;
  next_expiry_ts: number | null;
  cards_expired: boolean;
}

/** Structural + expiry health of the active card set (no network I/O, no signature math). */
export function inspectPeerCardsHealth(
  cards: readonly unknown[],
  nowSec: number,
  pins: SelectorPins | null,
): PeerCardHealth {
  let valid = 0;
  let expired = 0;
  let invalid = 0;
  let nearest: number | null = null;
  let maxVu: number | null = null;
  for (const raw of cards) {
    const obj = raw !== null && typeof raw === 'object' ? (raw as Record<string, unknown>) : null;
    const vu = obj && typeof obj.valid_until === 'number' && Number.isFinite(obj.valid_until) ? obj.valid_until : null;
    if (obj && vu !== null && vu < nowSec) {
      expired += 1;
      continue;
    }
    const ok = pins
      ? isUsableRegistryCard(raw, pins, nowSec)
      : obj !== null &&
        vu !== null &&
        typeof obj.ts === 'number' &&
        obj.ts <= nowSec + PEER_CARD_MAX_FUTURE_SKEW_SECONDS &&
        typeof obj.node_id === 'string' &&
        typeof obj.sig === 'string';
    if (!ok) {
      invalid += 1;
      continue;
    }
    valid += 1;
    if (vu !== null) {
      if (nearest === null || vu < nearest) nearest = vu;
      if (maxVu === null || vu > maxVu) maxVu = vu;
    }
  }
  return {
    total_cards: cards.length,
    valid_cards: valid,
    expired_cards: expired,
    invalid_cards: invalid,
    nearest_card_valid_until: nearest,
    card_valid_until: maxVu,
    next_expiry_ts: nearest,
    cards_expired: valid === 0 && expired > 0,
  };
}

/** Additive EWMA update used by `MinerDO` health state. */
export function ewmaUpdate(prev: number, sample: number, alpha = 0.25): number {
  if (!Number.isFinite(prev)) return sample;
  return prev + alpha * (sample - prev);
}

export const MINER_LOAD_UNUSED: LoadState | null = null;
export type { PeerCard, ProbeResult };
