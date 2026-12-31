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
 *  5. if `pow_hash < target << 192` → `POST /v1/block` (`LECBLK1`, ≤64 KiB) with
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
  MINER_NONCE_DOMAIN,
  PROBE_TIMEOUT_MS,
  type LoadState,
} from './types';
import {
  assertAllowedRegistryUrl,
  selectWorkNode,
  shouldFailover,
  type NodeHealth,
  type ProbeResult,
  type SelectorPins,
} from './peer-selector';
import type { PeerCard } from './peer-card';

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
    minerPk: sha256(utf8Encode(`LEC_BYOC_MINER_PK:${opts.address}`)),
    payoutAddrHash: sha256(utf8Encode(`LEC_BYOC_PAYOUT:${opts.address}`)),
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

/** `POST /v1/block` with the canonical `LECBLK1` wire. */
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
      header = buildCandidateHeader(work, { address: deps.payoutAddress, nowSec: deps.nowSec });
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
    const wire = encodeBlockWire(minedHeader, []);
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
  MINER_PAYOUT_ADDRESS?: string;
  MINER_SECRET_SEED?: string;
  MINER_ID?: string;
  FETCH?: (input: string, init?: RequestInit) => Promise<Response>;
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
  return {
    genesisHash: genesisHash.toLowerCase(),
    chainId: env.CHAIN_ID ?? 'lec-cloud-1',
    ...(env.NETWORK_ID !== undefined ? { networkId: Number(env.NETWORK_ID) } : {}),
    pvkSha256: env.EXPECTED_PVK_SHA256.toLowerCase(),
    circuitVersion: env.CIRCUIT_VERSION ? Number(env.CIRCUIT_VERSION) : 3,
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

/** Additive EWMA update used by `MinerDO` health state. */
export function ewmaUpdate(prev: number, sample: number, alpha = 0.25): number {
  if (!Number.isFinite(prev)) return sample;
  return prev + alpha * (sample - prev);
}

export const MINER_LOAD_UNUSED: LoadState | null = null;
export type { PeerCard, ProbeResult };
