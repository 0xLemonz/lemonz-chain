#!/usr/bin/env node
/**
 * `byoc-miner` — Cloud-LEC `LEC-Light-PoW` BYOC Miner CLI + library.
 *
 * Zero runtime dependencies (Node 22 built-ins only; the shipped CLI is a single
 * esbuild bundle at `tools/byoc-miner.mjs`). Flow per block:
 *
 *   GET /health  → verify `genesis_hash` + `pvk_sha256` (prints both explicitly and
 *                  enforces `--expect-genesis` / `--expect-pvk`; never mines on a
 *                  chain whose pins do not match)
 *   GET /v1/tip  → honour `X-LEC-Load` (`ok < 65%` proceed, `warn ≥ 65%` ⇒ 2× backoff
 *                  with ±20% jitter, `limit/shed ≥ 85%` ⇒ failover or stop) and
 *                  `X-LEC-Genesis` consistency
 *   GET /v1/pow  → LWMA window + `expected_target`
 *   GET /v1/work → Phase 16D: best-effort `pending.masp_hex` (MASP v3 items); when present
 *                  the block is encoded as `LECBLK5` (≤ 2 items), otherwise empty `LECBLK1`
 *   solve `pow_hash = BLAKE3_256("LEC_LPOW_V1" || genesis || chain_id || header[0..308]
 *         || nonce) < target << 192` locally (client-side only — nothing is mined on
 *         the Worker)
 *   POST /v1/block with the canonical `LECBLK1` / `LECBLK5` wire (`application/lec-block`)
 *
 * **Security rules baked in:**
 * - Only `https://` node URLs (plus `http://127.0.0.1|localhost` only with
 *   `--allow-insecure-localhost` for local dev); no userinfo, query or fragment.
 * - The miner never reads `DATABASE_URL`, `SUPABASE_*` or any admin/service key, and
 *   never prints environment secrets; it holds no server credentials at all — only
 *   its own payout address.
 * - Default mode is `low` (never `balanced` unless explicitly requested).
 * - `--dry-run` performs the full preflight + solve and prints the block without
 *   posting it; `--max-blocks N` stops after N accepted blocks.
 */

import {
  CLOUD_HEADER_VERSION,
  MAX_FUTURE_DRIFT_SECONDS,
  encodeBlockWire,
  solveLightPow,
  type LightPowHeader,
} from '../src/light-pow';
import { fromHex, sha256, toHex, utf8Encode } from '../src/crypto';

export type MinerMode = 'off' | 'low' | 'balanced';
export type LoadHeader = 'ok' | 'warn' | 'limit' | 'shed';

export const LOAD_WARN_RATIO = 0.65;
export const LOAD_LIMIT_RATIO = 0.85;

export class MinerError extends Error {
  readonly code: string;
  constructor(code: string, message: string) {
    super(`${code}: ${message}`);
    this.name = 'MinerError';
    this.code = code;
  }
}

// ───────────────────────────── Load policy (X-LEC-Load) ─────────────────────────────

export interface LoadPolicyDecision {
  kind: 'proceed' | 'backoff' | 'failover';
  multiplier: number;
  delayMs: number;
  jitter?: number;
  reason: string;
}

/**
 * Map the node's `X-LEC-Load` header to the client pacing rule (locked thresholds
 * `ok < 65%`, `warn ≥ 65%`, `limit ≥ 85%`):
 * - `ok` → proceed
 * - `warn` → 2× backoff with ±20% jitter (`delay = 2·base·(0.8 + 0.4·rand)`)
 * - `limit` / `shed` → immediate failover (or stop when no other node is available)
 * Unknown values fail closed (failover).
 */
export function computeLoadPolicy(
  loadRaw: string | null | undefined,
  baseIntervalMs: number,
  random: () => number = Math.random,
): LoadPolicyDecision {
  const load = (loadRaw ?? 'ok').trim().toLowerCase();
  if (load === 'ok' || load === '') return { kind: 'proceed', multiplier: 1, delayMs: 0, reason: 'ok (<65%)' };
  if (load === 'warn') {
    const r = Math.min(1, Math.max(0, random()));
    const jitter = 0.8 + 0.4 * r; // ±20%
    const delayMs = Math.max(0, Math.round(baseIntervalMs * 2 * jitter));
    return { kind: 'backoff', multiplier: 2, delayMs, jitter, reason: 'warn (≥65%) → 2× backoff ±20% jitter' };
  }
  if (load === 'limit' || load === 'shed') {
    return { kind: 'failover', multiplier: 0, delayMs: 0, reason: `${load} (≥85%) → failover/stop` };
  }
  return { kind: 'failover', multiplier: 0, delayMs: 0, reason: `unknown X-LEC-Load=${load} → fail-closed failover` };
}

// ───────────────────────────── Node URL validation ─────────────────────────────

export function normalizeNodeUrl(raw: string, allowInsecureLocalhost = false): string {
  let u: URL;
  try {
    u = new URL(raw);
  } catch {
    throw new MinerError('INVALID_NODE_URL', `cannot parse node URL: ${raw}`);
  }
  if (u.username || u.password) {
    throw new MinerError('INVALID_NODE_URL', 'node URL must not contain credentials');
  }
  if (u.search || u.hash) {
    throw new MinerError('INVALID_NODE_URL', 'node URL must not contain a query string or fragment');
  }
  const isLocalhost = u.hostname === '127.0.0.1' || u.hostname === 'localhost';
  if (u.protocol === 'https:') return u.origin;
  if (u.protocol === 'http:' && allowInsecureLocalhost && isLocalhost) return u.origin;
  throw new MinerError(
    'INSECURE_NODE_URL',
    `node URL must be https:// (got ${u.protocol}//${u.host}); plain http is allowed only for localhost with --allow-insecure-localhost`,
  );
}

// ───────────────────────────── Responses ─────────────────────────────

interface HealthBody {
  ok: boolean;
  height: number;
  finalized_height: number;
  chain_id: string;
  network_id?: number;
  genesis_hash: string;
  circuit_version: number;
  pvk_sha256: string;
  qc_phase: string;
}

interface TipBody {
  height: number;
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
  epoch: number;
}

interface PowBody {
  ok: boolean;
  chain_id: string;
  network_id: number;
  genesis_hash: string;
  circuit_version: number;
  height: number;
  hash: string;
  timestamp: number;
  next_height: number;
  tip_target: string;
  expected_target: string;
  window: Array<{ height: number; timestamp: number; target: string }>;
}

interface ErrorBody {
  ok?: false;
  error?: { lec_code?: string; name?: string; message?: string };
}

export interface PreflightInfo {
  node: string;
  chain_id: string;
  network_id: number;
  genesis_hash: string;
  pvk_sha256: string;
  circuit_version: number;
  qc_phase: string;
  height: number;
  finalized_height: number;
}

export interface MinedBlockRecord {
  height: number;
  hash: string;
  nonce: string;
  attempts: number;
  solveMs: number;
  target: string;
  node: string;
}

export interface MinerRunResult {
  mined: number;
  blocks: MinedBlockRecord[];
  stopped: 'max-blocks' | 'mode-off' | 'dry-run' | 'aborted';
  dryRun: boolean;
  preflight: PreflightInfo;
  failovers: string[];
  warnBackoffs: number;
}

export interface ByocMinerOptions {
  /** One or more node origins (`https://…`); repeatable `--node`. */
  nodes: string[];
  allowInsecureLocalhost?: boolean;
  /** Payout address string; minerPk / payoutAddrHash are derived from it. */
  address?: string;
  mode?: MinerMode;
  maxBlocks?: number;
  dryRun?: boolean;
  expectGenesisHash?: string;
  expectPvkSha256?: string;
  /** Base pacing interval (ms) used for the 2× `warn` backoff and inter-block delay. */
  baseIntervalMs?: number;
  /** Max nonce attempts per block attempt (guard for tests/CI). */
  maxHashAttempts?: bigint;
  fetchImpl?: (input: string, init?: RequestInit) => Promise<Response>;
  sleep?: (ms: number) => Promise<void>;
  random?: () => number;
  now?: () => number;
  logger?: (line: string) => void;
  signal?: AbortSignal;
}

const HEX64 = /^[0-9a-f]{64}$/;

/** Phase 16D — deterministic `X-LEC-Miner-Id` (32 hex chars) for GET /v1/work. */
export function minerIdForAddress(address: string): string {
  return toHex(sha256(utf8Encode(`LEC_BYOC_MINER_ID:${address}`))).slice(0, 32);
}

/** Phase 16D — validated `pending.masp_hex` from GET /v1/work (never silently dropped). */
export interface PendingMaspParse {
  ok: boolean;
  items: Uint8Array[];
  reason?: string;
}

export function parsePendingMaspHex(pending: unknown): PendingMaspParse {
  if (pending === null || typeof pending !== 'object' || Array.isArray(pending)) {
    return { ok: false, items: [], reason: 'pending_not_object' };
  }
  const arr = (pending as Record<string, unknown>).masp_hex;
  if (arr === undefined) return { ok: true, items: [] };
  if (!Array.isArray(arr)) return { ok: false, items: [], reason: 'masp_hex_not_array' };
  if (arr.length === 0) return { ok: true, items: [] };
  if (arr.length > 2) return { ok: false, items: [], reason: 'too_many_masp_items' };
  const items: Uint8Array[] = [];
  for (const raw of arr) {
    if (typeof raw !== 'string' || raw.length < 2 || raw.length % 2 !== 0 || !/^[0-9a-fA-F]+$/.test(raw)) {
      return { ok: false, items: [], reason: 'invalid_masp_hex' };
    }
    if (raw.length / 2 > 4096) return { ok: false, items: [], reason: 'masp_item_too_large' };
    const bytes = fromHex(raw);
    const m5 = bytes.length >= 5 ? String.fromCharCode(bytes[0]!, bytes[1]!, bytes[2]!, bytes[3]!, bytes[4]!) : '';
    const m6 =
      bytes.length >= 6 ? String.fromCharCode(bytes[0]!, bytes[1]!, bytes[2]!, bytes[3]!, bytes[4]!, bytes[5]!) : '';
    if (m5 !== 'LECS3' && m5 !== 'LECM3' && m6 !== 'LECMA1') {
      return { ok: false, items: [], reason: 'unknown_masp_magic' };
    }
    items.push(bytes);
  }
  return { ok: true, items };
}

function assertHex64(v: unknown, label: string): string {
  if (typeof v !== 'string' || !HEX64.test(v.toLowerCase())) {
    throw new MinerError('BAD_NODE_RESPONSE', `${label} must be 64-char hex`);
  }
  return v.toLowerCase();
}

export class ByocMiner {
  private readonly opts: Required<
    Pick<ByocMinerOptions, 'nodes' | 'mode' | 'baseIntervalMs' | 'maxHashAttempts'>
  > &
    ByocMinerOptions;
  private readonly fetchFn: (input: string, init?: RequestInit) => Promise<Response>;
  private readonly sleepFn: (ms: number) => Promise<void>;
  private readonly randomFn: () => number;
  private readonly nowFn: () => number;
  private readonly log: (line: string) => void;
  private nodeIndex = 0;
  private preflightInfo: PreflightInfo | null = null;
  private readonly failovers: string[] = [];
  private warnBackoffs = 0;

  constructor(options: ByocMinerOptions) {
    if (!options.nodes || options.nodes.length === 0) {
      throw new MinerError('MISSING_NODE', 'at least one --node URL is required');
    }
    const mode: MinerMode = options.mode ?? 'low';
    if (mode !== 'off' && mode !== 'low' && mode !== 'balanced') {
      throw new MinerError('BAD_MODE', `unknown mode ${String(mode)} (expected off|low|balanced)`);
    }
    const nodes = options.nodes.map((n) => normalizeNodeUrl(n, options.allowInsecureLocalhost === true));
    this.opts = {
      ...options,
      nodes,
      mode,
      baseIntervalMs: options.baseIntervalMs ?? 250,
      maxHashAttempts: options.maxHashAttempts ?? 1n << 40n,
    };
    const fetchImpl = options.fetchImpl ?? (globalThis.fetch as unknown as ByocMinerOptions['fetchImpl']);
    if (!fetchImpl) throw new MinerError('NO_FETCH', 'fetch() is unavailable in this runtime');
    this.fetchFn = fetchImpl;
    this.sleepFn = options.sleep ?? ((ms) => new Promise((r) => setTimeout(r, ms)));
    this.randomFn = options.random ?? Math.random;
    this.nowFn = options.now ?? (() => Math.floor(Date.now() / 1000));
    this.log = options.logger ?? ((line) => process.stdout.write(`${line}\n`));
  }

  get currentNode(): string {
    return this.opts.nodes[this.nodeIndex]!;
  }

  /**
   * Phase 16D — best-effort GET /v1/work for `pending.masp_hex` (LECBLK5). A 429/503,
   * network error or tip race must never block mining: log the reason and fall back to
   * an empty LECBLK1 block (the edge EMPTY_BLOCK_GUARD protects the chain). Malformed
   * pending items are rejected fail-closed and logged — never silently dropped.
   */
  private async fetchPendingMaspItems(expectedHash: string, expectedHeight: number): Promise<Uint8Array[]> {
    const address = this.opts.address ?? 'byoc-miner';
    const minerId = minerIdForAddress(address);
    let out: { res: Response; body: unknown };
    try {
      out = await this.requestJson(this.currentNode, '/v1/work', {
        headers: { 'X-LEC-Miner-Id': minerId },
      });
    } catch {
      this.log('pending: GET /v1/work unavailable (network) — mining without pending MASP items');
      return [];
    }
    if (out.res.status !== 200 || !out.body || typeof out.body !== 'object') {
      const retry = out.res.headers.get('retry-after');
      this.log(
        `pending: GET /v1/work returned HTTP ${out.res.status}${retry ? ` (retry-after ${retry}s)` : ''} — mining without pending MASP items`,
      );
      return [];
    }
    const body = out.body as { hash?: unknown; next_height?: unknown; pending?: unknown };
    if (
      typeof body.hash !== 'string' ||
      body.hash.toLowerCase() !== expectedHash.toLowerCase() ||
      body.next_height !== expectedHeight
    ) {
      this.log('pending: GET /v1/work tip moved between reads — ignoring pending MASP items this round');
      return [];
    }
    const parsed = parsePendingMaspHex(body.pending);
    if (!parsed.ok) {
      this.log(`pending: GET /v1/work pending.masp_hex rejected (${parsed.reason}) — mining without pending MASP items`);
      return [];
    }
    return parsed.items;
  }

  private checkAborted(): void {
    if (this.opts.signal?.aborted) throw new MinerError('ABORTED', 'miner aborted by signal');
  }

  private async requestJson(
    baseUrl: string,
    path: string,
    init: RequestInit = {},
  ): Promise<{ res: Response; body: unknown }> {
    const url = new URL(path, baseUrl).toString();
    let res: Response;
    try {
      res = await this.fetchFn(url, {
        ...init,
        headers: { accept: 'application/json', ...(init.headers ?? {}) },
      });
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      throw new MinerError('NETWORK_ERROR', `request to ${baseUrl}${path} failed: ${msg}`);
    }
    const text = await res.text();
    let body: unknown = null;
    try {
      body = text.length > 0 ? JSON.parse(text) : null;
    } catch {
      body = null;
    }
    return { res, body };
  }

  /** Preflight: fetch `/health`, validate pins and print them explicitly. */
  async preflight(nodeUrl: string = this.currentNode): Promise<PreflightInfo> {
    const { res, body } = await this.requestJson(nodeUrl, '/health');
    if (res.status !== 200 || !body || typeof body !== 'object' || (body as HealthBody).ok !== true) {
      const errBody = body as ErrorBody | null;
      throw new MinerError(
        'PREFLIGHT_FAILED',
        `GET ${nodeUrl}/health returned HTTP ${res.status}${errBody?.error?.lec_code ? ` (${errBody.error.lec_code})` : ''}`,
      );
    }
    const h = body as HealthBody;
    const genesis = assertHex64(h.genesis_hash, 'health.genesis_hash');
    const pvk = assertHex64(h.pvk_sha256, 'health.pvk_sha256');
    if (typeof h.chain_id !== 'string' || h.chain_id.length === 0) {
      throw new MinerError('BAD_NODE_RESPONSE', 'health.chain_id missing');
    }
    if (!Number.isInteger(h.circuit_version)) {
      throw new MinerError('BAD_NODE_RESPONSE', 'health.circuit_version missing');
    }
    // Cross-check the edge header (X-LEC-Genesis) against the body.
    const headerGenesis = res.headers.get('x-lec-genesis');
    if (headerGenesis && headerGenesis.toLowerCase() !== genesis) {
      throw new MinerError('GENESIS_MISMATCH', 'X-LEC-Genesis header disagrees with /health genesis_hash');
    }
    if (this.opts.expectGenesisHash && genesis !== this.opts.expectGenesisHash.toLowerCase()) {
      throw new MinerError(
        'GENESIS_MISMATCH',
        `node genesis_hash ${genesis} != expected ${this.opts.expectGenesisHash.toLowerCase()}`,
      );
    }
    if (this.opts.expectPvkSha256 && pvk !== this.opts.expectPvkSha256.toLowerCase()) {
      throw new MinerError('PVK_MISMATCH', `node pvk_sha256 ${pvk} != expected ${this.opts.expectPvkSha256.toLowerCase()}`);
    }
    // Never mine across chains after a failover: every node must match the first one.
    const prev = this.preflightInfo;
    if (prev) {
      if (prev.genesis_hash !== genesis || prev.pvk_sha256 !== pvk || prev.chain_id !== h.chain_id) {
        throw new MinerError(
          'NODE_PIN_MISMATCH',
          `failover node ${nodeUrl} pins (genesis=${genesis.slice(0, 12)}…, pvk=${pvk.slice(0, 12)}…) do not match the verified node`,
        );
      }
    }
    const info: PreflightInfo = {
      node: nodeUrl,
      chain_id: h.chain_id,
      network_id: typeof h.network_id === 'number' ? h.network_id : 1,
      genesis_hash: genesis,
      pvk_sha256: pvk,
      circuit_version: h.circuit_version,
      qc_phase: String(h.qc_phase ?? ''),
      height: Number(h.height ?? 0),
      finalized_height: Number(h.finalized_height ?? 0),
    };
    this.preflightInfo = info;
    this.log(
      `preflight: node=${info.node} chain_id=${info.chain_id} circuit_version=${info.circuit_version} ` +
        `genesis_hash=${info.genesis_hash} pvk_sha256=${info.pvk_sha256} height=${info.height} ` +
        `finalized_height=${info.finalized_height} qc_phase=${info.qc_phase}`,
    );
    return info;
  }

  /** Handle `X-LEC-Load: limit/shed`: switch to the advertised/nodes failover or stop. */
  private async failover(advertised: string | null | undefined): Promise<boolean> {
    const candidates: string[] = [];
    if (advertised) {
      try {
        candidates.push(normalizeNodeUrl(advertised, this.opts.allowInsecureLocalhost === true));
      } catch {
        /* untrusted advertised URL — ignore */
      }
    }
    for (const n of this.opts.nodes) {
      if (n !== this.currentNode && !candidates.includes(n)) candidates.push(n);
    }
    for (const cand of candidates) {
      try {
        const prevIndex = this.nodeIndex;
        const idx = this.opts.nodes.indexOf(cand);
        const target = idx >= 0 ? cand : this.currentNode;
        // Validate the candidate against the pinned genesis/pvk before switching.
        const saved = this.preflightInfo;
        this.preflightInfo = saved;
        const info = await this.probeNodePins(cand);
        if (info) {
          if (idx >= 0) this.nodeIndex = idx;
          this.failovers.push(cand);
          this.preflightInfo = saved;
          this.log(`failover: switched to ${cand} (X-LEC-Load limit/shed on ${this.currentNode})`);
          void prevIndex;
          return true;
        }
      } catch {
        /* try next candidate */
      }
    }
    return false;
  }

  private async probeNodePins(nodeUrl: string): Promise<boolean> {
    const { res, body } = await this.requestJson(nodeUrl, '/health');
    if (res.status !== 200 || !body || (body as HealthBody).ok !== true) return false;
    const h = body as HealthBody;
    let genesis: string;
    let pvk: string;
    try {
      genesis = assertHex64(h.genesis_hash, 'genesis');
      pvk = assertHex64(h.pvk_sha256, 'pvk');
    } catch {
      return false;
    }
    const pin = this.preflightInfo;
    if (!pin) return false;
    return genesis === pin.genesis_hash && pvk === pin.pvk_sha256 && h.chain_id === pin.chain_id;
  }

  /** Execute the mining loop. */
  async run(): Promise<MinerRunResult> {
    if (this.opts.mode === 'off') {
      this.log('mode=off: not mining (use --mode low|balanced to enable Light-PoW)');
      const pre = await this.preflight();
      return {
        mined: 0,
        blocks: [],
        stopped: 'mode-off',
        dryRun: this.opts.dryRun === true,
        preflight: pre,
        failovers: [],
        warnBackoffs: 0,
      };
    }
    const preflight = await this.preflight();
    const expectedGenesis = preflight.genesis_hash;
    const maxBlocks = this.opts.maxBlocks ?? Number.POSITIVE_INFINITY;
    const blocks: MinedBlockRecord[] = [];
    const dryRun = this.opts.dryRun === true;

    while (blocks.length < maxBlocks) {
      this.checkAborted();
      const tipOut = await this.requestJson(this.currentNode, '/v1/tip');
      const loadDecision = computeLoadPolicy(tipOut.res.headers.get('x-lec-load'), this.opts.baseIntervalMs, this.randomFn);
      if (loadDecision.kind === 'failover' || tipOut.res.status === 503) {
        const switched = await this.failover(tipOut.res.headers.get('x-lec-failover'));
        if (!switched) {
          throw new MinerError(
            'LOAD_LIMIT',
            `${loadDecision.reason} on ${this.currentNode} and no failover node is available`,
          );
        }
        continue;
      }
      if (loadDecision.kind === 'backoff') {
        this.warnBackoffs++;
        this.log(`warn: ${loadDecision.reason} → sleeping ${loadDecision.delayMs}ms`);
        await this.sleepFn(loadDecision.delayMs);
        if (this.warnBackoffs > 8) {
          throw new MinerError('LOAD_WARN_PERSISTENT', 'X-LEC-Load stayed warn after 8 × 2× backoff cycles');
        }
        continue;
      }
      if (tipOut.res.status !== 200 || !tipOut.body) {
        const errBody = tipOut.body as ErrorBody | null;
        throw new MinerError(
          'TIP_FAILED',
          `GET /v1/tip returned HTTP ${tipOut.res.status}${errBody?.error?.lec_code ? ` (${errBody.error.lec_code})` : ''}`,
        );
      }
      const headerGenesis = tipOut.res.headers.get('x-lec-genesis');
      if (headerGenesis && headerGenesis.toLowerCase() !== expectedGenesis) {
        throw new MinerError('GENESIS_MISMATCH', 'X-LEC-Genesis changed mid-run; refusing to mine');
      }
      const tip = tipOut.body as TipBody;
      assertHex64(tip.hash, 'tip.hash');
      assertHex64(tip.note_root, 'tip.note_root');
      assertHex64(tip.nullifier_root, 'tip.nullifier_root');
      assertHex64(tip.value_pools_root, 'tip.value_pools_root');
      assertHex64(tip.turnstile_root, 'tip.turnstile_root');
      assertHex64(tip.validator_set_root, 'tip.validator_set_root');

      const powOut = await this.requestJson(this.currentNode, '/v1/pow');
      const powLoad = computeLoadPolicy(powOut.res.headers.get('x-lec-load'), this.opts.baseIntervalMs, this.randomFn);
      if (powLoad.kind === 'failover' || powOut.res.status === 503) {
        const switched = await this.failover(powOut.res.headers.get('x-lec-failover'));
        if (!switched) throw new MinerError('LOAD_LIMIT', `${powLoad.reason} on /v1/pow`);
        continue;
      }
      if (powLoad.kind === 'backoff') {
        this.warnBackoffs++;
        this.log(`warn: ${powLoad.reason} → sleeping ${powLoad.delayMs}ms`);
        await this.sleepFn(powLoad.delayMs);
        continue;
      }
      if (powOut.res.status !== 200 || !powOut.body) {
        throw new MinerError('POW_INFO_FAILED', `GET /v1/pow returned HTTP ${powOut.res.status}`);
      }
      const pow = powOut.body as PowBody;
      if (pow.ok !== true || pow.genesis_hash.toLowerCase() !== expectedGenesis) {
        throw new MinerError('GENESIS_MISMATCH', '/v1/pow genesis_hash does not match the verified genesis');
      }
      if (pow.hash.toLowerCase() !== tip.hash.toLowerCase() || pow.next_height !== tip.height + 1) {
        // Tip moved between the two reads — retry.
        continue;
      }
      if (pow.chain_id !== preflight.chain_id) {
        throw new MinerError('CHAIN_MISMATCH', '/v1/pow chain_id does not match preflight');
      }

      // Phase 16D — pending MASP v3 items for a LECBLK5 block (best-effort; see method).
      const pendingMasp = await this.fetchPendingMaspItems(pow.hash, pow.next_height);

      const nowSec = this.nowFn();
      const parentTs = BigInt(tip.timestamp);
      const timestamp = BigInt(Math.max(nowSec, tip.timestamp + 1));
      if (timestamp > BigInt(nowSec) + BigInt(MAX_FUTURE_DRIFT_SECONDS)) {
        throw new MinerError(
          'CLOCK_SKEW',
          `parent timestamp ${tip.timestamp} is ahead of local clock ${nowSec}; refusing to mine a future block`,
        );
      }
      const address = this.opts.address ?? 'byoc-miner';
      const header: LightPowHeader = {
        version: CLOUD_HEADER_VERSION,
        networkId: pow.network_id,
        height: BigInt(pow.next_height),
        prevHash: fromHex(tip.hash),
        timestamp,
        noteRoot: fromHex(tip.note_root),
        nullifierRoot: fromHex(tip.nullifier_root),
        valuePoolsRoot: fromHex(tip.value_pools_root),
        turnstileRoot: fromHex(tip.turnstile_root),
        validatorSetRoot: fromHex(tip.validator_set_root),
        noteTreeSize: BigInt(tip.note_tree_size),
        nullifierTreeSize: BigInt(tip.nullifier_tree_size),
        feeStep: BigInt(tip.fee_step),
        circuitVersion: pow.circuit_version,
        minerPk: sha256(utf8Encode(`LEC_BYOC_MINER_PK:${address}`)),
        payoutAddrHash: sha256(utf8Encode(`LEC_BYOC_PAYOUT:${address}`)),
        target: BigInt(pow.expected_target),
        nonce: 0n,
      };
      if (parentTs > timestamp) throw new MinerError('BAD_TIMESTAMP', 'computed timestamp behind parent');

      const solveStart = Date.now();
      let solved;
      try {
        solved = await solveLightPow(
          header,
          { genesisHash: expectedGenesis, chainId: preflight.chain_id },
          {
            maxIterations: this.opts.maxHashAttempts,
            yieldEvery: 1024,
            onBatch: () => this.sleepFn(0),
          },
        );
      } catch (err) {
        if (err instanceof Error && err.name === 'LecError' && (err as { lecCode?: string }).lecCode === 'E-1110') {
          // Target/header rejected before solving — refresh the tip.
          continue;
        }
        throw err;
      }
      const solveMs = Date.now() - solveStart;
      const minedHeader: LightPowHeader = { ...header, nonce: solved.nonce };
      let wire: Uint8Array;
      try {
        wire =
          pendingMasp.length > 0
            ? encodeBlockWire(minedHeader, [], [], [], [], pendingMasp)
            : encodeBlockWire(minedHeader, []);
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        this.log(`pending: LECBLK5 encoding rejected (${msg}) — refreshing work instead of dropping pending items`);
        continue;
      }
      this.log(
        `solved block height=${header.height.toString()} target=${header.target.toString()} ` +
          `nonce=${solved.nonce.toString()} attempts=${solved.iterations} ms=${solveMs} hash=${solved.hashHex}`,
      );
      if (dryRun) {
        this.log(`dry-run: would POST /v1/block (${wire.length} B) hash=${solved.hashHex} nonce=${solved.nonce}`);
        return {
          mined: 0,
          blocks: [],
          stopped: 'dry-run',
          dryRun: true,
          preflight,
          failovers: [...this.failovers],
          warnBackoffs: this.warnBackoffs,
        };
      }

      const submitRes = await this.submitBlock(this.currentNode, wire);
      if (submitRes.accepted) {
        const rec: MinedBlockRecord = {
          height: pow.next_height,
          hash: solved.hashHex,
          nonce: solved.nonce.toString(),
          attempts: solved.iterations,
          solveMs,
          target: header.target.toString(),
          node: this.currentNode,
        };
        blocks.push(rec);
        this.log(`accepted: height=${rec.height} hash=${rec.hash} (${blocks.length}/${Number.isFinite(maxBlocks) ? maxBlocks : '∞'})`);
        if (blocks.length >= maxBlocks) break;
        // `low` mode paces blocks; `balanced` mines back-to-back.
        if (this.opts.mode === 'low' && this.opts.baseIntervalMs > 0) {
          await this.sleepFn(this.opts.baseIntervalMs);
        }
      } else if (submitRes.retry) {
        this.log(`retry: ${submitRes.reason}`);
        if (submitRes.retry === 'failover') {
          const switched = await this.failover(submitRes.failoverUrl);
          if (!switched) throw new MinerError('LOAD_LIMIT', `${submitRes.reason}; no failover node available`);
        } else if (submitRes.retry === 'backoff') {
          await this.sleepFn(submitRes.delayMs ?? this.opts.baseIntervalMs);
        }
        continue;
      }
    }

    return {
      mined: blocks.length,
      blocks,
      stopped: this.opts.signal?.aborted ? 'aborted' : 'max-blocks',
      dryRun,
      preflight,
      failovers: [...this.failovers],
      warnBackoffs: this.warnBackoffs,
    };
  }

  private async submitBlock(
    nodeUrl: string,
    wire: Uint8Array,
  ): Promise<
    | { accepted: true; body: Record<string, unknown> }
    | { accepted: false; retry: 'refresh' | 'backoff' | 'failover'; reason: string; delayMs?: number; failoverUrl?: string }
    | { accepted: false; retry?: undefined; reason: string }
  > {
    let res: Response;
    try {
      res = await this.fetchFn(new URL('/v1/block', nodeUrl).toString(), {
        method: 'POST',
        headers: { 'content-type': 'application/lec-block', accept: 'application/json' },
        body: wire as unknown as BodyInit,
      });
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      return { accepted: false, retry: 'backoff', reason: `network error: ${msg}` };
    }
    const text = await res.text();
    let body: Record<string, unknown> | null = null;
    try {
      body = text ? (JSON.parse(text) as Record<string, unknown>) : null;
    } catch {
      body = null;
    }
    const load = computeLoadPolicy(res.headers.get('x-lec-load'), this.opts.baseIntervalMs, this.randomFn);
    const errBody = (body ?? {}) as ErrorBody;
    const lecCode = errBody.error?.lec_code;
    const message = errBody.error?.message ?? `HTTP ${res.status}`;
    if (res.status === 202 || res.status === 200) {
      return { accepted: true, body: body ?? {} };
    }
    if (res.status === 503 || lecCode === 'E-1102' || load.kind === 'failover') {
      return {
        accepted: false,
        retry: 'failover',
        reason: `${lecCode ?? 'E-1102'}: ${message}`,
        failoverUrl: res.headers.get('x-lec-failover') ?? undefined,
      };
    }
    if (lecCode === 'E-1110' || lecCode === 'E-1105') {
      // Stale target/timestamp or parent moved (another miner won) — refresh and retry.
      return { accepted: false, retry: 'refresh', reason: `${lecCode}: ${message}` };
    }
    if (load.kind === 'backoff') {
      return { accepted: false, retry: 'backoff', reason: `X-LEC-Load warn: ${message}`, delayMs: load.delayMs };
    }
    return { accepted: false, reason: `${lecCode ?? `HTTP_${res.status}`}: ${message}` };
  }
}

// ───────────────────────────── CLI ─────────────────────────────

export interface CliArgs {
  help: boolean;
  nodes: string[];
  address: string;
  mode: MinerMode;
  maxBlocks?: number;
  dryRun: boolean;
  expectGenesisHash?: string;
  expectPvkSha256?: string;
  baseIntervalMs: number;
  allowInsecureLocalhost: boolean;
  json: boolean;
}

export const CLI_HELP = `byoc-miner — Cloud-LEC LEC-Light-PoW miner (zero server credentials)

Usage:
  byoc-miner --node <https://node.example.org> [--node <backup url>] [options]

Options:
  --node <url>               Cloud-LEC Worker origin (repeatable; https only,
                             http://127.0.0.1 requires --allow-insecure-localhost)
  --address <string>         payout address label (minerPk/payoutAddrHash derived from it)
  --mode off|low|balanced    CPU preset (default: low; balanced is opt-in)
  --max-blocks <N>           stop after N accepted blocks
  --dry-run                  full preflight + solve, print the block, do NOT POST
  --expect-genesis <hex64>   refuse to mine unless /health genesis_hash matches
  --expect-pvk <hex64>       refuse to mine unless /health pvk_sha256 matches
  --base-interval-ms <N>     pacing interval for low mode + warn backoff (default 250)
  --allow-insecure-localhost allow http://127.0.0.1 / http://localhost (dev only)
  --json                     print the final summary as JSON
  --help                     show this help

This miner holds NO database URL, NO admin and NO service-role key; it only talks
to the node's public /health, /v1/tip, /v1/pow, /v1/work and /v1/block endpoints.
`;

export function parseCliArgs(argv: readonly string[]): CliArgs {
  const out: CliArgs = {
    help: false,
    nodes: [],
    address: 'byoc-miner',
    mode: 'low',
    dryRun: false,
    baseIntervalMs: 250,
    allowInsecureLocalhost: false,
    json: false,
  };
  const need = (i: number, flag: string): string => {
    const v = argv[i + 1];
    if (v === undefined || v.startsWith('--')) throw new MinerError('BAD_ARGS', `${flag} requires a value`);
    return v;
  };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i]!;
    switch (a) {
      case '--help':
      case '-h':
        out.help = true;
        break;
      case '--node':
        out.nodes.push(need(i, a));
        i++;
        break;
      case '--address':
        out.address = need(i, a);
        i++;
        break;
      case '--mode': {
        const m = need(i, a);
        if (m !== 'off' && m !== 'low' && m !== 'balanced') throw new MinerError('BAD_ARGS', `--mode must be off|low|balanced`);
        out.mode = m;
        i++;
        break;
      }
      case '--max-blocks': {
        const n = Number(need(i, a));
        if (!Number.isInteger(n) || n < 1) throw new MinerError('BAD_ARGS', '--max-blocks must be a positive integer');
        out.maxBlocks = n;
        i++;
        break;
      }
      case '--dry-run':
        out.dryRun = true;
        break;
      case '--expect-genesis':
        out.expectGenesisHash = need(i, a).toLowerCase();
        if (!HEX64.test(out.expectGenesisHash)) throw new MinerError('BAD_ARGS', '--expect-genesis must be 64 hex chars');
        i++;
        break;
      case '--expect-pvk':
        out.expectPvkSha256 = need(i, a).toLowerCase();
        if (!HEX64.test(out.expectPvkSha256)) throw new MinerError('BAD_ARGS', '--expect-pvk must be 64 hex chars');
        i++;
        break;
      case '--base-interval-ms': {
        const n = Number(need(i, a));
        if (!Number.isFinite(n) || n < 0) throw new MinerError('BAD_ARGS', '--base-interval-ms must be >= 0');
        out.baseIntervalMs = n;
        i++;
        break;
      }
      case '--allow-insecure-localhost':
        out.allowInsecureLocalhost = true;
        break;
      case '--json':
        out.json = true;
        break;
      default:
        throw new MinerError('BAD_ARGS', `unknown argument: ${a}`);
    }
  }
  if (!out.help && out.nodes.length === 0) {
    throw new MinerError('BAD_ARGS', '--node <url> is required (see --help)');
  }
  return out;
}

export function buildMinerFromArgs(args: CliArgs, overrides: Partial<ByocMinerOptions> = {}): ByocMiner {
  return new ByocMiner({
    nodes: args.nodes,
    allowInsecureLocalhost: args.allowInsecureLocalhost,
    address: args.address,
    mode: args.mode,
    ...(args.maxBlocks !== undefined ? { maxBlocks: args.maxBlocks } : {}),
    dryRun: args.dryRun,
    ...(args.expectGenesisHash ? { expectGenesisHash: args.expectGenesisHash } : {}),
    ...(args.expectPvkSha256 ? { expectPvkSha256: args.expectPvkSha256 } : {}),
    baseIntervalMs: args.baseIntervalMs,
    ...overrides,
  });
}

async function cliMain(argv: readonly string[]): Promise<number> {
  let args: CliArgs;
  try {
    args = parseCliArgs(argv);
  } catch (err) {
    process.stderr.write(`${err instanceof Error ? err.message : String(err)}\n`);
    return 2;
  }
  if (args.help) {
    process.stdout.write(CLI_HELP);
    return 0;
  }
  try {
    const miner = buildMinerFromArgs(args, {
      logger: args.json ? () => {} : (line) => process.stdout.write(`${line}\n`),
    });
    const result = await miner.run();
    if (args.json) process.stdout.write(`${JSON.stringify(result)}\n`);
    else {
      process.stdout.write(
        `done: mined=${result.mined} stopped=${result.stopped}` +
          ` genesis_hash=${result.preflight.genesis_hash} pvk_sha256=${result.preflight.pvk_sha256}\n`,
      );
    }
    return 0;
  } catch (err) {
    process.stderr.write(`${err instanceof Error ? err.message : String(err)}\n`);
    return 1;
  }
}

const isEntrypoint =
  typeof process !== 'undefined' &&
  Array.isArray(process.argv) &&
  process.argv[1] !== undefined &&
  (process.argv[1].endsWith('byoc-miner.ts') ||
    process.argv[1].endsWith('byoc-miner.mjs') ||
    process.argv[1].endsWith('byoc-miner.js'));

if (isEntrypoint && typeof process !== 'undefined' && typeof process.exit === 'function') {
  void cliMain(process.argv.slice(2)).then((code) => {
    process.exitCode = code;
  });
}
