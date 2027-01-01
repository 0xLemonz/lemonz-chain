/**
 * Phase 7 Wave 2 — `src/peer-selector.ts`
 *
 * Stateless, testable weighted-random anti-spoof `PeerCard` selection + failover
 * for the Cloud Miner Worker (blueprint §5.4–§5.6 + Suçuk `#600` checklist).
 *
 * Security invariants enforced on every candidate card before any network I/O:
 *  - `validatePeerCardWithSignature(card, {now, genesisHash, chainId, expectedNetworkId})`
 *    (Ed25519 signature, expiry, TTL, quorum-age bounds, small-order key blocklist);
 *  - `card.pvk_sha256 === pins.pvkSha256` (never mine across a different circuit);
 *  - `card.solo_admission?.enabled === true` (explicit node opt-in only);
 *  - `isHttpsOrigin(card.url)` + `validatePeerUrl` + explicit IPv4/IPv6 SSRF check
 *    (private / loopback / link-local / CGNAT / `::ffff:` / `6to4` / `Teredo` / IP literals);
 *  - probe `GET <origin>/v1/work` with `redirect: 'error'`, `credentials: 'omit'`,
 *    `AbortSignal.timeout(3000)`, capped response reads (`readCappedText` ≤ 4 KiB),
 *    zero retries on the same node, at most `MAX_PROBES = 3` nodes per tick.
 *
 * Anti-spoof ranking:
 *   score(h) = knownMaxPct(h)/100 + 0.35 · noise(HMAC-SHA256(minerId, node_id ‖ ⌊now/300⌋))
 *              + 0.25 · clamp(4·ewmaErrorRate + ewmaRttMs/1000, 0, 1)
 * `noise()` is a fresh per-5-minute hash, so a lying "0% load" node only takes its
 * weighted share and can never lock the selection to the minimum self-reported load.
 * EWMA latency + 429/503 error-rate feedback (`health`) is supplied by the stateful
 * Alarm-Boost `MinerDO`; in the stateless Cron-only regime the ranking is noise-only
 * and real 429/503/timeout/warn failures observed in the same tick cause immediate
 * failover to the next candidate.
 */

import { fromHex, isHexOfLength, toHex, utf8Encode } from './crypto';
import {
  isForbiddenAddress,
  isIpLiteralHost,
  validatePeerCardWithSignature,
  validatePeerUrl,
  type PeerCard,
} from './peer-card';
import { MAX_FUTURE_DRIFT_SECONDS, MAX_TARGET_U64 } from './light-pow';
import {
  LOAD_WARN_RATIO,
  MAX_PROBES,
  MAX_WORK_RESPONSE_BYTES,
  PEER_SELECT_EWMA_WEIGHT,
  PEER_SELECT_NOISE_WEIGHT,
  PROBE_TIMEOUT_MS,
  type LoadState,
} from './types';

// ───────────────────────────── Pins & types ─────────────────────────────

export interface SelectorPins {
  genesisHash: string;
  chainId: string;
  networkId?: number;
  pvkSha256: string;
  circuitVersion?: number;
  /** Wave 5: optional allowlist of 64-hex node_id pubkeys (comma list from `PINNED_PUBKEYS`). */
  pinnedPubkeys?: readonly string[];
}

export interface QuotaHeaderParse {
  read: number;
  write: number;
  req: number;
  solo: number;
  reset?: number;
  maxPct: number;
}

export interface NodeHealth {
  /** Observed/quota percentage (0..100) used in the ranking score. */
  maxPct?: number;
  /** EWMA of 429/503/timeout failures (0..1). */
  ewmaErrorRate?: number;
  /** EWMA of probe round-trip latency in ms. */
  ewmaRttMs?: number;
}

export interface RankedCandidate {
  card: PeerCard;
  score: number;
  noise: number;
}

export interface RejectedCard {
  node_id?: string;
  url?: string;
  reason: string;
}

export interface WorkBodyShape {
  ok?: boolean;
  chain_id: string;
  network_id?: number;
  genesis_hash: string;
  pvk_sha256: string;
  circuit_version: number;
  height: number;
  next_height: number;
  hash: string;
  prev_hash: string;
  timestamp: number;
  expected_target: string;
  [key: string]: unknown;
}

export interface ProbeResult {
  card: PeerCard;
  /** HTTP status if a response was received. */
  status?: number;
  healthy: boolean;
  ok: boolean;
  reason?: string;
  permanentReject?: boolean;
  load?: string;
  quota?: QuotaHeaderParse | null;
  maxPct?: number;
  body?: unknown;
  rttMs: number;
}

export interface SelectWorkOptions {
  fetchImpl?: (input: string, init?: RequestInit) => Promise<Response>;
  nowMs?: () => number;
  timeoutMs?: number;
  /** Cards excluded for the rest of this tick (failover set). */
  excluded?: ReadonlySet<string>;
  /** Stateful EWMA health from `MinerDO` (Alarm-Boost). */
  health?: Readonly<Record<string, NodeHealth>> | ReadonlyMap<string, NodeHealth>;
  /** Override max probes (tests); hard-capped to MAX_PROBES. */
  maxProbes?: number;
  logger?: (line: string) => void;
}

export interface SelectWorkResult {
  node: ProbeResult | null;
  probes: ProbeResult[];
  rejected: RejectedCard[];
  ranked: RankedCandidate[];
}

// ───────────────────────────── URL / SSRF guards ─────────────────────────────

/** Strict https origin check: https, no credentials, no path/query/hash. */
export function isHttpsOrigin(value: string): boolean {
  try {
    const u = new URL(value);
    if (u.protocol !== 'https:') return false;
    if (u.username || u.password) return false;
    if ((u.pathname && u.pathname !== '/') || u.search || u.hash) return false;
    return Boolean(u.hostname);
  } catch {
    return false;
  }
}

/**
 * Full SSRF check for a candidate card URL. Combines the strict origin check with
 * `validatePeerUrl` (https only, port 443, no credentials, script paths rejected,
 * IP literals rejected, forbidden host suffixes rejected) and an explicit
 * private/loopback/link-local/CGNAT/`::ffff:`/`6to4`/`Teredo` address check for
 * any IPv4/IPv6 literal form.
 */
function assertSsrfSafeHost(url: URL): void {
  const host = url.hostname.replace(/^\[|\]$/g, '');
  if (isIpLiteralHost(host) || host.includes(':')) {
    if (isForbiddenAddress(host)) {
      throw new Error(`SSRF guard: forbidden address ${host}`);
    }
    // Even a "public" IP literal is rejected: nodes/registries are DNS hosts only.
    throw new Error(`SSRF guard: IP literal host not allowed (${host})`);
  }
}

export function assertAllowedPeerOrigin(urlStr: string): URL {
  if (!isHttpsOrigin(urlStr)) {
    throw new Error('peer url must be a bare https origin (no path/query/credentials)');
  }
  const url = validatePeerUrl(urlStr);
  assertSsrfSafeHost(url);
  return url;
}

/**
 * SSRF guard for the static peer-registry URL (`PEERS_REGISTRY_URL`): https only, port
 * 443, no credentials, DNS host (no IP literals / loopback / internal suffixes), and no
 * script/wasm path. Unlike PeerCard origins a data path (e.g. `/peers.json`) is allowed.
 */
export function assertAllowedRegistryUrl(urlStr: string): URL {
  const url = validatePeerUrl(urlStr);
  assertSsrfSafeHost(url);
  return url;
}

// ───────────────────────────── Header parsing ─────────────────────────────

/** Parse `X-LEC-Quota: read=<pct>;write=<pct>;req=<pct>;solo=<pct>;reset=<unix>`. */
export function parseQuotaHeader(value: string | null | undefined): QuotaHeaderParse | null {
  if (typeof value !== 'string' || value.trim() === '') return null;
  const out: Partial<QuotaHeaderParse> = {};
  for (const part of value.split(';')) {
    const [k, v] = part.split('=').map((s) => (s === undefined ? '' : s.trim()));
    if (!k || v === undefined || v === '') continue;
    if (k === 'read' || k === 'write' || k === 'req' || k === 'solo') {
      if (!/^\d{1,3}$/.test(v)) return null;
      const n = Number(v);
      if (!Number.isSafeInteger(n) || n < 0 || n > 100) return null;
      out[k] = n;
    } else if (k === 'reset') {
      if (!/^\d{1,12}$/.test(v)) return null;
      const n = Number(v);
      if (!Number.isSafeInteger(n) || n < 0) return null;
      out.reset = n;
    }
  }
  if (
    out.read === undefined ||
    out.write === undefined ||
    out.req === undefined ||
    out.solo === undefined ||
    out.reset === undefined
  ) {
    return null;
  }
  // P0-1: `solo` is the share of the per-node SOLO_REQ_CAP (6,500 req/day) that the server
  // gates only on `/v1/work`; it is NOT account-wide load (X-LEC-Load derives from
  // quotaRatios() against REQUESTS_LIMIT=100,000). Keep `solo` for observability/UI but
  // never let it feed the client-side health gate (matches EdgeHeaders.kt:60 on Android).
  const maxPct = Math.max(out.read, out.write, out.req);
  return { read: out.read, write: out.write, req: out.req, solo: out.solo, reset: out.reset, maxPct };
}

/** Normalise `X-LEC-Load`; unknown values fail closed to `limit`. */
export function parseLoadHeader(value: string | null | undefined): LoadState | 'limit' {
  const v = (value ?? '').trim().toLowerCase();
  if (v === 'ok') return 'ok';
  if (v === 'warn') return 'warn';
  if (v === 'limit') return 'limit';
  if (v === 'shed' || v === 'paused') return 'shed';
  return 'limit';
}

// ───────────────────────────── Work body validation ─────────────────────────────

const HEX64 = /^[0-9a-f]{64}$/;
const DECIMAL = /^\d{1,80}$/;

export interface WorkValidation {
  ok: boolean;
  reason?: string;
  /** True when genesis/pvk/chain/circuit pins disagree (permanent rejection for the tick). */
  pinMismatch?: boolean;
}

/** Pre-hash validation of a `GET /v1/work` body (blueprint §5.2 #594). */
export function validateWorkBody(body: unknown, pins: SelectorPins, nowSec: number): WorkValidation {
  if (body === null || typeof body !== 'object' || Array.isArray(body)) {
    return { ok: false, reason: 'work_body_not_object' };
  }
  const b = body as Record<string, unknown>;
  const hex = (v: unknown): v is string => typeof v === 'string' && HEX64.test(v.toLowerCase());
  if (!hex(b.genesis_hash) || b.genesis_hash.toLowerCase() !== pins.genesisHash.toLowerCase()) {
    return { ok: false, reason: 'genesis_mismatch', pinMismatch: true };
  }
  if (!hex(b.pvk_sha256) || b.pvk_sha256.toLowerCase() !== pins.pvkSha256.toLowerCase()) {
    return { ok: false, reason: 'pvk_mismatch', pinMismatch: true };
  }
  if (typeof b.chain_id !== 'string' || b.chain_id !== pins.chainId) {
    return { ok: false, reason: 'chain_mismatch', pinMismatch: true };
  }
  const expectedCircuit = pins.circuitVersion ?? 3;
  if (b.circuit_version !== expectedCircuit) {
    return { ok: false, reason: 'circuit_version_mismatch', pinMismatch: true };
  }
  if (pins.networkId !== undefined && b.network_id !== pins.networkId) {
    return { ok: false, reason: 'network_mismatch', pinMismatch: true };
  }
  if (typeof b.height !== 'number' || !Number.isSafeInteger(b.height) || b.height < 0) {
    return { ok: false, reason: 'bad_height' };
  }
  if (b.next_height !== b.height + 1) {
    return { ok: false, reason: 'bad_next_height' };
  }
  if (!hex(b.hash)) return { ok: false, reason: 'bad_hash' };
  if (!hex(b.prev_hash)) return { ok: false, reason: 'bad_prev_hash' };
  if (typeof b.expected_target !== 'string' || !DECIMAL.test(b.expected_target)) {
    return { ok: false, reason: 'bad_expected_target' };
  }
  let target: bigint;
  try {
    target = BigInt(b.expected_target);
  } catch {
    return { ok: false, reason: 'bad_expected_target' };
  }
  if (target <= 0n || target > MAX_TARGET_U64) {
    return { ok: false, reason: 'expected_target_out_of_range' };
  }
  if (typeof b.timestamp !== 'number' || !Number.isSafeInteger(b.timestamp) || b.timestamp < 0) {
    return { ok: false, reason: 'bad_timestamp' };
  }
  if (b.timestamp > nowSec + MAX_FUTURE_DRIFT_SECONDS) {
    return { ok: false, reason: 'timestamp_too_far_future' };
  }
  return { ok: true };
}

// ───────────────────────────── Weighted-random anti-spoof ranking ─────────────────────────────

export interface HmacLike {
  (key: Uint8Array, message: Uint8Array): Promise<Uint8Array>;
}

async function webcryptoHmacSha256(key: Uint8Array, message: Uint8Array): Promise<Uint8Array> {
  const k = await crypto.subtle.importKey('raw', key, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  return new Uint8Array(await crypto.subtle.sign('HMAC', k, message));
}

/**
 * `noise = uint32(HMAC-SHA256(minerId, node_id || floor(nowSec/300))) / 2^32` in [0,1).
 * A fresh bucket every 5 minutes makes the order unpredictable per epoch.
 */
export async function weightedNoise(
  minerId: string,
  nodeIdHex: string,
  nowSec: number,
  hmac: HmacLike = webcryptoHmacSha256,
): Promise<number> {
  const bucket = Math.floor(nowSec / 300);
  const nodeBytes = isHexOfLength(nodeIdHex, 32) ? fromHex(nodeIdHex) : utf8Encode(nodeIdHex);
  const bucketBytes = utf8Encode(String(bucket));
  const msg = new Uint8Array(nodeBytes.length + bucketBytes.length);
  msg.set(nodeBytes, 0);
  msg.set(bucketBytes, nodeBytes.length);
  const mac = await hmac(utf8Encode(minerId), msg);
  const u32 = ((mac[0]! << 24) | (mac[1]! << 16) | (mac[2]! << 8) | mac[3]!) >>> 0;
  return u32 / 0x1_0000_0000;
}

/** EWMA penalty term: `clamp(4·ewmaErrorRate + ewmaRttMs/1000, 0, 1)`. */
export function ewmaPenalty(health: NodeHealth | undefined): number {
  if (!health) return 0;
  const err = Number.isFinite(health.ewmaErrorRate) ? Math.max(0, health.ewmaErrorRate ?? 0) : 0;
  const rtt = Number.isFinite(health.ewmaRttMs) ? Math.max(0, health.ewmaRttMs ?? 0) : 0;
  return Math.min(1, Math.max(0, 4 * err + rtt / 1000));
}

/**
 * `score = knownMaxPct/100 + 0.35·noise + 0.25·ewmaPenalty` (lower is better).
 * Never a function of the node's current self-reported load alone.
 */
export function computeRankScore(knownMaxPct: number, noise: number, health?: NodeHealth): number {
  const pct = Number.isFinite(knownMaxPct) ? Math.min(100, Math.max(0, knownMaxPct)) : 100;
  return pct / 100 + PEER_SELECT_NOISE_WEIGHT * noise + PEER_SELECT_EWMA_WEIGHT * ewmaPenalty(health);
}

function healthFor(
  map: SelectWorkOptions['health'],
  nodeId: string,
): NodeHealth | undefined {
  if (!map) return undefined;
  if (typeof (map as ReadonlyMap<string, NodeHealth>).get === 'function') {
    return (map as ReadonlyMap<string, NodeHealth>).get(nodeId);
  }
  return (map as Readonly<Record<string, NodeHealth>>)[nodeId];
}

/**
 * Validate every card against pins/SSRF rules and rank the survivors by the
 * weighted-random score. Invalid cards are rejected fail-closed (never skipped
 * silently) and reported in `rejected`.
 */
export async function rankCandidates(
  cards: readonly unknown[],
  pins: SelectorPins,
  minerId: string,
  nowSec: number,
  opts: SelectWorkOptions = {},
): Promise<{ ranked: RankedCandidate[]; rejected: RejectedCard[] }> {
  const rejected: RejectedCard[] = [];
  const valid: PeerCard[] = [];
  for (const raw of cards) {
    const maybe = raw && typeof raw === 'object' ? (raw as Record<string, unknown>) : {};
    const nodeId = typeof maybe.node_id === 'string' ? maybe.node_id.toLowerCase() : undefined;
    const url = typeof maybe.url === 'string' ? maybe.url : undefined;
    try {
      const card = await validatePeerCardWithSignature(raw, {
        now: nowSec,
        genesisHash: pins.genesisHash,
        chainId: pins.chainId,
        ...(pins.networkId !== undefined ? { expectedNetworkId: pins.networkId } : {}),
      });
      if (!isHexOfLength(card.pvk_sha256, 32) || card.pvk_sha256.toLowerCase() !== pins.pvkSha256.toLowerCase()) {
        rejected.push({ node_id: card.node_id, url: card.url, reason: 'pvk_sha256_mismatch' });
        continue;
      }
      if (pins.pinnedPubkeys && pins.pinnedPubkeys.length > 0 && !pins.pinnedPubkeys.includes(card.node_id.toLowerCase())) {
        rejected.push({ node_id: card.node_id, url: card.url, reason: 'pubkey_not_pinned' });
        continue;
      }
      if (card.solo_admission?.enabled !== true) {
        rejected.push({ node_id: card.node_id, url: card.url, reason: 'solo_admission_disabled' });
        continue;
      }
      assertAllowedPeerOrigin(card.url);
      if (opts.excluded && opts.excluded.has(card.node_id)) continue;
      valid.push(card);
    } catch (err) {
      rejected.push({
        ...(nodeId ? { node_id: nodeId } : {}),
        ...(url ? { url } : {}),
        reason: err instanceof Error ? err.message : String(err),
      });
    }
  }
  const ranked: RankedCandidate[] = [];
  for (const card of valid) {
    const noise = await weightedNoise(minerId, card.node_id, nowSec);
    const h = healthFor(opts.health, card.node_id);
    const score = computeRankScore(h?.maxPct ?? 0, noise, h);
    ranked.push({ card, score, noise });
  }
  ranked.sort((a, b) => (a.score === b.score ? a.card.node_id.localeCompare(b.card.node_id) : a.score - b.score));
  return { ranked, rejected };
}

// ───────────────────────────── Capped response reader ─────────────────────────────

async function readCappedText(res: Response, maxBytes: number): Promise<{ ok: true; text: string } | { ok: false; reason: string }> {
  const body = (res as unknown as { body?: ReadableStream<Uint8Array> | null }).body;
  if (body && typeof body.getReader === 'function') {
    const reader = body.getReader();
    const chunks: Uint8Array[] = [];
    let total = 0;
    try {
      for (;;) {
        const { done, value } = await reader.read();
        if (done) break;
        if (value && value.byteLength > 0) {
          total += value.byteLength;
          if (total > maxBytes) {
            try {
              await reader.cancel();
            } catch {
              /* best effort */
            }
            return { ok: false, reason: 'response_too_large' };
          }
          chunks.push(value);
        }
      }
    } finally {
      try {
        reader.releaseLock();
      } catch {
        /* already released */
      }
    }
    const out = new Uint8Array(total);
    let off = 0;
    for (const c of chunks) {
      out.set(c, off);
      off += c.byteLength;
    }
    return { ok: true, text: new TextDecoder().decode(out) };
  }
  const buf = new Uint8Array(await res.arrayBuffer());
  if (buf.byteLength > maxBytes) return { ok: false, reason: 'response_too_large' };
  return { ok: true, text: new TextDecoder().decode(buf) };
}

// ───────────────────────────── Probe ─────────────────────────────

interface TimeoutSignal {
  signal: AbortSignal;
  /** Releases the fallback timer handle (no-op when `AbortSignal.timeout` is used). */
  clear: () => void;
}

function makeTimeoutSignal(ms: number): TimeoutSignal {
  // Always a bounded AbortSignal (3,000 ms by default); zero retries on the same node.
  if (typeof AbortSignal !== 'undefined' && typeof AbortSignal.timeout === 'function') {
    return { signal: AbortSignal.timeout(ms), clear: () => undefined };
  }
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(new Error('probe timeout')), ms);
  return { signal: ctrl.signal, clear: () => clearTimeout(timer) };
}

/**
 * Probe one node's `GET <origin>/v1/work`.
 * `redirect: 'error'` + `credentials: 'omit'` + `AbortSignal.timeout(3000)` +
 * capped body read; any failure marks the node unhealthy for this tick.
 */
export async function probeWork(
  card: PeerCard,
  pins: SelectorPins,
  minerId: string,
  nowSec: number,
  opts: SelectWorkOptions = {},
): Promise<ProbeResult> {
  const t0 = opts.nowMs ? opts.nowMs() : Date.now();
  const rtt = () => Math.max(0, Math.round((opts.nowMs ? opts.nowMs() : Date.now()) - t0));
  let origin: URL;
  try {
    origin = assertAllowedPeerOrigin(card.url);
  } catch (err) {
    return {
      card,
      healthy: false,
      ok: false,
      permanentReject: true,
      reason: err instanceof Error ? err.message : String(err),
      rttMs: rtt(),
    };
  }
  const fetchImpl = opts.fetchImpl ?? ((input: string, init?: RequestInit) => fetch(input, init));
  const timeoutMs = Math.min(Math.max(1, opts.timeoutMs ?? PROBE_TIMEOUT_MS), PROBE_TIMEOUT_MS);
  const workUrl = `${origin.origin}/v1/work`;
  const timeout = makeTimeoutSignal(timeoutMs);
  let res: Response;
  try {
    res = await fetchImpl(workUrl, {
      method: 'GET',
      redirect: 'error',
      credentials: 'omit',
      headers: { accept: 'application/json', 'X-LEC-Miner-Id': minerId },
      signal: timeout.signal,
    });
  } catch (err) {
    const msg = err instanceof Error ? `${err.name}: ${err.message}` : String(err);
    const isRedirect = /redirect/i.test(msg);
    const isAbort = /abort|timeout/i.test(msg);
    return {
      card,
      healthy: false,
      ok: false,
      permanentReject: isRedirect,
      reason: isRedirect ? 'redirect_forbidden' : isAbort ? 'timeout' : 'network_error',
      rttMs: rtt(),
    };
  } finally {
    timeout.clear();
  }
  const rttMs = rtt();
  // Defensive: even if the fetch implementation ignored `redirect: 'error'`, 3xx is permanent reject.
  if (res.status >= 300 && res.status < 400) {
    return { card, status: res.status, healthy: false, ok: false, permanentReject: true, reason: 'redirect_forbidden', rttMs };
  }
  if (res.status !== 200) {
    return {
      card,
      status: res.status,
      healthy: false,
      ok: false,
      reason: `http_${res.status}`,
      rttMs,
    };
  }
  let text: string;
  try {
    const capped = await readCappedText(res, MAX_WORK_RESPONSE_BYTES);
    if (!capped.ok) {
      return { card, status: res.status, healthy: false, ok: false, reason: capped.reason, rttMs };
    }
    text = capped.text;
  } catch {
    return { card, status: res.status, healthy: false, ok: false, reason: 'body_read_error', rttMs };
  }
  let body: unknown;
  try {
    body = text.length > 0 ? JSON.parse(text) : null;
  } catch {
    return { card, status: res.status, healthy: false, ok: false, reason: 'bad_json', rttMs };
  }
  const v = validateWorkBody(body, pins, nowSec);
  if (!v.ok) {
    return {
      card,
      status: res.status,
      healthy: false,
      ok: false,
      permanentReject: v.pinMismatch === true,
      reason: v.reason ?? 'invalid_work_body',
      body,
      rttMs,
    };
  }
  const load = parseLoadHeader(res.headers.get('x-lec-load'));
  const quota = parseQuotaHeader(res.headers.get('x-lec-quota'));
  if (!quota) {
    return { card, status: res.status, healthy: false, ok: false, load, quota: null, reason: 'bad_quota_header', body, rttMs };
  }
  const belowWarn = quota.maxPct < Math.round(LOAD_WARN_RATIO * 100); // < 65%
  const healthy = load === 'ok' && belowWarn;
  return {
    card,
    status: res.status,
    healthy,
    ok: true,
    ...(healthy ? {} : { reason: load !== 'ok' ? `load_${load}` : 'load_warn' }),
    load,
    quota,
    maxPct: quota.maxPct,
    body,
    rttMs,
  };
}

// ───────────────────────────── Selection + failover ─────────────────────────────

/**
 * Pick the work node for this tick: validate + rank cards, then probe at most
 * `MAX_PROBES = 3` candidates in weighted-random order (each node at most once,
 * zero retry on the same node) until one is healthy. If none is healthy the tick
 * is idle (fail-closed, zero hashing).
 */
export async function selectWorkNode(
  cards: readonly unknown[],
  pins: SelectorPins,
  minerId: string,
  nowSec: number,
  opts: SelectWorkOptions = {},
): Promise<SelectWorkResult> {
  const { ranked, rejected } = await rankCandidates(cards, pins, minerId, nowSec, opts);
  const maxProbes = Math.min(Math.max(1, opts.maxProbes ?? MAX_PROBES), MAX_PROBES);
  const probes: ProbeResult[] = [];
  const probed = new Set<string>();
  for (const cand of ranked) {
    if (probes.length >= maxProbes) break;
    if (probed.has(cand.card.node_id)) continue;
    probed.add(cand.card.node_id);
    const result = await probeWork(cand.card, pins, minerId, nowSec, opts);
    probes.push(result);
    if (result.permanentReject) {
      rejected.push({ node_id: cand.card.node_id, url: cand.card.url, reason: result.reason ?? 'permanent_reject' });
      continue;
    }
    if (result.healthy) {
      return { node: result, probes, rejected, ranked };
    }
  }
  return { node: null, probes, rejected, ranked };
}

export interface FailoverDecision {
  failover: boolean;
  permanentReject: boolean;
  stale: boolean;
  reason: string;
}

/**
 * Decide what to do after `POST /v1/block`:
 *  - 202/200 ⇒ accepted (no failover);
 *  - 409 `E-1105` (stale parent) ⇒ no failover; the tick simply ends;
 *  - 503 / 429 / timeout / load ∈ {limit, shed} ⇒ failover to the next node;
 *  - 3xx ⇒ permanent reject + failover;
 *  - everything else ⇒ no failover.
 */
export function shouldFailover(
  status: number | null,
  loadHeader: string | null | undefined,
  lecCode?: string | null,
): FailoverDecision {
  if (status === 202 || status === 200) return { failover: false, permanentReject: false, stale: false, reason: 'accepted' };
  if (lecCode === 'E-1105' || (status === 409 && lecCode === 'E-1105')) {
    return { failover: false, permanentReject: false, stale: true, reason: 'stale_parent' };
  }
  if (status !== null && status >= 300 && status < 400) {
    return { failover: true, permanentReject: true, stale: false, reason: 'redirect_forbidden' };
  }
  if (status === 409) return { failover: false, permanentReject: false, stale: true, reason: 'conflict' };
  const load = parseLoadHeader(loadHeader ?? 'ok');
  if (status === 503 || status === 429 || status === null) {
    return { failover: true, permanentReject: false, stale: false, reason: status === null ? 'timeout_or_network' : `http_${status}` };
  }
  if (load === 'limit' || load === 'shed') {
    return { failover: true, permanentReject: false, stale: false, reason: `load_${load}` };
  }
  if (lecCode === 'E-1102' || lecCode === 'E-1107') {
    return { failover: true, permanentReject: false, stale: false, reason: lecCode };
  }
  return { failover: false, permanentReject: false, stale: false, reason: `http_${status}` };
}

/** Utility: 4-byte BE → unsigned int (exported for tests). */
export function firstU32BE(bytes: Uint8Array): number {
  return ((bytes[0]! << 24) | (bytes[1]! << 16) | (bytes[2]! << 8) | bytes[3]!) >>> 0;
}

/** Hex helper re-exported for callers that only import this module. */
export const nodeIdHex = (card: PeerCard): string => toHex(fromHex(card.node_id));
