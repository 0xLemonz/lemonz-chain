/**
 * Cloud-LEC edge headers — `X-LEC-Load`, `X-LEC-Quota`, `X-LEC-Failover`,
 * `X-LEC-Node`, `X-LEC-Genesis`, `X-LEC-Cache` — parser + backoff policy.
 *
 * Locked thresholds (#554/#555, Phase 2 Wave 2): ok < 65% · warn >= 65% ·
 * limit >= 85% · shed/paused. Semantics mirror `apps/cloud/tools/byoc-miner.ts`:
 *   - ok                → proceed at base interval
 *   - warn (>= 65%)     → 2× backoff with ±20% jitter  (delay = 2·base·(0.8 + 0.4·rand))
 *   - limit/shed (>=85%)→ stop polling / failover to the advertised https node
 *   - unknown value     → fail-closed (failover) for edge clients
 */

export type LoadState = 'ok' | 'warn' | 'limit' | 'shed';
export type LoadLevel = LoadState | 'unknown';

export const LOAD_WARN_RATIO = 0.65;
export const LOAD_LIMIT_RATIO = 0.85;
export const LOAD_WARN_PCT = 65;
export const LOAD_LIMIT_PCT = 85;

export interface LoadQuota {
  /** percentage 0..100 (integer, as emitted by quotaHeaderValue) */
  read: number;
  write: number;
  req: number;
  /** Phase 7 Wave 2: solo-budget percentage (0..100, relative to the 6,500 req/day cap) */
  solo?: number;
  /** unix seconds when the UTC-day quota resets */
  reset: number;
}

export interface LoadHeaderInfo {
  /** Header level (`ok|warn|limit|shed`), or derived from quota, or `unknown` when absent. */
  level: LoadLevel;
  /** Raw `X-LEC-Load` header value (trimmed) if present. */
  raw: string | null;
  quota: LoadQuota | null;
  /** `X-LEC-Failover` — only accepted when it is a valid https origin. */
  failoverUrl: string | null;
  /** True when a failover header was present but rejected (non-https / unparsable). */
  failoverRejected: boolean;
  nodeId: string | null;
  genesis: string | null;
  cache: string | null;
  /** True when a non-empty `X-LEC-Load` header was present (even if unrecognized). */
  loadHeaderPresent?: boolean;
  /** True when `X-LEC-Load` was present but outside the known vocabulary (fail-closed `warn`). */
  unrecognizedLoadValue?: boolean;
}

export type HeaderSource = Headers | Readonly<Record<string, string | undefined>> | null | undefined;

function readHeader(src: HeaderSource, name: string): string | null {
  if (!src) return null;
  const maybeGet = (src as Headers).get;
  if (typeof maybeGet === 'function') {
    const v = maybeGet.call(src, name);
    return typeof v === 'string' ? v : null;
  }
  const lower = name.toLowerCase();
  for (const k of Object.keys(src as Record<string, unknown>)) {
    if (k.toLowerCase() === lower) {
      const v = (src as Record<string, unknown>)[k];
      return typeof v === 'string' ? v : null;
    }
  }
  return null;
}

/**
 * Strict https origin check used for `X-LEC-Failover` (no credentials, no path tricks).
 * Agent #572 catch: a value like `https://evil.example/api?foo=1` is NOT an origin and
 * must be rejected (pathname must be `/` or empty, and no search/hash).
 */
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

/** Parse `read=<pct>;write=<pct>;req=<pct>[;solo=<pct>];reset=<unix>` — returns null when malformed. */
export function parseQuotaHeader(value: string | null | undefined): LoadQuota | null {
  if (typeof value !== 'string' || value.trim() === '') return null;
  const out: Partial<LoadQuota> = {};
  for (const part of value.split(';')) {
    const [k, v] = part.split('=').map((s) => s?.trim() ?? '');
    if (!k || v === undefined || v === '') continue;
    if (k === 'read' || k === 'write' || k === 'req' || k === 'solo') {
      // Agent #632: percentages > 100 (overshoot) must still be parsed — accept 0..999.
      if (!/^\d{1,3}$/.test(v)) return null;
      const n = Number(v);
      if (!Number.isSafeInteger(n) || n < 0 || n > 999) return null;
      out[k] = n;
    } else if (k === 'reset') {
      if (!/^\d{1,12}$/.test(v)) return null;
      const n = Number(v);
      if (!Number.isSafeInteger(n) || n < 0) return null;
      out.reset = n;
    }
  }
  if (out.read === undefined || out.write === undefined || out.req === undefined || out.reset === undefined) {
    return null;
  }
  return {
    read: out.read,
    write: out.write,
    req: out.req,
    ...(out.solo !== undefined ? { solo: out.solo } : {}),
    reset: out.reset,
  };
}

/**
 * Derive a load level from quota percentages (ok < 65 · warn >= 65 · limit >= 85).
 *
 * P0-1: `solo` is the percentage of the SOLO_REQ_CAP (6,500/day) that the server only gates
 * on `/v1/work`; it is NOT account-wide load (`X-LEC-Load` measures quotaRatios() against
 * REQUESTS_LIMIT=100,000). It stays parsed/exposed on LoadQuota for inspection but is excluded
 * from the threshold (same as LoadBadge and Android's EdgeHeaders.kt:60).
 */
export function deriveLoadLevelFromQuota(quota: LoadQuota | null | undefined): LoadState | null {
  if (!quota) return null;
  const max = Math.max(quota.read, quota.write, quota.req);
  if (max >= LOAD_LIMIT_PCT) return 'limit';
  if (max >= LOAD_WARN_PCT) return 'warn';
  return 'ok';
}

function normalizeLevel(raw: string | null): { level: LoadLevel; present: boolean; unrecognized: boolean } {
  if (raw === null) return { level: 'unknown', present: false, unrecognized: false };
  const v = raw.trim().toLowerCase();
  if (v === '') return { level: 'unknown', present: false, unrecognized: false };
  if (v === 'ok' || v === 'warn' || v === 'limit' || v === 'shed') return { level: v, present: true, unrecognized: false };
  if (v === 'paused') return { level: 'shed', present: true, unrecognized: false };
  // Agent #632: an unrecognized non-empty value fails closed to `warn` (slowdown),
  // never silently treated as full speed.
  return { level: 'warn', present: true, unrecognized: true };
}

/** Severity order used to take the WORSE of the header level and the quota-derived level. */
export function maxLoadLevel(a: LoadLevel, b: LoadLevel): LoadLevel {
  const rank: Record<LoadLevel, number> = { unknown: -1, ok: 0, warn: 1, limit: 2, shed: 3 };
  return rank[a] >= rank[b] ? a : b;
}

/** Parse every `X-LEC-*` edge header from a response (or header map). */
export function parseLoadHeaders(src: HeaderSource): LoadHeaderInfo {
  const rawLoad = readHeader(src, 'x-lec-load');
  const raw = rawLoad === null ? null : rawLoad.trim();
  const quota = parseQuotaHeader(readHeader(src, 'x-lec-quota'));
  const header = normalizeLevel(rawLoad);
  const quotaLevel = deriveLoadLevelFromQuota(quota);
  // Agent #632: take the WORSE of both signals — `X-LEC-Load: ok` can never mask
  // a quota header whose read/write/req ≥ 65% (solo is excluded per P0-1).
  const level: LoadLevel = maxLoadLevel(header.level, quotaLevel ?? 'unknown');
  const failoverRaw = readHeader(src, 'x-lec-failover');
  let failoverUrl: string | null = null;
  let failoverRejected = false;
  if (failoverRaw !== null && failoverRaw.trim() !== '') {
    const trimmed = failoverRaw.trim();
    if (isHttpsOrigin(trimmed)) failoverUrl = new URL(trimmed).origin;
    else failoverRejected = true;
  }
  const node = readHeader(src, 'x-lec-node');
  const genesis = readHeader(src, 'x-lec-genesis');
  const cache = readHeader(src, 'x-lec-cache');
  return {
    level,
    raw,
    quota,
    failoverUrl,
    failoverRejected,
    nodeId: node ? node.trim().slice(0, 32) : null,
    genesis: genesis ? genesis.trim().slice(0, 128) : null,
    cache: cache ? cache.trim().slice(0, 32) : null,
    loadHeaderPresent: header.present,
    unrecognizedLoadValue: header.unrecognized,
  };
}

/** Parse a `Retry-After` header (delta seconds or HTTP date) into seconds (null when absent). */
export function parseRetryAfter(value: string | null | undefined, nowMs: number = Date.now()): number | null {
  if (typeof value !== 'string') return null;
  const v = value.trim();
  if (v === '') return null;
  if (/^\d{1,9}$/.test(v)) return Number(v);
  const t = Date.parse(v);
  if (Number.isNaN(t)) return null;
  return Math.max(0, Math.ceil((t - nowMs) / 1000));
}

/** Agent #630 — client-side polling backoff ceiling (5 minutes). */
export const MAX_CLIENT_POLL_BACKOFF_MS = 300_000;
/** Agent #630 — floor for client-side polling backoff (60 seconds). */
export const MIN_CLIENT_POLL_BACKOFF_MS = 60_000;

/**
 * Cap a server `Retry-After` for CLIENT-side backoff so `retry-after: 59103` (16.4 h)
 * never sleeps the UI for hours. The raw `retryAfterSec` stays on `EdgeTelemetry` /
 * `IndexerError` for honest display; this only bounds the internal poll timer.
 */
export function cappedRetryDelayMs(
  retryAfterSec: number | null | undefined,
  baseMs: number = MIN_CLIENT_POLL_BACKOFF_MS,
  maxMs: number = MAX_CLIENT_POLL_BACKOFF_MS,
): number {
  const floor = Math.max(0, Math.min(baseMs, maxMs));
  if (retryAfterSec === null || retryAfterSec === undefined || !Number.isFinite(retryAfterSec) || retryAfterSec < 0) {
    return floor;
  }
  return Math.min(maxMs, Math.max(floor, Math.round(retryAfterSec * 1000)));
}

// ---------------------------------------------------------------------------------------------
// Backoff / failover policy
// ---------------------------------------------------------------------------------------------

export interface LoadPolicyDecision {
  kind: 'proceed' | 'backoff' | 'failover';
  multiplier: number;
  delayMs: number;
  jitter?: number;
  reason: string;
}

/**
 * Map an `X-LEC-Load` value to the client pacing rule (mirrors byoc-miner.ts):
 *   - ok / empty                    → proceed
 *   - warn (>= 65%)                 → 2× backoff with ±20% jitter
 *   - limit / shed (>= 85%)         → failover / stop
 *   - unknown value                 → fail-closed failover
 */
export function computeLoadPolicy(
  loadRaw: string | null | undefined,
  baseIntervalMs: number,
  random: () => number = Math.random,
): LoadPolicyDecision {
  const load = (loadRaw ?? 'ok').trim().toLowerCase();
  if (load === 'ok' || load === '') {
    return { kind: 'proceed', multiplier: 1, delayMs: 0, reason: 'ok (<65%)' };
  }
  if (load === 'warn') {
    const r = Math.min(1, Math.max(0, random()));
    const jitter = 0.8 + 0.4 * r; // ±20%
    const delayMs = Math.max(0, Math.round(baseIntervalMs * 2 * jitter));
    return { kind: 'backoff', multiplier: 2, delayMs, jitter, reason: 'warn (≥65%) → 2× backoff ±20% jitter' };
  }
  if (load === 'limit' || load === 'shed' || load === 'paused') {
    return { kind: 'failover', multiplier: 0, delayMs: 0, reason: `${load} (≥85%) → failover/stop` };
  }
  return { kind: 'failover', multiplier: 0, delayMs: 0, reason: `unknown X-LEC-Load=${load} → fail-closed failover` };
}

/**
 * UI polling decision from a parsed `LoadHeaderInfo`:
 *   - ok / unknown (server sends no load headers) → poll at base interval
 *   - warn  → poll at 2× base ±20% jitter
 *   - limit / shed → STOP automatic polling and surface failover (read-only)
 */
export function pollingDecision(
  info: Pick<LoadHeaderInfo, 'level' | 'failoverUrl'> | null | undefined,
  baseIntervalMs: number,
  random: () => number = Math.random,
): { stop: boolean; delayMs: number; reason: string } {
  const level = info?.level ?? 'unknown';
  if (level === 'ok' || level === 'unknown') {
    return { stop: false, delayMs: Math.max(0, baseIntervalMs), reason: `${level} → base interval` };
  }
  if (level === 'warn') {
    const r = Math.min(1, Math.max(0, random()));
    const delayMs = Math.max(0, Math.round(baseIntervalMs * 2 * (0.8 + 0.4 * r)));
    return { stop: false, delayMs, reason: 'warn (≥65%) → 2× interval ±20% jitter' };
  }
  return {
    stop: true,
    delayMs: 0,
    reason: info?.failoverUrl
      ? `${level} (≥85%) → polling stopped; failover ${info.failoverUrl}`
      : `${level} (≥85%) → polling stopped (read-only / failover)`,
  };
}
