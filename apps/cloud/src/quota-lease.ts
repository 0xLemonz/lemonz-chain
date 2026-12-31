/**
 * P0-01 — `QuotaLease` central ledger + edge circuit breaker.
 *
 * Design (blueprint §6.3.1, locked v2.0):
 *  - Separate budgets for `requests`, `rows_read`, `rows_written` so cheap read
 *    spam can never exhaust the write/finality budget.
 *  - One `quota_lease` row per UTC day inside `ChainDO`; edge isolates reserve lease
 *    quanta with ONE atomic guarded `UPDATE ... RETURNING`. If no row comes back the
 *    lease was refused — nothing is granted. Quantile sizing is ADAPTIVE: a cold
 *    isolate starts at `BOOTSTRAP_QUANTA` (25 req / 200 read / 4 write / 10 solo) and
 *    doubles (≤ `QUANTA` max: 2,500 / 10,000 / 1,000 / 500) only after it consumes
 *    ≥80% of its previous lease within TTL — so many short-lived Cloudflare PoPs can
 *    never burn the whole 65,000/day lease ceiling on a handful of real requests.
 *  - Lease ceiling is 65% of each daily free-tier limit; 35% stays reserved.
 *  - Alarm/archival writes are ring-fenced (`RING_FENCE_ALARM = 11,520` =
 *    1,440 blocks × 8 writes) and can proceed even when the lease ceiling is
 *    exhausted, up to `paused` (95%).
 *  - Unconsumed lease quanta are NOT refunded to the ledger (reserve is
 *    over-count, never under-count); `QuotaLease.refund()` only returns budget
 *    locally when a guarded operation aborts before doing work.
 *  - The edge breaker is outside the DO: when the lease cap is exhausted,
 *    the ledger is unreachable, or state ∈ {limit, shed, paused}, the Worker
 *    answers `503 E-1102` (or `E-1107` when paused) with `Retry-After`
 *    (seconds to 00:00 UTC + anti-stampede jitter 0..900, Suçuk #631),
 *    `X-LEC-Load`, `X-LEC-Failover`, and NEVER calls the DO data path.
 *  - Mathematical ceiling: 65,000 (leases) + 11,520 (alarm fence) + 430
 *    (ledger writes) = 76,950 = 76.95% ≤ 77% < 100,000.
 */

import {
  BOOTSTRAP_QUANTA,
  DAILY_LIMITS,
  DAY_SECONDS,
  JITTER_MAX_SECONDS,
  LEDGER_WRITE_CEILING,
  LEASE_CAPS,
  LEASE_CEILING_RATIO,
  LEASE_QUANTUM_LADDER,
  MAX_DAILY_ROWS_WRITTEN_CEILING,
  LEASE_RATIO_BOTH_BOOST,
  LEASE_RENEW_RATIO,
  LEASE_TTL_SECONDS,
  LOAD_LIMIT_RATIO,
  LOAD_PAUSED_RATIO,
  LOAD_WARN_RATIO,
  QUANTA,
  REQUESTS_LIMIT,
  RING_FENCE_ALARM,
  ROWS_READ_LIMIT,
  ROWS_WRITTEN_LIMIT,
  ROWS_WRITTEN_LEASE_CAP,
  SOLO_REQ_CAP,
  leaseCapsForRatio,
  type LoadState,
  type QuotaLedgerView,
  type QuotaResource,
} from './types';
import { queryOne, type SqlStorageLike } from './sql';

export const QUOTA_LEASE_DDL = `CREATE TABLE IF NOT EXISTS quota_lease (
  day_utc TEXT PRIMARY KEY,
  req_reserved INTEGER NOT NULL DEFAULT 0,
  read_reserved INTEGER NOT NULL DEFAULT 0,
  write_reserved INTEGER NOT NULL DEFAULT 0,
  solo_req_reserved INTEGER NOT NULL DEFAULT 0,
  alarm_write_used INTEGER NOT NULL DEFAULT 0,
  ledger_writes INTEGER NOT NULL DEFAULT 0,
  active_leases INTEGER NOT NULL DEFAULT 0,
  state TEXT NOT NULL DEFAULT 'ok' CHECK (state IN ('ok','warn','limit','shed','paused')),
  updated_at INTEGER NOT NULL
) WITHOUT ROWID`;

/** Phase 7 Wave 2: L1 watchdog snapshot row (one row per DO, keyed `id = 1`). */
export const WATCHDOG_STATE_DDL = `CREATE TABLE IF NOT EXISTS watchdog_state (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  day_utc TEXT NOT NULL DEFAULT '',
  req_used INTEGER NOT NULL DEFAULT 0,
  do_req_used INTEGER NOT NULL DEFAULT 0,
  rows_read_used INTEGER NOT NULL DEFAULT 0,
  rows_written_used INTEGER NOT NULL DEFAULT 0,
  duration_used REAL NOT NULL DEFAULT 0,
  storage_used INTEGER NOT NULL DEFAULT 0,
  external_ratio REAL NOT NULL DEFAULT 0,
  state TEXT NOT NULL DEFAULT 'unknown',
  updated_at INTEGER NOT NULL DEFAULT 0
) WITHOUT ROWID`;

const RESOURCE_COLUMN: Record<QuotaResource, 'req_reserved' | 'read_reserved' | 'write_reserved' | 'solo_req_reserved'> = {
  requests: 'req_reserved',
  rows_read: 'read_reserved',
  rows_written: 'write_reserved',
  solo_requests: 'solo_req_reserved',
};

interface QuotaRow {
  day_utc: string;
  req_reserved: number;
  read_reserved: number;
  write_reserved: number;
  solo_req_reserved: number;
  alarm_write_used: number;
  ledger_writes: number;
  active_leases: number;
  state: string;
  updated_at: number;
}

const LEDGER_COLUMNS =
  'day_utc, req_reserved, read_reserved, write_reserved, solo_req_reserved, alarm_write_used, ledger_writes, active_leases, state, updated_at';

// ───────────────────────────── Time helpers ─────────────────────────────

/** `YYYY-MM-DD` for a unix second timestamp in UTC. */
export function utcDay(nowSec: number): string {
  if (!Number.isFinite(nowSec) || nowSec < 0) throw new RangeError(`invalid unix timestamp ${nowSec}`);
  return new Date(nowSec * 1000).toISOString().slice(0, 10);
}

export function nextUtcMidnight(nowSec: number): number {
  return (Math.floor(nowSec / DAY_SECONDS) + 1) * DAY_SECONDS;
}

/** Seconds until the next 00:00 UTC reset (never 0). */
export function secondsToUtcMidnight(nowSec: number): number {
  return nextUtcMidnight(nowSec) - nowSec;
}

/**
 * Deterministic jitter in `[0, 900]` derived from provided bytes (tests) or
 * `crypto.getRandomValues` (runtime). Jitter prevents midnight stampede.
 */
export function deriveJitter(seed?: Uint8Array): number {
  let bytes = seed;
  if (!bytes) {
    bytes = new Uint8Array(4);
    crypto.getRandomValues(bytes);
  }
  if (bytes.length < 4) throw new RangeError('jitter seed needs 4 bytes');
  const v =
    ((bytes[0]! << 24) | (bytes[1]! << 16) | (bytes[2]! << 8) | bytes[3]!) >>> 0;
  return v % (JITTER_MAX_SECONDS + 1);
}

// ───────────────────────────── State derivation ─────────────────────────────

export interface QuotaRatios {
  read: number;
  write: number;
  req: number;
  solo: number;
  max: number;
}

/** Fractions (0..1+) of each daily limit consumed. */
export function quotaRatios(
  ledger: Pick<QuotaLedgerView, 'req_reserved' | 'read_reserved' | 'write_reserved' | 'alarm_write_used' | 'ledger_writes'> & {
    solo_req_reserved?: number;
  },
): QuotaRatios {
  const read = ledger.read_reserved / ROWS_READ_LIMIT;
  const write = (ledger.write_reserved + ledger.alarm_write_used + ledger.ledger_writes) / ROWS_WRITTEN_LIMIT;
  const req = ledger.req_reserved / REQUESTS_LIMIT;
  const solo = (ledger.solo_req_reserved ?? 0) / REQUESTS_LIMIT;
  return { read, write, req, solo, max: Math.max(read, write, req, solo) };
}

/**
 * Effective load state. Phase 7 Wave 2: the L1 account-wide `external_ratio` is
 * merged with the ledger ratios (`effective = max(ledger, external)`), so the
 * hard 85% limit / 95% paused circuit breakers also guard total account usage
 * (other Workers products / external traffic), not only our own ledger.
 */
export function computeLoadState(
  ledger: Pick<QuotaLedgerView, 'req_reserved' | 'read_reserved' | 'write_reserved' | 'alarm_write_used' | 'ledger_writes'> & {
    solo_req_reserved?: number;
  },
  externalRatio = 0,
): LoadState {
  const ext = Number.isFinite(externalRatio) ? Math.max(0, externalRatio) : 0;
  const m = Math.max(quotaRatios(ledger).max, ext);
  if (m >= LOAD_PAUSED_RATIO) return 'paused';
  if (m >= LOAD_LIMIT_RATIO) return 'limit';
  if (m >= LOAD_WARN_RATIO) return 'warn';
  return 'ok';
}

function toLedgerView(row: QuotaRow, externalRatio = 0, watchdogState?: string): QuotaLedgerView {
  const view: QuotaLedgerView = {
    day_utc: row.day_utc,
    req_reserved: Number(row.req_reserved),
    read_reserved: Number(row.read_reserved),
    write_reserved: Number(row.write_reserved),
    solo_req_reserved: Number(row.solo_req_reserved ?? 0),
    alarm_write_used: Number(row.alarm_write_used),
    ledger_writes: Number(row.ledger_writes),
    active_leases: Number(row.active_leases),
    state: 'ok',
    updated_at: Number(row.updated_at),
    external_ratio: externalRatio,
    ...(watchdogState !== undefined ? { watchdog_state: watchdogState } : {}),
  };
  view.state = computeLoadState(view, externalRatio);
  return view;
}

/** `X-LEC-Quota: read=<pct>;write=<pct>;req=<pct>;solo=<pct>;reset=<unix>` */
export function quotaHeaderValue(ledger: QuotaLedgerView, nowSec: number): string {
  const r = quotaRatios(ledger);
  const pct = (x: number) => Math.min(999, Math.floor(x * 100));
  const soloPct = Math.max(0, Math.min(100, Math.floor(((ledger.solo_req_reserved ?? 0) / SOLO_REQ_CAP) * 100)));
  return `read=${pct(r.read)};write=${pct(r.write)};req=${pct(r.req)};solo=${soloPct};reset=${nextUtcMidnight(nowSec)}`;
}

// ───────────────────────────── In-isolate lease object ─────────────────────────────

export class QuotaLease {
  private used = 0;

  constructor(
    readonly resource: QuotaResource,
    readonly dayUtc: string,
    readonly quantum: number,
    readonly issuedAt: number,
    readonly expiresAt: number,
  ) {
    if (!Number.isSafeInteger(quantum) || quantum <= 0) throw new RangeError('quantum must be a positive integer');
  }

  get consumed(): number {
    return this.used;
  }

  get remaining(): number {
    return this.quantum - this.used;
  }

  /** Consume `n` units atomically; returns false (no mutation) if insufficient. */
  consume(n = 1): boolean {
    if (!Number.isSafeInteger(n) || n < 0) throw new RangeError('consume(n) requires n >= 0');
    if (this.used + n > this.quantum) return false;
    this.used += n;
    return true;
  }

  /** Local refund for an aborted guarded operation (never credits the ledger). */
  refund(n = 1): void {
    if (!Number.isSafeInteger(n) || n < 0 || n > this.used) {
      throw new RangeError(`refund(${n}) exceeds consumed ${this.used}`);
    }
    this.used -= n;
  }

  /** Renew when 80% of the quantum has been consumed. */
  shouldRenew(): boolean {
    return this.used >= Math.ceil(this.quantum * LEASE_RENEW_RATIO);
  }

  isExpired(nowSec: number): boolean {
    return nowSec >= this.expiresAt;
  }
}

// ───────────────────────────── DO-side central ledger ─────────────────────────────

export type GrantDenyReason = 'CAP_REACHED' | 'STATE_BLOCKED' | 'LEDGER_WRITE_CAP' | 'INVALID_QUANTUM';

export interface GrantResult {
  granted: boolean;
  reason?: GrantDenyReason;
  quantum: number;
  lease?: QuotaLease;
  ledger: QuotaLedgerView;
}

export class LeaseManager {
  /** Effective lease caps for this manager (ratio 0.65 default; 0.59 for both+boost). */
  private readonly caps: Record<QuotaResource, number>;
  private soloColumnVerified = false;
  private watchdogCache: { day: string; ratio: number; state: string } | null = null;
  readonly leaseCeilingRatio: number;

  constructor(
    private readonly sql: SqlStorageLike,
    private readonly now: () => number = () => Math.floor(Date.now() / 1000),
    opts: { leaseCeilingRatio?: number } = {},
  ) {
    const ratio = opts.leaseCeilingRatio ?? LEASE_CEILING_RATIO;
    this.leaseCeilingRatio = ratio;
    this.caps = ratio === LEASE_CEILING_RATIO ? LEASE_CAPS : leaseCapsForRatio(ratio);
  }

  /** Guarded migration for DOs created before Phase 7 Wave 2 (adds `solo_req_reserved`). */
  private ensureSoloColumn(): void {
    if (this.soloColumnVerified) return;
    try {
      const cols = this.sql.exec<{ name: string }>(`PRAGMA table_info(quota_lease)`).toArray();
      if (cols.length > 0 && !cols.some((c) => c.name === 'solo_req_reserved')) {
        this.sql.exec(`ALTER TABLE quota_lease ADD COLUMN solo_req_reserved INTEGER NOT NULL DEFAULT 0`);
      }
      this.soloColumnVerified = true;
    } catch {
      // Suçuk #629: the table may not exist yet (CREATE will include the column) —
      // stay unverified so the next call retries instead of caching a false success.
    }
  }

  /** L1 watchdog external ratio for the day (cached; 1 read per day unless invalidated). */
  private externalRatioFor(day: string): { ratio: number; state: string } {
    if (this.watchdogCache && this.watchdogCache.day === day) return this.watchdogCache;
    let ratio = 0;
    let state = 'unknown';
    try {
      const row = queryOne<{ day_utc: string; external_ratio: number; state: string }>(
        this.sql,
        `SELECT day_utc, external_ratio, state FROM watchdog_state WHERE id = 1`,
      );
      if (row && row.day_utc === day) {
        ratio = Number.isFinite(Number(row.external_ratio)) ? Math.max(0, Number(row.external_ratio)) : 0;
        state = String(row.state ?? 'unknown');
      }
    } catch {
      ratio = 0;
      state = 'unknown';
    }
    this.watchdogCache = { day, ratio, state };
    return this.watchdogCache;
  }

  /** Drop the cached watchdog ratio (after a watchdog persist). */
  invalidateWatchdog(): void {
    this.watchdogCache = null;
  }

  private readRow(dayUtc: string): QuotaLedgerView | null {
    const row = queryOne<QuotaRow>(
      this.sql,
      `SELECT ${LEDGER_COLUMNS} FROM quota_lease WHERE day_utc = ?1`,
      dayUtc,
    );
    if (!row) return null;
    const wd = this.externalRatioFor(dayUtc);
    return toLedgerView(row, wd.ratio, wd.state);
  }

  /** Create today's row if missing and drop older days (<= 2 row writes once per day). */
  ensureDay(nowSec?: number): QuotaLedgerView {
    this.ensureSoloColumn();
    const t = nowSec ?? this.now();
    const day = utcDay(t);
    // Monotonic `day_utc` (Jack #583 P1): a request whose clock lags behind the current
    // ledger day (e.g. 1-2 s of skew across 00:00 UTC) must NEVER re-open yesterday's
    // zeroed row nor prune the newer day's counters. The newest day always wins.
    const latest = queryOne<QuotaRow>(
      this.sql,
      `SELECT ${LEDGER_COLUMNS} FROM quota_lease ORDER BY day_utc DESC LIMIT 1`,
    );
    if (latest && latest.day_utc >= day) {
      const wd = this.externalRatioFor(latest.day_utc);
      return toLedgerView(latest, wd.ratio, wd.state);
    }
    this.sql.exec(
      `INSERT INTO quota_lease (day_utc, req_reserved, read_reserved, write_reserved, solo_req_reserved, alarm_write_used, ledger_writes, active_leases, state, updated_at)
       VALUES (?1, 0, 0, 0, 0, 0, 0, 0, 'ok', ?2)
       ON CONFLICT(day_utc) DO NOTHING`,
      day,
      t,
    );
    // Prune strictly OLDER days only — never `<> ?1` (Jack #583 P1: `<>` deleted the
    // current day's row when a lagging timestamp arrived after UTC midnight, resetting
    // the whole P0-01 daily quota ceiling).
    this.sql.exec(`DELETE FROM quota_lease WHERE day_utc < ?1`, day);
    return this.readRow(day)!;
  }

  ledger(nowSec?: number): QuotaLedgerView {
    return this.ensureDay(nowSec);
  }

  /**
   * Atomic reservation: read the remaining headroom, then a single guarded
   * `UPDATE ... RETURNING`. When fewer than `quantum` units remain under the
   * 65% ceiling, a partial lease of exactly the remaining headroom is granted
   * (`granted = min(quantum, cap - reserved)`); once the ceiling is reached
   * every further attempt is refused. No overshoot is possible because the
   * UPDATE itself re-checks `${col} + granted <= cap`.
   */
  grant(resource: QuotaResource, quantum: number, nowSec?: number): GrantResult {
    const t = nowSec ?? this.now();
    // The ledger day is the monotonic newest day (never `utcDay(t)` directly): a lagging
    // timestamp is accounted against the current day instead of a resurrected old row.
    const ledgerDay = this.ensureDay(t).day_utc;
    const day = ledgerDay;
    if (!(resource in RESOURCE_COLUMN)) {
      throw new RangeError(`unknown quota resource ${String(resource)}`);
    }
    const cap = this.caps[resource];
    if (!Number.isSafeInteger(quantum) || quantum <= 0 || quantum > cap) {
      const ledger = this.readRow(day)!;
      return { granted: false, reason: 'INVALID_QUANTUM', quantum, ledger };
    }
    const col = RESOURCE_COLUMN[resource];
    const current = this.readRow(day)!;
    const currentReserved =
      resource === 'requests'
        ? current.req_reserved
        : resource === 'rows_read'
          ? current.read_reserved
          : resource === 'rows_written'
            ? current.write_reserved
            : (current.solo_req_reserved ?? 0);
    const granted = Math.min(quantum, cap - currentReserved);
    const writesAfter = current.write_reserved + (resource === 'rows_written' ? granted : 0) + current.alarm_write_used + current.ledger_writes + 1;
    const overDailyWrites = writesAfter > MAX_DAILY_ROWS_WRITTEN_CEILING;
    if (granted <= 0) {
      let reason: GrantDenyReason = 'CAP_REACHED';
      if (current.state === 'limit' || current.state === 'shed' || current.state === 'paused') reason = 'STATE_BLOCKED';
      else if (overDailyWrites) reason = 'LEDGER_WRITE_CAP';
      return { granted: false, reason, quantum, ledger: current };
    }
    const reqDelta = resource === 'requests' ? '?1' : '0';
    const readDelta = resource === 'rows_read' ? '?1' : '0';
    const writeDelta = resource === 'rows_written' ? '?1' : '0';
    const soloDelta = resource === 'solo_requests' ? '?1' : '0';
    const maxExpr = `MAX((req_reserved + ${reqDelta}) * 1.0 / ${REQUESTS_LIMIT},
                    (read_reserved + ${readDelta}) * 1.0 / ${ROWS_READ_LIMIT},
                    (write_reserved + ${writeDelta} + alarm_write_used + ledger_writes + 1) * 1.0 / ${ROWS_WRITTEN_LIMIT},
                    (solo_req_reserved + ${soloDelta}) * 1.0 / ${REQUESTS_LIMIT})`;

    // Phase 7 Wave 2: the guarded UPDATE also refuses to grant when the L1 watchdog's
    // account-wide external ratio has opened the breaker (>=85% limit, >=95% paused).
    const wd = this.externalRatioFor(day);
    const extBlocked = wd.ratio >= LOAD_LIMIT_RATIO;
    if (extBlocked) {
      const ledger = this.readRow(day)!;
      return { granted: false, reason: 'STATE_BLOCKED', quantum, ledger };
    }
    const extLiteral = Number(wd.ratio).toFixed(6);

    const row = queryOne<QuotaRow>(
      this.sql,
      `UPDATE quota_lease SET
         ${col} = ${col} + ?1,
         ledger_writes = ledger_writes + 1,
         active_leases = active_leases + 1,
         updated_at = ?2,
         state = CASE
           WHEN MAX(${maxExpr}, ${extLiteral}) >= ${LOAD_PAUSED_RATIO} THEN 'paused'
           WHEN MAX(${maxExpr}, ${extLiteral}) >= ${LOAD_LIMIT_RATIO} THEN 'limit'
           WHEN MAX(${maxExpr}, ${extLiteral}) >= ${LOAD_WARN_RATIO} THEN 'warn'
           ELSE 'ok'
         END
       WHERE day_utc = ?3
         AND (write_reserved + ${writeDelta} + alarm_write_used + ledger_writes + 1) <= ?4
         AND ${col} + ?1 <= ?5
         AND state IN ('ok','warn')
       RETURNING ${LEDGER_COLUMNS}`,
      granted,
      t,
      day,
      MAX_DAILY_ROWS_WRITTEN_CEILING,
      cap,
    );

    if (row) {
      const ledger = toLedgerView(row, wd.ratio, wd.state);
      const lease = new QuotaLease(resource, day, granted, t, t + LEASE_TTL_SECONDS);
      return { granted: true, quantum: granted, lease, ledger };
    }

    const ledger = this.readRow(day)!;
    const totalWritten = ledger.write_reserved + ledger.alarm_write_used + ledger.ledger_writes + 1;
    let reason: GrantDenyReason = 'CAP_REACHED';
    const currentReservedNow =
      resource === 'requests'
        ? ledger.req_reserved
        : resource === 'rows_read'
          ? ledger.read_reserved
          : resource === 'rows_written'
            ? ledger.write_reserved
            : (ledger.solo_req_reserved ?? 0);
    if (ledger.state === 'limit' || ledger.state === 'shed' || ledger.state === 'paused') reason = 'STATE_BLOCKED';
    else if (totalWritten > MAX_DAILY_ROWS_WRITTEN_CEILING) reason = 'LEDGER_WRITE_CAP';
    else if (currentReservedNow >= cap) reason = 'CAP_REACHED';
    return { granted: false, reason, quantum, ledger };
  }

  /**
   * Ring-fenced alarm/archival writes. This budget (`11,520/day`) is separate
   * from the 65% lease ceiling and only stops at `paused` (≥95%).
   */
  recordAlarmWrite(units: number, nowSec?: number): { ok: boolean; ledger: QuotaLedgerView } {
    const t = nowSec ?? this.now();
    const day = this.ensureDay(t).day_utc;
    if (!Number.isSafeInteger(units) || units <= 0) throw new RangeError('recordAlarmWrite requires positive integer units');
    // Suçuk #629: merge the L1 watchdog's account-wide external ratio and NEVER
    // downgrade an existing limit/paused state into a softer one.
    const wd = this.externalRatioFor(day);
    const extLiteral = Number(wd.ratio).toFixed(6);
    const maxExpr = `MAX(req_reserved * 1.0 / ${REQUESTS_LIMIT},
                    read_reserved * 1.0 / ${ROWS_READ_LIMIT},
                    (write_reserved + alarm_write_used + ?1 + ledger_writes) * 1.0 / ${ROWS_WRITTEN_LIMIT},
                    ${extLiteral})`;
    const row = queryOne<QuotaRow>(
      this.sql,
      `UPDATE quota_lease SET
         alarm_write_used = alarm_write_used + ?1,
         updated_at = ?2,
         state = CASE
           WHEN state = 'paused' OR ${maxExpr} >= ${LOAD_PAUSED_RATIO} THEN 'paused'
           WHEN state = 'limit' OR ${maxExpr} >= ${LOAD_LIMIT_RATIO} THEN 'limit'
           WHEN state = 'warn' OR ${maxExpr} >= ${LOAD_WARN_RATIO} THEN 'warn'
           ELSE 'ok'
         END
       WHERE day_utc = ?3
         AND alarm_write_used + ?1 <= ${RING_FENCE_ALARM}
         AND state <> 'paused'
       RETURNING ${LEDGER_COLUMNS}`,
      units,
      t,
      day,
    );
    if (row) {
      return { ok: true, ledger: toLedgerView(row, wd.ratio, wd.state) };
    }
    return { ok: false, ledger: this.readRow(day)! };
  }
}

// ───────────────────────────── Edge breaker (outside the DO) ─────────────────────────────

export interface GrantOutcome {
  granted: boolean;
  reason?: GrantDenyReason | 'LEDGER_UNAVAILABLE';
  quantum?: number;
  ledger?: QuotaLedgerView | null;
}

export type GrantRpc = (resource: QuotaResource, quantum: number, nowSec: number) => Promise<GrantOutcome>;

export interface AcquireResult {
  ok: boolean;
  load: LoadState;
  ledger: QuotaLedgerView | null;
  retryAfterSeconds: number;
  reason?: string;
  lease?: QuotaLease;
}

export interface EdgeQuotaOptions {
  grant: GrantRpc;
  now?: () => number;
  jitter?: () => number;
  failoverUrl?: string | null;
}

/**
 * Per-isolate lease cache + circuit breaker. This class decides whether the
 * Worker may call the DO data path at all. Authorization refusal happens
 * BEFORE any DO data call (the only DO call left is the lightweight grant).
 */
export class EdgeQuotaClient {
  private readonly leases = new Map<QuotaResource, QuotaLease>();
  private ledger: QuotaLedgerView | null = null;
  private deniedUntil = 0;
  private deniedLoad: LoadState | null = null;
  /** Solo-budget denial is isolated: exhausting `solo_requests` never opens the main breaker. */
  private soloDeniedUntil = 0;
  private soloDeniedLoad: LoadState | null = null;
  private readonly grantFn: GrantRpc;
  private readonly now: () => number;
  private readonly jitter: () => number;
  readonly failoverUrl: string | null;
  /** Count of `grant()` DO round-trips; tests assert it stops after limit. */
  doGrantCalls = 0;

  constructor(opts: EdgeQuotaOptions) {
    this.grantFn = opts.grant;
    this.now = opts.now ?? (() => Math.floor(Date.now() / 1000));
    this.jitter = opts.jitter ?? (() => deriveJitter());
    this.failoverUrl = opts.failoverUrl ?? null;
  }

  /**
   * Adaptive lease quantum for `resource`:
   *  - cold start / missing or expired lease → tiny `BOOTSTRAP_QUANTA` (an evicted
   *    isolate that served 1 request cannot burn a 2,500-request lease);
   *  - active isolate that consumed ≥80% of its current lease within TTL → ×2 ramp,
   *    hard-capped at the classic `QUANTA[resource]` maximum.
   */
  private nextQuantum(
    resource: QuotaResource,
    existing: QuotaLease | undefined,
    now: number,
    day: string,
  ): number {
    const ladder: readonly number[] = LEASE_QUANTUM_LADDER[resource];
    if (existing && existing.dayUtc === day && !existing.isExpired(now) && existing.shouldRenew()) {
      // Active isolate: climb one rung of the doubling ladder (capped at QUANTA).
      const idx = ladder.findIndex((q) => q >= existing.quantum);
      if (idx === -1) return ladder[ladder.length - 1]!;
      return ladder[Math.min(ladder.length - 1, idx + 1)]!;
    }
    // Cold start / expired lease: always the first (tiny) rung.
    return Math.min(QUANTA[resource], ladder[0]!);
  }

  /** Ledger view only if it belongs to the current UTC day (stale midnight data is ignored). */
  private freshLedger(now: number): QuotaLedgerView | null {
    if (this.ledger && this.ledger.day_utc === utcDay(now)) return this.ledger;
    return null;
  }

  currentLoad(): LoadState {
    const now = this.now();
    if (now < this.deniedUntil && this.deniedLoad) return this.deniedLoad;
    const fresh = this.freshLedger(now);
    if (fresh) return computeLoadState(fresh, fresh.external_ratio ?? 0);
    return 'ok';
  }

  ledgerView(): QuotaLedgerView | null {
    return this.freshLedger(this.now());
  }

  /** Single-flight: concurrent acquires for the same resource share one DO grant. */
  private readonly pendingGrants = new Map<QuotaResource, Promise<AcquireResult>>();

  /** Obtain (or renew) a lease for `resource`. Never calls DO after a limit/shed/paused verdict. */
  async acquire(resource: QuotaResource): Promise<AcquireResult> {
    const now = this.now();
    const day = utcDay(now);
    const existing = this.leases.get(resource);
    if (existing && existing.dayUtc === day && !existing.isExpired(now) && !existing.shouldRenew()) {
      return { ok: true, load: this.currentLoad(), ledger: this.ledger, retryAfterSeconds: 0, lease: existing };
    }
    const pending = this.pendingGrants.get(resource);
    if (pending) {
      const r = await pending;
      if (r.ok) {
        const lease = this.leases.get(resource);
        if (lease && lease.dayUtc === day && !lease.isExpired(now)) {
          return { ok: true, load: this.currentLoad(), ledger: this.ledger, retryAfterSeconds: 0, lease };
        }
      }
      return r;
    }
    const p = this.acquireInner(resource, now, day).finally(() => {
      if (this.pendingGrants.get(resource) === p) this.pendingGrants.delete(resource);
    });
    this.pendingGrants.set(resource, p);
    return p;
  }

  private async acquireInner(resource: QuotaResource, now: number, day: string): Promise<AcquireResult> {
    const isSolo = resource === 'solo_requests';
    if (isSolo && now < this.soloDeniedUntil && this.soloDeniedLoad) {
      // Solo cap is exhausted locally — never touches the main circuit breaker or the DO.
      return {
        ok: false,
        load: this.soloDeniedLoad,
        ledger: this.ledger,
        retryAfterSeconds: Math.max(1, this.soloDeniedUntil - now),
        reason: 'SOLO_CAP_REACHED',
      };
    }
    if (!isSolo && now < this.deniedUntil && this.deniedLoad) {
      return {
        ok: false,
        load: this.deniedLoad,
        ledger: this.ledger,
        retryAfterSeconds: Math.max(1, this.deniedUntil - now),
        reason: 'LOCAL_BREAKER',
      };
    }
    if (this.ledger && this.ledger.day_utc === day) {
      const state = computeLoadState(this.ledger, this.ledger.external_ratio ?? 0);
      if (state === 'limit' || state === 'shed' || state === 'paused') {
        // Breaker is open — do NOT call the DO.
        return { ok: false, load: state, ledger: this.ledger, retryAfterSeconds: this.retryAfter(now), reason: 'STATE_BLOCKED' };
      }
    }

    this.doGrantCalls += 1;
    let outcome: GrantOutcome;
    // Adaptive quantum: bootstrap for a cold isolate, ×2 ramp while it keeps consuming.
    const quantum = this.nextQuantum(resource, this.leases.get(resource), now, day);
    try {
      outcome = await this.grantFn(resource, quantum, now);
    } catch {
      outcome = { granted: false, reason: 'LEDGER_UNAVAILABLE', ledger: null };
    }
    if (outcome.ledger) this.ledger = outcome.ledger;

    if (outcome.granted) {
      const lease = new QuotaLease(resource, day, outcome.quantum ?? quantum, now, now + LEASE_TTL_SECONDS);
      this.leases.set(resource, lease);
      if (isSolo) {
        this.soloDeniedUntil = 0;
        this.soloDeniedLoad = null;
      } else {
        this.deniedUntil = 0;
        this.deniedLoad = null;
      }
      return { ok: true, load: this.currentLoad(), ledger: this.ledger, retryAfterSeconds: 0, lease };
    }

    const ledgerLoad = this.ledger ? computeLoadState(this.ledger, this.ledger.external_ratio ?? 0) : null;
    const load: LoadState =
      outcome.reason === 'LEDGER_UNAVAILABLE'
        ? 'limit'
        : ledgerLoad === 'paused' || ledgerLoad === 'shed'
          ? ledgerLoad
          : 'limit';
    const retryAfter = this.retryAfter(now);
    if (isSolo) {
      this.soloDeniedLoad = load;
      this.soloDeniedUntil = now + retryAfter;
      return { ok: false, load, ledger: this.ledger, retryAfterSeconds: retryAfter, reason: outcome.reason ?? 'CAP_REACHED' };
    }
    this.deniedLoad = load;
    this.deniedUntil = now + retryAfter;
    return { ok: false, load, ledger: this.ledger, retryAfterSeconds: retryAfter, reason: outcome.reason ?? 'CAP_REACHED' };
  }

  /** Consume units from an already-acquired lease. Returns false if absent/expired/empty. */
  consume(resource: QuotaResource, units = 1): boolean {
    const lease = this.leases.get(resource);
    if (!lease) return false;
    if (lease.isExpired(this.now())) return false;
    return lease.consume(units);
  }

  /** Consume up to `units` from the lease, returning how many were actually consumed. */
  consumeUpTo(resource: QuotaResource, units: number): number {
    const lease = this.leases.get(resource);
    if (!lease || lease.isExpired(this.now())) return 0;
    const n = Math.max(0, Math.min(units, lease.remaining));
    if (n > 0 && !lease.consume(n)) return 0;
    return n;
  }

  /** Local refund after a guarded operation aborts before doing the work. */
  refund(resource: QuotaResource, units = 1): void {
    const lease = this.leases.get(resource);
    if (lease && lease.consumed >= units) lease.refund(units);
  }

  private retryAfter(now: number): number {
    // Suçuk #631: the 0..900 s anti-stampede jitter is intentional (do not remove).
    return secondsToUtcMidnight(now) + this.jitter();
  }
}

/** Map internal load state to the `X-LEC-Load` header vocabulary (`ok|warn|limit|shed`). */
export function loadHeaderValue(load: LoadState): 'ok' | 'warn' | 'limit' | 'shed' {
  return load === 'paused' ? 'shed' : load;
}

/** Retry-After to send when paused/shed/limit (seconds to 00:00 UTC + jitter 0..900). */
export function quotaFailureCode(load: LoadState): 'E-1102' | 'E-1107' {
  return load === 'paused' ? 'E-1107' : 'E-1102';
}

/**
 * Parse `LEASE_CEILING_RATIO` from env. Default 0.65; `0.59` is the
 * `both + Alarm-Boost` ceiling (blueprint §6.7). Anything outside [0.59, 0.65]
 * fails safe down to 0.59 (never above 0.65 ⇒ never above the 77% lock).
 */
export function parseLeaseCeilingRatio(raw: string | undefined | null): number {
  if (raw === undefined || raw === null || raw === '') return LEASE_CEILING_RATIO;
  const n = Number(raw);
  if (!Number.isFinite(n) || n <= 0 || n > LEASE_CEILING_RATIO) return LEASE_RATIO_BOTH_BOOST;
  if (n < LEASE_RATIO_BOTH_BOOST) return LEASE_RATIO_BOTH_BOOST;
  return n;
}

/** Ceiling proof helper: maximum rows_written the node can ever consume per UTC day. */
export function maxDailyRowsWritten(ratio: number = LEASE_CEILING_RATIO): number {  const writeCap = ratio === LEASE_CEILING_RATIO ? ROWS_WRITTEN_LEASE_CAP : Math.floor(ROWS_WRITTEN_LIMIT * ratio);
  return writeCap + RING_FENCE_ALARM + LEDGER_WRITE_CEILING;
}

export function assertCeilingLocks(): void {
  if (REQUESTS_LIMIT !== 100_000 || ROWS_READ_LIMIT !== 5_000_000 || ROWS_WRITTEN_LIMIT !== 100_000) {
    throw new Error('quota locks drifted from blueprint v2.0');
  }
  if (LOAD_WARN_RATIO !== 0.65 || LOAD_LIMIT_RATIO !== 0.85 || LOAD_PAUSED_RATIO !== 0.95) {
    throw new Error('load thresholds drifted from #554/#555 lock (ok<65 · warn>=65 · limit>=85 · paused>=95)');
  }
  if (LEASE_CEILING_RATIO !== 0.65) throw new Error('LEASE_CEILING_RATIO must be 0.65');
  if (LEASE_RATIO_BOTH_BOOST !== 0.59) throw new Error('LEASE_RATIO_BOTH_BOOST must be 0.59');
  if (maxDailyRowsWritten() !== 76_950) throw new Error('rows_written ceiling composition drifted');
  if (maxDailyRowsWritten() >= 0.77 * ROWS_WRITTEN_LIMIT) throw new Error('ceiling must stay <= 77%');
  // both + Alarm-Boost: 59% lease (59,000) + ring fence (11,520) + ledger (430) + boost writes (5,856) = 76,806 ≤ 77%.
  if (maxDailyRowsWritten(LEASE_RATIO_BOTH_BOOST) !== 70_950) throw new Error('both+boost rows_written ceiling drifted');
  if (maxDailyRowsWritten(LEASE_RATIO_BOTH_BOOST) + 5_856 !== 76_806) throw new Error('both+boost ceiling composition drifted');
  if (maxDailyRowsWritten(LEASE_RATIO_BOTH_BOOST) + 5_856 >= 0.77 * ROWS_WRITTEN_LIMIT) {
    throw new Error('both+boost ceiling must stay <= 77%');
  }
  if (DAILY_LIMITS.rows_read !== 5_000_000) throw new Error('rows_read lock drifted');
  if (LEASE_CAPS.rows_written !== 65_000 || LEASE_CAPS.requests !== 65_000 || LEASE_CAPS.rows_read !== 3_250_000) {
    throw new Error('lease caps drifted');
  }
  if (LEASE_CAPS.solo_requests !== 6_500) throw new Error('solo lease cap drifted');
  if (RING_FENCE_ALARM !== 11_520) throw new Error('ring fence drifted');
  if (QUANTA.requests !== 2500 || QUANTA.rows_read !== 10000 || QUANTA.rows_written !== 1000 || QUANTA.solo_requests !== 500) {
    throw new Error('lease quanta drifted');
  }
  // Adaptive cold-start ladder (Jack #628): bootstrap = first rung, last rung = QUANTA.
  if (
    BOOTSTRAP_QUANTA.requests !== LEASE_QUANTUM_LADDER.requests[0] ||
    BOOTSTRAP_QUANTA.rows_read !== LEASE_QUANTUM_LADDER.rows_read[0] ||
    BOOTSTRAP_QUANTA.rows_written !== LEASE_QUANTUM_LADDER.rows_written[0] ||
    BOOTSTRAP_QUANTA.solo_requests !== LEASE_QUANTUM_LADDER.solo_requests[0]
  ) {
    throw new Error('bootstrap lease quanta must be the first ladder rung');
  }
  for (const res of ['requests', 'rows_read', 'rows_written', 'solo_requests'] as const) {
    const ladder: readonly number[] = LEASE_QUANTUM_LADDER[res];
    if (ladder[ladder.length - 1] !== QUANTA[res]) throw new Error(`lease ladder top rung drifted for ${res}`);
    for (let i = 1; i < ladder.length; i++) {
      if (ladder[i]! <= ladder[i - 1]!) throw new Error(`lease ladder must increase for ${res}`);
    }
  }
  // 57 cold isolates = 1,824 req (2.8% of the 65,000 cap); 500 cold isolates = 16,000 req (24.6%).
  if (57 * BOOTSTRAP_QUANTA.requests !== 1_824) throw new Error('cold-isolate bootstrap burn drifted (57)');
  if (500 * BOOTSTRAP_QUANTA.requests !== 16_000) throw new Error('cold-isolate bootstrap burn drifted (500)');
  if (500 * BOOTSTRAP_QUANTA.requests >= LOAD_WARN_RATIO * REQUESTS_LIMIT) {
    throw new Error('cold-isolate bootstrap burn must stay well below the 65% warn threshold');
  }
  if (MAX_DAILY_ROWS_WRITTEN_CEILING !== 77_000) throw new Error('daily rows-written 77% ceiling drifted');
  if (MAX_DAILY_ROWS_WRITTEN_CEILING > 0.77 * ROWS_WRITTEN_LIMIT) throw new Error('daily rows-written ceiling must stay <= 77%');
  const caps59 = leaseCapsForRatio(LEASE_RATIO_BOTH_BOOST);
  if (caps59.requests !== 59_000 || caps59.rows_written !== 59_000 || caps59.rows_read !== 2_950_000) {
    throw new Error('both+boost lease caps drifted');
  }
  let threw = false;
  try {
    leaseCapsForRatio(0.66);
  } catch {
    threw = true;
  }
  if (!threw) throw new Error('leaseCapsForRatio must reject ratios above 0.65');
}
