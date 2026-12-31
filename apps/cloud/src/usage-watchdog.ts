/**
 * Phase 7 Wave 2 — `src/usage-watchdog.ts`
 *
 * Layer-1 (optional) account-wide usage watchdog (blueprint §3.5, §6.6):
 *  - every 15 minutes (cron `every-15-min cron`) the node queries Cloudflare's
 *    GraphQL Analytics API with an optional, read-only `CF_ANALYTICS_TOKEN`
 *    (`Account Analytics:Read` only);
 *  - the response is parsed into a daily snapshot; failures fail-safe to
 *    `state: 'unknown'`, `external_ratio: 0` (Layer-0 ledger ceilings still
 *    guarantee ≤ 77% of every free-tier limit on their own);
 *  - `external_ratio = max(req/100k, do_req/100k, read/5M, write/100k,
 *    duration/13,000, storage/5GB)` clamped to [0, 1];
 *  - the snapshot is persisted in ChainDO (`watchdog_state`) and merged into
 *    `computeLoadState(ledger, external_ratio)`: ≥85% ⇒ limit, ≥95% ⇒ paused
 *    (X-LEC-Load: shed) for the whole account, including traffic from other
 *    Workers products on the same account.
 *
 * The token is only ever sent in the `Authorization: Bearer` header of the
 * GraphQL request and is never logged, echoed, or stored in a response body.
 */

import {
  DAILY_LIMITS,
  REQUESTS_LIMIT,
  ROWS_READ_LIMIT,
  ROWS_WRITTEN_LIMIT,
  type WatchdogView,
} from './types';
import { utcDay } from './quota-lease';

export const CF_GRAPHQL_ENDPOINT = 'https://api.cloudflare.com/client/v4/graphql';
export const WATCHDOG_TIMEOUT_MS = 3000;

/** Free-tier reference ceilings (§6.1). */
export const USAGE_LIMITS = {
  requests: REQUESTS_LIMIT,
  do_requests: REQUESTS_LIMIT,
  rows_read: ROWS_READ_LIMIT,
  rows_written: ROWS_WRITTEN_LIMIT,
  duration_gbs: 13_000,
  storage_bytes: 5 * 1024 * 1024 * 1024,
} as const;

/** GraphQL query from blueprint §3.5 (daily UTC window). */
export const LEC_DAILY_USAGE_QUERY = `query LecDailyUsage($accountTag: String!, $dayStart: DateTime!, $dayEnd: DateTime!, $day: Date!) {
  viewer {
    accounts(filter: { accountTag: $accountTag }) {
      workersInvocationsAdaptive(limit: 1000, filter: { datetime_geq: $dayStart, datetime_leq: $dayEnd }) {
        sum { requests errors subrequests }
        quantiles { cpuTimeP50 cpuTimeP99 }
        dimensions { datetime scriptName status }
      }
      durableObjectsInvocationsAdaptiveGroups(limit: 1000, filter: { date_geq: $day, date_leq: $day }) {
        sum { requests }
      }
      durableObjectsPeriodicGroups(limit: 1000, filter: { date_geq: $day, date_leq: $day }) {
        sum { rowsRead rowsWritten activeTime }
      }
      durableObjectsStorageGroups(limit: 100) {
        max { storedBytes }
      }
    }
  }
}`;

export interface UsageSnapshot {
  day_utc: string;
  req_used: number;
  do_req_used: number;
  rows_read_used: number;
  rows_written_used: number;
  duration_used: number;
  storage_used: number;
  external_ratio: number;
  state: 'ok' | 'unknown';
  updated_at: number;
  cpu_time_p50_us?: number;
  cpu_time_p99_us?: number;
  error?: string;
}

export interface WatchdogEnv {
  CF_ANALYTICS_TOKEN?: string;
  CF_ACCOUNT_ID?: string;
  FETCH?: (input: string, init?: RequestInit) => Promise<Response>;
}

interface GraphQlGroup {
  sum?: Record<string, number | undefined>;
  max?: Record<string, number | undefined>;
  quantiles?: Record<string, number | undefined>;
}

function asArray(v: unknown): GraphQlGroup[] {
  if (Array.isArray(v)) return v as GraphQlGroup[];
  if (v && typeof v === 'object') return [v as GraphQlGroup];
  return [];
}

function num(v: unknown): number {
  const n = Number(v);
  return Number.isFinite(n) && n > 0 ? n : 0;
}

/** `activeTime` is milliseconds of DO active time; 128 MB memory ⇒ GB-seconds = ms · 0.000125. */
export function activeTimeToGbSeconds(activeTimeMs: number): number {
  return (num(activeTimeMs) / 1000) * 0.125;
}

/**
 * Parse a Cloudflare GraphQL response into a daily usage snapshot. Any missing
 * `data.viewer.accounts[0]` or non-empty `errors` throws — the caller maps it to
 * the fail-safe `unknown` snapshot.
 */
export function parseUsageResponse(json: unknown, dayUtc: string, nowSec = Math.floor(Date.now() / 1000)): UsageSnapshot {
  if (json === null || typeof json !== 'object') throw new Error('graphql: response is not an object');
  const root = json as { data?: unknown; errors?: unknown[] };
  if (Array.isArray(root.errors) && root.errors.length > 0) {
    throw new Error(`graphql: ${root.errors.length} error(s) in response`);
  }
  const viewer = (root.data as { viewer?: { accounts?: unknown[] } } | undefined)?.viewer;
  const accounts = viewer?.accounts;
  if (!Array.isArray(accounts) || accounts.length === 0) throw new Error('graphql: viewer.accounts missing');
  const acct = accounts[0] as Record<string, unknown>;

  const workers = asArray(acct.workersInvocationsAdaptive);
  let req_used = 0;
  let cpu50 = 0;
  let cpu99 = 0;
  for (const g of workers) {
    req_used += num(g.sum?.requests);
    cpu50 = Math.max(cpu50, num(g.quantiles?.cpuTimeP50));
    cpu99 = Math.max(cpu99, num(g.quantiles?.cpuTimeP99));
  }
  const doInv = asArray(acct.durableObjectsInvocationsAdaptiveGroups);
  let do_req_used = 0;
  for (const g of doInv) do_req_used += num(g.sum?.requests);
  const periodic = asArray(acct.durableObjectsPeriodicGroups);
  let rows_read_used = 0;
  let rows_written_used = 0;
  let duration_used = 0;
  for (const g of periodic) {
    rows_read_used += num(g.sum?.rowsRead);
    rows_written_used += num(g.sum?.rowsWritten);
    duration_used += activeTimeToGbSeconds(num(g.sum?.activeTime));
  }
  let storage_used = 0;
  for (const g of asArray(acct.durableObjectsStorageGroups)) {
    storage_used = Math.max(storage_used, num(g.max?.storedBytes));
  }
  const snap: UsageSnapshot = {
    day_utc: dayUtc,
    req_used,
    do_req_used,
    rows_read_used,
    rows_written_used,
    duration_used,
    storage_used,
    external_ratio: computeExternalRatio({
      req_used,
      do_req_used,
      rows_read_used,
      rows_written_used,
      duration_used,
      storage_used,
    }),
    state: 'ok',
    updated_at: nowSec,
    ...(cpu50 > 0 ? { cpu_time_p50_us: cpu50 } : {}),
    ...(cpu99 > 0 ? { cpu_time_p99_us: cpu99 } : {}),
  };
  return snap;
}

/** `max` of the six account-wide ratios, clamped to [0, 1]. */
export function computeExternalRatio(usage: {
  req_used: number;
  do_req_used: number;
  rows_read_used: number;
  rows_written_used: number;
  duration_used: number;
  storage_used: number;
}): number {
  const ratios = [
    num(usage.req_used) / USAGE_LIMITS.requests,
    num(usage.do_req_used) / USAGE_LIMITS.do_requests,
    num(usage.rows_read_used) / USAGE_LIMITS.rows_read,
    num(usage.rows_written_used) / USAGE_LIMITS.rows_written,
    num(usage.duration_used) / USAGE_LIMITS.duration_gbs,
    num(usage.storage_used) / USAGE_LIMITS.storage_bytes,
  ];
  const max = Math.max(0, ...ratios);
  return Math.min(1, Math.max(0, max));
}

/** The `state: 'unknown'` fail-safe snapshot (ratio 0 — Layer-0 ceilings still hold). */
export function unknownUsageSnapshot(dayUtc: string, nowSec: number, error?: string): UsageSnapshot {
  return {
    day_utc: dayUtc,
    req_used: 0,
    do_req_used: 0,
    rows_read_used: 0,
    rows_written_used: 0,
    duration_used: 0,
    storage_used: 0,
    external_ratio: 0,
    state: 'unknown',
    updated_at: nowSec,
    ...(error ? { error: error.slice(0, 200) } : {}),
  };
}

export function buildUsageRequestBody(accountTag: string, dayUtc: string): string {
  const dayStart = `${dayUtc}T00:00:00Z`;
  const next = new Date((Math.floor(Date.parse(`${dayUtc}T00:00:00Z`) / 1000) + 86_400) * 1000).toISOString();
  return JSON.stringify({
    query: LEC_DAILY_USAGE_QUERY,
    variables: { accountTag, dayStart, dayEnd: next, day: dayUtc },
  });
}

/**
 * Query the GraphQL Analytics API (3 s timeout, no redirects, no credentials in
 * the URL). Never throws: all failures produce the `unknown` snapshot.
 */
export async function fetchAccountUsage(
  env: WatchdogEnv,
  nowSec: number,
  fetchImpl?: (input: string, init?: RequestInit) => Promise<Response>,
): Promise<UsageSnapshot> {
  const day = utcDay(nowSec);
  const token = env.CF_ANALYTICS_TOKEN;
  const account = env.CF_ACCOUNT_ID;
  if (!token || !account) {
    return unknownUsageSnapshot(day, nowSec, 'watchdog_not_configured');
  }
  const f = fetchImpl ?? env.FETCH ?? ((input: string, init?: RequestInit) => fetch(input, init));
  try {
    const res = await f(CF_GRAPHQL_ENDPOINT, {
      method: 'POST',
      redirect: 'error',
      credentials: 'omit',
      headers: {
        authorization: `Bearer ${token}`,
        'content-type': 'application/json',
        accept: 'application/json',
      },
      body: buildUsageRequestBody(account, day),
      signal: AbortSignal.timeout(WATCHDOG_TIMEOUT_MS),
    });
    if (res.status !== 200) {
      return unknownUsageSnapshot(day, nowSec, `graphql_http_${res.status}`);
    }
    const json = (await res.json()) as unknown;
    return parseUsageResponse(json, day, nowSec);
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    return unknownUsageSnapshot(day, nowSec, `graphql_error: ${msg}`);
  }
}

export type WatchdogRpc = (path: string, init?: { method?: string; body?: unknown }) => Promise<{ status: number; body: unknown }>;

/** Persist the snapshot in ChainDO (`POST /internal/watchdog`). */
export async function persistWatchdog(rpc: WatchdogRpc, snapshot: UsageSnapshot): Promise<boolean> {
  try {
    const r = await rpc('/internal/watchdog', {
      method: 'POST',
      body: {
        day_utc: snapshot.day_utc,
        req_used: snapshot.req_used,
        do_req_used: snapshot.do_req_used,
        rows_read_used: snapshot.rows_read_used,
        rows_written_used: snapshot.rows_written_used,
        duration_used: snapshot.duration_used,
        storage_used: snapshot.storage_used,
        external_ratio: snapshot.external_ratio,
        state: snapshot.state,
      },
    });
    return r.status === 200 || r.status === 201;
  } catch {
    return false;
  }
}

/** Map a persisted watchdog row to the `WatchdogView` exposed on `/v1/status`. */
export function toWatchdogView(snapshot: UsageSnapshot): WatchdogView {
  return {
    day_utc: snapshot.day_utc,
    req_used: snapshot.req_used,
    do_req_used: snapshot.do_req_used,
    rows_read_used: snapshot.rows_read_used,
    rows_written_used: snapshot.rows_written_used,
    duration_used: snapshot.duration_used,
    storage_used: snapshot.storage_used,
    external_ratio: snapshot.external_ratio,
    state: snapshot.state,
    updated_at: snapshot.updated_at,
  };
}

/** Re-exported so callers can assert the daily limits used by the ratio math. */
export const WATCHDOG_DAILY_LIMITS = { ...DAILY_LIMITS } as const;
