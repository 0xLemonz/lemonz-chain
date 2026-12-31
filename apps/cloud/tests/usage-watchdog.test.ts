import { describe, expect, it } from 'vitest';
import {
  CF_GRAPHQL_ENDPOINT,
  activeTimeToGbSeconds,
  buildUsageRequestBody,
  computeExternalRatio,
  fetchAccountUsage,
  parseUsageResponse,
  persistWatchdog,
  unknownUsageSnapshot,
  LEC_DAILY_USAGE_QUERY,
} from '../src/usage-watchdog';
import { computeLoadState, utcDay } from '../src/quota-lease';
import { LeaseManager, QUOTA_LEASE_DDL, WATCHDOG_STATE_DDL } from '../src/quota-lease';
import { NodeSqlStorage } from './helpers/node-sql';
import { makeFetch, jsonRes } from './helpers/peer-cards';

const NOW = Date.UTC(2026, 11, 30, 12, 0, 0) / 1000; // 2026-12-30T12:00:00Z
const DAY = utcDay(NOW);

function graphqlResponse(over: Record<string, unknown> = {}) {
  return {
    data: {
      viewer: {
        accounts: [
          {
            workersInvocationsAdaptive: [
              { sum: { requests: 1000, errors: 2, subrequests: 10 }, quantiles: { cpuTimeP50: 3000, cpuTimeP99: 6500 } },
              { sum: { requests: 500, errors: 0, subrequests: 5 }, quantiles: { cpuTimeP50: 1000, cpuTimeP99: 4200 } },
            ],
            durableObjectsInvocationsAdaptiveGroups: [{ sum: { requests: 2000 } }, { sum: { requests: 500 } }],
            durableObjectsPeriodicGroups: [
              { sum: { rowsRead: 100000, rowsWritten: 5000, activeTime: 8000 } },
              { sum: { rowsRead: 50000, rowsWritten: 2000, activeTime: 2000 } },
            ],
            durableObjectsStorageGroups: [{ max: { storedBytes: 1024 * 1024 } }],
            ...over,
          },
        ],
      },
    },
  };
}

describe('usage-watchdog — GraphQL parsing & external_ratio', () => {
  it('parseUsageResponse sums all groups into a daily snapshot (requests, DO req, rows, duration, storage, cpu p99)', () => {
    const snap = parseUsageResponse(graphqlResponse(), DAY, NOW);
    expect(snap).toMatchObject({
      day_utc: DAY,
      req_used: 1500,
      do_req_used: 2500,
      rows_read_used: 150000,
      rows_written_used: 7000,
      storage_used: 1024 * 1024,
      state: 'ok',
      updated_at: NOW,
      cpu_time_p50_us: 3000,
      cpu_time_p99_us: 6500,
    });
    expect(snap.duration_used).toBeCloseTo(activeTimeToGbSeconds(10000), 9);
    expect(snap.duration_used).toBeCloseTo(1.25, 9); // 10,000 ms × 0.125 MB / 1000 = 1.25 GB-s
    expect(snap.external_ratio).toBeCloseTo(Math.max(1500 / 100_000, 2500 / 100_000, 150000 / 5_000_000, 7000 / 100_000, 1.25 / 13_000, 1 / 5120), 9);
  });

  it('parseUsageResponse also accepts non-list (single object) adaptive groups', () => {
    const snap = parseUsageResponse(
      graphqlResponse({
        workersInvocationsAdaptive: { sum: { requests: 42 }, quantiles: {} },
        durableObjectsInvocationsAdaptiveGroups: { sum: { requests: 7 } },
        durableObjectsPeriodicGroups: { sum: { rowsRead: 1, rowsWritten: 2, activeTime: 0 } },
        durableObjectsStorageGroups: { max: { storedBytes: 0 } },
      }),
      DAY,
      NOW,
    );
    expect(snap.req_used).toBe(42);
    expect(snap.do_req_used).toBe(7);
    expect(snap.rows_read_used).toBe(1);
    expect(snap.rows_written_used).toBe(2);
  });

  it('computeExternalRatio = max of the six ratios, clamped to [0,1]', () => {
    const zero = { req_used: 0, do_req_used: 0, rows_read_used: 0, rows_written_used: 0, duration_used: 0, storage_used: 0 };
    expect(computeExternalRatio(zero)).toBe(0);
    expect(computeExternalRatio({ ...zero, req_used: 50_000 })).toBeCloseTo(0.5, 9);
    expect(computeExternalRatio({ ...zero, do_req_used: 85_000 })).toBeCloseTo(0.85, 9);
    expect(computeExternalRatio({ ...zero, rows_read_used: 4_000_000 })).toBeCloseTo(0.8, 9);
    expect(computeExternalRatio({ ...zero, rows_written_used: 95_000 })).toBeCloseTo(0.95, 9);
    expect(computeExternalRatio({ ...zero, duration_used: 11_050 })).toBeCloseTo(0.85, 9);
    expect(computeExternalRatio({ ...zero, storage_used: 5 * 1024 * 1024 * 1024 })).toBe(1);
    expect(computeExternalRatio({ ...zero, req_used: 999_999 })).toBe(1); // clamped
    expect(computeExternalRatio({ ...zero, req_used: -5 })).toBe(0);
  });

  it('parseUsageResponse throws on GraphQL errors or missing data ⇒ unknown snapshot with ratio 0', () => {
    expect(() => parseUsageResponse({ errors: [{ message: 'nope' }] }, DAY, NOW)).toThrow();
    expect(() => parseUsageResponse({ data: { viewer: { accounts: [] } } }, DAY, NOW)).toThrow();
    expect(() => parseUsageResponse(null, DAY, NOW)).toThrow();
    const unknown = unknownUsageSnapshot(DAY, NOW, 'graphql_http_500');
    expect(unknown).toMatchObject({ state: 'unknown', external_ratio: 0, req_used: 0, error: 'graphql_http_500' });
  });

  it('fetchAccountUsage: not configured ⇒ unknown; GraphQL error/HTTP failure ⇒ unknown with ratio 0 (never throws)', async () => {
    const noToken = await fetchAccountUsage({}, NOW);
    expect(noToken).toMatchObject({ state: 'unknown', external_ratio: 0 });

    const { fetchImpl, calls } = makeFetch(() => jsonRes(graphqlResponse()));
    const ok = await fetchAccountUsage({ CF_ANALYTICS_TOKEN: 'cf_token_secret', CF_ACCOUNT_ID: 'acct123' }, NOW, fetchImpl);
    expect(ok.state).toBe('ok');
    expect(calls[0]!.url).toBe(CF_GRAPHQL_ENDPOINT);
    expect(calls[0]!.init!.method).toBe('POST');
    expect(calls[0]!.init!.redirect).toBe('error');
    expect(calls[0]!.init!.credentials).toBe('omit');
    expect((calls[0]!.init!.headers as Record<string, string>).authorization).toBe('Bearer cf_token_secret');
    expect(calls[0]!.init!.signal).toBeInstanceOf(AbortSignal);
    expect(String(calls[0]!.init!.body)).toContain(LEC_DAILY_USAGE_QUERY.slice(0, 30));

    const http500 = await fetchAccountUsage(
      { CF_ANALYTICS_TOKEN: 't', CF_ACCOUNT_ID: 'a' },
      NOW,
      async () => new Response('nope', { status: 500 }),
    );
    expect(http500).toMatchObject({ state: 'unknown', external_ratio: 0 });

    const netErr = await fetchAccountUsage(
      { CF_ANALYTICS_TOKEN: 't', CF_ACCOUNT_ID: 'a' },
      NOW,
      async () => {
        throw new Error('network down');
      },
    );
    expect(netErr).toMatchObject({ state: 'unknown', external_ratio: 0 });
  });

  it('buildUsageRequestBody sets the UTC day window variables', () => {
    const body = JSON.parse(buildUsageRequestBody('acct1', '2026-12-30')) as { variables: Record<string, string> };
    expect(body.variables).toEqual({
      accountTag: 'acct1',
      dayStart: '2026-12-30T00:00:00Z',
      dayEnd: '2026-12-31T00:00:00.000Z',
      day: '2026-12-30',
    });
  });

  it('persistWatchdog POSTs the snapshot to /internal/watchdog via the RPC bridge', async () => {
    const sent: Array<{ path: string; body?: Record<string, unknown> }> = [];
    const ok = await persistWatchdog(async (path, init) => {
      sent.push({ path, body: init?.body as Record<string, unknown> });
      return { status: 200, body: { ok: true } };
    }, unknownUsageSnapshot(DAY, NOW));
    expect(ok).toBe(true);
    expect(sent[0]!.path).toBe('/internal/watchdog');
    expect(sent[0]!.body!.day_utc).toBe(DAY);
    const failed = await persistWatchdog(async () => ({ status: 500, body: null }), unknownUsageSnapshot(DAY, NOW));
    expect(failed).toBe(false);
  });
});

describe('usage-watchdog — integration with computeLoadState & LeaseManager', () => {
  const base = { req_reserved: 0, read_reserved: 0, write_reserved: 0, alarm_write_used: 0, ledger_writes: 0 };

  it('external_ratio >= 0.85 ⇒ limit, >= 0.95 ⇒ paused (shed), 0.65 ⇒ warn', () => {
    expect(computeLoadState(base, 0.1)).toBe('ok');
    expect(computeLoadState(base, 0.65)).toBe('warn');
    expect(computeLoadState(base, 0.8499)).toBe('warn');
    expect(computeLoadState(base, 0.85)).toBe('limit');
    expect(computeLoadState(base, 0.95)).toBe('paused');
    // Ledger ratio and external ratio combine with max().
    expect(computeLoadState({ ...base, req_reserved: 10_000 }, 0.2)).toBe('ok');
    expect(computeLoadState({ ...base, req_reserved: 10_000 }, 0.9)).toBe('limit');
  });

  it('LeaseManager picks up the persisted watchdog ratio: grant refused at ≥0.85, resumed after the row resets', () => {
    const sql = new NodeSqlStorage();
    sql.execScript(QUOTA_LEASE_DDL);
    sql.execScript(WATCHDOG_STATE_DDL);
    const mgr = new LeaseManager(sql, () => NOW);
    expect(mgr.grant('requests', 2_500, NOW).granted).toBe(true);

    // Persist external 0.85 for today and drop the cached ratio (as ChainDO.setWatchdog does).
    sql.db
      .prepare(
        `INSERT INTO watchdog_state (id, day_utc, external_ratio, state, updated_at) VALUES (1, ?, 0.85, 'ok', ?)
         ON CONFLICT(id) DO UPDATE SET day_utc = excluded.day_utc, external_ratio = excluded.external_ratio, updated_at = excluded.updated_at`,
      )
      .run(DAY, NOW);
    mgr.invalidateWatchdog();
    const denied = mgr.grant('requests', 2_500, NOW);
    expect(denied.granted).toBe(false);
    expect(denied.reason).toBe('STATE_BLOCKED');
    expect(denied.ledger.state).toBe('limit');
    expect(denied.ledger.external_ratio).toBe(0.85);

    // 0.95 ⇒ paused.
    sql.db.prepare(`UPDATE watchdog_state SET external_ratio = 0.95 WHERE id = 1`).run();
    mgr.invalidateWatchdog();
    expect(mgr.ledger(NOW).state).toBe('paused');

    // Stale day in watchdog_state is ignored (yesterday's ratio never leaks).
    sql.db.prepare(`UPDATE watchdog_state SET day_utc = '2026-12-29', external_ratio = 0.99 WHERE id = 1`).run();
    mgr.invalidateWatchdog();
    expect(mgr.ledger(NOW).state).toBe('ok');
    expect(mgr.grant('requests', 2_500, NOW).granted).toBe(true);
  });
});
