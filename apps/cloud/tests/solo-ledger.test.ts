import { describe, expect, it } from 'vitest';
import {
  EdgeQuotaClient,
  LeaseManager,
  QUOTA_LEASE_DDL,
  WATCHDOG_STATE_DDL,
  assertCeilingLocks,
  computeLoadState,
  loadHeaderValue,
  maxDailyRowsWritten,
  parseLeaseCeilingRatio,
  quotaHeaderValue,
  utcDay,
  type GrantOutcome,
} from '../src/quota-lease';
import { NodeSqlStorage, makeTestDo } from './helpers/node-sql';
import {
  BOOTSTRAP_QUANTA,
  DAILY_LIMITS,
  LEASE_CAPS,
  LEASE_CEILING_RATIO,
  LEASE_RATIO_BOTH_BOOST,
  QUANTA,
  SOLO_QUANTUM,
  SOLO_REQ_CAP,
  leaseCapsForRatio,
  type LoadState,
} from '../src/types';
import { handleRequest, resetAllIsolateState, type WorkerEnv } from '../src/worker';
import { InMemoryEdgeCache, InProcessDoNamespace } from './helpers/node-sql';

const T0 = Date.UTC(2026, 11, 30, 12, 0, 0) / 1000;

function makeManager(): { sql: NodeSqlStorage; mgr: LeaseManager } {
  const sql = new NodeSqlStorage();
  sql.execScript(QUOTA_LEASE_DDL);
  sql.execScript(WATCHDOG_STATE_DDL);
  sql.resetLog();
  return { sql, mgr: new LeaseManager(sql, () => T0) };
}

describe('Phase 7 Wave 2 — solo_requests ledger source', () => {
  it('constants: SOLO_REQ_CAP=6,500, quantum=500, 10% of the 65k lease; daily limit shares requests', () => {
    expect(SOLO_REQ_CAP).toBe(6_500);
    expect(SOLO_QUANTUM).toBe(500);
    expect(QUANTA.solo_requests).toBe(500);
    expect(LEASE_CAPS.solo_requests).toBe(6_500);
    expect(DAILY_LIMITS.solo_requests).toBe(100_000);
    expect(() => assertCeilingLocks()).not.toThrow();
  });

  it('grant("solo_requests") stops at exactly 6,500 (13 × 500) and never overshoots', () => {
    const { mgr } = makeManager();
    let granted = 0;
    for (let i = 0; i < 20; i++) {
      const r = mgr.grant('solo_requests', 500, T0);
      if (r.granted) {
        granted += 1;
        expect(r.quantum).toBe(500);
      } else {
        expect(r.reason).toBe('CAP_REACHED');
      }
    }
    expect(granted).toBe(13);
    const ledger = mgr.ledger(T0);
    expect(ledger.solo_req_reserved).toBe(6_500);
    expect(ledger.ledger_writes).toBe(13);
    // A partial last grant (e.g. 200 headroom) is allowed and never exceeds the cap.
    const sql2 = new NodeSqlStorage();
    sql2.execScript(QUOTA_LEASE_DDL);
    const m2 = new LeaseManager(sql2, () => T0);
    for (let i = 0; i < 12; i++) expect(m2.grant('solo_requests', 500, T0).granted).toBe(true); // 6,000
    const partial = m2.grant('solo_requests', 500, T0);
    expect(partial.granted).toBe(true);
    expect(partial.quantum).toBe(500);
    expect(m2.grant('solo_requests', 500, T0).granted).toBe(false);
    expect(m2.ledger(T0).solo_req_reserved).toBe(6_500);
  });

  it('a sole-request cap does NOT starve normal users: requests/read/write budgets stay fully available', () => {
    const { mgr } = makeManager();
    for (let i = 0; i < 13; i++) mgr.grant('solo_requests', 500, T0);
    expect(mgr.grant('solo_requests', 500, T0).granted).toBe(false);
    // Normal request budget: 26 × 2,500 = 65,000 still grants.
    let reqGrants = 0;
    for (let i = 0; i < 30; i++) if (mgr.grant('requests', 2_500, T0).granted) reqGrants += 1;
    expect(reqGrants).toBe(26);
    expect(mgr.ledger(T0).req_reserved).toBe(65_000);
    expect(mgr.grant('rows_read', 10_000, T0).granted).toBe(true);
    expect(mgr.grant('rows_written', 1_000, T0).granted).toBe(true);
    // The solo reservation itself is only 6.5% of the request daily limit — ledger state is not even `warn`.
    const ledger = mgr.ledger(T0);
    expect(ledger.state).toBe('warn'); // warn here only because normal requests hit 65% cap
    const sql2 = new NodeSqlStorage();
    sql2.execScript(QUOTA_LEASE_DDL);
    const soloOnly = new LeaseManager(sql2, () => T0);
    for (let i = 0; i < 13; i++) soloOnly.grant('solo_requests', 500, T0);
    expect(soloOnly.ledger(T0).state).toBe('ok');
  });

  it('quotaHeaderValue reports solo=<pct of 6,500> clamped 0..100', () => {
    const ledger = {
      day_utc: utcDay(T0),
      req_reserved: 0,
      read_reserved: 0,
      write_reserved: 0,
      solo_req_reserved: 3_250,
      alarm_write_used: 0,
      ledger_writes: 0,
      active_leases: 0,
      state: 'ok' as LoadState,
      updated_at: T0,
    };
    expect(quotaHeaderValue(ledger, T0)).toContain('solo=50;');
    expect(quotaHeaderValue({ ...ledger, solo_req_reserved: 6_500 }, T0)).toContain('solo=100;');
    expect(quotaHeaderValue({ ...ledger, solo_req_reserved: 9_999 }, T0)).toContain('solo=100;');
    expect(quotaHeaderValue({ ...ledger, solo_req_reserved: 0 }, T0)).toContain('solo=0;');
  });

  it('EdgeQuotaClient solo denial is isolated from the main breaker (other resources still acquire)', async () => {
    const sql = new NodeSqlStorage();
    sql.execScript(QUOTA_LEASE_DDL);
    sql.execScript(WATCHDOG_STATE_DDL);
    const mgr = new LeaseManager(sql, () => T0);
    let grantCalls = 0;
    const client = new EdgeQuotaClient({
      now: () => T0,
      grant: async (resource, quantum, nowSec) => {
        grantCalls += 1;
        const r = mgr.grant(resource, quantum, nowSec);
        return { granted: r.granted, ...(r.reason ? { reason: r.reason } : {}), quantum: r.quantum, ledger: r.ledger } satisfies GrantOutcome;
      },
    });
    // Exhaust the solo budget through the adaptive ramp: bootstrap 10 → 20 → … → 500 (cap),
    // consuming every lease fully (≥80% ⇒ renew) until the 6,500 cap refuses the next grant.
    const quanta: number[] = [];
    for (let i = 0; i < 40; i++) {
      const a = await client.acquire('solo_requests');
      if (!a.ok) break;
      quanta.push(a.lease!.quantum);
      expect(client.consume('solo_requests', a.lease!.remaining)).toBe(true);
    }
    // 8+16+32+64+128+256 = 504, then 11 × 500 = 5,500 (6,004), then a partial 496 → 6,500.
    expect(quanta.slice(0, 6)).toEqual([8, 16, 32, 64, 128, 256]);
    expect(quanta.every((q) => q <= 500)).toBe(true);
    expect(quanta[quanta.length - 1]).toBe(496);
    expect(quanta.reduce((s, q) => s + q, 0)).toBe(6_500);
    const denied = await client.acquire('solo_requests');
    expect(denied.ok).toBe(false);
    expect(denied.load).toBe('limit');
    // Main breaker is still closed: requests acquire succeeds and the ledger load is ok.
    expect(client.currentLoad()).toBe('ok');
    const req = await client.acquire('requests');
    expect(req.ok).toBe(true);
    expect(req.lease!.quantum).toBe(BOOTSTRAP_QUANTA.requests);
    // Subsequent solo attempts hit the local solo breaker without more DO grants.
    const callsBefore = grantCalls;
    for (let i = 0; i < 5; i++) {
      const r = await client.acquire('solo_requests');
      expect(r.ok).toBe(false);
      expect(r.load).toBe('limit');
    }
    expect(grantCalls).toBe(callsBefore);
    expect(loadHeaderValue(denied.load)).toBe('limit');
  });

  it('invalid quanta (>cap, non-integer) are refused without a write', () => {
    const { sql, mgr } = makeManager();
    expect(mgr.grant('solo_requests', 6_501, T0).reason).toBe('INVALID_QUANTUM');
    expect(mgr.grant('solo_requests', 0, T0).reason).toBe('INVALID_QUANTUM');
    expect(mgr.grant('solo_requests', 1.5, T0).reason).toBe('INVALID_QUANTUM');
    const writes = sql.log.statements.filter((s) => s.isWrite && /UPDATE quota_lease SET\s+solo_req_reserved/.test(s.query));
    expect(writes).toHaveLength(0);
  });
});

describe('Phase 7 Wave 2 — LEASE_CEILING_RATIO configurability (0.59 both+boost, default 0.65, never > 77%)', () => {
  it('parseLeaseCeilingRatio: default 0.65, accepts 0.59..0.65, fails safe to 0.59 outside', () => {
    expect(parseLeaseCeilingRatio(undefined)).toBe(LEASE_CEILING_RATIO);
    expect(parseLeaseCeilingRatio('')).toBe(0.65);
    expect(parseLeaseCeilingRatio('0.65')).toBe(0.65);
    expect(parseLeaseCeilingRatio('0.59')).toBe(LEASE_RATIO_BOTH_BOOST);
    expect(parseLeaseCeilingRatio('0.62')).toBe(0.62);
    expect(parseLeaseCeilingRatio('0.9')).toBe(0.59); // never above 0.65
    expect(parseLeaseCeilingRatio('-1')).toBe(0.59);
    expect(parseLeaseCeilingRatio('abc')).toBe(0.59);
  });

  it('leaseCapsForRatio(0.59) = 59,000 req / 2,950,000 read / 59,000 write and rejects > 0.65', () => {
    const caps = leaseCapsForRatio(0.59);
    expect(caps.requests).toBe(59_000);
    expect(caps.rows_written).toBe(59_000);
    expect(caps.rows_read).toBe(2_950_000);
    expect(caps.solo_requests).toBe(5_900); // 10% of the reduced lease
    expect(() => leaseCapsForRatio(0.66)).toThrow(RangeError);
    expect(() => leaseCapsForRatio(0)).toThrow(RangeError);
    expect(maxDailyRowsWritten(0.59)).toBe(70_950);
    expect(maxDailyRowsWritten(0.59) + 5_856).toBe(76_806);
    expect(maxDailyRowsWritten(0.59) + 5_856).toBeLessThanOrEqual(0.77 * 100_000);
  });

  it('LeaseManager honours leaseCeilingRatio 0.59 (grants stop at 59,000 write / 59,000 req)', () => {
    const sql = new NodeSqlStorage();
    sql.execScript(QUOTA_LEASE_DDL);
    const mgr = new LeaseManager(sql, () => T0, { leaseCeilingRatio: 0.59 });
    expect(mgr.leaseCeilingRatio).toBe(0.59);
    let ok = 0;
    for (let i = 0; i < 70; i++) if (mgr.grant('rows_written', 1_000, T0).granted) ok += 1;
    expect(ok).toBe(59);
    expect(mgr.ledger(T0).write_reserved).toBe(59_000);
    let reqOk = 0;
    for (let i = 0; i < 30; i++) if (mgr.grant('requests', 2_500, T0).granted) reqOk += 1;
    expect(reqOk).toBe(24); // 23 × 2,500 = 57,500; partial grant of 1,500 → total 59,000
    expect(mgr.ledger(T0).req_reserved).toBe(59_000);
  });

  it('ChainDO with env LEASE_CEILING_RATIO="0.59" exposes ratio 0.59 and caps at 59,000; invalid env fails safe to 0.59', async () => {
    const tdo59 = await makeTestDo({ LEASE_CEILING_RATIO: '0.59' }, T0);
    const st59 = tdo59.doObj.getStatus(T0);
    expect(st59.lease_ceiling_ratio).toBe(0.59);
    let ok = 0;
    for (let i = 0; i < 70; i++) if (tdo59.doObj.grantLease('rows_written', 1_000, T0).granted) ok += 1;
    expect(ok).toBe(59);
    const tdoBad = await makeTestDo({ LEASE_CEILING_RATIO: '0.99' }, T0);
    expect(tdoBad.doObj.getStatus(T0).lease_ceiling_ratio).toBe(0.59);
    const tdoDef = await makeTestDo({}, T0);
    expect(tdoDef.doObj.getStatus(T0).lease_ceiling_ratio).toBe(0.65);
  });
});

describe('Phase 7 Wave 2 — ChainDO watchdog integration & /internal/work', () => {
  it('POST/GET /internal/watchdog persists the snapshot, merges external_ratio into load, and is visible on /v1/status', async () => {
    resetAllIsolateState();
    const tdo = await makeTestDo({}, T0);
    const namespace = new InProcessDoNamespace(tdo.doObj);
    const env: WorkerEnv = {
      CHAIN_DO: namespace,
      GENESIS_HASH: tdo.doObj.readMeta().genesis_hash,
      CHAIN_ID: 'lec-cloud-1',
      NETWORK_ID: '1',
      CIRCUIT_VERSION: '3',
      PVK_SHA256: tdo.doObj.readMeta().pvk_sha256,
      NODE_ID: 'abc12345deadbeef',
      LEC_STORAGE: 'do',
      EDGE_CACHE: new InMemoryEdgeCache(),
      NOW: () => T0,
    };
    const post = await tdo.doObj.fetch(
      new Request('https://chain-do.internal/internal/watchdog', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          day_utc: utcDay(T0),
          req_used: 50_000,
          do_req_used: 10_000,
          rows_read_used: 500_000,
          rows_written_used: 5_000,
          duration_used: 100,
          storage_used: 100_000,
          external_ratio: 0.2,
          state: 'ok',
        }),
      }),
    );
    expect(post.status).toBe(200);
    const get = await tdo.doObj.fetch(new Request('https://chain-do.internal/internal/watchdog', { method: 'GET' }));
    const wd = (await get.json()) as { watchdog: { external_ratio: number; req_used: number } };
    expect(wd.watchdog.external_ratio).toBe(0.2);
    expect(wd.watchdog.req_used).toBe(50_000);
    // /v1/status surfaces the watchdog + solo blocks while the node is healthy.
    const st = await handleRequest(new Request('https://lec.example.org/v1/status'), env);
    expect(st.status).toBe(200);
    const body = (await st.json()) as { watchdog: { external_ratio: number }; solo: { cap: number }; lease_ceiling_ratio: number };
    expect(body.watchdog.external_ratio).toBe(0.2);
    expect(body.solo.cap).toBe(6_500);
    expect(body.lease_ceiling_ratio).toBe(0.65);
    // A watchdog update to ≥85% merges into the ledger: limit ⇒ grants blocked at the breaker.
    const post2 = await tdo.doObj.fetch(
      new Request('https://chain-do.internal/internal/watchdog', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          day_utc: utcDay(T0),
          req_used: 85_000,
          do_req_used: 10_000,
          rows_read_used: 500_000,
          rows_written_used: 5_000,
          duration_used: 100,
          storage_used: 100_000,
          external_ratio: 0.85,
          state: 'ok',
        }),
      }),
    );
    expect(post2.status).toBe(200);
    expect(tdo.doObj.getLedger(T0).state).toBe('limit');
    expect(tdo.doObj.getStatus(T0).load).toBe('limit');
    const grant = tdo.doObj.grantLease('rows_written', 1_000, T0);
    expect(grant.granted).toBe(false);
    expect(grant.reason).toBe('STATE_BLOCKED');
    // Watchdog accepts day validation fail-closed.
    const bad = await tdo.doObj.fetch(
      new Request('https://chain-do.internal/internal/watchdog', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ day_utc: 'not-a-day' }),
      }),
    );
    expect(bad.status).toBe(400);
  });

  it('/internal/work returns the combined status+tip+LWMA window in one RPC, including pvk_sha256', async () => {
    const tdo = await makeTestDo({}, T0);
    const res = await tdo.doObj.fetch(new Request('https://chain-do.internal/internal/work?count=61'));
    expect(res.status).toBe(200);
    const body = (await res.json()) as Record<string, unknown>;
    expect(body.tip).toBeDefined();
    expect(body.chain).toMatchObject({ chain_id: 'lec-cloud-1', genesis_hash: tdo.doObj.readMeta().genesis_hash });
    expect(body.pvk_sha256).toBe(tdo.doObj.readMeta().pvk_sha256);
    expect(Array.isArray(body.window)).toBe(true);
    expect(body.mempool).toBeDefined();
  });

  it('computeLoadState with external_ratio 0.95 maps to paused/shed via loadHeaderValue', () => {
    const base = { req_reserved: 0, read_reserved: 0, write_reserved: 0, alarm_write_used: 0, ledger_writes: 0 };
    expect(loadHeaderValue(computeLoadState(base, 0.95))).toBe('shed');
    expect(loadHeaderValue(computeLoadState(base, 0.86))).toBe('limit');
    expect(loadHeaderValue(computeLoadState(base, 0.66))).toBe('warn');
    expect(loadHeaderValue(computeLoadState(base, 0.1))).toBe('ok');
  });
});
