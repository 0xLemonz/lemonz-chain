import { describe, expect, it } from 'vitest';
import {
  EdgeQuotaClient,
  LeaseManager,
  QUOTA_LEASE_DDL,
  WATCHDOG_STATE_DDL,
  QuotaLease,
  assertCeilingLocks,
  computeLoadState,
  deriveJitter,
  loadHeaderValue,
  maxDailyRowsWritten,
  nextUtcMidnight,
  quotaFailureCode,
  quotaHeaderValue,
  secondsToUtcMidnight,
  utcDay,
  type GrantOutcome,
} from '../src/quota-lease';
import { NodeSqlStorage } from './helpers/node-sql';
import type { SqlStorageLike } from '../src/sql';
import {
  ERROR_HTTP_STATUS,
  BOOTSTRAP_QUANTA,
  LEASE_CAPS,
  LEASE_QUANTUM_LADDER,
  LEASE_CEILING_RATIO,
  LEDGER_WRITE_CEILING,
  LecError,
  QUANTA,
  REQUESTS_LIMIT,
  RING_FENCE_ALARM,
  ROWS_READ_LIMIT,
  ROWS_WRITTEN_LIMIT,
} from '../src/types';

const T0 = Date.UTC(2026, 11, 30, 12, 0, 0) / 1000; // 2026-12-30T12:00:00Z

function makeManager(nowSec = T0): { sql: NodeSqlStorage; mgr: LeaseManager } {
  const sql = new NodeSqlStorage();
  sql.execScript(QUOTA_LEASE_DDL);
  sql.resetLog();
  return { sql, mgr: new LeaseManager(sql, () => nowSec) };
}

describe('quota locks and thresholds (P0-01 / #554-#555)', () => {
  it('assertCeilingLocks holds and the 77% mathematical ceiling is proven', () => {
    expect(() => assertCeilingLocks()).not.toThrow();
    expect(LEASE_CEILING_RATIO).toBe(0.65);
    expect(REQUESTS_LIMIT).toBe(100_000);
    expect(ROWS_READ_LIMIT).toBe(5_000_000);
    expect(ROWS_WRITTEN_LIMIT).toBe(100_000);
    expect(QUANTA).toEqual({ requests: 2_500, rows_read: 10_000, rows_written: 1_000, solo_requests: 500 });
    expect(RING_FENCE_ALARM).toBe(11_520);
    expect(LEDGER_WRITE_CEILING).toBe(430);
    expect(maxDailyRowsWritten()).toBe(76_950);
    // 65,000 + 11,520 + 430 = 76,950 <= 77,000 = 0.77 * 100,000 < 100,000
    expect(maxDailyRowsWritten()).toBeLessThanOrEqual(0.77 * ROWS_WRITTEN_LIMIT);
    expect(maxDailyRowsWritten()).toBeLessThan(ROWS_WRITTEN_LIMIT);
  });

  it('test_quota_and_error_taxonomy_fail_closed: E-1102/E-1107 are 503, E-1112 413, E-1113 500', () => {
    expect(quotaFailureCode('limit')).toBe('E-1102');
    expect(quotaFailureCode('warn')).toBe('E-1102');
    expect(quotaFailureCode('paused')).toBe('E-1107');
    expect(ERROR_HTTP_STATUS['E-1102']).toBe(503);
    expect(ERROR_HTTP_STATUS['E-1107']).toBe(503);
    expect(ERROR_HTTP_STATUS['E-1112']).toBe(413);
    expect(ERROR_HTTP_STATUS['E-1113']).toBe(500);
    const shed = new LecError('E-1102', 'QUOTA_SHED', { retryAfterSeconds: 123 });
    expect(shed.httpStatus).toBe(503);
    expect(shed.toBody().error.lec_code).toBe('E-1102');
    // Load thresholds locked: ok < 65% · warn >= 65% · limit >= 85% · paused >= 95%
    const base = { req_reserved: 0, read_reserved: 0, write_reserved: 0, alarm_write_used: 0, ledger_writes: 0 };
    expect(computeLoadState({ ...base, write_reserved: 64_999 })).toBe('ok');
    expect(computeLoadState({ ...base, write_reserved: 65_000 })).toBe('warn');
    expect(loadHeaderValue('warn')).toBe('warn');
    expect(computeLoadState({ ...base, write_reserved: 84_999 })).toBe('warn');
    expect(computeLoadState({ ...base, write_reserved: 85_000 })).toBe('limit');
    expect(loadHeaderValue(computeLoadState({ ...base, write_reserved: 85_000 }))).toBe('limit');
    expect(computeLoadState({ ...base, write_reserved: 95_000 })).toBe('paused');
    expect(loadHeaderValue('paused')).toBe('shed');
  });

  it('quota header exposes percentages and UTC reset unix time', () => {
    const header = quotaHeaderValue(
      {
        day_utc: '2026-12-30',
        req_reserved: 2_500,
        read_reserved: 100_000,
        write_reserved: 1_000,
        alarm_write_used: 0,
        ledger_writes: 0,
        active_leases: 1,
        state: 'ok',
        updated_at: T0,
      },
      T0,
    );
    expect(header).toBe(`read=2;write=1;req=2;solo=0;reset=${Date.UTC(2026, 11, 31, 0, 0, 0) / 1000}`);
  });
});

describe('P0-01 QuotaLease ledger — adversarial concurrency', () => {
  it('test_quota_lease_100_concurrent_isolates_no_overshoot (batch=500, 1,200 headroom)', async () => {
    const { mgr } = makeManager();
    // Fill the 65,000 write ceiling down to exactly 1,200 remaining.
    for (let i = 0; i < 63; i++) {
      const r = mgr.grant('rows_written', 1_000, T0);
      expect(r.granted).toBe(true);
      expect(r.quantum).toBe(1_000);
    }
    const big = mgr.grant('rows_written', 800, T0);
    expect(big.granted).toBe(true);
    expect(big.quantum).toBe(800);
    expect(mgr.ledger(T0).write_reserved).toBe(63_800);
    const headroom = LEASE_CAPS.rows_written - 63_800;
    expect(headroom).toBe(1_200);

    // 100 isolates fire simultaneously, each asking for a 500-unit lease.
    const results = await Promise.all(
      Array.from({ length: 100 }, async () => {
        await Promise.resolve();
        return mgr.grant('rows_written', 500, T0);
      }),
    );
    const granted = results.filter((r) => r.granted);
    const grantedUnits = granted.reduce((sum, r) => sum + r.quantum, 0);
    expect(grantedUnits).toBeLessThanOrEqual(1_200);
    expect(grantedUnits).toBe(1_200);
    expect(granted).toHaveLength(3); // 2 full (500) + 1 partial (200)
    expect(granted.map((r) => r.quantum).sort((a, b) => a - b)).toEqual([200, 500, 500]);
    const denied = results.filter((r) => !r.granted);
    expect(denied).toHaveLength(97);
    for (const d of denied) expect(d.reason).toBe('CAP_REACHED');

    const ledger = mgr.ledger(T0);
    expect(ledger.write_reserved).toBe(LEASE_CAPS.rows_written); // never > 65,000
    expect(ledger.ledger_writes).toBeLessThanOrEqual(LEDGER_WRITE_CEILING);
    expect(ledger.state).toBe('warn'); // 65% -> warn (not limit)
  });

  it('test_read_spam_attack_burns_only_read_budget (separate budgets)', () => {
    const { mgr } = makeManager();
    let grantedReads = 0;
    for (let i = 0; i < 400; i++) {
      const r = mgr.grant('rows_read', 10_000, T0);
      if (r.granted) grantedReads++;
      else expect(r.reason).toBe('CAP_REACHED');
    }
    expect(grantedReads).toBe(325); // 3,250,000 / 10,000
    expect(mgr.ledger(T0).read_reserved).toBe(LEASE_CAPS.rows_read);
    expect(mgr.ledger(T0).write_reserved).toBe(0);
    // Write budget is untouched by 400 read-spam attempts.
    const w = mgr.grant('rows_written', 1_000, T0);
    expect(w.granted).toBe(true);
    expect(mgr.ledger(T0).write_reserved).toBe(1_000);
  });

  it('test_write_burst_attack_hits_cap_and_fails_closed_without_overshoot', () => {
    const { mgr } = makeManager();
    let ok = 0;
    for (let i = 0; i < 100; i++) {
      const r = mgr.grant('rows_written', 1_000, T0);
      if (r.granted) ok++;
    }
    expect(ok).toBe(65);
    expect(mgr.ledger(T0).write_reserved).toBe(65_000);
    expect(mgr.ledger(T0).write_reserved).toBe(LEASE_CAPS.rows_written);
  });

  it('test_ring_fence_reservation_alarm_writes_survive_cap_exhaustion', () => {
    const { mgr } = makeManager();
    for (let i = 0; i < 65; i++) expect(mgr.grant('rows_written', 1_000, T0).granted).toBe(true);
    expect(mgr.grant('rows_written', 1_000, T0).granted).toBe(false);

    // 1,440 blocks × 8 writes = 11,520 ring-fenced alarm writes still succeed.
    for (let b = 0; b < 1440; b++) {
      const rec = mgr.recordAlarmWrite(8, T0);
      expect(rec.ok).toBe(true);
    }
    expect(mgr.ledger(T0).alarm_write_used).toBe(RING_FENCE_ALARM);
    const over = mgr.recordAlarmWrite(1, T0);
    expect(over.ok).toBe(false);
    expect(over.ledger.alarm_write_used).toBe(RING_FENCE_ALARM);
    // Lease grants remain refused; alarm reserve never leaked into lease cap.
    expect(mgr.grant('rows_written', 1_000, T0).granted).toBe(false);
    expect(mgr.ledger(T0).write_reserved).toBe(65_000);
  });

  it('test_full_day_saturation_stays_under_77_percent_and_never_pauses', () => {
    const { mgr } = makeManager();
    // Saturate every lease resource under the 65% ceiling.
    for (let i = 0; i < 26; i++) expect(mgr.grant('requests', 2_500, T0).granted).toBe(true);
    expect(mgr.grant('requests', 2_500, T0).granted).toBe(false); // 65,000 reached
    for (let i = 0; i < 325; i++) expect(mgr.grant('rows_read', 10_000, T0).granted).toBe(true);
    expect(mgr.grant('rows_read', 10_000, T0).granted).toBe(false); // 3.25M reached
    for (let i = 0; i < 65; i++) expect(mgr.grant('rows_written', 1_000, T0).granted).toBe(true);
    expect(mgr.grant('rows_written', 1_000, T0).granted).toBe(false); // 65,000 reached
    // Saturate the ring-fenced alarm reserve.
    for (let b = 0; b < 1440; b++) expect(mgr.recordAlarmWrite(8, T0).ok).toBe(true);
    const ledger = mgr.ledger(T0);
    const totalWritten = ledger.write_reserved + ledger.alarm_write_used + ledger.ledger_writes;
    expect(totalWritten).toBeLessThanOrEqual(76_950);
    expect(totalWritten).toBeLessThanOrEqual(0.77 * ROWS_WRITTEN_LIMIT);
    expect(totalWritten).toBeLessThan(ROWS_WRITTEN_LIMIT);
    expect(ledger.ledger_writes).toBe(416); // 26 + 325 + 65 grants = 0.416% of 100k
    expect(ledger.ledger_writes).toBeLessThanOrEqual(LEDGER_WRITE_CEILING);
    expect(ledger.state).toBe('warn'); // 76.9% -> warn; never limit/shed/paused
  });

  it('test_quota_lease_crash_does_not_leak_permanently (TTL, refund guard, no negative usage)', () => {
    const { mgr } = makeManager();
    const lease = new QuotaLease('rows_written', utcDay(T0), 1000, T0, T0 + 300);
    expect(lease.consume(400)).toBe(true);
    expect(lease.remaining).toBe(600);
    lease.refund(100);
    expect(lease.consumed).toBe(300);
    expect(() => lease.refund(301)).toThrow(RangeError); // refund can never exceed consumed
    expect(() => lease.refund(-1)).toThrow(RangeError);
    // cannot over-consume
    expect(lease.consume(701)).toBe(false);
    expect(lease.consumed).toBe(300);
    expect(lease.shouldRenew()).toBe(false);
    lease.consume(500);
    expect(lease.shouldRenew()).toBe(true); // 800/1000 = 80%
    expect(lease.isExpired(T0 + 299)).toBe(false);
    expect(lease.isExpired(T0 + 300)).toBe(true);

    // Simulate a crashed isolate that took a lease and never used it: the ledger
    // reserved amount is bounded by the 65% ceiling and resets at UTC midnight.
    const g = mgr.grant('rows_written', 1_000, T0);
    expect(g.granted).toBe(true);
    // crash: g.lease is dropped without consume. A fresh isolate can still lease.
    const g2 = mgr.grant('rows_written', 1_000, T0);
    expect(g2.granted).toBe(true);
    expect(mgr.ledger(T0).write_reserved).toBe(2_000);
    // At 00:00 UTC the whole budget is fresh (no permanent lock).
    const nextDay = nextUtcMidnight(T0);
    const g3 = mgr.grant('rows_written', QUANTA.rows_written, nextDay);
    expect(g3.granted).toBe(true);
    const fresh = mgr.ledger(nextDay);
    expect(fresh.day_utc).toBe(utcDay(nextDay));
    expect(fresh.write_reserved).toBe(1_000); // yesterday's lease did not leak into today
  });
});

describe('P0-01 UTC midnight rollover + jitter', () => {
  it('test_utc_midnight_rollover_atomic_reset', async () => {
    const before = Date.UTC(2026, 11, 30, 23, 59, 59) / 1000;
    const after = Date.UTC(2026, 11, 31, 0, 0, 1) / 1000;
    const sql = new NodeSqlStorage();
    sql.execScript(QUOTA_LEASE_DDL);
    let clock = before;
    const mgr = new LeaseManager(sql, () => clock);
    // Put yesterday's ledger into a hard `limit` state (>=85%) via simulated external consumption.
    mgr.grant('rows_written', 1_000, before);
    sql.db.prepare(`UPDATE quota_lease SET write_reserved = ? WHERE day_utc = ?`).run(90_000, utcDay(before));
    expect(mgr.ledger(before).state).toBe('limit');

    // Isolate A already holds a lease issued at 23:59:59.
    let clockA = before;
    const clientA = new EdgeQuotaClient({
      now: () => clockA,
      jitter: () => 0,
      grant: async (resource, quantum, nowSec) => {
        const r = mgr.grant(resource, quantum, nowSec);
        return { granted: r.granted, ...(r.reason ? { reason: r.reason } : {}), quantum: r.quantum, ledger: r.ledger } satisfies GrantOutcome;
      },
    });
    // Force a fresh lease by resetting yesterday's row to ok first? No: grant is state-blocked
    // at limit, so use a fresh ok row for the "held lease" path.
    sql.db.prepare(`UPDATE quota_lease SET write_reserved = 1_000 WHERE day_utc = ?`).run(utcDay(before));
    const leaseA = await clientA.acquire('rows_written');
    expect(leaseA.ok).toBe(true);
    expect(leaseA.lease!.dayUtc).toBe('2026-12-30');
    expect(leaseA.lease!.quantum).toBe(BOOTSTRAP_QUANTA.rows_written);
    clientA.consume('rows_written', 3);

    // Simulate yesterday hitting limit right before midnight.
    sql.db.prepare(`UPDATE quota_lease SET write_reserved = 90_000 WHERE day_utc = ?`).run(utcDay(before));
    const freshIsolate = new EdgeQuotaClient({
      now: () => clock,
      jitter: () => 0,
      grant: async (resource, quantum, nowSec) => {
        const r = mgr.grant(resource, quantum, nowSec);
        return { granted: r.granted, ...(r.reason ? { reason: r.reason } : {}), quantum: r.quantum, ledger: r.ledger } satisfies GrantOutcome;
      },
    });
    const deniedAt2359 = await freshIsolate.acquire('rows_written');
    expect(deniedAt2359.ok).toBe(false);
    expect(deniedAt2359.load).toBe('limit');
    expect(deniedAt2359.retryAfterSeconds).toBeGreaterThanOrEqual(1);
    // Retry-After points past 00:00 UTC (+ jitter 0 here).
    expect(clock + deniedAt2359.retryAfterSeconds).toBe(Date.UTC(2026, 11, 31, 0, 0, 0) / 1000);

    // Cross midnight: 20 in-flight requests on the new day all get a fresh budget.
    clock = after;
    clockA = after;
    const results = await Promise.all(
      Array.from({ length: 20 }, async () => freshIsolate.acquire('rows_written')),
    );
    // First attempt calls DO grant; the remaining 19 reuse the new-day lease locally.
    expect(results[0]!.ok).toBe(true);
    expect(results.every((r) => r.ok)).toBe(true);
    const newDay = mgr.ledger(after);
    expect(newDay.day_utc).toBe('2026-12-31');
    expect(newDay.state).toBe('ok');
    // Fresh day; yesterday's 90,000 is gone. A cold isolate gets the tiny bootstrap lease.
    expect(newDay.write_reserved).toBe(BOOTSTRAP_QUANTA.rows_written);

    // Isolate A's old-day lease is ignored after midnight and re-granted on the new day.
    const renewedA = await clientA.acquire('rows_written');
    expect(renewedA.ok).toBe(true);
    expect(renewedA.lease!.dayUtc).toBe('2026-12-31');
    expect(renewedA.lease!.quantum).toBe(BOOTSTRAP_QUANTA.rows_written);
    expect(mgr.ledger(after).write_reserved).toBe(2 * BOOTSTRAP_QUANTA.rows_written); // old lease did not decrement new day

    // Day key is strictly UTC (independent of local timezone / DST).
    expect(utcDay(Date.UTC(2026, 2, 8, 0, 0, 0) / 1000)).toBe('2026-03-08');
    expect(utcDay(Date.UTC(2026, 10, 1, 23, 59, 59) / 1000)).toBe('2026-11-01');
    expect(secondsToUtcMidnight(before)).toBe(1);
    expect(nextUtcMidnight(after)).toBe(Date.UTC(2027, 0, 1, 0, 0, 0) / 1000);
  });

  it('jitter is bounded to [0, 900] and deterministic for given bytes', () => {
    expect(deriveJitter(new Uint8Array([0, 0, 0, 0]))).toBe(0);
    const max = deriveJitter(new Uint8Array([0xff, 0xff, 0xff, 0xff]));
    expect(max).toBe((0xffffffff >>> 0) % 901);
    expect(max).toBeLessThanOrEqual(900);
    const sample = deriveJitter(new Uint8Array([0x12, 0x34, 0x56, 0x78]));
    expect(sample).toBeGreaterThanOrEqual(0);
    expect(sample).toBeLessThanOrEqual(900);
    expect(deriveJitter(new Uint8Array([0x12, 0x34, 0x56, 0x78]))).toBe(sample);
    // Runtime random path stays in range too.
    for (let i = 0; i < 50; i++) {
      const j = deriveJitter();
      expect(j).toBeGreaterThanOrEqual(0);
      expect(j).toBeLessThanOrEqual(900);
    }
  });
});

describe('P0-01 edge circuit breaker (outside the DO)', () => {
  function makeClientWithRealLedger(sql: NodeSqlStorage, clock: { value: number }) {
    const mgr = new LeaseManager(sql, () => clock.value);
    let grantCalls = 0;
    const client = new EdgeQuotaClient({
      now: () => clock.value,
      grant: async (resource, quantum, nowSec) => {
        grantCalls++;
        const r = mgr.grant(resource, quantum, nowSec);
        return {
          granted: r.granted,
          ...(r.reason ? { reason: r.reason } : {}),
          quantum: r.quantum,
          ledger: r.ledger,
        } satisfies GrantOutcome;
      },
    });
    return { mgr, client, getGrantCalls: () => grantCalls };
  }

  it('test_edge_client_renews_at_80_percent_and_reuses_lease_locally', async () => {
    const sql = new NodeSqlStorage();
    sql.execScript(QUOTA_LEASE_DDL);
    const clock = { value: T0 };
    const { client, getGrantCalls, mgr } = makeClientWithRealLedger(sql, clock);
    // Adaptive lease: a cold isolate starts at the first rung of the ladder (32).
    const q0 = BOOTSTRAP_QUANTA.rows_written;
    const a1 = await client.acquire('rows_written');
    expect(a1.ok).toBe(true);
    expect(a1.lease!.quantum).toBe(q0);
    expect(getGrantCalls()).toBe(1);
    // Consume 78% (< 80%) → still no renewal; then one more unit crosses 80%.
    const below = Math.ceil(q0 * 0.8) - 1;
    expect(client.consume('rows_written', below)).toBe(true);
    const a2 = await client.acquire('rows_written');
    expect(a2.ok).toBe(true);
    expect(getGrantCalls()).toBe(1); // < 80% -> no renewal, no DO call
    expect(client.consume('rows_written', 1)).toBe(true);
    const a3 = await client.acquire('rows_written');
    expect(a3.ok).toBe(true);
    expect(getGrantCalls()).toBe(2); // renewed by one DO grant
    // An active isolate climbs one rung of the doubling ladder: 32 → 64;
    // the ledger accumulates both reservations.
    expect(a3.lease!.quantum).toBe(LEASE_QUANTUM_LADDER.rows_written[1]);
    expect(mgr.ledger(T0).write_reserved).toBe(q0 + a3.lease!.quantum);

    // The ladder continues [32, 64, 128, 256, 512, 1000] and is hard-capped at QUANTA (1,000).
    let lease = a3.lease!;
    let guard = 0;
    while (lease.quantum < QUANTA.rows_written && guard < 20) {
      expect(client.consume('rows_written', lease.remaining)).toBe(true);
      const nxt = await client.acquire('rows_written');
      expect(nxt.ok).toBe(true);
      lease = nxt.lease!;
      guard += 1;
    }
    expect(lease.quantum).toBe(QUANTA.rows_written);
    expect(client.consume('rows_written', lease.remaining)).toBe(true);
    const capped = await client.acquire('rows_written');
    expect(capped.ok).toBe(true);
    expect(capped.lease!.quantum).toBe(QUANTA.rows_written); // never above the classic max quantum
  });

  it('test_circuit_breaker_does_not_self_dos_do_writes (1,000 rejected requests -> 0 DO writes)', async () => {
    const sql = new NodeSqlStorage();
    sql.execScript(QUOTA_LEASE_DDL);
    const clock = { value: T0 };
    const mgr = new LeaseManager(sql, () => clock.value);
    // Exhaust the write lease ceiling first.
    for (let i = 0; i < 65; i++) mgr.grant('rows_written', 1_000, T0);

    let grantCalls = 0;
    const client = new EdgeQuotaClient({
      now: () => clock.value,
      jitter: () => 17,
      grant: async (resource, quantum, nowSec) => {
        grantCalls++;
        const r = mgr.grant(resource, quantum, nowSec);
        return {
          granted: r.granted,
          ...(r.reason ? { reason: r.reason } : {}),
          quantum: r.quantum,
          ledger: r.ledger,
        } satisfies GrantOutcome;
      },
    });
    const first = await client.acquire('rows_written');
    expect(first.ok).toBe(false);
    expect(first.load).toBe('limit');
    expect(first.retryAfterSeconds).toBe(secondsToUtcMidnight(T0) + 17);
    expect(grantCalls).toBe(1);
    expect(client.currentLoad()).toBe('limit');

    const writesBefore = mgr.ledger(T0).ledger_writes;
    for (let i = 0; i < 1000; i++) {
      const r = await client.acquire('rows_written');
      expect(r.ok).toBe(false);
      expect(r.load).toBe('limit');
    }
    expect(grantCalls).toBe(1); // breaker open locally: DO never called again
    expect(mgr.ledger(T0).ledger_writes).toBe(writesBefore); // zero extra ledger writes
  });

  it('fails closed without calling the DO when the ledger is unreachable', async () => {
    const clock = { value: T0 };
    let calls = 0;
    const client = new EdgeQuotaClient({
      now: () => clock.value,
      jitter: () => 5,
      grant: async () => {
        calls++;
        throw new Error('DO unavailable');
      },
    });
    const r = await client.acquire('requests');
    expect(r.ok).toBe(false);
    expect(r.load).toBe('limit');
    expect(r.retryAfterSeconds).toBe(secondsToUtcMidnight(T0) + 5);
    expect(calls).toBe(1);
    const r2 = await client.acquire('requests');
    expect(r2.ok).toBe(false);
    expect(calls).toBe(1); // local breaker holds
  });
});

describe('P0-01 midnight clock skew never resets the current-day ledger (Phase 6, Jack #583 P1)', () => {
  it('a lagging timestamp after 00:00 UTC cannot resurrect yesterday or prune today', () => {
    const day1 = Date.UTC(2026, 11, 30, 23, 59, 59) / 1000;
    const day2 = Date.UTC(2026, 11, 31, 0, 0, 1) / 1000;
    const sql = new NodeSqlStorage();
    sql.execScript(QUOTA_LEASE_DDL);
    const mgr = new LeaseManager(sql, () => day2);

    // Current day (2026-12-31) accumulates reservations.
    expect(mgr.grant('rows_written', 1_000, day2).granted).toBe(true);
    expect(mgr.grant('rows_written', 1_000, day2).granted).toBe(true);
    expect(mgr.ledger(day2).write_reserved).toBe(2_000);

    // A request with a 2-second-lagging clock (23:59:59 of yesterday) arrives after midnight.
    const skewed = mgr.grant('rows_written', 1_000, day1);
    expect(skewed.granted).toBe(true);
    // It is accounted against the CURRENT (monotonic newest) day, never an old row.
    expect(skewed.ledger.day_utc).toBe('2026-12-31');

    // The current day's counters were NOT wiped (old `DELETE ... <> ?1` bug would reset them).
    const ledger = mgr.ledger(day2);
    expect(ledger.day_utc).toBe('2026-12-31');
    expect(ledger.write_reserved).toBe(3_000);
    const rows = sql.db.prepare('SELECT day_utc FROM quota_lease').all() as Array<{ day_utc: string }>;
    expect(rows.map((r) => r.day_utc)).toEqual(['2026-12-31']);

    // ensureDay/ledger with an older timestamp still reports the newer day (monotonic).
    expect(mgr.ledger(day1).day_utc).toBe('2026-12-31');
    // Alarm writes are also accounted on the monotonic day.
    const rec = mgr.recordAlarmWrite(8, day1);
    expect(rec.ok).toBe(true);
    expect(rec.ledger.day_utc).toBe('2026-12-31');
    expect(rec.ledger.alarm_write_used).toBe(8);
    expect(mgr.ledger(day2).alarm_write_used).toBe(8);
  });

  it('a genuine day rollover still replaces the old day row cleanly', () => {
    const day1 = Date.UTC(2026, 11, 30, 12, 0, 0) / 1000;
    const day2 = Date.UTC(2026, 11, 31, 12, 0, 0) / 1000;
    const sql = new NodeSqlStorage();
    sql.execScript(QUOTA_LEASE_DDL);
    const mgr = new LeaseManager(sql, () => day1);
    expect(mgr.grant('rows_written', 1_000, day1).granted).toBe(true);
    expect(mgr.grant('rows_written', 1_000, day2).granted).toBe(true);
    const rows = sql.db.prepare('SELECT day_utc FROM quota_lease').all() as Array<{ day_utc: string }>;
    expect(rows.map((r) => r.day_utc)).toEqual(['2026-12-31']);
    expect(mgr.ledger(day2).write_reserved).toBe(1_000);
  });
});

describe('Phase 7 Wave 3 — Suçuk #629 fixes (alarm-write state merge + solo column retry)', () => {
  it('recordAlarmWrite merges external_ratio from watchdog_state and never downgrades limit/paused', () => {
    // 1) Account-wide external_ratio 0.90 (watchdog) must land in the stored state.
    const sql = new NodeSqlStorage();
    sql.execScript(QUOTA_LEASE_DDL);
    sql.execScript(WATCHDOG_STATE_DDL);
    sql.db
      .prepare(`INSERT INTO watchdog_state (id, day_utc, external_ratio, state, updated_at) VALUES (1, ?, 0.9, 'limit', ?)`)
      .run(utcDay(T0), T0);
    const mgr = new LeaseManager(sql, () => T0);
    expect(mgr.ledger(T0).state).toBe('limit');
    const rec = mgr.recordAlarmWrite(8, T0);
    expect(rec.ok).toBe(true);
    const raw = () => sql.db.prepare('SELECT state FROM quota_lease WHERE day_utc = ?').get(utcDay(T0)) as { state: string };
    expect(raw().state).toBe('limit'); // external_ratio merged — NOT downgraded to ok
    expect(rec.ledger.state).toBe('limit');
    // External breaker still blocks new leases.
    expect(mgr.grant('rows_written', 1_000, T0).granted).toBe(false);
    expect(mgr.recordAlarmWrite(8, T0).ok).toBe(true);
    expect(raw().state).toBe('limit');

    // 2) A stored 'limit' state stays 'limit' even when only low ratios remain.
    const sql2 = new NodeSqlStorage();
    sql2.execScript(QUOTA_LEASE_DDL);
    const mgr2 = new LeaseManager(sql2, () => T0);
    expect(mgr2.ledger(T0).day_utc).toBe(utcDay(T0));
    sql2.db.prepare(`UPDATE quota_lease SET state = 'limit' WHERE day_utc = ?`).run(utcDay(T0));
    const rec2 = mgr2.recordAlarmWrite(8, T0);
    expect(rec2.ok).toBe(true);
    const raw2 = sql2.db.prepare('SELECT state FROM quota_lease WHERE day_utc = ?').get(utcDay(T0)) as { state: string };
    expect(raw2.state).toBe('limit'); // never downgraded to ok/warn
  });

  it('ensureSoloColumn retries after a transient SQL failure instead of caching a false success', () => {
    const base = new NodeSqlStorage();
    base.execScript(QUOTA_LEASE_DDL);
    let pragmaCalls = 0;
    let thrown = false;
    const flaky: SqlStorageLike = {
      exec<T = Record<string, unknown>>(query: string, ...bindings: Array<number | string | null | ArrayBuffer>) {
        if (/PRAGMA\s+table_info\(quota_lease\)/i.test(query)) {
          pragmaCalls += 1;
          if (!thrown) {
            thrown = true;
            throw new Error('transient SQLITE_BUSY');
          }
        }
        return base.exec<T>(query, ...bindings);
      },
    };
    const mgr = new LeaseManager(flaky, () => T0);
    // First call swallows the transient failure (day row still created/read on the next path).
    expect(() => mgr.ledger(T0)).not.toThrow();
    expect(pragmaCalls).toBe(1);
    // Second call MUST retry the PRAGMA (the old code set soloColumnVerified=true in catch and skipped it).
    mgr.ledger(T0);
    expect(pragmaCalls).toBe(2);
  });
});
