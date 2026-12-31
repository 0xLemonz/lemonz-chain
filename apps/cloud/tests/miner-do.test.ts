import { describe, expect, it } from 'vitest';
import {
  MinerDO,
  MINER_DO_DDL,
  MINER_DO_HEALTH_DDL,
  MAX_NODE_HEALTH_ROWS,
  type MinerDoEnv,
  type MinerDoStateLike,
} from '../src/miner-do';
import { ALARM_BOOST_MAX_PER_DAY, ALARM_BOOST_MS } from '../src/types';
import { utcDay } from '../src/quota-lease';
import { FakeDoStorage } from './helpers/node-sql';
import {
  TEST_CHAIN,
  TEST_GENESIS,
  TEST_NETWORK,
  TEST_PVK,
  jsonRes,
  makeFetch,
  okWorkHeaders,
  signCard,
  workBody,
} from './helpers/peer-cards';

const NOW = Date.UTC(2026, 11, 30, 12, 0, 0) / 1000;
const SEED_HEX = '42'.repeat(32);

function makeMinerDo(envOver: Partial<MinerDoEnv> = {}, start = NOW) {
  const storage = new FakeDoStorage();
  const clock = { sec: start, ms: start * 1000 };
  const logs: string[] = [];
  const env: MinerDoEnv = {
    EXPECTED_GENESIS_HASH: TEST_GENESIS,
    EXPECTED_PVK_SHA256: TEST_PVK,
    CHAIN_ID: TEST_CHAIN,
    NETWORK_ID: String(TEST_NETWORK),
    CIRCUIT_VERSION: '3',
    MINER_PAYOUT_ADDRESS: 'zu-miner',
    PEERS_JSON: '[]',
    NOW: () => clock.sec,
    NOW_MS: () => clock.ms,
    ...envOver,
  };
  const ctx: MinerDoStateLike = {
    storage,
    blockConcurrencyWhile: async (fn) => fn(),
  };
  const doObj = new MinerDO(ctx, env);
  return { doObj, storage, clock, env, logs };
}

describe('MinerDO — Alarm-Boost 30 s cadence with a hard 2,880/day cap', () => {
  it('exports the minimal SQLite schema (one miner_state row + node health)', () => {
    const { storage } = makeMinerDo();
    const tables = storage.sql.db
      .prepare(`SELECT name FROM sqlite_master WHERE type='table' ORDER BY name`)
      .all() as Array<{ name: string }>;
    expect(tables.map((t) => t.name)).toContain('miner_state');
    expect(tables.map((t) => t.name)).toContain('miner_node_health');
    expect(MINER_DO_DDL).toContain('miner_state');
    expect(MINER_DO_HEALTH_DDL).toContain('miner_node_health');
  });

  it('arm() sets armed=1 and schedules the first alarm at now+30s; disarm() clears it', async () => {
    const { doObj, storage, clock } = makeMinerDo();
    const armed = await doObj.arm();
    expect(armed.armed).toBe(true);
    expect(storage.alarmAt).toBe(clock.ms + ALARM_BOOST_MS);
    // Idempotent: a second arm does not push the existing alarm.
    const before = storage.setAlarmCalls;
    await doObj.arm();
    expect(storage.setAlarmCalls).toBe(before);
    const disarmed = await doObj.disarm();
    expect(disarmed.armed).toBe(false);
    expect(storage.alarmAt).toBeNull();
  });

  it('alarm() when disarmed does nothing (ran=false, DISARMED); armed alarms run the tick and re-arm +30s', async () => {
    const card = await signCard({ now: NOW });
    const { fetchImpl, calls } = makeFetch((url) => {
      if (url.endsWith('/v1/work')) return jsonRes(workBody(NOW), { headers: okWorkHeaders() });
      throw new Error(url);
    });
    const { doObj, storage, clock } = makeMinerDo({
      PEERS_JSON: JSON.stringify([card]),
      FETCH: fetchImpl,
    });
    const idle = await doObj.alarm();
    expect(idle.ran).toBe(false);
    expect(idle.reason).toBe('DISARMED');

    await doObj.arm();
    const r1 = await doObj.alarm();
    expect(r1).toMatchObject({ ran: true, reason: 'OK', alarms_today: 1, rearmed: true, outcome: 'not_found', hashes: 96 });
    expect(storage.alarmAt).toBe(clock.ms + ALARM_BOOST_MS);
    expect(calls.some((c) => c.url.endsWith('/v1/work'))).toBe(true);
    const state = doObj.readState();
    expect(state.alarms_today).toBe(1);
    expect(state.total_hashes).toBe(96);
    expect(state.last_outcome).toBe('not_found');
    // EWMA health row was persisted from the tick's probes.
    const health = storage.sql.db.prepare(`SELECT node_id, ewma_rtt_ms FROM miner_node_health`).all() as Array<{ node_id: string }>;
    expect(health.length).toBe(1);
  });

  it('caps at ALARM_BOOST_MAX_PER_DAY=2,880 alarms/day: the last alarm auto-disarms and drops the alarm', async () => {
    const { doObj, storage } = makeMinerDo({ PEERS_JSON: '[]' });
    await doObj.arm();
    let last: Awaited<ReturnType<MinerDO['alarm']>> | null = null;
    for (let i = 0; i < ALARM_BOOST_MAX_PER_DAY; i++) {
      last = await doObj.alarm();
      if (i < ALARM_BOOST_MAX_PER_DAY - 1) expect(last.rearmed).toBe(true);
    }
    expect(last!.alarms_today).toBe(ALARM_BOOST_MAX_PER_DAY);
    expect(last!.rearmed).toBe(false);
    expect(last!.remaining).toBe(0);
    expect(doObj.readState().armed).toBe(false);
    expect(storage.alarmAt).toBeNull();
    // A stray alarm after the cap does nothing and never re-arms.
    const after = await doObj.alarm();
    expect(after.ran).toBe(false);
    expect(after.rearmed).toBe(false);
    expect(storage.alarmAt).toBeNull();
    // arm() refuses once the day cap is reached.
    const rearm = await doObj.arm();
    expect(rearm.armed).toBe(false);
    expect(storage.alarmAt).toBeNull();
  });

  it('UTC day rollover resets alarms_today (fresh 2,880/day) and allows arming again', async () => {
    const { doObj, storage, clock } = makeMinerDo({ PEERS_JSON: '[]' });
    await doObj.arm();
    for (let i = 0; i < ALARM_BOOST_MAX_PER_DAY; i++) await doObj.alarm();
    expect(doObj.readState().alarms_today).toBe(ALARM_BOOST_MAX_PER_DAY);
    // Cross 00:00 UTC.
    clock.sec = Date.UTC(2026, 11, 31, 0, 0, 5) / 1000;
    clock.ms = clock.sec * 1000;
    const state = doObj.readState();
    expect(state.day_utc).toBe(utcDay(clock.sec));
    expect(state.alarms_today).toBe(0);
    expect(state.remaining_today).toBe(ALARM_BOOST_MAX_PER_DAY);
    const armed = await doObj.arm();
    expect(armed.armed).toBe(true);
    expect(storage.alarmAt).not.toBeNull();
    const r = await doObj.alarm();
    expect(r.ran).toBe(true);
    expect(r.alarms_today).toBe(1);
  });

  it('clock rollback does NOT reset alarms_today (monotonic UTC-day guard: day_utc < day, not !==)', async () => {
    const { doObj, clock } = makeMinerDo({ PEERS_JSON: '[]' });
    await doObj.arm();
    for (let i = 0; i < 3; i++) await doObj.alarm();
    expect(doObj.readState().alarms_today).toBe(3);
    const dayBefore = doObj.readState().day_utc;
    // Jump the clock backward across UTC midnight (e.g. NTP/skew rollback).
    clock.sec = Date.UTC(2026, 11, 29, 23, 59, 0) / 1000;
    clock.ms = clock.sec * 1000;
    const rolled = doObj.readState();
    expect(rolled.day_utc).toBe(dayBefore);
    expect(rolled.alarms_today).toBe(3);
    expect(rolled.remaining_today).toBe(ALARM_BOOST_MAX_PER_DAY - 3);
    // A subsequent alarm still accrues on the same day (no fresh budget).
    const r = await doObj.alarm();
    expect(r.ran).toBe(true);
    expect(r.alarms_today).toBe(4);
  });

  it('caps miner_node_health at MAX_NODE_HEALTH_ROWS=64, pruning the oldest updated_at rows', async () => {
    const { doObj, storage } = makeMinerDo({ PEERS_JSON: '[]' });
    expect(MAX_NODE_HEALTH_ROWS).toBe(64);
    const internals = doObj as unknown as {
      updateHealthFromProbes: (
        probes: ReadonlyArray<{ card: { node_id: string }; healthy: boolean; maxPct?: number; rttMs: number }>,
        nowSec: number,
      ) => void;
    };
    for (let i = 0; i < 100; i++) {
      internals.updateHealthFromProbes(
        [{ card: { node_id: `node-${String(i).padStart(3, '0')}` }, healthy: true, maxPct: 40, rttMs: 10 + i }],
        NOW + i,
      );
    }
    const rows = storage.sql.db
      .prepare(`SELECT node_id FROM miner_node_health ORDER BY node_id`)
      .all() as Array<{ node_id: string }>;
    expect(rows.length).toBe(MAX_NODE_HEALTH_ROWS);
    expect(rows.length).toBeLessThanOrEqual(64);
    const ids = rows.map((r) => r.node_id);
    expect(ids).not.toContain('node-000');
    expect(ids).not.toContain('node-035');
    expect(ids).toContain('node-036'); // exactly the newest 64 survive
    expect(ids).toContain('node-099');
  });

  it('tick errors are captured (never crash the alarm) and counted', async () => {
    const { doObj } = makeMinerDo({ EXPECTED_GENESIS_HASH: 'not-hex' });
    await doObj.arm();
    const r = await doObj.alarm();
    expect(r.ran).toBe(true);
    expect(r.outcome).toMatch(/^error:/);
    expect(doObj.readState().last_outcome).toMatch(/^error:/);
  });

  it('NOW() is in seconds: with NOW_MS unset, arm()/alarm() convert it to ms when scheduling the alarm (#nowMs seconds->ms)', async () => {
    const { doObj, storage, clock } = makeMinerDo({ NOW_MS: undefined, PEERS_JSON: '[]' });
    await doObj.arm();
    expect(storage.alarmAt).toBe(clock.sec * 1000 + ALARM_BOOST_MS);
    // Advance the seconds clock by 30 s ⇒ the re-armed alarm lands at the new NOW()*1000 + 30 s.
    clock.sec += 30;
    clock.ms = clock.sec * 1000;
    await doObj.alarm();
    expect(storage.alarmAt).toBe(clock.sec * 1000 + ALARM_BOOST_MS);
    expect(storage.alarmAt).toBeGreaterThan(1_700_000_000_000);
  });

  it('fetch routes: GET /state, POST /arm, POST /disarm and 404 for anything else', async () => {
    const { doObj } = makeMinerDo();
    const stateRes = await doObj.fetch(new Request('https://miner-do.internal/state', { method: 'GET' }));
    expect(stateRes.status).toBe(200);
    const st = (await stateRes.json()) as { ok: boolean; state: { max_per_day: number; interval_ms: number } };
    expect(st.state.max_per_day).toBe(2_880);
    expect(st.state.interval_ms).toBe(30_000);
    const armRes = await doObj.fetch(new Request('https://miner-do.internal/arm', { method: 'POST' }));
    expect(((await armRes.json()) as { state: { armed: boolean } }).state.armed).toBe(true);
    const disarmRes = await doObj.fetch(new Request('https://miner-do.internal/disarm', { method: 'POST' }));
    expect(((await disarmRes.json()) as { state: { armed: boolean } }).state.armed).toBe(false);
    const nf = await doObj.fetch(new Request('https://miner-do.internal/nope', { method: 'GET' }));
    expect(nf.status).toBe(404);
    expect(SEED_HEX).toMatch(/^[0-9a-f]{64}$/);
  });
});
