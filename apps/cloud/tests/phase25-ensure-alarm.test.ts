/**
 * Phase 25 — `ChainDO.ensureAlarm()` self-healing alarm loop.
 *
 * A Durable Object whose 60 s alarm is unset (`getAlarm() === null`) — e.g. a DO created
 * or upgraded before the alarm loop / Peer Sync (Phase 22 / 24F) existed, or an eviction
 * that lost the platform alarm — would never run `alarm()` → `runPeerSync()` again.
 * `ensureAlarm()` runs at the top of every DO `fetch()` (throttled per live isolate) and
 * arms `(now + 60) * 1000` when no alarm exists, without ever breaking a read endpoint.
 *
 * Real `ChainDO` on `node:sqlite` + real Worker `handleRequest`; nothing mocked except
 * the storage boundary behaviours explicitly under test (getAlarm/setAlarm failures).
 */
import { describe, expect, it } from 'vitest';

import { handleRequest, resetAllIsolateState, type WorkerEnv } from '../src/worker';
import { ChainDO, ENSURE_ALARM_THROTTLE_SECONDS, type DurableObjectStateLike } from '../src/chain-do';
import { InMemoryEdgeCache, InProcessDoNamespace, makeTestDo, type TestDo } from './helpers/node-sql';
import { nextUtcMidnight, utcDay } from '../src/quota-lease';
import { RING_FENCE_ALARM } from '../src/types';

const NOW = 1_800_000_000;
const ORIGIN = 'https://lec.example.org';

function doRequest(path: string): Request {
  return new Request(`https://lec-do.internal${path}`, { method: 'GET' });
}

async function directStatus(tdo: TestDo): Promise<Response> {
  return tdo.doObj.fetch(doRequest('/internal/status'));
}

/** Minimal real Worker env wired to the in-process DO (mirrors worker.test.ts). */
function workerEnvFor(tdo: TestDo, now: { value: number }): WorkerEnv {
  resetAllIsolateState();
  const meta = tdo.doObj.readMeta();
  return {
    CHAIN_DO: new InProcessDoNamespace(tdo.doObj),
    GENESIS_HASH: meta.genesis_hash,
    CHAIN_ID: 'lec-cloud-1',
    NETWORK_ID: '1',
    CIRCUIT_VERSION: '3',
    PVK_SHA256: meta.pvk_sha256,
    NODE_ID: 'abc12345deadbeef',
    LEC_STORAGE: 'do',
    EDGE_CACHE: new InMemoryEdgeCache(),
    LOGGER: { log: () => undefined },
    NOW: () => now.value,
  };
}

describe('Phase 25 — ChainDO.ensureAlarm() self-healing alarm loop', () => {
  it('arms setAlarm((now + 60) * 1000) when getAlarm() is null and the ledger is not paused', async () => {
    const tdo = await makeTestDo({}, NOW);
    expect(tdo.storage.alarmAt).toBeNull();

    const res = await directStatus(tdo);
    expect(res.status).toBe(200);
    expect(tdo.storage.setAlarmCalls).toBe(1);
    expect(tdo.storage.alarmAt).toBe((NOW + 60) * 1000);
  });

  it('heals a legacy DO on any DO route (peer-sync status) that has no alarm armed', async () => {
    const tdo = await makeTestDo({}, NOW);
    const res = await tdo.doObj.fetch(doRequest('/internal/peer-sync/status'));
    expect(res.status).toBe(200);
    const body = (await res.json()) as Record<string, unknown>;
    expect(body.ok).toBe(true);
    expect(tdo.storage.alarmAt).toBe((NOW + 60) * 1000);
    expect(tdo.storage.setAlarmCalls).toBe(1);
  });

  it('does NOT call setAlarm when an alarm timestamp already exists', async () => {
    const tdo = await makeTestDo({}, NOW);
    const armedAt = (NOW + 30) * 1000;
    tdo.storage.alarmAt = armedAt;

    const res = await directStatus(tdo);
    expect(res.status).toBe(200);
    expect(tdo.storage.setAlarmCalls).toBe(0);
    expect(tdo.storage.alarmAt).toBe(armedAt);
  });

  it('does NOT arm while the daily quota ledger is paused (QUOTA_PAUSED)', async () => {
    const tdo = await makeTestDo({}, NOW);
    tdo.doObj.getLedger(NOW); // ensure the day row exists
    tdo.doObj.sql.exec(`UPDATE quota_lease SET req_reserved = 96000 WHERE day_utc = ?1`, utcDay(NOW));
    expect(tdo.doObj.getLedger(NOW).state).toBe('paused');

    const res = await directStatus(tdo);
    expect(res.status).toBe(200);
    expect(tdo.storage.setAlarmCalls).toBe(0);
    expect(tdo.storage.alarmAt).toBeNull();
  });

  it('throttles getAlarm() to once per 300 s per live isolate and re-checks on a fresh isolate', async () => {
    expect(ENSURE_ALARM_THROTTLE_SECONDS).toBe(300);
    const tdo = await makeTestDo({}, NOW);
    tdo.storage.alarmAt = (NOW + 30) * 1000;
    const original = tdo.storage.getAlarm.bind(tdo.storage);
    let getAlarmCalls = 0;
    tdo.storage.getAlarm = async () => {
      getAlarmCalls += 1;
      return original();
    };

    // Five requests in the same second: one storage check only.
    for (let i = 0; i < 5; i++) {
      expect((await directStatus(tdo)).status).toBe(200);
    }
    expect(getAlarmCalls).toBe(1);
    expect(tdo.storage.setAlarmCalls).toBe(0);

    // Still inside the 300 s window (NOW + 299) → no new storage check.
    tdo.now.value = NOW + 299;
    expect((await directStatus(tdo)).status).toBe(200);
    expect(getAlarmCalls).toBe(1);

    // At NOW + 300 the throttle expires → one more check; the existing alarm is untouched.
    tdo.now.value = NOW + 300;
    expect((await directStatus(tdo)).status).toBe(200);
    expect(getAlarmCalls).toBe(2);
    expect(tdo.storage.setAlarmCalls).toBe(0);

    // A fresh isolate (new ChainDO on the same storage) always checks on its first request
    // — this is what heals an already-deployed DO after a code upgrade/eviction.
    tdo.storage.alarmAt = null;
    const ctx: DurableObjectStateLike = {
      storage: tdo.storage,
      blockConcurrencyWhile: async (fn) => fn(),
    };
    const restarted = new ChainDO(ctx, { NOW: () => tdo.now.value });
    const res = await restarted.fetch(doRequest('/internal/status'));
    expect(res.status).toBe(200);
    expect(getAlarmCalls).toBe(3);
    expect(tdo.storage.setAlarmCalls).toBe(1);
    expect(tdo.storage.alarmAt).toBe((NOW + 300 + 60) * 1000);
  });

  it('getAlarm() throwing never breaks a read endpoint: /v1/sync/status still 200 ok:true', async () => {
    const tdo = await makeTestDo({}, NOW);
    let attempts = 0;
    tdo.storage.getAlarm = async () => {
      attempts += 1;
      throw new Error('simulated DO storage failure');
    };

    // Direct DO RPC stays 200 with the honest peer-sync view; the alarm probe degrades to null.
    const direct = await tdo.doObj.fetch(doRequest('/internal/peer-sync/status'));
    expect(direct.status).toBe(200);
    const directBody = (await direct.json()) as Record<string, unknown>;
    expect(directBody.ok).toBe(true);
    expect(directBody.alarm_armed).toBeNull();
    expect(directBody.next_alarm_at).toBeNull();
    expect(attempts).toBe(2); // 1 ensureAlarm probe + 1 alarm_armed probe (both swallowed)
    expect(tdo.storage.setAlarmCalls).toBe(0);

    // Full Worker route `/v1/sync/status` stays 200 ok:true and does not re-run ensureAlarm
    // within the throttle window (only the alarm_armed probe reads getAlarm, guarded).
    const env = workerEnvFor(tdo, tdo.now);
    for (let i = 0; i < 2; i++) {
      const res = await handleRequest(new Request(`${ORIGIN}/v1/sync/status`), env);
      expect(res.status).toBe(200);
      const body = (await res.json()) as Record<string, unknown>;
      expect(body.ok).toBe(true);
      expect(body.alarm_armed).toBeNull();
      expect(body.next_alarm_at).toBeNull();
    }
    expect(attempts).toBe(4); // + one alarm_armed probe per /v1/sync/status read
    expect(tdo.storage.setAlarmCalls).toBe(0);
  });

  it('setAlarm() throwing or a storage shim without getAlarm never breaks a read endpoint', async () => {
    // setAlarm rejects → /internal/status still 200 and a later window retries.
    const tdo = await makeTestDo({}, NOW);
    let setAttempts = 0;
    tdo.storage.setAlarm = async () => {
      setAttempts += 1;
      throw new Error('simulated setAlarm failure');
    };
    const res = await directStatus(tdo);
    expect(res.status).toBe(200);
    expect(setAttempts).toBe(1);
    expect(tdo.storage.alarmAt).toBeNull();

    // Storage shim that does not implement getAlarm at all → guarded, no crash.
    const tdo2 = await makeTestDo({}, NOW);
    (tdo2.storage as unknown as { getAlarm?: unknown }).getAlarm = undefined;
    const res2 = await directStatus(tdo2);
    expect(res2.status).toBe(200);
    expect(tdo2.storage.setAlarmCalls).toBe(0);
    // ...and /v1/sync/status still answers 200 with alarm fields unknown (null), not a crash.
    const sync2 = await tdo2.doObj.fetch(doRequest('/internal/peer-sync/status'));
    expect(sync2.status).toBe(200);
    const sb = (await sync2.json()) as Record<string, unknown>;
    expect(sb.alarm_armed).toBeNull();
    expect(sb.next_alarm_at).toBeNull();
  });
});

describe('Phase 25 P1-1 — paused / ring-fence-exhausted alarm ticks arm the next UTC midnight', () => {
  it('QUOTA_PAUSED arms the alarm for nextUtcMidnight(now) + 5 s so the DO wakes up after 00:00 UTC', async () => {
    const tdo = await makeTestDo({}, NOW);
    tdo.doObj.getLedger(NOW); // ensure the day row exists
    tdo.doObj.sql.exec(`UPDATE quota_lease SET req_reserved = 96000 WHERE day_utc = ?1`, utcDay(NOW));
    expect(tdo.doObj.getLedger(NOW).state).toBe('paused');

    const r = await tdo.doObj.handleAlarm(NOW);
    expect(r).toEqual({ ran: false, archived: 0, reason: 'QUOTA_PAUSED' });
    const midnight = nextUtcMidnight(NOW);
    expect(midnight).toBeGreaterThan(NOW);
    expect(tdo.storage.setAlarmCalls).toBe(1);
    expect(tdo.storage.alarmAt).toBe((midnight + 5) * 1000);
    expect(tdo.doObj.getLedger(NOW).alarm_write_used).toBe(0);

    // The midnight wake-up lands on a fresh daily ledger ⇒ the normal 60 s loop resumes.
    const after = await tdo.doObj.handleAlarm(midnight + 5);
    expect(after).toEqual({ ran: true, archived: 0, reason: 'OK' });
    expect(tdo.storage.alarmAt).toBe((midnight + 5 + 60) * 1000);
  });

  it('RING_FENCE_EXHAUSTED arms the alarm for nextUtcMidnight(now) + 5 s without charging more writes', async () => {
    const tdo = await makeTestDo({}, NOW);
    tdo.doObj.getLedger(NOW);
    tdo.doObj.sql.exec(
      `UPDATE quota_lease SET alarm_write_used = ?2 WHERE day_utc = ?1`,
      utcDay(NOW),
      RING_FENCE_ALARM,
    );
    expect(tdo.doObj.getLedger(NOW).alarm_write_used).toBe(RING_FENCE_ALARM);

    const r = await tdo.doObj.handleAlarm(NOW);
    expect(r).toEqual({ ran: false, archived: 0, reason: 'RING_FENCE_EXHAUSTED' });
    expect(tdo.doObj.getLedger(NOW).alarm_write_used).toBe(RING_FENCE_ALARM); // no extra write
    expect(tdo.storage.setAlarmCalls).toBe(1);
    expect(tdo.storage.alarmAt).toBe((nextUtcMidnight(NOW) + 5) * 1000);
  });

  it('QUOTA_PAUSED with a throwing setAlarm still returns QUOTA_PAUSED (never alarm_unexpected / no throw)', async () => {
    const tdo = await makeTestDo({}, NOW);
    tdo.doObj.getLedger(NOW);
    tdo.doObj.sql.exec(`UPDATE quota_lease SET req_reserved = 96000 WHERE day_utc = ?1`, utcDay(NOW));
    tdo.storage.setAlarm = async () => {
      throw new Error('simulated setAlarm failure');
    };
    const r = await tdo.doObj.handleAlarm(NOW);
    expect(r).toEqual({ ran: false, archived: 0, reason: 'QUOTA_PAUSED' });
    await expect(tdo.doObj.alarm()).resolves.toBeUndefined();
  });

  it('GET /v1/sync/status exposes alarm_armed + next_alarm_at (seconds) for the live alarm loop', async () => {
    const tdo = await makeTestDo({}, NOW);
    const env = workerEnvFor(tdo, tdo.now);

    // First read: ensureAlarm arms (NOW + 60) s → the status reports it is armed.
    const res = await handleRequest(new Request(`${ORIGIN}/v1/sync/status`), env);
    expect(res.status).toBe(200);
    const body = (await res.json()) as Record<string, unknown>;
    expect(body.ok).toBe(true);
    expect(body.alarm_armed).toBe(true);
    expect(body.next_alarm_at).toBe(NOW + 60);
    expect(tdo.storage.alarmAt).toBe((NOW + 60) * 1000);

    // Dead loop: alarm cleared within the ensureAlarm throttle window ⇒ false / null.
    tdo.storage.alarmAt = null;
    const res2 = await handleRequest(new Request(`${ORIGIN}/v1/sync/status`), env);
    expect(res2.status).toBe(200);
    const b2 = (await res2.json()) as Record<string, unknown>;
    expect(b2.alarm_armed).toBe(false);
    expect(b2.next_alarm_at).toBeNull();

    // Paused ledger tick → the alarm is armed for next UTC midnight + 5 s and visible as such.
    tdo.doObj.getLedger(NOW);
    tdo.doObj.sql.exec(`UPDATE quota_lease SET req_reserved = 96000 WHERE day_utc = ?1`, utcDay(NOW));
    await tdo.doObj.handleAlarm(NOW);
    const res3 = await handleRequest(new Request(`${ORIGIN}/v1/sync/status`), env);
    expect(res3.status).toBe(200);
    const b3 = (await res3.json()) as Record<string, unknown>;
    expect(b3.alarm_armed).toBe(true);
    expect(b3.next_alarm_at).toBe(nextUtcMidnight(NOW) + 5);
    expect(tdo.storage.alarmAt).toBe((nextUtcMidnight(NOW) + 5) * 1000);
  });
});
