import { describe, expect, it } from 'vitest';
import { makeTestDo } from './helpers/node-sql';
import { ChainDO, type DurableObjectStateLike } from '../src/chain-do';
import { NeonAdapter } from '../src/storage-adapter';
import { nextUtcMidnight, utcDay } from '../src/quota-lease';
import { sha256, toHex, utf8Encode } from '../src/crypto';
import { RING_FENCE_ALARM, SYNC_LEASE_SECONDS } from '../src/types';
import { buildBundle } from './helpers/bundle';

const NOW = 1_800_000_000;
const CONN = 'postgresql://u:p@ep.neon.tech/lec?sslmode=require';

function neonMock(handler: (call: number) => Response) {
  const calls: Array<{ url: string; body: unknown }> = [];
  const fn = (async (input: string | URL | Request, init?: RequestInit) => {
    const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
    calls.push({ url, body: typeof init?.body === 'string' ? JSON.parse(init.body) : undefined });
    return handler(calls.length - 1);
  }) as unknown as typeof fetch;
  return { fn, calls };
}

function json(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });
}

describe('ChainDO safe alarm handler — ring fence, pause, archive sync (P0-01/P0-03)', () => {
  it('ring-fences 8 writes per block: 1,440 alarms fill 11,520; the 1,441st refuses and re-arms at next UTC midnight + 5 s (P1-1)', async () => {
    const { doObj, storage } = await makeTestDo({}, NOW);
    for (let i = 0; i < 1440; i++) {
      const r = await doObj.handleAlarm(NOW);
      expect(r.ran).toBe(true);
      expect(r.reason).toBe('OK');
    }
    expect(storage.setAlarmCalls).toBe(1440);
    expect(storage.alarmCalls[1439]).toBe((NOW + 60) * 1000);
    const ledger = doObj.getLedger(NOW);
    expect(ledger.alarm_write_used).toBe(RING_FENCE_ALARM);
    expect(ledger.state).toBe('ok'); // 11.52% < 65%
    const over = await doObj.handleAlarm(NOW);
    expect(over).toMatchObject({ ran: false, archived: 0, reason: 'RING_FENCE_EXHAUSTED' });
    // P1-1: the exhausted tick must still leave one alarm armed for 00:00 UTC + 5 s so the
    // loop genuinely restarts when the daily ledger resets (no alarm write is charged).
    expect(storage.setAlarmCalls).toBe(1441);
    expect(storage.alarmAt).toBe((nextUtcMidnight(NOW) + 5) * 1000);
    expect(doObj.getLedger(NOW).alarm_write_used).toBe(RING_FENCE_ALARM);
  });

  it('stops when quota is paused (>=95%), never calls the adapter and arms the alarm at next UTC midnight + 5 s (P1-1)', async () => {
    let fetchCalls = 0;
    const adapter = new NeonAdapter({
      connectionString: CONN,
      fetchImpl: (async () => {
        fetchCalls++;
        return json({ rows: [] });
      }) as unknown as typeof fetch,
    });
    const { doObj, storage } = await makeTestDo({ STORAGE_ADAPTER: adapter }, NOW);
    doObj.getLedger(NOW); // ensure the day row exists
    doObj.sql.exec(`UPDATE quota_lease SET req_reserved = 96000 WHERE day_utc = ?1`, utcDay(NOW));
    expect(doObj.getLedger(NOW).state).toBe('paused');
    const r = await doObj.handleAlarm(NOW);
    expect(r).toMatchObject({ ran: false, archived: 0, reason: 'QUOTA_PAUSED' });
    expect(storage.setAlarmCalls).toBe(1);
    expect(storage.alarmAt).toBe((nextUtcMidnight(NOW) + 5) * 1000);
    expect(doObj.getLedger(NOW).alarm_write_used).toBe(0);
    expect(fetchCalls).toBe(0);
  });

  it('archives one unsynced note_bundle through the adapter, marks synced=1 and re-arms', async () => {
    const data = utf8Encode('epoch-0-notes-for-archive');
    const sha = toHex(sha256(data));
    const { fn, calls } = neonMock((call) => {
      if (call === 0) return json({ rows: [{ epoch: '0' }], rowCount: 1 }); // INSERT note_bundles
      if (call === 1)
        return json({
          rows: [{ bundle_sha256: `\\x${sha}`, byte_len: String(data.length), height_from: '0', height_to: '59' }],
        }); // read-back
      return json({ rows: [{ last_epoch: '0', last_height: '59' }], rowCount: 1 }); // guarded UPDATE sync_state
    });
    const adapter = new NeonAdapter({ connectionString: CONN, fetchImpl: fn });
    const { doObj, storage } = await makeTestDo({ STORAGE_ADAPTER: adapter }, NOW);
    doObj.putNoteBundle(0, data);
    expect(doObj.getArchiveReceipt(0)!.synced).toBe(false);
    const r = await doObj.handleAlarm(NOW);
    expect(r).toEqual({ ran: true, archived: 1, reason: 'OK' });
    expect(calls).toHaveLength(3);
    expect(doObj.getArchiveReceipt(0)!.synced).toBe(true);
    expect(doObj.syncState()).toMatchObject({ syncing: 0, halted: 0, halt_reason: null });
    expect(doObj.syncState().last_ok_seq).not.toBeNull();
    expect(doObj.getLedger(NOW).alarm_write_used).toBe(8);
    expect(storage.alarmCalls[0]).toBe((NOW + 60) * 1000);
    // synced + not halted ⇒ pruning is now allowed
    expect(doObj.pruneSyncedNoteBundles(60)).toBe(1);
  });

  it('halted sync (ARCHIVE_CONFLICT) never calls the adapter or prunes, but keeps the alarm armed', async () => {
    let fetchCalls = 0;
    const adapter = new NeonAdapter({
      connectionString: CONN,
      fetchImpl: (async () => {
        fetchCalls++;
        return json({ rows: [] });
      }) as unknown as typeof fetch,
    });
    const { doObj, storage } = await makeTestDo({ STORAGE_ADAPTER: adapter }, NOW);
    const data = utf8Encode('conflict-data');
    const put = doObj.putNoteBundle(0, data);
    // Inject a conflicting read-back ⇒ halt.
    expect(() =>
      doObj.applyArchiveReadBack('note_bundle', String(put.lo_height), { sha256: '11'.repeat(32), byte_len: data.length }, true),
    ).toThrow();
    expect(doObj.syncState().halted).toBe(1);
    const r = await doObj.handleAlarm(NOW);
    expect(r).toMatchObject({ ran: true, archived: 0, reason: 'SYNC_HALTED' });
    expect(fetchCalls).toBe(0); // adapter never called while halted
    expect(doObj.getArchiveReceipt(0)!.synced).toBe(false);
    expect(doObj.pruneSyncedNoteBundles(100_000)).toBe(0);
    expect(storage.setAlarmCalls).toBe(1); // block alarm stays armed
  });

  it('transient adapter failure releases the sync lease and retries on the next tick', async () => {
    let attempt = 0;
    const data = utf8Encode('transient-fail-payload');
    const sha = toHex(sha256(data));
    const { fn } = neonMock((call) => {
      if (attempt === 0) return json({ message: 'cold start timeout' }, 503); // first tick fails
      if (call === 1) return json({ rows: [{ epoch: '0' }], rowCount: 1 });
      if (call === 2)
        return json({
          rows: [{ bundle_sha256: `\\x${sha}`, byte_len: String(data.length), height_from: '0', height_to: '59' }],
        });
      return json({ rows: [{ last_epoch: '0', last_height: '59' }], rowCount: 1 });
    });
    const adapter = new NeonAdapter({ connectionString: CONN, fetchImpl: fn });
    const { doObj, storage } = await makeTestDo({ STORAGE_ADAPTER: adapter }, NOW);
    doObj.putNoteBundle(0, data);
    const r1 = await doObj.handleAlarm(NOW);
    expect(r1.archived).toBe(0);
    expect(doObj.syncState().syncing).toBe(0); // lease released after transient failure
    expect(doObj.getArchiveReceipt(0)!.synced).toBe(false);
    expect(storage.alarmCalls).toHaveLength(1);
    attempt = 1;
    const r2 = await doObj.handleAlarm(NOW + 60);
    expect(r2.archived).toBe(1);
    expect(doObj.getArchiveReceipt(0)!.synced).toBe(true);
  });
});

describe('ChainDO mempool + pending_nullifiers + txid invariants', () => {
  it('reserves nullifiers on submit, blocks a second tx with the same nf, and clears them on block admission', async () => {
    const { doObj } = await makeTestDo({}, NOW);
    const bundleA = buildBundle(2, { seed: 41 });
    const r1 = doObj.submitBundle(bundleA, { nowSec: NOW, verified: true });
    expect(r1.state).toBe('accepted');
    // Second bundle with the same nullifiers (same seed) is rejected with E-1104.
    let caught: unknown;
    try {
      doObj.submitBundle(buildBundle(2, { seed: 41 }), { nowSec: NOW + 1 });
    } catch (e) {
      caught = e;
    }
    expect((caught as { lecCode?: string }).lecCode).toBe('E-1104');
    const pendingNf = doObj.sql.exec<{ c: number }>(`SELECT COUNT(*) AS c FROM pending_nullifiers`).toArray()[0]!.c;
    expect(pendingNf).toBe(2);

    // Admit a block that spends those nullifiers: clears pending rows.
    const meta = doObj.readMeta();
    const res = doObj.admitBlock(
      {
        height: 1,
        hash: toHex(sha256(utf8Encode('block-1'))),
        prevHash: meta.tip_hash,
        timestamp: NOW + 5,
        target: '1000',
        nonce: '1',
        bundles: [{ bytes: bundleA, proofVerified: true }],
      },
      NOW + 5,
    );
    expect(res.ok).toBe(true);
    expect(doObj.sql.exec<{ c: number }>(`SELECT COUNT(*) AS c FROM pending_nullifiers`).toArray()[0]!.c).toBe(0);
    expect(doObj.sql.exec<{ c: number }>(`SELECT COUNT(*) AS c FROM pending_txs`).toArray()[0]!.c).toBe(0);
    expect(doObj.sql.exec<{ c: number }>(`SELECT COUNT(*) AS c FROM nullifiers`).toArray()[0]!.c).toBe(2);
  });

  it('unverified bundles stay verified=0 in pending_txs and can only be promoted by markBundleVerified', async () => {
    const { doObj } = await makeTestDo({}, NOW);
    const bundle = buildBundle(8, { seed: 51 });
    const r = doObj.submitBundle(bundle, { nowSec: NOW });
    expect(r.verified).toBe(false);
    expect(r.state).toBe('pending_verification');
    const row = doObj.sql
      .exec<{ verified: number }>(`SELECT verified FROM pending_txs WHERE txid = (SELECT txid FROM pending_txs LIMIT 1)`)
      .toArray()[0]!;
    expect(row.verified).toBe(0);
    expect(doObj.markBundleVerified(r.txid)).toBe(true);
    const row2 = doObj.sql.exec<{ verified: number }>(`SELECT verified FROM pending_txs`).toArray()[0]!;
    expect(row2.verified).toBe(1);
  });

  it('sync lease constant and outbox backpressure thresholds are wired', async () => {
    expect(SYNC_LEASE_SECONDS).toBe(300);
    const { doObj } = await makeTestDo({}, NOW);
    const bp = doObj.outboxBackpressure();
    expect(bp).toEqual({ rows: 0, bytes: 0, blocked: false });
  });
  it('test_halted_flag_persists_in_do_sqlite_across_restart_and_alarm (#561): ARCHIVE_CONFLICT halt survives isolate restart', async () => {
    let fetchCalls = 0;
    const adapter = new NeonAdapter({
      connectionString: CONN,
      fetchImpl: (async () => {
        fetchCalls++;
        return json({ rows: [] });
      }) as unknown as typeof fetch,
    });
    const tdo = await makeTestDo({ STORAGE_ADAPTER: adapter }, NOW);
    const data = utf8Encode('halt-persistence-across-restart');
    const put = tdo.doObj.putNoteBundle(0, data);
    // Inject a conflicting read-back ⇒ ARCHIVE_CONFLICT (E-1113) ⇒ halt.
    expect(() =>
      tdo.doObj.applyArchiveReadBack('note_bundle', String(put.lo_height), { sha256: '11'.repeat(32), byte_len: data.length }, true),
    ).toThrow();
    expect(tdo.doObj.syncState().halted).toBe(1);
    // The flag must live in DO SQLite (stored data), not only in isolate RAM.
    const rawRow = tdo.storage.sql.db
      .prepare('SELECT halted, halt_reason FROM sync_state WHERE id = 1')
      .get() as { halted: number; halt_reason: string };
    expect(rawRow.halted).toBe(1);
    expect(rawRow.halt_reason).toMatch(/ARCHIVE_CONFLICT/);
    // Simulate an isolate restart: a brand-new ChainDO constructed on the SAME storage.
    const ctx: DurableObjectStateLike = {
      storage: tdo.storage,
      blockConcurrencyWhile: async (fn) => fn(),
    };
    const restarted = new ChainDO(ctx, { STORAGE_ADAPTER: adapter, NOW: () => tdo.now.value });
    expect(restarted.syncState().halted).toBe(1);
    expect(restarted.syncState().halt_reason).toMatch(/ARCHIVE_CONFLICT/);
    // The next alarm on the restarted DO still refuses to sync / prune and never calls the adapter.
    const r = await restarted.handleAlarm(NOW + 60);
    expect(r).toMatchObject({ ran: true, archived: 0, reason: 'SYNC_HALTED' });
    expect(fetchCalls).toBe(0);
    expect(restarted.pruneSyncedNoteBundles(100_000)).toBe(0);
    expect(restarted.getArchiveReceipt(0)!.synced).toBe(false);
    expect(tdo.storage.setAlarmCalls).toBe(1); // block alarm re-armed by the restarted handler
  });
});
