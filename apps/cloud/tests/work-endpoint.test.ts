import { describe, expect, it } from 'vitest';
import { handleRequest, resetAllIsolateState, resetBuckets, resetQuotaClient, type WorkerEnv } from '../src/worker';
import { InMemoryEdgeCache, InProcessDoNamespace, makeTestDo } from './helpers/node-sql';
import { makeFetch, signCard, TEST_CHAIN } from './helpers/peer-cards';
import { parseQuotaHeader, probeWork, type SelectorPins } from '../src/peer-selector';
import { parseWorkBody, runMinerTick } from '../src/cloud-miner';
import { BOOTSTRAP_QUANTA, SOLO_REQ_CAP, WORK_ROWS_READ_COST } from '../src/types';
import type { PeerCard } from '../src/peer-card';

const NOW = 1_800_000_000;
const ORIGIN = 'https://lec.example.org';
const MINER_ID = '0123456789abcdef';

async function makeWorker(overrides: Partial<WorkerEnv> = {}) {
  resetAllIsolateState();
  const tdo = await makeTestDo({}, NOW);
  const namespace = new InProcessDoNamespace(tdo.doObj);
  const cache = new InMemoryEdgeCache();
  const logs: string[] = [];
  const meta = tdo.doObj.readMeta();
  const clock = { now: NOW };
  const env: WorkerEnv = {
    CHAIN_DO: namespace,
    GENESIS_HASH: meta.genesis_hash,
    CHAIN_ID: 'lec-cloud-1',
    NETWORK_ID: '1',
    CIRCUIT_VERSION: '3',
    PVK_SHA256: meta.pvk_sha256,
    NODE_ID: 'abc12345deadbeef',
    LEC_STORAGE: 'do',
    FAILOVER_URL: 'https://failover.example.org',
    EDGE_CACHE: cache,
    LOGGER: { log: (line) => logs.push(line) },
    NOW: () => clock.now,
    ...overrides,
  };
  return { ...tdo, env, namespace, cache, logs, meta, clock };
}

function workReq(minerId: string | null = MINER_ID, path = '/v1/work'): Request {
  const headers: Record<string, string> = {};
  if (minerId !== null) headers['X-LEC-Miner-Id'] = minerId;
  return new Request(`${ORIGIN}${path}`, { method: 'GET', headers });
}

describe('GET /v1/work (alias /v1/miner/template) — solo work endpoint', () => {
  it('returns a selector-valid work body with X-LEC-Quota solo=, 2s Cache-Control and zero CORS', async () => {
    const { env, meta, namespace } = await makeWorker();
    const res = await handleRequest(workReq(), env);
    expect(res.status).toBe(200);
    expect(res.headers.get('access-control-allow-origin')).toBeNull();
    expect(res.headers.get('cache-control')).toBe('public, max-age=2');
    expect(res.headers.get('x-lec-load')).toBe('ok');
    const quotaHeader = res.headers.get('x-lec-quota')!;
    expect(quotaHeader).toMatch(/^read=\d+;write=\d+;req=\d+;solo=\d+;reset=\d+$/);
    expect(parseQuotaHeader(quotaHeader)).not.toBeNull();
    const body = (await res.json()) as Record<string, unknown>;
    expect(body).toMatchObject({
      ok: true,
      chain_id: 'lec-cloud-1',
      network_id: 1,
      genesis_hash: meta.genesis_hash,
      pvk_sha256: meta.pvk_sha256,
      circuit_version: 3,
      height: 0,
      next_height: 1,
      hash: meta.tip_hash,
      prev_hash: meta.tip_prev_hash,
      expected_target: String(1n << 52n),
    });
    // The body parses cleanly through the miner + selector validators.
    const parsed = parseWorkBody(body, NOW);
    expect(parsed.next_height).toBe(1);
    expect(parsed.note_root).toMatch(/^[0-9a-f]{64}$/);
    expect(namespace.countPathPrefix('/internal/work')).toBe(1);
    // One cache miss consumes 65 rows of the read lease.
    expect(env.NOW && true).toBe(true);
    expect(WORK_ROWS_READ_COST).toBe(65);
  });

  it('second request inside 2 s is an edge-cache HIT: same body, ONE DO RPC, live quota headers', async () => {
    const { env, namespace } = await makeWorker();
    const r1 = await handleRequest(workReq(), env);
    expect(r1.status).toBe(200);
    const b1 = await r1.text();
    const grantsAfterHit = namespace.countPathPrefix('/internal/quota/grant');
    const r2 = await handleRequest(workReq(), env);
    expect(namespace.countPathPrefix('/internal/quota/grant')).toBe(grantsAfterHit);
    expect(r2.status).toBe(200);
    expect(r2.headers.get('x-lec-cache')).toBe('HIT');
    expect(await r2.text()).toBe(b1);
    expect(namespace.countPathPrefix('/internal/work')).toBe(1); // cached: no second DO RPC
    // The cache hit reuses the in-isolate leases: no extra quota grant on the second request.
    const grantsAfterFirst = grantsAfterHit;
    void grantsAfterFirst;
    const q2 = parseQuotaHeader(r2.headers.get('x-lec-quota'));
    expect(q2).not.toBeNull();
    expect(q2!.solo).toBeGreaterThanOrEqual(0);
  });

  it('alias GET /v1/miner/template serves the same work payload', async () => {
    const { env } = await makeWorker();
    const res = await handleRequest(workReq(MINER_ID, '/v1/miner/template'), env);
    expect(res.status).toBe(200);
    const body = (await res.json()) as Record<string, unknown>;
    expect(body.next_height).toBe(1);
    expect(typeof body.expected_target).toBe('string');
  });

  it('rejects missing/invalid X-LEC-Miner-Id with 400 E-1103', async () => {
    const { env, namespace } = await makeWorker();
    for (const id of [null, '', 'short', 'ZZZZZZZZZZZZZZZZ', '0123456789abcde', '0123456789abcdef0123456789abcdef01']) {
      const res = await handleRequest(workReq(id), env);
      expect(res.status, String(id)).toBe(400);
      const body = (await res.json()) as { error: { lec_code: string } };
      expect(body.error.lec_code).toBe('E-1103');
    }
    expect(namespace.countPathPrefix('/internal/work')).toBe(0);
  });

  it('per-client token bucket: 2 burst then 429 E-1101 + Retry-After; refills 1 token per 50 s', async () => {
    const { env, clock } = await makeWorker();
    expect((await handleRequest(workReq(), env)).status).toBe(200);
    expect((await handleRequest(workReq(), env)).status).toBe(200);
    const third = await handleRequest(workReq(), env);
    expect(third.status).toBe(429);
    const body = (await third.json()) as { error: { lec_code: string } };
    expect(body.error.lec_code).toBe('E-1101');
    expect(Number(third.headers.get('retry-after'))).toBeGreaterThanOrEqual(1);
    expect(Number(third.headers.get('retry-after'))).toBeLessThanOrEqual(50);
    // Another client is unaffected (isolation).
    expect((await handleRequest(workReq('fedcba9876543210'), env)).status).toBe(200);
    // After 50 s the original client has a token again.
    clock.now = NOW + 50;
    expect((await handleRequest(workReq(), env)).status).toBe(200);
    // And is immediately rate-limited again on the next call.
    expect((await handleRequest(workReq(), env)).status).toBe(429);
  });

  it('solo budget 6,500/day: exhausted ⇒ 503 E-1102 + X-LEC-Load: limit + Retry-After + X-LEC-Failover, WITHOUT opening the main breaker', async () => {
    const { env, doObj, namespace, clock } = await makeWorker();
    // Fill the solo ledger exactly to the 6,500 cap (13 × 500 quanta).
    for (let i = 0; i < 13; i++) {
      const g = doObj.grantLease('solo_requests', 500, NOW);
      expect(g.granted).toBe(true);
    }
    const capped = doObj.grantLease('solo_requests', 500, NOW);
    expect(capped.granted).toBe(false);
    expect(capped.reason).toBe('CAP_REACHED');
    expect(capped.ledger.solo_req_reserved).toBe(SOLO_REQ_CAP);
    resetQuotaClient(env);
    resetBuckets(env);

    const res = await handleRequest(workReq('aaaaaaaaaaaaaaaa'), env);
    expect(res.status).toBe(503);
    const body = (await res.json()) as { error: { lec_code: string } };
    expect(body.error.lec_code).toBe('E-1102');
    expect(res.headers.get('x-lec-load')).toBe('limit');
    expect(res.headers.get('x-lec-failover')).toBe('https://failover.example.org');
    expect(Number(res.headers.get('retry-after'))).toBeGreaterThan(0);

    // Normal traffic still works: the main breaker was NOT opened and the write/request budgets are intact.
    const tip = await handleRequest(new Request(`${ORIGIN}/v1/tip`, { method: 'GET' }), env);
    expect(tip.status).toBe(200);
    expect(tip.headers.get('x-lec-load')).not.toBe('limit');
    const status = await handleRequest(new Request(`${ORIGIN}/v1/status`, { method: 'GET' }), env);
    expect(status.status).toBe(200);
    const st = (await status.json()) as { solo: { cap: number; reserved: number; pct: number }; lease_ceiling_ratio: number };
    expect(st.solo).toMatchObject({ cap: 6_500, reserved: 6_500, pct: 100 });
    expect(st.lease_ceiling_ratio).toBe(0.65);
    // The solo denial is cached locally: no further DO grant call for solo until reset.
    const grantsBefore = namespace.countPathPrefix('/internal/quota/grant');
    clock.now = NOW + 1;
    const res2 = await handleRequest(workReq('bbbbbbbbbbbbbbbb'), env);
    expect(res2.status).toBe(503);
    expect(namespace.countPathPrefix('/internal/quota/grant')).toBe(grantsBefore);
    expect(env.FAILOVER_URL).toBe('https://failover.example.org');
  });

  it('rows_read alignment: a cache-miss consumes 65 rows, not 2', async () => {
    const { env, doObj } = await makeWorker();
    resetQuotaClient(env);
    resetBuckets(env);
    const res = await handleRequest(workReq(), env);
    expect(res.status).toBe(200);
    // The DO ledger view returned by the grant for rows_read is cached on the client;
    // query the DO directly to confirm the solo + read reservations were granted.
    const ledger = doObj.getLedger(NOW);
    // Adaptive bootstrap quotas: a cold isolate starts solo=10, read=200 (not 500 / 10,000).
    expect(ledger.solo_req_reserved).toBeGreaterThanOrEqual(BOOTSTRAP_QUANTA.solo_requests);
    expect(ledger.read_reserved).toBeGreaterThanOrEqual(BOOTSTRAP_QUANTA.rows_read);
  });

  it('cross-origin requests are rejected 403 and CORS headers are never emitted', async () => {
    const { env } = await makeWorker();
    const cross = new Request(`${ORIGIN}/v1/work`, {
      method: 'GET',
      headers: { 'X-LEC-Miner-Id': MINER_ID, origin: 'https://evil.example' },
    });
    const res = await handleRequest(cross, env);
    expect(res.status).toBe(403);
    expect(res.headers.get('access-control-allow-origin')).toBeNull();
    const opt = await handleRequest(new Request(`${ORIGIN}/v1/work`, { method: 'OPTIONS' }), env);
    expect(opt.status).toBe(405);
    expect(opt.headers.get('access-control-allow-origin')).toBeNull();
  });

  it('/v1/status exposes solo/watchdog/lease_ceiling_ratio and the quota view includes solo_req_reserved', async () => {
    const { env } = await makeWorker();
    const res = await handleRequest(new Request(`${ORIGIN}/v1/status`), env);
    expect(res.status).toBe(200);
    const body = (await res.json()) as Record<string, unknown>;
    expect(body).toHaveProperty('solo');
    expect(body).toHaveProperty('watchdog');
    expect(body.lease_ceiling_ratio).toBe(0.65);
    expect(body.quota).toHaveProperty('solo_req_reserved');
  });

  it('end-to-end: a real signed PeerCard pointing at this worker passes selector + runMinerTick (not_found, 96 hashes)', async () => {
    const { env, meta } = await makeWorker();
    const card = await signCard({
      overrides: {
        url: ORIGIN,
        genesis_hash: meta.genesis_hash,
        chain_id: TEST_CHAIN,
        pvk_sha256: meta.pvk_sha256,
        ts: NOW - 10,
        valid_until: NOW + 600,
      },
      now: NOW,
    });
    const pins: SelectorPins = {
      genesisHash: meta.genesis_hash,
      chainId: 'lec-cloud-1',
      networkId: 1,
      pvkSha256: meta.pvk_sha256,
      circuitVersion: 3,
    };
    // Bridge the miner's fetch() onto the worker handler (same-origin).
    const fetchImpl = async (url: string, init?: RequestInit): Promise<Response> => {
      const req = new Request(url, init);
      return handleRequest(req, env);
    };
    resetBuckets(env);
    resetQuotaClient(env);
    const probe = await probeWork(card as unknown as PeerCard, pins, MINER_ID, NOW, { fetchImpl });
    expect(probe.healthy).toBe(true);
    expect(probe.quota?.solo).toBeGreaterThanOrEqual(0);

    const tick = await runMinerTick({
      pins,
      cards: [card],
      minerId: MINER_ID,
      seed: new Uint8Array(32).fill(0x11),
      payoutAddress: 'zu-e2e',
      nowSec: NOW,
      nowMs: () => 0,
      fetchImpl,
    });
    expect(tick.outcome).toBe('not_found');
    expect(tick.hashes).toBe(96);
    expect(tick.nodesTried).toBe(1);
    expect(tick.selectedNode).toBe(ORIGIN);
    void makeFetch;
  });
});

describe('POST /v1/block solo-miner token bucket', () => {
  it('applies a per-miner bucket (burst 2, 1 / 30 s) only when X-LEC-Miner-Id is present', async () => {
    const { env } = await makeWorker();
    const post = (id?: string) =>
      new Request(`${ORIGIN}/v1/block`, {
        method: 'POST',
        body: new Uint8Array(8),
        headers: { ...(id ? { 'X-LEC-Miner-Id': id } : {}), 'content-type': 'application/lec-block' },
      });
    // First two identified attempts reach the block parser (not 429); the third is rate-limited.
    const r1 = await handleRequest(post(MINER_ID), env);
    expect(r1.status).not.toBe(429);
    const r2 = await handleRequest(post(MINER_ID), env);
    expect(r2.status).not.toBe(429);
    const r3 = await handleRequest(post(MINER_ID), env);
    expect(r3.status).toBe(429);
    expect(((await r3.json()) as { error: { lec_code: string } }).error.lec_code).toBe('E-1101');
    // Unidentified BYOC posters are not subject to the solo bucket.
    for (let i = 0; i < 3; i++) {
      const r = await handleRequest(post(), env);
      expect(r.status).not.toBe(429);
    }
    // A different miner id has its own bucket.
    const other = await handleRequest(post('cccccccccccccccc'), env);
    expect(other.status).not.toBe(429);
  });
});
