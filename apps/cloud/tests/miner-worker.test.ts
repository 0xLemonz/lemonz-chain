import { describe, expect, it } from 'vitest';
import minerEntry, {
  MinerDO,
  buildMinerStatus,
  handleMinerFetch,
  handleMinerScheduled,
  type MinerDoNamespaceLike,
  type MinerEntryEnv,
} from '../src/miner-entry';
import { HASHES_PER_INVOCATION, CPU_GUARD_MS } from '../src/types';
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

const NOW = 1_800_000_000;
const MS = NOW * 1000;
const SEED_HEX = '42'.repeat(32);

function baseEnv(over: Partial<MinerEntryEnv> = {}): MinerEntryEnv {
  return {
    EXPECTED_GENESIS_HASH: TEST_GENESIS,
    EXPECTED_PVK_SHA256: TEST_PVK,
    CHAIN_ID: TEST_CHAIN,
    NETWORK_ID: String(TEST_NETWORK),
    CIRCUIT_VERSION: '3',
    MINER_PAYOUT_ADDRESS: 'zu-miner',
    MINER_SECRET_SEED: SEED_HEX,
    PEERS_JSON: '[]',
    NOW: () => NOW,
    NOW_MS: () => MS,
    ...over,
  };
}

describe('miner-entry — light /status probe & hardening headers', () => {
  it('GET /status returns pins + budget constants with no hashing, no secrets and zero CORS', async () => {
    const env = baseEnv();
    const res = await handleMinerFetch(new Request('https://lec-miner.example.workers.dev/status'), env);
    expect(res.status).toBe(200);
    expect(res.headers.get('access-control-allow-origin')).toBeNull();
    expect(res.headers.get('x-content-type-options')).toBe('nosniff');
    expect(res.headers.get('x-robots-tag')).toBe('noindex, nofollow');
    expect(res.headers.get('cache-control')).toBe('no-store');
    const body = (await res.json()) as Record<string, unknown>;
    expect(body).toMatchObject({
      ok: true,
      role: 'cloud-miner',
      mode: 'cron-only',
      alarm_boost: false,
      seed_configured: true,
      pins_configured: true,
    });
    expect(body.pins).toMatchObject({
      chain_id: TEST_CHAIN,
      genesis_hash: TEST_GENESIS,
      pvk_sha256: TEST_PVK,
      circuit_version: 3,
    });
    expect(body.budget).toMatchObject({
      hashes_per_invocation: 96,
      cpu_guard_ms: 6,
      ticks_per_day: 1_440,
      hashes_per_day: 138_240,
      alarm_boost_ms: 30_000,
      alarm_boost_max_per_day: 2_880,
    });
    // The seed is never echoed anywhere in the response.
    expect(JSON.stringify(body)).not.toContain(SEED_HEX);
  });

  it('missing EXPECTED_GENESIS_HASH ⇒ pins null + pins_error names the exact missing binding (not a vague failure)', async () => {
    const env = baseEnv({ EXPECTED_GENESIS_HASH: undefined });
    const res = await handleMinerFetch(new Request('https://x/status'), env);
    const body = (await res.json()) as Record<string, unknown>;
    expect(body.pins).toBeNull();
    expect(body.pins_configured).toBe(false);
    expect(String(body.pins_error)).toMatch(/EXPECTED_GENESIS_HASH/);
    // Configured pins carry no error.
    const okBody = buildMinerStatus(baseEnv()) as Record<string, unknown>;
    expect(okBody.pins_error).toBeNull();
  });

  it('hash-only one-tap payout (PAYOUT_ADDR_HASH + MINER_PK, no raw address) reports payout_address_configured=true', async () => {
    // No MINER_PAYOUT_ADDRESS: the raw address must never be uploaded by the one-tap deploy.
    const env = baseEnv({
      MINER_PAYOUT_ADDRESS: undefined,
      PAYOUT_ADDR_HASH: 'ab'.repeat(32),
      MINER_PK: 'cd'.repeat(32),
    });
    const s = buildMinerStatus(env) as Record<string, unknown>;
    expect(s.payout_address_configured).toBe(true);
    expect(s.payout_is_placeholder).toBe(false);
    // Absent or placeholder (with no valid hash pair) stays honestly unconfigured.
    const placeholder = buildMinerStatus(baseEnv({ MINER_PAYOUT_ADDRESS: 'cloud-miner' })) as Record<string, unknown>;
    expect(placeholder.payout_address_configured).toBe(false);
    expect(placeholder.payout_is_placeholder).toBe(true);
    const partial = buildMinerStatus(baseEnv({ MINER_PAYOUT_ADDRESS: 'cloud-miner', PAYOUT_ADDR_HASH: 'ab'.repeat(32) })) as Record<
      string,
      unknown
    >;
    expect(partial.payout_address_configured).toBe(false);
    expect(partial.payout_is_placeholder).toBe(true);
    // A non-placeholder raw MINER_PAYOUT_ADDRESS (reference/dev wrangler config) still counts.
    const raw = buildMinerStatus(baseEnv({ MINER_PAYOUT_ADDRESS: 'zu-dev-address' })) as Record<string, unknown>;
    expect(raw.payout_address_configured).toBe(true);
    expect(raw.payout_is_placeholder).toBe(false);
  });

  it('OPTIONS ⇒ 405 (no CORS preflight), unknown route ⇒ 404, POST /status ⇒ 404', async () => {
    const env = baseEnv();
    const opt = await handleMinerFetch(new Request('https://x/status', { method: 'OPTIONS' }), env);
    expect(opt.status).toBe(405);
    expect(opt.headers.get('access-control-allow-origin')).toBeNull();
    const nf = await handleMinerFetch(new Request('https://x/whatever'), env);
    expect(nf.status).toBe(404);
    const post = await handleMinerFetch(new Request('https://x/status', { method: 'POST' }), env);
    expect(post.status).toBe(404);
  });

  it('buildMinerStatus reports alarm-boost mode (every-15-min guard cron, 2,880 ticks/day) when enabled', () => {
    const fakeNs: MinerDoNamespaceLike = { idFromName: () => 'id', get: () => ({ fetch: async () => jsonRes({}) }) };
    const env = baseEnv({ ALARM_BOOST: '1', MINER_DO: fakeNs });
    const s = buildMinerStatus(env) as { mode: string; alarm_boost: boolean; budget: { ticks_per_day: number; hashes_per_day: number } };
    expect(s.mode).toBe('alarm-boost');
    expect(s.alarm_boost).toBe(true);
    expect(s.budget.ticks_per_day).toBe(2_880);
    expect(s.budget.hashes_per_day).toBe(276_480);
    expect(buildMinerStatus(baseEnv({ ECO: '1' })).mode).toBe('cron-eco');
  });

  it('exports the MinerDO class and a default { fetch, scheduled } worker entry', () => {
    expect(typeof MinerDO).toBe('function');
    expect(typeof minerEntry.fetch).toBe('function');
    expect(typeof minerEntry.scheduled).toBe('function');
    expect(HASHES_PER_INVOCATION).toBe(96);
    expect(CPU_GUARD_MS).toBe(6);
  });
});

describe('miner-entry — scheduled() Cron-only tick', () => {
  it('runs one bounded tick against PEERS_JSON and logs a short summary (not_found ⇒ 96 hashes)', async () => {
    const card = await signCard({ now: NOW });
    const { fetchImpl, calls } = makeFetch((url) => {
      if (url.endsWith('/v1/work')) return jsonRes(workBody(NOW), { headers: okWorkHeaders() });
      throw new Error(`unexpected ${url}`);
    });
    const logs: string[] = [];
    const env = baseEnv({ PEERS_JSON: JSON.stringify([card]), FETCH: fetchImpl, LOGGER: { log: (l) => logs.push(l) } });
    const summary = await handleMinerScheduled(env);
    expect(summary).toMatchObject({ mode: 'cron-only', outcome: 'not_found', hashes: 96, probes: 1, nodesTried: 1 });
    expect(calls.map((c) => c.url)).toEqual([`${card.url}/v1/work`]);
    expect(logs.length).toBe(1);
    expect(JSON.parse(logs[0]!)).toMatchObject({ event: 'miner_tick', outcome: 'not_found', hashes: 96 });
  });

  it('idle tick with no valid peer: zero hashes, zero fetches', async () => {
    const { fetchImpl, calls } = makeFetch(() => {
      throw new Error('must not fetch');
    });
    const summary = await handleMinerScheduled(baseEnv({ PEERS_JSON: '[]', FETCH: fetchImpl }));
    expect(summary).toMatchObject({ outcome: 'no_node', hashes: 0, probes: 0, nodesTried: 0 });
    expect(calls).toHaveLength(0);
  });

  it('missing pins ⇒ error summary (never throws)', async () => {
    const env = baseEnv({ EXPECTED_GENESIS_HASH: undefined });
    const summary = await handleMinerScheduled(env);
    expect(summary.error).toMatch(/EXPECTED_GENESIS_HASH/);
  });

  it('nowMsOf converts env.NOW() seconds to milliseconds: a 1 s clock advance reports elapsed_ms=1000, not 1, and the solve guard still allows hashing (#604 + solveBounded fix)', async () => {
    const card = await signCard({ now: NOW });
    const clock = { sec: NOW };
    const logs: string[] = [];
    const env: MinerEntryEnv = {
      EXPECTED_GENESIS_HASH: TEST_GENESIS,
      EXPECTED_PVK_SHA256: TEST_PVK,
      CHAIN_ID: TEST_CHAIN,
      NETWORK_ID: String(TEST_NETWORK),
      CIRCUIT_VERSION: '3',
      MINER_PAYOUT_ADDRESS: 'zu-miner',
      MINER_SECRET_SEED: SEED_HEX,
      PEERS_JSON: JSON.stringify([card]),
      NOW: () => clock.sec,
      LOGGER: { log: (l) => logs.push(l) },
      FETCH: async (url) => {
        if (url.endsWith('/v1/work')) {
          clock.sec += 1;
          return jsonRes(workBody(clock.sec), { headers: okWorkHeaders() });
        }
        throw new Error(`unexpected ${url}`);
      },
    };
    const summary = await handleMinerScheduled(env);
    expect(summary.outcome).toBe('not_found');
    const line = JSON.parse(logs[0]!) as { event: string; elapsed_ms: number; hashes: number };
    expect(line.event).toBe('miner_tick');
    expect(line.elapsed_ms).toBe(1000);
    // The 1000 ms fetch/setup delay happens BEFORE solving starts, so the 6 ms CPU
    // guard is measured from solveStartMs and the solver still runs its full 96-hash budget.
    expect(line.hashes).toBe(96);
    expect(summary.hashes).toBe(96);
  });

  it('Alarm-Boost: scheduled() only arms MinerDO via /arm (no direct tick)', async () => {
    const fetched: string[] = [];
    const fakeNs: MinerDoNamespaceLike = {
      idFromName: (name) => {
        expect(name).toBe('lec-miner-1');
        return 'id';
      },
      get: () => ({
        fetch: async (input) => {
          const req = typeof input === 'string' ? new Request(input) : input;
          fetched.push(`${req.method} ${new URL(req.url).pathname}`);
          return jsonRes({ ok: true, state: { armed: true, alarms_today: 0 } });
        },
      }),
    };
    const env = baseEnv({ ALARM_BOOST: '1', MINER_DO: fakeNs, PEERS_JSON: '[]' });
    const summary = await handleMinerScheduled(env);
    expect(summary).toMatchObject({ mode: 'alarm-boost', armed: true, alarms_today: 0 });
    expect(fetched).toEqual(['POST /arm']);
  });

  it('scheduled() via default entry passes through ctx.waitUntil', async () => {
    let waited = 0;
    const card = await signCard({ now: NOW });
    const env = baseEnv({
      PEERS_JSON: JSON.stringify([card]),
      FETCH: async (url) => {
        if (url.endsWith('/v1/work')) return jsonRes(workBody(NOW), { headers: okWorkHeaders() });
        throw new Error(url);
      },
    });
    await minerEntry.scheduled({ cron: '* * * * *' }, env, {
      waitUntil: (p) => {
        waited += 1;
        void p;
      },
    });
    expect(waited).toBe(1);
  });
});
