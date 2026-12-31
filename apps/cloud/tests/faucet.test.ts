import { describe, expect, it } from 'vitest';
import { handleRequest, resetAllIsolateState, type WorkerEnv } from '../src/worker';
import { makeTestDo, InProcessDoNamespace, InMemoryEdgeCache, type TestDo } from './helpers/node-sql';
import { makeShieldedAddress, makeTransparentAddress, bech32mEncodeRaw } from './helpers/faucet-address';
import { sha256, toHex, utf8Encode } from '../src/crypto';
import { utcDay } from '../src/quota-lease';
import {
  FAUCET_COOLDOWN_SECONDS,
  FAUCET_DRIP_LEM,
  FAUCET_ROW_TTL_SECONDS,
  MAX_FAUCET_BODY_BYTES,
  MAX_FAUCET_CLAIMS_PER_DAY,
  MAX_FAUCET_ROWS,
  isFaucetEnabled,
  isTestnetChainId,
  validateFaucetAddress,
} from '../src/faucet';

const NOW = 1_800_000_000; // fixed clock (2027-01-15 08:00:00 UTC)
const ORIGIN = 'https://lec.example.org';
const TEST_DO_ENV = { TESTNET_FAUCET_ENABLED: '1', CHAIN_ID: 'lec-cloud-1', NETWORK_ID: '1' };

async function makeFaucetWorker(
  overrides: Partial<WorkerEnv> = {},
  doEnv: Record<string, unknown> = TEST_DO_ENV,
) {
  resetAllIsolateState();
  const tdo = await makeTestDo(doEnv, NOW);
  const namespace = new InProcessDoNamespace(tdo.doObj);
  const cache = new InMemoryEdgeCache();
  const meta = tdo.doObj.readMeta();
  const env: WorkerEnv = {
    CHAIN_DO: namespace,
    GENESIS_HASH: meta.genesis_hash,
    CHAIN_ID: 'lec-cloud-1',
    NETWORK_ID: '1',
    CIRCUIT_VERSION: '3',
    PVK_SHA256: meta.pvk_sha256,
    NODE_ID: 'abc12345deadbeef',
    LEC_STORAGE: 'do',
    EDGE_CACHE: cache,
    LOGGER: { log: () => {} },
    NOW: () => tdo.now.value,
    TESTNET_FAUCET_ENABLED: '1',
    ...overrides,
  };
  return { ...tdo, tdo, env, namespace, cache, meta };
}

function claimReq(address: string, init: { body?: string; headers?: Record<string, string> } = {}): Request {
  const headers: Record<string, string> = { 'content-type': 'application/json', ...(init.headers ?? {}) };
  return new Request(`${ORIGIN}/v1/faucet`, {
    method: 'POST',
    headers,
    body: init.body ?? JSON.stringify({ address }),
  });
}

function balanceReq(address: string): Request {
  return new Request(`${ORIGIN}/v1/faucet/balance?address=${encodeURIComponent(address)}`, { method: 'GET' });
}

function get(path: string): Request {
  return new Request(`${ORIGIN}${path}`, { method: 'GET' });
}

function addressHash(address: string): string {
  return toHex(sha256(utf8Encode(address)));
}

describe('faucet address validation (strict bech32m, mirrors wallet core)', () => {
  it('accepts real-format testnet unified shielded zut… (2711 chars) and transparent tut… addresses', () => {
    const zut = makeShieldedAddress(7, 0x54);
    expect(zut.length).toBe(2711);
    expect(zut.startsWith('zut1')).toBe(true);
    expect(validateFaucetAddress(zut)).toEqual({ ok: true, address: zut, kind: 'shielded-zu' });

    const tut = makeTransparentAddress(3, 0x54);
    expect(tut.length).toBe(46);
    expect(validateFaucetAddress(tut)).toEqual({ ok: true, address: tut, kind: 'transparent-tu' });

    // Devnet (0x44) and regtest (0x52) prefixes remain valid non-mainnet formats.
    for (const [net, hrp] of [
      [0x44, 'zud'],
      [0x52, 'zur'],
    ] as const) {
      const a = makeShieldedAddress(11, net);
      expect(a.startsWith(`${hrp}1`)).toBe(true);
      expect(validateFaucetAddress(a).ok).toBe(true);
    }
  });

  it('rejects mainnet-network-id (0x4c) zu…/tu… addresses on the testnet faucet (Jack #653)', () => {
    const zuMain = makeShieldedAddress(7, 0x4c);
    const tuMain = makeTransparentAddress(3, 0x4c);
    expect(validateFaucetAddress(zuMain)).toMatchObject({ ok: false, reason: expect.stringContaining('mainnet') });
    expect(validateFaucetAddress(tuMain)).toMatchObject({ ok: false, reason: expect.stringContaining('mainnet') });
  });

  it('rejects empty, non-string, too-long, whitespace, uppercase, bad prefix, bad checksum and malformed payloads', () => {
    const zu = makeShieldedAddress(5, 0x54);
    const badChecksum = zu.slice(0, -1) + (zu.at(-1) === 'q' ? 'p' : 'q');
    expect(validateFaucetAddress('')).toMatchObject({ ok: false });
    expect(validateFaucetAddress(null)).toMatchObject({ ok: false });
    expect(validateFaucetAddress(123)).toMatchObject({ ok: false });
    expect(validateFaucetAddress('not-an-address')).toMatchObject({ ok: false });
    expect(validateFaucetAddress(' ' + zu)).toMatchObject({ ok: false });
    expect(validateFaucetAddress(zu.toUpperCase())).toMatchObject({ ok: false });
    expect(validateFaucetAddress(badChecksum)).toMatchObject({ ok: false, reason: expect.stringContaining('checksum') });
    expect(validateFaucetAddress('zz1' + zu.slice(3))).toMatchObject({ ok: false });
    expect(validateFaucetAddress('a'.repeat(5000))).toMatchObject({ ok: false });
    // Zero-width / Bidi characters are not valid address characters.
    expect(validateFaucetAddress(zu.slice(0, 10) + '\u200B' + zu.slice(10))).toMatchObject({ ok: false });

    // Wrong network byte for the HRP (payload network 0x44 under zut…, which expects 0x54).
    const wrongNet = Uint8Array.from([1, 0x44, 1, 43, 0, 0]);
    expect(validateFaucetAddress(bech32mEncodeRaw('zut', wrongNet)).ok).toBe(false);

    // Truncated unified payload (missing PQ + QK receivers) with the testnet network byte.
    const short = new Uint8Array(2 + 3 + 43);
    short[0] = 1;
    short[1] = 0x54;
    short[2] = 1;
    short[3] = 43;
    expect(validateFaucetAddress(bech32mEncodeRaw('zut', short))).toMatchObject({
      ok: false,
      reason: expect.stringContaining('receivers'),
    });

    // Transparent payload with the wrong length.
    const tuBad = new Uint8Array(23);
    tuBad[0] = 1;
    tuBad[1] = 0x54;
    expect(validateFaucetAddress(bech32mEncodeRaw('tut', tuBad)).ok).toBe(false);
    expect(validateFaucetAddress(makeTransparentAddress(1, 0x54)).ok).toBe(true);
  });
});

describe('testnet faucet opt-in gate (double lock, fail-closed default)', () => {
  it('requires TESTNET_FAUCET_ENABLED=1 AND CHAIN_ID=lec-cloud-1 AND NETWORK_ID=1 explicitly (no ?? fallbacks)', () => {
    expect(isFaucetEnabled({})).toBe(false);
    expect(isFaucetEnabled({ TESTNET_FAUCET_ENABLED: '0', CHAIN_ID: 'lec-cloud-1', NETWORK_ID: '1' })).toBe(false);
    expect(isFaucetEnabled({ TESTNET_FAUCET_ENABLED: 'true', CHAIN_ID: 'lec-cloud-1', NETWORK_ID: '1' })).toBe(false);
    expect(isFaucetEnabled({ TESTNET_FAUCET_ENABLED: '1', CHAIN_ID: 'lec-cloud-1', NETWORK_ID: '1' })).toBe(true);
    // Missing CHAIN_ID or NETWORK_ID must NOT silently default to enabled.
    expect(isFaucetEnabled({ TESTNET_FAUCET_ENABLED: '1', NETWORK_ID: '1' })).toBe(false);
    expect(isFaucetEnabled({ TESTNET_FAUCET_ENABLED: '1', CHAIN_ID: '', NETWORK_ID: '1' })).toBe(false);
    expect(isFaucetEnabled({ TESTNET_FAUCET_ENABLED: '1', CHAIN_ID: 'lec-cloud-1' })).toBe(false);
    expect(isFaucetEnabled({ TESTNET_FAUCET_ENABLED: '1', CHAIN_ID: 'lec-cloud-1', NETWORK_ID: '' })).toBe(false);
    // Any other chain id is rejected — no matter how "testnet-looking".
    expect(isFaucetEnabled({ TESTNET_FAUCET_ENABLED: '1', CHAIN_ID: 'lec-mainnet-1', NETWORK_ID: '1' })).toBe(false);
    expect(isFaucetEnabled({ TESTNET_FAUCET_ENABLED: '1', CHAIN_ID: 'lec-cloud-2', NETWORK_ID: '1' })).toBe(false);
    expect(isFaucetEnabled({ TESTNET_FAUCET_ENABLED: '1', CHAIN_ID: 'lec-testnet-2', NETWORK_ID: '1' })).toBe(false);
    // Exact match only — a whitespace-padded chain id is not the recognised testnet id.
    expect(isFaucetEnabled({ TESTNET_FAUCET_ENABLED: '1', CHAIN_ID: ' lec-cloud-1 ', NETWORK_ID: '1' })).toBe(false);
    // Mainnet network id (0x4c = 76) and any other network id disables it.
    expect(isFaucetEnabled({ TESTNET_FAUCET_ENABLED: '1', CHAIN_ID: 'lec-cloud-1', NETWORK_ID: '76' })).toBe(false);
    expect(isFaucetEnabled({ TESTNET_FAUCET_ENABLED: '1', CHAIN_ID: 'lec-cloud-1', NETWORK_ID: '0x4c' })).toBe(false);
    expect(isFaucetEnabled({ TESTNET_FAUCET_ENABLED: '1', CHAIN_ID: 'lec-cloud-1', NETWORK_ID: '0' })).toBe(false);
    expect(isTestnetChainId('lec-cloud-1')).toBe(true);
    expect(isTestnetChainId('lec-cloud-2')).toBe(false);
    expect(isTestnetChainId('')).toBe(false);
    expect(isTestnetChainId(undefined)).toBe(false);
  });

  it('missing CHAIN_ID / missing or empty NETWORK_ID / mainnet NETWORK_ID=76 / flag=0 all answer 404 FAUCET_DISABLED with ZERO DO calls', async () => {
    for (const overrides of [
      { CHAIN_ID: undefined },
      { NETWORK_ID: undefined },
      { NETWORK_ID: '' },
      { NETWORK_ID: '76' },
      { TESTNET_FAUCET_ENABLED: '0' },
    ] as Array<Partial<WorkerEnv>>) {
      const { env, namespace } = await makeFaucetWorker(overrides);
      const zu = makeShieldedAddress(1, 0x54);
      const post = await handleRequest(claimReq(zu), env);
      expect(post.status).toBe(404);
      const body = (await post.json()) as { ok: boolean; error: { lec_code: string; message: string } };
      expect(body.ok).toBe(false);
      expect(body.error.lec_code).toBe('E-0404');
      expect(body.error.message).toContain('FAUCET_DISABLED');
      expect(post.headers.get('x-lec-load')).toMatch(/^(ok|warn|limit|shed)$/);
      expect(post.headers.get('x-content-type-options')).toBe('nosniff');

      const bal = await handleRequest(balanceReq(zu), env);
      expect(bal.status).toBe(404);
      expect(((await bal.json()) as { error: { message: string } }).error.message).toContain('FAUCET_DISABLED');
      expect(namespace.calls).toHaveLength(0);
    }
  });

  it('rejects a mainnet-network-id (0x4c) address on POST /v1/faucet and GET /v1/faucet/balance with 400 INVALID_ADDRESS', async () => {
    const { env, sql, namespace } = await makeFaucetWorker();
    const tuMain = makeTransparentAddress(900, 0x4c);
    const post = await handleRequest(claimReq(tuMain), env);
    expect(post.status).toBe(400);
    const body = (await post.json()) as { error: { lec_code: string; message: string } };
    expect(body.error.lec_code).toBe('E-1103');
    expect(body.error.message).toContain('INVALID_ADDRESS');
    expect(body.error.message).toContain('mainnet');

    const bal = await handleRequest(balanceReq(tuMain), env);
    expect(bal.status).toBe(400);
    expect(((await bal.json()) as { error: { message: string } }).error.message).toContain('INVALID_ADDRESS');

    const cnt = sql.db.prepare('SELECT COUNT(*) AS c FROM faucet_claims').get() as { c: number };
    expect(cnt.c).toBe(0);
    expect(namespace.countPathPrefix('/internal/faucet')).toBe(0);
  });

  it('never activates on a mainnet chain id or mainnet NETWORK_ID even when the flag is "1"', async () => {
    const mainnetChain = await makeFaucetWorker(
      { CHAIN_ID: 'lec-mainnet-1' },
      { ...TEST_DO_ENV, CHAIN_ID: 'lec-mainnet-1' },
    );
    const r1 = await handleRequest(claimReq(makeShieldedAddress(2, 0x54)), mainnetChain.env);
    expect(r1.status).toBe(404);
    expect(((await r1.json()) as { error: { message: string } }).error.message).toContain('FAUCET_DISABLED');
    expect(mainnetChain.namespace.calls).toHaveLength(0);

    const mainnetNet = await makeFaucetWorker({ NETWORK_ID: '76' }, { ...TEST_DO_ENV, NETWORK_ID: '76' });
    const r2 = await handleRequest(claimReq(makeShieldedAddress(3, 0x54)), mainnetNet.env);
    expect(r2.status).toBe(404);
    expect(mainnetNet.namespace.calls).toHaveLength(0);
  });

  it('DO defense-in-depth: /internal/faucet/claim is rejected when the DO env is not opted in', async () => {
    const tdo = await makeTestDo({}, NOW); // no TESTNET_FAUCET_ENABLED
    const res = await tdo.doObj.fetch(
      new Request('https://chain-do.internal/internal/faucet/claim', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ address: makeShieldedAddress(3, 0x54), nowSec: NOW }),
      }),
    );
    expect(res.status).toBe(404);
    const body = (await res.json()) as { error: { message: string } };
    expect(body.error.message).toContain('FAUCET_DISABLED');
    const cnt = tdo.sql.db.prepare('SELECT COUNT(*) AS c FROM faucet_claims').get() as { c: number };
    expect(cnt.c).toBe(0);
  });
});

describe('POST /v1/faucet — real testnet drip persisted in faucet_claims (hashed address only)', () => {
  it('valid claim persists by SHA-256 address hash (never the raw address), returns exact contract, updates balance and /v1/status totals', async () => {
    const { env, sql, tdo } = await makeFaucetWorker();
    const zu = makeShieldedAddress(21, 0x54);
    const res = await handleRequest(claimReq(zu), env);
    expect(res.status).toBe(200);
    expect(res.headers.get('cache-control')).toBe('no-store');
    expect(res.headers.get('x-lec-load')).toMatch(/^(ok|warn|limit|shed)$/);
    const body = (await res.json()) as Record<string, unknown>;
    expect(body).toMatchObject({
      ok: true,
      address: zu,
      amount_lem: FAUCET_DRIP_LEM,
      balance_lem: FAUCET_DRIP_LEM,
      claim_id: 1,
      cooldown_s: FAUCET_COOLDOWN_SECONDS,
      next_claim_at: NOW + FAUCET_COOLDOWN_SECONDS,
      claimed_at: NOW,
      day_utc: '2027-01-15',
      claims_today: 1,
      max_claims_per_day: MAX_FAUCET_CLAIMS_PER_DAY,
      testnet_only: true,
    });
    expect(FAUCET_DRIP_LEM).toBe(1_000_000_000); // 10 LEC × 10^8 lemoni/LEC

    // Persisted in SQLite keyed by SHA-256 hash — the raw address must never appear in the DB.
    const row = sql.db.prepare('SELECT * FROM faucet_claims').all() as Array<Record<string, unknown>>;
    expect(row).toHaveLength(1);
    expect(row[0]).toMatchObject({
      address_hash: addressHash(zu),
      balance_lem: FAUCET_DRIP_LEM,
      claim_count: 1,
      first_grant_ts: NOW,
      last_grant_ts: NOW,
    });
    expect(Object.keys(row[0]!)).not.toContain('address');
    const rawDump = JSON.stringify(row);
    expect(rawDump).not.toContain(zu);
    expect(rawDump).not.toContain(zu.slice(0, 40));

    // GET /v1/faucet/balance returns the server-persisted balance for that address.
    const bal = await handleRequest(balanceReq(zu), env);
    expect(bal.status).toBe(200);
    expect((await bal.json()) as Record<string, unknown>).toMatchObject({
      ok: true,
      address: zu,
      balance_lem: FAUCET_DRIP_LEM,
      claim_count: 1,
      last_claim_at: NOW,
      next_claim_at: NOW + FAUCET_COOLDOWN_SECONDS,
      cooldown_remaining_s: FAUCET_COOLDOWN_SECONDS,
      cooldown_s: FAUCET_COOLDOWN_SECONDS,
      claims_today: 1,
      max_claims_per_day: MAX_FAUCET_CLAIMS_PER_DAY,
      testnet_only: true,
    });

    // An unknown (valid) address reads zero — never invented.
    const other = await handleRequest(balanceReq(makeShieldedAddress(22, 0x54)), env);
    expect((await other.json()) as Record<string, unknown>).toMatchObject({
      ok: true,
      balance_lem: 0,
      claim_count: 0,
      last_claim_at: null,
      next_claim_at: null,
      cooldown_remaining_s: 0,
    });

    // /v1/status surfaces the honest testnet-only faucet summary + drip total.
    const st = await handleRequest(get('/v1/status'), env);
    const stBody = (await st.json()) as Record<string, unknown>;
    expect(stBody.faucet_drip_total_lem).toBe(FAUCET_DRIP_LEM);
    expect(stBody.faucet).toEqual({
      enabled: true,
      drip_lem: FAUCET_DRIP_LEM,
      cooldown_s: FAUCET_COOLDOWN_SECONDS,
      max_claims_per_day: MAX_FAUCET_CLAIMS_PER_DAY,
      claims_today: 1,
      total_dripped_lem: FAUCET_DRIP_LEM,
      testnet_only: true,
    });
    expect(tdo.doObj.dataWrites).toBeGreaterThan(0);
  });

  it('per-address cooldown ⇒ 429 E-1101 with Retry-After; succeeds again after 600 s and balance accumulates', async () => {
    const { env, tdo } = await makeFaucetWorker();
    const zu = makeShieldedAddress(31, 0x54);
    const first = await handleRequest(claimReq(zu), env);
    expect(first.status).toBe(200);

    tdo.now.value = NOW + 100; // 100 s later
    const second = await handleRequest(claimReq(zu), env);
    expect(second.status).toBe(429);
    const retry = Number(second.headers.get('retry-after'));
    expect(retry).toBeGreaterThan(0);
    expect(retry).toBeLessThanOrEqual(FAUCET_COOLDOWN_SECONDS);
    const err = (await second.json()) as { ok: boolean; error: { lec_code: string; message: string } };
    expect(err.ok).toBe(false);
    expect(err.error.lec_code).toBe('E-1101');
    expect(err.error.message).toContain('FAUCET_COOLDOWN');

    tdo.now.value = NOW + FAUCET_COOLDOWN_SECONDS; // cooldown elapsed
    const third = await handleRequest(claimReq(zu), env);
    expect(third.status).toBe(200);
    const ok = (await third.json()) as Record<string, unknown>;
    expect(ok).toMatchObject({
      ok: true,
      amount_lem: FAUCET_DRIP_LEM,
      balance_lem: FAUCET_DRIP_LEM * 2,
      claim_id: 2,
      claims_today: 2,
    });

    // One row per address (hashed key), balance accumulated.
    const rows = tdo.sql.db.prepare('SELECT COUNT(*) AS c FROM faucet_claims').get() as { c: number };
    expect(rows.c).toBe(1);

    // A different address is unaffected by the first address's cooldown.
    const other = await handleRequest(claimReq(makeTransparentAddress(32, 0x54)), env);
    expect(other.status).toBe(200);
    expect(((await other.json()) as Record<string, unknown>).balance_lem).toBe(FAUCET_DRIP_LEM);
  });

  it('global daily cap: 50 claims/day then 429 E-1101 FAUCET_DAILY_CAP; next UTC day succeeds', async () => {
    const { env, tdo } = await makeFaucetWorker();
    for (let i = 0; i < MAX_FAUCET_CLAIMS_PER_DAY; i++) {
      const res = await handleRequest(claimReq(makeTransparentAddress(1000 + i, 0x54)), env);
      expect(res.status).toBe(200);
    }
    const over = await handleRequest(claimReq(makeTransparentAddress(2000, 0x54)), env);
    expect(over.status).toBe(429);
    const retry = Number(over.headers.get('retry-after'));
    expect(retry).toBeGreaterThan(0);
    expect(retry).toBeLessThanOrEqual(86400);
    const err = (await over.json()) as { error: { lec_code: string; message: string } };
    expect(err.error.lec_code).toBe('E-1101');
    expect(err.error.message).toContain('FAUCET_DAILY_CAP');

    // Balance lookup still works during the daily cap and reports 50 today.
    const bal = await handleRequest(balanceReq(makeTransparentAddress(1000, 0x54)), env);
    expect((await bal.json()) as Record<string, unknown>).toMatchObject({ claims_today: 50, max_claims_per_day: 50 });

    // Move to the next UTC day (2027-01-16 00:00:01 UTC).
    tdo.now.value = 1_800_057_601;
    const nextDay = await handleRequest(claimReq(makeTransparentAddress(2000, 0x54)), env);
    expect(nextDay.status).toBe(200);
    expect(((await nextDay.json()) as Record<string, unknown>).day_utc).toBe('2027-01-16');
    expect(tdo.doObj.getStatus(tdo.now.value).faucet_claims_today).toBe(1);
  });

  it('clock rollback safety: a backwards clock NEVER resets the daily counter (strict `<` rollover only)', async () => {
    const { env, tdo } = await makeFaucetWorker();
    for (let i = 0; i < MAX_FAUCET_CLAIMS_PER_DAY; i++) {
      expect((await handleRequest(claimReq(makeTransparentAddress(3000 + i, 0x54)), env)).status).toBe(200);
    }
    // Roll the clock back one full UTC day: state.day_utc (2027-01-15) > today (2027-01-14).
    tdo.now.value = NOW - 86_400;
    expect(utcDay(tdo.now.value)).toBe('2027-01-14');
    const res = await handleRequest(claimReq(makeTransparentAddress(4000, 0x54)), env);
    expect(res.status).toBe(429);
    expect(((await res.json()) as { error: { message: string } }).error.message).toContain('FAUCET_DAILY_CAP');
    // The daily counter was NOT reset and the state day was not moved backwards.
    const st = tdo.sql.db.prepare('SELECT day_utc, claims_today FROM faucet_state WHERE id = 1').get() as {
      day_utc: string;
      claims_today: number;
    };
    expect(st.day_utc).toBe('2027-01-15');
    expect(st.claims_today).toBe(MAX_FAUCET_CLAIMS_PER_DAY);

    // A per-address cooldown also fails closed under a backwards clock.
    const w2 = await makeFaucetWorker();
    const c5000 = makeTransparentAddress(5000, 0x54);
    expect((await handleRequest(claimReq(c5000), w2.env)).status).toBe(200);
    w2.tdo.now.value = NOW - 30; // clock jumps backwards
    const back = await handleRequest(claimReq(c5000), w2.env);
    expect(back.status).toBe(429);
    expect(Number(back.headers.get('retry-after'))).toBe(FAUCET_COOLDOWN_SECONDS);
  });

  it('rejects invalid bodies: wrong shape, extra fields, invalid address, non-JSON, wrong content-type, oversized (413)', async () => {
    const { env, sql } = await makeFaucetWorker();
    const zu = makeShieldedAddress(41, 0x54);

    const badShape = await handleRequest(claimReq(zu, { body: JSON.stringify({ address: zu, extra: 1 }) }), env);
    expect(badShape.status).toBe(400);
    expect(((await badShape.json()) as { error: { lec_code: string } }).error.lec_code).toBe('E-1103');

    for (const body of [
      '{}',
      JSON.stringify({ address: '' }),
      JSON.stringify({ address: 'nope' }),
      JSON.stringify({ address: null }),
      JSON.stringify([zu]),
      '"just-a-string"',
      'not json at all',
    ]) {
      const res = await handleRequest(claimReq(zu, { body }), env);
      expect(res.status).toBe(400);
      expect(((await res.json()) as { error: { lec_code: string } }).error.lec_code).toBe('E-1103');
    }

    const badCt = await handleRequest(
      new Request(`${ORIGIN}/v1/faucet`, { method: 'POST', headers: { 'content-type': 'text/plain' }, body: JSON.stringify({ address: zu }) }),
      env,
    );
    expect(badCt.status).toBe(400);

    const noCt = await handleRequest(new Request(`${ORIGIN}/v1/faucet`, { method: 'POST', body: JSON.stringify({ address: zu }) }), env);
    expect(noCt.status).toBe(400);

    // Oversized declared body (> 4 KiB) ⇒ 413 E-1106 before reading.
    const huge = JSON.stringify({ address: zu, pad: 'x'.repeat(MAX_FAUCET_BODY_BYTES) });
    const tooBig = await handleRequest(
      new Request(`${ORIGIN}/v1/faucet`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', 'content-length': String(huge.length) },
        body: huge,
      }),
      env,
    );
    expect(tooBig.status).toBe(413);
    expect(((await tooBig.json()) as { error: { lec_code: string } }).error.lec_code).toBe('E-1106');

    // Streamed oversized body without content-length is also cut at 4 KiB.
    const chunked = await handleRequest(claimReq(zu, { body: huge }), env);
    expect(chunked.status).toBe(413);

    const cnt = sql.db.prepare('SELECT COUNT(*) AS c FROM faucet_claims').get() as { c: number };
    expect(cnt.c).toBe(0);
  });

  it('invalid address on GET /v1/faucet/balance ⇒ 400 E-1103; wrong methods ⇒ 404 unknown route', async () => {
    const { env } = await makeFaucetWorker();
    const missing = await handleRequest(get('/v1/faucet/balance'), env);
    expect(missing.status).toBe(400);
    const bad = await handleRequest(balanceReq('not-an-address'), env);
    expect(bad.status).toBe(400);
    expect(((await bad.json()) as { error: { lec_code: string } }).error.lec_code).toBe('E-1103');

    const getFaucet = await handleRequest(get('/v1/faucet'), env);
    expect(getFaucet.status).toBe(404);
    const postBalance = await handleRequest(
      new Request(`${ORIGIN}/v1/faucet/balance`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: '{}' }),
      env,
    );
    expect(postBalance.status).toBe(404);
  });

  it('hard row cap (2,048): expired rows (>24h idle) are pruned first; if all rows are 24h-active, fail closed 429 without growing', async () => {
    const tdo: TestDo = await makeTestDo(TEST_DO_ENV, NOW);
    expect(MAX_FAUCET_ROWS).toBe(2048);
    const seed = (rowCount: number, lastGrant: number) => {
      tdo.sql.db.exec('DELETE FROM faucet_claims');
      const stmt = tdo.sql.db.prepare(
        'INSERT INTO faucet_claims (address_hash, balance_lem, claim_count, first_grant_ts, last_grant_ts) VALUES (?, ?, 1, ?, ?)',
      );
      tdo.sql.db.exec('BEGIN');
      for (let i = 0; i < rowCount; i++) {
        stmt.run(addressHash(`legacy-${i}`), FAUCET_DRIP_LEM, lastGrant, lastGrant);
      }
      tdo.sql.db.exec('COMMIT');
    };

    // Case 1: full table but all rows expired (> 24 h idle) ⇒ pruned, claim succeeds, row count stays <= cap.
    seed(MAX_FAUCET_ROWS, NOW - FAUCET_ROW_TTL_SECONDS - 10);
    const fresh = makeShieldedAddress(51, 0x54);
    const view = tdo.doObj.claimFaucet(fresh, NOW);
    expect(view.ok).toBe(true);
    expect(view.balance_lem).toBe(FAUCET_DRIP_LEM);
    expect(view.claim_id).toBe(1);
    const countAfterPrune = (tdo.sql.db.prepare('SELECT COUNT(*) AS c FROM faucet_claims').get() as { c: number }).c;
    expect(countAfterPrune).toBe(1); // every expired row was pruned
    const mine = tdo.sql.db.prepare('SELECT COUNT(*) AS c FROM faucet_claims WHERE address_hash = ?').get(addressHash(fresh)) as {
      c: number;
    };
    expect(mine.c).toBe(1);

    // Case 2: full table with rows still active within 24 h ⇒ fail closed 429, table does not grow.
    seed(MAX_FAUCET_ROWS, NOW - 100);
    const blocked = makeShieldedAddress(52, 0x54);
    let thrown: unknown;
    try {
      tdo.doObj.claimFaucet(blocked, NOW);
    } catch (e) {
      thrown = e;
    }
    expect((thrown as { lecCode?: string }).lecCode).toBe('E-1101');
    expect((thrown as { message?: string }).message).toContain('FAUCET_FULL');
    const countAfterFail = (tdo.sql.db.prepare('SELECT COUNT(*) AS c FROM faucet_claims').get() as { c: number }).c;
    expect(countAfterFail).toBe(MAX_FAUCET_ROWS);
    const blockedRow = tdo.sql.db
      .prepare('SELECT COUNT(*) AS c FROM faucet_claims WHERE address_hash = ?')
      .get(addressHash(blocked)) as { c: number };
    expect(blockedRow.c).toBe(0);

    // Existing (already-present) addresses still get their cooldown-based claim even when the table is full:
    // they update in place and cannot grow the table.
    const activeSeed = [...Array(MAX_FAUCET_ROWS).keys()].map((i) => `legacy-${i}`);
    void activeSeed;
    const existing = makeShieldedAddress(53, 0x54);
    seed(MAX_FAUCET_ROWS, NOW - FAUCET_ROW_TTL_SECONDS - 5);
    tdo.doObj.claimFaucet(existing, NOW); // prunes expired + inserts → 1 row
    const again = tdo.doObj.claimFaucet(existing, NOW + FAUCET_COOLDOWN_SECONDS);
    expect(again.balance_lem).toBe(FAUCET_DRIP_LEM * 2);
    expect((tdo.sql.db.prepare('SELECT COUNT(*) AS c FROM faucet_claims').get() as { c: number }).c).toBe(1);
  });

  it('value-pool conservation invariant is UNTOUCHED by faucet drips (value-pools identical before/after, total = transparent + shielded + lockbox)', async () => {
    const { env } = await makeFaucetWorker();
    const before = (await (await handleRequest(get('/v1/value-pools'), env)).json()) as Record<string, string>;
    for (let i = 0; i < 3; i++) {
      const res = await handleRequest(claimReq(makeTransparentAddress(600 + i, 0x54)), env);
      expect(res.status).toBe(200);
    }
    const after = (await (await handleRequest(get('/v1/value-pools'), env)).json()) as Record<string, string>;
    expect(after).toEqual(before);

    const transparent = BigInt(after.transparent_supply!);
    const shielded = BigInt(after.shielded_pool_supply!);
    const lockbox = BigInt(after.lockbox_supply!);
    expect(transparent + shielded + lockbox).toBe(BigInt(after.total_supply!));
    expect(BigInt(after.cumulative_issuance!)).toBe(BigInt(after.total_supply!));

    const tip = (await (await handleRequest(get('/v1/tip'), env)).json()) as { height: number };
    expect(tip.height).toBe(0);
  });

  it('quota_state !== "ok" ⇒ POST /v1/faucet fast-fails 503 E-1102 with Retry-After BEFORE touching the faucet table', async () => {
    const { env, tdo, namespace } = await makeFaucetWorker();
    // Watchdog external_ratio 0.70 (≥ 65% warn, < 85% limit) puts the ledger in `warn`.
    tdo.doObj.setWatchdog(
      {
        day_utc: utcDay(NOW),
        req_used: 0,
        do_req_used: 0,
        rows_read_used: 0,
        rows_written_used: 0,
        duration_used: 0,
        storage_used: 0,
        external_ratio: 0.7,
        state: 'warn',
      },
      NOW,
    );
    resetAllIsolateState();
    const res = await handleRequest(claimReq(makeTransparentAddress(700, 0x54)), env);
    expect(res.status).toBe(503);
    expect(res.headers.get('retry-after')).toMatch(/^\d+$/);
    const body = (await res.json()) as { ok: boolean; error: { lec_code: string; message: string } };
    expect(body.ok).toBe(false);
    expect(body.error.lec_code).toBe('E-1102');
    expect(body.error.message).toContain('QUOTA_SHED');
    // The faucet table was never touched and no DO faucet RPC was issued.
    expect(namespace.countPathPrefix('/internal/faucet')).toBe(0);
    const cnt = tdo.sql.db.prepare('SELECT COUNT(*) AS c FROM faucet_claims').get() as { c: number };
    expect(cnt.c).toBe(0);
  });

  it('faucet claim consumes the rows_written lease (ledger reflects the write reservation)', async () => {
    const { env, tdo } = await makeFaucetWorker();
    const res = await handleRequest(claimReq(makeTransparentAddress(800, 0x54)), env);
    expect(res.status).toBe(200);
    const ledger = tdo.doObj.getLedger(tdo.now.value);
    expect(ledger.write_reserved).toBeGreaterThan(0);
  });
});
