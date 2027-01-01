/**
 * Phase 23A — apps/cloud hardening:
 *  1. `GET /v1/sync/status` is a real, wired, public read-only route through the
 *     Worker default export (`worker.fetch`) — never `404 E-0404` — and stays
 *     secret-free.
 *  2. G-5: every HTTPS response carries
 *     `Strict-Transport-Security: max-age=31536000; includeSubDomains`
 *     (including errors / 404 and the cloud-miner Worker), while plain HTTP is
 *     left untouched.
 *  3. `faucet_operator_pubkey` (PUBLIC hex key only, never the seed) is exposed
 *     read-only on `/v1/status` and `/v1/shielded/status` so peer nodes can pin
 *     `FAUCET_OPERATOR_PUBKEY` and fail-closed validate historical LECBLK5/LECM3 blocks.
 */
import { describe, expect, it } from 'vitest';

import worker, {
  STRICT_TRANSPORT_SECURITY,
  handleRequest,
  resetAllIsolateState,
  type WorkerEnv,
} from '../src/worker';
import { resolveFaucetOperatorPubkey } from '../src/finality';
import {
  MINER_STRICT_TRANSPORT_SECURITY,
  handleMinerFetch,
  type MinerEntryEnv,
} from '../src/miner-entry';
import { TEST_CHAIN, TEST_GENESIS, TEST_NETWORK, TEST_PVK } from './helpers/peer-cards';
import { InMemoryEdgeCache, InProcessDoNamespace, makeTestDo } from './helpers/node-sql';

const NOW = 1_800_000_000;
const ORIGIN = 'https://lec.example.org';
const FAUCET_SEED_HEX = '11'.repeat(32);
const HSTS = 'max-age=31536000; includeSubDomains';

async function makeWorker(overrides: Partial<WorkerEnv> = {}) {
  resetAllIsolateState();
  const tdo = await makeTestDo({}, NOW);
  const meta = tdo.doObj.readMeta();
  const env: WorkerEnv = {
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
    NOW: () => NOW,
    FAUCET_SIGNING_KEY: FAUCET_SEED_HEX,
    ...overrides,
  };
  return { env, tdo, meta };
}

function get(path: string, base = ORIGIN, headers: Record<string, string> = {}): Request {
  return new Request(`${base}${path}`, { method: 'GET', headers });
}

function minerEnv(over: Partial<MinerEntryEnv> = {}): MinerEntryEnv {
  return {
    EXPECTED_GENESIS_HASH: TEST_GENESIS,
    EXPECTED_PVK_SHA256: TEST_PVK,
    CHAIN_ID: TEST_CHAIN,
    NETWORK_ID: String(TEST_NETWORK),
    CIRCUIT_VERSION: '3',
    MINER_PAYOUT_ADDRESS: 'zu-miner',
    MINER_SECRET_SEED: '42'.repeat(32),
    PEERS_JSON: '[]',
    NOW: () => NOW,
    NOW_MS: () => NOW * 1000,
    ...over,
  };
}

describe('Phase 23A — GET /v1/sync/status is wired through the real Worker entry (worker.fetch)', () => {
  it('returns 200 with real peer-sync facts (never 404 E-0404) and no secrets', async () => {
    const { env } = await makeWorker();
    const res = await worker.fetch(get('/v1/sync/status'), env);
    expect(res.status).toBe(200);
    expect(res.headers.get('content-type')).toContain('application/json');
    expect(res.headers.get('cache-control')).toBe('no-store');
    expect(res.headers.get('x-content-type-options')).toBe('nosniff');
    const body = (await res.json()) as Record<string, unknown>;
    expect(body).toMatchObject({
      ok: true,
      chain_id: 'lec-cloud-1',
      network_id: 1,
      sync_state: 'disabled',
      peer_count: 0,
      peers: [],
      height: 0,
      finalized_height: 0,
      last_sync_at: null,
      last_error: null,
    });
    expect(JSON.stringify(body)).not.toMatch(/FAUCET|SIGNING_KEY|secret/i);
    // Same result through the exported handler used by the Node live server.
    resetAllIsolateState();
    const viaHandler = await handleRequest(get('/v1/sync/status'), env);
    expect(viaHandler.status).toBe(200);
    expect(((await viaHandler.json()) as Record<string, unknown>).ok).toBe(true);
  });

  it('is on the known-route gate alongside /v1/sync/blocks while an unknown path stays 404 E-0404', async () => {
    const { env } = await makeWorker();
    // Invalid range must hit the real route's own validation (400 E-1103), not 404.
    const blocks = await worker.fetch(get('/v1/sync/blocks?from=0&to=1'), env);
    expect(blocks.status).toBe(400);
    const blocksErr = ((await blocks.json()) as { error: { lec_code: string; name: string; message: string } }).error;
    expect(blocksErr.lec_code).toBe('E-1103');
    // Phase 24C — invalid query is named MALFORMED_QUERY (no longer misleading PROOF_INVALID).
    expect(blocksErr.name).toBe('MALFORMED_QUERY');
    expect(blocksErr.message).toMatch(/MALFORMED_QUERY/);
    const unknown = await worker.fetch(get('/v1/sync/nope'), env);
    expect(unknown.status).toBe(404);
    const err = (await unknown.json()) as { error: { lec_code: string; message: string } };
    expect(err.error.lec_code).toBe('E-0404');
    expect(err.error.message).toContain('unknown route GET /v1/sync/nope');
  });
});

describe('Phase 23A — G-5 Strict-Transport-Security on HTTPS responses', () => {
  it('adds the exact HSTS header to success, 404 and preflight responses on HTTPS', async () => {
    const { env } = await makeWorker();
    expect(STRICT_TRANSPORT_SECURITY).toBe(HSTS);
    const ok = await worker.fetch(get('/v1/status'), env);
    expect(ok.status).toBe(200);
    expect(ok.headers.get('strict-transport-security')).toBe(HSTS);
    const sync = await worker.fetch(get('/v1/sync/status'), env);
    expect(sync.headers.get('strict-transport-security')).toBe(HSTS);
    const missing = await worker.fetch(get('/no-such-route'), env);
    expect(missing.status).toBe(404);
    expect(missing.headers.get('strict-transport-security')).toBe(HSTS);
    const preflight = await worker.fetch(new Request(`${ORIGIN}/v1/status`, { method: 'OPTIONS' }), env);
    expect(preflight.status).toBe(405);
    expect(preflight.headers.get('strict-transport-security')).toBe(HSTS);
  });

  it('does not add HSTS to local plain-HTTP requests (HSTS is TLS-only)', async () => {
    const { env } = await makeWorker();
    // Local hostnames bypass Phase 24F HTTPS enforcement; non-local http is 301/403 (phase24f tests).
    const res = await worker.fetch(get('/v1/sync/status', 'http://127.0.0.1:8787'), env);
    expect(res.status).toBe(200);
    expect(res.headers.get('strict-transport-security')).toBeNull();
  });

  it('cloud-miner GET /status also carries HSTS over HTTPS only', async () => {
    expect(MINER_STRICT_TRANSPORT_SECURITY).toBe(HSTS);
    const env = minerEnv();
    const https = await handleMinerFetch(new Request('https://lec-miner.example.org/status'), env);
    expect(https.status).toBe(200);
    expect(https.headers.get('strict-transport-security')).toBe(HSTS);
    const notFound = await handleMinerFetch(new Request('https://lec-miner.example.org/nope'), env);
    expect(notFound.status).toBe(404);
    expect(notFound.headers.get('strict-transport-security')).toBe(HSTS);
    const http = await handleMinerFetch(new Request('http://127.0.0.1:8787/status'), env);
    expect(http.status).toBe(200);
    expect(http.headers.get('strict-transport-security')).toBeNull();
  });
});

describe('Phase 23A — read-only faucet_operator_pubkey for fail-closed peer sync', () => {
  it('/v1/status exposes only the derived PUBLIC key (hex), never the private seed', async () => {
    const { env } = await makeWorker();
    const res = await worker.fetch(get('/v1/status'), env);
    expect(res.status).toBe(200);
    const body = (await res.json()) as Record<string, unknown>;
    const expected = await resolveFaucetOperatorPubkey(env);
    expect(expected).toMatch(/^[0-9a-f]{64}$/);
    expect(body.faucet_operator_pubkey).toBe(expected);
    expect(body.faucet_operator_pubkey).not.toBe(FAUCET_SEED_HEX);
    expect(JSON.stringify(body)).not.toContain(FAUCET_SEED_HEX);
  });

  it('/v1/shielded/status exposes the same faucet_operator_pubkey', async () => {
    const { env } = await makeWorker();
    const res = await worker.fetch(get('/v1/shielded/status'), env);
    expect(res.status).toBe(200);
    const body = (await res.json()) as Record<string, unknown>;
    expect(body.ok).toBe(true);
    expect(body.faucet_operator_pubkey).toBe(await resolveFaucetOperatorPubkey(env));
  });

  it('uses an explicit FAUCET_OPERATOR_PUBKEY pin when configured and reports null when unconfigured', async () => {
    const pinned = 'ab'.repeat(32);
    const a = await makeWorker({ FAUCET_OPERATOR_PUBKEY: pinned });
    const pinnedRes = await worker.fetch(get('/v1/status'), a.env);
    expect(((await pinnedRes.json()) as Record<string, unknown>).faucet_operator_pubkey).toBe(pinned);

    const b = await makeWorker({ FAUCET_SIGNING_KEY: undefined, FAUCET_OPERATOR_PUBKEY: undefined });
    const unconfigured = await worker.fetch(get('/v1/status'), b.env);
    expect(unconfigured.status).toBe(200);
    expect(((await unconfigured.json()) as Record<string, unknown>).faucet_operator_pubkey).toBeNull();

    // A malformed pin must not break the read-only status endpoint.
    const c = await makeWorker({ FAUCET_OPERATOR_PUBKEY: 'not-a-key' });
    const malformed = await worker.fetch(get('/v1/status'), c.env);
    expect(malformed.status).toBe(200);
    expect(((await malformed.json()) as Record<string, unknown>).faucet_operator_pubkey).toBeNull();
  });
});
