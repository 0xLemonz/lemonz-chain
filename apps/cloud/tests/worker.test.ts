import { describe, expect, it } from 'vitest';
import {
  handleRequest,
  probePqCapability,
  resetAllIsolateState,
  resetPqProbeForTest,
  resetQuotaClient,
  type WorkerEnv,
} from '../src/worker';
import { makeTestDo, InProcessDoNamespace, InMemoryEdgeCache } from './helpers/node-sql';
import { buildBundle, buildTruncatedActionBundle, toHexStr } from './helpers/bundle';
import { sha256, toHex, utf8Encode, canonicalJson } from '../src/crypto';
import { computeTxid, parseBundle } from '../src/bundle';
import { peerCardSigningBytes } from '../src/peer-card';
import { MAX_IDEMPOTENCY_ROWS } from '../src/chain-do';
import { BOOTSTRAP_QUANTA, LecError, MAX_BLOCK_BYTES, MAX_TX_BODY_BYTES } from '../src/types';

const NOW = 1_800_000_000; // fixed clock
const ORIGIN = 'https://lec.example.org';

async function makeWorker(overrides: Partial<WorkerEnv> = {}) {
  resetAllIsolateState();
  const tdo = await makeTestDo({}, NOW);
  const namespace = new InProcessDoNamespace(tdo.doObj);
  const cache = new InMemoryEdgeCache();
  const logs: string[] = [];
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
    FAILOVER_URL: 'https://failover.example.org',
    EDGE_CACHE: cache,
    LOGGER: { log: (line) => logs.push(line) },
    NOW: () => NOW,
    ...overrides,
  };
  return { ...tdo, env, namespace, cache, logs, meta };
}

function get(path: string, headers: Record<string, string> = {}): Request {
  return new Request(`${ORIGIN}${path}`, { method: 'GET', headers });
}

function post(path: string, body: Uint8Array | string, headers: Record<string, string> = {}): Request {
  const hdrs: Record<string, string> = { ...headers };
  // Phase 8B Wave 4: POST /v1/submit requires an allowed binary media type (415 otherwise).
  if (path === '/v1/submit' && hdrs['content-type'] === undefined && hdrs['Content-Type'] === undefined) {
    hdrs['content-type'] = 'application/lec-action-bundle';
  }
  return new Request(`${ORIGIN}${path}`, { method: 'POST', body: body as BodyInit, headers: hdrs });
}

function assertCommonHeaders(res: Response, nodeFirst8 = 'abc12345', cors = false): void {
  expect(res.headers.get('x-lec-load')).toMatch(/^(ok|warn|limit|shed)$/);
  expect(res.headers.get('x-lec-quota')).toMatch(/^read=\d+;write=\d+;req=\d+;solo=\d+;reset=\d+$/);
  expect(res.headers.get('x-lec-node')).toBe(nodeFirst8);
  expect(res.headers.get('x-lec-genesis')).toMatch(/^[0-9a-f]{64}$/);
  expect(res.headers.get('x-robots-tag')).toBe('noindex, nofollow');
  expect(res.headers.get('x-content-type-options')).toBe('nosniff');
  expect(res.headers.get('referrer-policy')).toBe('no-referrer');
  // P1-4: only the public read-only GET allowlist (/health, /v1/tip, /v1/status,
  // /v1/peers) carries ACAO: *; everything else stays same-origin with no ACAO.
  expect(res.headers.get('cross-origin-resource-policy')).toBe(cors ? 'cross-origin' : 'same-origin');
  const expose = res.headers.get('access-control-expose-headers') ?? '';
  for (const name of ['X-LEC-Load', 'X-LEC-Quota', 'X-LEC-Failover', 'Retry-After', 'ETag', 'X-LEC-Genesis']) {
    expect(expose).toContain(name);
  }
  expect(res.headers.get('access-control-allow-origin')).toBe(cors ? '*' : null);
}

async function signPeerCard(overrides: Record<string, unknown> = {}): Promise<Record<string, unknown> & { sig: string }> {
  const kp = (await crypto.subtle.generateKey({ name: 'Ed25519' }, true, ['sign', 'verify'])) as CryptoKeyPair;
  const pub = toHex(new Uint8Array(await crypto.subtle.exportKey('raw', kp.publicKey)));
  const meta = { genesis_hash: 'ab'.repeat(32) };
  void meta;
  const unsigned: Record<string, unknown> = {
    node_id: pub,
    url: 'https://node1.example.org',
    genesis_hash: (overrides.genesis_hash as string) ?? 'ab'.repeat(32),
    chain_id: 'lec-cloud-1',
    network_id: 1,
    operator_id: 'op1.example.org',
    storage_backend: 'neon',
    capabilities: ['edge', 'data'],
    height: 10,
    finalized_height: 5,
    head_root: 'cd'.repeat(32),
    checkpoint_hash: 'ef'.repeat(32),
    ts: NOW - 5,
    valid_until: NOW + 600,
    ...overrides,
  };
  const sig = new Uint8Array(await crypto.subtle.sign({ name: 'Ed25519' }, kp.privateKey, peerCardSigningBytes(unsigned)));
  return { ...unsigned, sig: toHex(sig) };
}

describe('Worker router — /health, /v1/tip, /v1/status and fail-closed headers', () => {
  it('GET /health returns dynamic health with fail-closed headers, noindex and ACAO * (public read-only)', async () => {
    const { env, logs, meta } = await makeWorker();
    const res = await handleRequest(get('/health'), env);
    expect(res.status).toBe(200);
    assertCommonHeaders(res, 'abc12345', true);
    expect(res.headers.get('cache-control')).toContain('max-age=30');
    expect(res.headers.get('etag')).toMatch(/^"[0-9a-f]{64}"$/);
    const body = (await res.json()) as Record<string, unknown>;
    expect(body).toMatchObject({
      ok: true,
      height: 0,
      finalized_height: 0,
      chain_id: 'lec-cloud-1',
      genesis_hash: meta.genesis_hash,
      circuit_version: 3,
      pvk_sha256: meta.pvk_sha256,
      qc_phase: 'bootstrap_5_7',
    });
    expect(body.pq_capability).toMatchObject({ algorithm: 'ML-KEM-768' });
    expect(typeof (body.pq_capability as { supported: boolean }).supported).toBe('boolean');
    expect(logs).toHaveLength(1);
    expect(JSON.parse(logs[0]!)).toMatchObject({ method: 'GET', path: '/health', status: 200 });
  });

  it('GET /v1/tip returns the TipResponse contract + ETag/304', async () => {
    const { env } = await makeWorker();
    const res = await handleRequest(get('/v1/tip'), env);
    expect(res.status).toBe(200);
    assertCommonHeaders(res, 'abc12345', true);
    const tip = (await res.json()) as Record<string, unknown>;
    for (const field of [
      'snapshot',
      'height',
      'hash',
      'prev_hash',
      'timestamp',
      'epoch',
      'finality_state',
      'qc_phase',
      'finalized_epoch',
      'finalized_height',
      'finalized_hash',
      'note_tree_size',
      'nullifier_tree_size',
      'note_root',
      'nullifier_root',
      'value_pools_root',
      'turnstile_root',
      'validator_set_root',
      'fee_step',
      'marginal_fee_lem',
    ]) {
      expect(tip, field).toHaveProperty(field);
    }
    expect(tip.qc_phase).toBe('bootstrap_5_7');
    expect(tip.finality_state).toBe('POW_UNFINALIZED');
    const etag = res.headers.get('etag')!;
    expect(etag).toMatch(/^"[0-9a-f]{64}"$/);
    const res304 = await handleRequest(get('/v1/tip', { 'If-None-Match': etag }), env);
    expect(res304.status).toBe(304);
    assertCommonHeaders(res304, 'abc12345', true);
    expect(await res304.text()).toBe('');
  });

  it('GET /v1/status returns node/load/quota/sync status', async () => {
    const { env } = await makeWorker();
    const res = await handleRequest(get('/v1/status'), env);
    expect(res.status).toBe(200);
    assertCommonHeaders(res, 'abc12345', true);
    const body = (await res.json()) as Record<string, unknown>;
    expect(body).toMatchObject({ ok: true, chain_id: 'lec-cloud-1', height: 0, qc_phase: 'bootstrap_5_7' });
    expect(body.quota).toMatchObject({ day_utc: '2027-01-15' satisfies string });
    expect(body.sync).toMatchObject({ syncing: false, halted: false });
  });

  it('rejects sensitive query params (viewkey / seed / mnemonic) and never logs them', async () => {
    const { env, logs } = await makeWorker();
    for (const q of ['viewkey=secret', 'seed=abandon abandon', 'mnemonic=foo', 'view_key=xyz', 'password=hunter2']) {
      const res = await handleRequest(get(`/v1/tip?${q}`), env);
      expect(res.status).toBe(400);
      assertCommonHeaders(res, 'abc12345', true);
      const body = (await res.json()) as { ok: boolean; error: { lec_code: string; message: string } };
      expect(body.ok).toBe(false);
      expect(body.error.lec_code).toBe('E-1103');
      expect(body.error.message).toContain(q.split('=')[0]);
    }
    // Logs contain only the pathname — zero query strings / secrets.
    expect(logs.length).toBeGreaterThanOrEqual(5);
    for (const line of logs) {
      expect(line).not.toContain('?');
      expect(line).not.toContain('viewkey');
      expect(line).not.toContain('abandon');
      expect(line).not.toContain('hunter2');
      expect(JSON.parse(line).path).toBe('/v1/tip');
    }
  });

  it('CORS policy: OPTIONS rejected; public read-only GETs allow cross-origin with ACAO *; other routes stay same-origin 403 with zero ACAO', async () => {
    const { env } = await makeWorker();
    const pre = await handleRequest(new Request(`${ORIGIN}/health`, { method: 'OPTIONS' }), env);
    expect(pre.status).toBe(405);
    expect(pre.headers.get('access-control-allow-origin')).toBeNull();
    // P1-4: public read-only GET allowlist is readable cross-origin (ACAO: *).
    for (const p of ['/health', '/v1/tip', '/v1/status', '/v1/peers']) {
      const crossRead = await handleRequest(get(p, { Origin: 'https://lemonz-explorer-6zt.pages.dev' }), env);
      expect(crossRead.status, p).toBe(200);
      expect(crossRead.headers.get('access-control-allow-origin'), p).toBe('*');
      expect(crossRead.headers.get('cross-origin-resource-policy'), p).toBe('cross-origin');
    }
    // Non-allowlisted GETs still reject foreign Origins 403 with zero ACAO.
    const cross = await handleRequest(get('/v1/pow', { Origin: 'https://evil.example' }), env);
    expect(cross.status).toBe(403);
    expect(cross.headers.get('access-control-allow-origin')).toBeNull();
    assertCommonHeaders(cross);
    // A credential-bearing request never gets the CORS allowlist response.
    const withCreds = await handleRequest(get('/v1/status', { Origin: 'https://evil.example', Authorization: 'Bearer x' }), env);
    expect(withCreds.status).toBe(403);
    expect(withCreds.headers.get('access-control-allow-origin')).toBeNull();
    // Same-origin requests still carry the public read-only ACAO header.
    const same = await handleRequest(get('/health', { Origin: ORIGIN }), env);
    expect(same.status).toBe(200);
    expect(same.headers.get('access-control-allow-origin')).toBe('*');
  });

  it('P1-4: POST /v1/faucet never carries Access-Control-Allow-Origin (cross-origin write rejected 403)', async () => {
    const { env } = await makeWorker({ TESTNET_FAUCET_ENABLED: '1' });
    const cross = await handleRequest(
      new Request(`${ORIGIN}/v1/faucet`, {
        method: 'POST',
        headers: { Origin: 'https://lemonz-wallet-3kz.pages.dev', 'content-type': 'application/json' },
        body: JSON.stringify({ address: 'zut1invalid' }),
      }),
      env,
    );
    expect(cross.status).toBe(403);
    expect(cross.headers.get('access-control-allow-origin')).toBeNull();
    const same = await handleRequest(
      new Request(`${ORIGIN}/v1/faucet`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ address: 'zut1invalid' }),
      }),
      env,
    );
    expect(same.headers.get('access-control-allow-origin')).toBeNull();
    expect(same.status).not.toBe(403);
  });

  it('unknown route ⇒ 404 E-0404 with common headers', async () => {
    const { env } = await makeWorker();
    const res = await handleRequest(get('/v1/nope'), env);
    expect(res.status).toBe(404);
    assertCommonHeaders(res);
    expect(((await res.json()) as { error: { lec_code: string } }).error.lec_code).toBe('E-0404');
  });
});

describe('POST /v1/submit — P0-04 pre-verify fast-fail path (#552)', () => {
  it('test_worker_rejects_weight_over_max_8_rejected_before_groth16 ([9] ⇒ 413 E-1112, verifier never called)', async () => {
    let verifierCalls = 0;
    const { env } = await makeWorker({
      PROOF_VERIFIER: async () => {
        verifierCalls++;
        return true;
      },
    });
    const kind9 = buildBundle(9 as unknown as 2, { seed: 1 });
    const res = await handleRequest(post('/v1/submit', kind9), env);
    expect(res.status).toBe(413);
    assertCommonHeaders(res);
    const body = (await res.json()) as { error: { lec_code: string; message: string } };
    expect(body.error.lec_code).toBe('E-1112');
    expect(body.error.message).toContain('MAX_ACTION_WEIGHT=8');
    expect(verifierCalls).toBe(0); // zero pairing CPU burned
    expect(env.CHAIN_DO.get(env.CHAIN_DO.idFromName('x'))).toBeDefined();
  });

  it('test_worker_rejects_wrong_wire_len_1528_1530 ⇒ 400 E-1103 before verify', async () => {
    let verifierCalls = 0;
    const { env } = await makeWorker({
      PROOF_VERIFIER: async () => {
        verifierCalls++;
        return true;
      },
    });
    // 1,528-byte actions (truncated wire length)
    const res = await handleRequest(post('/v1/submit', buildTruncatedActionBundle(1)), env);
    expect(res.status).toBe(400);
    expect(((await res.json()) as { error: { lec_code: string; message: string } }).error.lec_code).toBe('E-1103');
    // Trailer declares a different length (1,530-like mismatch)
    const badTrailer = buildBundle(2, { seed: 2 });
    badTrailer[badTrailer.length - 4] = (badTrailer[badTrailer.length - 4]! + 1) & 0xff;
    const res2 = await handleRequest(post('/v1/submit', badTrailer), env);
    expect(res2.status).toBe(400);
    expect(verifierCalls).toBe(0);
  });

  it('test_worker_rejects_circuit_version_2 ⇒ 422 E-1109 before verify', async () => {
    let verifierCalls = 0;
    const { env } = await makeWorker({
      PROOF_VERIFIER: async () => {
        verifierCalls++;
        return true;
      },
    });
    const res = await handleRequest(post('/v1/submit', buildBundle(2, { seed: 3, circuitVersion: 2 })), env);
    expect(res.status).toBe(422);
    const body = (await res.json()) as { error: { lec_code: string; message: string } };
    expect(body.error.lec_code).toBe('E-1109');
    expect(body.error.message).toContain('UNKNOWN_CIRCUIT_VERSION');
    expect(verifierCalls).toBe(0);
  });

  it('rejects oversized bodies (413 E-1106) before anything else', async () => {
    const { env } = await makeWorker();
    const big = new Uint8Array(32_769);
    const res = await handleRequest(post('/v1/submit', big, { 'content-length': '32769' }), env);
    expect(res.status).toBe(413);
    expect(((await res.json()) as { error: { lec_code: string } }).error.lec_code).toBe('E-1106');
  });

  it('accepts valid bundles: verified=true with gate, pending_verification without gate, idempotent replay', async () => {
    const bundle = buildBundle(2, { seed: 7 });
    const { env, doObj } = await makeWorker({
      PROOF_VERIFIER: async (b) => b.kind === 2,
    });
    const res = await handleRequest(post('/v1/submit', bundle, { 'idempotency-key': 'k1' }), env);
    expect(res.status).toBe(202);
    assertCommonHeaders(res);
    const body = (await res.json()) as { ok: boolean; txid: string; state: string; verified: boolean };
    expect(body.ok).toBe(true);
    expect(body.state).toBe('accepted');
    expect(body.verified).toBe(true);
    expect(body.txid).toBe(toHex(computeTxid(parseBundle(bundle))));
    // txid must never be the proof/bundle hash
    expect(body.txid).not.toBe(toHex(sha256(bundle)));
    // Replay with same idempotency key + same bundle → same txid.
    const replay = await handleRequest(post('/v1/submit', bundle, { 'idempotency-key': 'k1' }), env);
    expect(replay.status).toBe(202);
    expect(((await replay.json()) as { txid: string }).txid).toBe(body.txid);
    // Same key with a different bundle → 409 E-1108
    const conflict = await handleRequest(post('/v1/submit', buildBundle(2, { seed: 8 }), { 'idempotency-key': 'k1' }), env);
    expect(conflict.status).toBe(409);
    expect(((await conflict.json()) as { error: { lec_code: string } }).error.lec_code).toBe('E-1108');
    // Already-reserved nullifier → 409 E-1104
    const dup = await handleRequest(post('/v1/submit', bundle), env);
    expect(dup.status).toBe(409);
    expect(((await dup.json()) as { error: { lec_code: string } }).error.lec_code).toBe('E-1104');
    expect(doObj).toBeDefined();

    // Without a proof verifier: queued but not verified (never admitted to a block).
    const { env: env2, doObj: doObj2 } = await makeWorker();
    const queued = await handleRequest(post('/v1/submit', buildBundle(2, { seed: 9 })), env2);
    expect(queued.status).toBe(202);
    const qb = (await queued.json()) as { state: string; verified: boolean; txid: string };
    expect(qb.state).toBe('pending_verification');
    expect(qb.verified).toBe(false);
    expect(doObj2.markBundleVerified(qb.txid)).toBe(true);
    expect(doObj2.markBundleVerified(qb.txid)).toBe(false); // already verified
  });

  it('bounds the idempotency table at MAX_IDEMPOTENCY_ROWS=4096, pruning the oldest keys', async () => {
    const { env, sql } = await makeWorker({ PROOF_VERIFIER: async () => true });
    expect(MAX_IDEMPOTENCY_ROWS).toBe(4096);
    const blob = new Uint8Array(32).buffer;
    for (let i = 0; i < MAX_IDEMPOTENCY_ROWS; i++) {
      sql.exec(
        `INSERT INTO idempotency (key, request_hash, txid, status, created_at) VALUES (?1, ?2, ?3, 202, ?4)`,
        `old-${String(i).padStart(5, '0')}`,
        blob,
        blob,
        NOW - 10_000 + i,
      );
    }
    const res = await handleRequest(post('/v1/submit', buildBundle(2, { seed: 11 }), { 'idempotency-key': 'fresh-key' }), env);
    expect(res.status).toBe(202);
    const count = (sql.db.prepare(`SELECT COUNT(*) AS c FROM idempotency`).get() as { c: number }).c;
    expect(count).toBe(MAX_IDEMPOTENCY_ROWS);
    const oldest = sql.db.prepare(`SELECT key FROM idempotency WHERE key = 'old-00000'`).get();
    expect(oldest).toBeUndefined();
    const newest = sql.db.prepare(`SELECT key FROM idempotency WHERE key = 'old-04095'`).get();
    expect(newest).toBeDefined();
    const fresh = sql.db.prepare(`SELECT key FROM idempotency WHERE key = 'fresh-key'`).get();
    expect(fresh).toBeDefined();
  });

  it('rejected proof (gate returns false) ⇒ 400 E-1103', async () => {
    const { env } = await makeWorker({ PROOF_VERIFIER: async () => false });
    const res = await handleRequest(post('/v1/submit', buildBundle(8, { seed: 4 })), env);
    expect(res.status).toBe(400);
    expect(((await res.json()) as { error: { lec_code: string } }).error.lec_code).toBe('E-1103');
  });
});

describe('GET /v1/bundles/:height — edge cache, negative TTL, read-spam defence', () => {
  it('serves a cached immutable bundle, then a short-TTL negative 404; ETag/304 works', async () => {
    const { env, doObj, namespace, cache } = await makeWorker();
    const data = utf8Encode('encrypted-notes-epoch-0');
    const put = doObj.putNoteBundle(0, data);
    const res = await handleRequest(get('/v1/bundles/10'), env);
    expect(res.status).toBe(200);
    assertCommonHeaders(res);
    expect(res.headers.get('cache-control')).toBe('public, max-age=31536000, immutable');
    expect(res.headers.get('etag')).toBe(`"${put.sha256}"`);
    expect(res.headers.get('x-lec-cache')).toBeNull();
    const body = (await res.json()) as Record<string, unknown>;
    expect(body).toMatchObject({
      ok: true,
      height: 10,
      epoch: 0,
      lo_height: 0,
      hi_height: 59,
      sha256: put.sha256,
      byte_len: data.length,
      data_hex: toHexStr(data),
    });
    // Second request is served from the edge cache (no DO data call), with live X-LEC headers.
    const bundleDoCallsBefore = namespace.countPathPrefix('/internal/bundles/');
    const res2 = await handleRequest(get('/v1/bundles/10'), env);
    expect(res2.status).toBe(200);
    assertCommonHeaders(res2);
    expect(res2.headers.get('x-lec-cache')).toBe('HIT');
    expect(namespace.countPathPrefix('/internal/bundles/')).toBe(bundleDoCallsBefore);
    // If-None-Match on the bundle ETag → 304
    const res304 = await handleRequest(get('/v1/bundles/10', { 'If-None-Match': `"${put.sha256}"` }), env);
    expect(res304.status).toBe(304);
    // Missing height → 404 E-0404 with short negative cache TTL, and then cached.
    const miss = await handleRequest(get('/v1/bundles/999999'), env);
    expect(miss.status).toBe(404);
    assertCommonHeaders(miss);
    expect(miss.headers.get('cache-control')).toBe('public, max-age=30');
    expect(((await miss.json()) as { error: { lec_code: string } }).error.lec_code).toBe('E-0404');
    const miss2 = await handleRequest(get('/v1/bundles/999999'), env);
    expect(miss2.status).toBe(404);
    expect(miss2.headers.get('x-lec-cache')).toBe('HIT');
    expect(cache.puts).toBe(2); // one immutable bundle + one negative 404 entry
  });

  it('test_read_spam_hits_edge_cache_not_do_sqlite: 10,000 hits + misses ⇒ ≤ 2 DO bundle reads, 0 DO data writes', async () => {
    const { env, doObj, namespace, sql } = await makeWorker();
    doObj.putNoteBundle(0, utf8Encode('spam-target-bundle'));
    // Warm the cache for one existing and one missing height (these two hit the DO once each).
    expect((await handleRequest(get('/v1/bundles/10'), env)).status).toBe(200);
    expect((await handleRequest(get('/v1/bundles/999999'), env)).status).toBe(404);
    const bundleReadsAfterWarm = namespace.countPathPrefix('/internal/bundles/');
    expect(bundleReadsAfterWarm).toBe(2);
    // Reset non-ledger write counter; spam 10,000 requests alternating hit/miss.
    const dataWritesBefore = doObj.dataWrites;
    sql.resetLog();
    for (let i = 0; i < 10_000; i++) {
      const target = i % 2 === 0 ? '/v1/bundles/10' : '/v1/bundles/999999';
      const res = await handleRequest(get(target), env);
      expect(res.status).toBe(i % 2 === 0 ? 200 : 404);
      // discard body to release memory
      await res.arrayBuffer();
    }
    // Zero additional DO reads for bundle data; only the quota ledger grants touched the DO.
    expect(namespace.countPathPrefix('/internal/bundles/')).toBe(bundleReadsAfterWarm);
    expect(namespace.countPathPrefix('/internal/bundles/')).toBeLessThanOrEqual(2);
    // Adaptive leases ramp 25 → 2,500 and renew at 80% ⇒ O(log) ramp grants plus
    // 10,000 / (0.8 × 2,500) ≈ 5 steady-state grants, still bounded (≪ 10,000).
    expect(namespace.countPathPrefix('/internal/quota/grant')).toBeLessThanOrEqual(30);
    // No DO data-table writes at all during the spam (only quota_lease ledger rows).
    expect(doObj.dataWrites).toBe(dataWritesBefore);
    expect(sql.countDataWrites()).toBe(0);
  });
});

describe('GET /v1/archive/receipt/:epoch & GET /v1/peers', () => {
  it('serves archive receipt state and 404 for unknown epochs', async () => {
    const { env, doObj } = await makeWorker();
    const payload = utf8Encode('epoch-2-archive');
    const enq = doObj.enqueueEpochOutbox(2, payload);
    const res = await handleRequest(get('/v1/archive/receipt/2'), env);
    expect(res.status).toBe(200);
    assertCommonHeaders(res);
    expect(res.headers.get('etag')).toMatch(/^"/);
    const body = (await res.json()) as Record<string, unknown>;
    expect(body).toMatchObject({
      ok: true,
      epoch: 2,
      synced: false,
      sha256: enq.sha256,
      byte_len: payload.length,
      halted: false,
    });
    const missing = await handleRequest(get('/v1/archive/receipt/99'), env);
    expect(missing.status).toBe(404);
    expect(((await missing.json()) as { error: { lec_code: string } }).error.lec_code).toBe('E-0404');
  });

  it('serves only validated signed PeerCards on /v1/peers', async () => {
    const { env, doObj } = await makeWorker();
    const empty = await handleRequest(get('/v1/peers'), env);
    expect(empty.status).toBe(200);
    // Wave 5: without NODE_SIGNING_KEY the registry fails closed (no fabricated card).
    expect(await empty.json()).toEqual({ cards: [], self_signed: false, node_id: null });
    const genesis = doObj.readMeta().genesis_hash;
    const card = await signPeerCard({ genesis_hash: genesis });
    await doObj.storePeerCard(card, NOW);
    // An invalid card (bad signature) can never be stored or served.
    const bad = { ...(await signPeerCard({ genesis_hash: genesis })), height: 999 };
    await expect(doObj.storePeerCard(bad, NOW)).rejects.toThrow();
    const res = await handleRequest(get('/v1/peers'), env);
    expect(res.status).toBe(200);
    assertCommonHeaders(res, 'abc12345', true);
    const body = (await res.json()) as { cards: Array<{ node_id: string }> };
    expect(body.cards).toHaveLength(1);
    expect(body.cards[0]!.node_id).toBe(card.node_id);
  });
});

describe('Circuit breaker at the Worker edge + fail-closed startup checks (#550/#551/#552)', () => {
  it('quota exhaustion ⇒ 503 E-1102 + Retry-After + X-LEC-Load: limit + https X-LEC-Failover; DO not called again', async () => {
    const { env, doObj, namespace, logs } = await makeWorker();
    // Exhaust the 65% write lease ceiling (65 × 1,000).
    for (let i = 0; i < 65; i++) {
      const g = doObj.grantLease('rows_written', 1_000, NOW);
      expect(g.granted).toBe(true);
    }
    resetQuotaClient(env); // simulate a fresh isolate with no cached lease
    const bundle = buildBundle(2, { seed: 21 });
    const res = await handleRequest(post('/v1/submit', bundle), env);
    expect(res.status).toBe(503);
    assertCommonHeaders(res);
    expect(res.headers.get('x-lec-load')).toBe('limit');
    expect(res.headers.get('x-lec-failover')).toBe('https://failover.example.org');
    const retryAfter = Number(res.headers.get('retry-after'));
    expect(retryAfter).toBeGreaterThan(0);
    const body = (await res.json()) as { ok: boolean; error: { lec_code: string; message: string } };
    expect(body.ok).toBe(false);
    expect(body.error.lec_code).toBe('E-1102');
    expect(body.error.message).toContain('QUOTA_SHED');

    // 1,000 more attempts: breaker is local, DO is never called again and zero writes occur.
    const callsAfterFirst = namespace.calls.length;
    const dataWrites = doObj.dataWrites;
    for (let i = 0; i < 1000; i++) {
      const r = await handleRequest(post('/v1/submit', bundle), env);
      expect(r.status).toBe(503);
      expect(r.headers.get('x-lec-load')).toBe('limit');
      await r.arrayBuffer();
    }
    expect(namespace.calls.length).toBe(callsAfterFirst);
    expect(doObj.dataWrites).toBe(dataWrites);
    expect(logs.some((l) => l.includes('QUOTA_SHED'))).toBe(false); // logs never include secrets/messages
  });

  it('invalid FAILOVER_URL (http://) is never advertised in X-LEC-Failover', async () => {
    const { env, doObj } = await makeWorker({ FAILOVER_URL: 'http://insecure.example.org' });
    for (let i = 0; i < 65; i++) doObj.grantLease('rows_written', 1_000, NOW);
    resetQuotaClient(env);
    const res = await handleRequest(post('/v1/submit', buildBundle(2, { seed: 22 })), env);
    expect(res.status).toBe(503);
    expect(res.headers.get('x-lec-load')).toBe('limit');
    expect(res.headers.get('x-lec-failover')).toBeNull();
  });

  it('test_worker_rejects_pvk_sha256_mismatch (startup pin fail-closed, never 200)', async () => {
    const { env, logs } = await makeWorker({ EXPECTED_PVK_SHA256: 'ff'.repeat(32) });
    const health = await handleRequest(get('/health'), env);
    expect(health.status).toBe(422); // E-1109 fail-closed; never 200
    assertCommonHeaders(health, 'abc12345', true);
    const body = (await health.json()) as { error: { lec_code: string; message: string } };
    expect(body.error.lec_code).toBe('E-1109');
    expect(body.error.message).toContain('PVK_PIN_MISMATCH');
    expect(logs.some((l) => l.includes('pvk_pin_mismatch'))).toBe(true);
    const status = await handleRequest(get('/v1/status'), env);
    expect(status.status).toBe(422);
    expect(((await status.json()) as { error: { lec_code: string } }).error.lec_code).toBe('E-1109');
    // Matching pin passes.
    const { env: goodEnv, meta } = await makeWorker({ EXPECTED_PVK_SHA256: undefined });
    void goodEnv;
    const { env: exact } = await makeWorker({ EXPECTED_PVK_SHA256: (await makeWorker()).meta.pvk_sha256 });
    expect((await handleRequest(get('/health'), exact)).status).toBe(200);
    void meta;
  });

  it('PQ capability probe is honest; PQ_CAPABILITY_REQUIRED=1 fails closed with 503 E-1111 when unsupported', async () => {
    resetPqProbeForTest();
    const cap = await probePqCapability();
    expect(cap.algorithm).toBe('ML-KEM-768');
    expect(typeof cap.supported).toBe('boolean');
    expect(typeof cap.detail).toBe('string');
    const { env } = await makeWorker({ PQ_CAPABILITY_REQUIRED: '1' });
    const res = await handleRequest(get('/health'), env);
    if (!cap.supported) {
      expect(res.status).toBe(503);
      const body = (await res.json()) as { error: { lec_code: string; message: string } };
      expect(body.error.lec_code).toBe('E-1111');
      expect(body.error.message).toContain('PQ_CAPABILITY_MISSING');
    } else {
      expect(res.status).toBe(200);
    }
    const e = new LecError('E-1111', 'PQ_CAPABILITY_MISSING');
    expect(e.httpStatus).toBe(503);
  });
});

// deterministic JSON helper reference (used by canonical signature tests elsewhere)
void canonicalJson;

describe('Phase 6 — streaming body cap without Content-Length (no unbounded isolate buffering)', () => {
  it('rejects an oversized chunked /v1/submit body with 413 E-1106 and cancels the stream', async () => {
    const { env } = await makeWorker();
    let pulled = 0;
    const chunk = new Uint8Array(8192).fill(0x41);
    const stream = new ReadableStream<Uint8Array>({
      pull(controller) {
        pulled += chunk.length;
        if (pulled > 10 * 1024 * 1024) controller.close();
        else controller.enqueue(chunk);
      },
    });
    const req = new Request(`${ORIGIN}/v1/submit`, {
      method: 'POST',
      body: stream,
      duplex: 'half',
      headers: { 'content-type': 'application/lec-action-bundle' },
    } as unknown as RequestInit);
    expect(req.headers.get('content-length')).toBeNull();
    const res = await handleRequest(req, env);
    expect(res.status).toBe(413);
    const body = (await res.json()) as { error: { lec_code: string; message: string } };
    expect(body.error.lec_code).toBe('E-1106');
    expect(body.error.message).toContain('PAYLOAD_TOO_LARGE');
    // The reader stopped at the cap instead of buffering the whole 10 MB stream.
    expect(pulled).toBeLessThanOrEqual(MAX_TX_BODY_BYTES + 8192 * 3);
    expect(pulled).toBeLessThan(1_000_000);
  });

  it('rejects an oversized chunked /v1/block body with 413 E-1106', async () => {
    const { env } = await makeWorker();
    let pulled = 0;
    const chunk = new Uint8Array(16_384).fill(0x42);
    const stream = new ReadableStream<Uint8Array>({
      pull(controller) {
        pulled += chunk.length;
        if (pulled > 4 * 1024 * 1024) controller.close();
        else controller.enqueue(chunk);
      },
    });
    const req = new Request(`${ORIGIN}/v1/block`, {
      method: 'POST',
      body: stream,
      duplex: 'half',
    } as unknown as RequestInit);
    const res = await handleRequest(req, env);
    expect(res.status).toBe(413);
    const body = (await res.json()) as { error: { lec_code: string; message: string } };
    expect(body.error.lec_code).toBe('E-1106');
    expect(body.error.message).toContain('PAYLOAD_TOO_LARGE');
    expect(pulled).toBeLessThanOrEqual(MAX_BLOCK_BYTES + 16_384 * 3);
    expect(pulled).toBeLessThan(1_000_000);
  });

  it('still accepts a normal small body through the streaming path', async () => {
    const { env } = await makeWorker();
    const bundle = buildBundle(2, { seed: 99, circuitVersion: 3 });
    const res = await handleRequest(post('/v1/submit', bundle), env);
    expect(res.status).toBe(202);
  });
});


describe('Phase 7 Wave 3 — cold-isolate adaptive lease ladder (live 2026-12-31 QUOTA_SHED regression)', () => {
  function coldEnv(namespace: InProcessDoNamespace, meta: { genesis_hash: string; pvk_sha256: string }): WorkerEnv {
    return {
      CHAIN_DO: namespace,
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
    };
  }

  it('57 cold isolates × 1 request then vanish: req_reserved=1,824 (2.8% of the 65,000 cap), ledger_writes=114, state ok', async () => {
    resetAllIsolateState();
    const tdo = await makeTestDo({}, NOW);
    const namespace = new InProcessDoNamespace(tdo.doObj);
    const meta = tdo.doObj.readMeta();
    for (let i = 0; i < 57; i++) {
      // Fresh module memory per request = a brand-new cold isolate (fresh client).
      resetAllIsolateState();
      const res = await handleRequest(get('/v1/tip'), coldEnv(namespace, meta));
      expect(res.status, `cold isolate ${i}`).toBe(200);
      await res.arrayBuffer();
    }
    const ledger = tdo.doObj.getLedger(NOW);
    expect(ledger.req_reserved).toBe(57 * BOOTSTRAP_QUANTA.requests); // 57 × 32 = 1,824
    expect(ledger.req_reserved).toBe(1_824);
    expect(ledger.req_reserved / 65_000).toBeLessThan(0.03); // 2.8% of the 65,000 lease cap
    expect(ledger.read_reserved).toBe(57 * BOOTSTRAP_QUANTA.rows_read); // 14,592
    expect(ledger.solo_req_reserved).toBe(0);
    expect(ledger.ledger_writes).toBe(114); // 57 × (requests + rows_read) grants
    expect(ledger.state).toBe('ok'); // not warn (65%), not limit (85%)
    // The 65,000/day lease ceiling is still virtually untouched.
    const g = tdo.doObj.grantLease('requests', 2_500, NOW);
    expect(g.granted).toBe(true);
    expect(tdo.doObj.getLedger(NOW).req_reserved).toBeLessThan(0.1 * 100_000);
  });

  it('60 cold isolates calling /v1/work once each: solo_req_reserved=480 (≪ 6,500) and state stays ok', async () => {
    resetAllIsolateState();
    const tdo = await makeTestDo({}, NOW);
    const namespace = new InProcessDoNamespace(tdo.doObj);
    const meta = tdo.doObj.readMeta();
    for (let i = 0; i < 60; i++) {
      resetAllIsolateState();
      const req = new Request(`${ORIGIN}/v1/work`, {
        method: 'GET',
        headers: { 'X-LEC-Miner-Id': `0123456789abcdef${String(i).padStart(2, '0')}` },
      });
      const res = await handleRequest(req, coldEnv(namespace, meta));
      expect(res.status, `cold work isolate ${i}`).toBe(200);
      await res.arrayBuffer();
    }
    const ledger = tdo.doObj.getLedger(NOW);
    expect(ledger.solo_req_reserved).toBe(60 * BOOTSTRAP_QUANTA.solo_requests); // 480
    expect(ledger.solo_req_reserved).toBeLessThan(0.1 * 6_500);
    expect(ledger.req_reserved).toBe(60 * BOOTSTRAP_QUANTA.requests); // 1,920
    expect(ledger.read_reserved).toBe(60 * BOOTSTRAP_QUANTA.rows_read); // 15,360
    expect(ledger.ledger_writes).toBe(180); // 60 × 3 grants
    expect(ledger.state).toBe('ok');
  });

  it('500 cold isolates × 1 request stress: req_reserved=16,000 (24.6% of the 65,000 cap), ledger_writes=1,000 ≤ 11,520 and total rows-written ≤ 77%', async () => {
    resetAllIsolateState();
    const tdo = await makeTestDo({}, NOW);
    const namespace = new InProcessDoNamespace(tdo.doObj);
    const meta = tdo.doObj.readMeta();
    for (let i = 0; i < 500; i++) {
      resetAllIsolateState();
      const res = await handleRequest(get('/v1/tip'), coldEnv(namespace, meta));
      expect(res.status, `cold isolate ${i}`).toBe(200);
      await res.arrayBuffer();
    }
    const ledger = tdo.doObj.getLedger(NOW);
    expect(ledger.req_reserved).toBe(500 * BOOTSTRAP_QUANTA.requests); // 16,000
    expect(ledger.req_reserved).toBe(16_000);
    expect(Math.round((ledger.req_reserved / 65_000) * 1000) / 10).toBe(24.6); // 24.6% of the lease cap
    expect(ledger.req_reserved).toBeLessThan(0.65 * 100_000); // far below the 65% warn mark
    expect(ledger.read_reserved).toBe(500 * BOOTSTRAP_QUANTA.rows_read); // 128,000
    expect(ledger.solo_req_reserved).toBe(0);
    expect(ledger.ledger_writes).toBe(1_000); // 500 × 2 grants
    expect(ledger.ledger_writes).toBeLessThanOrEqual(11_520);
    // DO SQLite Free invariant: write_reserved + alarm_write_used + ledger_writes ≤ 77,000 (77%).
    const totalWritten = ledger.write_reserved + ledger.alarm_write_used + ledger.ledger_writes;
    expect(totalWritten).toBeLessThanOrEqual(77_000);
    expect(totalWritten).toBeLessThanOrEqual(0.77 * 100_000);
    expect(ledger.state).toBe('ok');
    // Every cold isolate is served; the quota breaker never trips.
    expect(tdo.doObj.grantLease('requests', 2_500, NOW).granted).toBe(true);
  });
});

describe('Phase 7 Wave 3 — per-isolate caching survives workerd per-request env proxies (Jack #633 / Suçuk #631)', () => {
  it('two sequential requests with DIFFERENT env object instances share the SAME cached lease (no new grants)', async () => {
    const { env, doObj, namespace } = await makeWorker();
    const envA = { ...env };
    const envB = { ...env };
    expect(envA).not.toBe(envB);
    const r1 = await handleRequest(get('/v1/tip'), envA);
    expect(r1.status).toBe(200);
    await r1.arrayBuffer();
    const grantsAfterFirst = namespace.countPathPrefix('/internal/quota/grant');
    expect(grantsAfterFirst).toBe(2); // requests + rows_read bootstrap leases
    const ledgerAfterFirst = doObj.getLedger(NOW);
    expect(ledgerAfterFirst.active_leases).toBe(2);
    expect(ledgerAfterFirst.req_reserved).toBe(BOOTSTRAP_QUANTA.requests);

    // A brand-new env PROXY object (what workerd really passes per request): cache HIT.
    const r2 = await handleRequest(get('/v1/tip'), envB);
    expect(r2.status).toBe(200);
    await r2.arrayBuffer();
    expect(namespace.countPathPrefix('/internal/quota/grant')).toBe(grantsAfterFirst); // zero new leases
    const ledgerAfterSecond = doObj.getLedger(NOW);
    expect(ledgerAfterSecond.active_leases).toBe(2); // NOT 4
    expect(ledgerAfterSecond.req_reserved).toBe(BOOTSTRAP_QUANTA.requests); // granted once
  });

  it('20 × GET /random-404 and 20 × GET /health create ZERO new leases and reserve zero quota', async () => {
    const { env, doObj, namespace } = await makeWorker();
    const grantsBefore = namespace.countPathPrefix('/internal/quota/grant');
    for (let i = 0; i < 20; i++) {
      const h = await handleRequest(get('/health'), { ...env });
      expect(h.status).toBe(200);
      await h.arrayBuffer();
      const nf = await handleRequest(get(`/random-404-${i}`), { ...env });
      expect(nf.status).toBe(404);
      expect(((await nf.json()) as { error: { lec_code: string } }).error.lec_code).toBe('E-0404');
    }
    expect(namespace.countPathPrefix('/internal/quota/grant')).toBe(grantsBefore);
    const ledger = doObj.getLedger(NOW);
    expect(ledger.active_leases).toBe(0);
    expect(ledger.req_reserved).toBe(0);
    expect(ledger.read_reserved).toBe(0);
    expect(ledger.ledger_writes).toBe(0);
  });
});

describe('Phase 7 Wave 3 — breaker-open diagnostics & Retry-After bounds (Bob #627)', () => {
  it('requests ceiling exhausted ⇒ /health and /v1/status stay 200 (degraded, quota_state=limit) while /v1/tip stays 503 — zero DO data RPCs', async () => {
    const { env, doObj, namespace } = await makeWorker();
    // Exhaust the 65% requests lease ceiling exactly like the live incident (26 × 2,500).
    for (let i = 0; i < 26; i++) expect(doObj.grantLease('requests', 2_500, NOW).granted).toBe(true);
    resetQuotaClient(env);

    const tip = await handleRequest(get('/v1/tip'), { ...env });
    expect(tip.status).toBe(503);
    expect(tip.headers.get('x-lec-load')).toBe('limit');
    expect(((await tip.json()) as { error: { lec_code: string } }).error.lec_code).toBe('E-1102');

    const doCallsAfterBreaker = namespace.calls.length;
    const health = await handleRequest(get('/health'), { ...env });
    expect(health.status).toBe(200);
    assertCommonHeaders(health, 'abc12345', true);
    const hb = (await health.json()) as Record<string, unknown>;
    expect(hb).toMatchObject({ ok: true, quota_state: 'warn' });

    const status = await handleRequest(get('/v1/status'), { ...env });
    expect(status.status).toBe(200);
    assertCommonHeaders(status, 'abc12345', true);
    const sb = (await status.json()) as Record<string, unknown>;
    expect(sb).toMatchObject({ ok: true, degraded: true, quota_state: 'limit', load: 'limit', height: null });
    expect((sb.quota as { state: string }).state).toBe('warn');
    expect((sb.quota as { req_reserved: number }).req_reserved).toBe(65_000);

    // /v1/status never touched the DO data path (only /health's own /internal/status read did).
    const statusRcalls = namespace.calls.slice(doCallsAfterBreaker);
    expect(statusRcalls.some((p) => p.startsWith('/internal/quota/grant'))).toBe(false);
  });

  it('Retry-After stays bounded: seconds-to-midnight + anti-stampede jitter 0..900 (Suçuk #631 keeps the jitter)', async () => {
    const tdo = await makeTestDo({}, NOW);
    const namespace = new InProcessDoNamespace(tdo.doObj);
    const meta = tdo.doObj.readMeta();
    for (let i = 0; i < 26; i++) tdo.doObj.grantLease('requests', 2_500, NOW);
    resetAllIsolateState();
    const makeEnv = (): WorkerEnv => ({
      CHAIN_DO: namespace,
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
    });
    const a = await handleRequest(get('/v1/tip'), makeEnv());
    expect(a.status).toBe(503);
    const secsToMidnight = (Math.floor(NOW / 86400) + 1) * 86400 - NOW;
    const ra = Number(a.headers.get('retry-after'));
    expect(ra).toBeGreaterThanOrEqual(secsToMidnight);
    expect(ra).toBeLessThanOrEqual(secsToMidnight + 900);
    // A follow-up /v1/status sees the same open breaker and answers degraded 200 with X-LEC-Load: limit.
    const b = await handleRequest(get('/v1/status'), makeEnv());
    expect(b.status).toBe(200);
    expect(b.headers.get('x-lec-load')).toBe('limit');
  });
});
