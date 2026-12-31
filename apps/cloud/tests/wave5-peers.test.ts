import { beforeEach, describe, expect, it } from 'vitest';
import { handleRequest, resetAllIsolateState, type WorkerEnv } from '../src/worker';
import { makeTestDo, InProcessDoNamespace, InMemoryEdgeCache } from './helpers/node-sql';
import {
  buildSelfCard,
  deriveEd25519PublicKey,
  parseNodeSigningKey,
  resetSigningKeyCache,
} from '../src/peer-card-signer';
import { validatePeerCardWithSignature } from '../src/peer-card';
import {
  inspectPeerCardsHealth,
  minerRegistryStatus,
  pinsFromEnv,
  resetMinerRegistryState,
  resolvePeerCards,
  selectCardsForStatus,
} from '../src/cloud-miner';
import { buildMinerStatus, handleMinerFetch, handleMinerScheduled } from '../src/miner-entry';
import { rankCandidates } from '../src/peer-selector';
import {
  jsonRes,
  okWorkHeaders,
  signCard,
  workBody,
} from './helpers/peer-cards';

const NOW = 1_800_000_000;
const ORIGIN = 'https://lec.example.org';
const EDGE_SEED_HEX = '11'.repeat(32);

interface EdgeFixture {
  env: WorkerEnv;
  namespace: InProcessDoNamespace;
  doObj: Awaited<ReturnType<typeof makeTestDo>>['doObj'];
  sql: Awaited<ReturnType<typeof makeTestDo>>['sql'];
  meta: ReturnType<Awaited<ReturnType<typeof makeTestDo>>['doObj']['readMeta']>;
  logs: string[];
  clock: { now: number };
}

async function makeEdge(overrides: Partial<WorkerEnv> = {}): Promise<EdgeFixture> {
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
    CHAIN_ID: meta.chain_id,
    NETWORK_ID: String(meta.network_id),
    CIRCUIT_VERSION: String(meta.circuit_version),
    PVK_SHA256: meta.pvk_sha256,
    NODE_ID: 'edge1234',
    LEC_STORAGE: 'do',
    EDGE_CACHE: cache,
    LOGGER: { log: (line) => logs.push(line) },
    NOW: () => clock.now,
    NODE_SIGNING_KEY: EDGE_SEED_HEX,
    ...overrides,
  };
  return { env, namespace, doObj: tdo.doObj, sql: tdo.sql, meta, logs, clock };
}

function get(path: string, headers: Record<string, string> = {}): Request {
  return new Request(`${ORIGIN}${path}`, { method: 'GET', headers });
}

beforeEach(() => {
  resetAllIsolateState();
  resetMinerRegistryState();
  resetSigningKeyCache();
});

describe('Wave 5 — lec-edge GET /v1/peers self-signed PeerCard registry', () => {
  it('auto-signs a fresh, valid Ed25519 PeerCard from live DO state + NODE_SIGNING_KEY', async () => {
    const { env, meta } = await makeEdge();
    const res = await handleRequest(get('/v1/peers'), env);
    expect(res.status).toBe(200);
    expect(res.headers.get('cache-control')).toBe('public, max-age=600');
    expect(res.headers.get('x-robots-tag')).toBe('noindex, nofollow');
    const body = (await res.json()) as { cards: Array<Record<string, unknown>>; self_signed: boolean; node_id: string };
    expect(body.self_signed).toBe(true);
    expect(body.cards).toHaveLength(1);
    const nodeId = await deriveEd25519PublicKey(EDGE_SEED_HEX);
    expect(body.node_id).toBe(nodeId);
    const card = body.cards[0]!;
    const verified = await validatePeerCardWithSignature(card, {
      now: NOW,
      genesisHash: meta.genesis_hash,
      chainId: meta.chain_id,
      expectedNetworkId: meta.network_id,
    });
    expect(verified.node_id).toBe(nodeId);
    expect(verified.url).toBe(ORIGIN);
    expect(verified.height).toBe(meta.tip_height);
    expect(verified.finalized_height).toBe(meta.finalized_height);
    expect(verified.head_root).toBe(meta.tip_hash);
    expect(verified.checkpoint_hash).toBe(meta.finalized_hash);
    expect(verified.pvk_sha256).toBe(meta.pvk_sha256);
    expect(verified.ts).toBe(NOW);
    expect(verified.valid_until).toBe(NOW + 3600);
    expect(verified.operator_id).toBe(`ed25519:${nodeId}`);
    expect(verified.storage_backend).toBe('do');
    expect(verified.capabilities).toEqual(['edge', 'data']);
    expect(verified.solo_admission).toEqual({ enabled: true, req_per_day: 6500, max_clients: 4, min_interval_s: 60 });
  });

  it('caches the signed registry in module memory for 10 min: 20 requests ⇒ 1 DO RPC, then re-signs after TTL', async () => {
    const { env, namespace, clock } = await makeEdge();
    const etags = new Set<string>();
    let firstBody = '';
    for (let i = 0; i < 20; i++) {
      const res = await handleRequest(get('/v1/peers'), env);
      expect(res.status).toBe(200);
      etags.add(res.headers.get('etag') ?? '');
      const text = await res.text();
      if (i === 0) firstBody = text;
      else expect(text).toBe(firstBody);
    }
    expect(etags.size).toBe(1);
    expect(namespace.countPathPrefix('/internal/peers')).toBe(1);
    // Conditional GET on the cached payload returns 304 with the same ETag.
    const etag = [...etags][0]!;
    const cond = await handleRequest(get('/v1/peers', { 'if-none-match': etag }), env);
    expect(cond.status).toBe(304);
    expect(namespace.countPathPrefix('/internal/peers')).toBe(1);

    // Advance past the 600 s cache TTL ⇒ exactly one fresh signature with a new ts.
    clock.now = NOW + 601;
    const refreshed = await handleRequest(get('/v1/peers'), env);
    expect(refreshed.status).toBe(200);
    const body = (await refreshed.json()) as { cards: Array<{ ts: number; valid_until: number; sig: string }> };
    expect(body.cards[0]!.ts).toBe(NOW + 601);
    expect(body.cards[0]!.valid_until).toBe(NOW + 601 + 3600);
    expect(body.cards[0]!.sig).not.toBe((JSON.parse(firstBody) as { cards: Array<{ sig: string }> }).cards[0]!.sig);
    expect(namespace.countPathPrefix('/internal/peers')).toBe(2);
  });

  it('fails closed without NODE_SIGNING_KEY: cards: [] and never fabricates an unsigned card', async () => {
    const { env } = await makeEdge({ NODE_SIGNING_KEY: undefined });
    const res = await handleRequest(get('/v1/peers'), env);
    expect(res.status).toBe(200);
    expect(await res.json()).toEqual({ cards: [], self_signed: false, node_id: null });
  });

  it('invalid NODE_SIGNING_KEY ⇒ clean fail-closed response, secret never logged', async () => {
    const badKey = 'definitely-not-a-valid-signing-key-value';
    const { env, logs } = await makeEdge({ NODE_SIGNING_KEY: badKey });
    const res = await handleRequest(get('/v1/peers'), env);
    expect(res.status).toBe(200);
    expect(await res.json()).toEqual({ cards: [], self_signed: false, node_id: null });
    expect(logs.some((l) => l.includes('peers_self_sign_failed'))).toBe(true);
    expect(logs.join('\n')).not.toContain(badKey);
  });

  it('merges the self card with validated stored cards, replacing any stale self entry (no duplicates)', async () => {
    const { env, doObj, meta } = await makeEdge();
    const nodeId = await deriveEd25519PublicKey(EDGE_SEED_HEX);
    const other = await signCard({
      now: NOW,
      overrides: {
        genesis_hash: meta.genesis_hash,
        chain_id: meta.chain_id,
        network_id: meta.network_id,
        pvk_sha256: meta.pvk_sha256,
      },
    });
    const oldSelf = await buildSelfCard(
      {
        url: 'https://old.example.org',
        genesis_hash: meta.genesis_hash,
        chain_id: meta.chain_id,
        network_id: meta.network_id,
        operator_id: `ed25519:${nodeId}`,
        storage_backend: 'do',
        capabilities: ['edge'],
        height: 0,
        finalized_height: 0,
        head_root: meta.tip_hash,
        checkpoint_hash: meta.finalized_hash,
        pvk_sha256: meta.pvk_sha256,
        nowSec: NOW - 30,
        ttlSeconds: 3600,
      },
      EDGE_SEED_HEX,
    );
    await doObj.storePeerCard(oldSelf, NOW);
    await doObj.storePeerCard(other, NOW);
    const res = await handleRequest(get('/v1/peers'), env);
    const body = (await res.json()) as { cards: Array<{ node_id: string; ts: number; url: string }> };
    expect(body.cards).toHaveLength(2);
    expect(body.cards[0]!.node_id).toBe(nodeId);
    expect(body.cards[0]!.url).toBe(ORIGIN);
    expect(body.cards[0]!.ts).toBe(NOW);
    expect(body.cards[1]!.node_id).toBe(other.node_id);
  });

  it('DO unavailable ⇒ 503 fail-closed, no fabricated height-0 card', async () => {
    const { env } = await makeEdge();
    const down: WorkerEnv = {
      ...env,
      CHAIN_DO: {
        idFromName: () => 'x',
        get: () => ({
          fetch: async () =>
            new Response(JSON.stringify({ error: { lec_code: 'E-1102', message: 'DO unavailable' } }), {
              status: 500,
              headers: { 'content-type': 'application/json' },
            }),
        }),
      },
    };
    const res = await handleRequest(get('/v1/peers'), down);
    expect(res.status).toBe(503);
    const body = (await res.json()) as { ok: boolean; cards?: unknown };
    expect(body.ok).toBe(false);
    expect(body.cards).toBeUndefined();
  });

  it('parseNodeSigningKey accepts hex, base64 seed, PKCS#8 base64 and PEM; rejects garbage', () => {
    const seed = new Uint8Array(32).fill(0x2a);
    const hex = Array.from(seed, (b) => b.toString(16).padStart(2, '0')).join('');
    const b64 = btoa(String.fromCharCode(...seed));
    const prefix = new Uint8Array([
      0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
    ]);
    const pkcs8 = new Uint8Array(prefix.length + seed.length);
    pkcs8.set(prefix, 0);
    pkcs8.set(seed, prefix.length);
    const pkcs8B64 = btoa(String.fromCharCode(...pkcs8));
    for (const raw of [hex, b64, pkcs8B64, `-----BEGIN PRIVATE KEY-----\n${pkcs8B64}\n-----END PRIVATE KEY-----`]) {
      expect(Array.from(parseNodeSigningKey(raw))).toEqual(Array.from(seed));
    }
    expect(() => parseNodeSigningKey('short')).toThrow();
    expect(() => parseNodeSigningKey(btoa('too-short'))).toThrow();
  });

  it('end-to-end: lec-edge /v1/peers ⇒ lec-cloud-miner auto-fetches, verifies and mines without PEERS_JSON', async () => {
    const edge = await makeEdge();
    let now = NOW;
    const calls: string[] = [];
    const minerEnv = {
      EXPECTED_GENESIS_HASH: edge.meta.genesis_hash,
      EXPECTED_PVK_SHA256: edge.meta.pvk_sha256,
      CHAIN_ID: edge.meta.chain_id,
      NETWORK_ID: String(edge.meta.network_id),
      CIRCUIT_VERSION: String(edge.meta.circuit_version),
      MINER_PAYOUT_ADDRESS: 'zu-miner',
      MINER_SECRET_SEED: '42'.repeat(32),
      PEERS_JSON: '[]',
      PEERS_REGISTRY_URL: `${ORIGIN}/v1/peers`,
      NOW: () => now,
      NOW_MS: () => now * 1000,
      LOGGER: { log: () => undefined },
      FETCH: async (url: string, init?: RequestInit): Promise<Response> => {
        calls.push(url);
        if (url === `${ORIGIN}/v1/peers`) return handleRequest(new Request(url, init), edge.env);
        if (url === `${ORIGIN}/v1/work`) {
          return jsonRes(
            workBody(now, {
              chain_id: edge.meta.chain_id,
              network_id: edge.meta.network_id,
              genesis_hash: edge.meta.genesis_hash,
              pvk_sha256: edge.meta.pvk_sha256,
              circuit_version: edge.meta.circuit_version,
              height: edge.meta.tip_height,
              next_height: edge.meta.tip_height + 1,
              hash: edge.meta.tip_hash,
              timestamp: Math.max(0, now - 5),
              expected_target: String(1n << 52n),
              tip_target: String(1n << 52n),
            }),
            { headers: okWorkHeaders() },
          );
        }
        throw new Error(`unexpected fetch ${url}`);
      },
    };
    const summary = await handleMinerScheduled(minerEnv as never);
    expect(summary).toMatchObject({ mode: 'cron-only', outcome: 'not_found', hashes: 96, probes: 1, nodesTried: 1 });
    expect(calls.filter((u) => u.endsWith('/v1/peers'))).toHaveLength(1);
    expect(calls.filter((u) => u.endsWith('/v1/work'))).toHaveLength(1);

    const status = buildMinerStatus(minerEnv as never) as Record<string, unknown>;
    expect(status).toMatchObject({
      peers_registry_configured: true,
      registry_url_valid: true,
      registry_ok: true,
      registry_last_refresh_at: NOW,
      registry_cached_cards: 1,
      card_source: 'registry',
      valid_peer_cards: 1,
      expired_peer_cards: 0,
      next_expiry_ts: NOW + 3600,
      cards_expired: false,
    });

    // Next tick 60 s later: cache still fresh ⇒ no second /v1/peers fetch.
    now = NOW + 60;
    edge.clock.now = now;
    await handleMinerScheduled(minerEnv as never);
    expect(calls.filter((u) => u.endsWith('/v1/peers'))).toHaveLength(1);

    // After 5 min the miner refreshes, but the edge self-card cache (10 min) still serves
    // the same signed card; after 10 min both refresh with a fresh ts.
    now = NOW + 301;
    edge.clock.now = now;
    await handleMinerScheduled(minerEnv as never);
    expect(calls.filter((u) => u.endsWith('/v1/peers'))).toHaveLength(2);
    now = NOW + 601;
    edge.clock.now = now;
    await handleMinerScheduled(minerEnv as never);
    expect(calls.filter((u) => u.endsWith('/v1/peers'))).toHaveLength(3);
    const card = (await resolvePeerCards(minerEnv as never, { nowSec: now }))[0] as { ts: number };
    expect(card.ts).toBe(NOW + 601);
  });
});

describe('Wave 5 — lec-cloud-miner registry validation, anti-rollback & status health', () => {
  const baseMinerEnv = () => ({
    EXPECTED_GENESIS_HASH: '997ac206c5c151922e4346b7c9fa77787a9c9d9ef393688d62cccc7503ba0c64',
    EXPECTED_PVK_SHA256: '225f9bca647d531e8f7da436dcaeea4e4c58ae6edc4b1f9b8ecb243c826594b6',
    CHAIN_ID: 'lec-cloud-1',
    NETWORK_ID: '1',
    CIRCUIT_VERSION: '3',
    PEERS_JSON: '[]',
  });
  const meta = {
    genesis_hash: '997ac206c5c151922e4346b7c9fa77787a9c9d9ef393688d62cccc7503ba0c64',
    chain_id: 'lec-cloud-1',
    network_id: 1,
    pvk_sha256: '225f9bca647d531e8f7da436dcaeea4e4c58ae6edc4b1f9b8ecb243c826594b6',
  };
  const cardAt = (now: number, overrides: Record<string, unknown> = {}) =>
    signCard({ now, overrides: { ...meta, ...overrides } });

  it('validates registry cards against pins, pvk and solo opt-in before caching; bad cards fall back to PEERS_JSON', async () => {
    resetMinerRegistryState();
    const env = baseMinerEnv();
    const pins = pinsFromEnv(env);
    const good = await cardAt(NOW);
    const wrongChain = await cardAt(NOW, { chain_id: 'other-chain' });
    const wrongPvk = await cardAt(NOW, { pvk_sha256: 'ff'.repeat(32) });
    const noSolo = await cardAt(NOW, { solo_admission: { enabled: false, req_per_day: 0, max_clients: 1, min_interval_s: 60 } });
    let calls = 0;
    const fetchImpl = async (): Promise<Response> => {
      calls += 1;
      return jsonRes({ cards: [wrongChain, wrongPvk, noSolo] });
    };
    const envWithFallback = { ...env, PEERS_REGISTRY_URL: 'https://registry.example.org/v1/peers', PEERS_JSON: JSON.stringify([good]) };
    const out = await resolvePeerCards(envWithFallback, { nowSec: NOW, pins, fetchImpl });
    expect(calls).toBe(1);
    expect(out).toEqual([good]);
    const reg = minerRegistryStatus(envWithFallback, NOW, pins);
    expect(reg.ok).toBe(false);
    expect(reg.last_error).toMatch(/no usable cards/i);
    expect(reg.last_refresh_at).toBeNull();
  });

  it('monotonic anti-rollback rejects a replayed older-ts card and keeps the current valid card', async () => {
    resetMinerRegistryState();
    const env = { ...baseMinerEnv(), PEERS_REGISTRY_URL: 'https://registry.example.org/v1/peers' };
    const pins = pinsFromEnv(env);
    const fresh = await cardAt(NOW, { ts: NOW - 10, valid_until: NOW + 3500 });
    const replayed = await cardAt(NOW, { node_id: fresh.node_id, ts: NOW - 120, valid_until: NOW - 120 + 3600 });
    let step = 0;
    let now = NOW;
    const fetchImpl = async (): Promise<Response> => {
      step += 1;
      return jsonRes({ cards: [step === 1 ? fresh : replayed] });
    };
    expect(await resolvePeerCards(env, { nowSec: now, pins, fetchImpl })).toEqual([fresh]);
    // 5 min later refresh returns the older-ts replay ⇒ rejected, still serving fresh.
    now = NOW + 301;
    const out = await resolvePeerCards(env, { nowSec: now, pins, fetchImpl });
    expect(out).toEqual([fresh]);
    const reg = minerRegistryStatus(env, now, pins);
    expect(reg.ok).toBe(false);
    expect(reg.last_error).toMatch(/anti-rollback/i);
    expect(reg.rollback_rejected).toBe(1);
    expect(reg.last_refresh_at).toBe(NOW);
  });

  it('transient registry failure keeps still-valid cached cards and retries on the next tick', async () => {
    resetMinerRegistryState();
    const env = { ...baseMinerEnv(), PEERS_REGISTRY_URL: 'https://registry.example.org/v1/peers' };
    const pins = pinsFromEnv(env);
    const card = await cardAt(NOW, { ts: NOW - 10, valid_until: NOW + 3500 });
    let calls = 0;
    let fail = false;
    const fetchImpl = async (): Promise<Response> => {
      calls += 1;
      if (fail) throw new Error('network down');
      return jsonRes({ cards: [card] });
    };
    expect(await resolvePeerCards(env, { nowSec: NOW, pins, fetchImpl })).toEqual([card]);
    fail = true;
    expect(await resolvePeerCards(env, { nowSec: NOW + 301, pins, fetchImpl })).toEqual([card]);
    expect(calls).toBe(2);
    // 60 s backoff ⇒ next tick retries; still cached.
    expect(await resolvePeerCards(env, { nowSec: NOW + 361, pins, fetchImpl })).toEqual([card]);
    expect(calls).toBe(3);
    const reg = minerRegistryStatus(env, NOW + 361, pins);
    expect(reg.ok).toBe(false);
    expect(reg.last_error).toContain('network down');
    expect(reg.cached_cards).toBe(1);
  });

  it('auto-refreshes past expiry: expired cached card is replaced by the new registry card', async () => {
    resetMinerRegistryState();
    const env = { ...baseMinerEnv(), PEERS_REGISTRY_URL: 'https://registry.example.org/v1/peers' };
    const pins = pinsFromEnv(env);
    const card1 = await cardAt(NOW, { ts: NOW - 10, valid_until: NOW + 300 });
    const card2 = await cardAt(NOW + 301, { ts: NOW + 291, valid_until: NOW + 291 + 3600 });
    let step = 0;
    const fetchImpl = async (): Promise<Response> => {
      step += 1;
      return jsonRes({ cards: [step === 1 ? card1 : card2] });
    };
    expect(await resolvePeerCards(env, { nowSec: NOW, pins, fetchImpl })).toEqual([card1]);
    // At NOW+301 the cached card is expired ⇒ the registry is fetched again and card2 replaces it.
    const out = await resolvePeerCards(env, { nowSec: NOW + 301, pins, fetchImpl });
    expect(out).toEqual([card2]);
    expect(step).toBe(2);
  });

  it('PINNED_PUBKEYS: when configured, only pinned node_ids are accepted (loader + selector)', async () => {
    resetMinerRegistryState();
    const allowed = await cardAt(NOW);
    const other = await cardAt(NOW);
    const env = {
      ...baseMinerEnv(),
      PEERS_REGISTRY_URL: 'https://registry.example.org/v1/peers',
      PINNED_PUBKEYS: allowed.node_id,
    };
    const pins = pinsFromEnv(env);
    expect(pins.pinnedPubkeys).toEqual([allowed.node_id]);
    const fetchImpl = async (): Promise<Response> => jsonRes({ cards: [allowed, other] });
    expect(await resolvePeerCards(env, { nowSec: NOW, pins, fetchImpl })).toEqual([allowed]);
    const { rejected } = await rankCandidates([other], { ...pins, chainId: 'lec-cloud-1' }, 'miner1', NOW);
    expect(rejected[0]!.reason).toBe('pubkey_not_pinned');
    // Malformed PINNED_PUBKEYS fails closed at pin parsing.
    expect(() => pinsFromEnv({ ...baseMinerEnv(), PINNED_PUBKEYS: 'not-hex' })).toThrow(/PINNED_PUBKEYS/);
  });

  it('/status shows valid/expired/next-expiry + registry refresh fields (never blind to expiry)', () => {
    resetMinerRegistryState();
    const env = baseMinerEnv();
    const pins = pinsFromEnv(env);
    const liveCard = { ...({} as Record<string, unknown>) };
    void liveCard;
    const valid = {
      node_id: 'aa'.repeat(32),
      url: 'https://n.example.org',
      genesis_hash: meta.genesis_hash,
      chain_id: meta.chain_id,
      network_id: 1,
      operator_id: 'op.example.org',
      storage_backend: 'do',
      capabilities: ['edge'],
      height: 1,
      finalized_height: 0,
      head_root: '11'.repeat(32),
      checkpoint_hash: '22'.repeat(32),
      pvk_sha256: meta.pvk_sha256,
      solo_admission: { enabled: true, req_per_day: 6500, max_clients: 4, min_interval_s: 60 },
      ts: NOW - 10,
      valid_until: NOW + 500,
      sig: '00'.repeat(64),
    };
    const expired = { ...valid, node_id: 'bb'.repeat(32), ts: NOW - 1000, valid_until: NOW - 1 };
    const envFallback = { ...env, PEERS_JSON: JSON.stringify([valid, expired]), NOW: () => NOW };
    const status = buildMinerStatus(envFallback) as Record<string, unknown>;
    expect(status).toMatchObject({
      peers_registry_configured: false,
      card_source: 'peers_json',
      valid_peer_cards: 1,
      expired_peer_cards: 1,
      valid_cards: 1,
      expired_cards: 1,
      next_expiry_ts: NOW + 500,
      nearest_card_valid_until: NOW + 500,
      card_valid_until: NOW + 500,
      cards_expired: false,
    });
    const allExpired = buildMinerStatus({ ...env, PEERS_JSON: JSON.stringify([expired]), NOW: () => NOW }) as Record<string, unknown>;
    expect(allExpired).toMatchObject({
      valid_peer_cards: 0,
      expired_peer_cards: 1,
      next_expiry_ts: null,
      cards_expired: true,
      card_source: 'peers_json',
    });
    const health = inspectPeerCardsHealth([valid, expired], NOW, pins);
    expect(health.valid_cards).toBe(1);
    const healthNoPins = inspectPeerCardsHealth([valid, expired], NOW, null);
    expect(healthNoPins.valid_cards).toBe(1);
    const selected = selectCardsForStatus(envFallback, NOW, pins);
    expect(selected.source).toBe('peers_json');
  });

  it('GET /status?refresh=1 refreshes the registry on a cold isolate and reports fresh card health', async () => {
    resetMinerRegistryState();
    const env = {
      ...baseMinerEnv(),
      PEERS_REGISTRY_URL: 'https://registry.example.org/v1/peers',
      NOW: () => NOW,
    } as Record<string, unknown> & { FETCH?: (url: string, init?: RequestInit) => Promise<Response> };
    const valid = await cardAt(NOW, { ts: NOW - 10, valid_until: NOW + 900 });
    env.FETCH = async () => jsonRes({ cards: [valid] });
    // Cold status without refresh: honest nulls, no invented card.
    const cold = (await (
      await handleMinerFetch(new Request('https://miner.example.org/status'), env as never)
    ).json()) as Record<string, unknown>;
    expect(cold.registry_ok).toBeNull();
    expect(cold.valid_peer_cards).toBe(0);
    expect(cold.card_source).toBe('none');
    // With ?refresh=1 the registry is fetched once and the health reflects it.
    const warm = (await (
      await handleMinerFetch(new Request('https://miner.example.org/status?refresh=1'), env as never)
    ).json()) as Record<string, unknown>;
    expect(warm).toMatchObject({
      registry_ok: true,
      registry_last_refresh_at: NOW,
      registry_cached_cards: 1,
      card_source: 'registry',
      valid_peer_cards: 1,
      expired_peer_cards: 0,
      next_expiry_ts: NOW + 900,
      cards_expired: false,
    });
  });
});

describe('Wave 5 — lec-edge GET /v1/subtrees (wallet Subtree Grafting page)', () => {
  it('empty tree (tree_size 0) ⇒ 200 with an honest empty entries list (wallet Sync now no longer 404s)', async () => {
    const { env } = await makeEdge();
    const compact = await handleRequest(get('/v1/compact?start=0&count=20'), env);
    expect(compact.status).toBe(200);
    const compactBody = (await compact.json()) as { snapshot: { height: number; tree_size: number }; blocks: unknown[] };
    expect(compactBody.snapshot).toMatchObject({ height: 0, tree_size: 0 });
    expect(compactBody.blocks.length).toBe(1);

    const res = await handleRequest(get('/v1/subtrees?pool=1&start=0&count=4'), env);
    expect(res.status).toBe(200);
    expect(res.headers.get('cache-control')).toBe('public, max-age=15');
    expect(res.headers.get('etag')).toMatch(/^"/);
    const body = (await res.json()) as Record<string, unknown>;
    expect(body).toEqual({
      snapshot: { height: 0, hash: expect.stringMatching(/^[0-9a-f]{64}$/), tree_size: 0, checkpoint_epoch: 0, provenance: 'state' },
      pool_id: 1,
      start: 0,
      count: 0,
      entries: [],
    });
  });

  it('reads real persisted subtree_roots rows and honors pool/start/count', async () => {
    const { env, sql } = await makeEdge();
    const root0 = new Uint8Array(32).fill(0xaa);
    const hash0 = new Uint8Array(32).fill(0xbb);
    sql.exec(
      `INSERT INTO subtree_roots (pool_id, subtree_index, root, completing_height, completing_hash, leaf_count) VALUES (?1, ?2, ?3, ?4, ?5, ?6)`,
      1,
      0,
      root0.buffer,
      12,
      hash0.buffer,
      65536,
    );
    const res = await handleRequest(get('/v1/subtrees?pool=1&start=0&count=4'), env);
    expect(res.status).toBe(200);
    const body = (await res.json()) as { count: number; entries: Array<Record<string, unknown>> };
    expect(body.count).toBe(1);
    expect(body.entries).toEqual([
      {
        pool_id: 1,
        subtree_index: 0,
        root: 'aa'.repeat(32),
        completing_height: 12,
        completing_hash: 'bb'.repeat(32),
        leaf_count: 65536,
      },
    ]);
    const beyond = (await (await handleRequest(get('/v1/subtrees?pool=1&start=1&count=4'), env)).json()) as { entries: unknown[] };
    expect(beyond.entries).toEqual([]);
    const otherPool = (await (await handleRequest(get('/v1/subtrees?pool=2&start=0&count=4'), env)).json()) as { entries: unknown[] };
    expect(otherPool.entries).toEqual([]);
  });

  it('rejects invalid query parameters with 400 E-1103 (fail-closed)', async () => {
    const { env } = await makeEdge();
    for (const q of ['start=-1', 'count=0', 'count=65', 'pool=256', 'start=abc']) {
      const res = await handleRequest(get(`/v1/subtrees?${q}`), env);
      expect(res.status, q).toBe(400);
      const body = (await res.json()) as { error: { lec_code: string } };
      expect(body.error.lec_code).toBe('E-1103');
    }
  });
});
