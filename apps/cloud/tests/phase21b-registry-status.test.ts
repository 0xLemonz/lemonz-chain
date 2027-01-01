import { beforeEach, describe, expect, it } from 'vitest';
import { minerRegistryStatus, pinsFromEnv, resetMinerRegistryState } from '../src/cloud-miner';
import { buildMinerStatus, handleMinerFetch } from '../src/miner-entry';
import { jsonRes, signCard } from './helpers/peer-cards';

/**
 * Phase 21B (A-04) — `registry_ok: null` cold-isolate contract on the miner worker.
 *
 * `registryState` is a per-isolate module variable (no KV/R2/DO). A fetch isolate that
 * has never run a cron tick honestly reports `registry_ok: null` plus the explicit
 * `registry_known:false` / `registry_note:'cold-isolate'` fields — the app must never
 * collapse null to false. `GET /status?refresh=1` performs one bounded refresh first.
 */
const NOW = 1_800_000_000;
const GENESIS = '997ac206c5c151922e4346b7c9fa77787a9c9d9ef393688d62cccc7503ba0c64';
const PVK = '225f9bca647d531e8f7da436dcaeea4e4c58ae6edc4b1f9b8ecb243c826594b6';
const META = {
  genesis_hash: GENESIS,
  chain_id: 'lec-cloud-1',
  network_id: 1,
  pvk_sha256: PVK,
};

type RegistryEnv = Record<string, unknown> & {
  FETCH?: (url: string, init?: RequestInit) => Promise<Response>;
};

function baseEnv(over: Partial<RegistryEnv> = {}): RegistryEnv {
  return {
    EXPECTED_GENESIS_HASH: GENESIS,
    EXPECTED_PVK_SHA256: PVK,
    CHAIN_ID: 'lec-cloud-1',
    NETWORK_ID: '1',
    CIRCUIT_VERSION: '3',
    PEERS_JSON: '[]',
    PEERS_REGISTRY_URL: 'https://registry.example.org/v1/peers',
    NOW: () => NOW,
    ...over,
  };
}

async function cardAt(now: number, overrides: Record<string, unknown> = {}): Promise<Record<string, unknown>> {
  return signCard({ now, overrides: { ...META, ...overrides } });
}

beforeEach(() => {
  resetMinerRegistryState();
});

describe('Phase 21B — cold-isolate registry_ok tri-state on GET /status', () => {
  it('cold isolate reports registry_ok null + registry_known false + registry_note cold-isolate', async () => {
    let fetches = 0;
    const env = baseEnv({
      FETCH: async () => {
        fetches += 1;
        return jsonRes({ cards: [] });
      },
    });
    const res = await handleMinerFetch(new Request('https://miner.example.org/status'), env as never);
    expect(res.status).toBe(200);
    const body = (await res.json()) as Record<string, unknown>;
    expect(body).toMatchObject({
      ok: true,
      pins_configured: true,
      peers_registry_configured: true,
      registry_url_valid: true,
      registry_ok: null,
      registry_known: false,
      registry_note: 'cold-isolate',
      registry_probe_supported: true,
      card_source: 'none',
      valid_peer_cards: 0,
      registry_cached_cards: 0,
      registry_refresh_due: true,
    });
    // Plain /status never performs network I/O.
    expect(fetches).toBe(0);

    // A second cold fetch on the same (still cold) isolate stays honestly null.
    const again = (await (
      await handleMinerFetch(new Request('https://miner.example.org/status'), env as never)
    ).json()) as Record<string, unknown>;
    expect(again.registry_ok).toBeNull();
    expect(again.registry_known).toBe(false);
    expect(fetches).toBe(0);
  });

  it('GET /status?refresh=1 warms the isolate and reports a real registry state', async () => {
    const valid = await cardAt(NOW, { ts: NOW - 10, valid_until: NOW + 900 });
    let fetches = 0;
    const env = baseEnv({
      FETCH: async () => {
        fetches += 1;
        return jsonRes({ cards: [valid] });
      },
    });
    const res = await handleMinerFetch(new Request('https://miner.example.org/status?refresh=1'), env as never);
    expect(res.status).toBe(200);
    expect(res.headers.get('cache-control')).toBe('no-store');
    const body = (await res.json()) as Record<string, unknown>;
    expect(body).toMatchObject({
      registry_ok: true,
      registry_known: true,
      registry_note: null,
      registry_probe_supported: true,
      registry_last_error: null,
      registry_last_refresh_at: NOW,
      registry_cached_cards: 1,
      card_source: 'registry',
      valid_peer_cards: 1,
      expired_peer_cards: 0,
      cards_expired: false,
    });
    expect(fetches).toBe(1);

    // The warm isolate state is visible to the following plain /status without another fetch.
    const warm = (await (
      await handleMinerFetch(new Request('https://miner.example.org/status'), env as never)
    ).json()) as Record<string, unknown>;
    expect(warm).toMatchObject({
      registry_ok: true,
      registry_known: true,
      registry_note: null,
      card_source: 'registry',
      valid_peer_cards: 1,
    });
    expect(fetches).toBe(1);
  });

  it('GET /status?refresh=1 with a failing registry returns HTTP 200 + registry_ok false + registry_last_error', async () => {
    const env = baseEnv({
      FETCH: async () => jsonRes({ error: 'registry down' }, { status: 503 }),
    });
    const res = await handleMinerFetch(new Request('https://miner.example.org/status?refresh=1'), env as never);
    expect(res.status).toBe(200);
    const body = (await res.json()) as Record<string, unknown>;
    expect(body.registry_ok).toBe(false);
    expect(body.registry_known).toBe(true);
    expect(body.registry_note).toBeNull();
    expect(String(body.registry_last_error)).toMatch(/registry HTTP 503/i);
    expect(body.card_source).toBe('none');
    expect(body.valid_peer_cards).toBe(0);
    expect(body.registry_probe_supported).toBe(true);
  });

  it('GET /status?refresh=1 with missing pins returns HTTP 200 + pins_error (never a 500)', async () => {
    const env = baseEnv({ EXPECTED_GENESIS_HASH: undefined });
    const res = await handleMinerFetch(new Request('https://miner.example.org/status?refresh=1'), env as never);
    expect(res.status).toBe(200);
    const body = (await res.json()) as Record<string, unknown>;
    expect(body.pins).toBeNull();
    expect(body.pins_configured).toBe(false);
    expect(String(body.pins_error)).toMatch(/EXPECTED_GENESIS_HASH/);
    // No registry state could be keyed without pins → honest unknown, not a fabricated false.
    expect(body.registry_ok).toBeNull();
    expect(body.registry_known).toBe(false);
    expect(body.registry_probe_supported).toBe(true);
  });

  it('minerRegistryStatus exposes known/note alongside the legacy fields', () => {
    const env = baseEnv();
    const pins = pinsFromEnv(env as never);
    const cold = minerRegistryStatus(env as never, NOW, pins);
    expect(cold).toMatchObject({ configured: true, url_valid: true, ok: null, known: false, note: 'cold-isolate' });
    // Unknown pins → no state can be keyed → still a cold/unknown note, never a throw.
    const noPins = minerRegistryStatus(env as never, NOW, null);
    expect(noPins.ok).toBeNull();
    expect(noPins.known).toBe(false);
    expect(noPins.note).toBe('cold-isolate');
  });

  it('buildMinerStatus keeps registry_ok null when PEERS_REGISTRY_URL is unset', () => {
    const env = baseEnv({ PEERS_REGISTRY_URL: undefined });
    const status = buildMinerStatus(env as never) as Record<string, unknown>;
    expect(status.peers_registry_configured).toBe(false);
    expect(status.registry_ok).toBeNull();
    expect(status.registry_known).toBe(false);
    expect(status.registry_note).toBe('cold-isolate');
    expect(status.registry_probe_supported).toBe(true);
  });
});
