/**
 * Phase 7 Wave 2 — `src/miner-entry.ts`
 *
 * Cloud Miner Worker entry (blueprint §2.1, §5, §10.1):
 *  - default Cron-only mode: `scheduled()` runs one bounded `runMinerTick`
 *    (cron `* * * * *`, 1,440 ticks/day, ZERO Durable Objects);
 *  - opt-in Alarm-Boost mode (`ALARM_BOOST="1"` + `MINER_DO` binding): cron
 *    `every-15-min cron` only keeps the `MinerDO` 30 s alarm armed; the DO alarm runs
 *    the miner tick (2,880 ticks/day, capped at 2,880/day);
 *  - `GET /status` is a light probe (no hashing, no secrets): current pins,
 *    budget constants and mode;
 *  - always: `X-Content-Type-Options: nosniff`, `X-Robots-Tag: noindex, nofollow`,
 *    `Cache-Control: no-store`, ZERO CORS.
 */

import {
  ALARM_BOOST_MAX_PER_DAY,
  ALARM_BOOST_MS,
  CPU_GUARD_MS,
  ECO_CRON,
  HASHES_PER_INVOCATION,
  MINER_CRON,
  MINER_GUARD_CRON,
  PROBE_TIMEOUT_MS,
  type LoadState,
} from './types';
import { utcDay } from './quota-lease';
import {
  PAYOUT_PLACEHOLDER_VALUES,
  inspectPeerCardsHealth,
  minerRegistryStatus,
  parsePeersJson,
  parseSeedFromEnv,
  pinsFromEnv,
  resolvePayoutIdentity,
  resolvePeerCards,
  runMinerTick,
  selectCardsForStatus,
  type MinerEnvLike,
  type MinerTickResult,
} from './cloud-miner';
import { deriveMinerId } from './peer-card-signer';
import { httpsEnforcementResponse } from './https-only';
import type { SelectorPins } from './peer-selector';

export { MinerDO } from './miner-do';

/** Placeholder payout values that must never silently receive real rewards. */
export { PAYOUT_PLACEHOLDER_VALUES };

export interface MinerDoStubLike {
  fetch(input: Request | string, init?: RequestInit): Promise<Response>;
}
export interface MinerDoNamespaceLike {
  idFromName(name: string): unknown;
  get(id: unknown): MinerDoStubLike;
}

export interface MinerEntryEnv extends MinerEnvLike {
  MINER_DO?: MinerDoNamespaceLike;
  ALARM_BOOST?: string;
  ECO?: string;
  NOW?: () => number;
  NOW_MS?: () => number;
  LOGGER?: { log(line: string): void };
}

export interface MinerScheduledController {
  cron?: string;
  scheduledTime?: number;
}
export interface MinerContextLike {
  waitUntil?(promise: Promise<unknown>): void;
}

/** Small JSON response with the mandatory hardening headers (zero CORS). */
function minerJson(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      'content-type': 'application/json; charset=utf-8',
      'cache-control': 'no-store',
      'x-content-type-options': 'nosniff',
      'x-robots-tag': 'noindex, nofollow',
      'referrer-policy': 'no-referrer',
      'cross-origin-resource-policy': 'same-origin',
    },
  });
}

function nowSecOf(env: MinerEntryEnv): number {
  if (env.NOW) return Math.floor(env.NOW());
  return Math.floor(Date.now() / 1000);
}

function nowMsOf(env: MinerEntryEnv): number {
  if (env.NOW_MS) return env.NOW_MS();
  // `NOW()` is seconds (see `nowSecOf`); the tick/CPU-guard clock is milliseconds.
  if (env.NOW) return env.NOW() * 1000;
  return Date.now();
}

export function buildMinerStatus(env: MinerEntryEnv): Record<string, unknown> {
  let pins: Record<string, unknown> | null = null;
  let parsedPins: SelectorPins | null = null;
  let pinsError: string | null = null;
  try {
    const p = pinsFromEnv(env);
    parsedPins = p;
    pins = {
      chain_id: p.chainId,
      network_id: p.networkId ?? 1,
      genesis_hash: p.genesisHash,
      pvk_sha256: p.pvkSha256,
      circuit_version: p.circuitVersion ?? 3,
    };
  } catch (err) {
    pins = null;
    parsedPins = null;
    // Name the exact missing/malformed binding (e.g. `EXPECTED_GENESIS_HASH (64-hex)
    // is required`) so a deployer can see why `pins_configured` is false.
    pinsError = err instanceof Error ? err.message : String(err);
  }
  const eco = env.ECO === '1';
  const boost = env.ALARM_BOOST === '1' && Boolean(env.MINER_DO);
  const ticksPerDay = boost ? ALARM_BOOST_MAX_PER_DAY : eco ? 720 : 1_440;
  const nowSec = nowSecOf(env);
  const peersJsonCards = parsePeersJson(env.PEERS_JSON).length;
  const registry = minerRegistryStatus(env, nowSec, parsedPins);
  const active = selectCardsForStatus(env, nowSec, parsedPins);
  const health = inspectPeerCardsHealth(active.cards, nowSec, parsedPins);
  const payout = resolvePayoutIdentity(env);
  return {
    ok: true,
    role: 'cloud-miner',
    mode: boost ? 'alarm-boost' : eco ? 'cron-eco' : 'cron-only',
    alarm_boost: boost,
    cron: boost ? MINER_GUARD_CRON : eco ? ECO_CRON : MINER_CRON,
    pins,
    pins_configured: pins !== null,
    pins_error: pinsError,
    seed_configured: Boolean(env.MINER_SECRET_SEED),
    payout_address_configured: payout.configured,
    payout_is_placeholder: payout.placeholder,
    peers_json_cards: peersJsonCards,
    peers_registry_configured: registry.configured,
    registry_url_valid: registry.url_valid,
    // Honest tri-state (Phase 21B, A-04): null means this isolate has NEVER read the
    // registry (cold isolate) — never coerce null to false on the client. The explicit
    // registry_known / registry_note / registry_probe_supported fields let the app tell
    // "cold-isolate and waiting for the next cron" apart from a real registry failure.
    registry_ok: registry.ok,
    registry_known: registry.known,
    registry_note: registry.note,
    registry_probe_supported: true,
    registry_last_refresh_at: registry.last_refresh_at,
    registry_last_attempt_at: registry.last_attempt_at,
    registry_last_error: registry.last_error,
    registry_cached_cards: registry.cached_cards,
    registry_refresh_due: registry.refresh_due,
    registry_rollback_rejected: registry.rollback_rejected,
    card_source: active.source,
    total_peer_cards: health.total_cards,
    valid_peer_cards: health.valid_cards,
    expired_peer_cards: health.expired_cards,
    invalid_peer_cards: health.invalid_cards,
    valid_cards: health.valid_cards,
    expired_cards: health.expired_cards,
    nearest_card_valid_until: health.nearest_card_valid_until,
    card_valid_until: health.card_valid_until,
    next_expiry_ts: health.next_expiry_ts,
    cards_expired: health.cards_expired,
    ts: nowSec,
    budget: {
      hashes_per_invocation: HASHES_PER_INVOCATION,
      cpu_guard_ms: CPU_GUARD_MS,
      ticks_per_day: ticksPerDay,
      hashes_per_day: ticksPerDay * HASHES_PER_INVOCATION,
      alarm_boost_ms: ALARM_BOOST_MS,
      alarm_boost_max_per_day: ALARM_BOOST_MAX_PER_DAY,
      probe_timeout_ms: PROBE_TIMEOUT_MS,
    },
  };
}

async function handleMinerFetchInner(request: Request, env: MinerEntryEnv): Promise<Response> {
  const url = new URL(request.url);
  const method = request.method.toUpperCase();
  if (method === 'OPTIONS') {
    return minerJson(405, { ok: false, error: { lec_code: 'E-0404', message: 'CORS preflight not supported (same-origin only)' } });
  }
  if (method === 'GET' && (url.pathname === '/status' || url.pathname === '/health')) {
    // `?refresh=1` performs one bounded registry refresh first so an operator can get
    // a truthful card-health snapshot on a cold isolate. Default /status stays light and
    // never touches the registry (the regular app poll never sends refresh=1).
    //
    // Failure isolation (Phase 21B): pinsFromEnv + resolvePeerCards run inside this
    // try/catch, so a missing/malformed pin binding or a failing registry still returns
    // HTTP 200 with an honest status body (`pins_error` / `registry_ok:false` +
    // `registry_last_error`) — never a 500. No raw registry data is echoed to the client.
    if (url.searchParams.get('refresh') === '1' && env.PEERS_REGISTRY_URL) {
      try {
        const p = pinsFromEnv(env);
        await resolvePeerCards(env, {
          nowSec: nowSecOf(env),
          pins: p,
          ...(env.FETCH ? { fetchImpl: env.FETCH } : {}),
        });
      } catch {
        /* report errors via pins_error / registry_ok / registry_last_error in the body */
      }
    }
    return minerJson(200, buildMinerStatus(env));
  }
  return minerJson(404, { ok: false, error: { lec_code: 'E-0404', message: `unknown route ${method} ${url.pathname}` } });
}

/** Phase 23A (G-5) — HSTS on every HTTPS response from the cloud-miner Worker. */
export const MINER_STRICT_TRANSPORT_SECURITY = 'max-age=31536000; includeSubDomains';

export async function handleMinerFetch(request: Request, env: MinerEntryEnv): Promise<Response> {
  // Phase 24F (F-02, @bob #903) — same HTTPS enforcement as the edge Worker: a plain
  // HTTP GET/HEAD is 301'd to https (same path+query), other methods get 403
  // HTTPS_REQUIRED; local hostnames (`localhost`, `127.0.0.1`, `[::1]`, `*.local`) bypass.
  const httpsEnforced = httpsEnforcementResponse(request);
  if (httpsEnforced) return httpsEnforced;
  const res = await handleMinerFetchInner(request, env);
  try {
    if (new URL(request.url).protocol === 'https:') {
      res.headers.set('Strict-Transport-Security', MINER_STRICT_TRANSPORT_SECURITY);
    }
  } catch {
    /* immutable/synthetic response headers — never break the response */
  }
  return res;
}

function logLine(env: MinerEntryEnv, rec: Record<string, unknown>): void {
  const line = JSON.stringify(rec);
  if (env.LOGGER) env.LOGGER.log(line);
  else console.log(line);
}

function minerDoStub(env: MinerEntryEnv): MinerDoStubLike | null {
  if (!env.MINER_DO) return null;
  const id = env.MINER_DO.idFromName('lec-miner-1');
  return env.MINER_DO.get(id);
}

export interface MinerScheduledSummary {
  mode: 'cron-only' | 'alarm-boost';
  day_utc: string;
  outcome?: MinerTickResult['outcome'];
  hashes?: number;
  probes?: number;
  nodesTried?: number;
  armed?: boolean;
  alarms_today?: number;
  error?: string;
}

/**
 * Cron handler: one bounded tick (Cron-only) or one idempotent DO `/arm`
 * (Alarm-Boost, cron `every-15-min`). Never throws — failures are logged and returned.
 */
export async function handleMinerScheduled(env: MinerEntryEnv): Promise<MinerScheduledSummary> {
  const nowSec = nowSecOf(env);
  const day = utcDay(nowSec);
  const boost = env.ALARM_BOOST === '1' && Boolean(env.MINER_DO);
  if (boost) {
    const stub = minerDoStub(env);
    if (!stub) return { mode: 'alarm-boost', day_utc: day, error: 'MINER_DO binding missing' };
    try {
      const res = await stub.fetch(new Request('https://miner-do.internal/arm', { method: 'POST' }));
      const body = (await res.json()) as { ok?: boolean; state?: { armed?: boolean; alarms_today?: number } };
      const summary: MinerScheduledSummary = {
        mode: 'alarm-boost',
        day_utc: day,
        armed: body.state?.armed === true,
        alarms_today: body.state?.alarms_today ?? 0,
      };
      logLine(env, { event: 'miner_guard', ...summary });
      return summary;
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      logLine(env, { event: 'miner_guard_error', error: msg });
      return { mode: 'alarm-boost', day_utc: day, error: msg };
    }
  }
  try {
    const seed = parseSeedFromEnv(env.MINER_SECRET_SEED);
    const pins = pinsFromEnv(env);
    const cards = await resolvePeerCards(env, {
      nowSec,
      pins,
      ...(env.FETCH ? { fetchImpl: env.FETCH } : {}),
    });
    const minerId =
      env.MINER_ID && /^[0-9a-f]{16,32}$/.test(env.MINER_ID) ? env.MINER_ID : deriveMinerId(seed);
    const payout = resolvePayoutIdentity(env);
    const res = await runMinerTick({
      pins,
      cards,
      minerId,
      seed,
      payoutAddress: payout.address,
      ...(payout.minerPkHex !== null ? { minerPkHex: payout.minerPkHex } : {}),
      ...(payout.payoutAddrHashHex !== null ? { payoutAddrHashHex: payout.payoutAddrHashHex } : {}),
      nowSec,
      nowMs: () => nowMsOf(env),
      ...(env.FETCH ? { fetchImpl: env.FETCH } : {}),
    });
    logLine(env, {
      event: 'miner_tick',
      outcome: res.outcome,
      hashes: res.hashes,
      probes: res.probes,
      nodes: res.nodesTried,
      elapsed_ms: res.elapsedMs,
    });
    return {
      mode: 'cron-only',
      day_utc: day,
      outcome: res.outcome,
      hashes: res.hashes,
      probes: res.probes,
      nodesTried: res.nodesTried,
    };
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    logLine(env, { event: 'miner_tick_error', error: msg });
    return { mode: 'cron-only', day_utc: day, error: msg };
  }
}

export default {
  async fetch(request: Request, env: MinerEntryEnv, _ctx?: MinerContextLike): Promise<Response> {
    void _ctx;
    return handleMinerFetch(request, env);
  },
  async scheduled(controller: MinerScheduledController, env: MinerEntryEnv, ctx?: MinerContextLike): Promise<void> {
    void controller;
    const p = handleMinerScheduled(env);
    if (ctx?.waitUntil) ctx.waitUntil(p);
    else await p;
  },
};

export type { LoadState };
