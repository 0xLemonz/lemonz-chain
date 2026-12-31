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
  loadPeerCards,
  parsePeersJson,
  parseSeedFromEnv,
  pinsFromEnv,
  runMinerTick,
  type MinerEnvLike,
  type MinerTickResult,
} from './cloud-miner';
import { deriveMinerId } from './peer-card-signer';

export { MinerDO } from './miner-do';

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
  try {
    const p = pinsFromEnv(env);
    pins = {
      chain_id: p.chainId,
      network_id: p.networkId ?? 1,
      genesis_hash: p.genesisHash,
      pvk_sha256: p.pvkSha256,
      circuit_version: p.circuitVersion ?? 3,
    };
  } catch {
    pins = null;
  }
  const eco = env.ECO === '1';
  const boost = env.ALARM_BOOST === '1' && Boolean(env.MINER_DO);
  const ticksPerDay = boost ? ALARM_BOOST_MAX_PER_DAY : eco ? 720 : 1_440;
  const cards = parsePeersJson(env.PEERS_JSON).length;
  return {
    ok: true,
    role: 'cloud-miner',
    mode: boost ? 'alarm-boost' : eco ? 'cron-eco' : 'cron-only',
    alarm_boost: boost,
    cron: boost ? MINER_GUARD_CRON : eco ? ECO_CRON : MINER_CRON,
    pins,
    pins_configured: pins !== null,
    seed_configured: Boolean(env.MINER_SECRET_SEED),
    peers_json_cards: cards,
    peers_registry_configured: Boolean(env.PEERS_REGISTRY_URL),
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

export async function handleMinerFetch(request: Request, env: MinerEntryEnv): Promise<Response> {
  const url = new URL(request.url);
  const method = request.method.toUpperCase();
  if (method === 'OPTIONS') {
    return minerJson(405, { ok: false, error: { lec_code: 'E-0404', message: 'CORS preflight not supported (same-origin only)' } });
  }
  if (method === 'GET' && (url.pathname === '/status' || url.pathname === '/health')) {
    return minerJson(200, buildMinerStatus(env));
  }
  return minerJson(404, { ok: false, error: { lec_code: 'E-0404', message: `unknown route ${method} ${url.pathname}` } });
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
    const minute = Math.floor(nowSec / 60);
    const refresh = Boolean(env.PEERS_REGISTRY_URL) && minute % 5 === 0;
    const cards = await loadPeerCards(env, {
      refresh,
      ...(env.FETCH ? { fetchImpl: env.FETCH } : {}),
    });
    const minerId =
      env.MINER_ID && /^[0-9a-f]{16,32}$/.test(env.MINER_ID) ? env.MINER_ID : deriveMinerId(seed);
    const res = await runMinerTick({
      pins,
      cards,
      minerId,
      seed,
      payoutAddress: env.MINER_PAYOUT_ADDRESS ?? 'cloud-miner',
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
