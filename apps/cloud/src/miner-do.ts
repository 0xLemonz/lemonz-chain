/**
 * Phase 7 Wave 2 — `src/miner-do.ts`
 *
 * Opt-in Alarm-Boost `MinerDO` (blueprint §5.1, §6.2, §10.1):
 *  - 30 s alarm ⇒ 2× tick cadence (2,880 ticks/day ⇒ 276,480 hashes/day);
 *  - hard daily cap `ALARM_BOOST_MAX_PER_DAY = 2,880` based on local UTC day,
 *    after which it auto-disarms (no more `setAlarm` calls until re-armed);
 *  - exactly one state row (`miner_state`) in SQLite — tiny writes
 *    (DO rows written ≤ 5,856/day = 5.86% of the free tier);
 *  - routes `/state`, `/arm`, `/disarm` (POST).
 *
 * The default Cron-only miner entry imports this class but never instantiates a
 * DO unless `env.MINER_DO` is bound and `env.ALARM_BOOST === '1'`.
 */

import { ALARM_BOOST_MAX_PER_DAY, ALARM_BOOST_MS } from './types';
import { utcDay } from './quota-lease';
import { queryOne, type SqlStorageLike } from './sql';
import {
  ewmaUpdate,
  parseSeedFromEnv,
  pinsFromEnv,
  resolvePayoutIdentity,
  resolvePeerCards,
  runMinerTick,
  type MinerEnvLike,
} from './cloud-miner';
import { deriveMinerId } from './peer-card-signer';
import type { NodeHealth } from './peer-selector';

export const MINER_DO_DDL = `CREATE TABLE IF NOT EXISTS miner_state (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  day_utc TEXT NOT NULL DEFAULT '',
  alarms_today INTEGER NOT NULL DEFAULT 0,
  armed INTEGER NOT NULL DEFAULT 0,
  last_alarm_at INTEGER NOT NULL DEFAULT 0,
  total_hashes INTEGER NOT NULL DEFAULT 0,
  blocks_found INTEGER NOT NULL DEFAULT 0,
  last_outcome TEXT NOT NULL DEFAULT '',
  updated_at INTEGER NOT NULL DEFAULT 0
) WITHOUT ROWID`;

/** Hard cap on per-node health rows so rotating PeerCards cannot grow DO SQLite unboundedly. */
export const MAX_NODE_HEALTH_ROWS = 64;

export const MINER_DO_HEALTH_DDL = `CREATE TABLE IF NOT EXISTS miner_node_health (
  node_id TEXT PRIMARY KEY,
  max_pct REAL NOT NULL DEFAULT 0,
  ewma_error_rate REAL NOT NULL DEFAULT 0,
  ewma_rtt_ms REAL NOT NULL DEFAULT 0,
  updated_at INTEGER NOT NULL DEFAULT 0
) WITHOUT ROWID`;

export interface MinerDoStorageLike {
  sql: SqlStorageLike;
  setAlarm(when: number | Date): Promise<void>;
  getAlarm(): Promise<number | null>;
  deleteAlarm(): Promise<void>;
  transactionSync?<T>(fn: () => T): T;
}

export interface MinerDoStateLike {
  storage: MinerDoStorageLike;
  blockConcurrencyWhile?<T>(fn: () => Promise<T>): Promise<T>;
}

export interface MinerDoEnv extends MinerEnvLike {
  NOW?: () => number;
  NOW_MS?: () => number;
  MINER_SECRET_SEED?: string;
  MINER_ID?: string;
  MINER_PAYOUT_ADDRESS?: string;
  ALARM_BOOST?: string;
}

export interface MinerStateView {
  day_utc: string;
  alarms_today: number;
  armed: boolean;
  last_alarm_at: number;
  total_hashes: number;
  blocks_found: number;
  last_outcome: string;
  updated_at: number;
  max_per_day: number;
  interval_ms: number;
  remaining_today: number;
}

interface MinerStateRow {
  day_utc: string;
  alarms_today: number;
  armed: number;
  last_alarm_at: number;
  total_hashes: number;
  blocks_found: number;
  last_outcome: string;
  updated_at: number;
}

export interface MinerAlarmResult {
  ran: boolean;
  reason: 'OK' | 'DISARMED' | 'DAY_CAP' | 'ERROR';
  alarms_today: number;
  remaining: number;
  outcome?: string;
  hashes?: number;
  blocks_found?: number;
  rearmed: boolean;
}

export class MinerDO {
  private readonly sql: SqlStorageLike;
  private readonly ctx: MinerDoStateLike;
  private readonly env: MinerDoEnv;

  constructor(ctx: MinerDoStateLike, env: MinerDoEnv = {}) {
    this.ctx = ctx;
    this.env = env;
    this.sql = ctx.storage.sql;
    this.init();
  }

  private nowSec(): number {
    if (this.env.NOW) return Math.floor(this.env.NOW());
    return Math.floor(Date.now() / 1000);
  }

  private nowMs(): number {
    if (this.env.NOW_MS) return this.env.NOW_MS();
    // `NOW()` is seconds (see `nowSec()` above); the alarm/CPU-guard clock is ms.
    if (this.env.NOW) return this.env.NOW() * 1000;
    return Date.now();
  }

  private init(): void {
    this.sql.exec(MINER_DO_DDL);
    this.sql.exec(MINER_DO_HEALTH_DDL);
    this.sql.exec(
      `INSERT INTO miner_state (id, day_utc, alarms_today, armed, last_alarm_at, total_hashes, blocks_found, last_outcome, updated_at)
       VALUES (1, '', 0, 0, 0, 0, 0, '', 0) ON CONFLICT(id) DO NOTHING`,
    );
  }

  private readRow(): MinerStateRow {
    return (
      queryOne<MinerStateRow>(
        this.sql,
        `SELECT day_utc, alarms_today, armed, last_alarm_at, total_hashes, blocks_found, last_outcome, updated_at FROM miner_state WHERE id = 1`,
      ) ?? {
        day_utc: '',
        alarms_today: 0,
        armed: 0,
        last_alarm_at: 0,
        total_hashes: 0,
        blocks_found: 0,
        last_outcome: '',
        updated_at: 0,
      }
    );
  }

  /** Read state, resetting the daily alarm counter when the UTC day rolls over. */
  readState(nowSec = this.nowSec()): MinerStateView {
    const day = utcDay(nowSec);
    let row = this.readRow();
    // Monotonic day guard: reset ONLY when the UTC day moves forward. A backward
    // clock jump (row.day_utc > day) must never zero daily alarm accounting and
    // hand out a fresh 2,880/day budget. ISO `YYYY-MM-DD` compares lexicographically;
    // the empty initial day (`'' < day`) still resets on first read.
    if (row.day_utc < day) {
      // New UTC day: alarms_today resets; `armed` is preserved.
      this.sql.exec(
        `UPDATE miner_state SET day_utc = ?1, alarms_today = 0, updated_at = ?2 WHERE id = 1`,
        day,
        nowSec,
      );
      row = { ...row, day_utc: day, alarms_today: 0 };
    }
    const alarms_today = Number(row.alarms_today);
    return {
      day_utc: row.day_utc,
      alarms_today,
      armed: Number(row.armed) === 1,
      last_alarm_at: Number(row.last_alarm_at),
      total_hashes: Number(row.total_hashes),
      blocks_found: Number(row.blocks_found),
      last_outcome: row.last_outcome,
      updated_at: Number(row.updated_at),
      max_per_day: ALARM_BOOST_MAX_PER_DAY,
      interval_ms: ALARM_BOOST_MS,
      remaining_today: Math.max(0, ALARM_BOOST_MAX_PER_DAY - alarms_today),
    };
  }

  /** Arm the 30 s alarm (idempotent). Refuses once the daily cap is reached. */
  async arm(): Promise<MinerStateView> {
    const nowSec = this.nowSec();
    const state = this.readState(nowSec);
    if (state.alarms_today >= ALARM_BOOST_MAX_PER_DAY) {
      return state;
    }
    this.sql.exec(`UPDATE miner_state SET armed = 1, updated_at = ?1 WHERE id = 1`, nowSec);
    const existing = await this.ctx.storage.getAlarm();
    if (existing === null) {
      await this.ctx.storage.setAlarm(this.nowMs() + ALARM_BOOST_MS);
    }
    return this.readState(nowSec);
  }

  /** Disarm: armed = 0 and drop the pending alarm. */
  async disarm(): Promise<MinerStateView> {
    const nowSec = this.nowSec();
    this.sql.exec(`UPDATE miner_state SET armed = 0, updated_at = ?1 WHERE id = 1`, nowSec);
    await this.ctx.storage.deleteAlarm();
    return this.readState(nowSec);
  }

  private readHealth(): Record<string, NodeHealth> {
    const rows = this.sql
      .exec<{ node_id: string; max_pct: number; ewma_error_rate: number; ewma_rtt_ms: number }>(
        `SELECT node_id, max_pct, ewma_error_rate, ewma_rtt_ms FROM miner_node_health`,
      )
      .toArray();
    const out: Record<string, NodeHealth> = {};
    for (const r of rows) {
      out[r.node_id] = {
        maxPct: Number(r.max_pct),
        ewmaErrorRate: Number(r.ewma_error_rate),
        ewmaRttMs: Number(r.ewma_rtt_ms),
      };
    }
    return out;
  }

  private updateHealthFromProbes(
    probes: ReadonlyArray<{ card: { node_id: string }; healthy: boolean; maxPct?: number; rttMs: number }>,
    nowSec: number,
  ): void {
    const health = this.readHealth();
    for (const p of probes) {
      const id = p.card.node_id;
      const prev = health[id] ?? { maxPct: 0, ewmaErrorRate: 0, ewmaRttMs: 0 };
      const next: NodeHealth = {
        maxPct: p.healthy && typeof p.maxPct === 'number' ? p.maxPct : (prev.maxPct ?? 0),
        ewmaErrorRate: ewmaUpdate(prev.ewmaErrorRate ?? 0, p.healthy ? 0 : 1, 0.25),
        ewmaRttMs: ewmaUpdate(prev.ewmaRttMs ?? 0, p.rttMs, 0.25),
      };
      this.sql.exec(
        `INSERT INTO miner_node_health (node_id, max_pct, ewma_error_rate, ewma_rtt_ms, updated_at)
         VALUES (?1, ?2, ?3, ?4, ?5)
         ON CONFLICT(node_id) DO UPDATE SET max_pct = excluded.max_pct,
           ewma_error_rate = excluded.ewma_error_rate, ewma_rtt_ms = excluded.ewma_rtt_ms, updated_at = excluded.updated_at`,
        id,
        next.maxPct ?? 0,
        next.ewmaErrorRate ?? 0,
        next.ewmaRttMs ?? 0,
        nowSec,
      );
    }
    // Enforce a hard row cap: prune the oldest `updated_at` rows beyond MAX_NODE_HEALTH_ROWS.
    const countRow = queryOne<{ n: number }>(this.sql, `SELECT COUNT(*) AS n FROM miner_node_health`);
    const total = Number(countRow?.n ?? 0);
    if (total > MAX_NODE_HEALTH_ROWS) {
      this.sql.exec(
        `DELETE FROM miner_node_health WHERE node_id IN (
           SELECT node_id FROM miner_node_health ORDER BY updated_at ASC, node_id ASC LIMIT ?1
         )`,
        total - MAX_NODE_HEALTH_ROWS,
      );
    }
  }

  /** Alarm handler: one bounded miner tick every 30 s, capped at 2,880/day. */
  async alarm(): Promise<MinerAlarmResult> {
    const nowSec = this.nowSec();
    const state = this.readState(nowSec);
    if (!state.armed) {
      return { ran: false, reason: 'DISARMED', alarms_today: state.alarms_today, remaining: state.remaining_today, rearmed: false };
    }
    if (state.alarms_today >= ALARM_BOOST_MAX_PER_DAY) {
      this.sql.exec(`UPDATE miner_state SET armed = 0, updated_at = ?1 WHERE id = 1`, nowSec);
      await this.ctx.storage.deleteAlarm();
      return { ran: false, reason: 'DAY_CAP', alarms_today: state.alarms_today, remaining: 0, rearmed: false };
    }
    let outcome = 'error';
    let hashes = 0;
    let blocksFound = 0;
    try {
      const seed = parseSeedFromEnv(this.env.MINER_SECRET_SEED);
      const pins = pinsFromEnv(this.env);
      const cards = await resolvePeerCards(this.env, {
        nowSec,
        pins,
        ...(this.env.FETCH ? { fetchImpl: this.env.FETCH } : {}),
      });
      const minerId =
        this.env.MINER_ID && /^[0-9a-f]{16,32}$/.test(this.env.MINER_ID)
          ? this.env.MINER_ID
          : deriveMinerId(seed);
      const health = this.readHealth();
      const payout = resolvePayoutIdentity(this.env);
      const res = await runMinerTick({
        pins,
        cards,
        minerId,
        seed,
        payoutAddress: payout.address,
        ...(payout.minerPkHex !== null ? { minerPkHex: payout.minerPkHex } : {}),
        ...(payout.payoutAddrHashHex !== null ? { payoutAddrHashHex: payout.payoutAddrHashHex } : {}),
        nowSec,
        nowMs: () => this.nowMs(),
        ...(this.env.FETCH ? { fetchImpl: this.env.FETCH } : {}),
        health,
      });
      outcome = res.outcome;
      hashes = res.hashes;
      blocksFound = res.outcome === 'submitted' ? 1 : 0;
      if (res.probesLog && res.probesLog.length > 0) {
        this.updateHealthFromProbes(res.probesLog, nowSec);
      }
    } catch (err) {
      outcome = `error:${err instanceof Error ? err.name : 'unknown'}`;
    }
    const nextAlarms = state.alarms_today + 1;
    const capReached = nextAlarms >= ALARM_BOOST_MAX_PER_DAY;
    this.sql.exec(
      `UPDATE miner_state SET alarms_today = ?1, last_alarm_at = ?2, total_hashes = total_hashes + ?3,
         blocks_found = blocks_found + ?4, last_outcome = ?5, armed = ?6, updated_at = ?2 WHERE id = 1`,
      nextAlarms,
      nowSec,
      hashes,
      blocksFound,
      outcome,
      capReached ? 0 : 1,
    );
    if (capReached) {
      await this.ctx.storage.deleteAlarm();
      return {
        ran: true,
        reason: 'OK',
        alarms_today: nextAlarms,
        remaining: 0,
        outcome,
        hashes,
        blocks_found: blocksFound,
        rearmed: false,
      };
    }
    await this.ctx.storage.setAlarm(this.nowMs() + ALARM_BOOST_MS);
    return {
      ran: true,
      reason: 'OK',
      alarms_today: nextAlarms,
      remaining: ALARM_BOOST_MAX_PER_DAY - nextAlarms,
      outcome,
      hashes,
      blocks_found: blocksFound,
      rearmed: true,
    };
  }

  async fetch(request: Request): Promise<Response> {
    const url = new URL(request.url);
    const path = url.pathname;
    const json = (body: unknown, status = 200) =>
      new Response(JSON.stringify(body), {
        status,
        headers: { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store' },
      });
    try {
      if (request.method === 'GET' && path === '/state') {
        return json({ ok: true, state: this.readState() });
      }
      if (request.method === 'POST' && path === '/arm') {
        return json({ ok: true, state: await this.arm() });
      }
      if (request.method === 'POST' && path === '/disarm') {
        return json({ ok: true, state: await this.disarm() });
      }
      return json({ ok: false, error: 'not found' }, 404);
    } catch (err) {
      return json({ ok: false, error: err instanceof Error ? err.message : String(err) }, 500);
    }
  }
}
