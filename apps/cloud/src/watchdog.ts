/**
 * Phase 7 Wave 2 — `src/watchdog.ts`
 *
 * Pure budget math for the "24/7 All-Year Free-Tier Watchdog" (blueprint §6.3–§6.5):
 * daily worst-case usage for every deployment regime — `miner`, `miner-boost`,
 * `node`, `both`, `both-boost` — with mathematical assertions that every resource
 * stays ≤ 77% of the Cloudflare Workers Free daily ceiling (and ≤ 77% of the
 * yearly capacity across 365 days).
 */

import {
  ALARM_BOOST_MAX_PER_DAY,
  CPU_GUARD_MS,
  HASHES_PER_INVOCATION,
  LEASE_CEILING_RATIO,
  LEASE_RATIO_BOTH_BOOST,
  REQUESTS_LIMIT,
  ROWS_READ_LIMIT,
  ROWS_WRITTEN_LIMIT,
} from './types';

export const BUDGET_CEILING_RATIO = 0.77;
export const DAYS_PER_YEAR = 365;
export const DO_DURATION_LIMIT_GBS = 13_000;
export const YEARLY_LIMITS = {
  requests: REQUESTS_LIMIT * DAYS_PER_YEAR,
  rows_read: ROWS_READ_LIMIT * DAYS_PER_YEAR,
  rows_written: ROWS_WRITTEN_LIMIT * DAYS_PER_YEAR,
  duration_gbs: DO_DURATION_LIMIT_GBS * DAYS_PER_YEAR,
} as const;

/** Fixed components from blueprint §6.2/§6.3. */
export const BUDGET_CONSTANTS = {
  minerCronTicksPerDay: 1_440,
  ecoTicksPerDay: 720,
  alarmBoostTicksPerDay: ALARM_BOOST_MAX_PER_DAY,
  minerGuardCronPerDay: 96,
  nodeCronPerDay: 96,
  nodeAlarmPerDay: 1_440,
  monitorPollPerDay: 2_880, // per resumed monitor screen (30 s)
  bothMonitorPollPerDay: 5_760, // 2 resumed screens × 30 s (blueprint §6.3 both column)
  ledgerGrantCalls: 416, // 26 + 325 + 65
  nodeAlarmRowsRead: 36_000, // 1,440 × 25
  nodeAlarmRowsWritten: 11_520, // 1,440 × 8
  ledgerRowsRead: 4_300,
  ledgerRowsWritten: 430,
  alarmBoostRowsWritten: 5_856, // 2 × 2,880 + 96
  alarmBoostRowsRead: 3_072,
  alarmBoostDurationGbs: 540,
  nodeDurationGbs: 1_718,
  storageBytes: 250 * 1024 * 1024, // ≤ 250 MB hot window (policy B-13)
  hashesPerInvocation: HASHES_PER_INVOCATION,
  cpuGuardMs: CPU_GUARD_MS,
} as const;

export interface DailyBudget {
  workerReq: number;
  doReq: number;
  rowsRead: number;
  rowsWritten: number;
  durationGbs: number;
  subrequests?: number;
  hashes?: number;
  storageBytes?: number;
}

function leaseCaps(ratio: number) {
  return {
    req: Math.floor(REQUESTS_LIMIT * ratio),
    read: Math.floor(ROWS_READ_LIMIT * ratio),
    write: Math.floor(ROWS_WRITTEN_LIMIT * ratio),
  };
}

export function minerBudget(opts: { alarmBoost?: boolean; eco?: boolean } = {}): DailyBudget {
  const ticks = opts.alarmBoost ? BUDGET_CONSTANTS.alarmBoostTicksPerDay : opts.eco ? BUDGET_CONSTANTS.ecoTicksPerDay : BUDGET_CONSTANTS.minerCronTicksPerDay;
  const hashes = ticks * HASHES_PER_INVOCATION;
  if (!opts.alarmBoost) {
    return {
      workerReq: ticks + BUDGET_CONSTANTS.monitorPollPerDay,
      doReq: 0,
      rowsRead: 0,
      rowsWritten: 0,
      durationGbs: 0,
      subrequests: ticks * 4,
      hashes,
    };
  }
  return {
    workerReq: ticks + BUDGET_CONSTANTS.minerGuardCronPerDay,
    doReq: ticks + BUDGET_CONSTANTS.minerGuardCronPerDay + 1,
    rowsRead: BUDGET_CONSTANTS.alarmBoostRowsRead,
    rowsWritten: BUDGET_CONSTANTS.alarmBoostRowsWritten,
    durationGbs: BUDGET_CONSTANTS.alarmBoostDurationGbs,
    subrequests: ticks * 4,
    hashes,
  };
}

export function nodeBudget(leaseRatio: number = LEASE_CEILING_RATIO): DailyBudget {
  const caps = leaseCaps(leaseRatio);
  return {
    workerReq: caps.req + BUDGET_CONSTANTS.nodeCronPerDay + BUDGET_CONSTANTS.monitorPollPerDay,
    doReq:
      caps.req + BUDGET_CONSTANTS.ledgerGrantCalls + BUDGET_CONSTANTS.nodeAlarmPerDay + BUDGET_CONSTANTS.nodeCronPerDay,
    rowsRead: caps.read + BUDGET_CONSTANTS.nodeAlarmRowsRead + BUDGET_CONSTANTS.ledgerRowsRead,
    rowsWritten: caps.write + BUDGET_CONSTANTS.nodeAlarmRowsWritten + BUDGET_CONSTANTS.ledgerRowsWritten,
    durationGbs: BUDGET_CONSTANTS.nodeDurationGbs,
    storageBytes: BUDGET_CONSTANTS.storageBytes,
  };
}

export function bothBudget(opts: { alarmBoost?: boolean } = {}): DailyBudget {
  const boost = opts.alarmBoost === true;
  const leaseRatio = boost ? LEASE_RATIO_BOTH_BOOST : LEASE_CEILING_RATIO;
  const caps = leaseCaps(leaseRatio);
  const node = nodeBudget(leaseRatio);
  if (!boost) {
    return {
      workerReq:
        caps.req +
        BUDGET_CONSTANTS.nodeCronPerDay +
        BUDGET_CONSTANTS.minerCronTicksPerDay +
        BUDGET_CONSTANTS.bothMonitorPollPerDay,
      doReq: node.doReq,
      rowsRead: node.rowsRead,
      rowsWritten: node.rowsWritten,
      durationGbs: node.durationGbs,
      storageBytes: node.storageBytes,
    };
  }
  // both + Alarm-Boost (blueprint §6.3 column "Alarm-Boost; node 0.59"):
  return {
    workerReq:
      caps.req +
      BUDGET_CONSTANTS.nodeCronPerDay +
      BUDGET_CONSTANTS.minerCronTicksPerDay +
      BUDGET_CONSTANTS.bothMonitorPollPerDay +
      BUDGET_CONSTANTS.minerGuardCronPerDay,
    doReq:
      caps.req +
      BUDGET_CONSTANTS.ledgerGrantCalls +
      BUDGET_CONSTANTS.nodeAlarmPerDay +
      BUDGET_CONSTANTS.nodeCronPerDay +
      BUDGET_CONSTANTS.alarmBoostTicksPerDay +
      BUDGET_CONSTANTS.minerGuardCronPerDay,
    rowsRead:
      caps.read + BUDGET_CONSTANTS.nodeAlarmRowsRead + BUDGET_CONSTANTS.ledgerRowsRead + BUDGET_CONSTANTS.alarmBoostRowsRead,
    rowsWritten:
      caps.write +
      BUDGET_CONSTANTS.nodeAlarmRowsWritten +
      BUDGET_CONSTANTS.ledgerRowsWritten +
      BUDGET_CONSTANTS.alarmBoostRowsWritten,
    durationGbs: BUDGET_CONSTANTS.nodeDurationGbs + BUDGET_CONSTANTS.alarmBoostDurationGbs,
    storageBytes: BUDGET_CONSTANTS.storageBytes,
  };
}

export interface BudgetRatioSummary {
  workerReq: number;
  doReq: number;
  rowsRead: number;
  rowsWritten: number;
  durationGbs: number;
  max: number;
}

export function budgetRatios(b: DailyBudget): BudgetRatioSummary {
  const workerReq = b.workerReq / REQUESTS_LIMIT;
  const doReq = b.doReq / REQUESTS_LIMIT;
  const rowsRead = b.rowsRead / ROWS_READ_LIMIT;
  const rowsWritten = b.rowsWritten / ROWS_WRITTEN_LIMIT;
  const durationGbs = b.durationGbs / DO_DURATION_LIMIT_GBS;
  return { workerReq, doReq, rowsRead, rowsWritten, durationGbs, max: Math.max(workerReq, doReq, rowsRead, rowsWritten, durationGbs) };
}

export function yearlyBudget(b: DailyBudget): DailyBudget {
  return {
    workerReq: b.workerReq * DAYS_PER_YEAR,
    doReq: b.doReq * DAYS_PER_YEAR,
    rowsRead: b.rowsRead * DAYS_PER_YEAR,
    rowsWritten: b.rowsWritten * DAYS_PER_YEAR,
    durationGbs: b.durationGbs * DAYS_PER_YEAR,
  };
}

export interface RegimeCheck {
  name: string;
  daily: DailyBudget;
  ratios: BudgetRatioSummary;
  yearly: DailyBudget;
  yearlyRatios: {
    workerReq: number;
    rowsRead: number;
    rowsWritten: number;
    durationGbs: number;
  };
}

/** All five regimes + their ratios (used by tests and the report). */
export function allRegimes(): RegimeCheck[] {
  const regimes: Array<{ name: string; daily: DailyBudget }> = [
    { name: 'miner', daily: minerBudget() },
    { name: 'miner-boost', daily: minerBudget({ alarmBoost: true }) },
    { name: 'node', daily: nodeBudget(LEASE_CEILING_RATIO) },
    { name: 'both', daily: bothBudget() },
    { name: 'both-boost', daily: bothBudget({ alarmBoost: true }) },
  ];
  return regimes.map(({ name, daily }) => {
    const ratios = budgetRatios(daily);
    const yearly = yearlyBudget(daily);
    return {
      name,
      daily,
      ratios,
      yearly,
      yearlyRatios: {
        workerReq: yearly.workerReq / YEARLY_LIMITS.requests,
        rowsRead: yearly.rowsRead / YEARLY_LIMITS.rows_read,
        rowsWritten: yearly.rowsWritten / YEARLY_LIMITS.rows_written,
        durationGbs: yearly.durationGbs / YEARLY_LIMITS.duration_gbs,
      },
    };
  });
}

/**
 * Assert every lock of the 24/7/365 budget (§6.3–§6.5):
 *  - exact blueprint numbers for each regime (drift fails here);
 *  - every resource in every regime ≤ 77% of its daily ceiling;
 *  - yearly totals ≤ 77% of the yearly capacity;
 *  - miner hashes/day (Cron-only 138,240 · Boost 276,480 · Eco 69,120).
 */
export function assertBudgetLocks(): void {
  const miner = minerBudget();
  const minerBoost = minerBudget({ alarmBoost: true });
  const minerEco = minerBudget({ eco: true });
  const node = nodeBudget(LEASE_CEILING_RATIO);
  const both = bothBudget();
  const bothBoost = bothBudget({ alarmBoost: true });

  const fail = (msg: string): never => {
    throw new Error(`budget lock drifted: ${msg}`);
  };

  // Exact blueprint §6.3 daily ceilings.
  if (miner.workerReq !== 4_320) fail(`miner.workerReq=${miner.workerReq}`);
  if (miner.doReq !== 0 || miner.rowsRead !== 0 || miner.rowsWritten !== 0) fail('miner must consume zero DO budget');
  if (miner.hashes !== 138_240) fail(`miner.hashes=${miner.hashes}`);
  if (minerEco.hashes !== 69_120) fail(`minerEco.hashes=${minerEco.hashes}`);
  if (minerEco.workerReq !== 720 + 2_880) fail(`minerEco.workerReq=${minerEco.workerReq}`);
  if (minerBoost.workerReq !== 2_976) fail(`minerBoost.workerReq=${minerBoost.workerReq}`);
  if (minerBoost.doReq !== 2_977) fail(`minerBoost.doReq=${minerBoost.doReq}`);
  if (minerBoost.rowsRead !== 3_072) fail(`minerBoost.rowsRead=${minerBoost.rowsRead}`);
  if (minerBoost.rowsWritten !== 5_856) fail(`minerBoost.rowsWritten=${minerBoost.rowsWritten}`);
  if (minerBoost.durationGbs !== 540) fail(`minerBoost.duration=${minerBoost.durationGbs}`);
  if (minerBoost.hashes !== 276_480) fail(`minerBoost.hashes=${minerBoost.hashes}`);

  if (node.workerReq !== 67_976) fail(`node.workerReq=${node.workerReq}`);
  if (node.doReq !== 66_952) fail(`node.doReq=${node.doReq}`);
  if (node.rowsRead !== 3_290_300) fail(`node.rowsRead=${node.rowsRead}`);
  if (node.rowsWritten !== 76_950) fail(`node.rowsWritten=${node.rowsWritten}`);
  if (node.durationGbs !== 1_718) fail(`node.duration=${node.durationGbs}`);

  if (both.workerReq !== 72_296) fail(`both.workerReq=${both.workerReq}`);
  if (both.doReq !== 66_952) fail(`both.doReq=${both.doReq}`);
  if (both.rowsRead !== 3_290_300) fail(`both.rowsRead=${both.rowsRead}`);
  if (both.rowsWritten !== 76_950) fail(`both.rowsWritten=${both.rowsWritten}`);

  if (bothBoost.workerReq !== 66_392) fail(`bothBoost.workerReq=${bothBoost.workerReq}`);
  if (bothBoost.doReq !== 63_928) fail(`bothBoost.doReq=${bothBoost.doReq}`);
  if (bothBoost.rowsRead !== 2_993_372) fail(`bothBoost.rowsRead=${bothBoost.rowsRead}`);
  if (bothBoost.rowsWritten !== 76_806) fail(`bothBoost.rowsWritten=${bothBoost.rowsWritten}`);
  if (bothBoost.durationGbs !== 2_258) fail(`bothBoost.duration=${bothBoost.durationGbs}`);

  // ≤ 77% ceiling for every resource of every regime (daily and yearly).
  for (const r of allRegimes()) {
    if (r.ratios.max > BUDGET_CEILING_RATIO) {
      fail(`${r.name} daily ratio ${r.ratios.max.toFixed(4)} exceeds ${BUDGET_CEILING_RATIO}`);
    }
    const maxYearly = Math.max(
      r.yearlyRatios.workerReq,
      r.yearlyRatios.rowsRead,
      r.yearlyRatios.rowsWritten,
      r.yearlyRatios.durationGbs,
    );
    if (maxYearly > BUDGET_CEILING_RATIO) {
      fail(`${r.name} yearly ratio ${maxYearly.toFixed(4)} exceeds ${BUDGET_CEILING_RATIO}`);
    }
  }
  // Worst-case rows written is the binding constraint: 76.95% (node/both) and 76.81% (both+boost).
  if (76_950 / ROWS_WRITTEN_LIMIT > 0.77) fail('node rows_written > 77%');
  if (76_806 / ROWS_WRITTEN_LIMIT > 0.77) fail('both+boost rows_written > 77%');
}
