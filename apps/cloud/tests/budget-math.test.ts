import { describe, expect, it } from 'vitest';
import {
  BUDGET_CEILING_RATIO,
  YEARLY_LIMITS,
  allRegimes,
  assertBudgetLocks,
  bothBudget,
  budgetRatios,
  minerBudget,
  nodeBudget,
  yearlyBudget,
} from '../src/watchdog';
import { assertCeilingLocks, maxDailyRowsWritten } from '../src/quota-lease';
import {
  LEASE_CEILING_RATIO,
  LEASE_RATIO_BOTH_BOOST,
  REQUESTS_LIMIT,
  ROWS_READ_LIMIT,
  ROWS_WRITTEN_LIMIT,
} from '../src/types';

describe('24/7/365 free-tier budget math (blueprint §6.3–§6.5)', () => {
  it('assertBudgetLocks + assertCeilingLocks pass and every regime is ≤ 77% daily', () => {
    expect(() => assertBudgetLocks()).not.toThrow();
    expect(() => assertCeilingLocks()).not.toThrow();
    expect(BUDGET_CEILING_RATIO).toBe(0.77);
    for (const r of allRegimes()) {
      expect(r.ratios.workerReq, `${r.name} workerReq`).toBeLessThanOrEqual(0.77);
      expect(r.ratios.doReq, `${r.name} doReq`).toBeLessThanOrEqual(0.77);
      expect(r.ratios.rowsRead, `${r.name} rowsRead`).toBeLessThanOrEqual(0.77);
      expect(r.ratios.rowsWritten, `${r.name} rowsWritten`).toBeLessThanOrEqual(0.77);
      expect(r.ratios.durationGbs, `${r.name} duration`).toBeLessThanOrEqual(0.77);
    }
  });

  it('miner Cron-only: 1,440 ticks × 96 hashes = 138,240/day; 4,320 worker req (4.32%); ZERO DO', () => {
    const m = minerBudget();
    expect(m).toMatchObject({ workerReq: 4_320, doReq: 0, rowsRead: 0, rowsWritten: 0, durationGbs: 0, hashes: 138_240 });
    expect(budgetRatios(m).workerReq).toBeCloseTo(0.0432, 6);
    expect(budgetRatios(m).max).toBeLessThanOrEqual(0.77);
  });

  it('miner Eco (*/2): 720 ticks → 69,120 hashes/day, 3,600 worker req', () => {
    const e = minerBudget({ eco: true });
    expect(e.hashes).toBe(69_120);
    expect(e.workerReq).toBe(3_600);
  });

  it('miner Alarm-Boost: 2,880 alarms/day → 276,480 hashes; DO write 5,856 (5.86%), req 2,977 (2.98%)', () => {
    const b = minerBudget({ alarmBoost: true });
    expect(b).toMatchObject({
      workerReq: 2_976,
      doReq: 2_977,
      rowsRead: 3_072,
      rowsWritten: 5_856,
      durationGbs: 540,
      hashes: 276_480,
    });
    expect(budgetRatios(b).rowsWritten).toBeCloseTo(0.05856, 6);
  });

  it('node: 67,976 worker req (67.98%), 66,952 DO req (66.95%), 3,290,300 read (65.81%), 76,950 write (76.95%)', () => {
    const n = nodeBudget(LEASE_CEILING_RATIO);
    expect(n.workerReq).toBe(67_976);
    expect(n.doReq).toBe(66_952);
    expect(n.rowsRead).toBe(3_290_300);
    expect(n.rowsWritten).toBe(76_950);
    expect(n.durationGbs).toBe(1_718);
    expect(n.rowsWritten / ROWS_WRITTEN_LIMIT).toBeCloseTo(0.7695, 6);
    expect(maxDailyRowsWritten(0.65)).toBe(76_950);
    expect(76_950).toBeLessThanOrEqual(0.77 * ROWS_WRITTEN_LIMIT);
  });

  it('both (Cron-only): 72,296 worker req (72.30%), 66,952 DO req, 76,950 write (76.95%)', () => {
    const b = bothBudget();
    expect(b.workerReq).toBe(72_296);
    expect(b.doReq).toBe(66_952);
    expect(b.rowsRead).toBe(3_290_300);
    expect(b.rowsWritten).toBe(76_950);
    expect(b.workerReq / REQUESTS_LIMIT).toBeCloseTo(0.72296, 6);
  });

  it('both + Alarm-Boost (lease 0.59): 66,392 worker req, 63,928 DO req, 2,993,372 read, 76,806 write (76.81%)', () => {
    const b = bothBudget({ alarmBoost: true });
    expect(b.workerReq).toBe(66_392);
    expect(b.doReq).toBe(63_928);
    expect(b.rowsRead).toBe(2_993_372);
    expect(b.rowsWritten).toBe(76_806);
    expect(b.durationGbs).toBe(2_258);
    expect(maxDailyRowsWritten(LEASE_RATIO_BOTH_BOOST)).toBe(70_950);
    expect(maxDailyRowsWritten(LEASE_RATIO_BOTH_BOOST) + 5_856).toBe(76_806);
    expect(76_806 / ROWS_WRITTEN_LIMIT).toBeCloseTo(0.76806, 6);
    expect(76_806).toBeLessThanOrEqual(0.77 * ROWS_WRITTEN_LIMIT);
    expect(LEASE_RATIO_BOTH_BOOST).toBe(0.59);
  });

  it('yearly (365 days) totals stay ≤ 77% of yearly capacity for every regime', () => {
    expect(YEARLY_LIMITS.requests).toBe(36_500_000);
    expect(YEARLY_LIMITS.rows_read).toBe(1_825_000_000);
    expect(YEARLY_LIMITS.rows_written).toBe(36_500_000);
    expect(YEARLY_LIMITS.duration_gbs).toBe(4_745_000);
    const expected: Record<string, { req: number; doReq: number; read: number; write: number; dur: number }> = {
      miner: { req: 1_576_800, doReq: 0, read: 0, write: 0, dur: 0 },
      'miner-boost': { req: 1_086_240, doReq: 1_086_605, read: 1_121_280, write: 2_137_440, dur: 197_100 },
      node: { req: 24_811_240, doReq: 24_437_480, read: 1_200_959_500, write: 28_086_750, dur: 627_070 },
      both: { req: 26_388_040, doReq: 24_437_480, read: 1_200_959_500, write: 28_086_750, dur: 627_070 },
      'both-boost': { req: 24_233_080, doReq: 23_333_720, read: 1_092_580_780, write: 28_034_190, dur: 824_170 },
    };
    for (const r of allRegimes()) {
      const y = r.yearly;
      const e = expected[r.name]!;
      expect({ req: y.workerReq, doReq: y.doReq, read: y.rowsRead, write: y.rowsWritten, dur: y.durationGbs }).toEqual(e);
      expect(r.yearlyRatios.workerReq, r.name).toBeLessThanOrEqual(0.77);
      expect(r.yearlyRatios.rowsRead, r.name).toBeLessThanOrEqual(0.77);
      expect(r.yearlyRatios.rowsWritten, r.name).toBeLessThanOrEqual(0.77);
      expect(r.yearlyRatios.durationGbs, r.name).toBeLessThanOrEqual(0.77);
      expect(yearlyBudget(r.daily)).toEqual(y);
    }
  });

  it('all five regimes are enumerated (miner, miner-boost, node, both, both-boost)', () => {
    expect(allRegimes().map((r) => r.name)).toEqual(['miner', 'miner-boost', 'node', 'both', 'both-boost']);
    expect(ROWS_READ_LIMIT).toBe(5_000_000);
  });
});
