import { describe, expect, it } from 'vitest';
import {
  CLOUD_HEADER_BYTES,
  EMPTY_BLOCK_STARVATION_LIMIT,
  GENESIS_TARGET_U64,
  LWMA1_MAX_STEP,
  LWMA1_N,
  LWMA1_T,
  MAX_FUTURE_DRIFT_SECONDS,
  MAX_TARGET_U64,
  U64_MAX,
  assertEmptyBlockAllowed,
  bytesToBigIntBE,
  canonicalHeaderHash,
  chooseForkTip,
  decodeLightPowHeader,
  encodeBlockWire,
  encodeLightPowHeader,
  lwma1AverageInterval,
  lwma1NextTarget,
  medianTimePast11,
  nextCumulativeWork,
  parseBlockWire,
  powHash,
  powHashPrefix,
  solveLightPow,
  target256FromCompact,
  u64ToLE,
  validateBlockTimestamp,
  validateHeaderAgainstTip,
  verifyLightPow,
  workForTarget,
  type LightPowHeader,
} from '../src/light-pow';
import { blake3 } from '../src/blake3';
import { LecError, MAX_BLOCK_BYTES } from '../src/types';
import { fromHex, toHex, utf8Encode } from '../src/crypto';
import { bytes32, hashHex, headerForTip, mineHeader, type TipLike } from './helpers/block-builder';

const DOMAIN = { genesisHash: hashHex('genesis'), chainId: 'lec-cloud-1' };
// Easiest allowed target (= MAX_TARGET = 2^52 → expected 2^12 = 4,096 hashes).
const EASY_TARGET = 1n << 52n;

function expectLecError(fn: () => unknown, code: string, pattern?: RegExp): LecError {
  let caught: unknown;
  try {
    fn();
  } catch (e) {
    caught = e;
  }
  expect(caught).toBeInstanceOf(LecError);
  const err = caught as LecError;
  expect(err.lecCode).toBe(code);
  if (pattern) expect(err.message).toMatch(pattern);
  return err;
}

function zeroTip(): TipLike {
  const zero = '00'.repeat(32);
  return {
    height: 0,
    hash: hashHex('genesis'),
    timestamp: 0,
    note_root: zero,
    nullifier_root: zero,
    value_pools_root: zero,
    turnstile_root: zero,
    validator_set_root: hashHex('validator-set'),
    note_tree_size: 0,
    nullifier_tree_size: 0,
    fee_step: 1,
  };
}

function sampleHeader(overrides: Partial<LightPowHeader> = {}): LightPowHeader {
  const base = headerForTip(zeroTip(), {
    networkId: 1,
    circuitVersion: 3,
    target: EASY_TARGET,
    timestamp: 1_800_000_000n,
  });
  return { ...base, ...overrides };
}

describe('canonical 316-byte header', () => {
  it('encodes/decodes the exact blueprint field layout (sums to 316 B)', () => {
    const h = sampleHeader({
      height: 0x0102030405060708n,
      timestamp: 0x1112131415161718n,
      target: 0x0a0b0c0d0e0f1011n,
      nonce: 0x2122232425262728n,
      circuitVersion: 0xbeef,
      noteTreeSize: 0x3132333435363738n,
      nullifierTreeSize: 0x4142434445464748n,
      feeStep: 0x5152535455565758n,
    });
    const bytes = encodeLightPowHeader(h);
    expect(bytes.length).toBe(CLOUD_HEADER_BYTES);
    expect(bytes.length).toBe(316);
    // Field offsets (blueprint §4.3): version@0, network_id@1, height@2..10,
    // prev_hash@10..42, timestamp@42..50, 5 roots @50..210, sizes @210..234,
    // circuit_version@234..236, miner_pk@236..268, payout@268..300, target@300..308, nonce@308..316.
    expect(bytes[0]).toBe(1);
    expect(bytes[1]).toBe(1);
    expect(Array.from(bytes.slice(2, 10))).toEqual([8, 7, 6, 5, 4, 3, 2, 1]);
    expect(Array.from(bytes.slice(42, 50))).toEqual([0x18, 0x17, 0x16, 0x15, 0x14, 0x13, 0x12, 0x11]);
    expect(bytes[234]).toBe(0xef);
    expect(bytes[235]).toBe(0xbe);
    expect(Array.from(bytes.slice(300, 308))).toEqual([0x11, 0x10, 0x0f, 0x0e, 0x0d, 0x0c, 0x0b, 0x0a]);
    expect(Array.from(bytes.slice(308, 316))).toEqual([0x28, 0x27, 0x26, 0x25, 0x24, 0x23, 0x22, 0x21]);
    const decoded = decodeLightPowHeader(bytes);
    expect(decoded).toEqual(h);
    // Re-encode is byte-identical (canonical).
    expect(toHex(encodeLightPowHeader(decoded))).toBe(toHex(bytes));
  });

  it('rejects wrong length and unsupported header version', () => {
    const bytes = encodeLightPowHeader(sampleHeader());
    expectLecError(() => decodeLightPowHeader(bytes.subarray(0, 315)), 'E-1103', /316 bytes/);
    expectLecError(() => decodeLightPowHeader(new Uint8Array(317)), 'E-1103');
    const v2 = bytes.slice();
    v2[0] = 2;
    expectLecError(() => decodeLightPowHeader(v2), 'E-1103', /unsupported version 2/);
  });
});

describe('LEC-Light-PoW hash + solver', () => {
  it('pow_hash = BLAKE3-256("LEC_LPOW_V1" || genesis || chain_id || header[0..308] || nonce_le64)', () => {
    const h = sampleHeader({ nonce: 42n });
    const bytes = encodeLightPowHeader(h);
    const expectedInput = new Uint8Array(powHashPrefix(bytes, DOMAIN).length + 8);
    expectedInput.set(powHashPrefix(bytes, DOMAIN), 0);
    expectedInput.set(u64ToLE(42n), powHashPrefix(bytes, DOMAIN).length);
    expect(toHex(powHash(bytes, 42n, DOMAIN))).toBe(toHex(blake3(expectedInput)));
    // Domain separation: a different genesis hash or chain id changes the hash.
    expect(toHex(powHash(bytes, 42n, { genesisHash: hashHex('other-genesis'), chainId: DOMAIN.chainId }))).not.toBe(
      toHex(powHash(bytes, 42n, DOMAIN)),
    );
    expect(toHex(powHash(bytes, 42n, { genesisHash: DOMAIN.genesisHash, chainId: 'other-chain' }))).not.toBe(
      toHex(powHash(bytes, 42n, DOMAIN)),
    );
    // Changing any header byte (e.g. miner_pk) changes the hash.
    const tweaked = bytes.slice();
    tweaked[240] = tweaked[240]! ^ 1;
    expect(toHex(powHash(tweaked, 42n, DOMAIN))).not.toBe(toHex(powHash(bytes, 42n, DOMAIN)));
  });

  it('solves a real Light-PoW nonce and accepts only nonces with pow_hash < target', async () => {
    const h = sampleHeader();
    const solved = await solveLightPow(h, DOMAIN, { maxIterations: 100_000n });
    const withNonce = { ...h, nonce: solved.nonce };
    const bytes = encodeLightPowHeader(withNonce);
    const hash = powHash(bytes, solved.nonce, DOMAIN);
    expect(toHex(hash)).toBe(solved.hashHex);
    expect(bytesToBigIntBE(hash)).toBeLessThan(EASY_TARGET << 192n);
    // verifyLightPow accepts the solved nonce…
    expect(verifyLightPow(withNonce, bytes, DOMAIN).powHashHex).toBe(solved.hashHex);
    // …and rejects an invalid nonce (find one whose hash is >= target).
    let badNonce = solved.nonce + 1n;
    while (bytesToBigIntBE(powHash(bytes, badNonce, DOMAIN)) < EASY_TARGET << 192n) badNonce++;
    const badHeader = { ...withNonce, nonce: badNonce };
    const badBytes = encodeLightPowHeader(badHeader);
    expectLecError(() => verifyLightPow(badHeader, badBytes, DOMAIN), 'E-1110', /POW_INVALID/);
  });

  it('rejects target = 0, target > MAX_TARGET, and non-canonical header bytes', () => {
    expectLecError(() => target256FromCompact(0n), 'E-1110', /outside/);
    expectLecError(() => target256FromCompact(MAX_TARGET_U64 + 1n), 'E-1110', /outside/);
    expect(target256FromCompact(MAX_TARGET_U64)).toBe(MAX_TARGET_U64 << 192n);
    expect(GENESIS_TARGET_U64).toBe(MAX_TARGET_U64);
    // A header whose bytes are not the canonical re-encoding (e.g. mutated byte) is rejected.
    const h = sampleHeader({ nonce: 1n });
    const bytes = encodeLightPowHeader(h);
    const mutated = bytes.slice();
    mutated[100] = mutated[100]! ^ 0x80; // flip a root byte
    expectLecError(() => verifyLightPow(h, mutated, DOMAIN), 'E-1110', /CANONICAL_HEADER/);
  });
});

describe('LWMA-1 difficulty adjustment', () => {
  function steadyTimestamps(n: number, step: bigint): bigint[] {
    const out: bigint[] = [];
    for (let i = 0; i <= n; i++) out.push(1_000_000n + BigInt(i) * step);
    return out;
  }

  it('is an exact identity when every interval equals T = 60 s', () => {
    const ts = steadyTimestamps(60, 60n);
    expect(lwma1AverageInterval(ts)).toBe(LWMA1_T);
    expect(lwma1NextTarget(EASY_TARGET, ts)).toBe(EASY_TARGET);
    const odd = 123_456_789_012_345n;
    expect(lwma1NextTarget(odd, ts)).toBe(odd);
  });

  it('raises difficulty (shrinks target) when blocks are fast, clamped at -25 %', () => {
    const fast = steadyTimestamps(10, 1n); // avg = 1s → raw = prev * 1/60
    const next = lwma1NextTarget(EASY_TARGET, fast);
    const lower = (EASY_TARGET * 3n + 3n) / 4n; // ceil(3/4 · prev)
    expect(next).toBe(lower);
    expect(next).toBeLessThan(EASY_TARGET);
    // Even a "zero" interval is clamped to 1 s (no division by zero, no zero difficulty).
    const zeroStep = steadyTimestamps(5, 0n);
    expect(lwma1AverageInterval(zeroStep)).toBe(1n);
    expect(lwma1NextTarget(EASY_TARGET, zeroStep)).toBe(lower);
  });

  it('lowers difficulty (grows target) when blocks are slow, clamped at +25 % and MAX_TARGET', () => {
    const slow = steadyTimestamps(10, 10_000n); // raw interval huge → clamped to 360 s
    expect(lwma1AverageInterval(slow)).toBe(LWMA1_MAX_STEP);
    const hard = 1n << 50n;
    const next = lwma1NextTarget(hard, slow);
    expect(next).toBe((hard * 5n) / 4n); // floor(5/4 · prev)
    // Never easier than MAX_TARGET_U64 (2^52).
    const atMax = MAX_TARGET_U64;
    expect(lwma1NextTarget(atMax, slow)).toBe(MAX_TARGET_U64);
    // Repeated slow blocks converge to the cap without overflowing.
    let t = EASY_TARGET;
    for (let i = 0; i < 100; i++) t = lwma1NextTarget(t, slow);
    expect(t).toBe(MAX_TARGET_U64);
  });

  it('test_lwma_clamps_negative_and_huge_timestamp_deltas (#559): dt=-500 and dt=+100000 never panic or jump', () => {
    // Non-monotonic window: a negative delta (-500s) and a huge delta (+100000s).
    const weird = [1_000_000n, 999_500n, 1_099_500n, 1_099_499n, 1_199_499n];
    let next: bigint | null = null;
    expect(() => {
      next = lwma1NextTarget(EASY_TARGET, weird);
    }).not.toThrow();
    expect(next).not.toBeNull();
    expect(next!).toBeGreaterThanOrEqual((EASY_TARGET * 3n) / 4n);
    expect(next!).toBeLessThanOrEqual((EASY_TARGET * 5n) / 4n);
    // Also with timestamps at the u64 extremes (no overflow / BigInt safe).
    const extremes = [0n, 1n, U64_MAX];
    const r = lwma1NextTarget(EASY_TARGET, extremes);
    expect(r).toBeLessThanOrEqual((EASY_TARGET * 5n) / 4n);
    expect(r).toBeGreaterThanOrEqual((EASY_TARGET * 3n) / 4n);
    // Deterministic output regardless of input ordering instability.
    expect(lwma1NextTarget(EASY_TARGET, weird)).toBe(next);
  });

  it('uses the last N=60 intervals with the newest interval weighted L', () => {
    const ts: bigint[] = [];
    for (let i = 0; i < 120; i++) ts.push(BigInt(i) * 360n); // 0, 360, 720, …
    // Push a fast newest interval (1 s) — the newest interval gets weight 60.
    ts.push(ts[ts.length - 1]! + 1n);
    const avg = lwma1AverageInterval(ts);
    // Weighted sum ≈ 60·1 + (59·360 + 58·360 + ... + 1·360) = 60 + 360·(59+58+…+1)
    const weightSum = (60n * 61n) / 2n;
    expect(weightSum).toBe(1830n);
    expect(avg).toBe((60n * 1n + 360n * ((59n * 60n) / 2n)) / weightSum);
    // Fewer than 2 timestamps → unchanged.
    expect(lwma1NextTarget(EASY_TARGET, [])).toBe(EASY_TARGET);
    expect(lwma1NextTarget(EASY_TARGET, [12345n])).toBe(EASY_TARGET);
    // Invalid previous target is rejected.
    expectLecError(() => lwma1NextTarget(0n, steadyTimestamps(3, 60n)), 'E-1110');
  });
});

describe('cumulative_work + fork choice', () => {
  it('workForTarget matches ChainDO: floor(2^256 / (target256 + 1)) with target256 = target << 192', () => {
    for (const t of [1n, 42n, EASY_TARGET, MAX_TARGET_U64]) {
      const target256 = t << 192n;
      expect(workForTarget(t)).toBe((1n << 256n) / (target256 + 1n));
    }
    expect(workForTarget(GENESIS_TARGET_U64)).toBe((1n << 256n) / ((GENESIS_TARGET_U64 << 192n) + 1n));
    // A harder target yields more work.
    expect(workForTarget(1n << 50n)).toBeGreaterThan(workForTarget(1n << 52n));
    expect(nextCumulativeWork(100n, EASY_TARGET)).toBe(100n + workForTarget(EASY_TARGET));
  });

  it('chooses the heaviest cumulative_work (not the longest chain) and breaks ties by hash', () => {
    const a = { hash: 'aa'.repeat(32), height: 5, cumulativeWork: 1000n };
    const b = { hash: 'bb'.repeat(32), height: 9, cumulativeWork: 900n };
    expect(chooseForkTip([a, b])).toBe(a); // shorter but heavier
    // Tie on work → lexicographically smaller hash wins deterministically.
    const t1 = { hash: 'ff'.repeat(32), height: 5, cumulativeWork: 1000n };
    const t2 = { hash: '00'.repeat(32), height: 7, cumulativeWork: 1000n };
    expect(chooseForkTip([t1, t2])).toBe(t2);
    expect(chooseForkTip([t2, t1])).toBe(t2);
    // Sticky fork choice: only candidates descending from the latest FINALIZED_QC compete.
    const finalized = { hash: '11'.repeat(32), height: 4, cumulativeWork: 500n, stickyFinalized: true };
    const heavyUnfinalized = { hash: '22'.repeat(32), height: 10, cumulativeWork: 10_000n };
    expect(chooseForkTip([finalized, heavyUnfinalized])).toBe(finalized);
    expect(chooseForkTip([])).toBeNull();
  });
});

describe('timestamp rules (strict MTP(11), future bound, broken window)', () => {
  const nowSec = 1_800_000_000;

  it('accepts timestamp > max(parent, MTP(11)) and <= now + 90 s; rejects future-dated blocks', () => {
    expect(() =>
      validateBlockTimestamp({
        timestamp: BigInt(nowSec + MAX_FUTURE_DRIFT_SECONDS),
        parentTimestamp: BigInt(nowSec - 60),
        recentTimestampsAsc: [BigInt(nowSec - 120), BigInt(nowSec - 60)],
        nowSec,
      }),
    ).not.toThrow();
    // now + 91 (and now + 120) rejected.
    for (const delta of [91, 120, 10_000]) {
      expectLecError(
        () =>
          validateBlockTimestamp({
            timestamp: BigInt(nowSec + delta),
            parentTimestamp: BigInt(nowSec - 60),
            recentTimestampsAsc: [],
            nowSec,
          }),
        'E-1110',
        /future/,
      );
    }
  });

  it('rejects non-monotonic (equal or earlier) timestamps relative to parent', () => {
    for (const ts of [1_000_000n, 999_999n, 900_000n]) {
      expectLecError(
        () =>
          validateBlockTimestamp({
            timestamp: ts,
            parentTimestamp: 1_000_000n,
            recentTimestampsAsc: [990_000n, 1_000_000n],
            nowSec,
          }),
        'E-1110',
        /must exceed/,
      );
    }
  });

  it('rejects a broken MTP(11) window (non-increasing recent timestamps) and out-of-u64 timestamp', () => {
    expectLecError(
      () =>
        validateBlockTimestamp({
          timestamp: 1_100_000n,
          parentTimestamp: 1_000_000n,
          recentTimestampsAsc: [1_000_000n, 999_000n, 1_000_100n],
          nowSec,
        }),
      'E-1110',
      /BROKEN_MTP_WINDOW/,
    );
    expectLecError(
      () =>
        validateBlockTimestamp({
          timestamp: U64_MAX + 1n,
          parentTimestamp: 0n,
          recentTimestampsAsc: [],
          nowSec,
        }),
      'E-1110',
      /u64/,
    );
    // MTP(11) median uses only the last 11 entries.
    const long = Array.from({ length: 30 }, (_, i) => BigInt(i * 10));
    expect(medianTimePast11(long)).toBe(BigInt(24 * 10)); // window = indices 19..29 → median 240
    expect(medianTimePast11([100n, 200n, 300n])).toBe(200n);
    expect(medianTimePast11([])).toBe(0n);
  });
});

describe('empty-block guard', () => {
  it('allows empty blocks while the mempool is empty, and rejects starvation once verified txs wait', () => {
    expect(() =>
      assertEmptyBlockAllowed({ bundleCount: 0, consecutiveEmptyBlocks: 1_000_000, verifiedPendingTxs: 0 }),
    ).not.toThrow();
    expect(() =>
      assertEmptyBlockAllowed({
        bundleCount: 0,
        consecutiveEmptyBlocks: EMPTY_BLOCK_STARVATION_LIMIT - 1,
        verifiedPendingTxs: 5,
      }),
    ).not.toThrow();
    // Non-empty blocks are always fine.
    expect(() =>
      assertEmptyBlockAllowed({
        bundleCount: 1,
        consecutiveEmptyBlocks: 99,
        verifiedPendingTxs: 5,
      }),
    ).not.toThrow();
    expectLecError(
      () =>
        assertEmptyBlockAllowed({
          bundleCount: 0,
          consecutiveEmptyBlocks: EMPTY_BLOCK_STARVATION_LIMIT,
          verifiedPendingTxs: 5,
        }),
      'E-1110',
      /EMPTY_BLOCK_GUARD/,
    );
  });
});

describe('canonical LECBLK1 block wire', () => {
  it('round-trips header + 0, 1 and 2 bundles', () => {
    const header = sampleHeader({ height: 7n, nonce: 9n });
    const b1 = new Uint8Array([1, 2, 3, 4]);
    const b2 = new Uint8Array(100).fill(0xab);
    for (const bundles of [[], [b1], [b1, b2]]) {
      const wire = encodeBlockWire(header, bundles);
      expect(wire.length).toBeLessThanOrEqual(MAX_BLOCK_BYTES);
      const parsed = parseBlockWire(wire);
      expect(parsed.header).toEqual(header);
      expect(toHex(parsed.headerBytes)).toBe(toHex(encodeLightPowHeader(header)));
      expect(parsed.bundles.map((b) => toHex(b))).toEqual(bundles.map((b) => toHex(b)));
      expect(parsed.totalBytes).toBe(wire.length);
    }
  });

  it('rejects wrong magic, truncation, bad trailer, trailing bytes, >2 bundles and oversized bodies', () => {
    const header = sampleHeader({ height: 7n, nonce: 9n });
    const wire = encodeBlockWire(header, [new Uint8Array([1, 2, 3])]);
    const badMagic = wire.slice();
    badMagic[0] = 0x58;
    expectLecError(() => parseBlockWire(badMagic), 'E-1103', /magic/);
    expectLecError(() => parseBlockWire(wire.subarray(0, 10)), 'E-1103', /truncated/);
    const badTrailer = wire.slice();
    badTrailer[badTrailer.length - 1] = badTrailer[badTrailer.length - 1]! ^ 0xff;
    expectLecError(() => parseBlockWire(badTrailer), 'E-1103', /block_len trailer/);
    // Insert a trailing byte before the trailer and fix the trailer → trailing-bytes rejection.
    const withTrailing = new Uint8Array(wire.length + 1);
    withTrailing.set(wire.subarray(0, wire.length - 4), 0);
    withTrailing[wire.length - 4] = 0x99;
    new DataView(withTrailing.buffer).setUint32(withTrailing.length - 4, withTrailing.length, true);
    expectLecError(() => parseBlockWire(withTrailing), 'E-1103', /trailing/);
    // 3 bundles → 413 E-1112 (MAX_BUNDLES_PER_BLOCK = 2).
    expectLecError(() => encodeBlockWire(header, [new Uint8Array(1), new Uint8Array(1), new Uint8Array(1)]), 'E-1112');
    // Bundle length overrun.
    const overrun = wire.slice();
    new DataView(overrun.buffer).setUint32(wire.length - 4 - 3 - 4, 10_000, true);
    expectLecError(() => parseBlockWire(overrun), 'E-1103');
    // Oversized body (> 64 KiB).
    expectLecError(() => parseBlockWire(new Uint8Array(MAX_BLOCK_BYTES + 1)), 'E-1106', /PAYLOAD_TOO_LARGE/);
  });
});

describe('validateHeaderAgainstTip + canonical header hash', () => {
  const nowSec = 1_800_000_000;

  function tip(): TipLike {
    return {
      ...zeroTip(),
      height: 3,
      hash: hashHex('tip-3'),
      timestamp: nowSec - 60,
    };
  }

  function params(h: LightPowHeader, t: TipLike = tip()) {
    return {
      header: h,
      tip: t,
      domain: { ...DOMAIN, networkId: 1, circuitVersion: 3 },
      recentTimestampsAsc: [BigInt(nowSec - 120), BigInt(nowSec - 60)],
      expectedTarget: EASY_TARGET,
      nowSec,
    };
  }

  it('accepts a valid mined header and returns the canonical BLAKE3 block hash', async () => {
    const base = headerForTip(tip(), {
      networkId: 1,
      circuitVersion: 3,
      target: EASY_TARGET,
      timestamp: BigInt(nowSec),
    });
    const mined = await mineHeader(base, DOMAIN);
    const res = validateHeaderAgainstTip(params(mined.header));
    expect(res.hash).toBe(mined.hashHex);
    expect(res.powHashHex).toBe(mined.hashHex);
    expect(res.target256).toBe((EASY_TARGET << 192n).toString());
    // canonicalHeaderHash recomputes the same hash from the bytes.
    expect(canonicalHeaderHash(mined.bytes, DOMAIN).hashHex).toBe(mined.hashHex);
  });

  it('rejects wrong network, circuit_version, target, roots, header height/prev_hash and future timestamps', async () => {
    const t = tip();
    const base = headerForTip(t, {
      networkId: 1,
      circuitVersion: 3,
      target: EASY_TARGET,
      timestamp: BigInt(nowSec),
    });
    const mined = await mineHeader(base, DOMAIN);
    // Wrong network id → E-1110.
    expectLecError(
      () => validateHeaderAgainstTip(params({ ...mined.header, networkId: 2 })),
      'E-1110',
      /network_id/,
    );
    // Wrong circuit version → E-1109.
    expectLecError(
      () => validateHeaderAgainstTip(params({ ...mined.header, circuitVersion: 2 })),
      'E-1109',
      /CIRCUIT_VERSION_MISMATCH/,
    );
    // target != LWMA expected → E-1110 (never "just check pow_hash < target").
    expectLecError(
      () => validateHeaderAgainstTip({ ...params(mined.header), expectedTarget: EASY_TARGET - 1n }),
      'E-1110',
      /expected_target/,
    );
    // Wrong root → E-1105 BAD_PARENT.
    const badRoot = { ...mined.header, noteRoot: bytes32('other-root') };
    expectLecError(() => validateHeaderAgainstTip(params(badRoot)), 'E-1105', /note_root/);
    // Wrong tree size → E-1105.
    expectLecError(
      () => validateHeaderAgainstTip(params({ ...mined.header, noteTreeSize: 5n })),
      'E-1105',
      /note_tree_size/,
    );
    // Wrong prev_hash → E-1105.
    expectLecError(
      () => validateHeaderAgainstTip(params({ ...mined.header, prevHash: bytes32('other-prev') })),
      'E-1105',
      /prev_hash/,
    );
    // Wrong height → E-1105.
    expectLecError(
      () => validateHeaderAgainstTip(params({ ...mined.header, height: 9n })),
      'E-1105',
      /header height/,
    );
    // Future-dated header → E-1110 (checked after target, so keep target valid).
    expectLecError(
      () =>
        validateHeaderAgainstTip(
          params({ ...mined.header, timestamp: BigInt(nowSec + MAX_FUTURE_DRIFT_SECONDS + 1) }),
        ),
      'E-1110',
      /future/,
    );
    // A future parent cannot be extended: timestamp > parent would exceed now + 90 s.
    const futureTip = { ...t, timestamp: nowSec + MAX_FUTURE_DRIFT_SECONDS + 100 };
    expectLecError(() => validateHeaderAgainstTip(params(mined.header, futureTip)), 'E-1110', /must exceed/);
  });
});
