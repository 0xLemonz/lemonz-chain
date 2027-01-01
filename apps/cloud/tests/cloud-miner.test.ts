import { describe, expect, it } from 'vitest';
import {
  MinerError,
  buildCandidateHeader,
  deriveNonceBase,
  loadPeerCards,
  parseWorkBody,
  postBlock,
  runMinerTick,
  solveBounded,
  tickIdFor,
  ewmaUpdate,
  type WorkInfo,
} from '../src/cloud-miner';
import {
  CLOUD_HEADER_VERSION,
  decodeLightPowHeader,
  encodeBlockWire,
  encodeLightPowHeader,
  parseBlockWire,
  powHash,
  verifyLightPow,
} from '../src/light-pow';
import {
  HASHES_PER_INVOCATION,
  CPU_GUARD_MS,
  MINER_NONCE_DOMAIN,
} from '../src/types';
import { blake3 } from '../src/blake3';
import { fromHex, sha256, toHex, utf8Encode } from '../src/crypto';
import { u64ToLE } from '../src/light-pow';
import {
  TEST_CHAIN,
  TEST_GENESIS,
  TEST_NETWORK,
  TEST_PVK,
  jsonRes,
  makeFetch,
  okWorkHeaders,
  signCard,
  workBody,
} from './helpers/peer-cards';
import type { SelectorPins } from '../src/peer-selector';

const NOW = 1_800_000_000;
const MINER_ID = '0123456789abcdef';
const SEED = new Uint8Array(32).fill(0x42);
const PINS: SelectorPins = {
  genesisHash: TEST_GENESIS,
  chainId: TEST_CHAIN,
  networkId: TEST_NETWORK,
  pvkSha256: TEST_PVK,
  circuitVersion: 3,
};
const ADDRESS = 'zu1cloudminer';

function domain() {
  return { genesisHash: TEST_GENESIS, chainId: TEST_CHAIN };
}

describe('cloud-miner — constants & nonce derivation', () => {
  it('locks HASHES_PER_INVOCATION=96, CPU_GUARD_MS=6 and MINER_NONCE_DOMAIN', () => {
    expect(HASHES_PER_INVOCATION).toBe(96);
    expect(CPU_GUARD_MS).toBe(6);
    expect(MINER_NONCE_DOMAIN).toBe('LEC_MINER_NONCE_V1');
  });

  it('deriveNonceBase: BLAKE3("LEC_MINER_NONCE_V1" ‖ seed ‖ height_le64 ‖ prev_hash ‖ tick_id_le64)[0..8] LE', () => {
    const prev = '33'.repeat(32);
    const base = deriveNonceBase(SEED, 7, prev, 12345);
    const dom = utf8Encode('LEC_MINER_NONCE_V1');
    const input = new Uint8Array(dom.length + 32 + 8 + 32 + 8);
    let off = 0;
    input.set(dom, off);
    off += dom.length;
    input.set(SEED, off);
    off += 32;
    input.set(u64ToLE(7n), off);
    off += 8;
    input.set(fromHex(prev), off);
    off += 32;
    input.set(u64ToLE(12345n), off);
    const digest = blake3(input);
    let expected = 0n;
    for (let i = 7; i >= 0; i--) expected = (expected << 8n) | BigInt(digest[i]!);
    expect(base).toBe(expected);
    // Deterministic for identical inputs.
    expect(deriveNonceBase(SEED, 7, prev, 12345)).toBe(base);
    // Never repeats across seed / height / prev_hash / tick_id.
    expect(deriveNonceBase(new Uint8Array(32).fill(0x43), 7, prev, 12345)).not.toBe(base);
    expect(deriveNonceBase(SEED, 8, prev, 12345)).not.toBe(base);
    expect(deriveNonceBase(SEED, 7, '44'.repeat(32), 12345)).not.toBe(base);
    expect(deriveNonceBase(SEED, 7, prev, 12346)).not.toBe(base);
  });

  it('deriveNonceBase without MINER_SECRET_SEED falls back to 8 random bytes (injectable rng)', () => {
    const rng = () => new Uint8Array([1, 2, 3, 4, 5, 6, 7, 8]);
    expect(deriveNonceBase(null, 7, '33'.repeat(32), 1, rng)).toBe(0x0807060504030201n);
    const a = deriveNonceBase(null, 7, '33'.repeat(32), 1);
    const b = deriveNonceBase(null, 7, '33'.repeat(32), 1);
    expect(typeof a).toBe('bigint');
    expect(a).not.toBe(b); // crypto.getRandomValues fallback
  });

  it('deriveNonceBase rejects a wrong-length seed', () => {
    expect(() => deriveNonceBase(new Uint8Array(16), 1, '33'.repeat(32), 1)).toThrow(MinerError);
  });

  it('tickIdFor = floor(nowSec / period) and ewmaUpdate is additive', () => {
    expect(tickIdFor(179)).toBe(2);
    expect(tickIdFor(180)).toBe(3);
    expect(tickIdFor(180, 30)).toBe(6);
    expect(ewmaUpdate(0, 1, 0.25)).toBe(0.25);
    expect(ewmaUpdate(0.5, 1, 0.25)).toBe(0.625);
  });
});

describe('cloud-miner — work body & header', () => {
  it('parseWorkBody validates all fields pre-hash (target ∈ (0,2^52], next_height=height+1, hex, timestamp)', () => {
    const w = parseWorkBody(workBody(NOW), NOW);
    expect(w.height).toBe(0);
    expect(w.next_height).toBe(1);
    expect(w.expected_target).toBe(String(1n << 52n));
    const bad = (over: Record<string, unknown>) => () => parseWorkBody(workBody(NOW, over), NOW);
    expect(bad({ expected_target: '0' })).toThrow(/expected_target/);
    expect(bad({ expected_target: String((1n << 52n) + 1n) })).toThrow(/expected_target/);
    expect(bad({ expected_target: 'abc' })).toThrow(/expected_target/);
    expect(bad({ next_height: 2 })).toThrow(/next_height/);
    expect(bad({ hash: 'zz' })).toThrow(/hash/);
    expect(bad({ prev_hash: '11' })).toThrow(/prev_hash/);
    expect(bad({ note_root: 'nope' })).toThrow(/note_root/);
    expect(bad({ circuit_version: 0 })).toThrow(/circuit_version/);
    expect(bad({ timestamp: NOW + 1000 })).toThrow(MinerError);
    expect(() => parseWorkBody(null, NOW)).toThrow(MinerError);
  });

  it('parseWorkBody never defaults network_id silently: missing requires a pin; invalid/out-of-range/mismatch throw BAD_WORK (#603)', () => {
    const withoutNetwork = workBody(NOW, { network_id: undefined });
    expect(() => parseWorkBody(withoutNetwork, NOW)).toThrow(MinerError);
    try {
      parseWorkBody(withoutNetwork, NOW);
      throw new Error('expected parseWorkBody to throw');
    } catch (err) {
      expect(err).toBeInstanceOf(MinerError);
      expect((err as MinerError).code).toBe('BAD_WORK');
    }
    // Omitted network_id is accepted ONLY when a pinned networkId is supplied, and the pin is used.
    const pinned = parseWorkBody(withoutNetwork, NOW, { networkId: 7 });
    expect(pinned.network_id).toBe(7);
    expect(buildCandidateHeader(pinned, { address: ADDRESS, nowSec: NOW }).networkId).toBe(7);
    // Invalid network_id values fail closed.
    const bad = (over: Record<string, unknown>) => () => parseWorkBody(workBody(NOW, over), NOW, { networkId: 1 });
    expect(bad({ network_id: '1' })).toThrow(/network_id/);
    expect(bad({ network_id: -1 })).toThrow(/network_id/);
    expect(bad({ network_id: 256 })).toThrow(/network_id/);
    expect(bad({ network_id: 1.5 })).toThrow(/network_id/);
    expect(bad({ network_id: null })).toThrow(/network_id/);
    expect(bad({ network_id: 2 })).toThrow(/network_id/);
    // Missing network_id with an invalid pinned network id also fails closed.
    expect(() => parseWorkBody(withoutNetwork, NOW, { networkId: Number.NaN })).toThrow(/network_id/);
  });

  it('buildCandidateHeader mirrors the byoc-miner header rules (timestamp = max(now, parent+1), ≤ now+90)', () => {
    const work = parseWorkBody(workBody(NOW, { timestamp: NOW - 5 }), NOW);
    const h = buildCandidateHeader(work, { address: ADDRESS, nowSec: NOW });
    expect(h.version).toBe(CLOUD_HEADER_VERSION);
    expect(h.networkId).toBe(1);
    expect(h.height).toBe(1n);
    expect(h.prevHash).toEqual(fromHex(work.hash));
    expect(h.timestamp).toBe(BigInt(NOW));
    expect(h.target).toBe(1n << 52n);
    expect(h.nonce).toBe(0n);
    expect(encodeLightPowHeader(h)).toHaveLength(316);
    // Parent timestamp in the future (but within drift): timestamp = parent + 1.
    const work2 = parseWorkBody(workBody(NOW, { timestamp: NOW + 10 }), NOW);
    expect(buildCandidateHeader(work2, { address: ADDRESS, nowSec: NOW }).timestamp).toBe(BigInt(NOW + 11));
    // Parent timestamp > now + 90 ⇒ CLOCK_SKEW.
    const work3 = parseWorkBody(workBody(NOW, { timestamp: NOW + 200 }), undefined);
    expect(() => buildCandidateHeader(work3, { address: ADDRESS, nowSec: NOW })).toThrow(/CLOCK_SKEW/);
  });

  it('buildCandidateHeader uses precomputed MINER_PK / PAYOUT_ADDR_HASH verbatim (one-tap deploy uploads only hashes)', () => {
    const work = parseWorkBody(workBody(NOW), NOW);
    const minerPkHex = toHex(sha256(utf8Encode(`LEC_BYOC_MINER_PK:${ADDRESS}`)));
    const payoutAddrHashHex = toHex(sha256(utf8Encode(`LEC_BYOC_PAYOUT:${ADDRESS}`)));
    const derived = buildCandidateHeader(work, { address: ADDRESS, nowSec: NOW });
    const hashed = buildCandidateHeader(work, {
      address: 'cloud-miner',
      nowSec: NOW,
      minerPkHex,
      payoutAddrHashHex,
    });
    expect(hashed.minerPk).toEqual(derived.minerPk);
    expect(hashed.payoutAddrHash).toEqual(derived.payoutAddrHash);
    // Header bytes are byte-identical to the raw-address path.
    expect(encodeLightPowHeader(hashed)).toEqual(encodeLightPowHeader(derived));
    // A malformed precomputed digest fails closed instead of silently hashing the placeholder.
    expect(() =>
      buildCandidateHeader(work, { address: 'cloud-miner', nowSec: NOW, minerPkHex: 'zz', payoutAddrHashHex }),
    ).toThrow(/MINER_PK/);
    expect(() =>
      buildCandidateHeader(work, { address: 'cloud-miner', nowSec: NOW, minerPkHex, payoutAddrHashHex: 'ab' }),
    ).toThrow(/PAYOUT_ADDR_HASH/);
  });
});

describe('cloud-miner — solveBounded (96 hashes / 6 ms guard / pure BLAKE3)', () => {
  it('finds a real solution and the hash equals BLAKE3("LEC_LPOW_V1" ‖ …) < target<<192 (no SHA-256)', () => {
    const work = parseWorkBody(workBody(NOW), NOW);
    const header = buildCandidateHeader(work, { address: ADDRESS, nowSec: NOW });
    const headerBytes = encodeLightPowHeader(header);
    // Easy 255-bit target so a solution is found within the 96-hash budget.
    const targetU256 = 1n << 255n;
    const res = solveBounded({
      maxHashes: 96,
      deadlineMs: 6,
      nonceBase: 0n,
      nowMs: () => 0,
      solveStartMs: 0,
      targetU256,
      headerBytes,
      domain: domain(),
    });
    expect(res.found).toBe(true);
    expect(res.stoppedBy).toBe('found');
    expect(res.nonce).toBeDefined();
    expect(res.hashes).toBeLessThanOrEqual(96);
    // Independent recomputation with the BLAKE3 Light-PoW domain.
    const expectedHash = powHash(headerBytes, res.nonce!, domain());
    expect(toHex(res.hash!)).toBe(toHex(expectedHash));
    expect(BigInt(`0x${toHex(expectedHash)}`)).toBeLessThan(targetU256);
  });

  it('never exceeds 96 hashes even when asked for 10,000 (hard cap) and reports stoppedBy=budget', () => {
    const header = buildCandidateHeader(parseWorkBody(workBody(NOW), NOW), { address: ADDRESS, nowSec: NOW });
    const res = solveBounded({
      maxHashes: 10_000,
      deadlineMs: 6,
      nonceBase: 0n,
      nowMs: () => 0, // never advances ⇒ deadline never fires
      solveStartMs: 0,
      targetU256: 0n, // impossible
      headerBytes: encodeLightPowHeader(header),
      domain: domain(),
    });
    expect(res.found).toBe(false);
    expect(res.hashes).toBe(96);
    expect(res.stoppedBy).toBe('budget');
  });

  it('CPU guard: stops at the first 16-hash check after 6 ms from solveStartMs (stoppedBy=deadline)', () => {
    const header = buildCandidateHeader(parseWorkBody(workBody(NOW), NOW), { address: ADDRESS, nowSec: NOW });
    let t = 0;
    const nowMs = () => {
      const v = t;
      t += 1;
      return v;
    };
    const res = solveBounded({
      maxHashes: 96,
      deadlineMs: 6,
      nonceBase: 0n,
      nowMs,
      solveStartMs: 0,
      targetU256: 0n,
      headerBytes: encodeLightPowHeader(header),
      domain: domain(),
    });
    // top check t=0 (<6); checks at i=16 (t=1), 32 (t=2), 48 (t=3), 64 (t=4), 80 (t=5) all < 6 → runs all 96.
    expect(res.stoppedBy).toBe('budget');
    expect(res.hashes).toBe(96);

    // A slow clock (1 ms per check) hits the guard at i=64 (t=5 ≥ 6? no: i=80 t=6 ≥ 6) → hashes=80.
    let slow = 0;
    const slowNow = () => {
      const v = slow;
      slow += 2; // 2 ms per call: top 0, i=16 → 2, i=32 → 4, i=48 → 6 ≥ 6 stop
      return v;
    };
    const res2 = solveBounded({
      maxHashes: 96,
      deadlineMs: 6,
      nonceBase: 0n,
      nowMs: slowNow,
      solveStartMs: 0,
      targetU256: 0n,
      headerBytes: encodeLightPowHeader(header),
      domain: domain(),
    });
    expect(res2.stoppedBy).toBe('deadline');
    expect(res2.hashes).toBe(48);
    expect(res2.hashes).toBeLessThan(96);
  });

  it('deadlineMs is hard-capped at 6 ms and a solve already past its 6 ms solve budget hashes zero times', () => {
    const header = buildCandidateHeader(parseWorkBody(workBody(NOW), NOW), { address: ADDRESS, nowSec: NOW });
    const res = solveBounded({
      maxHashes: 96,
      deadlineMs: 1_000, // clamped to 6
      nonceBase: 0n,
      nowMs: () => 5_999,
      solveStartMs: 0,
      targetU256: 0n,
      headerBytes: encodeLightPowHeader(header),
      domain: domain(),
    });
    expect(res.hashes).toBe(0);
    expect(res.stoppedBy).toBe('deadline');

    // 6 ms elapsed at tick start (e.g. slow probe/parse) ⇒ zero hashes.
    const res2 = solveBounded({
      maxHashes: 96,
      deadlineMs: 6,
      nonceBase: 0n,
      nowMs: () => 6,
      solveStartMs: 0,
      targetU256: 0n,
      headerBytes: encodeLightPowHeader(header),
      domain: domain(),
    });
    expect(res2.hashes).toBe(0);
    expect(res2.stoppedBy).toBe('deadline');
  });

  it('CPU guard is measured from solveStartMs (instant solving begins), not the tick/epoch start — 500 ms fetch regression', () => {
    const header = buildCandidateHeader(parseWorkBody(workBody(NOW), NOW), { address: ADDRESS, nowSec: NOW });
    const headerBytes = encodeLightPowHeader(header);
    // Solve begins 500 ms into the tick (after the ~500 ms /v1/work fetch) with a frozen clock:
    // the full 96-hash budget still runs and elapsedMs is measured from solveStartMs (= 0).
    const res = solveBounded({
      maxHashes: 96,
      deadlineMs: 6,
      nonceBase: 0n,
      nowMs: () => 500,
      solveStartMs: 500,
      targetU256: 0n,
      headerBytes,
      domain: domain(),
    });
    expect(res.stoppedBy).toBe('budget');
    expect(res.hashes).toBe(96);
    expect(res.elapsedMs).toBe(0);

    // A slow solve (2 ms per check) starting at 500 ms still hits the 6 ms guard at 48 hashes.
    let slow = 500;
    const slowNow = () => {
      const v = slow;
      slow += 2;
      return v;
    };
    const res2 = solveBounded({
      maxHashes: 96,
      deadlineMs: 6,
      nonceBase: 0n,
      nowMs: slowNow,
      solveStartMs: 500,
      targetU256: 0n,
      headerBytes,
      domain: domain(),
    });
    expect(res2.stoppedBy).toBe('deadline');
    expect(res2.hashes).toBe(48);
  });
});

/** Find a deterministic tickId+nowSec where the real 2^52 target produces a solution within 96 hashes. */
function findWinningTick(baseNow: number): { nowSec: number; work: Record<string, unknown>; seed: Uint8Array } {
  const seed = new Uint8Array(32).fill(0x42);
  for (let i = 0; i < 4000; i++) {
    const nowSec = baseNow + i * 60;
    const wb = workBody(nowSec, { timestamp: nowSec - 5 });
    const work = parseWorkBody(wb, nowSec);
    const header = buildCandidateHeader(work, { address: ADDRESS, nowSec });
    const res = solveBounded({
      maxHashes: 96,
      deadlineMs: 6,
      nonceBase: deriveNonceBase(seed, work.height, work.hash, tickIdFor(nowSec)),
      nowMs: () => 0,
      solveStartMs: 0,
      targetU256: header.target << 192n,
      headerBytes: encodeLightPowHeader(header),
      domain: domain(),
    });
    if (res.found) return { nowSec, work: wb, seed };
  }
  throw new Error('could not find a winning tick within 4000 candidates');
}

describe('cloud-miner — runMinerTick orchestration', () => {
  const win = findWinningTick(NOW);

  it('no valid node ⇒ idle tick with zero hashes and zero fetches', async () => {
    const { fetchImpl, calls } = makeFetch(() => {
      throw new Error('must not fetch');
    });
    const res = await runMinerTick({
      pins: PINS,
      cards: [],
      minerId: MINER_ID,
      seed: SEED,
      payoutAddress: ADDRESS,
      nowSec: NOW,
      nowMs: () => 0,
      fetchImpl,
    });
    expect(res.outcome).toBe('no_node');
    expect(res.hashes).toBe(0);
    expect(res.probes).toBe(0);
    expect(calls).toHaveLength(0);
  });

  it('not found ⇒ exactly 96 hashes, GET /v1/work once, zero POST /v1/block', async () => {
    const card = await signCard({ now: NOW });
    const { fetchImpl, calls } = makeFetch((url, init) => {
      if (url.endsWith('/v1/work')) return jsonRes(workBody(NOW), { headers: okWorkHeaders() });
      throw new Error(`unexpected ${init?.method} ${url}`);
    });
    const res = await runMinerTick({
      pins: PINS,
      cards: [card],
      minerId: MINER_ID,
      seed: SEED,
      payoutAddress: ADDRESS,
      nowSec: NOW,
      nowMs: () => 0,
      fetchImpl,
    });
    expect(res.outcome).toBe('not_found');
    expect(res.found).toBe(false);
    expect(res.hashes).toBe(96);
    expect(res.stoppedBy).toBe('budget');
    expect(res.probes).toBe(1);
    expect(calls.map((c) => c.url)).toEqual([`${card.url}/v1/work`]);
  });

  it('regression: a 500 ms /v1/work fetch does NOT consume the 6 ms CPU solve guard — still hashes 96 (elapsedMs=500)', async () => {
    const card = await signCard({ now: NOW });
    let clock = 0;
    const { fetchImpl } = makeFetch((url) => {
      if (url.endsWith('/v1/work')) {
        clock += 500; // ~500 ms network round-trip to /v1/work
        return jsonRes(workBody(NOW), { headers: okWorkHeaders() });
      }
      throw new Error(`unexpected ${url}`);
    });
    const res = await runMinerTick({
      pins: PINS,
      cards: [card],
      minerId: MINER_ID,
      seed: SEED,
      payoutAddress: ADDRESS,
      nowSec: NOW,
      nowMs: () => clock,
      fetchImpl,
    });
    expect(res.outcome).toBe('not_found');
    expect(res.hashes).toBe(96);
    expect(res.stoppedBy).toBe('budget');
    // Total tick elapsedMs stays observable (from tick start), while the solve budget started at 500 ms.
    expect(res.elapsedMs).toBe(500);
  });

  it('found ⇒ POSTs a canonical LECBLK1 wire with AbortSignal/redirect:error/X-LEC-Miner-Id and returns submitted', async () => {
    const card = await signCard({ now: win.nowSec });
    const posted: { url: string; init?: RequestInit; wire?: Uint8Array }[] = [];
    const { fetchImpl } = makeFetch(async (url, init) => {
      if (url.endsWith('/v1/work')) return jsonRes(win.work, { headers: okWorkHeaders() });
      if (url.endsWith('/v1/block')) {
        const body = init!.body as Uint8Array | BodyInit;
        const wire = body instanceof Uint8Array ? new Uint8Array(body) : new Uint8Array(await new Response(body).arrayBuffer());
        posted.push({ url, init, wire });
        return jsonRes({ ok: true, status: 'accepted', height: 1 }, { status: 202, headers: okWorkHeaders() });
      }
      throw new Error(`unexpected ${url}`);
    });
    const res = await runMinerTick({
      pins: PINS,
      cards: [card],
      minerId: MINER_ID,
      seed: win.seed,
      payoutAddress: ADDRESS,
      nowSec: win.nowSec,
      nowMs: () => 0,
      fetchImpl,
    });
    expect(res.outcome).toBe('submitted');
    expect(res.found).toBe(true);
    expect(res.height).toBe(0);
    expect(res.hash).toMatch(/^[0-9a-f]{64}$/);
    expect(res.nonce).toMatch(/^\d+$/);
    expect(posted).toHaveLength(1);
    const p = posted[0]!;
    expect(p.url).toBe(`${card.url}/v1/block`);
    expect(p.init!.method).toBe('POST');
    expect(p.init!.redirect).toBe('error');
    expect(p.init!.credentials).toBe('omit');
    expect(p.init!.signal).toBeInstanceOf(AbortSignal);
    expect((p.init!.headers as Record<string, string>)['X-LEC-Miner-Id']).toBe(MINER_ID);
    expect((p.init!.headers as Record<string, string>)['content-type']).toBe('application/lec-block');
    // The posted wire is a real LECBLK1 block that passes Light-PoW verification.
    const parsed = parseBlockWire(p.wire!);
    expect(parsed.header.height).toBe(1n);
    expect(parsed.header.nonce).toBe(BigInt(res.nonce!));
    expect(parsed.bundles).toHaveLength(0);
    const ver = verifyLightPow(parsed.header, parsed.headerBytes, domain());
    expect(ver.powHashHex).toBe(res.hash);
    expect(ver.target256).toBe(parsed.header.target << 192n);
    expect(decodeLightPowHeader(parsed.headerBytes).nonce).toBe(BigInt(res.nonce!));
    // Reduction of the encoded wire round-trips identically.
    expect(toHex(encodeBlockWire(parsed.header, []))).toBe(toHex(p.wire!));
  });

  it('one-tap hash-only payout (MINER_PK + PAYOUT_ADDR_HASH) yields the same header identities as the raw address', async () => {
    const card = await signCard({ now: win.nowSec });
    const posted: Uint8Array[] = [];
    const { fetchImpl } = makeFetch(async (url, init) => {
      if (url.endsWith('/v1/work')) return jsonRes(win.work, { headers: okWorkHeaders() });
      if (url.endsWith('/v1/block')) {
        posted.push(new Uint8Array(init!.body as Uint8Array));
        return jsonRes({ ok: true, status: 'accepted', height: 1 }, { status: 202, headers: okWorkHeaders() });
      }
      throw new Error(`unexpected ${url}`);
    });
    const minerPkHex = toHex(sha256(utf8Encode(`LEC_BYOC_MINER_PK:${ADDRESS}`)));
    const payoutAddrHashHex = toHex(sha256(utf8Encode(`LEC_BYOC_PAYOUT:${ADDRESS}`)));
    const res = await runMinerTick({
      pins: PINS,
      cards: [card],
      minerId: MINER_ID,
      seed: win.seed,
      payoutAddress: 'cloud-miner',
      minerPkHex,
      payoutAddrHashHex,
      nowSec: win.nowSec,
      nowMs: () => 0,
      fetchImpl,
    });
    expect(res.outcome).toBe('submitted');
    expect(posted).toHaveLength(1);
    const parsed = parseBlockWire(posted[0]!);
    expect(toHex(parsed.header.minerPk)).toBe(minerPkHex);
    expect(toHex(parsed.header.payoutAddrHash)).toBe(payoutAddrHashHex);
  });

  it('POST 503 ⇒ failover to the next node in the same tick (max 3 node attempts)', async () => {
    const cards = await Promise.all(
      [1, 2, 3].map((i) => signCard({ overrides: { url: `https://n${i}fail.example.org` }, now: win.nowSec })),
    );
    let blockPosts = 0;
    const { fetchImpl, calls } = makeFetch((url) => {
      if (url.endsWith('/v1/work')) return jsonRes(win.work, { headers: okWorkHeaders() });
      if (url.endsWith('/v1/block')) {
        blockPosts += 1;
        if (blockPosts === 1) return jsonRes({ error: { lec_code: 'E-1102' } }, { status: 503, headers: okWorkHeaders({ 'x-lec-load': 'limit' }) });
        return jsonRes({ ok: true, status: 'accepted' }, { status: 202, headers: okWorkHeaders() });
      }
      throw new Error(url);
    });
    const res = await runMinerTick({
      pins: PINS,
      cards,
      minerId: MINER_ID,
      seed: win.seed,
      payoutAddress: ADDRESS,
      nowSec: win.nowSec,
      nowMs: () => 0,
      fetchImpl,
    });
    expect(res.outcome).toBe('submitted');
    expect(res.nodesTried).toBe(2);
    expect(blockPosts).toBe(2);
    expect(res.excluded).toHaveLength(1);
    expect(calls.filter((c) => c.url.endsWith('/v1/block'))).toHaveLength(2);
  });

  it('POST 409 E-1105 (stale parent) ends the tick without failover', async () => {
    const card = await signCard({ now: win.nowSec });
    let posts = 0;
    const { fetchImpl } = makeFetch((url) => {
      if (url.endsWith('/v1/work')) return jsonRes(win.work, { headers: okWorkHeaders() });
      posts += 1;
      return jsonRes({ error: { lec_code: 'E-1105' } }, { status: 409, headers: okWorkHeaders() });
    });
    const res = await runMinerTick({
      pins: PINS,
      cards: [card],
      minerId: MINER_ID,
      seed: win.seed,
      payoutAddress: ADDRESS,
      nowSec: win.nowSec,
      nowMs: () => 0,
      fetchImpl,
    });
    expect(res.outcome).toBe('stale');
    expect(res.nodesTried).toBe(1);
    expect(posts).toBe(1);
  });

  it('every node returning 503 ⇒ failover_exhausted after exactly 3 node attempts', async () => {
    const cards = await Promise.all(
      [1, 2, 3, 4].map((i) => signCard({ overrides: { url: `https://x${i}.example.org` }, now: win.nowSec })),
    );
    const { fetchImpl, calls } = makeFetch((url) => {
      if (url.endsWith('/v1/work')) return jsonRes(win.work, { headers: okWorkHeaders() });
      return jsonRes({ error: { lec_code: 'E-1102' } }, { status: 503, headers: okWorkHeaders({ 'x-lec-load': 'limit' }) });
    });
    const res = await runMinerTick({
      pins: PINS,
      cards,
      minerId: MINER_ID,
      seed: win.seed,
      payoutAddress: ADDRESS,
      nowSec: win.nowSec,
      nowMs: () => 0,
      fetchImpl,
    });
    expect(res.outcome).toBe('failover_exhausted');
    expect(res.nodesTried).toBe(3);
    expect(calls.filter((c) => c.url.endsWith('/v1/block'))).toHaveLength(3);
  });

  it('POST timeout/network error ⇒ failover decision (status null ⇒ failover)', async () => {
    const card = await signCard({ now: win.nowSec });
    const { fetchImpl } = makeFetch((url) => {
      if (url.endsWith('/v1/work')) return jsonRes(win.work, { headers: okWorkHeaders() });
      return Promise.reject(Object.assign(new Error('timeout'), { name: 'TimeoutError' }));
    });
    const res = await runMinerTick({
      pins: PINS,
      cards: [card],
      minerId: MINER_ID,
      seed: win.seed,
      payoutAddress: ADDRESS,
      nowSec: win.nowSec,
      nowMs: () => 0,
      fetchImpl,
    });
    expect(res.outcome).toBe('failover_exhausted');
    expect(res.nodesTried).toBe(1);
  });

  it('postBlock maps 429 / 503 / 409 codes and load headers', async () => {
    const wire = new Uint8Array([1, 2, 3]);
    const r429 = await postBlock(
      'https://node.example.org',
      wire,
      MINER_ID,
      { fetchImpl: async () => jsonRes({ error: { lec_code: 'E-1101' } }, { status: 429, headers: { 'x-lec-load': 'ok', 'retry-after': '12' } }) },
    );
    expect(r429).toMatchObject({ status: 429, ok: false, errorCode: 'E-1101', retryAfterSeconds: 12 });
    const r302 = await postBlock('https://node.example.org', wire, MINER_ID, {
      fetchImpl: async () => new Response(null, { status: 302 }),
    });
    expect(r302.status).toBe(302);
  });
});

describe('cloud-miner — loadPeerCards registry SSRF guard (#604)', () => {
  it('rejects unsafe PEERS_REGISTRY_URL values before any fetch and falls back to PEERS_JSON', async () => {
    const envCards = [{ marker: 'env-card' }];
    for (const bad of [
      'http://peers.example.org/peers.json',
      'https://127.0.0.1/peers.json',
      'https://169.254.169.254/latest/meta-data',
      'https://localhost/peers.json',
      'https://registry.internal/peers.json',
      'https://peers.example.org/peers.js',
      'not a url',
    ]) {
      const calls: string[] = [];
      const out = await loadPeerCards(
        { PEERS_JSON: JSON.stringify(envCards), PEERS_REGISTRY_URL: bad },
        {
          refresh: true,
          fetchImpl: async (url) => {
            calls.push(url);
            return jsonRes([{ marker: 'remote' }]);
          },
        },
      );
      expect(calls, bad).toHaveLength(0);
      expect(out, bad).toEqual(envCards);
    }
  });

  it('fetches a valid https registry URL (including a data path) only when refresh=true', async () => {
    const calls: string[] = [];
    const out = await loadPeerCards(
      { PEERS_JSON: '[]', PEERS_REGISTRY_URL: 'https://peers.example.org/peers.json' },
      {
        refresh: true,
        fetchImpl: async (url) => {
          calls.push(url);
          return jsonRes([{ marker: 'remote' }]);
        },
      },
    );
    expect(calls).toEqual(['https://peers.example.org/peers.json']);
    expect(out).toEqual([{ marker: 'remote' }]);

    const calls2: string[] = [];
    await loadPeerCards(
      { PEERS_JSON: '[]', PEERS_REGISTRY_URL: 'https://peers.example.org/peers.json' },
      {
        refresh: false,
        fetchImpl: async (url) => {
          calls2.push(url);
          return jsonRes([{ marker: 'remote' }]);
        },
      },
    );
    expect(calls2).toHaveLength(0);
  });
});
