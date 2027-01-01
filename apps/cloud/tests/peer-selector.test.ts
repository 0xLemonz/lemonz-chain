import { describe, expect, it, vi } from 'vitest';
import {
  assertAllowedPeerOrigin,
  assertAllowedRegistryUrl,
  computeRankScore,
  ewmaPenalty,
  isHttpsOrigin,
  parseQuotaHeader,
  probeWork,
  rankCandidates,
  selectWorkNode,
  shouldFailover,
  validateWorkBody,
  weightedNoise,
  type SelectorPins,
} from '../src/peer-selector';
import { toHex, utf8Encode } from '../src/crypto';
import { MAX_FUTURE_DRIFT_SECONDS } from '../src/light-pow';
import { MAX_WORK_RESPONSE_BYTES } from '../src/types';
import type { PeerCard } from '../src/peer-card';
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

const NOW = 1_800_000_000;
const MINER_ID = '0123456789abcdef';
const PINS: SelectorPins = {
  genesisHash: TEST_GENESIS,
  chainId: TEST_CHAIN,
  networkId: TEST_NETWORK,
  pvkSha256: TEST_PVK,
  circuitVersion: 3,
};

function helloFetch(body = workBody(NOW)) {
  return makeFetch(() => jsonRes(body, { headers: okWorkHeaders() }));
}

describe('peer-selector — header parsing & SSRF/origin guards', () => {
  it('parseQuotaHeader parses read/write/req/solo/reset and maxPct; malformed ⇒ null', () => {
    expect(parseQuotaHeader('read=1;write=2;req=3;solo=4;reset=123')).toEqual({
      read: 1,
      write: 2,
      req: 3,
      solo: 4,
      reset: 123,
      // P0-1: solo stays parsed/exposed but is excluded from maxPct (account-wide load).
      maxPct: 3,
    });
    expect(parseQuotaHeader('read=10;write=60;req=5;solo=99;reset=9')?.maxPct).toBe(60);
    expect(parseQuotaHeader('read=10;write=60;req=5;solo=99;reset=9')?.solo).toBe(99);
    expect(parseQuotaHeader('read=1;write=2;req=3;reset=4')).toBeNull(); // solo missing ⇒ fail-closed
    expect(parseQuotaHeader('read=abc;write=2;req=3;solo=4;reset=5')).toBeNull();
    expect(parseQuotaHeader('read=101;write=2;req=3;solo=4;reset=5')).toBeNull();
    expect(parseQuotaHeader(null)).toBeNull();
    expect(parseQuotaHeader('')).toBeNull();
  });

  it('isHttpsOrigin + assertAllowedPeerOrigin reject non-https, credentials, path, port and IP literals', () => {
    expect(isHttpsOrigin('https://lec-node.example.workers.dev')).toBe(true);
    expect(isHttpsOrigin('https://lec-node.example.workers.dev/')).toBe(true);
    expect(isHttpsOrigin('http://lec-node.example.workers.dev')).toBe(false);
    expect(isHttpsOrigin('https://lec-node.example.workers.dev/v1/work')).toBe(false);
    expect(isHttpsOrigin('https://user:pass@lec-node.example.workers.dev')).toBe(false);
    expect(isHttpsOrigin('https://lec-node.example.workers.dev?x=1')).toBe(false);
    expect(isHttpsOrigin('https://lec-node.example.workers.dev#frag')).toBe(false);
    // Public IP literals are rejected for PeerCards; forbidden IPs are named as SSRF.
    expect(() => assertAllowedPeerOrigin('https://93.184.216.34')).toThrow(/IP literal|SSRF/);
    expect(() => assertAllowedPeerOrigin('https://127.0.0.1')).toThrow(/SSRF|IP literal/);
    expect(() => assertAllowedPeerOrigin('https://[::1]')).toThrow(/SSRF|IP literal/);
    expect(() => assertAllowedPeerOrigin('https://[::ffff:127.0.0.1]')).toThrow(/SSRF|IP literal/);
    expect(() => assertAllowedPeerOrigin('https://[::ffff:8.8.8.8]')).toThrow(/SSRF|IP literal/);
    expect(() => assertAllowedPeerOrigin('https://[2002:7f00:1::1]')).toThrow(/SSRF|IP literal/); // 6to4
    expect(() => assertAllowedPeerOrigin('https://[2001:0:4136:e378:8000:63bf:3fff:fdd2]')).toThrow(/SSRF|IP literal/); // Teredo
    expect(() => assertAllowedPeerOrigin('https://169.254.169.254')).toThrow(/SSRF|IP literal/);
    expect(() => assertAllowedPeerOrigin('https://10.0.0.5')).toThrow(/SSRF|IP literal/);
    expect(() => assertAllowedPeerOrigin('https://100.64.0.1')).toThrow(/SSRF|IP literal/);
    expect(() => assertAllowedPeerOrigin('https://localhost')).toThrow();
    expect(() => assertAllowedPeerOrigin('https://node.example.org:8443')).toThrow();
    expect(() => assertAllowedPeerOrigin('https://node.example.org/.wasm')).toThrow();
  });

  it('assertAllowedRegistryUrl allows an https data path but blocks http, credentials, ports, IP literals, internal hosts and script paths', () => {
    expect(assertAllowedRegistryUrl('https://peers.example.org/peers.json').toString()).toBe(
      'https://peers.example.org/peers.json',
    );
    expect(assertAllowedRegistryUrl('https://peers.example.org').toString()).toBe('https://peers.example.org/');
    expect(() => assertAllowedRegistryUrl('http://peers.example.org/peers.json')).toThrow();
    expect(() => assertAllowedRegistryUrl('https://user:pass@peers.example.org/peers.json')).toThrow();
    expect(() => assertAllowedRegistryUrl('https://peers.example.org:8443/peers.json')).toThrow();
    expect(() => assertAllowedRegistryUrl('https://93.184.216.34/peers.json')).toThrow(/SSRF|IP literal/);
    expect(() => assertAllowedRegistryUrl('https://127.0.0.1/peers.json')).toThrow();
    expect(() => assertAllowedRegistryUrl('https://[::1]/peers.json')).toThrow();
    expect(() => assertAllowedRegistryUrl('https://169.254.169.254/latest/meta-data')).toThrow();
    expect(() => assertAllowedRegistryUrl('https://localhost/peers.json')).toThrow();
    expect(() => assertAllowedRegistryUrl('https://registry.internal/peers.json')).toThrow();
    expect(() => assertAllowedRegistryUrl('https://peers.example.org/peers.js')).toThrow();
  });
});

describe('peer-selector — anti-spoof weighted-random ranking', () => {
  it('weightedNoise is HMAC-SHA256 based, deterministic per 5-min bucket and in [0,1)', async () => {
    const nodeId = '55'.repeat(32);
    const a = await weightedNoise(MINER_ID, nodeId, 300);
    const b = await weightedNoise(MINER_ID, nodeId, 599);
    const c = await weightedNoise(MINER_ID, nodeId, 600);
    expect(a).toBe(b); // same floor(now/300) bucket
    expect(a).not.toBe(c); // next 5-min bucket ⇒ new noise
    expect(a).toBeGreaterThanOrEqual(0);
    expect(a).toBeLessThan(1);
    // Independent manual HMAC-SHA256 check.
    const key = await crypto.subtle.importKey('raw', utf8Encode(MINER_ID), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
    const bucketBytes = utf8Encode('1');
    const msg = new Uint8Array(32 + bucketBytes.length);
    msg.set(Uint8Array.from({ length: 32 }, () => 0x55), 0);
    msg.set(bucketBytes, 32);
    const mac = new Uint8Array(await crypto.subtle.sign('HMAC', key, msg));
    const expected = (((mac[0]! << 24) | (mac[1]! << 16) | (mac[2]! << 8) | mac[3]!) >>> 0) / 0x1_0000_0000;
    expect(a).toBeCloseTo(expected, 12);
    // Different miner ⇒ different noise.
    expect(await weightedNoise('fedcba9876543210', nodeId, 300)).not.toBe(a);
  });

  it('computeRankScore implements maxPct/100 + 0.35·noise + 0.25·clamp(4·errRate + rttMs/1000, 0, 1)', () => {
    expect(computeRankScore(0, 0)).toBeCloseTo(0, 12);
    expect(computeRankScore(50, 0.5)).toBeCloseTo(0.5 + 0.35 * 0.5, 12);
    expect(computeRankScore(50, 0.5, { ewmaErrorRate: 0.1, ewmaRttMs: 200 })).toBeCloseTo(0.5 + 0.175 + 0.25 * 0.6, 12);
    expect(ewmaPenalty({ ewmaErrorRate: 0.5, ewmaRttMs: 5000 })).toBe(1); // clamped to 1
    expect(ewmaPenalty(undefined)).toBe(0);
    expect(computeRankScore(100, 0)).toBe(1);
  });

  it('a spoofed 0%-load node cannot hijack 100% of selections (fair weighted share)', async () => {
    const spoof = await signCard({ overrides: { url: 'https://spoof.example.org' }, now: NOW });
    const honestA = await signCard({ overrides: { url: 'https://honest-a.example.org' }, now: NOW });
    const honestB = await signCard({ overrides: { url: 'https://honest-b.example.org' }, now: NOW });
    const cards = [spoof, honestA, honestB];
    const counts: Record<string, number> = {};
    const buckets = 60;
    for (let i = 0; i < buckets; i++) {
      const nowSec = NOW;
      const minerId = i.toString(16).padStart(16, '0');
      const { fetchImpl } = helloFetch(workBody(nowSec));
      const res = await selectWorkNode(cards, PINS, minerId, nowSec, { fetchImpl });
      expect(res.node).not.toBeNull();
      const id = res.node!.card.node_id;
      counts[id] = (counts[id] ?? 0) + 1;
    }
    const spoofShare = (counts[spoof.node_id] ?? 0) / buckets;
    expect(spoofShare).toBeGreaterThan(0.1);
    expect(spoofShare).toBeLessThan(0.65); // never locked to the self-reported 0% node
    expect(counts[honestA.node_id] ?? 0).toBeGreaterThan(0);
    expect(counts[honestB.node_id] ?? 0).toBeGreaterThan(0);
  });

  it('EWMA error-rate + latency health penalty demotes a lying 0% node below an honest 0% node', async () => {
    const spoof = await signCard({ overrides: { url: 'https://spoof2.example.org' }, now: NOW });
    const honest = await signCard({ overrides: { url: 'https://honest2.example.org' }, now: NOW });
    const health: Record<string, { maxPct: number; ewmaErrorRate: number; ewmaRttMs: number }> = {
      [spoof.node_id]: { maxPct: 0, ewmaErrorRate: 1.0, ewmaRttMs: 0 }, // penalty 1.0 → +0.25
      [honest.node_id]: { maxPct: 0, ewmaErrorRate: 0, ewmaRttMs: 0 },
    };
    let honestWins = 0;
    for (let i = 0; i < 60; i++) {
      const minerId = i.toString(16).padStart(16, '0');
      const { ranked } = await rankCandidates([spoof, honest], PINS, minerId, NOW, { health });
      expect(ranked).toHaveLength(2);
      if (ranked[0]!.card.node_id === honest.node_id) honestWins += 1;
    }
    expect(honestWins).toBeGreaterThanOrEqual(50); // ≈96% theoretical
  });
});

describe('peer-selector — card validation (fail-closed)', () => {
  it('rejects a card without solo_admission (missing or disabled) before any fetch', async () => {
    const noSolo = await signCard({ overrides: { solo_admission: undefined }, now: NOW });
    const disabled = await signCard({
      overrides: { solo_admission: { enabled: false, req_per_day: 6500, max_clients: 4, min_interval_s: 60 } },
      now: NOW,
    });
    const { fetchImpl, calls } = helloFetch();
    const res = await selectWorkNode([noSolo, disabled], PINS, MINER_ID, NOW, { fetchImpl });
    expect(res.node).toBeNull();
    expect(calls).toHaveLength(0);
    expect(res.rejected.map((r) => r.reason).join('|')).toMatch(/solo_admission/);
  });

  it('rejects solo_admission.req_per_day > 6500 fail-closed (peer-card validation)', async () => {
    const over = await signCard({
      overrides: { solo_admission: { enabled: true, req_per_day: 6501, max_clients: 4, min_interval_s: 60 } },
      now: NOW,
    });
    const res = await rankCandidates([over], PINS, MINER_ID, NOW);
    expect(res.ranked).toHaveLength(0);
    expect(res.rejected[0]!.reason).toMatch(/req_per_day/);
  });

  it('rejects pvk_sha256 mismatch, genesis/chain mismatch and tampered signatures', async () => {
    const wrongPvk = await signCard({ overrides: { pvk_sha256: 'ee'.repeat(32) }, now: NOW });
    const wrongGenesis = await signCard({ overrides: { genesis_hash: 'ff'.repeat(32) }, now: NOW });
    const wrongChain = await signCard({ overrides: { chain_id: 'other-chain' }, now: NOW });
    const tampered = await signCard({ now: NOW });
    const tamperedCard = { ...tampered, checkpoint_hash: '99'.repeat(32) }; // signature no longer covers the card
    const res = await rankCandidates([wrongPvk, wrongGenesis, wrongChain, tamperedCard], PINS, MINER_ID, NOW);
    expect(res.ranked).toHaveLength(0);
    expect(res.rejected).toHaveLength(4);
    expect(res.rejected.some((r) => r.reason.includes('pvk_sha256_mismatch'))).toBe(true);
    expect(res.rejected.some((r) => /genesis|WRONG_CHAIN/i.test(r.reason))).toBe(true);
    expect(res.rejected.some((r) => /signature/i.test(r.reason))).toBe(true);
  });

  it('rejects expired cards, future cards and non-origin URLs', async () => {
    const expired = await signCard({ overrides: { ts: NOW - 2000, valid_until: NOW - 10 }, now: NOW });
    const future = await signCard({ overrides: { ts: NOW + 500, valid_until: NOW + 900 }, now: NOW });
    const pathUrl = await signCard({ overrides: { url: 'https://node.example.org/v1/work' }, now: NOW });
    const httpUrl = await signCard({ overrides: { url: 'http://node.example.org' }, now: NOW });
    const res = await rankCandidates([expired, future, pathUrl, httpUrl], PINS, MINER_ID, NOW);
    expect(res.ranked).toHaveLength(0);
    expect(res.rejected).toHaveLength(4);
  });

  it('excluded nodes (failover set) are never probed again in the same tick', async () => {
    const a = await signCard({ overrides: { url: 'https://a.example.org' }, now: NOW });
    const b = await signCard({ overrides: { url: 'https://b.example.org' }, now: NOW });
    const { fetchImpl, calls } = helloFetch();
    const res = await selectWorkNode([a, b], PINS, MINER_ID, NOW, {
      fetchImpl,
      excluded: new Set([a.node_id]),
    });
    expect(res.node?.card.node_id).toBe(b.node_id);
    expect(calls).toHaveLength(1);
    expect(calls[0]!.url).toBe('https://b.example.org/v1/work');
  });
});

describe('peer-selector — probe contract (redirect/timeout/cap/pins)', () => {
  it('probe sends X-LEC-Miner-Id, redirect:error, credentials:omit and a bounded AbortSignal', async () => {
    const card = (await signCard({ now: NOW })) as unknown as PeerCard;
    const { fetchImpl, calls } = helloFetch();
    const res = await probeWork(card, PINS, MINER_ID, NOW, { fetchImpl });
    expect(res.healthy).toBe(true);
    expect(calls).toHaveLength(1);
    const init = calls[0]!.init!;
    expect(calls[0]!.url).toBe(`${card.url}/v1/work`);
    expect(init.method).toBe('GET');
    expect(init.redirect).toBe('error');
    expect(init.credentials).toBe('omit');
    expect((init.headers as Record<string, string>)['X-LEC-Miner-Id']).toBe(MINER_ID);
    expect(init.signal).toBeInstanceOf(AbortSignal);
  });

  it('timeout on the top node ⇒ fails over to the next node in the same tick (zero retry on same node)', async () => {
    const first = await signCard({ overrides: { url: 'https://slow.example.org' }, now: NOW });
    const second = await signCard({ overrides: { url: 'https://fast.example.org' }, now: NOW });
    // Force the slow node to be ranked first by making one deterministic loop? Instead: fail whichever is first once.
    let firstFetched: string | null = null;
    const { fetchImpl, calls } = makeFetch((url) => {
      if (firstFetched === null) {
        firstFetched = url;
        return Promise.reject(Object.assign(new Error('The operation was aborted due to timeout'), { name: 'TimeoutError' }));
      }
      return jsonRes(workBody(NOW), { headers: okWorkHeaders() });
    });
    const res = await selectWorkNode([first, second], PINS, MINER_ID, NOW, { fetchImpl });
    expect(res.node).not.toBeNull();
    expect(res.node!.card.node_id).not.toBe(res.probes[0]!.card.node_id);
    expect(res.probes).toHaveLength(2);
    expect(res.probes[0]!.reason).toBe('timeout');
    // No node is ever fetched twice.
    expect(new Set(calls.map((c) => c.url)).size).toBe(calls.length);
  });

  it('429/503, load warn/limit, missing load header and ≥65% quota all make a node unhealthy', async () => {
    const card = (await signCard({ now: NOW })) as unknown as PeerCard;
    const cases: Array<{ status?: number; headers?: Record<string, string>; expectReason: RegExp }> = [
      { status: 429, headers: okWorkHeaders(), expectReason: /http_429/ },
      { status: 503, headers: okWorkHeaders(), expectReason: /http_503/ },
      { headers: okWorkHeaders({ 'x-lec-load': 'warn' }), expectReason: /load_warn/ },
      { headers: okWorkHeaders({ 'x-lec-load': 'limit' }), expectReason: /load_limit/ },
      { headers: { 'x-lec-quota': 'read=1;write=1;req=1;solo=1;reset=9' }, expectReason: /load_limit/ }, // missing load ⇒ fail-closed
      { headers: okWorkHeaders({ 'x-lec-quota': 'read=65;write=1;req=1;solo=1;reset=9' }), expectReason: /load_warn/ },
      { headers: okWorkHeaders({ 'x-lec-quota': 'read=1;write=1;req=90;solo=1;reset=9' }), expectReason: /load_warn/ },
      { headers: okWorkHeaders({ 'x-lec-quota': 'garbage' }), expectReason: /bad_quota_header/ },
    ];
    for (const c of cases) {
      const { fetchImpl } = makeFetch(() => jsonRes(workBody(NOW), { status: c.status ?? 200, headers: c.headers ?? {} }));
      const res = await probeWork(card, PINS, MINER_ID, NOW, { fetchImpl });
      expect(res.healthy, JSON.stringify(c)).toBe(false);
      expect(res.reason).toMatch(c.expectReason);
    }
  });

  it('P0-1: a high solo budget (solo=65/90) with X-LEC-Load: ok is still healthy; read/req ≥ 65 still warn', async () => {
    const card = (await signCard({ now: NOW })) as unknown as PeerCard;
    // The exact regressions that stopped cloud mining at solo ≥ 65%: solo is the share of the
    // 6,500 req/day SOLO_REQ_CAP, not account-wide load — the server already gates /v1/work.
    for (const solo of [65, 70, 90, 99]) {
      const { fetchImpl } = makeFetch(() =>
        jsonRes(workBody(NOW), { headers: okWorkHeaders({ 'x-lec-quota': `read=4;write=3;req=32;solo=${solo};reset=9` }) }),
      );
      const res = await probeWork(card, PINS, MINER_ID, NOW, { fetchImpl });
      expect(res.healthy, `solo=${solo}`).toBe(true);
      expect(res.reason, `solo=${solo}`).toBeUndefined();
      expect(res.load).toBe('ok');
      // solo stays visible on the parsed quota for observability/UI.
      expect(res.quota?.solo).toBe(solo);
      expect(res.maxPct).toBe(32);
    }
    // Account-wide read or req ≥ 65 still makes the node unhealthy despite X-LEC-Load: ok.
    for (const [quota, reason] of [
      ['read=90;write=3;req=32;solo=10;reset=9', /load_warn/],
      ['read=4;write=3;req=90;solo=10;reset=9', /load_warn/],
    ] as const) {
      const { fetchImpl } = makeFetch(() => jsonRes(workBody(NOW), { headers: okWorkHeaders({ 'x-lec-quota': quota }) }));
      const res = await probeWork(card, PINS, MINER_ID, NOW, { fetchImpl });
      expect(res.healthy, quota).toBe(false);
      expect(res.reason, quota).toMatch(reason);
      expect(res.maxPct, quota).toBe(90);
    }
  });

  it('3xx redirect (redirect:error throw) ⇒ permanent reject with redirect_forbidden, single fetch', async () => {
    const card = (await signCard({ overrides: { url: 'https://redir.example.org' }, now: NOW })) as unknown as PeerCard;
    const { fetchImpl, calls } = makeFetch(() => Promise.reject(new Error('unexpected redirect (redirect: error mode)')));
    const res = await probeWork(card, PINS, MINER_ID, NOW, { fetchImpl });
    expect(calls).toHaveLength(1);
    expect(res.healthy).toBe(false);
    expect(res.permanentReject).toBe(true);
    expect(res.reason).toBe('redirect_forbidden');
  });

  it('503 on the first probed node ⇒ failover to the next healthy node in the same tick', async () => {
    const a = await signCard({ overrides: { url: 'https://a503.example.org' }, now: NOW });
    const b = await signCard({ overrides: { url: 'https://b503.example.org' }, now: NOW });
    let firstUrl: string | null = null;
    const { fetchImpl } = makeFetch((url) => {
      if (firstUrl === null) firstUrl = url;
      if (url === firstUrl) return jsonRes(workBody(NOW), { status: 503, headers: okWorkHeaders() });
      return jsonRes(workBody(NOW), { headers: okWorkHeaders() });
    });
    const res = await selectWorkNode([a, b], PINS, MINER_ID, NOW, { fetchImpl });
    expect(res.probes).toHaveLength(2);
    expect(res.probes[0]!.status).toBe(503);
    expect(res.node).not.toBeNull();
    expect(res.node!.card.node_id).not.toBe(res.probes[0]!.card.node_id);
  });

  it('a raw 302 response (fetch ignoring redirect option) is rejected as redirect_forbidden', async () => {
    const card = (await signCard({ now: NOW })) as unknown as PeerCard;
    const { fetchImpl } = makeFetch(() => new Response(null, { status: 302, headers: { location: 'https://evil.example' } }));
    const res = await probeWork(card, PINS, MINER_ID, NOW, { fetchImpl });
    expect(res.healthy).toBe(false);
    expect(res.permanentReject).toBe(true);
    expect(res.reason).toBe('redirect_forbidden');
  });

  it('response body > MAX_WORK_RESPONSE_BYTES (16 KiB) is rejected without unbounded buffering (response_too_large)', async () => {
    const card = (await signCard({ now: NOW })) as unknown as PeerCard;
    const big = JSON.stringify({ ...workBody(NOW), padding: 'x'.repeat(MAX_WORK_RESPONSE_BYTES + 1024) });
    const { fetchImpl } = makeFetch(() => jsonRes(big, { headers: okWorkHeaders() }));
    const res = await probeWork(card, PINS, MINER_ID, NOW, { fetchImpl });
    expect(res.healthy).toBe(false);
    expect(res.reason).toBe('response_too_large');
  });

  it('validates work body pre-hash: bad target/next_height/hash/timestamp/pins rejected', () => {
    expect(validateWorkBody(workBody(NOW), PINS, NOW).ok).toBe(true);
    expect(validateWorkBody(workBody(NOW, { expected_target: '0' }), PINS, NOW).reason).toBe('expected_target_out_of_range');
    expect(validateWorkBody(workBody(NOW, { expected_target: String((1n << 52n) + 1n) }), PINS, NOW).reason).toBe(
      'expected_target_out_of_range',
    );
    expect(validateWorkBody(workBody(NOW, { next_height: 5 }), PINS, NOW).reason).toBe('bad_next_height');
    expect(validateWorkBody(workBody(NOW, { hash: 'zz' }), PINS, NOW).reason).toBe('bad_hash');
    expect(validateWorkBody(workBody(NOW, { prev_hash: 'nothex' }), PINS, NOW).reason).toBe('bad_prev_hash');
    expect(validateWorkBody(workBody(NOW, { timestamp: NOW + 500 }), PINS, NOW).reason).toBe('timestamp_too_far_future');
    const pin = validateWorkBody(workBody(NOW, { genesis_hash: 'ff'.repeat(32) }), PINS, NOW);
    expect(pin).toMatchObject({ ok: false, reason: 'genesis_mismatch', pinMismatch: true });
    expect(validateWorkBody(workBody(NOW, { pvk_sha256: 'ff'.repeat(32) }), PINS, NOW)).toMatchObject({
      pinMismatch: true,
      reason: 'pvk_mismatch',
    });
    expect(validateWorkBody(workBody(NOW, { circuit_version: 2 }), PINS, NOW)).toMatchObject({
      pinMismatch: true,
      reason: 'circuit_version_mismatch',
    });
  });

  it('validateWorkBody fails closed when pinned networkId is set and the body omits or mismatches network_id (regression #603)', () => {
    const omitted = workBody(NOW, { network_id: undefined });
    expect(validateWorkBody(omitted, PINS, NOW)).toMatchObject({
      ok: false,
      reason: 'network_mismatch',
      pinMismatch: true,
    });
    expect(validateWorkBody(workBody(NOW, { network_id: 2 }), PINS, NOW)).toMatchObject({
      ok: false,
      reason: 'network_mismatch',
      pinMismatch: true,
    });
    expect(validateWorkBody(workBody(NOW, { network_id: '1' }), PINS, NOW)).toMatchObject({
      ok: false,
      reason: 'network_mismatch',
    });
    expect(validateWorkBody(workBody(NOW), PINS, NOW).ok).toBe(true);
    // Without a network pin the omitted field is not rejected by the selector.
    const { networkId: _drop, ...unpinned } = PINS;
    void _drop;
    expect(validateWorkBody(omitted, unpinned, NOW).ok).toBe(true);
  });

  it('validateWorkBody uses the shared MAX_FUTURE_DRIFT_SECONDS constant for the timestamp drift bound (#603)', () => {
    expect(MAX_FUTURE_DRIFT_SECONDS).toBe(90);
    expect(validateWorkBody(workBody(NOW, { timestamp: NOW + MAX_FUTURE_DRIFT_SECONDS }), PINS, NOW).ok).toBe(true);
    expect(validateWorkBody(workBody(NOW, { timestamp: NOW + MAX_FUTURE_DRIFT_SECONDS + 1 }), PINS, NOW).reason).toBe(
      'timestamp_too_far_future',
    );
  });

  it('fallback timeout signal (no AbortSignal.timeout) clears its setTimeout handle after a fast probe (#604)', async () => {
    const card = (await signCard({ now: NOW })) as unknown as PeerCard;
    const original = AbortSignal.timeout;
    Object.defineProperty(AbortSignal, 'timeout', { value: undefined, configurable: true, writable: true });
    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] });
    const setTimeoutSpy = vi.spyOn(globalThis, 'setTimeout');
    try {
      const { fetchImpl } = helloFetch();
      const res = await probeWork(card, PINS, MINER_ID, NOW, { fetchImpl });
      expect(res.healthy).toBe(true);
      // A timeout timer was armed by the fallback path...
      expect(setTimeoutSpy).toHaveBeenCalled();
      // ...and cleared once the fast fetch settled: zero live timers remain.
      expect(vi.getTimerCount()).toBe(0);
    } finally {
      setTimeoutSpy.mockRestore();
      vi.useRealTimers();
      Object.defineProperty(AbortSignal, 'timeout', { value: original, configurable: true, writable: true });
    }
  });

  it('caps probes at MAX_PROBES=3 and never fetches a 4th unhealthy node (idle tick)', async () => {
    const cards = await Promise.all(
      [1, 2, 3, 4].map((i) => signCard({ overrides: { url: `https://node${i}x.example.org` }, now: NOW })),
    );
    const { fetchImpl, calls } = makeFetch(() => jsonRes(workBody(NOW), { status: 503, headers: okWorkHeaders() }));
    const res = await selectWorkNode(cards, PINS, MINER_ID, NOW, { fetchImpl });
    expect(res.node).toBeNull();
    expect(res.probes).toHaveLength(3);
    expect(calls).toHaveLength(3);
  });

  it('shouldFailover matrix: 503/429/timeout/limit ⇒ failover; 409 E-1105 stale ⇒ no failover; 3xx ⇒ permanent', () => {
    expect(shouldFailover(202, 'ok', null).failover).toBe(false);
    expect(shouldFailover(503, 'ok', null).failover).toBe(true);
    expect(shouldFailover(429, 'ok', null).failover).toBe(true);
    expect(shouldFailover(null, null, null).failover).toBe(true);
    expect(shouldFailover(503, 'limit', null).failover).toBe(true);
    expect(shouldFailover(503, 'shed', null).failover).toBe(true);
    expect(shouldFailover(200, 'ok', null).failover).toBe(false);
    expect(shouldFailover(409, 'ok', 'E-1105')).toMatchObject({ failover: false, stale: true });
    expect(shouldFailover(302, 'ok', null)).toMatchObject({ failover: true, permanentReject: true });
    expect(shouldFailover(400, 'ok', 'E-1110').failover).toBe(false);
  });

  it('idle tick when no card is valid (zero fetch, no hashes)', async () => {
    const { fetchImpl, calls } = helloFetch();
    const res = await selectWorkNode([], PINS, MINER_ID, NOW, { fetchImpl });
    expect(res.node).toBeNull();
    expect(calls).toHaveLength(0);
  });
});
