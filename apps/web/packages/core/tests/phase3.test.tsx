import { beforeAll, describe, expect, it } from 'vitest';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import * as core from '../src/index';
import {
  OhttpClient,
  TransportController,
  IndexerClient,
  IndexerError,
  parseLoadHeaders,
  parseQuotaHeader,
  deriveLoadLevelFromQuota,
  computeLoadPolicy,
  pollingDecision,
  parseRetryAfter,
  resolveTrustState,
  validateByocNodeUrl,
  isTorRouteUrl,
  assertSafeApiPath,
  inspectBundleHex,
  evaluatePeerCard,
  isArchiveHalted,
  archiveHaltReason,
  stripBidiControls,
  stripDangerousBidi,
  sanitizeLabel,
  sanitizeMemoText,
  buildUri,
  parseUri,
  initWasmFromBytes,
  LOAD_WARN_PCT,
  LOAD_LIMIT_PCT,
  cappedRetryDelayMs,
} from '../src/index';
import type { OhttpWasmPort } from '../src/ohttpClient';

const wasmBytes = readFileSync(
  fileURLToPath(new URL('../src/wasm/pkg/lec_wasm_bg.wasm', import.meta.url)),
);
let realWasm: Awaited<ReturnType<typeof core.loadWasm>>;

beforeAll(async () => {
  realWasm = await initWasmFromBytes(new Uint8Array(wasmBytes));
});

// ---------------------------------------------------------------------------------------------
// Fake WASM OHTTP port (mirrors the Rust BTreeMap<u32, PendingExchange> semantics)
// ---------------------------------------------------------------------------------------------

function makeFakePort(opts: { pinned?: boolean; failOpen?: boolean; sealCode?: string } = {}) {
  let nextId = 1;
  const pending = new Set<number>();
  const calls: Array<{ fn: string; args: unknown[] }> = [];
  const aborts: number[] = [];
  const port: OhttpWasmPort = {
    ohttp_seal_request_json(configListHex, bucket, method, authority, path, contentType, payloadHex) {
      calls.push({ fn: 'seal', args: [configListHex, bucket, method, authority, path, contentType, payloadHex] });
      if (opts.sealCode) return JSON.stringify({ ok: false, code: opts.sealCode, message: 'pinned mismatch' });
      const id = nextId++;
      pending.add(id);
      return JSON.stringify({ ok: true, request_id: id, request_hex: 'ab'.repeat(bucket) });
    },
    ...(opts.pinned
      ? {
          ohttp_seal_request_pinned_json(configListHex: string, keyId: number, bucket: number, method: string, authority: string, path: string, contentType: string, payloadHex: string) {
            calls.push({ fn: 'seal_pinned', args: [configListHex, keyId, bucket, method, authority, path, contentType, payloadHex] });
            if (opts.sealCode) return JSON.stringify({ ok: false, code: opts.sealCode, message: 'pinned mismatch' });
            const id = nextId++;
            pending.add(id);
            return JSON.stringify({ ok: true, request_id: id, request_hex: 'cd'.repeat(bucket) });
          },
        }
      : {}),
    ohttp_open_response_json(requestId, encResponseHex) {
      calls.push({ fn: 'open', args: [requestId, encResponseHex.length] });
      if (opts.failOpen || !pending.has(requestId)) {
        pending.delete(requestId);
        return JSON.stringify({ ok: false, code: 'E-0201', message: 'open failed' });
      }
      pending.delete(requestId);
      return JSON.stringify({
        ok: true,
        status: 200,
        headers: [['content-type', 'application/json']],
        body_hex: Buffer.from('{"ok":true}').toString('hex'),
      });
    },
    ohttp_abort_request(requestId) {
      aborts.push(requestId);
      return pending.delete(requestId);
    },
  };
  return { port, pending, calls, aborts };
}

describe('OhttpClient (Phase 3 — lec-wasm BTreeMap<u32> request_id wiring)', () => {
  it('seals a 16,384-byte frame, tracks request_id, and open() consumes the slot', async () => {
    const fake = makeFakePort();
    const client = new OhttpClient(async () => fake.port);
    const sealed = await client.seal('abcd', 16_384, 'get', 'gw.example', '/v1/tip', '', '');
    expect(sealed.ok).toBe(true);
    expect(sealed.request_id).toBe(1);
    expect(sealed.request_hex?.length).toBe(16_384 * 2);
    expect(client.pendingCount).toBe(1);
    expect(client.pendingIds()).toEqual([1]);
    // Method is normalized to uppercase before reaching WASM.
    expect(fake.calls[0]!.args[2]).toBe('GET');

    const opened = await client.open(1, 'ee'.repeat(16_384));
    expect(opened.ok).toBe(true);
    expect(opened.status).toBe(200);
    expect(opened.headers).toEqual([['content-type', 'application/json']]);
    expect(Buffer.from(opened.body_hex!, 'hex').toString()).toBe('{"ok":true}');
    expect(client.pendingCount).toBe(0);
    expect(fake.aborts.length).toBe(0);

    // Opening the same id again is fail-closed (consumed).
    const again = await client.open(1, 'ee'.repeat(16_384));
    expect(again.ok).toBe(false);
    expect(again.code).toBe('E-0202');
  });

  it('pins the gateway key_id via the pinned seal export and fails closed E-0510', async () => {
    const fake = makeFakePort({ pinned: true });
    const client = new OhttpClient(fake.port, { keyId: 7 });
    expect(client.pinnedKeyId).toBe(7);
    const sealed = await client.seal('abcd', 16_384, 'GET', 'gw.example', '/v1/tip', '', '');
    expect(sealed.ok).toBe(true);
    expect(fake.calls[0]!.fn).toBe('seal_pinned');
    expect(fake.calls[0]!.args[1]).toBe(7);

    const mismatch = new OhttpClient(makeFakePort({ pinned: true, sealCode: 'E-0510' }).port, { keyId: 9 });
    const res = await mismatch.seal('abcd', 16_384, 'GET', 'gw.example', '/v1/tip', '', '');
    expect(res.ok).toBe(false);
    expect(res.code).toBe('E-0510');

    // Module without the pinned export → fail-closed E-0510 (never falls back to unpinned).
    const noPinned = new OhttpClient(makeFakePort({ pinned: false }).port, { keyId: 7 });
    const r2 = await noPinned.seal('abcd', 16_384, 'GET', 'gw.example', '/v1/tip', '', '');
    expect(r2).toMatchObject({ ok: false, code: 'E-0510' });
  });

  it('bounds pending exchanges (maxPending) and sweeps expired slots', async () => {
    const fake = makeFakePort();
    let now = 1_000;
    const client = new OhttpClient(fake.port, { maxPending: 2, pendingTtlMs: 5_000, now: () => now });
    expect((await client.seal('ab', 16_384, 'GET', 'a', '/v1/tip', '', '')).ok).toBe(true);
    expect((await client.seal('ab', 16_384, 'GET', 'a', '/v1/tip', '', '')).ok).toBe(true);
    const third = await client.seal('ab', 16_384, 'GET', 'a', '/v1/tip', '', '');
    expect(third).toMatchObject({ ok: false, code: 'E-0501' });
    // Advance past TTL → expired slots are aborted before sealing.
    now += 6_000;
    const afterSweep = await client.seal('ab', 16_384, 'GET', 'a', '/v1/tip', '', '');
    expect(afterSweep.ok).toBe(true);
    expect(fake.aborts.length).toBe(2);
    expect(client.pendingCount).toBe(1);
    expect(await client.abortAll()).toBe(1);
    expect(client.pendingCount).toBe(0);
  });

  it('rejects invalid buckets/methods/paths and frees the wasm slot on open failure', async () => {
    const fake = makeFakePort();
    const client = new OhttpClient(fake.port);
    expect(await client.seal('ab', 1000, 'GET', 'a', '/v1/tip', '', '')).toMatchObject({ ok: false, code: 'E-0201' });
    expect(await client.seal('ab', 16_384, 'PUT', 'a', '/v1/tip', '', '')).toMatchObject({ ok: false, code: 'E-0404' });
    expect(await client.seal('ab', 16_384, 'GET', 'a', '//evil.com/x', '', '')).toMatchObject({ ok: false, code: 'E-0404' });
    expect(await client.seal('zz', 16_384, 'GET', 'a', '/v1/tip', '', '')).toMatchObject({ ok: false, code: 'E-0202' });
    expect(fake.calls.length).toBe(0);

    const failing = makeFakePort({ failOpen: true });
    const c2 = new OhttpClient(failing.port);
    const sealed = await c2.seal('ab', 16_384, 'GET', 'a', '/v1/tip', '', '');
    expect(sealed.ok).toBe(true);
    const bad = await c2.open(sealed.request_id!, 'ee'.repeat(10));
    expect(bad.ok).toBe(false);
    expect(c2.pendingCount).toBe(0);
    expect(failing.aborts).toContain(sealed.request_id);
  });

  it('works with the REAL lec-wasm module (invalid config fails closed, no throw)', async () => {
    const client = new OhttpClient(() => realWasm);
    const res = await client.seal('aa', 16_384, 'GET', 'gw.example', '/v1/tip', '', '');
    expect(res.ok).toBe(false);
    expect(String(res.code)).toMatch(/^E-\d{4}$/);
    expect(client.pendingCount).toBe(0);
    const unknown = await client.open(424242, '00'.repeat(16));
    expect(unknown).toMatchObject({ ok: false, code: 'E-0202' });
  });
});

// ---------------------------------------------------------------------------------------------
// X-LEC-* parser & backoff
// ---------------------------------------------------------------------------------------------

describe('X-LEC-Load / X-LEC-Quota / X-LEC-Failover parser + backoff', () => {
  it('parses every X-LEC-* header and quota percentages', () => {
    const h = new Headers({
      'X-LEC-Load': 'warn',
      'X-LEC-Quota': 'read=12;write=3;req=71;reset=1798622400',
      'X-LEC-Failover': 'https://node2.example/',
      'X-LEC-Node': 'abcd1234',
      'X-LEC-Genesis': 'ab'.repeat(32),
      'X-LEC-Cache': 'HIT',
    });
    const info = parseLoadHeaders(h);
    expect(info.level).toBe('warn');
    expect(info.quota).toEqual({ read: 12, write: 3, req: 71, reset: 1798622400 });
    expect(info.failoverUrl).toBe('https://node2.example');
    expect(info.failoverRejected).toBe(false);
    expect(info.nodeId).toBe('abcd1234');
    expect(info.genesis).toBe('ab'.repeat(32));
    expect(info.cache).toBe('HIT');
  });

  it('derives the level from quota when X-LEC-Load is absent and rejects bad failover URLs', () => {
    expect(parseLoadHeaders({ 'x-lec-quota': 'read=5;write=0;req=10;reset=1' }).level).toBe('ok');
    expect(parseLoadHeaders({ 'x-lec-quota': 'read=5;write=0;req=65;reset=1' }).level).toBe('warn');
    expect(parseLoadHeaders({ 'x-lec-quota': 'read=5;write=0;req=85;reset=1' }).level).toBe('limit');
    expect(parseLoadHeaders({}).level).toBe('unknown');
    const bad = parseLoadHeaders({ 'x-lec-load': 'limit', 'x-lec-failover': 'http://insecure.example' });
    expect(bad.failoverUrl).toBeNull();
    expect(bad.failoverRejected).toBe(true);
    expect(parseQuotaHeader('read=5;write=0;req=10;reset=1')).toEqual({ read: 5, write: 0, req: 10, reset: 1 });
    // Agent #632: overshoot percentages up to 999 parse instead of nulling telemetry.
    expect(parseQuotaHeader('read=130;write=0;req=10;reset=1')).toEqual({ read: 130, write: 0, req: 10, reset: 1 });
    expect(parseQuotaHeader('read=1000;write=0;req=10;reset=1')).toBeNull();
    expect(parseQuotaHeader('garbage')).toBeNull();
    expect(deriveLoadLevelFromQuota({ read: 0, write: 0, req: 85, reset: 1 })).toBe('limit');
    expect(deriveLoadLevelFromQuota(null)).toBeNull();
    expect(LOAD_WARN_PCT).toBe(65);
    expect(LOAD_LIMIT_PCT).toBe(85);
  });

  it('Agent #632: absent vs unrecognized X-LEC-Load, and max(header, quota-derived) wins', () => {
    // Absent / empty header → unknown (poll at base interval).
    const absent = parseLoadHeaders({});
    expect(absent.level).toBe('unknown');
    expect(absent.loadHeaderPresent).toBe(false);
    expect(absent.unrecognizedLoadValue).toBe(false);
    expect(parseLoadHeaders({ 'x-lec-load': '   ' }).level).toBe('unknown');
    // Present but unrecognized → fail-closed warn (slowdown), never full speed.
    const bogus = parseLoadHeaders({ 'x-lec-load': 'superfast' });
    expect(bogus.level).toBe('warn');
    expect(bogus.loadHeaderPresent).toBe(true);
    expect(bogus.unrecognizedLoadValue).toBe(true);
    expect(bogus.raw).toBe('superfast');
    // P0-1: `X-LEC-Load: ok` is never masked by a high account-wide quota (read=95 ⇒ limit).
    const masked = parseLoadHeaders({ 'x-lec-load': 'ok', 'x-lec-quota': 'read=95;write=0;req=10;solo=10;reset=1' });
    expect(masked.level).toBe('limit');
    // P0-1: `solo` is the share of the 6,500/day SOLO_REQ_CAP (gated only on /v1/work), not
    // account-wide load — solo=95 with X-LEC-Load: ok stays `ok` and is still exposed on quota.
    const soloHot = parseLoadHeaders({ 'x-lec-load': 'ok', 'x-lec-quota': 'read=4;write=3;req=32;solo=95;reset=1' });
    expect(soloHot.level).toBe('ok');
    expect(soloHot.quota?.solo).toBe(95);
    // Account-wide req ≥ 85 still yields `limit` despite X-LEC-Load: ok.
    expect(parseLoadHeaders({ 'x-lec-load': 'ok', 'x-lec-quota': 'read=4;write=3;req=90;solo=10;reset=1' }).level).toBe('limit');
    // ...and req ≥ 65 < 85 yields `warn`.
    expect(parseLoadHeaders({ 'x-lec-load': 'ok', 'x-lec-quota': 'read=4;write=3;req=70;solo=95;reset=1' }).level).toBe('warn');
    // And a worse header level is kept when the quota says ok.
    expect(parseLoadHeaders({ 'x-lec-load': 'limit', 'x-lec-quota': 'read=1;write=0;req=1;reset=1' }).level).toBe('limit');
    expect(parseLoadHeaders({ 'x-lec-load': 'shed', 'x-lec-quota': 'read=1;write=0;req=1;reset=1' }).level).toBe('shed');
  });

  it('Agent #572: rejects X-LEC-Failover values that are not a bare https origin (path, query, hash, creds)', () => {
    for (const value of [
      'https://evil.example/api',
      'https://evil.example/api?foo=1',
      'https://evil.example/?q=1',
      'https://evil.example/#frag',
      'https://user:pass@evil.example',
      'http://insecure.example',
      'javascript:alert(1)',
    ]) {
      const info = parseLoadHeaders({ 'x-lec-load': 'limit', 'x-lec-failover': value });
      expect(info.failoverUrl, value).toBeNull();
      expect(info.failoverRejected, value).toBe(true);
    }
    // A bare origin (with or without the trailing slash) is accepted and normalized to origin.
    expect(parseLoadHeaders({ 'x-lec-failover': 'https://node2.example/' }).failoverUrl).toBe('https://node2.example');
    expect(parseLoadHeaders({ 'x-lec-failover': 'https://node2.example:8443' }).failoverUrl).toBe('https://node2.example:8443');
  });

  it('computes the locked backoff policy (ok<65 · warn≥65 2×±20% jitter · limit≥85 failover · unknown fail-closed)', () => {
    expect(computeLoadPolicy('ok', 1000)).toMatchObject({ kind: 'proceed', delayMs: 0 });
    expect(computeLoadPolicy(null, 1000)).toMatchObject({ kind: 'proceed' });
    const low = computeLoadPolicy('warn', 1000, () => 0);
    expect(low.kind).toBe('backoff');
    expect(low.multiplier).toBe(2);
    expect(low.delayMs).toBe(1600); // 2 × 1000 × 0.8
    expect(low.jitter).toBeCloseTo(0.8);
    const high = computeLoadPolicy('warn', 1000, () => 1);
    expect(high.delayMs).toBe(2400); // 2 × 1000 × 1.2
    expect(computeLoadPolicy('limit', 1000)).toMatchObject({ kind: 'failover', delayMs: 0 });
    expect(computeLoadPolicy('shed', 1000)).toMatchObject({ kind: 'failover' });
    expect(computeLoadPolicy('weird-value', 1000)).toMatchObject({ kind: 'failover' });
  });

  it('UI polling decision: unknown/ok → base; warn → 2× jitter; limit/shed → stop + failover', () => {
    expect(pollingDecision(null, 15_000)).toMatchObject({ stop: false, delayMs: 15_000 });
    expect(pollingDecision({ level: 'unknown', failoverUrl: null }, 15_000)).toMatchObject({ stop: false, delayMs: 15_000 });
    const warn = pollingDecision({ level: 'warn', failoverUrl: null }, 15_000, () => 0.5);
    expect(warn.stop).toBe(false);
    expect(warn.delayMs).toBe(30_000);
    const stop = pollingDecision({ level: 'limit', failoverUrl: 'https://node2.example' }, 15_000);
    expect(stop.stop).toBe(true);
    expect(stop.reason).toContain('https://node2.example');
    expect(pollingDecision({ level: 'shed', failoverUrl: null }, 15_000).stop).toBe(true);
    expect(parseRetryAfter('120')).toBe(120);
    expect(parseRetryAfter(null)).toBeNull();
    expect(parseRetryAfter(new Date(1_000_000_000_000).toUTCString(), 999_999_940_000)).toBe(60);
  });
});

// ---------------------------------------------------------------------------------------------
// trust.ts hardening (#564 / #568)
// ---------------------------------------------------------------------------------------------

describe('trust.ts fail-closed hardening', () => {
  it('rejects non-loopback tor URLs and clearnet ohttp relay fallback', () => {
    expect(resolveTrustState({ mode: 'tor', torUrl: 'http://evil.example', torAvailable: true })).toBe('blocked');
    expect(resolveTrustState({ mode: 'tor', torUrl: 'http://169.254.169.254', torAvailable: true })).toBe('blocked');
    expect(resolveTrustState({ mode: 'tor', torUrl: 'http://127.0.0.1:8118', torAvailable: true })).toBe('tor');
    expect(resolveTrustState({ mode: 'tor', torUrl: 'https://abc.onion', torAvailable: true })).toBe('tor');
    expect(isTorRouteUrl('https://abc.onion')).toBe(true);
    expect(isTorRouteUrl('http://abc.onion')).toBe(false);
    expect(isTorRouteUrl('http://evil.example')).toBe(false);

    // 564/#568): gateway-only or same-origin relay is fail-closed.
    expect(resolveTrustState({ mode: 'ohttp', ohttpGateway: 'https://gw.example', ohttpConfigListHex: 'aa' })).toBe('blocked');
    expect(
      resolveTrustState({ mode: 'ohttp', ohttpGateway: 'https://gw.example', ohttpRelay: 'https://gw.example', ohttpConfigListHex: 'aa' }),
    ).toBe('blocked');
    expect(
      resolveTrustState({ mode: 'ohttp', ohttpGateway: 'https://gw.example', ohttpRelay: 'http://relay.example', ohttpConfigListHex: 'aa' }),
    ).toBe('blocked');
    expect(
      resolveTrustState({ mode: 'ohttp', ohttpGateway: 'https://gw.example', ohttpRelay: 'https://relay.example', ohttpConfigListHex: 'aa' }),
    ).toBe('ohttp');
  });

  it('rejects protocol-relative paths, backslashes and control characters', () => {
    expect(() => assertSafeApiPath('//evil.com/x')).toThrowError(/E-0404/);
    expect(() => assertSafeApiPath('/v1\\..\\x')).toThrowError(/E-0404/);
    expect(() => assertSafeApiPath('/v1/tip ')).toThrowError(/E-0404/);
    expect(() => assertSafeApiPath('/v1/viewkey=1')).toThrowError(/E-0404/);
    expect(() => assertSafeApiPath('/v1/tip')).not.toThrow();
  });

  it('sets redirect:error on live and local routes and feeds onEdgeTelemetry', async () => {
    const seen: Array<RequestInit | undefined> = [];
    const telemetry: core.EdgeTelemetry[] = [];
    const t = new TransportController(
      { mode: 'live' },
      async (_input, init) => {
        seen.push(init);
        return new Response('{"height":1}', {
          status: 200,
          headers: { 'x-lec-load': 'warn', 'x-lec-quota': 'read=1;write=0;req=66;reset=5', 'retry-after': '30' },
        });
      },
      null,
      (x) => telemetry.push(x),
    );
    const res = await t.fetch('/v1/tip');
    expect(seen[0]?.redirect).toBe('error');
    expect(res.status).toBe(200);
    expect(telemetry.length).toBe(1);
    expect(telemetry[0]).toMatchObject({ load: 'warn', retryAfterSec: 30, path: '/v1/tip', status: 200 });
    expect(t.lastTelemetry?.quota?.req).toBe(66);

    // /health is allowed on the live same-origin route…
    await t.fetch('/health');
    // …but other paths are still refused.
    await expect(t.fetch('/other')).rejects.toMatchObject({ code: 'E-0404' });

    const localSeen: Array<RequestInit | undefined> = [];
    const local = new TransportController(
      { mode: 'local', localUrl: 'http://127.0.0.1:17101' },
      async (_i, init) => {
        localSeen.push(init);
        return new Response('{}');
      },
    );
    await local.fetch('/v1/tip');
    expect(localSeen[0]?.redirect).toBe('error');
  });

  it('OHTTP: allow-lists response headers, aborts in finally, maps 422→E-0205, accepts empty 204/304 body, enforces key_id pin', async () => {
    const frame = '00'.repeat(16_384);
    let aborted: number[] = [];
    const sealer = {
      pinnedKeyId: 3,
      async seal() {
        return { ok: true, request_id: 11, request_hex: frame };
      },
      async open() {
        return {
          ok: true,
          status: 204,
          headers: [
            ['content-type', 'application/json'],
            ['set-cookie', 'evil=1'],
            ['x-lec-load', 'warn'],
          ] as Array<[string, string]>,
          body_hex: '',
        };
      },
      async abort(id: number) {
        aborted.push(id);
      },
    };
    const base = {
      mode: 'ohttp' as const,
      ohttpGateway: 'https://gw.example',
      ohttpRelay: 'https://relay.example',
      ohttpConfigListHex: 'abcd',
      ohttpKeyId: 3,
    };
    const t = new TransportController(base, async () => new Response(new Uint8Array(16_384), { status: 200 }), sealer);
    const res = await t.fetch('/v1/tip');
    expect(res.status).toBe(204);
    expect(res.headers.get('content-type')).toBe('application/json');
    expect(res.headers.get('x-lec-load')).toBe('warn');
    expect(res.headers.get('set-cookie')).toBeNull();
    expect(aborted.length).toBe(0);

    // key_id pin mismatch between config and sealer → E-0510 fail-closed before sealing.
    const wrongPin = new TransportController({ ...base, ohttpKeyId: 9 }, async () => new Response(new Uint8Array(16_384)), sealer);
    await expect(wrongPin.fetch('/v1/tip')).rejects.toMatchObject({ code: 'E-0510' });

    // Relay 422 (RFC 9458 §6.4 key rotation) → E-0205 and the pending slot is aborted.
    aborted = [];
    const rot = new TransportController(base, async () => new Response('{}', { status: 422 }), sealer);
    await expect(rot.fetch('/v1/tip')).rejects.toMatchObject({ code: 'E-0205' });
    expect(aborted).toContain(11);
  });

  it('BYOC node URL validation: https or loopback http only', () => {
    expect(validateByocNodeUrl('https://lec.example.workers.dev/')).toEqual({
      ok: true,
      kind: 'https',
      normalized: 'https://lec.example.workers.dev',
    });
    expect(validateByocNodeUrl('http://127.0.0.1:8787')).toEqual({ ok: true, kind: 'loopback', normalized: 'http://127.0.0.1:8787' });
    expect(validateByocNodeUrl('http://localhost:8787')).toMatchObject({ ok: true, kind: 'loopback' });
    expect(validateByocNodeUrl('http://remote.example')).toEqual({ ok: false, reason: 'insecure' });
    expect(validateByocNodeUrl('https://user:pass@node.example')).toEqual({ ok: false, reason: 'invalid' });
    expect(validateByocNodeUrl('not a url')).toEqual({ ok: false, reason: 'invalid' });
    expect(validateByocNodeUrl('  ')).toEqual({ ok: false, reason: 'empty' });
    expect(resolveTrustState({ mode: 'byoc', byocNodeUrl: 'https://node.example' })).toBe('byoc');
    expect(resolveTrustState({ mode: 'byoc', byocNodeUrl: 'http://node.example' })).toBe('blocked');
  });
});

// ---------------------------------------------------------------------------------------------
// api.ts — ETag/304, 503 metadata, numeric validation, Cloud-LEC endpoints, bundle inspection
// ---------------------------------------------------------------------------------------------

describe('IndexerClient Phase 3 upgrades', () => {
  function clientWith(handler: (input: string, init?: RequestInit) => Response | Promise<Response>) {
    const calls: Array<{ url: string; init?: RequestInit }> = [];
    const transport = new TransportController({ mode: 'live' }, async (input, init) => {
      const url = String(input);
      calls.push({ url, init });
      return handler(url, init);
    });
    return { client: new IndexerClient(transport), calls };
  }

  it('sends If-None-Match and returns the cached entity on 304 Not Modified', async () => {
    const { client, calls } = clientWith((_url, init) => {
      const inm = (init?.headers as Record<string, string> | undefined)?.['If-None-Match'];
      if (inm === '"etag-1"') {
        return new Response(null, { status: 304, headers: { etag: '"etag-1"', 'x-lec-load': 'ok' } });
      }
      return new Response(JSON.stringify({ height: 7, hash: 'ab' }), {
        status: 200,
        headers: { etag: '"etag-1"', 'x-lec-load': 'ok', 'x-lec-genesis': 'cd'.repeat(32) },
      });
    });
    const first = await client.tip();
    expect(first.height).toBe(7);
    expect(client.lastLoad?.level).toBe('ok');
    expect(client.lastLoad?.genesis).toBe('cd'.repeat(32));
    const second = await client.tip();
    expect(second.height).toBe(7);
    expect(calls.length).toBe(2);
    expect((calls[1]!.init?.headers as Record<string, string>)['If-None-Match']).toBe('"etag-1"');
    expect(client.lastTelemetry?.status).toBe(304);
  });

  it('Agent #630: ETag cache FIFO-evicts the oldest entry (keeps 32) and is keyed by nodeId/genesis', async () => {
    let node = 'node-aaaaaaaa';
    let seenInm: string | null = null;
    const transport = new TransportController({ mode: 'live' }, async (input, init) => {
      const url = String(input);
      const inm = (init?.headers as Record<string, string> | undefined)?.['If-None-Match'];
      seenInm = inm ?? null;
      return new Response(JSON.stringify({ url }), {
        status: 200,
        headers: { etag: `"e-${node}-${url.replace(/\W/g, '')}"`, 'x-lec-load': 'ok', 'x-lec-node': node, 'x-lec-genesis': 'cd'.repeat(32) },
      });
    });
    const client = new IndexerClient(transport);
    for (let i = 0; i < 33; i++) await client.header(i);
    expect(client.etagCacheSize).toBe(32); // FIFO evict (not clear(): a clear would leave only 1)

    seenInm = null;
    await client.header(1); // a newer entry is still cached
    expect(seenInm).not.toBeNull();
    seenInm = null;
    await client.header(0); // the oldest entry was evicted → no If-None-Match
    expect(seenInm).toBeNull();

    // A response from a different node updates the cache key namespace: old-node entries are not replayed.
    node = 'node-bbbbbbbb';
    await client.header(2);
    seenInm = null;
    await client.header(1);
    expect(seenInm).toBeNull();
  });

  it('Agent #630: cappedRetryDelayMs bounds client backoff (Retry-After 59103 never sleeps 16 hours)', () => {
    expect(cappedRetryDelayMs(59_103)).toBe(300_000);
    expect(cappedRetryDelayMs(120)).toBe(120_000);
    expect(cappedRetryDelayMs(10)).toBe(60_000);
    expect(cappedRetryDelayMs(null)).toBe(60_000);
    expect(cappedRetryDelayMs(undefined)).toBe(60_000);
  });

  it('keeps 503 Retry-After / loadState / failover in IndexerError instead of flattening', async () => {
    const { client } = clientWith(
      () =>
        new Response(JSON.stringify({ ok: false, error: { lec_code: 'E-1102', message: 'QUOTA_SHED' } }), {
          status: 503,
          headers: {
            'x-lec-load': 'limit',
            'x-lec-quota': 'read=90;write=0;req=30;reset=9',
            'x-lec-failover': 'https://node2.example',
            'retry-after': '45',
          },
        }),
    );
    let caught: unknown = null;
    try {
      await client.tip();
    } catch (e) {
      caught = e;
    }
    expect(caught).toBeInstanceOf(IndexerError);
    const err = caught as IndexerError;
    expect(err.code).toBe('E-1102');
    expect(err.status).toBe(503);
    expect(err.retryAfterSec).toBe(45);
    expect(err.loadState).toBe('limit');
    expect(err.failoverUrl).toBe('https://node2.example');

    // A bare 503 without a lec_code falls back to E-1102 (QUOTA_SHED), and an invalid
    // failover header is dropped.
    const bare = clientWith(
      () => new Response('{}', { status: 503, headers: { 'x-lec-failover': 'http://evil.example' } }),
    );
    await expect(bare.client.tip()).rejects.toMatchObject({ code: 'E-1102', failoverUrl: undefined });
  });

  it('validates numeric query inputs strictly', async () => {
    const { client, calls } = clientWith(() => new Response('{"blocks":[],"start":0,"count":0}'));
    await expect(client.compact(-1, 10)).rejects.toThrow(RangeError);
    await expect(client.compact(0, Number.NaN)).rejects.toThrow(RangeError);
    await expect(client.compact(1.5, 10)).rejects.toThrow(RangeError);
    expect(() => client.subtrees(0, -1, 4)).toThrow(RangeError);
    expect(() => client.header(-2)).toThrow(RangeError);
    expect(() => client.bundle(-1)).toThrow(RangeError);
    expect(calls.length).toBe(0);
  });

  it('wires /health, /v1/status, /v1/pow, /v1/bundles/:height and /v1/peers', async () => {
    const { client, calls } = clientWith((url) => {
      if (url === '/health') return new Response(JSON.stringify({ ok: true, height: 10, genesis_hash: 'aa' }));
      if (url === '/v1/status') {
        return new Response(
          JSON.stringify({
            ok: true,
            height: 10,
            storage_backend: 'neon',
            sync: { syncing: false, halted: true, halt_reason: 'ARCHIVE_CONFLICT epoch 3' },
            quota: { read: 1, write: 2, req: 3, reset: 4 },
          }),
        );
      }
      if (url === '/v1/pow') return new Response(JSON.stringify({ ok: true, next_height: 11, window: [] }));
      if (url === '/v1/bundles/5') {
        return new Response(JSON.stringify({ ok: true, height: 5, epoch: 0, lo_height: 0, hi_height: 5, sha256: 'ff', byte_len: 3, data_hex: '010203' }));
      }
      if (url === '/v1/peers') return new Response(JSON.stringify({ cards: [{ node_id: 'n1' }] }));
      return new Response('{}', { status: 404 });
    });
    expect((await client.health()).height).toBe(10);
    const st = await client.status();
    expect(st.storage_backend).toBe('neon');
    expect(isArchiveHalted(st)).toBe(true);
    expect(archiveHaltReason(st)).toBe('ARCHIVE_CONFLICT epoch 3');
    expect(isArchiveHalted({ ok: true, sync: { syncing: false, halted: false, halt_reason: null } })).toBe(false);
    expect((await client.pow()).next_height).toBe(11);
    expect((await client.bundle(5)) as { byte_len?: number }).toMatchObject({ byte_len: 3 });
    expect((await client.peers()).cards.length).toBe(1);
    expect(calls.map((c) => c.url)).toEqual(['/health', '/v1/status', '/v1/pow', '/v1/bundles/5', '/v1/peers']);
  });

  it('evaluates peer cards: genesis/pvk mismatch and non-https URL are locked', () => {
    const card = {
      node_id: 'node-a',
      url: 'https://node-a.example',
      genesis_hash: 'AA'.repeat(32),
      chain_id: 'lec-testnet',
      operator_id: 'op1',
      storage_backend: 'neon',
      capabilities: ['relay', 'verifier'],
      height: 10,
      finalized_height: 9,
      head_root: '00',
      checkpoint_hash: '00',
      ts: 1,
      valid_until: 9_999_999_999,
      sig: '00',
    };
    expect(evaluatePeerCard(card, { genesisHash: 'aa'.repeat(32), nowSec: 100 })).toMatchObject({ selectable: true, mismatch: false });
    const bad = evaluatePeerCard(card, { genesisHash: 'bb'.repeat(32), nowSec: 100 });
    expect(bad).toMatchObject({ selectable: false, mismatch: true });
    expect(bad.reasons).toContain('genesis_hash mismatch');
    expect(evaluatePeerCard({ ...card, pvk_sha256: 'cc' }, { pvkSha256: 'dd', nowSec: 100 }).mismatch).toBe(true);
    expect(evaluatePeerCard({ ...card, url: 'http://remote.example' }, {}).urlOk).toBe(false);
    expect(evaluatePeerCard(card, { nowSec: 9_999_999_999 + 5 }).selectable).toBe(false);
  });

  it('inspects the LECB1 bundle layout without inventing fields', () => {
    function makeBundle(kind: 2 | 8, memoLen: number): string {
      const total = 206 + kind * 1529 + memoLen;
      const b = new Uint8Array(total);
      b.set([0x4c, 0x45, 0x43, 0x42, 0x31], 0); // LECB1
      b[5] = 2; // version
      b[6] = 3; // circuit_version u16 LE = 3
      b[7] = 0;
      b[8] = kind;
      b[9] = 0;
      for (let i = 10; i < 202; i++) b[i] = i & 0xff;
      const t = total - 4;
      b[t] = total & 0xff;
      b[t + 1] = (total >> 8) & 0xff;
      b[t + 2] = (total >> 16) & 0xff;
      b[t + 3] = (total >>> 24) & 0xff;
      let hex = '';
      for (const x of b) hex += x.toString(16).padStart(2, '0');
      return hex;
    }
    const insp = inspectBundleHex(makeBundle(2, 12));
    expect(insp.magic).toBe('LECB1');
    expect(insp.magicOk).toBe(true);
    expect(insp.version).toBe(2);
    expect(insp.circuitVersion).toBe(3);
    expect(insp.kind).toBe(2);
    expect(insp.bundleWeight).toBe('[2]');
    expect(insp.actionCount).toBe(2);
    expect(insp.anchor).toHaveLength(64);
    expect(insp.extDataHash).toHaveLength(64);
    expect(insp.proofBytes).toBe(128);
    expect(insp.memoBytes).toBe(12);
    expect(insp.bundleLenOk).toBe(true);
    expect(inspectBundleHex(makeBundle(8, 0)).bundleWeight).toBe('[8]');
    // Short / invalid data stays honest (never invents).
    expect(inspectBundleHex('0102').truncated).toBe(true);
    expect(inspectBundleHex('zz').truncated).toBe(true);
    expect(inspectBundleHex('')).toMatchObject({ byteLength: 0, magic: null, bundleLenOk: false });
  });
});

// ---------------------------------------------------------------------------------------------
// Bidi / zero-width sanitizer + ZIP-321 message
// ---------------------------------------------------------------------------------------------

describe('stripBidiControls / stripDangerousBidi / ZIP-321 message', () => {
  it('strips bidi controls while preserving Persian ZWNJ', () => {
    expect(stripBidiControls('abc\u202Edef\u2066ghi\u200E')).toBe('abcdefghi');
    expect(stripDangerousBidi('a\u200Bb\u200Dc\u061Cd')).toBe('abcd');
    expect(stripDangerousBidi('می\u200Cرود')).toBe('می\u200Cرود'); // ZWNJ preserved
    expect(sanitizeLabel('  hi\nthere  ', 5)).toBe('hi th');
    expect(sanitizeMemoText('pay\u202E 100\u200B')).toBe('pay 100');
  });

  it('sanitizes ZIP-321 message on build and parse', () => {
    // Use a real address from WASM.
    const d = JSON.parse(realWasm.derive_keys_json('33'.repeat(32), 0, 0x4c, 0));
    const built = buildUri({ address: d.zu, networkId: 0x4c, message: 'hello\u202Eevil\u200B' });
    expect(built.ok).toBe(true);
    if (!built.ok) return;
    expect(built.uri).not.toContain('\u202E');
    expect(built.uri).not.toContain('\u200B');
    const parsed = parseUri(built.uri, 0x4c);
    expect(parsed.ok).toBe(true);
    if (parsed.ok) expect(parsed.uri.message).toBe('helloevil');
    // Incoming URI carrying an RLO is sanitized on parse.
    const dirty = `lemonz:${d.zu}?message=${encodeURIComponent('a\u202Eb')}`;
    const p2 = parseUri(dirty, 0x4c);
    expect(p2.ok).toBe(true);
    if (p2.ok) expect(p2.uri.message).toBe('ab');
  });
});

describe('OhttpClient — Phase 6 concurrency/pin invariants (Agent #581)', () => {
  it('reserves pending slots before awaiting the port so concurrent cold-start seals cannot overflow maxPending', async () => {
    const fake = makeFakePort();
    let releasePort!: (p: OhttpWasmPort) => void;
    const portGate = new Promise<OhttpWasmPort>((r) => {
      releasePort = r;
    });
    const client = new OhttpClient(() => portGate, { maxPending: 2 });
    const calls = Array.from({ length: 5 }, () => client.seal('ab', 16_384, 'GET', 'a', '/v1/tip', '', ''));
    // All 5 seal() calls reached the port await; release the port now.
    releasePort(fake.port);
    const results = await Promise.all(calls);
    expect(results.filter((r) => r.ok)).toHaveLength(2);
    expect(results.filter((r) => !r.ok && r.code === 'E-0501')).toHaveLength(3);
    expect(client.pendingCount).toBe(2);
    expect(fake.pending.size).toBe(2);
  });

  it('duplicate request_id frees the colliding slot on both sides and fails closed', async () => {
    let aborts = 0;
    const fixedPort: OhttpWasmPort = {
      ohttp_seal_request_json: () => JSON.stringify({ ok: true, request_id: 42, request_hex: 'ab'.repeat(16_384) }),
      ohttp_open_response_json: () => JSON.stringify({ ok: false, code: 'E-0201', message: 'no' }),
      ohttp_abort_request: () => {
        aborts++;
        return true;
      },
    };
    const client = new OhttpClient(fixedPort);
    const first = await client.seal('ab', 16_384, 'GET', 'a', '/v1/tip', '', '');
    expect(first.ok).toBe(true);
    expect(client.pendingIds()).toEqual([42]);
    const dup = await client.seal('ab', 16_384, 'GET', 'a', '/v1/tip', '', '');
    expect(dup).toMatchObject({ ok: false, code: 'E-0202' });
    // JS map and WASM slot agree: neither still holds id 42.
    expect(client.pendingCount).toBe(0);
    expect(aborts).toBe(1);
  });

  it('keyId pin is a uint8 (RFC 9458 §3.1): 0 and 255 accepted, 256 rejected', () => {
    const fake = makeFakePort({ pinned: true });
    expect(() => new OhttpClient(fake.port, { keyId: 0 })).not.toThrow();
    expect(() => new OhttpClient(fake.port, { keyId: 255 })).not.toThrow();
    expect(() => new OhttpClient(fake.port, { keyId: 256 })).toThrow(RangeError);
    expect(() => new OhttpClient(fake.port, { keyId: -1 })).toThrow(RangeError);
  });

  it('abort() without a resolved port never lazily instantiates the WASM loader', async () => {
    let loaderCalls = 0;
    const client = new OhttpClient(async () => {
      loaderCalls++;
      return makeFakePort().port;
    });
    await client.abort(99);
    expect(loaderCalls).toBe(0);
    expect(client.pendingCount).toBe(0);
  });
});
