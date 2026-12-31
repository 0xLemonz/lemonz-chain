import { describe, expect, it } from 'vitest';
import {
  LIVE_INDEXER_BASE,
  handleProxy,
  isAllowedGetPath,
  isSafeUpstreamHeaderValue,
  resolveUpstreamBase,
  type PagesFunctionContext,
} from '../functions/v1/[[path]]';

const PORTAL_ORIGIN = 'https://lemonz-portal-quu.pages.dev';
const makeRequest = (url: string, init?: RequestInit) => new Request(url, init);

const jsonUpstream = (payload: unknown, status = 200, headers: Record<string, string> = {}) =>
  new Response(JSON.stringify(payload), {
    status,
    headers: { 'content-type': 'application/json', ...headers },
  });

describe('portal live /v1 proxy — read-only GET allowlist', () => {
  it('forwards allowlisted GET /v1/tip and /v1/status with normalized headers', async () => {
    for (const path of ['/v1/tip', '/v1/status', '/v1/pow', '/v1/value-pools', '/v1/fee-schedule', '/v1/compact', '/v1/peers']) {
      let seenUrl = '';
      let seenInit: RequestInit | undefined;
      const fetchImpl = (async (input: RequestInfo | URL, init?: RequestInit) => {
        seenUrl = String(input);
        seenInit = init;
        return jsonUpstream({ ok: true }, 200, { 'x-lec-load': 'ok', 'x-lec-genesis': '99'.repeat(32) });
      }) as typeof fetch;
      const res = await handleProxy(makeRequest(`${PORTAL_ORIGIN}${path}`), { fetchImpl });
      expect(res.status).toBe(200);
      expect(seenUrl).toBe(`${LIVE_INDEXER_BASE}${path}`);
      expect(seenInit?.method).toBe('GET');
      expect(seenInit?.redirect).toBe('manual');
      expect(res.headers.get('cache-control')).toBe('no-store');
      expect(res.headers.get('x-lec-load')).toBe('ok');
      expect(res.headers.get('x-lec-genesis')).toBe('99'.repeat(32));
    }
  });

  it('forwards /v1/compact with its query string and allows headers/bundles heights', async () => {
    let seen = '';
    const fetchImpl = (async (input: RequestInfo | URL) => {
      seen = String(input);
      return jsonUpstream({ blocks: [] });
    }) as typeof fetch;
    const res = await handleProxy(makeRequest(`${PORTAL_ORIGIN}/v1/compact?start=0&count=20`), { fetchImpl });
    expect(res.status).toBe(200);
    expect(seen).toBe(`${LIVE_INDEXER_BASE}/v1/compact?start=0&count=20`);
    expect(isAllowedGetPath('/v1/headers/0')).toBe(true);
    expect(isAllowedGetPath('/v1/bundles/3')).toBe(true);
    expect(isAllowedGetPath('/v1/faucet')).toBe(false);
    expect(isAllowedGetPath('/v1/faucet/balance')).toBe(false);
    expect(isAllowedGetPath('/v1/nope')).toBe(false);
  });

  it('portal proxy is strictly GET-only: POST /v1/faucet, POST /v1/tip and any other method ⇒ 405 Allow: GET', async () => {
    let called = false;
    const fetchImpl = (async () => {
      called = true;
      return jsonUpstream({});
    }) as typeof fetch;
    for (const [method, path] of [
      ['POST', '/v1/faucet'],
      ['POST', '/v1/tip'],
      ['PUT', '/v1/status'],
      ['DELETE', '/v1/tip'],
    ] as const) {
      const res = await handleProxy(makeRequest(`${PORTAL_ORIGIN}${path}`, { method, body: method === 'POST' ? '{"address":"x"}' : undefined }), {
        fetchImpl,
      });
      expect(res.status).toBe(405);
      expect(res.headers.get('allow')).toBe('GET');
      expect(((await res.json()) as { error: { lec_code: string } }).error.lec_code).toBe('E-0903');
    }
    expect(called).toBe(false);
  });

  it('rejects non-allowlisted routes, traversal, tx lookups and secret query parameter names', async () => {
    let called = false;
    const fetchImpl = (async () => {
      called = true;
      return jsonUpstream({});
    }) as typeof fetch;
    const unknown = await handleProxy(makeRequest(`${PORTAL_ORIGIN}/v1/unknown-route`), { fetchImpl });
    expect(unknown.status).toBe(404);
    for (const path of ['/v1/..%2f..%2fsecret', '/v1/tx/' + 'bb'.repeat(32), '/v1/tip?viewkey=secret']) {
      const res = await handleProxy(makeRequest(`${PORTAL_ORIGIN}${path}`), { fetchImpl });
      expect([400, 403]).toContain(res.status);
    }
    expect(called).toBe(false);
  });

  it('passes real upstream errors through, rejects 3xx, and maps network failures to truthful 502 JSON', async () => {
    const notFound = (async () =>
      jsonUpstream({ ok: false, error: { lec_code: 'E-0903', message: 'not found' } }, 404)) as typeof fetch;
    const r404 = await handleProxy(makeRequest(`${PORTAL_ORIGIN}/v1/tip`), { fetchImpl: notFound });
    expect(r404.status).toBe(404);
    expect(r404.headers.get('cache-control')).toBe('no-store');

    const redirectImpl = (async () => new Response(null, { status: 301, headers: { location: 'https://evil.example' } })) as typeof fetch;
    const r302 = await handleProxy(makeRequest(`${PORTAL_ORIGIN}/v1/tip`), { fetchImpl: redirectImpl });
    expect(r302.status).toBe(502);

    const failing = (async () => {
      throw new Error('dns down');
    }) as typeof fetch;
    const n = await handleProxy(makeRequest(`${PORTAL_ORIGIN}/v1/tip`), { fetchImpl: failing });
    expect(n.status).toBe(502);
    const body = (await n.json()) as { error: { lec_code: string; message: string } };
    expect(body.error.lec_code).toBe('E-0404');
    expect(body.error.message).toContain('live indexer unreachable');
  });

  it('forwards value-validated diagnostics (X-LEC-Load/Quota/Genesis/Node, Retry-After, X-Robots-Tag) and drops unsafe headers', async () => {
    const fetchImpl = (async () =>
      jsonUpstream({ ok: true }, 200, {
        'x-lec-load': 'ok',
        'x-lec-quota': 'read=1;write=0;req=2;solo=0;reset=1798761600',
        'x-lec-genesis': '99'.repeat(32),
        'x-lec-node': 'local-no',
        'retry-after': '42',
        'x-robots-tag': 'noindex, nofollow',
        'x-lec-evil': 'must-not-pass',
      })) as typeof fetch;
    const res = await handleProxy(makeRequest(`${PORTAL_ORIGIN}/v1/status`), { fetchImpl });
    expect(res.headers.get('x-lec-load')).toBe('ok');
    expect(res.headers.get('x-lec-quota')).toBe('read=1;write=0;req=2;solo=0;reset=1798761600');
    expect(res.headers.get('x-lec-genesis')).toBe('99'.repeat(32));
    expect(res.headers.get('x-lec-node')).toBe('local-no');
    expect(res.headers.get('retry-after')).toBe('42');
    expect(res.headers.get('x-robots-tag')).toBe('noindex, nofollow');
    expect(res.headers.get('x-lec-evil')).toBeNull();
    expect(res.headers.get('cache-control')).toBe('no-store');
    expect(isSafeUpstreamHeaderValue('x-lec-load', '<script>')).toBe(false);
  });

  it('resolves an HTTPS upstream override or falls back to the pinned live edge, and onRequest wires the context', async () => {
    expect(resolveUpstreamBase()).toBe(LIVE_INDEXER_BASE);
    expect(resolveUpstreamBase({ LEC_LIVE_INDEXER_BASE: 'https://edge.example/' })).toBe('https://edge.example');
    expect(resolveUpstreamBase({ LEC_LIVE_INDEXER_BASE: 'http://insecure.example' })).toBe(LIVE_INDEXER_BASE);

    let seenUrl = '';
    const originalFetch = globalThis.fetch;
    globalThis.fetch = (async (input: RequestInfo | URL) => {
      seenUrl = String(input);
      return jsonUpstream({ ok: true });
    }) as typeof fetch;
    try {
      const { onRequest } = await import('../functions/v1/[[path]]');
      const ctx: PagesFunctionContext = {
        request: makeRequest(`${PORTAL_ORIGIN}/v1/tip`),
        env: { LEC_LIVE_INDEXER_BASE: 'https://edge.example' },
      };
      const res = await onRequest(ctx);
      expect(res.status).toBe(200);
      expect(seenUrl).toBe('https://edge.example/v1/tip');
    } finally {
      globalThis.fetch = originalFetch;
    }
  });
});
