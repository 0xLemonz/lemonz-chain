import { describe, expect, it } from 'vitest';
import {
  LIVE_INDEXER_BASE,
  handleProxy,
  resolveUpstreamBase,
  type PagesFunctionContext,
} from '../functions/v1/[[path]]';

const makeRequest = (url: string, init?: RequestInit) => new Request(url, init);

describe('explorer live indexer Pages Function proxy (/v1/*)', () => {
  it('forwards read-only GET /v1/tip to the live testnet base and normalizes headers', async () => {
    let seenUrl = '';
    let seenInit: RequestInit | undefined;
    const fetchImpl = (async (input: RequestInfo | URL, init?: RequestInit) => {
      seenUrl = String(input);
      seenInit = init;
      return new Response(JSON.stringify({ height: 0, hash: 'd0'.repeat(32) }), {
        status: 200,
        headers: {
          'content-type': 'application/json',
          'cache-control': 'public, max-age=60',
          'x-lec-provenance': 'state',
          'x-lec-finality-state': 'POW_UNFINALIZED',
        },
      });
    }) as typeof fetch;

    const res = await handleProxy(makeRequest('https://lemonz-explorer.pages.dev/v1/tip'), {
      fetchImpl,
      upstreamBase: LIVE_INDEXER_BASE,
    });
    expect(seenUrl).toBe(`${LIVE_INDEXER_BASE}/v1/tip`);
    expect(seenInit?.method).toBe('GET');
    expect((seenInit?.headers as Record<string, string>).Accept).toBe('application/json');
    expect(res.status).toBe(200);
    expect(res.headers.get('content-type')).toBe('application/json; charset=utf-8');
    expect(res.headers.get('cache-control')).toBe('no-store');
    expect(res.headers.get('x-content-type-options')).toBe('nosniff');
    expect(res.headers.get('x-lec-provenance')).toBe('state');
    expect(res.headers.get('x-lec-finality-state')).toBe('POW_UNFINALIZED');
    expect(await res.json()).toMatchObject({ height: 0 });
  });

  it('preserves the query string for /v1/compact and refuses non-GET', async () => {
    let seen = '';
    const fetchImpl = (async (input: RequestInfo | URL) => {
      seen = String(input);
      return new Response(JSON.stringify({ blocks: [] }), { status: 200 });
    }) as typeof fetch;
    const res = await handleProxy(
      makeRequest('https://lemonz-explorer.pages.dev/v1/compact?start=0&count=20'),
      { fetchImpl },
    );
    expect(res.status).toBe(200);
    expect(seen).toBe(`${LIVE_INDEXER_BASE}/v1/compact?start=0&count=20`);

    let called = false;
    const post = await handleProxy(makeRequest('https://lemonz-explorer.pages.dev/v1/tip', { method: 'POST' }), {
      fetchImpl: (async () => {
        called = true;
        return new Response('{}');
      }) as typeof fetch,
    });
    expect(post.status).toBe(405);
    expect(post.headers.get('allow')).toBe('GET');
    expect(called).toBe(false);
    expect(await post.json()).toMatchObject({ ok: false, error: { lec_code: 'E-0903' } });
  });

  it('passes through real upstream errors without inventing data', async () => {
    const body = { ok: false, error: { lec_code: 'E-0903', message: 'E-0903: not found: /v1/nope' } };
    const fetchImpl = (async () =>
      new Response(JSON.stringify(body), {
        status: 404,
        headers: { 'content-type': 'application/json' },
      })) as typeof fetch;
    const res = await handleProxy(makeRequest('https://lemonz-explorer.pages.dev/v1/nope'), { fetchImpl });
    expect(res.status).toBe(404);
    expect(res.headers.get('content-type')).toBe('application/json; charset=utf-8');
    expect(res.headers.get('cache-control')).toBe('no-store');
    expect(await res.json()).toEqual(body);
  });

  it('turns network failures into a truthful 502 JSON error', async () => {
    const fetchImpl = (async () => {
      throw new Error('dns down');
    }) as typeof fetch;
    const res = await handleProxy(makeRequest('https://lemonz-explorer.pages.dev/v1/tip'), { fetchImpl });
    expect(res.status).toBe(502);
    expect(res.headers.get('content-type')).toBe('application/json; charset=utf-8');
    const body = (await res.json()) as { ok: boolean; error: { lec_code: string; message: string } };
    expect(body.ok).toBe(false);
    expect(body.error.lec_code).toBe('E-0404');
    expect(body.error.message).toContain('live indexer unreachable');
  });

  it('rejects traversal, tx lookup, and secrets in query strings', async () => {
    let called = false;
    const fetchImpl = (async () => {
      called = true;
      return new Response('{}');
    }) as typeof fetch;
    for (const path of [
      '/v1/..%2f..%2fsecret',
      '/v1/tx/' + 'aa'.repeat(32),
      '/v1/tip?viewkey=secret',
    ]) {
      const res = await handleProxy(makeRequest(`https://lemonz-explorer.pages.dev${path}`), { fetchImpl });
      expect([400, 403]).toContain(res.status);
    }
    expect(called).toBe(false);
  });

  it('resolves an HTTPS upstream override or falls back to the live indexer', () => {
    expect(resolveUpstreamBase()).toBe(LIVE_INDEXER_BASE);
    expect(resolveUpstreamBase({ LEC_LIVE_INDEXER_BASE: 'https://indexer.example/app/' })).toBe('https://indexer.example/app');
    expect(resolveUpstreamBase({ LEC_LIVE_INDEXER_BASE: 'http://insecure.example' })).toBe(LIVE_INDEXER_BASE);
  });

  it('exported onRequest wires Cloudflare Pages context and env override to the handler', async () => {
    let seenUrl = '';
    // onRequest uses global fetch; use a minimal stub for this wiring test.
    const originalFetch = globalThis.fetch;
    globalThis.fetch = (async (input: RequestInfo | URL) => {
      seenUrl = String(input);
      return new Response('{}', { headers: { 'content-type': 'application/json' } });
    }) as typeof fetch;
    try {
      const { onRequest } = await import('../functions/v1/[[path]]');
      const ctx: PagesFunctionContext = {
        request: makeRequest('https://lemonz-explorer.pages.dev/v1/tip'),
        env: { LEC_LIVE_INDEXER_BASE: 'https://indexer.example/app' },
      };
      const res = await onRequest(ctx);
      expect(res.status).toBe(200);
      expect(res.headers.get('cache-control')).toBe('no-store');
      expect(seenUrl).toBe('https://indexer.example/app/v1/tip');
    } finally {
      globalThis.fetch = originalFetch;
    }
  });
});
