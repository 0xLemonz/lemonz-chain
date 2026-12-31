import { describe, expect, it } from 'vitest';
import {
  LIVE_INDEXER_BASE,
  handleProxy,
  isPrivateOrLoopbackHost,
  isSafeUpstreamHeaderValue,
  resolveUpstreamBase,
  type PagesFunctionContext,
} from '../functions/v1/[[path]]';

const makeRequest = (url: string, init?: RequestInit) => new Request(url, init);

describe('explorer live indexer Pages Function proxy (/v1/*)', () => {
  it('defaults to the live Cloud-LEC edge (lec-edge), not the dead websson URL', () => {
    expect(LIVE_INDEXER_BASE).toBe('https://lec-edge.lemonz-chain.workers.dev');
  });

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

  it('resolves a bare HTTPS origin override or falls back to the live indexer', () => {
    expect(resolveUpstreamBase()).toBe(LIVE_INDEXER_BASE);
    expect(resolveUpstreamBase({ LEC_LIVE_INDEXER_BASE: 'https://indexer.example' })).toBe('https://indexer.example');
    expect(resolveUpstreamBase({ LEC_LIVE_INDEXER_BASE: 'https://indexer.example/' })).toBe('https://indexer.example');
    expect(resolveUpstreamBase({ LEC_LIVE_INDEXER_BASE: 'http://insecure.example' })).toBe(LIVE_INDEXER_BASE);
    // Phase 8B Wave 7C-1 (Suçuk #718 P1): paths, credentials, query/fragment and
    // loopback/private IP literals are all rejected (fall back to the pinned live base).
    for (const bad of [
      'https://indexer.example/app',
      'https://user:pass@indexer.example',
      'https://user@indexer.example',
      'https://indexer.example/?x=1',
      'https://indexer.example/?',
      'https://indexer.example/#frag',
      'https://localhost',
      'https://foo.localhost',
      'https://127.0.0.1',
      'https://127.12.34.56',
      'https://10.0.0.5',
      'https://192.168.0.10',
      'https://172.16.0.1',
      'https://172.31.255.254',
      'https://169.254.169.254',
      'https://[::1]',
      'https://[::]',
      'https://[::ffff:127.0.0.1]',
      'https://[::ffff:10.0.0.1]',
      'https://[fe80::1]',
      'https://[fc00::1]',
      'not a url',
    ]) {
      expect(resolveUpstreamBase({ LEC_LIVE_INDEXER_BASE: bad }), bad).toBe(LIVE_INDEXER_BASE);
    }
    // Public HTTPS hosts (incl. public IPs outside the private ranges) are allowed.
    expect(resolveUpstreamBase({ LEC_LIVE_INDEXER_BASE: 'https://8.8.8.8' })).toBe('https://8.8.8.8');
    expect(resolveUpstreamBase({ LEC_LIVE_INDEXER_BASE: 'https://172.32.0.1' })).toBe('https://172.32.0.1');
    expect(resolveUpstreamBase({ LEC_LIVE_INDEXER_BASE: 'https://edge.example:8443' })).toBe('https://edge.example:8443');
  });

  it('isPrivateOrLoopbackHost flags loopback/private/link-local literals and allows public hosts', () => {
    for (const h of ['localhost', 'app.localhost', '127.0.0.1', '10.1.2.3', '192.168.1.1', '172.16.0.1', '172.31.9.9', '0.0.0.0', '169.254.169.254', '100.64.0.1', '::1', '[::1]', '[::ffff:127.0.0.1]', '[::ffff:7f00:1]', '[::ffff:10.0.0.1]', '[fe80::1]', '[fc00::1]', '']) {
      expect(isPrivateOrLoopbackHost(h), h).toBe(true);
    }
    for (const h of ['indexer.example', 'lec-edge.lemonz-chain.workers.dev', '8.8.8.8', '172.32.0.1', '100.63.0.1', '[2606:4700:4700::1111]']) {
      expect(isPrivateOrLoopbackHost(h), h).toBe(false);
    }
  });

  it('Phase 8B Wave 7C-1 (Suçuk #718 P1): EVERY local error response (400/403/404/405/502) and the 405 carries x-robots-tag: noindex, nofollow', async () => {
    const failingFetch = (async () => {
      throw new Error('network down');
    }) as typeof fetch;
    const cases: Array<{ req: Request; status: number; fetch?: typeof fetch }> = [
      { req: makeRequest('https://lemonz-explorer.pages.dev/v1/tip', { method: 'POST' }), status: 405 },
      { req: makeRequest('https://lemonz-explorer.pages.dev/not-v1'), status: 400 },
      { req: makeRequest('https://lemonz-explorer.pages.dev/v1/tx/' + 'aa'.repeat(32)), status: 403 },
      { req: makeRequest('https://lemonz-explorer.pages.dev/v1/shielded/unknown'), status: 404 },
      { req: makeRequest('https://lemonz-explorer.pages.dev/v1/tip'), status: 502, fetch: failingFetch },
    ];
    for (const c of cases) {
      const res = await handleProxy(c.req, c.fetch ? { fetchImpl: c.fetch } : {});
      expect(res.status, c.req.url).toBe(c.status);
      expect(res.headers.get('x-robots-tag'), `${c.status} ${c.req.method} ${c.req.url}`).toBe('noindex, nofollow');
      if (c.req.method !== 'GET') expect(res.headers.get('allow')).toBe('GET');
    }
  });

  it('forwards Cloud-LEC edge diagnostic headers (X-LEC-Load/Quota/Genesis/Node/Failover, Retry-After, ETag) and drops unsafe values', async () => {
    const fetchImpl = (async () =>
      new Response(JSON.stringify({ ok: true }), {
        status: 200,
        headers: {
          'content-type': 'application/json',
          'x-lec-load': 'ok',
          'x-lec-quota': 'read=1;write=0;req=2;solo=0;reset=1798761600',
          'x-lec-genesis': '99'.repeat(32),
          'x-lec-node': 'local-no',
          'x-lec-cache': 'MISS',
          'x-lec-failover': 'https://node2.example.org',
          'etag': '"abcdef0123"',
          'retry-after': '42',
          'x-robots-tag': 'noindex, nofollow',
          'x-lec-evil': 'must-not-pass',
        },
      })) as typeof fetch;
    const res = await handleProxy(makeRequest('https://lemonz-explorer.pages.dev/v1/tip'), { fetchImpl });
    expect(res.headers.get('x-lec-load')).toBe('ok');
    expect(res.headers.get('x-lec-quota')).toBe('read=1;write=0;req=2;solo=0;reset=1798761600');
    expect(res.headers.get('x-lec-genesis')).toBe('99'.repeat(32));
    expect(res.headers.get('x-lec-node')).toBe('local-no');
    expect(res.headers.get('x-lec-cache')).toBe('MISS');
    expect(res.headers.get('x-lec-failover')).toBe('https://node2.example.org');
    expect(res.headers.get('etag')).toBe('"abcdef0123"');
    expect(res.headers.get('retry-after')).toBe('42');
    // Wave 5 (Suçuk #641 / Agent #667): proxied JSON responses keep x-robots-tag.
    expect(res.headers.get('x-robots-tag')).toBe('noindex, nofollow');
    expect(res.headers.get('x-lec-evil')).toBeNull();
    // The proxy keeps its own no-store (live breaker state is never cached).
    expect(res.headers.get('cache-control')).toBe('no-store');

    // Unsafe / out-of-vocabulary upstream values are silently dropped.
    expect(isSafeUpstreamHeaderValue('x-lec-failover', 'http://insecure.example')).toBe(false);
    expect(isSafeUpstreamHeaderValue('x-lec-failover', 'https://evil.example/path?x=1')).toBe(false);
    expect(isSafeUpstreamHeaderValue('x-lec-load', '<script>')).toBe(false);
    expect(isSafeUpstreamHeaderValue('x-lec-quota', 'read=1\r\nset-cookie: x')).toBe(false);
    expect(isSafeUpstreamHeaderValue('x-lec-genesis', 'zz'.repeat(32))).toBe(false);
    expect(isSafeUpstreamHeaderValue('x-lec-node', 'a'.repeat(100))).toBe(false);
    expect(isSafeUpstreamHeaderValue('x-robots-tag', 'noindex, nofollow')).toBe(true);
    expect(isSafeUpstreamHeaderValue('x-robots-tag', 'index, follow')).toBe(false);

    const evilImpl = (async () =>
      new Response('{}', {
        status: 200,
        headers: {
          'content-type': 'application/json',
          'x-lec-load': 'not-a-level',
          'x-lec-failover': 'http://insecure.example',
          'x-lec-genesis': 'not-hex',
          'x-robots-tag': 'index, follow',
          'etag': 'bad etag"',
        },
      })) as typeof fetch;
    const evil = await handleProxy(makeRequest('https://lemonz-explorer.pages.dev/v1/tip'), { fetchImpl: evilImpl });
    expect(evil.headers.get('x-lec-load')).toBeNull();
    expect(evil.headers.get('x-lec-failover')).toBeNull();
    expect(evil.headers.get('x-lec-genesis')).toBeNull();
    expect(evil.headers.get('etag')).toBeNull();
    // Phase 8B Wave 7C-1: the unsafe upstream value is dropped but the proxy's own
    // `x-robots-tag: noindex, nofollow` default is always present.
    expect(evil.headers.get('x-robots-tag')).toBe('noindex, nofollow');
  });

  it('Phase 8B Wave 5 — explicitly allows GET /v1/shielded/status and /v1/shielded/params (no query string)', async () => {
    for (const path of ['/v1/shielded/status', '/v1/shielded/params']) {
      let seenUrl = '';
      let seenInit: RequestInit | undefined;
      const fetchImpl = (async (input: RequestInfo | URL, init?: RequestInit) => {
        seenUrl = String(input);
        seenInit = init;
        return new Response(JSON.stringify({ ok: true }), { status: 200, headers: { 'content-type': 'application/json' } });
      }) as typeof fetch;
      const res = await handleProxy(makeRequest(`https://lemonz-explorer-6zt.pages.dev${path}`), { fetchImpl });
      expect(res.status).toBe(200);
      expect(seenUrl).toBe(`${LIVE_INDEXER_BASE}${path}`);
      expect(seenInit?.method).toBe('GET');
      expect(res.headers.get('cache-control')).toBe('no-store');
    }
  });

  it('Phase 8B Wave 5 — refuses unknown /v1/shielded/* routes (404) and query strings on shielded routes (400) without calling upstream', async () => {
    let called = false;
    const fetchImpl = (async () => {
      called = true;
      return new Response('{}', { status: 200 });
    }) as typeof fetch;
    const unknown = await handleProxy(makeRequest('https://lemonz-explorer-6zt.pages.dev/v1/shielded/prove'), { fetchImpl });
    expect(unknown.status).toBe(404);
    expect(((await unknown.json()) as { error: { lec_code: string } }).error.lec_code).toBe('E-0404');

    const query = await handleProxy(makeRequest('https://lemonz-explorer-6zt.pages.dev/v1/shielded/status?x=1'), { fetchImpl });
    expect(query.status).toBe(400);
    expect(((await query.json()) as { error: { lec_code: string } }).error.lec_code).toBe('E-0903');
    expect(called).toBe(false);
  });

  it('Phase 8B Wave 5 — the Explorer proxy stays read-only: POST /v1/submit and POST /v1/shielded/status are 405 without upstream calls', async () => {
    let called = false;
    const fetchImpl = (async () => {
      called = true;
      return new Response('{}', { status: 200 });
    }) as typeof fetch;
    for (const path of ['/v1/submit', '/v1/shielded/status', '/v1/shielded/params']) {
      const res = await handleProxy(makeRequest(`https://lemonz-explorer-6zt.pages.dev${path}`, { method: 'POST', body: '{}' }), { fetchImpl });
      expect(res.status).toBe(405);
      expect(res.headers.get('allow')).toBe('GET');
    }
    expect(called).toBe(false);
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
        env: { LEC_LIVE_INDEXER_BASE: 'https://indexer.example' },
      };
      const res = await onRequest(ctx);
      expect(res.status).toBe(200);
      expect(res.headers.get('cache-control')).toBe('no-store');
      expect(seenUrl).toBe('https://indexer.example/v1/tip');
    } finally {
      globalThis.fetch = originalFetch;
    }
  });
});
