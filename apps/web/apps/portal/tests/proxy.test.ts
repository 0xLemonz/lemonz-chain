import { describe, expect, it } from 'vitest';
import {
  BLOCK_PROXY_CONTENT_TYPE,
  LIVE_INDEXER_BASE,
  MAX_BLOCK_PROXY_BODY_BYTES,
  MIN_BLOCK_WIRE_BYTES,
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

  it('portal proxy is GET-only except POST /v1/block: POST /v1/faucet, POST /v1/tip, POST /v1/work and other methods ⇒ 405 Allow: GET', async () => {
    let called = false;
    const fetchImpl = (async () => {
      called = true;
      return jsonUpstream({});
    }) as typeof fetch;
    for (const [method, path] of [
      ['POST', '/v1/faucet'],
      ['POST', '/v1/tip'],
      ['POST', '/v1/work'],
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

  it('Phase 8B Wave 7C-2: EVERY local error response (400/403/404/405/502) carries x-robots-tag: noindex, nofollow', async () => {
    const failingFetch = (async () => {
      throw new Error('network down');
    }) as typeof fetch;
    let upstreamCalled = false;
    const okFetch = (async () => {
      upstreamCalled = true;
      return jsonUpstream({ ok: true });
    }) as typeof fetch;
    const cases: Array<{ req: Request; status: number; fetch?: typeof fetch }> = [
      { req: makeRequest(`${PORTAL_ORIGIN}/v1/tip`, { method: 'POST' }), status: 405, fetch: okFetch },
      { req: makeRequest(`${PORTAL_ORIGIN}/v1/status`, { method: 'DELETE' }), status: 405, fetch: okFetch },
      { req: makeRequest(`${PORTAL_ORIGIN}/not-v1`), status: 400, fetch: okFetch },
      { req: makeRequest(`${PORTAL_ORIGIN}/v1/tip?viewkey=secret`), status: 400, fetch: okFetch },
      { req: makeRequest(`${PORTAL_ORIGIN}/v1/tx/${'aa'.repeat(32)}`), status: 403, fetch: okFetch },
      { req: makeRequest(`${PORTAL_ORIGIN}/v1/unknown-route`), status: 404, fetch: okFetch },
      { req: makeRequest(`${PORTAL_ORIGIN}/v1/tip`), status: 502, fetch: failingFetch },
    ];
    for (const c of cases) {
      const res = await handleProxy(c.req, { fetchImpl: c.fetch });
      expect(res.status, `${c.req.method} ${c.req.url}`).toBe(c.status);
      expect(res.headers.get('x-robots-tag'), `${c.status} ${c.req.method} ${c.req.url}`).toBe('noindex, nofollow');
      expect(res.headers.get('cache-control')).toBe('no-store');
      if (c.status === 405) expect(res.headers.get('allow')).toBe('GET');
    }
    expect(upstreamCalled).toBe(false);

    // A proxied 200 without an upstream x-robots-tag still carries the default, and an
    // unsafe upstream value (`index, follow`) is dropped in favour of the default.
    const plain = await handleProxy(makeRequest(`${PORTAL_ORIGIN}/v1/tip`), { fetchImpl: okFetch });
    expect(plain.status).toBe(200);
    expect(plain.headers.get('x-robots-tag')).toBe('noindex, nofollow');
    const unsafeUpstream = (async () =>
      jsonUpstream({ ok: true }, 200, { 'x-robots-tag': 'index, follow' })) as typeof fetch;
    const evil = await handleProxy(makeRequest(`${PORTAL_ORIGIN}/v1/tip`), { fetchImpl: unsafeUpstream });
    expect(evil.headers.get('x-robots-tag')).toBe('noindex, nofollow');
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

describe('P0-1 — GET /v1/work proxy with validated X-LEC-Miner-Id', () => {
  it('forwards /v1/work GET, the miner id header, and X-LEC-Load/Quota/Retry-After with no-store', async () => {
    expect(isAllowedGetPath('/v1/work')).toBe(true);
    let seenUrl = '';
    let seenInit: RequestInit | undefined;
    const fetchImpl = (async (input: RequestInfo | URL, init?: RequestInit) => {
      seenUrl = String(input);
      seenInit = init;
      return jsonUpstream({ ok: true, next_height: 1 }, 200, {
        'x-lec-load': 'ok',
        'x-lec-quota': 'read=0;write=0;req=1;solo=1;reset=1798761600',
        'retry-after': '7',
      });
    }) as typeof fetch;
    const res = await handleProxy(
      makeRequest(`${PORTAL_ORIGIN}/v1/work`, { headers: { 'X-LEC-Miner-Id': '0123456789abcdef' } }),
      { fetchImpl },
    );
    expect(res.status).toBe(200);
    expect(seenUrl).toBe(`${LIVE_INDEXER_BASE}/v1/work`);
    expect(seenInit?.method).toBe('GET');
    expect(seenInit?.headers).toMatchObject({ Accept: 'application/json', 'X-LEC-Miner-Id': '0123456789abcdef' });
    expect(res.headers.get('cache-control')).toBe('no-store');
    expect(res.headers.get('x-lec-load')).toBe('ok');
    expect(res.headers.get('x-lec-quota')).toContain('solo=1');
    expect(res.headers.get('retry-after')).toBe('7');
  });

  it('rejects an invalid X-LEC-Miner-Id fail-closed (400) and never forwards the header on other routes', async () => {
    let called = false;
    const fetchImpl = (async () => {
      called = true;
      return jsonUpstream({ ok: true });
    }) as typeof fetch;
    for (const bad of ['short', 'zzzzzzzzzzzzzzzz', '0123456789abcde', '0123456789abcdef0123456789abcdef0', '0123456789abcde-']) {
      const res = await handleProxy(makeRequest(`${PORTAL_ORIGIN}/v1/work`, { headers: { 'X-LEC-Miner-Id': bad } }), { fetchImpl });
      expect(res.status, bad).toBe(400);
    }
    expect(called).toBe(false);

    let otherHeaders: HeadersInit | undefined;
    const spy = (async (_input: RequestInfo | URL, init?: RequestInit) => {
      otherHeaders = init?.headers;
      return jsonUpstream({ ok: true });
    }) as typeof fetch;
    const tip = await handleProxy(makeRequest(`${PORTAL_ORIGIN}/v1/tip`, { headers: { 'X-LEC-Miner-Id': '0123456789abcdef' } }), {
      fetchImpl: spy,
    });
    expect(tip.status).toBe(200);
    expect(otherHeaders).not.toHaveProperty('X-LEC-Miner-Id');
    // Without the header, /v1/work still proxies cleanly.
    let workHeaders: Record<string, string> | undefined;
    const noId = (async (_input: RequestInfo | URL, init?: RequestInit) => {
      workHeaders = init?.headers as Record<string, string>;
      return jsonUpstream({ ok: true });
    }) as typeof fetch;
    const res = await handleProxy(makeRequest(`${PORTAL_ORIGIN}/v1/work`), { fetchImpl: noId });
    expect(res.status).toBe(200);
    expect(workHeaders).toEqual({ Accept: 'application/json' });
  });
});

describe('P0 — POST /v1/block proxy (browser WebWorker miner block submission)', () => {
  const MINER_ID = '0123456789abcdef';

  /** Minimal valid LECBLK1 empty-block wire: magic(7) | header(316) | count(1)=0 | total_len(u32 LE). */
  const makeWire = (length = MIN_BLOCK_WIRE_BYTES): Uint8Array => {
    const out = new Uint8Array(length);
    'LECBLK1'.split('').forEach((ch, i) => (out[i] = ch.charCodeAt(0)));
    if (length >= MIN_BLOCK_WIRE_BYTES) new DataView(out.buffer).setUint32(length - 4, length, true);
    return out;
  };

  const blockHeaders = (extra: Record<string, string> = {}): Record<string, string> => ({
    origin: PORTAL_ORIGIN,
    'content-type': BLOCK_PROXY_CONTENT_TYPE,
    'X-LEC-Miner-Id': MINER_ID,
    ...extra,
  });

  /** Minimal well-formed LECBLK5 wire: magic(7) | header(316) | count(1) | (u32 len | item)* | total_len(u32 LE). */
  const makeLecblk5Wire = (items: Uint8Array[]): Uint8Array => {
    const total = 7 + 316 + 1 + 4 + items.reduce((n, it) => n + 4 + it.length, 0);
    const out = new Uint8Array(total);
    'LECBLK5'.split('').forEach((ch, i) => (out[i] = ch.charCodeAt(0)));
    let off = 7 + 316;
    out[off++] = items.length;
    const dv = new DataView(out.buffer);
    for (const it of items) {
      dv.setUint32(off, it.length, true);
      off += 4;
      out.set(it, off);
      off += it.length;
    }
    dv.setUint32(off, total, true);
    return out;
  };

  const blockRequest = (init: { headers?: Record<string, string>; body?: BodyInit | null; url?: string } = {}) =>
    makeRequest(`${init.url ?? PORTAL_ORIGIN}/v1/block`, {
      method: 'POST',
      headers: init.headers ?? blockHeaders(),
      body: init.body ?? (makeWire() as unknown as BodyInit),
    });

  it('forwards POST /v1/block with same-origin, application/lec-block, validated miner id, and no-store diagnostics', async () => {
    expect(MAX_BLOCK_PROXY_BODY_BYTES).toBe(65_536);
    expect(BLOCK_PROXY_CONTENT_TYPE).toBe('application/lec-block');
    const wire = makeWire();
    let seenUrl = '';
    let seenInit: RequestInit | undefined;
    const fetchImpl = (async (input: RequestInfo | URL, init?: RequestInit) => {
      seenUrl = String(input);
      seenInit = init;
      return jsonUpstream({ ok: true, status: 'accepted', hash: 'ab'.repeat(32) }, 202, {
        'x-lec-load': 'ok',
        'x-lec-quota': 'read=1;write=1;req=1;solo=1;reset=1798761600',
        'retry-after': '3',
      });
    }) as typeof fetch;
    const res = await handleProxy(
      blockRequest({ headers: blockHeaders({ 'X-LEC-Miner-Id': MINER_ID.toUpperCase() }), body: wire as unknown as BodyInit }),
      { fetchImpl },
    );
    expect(res.status).toBe(202);
    expect(seenUrl).toBe(`${LIVE_INDEXER_BASE}/v1/block`);
    expect(seenInit?.method).toBe('POST');
    expect(seenInit?.redirect).toBe('manual');
    const sentHeaders = seenInit?.headers as Record<string, string>;
    expect(sentHeaders['Content-Type']).toBe('application/lec-block');
    expect(sentHeaders['X-LEC-Miner-Id']).toBe(MINER_ID);
    expect(sentHeaders.Accept).toBe('application/json');
    expect(Array.from(seenInit?.body as Uint8Array)).toEqual(Array.from(wire));
    expect(res.headers.get('cache-control')).toBe('no-store');
    expect(res.headers.get('x-lec-load')).toBe('ok');
    expect(res.headers.get('x-lec-quota')).toContain('solo=1');
    expect(res.headers.get('retry-after')).toBe('3');
    const body = (await res.json()) as { ok: boolean; status: string };
    expect(body).toMatchObject({ ok: true, status: 'accepted' });
  });

  it('accepts Sec-Fetch-Site: same-origin as CSRF proof and forwards a 429 Retry-After', async () => {
    const fetchImpl = (async () =>
      jsonUpstream(
        { ok: false, error: { lec_code: 'E-1101', message: 'RATE_LIMITED: /v1/block token bucket empty' } },
        429,
        { 'retry-after': '30', 'x-lec-load': 'limit' },
      )) as typeof fetch;
    const res = await handleProxy(
      blockRequest({
        headers: {
          'sec-fetch-site': 'same-origin',
          'content-type': BLOCK_PROXY_CONTENT_TYPE,
          'x-lec-miner-id': MINER_ID,
        },
      }),
      { fetchImpl },
    );
    expect(res.status).toBe(429);
    expect(res.headers.get('retry-after')).toBe('30');
    expect(res.headers.get('x-lec-load')).toBe('limit');
    expect(res.headers.get('cache-control')).toBe('no-store');
    const body = (await res.json()) as { error: { lec_code: string } };
    expect(body.error.lec_code).toBe('E-1101');
  });

  it('rejects cross-origin / unmarked / conflicting POST (CSRF) with 403 before any upstream call', async () => {
    let called = false;
    const fetchImpl = (async () => {
      called = true;
      return jsonUpstream({});
    }) as typeof fetch;
    const cases: Array<Record<string, string>> = [
      { origin: 'https://evil.example', 'content-type': BLOCK_PROXY_CONTENT_TYPE, 'X-LEC-Miner-Id': MINER_ID },
      { 'sec-fetch-site': 'cross-site', 'content-type': BLOCK_PROXY_CONTENT_TYPE, 'X-LEC-Miner-Id': MINER_ID },
      { 'content-type': BLOCK_PROXY_CONTENT_TYPE, 'X-LEC-Miner-Id': MINER_ID },
      { origin: PORTAL_ORIGIN, 'sec-fetch-site': 'cross-site', 'content-type': BLOCK_PROXY_CONTENT_TYPE, 'X-LEC-Miner-Id': MINER_ID },
      { origin: 'https://evil.example', 'sec-fetch-site': 'same-origin', 'content-type': BLOCK_PROXY_CONTENT_TYPE, 'X-LEC-Miner-Id': MINER_ID },
    ];
    for (const headers of cases) {
      const res = await handleProxy(blockRequest({ headers }), { fetchImpl });
      expect(res.status, JSON.stringify(headers)).toBe(403);
      expect(((await res.json()) as { error: { lec_code: string } }).error.lec_code).toBe('E-0404');
    }
    expect(called).toBe(false);
  });

  it('requires Content-Type: application/lec-block (rejects JSON / text / missing) ⇒ 415', async () => {
    let called = false;
    const fetchImpl = (async () => {
      called = true;
      return jsonUpstream({});
    }) as typeof fetch;
    for (const ct of ['application/json', 'text/plain', 'application/octet-stream', '']) {
      const headers: Record<string, string> = { origin: PORTAL_ORIGIN, 'X-LEC-Miner-Id': MINER_ID };
      if (ct) headers['content-type'] = ct;
      const res = await handleProxy(blockRequest({ headers }), { fetchImpl });
      expect(res.status, ct).toBe(415);
    }
    expect(called).toBe(false);
  });

  it('requires a valid X-LEC-Miner-Id on POST /v1/block (missing / malformed ⇒ 400) and rejects query strings', async () => {
    let called = false;
    const fetchImpl = (async () => {
      called = true;
      return jsonUpstream({});
    }) as typeof fetch;
    const missing = await handleProxy(
      blockRequest({ headers: { origin: PORTAL_ORIGIN, 'content-type': BLOCK_PROXY_CONTENT_TYPE } }),
      { fetchImpl },
    );
    expect(missing.status).toBe(400);
    for (const bad of ['short', 'zzzzzzzzzzzzzzzz', '0123456789abcde', '0123456789abcdef0123456789abcdef0', '0123456789abcde-']) {
      const res = await handleProxy(
        blockRequest({ headers: blockHeaders({ 'X-LEC-Miner-Id': bad }) }),
        { fetchImpl },
      );
      expect(res.status, bad).toBe(400);
    }
    const query = await handleProxy(blockRequest({ url: `${PORTAL_ORIGIN}/v1/block?x=1` }), { fetchImpl });
    expect(query.status).toBe(400);
    expect(called).toBe(false);
  });

  it('enforces the ACTUAL streamed 65,536 B cap (no content-length trust) ⇒ 413 E-1106', async () => {
    let called = false;
    const fetchImpl = (async () => {
      called = true;
      return jsonUpstream({});
    }) as typeof fetch;
    const big = new Uint8Array(MAX_BLOCK_PROXY_BODY_BYTES + 1);
    big.set(makeWire().subarray(0, 7));
    // No content-length header: streamed body must still be capped.
    const streamed = await handleProxy(blockRequest({ body: big as unknown as BodyInit }), { fetchImpl });
    expect(streamed.status).toBe(413);
    expect(((await streamed.json()) as { error: { lec_code: string } }).error.lec_code).toBe('E-1106');

    // A forged small content-length cannot bypass the actual cap either.
    const forged = await handleProxy(
      blockRequest({ headers: blockHeaders({ 'content-length': String(MIN_BLOCK_WIRE_BYTES) }), body: big as unknown as BodyInit }),
      { fetchImpl },
    );
    expect(forged.status).toBe(413);

    // A declared oversized content-length is rejected before reading.
    const declared = await handleProxy(
      blockRequest({ headers: blockHeaders({ 'content-length': String(MAX_BLOCK_PROXY_BODY_BYTES + 1) }) }),
      { fetchImpl },
    );
    expect(declared.status).toBe(413);
    expect(called).toBe(false);
  });

  it('rejects a non-LECBLK1 / truncated block wire with 400 E-1103 before any upstream call', async () => {
    let called = false;
    const fetchImpl = (async () => {
      called = true;
      return jsonUpstream({});
    }) as typeof fetch;
    const truncated = await handleProxy(blockRequest({ body: makeWire(100) as unknown as BodyInit }), { fetchImpl });
    expect(truncated.status).toBe(400);
    expect(((await truncated.json()) as { error: { lec_code: string } }).error.lec_code).toBe('E-1103');
    const badMagic = makeWire();
    badMagic[0] = 0x58;
    const wrong = await handleProxy(blockRequest({ body: badMagic as unknown as BodyInit }), { fetchImpl });
    expect(wrong.status).toBe(400);
    expect(called).toBe(false);
  });

  it('Phase 16D: forwards a valid LECBLK5 (MASP v3) block wire from the browser miner', async () => {
    const item = new Uint8Array(388);
    'LECM3'.split('').forEach((ch, i) => (item[i] = ch.charCodeAt(0)));
    const wire = makeLecblk5Wire([item]);
    let seenBody: Uint8Array | null = null;
    const fetchImpl = (async (_input: RequestInfo | URL, init?: RequestInit) => {
      seenBody = init?.body as Uint8Array;
      return jsonUpstream({ ok: true, status: 'accepted' }, 202);
    }) as typeof fetch;
    const res = await handleProxy(blockRequest({ body: wire as unknown as BodyInit }), { fetchImpl });
    expect(res.status).toBe(202);
    expect(seenBody).not.toBeNull();
    expect(Array.from(seenBody!)).toEqual(Array.from(wire));
    expect(new TextDecoder().decode(seenBody!.slice(0, 7))).toBe('LECBLK5');
  });

  it('Phase 16D: rejects malformed LECBLK5 wires (zero count / >2 items / bad trailer / bad item magic / overrun) ⇒ 400 E-1103', async () => {
    let called = false;
    const fetchImpl = (async () => {
      called = true;
      return jsonUpstream({});
    }) as typeof fetch;
    const item = new Uint8Array(388);
    'LECM3'.split('').forEach((ch, i) => (item[i] = ch.charCodeAt(0)));
    const badItem = new Uint8Array(388);
    'XXXXX'.split('').forEach((ch, i) => (badItem[i] = ch.charCodeAt(0)));

    const zeroCount = makeLecblk5Wire([item]);
    zeroCount[7 + 316] = 0;
    const badTrailer = makeLecblk5Wire([item]);
    new DataView(badTrailer.buffer).setUint32(badTrailer.length - 4, badTrailer.length + 1, true);
    const tooMany = makeLecblk5Wire([item]);
    tooMany[7 + 316] = 3;
    const cases: Array<{ name: string; wire: Uint8Array }> = [
      { name: 'zero count', wire: zeroCount },
      { name: 'bad trailer', wire: badTrailer },
      { name: '>2 items', wire: tooMany },
      { name: 'bad item magic', wire: makeLecblk5Wire([badItem]) },
    ];
    // Declared item length larger than the remaining body (overrun): craft manually.
    const overrun = new Uint8Array(7 + 316 + 1 + 4 + 4 + 4);
    'LECBLK5'.split('').forEach((ch, i) => (overrun[i] = ch.charCodeAt(0)));
    overrun[7 + 316] = 1;
    const odv = new DataView(overrun.buffer);
    odv.setUint32(7 + 316 + 1, 5000, true); // > 4096 and overruns
    odv.setUint32(overrun.length - 4, overrun.length, true);
    cases.push({ name: 'overrun length', wire: overrun });

    for (const c of cases) {
      const res = await handleProxy(blockRequest({ body: c.wire as unknown as BodyInit }), { fetchImpl });
      expect(res.status, c.name).toBe(400);
      expect(((await res.json()) as { error: { lec_code: string } }).error.lec_code, c.name).toBe('E-1103');
    }
    expect(called).toBe(false);
  });

  it('maps upstream redirects and network failures on POST /v1/block to truthful 502 JSON without following', async () => {
    const redirectImpl = (async () => new Response(null, { status: 302, headers: { location: 'https://evil.example' } })) as typeof fetch;
    const redirected = await handleProxy(blockRequest(), { fetchImpl: redirectImpl });
    expect(redirected.status).toBe(502);
    const failing = (async () => {
      throw new Error('dns down');
    }) as typeof fetch;
    const down = await handleProxy(blockRequest(), { fetchImpl: failing });
    expect(down.status).toBe(502);
    expect(((await down.json()) as { error: { lec_code: string } }).error.lec_code).toBe('E-0404');
  });
});

describe('/downloads/* — 302 redirects to the published v0.1.0-testnet GitHub Release assets', () => {
  it('redirects every one of the 16 published asset filenames to the exact GitHub Release URL', async () => {
    const mod = await import('../functions/downloads/[[path]]');
    expect(mod.RELEASE_ASSETS).toHaveLength(16);
    expect(mod.RELEASE_TAG).toBe('v0.1.0-testnet');
    for (const name of mod.RELEASE_ASSETS) {
      const res = await mod.onRequest({
        request: makeRequest(`${PORTAL_ORIGIN}/downloads/${name}`),
      });
      expect(res.status, name).toBe(302);
      expect(res.headers.get('location'), name).toBe(
        `https://github.com/0xLemonz/lemonz-chain/releases/download/v0.1.0-testnet/${name}`,
      );
      expect(res.headers.get('content-type')).toBeNull();
      expect(res.headers.get('cache-control')).toBe('no-store');
      expect(res.headers.get('x-content-type-options')).toBe('nosniff');
      expect(res.headers.get('strict-transport-security')).toBe('max-age=31536000; includeSubDomains');
      await res.body?.cancel();
    }
  });

  it('answers HEAD with the same 302 and an empty body', async () => {
    const { onRequest } = await import('../functions/downloads/[[path]]');
    const res = await onRequest({
      request: makeRequest(`${PORTAL_ORIGIN}/downloads/SHA256SUMS.txt`, { method: 'HEAD' }),
    });
    expect(res.status).toBe(302);
    expect(res.headers.get('location')).toBe(
      'https://github.com/0xLemonz/lemonz-chain/releases/download/v0.1.0-testnet/SHA256SUMS.txt',
    );
    expect(res.body).toBeNull();
  });

  it('returns honest 404 JSON for unknown, empty, nested, traversal or old filenames — never SPA HTML', async () => {
    const { onRequest, downloadsNotFound, RELEASES_URL, RELEASE_URL } = await import(
      '../functions/downloads/[[path]]'
    );
    const responses = [
      downloadsNotFound(),
      await onRequest({
        request: makeRequest(`${PORTAL_ORIGIN}/downloads/lemonz-cloud-miner-v0.1.0-arm64.apk`),
      }),
      await onRequest({ request: makeRequest(`${PORTAL_ORIGIN}/downloads/`) }),
      await onRequest({ request: makeRequest(`${PORTAL_ORIGIN}/downloads/foo/bar`) }),
      await onRequest({ request: makeRequest(`${PORTAL_ORIGIN}/downloads/..%2F..%2Fetc%2Fpasswd`) }),
      await onRequest({
        request: makeRequest(`${PORTAL_ORIGIN}/downloads/lemonz-chain-linux-x86_64-v0.1.0-testnet.tar.gz.bak`),
      }),
    ];
    for (const res of responses) {
      expect(res.status).toBe(404);
      expect(res.headers.get('content-type')).toContain('application/json');
      expect(res.headers.get('content-type')).not.toContain('text/html');
      expect(res.headers.get('cache-control')).toBe('no-store');
      expect(res.headers.get('strict-transport-security')).toBe('max-age=31536000; includeSubDomains');
      const body = (await res.json()) as {
        ok: boolean;
        error: { lec_code: string; message: string; releases: string; release: string };
      };
      expect(body.ok).toBe(false);
      expect(body.error.lec_code).toBe('E-0404');
      expect(body.error.message).toContain('Unknown release asset');
      expect(body.error.releases).toBe(RELEASES_URL);
      expect(body.error.release).toBe(RELEASE_URL);
    }
  });

  it('returns 405 JSON with Allow: GET, HEAD for other methods', async () => {
    const { onRequest } = await import('../functions/downloads/[[path]]');
    const res = await onRequest({
      request: makeRequest(`${PORTAL_ORIGIN}/downloads/SHA256SUMS.txt`, { method: 'POST' }),
    });
    expect(res.status).toBe(405);
    expect(res.headers.get('allow')).toBe('GET, HEAD');
    expect(res.headers.get('content-type')).toContain('application/json');
    expect(res.headers.get('strict-transport-security')).toBe('max-age=31536000; includeSubDomains');
    const body = (await res.json()) as { ok: boolean; error: { lec_code: string } };
    expect(body.ok).toBe(false);
    expect(body.error.lec_code).toBe('E-0405');
  });
});
