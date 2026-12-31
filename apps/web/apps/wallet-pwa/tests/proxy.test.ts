import { describe, expect, it } from 'vitest';
import {
  LIVE_INDEXER_BASE,
  MAX_FAUCET_PROXY_BODY_BYTES,
  handleProxy,
  isAllowedGetPath,
  isSafeUpstreamHeaderValue,
  resolveUpstreamBase,
  type PagesFunctionContext,
} from '../functions/v1/[[path]]';

const WALLET_ORIGIN = 'https://lemonz-wallet-3kz.pages.dev';
const makeRequest = (url: string, init?: RequestInit) => new Request(url, init);

const jsonUpstream = (payload: unknown, status = 200, headers: Record<string, string> = {}) =>
  new Response(JSON.stringify(payload), {
    status,
    headers: { 'content-type': 'application/json', ...headers },
  });

const faucetHeaders = (extra: Record<string, string> = {}) => ({
  'content-type': 'application/json',
  origin: WALLET_ORIGIN,
  ...extra,
});

describe('wallet-pwa live /v1 proxy — read-only GET allowlist', () => {
  it('forwards allowlisted GET /v1/tip and /v1/status to the pinned live edge base', async () => {
    for (const path of ['/v1/tip', '/v1/status', '/v1/pow', '/v1/value-pools', '/v1/fee-schedule', '/v1/peers', '/v1/subtrees']) {
      let seenUrl = '';
      let seenInit: RequestInit | undefined;
      const fetchImpl = (async (input: RequestInfo | URL, init?: RequestInit) => {
        seenUrl = String(input);
        seenInit = init;
        return jsonUpstream({ ok: true }, 200, { 'x-lec-load': 'ok' });
      }) as typeof fetch;
      const res = await handleProxy(makeRequest(`${WALLET_ORIGIN}${path}`), { fetchImpl });
      expect(res.status).toBe(200);
      expect(seenUrl).toBe(`${LIVE_INDEXER_BASE}${path}`);
      expect(seenInit?.method).toBe('GET');
      expect(seenInit?.redirect).toBe('manual');
      expect(res.headers.get('cache-control')).toBe('no-store');
      expect(res.headers.get('x-lec-load')).toBe('ok');
    }
  });

  it('allows /v1/compact with query, /v1/headers/:h, /v1/bundles/:h and /v1/faucet/balance', async () => {
    expect(isAllowedGetPath('/v1/compact')).toBe(true);
    expect(isAllowedGetPath('/v1/headers/12')).toBe(true);
    expect(isAllowedGetPath('/v1/bundles/7')).toBe(true);
    expect(isAllowedGetPath('/v1/faucet/balance')).toBe(true);
    expect(isAllowedGetPath('/v1/headers/abc')).toBe(false);
    expect(isAllowedGetPath('/v1/unknown')).toBe(false);

    let seen = '';
    const fetchImpl = (async (input: RequestInfo | URL) => {
      seen = String(input);
      return jsonUpstream({ blocks: [] });
    }) as typeof fetch;
    const res = await handleProxy(makeRequest(`${WALLET_ORIGIN}/v1/compact?start=0&count=20`), { fetchImpl });
    expect(res.status).toBe(200);
    expect(seen).toBe(`${LIVE_INDEXER_BASE}/v1/compact?start=0&count=20`);

    const tu = 'tu1q9x067a4lfsn8r3txc0pd5f0v02';
    const bal = await handleProxy(makeRequest(`${WALLET_ORIGIN}/v1/faucet/balance?address=${tu}`), { fetchImpl });
    expect(bal.status).toBe(200);
    expect(seen).toBe(`${LIVE_INDEXER_BASE}/v1/faucet/balance?address=${tu}`);
  });

  it('rejects non-allowlisted GET routes, traversal, tx lookups and secret query names', async () => {
    let called = false;
    const fetchImpl = (async () => {
      called = true;
      return jsonUpstream({});
    }) as typeof fetch;
    const unknown = await handleProxy(makeRequest(`${WALLET_ORIGIN}/v1/unknown-route`), { fetchImpl });
    expect(unknown.status).toBe(404);
    expect(((await unknown.json()) as { error: { lec_code: string } }).error.lec_code).toBe('E-0404');

    for (const path of ['/v1/..%2f..%2fsecret', '/v1/tx/' + 'aa'.repeat(32), '/v1/tip?viewkey=secret', '/v1/tip?seed=abc']) {
      const res = await handleProxy(makeRequest(`${WALLET_ORIGIN}${path}`), { fetchImpl });
      expect([400, 403]).toContain(res.status);
    }
    expect(called).toBe(false);
  });

  it('turns upstream 3xx redirects and network failures into truthful 502 JSON errors', async () => {
    const redirectImpl = (async () => new Response(null, { status: 302, headers: { location: 'https://evil.example' } })) as typeof fetch;
    const r = await handleProxy(makeRequest(`${WALLET_ORIGIN}/v1/tip`), { fetchImpl: redirectImpl });
    expect(r.status).toBe(502);
    expect(r.headers.get('cache-control')).toBe('no-store');

    const failing = (async () => {
      throw new Error('dns down');
    }) as typeof fetch;
    const n = await handleProxy(makeRequest(`${WALLET_ORIGIN}/v1/tip`), { fetchImpl: failing });
    expect(n.status).toBe(502);
    const body = (await n.json()) as { ok: boolean; error: { lec_code: string; message: string } };
    expect(body.ok).toBe(false);
    expect(body.error.lec_code).toBe('E-0404');
    expect(body.error.message).toContain('live indexer unreachable');
  });

  it('forwards value-validated diagnostic headers (X-LEC-Load/Quota/Genesis/Node, Retry-After, X-Robots-Tag) and drops unsafe ones', async () => {
    const fetchImpl = (async () =>
      jsonUpstream({ ok: true }, 200, {
        'x-lec-load': 'ok',
        'x-lec-quota': 'read=1;write=0;req=2;solo=0;reset=1798761600',
        'x-lec-genesis': '99'.repeat(32),
        'x-lec-node': 'local-no',
        'x-lec-failover': 'https://node2.example.org',
        'retry-after': '42',
        'x-robots-tag': 'noindex, nofollow',
        'x-lec-evil': 'must-not-pass',
      })) as typeof fetch;
    const res = await handleProxy(makeRequest(`${WALLET_ORIGIN}/v1/tip`), { fetchImpl });
    expect(res.headers.get('x-lec-load')).toBe('ok');
    expect(res.headers.get('x-lec-quota')).toBe('read=1;write=0;req=2;solo=0;reset=1798761600');
    expect(res.headers.get('x-lec-genesis')).toBe('99'.repeat(32));
    expect(res.headers.get('x-lec-node')).toBe('local-no');
    expect(res.headers.get('x-lec-failover')).toBe('https://node2.example.org');
    expect(res.headers.get('retry-after')).toBe('42');
    expect(res.headers.get('x-robots-tag')).toBe('noindex, nofollow');
    expect(res.headers.get('x-lec-evil')).toBeNull();
    expect(res.headers.get('cache-control')).toBe('no-store');

    expect(isSafeUpstreamHeaderValue('x-lec-failover', 'http://insecure.example')).toBe(false);
    expect(isSafeUpstreamHeaderValue('x-lec-load', '<script>')).toBe(false);
    expect(isSafeUpstreamHeaderValue('x-lec-quota', 'read=1\r\nset-cookie: x')).toBe(false);
    expect(isSafeUpstreamHeaderValue('x-robots-tag', 'index, follow')).toBe(false);
  });
});

describe('wallet-pwa live /v1 proxy — POST /v1/faucet only, same-origin, JSON, ≤ 1 KiB actual body', () => {
  const tu = 'tu1q9x067a4lfsn8r3txc0pd5f0v02';

  it('forwards same-origin POST /v1/faucet (Origin match), preserving the JSON body and diagnostics', async () => {
    let seenUrl = '';
    let seenInit: RequestInit | undefined;
    const fetchImpl = (async (input: RequestInfo | URL, init?: RequestInit) => {
      seenUrl = String(input);
      seenInit = init;
      return jsonUpstream(
        { ok: true, address: tu, amount_lem: 1_000_000_000, balance_lem: 1_000_000_000, claim_id: 1, cooldown_s: 600, testnet_only: true },
        200,
        {
          'x-lec-load': 'ok',
          'x-lec-genesis': '99'.repeat(32),
          'x-lec-node': 'local-no',
          'x-lec-quota': 'read=0;write=1;req=1;solo=0;reset=1798761600',
          'x-robots-tag': 'noindex, nofollow',
        },
      );
    }) as typeof fetch;
    const res = await handleProxy(
      makeRequest(`${WALLET_ORIGIN}/v1/faucet`, {
        method: 'POST',
        headers: faucetHeaders(),
        body: JSON.stringify({ address: tu }),
      }),
      { fetchImpl },
    );
    expect(res.status).toBe(200);
    expect(seenUrl).toBe(`${LIVE_INDEXER_BASE}/v1/faucet`);
    expect(seenInit?.method).toBe('POST');
    expect(seenInit?.redirect).toBe('manual');
    const sent = new TextDecoder().decode(seenInit?.body as Uint8Array);
    expect(JSON.parse(sent)).toEqual({ address: tu });
    expect((seenInit?.headers as Record<string, string>)['Content-Type']).toBe('application/json');
    expect(res.headers.get('cache-control')).toBe('no-store');
    expect(res.headers.get('x-lec-load')).toBe('ok');
    expect(res.headers.get('x-lec-genesis')).toBe('99'.repeat(32));
    expect(res.headers.get('x-lec-node')).toBe('local-no');
    expect(res.headers.get('x-lec-quota')).toBe('read=0;write=1;req=1;solo=0;reset=1798761600');
    expect(res.headers.get('x-robots-tag')).toBe('noindex, nofollow');
  });

  it('accepts Sec-Fetch-Site: same-origin as CSRF proof and forwards 429 Retry-After', async () => {
    const fetchImpl = (async () =>
      jsonUpstream(
        { ok: false, error: { lec_code: 'E-1101', message: 'FAUCET_COOLDOWN: retry in 599s' } },
        429,
        { 'retry-after': '599', 'x-lec-load': 'ok' },
      )) as typeof fetch;
    const res = await handleProxy(
      makeRequest(`${WALLET_ORIGIN}/v1/faucet`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', 'sec-fetch-site': 'same-origin' },
        body: JSON.stringify({ address: tu }),
      }),
      { fetchImpl },
    );
    expect(res.status).toBe(429);
    expect(res.headers.get('retry-after')).toBe('599');
    expect(res.headers.get('cache-control')).toBe('no-store');
    const body = (await res.json()) as { error: { lec_code: string } };
    expect(body.error.lec_code).toBe('E-1101');
  });

  it('rejects cross-site / unmarked POST (CSRF) with 403 before any upstream call', async () => {
    let called = false;
    const fetchImpl = (async () => {
      called = true;
      return jsonUpstream({});
    }) as typeof fetch;
    const cross = await handleProxy(
      makeRequest(`${WALLET_ORIGIN}/v1/faucet`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', origin: 'https://evil.example' },
        body: JSON.stringify({ address: tu }),
      }),
      { fetchImpl },
    );
    expect(cross.status).toBe(403);
    expect(((await cross.json()) as { error: { lec_code: string } }).error.lec_code).toBe('E-0404');

    const unmarked = await handleProxy(
      makeRequest(`${WALLET_ORIGIN}/v1/faucet`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ address: tu }),
      }),
      { fetchImpl },
    );
    expect(unmarked.status).toBe(403);
    const crossSite = await handleProxy(
      makeRequest(`${WALLET_ORIGIN}/v1/faucet`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', 'sec-fetch-site': 'cross-site' },
        body: JSON.stringify({ address: tu }),
      }),
      { fetchImpl },
    );
    expect(crossSite.status).toBe(403);
    expect(called).toBe(false);
  });

  it('requires Content-Type: application/json and rejects non-JSON bodies / extra fields', async () => {
    let called = false;
    const fetchImpl = (async () => {
      called = true;
      return jsonUpstream({});
    }) as typeof fetch;
    const badCt = await handleProxy(
      makeRequest(`${WALLET_ORIGIN}/v1/faucet`, {
        method: 'POST',
        headers: { 'content-type': 'text/plain', origin: WALLET_ORIGIN },
        body: JSON.stringify({ address: tu }),
      }),
      { fetchImpl },
    );
    expect(badCt.status).toBe(415);

    const noCt = await handleProxy(
      makeRequest(`${WALLET_ORIGIN}/v1/faucet`, { method: 'POST', headers: { origin: WALLET_ORIGIN }, body: JSON.stringify({ address: tu }) }),
      { fetchImpl },
    );
    expect(noCt.status).toBe(415);

    const badJson = await handleProxy(
      makeRequest(`${WALLET_ORIGIN}/v1/faucet`, { method: 'POST', headers: faucetHeaders(), body: 'not json' }),
      { fetchImpl },
    );
    expect(badJson.status).toBe(400);

    const extra = await handleProxy(
      makeRequest(`${WALLET_ORIGIN}/v1/faucet`, {
        method: 'POST',
        headers: faucetHeaders(),
        body: JSON.stringify({ address: tu, seed: 'nope' }),
      }),
      { fetchImpl },
    );
    expect(extra.status).toBe(400);
    expect(called).toBe(false);
  });

  it('enforces the ACTUAL streamed byte cap of 1,024 B (no content-length trust) ⇒ 413 E-1106', async () => {
    expect(MAX_FAUCET_PROXY_BODY_BYTES).toBe(1024);
    let called = false;
    const fetchImpl = (async () => {
      called = true;
      return jsonUpstream({});
    }) as typeof fetch;
    // Body > 1024 B with NO content-length header (streamed Request body).
    const bigBody = JSON.stringify({ address: tu + 'x'.repeat(1100) });
    expect(bigBody.length).toBeGreaterThan(1024);
    const streamed = await handleProxy(
      makeRequest(`${WALLET_ORIGIN}/v1/faucet`, { method: 'POST', headers: faucetHeaders(), body: bigBody }),
      { fetchImpl },
    );
    expect(streamed.status).toBe(413);
    expect(((await streamed.json()) as { error: { lec_code: string } }).error.lec_code).toBe('E-1106');

    // A forged small content-length cannot bypass the actual cap either.
    const forged = await handleProxy(
      makeRequest(`${WALLET_ORIGIN}/v1/faucet`, {
        method: 'POST',
        headers: faucetHeaders({ 'content-length': '60' }),
        body: bigBody,
      }),
      { fetchImpl },
    );
    expect(forged.status).toBe(413);

    // A declared content-length above the cap is rejected before reading.
    const declared = await handleProxy(
      makeRequest(`${WALLET_ORIGIN}/v1/faucet`, {
        method: 'POST',
        headers: faucetHeaders({ 'content-length': '2048' }),
        body: JSON.stringify({ address: tu }),
      }),
      { fetchImpl },
    );
    expect(declared.status).toBe(413);
    expect(called).toBe(false);
  });

  it('POST is allowed ONLY on /v1/faucet; other methods ⇒ 405; query string on faucet ⇒ 400', async () => {
    let called = false;
    const fetchImpl = (async () => {
      called = true;
      return jsonUpstream({});
    }) as typeof fetch;
    const onTip = await handleProxy(
      makeRequest(`${WALLET_ORIGIN}/v1/tip`, { method: 'POST', headers: faucetHeaders(), body: '{}' }),
      { fetchImpl },
    );
    expect(onTip.status).toBe(405);
    expect(onTip.headers.get('allow')).toBe('GET');

    const del = await handleProxy(makeRequest(`${WALLET_ORIGIN}/v1/status`, { method: 'DELETE' }), { fetchImpl });
    expect(del.status).toBe(405);

    const withQuery = await handleProxy(
      makeRequest(`${WALLET_ORIGIN}/v1/faucet?x=1`, { method: 'POST', headers: faucetHeaders(), body: JSON.stringify({ address: tu }) }),
      { fetchImpl },
    );
    expect(withQuery.status).toBe(400);
    expect(called).toBe(false);
  });

  it('rejects a 3xx upstream response on faucet POST and maps network failures to 502', async () => {
    const redirectImpl = (async () => new Response(null, { status: 307, headers: { location: 'https://evil.example' } })) as typeof fetch;
    const r = await handleProxy(
      makeRequest(`${WALLET_ORIGIN}/v1/faucet`, { method: 'POST', headers: faucetHeaders(), body: JSON.stringify({ address: tu }) }),
      { fetchImpl: redirectImpl },
    );
    expect(r.status).toBe(502);

    const failing = (async () => {
      throw new Error('edge down');
    }) as typeof fetch;
    const n = await handleProxy(
      makeRequest(`${WALLET_ORIGIN}/v1/faucet`, { method: 'POST', headers: faucetHeaders(), body: JSON.stringify({ address: tu }) }),
      { fetchImpl: failing },
    );
    expect(n.status).toBe(502);
  });
});

describe('wallet-pwa proxy wiring', () => {
  it('resolves an HTTPS upstream override or falls back to the pinned live edge', () => {
    expect(resolveUpstreamBase()).toBe(LIVE_INDEXER_BASE);
    expect(resolveUpstreamBase({ LEC_LIVE_INDEXER_BASE: 'https://edge.example/' })).toBe('https://edge.example');
    expect(resolveUpstreamBase({ LEC_LIVE_INDEXER_BASE: 'http://insecure.example' })).toBe(LIVE_INDEXER_BASE);
  });

  it('exported onRequest wires Cloudflare Pages context and env override to the handler', async () => {
    let seenUrl = '';
    const originalFetch = globalThis.fetch;
    globalThis.fetch = (async (input: RequestInfo | URL) => {
      seenUrl = String(input);
      return jsonUpstream({ ok: true });
    }) as typeof fetch;
    try {
      const { onRequest } = await import('../functions/v1/[[path]]');
      const ctx: PagesFunctionContext = {
        request: makeRequest(`${WALLET_ORIGIN}/v1/tip`),
        env: { LEC_LIVE_INDEXER_BASE: 'https://edge.example' },
      };
      const res = await onRequest(ctx);
      expect(res.status).toBe(200);
      expect(res.headers.get('cache-control')).toBe('no-store');
      expect(seenUrl).toBe('https://edge.example/v1/tip');
    } finally {
      globalThis.fetch = originalFetch;
    }
  });
});
