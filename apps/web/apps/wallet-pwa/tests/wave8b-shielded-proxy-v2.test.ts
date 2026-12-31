import { describe, expect, it } from 'vitest';
import {
  LIVE_INDEXER_BASE,
  MAX_SHIELDED_FAUCET_PROXY_BODY_BYTES,
  SHIELDED_LEAVES_MAX_LIMIT,
  handleProxy,
  isAllowedGetPath,
  isCanonicalNonZeroFrHex,
  isPrivateOrLoopbackHost,
  resolveUpstreamBase,
  validateShieldedLeavesQuery,
} from '../functions/v1/[[path]]';

const WALLET_ORIGIN = 'https://lemonz-wallet-3kz.pages.dev';
const CM = '01' + '00'.repeat(31); // canonical non-zero Fr (value 1, LE)
const jsonUpstream = (payload: unknown, status = 200, headers: Record<string, string> = {}) =>
  new Response(JSON.stringify(payload), { status, headers: { 'content-type': 'application/json', ...headers } });

const faucetHeaders = (extra: Record<string, string> = {}) => ({
  'content-type': 'application/json',
  origin: WALLET_ORIGIN,
  ...extra,
});

describe('Phase 8B Wave 7C-4 — wallet proxy: GET /v1/shielded/leaves allowlist + strict query bounds', () => {
  it('allowlists leaves and forwards bounded from/limit to the pinned live edge (no-store, noindex)', async () => {
    expect(isAllowedGetPath('/v1/shielded/leaves')).toBe(true);
    let seenUrl = '';
    let seenInit: RequestInit | undefined;
    const fetchImpl = (async (input: RequestInfo | URL, init?: RequestInit) => {
      seenUrl = String(input);
      seenInit = init;
      return jsonUpstream({ ok: true, leaves: [], note_root: 'ab'.repeat(32), note_tree_size: 0, total: 0 });
    }) as typeof fetch;
    const res = await handleProxy(new Request(`${WALLET_ORIGIN}/v1/shielded/leaves?from=0&limit=512`), { fetchImpl });
    expect(res.status).toBe(200);
    expect(seenUrl).toBe(`${LIVE_INDEXER_BASE}/v1/shielded/leaves?from=0&limit=512`);
    expect(seenInit?.method).toBe('GET');
    expect(seenInit?.redirect).toBe('manual');
    expect(res.headers.get('cache-control')).toBe('no-store');
    expect(res.headers.get('x-robots-tag')).toBe('noindex, nofollow');
    expect(res.headers.get('access-control-allow-origin')).toBeNull();
    // No query at all is forwarded as-is too.
    await handleProxy(new Request(`${WALLET_ORIGIN}/v1/shielded/leaves`), { fetchImpl });
    expect(seenUrl).toBe(`${LIVE_INDEXER_BASE}/v1/shielded/leaves`);
  });

  it('rejects out-of-contract queries with 400 E-0903 before any upstream call', async () => {
    let called = false;
    const fetchImpl = (async () => {
      called = true;
      return jsonUpstream({});
    }) as typeof fetch;
    const bad = [
      '?foo=1',
      '?from=abc',
      '?from=-1',
      '?from=1&from=2',
      '?limit=0',
      '?limit=513',
      '?limit=abc',
      '?limit=1&limit=2',
      '?limit=12.5',
    ];
    for (const q of bad) {
      const res = await handleProxy(new Request(`${WALLET_ORIGIN}/v1/shielded/leaves${q}`), { fetchImpl });
      expect(res.status).toBe(400);
      expect(((await res.json()) as { error: { lec_code: string } }).error.lec_code).toBe('E-0903');
    }
    expect(called).toBe(false);
    expect(SHIELDED_LEAVES_MAX_LIMIT).toBe(512);
    expect(validateShieldedLeavesQuery(new URL('https://x.test/v1/shielded/leaves?from=3&limit=512'))).toBeNull();
    expect(validateShieldedLeavesQuery(new URL('https://x.test/v1/shielded/leaves?limit=513'))).not.toBeNull();
    // status/params still refuse any query string.
    const st = await handleProxy(new Request(`${WALLET_ORIGIN}/v1/shielded/status?x=1`), { fetchImpl });
    expect(st.status).toBe(400);
    expect(called).toBe(false);
  });
});

describe('Phase 8B Wave 7C-4 — wallet proxy: POST /v1/faucet/shielded (Client-Blind Mint)', () => {
  it('forwards exactly {"cm_hex"} (normalized lowercase) once, no-store + noindex, zero CORS', async () => {
    let calls = 0;
    let seenUrl = '';
    let seenInit: RequestInit | undefined;
    const fetchImpl = (async (input: RequestInfo | URL, init?: RequestInit) => {
      calls += 1;
      seenUrl = String(input);
      seenInit = init;
      return jsonUpstream(
        { ok: true, state: 'pending', mint_id: 7, nonce: '3', cm_hex: CM, value_lem: '1000000000', label: 'Public Mint → Private Spend (testnet only)', testnet_only: true },
        202,
        { 'x-lec-load': 'ok' },
      );
    }) as typeof fetch;
    const res = await handleProxy(
      new Request(`${WALLET_ORIGIN}/v1/faucet/shielded`, {
        method: 'POST',
        headers: faucetHeaders(),
        body: JSON.stringify({ cm_hex: CM.toUpperCase() }),
      }),
      { fetchImpl },
    );
    expect(res.status).toBe(202);
    expect(calls).toBe(1);
    expect(seenUrl).toBe(`${LIVE_INDEXER_BASE}/v1/faucet/shielded`);
    expect(seenInit?.method).toBe('POST');
    expect(seenInit?.redirect).toBe('manual');
    const h = seenInit?.headers as Record<string, string>;
    expect(h['Content-Type']).toBe('application/json');
    expect(new TextDecoder().decode(seenInit?.body as Uint8Array)).toBe(JSON.stringify({ cm_hex: CM }));
    expect(res.headers.get('cache-control')).toBe('no-store');
    expect(res.headers.get('x-robots-tag')).toBe('noindex, nofollow');
    expect(res.headers.get('access-control-allow-origin')).toBeNull();
    expect(res.headers.get('x-lec-load')).toBe('ok');
    expect(await res.json()).toMatchObject({ ok: true, state: 'pending', mint_id: 7 });
  });

  it('never auto-retries: a single failed upstream attempt returns 502 after exactly one fetch', async () => {
    let calls = 0;
    const fetchImpl = (async () => {
      calls += 1;
      throw new Error('edge down');
    }) as typeof fetch;
    const res = await handleProxy(
      new Request(`${WALLET_ORIGIN}/v1/faucet/shielded`, {
        method: 'POST',
        headers: faucetHeaders(),
        body: JSON.stringify({ cm_hex: CM }),
      }),
      { fetchImpl },
    );
    expect(res.status).toBe(502);
    expect(calls).toBe(1);
    expect(res.headers.get('cache-control')).toBe('no-store');
  });

  it('enforces same-origin CSRF, JSON content-type, query refusal and the 256 B ACTUAL cap', async () => {
    let called = false;
    const fetchImpl = (async () => {
      called = true;
      return jsonUpstream({});
    }) as typeof fetch;
    // CSRF: missing marker, evil origin, conflicting sec-fetch-site.
    for (const headers of [
      { 'content-type': 'application/json' },
      faucetHeaders({ origin: 'https://evil.example' }),
      faucetHeaders({ 'sec-fetch-site': 'cross-site' }),
      faucetHeaders({ 'sec-fetch-site': 'cross-site' }),
    ] as Array<Record<string, string>>) {
      const res = await handleProxy(
        new Request(`${WALLET_ORIGIN}/v1/faucet/shielded`, { method: 'POST', headers, body: JSON.stringify({ cm_hex: CM }) }),
        { fetchImpl },
      );
      expect(res.status).toBe(403);
      expect(((await res.json()) as { error: { lec_code: string } }).error.lec_code).toBe('E-0404');
    }
    // Content type must be application/json.
    for (const ct of ['text/plain', 'application/lect1', '']) {
      const headers: Record<string, string> = { origin: WALLET_ORIGIN };
      if (ct) headers['content-type'] = ct;
      const res = await handleProxy(
        new Request(`${WALLET_ORIGIN}/v1/faucet/shielded`, { method: 'POST', headers, body: JSON.stringify({ cm_hex: CM }) }),
        { fetchImpl },
      );
      expect(res.status).toBe(415);
    }
    // Query string forbidden.
    const q = await handleProxy(
      new Request(`${WALLET_ORIGIN}/v1/faucet/shielded?x=1`, { method: 'POST', headers: faucetHeaders(), body: JSON.stringify({ cm_hex: CM }) }),
      { fetchImpl },
    );
    expect(q.status).toBe(400);
    // Oversize body: 257 B streamed with no content-length, and declared content-length above cap.
    const big = JSON.stringify({ cm_hex: CM, pad: 'x'.repeat(MAX_SHIELDED_FAUCET_PROXY_BODY_BYTES) });
    const resBig = await handleProxy(
      new Request(`${WALLET_ORIGIN}/v1/faucet/shielded`, { method: 'POST', headers: faucetHeaders(), body: big }),
      { fetchImpl },
    );
    expect(resBig.status).toBe(413);
    expect(((await resBig.json()) as { error: { lec_code: string } }).error.lec_code).toBe('E-1106');
    const resDeclared = await handleProxy(
      new Request(`${WALLET_ORIGIN}/v1/faucet/shielded`, {
        method: 'POST',
        headers: faucetHeaders({ 'content-length': '257' }),
        body: JSON.stringify({ cm_hex: CM }),
      }),
      { fetchImpl },
    );
    expect(resDeclared.status).toBe(413);
    expect(called).toBe(false);
    expect(MAX_SHIELDED_FAUCET_PROXY_BODY_BYTES).toBe(256);
  });

  it('strictly validates the body shape + canonical non-zero BN254 Fr cm_hex (400 E-1103)', async () => {
    let called = false;
    const fetchImpl = (async () => {
      called = true;
      return jsonUpstream({});
    }) as typeof fetch;
    // LE encoding of BN254 Fr modulus q (non-canonical) and zero.
    let x = 21888242871839275222246405745257275088548364400416034343698204186575808495617n;
    const qLe = new Array<number>(32);
    for (let i = 0; i < 32; i++) {
      qLe[i] = Number(x & 0xffn);
      x >>= 8n;
    }
    const qHex = qLe.map((b) => b.toString(16).padStart(2, '0')).join('');
    const badBodies = [
      JSON.stringify({ cm_hex: CM, extra: 1 }),
      JSON.stringify({}),
      JSON.stringify({ cm: CM }),
      JSON.stringify({ cm_hex: 'zz'.repeat(32) }),
      JSON.stringify({ cm_hex: '00'.repeat(32) }),
      JSON.stringify({ cm_hex: qHex }),
      JSON.stringify({ cm_hex: 'ff'.repeat(32) }),
      JSON.stringify({ cm_hex: CM.slice(0, 62) }),
      'not json',
    ];
    for (const body of badBodies) {
      const res = await handleProxy(
        new Request(`${WALLET_ORIGIN}/v1/faucet/shielded`, { method: 'POST', headers: faucetHeaders(), body }),
        { fetchImpl },
      );
      expect(res.status).toBe(400);
      expect(((await res.json()) as { error: { lec_code: string } }).error.lec_code).toBe('E-1103');
    }
    expect(called).toBe(false);
    expect(isCanonicalNonZeroFrHex(CM)).toBe(true);
    expect(isCanonicalNonZeroFrHex('00'.repeat(32))).toBe(false);
    expect(isCanonicalNonZeroFrHex(qHex)).toBe(false);
    expect(isCanonicalNonZeroFrHex('ff'.repeat(32))).toBe(false);
  });

  it('accepts Sec-Fetch-Site: same-origin as CSRF proof and refuses a 3xx upstream redirect', async () => {
    const redirectImpl = (async () => new Response(null, { status: 307, headers: { location: 'https://evil.example' } })) as typeof fetch;
    const res = await handleProxy(
      new Request(`${WALLET_ORIGIN}/v1/faucet/shielded`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', 'sec-fetch-site': 'same-origin' },
        body: JSON.stringify({ cm_hex: CM }),
      }),
      { fetchImpl: redirectImpl },
    );
    expect(res.status).toBe(502);
    expect(res.headers.get('cache-control')).toBe('no-store');
    // Other POST routes are still rejected 405.
    const other = await handleProxy(
      new Request(`${WALLET_ORIGIN}/v1/other`, { method: 'POST', headers: faucetHeaders(), body: '{}' }),
      { fetchImpl: redirectImpl },
    );
    expect(other.status).toBe(405);
  });
});

describe('Phase 8B Wave 7C-4 — wallet proxy SSRF guard parity with explorer (Wave 7C-1)', () => {
  it('flags loopback / private / link-local / metadata hosts and fails closed on malformed literals', () => {
    const bad = [
      '127.0.0.1',
      '127.9.9.9',
      'localhost',
      'foo.localhost',
      'a.local',
      'metadata.internal',
      '10.0.0.1',
      '172.16.0.1',
      '172.31.255.255',
      '192.168.1.10',
      '169.254.169.254',
      '100.64.0.1',
      '0.0.0.0',
      '::1',
      '[::1]',
      '[::ffff:7f00:1]',
      '[::ffff:169.254.169.254]',
      '[fc00::1]',
      '[fe80::1]',
      '[fec0::1]',
      '2130706433',
      '0x7f000001',
      '',
      '[broken',
    ];
    for (const h of bad) expect(isPrivateOrLoopbackHost(h), h).toBe(true);
    const good = ['lec-edge.lemonz-chain.workers.dev', 'edge.example.com', '8.8.8.8', '1.1.1.1', '172.32.0.1', '100.128.0.1', '[2606:4700:4700::1111]'];
    for (const h of good) expect(isPrivateOrLoopbackHost(h), h).toBe(false);
  });

  it('resolveUpstreamBase only accepts a bare https origin that is not a private/loopback literal', () => {
    expect(resolveUpstreamBase({ LEC_LIVE_INDEXER_BASE: 'https://edge.example.com/' })).toBe('https://edge.example.com');
    expect(resolveUpstreamBase({ LEC_LIVE_INDEXER_BASE: 'https://edge.example.com/prefix' })).toBe(LIVE_INDEXER_BASE);
    expect(resolveUpstreamBase({ LEC_LIVE_INDEXER_BASE: 'https://user:pw@edge.example.com' })).toBe(LIVE_INDEXER_BASE);
    expect(resolveUpstreamBase({ LEC_LIVE_INDEXER_BASE: 'https://edge.example.com?x=1' })).toBe(LIVE_INDEXER_BASE);
    expect(resolveUpstreamBase({ LEC_LIVE_INDEXER_BASE: 'https://edge.example.com#frag' })).toBe(LIVE_INDEXER_BASE);
    expect(resolveUpstreamBase({ LEC_LIVE_INDEXER_BASE: 'http://edge.example.com' })).toBe(LIVE_INDEXER_BASE);
    expect(resolveUpstreamBase({ LEC_LIVE_INDEXER_BASE: 'https://127.0.0.1' })).toBe(LIVE_INDEXER_BASE);
    expect(resolveUpstreamBase({ LEC_LIVE_INDEXER_BASE: 'https://[::1]/' })).toBe(LIVE_INDEXER_BASE);
    expect(resolveUpstreamBase({ LEC_LIVE_INDEXER_BASE: 'https://169.254.169.254' })).toBe(LIVE_INDEXER_BASE);
    expect(resolveUpstreamBase({ LEC_LIVE_INDEXER_BASE: 'https://localhost' })).toBe(LIVE_INDEXER_BASE);
    expect(resolveUpstreamBase({ LEC_LIVE_INDEXER_BASE: 'https://10.1.2.3' })).toBe(LIVE_INDEXER_BASE);
    expect(resolveUpstreamBase({})).toBe(LIVE_INDEXER_BASE);
  });
});
