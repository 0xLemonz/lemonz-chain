import { describe, expect, it } from 'vitest';
import {
  LIVE_INDEXER_BASE,
  SHIELDED_MAX_BUNDLE_BYTES,
  SHIELDED_MIN_BUNDLE_BYTES,
  SHIELDED_SUBMIT_PROXY_CONTENT_TYPE,
  SUBMIT_PROXY_CONTENT_TYPE,
  handleProxy,
  isAllowedGetPath,
} from '../functions/v1/[[path]]';
import { encodeLecs1Wire, frToLe32 } from '../src/shielded';

const WALLET_ORIGIN = 'https://lemonz-wallet-3kz.pages.dev';
const makeRequest = (url: string, init?: RequestInit) => new Request(url, init);
const jsonUpstream = (payload: unknown, status = 200, headers: Record<string, string> = {}) =>
  new Response(JSON.stringify(payload), { status, headers: { 'content-type': 'application/json', ...headers } });

const shieldedHeaders = (extra: Record<string, string> = {}) => ({
  'content-type': SHIELDED_SUBMIT_PROXY_CONTENT_TYPE,
  origin: WALLET_ORIGIN,
  ...extra,
});

function validBundle(kind: 2 | 8 = 2): Uint8Array {
  const actions = Array.from({ length: kind }, (_, i) => ({
    anchor: frToLe32(BigInt(100 + i)),
    nf: frToLe32(i === 0 ? 0n : BigInt(500 + i)),
    cmOut: frToLe32(BigInt(900 + i)),
    valueBalance: frToLe32(i === 0 ? 7n : 3n),
  }));
  const fee = actions.reduce((s, a) => {
    let v = 0n;
    for (let j = 31; j >= 0; j--) v = (v << 8n) | BigInt(a.valueBalance[j]!);
    return s + v;
  }, 0n);
  return encodeLecs1Wire({
    kind,
    feeLem: fee,
    proof: new Uint8Array(128).fill(0x42),
    actions,
  });
}

describe('Phase 8B Wave 5 — wallet proxy: GET /v1/shielded/status + /v1/shielded/params allowlist', () => {
  it('allowlists both shielded GET routes and forwards them to the pinned live edge (no-store)', async () => {
    expect(isAllowedGetPath('/v1/shielded/status')).toBe(true);
    expect(isAllowedGetPath('/v1/shielded/params')).toBe(true);
    expect(isAllowedGetPath('/v1/shielded/unknown')).toBe(false);
    for (const path of ['/v1/shielded/status', '/v1/shielded/params']) {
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

  it('rejects non-allowlisted /v1/shielded/* GET paths without calling upstream', async () => {
    let called = false;
    const fetchImpl = (async () => {
      called = true;
      return jsonUpstream({});
    }) as typeof fetch;
    const res = await handleProxy(makeRequest(`${WALLET_ORIGIN}/v1/shielded/prove`), { fetchImpl });
    expect(res.status).toBe(404);
    expect(((await res.json()) as { error: { lec_code: string } }).error.lec_code).toBe('E-0404');
    const withQuery = await handleProxy(makeRequest(`${WALLET_ORIGIN}/v1/shielded/status?x=1`), { fetchImpl });
    expect(withQuery.status).toBe(400);
    expect(((await withQuery.json()) as { error: { lec_code: string } }).error.lec_code).toBe('E-0903');
    expect(called).toBe(false);
  });
});

describe('Phase 8B Wave 5 — wallet proxy: POST /v1/submit with application/lecs1 (LECS1)', () => {
  it('locks the shielded caps to the cloud wire constants (404 B min / 1,172 B max)', () => {
    expect(SHIELDED_SUBMIT_PROXY_CONTENT_TYPE).toBe('application/lecs1');
    expect(SHIELDED_MIN_BUNDLE_BYTES).toBe(404);
    expect(SHIELDED_MAX_BUNDLE_BYTES).toBe(1172);
    expect(validBundle(2).length).toBe(404);
    expect(validBundle(8).length).toBe(1172);
  });

  it('forwards a valid K=2 LECS1 bundle byte-for-byte with Content-Type: application/lecs1', async () => {
    const bundle = validBundle(2);
    let seenUrl = '';
    let seenInit: RequestInit | undefined;
    const fetchImpl = (async (input: RequestInfo | URL, init?: RequestInit) => {
      seenUrl = String(input);
      seenInit = init;
      return jsonUpstream(
        { ok: true, txid: 'ab'.repeat(32), state: 'accepted', bundleKind: 2, actionWeight: 2, verified: true },
        202,
        { 'x-lec-load': 'ok' },
      );
    }) as typeof fetch;
    const res = await handleProxy(
      makeRequest(`${WALLET_ORIGIN}/v1/submit`, { method: 'POST', headers: shieldedHeaders(), body: bundle }),
      { fetchImpl },
    );
    expect(res.status).toBe(202);
    expect(seenUrl).toBe(`${LIVE_INDEXER_BASE}/v1/submit`);
    expect(seenInit?.method).toBe('POST');
    expect(seenInit?.redirect).toBe('manual');
    expect((seenInit?.headers as Record<string, string>)['Content-Type']).toBe('application/lecs1');
    expect(Array.from(seenInit?.body as Uint8Array)).toEqual(Array.from(bundle));
    expect(res.headers.get('cache-control')).toBe('no-store');
    expect(res.headers.get('x-robots-tag')).toBe('noindex, nofollow');
    expect(res.headers.get('access-control-allow-origin')).toBeNull();
    expect(res.headers.get('x-lec-load')).toBe('ok');
    expect(await res.json()).toMatchObject({ ok: true, state: 'accepted', verified: true });
  });

  it('accepts a valid K=8 (1,172 B) LECS1 bundle and a charset parameter on the content type', async () => {
    const bundle = validBundle(8);
    expect(bundle.length).toBe(SHIELDED_MAX_BUNDLE_BYTES);
    let seenLen = 0;
    const fetchImpl = (async (_input: RequestInfo | URL, init?: RequestInit) => {
      seenLen = (init?.body as Uint8Array).length;
      return jsonUpstream({ ok: true, txid: 'cd'.repeat(32), state: 'accepted', bundleKind: 8, actionWeight: 8, verified: true }, 202);
    }) as typeof fetch;
    const res = await handleProxy(
      makeRequest(`${WALLET_ORIGIN}/v1/submit`, {
        method: 'POST',
        headers: shieldedHeaders({ 'content-type': 'application/lecs1; charset=binary' }),
        body: bundle,
      }),
      { fetchImpl },
    );
    expect(res.status).toBe(202);
    expect(seenLen).toBe(1172);
  });

  it('rejects truncated / malformed LECS1 wire bundles with 400 E-1103 before any upstream call', async () => {
    let called = false;
    const fetchImpl = (async () => {
      called = true;
      return jsonUpstream({});
    }) as typeof fetch;
    const cases: Uint8Array[] = [];
    // Truncated (shorter than the 404 B minimum).
    cases.push(new Uint8Array(100));
    // Right size but bad magic.
    const badMagic = validBundle(2);
    badMagic[0] = 0x58;
    cases.push(badMagic);
    // Bad wire version.
    const badVersion = validBundle(2);
    badVersion[5] = 2;
    cases.push(badVersion);
    // Unsupported kind (3) padded to a valid length.
    const badKind = validBundle(2);
    badKind[6] = 3;
    cases.push(badKind);
    // Non-zero reserved flags.
    const badFlags = validBundle(2);
    badFlags[7] = 1;
    cases.push(badFlags);
    // Trailer total_len mismatch.
    const badTrailer = validBundle(2);
    badTrailer[badTrailer.length - 1] = badTrailer[badTrailer.length - 1]! ^ 0xff;
    cases.push(badTrailer);
    // Length mismatch for kind 2 (405 B).
    const padded = new Uint8Array(405);
    padded.set(validBundle(2));
    cases.push(padded);

    for (const body of cases) {
      const res = await handleProxy(
        makeRequest(`${WALLET_ORIGIN}/v1/submit`, { method: 'POST', headers: shieldedHeaders(), body }),
        { fetchImpl },
      );
      expect(res.status).toBe(400);
      const json = (await res.json()) as { ok: boolean; error: { lec_code: string } };
      expect(json.ok).toBe(false);
      expect(json.error.lec_code).toBe('E-1103');
    }
    expect(called).toBe(false);
  });

  it('enforces the ACTUAL streamed 1,172 B cap (streamed oversize + forged/declared content-length) ⇒ 413 E-1106', async () => {
    let called = false;
    const fetchImpl = (async () => {
      called = true;
      return jsonUpstream({});
    }) as typeof fetch;
    // 1,173 B streamed with no content-length.
    const big = new Uint8Array(SHIELDED_MAX_BUNDLE_BYTES + 1);
    big.set(validBundle(8));
    const streamed = await handleProxy(
      makeRequest(`${WALLET_ORIGIN}/v1/submit`, { method: 'POST', headers: shieldedHeaders(), body: big }),
      { fetchImpl },
    );
    expect(streamed.status).toBe(413);
    expect(((await streamed.json()) as { error: { lec_code: string } }).error.lec_code).toBe('E-1106');

    // Declared content-length above the cap is rejected before reading.
    const declared = await handleProxy(
      makeRequest(`${WALLET_ORIGIN}/v1/submit`, {
        method: 'POST',
        headers: shieldedHeaders({ 'content-length': '5000' }),
        body: validBundle(2),
      }),
      { fetchImpl },
    );
    expect(declared.status).toBe(413);

    // A forged small content-length cannot bypass the actual streamed cap either.
    const forged = await handleProxy(
      makeRequest(`${WALLET_ORIGIN}/v1/submit`, {
        method: 'POST',
        headers: shieldedHeaders({ 'content-length': '404' }),
        body: big,
      }),
      { fetchImpl },
    );
    expect(forged.status).toBe(413);
    expect(called).toBe(false);
  });

  it('rejects wrong content-types on /v1/submit with 415 (JSON stays rejected; LECS1 bytes under lect1 fail 400)', async () => {
    let called = false;
    const fetchImpl = (async () => {
      called = true;
      return jsonUpstream({});
    }) as typeof fetch;
    const bundle = validBundle(2);
    for (const ct of ['application/json', 'text/plain', 'application/octet-stream', '']) {
      const headers: Record<string, string> = { origin: WALLET_ORIGIN };
      if (ct) headers['content-type'] = ct;
      const res = await handleProxy(
        makeRequest(`${WALLET_ORIGIN}/v1/submit`, { method: 'POST', headers, body: JSON.stringify({ tx: 'nope' }) }),
        { fetchImpl },
      );
      expect(res.status).toBe(415);
      expect(((await res.json()) as { error: { lec_code: string } }).error.lec_code).toBe('E-0903');
    }
    // A JSON body claiming application/lecs1 fails the LECS1 wire gate with 400.
    const jsonAsLecs1 = await handleProxy(
      makeRequest(`${WALLET_ORIGIN}/v1/submit`, {
        method: 'POST',
        headers: shieldedHeaders(),
        body: JSON.stringify({ shielded: true }),
      }),
      { fetchImpl },
    );
    expect(jsonAsLecs1.status).toBe(400);
    // Phase 14D — LECS1 bytes claiming application/lect1 are retired: 410 E-1116 SHIELDED_ONLY_CHAIN.
    const shieldedAsLect1 = await handleProxy(
      makeRequest(`${WALLET_ORIGIN}/v1/submit`, {
        method: 'POST',
        headers: { 'content-type': SUBMIT_PROXY_CONTENT_TYPE, origin: WALLET_ORIGIN },
        body: bundle,
      }),
      { fetchImpl },
    );
    expect(shieldedAsLect1.status).toBe(410);
    expect(((await shieldedAsLect1.json()) as { error: { lec_code: string } }).error.lec_code).toBe('E-1116');
    expect(called).toBe(false);
  });

  it('rejects cross-site / unmarked / conflicting-marker LECS1 POST with 403 E-0404 (CSRF) and query strings with 400', async () => {
    let called = false;
    const fetchImpl = (async () => {
      called = true;
      return jsonUpstream({});
    }) as typeof fetch;
    const bundle = validBundle(2);
    for (const headers of [
      shieldedHeaders({ origin: 'https://evil.example' }),
      { 'content-type': SHIELDED_SUBMIT_PROXY_CONTENT_TYPE },
      { 'content-type': SHIELDED_SUBMIT_PROXY_CONTENT_TYPE, 'sec-fetch-site': 'cross-site' },
      { 'content-type': SHIELDED_SUBMIT_PROXY_CONTENT_TYPE, origin: WALLET_ORIGIN, 'sec-fetch-site': 'cross-site' },
    ] as Array<Record<string, string>>) {
      const res = await handleProxy(
        makeRequest(`${WALLET_ORIGIN}/v1/submit`, { method: 'POST', headers, body: bundle }),
        { fetchImpl },
      );
      expect(res.status).toBe(403);
      expect(((await res.json()) as { error: { lec_code: string } }).error.lec_code).toBe('E-0404');
    }
    const withQuery = await handleProxy(
      makeRequest(`${WALLET_ORIGIN}/v1/submit?x=1`, { method: 'POST', headers: shieldedHeaders(), body: bundle }),
      { fetchImpl },
    );
    expect(withQuery.status).toBe(400);
    expect(called).toBe(false);
  });

  it('accepts Sec-Fetch-Site: same-origin as CSRF proof for LECS1 and refuses a 3xx upstream redirect', async () => {
    const bundle = validBundle(2);
    const redirectImpl = (async () => new Response(null, { status: 307, headers: { location: 'https://evil.example' } })) as typeof fetch;
    const res = await handleProxy(
      makeRequest(`${WALLET_ORIGIN}/v1/submit`, {
        method: 'POST',
        headers: { 'content-type': SHIELDED_SUBMIT_PROXY_CONTENT_TYPE, 'sec-fetch-site': 'same-origin' },
        body: bundle,
      }),
      { fetchImpl: redirectImpl },
    );
    expect(res.status).toBe(502);
    expect(res.headers.get('cache-control')).toBe('no-store');
  });
});
