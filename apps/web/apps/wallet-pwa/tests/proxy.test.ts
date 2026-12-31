import { describe, expect, it } from 'vitest';
import {
  LIVE_INDEXER_BASE,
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
const postHeaders = (extra: Record<string, string> = {}) => ({
  'content-type': 'application/json',
  origin: WALLET_ORIGIN,
  ...extra,
});
function lecs3(fill = 0): Uint8Array {
  const b = new Uint8Array(420);
  b.set([0x4c, 0x45, 0x43, 0x53, 0x33], 0); // LECS3
  b[5] = 1;
  b[6] = 2;
  b[7] = 0;
  b[416] = 0xa4;
  b[417] = 1; // total_len = 420 (0x1a4)
  void fill;
  return b;
}
function lecm3(): Uint8Array {
  const b = new Uint8Array(388);
  b.set([0x4c, 0x45, 0x43, 0x4d, 0x33], 0); // LECM3
  b[5] = 1;
  b[6] = 2;
  b[7] = 0;
  b[384] = 0x84;
  b[385] = 1; // 388
  return b;
}
function lecma1(): Uint8Array {
  const b = new Uint8Array(130);
  b.set([0x4c, 0x45, 0x43, 0x4d, 0x41, 0x31], 0); // LECMA1
  b[6] = 1;
  b[7] = 3; // RENOUNCE_MINT
  b[8] = 0;
  b[126] = 0x82; // total_len = 130
  return b;
}

describe('Phase 14D — wallet-pwa Shielded-Only proxy: GET allowlist', () => {
  it('forwards the read-only shielded/chain endpoints including /v1/shielded/v3/params', async () => {
    for (const path of ['/v1/tip', '/v1/status', '/v1/pow', '/v1/fee-schedule', '/v1/peers', '/v1/subtrees', '/v1/shielded/status', '/v1/shielded/params', '/v1/shielded/v3/params']) {
      let seenUrl = '';
      const fetchImpl = (async (input: RequestInfo | URL) => {
        seenUrl = String(input);
        return jsonUpstream({ ok: true }, 200, { 'x-lec-load': 'ok' });
      }) as typeof fetch;
      const res = await handleProxy(makeRequest(`${WALLET_ORIGIN}${path}`), { fetchImpl });
      expect(res.status).toBe(200);
      expect(seenUrl).toBe(`${LIVE_INDEXER_BASE}${path}`);
      expect(res.headers.get('cache-control')).toBe('no-store');
      expect(res.headers.get('x-lec-load')).toBe('ok');
    }
    expect(isAllowedGetPath('/v1/shielded/v3/params')).toBe(true);
    expect(isAllowedGetPath('/v1/shielded/leaves')).toBe(true);
    expect(isAllowedGetPath('/v1/faucet/balance')).toBe(false);
    expect(isAllowedGetPath('/v1/public/account')).toBe(false);
    expect(isAllowedGetPath('/v1/tokens')).toBe(false);
    expect(isAllowedGetPath('/v1/pools')).toBe(false);
  });

  it('allows /v1/shielded/leaves only with bounded from/limit query', async () => {
    let seen = '';
    const fetchImpl = (async (input: RequestInfo | URL) => {
      seen = String(input);
      return jsonUpstream({ leaves: [], note_root: '00'.repeat(32) });
    }) as typeof fetch;
    const ok = await handleProxy(makeRequest(`${WALLET_ORIGIN}/v1/shielded/leaves?from=0&limit=512`), { fetchImpl });
    expect(ok.status).toBe(200);
    expect(seen).toBe(`${LIVE_INDEXER_BASE}/v1/shielded/leaves?from=0&limit=512`);
    const bad = await handleProxy(makeRequest(`${WALLET_ORIGIN}/v1/shielded/leaves?limit=9999`), { fetchImpl });
    expect(bad.status).toBe(400);
    const q = await handleProxy(makeRequest(`${WALLET_ORIGIN}/v1/shielded/v3/params?x=1`), { fetchImpl });
    expect(q.status).toBe(400);
  });

  it('answers 410 GONE E-1116 SHIELDED_ONLY_CHAIN for deprecated public read routes (never forwarded)', async () => {
    let called = false;
    const fetchImpl = (async () => {
      called = true;
      return jsonUpstream({});
    }) as typeof fetch;
    for (const path of ['/v1/public/account?address=tut1abc', '/v1/faucet/balance', '/v1/tokens', '/v1/pools', '/v1/pools/quote']) {
      const res = await handleProxy(makeRequest(`${WALLET_ORIGIN}${path}`), { fetchImpl });
      expect(res.status, path).toBe(410);
      const body = (await res.json()) as { error: { lec_code: string; message: string } };
      expect(body.error.lec_code).toBe('E-1116');
      expect(body.error.message).toContain('SHIELDED_ONLY_CHAIN');
    }
    expect(called).toBe(false);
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

  it('forwards value-validated diagnostic headers and drops unsafe ones', async () => {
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
    expect(res.headers.get('x-lec-failover')).toBe('https://node2.example.org');
    expect(res.headers.get('retry-after')).toBe('42');
    expect(res.headers.get('x-lec-evil')).toBeNull();
    expect(isSafeUpstreamHeaderValue('x-lec-node', 'bad\nvalue')).toBe(false);
    expect(isSafeUpstreamHeaderValue('x-lec-failover', 'http://insecure.example')).toBe(false);
  });

  it('ignores private/loopback upstream overrides (fail closed to the pinned edge)', () => {
    expect(resolveUpstreamBase({ LEC_LIVE_INDEXER_BASE: 'https://127.0.0.1' })).toBe(LIVE_INDEXER_BASE);
    expect(resolveUpstreamBase({ LEC_LIVE_INDEXER_BASE: 'https://[::1]' })).toBe(LIVE_INDEXER_BASE);
    expect(resolveUpstreamBase({ LEC_LIVE_INDEXER_BASE: 'https://node.example.org' })).toBe('https://node.example.org');
  });
});

describe('Phase 14D — wallet-pwa Shielded-Only proxy: POST routes', () => {
  it('answers 410 E-1116 for POST /v1/faucet (public faucet)', async () => {
    let called = false;
    const fetchImpl = (async () => {
      called = true;
      return jsonUpstream({});
    }) as typeof fetch;
    const res = await handleProxy(
      makeRequest(`${WALLET_ORIGIN}/v1/faucet`, { method: 'POST', headers: postHeaders(), body: JSON.stringify({ address: 'tut1x' }) }),
      { fetchImpl },
    );
    expect(res.status).toBe(410);
    expect(((await res.json()) as { error: { lec_code: string } }).error.lec_code).toBe('E-1116');
    expect(called).toBe(false);
  });

  it('POST /v1/faucet/voucher: same-origin + JSON + {} only + 256 B cap → single upstream attempt', async () => {
    let seenUrl = '';
    let seenInit: RequestInit | undefined;
    let calls = 0;
    const fetchImpl = (async (input: RequestInfo | URL, init?: RequestInit) => {
      calls += 1;
      seenUrl = String(input);
      seenInit = init;
      return jsonUpstream({ ok: true, nonce: '1', value_lem: '1000000000', expiry_height: '1000', faucet_pk: '11'.repeat(32), voucher_sig: '22'.repeat(64), voucher_digest: '33'.repeat(32), voucher_sign_message: '44'.repeat(32) });
    }) as typeof fetch;
    const ok = await handleProxy(
      makeRequest(`${WALLET_ORIGIN}/v1/faucet/voucher`, { method: 'POST', headers: postHeaders(), body: '{}' }),
      { fetchImpl },
    );
    expect(ok.status).toBe(200);
    expect(calls).toBe(1);
    expect(seenUrl).toBe(`${LIVE_INDEXER_BASE}/v1/faucet/voucher`);
    expect(seenInit?.method).toBe('POST');

    const csrf = await handleProxy(
      makeRequest(`${WALLET_ORIGIN}/v1/faucet/voucher`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: '{}' }),
      { fetchImpl },
    );
    expect(csrf.status).toBe(403);
    const cross = await handleProxy(
      makeRequest(`${WALLET_ORIGIN}/v1/faucet/voucher`, { method: 'POST', headers: { 'content-type': 'application/json', origin: 'https://evil.example' }, body: '{}' }),
      { fetchImpl },
    );
    expect(cross.status).toBe(403);
    const wrongType = await handleProxy(
      makeRequest(`${WALLET_ORIGIN}/v1/faucet/voucher`, { method: 'POST', headers: postHeaders({ 'content-type': 'text/plain' }), body: '{}' }),
      { fetchImpl },
    );
    expect(wrongType.status).toBe(415);
    const extraField = await handleProxy(
      makeRequest(`${WALLET_ORIGIN}/v1/faucet/voucher`, { method: 'POST', headers: postHeaders(), body: JSON.stringify({ address: 'tut1x' }) }),
      { fetchImpl },
    );
    expect(extraField.status).toBe(400);
    const big = await handleProxy(
      makeRequest(`${WALLET_ORIGIN}/v1/faucet/voucher`, { method: 'POST', headers: postHeaders(), body: JSON.stringify({ pad: 'x'.repeat(300) }) }),
      { fetchImpl },
    );
    expect(big.status).toBe(413);
    expect(calls).toBe(1);
  });

  it('POST /v1/submit: answers 410 E-1116 for every deprecated public/legacy media type', async () => {
    let called = false;
    const fetchImpl = (async () => {
      called = true;
      return jsonUpstream({});
    }) as typeof fetch;
    for (const ct of ['application/lect1', 'application/lecshield1', 'application/lecunshield1', 'application/lecunshield2', 'application/lectk1', 'application/lecamm1']) {
      const res = await handleProxy(
        makeRequest(`${WALLET_ORIGIN}/v1/submit`, { method: 'POST', headers: postHeaders({ 'content-type': ct }), body: new Uint8Array(16) }),
        { fetchImpl },
      );
      expect(res.status, ct).toBe(410);
      const body = (await res.json()) as { error: { lec_code: string } };
      expect(body.error.lec_code).toBe('E-1116');
    }
    expect(called).toBe(false);
  });

  it('POST /v1/submit: application/lecs3 (420 B) forwards with strict magic + trailer', async () => {
    let seenCt = '';
    let seenBody: Uint8Array | null = null;
    const fetchImpl = (async (_input: RequestInfo | URL, init?: RequestInit) => {
      seenCt = String((init?.headers as Record<string, string>)['Content-Type'] ?? '');
      seenBody = new Uint8Array(init?.body as ArrayBuffer);
      return jsonUpstream({ ok: true, txid: 'ab', state: 'accepted' });
    }) as typeof fetch;
    const bundle = lecs3();
    const res = await handleProxy(
      makeRequest(`${WALLET_ORIGIN}/v1/submit`, { method: 'POST', headers: postHeaders({ 'content-type': 'application/lecs3' }), body: bundle }),
      { fetchImpl },
    );
    expect(res.status).toBe(200);
    expect(seenCt).toBe('application/lecs3');
    expect((seenBody as Uint8Array | null)?.length).toBe(420);
    // wrong magic
    const bad = bundle.slice();
    bad[0] = 0x58;
    const r2 = await handleProxy(
      makeRequest(`${WALLET_ORIGIN}/v1/submit`, { method: 'POST', headers: postHeaders({ 'content-type': 'application/lecs3' }), body: bad }),
      { fetchImpl },
    );
    expect(r2.status).toBe(400);
    expect(((await r2.json()) as { error: { message: string } }).error.message).toContain('MEDIA_MAGIC_MISMATCH');
    // exact length
    const short = bundle.slice(0, 419);
    const r3 = await handleProxy(
      makeRequest(`${WALLET_ORIGIN}/v1/submit`, { method: 'POST', headers: postHeaders({ 'content-type': 'application/lecs3' }), body: short }),
      { fetchImpl },
    );
    expect(r3.status).toBe(400);
  });

  it('POST /v1/submit: application/lecm3 (388 B) and application/lecma1 envelopes validate strictly', async () => {
    const seen: string[] = [];
    const fetchImpl = (async (_input: RequestInfo | URL, init?: RequestInit) => {
      seen.push(String((init?.headers as Record<string, string>)['Content-Type'] ?? ''));
      return jsonUpstream({ ok: true, txid: 'cd' });
    }) as typeof fetch;
    const r1 = await handleProxy(
      makeRequest(`${WALLET_ORIGIN}/v1/submit`, { method: 'POST', headers: postHeaders({ 'content-type': 'application/lecm3' }), body: lecm3() }),
      { fetchImpl },
    );
    expect(r1.status).toBe(200);
    // alias normalizes to application/lecm3
    const r2 = await handleProxy(
      makeRequest(`${WALLET_ORIGIN}/v1/submit`, { method: 'POST', headers: postHeaders({ 'content-type': 'application/lecmint3' }), body: lecm3() }),
      { fetchImpl },
    );
    expect(r2.status).toBe(200);
    expect(seen).toEqual(['application/lecm3', 'application/lecm3']);
    const r3 = await handleProxy(
      makeRequest(`${WALLET_ORIGIN}/v1/submit`, { method: 'POST', headers: postHeaders({ 'content-type': 'application/lecma1' }), body: lecma1() }),
      { fetchImpl },
    );
    expect(r3.status).toBe(200);
    expect(seen[2]).toBe('application/lecma1');
    const wrongMagic = lecma1();
    wrongMagic[0] = 0x00;
    const r4 = await handleProxy(
      makeRequest(`${WALLET_ORIGIN}/v1/submit`, { method: 'POST', headers: postHeaders({ 'content-type': 'application/lecma1' }), body: wrongMagic }),
      { fetchImpl },
    );
    expect(r4.status).toBe(400);
  });
});
