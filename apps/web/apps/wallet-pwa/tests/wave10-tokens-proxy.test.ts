/**
 * Phase 10 Wave 2B — proxy security gates for token / AMM routes on all three
 * Pages proxies (wallet-pwa write paths, explorer + portal read-only).
 */
import { describe, expect, it } from 'vitest';
import * as walletProxy from '../functions/v1/[[path]]';
import * as explorerProxy from '../../explorer/functions/v1/[[path]]';
import * as portalProxy from '../../portal/functions/v1/[[path]]';

const WALLET_ORIGIN = 'https://lemonz-wallet-3kz.pages.dev';
const EXPLORER_ORIGIN = 'https://lemonz-explorer-6zt.pages.dev';
const PORTAL_ORIGIN = 'https://lemonz-portal-quu.pages.dev';
const ACCT40 = 'ab'.repeat(20);
const ID64 = 'cd'.repeat(32);
const PAIR64 = 'ef'.repeat(32);

const jsonUpstream = (payload: unknown, status = 200, headers: Record<string, string> = {}) =>
  new Response(JSON.stringify(payload), { status, headers: { 'content-type': 'application/json', ...headers } });

const png44 = (): Uint8Array => {
  const hex =
    '89504e470d0a1a0a' +
    '0000000d49484452' +
    '00000010000000100806000000' +
    '00000000' +
    '0000000049454e44' +
    '00000000';
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return out;
};

function fakeLectK1(len = 200): Uint8Array {
  const b = new Uint8Array(len);
  b.set([0x4c, 0x45, 0x43, 0x54, 0x4b, 0x31], 0); // LECTK1
  b[6] = 1; // version
  b[7] = 2; // op MINT
  b[8] = 0; // reserved
  return b;
}

function fakeLecAmm1(len = 200): Uint8Array {
  const b = new Uint8Array(len);
  b.set([0x4c, 0x45, 0x43, 0x41, 0x4d, 0x4d, 0x31], 0); // LECAMM1
  b[7] = 1;
  b[8] = 3;
  b[9] = 0;
  return b;
}

describe('Wave 10 — wallet proxy: token/pool GET allowlist + query validation', () => {
  it('allowlists every read-only token/pool/icon/balance route', () => {
    for (const p of [
      '/v1/tokens',
      '/v1/pools',
      '/v1/pools/quote',
      `/v1/balances/${ACCT40}`,
      `/v1/tokens/${ID64}`,
      `/v1/tokens/${ID64}/icon`,
      `/v1/tokens/icon/${ID64}`,
      `/v1/pools/${PAIR64}`,
    ]) {
      expect(walletProxy.isAllowedGetPath(p), p).toBe(true);
    }
    expect(walletProxy.isAllowedGetPath('/v1/tokens/not-hex')).toBe(false);
    expect(walletProxy.isAllowedGetPath('/v1/balances/abc')).toBe(false);
  });

  it('forwards GET /v1/tokens?limit=10&owner=… and GET /v1/pools to the live edge', async () => {
    const seen: string[] = [];
    const fetchImpl = (async (input: RequestInfo | URL) => {
      seen.push(String(input));
      return jsonUpstream({ ok: true, tokens: [], pools: [] });
    }) as typeof fetch;
    const r1 = await walletProxy.handleProxy(
      new Request(`${WALLET_ORIGIN}/v1/tokens?limit=10&owner=${ACCT40}`),
      { fetchImpl },
    );
    const r2 = await walletProxy.handleProxy(new Request(`${WALLET_ORIGIN}/v1/pools?limit=5&offset=0`), { fetchImpl });
    const r3 = await walletProxy.handleProxy(
      new Request(`${WALLET_ORIGIN}/v1/pools/quote?pair_id=${PAIR64}&direction=0&amount_in=100`),
      { fetchImpl },
    );
    expect(r1.status).toBe(200);
    expect(r2.status).toBe(200);
    expect(r3.status).toBe(200);
    expect(seen[0]).toBe(`${walletProxy.LIVE_INDEXER_BASE}/v1/tokens?limit=10&owner=${ACCT40}`);
    expect(seen[1]).toBe(`${walletProxy.LIVE_INDEXER_BASE}/v1/pools?limit=5&offset=0`);
    expect(seen[2]).toBe(`${walletProxy.LIVE_INDEXER_BASE}/v1/pools/quote?pair_id=${PAIR64}&direction=0&amount_in=100`);
    expect(r1.headers.get('cache-control')).toBe('no-store');
  });

  it('rejects malformed token/pool queries with 400 before any upstream call', async () => {
    let called = 0;
    const fetchImpl = (async () => {
      called++;
      return jsonUpstream({ ok: true });
    }) as typeof fetch;
    const bad = [
      '/v1/tokens?foo=bar',
      '/v1/tokens?creator=xyz',
      '/v1/tokens?limit=abc',
      '/v1/pools?evil=1',
      `/v1/pools/quote?pair_id=${PAIR64}&direction=2&amount_in=1`,
      `/v1/pools/quote?pair_id=${PAIR64}&direction=0&amount_in=abc`,
      '/v1/pools/quote?pair_id=short&direction=0&amount_in=1',
      `/v1/tokens/${ID64}?x=1`,
      `/v1/balances/${ACCT40}?x=1`,
    ];
    for (const p of bad) {
      const res = await walletProxy.handleProxy(new Request(`${WALLET_ORIGIN}${p}`), { fetchImpl });
      expect(res.status, p).toBe(400);
    }
    expect(called).toBe(0);
  });

  it('preserves icon security headers on /v1/tokens/:id/icon and /v1/tokens/icon/:sha', async () => {
    for (const [path, mime] of [
      [`/v1/tokens/${ID64}/icon`, 'image/png'],
      [`/v1/tokens/icon/${ID64}`, 'image/webp'],
    ] as const) {
      const fetchImpl = (async () =>
        new Response(png44(), { status: 200, headers: { 'content-type': mime } })) as typeof fetch;
      const res = await walletProxy.handleProxy(new Request(`${WALLET_ORIGIN}${path}`), { fetchImpl });
      expect(res.status).toBe(200);
      expect(res.headers.get('content-type')).toBe(mime);
      expect(res.headers.get('x-content-type-options')).toBe('nosniff');
      expect(res.headers.get('content-security-policy')).toBe("sandbox; default-src 'none'");
      expect(res.headers.get('cache-control')).toBe('public, max-age=31536000, immutable');
      expect(res.headers.get('cross-origin-resource-policy')).toBe('same-origin');
    }
    const htmlImpl = (async () =>
      new Response('<html>x</html>', { status: 200, headers: { 'content-type': 'text/html' } })) as typeof fetch;
    const bad = await walletProxy.handleProxy(new Request(`${WALLET_ORIGIN}/v1/tokens/${ID64}/icon`), { fetchImpl: htmlImpl });
    expect(bad.status).toBe(502);
  });
});

describe('Wave 10 — wallet proxy: POST /v1/tokens/icon (raw PNG/WebP only)', () => {
  const post = (body: BodyInit | null, headers: Record<string, string>) =>
    new Request(`${WALLET_ORIGIN}/v1/tokens/icon`, { method: 'POST', headers, body });

  it('rejects cross-site / missing CSRF proof with 403 before reading the body', async () => {
    let called = 0;
    const fetchImpl = (async () => {
      called++;
      return jsonUpstream({ ok: true });
    }) as typeof fetch;
    const noOrigin = await walletProxy.handleProxy(post(png44(), { 'content-type': 'image/png' }), { fetchImpl });
    expect(noOrigin.status).toBe(403);
    const cross = await walletProxy.handleProxy(
      post(png44(), { 'content-type': 'image/png', origin: 'https://evil.example' }),
      { fetchImpl },
    );
    expect(cross.status).toBe(403);
    expect(called).toBe(0);
  });

  it('rejects SVG / JPEG / HTML media types with 415', async () => {
    let called = 0;
    const fetchImpl = (async () => {
      called++;
      return jsonUpstream({ ok: true });
    }) as typeof fetch;
    for (const ct of ['image/svg+xml', 'image/jpeg', 'text/html', 'application/json']) {
      const res = await walletProxy.handleProxy(post('<svg/>', { 'content-type': ct, origin: WALLET_ORIGIN }), { fetchImpl });
      expect(res.status, ct).toBe(415);
    }
    expect(called).toBe(0);
  });

  it('rejects bodies over 32,768 B (declared and actual streamed) with 413', async () => {
    let called = 0;
    const fetchImpl = (async () => {
      called++;
      return jsonUpstream({ ok: true });
    }) as typeof fetch;
    const declared = await walletProxy.handleProxy(
      post(png44(), { 'content-type': 'image/png', origin: WALLET_ORIGIN, 'content-length': '40000' }),
      { fetchImpl },
    );
    expect(declared.status).toBe(413);
    const big = new Uint8Array(32769);
    big.set(png44().subarray(0, 8), 0);
    const actual = await walletProxy.handleProxy(
      post(big, { 'content-type': 'image/png', origin: WALLET_ORIGIN }),
      { fetchImpl },
    );
    expect(actual.status).toBe(413);
    expect(called).toBe(0);
  });

  it('rejects mismatched magic (PNG declared, SVG bytes) with 400', async () => {
    const fetchImpl = (async () => jsonUpstream({ ok: true })) as typeof fetch;
    const res = await walletProxy.handleProxy(
      post('<svg xmlns="http://www.w3.org/2000/svg"/>', { 'content-type': 'image/png', origin: WALLET_ORIGIN }),
      { fetchImpl },
    );
    expect(res.status).toBe(400);
  });

  it('forwards a valid PNG with the exact raw bytes + content-type', async () => {
    let seenInit: RequestInit | undefined;
    let seenUrl = '';
    const fetchImpl = (async (input: RequestInfo | URL, init?: RequestInit) => {
      seenUrl = String(input);
      seenInit = init;
      return jsonUpstream({ ok: true, icon: { sha256: ID64, mime: 'image/png' } });
    }) as typeof fetch;
    const res = await walletProxy.handleProxy(
      post(png44(), { 'content-type': 'image/png', origin: WALLET_ORIGIN }),
      { fetchImpl },
    );
    expect(res.status).toBe(200);
    expect(seenUrl).toBe(`${walletProxy.LIVE_INDEXER_BASE}/v1/tokens/icon`);
    expect((seenInit?.headers as Record<string, string>)['Content-Type']).toBe('image/png');
    expect(new Uint8Array(seenInit?.body as ArrayBuffer)).toEqual(png44());
  });
});

describe('Wave 10 — wallet proxy: POST /v1/submit with application/lectk1 & application/lecamm1', () => {
  const submit = (body: Uint8Array, ct: string, extra: Record<string, string> = {}) =>
    new Request(`${WALLET_ORIGIN}/v1/submit`, {
      method: 'POST',
      headers: { 'content-type': ct, origin: WALLET_ORIGIN, ...extra },
      body: body as unknown as BodyInit,
    });

  it('application/lectk1: forwards a valid wire with the same media type (single upstream call)', async () => {
    let calls = 0;
    let seenCt = '';
    const fetchImpl = (async (_input: RequestInfo | URL, init?: RequestInit) => {
      calls++;
      seenCt = (init?.headers as Record<string, string>)['Content-Type'] ?? '';
      return jsonUpstream({ ok: true, state: 'accepted', txid: 'aa'.repeat(32) }, 202);
    }) as typeof fetch;
    const res = await walletProxy.handleProxy(submit(fakeLectK1(), 'application/lectk1'), { fetchImpl });
    expect(res.status).toBe(202);
    expect(calls).toBe(1);
    expect(seenCt).toBe('application/lectk1');
  });

  it('application/lectk1: rejects bad magic, version, op, reserved and oversize', async () => {
    let calls = 0;
    const fetchImpl = (async () => {
      calls++;
      return jsonUpstream({ ok: true });
    }) as typeof fetch;
    const badMagic = fakeLectK1();
    badMagic[0] = 0x58;
    expect((await walletProxy.handleProxy(submit(badMagic, 'application/lectk1'), { fetchImpl })).status).toBe(400);
    const badVer = fakeLectK1();
    badVer[6] = 2;
    expect((await walletProxy.handleProxy(submit(badVer, 'application/lectk1'), { fetchImpl })).status).toBe(400);
    const badOp = fakeLectK1();
    badOp[7] = 11;
    expect((await walletProxy.handleProxy(submit(badOp, 'application/lectk1'), { fetchImpl })).status).toBe(400);
    const badRes = fakeLectK1();
    badRes[8] = 1;
    expect((await walletProxy.handleProxy(submit(badRes, 'application/lectk1'), { fetchImpl })).status).toBe(400);
    const big = fakeLectK1(40 * 1024 + 1);
    expect((await walletProxy.handleProxy(submit(big, 'application/lectk1'), { fetchImpl })).status).toBe(413);
    expect(calls).toBe(0);
  });

  it('application/lecamm1: forwards valid wire and rejects > 4 KiB / bad magic', async () => {
    let calls = 0;
    let seenCt = '';
    const fetchImpl = (async (_input: RequestInfo | URL, init?: RequestInit) => {
      calls++;
      seenCt = (init?.headers as Record<string, string>)['Content-Type'] ?? '';
      return jsonUpstream({ ok: true, state: 'accepted' }, 202);
    }) as typeof fetch;
    const ok = await walletProxy.handleProxy(submit(fakeLecAmm1(), 'application/lecamm1'), { fetchImpl });
    expect(ok.status).toBe(202);
    expect(seenCt).toBe('application/lecamm1');
    const big = fakeLecAmm1(4097);
    expect((await walletProxy.handleProxy(submit(big, 'application/lecamm1'), { fetchImpl })).status).toBe(413);
    const bad = fakeLecAmm1();
    bad[0] = 0x58;
    expect((await walletProxy.handleProxy(submit(bad, 'application/lecamm1'), { fetchImpl })).status).toBe(400);
    expect(calls).toBe(1);
  });

  it('rejects lectk1 bytes sent as application/lecamm1 (media-magic mismatch) and missing CSRF', async () => {
    const fetchImpl = (async () => jsonUpstream({ ok: true })) as typeof fetch;
    const mismatch = await walletProxy.handleProxy(submit(fakeLectK1(), 'application/lecamm1'), { fetchImpl });
    expect(mismatch.status).toBe(400);
    const noCsrf = await walletProxy.handleProxy(
      new Request(`${WALLET_ORIGIN}/v1/submit`, { method: 'POST', headers: { 'content-type': 'application/lectk1' }, body: fakeLectK1() }),
      { fetchImpl },
    );
    expect(noCsrf.status).toBe(403);
  });

  it('rejects JSON as 415 and other token/AMM POST routes as 405', async () => {
    const fetchImpl = (async () => jsonUpstream({ ok: true })) as typeof fetch;
    const json = await walletProxy.handleProxy(
      new Request(`${WALLET_ORIGIN}/v1/submit`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', origin: WALLET_ORIGIN },
        body: '{}',
      }),
      { fetchImpl },
    );
    expect(json.status).toBe(415);
    for (const p of ['/v1/tokens', '/v1/pools', '/v1/balances/' + ACCT40, '/v1/pools/quote']) {
      const res = await walletProxy.handleProxy(
        new Request(`${WALLET_ORIGIN}${p}`, { method: 'POST', headers: { origin: WALLET_ORIGIN }, body: '{}' }),
        { fetchImpl },
      );
      expect(res.status, p).toBe(405);
    }
  });
});

describe('Wave 10 — explorer + portal proxies stay read-only (405 on token/AMM POSTs, noindex)', () => {
  it('explorer forwards GET /v1/tokens + /v1/pools live and validates queries', async () => {
    const seen: string[] = [];
    const fetchImpl = (async (input: RequestInfo | URL) => {
      seen.push(String(input));
      return jsonUpstream({ ok: true, tokens: [], pools: [] });
    }) as typeof fetch;
    const r1 = await explorerProxy.handleProxy(new Request(`${EXPLORER_ORIGIN}/v1/tokens?limit=20`), { fetchImpl });
    const r2 = await explorerProxy.handleProxy(new Request(`${EXPLORER_ORIGIN}/v1/pools`), { fetchImpl });
    const r3 = await explorerProxy.handleProxy(
      new Request(`${EXPLORER_ORIGIN}/v1/balances/${ACCT40}`),
      { fetchImpl },
    );
    expect(r1.status).toBe(200);
    expect(r2.status).toBe(200);
    expect(r3.status).toBe(200);
    expect(seen).toEqual([
      `${explorerProxy.LIVE_INDEXER_BASE}/v1/tokens?limit=20`,
      `${explorerProxy.LIVE_INDEXER_BASE}/v1/pools`,
      `${explorerProxy.LIVE_INDEXER_BASE}/v1/balances/${ACCT40}`,
    ]);
    const bad = await explorerProxy.handleProxy(new Request(`${EXPLORER_ORIGIN}/v1/tokens?foo=1`), { fetchImpl });
    expect(bad.status).toBe(400);
  });

  it('explorer enforces sandboxed icon headers', async () => {
    const fetchImpl = (async () =>
      new Response(png44(), { status: 200, headers: { 'content-type': 'image/png' } })) as typeof fetch;
    const res = await explorerProxy.handleProxy(
      new Request(`${EXPLORER_ORIGIN}/v1/tokens/${ID64}/icon`),
      { fetchImpl },
    );
    expect(res.status).toBe(200);
    expect(res.headers.get('content-type')).toBe('image/png');
    expect(res.headers.get('x-content-type-options')).toBe('nosniff');
    expect(res.headers.get('content-security-policy')).toBe("sandbox; default-src 'none'");
    expect(res.headers.get('cache-control')).toBe('public, max-age=31536000, immutable');
  });

  it('explorer answers 405 + x-robots-tag noindex on every token/AMM POST', async () => {
    let called = 0;
    const fetchImpl = (async () => {
      called++;
      return jsonUpstream({ ok: true });
    }) as typeof fetch;
    for (const [p, ct] of [
      ['/v1/tokens/icon', 'image/png'],
      ['/v1/submit', 'application/lectk1'],
      ['/v1/submit', 'application/lecamm1'],
      ['/v1/tokens', 'application/json'],
      ['/v1/pools/quote', 'application/json'],
    ] as const) {
      const res = await explorerProxy.handleProxy(
        new Request(`${EXPLORER_ORIGIN}${p}`, { method: 'POST', headers: { 'content-type': ct, origin: EXPLORER_ORIGIN }, body: 'x' }),
        { fetchImpl },
      );
      expect(res.status, p).toBe(405);
      expect(res.headers.get('x-robots-tag'), p).toBe('noindex, nofollow');
    }
    expect(called).toBe(0);
  });

  it('portal allows the new GET routes, validates queries, and enforces icon headers', async () => {
    for (const p of ['/v1/tokens', '/v1/pools', '/v1/pools/quote', `/v1/tokens/${ID64}`, `/v1/tokens/${ID64}/icon`, `/v1/tokens/icon/${ID64}`, `/v1/pools/${PAIR64}`, `/v1/balances/${ACCT40}`]) {
      expect(portalProxy.isAllowedGetPath(p), p).toBe(true);
    }
    const fetchImpl = (async (input: RequestInfo | URL) => {
      const u = String(input);
      if (u.endsWith('/icon')) return new Response(png44(), { status: 200, headers: { 'content-type': 'image/webp' } });
      return jsonUpstream({ ok: true, pools: [] });
    }) as typeof fetch;
    const ok = await portalProxy.handleProxy(new Request(`${PORTAL_ORIGIN}/v1/pools?limit=10`), { fetchImpl });
    expect(ok.status).toBe(200);
    const bad = await portalProxy.handleProxy(new Request(`${PORTAL_ORIGIN}/v1/pools?x=1`), { fetchImpl });
    expect(bad.status).toBe(400);
    const icon = await portalProxy.handleProxy(new Request(`${PORTAL_ORIGIN}/v1/tokens/${ID64}/icon`), { fetchImpl });
    expect(icon.status).toBe(200);
    expect(icon.headers.get('content-type')).toBe('image/webp');
    expect(icon.headers.get('x-content-type-options')).toBe('nosniff');
    expect(icon.headers.get('content-security-policy')).toBe("sandbox; default-src 'none'");
    expect(icon.headers.get('cache-control')).toBe('public, max-age=31536000, immutable');
  });

  it('portal answers 405 + x-robots-tag noindex on token/AMM POSTs', async () => {
    let called = 0;
    const fetchImpl = (async () => {
      called++;
      return jsonUpstream({ ok: true });
    }) as typeof fetch;
    for (const [p, ct] of [
      ['/v1/tokens/icon', 'image/png'],
      ['/v1/submit', 'application/lectk1'],
      ['/v1/submit', 'application/lecamm1'],
      ['/v1/pools', 'application/json'],
    ] as const) {
      const res = await portalProxy.handleProxy(
        new Request(`${PORTAL_ORIGIN}${p}`, { method: 'POST', headers: { 'content-type': ct, origin: PORTAL_ORIGIN }, body: 'x' }),
        { fetchImpl },
      );
      expect(res.status, p).toBe(405);
      expect(res.headers.get('x-robots-tag'), p).toBe('noindex, nofollow');
    }
    expect(called).toBe(0);
  });
});
