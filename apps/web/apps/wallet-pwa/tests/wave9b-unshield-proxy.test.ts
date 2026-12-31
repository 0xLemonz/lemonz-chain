/**
 * Phase 9B Wave 2C — wallet proxy `POST /v1/submit` for Circuit v2 `LECS2`:
 *   `application/lecunshield2` (exit only) and `application/lecs2` (z→z only).
 *
 * Covers: media ↔ magic/exit-kind strict match, 2 KiB streamed cap, 400/413/415/403
 * gates, `application/lecunshield1` STILL `501 UNSHIELD_DISABLED` (never forwarded),
 * no-store / noindex / zero CORS, single upstream attempt, and explorer/portal
 * proxies returning `405` on every `/v1/submit` POST (no upstream call).
 */
import { describe, expect, it } from 'vitest';
import {
  LECS2_SUBMIT_PROXY_CONTENT_TYPE,
  LECUNSHIELD1_SUBMIT_PROXY_CONTENT_TYPE,
  LECUNSHIELD2_SUBMIT_PROXY_CONTENT_TYPE,
  MAX_SHIELDED_V2_SUBMIT_PROXY_BODY_BYTES,
  SHIELDED_V2_K2_BYTES,
  SHIELDED_V2_K8_BYTES,
  handleProxy,
} from '../functions/v1/[[path]]';
import { handleProxy as explorerHandleProxy } from '../../explorer/functions/v1/[[path]]';
import { handleProxy as portalHandleProxy } from '../../portal/functions/v1/[[path]]';
import {
  ACTION_KIND_SHIELDED_TRANSFER,
  ACTION_KIND_UNSHIELD,
  buildRecipientPkh32,
  computeExtDataHashV2,
  encodeShieldedBundleV2,
} from '@lec/core';

const WALLET_ORIGIN = 'https://lemonz-wallet-3kz.pages.dev';
const makeRequest = (url: string, init?: RequestInit) => new Request(url, init);
const jsonUpstream = (payload: unknown, status = 200, headers: Record<string, string> = {}) =>
  new Response(JSON.stringify(payload), { status, headers: { 'content-type': 'application/json', ...headers } });

function le32(v: bigint): Uint8Array {
  const out = new Uint8Array(32);
  let x = v;
  for (let i = 0; i < 32; i++) {
    out[i] = Number(x & 0xffn);
    x >>= 8n;
  }
  return out;
}

function buildLecs2(opts: { kind?: 2 | 8; exit?: boolean; amount?: bigint; deadline?: bigint } = {}): Uint8Array {
  const kind = opts.kind ?? 2;
  const amount = opts.exit === false ? 0n : (opts.amount ?? 700_000_000n);
  const pkh = amount > 0n ? buildRecipientPkh32(new Uint8Array(20).fill(0x1c)) : new Uint8Array(32);
  const deadline = opts.deadline ?? 0n;
  const ext = computeExtDataHashV2({
    actionKind: amount > 0n ? ACTION_KIND_UNSHIELD : ACTION_KIND_SHIELDED_TRANSFER,
    recipientPkh32: pkh,
    unshieldAmountLem: amount,
    feeLem: 0n,
    deadlineHeight: deadline,
  });
  const actions = Array.from({ length: kind }, (_, i) => ({
    anchor: le32(0x11n + BigInt(i)),
    nf: i === 0 ? le32(0x77n) : new Uint8Array(32),
    cmOut: le32(0x22n),
    valueBalance: i === 0 ? le32(amount) : new Uint8Array(32),
  }));
  return encodeShieldedBundleV2({
    kind,
    feeLem: 0n,
    proof: new Uint8Array(128).fill(0x42),
    actions,
    extDataHash: ext,
    recipientPkh32: pkh,
    unshieldAmountLem: amount,
    deadlineHeight: deadline,
  });
}

const headersFor = (ct: string, extra: Record<string, string> = {}) => ({
  'content-type': ct,
  origin: WALLET_ORIGIN,
  ...extra,
});

function readJson(res: Response): Promise<{ ok: boolean; error?: { lec_code: string; message: string } }> {
  return res.json() as Promise<{ ok: boolean; error?: { lec_code: string; message: string } }>;
}

describe('Phase 9B Wave 2C — proxy constants lock (LECS2 media, 2 KiB cap, 484/1,252 B)', () => {
  it('locks the media types, cap and wire sizes and keeps lecunshield1 unchanged', () => {
    expect(LECUNSHIELD2_SUBMIT_PROXY_CONTENT_TYPE).toBe('application/lecunshield2');
    expect(LECS2_SUBMIT_PROXY_CONTENT_TYPE).toBe('application/lecs2');
    expect(LECUNSHIELD1_SUBMIT_PROXY_CONTENT_TYPE).toBe('application/lecunshield1');
    expect(MAX_SHIELDED_V2_SUBMIT_PROXY_BODY_BYTES).toBe(2048);
    expect(SHIELDED_V2_K2_BYTES).toBe(484);
    expect(SHIELDED_V2_K8_BYTES).toBe(1252);
    expect(buildLecs2({ kind: 2 }).length).toBe(484);
    expect(buildLecs2({ kind: 8 }).length).toBe(1252);
  });
});

describe('Phase 9B Wave 2C — proxy forwards valid LECS2 exit/z→z bundles with the exact media', () => {
  it('forwards a valid exit bundle on application/lecunshield2 byte-for-byte (single attempt, no-store, noindex, zero CORS)', async () => {
    const wire = buildLecs2({ exit: true });
    let seenUrl = '';
    let seenInit: RequestInit | undefined;
    let calls = 0;
    const fetchImpl = (async (input: RequestInfo | URL, init?: RequestInit) => {
      calls += 1;
      seenUrl = String(input);
      seenInit = init;
      return jsonUpstream(
        { ok: true, txid: 'ab'.repeat(32), state: 'accepted', bundleKind: 2, verified: true },
        202,
        { 'x-lec-load': 'ok' },
      );
    }) as typeof fetch;
    const res = await handleProxy(
      makeRequest(`${WALLET_ORIGIN}/v1/submit`, {
        method: 'POST',
        headers: headersFor(LECUNSHIELD2_SUBMIT_PROXY_CONTENT_TYPE),
        body: wire,
      }),
      { fetchImpl },
    );
    expect(res.status).toBe(202);
    expect(calls).toBe(1);
    expect(seenUrl).toBe('https://lec-edge.lemonz-chain.workers.dev/v1/submit');
    expect(seenInit?.method).toBe('POST');
    expect((seenInit?.headers as Record<string, string>)['Content-Type']).toBe('application/lecunshield2');
    expect(Array.from(seenInit?.body as Uint8Array)).toEqual(Array.from(wire));
    expect(res.headers.get('cache-control')).toBe('no-store');
    expect(res.headers.get('x-robots-tag')).toBe('noindex, nofollow');
    expect(res.headers.get('access-control-allow-origin')).toBeNull();
    expect(res.headers.get('x-lec-load')).toBe('ok');
  });

  it('forwards a valid z→z bundle on application/lecs2 byte-for-byte (single attempt)', async () => {
    const wire = buildLecs2({ exit: false });
    let seenInit: RequestInit | undefined;
    let calls = 0;
    const fetchImpl = (async (_input: RequestInfo | URL, init?: RequestInit) => {
      calls += 1;
      seenInit = init;
      return jsonUpstream({ ok: true, txid: 'cd'.repeat(32), state: 'accepted', bundleKind: 2 }, 202);
    }) as typeof fetch;
    const res = await handleProxy(
      makeRequest(`${WALLET_ORIGIN}/v1/submit`, {
        method: 'POST',
        headers: headersFor(LECS2_SUBMIT_PROXY_CONTENT_TYPE),
        body: wire,
      }),
      { fetchImpl },
    );
    expect(res.status).toBe(202);
    expect(calls).toBe(1);
    expect((seenInit?.headers as Record<string, string>)['Content-Type']).toBe('application/lecs2');
    expect(Array.from(seenInit?.body as Uint8Array)).toEqual(Array.from(wire));
  });

  it('accepts a K=8 (1,252 B) exit bundle at the cap boundary', async () => {
    const wire = buildLecs2({ kind: 8, exit: true });
    expect(wire.length).toBe(1252);
    let calls = 0;
    const fetchImpl = (async () => {
      calls += 1;
      return jsonUpstream({ ok: true, txid: 'ef'.repeat(32), state: 'accepted' }, 202);
    }) as typeof fetch;
    const res = await handleProxy(
      makeRequest(`${WALLET_ORIGIN}/v1/submit`, {
        method: 'POST',
        headers: headersFor(LECUNSHIELD2_SUBMIT_PROXY_CONTENT_TYPE),
        body: wire,
      }),
      { fetchImpl },
    );
    expect(res.status).toBe(202);
    expect(calls).toBe(1);
  });
});

describe('Phase 9B Wave 2C — proxy gates: lecunshield1 501, media mismatch, wire, size, CSRF', () => {
  it('keeps application/lecunshield1 strictly 501 UNSHIELD_DISABLED (even with valid LECS2 exit bytes) — zero upstream calls', async () => {
    let called = false;
    const fetchImpl = (async () => {
      called = true;
      return jsonUpstream({ ok: true });
    }) as typeof fetch;
    for (const body of [buildLecs2({ exit: true }), new Uint8Array(0), new Uint8Array(484)]) {
      const res = await handleProxy(
        makeRequest(`${WALLET_ORIGIN}/v1/submit`, {
          method: 'POST',
          headers: headersFor(LECUNSHIELD1_SUBMIT_PROXY_CONTENT_TYPE),
          body,
        }),
        { fetchImpl },
      );
      expect(res.status).toBe(501);
      const j = await readJson(res);
      expect(j.ok).toBe(false);
      expect(j.error?.lec_code).toBe('E-1103');
      expect(j.error?.message).toContain('UNSHIELD_DISABLED');
    }
    expect(called).toBe(false);
  });

  it('rejects media ↔ kind mismatches and LECS1 bytes on v2 media (400 E-1103, zero upstream)', async () => {
    let called = false;
    const fetchImpl = (async () => {
      called = true;
      return jsonUpstream({ ok: true });
    }) as typeof fetch;
    // lecunshield2 + z→z bundle
    let res = await handleProxy(
      makeRequest(`${WALLET_ORIGIN}/v1/submit`, {
        method: 'POST',
        headers: headersFor(LECUNSHIELD2_SUBMIT_PROXY_CONTENT_TYPE),
        body: buildLecs2({ exit: false }),
      }),
      { fetchImpl },
    );
    expect(res.status).toBe(400);
    expect((await readJson(res)).error?.lec_code).toBe('E-1103');
    // lecs2 + exit bundle
    res = await handleProxy(
      makeRequest(`${WALLET_ORIGIN}/v1/submit`, {
        method: 'POST',
        headers: headersFor(LECS2_SUBMIT_PROXY_CONTENT_TYPE),
        body: buildLecs2({ exit: true }),
      }),
      { fetchImpl },
    );
    expect(res.status).toBe(400);
    // LECS1 bytes on lecunshield2
    const lecs1 = new Uint8Array(404);
    for (let i = 0; i < 5; i++) lecs1[i] = 'LECS1'.charCodeAt(i);
    lecs1[5] = 1;
    lecs1[6] = 2;
    res = await handleProxy(
      makeRequest(`${WALLET_ORIGIN}/v1/submit`, {
        method: 'POST',
        headers: headersFor(LECUNSHIELD2_SUBMIT_PROXY_CONTENT_TYPE),
        body: lecs1,
      }),
      { fetchImpl },
    );
    expect(res.status).toBe(400);
    // LECS2 exit bytes under the old lecs1 media ⇒ 400 (magic gate), never forwarded
    res = await handleProxy(
      makeRequest(`${WALLET_ORIGIN}/v1/submit`, {
        method: 'POST',
        headers: headersFor('application/lecs1'),
        body: buildLecs2({ exit: true }),
      }),
      { fetchImpl },
    );
    expect(res.status).toBe(400);
    // JSON / unknown media → 415
    res = await handleProxy(
      makeRequest(`${WALLET_ORIGIN}/v1/submit`, {
        method: 'POST',
        headers: headersFor('application/json'),
        body: '{}',
      }),
      { fetchImpl },
    );
    expect(res.status).toBe(415);
    expect(called).toBe(false);
  });

  it('rejects truncated / bad version / bad kind / flags / trailer with 400 E-1103', async () => {
    let called = false;
    const fetchImpl = (async () => {
      called = true;
      return jsonUpstream({ ok: true });
    }) as typeof fetch;
    const good = buildLecs2({ exit: true });
    const post = (body: Uint8Array, ct = LECUNSHIELD2_SUBMIT_PROXY_CONTENT_TYPE) =>
      handleProxy(
        makeRequest(`${WALLET_ORIGIN}/v1/submit`, { method: 'POST', headers: headersFor(ct), body }),
        { fetchImpl },
      );

    // truncated < 228
    let res = await post(good.slice(0, 227));
    expect(res.status).toBe(400);
    expect((await readJson(res)).error?.lec_code).toBe('E-1103');
    // truncated at 483 (magic ok, length != expected)
    res = await post(good.slice(0, 483));
    expect(res.status).toBe(400);
    // bad version
    const badVer = good.slice();
    badVer[5] = 2;
    expect((await post(badVer)).status).toBe(400);
    // bad kind
    const badKind = good.slice();
    badKind[6] = 3;
    expect((await post(badKind)).status).toBe(400);
    // flags != 0
    const badFlags = good.slice();
    badFlags[7] = 1;
    expect((await post(badFlags)).status).toBe(400);
    // trailer mismatch
    const badTrailer = good.slice();
    badTrailer[good.length - 4] = 0x00;
    badTrailer[good.length - 3] = 0x00;
    expect((await post(badTrailer)).status).toBe(400);
    expect(called).toBe(false);
  });

  it('enforces the 2,048 B streamed cap (declared + actual) ⇒ 413 E-1106 before any upstream call', async () => {
    let called = false;
    const fetchImpl = (async () => {
      called = true;
      return jsonUpstream({ ok: true });
    }) as typeof fetch;
    // declared content-length > cap
    const declared = await handleProxy(
      makeRequest(`${WALLET_ORIGIN}/v1/submit`, {
        method: 'POST',
        headers: headersFor(LECUNSHIELD2_SUBMIT_PROXY_CONTENT_TYPE, { 'content-length': '2049' }),
        body: new Uint8Array(0),
      }),
      { fetchImpl },
    );
    expect(declared.status).toBe(413);
    expect((await readJson(declared)).error?.lec_code).toBe('E-1106');
    // actual streamed bytes > cap (no content-length; 2,049 bytes)
    const big = new Uint8Array(2049);
    big.set(buildLecs2({ exit: true }), 0);
    const streamed = await handleProxy(
      makeRequest(`${WALLET_ORIGIN}/v1/submit`, {
        method: 'POST',
        headers: headersFor(LECUNSHIELD2_SUBMIT_PROXY_CONTENT_TYPE),
        body: new ReadableStream<Uint8Array>({
          start(controller) {
            controller.enqueue(big.subarray(0, 1024));
            controller.enqueue(big.subarray(1024));
            controller.close();
          },
        }),
        // Node's undici requires duplex for streaming request bodies.
        duplex: 'half',
      } as RequestInit),
      { fetchImpl },
    );
    expect(streamed.status).toBe(413);
    expect((await readJson(streamed)).error?.lec_code).toBe('E-1106');
    // in-cap but > LECS2 K=8 max (1,253 B) ⇒ 413 E-1106 too
    const tooLong = new Uint8Array(1253);
    tooLong.set(buildLecs2({ kind: 8, exit: true }), 0);
    const over = await handleProxy(
      makeRequest(`${WALLET_ORIGIN}/v1/submit`, {
        method: 'POST',
        headers: headersFor(LECS2_SUBMIT_PROXY_CONTENT_TYPE),
        body: tooLong,
      }),
      { fetchImpl },
    );
    expect(over.status).toBe(413);
    expect(called).toBe(false);
  });

  it('enforces same-origin CSRF (missing / cross-origin / conflicting markers ⇒ 403) and rejects query strings', async () => {
    let called = false;
    const fetchImpl = (async () => {
      called = true;
      return jsonUpstream({ ok: true });
    }) as typeof fetch;
    const wire = buildLecs2({ exit: true });
    // missing both markers
    let res = await handleProxy(
      makeRequest(`${WALLET_ORIGIN}/v1/submit`, {
        method: 'POST',
        headers: { 'content-type': LECUNSHIELD2_SUBMIT_PROXY_CONTENT_TYPE },
        body: wire,
      }),
      { fetchImpl },
    );
    expect(res.status).toBe(403);
    // cross-origin Origin
    res = await handleProxy(
      makeRequest(`${WALLET_ORIGIN}/v1/submit`, {
        method: 'POST',
        headers: { 'content-type': LECUNSHIELD2_SUBMIT_PROXY_CONTENT_TYPE, origin: 'https://evil.example' },
        body: wire,
      }),
      { fetchImpl },
    );
    expect(res.status).toBe(403);
    // origin ok but Sec-Fetch-Site cross-site → conflict
    res = await handleProxy(
      makeRequest(`${WALLET_ORIGIN}/v1/submit`, {
        method: 'POST',
        headers: headersFor(LECUNSHIELD2_SUBMIT_PROXY_CONTENT_TYPE, { 'sec-fetch-site': 'cross-site' }),
        body: wire,
      }),
      { fetchImpl },
    );
    expect(res.status).toBe(403);
    // Sec-Fetch-Site same-origin alone is accepted
    res = await handleProxy(
      makeRequest(`${WALLET_ORIGIN}/v1/submit`, {
        method: 'POST',
        headers: { 'content-type': LECUNSHIELD2_SUBMIT_PROXY_CONTENT_TYPE, 'sec-fetch-site': 'same-origin' },
        body: wire,
      }),
      { fetchImpl: async () => jsonUpstream({ ok: true, txid: 'aa'.repeat(32) }, 202) },
    );
    expect(res.status).toBe(202);
    // query string disallowed
    res = await handleProxy(
      makeRequest(`${WALLET_ORIGIN}/v1/submit?x=1`, {
        method: 'POST',
        headers: headersFor(LECUNSHIELD2_SUBMIT_PROXY_CONTENT_TYPE),
        body: buildLecs2({ exit: false }),
      }),
      { fetchImpl },
    );
    expect(res.status).toBe(400);
  });
});

describe('Phase 9B Wave 2C — explorer & portal proxies stay 405 on ALL POST /v1/submit (zero upstream)', () => {
  it('explorer: POST /v1/submit with lecunshield2 / lecs2 media ⇒ 405 Allow: GET, no upstream call', async () => {
    let called = false;
    const fetchImpl = (async () => {
      called = true;
      return jsonUpstream({ ok: true });
    }) as typeof fetch;
    for (const ct of [LECUNSHIELD2_SUBMIT_PROXY_CONTENT_TYPE, LECS2_SUBMIT_PROXY_CONTENT_TYPE, LECUNSHIELD1_SUBMIT_PROXY_CONTENT_TYPE]) {
      const res = await explorerHandleProxy(
        makeRequest('https://lemonz-explorer-6zt.pages.dev/v1/submit', {
          method: 'POST',
          headers: { 'content-type': ct, origin: 'https://lemonz-explorer-6zt.pages.dev' },
          body: buildLecs2({ exit: true }),
        }),
        { fetchImpl },
      );
      expect(res.status).toBe(405);
      expect(res.headers.get('allow')).toBe('GET');
    }
    expect(called).toBe(false);
  });

  it('portal: POST /v1/submit with lecunshield2 / lecs2 media ⇒ 405 Allow: GET, no upstream call', async () => {
    let called = false;
    const fetchImpl = (async () => {
      called = true;
      return jsonUpstream({ ok: true });
    }) as typeof fetch;
    for (const ct of [LECUNSHIELD2_SUBMIT_PROXY_CONTENT_TYPE, LECS2_SUBMIT_PROXY_CONTENT_TYPE, 'application/lecunshield1']) {
      const res = await portalHandleProxy(
        makeRequest('https://lemonz-portal-quu.pages.dev/v1/submit', {
          method: 'POST',
          headers: { 'content-type': ct, origin: 'https://lemonz-portal-quu.pages.dev' },
          body: buildLecs2({ exit: true }),
        }),
        { fetchImpl },
      );
      expect(res.status).toBe(405);
      expect(res.headers.get('allow')).toBe('GET');
    }
    expect(called).toBe(false);
  });
});
