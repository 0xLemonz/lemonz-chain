/**
 * Phase 9 Wave 2B — wallet proxy `POST /v1/submit` with `Content-Type: application/lecshield1`
 * (`LECT1` v1 kind=3 SHIELD). Covers SH-37/SH-47/SH-50 proxy gates:
 *   strict media ↔ magic/kind, same-origin CSRF, 4 KiB streamed cap (`413 E-1106`),
 *   `400 E-1103` wire-gate rejections, `501 UNSHIELD_DISABLED` for `application/lecunshield1`,
 *   no-store / noindex / zero CORS, single upstream attempt (no auto-retry).
 */
import { describe, expect, it } from 'vitest';
import {
  LECSHIELD1_SUBMIT_PROXY_CONTENT_TYPE,
  LECUNSHIELD1_SUBMIT_PROXY_CONTENT_TYPE,
  LIVE_INDEXER_BASE,
  MAX_SHIELD_SUBMIT_PROXY_BODY_BYTES,
  MIN_LECT1_SHIELD_BYTES,
  SHIELDED_MAX_BUNDLE_BYTES,
  SUBMIT_PROXY_CONTENT_TYPE,
  handleProxy,
} from '../functions/v1/[[path]]';

const WALLET_ORIGIN = 'https://lemonz-wallet-3kz.pages.dev';
const makeRequest = (url: string, init?: RequestInit) => new Request(url, init);
const jsonUpstream = (payload: unknown, status = 200, headers: Record<string, string> = {}) =>
  new Response(JSON.stringify(payload), { status, headers: { 'content-type': 'application/json', ...headers } });

const shieldHeaders = (extra: Record<string, string> = {}) => ({
  'content-type': LECSHIELD1_SUBMIT_PROXY_CONTENT_TYPE,
  origin: WALLET_ORIGIN,
  ...extra,
});

const BN254_Q = 21888242871839275222246405745257275088548364400416034343698204186575808495617n;

function frLeBytes(v: bigint): Uint8Array {
  const out = new Uint8Array(32);
  let x = v;
  for (let i = 0; i < 32; i++) {
    out[i] = Number(x & 0xffn);
    x >>= 8n;
  }
  return out;
}

interface ShieldWireOpts {
  inputs?: number;
  outputs?: number;
  cm?: Uint8Array;
  shieldValue?: bigint;
  kind?: number;
  version?: number;
  reserved?: number;
  magic?: string;
  networkId?: number;
  trailerDelta?: number;
  prevTxidSeed?: number;
}

/** Build a minimal canonical kind=3 wire (the proxy only does the cheap shape gate). */
function shieldWire(opts: ShieldWireOpts = {}): Uint8Array {
  const inputs = opts.inputs ?? 1;
  const outputs = opts.outputs ?? 1;
  const total = 51 + inputs * 130 + outputs * 28 + 40 + 4;
  const out = new Uint8Array(total);
  const magic = opts.magic ?? 'LECT1';
  for (let i = 0; i < 5; i++) out[i] = magic.charCodeAt(i);
  out[5] = opts.version ?? 1;
  out[6] = opts.kind ?? 3;
  out[7] = opts.reserved ?? 0;
  out.set(new Uint8Array(32).fill(0xaa), 8);
  out[40] = opts.networkId ?? 0x54;
  // expiry = 0
  out[49] = inputs;
  out[50] = outputs;
  let o = 51;
  for (let i = 0; i < inputs; i++) {
    out.set(new Uint8Array(32).fill((opts.prevTxidSeed ?? 1) + i), o);
    o += 32;
    new DataView(out.buffer).setUint16(o, i, true);
    o += 2;
    out.set(new Uint8Array(32).fill(0x09), o);
    o += 32;
    // 64 zero signature bytes
    o += 64;
  }
  for (let i = 0; i < outputs; i++) {
    let v = BigInt(580_000_000 + i);
    for (let j = 0; j < 8; j++) {
      out[o + j] = Number(v & 0xffn);
      v >>= 8n;
    }
    o += 8;
    out.set(new Uint8Array(20).fill(0x11), o);
    o += 20;
  }
  out.set(opts.cm ?? frLeBytes(1n), o);
  o += 32;
  let sv = opts.shieldValue ?? 420_000_000n;
  for (let j = 0; j < 8; j++) {
    out[o + j] = Number(sv & 0xffn);
    sv >>= 8n;
  }
  o += 8;
  new DataView(out.buffer).setUint32(o, total + (opts.trailerDelta ?? 0), true);
  return out;
}

describe('Phase 9 Wave 2B — wallet proxy: POST /v1/submit application/lecshield1 (LECT1 kind=3)', () => {
  it('locks the shield media type, 4 KiB cap and 225 B minimum to the cloud constants', () => {
    expect(LECSHIELD1_SUBMIT_PROXY_CONTENT_TYPE).toBe('application/lecshield1');
    expect(LECUNSHIELD1_SUBMIT_PROXY_CONTENT_TYPE).toBe('application/lecunshield1');
    expect(MAX_SHIELD_SUBMIT_PROXY_BODY_BYTES).toBe(4096);
    expect(MIN_LECT1_SHIELD_BYTES).toBe(225);
    const min = shieldWire({ outputs: 0 });
    expect(min.length).toBe(225);
  });

  it('forwards a valid kind=3 wire byte-for-byte with Content-Type: application/lecshield1 (no-store, noindex, zero CORS)', async () => {
    const wire = shieldWire();
    expect(wire.length).toBe(253);
    let seenUrl = '';
    let seenInit: RequestInit | undefined;
    let calls = 0;
    const fetchImpl = (async (input: RequestInfo | URL, init?: RequestInit) => {
      calls += 1;
      seenUrl = String(input);
      seenInit = init;
      return jsonUpstream({ ok: true, txid: 'ab'.repeat(32), state: 'accepted', kind: 'shield', duplicate: false }, 202, {
        'x-lec-load': 'ok',
      });
    }) as typeof fetch;
    const res = await handleProxy(
      makeRequest(`${WALLET_ORIGIN}/v1/submit`, { method: 'POST', headers: shieldHeaders(), body: wire }),
      { fetchImpl },
    );
    expect(res.status).toBe(202);
    expect(calls).toBe(1);
    expect(seenUrl).toBe(`${LIVE_INDEXER_BASE}/v1/submit`);
    expect(seenInit?.method).toBe('POST');
    expect(seenInit?.redirect).toBe('manual');
    expect((seenInit?.headers as Record<string, string>)['Content-Type']).toBe('application/lecshield1');
    expect(Array.from(seenInit?.body as Uint8Array)).toEqual(Array.from(wire));
    expect(res.headers.get('cache-control')).toBe('no-store');
    expect(res.headers.get('x-robots-tag')).toBe('noindex, nofollow');
    expect(res.headers.get('access-control-allow-origin')).toBeNull();
    expect(res.headers.get('x-lec-load')).toBe('ok');
    expect(await res.json()).toMatchObject({ ok: true, state: 'accepted' });
    // A charset parameter on the media type is tolerated (same split as the edge worker).
    const res2 = await handleProxy(
      makeRequest(`${WALLET_ORIGIN}/v1/submit`, {
        method: 'POST',
        headers: shieldHeaders({ 'content-type': 'application/lecshield1; charset=binary' }),
        body: wire,
      }),
      { fetchImpl },
    );
    expect(res2.status).toBe(202);
    expect(calls).toBe(2);
  });

  it('never auto-retries: a failed upstream POST returns 502 after exactly one fetch and refuses 3xx', async () => {
    const wire = shieldWire();
    let calls = 0;
    const failing = (async () => {
      calls += 1;
      throw new Error('edge down');
    }) as typeof fetch;
    const res = await handleProxy(
      makeRequest(`${WALLET_ORIGIN}/v1/submit`, { method: 'POST', headers: shieldHeaders(), body: wire }),
      { fetchImpl: failing },
    );
    expect(res.status).toBe(502);
    expect(calls).toBe(1);
    expect(res.headers.get('cache-control')).toBe('no-store');
    const redirectImpl = (async () => new Response(null, { status: 307, headers: { location: 'https://evil.example' } })) as typeof fetch;
    const res3 = await handleProxy(
      makeRequest(`${WALLET_ORIGIN}/v1/submit`, { method: 'POST', headers: shieldHeaders(), body: wire }),
      { fetchImpl: redirectImpl },
    );
    expect(res3.status).toBe(502);
  });

  it('SH-47: enforces same-origin CSRF (403 E-0404), query refusal (400) and unknown media 415 E-0903', async () => {
    let called = false;
    const fetchImpl = (async () => {
      called = true;
      return jsonUpstream({});
    }) as typeof fetch;
    const wire = shieldWire();
    for (const headers of [
      { 'content-type': LECSHIELD1_SUBMIT_PROXY_CONTENT_TYPE },
      shieldHeaders({ origin: 'https://evil.example' }),
      shieldHeaders({ 'sec-fetch-site': 'cross-site' }),
      shieldHeaders({ 'sec-fetch-site': 'cross-site' }),
      { 'content-type': LECSHIELD1_SUBMIT_PROXY_CONTENT_TYPE, 'sec-fetch-site': 'same-origin', origin: 'https://evil.example' },
    ] as Array<Record<string, string>>) {
      const res = await handleProxy(
        makeRequest(`${WALLET_ORIGIN}/v1/submit`, { method: 'POST', headers, body: wire }),
        { fetchImpl },
      );
      expect(res.status).toBe(403);
      expect(((await res.json()) as { error: { lec_code: string } }).error.lec_code).toBe('E-0404');
    }
    const withQuery = await handleProxy(
      makeRequest(`${WALLET_ORIGIN}/v1/submit?x=1`, { method: 'POST', headers: shieldHeaders(), body: wire }),
      { fetchImpl },
    );
    expect(withQuery.status).toBe(400);
    // Unknown / JSON / octet-stream / near-miss media types are 415 — no fallback to lect1.
    for (const ct of ['application/json', 'text/plain', 'application/octet-stream', 'application/lecshield1x', 'application/lecshield', '']) {
      const headers: Record<string, string> = { origin: WALLET_ORIGIN };
      if (ct) headers['content-type'] = ct;
      const res = await handleProxy(
        makeRequest(`${WALLET_ORIGIN}/v1/submit`, { method: 'POST', headers, body: wire }),
        { fetchImpl },
      );
      expect(res.status, ct).toBe(415);
      expect(((await res.json()) as { error: { lec_code: string } }).error.lec_code).toBe('E-0903');
    }
    expect(called).toBe(false);
  });

  it('SH-47: application/lecshield1 ⇔ LECT1 v1 kind=3 ONLY (no mismatch, no fallback)', async () => {
    let called = false;
    const fetchImpl = (async () => {
      called = true;
      return jsonUpstream({});
    }) as typeof fetch;
    // Lects1 bundle bytes claiming lecshield1 → 400.
    const bundle = new Uint8Array(SHIELDED_MAX_BUNDLE_BYTES);
    for (let i = 0; i < 5; i++) bundle[i] = 'LECS1'.charCodeAt(i);
    bundle[5] = 1;
    bundle[6] = 8;
    bundle[7] = 0;
    new DataView(bundle.buffer).setUint32(SHIELDED_MAX_BUNDLE_BYTES - 4, SHIELDED_MAX_BUNDLE_BYTES, true);
    const asShield = await handleProxy(
      makeRequest(`${WALLET_ORIGIN}/v1/submit`, { method: 'POST', headers: shieldHeaders(), body: bundle }),
      { fetchImpl },
    );
    expect(asShield.status).toBe(400);
    expect(((await asShield.json()) as { error: { lec_code: string } }).error.lec_code).toBe('E-1103');

    // kind=3 claiming application/lect1 stays rejected (lect1 carries kind=1 only).
    const wire = shieldWire();
    const asLect1 = await handleProxy(
      makeRequest(`${WALLET_ORIGIN}/v1/submit`, {
        method: 'POST',
        headers: { 'content-type': SUBMIT_PROXY_CONTENT_TYPE, origin: WALLET_ORIGIN },
        body: wire,
      }),
      { fetchImpl },
    );
    expect(asLect1.status).toBe(400);
    expect(((await asLect1.json()) as { error: { lec_code: string } }).error.lec_code).toBe('E-1103');

    // kind=1, kind=2, wrong version, non-zero reserved, bad magic → 400 E-1103.
    for (const bad of [
      shieldWire({ kind: 1 }),
      shieldWire({ kind: 2 }),
      shieldWire({ version: 2 }),
      shieldWire({ reserved: 1 }),
      shieldWire({ magic: 'LECT2' }),
      shieldWire({ inputs: 0, outputs: 0 }),
      shieldWire({ outputs: 17 }),
      shieldWire({ trailerDelta: 1 }),
      shieldWire({ cm: new Uint8Array(32) }),
      shieldWire({ cm: frLeBytes(BN254_Q) }),
      shieldWire({ cm: frLeBytes(BN254_Q + 1n) }),
      shieldWire({ shieldValue: 0n }),
    ]) {
      const res = await handleProxy(
        makeRequest(`${WALLET_ORIGIN}/v1/submit`, { method: 'POST', headers: shieldHeaders(), body: bad }),
        { fetchImpl },
      );
      expect(res.status).toBe(400);
      expect(((await res.json()) as { error: { lec_code: string } }).error.lec_code).toBe('E-1103');
    }
    // Truncated (< 225 B) → 400.
    const truncated = new Uint8Array(200);
    const resTrunc = await handleProxy(
      makeRequest(`${WALLET_ORIGIN}/v1/submit`, { method: 'POST', headers: shieldHeaders(), body: truncated }),
      { fetchImpl },
    );
    expect(resTrunc.status).toBe(400);
    expect(called).toBe(false);
  });

  it('SH-47: stream-enforced 4 KiB cap (413 E-1106) — streamed oversize, declared and forged content-length', async () => {
    let called = false;
    const fetchImpl = (async () => {
      called = true;
      return jsonUpstream({});
    }) as typeof fetch;
    const big = new Uint8Array(MAX_SHIELD_SUBMIT_PROXY_BODY_BYTES + 1);
    big.set(shieldWire());
    const streamed = await handleProxy(
      makeRequest(`${WALLET_ORIGIN}/v1/submit`, { method: 'POST', headers: shieldHeaders(), body: big }),
      { fetchImpl },
    );
    expect(streamed.status).toBe(413);
    expect(((await streamed.json()) as { error: { lec_code: string } }).error.lec_code).toBe('E-1106');

    const declared = await handleProxy(
      makeRequest(`${WALLET_ORIGIN}/v1/submit`, {
        method: 'POST',
        headers: shieldHeaders({ 'content-length': String(MAX_SHIELD_SUBMIT_PROXY_BODY_BYTES + 1) }),
        body: shieldWire(),
      }),
      { fetchImpl },
    );
    expect(declared.status).toBe(413);

    const forged = await handleProxy(
      makeRequest(`${WALLET_ORIGIN}/v1/submit`, {
        method: 'POST',
        headers: shieldHeaders({ 'content-length': '253' }),
        body: big,
      }),
      { fetchImpl },
    );
    expect(forged.status).toBe(413);
    expect(((await forged.json()) as { error: { lec_code: string } }).error.lec_code).toBe('E-1106');

    // Exactly 4,096 B (not > cap) reaches the wire gate → 400 E-1103, NOT 413.
    const exact = new Uint8Array(MAX_SHIELD_SUBMIT_PROXY_BODY_BYTES);
    exact.set(shieldWire());
    const atCap = await handleProxy(
      makeRequest(`${WALLET_ORIGIN}/v1/submit`, { method: 'POST', headers: shieldHeaders(), body: exact }),
      { fetchImpl },
    );
    expect(atCap.status).toBe(400);
    expect(called).toBe(false);
  });

  it('rejects application/lecunshield1 with 501 UNSHIELD_DISABLED before any upstream call (fail-closed Stage 2)', async () => {
    let called = false;
    const fetchImpl = (async () => {
      called = true;
      return jsonUpstream({});
    }) as typeof fetch;
    const res = await handleProxy(
      makeRequest(`${WALLET_ORIGIN}/v1/submit`, {
        method: 'POST',
        headers: { 'content-type': LECUNSHIELD1_SUBMIT_PROXY_CONTENT_TYPE, origin: WALLET_ORIGIN },
        body: shieldWire(),
      }),
      { fetchImpl },
    );
    expect(res.status).toBe(501);
    const json = (await res.json()) as { ok: boolean; error: { lec_code: string; message: string } };
    expect(json.ok).toBe(false);
    expect(json.error.lec_code).toBe('E-1103');
    expect(json.error.message).toContain('UNSHIELD_DISABLED');
    expect(res.headers.get('cache-control')).toBe('no-store');
    expect(res.headers.get('access-control-allow-origin')).toBeNull();
    expect(called).toBe(false);
  });
});
