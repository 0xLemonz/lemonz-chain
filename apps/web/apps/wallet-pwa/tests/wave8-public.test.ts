import { describe, expect, it } from 'vitest';
import {
  LIVE_INDEXER_BASE,
  MAX_SUBMIT_PROXY_BODY_BYTES,
  MIN_LECT1_TRANSFER_BYTES,
  SUBMIT_PROXY_CONTENT_TYPE,
  handleProxy,
  isAllowedGetPath,
  validatePublicAccountQuery,
} from '../functions/v1/[[path]]';

const WALLET_ORIGIN = 'https://lemonz-wallet-3kz.pages.dev';
const TU = 'tut1q9x067a4lfsn8r3txc0pd5f0v02aaaaaaaaaaaaaaaaaaaaaaaa';
// A structurally plausible 46-char tut1… address for proxy query tests (checksum is validated upstream).
const TUT46 = 'tut1' + 'q'.repeat(42);
const ACCT = 'ab'.repeat(20);

const makeRequest = (url: string, init?: RequestInit) => new Request(url, init);
const jsonUpstream = (payload: unknown, status = 200, headers: Record<string, string> = {}) =>
  new Response(JSON.stringify(payload), { status, headers: { 'content-type': 'application/json', ...headers } });

const submitHeaders = (extra: Record<string, string> = {}) => ({
  'content-type': SUBMIT_PROXY_CONTENT_TYPE,
  origin: WALLET_ORIGIN,
  ...extra,
});

/** Minimal LECT1 v1 transfer wire (magic + version 1 + kind 1 + reserved 0) — passes the proxy gate. */
function fakeLect1Transfer(length = MIN_LECT1_TRANSFER_BYTES): Uint8Array {
  const b = new Uint8Array(length);
  b.set([0x4c, 0x45, 0x43, 0x54, 0x31], 0); // "LECT1"
  b[5] = 1; // version
  b[6] = 1; // kind = transfer
  b[7] = 0; // reserved
  return b;
}

describe('Wave 2B — wallet proxy: GET /v1/public/account (allowlisted query + no-store)', () => {
  it('allowlists GET /v1/public/account and forwards ?address= / ?account_id= to the live edge', async () => {
    expect(isAllowedGetPath('/v1/public/account')).toBe(true);
    for (const [path, expectedQuery] of [
      [`/v1/public/account?address=${TUT46}`, `?address=${TUT46}`],
      [`/v1/public/account?account_id=${ACCT}`, `?account_id=${ACCT}`],
    ] as const) {
      let seenUrl = '';
      let seenInit: RequestInit | undefined;
      const fetchImpl = (async (input: RequestInfo | URL, init?: RequestInit) => {
        seenUrl = String(input);
        seenInit = init;
        return jsonUpstream({
          ok: true,
          account_id: ACCT,
          confirmed_lem: 1_000_000_000,
          pending_in_lem: 0,
          pending_out_lem: 0,
          finalized_height: 3,
          height: 4,
          utxo_count: 1,
          utxos: [],
          incoming_pending: [],
        });
      }) as typeof fetch;
      const res = await handleProxy(makeRequest(`${WALLET_ORIGIN}${path}`), { fetchImpl });
      expect(res.status).toBe(200);
      expect(seenUrl).toBe(`${LIVE_INDEXER_BASE}/v1/public/account${expectedQuery}`);
      expect(seenInit?.method).toBe('GET');
      expect(seenInit?.redirect).toBe('manual');
      expect(res.headers.get('cache-control')).toBe('no-store');
      const body = (await res.json()) as { ok: boolean; confirmed_lem: number };
      expect(body.ok).toBe(true);
      expect(body.confirmed_lem).toBe(1_000_000_000);
    }
  });

  it('rejects missing, unknown, duplicate or malformed query params with 400 before any upstream call', async () => {
    let called = false;
    const fetchImpl = (async () => {
      called = true;
      return jsonUpstream({ ok: true });
    }) as typeof fetch;
    const bad = [
      '/v1/public/account',
      '/v1/public/account?address=',
      '/v1/public/account?address=tu1' + 'q'.repeat(42), // mainnet tu1 not testnet tut1
      '/v1/public/account?address=' + TUT46.toUpperCase(),
      `/v1/public/account?account_id=${ACCT}&address=${TUT46}`,
      `/v1/public/account?account_id=zzzz`,
      `/v1/public/account?address=${TUT46}&foo=bar`,
      `/v1/public/account?address=${TUT46}&address=${TUT46}`,
    ];
    for (const path of bad) {
      const res = await handleProxy(makeRequest(`${WALLET_ORIGIN}${path}`), { fetchImpl });
      expect(res.status, path).toBe(400);
    }
    // Secret-looking names are rejected even earlier by the shared path guard.
    const secret = await handleProxy(makeRequest(`${WALLET_ORIGIN}/v1/public/account?seed=abc`), { fetchImpl });
    expect(secret.status).toBe(400);
    expect(called).toBe(false);

    // Direct unit check of the query validator.
    expect(validatePublicAccountQuery(new URL(`${WALLET_ORIGIN}/v1/public/account?address=${TUT46}`))).toBeNull();
    expect(validatePublicAccountQuery(new URL(`${WALLET_ORIGIN}/v1/public/account?account_id=${ACCT}`))).toBeNull();
    expect(validatePublicAccountQuery(new URL(`${WALLET_ORIGIN}/v1/public/account`))?.status).toBe(400);
  });
});

describe('Wave 2B — wallet proxy: POST /v1/submit (LECT1 binary, CSRF, 8 KiB actual cap, no-store)', () => {
  it('forwards a valid same-origin LECT1 transfer byte-for-byte to the live edge', async () => {
    const wire = fakeLect1Transfer();
    let seenUrl = '';
    let seenInit: RequestInit | undefined;
    const fetchImpl = (async (input: RequestInfo | URL, init?: RequestInit) => {
      seenUrl = String(input);
      seenInit = init;
      return jsonUpstream({ ok: true, txid: 'aa'.repeat(32), state: 'accepted', kind: 'public' }, 202, { 'x-lec-load': 'ok' });
    }) as typeof fetch;
    const res = await handleProxy(
      makeRequest(`${WALLET_ORIGIN}/v1/submit`, { method: 'POST', headers: submitHeaders(), body: wire }),
      { fetchImpl },
    );
    expect(res.status).toBe(202);
    expect(seenUrl).toBe(`${LIVE_INDEXER_BASE}/v1/submit`);
    expect(seenInit?.method).toBe('POST');
    expect(seenInit?.redirect).toBe('manual');
    expect((seenInit?.headers as Record<string, string>)['Content-Type']).toBe(SUBMIT_PROXY_CONTENT_TYPE);
    const sent = seenInit?.body as Uint8Array;
    expect(sent).toBeInstanceOf(Uint8Array);
    expect(sent.length).toBe(wire.length);
    expect(Array.from(sent)).toEqual(Array.from(wire));
    expect(res.headers.get('cache-control')).toBe('no-store');
    expect(res.headers.get('x-lec-load')).toBe('ok');
    const body = (await res.json()) as { ok: boolean; state: string; txid: string };
    expect(body.ok).toBe(true);
    expect(body.state).toBe('accepted');
    expect(body.txid).toBe('aa'.repeat(32));
  });

  it('blocks cross-origin / unmarked / conflicting-marker CSRF POSTs with 403 before any upstream call', async () => {
    let called = false;
    const fetchImpl = (async () => {
      called = true;
      return jsonUpstream({ ok: true });
    }) as typeof fetch;
    const wire = fakeLect1Transfer();
    const cross = await handleProxy(
      makeRequest(`${WALLET_ORIGIN}/v1/submit`, { method: 'POST', headers: submitHeaders({ origin: 'https://evil.example' }), body: wire }),
      { fetchImpl },
    );
    expect(cross.status).toBe(403);
    expect(((await cross.json()) as { error: { lec_code: string } }).error.lec_code).toBe('E-0404');

    const unmarked = await handleProxy(
      makeRequest(`${WALLET_ORIGIN}/v1/submit`, {
        method: 'POST',
        headers: { 'content-type': SUBMIT_PROXY_CONTENT_TYPE },
        body: wire,
      }),
      { fetchImpl },
    );
    expect(unmarked.status).toBe(403);

    // Conflicting markers: evil Origin + same-origin Sec-Fetch-Site must still fail closed.
    const conflicting = await handleProxy(
      makeRequest(`${WALLET_ORIGIN}/v1/submit`, {
        method: 'POST',
        headers: submitHeaders({ origin: 'https://evil.example', 'sec-fetch-site': 'same-origin' }),
        body: wire,
      }),
      { fetchImpl },
    );
    expect(conflicting.status).toBe(403);

    const crossSite = await handleProxy(
      makeRequest(`${WALLET_ORIGIN}/v1/submit`, {
        method: 'POST',
        headers: { 'content-type': SUBMIT_PROXY_CONTENT_TYPE, 'sec-fetch-site': 'cross-site' },
        body: wire,
      }),
      { fetchImpl },
    );
    expect(crossSite.status).toBe(403);
    expect(called).toBe(false);

    // Sec-Fetch-Site: same-origin alone is accepted as CSRF proof.
    const sameSite = await handleProxy(
      makeRequest(`${WALLET_ORIGIN}/v1/submit`, {
        method: 'POST',
        headers: { 'content-type': SUBMIT_PROXY_CONTENT_TYPE, 'sec-fetch-site': 'same-origin' },
        body: wire,
      }),
      { fetchImpl: (async () => jsonUpstream({ ok: true, txid: 'bb'.repeat(32), state: 'accepted', kind: 'public' }, 202)) as typeof fetch },
    );
    expect(sameSite.status).toBe(202);
  });

  it('requires application/lect1 content-type (JSON ⇒ 415), rejects query strings and bad magic/mint kind', async () => {
    let called = false;
    const fetchImpl = (async () => {
      called = true;
      return jsonUpstream({});
    }) as typeof fetch;
    const wire = fakeLect1Transfer();

    const jsonCt = await handleProxy(
      makeRequest(`${WALLET_ORIGIN}/v1/submit`, {
        method: 'POST',
        headers: submitHeaders({ 'content-type': 'application/json' }),
        body: JSON.stringify({ tx: 'nope' }),
      }),
      { fetchImpl },
    );
    expect(jsonCt.status).toBe(415);

    const withQuery = await handleProxy(
      makeRequest(`${WALLET_ORIGIN}/v1/submit?x=1`, { method: 'POST', headers: submitHeaders(), body: wire }),
      { fetchImpl },
    );
    expect(withQuery.status).toBe(400);

    const wrongMagic = fakeLect1Transfer();
    wrongMagic.set([0x00, 0x00, 0x00, 0x00, 0x00], 0);
    const badMagic = await handleProxy(
      makeRequest(`${WALLET_ORIGIN}/v1/submit`, { method: 'POST', headers: submitHeaders(), body: wrongMagic }),
      { fetchImpl },
    );
    expect(badMagic.status).toBe(400);
    expect(((await badMagic.json()) as { error: { lec_code: string } }).error.lec_code).toBe('E-1103');

    const mint = fakeLect1Transfer();
    mint[6] = 2; // kind = mint is not accepted through the wallet proxy
    const mintRes = await handleProxy(
      makeRequest(`${WALLET_ORIGIN}/v1/submit`, { method: 'POST', headers: submitHeaders(), body: mint }),
      { fetchImpl },
    );
    expect(mintRes.status).toBe(400);

    const short = fakeLect1Transfer(MIN_LECT1_TRANSFER_BYTES - 1);
    const truncated = await handleProxy(
      makeRequest(`${WALLET_ORIGIN}/v1/submit`, { method: 'POST', headers: submitHeaders(), body: short }),
      { fetchImpl },
    );
    expect(truncated.status).toBe(400);
    expect(called).toBe(false);
  });

  it('enforces the ACTUAL streamed 8,192 B cap (no content-length trust) ⇒ 413 E-1106', async () => {
    expect(MAX_SUBMIT_PROXY_BODY_BYTES).toBe(8192);
    let called = false;
    const fetchImpl = (async () => {
      called = true;
      return jsonUpstream({});
    }) as typeof fetch;

    const big = fakeLect1Transfer(8193);
    const streamed = await handleProxy(
      makeRequest(`${WALLET_ORIGIN}/v1/submit`, { method: 'POST', headers: submitHeaders(), body: big }),
      { fetchImpl },
    );
    expect(streamed.status).toBe(413);
    expect(((await streamed.json()) as { error: { lec_code: string } }).error.lec_code).toBe('E-1106');

    // Forged small content-length cannot bypass the actual cap.
    const forged = await handleProxy(
      makeRequest(`${WALLET_ORIGIN}/v1/submit`, {
        method: 'POST',
        headers: submitHeaders({ 'content-length': '300' }),
        body: big,
      }),
      { fetchImpl },
    );
    expect(forged.status).toBe(413);

    // Declared content-length over the cap is rejected before reading.
    const declared = await handleProxy(
      makeRequest(`${WALLET_ORIGIN}/v1/submit`, {
        method: 'POST',
        headers: submitHeaders({ 'content-length': '9000' }),
        body: fakeLect1Transfer(),
      }),
      { fetchImpl },
    );
    expect(declared.status).toBe(413);
    expect(called).toBe(false);

    // Exactly 8,192 B is allowed through the cap.
    let ok = false;
    const exact = await handleProxy(
      makeRequest(`${WALLET_ORIGIN}/v1/submit`, { method: 'POST', headers: submitHeaders(), body: fakeLect1Transfer(8192) }),
      {
        fetchImpl: (async () => {
          ok = true;
          return jsonUpstream({ ok: true, txid: 'cc'.repeat(32), state: 'accepted', kind: 'public' }, 202);
        }) as typeof fetch,
      },
    );
    expect(exact.status).toBe(202);
    expect(ok).toBe(true);
  });

  it('keeps non-allowlisted paths/methods closed: POST /v1/tip ⇒ 405, unknown GET ⇒ 404, PUT ⇒ 405, /v1/tx/ ⇒ 403', async () => {
    let called = false;
    const fetchImpl = (async () => {
      called = true;
      return jsonUpstream({});
    }) as typeof fetch;
    const postTip = await handleProxy(
      makeRequest(`${WALLET_ORIGIN}/v1/tip`, { method: 'POST', headers: submitHeaders(), body: fakeLect1Transfer() }),
      { fetchImpl },
    );
    expect(postTip.status).toBe(405);
    expect(postTip.headers.get('allow')).toBe('GET');

    const put = await handleProxy(makeRequest(`${WALLET_ORIGIN}/v1/submit`, { method: 'PUT' }), { fetchImpl });
    expect(put.status).toBe(405);
    expect(put.headers.get('allow')).toBe('POST');

    const unknown = await handleProxy(makeRequest(`${WALLET_ORIGIN}/v1/unknown-route`), { fetchImpl });
    expect(unknown.status).toBe(404);

    const tx = await handleProxy(makeRequest(`${WALLET_ORIGIN}/v1/tx/${'aa'.repeat(32)}`), { fetchImpl });
    expect(tx.status).toBe(403);
    expect(called).toBe(false);
  });

  it('maps upstream 3xx on /v1/submit to a truthful 502 and network failure to 502', async () => {
    const wire = fakeLect1Transfer();
    const redirect = await handleProxy(
      makeRequest(`${WALLET_ORIGIN}/v1/submit`, { method: 'POST', headers: submitHeaders(), body: wire }),
      { fetchImpl: (async () => new Response(null, { status: 307, headers: { location: 'https://evil.example' } })) as typeof fetch },
    );
    expect(redirect.status).toBe(502);

    const failing = await handleProxy(
      makeRequest(`${WALLET_ORIGIN}/v1/submit`, { method: 'POST', headers: submitHeaders(), body: wire }),
      { fetchImpl: (async () => { throw new Error('edge down'); }) as typeof fetch },
    );
    expect(failing.status).toBe(502);
  });
});

// Keep TU referenced for documentation of the legacy fixture.
void TU;

describe('Wave 2B — end-to-end: IndexerClient → wallet proxy → live edge (LECT1 sign + submit)', () => {
  it('signs a real transfer locally, submits through POST /v1/submit, and the edge verifier accepts it', async () => {
    const core = await import('@lec/core');
    const cloud = await import('../../../../cloud/src/lect1');
    const keypair = await core.derivePublicEd25519KeypairFromSeed('wave 2b end to end phrase');
    const recipientKp = await core.derivePublicEd25519KeypairFromSeed('wave 2b recipient phrase');
    const address = core.encodePublicAddress(keypair.accountId, 0x54);
    expect(address).toHaveLength(46);

    // 1) GET /v1/public/account through the proxy (IndexerClient → same-origin proxy → edge mock)
    const accountBody = {
      ok: true,
      account_id: keypair.accountIdHex,
      address,
      confirmed_lem: 1_500_000_000,
      pending_in_lem: 0,
      pending_out_lem: 0,
      finalized_height: 4,
      height: 5,
      utxo_count: 1,
      utxos: [
        { txid: '12'.repeat(32), vout: 0, value_lem: 1_500_000_000, height: 5, finalized: false, spendable: true, reserved_by: null },
      ],
      incoming_pending: [],
    };
    let submitSeen: { url: string; contentType: string | null; bytes: Uint8Array | null } | null = null;
    const edgeFetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      if (url.endsWith('/v1/public/account?address=' + encodeURIComponent(address))) {
        return jsonUpstream(accountBody);
      }
      if (url.endsWith('/v1/submit')) {
        const bytes = init?.body instanceof Uint8Array ? init.body : new Uint8Array(init?.body as ArrayBuffer);
        submitSeen = {
          url,
          contentType: (init?.headers as Record<string, string>)?.['Content-Type'] ?? null,
          bytes,
        };
        // The real edge logic: parse + verify Ed25519 signature before accepting.
        const tx = cloud.parseLect1Tx(bytes);
        const sig = await cloud.verifyLect1Signatures(tx);
        if (!sig.ok) return jsonUpstream({ ok: false, error: { lec_code: 'E-1103', message: sig.reason } }, 400);
        return jsonUpstream({ ok: true, txid: cloud.lect1TxidHex(tx), state: 'accepted', kind: 'public' }, 202);
      }
      return jsonUpstream({ ok: false, error: { lec_code: 'E-0404', message: 'unexpected ' + url } }, 404);
    }) as typeof fetch;

    const rawFetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = new URL(String(input), WALLET_ORIGIN);
      // Browsers attach same-origin proof headers automatically on same-origin fetch.
      const headers = new Headers(init?.headers as HeadersInit | undefined);
      if ((init?.method ?? 'GET').toUpperCase() !== 'GET') {
        headers.set('origin', WALLET_ORIGIN);
        headers.set('sec-fetch-site', 'same-origin');
      }
      return handleProxy(new Request(url, { ...init, headers }), { fetchImpl: edgeFetch });
    }) as typeof fetch;
    const transport = new core.TransportController({ mode: 'live' }, rawFetch, null, null);
    const client = new core.IndexerClient(transport);

    const acct = await client.publicAccount(address);
    expect(acct.ok).toBe(true);
    expect(acct.confirmed_lem).toBe(1_500_000_000);
    const spendable = acct.utxos.filter((u) => u.spendable);
    expect(spendable).toHaveLength(1);

    // 2) Build + sign a transfer locally and submit via POST /v1/submit (binary LECT1).
    const built = await core.buildAndSignTransferTx({
      genesisHash: '99'.repeat(32),
      keypair,
      recipientAccountId: recipientKp.accountId,
      utxos: spendable.map((u) => ({ txid: u.txid, vout: u.vout, valueLem: core.lemViewToBigInt(u.value_lem)! })),
      amountLem: 1_000_000_000n,
    });
    const submitted = await client.submitPublicTx(built.bytes);
    expect(submitted.ok).toBe(true);
    expect(submitted.state).toBe('accepted');
    expect(submitted.txid).toBe(built.txid);
    expect(submitSeen).not.toBeNull();
    expect(submitSeen!.url).toBe(LIVE_INDEXER_BASE + '/v1/submit');
    expect(submitSeen!.contentType).toBe('application/lect1');
    expect(submitSeen!.bytes!.length).toBe(built.bytes.length);
    expect(Array.from(submitSeen!.bytes!)).toEqual(Array.from(built.bytes));
  });
});
