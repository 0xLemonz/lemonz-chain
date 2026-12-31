/**
 * Phase 10 Wave 2B — IndexerClient token / AMM API helpers: URLs, validation,
 * media types and fail-closed local checks.
 */
import { describe, expect, it } from 'vitest';
import { IndexerClient, TransportController } from '../src';

function makeClient(respond: (url: string, init?: RequestInit) => Response) {
  const calls: Array<{ url: string; init?: RequestInit }> = [];
  const fetchImpl = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = String(input);
    calls.push({ url, init });
    return respond(url, init);
  }) as typeof fetch;
  const transport = new TransportController({ mode: 'live' }, fetchImpl);
  return { client: new IndexerClient(transport), calls };
}
const json = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });
const ID64 = 'ab'.repeat(32);
const ACCT = 'cd'.repeat(20);

describe('Wave 10 — IndexerClient token & AMM API helpers', () => {
  it('listTokens builds the exact query string and rejects bad filters locally', async () => {
    const { client, calls } = makeClient(() => json({ ok: true, total: 0, limit: 10, offset: 0, tokens: [] }));
    await client.listTokens({ limit: 10, offset: 5, creator: ACCT.toUpperCase(), owner: ACCT });
    expect(calls[0]!.url).toBe(`/v1/tokens?limit=10&offset=5&creator=${ACCT}&owner=${ACCT}`);
    expect(calls[0]!.init?.headers).toMatchObject({ Accept: 'application/json' });
    await expect(client.listTokens({ limit: 101 })).rejects.toThrow();
    await expect(client.listTokens({ creator: 'xyz' })).rejects.toThrow();
    await expect(client.listTokens({ offset: -1 })).rejects.toThrow();
  });

  it('getToken validates 64-hex and fetches /v1/tokens/:id', async () => {
    const { client, calls } = makeClient(() => json({ ok: true, asset: {}, pool: null }));
    await client.getToken(ID64);
    expect(calls[0]!.url).toBe(`/v1/tokens/${ID64}`);
    await expect(client.getToken('short')).rejects.toThrow();
  });

  it('getAccountTokenBalances validates 40-hex and fetches /v1/balances/:id', async () => {
    const { client, calls } = makeClient(() => json({ ok: true, account_id: ACCT, balances: [] }));
    await client.getAccountTokenBalances(ACCT);
    expect(calls[0]!.url).toBe(`/v1/balances/${ACCT}`);
    await expect(client.getAccountTokenBalances(ID64)).rejects.toThrow();
  });

  it('listPools + getPool build the exact URLs and validate args', async () => {
    const { client, calls } = makeClient((url) =>
      url.startsWith('/v1/pools?') ? json({ ok: true, total: 0, limit: 20, offset: 0, pools: [] }) : json({ ok: true, pool: {} }),
    );
    await client.listPools({ limit: 20, offset: 0 });
    await client.getPool(ID64.toUpperCase());
    expect(calls[0]!.url).toBe('/v1/pools?limit=20&offset=0');
    expect(calls[1]!.url).toBe(`/v1/pools/${ID64}`);
    await expect(client.getPool('bad')).rejects.toThrow();
  });

  it('quoteSwap validates pair_id/direction/amount and builds the exact URL', async () => {
    const { client, calls } = makeClient(() =>
      json({ ok: true, pair_id: ID64, direction: 0, asset_in: '00'.repeat(32), asset_out: ID64, amount_in: '100', amount_out: '90', fee_bps: 30, reserve_in: '1000', reserve_out: '1000', spot_price: '1', price_impact_bps: 30 }),
    );
    await client.quoteSwap(ID64, 1, 100n);
    expect(calls[0]!.url).toBe(`/v1/pools/quote?pair_id=${ID64}&direction=1&amount_in=100`);
    await expect(client.quoteSwap('bad', 0, 1n)).rejects.toThrow();
    await expect(client.quoteSwap(ID64, 2 as 0 | 1, 1n)).rejects.toThrow();
    await expect(client.quoteSwap(ID64, 0, 'abc')).rejects.toThrow();
    await expect(client.quoteSwap(ID64, 0, '0')).rejects.toThrow();
  });

  it('uploadTokenIcon posts raw bytes with image/png|image/webp and rejects SVG/oversize', async () => {
    const { client, calls } = makeClient(() => json({ ok: true, icon: { sha256: ID64, mime: 'image/png' } }));
    const bytes = new Uint8Array([0x89, 0x50, 0x4e, 0x47, 1, 2, 3]);
    await client.uploadTokenIcon(bytes, 'image/png');
    expect(calls[0]!.url).toBe('/v1/tokens/icon');
    expect(calls[0]!.init?.method).toBe('POST');
    expect((calls[0]!.init?.headers as Record<string, string>)['Content-Type']).toBe('image/png');
    await expect(client.uploadTokenIcon(bytes, 'image/svg+xml' as unknown as 'image/png')).rejects.toThrow();
    await expect(client.uploadTokenIcon(new Uint8Array(32769), 'image/png')).rejects.toThrow();
    await expect(client.uploadTokenIcon(new Uint8Array(0), 'image/png')).rejects.toThrow();
  });

  it('submitLectK1 posts application/lectk1 and checks magic + 40 KiB cap', async () => {
    const { client, calls } = makeClient(() => json({ ok: true, txid: ID64, state: 'accepted' }, 202));
    const tx = new Uint8Array(120);
    tx.set([0x4c, 0x45, 0x43, 0x54, 0x4b, 0x31], 0);
    await client.submitLectK1(tx);
    expect(calls[0]!.url).toBe('/v1/submit');
    expect((calls[0]!.init?.headers as Record<string, string>)['Content-Type']).toBe('application/lectk1');
    const bad = tx.slice();
    bad[0] = 0x58;
    await expect(client.submitLectK1(bad)).rejects.toThrow();
    await expect(client.submitLectK1(new Uint8Array(40 * 1024 + 1))).rejects.toThrow();
  });

  it('submitLecAmm1 posts application/lecamm1 and checks magic + 4 KiB cap', async () => {
    const { client, calls } = makeClient(() => json({ ok: true, txid: ID64, state: 'accepted' }, 202));
    const tx = new Uint8Array(120);
    tx.set([0x4c, 0x45, 0x43, 0x41, 0x4d, 0x4d, 0x31], 0);
    await client.submitLecAmm1(tx);
    expect((calls[0]!.init?.headers as Record<string, string>)['Content-Type']).toBe('application/lecamm1');
    const big = new Uint8Array(4097);
    big.set([0x4c, 0x45, 0x43, 0x41, 0x4d, 0x4d, 0x31], 0);
    await expect(client.submitLecAmm1(big)).rejects.toThrow();
    const bad = tx.slice();
    bad[1] = 0x58;
    await expect(client.submitLecAmm1(bad)).rejects.toThrow();
  });

  it('surfaces indexer error bodies as IndexerError with the real lec_code', async () => {
    const { client } = makeClient(() => json({ ok: false, error: { lec_code: 'E-1104', message: 'DUPLICATE_NONCE' } }, 409));
    await expect(client.submitLectK1(Uint8Array.from([0x4c, 0x45, 0x43, 0x54, 0x4b, 0x31, 1, 2, 0]))).rejects.toMatchObject({
      code: 'E-1104',
      status: 409,
    });
  });
});
