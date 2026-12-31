import { describe, expect, it } from 'vitest';
import {
  IndexerClient,
  IndexerError,
  TransportController,
  assertSafeApiPath,
  isAbortError,
} from '../src/index';

const TU = 'tu1q9x067a4lfsn8r3txc0pd5f0v02';

function liveClient(fetchImpl: typeof fetch) {
  const transport = new TransportController({ mode: 'live' }, fetchImpl);
  return { transport, client: new IndexerClient(transport) };
}

const claimPayload = {
  ok: true,
  address: TU,
  amount_lem: 1_000_000_000,
  balance_lem: 1_000_000_000,
  claim_id: 1,
  cooldown_s: 600,
  next_claim_at: 1_800_000_600,
  claimed_at: 1_800_000_000,
  day_utc: '2027-01-15',
  claims_today: 1,
  max_claims_per_day: 50,
  testnet_only: true,
};

describe('IndexerClient faucet endpoints (testnet-only, same-origin transport)', () => {
  it('faucetClaim POSTs strict JSON {"address"} to /v1/faucet and returns the server claim', async () => {
    let seenPath = '';
    let seenInit: RequestInit | undefined;
    const fetchImpl = (async (input: RequestInfo | URL, init?: RequestInit) => {
      seenPath = String(input);
      seenInit = init;
      return new Response(JSON.stringify(claimPayload), {
        status: 200,
        headers: { 'content-type': 'application/json', 'cache-control': 'no-store', 'x-lec-load': 'ok' },
      });
    }) as typeof fetch;
    const { client } = liveClient(fetchImpl);
    const res = await client.faucetClaim(TU);
    expect(seenPath).toBe('/v1/faucet');
    expect(seenInit?.method).toBe('POST');
    expect((seenInit?.headers as Record<string, string>)['Content-Type']).toBe('application/json');
    expect(JSON.parse(String(seenInit?.body))).toEqual({ address: TU });
    expect(res).toMatchObject({ ok: true, amount_lem: 1_000_000_000, balance_lem: 1_000_000_000, testnet_only: true });
    expect(client.lastTelemetry?.load).toBe('ok');
    expect(client.lastTelemetry?.status).toBe(200);
  });

  it('maps 429 cooldown (retry-after) to IndexerError E-1101 with retryAfterSec; 503 to E-1102; 404 FAUCET_DISABLED to E-0404', async () => {
    const makeFetch = (status: number, body: unknown, headers: Record<string, string> = {}) =>
      (async () =>
        new Response(JSON.stringify(body), {
          status,
          headers: { 'content-type': 'application/json', ...headers },
        })) as typeof fetch;

    const cooldown = liveClient(
      makeFetch(429, { ok: false, error: { lec_code: 'E-1101', message: 'FAUCET_COOLDOWN: retry in 599s' } }, { 'retry-after': '599', 'x-lec-load': 'ok' }),
    ).client;
    await expect(cooldown.faucetClaim(TU)).rejects.toMatchObject({ code: 'E-1101', status: 429, retryAfterSec: 599 });

    const busy = liveClient(makeFetch(503, { ok: false, error: { lec_code: 'E-1102', message: 'QUOTA_SHED' } }, { 'retry-after': '120', 'x-lec-load': 'limit' })).client;
    await expect(busy.faucetClaim(TU)).rejects.toMatchObject({ code: 'E-1102', status: 503, retryAfterSec: 120 });

    const disabled = liveClient(makeFetch(404, { ok: false, error: { lec_code: 'E-0404', message: 'FAUCET_DISABLED' } })).client;
    await expect(disabled.faucetClaim(TU)).rejects.toMatchObject({ code: 'E-0404', status: 404 });
  });

  it('faucetBalance GETs /v1/faucet/balance?address=… and returns the server-persisted balance', async () => {
    let seen = '';
    const fetchImpl = (async (input: RequestInfo | URL) => {
      seen = String(input);
      return new Response(
        JSON.stringify({
          ok: true,
          address: TU,
          balance_lem: 2_000_000_000,
          claim_count: 2,
          last_claim_at: 1_799_990_000,
          next_claim_at: 1_799_990_600,
          cooldown_remaining_s: 0,
          cooldown_s: 600,
          day_utc: '2027-01-15',
          claims_today: 2,
          max_claims_per_day: 50,
          testnet_only: true,
        }),
        { status: 200, headers: { 'content-type': 'application/json' } },
      );
    }) as typeof fetch;
    const { client } = liveClient(fetchImpl);
    const bal = await client.faucetBalance(TU);
    expect(seen).toBe(`/v1/faucet/balance?address=${TU}`);
    expect(bal).toMatchObject({ ok: true, balance_lem: 2_000_000_000, claim_count: 2, testnet_only: true });
  });

  it('faucet methods refuse anything that is not a plain public address (no spaces / uppercase / URL chars)', async () => {
    const { client } = liveClient((async () => new Response('{}')) as typeof fetch);
    await expect(client.faucetClaim('short')).rejects.toMatchObject({ code: 'E-0101' });
    await expect(client.faucetClaim('tu1abc?viewkey=secret')).rejects.toMatchObject({ code: 'E-0101' });
    await expect(client.faucetBalance('TU1Q9X067A4LFSN8R3TXC0PD5F0V02')).rejects.toMatchObject({ code: 'E-0101' });
    await expect(client.faucetClaim('tu1q9x067 a4lfsn8r3tx')).rejects.toBeInstanceOf(IndexerError);
  });

  it('assertSafeApiPath rejects secret query PARAMETER NAMES but allows a public address value that happens to contain "fvk"', () => {
    // A real zu… address is 2,710 chars of base32 which can randomly include the triplet "fvk".
    const zuWithFvk = 'zu1q9xqz2cqd3jazrld6v07g4hn88g' + 'abc' + 'fvk' + 'q'.repeat(2660);
    expect(() => assertSafeApiPath(`/v1/faucet/balance?address=${zuWithFvk}`)).not.toThrow();
    // Secret names are still rejected (query name and pathname).
    expect(() => assertSafeApiPath('/v1/faucet/balance?viewkey=abc')).toThrowError(/E-0404/);
    expect(() => assertSafeApiPath('/v1/tip?fvk=abc')).toThrowError(/E-0404/);
    expect(() => assertSafeApiPath('/v1/viewkey=1')).toThrowError(/E-0404/);
    expect(() => assertSafeApiPath('/v1/tip?address=zu1&seed=abandon')).toThrowError(/E-0404/);
  });

  it('an aborted live faucet fetch surfaces as AbortError (so the UI can ignore it instead of flashing E-0404)', async () => {
    const { client } = liveClient((async () => {
      throw new DOMException('aborted', 'AbortError');
    }) as typeof fetch);
    let caught: unknown;
    try {
      await client.faucetClaim(TU);
    } catch (e) {
      caught = e;
    }
    expect(isAbortError(caught)).toBe(true);
  });
});
