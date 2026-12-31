import { describe, expect, it } from 'vitest';
import { IndexerClient } from '../src/api';
import type { TransportController } from '../src/trust';

function frToLe32(v: bigint): Uint8Array {
  const out = new Uint8Array(32);
  let x = v;
  for (let i = 0; i < 32; i++) {
    out[i] = Number(x & 0xffn);
    x >>= 8n;
  }
  return out;
}

/** Encode a structurally valid LECS1 wire bundle (K=2 → 404 B) for client tests. */
function lecs1(kind: 2 | 8 = 2, fee = 10n): Uint8Array {
  const total = 148 + 128 * kind;
  const out = new Uint8Array(total);
  const magic = 'LECS1';
  for (let i = 0; i < 5; i++) out[i] = magic.charCodeAt(i);
  out[5] = 1;
  out[6] = kind;
  out[7] = 0;
  let f = fee;
  for (let i = 0; i < 8; i++) {
    out[8 + i] = Number(f & 0xffn);
    f >>= 8n;
  }
  out.fill(0x42, 16, 16 + 128);
  let c = 16 + 128;
  for (let a = 0; a < kind; a++) {
    out.set(frToLe32(BigInt(10 + a)), c); // anchor
    out.set(frToLe32(a === 0 ? 77n : 0n), c + 32); // nf (action 1 dummy)
    out.set(frToLe32(BigInt(20 + a)), c + 64); // cm_out
    out.set(frToLe32(a === 0 ? 10n : 0n), c + 96); // value_balance
    c += 128;
  }
  out[total - 4] = total & 0xff;
  out[total - 3] = (total >>> 8) & 0xff;
  out[total - 2] = (total >>> 16) & 0xff;
  out[total - 1] = (total >>> 24) & 0xff;
  return out;
}

interface Call {
  path: string;
  init?: RequestInit;
}

function clientWith(responder: (path: string, init?: RequestInit) => Response) {
  const calls: Call[] = [];
  const transport = {
    fetch: async (path: string, init?: RequestInit) => {
      calls.push({ path, init });
      return responder(path, init);
    },
  } as unknown as TransportController;
  return { client: new IndexerClient(transport), calls };
}

const json = (body: unknown, status = 200) =>
  new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json', 'x-lec-load': 'ok' } });

describe('Phase 8B Wave 5 — IndexerClient shielded endpoints', () => {
  it('GET /v1/shielded/status and /v1/shielded/params go through getJson with Accept: application/json', async () => {
    const { client, calls } = clientWith((path) =>
      path === '/v1/shielded/status'
        ? json({ ok: true, shielded_note_tree_size: 7, shielded_note_root: 'ab'.repeat(32), shielded_tx_count: 3 })
        : json({ ok: true, shielded_circuit_version: 1, shielded_domain_id: 5_505_025, vk2_shielded_sha256: '7f'.repeat(32) }),
    );
    const st = await client.shieldedStatus();
    expect(st.shielded_note_tree_size).toBe(7);
    expect(st.shielded_tx_count).toBe(3);
    const p = await client.shieldedParams();
    expect(p.shielded_domain_id).toBe(5_505_025);
    expect(calls.map((c) => c.path)).toEqual(['/v1/shielded/status', '/v1/shielded/params']);
    for (const c of calls) {
      expect((c.init?.headers as Record<string, string>)['Accept']).toBe('application/json');
      expect(c.init?.method).toBeUndefined();
    }
    expect(client.lastTelemetry?.path).toBe('/v1/shielded/params');
    expect(client.lastTelemetry?.load).toBe('ok');
  });

  it('submitShieldedBundle POSTs raw bytes to /v1/submit with Content-Type: application/lecs1 and returns the accepted txid', async () => {
    const bundle = lecs1(2);
    expect(bundle.length).toBe(404);
    const { client, calls } = clientWith(() =>
      json({ ok: true, txid: 'ef'.repeat(32), state: 'accepted', bundleKind: 2, actionWeight: 2, verified: true }, 202),
    );
    const res = await client.submitShieldedBundle(bundle);
    expect(res.txid).toBe('ef'.repeat(32));
    expect(res.verified).toBe(true);
    expect(calls).toHaveLength(1);
    expect(calls[0]!.path).toBe('/v1/submit');
    expect(calls[0]!.init?.method).toBe('POST');
    const headers = calls[0]!.init?.headers as Record<string, string>;
    expect(headers['Content-Type']).toBe('application/lecs1');
    expect(headers['Accept']).toBe('application/json');
    expect(Array.from(calls[0]!.init?.body as Uint8Array)).toEqual(Array.from(bundle));
    expect(client.lastTelemetry?.status).toBe(202);
    expect(client.lastTelemetry?.path).toBe('/v1/submit');
  });

  it('accepts a K=8 (1,172 B) bundle and rejects malformed / oversize bytes BEFORE any network call', async () => {
    let called = 0;
    const { client } = clientWith(() => {
      called += 1;
      return json({ ok: true, txid: 'ab'.repeat(32), state: 'accepted', bundleKind: 8, actionWeight: 8, verified: true }, 202);
    });
    const ok8 = lecs1(8);
    expect(ok8.length).toBe(1172);
    await client.submitShieldedBundle(ok8);
    expect(called).toBe(1);

    const badMagic = lecs1(2);
    badMagic[0] = 0x58;
    await expect(client.submitShieldedBundle(badMagic)).rejects.toMatchObject({ code: 'E-0106' });
    await expect(client.submitShieldedBundle(new Uint8Array(403))).rejects.toMatchObject({ code: 'E-0106' });
    await expect(client.submitShieldedBundle(new Uint8Array(1173))).rejects.toMatchObject({ code: 'E-0106' });
    const badKind = lecs1(2);
    badKind[6] = 3;
    await expect(client.submitShieldedBundle(badKind)).rejects.toMatchObject({ code: 'E-0106' });
    const badFlags = lecs1(2);
    badFlags[7] = 1;
    await expect(client.submitShieldedBundle(badFlags)).rejects.toMatchObject({ code: 'E-0106' });
    const wrongLen = new Uint8Array(405);
    wrongLen.set(lecs1(2));
    await expect(client.submitShieldedBundle(wrongLen)).rejects.toMatchObject({ code: 'E-0106' });
    expect(called).toBe(1);
  });

  it('maps an edge 400/415/409/422 rejection to a real IndexerError with the server lec_code and status', async () => {
    for (const [status, code, message] of [
      [415, 'E-1103', 'UNSUPPORTED_MEDIA_TYPE'],
      [400, 'E-1103', 'PROOF_INVALID'],
      [409, 'E-1104', 'NULLIFIER_SPENT'],
      [422, 'E-1105', 'BAD_ANCHOR'],
    ] as Array<[number, string, string]>) {
      const { client } = clientWith(() => json({ ok: false, error: { lec_code: code, message } }, status));
      await expect(client.submitShieldedBundle(lecs1(2))).rejects.toMatchObject({ code, status });
    }
  });
});
