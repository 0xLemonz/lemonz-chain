import { afterEach, describe, expect, it, vi } from 'vitest';
import {
  NeonAdapter,
  StoragePgError,
  StoragePrivilegeError,
  StorageTimeoutError,
  SupabaseAdapter,
  decodePgBytea,
  decodePgHash,
  decodePgInt8,
  encodePgInt8,
  redactSecrets,
  toPgBytea,
} from '../src/storage-adapter';
import { ArchiveConflictError, type ArchiveReceipt } from '../src/archive-receipt';
import { sha256, toHex, utf8Encode } from '../src/crypto';
import { STORAGE_TIMEOUT_MS } from '../src/types';

const CONN = 'postgresql://lec_user:s3cretP4ss@ep-cool-123.us-east-1.aws.neon.tech/lec?sslmode=require';
const NEON_URL = 'https://ep-cool-123.us-east-1.aws.neon.tech/sql';
const PROJ = 'https://abcdefghijklm.supabase.co';
const SERVICE_KEY = 'sb_service_role_secret_key_0123456789abcdef';

interface Recorded {
  url: string;
  method: string;
  headers: Record<string, string>;
  body: unknown;
}

function makeMock(handler: (req: Recorded, callIndex: number) => Response | Promise<Response>) {
  const calls: Recorded[] = [];
  const fn = (async (input: string | URL | Request, init?: RequestInit) => {
    const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
    const headers: Record<string, string> = {};
    const h = new Headers(init?.headers ?? (input instanceof Request ? input.headers : undefined));
    h.forEach((v, k) => {
      headers[k.toLowerCase()] = v;
    });
    const method = (init?.method ?? 'GET').toUpperCase();
    let body: unknown = undefined;
    if (typeof init?.body === 'string') body = JSON.parse(init.body);
    const rec: Recorded = { url, method, headers, body };
    calls.push(rec);
    return handler(rec, calls.length - 1);
  }) as unknown as typeof fetch;
  return { fn, calls };
}

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });
}

function bytes(n: number, fill: number): Uint8Array {
  return new Uint8Array(n).fill(fill);
}

const sampleBlock = (height = 123) => {
  const body = utf8Encode(`compact-block-body-${height}`);
  const hash = toHex(sha256(utf8Encode(`hash-${height}`)));
  const prev = toHex(sha256(utf8Encode(`prev-${height}`)));
  const header = new Uint8Array(316).fill(0x5a);
  return { row: { height, hash, prev_hash: prev, epoch: Math.floor(height / 60), header, body }, body, hash, prev };
};

afterEach(() => {
  vi.useRealTimers();
});

describe('NeonAdapter — Neon HTTP SQL transport contract', () => {
  it('validates connection string and https endpoint', () => {
    expect(() => new NeonAdapter({ connectionString: 'mysql://x' })).toThrow();
    expect(() => new NeonAdapter({ connectionString: CONN, endpoint: 'http://ep.neon.tech/sql' })).toThrow(/https/);
    expect(() => new NeonAdapter({ connectionString: CONN, endpoint: 'https://ep.neon.tech/sql' })).not.toThrow();
  });

  it('putBlock: exact URL/headers/payload + mandatory read-back verifies sha256/byte_len', async () => {
    const { row, body, hash } = sampleBlock(123);
    const bodySha = toHex(sha256(body));
    const { fn, calls } = makeMock((req) => {
      if (calls.length === 1) return jsonResponse({ rows: [{ height: '123' }], rowCount: 1, command: 'INSERT' });
      return jsonResponse({
        rows: [{ sha256: `\\x${bodySha}`, byte_len: String(body.length), hash: `\\x${hash}` }],
        rowCount: 1,
      });
    });
    const adapter = new NeonAdapter({ connectionString: CONN, fetchImpl: fn });
    const receipt = await adapter.putBlock(row);
    expect(receipt).toEqual<ArchiveReceipt>({
      key: 'block:123',
      sha256: bodySha,
      byte_len: body.length,
      inserted: true,
      verified: true,
    });
    expect(calls).toHaveLength(2);
    expect(calls[0]!.url).toBe(NEON_URL);
    expect(calls[0]!.method).toBe('POST');
    expect(calls[0]!.headers['neon-connection-string']).toBe(CONN);
    expect(calls[0]!.headers['neon-raw-text-output']).toBe('true');
    expect(calls[0]!.headers['content-type']).toBe('application/json');
    const b0 = calls[0]!.body as { query: string; params: unknown[] };
    expect(b0.query).toContain('INSERT INTO public.epoch_blocks');
    expect(b0.query).toContain('ON CONFLICT (height) DO NOTHING');
    expect(b0.params[0]).toBe(2); // epoch = floor(123/60)
    expect(b0.params[1]).toBe(123); // height
    expect(b0.params[2]).toBe(`\\x${hash}`);
    expect(b0.params[3]).toBe(`\\x${row.prev_hash}`);
    expect(b0.params[4]).toBe(3); // epoch_offset = 123 % 60
    expect(b0.params[5]).toBe(toPgBytea(row.header));
    expect(b0.params[6]).toBe(toPgBytea(body));
    expect(b0.params[7]).toBe(`\\x${bodySha}`);
    expect(b0.params[8]).toBe(body.length);
    const b1 = calls[1]!.body as { query: string; params: unknown[] };
    expect(b1.query).toContain('SELECT sha256, octet_length(body_blob) AS byte_len');
    expect(b1.params).toEqual([123]);
  });

  it('putBlock: tampered read-back sha/byte_len ⇒ ARCHIVE_CONFLICT (E-1113)', async () => {
    const { row, body } = sampleBlock(124);
    const wrong = '11'.repeat(32);
    const { fn } = makeMock((_req, i) =>
      i === 0
        ? jsonResponse({ rows: [{ height: '124' }], rowCount: 1 })
        : jsonResponse({ rows: [{ sha256: `\\x${wrong}`, byte_len: String(body.length), hash: `\\x${row.hash}` }] }),
    );
    const adapter = new NeonAdapter({ connectionString: CONN, fetchImpl: fn });
    await expect(adapter.putBlock(row)).rejects.toBeInstanceOf(ArchiveConflictError);
    // wrong byte_len with matching sha also fails closed
    const sha = toHex(sha256(body));
    const { fn: fn2 } = makeMock((_req, i) =>
      i === 0
        ? jsonResponse({ rows: [{ height: '124' }], rowCount: 1 })
        : jsonResponse({ rows: [{ sha256: `\\x${sha}`, byte_len: String(body.length - 1), hash: `\\x${row.hash}` }] }),
    );
    const adapter2 = new NeonAdapter({ connectionString: CONN, fetchImpl: fn2 });
    await expect(adapter2.putBlock(row)).rejects.toBeInstanceOf(ArchiveConflictError);
  });

  it('putTileBatch uses one non-interactive transaction with insert+read-back per tile', async () => {
    const tileA = bytes(8192, 0xaa);
    const tileB = bytes(100, 0xbb);
    const shaA = toHex(sha256(tileA));
    const shaB = toHex(sha256(tileB));
    const { fn, calls } = makeMock(() =>
      jsonResponse([
        { rows: [], rowCount: 1 },
        { rows: [{ sha256: `\\x${shaA}`, byte_len: '8192' }], rowCount: 1 },
        { rows: [], rowCount: 1 },
        { rows: [{ sha256: `\\x${shaB}`, byte_len: '100' }], rowCount: 1 },
      ]),
    );
    const adapter = new NeonAdapter({ connectionString: CONN, fetchImpl: fn });
    const receipts = await adapter.putTileBatch([
      { level: 0, idx: 0, data: tileA },
      { level: 1, idx: 0, partial: 2, data: tileB },
    ]);
    expect(calls).toHaveLength(1);
    const tx = calls[0]!.body as { queries: Array<{ query: string; params: unknown[] }> };
    expect(tx.queries).toHaveLength(4);
    expect(tx.queries[0]!.query).toContain('INSERT INTO public.tlog_tiles');
    expect(tx.queries[0]!.query).toContain('ON CONFLICT (level, idx, partial) DO NOTHING');
    expect(tx.queries[1]!.query).toContain('SELECT sha256, octet_length(data) AS byte_len FROM public.tlog_tiles');
    expect(tx.queries[0]!.params).toEqual([0, 0, 0, toPgBytea(tileA), `\\x${shaA}`, 8192]);
    expect(tx.queries[3]!.params).toEqual([1, 0, 2]);
    expect(receipts.map((r) => r.key)).toEqual(['tile:0/0/0', 'tile:1/0/2']);
    expect(receipts.every((r) => r.verified)).toBe(true);
    expect(receipts[1]!.byte_len).toBe(100);
  });

  it('putCheckpoint verifies prev_checkpoint_hash chain and rejects mismatch', async () => {
    const cp = {
      epoch: 7,
      height: 420,
      hash: 'aa'.repeat(32),
      prev_checkpoint_hash: 'bb'.repeat(32),
      root: 'cc'.repeat(32),
      sig_bundle: { bitmap: '1f', sig: 'dd' },
      circuit_version: 3,
      pvk_sha256: 'ee'.repeat(32),
    };
    const payload = utf8Encode(
      JSON.stringify({
        circuit_version: 3,
        epoch: 7,
        hash: cp.hash,
        height: 420,
        prev_checkpoint_hash: cp.prev_checkpoint_hash,
        pvk_sha256: cp.pvk_sha256,
        root: cp.root,
        sig_bundle: cp.sig_bundle,
      }),
    );
    const expSha = toHex(sha256(payload));
    const { fn } = makeMock((_req, i) => {
      if (i === 0) return jsonResponse({ rows: [{ epoch: '7' }], rowCount: 1 });
      if (i === 1) return jsonResponse({ rows: [{ epoch: '7' }], rowCount: 1 });
      return jsonResponse({
        rows: [{ sha256: `\\x${expSha}`, prev_checkpoint_hash: `\\x${cp.prev_checkpoint_hash}`, byte_len: String(payload.length) }],
      });
    });
    const adapter = new NeonAdapter({ connectionString: CONN, fetchImpl: fn });
    const receipt = await adapter.putCheckpoint(cp);
    expect(receipt.verified).toBe(true);
    expect(receipt.key).toBe('checkpoint:7');

    // Chain link mismatch ⇒ ARCHIVE_CONFLICT
    const { fn: fnBad } = makeMock((_req, i) => {
      if (i === 0) return jsonResponse({ rows: [{ epoch: '7' }], rowCount: 1 });
      if (i === 1) return jsonResponse({ rows: [{ epoch: '7' }], rowCount: 1 });
      return jsonResponse({
        rows: [{ sha256: `\\x${expSha}`, prev_checkpoint_hash: `\\x${'99'.repeat(32)}`, byte_len: String(payload.length) }],
      });
    });
    const adapterBad = new NeonAdapter({ connectionString: CONN, fetchImpl: fnBad });
    await expect(adapterBad.putCheckpoint(cp)).rejects.toMatchObject({
      lecCode: 'E-1113',
      message: expect.stringMatching(/PREV_CHECKPOINT_HASH_MISMATCH/),
    });
  });

  it('putEpochBundle writes note_bundles + read-back + guarded sync_state update', async () => {
    const payload = utf8Encode('epoch-bundle-payload');
    const sha = toHex(sha256(payload));
    const { fn, calls } = makeMock((_req, i) => {
      if (i === 0) return jsonResponse({ rows: [{ epoch: '3' }], rowCount: 1 });
      if (i === 1)
        return jsonResponse({
          rows: [
            {
              bundle_sha256: `\\x${sha}`,
              byte_len: String(payload.length),
              height_from: '180',
              height_to: '239',
            },
          ],
        });
      return jsonResponse({ rows: [{ last_epoch: '3', last_height: '239' }], rowCount: 1 });
    });
    const adapter = new NeonAdapter({ connectionString: CONN, fetchImpl: fn });
    const receipt = await adapter.putEpochBundle({
      epoch: 3,
      height_from: 180,
      height_to: 239,
      payload,
      block_hash: 'ab'.repeat(32),
      pvk_sha256: 'cd'.repeat(32),
    });
    expect(receipt).toMatchObject({ key: 'epoch:3', inserted: true, verified: true, byte_len: payload.length });
    expect(calls).toHaveLength(3);
    expect((calls[0]!.body as { query: string }).query).toContain('INSERT INTO public.note_bundles');
    expect((calls[1]!.body as { query: string }).query).toContain('height_from, height_to');
    const updateQuery = (calls[2]!.body as { query: string }).query;
    expect(updateQuery).toContain('UPDATE public.sync_state');
    expect(updateQuery).toContain('GREATEST(last_height');
    // Phase 6 (Jack #587): strict `>` for last_block_hash, write-once PVK pin, RETURNING guard.
    expect(updateQuery).toContain('$2::bigint > last_height');
    expect(updateQuery).not.toContain('>= last_height');
    expect(updateQuery).toContain('CASE WHEN pvk_sha256 = $5 THEN $4::bytea');
    expect(updateQuery).toContain('RETURNING last_epoch, last_height');
    const updateParams = (calls[2]!.body as { params: unknown[] }).params;
    expect(updateParams[2]).toBe(`\\x${'ab'.repeat(32)}`);
    expect(updateParams[3]).toBe(`\\x${'cd'.repeat(32)}`);
    expect(updateParams[4]).toBe(`\\x${'00'.repeat(32)}`);
  });

  it('putEpochBundle: PVK pin mismatch fails closed (no silent pvk_sha256 rewrite, Jack #587 P1)', async () => {
    const payload = utf8Encode('epoch-bundle-pvk');
    const sha = toHex(sha256(payload));
    const { fn } = makeMock((_req, i) => {
      if (i === 0) return jsonResponse({ rows: [], rowCount: 1 });
      if (i === 1)
        return jsonResponse({
          rows: [{ bundle_sha256: `\\x${sha}`, byte_len: String(payload.length), height_from: '60', height_to: '119' }],
        });
      if (i === 2) return jsonResponse({ rows: [], rowCount: 0 }); // guarded UPDATE matched 0 rows
      return jsonResponse({ rows: [{ pvk_sha256: 'ee'.repeat(32), last_height: '119', last_block_hash: 'ab'.repeat(32) }] });
    });
    const adapter = new NeonAdapter({ connectionString: CONN, fetchImpl: fn });
    await expect(
      adapter.putEpochBundle({
        epoch: 1,
        height_from: 60,
        height_to: 119,
        payload,
        block_hash: 'ab'.repeat(32),
        pvk_sha256: 'cd'.repeat(32),
      }),
    ).rejects.toMatchObject({ lecCode: 'E-1113', message: expect.stringMatching(/PVK_PIN_MISMATCH/) });
  });

  it('putEpochBundle: same-height replay with a different last_block_hash is ARCHIVE_CONFLICT (strict >)', async () => {
    const payload = utf8Encode('epoch-bundle-replay');
    const sha = toHex(sha256(payload));
    const { fn } = makeMock((_req, i) => {
      if (i === 0) return jsonResponse({ rows: [], rowCount: 1 });
      if (i === 1)
        return jsonResponse({
          rows: [{ bundle_sha256: `\\x${sha}`, byte_len: String(payload.length), height_from: '60', height_to: '119' }],
        });
      if (i === 2) return jsonResponse({ rows: [], rowCount: 0 });
      return jsonResponse({ rows: [{ pvk_sha256: 'cd'.repeat(32), last_height: '119', last_block_hash: '99'.repeat(32) }] });
    });
    const adapter = new NeonAdapter({ connectionString: CONN, fetchImpl: fn });
    await expect(
      adapter.putEpochBundle({
        epoch: 1,
        height_from: 60,
        height_to: 119,
        payload,
        block_hash: 'ab'.repeat(32),
        pvk_sha256: 'cd'.repeat(32),
      }),
    ).rejects.toMatchObject({ lecCode: 'E-1113', message: expect.stringMatching(/ARCHIVE_CONFLICT.*last_block_hash/) });
  });

  it('putEpochBundle: missing sync_state singleton raises SYNC_STATE_MISSING (never a silent OK)', async () => {
    const payload = utf8Encode('epoch-bundle-no-sync-state');
    const sha = toHex(sha256(payload));
    const { fn } = makeMock((_req, i) => {
      if (i === 0) return jsonResponse({ rows: [], rowCount: 1 });
      if (i === 1)
        return jsonResponse({
          rows: [{ bundle_sha256: `\\x${sha}`, byte_len: String(payload.length), height_from: '0', height_to: '59' }],
        });
      if (i === 2) return jsonResponse({ rows: [], rowCount: 0 });
      return jsonResponse({ rows: [] });
    });
    const adapter = new NeonAdapter({ connectionString: CONN, fetchImpl: fn });
    await expect(
      adapter.putEpochBundle({
        epoch: 0,
        height_from: 0,
        height_to: 59,
        payload,
        block_hash: 'ab'.repeat(32),
        pvk_sha256: 'cd'.repeat(32),
      }),
    ).rejects.toMatchObject({ lecCode: 'E-1113', message: expect.stringMatching(/SYNC_STATE_MISSING/) });
  });

  it('putEpochBundle: stored height range differing from the payload range is ARCHIVE_CONFLICT (Jack #587 P2)', async () => {
    const payload = utf8Encode('epoch-bundle-range');
    const sha = toHex(sha256(payload));
    const { fn, calls } = makeMock((_req, i) => {
      if (i === 0) return jsonResponse({ rows: [], rowCount: 0 });
      return jsonResponse({
        rows: [{ bundle_sha256: `\\x${sha}`, byte_len: String(payload.length), height_from: '60', height_to: '118' }],
      });
    });
    const adapter = new NeonAdapter({ connectionString: CONN, fetchImpl: fn });
    await expect(
      adapter.putEpochBundle({
        epoch: 1,
        height_from: 60,
        height_to: 119,
        payload,
        block_hash: 'ab'.repeat(32),
        pvk_sha256: 'cd'.repeat(32),
      }),
    ).rejects.toMatchObject({ lecCode: 'E-1113', message: expect.stringMatching(/range/) });
    // Rejected before any sync_state write.
    expect(calls).toHaveLength(2);
  });

  it('propagates 42501 privilege errors and never leaks the connection string/password', async () => {
    const { fn } = makeMock(() =>
      jsonResponse({ code: '42501', message: `permission denied for table note_bundles (conn ${CONN})` }, 403),
    );
    const adapter = new NeonAdapter({ connectionString: CONN, fetchImpl: fn });
    let caught: unknown;
    try {
      await adapter.getArchiveRange(0, 10, 10);
    } catch (e) {
      caught = e;
    }
    expect(caught).toBeInstanceOf(StoragePrivilegeError);
    const err = caught as StoragePrivilegeError;
    expect(err.pgCode).toBe('42501');
    expect(err.message).toContain('42501 permission denied');
    expect(err.message).not.toContain('s3cretP4ss');
    expect(err.message).not.toContain(CONN);
    // Generic transport error path also redacts.
    expect(redactSecrets(`boom ${CONN} s3cretP4ss`, [CONN, 's3cretP4ss'])).not.toContain('s3cretP4ss');
  });

  it('test_neon_cold_start_single_flight: 25 concurrent cold reads = exactly 1 HTTP query', async () => {
    let hits = 0;
    const { fn } = makeMock(async () => {
      hits++;
      await new Promise((r) => setTimeout(r, 15));
      return jsonResponse({
        rows: [{ height: '5', hash: `\\x${'aa'.repeat(32)}`, prev_hash: `\\x${'bb'.repeat(32)}`, epoch: '0', header: '\\x0001', body_blob: '\\x0203' }],
      });
    });
    const adapter = new NeonAdapter({ connectionString: CONN, fetchImpl: fn, timeoutMs: STORAGE_TIMEOUT_MS });
    const results = await Promise.all(Array.from({ length: 25 }, () => adapter.getArchiveRange(5, 5, 1)));
    expect(hits).toBe(1);
    expect(results.every((r) => r.length === 1 && r[0]!.height === 5)).toBe(true);
  });

  it('test_neon_cold_start_timeout_3s: 5s stall ⇒ single-flight timeout at 3,000 ms ⇒ controlled 503 error', async () => {
    vi.useFakeTimers();
    let hits = 0;
    const fn = (async (_input: string | URL | Request, init?: RequestInit) => {
      hits++;
      return new Promise<Response>((_resolve, reject) => {
        init?.signal?.addEventListener('abort', () => {
          const err = new Error('The operation was aborted');
          err.name = 'AbortError';
          reject(err);
        });
        // simulate a 5s cold start; the adapter must time out at 3s
        setTimeout(() => reject(new Error('late 5s response')), 5000);
      });
    }) as unknown as typeof fetch;
    const adapter = new NeonAdapter({ connectionString: CONN, fetchImpl: fn });
    const promises = Array.from({ length: 25 }, () => adapter.getArchiveRange(9, 9, 1));
    const settled = Promise.allSettled(promises);
    await vi.advanceTimersByTimeAsync(2999);
    expect(hits).toBe(1); // single-flight: only one HTTP request opened
    let early = 0;
    settled.then((r) => (early = r.filter((x) => x.status === 'rejected').length));
    await Promise.resolve();
    expect(early).toBe(0); // not timed out before 3,000 ms
    await vi.advanceTimersByTimeAsync(1);
    const results = await settled;
    expect(results).toHaveLength(25);
    for (const r of results) {
      expect(r.status).toBe('rejected');
      if (r.status === 'rejected') {
        expect(r.reason).toBeInstanceOf(StorageTimeoutError);
        expect((r.reason as StorageTimeoutError).lecCode).toBe('E-1102');
        expect((r.reason as StorageTimeoutError).httpStatus).toBe(503);
        expect(r.reason.message).toContain('3000 ms');
      }
    }
    expect(hits).toBe(1);
  });

  it('test_bigint_roundtrip_no_js_precision_loss (epoch/height near 2^62)', async () => {
    const big = '4611686018427387905'; // 2^62 + 1 (not representable as a JS double)
    const { fn, calls } = makeMock(() =>
      jsonResponse({ rows: [{ epoch: big, height: big, pvk_sha256: `\\x${'ab'.repeat(32)}` }] }),
    );
    const adapter = new NeonAdapter({ connectionString: CONN, fetchImpl: fn });
    const rows = await adapter.sqlQuery('SELECT epoch, height FROM public.note_bundles WHERE epoch = $1', [BigInt(big)]);
    expect(rows[0]!.epoch).toBe(big); // preserved as decimal string, no Number()
    expect(typeof rows[0]!.epoch).toBe('string');
    expect(decodePgInt8(rows[0]!.epoch)).toBe(4611686018427387905n);
    expect(decodePgInt8(rows[0]!.height)).toBe(4611686018427387905n);
    // Number() would silently corrupt the value — proof:
    expect(BigInt(Number(big))).not.toBe(4611686018427387905n);
    await adapter.sqlQuery('SELECT 1', [4611686018427387905n]);
    expect((calls[1]!.body as { params: unknown[] }).params[0]).toBe(big);
    expect(encodePgInt8(4611686018427387905n)).toBe(big);
    expect(encodePgInt8(big)).toBe(big);
    expect(() => encodePgInt8(Number(big))).toThrow(/safe integer/);
    expect(decodePgHash(`\\x${'ab'.repeat(32)}`)).toBe('ab'.repeat(32));
    expect(decodePgBytea(`\\x${'cd'.repeat(32)}`)).toEqual(bytes(32, 0xcd));
  });

  it('healthPing returns ok/denied without throwing; verifySchemaVersion reads lec_schema_version', async () => {
    const { fn: okFn } = makeMock((req) => {
      if (req.body && (req.body as { query: string }).query.includes('lec_schema_version')) {
        return jsonResponse({ rows: [{ version: '1' }] });
      }
      return jsonResponse({ rows: [{ ok: '1' }] });
    });
    const adapter = new NeonAdapter({ connectionString: CONN, fetchImpl: okFn });
    expect((await adapter.verifySchemaVersion())).toEqual({ ok: true, version: 1 });
    expect((await adapter.healthPing()).ok).toBe(true);
    const { fn: failFn } = makeMock(() => jsonResponse({ message: 'cold start' }, 503));
    const bad = new NeonAdapter({ connectionString: CONN, fetchImpl: failFn });
    const ping = await bad.healthPing();
    expect(ping.ok).toBe(false);
    await expect(bad.verifySchemaVersion()).rejects.toBeInstanceOf(StoragePgError);
  });
});

describe('SupabaseAdapter — PostgREST + hardened RPC lec_append_epoch contract', () => {
  it('validates https projectUrl and service_role key', () => {
    expect(() => new SupabaseAdapter({ projectUrl: 'http://x.supabase.co', serviceRoleKey: SERVICE_KEY })).toThrow(/https/);
    expect(() => new SupabaseAdapter({ projectUrl: PROJ, serviceRoleKey: 'short' })).toThrow(/service_role/);
  });

  it('putEpochBundle: exact RPC name, headers, payload shape, and OK verification', async () => {
    const payload = utf8Encode('supabase-epoch-payload');
    const sha = toHex(sha256(payload));
    const { fn, calls } = makeMock(() =>
      jsonResponse([{ status: 'OK', stored_sha256: `\\x${sha}`, stored_byte_len: payload.length }]),
    );
    const adapter = new SupabaseAdapter({ projectUrl: PROJ, serviceRoleKey: SERVICE_KEY, fetchImpl: fn });
    const receipt = await adapter.putEpochBundle({
      epoch: 7,
      height_from: 420,
      height_to: 479,
      payload,
      block_hash: '12'.repeat(32),
      pvk_sha256: '34'.repeat(32),
    });
    expect(receipt.verified).toBe(true);
    expect(receipt.key).toBe('epoch:7');
    expect(calls).toHaveLength(1);
    expect(calls[0]!.url).toBe(`${PROJ}/rest/v1/rpc/lec_append_epoch`);
    expect(calls[0]!.method).toBe('POST');
    expect(calls[0]!.headers['apikey']).toBe(SERVICE_KEY);
    expect(calls[0]!.headers['authorization']).toBe(`Bearer ${SERVICE_KEY}`);
    expect(calls[0]!.headers['content-type']).toBe('application/json');
    expect(calls[0]!.body).toEqual({
      p_epoch: '7',
      p_height_from: '420',
      p_height_to: '479',
      p_bundle_sha256: `\\x${sha}`,
      p_payload: toPgBytea(payload),
      p_block_hash: `\\x${'12'.repeat(32)}`,
      p_pvk_sha256: `\\x${'34'.repeat(32)}`,
    });
  });

  it('ARCHIVE_CONFLICT status and CONFLICT_MISMATCH/PAYLOAD_SHA_MISMATCH errors fail closed (E-1113)', async () => {
    const payload = utf8Encode('p');
    const sha = toHex(sha256(payload));
    const bundle = { epoch: 8, height_from: 480, height_to: 539, payload, block_hash: '12'.repeat(32), pvk_sha256: '34'.repeat(32) };
    // RPC returns status row ARCHIVE_CONFLICT
    const { fn: fn1 } = makeMock(() =>
      jsonResponse([{ status: 'ARCHIVE_CONFLICT', stored_sha256: `\\x${'ee'.repeat(32)}`, stored_byte_len: 9 }]),
    );
    await expect(
      new SupabaseAdapter({ projectUrl: PROJ, serviceRoleKey: SERVICE_KEY, fetchImpl: fn1 }).putEpochBundle(bundle),
    ).rejects.toMatchObject({ name: 'ArchiveConflictError', lecCode: 'E-1113' });
    // OK status but stored sha differs from local sha
    const { fn: fn2 } = makeMock(() =>
      jsonResponse([{ status: 'OK', stored_sha256: `\\x${'ee'.repeat(32)}`, stored_byte_len: payload.length }]),
    );
    await expect(
      new SupabaseAdapter({ projectUrl: PROJ, serviceRoleKey: SERVICE_KEY, fetchImpl: fn2 }).putEpochBundle(bundle),
    ).rejects.toBeInstanceOf(ArchiveConflictError);
    // PostgREST 400 CONFLICT_MISMATCH ⇒ ArchiveConflictError
    const { fn: fn3 } = makeMock(() => jsonResponse({ code: 'P0001', message: 'CONFLICT_MISMATCH' }, 400));
    await expect(
      new SupabaseAdapter({ projectUrl: PROJ, serviceRoleKey: SERVICE_KEY, fetchImpl: fn3 }).putEpochBundle(bundle),
    ).rejects.toBeInstanceOf(ArchiveConflictError);
    // PostgREST 400 PAYLOAD_SHA_MISMATCH (22023) ⇒ ArchiveConflictError
    const { fn: fn4 } = makeMock(() => jsonResponse({ code: '22023', message: 'PAYLOAD_SHA_MISMATCH' }, 400));
    await expect(
      new SupabaseAdapter({ projectUrl: PROJ, serviceRoleKey: SERVICE_KEY, fetchImpl: fn4 }).putEpochBundle(bundle),
    ).rejects.toBeInstanceOf(ArchiveConflictError);
    void sha;
  });

  it('42501 privilege error propagates and service_role key never appears in errors', async () => {
    for (const status of [401, 403]) {
      const { fn } = makeMock(() =>
        jsonResponse({ code: '42501', message: `permission denied for function lec_append_epoch (key ${SERVICE_KEY})` }, status),
      );
      const adapter = new SupabaseAdapter({ projectUrl: PROJ, serviceRoleKey: SERVICE_KEY, fetchImpl: fn });
      let caught: unknown;
      try {
        await adapter.putEpochBundle({
          epoch: 1,
          height_from: 60,
          height_to: 119,
          payload: utf8Encode('x'),
          block_hash: '12'.repeat(32),
          pvk_sha256: '34'.repeat(32),
        });
      } catch (e) {
        caught = e;
      }
      expect(caught).toBeInstanceOf(StoragePrivilegeError);
      const err = caught as StoragePrivilegeError;
      expect(err.pgCode).toBe('42501');
      expect(err.httpStatus).toBe(status);
      expect(err.message).toContain('42501 permission denied');
      expect(err.message).not.toContain(SERVICE_KEY);
    }
  });

  it('putBlock: PostgREST insert (ignore-duplicates) + GET read-back; tamper fails closed', async () => {
    const { row, body, hash } = sampleBlock(300);
    const sha = toHex(sha256(body));
    const { fn, calls } = makeMock((req) => {
      if (req.method === 'POST') return new Response(null, { status: 201 });
      return jsonResponse([{ sha256: `\\x${sha}`, byte_len: body.length, hash: `\\x${hash}` }]);
    });
    const adapter = new SupabaseAdapter({ projectUrl: PROJ, serviceRoleKey: SERVICE_KEY, fetchImpl: fn });
    const receipt = await adapter.putBlock(row);
    expect(receipt.verified).toBe(true);
    expect(calls).toHaveLength(2);
    expect(calls[0]!.url).toBe(`${PROJ}/rest/v1/epoch_blocks`);
    expect(calls[0]!.headers['prefer']).toBe('resolution=ignore-duplicates,return=minimal');
    const inserted = (calls[0]!.body as Array<Record<string, unknown>>)[0]!;
    expect(inserted.height).toBe('300');
    expect(inserted.epoch).toBe('5');
    expect(inserted.epoch_offset).toBe(0);
    expect(inserted.sha256).toBe(`\\x${sha}`);
    expect(inserted.body_blob).toBe(toPgBytea(body));
    expect(inserted.byte_len).toBe(body.length);
    expect(calls[1]!.url).toBe(`${PROJ}/rest/v1/epoch_blocks?height=eq.300&select=sha256,byte_len,hash`);

    // Read-back with different digest ⇒ ArchiveConflictError
    const { fn: badFn } = makeMock((req) => {
      if (req.method === 'POST') return new Response(null, { status: 201 });
      return jsonResponse([{ sha256: `\\x${'99'.repeat(32)}`, byte_len: body.length, hash: `\\x${hash}` }]);
    });
    const bad = new SupabaseAdapter({ projectUrl: PROJ, serviceRoleKey: SERVICE_KEY, fetchImpl: badFn });
    await expect(bad.putBlock(row)).rejects.toBeInstanceOf(ArchiveConflictError);
  });

  it('putTileBatch uses PostgREST bulk insert + or-filter read-back', async () => {
    const tile1 = bytes(8192, 0x01);
    const tile2 = bytes(64, 0x02);
    const sha1 = toHex(sha256(tile1));
    const sha2 = toHex(sha256(tile2));
    const { fn, calls } = makeMock((req) => {
      if (req.method === 'POST') return new Response(null, { status: 201 });
      return jsonResponse([
        { level: 0, idx: '0', partial: 0, sha256: `\\x${sha1}`, byte_len: 8192 },
        { level: 1, idx: '0', partial: 3, sha256: `\\x${sha2}`, byte_len: 64 },
      ]);
    });
    const adapter = new SupabaseAdapter({ projectUrl: PROJ, serviceRoleKey: SERVICE_KEY, fetchImpl: fn });
    const receipts = await adapter.putTileBatch([
      { level: 0, idx: 0, data: tile1 },
      { level: 1, idx: 0, partial: 3, data: tile2 },
    ]);
    expect(receipts.map((r) => r.key)).toEqual(['tile:0/0/0', 'tile:1/0/3']);
    expect(calls[0]!.url).toBe(`${PROJ}/rest/v1/tlog_tiles`);
    expect(calls[1]!.url).toContain('/rest/v1/tlog_tiles?or=(and(level.eq.0,idx.eq.0,partial.eq.0),and(level.eq.1,idx.eq.0,partial.eq.3))');
    expect(calls[1]!.url).toContain('select=level,idx,partial,sha256,byte_len');
  });

  it('getCheckpointLatest/getArchiveRange/getTile/verifySchemaVersion/healthPing parse PostgREST rows', async () => {
    const { fn, calls } = makeMock((req) => {
      if (req.url.includes('/epochs?select=epoch,checkpoint_height')) {
        return jsonResponse([
          {
            epoch: '12',
            checkpoint_height: '720',
            checkpoint_hash: `\\x${'aa'.repeat(32)}`,
            prev_checkpoint_hash: `\\x${'bb'.repeat(32)}`,
            state_root: `\\x${'cc'.repeat(32)}`,
            sig_bundle: { bitmap: '1f' },
            circuit_version: 3,
            pvk_sha256: `\\x${'dd'.repeat(32)}`,
          },
        ]);
      }
      if (req.url.includes('/epoch_blocks?height=gte.')) {
        return jsonResponse([
          { height: '1', hash: `\\x${'11'.repeat(32)}`, prev_hash: `\\x${'22'.repeat(32)}`, epoch: '0', header: '\\x0102', body_blob: '\\x0304' },
        ]);
      }
      if (req.url.includes('/tlog_tiles?level=eq.')) return jsonResponse([{ data: '\\xdeadbeef' }]);
      if (req.url.includes('/lec_schema_version')) return jsonResponse([{ version: 1 }]);
      if (req.url.includes('/epochs?select=epoch&order=epoch.desc&limit=1')) return jsonResponse([{ epoch: '12' }]);
      return jsonResponse([]);
    });
    const adapter = new SupabaseAdapter({ projectUrl: PROJ, serviceRoleKey: SERVICE_KEY, fetchImpl: fn });
    const cp = await adapter.getCheckpointLatest();
    expect(cp).toMatchObject({ epoch: 12, height: 720, hash: 'aa'.repeat(32), prev_checkpoint_hash: 'bb'.repeat(32), circuit_version: 3 });
    const range = await adapter.getArchiveRange(1, 10, 5);
    expect(range[0]).toMatchObject({ height: 1, header: new Uint8Array([1, 2]), body: new Uint8Array([3, 4]) });
    expect(await adapter.getTile(0, 0)).toEqual(new Uint8Array([0xde, 0xad, 0xbe, 0xef]));
    expect(await adapter.verifySchemaVersion()).toEqual({ ok: true, version: 1 });
    expect((await adapter.healthPing()).ok).toBe(true);
    expect(calls.some((c) => c.headers['apikey'] === SERVICE_KEY)).toBe(true);
  });

  it('single-flight on Supabase reads: 25 concurrent getTile calls = 1 HTTP request', async () => {
    let hits = 0;
    const { fn } = makeMock(async () => {
      hits++;
      await new Promise((r) => setTimeout(r, 15));
      return jsonResponse([{ data: '\\xabcd' }]);
    });
    const adapter = new SupabaseAdapter({ projectUrl: PROJ, serviceRoleKey: SERVICE_KEY, fetchImpl: fn });
    const results = await Promise.all(Array.from({ length: 25 }, () => adapter.getTile(0, 42)));
    expect(hits).toBe(1);
    expect(results.every((r) => r !== null && r[0] === 0xab && r[1] === 0xcd)).toBe(true);
  });
});
