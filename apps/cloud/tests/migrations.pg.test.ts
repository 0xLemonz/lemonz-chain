import { describe, expect, it } from 'vitest';
import { PGlite } from '@electric-sql/pglite';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import path from 'node:path';
import { sha256, toHex } from '../src/crypto';

const MIGRATIONS_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../migrations');

function migration(name: string): string {
  return readFileSync(path.join(MIGRATIONS_DIR, name), 'utf8');
}

async function newDb(opts: { skipRpc?: boolean } = {}): Promise<PGlite> {
  const db = new PGlite();
  await db.exec(`CREATE ROLE anon NOLOGIN; CREATE ROLE authenticated NOLOGIN; CREATE ROLE service_role NOLOGIN BYPASSRLS;`);
  await db.exec(migration('001_archive_schema.sql'));
  if (!opts.skipRpc) await db.exec(migration('002_rpc_lec_append_epoch.sql'));
  await db.exec(migration('003_storage_adapter_contract.sql'));
  return db;
}

function hexOf(v: unknown): string {
  if (v instanceof Uint8Array) return Buffer.from(v).toString('hex');
  if (typeof v === 'string') return v.replace(/^\\x/, '').toLowerCase();
  throw new Error(`unexpected bytea value ${String(v)}`);
}

const PVK_A = Buffer.alloc(32, 0xa1);
const PVK_B = Buffer.alloc(32, 0xb2);
const BLOCK_A = Buffer.alloc(32, 0x11);
const BLOCK_B = Buffer.alloc(32, 0x22);
const BLOCK_C = Buffer.alloc(32, 0x33);

async function callRpc(
  db: PGlite,
  args: {
    epoch: number;
    from: number;
    to: number;
    payload: Uint8Array;
    sha?: Uint8Array;
    blockHash?: Uint8Array;
    pvk?: Uint8Array;
  },
): Promise<Array<{ status: string; stored_sha256: unknown; stored_byte_len: number }>> {
  const sha = args.sha ?? sha256(args.payload);
  const res = await db.query<{ status: string; stored_sha256: unknown; stored_byte_len: number }>(
    `SELECT * FROM public.lec_append_epoch($1,$2,$3,$4,$5,$6,$7)`,
    [
      args.epoch,
      args.from,
      args.to,
      Buffer.from(sha),
      Buffer.from(args.payload),
      Buffer.from(args.blockHash ?? BLOCK_A),
      Buffer.from(args.pvk ?? PVK_A),
    ],
  );
  return res.rows;
}

async function expectPgError(promise: Promise<unknown>, code: string, messagePattern: RegExp): Promise<void> {
  let caught: unknown;
  try {
    await promise;
  } catch (e) {
    caught = e;
  }
  expect(caught, `expected PG error ${code}`).toBeDefined();
  const err = caught as { code?: string; message?: string };
  expect(err.code).toBe(code);
  expect(err.message ?? '').toMatch(messagePattern);
}

describe('PostgreSQL migrations (001/002/003) — real PGlite execution', () => {
  it('apply cleanly and lec_storage_contract_check() is 100% green', async () => {
    const db = await newDb();
    const check = await db.query<{ check_name: string; ok: boolean; detail: string }>(
      `SELECT * FROM public.lec_storage_contract_check()`,
    );
    expect(check.rows.length).toBeGreaterThanOrEqual(15);
    const failing = check.rows.filter((r) => !r.ok);
    expect(failing).toEqual([]);
    const names = check.rows.map((r) => r.check_name);
    expect(names).toContain('schema_version_1');
    expect(names).toContain('rpc_security_definer');
    expect(names).toContain('rpc_search_path_pinned');
    expect(names).toContain('rpc_anon_no_execute');
    expect(names).toContain('rpc_authenticated_no_execute');
    expect(names).toContain('rpc_service_role_execute');
    expect(names).toContain('rls_enabled_all');
    expect(names).toContain('rls_no_policies');
    // Function catalog: SECURITY DEFINER + pinned search_path (pg_catalog FIRST)
    const fn = await db.query<{ prosecdef: boolean; proconfig: string[] }>(
      `SELECT p.prosecdef, p.proconfig FROM pg_catalog.pg_proc p
       JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace
       WHERE n.nspname = 'public' AND p.proname = 'lec_append_epoch'`,
    );
    expect(fn.rows[0]!.prosecdef).toBe(true);
    expect(fn.rows[0]!.proconfig).toContain('search_path=pg_catalog, public');
    // Schema version row
    const ver = await db.query<{ version: number }>(`SELECT version FROM public.lec_schema_version WHERE id = 1`);
    expect(ver.rows[0]!.version).toBe(1);
    // All 10 tables exist with RLS enabled
    const tables = await db.query<{ relname: string; relrowsecurity: boolean }>(
      `SELECT c.relname, c.relrowsecurity FROM pg_catalog.pg_class c
       JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
       WHERE n.nspname = 'public' AND c.relkind = 'r'`,
    );
    expect(tables.rows.every((t) => t.relrowsecurity)).toBe(true);
    expect(tables.rows.map((t) => t.relname).sort()).toEqual(
      [
        'archive_receipts',
        'epoch_blocks',
        'epochs',
        'lec_schema_version',
        'note_bundles',
        'nullifiers',
        'peer_cards',
        'pending_nullifiers',
        'sync_state',
        'tlog_tiles',
      ].sort(),
    );
    await db.close();
  });

  it('test_rpc_anon_rejected_42501: anon & authenticated cannot read/write tables or execute RPC', async () => {
    const db = await newDb();
    for (const role of ['anon', 'authenticated']) {
      await db.exec(`SET ROLE ${role}`);
      for (const table of ['note_bundles', 'pending_nullifiers', 'sync_state', 'archive_receipts', 'epochs']) {
        await expectPgError(
          db.query(`SELECT * FROM public.${table}`),
          '42501',
          /permission denied for table/,
        );
        await expectPgError(
          db.query(`DELETE FROM public.${table}`),
          '42501',
          /permission denied for table/,
        );
      }
      // Valid-column INSERTs on internal tables are refused with 42501 too.
      await expectPgError(
        db.query(
          `INSERT INTO public.note_bundles (epoch, height_from, height_to, bundle_sha256, byte_len, payload)
           VALUES (0, 0, 59, decode(repeat('11', 32), 'hex'), 1, decode('aa', 'hex'))`,
        ),
        '42501',
        /permission denied for table note_bundles/,
      );
      await expectPgError(
        db.query(
          `INSERT INTO public.sync_state (id, last_epoch, last_height, last_block_hash, pvk_sha256)
           VALUES (1, 0, 0, decode(repeat('00', 32), 'hex'), decode(repeat('00', 32), 'hex'))`,
        ),
        '42501',
        /permission denied for table sync_state/,
      );
      await expectPgError(
        db.query(
          `INSERT INTO public.archive_receipts (epoch, sha256, prev_checkpoint_hash, byte_len)
           VALUES (0, decode(repeat('11', 32), 'hex'), NULL, 1)`,
        ),
        '42501',
        /permission denied for table archive_receipts/,
      );
      await expectPgError(
        db.query(
          `INSERT INTO public.pending_nullifiers (nf, tx_hash, first_seen_h, expires_at)
           VALUES (decode(repeat('22', 32), 'hex'), decode(repeat('33', 32), 'hex'), 0, now())`,
        ),
        '42501',
        /permission denied for table pending_nullifiers/,
      );
      await expectPgError(
        db.query(
          `INSERT INTO public.epochs (epoch, checkpoint_height, checkpoint_hash, state_root, sig_bundle, circuit_version, pvk_sha256)
           VALUES (0, 0, decode(repeat('11', 32), 'hex'), decode(repeat('22', 32), 'hex'), '{}'::jsonb, 3, decode(repeat('33', 32), 'hex'))`,
        ),
        '42501',
        /permission denied for table epochs/,
      );
      await expectPgError(
        callRpc(db, { epoch: 1, from: 60, to: 119, payload: Buffer.from('x') }),
        '42501',
        /permission denied for function lec_append_epoch/,
      );
      await db.exec(`RESET ROLE`);
    }
    // Legitimate service_role still works after the revokes.
    await db.exec(`SET ROLE service_role`);
    const ok = await callRpc(db, { epoch: 0, from: 0, to: 59, payload: Buffer.from('service-role-payload') });
    expect(ok[0]!.status).toBe('OK');
    await db.exec(`RESET ROLE`);
    await db.close();
  });

  it('test_archive_conflict_blocks_local_prune (payload B for epoch 7 ⇒ ARCHIVE_CONFLICT, stored A retained)', async () => {
    const db = await newDb();
    await db.exec(`SET ROLE service_role`);
    const payloadA = Buffer.from('epoch-7-payload-A');
    const payloadB = Buffer.from('epoch-7-payload-B-different');
    const shaA = sha256(payloadA);
    const first = await callRpc(db, { epoch: 7, from: 420, to: 479, payload: payloadA, blockHash: BLOCK_A });
    expect(first[0]!.status).toBe('OK');
    expect(hexOf(first[0]!.stored_sha256)).toBe(toHex(shaA));
    expect(first[0]!.stored_byte_len).toBe(payloadA.length);

    // Idempotent replay with the SAME payload/sha/range: OK, no duplicate row.
    const replay = await callRpc(db, { epoch: 7, from: 420, to: 479, payload: payloadA, blockHash: BLOCK_A });
    expect(replay[0]!.status).toBe('OK');
    const count = await db.query<{ c: number }>(`SELECT COUNT(*)::int AS c FROM public.note_bundles WHERE epoch = 7`);
    expect(count.rows[0]!.c).toBe(1);

    // Same epoch, DIFFERENT payload ⇒ ARCHIVE_CONFLICT and the stored sha is A's.
    const conflict = await callRpc(db, { epoch: 7, from: 420, to: 479, payload: payloadB, blockHash: BLOCK_B });
    expect(conflict[0]!.status).toBe('ARCHIVE_CONFLICT');
    expect(hexOf(conflict[0]!.stored_sha256)).toBe(toHex(shaA));
    expect(conflict[0]!.stored_byte_len).toBe(payloadA.length);

    // Same epoch, SAME payload but a different height range ⇒ ARCHIVE_CONFLICT too.
    const conflictRange = await callRpc(db, { epoch: 7, from: 421, to: 480, payload: payloadA, blockHash: BLOCK_A });
    expect(conflictRange[0]!.status).toBe('ARCHIVE_CONFLICT');

    // Stored row untouched; archive receipt remains A.
    const stored = await db.query<{ bundle_sha256: unknown; height_from: string; height_to: string }>(
      `SELECT bundle_sha256, height_from::text, height_to::text FROM public.note_bundles WHERE epoch = 7`,
    );
    expect(hexOf(stored.rows[0]!.bundle_sha256)).toBe(toHex(shaA));
    expect(stored.rows[0]!.height_from).toBe('420');
    expect(stored.rows[0]!.height_to).toBe('479');
    await db.exec(`RESET ROLE`);
    await db.close();
  });

  it('test_archive_tampered_sha_rejected_22023 (no rows written, sync_state unchanged)', async () => {
    const db = await newDb();
    await db.exec(`SET ROLE service_role`);
    const payload = Buffer.from('tampered-sha-payload');
    const before = await db.query<{ last_epoch: string; last_height: string; pvk: string }>(
      `SELECT last_epoch::text, last_height::text, encode(pvk_sha256,'hex') AS pvk FROM public.sync_state WHERE id = 1`,
    );
    const goodSha = sha256(payload);
    goodSha[0] = (goodSha[0]! ^ 0xff) & 0xff;
    await expectPgError(
      callRpc(db, { epoch: 3, from: 180, to: 239, payload, sha: goodSha }),
      '22023',
      /PAYLOAD_SHA_MISMATCH/,
    );
    const rows = await db.query<{ c: number }>(`SELECT COUNT(*)::int AS c FROM public.note_bundles`);
    expect(rows.rows[0]!.c).toBe(0);
    const after = await db.query<{ last_epoch: string; last_height: string; pvk: string }>(
      `SELECT last_epoch::text, last_height::text, encode(pvk_sha256,'hex') AS pvk FROM public.sync_state WHERE id = 1`,
    );
    expect(after.rows[0]).toEqual(before.rows[0]);
    await db.exec(`RESET ROLE`);
    await db.close();
  });

  it('test_pvk_pin_mismatch_rejected (pin is write-once; different digest ⇒ 22023 PVK_PIN_MISMATCH)', async () => {
    const db = await newDb();
    await db.exec(`SET ROLE service_role`);
    const ok0 = await callRpc(db, { epoch: 0, from: 0, to: 59, payload: Buffer.from('p0'), pvk: PVK_A });
    expect(ok0[0]!.status).toBe('OK');
    await expectPgError(
      callRpc(db, { epoch: 1, from: 60, to: 119, payload: Buffer.from('p1'), pvk: PVK_B }),
      '22023',
      /PVK_PIN_MISMATCH/,
    );
    // Pin remained A after the failed attempt.
    const pin = await db.query<{ pvk: string }>(`SELECT encode(pvk_sha256,'hex') AS pvk FROM public.sync_state WHERE id = 1`);
    expect(pin.rows[0]!.pvk).toBe(Buffer.from(PVK_A).toString('hex'));
    // Explicitly pinned-at-seed deployment: first call with different PVK is rejected too.
    await db.exec(`RESET ROLE`);
    const db2 = await newDb();
    await db2.exec(`UPDATE public.sync_state SET pvk_sha256 = decode('${Buffer.from(PVK_A).toString('hex')}','hex') WHERE id = 1`);
    await db2.exec(`SET ROLE service_role`);
    await expectPgError(
      callRpc(db2, { epoch: 0, from: 0, to: 59, payload: Buffer.from('p0'), pvk: PVK_B }),
      '22023',
      /PVK_PIN_MISMATCH/,
    );
    await db2.exec(`RESET ROLE`);
    await db2.close();
    await db.close();
  });

  it('test_replay_same_height_does_not_overwrite_block_hash (strict >)', async () => {
    const db = await newDb();
    await db.exec(`SET ROLE service_role`);
    const payload = Buffer.from('p-epoch-0');
    expect((await callRpc(db, { epoch: 0, from: 0, to: 59, payload, blockHash: BLOCK_A }))[0]!.status).toBe('OK');
    let ss = await db.query<{ last_block_hash: unknown; last_height: string; last_epoch: string }>(
      `SELECT last_block_hash, last_height::text, last_epoch::text FROM public.sync_state WHERE id = 1`,
    );
    expect(hexOf(ss.rows[0]!.last_block_hash)).toBe(Buffer.from(BLOCK_A).toString('hex'));
    // Replay the same epoch with the same payload but a different block hash:
    // last_block_hash must NOT be overwritten (p_height_to == last_height, strict > required).
    expect((await callRpc(db, { epoch: 0, from: 0, to: 59, payload, blockHash: BLOCK_B }))[0]!.status).toBe('OK');
    const ssReplay = await db.query<{ last_block_hash: unknown }>(`SELECT last_block_hash FROM public.sync_state WHERE id = 1`);
    expect(hexOf(ssReplay.rows[0]!.last_block_hash)).toBe(Buffer.from(BLOCK_A).toString('hex'));
    // Replay with same height range but a different payload ⇒ ARCHIVE_CONFLICT (no hash change either).
    const conflict = await callRpc(db, { epoch: 0, from: 0, to: 59, payload: Buffer.from('p-other'), blockHash: BLOCK_C });
    expect(conflict[0]!.status).toBe('ARCHIVE_CONFLICT');
    const ssSameHeight = await db.query<{ last_block_hash: unknown }>(`SELECT last_block_hash FROM public.sync_state WHERE id = 1`);
    expect(hexOf(ssSameHeight.rows[0]!.last_block_hash)).toBe(Buffer.from(BLOCK_A).toString('hex'));
    // Advancing to a higher height updates last_block_hash.
    expect((await callRpc(db, { epoch: 1, from: 60, to: 119, payload: Buffer.from('p-epoch-1'), blockHash: BLOCK_C }))[0]!.status).toBe('OK');
    const ss2 = await db.query<{ last_block_hash: unknown; last_height: string; last_epoch: string }>(
      `SELECT last_block_hash, last_height::text, last_epoch::text FROM public.sync_state WHERE id = 1`,
    );
    expect(hexOf(ss2.rows[0]!.last_block_hash)).toBe(Buffer.from(BLOCK_C).toString('hex'));
    expect(ss2.rows[0]!.last_height).toBe('119');
    expect(ss2.rows[0]!.last_epoch).toBe('1');
    await db.exec(`RESET ROLE`);
    await db.close();
  });

  it('test_sync_state_missing_raises_p0002', async () => {
    const db = await newDb();
    await db.exec(`DELETE FROM public.sync_state`);
    await db.exec(`SET ROLE service_role`);
    await expectPgError(
      callRpc(db, { epoch: 0, from: 0, to: 59, payload: Buffer.from('no-sync-state') }),
      'P0002',
      /SYNC_STATE_MISSING/,
    );
    const count = await db.query<{ c: number }>(`SELECT COUNT(*)::int AS c FROM public.note_bundles`);
    expect(count.rows[0]!.c).toBe(0); // nothing persisted before the sync_state guard
    await db.exec(`RESET ROLE`);
    await db.close();
  });

  it('test_oversized_payload_rejected_before_sha256 and bad ranges rejected with 22023', async () => {
    const db = await newDb();
    await db.exec(`SET ROLE service_role`);
    const oversized = new Uint8Array(1_048_577);
    await expectPgError(
      callRpc(db, { epoch: 0, from: 0, to: 59, payload: oversized }),
      '22023',
      /LEC_PAYLOAD_TOO_LARGE/,
    );
    await expectPgError(
      callRpc(db, { epoch: 0, from: 0, to: 59, payload: new Uint8Array(0) }),
      '22023',
      /LEC_PAYLOAD_TOO_LARGE/,
    );
    await expectPgError(
      callRpc(db, { epoch: -1, from: 0, to: 59, payload: Buffer.from('x') }),
      '22023',
      /LEC_BAD_EPOCH/,
    );
    await expectPgError(
      callRpc(db, { epoch: 0, from: 60, to: 59, payload: Buffer.from('x') }),
      '22023',
      /LEC_BAD_RANGE/,
    );
    // 61 blocks in one RPC chunk (> one epoch) is rejected.
    await expectPgError(
      callRpc(db, { epoch: 0, from: 0, to: 60, payload: Buffer.from('x') }),
      '22023',
      /LEC_BAD_RANGE/,
    );
    const count = await db.query<{ c: number }>(`SELECT COUNT(*)::int AS c FROM public.note_bundles`);
    expect(count.rows[0]!.c).toBe(0);
    await db.exec(`RESET ROLE`);
    await db.close();
  });

  it('ledger/outbox constraints: nullifiers UNIQUE(nf), archive_receipts UNIQUE(epoch), peer_cards URL check', async () => {
    const db = await newDb();
    await db.exec(`SET ROLE service_role`);
    const nf = Buffer.alloc(32, 0x55);
    await db.query(`INSERT INTO public.nullifiers (nf, epoch, height, leaf_index) VALUES ($1, 0, 1, 0)`, [nf]);
    await expectPgError(
      db.query(`INSERT INTO public.nullifiers (nf, epoch, height, leaf_index) VALUES ($1, 1, 61, 1)`, [nf]),
      '23505',
      /duplicate key/,
    );
    await expectPgError(
      db.query(`INSERT INTO public.peer_cards (node_id, operator_id, url, genesis_hash, chain_id, storage_backend, height, finalized_height, head_root, checkpoint_hash, ts, valid_until, sig)
                VALUES (repeat('a',64), 'op.example.org', 'http://insecure.example.org', $1, 'lec-cloud-1', 'neon', 1, 0, $2, $3, 1, 2, $4)`, [
        Buffer.alloc(32),
        Buffer.alloc(32),
        Buffer.alloc(32),
        Buffer.alloc(64),
      ]),
      '23514',
      /check constraint/,
    );
    await db.query(
      `INSERT INTO public.peer_cards (node_id, operator_id, url, genesis_hash, chain_id, storage_backend, height, finalized_height, head_root, checkpoint_hash, ts, valid_until, sig)
       VALUES (repeat('a',64), 'op.example.org', 'https://node.example.org', $1, 'lec-cloud-1', 'neon', 10, 5, $2, $3, 100, 3500, $4)`,
      [Buffer.alloc(32), Buffer.alloc(32), Buffer.alloc(32), Buffer.alloc(64)],
    );
    await expectPgError(
      db.query(
        `INSERT INTO public.peer_cards (node_id, operator_id, url, genesis_hash, chain_id, storage_backend, height, finalized_height, head_root, checkpoint_hash, ts, valid_until, sig)
         VALUES (repeat('b',64), 'op.example.org', 'https://node.example.org', $1, 'lec-cloud-1', 'neon', 10, 5, $2, $3, 100, 9000, $4)`,
        [Buffer.alloc(32), Buffer.alloc(32), Buffer.alloc(32), Buffer.alloc(64)],
      ),
      '23514',
      /check constraint/, // TTL > 3600 rejected
    );
    await db.exec(`RESET ROLE`);
    await db.close();
  });
});
