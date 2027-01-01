/**
 * Phase 16D — BYOC miner LECBLK5 support (audit M-1):
 * `GET /v1/work` → `pending.masp_hex` → `encodeBlockWire(..., maspItems)` produces a
 * canonical `LECBLK5` block instead of an empty `LECBLK1`; malformed pending hex is
 * rejected with an explicit log line (never silently dropped).
 */
import { describe, expect, it } from 'vitest';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { ByocMiner, minerIdForAddress, parsePendingMaspHex, type ByocMinerOptions } from '../tools/byoc-miner';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const LECMA1_CREATE = new Uint8Array(fs.readFileSync(path.join(__dirname, 'fixtures/masp-v3/lecma1_create.bin')));
const hex = (b: Uint8Array): string => Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');

const GENESIS = 'aa'.repeat(32);
const PVK = 'bb'.repeat(32);
const TIP_HASH = '11'.repeat(32);
const NOW = 1_800_000_000;

function json(body: unknown, status = 200, headers: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'content-type': 'application/json', ...headers },
  });
}

function mockNode(pending: unknown) {
  const posted: Uint8Array[] = [];
  const workHeaders: Array<string | null> = [];
  const fetchImpl: ByocMinerOptions['fetchImpl'] = async (input, init) => {
    const url = new URL(input);
    if (url.pathname === '/health') {
      return json({
        ok: true,
        height: 0,
        finalized_height: 0,
        chain_id: 'lec-cloud-1',
        network_id: 1,
        genesis_hash: GENESIS,
        circuit_version: 3,
        pvk_sha256: PVK,
        qc_phase: 'bootstrap_5_7',
      });
    }
    if (url.pathname === '/v1/tip') {
      return json({
        height: 0,
        hash: TIP_HASH,
        prev_hash: '00'.repeat(32),
        timestamp: NOW - 10,
        note_root: '22'.repeat(32),
        nullifier_root: '33'.repeat(32),
        value_pools_root: '44'.repeat(32),
        turnstile_root: '55'.repeat(32),
        validator_set_root: '66'.repeat(32),
        note_tree_size: 0,
        nullifier_tree_size: 0,
        fee_step: 1,
        epoch: 0,
      });
    }
    if (url.pathname === '/v1/pow') {
      return json({
        ok: true,
        chain_id: 'lec-cloud-1',
        network_id: 1,
        genesis_hash: GENESIS,
        circuit_version: 3,
        height: 0,
        hash: TIP_HASH,
        timestamp: NOW - 10,
        next_height: 1,
        tip_target: String(1n << 52n),
        expected_target: String(1n << 52n),
        window: [],
      });
    }
    if (url.pathname === '/v1/work') {
      const hdrs = new Headers(init?.headers);
      workHeaders.push(hdrs.get('x-lec-miner-id'));
      return json({ ok: true, hash: TIP_HASH, next_height: 1, pending });
    }
    if (url.pathname === '/v1/block') {
      expect(init?.method).toBe('POST');
      expect(new Headers(init?.headers).get('content-type')).toBe('application/lec-block');
      const body = init?.body as Uint8Array;
      posted.push(body);
      return json({ ok: true, status: 'accepted' }, 202);
    }
    throw new Error(`unexpected URL ${input}`);
  };
  return { fetchImpl, posted, workHeaders };
}

function runMiner(fetchImpl: ByocMinerOptions['fetchImpl'], logs: string[]) {
  return new ByocMiner({
    nodes: ['https://node.example.org'],
    address: 'byoc-test-address',
    mode: 'low',
    maxBlocks: 1,
    baseIntervalMs: 0,
    fetchImpl,
    sleep: async () => {},
    now: () => NOW,
    logger: (l) => logs.push(l),
  }).run();
}

describe('Phase 16D — BYOC miner LECBLK5 (pending.masp_hex) packing', () => {
  it('parsePendingMaspHex validates magic/limits and never silently drops malformed items', () => {
    const itemHex = hex(LECMA1_CREATE);
    const ok = parsePendingMaspHex({ masp_hex: [itemHex] });
    expect(ok.ok).toBe(true);
    expect(ok.items).toHaveLength(1);
    expect(parsePendingMaspHex({})).toEqual({ ok: true, items: [] });
    expect(parsePendingMaspHex({ masp_hex: [] })).toEqual({ ok: true, items: [] });
    expect(parsePendingMaspHex(null)).toMatchObject({ ok: false, reason: 'pending_not_object' });
    expect(parsePendingMaspHex({ masp_hex: 'nope' })).toMatchObject({ ok: false, reason: 'masp_hex_not_array' });
    expect(parsePendingMaspHex({ masp_hex: ['zz'] })).toMatchObject({ ok: false, reason: 'invalid_masp_hex' });
    expect(parsePendingMaspHex({ masp_hex: ['aa'.repeat(10)] })).toMatchObject({ ok: false, reason: 'unknown_masp_magic' });
    expect(parsePendingMaspHex({ masp_hex: [itemHex, itemHex, itemHex] })).toMatchObject({ ok: false, reason: 'too_many_masp_items' });
  });

  it('minerIdForAddress is a deterministic 32-hex X-LEC-Miner-Id', () => {
    const id = minerIdForAddress('byoc-test-address');
    expect(id).toMatch(/^[0-9a-f]{32}$/);
    expect(minerIdForAddress('byoc-test-address')).toBe(id);
    expect(minerIdForAddress('other')).not.toBe(id);
  });

  it('GET /v1/work with pending.masp_hex ⇒ POSTs a canonical LECBLK5 block with the item', async () => {
    const { fetchImpl, posted, workHeaders } = mockNode({ masp_hex: [hex(LECMA1_CREATE)] });
    const logs: string[] = [];
    const res = await runMiner(fetchImpl, logs);
    expect(res.mined).toBe(1);
    expect(workHeaders).toEqual([minerIdForAddress('byoc-test-address')]);
    expect(posted).toHaveLength(1);
    const wire = posted[0]!;
    expect(new TextDecoder().decode(wire.slice(0, 7))).toBe('LECBLK5');
    const dv = new DataView(wire.buffer, wire.byteOffset, wire.byteLength);
    expect(wire[7 + 316]).toBe(1);
    expect(dv.getUint32(7 + 316 + 1, true)).toBe(LECMA1_CREATE.length);
    expect(hex(wire.slice(7 + 316 + 1 + 4, 7 + 316 + 1 + 4 + LECMA1_CREATE.length))).toBe(hex(LECMA1_CREATE));
    expect(dv.getUint32(wire.length - 4, true)).toBe(wire.length);
    expect(logs.some((l) => l.startsWith('accepted:'))).toBe(true);
  });

  it('empty pending.masp_hex ⇒ keeps emitting the canonical empty LECBLK1 block', async () => {
    const { fetchImpl, posted } = mockNode({ masp_hex: [] });
    const logs: string[] = [];
    const res = await runMiner(fetchImpl, logs);
    expect(res.mined).toBe(1);
    const wire = posted[0]!;
    expect(new TextDecoder().decode(wire.slice(0, 7))).toBe('LECBLK1');
    expect(wire.length).toBe(7 + 316 + 1 + 4);
  });

  it('malformed pending.masp_hex is rejected with an explicit log and falls back to LECBLK1 (no silent drop)', async () => {
    const { fetchImpl, posted } = mockNode({ masp_hex: ['deadbeef'] });
    const logs: string[] = [];
    const res = await runMiner(fetchImpl, logs);
    expect(res.mined).toBe(1);
    expect(logs.some((l) => l.includes('pending.masp_hex rejected (unknown_masp_magic)'))).toBe(true);
    expect(new TextDecoder().decode(posted[0]!.slice(0, 7))).toBe('LECBLK1');
  });
});
