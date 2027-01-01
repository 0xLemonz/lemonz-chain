/**
 * Phase 14C live-fix regression suite — `masp_pending` wired into `GET /v1/work` +
 * `lec-cloud-miner` (`LECBLK5`) + the public `GET /v1/masp/assets` registry.
 *
 * Covers:
 *  1. `GET /v1/work` returns `pending.masp_hex` / `masp_count` for verified queued MASP
 *     v3 items (`LECMA1 CREATE_ASSET`, `LECS3`) while keeping the legacy `public_hex` /
 *     `shielded_hex` / `shielded_mints_hex` fields intact.
 *  2. `cloud-miner.parseWorkBody` parses `pending.masp_hex` (≤ `MAX_MASP_PROOFS_PER_BLOCK`
 *     = 2, strict magic/parse) and ignores non-hex / oversized / unknown-magic entries;
 *     `runMinerTick` encodes a canonical `LECBLK5` block from `pending.masp_hex` and
 *     `ChainDO` admits it: `masp_pending_count` 1 → 0, `masp_asset_count` 0 → 1.
 *  3. `GET /v1/masp/assets`: empty before any block, populated after `LECBLK5` admits the
 *     `LECMA1 CREATE_ASSET` — public turnstile metadata only (zero owner-key/note leak).
 *  4. Reorg / reject safety: an orphaned MASP item is re-queued with its reservations,
 *     and a rejected `LECBLK5` block leaves `masp_pending` + `masp_pending_cm` +
 *     `pending_shielded_nullifiers` intact.
 */
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { beforeAll, describe, expect, it } from 'vitest';

import {
  handleRequest,
  resetAllIsolateState,
  resetCutoverCacheForTest,
  type WorkerEnv,
} from '../src/worker';
import { InMemoryEdgeCache, InProcessDoNamespace, makeTestDo, type TestDo } from './helpers/node-sql';
import { headerForTip, mineHeader, bytes32 } from './helpers/block-builder';
import { compileGateWasm } from './helpers/groth16-fixtures';
import { encodeBlockWire, encodeLightPowHeader, lwma1NextTarget } from '../src/light-pow';
import {
  LECMA1_MEDIA_TYPE,
  LECS3_MEDIA_TYPE,
  ShieldedV3Verifier,
  parseLecma1,
  parseLecs3,
} from '../src/shielded-v3';
import {
  buildCandidateHeader,
  deriveNonceBase,
  parseWorkBody,
  runMinerTick,
  solveBounded,
  tickIdFor,
} from '../src/cloud-miner';
import { okWorkHeaders, jsonRes, signCard, workBody } from './helpers/peer-cards';
import type { SelectorPins } from '../src/peer-selector';
import { countNctLeavesBySource } from '../src/nct';
import { sha256, toBlob, toHex, utf8Encode } from '../src/crypto';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const FIX_DIR = path.resolve(HERE, '../../../crates/lec-groth16-shielded/fixtures');
const V3_GATE_PATH = path.resolve(HERE, '../wasm/lec_groth16_gate_v3.wasm');
const V3_LOCAL_FIX = path.resolve(HERE, 'fixtures/masp-v3');
const NOW = 1_800_000_000;
const ORIGIN = 'https://lec.example.org';
const FAUCET_SEED_HEX = '11'.repeat(32);
const MINER_ID = '0123456789abcdef';
const MINER_SEED = new Uint8Array(32).fill(0x42);
const PAYOUT = 'zu1maspworkminer';
const LEC_UNIT = 100_000_000n;

const lecma1Create = new Uint8Array(fs.readFileSync(path.join(V3_LOCAL_FIX, 'lecma1_create.bin')));
const lecma1Meta = JSON.parse(fs.readFileSync(path.join(V3_LOCAL_FIX, 'meta.json'), 'utf8')) as {
  creator_pubkey_hex: string;
  asset_id_hex: string;
  create_digest_hex: string;
  lecma1_txid_hex: string;
  genesis_hash_hex: string;
  name: string;
  symbol: string;
  decimals: number;
  max_supply: string;
  creation_salt_hex: string;
  creator_seed_hex: string;
};
const lecs3TransferLec = new Uint8Array(fs.readFileSync(path.join(FIX_DIR, 'lecs3_k2_transfer_lec.bin')));
const lecm3Faucet = new Uint8Array(fs.readFileSync(path.join(FIX_DIR, 'lecm3_faucet.bin')));

let wasmModuleV1: WebAssembly.Module;
let wasmModuleV3: WebAssembly.Module;

beforeAll(async () => {
  wasmModuleV1 = await compileGateWasm();
  const v3Bytes = new Uint8Array(fs.readFileSync(V3_GATE_PATH));
  wasmModuleV3 = await WebAssembly.compile(v3Bytes as unknown as BufferSource);
  await ShieldedV3Verifier.create(wasmModuleV3);
});

// ───────────────────────────── harness ─────────────────────────────

interface Node {
  tdo: TestDo;
  doObj: TestDo['doObj'];
  env: WorkerEnv;
  now: { value: number };
}

async function makeNode(): Promise<Node> {
  resetAllIsolateState();
  resetCutoverCacheForTest();
  const tdo = await makeTestDo(
    {
      CHAIN_ID: 'lec-cloud-1',
      NETWORK_ID: '1',
      TESTNET_FAUCET_ENABLED: '1',
      FAUCET_SIGNING_KEY: FAUCET_SEED_HEX,
    },
    NOW,
  );
  const meta = tdo.doObj.readMeta();
  const namespace = new InProcessDoNamespace(tdo.doObj);
  const env: WorkerEnv = {
    CHAIN_DO: namespace,
    GENESIS_HASH: meta.genesis_hash,
    CHAIN_ID: 'lec-cloud-1',
    NETWORK_ID: '1',
    CIRCUIT_VERSION: '3',
    PVK_SHA256: meta.pvk_sha256,
    NODE_ID: 'abc12345deadbeef',
    LEC_STORAGE: 'do',
    EDGE_CACHE: new InMemoryEdgeCache(),
    LOGGER: { log: () => undefined },
    NOW: () => tdo.now.value,
    TESTNET_FAUCET_ENABLED: '1',
    FAUCET_SIGNING_KEY: FAUCET_SEED_HEX,
    GATE_WASM_MODULE: wasmModuleV1,
    GATE_V3_WASM_MODULE: wasmModuleV3,
  };
  return { tdo, doObj: tdo.doObj, env, now: tdo.now };
}

async function httpJson(
  method: 'GET' | 'POST',
  p: string,
  body: Uint8Array | string | undefined,
  headers: Record<string, string>,
  env: WorkerEnv,
): Promise<{ status: number; body: Record<string, any> | null; text: string }> {
  const init: RequestInit = { method, headers: { ...headers } };
  if (body !== undefined) init.body = body as unknown as BodyInit;
  const res = await handleRequest(new Request(`${ORIGIN}${p}`, init), env);
  const text = await res.text();
  let parsed: Record<string, any> | null = null;
  try {
    parsed = text ? (JSON.parse(text) as Record<string, any>) : null;
  } catch {
    parsed = null;
  }
  return { status: res.status, body: parsed, text };
}

async function submitV3(node: Node, bytes: Uint8Array, media: string) {
  return httpJson('POST', '/v1/submit', bytes, { 'content-type': media }, node.env);
}

async function getWork(node: Node, minerId = MINER_ID) {
  return httpJson('GET', '/v1/work', undefined, { 'x-lec-miner-id': minerId }, node.env);
}

async function getMaspAssets(node: Node) {
  return httpJson('GET', '/v1/masp/assets', undefined, {}, node.env);
}

function count(sql: TestDo['sql'], table: string, where = '1=1'): number {
  const r = sql.db.prepare(`SELECT COUNT(*) AS c FROM ${table} WHERE ${where}`).get() as { c: number } | undefined;
  return Number(r?.c ?? 0);
}

function seedAnchor(node: Node, anchorHex: string): void {
  node.tdo.sql.exec(
    `INSERT INTO valid_anchors (anchor, height, tree_size) VALUES (?1, 0, 0) ON CONFLICT(anchor) DO NOTHING`,
    anchorHex.toLowerCase(),
  );
}

function seedMintedPool(node: Node, values: bigint[]): void {
  values.forEach((v, i) => {
    const cm = sha256(utf8Encode(`v3-seed-mint-cm-${i}`));
    const rec = new Uint8Array(144);
    node.tdo.sql.exec(
      `INSERT INTO shielded_minted (cm, height, mint_index, block_hash, value_lem, nonce, faucet_pk, record, received_at)
       VALUES (?1, 0, ?2, ?3, ?4, ?5, ?6, ?7, ?8)`,
      toBlob(cm),
      i,
      toBlob(sha256(utf8Encode(`v3-seed-block-${i}`))),
      Number(v),
      `v3seed-${i}`,
      toBlob(new Uint8Array(32)),
      toBlob(rec),
      0,
    );
  });
}

/** Seed the CREATE_ASSET fee-bundle anchors + 10 LEC legacy pool so LECMA1 CREATE is valid. */
const lecma1FeeBundle = (parseLecma1(lecma1Create).body as { feeBundle: Uint8Array }).feeBundle;

function seedCreateFixture(node: Node): void {
  const fee = parseLecs3(lecma1FeeBundle);
  for (const a of fee.actions) seedAnchor(node, toHex(a.anchor));
  seedMintedPool(node, [10n * LEC_UNIT]);
}

/** Mine a real `LECBLK5` block carrying `maspItems` straight through the edge `/v1/block`. */
async function mineNextMasp(node: Node, maspItems: Uint8Array[]) {
  const win = node.doObj.getPowWindow();
  const tip = win.tip;
  node.now.value = Math.max(node.now.value + 60, win.tip.timestamp + 1);
  const expectedTarget = lwma1NextTarget(BigInt(win.tip.tip_target), win.window.map((r) => BigInt(r.timestamp)));
  const header = headerForTip(tip, {
    networkId: win.chain.network_id,
    circuitVersion: win.chain.circuit_version,
    target: expectedTarget,
    timestamp: BigInt(Math.max(tip.timestamp + 1, node.now.value)),
    minerPk: bytes32('miner'),
    payoutAddrHash: bytes32('payout'),
  });
  const mined = await mineHeader(header, { genesisHash: win.chain.genesis_hash, chainId: win.chain.chain_id });
  const wire = encodeBlockWire(mined.header, [], [], [], [], maspItems);
  return httpJson('POST', '/v1/block', wire, { 'content-type': 'application/lec-block' }, node.env);
}

/** Find a tick where the real 2^52 target yields a solution within the 96-hash budget. */
function findWinningTick(node: Node, workJson: Record<string, unknown>): number {
  const base = parseWorkBody(workJson, NOW);
  const meta = node.doObj.readMeta();
  for (let i = 0; i < 6000; i++) {
    const nowSec = NOW + i * 60;
    const header = buildCandidateHeader(base, { address: PAYOUT, nowSec });
    const res = solveBounded({
      maxHashes: 96,
      deadlineMs: 6,
      nonceBase: deriveNonceBase(MINER_SEED, base.height, base.hash, tickIdFor(nowSec)),
      nowMs: () => 0,
      solveStartMs: 0,
      targetU256: header.target << 192n,
      headerBytes: encodeLightPowHeader(header),
      domain: { genesisHash: meta.genesis_hash, chainId: meta.chain_id },
    });
    if (res.found) return nowSec;
  }
  throw new Error('could not find a winning tick within 6000 candidates');
}

// ═════════════════════════════ 1) parseWorkBody — pending.masp_hex ═════════════════════════════

describe('Phase 14C — cloud-miner parses pending.masp_hex safely (cap 2, strict magic/parse)', () => {
  it('accepts LECMA1 / LECS3 / LECM3 hex items and enforces MAX_MASP_PROOFS_PER_BLOCK = 2', () => {
    const hex = (b: Uint8Array) => toHex(b);
    const w = parseWorkBody(
      workBody(NOW, {
        pending: {
          public_hex: [],
          shielded_hex: [],
          shielded_mints_hex: [],
          masp_hex: [hex(lecma1Create), hex(lecs3TransferLec), hex(lecm3Faucet)],
        },
      }),
      NOW,
    );
    expect(w.pendingMasp).toHaveLength(2);
    expect(toHex(w.pendingMasp![0]!)).toBe(hex(lecma1Create));
    expect(toHex(w.pendingMasp![1]!)).toBe(hex(lecs3TransferLec));
    // each kind is independently accepted
    const single = parseWorkBody(workBody(NOW, { pending: { masp_hex: [hex(lecm3Faucet)] } }), NOW);
    expect(single.pendingMasp).toHaveLength(1);
    expect(toHex(single.pendingMasp![0]!)).toBe(hex(lecm3Faucet));
  });

  it('ignores non-hex / odd-length / oversized / unknown-magic / malformed entries without throwing', () => {
    const bad: unknown[] = [
      'not-hex',
      'abc', // odd length
      '00'.repeat(16), // unknown magic
      '00'.repeat(4097), // 4097 B > LECMA1_MAX_BYTES
      '',
      null,
      42,
      toHex(lecma1Create).slice(0, -2), // truncated LECMA1 (invalid total_len trailer)
    ];
    const w = parseWorkBody(workBody(NOW, { pending: { masp_hex: bad } }), NOW);
    expect(w.pendingMasp).toBeUndefined();
    // bad entries before a good one are skipped, the valid item is still packed
    const mixed = parseWorkBody(
      workBody(NOW, { pending: { masp_hex: ['zzzz', '0xdead', toHex(lecma1Create)] } }),
      NOW,
    );
    expect(mixed.pendingMasp).toHaveLength(1);
    expect(toHex(mixed.pendingMasp![0]!)).toBe(toHex(lecma1Create));
    // legacy pending fields keep working alongside masp_hex
    const legacy = parseWorkBody(
      workBody(NOW, { pending: { public_hex: [], shielded_hex: [], shielded_mints_hex: [], masp_hex: [] } }),
      NOW,
    );
    expect(legacy.pendingMasp).toBeUndefined();
  });
});

// ═════════════════════════════ 2) GET /v1/work pending.masp_hex ═════════════════════════════

describe('Phase 14C — GET /v1/work exposes verified pending.masp_hex (+ legacy pending fields intact)', () => {
  it('empty before any submission; returns queued LECMA1 CREATE_ASSET + LECS3 items with pending.masp_hex', async () => {
    const node = await makeNode();
    // Before any submission: pending.masp_hex is present and empty, legacy fields intact.
    const w0 = await getWork(node);
    expect(w0.status, JSON.stringify(w0.body)).toBe(200);
    expect(w0.body?.pending).toMatchObject({
      public_hex: [],
      shielded_hex: [],
      shielded_mints_hex: [],
      masp_hex: [],
      masp_count: 0,
    });
    expect(w0.body?.pending?.public_hex).toEqual([]);
    expect(Array.isArray(w0.body?.pending?.public_count)).toBe(false);

    // Queue LECMA1 CREATE_ASSET (the live `YY` token flow).
    seedCreateFixture(node);
    const sub1 = await submitV3(node, lecma1Create, LECMA1_MEDIA_TYPE);
    expect(sub1.status, JSON.stringify(sub1.body)).toBe(202);
    expect(sub1.body?.txid).toBe(lecma1Meta.lecma1_txid_hex);
    // Queue a second verified MASP item (LECS3 TRANSFER) — oldest first, both offered.
    seedAnchor(node, toHex(parseLecs3(lecs3TransferLec).actions[0]!.anchor));
    const sub2 = await submitV3(node, lecs3TransferLec, LECS3_MEDIA_TYPE);
    expect(sub2.status, JSON.stringify(sub2.body)).toBe(202);

    // Fresh edge cache: the 2 s work cache from the first call must not mask the queue.
    node.env.EDGE_CACHE = new InMemoryEdgeCache();
    const w1 = await getWork(node, 'fedcba9876543210');
    expect(w1.status, JSON.stringify(w1.body)).toBe(200);
    const maspHex: string[] = w1.body?.pending?.masp_hex;
    expect(Array.isArray(maspHex)).toBe(true);
    expect(w1.body?.pending?.masp_count).toBe(2);
    expect(maspHex).toHaveLength(2);
    // oldest first (equal received_at ⇒ txid ASC tie-break): both queued items offered.
    expect([...maspHex].sort()).toEqual([toHex(lecma1Create), toHex(lecs3TransferLec)].sort());
    // Legacy pending arrays remain present (never dropped).
    expect(Array.isArray(w1.body?.pending?.public_hex)).toBe(true);
    expect(Array.isArray(w1.body?.pending?.shielded_hex)).toBe(true);
    expect(Array.isArray(w1.body?.pending?.shielded_mints_hex)).toBe(true);
    // The miner's own validator accepts the body end-to-end.
    const parsed = parseWorkBody(w1.body, NOW);
    expect(parsed.pendingMasp).toHaveLength(2);
    expect(parsed.pendingMasp!.map((b) => toHex(b)).sort()).toEqual(maspHex.slice().sort());
  });
});

// ═════════════════════════════ 3) miner LECBLK5 → ChainDO admit ═════════════════════════════

describe('Phase 14C — cloud-miner packs pending.masp_hex into LECBLK5 → masp_pending 1→0, masp_asset 0→1', () => {
  it('runMinerTick submits a canonical LECBLK5 block and ChainDO admits the LECMA1 CREATE_ASSET', async () => {
    const node = await makeNode();
    seedCreateFixture(node);
    expect((await submitV3(node, lecma1Create, LECMA1_MEDIA_TYPE)).status).toBe(202);
    expect(count(node.tdo.sql, 'masp_pending', `verified = 1`)).toBe(1);
    expect(count(node.tdo.sql, 'masp_assets')).toBe(0);
    expect(node.doObj.getWorkView().pending.masp_hex).toEqual([toHex(lecma1Create)]);

    // Capture the live work JSON from GET /v1/work (fresh cache).
    node.env.EDGE_CACHE = new InMemoryEdgeCache();
    const w = await getWork(node);
    expect(w.status, JSON.stringify(w.body)).toBe(200);
    expect(w.body?.pending?.masp_hex).toEqual([toHex(lecma1Create)]);
    const workJson = w.body!;

    // Find a tick where the real 2^52 target yields a 96-hash solution.
    const winSec = findWinningTick(node, workJson);
    node.now.value = winSec;

    const meta = node.doObj.readMeta();
    const card = await signCard({
      overrides: {
        url: ORIGIN,
        genesis_hash: meta.genesis_hash,
        chain_id: 'lec-cloud-1',
        pvk_sha256: meta.pvk_sha256,
        ts: winSec - 10,
        valid_until: winSec + 600,
      },
      now: winSec,
    });
    const pins: SelectorPins = {
      genesisHash: meta.genesis_hash,
      chainId: 'lec-cloud-1',
      networkId: 1,
      pvkSha256: meta.pvk_sha256,
      circuitVersion: 3,
    };
    let postedWire: Uint8Array | null = null;
    const fetchImpl = async (url: string, init?: RequestInit): Promise<Response> => {
      if (url.endsWith('/v1/work')) return jsonRes(workJson, { headers: okWorkHeaders() });
      if (url.endsWith('/v1/block')) {
        const body = init!.body as Uint8Array | BodyInit;
        const wire =
          body instanceof Uint8Array
            ? new Uint8Array(body)
            : new Uint8Array(await new Response(body).arrayBuffer());
        postedWire = wire;
        return handleRequest(new Request(url, init), node.env);
      }
      throw new Error(`unexpected ${init?.method ?? 'GET'} ${url}`);
    };
    const tick = await runMinerTick({
      pins,
      cards: [card],
      minerId: MINER_ID,
      seed: MINER_SEED,
      payoutAddress: PAYOUT,
      nowSec: winSec,
      nowMs: () => 0,
      fetchImpl,
    });
    expect(tick.outcome, JSON.stringify(tick)).toBe('submitted');
    expect(tick.hash).toBeDefined();
    expect(postedWire).not.toBeNull();
    // The posted wire is a canonical LECBLK5 block carrying the LECMA1 item.
    expect(new TextDecoder().decode(postedWire!.slice(0, 7))).toBe('LECBLK5');

    // ChainDO admitted the block: masp_pending 1 → 0, masp_asset_count 0 → 1.
    expect(node.doObj.readMeta().tip_height).toBe(1);
    expect(count(node.tdo.sql, 'masp_pending', `verified = 1`)).toBe(0);
    expect(count(node.tdo.sql, 'masp_pending_cm')).toBe(0);
    expect(count(node.tdo.sql, 'pending_shielded_nullifiers')).toBe(0);
    expect(count(node.tdo.sql, 'masp_assets')).toBe(1);
    expect(count(node.tdo.sql, 'masp_value_pools')).toBe(1);
    expect(count(node.tdo.sql, 'masp_burns', `kind = 'fee'`)).toBe(1);
    expect(count(node.tdo.sql, 'masp_txs', `kind = 'create' AND txid_hex = '${lecma1Meta.lecma1_txid_hex}'`)).toBe(1);
    expect(countNctLeavesBySource(node.tdo.sql).masp_tx).toBe(2);
    const asset = node.doObj.maspAssetRow(lecma1Meta.asset_id_hex);
    expect(asset).not.toBeNull();
    expect(asset!.symbol).toBe('LEMON');
    expect(asset!.created_height).toBe(1);
    // The work list is now empty (no pending MASP items left).
    expect(node.doObj.getWorkView().pending.masp_hex).toEqual([]);

    // ---- GET /v1/masp/assets — populated public turnstile view, zero owner leakage ----
    const assetsRes = await getMaspAssets(node);
    expect(assetsRes.status, JSON.stringify(assetsRes.body)).toBe(200);
    expect(assetsRes.body?.count).toBe(1);
    expect(assetsRes.body?.pending_count).toBe(0);
    const list = assetsRes.body?.assets as Array<Record<string, unknown>>;
    expect(list).toHaveLength(1);
    expect(list[0]).toEqual({
      asset_id: lecma1Meta.asset_id_hex,
      symbol: lecma1Meta.symbol,
      name: lecma1Meta.name,
      decimals: lecma1Meta.decimals,
      total_supply: '0',
      max_supply: lecma1Meta.max_supply,
      mint_enabled: true,
      created_height: 1,
      txid: lecma1Meta.lecma1_txid_hex,
    });
    expect(Object.keys(list[0]!).sort()).toEqual(
      ['asset_id', 'created_height', 'decimals', 'max_supply', 'mint_enabled', 'name', 'symbol', 'total_supply', 'txid'].sort(),
    );
    // Zero private owner / note / seed leakage anywhere in the public response.
    for (const forbidden of [
      lecma1Meta.creator_pubkey_hex,
      lecma1Meta.creator_seed_hex,
      lecma1Meta.creation_salt_hex,
      lecma1Meta.create_digest_hex,
      'creator_ot_pk',
      'mint_authority_pk',
      'seed_hex',
      'creation_salt',
      'metadata_hash',
      'note',
    ]) {
      expect(assetsRes.text.toLowerCase()).not.toContain(forbidden.toLowerCase());
    }
  });

  it('GET /v1/masp/assets is honestly empty before any block (pending_count is a count only)', async () => {
    const node = await makeNode();
    const empty = await getMaspAssets(node);
    expect(empty.status, JSON.stringify(empty.body)).toBe(200);
    expect(empty.body).toMatchObject({ ok: true, assets: [], count: 0, pending_count: 0 });

    seedCreateFixture(node);
    expect((await submitV3(node, lecma1Create, LECMA1_MEDIA_TYPE)).status).toBe(202);
    const beforeMine = await getMaspAssets(node);
    expect(beforeMine.status).toBe(200);
    expect(beforeMine.body).toMatchObject({ ok: true, assets: [], count: 0, pending_count: 1 });
    // Pending count leaks nothing about the queued item (no txid / asset_id / owner).
    expect(beforeMine.text).not.toContain(lecma1Meta.lecma1_txid_hex);
    expect(beforeMine.text).not.toContain(lecma1Meta.asset_id_hex);
    expect(beforeMine.text).not.toContain(lecma1Meta.creator_pubkey_hex);
  });
});

// ═════════════════════════════ 4) reject + reorg safety ═════════════════════════════

describe('Phase 14C — LECBLK5 reject + reorg requeue keep masp_pending reservations intact', () => {
  it('a rejected LECBLK5 block leaves masp_pending + masp_pending_cm + pending_shielded_nullifiers untouched', async () => {
    const node = await makeNode();
    seedCreateFixture(node);
    expect((await submitV3(node, lecma1Create, LECMA1_MEDIA_TYPE)).status).toBe(202);
    expect(count(node.tdo.sql, 'masp_pending', `verified = 1`)).toBe(1);
    expect(count(node.tdo.sql, 'masp_pending_cm')).toBe(2);
    expect(count(node.tdo.sql, 'pending_shielded_nullifiers')).toBe(1);

    // Build a structurally valid LECBLK5 wire, then corrupt its trailer ⇒ parse reject 400.
    const win = node.doObj.getPowWindow();
    const tip = win.tip;
    node.now.value = Math.max(node.now.value + 60, win.tip.timestamp + 1);
    const expectedTarget = lwma1NextTarget(BigInt(win.tip.tip_target), win.window.map((r) => BigInt(r.timestamp)));
    const header = headerForTip(tip, {
      networkId: win.chain.network_id,
      circuitVersion: win.chain.circuit_version,
      target: expectedTarget,
      timestamp: BigInt(Math.max(tip.timestamp + 1, node.now.value)),
      minerPk: bytes32('miner'),
      payoutAddrHash: bytes32('payout'),
    });
    const mined = await mineHeader(header, { genesisHash: win.chain.genesis_hash, chainId: win.chain.chain_id });
    const goodWire = encodeBlockWire(mined.header, [], [], [], [], [lecma1Create]);
    const badWire = goodWire.slice();
    badWire[badWire.length - 1] = badWire[badWire.length - 1]! ^ 0xff;
    const rej = await httpJson('POST', '/v1/block', badWire, { 'content-type': 'application/lec-block' }, node.env);
    expect(rej.status).toBe(400);
    expect(rej.body?.error?.lec_code).toBe('E-1103');
    expect(node.doObj.readMeta().tip_height).toBe(0);
    // Pending row + every reservation survived the reject.
    expect(count(node.tdo.sql, 'masp_pending', `verified = 1`)).toBe(1);
    expect(count(node.tdo.sql, 'masp_pending_cm')).toBe(2);
    expect(count(node.tdo.sql, 'pending_shielded_nullifiers')).toBe(1);
    expect(node.doObj.getWorkView().pending.masp_hex).toEqual([toHex(lecma1Create)]);
  });

  it('a reorg that orphans a LECBLK5 block rolls MASP state back and re-queues the item (includable again)', async () => {
    const A = await makeNode();
    seedCreateFixture(A);
    expect((await submitV3(A, lecma1Create, LECMA1_MEDIA_TYPE)).status).toBe(202);
    expect((await mineNextMasp(A, [lecma1Create])).status).toBe(202);
    expect(A.doObj.readMeta().tip_height).toBe(1);
    expect(count(A.tdo.sql, 'masp_assets')).toBe(1);
    expect(count(A.tdo.sql, 'masp_pending')).toBe(0);

    // Node B: independent chain with the same genesis, 2 empty blocks (heavier than A's 1 block).
    resetAllIsolateState();
    const B = await makeNode();
    expect(B.doObj.readMeta().genesis_hash).toBe(A.doObj.readMeta().genesis_hash);
    expect((await mineNextMasp(B, [])).status).toBe(202);
    expect((await mineNextMasp(B, [])).status).toBe(202);
    expect(B.doObj.readMeta().tip_height).toBe(2);

    resetCutoverCacheForTest();
    resetAllIsolateState();
    const sync = A.doObj.syncBranch(B.doObj.getSyncBlocks(), A.now.value + 500);
    expect(sync.ok).toBe(true);
    expect(sync.action).toBe('reorged');
    expect(sync.height).toBe(2);

    // MASP v3 tables rolled back to the pre-block state…
    expect(count(A.tdo.sql, 'masp_assets')).toBe(0);
    expect(count(A.tdo.sql, 'masp_value_pools')).toBe(0);
    expect(count(A.tdo.sql, 'masp_txs')).toBe(0);
    expect(count(A.tdo.sql, 'masp_burns')).toBe(0);
    // …and the orphaned LECMA1 item is re-queued with its reservations, offered by /v1/work.
    expect(count(A.tdo.sql, 'masp_pending', `verified = 1 AND kind = 'lecma1'`)).toBe(1);
    expect(count(A.tdo.sql, 'masp_pending_cm')).toBe(2);
    expect(count(A.tdo.sql, 'pending_shielded_nullifiers')).toBe(1);
    expect(A.doObj.getWorkView().pending.masp_hex).toEqual([toHex(lecma1Create)]);

    // The re-queued item is fully includable again: re-mine it in block #3.
    const remine = await mineNextMasp(A, [lecma1Create]);
    expect(remine.status, JSON.stringify(remine.body)).toBe(202);
    expect(A.doObj.readMeta().tip_height).toBe(3);
    expect(count(A.tdo.sql, 'masp_assets')).toBe(1);
    expect(count(A.tdo.sql, 'masp_pending', `verified = 1`)).toBe(0);
    expect(count(A.tdo.sql, 'masp_pending_cm')).toBe(0);
    expect(count(A.tdo.sql, 'pending_shielded_nullifiers')).toBe(0);
    expect(count(A.tdo.sql, 'nct_leaves')).toBe(2);
  });
});
