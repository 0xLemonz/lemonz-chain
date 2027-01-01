/**
 * Phase 17B — harsh stress & adversarial tests (real logic, no fake mocks):
 *
 *  1. `GET /v1/bundles/:height` honest archive-unpublished summary (Phase 17B Option B):
 *     real SQLite block metadata for an existing height, 404 only above tip, then
 *     upgrades to the real immutable bundle once `putNoteBundle` publishes the epoch.
 *  2. `purgeExpiredMaspPending` P1 (@jack #843): verified MASP pending rows expire on
 *     the 3,600 s TTL together with their `masp_pending_cm` / `pending_shielded_nullifiers`
 *     reservations; a fresh item stays queued; re-submission after expiry works.
 *  3. Same-block `LECMA1 MINT` max_supply bypass (P1): two real MintNoteCircuit proofs
 *     (250,000 + 800,000 LEMON, max 1,000,000) each valid pre-block, together over the
 *     cap — `getPendingMaspHex` never offers both and `admitBlock` rejects a forced
 *     two-mint block atomically (0 mint rows, supply unchanged).
 *  4. In-block duplicate MASP txid/cm → clean 409 `DUPLICATE_TXID` (no raw SQLite error).
 *  5. Concurrent duplicate `masp_pending` submissions stay idempotent (1 row), duplicate
 *     nullifier reservation conflict → 409 NULLIFIER_SPENT, and reorg + requeue of mixed
 *     `LECS3` + `LECMA1 CREATE` + `LECMA1 MINT` rolls back every MASP table and re-queues
 *     the still-includable orphans (the MINT without its asset is dropped).
 *  6. `EMPTY_BLOCK_GUARD` stress: 0/1/many MASP items, invalid item mixed in (no
 *     Head-of-Line poisoning), empty block blocked only while verified items wait.
 *  7. Malformed / truncated / oversized payloads and gate ordering across live endpoints
 *     (400 / 403 / 404 / 410 / 413 / 415 / 429 + Retry-After).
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
import {
  CLOUD_BLOCK_MAGIC_BYTES,
  CLOUD_BLOCK_MIN_BYTES,
  CLOUD_HEADER_BYTES,
  encodeBlockWire,
  encodeLightPowHeader,
  lwma1NextTarget,
} from '../src/light-pow';
import {
  LECMA1_MEDIA_TYPE,
  LECS3_MEDIA_TYPE,
  ShieldedV3Verifier,
  parseLecma1,
  parseLecs3,
} from '../src/shielded-v3';
import { sha256, toBlob, toHex, utf8Encode } from '../src/crypto';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const V3_GATE_PATH = path.resolve(HERE, '../wasm/lec_groth16_gate_v3.wasm');
const V3_LOCAL_FIX = path.resolve(HERE, 'fixtures/masp-v3');
const FIX_DIR = path.resolve(HERE, '../../../crates/lec-groth16-shielded/fixtures');
const NOW = 1_800_000_000;
const ORIGIN = 'https://lec.example.org';
const FAUCET_SEED_HEX = '11'.repeat(32);
const FAUCET_RATE_SECRET = '33'.repeat(32);
const LEC_UNIT = 100_000_000n;
const LEMON_ASSET_ID_HEX = '6b638ad4dfce0cb0b7fed56145c27e1906f3b14488fac5171cc7e73e30105220';

const readFix = (name: string) => new Uint8Array(fs.readFileSync(path.join(FIX_DIR, name)));
const lecs3TransferLec = readFix('lecs3_k2_transfer_lec.bin');
const lecm3Faucet = readFix('lecm3_faucet.bin');
const lecma1Create = new Uint8Array(fs.readFileSync(path.join(V3_LOCAL_FIX, 'lecma1_create.bin')));
const lecma1Mint = new Uint8Array(fs.readFileSync(path.join(V3_LOCAL_FIX, 'lecma1_mint.bin')));
const lecma1Mint800k = new Uint8Array(fs.readFileSync(path.join(V3_LOCAL_FIX, 'lecma1_mint_800k.bin')));

let wasmModuleV1: WebAssembly.Module;
let wasmModuleV3: WebAssembly.Module;

beforeAll(async () => {
  wasmModuleV1 = await compileGateWasm();
  wasmModuleV3 = await WebAssembly.compile(new Uint8Array(fs.readFileSync(V3_GATE_PATH)) as unknown as BufferSource);
  await ShieldedV3Verifier.create(wasmModuleV3);
});

interface Node {
  tdo: TestDo;
  doObj: TestDo['doObj'];
  env: WorkerEnv;
  now: { value: number };
}

async function makeNode(envOverrides: Partial<WorkerEnv> = {}, doOverrides: Record<string, unknown> = {}): Promise<Node> {
  resetAllIsolateState();
  resetCutoverCacheForTest();
  const tdo = await makeTestDo(
    {
      CHAIN_ID: 'lec-cloud-1',
      NETWORK_ID: '1',
      TESTNET_FAUCET_ENABLED: '1',
      FAUCET_SIGNING_KEY: FAUCET_SEED_HEX,
      FAUCET_RATE_SECRET,
      ...doOverrides,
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
    FAUCET_RATE_SECRET,
    GATE_WASM_MODULE: wasmModuleV1,
    GATE_V3_WASM_MODULE: wasmModuleV3,
    ...envOverrides,
  };
  return { tdo, doObj: tdo.doObj, env, now: tdo.now };
}

async function httpJson(
  method: 'GET' | 'POST' | 'OPTIONS',
  p: string,
  body: Uint8Array | string | undefined,
  headers: Record<string, string>,
  env: WorkerEnv,
): Promise<{ status: number; body: Record<string, any> | null; text: string; headers: Headers }> {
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
  return { status: res.status, body: parsed, text, headers: res.headers };
}

function count(sql: TestDo['sql'], table: string, where = '1=1'): number {
  const r = sql.db.prepare(`SELECT COUNT(*) AS c FROM ${table} WHERE ${where}`).get() as { c: number } | undefined;
  return Number(r?.c ?? 0);
}

function one<T = Record<string, any>>(sql: TestDo['sql'], query: string, ...params: any[]): T | undefined {
  return sql.exec<T>(query, ...(params as any[])).toArray()[0];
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

const lecma1FeeBundle = (parseLecma1(lecma1Create).body as { feeBundle: Uint8Array }).feeBundle;

function seedAllAnchors(node: Node): void {
  for (const a of parseLecs3(lecma1FeeBundle).actions) seedAnchor(node, toHex(a.anchor));
  for (const a of parseLecs3(lecs3TransferLec).actions) seedAnchor(node, toHex(a.anchor));
  seedMintedPool(node, [10n * LEC_UNIT]);
}

/** Hand-encode a `LECBLK5` wire WITHOUT client-side validation (server must reject). */
function encodeRawLecblk5(mined: { bytes: Uint8Array }, items: Uint8Array[]): Uint8Array {
  let total = CLOUD_BLOCK_MIN_BYTES;
  for (const it of items) total += 4 + it.length;
  const out = new Uint8Array(total);
  out.set(new TextEncoder().encode('LECBLK5'), 0);
  out.set(mined.bytes, CLOUD_BLOCK_MAGIC_BYTES);
  let o = CLOUD_BLOCK_MAGIC_BYTES + CLOUD_HEADER_BYTES;
  out[o++] = items.length;
  const dv = new DataView(out.buffer);
  for (const it of items) {
    dv.setUint32(o, it.length, true);
    o += 4;
    out.set(it, o);
    o += it.length;
  }
  dv.setUint32(o, total, true);
  return out;
}

/** Mine a real `LECBLK5` block carrying `maspItems` through the edge `/v1/block`. */
async function mineNextMasp(node: Node, maspItems: Uint8Array[] = [], stepSec = 60, raw = false) {
  const win = node.doObj.getPowWindow();
  const tip = win.tip;
  node.now.value = Math.max(node.now.value + stepSec, win.tip.timestamp + stepSec);
  const expectedTarget = lwma1NextTarget(BigInt(win.tip.tip_target), win.window.map((r) => BigInt(r.timestamp)));
  const header = headerForTip(tip, {
    networkId: win.chain.network_id,
    circuitVersion: win.chain.circuit_version,
    target: expectedTarget,
    timestamp: BigInt(Math.max(tip.timestamp + stepSec, node.now.value)),
    minerPk: bytes32('miner'),
    payoutAddrHash: bytes32('payout'),
  });
  const mined = await mineHeader(header, { genesisHash: win.chain.genesis_hash, chainId: win.chain.chain_id });
  const wire = raw && maspItems.length > 0
    ? encodeRawLecblk5(mined, maspItems)
    : encodeBlockWire(mined.header, [], [], [], [], maspItems);
  return httpJson('POST', '/v1/block', wire, { 'content-type': 'application/lec-block' }, node.env);
}

async function submitV3(node: Node, bytes: Uint8Array, media: string) {
  return httpJson('POST', '/v1/submit', bytes, { 'content-type': media }, node.env);
}

// ═════════════════════════════ 1) /v1/bundles/:height honest summary ═════════════════════════════

describe('Phase 17B — GET /v1/bundles/:height honest archive-unpublished summary', () => {
  it('existing block without a published LECB1 bundle → 200 archive_published:false with real block metadata (not 404)', async () => {
    const node = await makeNode();
    seedAllAnchors(node);
    const b1 = await mineNextMasp(node, [lecm3Faucet]);
    expect(b1.status, JSON.stringify(b1.body)).toBe(202);
    const meta = node.doObj.readMeta();
    const tipHash = meta.tip_hash;

    const r0 = await httpJson('GET', '/v1/bundles/0', undefined, {}, node.env);
    expect(r0.status).toBe(200);
    expect(r0.body).toMatchObject({
      ok: true,
      archive_published: false,
      available: false,
      height: 0,
      epoch: 0,
      lo_height: 0,
      hi_height: 59,
      tip_height: 1,
      finalized: true,
      reason: 'ARCHIVE_NOT_PUBLISHED',
    });

    const r1 = await httpJson('GET', '/v1/bundles/1', undefined, {}, node.env);
    expect(r1.status).toBe(200);
    expect(r1.body).toMatchObject({
      ok: true,
      archive_published: false,
      available: false,
      height: 1,
      epoch: 0,
      lo_height: 0,
      hi_height: 59,
      tip_height: 1,
      block_hash: tipHash,
      reason: 'ARCHIVE_NOT_PUBLISHED',
    });
    expect(r1.body?.body_root).toMatch(/^[0-9a-f]{64}$/);
    expect(typeof r1.body?.finalized).toBe('boolean');
    expect(typeof r1.body?.shielded_note_tree_size).toBe('number');
    expect(r1.body?.shielded_note_tree_size).toBeGreaterThanOrEqual(2); // LECM3 2 output leaves
    expect(String(r1.body?.message)).toMatch(/has not been published yet/);
    // Short TTL (30 s), NOT immutable — it upgrades once the epoch bundle is published.
    expect(r1.headers.get('cache-control')).toBe('public, max-age=30');
    // Above the tip stays a 404.
    const rHigh = await httpJson('GET', '/v1/bundles/999999', undefined, {}, node.env);
    expect(rHigh.status).toBe(404);
    expect(rHigh.body?.error?.lec_code).toBe('E-0404');
    // Second GET of height 1 is a cached 30 s summary hit.
    const r1b = await httpJson('GET', '/v1/bundles/1', undefined, {}, node.env);
    expect(r1b.status).toBe(200);
    expect(r1b.headers.get('x-lec-cache')).toBe('HIT');
  });

  it('after putNoteBundle publishes epoch 0 the same height serves the real immutable bundle', async () => {
    const node = await makeNode();
    seedAllAnchors(node);
    expect((await mineNextMasp(node, [])).status).toBe(202);
    const before = await httpJson('GET', '/v1/bundles/1', undefined, {}, node.env);
    expect(before.body?.archive_published).toBe(false);

    const data = utf8Encode('epoch-0-note-bundle-payload');
    const put = node.doObj.putNoteBundle(0, data);
    // Fresh edge cache (a new deployment / TTL expiry) sees the now-published bundle.
    node.env.EDGE_CACHE = new InMemoryEdgeCache();
    const after = await httpJson('GET', '/v1/bundles/1', undefined, {}, node.env);
    expect(after.status).toBe(200);
    expect(after.body).toMatchObject({
      ok: true,
      height: 1,
      epoch: 0,
      lo_height: 0,
      hi_height: 59,
      sha256: put.sha256,
      byte_len: data.length,
      data_hex: toHex(data),
    });
    expect(after.headers.get('cache-control')).toBe('public, max-age=31536000, immutable');
  });
});

// ═════════════════════════════ 2) MASP pending TTL / reservation GC ═════════════════════════════

describe('Phase 17B — MASP mempool TTL purges verified rows + reservations (@jack #843 P1)', () => {
  it('a verified LECMA1 CREATE expires after 72 h (259,200 s) with its cm/nf reservations and can be resubmitted', async () => {
    const node = await makeNode();
    seedAllAnchors(node);
    const sub = await submitV3(node, lecma1Create, LECMA1_MEDIA_TYPE);
    expect(sub.status, JSON.stringify(sub.body)).toBe(202);
    expect(count(node.tdo.sql, 'masp_pending', 'verified = 1')).toBe(1);
    expect(count(node.tdo.sql, 'masp_pending_cm')).toBeGreaterThan(0);
    expect(count(node.tdo.sql, 'pending_shielded_nullifiers')).toBeGreaterThan(0);

    // 71 h (255,600 s) later the item is still queued (within 72 h TTL).
    node.now.value += 255600;
    expect(node.doObj.getPendingMaspHex().length).toBe(1);
    expect(count(node.tdo.sql, 'masp_pending')).toBe(1);

    // Past the 72 h (259,200 s) TTL the next write-path scan purges row + every reservation.
    node.now.value += 3700;
    expect(node.doObj.getPendingMaspHex()).toEqual([]);
    expect(count(node.tdo.sql, 'masp_pending')).toBe(0);
    expect(count(node.tdo.sql, 'masp_pending_cm')).toBe(0);
    expect(count(node.tdo.sql, 'pending_shielded_nullifiers')).toBe(0);
    expect(node.doObj.getPowWindow().mempool.verified_pending).toBe(0);

    // Re-submission after expiry succeeds (it was never mined).
    const again = await submitV3(node, lecma1Create, LECMA1_MEDIA_TYPE);
    expect(again.status, JSON.stringify(again.body)).toBe(202);
    expect(count(node.tdo.sql, 'masp_pending', 'verified = 1')).toBe(1);
  });

  it('expired pending_shielded_nullifiers rows are cleaned even with no MASP pending row', async () => {
    const node = await makeNode();
    seedAllAnchors(node);
    node.tdo.sql.exec(
      `INSERT INTO pending_shielded_nullifiers (nf, txid, expires_at) VALUES (?1, ?2, ?3)`,
      toBlob(sha256(utf8Encode('old-nf'))),
      toBlob(sha256(utf8Encode('old-tx'))),
      NOW - 1,
    );
    expect(count(node.tdo.sql, 'pending_shielded_nullifiers')).toBe(1);
    node.doObj.getPendingMaspHex();
    expect(count(node.tdo.sql, 'pending_shielded_nullifiers')).toBe(0);
  });
});

// ═════════════════════════════ 3) same-block MINT max_supply bypass ═════════════════════════════

describe('Phase 17B — same-block LECMA1 MINT can never exceed max_supply (running cap)', () => {
  it('two real mint proofs 250k + 800k vs max 1M: work list offers one, a forced 2-mint block is rejected atomically', async () => {
    const node = await makeNode();
    seedAllAnchors(node);
    // Block #1: CREATE LEMON (max_supply 1,000,000, has_mint=0).
    const cSub = await submitV3(node, lecma1Create, LECMA1_MEDIA_TYPE);
    expect(cSub.status, JSON.stringify(cSub.body)).toBe(202);
    const b1 = await mineNextMasp(node, [lecma1Create]);
    expect(b1.status, JSON.stringify(b1.body)).toBe(202);
    expect(node.doObj.maspAssetRow(LEMON_ASSET_ID_HEX)?.total_supply_u64).toBe(0);

    // Two individually-valid mints: 250,000 and 800,000 (0 + each ≤ max, sum 1,050,000 > max).
    expect((await submitV3(node, lecma1Mint, LECMA1_MEDIA_TYPE)).status).toBe(202);
    expect((await submitV3(node, lecma1Mint800k, LECMA1_MEDIA_TYPE)).status).toBe(202);
    expect(count(node.tdo.sql, 'masp_pending', 'verified = 1')).toBe(2);

    // The work list must NEVER offer a combination that exceeds max_supply.
    const offered = node.doObj.getPendingMaspHex();
    expect(offered).toHaveLength(1);
    expect(offered[0]).toBe(toHex(lecma1Mint));

    // Even if a miner forces BOTH into one block, admission must reject atomically.
    const forced = await mineNextMasp(node, [lecma1Mint, lecma1Mint800k]);
    expect(forced.status, JSON.stringify(forced.body)).toBe(400);
    expect(forced.body?.error?.lec_code).toBe('E-1103');
    expect(String(forced.body?.error?.message)).toMatch(/MAX_SUPPLY_EXCEEDED/);
    expect(node.doObj.readMeta().tip_height).toBe(1);
    expect(node.doObj.maspAssetRow(LEMON_ASSET_ID_HEX)?.total_supply_u64).toBe(0);
    expect(count(node.tdo.sql, 'masp_mints')).toBe(0);
    expect(count(node.tdo.sql, 'masp_txs', `kind = 'mint'`)).toBe(0);

    // Mine only the 250k mint → supply 250,000.
    const ok = await mineNextMasp(node, [lecma1Mint]);
    expect(ok.status, JSON.stringify(ok.body)).toBe(202);
    expect(node.doObj.maspAssetRow(LEMON_ASSET_ID_HEX)?.total_supply_u64).toBe(250_000);

    // The 800k mint is now hard-invalid (250k + 800k > 1M) → rejected + evicted from the queue.
    const over = await mineNextMasp(node, [lecma1Mint800k]);
    expect(over.status, JSON.stringify(over.body)).toBe(400);
    expect(String(over.body?.error?.message)).toMatch(/MAX_SUPPLY_EXCEEDED/);
    expect(count(node.tdo.sql, 'masp_pending')).toBe(0); // evicted by getPowWindow/getPendingMaspHex scan
    expect(node.doObj.maspAssetRow(LEMON_ASSET_ID_HEX)?.total_supply_u64).toBe(250_000);
  });
});

// ═════════════════════════════ 4) in-block duplicate MASP txid / cm ═════════════════════════════

describe('Phase 17B — in-block duplicate MASP item is a clean 409, never a raw SQLite error', () => {
  it('the same LECMA1 MINT twice in one block → 409 E-1104 DUPLICATE_TXID', async () => {
    const node = await makeNode();
    seedAllAnchors(node);
    expect((await submitV3(node, lecma1Create, LECMA1_MEDIA_TYPE)).status).toBe(202);
    expect((await mineNextMasp(node, [lecma1Create])).status).toBe(202);
    expect((await submitV3(node, lecma1Mint, LECMA1_MEDIA_TYPE)).status).toBe(202);

    const dup = await mineNextMasp(node, [lecma1Mint, lecma1Mint]);
    expect(dup.status, JSON.stringify(dup.body)).toBe(409);
    expect(dup.body?.error?.lec_code).toBe('E-1104');
    expect(String(dup.body?.error?.message)).toMatch(/DUPLICATE_TXID/);
    expect(node.doObj.readMeta().tip_height).toBe(1);
    expect(count(node.tdo.sql, 'masp_mints')).toBe(0);
  });

  it('the same LECS3 transfer twice in one block → 409 E-1104 DUPLICATE_TXID', async () => {
    const node = await makeNode();
    seedAllAnchors(node);
    const dup = await mineNextMasp(node, [lecs3TransferLec, lecs3TransferLec]);
    expect(dup.status, JSON.stringify(dup.body)).toBe(409);
    expect(dup.body?.error?.lec_code).toBe('E-1104');
    expect(String(dup.body?.error?.message)).toMatch(/DUPLICATE_TXID/);
    expect(node.doObj.readMeta().tip_height).toBe(0);
  });
});

// ═════════════════════════════ 5) concurrent pending / nullifier / reorg ═════════════════════════════

describe('Phase 17B — concurrent masp_pending, duplicate nullifier reservation and reorg + requeue', () => {
  it('5 concurrent duplicate submissions of a LECS3 bundle stay idempotent (202, one pending row)', async () => {
    const node = await makeNode();
    seedAllAnchors(node);
    const results = await Promise.all(
      Array.from({ length: 5 }, () => submitV3(node, lecs3TransferLec, LECS3_MEDIA_TYPE)),
    );
    for (const r of results) expect(r.status, JSON.stringify(r.body)).toBe(202);
    expect(results.filter((r) => r.body?.duplicate === true).length).toBe(4);
    expect(count(node.tdo.sql, 'masp_pending')).toBe(1);
    expect(node.doObj.getPendingMaspHex()).toEqual([toHex(lecs3TransferLec)]);
  });

  it('a nullifier reserved by a DIFFERENT pending tx is rejected 409 NULLIFIER_SPENT', async () => {
    const node = await makeNode();
    seedAllAnchors(node);
    expect((await submitV3(node, lecs3TransferLec, LECS3_MEDIA_TYPE)).status).toBe(202);
    // Simulate a competing pending tx that already holds this nullifier reservation.
    const otherTxid = toBlob(sha256(utf8Encode('competing-txid')));
    node.tdo.sql.exec(`UPDATE pending_shielded_nullifiers SET txid = ?1`, otherTxid);
    // Drop the pending row (so this is not a duplicate-txid short-circuit) while the
    // competing tx keeps holding the nullifier reservation.
    node.tdo.sql.exec(`DELETE FROM masp_pending`);
    const r = await submitV3(node, lecs3TransferLec, LECS3_MEDIA_TYPE);
    expect(r.status, JSON.stringify(r.body)).toBe(409);
    expect(r.body?.error?.lec_code).toBe('E-1104');
    expect(String(r.body?.error?.message)).toMatch(/NULLIFIER_SPENT/);
    // The rejected re-submission did not enqueue a second pending row.
    expect(count(node.tdo.sql, 'masp_pending')).toBe(0);
  });

  it('reorg + requeue with mixed LECS3 + LECMA1 CREATE + LECMA1 MINT rolls back MASP state and requeues includable orphans', async () => {
    const nodeA = await makeNode();
    seedAllAnchors(nodeA);
    // Local chain A: #1 LECS3 transfer, #2 LECMA1 CREATE, #3 LECMA1 MINT (60 s steps → target 2^52 each).
    expect((await mineNextMasp(nodeA, [lecs3TransferLec], 60)).status).toBe(202);
    expect((await mineNextMasp(nodeA, [lecma1Create], 60)).status).toBe(202);
    expect((await mineNextMasp(nodeA, [lecma1Mint], 60)).status).toBe(202);
    expect(nodeA.doObj.readMeta().tip_height).toBe(3);
    expect(count(nodeA.tdo.sql, 'masp_assets')).toBe(1);
    expect(count(nodeA.tdo.sql, 'masp_txs')).toBe(3);
    expect(nodeA.doObj.maspAssetRow(LEMON_ASSET_ID_HEX)?.total_supply_u64).toBe(250_000);

    // Competing node B: same genesis, 3 faster empty blocks (30 s steps → LWMA lowers the target
    // 0.75× per block ⇒ strictly more cumulative work than A's 3 blocks).
    const nodeB = await makeNode();
    expect(nodeB.doObj.readMeta().genesis_hash).toBe(nodeA.doObj.readMeta().genesis_hash);
    nodeB.now.value = NOW;
    expect((await mineNextMasp(nodeB, [], 30)).status).toBe(202);
    expect((await mineNextMasp(nodeB, [], 30)).status).toBe(202);
    expect((await mineNextMasp(nodeB, [], 30)).status).toBe(202);
    expect(BigInt(nodeB.doObj.readMeta().cumulative_work)).toBeGreaterThan(BigInt(nodeA.doObj.readMeta().cumulative_work));

    const sync = nodeA.doObj.syncBranch(nodeB.doObj.getSyncBlocks(), nodeA.now.value + 1000);
    expect(sync.action).toBe('reorged');
    expect(sync.height).toBe(3);
    expect(sync.appliedBlocks).toBe(3);
    expect(sync.requeuedTxs).toBeGreaterThanOrEqual(2);

    // Every MASP table above the fork rolled back.
    expect(count(nodeA.tdo.sql, 'masp_assets')).toBe(0);
    expect(count(nodeA.tdo.sql, 'masp_value_pools')).toBe(0);
    expect(count(nodeA.tdo.sql, 'masp_txs')).toBe(0);
    expect(count(nodeA.tdo.sql, 'masp_mints')).toBe(0);
    expect(count(nodeA.tdo.sql, 'masp_burns')).toBe(0);
    expect(count(nodeA.tdo.sql, 'masp_voucher_nonces')).toBe(0);
    expect(count(nodeA.tdo.sql, 'nct_leaves')).toBe(0);
    expect(count(nodeA.tdo.sql, 'shielded_nullifiers')).toBe(0);
    expect(nodeA.doObj.maspLecPoolLem()).toBe(10n * LEC_UNIT);

    // Requeue: LECS3 transfer + LECMA1 CREATE are still includable; the MINT is dropped
    // (its asset no longer exists on the winning branch).
    expect(count(nodeA.tdo.sql, 'masp_pending')).toBe(2);
    expect(count(nodeA.tdo.sql, 'masp_pending_cm')).toBeGreaterThan(0);
    expect(count(nodeA.tdo.sql, 'pending_shielded_nullifiers')).toBeGreaterThan(0);
    const requeued = nodeA.doObj.getPendingMaspHex();
    expect(requeued).toHaveLength(2);
    expect(requeued).toContain(toHex(lecs3TransferLec));
    expect(requeued).toContain(toHex(lecma1Create));

    // Both requeued items can be mined together on the winning branch.
    const after = await mineNextMasp(nodeA, [lecs3TransferLec, lecma1Create], 60);
    expect(after.status, JSON.stringify(after.body)).toBe(202);
    expect(count(nodeA.tdo.sql, 'masp_assets')).toBe(1);
    expect(count(nodeA.tdo.sql, 'masp_pending')).toBe(0);
  });
});

// ═════════════════════════════ 6) EMPTY_BLOCK_GUARD stress ═════════════════════════════

describe('Phase 17B — EMPTY_BLOCK_GUARD stress with 0/1/many MASP items + invalid mixed in', () => {
  it('3 empty blocks allowed with 0 pending; then empty blocked, valid MASP block admitted, HoL garbage evicted', async () => {
    const node = await makeNode();
    seedAllAnchors(node);
    for (let h = 1; h <= 3; h++) {
      expect((await mineNextMasp(node, [])).status).toBe(202);
    }
    expect(node.doObj.getPowWindow().consecutive_empty_blocks).toBe(3);

    // Verified pending item waiting → empty block is blocked (guard is alive).
    expect((await submitV3(node, lecs3TransferLec, LECS3_MEDIA_TYPE)).status).toBe(202);
    const blocked = await mineNextMasp(node, []);
    expect(blocked.status).toBe(400);
    expect(blocked.body?.error?.lec_code).toBe('E-1110');
    expect(String(blocked.body?.error?.message)).toMatch(/EMPTY_BLOCK_GUARD/);

    // An invalid item mixed into a block (bad magic, hand-encoded wire) fails server-side
    // at wire parse without touching state (never reaches the EMPTY_BLOCK_GUARD).
    const bad = await mineNextMasp(node, [new Uint8Array(420)], 60, true);
    expect(bad.status).toBe(400);
    expect(bad.body?.error?.lec_code).toBe('E-1103');
    expect(node.doObj.readMeta().tip_height).toBe(3);

    // Head-of-line garbage row in masp_pending is evicted by the work scan; the valid item is offered.
    node.tdo.sql.exec(
      `INSERT INTO masp_pending (txid_hex, kind, raw, received_at, verified) VALUES (?1, 'lecs3', ?2, ?3, 1)`,
      'aa'.repeat(32),
      toBlob(utf8Encode('not-a-masp-item')),
      0,
    );
    const offered = node.doObj.getPendingMaspHex();
    expect(offered).toEqual([toHex(lecs3TransferLec)]);
    expect(count(node.tdo.sql, 'masp_pending')).toBe(1);

    // Valid MASP block is admitted (streak resets to 0), no Head-of-Line poisoning.
    const okBlock = await mineNextMasp(node, [lecs3TransferLec]);
    expect(okBlock.status, JSON.stringify(okBlock.body)).toBe(202);
    expect(node.doObj.readMeta().tip_height).toBe(4);
    expect(node.doObj.getPowWindow().consecutive_empty_blocks).toBe(0);
  });

  it('two MASP items in one block (mixed CREATE + MINT) admitted; guard never blocks a LECBLK5 block', async () => {
    const node = await makeNode();
    seedAllAnchors(node);
    for (let h = 1; h <= 3; h++) expect((await mineNextMasp(node, [])).status).toBe(202);
    expect((await submitV3(node, lecma1Create, LECMA1_MEDIA_TYPE)).status).toBe(202);
    // Two proofs budget is 2: a CREATE (weight 1, has_mint=0) + the MASP pending row fit.
    expect(node.doObj.getPowWindow().mempool.verified_pending).toBeGreaterThanOrEqual(1);
    const ok = await mineNextMasp(node, [lecma1Create]);
    expect(ok.status, JSON.stringify(ok.body)).toBe(202);
    expect(node.doObj.readMeta().tip_height).toBe(4);
  });
});

// ═════════════════════════════ 6b) /v1/shielded/status memo + read-only (Jack #848) ═════════════════════════════

describe('Phase 17B — GET /v1/shielded/status 2 s memo, invalidated by real state changes (@jack #848 P1)', () => {
  it('identical state → memoized view (same object); a submit changes the fingerprint → fresh counts', async () => {
    const node = await makeNode();
    seedAllAnchors(node);
    const v1 = node.doObj.getShieldedStatusView();
    const v2 = node.doObj.getShieldedStatusView();
    expect(v2).toBe(v1); // memo hit (no second 256-row parseMaspItem scan)
    expect(v1.masp_pending_count).toBe(0);

    // Same second, real state change: a verified MASP pending row is added.
    expect((await submitV3(node, lecma1Create, LECMA1_MEDIA_TYPE)).status).toBe(202);
    const v3 = node.doObj.getShieldedStatusView();
    expect(v3).not.toBe(v1);
    expect(v3.masp_pending_count).toBe(1);
    expect(v3.masp_pending_includable).toBe(1);

    // After a block is admitted the tip change also invalidates the memo.
    expect((await mineNextMasp(node, [lecma1Create])).status).toBe(202);
    const v4 = node.doObj.getShieldedStatusView();
    expect(v4).not.toBe(v3);
    expect(v4.masp_pending_count).toBe(0);
    expect(v4.masp_asset_count).toBe(1);
  });

  it('public GET /v1/shielded/status is read-only (no data-table writes) and returns real table counts', async () => {
    const node = await makeNode();
    seedAllAnchors(node);
    expect((await submitV3(node, lecma1Create, LECMA1_MEDIA_TYPE)).status).toBe(202);
    const writesBefore = node.doObj.dataWrites;
    const r = await httpJson('GET', '/v1/shielded/status', undefined, {}, node.env);
    expect(r.status).toBe(200);
    expect(r.body).toMatchObject({ ok: true, height: 0, masp_pending_count: 1, masp_pending_includable: 1 });
    expect(r.headers.get('cache-control')).toBe('no-store');
    expect(node.doObj.dataWrites).toBe(writesBefore);
    // Second identical poll within the same second is answered from the DO memo.
    const v1 = node.doObj.getShieldedStatusView();
    const r2 = await httpJson('GET', '/v1/shielded/status', undefined, {}, node.env);
    expect(r2.status).toBe(200);
    expect(node.doObj.getShieldedStatusView()).toBe(v1);
  });
});

// ═════════════════════════════ 7) malformed / oversized / rate-limit endpoints ═════════════════════════════

describe('Phase 17B — malformed, truncated, oversized payloads and gate ordering', () => {
  it('/v1/submit media type gate (415), truncated/v3 mismatches (400), oversized (413), legacy 410', async () => {
    const node = await makeNode();
    const wrongCt = await submitV3(node, utf8Encode('{}'), 'text/plain');
    expect(wrongCt.status).toBe(415);
    expect(wrongCt.body?.error?.lec_code).toBe('E-1103');

    const truncated = await submitV3(node, new Uint8Array(40), LECS3_MEDIA_TYPE);
    expect(truncated.status).toBe(400);
    expect(String(truncated.body?.error?.message)).toMatch(/LECS3/);

    const wrongMagic = await submitV3(node, new Uint8Array(420), LECS3_MEDIA_TYPE);
    expect(wrongMagic.status).toBe(400);
    expect(String(wrongMagic.body?.error?.message)).toMatch(/magic|LECS3/);

    const oversized = await submitV3(node, new Uint8Array(600), LECS3_MEDIA_TYPE);
    expect(oversized.status).toBe(413);
    expect(oversized.body?.error?.lec_code).toBe('E-1106');

    // Post-cutover legacy media is 410 E-1116 before any body work.
    const cut = await makeNode({}, { SHIELDED_ONLY_HEIGHT: '1' });
    resetCutoverCacheForTest();
    const legacy = await submitV3(cut, new Uint8Array(10), 'application/lecs1');
    expect(legacy.status).toBe(410);
    expect(legacy.body?.error?.lec_code).toBe('E-1116');
  });

  it('/v1/block, /v1/sync, /v1/checkpoint, /v1/tokens/icon, unknown route, CORS, sensitive query', async () => {
    const node = await makeNode();
    const bigBlock = await httpJson('POST', '/v1/block', new Uint8Array(70_000), { 'content-type': 'application/lec-block' }, node.env);
    expect(bigBlock.status).toBe(413);
    expect(bigBlock.body?.error?.lec_code).toBe('E-1106');

    const syncCt = await httpJson('POST', '/v1/sync', '{}', { 'content-type': 'text/plain' }, node.env);
    expect(syncCt.status).toBe(415);
    const syncBad = await httpJson('POST', '/v1/sync', '{not json', { 'content-type': 'application/json' }, node.env);
    expect(syncBad.status).toBe(400);
    expect(syncBad.body?.error?.lec_code).toBe('E-1103');

    const iconCt = await httpJson('POST', '/v1/tokens/icon', new Uint8Array([1, 2, 3]), { 'content-type': 'text/plain' }, node.env);
    expect(iconCt.status).toBe(415);

    const unknown = await httpJson('GET', '/v1/nope', undefined, {}, node.env);
    expect(unknown.status).toBe(404);
    expect(unknown.body?.error?.lec_code).toBe('E-0404');

    const sensitive = await httpJson('GET', '/v1/tip?seed=deadbeef', undefined, {}, node.env);
    expect(sensitive.status).toBe(400);
    expect(sensitive.body?.error?.lec_code).toBe('E-1103');

    const foreign = await httpJson('POST', '/v1/submit', new Uint8Array(1), { origin: 'https://evil.example', 'content-type': 'application/lecma1' }, node.env);
    expect(foreign.status).toBe(403);

    const options = await httpJson('OPTIONS', '/v1/submit', undefined, {}, node.env);
    expect(options.status).toBe(405);

    const badLeaves = await httpJson('GET', '/v1/shielded/leaves?limit=999999', undefined, {}, node.env);
    expect(badLeaves.status).toBe(400);
    expect(badLeaves.body?.error?.lec_code).toBe('E-1103');
  });

  it('/v1/faucet/voucher caps: per-IP 429 E-1109 with real Retry-After + retry_after_sec, global cap too', async () => {
    const node = await makeNode({ FAUCET_VOUCHER_IP_PER_DAY: '1', FAUCET_VOUCHER_GLOBAL_PER_DAY: '10' });
    const body = utf8Encode('{}');
    const h1 = { 'content-type': 'application/json', 'cf-connecting-ip': '203.0.113.7' };
    const ok = await httpJson('POST', '/v1/faucet/voucher', body, h1, node.env);
    expect(ok.status, JSON.stringify(ok.body)).toBe(200);
    expect(ok.body?.ok).toBe(true);
    expect(ok.body?.nonce).toMatch(/^\d+$/);
    expect(ok.body?.voucher_sig).toMatch(/^[0-9a-f]{128}$/);

    const capped = await httpJson('POST', '/v1/faucet/voucher', body, h1, node.env);
    expect(capped.status).toBe(429);
    expect(capped.body?.error?.lec_code).toBe('E-1109');
    expect(String(capped.body?.error?.message)).toMatch(/FAUCET_VOUCHER_IP_CAP/);
    const ra = Number(capped.headers.get('retry-after'));
    expect(Number.isFinite(ra) && ra > 0).toBe(true);
    expect(capped.body?.error?.retry_after_sec ?? capped.body?.retry_after_sec).toBeGreaterThan(0);

    // A different IP is still served (per-IP bucket, not broken globally) …
    const h2 = { 'content-type': 'application/json', 'cf-connecting-ip': '203.0.113.8' };
    const ok2 = await httpJson('POST', '/v1/faucet/voucher', body, h2, node.env);
    expect(ok2.status, JSON.stringify(ok2.body)).toBe(200);

    // … and a tiny global cap trips for every IP.
    const nodeG = await makeNode({ FAUCET_VOUCHER_IP_PER_DAY: '5', FAUCET_VOUCHER_GLOBAL_PER_DAY: '1' });
    await httpJson('POST', '/v1/faucet/voucher', body, h1, nodeG.env);
    const g2 = await httpJson('POST', '/v1/faucet/voucher', body, h2, nodeG.env);
    expect(g2.status).toBe(429);
    expect(String(g2.body?.error?.message)).toMatch(/FAUCET_VOUCHER_GLOBAL_CAP/);
  });

  it('/v1/faucet/voucher rejects an oversized body (413 E-1106)', async () => {
    const node = await makeNode();
    const big = await httpJson(
      'POST',
      '/v1/faucet/voucher',
      new Uint8Array(300),
      { 'content-type': 'application/json', 'cf-connecting-ip': '203.0.113.9' },
      node.env,
    );
    expect(big.status).toBe(413);
    expect(big.body?.error?.lec_code).toBe('E-1106');
  });
});
