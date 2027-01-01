/**
 * Phase 16F — regression suite for the real 2-wallet E2E findings
 * (`research/final-release-e2e/FINAL-RELEASE-E2E-REPORT.md`):
 *
 *  1. `BUG-A [P0]` — `EMPTY_BLOCK_GUARD` must NOT treat MASP v3-only (`LECBLK5`)
 *     blocks as empty: four consecutive `LECM3` → `LECS3` → `LECMA1 CREATE_ASSET` →
 *     `LECMA1 MINT` blocks are all admitted (`202`), `action_count` counts MASP items
 *     so the empty streak resets, and a MASP block on top of 3 historical
 *     `action_count = 0` empty blocks (the live `height: 31` + pending `YY` case) is
 *     admitted `202`, never rejected `400 E-1110 EMPTY_BLOCK_GUARD`.
 *  2. `@sucuk #827` (P2) — post-cutover `410 E-1116` covers the whole `/v1/tokens/*`
 *     and `/v1/balances/*` legacy prefixes even for malformed IDs (pre-cutover they
 *     stay honest `404 E-0404`), while `GET /v1/tokens/icon/:sha256` stays open.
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
import { encodeBlockWire, lwma1NextTarget } from '../src/light-pow';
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
const LEC_UNIT = 100_000_000n;

const lecma1Create = new Uint8Array(fs.readFileSync(path.join(V3_LOCAL_FIX, 'lecma1_create.bin')));
const lecma1Mint = new Uint8Array(fs.readFileSync(path.join(V3_LOCAL_FIX, 'lecma1_mint.bin')));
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

async function makeNode(doOverrides: Record<string, unknown> = {}): Promise<Node> {
  resetAllIsolateState();
  resetCutoverCacheForTest();
  const tdo = await makeTestDo(
    {
      CHAIN_ID: 'lec-cloud-1',
      NETWORK_ID: '1',
      TESTNET_FAUCET_ENABLED: '1',
      FAUCET_SIGNING_KEY: FAUCET_SEED_HEX,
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

async function submitV3(node: Node, bytes: Uint8Array, media: string) {
  return httpJson('POST', '/v1/submit', bytes, { 'content-type': media }, node.env);
}

function count(sql: TestDo['sql'], table: string, where = '1=1'): number {
  const r = sql.db.prepare(`SELECT COUNT(*) AS c FROM ${table} WHERE ${where}`).get() as
    | { c: number }
    | undefined;
  return Number(r?.c ?? 0);
}

function one<T = Record<string, any>>(sql: TestDo['sql'], query: string, ...params: any[]): T | undefined {
  const rows = sql.exec<T>(query, ...(params as any[])).toArray();
  return rows[0];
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

/** Seed CREATE_ASSET anchors + 10 LEC legacy pool; also LECS3 transfer anchor. */
function seedFixtureAnchors(node: Node): void {
  for (const a of parseLecs3(lecma1FeeBundle).actions) seedAnchor(node, toHex(a.anchor));
  for (const a of parseLecs3(lecs3TransferLec).actions) seedAnchor(node, toHex(a.anchor));
  seedMintedPool(node, [10n * LEC_UNIT]);
}

/** Mine a real `LECBLK5` block carrying `maspItems` straight through the edge `/v1/block`. */
async function mineNextMasp(node: Node, maspItems: Uint8Array[] = []) {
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

// ═════════════════════════════ 1) BUG-A [P0] ═════════════════════════════

describe('Phase 16F (BUG-A) — EMPTY_BLOCK_GUARD counts MASP v3 LECBLK5 items as real block payload', () => {
  it('admits 4 consecutive MASP-only LECBLK5 blocks: LECM3 → LECS3 → CREATE_ASSET → MINT (all 202, action_count=1 each)', async () => {
    const node = await makeNode();
    seedFixtureAnchors(node);

    // #1 LECM3 faucet voucher
    const b1 = await mineNextMasp(node, [lecm3Faucet]);
    expect(b1.status, JSON.stringify(b1.body)).toBe(202);
    expect(node.doObj.readMeta().tip_height).toBe(1);

    // #2 LECS3 transfer
    const b2 = await mineNextMasp(node, [lecs3TransferLec]);
    expect(b2.status, JSON.stringify(b2.body)).toBe(202);
    expect(node.doObj.readMeta().tip_height).toBe(2);

    // #3 LECMA1 CREATE_ASSET
    const b3 = await mineNextMasp(node, [lecma1Create]);
    expect(b3.status, JSON.stringify(b3.body)).toBe(202);
    expect(node.doObj.readMeta().tip_height).toBe(3);

    // #4 LECMA1 MINT — submitted through the real edge gate first (verified pending = 1),
    // the exact live scenario that used to fail with 400 E-1110 EMPTY_BLOCK_GUARD.
    const sub = await submitV3(node, lecma1Mint, LECMA1_MEDIA_TYPE);
    expect(sub.status, JSON.stringify(sub.body)).toBe(202);
    expect(count(node.tdo.sql, 'masp_pending', 'verified = 1')).toBe(1);
    expect(node.doObj.getPowWindow().consecutive_empty_blocks).toBe(0);
    const b4 = await mineNextMasp(node, [lecma1Mint]);
    expect(b4.status, JSON.stringify(b4.body)).toBe(202);
    expect(node.doObj.readMeta().tip_height).toBe(4);

    // Every MASP-only block records action_count = 1 and tx_count = 1 (streak resets).
    for (const h of [1, 2, 3, 4]) {
      const row = one<{ action_count: number; tx_count: number }>(
        node.tdo.sql,
        `SELECT action_count, tx_count FROM blocks WHERE height = ?1`,
        h,
      );
      expect(Number(row?.action_count), `block ${h} action_count`).toBeGreaterThanOrEqual(1);
      expect(Number(row?.tx_count), `block ${h} tx_count`).toBeGreaterThanOrEqual(1);
    }
    expect(node.doObj.getPowWindow().consecutive_empty_blocks).toBe(0);
  });

  it('admits a MASP block on top of 3 historical empty action_count=0 blocks (live height:31 + pending YY case) instead of 400 E-1110', async () => {
    const node = await makeNode();
    seedFixtureAnchors(node);

    // 3 consecutive empty blocks (no pending tx yet ⇒ allowed); their action_count = 0.
    for (let h = 1; h <= 3; h++) {
      const r = await mineNextMasp(node, []);
      expect(r.status, JSON.stringify(r.body)).toBe(202);
    }
    for (const h of [1, 2, 3]) {
      const row = one<{ action_count: number }>(node.tdo.sql, `SELECT action_count FROM blocks WHERE height = ?1`, h);
      expect(Number(row?.action_count)).toBe(0);
    }
    expect(node.doObj.getPowWindow().consecutive_empty_blocks).toBe(3);

    // Verified pending MASP item (the `YY` token CREATE on the live chain).
    const sub = await submitV3(node, lecma1Create, LECMA1_MEDIA_TYPE);
    expect(sub.status, JSON.stringify(sub.body)).toBe(202);
    const win = node.doObj.getPowWindow();
    expect(win.consecutive_empty_blocks).toBe(3);
    expect(win.mempool.verified_pending).toBeGreaterThanOrEqual(1);

    // Block #4 carries the MASP item on top of the 3-empty streak → must be ADMITTED.
    const b4 = await mineNextMasp(node, [lecma1Create]);
    expect(b4.status, JSON.stringify(b4.body)).toBe(202);
    expect(node.doObj.readMeta().tip_height).toBe(4);
    expect(count(node.tdo.sql, 'masp_assets')).toBe(1);
    // The streak resets after the non-empty MASP block.
    expect(node.doObj.getPowWindow().consecutive_empty_blocks).toBe(0);
  });

  it('still rejects an EMPTY block while verified MASP items wait and the streak is ≥ 3 (guard not disabled)', async () => {
    const node = await makeNode();
    seedFixtureAnchors(node);
    for (let h = 1; h <= 3; h++) {
      expect((await mineNextMasp(node, [])).status).toBe(202);
    }
    const sub = await submitV3(node, lecma1Create, LECMA1_MEDIA_TYPE);
    expect(sub.status, JSON.stringify(sub.body)).toBe(202);
    const empty = await mineNextMasp(node, []);
    expect(empty.status).toBe(400);
    expect(empty.body?.error?.lec_code).toBe('E-1110');
    expect(String(empty.body?.error?.message)).toMatch(/EMPTY_BLOCK_GUARD/);
    expect(node.doObj.readMeta().tip_height).toBe(3);
  });

  it('getPowWindow treats a pre-fix MASP-only block with action_count=0 as non-empty (legacy rows on live chain)', async () => {
    const node = await makeNode();
    seedFixtureAnchors(node);
    expect((await mineNextMasp(node, [lecm3Faucet])).status).toBe(202);
    // Simulate a block admitted by the buggy pre-fix code: MASP tx mined, action_count wiped to 0.
    node.tdo.sql.exec(`UPDATE blocks SET action_count = 0 WHERE height = 1`);
    expect(count(node.tdo.sql, 'masp_txs')).toBe(1);
    const win = node.doObj.getPowWindow();
    expect(win.consecutive_empty_blocks).toBe(0);
  });
});

// ═════════════════════════════ 2) @sucuk #827 (P2) ═════════════════════════════

describe('Phase 16F (@sucuk #827) — 410 E-1116 covers malformed /v1/tokens/* and /v1/balances/* post-cutover', () => {
  it('answers 410 E-1116 for malformed token/balance IDs after the cutover, keeping /v1/tokens/icon/:sha256 open', async () => {
    const node = await makeNode({ SHIELDED_ONLY_HEIGHT: '1' });
    const paths = [
      '/v1/tokens/not-a-hex-id',
      '/v1/tokens/abc',
      '/v1/tokens/',
      '/v1/tokens/iconXYZ',
      '/v1/balances/not-a-pkh',
      '/v1/balances/abc',
      '/v1/balances/',
      '/v1/balances',
    ];
    for (const p of paths) {
      const r = await httpJson('GET', p, undefined, {}, node.env);
      expect(r.status, `GET ${p}: ${JSON.stringify(r.body)}`).toBe(410);
      expect(r.body?.error?.lec_code, `GET ${p}`).toBe('E-1116');
      expect(r.body?.error?.name, `GET ${p}`).toBe('SHIELDED_ONLY_CHAIN');
    }
    // Content-addressed MASP token icon stays OPEN after the cutover.
    const iconBytes = Uint8Array.of(0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 1, 2, 3, 4);
    const sha = sha256(iconBytes);
    node.tdo.sql.exec(
      `INSERT INTO asset_icons (sha256, mime, width, height, byte_len, bytes, created_at) VALUES (?1, 'image/png', 16, 16, ?2, ?3, ?4)`,
      toBlob(sha),
      iconBytes.length,
      toBlob(iconBytes),
      NOW,
    );
    const icon = await httpJson('GET', `/v1/tokens/icon/${toHex(sha)}`, undefined, {}, node.env);
    expect(icon.status, JSON.stringify(icon.body)).toBe(200);
    expect(icon.headers.get('content-type')).toBe('image/png');
  });

  it('keeps the honest 404 E-0404 for malformed token/balance IDs before the cutover', async () => {
    const node = await makeNode();
    for (const p of ['/v1/tokens/not-a-hex-id', '/v1/balances/not-a-pkh']) {
      const r = await httpJson('GET', p, undefined, {}, node.env);
      expect(r.status, `GET ${p}: ${JSON.stringify(r.body)}`).toBe(404);
      expect(r.body?.error?.lec_code).toBe('E-0404');
    }
  });
});
