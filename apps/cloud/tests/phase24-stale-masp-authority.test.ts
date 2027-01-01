/**
 * Phase 24C — regression for P1-1 + P2-1 (`DEEP-CODE-AUDIT.md` §3/§4):
 *
 *  P1-1 — a `LECMA1 MINT` queued in `masp_pending` signed by the OLD mint authority
 *  must not deadlock the chain after a `TRANSFER_OWNER` / `RENOUNCE_MINT` mines
 *  (the admission signature check fails-closed 400 E-1103 and 3 empty blocks later
 *  the EMPTY_BLOCK_GUARD blocks everything for the 72 h TTL). Fix: persist
 *  `signer_pk_hex` on `masp_pending`, filter/evict stale rows in `getPendingMaspHex`,
 *  and proactively evict other same-asset LECMA1 queue rows when `TRANSFER_OWNER` /
 *  `RENOUNCE_MINT` applies.
 *
 *  P2-1 — a single block carrying `[TRANSFER_OWNER(old→new), MINT(old)]` used to be
 *  accepted (both signatures checked against the PRE-block authority). Fix:
 *  `applyMaspItems` enforces the verified `signerPkHex === assetNow.mint_authority_pk`
 *  at apply time, so the same-block MINT(old) is rejected with 403 E-1122.
 */
import fs from 'node:fs';
import path from 'node:path';
import nodeCrypto from 'node:crypto';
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
  LECMA1_OP_TRANSFER_OWNER,
  ShieldedV3Verifier,
  encodeLecma1,
  encodeLecma1OpBody,
  parseLecma1,
  parseLecs3,
  type ParsedLecma1Create,
} from '../src/shielded-v3';
import { sha256, toBlob, toHex, utf8Encode, fromHex } from '../src/crypto';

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
const meta = JSON.parse(fs.readFileSync(path.join(V3_LOCAL_FIX, 'meta.json'), 'utf8')) as {
  creator_pubkey_hex: string;
  creator_seed_hex: string;
  asset_id_hex: string;
  genesis_hash_hex: string;
  chain_id_hash_hex: string;
};
const mintMeta = JSON.parse(fs.readFileSync(path.join(V3_LOCAL_FIX, 'mint_meta.json'), 'utf8')) as {
  creator_seed_hex: string;
  genesis_hash_hex: string;
  chain_id_hash_hex: string;
  mint: { txid_hex: string; asset_id_hex: string };
};
const CREATOR_SEED = fromHex(meta.creator_seed_hex);
const GENESIS = fromHex(meta.genesis_hash_hex);
const CHAIN_ID_HASH = fromHex(meta.chain_id_hash_hex);
const LEMON_ASSET_ID = fromHex(meta.asset_id_hex);
const LEMON_ASSET_ID_HEX = meta.asset_id_hex.toLowerCase();
const MINT_TXID_HEX = mintMeta.mint.txid_hex.toLowerCase();

function privateKeyFromSeed(seed: Uint8Array): nodeCrypto.KeyObject {
  const pkcs8 = Buffer.concat([
    Buffer.from('302e020100300506032b657004220420', 'hex'),
    Buffer.from(seed),
  ]);
  return nodeCrypto.createPrivateKey({ key: pkcs8, format: 'der', type: 'pkcs8' });
}
function publicKeyFromSeed(seed: Uint8Array): Uint8Array {
  const priv = privateKeyFromSeed(seed);
  return new Uint8Array(nodeCrypto.createPublicKey(priv).export({ format: 'der', type: 'spki' }).subarray(-32));
}
function signLecma1Envelope(args: { op: number; body: Uint8Array; seed?: Uint8Array }): Uint8Array {
  const seed = args.seed ?? CREATOR_SEED;
  const unsigned = encodeLecma1({
    op: args.op,
    chainIdHash: CHAIN_ID_HASH,
    genesisHash: GENESIS,
    networkId: 0x54,
    expiryHeight: 0n,
    body: args.body,
    signature: new Uint8Array(64),
  });
  const parsed = parseLecma1(unsigned);
  const sig = new Uint8Array(nodeCrypto.sign(null, parsed.signingDigest, privateKeyFromSeed(seed)));
  return encodeLecma1({
    op: args.op,
    chainIdHash: CHAIN_ID_HASH,
    genesisHash: GENESIS,
    networkId: 0x54,
    expiryHeight: 0n,
    body: args.body,
    signature: sig,
  });
}

let wasmModuleV1: WebAssembly.Module;
let wasmModuleV3: WebAssembly.Module;

beforeAll(async () => {
  wasmModuleV1 = await compileGateWasm();
  const v3Bytes = new Uint8Array(fs.readFileSync(V3_GATE_PATH));
  wasmModuleV3 = await WebAssembly.compile(v3Bytes as unknown as BufferSource);
  await ShieldedV3Verifier.create(wasmModuleV3);
});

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
  const chainMeta = tdo.doObj.readMeta();
  const namespace = new InProcessDoNamespace(tdo.doObj);
  const env: WorkerEnv = {
    CHAIN_DO: namespace,
    GENESIS_HASH: chainMeta.genesis_hash,
    CHAIN_ID: 'lec-cloud-1',
    NETWORK_ID: '1',
    CIRCUIT_VERSION: '3',
    PVK_SHA256: chainMeta.pvk_sha256,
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
  body: Uint8Array | undefined,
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

async function submitV3(node: Node, bytes: Uint8Array) {
  return httpJson('POST', '/v1/submit', bytes, { 'content-type': LECMA1_MEDIA_TYPE }, node.env);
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


async function mineNextMasp(node: Node, maspItems: Uint8Array[] = [], stepSec = 60) {
  const win = node.doObj.getPowWindow();
  const tip = win.tip;
  node.now.value = Math.max(node.now.value + stepSec, win.tip.timestamp + stepSec);
  const expectedTarget = lwma1NextTarget(BigInt(win.tip.tip_target), win.window.map((r: any) => BigInt(r.timestamp)));
  const header = headerForTip(tip, {
    networkId: win.chain.network_id,
    circuitVersion: win.chain.circuit_version,
    target: expectedTarget,
    timestamp: BigInt(Math.max(tip.timestamp + stepSec, node.now.value)),
    minerPk: bytes32('miner'),
    payoutAddrHash: bytes32('payout'),
  });
  const mined = await mineHeader(header, { genesisHash: win.chain.genesis_hash, chainId: win.chain.chain_id });
  const wire = encodeBlockWire(mined.header, [], [], [], [], maspItems);
  return httpJson('POST', '/v1/block', wire, { 'content-type': 'application/lec-block' }, node.env);
}

async function createLemon(node: Node): Promise<void> {
  const parsed = parseLecma1(lecma1Create);
  const body = parsed.body as ParsedLecma1Create;
  for (const a of parseLecs3(body.feeBundle).actions) seedAnchor(node, toHex(a.anchor));
  seedMintedPool(node, [10n * LEC_UNIT]);
  const sub = await submitV3(node, lecma1Create);
  expect(sub.status, JSON.stringify(sub.body)).toBe(202);
  const mined = await mineNextMasp(node, [lecma1Create]);
  expect(mined.status, JSON.stringify(mined.body)).toBe(202);
  expect(node.doObj.maspAssetRow(LEMON_ASSET_ID_HEX)).not.toBeNull();
  expect(node.doObj.readMeta().tip_height).toBe(1);
}

function makeTransfer(newOwnerPk: Uint8Array): Uint8Array {
  return signLecma1Envelope({
    op: LECMA1_OP_TRANSFER_OWNER,
    body: encodeLecma1OpBody(LECMA1_OP_TRANSFER_OWNER, { assetId: LEMON_ASSET_ID, newOwnerPk }),
  });
}

describe('Phase 24C — P1-1 stale MINT after TRANSFER_OWNER is evicted, chain keeps moving', () => {
  it('queued MINT(old) is purged when TRANSFER_OWNER mines; next block is 202 and queue is empty', async () => {
    const node = await makeNode();
    await createLemon(node);

    // Submit MINT signed by the creator (current authority) → pending + signer persisted.
    const mSub = await submitV3(node, lecma1Mint);
    expect(mSub.status, JSON.stringify(mSub.body)).toBe(202);
    expect(count(node.tdo.sql, 'masp_pending', 'verified = 1')).toBe(1);
    const pendingRow = node.tdo.sql
      .exec<{ signer_pk_hex: string | null }>(`SELECT signer_pk_hex FROM masp_pending WHERE txid_hex = ?1`, MINT_TXID_HEX)
      .toArray()[0];
    expect(pendingRow?.signer_pk_hex?.toLowerCase()).toBe(meta.creator_pubkey_hex.toLowerCase());

    // Submit TRANSFER_OWNER(old → new) signed by the current authority.
    const newOwnerSeed = sha256(utf8Encode('LEC24C_NEW_OWNER_SEED_V3'));
    const newOwnerPk = publicKeyFromSeed(newOwnerSeed);
    const transfer = makeTransfer(newOwnerPk);
    const tSub = await submitV3(node, transfer);
    expect(tSub.status, JSON.stringify(tSub.body)).toBe(202);
    expect(count(node.tdo.sql, 'masp_pending', 'verified = 1')).toBe(2);

    // Block 2 carries only TRANSFER_OWNER (MINT stays queued at that point).
    const b2 = await mineNextMasp(node, [transfer]);
    expect(b2.status, JSON.stringify(b2.body)).toBe(202);
    expect(node.doObj.maspAssetRow(LEMON_ASSET_ID_HEX)!.mint_authority_pk).toBe(toHex(newOwnerPk));

    // The stale MINT row + its commitment reservations were evicted proactively.
    expect(count(node.tdo.sql, 'masp_pending', `txid_hex = '${MINT_TXID_HEX}'`)).toBe(0);
    expect(node.doObj.getPendingMaspHex()).toEqual([]);
    expect(count(node.tdo.sql, 'masp_pending_cm')).toBe(0);
    expect((node.doObj.getWorkView().pending as { masp_count?: number } | undefined)?.masp_count).toBe(0);

    // Block 3 (empty) is accepted — the chain is not deadlocked.
    const b3 = await mineNextMasp(node, []);
    expect(b3.status, JSON.stringify(b3.body)).toBe(202);
    expect(node.doObj.readMeta().tip_height).toBe(3);
    // Stale mint never applied.
    expect(node.doObj.maspAssetRow(LEMON_ASSET_ID_HEX)!.total_supply_u64).toBe(0);
    expect(count(node.tdo.sql, 'masp_mints', `kind = 'mint'`)).toBe(0);
  });
});

describe('Phase 24C — P2-1 same-block [TRANSFER_OWNER(old→new), MINT(old)] is rejected', () => {
  it('applyMaspItems enforces signer == live authority at apply time → 403 E-1122 MINT_NOT_AUTHORIZED', async () => {
    const node = await makeNode();
    await createLemon(node);

    expect((await submitV3(node, lecma1Mint)).status).toBe(202);
    const newOwnerSeed = sha256(utf8Encode('LEC24C_SAME_BLOCK_NEW_OWNER_V3'));
    const newOwnerPk = publicKeyFromSeed(newOwnerSeed);
    const transfer = makeTransfer(newOwnerPk);
    expect((await submitV3(node, transfer)).status).toBe(202);
    expect(count(node.tdo.sql, 'masp_pending', 'verified = 1')).toBe(2);

    const forced = await mineNextMasp(node, [transfer, lecma1Mint]);
    expect(forced.status, JSON.stringify(forced.body)).toBe(403);
    expect(forced.body?.error?.lec_code).toBe('E-1122');
    expect(String(forced.body?.error?.message)).toMatch(/MINT_NOT_AUTHORIZED/);

    // Atomic rollback: block rejected, tip still 1, authority still the creator, no mint.
    expect(node.doObj.readMeta().tip_height).toBe(1);
    expect(node.doObj.maspAssetRow(LEMON_ASSET_ID_HEX)!.mint_authority_pk?.toLowerCase()).toBe(
      meta.creator_pubkey_hex.toLowerCase(),
    );
    expect(node.doObj.maspAssetRow(LEMON_ASSET_ID_HEX)!.total_supply_u64).toBe(0);
    expect(count(node.tdo.sql, 'masp_mints', `kind = 'mint'`)).toBe(0);
  });
});
