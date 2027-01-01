/**
 * Phase 14F — **`MintNoteCircuit` embedded mint verification** (`LECMA1 MINT` op 2 and
 * `LECMA1 CREATE_ASSET has_mint = 1`) end-to-end.
 *
 * Covers:
 *  1. Embedded 264 B mint bundle codec + `ext_mint` policy (`mint_body_digest` for MINT,
 *     `create_digest` for CREATE has_mint) — golden + tamper.
 *  2. Real `lec_groth16_gate_v3.wasm` ABI 2 `verify_mint_note` bridge (valid token mint
 *     bundle passes; 1-bit flips in proof / pool_in / cm_out / asset_id / ext fail).
 *  3. Full E2E: `CREATE_ASSET` (has_mint=0) → mine `LECBLK5` → `LECMA1 MINT` with real
 *     proof → `masp_pending` → `GET /v1/work` → `runMinerTick` → `LECBLK5` admit →
 *     `total_supply_u64` / `masp_value_pools` / `nct_leaves` (`mint_v3`) / `masp_mints`
 *     / `masp_pool_flows` updated, `GET /v1/masp/assets` reflects the minted supply.
 *  4. `CREATE_ASSET` with `has_mint = 1` + real embedded mint proof: initial supply lands
 *     directly in the shielded pool atomically with the 5 LEC fee burn.
 *  5. Negative / fail-closed: tampered proof (re-signed ⇒ rejected at gate), wrong signer
 *     / stale authority, renounced mint (`403 E-1122`), over `max_supply`
 *     (`MAX_SUPPLY_EXCEEDED` pre-gate), duplicate pending commitment, duplicate leaf
 *     commitment, `/v1/sync` branch with MASP v3 items rejected, `rollbackMaspState`
 *     restores `total_supply_u64` / pool counters of a surviving asset.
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
import { encodeBlockWire, encodeLightPowHeader, lwma1NextTarget } from '../src/light-pow';
import {
  LECMA1_MEDIA_TYPE,
  LECMA1_OP_MINT,
  LECMA1_OP_RENOUNCE_MINT,
  LECMA1_OP_TRANSFER_OWNER,
  ShieldedV3Verifier,
  checkLecma1CreateMintPolicy,
  checkLecma1MintPolicy,
  computeMintExtV3,
  encodeLecma1,
  encodeLecma1OpBody,
  encodeMintNoteBundle,
  lecma1MintBodyDigest,
  parseLecma1,
  parseLecs3,
  parseMintNoteBundle,
  type ParsedLecma1Create,
  type ParsedLecma1Mint,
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
import { sha256, toBlob, toHex, utf8Encode, fromHex } from '../src/crypto';
import { frToLe32 } from '../src/poseidon-bn254';
import { chainIdHashOf } from '../src/tokens';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const V3_GATE_PATH = path.resolve(HERE, '../wasm/lec_groth16_gate_v3.wasm');
const V3_LOCAL_FIX = path.resolve(HERE, 'fixtures/masp-v3');
const FIX_DIR = path.resolve(HERE, '../../../crates/lec-groth16-shielded/fixtures');
const NOW = 1_800_000_000;
const ORIGIN = 'https://lec.example.org';
const FAUCET_SEED_HEX = '11'.repeat(32);
const MINER_ID = '0123456789abcdef';
const MINER_SEED = new Uint8Array(32).fill(0x42);
const PAYOUT = 'zu1maspmintverify';
const LEC_UNIT = 100_000_000n;

const lecma1Create = new Uint8Array(fs.readFileSync(path.join(V3_LOCAL_FIX, 'lecma1_create.bin')));
const lecma1Mint = new Uint8Array(fs.readFileSync(path.join(V3_LOCAL_FIX, 'lecma1_mint.bin')));
const lecma1CreateMint = new Uint8Array(fs.readFileSync(path.join(V3_LOCAL_FIX, 'lecma1_create_mint.bin')));
const mintNoteLemon = new Uint8Array(fs.readFileSync(path.join(V3_LOCAL_FIX, 'mint_note_lemon.bin')));
const mintNoteCreate = new Uint8Array(fs.readFileSync(path.join(V3_LOCAL_FIX, 'mint_note_create.bin')));
const lecs3TransferLec = new Uint8Array(fs.readFileSync(path.join(FIX_DIR, 'lecs3_k2_transfer_lec.bin')));

const createMeta = JSON.parse(fs.readFileSync(path.join(V3_LOCAL_FIX, 'meta.json'), 'utf8')) as {
  creator_pubkey_hex: string;
  asset_id_hex: string;
  create_digest_hex: string;
  lecma1_txid_hex: string;
  genesis_hash_hex: string;
  chain_id_hash_hex: string;
  symbol: string;
  decimals: number;
  max_supply: string;
  creation_salt_hex: string;
  creator_seed_hex: string;
};
const mintMeta = JSON.parse(fs.readFileSync(path.join(V3_LOCAL_FIX, 'mint_meta.json'), 'utf8')) as {
  creator_seed_hex: string;
  creator_pubkey_hex: string;
  genesis_hash_hex: string;
  chain_id_hash_hex: string;
  mint: {
    asset_id_hex: string;
    amount: string;
    mint_body_digest_hex: string;
    ext_data_hash_le_hex: string;
    txid_hex: string;
  };
  create_mint: {
    asset_id_hex: string;
    initial_supply: string;
    max_supply: string;
    create_digest_hex: string;
    txid_hex: string;
    symbol: string;
  };
};

const CREATOR_SEED = fromHex(mintMeta.creator_seed_hex);
const GENESIS = fromHex(mintMeta.genesis_hash_hex);
const CHAIN_ID_HASH = fromHex(mintMeta.chain_id_hash_hex);
const LEMON_ASSET_ID = fromHex(createMeta.asset_id_hex);
const LEMON_ASSET_ID_HEX = createMeta.asset_id_hex.toLowerCase();
const CREATE_MINT_ASSET_ID = fromHex(mintMeta.create_mint.asset_id_hex);
const CREATE_MINT_ASSET_ID_HEX = mintMeta.create_mint.asset_id_hex.toLowerCase();
const MINT_AMOUNT = BigInt(mintMeta.mint.amount);
const CREATE_MINT_INITIAL = BigInt(mintMeta.create_mint.initial_supply);

function privateKeyFromSeed(seed: Uint8Array): nodeCrypto.KeyObject {
  const pkcs8 = Buffer.concat([
    Buffer.from('302e020100300506032b657004220420', 'hex'),
    Buffer.from(seed),
  ]);
  return nodeCrypto.createPrivateKey({ key: pkcs8, format: 'der', type: 'pkcs8' });
}
function publicKeyFromSeed(seed: Uint8Array): Uint8Array {
  const priv = privateKeyFromSeed(seed);
  return new Uint8Array(
    nodeCrypto.createPublicKey(priv).export({ format: 'der', type: 'spki' }).subarray(-32),
  );
}
const CREATOR_PRIV = privateKeyFromSeed(CREATOR_SEED);

/** Encode + sign a LECMA1 envelope with the given Ed25519 seed (default: fixture creator). */
function signLecma1Envelope(args: {
  op: number;
  body: Uint8Array;
  seed?: Uint8Array;
  expiryHeight?: bigint;
}): Uint8Array {
  const expiryHeight = args.expiryHeight ?? 0n;
  const seed = args.seed ?? CREATOR_SEED;
  const unsigned = encodeLecma1({
    op: args.op,
    chainIdHash: CHAIN_ID_HASH,
    genesisHash: GENESIS,
    networkId: 0x54,
    expiryHeight,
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
    expiryHeight,
    body: args.body,
    signature: sig,
  });
}

function mintBodyFor(assetId: Uint8Array, amount: bigint, mintBundle: Uint8Array): Uint8Array {
  return encodeLecma1OpBody(LECMA1_OP_MINT, { assetId, amount, mintBundle });
}

/** Build a MINT envelope for the LEMON asset with the fixture proof but arbitrary amount/ext. */
function buildLemonMintWithAmount(amount: bigint, proof: Uint8Array = new Uint8Array(128)): Uint8Array {
  const authDigest = lecma1MintBodyDigest({
    chainIdHash: CHAIN_ID_HASH,
    genesisHash: GENESIS,
    networkId: 0x54,
    expiryHeight: 0n,
    assetId: LEMON_ASSET_ID,
    amount,
  });
  const ext = computeMintExtV3(GENESIS, authDigest, LEMON_ASSET_ID, amount);
  const parsed = parseMintNoteBundle(mintNoteLemon);
  const bundle = encodeMintNoteBundle({
    poolIn: amount,
    proof,
    cmOut: [parsed.cmOut[0], parsed.cmOut[1]],
    assetId: LEMON_ASSET_ID,
    extDataHash: ext,
  });
  return signLecma1Envelope({ op: LECMA1_OP_MINT, body: mintBodyFor(LEMON_ASSET_ID, amount, bundle) });
}

let wasmModuleV1: WebAssembly.Module;
let wasmModuleV3: WebAssembly.Module;
let gateV3: ShieldedV3Verifier;

beforeAll(async () => {
  wasmModuleV1 = await compileGateWasm();
  const v3Bytes = new Uint8Array(fs.readFileSync(V3_GATE_PATH));
  wasmModuleV3 = await WebAssembly.compile(v3Bytes as unknown as BufferSource);
  gateV3 = await ShieldedV3Verifier.create(wasmModuleV3);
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

async function submitV3(node: Node, bytes: Uint8Array, media = LECMA1_MEDIA_TYPE) {
  return httpJson('POST', '/v1/submit', bytes, { 'content-type': media }, node.env);
}

async function getWork(node: Node, minerId = MINER_ID) {
  node.env.EDGE_CACHE = new InMemoryEdgeCache();
  return httpJson('GET', '/v1/work', undefined, { 'x-lec-miner-id': minerId }, node.env);
}

async function getMaspAssets(node: Node) {
  return httpJson('GET', '/v1/masp/assets', undefined, {}, node.env);
}

function count(sql: TestDo['sql'], table: string, where = '1=1'): number {
  const r = sql.db.prepare(`SELECT COUNT(*) AS c FROM ${table} WHERE ${where}`).get() as { c: number } | undefined;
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

/** Seed anchors of a CREATE fixture's fee-bundle actions + 10 LEC legacy pool. */
function seedCreateAnchors(node: Node, tx: Uint8Array): void {
  const parsed = parseLecma1(tx);
  const body = parsed.body as ParsedLecma1Create;
  for (const a of parseLecs3(body.feeBundle).actions) seedAnchor(node, toHex(a.anchor));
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

/** Create the LEMON asset (has_mint = 0) on a fresh node and mine it in block #1. */
async function createLemon(node: Node): Promise<void> {
  seedCreateAnchors(node, lecma1Create);
  const sub = await submitV3(node, lecma1Create);
  expect(sub.status, JSON.stringify(sub.body)).toBe(202);
  const mined = await mineNextMasp(node, [lecma1Create]);
  expect(mined.status, JSON.stringify(mined.body)).toBe(202);
  expect(node.doObj.maspAssetRow(LEMON_ASSET_ID_HEX)).not.toBeNull();
}

// ═════════════════════════════ 1) embedded mint bundle codec / policy ═════════════════════════════

describe('Phase 14F — embedded 264 B MintNoteCircuit bundle codec + ext_mint policy', () => {
  it('parses the real LEMON mint bundle (pool_in 250000, asset LEMON, canonical 6 public-input words)', () => {
    expect(mintNoteLemon.length).toBe(264);
    const p = parseMintNoteBundle(mintNoteLemon);
    expect(p.poolIn).toBe(MINT_AMOUNT);
    expect(toHex(p.assetId)).toBe(LEMON_ASSET_ID_HEX);
    expect(p.proof.length).toBe(128);
    expect(p.assetIdFr).toBeGreaterThan(0n);
    expect(p.extDataHash).toBeGreaterThan(0n);
    // 6 × 32 B public inputs: [domain_mint, asset_id, pool_in, ext, cm0, cm1]
    expect(p.publicInputs.length).toBe(192);
    expect(p.publicInputs.subarray(0, 32)).toEqual(frToLe32(5_505_028n));
    expect(toHex(p.publicInputs.subarray(32, 64))).toBe(LEMON_ASSET_ID_HEX);
    expect(p.publicInputs.subarray(64, 96)).toEqual(frToLe32(MINT_AMOUNT));
    expect(toHex(p.publicInputs.subarray(96, 128))).toBe(toHex(p.extDataHashBytes));
    expect(toHex(p.publicInputs.subarray(128, 160))).toBe(toHex(p.cmOut[0]));
    expect(toHex(p.publicInputs.subarray(160, 192))).toBe(toHex(p.cmOut[1]));
    expect(p.extDataHashBytes[31]! & 0xe0).toBe(0);
  });

  it('parses LECMA1 MINT (op 2) and checks ext_mint(genesis, mint_body_digest, asset_id, amount)', () => {
    const parsed = parseLecma1(lecma1Mint);
    expect(parsed.op).toBe(LECMA1_OP_MINT);
    expect(parsed.opName).toBe('MINT');
    const body = parsed.body as ParsedLecma1Mint;
    expect(toHex(body.assetId)).toBe(LEMON_ASSET_ID_HEX);
    expect(body.amount).toBe(MINT_AMOUNT);
    expect(body.mintBundle.length).toBe(264);
    expect(toHex(parsed.txid)).toBe(mintMeta.mint.txid_hex);
    const p = parseMintNoteBundle(body.mintBundle);
    checkLecma1MintPolicy(p, {
      genesisHash: GENESIS,
      chainIdHash: CHAIN_ID_HASH,
      networkId: 0x54,
      expiryHeight: 0n,
      assetId: body.assetId,
      amount: body.amount,
    });
    // wrong amount / wrong expiry / wrong genesis ⇒ EXT_DATA_MISMATCH or VALUE_BALANCE
    expect(() =>
      checkLecma1MintPolicy(p, {
        genesisHash: GENESIS,
        chainIdHash: CHAIN_ID_HASH,
        networkId: 0x54,
        expiryHeight: 0n,
        assetId: body.assetId,
        amount: body.amount + 1n,
      }),
    ).toThrowError(/VALUE_BALANCE/);
    expect(() =>
      checkLecma1MintPolicy(p, {
        genesisHash: GENESIS,
        chainIdHash: CHAIN_ID_HASH,
        networkId: 0x54,
        expiryHeight: 5n,
        assetId: body.assetId,
        amount: body.amount,
      }),
    ).toThrowError(/EXT_DATA_MISMATCH/);
  });

  it('parses LECMA1 CREATE_ASSET has_mint=1 and checks ext_mint(genesis, create_digest, asset_id, initial_supply)', () => {
    const parsed = parseLecma1(lecma1CreateMint);
    expect(parsed.op).toBe(1);
    const body = parsed.body as ParsedLecma1Create;
    expect(body.hasMint).toBe(true);
    expect(body.initialSupply).toBe(CREATE_MINT_INITIAL);
    expect(body.maxSupply).toBe(1_000_000n);
    expect(body.symbolBytes && new TextDecoder().decode(body.symbolBytes)).toBe('LEMINT');
    expect(body.mintBundle).not.toBeNull();
    expect(body.mintBundle!.length).toBe(264);
    expect(toHex(parsed.txid)).toBe(mintMeta.create_mint.txid_hex);
    const p = parseMintNoteBundle(body.mintBundle!);
    checkLecma1CreateMintPolicy(p, {
      genesisHash: GENESIS,
      createDigest: fromHex(mintMeta.create_mint.create_digest_hex),
      assetId: CREATE_MINT_ASSET_ID,
      initialSupply: body.initialSupply,
    });
    expect(() =>
      checkLecma1CreateMintPolicy(p, {
        genesisHash: GENESIS,
        createDigest: fromHex(mintMeta.create_mint.create_digest_hex),
        assetId: CREATE_MINT_ASSET_ID,
        initialSupply: body.initialSupply + 1n,
      }),
    ).toThrowError(/VALUE_BALANCE/);
  });

  it('rejects malformed embedded mint bundles (length, zero pool_in, non-canonical Fr, ext >= 2^253)', () => {
    expect(() => parseMintNoteBundle(new Uint8Array(263))).toThrowError(/MASP_V3_WIRE/);
    expect(() => parseMintNoteBundle(new Uint8Array(265))).toThrowError(/MASP_V3_WIRE/);
    const zeroPool = mintNoteLemon.slice();
    zeroPool.fill(0, 0, 8);
    expect(() => parseMintNoteBundle(zeroPool)).toThrowError(/VALUE_BALANCE/);
    const qLe = fromHex('30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001').reverse();
    for (const [off, re] of [
      [136, /canonical/i],
      [168, /canonical/i],
      [200, /canonical/i],
      [232, /canonical/i],
    ] as const) {
      const b = mintNoteLemon.slice();
      b.set(qLe, off);
      expect(() => parseMintNoteBundle(b), `offset ${off}`).toThrowError(re);
    }
    const extTop = mintNoteLemon.slice();
    extTop[232 + 31]! |= 0x20;
    expect(() => parseMintNoteBundle(extTop)).toThrowError(/NON_CANONICAL/);
  });
});

// ═════════════════════════════ 2) gate-v3 wasm verify_mint_note ═════════════════════════════

describe('Phase 14F — gate-v3 wasm ABI 2 verify_mint_note (pinned vk_mint_v3)', () => {
  it('verifies both real embedded mint bundles and rejects 1-bit flips in proof / pool_in / cm_out / asset_id / ext', () => {
    const good = parseMintNoteBundle(mintNoteLemon);
    expect(gateV3.verifyMintNote(good).ok).toBe(true);
    expect(gateV3.verifyMintNote(parseMintNoteBundle(mintNoteCreate)).ok).toBe(true);

    // 1-bit flips across the whole 264 B bundle must all fail.
    for (const pos of [0, 7, 8, 20, 70, 135, 136, 150, 167, 168, 199, 200, 220, 231, 232, 263]) {
      const b = mintNoteLemon.slice();
      b[pos]! ^= 0x01;
      const r = gateV3.verifyMintNoteRaw(b);
      expect(r.ok, `flip at ${pos} was accepted (code ${r.code})`).toBe(false);
      expect(r.code).toBeLessThan(0);
    }
    // Proof swap against another mint (token proof vs. this ext/asset): pairing failure.
    const swapped = mintNoteLemon.slice();
    swapped.set(mintNoteCreate.subarray(8, 136), 8);
    const rSwap = gateV3.verifyMintNoteRaw(swapped);
    expect(rSwap.ok).toBe(false);
    expect(rSwap.code).toBe(-12);
    expect(gateV3.verifyMintNoteRaw(new Uint8Array(265)).code).toBe(-14);
    expect(gateV3.verifyMintNoteRaw(new Uint8Array(263)).code).toBe(-26);
  });
});

// ═════════════════════════════ 3) E2E: create → mine → MINT → /v1/work → runMinerTick → LECBLK5 ═════════════════════════════

describe('Phase 14F — LECMA1 MINT E2E (create LEMON → mine → MINT via runMinerTick → supply updated)', () => {
  it('submits real MintNoteCircuit proof → masp_pending → /v1/work → runMinerTick LECBLK5 → total_supply / pool / mint_v3 leaves', async () => {
    const node = await makeNode();
    await createLemon(node);
    expect(node.doObj.readMeta().tip_height).toBe(1);
    expect(node.doObj.maspAssetRow(LEMON_ASSET_ID_HEX)!.total_supply_u64).toBe(0);

    // Smallest winning tick is far away; find one up-front so `NOW` stays fixed for the
    // `/v1/work` cache key (work JSON is fetched at NOW, the same instant the node clock is).
    const sub = await submitV3(node, lecma1Mint);
    expect(sub.status, JSON.stringify(sub.body)).toBe(202);
    expect(sub.body?.txid).toBe(mintMeta.mint.txid_hex);
    expect(count(node.tdo.sql, 'masp_pending', 'verified = 1')).toBe(1);
    // Pending reservations cover both minted cm_out commitments.
    const p = parseMintNoteBundle(mintNoteLemon);
    for (const cm of p.cmOut) {
      expect(
        one(node.tdo.sql, `SELECT ref FROM masp_pending_cm WHERE cm = ?1`, toBlob(cm))?.ref,
      ).toBe(`masp:${mintMeta.mint.txid_hex}`);
    }
    // Pending mint is NOT yet reflected in total_supply / registry.
    let assets = await getMaspAssets(node);
    expect(assets.status, JSON.stringify(assets.body)).toBe(200);
    expect(assets.body?.assets).toHaveLength(1);
    expect(assets.body?.assets?.[0]?.total_supply).toBe('0');
    expect(assets.body?.assets?.[0]?.max_supply).toBe('1000000');
    expect(assets.body?.assets?.[0]?.mint_enabled).toBe(true);
    expect(assets.body?.pending_count).toBe(1);

    // GET /v1/work exposes the verified pending MINT in pending.masp_hex.
    const w = await getWork(node, 'fedcba9876543210');
    expect(w.status, JSON.stringify(w.body)).toBe(200);
    expect(w.body?.pending?.masp_hex).toEqual([toHex(lecma1Mint)]);
    expect(w.body?.pending?.masp_count).toBe(1);
    const workJson = w.body!;

    // runMinerTick: real 96-hash solve → canonical LECBLK5 → POST /v1/block → admit.
    const winSec = findWinningTick(node, workJson);
    node.now.value = winSec;
    const win2 = await getWork(node, 'fedcba9876543210');
    expect(win2.body?.pending?.masp_hex).toEqual([toHex(lecma1Mint)]);
    const workAtWin = win2.body!;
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
      if (url.endsWith('/v1/work')) return jsonRes(workAtWin, { headers: okWorkHeaders() });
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
    expect(postedWire).not.toBeNull();
    expect(new TextDecoder().decode((postedWire as unknown as Uint8Array).subarray(0, 7))).toBe('LECBLK5');

    // Block admitted: pending drained, supply + pool + journal + mint_v3 leaves applied.
    expect(node.doObj.readMeta().tip_height).toBe(2);
    expect(count(node.tdo.sql, 'masp_pending')).toBe(0);
    expect(count(node.tdo.sql, 'masp_pending_cm')).toBe(0);
    const asset = node.doObj.maspAssetRow(LEMON_ASSET_ID_HEX)!;
    expect(asset.total_supply_u64).toBe(Number(MINT_AMOUNT));
    expect(asset.minted_total_u64).toBe(Number(MINT_AMOUNT));
    expect(asset.burned_total_u64).toBe(0);
    expect(asset.initial_supply_u64).toBe(0);
    const pool = node.doObj.maspPoolRow(LEMON_ASSET_ID_HEX)!;
    expect(pool.shielded_supply).toBe(Number(MINT_AMOUNT));
    expect(pool.total_shielded_in).toBe(Number(MINT_AMOUNT));
    expect(pool.total_unshielded_out).toBe(0);
    expect(pool.updated_height).toBe(2);
    const mintRow = one(node.tdo.sql, `SELECT * FROM masp_mints WHERE txid_hex = ?1`, mintMeta.mint.txid_hex);
    expect(mintRow?.kind).toBe('mint');
    expect(mintRow?.amount_lem).toBe(Number(MINT_AMOUNT));
    expect(mintRow?.asset_id_hex).toBe(LEMON_ASSET_ID_HEX);
    expect(one(node.tdo.sql, `SELECT kind FROM masp_txs WHERE txid_hex = ?1`, mintMeta.mint.txid_hex)?.kind).toBe('mint');
    // Pool flow: +250000 'mint' (+ the create's -5 LEC fee from block 1).
    const mintFlow = one(
      node.tdo.sql,
      `SELECT delta, kind FROM masp_pool_flows WHERE txid_hex = ?1 AND asset_id_hex = ?2`,
      mintMeta.mint.txid_hex,
      LEMON_ASSET_ID_HEX,
    );
    expect(mintFlow).toEqual({ delta: Number(MINT_AMOUNT), kind: 'mint' });
    // NCT leaves: 2 fee-bundle change outputs (block 1, masp_tx) + 2 minted notes (block 2, mint_v3).
    const bySource = countNctLeavesBySource(node.tdo.sql);
    expect(bySource.mint_v3).toBe(2);
    expect(bySource.masp_tx).toBe(2);
    const mintedLeaves = node.tdo.sql.db
      .prepare(`SELECT cm, txid FROM nct_leaves WHERE source = 'mint_v3' AND height = 2 ORDER BY leaf_index ASC`)
      .all() as Array<{ cm: Uint8Array; txid: Uint8Array }>;
    expect(mintedLeaves).toHaveLength(2);
    expect(toHex(new Uint8Array(mintedLeaves[0]!.cm))).toBe(toHex(p.cmOut[0]));
    expect(toHex(new Uint8Array(mintedLeaves[1]!.cm))).toBe(toHex(p.cmOut[1]));
    expect(toHex(new Uint8Array(mintedLeaves[0]!.txid))).toBe(mintMeta.mint.txid_hex);
    // Reorg journal: undo row for the LEMON pool at height 2 with the pre-mint counters.
    const undo = one(
      node.tdo.sql,
      `SELECT * FROM masp_pool_undo WHERE height = 2 AND asset_id_hex = ?1`,
      LEMON_ASSET_ID_HEX,
    );
    expect(undo?.created_in_block).toBe(0);
    expect(undo?.prev_shielded_supply).toBe(0);
    expect(undo?.prev_total_shielded_in).toBe(0);

    // GET /v1/masp/assets reflects the minted supply; pending drained.
    assets = await getMaspAssets(node);
    expect(assets.body?.assets?.[0]?.total_supply).toBe(MINT_AMOUNT.toString());
    expect(assets.body?.pending_count).toBe(0);

    // Idempotent-quiet resubmission of the mined MINT.
    const dup = await submitV3(node, lecma1Mint);
    expect(dup.status).toBe(202);
    expect(dup.body?.duplicate).toBe(true);
    expect(node.doObj.maspAssetRow(LEMON_ASSET_ID_HEX)!.total_supply_u64).toBe(Number(MINT_AMOUNT));
  });

  it('rejects a tampered MintNoteCircuit proof at the gate (re-signed envelope ⇒ 400 PROOF_INVALID, no pending row)', async () => {
    const node = await makeNode();
    await createLemon(node);
    const parsed = parseLecma1(lecma1Mint);
    const body = parsed.body as ParsedLecma1Mint;
    const badBundle = body.mintBundle.slice();
    badBundle[8 + 5]! ^= 0x01; // flip a byte inside the Groth16 proof
    const badTx = signLecma1Envelope({
      op: LECMA1_OP_MINT,
      body: mintBodyFor(body.assetId, body.amount, badBundle),
    });
    const srv = await (await import('../src/worker')).resolveShieldedV3Verifier(node.env);
    expect(srv.kind).toBe('wasm');
    const before = srv.kind === 'wasm' ? srv.verifier.wasmVerifyCalls : -1;
    const res = await submitV3(node, badTx);
    expect(res.status, JSON.stringify(res.body)).toBe(400);
    expect(res.body?.error?.lec_code).toBe('E-1103');
    expect(res.body?.error?.message).toMatch(/PROOF_INVALID: gate-v3 rejected/);
    const after = srv.kind === 'wasm' ? srv.verifier.wasmVerifyCalls : -1;
    expect(after).toBe(before + 1); // the gate actually ran on the structurally valid bundle
    expect(count(node.tdo.sql, 'masp_pending')).toBe(0);
    expect(count(node.tdo.sql, 'masp_pending_cm')).toBe(0);
  });

  it('rejects over-max_supply MINT BEFORE the gate (0 + 1,000,001 > max 1,000,000 ⇒ 400 MAX_SUPPLY_EXCEEDED; none pending)', async () => {
    const node = await makeNode();
    await createLemon(node);
    const overTx = buildLemonMintWithAmount(1_000_001n);
    const srv = await (await import('../src/worker')).resolveShieldedV3Verifier(node.env);
    const before = srv.kind === 'wasm' ? srv.verifier.wasmVerifyCalls : -1;
    const res = await submitV3(node, overTx);
    expect(res.status, JSON.stringify(res.body)).toBe(400);
    expect(res.body?.error?.lec_code).toBe('E-1103');
    expect(res.body?.error?.message).toMatch(/MAX_SUPPLY_EXCEEDED/);
    const after = srv.kind === 'wasm' ? srv.verifier.wasmVerifyCalls : -1;
    expect(after).toBe(before); // rejected by the cheap DO precheck, never reached the gate
    expect(count(node.tdo.sql, 'masp_pending')).toBe(0);
    expect(node.doObj.maspAssetRow(LEMON_ASSET_ID_HEX)!.total_supply_u64).toBe(0);
  });

  it('rejects a MINT that would push total_supply past max_supply after a mined mint (250,000 + 750,001 > 1,000,000)', async () => {
    const node = await makeNode();
    await createLemon(node);
    expect((await submitV3(node, lecma1Mint)).status).toBe(202);
    expect((await mineNextMasp(node, [lecma1Mint])).status).toBe(202);
    expect(node.doObj.maspAssetRow(LEMON_ASSET_ID_HEX)!.total_supply_u64).toBe(250_000);
    const overTx = buildLemonMintWithAmount(750_001n);
    const res = await submitV3(node, overTx);
    expect(res.status, JSON.stringify(res.body)).toBe(400);
    expect(res.body?.error?.message).toMatch(/MAX_SUPPLY_EXCEEDED/);
  });

  it('rejects a MINT whose minted cm_out is already reserved in masp_pending_cm or already an NCT leaf (409 E-1104 DUPLICATE_CM)', async () => {
    // (a) pending reservation under another flow
    {
      const node = await makeNode();
      await createLemon(node);
      const p = parseMintNoteBundle(mintNoteLemon);
      node.tdo.sql.exec(
        `INSERT INTO masp_pending_cm (cm, ref, expires_at) VALUES (?1, ?2, ?3)`,
        toBlob(p.cmOut[0]),
        `masp:${'ab'.repeat(32)}`,
        node.now.value + 3600,
      );
      const res = await submitV3(node, lecma1Mint);
      expect(res.status, JSON.stringify(res.body)).toBe(409);
      expect(res.body?.error?.lec_code).toBe('E-1104');
      expect(res.body?.error?.message).toMatch(/DUPLICATE_CM/);
      expect(count(node.tdo.sql, 'masp_pending')).toBe(0);
    }
    // (b) already an NCT leaf
    {
      const node = await makeNode();
      await createLemon(node);
      const p = parseMintNoteBundle(mintNoteLemon);
      node.tdo.sql.exec(
        `INSERT INTO nct_leaves (leaf_index, cm, height, source, txid) VALUES (?1, ?2, ?3, 'mint_v3', ?4)`,
        99,
        toBlob(p.cmOut[0]),
        99,
        toBlob(sha256(utf8Encode('other-mint-tx'))),
      );
      const res = await submitV3(node, lecma1Mint);
      expect(res.status, JSON.stringify(res.body)).toBe(409);
      expect(res.body?.error?.lec_code).toBe('E-1104');
      expect(res.body?.error?.message).toMatch(/DUPLICATE_CM/);
    }
  });
});

// ═════════════════════════════ 4) authority / renounce / transfer ═════════════════════════════

describe('Phase 14F — LECMA1 MINT authority checks (renounce + transfer owner)', () => {
  it('rejects MINT after RENOUNCE_MINT with 403 E-1122 MINT_NOT_AUTHORIZED (gate never called)', async () => {
    const node = await makeNode();
    await createLemon(node);
    const renounce = signLecma1Envelope({
      op: LECMA1_OP_RENOUNCE_MINT,
      body: encodeLecma1OpBody(LECMA1_OP_RENOUNCE_MINT, { assetId: LEMON_ASSET_ID }),
    });
    expect((await submitV3(node, renounce)).status).toBe(202);
    expect((await mineNextMasp(node, [renounce])).status).toBe(202);
    expect(node.doObj.maspAssetRow(LEMON_ASSET_ID_HEX)!.mint_authority_pk).toBeNull();
    const list = await getMaspAssets(node);
    expect(list.body?.assets?.[0]?.mint_enabled).toBe(false);

    const srv = await (await import('../src/worker')).resolveShieldedV3Verifier(node.env);
    const before = srv.kind === 'wasm' ? srv.verifier.wasmVerifyCalls : -1;
    const res = await submitV3(node, lecma1Mint);
    expect(res.status, JSON.stringify(res.body)).toBe(403);
    expect(res.body?.error?.lec_code).toBe('E-1122');
    expect(res.body?.error?.message).toMatch(/MINT_NOT_AUTHORIZED/);
    const after = srv.kind === 'wasm' ? srv.verifier.wasmVerifyCalls : -1;
    expect(after).toBe(before);
    expect(count(node.tdo.sql, 'masp_pending')).toBe(0);
  });

  it('requires the CURRENT mint_authority_pk signature: old key rejected after TRANSFER_OWNER, re-signed by new owner accepted', async () => {
    const node = await makeNode();
    await createLemon(node);
    const newOwnerSeed = sha256(utf8Encode('LEC14F_NEW_OWNER_SEED_V3'));
    const newOwnerPk = publicKeyFromSeed(newOwnerSeed);
    const transfer = signLecma1Envelope({
      op: LECMA1_OP_TRANSFER_OWNER,
      body: encodeLecma1OpBody(LECMA1_OP_TRANSFER_OWNER, {
        assetId: LEMON_ASSET_ID,
        newOwnerPk,
      }),
    });
    expect((await submitV3(node, transfer)).status).toBe(202);
    expect((await mineNextMasp(node, [transfer])).status).toBe(202);
    expect(node.doObj.maspAssetRow(LEMON_ASSET_ID_HEX)!.mint_authority_pk).toBe(toHex(newOwnerPk));

    // Old creator signature no longer matches the current authority ⇒ 400 (signature check).
    const stale = await submitV3(node, lecma1Mint);
    expect(stale.status, JSON.stringify(stale.body)).toBe(400);
    expect(stale.body?.error?.message).toMatch(/signature invalid/);

    // Same MINT body re-signed by the new mint authority is accepted and mines.
    const parsed = parseLecma1(lecma1Mint);
    const reSigned = signLecma1Envelope({
      op: LECMA1_OP_MINT,
      body: mintBodyFor(
        (parsed.body as ParsedLecma1Mint).assetId,
        (parsed.body as ParsedLecma1Mint).amount,
        (parsed.body as ParsedLecma1Mint).mintBundle,
      ),
      seed: newOwnerSeed,
    });
    expect(reSigned).not.toEqual(lecma1Mint);
    const ok = await submitV3(node, reSigned);
    expect(ok.status, JSON.stringify(ok.body)).toBe(202);
    expect((await mineNextMasp(node, [reSigned])).status).toBe(202);
    expect(node.doObj.maspAssetRow(LEMON_ASSET_ID_HEX)!.total_supply_u64).toBe(Number(MINT_AMOUNT));
  });
});

// ═════════════════════════════ 5) CREATE_ASSET with has_mint = 1 ═════════════════════════════

describe('Phase 14F — LECMA1 CREATE_ASSET with has_mint = 1 (initial supply straight into the pool)', () => {
  it('accepts real embedded MintNoteCircuit proof + fee-burn proof: asset registered with initial_supply = total_supply = 500,000', async () => {
    const node = await makeNode();
    seedCreateAnchors(node, lecma1CreateMint);
    const sub = await submitV3(node, lecma1CreateMint);
    expect(sub.status, JSON.stringify(sub.body)).toBe(202);
    expect(sub.body?.txid).toBe(mintMeta.create_mint.txid_hex);
    const p = parseMintNoteBundle(mintNoteCreate);
    for (const cm of p.cmOut) {
      expect(one(node.tdo.sql, `SELECT ref FROM masp_pending_cm WHERE cm = ?1`, toBlob(cm))?.ref).toBe(
        `masp:${mintMeta.create_mint.txid_hex}`,
      );
    }
    const mined = await mineNextMasp(node, [lecma1CreateMint]);
    expect(mined.status, JSON.stringify(mined.body)).toBe(202);
    expect(count(node.tdo.sql, 'masp_pending')).toBe(0);
    expect(count(node.tdo.sql, 'masp_pending_cm')).toBe(0);

    const asset = node.doObj.maspAssetRow(CREATE_MINT_ASSET_ID_HEX)!;
    expect(asset.symbol).toBe('LEMINT');
    expect(asset.initial_supply_u64).toBe(Number(CREATE_MINT_INITIAL));
    expect(asset.total_supply_u64).toBe(Number(CREATE_MINT_INITIAL));
    expect(asset.minted_total_u64).toBe(Number(CREATE_MINT_INITIAL));
    expect(asset.burned_total_u64).toBe(0);
    expect(asset.max_supply_u64).toBe(1_000_000);
    expect(asset.mint_authority_pk).toBe(mintMeta.creator_pubkey_hex);
    const pool = node.doObj.maspPoolRow(CREATE_MINT_ASSET_ID_HEX)!;
    expect(pool.shielded_supply).toBe(500_000);
    expect(pool.total_shielded_in).toBe(500_000);
    expect(pool.total_unshielded_out).toBe(0);
    const mintRow = one(node.tdo.sql, `SELECT * FROM masp_mints WHERE txid_hex = ?1`, mintMeta.create_mint.txid_hex);
    expect(mintRow?.kind).toBe('create');
    expect(mintRow?.amount_lem).toBe(500_000);
    expect(mintRow?.asset_id_hex).toBe(CREATE_MINT_ASSET_ID_HEX);
    // Atomic 5 LEC fee burn remains accounted.
    const feeRow = one(node.tdo.sql, `SELECT amount_lem, kind FROM masp_burns WHERE txid_hex = ?1`, mintMeta.create_mint.txid_hex);
    expect(feeRow).toEqual({ amount_lem: 500_000_000, kind: 'fee' });
    // Leaves: 2 fee-bundle change outputs (`masp_tx`) + 2 initial-supply notes (`mint_v3`) = 4.
    const leaves = node.tdo.sql.db
      .prepare(`SELECT cm, source, txid FROM nct_leaves ORDER BY leaf_index ASC`)
      .all() as Array<{ cm: Uint8Array; source: string; txid: Uint8Array }>;
    expect(leaves).toHaveLength(4);
    expect(leaves.map((l) => l.source)).toEqual(['masp_tx', 'masp_tx', 'mint_v3', 'mint_v3']);
    expect(toHex(new Uint8Array(leaves[2]!.cm))).toBe(toHex(p.cmOut[0]));
    expect(toHex(new Uint8Array(leaves[3]!.cm))).toBe(toHex(p.cmOut[1]));
    expect(toHex(new Uint8Array(leaves[2]!.txid))).toBe(mintMeta.create_mint.txid_hex);
    // Registry view reflects the initial supply.
    const list = await getMaspAssets(node);
    expect(list.body?.assets?.[0]?.asset_id).toBe(CREATE_MINT_ASSET_ID_HEX);
    expect(list.body?.assets?.[0]?.total_supply).toBe('500000');
    expect(list.body?.assets?.[0]?.symbol).toBe('LEMINT');
  });

  it('rejects a CREATE has_mint=1 with a tampered embedded mint proof at the gate (re-signed ⇒ 400 PROOF_INVALID)', async () => {
    const node = await makeNode();
    seedCreateAnchors(node, lecma1CreateMint);
    const parsed = parseLecma1(lecma1CreateMint);
    const body = parsed.body as ParsedLecma1Create;
    const badBundle = body.mintBundle!.slice();
    badBundle[8]! ^= 0x01;
    const badBody = (await import('../src/shielded-v3')).encodeLecma1CreateBody({
      creatorOtPk: body.creatorOtPk,
      creationSalt: body.creationSalt,
      nonce: body.nonce,
      nameBytes: body.nameBytes,
      symbolBytes: body.symbolBytes,
      decimals: body.decimals,
      flags: body.flags,
      initialSupply: body.initialSupply,
      maxSupply: body.maxSupply,
      iconMime: body.iconMime,
      iconSha256: body.iconSha256,
      descriptionBytes: body.descriptionBytes,
      feeBundle: body.feeBundle,
      hasMint: true,
      mintBundle: badBundle,
    });
    const badTx = signLecma1Envelope({ op: 1, body: badBody });
    const res = await submitV3(node, badTx);
    expect(res.status, JSON.stringify(res.body)).toBe(400);
    expect(res.body?.error?.lec_code).toBe('E-1103');
    expect(res.body?.error?.message).toMatch(/PROOF_INVALID: gate-v3 rejected/);
    expect(count(node.tdo.sql, 'masp_pending')).toBe(0);
  });

  it('rejects a CREATE has_mint=1 whose embedded mint ext does not bind create_digest (precheck EXT_DATA_MISMATCH)', async () => {
    const node = await makeNode();
    seedCreateAnchors(node, lecma1CreateMint);
    const parsed = parseLecma1(lecma1CreateMint);
    const body = parsed.body as ParsedLecma1Create;
    // Rebuild the embedded mint bundle for another asset (LEMON) with pool_in matching
    // initial_supply: policy rejects ASSET_ID_INVALID before any gate work.
    const lemonNote = parseMintNoteBundle(mintNoteLemon);
    const wrongAssetBundle = encodeMintNoteBundle({
      poolIn: body.initialSupply,
      proof: lemonNote.proof,
      cmOut: [lemonNote.cmOut[0], lemonNote.cmOut[1]],
      assetId: LEMON_ASSET_ID,
      extDataHash: lemonNote.extDataHash,
    });
    const badBody = (await import('../src/shielded-v3')).encodeLecma1CreateBody({
      creatorOtPk: body.creatorOtPk,
      creationSalt: body.creationSalt,
      nonce: body.nonce,
      nameBytes: body.nameBytes,
      symbolBytes: body.symbolBytes,
      decimals: body.decimals,
      flags: body.flags,
      initialSupply: body.initialSupply,
      maxSupply: body.maxSupply,
      iconMime: body.iconMime,
      iconSha256: body.iconSha256,
      descriptionBytes: body.descriptionBytes,
      feeBundle: body.feeBundle,
      hasMint: true,
      mintBundle: wrongAssetBundle,
    });
    const badTx = signLecma1Envelope({ op: 1, body: badBody });
    const res = await submitV3(node, badTx);
    expect(res.status, JSON.stringify(res.body)).toBe(400);
    expect(res.body?.error?.lec_code).toBe('E-1121');
    expect(res.body?.error?.message).toMatch(/ASSET_ID_INVALID/);
    expect(count(node.tdo.sql, 'masp_pending')).toBe(0);
  });
});

// ═════════════════════════════ 6) /v1/sync fail-closed + rollback ═════════════════════════════

describe('Phase 14F — /v1/sync fail-closed + reorg rollback restores total_supply', () => {
  it('block proof budget counts the embedded mint proof: CREATE has_mint=1 (weight 2) + LECS3 rejected 400 E-1115 BLOCK_CPU_BUDGET', async () => {
    const node = await makeNode();
    seedCreateAnchors(node, lecma1CreateMint);
    expect((await submitV3(node, lecma1CreateMint)).status).toBe(202);
    // 2 + 1 = 3 Groth16 proofs > MAX_MASP_PROOFS_PER_BLOCK (2): rejected before admission.
    const over = await mineNextMasp(node, [lecma1CreateMint, lecs3TransferLec]);
    expect(over.status, JSON.stringify(over.body)).toBe(409);
    expect(over.body?.error?.lec_code).toBe('E-1115');
    expect(over.body?.error?.message).toMatch(/BLOCK_CPU_BUDGET/);
    expect(node.doObj.readMeta().tip_height).toBe(0);
    expect(count(node.tdo.sql, 'masp_assets')).toBe(0);
    // The same CREATE has_mint=1 alone (weight 2 = budget) is accepted.
    const ok = await mineNextMasp(node, [lecma1CreateMint]);
    expect(ok.status, JSON.stringify(ok.body)).toBe(202);
    expect(node.doObj.readMeta().tip_height).toBe(1);
    expect(count(node.tdo.sql, 'masp_assets')).toBe(1);
  });

  it('POST /v1/sync rejects any branch block carrying masp_items (fail-closed SYNC_BRANCH)', async () => {
    const node = await makeNode();
    const res = await httpJson(
      'POST',
      '/v1/sync',
      JSON.stringify({ branch: [{ masp_items: [{ bytes_hex: toHex(lecma1Mint) }] }] }),
      { 'content-type': 'application/json' },
      node.env,
    );
    expect(res.status, JSON.stringify(res.body)).toBe(400);
    expect(res.body?.error?.message).toMatch(/SYNC_BRANCH: branch block 1 carries MASP v3 items/);
  });

  it('rollbackMaspState(1) unwinds a mined MINT: total_supply 250000→0, pool counters restored, mint row/journal removed', async () => {
    const node = await makeNode();
    await createLemon(node);
    expect((await submitV3(node, lecma1Mint)).status).toBe(202);
    expect((await mineNextMasp(node, [lecma1Mint])).status).toBe(202);
    expect(node.doObj.maspAssetRow(LEMON_ASSET_ID_HEX)!.total_supply_u64).toBe(250_000);
    expect(node.doObj.maspPoolRow(LEMON_ASSET_ID_HEX)!.shielded_supply).toBe(250_000);

    node.doObj.rollbackMaspState(1);

    const asset = node.doObj.maspAssetRow(LEMON_ASSET_ID_HEX)!;
    expect(asset.total_supply_u64).toBe(0);
    expect(asset.minted_total_u64).toBe(0);
    expect(asset.burned_total_u64).toBe(0);
    const pool = node.doObj.maspPoolRow(LEMON_ASSET_ID_HEX)!;
    expect(pool.shielded_supply).toBe(0);
    expect(pool.total_shielded_in).toBe(0);
    expect(pool.total_unshielded_out).toBe(0);
    expect(pool.updated_height).toBe(1);
    expect(count(node.tdo.sql, 'masp_mints')).toBe(0);
    expect(count(node.tdo.sql, 'masp_txs', `txid_hex = '${mintMeta.mint.txid_hex}'`)).toBe(0);
    expect(count(node.tdo.sql, 'masp_pool_flows', `txid_hex = '${mintMeta.mint.txid_hex}'`)).toBe(0);
    expect(count(node.tdo.sql, 'masp_pool_undo', 'height > 1')).toBe(0);
    // The surviving create's 5 LEC fee burn is untouched.
    expect(count(node.tdo.sql, 'masp_burns', `txid_hex = '${createMeta.lecma1_txid_hex}' AND kind = 'fee'`)).toBe(1);
    expect(count(node.tdo.sql, 'masp_assets')).toBe(1);
  });
});
