/**
 * Phase 8B Wave 3 — `LECBLK3` shielded block carrier end-to-end suite.
 *
 * Covers:
 *  - `LECBLK3` block wire codec: `LECBLK1` / `LECBLK2` stay byte-identical,
 *    `LECBLK3` carries `LECT1` public txs AND `LECS1` shielded bundles, and the
 *    strict decoder rejects bad magic, trailing bytes, `> 2` bundles, weight `> 8`,
 *    truncated `LECS1`, non-canonical `< q` scalars and zero-bundle LECBLK3;
 *  - full real lifecycle: `POST /v1/submit` (real `proof2_shielded.bin`) →
 *    `GET /v1/work` `pending.shielded_hex` → miner packs a real `LECBLK3` →
 *    `POST /v1/block` re-verifies the Groth16 proof in WASM at the edge →
 *    `admitBlock` updates the BN254 NCT, nullifiers, `nct_undo`, drains
 *    `shielded_pending` → `/v1/headers/:height` + `/v1/compact` expose
 *    `shielded_bundle_count` / `shielded_leaf_count`;
 *  - mixed `LECBLK3` block carrying BOTH a real `LECT1` transfer and a real `LECS1`
 *    shielded bundle;
 *  - a real `cloud-miner` `runMinerTick` that reads the live `/v1/work`, packs the
 *    pending shielded bundle into `LECBLK3` and gets it admitted 202;
 *  - adversarial: 1-bit tampered proof hidden inside `LECBLK3`, duplicate nullifier
 *    across two bundles in one block, reuse of a confirmed nullifier, forged anchor,
 *    over-cap count/weight, trailing bytes, truncated `LECS1`, non-canonical scalar,
 *    and a DO-level `SHIELDED_NOT_VERIFIED` refusal for a bundle that never passed
 *    the edge gate — every rejection leaves chain state byte-for-byte unchanged.
 */
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { beforeAll, describe, expect, it } from 'vitest';
import initWasm, * as wasmExports from '../../web/packages/core/src/wasm/pkg/lec_wasm.js';

import { handleRequest, resetAllIsolateState, type WorkerEnv } from '../src/worker';
import { EMPTY_NOTE_TREE_ROOT_HEX, type ChainDO } from '../src/chain-do';
import { InMemoryEdgeCache, InProcessDoNamespace, makeTestDo, type TestDo } from './helpers/node-sql';
import { headerForTip, mineHeader, bytes32 } from './helpers/block-builder';
import { compileGateWasm } from './helpers/groth16-fixtures';
import { signCard, workBody } from './helpers/peer-cards';
import { bech32mEncodeRaw } from './helpers/faucet-address';
import {
  encodeBlockWire,
  encodeLightPowHeader,
  computeBodyRootHex,
  lwma1NextTarget,
  parseBlockWire,
  type LightPowHeader,
} from '../src/light-pow';
import {
  SHIELDED_HEADER_BYTES,
  SHIELDED_MAX_ACTION_WEIGHT,
  SHIELDED_MAX_BUNDLE_BYTES,
  SHIELDED_MAX_BUNDLES_PER_BLOCK,
  SHIELDED_PROOF_BYTES,
  checkShieldedPolicy,
  parseShieldedBundle,
  shieldedFixtureToBundle,
} from '../src/shielded-v1';
import { BN254_FR_MODULUS } from '../src/poseidon-bn254';
import {
  appendNctLeaves,
  computeShieldedTxid,
  emptyNctState,
  decodeAddedNullifiers,
  isValidAnchor,
  loadNctState,
  nctRootHex,
} from '../src/nct';
import { fromHex, toHex } from '../src/crypto';
import {
  LECBLK2_MAGIC,
  LECBLK3_MAGIC,
  LECT1_KIND_TRANSFER,
  LECT1_NETWORK_ID,
  LECT1_VERSION,
  LecError,
} from '../src/types';
import { encodeLect1Tx, lect1SigHash, lect1TxidHex, publicAccountId, type Lect1Tx } from '../src/lect1';
import { FAUCET_DRIP_LEM } from '../src/faucet';
import {
  buildCandidateHeader,
  deriveNonceBase,
  parseWorkBody,
  runMinerTick,
  solveBounded,
  tickIdFor,
} from '../src/cloud-miner';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const FIX_DIR = path.resolve(HERE, '../../../crates/lec-groth16-shielded/fixtures');
const WASM_DIR = path.resolve(HERE, '../../web/packages/core/src/wasm/pkg');
const NOW = 1_800_000_000;
const ORIGIN = 'https://lec.example.org';
const MINER_ID = '0123456789abcdef';
const FAUCET_SEED_HEX = '11'.repeat(32);

function readFix(name: string): Uint8Array {
  return new Uint8Array(fs.readFileSync(path.join(FIX_DIR, name)));
}

const inputs2 = readFix('inputs2_shielded.bin');
const proof2 = readFix('proof2_shielded.bin');
const inputs8 = readFix('inputs8_shielded.bin');
const proof8 = readFix('proof8_shielded.bin');
const bundle2Bytes = shieldedFixtureToBundle(proof2, inputs2);
const bundle8Bytes = shieldedFixtureToBundle(proof8, inputs8);
const parsed2 = parseShieldedBundle(bundle2Bytes);
const parsed8 = parseShieldedBundle(bundle8Bytes);

let wasmModule: WebAssembly.Module;

beforeAll(async () => {
  wasmModule = await compileGateWasm();
});

// ───────────────────────────── wallet WASM ─────────────────────────────

let wasmReady = false;
async function loadWalletWasm(): Promise<typeof wasmExports> {
  if (!wasmReady) {
    const bytes = fs.readFileSync(path.join(WASM_DIR, 'lec_wasm_bg.wasm'));
    await initWasm({ module_or_path: new Uint8Array(bytes) });
    wasmReady = true;
  }
  return wasmExports;
}

// ───────────────────────────── node harness ─────────────────────────────

interface Node {
  tdo: TestDo;
  doObj: ChainDO;
  env: WorkerEnv;
  now: { value: number };
}

async function makeNode(overrides: Partial<WorkerEnv> = {}): Promise<Node> {
  resetAllIsolateState();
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
    GATE_WASM_MODULE: wasmModule,
    ...overrides,
  };
  return { tdo, doObj: tdo.doObj, env, now: tdo.now };
}

async function httpJson(
  method: 'GET' | 'POST',
  p: string,
  body: Uint8Array | string | undefined,
  headers: Record<string, string>,
  env: WorkerEnv,
): Promise<{ status: number; body: Record<string, any> | null }> {
  const hdrs: Record<string, string> = { ...headers };
  // Phase 8B Wave 4: POST /v1/submit requires an allowed binary media type (415 otherwise).
  if (method === 'POST' && p === '/v1/submit' && hdrs['content-type'] === undefined && hdrs['Content-Type'] === undefined) {
    hdrs['content-type'] = 'application/lecs1';
  }
  const init: RequestInit = { method, headers: hdrs };
  if (body !== undefined) init.body = body as unknown as BodyInit;
  const res = await handleRequest(new Request(`${ORIGIN}${p}`, init), env);
  const text = await res.text();
  let parsed: Record<string, any> | null = null;
  try {
    parsed = text ? (JSON.parse(text) as Record<string, any>) : null;
  } catch {
    parsed = null;
  }
  return { status: res.status, body: parsed };
}

async function freshWork(node: Node): Promise<{ status: number; body: Record<string, any> | null }> {
  // Edge cache has no TTL in the in-memory double: a fresh cache each call mirrors
  // a real 2 s cache expiry so the read hits live DO pending state.
  node.env.EDGE_CACHE = new InMemoryEdgeCache();
  return httpJson('GET', '/v1/work', undefined, { 'X-LEC-Miner-Id': MINER_ID }, node.env);
}

/** Mine the next block exactly like a real miner: header from the live tip, canonical wire. */
async function mineNext(
  node: Node,
  opts: { publicTxs?: Uint8Array[]; bundles?: Uint8Array[]; shielded?: Uint8Array[]; minerTag?: string } = {},
): Promise<{ status: number; body: Record<string, any> | null; wire: Uint8Array; hashHex: string; header: LightPowHeader }> {
  const win = node.doObj.getPowWindow();
  const tip = win.tip;
  node.now.value = Math.max(node.now.value + 60, tip.timestamp + 1);
  const expectedTarget = lwma1NextTarget(BigInt(tip.tip_target), win.window.map((r) => BigInt(r.timestamp)));
  const header = headerForTip(tip, {
    networkId: win.chain.network_id,
    circuitVersion: win.chain.circuit_version,
    target: expectedTarget,
    timestamp: BigInt(Math.max(tip.timestamp + 1, node.now.value)),
    minerPk: bytes32(opts.minerTag ?? 'miner'),
    payoutAddrHash: bytes32('payout'),
  });
  const mined = await mineHeader(header, { genesisHash: win.chain.genesis_hash, chainId: win.chain.chain_id });
  const wire = encodeBlockWire(mined.header, opts.bundles ?? [], opts.publicTxs ?? [], opts.shielded ?? []);
  const r = await httpJson('POST', '/v1/block', wire, { 'content-type': 'application/lec-block' }, node.env);
  return { ...r, wire, hashHex: mined.hashHex, header: mined.header };
}

/** Test-chain anchor history: seed the fixture anchors at height 0 (testnet fixture setup). */
function seedFixtureAnchors(sql: TestDo['sql']): void {
  for (const inputs of [inputs2, inputs8]) {
    const kind = inputs === inputs2 ? 2 : 8;
    for (let i = 0; i < kind; i++) {
      const anchorHex = toHex(inputs.slice((4 * i + 1) * 32, (4 * i + 1) * 32 + 32));
      sql.exec(
        `INSERT INTO valid_anchors (anchor, height, tree_size) VALUES (?1, 0, 0) ON CONFLICT(anchor) DO NOTHING`,
        anchorHex.toLowerCase(),
      );
    }
  }
}

function count(sql: TestDo['sql'], table: string, where = '1=1', ...args: unknown[]): number {
  const r = sql.db.prepare(`SELECT COUNT(*) AS c FROM ${table} WHERE ${where}`).get(...(args as never[])) as
    | { c: number }
    | undefined;
  return Number(r?.c ?? 0);
}

/** Full chain + shielded-mempool state snapshot used to prove atomic zero-change rejections. */
function stateSnapshot(node: Node) {
  const m = node.doObj.readMeta();
  const sql = node.tdo.sql;
  return {
    tip_height: m.tip_height,
    tip_hash: m.tip_hash,
    note_root: m.note_root,
    note_tree_size: m.note_tree_size,
    nullifier_root: m.nullifier_root,
    value_pools_root: m.value_pools_root,
    nct_tree_size: loadNctState(sql).treeSize,
    shielded_pending: count(sql, 'shielded_pending'),
    pending_shielded_nullifiers: count(sql, 'pending_shielded_nullifiers'),
    shielded_nullifiers: count(sql, 'shielded_nullifiers'),
    shielded_txs: count(sql, 'shielded_txs'),
    nct_undo: count(sql, 'nct_undo'),
    valid_anchors: count(sql, 'valid_anchors'),
    public_txs: count(sql, 'public_txs'),
    public_utxos: count(sql, 'public_utxos'),
    pending_public_txs: count(sql, 'pending_public_txs'),
  };
}

// ───────────────────────────── header/wire crafting ─────────────────────────────

function dummyHeader(over: Partial<LightPowHeader> = {}): LightPowHeader {
  return {
    version: 1,
    networkId: 1,
    height: 1n,
    prevHash: bytes32('prev'),
    timestamp: 1_800_000_001n,
    noteRoot: bytes32('note'),
    nullifierRoot: bytes32('nf'),
    valuePoolsRoot: bytes32('vp'),
    turnstileRoot: bytes32('ts'),
    validatorSetRoot: bytes32('vs'),
    noteTreeSize: 0n,
    nullifierTreeSize: 0n,
    feeStep: 1n,
    circuitVersion: 3,
    minerPk: bytes32('miner'),
    payoutAddrHash: bytes32('payout'),
    target: 1n << 52n,
    nonce: 7n,
    ...over,
  };
}

/**
 * Hand-assemble a `LECBLK3` wire WITHOUT any validation, so tests can craft
 * adversarial blocks (shielded count 3, weight 10, trailing bytes, truncated LECS1…).
 */
function craftLecblk3Wire(
  header: LightPowHeader,
  parts: {
    publicTxs?: Uint8Array[];
    shielded?: Uint8Array[];
    /** Override the shielded_count byte (default = shielded.length). */
    shieldedCount?: number;
    /** Extra raw bytes inserted between the sections and the trailer. */
    trailing?: number;
  } = {},
): Uint8Array {
  const headerBytes = encodeLightPowHeader(header);
  const pub = parts.publicTxs ?? [];
  const sh = parts.shielded ?? [];
  const shCount = parts.shieldedCount ?? sh.length;
  const trailing = parts.trailing ?? 0;
  let total = 7 + 316 + 1 + 1;
  for (const p of pub) total += 4 + p.length;
  total += 1;
  for (const s of sh) total += 4 + s.length;
  total += trailing + 4;
  const out = new Uint8Array(total);
  const dv = new DataView(out.buffer);
  for (let i = 0; i < 7; i++) out[i] = LECBLK3_MAGIC.charCodeAt(i);
  out.set(headerBytes, 7);
  let o = 7 + 316;
  out[o++] = 0; // bundle_count (no legacy LECB1 bundles)
  out[o++] = pub.length;
  for (const p of pub) {
    dv.setUint32(o, p.length, true);
    o += 4;
    out.set(p, o);
    o += p.length;
  }
  out[o++] = shCount;
  for (const s of sh) {
    dv.setUint32(o, s.length, true);
    o += 4;
    out.set(s, o);
    o += s.length;
  }
  o += trailing;
  dv.setUint32(o, total, true);
  return out;
}

function expectLecError(fn: () => unknown, code: string, pattern?: RegExp): void {
  let threw = false;
  try {
    fn();
  } catch (err) {
    threw = true;
    expect(err, `expected LecError ${code}`).toBeInstanceOf(LecError);
    expect((err as LecError).lecCode).toBe(code);
    if (pattern) expect((err as Error).message).toMatch(pattern);
  }
  if (!threw) throw new Error(`expected LecError ${code}`);
}

function expectedNctRoot(afterLeaves: bigint[]): string {
  return nctRootHex(appendNctLeaves(emptyNctState(), afterLeaves).state);
}

/** Raw 32-byte little-endian encoding of ANY u256 (including values ≥ q, e.g. `q` itself). */
function bigintToLE32(v: bigint): Uint8Array {
  const out = new Uint8Array(32);
  let x = v;
  for (let i = 0; i < 32; i++) {
    out[i] = Number(x & 0xffn);
    x >>= 8n;
  }
  return out;
}

// ───────────────────────────── LECT1 helpers (mixed block) ─────────────────────────────

interface Key {
  key: CryptoKey;
  pk: Uint8Array;
  accountId: Uint8Array;
  accountIdHex: string;
  address: string;
}

async function genKey(): Promise<Key> {
  const kp = (await crypto.subtle.generateKey({ name: 'Ed25519' }, true, ['sign', 'verify'])) as CryptoKeyPair;
  const pk = new Uint8Array(await crypto.subtle.exportKey('raw', kp.publicKey));
  const accountId = publicAccountId(pk);
  const payload = new Uint8Array(22);
  payload[0] = 1;
  payload[1] = LECT1_NETWORK_ID;
  payload.set(accountId, 2);
  return {
    key: kp.privateKey,
    pk,
    accountId,
    accountIdHex: toHex(accountId),
    address: bech32mEncodeRaw('tut', payload),
  };
}

async function signTransfer(
  genesisHashHex: string,
  inputs: Array<{ txidHex: string; vout: number; key: Key; valueLem: bigint }>,
  outputs: Array<{ valueLem: bigint; accountId: Uint8Array }>,
): Promise<{ tx: Lect1Tx; wire: Uint8Array; txid: string }> {
  const tx: Lect1Tx = {
    version: LECT1_VERSION,
    kind: LECT1_KIND_TRANSFER,
    genesisHash: fromHex(genesisHashHex),
    networkId: LECT1_NETWORK_ID,
    expiryHeight: 0n,
    inputs: inputs.map((inp) => ({
      prevTxid: fromHex(inp.txidHex),
      prevVout: inp.vout,
      spenderPk: inp.key.pk,
      signature: new Uint8Array(64),
    })),
    outputs: outputs.map((o) => ({ valueLem: o.valueLem, accountId: o.accountId })),
  };
  const digest = lect1SigHash(tx);
  for (let i = 0; i < inputs.length; i++) {
    tx.inputs[i]!.signature = new Uint8Array(await crypto.subtle.sign({ name: 'Ed25519' }, inputs[i]!.key.key, digest));
  }
  return { tx, wire: encodeLect1Tx(tx), txid: lect1TxidHex(tx) };
}

// ═════════════════════════════ 1) LECBLK3 wire codec ═════════════════════════════

describe('LECBLK3 block wire — LECBLK1/LECBLK2 byte-identical, LECBLK3 strict codec', () => {
  it('LECBLK1 round-trips byte-identically (no public, no shielded) and keeps the legacy magic', () => {
    const h = dummyHeader();
    const wire = encodeBlockWire(h, []);
    expect(new TextDecoder().decode(wire.subarray(0, 7))).toBe('LECBLK1');
    const parsed = parseBlockWire(wire);
    expect(parsed.wireVersion).toBe(1);
    expect(parsed.publicTxs).toEqual([]);
    expect(parsed.shieldedBundles).toEqual([]);
    expect(parsed.shieldedWeight).toBe(0);
    expect(parsed.totalBytes).toBe(wire.length);
    expect(parsed.totalBytes).toBe(7 + 316 + 1 + 4);
    expect(toHex(encodeBlockWire(parsed.header, []))).toBe(toHex(wire));
    expect(toHex(encodeBlockWire(parsed.header, [], [], []))).toBe(toHex(wire));
    expect(toHex(parsed.headerBytes)).toBe(toHex(encodeLightPowHeader(h)));
  });

  it('LECBLK2 round-trips byte-identically (public only) — no shielded ⇒ still LECBLK2, never LECBLK3', () => {
    const h = dummyHeader();
    const fakeTx = new Uint8Array(120).fill(0xab);
    const wire = encodeBlockWire(h, [], [fakeTx]);
    expect(new TextDecoder().decode(wire.subarray(0, 7))).toBe(LECBLK2_MAGIC);
    expect(wire.length).toBe(7 + 316 + 1 + 1 + 4 + fakeTx.length + 4);
    const parsed = parseBlockWire(wire);
    expect(parsed.wireVersion).toBe(2);
    expect(parsed.publicTxs).toEqual([fakeTx]);
    expect(parsed.shieldedBundles).toEqual([]);
    expect(parsed.shieldedWeight).toBe(0);
    expect(toHex(encodeBlockWire(parsed.header, [], parsed.publicTxs))).toBe(toHex(wire));
    expect(toHex(encodeBlockWire(parsed.header, [], parsed.publicTxs, []))).toBe(toHex(wire));
  });

  it('encodes LECBLK3 iff shielded bundles are present; mixed (public + shielded) round-trips exactly', () => {
    const h = dummyHeader();
    const publicTx = new Uint8Array(64).fill(0xcd);
    // shielded only
    const shieldOnly = encodeBlockWire(h, [], [], [bundle2Bytes]);
    expect(new TextDecoder().decode(shieldOnly.subarray(0, 7))).toBe(LECBLK3_MAGIC);
    expect(shieldOnly.length).toBe(7 + 316 + 1 + 1 + 1 + 4 + bundle2Bytes.length + 4);
    const p1 = parseBlockWire(shieldOnly);
    expect(p1.wireVersion).toBe(3);
    expect(p1.publicTxs).toEqual([]);
    expect(p1.shieldedBundles).toHaveLength(1);
    expect(toHex(p1.shieldedBundles[0]!)).toBe(toHex(bundle2Bytes));
    expect(p1.shieldedWeight).toBe(2);
    expect(toHex(encodeBlockWire(p1.header, [], p1.publicTxs, p1.shieldedBundles))).toBe(toHex(shieldOnly));

    // mixed: public tx + shielded bundle in the SAME block
    const mixed = encodeBlockWire(h, [], [publicTx], [bundle2Bytes]);
    expect(new TextDecoder().decode(mixed.subarray(0, 7))).toBe(LECBLK3_MAGIC);
    const p2 = parseBlockWire(mixed);
    expect(p2.wireVersion).toBe(3);
    expect(p2.publicTxs).toEqual([publicTx]);
    expect(p2.shieldedBundles).toHaveLength(1);
    expect(p2.header.height).toBe(1n);
    expect(toHex(encodeBlockWire(p2.header, [], p2.publicTxs, p2.shieldedBundles))).toBe(toHex(mixed));

    // two K=2 bundles: weight 4 ≤ 8, count 2 ≤ 2
    const two = encodeBlockWire(h, [], [], [bundle2Bytes, bundle2Bytes]);
    expect(parseBlockWire(two).shieldedWeight).toBe(4);
    // a single K=8 bundle: weight exactly 8 is allowed
    const eight = encodeBlockWire(h, [], [], [bundle8Bytes]);
    expect(parseBlockWire(eight).shieldedWeight).toBe(SHIELDED_MAX_ACTION_WEIGHT);
  });

  it('rejects malformed magic, truncated bodies, trailing bytes and non-canonical zero-bundle LECBLK3', () => {
    const h = dummyHeader();
    const good = encodeBlockWire(h, [], [], [bundle2Bytes]);

    // bad magic
    const badMagic = good.slice();
    badMagic.set(new TextEncoder().encode('LECBLK9'), 0);
    expectLecError(() => parseBlockWire(badMagic), 'E-1103', /BLOCK_WIRE: invalid magic/);

    // appended byte ⇒ trailer mismatch
    expectLecError(() => parseBlockWire(Uint8Array.from([...good, 0])), 'E-1103', /BLOCK_WIRE: block_len trailer/);

    // byte inserted BEFORE the trailer with a re-written trailer ⇒ trailing-byte rejection
    const withTrailing = craftLecblk3Wire(h, { shielded: [bundle2Bytes], trailing: 1 });
    expectLecError(() => parseBlockWire(withTrailing), 'E-1103', /trailing byte/);

    // truncated body
    expectLecError(() => parseBlockWire(good.slice(0, good.length - 8)), 'E-1103', /BLOCK_WIRE/);

    // LECBLK3 with zero shielded bundles is a non-canonical encoding
    const zeroBundle = craftLecblk3Wire(h, { shielded: [], shieldedCount: 0 });
    expectLecError(() => parseBlockWire(zeroBundle), 'E-1103', /non-canonical LECBLK3 with zero shielded bundles/);

    // spliced magic: LECBLK2 body under a LECBLK3 magic ⇒ missing shielded_count / trailing
    const v2 = encodeBlockWire(h, [], [new Uint8Array(32).fill(9)]);
    const spliced = new Uint8Array(v2.length + 2);
    spliced.set(new TextEncoder().encode('LECBLK3'), 0);
    spliced.set(v2.subarray(7), 7);
    new DataView(spliced.buffer).setUint32(spliced.length - 4, spliced.length, true);
    expect(() => parseBlockWire(spliced)).toThrow(LecError);
  });

  it('rejects > 2 shielded bundles and total action weight > 8 (encode + decode)', () => {
    const h = dummyHeader();
    // encoder refuses
    expectLecError(() => encodeBlockWire(h, [], [], [bundle2Bytes, bundle2Bytes, bundle2Bytes]), 'E-1112', /shielded bundles/);
    expectLecError(() => encodeBlockWire(h, [], [], [bundle8Bytes, bundle2Bytes]), 'E-1112', /action weight 10/);
    expectLecError(() => encodeBlockWire(h, [], [], [bundle8Bytes, bundle8Bytes]), 'E-1112', /action weight/);

    // crafted wire: 3 bundles (count cap)
    const three = craftLecblk3Wire(h, { shielded: [bundle2Bytes, bundle2Bytes, bundle2Bytes] });
    expectLecError(() => parseBlockWire(three), 'E-1112', /3 shielded bundles; max 2/);

    // crafted wire: K=8 + K=2 ⇒ weight 10 (weight cap)
    const overWeight = craftLecblk3Wire(h, { shielded: [bundle8Bytes, bundle2Bytes] });
    expectLecError(() => parseBlockWire(overWeight), 'E-1112', /action weight 10 > MAX_ACTION_WEIGHT=8/);

    // crafted wire: declared count > 2 but only one bundle present is still rejected on the count byte
    const declared3 = craftLecblk3Wire(h, { shielded: [bundle2Bytes], shieldedCount: 3 });
    expectLecError(() => parseBlockWire(declared3), 'E-1112', /3 shielded bundles; max 2/);
  });

  it('rejects truncated LECS1 and non-canonical (< q) scalars inside LECBLK3', () => {
    const h = dummyHeader();
    // truncated LECS1 (100 B of a 404 B bundle)
    const truncated = bundle2Bytes.slice(0, 100);
    const wireTrunc = craftLecblk3Wire(h, { shielded: [truncated] });
    expectLecError(() => parseBlockWire(wireTrunc), 'E-1103', /SHIELDED_WIRE: bundle truncated/);

    // a LECS1 with a scalar equal to q (non-canonical; `from_bigint` semantics)
    const nonCanon = bundle2Bytes.slice();
    nonCanon.set(bigintToLE32(BN254_FR_MODULUS), SHIELDED_HEADER_BYTES + SHIELDED_PROOF_BYTES + 32 + 64); // action[0].cm_out
    expectLecError(() => parseBlockWire(craftLecblk3Wire(h, { shielded: [nonCanon] })), 'E-1103', /not a canonical BN254 Fr/);

    // bundled size prefix larger than the LECS1 cap ⇒ 413 E-1106
    const over = craftLecblk3Wire(h, { shielded: [new Uint8Array(SHIELDED_MAX_BUNDLE_BYTES + 1)] });
    expectLecError(() => parseBlockWire(over), 'E-1106', /shielded bundle 0 is/);

    // a LECS1 bundle whose declared length overruns the block body
    const raw = encodeLightPowHeader(h);
    const shortBody = new Uint8Array(7 + 316 + 1 + 1 + 1 + 4 + 10 + 4);
    shortBody.set(new TextEncoder().encode('LECBLK3'), 0);
    shortBody.set(raw, 7);
    let o = 7 + 316;
    shortBody[o++] = 0; // bundle_count
    shortBody[o++] = 0; // public_count
    shortBody[o++] = 1; // shielded_count
    new DataView(shortBody.buffer).setUint32(o, 500, true); // claims 500 B but body has 10
    new DataView(shortBody.buffer).setUint32(shortBody.length - 4, shortBody.length, true);
    expectLecError(() => parseBlockWire(shortBody), 'E-1103', /overruns the block body/);
  });

  it('strict decoder rejects short bodies / bad magic and never accepts 4 magic bytes', () => {
    // 1-byte-short magic / header sanity (unchanged behaviour)
    expectLecError(() => parseBlockWire(new Uint8Array(10)), 'E-1103', /BLOCK_WIRE: block truncated/);
    expectLecError(() => parseBlockWire(new Uint8Array(400)), 'E-1103', /BLOCK_WIRE: invalid magic/);
  });
});

// ═════════════════════════════ 2) LECBLK3 E2E lifecycle ═════════════════════════════

describe('LECBLK3 E2E — submit → pending.shielded_hex → LECBLK3 → /v1/block re-verifies Groth16 → admit', () => {
  it('full real lifecycle: real proof2 bundle → /v1/work → LECBLK3 → WASM re-verify → NCT update + undo + drained mempool', async () => {
    const node = await makeNode();
    seedFixtureAnchors(node.tdo.sql);
    const sql = node.tdo.sql;
    const meta0 = node.doObj.readMeta();
    expect(meta0.note_tree_size).toBe(0);

    // 1) POST /v1/submit — edge verifies the real BN254 Groth16 proof (WASM) and queues it.
    const sub = await httpJson('POST', '/v1/submit', bundle2Bytes, {}, node.env);
    expect(sub.status, JSON.stringify(sub.body)).toBe(202);
    expect(sub.body).toMatchObject({ ok: true, state: 'accepted', bundleKind: 2, actionWeight: 2, verified: true });
    const bundleTxid = toHex(computeShieldedTxid(bundle2Bytes));
    expect(sub.body!.txid).toBe(bundleTxid);
    expect(count(sql, 'shielded_pending', 'verified = 1')).toBe(1);
    expect(count(sql, 'pending_shielded_nullifiers')).toBe(1);

    // 2) GET /v1/work exposes pending.shielded_hex (exactly the verified LECS1 bundle).
    const work = await freshWork(node);
    expect(work.status).toBe(200);
    expect(work.body!.pending.public_hex).toEqual([]);
    expect(work.body!.pending.shielded_hex).toEqual([toHex(bundle2Bytes)]);

    // 3) The miner parses it via parseWorkBody and packs a canonical LECBLK3 wire.
    const parsedWork = parseWorkBody(work.body, node.now.value);
    expect(parsedWork.pendingShielded).toHaveLength(1);
    expect(toHex(parsedWork.pendingShielded![0]!)).toBe(toHex(bundle2Bytes));
    expect(parsedWork.pendingPublic ?? []).toEqual([]);

    // 4) POST /v1/block — the edge re-verifies the real proof through lec_groth16_gate.wasm.
    const mined = await mineNext(node, { shielded: parsedWork.pendingShielded! });
    expect(new TextDecoder().decode(mined.wire.subarray(0, 7))).toBe(LECBLK3_MAGIC);
    expect(mined.status, JSON.stringify(mined.body)).toBe(202);
    expect(mined.body).toMatchObject({
      ok: true,
      status: 'accepted',
      height: 1,
      hash: mined.hashHex,
      bundleCount: 0,
      publicTxCount: 0,
      shieldedBundleCount: 1,
      shieldedLeafCount: 2,
      actionWeight: 0,
    });

    // 5) Chain state: real BN254 NCT advanced by the 2 cm_out leaves, root committed.
    const expectedRoot = expectedNctRoot(parsed2.actions.map((a) => a.cmOutFr));
    const meta1 = node.doObj.readMeta();
    expect(meta1.tip_height).toBe(1);
    expect(meta1.tip_hash).toBe(mined.hashHex);
    expect(meta1.note_tree_size).toBe(2);
    expect(meta1.note_root).toBe(expectedRoot);
    const nct = loadNctState(sql);
    expect(nct.exists).toBe(true);
    expect(nct.treeSize).toBe(2);
    expect(nct.rootHex).toBe(expectedRoot);
    expect(isValidAnchor(sql, expectedRoot)).toBe(true);

    // 6) Nullifiers + undo journal + mempool drain.
    expect(count(sql, 'shielded_nullifiers')).toBe(1);
    expect(count(sql, 'shielded_nullifiers', 'height = 1')).toBe(1);
    const nfRow = sql.db.prepare(`SELECT nf FROM shielded_nullifiers`).get() as { nf: Uint8Array };
    expect(toHex(new Uint8Array(nfRow.nf))).toBe(toHex(parsed2.actions[0]!.nf));
    expect(count(sql, 'shielded_txs', 'height = 1')).toBe(1);
    expect(count(sql, 'shielded_pending')).toBe(0);
    expect(count(sql, 'pending_shielded_nullifiers')).toBe(0);
    expect(count(sql, 'nct_undo')).toBe(1);
    const undo = sql.db.prepare(`SELECT * FROM nct_undo WHERE height = 1`).get() as Record<string, any>;
    expect(Number(undo.prev_tree_size)).toBe(0);
    expect(Number(undo.prev_frontier_blob.length)).toBe(1024);
    expect(String(undo.prev_note_root)).toBe(EMPTY_NOTE_TREE_ROOT_HEX.toLowerCase());
    expect(String(undo.prev_nullifier_root)).toBe(meta0.nullifier_root.toLowerCase());
    expect(decodeAddedNullifiers(new Uint8Array(undo.added_nfs_blob))).toHaveLength(1);

    // 7) /v1/headers/:height exposes shielded_bundle_count + shielded_leaf_count.
    const hdr1 = await httpJson('GET', '/v1/headers/1', undefined, {}, node.env);
    expect(hdr1.status).toBe(200);
    expect(hdr1.body).toMatchObject({
      ok: true,
      height: 1,
      hash: mined.hashHex,
      shielded_bundle_count: 1,
      shielded_leaf_count: 2,
      note_tree_size: 2,
      note_root: expectedRoot,
    });
    const hdr0 = await httpJson('GET', '/v1/headers/0', undefined, {}, node.env);
    expect(hdr0.status).toBe(200);
    expect(hdr0.body).toMatchObject({ shielded_bundle_count: 0, shielded_leaf_count: 0 });

    // 8) /v1/compact carries the same counts per block (genesis 0/0, shielded block 1/2).
    const compact = await httpJson('GET', '/v1/compact?start=0&count=5', undefined, {}, node.env);
    expect(compact.status).toBe(200);
    expect(compact.body!.blocks[0]).toMatchObject({ height: 0, shielded_bundle_count: 0, shielded_leaf_count: 0 });
    expect(compact.body!.blocks[1]).toMatchObject({
      height: 1,
      hash: mined.hashHex,
      shielded_bundle_count: 1,
      shielded_leaf_count: 2,
      metadata: { note_tree_size: 2, note_root: expectedRoot },
    });

    // 9) /v1/status reflects the live NCT + nullifier set.
    const st = await httpJson('GET', '/v1/status', undefined, {}, node.env);
    expect(st.status).toBe(200);
    expect(st.body).toMatchObject({
      shielded_note_tree_size: 2,
      shielded_note_root: expectedRoot,
      shielded_nullifier_count: 1,
      shielded_valid_anchor_count: count(sql, 'valid_anchors'),
    });

    // 10) Work is drained: no shielded_hex offered for height 2.
    const workAfter = await freshWork(node);
    expect(workAfter.status).toBe(200);
    expect(workAfter.body!.pending.shielded_hex).toEqual([]);
    expect(workAfter.body!.height).toBe(1);
  });

  it('pending.shielded_hex is capped at 2 bundles / weight ≤ 8 (K=2 then K=8 admitted in two blocks)', async () => {
    const node = await makeNode();
    seedFixtureAnchors(node.tdo.sql);
    const sql = node.tdo.sql;
    // Submit K=2 first (weight 2), then K=8 (weight 8): 2 + 8 = 10 > 8 ⇒ only the K=2
    // bundle fits the block cap and is offered first.
    const s2 = await httpJson('POST', '/v1/submit', bundle2Bytes, {}, node.env);
    expect(s2.status, JSON.stringify(s2.body)).toBe(202);
    const s8 = await httpJson('POST', '/v1/submit', bundle8Bytes, {}, node.env);
    expect(s8.status, JSON.stringify(s8.body)).toBe(202);
    expect(count(sql, 'shielded_pending')).toBe(2);

    const w1 = await freshWork(node);
    expect(w1.body!.pending.shielded_hex).toEqual([toHex(bundle2Bytes)]);

    // Block 1 packs the K=2 bundle.
    const parsed1 = parseWorkBody(w1.body, node.now.value);
    const b1 = await mineNext(node, { shielded: parsed1.pendingShielded! });
    expect(b1.status, JSON.stringify(b1.body)).toBe(202);
    expect(b1.body!.shieldedBundleCount).toBe(1);
    expect(b1.body!.shieldedLeafCount).toBe(2);

    // Now the K=8 bundle fits alone (weight 8 ≤ 8) and is offered.
    const w2 = await freshWork(node);
    expect(w2.body!.pending.shielded_hex).toEqual([toHex(bundle8Bytes)]);
    const parsed2w = parseWorkBody(w2.body, node.now.value);
    expect(parsed2w.pendingShielded).toHaveLength(1);
    const b2 = await mineNext(node, { shielded: parsed2w.pendingShielded! });
    expect(b2.status, JSON.stringify(b2.body)).toBe(202);
    expect(b2.body!.shieldedBundleCount).toBe(1);
    expect(b2.body!.shieldedLeafCount).toBe(8);

    // NCT now holds 2 + 8 = 10 leaves in order (K2 then K8); nullifiers 1 + 7 = 8.
    const expectedRoot = expectedNctRoot([
      ...parsed2.actions.map((a) => a.cmOutFr),
      ...parsed8.actions.map((a) => a.cmOutFr),
    ]);
    const meta = node.doObj.readMeta();
    expect(meta.tip_height).toBe(2);
    expect(meta.note_tree_size).toBe(10);
    expect(meta.note_root).toBe(expectedRoot);
    expect(loadNctState(sql).treeSize).toBe(10);
    expect(count(sql, 'shielded_nullifiers')).toBe(8);
    expect(count(sql, 'shielded_txs')).toBe(2);
    expect(count(sql, 'shielded_pending')).toBe(0);
    expect(count(sql, 'pending_shielded_nullifiers')).toBe(0);

    const compact = await httpJson('GET', '/v1/compact?start=0&count=5', undefined, {}, node.env);
    expect(compact.body!.blocks[1]).toMatchObject({ shielded_bundle_count: 1, shielded_leaf_count: 2 });
    expect(compact.body!.blocks[2]).toMatchObject({ shielded_bundle_count: 1, shielded_leaf_count: 8 });
  });

  it('mixed LECBLK3 block: a real LECT1 transfer AND a real LECS1 shielded bundle in the SAME block', async () => {
    const node = await makeNode();
    seedFixtureAnchors(node.tdo.sql);
    const sql = node.tdo.sql;
    const A = await genKey();
    const B = await genKey();

    // Block 1 (LECBLK2): faucet mint funds A.
    const claim = await httpJson('POST', '/v1/faucet', JSON.stringify({ address: A.address }), { 'content-type': 'application/json' }, node.env);
    expect(claim.status, JSON.stringify(claim.body)).toBe(200);
    const mintTxid = claim.body!.mint_txid as string;
    const w1 = await freshWork(node);
    expect(w1.body!.pending.shielded_hex).toEqual([]);
    const mintBytes = (w1.body!.pending.public_hex as string[]).map((h) => fromHex(h));
    const m1 = await mineNext(node, { publicTxs: mintBytes });
    expect(m1.status, JSON.stringify(m1.body)).toBe(202);
    expect(m1.body!.publicTxCount).toBe(1);
    expect(m1.body!.shieldedBundleCount).toBe(0);
    expect(new TextDecoder().decode(m1.wire.subarray(0, 7))).toBe(LECBLK2_MAGIC);

    // Pending: one LECT1 transfer A→B (3 LEC + 7 LEC change) and one LECS1 shielded bundle.
    const meta1 = node.doObj.readMeta();
    const tr = await signTransfer(
      meta1.genesis_hash,
      [{ txidHex: mintTxid, vout: 0, key: A, valueLem: BigInt(FAUCET_DRIP_LEM) }],
      [
        { valueLem: 300_000_000n, accountId: B.accountId },
        { valueLem: 700_000_000n, accountId: A.accountId },
      ],
    );
    const subPublic = await httpJson('POST', '/v1/submit', tr.wire, { 'content-type': 'application/lec-action-bundle' }, node.env);
    expect(subPublic.status, JSON.stringify(subPublic.body)).toBe(202);
    expect(subPublic.body).toMatchObject({ ok: true, txid: tr.txid, kind: 'public' });
    const subShield = await httpJson('POST', '/v1/submit', bundle2Bytes, {}, node.env);
    expect(subShield.status, JSON.stringify(subShield.body)).toBe(202);

    // /v1/work advertises BOTH pools.
    const w2 = await freshWork(node);
    expect(w2.body!.pending.public_hex).toEqual([toHex(tr.wire)]);
    expect(w2.body!.pending.shielded_hex).toEqual([toHex(bundle2Bytes)]);
    const parsedWork = parseWorkBody(w2.body, node.now.value);
    expect(parsedWork.pendingPublic).toHaveLength(1);
    expect(parsedWork.pendingShielded).toHaveLength(1);

    // Block 2: one hand-crafted mixed LECBLK3 carrying the real LECT1 + real LECS1.
    const win = node.doObj.getPowWindow();
    const tip = win.tip;
    node.now.value = Math.max(node.now.value + 60, tip.timestamp + 1);
    const expectedTarget = lwma1NextTarget(BigInt(tip.tip_target), win.window.map((r) => BigInt(r.timestamp)));
    const mined = await mineHeader(
      headerForTip(tip, {
        networkId: win.chain.network_id,
        circuitVersion: win.chain.circuit_version,
        target: expectedTarget,
        timestamp: BigInt(Math.max(tip.timestamp + 1, node.now.value)),
        minerPk: bytes32('miner'),
        payoutAddrHash: bytes32('payout'),
      }),
      { genesisHash: win.chain.genesis_hash, chainId: win.chain.chain_id },
    );
    const mixedWire = encodeBlockWire(mined.header, [], parsedWork.pendingPublic!, parsedWork.pendingShielded!);
    expect(new TextDecoder().decode(mixedWire.subarray(0, 7))).toBe(LECBLK3_MAGIC);
    const decoded = parseBlockWire(mixedWire);
    expect(decoded.publicTxs).toHaveLength(1);
    expect(decoded.shieldedBundles).toHaveLength(1);
    expect(decoded.shieldedWeight).toBe(2);
    const res = await httpJson('POST', '/v1/block', mixedWire, { 'content-type': 'application/lec-block' }, node.env);
    expect(res.status, JSON.stringify(res.body)).toBe(202);
    expect(res.body).toMatchObject({
      ok: true,
      height: 2,
      publicTxCount: 1,
      shieldedBundleCount: 1,
      shieldedLeafCount: 2,
    });

    // Both effects landed atomically in the same block:
    // (a) public UTXOs moved A→B and the public root committed,
    const aRow = sql.db.prepare(`SELECT COALESCE(SUM(value_lem), 0) AS s FROM public_utxos WHERE account_id = ? AND spent_at IS NULL`).get(A.accountId) as { s: number };
    const bRow = sql.db.prepare(`SELECT COALESCE(SUM(value_lem), 0) AS s FROM public_utxos WHERE account_id = ? AND spent_at IS NULL`).get(B.accountId) as { s: number };
    expect(Number(aRow.s)).toBe(700_000_000);
    expect(Number(bRow.s)).toBe(300_000_000);
    expect(count(sql, 'public_txs', 'height = 2')).toBe(1);
    expect(count(sql, 'pending_public_txs')).toBe(0);
    // (b) the BN254 NCT appended the 2 shielded cm_out leaves; the LECT1 tx adds none,
    const expectedRoot = expectedNctRoot(parsed2.actions.map((a) => a.cmOutFr));
    const meta2 = node.doObj.readMeta();
    expect(meta2.note_tree_size).toBe(2);
    expect(meta2.note_root).toBe(expectedRoot);
    expect(count(sql, 'shielded_nullifiers', 'height = 2')).toBe(1);
    expect(count(sql, 'shielded_pending')).toBe(0);
    expect(count(sql, 'pending_shielded_nullifiers')).toBe(0);
    // (c) the block row counts both txs and credits shielded action weight to action_count.
    const blockRow = sql.db.prepare(`SELECT tx_count, action_count FROM blocks WHERE height = 2`).get() as { tx_count: number; action_count: number };
    expect(Number(blockRow.tx_count)).toBe(2);
    expect(Number(blockRow.action_count)).toBe(2);
    // (d) /v1/headers/2 and /v1/compact show both the shielded counts and the public tx.
    const hdr2 = await httpJson('GET', '/v1/headers/2', undefined, {}, node.env);
    expect(hdr2.body).toMatchObject({ shielded_bundle_count: 1, shielded_leaf_count: 2, note_tree_size: 2, note_root: expectedRoot });
    const compact = await httpJson('GET', '/v1/compact?start=0&count=5', undefined, {}, node.env);
    expect(compact.body!.blocks[2].txs).toHaveLength(1);
    expect(compact.body!.blocks[2].txs[0]).toMatchObject({ txid: tr.txid, kind: 'public', action_slots: 0 });
    expect(compact.body!.blocks[2]).toMatchObject({ shielded_bundle_count: 1, shielded_leaf_count: 2 });
    const vp = await httpJson('GET', '/v1/value-pools', undefined, {}, node.env);
    expect(vp.body!.public_utxo_supply_lem).toBe(FAUCET_DRIP_LEM);
  });

  it('cloud-miner runMinerTick: reads live /v1/work, packs pending.shielded_hex into LECBLK3 and gets it admitted 202', async () => {
    const node = await makeNode();
    seedFixtureAnchors(node.tdo.sql);
    const sql = node.tdo.sql;
    const meta = node.doObj.readMeta();
    const sub = await httpJson('POST', '/v1/submit', bundle2Bytes, {}, node.env);
    expect(sub.status, JSON.stringify(sub.body)).toBe(202);

    // solveBounded is hard-capped at 96 hashes/invocation (production budget), so pick a
    // miner seed whose 96-nonce window starting at deriveNonceBase(...) contains a real
    // solution for the live header (~43 seeds expected at target 2^52).
    const w0 = await freshWork(node);
    expect(w0.status).toBe(200);
    const parsedW0 = parseWorkBody(w0.body, node.now.value);
    const header0 = buildCandidateHeader(parsedW0, { address: 'zu1cloudminer', nowSec: node.now.value });
    const header0Bytes = encodeLightPowHeader(header0);
    const domain0 = { genesisHash: meta.genesis_hash, chainId: 'lec-cloud-1' };
    const seedFor = (i: number): Uint8Array => {
      const s = new Uint8Array(32);
      new DataView(s.buffer).setUint32(0, i, true);
      s[31] = 0xa5;
      return s;
    };
    let chosenSeed: Uint8Array | null = null;
    for (let i = 0; i < 5_000 && chosenSeed === null; i++) {
      const seed = seedFor(i);
      const nonceBase = deriveNonceBase(seed, parsedW0.height, parsedW0.hash, tickIdFor(node.now.value));
      const probe = solveBounded({
        maxHashes: 96,
        deadlineMs: 6,
        nonceBase,
        nowMs: () => 0,
        solveStartMs: 0,
        targetU256: header0.target << 192n,
        headerBytes: header0Bytes,
        domain: domain0,
      });
      if (probe.found) chosenSeed = seed;
    }
    expect(chosenSeed).not.toBeNull();

    const card = await signCard({
      now: node.now.value,
      overrides: {
        url: ORIGIN,
        genesis_hash: meta.genesis_hash,
        pvk_sha256: meta.pvk_sha256,
        chain_id: 'lec-cloud-1',
        network_id: 1,
        height: 0,
        finalized_height: 0,
      },
    });
    const fetchImpl = async (url: string, init?: RequestInit): Promise<Response> =>
      handleRequest(new Request(url, init), node.env);

    const res = await runMinerTick({
      pins: {
        genesisHash: meta.genesis_hash,
        chainId: 'lec-cloud-1',
        networkId: 1,
        pvkSha256: meta.pvk_sha256,
        circuitVersion: 3,
      },
      cards: [card],
      minerId: MINER_ID,
      seed: chosenSeed,
      payoutAddress: 'zu1cloudminer',
      nowSec: node.now.value,
      nowMs: () => 0,
      fetchImpl,
    });
    expect(res.outcome, JSON.stringify(res)).toBe('submitted');
    expect(res.status).toBe(202);
    expect(res.height).toBe(0);
    expect(res.hash).toMatch(/^[0-9a-f]{64}$/);

    // The block the miner packed carried the shielded bundle: LECBLK3 admitted it.
    const expectedRoot = expectedNctRoot(parsed2.actions.map((a) => a.cmOutFr));
    const meta1 = node.doObj.readMeta();
    expect(meta1.tip_height).toBe(1);
    expect(meta1.tip_hash).toBe(res.hash);
    expect(meta1.note_root).toBe(expectedRoot);
    expect(meta1.note_tree_size).toBe(2);
    expect(count(sql, 'shielded_nullifiers', 'height = 1')).toBe(1);
    expect(count(sql, 'shielded_pending')).toBe(0);
    expect(count(sql, 'pending_shielded_nullifiers')).toBe(0);
    expect(count(sql, 'shielded_txs', 'height = 1')).toBe(1);
  });

  it('GET /v1/shielded/status exposes live NCT, nullifier, anchor, admit and mempool counters', async () => {
    const node = await makeNode();
    seedFixtureAnchors(node.tdo.sql);
    const sql = node.tdo.sql;
    const EMPTY_NCT_ROOT = '690b7d6db82b135f272dbc8323bac7ab67b83dd49d0868f84531200b5f043308';

    const s0 = await httpJson('GET', '/v1/shielded/status', undefined, {}, node.env);
    expect(s0.status).toBe(200);
    expect(s0.body).toMatchObject({
      ok: true,
      height: 0,
      shielded_circuit_version: 1,
      shielded_domain_id: 5505025,
      shielded_note_tree_size: 0,
      shielded_note_root: EMPTY_NCT_ROOT,
      note_tree_size: 0,
      note_root: EMPTY_NOTE_TREE_ROOT_HEX,
      shielded_nullifier_count: 0,
      shielded_valid_anchor_count: count(sql, 'valid_anchors'),
      shielded_subtree_count: 0,
      shielded_tx_count: 0,
      shielded_block_count: 0,
      shielded_last_height: null,
      shielded_pending_count: 0,
      shielded_pending_includable: 0,
      shielded_pending_nullifier_reservations: 0,
    });

    expect((await httpJson('POST', '/v1/submit', bundle2Bytes, {}, node.env)).status).toBe(202);
    const s1 = await httpJson('GET', '/v1/shielded/status', undefined, {}, node.env);
    expect(s1.body).toMatchObject({
      shielded_pending_count: 1,
      shielded_pending_includable: 1,
      shielded_pending_nullifier_reservations: 1,
      shielded_tx_count: 0,
    });

    const w = await freshWork(node);
    const mined = await mineNext(node, { shielded: parseWorkBody(w.body, node.now.value).pendingShielded! });
    expect(mined.status, JSON.stringify(mined.body)).toBe(202);
    const expectedRoot = expectedNctRoot(parsed2.actions.map((a) => a.cmOutFr));
    const s2 = await httpJson('GET', '/v1/shielded/status', undefined, {}, node.env);
    expect(s2.status).toBe(200);
    expect(s2.body).toMatchObject({
      ok: true,
      height: 1,
      shielded_note_tree_size: 2,
      shielded_note_root: expectedRoot,
      note_tree_size: 2,
      note_root: expectedRoot,
      shielded_nullifier_count: 1,
      shielded_valid_anchor_count: count(sql, 'valid_anchors'),
      shielded_tx_count: 1,
      shielded_block_count: 1,
      shielded_last_height: 1,
      shielded_pending_count: 0,
      shielded_pending_includable: 0,
      shielded_pending_nullifier_reservations: 0,
    });
    expect(s2.body!.ts).toBe(node.now.value);
  });

  it('wallet WASM scan_compact_page stays green on public-only pages carrying the new count fields', async () => {
    const node = await makeNode();
    seedFixtureAnchors(node.tdo.sql);
    const A = await genKey();
    const claim = await httpJson('POST', '/v1/faucet', JSON.stringify({ address: A.address }), { 'content-type': 'application/json' }, node.env);
    expect(claim.status, JSON.stringify(claim.body)).toBe(200);
    const w = await freshWork(node);
    const mintBytes = (w.body!.pending.public_hex as string[]).map((h) => fromHex(h));
    const m1 = await mineNext(node, { publicTxs: mintBytes });
    expect(m1.status, JSON.stringify(m1.body)).toBe(202);

    // A public-only block keeps note_root == the legacy empty root, with 0/0 shielded counts.
    const compact = await httpJson('GET', '/v1/compact?start=0&count=5', undefined, {}, node.env);
    expect(compact.status).toBe(200);
    expect(compact.body!.blocks[1]).toMatchObject({
      shielded_bundle_count: 0,
      shielded_leaf_count: 0,
      metadata: { note_tree_size: 0, note_root: EMPTY_NOTE_TREE_ROOT_HEX },
    });
    const wasm = await loadWalletWasm();
    const wallet = wasm.LecWallet.fromPhrase(wasm.generate_recovery_phrase(), 0, 0x54, 0);
    try {
      const rep = JSON.parse(wallet.scan_compact_page(JSON.stringify(compact.body), 1n)) as {
        ok: boolean;
        code?: string;
        blocks_scanned?: number;
        last_height?: number;
        frontier_root?: string;
      };
      expect(rep.code === 'E-0402').toBe(false);
      expect(rep.ok).toBe(true);
      expect(rep.blocks_scanned).toBe(2);
      expect(rep.last_height).toBe(1);
      expect(rep.frontier_root).toBe(EMPTY_NOTE_TREE_ROOT_HEX);
    } finally {
      wallet.free();
    }
  });

  it('reorg: an orphaned LECBLK3 shielded block rolls back the NCT and requeues its bundle — re-mined via HTTP 202', async () => {
    const A = await makeNode();
    seedFixtureAnchors(A.tdo.sql);
    expect((await httpJson('POST', '/v1/submit', bundle2Bytes, {}, A.env)).status).toBe(202);
    const wA = await freshWork(A);
    const minedA1 = await mineNext(A, { shielded: parseWorkBody(wA.body, A.now.value).pendingShielded! });
    expect(minedA1.status, JSON.stringify(minedA1.body)).toBe(202);
    const expectedRoot = expectedNctRoot(parsed2.actions.map((a) => a.cmOutFr));
    expect(A.doObj.readMeta().note_root).toBe(expectedRoot);
    expect(loadNctState(A.tdo.sql).treeSize).toBe(2);
    expect(count(A.tdo.sql, 'shielded_nullifiers')).toBe(1);
    expect(count(A.tdo.sql, 'shielded_pending')).toBe(0);

    // Node B (same genesis) mines two heavier shielded-free blocks. Different minerPk so
    // the PoW hashes differ from A's shielded block 1 (a block hash covers the header,
    // not the body: identical headers would otherwise look like a shared ancestor).
    const B = await makeNode();
    const b1 = await mineNext(B, { minerTag: 'b-miner' });
    expect(b1.status, JSON.stringify(b1.body)).toBe(202);
    const b2 = await mineNext(B, { minerTag: 'b-miner' });
    expect(b2.status, JSON.stringify(b2.body)).toBe(202);
    expect(B.doObj.readMeta().tip_height).toBe(2);

    // A reorgs onto B's heavier branch: NCT rolled back, shielded bundle requeued.
    const sync = A.doObj.syncBranch(B.doObj.getSyncBlocks(), A.now.value + 100);
    expect(sync.ok).toBe(true);
    expect(sync.action).toBe('reorged');
    expect(sync.forkHeight).toBe(0);
    expect(sync.orphanedBlocks).toBe(1);
    expect(sync.appliedBlocks).toBe(2);
    expect(sync.requeuedTxs).toBe(1);

    const metaAfter = A.doObj.readMeta();
    expect(metaAfter.tip_height).toBe(2);
    expect(metaAfter.tip_hash).toBe(b2.hashHex);
    expect(metaAfter.note_root).toBe(EMPTY_NOTE_TREE_ROOT_HEX);
    expect(metaAfter.note_tree_size).toBe(0);
    expect(loadNctState(A.tdo.sql).treeSize).toBe(0);
    expect(loadNctState(A.tdo.sql).rootHex).toBe('690b7d6db82b135f272dbc8323bac7ab67b83dd49d0868f84531200b5f043308');
    expect(count(A.tdo.sql, 'shielded_nullifiers')).toBe(0);
    expect(count(A.tdo.sql, 'shielded_txs')).toBe(0);
    expect(count(A.tdo.sql, 'nct_undo')).toBe(0);
    expect(isValidAnchor(A.tdo.sql, expectedRoot)).toBe(false);
    // The orphaned bundle is back in the verified mempool with its nullifier reserved.
    expect(count(A.tdo.sql, 'shielded_pending', 'verified = 1')).toBe(1);
    expect(count(A.tdo.sql, 'pending_shielded_nullifiers')).toBe(1);
    const resv = A.tdo.sql.db.prepare(`SELECT nf FROM pending_shielded_nullifiers`).get() as { nf: Uint8Array };
    expect(toHex(new Uint8Array(resv.nf))).toBe(toHex(parsed2.actions[0]!.nf));

    // /v1/work offers it again (its seeded anchor is still canonical)…
    const wAfter = await freshWork(A);
    expect(wAfter.status).toBe(200);
    expect(wAfter.body!.height).toBe(2);
    expect(wAfter.body!.pending.shielded_hex).toEqual([toHex(bundle2Bytes)]);

    // …and the real HTTP path re-mines it at height 3: the exact same NCT root returns.
    const remine = await mineNext(A, { shielded: parseWorkBody(wAfter.body, A.now.value).pendingShielded! });
    expect(remine.status, JSON.stringify(remine.body)).toBe(202);
    expect(remine.body!.shieldedBundleCount).toBe(1);
    expect(remine.body!.shieldedLeafCount).toBe(2);
    const meta3 = A.doObj.readMeta();
    expect(meta3.tip_height).toBe(3);
    expect(meta3.note_tree_size).toBe(2);
    expect(meta3.note_root).toBe(expectedRoot);
    expect(loadNctState(A.tdo.sql).treeSize).toBe(2);
    expect(count(A.tdo.sql, 'shielded_nullifiers', 'height = 3')).toBe(1);
    expect(count(A.tdo.sql, 'shielded_pending')).toBe(0);
    expect(count(A.tdo.sql, 'pending_shielded_nullifiers')).toBe(0);
    expect(count(A.tdo.sql, 'nct_undo', 'height = 3')).toBe(1);
  });

  it('compact page of a shielded block is still valid JSON for the legacy wallet codec (no E-0201)', async () => {
    const node = await makeNode();
    seedFixtureAnchors(node.tdo.sql);
    expect((await httpJson('POST', '/v1/submit', bundle2Bytes, {}, node.env)).status).toBe(202);
    const w = await freshWork(node);
    const mined = await mineNext(node, { shielded: parseWorkBody(w.body, node.now.value).pendingShielded! });
    expect(mined.status, JSON.stringify(mined.body)).toBe(202);
    const compact = await httpJson('GET', '/v1/compact?start=0&count=5', undefined, {}, node.env);
    expect(compact.body!.blocks[1]).toMatchObject({ shielded_bundle_count: 1, shielded_leaf_count: 2 });

    const wasm = await loadWalletWasm();
    const wallet = wasm.LecWallet.fromPhrase(wasm.generate_recovery_phrase(), 0, 0x54, 0);
    try {
      const rep = JSON.parse(wallet.scan_compact_page(JSON.stringify(compact.body), 1n)) as { ok: boolean; code?: string };
      // The page parses cleanly: the ONLY stop is the honest graft mismatch of the
      // legacy Pallas wallet frontier against the BN254 shielded NCT committed by
      // Wave 2 (`note_tree_size` includes shielded `cm_out` leaves). Not a codec error.
      expect(rep.ok).toBe(false);
      expect(rep.code === 'E-0201').toBe(false);
      expect(['E-0402', 'E-0403']).toContain(rep.code);
    } finally {
      wallet.free();
    }
  });
});

// ═════════════════════════════ 3) LECBLK3 adversarial ═════════════════════════════

describe('LECBLK3 adversarial — edge re-verification, caps and double-spend rejections are atomic', () => {
  it('LECBLK3 hiding a 1-bit tampered proof is rejected at POST /v1/block (400 PROOF_INVALID), zero state change', async () => {
    const node = await makeNode();
    seedFixtureAnchors(node.tdo.sql);
    const before = stateSnapshot(node);

    // A real LECS1 wire (canonical fields, policy OK) whose 128 B proof has one bit flipped.
    const bitflipProof = readFix('bad_proof2_bitflip.bin');
    const tampered = shieldedFixtureToBundle(bitflipProof, inputs2);
    const parsedTampered = parseShieldedBundle(tampered);
    const policy = checkShieldedPolicy(parsedTampered);
    expect(policy.ok).toBe(true); // policy passes — only the proof is bad
    expect(bitflipProof.length).toBe(SHIELDED_PROOF_BYTES);

    // Even though the miner never called /v1/submit, the edge MUST re-verify the proof.
    const mined = await mineNext(node, { shielded: [tampered] });
    expect(mined.status).toBe(400);
    expect(mined.body!.ok).toBe(false);
    expect(mined.body!.error.lec_code).toBe('E-1103');
    expect(mined.body!.error.message).toMatch(/PROOF_INVALID/);
    expect(stateSnapshot(node)).toEqual(before);
  });

  it('LECBLK3 with the same nullifier across two bundles in one block ⇒ 409 NULLIFIER_SPENT, atomic zero change', async () => {
    const node = await makeNode();
    seedFixtureAnchors(node.tdo.sql);
    // The bundle is legitimately pending (edge-verified at submit) so the only fault
    // is the intra-block double spend: the miner packs the SAME bundle twice.
    const sub = await httpJson('POST', '/v1/submit', bundle2Bytes, {}, node.env);
    expect(sub.status, JSON.stringify(sub.body)).toBe(202);
    const before = stateSnapshot(node);

    const mined = await mineNext(node, { shielded: [bundle2Bytes, bundle2Bytes] });
    expect(mined.status, JSON.stringify(mined.body)).toBe(409);
    expect(mined.body!.error.lec_code).toBe('E-1104');
    expect(mined.body!.error.message).toMatch(/duplicate shielded nullifier inside block/);
    expect(stateSnapshot(node)).toEqual(before);
  });

  it('LECBLK3 reusing a already-confirmed shielded nullifier ⇒ 409 NULLIFIER_SPENT, atomic zero change', async () => {
    const node = await makeNode();
    seedFixtureAnchors(node.tdo.sql);
    expect((await httpJson('POST', '/v1/submit', bundle2Bytes, {}, node.env)).status).toBe(202);
    const w = await freshWork(node);
    const first = await mineNext(node, { shielded: parseWorkBody(w.body, node.now.value).pendingShielded! });
    expect(first.status, JSON.stringify(first.body)).toBe(202);
    expect(count(node.tdo.sql, 'shielded_nullifiers')).toBe(1);
    const before = stateSnapshot(node);

    // The same bundle again at height 2 — the proof still verifies in WASM, the anchor is
    // still canonical, so the ONLY thing stopping it is the spent nullifier in admitBlock.
    const again = await mineNext(node, { shielded: [bundle2Bytes] });
    expect(again.status, JSON.stringify(again.body)).toBe(409);
    expect(again.body!.error.lec_code).toBe('E-1104');
    expect(again.body!.error.message).toMatch(/shielded nullifier already spent on chain/);
    expect(stateSnapshot(node)).toEqual(before);
  });

  it('LECBLK3 with a forged anchor ⇒ 422 BAD_ANCHOR before any proof work, zero state change', async () => {
    const node = await makeNode();
    seedFixtureAnchors(node.tdo.sql);
    const before = stateSnapshot(node);

    // anchor + 1 fixture, real proof bytes: anchor history check must fail first.
    const forged = shieldedFixtureToBundle(proof2, readFix('bad_inputs2_anchor_plus1.bin'));
    const mined = await mineNext(node, { shielded: [forged] });
    expect(mined.status, JSON.stringify(mined.body)).toBe(422);
    expect(mined.body!.error.lec_code).toBe('E-1105');
    expect(mined.body!.error.message).toMatch(/BAD_ANCHOR/);
    expect(stateSnapshot(node)).toEqual(before);
  });

  it('HTTP POST /v1/block rejects > 2 bundles (413), weight > 8 (413), trailing bytes (400), truncated/non-canonical LECS1 (400)', async () => {
    const node = await makeNode();
    seedFixtureAnchors(node.tdo.sql);
    const before = stateSnapshot(node);

    const win = node.doObj.getPowWindow();
    const tip = win.tip;
    node.now.value = Math.max(node.now.value + 60, tip.timestamp + 1);
    const expectedTarget = lwma1NextTarget(BigInt(tip.tip_target), win.window.map((r) => BigInt(r.timestamp)));
    const header = headerForTip(tip, {
      networkId: win.chain.network_id,
      circuitVersion: win.chain.circuit_version,
      target: expectedTarget,
      timestamp: BigInt(Math.max(tip.timestamp + 1, node.now.value)),
      minerPk: bytes32('miner'),
      payoutAddrHash: bytes32('payout'),
    });
    const mined = await mineHeader(header, { genesisHash: win.chain.genesis_hash, chainId: win.chain.chain_id });
    const post = (wire: Uint8Array) =>
      httpJson('POST', '/v1/block', wire, { 'content-type': 'application/lec-block' }, node.env);

    // > 2 shielded bundles
    const three = craftLecblk3Wire(mined.header, { shielded: [bundle2Bytes, bundle2Bytes, bundle2Bytes] });
    const r3 = await post(three);
    expect(r3.status, JSON.stringify(r3.body)).toBe(413);
    expect(r3.body!.error.lec_code).toBe('E-1112');
    expect(r3.body!.error.message).toMatch(/3 shielded bundles; max 2/);

    // total action weight 10 > 8
    const heavy = craftLecblk3Wire(mined.header, { shielded: [bundle8Bytes, bundle2Bytes] });
    const rw = await post(heavy);
    expect(rw.status, JSON.stringify(rw.body)).toBe(413);
    expect(rw.body!.error.lec_code).toBe('E-1112');
    expect(rw.body!.error.message).toMatch(/action weight 10/);

    // trailing bytes between sections and trailer
    const trailing = craftLecblk3Wire(mined.header, { shielded: [bundle2Bytes], trailing: 1 });
    const rt = await post(trailing);
    expect(rt.status, JSON.stringify(rt.body)).toBe(400);
    expect(rt.body!.error.lec_code).toBe('E-1103');
    expect(rt.body!.error.message).toMatch(/trailing byte/);

    // appended byte after the trailer
    const valid = encodeBlockWire(mined.header, [], [], [bundle2Bytes]);
    const appended = await post(Uint8Array.from([...valid, 1]));
    expect(appended.status).toBe(400);
    expect(appended.body!.error.message).toMatch(/BLOCK_WIRE: block_len trailer/);

    // truncated LECS1 inside the block
    const truncWire = craftLecblk3Wire(mined.header, { shielded: [bundle2Bytes.slice(0, 100)] });
    const rtr = await post(truncWire);
    expect(rtr.status, JSON.stringify(rtr.body)).toBe(400);
    expect(rtr.body!.error.lec_code).toBe('E-1103');
    expect(rtr.body!.error.message).toMatch(/SHIELDED_WIRE: bundle truncated/);

    // non-canonical scalar (== q) inside a LECS1 action
    const nonCanon = bundle2Bytes.slice();
    nonCanon.set(bigintToLE32(BN254_FR_MODULUS), SHIELDED_HEADER_BYTES + SHIELDED_PROOF_BYTES + 32 + 64);
    const rnc = await post(craftLecblk3Wire(mined.header, { shielded: [nonCanon] }));
    expect(rnc.status, JSON.stringify(rnc.body)).toBe(400);
    expect(rnc.body!.error.lec_code).toBe('E-1103');
    expect(rnc.body!.error.message).toMatch(/not a canonical BN254 Fr/);

    // zero-shielded LECBLK3
    const rzero = await post(craftLecblk3Wire(mined.header, { shielded: [], shieldedCount: 0 }));
    expect(rzero.status, JSON.stringify(rzero.body)).toBe(400);

    // Every rejected attempt left the chain + shielded mempool untouched.
    expect(stateSnapshot(node)).toEqual(before);
  });

  it('DO /internal/block refuses a shielded bundle that never passed the edge gate (SHIELDED_NOT_VERIFIED)', async () => {
    const node = await makeNode();
    seedFixtureAnchors(node.tdo.sql);
    const before = stateSnapshot(node);
    const meta = node.doObj.readMeta();

    // Direct DO call (bypassing the Worker): the bundle is valid wire + valid proof, but
    // it was never verified at the edge /v1/submit, so it is NOT in shielded_pending.
    const res = await node.doObj.fetch(
      new Request('https://do.internal/internal/block', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          candidate: {
            height: 1,
            hash: '11'.repeat(32),
            prevHash: meta.tip_hash,
            timestamp: node.now.value + 1,
            target: '1000000',
            nonce: '0',
            bundles: [],
            public_txs: [],
            shielded_bundles: [{ bytes_hex: toHex(bundle8Bytes) }],
            body_root: computeBodyRootHex([], [], [bundle8Bytes]),
            qc: null,
            transition: null,
          },
          nowSec: node.now.value + 1,
        }),
      }),
    );
    expect(res.status).toBe(400);
    const body = (await res.json()) as { ok: boolean; error: { lec_code: string; message: string } };
    expect(body.ok).toBe(false);
    expect(body.error.lec_code).toBe('E-1103');
    expect(body.error.message).toMatch(/SHIELDED_NOT_VERIFIED/);
    expect(stateSnapshot(node)).toEqual(before);
  });

  it('a bundle submitted via /v1/submit IS accepted by DO /internal/block membership check (positive control)', async () => {
    const node = await makeNode();
    seedFixtureAnchors(node.tdo.sql);
    expect((await httpJson('POST', '/v1/submit', bundle2Bytes, {}, node.env)).status).toBe(202);
    const meta = node.doObj.readMeta();
    // Wrong header/hash on purpose: the point is that the membership gate does NOT
    // throw SHIELDED_NOT_VERIFIED any more; admission then proceeds to the header checks.
    const res = await node.doObj.fetch(
      new Request('https://do.internal/internal/block', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          candidate: {
            height: 1,
            hash: '11'.repeat(32),
            prevHash: meta.tip_hash,
            timestamp: node.now.value + 1,
            target: '1000000',
            nonce: '0',
            bundles: [],
            public_txs: [],
            shielded_bundles: [{ bytes_hex: toHex(bundle2Bytes) }],
            body_root: computeBodyRootHex([], [], [bundle2Bytes]),
            qc: null,
            transition: null,
          },
          nowSec: node.now.value + 1,
        }),
      }),
    );
    const body = (await res.json()) as { error?: { message?: string } };
    expect(body.error?.message ?? '').not.toMatch(/SHIELDED_NOT_VERIFIED/);
  });
});

// ═════════════════════════════ 4) cloud-miner parseWorkBody ═════════════════════════════

describe('cloud-miner parseWorkBody — pending.shielded_hex is sanitized, capped at 2 bundles / weight 8', () => {
  const base = () => workBody(NOW) as Record<string, unknown>;

  it('decodes valid LECS1 bundles in order into pendingShielded', () => {
    const w = parseWorkBody(
      { ...base(), pending: { public_hex: [], shielded_hex: [toHex(bundle2Bytes), toHex(bundle2Bytes)] } },
      NOW,
    );
    expect(w.pendingShielded).toHaveLength(2);
    expect(toHex(w.pendingShielded![0]!)).toBe(toHex(bundle2Bytes));
    expect(toHex(w.pendingShielded![1]!)).toBe(toHex(bundle2Bytes));
    expect(w.pendingPublic).toBeUndefined();
    // A single K=8 bundle is accepted on its own (weight exactly 8).
    const k8 = parseWorkBody({ ...base(), pending: { public_hex: [], shielded_hex: [toHex(bundle8Bytes)] } }, NOW);
    expect(k8.pendingShielded).toHaveLength(1);
    expect(toHex(k8.pendingShielded![0]!)).toBe(toHex(bundle8Bytes));
  });

  it('skips wrong-magic / malformed hex / oversized / truncated entries, never throwing', () => {
    const LECT1Like = encodeLect1Tx({
      version: LECT1_VERSION,
      kind: LECT1_KIND_TRANSFER,
      genesisHash: fromHex('ab'.repeat(32)),
      networkId: LECT1_NETWORK_ID,
      expiryHeight: 0n,
      inputs: [],
      outputs: [],
    } as unknown as Lect1Tx);
    const truncated = bundle2Bytes.slice(0, 100);
    const oversized = new Uint8Array(SHIELDED_MAX_BUNDLE_BYTES + 4);
    for (let i = 0; i < 5; i++) oversized[i] = 'LECS1'.charCodeAt(i);
    const w = parseWorkBody(
      {
        ...base(),
        pending: {
          public_hex: [],
          shielded_hex: [
            'zz-not-hex',
            '',
            'abc',
            toHex(LECT1Like),
            toHex(truncated),
            toHex(oversized),
            toHex(bundle2Bytes),
          ],
        },
      },
      NOW,
    );
    expect(w.pendingShielded).toHaveLength(1);
    expect(toHex(w.pendingShielded![0]!)).toBe(toHex(bundle2Bytes));
  });

  it('enforces ≤ 2 bundles and total weight ≤ 8 (first-fit in order): [K8, K2] keeps only K8, [K2, K2-extras] caps at 2', () => {
    const heavy = parseWorkBody(
      { ...base(), pending: { public_hex: [], shielded_hex: [toHex(bundle8Bytes), toHex(bundle2Bytes), toHex(bundle2Bytes)] } },
      NOW,
    );
    expect(heavy.pendingShielded).toHaveLength(1);
    expect(toHex(heavy.pendingShielded![0]!)).toBe(toHex(bundle8Bytes));

    const two = parseWorkBody(
      { ...base(), pending: { public_hex: [], shielded_hex: [toHex(bundle2Bytes), toHex(bundle2Bytes), toHex(bundle2Bytes)] } },
      NOW,
    );
    expect(two.pendingShielded).toHaveLength(2);

    // Weight cap in the other order: K2 first, K8 would make 10 > 8 ⇒ skipped.
    const mixed = parseWorkBody(
      { ...base(), pending: { public_hex: [], shielded_hex: [toHex(bundle2Bytes), toHex(bundle8Bytes)] } },
      NOW,
    );
    expect(mixed.pendingShielded).toHaveLength(1);
    expect(toHex(mixed.pendingShielded![0]!)).toBe(toHex(bundle2Bytes));
  });

  it('absent / empty / non-array pending.shielded_hex yields no pendingShielded (LECBLK1/LECBLK2 block stays unchanged)', () => {
    expect(parseWorkBody(base(), NOW).pendingShielded).toBeUndefined();
    expect(parseWorkBody({ ...base(), pending: { public_hex: [] } }, NOW).pendingShielded).toBeUndefined();
    expect(parseWorkBody({ ...base(), pending: { public_hex: [], shielded_hex: [] } }, NOW).pendingShielded).toBeUndefined();
    expect(parseWorkBody({ ...base(), pending: { public_hex: [], shielded_hex: 'nope' } }, NOW).pendingShielded).toBeUndefined();
    // The encoded wire for a work body without shielded bundles stays LECBLK1.
    const h = dummyHeader();
    const wire = encodeBlockWire(h, [], [], []);
    expect(new TextDecoder().decode(wire.subarray(0, 7))).toBe('LECBLK1');
  });
});
