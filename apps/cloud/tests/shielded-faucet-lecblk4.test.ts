/**
 * Phase 8B Wave 7C-3 — Client-Blind Shielded Faucet (`POST /v1/faucet/shielded`),
 * `nct_leaves` + `GET /v1/shielded/leaves`, and the `LECBLK4` block section.
 *
 * Covers:
 *  - `LECBLK4` wire codec: LECBLK1/2/3 stay byte-identical, LECBLK4 appends
 *    `mint_count(u8 ∈ [1..8]) | (u32 len=144 | LECSM1 record)*`, `body_root` switches
 *    to domain `LEC_BODY_ROOT_V2` only when mints are present (all legacy body roots
 *    unchanged), strict decoder rejects malformed records / counts / trailing bytes;
 *  - `LECSM1` record crypto: canonical `cm`, fixed drip, nonce, Ed25519 signature over
 *    `LEC_SHIELDED_MINT_V1` digest, operator-key pinning, chain binding;
 *  - full Client-Blind Mint lifecycle: `POST /v1/faucet/shielded` → `GET /v1/work`
 *    `pending.shielded_mints_hex` → `cloud-miner` packs **`LECBLK4`** → `POST /v1/block`
 *    admits → `nct_leaves` + NCT root + `shielded_minted` → `GET /v1/shielded/leaves`
 *    returns the exact `cm_hex` → `/v1/shielded/status` + `/v1/status` report
 *    `shielded_pool_supply_lem == 1000000000`;
 *  - duplicate `cm` rejected (pending, mined, existing leaf, in-block), `cm == 0` /
 *    `cm >= q` rejected, tampered `LECSM1` signature / wrong operator / wrong nonce /
 *    faucet-disabled blocks rejected with zero state change;
 *  - reorg rolls back `nct_leaves`, `nct_frontier`, `shielded_minted` and
 *    `shielded_pool_supply_lem` atomically and requeues the orphaned mint;
 *  - bonus real E2E: a real LECS1 bundle (proved with `lec-shielded-prover-wasm`,
 *    fixture `spend_mint_leaf0_k2_lecs1.bin`) spends the freshly minted `nct_leaves`
 *    note at leaf index 0 → `shielded_tx_count == 1`.
 */
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { beforeAll, describe, expect, it } from 'vitest';

import { handleRequest, resetAllIsolateState, type WorkerEnv } from '../src/worker';
import { EMPTY_NOTE_TREE_ROOT_HEX, type ChainDO } from '../src/chain-do';
import { InMemoryEdgeCache, InProcessDoNamespace, makeTestDo, type TestDo } from './helpers/node-sql';
import { headerForTip, mineHeader, bytes32 } from './helpers/block-builder';
import { compileGateWasm } from './helpers/groth16-fixtures';
import { signCard } from './helpers/peer-cards';
import {
  BODY_ROOT_DOMAIN,
  BODY_ROOT_DOMAIN_V2,
  computeBodyRootHex,
  encodeBlockWire,
  encodeLightPowHeader,
  lwma1NextTarget,
  parseBlockWire,
  type LightPowHeader,
} from '../src/light-pow';
import {
  checkShieldedPolicy,
  parseShieldedBundle,
  shieldedFixtureToBundle,
} from '../src/shielded-v1';
import {
  SHIELDED_FAUCET_DRIP_LEM,
  SHIELDED_MAX_MINTS_PER_BLOCK,
  SHIELDED_MAX_MINTS_WIRE,
  SHIELDED_MINT_DOMAIN,
  SHIELDED_MINT_RECORD_BYTES,
  encodeShieldedMintRecord,
  parseShieldedMintBody,
  parseShieldedMintRecord,
  shieldedMintDigest,
  verifyShieldedMintRecord,
} from '../src/shielded-mint';
import {
  appendNctLeaves,
  emptyNctState,
  isValidAnchor,
  loadNctState,
  nctRootHex,
  singleLeafAnchor,
} from '../src/nct';
import { BN254_FR_MODULUS, emptyRootsLeHex, frToLeHex, hashCm, leHexToFrCanonical } from '../src/poseidon-bn254';
import { fromHex, toHex } from '../src/crypto';
import {
  LECBLK2_MAGIC,
  LECBLK3_MAGIC,
  LECBLK4_MAGIC,
  LecError,
} from '../src/types';
import { resolveFaucetSeed } from '../src/finality';
import { getCachedSigningKey } from '../src/peer-card-signer';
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
const SHIELDED_FIX_DIR = path.resolve(HERE, './fixtures/shielded');
const NOW = 1_800_000_000;
const ORIGIN = 'https://lec.example.org';
const MINER_ID = '0123456789abcdef';
const FAUCET_SEED_HEX = '11'.repeat(32);
const EMPTY_NCT_ROOT = '690b7d6db82b135f272dbc8323bac7ab67b83dd49d0868f84531200b5f043308';

function readFix(name: string): Uint8Array {
  return new Uint8Array(fs.readFileSync(path.join(FIX_DIR, name)));
}
const bundle2Bytes = shieldedFixtureToBundle(readFix('proof2_shielded.bin'), readFix('inputs2_shielded.bin'));
const parsed2 = parseShieldedBundle(bundle2Bytes);

/** Real LECS1 K=2 bundle spending the minted note (`cm_mint_le_hex`) at leaf index 0. */
const SPEND_BUNDLE = new Uint8Array(
  fs.readFileSync(path.join(SHIELDED_FIX_DIR, 'spend_mint_leaf0_k2_lecs1.bin')),
);
const MINT_META = JSON.parse(
  fs.readFileSync(path.join(SHIELDED_FIX_DIR, 'spend_mint_leaf0_k2_meta.json'), 'utf8'),
) as {
  value_lem: string;
  cm_mint_le_hex: string;
  anchor_le_hex: string;
  nf_le_hex: string;
  cm_out0_le_hex: string;
  cm_out1_le_hex: string;
  witness_bytes: number;
};
const parsedSpend = parseShieldedBundle(SPEND_BUNDLE);

let wasmModule: WebAssembly.Module;
beforeAll(async () => {
  wasmModule = await compileGateWasm();
});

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
      TESTNET_FAUCET_ENABLED: overrides.TESTNET_FAUCET_ENABLED ?? '1',
      FAUCET_SIGNING_KEY: FAUCET_SEED_HEX,
    },
    NOW,
  );
  const meta = tdo.doObj.readMeta();
  const namespace = new InProcessDoNamespace(tdo.doObj);
  const baseEnv: WorkerEnv = {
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
  return { tdo, doObj: tdo.doObj, env: baseEnv, now: tdo.now };
}

async function httpJson(
  method: 'GET' | 'POST',
  p: string,
  body: Uint8Array | string | undefined,
  headers: Record<string, string>,
  env: WorkerEnv,
): Promise<{ status: number; body: Record<string, any> | null }> {
  const hdrs: Record<string, string> = { ...headers };
  if (method === 'POST' && p === '/v1/submit' && hdrs['content-type'] === undefined) {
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
  node.env.EDGE_CACHE = new InMemoryEdgeCache();
  return httpJson('GET', '/v1/work', undefined, { 'X-LEC-Miner-Id': MINER_ID }, node.env);
}

async function mineNext(
  node: Node,
  opts: {
    publicTxs?: Uint8Array[];
    bundles?: Uint8Array[];
    shielded?: Uint8Array[];
    mints?: Uint8Array[];
    minerTag?: string;
  } = {},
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
  const wire = encodeBlockWire(
    mined.header,
    opts.bundles ?? [],
    opts.publicTxs ?? [],
    opts.shielded ?? [],
    opts.mints ?? [],
  );
  const r = await httpJson('POST', '/v1/block', wire, { 'content-type': 'application/lec-block' }, node.env);
  return { ...r, wire, hashHex: mined.hashHex, header: mined.header };
}

async function faucetShielded(node: Node, cmHex: string): Promise<{ status: number; body: Record<string, any> | null }> {
  return httpJson(
    'POST',
    '/v1/faucet/shielded',
    JSON.stringify({ cm_hex: cmHex }),
    { 'content-type': 'application/json' },
    node.env,
  );
}

function count(sql: TestDo['sql'], table: string, where = '1=1', ...args: unknown[]): number {
  const r = sql.db.prepare(`SELECT COUNT(*) AS c FROM ${table} WHERE ${where}`).get(...(args as never[])) as
    | { c: number }
    | undefined;
  return Number(r?.c ?? 0);
}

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
    shielded_pool_supply_lem: m.shielded_pool_supply_lem ?? '0',
    nct_tree_size: loadNctState(sql).treeSize,
    shielded_pending: count(sql, 'shielded_pending'),
    shielded_nullifiers: count(sql, 'shielded_nullifiers'),
    shielded_txs: count(sql, 'shielded_txs'),
    nMintPending: count(sql, 'shielded_mints_pending'),
    nMinted: count(sql, 'shielded_minted'),
    nLeaves: count(sql, 'nct_leaves'),
    nUndo: count(sql, 'nct_undo'),
    valid_anchors: count(sql, 'valid_anchors'),
    public_txs: count(sql, 'public_txs'),
  };
}

/** Deterministic canonical non-zero `cm` for tests: `Poseidon1(Cm, [1000+i, 2000, 3000, 4000])`. */
function testCmHex(i: number): string {
  const cm = hashCm(1000n + BigInt(i), 2000n, 3000n, 4000n);
  return frToLeHex(cm);
}
function testCmFr(i: number): bigint {
  return hashCm(1000n + BigInt(i), 2000n, 3000n, 4000n);
}

function bigintToLE32(v: bigint): Uint8Array {
  const out = new Uint8Array(32);
  let x = v;
  for (let i = 0; i < 32; i++) {
    out[i] = Number(x & 0xffn);
    x >>= 8n;
  }
  return out;
}

async function operatorKey(node: Node): Promise<{ key: CryptoKey; publicKeyHex: string }> {
  const seed = resolveFaucetSeed(node.env);
  if (!seed) throw new Error('test node has no faucet seed');
  return getCachedSigningKey(seed);
}

async function signRecord(
  node: Node,
  cmHex: string,
  nonce: bigint,
  opts: { seed?: Uint8Array; genesisHashHex?: string; chainId?: string; networkId?: number } = {},
): Promise<Uint8Array> {
  const meta = node.doObj.readMeta();
  const seed = opts.seed ?? resolveFaucetSeed(node.env)!;
  const { key, publicKeyHex } = await getCachedSigningKey(seed);
  const cm = fromHex(cmHex);
  const digest = shieldedMintDigest({
    chainId: opts.chainId ?? meta.chain_id,
    networkId: opts.networkId ?? meta.network_id,
    genesisHashHex: opts.genesisHashHex ?? meta.genesis_hash,
    cm,
    valueLem: SHIELDED_FAUCET_DRIP_LEM,
    nonce,
  });
  const sig = new Uint8Array(await crypto.subtle.sign({ name: 'Ed25519' }, key, digest));
  return encodeShieldedMintRecord({ cm, valueLem: SHIELDED_FAUCET_DRIP_LEM, nonce, faucetPk: fromHex(publicKeyHex), sig });
}

function seedFixtureAnchors(sql: TestDo['sql']): void {
  const inputs = readFix('inputs2_shielded.bin');
  for (let i = 0; i < 2; i++) {
    const anchorHex = toHex(inputs.slice((4 * i + 1) * 32, (4 * i + 1) * 32 + 32));
    sql.exec(
      `INSERT INTO valid_anchors (anchor, height, tree_size) VALUES (?1, 0, 0) ON CONFLICT(anchor) DO NOTHING`,
      anchorHex.toLowerCase(),
    );
  }
}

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

/** Hand-assemble a `LECBLK4` wire WITHOUT validation to craft adversarial blocks. */
function craftLecblk4Wire(
  header: LightPowHeader,
  parts: {
    publicTxs?: Uint8Array[];
    shielded?: Uint8Array[];
    mints?: Uint8Array[];
    /** Override the mint_count byte (default = mints.length). */
    mintCount?: number;
    /** Override the u32 per-record length for the FIRST mint (default = 144). */
    firstMintLen?: number;
    trailing?: number;
  } = {},
): Uint8Array {
  const headerBytes = encodeLightPowHeader(header);
  const pub = parts.publicTxs ?? [];
  const sh = parts.shielded ?? [];
  const mints = parts.mints ?? [];
  const mintCount = parts.mintCount ?? mints.length;
  const trailing = parts.trailing ?? 0;
  let total = 7 + 316 + 1 + 1;
  for (const p of pub) total += 4 + p.length;
  total += 1;
  for (const s of sh) total += 4 + s.length;
  total += 1;
  for (let i = 0; i < mints.length; i++) total += 4 + mints[i]!.length;
  total += trailing + 4;
  const out = new Uint8Array(total);
  const dv = new DataView(out.buffer);
  for (let i = 0; i < 7; i++) out[i] = LECBLK4_MAGIC.charCodeAt(i);
  out.set(headerBytes, 7);
  let o = 7 + 316;
  out[o++] = 0; // bundle_count
  out[o++] = pub.length;
  for (const p of pub) {
    dv.setUint32(o, p.length, true);
    o += 4;
    out.set(p, o);
    o += p.length;
  }
  out[o++] = sh.length;
  for (const s of sh) {
    dv.setUint32(o, s.length, true);
    o += 4;
    out.set(s, o);
    o += s.length;
  }
  out[o++] = mintCount;
  for (let i = 0; i < mints.length; i++) {
    const m = mints[i]!;
    dv.setUint32(o, i === 0 && parts.firstMintLen !== undefined ? parts.firstMintLen : m.length, true);
    o += 4;
    out.set(m, o);
    o += m.length;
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

// ═════════════════════════════ 1) LECBLK4 wire codec ═════════════════════════════

describe('LECBLK4 block wire — LECBLK1/2/3 byte-identical, strict LECBLK4 codec', () => {
  let rec1: Uint8Array;
  let rec2: Uint8Array;
  let rec3: Uint8Array;
  beforeAll(async () => {
    // deterministic operator-signed records (the seed/chain are irrelevant for the codec)
    const node = await makeNode();
    rec1 = await signRecord(node, testCmHex(1), 1n);
    rec2 = await signRecord(node, testCmHex(2), 2n);
    rec3 = await signRecord(node, testCmHex(3), 3n);
  });

  it('LECBLK1/2/3 stay byte-identical when no mints are present; body_root stays V1', () => {
    const h = dummyHeader();
    const pub = new Uint8Array(64).fill(0xcd);
    const w1 = encodeBlockWire(h, []);
    expect(new TextDecoder().decode(w1.subarray(0, 7))).toBe('LECBLK1');
    expect(toHex(encodeBlockWire(h, [], [], [], []))).toBe(toHex(w1));
    const w2 = encodeBlockWire(h, [], [pub]);
    expect(new TextDecoder().decode(w2.subarray(0, 7))).toBe(LECBLK2_MAGIC);
    expect(toHex(encodeBlockWire(h, [], [pub], [], []))).toBe(toHex(w2));
    const w3 = encodeBlockWire(h, [], [], [bundle2Bytes]);
    expect(new TextDecoder().decode(w3.subarray(0, 7))).toBe(LECBLK3_MAGIC);
    expect(toHex(encodeBlockWire(h, [], [], [bundle2Bytes], []))).toBe(toHex(w3));

    // body_root V1 is identical with or without the (empty) mints argument
    expect(computeBodyRootHex([], [pub], [bundle2Bytes], [])).toBe(computeBodyRootHex([], [pub], [bundle2Bytes]));
    expect(BODY_ROOT_DOMAIN).toBe('LEC_BODY_ROOT_V1');
    expect(BODY_ROOT_DOMAIN_V2).toBe('LEC_BODY_ROOT_V2');
    const parsed = parseBlockWire(w3);
    expect(parsed.wireVersion).toBe(3);
    expect(parsed.shieldedMints).toEqual([]);
  });

  it('encodes LECBLK4 iff mints are present; mint-only, mixed and multi-mint round-trip byte-exactly', () => {
    const h = dummyHeader();
    const mintOnly = encodeBlockWire(h, [], [], [], [rec1]);
    expect(new TextDecoder().decode(mintOnly.subarray(0, 7))).toBe(LECBLK4_MAGIC);
    expect(mintOnly.length).toBe(7 + 316 + 1 + 1 + 1 + 1 + 4 + 144 + 4);
    const p1 = parseBlockWire(mintOnly);
    expect(p1.wireVersion).toBe(4);
    expect(p1.shieldedMints).toHaveLength(1);
    expect(toHex(p1.shieldedMints[0]!)).toBe(toHex(rec1));
    expect(p1.publicTxs).toEqual([]);
    expect(p1.shieldedBundles).toEqual([]);
    expect(toHex(encodeBlockWire(p1.header, [], p1.publicTxs, p1.shieldedBundles, p1.shieldedMints))).toBe(toHex(mintOnly));

    const pub = new Uint8Array(32).fill(0x11);
    const mixed = encodeBlockWire(h, [], [pub], [bundle2Bytes], [rec1, rec2]);
    expect(new TextDecoder().decode(mixed.subarray(0, 7))).toBe(LECBLK4_MAGIC);
    const p2 = parseBlockWire(mixed);
    expect(p2.wireVersion).toBe(4);
    expect(p2.publicTxs).toEqual([pub]);
    expect(p2.shieldedBundles).toHaveLength(1);
    expect(p2.shieldedWeight).toBe(2);
    expect(p2.shieldedMints.map((m) => toHex(m))).toEqual([toHex(rec1), toHex(rec2)]);
    expect(toHex(encodeBlockWire(p2.header, [], p2.publicTxs, p2.shieldedBundles, p2.shieldedMints))).toBe(toHex(mixed));

    // up to 8 mints on the wire (encoder + decoder)
    const eight = encodeBlockWire(h, [], [], [], [rec1, rec2, rec3, rec1, rec2, rec3, rec1, rec2]);
    expect(parseBlockWire(eight).shieldedMints).toHaveLength(8);
    expectLecError(
      () => encodeBlockWire(h, [], [], [], [rec1, rec2, rec3, rec1, rec2, rec3, rec1, rec2, rec3]),
      'E-1112',
      /shielded mints/,
    );
  });

  it('body_root uses LEC_BODY_ROOT_V2 only with mints (legacy V1 roots unchanged)', () => {
    const h = dummyHeader();
    const pub = new Uint8Array(12).fill(0x22);
    const v1Root = computeBodyRootHex([], [pub], [bundle2Bytes]);
    const v2Root = computeBodyRootHex([], [pub], [bundle2Bytes], [rec1]);
    expect(v2Root).not.toBe(v1Root);
    expect(computeBodyRootHex([], [], [], [rec1])).not.toBe(computeBodyRootHex([], [], [], [rec2]));
    // deterministic
    expect(computeBodyRootHex([], [pub], [bundle2Bytes], [rec1])).toBe(v2Root);
    // no-mint blocks keep V1 even with empty arrays
    expect(computeBodyRootHex([], [pub], [bundle2Bytes], [])).toBe(v1Root);
  });

  it('rejects malformed LECBLK4: zero mints, > 8 mints, bad record length, non-canonical cm, bad value/nonce, trailing bytes', () => {
    const h = dummyHeader();
    const good = encodeBlockWire(h, [], [], [], [rec1]);
    expect(parseBlockWire(good).wireVersion).toBe(4);

    // bad magic
    const badMagic = good.slice();
    badMagic.set(new TextEncoder().encode('LECBLK9'), 0);
    expectLecError(() => parseBlockWire(badMagic), 'E-1103', /invalid magic/);

    // LECBLK4 with zero mints is non-canonical
    const zeroMints = craftLecblk4Wire(h, { mints: [], mintCount: 0 });
    expectLecError(() => parseBlockWire(zeroMints), 'E-1103', /non-canonical LECBLK4 with zero shielded mints/);

    // mint_count > 8
    const tooMany = craftLecblk4Wire(h, { mints: [rec1], mintCount: 9 });
    expectLecError(() => parseBlockWire(tooMany), 'E-1112', /9 shielded mints; max 8/);

    // record length != 144
    const badLen = craftLecblk4Wire(h, { mints: [rec1], firstMintLen: 143 });
    expectLecError(() => parseBlockWire(badLen), 'E-1103', /length 143 != 144/);

    // cm == 0 inside a record
    const zeroCm = rec1.slice();
    zeroCm.fill(0, 0, 32);
    expectLecError(() => parseBlockWire(craftLecblk4Wire(h, { mints: [zeroCm] })), 'E-1103', /cm must be a non-zero canonical BN254 Fr/);

    // cm == q (non-canonical)
    const qCm = rec1.slice();
    qCm.set(bigintToLE32(BN254_FR_MODULUS), 0);
    expectLecError(() => parseBlockWire(craftLecblk4Wire(h, { mints: [qCm] })), 'E-1103', /cm must be a non-zero canonical BN254 Fr/);

    // value != fixed drip (10 LEC)
    const badValue = rec1.slice();
    new DataView(badValue.buffer).setUint32(32, 2_000_000_000, true);
    expectLecError(() => parseBlockWire(craftLecblk4Wire(h, { mints: [badValue] })), 'E-1103', /SHIELDED_MINT_VALUE_INVALID/);

    // nonce == 0
    const zeroNonce = rec1.slice();
    zeroNonce.fill(0, 40, 48);
    expectLecError(() => parseBlockWire(craftLecblk4Wire(h, { mints: [zeroNonce] })), 'E-1103', /nonce must be > 0/);

    // trailing byte before the trailer
    const trailing = craftLecblk4Wire(h, { mints: [rec1], trailing: 1 });
    expectLecError(() => parseBlockWire(trailing), 'E-1103', /trailing byte/);

    // LECBLK3 magic with LECBLK4 body (extra mint section) ⇒ trailing bytes
    const spliced = craftLecblk4Wire(h, { mints: [rec1] });
    spliced.set(new TextEncoder().encode('LECBLK3'), 0);
    new DataView(spliced.buffer).setUint32(spliced.length - 4, spliced.length, true);
    expect(() => parseBlockWire(spliced)).toThrow(LecError);
  });
});

// ═════════════════════════════ 2) LECSM1 record crypto ═════════════════════════════

describe('LECSM1 shielded-mint record — strict codec + Ed25519 signing digest', () => {
  it('signs/parses/verifies a canonical record; tamper, wrong key and wrong chain are rejected', async () => {
    const node = await makeNode();
    const meta = node.doObj.readMeta();
    const cmHex = testCmHex(7);
    const rec = await signRecord(node, cmHex, 9n);
    const parsed = parseShieldedMintRecord(rec);
    expect(rec.length).toBe(SHIELDED_MINT_RECORD_BYTES);
    expect(parsed.cmHex).toBe(cmHex);
    expect(parsed.valueLem).toBe(SHIELDED_FAUCET_DRIP_LEM);
    expect(parsed.nonce).toBe(9n);

    const op = await operatorKey(node);
    const ok = await verifyShieldedMintRecord(parsed, {
      chainId: meta.chain_id,
      networkId: meta.network_id,
      genesisHashHex: meta.genesis_hash,
      faucetOperatorPubkeyHex: op.publicKeyHex,
    });
    expect(ok).toEqual({ ok: true });

    // tampered signature byte
    const badSig = rec.slice();
    badSig[143] = badSig[143]! ^ 0x01;
    const badSigRes = await verifyShieldedMintRecord(parseShieldedMintRecord(badSig), {
      chainId: meta.chain_id,
      networkId: meta.network_id,
      genesisHashHex: meta.genesis_hash,
      faucetOperatorPubkeyHex: op.publicKeyHex,
    });
    expect(badSigRes.ok).toBe(false);

    // wrong genesis / network / chain id ⇒ signature invalid (domain-bound replay protection)
    for (const ctx of [
      { chainId: meta.chain_id, networkId: meta.network_id, genesisHashHex: 'ff'.repeat(32), faucetOperatorPubkeyHex: op.publicKeyHex },
      { chainId: meta.chain_id, networkId: 76, genesisHashHex: meta.genesis_hash, faucetOperatorPubkeyHex: op.publicKeyHex },
      { chainId: 'other-chain', networkId: meta.network_id, genesisHashHex: meta.genesis_hash, faucetOperatorPubkeyHex: op.publicKeyHex },
    ]) {
      expect((await verifyShieldedMintRecord(parsed, ctx)).ok).toBe(false);
    }

    // a record signed by ANOTHER operator key: valid signature, but faucet_pk != pinned key
    const otherSeed = new Uint8Array(32).fill(0x42);
    const otherRec = await signRecord(node, testCmHex(8), 10n, { seed: otherSeed });
    const otherParsed = parseShieldedMintRecord(otherRec);
    const otherRes = await verifyShieldedMintRecord(otherParsed, {
      chainId: meta.chain_id,
      networkId: meta.network_id,
      genesisHashHex: meta.genesis_hash,
      faucetOperatorPubkeyHex: op.publicKeyHex,
    });
    expect(otherRes.ok).toBe(false);
    if (!otherRes.ok) expect(otherRes.reason).toMatch(/faucet_pk does not match/);

    // no operator key configured ⇒ fail closed
    expect(
      (
        await verifyShieldedMintRecord(parsed, {
          chainId: meta.chain_id,
          networkId: meta.network_id,
          genesisHashHex: meta.genesis_hash,
          faucetOperatorPubkeyHex: null,
        })
      ).ok,
    ).toBe(false);
  });

  it('parseShieldedMintBody: accepts {cm_hex}, normalizes case, rejects 0 / >= q / bad shape', () => {
    const good = testCmHex(5);
    expect(parseShieldedMintBody({ cm_hex: good.toUpperCase() }).cmHex).toBe(good);
    expect(() => parseShieldedMintBody({ cm_hex: '00'.repeat(32) })).toThrow(/cm must not be zero/);
    expect(() => parseShieldedMintBody({ cm_hex: toHex(bigintToLE32(BN254_FR_MODULUS)) })).toThrow(/not a canonical BN254 Fr/);
    expect(() => parseShieldedMintBody({ cm_hex: toHex(bigintToLE32(BN254_FR_MODULUS + 1n)) })).toThrow(/not a canonical BN254 Fr/);
    expect(() => parseShieldedMintBody({ cm_hex: good.slice(0, 63) })).toThrow(/INVALID_CM/);
    expect(() => parseShieldedMintBody({ cm_hex: good, extra: 1 })).toThrow(/no extra fields/);
    expect(() => parseShieldedMintBody(null)).toThrow(/INVALID_BODY/);
    expect(() => parseShieldedMintBody(['x'])).toThrow(/INVALID_BODY/);
  });
});

// ═════════════════════════════ 3) Full Client-Blind Mint lifecycle ═════════════════════════════

describe('Client-Blind Mint lifecycle — POST /v1/faucet/shielded → /v1/work → LECBLK4 → admit → leaves → status', () => {
  it('mints 10 LEC to a client commitment, admits a real LECBLK4, exposes nct_leaves + supply', async () => {
    const node = await makeNode();
    const sql = node.tdo.sql;
    const cmHex = testCmHex(100);
    const cmFr = testCmFr(100);

    // 1) POST /v1/faucet/shielded: only cm_hex crosses the wire.
    const res = await faucetShielded(node, cmHex);
    expect(res.status, JSON.stringify(res.body)).toBe(202);
    expect(res.body).toMatchObject({
      ok: true,
      state: 'pending',
      cm_hex: cmHex,
      value_lem: '1000000000',
      domain: SHIELDED_MINT_DOMAIN,
      testnet_only: true,
    });
    expect(res.body!.label).toContain('Public Mint → Private Spend');
    expect(res.body!.nonce).toBe('1');
    expect(res.body!.record_hex).toMatch(/^[0-9a-f]{288}$/);
    expect(count(sql, 'shielded_mints_pending')).toBe(1);
    expect(count(sql, 'shielded_minted')).toBe(0);
    const fsRow = sql.db.prepare(`SELECT day_utc, claims_today, claim_seq FROM faucet_state WHERE id = 1`).get() as {
      claims_today: number;
      claim_seq: number;
    };
    expect(Number(fsRow.claims_today)).toBe(1);
    expect(Number(fsRow.claim_seq)).toBe(1);

    // 2) GET /v1/work exposes pending.shielded_mints_hex; cloud-miner parser accepts it.
    const w1 = await freshWork(node);
    expect(w1.status).toBe(200);
    expect(w1.body!.pending.shielded_mints_hex).toEqual([res.body!.record_hex]);
    const parsedW = parseWorkBody(w1.body, node.now.value);
    expect(parsedW.pendingShieldedMints).toHaveLength(1);
    expect(toHex(parsedW.pendingShieldedMints![0]!)).toBe(res.body!.record_hex);

    // 3) Mine the next block packing the LECSM1 record ⇒ LECBLK4 admitted 202.
    const mined = await mineNext(node, { mints: parsedW.pendingShieldedMints! });
    expect(mined.status, JSON.stringify(mined.body)).toBe(202);
    expect(new TextDecoder().decode(mined.wire.subarray(0, 7))).toBe(LECBLK4_MAGIC);
    expect(mined.body).toMatchObject({
      ok: true,
      status: 'accepted',
      height: 1,
      shieldedMintCount: 1,
      shieldedLeafCount: 1,
      shieldedBundleCount: 0,
    });

    // 4) nct_leaves + NCT frontier + meta accounting.
    const leaves = sql.db.prepare(`SELECT leaf_index, cm, height, source FROM nct_leaves ORDER BY leaf_index`).all() as Array<{
      leaf_index: number;
      cm: Uint8Array;
      height: number;
      source: string;
    }>;
    expect(leaves).toHaveLength(1);
    expect(Number(leaves[0]!.leaf_index)).toBe(0);
    expect(toHex(new Uint8Array(leaves[0]!.cm))).toBe(cmHex);
    expect(Number(leaves[0]!.height)).toBe(1);
    expect(leaves[0]!.source).toBe('mint');
    const expectedRoot = frToLeHex(singleLeafAnchor(cmFr, 0));
    expect(nctRootHex(loadNctState(sql))).toBe(expectedRoot);
    expect(loadNctState(sql).treeSize).toBe(1);
    const meta = node.doObj.readMeta();
    expect(meta.tip_height).toBe(1);
    expect(meta.note_root).toBe(expectedRoot);
    expect(meta.note_tree_size).toBe(1);
    expect(meta.shielded_pool_supply_lem).toBe('1000000000');
    expect(count(sql, 'shielded_minted')).toBe(1);
    expect(count(sql, 'shielded_mints_pending')).toBe(0);
    expect(isValidAnchor(sql, expectedRoot)).toBe(true);
    const minted = sql.db.prepare(`SELECT cm, height, mint_index, value_lem, nonce, record FROM shielded_minted`).get() as {
      value_lem: number;
      nonce: string;
      record: Uint8Array;
    };
    expect(Number(minted.value_lem)).toBe(1_000_000_000);
    expect(String(minted.nonce)).toBe('1');
    expect(toHex(new Uint8Array(minted.record))).toBe(res.body!.record_hex);
    expect(count(sql, 'archive_outbox', `kind = 'shielded_mint:1:00'`)).toBe(1);

    // 5) GET /v1/shielded/leaves returns exact cm_hex + tree metadata + empty-roots hint.
    const lv = await httpJson('GET', '/v1/shielded/leaves?from=0&limit=128', undefined, {}, node.env);
    expect(lv.status).toBe(200);
    expect(lv.body).toMatchObject({
      ok: true,
      leaf_index_start: 0,
      leaf_index_end: 0,
      count: 1,
      total: 1,
      note_tree_size: 1,
      note_root: expectedRoot,
    });
    expect(lv.body!.leaves).toEqual([{ leaf_index: 0, cm_hex: cmHex, height: 1, source: 'mint' }]);
    expect(lv.body!.empty_roots_bn254).toEqual(emptyRootsLeHex());
    expect(lv.body!.empty_roots_bn254).toHaveLength(33);

    // 6) /v1/shielded/status + /v1/status report the real supply and mint counters.
    const st = await httpJson('GET', '/v1/shielded/status', undefined, {}, node.env);
    expect(st.status).toBe(200);
    expect(st.body).toMatchObject({
      ok: true,
      height: 1,
      shielded_note_tree_size: 1,
      shielded_note_root: expectedRoot,
      shielded_pool_supply_lem: '1000000000',
      shielded_mint_count: 1,
      shielded_pending_mint_count: 0,
      shielded_pending_mint_includable: 0,
      shielded_leaf_count: 1,
      shielded_tx_count: 0,
      shielded_mint_domain: SHIELDED_MINT_DOMAIN,
    });
    const status = await httpJson('GET', '/v1/status', undefined, {}, node.env);
    expect(status.status).toBe(200);
    expect(status.body).toMatchObject({
      ok: true,
      shielded_note_tree_size: 1,
      shielded_note_root: expectedRoot,
      shielded_pool_supply_lem: '1000000000',
      shielded_mint_count: 1,
      shielded_pending_mint_count: 0,
      shielded_leaf_count: 1,
      shielded_faucet_enabled: true,
      shielded_mint_domain: SHIELDED_MINT_DOMAIN,
      shielded_faucet_drip_lem: '1000000000',
    });

    // 7) params + value-pools reflect the shielded faucet truthfully.
    const params = await httpJson('GET', '/v1/shielded/params', undefined, {}, node.env);
    expect(params.body).toMatchObject({
      ok: true,
      shielded_faucet_enabled: true,
      shielded_mint_domain: SHIELDED_MINT_DOMAIN,
      shielded_mint_record_bytes: 144,
      shielded_max_mints_per_block: SHIELDED_MAX_MINTS_PER_BLOCK,
      shielded_faucet_drip_lem: '1000000000',
      shielded_pool_supply_lem: '1000000000',
    });
    const vp = await httpJson('GET', '/v1/value-pools', undefined, {}, node.env);
    expect(vp.body!.shielded_pool_supply_lem).toBe('1000000000');
    expect(vp.body!.shielded_mint_count).toBe(1);

    // 8) header view + drained work
    const hdr = await httpJson('GET', '/v1/headers/1', undefined, {}, node.env);
    expect(hdr.status).toBe(200);
    expect(hdr.body!.shielded_mint_count).toBe(1);
    expect(hdr.body!.body_root).toBe(
      computeBodyRootHex([], [], [], [fromHex(res.body!.record_hex)]),
    );
    const w2 = await freshWork(node);
    expect(w2.body!.pending.shielded_mints_hex).toEqual([]);
  });

  it('packs multiple mints in one LECBLK4 in wire order; leaves follow in order; pagination works', async () => {
    const node = await makeNode();
    const sql = node.tdo.sql;
    const cms = [testCmHex(201), testCmHex(202), testCmHex(203)];
    const recs: Uint8Array[] = [];
    for (const cm of cms) {
      const r = await faucetShielded(node, cm);
      expect(r.status, JSON.stringify(r.body)).toBe(202);
      recs.push(fromHex(r.body!.record_hex));
    }
    const w = await freshWork(node);
    expect(w.body!.pending.shielded_mints_hex).toHaveLength(3);
    const parsedW = parseWorkBody(w.body, node.now.value);
    expect(parsedW.pendingShieldedMints).toHaveLength(3);
    const mined = await mineNext(node, { mints: parsedW.pendingShieldedMints! });
    expect(mined.status, JSON.stringify(mined.body)).toBe(202);
    expect(mined.body!.shieldedMintCount).toBe(3);
    expect(mined.body!.shieldedLeafCount).toBe(3);

    const expectedRoot = nctRootHex(appendNctLeaves(emptyNctState(), [testCmFr(201), testCmFr(202), testCmFr(203)]).state);
    expect(node.doObj.readMeta().note_root).toBe(expectedRoot);
    expect(node.doObj.readMeta().note_tree_size).toBe(3);
    expect(node.doObj.readMeta().shielded_pool_supply_lem).toBe('3000000000');

    const page1 = await httpJson('GET', '/v1/shielded/leaves?from=0&limit=2', undefined, {}, node.env);
    expect(page1.status).toBe(200);
    expect(page1.body!.leaves.map((l: any) => l.cm_hex)).toEqual([cms[0], cms[1]]);
    expect(page1.body!.note_tree_size).toBe(3);
    expect(page1.body!.count).toBe(2);
    const page2 = await httpJson('GET', '/v1/shielded/leaves?from=2&limit=2', undefined, {}, node.env);
    expect(page2.body!.leaves.map((l: any) => l.cm_hex)).toEqual([cms[2]]);
    expect(page2.body!.leaf_index_start).toBe(2);
    expect(page2.body!.leaf_index_end).toBe(2);
    const pageEmpty = await httpJson('GET', '/v1/shielded/leaves?from=9&limit=2', undefined, {}, node.env);
    expect(pageEmpty.body).toMatchObject({ ok: true, count: 0, total: 3 });
    expect(pageEmpty.body!.leaves).toEqual([]);

    // strict pagination bounds
    expect((await httpJson('GET', '/v1/shielded/leaves?from=0&limit=513', undefined, {}, node.env)).status).toBe(400);
    expect((await httpJson('GET', '/v1/shielded/leaves?from=0&limit=0', undefined, {}, node.env)).status).toBe(400);
    expect((await httpJson('GET', '/v1/shielded/leaves?from=-1&limit=2', undefined, {}, node.env)).status).toBe(400);
    expect((await httpJson('GET', '/v1/shielded/leaves?from=abc&limit=2', undefined, {}, node.env)).status).toBe(400);
  });

  it('cloud-miner runMinerTick packs pending.shielded_mints_hex into LECBLK4 and gets it admitted 202', async () => {
    const node = await makeNode();
    const meta = node.doObj.readMeta();
    const cmHex = testCmHex(301);
    const r = await faucetShielded(node, cmHex);
    expect(r.status, JSON.stringify(r.body)).toBe(202);

    const w0 = await freshWork(node);
    const parsedW0 = parseWorkBody(w0.body, node.now.value);
    expect(parsedW0.pendingShieldedMints).toHaveLength(1);
    const header0 = buildCandidateHeader(parsedW0, { address: 'zu1cloudminer', nowSec: node.now.value });
    const header0Bytes = encodeLightPowHeader(header0);
    const domain0 = { genesisHash: meta.genesis_hash, chainId: 'lec-cloud-1' };
    const seedFor = (i: number): Uint8Array => {
      const s = new Uint8Array(32);
      new DataView(s.buffer).setUint32(0, i, true);
      s[31] = 0x5a;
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
    const tick = await runMinerTick({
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
    expect(tick.outcome, JSON.stringify(tick)).toBe('submitted');
    expect(tick.status).toBe(202);
    const m1 = node.doObj.readMeta();
    expect(m1.tip_height).toBe(1);
    expect(m1.note_root).toBe(frToLeHex(singleLeafAnchor(testCmFr(301), 0)));
    expect(m1.note_tree_size).toBe(1);
    expect(m1.shielded_pool_supply_lem).toBe('1000000000');
    expect(count(node.tdo.sql, 'shielded_minted')).toBe(1);
    expect(count(node.tdo.sql, 'nct_leaves', 'source = ?', 'mint')).toBe(1);
  });

  it('block carrying both a LECS1 bundle and a shielded mint: leaf order is bundle cm_out leaves then mints', async () => {
    const node = await makeNode();
    const sql = node.tdo.sql;
    seedFixtureAnchors(sql);
    expect((await httpJson('POST', '/v1/submit', bundle2Bytes, {}, node.env)).status).toBe(202);
    const r = await faucetShielded(node, testCmHex(401));
    expect(r.status, JSON.stringify(r.body)).toBe(202);
    const w = await freshWork(node);
    const parsedW = parseWorkBody(w.body, node.now.value);
    expect(parsedW.pendingShielded).toHaveLength(1);
    expect(parsedW.pendingShieldedMints).toHaveLength(1);

    const mined = await mineNext(node, {
      shielded: parsedW.pendingShielded!,
      mints: parsedW.pendingShieldedMints!,
    });
    expect(mined.status, JSON.stringify(mined.body)).toBe(202);
    expect(new TextDecoder().decode(mined.wire.subarray(0, 7))).toBe(LECBLK4_MAGIC);
    expect(mined.body!.shieldedBundleCount).toBe(1);
    expect(mined.body!.shieldedMintCount).toBe(1);
    expect(mined.body!.shieldedLeafCount).toBe(3);

    const rows = sql.db.prepare(`SELECT leaf_index, cm, source FROM nct_leaves ORDER BY leaf_index`).all() as Array<{
      leaf_index: number;
      cm: Uint8Array;
      source: string;
    }>;
    expect(rows.map((x) => x.source)).toEqual(['shielded_tx', 'shielded_tx', 'mint']);
    expect(toHex(new Uint8Array(rows[2]!.cm))).toBe(testCmHex(401));
    const expected = nctRootHex(
      appendNctLeaves(emptyNctState(), [
        ...parsed2.actions.map((a) => a.cmOutFr),
        testCmFr(401),
      ]).state,
    );
    expect(node.doObj.readMeta().note_root).toBe(expected);
    expect(node.doObj.readMeta().note_tree_size).toBe(3);
    expect(node.doObj.readMeta().shielded_pool_supply_lem).toBe('1000000000');
  });
});

// ═════════════════════════════ 4) Faucet route gates + abuse bounds ═════════════════════════════

describe('POST /v1/faucet/shielded — gates, caps and duplicate cm rejection', () => {
  it('duplicate cm rejected while pending, after mined, and when it collides with an NCT leaf (409 E-1104)', async () => {
    const node = await makeNode();
    const cmHex = testCmHex(500);
    const first = await faucetShielded(node, cmHex);
    expect(first.status).toBe(202);
    // pending duplicate (same case and uppercase)
    const dupPending = await faucetShielded(node, cmHex);
    expect(dupPending.status).toBe(409);
    expect(dupPending.body!.error.lec_code).toBe('E-1104');
    expect(dupPending.body!.error.message).toMatch(/DUPLICATE_CM/);
    const dupUpper = await faucetShielded(node, cmHex.toUpperCase());
    expect(dupUpper.status).toBe(409);
    expect(count(node.tdo.sql, 'shielded_mints_pending')).toBe(1);

    const w = await freshWork(node);
    const mined = await mineNext(node, { mints: parseWorkBody(w.body, node.now.value).pendingShieldedMints! });
    expect(mined.status, JSON.stringify(mined.body)).toBe(202);

    // mined duplicate
    const dupMined = await faucetShielded(node, cmHex);
    expect(dupMined.status).toBe(409);
    expect(dupMined.body!.error.lec_code).toBe('E-1104');
    expect(dupMined.body!.error.message).toMatch(/already minted/);

    // a commitment that is already an NCT leaf (a LECS1 cm_out leaf) is also rejected
    const node2 = await makeNode();
    seedFixtureAnchors(node2.tdo.sql);
    expect((await httpJson('POST', '/v1/submit', bundle2Bytes, {}, node2.env)).status).toBe(202);
    const w2 = await freshWork(node2);
    const m2 = await mineNext(node2, { shielded: parseWorkBody(w2.body, node2.now.value).pendingShielded! });
    expect(m2.status).toBe(202);
    const leafCmHex = toHex(parsed2.actions[0]!.cmOut);
    const collide = await faucetShielded(node2, leafCmHex);
    expect(collide.status).toBe(409);
    expect(collide.body!.error.lec_code).toBe('E-1104');
    expect(collide.body!.error.message).toMatch(/already an NCT leaf/);
  });

  it('cm == 0, cm >= q and malformed bodies are rejected 400/413 with no reservation', async () => {
    const node = await makeNode();
    const before = stateSnapshot(node);
    const cases: Array<[string, string | Uint8Array, Record<string, string>]> = [
      ['zero cm', JSON.stringify({ cm_hex: '00'.repeat(32) }), { 'content-type': 'application/json' }],
      ['cm == q', JSON.stringify({ cm_hex: toHex(bigintToLE32(BN254_FR_MODULUS)) }), { 'content-type': 'application/json' }],
      ['cm == q+1', JSON.stringify({ cm_hex: toHex(bigintToLE32(BN254_FR_MODULUS + 1n)) }), { 'content-type': 'application/json' }],
      ['short hex', JSON.stringify({ cm_hex: 'ab'.repeat(31) }), { 'content-type': 'application/json' }],
      ['non-hex', JSON.stringify({ cm_hex: 'z'.repeat(64) }), { 'content-type': 'application/json' }],
      ['extra field', JSON.stringify({ cm_hex: testCmHex(600), note: 'x' }), { 'content-type': 'application/json' }],
      ['not json', 'not-json', { 'content-type': 'application/json' }],
      ['wrong content-type', JSON.stringify({ cm_hex: testCmHex(600) }), { 'content-type': 'text/plain' }],
      ['oversized body', JSON.stringify({ cm_hex: testCmHex(600), pad: 'x'.repeat(300) }), { 'content-type': 'application/json' }],
    ];
    for (const [label, body, headers] of cases) {
      const r = await httpJson('POST', '/v1/faucet/shielded', body, headers, node.env);
      expect([400, 413], `${label}: got ${r.status} ${JSON.stringify(r.body)}`).toContain(r.status);
      expect(r.body?.ok).toBe(false);
    }
    expect(stateSnapshot(node)).toEqual(before);
  });

  it('triple-lock faucet gate: disabled / wrong chain / mainnet network ⇒ 404 with zero DO calls', async () => {
    for (const overrides of [
      { TESTNET_FAUCET_ENABLED: '0' } as Partial<WorkerEnv>,
      { CHAIN_ID: 'lec-mainnet' } as Partial<WorkerEnv>,
      { NETWORK_ID: '76' } as Partial<WorkerEnv>,
    ]) {
      const node = await makeNode(overrides);
      const r = await faucetShielded(node, testCmHex(650));
      expect(r.status).toBe(404);
      expect(r.body!.error.lec_code).toBe('E-0404');
      expect(r.body!.error.message).toMatch(/FAUCET_DISABLED/);
      expect(count(node.tdo.sql, 'shielded_mints_pending')).toBe(0);
    }
  });

  it('daily cap 50 is shared with the LECT1 faucet counter (clock-skew-safe) ⇒ 429 E-1101', async () => {
    const node = await makeNode();
    const dayUtc = new Date(NOW * 1000).toISOString().slice(0, 10);
    node.tdo.sql.exec(
      `INSERT INTO faucet_state (id, day_utc, claims_today, claim_seq, updated_at) VALUES (1, ?1, 50, 77, ?2)
       ON CONFLICT(id) DO UPDATE SET day_utc = excluded.day_utc, claims_today = 50, claim_seq = 77`,
      dayUtc,
      NOW,
    );
    const r = await faucetShielded(node, testCmHex(700));
    expect(r.status).toBe(429);
    expect(r.body!.error.lec_code).toBe('E-1101');
    expect(r.body!.error.message).toMatch(/FAUCET_DAILY_CAP/);
    expect(count(node.tdo.sql, 'shielded_mints_pending')).toBe(0);
  });
});

// ═════════════════════════════ 5) Block-level adversarial ═════════════════════════════

describe('LECBLK4 admission — signature, operator, duplicate and faucet-gate enforcement', () => {
  it('tampered LECSM1 signature is rejected at /v1/block (400) with zero state change', async () => {
    const node = await makeNode();
    const r = await faucetShielded(node, testCmHex(800));
    expect(r.status).toBe(202);
    const rec = fromHex(r.body!.record_hex);
    const tampered = rec.slice();
    tampered[143] = tampered[143]! ^ 0x01; // flip a signature bit
    const before = stateSnapshot(node);
    const mined = await mineNext(node, { mints: [tampered] });
    expect(mined.status).toBe(400);
    expect(mined.body!.error.lec_code).toBe('E-1103');
    expect(mined.body!.error.message).toMatch(/MINT_SIG_INVALID/);
    expect(stateSnapshot(node)).toEqual(before);
  });

  it('record signed by a non-operator key (valid sig, wrong faucet_pk) is rejected 400', async () => {
    const node = await makeNode();
    const otherSeed = new Uint8Array(32).fill(0x77);
    const rec = await signRecord(node, testCmHex(810), 55n, { seed: otherSeed });
    const before = stateSnapshot(node);
    const mined = await mineNext(node, { mints: [rec] });
    expect(mined.status).toBe(400);
    expect(mined.body!.error.lec_code).toBe('E-1103');
    expect(mined.body!.error.message).toMatch(/MINT_SIG_INVALID|MINT_OPERATOR_MISMATCH/);
    expect(stateSnapshot(node)).toEqual(before);
  });

  it('record signed for a different genesis is rejected 400 (domain binding)', async () => {
    const node = await makeNode();
    const rec = await signRecord(node, testCmHex(815), 56n, { genesisHashHex: 'ee'.repeat(32) });
    const before = stateSnapshot(node);
    const mined = await mineNext(node, { mints: [rec] });
    expect(mined.status).toBe(400);
    expect(mined.body!.error.lec_code).toBe('E-1103');
    expect(mined.body!.error.message).toMatch(/MINT_SIG_INVALID/);
    expect(stateSnapshot(node)).toEqual(before);
  });

  it('duplicate mint in the same block and re-mined cm/nonce are rejected 409 with zero state change', async () => {
    const node = await makeNode();
    const r = await faucetShielded(node, testCmHex(820));
    expect(r.status).toBe(202);
    const rec = fromHex(r.body!.record_hex);

    // same record twice in one block
    const before = stateSnapshot(node);
    const dup = await mineNext(node, { mints: [rec, rec] });
    expect(dup.status).toBe(409);
    expect(dup.body!.error.lec_code).toBe('E-1104');
    expect(dup.body!.error.message).toMatch(/DUPLICATE_CM/);
    expect(stateSnapshot(node)).toEqual(before);

    // admit once
    const ok = await mineNext(node, { mints: [rec] });
    expect(ok.status, JSON.stringify(ok.body)).toBe(202);

    // replay the same cm in a later block
    const before2 = stateSnapshot(node);
    const replay = await mineNext(node, { mints: [rec] });
    expect(replay.status).toBe(409);
    expect(replay.body!.error.lec_code).toBe('E-1104');
    expect(replay.body!.error.message).toMatch(/DUPLICATE_CM|DUPLICATE_MINT/);
    expect(stateSnapshot(node)).toEqual(before2);

    // same nonce (1) with a NEW cm
    const reusedNonce = await signRecord(node, testCmHex(821), 1n);
    const before3 = stateSnapshot(node);
    const reuse = await mineNext(node, { mints: [reusedNonce] });
    expect(reuse.status).toBe(409);
    expect(reuse.body!.error.lec_code).toBe('E-1104');
    expect(reuse.body!.error.message).toMatch(/DUPLICATE_MINT/);
    expect(stateSnapshot(node)).toEqual(before3);
  });

  it('faucet disabled: block carrying a LECSM1 mint is rejected (worker 400 and DO 400)', async () => {
    const node = await makeNode();
    const r = await faucetShielded(node, testCmHex(830));
    expect(r.status).toBe(202);
    const rec = fromHex(r.body!.record_hex);

    // Disable the faucet at the edge while keeping the signed record valid.
    node.env.TESTNET_FAUCET_ENABLED = '0';
    node.tdo.sql.exec(`UPDATE chain_meta SET v = v WHERE id = 1`); // no-op, keeps schema touched
    const before = stateSnapshot(node);
    const mined = await mineNext(node, { mints: [rec] });
    expect(mined.status).toBe(400);
    expect(mined.body!.error.lec_code).toBe('E-1103');
    expect(mined.body!.error.message).toMatch(/FAUCET_DISABLED/);
    expect(stateSnapshot(node)).toEqual(before);

    // DO-level defense in depth: /internal/block refuses too when its own env disables the faucet.
    const node2 = await makeNode({ TESTNET_FAUCET_ENABLED: '0' } as Partial<WorkerEnv>);
    const win = node2.doObj.getPowWindow();
    const tip = win.tip;
    node2.now.value = Math.max(node2.now.value + 60, tip.timestamp + 1);
    const target = lwma1NextTarget(BigInt(tip.tip_target), win.window.map((x) => BigInt(x.timestamp)));
    const header = headerForTip(tip, {
      networkId: win.chain.network_id,
      circuitVersion: win.chain.circuit_version,
      target,
      timestamp: BigInt(node2.now.value),
    });
    const minedH = await mineHeader(header, { genesisHash: win.chain.genesis_hash, chainId: win.chain.chain_id });
    const bodyRoot = computeBodyRootHex([], [], [], [rec]);
    const resp = await node2.doObj.fetch(
      new Request('https://chain-do.internal/internal/block', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          candidate: {
            height: 1,
            hash: minedH.hashHex,
            prevHash: toHex(header.prevHash),
            timestamp: Number(header.timestamp),
            target: (header.target << 192n).toString(),
            nonce: minedH.header.nonce.toString(),
            header_hex: toHex(minedH.bytes),
            bundles: [],
            public_txs: [],
            shielded_bundles: [],
            shielded_mints: [{ bytes_hex: toHex(rec) }],
            body_root: bodyRoot,
            qc: null,
            transition: null,
          },
          nowSec: node2.now.value,
        }),
      }),
    );
    expect(resp.status).toBe(400);
    const j = (await resp.json()) as { error?: { message?: string } };
    expect(j.error?.message ?? '').toMatch(/FAUCET_DISABLED/);
    expect(count(node2.tdo.sql, 'shielded_minted')).toBe(0);
  });

  it('DO admitBlock requires the verified-signature attestation (MINT_SIG_NOT_VERIFIED) and a matching body_root', async () => {
    const node = await makeNode();
    const rec = await signRecord(node, testCmHex(840), 60n);
    const win = node.doObj.getPowWindow();
    const tip = win.tip;
    node.now.value = Math.max(node.now.value + 60, tip.timestamp + 1);
    const target = lwma1NextTarget(BigInt(tip.tip_target), win.window.map((x) => BigInt(x.timestamp)));
    const header = headerForTip(tip, {
      networkId: win.chain.network_id,
      circuitVersion: win.chain.circuit_version,
      target,
      timestamp: BigInt(node.now.value),
    });
    const minedH = await mineHeader(header, { genesisHash: win.chain.genesis_hash, chainId: win.chain.chain_id });
    const meta = node.doObj.readMeta();
    const opPk = (await operatorKey(node)).publicKeyHex;
    const base = {
      height: 1,
      hash: minedH.hashHex,
      prevHash: toHex(header.prevHash),
      timestamp: Number(header.timestamp),
      target: (header.target << 192n).toString(),
      nonce: minedH.header.nonce.toString(),
      header: minedH.bytes,
      bundles: [],
      publicTxs: [],
      shieldedBundles: [],
      faucetOperatorPubkey: opPk,
      qc: null,
      transition: null,
    };
    // unattested (sigVerified false)
    expectLecError(
      () =>
        node.doObj.admitBlock(
          { ...base, shieldedMints: [{ bytes: rec, sigVerified: false }] },
          node.now.value,
        ),
      'E-1103',
      /MINT_SIG_NOT_VERIFIED/,
    );
    // wrong body_root (computed without the mint)
    expectLecError(
      () =>
        node.doObj.admitBlock(
          {
            ...base,
            shieldedMints: [{ bytes: rec, sigVerified: true }],
            bodyRoot: computeBodyRootHex([], [], [], []),
          },
          node.now.value,
        ),
      'E-1103',
      /BODY_ROOT_MISMATCH|BODY_ROOT/,
    );
    // zero-value state change after both rejections
    expect(node.doObj.readMeta().tip_height).toBe(0);
    expect(count(node.tdo.sql, 'shielded_minted')).toBe(0);
    expect(meta.tip_height).toBe(0);
  });
});

// ═════════════════════════════ 6) Reorg rollback + requeue ═════════════════════════════

describe('reorg — nct_leaves, nct_frontier, shielded_minted and shielded_pool_supply_lem roll back atomically; mint requeued', () => {
  it('orphaned mint block rolls back leaves/supply and the mint is re-mined via HTTP', async () => {
    const A = await makeNode();
    const cmHex = testCmHex(900);
    const cmFr = testCmFr(900);
    const r = await faucetShielded(A, cmHex);
    expect(r.status).toBe(202);
    const recHex = r.body!.record_hex;
    const wA = await freshWork(A);
    const minedA1 = await mineNext(A, { mints: parseWorkBody(wA.body, A.now.value).pendingShieldedMints! });
    expect(minedA1.status, JSON.stringify(minedA1.body)).toBe(202);
    const expectedRoot = frToLeHex(singleLeafAnchor(cmFr, 0));
    expect(A.doObj.readMeta().note_root).toBe(expectedRoot);
    expect(loadNctState(A.tdo.sql).treeSize).toBe(1);
    expect(count(A.tdo.sql, 'nct_leaves')).toBe(1);
    expect(count(A.tdo.sql, 'shielded_minted')).toBe(1);

    // Node B (same genesis) mines two heavier mint-free blocks.
    const B = await makeNode();
    const b1 = await mineNext(B, { minerTag: 'b-miner' });
    expect(b1.status, JSON.stringify(b1.body)).toBe(202);
    const b2 = await mineNext(B, { minerTag: 'b-miner' });
    expect(b2.status, JSON.stringify(b2.body)).toBe(202);
    expect(B.doObj.readMeta().tip_height).toBe(2);

    // A reorgs onto B's heavier branch.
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
    expect(metaAfter.shielded_pool_supply_lem).toBe('0');
    expect(loadNctState(A.tdo.sql).treeSize).toBe(0);
    expect(loadNctState(A.tdo.sql).rootHex).toBe(EMPTY_NCT_ROOT);
    expect(count(A.tdo.sql, 'nct_leaves')).toBe(0);
    expect(count(A.tdo.sql, 'shielded_minted')).toBe(0);
    expect(count(A.tdo.sql, 'nct_undo')).toBe(0);
    expect(isValidAnchor(A.tdo.sql, expectedRoot)).toBe(false);
    // The orphaned signed mint is requeued as a pending record and offered again.
    expect(count(A.tdo.sql, 'shielded_mints_pending')).toBe(1);
    const pend = A.tdo.sql.db.prepare(`SELECT record FROM shielded_mints_pending`).get() as { record: Uint8Array };
    expect(toHex(new Uint8Array(pend.record))).toBe(recHex);

    const st = await httpJson('GET', '/v1/shielded/status', undefined, {}, A.env);
    expect(st.body).toMatchObject({
      height: 2,
      shielded_note_tree_size: 0,
      shielded_note_root: EMPTY_NCT_ROOT,
      shielded_pool_supply_lem: '0',
      shielded_mint_count: 0,
      shielded_pending_mint_count: 1,
      shielded_pending_mint_includable: 1,
      shielded_leaf_count: 0,
    });
    const lv = await httpJson('GET', '/v1/shielded/leaves?from=0&limit=10', undefined, {}, A.env);
    expect(lv.body!.leaves).toEqual([]);
    expect(lv.body!.total).toBe(0);

    const wAfter = await freshWork(A);
    expect(wAfter.status).toBe(200);
    expect(wAfter.body!.height).toBe(2);
    expect(wAfter.body!.pending.shielded_mints_hex).toEqual([recHex]);

    // Re-mine it at height 3 over the real HTTP path; the exact same leaf/root/supply return.
    const remine = await mineNext(A, { mints: parseWorkBody(wAfter.body, A.now.value).pendingShieldedMints! });
    expect(remine.status, JSON.stringify(remine.body)).toBe(202);
    expect(remine.body!.shieldedMintCount).toBe(1);
    expect(remine.body!.shieldedLeafCount).toBe(1);
    const meta3 = A.doObj.readMeta();
    expect(meta3.tip_height).toBe(3);
    expect(meta3.note_tree_size).toBe(1);
    expect(meta3.note_root).toBe(expectedRoot);
    expect(meta3.shielded_pool_supply_lem).toBe('1000000000');
    expect(loadNctState(A.tdo.sql).treeSize).toBe(1);
    expect(count(A.tdo.sql, 'nct_leaves', 'height = 3')).toBe(1);
    expect(count(A.tdo.sql, 'shielded_minted', 'height = 3')).toBe(1);
    expect(count(A.tdo.sql, 'shielded_mints_pending')).toBe(0);
  });

  it('a peer branch carrying a real LECBLK4 mint is admitted through DO /internal/sync (and a tampered sig is rejected)', async () => {
    const A = await makeNode();
    const B = await makeNode();
    const cmHex = testCmHex(950);
    const r = await faucetShielded(B, cmHex);
    expect(r.status, JSON.stringify(r.body)).toBe(202);
    const wB = await freshWork(B);
    const minedB = await mineNext(B, { mints: parseWorkBody(wB.body, B.now.value).pendingShieldedMints! });
    expect(minedB.status, JSON.stringify(minedB.body)).toBe(202);
    expect(B.doObj.readMeta().tip_height).toBe(1);

    const branch = B.doObj.getSyncBlocks();
    expect(branch[0]!.shielded_mints).toEqual([{ bytes_hex: r.body!.record_hex }]);

    // Tampered record inside the peer branch ⇒ DO /internal/sync rejects, A unchanged.
    const tamperedBranch = JSON.parse(JSON.stringify(branch)) as typeof branch;
    const rec = fromHex(r.body!.record_hex);
    rec[143] = rec[143]! ^ 0x01;
    tamperedBranch[0]!.shielded_mints = [{ bytes_hex: toHex(rec) }];
    const badResp = await A.doObj.fetch(
      new Request('https://chain-do.internal/internal/sync', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ branch: tamperedBranch, nowSec: B.now.value + 10 }),
      }),
    );
    expect(badResp.status).toBe(400);
    const badJson = (await badResp.json()) as { error?: { message?: string } };
    expect(badJson.error?.message ?? '').toMatch(/MINT_SIG_INVALID/);
    expect(A.doObj.readMeta().tip_height).toBe(0);
    expect(count(A.tdo.sql, 'nct_leaves')).toBe(0);

    // The genuine branch syncs: A admits the LECBLK4 block and its nct_leaves + supply.
    const okResp = await A.doObj.fetch(
      new Request('https://chain-do.internal/internal/sync', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ branch, nowSec: B.now.value + 20 }),
      }),
    );
    expect(okResp.status).toBe(202);
    const okJson = (await okResp.json()) as { action: string; appliedBlocks: number };
    expect(okJson.action).toBe('extended');
    expect(okJson.appliedBlocks).toBe(1);
    const metaA = A.doObj.readMeta();
    expect(metaA.tip_height).toBe(1);
    expect(metaA.note_tree_size).toBe(1);
    expect(metaA.note_root).toBe(frToLeHex(singleLeafAnchor(testCmFr(950), 0)));
    expect(metaA.shielded_pool_supply_lem).toBe('1000000000');
    const leaves = A.tdo.sql.db.prepare(`SELECT cm, source FROM nct_leaves`).all() as Array<{ cm: Uint8Array; source: string }>;
    expect(leaves).toHaveLength(1);
    expect(toHex(new Uint8Array(leaves[0]!.cm))).toBe(cmHex);
    expect(leaves[0]!.source).toBe('mint');
  });
});

// ═════════════════════════════ 7) Bonus real E2E: spend the minted note ═════════════════════════════

describe('bonus E2E — real LECS1 bundle spends the freshly minted nct_leaves note', () => {
  it('mint at leaf 0 → real Groth16 spend bundle accepted → mined → shielded_tx_count == 1', async () => {
    // The fixture bundle was proved with lec-shielded-prover-wasm for the witness
    // (value 10 LEC, leaf index 0, anchor = single-leaf root of MINT_META.cm_mint_le_hex).
    expect(MINT_META.witness_bytes).toBe(2555);
    expect(parsedSpend.kind).toBe(2);
    expect(toHex(parsedSpend.actions[0]!.anchor)).toBe(MINT_META.anchor_le_hex);
    expect(toHex(parsedSpend.actions[0]!.nf)).toBe(MINT_META.nf_le_hex);
    expect(toHex(parsedSpend.actions[0]!.cmOut)).toBe(MINT_META.cm_out0_le_hex);
    expect(checkShieldedPolicy(parsedSpend).ok).toBe(true);

    const node = await makeNode();
    const sql = node.tdo.sql;

    // 1) Client-blind mint of exactly the fixture's note commitment.
    const r = await faucetShielded(node, MINT_META.cm_mint_le_hex);
    expect(r.status, JSON.stringify(r.body)).toBe(202);
    const w1 = await freshWork(node);
    const mined1 = await mineNext(node, { mints: parseWorkBody(w1.body, node.now.value).pendingShieldedMints! });
    expect(mined1.status, JSON.stringify(mined1.body)).toBe(202);
    const mintRoot = node.doObj.readMeta().note_root;
    expect(mintRoot).toBe(MINT_META.anchor_le_hex);
    expect(toHex(parsedSpend.actions[0]!.anchor)).toBe(mintRoot);

    // 2) The real LECS1 spend bundle is anchored at the mint root → /v1/submit accepts it.
    const sub = await httpJson('POST', '/v1/submit', SPEND_BUNDLE, { 'content-type': 'application/lecs1' }, node.env);
    expect(sub.status, JSON.stringify(sub.body)).toBe(202);
    expect(sub.body).toMatchObject({ ok: true, state: 'accepted', bundleKind: 2, verified: true });

    // 3) Work offers the bundle; mining it appends the 2 cm_out leaves right after the mint leaf.
    const w2 = await freshWork(node);
    const parsedW2 = parseWorkBody(w2.body, node.now.value);
    expect(parsedW2.pendingShielded).toHaveLength(1);
    expect(toHex(parsedW2.pendingShielded![0]!)).toBe(toHex(SPEND_BUNDLE));
    const mined2 = await mineNext(node, { shielded: parsedW2.pendingShielded! });
    expect(mined2.status, JSON.stringify(mined2.body)).toBe(202);
    expect(new TextDecoder().decode(mined2.wire.subarray(0, 7))).toBe(LECBLK3_MAGIC);
    expect(mined2.body!.shieldedBundleCount).toBe(1);
    expect(mined2.body!.shieldedLeafCount).toBe(2);

    // 4) Leaves: [mint, cm_out0, cm_out1]; root matches appendNctLeaves; supply conserved.
    const lv = await httpJson('GET', '/v1/shielded/leaves?from=0&limit=10', undefined, {}, node.env);
    expect(lv.status).toBe(200);
    expect(lv.body!.leaves.map((l: any) => l.cm_hex)).toEqual([
      MINT_META.cm_mint_le_hex,
      MINT_META.cm_out0_le_hex,
      MINT_META.cm_out1_le_hex,
    ]);
    expect(lv.body!.leaves.map((l: any) => l.source)).toEqual(['mint', 'shielded_tx', 'shielded_tx']);
    expect(lv.body!.leaves.map((l: any) => l.height)).toEqual([1, 2, 2]);
    const leafBig = (hex: string): bigint => leHexToFrCanonical(hex)!;
    const expectedRoot = nctRootHex(
      appendNctLeaves(emptyNctState(), [
        leafBig(MINT_META.cm_mint_le_hex),
        leafBig(MINT_META.cm_out0_le_hex),
        leafBig(MINT_META.cm_out1_le_hex),
      ]).state,
    );
    expect(lv.body!.note_root).toBe(expectedRoot);
    expect(lv.body!.note_tree_size).toBe(3);

    const st = await httpJson('GET', '/v1/shielded/status', undefined, {}, node.env);
    expect(st.body).toMatchObject({
      height: 2,
      shielded_tx_count: 1,
      shielded_note_tree_size: 3,
      shielded_note_root: expectedRoot,
      shielded_leaf_count: 3,
      shielded_mint_count: 1,
      shielded_pool_supply_lem: '1000000000',
      shielded_nullifier_count: 1,
    });
    expect(count(sql, 'shielded_txs', 'height = 2')).toBe(1);
    expect(count(sql, 'shielded_minted', 'height = 1')).toBe(1);
    expect(count(sql, 'nct_leaves')).toBe(3);
  });
});
