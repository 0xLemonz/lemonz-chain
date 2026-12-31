/**
 * Phase 8B Wave 4 — Consensus hardening suite:
 *
 *  1. `body_root` / `block_id` canonical commitment primitives (domain-separated,
 *     length-prefixed, order-preserving, pinned against an independent preimage build);
 *  2. legacy compatibility for the live `lec-edge` chain (height 0..N, pinned
 *     `GENESIS_HASH = 997ac206…`): PoW `hash` / `prev_hash` / 316-byte header untouched,
 *     pre-upgrade blocks derive `body_root` deterministically from their stored body,
 *     old-schema `blocks` table is migrated in place (ALTER TABLE) without re-genesis;
 *  3. **identical headers, different bodies** (empty vs shielded): same PoW `hash`, but
 *     distinct `body_root` + `block_id`, and `syncBranch` NEVER treats them as a common
 *     ancestor (forkHeight 0 → clean reorg instead of the Wave 3 dry-run failure);
 *  4. `syncBranch` fail-closed `LECS1` re-verification: the Worker `POST /v1/sync` route
 *     runs the real `ShieldedVerifier.verifyBundle` (`lec-groth16-gate.wasm` + pinned
 *     vk2/vk8) BEFORE the DO; a 1-bit flipped proof is rejected 400 PROOF_INVALID with
 *     zero state mutation and zero DO calls; the DO `/internal/sync` rejects unattested
 *     shielded bundles with 400 `E-1103 SHIELDED_NOT_VERIFIED`;
 *  5. `LECBLK2` public-tx branch sync (Worker + DO): virtual UTXO dry-run overlay commits
 *     `value_pools_root` and applies the `LECT1` mint atomically;
 *  6. `nct_undo` retention: rows are never pruned before finality — sticky finalized
 *     rejects forks below `finalized_height`, and a reorg above it deletes ONLY rows
 *     with `height > forkHeight`, keeping the undo snapshot at/below finality;
 *  7. `POST /v1/submit` strict media-type gate: JSON / text / missing ⇒ 415.
 */
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { beforeAll, describe, expect, it } from 'vitest';

import { handleRequest, resetAllIsolateState, type WorkerEnv } from '../src/worker';
import type { ChainDO } from '../src/chain-do';
import { InMemoryEdgeCache, InProcessDoNamespace, makeTestDo, type TestDo } from './helpers/node-sql';
import { headerForTip, mineHeader, bytes32 } from './helpers/block-builder';
import { compileGateWasm } from './helpers/groth16-fixtures';
import { bech32mEncodeRaw } from './helpers/faucet-address';
import {
  BLOCK_ID_DOMAIN,
  BODY_ROOT_DOMAIN,
  EMPTY_BODY_ROOT_HEX,
  computeBlockIdHex,
  computeBodyRootHex,
  encodeBlockWire,
  lwma1NextTarget,
  type LightPowHeader,
} from '../src/light-pow';
import {
  SHIELDED_HEADER_BYTES,
  parseShieldedBundle,
  shieldedFixtureToBundle,
} from '../src/shielded-v1';
import { appendNctLeaves, emptyNctState, loadNctState, nctRootHex } from '../src/nct';
import { fromHex, toHex, utf8Encode } from '../src/crypto';
import { LECT1_NETWORK_ID, LecError } from '../src/types';
import { publicAccountId } from '../src/lect1';
import { FAUCET_DRIP_LEM } from '../src/faucet';
import { parseWorkBody } from '../src/cloud-miner';
import { blake3 } from '../src/blake3';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const FIX_DIR = path.resolve(HERE, '../../../crates/lec-groth16-shielded/fixtures');
const NOW = 1_800_000_000;
const ORIGIN = 'https://lec.example.org';
const MINER_ID = '0123456789abcdef';
const FAUCET_SEED_HEX = '11'.repeat(32);
/** Pinned live `lec-edge` genesis (wrangler.toml `GENESIS_HASH`). */
const LIVE_GENESIS_HASH = '997ac206c5c151922e4346b7c9fa77787a9c9d9ef393688d62cccc7503ba0c64';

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
  namespace: InProcessDoNamespace;
}

async function makeNode(overrides: Partial<WorkerEnv> = {}, startNow = NOW): Promise<Node> {
  resetAllIsolateState();
  const tdo = await makeTestDo(
    {
      CHAIN_ID: 'lec-cloud-1',
      NETWORK_ID: '1',
      TESTNET_FAUCET_ENABLED: '1',
      FAUCET_SIGNING_KEY: FAUCET_SEED_HEX,
    },
    startNow,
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
  return { tdo, doObj: tdo.doObj, env, now: tdo.now, namespace };
}

async function httpJson(
  method: 'GET' | 'POST',
  p: string,
  body: Uint8Array | string | undefined,
  headers: Record<string, string>,
  env: WorkerEnv,
): Promise<{ status: number; body: Record<string, any> | null }> {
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
  return { status: res.status, body: parsed };
}

async function freshWork(node: Node): Promise<{ status: number; body: Record<string, any> | null }> {
  node.env.EDGE_CACHE = new InMemoryEdgeCache();
  return httpJson('GET', '/v1/work', undefined, { 'X-LEC-Miner-Id': MINER_ID }, node.env);
}

/** Mine the next block like a real miner (header from the live tip, canonical wire). */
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

function expectedNctRoot(afterLeaves: bigint[]): string {
  return nctRootHex(appendNctLeaves(emptyNctState(), afterLeaves).state);
}

async function genKey(): Promise<{ address: string }> {
  const kp = (await crypto.subtle.generateKey({ name: 'Ed25519' }, true, ['sign', 'verify'])) as CryptoKeyPair;
  const pk = new Uint8Array(await crypto.subtle.exportKey('raw', kp.publicKey));
  const accountId = publicAccountId(pk);
  const payload = new Uint8Array(22);
  payload[0] = 1;
  payload[1] = LECT1_NETWORK_ID;
  payload.set(accountId, 2);
  return { address: bech32mEncodeRaw('tut', payload) };
}

/** POST a JSON sync branch through the Worker `/v1/sync` route. */
async function workerSync(
  node: Node,
  branch: unknown,
): Promise<{ status: number; body: Record<string, any> | null }> {
  return httpJson('POST', '/v1/sync', JSON.stringify({ branch }), { 'content-type': 'application/json' }, node.env);
}

// ═════════════════════════════ 1) commitment primitives ═════════════════════════════

describe('body_root / block_id commitment primitives', () => {
  it('body_root matches an independent canonical preimage (domain + u32le lengths, section order)', () => {
    const a = new Uint8Array([1, 2, 3]);
    const b = new Uint8Array([4, 5]);
    const u32 = (n: number): Uint8Array => {
      const x = new Uint8Array(4);
      new DataView(x.buffer).setUint32(0, n, true);
      return x;
    };
    const parts: Uint8Array[] = [utf8Encode('LEC_BODY_ROOT_V1')];
    const section = (items: Uint8Array[]): void => {
      parts.push(u32(items.length));
      for (const it of items) parts.push(u32(it.length), it);
    };
    section([a]);
    section([b]);
    section([b, a]);
    const preimage = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
    let off = 0;
    for (const p of parts) {
      preimage.set(p, off);
      off += p.length;
    }
    expect(BODY_ROOT_DOMAIN).toBe('LEC_BODY_ROOT_V1');
    expect(BLOCK_ID_DOMAIN).toBe('LEC_BLOCK_ID_V1');
    expect(computeBodyRootHex([a], [b], [b, a])).toBe(toHex(blake3(preimage)));
    expect(computeBodyRootHex([a], [b], [b, a])).toMatch(/^[0-9a-f]{64}$/);

    // Domain/section separation: the same bytes in different sections give different roots.
    expect(computeBodyRootHex([a], [], [])).not.toBe(computeBodyRootHex([], [a], []));
    expect(computeBodyRootHex([], [a], [])).not.toBe(computeBodyRootHex([], [], [a]));
    expect(computeBodyRootHex([a], [], [])).not.toBe(computeBodyRootHex([], [], []));

    // Length-prefixed: [ab, c] != [a, bc] (concatenation is never ambiguous).
    expect(computeBodyRootHex([new Uint8Array([1, 2]), new Uint8Array([3])])).not.toBe(
      computeBodyRootHex([new Uint8Array([1]), new Uint8Array([2, 3])]),
    );
    // Order-preserving: (a, b) != (b, a).
    expect(computeBodyRootHex([a, b])).not.toBe(computeBodyRootHex([b, a]));
    // Empty body root is deterministic and pinned.
    expect(computeBodyRootHex([])).toBe(EMPTY_BODY_ROOT_HEX);
    expect(EMPTY_BODY_ROOT_HEX).toMatch(/^[0-9a-f]{64}$/);
  });

  it('block_id commits to both pow hash and body_root and is distinct from body_root', () => {
    const h1 = '11'.repeat(32);
    const h2 = '22'.repeat(32);
    const otherBody = computeBodyRootHex([], [], [new Uint8Array([7])]);
    const id1 = computeBlockIdHex(h1, EMPTY_BODY_ROOT_HEX);
    expect(id1).toMatch(/^[0-9a-f]{64}$/);
    expect(id1).not.toBe(computeBlockIdHex(h2, EMPTY_BODY_ROOT_HEX));
    expect(id1).not.toBe(computeBlockIdHex(h1, otherBody));
    expect(id1).not.toBe(EMPTY_BODY_ROOT_HEX);
    expect(id1).not.toBe(h1);
    // Independent preimage: "LEC_BLOCK_ID_V1" || pow_hash || body_root
    const pre = new Uint8Array(utf8Encode('LEC_BLOCK_ID_V1').length + 64);
    pre.set(utf8Encode('LEC_BLOCK_ID_V1'), 0);
    pre.set(fromHex(h1), utf8Encode('LEC_BLOCK_ID_V1').length);
    pre.set(fromHex(EMPTY_BODY_ROOT_HEX), utf8Encode('LEC_BLOCK_ID_V1').length + 32);
    expect(id1).toBe(toHex(blake3(pre)));
  });
});

// ═════════════════════════════ 2) legacy live-chain compatibility ═════════════════════════════

describe('legacy compatibility — live lec-edge chain (height 0..N, GENESIS_HASH untouched)', () => {
  it('keeps GENESIS_HASH, header wire and pow hash byte-identical; legacy blocks derive body_root from stored body', async () => {
    // Same genesis as the live lec-edge chain.
    resetAllIsolateState();
    const tdo = await makeTestDo(
      {
        CHAIN_ID: 'lec-cloud-1',
        NETWORK_ID: '1',
        TESTNET_FAUCET_ENABLED: '1',
        FAUCET_SIGNING_KEY: FAUCET_SEED_HEX,
        GENESIS_HASH: LIVE_GENESIS_HASH,
      },
      NOW,
    );
    const namespace = new InProcessDoNamespace(tdo.doObj);
    const env: WorkerEnv = {
      CHAIN_DO: namespace,
      GENESIS_HASH: LIVE_GENESIS_HASH,
      CHAIN_ID: 'lec-cloud-1',
      NETWORK_ID: '1',
      CIRCUIT_VERSION: '3',
      PVK_SHA256: tdo.doObj.readMeta().pvk_sha256,
      NODE_ID: 'abc12345deadbeef',
      LEC_STORAGE: 'do',
      EDGE_CACHE: new InMemoryEdgeCache(),
      LOGGER: { log: () => undefined },
      NOW: () => tdo.now.value,
      TESTNET_FAUCET_ENABLED: '1',
      FAUCET_SIGNING_KEY: FAUCET_SEED_HEX,
      GATE_WASM_MODULE: wasmModule,
    };
    const node: Node = { tdo: tdo as TestDo, doObj: tdo.doObj, env, now: tdo.now, namespace };
    seedFixtureAnchors(node.tdo.sql);

    // Genesis itself: hash = GENESIS_HASH, empty-body commitment, derived block_id.
    const meta0 = node.doObj.readMeta();
    expect(meta0.genesis_hash).toBe(LIVE_GENESIS_HASH);
    expect(meta0.tip_hash).toBe(LIVE_GENESIS_HASH);
    expect(node.doObj.blockBodyRootHex(0)).toBe(EMPTY_BODY_ROOT_HEX);
    const h0 = await httpJson('GET', '/v1/headers/0', undefined, {}, node.env);
    expect(h0.body).toMatchObject({
      hash: LIVE_GENESIS_HASH,
      body_root: EMPTY_BODY_ROOT_HEX,
      block_id: computeBlockIdHex(LIVE_GENESIS_HASH, EMPTY_BODY_ROOT_HEX),
    });

    // Block 1: empty legacy-shaped block (LECBLK1, no bundles) — header bytes & pow hash are
    // exactly the pre-Wave-4 computation (316-byte header; hash untouched).
    const m1 = await mineNext(node);
    expect(m1.status, JSON.stringify(m1.body)).toBe(202);
    expect(m1.body!.hash).toBe(m1.hashHex);
    expect(m1.body!.bodyRoot).toBe(EMPTY_BODY_ROOT_HEX);
    expect(m1.body!.blockId).toBe(computeBlockIdHex(m1.hashHex, EMPTY_BODY_ROOT_HEX));
    // The stored block hash equals the header pow hash (chain linkage value unchanged).
    const row1 = node.tdo.sql.db.prepare('SELECT hash, body_root, block_id FROM blocks WHERE height = 1').get() as {
      hash: Uint8Array;
      body_root: string;
      block_id: Uint8Array;
    };
    expect(toHex(new Uint8Array(row1.hash))).toBe(m1.hashHex);
    expect(row1.body_root).toBe(EMPTY_BODY_ROOT_HEX);
    expect(toHex(new Uint8Array(row1.block_id))).toBe(computeBlockIdHex(m1.hashHex, EMPTY_BODY_ROOT_HEX));

    // Block 2: a real LECT1 faucet mint (like live block 5) — body_root covers public txs.
    const A = await genKey();
    const claim = await httpJson('POST', '/v1/faucet', JSON.stringify({ address: A.address }), { 'content-type': 'application/json' }, node.env);
    expect(claim.status, JSON.stringify(claim.body)).toBe(200);
    const w = await freshWork(node);
    const mintBytes = (w.body!.pending.public_hex as string[]).map((h) => fromHex(h));
    const m2 = await mineNext(node, { publicTxs: mintBytes });
    expect(m2.status, JSON.stringify(m2.body)).toBe(202);
    expect(m2.body!.bodyRoot).toBe(computeBodyRootHex([], mintBytes, []));
    expect(m2.body!.bodyRoot).not.toBe(EMPTY_BODY_ROOT_HEX);
    expect(m2.body!.blockId).toBe(computeBlockIdHex(m2.hashHex, m2.body!.bodyRoot));

    // Simulate a pre-Wave-4 database: the legacy rows have NULL body_root/block_id.
    const sql = node.tdo.sql.db;
    sql.exec('UPDATE blocks SET body_root = NULL, block_id = NULL');
    const sync2 = node.doObj.getSyncBlocks();
    expect(sync2).toHaveLength(2);
    expect(sync2[0]).toMatchObject({
      height: 1,
      hash: m1.hashHex,
      body_root: EMPTY_BODY_ROOT_HEX,
      block_id: computeBlockIdHex(m1.hashHex, EMPTY_BODY_ROOT_HEX),
    });
    expect(sync2[1]!.body_root).toBe(computeBodyRootHex([], mintBytes, []));
    expect(sync2[1]!.public_txs).toEqual([{ bytes_hex: toHex(mintBytes[0]!) }]);
    const compact = await httpJson('GET', '/v1/compact?start=0&count=3', undefined, {}, node.env);
    expect(compact.body!.blocks[1]).toMatchObject({
      hash: m1.hashHex,
      body_root: EMPTY_BODY_ROOT_HEX,
      block_id: computeBlockIdHex(m1.hashHex, EMPTY_BODY_ROOT_HEX),
    });
    expect(compact.body!.blocks[2]).toMatchObject({
      hash: m2.hashHex,
      body_root: computeBodyRootHex([], mintBytes, []),
    });

    // A brand-new node on the same live genesis syncs the legacy-shaped branch (old export
    // shape: derived body_root, no proof flags, blocks 1..2) → exact same tip + body_root.
    resetAllIsolateState();
    const tdoF = await makeTestDo(
      {
        CHAIN_ID: 'lec-cloud-1',
        NETWORK_ID: '1',
        TESTNET_FAUCET_ENABLED: '1',
        FAUCET_SIGNING_KEY: FAUCET_SEED_HEX,
        GENESIS_HASH: LIVE_GENESIS_HASH,
      },
      NOW + 1000,
    );
    const nsF = new InProcessDoNamespace(tdoF.doObj);
    const envF: WorkerEnv = { ...env, CHAIN_DO: nsF, NOW: () => tdoF.now.value, EDGE_CACHE: new InMemoryEdgeCache() };
    const freshNode: Node = { tdo: tdoF as TestDo, doObj: tdoF.doObj, env: envF, now: tdoF.now, namespace: nsF };
    seedFixtureAnchors(freshNode.tdo.sql);
    expect(freshNode.doObj.readMeta().genesis_hash).toBe(LIVE_GENESIS_HASH);
    const syncRes = await workerSync(freshNode, node.doObj.getSyncBlocks());
    expect(syncRes.status, JSON.stringify(syncRes.body)).toBe(202);
    expect(syncRes.body!.action).toBe('extended');
    expect(syncRes.body!.appliedBlocks).toBe(2);
    expect(freshNode.doObj.readMeta().tip_hash).toBe(m2.hashHex);
    expect(syncRes.body!.bodyRoot).toBe(computeBodyRootHex([], mintBytes, []));
    expect(syncRes.body!.blockId).toBe(computeBlockIdHex(m2.hashHex, computeBodyRootHex([], mintBytes, [])));
    expect(count(freshNode.tdo.sql, 'public_utxos')).toBe(1);
    expect(freshNode.doObj.readMeta().value_pools_root).toBe(node.doObj.readMeta().value_pools_root);
  });

  it('migrates a pre-Wave-4 `blocks` table in place (ALTER TABLE, no re-genesis)', async () => {
    const tdo = await makeTestDo({ CHAIN_ID: 'lec-cloud-1', NETWORK_ID: '1' }, NOW);
    const meta0 = tdo.doObj.readMeta();
    // Drop the new columns to recreate the old on-disk shape, then construct a new ChainDO
    // on the same storage: init() must add them back without touching existing rows.
    tdo.storage.sql.db.exec('ALTER TABLE blocks DROP COLUMN body_root');
    tdo.storage.sql.db.exec('ALTER TABLE blocks DROP COLUMN block_id');
    const colsBefore = tdo.storage.sql.db.prepare('PRAGMA table_info(blocks)').all() as Array<{ name: string }>;
    expect(colsBefore.map((c) => c.name)).not.toContain('body_root');
    const { ChainDO } = await import('../src/chain-do');
    const reopened = new ChainDO(
      { storage: tdo.storage, blockConcurrencyWhile: async (fn) => fn() },
      { NOW: () => tdo.now.value, CHAIN_ID: 'lec-cloud-1', NETWORK_ID: '1' },
    );
    const colsAfter = tdo.storage.sql.db.prepare('PRAGMA table_info(blocks)').all() as Array<{ name: string }>;
    expect(colsAfter.map((c) => c.name)).toContain('body_root');
    expect(colsAfter.map((c) => c.name)).toContain('block_id');
    expect(reopened.readMeta().genesis_hash).toBe(meta0.genesis_hash);
    expect(reopened.readMeta().tip_height).toBe(0);
  });

  it('DO /internal/block requires the canonical body_root and rejects a mismatched one fail-closed', async () => {
    const node = await makeNode();
    seedFixtureAnchors(node.tdo.sql);
    const before = stateSnapshot(node);
    const meta = node.doObj.readMeta();
    const base = {
      height: 1,
      hash: '11'.repeat(32),
      prevHash: meta.tip_hash,
      timestamp: node.now.value + 1,
      target: '1000000',
      nonce: '0',
      bundles: [],
      public_txs: [],
      qc: null,
      transition: null,
    };
    const postInternal = async (candidate: Record<string, unknown>) => {
      const res = await node.doObj.fetch(
        new Request('https://do.internal/internal/block', {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ candidate, nowSec: node.now.value + 1 }),
        }),
      );
      return { status: res.status, body: (await res.json()) as { error?: { lec_code: string; message: string } } };
    };
    // Missing body_root ⇒ BODY_ROOT_REQUIRED.
    const missing = await postInternal(base);
    expect(missing.status).toBe(400);
    expect(missing.body.error!.lec_code).toBe('E-1103');
    expect(missing.body.error!.message).toMatch(/BODY_ROOT_REQUIRED/);
    // Wrong body_root for an empty body ⇒ BODY_ROOT_MISMATCH (checked by admitBlock).
    const wrong = await postInternal({
      ...base,
      body_root: 'ab'.repeat(32),
    });
    expect(wrong.status).toBe(400);
    expect(wrong.body.error!.lec_code).toBe('E-1103');
    expect(wrong.body.error!.message).toMatch(/BODY_ROOT_MISMATCH/);
    expect(stateSnapshot(node)).toEqual(before);
  });
});

// ═════════════════════════════ 3) identical headers, different bodies ═════════════════════════════

describe('body_root identity — identical header/minerPk/timestamp/nonce, different bodies', () => {
  it('empty vs shielded block: same pow hash, distinct body_root + block_id, syncBranch forkHeight=0 (never a common ancestor)', async () => {
    const A = await makeNode();
    seedFixtureAnchors(A.tdo.sql);
    const B = await makeNode();
    seedFixtureAnchors(B.tdo.sql);

    // A: the real shielded bundle must pass the edge gate first (DO membership check).
    const sub = await httpJson('POST', '/v1/submit', bundle2Bytes, { 'content-type': 'application/lecs1' }, A.env);
    expect(sub.status, JSON.stringify(sub.body)).toBe(202);

    // Both nodes at the same tip (genesis) and the same wall clock.
    A.now.value = NOW + 30;
    B.now.value = NOW + 30;
    const winA = A.doObj.getPowWindow();
    const winB = B.doObj.getPowWindow();
    expect(winA.tip.hash).toBe(winB.tip.hash);
    const ts = BigInt(Math.max(winA.tip.timestamp + 1, A.now.value));
    const expectedTarget = lwma1NextTarget(BigInt(winA.tip.tip_target), winA.window.map((r) => BigInt(r.timestamp)));
    // ONE identical header for both blocks (same minerPk, payout, timestamp, target, nonce).
    const header = headerForTip(winA.tip, {
      networkId: winA.chain.network_id,
      circuitVersion: winA.chain.circuit_version,
      target: expectedTarget,
      timestamp: ts,
      minerPk: bytes32('twin-miner'),
      payoutAddrHash: bytes32('twin-payout'),
    });
    const mined = await mineHeader(header, { genesisHash: winA.chain.genesis_hash, chainId: winA.chain.chain_id });
    const wireShielded = encodeBlockWire(mined.header, [], [], [bundle2Bytes]);
    const wireEmpty = encodeBlockWire(mined.header, []);

    const post = (n: Node, wire: Uint8Array) =>
      httpJson('POST', '/v1/block', wire, { 'content-type': 'application/lec-block' }, n.env);
    const rA = await post(A, wireShielded);
    expect(rA.status, JSON.stringify(rA.body)).toBe(202);
    const rB = await post(B, wireEmpty);
    expect(rB.status, JSON.stringify(rB.body)).toBe(202);

    // Identical PoW header hash (pow preimage is header-only, untouched wire/316-byte header).
    expect(rA.body!.hash).toBe(mined.hashHex);
    expect(rB.body!.hash).toBe(mined.hashHex);
    // …but distinct body commitments + body-committed block identifiers.
    expect(rA.body!.bodyRoot).toBe(computeBodyRootHex([], [], [bundle2Bytes]));
    expect(rB.body!.bodyRoot).toBe(EMPTY_BODY_ROOT_HEX);
    expect(rA.body!.blockId).toBe(computeBlockIdHex(mined.hashHex, rA.body!.bodyRoot));
    expect(rB.body!.blockId).toBe(computeBlockIdHex(mined.hashHex, EMPTY_BODY_ROOT_HEX));
    expect(rA.body!.blockId).not.toBe(rB.body!.blockId);
    expect(A.doObj.readMeta().tip_hash).toBe(B.doObj.readMeta().tip_hash); // both = pow hash

    const cmpA = await httpJson('GET', '/v1/compact?start=1&count=1', undefined, {}, A.env);
    const cmpB = await httpJson('GET', '/v1/compact?start=1&count=1', undefined, {}, B.env);
    expect(cmpA.body!.blocks[0]).toMatchObject({ hash: mined.hashHex, body_root: rA.body!.bodyRoot, block_id: rA.body!.blockId });
    expect(cmpB.body!.blocks[0]).toMatchObject({ hash: mined.hashHex, body_root: EMPTY_BODY_ROOT_HEX, block_id: rB.body!.blockId });
    expect(cmpA.body!.blocks[0].block_id).not.toBe(cmpB.body!.blocks[0].block_id);

    // B extends its branch with a second (empty) block whose prev_hash is the SAME pow hash.
    const b2 = await mineNext(B, { minerTag: 'b-twin' });
    expect(b2.status, JSON.stringify(b2.body)).toBe(202);
    expect(B.doObj.readMeta().tip_height).toBe(2);

    // A (height 1, shielded) syncs B's heavier 2-block branch. Before Wave 4 the shared header
    // hash made syncBranch believe height 1 was a common ancestor and the block-2 state roots
    // failed the dry run; with body_root the fork starts at 0 and the reorg applies cleanly.
    const sync = A.doObj.syncBranch(B.doObj.getSyncBlocks(), A.now.value + 500);
    expect(sync.ok).toBe(true);
    expect(sync.action).toBe('reorged');
    expect(sync.forkHeight).toBe(0);
    expect(sync.orphanedBlocks).toBe(1);
    expect(sync.appliedBlocks).toBe(2);
    expect(sync.height).toBe(2);
    expect(sync.hash).toBe(b2.hashHex);
    expect(sync.bodyRoot).toBe(EMPTY_BODY_ROOT_HEX);
    expect(sync.blockId).toBe(computeBlockIdHex(b2.hashHex, EMPTY_BODY_ROOT_HEX));
    const metaA = A.doObj.readMeta();
    expect(metaA.tip_hash).toBe(B.doObj.readMeta().tip_hash);
    expect(metaA.tip_height).toBe(2);
    expect(metaA.note_tree_size).toBe(0);
    expect(loadNctState(A.tdo.sql).treeSize).toBe(0);
    expect(count(A.tdo.sql, 'nct_undo')).toBe(0);
    expect(count(A.tdo.sql, 'shielded_nullifiers')).toBe(0);
    // The orphaned shielded bundle is requeued in the verified shielded mempool.
    expect(count(A.tdo.sql, 'shielded_pending', 'verified = 1')).toBe(1);
  });
});

// ═════════════════════════════ 4) syncBranch fail-closed LECS1 ═════════════════════════════

describe('syncBranch fail-closed LECS1 re-verification (Worker Groth16 gate → DO)', () => {
  /** Node E: empty, empty, then a real shielded LECBLK3 block at height 3. */
  async function buildShieldedChain(): Promise<{ E: Node; expectedRoot: string }> {
    const E = await makeNode();
    seedFixtureAnchors(E.tdo.sql);
    expect((await httpJson('POST', '/v1/submit', bundle2Bytes, { 'content-type': 'application/lecs1' }, E.env)).status).toBe(202);
    expect((await mineNext(E)).status).toBe(202);
    expect((await mineNext(E)).status).toBe(202);
    const wE = await freshWork(E);
    const e3 = await mineNext(E, { shielded: parseWorkBody(wE.body, E.now.value).pendingShielded! });
    expect(e3.status, JSON.stringify(e3.body)).toBe(202);
    expect(E.doObj.readMeta().tip_height).toBe(3);
    expect(E.doObj.readMeta().note_tree_size).toBe(2);
    return { E, expectedRoot: expectedNctRoot(parsed2.actions.map((a) => a.cmOutFr)) };
  }

  it('Worker POST /v1/sync verifies the real LECS1 proof and the receiver converges (branches export without any proof flag)', async () => {
    const { E, expectedRoot } = await buildShieldedChain();
    const F = await makeNode();
    seedFixtureAnchors(F.tdo.sql);
    F.now.value = E.now.value + 10;
    const branch = E.doObj.getSyncBlocks();
    expect(branch[2]!.shielded_bundles).toHaveLength(1);
    expect((branch[2]!.shielded_bundles as Array<{ proof_verified?: boolean }>)[0]!.proof_verified).toBeUndefined();
    const res = await workerSync(F, branch);
    expect(res.status, JSON.stringify(res.body)).toBe(202);
    expect(res.body!.action).toBe('extended');
    expect(res.body!.appliedBlocks).toBe(3);
    expect(res.body!.forkHeight).toBe(0);
    expect(F.namespace.countPathPrefix('/internal/sync')).toBe(1);
    const metaF = F.doObj.readMeta();
    expect(metaF.tip_height).toBe(3);
    expect(metaF.tip_hash).toBe(E.doObj.readMeta().tip_hash);
    expect(metaF.note_tree_size).toBe(2);
    expect(metaF.note_root).toBe(expectedRoot);
    expect(loadNctState(F.tdo.sql).treeSize).toBe(2);
    expect(count(F.tdo.sql, 'shielded_nullifiers', 'height = 3')).toBe(1);
    expect(count(F.tdo.sql, 'shielded_txs', 'height = 3')).toBe(1);
    expect(count(F.tdo.sql, 'nct_undo', 'height = 3')).toBe(1);
    expect(res.body!.bodyRoot).toBe(computeBodyRootHex([], [], [bundle2Bytes]));
    expect(res.body!.blockId).toBe(computeBlockIdHex(metaF.tip_hash, res.body!.bodyRoot));
  });

  it('adversarial: a branch with 1 flipped bit in the LECS1 proof is rejected by the Worker (400 PROOF_INVALID), zero DO calls, zero state mutation', async () => {
    const { E } = await buildShieldedChain();
    const F = await makeNode();
    seedFixtureAnchors(F.tdo.sql);
    F.now.value = E.now.value + 10;
    const before = stateSnapshot(F);

    const tampered = E.doObj.getSyncBlocks().map((b) => {
      if (!b.shielded_bundles) return b;
      return {
        ...b,
        shielded_bundles: b.shielded_bundles.map((s) => {
          const raw = fromHex(s.bytes_hex);
          const at = SHIELDED_HEADER_BYTES + 11;
          raw[at] = raw[at]! ^ 0x01; // 1 bit inside the 128-byte BN254 Groth16 proof
          return { bytes_hex: toHex(raw) };
        }),
      };
    });
    const res = await workerSync(F, tampered);
    expect(res.status, JSON.stringify(res.body)).toBe(400);
    expect(res.body!.ok).toBe(false);
    expect(res.body!.error.lec_code).toBe('E-1103');
    expect(res.body!.error.message).toMatch(/PROOF_INVALID/);
    // Fail-closed BEFORE the DO: zero /internal/sync calls, zero state mutation.
    expect(F.namespace.countPathPrefix('/internal/sync')).toBe(0);
    expect(stateSnapshot(F)).toEqual(before);
    expect(F.doObj.readMeta().tip_height).toBe(0);
  });

  it('adversarial: a malicious client-supplied proof_verified flag cannot bypass the Worker Groth16 check', async () => {
    const { E } = await buildShieldedChain();
    const F = await makeNode();
    seedFixtureAnchors(F.tdo.sql);
    F.now.value = E.now.value + 10;
    const before = stateSnapshot(F);
    const tampered = E.doObj.getSyncBlocks().map((b) => {
      if (!b.shielded_bundles) return b;
      return {
        ...b,
        shielded_bundles: b.shielded_bundles.map((s) => {
          const raw = fromHex(s.bytes_hex);
          const at = SHIELDED_HEADER_BYTES + 11;
          raw[at] = raw[at]! ^ 0x01;
          return { bytes_hex: toHex(raw), proof_verified: true }; // forged attestation
        }),
      };
    });
    const res = await workerSync(F, tampered);
    expect(res.status).toBe(400);
    expect(res.body!.error.message).toMatch(/PROOF_INVALID/);
    expect(F.namespace.countPathPrefix('/internal/sync')).toBe(0);
    expect(stateSnapshot(F)).toEqual(before);
  });

  it('DO /internal/sync rejects an unattested peer shielded bundle with 400 E-1103 SHIELDED_NOT_VERIFIED and zero state mutation', async () => {
    const { E } = await buildShieldedChain();
    const G = await makeNode();
    seedFixtureAnchors(G.tdo.sql);
    G.now.value = E.now.value + 10;
    const before = stateSnapshot(G);
    const branch = E.doObj.getSyncBlocks(); // exported by a node: no proof_verified attestation
    const res = await G.doObj.fetch(
      new Request('https://do.internal/internal/sync', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ branch, nowSec: G.now.value }),
      }),
    );
    expect(res.status).toBe(400);
    const body = (await res.json()) as { ok: boolean; error: { lec_code: string; message: string } };
    expect(body.ok).toBe(false);
    expect(body.error.lec_code).toBe('E-1103');
    expect(body.error.message).toMatch(/SHIELDED_NOT_VERIFIED/);
    expect(stateSnapshot(G)).toEqual(before);
    expect(G.doObj.readMeta().tip_height).toBe(0);
    // Direct in-process call is equally fail-closed.
    expect(() => G.doObj.syncBranch(branch, G.now.value)).toThrowError(LecError);
    let thrown: unknown = null;
    try {
      G.doObj.syncBranch(branch, G.now.value);
    } catch (e) {
      thrown = e;
    }
    expect((thrown as LecError).lecCode).toBe('E-1103');
    expect((thrown as Error).message).toMatch(/SHIELDED_NOT_VERIFIED/);
    expect(stateSnapshot(G)).toEqual(before);
  });

  it('body_root mismatch on a branch block is rejected fail-closed before any state mutation', async () => {
    const { E } = await buildShieldedChain();
    const F = await makeNode();
    seedFixtureAnchors(F.tdo.sql);
    F.now.value = E.now.value + 10;
    const before = stateSnapshot(F);
    const branch = E.doObj.getSyncBlocks().map((b, i) => (i === 2 ? { ...b, body_root: EMPTY_BODY_ROOT_HEX } : b));
    const res = await workerSync(F, branch);
    expect(res.status).toBe(400);
    expect(res.body!.error.lec_code).toBe('E-1103');
    expect(res.body!.error.message).toMatch(/BODY_ROOT_MISMATCH/);
    expect(stateSnapshot(F)).toEqual(before);
  });
});

// ═════════════════════════════ 4b) /v1/sync shielded CPU ceiling (Suçuk #718 P0) ═════════════════════════════

describe('POST /v1/sync shielded weight ceiling (Phase 8B Wave 7C-1, Suçuk #718 P0)', () => {
  it('rejects a multi-block branch whose total shielded weight exceeds 8 BEFORE the verifier is resolved (413 E-1112, zero DO calls)', async () => {
    // No GATE_WASM_MODULE: reaching `resolveShieldedVerifier()` would answer 503
    // E-1114 VERIFIER_UNAVAILABLE. A 413 E-1112 therefore proves the weight ceiling
    // fires BEFORE any verifier/Groth16 work.
    const F = await makeNode({ GATE_WASM_MODULE: undefined });
    seedFixtureAnchors(F.tdo.sql);
    const before = stateSnapshot(F);
    const bundleHex = toHex(bundle2Bytes);
    expect(parseShieldedBundle(bundle2Bytes).actionWeight).toBe(2);
    // 5 blocks × 1 K=2 bundle = total weight 10 > 8. Each block carries 1 bundle
    // (≤ SHIELDED_MAX_BUNDLES_PER_BLOCK) ⇒ only the total-weight cap catches it.
    const branch = Array.from({ length: 5 }, () => ({ shielded_bundles: [{ bytes_hex: bundleHex }] }));
    const res = await workerSync(F, branch);
    expect(res.status, JSON.stringify(res.body)).toBe(413);
    expect(res.body!.error.lec_code).toBe('E-1112');
    expect(res.body!.error.message).toMatch(/total shielded action weight 10 > MAX_ACTION_WEIGHT=8/);
    expect(F.namespace.countPathPrefix('/internal/sync')).toBe(0);
    expect(stateSnapshot(F)).toEqual(before);

    // Control: total weight exactly 8 (4 × K=2) clears the ceiling and reaches the
    // verifier step (503 E-1114 without a wasm module) — never 413.
    const atCap = await workerSync(F, branch.slice(0, 4));
    expect(atCap.status, JSON.stringify(atCap.body)).toBe(503);
    expect(atCap.body!.error.lec_code).toBe('E-1114');
    expect(F.namespace.countPathPrefix('/internal/sync')).toBe(0);
    expect(stateSnapshot(F)).toEqual(before);
  });

  it('rejects a single block with 2 × K=8 shielded bundles (weight 16, rawShielded.length === 2) before verification', async () => {
    expect(parseShieldedBundle(bundle8Bytes).actionWeight).toBe(8);
    const hex = toHex(bundle8Bytes);
    const branch = [{ shielded_bundles: [{ bytes_hex: hex }, { bytes_hex: hex }] }];
    expect(branch[0]!.shielded_bundles).toHaveLength(2); // count cap alone would admit this shape

    // No-wasm node: 413 (not 503 E-1114) proves the weight gate ran before the verifier.
    const F = await makeNode({ GATE_WASM_MODULE: undefined });
    seedFixtureAnchors(F.tdo.sql);
    const before = stateSnapshot(F);
    const res = await workerSync(F, branch);
    expect(res.status, JSON.stringify(res.body)).toBe(413);
    expect(res.body!.error.lec_code).toBe('E-1112');
    expect(res.body!.error.message).toMatch(/block 1 shielded action weight 16 > MAX_ACTION_WEIGHT=8/);
    expect(F.namespace.countPathPrefix('/internal/sync')).toBe(0);
    expect(stateSnapshot(F)).toEqual(before);

    // Real-verifier node: same 413 before any DO call or state mutation.
    const G = await makeNode();
    seedFixtureAnchors(G.tdo.sql);
    const beforeG = stateSnapshot(G);
    const res2 = await workerSync(G, branch);
    expect(res2.status, JSON.stringify(res2.body)).toBe(413);
    expect(res2.body!.error.lec_code).toBe('E-1112');
    expect(G.namespace.countPathPrefix('/internal/sync')).toBe(0);
    expect(stateSnapshot(G)).toEqual(beforeG);
  });

  it('rejects mixed-weight branches that cross the cap across blocks (2+2+8=12) and lets a single K=8 (weight 8) reach the verifier', async () => {
    const F = await makeNode({ GATE_WASM_MODULE: undefined });
    seedFixtureAnchors(F.tdo.sql);
    const hex2 = toHex(bundle2Bytes);
    const hex8 = toHex(bundle8Bytes);
    const mixed = [
      { shielded_bundles: [{ bytes_hex: hex2 }] },
      { shielded_bundles: [{ bytes_hex: hex2 }, { bytes_hex: hex8 }] },
    ];
    const res = await workerSync(F, mixed);
    expect(res.status, JSON.stringify(res.body)).toBe(413);
    expect(res.body!.error.lec_code).toBe('E-1112');
    // Block 2 internally crosses 8 (2 + 8 = 10) before the per-request total is even reached.
    expect(res.body!.error.message).toMatch(/block 2 shielded action weight 10 > MAX_ACTION_WEIGHT=8/);
    expect(F.namespace.countPathPrefix('/internal/sync')).toBe(0);

    // 4 blocks × K=2 (total exactly 8) + 1 K=8 block would be 16; a lone K=8 (8 ≤ 8)
    // clears the gate and reaches the verifier (503 E-1114 without wasm).
    const lone = await workerSync(F, [{ shielded_bundles: [{ bytes_hex: hex8 }] }]);
    expect(lone.status, JSON.stringify(lone.body)).toBe(503);
    expect(lone.body!.error.lec_code).toBe('E-1114');
    expect(F.namespace.countPathPrefix('/internal/sync')).toBe(0);
  });
});

// ═════════════════════════════ 5) LECBLK2 public-tx branch sync ═════════════════════════════

describe('LECBLK2 public-tx branch sync (virtual UTXO overlay dry-run + atomic apply)', () => {
  it('syncs a faucet-mint block + empty block from a peer: value_pools_root committed, UTXO applied', async () => {
    const P = await makeNode();
    seedFixtureAnchors(P.tdo.sql);
    const A = await genKey();
    const claim = await httpJson('POST', '/v1/faucet', JSON.stringify({ address: A.address }), { 'content-type': 'application/json' }, P.env);
    expect(claim.status, JSON.stringify(claim.body)).toBe(200);
    const w1 = await freshWork(P);
    const mintBytes = (w1.body!.pending.public_hex as string[]).map((h) => fromHex(h));
    expect(mintBytes).toHaveLength(1);
    const p1 = await mineNext(P, { publicTxs: mintBytes });
    expect(p1.status, JSON.stringify(p1.body)).toBe(202);
    const p2 = await mineNext(P);
    expect(p2.status, JSON.stringify(p2.body)).toBe(202);
    expect(P.doObj.readMeta().tip_height).toBe(2);

    const branch = P.doObj.getSyncBlocks();
    expect(branch[0]!.public_txs).toEqual([{ bytes_hex: toHex(mintBytes[0]!) }]);
    expect(branch[0]!.body_root).toBe(computeBodyRootHex([], mintBytes, []));
    expect(branch[1]!.body_root).toBe(EMPTY_BODY_ROOT_HEX);

    const Q = await makeNode();
    seedFixtureAnchors(Q.tdo.sql);
    Q.now.value = P.now.value + 10;
    const res = await workerSync(Q, branch);
    expect(res.status, JSON.stringify(res.body)).toBe(202);
    expect(res.body!.action).toBe('extended');
    expect(res.body!.appliedBlocks).toBe(2);
    const metaQ = Q.doObj.readMeta();
    expect(metaQ.tip_height).toBe(2);
    expect(metaQ.tip_hash).toBe(P.doObj.readMeta().tip_hash);
    expect(metaQ.value_pools_root).toBe(P.doObj.readMeta().value_pools_root);
    expect(metaQ.public_utxo_supply_lem).toBe(String(FAUCET_DRIP_LEM));
    expect(metaQ.faucet_minted_lem).toBe(String(FAUCET_DRIP_LEM));
    expect(count(Q.tdo.sql, 'public_txs', 'height = 1')).toBe(1);
    expect(count(Q.tdo.sql, 'public_utxos', 'spent_at IS NULL')).toBe(1);
    // Body commitment of the synced public block matches the sender's.
    const compactQ = await httpJson('GET', '/v1/compact?start=1&count=1', undefined, {}, Q.env);
    expect(compactQ.body!.blocks[0]).toMatchObject({
      hash: p1.hashHex,
      body_root: computeBodyRootHex([], mintBytes, []),
    });
  });

  it('adversarial: a branch with a tampered LECT1 signature is rejected by the DO sync handler (400 PROOF_INVALID, zero mutation)', async () => {
    const P = await makeNode();
    seedFixtureAnchors(P.tdo.sql);
    const A = await genKey();
    const claim = await httpJson('POST', '/v1/faucet', JSON.stringify({ address: A.address }), { 'content-type': 'application/json' }, P.env);
    expect(claim.status).toBe(200);
    const w1 = await freshWork(P);
    const mintBytes = (w1.body!.pending.public_hex as string[]).map((h) => fromHex(h));
    const p1 = await mineNext(P, { publicTxs: mintBytes });
    expect(p1.status).toBe(202);

    const Q = await makeNode();
    seedFixtureAnchors(Q.tdo.sql);
    Q.now.value = P.now.value + 10;
    const before = stateSnapshot(Q);
    const branch = P.doObj.getSyncBlocks().map((b, i) => {
      if (i !== 0 || !b.public_txs) return b;
      return {
        ...b,
        public_txs: b.public_txs.map((p) => {
          const raw = fromHex(p.bytes_hex);
          const at = raw.length - 12;
          raw[at] = raw[at]! ^ 0x01; // flip a bit inside the Ed25519 signature
          return { bytes_hex: toHex(raw) };
        }),
      };
    });
    const res = await workerSync(Q, branch);
    expect(res.status, JSON.stringify(res.body)).toBe(400);
    expect(res.body!.error.lec_code).toBe('E-1103');
    expect(res.body!.error.message).toMatch(/PROOF_INVALID/);
    expect(stateSnapshot(Q)).toEqual(before);
    expect(Q.doObj.readMeta().tip_height).toBe(0);
  });
});

// ═════════════════════════════ 6) nct_undo retention ═════════════════════════════

describe('nct_undo retention — never pruned before finality', () => {
  it('sticky finality rejects any fork below finalized_height and the undo row at the finalized height survives', async () => {
    const N = await makeNode();
    seedFixtureAnchors(N.tdo.sql);
    expect((await httpJson('POST', '/v1/submit', bundle2Bytes, { 'content-type': 'application/lecs1' }, N.env)).status).toBe(202);
    const wN = await freshWork(N);
    const n1 = await mineNext(N, { shielded: parseWorkBody(wN.body, N.now.value).pendingShielded! });
    expect(n1.status, JSON.stringify(n1.body)).toBe(202);
    expect((await mineNext(N)).status).toBe(202);
    expect((await mineNext(N)).status).toBe(202);
    expect(count(N.tdo.sql, 'nct_undo')).toBe(1);
    const undoRow = N.tdo.sql.db.prepare('SELECT height, prev_tree_size, prev_note_root FROM nct_undo').get() as {
      height: number;
      prev_tree_size: number;
      prev_note_root: string;
    };
    expect(Number(undoRow.height)).toBe(1);
    expect(Number(undoRow.prev_tree_size)).toBe(0);

    // Mark height 1 as finalized (the same sticky-finalized gate every QC path writes).
    const meta = N.doObj.readMeta();
    N.doObj.replaceMeta({ ...meta, finalized_height: 1, finalized_hash: n1.hashHex, finalized_epoch: 0 });
    const undoBefore = N.tdo.sql.db.prepare('SELECT * FROM nct_undo ORDER BY height ASC').all();
    const snapshotBefore = stateSnapshot(N);

    // Heavier 4-block branch forking at height 0 (distinct timestamps) ⇒ FINALIZED_REORG_REJECTED,
    // BEFORE any state mutation: the undo journal is untouched.
    const P = await makeNode({}, NOW + 500);
    for (let i = 0; i < 4; i++) {
      const r = await mineNext(P);
      expect(r.status, JSON.stringify(r.body)).toBe(202);
    }
    const syncRes = await N.doObj.fetch(
      new Request('https://do.internal/internal/sync', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ branch: P.doObj.getSyncBlocks(), nowSec: P.now.value + 500 }),
      }),
    );
    expect(syncRes.status).toBe(409);
    const syncBody = (await syncRes.json()) as { error: { message: string } };
    expect(syncBody.error.message).toMatch(/FINALIZED_REORG_REJECTED/);
    expect(stateSnapshot(N)).toEqual(snapshotBefore);
    expect(N.tdo.sql.db.prepare('SELECT * FROM nct_undo ORDER BY height ASC').all()).toEqual(undoBefore);
    expect(N.doObj.readMeta().tip_hash).toBe(snapshotBefore.tip_hash);
  });

  it('a reorg ABOVE finality deletes only nct_undo rows with height > forkHeight; the row at the finalized height is retained', async () => {
    // Node N2: block 1 empty, block 2 shielded (bundle2), block 3 empty, block 4 shielded (bundle8).
    const N2 = await makeNode();
    seedFixtureAnchors(N2.tdo.sql);
    expect((await mineNext(N2)).status).toBe(202);
    expect((await httpJson('POST', '/v1/submit', bundle2Bytes, { 'content-type': 'application/lecs1' }, N2.env)).status).toBe(202);
    const w2 = await freshWork(N2);
    const b2 = await mineNext(N2, { shielded: parseWorkBody(w2.body, N2.now.value).pendingShielded! });
    expect(b2.status, JSON.stringify(b2.body)).toBe(202);
    expect((await mineNext(N2)).status).toBe(202);
    expect((await httpJson('POST', '/v1/submit', bundle8Bytes, { 'content-type': 'application/lecs1' }, N2.env)).status).toBe(202);
    const w4 = await freshWork(N2);
    const b4 = await mineNext(N2, { shielded: parseWorkBody(w4.body, N2.now.value).pendingShielded! });
    expect(b4.status, JSON.stringify(b4.body)).toBe(202);
    expect(N2.doObj.readMeta().tip_height).toBe(4);
    expect(count(N2.tdo.sql, 'nct_undo')).toBe(2);
    const undoHeights = (): number[] =>
      (N2.tdo.sql.db.prepare('SELECT height FROM nct_undo ORDER BY height ASC').all() as Array<{ height: number }>).map((r) =>
        Number(r.height),
      );
    expect(undoHeights()).toEqual([2, 4]);
    // Finality at height 2 (the shielded block that must survive the reorg).
    const meta2 = N2.doObj.readMeta();
    N2.doObj.replaceMeta({ ...meta2, finalized_height: 2, finalized_hash: b2.hashHex, finalized_epoch: 0 });
    const rootAfterB2 = expectedNctRoot(parsed2.actions.map((a) => a.cmOutFr));

    // Peer C syncs N2's canonical prefix 1..2, then mines 3 empty blocks (heavier: 5 > 4).
    const C = await makeNode({}, N2.now.value + 100);
    seedFixtureAnchors(C.tdo.sql);
    const prefix = N2.doObj.getSyncBlocks().slice(0, 2);
    const syncPrefix = await workerSync(C, prefix);
    expect(syncPrefix.status, JSON.stringify(syncPrefix.body)).toBe(202);
    expect(C.doObj.readMeta().tip_height).toBe(2);
    expect(C.doObj.readMeta().tip_hash).toBe(b2.hashHex);
    for (let i = 0; i < 3; i++) {
      const r = await mineNext(C);
      expect(r.status, JSON.stringify(r.body)).toBe(202);
    }
    expect(C.doObj.readMeta().tip_height).toBe(5);

    // N2 syncs C's heavier branch: common ancestor = height 2 (same hash AND body_root),
    // blocks 3..5 re-admitted, orphaned block 4 (shielded bundle8) rolled back.
    N2.now.value = Math.max(N2.now.value, C.now.value + 10);
    const res = await workerSync(N2, C.doObj.getSyncBlocks());
    expect(res.status, JSON.stringify(res.body)).toBe(202);
    expect(res.body!.action).toBe('reorged');
    expect(res.body!.forkHeight).toBe(2);
    expect(res.body!.orphanedBlocks).toBe(2); // local blocks 3 and 4
    expect(res.body!.appliedBlocks).toBe(3); // C's blocks 3, 4, 5
    expect(res.body!.height).toBe(5);

    // Retention boundary: nct_undo row 2 (== forkHeight == finalized_height) is KEPT; row 4
    // (orphaned shielded block above finality) is gone.
    expect(undoHeights()).toEqual([2]);
    const metaAfter = N2.doObj.readMeta();
    expect(metaAfter.finalized_height).toBe(2);
    expect(metaAfter.tip_height).toBe(5);
    expect(metaAfter.tip_hash).toBe(C.doObj.readMeta().tip_hash);
    // Shielded state restored to the post-block-2 state: bundle2's 2 leaves, its anchor valid.
    expect(loadNctState(N2.tdo.sql).treeSize).toBe(2);
    expect(metaAfter.note_tree_size).toBe(2);
    expect(metaAfter.note_root).toBe(rootAfterB2);
    expect(count(N2.tdo.sql, 'shielded_nullifiers')).toBe(1);
    expect(count(N2.tdo.sql, 'shielded_txs')).toBe(1);
    // Orphaned bundle8 is back in the verified shielded mempool.
    expect(count(N2.tdo.sql, 'shielded_pending', 'verified = 1')).toBe(1);
  });
});

// ═════════════════════════════ 7) POST /v1/submit media-type gate (Suçuk #707) ═════════════════════════════

describe('POST /v1/submit — strict 415 Unsupported Media Type gate', () => {
  it('rejects application/json / text/plain / missing Content-Type with 415 before reading the body or calling the DO', async () => {
    const node = await makeNode();
    const callsBefore = node.namespace.countPathPrefix('/internal/submit');
    for (const headers of [
      { 'content-type': 'application/json' },
      { 'content-type': 'text/plain; charset=utf-8' },
      { 'content-type': 'application/x-www-form-urlencoded' },
      {},
    ] as Array<Record<string, string>>) {
      const res = await httpJson('POST', '/v1/submit', JSON.stringify({ not: 'a bundle' }), headers, node.env);
      expect(res.status, JSON.stringify(res.body)).toBe(415);
      expect(res.body!.ok).toBe(false);
      expect(res.body!.error.lec_code).toBe('E-1103');
      expect(res.body!.error.message).toMatch(/UNSUPPORTED_MEDIA_TYPE/);
    }
    // Zero DO writes for every rejected media type.
    expect(node.namespace.countPathPrefix('/internal/submit')).toBe(callsBefore);
    // The allowed binary media types pass the gate (reaching magic dispatch → parse error for junk bytes).
    for (const ct of ['application/lecs1', 'application/lect1', 'application/lecb1', 'application/lecb1; charset=binary', 'application/octet-stream']) {
      const res = await httpJson('POST', '/v1/submit', new Uint8Array([1, 2, 3, 4]), { 'content-type': ct }, node.env);
      expect(res.status, `${ct}: ${JSON.stringify(res.body)}`).not.toBe(415);
    }
  });
});
