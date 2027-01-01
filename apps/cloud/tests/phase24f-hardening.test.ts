/**
 * Phase 24F — hardening regressions:
 *  - F-02 (`@bob #903`): plain-HTTP non-local requests on the edge Worker and the
 *    cloud-miner Worker → 301 (GET/HEAD) or 403 HTTPS_REQUIRED (other methods);
 *    local hostnames (`localhost`, `127.0.0.1`, `[::1]`, `*.local`) bypass unchanged.
 *  - F-24E-06: `syncBranch` dry-run reads the MASP pending queue `readOnly` (no evict).
 *  - F-24E-05: `masp_txs.signer_pk_hex` persisted; reorg requeue uses the recorded
 *    signer and skips LECMA1 items whose original authority no longer matches.
 *  - F-24E-07: finalized checkpoint compares `body_root` as well as the header hash.
 *  - F-24E-08: `handleAlarm` arms the next 60 s tick before heavy work; a thrown tick
 *    never kills the alarm loop.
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
import { handleMinerFetch, type MinerEntryEnv } from '../src/miner-entry';
import { InMemoryEdgeCache, InProcessDoNamespace, makeTestDo, type TestDo } from './helpers/node-sql';
import { headerForTip, mineHeader, bytes32 } from './helpers/block-builder';
import { compileGateWasm } from './helpers/groth16-fixtures';
import { encodeBlockWire, lwma1NextTarget } from '../src/light-pow';
import { shieldedFixtureToBundle } from '../src/shielded-v1';
import {
  LECMA1_MEDIA_TYPE,
  ShieldedV3Verifier,
  parseLecma1,
  parseLecs3,
  type ParsedLecma1Create,
} from '../src/shielded-v3';
import { sha256, toBlob, toHex, utf8Encode } from '../src/crypto';
import type { ChainDO } from '../src/chain-do';
import { NeonAdapter } from '../src/storage-adapter';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const V3_GATE_PATH = path.resolve(HERE, '../wasm/lec_groth16_gate_v3.wasm');
const V3_LOCAL_FIX = path.resolve(HERE, 'fixtures/masp-v3');
const FIX_DIR = path.resolve(HERE, '../../../crates/lec-groth16-shielded/fixtures');
const NOW = 1_800_000_000;
const ORIGIN = 'https://lec.example.org';
const FAUCET_SEED_HEX = '11'.repeat(32);
const LEC_UNIT = 100_000_000n;
const HSTS = 'max-age=31536000; includeSubDomains';

const lecma1Create = new Uint8Array(fs.readFileSync(path.join(V3_LOCAL_FIX, 'lecma1_create.bin')));
const lecma1Mint = new Uint8Array(fs.readFileSync(path.join(V3_LOCAL_FIX, 'lecma1_mint.bin')));
const maspMeta = JSON.parse(fs.readFileSync(path.join(V3_LOCAL_FIX, 'meta.json'), 'utf8')) as {
  creator_pubkey_hex: string;
  asset_id_hex: string;
};
const MINT_TXID_HEX = (
  JSON.parse(fs.readFileSync(path.join(V3_LOCAL_FIX, 'mint_meta.json'), 'utf8')) as {
    mint: { txid_hex: string };
  }
).mint.txid_hex.toLowerCase();
const CREATOR_PK_HEX = maspMeta.creator_pubkey_hex.toLowerCase();
const LEMON_ASSET_ID_HEX = maspMeta.asset_id_hex.toLowerCase();

const inputs2 = new Uint8Array(fs.readFileSync(path.join(FIX_DIR, 'inputs2_shielded.bin')));
const proof2 = new Uint8Array(fs.readFileSync(path.join(FIX_DIR, 'proof2_shielded.bin')));
const bundle2Bytes = shieldedFixtureToBundle(proof2, inputs2);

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
  doObj: ChainDO;
  env: WorkerEnv;
  now: { value: number };
  namespace: InProcessDoNamespace;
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
  return { tdo, doObj: tdo.doObj, env, now: tdo.now, namespace };
}

async function httpJson(
  method: 'GET' | 'POST',
  p: string,
  body: Uint8Array | string | undefined,
  headers: Record<string, string>,
  env: WorkerEnv,
  origin = ORIGIN,
): Promise<{ status: number; body: Record<string, any> | null; text: string }> {
  const init: RequestInit = { method, headers: { ...headers } };
  if (body !== undefined) init.body = body as unknown as BodyInit;
  const res = await handleRequest(new Request(`${origin}${p}`, init), env);
  const text = await res.text();
  let parsed: Record<string, any> | null = null;
  try {
    parsed = text ? (JSON.parse(text) as Record<string, any>) : null;
  } catch {
    parsed = null;
  }
  return { status: res.status, body: parsed, text };
}

function minerEnv(over: Partial<MinerEntryEnv> = {}): MinerEntryEnv {
  return {
    EXPECTED_GENESIS_HASH: 'aa'.repeat(32),
    EXPECTED_PVK_SHA256: 'bb'.repeat(32),
    CHAIN_ID: 'lec-cloud-1',
    NETWORK_ID: '1',
    CIRCUIT_VERSION: '3',
    MINER_PAYOUT_ADDRESS: 'zu-miner',
    MINER_SECRET_SEED: '42'.repeat(32),
    PEERS_JSON: '[]',
    NOW: () => NOW,
    NOW_MS: () => NOW * 1000,
    ...over,
  };
}

function count(sql: TestDo['sql'], table: string, where = '1=1'): number {
  const r = sql.db.prepare(`SELECT COUNT(*) AS c FROM ${table} WHERE ${where}`).get() as
    | { c: number }
    | undefined;
  return Number(r?.c ?? 0);
}

function one<T>(sql: TestDo['sql'], query: string, ...args: unknown[]): T | undefined {
  return sql.exec<T>(query, ...(args as never[])).toArray()[0];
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

function seedShieldedFixtureAnchors(sql: TestDo['sql']): void {
  for (let i = 0; i < 2; i++) {
    const anchorHex = toHex(inputs2.slice((4 * i + 1) * 32, (4 * i + 1) * 32 + 32));
    sql.exec(
      `INSERT INTO valid_anchors (anchor, height, tree_size) VALUES (?1, 0, 0) ON CONFLICT(anchor) DO NOTHING`,
      anchorHex.toLowerCase(),
    );
  }
}

async function mineNext(node: Node, maspItems: Uint8Array[] = [], stepSec = 60) {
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

async function submitV3(node: Node, bytes: Uint8Array) {
  return httpJson('POST', '/v1/submit', bytes, { 'content-type': LECMA1_MEDIA_TYPE }, node.env);
}

async function createLemon(node: Node): Promise<void> {
  const parsed = parseLecma1(lecma1Create);
  const body = parsed.body as ParsedLecma1Create;
  for (const a of parseLecs3(body.feeBundle).actions) seedAnchor(node, toHex(a.anchor));
  seedMintedPool(node, [10n * LEC_UNIT]);
  const sub = await submitV3(node, lecma1Create);
  expect(sub.status, JSON.stringify(sub.body)).toBe(202);
  const mined = await mineNext(node, [lecma1Create]);
  expect(mined.status, JSON.stringify(mined.body)).toBe(202);
  expect(node.doObj.maspAssetRow(LEMON_ASSET_ID_HEX)).not.toBeNull();
  expect(node.doObj.readMeta().tip_height).toBe(1);
}

// ═════════════════════════ F-02: HTTPS enforcement ═════════════════════════

describe('Phase 24F — F-02 HTTPS enforcement on the edge Worker', () => {
  it('non-local http GET/HEAD → 301 to https (same path+query) + HSTS, no DO call', async () => {
    const node = await makeNode();
    const getRes = await handleRequest(
      new Request('http://lec-edge.lemonz-chain.workers.dev/v1/status?network=1'),
      node.env,
    );
    expect(getRes.status).toBe(301);
    expect(getRes.headers.get('location')).toBe('https://lec-edge.lemonz-chain.workers.dev/v1/status?network=1');
    expect(getRes.headers.get('strict-transport-security')).toBe(HSTS);
    expect(node.namespace.calls.length).toBe(0);

    const headRes = await handleRequest(
      new Request('http://lec-edge.lemonz-chain.workers.dev/v1/tip', { method: 'HEAD' }),
      node.env,
    );
    expect(headRes.status).toBe(301);
    expect(headRes.headers.get('location')).toBe('https://lec-edge.lemonz-chain.workers.dev/v1/tip');
    expect(headRes.headers.get('strict-transport-security')).toBe(HSTS);
    expect(node.namespace.calls.length).toBe(0);
  });

  it('non-local http POST/PUT/DELETE/PATCH → 403 HTTPS_REQUIRED JSON, body not processed', async () => {
    const node = await makeNode();
    for (const method of ['POST', 'PUT', 'DELETE', 'PATCH']) {
      const res = await handleRequest(
        new Request('http://lec-edge.lemonz-chain.workers.dev/v1/submit', {
          method,
          headers: { 'content-type': 'application/json' },
          // Garbage body: must never be read/validated (a read would be 400/415, not 403).
          body: '{not-json',
        }),
        node.env,
      );
      expect(res.status, method).toBe(403);
      expect(await res.json()).toEqual({
        ok: false,
        error: {
          lec_code: 'E-0403',
          name: 'HTTPS_REQUIRED',
          message: 'HTTPS is required for non-GET requests',
        },
      });
      expect(node.namespace.calls.length, method).toBe(0);
    }
  });

  it('local hostnames (localhost, 127.0.0.1, [::1], *.local) bypass the redirect', async () => {
    const node = await makeNode();
    for (const origin of [
      'http://localhost:8787',
      'http://127.0.0.1:8787',
      'http://[::1]:8787',
      'http://node.local:8787',
    ]) {
      const res = await handleRequest(new Request(`${origin}/v1/status`), node.env);
      expect(res.status, origin).toBe(200);
      expect(res.headers.get('strict-transport-security'), origin).toBeNull();
    }
  });

  it('HTTPS requests are untouched (still 200 + HSTS)', async () => {
    const node = await makeNode();
    const res = await handleRequest(new Request('https://lec-edge.lemonz-chain.workers.dev/v1/status'), node.env);
    expect(res.status).toBe(200);
    expect(res.headers.get('strict-transport-security')).toBe(HSTS);
  });
});

describe('Phase 24F — F-02 HTTPS enforcement on the cloud-miner Worker', () => {
  it('non-local http GET → 301 with https Location + HSTS; local host bypasses', async () => {
    const env = minerEnv();
    const res = await handleMinerFetch(
      new Request('http://lec-cloud-miner.lemonz-chain.workers.dev/status?x=1'),
      env,
    );
    expect(res.status).toBe(301);
    expect(res.headers.get('location')).toBe('https://lec-cloud-miner.lemonz-chain.workers.dev/status?x=1');
    expect(res.headers.get('strict-transport-security')).toBe(HSTS);

    const local = await handleMinerFetch(new Request('http://127.0.0.1:8787/status'), env);
    expect(local.status).toBe(200);
    expect(local.headers.get('strict-transport-security')).toBeNull();
  });

  it('non-local http POST → 403 HTTPS_REQUIRED JSON', async () => {
    const env = minerEnv();
    const res = await handleMinerFetch(
      new Request('http://lec-cloud-miner.lemonz-chain.workers.dev/status', { method: 'POST', body: 'x' }),
      env,
    );
    expect(res.status).toBe(403);
    expect(await res.json()).toEqual({
      ok: false,
      error: {
        lec_code: 'E-0403',
        name: 'HTTPS_REQUIRED',
        message: 'HTTPS is required for non-GET requests',
      },
    });
  });
});

// ═════════════════════════ F-24E-08: alarm loop survives throws ═════════════════════════

describe('Phase 24F — F-24E-08 alarm re-arms before heavy work and never dies on a throw', () => {
  it('the next 60 s alarm is already armed while the archive adapter call is in flight', async () => {
    let alarmAtDuringCall: number | null | undefined;
    let calls = 0;
    const data = utf8Encode('phase24f-alarm-early-arm');
    const sha = toHex(sha256(data));
    const fetchImpl = (async () => {
      calls += 1;
      return new Response(
        JSON.stringify(
          calls === 1
            ? { rows: [{ epoch: '0' }], rowCount: 1 }
            : calls === 2
              ? { rows: [{ bundle_sha256: `\\x${sha}`, byte_len: String(data.length), height_from: '0', height_to: '59' }] }
              : { rows: [{ last_epoch: '0', last_height: '59' }], rowCount: 1 },
        ),
        { status: 200, headers: { 'content-type': 'application/json' } },
      );
    }) as unknown as typeof fetch;
    const adapter = new NeonAdapter({ connectionString: 'postgresql://u:p@ep.neon.tech/lec?sslmode=require', fetchImpl });
    const tdo = await makeTestDo({ STORAGE_ADAPTER: adapter }, NOW);
    const origFetch = adapter.putEpochBundle.bind(adapter);
    adapter.putEpochBundle = async (input) => {
      alarmAtDuringCall = tdo.storage.alarmAt;
      return origFetch(input);
    };
    tdo.doObj.putNoteBundle(0, data);
    const r = await tdo.doObj.handleAlarm(NOW);
    expect(r).toMatchObject({ ran: true, archived: 1, reason: 'OK' });
    expect(alarmAtDuringCall).toBe((NOW + 60) * 1000);
    expect(tdo.storage.alarmAt).toBe((NOW + 60) * 1000);
  });

  it('alarm() swallows a thrown tick and keeps the loop armed', async () => {
    const tdo = await makeTestDo({}, NOW);
    // Simulate a heavy-work throw after the early re-arm already happened.
    (tdo.doObj as unknown as { runPeerSync: () => Promise<void> }).runPeerSync = async () => {
      throw new Error('simulated heavy tick failure');
    };
    await expect(tdo.doObj.alarm()).resolves.toBeUndefined();
    expect(tdo.storage.alarmAt).toBe((NOW + 60) * 1000);

    // And a throw BEFORE the early re-arm still re-arms via the safety net.
    const tdo2 = await makeTestDo({}, NOW);
    const leases = (tdo2.doObj as unknown as { leases: { recordAlarmWrite: () => { ok: boolean } } }).leases;
    leases.recordAlarmWrite = () => {
      throw new Error('ledger unavailable');
    };
    await expect(tdo2.doObj.alarm()).resolves.toBeUndefined();
    expect(tdo2.storage.alarmAt).toBe((NOW + 60) * 1000);
  });
});

/** Clone the LEMON asset + pool rows from a template chain as a pre-existing (height 0) asset. */
function cloneAssetAtGenesis(node: Node, template: Node): void {
  const asset = template.tdo.sql.exec<Record<string, unknown>>(`SELECT * FROM masp_assets`).toArray()[0]!;
  const aCols = Object.keys(asset);
  const aVals = aCols.map((c) => (c === 'created_height' ? 0 : asset[c]));
  node.tdo.sql.exec(
    `INSERT INTO masp_assets (${aCols.join(', ')}) VALUES (${aCols.map((_, i) => `?${i + 1}`).join(', ')})`,
    ...(aVals as never[]),
  );
  const pool = template.tdo.sql.exec<Record<string, unknown>>(`SELECT * FROM masp_value_pools`).toArray()[0]!;
  const pCols = Object.keys(pool);
  const pVals = pCols.map((c) => (c === 'updated_height' ? 0 : pool[c]));
  node.tdo.sql.exec(
    `INSERT INTO masp_value_pools (${pCols.join(', ')}) VALUES (${pCols.map((_, i) => `?${i + 1}`).join(', ')})`,
    ...(pVals as never[]),
  );
}

async function templateWithAsset(): Promise<Node> {
  const T = await makeNode();
  await createLemon(T);
  return T;
}

// ═════════════════════════ F-24E-06: dry-run readOnly ═════════════════════════

describe('Phase 24F — F-24E-06 syncBranch dry-run is side-effect free on masp_pending', () => {
  it('a dry-run rejection does NOT purge an expired masp_pending row (or its reservations)', async () => {
    const T = await templateWithAsset();
    resetAllIsolateState();
    const A = await makeNode();
    cloneAssetAtGenesis(A, T);
    expect((await submitV3(A, lecma1Mint)).status).toBe(202);
    // Make the valid pending MINT stale (received_at older than the 72 h TTL): a
    // non-readOnly scan would purge it (and its masp_pending_cm reservations) even
    // though the branch is only being dry-run.
    A.tdo.sql.exec(
      `UPDATE masp_pending SET received_at = ?1 WHERE txid_hex = ?2`,
      NOW - 300_000,
      MINT_TXID_HEX,
    );
    expect(count(A.tdo.sql, 'masp_pending', `txid_hex = '${MINT_TXID_HEX}'`)).toBe(1);
    expect(count(A.tdo.sql, 'masp_pending_cm')).toBe(2);

    // Node B: 4 empty blocks forked at height 0. With a verified pending MINT and a
    // 4-block empty streak the dry-run fails the empty-block guard (E-1110) mid-scan,
    // before any unwind/admit — nothing may have been mutated.
    resetAllIsolateState();
    const B = await makeNode();
    B.now.value = NOW + 5;
    for (let i = 0; i < 4; i++) expect((await mineNext(B)).status).toBe(202);
    expect(() => A.doObj.syncBranch(B.doObj.getSyncBlocks(), A.now.value + 500)).toThrowError(
      /EMPTY_BLOCK_GUARD/,
    );
    expect(count(A.tdo.sql, 'masp_pending', `txid_hex = '${MINT_TXID_HEX}'`)).toBe(1);
    expect(count(A.tdo.sql, 'masp_pending_cm')).toBe(2);
    expect(A.doObj.readMeta().tip_height).toBe(0);
  });
});

// ═════════════════════════ F-24E-05: masp_txs signer + requeue ═════════════════════════

describe('Phase 24F — F-24E-05 masp_txs.signer_pk_hex + authority-checked reorg requeue', () => {
  it('stores the verified signer on masp_txs and requeues an orphaned MINT with that signer', async () => {
    const T = await templateWithAsset();
    const createSigner = T.tdo.sql
      .exec<{ signer_pk_hex: string | null }>(`SELECT signer_pk_hex FROM masp_txs WHERE kind = 'create'`)
      .toArray()[0];
    expect(createSigner?.signer_pk_hex?.toLowerCase()).toBe(CREATOR_PK_HEX);

    // Node A: pre-existing asset at height 0, block 1 carries the real MINT (gives the
    // orphaned row a recorded signer).
    resetAllIsolateState();
    const A = await makeNode();
    cloneAssetAtGenesis(A, T);
    expect((await submitV3(A, lecma1Mint)).status).toBe(202);
    const b1 = await mineNext(A, [lecma1Mint]);
    expect(b1.status, JSON.stringify(b1.body)).toBe(202);
    expect(A.doObj.readMeta().tip_height).toBe(1);
    const mintRow = one<{ signer_pk_hex: string | null }>(
      A.tdo.sql,
      `SELECT signer_pk_hex FROM masp_txs WHERE txid_hex = ?1`,
      MINT_TXID_HEX,
    );
    expect(mintRow?.signer_pk_hex?.toLowerCase()).toBe(CREATOR_PK_HEX);

    // Node B: 2 heavier empty blocks forking at height 0 (2 < EMPTY_BLOCK_STARVATION_LIMIT).
    resetAllIsolateState();
    const B = await makeNode();
    for (let i = 0; i < 2; i++) expect((await mineNext(B)).status).toBe(202);
    expect(B.doObj.readMeta().tip_height).toBe(2);

    const sync = A.doObj.syncBranch(B.doObj.getSyncBlocks(), A.now.value + 500);
    expect(sync.ok).toBe(true);
    expect(sync.action).toBe('reorged');
    expect(sync.forkHeight).toBe(0);

    // The orphaned MINT is requeued with the signer recorded on masp_txs (not NULL and
    // not a guessed post-rollback authority), and the work list can offer it again.
    const pending = one<{ signer_pk_hex: string | null; kind: string }>(
      A.tdo.sql,
      `SELECT signer_pk_hex, kind FROM masp_pending WHERE txid_hex = ?1`,
      MINT_TXID_HEX,
    );
    expect(pending?.kind).toBe('lecma1');
    expect(pending?.signer_pk_hex?.toLowerCase()).toBe(CREATOR_PK_HEX);
    expect(A.doObj.getPendingMaspHex()).toContain(toHex(lecma1Mint));
  });

  it('does NOT requeue an orphaned MINT whose recorded signer no longer matches the live authority', async () => {
    const T = await templateWithAsset();
    resetAllIsolateState();
    const A = await makeNode();
    cloneAssetAtGenesis(A, T);
    expect((await submitV3(A, lecma1Mint)).status).toBe(202);
    expect((await mineNext(A, [lecma1Mint])).status).toBe(202);

    // Simulate the surviving chain having a different mint authority at the fork point.
    A.tdo.sql.exec(
      `UPDATE masp_assets SET mint_authority_pk = ?1 WHERE asset_id_hex = ?2`,
      'cd'.repeat(32),
      LEMON_ASSET_ID_HEX,
    );

    resetAllIsolateState();
    const B = await makeNode();
    for (let i = 0; i < 2; i++) expect((await mineNext(B)).status).toBe(202);

    const sync = A.doObj.syncBranch(B.doObj.getSyncBlocks(), A.now.value + 500);
    expect(sync.ok).toBe(true);
    expect(sync.action).toBe('reorged');
    expect(sync.forkHeight).toBe(0);
    expect(count(A.tdo.sql, 'masp_pending', `txid_hex = '${MINT_TXID_HEX}'`)).toBe(0);
    expect(count(A.tdo.sql, 'masp_pending_cm')).toBe(0);
    expect(A.doObj.getPendingMaspHex()).toEqual([]);
  });
});

// ═════════════════════════ F-24E-07: finalized body_root compare ═════════════════════════

describe('Phase 24F — F-24E-07 finalized sticky compares body_root, not only the header hash', () => {
  it('rejects a fork whose finalized-height block has the same header but a different body_root', async () => {
    const A = await makeNode();
    seedShieldedFixtureAnchors(A.tdo.sql);
    const B = await makeNode();
    seedShieldedFixtureAnchors(B.tdo.sql);

    // A: the real shielded bundle must pass the edge Groth16 gate first.
    const sub = await httpJson(
      'POST',
      '/v1/submit',
      bundle2Bytes,
      { 'content-type': 'application/lecs1' },
      A.env,
    );
    expect(sub.status, JSON.stringify(sub.body)).toBe(202);

    // Both nodes at the same tip (genesis) and the same wall clock.
    A.now.value = NOW + 30;
    B.now.value = NOW + 30;
    const winA = A.doObj.getPowWindow();
    const winB = B.doObj.getPowWindow();
    const ts = BigInt(Math.max(winA.tip.timestamp + 1, A.now.value));
    const expectedTarget = lwma1NextTarget(BigInt(winA.tip.tip_target), winA.window.map((r: any) => BigInt(r.timestamp)));
    // ONE identical header for both height-1 blocks (same minerPk/payout/timestamp/target/nonce).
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
    // Same PoW header hash, different body_root.
    expect(rA.body!.hash).toBe(mined.hashHex);
    expect(rB.body!.hash).toBe(mined.hashHex);
    expect(rA.body!.bodyRoot).not.toBe(rB.body!.bodyRoot);

    // B extends to a heavier branch (3 blocks).
    for (let i = 0; i < 2; i++) expect((await mineNext(B)).status).toBe(202);
    expect(B.doObj.readMeta().tip_height).toBe(3);

    // A's finalized checkpoint at height 1 points at the header hash (body: shielded).
    const metaA = A.doObj.readMeta();
    A.doObj.replaceMeta({ ...metaA, finalized_height: 1, finalized_hash: mined.hashHex, finalized_epoch: 0 });

    // Before F-24E-07 the identical header hash let this branch pass the finalized sticky
    // check even though its body_root at height 1 differs (empty vs shielded).
    expect(() => A.doObj.syncBranch(B.doObj.getSyncBlocks(), A.now.value + 500)).toThrowError(
      /FINALIZED_REORG_REJECTED.*body_root/,
    );
    // Nothing changed: tip stays at A's shielded block 1.
    expect(A.doObj.readMeta().tip_height).toBe(1);
    expect(A.doObj.readMeta().tip_hash).toBe(mined.hashHex);
  });
});
