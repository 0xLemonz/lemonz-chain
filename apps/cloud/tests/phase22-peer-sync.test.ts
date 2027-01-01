/**
 * Phase 22A — node-to-node automatic peer sync (`lec-node` ↔ `lec-edge`).
 *
 * Real stack only: real Light-PoW (BLAKE3 + LWMA-1), real ChainDO on `node:sqlite`,
 * real worker routes, real `syncBranch` / `admitBlock`, real Ed25519 signatures, real
 * BN254 Groth16 gates (`lec-groth16-gate.wasm` / `..._v3.wasm`). Nothing is mocked
 * except the outbound network boundary (`env.FETCH` routes to the peer node's real
 * `handleRequest` or serves a registry document).
 *
 * Covered:
 *  1. URL / SSRF guard: https-only, no credentials/path, DNS host, `*.workers.dev` only,
 *     rejects http://, localhost, 169.254.169.254, 10.0.0.1, 127.0.0.1, custom domains.
 *  2. Fresh node (height 0) syncs an 8-block chain from a peer in bounded ticks
 *     (≤ 5 blocks/tick), becomes `synced`, and its own validator keys finalize the new tip.
 *  3. Forked bootstrap node (height 2, finalized 2, different blocks) adopts the heavier
 *     chain that is finalized higher on the peer side (longest/heaviest-finalized rule);
 *     the same fork is rejected fail-closed when the peer is not finalized higher.
 *  4. Forged block header rejected (`POW_INVALID`), different genesis rejected, invalid
 *     Groth16 shielded proof rejected, and a shielded block whose gate wasm is missing
 *     fails closed (`VERIFIER_UNAVAILABLE`) — zero blind trust in the peer.
 *  5. MASP v3 (`LECBLK5`) peer blocks: missing gate fails closed; a block whose anchors
 *     are not valid on the receiving chain is rejected without applying it.
 *  6. Registry discovery (`PEERS_REGISTRY_URL`, self-signed PeerCard) + invalid-signature
 *     card rejection + self-origin exclusion.
 *  7. `GET /v1/status` and `GET /v1/sync/status` expose real `peers` / `peer_count` /
 *     `sync_state` / `last_sync_at` / `last_sync_peer` / `last_sync_height` / `last_sync_error`.
 */
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { beforeAll, beforeEach, describe, expect, it } from 'vitest';

import { handleRequest, resetAllIsolateState, type WorkerEnv } from '../src/worker';
import { ChainDO } from '../src/chain-do';
import { makeTestDo, InProcessDoNamespace, InMemoryEdgeCache, type TestDo } from './helpers/node-sql';
import { headerForTip, mineHeader, bytes32 } from './helpers/block-builder';
import { compileGateWasm, fixturePinnedKeys } from './helpers/groth16-fixtures';
import { jsonRes, signCard } from './helpers/peer-cards';
import { encodeBlockWire, lwma1NextTarget } from '../src/light-pow';
import {
  PEER_SYNC_DEFAULT_BLOCKS_PER_TICK,
  PEER_SYNC_MAX_BLOCKS_PER_TICK,
  assertAllowedSyncPeerOrigin,
  chooseBestSyncPeer,
  parsePeerSyncStatus,
  parsePeerSyncUrls,
  type FetchImpl,
} from '../src/peer-sync';
import { resetGateModulesForTest } from '../src/gate-modules';
import { ShieldedV3Verifier, parseLecma1, parseLecs3 } from '../src/shielded-v3';
import { parseShieldedBundle, shieldedFixtureToBundle } from '../src/shielded-v1';
import { sha256, toBlob, toHex, utf8Encode } from '../src/crypto';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const FIX_DIR = path.resolve(HERE, '../../../crates/lec-groth16-shielded/fixtures');
const V3_LOCAL_FIX = path.resolve(HERE, 'fixtures/masp-v3');
const V3_GATE_PATH = path.resolve(HERE, '../wasm/lec_groth16_gate_v3.wasm');

const BASE_NOW = 1_800_000_000;
const A_ORIGIN = 'https://lec-node-alpha.lemonz-test.workers.dev';
const B_ORIGIN = 'https://lec-edge.lemonz-test.workers.dev';
const REGISTRY_ORIGIN = 'https://registry.lemonz-test.workers.dev';
const REGISTRY_URL = `${REGISTRY_ORIGIN}/v1/peers`;
const FAUCET_SEED_HEX = '11'.repeat(32);
const MASTER_SEED_HEX = '22'.repeat(32);
const MINER_PK = bytes32('phase22-miner');
const PAYOUT_HASH = bytes32('phase22-payout');
const LEC_UNIT = 100_000_000n;

const lecma1Create = new Uint8Array(fs.readFileSync(path.join(V3_LOCAL_FIX, 'lecma1_create.bin')));

let wasmModuleV1: WebAssembly.Module;
let wasmModuleV3: WebAssembly.Module;

// ───────────────────────────── harness ─────────────────────────────

interface Node {
  label: string;
  origin: string;
  tdo: TestDo;
  doObj: TestDo['doObj'];
  env: WorkerEnv;
  now: { value: number };
  setFetch(impl: FetchImpl): void;
}

interface MakeNodeOpts {
  doEnv?: Record<string, unknown>;
  env?: Partial<WorkerEnv>;
}

async function makeNode(label: string, origin: string, opts: MakeNodeOpts = {}): Promise<Node> {
  resetAllIsolateState();
  let fetchImpl: FetchImpl = async () => jsonRes({ ok: false, error: 'no route' }, { status: 404 });
  const tdo = await makeTestDo(
    {
      CHAIN_ID: 'lec-cloud-1',
      NETWORK_ID: '1',
      CIRCUIT_VERSION: '3',
      TESTNET_FAUCET_ENABLED: '1',
      FAUCET_SIGNING_KEY: FAUCET_SEED_HEX,
      BOOTSTRAP_VALIDATOR_MASTER_SEED: MASTER_SEED_HEX,
      NODE_PUBLIC_URL: origin,
      FETCH: (input: string, init?: RequestInit) => fetchImpl(input, init),
      ...(opts.doEnv ?? {}),
    },
    BASE_NOW,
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
    NODE_ID: label.padEnd(8, '0').slice(0, 8),
    LEC_STORAGE: 'do',
    EDGE_CACHE: new InMemoryEdgeCache(),
    LOGGER: { log: () => undefined },
    NOW: () => tdo.now.value,
    TESTNET_FAUCET_ENABLED: '1',
    FAUCET_SIGNING_KEY: FAUCET_SEED_HEX,
    BOOTSTRAP_VALIDATOR_MASTER_SEED: MASTER_SEED_HEX,
    ...(opts.env ?? {}),
  };
  return {
    label,
    origin,
    tdo,
    doObj: tdo.doObj,
    env,
    now: tdo.now,
    setFetch: (impl) => {
      fetchImpl = impl;
    },
  };
}

async function httpJson(
  node: Node,
  method: 'GET' | 'POST',
  p: string,
  body?: Uint8Array | string,
  headers: Record<string, string> = {},
): Promise<{ status: number; body: Record<string, any> | null }> {
  const init: RequestInit = { method, headers: { ...headers } };
  if (body !== undefined) init.body = body as unknown as BodyInit;
  const res = await handleRequest(new Request(`${node.origin}${p}`, init), node.env);
  const text = await res.text();
  let parsed: Record<string, any> | null = null;
  try {
    parsed = text ? (JSON.parse(text) as Record<string, any>) : null;
  } catch {
    parsed = null;
  }
  return { status: res.status, body: parsed };
}

/** Mine the next canonical block on `node` and submit it through the real `/v1/block`. */
async function mineNext(node: Node, opts: { maspItems?: Uint8Array[] } = {}): Promise<{ status: number; body: Record<string, any> | null }> {
  const win = node.doObj.getPowWindow();
  const tip = win.tip;
  node.now.value = Math.max(node.now.value + 60, win.tip.timestamp + 1);
  const expectedTarget = lwma1NextTarget(BigInt(win.tip.tip_target), win.window.map((r) => BigInt(r.timestamp)));
  const header = headerForTip(tip, {
    networkId: win.chain.network_id,
    circuitVersion: win.chain.circuit_version,
    target: expectedTarget,
    timestamp: BigInt(Math.max(tip.timestamp + 1, node.now.value)),
    minerPk: bytes32(`phase22-miner-${node.label}`),
    payoutAddrHash: bytes32(`phase22-payout-${node.label}`),
  });
  const mined = await mineHeader(header, { genesisHash: win.chain.genesis_hash, chainId: win.chain.chain_id });
  const wire = encodeBlockWire(mined.header, [], [], [], [], opts.maspItems ?? []);
  return httpJson(node, 'POST', '/v1/block', wire, { 'content-type': 'application/lec-block' });
}

async function mineN(node: Node, n: number): Promise<void> {
  for (let i = 0; i < n; i++) {
    const r = await mineNext(node);
    expect(r.status, JSON.stringify(r.body)).toBe(202);
  }
}

/** Route a node's outbound FETCH to real peers (and an optional registry / interceptor). */
function routePeer(
  target: Node,
  opts: {
    nodes: Record<string, Node>;
    registry?: () => Promise<unknown> | unknown;
    intercept?: (url: string, res: Response) => Promise<Response>;
  },
): { calls: string[] } {
  const calls: string[] = [];
  target.setFetch(async (input, init) => {
    calls.push(input);
    const u = new URL(input);
    if (opts.registry && u.origin === REGISTRY_ORIGIN) {
      return jsonRes(await opts.registry());
    }
    const node = opts.nodes[u.origin];
    if (!node) return jsonRes({ ok: false, error: 'not found' }, { status: 404 });
    const res = await handleRequest(
      new Request(input, { method: init?.method ?? 'GET', headers: (init?.headers as Record<string, string>) ?? {} }),
      node.env,
    );
    if (opts.intercept) return opts.intercept(input, res);
    return res;
  });
  return { calls };
}

/** One alarm tick at `node.now + stepSeconds`. */
async function alarmTick(node: Node, stepSeconds = 0): Promise<void> {
  node.now.value += stepSeconds;
  for (const n of nodes) {
    n.now.value = Math.max(n.now.value, node.now.value);
  }
  await node.doObj.handleAlarm(node.now.value);
}

// Keep the clock shared across nodes created in a test (block timestamps must be ≤ now).
const nodes: Node[] = [];
async function mk(label: string, origin: string, opts: MakeNodeOpts = {}): Promise<Node> {
  const n = await makeNode(label, origin, opts);
  n.now.value = Math.max(...nodes.map((x) => x.now.value), BASE_NOW);
  nodes.push(n);
  return n;
}

beforeEach(() => {
  nodes.length = 0;
  resetAllIsolateState();
  resetGateModulesForTest();
});

// ───────────────────────────── 1) URL / SSRF guards ─────────────────────────────

describe('Phase 22A — peer URL / SSRF / workers.dev guard (fail-closed)', () => {
  it('accepts only bare https://*.workers.dev origins and normalizes them', () => {
    expect(assertAllowedSyncPeerOrigin('https://lec-edge.lemonz-chain.workers.dev').origin).toBe(
      'https://lec-edge.lemonz-chain.workers.dev',
    );
    expect(assertAllowedSyncPeerOrigin('https://Peer-B.lemonz-test.workers.dev/').origin).toBe(
      'https://peer-b.lemonz-test.workers.dev',
    );
    for (const bad of [
      'http://lec-edge.lemonz-chain.workers.dev',
      'https://localhost',
      'https://127.0.0.1',
      'https://10.0.0.1',
      'https://169.254.169.254',
      'https://[::1]',
      'https://evil.example.com',
      'https://workers.dev',
      'https://user:pass@peer.workers.dev',
      'https://peer.workers.dev/path',
      'https://peer.workers.dev?x=1',
      'https://peer.workers.dev:8443',
    ]) {
      expect(() => assertAllowedSyncPeerOrigin(bad), bad).toThrow();
    }
  });

  it('parsePeerSyncUrls merges BOOTSTRAP_PEERS + PEER_SYNC_URLS, dedupes and records rejections', () => {
    const r = parsePeerSyncUrls(
      'https://lec-edge.lemonz-chain.workers.dev, https://peer-b.lemonz-test.workers.dev/ , not-a-url',
      'http://lec-edge.lemonz-chain.workers.dev, https://localhost, https://169.254.169.254, https://10.0.0.1, https://127.0.0.1, https://evil.example.com',
    );
    expect(r.urls).toEqual([
      'https://lec-edge.lemonz-chain.workers.dev',
      'https://peer-b.lemonz-test.workers.dev',
    ]);
    expect(r.rejected.length).toBe(7);
  });

  it('parsePeerSyncStatus rejects a different genesis/chain/network/pvk', () => {
    const local = { chain_id: 'lec-cloud-1', network_id: 1, genesis_hash: 'aa'.repeat(32), pvk_sha256: 'bb'.repeat(32) };
    const good = { ok: true, chain_id: 'lec-cloud-1', network_id: 1, genesis_hash: 'aa'.repeat(32), pvk_sha256: 'bb'.repeat(32), height: 4, finalized_height: 4 };
    expect(parsePeerSyncStatus(good, local)).toEqual({ ok: true, info: { height: 4, finalized_height: 4 } });
    expect(parsePeerSyncStatus({ ...good, genesis_hash: 'cc'.repeat(32) }, local).ok).toBe(false);
    expect(parsePeerSyncStatus({ ...good, chain_id: 'other' }, local).ok).toBe(false);
    expect(parsePeerSyncStatus({ ...good, network_id: 2 }, local).ok).toBe(false);
    expect(parsePeerSyncStatus({ ...good, pvk_sha256: 'dd'.repeat(32) }, local).ok).toBe(false);
    expect(parsePeerSyncStatus({ ...good, ok: false }, local).ok).toBe(false);
    expect(parsePeerSyncStatus({ ...good, height: -1 }, local).ok).toBe(false);
  });

  it('chooseBestSyncPeer picks highest chain, then higher finalized, then lowest URL', () => {
    const peers = [
      { url: 'https://b.workers.dev', height: 4, finalized_height: 4 },
      { url: 'https://a.workers.dev', height: 4, finalized_height: 2 },
      { url: 'https://c.workers.dev', height: 4, finalized_height: 4 },
    ];
    expect(chooseBestSyncPeer(peers)!.url).toBe('https://b.workers.dev');
    expect(chooseBestSyncPeer([{ url: 'https://x.workers.dev', height: 9, finalized_height: 1 }, ...peers])!.url).toBe(
      'https://x.workers.dev',
    );
    expect(chooseBestSyncPeer([])).toBeNull();
  });

  it('alarm with only unsafe peers (http / SSRF / custom domain) makes zero network calls and reports error', async () => {
    const A = await mk('alpha', A_ORIGIN, {
      doEnv: {
        BOOTSTRAP_PEERS: 'http://lec-edge.lemonz-chain.workers.dev, https://localhost, https://169.254.169.254, https://10.0.0.1, https://evil.example.com',
        PEER_SYNC_URLS: 'https://127.0.0.1',
      },
    });
    const routes = routePeer(A, { nodes: {} });
    await alarmTick(A, 1);
    expect(routes.calls).toEqual([]); // rejected before any fetch
    expect(A.doObj.readMeta().tip_height).toBe(0);
    const view = A.doObj.getPeerSyncView(A.now.value);
    expect(view.sync_state).toBe('error');
    expect(view.last_error).toMatch(/no usable peer candidates/i);
    expect(view.peer_count).toBe(0);
  });
});

// ───────────────────────────── 2) fresh node catches up in bounded ticks ─────────────────────────────

describe('Phase 22A — fresh node at height 0 auto-syncs from lec-edge (≤ 5 blocks/tick)', () => {
  it('height 0 → 5 → 8, finalized_height rises, /v1/status exposes real sync fields', async () => {
    const B = await mk('beta-edge', B_ORIGIN);
    await mineN(B, 8);
    expect(B.doObj.readMeta().tip_height).toBe(8);
    const bTip = B.doObj.readMeta();

    const A = await mk('alpha-node', A_ORIGIN, {
      doEnv: { BOOTSTRAP_PEERS: B_ORIGIN },
    });
    const routes = routePeer(A, { nodes: { [B_ORIGIN]: B } });

    // Tick 1: probe + export 1..5 (rate-limited to 5 new blocks).
    await alarmTick(A, 1);
    let aMeta = A.doObj.readMeta();
    expect(aMeta.tip_height).toBe(PEER_SYNC_DEFAULT_BLOCKS_PER_TICK);
    expect(aMeta.tip_height).toBe(PEER_SYNC_MAX_BLOCKS_PER_TICK);
    expect(aMeta.tip_hash).toBe(B.doObj.getSyncBlocks(5, 5)[0]!.hash.toLowerCase());
    // The node finalized its own new tip with its own validator keys (never the peer's QC).
    expect(aMeta.finalized_height).toBe(5);
    let view = A.doObj.getPeerSyncView(A.now.value);
    expect(view.sync_state).toBe('behind');
    expect(view.peer_count).toBe(1);
    expect(view.last_sync_height).toBe(5);
    expect(view.last_sync_peer).toBe(B_ORIGIN);
    expect(view.last_sync_peer_height).toBe(8);
    expect(view.last_error).toBeNull();
    expect(view.peers[0]).toMatchObject({ url: B_ORIGIN, ok: true, height: 8, finalized_height: 8 });
    expect(routes.calls).toContain(`${B_ORIGIN}/v1/status`);
    expect(routes.calls).toContain(`${B_ORIGIN}/v1/sync/blocks?from=1&to=5`);

    // A second alarm 60 s later is inside the 300 s schedule window → no new work.
    const callsBefore = routes.calls.length;
    await alarmTick(A, 60);
    expect(routes.calls.length).toBe(callsBefore);
    expect(A.doObj.readMeta().tip_height).toBe(5);

    // After the interval: remaining 3 blocks sync → synced, tip hash == B tip hash.
    await alarmTick(A, 300);
    aMeta = A.doObj.readMeta();
    expect(aMeta.tip_height).toBe(8);
    expect(aMeta.tip_hash).toBe(bTip.tip_hash);
    expect(aMeta.finalized_height).toBe(8);
    view = A.doObj.getPeerSyncView(A.now.value);
    expect(view.sync_state).toBe('synced');
    expect(view.last_sync_height).toBe(8);
    expect(view.peer_count).toBe(1);
    expect(view.last_error).toBeNull();

    // GET /v1/status (edge) exposes the real sync facts.
    const st = await httpJson(A, 'GET', '/v1/status');
    expect(st.status).toBe(200);
    expect(st.body).toMatchObject({
      height: 8,
      finalized_height: 8,
      peers: 1,
      peer_count: 1,
      sync_state: 'synced',
      last_sync_peer: B_ORIGIN,
      last_sync_height: 8,
      last_sync_error: null,
    });
    expect(st.body!.peer_sync).toMatchObject({
      sync_state: 'synced',
      peer_count: 1,
      last_sync_peer: B_ORIGIN,
      last_sync_height: 8,
      last_sync_peer_height: 8,
      sources: { configured: true, bootstrap_peers: 1 },
    });
    expect(typeof st.body!.last_sync_at).toBe('number');
    // Public read-only GET /v1/sync/status mirrors it with zero secrets.
    const ss = await httpJson(A, 'GET', '/v1/sync/status');
    expect(ss.status).toBe(200);
    expect(ss.body).toMatchObject({ ok: true, chain_id: 'lec-cloud-1', network_id: 1, sync_state: 'synced', peer_count: 1 });
    expect(JSON.stringify(ss.body)).not.toMatch(/FAUCET|SIGNING|secret/i);

    // The public block export endpoint validates its range parameters.
    const okExport = await httpJson(B, 'GET', '/v1/sync/blocks?from=1&to=3');
    expect(okExport.status).toBe(200);
    expect(okExport.body!.blocks).toHaveLength(3);
    expect(okExport.body!.blocks.map((b: { height: number }) => b.height)).toEqual([1, 2, 3]);
    expect((await httpJson(B, 'GET', '/v1/sync/blocks?from=0&to=3')).status).toBe(400);
    expect((await httpJson(B, 'GET', '/v1/sync/blocks?from=1&to=200')).status).toBe(413);
  }, 60_000);

  it('unconfigured node reports sync_state disabled and performs zero peer fetches/writes', async () => {
    const A = await mk('alpha', A_ORIGIN);
    const routes = routePeer(A, { nodes: {} });
    const before = A.tdo.sql.countDataWrites();
    await alarmTick(A, 1);
    expect(routes.calls).toEqual([]);
    expect(A.tdo.sql.countDataWrites()).toBe(before);
    const st = await httpJson(A, 'GET', '/v1/status');
    expect(st.body).toMatchObject({ sync_state: 'disabled', peers: 0, peer_count: 0, last_sync_at: null, last_sync_height: null });
    // Phase 24C (@bob #893) — GET /v1/sync/status explains WHY sync is disabled.
    const ss = await httpJson(A, 'GET', '/v1/sync/status');
    expect(ss.status).toBe(200);
    expect(ss.body).toMatchObject({
      ok: true,
      sync_state: 'disabled',
      sync_disabled_reason: 'no_peers_configured',
    });
  });
});

// ───────────────────────────── 3) fork / finalized override ─────────────────────────────

describe('Phase 22A — forked bootstrap node adopts the heavier, higher-finalized peer branch', () => {
  it('local height 2 (finalized 2, different blocks) adopts peer height 5 (finalized 5)', async () => {
    const A = await mk('fork-a', A_ORIGIN, { doEnv: { BOOTSTRAP_PEERS: B_ORIGIN } });
    const B = await mk('fork-b', B_ORIGIN);
    await mineN(A, 2);
    await mineN(B, 5);
    // Different chains at heights 1..2 on the same genesis; both locally finalized.
    expect(A.doObj.readMeta().finalized_height).toBe(2);
    expect(B.doObj.readMeta().finalized_height).toBe(5);
    expect(A.doObj.readMeta().tip_hash).not.toBe(B.doObj.readMeta().tip_hash);

    routePeer(A, { nodes: { [B_ORIGIN]: B } });
    A.now.value = Math.max(A.now.value, B.now.value);
    B.now.value = A.now.value;
    await A.doObj.handleAlarm(A.now.value);

    const after = A.doObj.readMeta();
    expect(after.tip_height).toBe(5);
    expect(after.tip_hash).toBe(B.doObj.readMeta().tip_hash);
    expect(after.finalized_height).toBe(5);
    expect(after.finalized_hash).toBe(B.doObj.readMeta().tip_hash);
    // Both local blocks were orphaned (kept for audit), not silently deleted.
    const orphans = A.doObj.listOrphanBlocks(10);
    expect(orphans).toHaveLength(2);
    const view = A.doObj.getPeerSyncView(A.now.value);
    expect(view.sync_state).toBe('synced');
    expect(view.last_sync_height).toBe(5);
  }, 60_000);

  it('same fork is rejected FINALIZED_REORG_REJECTED when the peer is not finalized higher', async () => {
    const A = await mk('fork-c', A_ORIGIN, { doEnv: { BOOTSTRAP_PEERS: B_ORIGIN } });
    const B = await mk('fork-d', B_ORIGIN);
    await mineN(A, 2);
    await mineN(B, 5);
    // Peer status claims finalized_height == local finalized (2) → override must NOT apply.
    routePeer(A, {
      nodes: { [B_ORIGIN]: B },
      intercept: async (url, res) => {
        if (new URL(url).pathname !== '/v1/status') return res;
        const body = (await res.json()) as Record<string, unknown>;
        return jsonRes({ ...body, finalized_height: 2 });
      },
    });
    A.now.value = Math.max(A.now.value, B.now.value);
    B.now.value = A.now.value;
    await A.doObj.handleAlarm(A.now.value);
    const after = A.doObj.readMeta();
    expect(after.tip_height).toBe(2); // unchanged
    expect(after.finalized_height).toBe(2);
    const view = A.doObj.getPeerSyncView(A.now.value);
    expect(view.sync_state).toBe('error');
    expect(view.last_error).toMatch(/FINALIZED_REORG_REJECTED/);
    expect(view.last_sync_height).toBeNull();
  }, 60_000);

  it('a different genesis_hash peer is rejected before any block is fetched', async () => {
    const A = await mk('gen-a', A_ORIGIN, { doEnv: { BOOTSTRAP_PEERS: B_ORIGIN } });
    const B = await mk('gen-b', B_ORIGIN);
    await mineN(B, 3);
    const routes = routePeer(A, {
      nodes: { [B_ORIGIN]: B },
      intercept: async (url, res) => {
        if (new URL(url).pathname !== '/v1/status') return res;
        const body = (await res.json()) as Record<string, unknown>;
        return jsonRes({ ...body, genesis_hash: 'ab'.repeat(32) });
      },
    });
    await alarmTick(A, 1);
    expect(A.doObj.readMeta().tip_height).toBe(0);
    expect(routes.calls.some((u) => u.includes('/v1/sync/blocks'))).toBe(false);
    const view = A.doObj.getPeerSyncView(A.now.value);
    expect(view.sync_state).toBe('error');
    expect(view.last_error).toMatch(/no healthy peer/i);
    expect(view.last_error).toMatch(/genesis_hash mismatch/);
    expect(view.peer_count).toBe(0);
  }, 60_000);
});

// ───────────────────────────── 4) forged blocks & unverified proofs fail closed ─────────────────────────────

describe('Phase 22A — forged peer blocks / unverified proofs fail closed (zero blind trust)', () => {
  it('a tampered header (bad PoW) is rejected and nothing is applied', async () => {
    const A = await mk('forge-a', A_ORIGIN, { doEnv: { BOOTSTRAP_PEERS: B_ORIGIN } });
    const B = await mk('forge-b', B_ORIGIN);
    await mineN(B, 3);
    routePeer(A, {
      nodes: { [B_ORIGIN]: B },
      intercept: async (url, res) => {
        if (!url.includes('/v1/sync/blocks')) return res;
        const body = (await res.json()) as { blocks: Array<Record<string, unknown>> };
        const h = body.blocks[0]!.header_hex as string;
        // flip one hex nibble inside the header (breaks canonical PoW)
        const flipped = (h[100] === '0' ? '1' : '0');
        body.blocks[0] = { ...body.blocks[0]!, header_hex: h.slice(0, 100) + flipped + h.slice(101) };
        return jsonRes(body);
      },
    });
    await alarmTick(A, 1);
    expect(A.doObj.readMeta().tip_height).toBe(0);
    const view = A.doObj.getPeerSyncView(A.now.value);
    expect(view.sync_state).toBe('error');
    expect(view.last_error).toMatch(/POW_INVALID|CANONICAL_HEADER|BAD_PARENT|POW/);
  }, 60_000);

  it('a block whose body_root does not match its body is rejected (BODY_ROOT_MISMATCH)', async () => {
    const A = await mk('root-a', A_ORIGIN, { doEnv: { BOOTSTRAP_PEERS: B_ORIGIN } });
    const B = await mk('root-b', B_ORIGIN);
    await mineN(B, 2);
    routePeer(A, {
      nodes: { [B_ORIGIN]: B },
      intercept: async (url, res) => {
        if (!url.includes('/v1/sync/blocks')) return res;
        const body = (await res.json()) as { blocks: Array<Record<string, unknown>> };
        body.blocks[0] = { ...body.blocks[0]!, body_root: 'ef'.repeat(32) };
        return jsonRes(body);
      },
    });
    await alarmTick(A, 1);
    expect(A.doObj.readMeta().tip_height).toBe(0);
    const view = A.doObj.getPeerSyncView(A.now.value);
    expect(view.sync_state).toBe('error');
    expect(view.last_error).toMatch(/BODY_ROOT_MISMATCH/);
  }, 60_000);

  it('an invalid Groth16 shielded proof in a peer block is rejected by the real gate', async () => {
    const A = await mk('shield-a', A_ORIGIN, { doEnv: { BOOTSTRAP_PEERS: B_ORIGIN, GATE_WASM_MODULE: wasmModuleV1 } });
    const B = await mk('shield-b', B_ORIGIN);
    await mineN(B, 2);
    // Real LECS1 fixture with a bit-flipped proof: parses + policy passes, Groth16 fails.
    const proof2 = new Uint8Array(fs.readFileSync(path.join(FIX_DIR, 'proof2_shielded.bin')));
    const inputs2 = new Uint8Array(fs.readFileSync(path.join(FIX_DIR, 'inputs2_shielded.bin')));
    const badProof = proof2.slice();
    badProof[8] = badProof[8]! ^ 0x01;
    const badBundle = shieldedFixtureToBundle(badProof, inputs2);
    expect(parseShieldedBundle(badBundle).actionWeight).toBeGreaterThan(0);

    routePeer(A, {
      nodes: { [B_ORIGIN]: B },
      intercept: async (url, res) => {
        if (!url.includes('/v1/sync/blocks')) return res;
        const body = (await res.json()) as { blocks: Array<Record<string, unknown>> };
        body.blocks[0] = { ...body.blocks[0]!, shielded_bundles: [{ bytes_hex: toHex(badBundle) }] };
        return jsonRes(body);
      },
    });
    await alarmTick(A, 1);
    expect(A.doObj.readMeta().tip_height).toBe(0);
    const view = A.doObj.getPeerSyncView(A.now.value);
    expect(view.sync_state).toBe('error');
    expect(view.last_error).toMatch(/PROOF_INVALID|SHIELDED_GATE|Groth16/i);
  }, 60_000);

  it('a valid shielded peer block without gate wasm in the DO fails closed VERIFIER_UNAVAILABLE', async () => {
    const A = await mk('nogate-a', A_ORIGIN, { doEnv: { BOOTSTRAP_PEERS: B_ORIGIN } }); // no GATE_* module
    const B = await mk('nogate-b', B_ORIGIN);
    await mineN(B, 2);
    const proof2 = new Uint8Array(fs.readFileSync(path.join(FIX_DIR, 'proof2_shielded.bin')));
    const inputs2 = new Uint8Array(fs.readFileSync(path.join(FIX_DIR, 'inputs2_shielded.bin')));
    const goodBundle = shieldedFixtureToBundle(proof2, inputs2);
    routePeer(A, {
      nodes: { [B_ORIGIN]: B },
      intercept: async (url, res) => {
        if (!url.includes('/v1/sync/blocks')) return res;
        const body = (await res.json()) as { blocks: Array<Record<string, unknown>> };
        body.blocks[0] = { ...body.blocks[0]!, shielded_bundles: [{ bytes_hex: toHex(goodBundle) }] };
        return jsonRes(body);
      },
    });
    await alarmTick(A, 1);
    expect(A.doObj.readMeta().tip_height).toBe(0);
    const view = A.doObj.getPeerSyncView(A.now.value);
    expect(view.sync_state).toBe('error');
    expect(view.last_error).toMatch(/VERIFIER_UNAVAILABLE/);
  }, 60_000);
});

// ───────────────────────────── 5) MASP v3 (LECBLK5) peer blocks ─────────────────────────────

function seedAnchor(node: Node, anchorHex: string): void {
  node.tdo.sql.exec(
    `INSERT INTO valid_anchors (anchor, height, tree_size) VALUES (?1, 0, 0) ON CONFLICT(anchor) DO NOTHING`,
    anchorHex.toLowerCase(),
  );
}

function seedMintedPool(node: Node, values: bigint[]): void {
  values.forEach((v, i) => {
    const cm = sha256(utf8Encode(`phase22-v3-seed-mint-cm-${i}`));
    const rec = new Uint8Array(144);
    node.tdo.sql.exec(
      `INSERT INTO shielded_minted (cm, height, mint_index, block_hash, value_lem, nonce, faucet_pk, record, received_at)
       VALUES (?1, 0, ?2, ?3, ?4, ?5, ?6, ?7, ?8)`,
      toBlob(cm),
      i,
      toBlob(sha256(utf8Encode(`phase22-v3-seed-block-${i}`))),
      Number(v),
      `phase22seed-${i}`,
      toBlob(new Uint8Array(32)),
      toBlob(rec),
      0,
    );
  });
}

describe('Phase 22A — MASP v3 (LECBLK5) peer blocks are verified and admitted block-by-block', () => {
  it('peer MASP block fails closed without the gate-v3 wasm (VERIFIER_UNAVAILABLE, height 0)', async () => {
    const B = await mk('masp-b1', B_ORIGIN, {
      env: { GATE_WASM_MODULE: wasmModuleV1, GATE_V3_WASM_MODULE: wasmModuleV3 },
    });
    // Seed the fixture's fee-burn anchors + 10 LEC minted pool so B can mine a real LECBLK5.
    const feeActions = parseLecs3((parseLecma1(lecma1Create).body as { feeBundle: Uint8Array }).feeBundle).actions;
    for (const a of feeActions) {
      seedAnchor(B, toHex(a.anchor));
    }
    seedMintedPool(B, [10n * LEC_UNIT]);
    expect((await mineNext(B)).status).toBe(202); // block 1: empty
    const maspRes = await mineNext(B, { maspItems: [lecma1Create] });
    expect(maspRes.status, JSON.stringify(maspRes.body)).toBe(202); // block 2: LECBLK5
    expect(B.doObj.readMeta().tip_height).toBe(2);

    // A has no gate-v3 wasm → verification fails closed before any block is applied.
    const A = await mk('masp-a1', A_ORIGIN, { doEnv: { BOOTSTRAP_PEERS: B_ORIGIN } });
    routePeer(A, { nodes: { [B_ORIGIN]: B } });
    await alarmTick(A, 1);
    expect(A.doObj.readMeta().tip_height).toBe(0);
    const view = A.doObj.getPeerSyncView(A.now.value);
    expect(view.sync_state).toBe('error');
    expect(view.last_error).toMatch(/VERIFIER_UNAVAILABLE/);
  }, 60_000);

  it('peer MASP block that is un-includable on the local chain is rejected fail-closed (block 2 not applied)', async () => {
    const B = await mk('masp-b2', B_ORIGIN, {
      env: { GATE_WASM_MODULE: wasmModuleV1, GATE_V3_WASM_MODULE: wasmModuleV3 },
    });
    for (const a of parseLecs3((parseLecma1(lecma1Create).body as { feeBundle: Uint8Array }).feeBundle).actions) {
      seedAnchor(B, toHex(a.anchor));
    }
    seedMintedPool(B, [10n * LEC_UNIT]);
    expect((await mineNext(B)).status).toBe(202);
    expect((await mineNext(B, { maspItems: [lecma1Create] })).status).toBe(202);

    // A has the real gate-v3 wasm, but never saw the fixture's out-of-band anchors/pool:
    // block 1 (empty) is admitted, the LECBLK5 block 2 is rejected by admitBlock (BAD_ANCHOR).
    const A = await mk('masp-a2', A_ORIGIN, {
      doEnv: { BOOTSTRAP_PEERS: B_ORIGIN, GATE_WASM_MODULE: wasmModuleV1, GATE_V3_WASM_MODULE: wasmModuleV3 },
    });
    routePeer(A, { nodes: { [B_ORIGIN]: B } });
    await alarmTick(A, 1);
    expect(A.doObj.readMeta().tip_height).toBe(1);
    const view = A.doObj.getPeerSyncView(A.now.value);
    expect(view.sync_state).toBe('error');
    expect(view.last_error).toMatch(/BAD_ANCHOR|ANCHOR|pool|TURNSTILE|UNKNOWN/i);
    const assets = A.tdo.sql.db.prepare('SELECT COUNT(*) AS c FROM masp_assets').get() as { c: number };
    expect(Number(assets.c)).toBe(0);
  }, 60_000);
});

// ───────────────────────────── 6) registry discovery ─────────────────────────────

describe('Phase 22A — PEERS_REGISTRY_URL discovery + PeerCard signature check', () => {
  it('discovers a peer from the signed registry and syncs; rejects a forged-signature card', async () => {
    const B = await mk('reg-b', B_ORIGIN);
    await mineN(B, 2);
    const bMeta = B.doObj.readMeta();
    const goodCard = await signCard({
      now: BASE_NOW,
      overrides: {
        url: B_ORIGIN,
        genesis_hash: bMeta.genesis_hash,
        chain_id: bMeta.chain_id,
        network_id: bMeta.network_id,
        pvk_sha256: bMeta.pvk_sha256,
        height: 2,
        finalized_height: 2,
        ts: BASE_NOW,
        valid_until: BASE_NOW + 900,
      },
    });

    // 1) forged signature → card rejected, no healthy peer, nothing fetched beyond registry+no probes.
    const A_bad = await mk('reg-a-bad', 'https://lec-node-regbad.lemonz-test.workers.dev', {
      doEnv: { PEERS_REGISTRY_URL: REGISTRY_URL },
    });
    const badCard = { ...goodCard, sig: '00'.repeat(64) };
    routePeer(A_bad, { nodes: { [B_ORIGIN]: B }, registry: () => ({ cards: [badCard] }) });
    await alarmTick(A_bad, 1);
    expect(A_bad.doObj.readMeta().tip_height).toBe(0);
    const badView = A_bad.doObj.getPeerSyncView(A_bad.now.value);
    expect(badView.sync_state).toBe('error');
    expect(badView.peer_count).toBe(0);

    // 2) valid self-signed card → A discovers B, probes it and syncs 2 blocks.
    const A = await mk('reg-a', A_ORIGIN, { doEnv: { PEERS_REGISTRY_URL: REGISTRY_URL } });
    const routes = routePeer(A, { nodes: { [B_ORIGIN]: B }, registry: () => ({ cards: [goodCard] }) });
    await alarmTick(A, 1);
    expect(A.doObj.readMeta().tip_height).toBe(2);
    expect(A.doObj.readMeta().finalized_height).toBe(2);
    expect(routes.calls[0]).toBe(REGISTRY_URL);
    expect(A.doObj.getPeerSyncView(A.now.value)).toMatchObject({
      sync_state: 'synced',
      peer_count: 1,
      last_sync_peer: B_ORIGIN,
      last_sync_height: 2,
    });
  }, 60_000);

  it('excludes the node’s own NODE_PUBLIC_URL from peer candidates', async () => {
    const B = await mk('self-b', B_ORIGIN);
    await mineN(B, 1);
    const A = await mk('self-a', A_ORIGIN, {
      doEnv: { BOOTSTRAP_PEERS: `${A_ORIGIN},${B_ORIGIN}` },
    });
    const routes = routePeer(A, { nodes: { [A_ORIGIN]: A, [B_ORIGIN]: B } });
    await alarmTick(A, 1);
    expect(routes.calls.some((u) => u.startsWith(A_ORIGIN))).toBe(false);
    expect(routes.calls.some((u) => u === `${B_ORIGIN}/v1/status`)).toBe(true);
    expect(A.doObj.readMeta().tip_height).toBe(1);
  }, 60_000);
});

// ───────────────────────────── wasm fixtures ─────────────────────────────

beforeAll(async () => {
  wasmModuleV1 = await compileGateWasm();
  wasmModuleV3 = await WebAssembly.compile(new Uint8Array(fs.readFileSync(V3_GATE_PATH)) as unknown as BufferSource);
  await ShieldedV3Verifier.create(wasmModuleV3);
});

// keep fixturePinnedKeys / ChainDO referenced for parity with other suites
void fixturePinnedKeys;
void ChainDO;
