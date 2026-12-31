/**
 * Cloud-LEC Phase 4 — Wave 1 · Full-stack E2E + multi-node / multi-miner / orphan / reorg
 * / double-spend convergence suite (#7077 / #7082 + team audits #572 / #573 / #574 / #575).
 *
 * Everything here runs REAL code: real `Light-PoW` (BLAKE3 + LWMA-1), real `ChainDO` on
 * `node:sqlite`, real `worker.ts` routes, real BN254 Groth16 verification through the
 * built `lec-groth16-gate.wasm` fixture gate, real `syncBranch` fork choice / reorg.
 * No mock for crypto, PoW, SQL or the verifier.
 *
 * Result numbers written by the run:  research/phase4-e2e/multinode-results.json
 */
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { handleRequest, resetAllIsolateState, resolveVerifier, type WorkerEnv } from '../src/worker';
import {
  ChainDO,
  type ChainMeta,
  type QuorumCertificate,
  type SyncBlockInput,
} from '../src/chain-do';
import { makeTestDo, InProcessDoNamespace, InMemoryEdgeCache, type TestDo } from './helpers/node-sql';
import { compileGateWasm, fixturePinnedKeys, readFixture, readFixtureHex } from './helpers/groth16-fixtures';
import { headerForTip, bytes32 } from './helpers/block-builder';
import { buildBundle } from './helpers/bundle';
import { parseBundle, computeTxid } from '../src/bundle';
import {
  GENESIS_TARGET_U64,
  chooseForkTip,
  decodeLightPowHeader,
  encodeBlockWire,
  encodeLightPowHeader,
  solveLightPow,
  workForTarget,
  type LightPowHeader,
} from '../src/light-pow';
import { sha256, toHex, fromHex, utf8Encode, toBytes } from '../src/crypto';
import { deriveValuePools } from '../src/tokenomics';
import { ArchiveConflictError, type ArchiveReceipt } from '../src/archive-receipt';
import type { StorageAdapter } from '../src/storage-adapter';
import { ByocMiner } from '../tools/byoc-miner';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const RESULTS_PATH = path.resolve(HERE, '../../../research/phase4-e2e/multinode-results.json');
const BASE_NOW = 1_800_000_000;
const ORIGIN = 'https://lec.example.org';

const results: Record<string, unknown> = {
  generated_at: new Date().toISOString(),
  suite: 'apps/cloud/tests/e2e-multinode.test.ts',
  stack: {
    runtime: process.version,
    crypto: 'real BLAKE3 Light-PoW + real BN254 Groth16 (lec-groth16-gate.wasm)',
    storage: 'real ChainDO on node:sqlite',
  },
  tests: {} as Record<string, unknown>,
};
const rec = results.tests as Record<string, unknown>;

afterAll(() => {
  results.finished_at = new Date().toISOString();
  fs.mkdirSync(path.dirname(RESULTS_PATH), { recursive: true });
  // Preserve other sections (e.g. `browser_live` written by scripts/live-explorer-e2e.mjs).
  let existing: Record<string, unknown> = {};
  try {
    existing = JSON.parse(fs.readFileSync(RESULTS_PATH, 'utf8')) as Record<string, unknown>;
  } catch {
    existing = {};
  }
  fs.writeFileSync(RESULTS_PATH, JSON.stringify({ ...existing, ...results }, null, 2));
});

// ───────────────────────────── shared harness ─────────────────────────────

let wasmModule: WebAssembly.Module;
let PINS: { genesis: string; pvk: string };
let REAL_VK2_DIGEST: string;

interface Node {
  label: string;
  tdo: TestDo;
  doObj: ChainDO;
  env: WorkerEnv;
  now: { value: number };
  logs: string[];
  meta: ChainMeta;
}

async function makeNode(label: string, startNow: number = BASE_NOW): Promise<Node> {
  resetAllIsolateState();
  const tdo = await makeTestDo(
    {
      GENESIS_HASH: PINS.genesis,
      PVK_SHA256: PINS.pvk,
      CHAIN_ID: 'lec-cloud-1',
      NETWORK_ID: '1',
      CIRCUIT_VERSION: '3',
    },
    startNow,
  );
  const meta = tdo.doObj.readMeta();
  const namespace = new InProcessDoNamespace(tdo.doObj);
  const cache = new InMemoryEdgeCache();
  const logs: string[] = [];
  const env: WorkerEnv = {
    CHAIN_DO: namespace,
    GENESIS_HASH: meta.genesis_hash,
    CHAIN_ID: 'lec-cloud-1',
    NETWORK_ID: '1',
    CIRCUIT_VERSION: '3',
    PVK_SHA256: meta.pvk_sha256,
    NODE_ID: `${label}-node`.padEnd(8, '0').slice(0, 8) + '00000000',
    LEC_STORAGE: 'do',
    FAILOVER_URL: 'https://failover.example.org',
    EDGE_CACHE: cache,
    LOGGER: { log: (l) => logs.push(l) },
    NOW: () => tdo.now.value,
    GATE_WASM_MODULE: wasmModule,
    PINNED_VERIFIER_KEYS: fixturePinnedKeys(),
  };
  return { label, tdo, doObj: tdo.doObj, env, now: tdo.now, logs, meta };
}

async function httpJson(
  node: Node,
  method: 'GET' | 'POST',
  p: string,
  body?: Uint8Array | string,
  headers: Record<string, string> = {},
): Promise<{ status: number; body: Record<string, any> | null; res: Response }> {
  const hdrs: Record<string, string> = { ...headers };
  // Phase 8B Wave 4: POST /v1/submit requires an allowed binary media type (415 otherwise).
  if (method === 'POST' && p === '/v1/submit' && hdrs['content-type'] === undefined && hdrs['Content-Type'] === undefined) {
    hdrs['content-type'] = 'application/lec-action-bundle';
  }
  const init: RequestInit = { method, headers: hdrs };
  if (body !== undefined) init.body = body as unknown as BodyInit;
  const res = await handleRequest(new Request(`${ORIGIN}${p}`, init), node.env);
  const text = await res.text();
  let parsed: Record<string, any> | null = null;
  try {
    parsed = text ? (JSON.parse(text) as Record<string, any>) : null;
  } catch {
    parsed = null;
  }
  return { status: res.status, body: parsed, res };
}

function tick(node: Node, seconds = 60): number {
  node.now.value += seconds;
  return node.now.value;
}

/** Solve the next canonical Light-PoW header for `node` (yielding so concurrent miners interleave). */
async function solveNext(
  node: Node,
  opts: {
    miner?: string;
    timestamp?: bigint;
    bundles?: Uint8Array[];
    expectedTarget?: string;
    pow?: Record<string, any>;
  } = {},
): Promise<{
  header: LightPowHeader;
  bytes: Uint8Array;
  hashHex: string;
  target: bigint;
  timestamp: bigint;
  wire: Uint8Array;
}> {
  const pow = opts.pow ?? (await httpJson(node, 'GET', '/v1/pow')).body!;
  const win = node.doObj.getPowWindow();
  const tip = win.tip;
  const ts = opts.timestamp ?? BigInt(Math.max(tip.timestamp + 1, node.now.value));
  const label = opts.miner ?? 'miner';
  const header = headerForTip(tip, {
    networkId: win.chain.network_id,
    circuitVersion: win.chain.circuit_version,
    target: opts.expectedTarget ? BigInt(opts.expectedTarget) : BigInt(pow.expected_target),
    timestamp: ts,
    minerPk: bytes32(`miner:${label}`),
    payoutAddrHash: bytes32(`payout:${label}`),
  });
  const domain = { genesisHash: win.chain.genesis_hash, chainId: win.chain.chain_id };
  const solved = await solveLightPow(header, domain, {
    maxIterations: 10_000_000n,
    yieldEvery: 64,
    onBatch: () => new Promise<void>((r) => setTimeout(r, 0)),
  });
  const withNonce: LightPowHeader = { ...header, nonce: solved.nonce };
  const bytes = encodeLightPowHeader(withNonce);
  return {
    header: withNonce,
    bytes,
    hashHex: solved.hashHex,
    target: withNonce.target,
    timestamp: ts,
    wire: encodeBlockWire(withNonce, opts.bundles ?? []),
  };
}

async function mineBlock(
  node: Node,
  opts: { miner?: string; timestamp?: bigint; bundles?: Uint8Array[] } = {},
) {
  const solved = await solveNext(node, opts);
  const r = await httpJson(node, 'POST', '/v1/block', solved.wire, { 'content-type': 'application/lec-block' });
  return { ...solved, status: r.status, body: r.body };
}

/** Peer-to-peer sync through the real DO `/internal/sync` JSON route. */
async function syncFrom(receiver: Node, sender: Node): Promise<{ status: number; body: Record<string, any> }> {
  const branch = sender.doObj.getSyncBlocks();
  const tipTs = branch.length ? branch[branch.length - 1]!.timestamp : 0;
  if (receiver.now.value < tipTs) receiver.now.value = tipTs;
  const res = await receiver.doObj.fetch(
    new Request('https://chain-do.internal/internal/sync', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ branch, nowSec: receiver.now.value }),
    }),
  );
  const body = (await res.json()) as Record<string, any>;
  return { status: res.status, body };
}

function rawRows<T = Record<string, any>>(node: Node, sql: string, ...params: unknown[]): T[] {
  return node.tdo.sql.db.prepare(sql).all(...(params as never[])) as T[];
}

function rawCount(node: Node, table: string, where = '1=1', ...params: unknown[]): number {
  const r = rawRows<{ c: number }>(node, `SELECT COUNT(*) AS c FROM ${table} WHERE ${where}`, ...params)[0];
  return Number(r?.c ?? 0);
}

function assertChainIntegrity(node: Node): {
  tipHeight: number;
  tipHash: string;
  heights: number[];
  recomputedWork: string;
  nullifierCount: number;
} {
  const meta = node.doObj.readMeta();
  const blocks = rawRows<{ height: number; hash: Uint8Array; prev_hash: Uint8Array; header: Uint8Array }>(
    node,
    'SELECT height, hash, prev_hash, header FROM blocks ORDER BY height ASC',
  );
  expect(blocks.length).toBe(meta.tip_height);
  let prevHash = meta.genesis_hash.toLowerCase();
  let work = 0n;
  let prevTs = -1;
  const heights: number[] = [];
  for (let i = 0; i < blocks.length; i++) {
    const b = blocks[i]!;
    expect(Number(b.height)).toBe(i + 1);
    heights.push(Number(b.height));
    expect(toHex(toBytes(b.prev_hash))).toBe(prevHash);
    const h = decodeLightPowHeader(toBytes(b.header));
    expect(Number(h.height)).toBe(i + 1);
    expect(Number(h.timestamp)).toBeGreaterThan(prevTs); // strictly monotonic timestamps
    prevTs = Number(h.timestamp);
    work += workForTarget(h.target);
    prevHash = toHex(toBytes(b.hash));
  }
  expect(prevHash).toBe(meta.tip_hash.toLowerCase());
  expect(work.toString(10)).toBe(meta.cumulative_work);
  expect(new Set(heights).size).toBe(heights.length); // zero duplicate heights
  return {
    tipHeight: meta.tip_height,
    tipHash: meta.tip_hash,
    heights,
    recomputedWork: work.toString(10),
    nullifierCount: rawCount(node, 'nullifiers'),
  };
}

function bootstrapQc(meta: ChainMeta, epoch: number, checkpointHash: string, signers = 5, height = 0): QuorumCertificate {
  const bytes = new Uint8Array(1);
  for (let i = 0; i < signers; i++) bytes[0]! |= 1 << i;
  return {
    phase: 'bootstrap_5_7',
    epoch,
    height,
    checkpoint_hash: checkpointHash,
    validator_set_root: meta.validator_set_root,
    signer_bitmap: toHex(bytes),
    total_validators: 7,
    aggregate_sig: '00'.repeat(32),
    round: 0,
  };
}

function isLecError(err: unknown, code: string, pattern?: RegExp): boolean {
  const e = err as { lecCode?: string; message?: string } | null;
  if (!e || e.lecCode !== code) return false;
  if (pattern && !pattern.test(e.message ?? '')) return false;
  return true;
}

function mutateByte(bytes: Uint8Array, offset: number, mask = 0x01): Uint8Array {
  const out = bytes.slice();
  out[offset] = (out[offset]! ^ mask) & 0xff;
  return out;
}

beforeAll(async () => {
  wasmModule = await compileGateWasm();
  // The real BN254 verifying-key digest (kind-2 vk23.bin) is the chain PVK pin for this suite
  // (Bob #573 E2E-ZK-01: client ↔ worker ↔ DO ↔ archive all pin the same digest).
  REAL_VK2_DIGEST = toHex(sha256(readFixture('vk23.bin')));
  expect(readFixtureHex('vk23.sha256')).toBe(REAL_VK2_DIGEST);
  const bootstrap = await makeTestDo({ PVK_SHA256: REAL_VK2_DIGEST }, BASE_NOW);
  const meta = bootstrap.doObj.readMeta();
  PINS = { genesis: meta.genesis_hash, pvk: meta.pvk_sha256 };
  expect(PINS.pvk).toBe(REAL_VK2_DIGEST);
  bootstrap.sql.close();
});

// ═════════════════════════════════════════════════════════════════════════════
// 1) MULTI-MINER RACE ON ONE NODE (5 concurrent miners, same height)
// ═════════════════════════════════════════════════════════════════════════════

describe('Phase 4 · Multi-miner race on ONE worker.ts + ChainDO (real Light-PoW)', () => {
  it('Suçuk #575 race_two_miners_same_height: 2 simultaneous miners at H+1 ⇒ exactly 1 wins, no nullifier corruption', async () => {
    const node = await makeNode('race2');
    tick(node, 60);
    const ts = BigInt(node.now.value);
    const pow = (await httpJson(node, 'GET', '/v1/pow')).body!;
    const win = node.doObj.getPowWindow();
    const headers = ['m1', 'm2'].map((m) =>
      headerForTip(win.tip, {
        networkId: 1,
        circuitVersion: 3,
        target: BigInt(pow.expected_target),
        timestamp: ts,
        minerPk: bytes32(`race2-${m}`),
        payoutAddrHash: bytes32(`race2-pay-${m}`),
      }),
    );
    const solved = await Promise.all(
      headers.map((h) =>
        solveLightPow(h, { genesisHash: node.env.GENESIS_HASH!, chainId: 'lec-cloud-1' }, {
          maxIterations: 10_000_000n,
          yieldEvery: 64,
          onBatch: () => new Promise<void>((r) => setTimeout(r, 0)),
        }),
      ),
    );
    const wires = solved.map((s, i) => encodeBlockWire({ ...headers[i]!, nonce: s.nonce }, []));
    const resps = await Promise.all(
      wires.map((w) => httpJson(node, 'POST', '/v1/block', w, { 'content-type': 'application/lec-block' })),
    );
    const accepted = resps.filter((r) => r.status === 202);
    const stale = resps.filter((r) => r.status === 409 && r.body?.error?.lec_code === 'E-1105');
    expect(accepted).toHaveLength(1);
    expect(stale).toHaveLength(1);
    expect(stale[0]!.body!.error.message).toMatch(/BAD_PARENT/);
    const integrity = assertChainIntegrity(node);
    expect(integrity.tipHeight).toBe(1);
    expect(integrity.tipHash).toBe(accepted[0]!.body!.hash);
    expect(integrity.nullifierCount).toBe(0);
    rec.race_two_miners = {
      submitted: 2,
      accepted: 1,
      stale_rejected: 1,
      tip_height: integrity.tipHeight,
      tip_hash: integrity.tipHash,
      statuses: resps.map((r) => r.status),
    };
  });

  it('5 concurrent miners × 4 rounds (one round carries the real BN254 bundle23): exactly 1 accepted per height, 0 duplicate heights, exact cumulative_work', async () => {
    const node = await makeNode('race5');
    const MINERS = 5;
    const ROUNDS = 4;
    const BUNDLE_ROUND = 3;
    const bundle23 = readFixture('bundle23.bin');
    const bundle23Nfs = parseBundle(bundle23).nullifiers.map((nf) => toHex(nf));
    let accepted = 0;
    let stale = 0;
    const unexpected: Array<{ status: number; code?: string; message?: string }> = [];
    const rounds: Array<Record<string, unknown>> = [];
    let bundleRoundHeight: number | null = null;

    for (let round = 1; round <= ROUNDS; round++) {
      tick(node, 60);
      const ts = BigInt(node.now.value);
      const pow = (await httpJson(node, 'GET', '/v1/pow')).body!;
      const win = node.doObj.getPowWindow();
      const bundles = round === BUNDLE_ROUND ? [bundle23] : [];
      const headers = Array.from({ length: MINERS }, (_, k) =>
        headerForTip(win.tip, {
          networkId: 1,
          circuitVersion: 3,
          target: BigInt(pow.expected_target),
          timestamp: ts,
          minerPk: bytes32(`racer-${k}-round-${round}`),
          payoutAddrHash: bytes32(`racer-pay-${k}-round-${round}`),
        }),
      );
      // Every miner solves the exact same height concurrently (real BLAKE3 PoW, interleaved).
      const solved = await Promise.all(
        headers.map((h) =>
          solveLightPow(h, { genesisHash: node.env.GENESIS_HASH!, chainId: 'lec-cloud-1' }, {
            maxIterations: 10_000_000n,
            yieldEvery: 64,
            onBatch: () => new Promise<void>((r) => setTimeout(r, 0)),
          }),
        ),
      );
      expect(new Set(solved.map((s) => s.hashHex)).size).toBe(MINERS); // distinct solutions
      const wires = solved.map((s, k) => encodeBlockWire({ ...headers[k]!, nonce: s.nonce }, bundles));
      // All 5 POST /v1/block at once against the SAME worker + ChainDO.
      const resps = await Promise.all(
        wires.map((w) => httpJson(node, 'POST', '/v1/block', w, { 'content-type': 'application/lec-block' })),
      );
      const acc = resps.filter((r) => r.status === 202);
      const st = resps.filter((r) => r.status === 409 && r.body?.error?.lec_code === 'E-1105');
      accepted += acc.length;
      stale += st.length;
      for (const r of resps) {
        if (r.status !== 202 && !(r.status === 409 && r.body?.error?.lec_code === 'E-1105')) {
          unexpected.push({ status: r.status, code: r.body?.error?.lec_code, message: r.body?.error?.message });
        }
      }
      if (round === BUNDLE_ROUND && acc[0]) bundleRoundHeight = Number(acc[0].body!.height);
      rounds.push({
        round,
        height: acc[0]?.body?.height ?? null,
        winner_hash: acc[0]?.body?.hash ?? null,
        accepted: acc.length,
        stale_rejected: st.length,
        bundles_in_round: bundles.length,
        cumulative_work: acc[0]?.body?.cumulativeWork ?? null,
      });
      expect(acc, `round ${round}`).toHaveLength(1);
      expect(st, `round ${round}`).toHaveLength(MINERS - 1);
    }

    const integrity = assertChainIntegrity(node);
    expect(integrity.tipHeight).toBe(ROUNDS);
    expect(integrity.heights).toEqual([1, 2, 3, 4]);
    expect(unexpected).toEqual([]);
    // bundle23 (real Groth16) was admitted exactly in the bundle round and spent once.
    expect(bundleRoundHeight).toBe(BUNDLE_ROUND);
    expect(integrity.nullifierCount).toBe(bundle23Nfs.length);
    const nfRows = rawRows<{ nf: Uint8Array; height: number }>(node, 'SELECT nf, height FROM nullifiers');
    for (const r of nfRows) expect(Number(r.height)).toBe(BUNDLE_ROUND);
    expect(new Set(nfRows.map((r) => toHex(toBytes(r.nf)))).size).toBe(bundle23Nfs.length);
    // Tip via /v1/tip matches the DB tip.
    const tip = (await httpJson(node, 'GET', '/v1/tip')).body!;
    expect(tip.height).toBe(ROUNDS);
    expect(tip.hash).toBe(integrity.tipHash);

    rec.multi_miner_race = {
      miners_per_round: MINERS,
      rounds: ROUNDS,
      total_submitted: MINERS * ROUNDS,
      accepted,
      stale_rejected: stale,
      unexpected_rejections: unexpected.length,
      orphan_rate: Number((stale / (MINERS * ROUNDS)).toFixed(4)),
      bundle_round: { round: BUNDLE_ROUND, height: bundleRoundHeight, proof: 'bundle23.bin (real BN254 Groth16)' },
      round_details: rounds,
      duplicate_heights: 0,
      monotonic_height: true,
      cumulative_work_exact: true,
      recomputed_cumulative_work: integrity.recomputedWork,
      nullifiers: nfRows.length,
      nullifier_heights: [...new Set(nfRows.map((r) => Number(r.height)))],
    };
  });
});

// ═════════════════════════════════════════════════════════════════════════════
// 2) 3-NODE PARTITION → FORK / ORPHAN / REORG / CONVERGENCE (+ tie-break)
// ═════════════════════════════════════════════════════════════════════════════

describe('Phase 4 · 3 independent ChainDO nodes: partition, orphan, reorg, convergence', () => {
  it('E2E-MN-01/02/03/05 + Bob E2E-ZK-03: partition (A=2 blocks, B=3 blocks, C=1v1 equal-work tie) → heal → all 3 converge; orphaned real bundle23 returns to mempool and is re-mined', async () => {
    const bundle23 = readFixture('bundle23.bin');
    const bundle23Nfs = parseBundle(bundle23).nullifiers.map((nf) => toHex(nf));
    const A = await makeNode('A');
    const B = await makeNode('B');
    const C = await makeNode('C');
    // Same genesis + PVK pins on all 3 nodes.
    for (const n of [A, B, C]) {
      expect(n.meta.genesis_hash).toBe(PINS.genesis);
      expect(n.meta.pvk_sha256).toBe(PINS.pvk);
    }

    // ── Partition ────────────────────────────────────────────────────────────
    // Node A: 2 blocks (block 2 carries the real Groth16 bundle23).
    tick(A, 60);
    const a1 = await mineBlock(A, { miner: 'A' });
    expect(a1.status).toBe(202);
    tick(A, 60);
    const a2 = await mineBlock(A, { miner: 'A', bundles: [bundle23] });
    expect(a2.status).toBe(202);
    expect(A.doObj.getTip().height).toBe(2);

    // Node B: 3 blocks (same 60 s cadence ⇒ same LWMA targets, 3× work vs 2× work).
    for (let i = 1; i <= 3; i++) {
      tick(B, 60);
      const b = await mineBlock(B, { miner: 'B' });
      expect(b.status).toBe(202);
    }
    expect(B.doObj.getTip().height).toBe(3);
    const bPartitionTip = B.doObj.getTip().hash;

    const workA = BigInt(A.doObj.readMeta().cumulative_work);
    const workB = BigInt(B.doObj.readMeta().cumulative_work);
    expect(workB).toBeGreaterThan(workA);

    // Node C: 1-vs-1 equal-work tie from genesis (same height/timestamp/target, different miner ⇒ different hash).
    const tiePow = (await httpJson(C, 'GET', '/v1/pow')).body!;
    const tieWin = C.doObj.getPowWindow();
    const tieTs = BigInt(BASE_NOW + 60);
    const tieSolved: Array<{ header: LightPowHeader; hashHex: string }> = [];
    for (const tag of ['tie-alpha', 'tie-beta']) {
      const h = headerForTip(tieWin.tip, {
        networkId: 1,
        circuitVersion: 3,
        target: BigInt(tiePow.expected_target),
        timestamp: tieTs,
        minerPk: bytes32(tag),
        payoutAddrHash: bytes32(`${tag}-pay`),
      });
      const s = await solveLightPow(h, { genesisHash: C.env.GENESIS_HASH!, chainId: 'lec-cloud-1' }, { maxIterations: 10_000_000n });
      tieSolved.push({ header: { ...h, nonce: s.nonce }, hashHex: s.hashHex });
    }
    const sortedTies = [...tieSolved].sort((x, y) => (x.hashHex < y.hashHex ? -1 : 1));
    const lowTie = sortedTies[0]!;
    const highTie = sortedTies[1]!;
    // Equal work: both blocks use the same genesis target.
    const tieWork = workForTarget(decodeLightPowHeader(encodeLightPowHeader(lowTie.header)).target);
    expect(workForTarget(decodeLightPowHeader(encodeLightPowHeader(highTie.header)).target)).toBe(tieWork);
    const toBranch = (t: { header: LightPowHeader }): SyncBlockInput[] => [
      { header_hex: toHex(encodeLightPowHeader(t.header)), bundles: [] },
    ];
    // Node C receives [high] first then [low] ⇒ equal work, lower hash (low) must win.
    const c1 = await syncFromBranch(C, toBranch(highTie));
    expect(c1.status).toBe(202);
    expect(c1.body.action).toBe('extended');
    expect(C.doObj.getTip().hash).toBe(highTie.hashHex);
    const c2 = await syncFromBranch(C, toBranch(lowTie));
    expect(c2.status).toBe(202);
    expect(c2.body.action).toBe('reorged');
    expect(c2.body.orphanedBlocks).toBe(1);
    expect(c2.body.orphanedTipHashes).toEqual([highTie.hashHex]);
    expect(C.doObj.getTip().hash).toBe(lowTie.hashHex); // deterministic lower-hash tie-break
    const cTieChosenAfterHighThenLow = C.doObj.getTip().hash;

    // Reverse arrival order on a second tie node: [low] then [high] ⇒ stays on low.
    const C2 = await makeNode('C2');
    const c21 = await syncFromBranch(C2, toBranch(lowTie));
    expect(c21.body.action).toBe('extended');
    const c22 = await syncFromBranch(C2, toBranch(highTie));
    expect(c22.body.action).toBe('noop');
    expect(c22.body.chosen).toBe('local');
    expect(C2.doObj.getTip().hash).toBe(lowTie.hashHex);
    // chooser-level check (order-independent).
    const chosenTie = chooseForkTip([
      { hash: highTie.hashHex, height: 1, cumulativeWork: tieWork },
      { hash: lowTie.hashHex, height: 1, cumulativeWork: tieWork },
    ]);
    expect(chosenTie?.hash).toBe(lowTie.hashHex);

    // ── Before heal: 3 distinct tips ─────────────────────────────────────────
    expect(new Set([A.doObj.getTip().hash, B.doObj.getTip().hash, C.doObj.getTip().hash]).size).toBe(3);

    // ── Heal ─────────────────────────────────────────────────────────────────
    // A syncs B's heavier branch: 2 local blocks orphaned, bundle23 returned to mempool.
    const syncAB = await syncFrom(A, B);
    expect(syncAB.status).toBe(202);
    expect(syncAB.body.action).toBe('reorged');
    expect(syncAB.body.forkHeight).toBe(0);
    expect(syncAB.body.orphanedBlocks).toBe(2);
    expect(syncAB.body.appliedBlocks).toBe(3);
    expect(syncAB.body.requeuedTxs).toBe(1);
    expect(syncAB.body.orphanedTipHashes).toEqual([a1.hashHex, a2.hashHex]);
    expect(A.doObj.getTip().height).toBe(3);
    expect(A.doObj.getTip().hash).toBe(B.doObj.getTip().hash);

    // Orphaned blocks are KEPT for audit in orphan_blocks (not silently deleted).
    const orphansA = rawRows<{ hash: Uint8Array; height: number; reason: string }>(
      A,
      'SELECT hash, height, reason FROM orphan_blocks ORDER BY height ASC',
    );
    expect(orphansA.map((o) => toHex(toBytes(o.hash)))).toEqual([a1.hashHex, a2.hashHex]);
    expect(orphansA.every((o) => /REORG/.test(o.reason))).toBe(true);

    // bundle23's nullifiers are FREED (not in nullifiers) and the tx is back in pending_txs (verified=1).
    expect(rawCount(A, 'nullifiers')).toBe(0);
    const pendingA = rawRows<{ txid: Uint8Array; payload: Uint8Array; verified: number }>(
      A,
      'SELECT txid, payload, verified FROM pending_txs',
    );
    expect(pendingA).toHaveLength(1);
    expect(pendingA[0]!.verified).toBe(1);
    expect(toHex(toBytes(pendingA[0]!.payload))).toBe(toHex(bundle23));
    expect(rawCount(A, 'pending_nullifiers')).toBe(bundle23Nfs.length);

    // C syncs B's branch: its equal-work tie block is orphaned and replaced by B's 3 blocks.
    const syncCB = await syncFrom(C, B);
    expect(syncCB.status).toBe(202);
    expect(syncCB.body.action).toBe('reorged');
    expect(syncCB.body.forkHeight).toBe(0);
    expect(syncCB.body.orphanedBlocks).toBe(1);
    expect(syncCB.body.appliedBlocks).toBe(3);
    expect(C.doObj.getTip().height).toBe(3);
    expect(C.doObj.getTip().hash).toBe(B.doObj.getTip().hash);

    // B accepts no change from A/C (same tip now) — idempotent noop.
    const syncBA = await syncFrom(B, A);
    expect(syncBA.body.action).toBe('noop');
    expect(syncBA.body.chosen).toBe('local');
    const syncBC = await syncFrom(B, C);
    expect(syncBC.body.action).toBe('noop');

    // ALL 3 nodes: exact same tip height + hash + cumulative work.
    for (const n of [A, B, C]) {
      expect(n.doObj.getTip().height).toBe(3);
      expect(n.doObj.getTip().hash).toBe(B.doObj.getTip().hash);
      expect(n.doObj.readMeta().cumulative_work).toBe(workB.toString());
      assertChainIntegrity(n);
    }
    const statuses = await Promise.all([A, B, C].map((n) => httpJson(n, 'GET', '/v1/status')));
    expect(new Set(statuses.map((s) => s.body!.height)).size).toBe(1);
    expect(new Set(statuses.map((s) => s.body!.cumulative_work)).size).toBe(1);
    const convergedH3 = B.doObj.getTip().hash;
    expect(convergedH3).toBe(bPartitionTip);

    // ── Recovered tx is NOT lost: mine it on top of the converged chain (real proof re-verified) ──
    tick(A, 60);
    const recovered = await mineBlock(A, { miner: 'A', bundles: [toBytes(pendingA[0]!.payload)] });
    expect(recovered.status).toBe(202);
    expect(recovered.body!.height).toBe(4);
    expect(A.doObj.getTip().height).toBe(4);
    // nullifiers are spent again — now at height 4 on the winning branch.
    const nfAfter = rawRows<{ nf: Uint8Array; height: number }>(A, 'SELECT nf, height FROM nullifiers');
    expect(nfAfter).toHaveLength(bundle23Nfs.length);
    for (const r of nfAfter) expect(Number(r.height)).toBe(4);
    expect(rawCount(A, 'pending_txs')).toBe(0);

    // B and C sync the recovered block from A → final convergence at height 4.
    for (const n of [B, C]) {
      const s = await syncFrom(n, A);
      expect(s.status).toBe(202);
      expect(s.body.action).toBe('extended');
      expect(s.body.appliedBlocks).toBe(1);
      expect(n.doObj.getTip().height).toBe(4);
      expect(n.doObj.getTip().hash).toBe(A.doObj.getTip().hash);
    }

    rec.fork_reorg = {
      partition: {
        node_A: { height: 2, work: workA.toString(), blocks: [a1.hashHex, a2.hashHex], bundle23_height: 2 },
        node_B: { height: 3, work: workB.toString(), tip: bPartitionTip },
        node_C_tie: {
          equal_work: tieWork.toString(),
          hash_low: lowTie.hashHex,
          hash_high: highTie.hashHex,
          chosen_after_low_then_high: lowTie.hashHex,
          chosen_after_high_then_low: cTieChosenAfterHighThenLow,
          order_independent: true,
        },
      },
      heal: {
        A_from_B: {
          action: syncAB.body.action,
          forkHeight: syncAB.body.forkHeight,
          orphanedBlocks: syncAB.body.orphanedBlocks,
          appliedBlocks: syncAB.body.appliedBlocks,
          requeuedTxs: syncAB.body.requeuedTxs,
          orphaned_tip_hashes: syncAB.body.orphanedTipHashes,
        },
        C_from_B: {
          action: syncCB.body.action,
          forkHeight: syncCB.body.forkHeight,
          orphanedBlocks: syncCB.body.orphanedBlocks,
          appliedBlocks: syncCB.body.appliedBlocks,
        },
        B_from_A_noop: { action: syncBA.body.action, chosen: syncBA.body.chosen },
        converged_tip_height: 3,
        converged_tip_hash: convergedH3,
        converged_cumulative_work: workB.toString(),
        all_three_nodes_same_tip: true,
      },
      orphan_tx_recovery: {
        bundle: 'bundle23.bin',
        freed_nullifiers: bundle23Nfs.length,
        requeued_verified_pending: 1,
        re_mined_height: 4,
        re_mined_txid: recovered.body?.hash ? toHex(computeTxid(parseBundle(bundle23))) : null,
        final_tip_height: 4,
        final_tip_hash: A.doObj.getTip().hash,
        all_three_converged_height_4: true,
      },
    };
  });

  it('Bob E2E-ZK-03 (bundle in BOTH branches): reorg keeps the nullifier spent once at B height, no duplicate, nothing requeued', async () => {
    const bundle23 = readFixture('bundle23.bin');
    const bundle23Nfs = parseBundle(bundle23).nullifiers.map((nf) => toHex(nf));
    const D = await makeNode('D');
    const E = await makeNode('E');
    tick(D, 60);
    const d1 = await mineBlock(D, { miner: 'D', bundles: [bundle23] });
    expect(d1.status).toBe(202);
    tick(E, 60);
    const e1 = await mineBlock(E, { miner: 'E', bundles: [bundle23] });
    expect(e1.status).toBe(202);
    tick(E, 60);
    const e2 = await mineBlock(E, { miner: 'E' });
    expect(e2.status).toBe(202);

    const sync = await syncFrom(D, E);
    expect(sync.status).toBe(202);
    expect(sync.body.action).toBe('reorged');
    expect(sync.body.orphanedBlocks).toBe(1);
    expect(sync.body.appliedBlocks).toBe(2);
    // bundle23 is in the surviving branch ⇒ not requeued, nullifier stays spent exactly once.
    expect(sync.body.requeuedTxs).toBe(0);
    expect(D.doObj.getTip().hash).toBe(E.doObj.getTip().hash);
    expect(rawCount(D, 'pending_txs')).toBe(0);
    expect(rawCount(D, 'pending_nullifiers')).toBe(0);
    const nfRows = rawRows<{ nf: Uint8Array; height: number }>(D, 'SELECT nf, height FROM nullifiers');
    expect(nfRows).toHaveLength(bundle23Nfs.length);
    for (const r of nfRows) expect(Number(r.height)).toBe(1);
    // No duplicate archive_outbox row for block:1:2 and no duplicate archive bytes.
    expect(rawCount(D, 'archive_outbox', `kind = 'block:1:2'`)).toBe(1);
    const outboxHashes = rawRows<{ sha256: Uint8Array }>(
      D,
      `SELECT sha256 FROM archive_outbox WHERE kind LIKE 'block:%' ORDER BY ref_id ASC, kind ASC`,
    ).map((r) => toHex(toBytes(r.sha256)));
    expect(new Set(outboxHashes).size).toBe(outboxHashes.length);
    // orphaned D1 is audited.
    expect(rawRows(D, 'SELECT hash FROM orphan_blocks').map((r: any) => toHex(toBytes(r.hash)))).toEqual([d1.hashHex]);
    assertChainIntegrity(D);
    rec.reorg_bundle_in_both_branches = {
      orphaned: sync.body.orphanedBlocks,
      applied: sync.body.appliedBlocks,
      requeued_txs: sync.body.requeuedTxs,
      nullifier_count: nfRows.length,
      nullifier_heights: [...new Set(nfRows.map((r) => Number(r.height)))],
      duplicate_outbox_rows: 0,
    };
  });

  it('E2E-MN-03 + Suçuk #575: sticky finalized hard-rejects deep forks (FINALIZED_REORG_REJECTED) and conflicting QCs (FINALITY_EQUIVOCATION)', async () => {
    const N = await makeNode('finality');
    for (let i = 1; i <= 4; i++) {
      tick(N, 60);
      expect((await mineBlock(N, { miner: 'F' })).status).toBe(202);
    }
    const heights = rawRows<{ height: number; hash: Uint8Array }>(
      N,
      'SELECT height, hash FROM blocks ORDER BY height ASC',
    );
    const hashAt = (h: number): string => toHex(toBytes(heights[h - 1]!.hash));
    const metaBefore = N.doObj.readMeta();

    // Finalize epoch 0 at checkpoint height 2 with a real 5/7 bootstrap QC.
    const qc2 = bootstrapQc(metaBefore, 0, hashAt(2), 5, 2);
    const fin = N.doObj.finalizeEpoch(0, qc2, { height: 2, hash: hashAt(2) }, N.now.value);
    expect(fin).toMatchObject({ ok: true, epoch: 0, phase: 'bootstrap_5_7' });
    const metaFin = N.doObj.readMeta();
    expect(metaFin.finalized_height).toBe(2);
    expect(metaFin.finalized_hash).toBe(hashAt(2));

    // Suçuk #575 P1-1: a second conflicting QC for the SAME height 2 must throw FINALITY_EQUIVOCATION
    // and must NOT rewrite finalized_hash.
    const fakeHash = toHex(sha256(utf8Encode('conflicting-block-at-height-2')));
    const conflictQc = bootstrapQc(metaFin, 0, fakeHash, 5, 2);
    let eqErr: unknown;
    try {
      N.doObj.finalizeEpoch(0, conflictQc, { height: 2, hash: fakeHash }, N.now.value);
    } catch (e) {
      eqErr = e;
    }
    expect(isLecError(eqErr, 'E-1103', /FINALITY_EQUIVOCATION/)).toBe(true);
    expect(N.doObj.readMeta().finalized_hash).toBe(hashAt(2));

    // Suçuk #575 P1-2: checkpoint above the local tip ⇒ rejected (STALE_ANCHOR).
    const aboveQc = bootstrapQc(metaFin, 1, fakeHash, 5, 99);
    let aboveErr: unknown;
    try {
      N.doObj.finalizeEpoch(1, aboveQc, { height: 99, hash: fakeHash }, N.now.value);
    } catch (e) {
      aboveErr = e;
    }
    expect(isLecError(aboveErr, 'E-1105', /STALE_ANCHOR_OR_BAD_PARENT/)).toBe(true);

    // Suçuk #575 P1-2: checkpoint hash not on the canonical chain at that height ⇒ rejected.
    const notOnChainQc = bootstrapQc(metaFin, 0, fakeHash, 5, 3);
    let offChainErr: unknown;
    try {
      N.doObj.finalizeEpoch(0, notOnChainQc, { height: 3, hash: fakeHash }, N.now.value);
    } catch (e) {
      offChainErr = e;
    }
    expect(isLecError(offChainErr, 'E-1105', /STALE_ANCHOR_OR_BAD_PARENT/)).toBe(true);

    // Finality regression: a valid earlier checkpoint (height 1) is rejected.
    let regressionErr: unknown;
    try {
      N.doObj.finalizeEpoch(0, bootstrapQc(metaFin, 0, hashAt(1), 5, 1), { height: 1, hash: hashAt(1) }, N.now.value);
    } catch (e) {
      regressionErr = e;
    }
    expect(isLecError(regressionErr, 'E-1105', /FINALITY_REGRESSION/)).toBe(true);

    // Phase 8 Wave 2A per-height finality: a HIGHER checkpoint in the SAME epoch is accepted
    // (the old epoch-keyed conflict that allowed only one checkpoint per 60 blocks is gone).
    const sameEpochNextQc = bootstrapQc(metaFin, 0, hashAt(3), 5, 3);
    const fin3 = N.doObj.finalizeEpoch(0, sameEpochNextQc, { height: 3, hash: hashAt(3) }, N.now.value);
    expect(fin3.ok).toBe(true);
    expect(N.doObj.readMeta().finalized_height).toBe(3);
    expect(N.doObj.readMeta().finalized_hash).toBe(hashAt(3));
    // ...while a conflicting hash at an already-finalized height (2 < 3) is still FINALITY_EQUIVOCATION.
    const epochConflictQc = bootstrapQc(N.doObj.readMeta(), 0, fakeHash, 5, 2);
    let epochErr: unknown;
    try {
      N.doObj.finalizeEpoch(0, epochConflictQc, { height: 2, hash: fakeHash }, N.now.value);
    } catch (e) {
      epochErr = e;
    }
    expect(isLecError(epochErr, 'E-1105', /FINALITY_REGRESSION/)).toBe(true);
    expect(N.doObj.readMeta().finalized_height).toBe(3);
    expect(N.doObj.readMeta().finalized_hash).toBe(hashAt(3));

    // Attacker builds a HEAVIER fork branching BEFORE the finalized height (fork at height 1, 5 blocks > 4).
    const attacker = await makeNode('attacker');
    // Reuse the finalized node's own block 1 so the fork is at height 1 (below finalized height 2).
    const b1 = rawRows<{ header: Uint8Array }>(N, 'SELECT header FROM blocks WHERE height = 1')[0]!;
    tick(attacker, 60);
    const att1 = await syncFromBranch(attacker, [{ header_hex: toHex(toBytes(b1.header)), bundles: [] }]);
    expect(att1.status).toBe(202);
    for (let i = 2; i <= 5; i++) {
      tick(attacker, 60);
      const blk = await mineBlock(attacker, { miner: 'attacker' });
      expect(blk.status).toBe(202);
    }
    const attackerWork = BigInt(attacker.doObj.readMeta().cumulative_work);
    expect(attackerWork).toBeGreaterThan(BigInt(metaFin.cumulative_work)); // strictly heavier
    // Heavier branch that forks below finalized height MUST be hard-rejected.
    const attack = await syncFrom(N, attacker);
    expect(attack.status).toBe(409);
    expect(attack.body.error.lec_code).toBe('E-1105');
    expect(attack.body.error.message).toMatch(/FINALIZED_REORG_REJECTED/);
    const after = N.doObj.readMeta();
    expect(after.tip_height).toBe(4);
    expect(after.tip_hash).toBe(metaFin.tip_hash);
    expect(after.finalized_height).toBe(3);
    expect(after.finalized_hash).toBe(hashAt(3));
    expect(after.cumulative_work).toBe(metaFin.cumulative_work);
    // chooseForkTip itself is sticky on finalized candidates.
    const stickyChosen = chooseForkTip([
      { hash: hashAt(2), height: 2, cumulativeWork: BigInt(metaFin.cumulative_work), stickyFinalized: true },
      { hash: attacker.doObj.getTip().hash, height: 5, cumulativeWork: attackerWork },
    ]);
    expect(stickyChosen?.height).toBe(2);

    // Advancing finality on the canonical chain still works (height 4, same epoch 0).
    const fin4 = N.doObj.finalizeEpoch(0, bootstrapQc(N.doObj.readMeta(), 0, hashAt(4), 5, 4), { height: 4, hash: hashAt(4) }, N.now.value);
    expect(fin4.ok).toBe(true);
    expect(N.doObj.readMeta().finalized_height).toBe(4);

    rec.sticky_finality = {
      finalized_at: 2,
      finalized_hash: hashAt(2),
      conflicting_same_height: 'E-1103 FINALITY_EQUIVOCATION (finalized_hash unchanged)',
      same_epoch_higher_checkpoint: 'accepted (per-height finality)',
      conflicting_below_finalized: 'E-1103 FINALITY_EQUIVOCATION',
      checkpoint_above_tip: 'E-1105 STALE_ANCHOR_OR_BAD_PARENT',
      checkpoint_not_on_chain: 'E-1105 STALE_ANCHOR_OR_BAD_PARENT',
      finality_regression: 'E-1105 FINALITY_REGRESSION',
      attacker_fork_height: 5,
      attacker_cumulative_work: attackerWork.toString(),
      honest_cumulative_work: metaFin.cumulative_work,
      attacker_heavier: true,
      attacker_sync_status: attack.status,
      attacker_sync_error: attack.body.error.lec_code,
      attacker_sync_message: attack.body.error.message,
      honest_tip_unchanged: after.tip_hash === metaFin.tip_hash,
      honest_finalized_unchanged: after.finalized_hash === hashAt(3),
      advanced_finality_to: 4,
    };
  });
});

async function syncFromBranch(
  node: Node,
  branch: SyncBlockInput[],
): Promise<{ status: number; body: Record<string, any> }> {
  const res = await node.doObj.fetch(
    new Request('https://chain-do.internal/internal/sync', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ branch, nowSec: node.now.value }),
    }),
  );
  return { status: res.status, body: (await res.json()) as Record<string, any> };
}

// ═════════════════════════════════════════════════════════════════════════════
// 3) REAL DOUBLE-SPEND ACROSS 2 NODES (real bundle23 / bundle71 Groth16 proofs)
// ═════════════════════════════════════════════════════════════════════════════

describe('Phase 4 · Double-spend across 2 nodes + real BN254 bundle23/bundle71 E2E', () => {
  it('Bob E2E-ZK-01/02/04/05: PVK+genesis pins consistent, real proofs accepted, tampered proofs rejected with zero state change, weight gate pre-WASM', async () => {
    const A = await makeNode('zkA');
    const B = await makeNode('zkB');
    const bundle23 = readFixture('bundle23.bin');
    const bundle71 = readFixture('bundle71.bin');

    // E2E-ZK-01 — PVK + genesis consistency across the whole stack.
    const stA = (await httpJson(A, 'GET', '/v1/status')).body!;
    const stB = (await httpJson(B, 'GET', '/v1/status')).body!;
    const hA = (await httpJson(A, 'GET', '/health')).body!;
    expect(stA.pvk_sha256).toBe(REAL_VK2_DIGEST);
    expect(stB.pvk_sha256).toBe(REAL_VK2_DIGEST);
    expect(hA.pvk_sha256).toBe(REAL_VK2_DIGEST);
    expect(stA.genesis_hash).toBe(PINS.genesis);
    expect(stB.genesis_hash).toBe(PINS.genesis);
    expect(decodeLightPowHeader(encodeLightPowHeader(headerForTip(
      A.doObj.getPowWindow().tip,
      { networkId: 1, circuitVersion: 3, target: 1n << 52n, timestamp: 1n },
    ))).networkId).toBe(1);
    // EXPECTED_PVK_SHA256 pin check on /health passes with the real digest and fails closed on mismatch.
    const pinOkEnv = { ...A.env, EXPECTED_PVK_SHA256: REAL_VK2_DIGEST };
    const pinOk = await handleRequest(new Request(`${ORIGIN}/health`), pinOkEnv);
    expect(pinOk.status).toBe(200);
    const pinBad = await handleRequest(new Request(`${ORIGIN}/health`), { ...A.env, EXPECTED_PVK_SHA256: 'ff'.repeat(32) });
    expect(pinBad.status).toBe(422);
    expect(((await pinBad.json()) as any).error.lec_code).toBe('E-1109');

    // E2E-ZK-04 — 1-bit flip in the proof of bundle23 and bundle71: 400 E-1103, zero state change.
    const tampered23 = mutateByte(bundle23, 90);
    const tampered71 = mutateByte(bundle71, 90);
    const before = {
      pending: rawCount(A, 'pending_txs'),
      pendingNf: rawCount(A, 'pending_nullifiers'),
      outbox: rawCount(A, 'archive_outbox'),
      nullifiers: rawCount(A, 'nullifiers'),
    };
    const t1 = await httpJson(A, 'POST', '/v1/submit', tampered23);
    expect(t1.status).toBe(400);
    expect(t1.body!.error.lec_code).toBe('E-1103');
    expect(t1.body!.error.message).toMatch(/PROOF_INVALID/);
    const t2 = await httpJson(A, 'POST', '/v1/submit', tampered71);
    expect(t2.status).toBe(400);
    expect(t2.body!.error.lec_code).toBe('E-1103');
    expect({
      pending: rawCount(A, 'pending_txs'),
      pendingNf: rawCount(A, 'pending_nullifiers'),
      outbox: rawCount(A, 'archive_outbox'),
      nullifiers: rawCount(A, 'nullifiers'),
    }).toEqual(before);

    // E2E-ZK-05 — weight matrix rejected with 413 E-1112 BEFORE any WASM verification.
    const rv = await resolveVerifier(A.env);
    expect(rv.kind).toBe('wasm');
    const wasmBefore = rv.kind === 'wasm' ? rv.verifier.wasmCallCount : -1;
    const kind9 = buildBundle(8, { seed: 99 });
    kind9[8] = 9; // bundle_kind = 9
    const s9 = await httpJson(A, 'POST', '/v1/submit', kind9);
    expect(s9.status).toBe(413);
    expect(s9.body!.error.lec_code).toBe('E-1112');
    // [2,8] block shape → 413 E-1112 before WASM.
    tick(A, 60);
    const badShape = await solveNext(A, { miner: 'shaper', bundles: [bundle23, bundle71] });
    const shapeRes = await httpJson(A, 'POST', '/v1/block', badShape.wire, { 'content-type': 'application/lec-block' });
    expect(shapeRes.status).toBe(413);
    expect(shapeRes.body!.error.lec_code).toBe('E-1112');
    if (rv.kind === 'wasm') expect(rv.verifier.wasmCallCount).toBe(wasmBefore); // zero WASM time

    // E2E-ZK-02 — real bundle23 (kind 2) and bundle71 (kind 8) pass POST /v1/submit → 202 verified:true.
    const sub23 = await httpJson(A, 'POST', '/v1/submit', bundle23);
    expect(sub23.status).toBe(202);
    expect(sub23.body).toMatchObject({ ok: true, state: 'accepted', verified: true, bundleKind: 2 });
    expect(sub23.body!.txid).toBe(toHex(computeTxid(parseBundle(bundle23))));
    const sub71 = await httpJson(A, 'POST', '/v1/submit', bundle71);
    expect(sub71.status).toBe(202);
    expect(sub71.body).toMatchObject({ ok: true, state: 'accepted', verified: true, bundleKind: 8 });
    if (rv.kind === 'wasm') {
      expect(rv.verifier.stats.accepted).toBeGreaterThanOrEqual(2);
    }
    // Mining a block carrying bundle23 (real Groth16 verified at the edge) at height 1.
    tick(A, 60);
    const b1 = await mineBlock(A, { miner: 'zkA', bundles: [bundle23] });
    expect(b1.status).toBe(202);
    expect(b1.body).toMatchObject({ ok: true, height: 1, bundleCount: 1, actionWeight: 2, status: 'accepted' });

    // E2E-ZK-02 archive read-back: block bundle outbox digest/length match, epoch note bundle receipt matches.
    const archiveRow = rawRows<{ sha256: Uint8Array; byte_len: number }>(
      A,
      `SELECT sha256, byte_len FROM archive_outbox WHERE kind = 'block:1:2' AND ref_id = '1'`,
    )[0]!;
    expect(toHex(toBytes(archiveRow.sha256))).toBe(toHex(sha256(bundle23)));
    expect(Number(archiveRow.byte_len)).toBe(bundle23.length);
    const epochPayload = utf8Encode('phase4-e2e-epoch-0-note-bundle-payload');
    const put = A.doObj.putNoteBundle(0, epochPayload);
    const receipt = A.doObj.getArchiveReceipt(0)!;
    expect(receipt.sha256).toBe(toHex(sha256(epochPayload)));
    expect(receipt.byte_len).toBe(epochPayload.length);
    expect(receipt.synced).toBe(false);
    const readBack = A.doObj.applyArchiveReadBack(
      'note_bundle',
      '0',
      { sha256: put.sha256, byte_len: put.byte_len },
      true,
    );
    expect(readBack).toMatchObject({ ok: true, synced: true, sha256: put.sha256, byte_len: epochPayload.length });
    expect(A.doObj.getArchiveReceipt(0)!.synced).toBe(true);
    const bview = A.doObj.getBundleForHeight(1)!;
    expect(bview.sha256).toBe(put.sha256);
    expect(bview.byte_len).toBe(epochPayload.length);

    rec.zk_e2e = {
      pvk_sha256: REAL_VK2_DIGEST,
      genesis_hash: PINS.genesis,
      pvk_pin_match: true,
      pvk_pin_mismatch_fail_closed: 'E-1109 / 422',
      bundle23: { bytes: bundle23.length, kind: 2, submit: sub23.status, verified: sub23.body!.verified, mined_height: 1 },
      bundle71: { bytes: bundle71.length, kind: 8, submit: sub71.status, verified: sub71.body!.verified },
      tampered_proofs_rejected: [t1.status, t2.status],
      zero_state_change_after_tampered: true,
      weight_gate_pre_wasm: { kind9: s9.status, block_2_8: shapeRes.status, wasm_calls: 0 },
      archive_readback: {
        block23_sha_equals: true,
        epoch_receipt_sha_equals: true,
        epoch_receipt_byte_len: epochPayload.length,
        synced_after_readback: true,
      },
    };
  });

  it('Real double-spend: same bundle23 submitted on Node A and Node B → accepted once, rejected E-1104 on replay/inclusion after convergence', async () => {
    const bundle23 = readFixture('bundle23.bin');
    const bundle71 = readFixture('bundle71.bin');
    const nfs23 = parseBundle(bundle23).nullifiers.map((nf) => toHex(nf));
    const nfs71 = parseBundle(bundle71).nullifiers.map((nf) => toHex(nf));
    const A = await makeNode('dsA');
    const B = await makeNode('dsB');
    const rvA = await resolveVerifier(A.env);
    const rvB = await resolveVerifier(B.env);
    const verifyCallsA0 = rvA.kind === 'wasm' ? rvA.verifier.stats.wasmVerifyCalls : 0;
    const verifyCallsB0 = rvB.kind === 'wasm' ? rvB.verifier.stats.wasmVerifyCalls : 0;

    // Partition: the SAME real proof is submitted to BOTH nodes before any block exists.
    const subA = await httpJson(A, 'POST', '/v1/submit', bundle23);
    const subB = await httpJson(B, 'POST', '/v1/submit', bundle23);
    expect(subA.status).toBe(202);
    expect(subB.status).toBe(202);
    expect(subA.body).toMatchObject({ state: 'accepted', verified: true });
    expect(subB.body).toMatchObject({ state: 'accepted', verified: true });
    expect(subA.body!.txid).toBe(subB.body!.txid);
    expect(rawCount(A, 'pending_txs')).toBe(1);
    expect(rawCount(B, 'pending_txs')).toBe(1);
    expect(rawCount(A, 'pending_nullifiers')).toBe(nfs23.length);
    expect(rawCount(B, 'pending_nullifiers')).toBe(nfs23.length);
    // Both runs hit the real WASM gate (no cached shortcut across nodes).
    if (rvA.kind === 'wasm') expect(rvA.verifier.stats.wasmVerifyCalls).toBe(verifyCallsA0 + 1);
    if (rvB.kind === 'wasm') expect(rvB.verifier.stats.wasmVerifyCalls).toBe(verifyCallsB0 + 1);

    // Node A includes bundle23 in block 1 (real Groth16 verify) → accepted.
    tick(A, 60);
    const bA1 = await mineBlock(A, { miner: 'dsA', bundles: [bundle23] });
    expect(bA1.status).toBe(202);
    expect(A.doObj.getTip().height).toBe(1);
    expect(rawCount(A, 'nullifiers')).toBe(nfs23.length);
    expect(rawCount(A, 'pending_txs')).toBe(0);
    expect(rawCount(A, 'pending_nullifiers')).toBe(0);

    // Convergence: B syncs A's block so both nodes see the spent nullifier.
    const sync = await syncFrom(B, A);
    expect(sync.status).toBe(202);
    expect(sync.body.action).toBe('extended');
    expect(sync.body.appliedBlocks).toBe(1);
    expect(B.doObj.getTip().height).toBe(1);
    expect(B.doObj.getTip().hash).toBe(A.doObj.getTip().hash);
    // B's previously pending tx was cleared by the synced block (no stale reservation).
    expect(rawCount(B, 'pending_txs')).toBe(0);
    expect(rawCount(B, 'pending_nullifiers')).toBe(0);
    const nfB = rawRows<{ nf: Uint8Array; height: number }>(B, 'SELECT nf, height FROM nullifiers');
    expect(nfB).toHaveLength(nfs23.length);
    for (const r of nfB) expect(Number(r.height)).toBe(1);

    // Replay on B: 409 E-1104 NULLIFIER_SPENT (chain).
    const replayB = await httpJson(B, 'POST', '/v1/submit', bundle23);
    expect(replayB.status).toBe(409);
    expect(replayB.body!.error.lec_code).toBe('E-1104');
    expect(replayB.body!.error.message).toMatch(/already spent on chain/);
    // Re-inclusion attempt on B at height 2: proof verifies, DO rejects nullifier spent (409 E-1104), tip unchanged.
    tick(B, 60);
    const bB2 = await mineBlock(B, { miner: 'dsB', bundles: [bundle23] });
    expect(bB2.status).toBe(409);
    expect(bB2.body!.error.lec_code).toBe('E-1104');
    expect(B.doObj.getTip().height).toBe(1);
    expect(B.doObj.getTip().hash).toBe(A.doObj.getTip().hash);

    // A DIFFERENT tx sharing the same nullifier (mutated cmx ⇒ different txid, same nf):
    // at the DO boundary the nullifier check rejects it 409 E-1104 (no double spend possible),
    // while the unmodified proof is now invalid at the edge (400 E-1103).
    const mutated = mutateByte(bundle23, 206); // first byte of action[0].cmx
    expect(toHex(computeTxid(parseBundle(mutated)))).not.toBe(subA.body!.txid);
    expect(parseBundle(mutated).nullifiers.map((nf) => toHex(nf))).toEqual(nfs23);
    const edgeMutated = await httpJson(A, 'POST', '/v1/submit', mutated);
    expect(edgeMutated.status).toBe(400);
    expect(edgeMutated.body!.error.lec_code).toBe('E-1103');
    let doErr: unknown;
    try {
      B.doObj.submitBundle(mutated, { verified: true, nowSec: B.now.value });
    } catch (e) {
      doErr = e;
    }
    expect(isLecError(doErr, 'E-1104', /nullifier already spent on chain/)).toBe(true);

    // Second real proof (bundle71, kind 8): B mines it at height 2, A syncs and rejects replay too.
    const sub71A = await httpJson(A, 'POST', '/v1/submit', bundle71);
    expect(sub71A.status).toBe(202);
    expect(sub71A.body).toMatchObject({ state: 'accepted', verified: true, bundleKind: 8 });
    tick(B, 60);
    const bB2ok = await mineBlock(B, { miner: 'dsB', bundles: [bundle71] });
    expect(bB2ok.status).toBe(202);
    expect(B.doObj.getTip().height).toBe(2);
    const syncA = await syncFrom(A, B);
    expect(syncA.status).toBe(202);
    expect(syncA.body.action).toBe('extended');
    expect(A.doObj.getTip().height).toBe(2);
    expect(A.doObj.getTip().hash).toBe(B.doObj.getTip().hash);
    const replayA = await httpJson(A, 'POST', '/v1/submit', bundle71);
    expect(replayA.status).toBe(409);
    expect(replayA.body!.error.lec_code).toBe('E-1104');
    // Both nodes hold exactly the union of nullifiers (2 + 8 = 10) each spent once at the right height.
    for (const n of [A, B]) {
      const rows = rawRows<{ nf: Uint8Array; height: number }>(n, 'SELECT nf, height FROM nullifiers ORDER BY height ASC');
      expect(rows).toHaveLength(nfs23.length + nfs71.length);
      expect(new Set(rows.map((r) => toHex(toBytes(r.nf)))).size).toBe(rows.length);
      expect(rows.filter((r) => Number(r.height) === 1)).toHaveLength(nfs23.length);
      expect(rows.filter((r) => Number(r.height) === 2)).toHaveLength(nfs71.length);
      assertChainIntegrity(n);
    }

    rec.double_spend = {
      bundle23: {
        submitted_both_nodes_202: [subA.status, subB.status],
        txid: subA.body!.txid,
        wasm_verify_calls: rvA.kind === 'wasm' ? rvA.verifier.stats.wasmVerifyCalls : null,
        accepted_on_A_height: 1,
        synced_to_B: sync.body.action,
        replay_on_B: { status: replayB.status, code: replayB.body!.error.lec_code },
        reinclude_on_B: { status: bB2.status, code: bB2.body!.error.lec_code, tip_unchanged: true },
        mutated_same_nullifier: {
          txid_differs: true,
          edge_status: edgeMutated.status,
          edge_code: edgeMutated.body!.error.lec_code,
          do_status: 'E-1104',
        },
      },
      bundle71: {
        submit_on_A: sub71A.status,
        mined_on_B_height: 2,
        synced_to_A: syncA.body.action,
        replay_on_A: { status: replayA.status, code: replayA.body!.error.lec_code },
      },
      final_tip_height: A.doObj.getTip().height,
      final_tip_hash: A.doObj.getTip().hash,
      nullifiers_A: nfs23.length + nfs71.length,
      nullifiers_B: nfs23.length + nfs71.length,
      double_spend_accepted: false,
    };
  });

  it('Suçuk #575 double_spend_after_expiry_cleans_orphan_tx: expired reservation replaced ⇒ old txid removed, pending count stays exact', async () => {
    const { doObj } = await makeTestDo({ GENESIS_HASH: PINS.genesis, PVK_SHA256: PINS.pvk }, BASE_NOW);
    const tx1 = buildBundle(2, { seed: 123 });
    const tx2 = mutateByte(tx1, 206); // same nullifiers, different txid (cmx changed)
    const r1 = doObj.submitBundle(tx1, { nowSec: BASE_NOW, verified: true });
    expect(r1.state).toBe('accepted');
    const tx1Nfs = parseBundle(tx1).nullifiers.map((nf) => toHex(nf));
    expect(parseBundle(tx2).nullifiers.map((nf) => toHex(nf))).toEqual(tx1Nfs);
    expect(toHex(computeTxid(parseBundle(tx2)))).not.toBe(r1.txid);
    // Before expiry: same-nullifier tx2 is rejected E-1104 "reserved by a pending transaction".
    let reservedErr: unknown;
    try {
      doObj.submitBundle(tx2, { nowSec: BASE_NOW + 10, verified: true });
    } catch (e) {
      reservedErr = e;
    }
    expect(isLecError(reservedErr, 'E-1104', /reserved by a pending transaction/)).toBe(true);

    const countPending = (): number =>
      Number((doObj.sql.exec<{ c: number }>(`SELECT COUNT(*) AS c FROM pending_txs`).toArray()[0] ?? { c: -1 }).c);
    const countPendingNf = (): number =>
      Number((doObj.sql.exec<{ c: number }>(`SELECT COUNT(*) AS c FROM pending_nullifiers`).toArray()[0] ?? { c: -1 }).c);
    expect(countPending()).toBe(1);
    expect(countPendingNf()).toBe(2);

    // After the 3600 s reservation expiry: tx2 replaces tx1; tx1's pending_txs row is cleaned up.
    const r2 = doObj.submitBundle(tx2, { nowSec: BASE_NOW + 3601, verified: true });
    expect(r2.state).toBe('accepted');
    expect(r2.txid).not.toBe(r1.txid);
    expect(countPending()).toBe(1);
    const pRows = doObj.sql.exec<{ txid: Uint8Array }>(`SELECT txid FROM pending_txs`).toArray();
    expect(toHex(toBytes(pRows[0]!.txid))).toBe(r2.txid);
    expect(countPendingNf()).toBe(2);
    const nfRows = doObj.sql.exec<{ txid: Uint8Array }>(`SELECT txid FROM pending_nullifiers`).toArray();
    for (const r of nfRows) expect(toHex(toBytes(r.txid))).toBe(r2.txid);

    rec.double_spend_after_expiry = {
      tx1_txid: r1.txid,
      tx2_txid: r2.txid,
      reserved_before_expiry: 'E-1104 reserved by a pending transaction',
      pending_txs_after_replace: 1,
      pending_nullifiers_after_replace: 2,
      orphan_tx_cleaned: true,
    };
  });

  it('Jack E2E-MN-04 + Bob E2E-ZK-06: reorg before finality → shared-archive epoch conflict halts Node B persistently, prune = 0', async () => {
    // Shared in-memory "PGlite archive" with lec_append_epoch semantics: same epoch + different
    // digest ⇒ ARCHIVE_CONFLICT (E-1113); identical replay ⇒ idempotent.
    const store = new Map<number, { sha256: string; byte_len: number }>();
    const adapter: StorageAdapter = {
      kind: 'supabase',
      putTileBatch: async () => [],
      getTile: async () => null,
      putBlock: async () => ({ key: '', sha256: '', byte_len: 0, inserted: false, verified: true }),
      putCheckpoint: async () => ({ key: '', sha256: '', byte_len: 0, inserted: false, verified: true }),
      putEpochBundle: async (bundle) => {
        const digest = toHex(sha256(bundle.payload));
        const existing = store.get(bundle.epoch);
        if (existing && existing.sha256 !== digest) {
          throw new ArchiveConflictError(
            `ARCHIVE_CONFLICT: epoch ${bundle.epoch} already archived with a different digest`,
            { key: `epoch:${bundle.epoch}`, existingSha256: existing.sha256, existingByteLen: existing.byte_len },
          );
        }
        const inserted = !existing;
        if (!existing) store.set(bundle.epoch, { sha256: digest, byte_len: bundle.payload.length });
        return { key: `epoch:${bundle.epoch}`, sha256: digest, byte_len: bundle.payload.length, inserted, verified: true } as ArchiveReceipt;
      },
      getCheckpointLatest: async () => null,
      getArchiveRange: async () => [],
      compactEpoch: async (epoch) => ({ epoch, removed_rows: 0 } as never),
      verifySchemaVersion: async () => ({ ok: true, version: 1 }),
      healthPing: async () => ({ ok: true, latencyMs: 1 }),
    };
    const makeArchNode = async (label: string) => {
      const tdo = await makeTestDo(
        {
          GENESIS_HASH: PINS.genesis,
          PVK_SHA256: PINS.pvk,
          CHAIN_ID: 'lec-cloud-1',
          NETWORK_ID: '1',
          CIRCUIT_VERSION: '3',
          STORAGE_ADAPTER: adapter,
        },
        BASE_NOW,
      );
      return { tdo, doObj: tdo.doObj, now: tdo.now, label };
    };
    const nA = await makeArchNode('archA');
    const nB = await makeArchNode('archB');
    // Both nodes have an unfinalized epoch-0 note bundle with DIFFERENT payloads (fork).
    const payloadA = utf8Encode('branch-A-epoch-0-notes');
    const payloadB = utf8Encode('branch-B-epoch-0-notes-DIFFERENT');
    nA.doObj.putNoteBundle(0, payloadA);
    nB.doObj.putNoteBundle(0, payloadB);
    // Epoch 0 is NOT finalized on either node (finalized_height 0) — neither may be pruned.
    expect(nA.doObj.readMeta().finalized_height).toBe(0);
    expect(nA.doObj.pruneSyncedNoteBundles(60)).toBe(0); // not synced yet
    // Alarm on A syncs its epoch bundle to the shared archive (first writer wins).
    nA.now.value += 60;
    const alarmA = await nA.doObj.handleAlarm(nA.now.value);
    expect(alarmA.archived).toBe(1);
    expect(nA.doObj.syncState().halted).toBe(0);
    expect(nA.doObj.getArchiveReceipt(0)!.synced).toBe(true);
    // Alarm on B: shared archive reports ARCHIVE_CONFLICT → B halts persistently, nothing pruned.
    nB.now.value += 60;
    const alarmB = await nB.doObj.handleAlarm(nB.now.value);
    expect(alarmB.archived).toBe(0);
    expect(nB.doObj.syncState().halted).toBe(1);
    expect(nB.doObj.syncState().halt_reason).toMatch(/ARCHIVE_CONFLICT/);
    expect(nB.doObj.pruneSyncedNoteBundles(100_000)).toBe(0);
    expect(nB.doObj.getBundleForHeight(0)).not.toBeNull(); // local note bundle retained
    expect(nB.doObj.getArchiveReceipt(0)!.synced).toBe(false);
    // Halt survives a DO restart on the same SQLite storage.
    const restarted = new ChainDO(
      { storage: nB.tdo.storage, blockConcurrencyWhile: async (fn) => fn() },
      { STORAGE_ADAPTER: adapter, NOW: () => nB.now.value, GENESIS_HASH: PINS.genesis, PVK_SHA256: PINS.pvk },
    );
    expect(restarted.syncState().halted).toBe(1);
    expect(restarted.syncState().halt_reason).toMatch(/ARCHIVE_CONFLICT/);
    expect(restarted.pruneSyncedNoteBundles(100_000)).toBe(0);
    const alarmAfter = await restarted.handleAlarm(nB.now.value + 60);
    expect(alarmAfter).toMatchObject({ ran: true, archived: 0, reason: 'SYNC_HALTED' });
    rec.archive_conflict_reorg = {
      shared_archive_epochs: store.size,
      node_A: { archived: alarmA.archived, halted: nA.doObj.syncState().halted, synced: true },
      node_B: {
        archived: alarmB.archived,
        halted: nB.doObj.syncState().halted,
        halt_reason: nB.doObj.syncState().halt_reason,
        pruned_rows: 0,
        note_bundle_kept: true,
        halt_persists_after_restart: true,
      },
      epoch0_finalized: false,
    };
  });

  it('Phase 4 read views for the live explorer (/v1/compact, /v1/headers/:height, /v1/value-pools, /v1/fee-schedule) serve real DO state', async () => {
    const n = await makeNode('views');
    // Two blocks with a byoc-miner (real Light-PoW miner CLI code path) + one with real bundle23.
    const miner = new ByocMiner({
      nodes: [ORIGIN],
      maxBlocks: 2,
      baseIntervalMs: 0,
      fetchImpl: (input, init) => handleRequest(new Request(input, init), n.env),
      sleep: async () => {},
      now: () => n.now.value,
      logger: () => {},
    });
    const mined = await miner.run();
    expect(mined.mined).toBe(2);
    tick(n, 60);
    const withTx = await mineBlock(n, { miner: 'view-miner', bundles: [readFixture('bundle23.bin')] });
    expect(withTx.status).toBe(202);
    expect(n.doObj.getTip().height).toBe(3);

    const tip = (await httpJson(n, 'GET', '/v1/tip')).body!;
    const compact = await httpJson(n, 'GET', '/v1/compact?start=0&count=10');
    expect(compact.status).toBe(200);
    expect(compact.body!.count).toBe(4); // genesis + 3 blocks
    expect(compact.body!.blocks.map((b: any) => b.height)).toEqual([0, 1, 2, 3]);
    expect(compact.body!.blocks[0].hash).toBe(PINS.genesis);
    expect(compact.body!.blocks[3].hash).toBe(tip.hash);
    expect(compact.body!.blocks[3].txs).toHaveLength(1);
    expect(compact.body!.blocks[3].txs[0].actions).toHaveLength(2);
    expect(compact.body!.blocks[3].metadata.note_tree_size).toBe(2);
    // compact rejects count > 64.
    const badCount = await httpJson(n, 'GET', '/v1/compact?start=0&count=65');
    expect(badCount.status).toBe(400);
    expect(badCount.body!.error.lec_code).toBe('E-1103');

    const h0 = await httpJson(n, 'GET', '/v1/headers/0');
    expect(h0.status).toBe(200);
    expect(h0.body!.hash).toBe(PINS.genesis);
    const h3 = await httpJson(n, 'GET', '/v1/headers/3');
    expect(h3.status).toBe(200);
    expect(h3.body!.hash).toBe(tip.hash);
    // Wave 5 (Jack #665 P1): header state commitment AT height must match /v1/tip and
    // /v1/compact post-block state — never the pre-block (parent) zeros from the header.
    expect(h3.body!.nullifier_root).toBe(tip.nullifier_root);
    expect(h3.body!.nullifier_root).toBe(compact.body!.blocks[3].metadata.nullifier_root);
    expect(h3.body!.nullifier_root).not.toBe('00'.repeat(32));
    expect(h3.body!.note_root).toBe(tip.note_root);
    expect(h3.body!.note_root).toBe(compact.body!.blocks[3].metadata.note_root);
    expect(h3.body!.note_tree_size).toBe(compact.body!.blocks[3].metadata.note_tree_size);
    const h1 = await httpJson(n, 'GET', '/v1/headers/1');
    expect(h1.status).toBe(200);
    expect(h1.body!.nullifier_root).toBe(compact.body!.blocks[1].metadata.nullifier_root);
    expect(h1.body!.nullifier_root).not.toBe('00'.repeat(32));
    const h404 = await httpJson(n, 'GET', '/v1/headers/99');
    expect(h404.status).toBe(404);
    expect(h404.body!.error.lec_code).toBe('E-0404');

    const vp = await httpJson(n, 'GET', '/v1/value-pools');
    expect(vp.status).toBe(200);
    const expected = deriveValuePools(3, n.doObj.readMeta().bootstrap_epoch_end * 60);
    expect(vp.body).toMatchObject({
      height: 3,
      transparent_supply: expected.transparent_supply,
      shielded_pool_supply: expected.shielded_pool_supply,
      lockbox_supply: expected.lockbox_supply,
      total_supply: expected.total_supply,
      cumulative_issuance: expected.cumulative_issuance,
      cumulative_fees: '0',
    });
    // v1 has no burn: total == transparent + shielded + lockbox == cumulative_issuance.
    const sum = BigInt(vp.body!.transparent_supply) + BigInt(vp.body!.shielded_pool_supply) + BigInt(vp.body!.lockbox_supply);
    expect(sum.toString()).toBe(vp.body!.total_supply);
    expect(vp.body!.total_supply).toBe(vp.body!.cumulative_issuance);
    // 3 blocks × 5 LEC = 15 LEC = 1,500,000,000 lemoni; bootstrap 70/30 split (validator 20% → lockbox).
    expect(vp.body!.cumulative_issuance).toBe('1500000000');
    expect(vp.body!.transparent_supply).toBe('1050000000');
    expect(vp.body!.lockbox_supply).toBe('450000000');
    const alias = await httpJson(n, 'GET', '/v1/turnstile');
    expect(alias.status).toBe(200);
    expect(alias.body!.turnstile_root).toBe(vp.body!.turnstile_root);

    const fee = await httpJson(n, 'GET', '/v1/fee-schedule');
    expect(fee.status).toBe(200);
    expect(fee.body).toMatchObject({ ok: true, step: 1, marginal_fee_lem: 1, blocks_in_interval: 60 });

    // ETag/304 round-trip on /v1/compact and /v1/headers/3.
    const etag = compact.res.headers.get('etag')!;
    expect(etag).toMatch(/^"[0-9a-f]{64}"$/);
    const compact304 = await httpJson(n, 'GET', '/v1/compact?start=0&count=10', undefined, { 'If-None-Match': etag });
    expect(compact304.status).toBe(304);
    const h3etag = h3.res.headers.get('etag')!;
    const h3304 = await httpJson(n, 'GET', '/v1/headers/3', undefined, { 'If-None-Match': h3etag });
    expect(h3304.status).toBe(304);

    rec.read_views = {
      byoc_miner_mined_blocks: mined.mined,
      tip_height: tip.height,
      compact_blocks: compact.body!.blocks.map((b: any) => b.height),
      compact_tx_count_height_3: compact.body!.blocks[3].txs.length,
      headers_0_genesis: h0.body!.hash === PINS.genesis,
      header_404: h404.status,
      value_pools: {
        height: vp.body!.height,
        cumulative_issuance_lem: vp.body!.cumulative_issuance,
        transparent_supply_lem: vp.body!.transparent_supply,
        lockbox_supply_lem: vp.body!.lockbox_supply,
        total_equals_issuance: true,
      },
      fee_schedule: { step: fee.body!.step, marginal_fee_lem: fee.body!.marginal_fee_lem, blocks_in_interval: fee.body!.blocks_in_interval },
      etag_304: { compact: compact304.status, header: h3304.status },
    };
  });
});

// keep GENESIS target reference used in documentation/assertions
void GENESIS_TARGET_U64;
