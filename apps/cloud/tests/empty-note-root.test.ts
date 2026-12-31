/**
 * Empty-Poseidon-Note-Commitment-Tree root canonicalization — regression suite for
 * `E-0402` on `Sync now` in `wallet-pwa`.
 *
 * Live smoking gun (lec-cloud-2, heights 0/1/2): `chain_meta.note_root` was persisted as
 * 32 zero bytes while `note_tree_size === 0`, so `/v1/compact` served
 * `note_root = 00…00`; `LecWallet.scan_compact_page` compared it against its empty depth-32
 * Poseidon frontier root (`64a00486…`) and failed with `E-0402 (GraftMismatch)`.
 *
 * This file proves, against REAL code (real `ChainDO` on `node:sqlite`, real worker routes,
 * real Light-PoW mining, AND the real `apps/web/packages/core/src/wasm/pkg/lec_wasm_bg.wasm`
 * wallet binding used by `wallet-pwa`):
 *   1. the canonical empty root constant matches the WASM wallet frontier root;
 *   2. a legacy-shaped live DO (stored zero note_root + legacy zero-root headers at heights
 *      1, 2) serves the canonical empty Poseidon root on every read view WITHOUT rewriting
 *      storage or re-mining;
 *   3. the live-shaped `/v1/compact` page passes `LecWallet.scan_compact_page(...)` with
 *      `ok: true` and `E-0402 === false` (and the legacy zero spelling reproduces `E-0402`);
 *   4. mining the next block on that legacy DO works (miner work now carries the canonical
 *      root, admission accepts the canonical header) and persists the canonical root.
 */
import { beforeAll, describe, expect, it } from 'vitest';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import initWasm, * as wasmExports from '../../web/packages/core/src/wasm/pkg/lec_wasm.js';
import {
  EMPTY_NOTE_TREE_ROOT_HEX,
  ZERO_NOTE_ROOT_HEX,
  canonicalNoteRoot,
  noteRootMatchesHeader,
} from '../src/chain-do';
import { handleRequest, resetAllIsolateState, type WorkerEnv } from '../src/worker';
import { InMemoryEdgeCache, InProcessDoNamespace, makeTestDo, type TestDo } from './helpers/node-sql';
import { headerForTip, mineHeader } from './helpers/block-builder';
import {
  GENESIS_TARGET_U64,
  encodeBlockWire,
  encodeLightPowHeader,
  workForTarget,
  type LightPowHeader,
} from '../src/light-pow';
import { sha256, toBlob, toHex, utf8Encode, fromHex } from '../src/crypto';

const NOW = 1_800_000_000;
const ORIGIN = 'https://lec.example.org';
const WASM_DIR = path.resolve(
  path.dirname(fileURLToPath(import.meta.url)),
  '../../web/packages/core/src/wasm/pkg',
);

let wasmReady = false;
async function loadWalletWasm(): Promise<typeof wasmExports> {
  if (!wasmReady) {
    const bytes = readFileSync(path.join(WASM_DIR, 'lec_wasm_bg.wasm'));
    await initWasm({ module_or_path: new Uint8Array(bytes) });
    wasmReady = true;
  }
  return wasmExports;
}

interface CompactBlockLike {
  height: number;
  hash: string;
  prev_hash: string;
  timestamp: number;
  finality?: string;
  finality_state?: string;
  metadata: {
    note_tree_size: number;
    note_root: string;
    nullifier_tree_size: number;
    nullifier_root: string;
    value_pools_root: string;
    turnstile_root: string;
    validator_set_root: string;
  };
  txs: unknown[];
}

interface CompactPageLike {
  snapshot: { height: number; hash: string; tree_size: number };
  start: number;
  count: number;
  blocks: CompactBlockLike[];
}

/**
 * Emulate the live `lec-cloud-2` DO exactly as it exists on disk before this fix:
 * `chain_meta` seeded by the old `defaultGenesisMeta` (`note_tree_size: 0`,
 * `note_root: 00…00`) plus two already-mined empty blocks whose canonical headers encode
 * the legacy zero pre-state noteRoot (heights 1 and 2).
 */
async function seedLegacyLiveDo() {
  const tdo = await makeTestDo({}, NOW);
  const doObj = tdo.doObj;
  const meta0 = doObj.readMeta();
  const ts1 = NOW + 60;
  const ts2 = NOW + 120;
  const block1Hash = sha256(utf8Encode('legacy-live-block-1'));
  const block2Hash = sha256(utf8Encode('legacy-live-block-2'));

  const baseTip = {
    note_root: ZERO_NOTE_ROOT_HEX,
    nullifier_root: ZERO_NOTE_ROOT_HEX,
    value_pools_root: ZERO_NOTE_ROOT_HEX,
    turnstile_root: ZERO_NOTE_ROOT_HEX,
    validator_set_root: meta0.validator_set_root,
    note_tree_size: 0,
    nullifier_tree_size: 0,
    fee_step: 1,
  };
  // Header 1 pre-state = genesis state (legacy zero note_root).
  const header1 = headerForTip(
    { ...baseTip, height: 0, hash: meta0.genesis_hash, timestamp: 0 },
    {
      networkId: meta0.network_id,
      circuitVersion: meta0.circuit_version,
      target: GENESIS_TARGET_U64,
      timestamp: BigInt(ts1),
    },
  );
  // admitBlock chained the nullifier root per empty block: sha256(`${prev}:0`).
  const nfAfter1 = toHex(sha256(utf8Encode(`${ZERO_NOTE_ROOT_HEX}:0`)));
  // Header 2 pre-state = post-block-1 state, still with the legacy zero note_root.
  const header2 = headerForTip(
    {
      ...baseTip,
      height: 1,
      hash: toHex(block1Hash),
      timestamp: ts1,
      nullifier_root: nfAfter1,
    },
    {
      networkId: meta0.network_id,
      circuitVersion: meta0.circuit_version,
      target: GENESIS_TARGET_U64,
      timestamp: BigInt(ts2),
    },
  );

  const work1 = workForTarget(GENESIS_TARGET_U64);
  const insertLegacyBlock = (
    height: number,
    hash: Uint8Array,
    prevHash: Uint8Array,
    header: LightPowHeader,
    ts: number,
    cumulativeWork: bigint,
  ) => {
    doObj.sql.exec(
      `INSERT INTO blocks (height, hash, prev_hash, header, ts, epoch, tx_count, action_count, cumulative_work, finality, qc_phase)
       VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)`,
      height,
      toBlob(hash),
      toBlob(prevHash),
      toBlob(encodeLightPowHeader(header)),
      ts,
      0,
      0,
      0,
      toBlob(fromHex(cumulativeWork.toString(16).padStart(32, '0'))),
      'POW_UNFINALIZED',
      'bootstrap_5_7',
    );
  };
  insertLegacyBlock(1, block1Hash, fromHex(meta0.genesis_hash), header1, ts1, work1);
  insertLegacyBlock(2, block2Hash, block1Hash, header2, ts2, work1 * 2n);

  const nfAfter2 = toHex(sha256(utf8Encode(`${nfAfter1}:0`)));
  doObj.replaceMeta({
    ...meta0,
    tip_height: 2,
    tip_hash: toHex(block2Hash),
    tip_prev_hash: toHex(block1Hash),
    tip_timestamp: ts2,
    note_tree_size: 0,
    note_root: ZERO_NOTE_ROOT_HEX, // the live-bug persisted value
    nullifier_tree_size: 0,
    nullifier_root: nfAfter2,
    cumulative_work: (work1 * 2n).toString(10),
  });

  return { tdo, block1Hash: toHex(block1Hash), block2Hash: toHex(block2Hash) };
}

function makeWorkerEnv(tdo: TestDo): { env: WorkerEnv; namespace: InProcessDoNamespace; logs: string[] } {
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
    NODE_ID: 'abc12345deadbeef',
    LEC_STORAGE: 'do',
    FAILOVER_URL: 'https://failover.example.org',
    EDGE_CACHE: cache,
    LOGGER: { log: (line) => logs.push(line) },
    NOW: () => tdo.now.value,
  };
  return { env, namespace, logs };
}

async function compactFromDo(tdo: TestDo, start = 0, count = 20): Promise<CompactPageLike> {
  const res = await tdo.doObj.fetch(
    new Request(`https://do.internal/internal/compact?start=${start}&count=${count}`),
  );
  expect(res.status).toBe(200);
  return (await res.json()) as CompactPageLike;
}

describe('empty Poseidon note-tree root canonicalization (E-0402 fix)', () => {
  beforeAll(async () => {
    await loadWalletWasm();
  });

  it('pins EMPTY_NOTE_TREE_ROOT_HEX to the real WASM wallet empty frontier root', () => {
    expect(EMPTY_NOTE_TREE_ROOT_HEX).toMatch(/^[0-9a-f]{64}$/);
    expect(EMPTY_NOTE_TREE_ROOT_HEX).not.toBe(ZERO_NOTE_ROOT_HEX);
    // canonicalNoteRoot: only an empty legacy zero is canonicalized; everything else is untouched.
    expect(canonicalNoteRoot(0, ZERO_NOTE_ROOT_HEX)).toBe(EMPTY_NOTE_TREE_ROOT_HEX);
    expect(canonicalNoteRoot(0n, ZERO_NOTE_ROOT_HEX.toUpperCase())).toBe(EMPTY_NOTE_TREE_ROOT_HEX);
    expect(canonicalNoteRoot(0, EMPTY_NOTE_TREE_ROOT_HEX)).toBe(EMPTY_NOTE_TREE_ROOT_HEX);
    expect(canonicalNoteRoot(2, ZERO_NOTE_ROOT_HEX)).toBe(ZERO_NOTE_ROOT_HEX);
    // noteRootMatchesHeader accepts both empty-tree spellings only at note_tree_size 0.
    expect(noteRootMatchesHeader(0, ZERO_NOTE_ROOT_HEX, EMPTY_NOTE_TREE_ROOT_HEX)).toBe(true);
    expect(noteRootMatchesHeader(0, ZERO_NOTE_ROOT_HEX, ZERO_NOTE_ROOT_HEX)).toBe(true);
    expect(noteRootMatchesHeader(0, ZERO_NOTE_ROOT_HEX, 'ab'.repeat(32))).toBe(false);
    expect(noteRootMatchesHeader(2, ZERO_NOTE_ROOT_HEX, EMPTY_NOTE_TREE_ROOT_HEX)).toBe(false);
  });

  it('legacy live DO (stored zero note_root at heights 0,1,2) serves the canonical empty Poseidon root on every read view without rewriting storage', async () => {
    const { tdo } = await seedLegacyLiveDo();
    const doObj = tdo.doObj;
    // Stored legacy row is still zero — read-back normalization must not write.
    expect(doObj.readMeta().note_root).toBe(ZERO_NOTE_ROOT_HEX);
    const writesBefore = doObj.dataWrites;

    // /v1/tip (getTip)
    const tip = doObj.getTip();
    expect(tip.note_tree_size).toBe(0);
    expect(tip.note_root).toBe(EMPTY_NOTE_TREE_ROOT_HEX);

    // /v1/pow + miner work (getPowWindow tip)
    const powWin = doObj.getPowWindow();
    expect(powWin.tip.note_root).toBe(EMPTY_NOTE_TREE_ROOT_HEX);

    // /v1/headers/0..2 (getHeaderView → stateAt)
    for (const h of [0, 1, 2]) {
      const view = doObj.getHeaderView(h);
      expect(view, `header ${h}`).not.toBeNull();
      expect(view!.note_tree_size).toBe(0);
      expect(view!.note_root).toBe(EMPTY_NOTE_TREE_ROOT_HEX);
    }

    // /v1/compact?start=0&count=20 — the exact live request shape (genesis + blocks 1,2).
    const page = await compactFromDo(tdo);
    expect(page.count).toBe(3);
    expect(page.blocks.map((b) => b.height)).toEqual([0, 1, 2]);
    expect(page.snapshot.height).toBe(2);
    for (const b of page.blocks) {
      expect(b.metadata.note_tree_size, `block ${b.height}`).toBe(0);
      expect(b.metadata.note_root, `block ${b.height}`).toBe(EMPTY_NOTE_TREE_ROOT_HEX);
    }
    // Read views never wrote to the DO.
    expect(doObj.dataWrites).toBe(writesBefore);
    expect(doObj.readMeta().note_root).toBe(ZERO_NOTE_ROOT_HEX);
  });

  it('live-shaped /v1/compact (note_tree_size === 0) passes the real wallet-pwa WASM LecWallet.scan_compact_page: ok true, E-0402 false', async () => {
    const wasm = await loadWalletWasm();
    const { tdo } = await seedLegacyLiveDo();
    const page = await compactFromDo(tdo);

    const phrase = wasm.generate_recovery_phrase();
    const wallet = wasm.LecWallet.fromPhrase(phrase, 0, 0x54, 0);
    try {
      const rep = JSON.parse(wallet.scan_compact_page(JSON.stringify(page), BigInt(page.snapshot.height))) as {
        ok: boolean;
        code?: string;
        blocks_scanned?: number;
        last_height?: number;
        frontier_size?: number;
        frontier_root?: string;
        scan_complete?: boolean;
      };
      expect(rep.code === 'E-0402').toBe(false);
      expect(rep.ok).toBe(true);
      expect(rep.blocks_scanned).toBe(3);
      expect(rep.last_height).toBe(2);
      expect(rep.frontier_size).toBe(0);
      expect(rep.frontier_root).toBe(EMPTY_NOTE_TREE_ROOT_HEX);
      expect(rep.scan_complete).toBe(true);
      // frontier_status_json agrees with the real empty depth-32 Poseidon frontier root.
      const status = JSON.parse(wallet.frontier_status_json()) as { ok: boolean; root?: string; size?: number };
      expect(status.ok).toBe(true);
      expect(status.size).toBe(0);
      expect(status.root).toBe(EMPTY_NOTE_TREE_ROOT_HEX);
    } finally {
      wallet.free();
    }

    // wallet-pwa's IndexerClient normalizes `metadata` → flat top-level fields before
    // handing the page to WASM; that shape must scan cleanly too.
    const flatPage = {
      snapshot: page.snapshot,
      start: page.start,
      count: page.count,
      blocks: page.blocks.map((b) => ({
        height: b.height,
        hash: b.hash,
        prev_hash: b.prev_hash,
        timestamp: b.timestamp,
        finality: b.finality ?? b.finality_state ?? 'POW_UNFINALIZED',
        note_tree_size: b.metadata.note_tree_size,
        note_root: b.metadata.note_root,
        nullifier_tree_size: b.metadata.nullifier_tree_size,
        nullifier_root: b.metadata.nullifier_root,
        value_pools_root: b.metadata.value_pools_root,
        turnstile_root: b.metadata.turnstile_root,
        validator_set_root: b.metadata.validator_set_root,
        txs: b.txs,
      })),
    };
    const walletFlat = wasm.LecWallet.fromPhrase(phrase, 0, 0x54, 0);
    try {
      const repFlat = JSON.parse(walletFlat.scan_compact_page(JSON.stringify(flatPage), BigInt(page.snapshot.height))) as {
        ok: boolean;
        code?: string;
        frontier_root?: string;
      };
      expect(repFlat.code === 'E-0402').toBe(false);
      expect(repFlat.ok).toBe(true);
      expect(repFlat.frontier_root).toBe(EMPTY_NOTE_TREE_ROOT_HEX);
    } finally {
      walletFlat.free();
    }

    // Negative control: the pre-fix live output (zero note_root) really triggers E-0402.
    const legacyPage: CompactPageLike = {
      ...page,
      blocks: page.blocks.map((b) => ({
        ...b,
        metadata: { ...b.metadata, note_root: ZERO_NOTE_ROOT_HEX },
      })),
    };
    const wallet2 = wasm.LecWallet.fromPhrase(phrase, 0, 0x54, 0);
    try {
      const rep2 = JSON.parse(wallet2.scan_compact_page(JSON.stringify(legacyPage), BigInt(page.snapshot.height))) as {
        ok: boolean;
        code?: string;
      };
      expect(rep2.ok).toBe(false);
      expect(rep2.code).toBe('E-0402');
    } finally {
      wallet2.free();
    }
  });

  it('mining the next block on the legacy DO works end-to-end and persists the canonical root', async () => {
    resetAllIsolateState();
    const { tdo } = await seedLegacyLiveDo();
    const { env } = makeWorkerEnv(tdo);
    tdo.now.value = NOW + 200;

    // /v1/work (miner template) carries the canonical empty root, not zeros.
    const workRes = await handleRequest(
      new Request(`${ORIGIN}/v1/work`, { method: 'GET', headers: { 'X-LEC-Miner-Id': '0123456789abcdef' } }),
      env,
    );
    expect(workRes.status).toBe(200);
    const work = (await workRes.json()) as {
      height: number;
      next_height: number;
      hash: string;
      prev_hash: string;
      timestamp: number;
      note_root: string;
      nullifier_root: string;
      value_pools_root: string;
      turnstile_root: string;
      validator_set_root: string;
      note_tree_size: number;
      nullifier_tree_size: number;
      fee_step: number;
      expected_target: string;
    };
    expect(work.height).toBe(2);
    expect(work.note_tree_size).toBe(0);
    expect(work.note_root).toBe(EMPTY_NOTE_TREE_ROOT_HEX);

    // Mine block 3 exactly like a real miner: header built from /v1/work tip fields.
    const header = headerForTip(
      {
        height: work.height,
        hash: work.hash,
        timestamp: work.timestamp,
        note_root: work.note_root,
        nullifier_root: work.nullifier_root,
        value_pools_root: work.value_pools_root,
        turnstile_root: work.turnstile_root,
        validator_set_root: work.validator_set_root,
        note_tree_size: work.note_tree_size,
        nullifier_tree_size: work.nullifier_tree_size,
        fee_step: work.fee_step,
      },
      {
        networkId: 1,
        circuitVersion: 3,
        target: BigInt(work.expected_target),
        timestamp: BigInt(tdo.now.value),
      },
    );
    const mined = await mineHeader(header, {
      genesisHash: tdo.doObj.readMeta().genesis_hash,
      chainId: 'lec-cloud-1',
    });
    expect(mined.header.noteRoot).toEqual(fromHex(EMPTY_NOTE_TREE_ROOT_HEX));

    const wire = encodeBlockWire(mined.header, []);
    const blockRes = await handleRequest(
      new Request(`${ORIGIN}/v1/block`, {
        method: 'POST',
        body: wire as unknown as BodyInit,
        headers: { 'content-type': 'application/lec-block' },
      }),
      env,
    );
    const blockBody = (await blockRes.json()) as Record<string, unknown>;
    expect(blockRes.status, JSON.stringify(blockBody)).toBe(202);
    expect(blockBody.height).toBe(3);

    // Canonical root is now persisted, and the whole 0..3 chain serves canonical empty roots.
    expect(tdo.doObj.readMeta().note_tree_size).toBe(0);
    expect(tdo.doObj.readMeta().note_root).toBe(EMPTY_NOTE_TREE_ROOT_HEX);
    const tip = tdo.doObj.getTip();
    expect(tip.height).toBe(3);
    expect(tip.note_root).toBe(EMPTY_NOTE_TREE_ROOT_HEX);

    const page = await compactFromDo(tdo);
    expect(page.count).toBe(4);
    for (const b of page.blocks) {
      expect(b.metadata.note_tree_size, `block ${b.height}`).toBe(0);
      expect(b.metadata.note_root, `block ${b.height}`).toBe(EMPTY_NOTE_TREE_ROOT_HEX);
    }

    // A fresh wallet syncs the whole chain from height 0 (legacy blocks 1,2 + new block 3).
    const wasm = await loadWalletWasm();
    const wallet = wasm.LecWallet.fromPhrase(wasm.generate_recovery_phrase(), 0, 0x54, 0);
    try {
      const rep = JSON.parse(wallet.scan_compact_page(JSON.stringify(page), 3n)) as {
        ok: boolean;
        code?: string;
        blocks_scanned?: number;
        last_height?: number;
        frontier_root?: string;
        scan_complete?: boolean;
      };
      expect(rep.code === 'E-0402').toBe(false);
      expect(rep.ok).toBe(true);
      expect(rep.blocks_scanned).toBe(4);
      expect(rep.last_height).toBe(3);
      expect(rep.frontier_root).toBe(EMPTY_NOTE_TREE_ROOT_HEX);
      expect(rep.scan_complete).toBe(true);
    } finally {
      wallet.free();
    }
  });
});
