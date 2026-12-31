/**
 * Phase 9 Wave 2A — `Shield` (public `tut…` → private BN254 note) bridge tests.
 *
 * Covers `LECT1 v1 kind=3`, dedicated `LEC_SHIELD_V1\0` signature domain, strict
 * Ed25519 low-S, three-layer `UNIQUE(cm)` (`pending_cm` / `nct_leaves` unique /
 * in-block Set), `shield_txs` accounting, atomic `transactionSync` apply,
 * reverse-order reorg with conditional requeue, `value_pools_root` V2 switch,
 * honest Turnstile fields, H-1 signed-64 policy, O-1 `/v1/work` byte budget,
 * `application/lecshield1` media gates + 4 KiB stream cap, Sync verify weight
 * budget, and a REAL LECS1 spend of a shielded-from-public note.
 *
 * Invariant mapping: SH-01..SH-12, SH-13..SH-17, SH-18..SH-33, SH-34..SH-39,
 * SH-43..SH-49 (SH-40..42/50 are wallet-UI, Wave 2B / web scope).
 */
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { beforeAll, describe, expect, it } from 'vitest';

import { handleRequest, resetAllIsolateState, type WorkerEnv } from '../src/worker';
import {
  computeValuePoolsRootV2,
  type ChainDO,
} from '../src/chain-do';
import { InMemoryEdgeCache, InProcessDoNamespace, makeTestDo, type TestDo } from './helpers/node-sql';
import { headerForTip, mineHeader, bytes32 } from './helpers/block-builder';
import { compileGateWasm } from './helpers/groth16-fixtures';
import {
  computeBlockIdHex,
  computeBodyRootHex,
  encodeBlockWire,
  lwma1NextTarget,
  type LightPowHeader,
} from '../src/light-pow';
import {
  canonicalSignedBytes,
  ed25519StrictCheck,
  encodeLect1Tx,
  lect1SigHash,
  lect1TxidHex,
  parseLect1Tx,
  publicAccountId,
  publicUtxoRoot,
  shieldV1Preimage,
  verifyLect1Signatures,
  type Lect1Tx,
} from '../src/lect1';
import {
  checkShieldedPolicy,
  parseShieldedBundle,
  shieldedFixtureToBundle,
  type ParsedShieldedBundle,
} from '../src/shielded-v1';
import {
  SHIELDED_FAUCET_DRIP_LEM,
  encodeShieldedMintRecord,
  shieldedMintDigest,
  shieldedMintTxid,
} from '../src/shielded-mint';
import {
  appendNctLeaves,
  computeShieldedTxid,
  countNctLeavesBySource,
  emptyNctState,
  loadNctState,
  nctRootHex,
} from '../src/nct';
import { BN254_FR_MODULUS, hashCm, frToLeHex } from '../src/poseidon-bn254';
import { fromHex, toBlob, toHex, utf8Encode, sha256 } from '../src/crypto';
import {
  LECSHIELD1_MEDIA_TYPE,
  LECUNSHIELD1_MEDIA_TYPE,
  LECT1_KIND_MINT,
  LECT1_KIND_SHIELD,
  LECT1_KIND_TRANSFER,
  LECT1_MAX_VALUE_LEM,
  LECT1_MIN_SHIELD_BYTES,
  LECT1_NETWORK_ID,
  LECT1_SHIELD_MAX_TX_BYTES,
  LECT1_SIGHASH_DOMAIN,
  LECT1_VERSION,
  MAX_SUPPLY_LEM,
  PUBLIC_MEMPOOL_CAP,
  SYNC_MAX_VERIFY_WEIGHT,
  WORK_PUBLIC_HEX_RAW_BUDGET,
} from '../src/types';
import { FAUCET_DRIP_LEM } from '../src/faucet';
import { resolveFaucetSeed } from '../src/finality';
import { getCachedSigningKey } from '../src/peer-card-signer';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const FIX_DIR = path.resolve(HERE, '../../../crates/lec-groth16-shielded/fixtures');
const SHIELDED_FIX_DIR = path.resolve(HERE, './fixtures/shielded');
const NOW = 1_800_000_000;
const ORIGIN = 'https://lec.example.org';
const MINER_ID = '0123456789abcdef';
const FAUCET_SEED_HEX = '11'.repeat(32);
const ONE_LEC = 100_000_000n;

function readFix(name: string): Uint8Array {
  return new Uint8Array(fs.readFileSync(path.join(FIX_DIR, name)));
}
const bundle2Bytes = shieldedFixtureToBundle(readFix('proof2_shielded.bin'), readFix('inputs2_shielded.bin'));
const parsed2 = parseShieldedBundle(bundle2Bytes);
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
};

let wasmModule: WebAssembly.Module;
beforeAll(async () => {
  wasmModule = await compileGateWasm();
});

// ───────────────────────────── harness ─────────────────────────────

interface Node {
  tdo: TestDo;
  doObj: ChainDO;
  env: WorkerEnv;
  now: { value: number };
}

async function makeNode(overrides: Partial<WorkerEnv> = {}, doExtra: Record<string, unknown> = {}): Promise<Node> {
  resetAllIsolateState();
  const tdo = await makeTestDo(
    {
      CHAIN_ID: 'lec-cloud-1',
      NETWORK_ID: '1',
      TESTNET_FAUCET_ENABLED: '1',
      FAUCET_SIGNING_KEY: FAUCET_SEED_HEX,
      ...doExtra,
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

async function httpRaw(
  method: 'GET' | 'POST',
  p: string,
  body: Uint8Array | string | undefined,
  headers: Record<string, string>,
  env: WorkerEnv,
): Promise<Response> {
  const init: RequestInit = { method, headers: { ...headers } };
  if (body !== undefined) init.body = body as unknown as BodyInit;
  return handleRequest(new Request(`${ORIGIN}${p}`, init), env);
}

async function httpJson(
  method: 'GET' | 'POST',
  p: string,
  body: Uint8Array | string | undefined,
  headers: Record<string, string>,
  env: WorkerEnv,
): Promise<{ status: number; body: Record<string, any> | null }> {
  const res = await httpRaw(method, p, body, headers, env);
  const text = await res.text();
  let parsed: Record<string, any> | null = null;
  try {
    parsed = text ? (JSON.parse(text) as Record<string, any>) : null;
  } catch {
    parsed = null;
  }
  return { status: res.status, body: parsed };
}

async function freshWork(node: Node): Promise<{ status: number; body: Record<string, any> | null; text: string }> {
  node.env.EDGE_CACHE = new InMemoryEdgeCache();
  const res = await httpRaw('GET', '/v1/work', undefined, { 'X-LEC-Miner-Id': MINER_ID }, node.env);
  const text = await res.text();
  let body: Record<string, any> | null = null;
  try {
    body = text ? (JSON.parse(text) as Record<string, any>) : null;
  } catch {
    body = null;
  }
  return { status: res.status, body, text };
}

async function mineNext(
  node: Node,
  opts: {
    publicTxs?: Uint8Array[];
    bundles?: Uint8Array[];
    shielded?: Uint8Array[];
    mints?: Uint8Array[];
    minerTag?: string;
    tipOverride?: Partial<ReturnType<ChainDO['getPowWindow']>['tip']>;
  } = {},
): Promise<{
  status: number;
  body: Record<string, any> | null;
  wire: Uint8Array;
  hashHex: string;
  header: LightPowHeader;
}> {
  const win = node.doObj.getPowWindow();
  const tip = { ...win.tip, ...(opts.tipOverride ?? {}) };
  node.now.value = Math.max(node.now.value + 60, win.tip.timestamp + 1);
  const expectedTarget = lwma1NextTarget(BigInt(win.tip.tip_target), win.window.map((r) => BigInt(r.timestamp)));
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

function count(sql: TestDo['sql'], table: string, where = '1=1', ...args: unknown[]): number {
  const r = sql.db.prepare(`SELECT COUNT(*) AS c FROM ${table} WHERE ${where}`).get(...(args as never[])) as
    | { c: number }
    | undefined;
  return Number(r?.c ?? 0);
}

// ───────────────────────────── keys & tx builders ─────────────────────────────

interface Key {
  key: CryptoKey;
  pk: Uint8Array;
  pkHex: string;
  accountId: Uint8Array;
  accountIdHex: string;
}

async function genKey(): Promise<Key> {
  const kp = (await crypto.subtle.generateKey({ name: 'Ed25519' }, true, ['sign', 'verify'])) as CryptoKeyPair;
  const pk = new Uint8Array(await crypto.subtle.exportKey('raw', kp.publicKey));
  const accountId = publicAccountId(pk);
  return { key: kp.privateKey, pk, pkHex: toHex(pk), accountId, accountIdHex: toHex(accountId) };
}

/** Deterministic key from a seed (golden vector / fixed keys). */
async function seedKey(seedHex: string): Promise<Key> {
  const { key, publicKeyHex } = await getCachedSigningKey(fromHex(seedHex));
  const pk = fromHex(publicKeyHex);
  const accountId = publicAccountId(pk);
  return { key, pk, pkHex: publicKeyHex, accountId, accountIdHex: toHex(accountId) };
}

async function buildShieldTx(
  genesisHashHex: string,
  inputs: Array<{ txidHex: string; vout: number; key: Key; signer?: Key }>,
  outputs: Array<{ valueLem: bigint; accountId: Uint8Array }>,
  cmHex: string,
  shieldValueLem: bigint,
  opts: { expiryHeight?: bigint; networkId?: number; signDigest?: 'shield' | 'kind1' } = {},
): Promise<{ tx: Lect1Tx; wire: Uint8Array; txid: string }> {
  const tx: Lect1Tx = {
    version: LECT1_VERSION,
    kind: LECT1_KIND_SHIELD,
    genesisHash: fromHex(genesisHashHex),
    networkId: opts.networkId ?? LECT1_NETWORK_ID,
    expiryHeight: opts.expiryHeight ?? 0n,
    inputs: inputs.map((inp) => ({
      prevTxid: fromHex(inp.txidHex),
      prevVout: inp.vout,
      spenderPk: inp.key.pk,
      signature: new Uint8Array(64),
    })),
    outputs: outputs.map((o) => ({ valueLem: o.valueLem, accountId: o.accountId })),
    cmOut: fromHex(cmHex),
    shieldValueLem,
  };
  const digest =
    opts.signDigest === 'kind1'
      ? sha256(
          Uint8Array.from([...utf8Encode(LECT1_SIGHASH_DOMAIN), ...canonicalSignedBytes(tx)]),
        )
      : lect1SigHash(tx);
  for (let i = 0; i < inputs.length; i++) {
    const signer = inputs[i]!.signer ?? inputs[i]!.key;
    tx.inputs[i]!.signature = new Uint8Array(await crypto.subtle.sign({ name: 'Ed25519' }, signer.key, digest));
  }
  return { tx, wire: encodeLect1Tx(tx), txid: lect1TxidHex(tx) };
}

async function buildTransferTx(
  genesisHashHex: string,
  inputs: Array<{ txidHex: string; vout: number; key: Key }>,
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
    tx.inputs[i]!.signature = new Uint8Array(
      await crypto.subtle.sign({ name: 'Ed25519' }, inputs[i]!.key.key, digest),
    );
  }
  return { tx, wire: encodeLect1Tx(tx), txid: lect1TxidHex(tx) };
}

let mintNonceCounter = 5000;
async function buildMintTx(
  genesisHashHex: string,
  accountId: Uint8Array,
  nonce: bigint,
): Promise<{ tx: Lect1Tx; wire: Uint8Array; txid: string }> {
  const { key, publicKeyHex } = await getCachedSigningKey(fromHex(FAUCET_SEED_HEX));
  const tx: Lect1Tx = {
    version: LECT1_VERSION,
    kind: LECT1_KIND_MINT,
    genesisHash: fromHex(genesisHashHex),
    networkId: LECT1_NETWORK_ID,
    expiryHeight: 0n,
    inputs: [],
    outputs: [{ valueLem: BigInt(FAUCET_DRIP_LEM), accountId }],
    mintNonce: nonce,
    faucetPk: fromHex(publicKeyHex),
    faucetSig: new Uint8Array(64),
  };
  const digest = lect1SigHash(tx);
  tx.faucetSig = new Uint8Array(await crypto.subtle.sign({ name: 'Ed25519' }, key, digest));
  return { tx, wire: encodeLect1Tx(tx), txid: lect1TxidHex(tx) };
}

/** Fund `key` with `n` public faucet mints (10 LEC each) mined in ONE block. Returns the mint txids. */
async function fundPublic(node: Node, key: Key, n = 1): Promise<[string, ...string[]]> {
  const genesis = node.doObj.readMeta().genesis_hash;
  const { publicKeyHex } = await getCachedSigningKey(fromHex(FAUCET_SEED_HEX));
  const mints = [];
  for (let i = 0; i < n; i++) {
    const m = await buildMintTx(genesis, key.accountId, BigInt(mintNonceCounter++));
    const res = node.doObj.submitPublicTx(m.wire, {
      verified: true,
      allowMint: true,
      faucetOperatorPubkey: publicKeyHex,
      nowSec: node.now.value,
    });
    expect(res.kind).toBe('mint');
    mints.push(m);
  }
  const mined = await mineNext(node, { publicTxs: mints.map((m) => m.wire) });
  expect(mined.status, JSON.stringify(mined.body)).toBe(202);
  return mints.map((m) => m.txid) as [string, ...string[]];
}

/** Deterministic canonical non-zero `cm`: `Poseidon1(Cm, [1000+i, 2000, 3000, 4000])`. */
function testCmHex(i: number): string {
  return frToLeHex(testCmFr(i));
}
function testCmFr(i: number): bigint {
  return hashCm(1000n + BigInt(i), 2000n, 3000n, 4000n);
}

function le32(v: bigint): Uint8Array {
  const out = new Uint8Array(32);
  let x = v;
  for (let i = 0; i < 32; i++) {
    out[i] = Number(x & 0xffn);
    x >>= 8n;
  }
  return out;
}

/** Craft a raw kind-3 wire with caller-controlled header counts (for malformed parse vectors). */
function rawShieldWire(args: {
  kind?: number;
  version?: number;
  reserved?: number;
  networkId?: number;
  genesis?: Uint8Array;
  inputsHex?: Uint8Array[];
  outputs?: Array<{ valueLem: bigint; accountId: Uint8Array }>;
  cm?: Uint8Array;
  shieldValue?: bigint;
  trailerDelta?: number;
  appendByte?: boolean;
  magic?: string;
}): Uint8Array {
  const inputs = args.inputsHex ?? [new Uint8Array(32).fill(7)];
  const outputs = args.outputs ?? [];
  const cm = args.cm ?? fromHex(testCmHex(1));
  const val = args.shieldValue ?? 100n;
  const base = 5 + 1 + 1 + 1 + 32 + 1 + 8 + 1 + 1;
  const total = base + inputs.length * 130 + outputs.length * 28 + 32 + 8 + 4;
  const out = new Uint8Array(total + (args.appendByte ? 1 : 0));
  let o = 0;
  const magic = args.magic ?? 'LECT1';
  for (let i = 0; i < 5; i++) out[o++] = magic.charCodeAt(i);
  out[o++] = args.version ?? 1;
  out[o++] = args.kind ?? LECT1_KIND_SHIELD;
  out[o++] = args.reserved ?? 0;
  out.set(args.genesis ?? new Uint8Array(32).fill(0xaa), o);
  o += 32;
  out[o++] = args.networkId ?? LECT1_NETWORK_ID;
  new DataView(out.buffer).setUint32(o, 0, true);
  new DataView(out.buffer).setUint32(o + 4, 0, true);
  o += 8;
  out[o++] = inputs.length & 0xff;
  out[o++] = outputs.length & 0xff;
  for (const prev of inputs) {
    out.set(prev, o);
    o += 32;
    o += 2; // vout 0
    out.set(new Uint8Array(32).fill(0x09), o);
    o += 32;
    o += 64; // zero sig
  }
  for (const op of outputs) {
    let x = op.valueLem;
    for (let i = 0; i < 8; i++) {
      out[o + i] = Number(x & 0xffn);
      x >>= 8n;
    }
    o += 8;
    out.set(op.accountId, o);
    o += 20;
  }
  out.set(cm, o);
  o += 32;
  let x = val;
  for (let i = 0; i < 8; i++) {
    out[o + i] = Number(x & 0xffn);
    x >>= 8n;
  }
  o += 8;
  new DataView(out.buffer).setUint32(o, total + (args.trailerDelta ?? 0), true);
  return out;
}

function expectLecError(fn: () => unknown, pattern: RegExp): void {
  let caught: unknown;
  try {
    fn();
  } catch (err) {
    caught = err;
  }
  expect(caught, 'expected an error').toBeInstanceOf(Error);
  const e = caught as { lecCode?: string; message?: string };
  expect(e.lecCode).toBe('E-1103');
  expect(String(e.message)).toMatch(pattern);
}

// ═════════════════════════════ 1) wire codec — SH-01..SH-12, SH-33 ═════════════════════════════

describe('Phase 9 · LECT1 v1 kind=3 (SHIELD) wire codec — SH-01..SH-12, SH-33', () => {
  const GENESIS = 'ab'.repeat(32);

  it('round-trips a canonical kind=3 tx (2 inputs, 1 change output, shield 4.2 LEC) + golden vector', async () => {
    const k = await seedKey('22'.repeat(32));
    const genesis = sha256(utf8Encode('lec-phase9-golden-genesis'));
    const cmHex = frToLeHex(hashCm(420000000n, 1n, 2n, 3n));
    const tx = await buildShieldTx(
      toHex(genesis),
      [
        { txidHex: toHex(sha256(utf8Encode('utxo-1'))), vout: 0, key: k },
        { txidHex: toHex(sha256(utf8Encode('utxo-2'))), vout: 1, key: k },
      ],
      [{ valueLem: 580000000n, accountId: k.accountId }],
      cmHex,
      420000000n,
    );
    // Golden wire / txid / preimage — byte-identical across implementations.
    expect(tx.wire.length).toBe(383);
    expect(lect1TxidHex(tx.tx)).toBe('81614e822f913f6c1d284bbb8fc3a7d8709c94c8625d96e0b08aa80ec32124d5');
    expect(toHex(lect1SigHash(tx.tx))).toBe('9be4ce9125341be77c82ca728694d548b265c2256dc08281267ce2a1e1139f99');
    expect(toHex(shieldV1Preimage(tx.tx)).startsWith('4c45435f534849454c445f563100')).toBe(true); // "LEC_SHIELD_V1\0"
    expect(toHex(tx.wire).slice(-8)).toBe('7f010000'); // trailer 383 LE

    const parsed = parseLect1Tx(tx.wire);
    expect(parsed.kind).toBe(LECT1_KIND_SHIELD);
    expect(parsed.inputs).toHaveLength(2);
    expect(parsed.outputs).toHaveLength(1);
    expect(parsed.outputs[0]!.valueLem).toBe(580000000n);
    expect(toHex(parsed.cmOut!)).toBe(cmHex);
    expect(parsed.shieldValueLem).toBe(420000000n);
    expect(toHex(encodeLect1Tx(parsed))).toBe(toHex(tx.wire));
    expect((await verifyLect1Signatures(parsed)).ok).toBe(true);
  });

  it('full shield (outputs_count=0) is the minimal 225-byte tx with exact length/trailer', async () => {
    const k = await genKey();
    const s = await buildShieldTx(
      GENESIS,
      [{ txidHex: '11'.repeat(32), vout: 3, key: k }],
      [],
      testCmHex(2),
      BigInt(FAUCET_DRIP_LEM),
    );
    expect(s.wire.length).toBe(LECT1_MIN_SHIELD_BYTES);
    expect(s.wire.length).toBe(225);
    expect(s.tx.outputs).toHaveLength(0);
    expect(parseLect1Tx(s.wire).shieldValueLem).toBe(BigInt(FAUCET_DRIP_LEM));
    expect((await verifyLect1Signatures(parseLect1Tx(s.wire))).ok).toBe(true);
  });

  it('SH-01: kind=3 with inputs_count=0 rejected E-1103', () => {
    expectLecError(() => parseLect1Tx(rawShieldWire({ inputsHex: [] })), /shield inputs 0/);
  });

  it('SH-02: kind=3 with outputs_count=17 rejected E-1103', () => {
    const outputs = Array.from({ length: 17 }, () => ({ valueLem: 1n, accountId: new Uint8Array(20).fill(1) }));
    expectLecError(() => parseLect1Tx(rawShieldWire({ outputs })), /shield outputs 17/);
  });

  it('SH-03: shield_value_lem == 0 rejected (must be > 0)', () => {
    expectLecError(() => parseLect1Tx(rawShieldWire({ shieldValue: 0n })), /shield_value_lem must be > 0/);
  });

  it('SH-04: shield_value_lem = LECT1_MAX_VALUE_LEM + 1 rejected', () => {
    expectLecError(
      () => parseLect1Tx(rawShieldWire({ shieldValue: LECT1_MAX_VALUE_LEM + 1n })),
      /shield_value_lem exceeds/,
    );
  });

  it('SH-05: cm_out = 32 zero bytes rejected (cm != 0)', () => {
    expectLecError(
      () => parseLect1Tx(rawShieldWire({ cm: new Uint8Array(32) })),
      /shield cm_out must be a canonical 0 < cm < q/,
    );
  });

  it('SH-06 / SH-07: cm_out canonical Fr boundary — q and q+1 rejected, q−1 and 1 accepted', () => {
    expectLecError(
      () => parseLect1Tx(rawShieldWire({ cm: le32(BN254_FR_MODULUS) })),
      /shield cm_out must be a canonical/,
    );
    expectLecError(
      () => parseLect1Tx(rawShieldWire({ cm: le32(BN254_FR_MODULUS + 1n) })),
      /shield cm_out must be a canonical/,
    );
    const okMinus1 = parseLect1Tx(rawShieldWire({ cm: le32(BN254_FR_MODULUS - 1n) }));
    expect(okMinus1.cmOut).toEqual(le32(BN254_FR_MODULUS - 1n));
    const okOne = parseLect1Tx(rawShieldWire({ cm: le32(1n) }));
    expect(okOne.cmOut).toEqual(le32(1n));
  });

  it('SH-08: tx_len trailer mismatch and one trailing byte rejected', () => {
    expectLecError(() => parseLect1Tx(rawShieldWire({ trailerDelta: 1 })), /tx_len trailer/);
    expectLecError(() => parseLect1Tx(rawShieldWire({ appendByte: true })), /wire length/);
  });

  it('SH-09: magic LECT2 / version 2 / reserved 1 / network 0x55 rejected', () => {
    expectLecError(() => parseLect1Tx(rawShieldWire({ magic: 'LECT2' })), /bad magic/);
    expectLecError(() => parseLect1Tx(rawShieldWire({ version: 2 })), /unsupported version 2/);
    expectLecError(() => parseLect1Tx(rawShieldWire({ reserved: 1 })), /reserved byte must be 0/);
    expectLecError(() => parseLect1Tx(rawShieldWire({ networkId: 0x55 })), /network_id 0x55/);
  });

  it('SH-10: duplicate input outpoint inside one kind=3 tx rejected', () => {
    const prev = new Uint8Array(32).fill(0x42);
    expectLecError(() => parseLect1Tx(rawShieldWire({ inputsHex: [prev, prev] })), /duplicate input outpoint/);
  });

  it('SH-11: change output value=0 or zero account_id rejected', () => {
    expectLecError(
      () =>
        parseLect1Tx(
          rawShieldWire({ outputs: [{ valueLem: 0n, accountId: new Uint8Array(20).fill(1) }] }),
        ),
      /output 0 value_lem must be > 0/,
    );
    expectLecError(
      () => parseLect1Tx(rawShieldWire({ outputs: [{ valueLem: 5n, accountId: new Uint8Array(20) }] })),
      /output 0 account_id is zero/,
    );
  });

  it('SH-12: Σout + shield_value > MAX_SUPPLY_LEM rejected E-1106', () => {
    let caught: unknown;
    try {
      parseLect1Tx(
        rawShieldWire({
          outputs: [{ valueLem: MAX_SUPPLY_LEM, accountId: new Uint8Array(20).fill(3) }],
          shieldValue: 1n,
        }),
      );
    } catch (err) {
      caught = err;
    }
    expect(caught).toBeInstanceOf(Error);
    expect((caught as { lecCode?: string }).lecCode).toBe('E-1106');
    expect((caught as Error).message).toMatch(/MAX_SUPPLY/);
  });

  it('SH-33: value boundary — 2^53 rejected at parse; MAX_SUPPLY_LEM accepted by parse', () => {
    expectLecError(() => parseLect1Tx(rawShieldWire({ shieldValue: 1n << 53n })), /shield_value_lem exceeds/);
    expectLecError(() => parseLect1Tx(rawShieldWire({ shieldValue: LECT1_MAX_VALUE_LEM })), /shield_value_lem exceeds/);
    expect(parseLect1Tx(rawShieldWire({ shieldValue: MAX_SUPPLY_LEM })).shieldValueLem).toBe(MAX_SUPPLY_LEM);
  });

  it('wire max 8 inputs × 16 outputs = 1,583 B ≤ 4 KiB stream cap; decoder accepts canonical spare change', async () => {
    const k = await genKey();
    const inputs = Array.from({ length: 8 }, (_, i) => ({
      txidHex: toHex(sha256(utf8Encode(`utxo-max-${i}`))),
      vout: i,
      key: k,
    }));
    const outputs = Array.from({ length: 16 }, () => ({ valueLem: 1n, accountId: k.accountId }));
    const s = await buildShieldTx(GENESIS, inputs, outputs, testCmHex(9), 1n);
    expect(s.wire.length).toBe(1583);
    expect(s.wire.length).toBeLessThanOrEqual(LECT1_SHIELD_MAX_TX_BYTES);
    expect(parseLect1Tx(s.wire).inputs).toHaveLength(8);
  });
});

// ═════════════════════════════ 2) signatures & domain — SH-13..SH-17, SH-46 ═════════════════════════════

describe('Phase 9 · Ed25519 LEC_SHIELD_V1 domain + low-S — SH-13..SH-17, SH-46', () => {
  const GENESIS = 'cd'.repeat(32);
  const ED_L = (1n << 252n) + 27742317777372353535851937790883648493n;

  async function validTx() {
    const k = await genKey();
    return buildShieldTx(
      GENESIS,
      [{ txidHex: '33'.repeat(32), vout: 0, key: k }],
      [{ valueLem: 500n, accountId: k.accountId }],
      testCmHex(3),
      1500n,
    );
  }

  it('SH-13: forged signature (bit flip in signature) rejected by verifyLect1Signatures', async () => {
    const s = await validTx();
    const tampered = encodeLect1Tx(parseLect1Tx(s.wire));
    const idx = tampered.length - 4 - 40 - 64 + 10; // first input's signature area
    tampered[idx] = tampered[idx]! ^ 0x01;
    const parsed = parseLect1Tx(tampered);
    const ver = await verifyLect1Signatures(parsed);
    expect(ver.ok).toBe(false);
  });

  it('SH-14: high-S malleated signature (S + L) rejected by strict RFC-8032 check', async () => {
    const s = await validTx();
    const tx = parseLect1Tx(s.wire);
    const sig = tx.inputs[0]!.signature.slice();
    let S = 0n;
    for (let i = 31; i >= 0; i--) S = (S << 8n) | BigInt(sig[32 + i]!);
    let S2 = S + ED_L;
    for (let i = 0; i < 32; i++) {
      sig[32 + i] = Number(S2 & 0xffn);
      S2 >>= 8n;
    }
    const strict = ed25519StrictCheck(tx.inputs[0]!.spenderPk, sig);
    expect(strict.ok).toBe(false);
    expect(strict.reason).toMatch(/S >= L/);
    tx.inputs[0]!.signature = sig;
    expect((await verifyLect1Signatures(tx)).ok).toBe(false);
  });

  it('SH-15: kind=3 signed with the kind-1 LECT1_SIGN_V1 digest rejected (domain separation)', async () => {
    const k = await genKey();
    const s = await buildShieldTx(
      GENESIS,
      [{ txidHex: '44'.repeat(32), vout: 0, key: k }],
      [],
      testCmHex(4),
      900n,
      { signDigest: 'kind1' },
    );
    const ver = await verifyLect1Signatures(parseLect1Tx(s.wire));
    expect(ver.ok).toBe(false);
  });

  it('SH-16: swapping cm_out after signing invalidates the signature (cm is in the preimage)', async () => {
    const s = await validTx();
    const tx = parseLect1Tx(s.wire);
    tx.cmOut = fromHex(testCmHex(99));
    const ver = await verifyLect1Signatures(tx);
    expect(ver.ok).toBe(false);
    // ... and the preimage demonstrably contains the cm bytes
    const fresh = await validTx();
    expect(toHex(shieldV1Preimage(fresh.tx))).toContain(toHex(fresh.tx.cmOut!));
  });

  it('SH-17: changing shield_value_lem ±1 invalidates the signature', async () => {
    const s = await validTx();
    const tx = parseLect1Tx(s.wire);
    tx.shieldValueLem = tx.shieldValueLem! + 1n;
    expect((await verifyLect1Signatures(tx)).ok).toBe(false);
    const tx2 = parseLect1Tx(s.wire);
    tx2.shieldValueLem = tx2.shieldValueLem! - 1n;
    expect((await verifyLect1Signatures(tx2)).ok).toBe(false);
  });

  it('SH-46: flipping one byte of cm_out / shield_value inside a LECBLK2 body changes body_root and block_id', async () => {
    const s = await validTx();
    const wire = s.wire;
    const cmOffset = wire.length - 4 - 40;
    const flipped = wire.slice();
    flipped[cmOffset] = flipped[cmOffset]! ^ 0x01;
    const r1 = computeBodyRootHex([], [wire], [], []);
    const r2 = computeBodyRootHex([], [flipped], [], []);
    expect(r1).not.toBe(r2);
    expect(computeBlockIdHex('11'.repeat(32), r1)).not.toBe(computeBlockIdHex('11'.repeat(32), r2));
    // Same via the LECBLK4/V2 domain when mints are present.
    const v2a = computeBodyRootHex([], [wire], [], [new Uint8Array(144)]);
    const v2b = computeBodyRootHex([], [flipped], [], [new Uint8Array(144)]);
    expect(v2a).not.toBe(v2b);
  });
});

// ═════════════════════════════ 3) H-1 signed-64 value_balance policy ═════════════════════════════

describe('Phase 9 · H-1 — checkShieldedPolicy signed-64 value_balance range + integer sum', () => {
  const TWO64 = 1n << 64n;

  function mutate(parsed: ParsedShieldedBundle, vbs: bigint[], feeLem: bigint): ParsedShieldedBundle {
    const actions = parsed.actions.map((a, i) => {
      if (vbs[i] === undefined) return { ...a };
      const vb = vbs[i]!;
      const bytes = le32(vb);
      return {
        ...a,
        valueBalance: bytes,
        valueBalanceFr: vb,
        isDummy: a.nfFr === 0n,
      };
    });
    const publicInputs = parsed.publicInputs.slice();
    actions.forEach((a, i) => publicInputs.set(a.valueBalance, (4 * i + 4) * 32));
    return { ...parsed, actions, publicInputs, feeLem };
  }

  it('honest fixture bundle (Σ signed = 0 = fee) still accepted; (+1, −1) pair accepted', () => {
    const ok = checkShieldedPolicy(parsed2);
    expect(ok.ok).toBe(true);
    if (ok.ok) expect(ok.sumValueBalanceModQ).toBe(0n);
    const pair = mutate(parsed2, [1n, BN254_FR_MODULUS - 1n], 0n);
    expect(checkShieldedPolicy(pair).ok).toBe(true);
  });

  it('rejects vb = q−1 when fee carries the modular sum (q−1) but integer signed sum is −1', () => {
    const b = mutate(parsed2, [BN254_FR_MODULUS - 1n, 0n], BN254_FR_MODULUS - 1n);
    const r = checkShieldedPolicy(b);
    expect(r.ok).toBe(false);
    if (!r.ok) {
      expect(r.code).toBe('VALUE_BALANCE');
      expect(r.message).toMatch(/H-1/);
    }
  });

  it('rejects value_balance outside signed-64 range: 2^64 and q − 2^64', () => {
    const a = mutate(parsed2, [TWO64, 0n], 0n);
    const ra = checkShieldedPolicy(a);
    expect(ra.ok).toBe(false);
    if (!ra.ok) expect(ra.message).toMatch(/outside the signed-64 range/);
    const b = mutate(parsed2, [BN254_FR_MODULUS - TWO64, 0n], 0n);
    const rb = checkShieldedPolicy(b);
    expect(rb.ok).toBe(false);
    if (!rb.ok) expect(rb.message).toMatch(/outside the signed-64 range/);
  });

  it('rejects modular wraparound where Σ mod q == fee but integer Σ != fee', () => {
    // vb0 = q−1 (−1 signed), vb1 = 0 → mod sum q−1 = fee; integer sum −1 ≠ fee.
    const b = mutate(parsed2, [BN254_FR_MODULUS - 1n, 0n], BN254_FR_MODULUS - 1n);
    expect(checkShieldedPolicy(b).ok).toBe(false);
  });
});

// ═════════════════════════════ 4) E2E: fund → shield → mine → accounting ═════════════════════════════

describe('Phase 9 · E2E Shield E2E — submit → work → mine → supply/Turnstile/V2 root (SH-38, SH-43, SH-44)', () => {
  it('full shield lifecycle: public UTXO spent, change created, leaf appended (source shield), Turnstile conserved, V2 root switch', async () => {
    const node = await makeNode();
    const A = await genKey();
    const [mintTxid] = await fundPublic(node, A, 1);
    const genesis = node.doObj.readMeta().genesis_hash;

    // After the mint block (height 1): V1 UTXO-set root, value_pools_v2=false.
    const meta1 = node.doObj.readMeta();
    expect(meta1.tip_height).toBe(1);
    expect(meta1.value_pools_v2).toBeFalsy();
    const v1RootAfterMint = publicUtxoRoot([
      { txid: fromHex(mintTxid), vout: 0, valueLem: BigInt(FAUCET_DRIP_LEM), accountId: A.accountId },
    ]);
    expect(meta1.value_pools_root).toBe(v1RootAfterMint);

    // Shield 4.2 LEC of the 10 LEC UTXO, 5.8 LEC change back to A.
    const cmHex = testCmHex(10);
    const shield = await buildShieldTx(
      genesis,
      [{ txidHex: mintTxid, vout: 0, key: A }],
      [{ valueLem: 580_000_000n, accountId: A.accountId }],
      cmHex,
      420_000_000n,
    );
    const res = await httpRaw('POST', '/v1/submit', shield.wire, { 'content-type': LECSHIELD1_MEDIA_TYPE }, node.env);
    const text = await res.text();
    const body = JSON.parse(text) as Record<string, any>;
    expect(res.status, text).toBe(202);
    expect(body.kind).toBe('shield');
    expect(body.txid).toBe(shield.txid);
    // SH-50 (cloud side): no-store, no wildcard CORS.
    expect(res.headers.get('cache-control')).toContain('no-store');
    expect(res.headers.get('access-control-allow-origin')).toBeNull();

    // Mempool: pending_public_txs kind=3 + pending_cm row; nothing counted yet.
    expect(count(node.tdo.sql, 'pending_public_txs', 'kind = 3 AND verified = 1')).toBe(1);
    expect(count(node.tdo.sql, 'pending_cm', "source = 'shield'")).toBe(1);
    expect(count(node.tdo.sql, 'shield_txs')).toBe(0);
    const stPending = await httpJson('GET', '/v1/shielded/status', undefined, {}, node.env);
    expect(stPending.body!.shield_pending_count).toBe(1);
    expect(stPending.body!.shield_tx_count).toBe(0);
    expect(stPending.body!.total_shielded_in_lem).toBe('0');
    expect(stPending.body!.turnstile_ok).toBe(true);

    // The miner's /v1/work offers the shield tx as pending.public_hex.
    const w = await freshWork(node);
    expect(w.status).toBe(200);
    expect(w.body!.pending.public_hex).toContain(toHex(shield.wire));
    const mined = await mineNext(node, { publicTxs: [fromHex(w.body!.pending.public_hex[0])] });
    expect(mined.status, JSON.stringify(mined.body)).toBe(202);
    expect(mined.body!.shieldTxCount).toBe(1);
    expect(mined.body!.shieldedLeafCount).toBe(1);

    const meta2 = node.doObj.readMeta();
    expect(meta2.tip_height).toBe(2);
    // SH-43 supply accounting: public −4.2, pool +4.2, total_shielded_in +4.2, issuance constant.
    expect(meta2.public_utxo_supply_lem).toBe('580000000');
    expect(meta2.shielded_pool_supply_lem).toBe('420000000');
    expect(meta2.faucet_minted_lem).toBe(String(FAUCET_DRIP_LEM));

    // Bookkeeping rows.
    expect(count(node.tdo.sql, 'shield_txs')).toBe(1);
    expect(count(node.tdo.sql, 'pending_public_txs', 'kind = 3')).toBe(0);
    expect(count(node.tdo.sql, 'pending_cm')).toBe(0);
    expect(count(node.tdo.sql, 'nct_leaves', "source = 'shield'")).toBe(1);
    expect(count(node.tdo.sql, 'nct_leaves')).toBe(1);
    const leafRow = node.tdo.sql.db
      .prepare('SELECT leaf_index, height, source, txid, cm FROM nct_leaves')
      .get() as { leaf_index: number; height: number; source: string; txid: Uint8Array; cm: Uint8Array };
    expect(Number(leafRow.leaf_index)).toBe(0);
    expect(Number(leafRow.height)).toBe(2);
    expect(leafRow.source).toBe('shield');
    expect(toHex(leafRow.txid)).toBe(shield.txid);
    expect(toHex(leafRow.cm)).toBe(cmHex);
    const nct = loadNctState(node.tdo.sql);
    expect(nct.treeSize).toBe(1);
    expect(nct.rootHex).toBe(nctRootHex(appendNctLeaves(emptyNctState(), [testCmFr(10)]).state));
    expect(meta2.note_tree_size).toBe(1);
    expect(meta2.note_root).toBe(nct.rootHex);

    // SH-44 V1→V2: block 2's header carried the parent V1 root; post-apply meta is the V2 composite.
    expect(toHex(mined.header.valuePoolsRoot)).toBe(v1RootAfterMint);
    expect(meta2.value_pools_v2).toBe(true);
    const utxoRootAfterShield = publicUtxoRoot([
      { txid: fromHex(shield.txid), vout: 0, valueLem: 580_000_000n, accountId: A.accountId },
    ]);
    const v2Root = computeValuePoolsRootV2(
      utxoRootAfterShield,
      580_000_000n,
      420_000_000n,
      420_000_000n,
      0n,
    );
    expect(meta2.value_pools_root).toBe(v2Root);

    // Next (empty) block commits the V2 root and is accepted.
    const empty = await mineNext(node);
    expect(empty.status, JSON.stringify(empty.body)).toBe(202);
    expect(toHex(empty.header.valuePoolsRoot)).toBe(v2Root);
    // A block header whose value_pools_root is tampered by ±1 lem is rejected E-1105 BAD_PARENT (SH-30/44).
    const tamperedBits = fromHex(v2Root);
    tamperedBits[0] = tamperedBits[0]! ^ 0x01;
    const tampered = await mineNext(node, { tipOverride: { value_pools_root: toHex(tamperedBits) } });
    expect(tampered.status).toBe(409);
    expect(tampered.body!.error.lec_code).toBe('E-1105');
    expect(tampered.body!.error.message).toMatch(/BAD_PARENT/);

    // SH-38: /v1/shielded/status exposes real shield counters + honest Turnstile.
    const st = await httpJson('GET', '/v1/shielded/status', undefined, {}, node.env);
    expect(st.status).toBe(200);
    expect(st.body!.shield_tx_count).toBe(1);
    expect(st.body!.public_to_shielded_count).toBe(1);
    expect(st.body!.shield_pending_count).toBe(0);
    expect(st.body!.shield_last_height).toBe(2);
    expect(st.body!.total_shielded_in_lem).toBe('420000000');
    expect(st.body!.total_unshielded_out_lem).toBe('0');
    expect(st.body!.shielded_pool_balance_lem).toBe('420000000');
    expect(st.body!.shielded_pool_supply_lem).toBe('420000000');
    expect(st.body!.shielded_faucet_minted_lem).toBe('0');
    expect(st.body!.tracked_issuance_lem).toBe(String(FAUCET_DRIP_LEM));
    expect(st.body!.public_plus_shielded_lem).toBe(String(FAUCET_DRIP_LEM));
    expect(st.body!.turnstile_ok).toBe(true);
    expect(st.body!.turnstile_violation).toBe(false);
    expect(st.body!.turnstile_root_v1).toMatch(/^[0-9a-f]{64}$/);
    expect(st.body!.value_pools_v2_active).toBe(true);
    expect(st.body!.shielded_leaf_count).toBe(1);
    expect(st.body!.shielded_leaf_count_by_source).toEqual({ mint: 0, shielded_tx: 0, shield: 1 });
    expect(st.body!.shielded_note_tree_size).toBe(1);

    // /v1/value-pools + /v1/turnstile alias: real sums, distinct from the projection, V2 root exposed.
    for (const p of ['/v1/value-pools', '/v1/turnstile']) {
      const vp = await httpJson('GET', p, undefined, {}, node.env);
      expect(vp.status).toBe(200);
      expect(vp.body!.total_shielded_in_lem).toBe('420000000');
      expect(vp.body!.total_unshielded_out_lem).toBe('0');
      expect(vp.body!.shielded_faucet_minted_lem).toBe('0');
      expect(vp.body!.shielded_pool_balance_lem).toBe('420000000');
      expect(vp.body!.shielded_pool_supply_lem).toBe('420000000');
      expect(vp.body!.tracked_issuance_lem).toBe(String(FAUCET_DRIP_LEM));
      expect(vp.body!.turnstile_ok).toBe(true);
      expect(vp.body!.turnstile_violation).toBe(false);
      expect(vp.body!.public_to_shielded_count).toBe(1);
      expect(vp.body!.value_pools_v2_active).toBe(true);
      expect(vp.body!.value_pools_root_v2).toBe(v2Root);
      expect(vp.body!.value_pools_root).toBe(v2Root);
      expect(typeof vp.body!.projection_note).toBe('string');
      expect(vp.body!.turnstile_root_v1).toMatch(/^[0-9a-f]{64}$/);
    }

    // /v1/shielded/leaves returns the shield leaf.
    const leaves = await httpJson('GET', '/v1/shielded/leaves?from=0&limit=10', undefined, {}, node.env);
    expect(leaves.body!.count).toBe(1);
    expect(leaves.body!.leaves[0].cm_hex).toBe(cmHex);
    expect(leaves.body!.leaves[0].source).toBe('shield');
    expect(leaves.body!.note_root).toBe(nct.rootHex);

    // Wallet public account: change UTXO 5.8 LEC spendable, original 10 LEC spent.
    const acct = await httpJson('GET', `/v1/public/account?account_id=${A.accountIdHex}`, undefined, {}, node.env);
    expect(acct.body!.confirmed_lem).toBe(580_000_000);
  });

  it('SH-39: simulated negative shielded pool ⇒ turnstile_violation true, ok false, root changes (never silent)', async () => {
    const node = await makeNode();
    const A = await genKey();
    const [mintTxid] = await fundPublic(node, A, 1);
    const genesis = node.doObj.readMeta().genesis_hash;
    const shield = await buildShieldTx(
      genesis,
      [{ txidHex: mintTxid, vout: 0, key: A }],
      [],
      testCmHex(11),
      BigInt(FAUCET_DRIP_LEM),
    );
    expect((await httpJson('POST', '/v1/submit', shield.wire, { 'content-type': LECSHIELD1_MEDIA_TYPE }, node.env)).status).toBe(202);
    expect((await mineNext(node, { publicTxs: [shield.wire] })).status).toBe(202);
    const okView = node.doObj.getValuePoolsView();
    expect(okView.turnstile_ok).toBe(true);
    const okRoot = okView.turnstile_root_v1;
    // Simulate an unshield of 20 LEC (more than the pool holds) via a tampered counter.
    const original = node.doObj.unshieldedOutLem.bind(node.doObj);
    (node.doObj as unknown as { unshieldedOutLem: () => bigint }).unshieldedOutLem = () => 20n * ONE_LEC;
    const bad = node.doObj.getValuePoolsView();
    expect(bad.shielded_pool_balance_lem).toBe(String(BigInt(FAUCET_DRIP_LEM) - 20n * ONE_LEC));
    expect(bad.turnstile_violation).toBe(true);
    expect(bad.turnstile_ok).toBe(false);
    expect(bad.turnstile_root_v1).not.toBe(okRoot);
    (node.doObj as unknown as { unshieldedOutLem: typeof original }).unshieldedOutLem = original;
    expect(node.doObj.getValuePoolsView().turnstile_ok).toBe(true);
  });
});

// ═════════════════════════════ 5) mempool + submit gates — SH-18..SH-26, SH-47 ═════════════════════════════

describe('Phase 9 · mempool validation + /v1/submit media/stream gates — SH-18..SH-26, SH-47', () => {
  it('SH-47: strict Content-Type ↔ magic/kind gate, 4 KiB stream cap, lecunshield1 fail-closed 501', async () => {
    const node = await makeNode();
    const A = await genKey();
    const [mintTxid] = await fundPublic(node, A, 1);
    const genesis = node.doObj.readMeta().genesis_hash;
    const shield = await buildShieldTx(
      genesis,
      [{ txidHex: mintTxid, vout: 0, key: A }],
      [],
      testCmHex(20),
      BigInt(FAUCET_DRIP_LEM),
    );
    const transfer = await buildTransferTx(
      genesis,
      [{ txidHex: mintTxid, vout: 0, key: A }],
      [{ valueLem: BigInt(FAUCET_DRIP_LEM), accountId: A.accountId }],
    );
    const doCallsBefore = (node.env.CHAIN_DO as InProcessDoNamespace).countPathPrefix('/internal/submit');

    // Unknown media (JSON / octet-stream / text) ⇒ 415 before body read / DO call.
    for (const ct of ['application/json', 'text/plain', 'application/x-www-form-urlencoded']) {
      const r = await httpJson('POST', '/v1/submit', shield.wire, { 'content-type': ct }, node.env);
      expect(r.status, ct).toBe(415);
      expect(r.body!.error.message).toMatch(/UNSUPPORTED_MEDIA_TYPE/);
    }
    // lecshield1 with kind=1 → 400 E-1103
    let r = await httpJson('POST', '/v1/submit', transfer.wire, { 'content-type': LECSHIELD1_MEDIA_TYPE }, node.env);
    expect(r.status).toBe(400);
    expect(r.body!.error.lec_code).toBe('E-1103');
    expect(r.body!.error.message).toMatch(/MEDIA_MAGIC_MISMATCH/);
    // lect1 with kind=3 → 400 E-1103
    r = await httpJson('POST', '/v1/submit', shield.wire, { 'content-type': 'application/lect1' }, node.env);
    expect(r.status).toBe(400);
    expect(r.body!.error.message).toMatch(/MEDIA_MAGIC_MISMATCH/);
    // octet-stream with kind=3 → 400 E-1103 (no fallback)
    r = await httpJson('POST', '/v1/submit', shield.wire, { 'content-type': 'application/octet-stream' }, node.env);
    expect(r.status).toBe(400);
    expect(r.body!.error.message).toMatch(/MEDIA_MAGIC_MISMATCH/);
    // lecshield1 with LECS1 bundle → 400
    r = await httpJson('POST', '/v1/submit', bundle2Bytes, { 'content-type': LECSHIELD1_MEDIA_TYPE }, node.env);
    expect(r.status).toBe(400);
    expect(r.body!.error.message).toMatch(/MEDIA_MAGIC_MISMATCH/);
    // lecshield1 with kind=2 mint-shaped bytes → 400 E-1103
    const mintBytes = await buildMintTx(genesis, A.accountId, 999n);
    r = await httpJson('POST', '/v1/submit', mintBytes.wire, { 'content-type': LECSHIELD1_MEDIA_TYPE }, node.env);
    expect(r.status).toBe(400);
    expect(r.body!.error.message).toMatch(/MEDIA_MAGIC_MISMATCH/);
    // application/lecunshield1 is fail-closed 501 until circuit v2.
    r = await httpJson('POST', '/v1/submit', new Uint8Array(64), { 'content-type': LECUNSHIELD1_MEDIA_TYPE }, node.env);
    expect(r.status).toBe(501);
    expect(r.body!.error.message).toMatch(/UNSHIELD_DISABLED/);
    // Oversize (4 KiB + 1) → 413 E-1106 before any DO hop (content-length and streamed).
    const oversize = new Uint8Array(LECT1_SHIELD_MAX_TX_BYTES + 1);
    oversize.set(shield.wire.subarray(0, 5), 0);
    r = await httpJson('POST', '/v1/submit', oversize, { 'content-type': LECSHIELD1_MEDIA_TYPE }, node.env);
    expect(r.status).toBe(413);
    expect(r.body!.error.lec_code).toBe('E-1106');
    r = await httpJson(
      'POST',
      '/v1/submit',
      oversize,
      { 'content-type': LECSHIELD1_MEDIA_TYPE, 'content-length': String(oversize.length) },
      node.env,
    );
    expect(r.status).toBe(413);
    // At exactly 4 KiB the cap passes; the junk body is rejected at parse (400), not 413.
    const atCap = new Uint8Array(LECT1_SHIELD_MAX_TX_BYTES);
    atCap.set(shield.wire.subarray(0, 10), 0);
    r = await httpJson('POST', '/v1/submit', atCap, { 'content-type': LECSHIELD1_MEDIA_TYPE }, node.env);
    expect(r.status).toBe(400);
    // Foreign Origin on the write route → 403 (same-origin only).
    r = await httpJson(
      'POST',
      '/v1/submit',
      shield.wire,
      { 'content-type': LECSHIELD1_MEDIA_TYPE, origin: 'https://evil.example' },
      node.env,
    );
    expect(r.status).toBe(403);
    // Zero DO submit calls for every rejected request above.
    expect((node.env.CHAIN_DO as InProcessDoNamespace).countPathPrefix('/internal/submit')).toBe(doCallsBefore);
    // The valid shield still goes through after all the rejections.
    r = await httpJson('POST', '/v1/submit', shield.wire, { 'content-type': LECSHIELD1_MEDIA_TYPE }, node.env);
    expect(r.status).toBe(202);
  });

  it('SH-18: UTXO reserved by a pending transfer ⇒ shield spending the same outpoint 409 OUTPOINT_RESERVED', async () => {
    const node = await makeNode();
    const A = await genKey();
    const B = await genKey();
    const [mintTxid] = await fundPublic(node, A, 1);
    const genesis = node.doObj.readMeta().genesis_hash;
    const transfer = await buildTransferTx(
      genesis,
      [{ txidHex: mintTxid, vout: 0, key: A }],
      [{ valueLem: BigInt(FAUCET_DRIP_LEM), accountId: B.accountId }],
    );
    expect((await httpJson('POST', '/v1/submit', transfer.wire, { 'content-type': 'application/lect1' }, node.env)).status).toBe(202);
    const shield = await buildShieldTx(
      genesis,
      [{ txidHex: mintTxid, vout: 0, key: A }],
      [],
      testCmHex(21),
      BigInt(FAUCET_DRIP_LEM),
    );
    const r = await httpJson('POST', '/v1/submit', shield.wire, { 'content-type': LECSHIELD1_MEDIA_TYPE }, node.env);
    expect(r.status).toBe(409);
    expect(r.body!.error.message).toMatch(/OUTPOINT_RESERVED/);
  });

  it('SH-19: shield consuming a UTXO not owned by spender_pk ⇒ 422 INPUT_OWNER_MISMATCH', async () => {
    const node = await makeNode();
    const A = await genKey();
    const B = await genKey();
    const [mintTxid] = await fundPublic(node, A, 1);
    const genesis = node.doObj.readMeta().genesis_hash;
    const shield = await buildShieldTx(
      genesis,
      [{ txidHex: mintTxid, vout: 0, key: B, signer: B }],
      [],
      testCmHex(22),
      BigInt(FAUCET_DRIP_LEM),
    );
    // spender_pk must be B's but then account owner is A → mismatch. Also test spender_pk=A signed by B → sig invalid.
    const r = await httpJson('POST', '/v1/submit', shield.wire, { 'content-type': LECSHIELD1_MEDIA_TYPE }, node.env);
    expect(r.status).toBe(422);
    expect(r.body!.error.message).toMatch(/INPUT_OWNER_MISMATCH/);
  });

  it('SH-20: Σin != Σout + shield (±1 lem) ⇒ E-1103 VALUE_CONSERVATION (mempool and admission)', async () => {
    const node = await makeNode();
    const A = await genKey();
    const [mintTxid] = await fundPublic(node, A, 1);
    const genesis = node.doObj.readMeta().genesis_hash;
    const over = await buildShieldTx(
      genesis,
      [{ txidHex: mintTxid, vout: 0, key: A }],
      [],
      testCmHex(23),
      BigInt(FAUCET_DRIP_LEM) + 1n,
    );
    const r = await httpJson('POST', '/v1/submit', over.wire, { 'content-type': LECSHIELD1_MEDIA_TYPE }, node.env);
    expect(r.status).toBe(400);
    expect(r.body!.error.message).toMatch(/VALUE_CONSERVATION/);
    const under = await buildShieldTx(
      genesis,
      [{ txidHex: mintTxid, vout: 0, key: A }],
      [{ valueLem: 1n, accountId: A.accountId }],
      testCmHex(24),
      BigInt(FAUCET_DRIP_LEM) - 2n,
    );
    // Bypass the mempool: direct block admission still enforces conservation.
    const mined = await mineNext(node, { publicTxs: [under.wire] });
    expect(mined.status).toBe(400);
    expect(mined.body!.error.message).toMatch(/VALUE_CONSERVATION/);
    expect(node.doObj.readMeta().tip_height).toBe(1);
  });

  it('SH-21 / SH-22: cross-flow UNIQUE(cm) — shield vs pending shielded mint and vs pending LECS1 bundle cm_out (both orders)', async () => {
    // (a) pending shielded mint → shield with same cm ⇒ 409 DUPLICATE_CM
    {
      const node = await makeNode();
      const A = await genKey();
      const [mintTxid] = await fundPublic(node, A, 1);
      const genesis = node.doObj.readMeta().genesis_hash;
      const { publicKeyHex } = await getCachedSigningKey(fromHex(FAUCET_SEED_HEX));
      const cmHex = testCmHex(30);
      const reserved = node.doObj.reserveShieldedMint({ cmHex, faucetPkHex: publicKeyHex, nowSec: node.now.value });
      expect(reserved.state).toBe('reserved');
      expect(count(node.tdo.sql, 'pending_cm', "source = 'mint'")).toBe(1);
      const shield = await buildShieldTx(
        genesis,
        [{ txidHex: mintTxid, vout: 0, key: A }],
        [],
        cmHex,
        BigInt(FAUCET_DRIP_LEM),
      );
      const r = await httpJson('POST', '/v1/submit', shield.wire, { 'content-type': LECSHIELD1_MEDIA_TYPE }, node.env);
      expect(r.status).toBe(409);
      expect(r.body!.error.message).toMatch(/DUPLICATE_CM/);
      // reverse order: shield pending first, then reserveShieldedMint same cm ⇒ 409
      const node2 = await makeNode();
      const A2 = await genKey();
      const [m2] = await fundPublic(node2, A2, 1);
      const g2 = node2.doObj.readMeta().genesis_hash;
      const shield2 = await buildShieldTx(
        g2,
        [{ txidHex: m2, vout: 0, key: A2 }],
        [],
        cmHex,
        BigInt(FAUCET_DRIP_LEM),
      );
      expect((await httpJson('POST', '/v1/submit', shield2.wire, { 'content-type': LECSHIELD1_MEDIA_TYPE }, node2.env)).status).toBe(202);
      let err: unknown;
      try {
        node2.doObj.reserveShieldedMint({ cmHex, faucetPkHex: publicKeyHex, nowSec: node2.now.value });
      } catch (e) {
        err = e;
      }
      expect(err).toBeInstanceOf(Error);
      expect((err as { message: string }).message).toMatch(/DUPLICATE_CM/);
    }
    // (b) pending LECS1 bundle cm_out ↔ shield cm (both orders)
    const bundleCmHex = toHex(parsed2.actions[0]!.cmOut);
    {
      const node = await makeNode();
      const A = await genKey();
      const [mintTxid] = await fundPublic(node, A, 1);
      const genesis = node.doObj.readMeta().genesis_hash;
      // seed the fixture bundle anchors so the bundle is policy-admissible
      for (let i = 0; i < 2; i++) {
        const anchorHex = toHex(readFix('inputs2_shielded.bin').slice((4 * i + 1) * 32, (4 * i + 1) * 32 + 32));
        node.tdo.sql.exec(
          `INSERT INTO valid_anchors (anchor, height, tree_size) VALUES (?1, 0, 0) ON CONFLICT(anchor) DO NOTHING`,
          anchorHex.toLowerCase(),
        );
      }
      const sub = await node.doObj.fetch(
        new Request('https://chain-do.internal/internal/submit-shielded', {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ bytes_hex: toHex(bundle2Bytes), verified: true, nowSec: node.now.value }),
        }),
      );
      expect(sub.status).toBe(202);
      expect(count(node.tdo.sql, 'pending_cm', "source = 'shielded_tx'")).toBe(2);
      const shield = await buildShieldTx(
        genesis,
        [{ txidHex: mintTxid, vout: 0, key: A }],
        [],
        bundleCmHex,
        BigInt(FAUCET_DRIP_LEM),
      );
      const r = await httpJson('POST', '/v1/submit', shield.wire, { 'content-type': LECSHIELD1_MEDIA_TYPE }, node.env);
      expect(r.status).toBe(409);
      expect(r.body!.error.message).toMatch(/DUPLICATE_CM/);

      // reverse: shield pending first, then bundle with cm_out == shield cm
      const node2 = await makeNode();
      const A2 = await genKey();
      const [m2] = await fundPublic(node2, A2, 1);
      const g2 = node2.doObj.readMeta().genesis_hash;
      for (let i = 0; i < 2; i++) {
        const anchorHex = toHex(readFix('inputs2_shielded.bin').slice((4 * i + 1) * 32, (4 * i + 1) * 32 + 32));
        node2.tdo.sql.exec(
          `INSERT INTO valid_anchors (anchor, height, tree_size) VALUES (?1, 0, 0) ON CONFLICT(anchor) DO NOTHING`,
          anchorHex.toLowerCase(),
        );
      }
      const shield2 = await buildShieldTx(
        g2,
        [{ txidHex: m2, vout: 0, key: A2 }],
        [],
        bundleCmHex,
        BigInt(FAUCET_DRIP_LEM),
      );
      expect((await httpJson('POST', '/v1/submit', shield2.wire, { 'content-type': LECSHIELD1_MEDIA_TYPE }, node2.env)).status).toBe(202);
      const sub2 = await node2.doObj.fetch(
        new Request('https://chain-do.internal/internal/submit-shielded', {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ bytes_hex: toHex(bundle2Bytes), verified: true, nowSec: node2.now.value }),
        }),
      );
      expect(sub2.status).toBe(409);
      const j = (await sub2.json()) as { error?: { message?: string } };
      expect(String(j.error?.message)).toMatch(/DUPLICATE_CM/);
    }
  });

  it('SH-23: duplicate cm vs mined nct_leaves (shield leaf and mint leaf) ⇒ 409 DUPLICATE_CM', async () => {
    const node = await makeNode();
    const A = await genKey();
    const [u1, u2] = await fundPublic(node, A, 2);
    const genesis = node.doObj.readMeta().genesis_hash;
    const cmHex = testCmHex(40);
    const s1 = await buildShieldTx(
      genesis,
      [{ txidHex: u1!, vout: 0, key: A }],
      [],
      cmHex,
      BigInt(FAUCET_DRIP_LEM),
    );
    expect((await httpJson('POST', '/v1/submit', s1.wire, { 'content-type': LECSHIELD1_MEDIA_TYPE }, node.env)).status).toBe(202);
    expect((await mineNext(node, { publicTxs: [s1.wire] })).status).toBe(202);
    expect(count(node.tdo.sql, 'nct_leaves', "source = 'shield'")).toBe(1);
    // second shield with the same cm from a different unspent UTXO → mined leaf collision
    const s2 = await buildShieldTx(
      genesis,
      [{ txidHex: u2!, vout: 0, key: A }],
      [],
      cmHex,
      BigInt(FAUCET_DRIP_LEM),
    );
    let r = await httpJson('POST', '/v1/submit', s2.wire, { 'content-type': LECSHIELD1_MEDIA_TYPE }, node.env);
    expect(r.status).toBe(409);
    expect(r.body!.error.message).toMatch(/DUPLICATE_CM/);
    // mint-kind leaf collision (layer 2 mined table)
    const mintCm = testCmHex(41);
    node.tdo.sql.exec(
      `INSERT INTO nct_leaves (leaf_index, cm, height, source, txid) VALUES (?1, ?2, 1, 'mint', ?3)`,
      9,
      toBlob(fromHex(mintCm)),
      toBlob(new Uint8Array(32).fill(1)),
    );
    const s3 = await buildShieldTx(
      genesis,
      [{ txidHex: u2!, vout: 0, key: A }],
      [],
      mintCm,
      BigInt(FAUCET_DRIP_LEM),
    );
    r = await httpJson('POST', '/v1/submit', s3.wire, { 'content-type': LECSHIELD1_MEDIA_TYPE }, node.env);
    expect(r.status).toBe(409);
    expect(r.body!.error.message).toMatch(/DUPLICATE_CM/);
  });

  it('SH-24: same shield txid resubmitted ⇒ idempotent duplicate:true, single pending row/reservation', async () => {
    const node = await makeNode();
    const A = await genKey();
    const [u1] = await fundPublic(node, A, 1);
    const genesis = node.doObj.readMeta().genesis_hash;
    const s = await buildShieldTx(
      genesis,
      [{ txidHex: u1!, vout: 0, key: A }],
      [],
      testCmHex(42),
      BigInt(FAUCET_DRIP_LEM),
    );
    const r1 = await httpJson('POST', '/v1/submit', s.wire, { 'content-type': LECSHIELD1_MEDIA_TYPE }, node.env);
    expect(r1.status).toBe(202);
    const r2 = await httpJson('POST', '/v1/submit', s.wire, { 'content-type': LECSHIELD1_MEDIA_TYPE }, node.env);
    expect(r2.status).toBe(202);
    expect(r2.body!.duplicate).toBe(true);
    expect(count(node.tdo.sql, 'pending_public_txs', 'kind = 3')).toBe(1);
    expect(count(node.tdo.sql, 'pending_cm')).toBe(1);
  });

  it('SH-25: expired shield tx (expiry_height < tip) ⇒ E-1103 LECT1_EXPIRED', async () => {
    const node = await makeNode();
    const A = await genKey();
    const [u1] = await fundPublic(node, A, 1);
    // mine an empty block → tip 2
    expect((await mineNext(node)).status).toBe(202);
    const genesis = node.doObj.readMeta().genesis_hash;
    const s = await buildShieldTx(
      genesis,
      [{ txidHex: u1!, vout: 0, key: A }],
      [],
      testCmHex(43),
      BigInt(FAUCET_DRIP_LEM),
      { expiryHeight: 1n },
    );
    const r = await httpJson('POST', '/v1/submit', s.wire, { 'content-type': LECSHIELD1_MEDIA_TYPE }, node.env);
    expect(r.status).toBe(400);
    expect(r.body!.error.message).toMatch(/LECT1_EXPIRED/);
  });

  it('SH-26: mempool full (256 verified pending) ⇒ E-1107 NODE_PAUSED', async () => {
    const node = await makeNode();
    const A = await genKey();
    const [u1] = await fundPublic(node, A, 1);
    for (let i = 0; i < PUBLIC_MEMPOOL_CAP; i++) {
      const txid = new Uint8Array(32);
      txid[0] = i & 0xff;
      txid[1] = (i >> 8) & 0xff;
      txid[31] = 0xee;
      node.tdo.sql.exec(
        `INSERT INTO pending_public_txs (txid, kind, received_at, expiry_height, payload, verified, mint_nonce)
         VALUES (?1, 1, ?2, 0, ?3, 1, NULL)`,
        toBlob(txid),
        node.now.value,
        toBlob(new Uint8Array([1, 2, 3])),
      );
    }
    expect(node.doObj.getShieldedStatusView().shield_pending_count).toBe(0);
    const genesis = node.doObj.readMeta().genesis_hash;
    const s = await buildShieldTx(
      genesis,
      [{ txidHex: u1!, vout: 0, key: A }],
      [],
      testCmHex(44),
      BigInt(FAUCET_DRIP_LEM),
    );
    const r = await httpJson('POST', '/v1/submit', s.wire, { 'content-type': LECSHIELD1_MEDIA_TYPE }, node.env);
    expect(r.status).toBe(503);
    expect(r.body!.error.lec_code).toBe('E-1107');
    expect(r.body!.error.message).toMatch(/mempool full/);
  });
});

// ═════════════════════════════ 6) admission — SH-27..SH-32, SH-49 ═════════════════════════════

describe('Phase 9 · block admission invariants — SH-27..SH-32, SH-49', () => {
  it('SH-27: two kind=3 txs in one block with the same cm ⇒ whole block rejected 409 DUPLICATE_CM', async () => {
    const node = await makeNode();
    const A = await genKey();
    const [u1, u2] = await fundPublic(node, A, 2);
    const genesis = node.doObj.readMeta().genesis_hash;
    const cm = testCmHex(50);
    const t1 = await buildShieldTx(genesis, [{ txidHex: u1!, vout: 0, key: A }], [], cm, BigInt(FAUCET_DRIP_LEM));
    const t2 = await buildShieldTx(genesis, [{ txidHex: u2!, vout: 0, key: A }], [], cm, BigInt(FAUCET_DRIP_LEM));
    const mined = await mineNext(node, { publicTxs: [t1.wire, t2.wire] });
    expect(mined.status).toBe(409);
    expect(mined.body!.error.message).toMatch(/DUPLICATE_CM/);
    expect(node.doObj.readMeta().tip_height).toBe(1);
    expect(count(node.tdo.sql, 'shield_txs')).toBe(0);
    expect(count(node.tdo.sql, 'nct_leaves')).toBe(0);
    expect(count(node.tdo.sql, 'public_utxos', 'spent_at IS NOT NULL')).toBe(0);
  });

  it('SH-28: shield cm collides with same-block LECS1 cm_out or LECSM1 mint cm ⇒ block rejected 409', async () => {
    // (a) vs same-block LECS1 cm_out
    const node = await makeNode();
    const A = await genKey();
    const [u1] = await fundPublic(node, A, 1);
    for (let i = 0; i < 2; i++) {
      const anchorHex = toHex(readFix('inputs2_shielded.bin').slice((4 * i + 1) * 32, (4 * i + 1) * 32 + 32));
      node.tdo.sql.exec(
        `INSERT INTO valid_anchors (anchor, height, tree_size) VALUES (?1, 0, 0) ON CONFLICT(anchor) DO NOTHING`,
        anchorHex.toLowerCase(),
      );
    }
    const genesis = node.doObj.readMeta().genesis_hash;
    // Queue the bundle through POST /v1/submit first (edge Groth16 gate → shielded_pending).
    await httpJson('POST', '/v1/submit', bundle2Bytes, { 'content-type': 'application/lecs1' }, node.env);
    const bundleCmHex = toHex(parsed2.actions[0]!.cmOut);
    const shield = await buildShieldTx(genesis, [{ txidHex: u1!, vout: 0, key: A }], [], bundleCmHex, BigInt(FAUCET_DRIP_LEM));
    const mined = await mineNext(node, { publicTxs: [shield.wire], shielded: [bundle2Bytes] });
    expect(mined.status).toBe(409);
    expect(mined.body!.error.message).toMatch(/DUPLICATE_CM/);
    expect(node.doObj.readMeta().tip_height).toBe(1);

    // (b) vs same-block LECSM1 mint cm
    const node2 = await makeNode();
    const A2 = await genKey();
    const [u2] = await fundPublic(node2, A2, 1);
    const g2 = node2.doObj.readMeta().genesis_hash;
    const { publicKeyHex } = await getCachedSigningKey(fromHex(FAUCET_SEED_HEX));
    const mintCm = testCmHex(51);
    const reserved = node2.doObj.reserveShieldedMint({ cmHex: mintCm, faucetPkHex: publicKeyHex, nowSec: node2.now.value });
    const meta2 = node2.doObj.readMeta();
    const seed = resolveFaucetSeed(node2.env)!;
    const { key: opKey, publicKeyHex: opPkHex } = await getCachedSigningKey(seed);
    const digest = shieldedMintDigest({
      chainId: meta2.chain_id,
      networkId: meta2.network_id,
      genesisHashHex: meta2.genesis_hash,
      cm: fromHex(mintCm),
      valueLem: SHIELDED_FAUCET_DRIP_LEM,
      nonce: BigInt(reserved.nonce),
    });
    const sig = new Uint8Array(await crypto.subtle.sign({ name: 'Ed25519' }, opKey, digest));
    const record = encodeShieldedMintRecord({
      cm: fromHex(mintCm),
      valueLem: SHIELDED_FAUCET_DRIP_LEM,
      nonce: BigInt(reserved.nonce),
      faucetPk: fromHex(opPkHex),
      sig,
    });
    node2.doObj.commitShieldedMint({ nonce: reserved.nonce, recordHex: toHex(record) });
    const shield2 = await buildShieldTx(g2, [{ txidHex: u2!, vout: 0, key: A2 }], [], mintCm, BigInt(FAUCET_DRIP_LEM));
    const mined2 = await mineNext(node2, { publicTxs: [shield2.wire], mints: [record] });
    expect(mined2.status).toBe(409);
    expect(mined2.body!.error.message).toMatch(/DUPLICATE_CM/);
    expect(node2.doObj.readMeta().tip_height).toBe(1);
    expect(count(node2.tdo.sql, 'shielded_minted')).toBe(0);
    expect(count(node2.tdo.sql, 'shield_txs')).toBe(0);
  });

  it('SH-29: transfer + shield spending the same outpoint in one block ⇒ 409 NULLIFIER_SPENT', async () => {
    const node = await makeNode();
    const A = await genKey();
    const B = await genKey();
    const [u1] = await fundPublic(node, A, 1);
    const genesis = node.doObj.readMeta().genesis_hash;
    const tr = await buildTransferTx(
      genesis,
      [{ txidHex: u1!, vout: 0, key: A }],
      [{ valueLem: 400_000_000n, accountId: B.accountId }, { valueLem: 600_000_000n, accountId: A.accountId }],
    );
    const sh = await buildShieldTx(
      genesis,
      [{ txidHex: u1!, vout: 0, key: A }],
      [{ valueLem: 580_000_000n, accountId: A.accountId }],
      testCmHex(52),
      420_000_000n,
    );
    const mined = await mineNext(node, { publicTxs: [tr.wire, sh.wire] });
    expect(mined.status).toBe(409);
    expect(mined.body!.error.message).toMatch(/NULLIFIER_SPENT/);
    expect(node.doObj.readMeta().tip_height).toBe(1);
  });

  it('SH-31: block with shield + LECS1 bundle + LECSM1 mint ⇒ canonical leaf order bundles → mints → shield; note_root matches', async () => {
    const node = await makeNode();
    const A = await genKey();
    const [u1] = await fundPublic(node, A, 1);
    for (let i = 0; i < 2; i++) {
      const anchorHex = toHex(readFix('inputs2_shielded.bin').slice((4 * i + 1) * 32, (4 * i + 1) * 32 + 32));
      node.tdo.sql.exec(
        `INSERT INTO valid_anchors (anchor, height, tree_size) VALUES (?1, 0, 0) ON CONFLICT(anchor) DO NOTHING`,
        anchorHex.toLowerCase(),
      );
    }
    const meta = node.doObj.readMeta();
    const { publicKeyHex } = await getCachedSigningKey(fromHex(FAUCET_SEED_HEX));
    const mintCm = testCmHex(61);
    const reserved = node.doObj.reserveShieldedMint({ cmHex: mintCm, faucetPkHex: publicKeyHex, nowSec: node.now.value });
    const seed = resolveFaucetSeed(node.env)!;
    const { key: opKey, publicKeyHex: opPkHex } = await getCachedSigningKey(seed);
    const digest = shieldedMintDigest({
      chainId: meta.chain_id,
      networkId: meta.network_id,
      genesisHashHex: meta.genesis_hash,
      cm: fromHex(mintCm),
      valueLem: SHIELDED_FAUCET_DRIP_LEM,
      nonce: BigInt(reserved.nonce),
    });
    const sig = new Uint8Array(await crypto.subtle.sign({ name: 'Ed25519' }, opKey, digest));
    const record = encodeShieldedMintRecord({
      cm: fromHex(mintCm),
      valueLem: SHIELDED_FAUCET_DRIP_LEM,
      nonce: BigInt(reserved.nonce),
      faucetPk: fromHex(opPkHex),
      sig,
    });
    node.doObj.commitShieldedMint({ nonce: reserved.nonce, recordHex: toHex(record) });
    // Queue the LECS1 bundle through the edge Groth16 gate so it is includable in the block.
    const bundleSub = await httpJson('POST', '/v1/submit', bundle2Bytes, { 'content-type': 'application/lecs1' }, node.env);
    expect(bundleSub.status, JSON.stringify(bundleSub.body)).toBe(202);
    const shieldCm = testCmHex(62);
    const shield = await buildShieldTx(
      meta.genesis_hash,
      [{ txidHex: u1!, vout: 0, key: A }],
      [{ valueLem: 580_000_000n, accountId: A.accountId }],
      shieldCm,
      420_000_000n,
    );
    const mined = await mineNext(node, { publicTxs: [shield.wire], shielded: [bundle2Bytes], mints: [record] });
    expect(mined.status, JSON.stringify(mined.body)).toBe(202);
    expect(mined.body!.shieldTxCount).toBe(1);
    expect(mined.body!.shieldedLeafCount).toBe(4); // 2 bundle cm_out + 1 mint + 1 shield

    const rows = node.tdo.sql.db
      .prepare('SELECT leaf_index, source, txid, cm FROM nct_leaves ORDER BY leaf_index ASC')
      .all() as Array<{ leaf_index: number; source: string; txid: Uint8Array; cm: Uint8Array }>;
    expect(rows.map((r) => r.source)).toEqual(['shielded_tx', 'shielded_tx', 'mint', 'shield']);
    expect(rows.map((r) => Number(r.leaf_index))).toEqual([0, 1, 2, 3]);
    expect(toHex(rows[0]!.cm)).toBe(toHex(parsed2.actions[0]!.cmOut));
    expect(toHex(rows[1]!.cm)).toBe(toHex(parsed2.actions[1]!.cmOut));
    expect(toHex(rows[0]!.txid)).toBe(toHex(computeShieldedTxid(bundle2Bytes)));
    expect(toHex(rows[2]!.cm)).toBe(mintCm);
    expect(toHex(rows[2]!.txid)).toBe(toHex(shieldedMintTxid(record)));
    expect(toHex(rows[3]!.cm)).toBe(shieldCm);
    expect(toHex(rows[3]!.txid)).toBe(shield.txid);

    const expectedRoot = nctRootHex(
      appendNctLeaves(emptyNctState(), [
        parsed2.actions[0]!.cmOutFr,
        parsed2.actions[1]!.cmOutFr,
        testCmFr(61),
        testCmFr(62),
      ]).state,
    );
    const after = node.doObj.readMeta();
    expect(after.note_root).toBe(expectedRoot);
    expect(after.note_tree_size).toBe(4);
    expect(countNctLeavesBySource(node.tdo.sql)).toEqual({ mint: 1, shielded_tx: 2, shield: 1 });
  });

  it('SH-32: shield tx accepted even when TESTNET_FAUCET_ENABLED is unset (not faucet-gated)', async () => {
    const node = await makeNode();
    const A = await genKey();
    const [u1] = await fundPublic(node, A, 1);
    const genesis = node.doObj.readMeta().genesis_hash;
    // Disable the faucet on both the DO and the Worker after the mint landed.
    (node.doObj as unknown as { env: Record<string, unknown> }).env.TESTNET_FAUCET_ENABLED = '0';
    node.env.TESTNET_FAUCET_ENABLED = undefined;
    const shield = await buildShieldTx(
      genesis,
      [{ txidHex: u1!, vout: 0, key: A }],
      [],
      testCmHex(63),
      BigInt(FAUCET_DRIP_LEM),
    );
    const r = await httpJson('POST', '/v1/submit', shield.wire, { 'content-type': LECSHIELD1_MEDIA_TYPE }, node.env);
    expect(r.status).toBe(202);
    const mined = await mineNext(node, { publicTxs: [shield.wire] });
    expect(mined.status, JSON.stringify(mined.body)).toBe(202);
    expect(count(node.tdo.sql, 'shield_txs')).toBe(1);
  });

  it('SH-49: atomicity — throw mid-apply (2nd tx conservation) rolls back ALL shield effects of the block', async () => {
    const node = await makeNode();
    const A = await genKey();
    const [u1, u2] = await fundPublic(node, A, 2);
    const genesis = node.doObj.readMeta().genesis_hash;
    const good = await buildShieldTx(
      genesis,
      [{ txidHex: u1!, vout: 0, key: A }],
      [{ valueLem: 580_000_000n, accountId: A.accountId }],
      testCmHex(64),
      420_000_000n,
    );
    const bad = await buildShieldTx(
      genesis,
      [{ txidHex: u2!, vout: 0, key: A }],
      [{ valueLem: 300_000_000n, accountId: A.accountId }], // 10 != 3 + 4.2 → conservation throw mid-apply
      testCmHex(65),
      420_000_000n,
    );
    const before = {
      meta: node.doObj.readMeta(),
      nct: loadNctState(node.tdo.sql).treeSize,
      spent: count(node.tdo.sql, 'public_utxos', 'spent_at IS NOT NULL'),
      pubTxs: count(node.tdo.sql, 'public_txs'),
      utxos: count(node.tdo.sql, 'public_utxos'),
      leaves: count(node.tdo.sql, 'nct_leaves'),
      shieldTxs: count(node.tdo.sql, 'shield_txs'),
      undo: count(node.tdo.sql, 'nct_undo'),
      anchors: count(node.tdo.sql, 'valid_anchors'),
      frontier: node.tdo.sql.db.prepare('SELECT tree_size, note_root FROM nct_frontier WHERE id = 1').get() as
        | { tree_size: number; note_root: string }
        | undefined,
    };
    const mined = await mineNext(node, { publicTxs: [good.wire, bad.wire] });
    expect(mined.status).toBe(400);
    expect(mined.body!.error.message).toMatch(/VALUE_CONSERVATION/);
    const after = {
      meta: node.doObj.readMeta(),
      nct: loadNctState(node.tdo.sql).treeSize,
      spent: count(node.tdo.sql, 'public_utxos', 'spent_at IS NOT NULL'),
      pubTxs: count(node.tdo.sql, 'public_txs'),
      utxos: count(node.tdo.sql, 'public_utxos'),
      leaves: count(node.tdo.sql, 'nct_leaves'),
      shieldTxs: count(node.tdo.sql, 'shield_txs'),
      undo: count(node.tdo.sql, 'nct_undo'),
      anchors: count(node.tdo.sql, 'valid_anchors'),
      frontier: node.tdo.sql.db.prepare('SELECT tree_size, note_root FROM nct_frontier WHERE id = 1').get() as
        | { tree_size: number; note_root: string }
        | undefined,
    };
    // Zero rows changed anywhere (public_utxos, public_txs, shield_txs, nct_leaves, nct_frontier, chain_meta …)
    expect(after.spent).toBe(before.spent);
    expect(after.pubTxs).toBe(before.pubTxs);
    expect(after.utxos).toBe(before.utxos);
    expect(after.leaves).toBe(before.leaves);
    expect(after.shieldTxs).toBe(before.shieldTxs);
    expect(after.undo).toBe(before.undo);
    expect(after.anchors).toBe(before.anchors);
    expect(after.nct).toBe(before.nct);
    expect(after.frontier).toEqual(before.frontier);
    expect(after.meta.tip_height).toBe(before.meta.tip_height);
    expect(after.meta.tip_hash).toBe(before.meta.tip_hash);
    expect(after.meta.value_pools_root).toBe(before.meta.value_pools_root);
    expect(after.meta.note_root).toBe(before.meta.note_root);
    expect(after.meta.shielded_pool_supply_lem).toBe(before.meta.shielded_pool_supply_lem);
    expect(after.meta.value_pools_v2).toBe(before.meta.value_pools_v2);
    expect(count(node.tdo.sql, 'blocks')).toBe(1); // mint block only (genesis has no blocks row)
    // The good tx can still be mined alone afterwards (no residue from the rolled-back attempt).
    expect((await mineNext(node, { publicTxs: [good.wire] })).status).toBe(202);
    expect(count(node.tdo.sql, 'shield_txs')).toBe(1);
  });
});

// ═════════════════════════════ 7) reorg — SH-34, SH-35, SH-45 ═════════════════════════════

describe('Phase 9 · reorg across public_utxos + nct_leaves + value_pools_root V1/V2 — SH-34, SH-35, SH-45', () => {
  it('SH-34 / SH-45: orphan shield block reverts UTXOs/leaves/shield_txs, restores V1 root, requeues shield tx; re-mine works', async () => {
    const A = await makeNode();
    const user = await genKey();
    const [mintTxid] = await fundPublic(A, user, 1);
    const genesis = A.doObj.readMeta().genesis_hash;
    const shield = await buildShieldTx(
      genesis,
      [{ txidHex: mintTxid, vout: 0, key: user }],
      [{ valueLem: 580_000_000n, accountId: user.accountId }],
      testCmHex(70),
      420_000_000n,
    );
    expect((await httpJson('POST', '/v1/submit', shield.wire, { 'content-type': LECSHIELD1_MEDIA_TYPE }, A.env)).status).toBe(202);
    expect((await mineNext(A, { publicTxs: [shield.wire] })).status).toBe(202);
    expect(A.doObj.readMeta().tip_height).toBe(2);
    expect(A.doObj.readMeta().value_pools_v2).toBe(true);
    expect(count(A.tdo.sql, 'shield_txs')).toBe(1);
    expect(count(A.tdo.sql, 'nct_leaves')).toBe(1);

    // Node C: same genesis + same block 1 (mint) synced from A, then mines 2 empty blocks (heavier branch).
    const C = await makeNode();
    expect(C.doObj.readMeta().genesis_hash).toBe(genesis);
    const aBlocks = A.doObj.getSyncBlocks();
    expect(aBlocks).toHaveLength(2);
    const ext = await C.doObj.fetch(
      new Request('https://chain-do.internal/internal/sync', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ branch: [aBlocks[0]], nowSec: C.now.value }),
      }),
    );
    expect(ext.status, await ext.clone().text()).toBe(202);
    expect(C.doObj.readMeta().tip_height).toBe(1);
    C.now.value = A.now.value + 500;
    expect((await mineNext(C)).status).toBe(202);
    expect((await mineNext(C)).status).toBe(202);
    expect(C.doObj.readMeta().tip_height).toBe(3);
    expect(C.doObj.readMeta().value_pools_v2).toBeFalsy();

    // A syncs C's longer branch (fork at 1 < shield block 2).
    A.now.value = C.now.value + 500;
    const syncRes = await A.doObj.fetch(
      new Request('https://chain-do.internal/internal/sync', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ branch: C.doObj.getSyncBlocks(), nowSec: A.now.value }),
      }),
    );
    const syncBody = (await syncRes.json()) as Record<string, any>;
    expect(syncRes.status, JSON.stringify(syncBody)).toBe(202);
    expect(syncBody.action).toBe('reorged');
    expect(syncBody.forkHeight).toBe(1);
    expect(syncBody.shieldRequeued).toBe(1);
    expect(syncBody.shieldRequeueDropped).toBe(0);
    expect(A.doObj.readMeta().tip_height).toBe(3);
    expect(A.doObj.readMeta().tip_hash).toBe(C.doObj.readMeta().tip_hash);

    // Rolled back: shield_txs, nct_leaves, nct_frontier, public_utxos change; V1 root + flag restored (SH-45).
    expect(count(A.tdo.sql, 'shield_txs')).toBe(0);
    expect(count(A.tdo.sql, 'nct_leaves')).toBe(0);
    expect(loadNctState(A.tdo.sql).treeSize).toBe(0);
    const metaAfterReorg = A.doObj.readMeta();
    expect(metaAfterReorg.value_pools_v2).toBeFalsy();
    expect(metaAfterReorg.value_pools_root).toBe(C.doObj.readMeta().value_pools_root);
    expect(metaAfterReorg.value_pools_root).not.toBe(metaAfterReorg.value_pools_root && '');
    expect(metaAfterReorg.public_utxo_supply_lem).toBe(String(FAUCET_DRIP_LEM));
    expect(metaAfterReorg.shielded_pool_supply_lem).toBe('0');
    expect(count(A.tdo.sql, 'public_utxos', 'spent_at IS NOT NULL')).toBe(0);
    // Requeued: pending_public_txs kind 3 + pending_cm + outpoint reservation.
    const pend = A.tdo.sql.db
      .prepare('SELECT txid, kind FROM pending_public_txs')
      .all() as Array<{ txid: Uint8Array; kind: number }>;
    expect(pend).toHaveLength(1);
    expect(pend[0]!.kind).toBe(3);
    expect(toHex(pend[0]!.txid)).toBe(shield.txid);
    expect(count(A.tdo.sql, 'pending_cm', "source = 'shield'")).toBe(1);
    expect(count(A.tdo.sql, 'pending_public_inputs')).toBe(1);

    // The same requeued shield tx is then re-mined cleanly on the new branch.
    const w = await freshWork(A);
    expect(w.body!.pending.public_hex).toContain(toHex(shield.wire));
    const reMine = await mineNext(A, { publicTxs: [fromHex(w.body!.pending.public_hex[0])] });
    expect(reMine.status, JSON.stringify(reMine.body)).toBe(202);
    expect(A.doObj.readMeta().tip_height).toBe(4);
    expect(count(A.tdo.sql, 'shield_txs')).toBe(1);
    expect(count(A.tdo.sql, 'nct_leaves', "source = 'shield'")).toBe(1);
    expect(A.doObj.readMeta().value_pools_v2).toBe(true);
    expect(A.doObj.readMeta().shielded_pool_supply_lem).toBe('420000000');
  });

  it('SH-35: orphan shield tx whose input is not on the surviving branch is dropped (not requeued); rows gone', async () => {
    const A = await makeNode();
    const user = await genKey();
    const [mintTxid] = await fundPublic(A, user, 1);
    const genesis = A.doObj.readMeta().genesis_hash;
    const shield = await buildShieldTx(
      genesis,
      [{ txidHex: mintTxid, vout: 0, key: user }],
      [],
      testCmHex(71),
      BigInt(FAUCET_DRIP_LEM),
    );
    expect((await httpJson('POST', '/v1/submit', shield.wire, { 'content-type': LECSHIELD1_MEDIA_TYPE }, A.env)).status).toBe(202);
    expect((await mineNext(A, { publicTxs: [shield.wire] })).status).toBe(202);
    // Independent heavier branch from genesis (no mint, no shield at all).
    const D = await makeNode();
    D.now.value = NOW + 3000;
    expect((await mineNext(D)).status).toBe(202);
    expect((await mineNext(D)).status).toBe(202);
    expect((await mineNext(D)).status).toBe(202);
    A.now.value = D.now.value + 500;
    const syncRes = await A.doObj.fetch(
      new Request('https://chain-do.internal/internal/sync', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ branch: D.doObj.getSyncBlocks(), nowSec: A.now.value }),
      }),
    );
    const syncBody = (await syncRes.json()) as Record<string, any>;
    expect(syncRes.status, JSON.stringify(syncBody)).toBe(202);
    expect(syncBody.action).toBe('reorged');
    expect(syncBody.shieldRequeued).toBe(0);
    expect(syncBody.shieldRequeueDropped).toBe(1);
    expect(count(A.tdo.sql, 'shield_txs')).toBe(0);
    expect(count(A.tdo.sql, 'nct_leaves')).toBe(0);
    // The orphaned MINT (block 1) is requeued (nonce-bound); the shield tx is dropped (no input).
    const pendD = A.tdo.sql.db
      .prepare('SELECT kind FROM pending_public_txs')
      .all() as Array<{ kind: number }>;
    expect(pendD).toHaveLength(1);
    expect(pendD[0]!.kind).toBe(2);
    expect(count(A.tdo.sql, 'pending_cm')).toBe(0);
    expect(count(A.tdo.sql, 'pending_public_inputs')).toBe(0);
    expect(count(A.tdo.sql, 'public_utxos')).toBe(0);
    const m = A.doObj.readMeta();
    expect(m.public_utxo_supply_lem).toBe('0');
    expect(m.shielded_pool_supply_lem).toBe('0');
    expect(m.value_pools_v2).toBeFalsy();
    const ts = A.doObj.turnstileView();
    expect(ts.turnstile_ok).toBe(true);
    expect(ts.turnstile_violation).toBe(false);
  });
});

// ═════════════════════════════ 8) /v1/sync branch + weight budget + O-1 ═════════════════════════════

describe('Phase 9 · /v1/sync branch (SH-36, SH-45) + verify-weight budget (SH-48) + O-1 work budget', () => {
  /** Node C: shared block 1 (mint) + shield block 2. Returns C and the shield tx. */
  async function buildShieldBranchSource() {
    const A = await makeNode();
    const user = await genKey();
    const [mintTxid] = await fundPublic(A, user, 1);
    const genesis = A.doObj.readMeta().genesis_hash;
    const shield = await buildShieldTx(
      genesis,
      [{ txidHex: mintTxid, vout: 0, key: user }],
      [{ valueLem: 580_000_000n, accountId: user.accountId }],
      testCmHex(80),
      420_000_000n,
    );
    expect((await httpJson('POST', '/v1/submit', shield.wire, { 'content-type': LECSHIELD1_MEDIA_TYPE }, A.env)).status).toBe(202);
    expect((await mineNext(A, { publicTxs: [shield.wire] })).status).toBe(202);
    const blocks = A.doObj.getSyncBlocks();
    expect(blocks).toHaveLength(2);
    return { A, user, shield, blocks, genesis, blocksNow: A.now.value };
  }

  it('SH-36 / SH-45: valid branch with a shield tx syncs (V1→V2 dry-run + replay); duplicate cm / bad sig / wrong root rejected', async () => {
    const { blocks, user, shield, genesis, blocksNow } = await buildShieldBranchSource();
    // Fresh node E syncs the full branch [block1 mint, block2 shield] via Worker /v1/sync.
    const E = await makeNode();
    E.now.value = blocksNow + 200;
    const okRes = await httpJson('POST', '/v1/sync', JSON.stringify({ branch: blocks }), { 'content-type': 'application/json' }, E.env);
    expect(okRes.status, JSON.stringify(okRes.body)).toBe(202);
    expect(okRes.body!.action).toBe('extended');
    expect(okRes.body!.appliedBlocks).toBe(2);
    expect(E.doObj.readMeta().tip_height).toBe(2);
    expect(E.doObj.readMeta().value_pools_v2).toBe(true);
    expect(E.doObj.readMeta().value_pools_root).toBe(
      computeValuePoolsRootV2(
        publicUtxoRoot([{ txid: fromHex(shield.txid), vout: 0, valueLem: 580_000_000n, accountId: user.accountId }]),
        580_000_000n,
        420_000_000n,
        420_000_000n,
        0n,
      ),
    );
    expect(count(E.tdo.sql, 'shield_txs')).toBe(1);
    expect(count(E.tdo.sql, 'nct_leaves', "source = 'shield'")).toBe(1);

    // (a) invalid signature in the branch's shield tx → DO /internal/sync re-verify rejects E-1103.
    const badSigBlock2 = { ...blocks[1]!, public_txs: [{ bytes_hex: toHex((() => {
      const w = shield.wire.slice();
      w[w.length - 4 - 40 - 64 + 5] = w[w.length - 4 - 40 - 64 + 5]! ^ 0xff;
      return w;
    })()) }], body_root: undefined as string | undefined };
    const F = await makeNode();
    F.now.value = blocksNow + 200;
    const badSig = await httpJson('POST', '/v1/sync', JSON.stringify({ branch: [blocks[0], badSigBlock2] }), { 'content-type': 'application/json' }, F.env);
    expect(badSig.status).toBe(400);
    expect(badSig.body!.error.lec_code).toBe('E-1103');
    expect(F.doObj.readMeta().tip_height).toBe(0);

    // (b) duplicate cm in the branch (block 2 carries two shield txs sharing the same cm)
    //     → E-1104 DUPLICATE_CM. The second tx spends the change output of the first in
    //     the same block, so its input is valid and the cm collision is the rejection.
    const G = await makeNode();
    const dupShield = await buildShieldTx(
      genesis,
      [{ txidHex: shield.txid, vout: 0, key: user }],
      [],
      testCmHex(80), // SAME cm as `shield`
      580_000_000n,
    );
    // Mine a valid-PoW header for height 2 on top of block 1 (without admitting locally).
    const H = await makeNode();
    H.now.value = blocksNow + 500;
    const h1 = await H.doObj.fetch(
      new Request('https://chain-do.internal/internal/sync', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ branch: [blocks[0]], nowSec: H.now.value }),
      }),
    );
    expect(h1.status).toBe(202);
    H.now.value = blocksNow + 500;
    const winH = H.doObj.getPowWindow();
    const tipH = winH.tip;
    const expectedTarget = lwma1NextTarget(BigInt(tipH.tip_target), winH.window.map((r) => BigInt(r.timestamp)));
    const headerH = headerForTip(tipH, {
      networkId: winH.chain.network_id,
      circuitVersion: winH.chain.circuit_version,
      target: expectedTarget,
      timestamp: BigInt(H.now.value + 10),
      minerPk: bytes32('miner-h'),
      payoutAddrHash: bytes32('payout'),
    });
    const minedH = await mineHeader(headerH, { genesisHash: winH.chain.genesis_hash, chainId: winH.chain.chain_id });
    const dupBodyRoot = computeBodyRootHex([], [shield.wire, dupShield.wire], [], []);
    const dupBlockView = {
      height: 2,
      hash: minedH.hashHex,
      prev_hash: toHex(headerH.prevHash),
      timestamp: Number(headerH.timestamp),
      cumulative_work: '0',
      header_hex: toHex(minedH.bytes),
      bundles: [],
      public_txs: [{ bytes_hex: toHex(shield.wire) }, { bytes_hex: toHex(dupShield.wire) }],
      shielded_bundles: [],
      shielded_mints: [],
      body_root: dupBodyRoot,
      qc: null,
      transition: null,
    };
    G.now.value = blocksNow + 520;
    const dupRes = await httpJson('POST', '/v1/sync', JSON.stringify({ branch: [blocks[0], dupBlockView] }), { 'content-type': 'application/json' }, G.env);
    expect(dupRes.status, JSON.stringify(dupRes.body)).toBe(409);
    expect(dupRes.body!.error.lec_code).toBe('E-1104');
    expect(dupRes.body!.error.message).toMatch(/DUPLICATE_CM/);
    expect(G.doObj.readMeta().tip_height).toBe(0);

    // (c) wrong value_pools_root on the child block (tampered V2 root ±1) → E-1105 BAD_PARENT.
    // Node E (already at height 2 with the shield branch) receives block 3 mined with a tampered tip root.
    const winE = E.doObj.getPowWindow();
    const tipE = winE.tip;
    E.now.value = Math.max(E.now.value + 60, tipE.timestamp + 1);
    const targetE = lwma1NextTarget(BigInt(tipE.tip_target), winE.window.map((r) => BigInt(r.timestamp)));
    const wrongRoot = fromHex(tipE.value_pools_root);
    wrongRoot[0] = wrongRoot[0]! ^ 0x01;
    const header3 = headerForTip(
      { ...tipE, value_pools_root: toHex(wrongRoot) },
      {
        networkId: winE.chain.network_id,
        circuitVersion: winE.chain.circuit_version,
        target: targetE,
        timestamp: BigInt(E.now.value + 10),
        minerPk: bytes32('miner-e3'),
        payoutAddrHash: bytes32('payout'),
      },
    );
    const mined3 = await mineHeader(header3, { genesisHash: winE.chain.genesis_hash, chainId: winE.chain.chain_id });
    const badRootView = {
      height: 3,
      hash: mined3.hashHex,
      prev_hash: toHex(header3.prevHash),
      timestamp: Number(header3.timestamp),
      cumulative_work: '0',
      header_hex: toHex(mined3.bytes),
      bundles: [],
      public_txs: [],
      shielded_bundles: [],
      shielded_mints: [],
      body_root: computeBodyRootHex([], [], [], []),
      qc: null,
      transition: null,
    };
    const badRootRes = await httpJson(
      'POST',
      '/v1/sync',
      JSON.stringify({ branch: [...blocks, badRootView] }),
      { 'content-type': 'application/json' },
      E.env,
    );
    expect(badRootRes.status, JSON.stringify(badRootRes.body)).toBe(409);
    expect(badRootRes.body!.error.lec_code).toBe('E-1105');
    expect(E.doObj.readMeta().tip_height).toBe(2);
  });

  it('SH-48: /v1/sync charges Shield verify weight into the 413 E-1112 budget before any Ed25519/Groth16 work', async () => {
    const node = await makeNode();
    // One block carrying `n` shield txs with 4 inputs each: weight per tx = 1 + ceil(4/4) = 2.
    const mkShield = async (i: number, nInputs: number) => {
      const k = await genKey();
      const inputs = Array.from({ length: nInputs }, (_, j) => ({
        txidHex: toHex(sha256(utf8Encode(`sh48-${i}-${j}`))),
        vout: j,
        key: k,
      }));
      return buildShieldTx('ab'.repeat(32), inputs, [], testCmHex(200 + i), 100n);
    };
    // Exceeds budget: 5 txs × weight 2 = 10 > SYNC_MAX_VERIFY_WEIGHT (8) ⇒ 413 E-1112, zero DO calls.
    const heavy = [];
    for (let i = 0; i < 5; i++) heavy.push(await mkShield(i, 4));
    expect(5 * 2).toBeGreaterThan(SYNC_MAX_VERIFY_WEIGHT);
    const callsBefore = (node.env.CHAIN_DO as InProcessDoNamespace).countPathPrefix('/internal/sync');
    const branchHeavy = [
      {
        header_hex: '00'.repeat(316),
        bundles: [],
        public_txs: heavy.map((t) => ({ bytes_hex: toHex(t.wire) })),
        shielded_bundles: [],
        shielded_mints: [],
      },
    ];
    const r = await httpJson('POST', '/v1/sync', JSON.stringify({ branch: branchHeavy }), { 'content-type': 'application/json' }, node.env);
    expect(r.status).toBe(413);
    expect(r.body!.error.lec_code).toBe('E-1112');
    expect(r.body!.error.message).toMatch(/SYNC_MAX_VERIFY_WEIGHT/);
    expect((node.env.CHAIN_DO as InProcessDoNamespace).countPathPrefix('/internal/sync')).toBe(callsBefore);
    // At/below budget (2 txs × weight 2 = 4 ≤ 8): passes the weight gate (fails later on the bogus header, not 413).
    const light = [await mkShield(10, 4), await mkShield(11, 4)];
    const branchLight = [
      {
        header_hex: '00'.repeat(316),
        bundles: [],
        public_txs: light.map((t) => ({ bytes_hex: toHex(t.wire) })),
        shielded_bundles: [],
        shielded_mints: [],
      },
    ];
    const r2 = await httpJson('POST', '/v1/sync', JSON.stringify({ branch: branchLight }), { 'content-type': 'application/json' }, node.env);
    expect(r2.status).not.toBe(413);
  });

  it('O-1: getPendingPublicHex byte budget caps /v1/work public_hex (raw ≤ 5,000 B) — body stays under 16 KiB', async () => {
    const node = await makeNode();
    // 8 pending rows, each 1,500 raw bytes → without the budget the hex payload would be 24,000 B (>16 KiB JSON).
    for (let i = 0; i < 8; i++) {
      const txid = new Uint8Array(32);
      txid[0] = i + 1;
      txid[31] = 0xaa;
      const payload = new Uint8Array(1500);
      payload.fill(i + 1);
      payload[0] = 0x4c;
      node.tdo.sql.exec(
        `INSERT INTO pending_public_txs (txid, kind, received_at, expiry_height, payload, verified, mint_nonce)
         VALUES (?1, 3, ?2, 0, ?3, 1, NULL)`,
        toBlob(txid),
        node.now.value + i,
        toBlob(payload),
      );
    }
    const hexes = node.doObj.getPendingPublicHex(8);
    // 3 × 1,500 = 4,500 ≤ 5,000; the 4th would be 6,000 > 5,000 ⇒ stopped.
    expect(hexes).toHaveLength(3);
    expect(hexes[0]!.length).toBe(3000);
    const totalRaw = hexes.reduce((n, h) => n + h.length / 2, 0);
    expect(totalRaw).toBeLessThanOrEqual(WORK_PUBLIC_HEX_RAW_BUDGET);
    const w = await freshWork(node);
    expect(w.status).toBe(200);
    expect(w.body!.pending.public_hex).toHaveLength(3);
    expect(new TextEncoder().encode(w.text).length).toBeLessThanOrEqual(16 * 1024);
  });
});

// ═════════════════════════════ 9) REAL spend of a shielded-from-public note ═════════════════════════════

describe('Phase 9 · real LECS1 spend of a note created by Shield (public → private → private spend)', () => {
  it('shield 10 LEC with the fixture note cm at leaf 0 → the existing K=2 Groth16 spend bundle proves & spends it', async () => {
    const node = await makeNode();
    const A = await genKey();
    const [mintTxid] = await fundPublic(node, A, 1);
    const genesis = node.doObj.readMeta().genesis_hash;
    const cmHex = MINT_META.cm_mint_le_hex;
    expect(BigInt(MINT_META.value_lem)).toBe(BigInt(FAUCET_DRIP_LEM));
    // Full shield (no change): the ONLY leaf is the client-chosen cm at leaf index 0.
    const shield = await buildShieldTx(
      genesis,
      [{ txidHex: mintTxid, vout: 0, key: A }],
      [],
      cmHex,
      BigInt(MINT_META.value_lem),
    );
    expect(shield.wire.length).toBe(225);
    const sub = await httpJson('POST', '/v1/submit', shield.wire, { 'content-type': LECSHIELD1_MEDIA_TYPE }, node.env);
    expect(sub.status, JSON.stringify(sub.body)).toBe(202);
    const mined = await mineNext(node, { publicTxs: [shield.wire] });
    expect(mined.status, JSON.stringify(mined.body)).toBe(202);
    const meta2 = node.doObj.readMeta();
    expect(meta2.tip_height).toBe(2);
    expect(count(node.tdo.sql, 'nct_leaves')).toBe(1);
    expect(count(node.tdo.sql, 'nct_leaves', "source = 'shield'")).toBe(1);
    expect(loadNctState(node.tdo.sql).treeSize).toBe(1);
    // Single-leaf NCT root == the fixture's note anchor → the spend proof's anchor is now canonical.
    expect(meta2.note_root).toBe(MINT_META.anchor_le_hex);

    // Spend the shielded-from-public note with the real K=2 BN254 Groth16 bundle.
    const spendSub = await httpJson('POST', '/v1/submit', SPEND_BUNDLE, { 'content-type': 'application/lecs1' }, node.env);
    expect(spendSub.status, JSON.stringify(spendSub.body)).toBe(202);
    expect(spendSub.body!.bundleKind).toBe(2);
    const spendMined = await mineNext(node, { shielded: [SPEND_BUNDLE] });
    expect(spendMined.status, JSON.stringify(spendMined.body)).toBe(202);
    const meta3 = node.doObj.readMeta();
    expect(meta3.tip_height).toBe(3);
    // Nullifier spent, 2 cm_out leaves appended; tree size 1 → 3.
    expect(count(node.tdo.sql, 'shielded_txs')).toBe(1);
    expect(count(node.tdo.sql, 'shielded_nullifiers')).toBe(1);
    const nfRow = node.tdo.sql.db.prepare('SELECT nf FROM shielded_nullifiers').get() as { nf: Uint8Array };
    expect(toHex(nfRow.nf)).toBe(MINT_META.nf_le_hex);
    expect(loadNctState(node.tdo.sql).treeSize).toBe(3);
    const rows = node.tdo.sql.db
      .prepare('SELECT leaf_index, source, cm FROM nct_leaves ORDER BY leaf_index ASC')
      .all() as Array<{ leaf_index: number; source: string; cm: Uint8Array }>;
    expect(rows.map((r) => r.source)).toEqual(['shield', 'shielded_tx', 'shielded_tx']);
    expect(toHex(rows[0]!.cm)).toBe(cmHex);
    expect(toHex(rows[1]!.cm)).toBe(MINT_META.cm_out0_le_hex);
    expect(toHex(rows[2]!.cm)).toBe(MINT_META.cm_out1_le_hex);
    // Turnstile stays conserved through the shield + spend (value counters only; no mints).
    const vp = node.doObj.getValuePoolsView();
    expect(vp.turnstile_ok).toBe(true);
    expect(vp.turnstile_violation).toBe(false);
    expect(vp.total_shielded_in_lem).toBe(String(FAUCET_DRIP_LEM));
    expect(vp.shielded_pool_balance_lem).toBe(String(FAUCET_DRIP_LEM));
    expect(vp.public_utxo_supply_lem).toBe(0);
    const st = await httpJson('GET', '/v1/shielded/status', undefined, {}, node.env);
    expect(st.body!.shielded_tx_count).toBe(1);
    expect(st.body!.shielded_last_height).toBe(3);
    expect(st.body!.shielded_nullifier_count).toBe(1);
    expect(st.body!.shielded_note_tree_size).toBe(3);
  });
});
