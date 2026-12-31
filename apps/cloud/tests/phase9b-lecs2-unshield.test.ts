/**
 * Phase 9B Wave 2B — `LECS2` circuit v2 (`application/lecunshield2` Unshield z→t +
 * `application/lecs2` z→z) cloud tests: real fixtures from
 * `crates/lec-groth16-shielded/fixtures/`, canonical `ext_data_hash` golden vectors,
 * gate-v2 wasm, mempool + block admission (atomic `Unshield` + `public_undo`),
 * dual-track v1/v2, reorg rollback and live-shape preservation.
 *
 * Invariant mapping: V2-18 … V2-40, V2-51, V2-52, V2-54, V2-55, V2-57 (cloud half).
 */
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { beforeAll, describe, expect, it } from 'vitest';

import {
  handleRequest,
  resetAllIsolateState,
  resolveShieldedV2Verifier,
  type WorkerEnv,
} from '../src/worker';
import {
  decodeOutpointKeysBlob,
  encodeOutpointKeysBlob,
  type ChainDO,
} from '../src/chain-do';
import { InMemoryEdgeCache, InProcessDoNamespace, makeTestDo, type TestDo } from './helpers/node-sql';
import { headerForTip, mineHeader, bytes32 } from './helpers/block-builder';
import { compileGateWasm } from './helpers/groth16-fixtures';
import { encodeBlockWire, lwma1NextTarget, type LightPowHeader } from '../src/light-pow';
import {
  ShieldedV2Verifier,
  EXT_DATA_DOMAIN,
  SHIELDED_V2_DOMAIN_ID,
  SHIELDED_V2_MAX_BUNDLE_BYTES,
  SHIELDED_V2_PUBLIC_INPUT_COUNTS,
  SHIELDED_VK2_V2_PIN,
  SHIELDED_VK8_V2_PIN,
  checkShieldedV2Policy,
  computeExtDataHashV2,
  computeShieldedV2Txid,
  encodeShieldedBundleV2,
  extDataHashPreimageV2,
  hasShieldedV2Magic,
  isShieldedV2DeadlineExpired,
  parseShieldedBundleV2,
  shieldedV2GateError,
  shieldedV2ParamsStatic,
  type ParsedShieldedBundleV2,
  type ShieldedV2BundleKind,
} from '../src/shielded-v2';
import {
  SHIELDED_VK2_PIN,
  SHIELDED_VK8_PIN,
  ShieldedVerifier,
  checkShieldedPolicy,
  parseShieldedBundle,
  shieldedFixtureToBundle,
  shieldedParamsStatic,
} from '../src/shielded-v1';
import { loadNctState, nctRootHex } from '../src/nct';
import { BN254_FR_MODULUS, frToLe32, le32ToFrCanonical, frToLeHex } from '../src/poseidon-bn254';
import { fromHex, toBlob, toHex, sha256, utf8Encode } from '../src/crypto';
import {
  LECS2_MEDIA_TYPE,
  LECS2_SUBMIT_MAX_BYTES,
  LECUNSHIELD1_MEDIA_TYPE,
  LECUNSHIELD2_MEDIA_TYPE,
  LECT1_KIND_MINT,
  LECT1_KIND_SHIELD,
  LECT1_NETWORK_ID,
  LECT1_VERSION,
} from '../src/types';
import {
  encodeLect1Tx,
  lect1SigHash,
  lect1TxidHex,
  publicAccountId,
  type Lect1Tx,
} from '../src/lect1';
import { hashCm } from '../src/poseidon-bn254';
import { FAUCET_DRIP_LEM } from '../src/faucet';
import { getCachedSigningKey } from '../src/peer-card-signer';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const FIX_DIR = path.resolve(HERE, '../../../crates/lec-groth16-shielded/fixtures');
const V2_GATE_PATH = path.resolve(HERE, '../wasm/lec_groth16_gate_v2.wasm');
const NOW = 1_800_000_000;
const ORIGIN = 'https://lec.example.org';
const MINER_ID = '0123456789abcdef';
const FAUCET_SEED_HEX = '11'.repeat(32);
const ONE_LEC = 100_000_000n;

function readFix(name: string): Uint8Array {
  return new Uint8Array(fs.readFileSync(path.join(FIX_DIR, name)));
}

const lecs2Unshield = readFix('lecs2_k2_unshield.bin');
const lecs2Zz = readFix('lecs2_k2_zz.bin');
const lecs2Div = readFix('lecs2_k2_diversified.bin');
const lecs2K8 = readFix('lecs2_k8_unshield.bin');
const v1Bundle2 = shieldedFixtureToBundle(readFix('proof2_shielded.bin'), readFix('inputs2_shielded.bin'));
const v1Inputs2 = readFix('inputs2_shielded.bin');
const v2UnshieldParsed = parseShieldedBundleV2(lecs2Unshield);
const v2ZzParsed = parseShieldedBundleV2(lecs2Zz);

const ACCOUNT_ID_HEX = '1c6ec113335b3bf68f8bafab38fdfeed384aafc2';

let wasmModule: WebAssembly.Module;
let wasmV2Bytes: Uint8Array;
let wasmModuleV2: WebAssembly.Module;
beforeAll(async () => {
  wasmModule = await compileGateWasm();
  wasmV2Bytes = new Uint8Array(fs.readFileSync(V2_GATE_PATH));
  wasmModuleV2 = await WebAssembly.compile(wasmV2Bytes as unknown as BufferSource);
});

// ───────────────────────────── harness ─────────────────────────────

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
    GATE_V2_WASM_MODULE: wasmModuleV2,
    ...overrides,
  };
  return { tdo, doObj: tdo.doObj, env, now: tdo.now };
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

async function submitV2(
  node: Node,
  bytes: Uint8Array | string,
  media: string = LECUNSHIELD2_MEDIA_TYPE,
): Promise<{ status: number; body: Record<string, any> | null }> {
  return httpJson('POST', '/v1/submit', bytes, { 'content-type': media }, node.env);
}

async function mineNext(
  node: Node,
  opts: { publicTxs?: Uint8Array[]; shielded?: Uint8Array[] } = {},
): Promise<{ status: number; body: Record<string, any> | null }> {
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
  const wire = encodeBlockWire(mined.header, [], opts.publicTxs ?? [], opts.shielded ?? [], []);
  return httpJson('POST', '/v1/block', wire, { 'content-type': 'application/lec-block' }, node.env);
}

function count(sql: TestDo['sql'], table: string, where = '1=1', ...args: unknown[]): number {
  const r = sql.db.prepare(`SELECT COUNT(*) AS c FROM ${table} WHERE ${where}`).get(...(args as never[])) as
    | { c: number }
    | undefined;
  return Number(r?.c ?? 0);
}

/** Seed every v2 (and v1) fixture anchor into `valid_anchors` at height 0. */
function seedFixtureAnchors(node: Node): void {
  const add = (anchorHex: string): void => {
    node.tdo.sql.exec(
      `INSERT INTO valid_anchors (anchor, height, tree_size) VALUES (?1, 0, 0) ON CONFLICT(anchor) DO NOTHING`,
      anchorHex.toLowerCase(),
    );
  };
  for (const parsed of [v2UnshieldParsed, v2ZzParsed, parseShieldedBundleV2(lecs2Div), parseShieldedBundleV2(lecs2K8)]) {
    for (const a of parsed.actions) add(toHex(a.anchor));
  }
  for (let i = 0; i < 2; i++) {
    add(toHex(v1Inputs2.slice((4 * i + 1) * 32, (4 * i + 1) * 32 + 32)));
  }
}

/** Seed `n` synthetic shielded-faucet mints (pool supply) with exact LEC values. */
function seedMintedPool(node: Node, values: bigint[]): void {
  values.forEach((v, i) => {
    const cm = sha256(utf8Encode(`seed-mint-cm-${i}`));
    const rec = new Uint8Array(144);
    node.tdo.sql.exec(
      `INSERT INTO shielded_minted (cm, height, mint_index, block_hash, value_lem, nonce, faucet_pk, record, received_at)
       VALUES (?1, 0, ?2, ?3, ?4, ?5, ?6, ?7, ?8)`,
      toBlob(cm),
      i,
      toBlob(sha256(utf8Encode(`seed-block-${i}`))),
      Number(v),
      `seed-${i}`,
      toBlob(new Uint8Array(32)),
      toBlob(rec),
      0,
    );
  });
}

/** Rebuild a fixture bundle with patched wire fields (proof kept). */
function rebuildV2(
  parsed: ParsedShieldedBundleV2,
  patch: {
    proof?: Uint8Array;
    feeLem?: bigint;
    extDataHash?: bigint | Uint8Array;
    recipientPkh32?: Uint8Array;
    unshieldAmountLem?: bigint;
    deadlineHeight?: bigint;
    actions?: Array<{ anchor: Uint8Array; nf: Uint8Array; cmOut: Uint8Array; valueBalance: Uint8Array }>;
  } = {},
): Uint8Array {
  return encodeShieldedBundleV2({
    kind: parsed.kind as ShieldedV2BundleKind,
    feeLem: patch.feeLem ?? parsed.feeLem,
    proof: patch.proof ?? parsed.proof,
    actions:
      patch.actions ??
      parsed.actions.map((a) => ({
        anchor: a.anchor,
        nf: a.nf,
        cmOut: a.cmOut,
        valueBalance: a.valueBalance,
      })),
    extDataHash: patch.extDataHash ?? parsed.extDataHashBytes,
    recipientPkh32: patch.recipientPkh32 ?? parsed.recipientPkh32,
    unshieldAmountLem: patch.unshieldAmountLem ?? parsed.unshieldAmountLem,
    deadlineHeight: patch.deadlineHeight ?? parsed.deadlineHeight,
  });
}

// ═════════════════════════════ unit: ext_data_hash golden vectors (V2-17) ═════════════════════════════

describe('shielded-v2 — canonical ext_data_hash golden vectors (Jack #755)', () => {
  const recipient = new Uint8Array(32);
  recipient.set(fromHex(ACCOUNT_ID_HEX), 0);

  it('V2-17a: exit vector (7 LEC, fee 0, deadline 0) → 50adefea…a617 (masked 253-bit)', () => {
    const ext = computeExtDataHashV2({
      actionKind: 0x01,
      recipientPkh32: recipient,
      unshieldAmountLem: 700_000_000n,
      feeLem: 0n,
      deadlineHeight: 0n,
    });
    expect(frToLeHex(ext)).toBe('50adefea2835c6c4e75f0b637067a5728bb660ff8e274057550f58e5a5f8a617');
    expect(ext < 1n << 253n).toBe(true);
    expect(ext).toBe(v2UnshieldParsed.extDataHashFr);
  });

  it('V2-17b: z→z null-exit vector → fb7becc0…b91f', () => {
    const ext = computeExtDataHashV2({
      actionKind: 0x00,
      recipientPkh32: new Uint8Array(32),
      unshieldAmountLem: 0n,
      feeLem: 0n,
      deadlineHeight: 0n,
    });
    expect(frToLeHex(ext)).toBe('fb7becc01088aa7bf7c24dc8b126511bf7b0993fd6d80e273975439047b6b91f');
    expect(ext).toBe(v2ZzParsed.extDataHashFr);
  });

  it('V2-17c: exit vector with deadline 1234 → 909ef465…f407', () => {
    const ext = computeExtDataHashV2({
      actionKind: 0x01,
      recipientPkh32: recipient,
      unshieldAmountLem: 700_000_000n,
      feeLem: 0n,
      deadlineHeight: 1234n,
    });
    expect(frToLeHex(ext)).toBe('909ef4658a4bd58d9de74082d78f4425f2ed6b422a72d49b08528811497cf407');
  });

  it('preimage is exactly 74 bytes: "LEC_EXT_DATA_V2" ‖ 01 ‖ 54 ‖ kind ‖ pkh[32] ‖ u64le × 3', () => {
    const pre = extDataHashPreimageV2({
      actionKind: 0x01,
      recipientPkh32: recipient,
      unshieldAmountLem: 700_000_000n,
      feeLem: 0n,
      deadlineHeight: 0n,
    });
    expect(pre.length).toBe(74);
    expect(EXT_DATA_DOMAIN).toBe('LEC_EXT_DATA_V2');
    expect(toHex(pre.subarray(0, 15))).toBe(toHex(utf8Encode('LEC_EXT_DATA_V2')));
    expect(pre[15]).toBe(0x01); // chain_id_len
    expect(pre[16]).toBe(0x54); // chain_id
    expect(pre[17]).toBe(0x01); // action_kind unshield
    expect(toHex(pre.subarray(18, 50))).toBe(ACCOUNT_ID_HEX + '00'.repeat(12));
    expect(toHex(pre.subarray(50, 58))).toBe('0027b92900000000'); // 700,000,000 LE
    // digest & mask reproduce the golden value
    const digest = sha256(pre);
    expect(toHex(digest)).toBe('50adefea2835c6c4e75f0b637067a5728bb660ff8e274057550f58e5a5f8a6b7');
    let le = 0n;
    for (let i = 31; i >= 0; i--) le = (le << 8n) | BigInt(digest[i]!);
    expect(le & ((1n << 253n) - 1n)).toBe(v2UnshieldParsed.extDataHashFr);
  });
});

// ═════════════════════════════ unit: LECS2 wire codec ═════════════════════════════

describe('shielded-v2 — LECS2 wire parser', () => {
  it('parses the real K=2 unshield fixture (484 B, 10 public inputs, action_kind 0x01)', () => {
    expect(lecs2Unshield.length).toBe(484);
    expect(hasShieldedV2Magic(lecs2Unshield)).toBe(true);
    expect(hasShieldedV2Magic(v1Bundle2)).toBe(false);
    const p = v2UnshieldParsed;
    expect(p.kind).toBe(2);
    expect(p.actionWeight).toBe(2);
    expect(p.feeLem).toBe(0n);
    expect(p.unshieldAmountLem).toBe(700_000_000n);
    expect(p.deadlineHeight).toBe(0n);
    expect(p.actionKind).toBe(0x01);
    expect(p.recipientPkh32.slice(0, 20)).toEqual(fromHex(ACCOUNT_ID_HEX));
    expect(toHex(p.recipientPkh32.subarray(20))).toBe('00'.repeat(12));
    expect(p.publicInputs.length).toBe(10 * 32);
    expect(le32ToFrCanonical(p.publicInputs.subarray(0, 32))).toBe(BigInt(SHIELDED_V2_DOMAIN_ID));
    expect(p.publicInputs.subarray(9 * 32, 10 * 32)).toEqual(p.extDataHashBytes);
    expect(p.spendNullifiers).toHaveLength(1); // action1 is dummy (nf == 0)
    expect(p.actions[1]!.isDummy).toBe(true);
    expect(toHex(computeShieldedV2Txid(lecs2Unshield))).toBe(
      toHex(sha256(Uint8Array.from([...utf8Encode('LECS2_TXID_V1'), ...lecs2Unshield]))),
    );
    // LECS2 txid differs from LECS1 txid domain for the same bytes.
    expect(toHex(computeShieldedV2Txid(lecs2Unshield))).not.toBe(
      toHex(sha256(Uint8Array.from([...utf8Encode('LECS1_TXID_V1'), ...lecs2Unshield]))),
    );
  });

  it('parses the real K=8 unshield fixture (1,252 B, 34 public inputs, 7 nullifiers, 3.5 LEC)', () => {
    expect(lecs2K8.length).toBe(1252);
    const p = parseShieldedBundleV2(lecs2K8);
    expect(p.kind).toBe(8);
    expect(p.actionWeight).toBe(8);
    expect(p.publicInputs.length).toBe(SHIELDED_V2_PUBLIC_INPUT_COUNTS[8] * 32);
    expect(p.unshieldAmountLem).toBe(350_000_000n);
    expect(p.actionKind).toBe(0x01);
    expect(p.spendNullifiers).toHaveLength(7);
    expect(checkShieldedV2Policy(p).ok).toBe(true);
  });

  it('parses z→z (static + diversified) fixtures with null exit tuple and action_kind 0x00', () => {
    for (const [bytes, name] of [
      [lecs2Zz, 'zz'],
      [lecs2Div, 'div'],
    ] as const) {
      const p = parseShieldedBundleV2(bytes);
      expect(p.unshieldAmountLem, name).toBe(0n);
      expect(p.actionKind, name).toBe(0x00);
      expect(toHex(p.recipientPkh32), name).toBe('00'.repeat(32));
      expect(toHex(p.extDataHashBytes), name).toBe(
        'fb7becc01088aa7bf7c24dc8b126511bf7b0993fd6d80e273975439047b6b91f',
      );
      expect(p.spendNullifiers, name).toHaveLength(1);
    }
  });

  it('rejects structural mutations with exact error codes (magic/version/flags/length/kind/trailer)', () => {
    const expectCode = (bytes: Uint8Array, code: string): void => {
      try {
        parseShieldedBundleV2(bytes);
        throw new Error('expected parse to throw');
      } catch (err) {
        expect((err as { lecCode?: string }).lecCode, (err as Error).message).toBe(code);
      }
    };
    const mutated = (fn: (b: Uint8Array) => void): Uint8Array => {
      const b = lecs2Unshield.slice();
      fn(b);
      return b;
    };
    expectCode(mutated((b) => (b[0] = 0x58)), 'E-1103'); // bad magic
    expectCode(mutated((b) => (b[5] = 2)), 'E-1109'); // wire version
    expectCode(mutated((b) => (b[6] = 3)), 'E-1103'); // kind 3
    expectCode(mutated((b) => (b[7] = 1)), 'E-1103'); // flags != 0
    expectCode(mutated((b) => (b[480] = 0x00)), 'E-1103'); // total_len trailer mismatch
    expectCode(lecs2Unshield.slice(0, 483), 'E-1103'); // truncated
    expectCode(new Uint8Array([...lecs2Unshield, 0]), 'E-1103'); // trailing byte
    expectCode(new Uint8Array(SHIELDED_V2_MAX_BUNDLE_BYTES + 1), 'E-1106'); // too large
    // non-canonical action word (= q)
    const qBytes = new Uint8Array(32);
    {
      let x = BN254_FR_MODULUS;
      for (let i = 0; i < 32; i++) {
        qBytes[i] = Number(x & 0xffn);
        x >>= 8n;
      }
    }
    expect(qBytes[31]).toBe(0x30);
    expectCode(mutated((b) => b.set(qBytes, 144)), 'E-1103');
    // ext_data_hash top 3 bits set (> 2^253)
    expectCode(mutated((b) => (b[144 + 128 * 2 + 31] = b[144 + 128 * 2 + 31]! | 0x20)), 'E-1103');
  });

  it('encodeShieldedBundleV2 round-trips the fixture byte-for-byte', () => {
    const re = rebuildV2(v2UnshieldParsed);
    expect(toHex(re)).toBe(toHex(lecs2Unshield));
  });
});

// ═════════════════════════════ unit: checkShieldedV2Policy ═════════════════════════════

describe('shielded-v2 — checkShieldedV2Policy', () => {
  it('accepts all four real fixtures (exit / z→z / diversified / K=8)', () => {
    for (const bytes of [lecs2Unshield, lecs2Zz, lecs2Div, lecs2K8]) {
      const p = parseShieldedBundleV2(bytes);
      const res = checkShieldedV2Policy(p);
      expect(res.ok).toBe(true);
    }
  });

  it('1-bit flip in recipient_pkh_32 → EXT_DATA_MISMATCH (recomputed ext differs)', () => {
    const pkh = v2UnshieldParsed.recipientPkh32.slice();
    pkh[0] = pkh[0]! ^ 0x01;
    const bytes = rebuildV2(v2UnshieldParsed, { recipientPkh32: pkh });
    const res = checkShieldedV2Policy(parseShieldedBundleV2(bytes));
    expect(res.ok).toBe(false);
    if (!res.ok) expect(res.code).toBe('EXT_DATA_MISMATCH');
  });

  it('1-bit flip in unshield_amount_lem → rejected (EXT_DATA_MISMATCH or VALUE_BALANCE)', () => {
    const bytes = rebuildV2(v2UnshieldParsed, { unshieldAmountLem: 700_000_001n });
    const res = checkShieldedV2Policy(parseShieldedBundleV2(bytes));
    expect(res.ok).toBe(false);
    if (!res.ok) expect(['EXT_DATA_MISMATCH', 'VALUE_BALANCE']).toContain(res.code);
  });

  it('1-bit flip in deadline_height → EXT_DATA_MISMATCH', () => {
    const bytes = rebuildV2(v2UnshieldParsed, { deadlineHeight: 1n });
    const res = checkShieldedV2Policy(parseShieldedBundleV2(bytes));
    expect(res.ok).toBe(false);
    if (!res.ok) expect(res.code).toBe('EXT_DATA_MISMATCH');
  });

  it('1-bit flip in ext_data_hash → EXT_DATA_MISMATCH', () => {
    const ext = v2UnshieldParsed.extDataHashBytes.slice();
    ext[0] = ext[0]! ^ 0x01;
    const res = checkShieldedV2Policy(parseShieldedBundleV2(rebuildV2(v2UnshieldParsed, { extDataHash: ext })));
    expect(res.ok).toBe(false);
    if (!res.ok) expect(res.code).toBe('EXT_DATA_MISMATCH');
  });

  it('non-zero fee_lem → FEE_NONZERO even with recomputed ext', () => {
    // fee 1 with recipient/amount unchanged: recompute ext so policy reaches the fee rule.
    const ext = computeExtDataHashV2({
      actionKind: 0x01,
      recipientPkh32: v2UnshieldParsed.recipientPkh32,
      unshieldAmountLem: 700_000_000n,
      feeLem: 1n,
      deadlineHeight: 0n,
    });
    const res = checkShieldedV2Policy(
      parseShieldedBundleV2(rebuildV2(v2UnshieldParsed, { feeLem: 1n, extDataHash: ext })),
    );
    expect(res.ok).toBe(false);
    if (!res.ok) expect(res.code).toBe('FEE_NONZERO');
  });

  it('z→z bundle with a non-zero recipient (recomputed ext) → RECIPIENT_INVALID', () => {
    const pkh = new Uint8Array(32);
    pkh[0] = 0x42;
    const ext = computeExtDataHashV2({
      actionKind: 0x00,
      recipientPkh32: pkh,
      unshieldAmountLem: 0n,
      feeLem: 0n,
      deadlineHeight: 0n,
    });
    const res = checkShieldedV2Policy(parseShieldedBundleV2(rebuildV2(v2ZzParsed, { recipientPkh32: pkh, extDataHash: ext })));
    expect(res.ok).toBe(false);
    if (!res.ok) expect(res.code).toBe('RECIPIENT_INVALID');
  });

  it('exit bundle with recipient_pkh_32[20..32] non-zero → RECIPIENT_INVALID', () => {
    const pkh = v2UnshieldParsed.recipientPkh32.slice();
    pkh[31] = 0x01;
    const ext = computeExtDataHashV2({
      actionKind: 0x01,
      recipientPkh32: pkh,
      unshieldAmountLem: 700_000_000n,
      feeLem: 0n,
      deadlineHeight: 0n,
    });
    const res = checkShieldedV2Policy(parseShieldedBundleV2(rebuildV2(v2UnshieldParsed, { recipientPkh32: pkh, extDataHash: ext })));
    expect(res.ok).toBe(false);
    if (!res.ok) expect(res.code).toBe('RECIPIENT_INVALID');
  });

  it('1-bit flip in value_balance breaks the signed-64 sum (VALUE_BALANCE)', () => {
    const actions = v2UnshieldParsed.actions.map((a) => ({
      anchor: a.anchor,
      nf: a.nf,
      cmOut: a.cmOut,
      valueBalance: a.valueBalance,
    }));
    const vb = actions[0]!.valueBalance.slice();
    vb[0] = vb[0]! ^ 0x01;
    actions[0] = { ...actions[0]!, valueBalance: vb };
    const bytes = rebuildV2(v2UnshieldParsed, { actions });
    const res = checkShieldedV2Policy(parseShieldedBundleV2(bytes));
    expect(res.ok).toBe(false);
    if (!res.ok) expect(res.code).toBe('VALUE_BALANCE');
  });

  it('isShieldedV2DeadlineExpired: 0 = no deadline; expired iff current > deadline', () => {
    expect(isShieldedV2DeadlineExpired(v2UnshieldParsed, 9_999_999)).toBe(false);
    const dl = parseShieldedBundleV2(rebuildV2(v2UnshieldParsed, { deadlineHeight: 5n }));
    expect(isShieldedV2DeadlineExpired(dl, 5)).toBe(false);
    expect(isShieldedV2DeadlineExpired(dl, 6)).toBe(true);
  });
});

// ═════════════════════════════ unit: gate-v2 wasm ═════════════════════════════

describe('shielded-v2 — ShieldedV2Verifier (real lec_groth16_gate_v2.wasm)', () => {
  it('verifies the four real LECS2 fixtures and counts wasm calls', async () => {
    const v = await ShieldedV2Verifier.create(wasmModuleV2);
    expect(v.inputCount(2)).toBe(10);
    expect(v.inputCount(8)).toBe(34);
    for (const bytes of [lecs2Unshield, lecs2Zz, lecs2Div, lecs2K8]) {
      const r = v.verifyBundle(parseShieldedBundleV2(bytes));
      expect(r.ok, `${r.tag} (${r.code})`).toBe(true);
    }
    expect(v.wasmVerifyCalls).toBe(4);
  });

  it('rejects the tampered proof fixtures and a 1-bit field flip (EXT_DATA_MISMATCH / PROOF_INVALID)', async () => {
    const v = await ShieldedV2Verifier.create(wasmModuleV2);
    for (const name of ['bad_lecs2_k2_unshield_proof_bitflip.bin', 'bad_lecs2_k2_unshield_recipient_flip.bin']) {
      const bad = readFix(name);
      const p = parseShieldedBundleV2(bad);
      const policy = checkShieldedV2Policy(p);
      if (policy.ok) {
        const r = v.verifyBundle(p);
        expect(r.ok, name).toBe(false);
        expect(shieldedV2GateError(r).lecCode).toBe('E-1103');
      } else {
        expect(policy.code, name).toBe('EXT_DATA_MISMATCH');
      }
    }
    // 1-bit flip in the proof bytes → pairing check fails.
    const proof = v2UnshieldParsed.proof.slice();
    proof[16] = proof[16]! ^ 0x01;
    const p2 = parseShieldedBundleV2(rebuildV2(v2UnshieldParsed, { proof }));
    const r2 = v.verifyBundle(p2);
    expect(r2.ok).toBe(false);
    expect(r2.code).toBe(-12);
    expect(shieldedV2GateError(r2).lecCode).toBe('E-1103');
  });

  it('V2-55: a v1 LECS1 proof/bundle never verifies on the v2 gate and vice versa', async () => {
    const v2 = await ShieldedV2Verifier.create(wasmModuleV2);
    // v1 bundle bytes on the v2 gate → rejected (not LECS2)
    expect(v2.verifyRaw(v1Bundle2).ok).toBe(false);
    // v1 proof bytes inside a LECS2 shell (policy-valid) → pairing fails
    const v1Proof = readFix('proof2_shielded.bin');
    const shell = rebuildV2(v2UnshieldParsed, { proof: v1Proof });
    const p = parseShieldedBundleV2(shell);
    expect(checkShieldedV2Policy(p).ok).toBe(true);
    const r = v2.verifyBundle(p);
    expect(r.ok).toBe(false);
    expect(v2.verifyRaw(lecs2Unshield).ok).toBe(true);
    // v1 gate rejects the LECS2 bundle
    const v1 = await ShieldedVerifier.create(wasmModule);
    const parsedV1 = parseShieldedBundle(v1Bundle2);
    expect(v1.verifyBundle(parsedV1).ok).toBe(true);
    expect(v1.verifyRaw(2, parsedV1.proof, parsedV1.publicInputs).ok).toBe(true);
    try {
      parseShieldedBundle(lecs2Unshield);
      throw new Error('expected LECS2 bytes to fail the LECS1 parser');
    } catch (err) {
      expect((err as { lecCode?: string }).lecCode).toBe('E-1103');
    }
  });

  it('params metadata pins: vk2_v2 / vk8_v2 sha256 and circuit_version_v2 = 2 / unshield_v2_enabled', () => {
    const meta = shieldedV2ParamsStatic();
    expect(meta.circuit_version_v2).toBe(2);
    expect(meta.vk2_v2_sha256).toBe(SHIELDED_VK2_V2_PIN);
    expect(meta.vk8_v2_sha256).toBe(SHIELDED_VK8_V2_PIN);
    expect(meta.vk2_v2_sha256).toBe('0e246ab99253f8ee3a744965a3aba9e3b1fad00fef994dd307b539e1121ef6d4');
    expect(meta.vk8_v2_sha256).toBe('1c84a90c019a49088b91dca3ee681f0600b2a515a84af6304c646bd74bd19dd1');
    expect(meta.unshield_v2_enabled).toBe(true);
    expect(meta.shielded_v2_domain_id).toBe(5_505_026);
    // v1 pins untouched
    expect(SHIELDED_VK2_PIN).toBe('7fb92c5dcfbf6657d96036c28fd5aee784115a0a827a439d43b601c91a02832f');
    expect(SHIELDED_VK8_PIN).toBe('f558bf1b1341844e48958cc7da1e91013a92e21f63a4ade2e14d13ab3e733f1b');
    expect(shieldedParamsStatic().shielded_domain_id).toBe(5_505_025);
  });

  it('public_undo outpoint blob codec round-trips (36-byte records)', () => {
    const keys = [`${'ab'.repeat(32)}:0`, `${'cd'.repeat(32)}:7`];
    const blob = encodeOutpointKeysBlob(keys);
    expect(blob.length).toBe(72);
    const dec = decodeOutpointKeysBlob(blob);
    expect(toHex(dec[0]!.txid)).toBe('ab'.repeat(32));
    expect(dec[0]!.vout).toBe(0);
    expect(toHex(dec[1]!.txid)).toBe('cd'.repeat(32));
    expect(dec[1]!.vout).toBe(7);
  });
});

// ═════════════════════════════ HTTP / DO: media gates & params ═════════════════════════════

describe('HTTP — v2 media gates (V2-25, V2-55) + /v1/shielded/params v2 metadata', () => {
  it('GET /v1/shielded/params exposes v2 metadata while every v1 field stays untouched', async () => {
    const node = await makeNode();
    const res = await httpJson('GET', '/v1/shielded/params', undefined, {}, node.env);
    expect(res.status).toBe(200);
    expect(res.body).toMatchObject({
      ok: true,
      // v1 untouched
      shielded_circuit_version: 1,
      shielded_domain_id: 5_505_025,
      vk2_shielded_sha256: SHIELDED_VK2_PIN,
      vk8_shielded_sha256: SHIELDED_VK8_PIN,
      // v2 additions
      circuit_version_v2: 2,
      vk2_v2_sha256: SHIELDED_VK2_V2_PIN,
      vk8_v2_sha256: SHIELDED_VK8_V2_PIN,
      unshield_v2_enabled: true,
      shielded_v2_circuit_version: 2,
      shielded_v2_domain_id: 5_505_026,
      shielded_v2_wire_magic: 'LECS2',
      shielded_v2_public_inputs: { '2': 10, '8': 34 },
      shielded_v2_media: { unshield: 'application/lecunshield2', transfer: 'application/lecs2' },
    });
  });

  it('application/lecunshield1 stays 501 UNSHIELD_DISABLED (v1 or v2 bytes alike)', async () => {
    const node = await makeNode();
    for (const bytes of [v1Bundle2, lecs2Unshield]) {
      const res = await submitV2(node, bytes, LECUNSHIELD1_MEDIA_TYPE);
      expect(res.status).toBe(501);
      expect(res.body?.error?.message).toMatch(/UNSHIELD_DISABLED/);
    }
    expect(count(node.tdo.sql, 'shielded_pending')).toBe(0);
  });

  it('strict media ↔ magic: LECS1 on v2 media / LECS2 on lecs1 / exit on lecs2 / z→z on lecunshield2 → 400; JSON → 415', async () => {
    const node = await makeNode();
    seedFixtureAnchors(node);
    seedMintedPool(node, [30n * ONE_LEC]);

    const v1OnUnshield2 = await submitV2(node, v1Bundle2, LECUNSHIELD2_MEDIA_TYPE);
    expect(v1OnUnshield2.status).toBe(400);
    expect(v1OnUnshield2.body?.error?.message).toMatch(/MEDIA_MAGIC_MISMATCH/);

    const v1OnLecs2 = await submitV2(node, v1Bundle2, LECS2_MEDIA_TYPE);
    expect(v1OnLecs2.status).toBe(400);

    const v2OnLecs1 = await submitV2(node, lecs2Unshield, 'application/lecs1');
    expect(v2OnLecs1.status).toBe(400);
    expect(v2OnLecs1.body?.error?.message).toMatch(/MEDIA_MAGIC_MISMATCH/);

    const exitOnLecs2 = await submitV2(node, lecs2Unshield, LECS2_MEDIA_TYPE);
    expect(exitOnLecs2.status).toBe(400);
    expect(exitOnLecs2.body?.error?.message).toMatch(/MEDIA_MAGIC_MISMATCH/);

    const zzOnUnshield2 = await submitV2(node, lecs2Zz, LECUNSHIELD2_MEDIA_TYPE);
    expect(zzOnUnshield2.status).toBe(400);
    expect(zzOnUnshield2.body?.error?.message).toMatch(/MEDIA_MAGIC_MISMATCH/);

    const json = await submitV2(node, JSON.stringify({ x: 1 }), 'application/json');
    expect(json.status).toBe(415);
    expect(count(node.tdo.sql, 'shielded_pending')).toBe(0);
  });

  it('stream cap: 2 KiB body cap on v2 media (`413 E-1106`)', async () => {
    const node = await makeNode();
    const tooBig = new Uint8Array(LECS2_SUBMIT_MAX_BYTES + 1);
    const res = await httpJson(
      'POST',
      '/v1/submit',
      tooBig,
      { 'content-type': LECUNSHIELD2_MEDIA_TYPE, 'content-length': String(tooBig.length) },
      node.env,
    );
    expect(res.status).toBe(413);
    expect(res.body?.error?.lec_code).toBe('E-1106');
  });

  it('a tampered LECS2 bundle (1-bit recipient flip) is rejected 400 with zero state change', async () => {
    const node = await makeNode();
    seedFixtureAnchors(node);
    seedMintedPool(node, [30n * ONE_LEC]);
    const pkh = v2UnshieldParsed.recipientPkh32.slice();
    pkh[3] = pkh[3]! ^ 0x01;
    const bad = rebuildV2(v2UnshieldParsed, { recipientPkh32: pkh });
    const res = await submitV2(node, bad, LECUNSHIELD2_MEDIA_TYPE);
    expect(res.status).toBe(400);
    expect(res.body?.error?.message).toMatch(/EXT_DATA_MISMATCH/);
    expect(count(node.tdo.sql, 'shielded_pending')).toBe(0);
    expect(count(node.tdo.sql, 'pending_shielded_nullifiers')).toBe(0);
  });
});

// ═════════════════════════════ HTTP / DO: mempool admission ═════════════════════════════

describe('HTTP — LECS2 mempool admission (V2-26 … V2-30)', () => {
  it('accepts the real K=2 unshield on application/lecunshield2 (202, bundleVersion 2, unshield action_kind)', async () => {
    const node = await makeNode();
    seedFixtureAnchors(node);
    seedMintedPool(node, [30n * ONE_LEC]);
    const res = await submitV2(node, lecs2Unshield, LECUNSHIELD2_MEDIA_TYPE);
    expect(res.status, JSON.stringify(res.body)).toBe(202);
    expect(res.body).toMatchObject({
      ok: true,
      state: 'accepted',
      bundleKind: 2,
      actionWeight: 2,
      verified: true,
      bundleVersion: 2,
      circuit_version: 2,
      action_kind: 'unshield',
      txid: toHex(computeShieldedV2Txid(lecs2Unshield)),
    });
    expect(count(node.tdo.sql, 'shielded_pending', 'bundle_version = 2')).toBe(1);
    expect(count(node.tdo.sql, 'pending_shielded_nullifiers')).toBe(1);
    expect(count(node.tdo.sql, 'pending_cm')).toBe(2);
    // replay with the same nullifier → 409 NULLIFIER_SPENT
    const replay = await submitV2(node, lecs2Unshield, LECUNSHIELD2_MEDIA_TYPE);
    expect(replay.status).toBe(409);
    expect(replay.body?.error?.lec_code).toBe('E-1104');
  });

  it('accepts z→z (static + diversified) on application/lecs2 and K=8 unshield', async () => {
    const A = await makeNode();
    seedFixtureAnchors(A);
    seedMintedPool(A, [30n * ONE_LEC]);
    const zz = await submitV2(A, lecs2Zz, LECS2_MEDIA_TYPE);
    expect(zz.status, JSON.stringify(zz.body)).toBe(202);
    expect(zz.body).toMatchObject({ bundleVersion: 2, action_kind: 'shielded_transfer' });

    const B = await makeNode();
    seedFixtureAnchors(B);
    seedMintedPool(B, [30n * ONE_LEC]);
    const div = await submitV2(B, lecs2Div, LECS2_MEDIA_TYPE);
    expect(div.status, JSON.stringify(div.body)).toBe(202);
    expect(div.body).toMatchObject({ bundleVersion: 2, action_kind: 'shielded_transfer' });

    const C = await makeNode();
    seedFixtureAnchors(C);
    seedMintedPool(C, [30n * ONE_LEC]);
    const k8 = await submitV2(C, lecs2K8, LECUNSHIELD2_MEDIA_TYPE);
    expect(k8.status, JSON.stringify(k8.body)).toBe(202);
    expect(k8.body).toMatchObject({ bundleKind: 8, actionWeight: 8, bundleVersion: 2, action_kind: 'unshield' });
    expect(count(C.tdo.sql, 'pending_shielded_nullifiers')).toBe(7);
  });

  it('expired deadline_height is rejected BEFORE the Groth16 verify (gate-v2 wasm call count 0)', async () => {
    const node = await makeNode();
    seedFixtureAnchors(node);
    seedMintedPool(node, [30n * ONE_LEC]);
    // Tip height is 0; set deadline 0? No: make a policy-valid bundle with deadline that expires
    // at the tip: build ext for deadline = 0? deadline 0 means none, so advance the chain first.
    // Mine two empty blocks so tip_height = 2, then a bundle with deadline 1 is expired.
    expect((await mineNext(node)).status).toBe(202);
    expect((await mineNext(node)).status).toBe(202);
    expect(node.doObj.readMeta().tip_height).toBe(2);
    const ext = computeExtDataHashV2({
      actionKind: 0x01,
      recipientPkh32: v2UnshieldParsed.recipientPkh32,
      unshieldAmountLem: 700_000_000n,
      feeLem: 0n,
      deadlineHeight: 1n,
    });
    const expired = rebuildV2(v2UnshieldParsed, { deadlineHeight: 1n, extDataHash: ext });
    expect(checkShieldedV2Policy(parseShieldedBundleV2(expired)).ok).toBe(true);
    const srv2 = await resolveShieldedV2Verifier(node.env);
    expect(srv2.kind).toBe('wasm');
    const before = srv2.kind === 'wasm' ? srv2.verifier.wasmVerifyCalls : -1;
    const res = await submitV2(node, expired, LECUNSHIELD2_MEDIA_TYPE);
    expect(res.status).toBe(400);
    expect(res.body?.error?.message).toMatch(/DEADLINE_EXPIRED/);
    const after = srv2.kind === 'wasm' ? srv2.verifier.wasmVerifyCalls : -1;
    expect(after).toBe(before); // gate never invoked
    expect(count(node.tdo.sql, 'shielded_pending')).toBe(0);
    // DO-level: submitting directly with verified:true also rejects DEADLINE_EXPIRED.
    expect(() => node.doObj.submitShieldedBundle(expired, { verified: true, nowSec: node.now.value })).toThrow(/DEADLINE_EXPIRED/);
  });

  it('V2-32/33: underflow (unshield > pool) ⇒ 409 E-1115 TURNSTILE_VIOLATION, zero state change', async () => {
    const node = await makeNode();
    seedFixtureAnchors(node);
    seedMintedPool(node, [3n * ONE_LEC]); // 3 LEC < 7 LEC
    const res = await submitV2(node, lecs2Unshield, LECUNSHIELD2_MEDIA_TYPE);
    expect(res.status).toBe(409);
    expect(res.body?.error?.lec_code).toBe('E-1115');
    expect(res.body?.error?.name).toBe('TURNSTILE_VIOLATION');
    expect(count(node.tdo.sql, 'shielded_pending')).toBe(0);
    expect(count(node.tdo.sql, 'unshield_txs')).toBe(0);
  });

  it('V2-30: double-unshield after mining with the same nullifier ⇒ 409 NULLIFIER_SPENT', async () => {
    const node = await makeNode();
    seedFixtureAnchors(node);
    seedMintedPool(node, [30n * ONE_LEC]);
    expect((await submitV2(node, lecs2Unshield, LECUNSHIELD2_MEDIA_TYPE)).status).toBe(202);
    const mined = await mineNext(node, { shielded: [lecs2Unshield] });
    expect(mined.status, JSON.stringify(mined.body)).toBe(202);
    expect(count(node.tdo.sql, 'shielded_nullifiers')).toBe(1);
    const again = await submitV2(node, lecs2Unshield, LECUNSHIELD2_MEDIA_TYPE);
    expect(again.status).toBe(409);
    expect(again.body?.error?.lec_code).toBe('E-1104');
  });

  it('forged anchor ⇒ 422 BAD_ANCHOR before any state write', async () => {
    const node = await makeNode();
    seedMintedPool(node, [30n * ONE_LEC]);
    // anchors NOT seeded
    const res = await submitV2(node, lecs2Unshield, LECUNSHIELD2_MEDIA_TYPE);
    expect(res.status).toBe(422);
    expect(res.body?.error?.lec_code).toBe('E-1105');
    expect(count(node.tdo.sql, 'shielded_pending')).toBe(0);
  });
});

// ═════════════════════════════ HTTP / DO: block admission, turnstile, payout, reorg ═════════════════════════════

describe('LECS2 — block admission: atomic Unshield, public_undo, turnstile, reorg', () => {
  it('V2-33/34: E2E unshield via /v1/work → /v1/block: payout UTXO, unshield_txs, pool/transparent/burned delta, turnstile ok', async () => {
    const node = await makeNode();
    seedFixtureAnchors(node);
    seedMintedPool(node, [30n * ONE_LEC]);
    expect((await submitV2(node, lecs2Unshield, LECUNSHIELD2_MEDIA_TYPE)).status).toBe(202);

    // /v1/work offers the pending LECS2 bundle to the miner.
    node.env.EDGE_CACHE = new InMemoryEdgeCache();
    const workRes = await httpRaw('GET', '/v1/work', undefined, { 'X-LEC-Miner-Id': MINER_ID }, node.env);
    const workText = await workRes.text();
    expect(workRes.status, workText).toBe(200);
    const work = JSON.parse(workText) as { pending?: { shielded_hex?: string[] } };
    expect(work.pending?.shielded_hex).toContain(toHex(lecs2Unshield));

    const before = node.doObj.turnstileView();
    const mined = await mineNext(node, { shielded: [lecs2Unshield] });
    expect(mined.status, JSON.stringify(mined.body)).toBe(202);
    expect(mined.body?.shieldedBundleCount).toBe(1);
    expect(mined.body?.shieldedLeafCount).toBe(2);

    const txidHex = toHex(computeShieldedV2Txid(lecs2Unshield));
    // unshield_txs row
    const row = node.tdo.sql.db
      .prepare(`SELECT * FROM unshield_txs WHERE txid = ?`)
      .get(new Uint8Array(fromHex(txidHex))) as
      | { bundle_kind: number; height: number; unshield_amount_lem: number; fee_lem: number; payout_value_lem: number; deadline_height: number }
      | undefined;
    expect(row).toBeTruthy();
    expect(row!.bundle_kind).toBe(2);
    expect(row!.unshield_amount_lem).toBe(700_000_000);
    expect(row!.fee_lem).toBe(0);
    expect(row!.payout_value_lem).toBe(700_000_000);
    expect(row!.deadline_height).toBe(0);

    // payout public UTXO to recipient_pkh_32[0..20], vout 0, txid = LECS2 txid
    const utxo = node.tdo.sql.db
      .prepare(`SELECT account_id, value_lem, spent_at FROM public_utxos WHERE vout = 0 AND value_lem = 700000000`)
      .get() as { account_id: Uint8Array; value_lem: number; spent_at: number | null } | undefined;
    expect(utxo).toBeTruthy();
    expect(toHex(new Uint8Array(utxo!.account_id))).toBe(ACCOUNT_ID_HEX);
    expect(utxo!.spent_at).toBeNull();
    const acct = node.doObj.getPublicAccount(ACCOUNT_ID_HEX, node.now.value);
    expect(acct).toMatchObject({ ok: true, account_id: ACCOUNT_ID_HEX, confirmed_lem: 700_000_000, utxo_count: 1 });

    // pool / transparent / unshielded / burned deltas
    const after = node.doObj.turnstileView();
    expect(before.shielded_pool_balance_lem - after.shielded_pool_balance_lem).toBe(700_000_000n);
    expect(after.total_unshielded_out_lem).toBe(700_000_000n);
    expect(after.public_utxo_supply_lem - before.public_utxo_supply_lem).toBe(700_000_000n);
    expect(after.total_burned_lem).toBe(before.total_burned_lem);
    expect(after.turnstile_ok).toBe(true);
    expect(after.turnstile_violation).toBe(false);
    expect(after.turnstile_root_v1).toMatch(/^[0-9a-f]{64}$/);
    // meta committed
    const meta = node.doObj.readMeta();
    expect(meta.shielded_pool_supply_lem).toBe((30n * ONE_LEC - 700_000_000n).toString());
    expect(meta.public_utxo_supply_lem).toBe('700000000');
    // public_undo written for the payout (created outpoint (txid, 0))
    const undo = node.tdo.sql.db.prepare(`SELECT created_outpoints_blob, spent_outpoints_blob FROM public_undo WHERE height = ?`).get(1) as
      | { created_outpoints_blob: Uint8Array; spent_outpoints_blob: Uint8Array }
      | undefined;
    expect(undo).toBeTruthy();
    const created = decodeOutpointKeysBlob(new Uint8Array(undo!.created_outpoints_blob));
    expect(created).toHaveLength(1);
    expect(toHex(created[0]!.txid)).toBe(txidHex);
    expect(created[0]!.vout).toBe(0);
    expect(new Uint8Array(undo!.spent_outpoints_blob).length).toBe(0);

    // status view picks up the live counters
    const status = await httpJson('GET', '/v1/shielded/status', undefined, {}, node.env);
    expect(status.status).toBe(200);
    expect(status.body).toMatchObject({
      unshield_tx_count: 1,
      unshield_last_height: 1,
      unshield_fee_burned_lem: '0',
      total_unshielded_out_lem: '700000000',
      turnstile_ok: true,
      shielded_v2_circuit_version: 2,
      shielded_v2_domain_id: 5_505_026,
    });
  });

  it('V2-32/51: block admission rejects an exit that exceeds the pool atomically (E-1115, nothing applied)', async () => {
    const node = await makeNode();
    seedFixtureAnchors(node);
    // Pool 9 LEC at submit time (accepted), then shrinks to 2 LEC before the block is mined:
    // the exit (7 LEC) must be rejected atomically at admission with E-1115.
    seedMintedPool(node, [7n * ONE_LEC, ONE_LEC, ONE_LEC]);
    expect((await submitV2(node, lecs2Unshield, LECUNSHIELD2_MEDIA_TYPE)).status).toBe(202);
    node.tdo.sql.exec(`DELETE FROM shielded_minted WHERE nonce = 'seed-0'`);
    expect(node.doObj.shieldedPoolSupplyLem()).toBe(2n * ONE_LEC);
    const meta0 = node.doObj.readMeta();
    const win = node.doObj.getPowWindow();
    const header = headerForTip(win.tip, {
      networkId: win.chain.network_id,
      circuitVersion: win.chain.circuit_version,
      target: lwma1NextTarget(BigInt(win.tip.tip_target), win.window.map((r) => BigInt(r.timestamp))),
      timestamp: BigInt(win.tip.timestamp + 5),
      minerPk: bytes32('m'),
      payoutAddrHash: bytes32('p'),
    });
    const mined = await mineHeader(header, { genesisHash: win.chain.genesis_hash, chainId: win.chain.chain_id });
    const wire = encodeBlockWire(mined.header, [], [], [lecs2Unshield], []);
    const res = await httpJson('POST', '/v1/block', wire, { 'content-type': 'application/lec-block' }, node.env);
    expect(res.status).toBe(409);
    expect(res.body?.error?.lec_code).toBe('E-1115');
    // atomic: no block, no leaves, no UTXO, no unshield row
    const metaAfter = node.doObj.readMeta();
    expect(metaAfter.tip_height).toBe(meta0.tip_height);
    expect(metaAfter.tip_hash).toBe(meta0.tip_hash);
    expect(count(node.tdo.sql, 'blocks')).toBe(0);
    expect(count(node.tdo.sql, 'nct_leaves')).toBe(0);
    expect(count(node.tdo.sql, 'unshield_txs')).toBe(0);
    expect(count(node.tdo.sql, 'public_utxos')).toBe(0);
    expect(count(node.tdo.sql, 'public_undo')).toBe(0);
    // Direct DO-level admitBlock also throws E-1115
    expect(() =>
      node.doObj.admitBlock(
        {
          height: 1,
          hash: '00'.repeat(32),
          prevHash: meta0.tip_hash,
          timestamp: node.now.value + 1,
          target: '1000000',
          nonce: 0,
          bundles: [],
          shieldedBundles: [{ bytes: lecs2Unshield, proofVerified: true }],
        },
        node.now.value + 1,
      ),
    ).toThrow(/TURNSTILE_VIOLATION/);
  });

  it('V2-31: a tampered LECS2 bundle inside a block is rejected at the edge (400) before the DO', async () => {
    const node = await makeNode();
    seedFixtureAnchors(node);
    seedMintedPool(node, [30n * ONE_LEC]);
    const proof = v2UnshieldParsed.proof.slice();
    proof[40] = proof[40]! ^ 0x01;
    const bad = rebuildV2(v2UnshieldParsed, { proof });
    const res = await mineNext(node, { shielded: [bad] });
    expect(res.status).toBe(400);
    expect(res.body?.error?.lec_code).toBe('E-1103');
    expect(count(node.tdo.sql, 'blocks')).toBe(0);
  });

  it('V2-35: reorg rolls back Unshield atomically (UTXO gone, nf freed, pool/burned/unshielded restored) and requeues the LECS2', async () => {
    const A = await makeNode();
    seedFixtureAnchors(A);
    seedMintedPool(A, [30n * ONE_LEC]);
    expect((await submitV2(A, lecs2Unshield, LECUNSHIELD2_MEDIA_TYPE)).status).toBe(202);
    const mined = await mineNext(A, { shielded: [lecs2Unshield] });
    expect(mined.status, JSON.stringify(mined.body)).toBe(202);
    expect(A.doObj.readMeta().tip_height).toBe(1);
    expect(count(A.tdo.sql, 'unshield_txs')).toBe(1);
    expect(count(A.tdo.sql, 'public_utxos')).toBe(1);
    expect(count(A.tdo.sql, 'public_undo')).toBe(1);
    expect(count(A.tdo.sql, 'shielded_nullifiers')).toBe(1);
    const txidHex = toHex(computeShieldedV2Txid(lecs2Unshield));

    // Node B: two empty blocks from the same genesis (heavier branch).
    const B = await makeNode();
    expect((await mineNext(B)).status).toBe(202);
    expect((await mineNext(B)).status).toBe(202);
    expect(B.doObj.readMeta().tip_height).toBe(2);

    const sync = A.doObj.syncBranch(B.doObj.getSyncBlocks(), A.now.value + 100);
    expect(sync.ok).toBe(true);
    expect(sync.action).toBe('reorged');
    expect(sync.forkHeight).toBe(0);
    expect(sync.appliedBlocks).toBe(2);
    const metaAfter = A.doObj.readMeta();
    expect(metaAfter.tip_height).toBe(2);

    // Unshield fully rolled back
    expect(count(A.tdo.sql, 'unshield_txs')).toBe(0);
    expect(count(A.tdo.sql, 'public_utxos')).toBe(0);
    expect(count(A.tdo.sql, 'public_undo')).toBe(0);
    expect(count(A.tdo.sql, 'shielded_nullifiers')).toBe(0);
    expect(loadNctState(A.tdo.sql).treeSize).toBe(0);
    const ts = A.doObj.turnstileView();
    expect(ts.total_unshielded_out_lem).toBe(0n);
    expect(ts.shielded_pool_balance_lem).toBe(30n * ONE_LEC);
    expect(ts.total_burned_lem).toBe(0n);
    expect(metaAfter.shielded_pool_supply_lem).toBe((30n * ONE_LEC).toString());

    // For j → the orphaned LECS2 was conditionally requeued (anchor canonical, nf unspent, payout absent)
    const pendingRow = A.tdo.sql.db
      .prepare(`SELECT bundle_version FROM shielded_pending WHERE txid = ?`)
      .get(new Uint8Array(fromHex(txidHex))) as { bundle_version: number } | undefined;
    expect(pendingRow?.bundle_version).toBe(2);
    expect(count(A.tdo.sql, 'pending_shielded_nullifiers')).toBe(1);
    // /v1/work can offer it again
    A.env.EDGE_CACHE = new InMemoryEdgeCache();
    const workRes = await httpRaw('GET', '/v1/work', undefined, { 'X-LEC-Miner-Id': MINER_ID }, A.env);
    const work = JSON.parse(await workRes.text()) as { pending?: { shielded_hex?: string[] } };
    expect(work.pending?.shielded_hex).toContain(toHex(lecs2Unshield));
  });

  it('V2-38 + dual-track: v1 LECS1 and v2 LECS2 coexist in the same chain (leaves in wire order, counters both)', async () => {
    const node = await makeNode();
    seedFixtureAnchors(node);
    seedMintedPool(node, [30n * ONE_LEC]);
    // v1 bundle on application/lecs1 still works (202)
    const v1Res = await httpJson('POST', '/v1/submit', v1Bundle2, { 'content-type': 'application/lecs1' }, node.env);
    expect(v1Res.status, JSON.stringify(v1Res.body)).toBe(202);
    const block1 = await mineNext(node, { shielded: [v1Bundle2] });
    expect(block1.status, JSON.stringify(block1.body)).toBe(202);
    expect(block1.body?.shieldedBundleCount).toBe(1);
    expect(count(node.tdo.sql, 'shielded_txs', 'bundle_version = 1')).toBe(1);
    expect(loadNctState(node.tdo.sql).treeSize).toBe(2);

    // Then v2 unshield on the same chain
    const v2Res = await submitV2(node, lecs2Unshield, LECUNSHIELD2_MEDIA_TYPE);
    expect(v2Res.status, JSON.stringify(v2Res.body)).toBe(202);
    const block2 = await mineNext(node, { shielded: [lecs2Unshield] });
    expect(block2.status, JSON.stringify(block2.body)).toBe(202);
    expect(count(node.tdo.sql, 'shielded_txs', 'bundle_version = 1')).toBe(1);
    expect(count(node.tdo.sql, 'shielded_txs', 'bundle_version = 2')).toBe(1);
    expect(count(node.tdo.sql, 'shielded_txs')).toBe(2);
    expect(loadNctState(node.tdo.sql).treeSize).toBe(4);
    expect(node.doObj.readMeta().note_root).toBe(nctRootHex(loadNctState(node.tdo.sql)));
    expect(count(node.tdo.sql, 'unshield_txs')).toBe(1);
    // the two v1 leaves from block 1 are intact at indices 0,1
    const leaves = node.tdo.sql.db
      .prepare(`SELECT leaf_index, source, height FROM nct_leaves ORDER BY leaf_index ASC`)
      .all() as Array<{ leaf_index: number; source: string; height: number }>;
    expect(leaves.map((l) => l.leaf_index)).toEqual([0, 1, 2, 3]);
    expect(leaves.filter((l) => l.height === 1)).toHaveLength(2);
    expect(leaves.filter((l) => l.height === 2)).toHaveLength(2);
    expect(node.doObj.turnstileView().turnstile_ok).toBe(true);
  });

  it('V2-57: 3 live v1 notes (tree size 3, 30 LEC) are preserved 100% across the first v2 block', async () => {
    const node = await makeNode();
    seedFixtureAnchors(node);
    const genesis = node.doObj.readMeta().genesis_hash;

    // Real 3-note shielded state: fund a transparent account with 3 faucet mints (10 LEC each)
    // and lock each into a `Shield` (LECT1 kind=3) in one block → tree size 3, pool 30 LEC.
    const { key: faucetKey, publicKeyHex: faucetPkHex } = await getCachedSigningKey(fromHex(FAUCET_SEED_HEX));
    const acctKp = (await crypto.subtle.generateKey({ name: 'Ed25519' }, true, ['sign', 'verify'])) as CryptoKeyPair;
    const acctPk = new Uint8Array(await crypto.subtle.exportKey('raw', acctKp.publicKey));
    const acctId = publicAccountId(acctPk);

    const mintWires: Uint8Array[] = [];
    for (let i = 0; i < 3; i++) {
      const tx: Lect1Tx = {
        version: LECT1_VERSION,
        kind: LECT1_KIND_MINT,
        genesisHash: fromHex(genesis),
        networkId: LECT1_NETWORK_ID,
        expiryHeight: 0n,
        inputs: [],
        outputs: [{ valueLem: BigInt(FAUCET_DRIP_LEM), accountId: acctId }],
        mintNonce: BigInt(9000 + i),
        faucetPk: fromHex(faucetPkHex),
        faucetSig: new Uint8Array(64),
      };
      tx.faucetSig = new Uint8Array(await crypto.subtle.sign({ name: 'Ed25519' }, faucetKey, lect1SigHash(tx)));
      mintWires.push(encodeLect1Tx(tx));
    }
    const fundBlock = await mineNext(node, { publicTxs: mintWires });
    expect(fundBlock.status, JSON.stringify(fundBlock.body)).toBe(202);
    const mintTxids = mintWires.map((w, i) => {
      const tx: Lect1Tx = {
        version: LECT1_VERSION,
        kind: LECT1_KIND_MINT,
        genesisHash: fromHex(genesis),
        networkId: LECT1_NETWORK_ID,
        expiryHeight: 0n,
        inputs: [],
        outputs: [{ valueLem: BigInt(FAUCET_DRIP_LEM), accountId: acctId }],
        mintNonce: BigInt(9000 + i),
        faucetPk: fromHex(faucetPkHex),
        faucetSig: new Uint8Array(64),
      };
      return lect1TxidHex(tx);
    });

    // 3 real `Shield` txs, each locking 10 LEC to a distinct cm.
    const shieldWires: Uint8Array[] = [];
    const cmLeHex: string[] = [];
    for (let i = 0; i < 3; i++) {
      const cmFr = hashCm(10n * ONE_LEC, 2000n, 3000n + BigInt(i), 4000n);
      const cm = frToLe32(cmFr);
      cmLeHex.push(toHex(cm));
      const tx: Lect1Tx = {
        version: LECT1_VERSION,
        kind: LECT1_KIND_SHIELD,
        genesisHash: fromHex(genesis),
        networkId: LECT1_NETWORK_ID,
        expiryHeight: 0n,
        inputs: [
          {
            prevTxid: fromHex(mintTxids[i]!),
            prevVout: 0,
            spenderPk: acctPk,
            signature: new Uint8Array(64),
          },
        ],
        outputs: [],
        cmOut: cm,
        shieldValueLem: 10n * ONE_LEC,
      };
      const digest = lect1SigHash(tx);
      tx.inputs[0]!.signature = new Uint8Array(
        await crypto.subtle.sign({ name: 'Ed25519' }, acctKp.privateKey, digest),
      );
      shieldWires.push(encodeLect1Tx(tx));
    }
    const shieldBlock = await mineNext(node, { publicTxs: shieldWires });
    expect(shieldBlock.status, JSON.stringify(shieldBlock.body)).toBe(202);

    const metaBefore = node.doObj.readMeta();
    const nctBefore = loadNctState(node.tdo.sql);
    expect(nctBefore.treeSize).toBe(3);
    expect(metaBefore.shielded_pool_supply_lem).toBe((30n * ONE_LEC).toString());
    expect(node.doObj.turnstileView().turnstile_ok).toBe(true);
    const leavesBefore = node.tdo.sql.db
      .prepare(`SELECT leaf_index, lower(hex(cm)) AS cm_hex FROM nct_leaves ORDER BY leaf_index ASC`)
      .all() as Array<{ leaf_index: number; cm_hex: string }>;
    expect(leavesBefore.map((l) => l.cm_hex)).toEqual(cmLeHex);

    // Now the first v2 block: an Unshield of 7 LEC.
    seedMintedPool(node, []); // no-op (pool already 30 LEC from real shields)
    expect((await submitV2(node, lecs2Unshield, LECUNSHIELD2_MEDIA_TYPE)).status).toBe(202);
    const v2Block = await mineNext(node, { shielded: [lecs2Unshield] });
    expect(v2Block.status, JSON.stringify(v2Block.body)).toBe(202);

    const nctAfter = loadNctState(node.tdo.sql);
    const metaAfter = node.doObj.readMeta();
    // 3 live v1 leaves preserved byte-for-byte at indices 0..2, the 2 v2 cm_out leaves appended at 3..4
    expect(nctAfter.treeSize).toBe(5);
    const leavesAfter = node.tdo.sql.db
      .prepare(`SELECT leaf_index, lower(hex(cm)) AS cm_hex FROM nct_leaves ORDER BY leaf_index ASC`)
      .all() as Array<{ leaf_index: number; cm_hex: string }>;
    expect(leavesAfter.slice(0, 3).map((l) => l.cm_hex)).toEqual(cmLeHex);
    expect(leavesAfter.slice(3).map((l) => l.cm_hex)).toEqual(v2UnshieldParsed.actions.map((a) => toHex(a.cmOut)));
    // pool 30 LEC − 7 LEC = 23 LEC; transparent +7 LEC; issuance unchanged; turnstile ok
    expect(metaAfter.shielded_pool_supply_lem).toBe((30n * ONE_LEC - 700_000_000n).toString());
    expect(metaAfter.public_utxo_supply_lem).toBe('700000000');
    expect(metaAfter.note_root).toBe(nctRootHex(nctAfter));
    // the pre-v2 anchor (root over the 3 live leaves) stays in canonical anchor history
    const anchorBefore = nctRootHex(nctBefore);
    const stillValid = node.tdo.sql.db
      .prepare(`SELECT anchor FROM valid_anchors WHERE anchor = ?`)
      .get(anchorBefore) as { anchor: string } | undefined;
    expect(stillValid?.anchor).toBe(anchorBefore);
    const ts = node.doObj.turnstileView();
    expect(ts.turnstile_ok).toBe(true);
    expect(ts.tracked_issuance_lem).toBe(3n * BigInt(FAUCET_DRIP_LEM)); // 3 × 10 LEC faucet mints
    expect(ts.public_utxo_supply_lem + ts.shielded_pool_balance_lem + ts.total_burned_lem).toBe(ts.tracked_issuance_lem);
  });

  it('z→z LECS2 via application/lecs2 → mined: leaves appended, zero exit accounting, turnstile ok', async () => {
    const node = await makeNode();
    seedFixtureAnchors(node);
    seedMintedPool(node, [30n * ONE_LEC]);
    const res = await submitV2(node, lecs2Zz, LECS2_MEDIA_TYPE);
    expect(res.status, JSON.stringify(res.body)).toBe(202);
    const mined = await mineNext(node, { shielded: [lecs2Zz] });
    expect(mined.status, JSON.stringify(mined.body)).toBe(202);
    expect(mined.body?.shieldedLeafCount).toBe(2);
    expect(count(node.tdo.sql, 'unshield_txs')).toBe(0);
    expect(count(node.tdo.sql, 'public_utxos')).toBe(0);
    expect(count(node.tdo.sql, 'shielded_txs', 'bundle_version = 2')).toBe(1);
    expect(loadNctState(node.tdo.sql).treeSize).toBe(2);
    const ts = node.doObj.turnstileView();
    expect(ts.total_unshielded_out_lem).toBe(0n);
    expect(ts.shielded_pool_balance_lem).toBe(30n * ONE_LEC);
    expect(ts.turnstile_ok).toBe(true);
    expect(ts.public_utxo_supply_lem).toBe(0n);
  });

  it('V2-57 migration: a pre-v2 DO database gains bundle_version (DEFAULT 1) in place with every row preserved', async () => {
    const node = await makeNode();
    seedFixtureAnchors(node);
    // Simulate the live pre-v2 shape: LEGACY shielded_txs / shielded_pending without bundle_version,
    // holding a v1 bundle row + a v1 pending row + a 30 LEC pool deposit (3 shield txs).
    seedMintedPool(node, [30n * ONE_LEC]);
    node.tdo.sql.exec(`DROP TABLE shielded_txs`);
    node.tdo.sql.exec(`DROP TABLE shielded_pending`);
    node.tdo.sql.exec(
      `CREATE TABLE shielded_txs (txid BLOB PRIMARY KEY, kind INTEGER NOT NULL, height INTEGER NOT NULL, raw BLOB NOT NULL CHECK(length(raw) <= 32768), received_at INTEGER NOT NULL)`,
    );
    node.tdo.sql.exec(
      `CREATE TABLE shielded_pending (txid BLOB PRIMARY KEY, kind INTEGER NOT NULL, fee_lem TEXT NOT NULL, raw BLOB NOT NULL CHECK(length(raw) <= 32768), received_at INTEGER NOT NULL, verified INTEGER NOT NULL DEFAULT 0 CHECK (verified IN (0,1))) WITHOUT ROWID`,
    );
    const txid1 = new Uint8Array(32).fill(7);
    node.tdo.sql.exec(
      `INSERT INTO shielded_txs (txid, kind, height, raw, received_at) VALUES (?1, 2, 3, ?2, 0)`,
      toBlob(txid1),
      toBlob(v1Bundle2),
    );
    const txid2 = new Uint8Array(32).fill(9);
    node.tdo.sql.exec(
      `INSERT INTO shielded_pending (txid, kind, fee_lem, raw, received_at, verified) VALUES (?1, 2, '0', ?2, 0, 1)`,
      toBlob(txid2),
      toBlob(v1Bundle2),
    );
    // Re-open the DO on the same SQLite storage → `init()` runs the guarded ALTER TABLE.
    const { ChainDO } = await import('../src/chain-do');
    const reopened = new ChainDO(
      { storage: node.tdo.storage, blockConcurrencyWhile: async (fn: () => Promise<void>) => fn() } as never,
      { NOW: () => node.now.value, CHAIN_ID: 'lec-cloud-1', NETWORK_ID: '1' },
    );
    const colsTx = node.tdo.sql.db.prepare(`PRAGMA table_info(shielded_txs)`).all() as Array<{ name: string }>;
    const colsPend = node.tdo.sql.db.prepare(`PRAGMA table_info(shielded_pending)`).all() as Array<{ name: string }>;
    expect(colsTx.map((c) => c.name)).toContain('bundle_version');
    expect(colsPend.map((c) => c.name)).toContain('bundle_version');
    const row = node.tdo.sql.db.prepare(`SELECT bundle_version, raw FROM shielded_txs WHERE txid = ?`).get(txid1) as
      | { bundle_version: number; raw: Uint8Array }
      | undefined;
    expect(row?.bundle_version).toBe(1);
    expect(toHex(new Uint8Array(row!.raw))).toBe(toHex(v1Bundle2));
    const pendRow = node.tdo.sql.db.prepare(`SELECT bundle_version FROM shielded_pending WHERE txid = ?`).get(txid2) as
      | { bundle_version: number }
      | undefined;
    expect(pendRow?.bundle_version).toBe(1);
    // live-shape preservation: pool 30 LEC, zero unshielded out, turnstile ok, nullifier free
    expect(reopened.shieldedPoolSupplyLem()).toBe(30n * ONE_LEC);
    expect(reopened.unshieldedOutLem()).toBe(0n);
    expect(reopened.turnstileView().turnstile_ok).toBe(true);
    expect(reopened.unshieldTxCount()).toBe(0);
  });
});
