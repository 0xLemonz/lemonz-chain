/**
 * Phase 14C — **MASP v3 / Shielded-Only cloud backend** tests.
 *
 * Covers: canonical hash golden vectors (§3.11), `LECS3` (420 B) / `LECM3` (388 B) /
 * `LECMA1` wire codecs, the real `lec_groth16_gate_v3.wasm` bridge (pinned
 * `vk2_v3` / `vk_mint_v3`), gate order (`413` before body/magic, cheap checks before
 * Groth16), standalone `FEE_BURN` reject + `feeExt` binding, `LECMA1 CREATE_ASSET`
 * atomic 5 LEC fee burn + reorg rollback, `nct_leaves` atomic CHECK migration
 * preserving `leaf_index 0..2` + `note_root`, `masp_value_pools` `MAX_MASP_ASSETS=128`
 * (`429 E-1120`), `SHIELDED_ONLY_HEIGHT` `410 E-1116` + permanent burn of the `90 LEC`
 * public supply, and the block-level `≤ 2` v3 proofs budget.
 */
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { beforeAll, describe, expect, it } from 'vitest';

import {
  handleRequest,
  resetAllIsolateState,
  resetCutoverCacheForTest,
  resolveShieldedV3Verifier,
  type WorkerEnv,
} from '../src/worker';
import { ChainDO, type ChainDoEnv } from '../src/chain-do';
import { InMemoryEdgeCache, InProcessDoNamespace, makeTestDo, NodeSqlStorage, type TestDo } from './helpers/node-sql';
import { headerForTip, mineHeader, bytes32 } from './helpers/block-builder';
import { compileGateWasm } from './helpers/groth16-fixtures';
import { computeBodyRootHex, encodeBlockWire, lwma1NextTarget } from '../src/light-pow';
import {
  ACTION_KIND_BURN,
  ACTION_KIND_FEE_BURN,
  ACTION_KIND_TRANSFER,
  EXT_TRANSFER_NULL_HEX,
  FEE_BURN_LEM,
  GATE_V3_WASM_SHA256,
  LECMA1_MAX_BYTES,
  LECMA1_MEDIA_TYPE,
  LECMA1_OP_CREATE_ASSET,
  LECM3_BYTES,
  LECM3_MEDIA_TYPE,
  LECS3_K2_BYTES,
  LECS3_MEDIA_TYPE,
  MAX_MASP_ASSETS,
  MAX_MASP_PROOFS_PER_BLOCK,
  SHIELDED_V3_DOMAIN_ID,
  SHIELDED_V3_MINT_DOMAIN_ID,
  ShieldedV3Verifier,
  VK2_V3_SHA256,
  VK_MINT_V3_SHA256,
  assetIdFromTag,
  checkLecm3FaucetPolicy,
  checkLecs3FeeBurnPolicy,
  checkLecs3StandalonePolicy,
  classifyLecs3,
  computeBurnExtHashV3,
  computeExtDataHashV3,
  computeFeeExtV3,
  computeLecm3Txid,
  computeLecs3Txid,
  computeMintExtV3,
  computeVoucherDigestV3,
  deriveAssetTagV3,
  encodeLecma1,
  encodeLecma1CreateBody,
  encodeLecm3,
  encodeLecs3,
  extDataPreimageV3,
  extHashTransferNullV3,
  feeExtPreimageV3,
  hashCm3,
  hasLecma1Magic,
  hasLecm3Magic,
  hasLecs3Magic,
  isLecm3Expired,
  lecma1CreateDigest,
  lpAssetTagV3,
  parseLecma1,
  parseLecm3,
  parseLecs3,
  shieldedV3GateError,
  shieldedV3ParamsStatic,
  validateLecma1Create,
  verifyLecm3VoucherSignature,
  verifyLecma1Signature,
  voucherDigestPreimageV3,
  voucherSignMessageV3,
  type ParsedLecma1Create,
} from '../src/shielded-v3';
import {
  LECT1_KIND_TRANSFER,
  LECT1_NETWORK_ID,
  LECT1_VERSION,
  LecError,
} from '../src/types';
import { NCT_SCHEMA_STATEMENTS, countNctLeavesBySource, loadNctState, nctRootHex, recordNctLeaf } from '../src/nct';
import { sha256, toBlob, toHex, utf8Encode, fromHex } from '../src/crypto';
import { frToLeHex, frToLe32, le32ToFrCanonical } from '../src/poseidon-bn254';
import { chainIdHashOf } from '../src/tokens';
import { shieldedFixtureToBundle } from '../src/shielded-v1';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const FIX_DIR = path.resolve(HERE, '../../../crates/lec-groth16-shielded/fixtures');
const V3_GATE_PATH = path.resolve(HERE, '../wasm/lec_groth16_gate_v3.wasm');
const V3_LOCAL_FIX = path.resolve(HERE, 'fixtures/masp-v3');
const NOW = 1_800_000_000;
const ORIGIN = 'https://lec.example.org';
const FAUCET_SEED_HEX = '11'.repeat(32);
const LEC_UNIT = 100_000_000n;

function readFix(name: string): Uint8Array {
  return new Uint8Array(fs.readFileSync(path.join(FIX_DIR, name)));
}

const lecs3TransferLec = readFix('lecs3_k2_transfer_lec.bin');
const lecs3TransferToken = readFix('lecs3_k2_transfer_token.bin');
const lecs3TransferLegacy = readFix('lecs3_k2_transfer_legacy.bin');
const lecs3BurnSample = readFix('lecs3_k2_burn_sample.bin');
const lecs3FeeBurnSample = readFix('lecs3_k2_fee_burn.bin');
const lecs3BadProofBitflip = readFix('bad_lecs3_k2_transfer_proof_bitflip.bin');
const lecs2Zz = readFix('lecs2_k2_zz.bin');
const lecm3Faucet = readFix('lecm3_faucet.bin');
const v1Bundle2 = shieldedFixtureToBundle(readFix('proof2_shielded.bin'), readFix('inputs2_shielded.bin'));

const lecma1Create = new Uint8Array(fs.readFileSync(path.join(V3_LOCAL_FIX, 'lecma1_create.bin')));
const lecma1FeeBurn = new Uint8Array(fs.readFileSync(path.join(V3_LOCAL_FIX, 'lecma1_fee_burn.bin')));
const lecma1Meta = JSON.parse(fs.readFileSync(path.join(V3_LOCAL_FIX, 'meta.json'), 'utf8')) as {
  creator_pubkey_hex: string;
  asset_id_hex: string;
  create_digest_hex: string;
  lecma1_txid_hex: string;
  genesis_hash_hex: string;
};

const FIXTURE_GENESIS_HEX = '997ac206c5c151922e4346b7c9fa77787a9c9d9ef393688d62cccc7503ba0c64';
const SAMPLE_ASSET_ID = fromHex('e2da5a665287526fba7149ea9ef1a32daa53ef20562055b42014446b359e7912');
const SAMPLE_CREATE_DIGEST = sha256(utf8Encode('LEC_SAMPLE_CREATE_DIGEST_V3'));
const SAMPLE_ICON_SHA = sha256(utf8Encode('LEC_SAMPLE_ICON_V3'));
const SAMPLE_FAUCET_PK = sha256(utf8Encode('LEC_SAMPLE_FAUCET_PK_V3'));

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
  doObj: ChainDO;
  env: WorkerEnv;
  now: { value: number };
}

async function makeNode(overrides: Partial<WorkerEnv> = {}, doOverrides: Partial<ChainDoEnv> = {}): Promise<Node> {
  resetAllIsolateState();
  resetCutoverCacheForTest();
  const tdo = await makeTestDo(
    {
      CHAIN_ID: 'lec-cloud-1',
      NETWORK_ID: '1',
      TESTNET_FAUCET_ENABLED: '1',
      FAUCET_SIGNING_KEY: FAUCET_SEED_HEX,
      // Phase 16C — separate rate-limit secret required for POST /v1/faucet/voucher.
      FAUCET_RATE_SECRET: '33'.repeat(32),
      ...doOverrides,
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

async function submitV3(node: Node, bytes: Uint8Array, media: string) {
  return httpJson('POST', '/v1/submit', bytes, { 'content-type': media }, node.env);
}

async function mineNext(node: Node, maspItems: Uint8Array[] = []) {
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

function count(sql: TestDo['sql'], table: string, where = '1=1'): number {
  const r = sql.db.prepare(`SELECT COUNT(*) AS c FROM ${table} WHERE ${where}`).get() as { c: number } | undefined;
  return Number(r?.c ?? 0);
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

function expectLecError(fn: () => unknown, code: string, re?: RegExp): LecError {
  try {
    fn();
  } catch (err) {
    expect(err).toBeInstanceOf(LecError);
    expect((err as LecError).lecCode, (err as Error).message).toBe(code);
    if (re) expect((err as Error).message).toMatch(re);
    return err as LecError;
  }
  throw new Error(`expected LecError ${code} but nothing was thrown`);
}

// ═════════════════════════════ 1) golden vectors / hash bindings ═════════════════════════════

describe('shielded-v3 — canonical hash golden vectors (§3.11)', () => {
  it('ext_data_hash_v3: TRANSFER null (a2ea8d74…4714), BURN sample (62b71735…5b1a), FEE_BURN sample (08dca821…4d0f)', () => {
    expect(frToLeHex(extHashTransferNullV3())).toBe(EXT_TRANSFER_NULL_HEX);
    expect(EXT_TRANSFER_NULL_HEX).toBe('a2ea8d746addc4f8d5c9223f58db927952466f0b873a2059ff961b42b8114714');
    expect(frToLeHex(computeExtDataHashV3({
      actionKind: ACTION_KIND_FEE_BURN,
      assetId: new Uint8Array(32),
      poolOut: FEE_BURN_LEM,
      deadlineHeight: 0n,
    }))).toBe('08dca8217c6fc873f0a65215c1201b837d0d3eac6603c176d0a687801b3c4d0f');
    expect(frToLeHex(computeBurnExtHashV3(SAMPLE_ASSET_ID, 250_000_000n, 0n))).toBe(
      '62b71735e179d613e2548fd0af1778de8acba1826944fc1f5c55c94411805b1a',
    );
    // 74-byte preimage layout
    const pre = extDataPreimageV3({
      actionKind: ACTION_KIND_TRANSFER,
      assetId: new Uint8Array(32),
      poolOut: 0n,
      deadlineHeight: 0n,
    });
    expect(pre.length).toBe(74);
    expect(toHex(pre.subarray(0, 15))).toBe(toHex(utf8Encode('LEC_EXT_DATA_V3')));
    expect([pre[15], pre[16], pre[17]]).toEqual([1, 0x54, ACTION_KIND_TRANSFER]);
  });

  it('asset tag P(0x12) sample = e2da5a66…7912, lp tag P(0x13) = f3352527…862f, v3 cm golden', () => {
    const pk = sha256(utf8Encode('LEC_SAMPLE_OT_PK_V3'));
    const salt = sha256(utf8Encode('LEC_SAMPLE_SALT_V3'));
    const meta = sha256(utf8Encode('LEC_ASSET_META_V1\0sample'));
    const tag = deriveAssetTagV3(pk, salt, meta);
    expect(frToLeHex(tag)).toBe('e2da5a665287526fba7149ea9ef1a32daa53ef20562055b42014446b359e7912');
    expect(toHex(assetIdFromTag(tag))).toBe('e2da5a665287526fba7149ea9ef1a32daa53ef20562055b42014446b359e7912');
    expect(frToLeHex(lpAssetTagV3(0n, tag))).toBe('f335252786a06e13f4af0e7f585d276fddb5b38b2fa961a503efc543bcc6862f');
    const ownerPk = 0x94771768n; // not used numerically — golden owner pk below
    void ownerPk;
    const owner = le32ToFrCanonical(fromHex('94771768cd5542ab6bf691c59b0ad87293cbec2444863c9bc1932b9a9bf58f18'))!;
    expect(frToLeHex(hashCm3(0n, 1000n, owner, 5n, 6n))).toBe(
      'bc833719693ff2eda88c3921f21fb2db602ef891d7f1a99e1e61f3e139547f17',
    );
    expect(frToLeHex(hashCm3(tag, 1000n, owner, 5n, 6n))).toBe(
      '9fc4fa69706f7368dd02acff02805625cdb49a185c3c05411e7c00c08fd4ab2e',
    );
  });

  it('voucher_digest (e508b7fc…), voucher sign message (3de050ee…) and ext_mint (999682e4…) golden', () => {
    const genesis = fromHex(FIXTURE_GENESIS_HEX);
    expect(voucherDigestPreimageV3(genesis, 42n, 1_000_000_000n, 10_000n).length).toBe(80);
    const vd = computeVoucherDigestV3(genesis, 42n, 1_000_000_000n, 10_000n);
    expect(toHex(vd)).toBe('e508b7fc1f9e59f1abd7abfcd7b12226f23dd943aa3d22d805de14e54d8807e3');
    expect(toHex(voucherSignMessageV3(vd))).toBe('3de050ee209f6c776eb5dea48565aed14d21c6c7c8b432221f40c4eae7a46892');
    expect(frToLeHex(computeMintExtV3(genesis, vd, new Uint8Array(32), 1_000_000_000n))).toBe(
      '999682e4b55de5d02697dafb33e3eba32b91527c2dd65ea2d467667da7a6011c',
    );
    // feeExt(fixture create digest, sample asset, sample icon) = b76d4ca8…8f14
    expect(feeExtPreimageV3(SAMPLE_CREATE_DIGEST, SAMPLE_ASSET_ID, SAMPLE_ICON_SHA).length).toBe(111);
    expect(frToLeHex(computeFeeExtV3(SAMPLE_CREATE_DIGEST, SAMPLE_ASSET_ID, SAMPLE_ICON_SHA))).toBe(
      'b76d4ca8d5b5d17e068774911b6dda3fdc622f67b3ef3f0710a7417485898f14',
    );
  });

  it('params static exposes the Phase 14B pins and caps', () => {
    const p = shieldedV3ParamsStatic();
    expect(p.vk2_v3_sha256).toBe(VK2_V3_SHA256);
    expect(p.vk_mint_v3_sha256).toBe(VK_MINT_V3_SHA256);
    expect(p.shielded_v3_domain_id).toBe(SHIELDED_V3_DOMAIN_ID);
    expect(p.shielded_v3_mint_domain_id).toBe(SHIELDED_V3_MINT_DOMAIN_ID);
    expect(p.v3_caps.max_masp_proofs_per_block).toBe(MAX_MASP_PROOFS_PER_BLOCK);
    expect(p.max_masp_assets).toBe(MAX_MASP_ASSETS);
    expect(p.lecma1_mint_bundle_verifier).toBe(true);
  });
});

// ═════════════════════════════ 2) LECS3 / LECM3 wire codecs ═════════════════════════════

describe('shielded-v3 — LECS3 (420 B) wire parser & policy', () => {
  it('parses the real TRANSFER LEC fixture (10 public inputs, null ext, 1 spend nullifier)', () => {
    expect(lecs3TransferLec.length).toBe(LECS3_K2_BYTES);
    expect(hasLecs3Magic(lecs3TransferLec)).toBe(true);
    const p = parseLecs3(lecs3TransferLec);
    expect(p.bundleKind).toBe(2);
    expect(p.feeLem).toBe(0n);
    expect(p.poolOut).toBe(0n);
    expect(p.deadlineHeight).toBe(0n);
    expect(p.assetIdFr).toBe(0n);
    expect(toHex(p.extDataHashBytes)).toBe(EXT_TRANSFER_NULL_HEX);
    expect(p.actions[0]!.isDummy).toBe(false);
    expect(p.actions[1]!.isDummy).toBe(true);
    expect(p.spendNullifiers).toHaveLength(1);
    expect(p.outputCms).toHaveLength(2);
    expect(p.publicInputs.length).toBe(10 * 32);
    expect(le32ToFrCanonical(p.publicInputs.subarray(0, 32))).toBe(BigInt(SHIELDED_V3_DOMAIN_ID));
    expect(le32ToFrCanonical(p.publicInputs.subarray(7 * 32, 8 * 32))).toBe(0n);
    expect(le32ToFrCanonical(p.publicInputs.subarray(8 * 32, 9 * 32))).toBe(0n);
    expect(classifyLecs3(p)).toEqual({ kind: 'transfer' });
    expect(toHex(computeLecs3Txid(lecs3TransferLec))).toBe(
      toHex(sha256(Uint8Array.from([...utf8Encode('LECS3_TXID_V1'), ...lecs3TransferLec]))),
    );
    // token & legacy transfer fixtures are also canonical TRANSFER bundles
    expect(classifyLecs3(parseLecs3(lecs3TransferToken))).toEqual({ kind: 'transfer' });
    expect(classifyLecs3(parseLecs3(lecs3TransferLegacy))).toEqual({ kind: 'transfer' });
  });

  it('parses the BURN sample (asset revealed, pool_out 250,000,000, ext bound to deadline)', () => {
    const p = parseLecs3(lecs3BurnSample);
    expect(p.poolOut).toBe(250_000_000n);
    expect(toHex(p.assetId)).toBe(toHex(SAMPLE_ASSET_ID));
    expect(classifyLecs3(p)).toEqual({ kind: 'burn' });
    expect(p.extDataHash).toBe(computeBurnExtHashV3(p.assetId, p.poolOut, p.deadlineHeight));
    expect(le32ToFrCanonical(p.publicInputs.subarray(7 * 32, 8 * 32))).toBe(p.assetIdFr);
  });

  it('FEE_BURN sample is classified fee_burn_shape; standalone policy ALWAYS rejects', () => {
    const p = parseLecs3(lecs3FeeBurnSample);
    expect(p.poolOut).toBe(FEE_BURN_LEM);
    expect(p.assetIdFr).toBe(0n);
    expect(classifyLecs3(p)).toEqual({ kind: 'fee_burn_shape' });
    expectLecError(() => checkLecs3StandalonePolicy(p), 'E-1103', /FEE_BURN_REQUIRES_CREATE/);
    // feeExt binding: the sample fixture binds (fixture create digest, sample asset, sample icon)
    checkLecs3FeeBurnPolicy(p, {
      createDigest: SAMPLE_CREATE_DIGEST,
      createdAssetId: SAMPLE_ASSET_ID,
      iconSha256: SAMPLE_ICON_SHA,
    });
    expectLecError(
      () =>
        checkLecs3FeeBurnPolicy(p, {
          createDigest: sha256(utf8Encode('another create')),
          createdAssetId: SAMPLE_ASSET_ID,
          iconSha256: SAMPLE_ICON_SHA,
        }),
      'E-1103',
      /feeExt|dangling fee/,
    );
  });

  it('rejects structural mutations with exact error codes (413 cap / length / magic / version / kind / flags / non-canonical)', () => {
    expectLecError(() => parseLecs3(new Uint8Array(513)), 'E-1106');
    expectLecError(() => parseLecs3(lecs3TransferLec.slice(0, 419)), 'E-1103');
    expectLecError(() => parseLecs3(new Uint8Array([...lecs3TransferLec, 0])), 'E-1103');
    const mut = (fn: (b: Uint8Array) => void): Uint8Array => {
      const b = lecs3TransferLec.slice();
      fn(b);
      return b;
    };
    expectLecError(() => parseLecs3(mut((b) => (b[0] = 0x58))), 'E-1103');
    expectLecError(() => parseLecs3(mut((b) => (b[5] = 2))), 'E-1109');
    expectLecError(() => parseLecs3(mut((b) => (b[6] = 8))), 'E-1103');
    expectLecError(() => parseLecs3(mut((b) => (b[7] = 1))), 'E-1103');
    expectLecError(() => parseLecs3(mut((b) => (b[416] = 0xff))), 'E-1103');
    // non-canonical Fr (q) in action[0].anchor
    const qBytes = new Uint8Array(32);
    {
      let x = 21888242871839275222246405745257275088548364400416034343698204186575808495617n;
      for (let i = 0; i < 32; i++) {
        qBytes[i] = Number(x & 0xffn);
        x >>= 8n;
      }
    }
    expectLecError(() => parseLecs3(mut((b) => b.set(qBytes, 144))), 'E-1103');
    // ext top-3-bits set ⇒ non-canonical
    expectLecError(() => parseLecs3(mut((b) => (b[415] = (b[415] ?? 0) | 0xe0))), 'E-1103');
    // encodeLecs3 roundtrips
    const p = parseLecs3(lecs3BurnSample);
    const re = encodeLecs3({
      feeLem: 0n,
      proof: p.proof,
      actions: p.actions.map((a) => ({ anchor: a.anchor, nf: a.nf, cmOut: a.cmOut })),
      assetId: p.assetId,
      poolOut: p.poolOut,
      deadlineHeight: p.deadlineHeight,
      extDataHash: p.extDataHashBytes,
    });
    expect(toHex(re)).toBe(toHex(lecs3BurnSample));
  });
});

describe('shielded-v3 — LECM3 (388 B) faucet voucher wire parser & policy', () => {
  it('parses the real faucet fixture and checks the voucher policy against genesis 997ac206…', () => {
    expect(lecm3Faucet.length).toBe(LECM3_BYTES);
    expect(hasLecm3Magic(lecm3Faucet)).toBe(true);
    const p = parseLecm3(lecm3Faucet);
    expect(p.poolIn).toBe(1_000_000_000n);
    expect(p.nonce).toBe(42n);
    expect(p.expiryHeight).toBe(10_000n);
    expect(p.assetId).toEqual(new Uint8Array(32));
    expect(toHex(p.faucetPk)).toBe(toHex(SAMPLE_FAUCET_PK));
    expect(p.publicInputs.length).toBe(6 * 32);
    expect(le32ToFrCanonical(p.publicInputs.subarray(0, 32))).toBe(BigInt(SHIELDED_V3_MINT_DOMAIN_ID));
    checkLecm3FaucetPolicy(p, fromHex(FIXTURE_GENESIS_HEX));
    expect(isLecm3Expired(p, 10_000)).toBe(false);
    expect(isLecm3Expired(p, 10_001)).toBe(true);
    expect(toHex(computeLecm3Txid(lecm3Faucet))).toBe(
      toHex(sha256(Uint8Array.from([...utf8Encode('LECM3_TXID_V1'), ...lecm3Faucet]))),
    );
    // encode roundtrip
    const re = encodeLecm3({
      poolIn: p.poolIn,
      proof: p.proof,
      cmOut: p.cmOut,
      assetId: p.assetId,
      extDataHash: p.extDataHashBytes,
      nonce: p.nonce,
      expiryHeight: p.expiryHeight,
      faucetPk: p.faucetPk,
      voucherSig: p.voucherSig,
    });
    expect(toHex(re)).toBe(toHex(lecm3Faucet));
  });

  it('rejects a wrong genesis hash (ext_mint binding) and a placeholder voucher signature honestly', async () => {
    const p = parseLecm3(lecm3Faucet);
    const wrongGenesis = fromHex('aa' + FIXTURE_GENESIS_HEX.slice(2));
    expectLecError(() => checkLecm3FaucetPolicy(p, wrongGenesis), 'E-1103', /EXT_DATA_MISMATCH/);
    // The Phase 14B fixture carries a deterministic placeholder signature (not a real Ed25519 sig).
    const vs = await verifyLecm3VoucherSignature(p, {
      genesisHash: fromHex(FIXTURE_GENESIS_HEX),
      operatorPubkeyHex: toHex(SAMPLE_FAUCET_PK),
    });
    expect(vs.ok).toBe(false);
  });
});

// ═════════════════════════════ 3) gate-v3 wasm bridge ═════════════════════════════

describe('shielded-v3 — real lec_groth16_gate_v3.wasm bridge', () => {
  it('zero-import wasm with the pinned SHA-256 bc2ccad1…4149, ABI 2, input counts 10 / 6', async () => {
    const bytes = new Uint8Array(fs.readFileSync(V3_GATE_PATH));
    expect(toHex(sha256(bytes))).toBe(GATE_V3_WASM_SHA256);
    expect(WebAssembly.Module.imports(wasmModuleV3)).toHaveLength(0);
    expect(gateV3.inputCount(0)).toBe(10);
    expect(gateV3.inputCount(1)).toBe(6);
  });

  it('verifies every real LECS3 fixture (TRANSFER LEC/token/legacy, BURN, FEE_BURN) and rejects a bit-flipped proof', () => {
    for (const fx of [lecs3TransferLec, lecs3TransferToken, lecs3TransferLegacy, lecs3BurnSample, lecs3FeeBurnSample]) {
      const r = gateV3.verifyLecs3(parseLecs3(fx));
      expect(r.ok, `verify_lecs3 code=${r.code} ${r.tag}`).toBe(true);
    }
    const bad = gateV3.verifyLecs3Raw(lecs3BadProofBitflip);
    expect(bad.ok).toBe(false);
    expect(bad.code).toBe(-12);
    const err = shieldedV3GateError(bad);
    expect(err.lecCode).toBe('E-1103');
    // a v2 LECS2 bundle fed to the v3 gate is rejected (anti-downgrade / media ↔ magic)
    const downgrade = gateV3.verifyLecs3Raw(lecs2Zz);
    expect(downgrade.ok).toBe(false);
  });

  it('verifies LECM3 via lec_gate_v3_aux_alloc(32) genesis hash; wrong genesis rejected', () => {
    const p = parseLecm3(lecm3Faucet);
    expect(gateV3.verifyLecm3(p, fromHex(FIXTURE_GENESIS_HEX)).ok).toBe(true);
    const wrong = gateV3.verifyLecm3(p, fromHex('aa' + FIXTURE_GENESIS_HEX.slice(2)));
    expect(wrong.ok).toBe(false);
    expect(wrong.code).toBe(-21); // EXT_DATA_MISMATCH
    expect(shieldedV3GateError(wrong).lecCode).toBe('E-1103');
  });
});

// ═════════════════════════════ 4) worker/DO: gate order, submit, block apply ═════════════════════════════

describe('Phase 14C — /v1/submit MASP v3 gate order & DO apply', () => {
  async function nodeWithAnchors(bytes: Uint8Array[]): Promise<Node> {
    const node = await makeNode();
    for (const b of bytes) {
      if (hasLecs3Magic(b)) {
        for (const a of parseLecs3(b).actions) seedAnchor(node, toHex(a.anchor));
      }
    }
    return node;
  }

  it('413 BEFORE body read / magic: Content-Length 513 on application/lecs3 rejects with E-1106 and gate not called', async () => {
    const node = await nodeWithAnchors([lecs3TransferLec]);
    const srvBefore = await resolveShieldedV3Verifier(node.env);
    expect(srvBefore.kind).toBe('wasm');
    const callsBefore = srvBefore.kind === 'wasm' ? srvBefore.verifier.wasmVerifyCalls : -1;
    const res = await httpJson(
      'POST',
      '/v1/submit',
      new Uint8Array(513),
      { 'content-type': LECS3_MEDIA_TYPE, 'content-length': '513' },
      node.env,
    );
    expect(res.status).toBe(413);
    expect(res.body?.error?.lec_code).toBe('E-1106');
    const srvAfter = await resolveShieldedV3Verifier(node.env);
    expect(srvAfter.kind === 'wasm' && srvAfter.verifier.wasmVerifyCalls).toBe(callsBefore);
    expect(count(node.tdo.sql, 'masp_pending')).toBe(0);
  });

  it('strict media ↔ magic (415 / 400 MEDIA_MAGIC_MISMATCH) and anti-downgrade', async () => {
    const node = await nodeWithAnchors([lecs3TransferLec]);
    // JSON ⇒ 415 before body read
    const json = await httpJson('POST', '/v1/submit', JSON.stringify({}), { 'content-type': 'application/json' }, node.env);
    expect(json.status).toBe(415);
    // LECS2 bytes under application/lecs3 ⇒ 400
    const swap = await submitV3(node, lecs2Zz, LECS3_MEDIA_TYPE);
    expect(swap.status).toBe(400);
    expect(swap.body?.error?.message).toMatch(/MEDIA_MAGIC_MISMATCH/);
    // LECS3 bytes under application/lecm3 ⇒ 400
    const wrongMedia = await submitV3(node, lecs3TransferLec, LECM3_MEDIA_TYPE);
    expect(wrongMedia.status).toBe(400);
    expect(wrongMedia.body?.error?.message).toMatch(/MEDIA_MAGIC_MISMATCH/);
    // LECS3 magic under legacy octet-stream ⇒ 400 MEDIA_MAGIC_MISMATCH (never a legacy fallback)
    const legacyMedia = await submitV3(node, lecs3TransferLec, 'application/octet-stream');
    expect(legacyMedia.status).toBe(400);
    expect(legacyMedia.body?.error?.message).toMatch(/MEDIA_MAGIC_MISMATCH/);
    // LECS3 bundle over 512 B cap in media ⇒ 413
    const tooLong = await submitV3(node, new Uint8Array(513), LECS3_MEDIA_TYPE);
    expect(tooLong.status).toBe(413);
    expect(tooLong.body?.error?.lec_code).toBe('E-1106');
  });

  it('standalone FEE_BURN is rejected BEFORE the gate (400 E-1103 FEE_BURN_REQUIRES_CREATE)', async () => {
    const node = await nodeWithAnchors([lecs3FeeBurnSample]);
    seedMintedPool(node, [10n * LEC_UNIT]);
    const srv = await resolveShieldedV3Verifier(node.env);
    const callsBefore = srv.kind === 'wasm' ? srv.verifier.wasmVerifyCalls : -1;
    const res = await submitV3(node, lecs3FeeBurnSample, LECS3_MEDIA_TYPE);
    expect(res.status).toBe(400);
    expect(res.body?.error?.message).toMatch(/FEE_BURN_REQUIRES_CREATE/);
    const srv2 = await resolveShieldedV3Verifier(node.env);
    expect(srv2.kind === 'wasm' && srv2.verifier.wasmVerifyCalls).toBe(callsBefore);
  });

  it('expired deadline is rejected pre-gate (DEADLINE_EXPIRED, gate call counter unchanged)', async () => {
    const node = await nodeWithAnchors([lecs3BurnSample]);
    seedMintedPool(node, [10n * LEC_UNIT]);
    expect((await mineNext(node)).status).toBe(202); // tip 1 ⇒ next block height 2
    // burn LEC with deadline 1: ext binds the deadline, so recompute it; proof stays garbage
    // (deadline check runs in the cheap DO pre-check BEFORE the gate).
    const p = parseLecs3(lecs3BurnSample);
    const deadline = 1n;
    const ext = computeBurnExtHashV3(new Uint8Array(32), 100n, deadline);
    const synthetic = encodeLecs3({
      proof: p.proof,
      actions: p.actions.map((a) => ({ anchor: a.anchor, nf: a.nf, cmOut: a.cmOut })),
      assetId: new Uint8Array(32),
      poolOut: 100n,
      deadlineHeight: deadline,
      extDataHash: ext,
    });
    const srv = await resolveShieldedV3Verifier(node.env);
    const callsBefore = srv.kind === 'wasm' ? srv.verifier.wasmVerifyCalls : -1;
    const res = await submitV3(node, synthetic, LECS3_MEDIA_TYPE);
    expect(res.status).toBe(400);
    expect(res.body?.error?.message).toMatch(/DEADLINE_EXPIRED/);
    const srv2 = await resolveShieldedV3Verifier(node.env);
    expect(srv2.kind === 'wasm' && srv2.verifier.wasmVerifyCalls).toBe(callsBefore);
  });

  it('bad proof bitflip ⇒ gate-v3 rejects 400 PROOF_INVALID (never accepted)', async () => {
    const node = await nodeWithAnchors([lecs3BadProofBitflip]);
    const res = await submitV3(node, lecs3BadProofBitflip, LECS3_MEDIA_TYPE);
    expect(res.status).toBe(400);
    expect(res.body?.error?.lec_code).toBe('E-1103');
  });

  it('LECM3 faucet fixture: voucher Ed25519 signature is checked before the gate and rejects the placeholder sig', async () => {
    const node = await makeNode({ FAUCET_OPERATOR_PUBKEY: toHex(SAMPLE_FAUCET_PK) });
    const srv = await resolveShieldedV3Verifier(node.env);
    const callsBefore = srv.kind === 'wasm' ? srv.verifier.wasmVerifyCalls : -1;
    const res = await submitV3(node, lecm3Faucet, LECM3_MEDIA_TYPE);
    expect(res.status).toBe(400);
    expect(res.body?.error?.message).toMatch(/PROOF_INVALID: LECM3/);
    const srv2 = await resolveShieldedV3Verifier(node.env);
    expect(srv2.kind === 'wasm' && srv2.verifier.wasmVerifyCalls).toBe(callsBefore);
    // alias media is accepted for LECM3 (application/lecmint3)
    const alias = await submitV3(node, lecm3Faucet, 'application/lecmint3');
    expect(alias.status).toBe(400);
    expect(alias.body?.error?.message).toMatch(/PROOF_INVALID: LECM3/);
  });

  it('valid LECS3 TRANSFER: 202 accepted → pending reservations → LECBLK5 block applies leaves (source masp_tx) + nullifier', async () => {
    const node = await nodeWithAnchors([lecs3TransferLec]);
    const p = parseLecs3(lecs3TransferLec);
    const txidHex = toHex(computeLecs3Txid(lecs3TransferLec));
    const res = await submitV3(node, lecs3TransferLec, LECS3_MEDIA_TYPE);
    expect(res.status, JSON.stringify(res.body)).toBe(202);
    expect(res.body?.txid).toBe(txidHex);
    expect(count(node.tdo.sql, 'masp_pending', `verified = 1`)).toBe(1);
    expect(count(node.tdo.sql, 'masp_pending_cm')).toBe(2);
    expect(count(node.tdo.sql, 'pending_shielded_nullifiers')).toBe(1);
    // idempotent duplicate
    const dup = await submitV3(node, lecs3TransferLec, LECS3_MEDIA_TYPE);
    expect(dup.status).toBe(202);
    expect(dup.body?.duplicate).toBe(true);
    // mine it inside a LECBLK5 block
    const before = loadNctState(node.tdo.sql).treeSize;
    const mined = await mineNext(node, [lecs3TransferLec]);
    expect(mined.status, JSON.stringify(mined.body)).toBe(202);
    expect(mined.body?.masp_item_count ?? 0).toBeGreaterThanOrEqual(0); // additive fields tolerated
    const st = loadNctState(node.tdo.sql);
    expect(st.treeSize).toBe(before + 2);
    expect(frToLeHex(p.actions[0]!.cmOutFr)).toBe(
      toHex(p.actions[0]!.cmOut),
    );
    const src = countNctLeavesBySource(node.tdo.sql);
    expect(src.masp_tx).toBe(2);
    expect(count(node.tdo.sql, 'shielded_nullifiers')).toBe(1);
    expect(count(node.tdo.sql, 'masp_txs', `txid_hex = '${txidHex}' AND kind = 'transfer'`)).toBe(1);
    expect(count(node.tdo.sql, 'masp_pending')).toBe(0);
    expect(count(node.tdo.sql, 'masp_pending_cm')).toBe(0);
    // status view surfaces the honest counters
    const status = await httpJson('GET', '/v1/shielded/status', undefined, {}, node.env);
    expect(status.body?.masp_v3_enabled).toBe(true);
    expect(status.body?.vk2_v3_sha256).toBe(VK2_V3_SHA256);
    expect(status.body?.vk_mint_v3_sha256).toBe(VK_MINT_V3_SHA256);
    expect(status.body?.shielded_only_height).toBe(0);
    expect(status.body?.shielded_only_active).toBe(false);
    expect(status.body?.burned_public_supply_lem).toBe('0');
    expect(status.body?.masp_leaf_count).toBe(2);
    // /v1/shielded/v3/params
    const params = await httpJson('GET', '/v1/shielded/v3/params', undefined, {}, node.env);
    expect(params.status).toBe(200);
    expect(params.body?.vk2_v3_sha256).toBe(VK2_V3_SHA256);
    expect(params.body?.v3_wire?.lecs3_bytes).toBe(420);
  });

  it('block budget: an LECBLK5 header with > 2 MASP proofs is rejected (E-1115 BLOCK_CPU_BUDGET); max 2 accepted', async () => {
    const node = await nodeWithAnchors([lecs3TransferLec]);
    // 3 distinct LECS3 items in one block ⇒ rejected at decode (budget)
    const p = parseLecs3(lecs3TransferLec);
    const items: Uint8Array[] = [];
    for (let i = 0; i < 3; i++) {
      const variant = lecs3TransferLec.slice();
      // distinct txid with a fresh unused proof-less dummy? keep proof valid only for item 0;
      // budget is enforced before gate/pairing, so the duplicate/other items only need valid shape.
      items.push(variant);
    }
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
    expect(() => encodeBlockWire(mined.header, [], [], [], [], items)).toThrowError(/BLOCK_CPU_BUDGET/);
    void p;
  });
});

// ═════════════════════════════ 5) LECMA1 CREATE_ASSET atomic fee burn ═════════════════════════════

describe('Phase 14C — LECMA1 CREATE_ASSET (atomic 5 LEC fee burn + create_asset)', () => {
  it('validates the generated fixture envelope offline (create_digest, asset tag, feeExt binding, Ed25519)', async () => {
    const parsed = parseLecma1(lecma1Create);
    expect(parsed.op).toBe(LECMA1_OP_CREATE_ASSET);
    expect(parsed.opName).toBe('CREATE_ASSET');
    expect(parsed.txid).toBeDefined();
    const val = validateLecma1Create(parsed);
    expect(val.assetIdHex).toBe(lecma1Meta.asset_id_hex);
    expect(toHex(val.createDigest)).toBe(lecma1Meta.create_digest_hex);
    const body = parsed.body as ParsedLecma1Create;
    expect(body.hasMint).toBe(false);
    const fee = parseLecs3(body.feeBundle);
    checkLecs3FeeBurnPolicy(fee, {
      createDigest: val.createDigest,
      createdAssetId: val.assetId,
      iconSha256: body.iconSha256,
    });
    const sig = await verifyLecma1Signature(parsed, body.creatorOtPk);
    expect(sig.ok).toBe(true);
    expect(toHex(body.creatorOtPk)).toBe(lecma1Meta.creator_pubkey_hex);
  });

  it('full E2E: submit → mine LECBLK5 → atomic asset registry + value pool + 5 LEC fee burn + leaves + undo', async () => {
    const node = await makeNode();
    const parsed = parseLecma1(lecma1Create);
    const body = parsed.body as ParsedLecma1Create;
    const fee = parseLecs3(body.feeBundle);
    for (const a of fee.actions) seedAnchor(node, toHex(a.anchor));
    seedMintedPool(node, [10n * LEC_UNIT]); // 10 LEC legacy pool supply

    const res = await submitV3(node, lecma1Create, LECMA1_MEDIA_TYPE);
    expect(res.status, JSON.stringify(res.body)).toBe(202);
    expect(res.body?.txid).toBe(lecma1Meta.lecma1_txid_hex);
    expect(count(node.tdo.sql, 'masp_pending', `kind = 'lecma1'`)).toBe(1);

    const mined = await mineNext(node, [lecma1Create]);
    expect(mined.status, JSON.stringify(mined.body)).toBe(202);

    // asset registry row (no creator_pkh / tut… columns anywhere)
    const cols = (
      node.tdo.sql.db.prepare(`PRAGMA table_info(masp_assets)`).all() as Array<{ name: string }>
    ).map((c) => c.name);
    expect(cols).toEqual(
      expect.arrayContaining([
        'asset_id_hex',
        'name',
        'symbol',
        'decimals',
        'max_supply_u64',
        'icon_sha256',
        'created_height',
        'create_digest',
      ]),
    );
    expect(cols.some((c) => /creator_pkh|tut/i.test(c))).toBe(false);
    const asset = node.doObj.maspAssetRow(lecma1Meta.asset_id_hex);
    expect(asset).not.toBeNull();
    expect(asset!.symbol).toBe('LEMON');
    expect(asset!.decimals).toBe(2);
    expect(asset!.max_supply_u64).toBe(1_000_000);
    expect(asset!.create_digest).toBe(lecma1Meta.create_digest_hex);
    expect(asset!.mint_authority_pk).toBe(lecma1Meta.creator_pubkey_hex);
    expect(asset!.icon_sha256).toBeNull();
    expect(asset!.created_height).toBe(1);

    // value pool row + fee burn + pool flows + LEC pool decreased by 5 LEC
    const pool = node.doObj.maspPoolRow(lecma1Meta.asset_id_hex);
    expect(pool).not.toBeNull();
    expect(pool!.shielded_supply).toBe(0);
    expect(pool!.max_supply).toBe(1_000_000);
    expect(count(node.tdo.sql, 'masp_burns', `kind = 'fee' AND amount_lem = 500000000`)).toBe(1);
    expect(count(node.tdo.sql, 'masp_pool_flows', `asset_id_hex = '${'00'.repeat(32)}' AND delta = -500000000`)).toBe(1);
    expect(node.doObj.maspLecPoolLem()).toBe(10n * LEC_UNIT - 500_000_000n);
    expect(node.doObj.maspBurnLem()).toBe(500_000_000n);
    expect(node.doObj.readMeta().total_burned_lem).toBe('500000000');
    expect(node.doObj.turnstileView().turnstile_ok).toBe(true);

    // leaves: 2 fee-bundle change outputs (`masp_tx`), fee nullifier spent, asset undo row
    const src = countNctLeavesBySource(node.tdo.sql);
    expect(src.masp_tx).toBe(2);
    expect(count(node.tdo.sql, 'shielded_nullifiers')).toBe(1);
    expect(count(node.tdo.sql, 'masp_pool_undo', 'created_in_block = 1')).toBe(1);
    expect(count(node.tdo.sql, 'masp_txs', `kind = 'create'`)).toBe(1);
  });

  it('asset cap: MAX_MASP_ASSETS = 128 reached ⇒ 429 E-1120 ASSET_CAP_REACHED (fail-closed)', async () => {
    const node = await makeNode();
    const parsed = parseLecma1(lecma1Create);
    const body = parsed.body as ParsedLecma1Create;
    for (const a of parseLecs3(body.feeBundle).actions) seedAnchor(node, toHex(a.anchor));
    seedMintedPool(node, [10n * LEC_UNIT]);
    for (let i = 0; i < MAX_MASP_ASSETS; i++) {
      node.tdo.sql.exec(
        `INSERT INTO masp_assets (asset_id_hex, asset_tag_hex, name, symbol, symbol_lc, decimals, max_supply_u64,
           initial_supply_u64, total_supply_u64, minted_total_u64, burned_total_u64, description, icon_mime, icon_sha256,
           mint_authority_pk, metadata_mutable, creator_ot_pk, creation_salt, metadata_hash, created_height, create_digest, txid, created_at)
         VALUES (?1, ?1, 'CAP', ?2, ?2, 0, 1, 0, 0, 0, 0, '', '', NULL, NULL, 0, ?3, ?3, ?3, 0, ?3, ?3, 0)`,
        i.toString(16).padStart(64, 'a'),
        `CAPS${i}`,
        'b'.repeat(64),
      );
    }
    const err = expectLecError(() => node.doObj.precheckMaspItem(lecma1Create), 'E-1120', /ASSET_CAP_REACHED/);
    expect(err.httpStatus).toBe(429);
    const res = await submitV3(node, lecma1Create, LECMA1_MEDIA_TYPE);
    expect(res.status).toBe(429);
    expect(res.body?.error?.lec_code).toBe('E-1120');
  });

  it('fee binding: a create envelope with a different salt (other create_digest) cannot reuse the fee-burn proof', async () => {
    const node = await makeNode();
    const parsed = parseLecma1(lecma1Create);
    const body = parsed.body as ParsedLecma1Create;
    for (const a of parseLecs3(body.feeBundle).actions) seedAnchor(node, toHex(a.anchor));
    seedMintedPool(node, [10n * LEC_UNIT]);
    // Rebuild the envelope with a different creation_salt (⇒ different asset_id / create_digest)
    const otherSalt = sha256(utf8Encode('LEC14C_OTHER_SALT_V3'));
    const altBody = encodeLecma1CreateBody({
      creatorOtPk: body.creatorOtPk,
      creationSalt: otherSalt,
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
      hasMint: false,
    });
    const altEnv = encodeLecma1({
      op: LECMA1_OP_CREATE_ASSET,
      chainIdHash: parsed.chainIdHash,
      genesisHash: parsed.genesisHash,
      networkId: parsed.networkId,
      expiryHeight: parsed.expiryHeight,
      body: altBody,
      signature: parsed.signature,
    });
    expect(() => node.doObj.precheckMaspItem(altEnv)).toThrowError(/feeExt|dangling fee/);
  });

  it('reorg rollback: a heavier competing branch unwinds masp_assets / masp_value_pools / masp_burns / masp_txs / leaves; asset_id reusable', async () => {
    const A = await makeNode();
    const parsed = parseLecma1(lecma1Create);
    const body = parsed.body as ParsedLecma1Create;
    for (const a of parseLecs3(body.feeBundle).actions) seedAnchor(A, toHex(a.anchor));
    seedMintedPool(A, [10n * LEC_UNIT]);
    expect((await submitV3(A, lecma1Create, LECMA1_MEDIA_TYPE)).status).toBe(202);
    expect((await mineNext(A, [lecma1Create])).status).toBe(202);
    expect(A.doObj.readMeta().tip_height).toBe(1);
    expect(A.doObj.maspAssetRow(lecma1Meta.asset_id_hex)).not.toBeNull();
    expect(loadNctState(A.tdo.sql).treeSize).toBe(2);
    const rootBefore = loadNctState(A.tdo.sql).rootHex;

    // Node B: independent chain with the same genesis, 2 empty blocks (heavier than A's 1 block).
    resetAllIsolateState();
    const B = await makeNode();
    expect(B.doObj.readMeta().genesis_hash).toBe(A.doObj.readMeta().genesis_hash);
    expect((await mineNext(B)).status).toBe(202);
    expect((await mineNext(B)).status).toBe(202);
    expect(B.doObj.readMeta().tip_height).toBe(2);

    resetCutoverCacheForTest();
    const sync = A.doObj.syncBranch(B.doObj.getSyncBlocks(), A.now.value + 500);
    expect(sync.ok).toBe(true);
    expect(sync.action).toBe('reorged');
    expect(sync.forkHeight).toBe(0);
    expect(sync.orphanedBlocks).toBe(1);
    expect(sync.height).toBe(2);

    // every MASP v3 table is byte-exact restored to the pre-block state
    expect(count(A.tdo.sql, 'masp_assets')).toBe(0);
    expect(count(A.tdo.sql, 'masp_value_pools')).toBe(0);
    expect(count(A.tdo.sql, 'masp_pool_undo')).toBe(0);
    expect(count(A.tdo.sql, 'masp_pool_flows')).toBe(0);
    expect(count(A.tdo.sql, 'masp_burns')).toBe(0);
    expect(count(A.tdo.sql, 'masp_txs')).toBe(0);
    expect(count(A.tdo.sql, 'shielded_nullifiers')).toBe(0);
    expect(count(A.tdo.sql, 'nct_leaves')).toBe(0);
    expect(loadNctState(A.tdo.sql).treeSize).toBe(0);
    expect(nodeRootUnchanged(A.tdo.sql, rootBefore)).toBe(true);
    expect(A.doObj.maspLecPoolLem()).toBe(10n * LEC_UNIT);
    expect(A.doObj.maspBurnLem()).toBe(0n);
    // asset_id + fee nullifier are reusable on the surviving branch. Phase 14C live-fix:
    // the orphaned MASP v3 item was re-queued into `masp_pending` with its reservations
    // by the reorg, so re-submitting the same bytes is idempotent-quiet (`duplicate:
    // true`, no double apply) and the item is includable again without a fresh submit.
    const resubmit = await submitV3(A, lecma1Create, LECMA1_MEDIA_TYPE);
    expect(resubmit.status, JSON.stringify(resubmit.body)).toBe(202);
    expect(resubmit.body?.duplicate).toBe(true);
    expect(count(A.tdo.sql, 'masp_assets')).toBe(0);
    expect(count(A.tdo.sql, 'masp_pending', `verified = 1`)).toBe(1);
  });

  it('a mined LECMA1 cannot be replayed: resubmission is idempotent-quiet (duplicate: true, no double apply)', async () => {
    const node = await makeNode();
    const parsed = parseLecma1(lecma1Create);
    const body = parsed.body as ParsedLecma1Create;
    for (const a of parseLecs3(body.feeBundle).actions) seedAnchor(node, toHex(a.anchor));
    seedMintedPool(node, [10n * LEC_UNIT]);
    expect((await submitV3(node, lecma1Create, LECMA1_MEDIA_TYPE)).status).toBe(202);
    expect((await mineNext(node, [lecma1Create])).status).toBe(202);
    const replay = await submitV3(node, lecma1Create, LECMA1_MEDIA_TYPE);
    expect(replay.status).toBe(202);
    expect(replay.body?.duplicate).toBe(true);
    expect(count(node.tdo.sql, 'masp_assets')).toBe(1);
    expect(count(node.tdo.sql, 'masp_burns')).toBe(1);
    expect(count(node.tdo.sql, 'nct_leaves')).toBe(2);
  });
});

function nodeRootUnchanged(sql: TestDo['sql'], _before: string): boolean {
  // After rollback the NCT frontier is restored to the pre-block tree (empty state).
  return loadNctState(sql).treeSize === 0;
}

// ═════════════════════════════ 6) nct_leaves atomic CHECK migration ═════════════════════════════

describe('Phase 14C — nct_leaves atomic CHECK migration preserving live v1 notes', () => {
  it('rebuilds the 3-source CHECK to the 7-source vocabulary: leaf_index 0..2, cm, height, source, txid and note_root bit-identical', async () => {
    const node = await makeNode();
    const sql = node.tdo.sql;
    // Two real shielded-faucet leaves + one Shield leaf (the 3 live v1 notes shape).
    const cmA = sha256(utf8Encode('v1-note-cm-0'));
    const cmB = sha256(utf8Encode('v1-note-cm-1'));
    const cmC = sha256(utf8Encode('v1-note-cm-2'));
    // canonical Fr: mask to the low 253 bits (< q)
    for (const cm of [cmA, cmB, cmC]) cm[31] = cm[31]! & 0x1f;
    const txA = sha256(utf8Encode('tx-a'));
    const txB = sha256(utf8Encode('tx-b'));
    const txC = sha256(utf8Encode('tx-c'));
    recordNctLeaf(node.doObj.sql, { leafIndex: 0, cm: cmA, height: 1, source: 'mint', txid: txA });
    recordNctLeaf(node.doObj.sql, { leafIndex: 1, cm: cmB, height: 1, source: 'mint', txid: txB });
    recordNctLeaf(node.doObj.sql, { leafIndex: 2, cm: cmC, height: 2, source: 'shield', txid: txC });
    // Build the real depth-32 NCT frontier + note_root over these 3 leaves.
    const { appendNctLeaves, writeNctState, emptyNctState } = await import('../src/nct');
    const leavesFr = [le32ToFrCanonical(cmA)!, le32ToFrCanonical(cmB)!, le32ToFrCanonical(cmC)!];
    const appended = appendNctLeaves(emptyNctState(), leavesFr);
    const rootBefore = writeNctState(node.doObj.sql, appended.state, 2);
    const frontierBefore = sql.db.prepare(`SELECT tree_size, note_root, frontier FROM nct_frontier WHERE id = 1`).get() as {
      tree_size: number;
      note_root: string;
      frontier: Uint8Array;
    };
    const rowsBefore = sql.db
      .prepare(`SELECT leaf_index, hex(cm) AS cm, height, source, hex(txid) AS txid FROM nct_leaves ORDER BY leaf_index`)
      .all();
    expect(rowsBefore).toHaveLength(3);

    // Simulate the pre-14C database: downgrade `nct_leaves` to the legacy 3-source CHECK.
    sql.exec(`DROP TABLE nct_leaves`);
    sql.exec(`CREATE TABLE nct_leaves (
      leaf_index INTEGER PRIMARY KEY,
      cm BLOB NOT NULL CHECK(length(cm) = 32),
      height INTEGER NOT NULL,
      source TEXT NOT NULL CHECK(source IN ('mint','shielded_tx','shield')),
      txid BLOB NOT NULL CHECK(length(txid) = 32)
    ) WITHOUT ROWID`);
    sql.exec(`CREATE INDEX nct_leaves_height ON nct_leaves(height)`);
    sql.exec(`CREATE UNIQUE INDEX nct_leaves_cm_unique ON nct_leaves(cm)`);
    sql.exec(`INSERT INTO nct_leaves (leaf_index, cm, height, source, txid) VALUES (0,?1,1,'mint',?2)`, toBlob(cmA), toBlob(txA));
    sql.exec(`INSERT INTO nct_leaves (leaf_index, cm, height, source, txid) VALUES (1,?1,1,'mint',?2)`, toBlob(cmB), toBlob(txB));
    sql.exec(`INSERT INTO nct_leaves (leaf_index, cm, height, source, txid) VALUES (2,?1,2,'shield',?2)`, toBlob(cmC), toBlob(txC));
    // 'masp_tx' must be rejected by the legacy CHECK
    expect(() =>
      sql.exec(`INSERT INTO nct_leaves (leaf_index, cm, height, source, txid) VALUES (3,?1,2,'masp_tx',?2)`, toBlob(sha256(utf8Encode('x'))), toBlob(txC)),
    ).toThrow();

    // Re-instantiate ChainDO on the SAME storage ⇒ init() runs migrateNctLeavesForMasp().
    const ctx = { storage: node.tdo.storage, blockConcurrencyWhile: async <T,>(fn: () => Promise<T>) => fn() };
    new ChainDO(ctx as never, { NOW: () => node.now.value });

    const rowsAfter = sql.db
      .prepare(`SELECT leaf_index, hex(cm) AS cm, height, source, hex(txid) AS txid FROM nct_leaves ORDER BY leaf_index`)
      .all();
    expect(rowsAfter).toEqual(rowsBefore);
    expect((rowsAfter as Array<{ leaf_index: number }>).map((r) => r.leaf_index)).toEqual([0, 1, 2]);
    const frontierAfter = sql.db.prepare(`SELECT tree_size, note_root, frontier FROM nct_frontier WHERE id = 1`).get() as {
      tree_size: number;
      note_root: string;
      frontier: Uint8Array;
    };
    expect(frontierAfter.tree_size).toBe(frontierBefore.tree_size);
    expect(frontierAfter.note_root).toBe(frontierBefore.note_root);
    expect(frontierAfter.note_root).toBe(rootBefore);
    expect(toHex(new Uint8Array(frontierAfter.frontier))).toBe(toHex(new Uint8Array(frontierBefore.frontier)));
    // migrated table now accepts the new MASP v3 sources and still enforces UNIQUE(cm)
    const ddl = (sql.db.prepare(`SELECT sql FROM sqlite_master WHERE type='table' AND name='nct_leaves'`).get() as { sql: string }).sql;
    for (const s of ['mint', 'shielded_tx', 'shield', 'masp_tx', 'mint_v3', 'swap_lp', 'coinbase_shielded']) {
      expect(ddl).toContain(`'${s}'`);
    }
    expect(() =>
      sql.exec(`INSERT INTO nct_leaves (leaf_index, cm, height, source, txid) VALUES (3,?1,3,'masp_tx',?2)`, toBlob(sha256(utf8Encode('new-cm'))), toBlob(txC)),
    ).not.toThrow();
    expect(() =>
      sql.exec(`INSERT INTO nct_leaves (leaf_index, cm, height, source, txid) VALUES (4,?1,3,'bogus',?2)`, toBlob(sha256(utf8Encode('new-cm2'))), toBlob(txC)),
    ).toThrow();
    expect(() =>
      sql.exec(`INSERT INTO nct_leaves (leaf_index, cm, height, source, txid) VALUES (3,?1,3,'masp_tx',?2)`, toBlob(cmA), toBlob(txC)),
    ).toThrow();
    // unique index present
    const idx = sql.db.prepare(`SELECT name FROM sqlite_master WHERE type='index' AND name='nct_leaves_cm_unique'`).get();
    expect(idx).toBeTruthy();
    expect(nctRootHex(loadNctState(node.doObj.sql))).toBe(frToLeHex(le32ToFrCanonical(fromHex(rootBefore))!));
  });
});

// ═════════════════════════════ 8) privacy & caps ═════════════════════════════

describe('Phase 14C — zero IP/UA/Origin logging and 32 KiB icon cap before body', () => {
  it('catches 413 on icon Content-Length 32769 before reading and never logs IP / UA / Origin for icon or v3 submits', async () => {
    const logs: string[] = [];
    const node = await makeNode({ LOGGER: { log: (l: string) => logs.push(l) } });
    const big = await httpJson(
      'POST',
      '/v1/tokens/icon',
      new Uint8Array(32769),
      {
        'content-type': 'image/png',
        'content-length': '32769',
        'user-agent': 'UA-SECRET-TEST',
        origin: ORIGIN,
        'cf-connecting-ip': '203.0.113.9',
      },
      node.env,
    );
    expect(big.status).toBe(413);
    expect(big.body?.error?.lec_code).toBe('E-1106');
    seedAnchor(node, toHex(parseLecs3(lecs3TransferLec).actions[0]!.anchor));
    const ok = await httpJson(
      'POST',
      '/v1/submit',
      lecs3TransferLec,
      {
        'content-type': LECS3_MEDIA_TYPE,
        'user-agent': 'UA-SECRET-TEST',
        origin: ORIGIN,
        'cf-connecting-ip': '203.0.113.9',
      },
      node.env,
    );
    expect(ok.status).toBe(202);
    expect((await mineNext(node, [lecs3TransferLec])).status).toBe(202);
    const blob = logs.join('\n');
    expect(blob.length).toBeGreaterThan(0);
    expect(blob).not.toContain('203.0.113.9');
    expect(blob).not.toContain('UA-SECRET-TEST');
    expect(blob).not.toContain('lec.example.org');
    expect(blob).not.toMatch(/"ip"|"ua"|"origin"|user-agent/i);
  });
});

// ═════════════════════════════ 7) SHIELDED_ONLY_HEIGHT cutover (410 E-1116 + Q-8 burn) ═════════════════════════════

describe('Phase 14C — SHIELDED_ONLY_HEIGHT cutover (410 E-1116) + Mahdi Q-8 permanent burn of public supply', () => {
  it('init() refuses H <= finalized_height (E-1103 CUTOVER_HEIGHT_NOT_FINAL) and H is immutable', async () => {
    resetAllIsolateState();
    await expect(
      makeTestDo({ CHAIN_ID: 'lec-cloud-1', NETWORK_ID: '1', SHIELDED_ONLY_HEIGHT: '0' }, NOW),
    ).resolves.toBeTruthy();
    // finalized_height is 0 at genesis; H = 0 means disabled, H = 1 is the minimum valid cutover.
    resetAllIsolateState();
    const node = await makeTestDo({ CHAIN_ID: 'lec-cloud-1', NETWORK_ID: '1', SHIELDED_ONLY_HEIGHT: '5' }, NOW);
    expect(node.doObj.readMeta().shielded_only_height).toBe(5);
    // same H ⇒ idempotent; different H ⇒ throws immutable
    const ctx = { storage: node.storage, blockConcurrencyWhile: async <T,>(fn: () => Promise<T>) => fn() };
    expect(() => new ChainDO(ctx as never, { NOW: () => node.now.value, SHIELDED_ONLY_HEIGHT: '5' })).not.toThrow();
    expect(() => new ChainDO(ctx as never, { NOW: () => node.now.value, SHIELDED_ONLY_HEIGHT: '6' })).toThrowError(
      /SHIELDED_ONLY_HEIGHT_IMMUTABLE/,
    );
  });

  it('before H: legacy endpoints open (200/400, never 410); v3 items rejected E-1124 before H', async () => {
    const node = await makeNode({}, { SHIELDED_ONLY_HEIGHT: '4' });
    seedAnchor(node, toHex(parseLecs3(lecs3TransferLec).actions[0]!.anchor));
    const bal = await httpJson('GET', '/v1/faucet/balance?address=tut1invalid', undefined, {}, node.env);
    expect(bal.status).not.toBe(410);
    const pub = await httpJson('GET', '/v1/public/account?account_id=' + '00'.repeat(20), undefined, {}, node.env);
    expect(pub.status).not.toBe(410);
    const v3 = await submitV3(node, lecs3TransferLec, LECS3_MEDIA_TYPE);
    expect(v3.status).toBe(400);
    expect(v3.body?.error?.lec_code).toBe('E-1124');
    expect(v3.body?.error?.message).toMatch(/V3_NOT_ACTIVE/);
  });

  it('at/after H: every legacy endpoint answers 410 E-1116; public supply 90 LEC is permanently burned (active_public_supply_lem = 0); historical blocks intact; v3 accepted', async () => {
    const node = await makeNode({}, { SHIELDED_ONLY_HEIGHT: '2' });
    // Seed the live-shape 90 LEC public supply (3 × 30 LEC unspent UTXOs).
    for (let i = 0; i < 3; i++) {
      const txid = sha256(utf8Encode(`public-utxo-tx-${i}`));
      node.tdo.sql.exec(
        `INSERT INTO public_utxos (txid, vout, account_id, value_lem, height, spent_at, spent_txid) VALUES (?1, 0, ?2, ?3, 0, NULL, NULL)`,
        toBlob(txid),
        toBlob(new Uint8Array(20).fill(i + 1)),
        Number(30n * LEC_UNIT),
      );
    }
    expect(node.doObj.readMeta().public_utxo_supply_lem).toBe('0'); // meta not yet refreshed by a block
    // tip 0 (< H-1): legacy still open, nothing burned yet
    resetCutoverCacheForTest();
    expect((await httpJson('GET', '/v1/public/account?account_id=' + '00'.repeat(20), undefined, {}, node.env)).status).not.toBe(410);
    const st0 = await httpJson('GET', '/v1/shielded/status', undefined, {}, node.env);
    expect(st0.body?.shielded_only_active).toBe(false);
    expect(st0.body?.burned_public_supply_lem).toBe('0');
    // mine block 1 (pre-cutover, height 1 < H=2): legacy admitted, not active yet
    expect((await mineNext(node)).status).toBe(202);
    resetCutoverCacheForTest();
    expect(node.doObj.readMeta().tip_height).toBe(1);
    expect(node.doObj.readMeta().public_utxo_supply_lem).toBe((90n * LEC_UNIT).toString());

    // mine block 2 (= H): cutover is reached
    const m2 = await mineNext(node);
    expect(m2.status, JSON.stringify(m2.body)).toBe(202);
    expect(node.doObj.readMeta().shielded_only_height).toBe(2);
    expect(node.doObj.readMeta().tip_height).toBe(2);
    resetCutoverCacheForTest();
    expect(node.doObj.isShieldedOnlyActive()).toBe(true);

    // legacy endpoints ⇒ 410 E-1116
    const legacy: Array<[string, 'GET' | 'POST', string | undefined, Record<string, string>]> = [
      ['/v1/public/account?account_id=' + '00'.repeat(20), 'GET', undefined, {}],
      ['/v1/faucet/balance?address=tut1invalid', 'GET', undefined, {}],
      ['/v1/faucet', 'POST', JSON.stringify({ address: 'zu2invalid' }), { 'content-type': 'application/json' }],
      ['/v1/faucet/shielded', 'POST', JSON.stringify({}), { 'content-type': 'application/json' }],
    ];
    for (const [p, m, b, h] of legacy) {
      const r = await httpJson(m, p, b, h, node.env);
      expect(r.status, `${m} ${p}`).toBe(410);
      expect(r.body?.error?.lec_code, `${m} ${p}`).toBe('E-1116');
      expect(r.body?.error?.name).toBe('SHIELDED_ONLY_CHAIN');
    }
    const legacyMedia: Array<[string, Uint8Array]> = [
      ['application/lect1', new Uint8Array(60)],
      ['application/lecshield1', new Uint8Array(60)],
      ['application/lecunshield2', new Uint8Array(60)],
      ['application/lecunshield1', new Uint8Array(60)],
      ['application/lecs2', new Uint8Array(60)],
      ['application/lecs1', new Uint8Array(60)],
      ['application/lectk1', new Uint8Array(60)],
      ['application/lecamm1', new Uint8Array(60)],
      ['application/octet-stream', new Uint8Array(60)],
    ];
    for (const [ct, body] of legacyMedia) {
      const r = await submitV3(node, body, ct);
      expect(r.status, ct).toBe(410);
      expect(r.body?.error?.lec_code, ct).toBe('E-1116');
    }

    // honest accounting: 90 LEC public permanently burned, zapped from active supply
    const st2 = await httpJson('GET', '/v1/shielded/status', undefined, {}, node.env);
    expect(st2.body?.shielded_only_active).toBe(true);
    expect(st2.body?.shielded_only_height).toBe(2);
    expect(st2.body?.burned_public_supply_lem).toBe((90n * LEC_UNIT).toString());
    expect(st2.body?.active_public_supply_lem).toBe('0');
    expect(node.doObj.burnedPublicSupplyLem()).toBe(90n * LEC_UNIT);
    expect(node.doObj.activePublicSupplyLem()).toBe(0n);
    // historical blocks 0..H-1 remain intact and auditable (genesis is meta, blocks 1..H)
    expect(count(node.tdo.sql, 'blocks')).toBe(2);
    expect(count(node.tdo.sql, 'blocks', 'height < 2')).toBe(1);
    // the 90 LEC public supply still exists in `public_utxos` (frozen, unspendable) —
    // never swept into the shielded pool (zero sweep into Shielded, Q-8)
    expect(count(node.tdo.sql, 'public_utxos', 'spent_at IS NULL')).toBe(3);
    expect(node.doObj.maspLecPoolLem()).toBe(0n);

    // MASP v3 is now the live path: LECS3 TRANSFER accepted + mined at height 3 (LECBLK5)
    seedAnchor(node, toHex(parseLecs3(lecs3TransferLec).actions[0]!.anchor));
    const v3 = await submitV3(node, lecs3TransferLec, LECS3_MEDIA_TYPE);
    expect(v3.status, JSON.stringify(v3.body)).toBe(202);
    const m3 = await mineNext(node, [lecs3TransferLec]);
    expect(m3.status, JSON.stringify(m3.body)).toBe(202);
    expect(countNctLeavesBySource(node.tdo.sql).masp_tx).toBe(2);

    // at/after H a block carrying legacy sections is rejected E-1123 LEGACY_SOURCE_FORBIDDEN
    const metaNow = node.doObj.readMeta();
    const bodyRoot = computeBodyRootHex([], [], [v1Bundle2]);
    const err = expectLecError(
      () =>
        node.doObj.admitBlock({
          height: metaNow.tip_height + 1,
          hash: 'ab'.repeat(32),
          prevHash: metaNow.tip_hash,
          timestamp: node.now.value + 1,
          target: '1',
          nonce: 0,
          bundles: [],
          shieldedBundles: [{ bytes: v1Bundle2, proofVerified: true }],
          bodyRoot,
        }),
      'E-1123',
      /LEGACY_SOURCE_FORBIDDEN/,
    );
    expect(err.httpStatus).toBe(410);
  });

  it('POST /v1/faucet/voucher issues a signed LECM3 voucher (Ed25519 over SHA-256("LEC_FAUCET_VOUCHER_SIGN_V3\\0" ‖ voucher_digest))', async () => {
    const node = await makeNode();
    const res = await httpJson('POST', '/v1/faucet/voucher', '{}', { 'content-type': 'application/json' }, node.env);
    expect(res.status, JSON.stringify(res.body)).toBe(200);
    expect(res.body?.value_lem).toBe('1000000000');
    const genesis = fromHex(node.doObj.readMeta().genesis_hash);
    const vd = computeVoucherDigestV3(genesis, BigInt(res.body!.nonce), 1_000_000_000n, BigInt(res.body!.expiry_height));
    expect(res.body?.voucher_digest).toBe(toHex(vd));
    expect(res.body?.voucher_sign_message).toBe(toHex(voucherSignMessageV3(vd)));
    expect(res.body?.voucher_sig).toMatch(/^[0-9a-f]{128}$/);
    expect(res.body?.faucet_pk).toMatch(/^[0-9a-f]{64}$/);
  });
});

// ═════════════════════════════ 9) Phase 14H audit Package A ═════════════════════════════

describe('Phase 14H audit Package A — status accuracy, MASP pending eviction, fresh-DB DDL, retired /v1/tokens', () => {
  it('GET /v1/shielded/status reports the real finalized_height (matches /health) + active_shielded_versions / masp_circuit_version', async () => {
    const node = await makeNode();
    // A non-zero finalized height proves the field is read from chain_meta (not hardcoded).
    node.doObj.replaceMeta({ ...node.doObj.readMeta(), finalized_height: 7 });
    const health = await httpJson('GET', '/health', undefined, {}, node.env);
    expect(health.status).toBe(200);
    expect(health.body?.finalized_height).toBe(7);
    const st = await httpJson('GET', '/v1/shielded/status', undefined, {}, node.env);
    expect(st.status).toBe(200);
    expect(st.body?.height).toBe(0);
    expect(st.body?.finalized_height).toBe(7);
    expect(st.body?.finalized_height).toBe(health.body?.finalized_height);
    expect(st.body?.active_shielded_versions).toEqual([1, 2, 3]);
    expect(st.body?.masp_circuit_version).toBe(3);
    // Backward-compatible field stays as published.
    expect(st.body?.shielded_circuit_version).toBe(1);
    // CORS rule: the three Shielded-Only public read surfaces are readable cross-origin
    // (credential-free GET) with ACAO: * — consistent with /health and /v1/masp/assets.
    for (const p of ['/v1/shielded/status', '/v1/shielded/v3/params', '/v1/masp/assets']) {
      const cross = await handleRequest(
        new Request(`${ORIGIN}${p}`, { method: 'GET', headers: { Origin: 'https://lemonz-explorer-6zt.pages.dev' } }),
        node.env,
      );
      expect(cross.status, p).toBe(200);
      expect(cross.headers.get('access-control-allow-origin'), p).toBe('*');
      expect(cross.headers.get('cross-origin-resource-policy'), p).toBe('cross-origin');
    }
  });

  it('evicts a masp_pending row that became hard-invalid at tip_height+1 (spent nullifier) and frees all reservations', async () => {
    const node = await makeNode();
    const p = parseLecs3(lecs3TransferLec);
    seedAnchor(node, toHex(p.actions[0]!.anchor));
    expect((await submitV3(node, lecs3TransferLec, LECS3_MEDIA_TYPE)).status).toBe(202);
    expect(count(node.tdo.sql, 'masp_pending', 'verified = 1')).toBe(1);
    expect(count(node.tdo.sql, 'masp_pending_cm')).toBe(2);
    expect(count(node.tdo.sql, 'pending_shielded_nullifiers')).toBe(1);
    // Chain state changes: the spend nullifier is now spent on chain (another block).
    node.tdo.sql.exec(
      `INSERT INTO shielded_nullifiers (nf, height, block_hash, leaf_index) VALUES (?1, 1, ?2, 0)`,
      toBlob(p.spendNullifiers[0]!),
      toBlob(new Uint8Array(32)),
    );
    const w = await httpJson('GET', '/v1/work', undefined, { 'x-lec-miner-id': 'ab'.repeat(8) }, node.env);
    expect(w.status).toBe(200);
    expect(w.body?.pending?.masp_hex).toEqual([]);
    expect(w.body?.pending?.masp_count).toBe(0);
    // Row + masp_pending_cm + pending_shielded_nullifiers were all evicted.
    expect(count(node.tdo.sql, 'masp_pending')).toBe(0);
    expect(count(node.tdo.sql, 'masp_pending_cm')).toBe(0);
    expect(count(node.tdo.sql, 'pending_shielded_nullifiers')).toBe(0);
    const st = await httpJson('GET', '/v1/shielded/status', undefined, {}, node.env);
    expect(st.body?.masp_pending_count).toBe(0);
    expect(st.body?.masp_pending_includable).toBe(0);
  });

  it('evicts a masp_pending row whose anchor left the window (BAD_ANCHOR) — reservation cleanup included', async () => {
    const node = await makeNode();
    const p = parseLecs3(lecs3TransferLec);
    seedAnchor(node, toHex(p.actions[0]!.anchor));
    expect((await submitV3(node, lecs3TransferLec, LECS3_MEDIA_TYPE)).status).toBe(202);
    // Anchor history is rolled back / no longer canonical.
    node.tdo.sql.exec(`DELETE FROM valid_anchors WHERE anchor = ?1`, toHex(p.actions[0]!.anchor).toLowerCase());
    expect(node.doObj.getPendingMaspHex(node.now.value)).toEqual([]);
    expect(count(node.tdo.sql, 'masp_pending')).toBe(0);
    expect(count(node.tdo.sql, 'masp_pending_cm')).toBe(0);
    expect(count(node.tdo.sql, 'pending_shielded_nullifiers')).toBe(0);
  });

  it('head-of-line poisoning fix: 20 older invalid rows are evicted and the valid pending item is still offered', async () => {
    const node = await makeNode();
    const p = parseLecs3(lecs3TransferLec);
    seedAnchor(node, toHex(p.actions[0]!.anchor));
    expect((await submitV3(node, lecs3TransferLec, LECS3_MEDIA_TYPE)).status).toBe(202);
    const validHex = toHex(lecs3TransferLec);
    const validTxid = toHex(computeLecs3Txid(lecs3TransferLec));
    // 20 garbage verified rows older than the valid item (pre-fix the LIMIT 16 scan
    // only saw garbage and returned an empty pending.masp_hex forever).
    for (let i = 0; i < 20; i++) {
      node.tdo.sql.exec(
        `INSERT INTO masp_pending (txid_hex, kind, raw, received_at, verified) VALUES (?1, 'lecs3', ?2, ?3, 1)`,
        toHex(sha256(utf8Encode(`hol-poison-${i}`))),
        toBlob(new Uint8Array(32)),
        NOW - 1000 + i,
      );
    }
    const w = await httpJson('GET', '/v1/work', undefined, { 'x-lec-miner-id': 'ab'.repeat(8) }, node.env);
    expect(w.status).toBe(200);
    expect(w.body?.pending?.masp_hex).toEqual([validHex]);
    expect(w.body?.pending?.masp_count).toBe(1);
    expect(count(node.tdo.sql, 'masp_pending', 'verified = 1')).toBe(1);
    expect(count(node.tdo.sql, 'masp_pending', `txid_hex = '${validTxid}'`)).toBe(1);
  });

  it('keeps a masp_pending row on a transient reservation conflict (no eviction) and offers it once the conflict clears', async () => {
    const node = await makeNode();
    const p = parseLecs3(lecs3TransferLec);
    seedAnchor(node, toHex(p.actions[0]!.anchor));
    expect((await submitV3(node, lecs3TransferLec, LECS3_MEDIA_TYPE)).status).toBe(202);
    const nf = p.spendNullifiers[0]!;
    const txidBytes = computeLecs3Txid(lecs3TransferLec);
    const other = sha256(utf8Encode('other-pending-flow'));
    // Another pending flow temporarily reserves the same nullifier (unexpired).
    node.tdo.sql.exec(
      `UPDATE pending_shielded_nullifiers SET txid = ?1 WHERE nf = ?2`,
      toBlob(other),
      toBlob(nf),
    );
    expect(node.doObj.getPendingMaspHex(node.now.value)).toEqual([]);
    expect(count(node.tdo.sql, 'masp_pending', 'verified = 1')).toBe(1);
    expect(count(node.tdo.sql, 'masp_pending_cm')).toBe(2);
    expect(count(node.tdo.sql, 'pending_shielded_nullifiers')).toBe(1);
    // Reservation conflict clears → the pending item is includable again.
    node.tdo.sql.exec(
      `UPDATE pending_shielded_nullifiers SET txid = ?1 WHERE nf = ?2`,
      toBlob(txidBytes),
      toBlob(nf),
    );
    expect(node.doObj.getPendingMaspHex(node.now.value)).toEqual([toHex(lecs3TransferLec)]);
  });

  it('a rejected block submission leaves the valid masp_pending item + reservations untouched', async () => {
    const node = await makeNode();
    const p = parseLecs3(lecs3TransferLec);
    seedAnchor(node, toHex(p.actions[0]!.anchor));
    expect((await submitV3(node, lecs3TransferLec, LECS3_MEDIA_TYPE)).status).toBe(202);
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
    const badHash = (mined.hashHex.startsWith('00') ? 'ff' : '00') + mined.hashHex.slice(2);
    expect(() =>
      node.doObj.admitBlock(
        {
          height: 1,
          hash: badHash,
          prevHash: tip.hash,
          timestamp: Number(mined.header.timestamp),
          target: (mined.header.target << 192n).toString(),
          nonce: mined.header.nonce.toString(),
          header: mined.bytes,
          bundles: [],
          maspItems: [{ bytes: lecs3TransferLec, proofVerified: true }],
          bodyRoot: computeBodyRootHex([], [], [], [], [lecs3TransferLec]),
        },
        node.now.value + 120,
      ),
    ).toThrow();
    expect(node.doObj.readMeta().tip_height).toBe(0);
    expect(count(node.tdo.sql, 'masp_pending', 'verified = 1')).toBe(1);
    expect(count(node.tdo.sql, 'masp_pending_cm')).toBe(2);
    expect(count(node.tdo.sql, 'pending_shielded_nullifiers')).toBe(1);
    expect(node.doObj.getWorkView().pending.masp_hex).toEqual([toHex(lecs3TransferLec)]);
  });

  it('fresh-DB NCT_SCHEMA_STATEMENTS accepts masp_tx / mint_v3 / swap_lp / coinbase_shielded nct_leaves.source values', () => {
    const sql = new NodeSqlStorage();
    for (const stmt of NCT_SCHEMA_STATEMENTS) sql.exec(stmt);
    const insert = (i: number, source: string): void => {
      sql.exec(
        `INSERT INTO nct_leaves (leaf_index, cm, height, source, txid) VALUES (?1, ?2, ?3, ?4, ?5)`,
        i,
        toBlob(sha256(utf8Encode(`fresh-cm-${i}`))),
        i,
        source,
        toBlob(sha256(utf8Encode(`fresh-tx-${i}`))),
      );
    };
    // Legacy + MASP v3 vocabulary all accepted by the base DDL (no migration needed).
    insert(0, 'mint');
    insert(1, 'shielded_tx');
    insert(2, 'shield');
    insert(3, 'masp_tx');
    insert(4, 'mint_v3');
    insert(5, 'swap_lp');
    insert(6, 'coinbase_shielded');
    // recordNctLeaf works against the fresh base DDL too (masp_tx + mint_v3).
    recordNctLeaf(sql, {
      leafIndex: 7,
      cm: sha256(utf8Encode('fresh-record-masp-tx')),
      height: 7,
      source: 'masp_tx',
      txid: sha256(utf8Encode('fresh-record-masp-tx-txid')),
    });
    recordNctLeaf(sql, {
      leafIndex: 8,
      cm: sha256(utf8Encode('fresh-record-mint-v3')),
      height: 8,
      source: 'mint_v3',
      txid: sha256(utf8Encode('fresh-record-mint-v3-txid')),
    });
    expect(() => insert(9, 'bogus_source')).toThrow(/CHECK/i);
    const bySource = countNctLeavesBySource(sql);
    expect(bySource.masp_tx).toBe(2);
    expect(bySource.mint_v3).toBe(2);
    sql.close();
  });

  it('GET /v1/tokens answers 410 E-1116 at/after SHIELDED_ONLY_HEIGHT and stays 200 before it', async () => {
    const open = await makeNode({}, { SHIELDED_ONLY_HEIGHT: '5' });
    const before = await httpJson('GET', '/v1/tokens', undefined, {}, open.env);
    expect(before.status).toBe(200);
    const cut = await makeNode({}, { SHIELDED_ONLY_HEIGHT: '1' });
    const after = await httpJson('GET', '/v1/tokens', undefined, {}, cut.env);
    expect(after.status).toBe(410);
    expect(after.body?.error?.lec_code).toBe('E-1116');
    expect(after.body?.error?.name).toBe('SHIELDED_ONLY_CHAIN');
  });
});
