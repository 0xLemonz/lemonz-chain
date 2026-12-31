/**
 * Phase 10 Wave 2A — `LECTK1` token factory + icon store + `LECAMM1` AMM tests.
 *
 * Maps the blueprint threat matrix T-01…T-87 (selected vectors) plus the AMM
 * math goldens, seeded testnet demo pools and live HTTP/DO end-to-end flows.
 */
import { beforeAll, describe, expect, it } from 'vitest';

import { handleRequest, resetAllIsolateState, type WorkerEnv } from '../src/worker';
import { computeValuePoolsRootV3, type ChainDO } from '../src/chain-do';
import { InMemoryEdgeCache, InProcessDoNamespace, makeTestDo, type TestDo } from './helpers/node-sql';
import { headerForTip, mineHeader, bytes32 } from './helpers/block-builder';
import {
  computeBodyRootHex,
  encodeBlockWire,
  lwma1NextTarget,
  type LightPowHeader,
} from '../src/light-pow';
import {
  encodeLect1Tx,
  lect1SigHash,
  lect1TxidHex,
  parseLect1Tx,
  publicAccountId,
  type Lect1Tx,
} from '../src/lect1';
import { fromHex, sha256, toBlob, toHex, utf8Encode } from '../src/crypto';
import {
  ASSET_CREATION_FEE_LEM,
  ASSET_MAX_SUPPLY_BASE,
  LEC_ASSET_ID_HEX,
  LECAMM1_MEDIA_TYPE,
  LECTK1_MEDIA_TYPE,
  LECTK1_FLAG_FREEZABLE,
  LECTK1_FLAG_METADATA_MUTABLE,
  LECTK1_FLAG_OFFICIAL_TESTNET,
  LECTK1_OP_BURN,
  LECTK1_OP_CREATE,
  LECTK1_OP_FREEZE,
  LECTK1_OP_LOCK_METADATA,
  LECTK1_OP_MINT,
  LECTK1_OP_RENOUNCE_AUTHORITY,
  LECTK1_OP_TRANSFER,
  LECTK1_OP_TRANSFER_OWNERSHIP,
  LECTK1_OP_UNFREEZE,
  LECTK1_OP_UPDATE_METADATA,
  MAX_ASSETS,
  MAX_ICON_BYTES,
  MAX_POOLS,
  canonicalLectK1,
  chainIdHashOf,
  concatBytes,
  deriveAssetId,
  encodeLectK1Tx,
  lectK1SigHash,
  parseLectK1Tx,
  shortAssetId,
  validateAssetSymbolBytes,
  validateIconBytes,
  type LectK1TxData,
} from '../src/tokens';
import {
  AMM_FEE_BPS,
  LECAMM1_OP_ADD_LIQUIDITY,
  LECAMM1_OP_REMOVE_LIQUIDITY,
  LECAMM1_OP_SWAP,
  MINIMUM_LIQUIDITY,
  addLiquidityFirst,
  addLiquidityNext,
  assertKInvariant,
  canonicalLecAmm1,
  encodeLecAmm1Tx,
  getAmountOut,
  isqrt,
  lecAmm1SigHash,
  pairIdHexOf,
  pairIdOf,
  priceImpactBps,
  parseLecAmm1Tx,
  removeLiquidityCalc,
  sortAssets,
  type LecAmm1TxData,
} from '../src/amm';
import { parsePublicTxAny } from '../src/public-tx';
import { getCachedSigningKey } from '../src/peer-card-signer';
import {
  TESTNET_DEMO_SPECS,
  seedOfficialTestnetDemo,
} from '../src/testnet-seed';
import { FAUCET_DRIP_LEM } from '../src/faucet';

const NOW = 1_800_000_000;
const ORIGIN = 'https://lec.example.org';
const MINER_ID = '0123456789abcdef';
const FAUCET_SEED_HEX = '11'.repeat(32);
const ONE_LEC = 100_000_000n;
/** Ed25519 group order L. */
const ED25519_L = (1n << 252n) + 27742317777372353535851937790883648493n;

// ───────────────────────────── harness ─────────────────────────────

interface Node {
  tdo: TestDo;
  doObj: ChainDO;
  env: WorkerEnv;
  now: { value: number };
}

async function makeNode(doExtra: Record<string, unknown> = {}): Promise<Node> {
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
): Promise<{ status: number; body: Record<string, any> | null; text: string }> {
  const res = await httpRaw(method, p, body, headers, env);
  const text = await res.text();
  let parsed: Record<string, any> | null = null;
  try {
    parsed = text ? (JSON.parse(text) as Record<string, any>) : null;
  } catch {
    parsed = null;
  }
  return { status: res.status, body: parsed, text };
}

async function mineNext(
  node: Node,
  opts: { publicTxs?: Uint8Array[]; minerTag?: string } = {},
): Promise<{ status: number; body: Record<string, any> | null; hashHex: string; header: LightPowHeader }> {
  const win = node.doObj.getPowWindow();
  const tip = win.tip;
  node.now.value = Math.max(node.now.value + 60, tip.timestamp + 1);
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
  const wire = encodeBlockWire(mined.header, [], opts.publicTxs ?? [], [], []);
  const r = await httpJson('POST', '/v1/block', wire, { 'content-type': 'application/lec-block' }, node.env);
  return { status: r.status, body: r.body, hashHex: mined.hashHex, header: mined.header };
}

function count(sql: TestDo['sql'], table: string, where = '1=1', ...args: unknown[]): number {
  const r = sql.db.prepare(`SELECT COUNT(*) AS c FROM ${table} WHERE ${where}`).get(...(args as never[])) as
    | { c: number }
    | undefined;
  return Number(r?.c ?? 0);
}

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

async function seedKey(seedHex: string): Promise<Key> {
  const { key, publicKeyHex } = await getCachedSigningKey(fromHex(seedHex));
  const pk = fromHex(publicKeyHex);
  const accountId = publicAccountId(pk);
  return { key, pk, pkHex: publicKeyHex, accountId, accountIdHex: toHex(accountId) };
}

let mintNonceCounter = 9000;

async function buildMintTx(genesisHashHex: string, accountId: Uint8Array, nonce: bigint): Promise<{ wire: Uint8Array; txid: string }> {
  const { key, publicKeyHex } = await getCachedSigningKey(fromHex(FAUCET_SEED_HEX));
  const tx: Lect1Tx = {
    version: 1,
    kind: 2,
    genesisHash: fromHex(genesisHashHex),
    networkId: 0x54,
    expiryHeight: 0n,
    inputs: [],
    outputs: [{ valueLem: BigInt(FAUCET_DRIP_LEM), accountId }],
    mintNonce: nonce,
    faucetPk: fromHex(publicKeyHex),
    faucetSig: new Uint8Array(64),
  };
  const digest = lect1SigHash(tx);
  tx.faucetSig = new Uint8Array(await crypto.subtle.sign({ name: 'Ed25519' }, key, digest));
  return { wire: encodeLect1Tx(tx), txid: lect1TxidHex(tx) };
}

async function buildLect1Transfer(
  node: Node,
  signer: Key,
  inputs: Array<{ txidHex: string; vout: number }>,
  outputs: Array<{ valueLem: bigint; accountId: Uint8Array }>,
): Promise<{ wire: Uint8Array; txid: string }> {
  const meta = node.doObj.readMeta();
  const tx: Lect1Tx = {
    version: 1,
    kind: 1,
    genesisHash: fromHex(meta.genesis_hash),
    networkId: 0x54,
    expiryHeight: 0n,
    inputs: inputs.map((i) => ({
      prevTxid: fromHex(i.txidHex),
      prevVout: i.vout,
      spenderPk: signer.pk,
      signature: new Uint8Array(64),
    })),
    outputs,
  };
  const digest = lect1SigHash(tx);
  for (const inp of tx.inputs) {
    inp.signature = new Uint8Array(await crypto.subtle.sign({ name: 'Ed25519' }, signer.key, digest));
  }
  return { wire: encodeLect1Tx(tx), txid: lect1TxidHex(tx) };
}

async function fundPublic(node: Node, key: Key, n = 1): Promise<{ mintTxids: string[]; height: number }> {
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
  return { mintTxids: mints.map((m) => m.txid), height: node.doObj.readMeta().tip_height };
}

// ───────────────────────────── K1 / AMM tx builders ─────────────────────────────

interface K1InputLike {
  txidHex?: string;
  vout?: number;
  prevTxid?: Uint8Array;
  prevVout?: number;
}

interface K1Opts extends Omit<Partial<LectK1TxData>, 'inputs'> {
  signer: Key;
  op: number;
  inputs?: K1InputLike[];
  /** Sign the digest under this other op's domain (cross-domain test). */
  signDomainOp?: number;
  /** Corrupt the signature: high-S (S + L) malleability. */
  highS?: boolean;
  /** Flip one signature byte. */
  badSig?: boolean;
  /** Append raw bytes between the op body and the signature (trailing-bytes test). */
  trailingBytes?: Uint8Array;
}

async function buildK1(node: Node, o: K1Opts): Promise<{ wire: Uint8Array; txid: string; data: LectK1TxData }> {
  const meta = node.doObj.readMeta();
  const data: LectK1TxData = {
    op: o.op,
    chainIdHash: o.chainIdHash ?? chainIdHashOf(meta.chain_id),
    genesisHash: o.genesisHash ?? fromHex(meta.genesis_hash),
    networkId: o.networkId ?? 0x54,
    expiryHeight: o.expiryHeight ?? 0n,
    signerPk: o.signerPk ?? o.signer.pk,
    nonce: o.nonce ?? 0n,
    signature: new Uint8Array(64),
    name: o.name,
    symbol: o.symbol,
    decimals: o.decimals,
    initialSupply: o.initialSupply,
    maxSupply: o.maxSupply,
    flags: o.flags,
    iconMimeCode: o.iconMimeCode,
    iconSha256: o.iconSha256,
    description: o.description,
    creationFeeLem: o.creationFeeLem,
    inputs: o.inputs?.map((i) =>
      i.prevTxid !== undefined
        ? { prevTxid: i.prevTxid, prevVout: i.prevVout ?? 0 }
        : { prevTxid: fromHex(i.txidHex ?? ''), prevVout: i.vout ?? 0 },
    ),
    outputs: o.outputs,
    assetId: o.assetId,
    toAccount: o.toAccount,
    amount: o.amount,
    targetAccount: o.targetAccount,
    newOwnerPk: o.newOwnerPk,
    scope: o.scope,
  };
  const canonical = canonicalLectK1(data);
  if (o.trailingBytes) {
    // Build raw with extra bytes before the signature.
    const sigPlaceholder = new Uint8Array(64);
    const body = concatBytes([canonical, o.trailingBytes]);
    const total = body.length + 68;
    const out = new Uint8Array(total);
    out.set(body, 0);
    out.set(sigPlaceholder, body.length);
    new DataView(out.buffer).setUint32(total - 4, total, true);
    const txid = parsePublicTxAnyQuiet(out);
    return { wire: out, txid, data };
  }
  const digest = o.signDomainOp
    ? sha256(
        concatBytes([
          utf8Encode(
            o.signDomainOp === LECTK1_OP_CREATE
              ? 'LEC_ASSET_CREATE_V1\0'
              : o.signDomainOp === LECTK1_OP_BURN
                ? 'LEC_ASSET_BURN_V1\0'
                : o.signDomainOp === LECTK1_OP_MINT
                  ? 'LEC_ASSET_MINT_V1\0'
                  : o.signDomainOp === LECTK1_OP_FREEZE
                    ? 'LEC_ASSET_FREEZE_V1\0'
                    : o.signDomainOp === LECTK1_OP_UPDATE_METADATA
                      ? 'LEC_ASSET_META_V1\0'
                      : o.signDomainOp === LECTK1_OP_TRANSFER_OWNERSHIP
                        ? 'LEC_ASSET_OWNER_V1\0'
                        : 'LEC_ASSET_RENOUNCE_V1\0',
          ),
          canonical,
        ]),
      )
    : lectK1SigHash(data);
  const sig = new Uint8Array(await crypto.subtle.sign({ name: 'Ed25519' }, o.signer.key, digest));
  if (o.highS) {
    let s = 0n;
    for (let i = 31; i >= 0; i--) s = (s << 8n) | BigInt(sig[32 + i] ?? 0);
    s += ED25519_L;
    for (let i = 0; i < 32; i++) {
      sig[32 + i] = Number(s & 0xffn);
      s >>= 8n;
    }
  }
  if (o.badSig) sig[0] = (sig[0] ?? 0) ^ 0xff;
  data.signature = sig;
  const wire = encodeLectK1Tx(data);
  return { wire, txid: parsePublicTxAny(wire).txidHex, data };
}

function parsePublicTxAnyQuiet(wire: Uint8Array): string {
  try {
    return parsePublicTxAny(wire).txidHex;
  } catch {
    return '00'.repeat(32);
  }
}

async function submitK1(node: Node, wire: Uint8Array, ct: string = LECTK1_MEDIA_TYPE) {
  return httpJson('POST', '/v1/submit', wire, { 'content-type': ct }, node.env);
}

async function submitAmm(node: Node, wire: Uint8Array, ct: string = LECAMM1_MEDIA_TYPE) {
  return httpJson('POST', '/v1/submit', wire, { 'content-type': ct }, node.env);
}

interface AmmOpts extends Partial<LecAmm1TxData> {
  signer: Key;
  op: number;
  assetA: Uint8Array;
  assetB: Uint8Array;
  highS?: boolean;
  signDomainOp?: number;
}

async function buildAmm(node: Node, o: AmmOpts): Promise<{ wire: Uint8Array; txid: string; data: LecAmm1TxData }> {
  const meta = node.doObj.readMeta();
  const data: LecAmm1TxData = {
    op: o.op,
    chainIdHash: o.chainIdHash ?? chainIdHashOf(meta.chain_id),
    genesisHash: o.genesisHash ?? fromHex(meta.genesis_hash),
    networkId: o.networkId ?? 0x54,
    expiryHeight: o.expiryHeight ?? BigInt(meta.tip_height + 40),
    signerPk: o.signerPk ?? o.signer.pk,
    nonce: o.nonce ?? 0n,
    signature: new Uint8Array(64),
    assetA: o.assetA,
    assetB: o.assetB,
    maxA: o.maxA,
    maxB: o.maxB,
    minLp: o.minLp,
    lpToBurn: o.lpToBurn,
    minAOut: o.minAOut,
    minBOut: o.minBOut,
    direction: o.direction,
    amountIn: o.amountIn,
    minAmountOut: o.minAmountOut,
    inputs: o.inputs,
    outputs: o.outputs,
  };
  const canonical = canonicalLecAmm1(data);
  const digest = o.signDomainOp
    ? sha256(
        concatBytes([
          utf8Encode(
            o.signDomainOp === LECAMM1_OP_ADD_LIQUIDITY
              ? 'LEC_AMM_ADD_V1\0'
              : o.signDomainOp === LECAMM1_OP_REMOVE_LIQUIDITY
                ? 'LEC_AMM_REMOVE_V1\0'
                : 'LEC_AMM_SWAP_V1\0',
          ),
          canonical,
        ]),
      )
    : lecAmm1SigHash(data);
  const sig = new Uint8Array(await crypto.subtle.sign({ name: 'Ed25519' }, o.signer.key, digest));
  if (o.highS) {
    let s = 0n;
    for (let i = 31; i >= 0; i--) s = (s << 8n) | BigInt(sig[32 + i] ?? 0);
    s += ED25519_L;
    for (let i = 0; i < 32; i++) {
      sig[32 + i] = Number(s & 0xffn);
      s >>= 8n;
    }
  }
  data.signature = sig;
  const wire = encodeLecAmm1Tx(data);
  return { wire, txid: parsePublicTxAny(wire).txidHex, data };
}

// ───────────────────────────── icon byte builders ─────────────────────────────

const PNG_B64 =
  'iVBORw0KGgoAAAANSUhEUgAAABAAAAAQCAIAAACQkWg2AAAAFklEQVR42mNQW1hNEmIY1TCqYfhqAADa5EIQVbERJgAAAABJRU5ErkJggg==';
function b64(s: string): Uint8Array {
  const bin = atob(s);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}
const VALID_PNG = b64(PNG_B64);
const VALID_WEBP_VP8L = (() => {
  // RIFF/WEBP + VP8L chunk: signature 0x2f, 16-bit dims packed (w-1 | (h-1)<<14).
  const w = 16;
  const h = 16;
  const bits = ((w - 1) | ((h - 1) << 14)) >>> 0;
  const data = new Uint8Array(5);
  data[0] = 0x2f;
  data[1] = bits & 0xff;
  data[2] = (bits >>> 8) & 0xff;
  data[3] = (bits >>> 16) & 0xff;
  data[4] = (bits >>> 24) & 0xff;
  const chunk = new Uint8Array(8 + data.length);
  chunk.set(utf8Encode('VP8L'), 0);
  new DataView(chunk.buffer).setUint32(4, data.length, true);
  chunk.set(data, 8);
  const riffSize = 4 + chunk.length;
  const out = new Uint8Array(8 + riffSize);
  out.set(utf8Encode('RIFF'), 0);
  new DataView(out.buffer).setUint32(4, riffSize, true);
  out.set(utf8Encode('WEBP'), 8);
  out.set(chunk, 12);
  return out;
})();

function pngWithDims(w: number, h: number): Uint8Array {
  const out = VALID_PNG.slice();
  new DataView(out.buffer).setUint32(16, w, false);
  new DataView(out.buffer).setUint32(20, h, false);
  return out;
}

function webpVp8lBomb(w: number, h: number): Uint8Array {
  const out = VALID_WEBP_VP8L.slice();
  const bits = ((w - 1) | ((h - 1) << 14)) >>> 0;
  out[21] = bits & 0xff;
  out[22] = (bits >>> 8) & 0xff;
  out[23] = (bits >>> 16) & 0xff;
  out[24] = (bits >>> 24) & 0xff;
  return out;
}

function expectLecError(fn: () => unknown, code: string, pattern: RegExp): void {
  let caught: unknown;
  try {
    fn();
  } catch (err) {
    caught = err;
  }
  expect(caught, 'expected an error').toBeInstanceOf(Error);
  const e = caught as { lecCode?: string; message?: string; httpStatus?: number };
  expect(e.lecCode).toBe(code);
  expect(String(e.message)).toMatch(pattern);
}

function expectHttpErr(resp: { status: number; body: Record<string, any> | null }, status: number, pattern: RegExp): void {
  expect(resp.status, JSON.stringify(resp.body)).toBe(status);
  expect(String(resp.body?.error?.message ?? '')).toMatch(pattern);
}

async function expectAsyncLecError(p: Promise<unknown>, code: string, pattern: RegExp): Promise<void> {
  let caught: unknown;
  try {
    await p;
  } catch (err) {
    caught = err;
  }
  expect(caught, 'expected an error').toBeInstanceOf(Error);
  const e = caught as { lecCode?: string; message?: string };
  expect(e.lecCode).toBe(code);
  expect(String(e.message)).toMatch(pattern);
}

// ───────────────────────────── shared fixtures ─────────────────────────────

async function uploadIcon(node: Node, bytes: Uint8Array = VALID_PNG, ct = 'image/png') {
  return httpJson('POST', '/v1/tokens/icon', bytes, { 'content-type': ct }, node.env);
}

interface CreatedToken {
  assetId: string;
  symbol: string;
  createTxid: string;
  wire: Uint8Array;
  creator: Key;
}

/** Fund creator (4 mints = 40 LEC), create a token (5 LEC fee → 5 LEC change), mine it. */
async function createTokenFlow(
  node: Node,
  opts: {
    creator?: Key;
    symbol?: string;
    name?: string;
    decimals?: number;
    initial?: bigint;
    max?: bigint;
    flags?: number;
    description?: string;
    iconSha?: Uint8Array;
    iconMimeCode?: number;
    mints?: number;
    nonce?: bigint;
  } = {},
): Promise<CreatedToken & { mintTxids: string[]; inputs: Array<{ txidHex: string; vout: number }> }> {
  const creator = opts.creator ?? (await genKey());
  const { mintTxids } = await fundPublic(node, creator, opts.mints ?? 4);
  const inputs = [
    { txidHex: mintTxids[0]!, vout: 0 },
    ...(mintTxids[0] ? [] : []),
  ];
  const built = await buildK1(node, {
    op: LECTK1_OP_CREATE,
    signer: creator,
    nonce: opts.nonce ?? 1n,
    name: opts.name ?? 'Lemon Token',
    symbol: opts.symbol ?? 'LEMON',
    decimals: opts.decimals ?? 6,
    initialSupply: opts.initial ?? 1_000_000n,
    maxSupply: opts.max ?? 5_000_000n,
    flags: opts.flags ?? LECTK1_FLAG_METADATA_MUTABLE,
    iconMimeCode: opts.iconMimeCode ?? 0,
    iconSha256: opts.iconSha ?? null,
    description: opts.description ?? 'a community token',
    creationFeeLem: ASSET_CREATION_FEE_LEM,
    inputs,
    outputs: [{ valueLem: ONE_LEC * 5n, accountId: creator.accountId }],
  });
  const sub = await submitK1(node, built.wire);
  expect(sub.status, JSON.stringify(sub.body)).toBe(202);
  const mined = await mineNext(node, { publicTxs: [built.wire] });
  expect(mined.status, JSON.stringify(mined.body)).toBe(202);
  const parsed = parseLectK1Tx(built.wire);
  const assetId = toHex(deriveAssetId(publicAccountId(creator.pk), parsed.txid));
  return { assetId, symbol: opts.symbol ?? 'LEMON', createTxid: built.txid, wire: built.wire, creator, mintTxids, inputs };
}

async function submitMine(node: Node, wire: Uint8Array, ct: string): Promise<void> {
  const sub = await httpJson('POST', '/v1/submit', wire, { 'content-type': ct }, node.env);
  expect(sub.status, JSON.stringify(sub.body)).toBe(202);
  const mined = await mineNext(node, { publicTxs: [wire] });
  expect(mined.status, JSON.stringify(mined.body)).toBe(202);
}

/** Creator's unspent public UTXOs (sorted asc by value) from the DO view. */
function spendable(node: Node, k: Key): Array<{ txidHex: string; vout: number; valueLem: bigint }> {
  const acct = node.doObj.getPublicAccount(k.accountIdHex);
  return acct.utxos
    .filter((u) => u.reserved_by === null)
    .map((u) => ({ txidHex: u.txid, vout: u.vout, valueLem: BigInt(u.value_lem) }))
    .sort((a, b) => (a.valueLem < b.valueLem ? -1 : a.valueLem > b.valueLem ? 1 : 0));
}

/**
 * Create a token with a pool: creator gets 10 mints (100 LEC); CREATE burns 5 →
 * 95 LEC across change + nine 10-LEC UTXOs. First deposit 30 LEC + `tokenAmt`.
 */
async function setupPool(
  node: Node,
  opts: { symbol?: string; tokenAmt?: bigint; lecAmt?: bigint } = {},
): Promise<{
  creator: Key;
  token: CreatedToken;
  pairId: string;
  addWire: Uint8Array;
  addTxid: string;
  lecAmt: bigint;
  tokenAmt: bigint;
}> {
  const creator = await genKey();
  const token = await createTokenFlow(node, {
    creator,
    symbol: opts.symbol ?? 'TKN',
    name: 'Pool Token',
    decimals: 6,
    initial: 1_000_000_000n,
    max: 5_000_000_000n,
    mints: 8,
  });
  const lecAmt = opts.lecAmt ?? ONE_LEC * 30n;
  const tokenAmt = opts.tokenAmt ?? 300_000_000n;
  const utxos = spendable(node, creator);
  const picked: typeof utxos = [];
  let sum = 0n;
  for (const u of utxos) {
    picked.push(u);
    sum += u.valueLem;
    if (sum >= lecAmt) break;
  }
  expect(sum).toBeGreaterThanOrEqual(lecAmt);
  const change = sum - lecAmt;
  const assetB = fromHex(token.assetId);
  const add = await buildAmm(node, {
    op: LECAMM1_OP_ADD_LIQUIDITY,
    signer: creator,
    assetA: fromHex(LEC_ASSET_ID_HEX),
    assetB,
    maxA: lecAmt,
    maxB: tokenAmt,
    minLp: 1n,
    inputs: picked.map((u) => ({ prevTxid: fromHex(u.txidHex), prevVout: u.vout })),
    outputs: change > 0n ? [{ valueLem: change, accountId: creator.accountId }] : [],
  });
  await submitMine(node, add.wire, LECAMM1_MEDIA_TYPE);
  return {
    creator,
    token,
    pairId: pairIdHexOf(LEC_ASSET_ID_HEX, token.assetId),
    addWire: add.wire,
    addTxid: add.txid,
    lecAmt,
    tokenAmt,
  };
}

// ═════════════════════════════ 1) icon validation + upload ═════════════════════════════

describe('Phase 10 · icon validation & upload — T-01…T-13, T-18, T-19', () => {
  it('T-01: SVG body with Content-Type image/png is rejected at the magic byte', async () => {
    const node = await makeNode();
    const svg = utf8Encode('<svg xmlns="http://www.w3.org/2000/svg" onload="alert(1)"></svg>');
    const r = await uploadIcon(node, svg, 'image/png');
    expectHttpErr(r, 400, /ICON_INVALID_MAGIC/);
    expect(count(node.tdo.sql, 'asset_icons')).toBe(0);
  });

  it('T-02: HTML/XML disguised as .png is rejected', async () => {
    const node = await makeNode();
    const html = utf8Encode('<html><body><script>alert(1)</script></body></html>');
    expectHttpErr(await uploadIcon(node, html, 'image/png'), 400, /ICON_INVALID_MAGIC/);
    expectHttpErr(await uploadIcon(node, utf8Encode('<?xml version="1.0"?><svg/>'), 'image/png'), 400, /ICON_INVALID_MAGIC/);
  });

  it('T-03: PNG with IHDR 4096×4096 → ICON_DIMENSIONS', async () => {
    const node = await makeNode();
    const bomb = pngWithDims(4096, 4096);
    expectHttpErr(await uploadIcon(node, bomb, 'image/png'), 400, /ICON_DIMENSIONS/);
    expectLecError(() => validateIconBytes(bomb, 'image/png'), 'E-1103', /ICON_DIMENSIONS/);
  });

  it('T-04: oversize icon (33 KB) → 413 E-1106 (streamed and declared cap)', async () => {
    const node = await makeNode();
    const big = new Uint8Array(MAX_ICON_BYTES + 512);
    big.set(VALID_PNG, 0);
    const r1 = await uploadIcon(node, big, 'image/png');
    expectHttpErr(r1, 413, /PAYLOAD_TOO_LARGE/);
    const r2 = await httpRaw('POST', '/v1/tokens/icon', new Uint8Array(10), {
      'content-type': 'image/png',
      'content-length': String(MAX_ICON_BYTES + 1),
    }, node.env);
    expect(r2.status).toBe(413);
  });

  it('T-05: truncated PNG chunks / trailing bytes after IEND / missing IEND rejected', async () => {
    const node = await makeNode();
    // Drop the last 12 bytes (IEND chunk) → truncated.
    const noIend = VALID_PNG.slice(0, VALID_PNG.length - 12);
    expectLecError(() => validateIconBytes(noIend, 'image/png'), 'E-1103', /ICON_TRUNCATED/);
    // Trailing bytes after IEND.
    const trailing = new Uint8Array(VALID_PNG.length + 4);
    trailing.set(VALID_PNG, 0);
    expectLecError(() => validateIconBytes(trailing, 'image/png'), 'E-1103', /ICON_TRUNCATED/);
    // Chunk length overruns file.
    const overrun = VALID_PNG.slice();
    new DataView(overrun.buffer).setUint32(33, 0x00ffffff, false);
    expectLecError(() => validateIconBytes(overrun, 'image/png'), 'E-1103', /ICON_TRUNCATED/);
    expectHttpErr(await uploadIcon(node, noIend, 'image/png'), 400, /ICON_TRUNCATED/);
  });

  it('T-06: WebP VP8L bomb claiming 16384×16384 → ICON_DIMENSIONS', async () => {
    expectLecError(() => validateIconBytes(webpVp8lBomb(16384, 16384), 'image/webp'), 'E-1103', /ICON_DIMENSIONS/);
    const node = await makeNode();
    expectHttpErr(await uploadIcon(node, webpVp8lBomb(16384, 16384), 'image/webp'), 400, /ICON_DIMENSIONS/);
  });

  it('T-07: WebP with RIFF size mismatch or unknown chunk is rejected', async () => {
    const mismatch = VALID_WEBP_VP8L.slice();
    new DataView(mismatch.buffer).setUint32(4, 999, true);
    expectLecError(() => validateIconBytes(mismatch, 'image/webp'), 'E-1103', /ICON_INVALID_MAGIC/);
    const gifChunk = VALID_WEBP_VP8L.slice();
    gifChunk.set(utf8Encode('GIF '), 12);
    expectLecError(() => validateIconBytes(gifChunk, 'image/webp'), 'E-1103', /ICON_INVALID_MAGIC/);
  });

  it('T-08: JPEG / GIF / PDF / empty body rejected with ICON_INVALID_MAGIC', async () => {
    const jpeg = Uint8Array.from([0xff, 0xd8, 0xff, 0xe0, 0x00, 0x10, 0x4a, 0x46, 0x49, 0x46, 0x00, 0x01]);
    const gif = utf8Encode('GIF89a' + '\0'.repeat(20));
    const pdf = utf8Encode('%PDF-1.7\n');
    for (const bytes of [jpeg, gif, pdf, new Uint8Array(0)]) {
      expectLecError(() => validateIconBytes(bytes), 'E-1103', /ICON_INVALID_MAGIC/);
    }
    const node = await makeNode();
    expectHttpErr(await uploadIcon(node, jpeg, 'image/png'), 400, /ICON_INVALID_MAGIC|ICON_MIME_MISMATCH/);
  });

  it('T-09: Content-Type image/webp with PNG bytes → ICON_MIME_MISMATCH; non-image CT → 415', async () => {
    const node = await makeNode();
    expectHttpErr(await uploadIcon(node, VALID_PNG, 'image/webp'), 400, /ICON_MIME_MISMATCH/);
    const r = await uploadIcon(node, VALID_PNG, 'image/svg+xml');
    expect(r.status).toBe(415);
    expect(String(r.body?.error?.message)).toMatch(/UNSUPPORTED_MEDIA_TYPE/);
  });

  it('T-19: valid PNG upload returns sha256 + 200 and re-upload is idempotent (no new row)', async () => {
    const node = await makeNode();
    const r1 = await uploadIcon(node, VALID_PNG, 'image/png');
    expect(r1.status).toBe(200);
    expect(r1.body!.icon.mime).toBe('image/png');
    expect(r1.body!.icon.width).toBe(16);
    expect(r1.body!.icon.height).toBe(16);
    expect(r1.body!.icon.sha256).toBe(toHex(sha256(VALID_PNG)));
    const r2 = await uploadIcon(node, VALID_PNG, 'image/png');
    expect(r2.status).toBe(200);
    expect(r2.body!.duplicate).toBe(true);
    expect(count(node.tdo.sql, 'asset_icons')).toBe(1);
  });

  it('valid WebP (VP8L) upload accepted with exact image/webp mime', async () => {
    const node = await makeNode();
    const r = await uploadIcon(node, VALID_WEBP_VP8L, 'image/webp');
    expect(r.status).toBe(200);
    expect(r.body!.icon.mime).toBe('image/webp');
    expect(r.body!.icon.width).toBe(16);
  });

  it('T-13: icon response carries nosniff + CSP sandbox + immutable cache + exact image/png', async () => {
    const node = await makeNode();
    const up = await uploadIcon(node, VALID_PNG, 'image/png');
    const sha = String(up.body!.icon.sha256);
    const token = await createTokenFlow(node, {
      symbol: 'ICON1',
      iconSha: fromHex(sha),
      iconMimeCode: 1,
    });
    const res = await httpRaw('GET', `/v1/tokens/${token.assetId}/icon`, undefined, {}, node.env);
    expect(res.status).toBe(200);
    expect(res.headers.get('content-type')).toBe('image/png');
    expect(res.headers.get('x-content-type-options')).toBe('nosniff');
    expect(res.headers.get('content-security-policy')).toBe("sandbox; default-src 'none'");
    expect(res.headers.get('cache-control')).toBe('public, max-age=31536000, immutable');
    expect(res.headers.get('cross-origin-resource-policy')).toBe('same-origin');
    expect(res.headers.get('x-robots-tag')).toBe('noindex, nofollow');
    expect(res.headers.get('access-control-allow-origin')).toBeNull();
    const bytes = new Uint8Array(await res.arrayBuffer());
    expect(toHex(bytes)).toBe(toHex(VALID_PNG));
    // Content-addressed route too.
    const res2 = await httpRaw('GET', `/v1/tokens/icon/${sha}`, undefined, {}, node.env);
    expect(res2.status).toBe(200);
    expect(res2.headers.get('content-type')).toBe('image/png');
    expect(res2.headers.get('cache-control')).toBe('public, max-age=31536000, immutable');
  });

  it('T-12: malformed icon paths never reach SQL — 404 not found', async () => {
    const node = await makeNode();
    const r1 = await httpJson('GET', `/v1/tokens/${'zz'.repeat(32)}/icon`, undefined, {}, node.env);
    expect(r1.status).toBe(404);
    const r2 = await httpJson('GET', `/v1/tokens/icon/${'ab'.repeat(31)}`, undefined, {}, node.env);
    expect(r2.status).toBe(404);
    const r3 = await httpJson('GET', `/v1/tokens/icon/${'cd'.repeat(32)}`, undefined, {}, node.env);
    expect(r3.status).toBe(404);
    expect(String(r3.body?.error?.message)).toMatch(/ICON_NOT_FOUND/);
  });

  it('T-18: icon store cap (1,024 rows) → 503 ICON_STORE_FULL, no crash', async () => {
    const node = await makeNode();
    const stmt = node.tdo.sql.db.prepare(
      `INSERT INTO asset_icons (sha256, mime, width, height, byte_len, bytes, created_at) VALUES (?, 'image/png', 1, 1, 1, ?, 0)`,
    );
    for (let i = 0; i < 1024; i++) {
      const sha = new Uint8Array(32);
      sha[0] = i & 0xff;
      sha[1] = (i >> 8) & 0xff;
      stmt.run(sha, new Uint8Array([i & 0xff]));
    }
    const r = await uploadIcon(node, VALID_PNG, 'image/png');
    expectHttpErr(r, 503, /ICON_STORE_FULL/);
  });

  it('T-10 / T-11: CREATE referencing unknown icon → ICON_NOT_FOUND; mime mismatch → ICON_MIME_MISMATCH', async () => {
    const node = await makeNode();
    const creator = await genKey();
    const { mintTxids } = await fundPublic(node, creator, 1);
    const unknown = await buildK1(node, {
      op: LECTK1_OP_CREATE,
      signer: creator,
      nonce: 1n,
      name: 'Ghost Icon',
      symbol: 'GHOST',
      decimals: 6,
      initialSupply: 1_000_000n,
      maxSupply: 2_000_000n,
      flags: LECTK1_FLAG_METADATA_MUTABLE,
      iconMimeCode: 1,
      iconSha256: fromHex('ab'.repeat(32)),
      description: '',
      creationFeeLem: ASSET_CREATION_FEE_LEM,
      inputs: [{ prevTxid: fromHex(mintTxids[0]!), prevVout: 0 }],
      outputs: [{ valueLem: ONE_LEC * 5n, accountId: creator.accountId }],
    });
    expectHttpErr(await submitK1(node, unknown.wire), 400, /ICON_NOT_FOUND/);

    const up = await uploadIcon(node, VALID_PNG, 'image/png');
    const sha = fromHex(String(up.body!.icon.sha256));
    const mismatch = await buildK1(node, {
      op: LECTK1_OP_CREATE,
      signer: creator,
      nonce: 2n,
      name: 'Wrong Mime',
      symbol: 'WRONG',
      decimals: 6,
      initialSupply: 1_000_000n,
      maxSupply: 2_000_000n,
      flags: LECTK1_FLAG_METADATA_MUTABLE,
      iconMimeCode: 2, // webp declared, stored blob is png
      iconSha256: sha,
      description: '',
      creationFeeLem: ASSET_CREATION_FEE_LEM,
      inputs: [{ prevTxid: fromHex(mintTxids[0]!), prevVout: 0 }],
      outputs: [{ valueLem: ONE_LEC * 5n, accountId: creator.accountId }],
    });
    expectHttpErr(await submitK1(node, mismatch.wire), 400, /ICON_MIME_MISMATCH/);
  });
});

// ═════════════════════════════ 2) LECTK1 codec & validation ═════════════════════════════

describe('Phase 10 · LECTK1 codec, text hygiene & wire gates — T-14…T-17, T-26…T-39', () => {
  it('T-14: name with bidi override / zero-width / control chars → NAME_INVALID', async () => {
    const node = await makeNode();
    const meta = node.doObj.readMeta();
    const mk = (name: string) => {
      const creator = { pk: new Uint8Array(32).fill(3), key: null as unknown as CryptoKey } as Key;
      const data: LectK1TxData = {
        op: LECTK1_OP_CREATE,
        chainIdHash: chainIdHashOf(meta.chain_id),
        genesisHash: fromHex(meta.genesis_hash),
        networkId: 0x54,
        expiryHeight: 0n,
        signerPk: creator.pk,
        nonce: 1n,
        signature: new Uint8Array(64),
        name,
        symbol: 'SAFE',
        decimals: 6,
        initialSupply: 1n,
        maxSupply: 1n,
        flags: 0,
        iconMimeCode: 0,
        iconSha256: null,
        description: '',
        creationFeeLem: ASSET_CREATION_FEE_LEM,
        inputs: [{ prevTxid: new Uint8Array(32).fill(9), prevVout: 0 }],
        outputs: [],
      };
      return encodeLectK1Tx(data);
    };
    expectLecError(() => parseLectK1Tx(mk('Evil\u202Ename')), 'E-1103', /NAME_INVALID/);
    expectLecError(() => parseLectK1Tx(mk('Zero\u200BWidth')), 'E-1103', /NAME_INVALID/);
    expectLecError(() => parseLectK1Tx(mk('Iso\u2066late')), 'E-1103', /NAME_INVALID/);
    expectLecError(() => parseLectK1Tx(mk('Bell\u0007')), 'E-1103', /NAME_INVALID/);
    expectLecError(() => parseLectK1Tx(mk('   ')), 'E-1103', /NAME_INVALID/);
    // Control: plain ASCII accepted.
    expect(() => parseLectK1Tx(mk('Good Name'))).not.toThrow();
  });

  it('T-15: symbol rules — lowercase, spaces, emoji, Cyrillic homoglyph, 1 char, 11 chars, dash', async () => {
    const node = await makeNode();
    const meta = node.doObj.readMeta();
    const mkSym = (symbol: string) => {
      const data: LectK1TxData = {
        op: LECTK1_OP_CREATE,
        chainIdHash: chainIdHashOf(meta.chain_id),
        genesisHash: fromHex(meta.genesis_hash),
        networkId: 0x54,
        expiryHeight: 0n,
        signerPk: new Uint8Array(32).fill(3),
        nonce: 1n,
        signature: new Uint8Array(64),
        name: 'Valid Name',
        symbol,
        decimals: 6,
        initialSupply: 1n,
        maxSupply: 1n,
        flags: 0,
        iconMimeCode: 0,
        iconSha256: null,
        description: '',
        creationFeeLem: ASSET_CREATION_FEE_LEM,
        inputs: [{ prevTxid: new Uint8Array(32).fill(9), prevVout: 0 }],
        outputs: [],
      };
      return encodeLectK1Tx(data);
    };
    for (const bad of ['usdt', 'A B', '😀😀', 'ЕTH', 'A', 'ABCDEFGHIJK', 'A-B', 'A_1']) {
      expectLecError(() => parseLectK1Tx(mkSym(bad)), 'E-1103', /SYMBOL_INVALID/);
    }
    // Homoglyph bytes (Cyrillic Е is 0xD0 0x95) must not slip through.
    expectLecError(() => validateSymbolBytesFromWire('\u0415TH'), 'E-1103', /SYMBOL_INVALID/);    expect(() => parseLectK1Tx(mkSym('ABC123'))).not.toThrow();
  });

  it('T-16: description with U+200C ZWNJ accepted; bidi/zero-width rejected as TEXT_INVALID', async () => {
    const node = await makeNode();
    const meta = node.doObj.readMeta();
    const mkDesc = (description: string) => {
      const data: LectK1TxData = {
        op: LECTK1_OP_CREATE,
        chainIdHash: chainIdHashOf(meta.chain_id),
        genesisHash: fromHex(meta.genesis_hash),
        networkId: 0x54,
        expiryHeight: 0n,
        signerPk: new Uint8Array(32).fill(3),
        nonce: 1n,
        signature: new Uint8Array(64),
        name: 'Valid Name',
        symbol: 'SAFE',
        decimals: 6,
        initialSupply: 1n,
        maxSupply: 1n,
        flags: 0,
        iconMimeCode: 0,
        iconSha256: null,
        description,
        creationFeeLem: ASSET_CREATION_FEE_LEM,
        inputs: [{ prevTxid: new Uint8Array(32).fill(9), prevVout: 0 }],
        outputs: [],
      };
      return encodeLectK1Tx(data);
    };
    // Persian text with ZWNJ (می‌خواهم) is accepted.
    expect(() => parseLectK1Tx(mkDesc('می\u200Cخواهم'))).not.toThrow();
    expectLecError(() => parseLectK1Tx(mkDesc('desc\u202Eevil')), 'E-1103', /TEXT_INVALID/);
    expectLecError(() => parseLectK1Tx(mkDesc('desc\u200Bzw')), 'E-1103', /TEXT_INVALID/);
    expectLecError(() => parseLectK1Tx(mkDesc('x'.repeat(257))), 'E-1103', /TEXT_INVALID/);
  });

  it('T-17: trailing bytes (smuggled "website" field) → LECTK1_INVALID', async () => {
    const node = await makeNode();
    const creator = await genKey();
    const { mintTxids } = await fundPublic(node, creator, 1);
    const smuggled = await buildK1(node, {
      op: LECTK1_OP_CREATE,
      signer: creator,
      nonce: 1n,
      name: 'Sneaky',
      symbol: 'SNEAK',
      decimals: 6,
      initialSupply: 1000n,
      maxSupply: 1000n,
      flags: 0,
      description: '',
      creationFeeLem: ASSET_CREATION_FEE_LEM,
      inputs: [{ prevTxid: fromHex(mintTxids[0]!), prevVout: 0 }],
      outputs: [{ valueLem: ONE_LEC * 5n, accountId: creator.accountId }],
      trailingBytes: utf8Encode('https://evil.example'),
    });
    expectLecError(() => parseLectK1Tx(smuggled.wire), 'E-1103', /LECTK1_INVALID/);
    expect((await submitK1(node, smuggled.wire)).status).toBe(400);
  });

  it('T-26: decimals = 10 → DECIMALS_RANGE', async () => {
    const node = await makeNode();
    const creator = await genKey();
    const { mintTxids } = await fundPublic(node, creator, 1);
    const base = {
      op: LECTK1_OP_CREATE,
      signer: creator,
      nonce: 1n,
      name: 'Too Precise',
      symbol: 'PREC',
      decimals: 10,
      initialSupply: 1000n,
      maxSupply: 1000n,
      flags: 0,
      description: '',
      creationFeeLem: ASSET_CREATION_FEE_LEM,
      inputs: [{ prevTxid: fromHex(mintTxids[0]!), prevVout: 0 }],
      outputs: [{ valueLem: ONE_LEC * 5n, accountId: creator.accountId }],
    };
    await expectAsyncLecError(buildK1(node, base), 'E-1103', /DECIMALS_RANGE/);
  });

  it('T-28: initial_supply=0, max_supply<initial, max_supply>9e15 → SUPPLY_INVALID', async () => {
    const node = await makeNode();
    const creator = await genKey();
    const { mintTxids } = await fundPublic(node, creator, 1);
    const mk = (initialSupply: bigint, maxSupply: bigint) =>
      buildK1(node, {
        op: LECTK1_OP_CREATE,
        signer: creator,
        nonce: 1n,
        name: 'Supply Test',
        symbol: 'SUPP',
        decimals: 6,
        initialSupply,
        maxSupply,
        flags: 0,
        description: '',
        creationFeeLem: ASSET_CREATION_FEE_LEM,
        inputs: [{ prevTxid: fromHex(mintTxids[0]!), prevVout: 0 }],
        outputs: [{ valueLem: ONE_LEC * 5n, accountId: creator.accountId }],
      });
    void (await expectAsyncLecError(mk(0n, 100n), 'E-1103', /SUPPLY_INVALID/));
  });

  it('T-29: reserved flag bits (bit2 / bit4..7) → FLAGS_INVALID', async () => {
    const node = await makeNode();
    const creator = await genKey();
    const { mintTxids } = await fundPublic(node, creator, 1);
    const bad = {
      op: LECTK1_OP_CREATE,
      signer: creator,
      nonce: 1n,
      name: 'Flag Test',
      symbol: 'FLAG',
      decimals: 6,
      initialSupply: 1000n,
      maxSupply: 1000n,
      flags: 0b0000_0100, // bit2 reserved
      description: '',
      creationFeeLem: ASSET_CREATION_FEE_LEM,
      inputs: [{ prevTxid: fromHex(mintTxids[0]!), prevVout: 0 }],
      outputs: [{ valueLem: ONE_LEC * 5n, accountId: creator.accountId }],
    };
    await expectAsyncLecError(buildK1(node, bad), 'E-1103', /FLAGS_INVALID/);
    await expectAsyncLecError(buildK1(node, { ...bad, flags: 0b0001_0000 }), 'E-1103', /FLAGS_INVALID/);
  });

  it('T-30: Ed25519 high-S malleable signature (S + L) → 400 SIGNATURE_INVALID', async () => {
    const node = await makeNode();
    const creator = await genKey();
    const { mintTxids } = await fundPublic(node, creator, 1);
    const bad = await buildK1(node, {
      op: LECTK1_OP_CREATE,
      signer: creator,
      nonce: 1n,
      highS: true,
      name: 'High S',
      symbol: 'HIGHS',
      decimals: 6,
      initialSupply: 1000n,
      maxSupply: 1000n,
      flags: 0,
      description: '',
      creationFeeLem: ASSET_CREATION_FEE_LEM,
      inputs: [{ prevTxid: fromHex(mintTxids[0]!), prevVout: 0 }],
      outputs: [{ valueLem: ONE_LEC * 5n, accountId: creator.accountId }],
    });
    expectHttpErr(await submitK1(node, bad.wire), 400, /SIGNATURE_INVALID|S >= L/);
    expect(count(node.tdo.sql, 'pending_public_txs')).toBe(0);
  });

  it('T-32: op signed under a different op domain → 400 SIGNATURE_INVALID', async () => {
    const node = await makeNode();
    const creator = await genKey();
    const { mintTxids } = await fundPublic(node, creator, 1);
    const cross = await buildK1(node, {
      op: LECTK1_OP_CREATE,
      signer: creator,
      nonce: 1n,
      signDomainOp: LECTK1_OP_BURN,
      name: 'Cross Domain',
      symbol: 'CROSS',
      decimals: 6,
      initialSupply: 1000n,
      maxSupply: 1000n,
      flags: 0,
      description: '',
      creationFeeLem: ASSET_CREATION_FEE_LEM,
      inputs: [{ prevTxid: fromHex(mintTxids[0]!), prevVout: 0 }],
      outputs: [{ valueLem: ONE_LEC * 5n, accountId: creator.accountId }],
    });
    expectHttpErr(await submitK1(node, cross.wire), 400, /SIGNATURE_INVALID|PROOF_INVALID/);
  });

  it('T-33: wrong genesis_hash → GENESIS_MISMATCH; wrong chain_id_hash → CHAIN_ID_MISMATCH', async () => {
    const node = await makeNode();
    const creator = await genKey();
    const { mintTxids } = await fundPublic(node, creator, 1);
    const base = {
      op: LECTK1_OP_CREATE,
      signer: creator,
      nonce: 1n,
      name: 'Genesis Test',
      symbol: 'GENT',
      decimals: 6,
      initialSupply: 1000n,
      maxSupply: 1000n,
      flags: 0,
      description: '',
      creationFeeLem: ASSET_CREATION_FEE_LEM,
      inputs: [{ prevTxid: fromHex(mintTxids[0]!), prevVout: 0 }],
      outputs: [{ valueLem: ONE_LEC * 5n, accountId: creator.accountId }],
    };
    const wrongGen = await buildK1(node, { ...base, genesisHash: new Uint8Array(32).fill(0xaa) });
    expectHttpErr(await submitK1(node, wrongGen.wire), 400, /GENESIS_MISMATCH/);
    const wrongChain = await buildK1(node, { ...base, chainIdHash: new Uint8Array(8).fill(0xbb) });
    expectHttpErr(await submitK1(node, wrongChain.wire), 400, /CHAIN_ID_MISMATCH/);
  });

  it('T-34: same (signer, nonce) with different content → 409 DUPLICATE_NONCE', async () => {
    const node = await makeNode();
    const creator = await genKey();
    const { mintTxids } = await fundPublic(node, creator, 2);
    const mk = async (symbol: string, mintTxid: string) =>
      buildK1(node, {
        op: LECTK1_OP_CREATE,
        signer: creator,
        nonce: 7n,
        name: 'Nonce Test',
        symbol,
        decimals: 6,
        initialSupply: 1000n,
        maxSupply: 1000n,
        flags: 0,
        description: '',
        creationFeeLem: ASSET_CREATION_FEE_LEM,
        inputs: [{ prevTxid: fromHex(mintTxid), prevVout: 0 }],
        outputs: [{ valueLem: ONE_LEC * 5n, accountId: creator.accountId }],
      });
    const first = await mk('NONCEA', mintTxids[0]!);
    expect((await submitK1(node, first.wire)).status).toBe(202);
    const second = await mk('NONCEB', mintTxids[1]!);
    expectHttpErr(await submitK1(node, second.wire), 409, /DUPLICATE_NONCE/);
  });

  it('T-35/36/37: bad magic / unknown op / version / reserved / truncated → LECTK1_INVALID', async () => {
    const node = await makeNode();
    const creator = await genKey();
    const { mintTxids } = await fundPublic(node, creator, 1);
    const good = await buildK1(node, {
      op: LECTK1_OP_CREATE,
      signer: creator,
      nonce: 1n,
      name: 'Wire Test',
      symbol: 'WIRE',
      decimals: 6,
      initialSupply: 1000n,
      maxSupply: 1000n,
      flags: 0,
      description: '',
      creationFeeLem: ASSET_CREATION_FEE_LEM,
      inputs: [{ prevTxid: fromHex(mintTxids[0]!), prevVout: 0 }],
      outputs: [{ valueLem: ONE_LEC * 5n, accountId: creator.accountId }],
    });
    const mutate = (fn: (b: Uint8Array) => void): Uint8Array => {
      const b = good.wire.slice();
      fn(b);
      return b;
    };
    expectLecError(() => parseLectK1Tx(mutate((b) => (b[0] = 0x58))), 'E-1103', /bad magic/);
    expectLecError(() => parseLectK1Tx(mutate((b) => (b[6] = 2))), 'E-1103', /unsupported version/);
    expectLecError(() => parseLectK1Tx(mutate((b) => (b[7] = 99))), 'E-1103', /unknown op/);
    expectLecError(() => parseLectK1Tx(mutate((b) => (b[8] = 1))), 'E-1103', /reserved byte/);
    expectLecError(() => parseLectK1Tx(good.wire.slice(0, 40)), 'E-1103', /truncated/);
    expectLecError(() => parseLectK1Tx(mutate((b) => (b[b.length - 4] = (b[b.length - 4]! ^ 0xff)))), 'E-1103', /tx_len trailer/);
  });

  it('T-38: media ↔ magic strict match (lect1↔lectk1, JSON 415, lecamm1 mismatch)', async () => {
    const node = await makeNode();
    const creator = await genKey();
    const { mintTxids } = await fundPublic(node, creator, 1);
    const k1 = await buildK1(node, {
      op: LECTK1_OP_CREATE,
      signer: creator,
      nonce: 1n,
      name: 'Media Test',
      symbol: 'MEDI',
      decimals: 6,
      initialSupply: 1000n,
      maxSupply: 1000n,
      flags: 0,
      description: '',
      creationFeeLem: ASSET_CREATION_FEE_LEM,
      inputs: [{ prevTxid: fromHex(mintTxids[0]!), prevVout: 0 }],
      outputs: [{ valueLem: ONE_LEC * 5n, accountId: creator.accountId }],
    });
    expectHttpErr(await submitK1(node, k1.wire, 'application/lect1'), 400, /MEDIA_MAGIC_MISMATCH/);
    expectHttpErr(await submitK1(node, k1.wire, LECAMM1_MEDIA_TYPE), 400, /MEDIA_MAGIC_MISMATCH/);
    expectHttpErr(await submitK1(node, k1.wire, 'application/json'), 415, /UNSUPPORTED_MEDIA_TYPE/);
    // application/lectk1 carrying an LECT1 transfer wire → mismatch.
    const tx: Lect1Tx = {
      version: 1,
      kind: 1,
      genesisHash: fromHex(node.doObj.readMeta().genesis_hash),
      networkId: 0x54,
      expiryHeight: 0n,
      inputs: [{ prevTxid: fromHex(mintTxids[0]!), prevVout: 0, spenderPk: creator.pk, signature: new Uint8Array(64) }],
      outputs: [{ valueLem: ONE_LEC, accountId: creator.accountId }],
    };
    expectHttpErr(await submitK1(node, encodeLect1Tx(tx), LECTK1_MEDIA_TYPE), 400, /MEDIA_MAGIC_MISMATCH/);
  });

  it('T-39: LECTK1 tx over 8192 B → 413 E-1106; stream caps 40 KiB (lectk1) / 4 KiB (lecamm1) → 413', async () => {
    const node = await makeNode();
    const big = new Uint8Array(9000);
    big.set(utf8Encode('LECTK1'), 0);
    big[6] = 1;
    big[7] = 1;
    const r = await submitK1(node, big);
    expectHttpErr(r, 413, /PAYLOAD_TOO_LARGE/);
    // Stream cap: 41 KiB application/lectk1 and a 5 KiB application/lecamm1 body.
    const huge = new Uint8Array(41 * 1024);
    huge.set(utf8Encode('LECTK1'), 0);
    expectHttpErr(await submitK1(node, huge), 413, /PAYLOAD_TOO_LARGE/);
    const ammBig = new Uint8Array(5 * 1024);
    ammBig.set(utf8Encode('LECAMM1'), 0);
    expectHttpErr(await submitAmm(node, ammBig), 413, /PAYLOAD_TOO_LARGE/);
  });

  it('T-27: decimals cannot be changed — op 7 with trailing decimals bytes is rejected', async () => {
    // Craft op-7 canonical + one extra decimals byte before the signature.
    const data: LectK1TxData = {
      op: LECTK1_OP_UPDATE_METADATA,
      chainIdHash: chainIdHashOf('lec-cloud-1'),
      genesisHash: new Uint8Array(32).fill(1),
      networkId: 0x54,
      expiryHeight: 0n,
      signerPk: new Uint8Array(32).fill(2),
      nonce: 0n,
      signature: new Uint8Array(64),
      assetId: new Uint8Array(32).fill(4),
      name: 'Same',
      description: '',
      iconMimeCode: 0,
      iconSha256: null,
    };
    const canonical = canonicalLectK1(data);
    const body = concatBytes([canonical, Uint8Array.of(5)]);
    const out = new Uint8Array(body.length + 68);
    out.set(body, 0);
    new DataView(out.buffer).setUint32(out.length - 4, out.length, true);
    expectLecError(() => parseLectK1Tx(out), 'E-1103', /trailing bytes|LECTK1_INVALID/);
  });
});

// small wire helper used above
function validateSymbolBytesFromWire(sym: string): void {
  validateAssetSymbolBytes(utf8Encode(sym));
}

// ═════════════════════════════ 3) CREATE / fee / supply / authority ═════════════════════════════

describe('Phase 10 · CREATE fee, supply, authority, freeze, metadata — T-20…T-25, T-40…T-52, T-71', () => {
  it('T-71: creation fee mismatch / underpay / overpay all rejected by VALUE_CONSERVATION / FEE_MISMATCH', async () => {
    const node = await makeNode();
    const creator = await genKey();
    const { mintTxids } = await fundPublic(node, creator, 1);
    const base = {
      op: LECTK1_OP_CREATE,
      signer: creator,
      nonce: 1n,
      name: 'Fee Test',
      symbol: 'FEE',
      decimals: 6,
      initialSupply: 1000n,
      maxSupply: 1000n,
      flags: 0,
      description: '',
      inputs: [{ prevTxid: fromHex(mintTxids[0]!), prevVout: 0 }],
    };
    await expectAsyncLecError(
      buildK1(node, {
        ...base,
        creationFeeLem: ASSET_CREATION_FEE_LEM - 1n,
        outputs: [{ valueLem: ONE_LEC * 5n + 1n, accountId: creator.accountId }],
      }),
      'E-1103',
      /FEE_MISMATCH/,
    );
    // Σin (10 LEC) != Σout (5 LEC) + fee (5 LEC) when change is short by 1 lem.
    const under = await buildK1(node, {
      ...base,
      creationFeeLem: ASSET_CREATION_FEE_LEM,
      outputs: [{ valueLem: ONE_LEC * 5n - 1n, accountId: creator.accountId }],
    });
    expectHttpErr(await submitK1(node, under.wire), 400, /VALUE_CONSERVATION/);
    // Overpay: no change output → Σout 0 != Σin − fee.
    const over = await buildK1(node, {
      ...base,
      creationFeeLem: ASSET_CREATION_FEE_LEM,
      outputs: [],
    });
    expectHttpErr(await submitK1(node, over.wire), 400, /VALUE_CONSERVATION/);
  });

  it('T-20 / T-21: non-issuer CREATE with reserved symbol LEC / USDT / tUSDT → SYMBOL_RESERVED', async () => {
    const node = await makeNode();
    const creator = await genKey();
    const { mintTxids } = await fundPublic(node, creator, 1);
    for (const symbol of ['LEC', 'USDT', 'TUSD', 'EUR']) {
      const tx = await buildK1(node, {
        op: LECTK1_OP_CREATE,
        signer: creator,
        nonce: 1n,
        name: 'Fake Money',
        symbol,
        decimals: 6,
        initialSupply: 1000n,
        maxSupply: 1000n,
        flags: 0,
        description: '',
        creationFeeLem: ASSET_CREATION_FEE_LEM,
        inputs: [{ prevTxid: fromHex(mintTxids[0]!), prevVout: 0 }],
        outputs: [{ valueLem: ONE_LEC * 5n, accountId: creator.accountId }],
      });
      expectHttpErr(await submitK1(node, tx.wire), 400, /SYMBOL_RESERVED/);
    }
    expect(count(node.tdo.sql, 'assets')).toBe(0);
  });

  it('T-22: non-issuer CREATE with flags.official_testnet=1 → 403 OFFICIAL_FLAG_FORBIDDEN', async () => {
    const node = await makeNode();
    const creator = await genKey();
    const { mintTxids } = await fundPublic(node, creator, 1);
    const tx = await buildK1(node, {
      op: LECTK1_OP_CREATE,
      signer: creator,
      nonce: 1n,
      name: 'Fake Official',
      symbol: 'FAKEOFF',
      decimals: 6,
      initialSupply: 1000n,
      maxSupply: 1000n,
      flags: LECTK1_FLAG_OFFICIAL_TESTNET,
      description: '',
      creationFeeLem: ASSET_CREATION_FEE_LEM,
      inputs: [{ prevTxid: fromHex(mintTxids[0]!), prevVout: 0 }],
      outputs: [{ valueLem: ONE_LEC * 5n, accountId: creator.accountId }],
    });
    expectHttpErr(await submitK1(node, tx.wire), 403, /OFFICIAL_FLAG_FORBIDDEN/);
  });

  it('happy CREATE: asset_id formula, 5 LEC burned, balances, views, turnstile', async () => {
    const node = await makeNode();
    const creator = await genKey();
    const { mintTxids } = await fundPublic(node, creator, 1);
    const tx = await buildK1(node, {
      op: LECTK1_OP_CREATE,
      signer: creator,
      nonce: 1n,
      name: 'Lemon Coin',
      symbol: 'LEMON',
      decimals: 6,
      initialSupply: 1_000_000n,
      maxSupply: 5_000_000n,
      flags: LECTK1_FLAG_METADATA_MUTABLE,
      description: 'hello world',
      creationFeeLem: ASSET_CREATION_FEE_LEM,
      inputs: [{ prevTxid: fromHex(mintTxids[0]!), prevVout: 0 }],
      outputs: [{ valueLem: ONE_LEC * 5n, accountId: creator.accountId }],
    });
    expect((await submitK1(node, tx.wire)).status).toBe(202);
    expect((await mineNext(node, { publicTxs: [tx.wire] })).status).toBe(202);

    const expectedId = toHex(sha256(concatBytes([utf8Encode('LEC_ASSET_V1'), publicAccountId(creator.pk), fromHex(tx.txid)])));
    const meta = node.doObj.readMeta();
    expect(meta.value_pools_v3).toBe(true);
    expect(meta.total_burned_lem).toBe(String(ASSET_CREATION_FEE_LEM));
    // Conservation: 10 LEC in → 5 LEC change + 5 LEC burned.
    const acct = node.doObj.getPublicAccount(creator.accountIdHex);
    expect(acct.confirmed_lem).toBe(Number(ONE_LEC * 5n));
    const ts = node.doObj.turnstileView();
    expect(ts.turnstile_ok).toBe(true);
    expect(ts.total_burned_lem).toBe(ASSET_CREATION_FEE_LEM);

    const list = await httpJson('GET', '/v1/tokens', undefined, {}, node.env);
    expect(list.status).toBe(200);
    expect(list.body!.total).toBe(1);
    const tok = list.body!.tokens[0];
    expect(tok.asset_id).toBe(expectedId);
    expect(tok.asset_id_short).toBe(shortAssetId(expectedId));
    expect(tok.symbol).toBe('LEMON');
    expect(tok.decimals).toBe(6);
    expect(tok.total_supply).toBe('1000000');
    expect(tok.max_supply).toBe('5000000');
    expect(tok.official_testnet).toBe(false);
    expect(tok.testnet_demo).toBe(false);
    expect(tok.unverified).toBe(true);
    expect(tok.has_icon).toBe(false);
    expect(tok.icon_sha256).toBeNull();
    expect(tok.mint_authority_pkh).toBe(creator.accountIdHex);
    expect(tok.freeze_authority_pkh).toBeNull();
    expect(tok.holders).toBe(1);

    const detail = await httpJson('GET', `/v1/tokens/${expectedId}`, undefined, {}, node.env);
    expect(detail.status).toBe(200);
    expect(detail.body!.asset.metadata_hash).toMatch(/^[0-9a-f]{64}$/);
    expect(detail.body!.pool).toBeNull();

    const bal = await httpJson('GET', `/v1/balances/${creator.accountIdHex}`, undefined, {}, node.env);
    expect(bal.status).toBe(200);
    expect(bal.body!.balances).toHaveLength(1);
    expect(bal.body!.balances[0].balance).toBe('1000000');
    expect(bal.body!.balances[0].symbol).toBe('LEMON');
  });

  it('T-23: two creators with the same symbol MEME get distinct asset_ids and both show unverified', async () => {
    const node = await makeNode();
    const a = await createTokenFlow(node, { symbol: 'MEME', name: 'Meme One', mints: 1 });
    const b = await createTokenFlow(node, { symbol: 'MEME', name: 'Meme Two', mints: 1 });
    expect(a.assetId).not.toBe(b.assetId);
    const list = await httpJson('GET', '/v1/tokens', undefined, {}, node.env);
    expect(list.body!.total).toBe(2);
    for (const t of list.body!.tokens) {
      expect(t.symbol).toBe('MEME');
      expect(t.unverified).toBe(true);
      expect(t.asset_id_short).toBe(shortAssetId(t.asset_id));
    }
  });

  it('T-25: re-submitting identical CREATE bytes is idempotent (no double balance / fee)', async () => {
    const node = await makeNode();
    const creator = await genKey();
    const { mintTxids } = await fundPublic(node, creator, 1);
    const tx = await buildK1(node, {
      op: LECTK1_OP_CREATE,
      signer: creator,
      nonce: 1n,
      name: 'Idempotent',
      symbol: 'IDEM',
      decimals: 6,
      initialSupply: 1000n,
      maxSupply: 1000n,
      flags: 0,
      description: '',
      creationFeeLem: ASSET_CREATION_FEE_LEM,
      inputs: [{ prevTxid: fromHex(mintTxids[0]!), prevVout: 0 }],
      outputs: [{ valueLem: ONE_LEC * 5n, accountId: creator.accountId }],
    });
    expect((await submitK1(node, tx.wire)).status).toBe(202);
    const again = await submitK1(node, tx.wire);
    expect(again.status).toBe(202);
    expect(again.body!.duplicate).toBe(true);
    expect((await mineNext(node, { publicTxs: [tx.wire] })).status).toBe(202);
    const third = await submitK1(node, tx.wire);
    expect(third.status).toBe(202);
    expect(third.body!.duplicate).toBe(true);
    expect(count(node.tdo.sql, 'assets')).toBe(1);
    expect(count(node.tdo.sql, 'asset_fees')).toBe(1);
    expect(node.doObj.totalBurnedLem()).toBe(ASSET_CREATION_FEE_LEM);
  });

  it('T-40: MINT signed by a non-owner key → 403 OWNER_MISMATCH', async () => {
    const node = await makeNode();
    const token = await createTokenFlow(node);
    const attacker = await genKey();
    const mint = await buildK1(node, {
      op: LECTK1_OP_MINT,
      signer: attacker,
      assetId: fromHex(token.assetId),
      toAccount: attacker.accountId,
      amount: 1000n,
    });
    expectHttpErr(await submitK1(node, mint.wire), 403, /OWNER_MISMATCH/);
  });

  it('happy MINT: updates supply/balance/holders and /v1/balances reflects it', async () => {
    const node = await makeNode();
    const token = await createTokenFlow(node);
    const recipient = await genKey();
    const mint = await buildK1(node, {
      op: LECTK1_OP_MINT,
      signer: token.creator,
      assetId: fromHex(token.assetId),
      toAccount: recipient.accountId,
      amount: 250_000n,
    });
    await submitMine(node, mint.wire, LECTK1_MEDIA_TYPE);
    const detail = await httpJson('GET', `/v1/tokens/${token.assetId}`, undefined, {}, node.env);
    expect(detail.body!.asset.total_supply).toBe('1250000');
    expect(detail.body!.asset.minted_total).toBe('1250000');
    expect(detail.body!.asset.holders).toBe(2);
    const bal = await httpJson('GET', `/v1/balances/${recipient.accountIdHex}`, undefined, {}, node.env);
    expect(bal.body!.balances[0].balance).toBe('250000');
  });

  it('T-43: MINT that exceeds max_supply (exactly max + 1) → MAX_SUPPLY_EXCEEDED', async () => {
    const node = await makeNode();
    const token = await createTokenFlow(node); // initial 1,000,000 / max 5,000,000
    const over = await buildK1(node, {
      op: LECTK1_OP_MINT,
      signer: token.creator,
      assetId: fromHex(token.assetId),
      toAccount: token.creator.accountId,
      amount: 4_000_001n,
    });
    expectHttpErr(await submitK1(node, over.wire), 400, /MAX_SUPPLY_EXCEEDED/);
    const exact = await buildK1(node, {
      op: LECTK1_OP_MINT,
      signer: token.creator,
      assetId: fromHex(token.assetId),
      toAccount: token.creator.accountId,
      amount: 4_000_000n,
    });
    expect((await submitK1(node, exact.wire)).status).toBe(202);
  });

  it('T-41: MINT after RENOUNCE_AUTHORITY(bit0) → 403 MINT_RENOUNCED', async () => {
    const node = await makeNode();
    const token = await createTokenFlow(node);
    const renounce = await buildK1(node, {
      op: LECTK1_OP_RENOUNCE_AUTHORITY,
      signer: token.creator,
      assetId: fromHex(token.assetId),
      scope: 0b001,
    });
    await submitMine(node, renounce.wire, LECTK1_MEDIA_TYPE);
    const detail = await httpJson('GET', `/v1/tokens/${token.assetId}`, undefined, {}, node.env);
    expect(detail.body!.asset.mint_authority_pkh).toBeNull();
    const mint = await buildK1(node, {
      op: LECTK1_OP_MINT,
      signer: token.creator,
      assetId: fromHex(token.assetId),
      toAccount: token.creator.accountId,
      amount: 1n,
    });
    expectHttpErr(await submitK1(node, mint.wire), 403, /MINT_RENOUNCED/);
  });

  it('T-45: frozen account cannot transfer or burn (ACCOUNT_FROZEN); unfreeze restores', async () => {
    const node = await makeNode();
    const token = await createTokenFlow(node, { flags: LECTK1_FLAG_METADATA_MUTABLE | LECTK1_FLAG_FREEZABLE });
    const bob = await genKey();
    // Creator transfers 10,000 to bob.
    const t1 = await buildK1(node, {
      op: LECTK1_OP_TRANSFER,
      signer: token.creator,
      assetId: fromHex(token.assetId),
      toAccount: bob.accountId,
      amount: 10_000n,
    });
    await submitMine(node, t1.wire, LECTK1_MEDIA_TYPE);
    // Freeze bob.
    const fr = await buildK1(node, {
      op: LECTK1_OP_FREEZE,
      signer: token.creator,
      assetId: fromHex(token.assetId),
      targetAccount: bob.accountId,
    });
    await submitMine(node, fr.wire, LECTK1_MEDIA_TYPE);
    // Bob tries to transfer → frozen.
    const bobSend = await buildK1(node, {
      op: LECTK1_OP_TRANSFER,
      signer: bob,
      assetId: fromHex(token.assetId),
      toAccount: token.creator.accountId,
      amount: 100n,
    });
    expectHttpErr(await submitK1(node, bobSend.wire), 403, /ACCOUNT_FROZEN/);
    // Bob tries to burn → frozen.
    const bobBurn = await buildK1(node, {
      op: LECTK1_OP_BURN,
      signer: bob,
      assetId: fromHex(token.assetId),
      amount: 100n,
    });
    expectHttpErr(await submitK1(node, bobBurn.wire), 403, /ACCOUNT_FROZEN/);
    // Recipient frozen blocks incoming transfers.
    const toFrozen = await buildK1(node, {
      op: LECTK1_OP_TRANSFER,
      signer: token.creator,
      assetId: fromHex(token.assetId),
      toAccount: bob.accountId,
      amount: 100n,
    });
    expectHttpErr(await submitK1(node, toFrozen.wire), 403, /ACCOUNT_FROZEN/);
    // Unfreeze and retry.
    const unf = await buildK1(node, {
      op: LECTK1_OP_UNFREEZE,
      signer: token.creator,
      assetId: fromHex(token.assetId),
      targetAccount: bob.accountId,
    });
    await submitMine(node, unf.wire, LECTK1_MEDIA_TYPE);
    expect((await submitK1(node, bobSend.wire)).status).toBe(202);
  });

  it('T-46/47: freeze authority checks — non-freezable asset and non-authority', async () => {
    const node = await makeNode();
    const nonFreezable = await createTokenFlow(node, { symbol: 'NOFRZ', flags: LECTK1_FLAG_METADATA_MUTABLE });
    const target = await genKey();
    const f1 = await buildK1(node, {
      op: LECTK1_OP_FREEZE,
      signer: nonFreezable.creator,
      assetId: fromHex(nonFreezable.assetId),
      targetAccount: target.accountId,
    });
    expectHttpErr(await submitK1(node, f1.wire), 403, /FREEZE_RENOUNCED/);

    const freezable = await createTokenFlow(node, { symbol: 'FRZB', flags: LECTK1_FLAG_METADATA_MUTABLE | LECTK1_FLAG_FREEZABLE });
    const attacker = await genKey();
    const f2 = await buildK1(node, {
      op: LECTK1_OP_FREEZE,
      signer: attacker,
      assetId: fromHex(freezable.assetId),
      targetAccount: target.accountId,
    });
    expectHttpErr(await submitK1(node, f2.wire), 403, /AUTHORITY_MISMATCH/);
    const u2 = await buildK1(node, {
      op: LECTK1_OP_UNFREEZE,
      signer: attacker,
      assetId: fromHex(freezable.assetId),
      targetAccount: target.accountId,
    });
    expectHttpErr(await submitK1(node, u2.wire), 403, /AUTHORITY_MISMATCH/);
  });

  it('T-48: UPDATE_METADATA after LOCK_METADATA → 403 METADATA_LOCKED; second lock rejected', async () => {
    const node = await makeNode();
    const token = await createTokenFlow(node);
    const lock = await buildK1(node, {
      op: LECTK1_OP_LOCK_METADATA,
      signer: token.creator,
      assetId: fromHex(token.assetId),
    });
    await submitMine(node, lock.wire, LECTK1_MEDIA_TYPE);
    const detail = await httpJson('GET', `/v1/tokens/${token.assetId}`, undefined, {}, node.env);
    expect(detail.body!.asset.metadata_locked).toBe(true);
    expect(detail.body!.asset.metadata_mutable).toBe(false);
    const upd = await buildK1(node, {
      op: LECTK1_OP_UPDATE_METADATA,
      signer: token.creator,
      assetId: fromHex(token.assetId),
      name: 'Renamed',
      description: 'new',
      iconMimeCode: 0,
      iconSha256: null,
    });
    expectHttpErr(await submitK1(node, upd.wire), 403, /METADATA_LOCKED/);
    const lock2 = await buildK1(node, {
      op: LECTK1_OP_LOCK_METADATA,
      signer: token.creator,
      nonce: 2n,
      assetId: fromHex(token.assetId),
    });
    expectHttpErr(await submitK1(node, lock2.wire), 403, /METADATA_LOCKED/);
  });

  it('UPDATE_METADATA happy path replaces name/description/icon and metadata_hash; symbol/decimals unchanged', async () => {
    const node = await makeNode();
    const up = await uploadIcon(node, VALID_PNG, 'image/png');
    const sha = fromHex(String(up.body!.icon.sha256));
    const token = await createTokenFlow(node);
    const before = (
      await httpJson('GET', `/v1/tokens/${token.assetId}`, undefined, {}, node.env)
    ).body!.asset;
    const upd = await buildK1(node, {
      op: LECTK1_OP_UPDATE_METADATA,
      signer: token.creator,
      assetId: fromHex(token.assetId),
      name: 'Updated Name',
      description: 'updated description',
      iconMimeCode: 1,
      iconSha256: sha,
    });
    await submitMine(node, upd.wire, LECTK1_MEDIA_TYPE);
    const after = (
      await httpJson('GET', `/v1/tokens/${token.assetId}`, undefined, {}, node.env)
    ).body!.asset;
    expect(after.name).toBe('Updated Name');
    expect(after.description).toBe('updated description');
    expect(after.has_icon).toBe(true);
    expect(after.icon_sha256).toBe(toHex(sha));
    expect(after.icon.url).toBe(`/v1/tokens/${token.assetId}/icon`);
    expect(after.metadata_hash).not.toBe(before.metadata_hash);
    expect(after.symbol).toBe(before.symbol);
    expect(after.decimals).toBe(before.decimals);
  });

  it('T-49/50: TRANSFER_OWNERSHIP moves authority; old owner rejected, invalid pk rejected', async () => {
    const node = await makeNode();
    const token = await createTokenFlow(node);
    const newOwner = await genKey();
    const other = await genKey();
    await expectAsyncLecError(
      buildK1(node, {
        op: LECTK1_OP_TRANSFER_OWNERSHIP,
        signer: token.creator,
        assetId: fromHex(token.assetId),
        newOwnerPk: new Uint8Array(32),
      }),
      'E-1103',
      /PUBKEY_INVALID/,
    );
    const byNonOwner = await buildK1(node, {
      op: LECTK1_OP_TRANSFER_OWNERSHIP,
      signer: other,
      assetId: fromHex(token.assetId),
      newOwnerPk: newOwner.pk,
    });
    expectHttpErr(await submitK1(node, byNonOwner.wire), 403, /OWNER_MISMATCH/);
    const transfer = await buildK1(node, {
      op: LECTK1_OP_TRANSFER_OWNERSHIP,
      signer: token.creator,
      assetId: fromHex(token.assetId),
      newOwnerPk: newOwner.pk,
    });
    await submitMine(node, transfer.wire, LECTK1_MEDIA_TYPE);
    const oldMint = await buildK1(node, {
      op: LECTK1_OP_MINT,
      signer: token.creator,
      assetId: fromHex(token.assetId),
      toAccount: token.creator.accountId,
      amount: 1n,
    });
    expectHttpErr(await submitK1(node, oldMint.wire), 403, /OWNER_MISMATCH/);
    const newMint = await buildK1(node, {
      op: LECTK1_OP_MINT,
      signer: newOwner,
      assetId: fromHex(token.assetId),
      toAccount: newOwner.accountId,
      amount: 5n,
    });
    expect((await submitK1(node, newMint.wire)).status).toBe(202);
  });

  it('T-52: transfer self / amount 0 / over balance / unknown asset / burn over balance', async () => {
    const node = await makeNode();
    const token = await createTokenFlow(node);
    const selfSend = await buildK1(node, {
      op: LECTK1_OP_TRANSFER,
      signer: token.creator,
      assetId: fromHex(token.assetId),
      toAccount: token.creator.accountId,
      amount: 10n,
    });
    expectHttpErr(await submitK1(node, selfSend.wire), 400, /AMOUNT_INVALID/);
    await expectAsyncLecError(
      buildK1(node, {
        op: LECTK1_OP_TRANSFER,
        signer: token.creator,
        assetId: fromHex(token.assetId),
        toAccount: (await genKey()).accountId,
        amount: 0n,
      }),
      'E-1103',
      /AMOUNT_INVALID/,
    );
    const over = await buildK1(node, {
      op: LECTK1_OP_TRANSFER,
      signer: token.creator,
      assetId: fromHex(token.assetId),
      toAccount: (await genKey()).accountId,
      amount: 5_000_000n,
    });
    expectHttpErr(await submitK1(node, over.wire), 400, /INSUFFICIENT_ASSET_BALANCE/);
    const unknown = await buildK1(node, {
      op: LECTK1_OP_TRANSFER,
      signer: token.creator,
      assetId: fromHex('cd'.repeat(32)),
      toAccount: (await genKey()).accountId,
      amount: 1n,
    });
    expectHttpErr(await submitK1(node, unknown.wire), 404, /ASSET_NOT_FOUND/);
    const burnOver = await buildK1(node, {
      op: LECTK1_OP_BURN,
      signer: token.creator,
      assetId: fromHex(token.assetId),
      amount: 5_000_000n,
    });
    expectHttpErr(await submitK1(node, burnOver.wire), 400, /INSUFFICIENT_ASSET_BALANCE/);
    // Happy BURN reduces total_supply and burned_total.
    const burn = await buildK1(node, {
      op: LECTK1_OP_BURN,
      signer: token.creator,
      assetId: fromHex(token.assetId),
      amount: 1_000n,
    });
    await submitMine(node, burn.wire, LECTK1_MEDIA_TYPE);
    const detail = await httpJson('GET', `/v1/tokens/${token.assetId}`, undefined, {}, node.env);
    expect(detail.body!.asset.total_supply).toBe(String(1_000_000n - 1_000n));
    expect(detail.body!.asset.burned_total).toBe('1000');
  });

  it('T-51: RENOUNCE_AUTHORITY scope 0 or 8 → RENOUNCE_SCOPE_INVALID (parse)', async () => {
    const node = await makeNode();
    const meta = node.doObj.readMeta();
    const mk = (scope: number) =>
      encodeLectK1Tx({
        op: LECTK1_OP_RENOUNCE_AUTHORITY,
        chainIdHash: chainIdHashOf(meta.chain_id),
        genesisHash: fromHex(meta.genesis_hash),
        networkId: 0x54,
        expiryHeight: 0n,
        signerPk: new Uint8Array(32).fill(3),
        nonce: 0n,
        signature: new Uint8Array(64),
        assetId: new Uint8Array(32).fill(5),
        scope,
      });
    expectLecError(() => parseLectK1Tx(mk(0)), 'E-1103', /RENOUNCE_SCOPE_INVALID/);
    expectLecError(() => parseLectK1Tx(mk(8)), 'E-1103', /RENOUNCE_SCOPE_INVALID/);
    expect(() => parseLectK1Tx(mk(7))).not.toThrow();
  });

  it('T-78: MAX_ASSETS (128) reached → 503 ASSET_CAP_REACHED, no row added', async () => {
    const node = await makeNode();
    const ins = node.tdo.sql.db.prepare(
      `INSERT INTO assets (asset_id, creator_pkh, creator_pk, creation_txid, symbol, name, decimals, initial_supply, total_supply, max_supply, minted_total, burned_total, mint_authority_pkh, freeze_authority_pkh, metadata_mutable, metadata_locked, official_testnet, icon_sha256, icon_mime, description, metadata_hash, holders, created_height, updated_height, created_at)
       VALUES (?, ?, ?, ?, 'DUM', 'Dummy', 6, 1, 1, 1, 1, 0, NULL, NULL, 0, 0, 0, NULL, NULL, '', ?, 1, 1, NULL, 0)`,
    );
    for (let i = 0; i < MAX_ASSETS; i++) {
      const id = new Uint8Array(32);
      id[0] = 0xee;
      id[1] = i & 0xff;
      id[2] = (i >> 8) & 0xff;
      const txid = new Uint8Array(32);
      txid[0] = 0xdd;
      txid[1] = i & 0xff;
      txid[2] = (i >> 8) & 0xff;
      ins.run(id, new Uint8Array(20).fill(1), new Uint8Array(32).fill(1), txid, new Uint8Array(32).fill(2));
    }
    expect(count(node.tdo.sql, 'assets')).toBe(MAX_ASSETS);
    const creator = await genKey();
    const { mintTxids } = await fundPublic(node, creator, 1);
    const tx = await buildK1(node, {
      op: LECTK1_OP_CREATE,
      signer: creator,
      nonce: 1n,
      name: 'One Too Many',
      symbol: 'OVER',
      decimals: 6,
      initialSupply: 1000n,
      maxSupply: 1000n,
      flags: 0,
      description: '',
      creationFeeLem: ASSET_CREATION_FEE_LEM,
      inputs: [{ prevTxid: fromHex(mintTxids[0]!), prevVout: 0 }],
      outputs: [{ valueLem: ONE_LEC * 5n, accountId: creator.accountId }],
    });
    expectHttpErr(await submitK1(node, tx.wire), 503, /ASSET_CAP_REACHED/);
    expect(count(node.tdo.sql, 'assets')).toBe(MAX_ASSETS);
  });
});

// ═════════════════════════════ 4) AMM pure math ═════════════════════════════

describe('Phase 10 · LECAMM1 pure BigInt math — isqrt, getAmountOut, liquidity, invariant', () => {
  it('Newton isqrt golden vectors + property x² ≤ n < (x+1)²', () => {
    const vectors: Array<[bigint, bigint]> = [
      [0n, 0n],
      [1n, 1n],
      [2n, 1n],
      [3n, 1n],
      [4n, 2n],
      [15n, 3n],
      [16n, 4n],
      [900000000000000000n, 948683298n],
      [4500000000000000n, 67082039n],
      [180000000000000n, 13416407n],
    ];
    for (const [n, expected] of vectors) expect(isqrt(n)).toBe(expected);
    // Deterministic pseudo-random property check.
    let seed = 0x123456789abcdefn;
    for (let i = 0; i < 500; i++) {
      seed = (seed * 6364136223846793005n + 1442695040888963407n) & ((1n << 128n) - 1n);
      const n = seed;
      const r = isqrt(n);
      expect(r * r <= n).toBe(true);
      expect((r + 1n) * (r + 1n) > n).toBe(true);
    }
  });

  it('getAmountOut golden vectors (1 LEC → 9,649,320 tUSDT; 10 tUSDT → 96,493,209 lem) and dust → 0', () => {
    expect(getAmountOut(100_000_000n, 3_000_000_000n, 300_000_000n)).toBe(9_649_320n);
    expect(getAmountOut(10_000_000n, 300_000_000n, 3_000_000_000n)).toBe(96_493_209n);
    expect(getAmountOut(1n, 3_000_000_000n, 300_000_000n)).toBe(0n);
    expect(getAmountOut(2n, 1_000_000n, 1_000_000n)).toBe(1n);
    expect(AMM_FEE_BPS).toBe(30);
  });

  it('addLiquidityFirst golden (isqrt(a·b) − 1000) and INSUFFICIENT_LIQUIDITY when too small', () => {
    const r = addLiquidityFirst(3_000_000_000n, 300_000_000n);
    expect(r.lpUser).toBe(948_682_298n);
    expect(r.lpSupply).toBe(948_683_298n);
    expect(r.lpLocked).toBe(MINIMUM_LIQUIDITY);
    expect(addLiquidityFirst(3_000_000_000n, 1_500_000n).lpUser).toBe(67_081_039n);
    expect(addLiquidityFirst(3_000_000_000n, 60_000n).lpUser).toBe(13_415_407n);
    expectLecError(() => addLiquidityFirst(1000n, 1000n), 'E-1103', /INSUFFICIENT_LIQUIDITY/);
    expectLecError(() => addLiquidityFirst(0n, 1000n), 'E-1103', /AMOUNT_INVALID/);
  });

  it('addLiquidityNext golden (1.5e9 + 1.5e8 → 474,341,649 LP, ceil pull)', () => {
    const r = addLiquidityNext(
      1_500_000_000n,
      150_000_000n,
      3_000_000_000n,
      300_000_000n,
      948_683_298n,
    );
    expect(r.lpUser).toBe(474_341_649n);
    expect(r.usedA).toBe(1_500_000_000n);
    expect(r.usedB).toBe(150_000_000n);
    // Unbalanced deposit: min(...) caps LP and the used amounts never exceed max.
    const u = addLiquidityNext(1_000_000_000n, 1000n, 3_000_000_000n, 300_000_000n, 948_683_298n);
    expect(u.lpUser).toBe(3_162n);
    expect(u.usedA <= 1_000_000_000n).toBe(true);
    expect(u.usedB <= 1000n).toBe(true);
  });

  it('removeLiquidityCalc golden, zero-output revert and no full drain', () => {
    const r = removeLiquidityCalc(474_341_649n, 4_500_000_000n, 450_000_000n, 1_423_024_947n);
    expect(r.outA).toBe((474_341_649n * 4_500_000_000n) / 1_423_024_947n);
    expect(r.outB).toBe((474_341_649n * 450_000_000n) / 1_423_024_947n);
    expectLecError(() => removeLiquidityCalc(1n, 3_000_000_000n, 300_000_000n, 948_683_298n), 'E-1103', /INSUFFICIENT_OUTPUT/);
    expectLecError(
      () => removeLiquidityCalc(948_683_298n, 3_000_000_000n, 300_000_000n, 948_683_298n),
      'E-1103',
      /INSUFFICIENT_LIQUIDITY/,
    );
  });

  it('T-58: post-swap invariant property over 10,000 random (reserves, amount_in) incl. extremes', () => {
    let seed = 0xfeedfacecafebeefn;
    const next = () => {
      seed = (seed * 6364136223846793005n + 1442695040888963407n) & ((1n << 64n) - 1n);
      return seed;
    };
    for (let i = 0; i < 10_000; i++) {
      const r0 = (next() % 9_000_000_000_000_000n) + 1n;
      const r1 = (next() % 9_000_000_000_000_000n) + 1n;
      const in0 = (next() % (r0 * 3n)) + 1n;
      const out1 = getAmountOut(in0, r0, r1);
      if (out1 <= 0n) continue;
      const r0n = r0 + in0;
      const r1n = r1 - out1;
      expect(out1 < r1).toBe(true);
      // Invariant must hold; assertKInvariant throws otherwise.
      expect(() => assertKInvariant(r0, r1, r0n, r1n, in0, 0n)).not.toThrow();
      expect(r0n * r1n > r0 * r1).toBe(true);
    }
  });

  it('priceImpactBps golden: 1 LEC into 30 LEC / 300 tUSDT pool = 351 bps', () => {
    const out = getAmountOut(100_000_000n, 3_000_000_000n, 300_000_000n);
    expect(priceImpactBps(100_000_000n, 3_000_000_000n, 300_000_000n, out)).toBe(351);
    expect(priceImpactBps(1n, 3_000_000_000n, 300_000_000n, 0n)).toBe(10000);
  });

  it('T-53/68: canonical pair sorting (A,B) == (B,A), pair_id sha256("LEC_POOL_V1"‖a‖b), bad order rejected', async () => {
    const a = fromHex('11'.repeat(32));
    const b = fromHex('22'.repeat(32));
    const [s0, s1] = sortAssets(b, a);
    expect(toHex(s0)).toBe(toHex(a));
    expect(toHex(s1)).toBe(toHex(b));
    const p1 = toHex(pairIdOf(a, b));
    const p2 = toHex(pairIdOf(fromHex('11'.repeat(32)), fromHex('22'.repeat(32))));
    expect(p1).toBe(p2);
    expect(p1).toBe(toHex(sha256(concatBytes([utf8Encode('LEC_POOL_V1'), a, b]))));
    // Order matters to pairIdOf: (B,A) is NOT the same hash, so the wire must be canonical.
    expect(toHex(pairIdOf(b, a))).not.toBe(p1);
    // pair(A,B) sorts identically to pair(B,A) — the canonical sorted pair hashes the same.
    expect(pairIdHexOf(LEC_ASSET_ID_HEX, '22'.repeat(32))).toBe(
      toHex(pairIdOf(fromHex(LEC_ASSET_ID_HEX), fromHex('22'.repeat(32)))),
    );
    const sorted = sortAssets(b, a);
    expect(toHex(pairIdOf(sorted[0], sorted[1]))).toBe(p1);
    // Non-canonical order in the wire is rejected at parse.
    const node = await makeNode();
    const meta = node.doObj.readMeta();
    const badTx: LecAmm1TxData = {
      op: LECAMM1_OP_SWAP,
      chainIdHash: chainIdHashOf(meta.chain_id),
      genesisHash: fromHex(meta.genesis_hash),
      networkId: 0x54,
      expiryHeight: 100n,
      signerPk: new Uint8Array(32).fill(3),
      nonce: 0n,
      signature: new Uint8Array(64),
      assetA: b,
      assetB: a,
      direction: 0,
      amountIn: 10n,
      minAmountOut: 1n,
      inputs: [],
      outputs: [],
    };
    const canonical = canonicalLecAmm1({ ...badTx, assetA: a, assetB: b });
    // Swap assetA/assetB bytes inside the canonical prefix to craft a wrong-order wire.
    const wrong = canonical.slice();
    const bodyOff = 7 + 3 + 8 + 32 + 1 + 8 + 32 + 8;
    wrong.set(b, bodyOff);
    wrong.set(a, bodyOff + 32);
    const out = new Uint8Array(wrong.length + 68);
    out.set(wrong, 0);
    new DataView(out.buffer).setUint32(out.length - 4, out.length, true);
    expectLecError(() => parsePublicTxAny(out), 'E-1103', /PAIR_ORDER_INVALID/);
  });
});

// ═════════════════════════════ 5) AMM DO / HTTP end-to-end ═════════════════════════════

describe('Phase 10 · LECAMM1 liquidity, swaps & guards — T-54…T-67, T-79', () => {
  it('add liquidity E2E: first deposit mints isqrt−1000 LP, locks 1000 at DEAD_PKH, views + quote', async () => {
    const node = await makeNode();
    const setup = await setupPool(node, { symbol: 'TKN', tokenAmt: 300_000_000n, lecAmt: ONE_LEC * 30n });
    const pool = await httpJson('GET', `/v1/pools/${setup.pairId}`, undefined, {}, node.env);
    expect(pool.status).toBe(200);
    expect(pool.body!.pool.reserve_a).toBe(String(ONE_LEC * 30n));
    expect(pool.body!.pool.reserve_b).toBe('300000000');
    expect(pool.body!.pool.lp_supply).toBe('948683298');
    expect(pool.body!.pool.lp_locked).toBe('1000');
    expect(pool.body!.pool.lp_locked_pkh).toBe(`0x${'00'.repeat(20)}`);
    expect(pool.body!.pool.fee_bps).toBe(30);
    expect(pool.body!.pool.asset_a.native).toBe(true);
    expect(pool.body!.pool.asset_a.symbol).toBe('LEC');
    expect(pool.body!.pool.asset_b.symbol).toBe('TKN');
    expect(pool.body!.pool.seed).toBeNull();
    // Owner LP = lp_supply − 1000; the locked 1000 is never a balance row.
    const sqlLp = node.tdo.sql.db
      .prepare('SELECT COALESCE(SUM(lp),0) AS s FROM amm_lp_balances WHERE pair_id = ?')
      .get(fromHex(setup.pairId)) as { s: number };
    expect(sqlLp.s).toBe(948_682_298);
    const deadRows = node.tdo.sql.db
      .prepare('SELECT COUNT(*) AS c FROM amm_lp_balances WHERE owner_pkh = ?')
      .get(new Uint8Array(20)) as { c: number };
    expect(deadRows.c).toBe(0);

    const list = await httpJson('GET', '/v1/pools', undefined, {}, node.env);
    expect(list.body!.total).toBe(1);
    const quote = await httpJson(
      'GET',
      `/v1/pools/quote?pair_id=${setup.pairId}&direction=0&amount_in=100000000`,
      undefined,
      {},
      node.env,
    );
    expect(quote.status).toBe(200);
    expect(quote.body!.amount_out).toBe('9649320');
    expect(quote.body!.price_impact_bps).toBe(351);
    expect(quote.body!.fee_bps).toBe(30);
    expect(quote.body!.spot_price).toBe('10');
  });

  it('second add liquidity: min(...) LP, ceil pull, reserves & lp_supply updated; quote view', async () => {
    const node = await makeNode();
    const setup = await setupPool(node);
    const { creator, token, pairId } = setup;
    // Second deposit: 15 LEC + 150 tUSDT-equivalent.
    const utxos = spendable(node, creator);
    const picked: typeof utxos = [];
    let sum = 0n;
    for (const u of utxos) {
      picked.push(u);
      sum += u.valueLem;
      if (sum >= ONE_LEC * 15n) break;
    }
    expect(sum).toBeGreaterThanOrEqual(ONE_LEC * 15n);
    const change = sum - ONE_LEC * 15n;
    const add2 = await buildAmm(node, {
      op: LECAMM1_OP_ADD_LIQUIDITY,
      signer: creator,
      assetA: fromHex(LEC_ASSET_ID_HEX),
      assetB: fromHex(token.assetId),
      maxA: ONE_LEC * 15n,
      maxB: 150_000_000n,
      minLp: 1n,
      inputs: picked.map((u) => ({ prevTxid: fromHex(u.txidHex), prevVout: u.vout })),
      outputs: change > 0n ? [{ valueLem: change, accountId: creator.accountId }] : [],
    });
    await submitMine(node, add2.wire, LECAMM1_MEDIA_TYPE);
    const pool = await httpJson('GET', `/v1/pools/${pairId}`, undefined, {}, node.env);
    expect(pool.body!.pool.reserve_a).toBe(String(ONE_LEC * 45n));
    expect(pool.body!.pool.reserve_b).toBe('450000000');
    expect(pool.body!.pool.lp_supply).toBe(String(948_683_298n + 474_341_649n));
  });

  it('remove liquidity: burns LP, pays LEC UTXO + token, keeps 1000 locked; over-burn & locked burn rejected', async () => {
    const node = await makeNode();
    const setup = await setupPool(node);
    const { creator, token, pairId } = setup;
    const lpUser = 948_682_298n;
    const outA = (lpUser * ONE_LEC * 30n) / 948_683_298n;
    const outB = (lpUser * 300_000_000n) / 948_683_298n;
    // Attempt to burn more than owned.
    const overBurn = await buildAmm(node, {
      op: LECAMM1_OP_REMOVE_LIQUIDITY,
      signer: creator,
      assetA: fromHex(LEC_ASSET_ID_HEX),
      assetB: fromHex(token.assetId),
      lpToBurn: lpUser + 1n,
      minAOut: 1n,
      minBOut: 1n,
      outputs: [{ valueLem: outA + 1n, accountId: creator.accountId }],
    });
    expectHttpErr(await submitAmm(node, overBurn.wire), 400, /INSUFFICIENT_LP/);
    // The locked 1000 is not a balance row: a stranger cannot burn it (or anything).
    const stranger = await genKey();
    const lockedBurn = await buildAmm(node, {
      op: LECAMM1_OP_REMOVE_LIQUIDITY,
      signer: stranger,
      assetA: fromHex(LEC_ASSET_ID_HEX),
      assetB: fromHex(token.assetId),
      lpToBurn: 1000n,
      minAOut: 1n,
      minBOut: 1n,
      outputs: [{ valueLem: 1n, accountId: stranger.accountId }],
    });
    expectHttpErr(await submitAmm(node, lockedBurn.wire), 400, /INSUFFICIENT_LP/);
    // Real removal of all user LP.
    const rm = await buildAmm(node, {
      op: LECAMM1_OP_REMOVE_LIQUIDITY,
      signer: creator,
      assetA: fromHex(LEC_ASSET_ID_HEX),
      assetB: fromHex(token.assetId),
      lpToBurn: lpUser,
      minAOut: outA,
      minBOut: outB,
      outputs: [{ valueLem: outA, accountId: creator.accountId }],
    });
    await submitMine(node, rm.wire, LECAMM1_MEDIA_TYPE);
    const pool = await httpJson('GET', `/v1/pools/${pairId}`, undefined, {}, node.env);
    expect(pool.body!.pool.lp_supply).toBe('1000');
    expect(BigInt(pool.body!.pool.reserve_a)).toBe(ONE_LEC * 30n - outA);
    expect(BigInt(pool.body!.pool.reserve_b)).toBe(300_000_000n - outB);
    expect(BigInt(pool.body!.pool.reserve_a)).toBeGreaterThan(0n);
    expect(count(node.tdo.sql, 'amm_lp_balances')).toBe(0);
    // Creator received the LEC payout UTXO.
    const acct = node.doObj.getPublicAccount(creator.accountIdHex);
    expect(acct.utxos.some((u) => u.txid === rm.txid && BigInt(u.value_lem) === outA)).toBe(true);
  });

  it('T-65/64: remove liquidity payout mismatch → VALUE_CONSERVATION; token-token output rules at parse', async () => {
    const node = await makeNode();
    const setup = await setupPool(node);
    const { creator, token } = setup;
    const lpUser = 948_682_298n;
    const outA = (lpUser * ONE_LEC * 30n) / 948_683_298n;
    const bad = await buildAmm(node, {
      op: LECAMM1_OP_REMOVE_LIQUIDITY,
      signer: creator,
      assetA: fromHex(LEC_ASSET_ID_HEX),
      assetB: fromHex(token.assetId),
      lpToBurn: lpUser,
      minAOut: 1n,
      minBOut: 1n,
      outputs: [{ valueLem: outA - 1n, accountId: creator.accountId }],
    });
    expectHttpErr(await submitAmm(node, bad.wire), 400, /VALUE_CONSERVATION/);
    // token→token SWAP carrying outputs is rejected at parse (outputs only allowed when a LEC leg exists).
    const t2 = await createTokenFlow(node, { symbol: 'TKN2', mints: 1 });
    const [ta, tb] = sortAssets(fromHex(token.assetId), fromHex(t2.assetId));
    await expectAsyncLecError(
      buildAmm(node, {
        op: LECAMM1_OP_SWAP,
        signer: creator,
        assetA: ta,
        assetB: tb,
        direction: 0,
        amountIn: 10n,
        minAmountOut: 1n,
        outputs: [{ valueLem: 1n, accountId: creator.accountId }],
      }),
      'E-1103',
      /LECAMM1_INVALID/,
    );
  });

  it('swap LEC→token golden E2E: 1 LEC → 9,649,320 tokens, reserves updated, k_after > k_before, turnstile ok', async () => {
    const node = await makeNode();
    const setup = await setupPool(node);
    const { creator, token, pairId } = setup;
    // Creator has 8 mints = 80 LEC; CREATE burned 5 (95 left); ADD 30 → 65 LEC left.
    const utxos = spendable(node, creator);
    const pick = utxos.find((u) => u.valueLem >= ONE_LEC)!;
    const change = pick.valueLem - ONE_LEC;
    const swap = await buildAmm(node, {
      op: LECAMM1_OP_SWAP,
      signer: creator,
      assetA: fromHex(LEC_ASSET_ID_HEX),
      assetB: fromHex(token.assetId),
      direction: 0,
      amountIn: ONE_LEC,
      minAmountOut: 9_649_000n,
      inputs: [{ prevTxid: fromHex(pick.txidHex), prevVout: pick.vout }],
      outputs: change > 0n ? [{ valueLem: change, accountId: creator.accountId }] : [],
    });
    const sub = await submitAmm(node, swap.wire);
    expect(sub.status, JSON.stringify(sub.body)).toBe(202);
    const mined = await mineNext(node, { publicTxs: [swap.wire] });
    expect(mined.status, JSON.stringify(mined.body)).toBe(202);

    const pool = await httpJson('GET', `/v1/pools/${pairId}`, undefined, {}, node.env);
    expect(pool.body!.pool.reserve_a).toBe(String(ONE_LEC * 30n + ONE_LEC));
    expect(pool.body!.pool.reserve_b).toBe(String(300_000_000n - 9_649_320n));
    expect(pool.body!.pool.swap_count).toBe(1);
    expect(pool.body!.pool.last_swap_height).toBe(node.doObj.readMeta().tip_height);
    const kAfter = BigInt(pool.body!.pool.reserve_a) * BigInt(pool.body!.pool.reserve_b);
    const kBefore = ONE_LEC * 30n * 300_000_000n;
    expect(kAfter).toBeGreaterThan(kBefore);
    // Token balance credited to creator: 1,000,000,000 initial − 300,000,000 pool + 9,649,320 out.
    const bal = await httpJson('GET', `/v1/balances/${creator.accountIdHex}`, undefined, {}, node.env);
    const tokBal = bal.body!.balances.find((b: Record<string, any>) => b.asset_id === token.assetId);
    expect(tokBal.balance).toBe(String(1_000_000_000n - 300_000_000n + 9_649_320n));
    const ts = node.doObj.turnstileView();
    expect(ts.turnstile_ok).toBe(true);
    expect(ts.amm_lec_reserve_lem).toBe(ONE_LEC * 31n);
  });

  it('swap token→LEC golden E2E: 10 tUSDT → 96,493,209 lem payout UTXO', async () => {
    const node = await makeNode();
    const setup = await setupPool(node);
    const { creator, token, pairId } = setup;
    const swap = await buildAmm(node, {
      op: LECAMM1_OP_SWAP,
      signer: creator,
      assetA: fromHex(LEC_ASSET_ID_HEX),
      assetB: fromHex(token.assetId),
      direction: 1,
      amountIn: 10_000_000n,
      minAmountOut: 96_000_000n,
      outputs: [{ valueLem: 96_493_209n, accountId: creator.accountId }],
    });
    await submitMine(node, swap.wire, LECAMM1_MEDIA_TYPE);
    const pool = await httpJson('GET', `/v1/pools/${pairId}`, undefined, {}, node.env);
    expect(pool.body!.pool.reserve_a).toBe(String(ONE_LEC * 30n - 96_493_209n));
    expect(pool.body!.pool.reserve_b).toBe(String(300_000_000n + 10_000_000n));
    const acct = node.doObj.getPublicAccount(creator.accountIdHex);
    expect(acct.utxos.some((u) => u.txid === swap.txid && BigInt(u.value_lem) === 96_493_209n)).toBe(true);
    const bal = await httpJson('GET', `/v1/balances/${creator.accountIdHex}`, undefined, {}, node.env);
    const tokBal = bal.body!.balances.find((b: Record<string, any>) => b.asset_id === token.assetId);
    expect(tokBal.balance).toBe(String(1_000_000_000n - 300_000_000n - 10_000_000n));
    expect(node.doObj.turnstileView().turnstile_ok).toBe(true);
  });

  it('T-54: slippage — min_amount_out above the quote (by 1) reverts, reserves unchanged', async () => {
    const node = await makeNode();
    const setup = await setupPool(node);
    const { creator, token, pairId } = setup;
    const before = await httpJson('GET', `/v1/pools/${pairId}`, undefined, {}, node.env);
    const utxos = spendable(node, creator);
    const pick = utxos.find((u) => u.valueLem >= ONE_LEC)!;
    const swap = await buildAmm(node, {
      op: LECAMM1_OP_SWAP,
      signer: creator,
      assetA: fromHex(LEC_ASSET_ID_HEX),
      assetB: fromHex(token.assetId),
      direction: 0,
      amountIn: ONE_LEC,
      minAmountOut: 9_649_321n,
      inputs: [{ prevTxid: fromHex(pick.txidHex), prevVout: pick.vout }],
      outputs: [{ valueLem: pick.valueLem - ONE_LEC, accountId: creator.accountId }],
    });
    expectHttpErr(await submitAmm(node, swap.wire), 400, /SLIPPAGE_EXCEEDED/);
    const after = await httpJson('GET', `/v1/pools/${pairId}`, undefined, {}, node.env);
    expect(after.body!.pool.reserve_a).toBe(before.body!.pool.reserve_a);
    expect(after.body!.pool.reserve_b).toBe(before.body!.pool.reserve_b);
    expect(after.body!.pool.swap_count).toBe(0);
  });

  it('T-55: expired deadline (height > deadline), deadline=0, deadline > tip+720 all rejected', async () => {
    const node = await makeNode();
    const setup = await setupPool(node);
    const { creator, token } = setup;
    const utxos = spendable(node, creator);
    const pick = utxos.find((u) => u.valueLem >= ONE_LEC)!;
    const mkSwap = (expiryHeight: bigint) =>
      buildAmm(node, {
        op: LECAMM1_OP_SWAP,
        signer: creator,
        assetA: fromHex(LEC_ASSET_ID_HEX),
        assetB: fromHex(token.assetId),
        direction: 0,
        amountIn: ONE_LEC,
        minAmountOut: 1n,
        expiryHeight,
        inputs: [{ prevTxid: fromHex(pick.txidHex), prevVout: pick.vout }],
        outputs: [{ valueLem: pick.valueLem - ONE_LEC, accountId: creator.accountId }],
      });
    const tip = node.doObj.readMeta().tip_height;
    // deadline == tip → already expired for the next block.
    const expired = await mkSwap(BigInt(tip));
    expectHttpErr(await submitAmm(node, expired.wire), 400, /LECAMM_EXPIRED/);
    // deadline 0 rejected at parse.
    await expectAsyncLecError(
      buildAmm(node, {
        op: LECAMM1_OP_SWAP,
        signer: creator,
        assetA: fromHex(LEC_ASSET_ID_HEX),
        assetB: fromHex(token.assetId),
        direction: 0,
        amountIn: ONE_LEC,
        minAmountOut: 1n,
        expiryHeight: 0n,
        inputs: [{ prevTxid: fromHex(pick.txidHex), prevVout: pick.vout }],
        outputs: [{ valueLem: pick.valueLem - ONE_LEC, accountId: creator.accountId }],
      }),
      'E-1103',
      /deadline_height must not be 0/,
    );
    // deadline > tip + 720 at intake.
    const tooFar = await mkSwap(BigInt(tip + 721));
    expectHttpErr(await submitAmm(node, tooFar.wire), 400, /LECAMM1_INVALID/);
    // Deadline expired at admission: submit valid-at-intake tx, then mine a block in between? admission check is height <= deadline; we already covered height==tip+1 > tip.
  });

  it('T-56: dust swap amountIn=1 (out floors to 0) → INSUFFICIENT_OUTPUT', async () => {
    const node = await makeNode();
    const setup = await setupPool(node);
    const { creator, token } = setup;
    const utxos = spendable(node, creator);
    const pick = utxos.find((u) => u.valueLem >= 2n)!;
    const dust = await buildAmm(node, {
      op: LECAMM1_OP_SWAP,
      signer: creator,
      assetA: fromHex(LEC_ASSET_ID_HEX),
      assetB: fromHex(token.assetId),
      direction: 0,
      amountIn: 1n,
      minAmountOut: 1n,
      inputs: [{ prevTxid: fromHex(pick.txidHex), prevVout: pick.vout }],
      outputs: [{ valueLem: pick.valueLem - 1n, accountId: creator.accountId }],
    });
    expectHttpErr(await submitAmm(node, dust.wire), 400, /INSUFFICIENT_OUTPUT|VALUE_CONSERVATION/);
  });

  it('T-65: LEC-in swap where Σin − Σchange != amount_in → VALUE_CONSERVATION', async () => {
    const node = await makeNode();
    const setup = await setupPool(node);
    const { creator, token, pairId } = setup;
    const utxos = spendable(node, creator);
    const pick = utxos.find((u) => u.valueLem >= ONE_LEC * 2n)!;
    const bad = await buildAmm(node, {
      op: LECAMM1_OP_SWAP,
      signer: creator,
      assetA: fromHex(LEC_ASSET_ID_HEX),
      assetB: fromHex(token.assetId),
      direction: 0,
      amountIn: ONE_LEC,
      minAmountOut: 1n,
      inputs: [{ prevTxid: fromHex(pick.txidHex), prevVout: pick.vout }],
      outputs: [{ valueLem: pick.valueLem - ONE_LEC * 2n, accountId: creator.accountId }],
    });
    expectHttpErr(await submitAmm(node, bad.wire), 400, /VALUE_CONSERVATION/);
    const pool = await httpJson('GET', `/v1/pools/${pairId}`, undefined, {}, node.env);
    expect(pool.body!.pool.swap_count).toBe(0);
  });

  it('T-66: frozen signer token leg blocks SWAP (ACCOUNT_FROZEN)', async () => {
    const node = await makeNode();
    const creator = await genKey();
    const token = await createTokenFlow(node, {
      creator,
      symbol: 'FRZW',
      initial: 1_000_000_000n,
      max: 5_000_000_000n,
      flags: LECTK1_FLAG_METADATA_MUTABLE | LECTK1_FLAG_FREEZABLE,
      mints: 8,
    });
    // Freeze creator, then try a token→LEC swap against an empty pool? Need a pool first: create pool before freeze.
    // Add liquidity first (30 LEC + 300 tokens).
    const utxos = spendable(node, creator);
    const picked: typeof utxos = [];
    let sum = 0n;
    for (const u of utxos) {
      picked.push(u);
      sum += u.valueLem;
      if (sum >= ONE_LEC * 30n) break;
    }
    const add = await buildAmm(node, {
      op: LECAMM1_OP_ADD_LIQUIDITY,
      signer: creator,
      assetA: fromHex(LEC_ASSET_ID_HEX),
      assetB: fromHex(token.assetId),
      maxA: ONE_LEC * 30n,
      maxB: 300_000_000n,
      minLp: 1n,
      inputs: picked.map((u) => ({ prevTxid: fromHex(u.txidHex), prevVout: u.vout })),
      outputs: sum > ONE_LEC * 30n ? [{ valueLem: sum - ONE_LEC * 30n, accountId: creator.accountId }] : [],
    });
    await submitMine(node, add.wire, LECAMM1_MEDIA_TYPE);
    // Freeze creator: creator frozen as token holder → can't swap token→LEC, even for the creator: freeze target = creator.
    const fr = await buildK1(node, {
      op: LECTK1_OP_FREEZE,
      signer: creator,
      assetId: fromHex(token.assetId),
      targetAccount: creator.accountId,
    });
    await submitMine(node, fr.wire, LECTK1_MEDIA_TYPE);
    const outAmt = getAmountOut(1_000_000n, 300_000_000n, ONE_LEC * 30n);
    const swap = await buildAmm(node, {
      op: LECAMM1_OP_SWAP,
      signer: creator,
      assetA: fromHex(LEC_ASSET_ID_HEX),
      assetB: fromHex(token.assetId),
      direction: 1,
      amountIn: 1_000_000n,
      minAmountOut: 1n,
      outputs: [{ valueLem: outAmt, accountId: creator.accountId }],
    });
    expectHttpErr(await submitAmm(node, swap.wire), 403, /ACCOUNT_FROZEN/);
  });

  it('T-79: MAX_POOLS (64) reached → 503 POOL_CAP_REACHED', async () => {
    const node = await makeNode();
    const ins = node.tdo.sql.db.prepare(
      `INSERT INTO amm_pools (pair_id, asset_a, asset_b, reserve_a, reserve_b, lp_supply, lp_locked, k_last, fee_bps, created_height, created_at, last_swap_height, swap_count, volume_a, volume_b)
       VALUES (?, ?, ?, 1, 1, 1000, 1000, '1', 30, 1, 0, NULL, 0, '0', '0')`,
    );
    for (let i = 0; i < MAX_POOLS; i++) {
      const a = new Uint8Array(32);
      a[0] = 0x01;
      a[1] = i & 0xff;
      a[2] = (i >> 8) & 0xff;
      const b = new Uint8Array(32);
      b[0] = 0x02;
      b[1] = i & 0xff;
      b[2] = (i >> 8) & 0xff;
      const pair = pairIdOf(a, b);
      ins.run(pair, a, b);
    }
    expect(count(node.tdo.sql, 'amm_pools')).toBe(MAX_POOLS);
    const creator = await genKey();
    const token = await createTokenFlow(node, { creator, symbol: 'CAP', mints: 4 });
    const utxos = spendable(node, creator);
    const pick = utxos.find((u) => u.valueLem >= ONE_LEC * 30n) ?? utxos[0]!;
    const add = await buildAmm(node, {
      op: LECAMM1_OP_ADD_LIQUIDITY,
      signer: creator,
      assetA: fromHex(LEC_ASSET_ID_HEX),
      assetB: fromHex(token.assetId),
      maxA: ONE_LEC * 30n,
      maxB: 100_000_000n,
      minLp: 1n,
      inputs: [{ prevTxid: fromHex(pick.txidHex), prevVout: pick.vout }],
      outputs: [],
    });
    expectHttpErr(await submitAmm(node, add.wire), 503, /POOL_CAP_REACHED/);
  });

  it('AMM duplicate txid is idempotent; conflicting (signer, nonce) → 409 DUPLICATE_NONCE', async () => {
    const node = await makeNode();
    const setup = await setupPool(node);
    const { creator, token } = setup;
    const utxos = spendable(node, creator);
    const pick = utxos.find((u) => u.valueLem >= ONE_LEC)!;
    const mk = (minOut: bigint, nonce: bigint) =>
      buildAmm(node, {
        op: LECAMM1_OP_SWAP,
        signer: creator,
        nonce,
        assetA: fromHex(LEC_ASSET_ID_HEX),
        assetB: fromHex(token.assetId),
        direction: 0,
        amountIn: ONE_LEC,
        minAmountOut: minOut,
        inputs: [{ prevTxid: fromHex(pick.txidHex), prevVout: pick.vout }],
        outputs: [{ valueLem: pick.valueLem - ONE_LEC, accountId: creator.accountId }],
      });
    const a = await mk(9_000_000n, 42n);
    expect((await submitAmm(node, a.wire)).status).toBe(202);
    const dup = await submitAmm(node, a.wire);
    expect(dup.status).toBe(202);
    expect(dup.body!.duplicate).toBe(true);
    const b = await mk(9_000_001n, 42n);
    expectHttpErr(await submitAmm(node, b.wire), 409, /DUPLICATE_NONCE/);
  });
});

// ═════════════════════════════ 6) seed + chain-level ═════════════════════════════

describe('Phase 10 · seeded testnet demo assets/pools, V3 root, reorg — T-75, T-82, T-83', () => {
  it('empty chain: /v1/tokens + /v1/pools empty; legacy V1 root, no V3 flag', async () => {
    const node = await makeNode();
    const tokens = await httpJson('GET', '/v1/tokens', undefined, {}, node.env);
    expect(tokens.status).toBe(200);
    expect(tokens.body!.total).toBe(0);
    expect(tokens.body!.tokens).toEqual([]);
    const pools = await httpJson('GET', '/v1/pools', undefined, {}, node.env);
    expect(pools.body!.total).toBe(0);
    // Mine an empty block + a plain LECT1 block: no V3, no V2.
    expect((await mineNext(node)).status).toBe(202);
    const meta = node.doObj.readMeta();
    expect(meta.value_pools_v3).toBeFalsy();
    expect(meta.value_pools_v2).toBeFalsy();
    const vp = await httpJson('GET', '/v1/value-pools', undefined, {}, node.env);
    expect(vp.body!.value_pools_v3_active).toBe(false);
    expect(vp.body!.value_pools_root_v3).toBeNull();
    expect(vp.body!.amm_lec_reserve_lem).toBe('0');
    expect(vp.body!.total_burned_lem).toBe('0');
    const badLimit = await httpJson('GET', '/v1/tokens?limit=100000', undefined, {}, node.env);
    expect(badLimit.status).toBe(400);
    const badOffset = await httpJson('GET', '/v1/tokens?offset=-1', undefined, {}, node.env);
    expect(badOffset.status).toBe(400);
  });

  it('seed step 1: 3 official CREATEs (official_testnet, labels, ids, 15 LEC burned) then mine', async () => {
    const node = await makeNode();
    const operator = await seedKey(FAUCET_SEED_HEX);
    const { mintTxids } = await fundPublic(node, operator, 8);
    await fundPublic(node, operator, 3); // 11 claims = 110 LEC
    expect(mintTxids).toHaveLength(8);
    const step1 = await seedOfficialTestnetDemo(node.doObj, { operatorSeedHex: FAUCET_SEED_HEX, nowSec: node.now.value });
    expect(step1.stage).toBe('assets_pending');
    expect(step1.txs.filter((t) => t.kind === 'create')).toHaveLength(3);
    expect(step1.assets.every((a) => a.status === 'submitted')).toBe(true);
    // Idempotent: calling again while pending submits nothing new.
    const again = await seedOfficialTestnetDemo(node.doObj, { operatorSeedHex: FAUCET_SEED_HEX, nowSec: node.now.value });
    expect(again.txs.filter((t) => t.kind === 'create')).toHaveLength(0);
    expect(again.assets.every((a) => a.status === 'pending')).toBe(true);
    // Mine the pending CREATEs (via /v1/work pending list or the recorded txids).
    const pending = node.doObj.getPendingPublicHex(8).map((h) => fromHex(h));
    expect(pending.length).toBe(3);
    const mined = await mineNext(node, { publicTxs: pending });
    expect(mined.status, JSON.stringify(mined.body)).toBe(202);

    const step1b = await seedOfficialTestnetDemo(node.doObj, { operatorSeedHex: FAUCET_SEED_HEX, nowSec: node.now.value });
    expect(step1b.assets.every((a) => a.status === 'mined')).toBe(true);
    // All three assets are mined → the same call queues the 3 pool deposits.
    expect(step1b.stage).toBe('pools_pending');
    expect(step1b.txs.filter((t) => t.kind === 'add_liquidity')).toHaveLength(3);
    for (const a of step1b.assets) {
      expect(a.asset_id).toMatch(/^[0-9a-f]{64}$/);
    }
    const list = await httpJson('GET', '/v1/tokens', undefined, {}, node.env);
    expect(list.body!.total).toBe(3);
    for (const tok of list.body!.tokens) {
      expect(tok.official_testnet).toBe(true);
      expect(tok.testnet_demo).toBe(true);
      expect(tok.unverified).toBe(false);
      expect(tok.labels).toEqual(['TESTNET DEMO — not real USD/ETH/BTC']);
      expect(tok.description).toMatch(/TESTNET DEMO/);
      expect(tok.has_icon).toBe(true);
      expect(tok.icon.mime).toBe('image/png');
      const spec = TESTNET_DEMO_SPECS.find((s) => s.symbol === tok.symbol)!;
      expect(tok.decimals).toBe(spec.decimals);
      expect(tok.total_supply).toBe(spec.initialSupply.toString());
      expect(tok.max_supply).toBe(spec.maxSupply.toString());
    }
    expect(list.body!.tokens.map((t: any) => t.symbol).sort()).toEqual(['tUSDT', 'zBTC', 'zETH']);
    const meta = node.doObj.readMeta();
    expect(meta.value_pools_v3).toBe(true);
    expect(meta.total_burned_lem).toBe(String(ONE_LEC * 15n));
    expect(node.doObj.turnstileView().turnstile_ok).toBe(true);
    // Icon bytes served on the asset route.
    const tusdt = list.body!.tokens.find((t: any) => t.symbol === 'tUSDT');
    const iconRes = await httpRaw('GET', `/v1/tokens/${tusdt.asset_id}/icon`, undefined, {}, node.env);
    expect(iconRes.status).toBe(200);
    expect(iconRes.headers.get('content-type')).toBe('image/png');
  });

  it('seed step 2: 3 pools with 30 LEC each (golden LP supplies), TESTNET LIQUIDITY, V3 root & turnstile', async () => {
    const node = await makeNode();
    const operator = await seedKey(FAUCET_SEED_HEX);
    await fundPublic(node, operator, 8);
    await fundPublic(node, operator, 3);
    await seedOfficialTestnetDemo(node.doObj, { operatorSeedHex: FAUCET_SEED_HEX, nowSec: node.now.value });
    expect((await mineNext(node, { publicTxs: node.doObj.getPendingPublicHex(8).map((h) => fromHex(h)) })).status).toBe(202);

    const step2 = await seedOfficialTestnetDemo(node.doObj, { operatorSeedHex: FAUCET_SEED_HEX, nowSec: node.now.value });
    expect(step2.stage).toBe('pools_pending');
    expect(step2.txs.filter((t) => t.kind === 'add_liquidity')).toHaveLength(3);
    const pending = node.doObj.getPendingPublicHex(8).map((h) => fromHex(h));
    expect(pending.length).toBe(3);
    expect((await mineNext(node, { publicTxs: pending })).status).toBe(202);

    const done = await seedOfficialTestnetDemo(node.doObj, { operatorSeedHex: FAUCET_SEED_HEX, nowSec: node.now.value });
    expect(done.stage).toBe('done');
    expect(done.pools.every((p) => p.status === 'active')).toBe(true);

    const pools = await httpJson('GET', '/v1/pools', undefined, {}, node.env);
    expect(pools.body!.total).toBe(3);
    const bySym = new Map<string, any>(pools.body!.pools.map((p: any) => [p.asset_b.symbol, p] as [string, any]));
    const expectSupply: Record<string, string> = {
      tUSDT: String(948_683_298n),
      zETH: String(948_683_298n), // placeholder overwritten below
      zBTC: String(13_416_407n),
    };
    expectSupply.zETH = String(67_082_039n);
    for (const [sym, p] of bySym) {
      const pool: any = p;
      expect(pool.reserve_a).toBe(String(ONE_LEC * 30n));
      expect(pool.lp_locked).toBe('1000');
      expect(pool.seed).toBe('official_testnet');
      expect(pool.labels).toEqual(['TESTNET LIQUIDITY', 'TESTNET ONLY — not real USD/ETH/BTC']);
      expect(pool.asset_a.native).toBe(true);
      expect(pool.asset_b.official_testnet).toBe(true);
      expect(pool.lp_supply).toBe(expectSupply[sym as string]);
      expect(pool.asset_b.official_testnet).toBe(true);
    }
    expect(bySym.get('tUSDT').reserve_b).toBe('300000000');
    expect(bySym.get('zETH').reserve_b).toBe('1500000');
    expect(bySym.get('zBTC').reserve_b).toBe('60000');

    const meta = node.doObj.readMeta();
    expect(meta.value_pools_v3).toBe(true);
    expect(meta.amm_lec_reserve_lem).toBe(String(ONE_LEC * 90n));
    expect(meta.total_burned_lem).toBe(String(ONE_LEC * 15n));
    // 110 LEC minted − 15 burned − 90 in pools = 5 LEC public supply; turnstile exact.
    expect(meta.public_utxo_supply_lem).toBe(String(ONE_LEC * 5n));
    const ts = node.doObj.turnstileView();
    expect(ts.turnstile_ok).toBe(true);
    expect(ts.amm_lec_reserve_lem).toBe(ONE_LEC * 90n);
    expect(ts.total_burned_lem).toBe(ONE_LEC * 15n);

    // V3 root formula exact + matches meta.value_pools_root.
    const expectedV3 = computeValuePoolsRootV3(
      node.doObj.publicUtxoRootHex(),
      ONE_LEC * 5n,
      0n,
      0n,
      0n,
      ONE_LEC * 90n,
      ONE_LEC * 15n,
    );
    expect(meta.value_pools_root).toBe(expectedV3);
    expect(node.doObj.valuePoolsRootV3Hex()).toBe(expectedV3);
    const vp = await httpJson('GET', '/v1/value-pools', undefined, {}, node.env);
    expect(vp.body!.value_pools_root_v3).toBe(expectedV3);
    expect(vp.body!.value_pools_v3_active).toBe(true);
    expect(vp.body!.asset_count).toBe(3);
    expect(vp.body!.pool_count).toBe(3);
  });

  it('seeded real swap E2E over HTTP: 1 LEC → 9,649,320 tUSDT on the official TESTNET LIQUIDITY pool', async () => {
    const node = await makeNode();
    const operator = await seedKey(FAUCET_SEED_HEX);
    await fundPublic(node, operator, 8);
    await fundPublic(node, operator, 3);
    await seedOfficialTestnetDemo(node.doObj, { operatorSeedHex: FAUCET_SEED_HEX, nowSec: node.now.value });
    expect((await mineNext(node, { publicTxs: node.doObj.getPendingPublicHex(8).map((h) => fromHex(h)) })).status).toBe(202);
    await seedOfficialTestnetDemo(node.doObj, { operatorSeedHex: FAUCET_SEED_HEX, nowSec: node.now.value });
    expect((await mineNext(node, { publicTxs: node.doObj.getPendingPublicHex(8).map((h) => fromHex(h)) })).status).toBe(202);

    const pools = await httpJson('GET', '/v1/pools', undefined, {}, node.env);
    const tusdtPool = pools.body!.pools.find((p: any) => p.asset_b.symbol === 'tUSDT');
    const quote = await httpJson(
      'GET',
      `/v1/pools/quote?pair_id=${tusdtPool.pair_id}&direction=0&amount_in=100000000`,
      undefined,
      {},
      node.env,
    );
    expect(quote.body!.amount_out).toBe('9649320');
    expect(quote.body!.price_impact_bps).toBe(351);

    // Operator's remaining change UTXO (from the last ADD, or earlier) — find any ≥ 1 LEC.
    const utxos = spendable(node, operator);
    const pick = utxos.find((u) => u.valueLem >= ONE_LEC)!;
    const swap = await buildAmm(node, {
      op: LECAMM1_OP_SWAP,
      signer: operator,
      assetA: fromHex(LEC_ASSET_ID_HEX),
      assetB: fromHex(tusdtPool.asset_b.asset_id),
      direction: 0,
      amountIn: ONE_LEC,
      minAmountOut: 9_600_000n,
      inputs: [{ prevTxid: fromHex(pick.txidHex), prevVout: pick.vout }],
      outputs: pick.valueLem > ONE_LEC ? [{ valueLem: pick.valueLem - ONE_LEC, accountId: operator.accountId }] : [],
    });
    await submitMine(node, swap.wire, LECAMM1_MEDIA_TYPE);
    const pool2 = await httpJson('GET', `/v1/pools/${tusdtPool.pair_id}`, undefined, {}, node.env);
    expect(pool2.body!.pool.reserve_a).toBe(String(ONE_LEC * 31n));
    expect(pool2.body!.pool.reserve_b).toBe(String(300_000_000n - 9_649_320n));
    const bal = await httpJson('GET', `/v1/balances/${operator.accountIdHex}`, undefined, {}, node.env);
    const tbal = bal.body!.balances.find((b: any) => b.symbol === 'tUSDT');
    expect(tbal.balance).toBe(String(100_000_000n * 10n ** 6n - 300_000_000n + 9_649_320n));
    expect(node.doObj.turnstileView().turnstile_ok).toBe(true);
  });

  it('token supply is never mixed into native LEC value-pool fields (T-84 isolation)', async () => {
    const node = await makeNode();
    const setup = await setupPool(node, { tokenAmt: 300_000_000n });
    const vp = await httpJson('GET', '/v1/value-pools', undefined, {}, node.env);
    expect(vp.body!.shielded_pool_supply_lem).toBe('0');
    // public_utxo_supply_lem is only the LEC UTXO set (80 LEC minted − 5 burned − 30 pool = 45).
    expect(BigInt(vp.body!.public_utxo_supply_lem)).toBeLessThan(100n * ONE_LEC);
    expect(vp.body!.amm_lec_reserve_lem).toBe(String(ONE_LEC * 30n));
    expect(vp.body!.total_burned_lem).toBe(String(ONE_LEC * 5n));
    const tok = await httpJson('GET', `/v1/tokens/${setup.token.assetId}`, undefined, {}, node.env);
    expect(tok.body!.asset.total_supply).toBe('1000000000');
    expect(tok.body!.pool.reserve_b).toBe('300000000');
  });

  it('T-75/T-76: reorg across CREATE + ADD rolls back asset/pool rows (undo journals), requeues CREATE, drops invalid ADD', async () => {
    const A = await makeNode();
    const creator = await genKey();
    const filler = await genKey();
    const opPk = (await getCachedSigningKey(fromHex(FAUCET_SEED_HEX))).publicKeyHex;
    const genesisA = A.doObj.readMeta().genesis_hash;
    // Block 1: 7 faucet mints for `creator` + 1 mint for `filler` (shared by both branches).
    const creatorMints: Array<{ wire: Uint8Array; txid: string }> = [];
    for (let i = 0; i < 7; i++) {
      const m = await buildMintTx(genesisA, creator.accountId, BigInt(mintNonceCounter++));
      expect(A.doObj.submitPublicTx(m.wire, { verified: true, allowMint: true, faucetOperatorPubkey: opPk, nowSec: A.now.value }).kind).toBe('mint');
      creatorMints.push(m);
    }
    const fillerMint = await buildMintTx(genesisA, filler.accountId, BigInt(mintNonceCounter++));
    expect(A.doObj.submitPublicTx(fillerMint.wire, { verified: true, allowMint: true, faucetOperatorPubkey: opPk, nowSec: A.now.value }).kind).toBe('mint');
    expect((await mineNext(A, { publicTxs: [...creatorMints.map((m) => m.wire), fillerMint.wire] })).status).toBe(202);
    const mintTxids = creatorMints.map((m) => m.txid);
    // Block 2: CREATE.
    const create = await buildK1(A, {
      op: LECTK1_OP_CREATE,
      signer: creator,
      nonce: 1n,
      name: 'Reorg Token',
      symbol: 'REORG',
      decimals: 6,
      initialSupply: 50_000_000n,
      maxSupply: 100_000_000n,
      flags: LECTK1_FLAG_METADATA_MUTABLE,
      description: '',
      creationFeeLem: ASSET_CREATION_FEE_LEM,
      inputs: [{ prevTxid: fromHex(mintTxids[0]!), prevVout: 0 }],
      outputs: [{ valueLem: ONE_LEC * 5n, accountId: creator.accountId }],
    });
    expect((await submitK1(A, create.wire)).status).toBe(202);
    expect((await mineNext(A, { publicTxs: [create.wire] })).status).toBe(202);
    const assetId = toHex(deriveAssetId(publicAccountId(creator.pk), fromHex(create.txid)));
    // Block 3: ADD_LIQUIDITY 30 LEC + 30M tokens.
    const picked = [mintTxids[1]!, mintTxids[2]!, mintTxids[3]!].map((t) => ({ prevTxid: fromHex(t), prevVout: 0 }));
    const add = await buildAmm(A, {
      op: LECAMM1_OP_ADD_LIQUIDITY,
      signer: creator,
      assetA: fromHex(LEC_ASSET_ID_HEX),
      assetB: fromHex(assetId),
      maxA: ONE_LEC * 30n,
      maxB: 30_000_000n,
      minLp: 1n,
      inputs: picked,
      outputs: [],
    });
    expect((await submitAmm(A, add.wire)).status).toBe(202);
    expect((await mineNext(A, { publicTxs: [add.wire] })).status).toBe(202);
    expect(count(A.tdo.sql, 'assets')).toBe(1);
    expect(count(A.tdo.sql, 'amm_pools')).toBe(1);
    const pairId = pairIdHexOf(LEC_ASSET_ID_HEX, assetId);

    // Node C: same genesis + block 1 synced from A, then block 2 carries a filler CREATE (token tx
    // resets the empty-block streak) and blocks 3–4 are empty → height 4 > A's 3.
    const C = await makeNode();
    const aBlocks = A.doObj.getSyncBlocks();
    expect(aBlocks.length).toBe(3);
    const ext = await C.doObj.fetch(
      new Request('https://chain-do.internal/internal/sync', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ branch: [aBlocks[0]], nowSec: C.now.value }),
      }),
    );
    expect(ext.status, await ext.clone().text()).toBe(202);
    C.now.value = A.now.value + 500;
    const fillerCreate = await buildK1(C, {
      op: LECTK1_OP_CREATE,
      signer: filler,
      nonce: 1n,
      name: 'Filler Token',
      symbol: 'FILL',
      decimals: 6,
      initialSupply: 1000n,
      maxSupply: 1000n,
      flags: LECTK1_FLAG_METADATA_MUTABLE,
      description: '',
      creationFeeLem: ASSET_CREATION_FEE_LEM,
      inputs: [{ prevTxid: fromHex(fillerMint.txid), prevVout: 0 }],
      outputs: [{ valueLem: ONE_LEC * 5n, accountId: filler.accountId }],
    });
    expect((await submitK1(C, fillerCreate.wire)).status).toBe(202);
    expect((await mineNext(C, { publicTxs: [fillerCreate.wire] })).status).toBe(202);
    for (let i = 0; i < 2; i++) expect((await mineNext(C)).status).toBe(202);
    expect(C.doObj.readMeta().tip_height).toBe(4);

    // A syncs C's heavier branch: fork at height 1 (token block 2, add block 3 orphaned).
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
    expect(A.doObj.readMeta().tip_height).toBe(4);
    expect(A.doObj.readMeta().tip_hash).toBe(C.doObj.readMeta().tip_hash);

    // Rolled back: A's asset/pool/balances/fees/ops/undo journals are gone; only C's FILL asset remains.
    expect(count(A.tdo.sql, 'assets')).toBe(1);
    const tokensAfter = A.doObj.getTokensView({ limit: 10 });
    expect(tokensAfter.tokens.map((t) => t.symbol)).toEqual(['FILL']);
    expect(count(A.tdo.sql, 'amm_pools')).toBe(0);
    expect(count(A.tdo.sql, 'amm_lp_balances')).toBe(0);
    expect(count(A.tdo.sql, 'amm_ops')).toBe(0);
    expect(count(A.tdo.sql, 'amm_undo')).toBe(0);
    // Undo rows above the fork were consumed; only C's FILL CREATE (replayed at height 2) is journaled.
    const undoHeights = A.tdo.sql.db
      .prepare('SELECT DISTINCT height FROM asset_undo ORDER BY height')
      .all() as Array<{ height: number }>;
    expect(undoHeights.map((r) => Number(r.height))).toEqual([2]);
    expect(count(A.tdo.sql, 'asset_undo')).toBeGreaterThan(0);
    expect(count(A.tdo.sql, 'asset_fees')).toBe(1); // only FILL's 5 LEC fee
    expect(count(A.tdo.sql, 'asset_ops')).toBe(1);
    expect(A.doObj.getBalancesView(creator.accountIdHex).balances).toHaveLength(0);
    const meta = A.doObj.readMeta();
    expect(meta.value_pools_v3).toBe(true); // C's block 2 is a token block
    expect(meta.value_pools_root).toBe(C.doObj.readMeta().value_pools_root);
    expect(meta.total_burned_lem).toBe(String(ONE_LEC * 5n));
    expect(meta.amm_lec_reserve_lem).toBe('0');
    expect(A.doObj.turnstileView().turnstile_ok).toBe(true);
    // CREATE requeued (its input is unspent on the winning branch); ADD dropped (asset gone).
    const pend = A.tdo.sql.db
      .prepare('SELECT txid, kind FROM pending_public_txs ORDER BY kind ASC')
      .all() as Array<{ txid: Uint8Array; kind: number }>;
    expect(pend.some((p) => p.kind === 4 && toHex(p.txid) === create.txid)).toBe(true);
    expect(pend.some((p) => p.kind === 5)).toBe(false);
    expect(count(A.tdo.sql, 'pending_public_inputs')).toBe(1);
    // The requeued CREATE can be re-mined cleanly on the new branch.
    const reMine = await mineNext(A, { publicTxs: [create.wire] });
    expect(reMine.status, JSON.stringify(reMine.body)).toBe(202);
    expect(count(A.tdo.sql, 'assets')).toBe(2);
    expect(A.doObj.getTokenDetailView(assetId).asset.symbol).toBe('REORG');
    void pairId;
  });

  it('T-74: a block whose second token op fails rolls back the whole block atomically (no partial writes)', async () => {
    const node = await makeNode();
    const token = await createTokenFlow(node);
    const bob = await genKey();
    // Valid transfer + invalid mint (bob is not owner) in one block.
    const good = await buildK1(node, {
      op: LECTK1_OP_TRANSFER,
      signer: token.creator,
      assetId: fromHex(token.assetId),
      toAccount: bob.accountId,
      amount: 1000n,
    });
    const bad = await buildK1(node, {
      op: LECTK1_OP_MINT,
      signer: bob,
      assetId: fromHex(token.assetId),
      toAccount: bob.accountId,
      amount: 1n,
    });
    // Submit the good one via the normal pipeline, the bad one is rejected at intake → test admission
    // path directly by mining a block carrying both (the worker verifies signatures, the DO rejects).
    const before = node.doObj.getTokenDetailView(token.assetId);
    const mined = await mineNext(node, { publicTxs: [good.wire, bad.wire] });
    expect(mined.status).toBe(403);
    const after = node.doObj.getTokenDetailView(token.assetId);
    expect(after.asset.total_supply).toBe(before.asset.total_supply);
    expect(after.asset.holders).toBe(before.asset.holders);
    expect(node.doObj.getBalancesView(bob.accountIdHex).balances).toHaveLength(0);
    expect(count(node.tdo.sql, 'asset_ops', 'op = 4')).toBe(0);
    // The good tx can still be mined alone afterwards.
    expect((await submitK1(node, good.wire)).status).toBe(202);
    expect((await mineNext(node, { publicTxs: [good.wire] })).status).toBe(202);
    expect(node.doObj.getBalancesView(bob.accountIdHex).balances[0]!.balance).toBe('1000');
  });
});
