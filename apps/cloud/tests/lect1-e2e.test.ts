/**
 * Phase 8 Wave 2A — `LECT1` public (transparent) UTXO path + `LECBLK2` +
 * real faucet mint + real 5/7 Ed25519 QC finality + Suçuk #679 / Jack #683 /
 * Bob #685 / Suçuk #684 regressions.
 *
 * Everything here runs REAL code: real WebCrypto Ed25519 sign/verify, real
 * `ChainDO` on `node:sqlite` with real SQL transaction rollback, real worker
 * routes, real Light-PoW mining, and the real wallet WASM `scan_compact_page`.
 */
import { beforeAll, describe, expect, it } from 'vitest';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import initWasm, * as wasmExports from '../../web/packages/core/src/wasm/pkg/lec_wasm.js';
import { handleRequest, resetAllIsolateState, type WorkerEnv } from '../src/worker';
import { ChainDO, EMPTY_NOTE_TREE_ROOT_HEX, type ChainMeta } from '../src/chain-do';
import { InMemoryEdgeCache, InProcessDoNamespace, makeTestDo, type TestDo } from './helpers/node-sql';
import { headerForTip, mineHeader, bytes32 } from './helpers/block-builder';
import { buildBundle } from './helpers/bundle';
import { bech32mEncodeRaw } from './helpers/faucet-address';
import {
  canonicalSignedBytes,
  ed25519StrictCheck,
  encodeLect1Tx,
  lect1SigHash,
  lect1TxidHex,
  parseLect1Tx,
  publicAccountId,
  publicUtxoRoot,
  verifyLect1Signatures,
  type Lect1Tx,
} from '../src/lect1';
import {
  buildFinalityQc,
  deriveValidatorSeeds,
  qcMessageDigest,
  resolveFaucetSeed,
  resolveValidatorPubkeys,
  verifyFinalityQc,
  type FinalityQcLike,
} from '../src/finality';
import { getCachedSigningKey } from '../src/peer-card-signer';
import { parseWorkBody } from '../src/cloud-miner';
import {
  EPOCH_BLOCKS,
  LECT1_KIND_MINT,
  LECT1_KIND_TRANSFER,
  LECT1_NETWORK_ID,
  LECT1_VERSION,
  LECBLK2_MAGIC,
  MAX_SUPPLY_LEM,
  PUBLIC_MEMPOOL_CAP,
} from '../src/types';
import { encodeBlockWire, lwma1NextTarget, parseBlockWire } from '../src/light-pow';
import { sha256, fromHex, toHex, utf8Encode } from '../src/crypto';
import { FAUCET_COOLDOWN_SECONDS, FAUCET_DRIP_LEM } from '../src/faucet';
import { deriveValuePools } from '../src/tokenomics';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const WASM_DIR = path.resolve(HERE, '../../web/packages/core/src/wasm/pkg');
const NOW = 1_800_000_000;
const ORIGIN = 'https://lec.example.org';
const MINER_ID = '0123456789abcdef';
const FAUCET_SEED_HEX = '11'.repeat(32);
const VALIDATOR_MASTER = 'phase8-wave2a-testnet-validator-master-seed';

// ───────────────────────────── wallet WASM ─────────────────────────────

let wasmReady = false;
async function loadWalletWasm(): Promise<typeof wasmExports> {
  if (!wasmReady) {
    const bytes = readFileSync(path.join(WASM_DIR, 'lec_wasm_bg.wasm'));
    await initWasm({ module_or_path: new Uint8Array(bytes) });
    wasmReady = true;
  }
  return wasmExports;
}

// ───────────────────────────── keys & tx builders ─────────────────────────────

interface Key {
  key: CryptoKey;
  pk: Uint8Array;
  pkHex: string;
  accountId: Uint8Array;
  accountIdHex: string;
  address: string; // tut… testnet transparent address
}

async function genKey(): Promise<Key> {
  const kp = (await crypto.subtle.generateKey({ name: 'Ed25519' }, true, ['sign', 'verify'])) as CryptoKeyPair;
  const pk = new Uint8Array(await crypto.subtle.exportKey('raw', kp.publicKey));
  const accountId = publicAccountId(pk);
  const payload = new Uint8Array(22);
  payload[0] = 1;
  payload[1] = LECT1_NETWORK_ID;
  payload.set(accountId, 2);
  return {
    key: kp.privateKey,
    pk,
    pkHex: toHex(pk),
    accountId,
    accountIdHex: toHex(accountId),
    address: bech32mEncodeRaw('tut', payload),
  };
}

async function signTransfer(
  genesisHashHex: string,
  inputs: Array<{ txidHex: string; vout: number; key: Key; valueLem: bigint }>,
  outputs: Array<{ valueLem: bigint; accountId: Uint8Array }>,
  opts: { expiryHeight?: bigint; networkId?: number; ownerKeysOverride?: Key[] } = {},
): Promise<{ tx: Lect1Tx; wire: Uint8Array; txid: string }> {
  const tx: Lect1Tx = {
    version: LECT1_VERSION,
    kind: LECT1_KIND_TRANSFER,
    genesisHash: fromHex(genesisHashHex),
    networkId: opts.networkId ?? LECT1_NETWORK_ID,
    expiryHeight: opts.expiryHeight ?? 0n,
    inputs: inputs.map((inp, i) => ({
      prevTxid: fromHex(inp.txidHex),
      prevVout: inp.vout,
      spenderPk: (opts.ownerKeysOverride?.[i] ?? inp.key).pk,
      signature: new Uint8Array(64),
    })),
    outputs: outputs.map((o) => ({ valueLem: o.valueLem, accountId: o.accountId })),
  };
  const digest = lect1SigHash(tx);
  for (let i = 0; i < inputs.length; i++) {
    const signer = opts.ownerKeysOverride?.[i] ?? inputs[i]!.key;
    tx.inputs[i]!.signature = new Uint8Array(await crypto.subtle.sign({ name: 'Ed25519' }, signer.key, digest));
  }
  return { tx, wire: encodeLect1Tx(tx), txid: lect1TxidHex(tx) };
}

async function buildMintTx(
  genesisHashHex: string,
  accountId: Uint8Array,
  nonce: bigint,
  faucetSeed: Uint8Array,
  opts: { valueLem?: bigint; version?: number } = {},
): Promise<{ tx: Lect1Tx; wire: Uint8Array; txid: string }> {
  const { key, publicKeyHex } = await getCachedSigningKey(faucetSeed);
  const tx: Lect1Tx = {
    version: opts.version ?? LECT1_VERSION,
    kind: LECT1_KIND_MINT,
    genesisHash: fromHex(genesisHashHex),
    networkId: LECT1_NETWORK_ID,
    expiryHeight: 0n,
    inputs: [],
    outputs: [{ valueLem: opts.valueLem ?? BigInt(FAUCET_DRIP_LEM), accountId }],
    mintNonce: nonce,
    faucetPk: fromHex(publicKeyHex),
    faucetSig: new Uint8Array(64),
  };
  const digest = lect1SigHash(tx);
  tx.faucetSig = new Uint8Array(await crypto.subtle.sign({ name: 'Ed25519' }, key, digest));
  return { tx, wire: encodeLect1Tx(tx), txid: lect1TxidHex(tx) };
}

// ───────────────────────────── node harness ─────────────────────────────

interface Node {
  tdo: TestDo;
  doObj: ChainDO;
  env: WorkerEnv;
  cache: InMemoryEdgeCache;
  logs: string[];
  now: { value: number };
}

async function makeNode(overrides: Partial<WorkerEnv> = {}, doExtra: Record<string, unknown> = {}): Promise<Node> {
  resetAllIsolateState();
  const doEnv: Record<string, unknown> = {
    CHAIN_ID: 'lec-cloud-1',
    NETWORK_ID: '1',
    TESTNET_FAUCET_ENABLED: '1',
    FAUCET_SIGNING_KEY: FAUCET_SEED_HEX,
    ...doExtra,
  };
  const tdo = await makeTestDo(doEnv, NOW);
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
    EDGE_CACHE: cache,
    LOGGER: { log: (l) => logs.push(l) },
    NOW: () => tdo.now.value,
    TESTNET_FAUCET_ENABLED: '1',
    FAUCET_SIGNING_KEY: FAUCET_SEED_HEX,
    ...overrides,
  };
  return { tdo, doObj: tdo.doObj, env, cache, logs, now: tdo.now };
}

async function httpJson(
  method: 'GET' | 'POST',
  p: string,
  body: Uint8Array | string | undefined,
  headers: Record<string, string>,
  env: WorkerEnv,
): Promise<{ status: number; body: Record<string, any> | null }> {
  const hdrs: Record<string, string> = { ...headers };
  // Phase 8B Wave 4: POST /v1/submit requires an allowed binary media type (415 otherwise).
  if (method === 'POST' && p === '/v1/submit' && hdrs['content-type'] === undefined && hdrs['Content-Type'] === undefined) {
    hdrs['content-type'] = 'application/lect1';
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

/** Mine the next block on `node` exactly like the real miner (header from live tip, LECBLK1/2 wire). */
async function mineNext(
  node: Node,
  opts: { publicTxs?: Uint8Array[]; bundles?: Uint8Array[] } = {},
): Promise<{ status: number; body: Record<string, any> | null; wire: Uint8Array; hashHex: string }> {
  const win = node.doObj.getPowWindow();
  const tip = win.tip;
  node.now.value = Math.max(node.now.value + 60, tip.timestamp + 1);
  const expectedTarget = lwma1NextTarget(BigInt(tip.tip_target), win.window.map((r) => BigInt(r.timestamp)));
  const header = headerForTip(tip, {
    networkId: win.chain.network_id,
    circuitVersion: win.chain.circuit_version,
    target: expectedTarget,
    timestamp: BigInt(Math.max(tip.timestamp + 1, node.now.value)),
    minerPk: bytes32('miner'),
    payoutAddrHash: bytes32('payout'),
  });
  const mined = await mineHeader(header, { genesisHash: win.chain.genesis_hash, chainId: win.chain.chain_id });
  const wire = encodeBlockWire(mined.header, opts.bundles ?? [], opts.publicTxs ?? []);
  const r = await httpJson('POST', '/v1/block', wire, { 'content-type': 'application/lec-block' }, node.env);
  return { ...r, wire, hashHex: mined.hashHex };
}

async function freshWork(node: Node) {
  // Edge cache has no TTL in the in-memory test double: use a fresh cache so each
  // /v1/work call reads live pending from the DO (like a real 2 s cache expiry).
  node.env.EDGE_CACHE = new InMemoryEdgeCache();
  return httpJson('GET', '/v1/work', undefined, { 'X-LEC-Miner-Id': MINER_ID }, node.env);
}

function accountView(node: Node, address: string) {
  return httpJson('GET', `/v1/public/account?address=${encodeURIComponent(address)}`, undefined, {}, node.env);
}

// ───────────────────────────── QC helpers ─────────────────────────────

async function makeQc(
  seeds: Uint8Array[],
  signerIdx: number[],
  p: { chainId: string; networkId: number; genesisHash: string; validatorSetRoot: string; height: number; hash: string; roots?: string },
): Promise<FinalityQcLike> {
  const epoch = Math.floor(p.height / EPOCH_BLOCKS);
  const digest = qcMessageDigest({
    chainId: p.chainId,
    networkId: p.networkId,
    genesisHash: p.genesisHash,
    epoch,
    height: p.height,
    checkpointHash: p.hash,
    validatorSetRoot: p.validatorSetRoot,
    ...(p.roots ? { roots: p.roots } : {}),
  });
  const agg = new Uint8Array(7 * 64);
  const bitmap = new Uint8Array(1);
  for (const i of signerIdx) {
    const { key } = await getCachedSigningKey(seeds[i]!);
    const sig = new Uint8Array(await crypto.subtle.sign({ name: 'Ed25519' }, key, digest));
    agg.set(sig, i * 64);
    bitmap[0]! |= 1 << i;
  }
  return {
    phase: 'bootstrap_5_7',
    epoch,
    height: p.height,
    checkpoint_hash: p.hash,
    validator_set_root: p.validatorSetRoot,
    signer_bitmap: toHex(bitmap),
    total_validators: 7,
    aggregate_sig: toHex(agg),
    ...(p.roots ? { roots: p.roots } : {}),
  };
}

function leBigInt(bytes: Uint8Array): bigint {
  let v = 0n;
  for (let i = bytes.length - 1; i >= 0; i--) v = (v << 8n) | BigInt(bytes[i]!);
  return v;
}
function bigIntLE(v: bigint, len: number): Uint8Array {
  const out = new Uint8Array(len);
  let x = v;
  for (let i = 0; i < len; i++) {
    out[i] = Number(x & 0xffn);
    x >>= 8n;
  }
  return out;
}
const ED25519_L = (1n << 252n) + 27742317777372353535851937790883648493n;

// ───────────────────────────── unit: wire & crypto ─────────────────────────────

describe('LECT1 wire codec + real Ed25519 (Bob #685 / Suçuk #684)', () => {
  it('account derivation = SHA-256("LEC_TU_ED25519_V1" || pk)[0..20]; mint & transfer round-trip; separate binary domain tags', async () => {
    const A = await genKey();
    expect(A.accountIdHex).toBe(
      toHex(sha256(Uint8Array.from([...utf8Encode('LEC_TU_ED25519_V1'), ...A.pk])).slice(0, 20)),
    );
    const genesis = 'ab'.repeat(32);
    const mint = await buildMintTx(genesis, A.accountId, 7n, fromHex(FAUCET_SEED_HEX));
    const parsedMint = parseLect1Tx(mint.wire);
    expect(parsedMint.kind).toBe(LECT1_KIND_MINT);
    expect(parsedMint.outputs[0]!.valueLem).toBe(BigInt(FAUCET_DRIP_LEM));
    expect(parsedMint.mintNonce).toBe(7n);
    expect(mint.wire.length).toBe(51 + 28 + 104 + 4); // 187 B
    expect(encodeLect1Tx(parsedMint)).toEqual(mint.wire);

    const B = await genKey();
    const tr = await signTransfer(
      genesis,
      [{ txidHex: mint.txid, vout: 0, key: A, valueLem: BigInt(FAUCET_DRIP_LEM) }],
      [
        { valueLem: 300_000_000n, accountId: B.accountId },
        { valueLem: 700_000_000n, accountId: A.accountId },
      ],
    );
    expect(tr.wire.length).toBe(51 + 130 + 2 * 28 + 4); // 241 B
    const parsed = parseLect1Tx(tr.wire);
    expect(encodeLect1Tx(parsed)).toEqual(tr.wire);
    // Domain separation: signing digest and txid use different binary tags (never JSON).
    const signed = canonicalSignedBytes(tr.tx);
    expect(toHex(lect1SigHash(tr.tx))).toBe(toHex(sha256(Uint8Array.from([...utf8Encode('LECT1_SIGN_V1\0'), ...signed]))));
    expect(tr.txid).toBe(toHex(sha256(Uint8Array.from([...utf8Encode('LECT1_TXID_V1\0'), ...signed]))));
    expect(tr.txid).not.toBe(toHex(lect1SigHash(tr.tx)));
  });

  it('rejects trailing bytes, bad magic/version/network/trailer, duplicate inputs, zero & overflow values', async () => {
    const A = await genKey();
    const genesis = 'cd'.repeat(32);
    const tr = await signTransfer(
      genesis,
      [{ txidHex: '11'.repeat(32), vout: 0, key: A, valueLem: 10n }],
      [{ valueLem: 10n, accountId: A.accountId }],
    );
    // trailing bytes (both plain append and re-fixed trailer) are rejected
    expect(() => parseLect1Tx(Uint8Array.from([...tr.wire, 0]))).toThrow(/LECT1_INVALID/);
    const badMagic = tr.wire.slice();
    badMagic[0] = 0x58;
    expect(() => parseLect1Tx(badMagic)).toThrow(/bad magic/);
    const badNet = tr.wire.slice();
    badNet[40] = 0x4c;
    expect(() => parseLect1Tx(badNet)).toThrow(/network_id/);
    const badReserved = tr.wire.slice();
    badReserved[7] = 1;
    expect(() => parseLect1Tx(badReserved)).toThrow(/reserved/);
    const badTrailer = tr.wire.slice();
    badTrailer[badTrailer.length - 1] = (badTrailer[badTrailer.length - 1]! ^ 1) & 0xff;
    expect(() => parseLect1Tx(badTrailer)).toThrow(/tx_len trailer/);
    // duplicate (prev_txid, vout) inside the same LECT1
    const dup = await signTransfer(
      genesis,
      [
        { txidHex: '22'.repeat(32), vout: 1, key: A, valueLem: 5n },
        { txidHex: '22'.repeat(32), vout: 1, key: A, valueLem: 5n },
      ],
      [{ valueLem: 10n, accountId: A.accountId }],
    );
    expect(() => parseLect1Tx(dup.wire)).toThrow(/duplicate input outpoint/);
    // zero value output rejected
    expect(() =>
      encodeLect1Tx({
        ...tr.tx,
        outputs: [{ valueLem: 0n, accountId: A.accountId }],
      }),
    ).toBeDefined();
    const zeroWire = encodeLect1Tx({ ...tr.tx, outputs: [{ valueLem: 0n, accountId: A.accountId }] });
    expect(() => parseLect1Tx(zeroWire)).toThrow(/must be > 0/);
    // overflow > MAX_SUPPLY rejected on parse
    const bigWire = encodeLect1Tx({
      ...tr.tx,
      outputs: [
        { valueLem: 1_000_000_000_000_000n, accountId: A.accountId },
        { valueLem: 1_000_000_000_000_000n, accountId: A.accountId },
        { valueLem: 1_000_000_000_000_000n, accountId: A.accountId },
      ],
    });
    expect(() => parseLect1Tx(bigWire)).toThrow(/MAX_SUPPLY|exceeds/);
    // exact sig/pubkey lengths: encoder rejects 65-byte sig and 33-byte pubkey
    expect(() =>
      encodeLect1Tx({
        ...tr.tx,
        inputs: [{ ...tr.tx.inputs[0]!, signature: new Uint8Array(65) }],
      }),
    ).toThrow(/sig 64|length mismatch/);
    expect(() =>
      encodeLect1Tx({
        ...tr.tx,
        inputs: [{ ...tr.tx.inputs[0]!, spenderPk: new Uint8Array(33) }],
      }),
    ).toThrow(/pk 32|length mismatch/);
    expect(MAX_SUPPLY_LEM).toBe(21_000_000n * 100_000_000n);
    expect(MAX_SUPPLY_LEM).toBeLessThan(3_000_000_000_000_000n);
  });

  it('verifies real Ed25519: valid ok, 1-bit tamper / wrong key / non-canonical S+L rejected', async () => {
    const A = await genKey();
    const B = await genKey();
    const genesis = 'ef'.repeat(32);
    const tr = await signTransfer(
      genesis,
      [{ txidHex: '33'.repeat(32), vout: 0, key: A, valueLem: 10n }],
      [{ valueLem: 10n, accountId: B.accountId }],
    );
    expect((await verifyLect1Signatures(tr.tx)).ok).toBe(true);

    // 1-bit tamper inside the signature
    const tampered = {
      ...tr.tx,
      inputs: [{ ...tr.tx.inputs[0]!, signature: tr.tx.inputs[0]!.signature.slice() }],
    };
    tampered.inputs[0]!.signature[10] = tampered.inputs[0]!.signature[10]! ^ 0x01;
    expect((await verifyLect1Signatures(tampered)).ok).toBe(false);

    // wrong key: A's valid signature presented under B's pubkey fails Ed25519 verify
    const wrongKey = {
      ...tr.tx,
      inputs: [{ ...tr.tx.inputs[0]!, spenderPk: B.pk }],
    };
    expect((await verifyLect1Signatures(wrongKey)).ok).toBe(false);

    // non-canonical S >= L (S + L): strict RFC 8032 check must reject it
    const sig = tr.tx.inputs[0]!.signature.slice();
    const s = leBigInt(sig.subarray(32, 64));
    const sPlusL = s + ED25519_L;
    expect(sPlusL).toBeLessThan(1n << 256n);
    sig.set(bigIntLE(sPlusL, 32), 32);
    expect(ed25519StrictCheck(A.pk, sig)).toMatchObject({ ok: false });
    expect((await verifyLect1Signatures({ ...tr.tx, inputs: [{ ...tr.tx.inputs[0]!, signature: sig }] })).ok).toBe(false);
    // sanity: the original signature is canonical
    expect(ed25519StrictCheck(A.pk, tr.tx.inputs[0]!.signature).ok).toBe(true);
  });

  it('wrangler.toml enables webcrypto_ed25519_spec_verify (strict canonical Ed25519 in workerd)', () => {
    const toml = readFileSync(path.join(HERE, '..', 'wrangler.toml'), 'utf8');
    expect(toml).toContain('"webcrypto_ed25519_spec_verify"');
  });

  it('publicUtxoRoot commits (outpoint_36B, amount_u64_le, owner) sorted lexicographically by outpoint', async () => {
    const A = await genKey();
    const B = await genKey();
    const e1 = { txid: fromHex('aa'.repeat(32)), vout: 1, valueLem: 100n, accountId: A.accountId };
    const e2 = { txid: fromHex('00'.repeat(32)), vout: 0, valueLem: 200n, accountId: B.accountId };
    const r1 = publicUtxoRoot([e1, e2]);
    const r2 = publicUtxoRoot([e2, e1]);
    expect(r1).toBe(r2);
    expect(r1).toMatch(/^[0-9a-f]{64}$/);
    expect(publicUtxoRoot([{ ...e1, valueLem: 101n }, e2])).not.toBe(r1);
    expect(publicUtxoRoot([{ ...e1, accountId: B.accountId }, e2])).not.toBe(r1);
    // Manually recompute the exact canonical bytes.
    const row = (e: typeof e1) => {
      const out = new Uint8Array(64);
      out.set(e.txid, 0);
      new DataView(out.buffer).setUint32(32, e.vout, true);
      const dv = new DataView(out.buffer);
      dv.setUint32(36, Number(e.valueLem & 0xffffffffn), true);
      dv.setUint32(40, Number((e.valueLem >> 32n) & 0xffffffffn), true);
      out.set(e.accountId, 44);
      return out;
    };
    const expected = toHex(
      sha256(Uint8Array.from([...utf8Encode('LEC_PUBLIC_UTXO_ROOT_V1\0'), ...row(e2), ...row(e1)])),
    );
    expect(r1).toBe(expected);
  });
});

// ───────────────────────────── E2E: faucet mint → LECBLK2 → account ─────────────────────────────

describe('LECT1 E2E — faucet mint, LECBLK2 mining, public account, wallet compact sync', () => {
  it('faucet claim creates a real signed mint tx → mined in LECBLK2 → public_utxos/account/values/compact/wasm all real', async () => {
    const node = await makeNode();
    const A = await genKey();
    const meta0 = node.doObj.readMeta();

    // 1) Faucet claim returns a real mint_txid.
    const claim = await httpJson('POST', '/v1/faucet', JSON.stringify({ address: A.address }), { 'content-type': 'application/json' }, node.env);
    expect(claim.status).toBe(200);
    expect(claim.body!.mint_state).toBe('pending');
    expect(claim.body!.mint_txid).toMatch(/^[0-9a-f]{64}$/);
    expect(claim.body!.amount_lem).toBe(FAUCET_DRIP_LEM);
    const mintTxid = claim.body!.mint_txid as string;
    expect(claim.body!.claim_id).toBeGreaterThan(0);

    // 2) Pending incoming is visible honestly; confirmed is still 0.
    const before = await accountView(node, A.address);
    expect(before.status).toBe(200);
    expect(before.body!.confirmed_lem).toBe(0);
    expect(before.body!.pending_in_lem).toBe(FAUCET_DRIP_LEM);
    expect(before.body!.incoming_pending).toEqual([{ txid: mintTxid, value_lem: FAUCET_DRIP_LEM, vout: 0 }]);
    expect(before.body!.account_id).toBe(A.accountIdHex);

    // 3) /v1/work advertises the pending public tx; miner builds a LECBLK2 from it.
    const work = await freshWork(node);
    expect(work.status).toBe(200);
    expect(work.body!.pending.public_hex).toHaveLength(1);
    const parsedWork = parseWorkBody(work.body, node.now.value);
    expect(parsedWork.pendingPublic).toHaveLength(1);
    const pendingBytes = fromHex(work.body!.pending.public_hex[0] as string);
    expect(parseLect1Tx(pendingBytes).kind).toBe(LECT1_KIND_MINT);
    const wire2 = encodeBlockWire(
      {
        version: 1,
        networkId: 1,
        height: 1n,
        prevHash: new Uint8Array(32),
        timestamp: 0n,
        noteRoot: new Uint8Array(32),
        nullifierRoot: new Uint8Array(32),
        valuePoolsRoot: new Uint8Array(32),
        turnstileRoot: new Uint8Array(32),
        validatorSetRoot: new Uint8Array(32),
        noteTreeSize: 0n,
        nullifierTreeSize: 0n,
        feeStep: 1n,
        circuitVersion: 3,
        minerPk: new Uint8Array(32),
        payoutAddrHash: new Uint8Array(32),
        target: 1n << 52n,
        nonce: 1n,
      },
      [],
      [pendingBytes],
    );
    expect(new TextDecoder().decode(wire2.subarray(0, 7))).toBe(LECBLK2_MAGIC);
    const pw = parseBlockWire(wire2);
    expect(pw.wireVersion).toBe(2);
    expect(pw.publicTxs).toHaveLength(1);
    expect(pw.publicTxs[0]).toEqual(pendingBytes);

    // 4) Mine block 1 packing the mint.
    const mined = await mineNext(node, { publicTxs: [pendingBytes] });
    expect(mined.status, JSON.stringify(mined.body)).toBe(202);
    expect(mined.body!.publicTxCount).toBe(1);

    // 5) Confirmed balance from real public_utxos + value pools + value_pools_root.
    const after = await accountView(node, A.address);
    expect(after.body!.confirmed_lem).toBe(FAUCET_DRIP_LEM);
    expect(after.body!.pending_in_lem).toBe(0);
    expect(after.body!.utxos).toHaveLength(1);
    expect(after.body!.utxos[0]).toMatchObject({
      txid: mintTxid,
      vout: 0,
      value_lem: FAUCET_DRIP_LEM,
      height: 1,
      finalized: false,
      spendable: false,
    });
    const meta1 = node.doObj.readMeta();
    const root1 = publicUtxoRoot([
      { txid: fromHex(mintTxid), vout: 0, valueLem: BigInt(FAUCET_DRIP_LEM), accountId: A.accountId },
    ]);
    expect(meta1.value_pools_root).toBe(root1);
    expect(meta1.value_pools_root).not.toBe(meta0.value_pools_root);
    expect(meta1.public_utxo_supply_lem).toBe(String(FAUCET_DRIP_LEM));
    expect(meta1.faucet_minted_lem).toBe(String(FAUCET_DRIP_LEM));
    const tip = await httpJson('GET', '/v1/tip', undefined, {}, node.env);
    expect(tip.body!.value_pools_root).toBe(root1);
    const vp = await httpJson('GET', '/v1/value-pools', undefined, {}, node.env);
    expect(vp.body).toMatchObject({
      public_utxo_supply_lem: FAUCET_DRIP_LEM,
      testnet_faucet_minted_lem: FAUCET_DRIP_LEM,
      public_tx_count: 1,
      public_utxo_count: 1,
    });
    // schedule projection fields untouched
    expect(vp.body!.transparent_supply).toBe(deriveValuePools(1, meta1.bootstrap_epoch_end * 60).transparent_supply);

    // 6) Compact feed carries the public tx in the wallet-compatible shape.
    const compact = await httpJson('GET', '/v1/compact?start=0&count=10', undefined, {}, node.env);
    expect(compact.status).toBe(200);
    const b1 = compact.body!.blocks[1];
    expect(b1.txs).toHaveLength(1);
    expect(b1.txs[0]).toMatchObject({
      txid: mintTxid,
      action_slots: 0,
      actions: [],
      nullifiers: [],
      kind: 'public',
      public: { type: 'mint', in_count: 0, out_count: 1, outputs: [{ value_lem: FAUCET_DRIP_LEM, account_id: A.accountIdHex }] },
    });
    expect(b1.metadata.value_pools_root).toBe(root1);

    // 7) Real wallet WASM `scan_compact_page` stays green on blocks containing LECT1 txs.
    const wasm = await loadWalletWasm();
    const phrase = wasm.generate_recovery_phrase();
    const wallet = wasm.LecWallet.fromPhrase(phrase, 0, 0x54, 0);
    try {
      const rep = JSON.parse(wallet.scan_compact_page(JSON.stringify(compact.body), 1n)) as {
        ok: boolean;
        code?: string;
        blocks_scanned?: number;
        last_height?: number;
        frontier_root?: string;
      };
      expect(rep.code === 'E-0402').toBe(false);
      expect(rep.ok).toBe(true);
      expect(rep.blocks_scanned).toBe(2);
      expect(rep.last_height).toBe(1);
      expect(rep.frontier_root).toBe(EMPTY_NOTE_TREE_ROOT_HEX);
    } finally {
      wallet.free();
    }
    // wallet-pwa flat-metadata shape also scans cleanly.
    const flatPage = {
      snapshot: compact.body!.snapshot,
      start: compact.body!.start,
      count: compact.body!.count,
      blocks: compact.body!.blocks.map((b: any) => ({
        height: b.height,
        hash: b.hash,
        prev_hash: b.prev_hash,
        timestamp: b.timestamp,
        finality: b.finality,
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
    const walletFlat = wasm.LecWallet.fromPhrase(wasm.generate_recovery_phrase(), 0, 0x54, 0);
    try {
      const repFlat = JSON.parse(walletFlat.scan_compact_page(JSON.stringify(flatPage), 1n)) as { ok: boolean; code?: string };
      expect(repFlat.code === 'E-0402').toBe(false);
      expect(repFlat.ok).toBe(true);
    } finally {
      walletFlat.free();
    }

    // 8) Shielded zut… address: ledger claim still works, mint honestly not created.
    const zut = bech32mEncodeRaw('zut', Uint8Array.from([1, 0x54, 1, 43, 0, ...new Uint8Array(43), 2, 66, 6, ...new Uint8Array(1602), 3, 32, 0, ...new Uint8Array(32)]));
    node.now.value += FAUCET_COOLDOWN_SECONDS + 5;
    const zClaim = await httpJson('POST', '/v1/faucet', JSON.stringify({ address: zut }), { 'content-type': 'application/json' }, node.env);
    expect(zClaim.status).toBe(200);
    expect(zClaim.body!.mint_txid).toBeNull();
    expect(zClaim.body!.mint_state).toBe('unsupported_address');
  });

  it('faucet mint without a configured operator key is honest: mint_txid null, mint_state unconfigured, no row written', async () => {
    const node = await makeNode({ FAUCET_SIGNING_KEY: undefined }, { FAUCET_SIGNING_KEY: undefined });
    const A = await genKey();
    const claim = await httpJson('POST', '/v1/faucet', JSON.stringify({ address: A.address }), { 'content-type': 'application/json' }, node.env);
    expect(claim.status).toBe(200);
    expect(claim.body!.mint_txid).toBeNull();
    expect(claim.body!.mint_state).toBe('unconfigured');
    const rows = node.tdo.sql.db.prepare('SELECT COUNT(*) AS c FROM pending_public_txs').get() as { c: number };
    expect(Number(rows.c)).toBe(0);
  });
});

// ───────────────────────────── E2E: transfer + all adversarial rejections ─────────────────────────────

describe('LECT1 E2E — Wallet A → Wallet B transfer, conservation, double-spend, adversarial matrix', () => {
  async function fundedNode(): Promise<{ node: Node; A: Key; B: Key; mintTxid: string; mintNonce: bigint }> {
    const node = await makeNode();
    const A = await genKey();
    const B = await genKey();
    const claim = await httpJson('POST', '/v1/faucet', JSON.stringify({ address: A.address }), { 'content-type': 'application/json' }, node.env);
    expect(claim.status).toBe(200);
    const work = await freshWork(node);
    const pending = (work.body!.pending.public_hex as string[]).map((h) => fromHex(h));
    const m = await mineNext(node, { publicTxs: pending });
    expect(m.status, JSON.stringify(m.body)).toBe(202);
    return { node, A, B, mintTxid: claim.body!.mint_txid as string, mintNonce: BigInt(claim.body!.claim_id as number) };
  }

  it('valid A→B transfer: accepted 202, packed by miner into LECBLK2, balances move, Σin==Σout, compact + root', async () => {
    const { node, A, B, mintTxid } = await fundedNode();
    const meta1 = node.doObj.readMeta();
    const tr = await signTransfer(
      meta1.genesis_hash,
      [{ txidHex: mintTxid, vout: 0, key: A, valueLem: BigInt(FAUCET_DRIP_LEM) }],
      [
        { valueLem: 300_000_000n, accountId: B.accountId },
        { valueLem: 700_000_000n, accountId: A.accountId },
      ],
    );
    const sub = await httpJson('POST', '/v1/submit', tr.wire, { 'content-type': 'application/lec-action-bundle' }, node.env);
    expect(sub.status, JSON.stringify(sub.body)).toBe(202);
    expect(sub.body).toMatchObject({ ok: true, txid: tr.txid, state: 'accepted', kind: 'public' });
    // Idempotent replay returns the same accepted state (no double effect).
    const replay = await httpJson('POST', '/v1/submit', tr.wire, {}, node.env);
    expect(replay.status).toBe(202);
    expect(replay.body!.txid).toBe(tr.txid);
    expect(replay.body!.duplicate).toBe(true);

    // Pending views: A outgoing reserved, B incoming pending.
    const aPend = await accountView(node, A.address);
    expect(aPend.body!.pending_out_lem).toBe(FAUCET_DRIP_LEM);
    expect(aPend.body!.utxos[0].reserved_by).toBe(tr.txid);
    const bPend = await accountView(node, B.address);
    expect(bPend.body!.confirmed_lem).toBe(0);
    expect(bPend.body!.pending_in_lem).toBe(300_000_000);
    expect(bPend.body!.incoming_pending[0]).toMatchObject({ txid: tr.txid, value_lem: 300_000_000 });

    // Miner packs pending from /v1/work (no caller-supplied tx).
    const work = await freshWork(node);
    const pending = (work.body!.pending.public_hex as string[]).map((h) => fromHex(h));
    expect(pending).toHaveLength(1);
    expect(pending[0]).toEqual(tr.wire);
    const mined = await mineNext(node, { publicTxs: pending });
    expect(mined.status, JSON.stringify(mined.body)).toBe(202);
    expect(mined.body!.publicTxCount).toBe(1);

    // Balances move: A 7 LEC, B 3 LEC; total public supply conserved = 10 LEC.
    const a = await accountView(node, A.address);
    const b = await accountView(node, B.address);
    expect(a.body!.confirmed_lem).toBe(700_000_000);
    expect(a.body!.pending_out_lem).toBe(0);
    expect(b.body!.confirmed_lem).toBe(300_000_000);
    expect(b.body!.pending_in_lem).toBe(0);
    expect(a.body!.confirmed_lem + b.body!.confirmed_lem).toBe(FAUCET_DRIP_LEM);
    expect(a.body!.utxos).toHaveLength(1);
    expect(b.body!.utxos).toHaveLength(1);

    const meta2 = node.doObj.readMeta();
    expect(meta2.public_utxo_supply_lem).toBe(String(FAUCET_DRIP_LEM));
    expect(meta2.faucet_minted_lem).toBe(String(FAUCET_DRIP_LEM));
    const root2 = publicUtxoRoot([
      { txid: fromHex(tr.txid), vout: 0, valueLem: 300_000_000n, accountId: B.accountId },
      { txid: fromHex(tr.txid), vout: 1, valueLem: 700_000_000n, accountId: A.accountId },
    ]);
    expect(meta2.value_pools_root).toBe(root2);
    expect(meta2.value_pools_root).not.toBe(meta1.value_pools_root);
    // The next block's header commits to the previous block's post-state root.
    const win = node.doObj.getPowWindow();
    expect(win.tip.value_pools_root).toBe(root2);

    // Compact feed now carries 1 public tx in block 2 (transfer) alongside block 1 mint.
    const compact = await httpJson('GET', '/v1/compact?start=0&count=5', undefined, {}, node.env);
    expect(compact.body!.blocks[2].txs).toHaveLength(1);
    expect(compact.body!.blocks[2].txs[0]).toMatchObject({
      txid: tr.txid,
      kind: 'public',
      action_slots: 0,
      actions: [],
      public: {
        type: 'public',
        in_count: 1,
        out_count: 2,
        inputs: [{ txid: mintTxid, vout: 0 }],
        outputs: [
          { value_lem: 300_000_000, account_id: B.accountIdHex },
          { value_lem: 700_000_000, account_id: A.accountIdHex },
        ],
      },
    });
    // Wallet WASM still syncs the full 0..2 page.
    const wasm = await loadWalletWasm();
    const wallet = wasm.LecWallet.fromPhrase(wasm.generate_recovery_phrase(), 0, 0x54, 0);
    try {
      const rep = JSON.parse(wallet.scan_compact_page(JSON.stringify(compact.body), 2n)) as {
        ok: boolean;
        code?: string;
        blocks_scanned?: number;
        frontier_root?: string;
      };
      expect(rep.code === 'E-0402').toBe(false);
      expect(rep.ok).toBe(true);
      expect(rep.blocks_scanned).toBe(3);
      expect(rep.frontier_root).toBe(EMPTY_NOTE_TREE_ROOT_HEX);
    } finally {
      wallet.free();
    }
  });

  it('rejects bad sig, wrong owner (422), conservation, double-spend (post-confirm 409, intra-mempool 409), unknown outpoint, wrong genesis, expiry, mint via submit (403)', async () => {
    const { node, A, B, mintTxid, mintNonce } = await fundedNode();
    const genesis = node.doObj.readMeta().genesis_hash;
    const goodInput = { txidHex: mintTxid, vout: 0, key: A, valueLem: BigInt(FAUCET_DRIP_LEM) };

    // bad Ed25519 signature → 400 E-1103
    const bad = await signTransfer(genesis, [goodInput], [{ valueLem: BigInt(FAUCET_DRIP_LEM), accountId: B.accountId }]);
    bad.tx.inputs[0]!.signature[5] = bad.tx.inputs[0]!.signature[5]! ^ 0xff;
    const badWire = encodeLect1Tx(bad.tx);
    const rBad = await httpJson('POST', '/v1/submit', badWire, {}, node.env);
    expect(rBad.status).toBe(400);
    expect(rBad.body!.error.lec_code).toBe('E-1103');
    expect(rBad.body!.error.message).toMatch(/PROOF_INVALID/);

    // valid Ed25519 sig by the WRONG owner (B signs spending A's UTXO) → 422 INPUT_OWNER_MISMATCH
    const wrongOwner = await signTransfer(genesis, [goodInput], [{ valueLem: BigInt(FAUCET_DRIP_LEM), accountId: B.accountId }], {
      ownerKeysOverride: [B],
    });
    const rOwner = await httpJson('POST', '/v1/submit', wrongOwner.wire, {}, node.env);
    expect(rOwner.status, JSON.stringify(rOwner.body)).toBe(422);
    expect(rOwner.body!.error.message).toMatch(/INPUT_OWNER_MISMATCH/);

    // Σin != Σout (in 10 LEC, out 9 LEC) → 400 VALUE_CONSERVATION
    const unconserved = await signTransfer(genesis, [goodInput], [{ valueLem: 900_000_000n, accountId: B.accountId }]);
    const rCons = await httpJson('POST', '/v1/submit', unconserved.wire, {}, node.env);
    expect(rCons.status).toBe(400);
    expect(rCons.body!.error.message).toMatch(/VALUE_CONSERVATION/);

    // Σout > Σin (in 10, out 11) → rejected
    const inflate = await signTransfer(genesis, [goodInput], [{ valueLem: 1_100_000_000n, accountId: B.accountId }]);
    const rInf = await httpJson('POST', '/v1/submit', inflate.wire, {}, node.env);
    expect(rInf.status).toBe(400);
    expect(rInf.body!.error.message).toMatch(/VALUE_CONSERVATION/);

    // unknown outpoint → 409 E-1104
    const unknown = await signTransfer(
      genesis,
      [{ txidHex: '99'.repeat(32), vout: 0, key: A, valueLem: 10n }],
      [{ valueLem: 10n, accountId: B.accountId }],
    );
    const rUnk = await httpJson('POST', '/v1/submit', unknown.wire, {}, node.env);
    expect(rUnk.status).toBe(409);
    expect(rUnk.body!.error.message).toMatch(/UNKNOWN_OUTPOINT/);

    // wrong genesis (validly signed for another chain) → 400 GENESIS_MISMATCH
    const otherGenesis = '77'.repeat(32);
    const crossChain = await signTransfer(otherGenesis, [goodInput], [{ valueLem: BigInt(FAUCET_DRIP_LEM), accountId: B.accountId }]);
    const rGen = await httpJson('POST', '/v1/submit', crossChain.wire, {}, node.env);
    expect(rGen.status).toBe(400);
    expect(rGen.body!.error.message).toMatch(/GENESIS_MISMATCH/);

    // mint through public POST /v1/submit → 403 MINT_NOT_ALLOWED
    const mint = await buildMintTx(genesis, B.accountId, 999n, fromHex(FAUCET_SEED_HEX));
    const rMint = await httpJson('POST', '/v1/submit', mint.wire, {}, node.env);
    expect(rMint.status).toBe(403);
    expect(rMint.body!.error.message).toMatch(/MINT_NOT_ALLOWED/);

    // expired tx: expiry_height = 0? set expiry to 0 is no expiry; set to tip (1) is still valid;
    // advance tip to 2 first via an empty block, then expiry=1 rejects.
    const e = await mineNext(node);
    expect(e.status).toBe(202);
    const expired = await signTransfer(genesis, [goodInput], [{ valueLem: BigInt(FAUCET_DRIP_LEM), accountId: B.accountId }], {
      expiryHeight: 1n,
    });
    const rExp = await httpJson('POST', '/v1/submit', expired.wire, {}, node.env);
    expect(rExp.status).toBe(400);
    expect(rExp.body!.error.message).toMatch(/LECT1_EXPIRED/);

    // First valid transfer lands in mempool; a second tx spending the same outpoint → 409 OUTPOINT_RESERVED.
    const tx1 = await signTransfer(genesis, [goodInput], [{ valueLem: 400_000_000n, accountId: B.accountId }, { valueLem: 600_000_000n, accountId: A.accountId }]);
    expect((await httpJson('POST', '/v1/submit', tx1.wire, {}, node.env)).status).toBe(202);
    const tx2 = await signTransfer(genesis, [goodInput], [{ valueLem: BigInt(FAUCET_DRIP_LEM), accountId: B.accountId }]);
    const rDup = await httpJson('POST', '/v1/submit', tx2.wire, {}, node.env);
    expect(rDup.status).toBe(409);
    expect(rDup.body!.error.message).toMatch(/OUTPOINT_RESERVED/);

    // Mine tx1; then spending the same outpoint again is post-confirm NULLIFIER_SPENT 409.
    const w = await freshWork(node);
    const pending = (w.body!.pending.public_hex as string[]).map((h) => fromHex(h));
    expect(pending).toContainEqual(tx1.wire);
    const mined = await mineNext(node, { publicTxs: pending });
    expect(mined.status, JSON.stringify(mined.body)).toBe(202);
    const tx3 = await signTransfer(genesis, [goodInput], [{ valueLem: BigInt(FAUCET_DRIP_LEM), accountId: B.accountId }]);
    // tx3 has identical canonical bytes to tx2 except same → distinct from tx1 (already mined? tx1 different outputs) and tx2 wasn't accepted.
    const rSpent = await httpJson('POST', '/v1/submit', tx3.wire, {}, node.env);
    expect(rSpent.status).toBe(409);
    expect(rSpent.body!.error.message).toMatch(/NULLIFIER_SPENT/);

    // Duplicate mint_nonce (a DIFFERENT mint tx with the same claim nonce) via the faucet DO path → 409 DUPLICATE_MINT
    const mintOther = await buildMintTx(genesis, B.accountId, mintNonce, fromHex(FAUCET_SEED_HEX));
    const doRes = await node.doObj.fetch(
      new Request('https://chain-do.internal/internal/submit-public', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ bytes_hex: toHex(mintOther.wire), verified: true, source: 'faucet', nowSec: node.now.value }),
      }),
    );
    expect(doRes.status).toBe(409);
    const doBody = (await doRes.json()) as { error: { message: string } };
    expect(doBody.error.message).toMatch(/DUPLICATE_MINT/);

    // Submitting the SAME mint tx bytes again is idempotent (no double mint).
    const sameMint = await buildMintTx(genesis, A.accountId, mintNonce, fromHex(FAUCET_SEED_HEX));
    expect(sameMint.txid).toBe(mintTxid);
    const sameRes = await node.doObj.fetch(
      new Request('https://chain-do.internal/internal/submit-public', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ bytes_hex: toHex(sameMint.wire), verified: true, source: 'faucet', nowSec: node.now.value }),
      }),
    );
    expect(sameRes.status).toBe(202);
    const sameBody = (await sameRes.json()) as { duplicate?: boolean };
    expect(sameBody.duplicate).toBe(true);
    expect(node.doObj.readMeta().faucet_minted_lem).toBe(String(FAUCET_DRIP_LEM));
  });

  it('enforces public mempool cap (256 verified) → 503 E-1107, and unverified rows cannot starve valid txs', async () => {
    const { node, A, B, mintTxid } = await fundedNode();
    const genesis = node.doObj.readMeta().genesis_hash;
    const sql = node.tdo.sql.db;
    // Fill 1024 unverified LECT1-style pending rows: verified cap only counts verified=1.
    for (let i = 0; i < 1024; i++) {
      const txid = sha256(utf8Encode(`fake-unverified-${i}`));
      sql.prepare('INSERT INTO pending_public_txs (txid, kind, received_at, expiry_height, payload, verified, mint_nonce) VALUES (?, 1, ?, 0, ?, 0, NULL)').run(
        txid,
        NOW + i,
        new Uint8Array([1, 2, 3]),
      );
    }
    const tr = await signTransfer(genesis, [{ txidHex: mintTxid, vout: 0, key: A, valueLem: BigInt(FAUCET_DRIP_LEM) }], [{ valueLem: BigInt(FAUCET_DRIP_LEM), accountId: B.accountId }]);
    const okRes = await httpJson('POST', '/v1/submit', tr.wire, {}, node.env);
    expect(okRes.status, JSON.stringify(okRes.body)).toBe(202);
    // Now fill verified pending to the cap (255 more) and submit another → 503 E-1107.
    sql.prepare('DELETE FROM pending_public_txs WHERE verified = 0').run();
    for (let i = 0; i < PUBLIC_MEMPOOL_CAP; i++) {
      const txid = sha256(utf8Encode(`fake-verified-${i}`));
      sql.prepare('INSERT INTO pending_public_txs (txid, kind, received_at, expiry_height, payload, verified, mint_nonce) VALUES (?, 1, ?, 0, ?, 1, NULL)').run(
        txid,
        NOW + i,
        new Uint8Array([1, 2, 3]),
      );
    }
    const tr2 = await signTransfer(genesis, [{ txidHex: mintTxid, vout: 0, key: A, valueLem: BigInt(FAUCET_DRIP_LEM) }], [{ valueLem: BigInt(FAUCET_DRIP_LEM), accountId: A.accountId }]);
    const fullRes = await httpJson('POST', '/v1/submit', tr2.wire, {}, node.env);
    expect(fullRes.status).toBe(503);
    expect(fullRes.body!.error.lec_code).toBe('E-1107');
  });

  it('LECBLK2 adversarial: duplicate outpoint across two txs in one block, hidden invalid tx rolls back atomically, trailing bytes rejected', async () => {
    const { node, A, B, mintTxid } = await fundedNode();
    const genesis = node.doObj.readMeta().genesis_hash;
    const sql = node.tdo.sql.db;
    const stateSnapshot = () => ({
      tip: node.doObj.readMeta().tip_height,
      utxos: Number((sql.prepare('SELECT COUNT(*) AS c FROM public_utxos').get() as { c: number }).c),
      txs: Number((sql.prepare('SELECT COUNT(*) AS c FROM public_txs').get() as { c: number }).c),
      pending: Number((sql.prepare('SELECT COUNT(*) AS c FROM pending_public_txs').get() as { c: number }).c),
      root: node.doObj.readMeta().value_pools_root,
    });

    const input = { txidHex: mintTxid, vout: 0, key: A, valueLem: BigInt(FAUCET_DRIP_LEM) };
    // Two distinct valid txs (different outputs → different txids) spending the SAME outpoint in ONE LECBLK2.
    const d1 = await signTransfer(genesis, [input], [{ valueLem: 100_000_000n, accountId: B.accountId }, { valueLem: 900_000_000n, accountId: A.accountId }]);
    const d2 = await signTransfer(genesis, [input], [{ valueLem: 200_000_000n, accountId: B.accountId }, { valueLem: 800_000_000n, accountId: A.accountId }]);
    expect(d1.txid).not.toBe(d2.txid);
    const before = stateSnapshot();
    const dupBlock = await mineNext(node, { publicTxs: [d1.wire, d2.wire] });
    expect(dupBlock.status).toBe(409);
    expect(dupBlock.body!.error.message).toMatch(/duplicate outpoint .* across two public txs/);
    expect(stateSnapshot()).toEqual(before);

    // Hidden invalid tx inside LECBLK2: tx1 valid, tx2 conservation-invalid → whole block rolls back atomically.
    const validTx = await signTransfer(genesis, [input], [{ valueLem: 400_000_000n, accountId: B.accountId }, { valueLem: 600_000_000n, accountId: A.accountId }]);
    const invalidTx = await signTransfer(
      genesis,
      [{ ...input, txidHex: 'cc'.repeat(32) }],
      [{ valueLem: 10n, accountId: B.accountId }],
    );
    // invalidTx points at a non-existent outpoint (unknown) — valid signature & shape, invalid state.
    const rollBlock = await mineNext(node, { publicTxs: [validTx.wire, invalidTx.wire] });
    expect(rollBlock.status).toBeGreaterThanOrEqual(400);
    expect(stateSnapshot()).toEqual(before);
    // Storage-level proof of rollback: tx1's output was never inserted despite being applied first.
    const rows = sql.prepare('SELECT COUNT(*) AS c FROM public_utxos WHERE txid = ?').get(fromHex(validTx.txid)) as { c: number };
    expect(Number(rows.c)).toBe(0);

    // Then mine tx1 alone: accepted (atomic rollback left no residue).
    const okBlock = await mineNext(node, { publicTxs: [validTx.wire] });
    expect(okBlock.status, JSON.stringify(okBlock.body)).toBe(202);

    // Trailing bytes on LECBLK2 and LECBLK1 decoders are rejected.
    const wireOk = rollBlock.wire;
    expect(() => parseBlockWire(Uint8Array.from([...wireOk, 0]))).toThrow(/BLOCK_WIRE/);
    const v1 = encodeBlockWire(
      decodeHeaderFromWire(wireOk),
      [],
      [],
    );
    expect(parseBlockWire(v1).wireVersion).toBe(1);
    expect(() => parseBlockWire(Uint8Array.from([...v1, 7]))).toThrow(/BLOCK_WIRE/);
  });

  it('Suçuk #679 fixes: intra-bundle duplicate nullifier, stored-verified idempotency replay, unverified rows do not lock nullifiers, anchor history check', async () => {
    const node = await makeNode();
    const doObj = node.doObj;
    const now = node.now.value;

    // 1) intra-bundle duplicate nullifier rejected at submitBundle
    const bundle = buildBundle(2, { seed: 42 });
    const dup = bundle.slice();
    // action 0 nf @ 202+32..64 ; action 1 nf @ 202+1529+32..64
    const nf0 = bundle.subarray(202 + 32, 202 + 64);
    dup.set(nf0, 202 + 1529 + 32);
    expect(() => doObj.submitBundle(dup, { nowSec: now, verified: true })).toThrow(/duplicate nullifier inside bundle/);

    // 2) idempotency replay returns the STORED verification state, not the caller's param.
    const b1 = buildBundle(2, { seed: 51 });
    const first = doObj.submitBundle(b1, { nowSec: now, idempotencyKey: 'idem-1', verified: false });
    expect(first).toMatchObject({ state: 'pending_verification', verified: false });
    const replayAsVerified = doObj.submitBundle(b1, { nowSec: now, idempotencyKey: 'idem-1', verified: true });
    expect(replayAsVerified).toMatchObject({ state: 'pending_verification', verified: false });

    const b2 = buildBundle(2, { seed: 52 });
    const firstVerified = doObj.submitBundle(b2, { nowSec: now, idempotencyKey: 'idem-2', verified: true });
    expect(firstVerified).toMatchObject({ state: 'accepted', verified: true });
    const replayAsUnverified = doObj.submitBundle(b2, { nowSec: now, idempotencyKey: 'idem-2', verified: false });
    expect(replayAsUnverified).toMatchObject({ state: 'accepted', verified: true });

    // 3) unverified rows never lock pending_nullifiers; verified bundle with same nullifiers is accepted.
    const b3 = buildBundle(2, { seed: 53 });
    doObj.submitBundle(b3, { nowSec: now, verified: false });
    const nfCount = (seed: number) => Number((node.tdo.sql.db.prepare('SELECT COUNT(*) AS c FROM pending_nullifiers').get() as { c: number }).c);
    expect(nfCount(0)).toBe(firstVerified.actionWeight); // only the verified bundle (b2, 2 nullifiers)
    const b3v = doObj.submitBundle(b3, { nowSec: now, verified: true });
    expect(b3v).toMatchObject({ state: 'accepted', verified: true });

    // 4) anchor check against canonical note-root history (active once the note tree has real state).
    const anchorNode = await makeNode();
    const ad = anchorNode.doObj;
    const rootHex = 'ab'.repeat(32);
    const meta: ChainMeta = { ...ad.readMeta(), note_tree_size: 2, note_root: rootHex };
    ad.replaceMeta(meta);
    ad.sql.exec(`INSERT INTO note_roots_seen (note_root, height) VALUES (?1, 0)`, rootHex);
    const badBundle = buildBundle(2, { seed: 61, anchorFill: 0x11 });
    expect(() => ad.submitBundle(badBundle, { nowSec: anchorNode.now.value, verified: true })).toThrow(
      /STALE_ANCHOR_OR_BAD_PARENT/,
    );
    const goodAnchorBundle = buildBundle(2, { seed: 62 });
    goodAnchorBundle.set(fromHex(rootHex), 10); // anchor field offset 10..42
    const accepted = ad.submitBundle(goodAnchorBundle, { nowSec: anchorNode.now.value, verified: true });
    expect(accepted.ok).toBe(true);
  });
});

function decodeHeaderFromWire(wire: Uint8Array) {
  return parseBlockWire(wire).header;
}

// ───────────────────────────── QC finality ─────────────────────────────

describe('Real 5/7 Ed25519 QC finality (Jack #683 / Bob #685)', () => {
  it('auto-finalizes every admitted block via the finalizer, exposes the honest label, and per-height finality advances finalized_height', async () => {
    const node = await makeNode({ BOOTSTRAP_VALIDATOR_MASTER_SEED: VALIDATOR_MASTER }, { BOOTSTRAP_VALIDATOR_MASTER_SEED: VALIDATOR_MASTER });
    const A = await genKey();
    const claim = await httpJson('POST', '/v1/faucet', JSON.stringify({ address: A.address }), { 'content-type': 'application/json' }, node.env);
    expect(claim.status).toBe(200);
    const work = await freshWork(node);
    const mined1 = await mineNext(node, { publicTxs: (work.body!.pending.public_hex as string[]).map((h) => fromHex(h)) });
    expect(mined1.status, JSON.stringify(mined1.body)).toBe(202);
    // finalizeTip ran inline (no ctx.waitUntil) → finalized_height == 1 with a real QC.
    const tip1 = await httpJson('GET', '/v1/tip', undefined, {}, node.env);
    expect(tip1.body!.finalized_height).toBe(1);
    expect(tip1.body!.finalized_hash).toBe(mined1.hashHex);
    expect(tip1.body!.finality_state).toBe('FINALIZED_QC');
    const cps = node.tdo.sql.db.prepare('SELECT height, epoch, qc_phase, roots FROM finality_checkpoints ORDER BY height').all() as Array<{
      height: number;
      epoch: number;
      qc_phase: string;
      roots: Uint8Array;
    }>;
    expect(cps).toHaveLength(1);
    expect(cps[0]).toMatchObject({ height: 1, epoch: 0, qc_phase: 'bootstrap_5_7' });
    expect(toHex(cps[0]!.roots)).toMatch(/^[0-9a-f]{64}$/);

    // Account UTXO is now finalized + spendable (public coins: no 2-block lag).
    const acct = await accountView(node, A.address);
    expect(acct.body!.utxos[0]).toMatchObject({ finalized: true, spendable: true });

    // Second block in the SAME epoch advances finality again (per-height, not once per 60 blocks).
    const mined2 = await mineNext(node);
    expect(mined2.status).toBe(202);
    const tip2 = await httpJson('GET', '/v1/tip', undefined, {}, node.env);
    expect(tip2.body!.finalized_height).toBe(2);
    expect(tip2.body!.finalized_hash).toBe(mined2.hashHex);

    // /v1/status reports the honest single-operator testnet label + validator set.
    const status = await httpJson('GET', '/v1/status', undefined, {}, node.env);
    expect(status.status).toBe(200);
    expect(status.body!.finality_model).toBe('single-operator testnet bootstrap set (7 keys, 5/7)');
    expect(status.body!.finality_model).not.toMatch(/decentral/i);
    expect(status.body!.finality_quorum).toBe('5/7');
    expect(status.body!.validator_count).toBe(7);
    expect(status.body!.validators).toHaveLength(7);
    const pubkeys = (status.body!.validators as Array<{ index: number; pubkey: string }>).map((v) => v.pubkey);
    expect(new Set(pubkeys).size).toBe(7);
    expect(pubkeys).toEqual(await resolveValidatorPubkeys({ BOOTSTRAP_VALIDATOR_MASTER_SEED: VALIDATOR_MASTER }));
  });

  it('verifyFinalityQc: accepts 7/7 and 5/7; rejects 4/7, duplicate signer, wrong chain/height/hash/set root, unknown pubkey, non-signer slot, S+L, bad aggregate length', async () => {
    const seeds = deriveValidatorSeeds({ BOOTSTRAP_VALIDATOR_MASTER_SEED: VALIDATOR_MASTER })!;
    expect(seeds).toHaveLength(7);
    const pubkeys = await resolveValidatorPubkeys({ BOOTSTRAP_VALIDATOR_MASTER_SEED: VALIDATOR_MASTER });
    const ctx = {
      chainId: 'lec-cloud-1',
      networkId: 1,
      genesisHash: '12'.repeat(32),
      validatorSetRoot: toHex(sha256(utf8Encode('LEC_BOOTSTRAP_7_V1'))),
      validatorPubkeys: pubkeys,
    };
    const hash = '34'.repeat(32);
    const p = { chainId: ctx.chainId, networkId: 1, genesisHash: ctx.genesisHash, validatorSetRoot: ctx.validatorSetRoot, height: 7, hash };

    const qc5 = await makeQc(seeds, [0, 1, 2, 3, 4], p);
    expect(await verifyFinalityQc(qc5, ctx)).toMatchObject({ ok: true, count: 5, required: 5 });
    const qc7 = await buildFinalityQc({ ...p, seeds });
    expect(await verifyFinalityQc(qc7, ctx)).toMatchObject({ ok: true, count: 7 });

    // 4/7 rejected
    const qc4 = await makeQc(seeds, [0, 1, 2, 3], p);
    expect(await verifyFinalityQc(qc4, ctx)).toMatchObject({ ok: false, count: 4 });
    expect((await verifyFinalityQc(qc4, ctx)).reason).toMatch(/BOOTSTRAP_QUORUM_NOT_MET/);

    // duplicate signer (same signature in two set slots) rejected
    const dupSig = fromHex(qc5.aggregate_sig);
    dupSig.set(dupSig.subarray(0, 64), 64);
    const qcDup = { ...qc5, aggregate_sig: toHex(dupSig) };
    expect((await verifyFinalityQc(qcDup, ctx)).reason).toMatch(/QC_DUPLICATE_SIGNER/);

    // non-signer slot must be zero
    const nz = fromHex(qc7.aggregate_sig);
    nz[6 * 64] = 1;
    expect((await verifyFinalityQc({ ...qc7, signer_bitmap: '1f', aggregate_sig: toHex(nz) }, ctx)).reason).toMatch(/NON_SIGNER_SLOT/);

    // wrong height / hash / chain / genesis / set root
    expect((await verifyFinalityQc(qc5, { ...ctx, chainId: 'other-chain' })).ok).toBe(false);
    expect((await verifyFinalityQc(qc5, { ...ctx, genesisHash: '99'.repeat(32) })).ok).toBe(false);
    expect((await verifyFinalityQc(qc5, { ...ctx, validatorSetRoot: '88'.repeat(32) })).ok).toBe(false);
    expect((await verifyFinalityQc({ ...qc5, height: 8 }, ctx)).ok).toBe(false);
    expect((await verifyFinalityQc({ ...qc5, checkpoint_hash: 'ff'.repeat(32) }, ctx)).ok).toBe(false);
    expect((await verifyFinalityQc({ ...qc5, epoch: 3 }, ctx)).reason).toMatch(/QC_EPOCH_MISMATCH/);

    // unknown validator pubkeys → every signature fails
    const otherKeys = await resolveValidatorPubkeys({ BOOTSTRAP_VALIDATOR_MASTER_SEED: 'another-master-seed-with-32-plus-bytes-entropy' });
    expect((await verifyFinalityQc(qc5, { ...ctx, validatorPubkeys: otherKeys })).reason).toMatch(/QC_SIGNATURE_INVALID/);

    // non-canonical S+L in a signer slot rejected (strict RFC 8032)
    const badS = fromHex(qc7.aggregate_sig);
    const s = leBigInt(badS.subarray(32, 64));
    badS.set(bigIntLE(s + ED25519_L, 32), 32);
    expect((await verifyFinalityQc({ ...qc7, aggregate_sig: toHex(badS) }, ctx)).reason).toMatch(/QC_SIGNATURE_INVALID/);

    // aggregate_sig must be exactly 7×64 B
    expect((await verifyFinalityQc({ ...qc5, aggregate_sig: qc5.aggregate_sig.slice(0, -2) }, ctx)).reason).toMatch(/QC_BAD_AGGREGATE_SIG/);
    // duplicate configured pubkeys rejected by config parsing
    await expect(resolveValidatorPubkeys({ BOOTSTRAP_VALIDATORS: JSON.stringify([pubkeys![0], pubkeys![0], ...pubkeys!.slice(1, 6)]) })).rejects.toThrow(/duplicate/);
  });

  it('Phase 8B Wave 7C-1 (Jack #717): qc.roots is bound inside the signed digest (LEC_QC_V2) — tampered/malformed roots rejected; no-roots QCs stay LEC_QC_V1', async () => {
    const seeds = deriveValidatorSeeds({ BOOTSTRAP_VALIDATOR_MASTER_SEED: VALIDATOR_MASTER })!;
    const pubkeys = await resolveValidatorPubkeys({ BOOTSTRAP_VALIDATOR_MASTER_SEED: VALIDATOR_MASTER });
    const ctx = {
      chainId: 'lec-cloud-1',
      networkId: 1,
      genesisHash: '12'.repeat(32),
      validatorSetRoot: toHex(sha256(utf8Encode('LEC_BOOTSTRAP_7_V1'))),
      validatorPubkeys: pubkeys,
    };
    const hash = '34'.repeat(32);
    const p = { chainId: ctx.chainId, networkId: 1, genesisHash: ctx.genesisHash, validatorSetRoot: ctx.validatorSetRoot, height: 7, hash };
    const roots = 'ab'.repeat(32);
    const otherRoots = 'cd'.repeat(32);

    const qcRoots = await makeQc(seeds, [0, 1, 2, 3, 4], { ...p, roots });
    expect(qcRoots.roots).toBe(roots);
    expect(await verifyFinalityQc(qcRoots, ctx)).toMatchObject({ ok: true, count: 5, required: 5 });

    // Tampering with qc.roots after signing invalidates the 5/7 signatures.
    expect((await verifyFinalityQc({ ...qcRoots, roots: otherRoots }, ctx)).reason).toMatch(/QC_SIGNATURE_INVALID/);
    // Dropping roots switches back to the V1 digest ⇒ the V2 signatures no longer verify.
    const { roots: _dropped, ...noRoots } = qcRoots;
    expect((await verifyFinalityQc(noRoots, ctx)).reason).toMatch(/QC_SIGNATURE_INVALID/);
    // Malformed roots rejected fail-closed before any signature work.
    expect((await verifyFinalityQc({ ...qcRoots, roots: 'zz'.repeat(32) }, ctx)).reason).toMatch(/QC_BAD_ROOTS/);
    expect((await verifyFinalityQc({ ...qcRoots, roots: 'ab' }, ctx)).reason).toMatch(/QC_BAD_ROOTS/);

    // V1 and V2 digests are domain-separated and deterministic.
    const d1 = qcMessageDigest({ chainId: ctx.chainId, networkId: 1, genesisHash: ctx.genesisHash, epoch: 0, height: 7, checkpointHash: hash, validatorSetRoot: ctx.validatorSetRoot });
    const d2 = qcMessageDigest({ chainId: ctx.chainId, networkId: 1, genesisHash: ctx.genesisHash, epoch: 0, height: 7, checkpointHash: hash, validatorSetRoot: ctx.validatorSetRoot, roots });
    expect(d1).toHaveLength(32);
    expect(d2).toHaveLength(32);
    expect(toHex(d1)).not.toBe(toHex(d2));

    // buildFinalityQc with roots signs the V2 digest and round-trips.
    const built = await buildFinalityQc({ ...p, seeds, roots });
    expect(built.roots).toBe(roots);
    expect(await verifyFinalityQc(built, ctx)).toMatchObject({ ok: true, count: 7 });
    // ...and without roots stays V1 (live finalizer compatibility: height 7 / finalized 7).
    const builtV1 = await buildFinalityQc({ ...p, seeds });
    expect(builtV1.roots).toBeUndefined();
    expect(await verifyFinalityQc(builtV1, ctx)).toMatchObject({ ok: true, count: 7 });
  });

  it('Phase 8B Wave 7C-1 (Jack #717): BOOTSTRAP_VALIDATOR_MASTER_SEED requires >= 32 bytes of entropy (64 hex or >= 32 UTF-8 bytes) — short seeds fail closed', async () => {
    // A short UTF-8 seed was silently accepted before this fix.
    expect(() => deriveValidatorSeeds({ BOOTSTRAP_VALIDATOR_MASTER_SEED: 'another-master-seed' })).toThrow(/at least 32 bytes/);
    expect(() => deriveValidatorSeeds({ BOOTSTRAP_VALIDATOR_MASTER_SEED: 'short' })).toThrow(/at least 32 bytes/);
    await expect(resolveValidatorPubkeys({ BOOTSTRAP_VALIDATOR_MASTER_SEED: 'short-seed' })).rejects.toThrow(/at least 32 bytes/);
    // 31 ASCII chars → 31 B → rejected; 32 ASCII chars → accepted.
    expect(() => deriveValidatorSeeds({ BOOTSTRAP_VALIDATOR_MASTER_SEED: 'x'.repeat(31) })).toThrow(/at least 32 bytes/);
    expect(deriveValidatorSeeds({ BOOTSTRAP_VALIDATOR_MASTER_SEED: 'x'.repeat(32) })).toHaveLength(7);
    // 64 hex chars → 32 decoded bytes → accepted (the live secret format: `openssl rand -hex 32`).
    const hex32 = 'ab'.repeat(32);
    const hexSeeds = deriveValidatorSeeds({ BOOTSTRAP_VALIDATOR_MASTER_SEED: hex32 })!;
    expect(hexSeeds).toHaveLength(7);
    // 64 hex chars are decoded as 32 bytes, NOT hashed as 64 UTF-8 bytes: a 64-char
    // non-hex UTF-8 seed of the same length derives different keys.
    const utf8SixtyFour = deriveValidatorSeeds({ BOOTSTRAP_VALIDATOR_MASTER_SEED: 'zz'.repeat(32) })!;
    expect(toHex(utf8SixtyFour[0]!)).not.toBe(toHex(hexSeeds[0]!));
    // The valid long UTF-8 test seed still derives 7 distinct keys.
    expect(deriveValidatorSeeds({ BOOTSTRAP_VALIDATOR_MASTER_SEED: VALIDATOR_MASTER })).toHaveLength(7);
  });

  it('POST /v1/checkpoint: 5/7 QC advances finality; 4/7, side_blocks, bad (height,hash), roots mismatch, equivocation, regression, sticky reorg all rejected', async () => {
    void makeNode;
    // Validator pubkeys live in the DO env only (the worker finalizer stays unconfigured)
    // so finality advances only through the explicit POST /v1/checkpoint route under test.
    const cnode = await makeNode({}, { BOOTSTRAP_VALIDATOR_MASTER_SEED: VALIDATOR_MASTER });
    const seeds = deriveValidatorSeeds({ BOOTSTRAP_VALIDATOR_MASTER_SEED: VALIDATOR_MASTER })!;
    const m1 = await mineNext(cnode);
    expect(m1.status).toBe(202);
    const m2 = await mineNext(cnode);
    expect(m2.status).toBe(202);
    const meta = cnode.doObj.readMeta();
    const ctx = {
      chainId: meta.chain_id,
      networkId: meta.network_id,
      genesisHash: meta.genesis_hash,
      validatorSetRoot: meta.validator_set_root,
    };
    const p = { ...ctx, height: 2, hash: m2.hashHex };
    const hv2 = cnode.doObj.getHeaderView(2)!;
    const expectedRoots = toHex(sha256(utf8Encode(`${hv2.note_root}:${hv2.nullifier_root}`)));

    const post = (body: Record<string, unknown>) =>
      httpJson('POST', '/v1/checkpoint', JSON.stringify(body), { 'content-type': 'application/json' }, cnode.env);

    // 4/7 → 400 E-1103 BOOTSTRAP_QUORUM_NOT_MET
    const qc4 = await makeQc(seeds, [0, 1, 2, 3], p);
    const r4 = await post({ qc: qc4, checkpoint: { height: 2, hash: m2.hashHex } });
    expect(r4.status).toBe(400);
    expect(r4.body!.error.message).toMatch(/BOOTSTRAP_QUORUM_NOT_MET/);

    // side_blocks rejected
    const qc5 = await makeQc(seeds, [0, 1, 2, 3, 4], p);
    const rSide = await post({ qc: qc5, checkpoint: { height: 2, hash: m2.hashHex }, side_blocks: [{ height: 99 }] });
    expect(rSide.status).toBe(400);
    expect(rSide.body!.error.message).toMatch(/SIDE_BLOCKS_NOT_ALLOWED/);

    // wrong (height, hash): QC over height 2 but checkpoint claims height 1/hash m2 → qc.height mismatch
    const rBadHeight = await post({ qc: qc5, checkpoint: { height: 1, hash: m2.hashHex } });
    expect(rBadHeight.status).toBe(400);
    expect(rBadHeight.body!.error.message).toMatch(/qc.height/);
    // QC for a hash not on the canonical chain at that height → E-1105 STALE_ANCHOR
    const fakeHash = 'ee'.repeat(32);
    const qcFake = await makeQc(seeds, [0, 1, 2, 3, 4], { ...p, hash: fakeHash });
    const rOffChain = await post({ qc: qcFake, checkpoint: { height: 2, hash: fakeHash } });
    expect(rOffChain.status).toBe(409);
    expect(rOffChain.body!.error.message).toMatch(/STALE_ANCHOR_OR_BAD_PARENT/);
    // roots mismatch
    const qcBadRoots = await makeQc(seeds, [0, 1, 2, 3, 4], { ...p, roots: '11'.repeat(32) });
    const rRoots = await post({ qc: qcBadRoots, checkpoint: { height: 2, hash: m2.hashHex } });
    expect(rRoots.status).toBe(400);
    expect(rRoots.body!.error.message).toMatch(/QC_ROOTS_MISMATCH/);

    // Valid 5/7 QC with matching stateAt(height) roots → 200 and finalized_height = 2
    const qcGood = await makeQc(seeds, [0, 1, 2, 3, 4], { ...p, roots: expectedRoots });
    const rOk = await post({ qc: qcGood, checkpoint: { height: 2, hash: m2.hashHex } });
    expect(rOk.status, JSON.stringify(rOk.body)).toBe(200);
    expect(rOk.body!.finalized_height).toBe(2);
    expect(rOk.body!.roots).toBe(expectedRoots);
    const tip = await httpJson('GET', '/v1/tip', undefined, {}, cnode.env);
    expect(tip.body!.finalized_height).toBe(2);
    expect(tip.body!.finalized_hash).toBe(m2.hashHex);
    const cpRow = cnode.tdo.sql.db.prepare('SELECT roots FROM finality_checkpoints WHERE height = 2').get() as { roots: Uint8Array };
    expect(toHex(cpRow.roots)).toBe(expectedRoots);

    // Equivocation: conflicting hash at finalized height 2 (validly signed QC) → 400 FINALITY_EQUIVOCATION
    const rEq = await post({ qc: qcFake, checkpoint: { height: 2, hash: fakeHash } });
    expect(rEq.status).toBe(400);
    expect(rEq.body!.error.message).toMatch(/FINALITY_EQUIVOCATION/);
    // Regression: height 1 below finalized 2 (valid QC for m1) → 409 FINALITY_REGRESSION
    const qc1 = await makeQc(seeds, [0, 1, 2, 3, 4], { ...ctx, height: 1, hash: m1.hashHex });
    const rReg = await post({ qc: qc1, checkpoint: { height: 1, hash: m1.hashHex } });
    expect(rReg.status).toBe(409);
    expect(rReg.body!.error.message).toMatch(/FINALITY_REGRESSION/);
    expect(cnode.doObj.readMeta().finalized_height).toBe(2);
    expect(cnode.doObj.readMeta().finalized_hash).toBe(m2.hashHex);

    // Sticky finalized reorg: a heavier branch forking below finalized height 2 is hard-rejected.
    const attacker = await makeNode();
    attacker.now.value = NOW + 30; // distinct timestamps ⇒ forks at height 0
    const bA = await mineNext(attacker);
    const bB = await mineNext(attacker);
    const bC = await mineNext(attacker);
    expect([bA.status, bB.status, bC.status]).toEqual([202, 202, 202]);
    attacker.now.value = cnode.now.value + 200;
    const branch = attacker.doObj.getSyncBlocks();
    const syncRes = await cnode.doObj.fetch(
      new Request('https://chain-do.internal/internal/sync', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ branch, nowSec: cnode.now.value + 500 }),
      }),
    );
    expect(syncRes.status).toBe(409);
    const syncBody = (await syncRes.json()) as { error: { message: string } };
    expect(syncBody.error.message).toMatch(/FINALIZED_REORG_REJECTED/);
    expect(cnode.doObj.readMeta().finalized_height).toBe(2);
    expect(cnode.doObj.readMeta().tip_hash).toBe(m2.hashHex);
  });
});

// ───────────────────────────── reorg unwind & requeue ─────────────────────────────

describe('Jack #683 — reorg unwinds public_utxos, requeues valid LECT1 txs, never double-mints', () => {
  it('heavier branch without public txs replaces the chain: UTXOs revert, mint tx is requeued, nonce stays burned, re-mining restores exactly one mint', async () => {
    const A = await makeNode();
    const wal = await genKey();
    const B = await genKey();
    const claim = await httpJson('POST', '/v1/faucet', JSON.stringify({ address: wal.address }), { 'content-type': 'application/json' }, A.env);
    expect(claim.status).toBe(200);
    const mintTxid = claim.body!.mint_txid as string;
    const work1 = await freshWork(A);
    const m1 = await mineNext(A, { publicTxs: (work1.body!.pending.public_hex as string[]).map((h) => fromHex(h)) });
    expect(m1.status, JSON.stringify(m1.body)).toBe(202);
    const genesis = A.doObj.readMeta().genesis_hash;
    const tr = await signTransfer(
      genesis,
      [{ txidHex: mintTxid, vout: 0, key: wal, valueLem: BigInt(FAUCET_DRIP_LEM) }],
      [{ valueLem: 300_000_000n, accountId: B.accountId }, { valueLem: 700_000_000n, accountId: wal.accountId }],
    );
    expect((await httpJson('POST', '/v1/submit', tr.wire, {}, A.env)).status).toBe(202);
    const work2 = await freshWork(A);
    const m2 = await mineNext(A, { publicTxs: (work2.body!.pending.public_hex as string[]).map((h) => fromHex(h)) });
    expect(m2.status, JSON.stringify(m2.body)).toBe(202);
    expect(A.doObj.readMeta().tip_height).toBe(2);
    expect((await accountView(A, B.address)).body!.confirmed_lem).toBe(300_000_000);

    // Independent heavier branch of 3 empty blocks on another node with the same genesis.
    const C = await makeNode();
    C.now.value = NOW + 5; // distinct timestamps ⇒ fork at height 0 (no header-hash collision)
    expect(C.doObj.readMeta().genesis_hash).toBe(genesis);
    expect((await mineNext(C)).status).toBe(202);
    expect((await mineNext(C)).status).toBe(202);
    expect((await mineNext(C)).status).toBe(202);
    expect(C.doObj.readMeta().tip_height).toBe(3);
    A.now.value = C.now.value + 200;
    const branch = C.doObj.getSyncBlocks();
    const syncRes = await A.doObj.fetch(
      new Request('https://chain-do.internal/internal/sync', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ branch, nowSec: A.now.value }),
      }),
    );
    const syncBody = (await syncRes.json()) as Record<string, any>;
    expect(syncRes.status, JSON.stringify(syncBody)).toBe(202);
    expect(syncBody.action).toBe('reorged');
    expect(A.doObj.readMeta().tip_height).toBe(3);
    expect(A.doObj.readMeta().tip_hash).toBe(C.doObj.readMeta().tip_hash);

    // Public UTXOs from the orphaned blocks are gone; the mint tx is requeued cleanly.
    const sql = A.tdo.sql.db;
    expect(Number((sql.prepare('SELECT COUNT(*) AS c FROM public_utxos').get() as { c: number }).c)).toBe(0);
    expect(Number((sql.prepare('SELECT COUNT(*) AS c FROM public_txs').get() as { c: number }).c)).toBe(0);
    const pendRows = sql.prepare('SELECT txid, kind FROM pending_public_txs').all() as Array<{ txid: Uint8Array; kind: number }>;
    expect(pendRows).toHaveLength(1);
    expect(pendRows[0]!.kind).toBe(2);
    expect(toHex(pendRows[0]!.txid)).toBe(mintTxid);
    // The orphaned transfer (whose parent utxo no longer exists on the surviving state) is not requeued.
    expect(toHex(pendRows[0]!.txid)).not.toBe(tr.txid);
    expect((await accountView(A, wal.address)).body!.confirmed_lem).toBe(0);
    expect((await accountView(A, wal.address)).body!.pending_in_lem).toBe(FAUCET_DRIP_LEM);
    // The mint nonce stays burned to the same txid: a DIFFERENT mint with that nonce is still rejected.
    const nonce = BigInt(claim.body!.claim_id as number);
    const otherMint = await buildMintTx(genesis, B.accountId, nonce, fromHex(FAUCET_SEED_HEX));
    const dupRes = await A.doObj.fetch(
      new Request('https://chain-do.internal/internal/submit-public', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ bytes_hex: toHex(otherMint.wire), verified: true, source: 'faucet', nowSec: A.now.value }),
      }),
    );
    expect(dupRes.status).toBe(409);
    expect(((await dupRes.json()) as { error: { message: string } }).error.message).toMatch(/DUPLICATE_MINT/);

    // Re-mining the requeued mint on the winning chain restores exactly one mint (no double mint).
    const work3 = await freshWork(A);
    const pendingHex = work3.body!.pending.public_hex as string[];
    expect(pendingHex).toHaveLength(1);
    const m4 = await mineNext(A, { publicTxs: pendingHex.map((h) => fromHex(h)) });
    expect(m4.status, JSON.stringify(m4.body)).toBe(202);
    const acct = await accountView(A, wal.address);
    expect(acct.body!.confirmed_lem).toBe(FAUCET_DRIP_LEM);
    expect(acct.body!.utxos).toHaveLength(1);
    expect(A.doObj.readMeta().faucet_minted_lem).toBe(String(FAUCET_DRIP_LEM));
    expect(A.doObj.readMeta().public_utxo_supply_lem).toBe(String(FAUCET_DRIP_LEM));
    expect(Number((sql.prepare('SELECT COUNT(*) AS c FROM public_mints').get() as { c: number }).c)).toBe(1);
  });
});
