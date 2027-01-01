/**
 * Phase 16C — Cloud Node, Consensus & Security Hardening tests.
 *
 * Covers:
 *  1. `POST /v1/faucet/voucher` — per-IP `429` + global daily `429` (Retry-After),
 *     edge token bucket + authoritative DO reservation ledger.
 *  2. `syncBranch` — `SHIELDED_ONLY_HEIGHT` cutover guard: legacy public tx at/above
 *     `H` rejected `410 E-1123 LEGACY_SOURCE_FORBIDDEN`; branch crossing `H` with MASP
 *     v3 items fails closed `410 E-1116`.
 *  3. All remaining legacy public read routes answer `410 E-1116 SHIELDED_ONLY_CHAIN`
 *     at/after `H`; `GET /v1/tokens/icon/:sha256` stays open.
 *  4. `TRANSFER_OWNER` rejects all-zero `newOwnerPk` with `400 E-1103 INVALID_OWNER_KEY`.
 *  5. `GET /v1/shielded/status` reports accurate `total_shielded_lec_lem`.
 *  6. `getShieldedStatusView` is strictly read-only (no MASP eviction on GET status);
 *     eviction still runs on `GET /v1/work`.
 */
import { describe, expect, it } from 'vitest';

import { handleRequest, resetAllIsolateState, resetCutoverCacheForTest, type WorkerEnv } from '../src/worker';
import type { ChainDO } from '../src/chain-do';
import { InMemoryEdgeCache, InProcessDoNamespace, makeTestDo, type TestDo } from './helpers/node-sql';
import { headerForTip, mineHeader, bytes32 } from './helpers/block-builder';
import { encodeBlockWire, lwma1NextTarget } from '../src/light-pow';
import { encodeLect1Tx, lect1SigHash, lect1TxidHex, type Lect1Tx } from '../src/lect1';
import {
  LECT1_KIND_MINT,
  LECT1_NETWORK_ID,
  LECT1_VERSION,
  LecError,
} from '../src/types';
import { sha256, toHex, toBlob, fromHex, utf8Encode, hmacSha256 } from '../src/crypto';
import { FAUCET_DRIP_LEM } from '../src/faucet';
import { getCachedSigningKey } from '../src/peer-card-signer';
import { chainIdHashOf } from '../src/tokens';
import {
  LECMA1_MEDIA_TYPE,
  LECMA1_OP_TRANSFER_OWNER,
  encodeLecma1,
  encodeLecma1OpBody,
  parseLecma1,
} from '../src/shielded-v3';

const NOW = 1_800_000_000;
const ORIGIN = 'https://lec.example.org';
const FAUCET_SEED_HEX = '11'.repeat(32);
const FAUCET_RATE_SECRET_HEX = '33'.repeat(32);
const LEC_UNIT = 100_000_000n;

interface Node {
  tdo: TestDo;
  doObj: ChainDO;
  env: WorkerEnv;
  now: { value: number };
}

async function makeNode(overrides: Partial<WorkerEnv> = {}, doOverrides: Record<string, unknown> = {}): Promise<Node> {
  resetAllIsolateState();
  resetCutoverCacheForTest();
  const tdo = await makeTestDo(
    {
      CHAIN_ID: 'lec-cloud-1',
      NETWORK_ID: '1',
      TESTNET_FAUCET_ENABLED: '1',
      FAUCET_SIGNING_KEY: FAUCET_SEED_HEX,
      FAUCET_RATE_SECRET: FAUCET_RATE_SECRET_HEX,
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
): Promise<{ status: number; body: Record<string, any> | null; headers: Headers }> {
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
  return { status: res.status, body: parsed, headers: res.headers };
}

function count(sql: TestDo['sql'], table: string, where = '1=1'): number {
  const r = sql.db.prepare(`SELECT COUNT(*) AS c FROM ${table} WHERE ${where}`).get() as
    | { c: number }
    | undefined;
  return Number(r?.c ?? 0);
}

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
  tx.faucetSig = new Uint8Array(await crypto.subtle.sign('Ed25519', key, lect1SigHash(tx)));
  return { tx, wire: encodeLect1Tx(tx), txid: lect1TxidHex(tx) };
}

async function mineNext(node: Node, publicTxs: Uint8Array[] = []): Promise<{ status: number; body: any }> {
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
  const wire = encodeBlockWire(mined.header, [], publicTxs, [], []);
  return httpJson('POST', '/v1/block', wire, { 'content-type': 'application/lec-block' }, node.env);
}

// ═════════════════════════════ 1) faucet voucher caps ═════════════════════════════

describe('Phase 16C (C-1) — POST /v1/faucet/voucher atomic ChainDO caps (HMAC IP bucket + global day)', () => {
  function voucher(node: Node, ip: string) {
    return httpJson(
      'POST',
      '/v1/faucet/voucher',
      '{}',
      { 'content-type': 'application/json', 'cf-connecting-ip': ip },
      node.env,
    );
  }

  it('per-IP HMAC cap (default 5/day): 5 issued, 6th answers 429 E-1109 + Retry-After + retry_after_sec; another IP works', async () => {
    const node = await makeNode();
    for (let i = 0; i < 5; i++) {
      const r = await voucher(node, '203.0.113.7');
      expect(r.status, `voucher ${i + 1}: ${JSON.stringify(r.body)}`).toBe(200);
      expect(r.body?.nonce).toMatch(/^\d+$/);
    }
    const sixth = await voucher(node, '203.0.113.7');
    expect(sixth.status).toBe(429);
    expect(sixth.body?.error?.lec_code).toBe('E-1109');
    expect(sixth.body?.error?.message).toMatch(/FAUCET_VOUCHER_IP_CAP/);
    expect(Number(sixth.headers.get('retry-after'))).toBeGreaterThan(0);
    expect(Number(sixth.body?.retry_after_sec)).toBeGreaterThan(0);
    // 6th request never inserted into the DO ledger.
    expect(count(node.tdo.sql, 'faucet_voucher_issuance')).toBe(5);
    // A different IP has its own HMAC bucket.
    const otherIp = await voucher(node, '203.0.113.8');
    expect(otherIp.status, JSON.stringify(otherIp.body)).toBe(200);
    expect(count(node.tdo.sql, 'faucet_voucher_issuance')).toBe(6);
    // Zero raw IP stored: only HMAC-SHA256(FAUCET_RATE_SECRET, "LEC_FAUCET_RL_V1\0"||day||":"||ip).
    const day = new Date(NOW * 1000).toISOString().slice(0, 10);
    const expectedHmac = toHex(
      hmacSha256(utf8Encode(FAUCET_RATE_SECRET_HEX), utf8Encode(`LEC_FAUCET_RL_V1\0${day}:203.0.113.7`)),
    );
    const rows = node.tdo.sql.db
      .prepare(`SELECT ip_hmac, day_utc FROM faucet_voucher_issuance`)
      .all() as Array<{ ip_hmac: string; day_utc: string }>;
    for (const row of rows) expect(row.ip_hmac).toMatch(/^[0-9a-f]{64}$/);
    expect(rows.filter((r) => r.ip_hmac === expectedHmac)).toHaveLength(5);
    expect(rows.every((r) => r.day_utc === day)).toBe(true);
    const serialized = JSON.stringify(rows);
    expect(serialized).not.toContain('203.0.113.7');
    expect(serialized).not.toContain('203.0.113.8');
    // The HMAC secret is domain-separated from FAUCET_SIGNING_KEY.
    expect(expectedHmac).not.toBe(toHex(sha256(utf8Encode(`203.0.113.7`))));
  });

  it('same IP on the next UTC day gets a new HMAC key (rolling anonymity) and can claim again; old-day rows are cleaned', async () => {
    const node = await makeNode();
    for (let i = 0; i < 5; i++) expect((await voucher(node, '203.0.113.7')).status).toBe(200);
    const day1 = new Date(node.now.value * 1000).toISOString().slice(0, 10);
    const hm1 = (node.tdo.sql.db.prepare(`SELECT ip_hmac FROM faucet_voucher_issuance LIMIT 1`).get() as { ip_hmac: string }).ip_hmac;
    // Next UTC day: resets cap, prunes old-day rows and rotates the HMAC bucket key.
    node.now.value = Math.ceil(node.now.value / 86400) * 86400 + 5;
    const next = await voucher(node, '203.0.113.7');
    expect(next.status, JSON.stringify(next.body)).toBe(200);
    expect(count(node.tdo.sql, 'faucet_voucher_issuance')).toBe(1);
    const day2 = new Date(node.now.value * 1000).toISOString().slice(0, 10);
    expect(day2).not.toBe(day1);
    const hm2 = (node.tdo.sql.db.prepare(`SELECT ip_hmac FROM faucet_voucher_issuance LIMIT 1`).get() as { ip_hmac: string }).ip_hmac;
    expect(hm2).not.toBe(hm1);
    expect(hm2).toBe(
      toHex(hmacSha256(utf8Encode(FAUCET_RATE_SECRET_HEX), utf8Encode(`LEC_FAUCET_RL_V1\0${day2}:203.0.113.7`))),
    );
  });

  it('global daily cap (FAUCET_VOUCHER_GLOBAL_PER_DAY=2): 2 vouchers across IPs, 3rd answers 429 E-1109 with Retry-After; resets next UTC day', async () => {
    const node = await makeNode({ FAUCET_VOUCHER_GLOBAL_PER_DAY: '2' });
    expect((await voucher(node, '198.51.100.1')).status).toBe(200);
    expect((await voucher(node, '198.51.100.2')).status).toBe(200);
    const third = await voucher(node, '198.51.100.3');
    expect(third.status).toBe(429);
    expect(third.body?.error?.lec_code).toBe('E-1109');
    expect(third.body?.error?.message).toMatch(/FAUCET_VOUCHER_GLOBAL_CAP/);
    const retry = Number(third.headers.get('retry-after'));
    expect(retry).toBeGreaterThan(0);
    expect(retry).toBeLessThanOrEqual(86400);
    expect(Number(third.body?.retry_after_sec)).toBe(retry);
    expect(count(node.tdo.sql, 'faucet_voucher_issuance')).toBe(2);
    // Next UTC day: counter resets and issuance resumes.
    node.now.value = Math.ceil(node.now.value / 86400) * 86400 + 5;
    const nextDay = await voucher(node, '198.51.100.3');
    expect(nextDay.status, JSON.stringify(nextDay.body)).toBe(200);
    expect(count(node.tdo.sql, 'faucet_voucher_issuance')).toBe(1);
  });

  it('FAUCET_VOUCHER_IP_PER_DAY=0 and FAUCET_VOUCHER_GLOBAL_PER_DAY=0 fail closed (429 E-1109)', async () => {
    const noIp = await makeNode({ FAUCET_VOUCHER_IP_PER_DAY: '0' });
    const r1 = await voucher(noIp, '198.51.100.9');
    expect(r1.status).toBe(429);
    expect(r1.body?.error?.lec_code).toBe('E-1109');
    expect(r1.body?.error?.message).toMatch(/FAUCET_VOUCHER_IP_CAP/);
    expect(Number(r1.headers.get('retry-after'))).toBeGreaterThan(0);
    expect(Number(r1.body?.retry_after_sec)).toBeGreaterThan(0);

    const noGlobal = await makeNode({ FAUCET_VOUCHER_GLOBAL_PER_DAY: '0' });
    const r2 = await voucher(noGlobal, '198.51.100.10');
    expect(r2.status).toBe(429);
    expect(r2.body?.error?.lec_code).toBe('E-1109');
    expect(r2.body?.error?.message).toMatch(/FAUCET_VOUCHER_GLOBAL_CAP/);
    expect(Number(r2.headers.get('retry-after'))).toBeGreaterThan(0);
    expect(count(noGlobal.tdo.sql, 'faucet_voucher_issuance')).toBe(0);
  });

  it('uses ONE atomic ChainDO RPC (/internal/faucet-voucher-issue) for caps + finality/cutover snapshot', async () => {
    const node = await makeNode();
    const ns = node.env.CHAIN_DO as unknown as InProcessDoNamespace;
    ns.calls.length = 0;
    const res = await voucher(node, '198.51.100.44');
    expect(res.status, JSON.stringify(res.body)).toBe(200);
    expect(ns.countPathPrefix('/internal/faucet-voucher-issue')).toBe(1);
    expect(ns.countPathPrefix('/internal/finality-state')).toBe(0);
    expect(ns.countPathPrefix('/internal/cutover')).toBe(0);
    // Voucher still signed correctly from the single-RPC snapshot (tip 0 ⇒ expiry 720).
    expect(res.body?.expiry_height).toBe('720');
    expect(res.body?.value_lem).toBe('1000000000');
    expect(res.body?.voucher_sig).toMatch(/^[0-9a-f]{128}$/);
    expect(res.body?.faucet_pk).toMatch(/^[0-9a-f]{64}$/);
  });

  it('fails closed when FAUCET_RATE_SECRET is missing or equals FAUCET_SIGNING_KEY', async () => {
    const noSecret = await makeNode({}, { FAUCET_RATE_SECRET: '' });
    const r1 = await voucher(noSecret, '198.51.100.21');
    expect(r1.status).toBe(503);
    expect(r1.body?.error?.lec_code).toBe('E-1107');
    expect(r1.body?.error?.message).toMatch(/FAUCET_RATE_SECRET_UNCONFIGURED/);
    const sameSecret = await makeNode({}, { FAUCET_RATE_SECRET: FAUCET_SEED_HEX });
    const r2 = await voucher(sameSecret, '198.51.100.22');
    expect(r2.status).toBe(503);
    expect(r2.body?.error?.lec_code).toBe('E-1107');
    expect(r2.body?.error?.message).toMatch(/FAUCET_RATE_SECRET_INVALID/);
  });
});

// ═════════════════════════════ 2) syncBranch cutover guard ═════════════════════════════

describe('Phase 16C (D-1) — syncBranch SHIELDED_ONLY_HEIGHT cutover guard', () => {
  async function buildLegacyBranch(): Promise<{ blocks: Array<Record<string, unknown>>; operator: string }> {
    const src = await makeNode();
    const { publicKeyHex } = await getCachedSigningKey(fromHex(FAUCET_SEED_HEX));
    const genesis = src.doObj.readMeta().genesis_hash;
    const accountId = new Uint8Array(20).fill(7);
    for (let i = 0; i < 2; i++) {
      const mint = await buildMintTx(genesis, accountId, BigInt(9000 + i));
      const submitted = src.doObj.submitPublicTx(mint.wire, {
        verified: true,
        allowMint: true,
        faucetOperatorPubkey: publicKeyHex,
        nowSec: src.now.value,
      });
      expect(submitted.kind).toBe('mint');
      const mined = await mineNext(src, [mint.wire]);
      expect(mined.status, JSON.stringify(mined.body)).toBe(202);
    }
    expect(src.doObj.readMeta().tip_height).toBe(2);
    return { blocks: src.doObj.getSyncBlocks() as unknown as Array<Record<string, unknown>>, operator: publicKeyHex };
  }

  it('rejects a peer branch whose block at/above H carries a legacy public tx: 410 E-1123 LEGACY_SOURCE_FORBIDDEN', async () => {
    const { blocks, operator } = await buildLegacyBranch();
    const node = await makeNode({}, { SHIELDED_ONLY_HEIGHT: '2' });
    let err: unknown = null;
    try {
      node.doObj.syncBranch(blocks as never, node.now.value + 500, {
        publicSigsVerified: true,
        faucetOperatorPubkey: operator,
      });
    } catch (e) {
      err = e;
    }
    expect(err).toBeInstanceOf(LecError);
    const lec = err as LecError;
    expect(lec.lecCode).toBe('E-1123');
    expect(lec.httpStatus).toBe(410);
    expect(lec.message).toMatch(/LEGACY_SOURCE_FORBIDDEN: branch block 2/);
    // fail-closed: nothing applied.
    expect(node.doObj.readMeta().tip_height).toBe(0);
    expect(count(node.tdo.sql, 'blocks')).toBe(0);
  });

  it('POST /v1/sync also surfaces the cutover rejection (410 E-1123)', async () => {
    const { blocks, operator } = await buildLegacyBranch();
    const node = await makeNode({}, { SHIELDED_ONLY_HEIGHT: '2' });
    node.now.value = NOW + 5000;
    const res = await httpJson(
      'POST',
      '/v1/sync',
      JSON.stringify({ branch: blocks }),
      { 'content-type': 'application/json' },
      node.env,
    );
    expect(res.status, JSON.stringify(res.body)).toBe(410);
    expect(res.body?.error?.lec_code).toBe('E-1123');
    expect(res.body?.error?.message).toMatch(/LEGACY_SOURCE_FORBIDDEN: branch block 2/);
    expect(node.doObj.readMeta().tip_height).toBe(0);
    void operator;
  });

  it('fails closed 410 E-1116 when a branch crossing H carries MASP v3 items (peer-branch v3 sync disabled)', async () => {
    const node = await makeNode({}, { SHIELDED_ONLY_HEIGHT: '1' });
    let err: unknown = null;
    try {
      node.doObj.syncBranch([{ masp_items: [{ bytes_hex: '00' }] }] as never, node.now.value + 500);
    } catch (e) {
      err = e;
    }
    expect(err).toBeInstanceOf(LecError);
    const lec = err as LecError;
    expect(lec.lecCode).toBe('E-1116');
    expect(lec.httpStatus).toBe(410);
    expect(lec.message).toMatch(/SHIELDED_ONLY_CHAIN: branch block 1/);
    expect(lec.message).toMatch(/MASP v3 items/);
    expect(node.doObj.readMeta().tip_height).toBe(0);
  });
});

// ═════════════════════════════ 3) legacy read routes 410 post-cutover ═════════════════════════════

describe('Phase 16C (C-2) — all legacy read routes answer 410 E-1116 at/after SHIELDED_ONLY_HEIGHT', () => {
  it('gates /v1/tokens/:id, /v1/tokens/:id/icon, /v1/pools, /v1/pools/quote, /v1/pools/:id, /v1/balances/:pkh, /v1/public/account, /v1/faucet/balance, /v1/tokens', async () => {
    const node = await makeNode({}, { SHIELDED_ONLY_HEIGHT: '1' });
    const hex64 = 'ab'.repeat(32);
    const hex40 = 'cd'.repeat(20);
    const paths = [
      '/v1/tokens',
      `/v1/tokens/${hex64}`,
      `/v1/tokens/${hex64}/icon`,
      '/v1/pools',
      `/v1/pools/quote?pair_id=${hex64}&direction=0&amount_in=1`,
      `/v1/pools/${hex64}`,
      `/v1/balances/${hex40}`,
      `/v1/public/account?account_id=${hex40}`,
      '/v1/faucet/balance?address=tut1invalid',
    ];
    for (const p of paths) {
      const r = await httpJson('GET', p, undefined, {}, node.env);
      expect(r.status, `GET ${p}: ${JSON.stringify(r.body)}`).toBe(410);
      expect(r.body?.error?.lec_code, `GET ${p}`).toBe('E-1116');
      expect(r.body?.error?.name, `GET ${p}`).toBe('SHIELDED_ONLY_CHAIN');
    }
  });

  it('keeps content-addressed GET /v1/tokens/icon/:sha256 working after the cutover (MASP private token icons)', async () => {
    const node = await makeNode({}, { SHIELDED_ONLY_HEIGHT: '1' });
    const iconBytes = Uint8Array.of(0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 1, 2, 3, 4);
    const sha = sha256(iconBytes);
    node.tdo.sql.exec(
      `INSERT INTO asset_icons (sha256, mime, width, height, byte_len, bytes, created_at) VALUES (?1, 'image/png', 16, 16, ?2, ?3, ?4)`,
      toBlob(sha),
      iconBytes.length,
      toBlob(iconBytes),
      NOW,
    );
    const r = await httpJson('GET', `/v1/tokens/icon/${toHex(sha)}`, undefined, {}, node.env);
    expect(r.status, JSON.stringify(r.body)).toBe(200);
    expect(r.headers.get('content-type')).toBe('image/png');
  });
});

// ═════════════════════════════ 4) TRANSFER_OWNER zero key ═════════════════════════════

describe('Phase 16C (D-4) — TRANSFER_OWNER rejects all-zero newOwnerPk', () => {
  function zeroTransferWire(chainId: string, genesisHex: string): Uint8Array {
    return encodeLecma1({
      op: LECMA1_OP_TRANSFER_OWNER,
      chainIdHash: chainIdHashOf(chainId),
      genesisHash: fromHex(genesisHex),
      networkId: 1,
      expiryHeight: 0n,
      body: encodeLecma1OpBody(LECMA1_OP_TRANSFER_OWNER, {
        assetId: fromHex('11'.repeat(32)),
        newOwnerPk: new Uint8Array(32),
      }),
      signature: new Uint8Array(64),
    });
  }

  it('parseLecma1 throws E-1103 INVALID_OWNER_KEY and POST /v1/submit answers 400', async () => {
    const node = await makeNode();
    const genesis = node.doObj.readMeta().genesis_hash;
    const wire = zeroTransferWire('lec-cloud-1', genesis);
    expect(() => parseLecma1(wire)).toThrowError(/INVALID_OWNER_KEY/);
    const res = await httpJson('POST', '/v1/submit', wire, { 'content-type': LECMA1_MEDIA_TYPE }, node.env);
    expect(res.status, JSON.stringify(res.body)).toBe(400);
    expect(res.body?.error?.lec_code).toBe('E-1103');
    expect(res.body?.error?.message).toMatch(/INVALID_OWNER_KEY/);
    expect(count(node.tdo.sql, 'masp_pending')).toBe(0);
  });

  it('DO precheck also rejects the zero-key TRANSFER_OWNER (defense in depth)', async () => {
    const node = await makeNode();
    const genesis = node.doObj.readMeta().genesis_hash;
    const wire = zeroTransferWire('lec-cloud-1', genesis);
    let err: unknown = null;
    try {
      node.doObj.precheckMaspItem(wire);
    } catch (e) {
      err = e;
    }
    expect(err).toBeInstanceOf(LecError);
    expect((err as LecError).lecCode).toBe('E-1103');
    expect((err as LecError).message).toMatch(/INVALID_OWNER_KEY/);
  });

  it('still accepts a non-zero newOwnerPk in parseLecma1', async () => {
    const node = await makeNode();
    const genesis = node.doObj.readMeta().genesis_hash;
    const wire = encodeLecma1({
      op: LECMA1_OP_TRANSFER_OWNER,
      chainIdHash: chainIdHashOf('lec-cloud-1'),
      genesisHash: fromHex(genesis),
      networkId: 1,
      expiryHeight: 0n,
      body: encodeLecma1OpBody(LECMA1_OP_TRANSFER_OWNER, {
        assetId: fromHex('11'.repeat(32)),
        newOwnerPk: fromHex('22'.repeat(32)),
      }),
      signature: new Uint8Array(64),
    });
    const parsed = parseLecma1(wire);
    expect((parsed.body as { newOwnerPk: Uint8Array }).newOwnerPk).toEqual(fromHex('22'.repeat(32)));
  });
});

// ═════════════════════════════ 5) total_shielded_lec_lem ═════════════════════════════

describe('Phase 16C (D-2) — accurate total_shielded_lec_lem in GET /v1/shielded/status', () => {
  it('reports legacy pool + MASP v3 mints − MASP v3 burns without breaking shielded_pool_supply_lem', async () => {
    const node = await makeNode();
    const legacyValue = Number(30n * LEC_UNIT);
    const mintValue = Number(10n * LEC_UNIT);
    const burnValue = Number(5n * LEC_UNIT);
    node.tdo.sql.exec(
      `INSERT INTO shield_txs (txid, cm, height, block_hash, value_lem, received_at) VALUES (?1, ?2, 1, ?3, ?4, ?5)`,
      toBlob(sha256(utf8Encode('legacy-shield-tx'))),
      toBlob(sha256(utf8Encode('legacy-shield-cm'))),
      toBlob(new Uint8Array(32)),
      legacyValue,
      NOW,
    );
    node.tdo.sql.exec(
      `INSERT INTO masp_mints (txid_hex, height, block_hash, asset_id_hex, amount_lem, kind, nonce, received_at)
       VALUES (?1, 1, ?2, ?3, ?4, 'faucet', NULL, ?5)`,
      'aa'.repeat(32),
      toBlob(new Uint8Array(32)),
      '00'.repeat(32),
      mintValue,
      NOW,
    );
    node.tdo.sql.exec(
      `INSERT INTO masp_burns (txid_hex, height, block_hash, asset_id_hex, amount_lem, kind, create_txid_hex, received_at)
       VALUES (?1, 1, ?2, ?3, ?4, 'burn', NULL, ?5)`,
      'bb'.repeat(32),
      toBlob(new Uint8Array(32)),
      '00'.repeat(32),
      burnValue,
      NOW,
    );
    const st = await httpJson('GET', '/v1/shielded/status', undefined, {}, node.env);
    expect(st.status, JSON.stringify(st.body)).toBe(200);
    const expectedLegacy = (30n * LEC_UNIT).toString();
    const expectedMaspNet = (10n * LEC_UNIT - 5n * LEC_UNIT).toString();
    const expectedTotal = (30n * LEC_UNIT + 10n * LEC_UNIT - 5n * LEC_UNIT).toString();
    // Backward-compatible legacy field stays untouched.
    expect(st.body?.shielded_pool_supply_lem).toBe(expectedLegacy);
    expect(st.body?.masp_lec_pool_lem).toBe(expectedMaspNet);
    expect(st.body?.total_shielded_lec_lem).toBe(expectedTotal);
    // The reported total equals legacy + MASP net and the DO's honest MASP-inclusive pool.
    expect(BigInt(st.body?.total_shielded_lec_lem)).toBe(
      BigInt(st.body?.shielded_pool_supply_lem) + BigInt(st.body?.masp_lec_pool_lem),
    );
    expect(st.body?.total_shielded_lec_lem).toBe(node.doObj.maspLecPoolLem().toString());
  });
});

// ═════════════════════════════ 6) read-only status view ═════════════════════════════

describe('Phase 16C (C-6) — getShieldedStatusView is strictly read-only', () => {
  it('GET /v1/shielded/status does not evict a hard-invalid masp_pending row; GET /v1/work still does', async () => {
    const node = await makeNode();
    const badTxid = 'ef'.repeat(32);
    node.tdo.sql.exec(
      `INSERT INTO masp_pending (txid_hex, kind, raw, received_at, verified) VALUES (?1, 'lecs3', ?2, ?3, 1)`,
      badTxid,
      toBlob(Uint8Array.of(1, 2, 3, 4)),
      NOW,
    );
    expect(count(node.tdo.sql, 'masp_pending')).toBe(1);

    node.tdo.sql.resetLog();
    const st = await httpJson('GET', '/v1/shielded/status', undefined, {}, node.env);
    expect(st.status, JSON.stringify(st.body)).toBe(200);
    // Read-only: no data writes from the public status endpoint and the stale row survives.
    expect(node.tdo.sql.countDataWrites()).toBe(0);
    expect(count(node.tdo.sql, 'masp_pending')).toBe(1);

    // The real eviction path still works on /v1/work.
    node.env.EDGE_CACHE = new InMemoryEdgeCache();
    const work = await httpJson('GET', '/v1/work', undefined, { 'x-lec-miner-id': 'ab'.repeat(8) }, node.env);
    expect(work.status, JSON.stringify(work.body)).toBe(200);
    expect(count(node.tdo.sql, 'masp_pending')).toBe(0);
  });
});
