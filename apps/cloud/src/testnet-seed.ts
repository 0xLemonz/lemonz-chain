/**
 * Phase 10 Wave 2A — official testnet demo seed (`tUSDT`, `zETH`, `zBTC`) +
 * three `LEC/*` demo pools (30 LEC each).
 *
 * The seed is an idempotent, resumable helper that builds **normal signed
 * operations** with the pinned testnet issuer key (the faucet operator key):
 *
 *   step 1: upload 3 deterministic 16×16 PNG icons → submit 3 `LECTK1 CREATE`
 *           txs (each burns the 5 LEC creation fee from an operator UTXO);
 *   step 2 (after a block is mined): submit 3 `LECAMM1 ADD_LIQUIDITY` txs,
 *           30 LEC + the token leg each (first deposits, MINIMUM_LIQUIDITY locked).
 *
 * Every surface labels these assets `TESTNET DEMO — not real USD/ETH/BTC` and
 * the pools `TESTNET LIQUIDITY`. Nothing here invents balances or touches the
 * native LEC supply totals: token balances live only in `asset_balances` and
 * pool reserves in `amm_pools`.
 */

import { fromHex, toHex, utf8Encode } from './crypto';
import { publicAccountId } from './lect1';
import { getCachedSigningKey } from './peer-card-signer';
import {
  ASSET_CREATION_FEE_LEM,
  LECTK1_FLAG_FREEZABLE,
  LECTK1_FLAG_METADATA_MUTABLE,
  LECTK1_FLAG_OFFICIAL_TESTNET,
} from './tokens';
import type { ChainDO } from './chain-do';
import {
  LEC_ASSET_ID_HEX,
  LECTK1_OP_CREATE,
  chainIdHashOf,
  encodeLectK1Tx,
  lectK1SigHash,
  shortAssetId,
  type LectK1TxData,
  type UtxoInput,
  type UtxoOutput,
} from './tokens';
import {
  LECAMM1_OP_ADD_LIQUIDITY,
  encodeLecAmm1Tx,
  lecAmm1SigHash,
  pairIdHexOf,
  type LecAmm1TxData,
} from './amm';
import { parsePublicTxAny } from './public-tx';

export interface TestnetSeedSpec {
  symbol: string;
  name: string;
  decimals: number;
  initialSupply: bigint;
  maxSupply: bigint;
  /** Token leg reserve for the first `LEC/*` deposit (base units). */
  poolTokenAmount: bigint;
  iconPngBase64: string;
}

export const TESTNET_DEMO_DESCRIPTION =
  'TESTNET DEMO — not real USD/ETH/BTC. Demo asset for Lemonz Chain Cloud-LEC; no monetary value.';

export const TESTNET_DEMO_LABEL = 'TESTNET DEMO — not real USD/ETH/BTC';
export const TESTNET_LIQUIDITY_LEC = 3_000_000_000n; // 30 LEC per pool

const FLAGS = LECTK1_FLAG_METADATA_MUTABLE | LECTK1_FLAG_OFFICIAL_TESTNET | LECTK1_FLAG_FREEZABLE;

export const TESTNET_DEMO_SPECS: readonly TestnetSeedSpec[] = [
  {
    symbol: 'tUSDT',
    name: 'Testnet Tether USD (DEMO)',
    decimals: 6,
    initialSupply: 100_000_000n * 10n ** 6n,
    maxSupply: 1_000_000_000n * 10n ** 6n,
    poolTokenAmount: 300_000_000n,
    iconPngBase64:
      'iVBORw0KGgoAAAANSUhEUgAAABAAAAAQCAIAAACQkWg2AAAAFklEQVR42mNQW1hNEmIY1TCqYfhqAADa5EIQVbERJgAAAABJRU5ErkJggg==',
  },
  {
    symbol: 'zETH',
    name: 'Testnet Ether (DEMO)',
    decimals: 8,
    initialSupply: 1_000_000n * 10n ** 8n,
    maxSupply: 10_000_000n * 10n ** 8n,
    poolTokenAmount: 1_500_000n,
    iconPngBase64:
      'iVBORw0KGgoAAAANSUhEUgAAABAAAAAQCAIAAACQkWg2AAAAFklEQVR42mPIT/tPEmIY1TCqYfhqAAA9BNQQdQxnrwAAAABJRU5ErkJggg==',
  },
  {
    symbol: 'zBTC',
    name: 'Testnet Bitcoin (DEMO)',
    decimals: 8,
    initialSupply: 21_000_000n * 10n ** 8n,
    maxSupply: 21_000_000n * 10n ** 8n,
    poolTokenAmount: 60_000n,
    iconPngBase64:
      'iVBORw0KGgoAAAANSUhEUgAAABAAAAAQCAIAAACQkWg2AAAAFklEQVR42mP4PlmKJMQwqmFUw/DVAAAlzKQQlAN5QQAAAABJRU5ErkJggg==',
  },
];

export interface SeedAssetReport {
  symbol: string;
  asset_id: string | null;
  asset_id_short: string | null;
  status: 'mined' | 'pending' | 'submitted';
}

export interface SeedPoolReport {
  symbol: string;
  pair_id: string | null;
  status: 'active' | 'pending' | 'submitted' | 'waiting_assets';
}

export interface SeedReport {
  stage: 'assets_pending' | 'pools_pending' | 'done';
  issuer_pkh: string;
  assets: SeedAssetReport[];
  pools: SeedPoolReport[];
  txs: Array<{ kind: 'create' | 'add_liquidity'; symbol: string; txid: string; status: 'submitted' | 'pending' }>;
}

function base64ToBytes(b64: string): Uint8Array {
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

async function signEd25519(privateKey: CryptoKey, digest: Uint8Array): Promise<Uint8Array> {
  const sig = await crypto.subtle.sign({ name: 'Ed25519' }, privateKey, digest);
  return new Uint8Array(sig);
}

interface OperatorKey {
  key: CryptoKey;
  pk: Uint8Array;
  pkHex: string;
  pkh: Uint8Array;
  pkhHex: string;
}

async function operatorFromSeed(seedHex: string): Promise<OperatorKey> {
  const { key, publicKeyHex } = await getCachedSigningKey(fromHex(seedHex));
  const pk = fromHex(publicKeyHex);
  const pkh = publicAccountId(pk);
  return { key, pk, pkHex: publicKeyHex, pkh, pkhHex: toHex(pkh) };
}

interface SpendableUtxo {
  txidHex: string;
  vout: number;
  valueLem: bigint;
}

function listSpendableUtxos(doObj: ChainDO, accountHex: string): SpendableUtxo[] {
  const acct = doObj.getPublicAccount(accountHex);
  return acct.utxos
    .filter((u) => u.reserved_by === null)
    .map((u) => ({ txidHex: u.txid, vout: u.vout, valueLem: BigInt(u.value_lem) }))
    .sort((a, b) => (a.valueLem < b.valueLem ? -1 : a.valueLem > b.valueLem ? 1 : 0));
}

function pickInputs(utxos: SpendableUtxo[], need: bigint): SpendableUtxo[] {
  // Greedy: smallest utxo that covers `need` alone, else accumulate.
  const single = utxos.find((u) => u.valueLem >= need);
  if (single) return [single];
  const picked: SpendableUtxo[] = [];
  let sum = 0n;
  for (const u of utxos) {
    picked.push(u);
    sum += u.valueLem;
    if (sum >= need) return picked;
  }
  throw new Error(
    `SEED_INSUFFICIENT_FUNDS: operator needs ${need.toString()} lem but only ${sum.toString()} lem spendable`,
  );
}

async function buildCreate(
  op: OperatorKey,
  chainId: string,
  genesisHashHex: string,
  nonce: bigint,
  spec: TestnetSeedSpec,
  iconSha: Uint8Array,
  inputs: SpendableUtxo[],
  changeLem: bigint,
): Promise<{ wire: Uint8Array; txid: string }> {
  const unsignedInputs: UtxoInput[] = inputs.map((u) => ({ prevTxid: fromHex(u.txidHex), prevVout: u.vout }));
  const outputs: UtxoOutput[] = changeLem > 0n ? [{ valueLem: changeLem, accountId: op.pkh }] : [];
  const tx: LectK1TxData = {
    op: LECTK1_OP_CREATE,
    chainIdHash: chainIdHashOf(chainId),
    genesisHash: fromHex(genesisHashHex),
    networkId: 0x54,
    expiryHeight: 0n,
    signerPk: op.pk,
    nonce,
    signature: new Uint8Array(64),
    name: spec.name,
    symbol: spec.symbol,
    decimals: spec.decimals,
    initialSupply: spec.initialSupply,
    maxSupply: spec.maxSupply,
    flags: FLAGS,
    iconMimeCode: 1,
    iconSha256: iconSha,
    description: TESTNET_DEMO_DESCRIPTION,
    creationFeeLem: ASSET_CREATION_FEE_LEM,
    inputs: unsignedInputs,
    outputs,
  };
  const digest = lectK1SigHash(tx);
  tx.signature = await signEd25519(op.key, digest);
  const wire = encodeLectK1Tx(tx);
  const parsed = parsePublicTxAny(wire);
  return { wire, txid: parsed.txidHex };
}

async function buildAddLiquidity(
  op: OperatorKey,
  chainId: string,
  genesisHashHex: string,
  nonce: bigint,
  tipHeight: number,
  assetIdHex: string,
  poolTokenAmount: bigint,
  inputs: SpendableUtxo[],
  changeLem: bigint,
): Promise<{ wire: Uint8Array; txid: string }> {
  const unsignedInputs: UtxoInput[] = inputs.map((u) => ({ prevTxid: fromHex(u.txidHex), prevVout: u.vout }));
  const outputs: UtxoOutput[] = changeLem > 0n ? [{ valueLem: changeLem, accountId: op.pkh }] : [];
  const tx: LecAmm1TxData = {
    op: LECAMM1_OP_ADD_LIQUIDITY,
    chainIdHash: chainIdHashOf(chainId),
    genesisHash: fromHex(genesisHashHex),
    networkId: 0x54,
    expiryHeight: BigInt(tipHeight + 40),
    signerPk: op.pk,
    nonce,
    signature: new Uint8Array(64),
    assetA: fromHex(LEC_ASSET_ID_HEX),
    assetB: fromHex(assetIdHex),
    maxA: TESTNET_LIQUIDITY_LEC,
    maxB: poolTokenAmount,
    minLp: 1n,
    inputs: unsignedInputs,
    outputs,
  };
  const digest = lecAmm1SigHash(tx);
  tx.signature = await signEd25519(op.key, digest);
  const wire = encodeLecAmm1Tx(tx);
  const parsed = parsePublicTxAny(wire);
  return { wire, txid: parsed.txidHex };
}

/**
 * Idempotent bootstrap. Call repeatedly; each call only submits what is not
 * already mined or pending. The caller mines a block between calls (step 1
 * yields `create` txs, step 2 yields `add_liquidity` txs, then `done`).
 */
export async function seedOfficialTestnetDemo(
  doObj: ChainDO,
  opts: { operatorSeedHex: string; nowSec?: number },
): Promise<SeedReport> {
  const op = await operatorFromSeed(opts.operatorSeedHex);
  const meta = doObj.readMeta();
  const chainId = meta.chain_id;
  const genesis = meta.genesis_hash;
  const now = opts.nowSec ?? Math.floor(Date.now() / 1000);

  // Pending mempool: symbols / pair ids already queued.
  const pendingSymbols = new Set<string>();
  const pendingPairIds = new Set<string>();
  for (const payload of doObj.listPendingPublicPayloads(256)) {
    try {
      const any = parsePublicTxAny(payload);
      if (any.family === 'lectk1' && any.lectk1!.op === LECTK1_OP_CREATE && toHex(any.lectk1!.signerPk) === op.pkHex) {
        if (any.lectk1!.symbol) pendingSymbols.add(any.lectk1!.symbol);
      } else if (any.family === 'lecamm1' && any.lecamm1!.op === LECAMM1_OP_ADD_LIQUIDITY) {
        pendingPairIds.add(any.lecamm1!.pairIdHex);
      }
    } catch {
      /* pending non-token txs are ignored */
    }
  }

  // Mined official assets created by this issuer.
  const tokenList = doObj.getTokensView({ limit: 100 });
  const minedBySymbol = new Map<string, { asset_id: string }>();
  for (const t of tokenList.tokens) {
    if (t.official_testnet && t.creator_pkh === op.pkhHex) minedBySymbol.set(t.symbol, { asset_id: t.asset_id });
  }
  const poolList = doObj.getPoolsView({ limit: 100 });
  const activePools = new Set(poolList.pools.map((p) => p.pair_id));

  const assets: SeedAssetReport[] = [];
  const pools: SeedPoolReport[] = [];
  const txs: SeedReport['txs'] = [];

  // Step 1 — CREATE any missing official assets (icon + signed CREATE tx).
  for (let i = 0; i < TESTNET_DEMO_SPECS.length; i++) {
    const spec = TESTNET_DEMO_SPECS[i]!;
    const mined = minedBySymbol.get(spec.symbol);
    if (mined) {
      assets.push({
        symbol: spec.symbol,
        asset_id: mined.asset_id,
        asset_id_short: shortAssetId(mined.asset_id),
        status: 'mined',
      });
      continue;
    }
    if (pendingSymbols.has(spec.symbol)) {
      assets.push({ symbol: spec.symbol, asset_id: null, asset_id_short: null, status: 'pending' });
      continue;
    }
    const iconBytes = base64ToBytes(spec.iconPngBase64);
    const iconRes = doObj.uploadAssetIcon(iconBytes, 'image/png', now);
    const iconSha = fromHex(iconRes.icon.sha256);
    const utxos = listSpendableUtxos(doObj, op.pkhHex);
    const inputs = pickInputs(utxos, ASSET_CREATION_FEE_LEM);
    const inSum = inputs.reduce((a, u) => a + u.valueLem, 0n);
    const change = inSum - ASSET_CREATION_FEE_LEM;
    const { wire, txid } = await buildCreate(
      op,
      chainId,
      genesis,
      BigInt(i + 1),
      spec,
      iconSha,
      inputs,
      change,
    );
    doObj.submitPublicTx(wire, { verified: true, faucetOperatorPubkey: op.pkHex, nowSec: now });
    txs.push({ kind: 'create', symbol: spec.symbol, txid, status: 'submitted' });
    assets.push({ symbol: spec.symbol, asset_id: null, asset_id_short: null, status: 'submitted' });
  }

  // Step 2 — first `LEC/*` deposit (30 LEC + token leg) once the asset is mined.
  const allMined = assets.every((a) => a.status === 'mined');
  for (let i = 0; i < TESTNET_DEMO_SPECS.length; i++) {
    const spec = TESTNET_DEMO_SPECS[i]!;
    const mined = minedBySymbol.get(spec.symbol);
    if (!mined) {
      pools.push({ symbol: spec.symbol, pair_id: null, status: 'waiting_assets' });
      continue;
    }
    const pairId = pairIdHexOf(LEC_ASSET_ID_HEX, mined.asset_id);
    if (activePools.has(pairId)) {
      pools.push({ symbol: spec.symbol, pair_id: pairId, status: 'active' });
      continue;
    }
    if (pendingPairIds.has(pairId)) {
      pools.push({ symbol: spec.symbol, pair_id: pairId, status: 'pending' });
      continue;
    }
    // Only build pools once ALL three assets exist, so fee UTXO picking stays deterministic.
    if (!allMined) {
      pools.push({ symbol: spec.symbol, pair_id: pairId, status: 'waiting_assets' });
      continue;
    }
    const utxos = listSpendableUtxos(doObj, op.pkhHex);
    const inputs = pickInputs(utxos, TESTNET_LIQUIDITY_LEC);
    const inSum = inputs.reduce((a, u) => a + u.valueLem, 0n);
    const change = inSum - TESTNET_LIQUIDITY_LEC;
    const { wire, txid } = await buildAddLiquidity(
      op,
      chainId,
      genesis,
      BigInt(10 + i),
      meta.tip_height,
      mined.asset_id,
      spec.poolTokenAmount,
      inputs,
      change,
    );
    doObj.submitPublicTx(wire, { verified: true, faucetOperatorPubkey: op.pkHex, nowSec: now });
    txs.push({ kind: 'add_liquidity', symbol: spec.symbol, txid, status: 'submitted' });
    pools.push({ symbol: spec.symbol, pair_id: pairId, status: 'submitted' });
  }

  const stage: SeedReport['stage'] = pools.every((p) => p.status === 'active')
    ? 'done'
    : allMined
      ? 'pools_pending'
      : 'assets_pending';
  return { stage, issuer_pkh: op.pkhHex, assets, pools, txs };
}
