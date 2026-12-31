/**
 * Phase 10 Wave 2A — SQL-backed `LedgerPort` for the Durable Object SQLite
 * ledger. Every mutation (a) snapshots the previous row into `asset_undo` or
 * `amm_undo` (reverse-replayed on reorg) and (b) writes the live table, all
 * inside the caller's `ctx.storage.transactionSync`.
 */

import { fromHex, toBlob, toBytes, toHex } from './crypto';
import { queryAll, queryOne, type SqlStorageLike } from './sql';
import {
  LEC_ASSET_ID_HEX,
  type AssetIconMeta,
  type AssetRow,
  type BalanceRow,
  type IconMimeType,
  type LedgerPort,
  type LpRow,
  type PoolRow,
  type UtxoView,
} from './tokens';
import {
  LEDGER_TABLE_SPECS,
  snapshotCurrentRow,
  type JournalKind,
} from './ledger-snapshot';

function hexOf(v: unknown): string {
  return toHex(toBytes(v));
}
function hexOrNull(v: unknown): string | null {
  return v === null || v === undefined ? null : toHex(toBytes(v));
}
function bigOf(v: unknown): bigint {
  return BigInt(typeof v === 'number' ? Math.trunc(v) : String(v));
}

export function assetRowFromSql(r: Record<string, unknown>): AssetRow {
  return {
    asset_id: hexOf(r.asset_id),
    creator_pkh: hexOf(r.creator_pkh),
    creator_pk: hexOf(r.creator_pk),
    creation_txid: hexOf(r.creation_txid),
    symbol: String(r.symbol),
    name: String(r.name),
    decimals: Number(r.decimals),
    initial_supply: bigOf(r.initial_supply),
    total_supply: bigOf(r.total_supply),
    max_supply: bigOf(r.max_supply),
    minted_total: bigOf(r.minted_total),
    burned_total: bigOf(r.burned_total),
    mint_authority_pkh: hexOrNull(r.mint_authority_pkh),
    freeze_authority_pkh: hexOrNull(r.freeze_authority_pkh),
    metadata_mutable: Number(r.metadata_mutable) === 1,
    metadata_locked: Number(r.metadata_locked) === 1,
    official_testnet: Number(r.official_testnet) === 1,
    icon_sha256: hexOrNull(r.icon_sha256),
    icon_mime: r.icon_mime === null || r.icon_mime === undefined ? null : (String(r.icon_mime) as IconMimeType),
    description: String(r.description ?? ''),
    metadata_hash: hexOf(r.metadata_hash),
    holders: Number(r.holders),
    created_height: Number(r.created_height),
    updated_height: r.updated_height === null || r.updated_height === undefined ? null : Number(r.updated_height),
    created_at: Number(r.created_at),
  };
}

export function poolRowFromSql(r: Record<string, unknown>): PoolRow {
  return {
    pair_id: hexOf(r.pair_id),
    asset_a: hexOf(r.asset_a),
    asset_b: hexOf(r.asset_b),
    reserve_a: bigOf(r.reserve_a),
    reserve_b: bigOf(r.reserve_b),
    lp_supply: bigOf(r.lp_supply),
    lp_locked: bigOf(r.lp_locked),
    k_last: String(r.k_last),
    fee_bps: Number(r.fee_bps),
    created_height: Number(r.created_height),
    created_at: Number(r.created_at),
    last_swap_height: r.last_swap_height === null || r.last_swap_height === undefined ? null : Number(r.last_swap_height),
    swap_count: Number(r.swap_count),
    volume_a: bigOf(r.volume_a ?? '0'),
    volume_b: bigOf(r.volume_b ?? '0'),
  };
}

export function balanceRowFromSql(r: Record<string, unknown>): BalanceRow {
  return {
    amount: bigOf(r.amount),
    frozen: Number(r.frozen) === 1,
    updated_height: Number(r.updated_height),
  };
}

const ASSET_COLS =
  'asset_id, creator_pkh, creator_pk, creation_txid, symbol, name, decimals, initial_supply, total_supply, max_supply, minted_total, burned_total, mint_authority_pkh, freeze_authority_pkh, metadata_mutable, metadata_locked, official_testnet, icon_sha256, icon_mime, description, metadata_hash, holders, created_height, updated_height, created_at';
const POOL_COLS =
  'pair_id, asset_a, asset_b, reserve_a, reserve_b, lp_supply, lp_locked, k_last, fee_bps, created_height, created_at, last_swap_height, swap_count, volume_a, volume_b';

export class SqlLedgerPort implements LedgerPort {
  private seq = 0;

  constructor(
    private readonly sql: SqlStorageLike,
    private readonly height: number,
  ) {}

  private journal(kind: JournalKind, keyA: string, keyB: string): void {
    const spec = LEDGER_TABLE_SPECS[kind];
    const prev = snapshotCurrentRow(this.sql, kind, keyA, keyB);
    this.sql.exec(
      `INSERT INTO ${spec.journal} (height, seq, tbl, key_a, key_b, prev_row) VALUES (?1, ?2, ?3, ?4, ?5, ?6)`,
      this.height,
      this.seq++,
      kind,
      keyA,
      keyB,
      prev,
    );
  }

  getAsset(assetIdHex: string): AssetRow | null {
    const r = queryOne<Record<string, unknown>>(
      this.sql,
      `SELECT * FROM assets WHERE asset_id = ?1`,
      toBlob(fromHex(assetIdHex)),
    );
    return r ? assetRowFromSql(r) : null;
  }

  countAssets(): number {
    return Number(queryOne<{ c: number }>(this.sql, `SELECT COUNT(*) AS c FROM assets`)?.c ?? 0);
  }

  putAsset(row: AssetRow): void {
    this.journal('assets', row.asset_id, '');
    this.sql.exec(
      `INSERT OR REPLACE INTO assets (${ASSET_COLS}) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21, ?22, ?23, ?24, ?25)`,
      toBlob(fromHex(row.asset_id)),
      toBlob(fromHex(row.creator_pkh)),
      toBlob(fromHex(row.creator_pk)),
      toBlob(fromHex(row.creation_txid)),
      row.symbol,
      row.name,
      row.decimals,
      Number(row.initial_supply),
      Number(row.total_supply),
      Number(row.max_supply),
      Number(row.minted_total),
      Number(row.burned_total),
      row.mint_authority_pkh ? toBlob(fromHex(row.mint_authority_pkh)) : null,
      row.freeze_authority_pkh ? toBlob(fromHex(row.freeze_authority_pkh)) : null,
      row.metadata_mutable ? 1 : 0,
      row.metadata_locked ? 1 : 0,
      row.official_testnet ? 1 : 0,
      row.icon_sha256 ? toBlob(fromHex(row.icon_sha256)) : null,
      row.icon_mime,
      row.description,
      toBlob(fromHex(row.metadata_hash)),
      row.holders,
      row.created_height,
      row.updated_height,
      row.created_at,
    );
  }

  getBalance(assetIdHex: string, ownerHex: string): BalanceRow | null {
    const r = queryOne<Record<string, unknown>>(
      this.sql,
      `SELECT amount, frozen, updated_height FROM asset_balances WHERE asset_id = ?1 AND owner_pkh = ?2`,
      toBlob(fromHex(assetIdHex)),
      toBlob(fromHex(ownerHex)),
    );
    return r ? balanceRowFromSql(r) : null;
  }

  putBalance(assetIdHex: string, ownerHex: string, row: BalanceRow): void {
    this.journal('asset_balances', assetIdHex, ownerHex);
    this.sql.exec(
      `INSERT OR REPLACE INTO asset_balances (asset_id, owner_pkh, amount, frozen, updated_height) VALUES (?1, ?2, ?3, ?4, ?5)`,
      toBlob(fromHex(assetIdHex)),
      toBlob(fromHex(ownerHex)),
      Number(row.amount),
      row.frozen ? 1 : 0,
      row.updated_height,
    );
  }

  deleteBalance(assetIdHex: string, ownerHex: string): void {
    this.journal('asset_balances', assetIdHex, ownerHex);
    this.sql.exec(
      `DELETE FROM asset_balances WHERE asset_id = ?1 AND owner_pkh = ?2`,
      toBlob(fromHex(assetIdHex)),
      toBlob(fromHex(ownerHex)),
    );
  }

  getIcon(sha256Hex: string): AssetIconMeta | null {
    const r = queryOne<{ sha256: unknown; mime: string; width: number; height: number; byte_len: number }>(
      this.sql,
      `SELECT sha256, mime, width, height, byte_len FROM asset_icons WHERE sha256 = ?1`,
      toBlob(fromHex(sha256Hex)),
    );
    if (!r) return null;
    return {
      sha256: hexOf(r.sha256),
      mime: String(r.mime) as IconMimeType,
      width: Number(r.width),
      height: Number(r.height),
      byte_len: Number(r.byte_len),
    };
  }

  countIcons(): number {
    return Number(queryOne<{ c: number }>(this.sql, `SELECT COUNT(*) AS c FROM asset_icons`)?.c ?? 0);
  }

  iconStoreBytes(): number {
    return Number(queryOne<{ s: number }>(this.sql, `SELECT COALESCE(SUM(byte_len), 0) AS s FROM asset_icons`)?.s ?? 0);
  }

  putIcon(meta: AssetIconMeta, bytes: Uint8Array, createdAt: number): void {
    this.sql.exec(
      `INSERT OR REPLACE INTO asset_icons (sha256, mime, width, height, byte_len, bytes, created_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)`,
      toBlob(fromHex(meta.sha256)),
      meta.mime,
      meta.width,
      meta.height,
      meta.byte_len,
      toBlob(bytes),
      createdAt,
    );
  }

  getPool(pairIdHex: string): PoolRow | null {
    const r = queryOne<Record<string, unknown>>(
      this.sql,
      `SELECT * FROM amm_pools WHERE pair_id = ?1`,
      toBlob(fromHex(pairIdHex)),
    );
    return r ? poolRowFromSql(r) : null;
  }

  countPools(): number {
    return Number(queryOne<{ c: number }>(this.sql, `SELECT COUNT(*) AS c FROM amm_pools`)?.c ?? 0);
  }

  putPool(row: PoolRow): void {
    this.journal('amm_pools', row.pair_id, '');
    this.sql.exec(
      `INSERT OR REPLACE INTO amm_pools (${POOL_COLS}) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)`,
      toBlob(fromHex(row.pair_id)),
      toBlob(fromHex(row.asset_a)),
      toBlob(fromHex(row.asset_b)),
      Number(row.reserve_a),
      Number(row.reserve_b),
      Number(row.lp_supply),
      Number(row.lp_locked),
      row.k_last,
      row.fee_bps,
      row.created_height,
      row.created_at,
      row.last_swap_height,
      row.swap_count,
      row.volume_a.toString(),
      row.volume_b.toString(),
    );
  }

  deletePool(pairIdHex: string): void {
    this.journal('amm_pools', pairIdHex, '');
    this.sql.exec(`DELETE FROM amm_pools WHERE pair_id = ?1`, toBlob(fromHex(pairIdHex)));
  }

  getLp(pairIdHex: string, ownerHex: string): LpRow | null {
    const r = queryOne<{ lp: number; updated_height: number }>(
      this.sql,
      `SELECT lp, updated_height FROM amm_lp_balances WHERE pair_id = ?1 AND owner_pkh = ?2`,
      toBlob(fromHex(pairIdHex)),
      toBlob(fromHex(ownerHex)),
    );
    if (!r) return null;
    return { lp: bigOf(r.lp), updated_height: Number(r.updated_height) };
  }

  putLp(pairIdHex: string, ownerHex: string, row: LpRow): void {
    this.journal('amm_lp_balances', pairIdHex, ownerHex);
    this.sql.exec(
      `INSERT OR REPLACE INTO amm_lp_balances (pair_id, owner_pkh, lp, updated_height) VALUES (?1, ?2, ?3, ?4)`,
      toBlob(fromHex(pairIdHex)),
      toBlob(fromHex(ownerHex)),
      Number(row.lp),
      row.updated_height,
    );
  }

  deleteLp(pairIdHex: string, ownerHex: string): void {
    this.journal('amm_lp_balances', pairIdHex, ownerHex);
    this.sql.exec(
      `DELETE FROM amm_lp_balances WHERE pair_id = ?1 AND owner_pkh = ?2`,
      toBlob(fromHex(pairIdHex)),
      toBlob(fromHex(ownerHex)),
    );
  }

  sumLp(pairIdHex: string): bigint {
    const r = queryOne<{ s: number | null }>(
      this.sql,
      `SELECT COALESCE(SUM(lp), 0) AS s FROM amm_lp_balances WHERE pair_id = ?1`,
      toBlob(fromHex(pairIdHex)),
    );
    return bigOf(r?.s ?? 0);
  }

  getUtxo(txidHex: string, vout: number): UtxoView | null {
    const r = queryOne<{ account_id: unknown; value_lem: number; spent_at: number | null }>(
      this.sql,
      `SELECT account_id, value_lem, spent_at FROM public_utxos WHERE txid = ?1 AND vout = ?2`,
      toBlob(fromHex(txidHex)),
      vout,
    );
    if (!r) return null;
    return {
      accountIdHex: hexOf(r.account_id),
      valueLem: bigOf(r.value_lem),
      spent: r.spent_at !== null && r.spent_at !== undefined,
    };
  }

  spendUtxo(txidHex: string, vout: number, spentByTxidHex: string, nowSec: number): void {
    this.sql.exec(
      `UPDATE public_utxos SET spent_at = ?1, spent_txid = ?2 WHERE txid = ?3 AND vout = ?4 AND spent_at IS NULL`,
      nowSec,
      toBlob(fromHex(spentByTxidHex)),
      toBlob(fromHex(txidHex)),
      vout,
    );
  }

  insertUtxo(txidHex: string, vout: number, accountIdHex: string, valueLem: bigint, height: number): void {
    this.sql.exec(
      `INSERT INTO public_utxos (txid, vout, account_id, value_lem, height, spent_at, spent_txid) VALUES (?1, ?2, ?3, ?4, ?5, NULL, NULL)`,
      toBlob(fromHex(txidHex)),
      vout,
      toBlob(fromHex(accountIdHex)),
      Number(valueLem),
      height,
    );
  }

  recordFee(txidHex: string, assetIdHex: string, payerPkhHex: string, feeLem: bigint, height: number, nowSec: number): void {
    this.sql.exec(
      `INSERT INTO asset_fees (txid, asset_id, payer_pkh, fee_lem, height, created_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6)`,
      toBlob(fromHex(txidHex)),
      toBlob(fromHex(assetIdHex)),
      toBlob(fromHex(payerPkhHex)),
      Number(feeLem),
      height,
      nowSec,
    );
  }

  totalBurnedLem(): bigint {
    const r = queryOne<{ t: number | null }>(this.sql, `SELECT COALESCE(SUM(fee_lem), 0) AS t FROM asset_fees`);
    return bigOf(r?.t ?? 0);
  }

  ammLecReserveLem(): bigint {
    const r = queryOne<{ t: number | null }>(
      this.sql,
      `SELECT COALESCE(SUM(reserve_a), 0) AS t FROM amm_pools WHERE asset_a = ?1`,
      toBlob(fromHex(LEC_ASSET_ID_HEX)),
    );
    return bigOf(r?.t ?? 0);
  }
}

/** Load every asset/pool/LP/icon-meta row into plain maps (used for in-memory dry-runs). */
export function readLedgerTablesFromSql(sql: SqlStorageLike): {
  assets: AssetRow[];
  balances: Array<{ assetIdHex: string; ownerHex: string; row: BalanceRow }>;
  icons: AssetIconMeta[];
  pools: PoolRow[];
  lps: Array<{ pairIdHex: string; ownerHex: string; row: LpRow }>;
  burnedLem: bigint;
} {
  const assets = queryAll<Record<string, unknown>>(sql, `SELECT * FROM assets`).map(assetRowFromSql);
  const balances = queryAll<Record<string, unknown>>(sql, `SELECT * FROM asset_balances`).map((r) => ({
    assetIdHex: hexOf(r.asset_id),
    ownerHex: hexOf(r.owner_pkh),
    row: balanceRowFromSql(r),
  }));
  const icons = queryAll<Record<string, unknown>>(
    sql,
    `SELECT sha256, mime, width, height, byte_len FROM asset_icons`,
  ).map((r) => ({
    sha256: hexOf(r.sha256),
    mime: String(r.mime) as IconMimeType,
    width: Number(r.width),
    height: Number(r.height),
    byte_len: Number(r.byte_len),
  }));
  const pools = queryAll<Record<string, unknown>>(sql, `SELECT * FROM amm_pools`).map(poolRowFromSql);
  const lps = queryAll<Record<string, unknown>>(sql, `SELECT * FROM amm_lp_balances`).map((r) => ({
    pairIdHex: hexOf(r.pair_id),
    ownerHex: hexOf(r.owner_pkh),
    row: { lp: bigOf(r.lp), updated_height: Number(r.updated_height) },
  }));
  const burned = queryOne<{ t: number | null }>(sql, `SELECT COALESCE(SUM(fee_lem), 0) AS t FROM asset_fees`);
  return { assets, balances, icons, pools, lps, burnedLem: bigOf(burned?.t ?? 0) };
}
