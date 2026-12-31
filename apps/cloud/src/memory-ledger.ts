/**
 * Phase 10 Wave 2A — in-memory `LedgerPort` used for:
 *   - `syncBranch` dry-runs (replay branch token/AMM ops without touching SQL),
 *   - mempool intake pre-validation (`submitAssetTx` / `submitAmmTx`),
 *   - reorg requeue validation.
 *
 * It runs the exact same `applyLectK1Op` / `applyLecAmm1Op` code as the SQL
 * path, seeded from the SQLite tables (undo-replayed to the fork height when
 * requested).
 */

import { queryAll, type SqlStorageLike } from './sql';
import {
  LEC_ASSET_ID_HEX,
  type AssetIconMeta,
  type AssetRow,
  type BalanceRow,
  type LedgerPort,
  type LpRow,
  type PoolRow,
  type UtxoView,
} from './tokens';
import { readLedgerTablesFromSql } from './sql-ledger';

export interface UtxoAccess {
  get(txidHex: string, vout: number): UtxoView | null;
  spend(txidHex: string, vout: number, byTxidHex: string, nowSec: number): void;
  insert(txidHex: string, vout: number, accountIdHex: string, valueLem: bigint, height: number): void;
}

/** Simple map-backed UTXO overlay (requeue dry-run, unit tests). */
export class MapUtxoAccess implements UtxoAccess {
  private readonly map = new Map<string, UtxoView>();

  seed(entries: Array<{ txidHex: string; vout: number; accountIdHex: string; valueLem: bigint }>): void {
    for (const e of entries) {
      this.map.set(`${e.txidHex.toLowerCase()}:${e.vout}`, {
        accountIdHex: e.accountIdHex.toLowerCase(),
        valueLem: e.valueLem,
        spent: false,
      });
    }
  }

  get(txidHex: string, vout: number): UtxoView | null {
    return this.map.get(`${txidHex.toLowerCase()}:${vout}`) ?? null;
  }

  spend(txidHex: string, vout: number): void {
    const key = `${txidHex.toLowerCase()}:${vout}`;
    const prev = this.map.get(key);
    if (prev) this.map.set(key, { ...prev, spent: true });
  }

  insert(txidHex: string, vout: number, accountIdHex: string, valueLem: bigint): void {
    this.map.set(`${txidHex.toLowerCase()}:${vout}`, {
      accountIdHex: accountIdHex.toLowerCase(),
      valueLem,
      spent: false,
    });
  }
}

/** Lazy overlay over a read-only base reader (SQL reorg requeue dry-run). */
export class OverlayUtxoAccess implements UtxoAccess {
  private readonly overrides = new Map<string, UtxoView>();

  constructor(private readonly base: (txidHex: string, vout: number) => UtxoView | null) {}

  get(txidHex: string, vout: number): UtxoView | null {
    const key = `${txidHex.toLowerCase()}:${vout}`;
    if (this.overrides.has(key)) return this.overrides.get(key)!;
    return this.base(txidHex, vout);
  }

  spend(txidHex: string, vout: number): void {
    const key = `${txidHex.toLowerCase()}:${vout}`;
    const prev = this.get(txidHex, vout);
    if (prev) this.overrides.set(key, { ...prev, spent: true });
  }

  insert(txidHex: string, vout: number, accountIdHex: string, valueLem: bigint): void {
    this.overrides.set(`${txidHex.toLowerCase()}:${vout}`, {
      accountIdHex: accountIdHex.toLowerCase(),
      valueLem,
      spent: false,
    });
  }
}

const balKey = (assetIdHex: string, ownerHex: string): string => `${assetIdHex}:${ownerHex}`;
const lpKey = (pairIdHex: string, ownerHex: string): string => `${pairIdHex}:${ownerHex}`;

export class MemoryLedgerPort implements LedgerPort {
  readonly assets = new Map<string, AssetRow>();
  readonly balances = new Map<string, BalanceRow>();
  readonly icons = new Map<string, AssetIconMeta>();
  readonly pools = new Map<string, PoolRow>();
  readonly lp = new Map<string, LpRow>();
  private burnedLem: bigint;

  constructor(
    private readonly utxos: UtxoAccess,
    opts: { burnedLem?: bigint } = {},
  ) {
    this.burnedLem = opts.burnedLem ?? 0n;
  }

  getAsset(assetIdHex: string): AssetRow | null {
    return this.assets.get(assetIdHex) ?? null;
  }
  countAssets(): number {
    return this.assets.size;
  }
  putAsset(row: AssetRow): void {
    this.assets.set(row.asset_id, { ...row });
  }

  getBalance(assetIdHex: string, ownerHex: string): BalanceRow | null {
    return this.balances.get(balKey(assetIdHex, ownerHex)) ?? null;
  }
  putBalance(assetIdHex: string, ownerHex: string, row: BalanceRow): void {
    this.balances.set(balKey(assetIdHex, ownerHex), { ...row });
  }
  deleteBalance(assetIdHex: string, ownerHex: string): void {
    this.balances.delete(balKey(assetIdHex, ownerHex));
  }

  getIcon(sha256Hex: string): AssetIconMeta | null {
    return this.icons.get(sha256Hex) ?? null;
  }
  countIcons(): number {
    return this.icons.size;
  }
  iconStoreBytes(): number {
    let s = 0;
    for (const i of this.icons.values()) s += i.byte_len;
    return s;
  }
  putIcon(meta: AssetIconMeta): void {
    this.icons.set(meta.sha256, { ...meta });
  }

  getPool(pairIdHex: string): PoolRow | null {
    return this.pools.get(pairIdHex) ?? null;
  }
  countPools(): number {
    return this.pools.size;
  }
  putPool(row: PoolRow): void {
    this.pools.set(row.pair_id, { ...row });
  }
  deletePool(pairIdHex: string): void {
    this.pools.delete(pairIdHex);
  }

  getLp(pairIdHex: string, ownerHex: string): LpRow | null {
    return this.lp.get(lpKey(pairIdHex, ownerHex)) ?? null;
  }
  putLp(pairIdHex: string, ownerHex: string, row: LpRow): void {
    this.lp.set(lpKey(pairIdHex, ownerHex), { ...row });
  }
  deleteLp(pairIdHex: string, ownerHex: string): void {
    this.lp.delete(lpKey(pairIdHex, ownerHex));
  }
  sumLp(pairIdHex: string): bigint {
    let s = 0n;
    for (const [k, v] of this.lp) {
      if (k.startsWith(`${pairIdHex}:`)) s += v.lp;
    }
    return s;
  }

  getUtxo(txidHex: string, vout: number): UtxoView | null {
    return this.utxos.get(txidHex, vout);
  }
  spendUtxo(txidHex: string, vout: number, spentByTxidHex: string, nowSec: number): void {
    this.utxos.spend(txidHex, vout, spentByTxidHex, nowSec);
  }
  insertUtxo(txidHex: string, vout: number, accountIdHex: string, valueLem: bigint, height: number): void {
    this.utxos.insert(txidHex, vout, accountIdHex, valueLem, height);
  }

  recordFee(_txidHex: string, _assetIdHex: string, _payerPkhHex: string, feeLem: bigint): void {
    this.burnedLem += feeLem;
  }
  totalBurnedLem(): bigint {
    return this.burnedLem;
  }
  ammLecReserveLem(): bigint {
    let s = 0n;
    for (const p of this.pools.values()) {
      if (p.asset_a === LEC_ASSET_ID_HEX) s += p.reserve_a;
    }
    return s;
  }
}

function bigFromJson(v: unknown): bigint {
  return BigInt(v === null || v === undefined ? '0' : String(v));
}
function strOrNull(v: unknown): string | null {
  return v === null || v === undefined ? null : String(v);
}

function assetFromSnapshot(json: string): AssetRow {
  const o = JSON.parse(json) as Record<string, unknown>;
  return {
    asset_id: String(o.asset_id),
    creator_pkh: String(o.creator_pkh),
    creator_pk: String(o.creator_pk),
    creation_txid: String(o.creation_txid),
    symbol: String(o.symbol),
    name: String(o.name),
    decimals: Number(o.decimals),
    initial_supply: bigFromJson(o.initial_supply),
    total_supply: bigFromJson(o.total_supply),
    max_supply: bigFromJson(o.max_supply),
    minted_total: bigFromJson(o.minted_total),
    burned_total: bigFromJson(o.burned_total),
    mint_authority_pkh: strOrNull(o.mint_authority_pkh),
    freeze_authority_pkh: strOrNull(o.freeze_authority_pkh),
    metadata_mutable: Number(o.metadata_mutable) === 1,
    metadata_locked: Number(o.metadata_locked) === 1,
    official_testnet: Number(o.official_testnet) === 1,
    icon_sha256: strOrNull(o.icon_sha256),
    icon_mime: o.icon_mime === null || o.icon_mime === undefined ? null : (String(o.icon_mime) as 'image/png' | 'image/webp'),
    description: String(o.description ?? ''),
    metadata_hash: String(o.metadata_hash),
    holders: Number(o.holders),
    created_height: Number(o.created_height),
    updated_height: o.updated_height === null || o.updated_height === undefined ? null : Number(o.updated_height),
    created_at: Number(o.created_at),
  };
}

function balanceFromSnapshot(json: string): BalanceRow {
  const o = JSON.parse(json) as Record<string, unknown>;
  return { amount: bigFromJson(o.amount), frozen: Number(o.frozen) === 1, updated_height: Number(o.updated_height) };
}

function poolFromSnapshot(json: string): PoolRow {
  const o = JSON.parse(json) as Record<string, unknown>;
  return {
    pair_id: String(o.pair_id),
    asset_a: String(o.asset_a),
    asset_b: String(o.asset_b),
    reserve_a: bigFromJson(o.reserve_a),
    reserve_b: bigFromJson(o.reserve_b),
    lp_supply: bigFromJson(o.lp_supply),
    lp_locked: bigFromJson(o.lp_locked),
    k_last: String(o.k_last),
    fee_bps: Number(o.fee_bps),
    created_height: Number(o.created_height),
    created_at: Number(o.created_at),
    last_swap_height: o.last_swap_height === null || o.last_swap_height === undefined ? null : Number(o.last_swap_height),
    swap_count: Number(o.swap_count),
    volume_a: bigFromJson(o.volume_a),
    volume_b: bigFromJson(o.volume_b),
  };
}

function lpFromSnapshot(json: string): LpRow {
  const o = JSON.parse(json) as Record<string, unknown>;
  return { lp: bigFromJson(o.lp), updated_height: Number(o.updated_height) };
}

/**
 * Build an in-memory ledger from SQLite. When `forkHeight` is given, the undo
 * journals (`asset_undo` / `amm_undo`) above the fork are reverse-replayed so
 * the memory state equals the canonical state at `forkHeight`.
 */
export function memoryLedgerFromSql(
  sql: SqlStorageLike,
  utxos: UtxoAccess,
  opts: { forkHeight?: number } = {},
): MemoryLedgerPort {
  const tables = readLedgerTablesFromSql(sql);
  let burnedLem = tables.burnedLem;
  const port = new MemoryLedgerPort(utxos, { burnedLem });
  for (const a of tables.assets) port.assets.set(a.asset_id, { ...a });
  for (const b of tables.balances) port.balances.set(balKey(b.assetIdHex, b.ownerHex), { ...b.row });
  for (const i of tables.icons) port.icons.set(i.sha256, { ...i });
  for (const p of tables.pools) port.pools.set(p.pair_id, { ...p });
  for (const l of tables.lps) port.lp.set(lpKey(l.pairIdHex, l.ownerHex), { ...l.row });

  if (opts.forkHeight !== undefined) {
    const fork = opts.forkHeight;
    const assetUndo = queryAll<{ tbl: string; key_a: string; key_b: string; prev_row: string | null }>(
      sql,
      `SELECT tbl, key_a, key_b, prev_row FROM asset_undo WHERE height > ?1 ORDER BY id DESC`,
      fork,
    );
    for (const u of assetUndo) {
      if (u.tbl === 'assets') {
        if (u.prev_row === null) port.assets.delete(String(u.key_a));
        else port.assets.set(String(u.key_a), assetFromSnapshot(String(u.prev_row)));
      } else if (u.tbl === 'asset_balances') {
        const k = balKey(String(u.key_a), String(u.key_b));
        if (u.prev_row === null) port.balances.delete(k);
        else port.balances.set(k, balanceFromSnapshot(String(u.prev_row)));
      }
    }
    const ammUndo = queryAll<{ tbl: string; key_a: string; key_b: string; prev_row: string | null }>(
      sql,
      `SELECT tbl, key_a, key_b, prev_row FROM amm_undo WHERE height > ?1 ORDER BY id DESC`,
      fork,
    );
    for (const u of ammUndo) {
      if (u.tbl === 'amm_pools') {
        if (u.prev_row === null) port.pools.delete(String(u.key_a));
        else port.pools.set(String(u.key_a), poolFromSnapshot(String(u.prev_row)));
      } else if (u.tbl === 'amm_lp_balances') {
        const k = lpKey(String(u.key_a), String(u.key_b));
        if (u.prev_row === null) port.lp.delete(k);
        else port.lp.set(k, lpFromSnapshot(String(u.prev_row)));
      }
    }
    const burnRow = queryAll<{ fee_lem: number }>(
      sql,
      `SELECT fee_lem FROM asset_fees WHERE height <= ?1`,
      fork,
    );
    burnedLem = 0n;
    for (const r of burnRow) burnedLem += BigInt(Number(r.fee_lem));
    (port as unknown as { burnedLem: bigint }).burnedLem = burnedLem;
  }
  return port;
}
