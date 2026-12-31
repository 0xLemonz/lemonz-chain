/**
 * Phase 10 Wave 2A — row snapshot / restore codec for the token + AMM undo
 * journals (`asset_undo` / `amm_undo`). One spec per table keeps the SQL port
 * and the in-memory reorg dry-run byte-compatible.
 */

import { fromHex, toBlob, toBytes, toHex } from './crypto';
import { queryOne, type SqlStorageLike } from './sql';

export type JournalKind = 'assets' | 'asset_balances' | 'amm_pools' | 'amm_lp_balances';

type ColType = 'blob' | 'big' | 'num' | 'text' | 'bigtext';

interface ColSpec {
  name: string;
  type: ColType;
}
interface TableSpec {
  journal: 'asset_undo' | 'amm_undo';
  cols: ColSpec[];
  keyA: string;
  keyB: string | null;
}

const B = (name: string): ColSpec => ({ name, type: 'blob' });
const G = (name: string): ColSpec => ({ name, type: 'big' });
const N = (name: string): ColSpec => ({ name, type: 'num' });
const T = (name: string): ColSpec => ({ name, type: 'text' });
const BT = (name: string): ColSpec => ({ name, type: 'bigtext' });

export const LEDGER_TABLE_SPECS: Record<JournalKind, TableSpec> = {
  assets: {
    journal: 'asset_undo',
    keyA: 'asset_id',
    keyB: null,
    cols: [
      B('asset_id'),
      B('creator_pkh'),
      B('creator_pk'),
      B('creation_txid'),
      T('symbol'),
      T('name'),
      N('decimals'),
      G('initial_supply'),
      G('total_supply'),
      G('max_supply'),
      G('minted_total'),
      G('burned_total'),
      B('mint_authority_pkh'),
      B('freeze_authority_pkh'),
      N('metadata_mutable'),
      N('metadata_locked'),
      N('official_testnet'),
      B('icon_sha256'),
      T('icon_mime'),
      T('description'),
      B('metadata_hash'),
      N('holders'),
      N('created_height'),
      N('updated_height'),
      N('created_at'),
    ],
  },
  asset_balances: {
    journal: 'asset_undo',
    keyA: 'asset_id',
    keyB: 'owner_pkh',
    cols: [B('asset_id'), B('owner_pkh'), G('amount'), N('frozen'), N('updated_height')],
  },
  amm_pools: {
    journal: 'amm_undo',
    keyA: 'pair_id',
    keyB: null,
    cols: [
      B('pair_id'),
      B('asset_a'),
      B('asset_b'),
      G('reserve_a'),
      G('reserve_b'),
      G('lp_supply'),
      G('lp_locked'),
      T('k_last'),
      N('fee_bps'),
      N('created_height'),
      N('created_at'),
      N('last_swap_height'),
      N('swap_count'),
      BT('volume_a'),
      BT('volume_b'),
    ],
  },
  amm_lp_balances: {
    journal: 'amm_undo',
    keyA: 'pair_id',
    keyB: 'owner_pkh',
    cols: [B('pair_id'), B('owner_pkh'), G('lp'), N('updated_height')],
  },
};

function cellToJson(type: ColType, value: unknown): string | number | null {
  if (value === null || value === undefined) return null;
  switch (type) {
    case 'blob':
      return toHex(toBytes(value));
    case 'big':
      return BigInt(typeof value === 'number' ? Math.trunc(value) : String(value)).toString(10);
    case 'num':
      return Number(value);
    case 'text':
      return String(value);
    case 'bigtext':
      return String(value);
  }
}

/** Serialize one SQL row (`SELECT *`) to the JSON snapshot stored in the undo journal. */
export function serializeRow(kind: JournalKind, row: Record<string, unknown>): string {
  const spec = LEDGER_TABLE_SPECS[kind];
  const obj: Record<string, string | number | null> = {};
  for (const c of spec.cols) {
    obj[c.name] = cellToJson(c.type, row[c.name]);
  }
  return JSON.stringify(obj);
}

function cellFromJson(type: ColType, value: unknown): unknown {
  if (value === null || value === undefined) return null;
  switch (type) {
    case 'blob':
      return toBlob(fromHex(String(value)));
    case 'big':
      return Number(String(value));
    case 'num':
      return Number(value);
    case 'text':
      return String(value);
    case 'bigtext':
      return String(value);
  }
}

/** Restore a journal snapshot row into its table (`INSERT OR REPLACE`). */
export function restoreRowFromSnapshot(sql: SqlStorageLike, kind: JournalKind, json: string): void {
  const spec = LEDGER_TABLE_SPECS[kind];
  const obj = JSON.parse(json) as Record<string, unknown>;
  const vals: unknown[] = [];
  for (const c of spec.cols) vals.push(cellFromJson(c.type, obj[c.name]));
  const cols = spec.cols.map((c) => c.name).join(', ');
  const placeholders = spec.cols.map((_, i) => `?${i + 1}`).join(', ');
  sql.exec(`INSERT OR REPLACE INTO ${kind} (${cols}) VALUES (${placeholders})`, ...(vals as never[]));
}

export function deleteRowByKey(sql: SqlStorageLike, kind: JournalKind, keyA: string, keyB: string): void {
  const spec = LEDGER_TABLE_SPECS[kind];
  const a = toBlob(fromHex(keyA));
  if (spec.keyB) {
    sql.exec(`DELETE FROM ${kind} WHERE ${spec.keyA} = ?1 AND ${spec.keyB} = ?2`, a, toBlob(fromHex(keyB)));
  } else {
    sql.exec(`DELETE FROM ${kind} WHERE ${spec.keyA} = ?1`, a);
  }
}

/** Read the current row for `kind` by key and return its JSON snapshot (or null if absent). */
export function snapshotCurrentRow(
  sql: SqlStorageLike,
  kind: JournalKind,
  keyA: string,
  keyB: string,
): string | null {
  const spec = LEDGER_TABLE_SPECS[kind];
  const a = toBlob(fromHex(keyA));
  const row = spec.keyB
    ? queryOne<Record<string, unknown>>(
        sql,
        `SELECT * FROM ${kind} WHERE ${spec.keyA} = ?1 AND ${spec.keyB} = ?2`,
        a,
        toBlob(fromHex(keyB)),
      )
    : queryOne<Record<string, unknown>>(sql, `SELECT * FROM ${kind} WHERE ${spec.keyA} = ?1`, a);
  return row ? serializeRow(kind, row) : null;
}
