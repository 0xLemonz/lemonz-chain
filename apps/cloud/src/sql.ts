/**
 * Thin structural interface over the Durable Object SQLite API
 * (`state.storage.sql.exec(...)`), so `ChainDO` and its ledger/outbox modules
 * run unchanged on workerd and against a real `node:sqlite` DatabaseSync in tests.
 */

export type SqlBinding = number | string | null | ArrayBuffer;

export interface SqlCursorLike<T = Record<string, unknown>> {
  toArray(): T[];
  one(): T;
  raw?(): unknown[][];
}

export interface SqlStorageLike {
  exec<T = Record<string, unknown>>(query: string, ...bindings: SqlBinding[]): SqlCursorLike<T>;
}

/** Always use `toArray()` — `one()` throws on zero rows in workerd. */
export function queryAll<T = Record<string, unknown>>(sql: SqlStorageLike, query: string, ...bindings: SqlBinding[]): T[] {
  return sql.exec<T>(query, ...bindings).toArray();
}

export function queryOne<T = Record<string, unknown>>(sql: SqlStorageLike, query: string, ...bindings: SqlBinding[]): T | null {
  const rows = sql.exec<T>(query, ...bindings).toArray();
  return rows.length > 0 ? rows[0]! : null;
}

/** Run a DDL script one statement at a time (workerd `exec` is single-statement). */
export function execStatements(sql: SqlStorageLike, statements: readonly string[]): void {
  for (const stmt of statements) {
    sql.exec(stmt);
  }
}

/** Split a `;`-separated SQL script, respecting `--` line comments and single-quoted strings. */
export function splitSqlStatements(script: string): string[] {
  const out: string[] = [];
  let cur = '';
  let inString = false;
  let inLineComment = false;
  for (let i = 0; i < script.length; i++) {
    const ch = script[i]!;
    const next = script[i + 1];
    if (inLineComment) {
      cur += ch;
      if (ch === '\n') inLineComment = false;
      continue;
    }
    if (inString) {
      cur += ch;
      if (ch === "'") {
        if (next === "'") {
          cur += "'";
          i++;
        } else {
          inString = false;
        }
      }
      continue;
    }
    if (ch === '-' && next === '-') {
      inLineComment = true;
      cur += ch;
      continue;
    }
    if (ch === "'") {
      inString = true;
      cur += ch;
      continue;
    }
    if (ch === ';') {
      const trimmed = cur.trim();
      if (trimmed.length > 0) out.push(trimmed);
      cur = '';
      continue;
    }
    cur += ch;
  }
  const tail = cur.trim();
  if (tail.length > 0) out.push(tail);
  return out;
}
