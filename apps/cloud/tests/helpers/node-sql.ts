/**
 * Test harness: runs `ChainDO` unchanged against a real `node:sqlite`
 * in-memory database and a minimal Durable Object state shim.
 * Only the runtime boundary is shimmed — every SQL statement is executed for real.
 */

import { DatabaseSync } from 'node:sqlite';
import type {
  DurableObjectStateLike,
  DurableObjectStorageLike,
  ChainDO,
} from '../../src/chain-do';
import type { SqlBinding, SqlCursorLike, SqlStorageLike } from '../../src/sql';
import { splitSqlStatements } from '../../src/sql';

class NodeCursor<T> implements SqlCursorLike<T> {
  constructor(private readonly rows: T[]) {}
  toArray(): T[] {
    return this.rows;
  }
  one(): T {
    if (this.rows.length === 0) throw new Error('cursor.one() on empty result');
    return this.rows[0]!;
  }
}

export interface SqlWriteLog {
  statements: Array<{ query: string; isWrite: boolean }>;
}

export class NodeSqlStorage implements SqlStorageLike {
  readonly db: DatabaseSync;
  readonly log: SqlWriteLog = { statements: [] };

  constructor() {
    this.db = new DatabaseSync(':memory:');
  }

  /**
   * node:sqlite (Node 22.14) cannot bind numbered `?NNN` placeholders, while
   * workerd SQLite (and the DO SQL API) supports them. Translate `?N` tokens to
   * anonymous `?` and order the bindings by index — same semantics.
   */
  private translate(query: string, params: SqlBinding[]): { sql: string; args: SqlBinding[] } {
    const re = /\?(\d+)/g;
    let m: RegExpExecArray | null;
    if (!re.test(query)) return { sql: query, args: params };
    re.lastIndex = 0;
    let sql = '';
    let last = 0;
    const args: SqlBinding[] = [];
    while ((m = re.exec(query)) !== null) {
      const n = Number(m[1]);
      if (n < 1 || n > params.length) throw new Error(`missing SQL binding ?${n}`);
      args.push(params[n - 1]!);
      sql += query.slice(last, m.index) + '?';
      last = m.index + m[0].length;
    }
    sql += query.slice(last);
    return { sql, args };
  }

  exec<T = Record<string, unknown>>(query: string, ...bindings: SqlBinding[]): SqlCursorLike<T> {
    // node:sqlite quirk: a zero-length `Uint8Array` created from an empty ArrayBuffer
    // view is bound as NULL (NOT NULL constraint); normalise it to a plain empty array.
    const params = bindings.map((b) =>
      b instanceof ArrayBuffer ? (b.byteLength === 0 ? new Uint8Array(0) : new Uint8Array(b)) : b,
    );
    const trimmed = query.trim();
    const upper = trimmed.toUpperCase();
    const returnsRows =
      upper.startsWith('SELECT') ||
      upper.startsWith('PRAGMA') ||
      upper.startsWith('WITH') ||
      /\bRETURNING\b/.test(upper);
    const isWrite = !returnsRows && !upper.startsWith('SELECT') && !upper.startsWith('PRAGMA');
    this.log.statements.push({ query: trimmed, isWrite });
    const { sql, args } = this.translate(trimmed, params);

    if (returnsRows) {
      const rows = this.db.prepare(sql).all(...(args as never[])) as Record<string, unknown>[];
      return new NodeCursor<T>(rows.map((r) => ({ ...r }) as T));
    }
    if (upper.startsWith('CREATE') || upper.startsWith('INSERT') || upper.startsWith('UPDATE') || upper.startsWith('DELETE') || upper.startsWith('REPLACE')) {
      this.db.prepare(sql).run(...(args as never[]));
    } else {
      this.db.exec(sql);
    }
    return new NodeCursor<T>([]);
  }

  /** Run a multi-statement SQL script (migrations/tests). */
  execScript(script: string): void {
    for (const stmt of splitSqlStatements(script)) {
      this.db.exec(stmt);
    }
  }

  /** Count non-ledger write statements (used by read-spam assertions). */
  countDataWrites(): number {
    return this.log.statements.filter(
      (s) => s.isWrite && !/quota_lease/i.test(s.query) && !/sync_state/i.test(s.query),
    ).length;
  }

  resetLog(): void {
    this.log.statements.length = 0;
  }

  close(): void {
    this.db.close();
  }
}

export class FakeDoStorage implements DurableObjectStorageLike {
  readonly sql: NodeSqlStorage;
  alarmAt: number | null = null;
  readonly alarmCalls: number[] = [];
  setAlarmCalls = 0;
  private txDepth = 0;

  constructor(sql: NodeSqlStorage = new NodeSqlStorage()) {
    this.sql = sql;
  }

  /**
   * Real transactional semantics on node:sqlite (BEGIN/COMMIT/ROLLBACK with
   * SAVEPOINT for nested calls) so a throw inside `admitBlock`'s transactionSync
   * really rolls back a partially-applied LECBLK2 block, like workerd does.
   */
  transactionSync<T>(fn: () => T): T {
    const db = this.sql.db;
    const depth = this.txDepth;
    const sp = `lec_sp_${depth}`;
    try {
      if (depth === 0) db.exec('BEGIN');
      else db.exec(`SAVEPOINT ${sp}`);
    } catch {
      /* fall through: run without a transaction shell */
      return fn();
    }
    this.txDepth = depth + 1;
    try {
      const out = fn();
      this.txDepth = depth;
      if (depth === 0) db.exec('COMMIT');
      else db.exec(`RELEASE ${sp}`);
      return out;
    } catch (err) {
      this.txDepth = depth;
      try {
        if (depth === 0) db.exec('ROLLBACK');
        else {
          db.exec(`ROLLBACK TO ${sp}`);
          db.exec(`RELEASE ${sp}`);
        }
      } catch {
        /* rollback best-effort */
      }
      throw err;
    }
  }

  async setAlarm(when: number | Date): Promise<void> {
    const ms = when instanceof Date ? when.getTime() : when;
    this.alarmAt = ms;
    this.alarmCalls.push(ms);
    this.setAlarmCalls++;
  }

  async getAlarm(): Promise<number | null> {
    return this.alarmAt;
  }

  async deleteAlarm(): Promise<void> {
    this.alarmAt = null;
  }
}

export interface TestDo {
  doObj: ChainDO;
  storage: FakeDoStorage;
  sql: NodeSqlStorage;
  now: { value: number };
}

/** Construct a real ChainDO on a fake DO context backed by node:sqlite. */
export async function makeTestDo(env: Record<string, unknown> = {}, startNow = 1_800_000_000): Promise<TestDo> {
  const { ChainDO } = await import('../../src/chain-do');
  const storage = new FakeDoStorage();
  const now = { value: startNow };
  const fullEnv = { NOW: () => now.value, ...env };
  const ctx: DurableObjectStateLike = {
    storage,
    blockConcurrencyWhile: async (fn) => fn(),
  };
  const doObj = new ChainDO(ctx, fullEnv);
  return { doObj, storage, sql: storage.sql, now };
}

/** In-process Durable Object namespace for Worker end-to-end tests. */
export class InProcessDoNamespace {
  readonly calls: string[] = [];

  constructor(private readonly doObj: ChainDO) {}
  idFromName(_name: string): string {
    return 'in-process-id';
  }
  get(_id: unknown) {
    return {
      fetch: (input: Request | string, init?: RequestInit): Promise<Response> => {
        const req = typeof input === 'string' ? new Request(input, init) : input;
        this.calls.push(new URL(req.url).pathname);
        return this.doObj.fetch(req);
      },
    };
  }

  countPathPrefix(prefix: string): number {
    return this.calls.filter((p) => p.startsWith(prefix)).length;
  }
}

interface CachedEntry {
  status: number;
  body: ArrayBuffer;
  headers: Array<[string, string]>;
}

/** In-memory implementation of the Worker Cache API boundary. */
export class InMemoryEdgeCache {
  private readonly store = new Map<string, CachedEntry>();
  matches = 0;
  puts = 0;

  async match(req: Request): Promise<Response | undefined> {
    this.matches++;
    const e = this.store.get(req.url);
    if (!e) return undefined;
    return new Response(e.body.slice(0), { status: e.status, headers: e.headers });
  }

  async put(req: Request, res: Response): Promise<void> {
    this.puts++;
    const buf = await res.arrayBuffer();
    this.store.set(req.url, {
      status: res.status,
      body: buf,
      headers: [...res.headers.entries()],
    });
  }

  size(): number {
    return this.store.size;
  }
}
