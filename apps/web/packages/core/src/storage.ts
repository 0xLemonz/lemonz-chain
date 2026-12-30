/**
 * Encrypted blob storage for the wallet: **OPFS** (Origin Private File System) for
 * large encrypted blobs, **IndexedDB** fallback, in-memory for tests. Only ciphertext
 * envelopes may be stored — plaintext JSON/seed material is rejected.
 *
 * Never uses `localStorage`/`sessionStorage`.
 */
import { LecError } from './errors';

export type StorageBackend = 'opfs' | 'indexeddb' | 'memory';

export interface BlobStore {
  readonly backend: StorageBackend;
  get(key: string): Promise<Uint8Array | null>;
  put(key: string, bytes: Uint8Array): Promise<void>;
  delete(key: string): Promise<void>;
  list(): Promise<string[]>;
}

const ENVELOPE_VERSION = 1;
const ENVELOPE_HEADER = 1 + 8 + 24 + 16; // version | createdAt | nonce | tag

/** Check that a blob looks like an encrypted vault/envelope, not plaintext. */
export function assertEncryptedEnvelope(bytes: Uint8Array): void {
  if (bytes.length < ENVELOPE_HEADER || bytes[0] !== ENVELOPE_VERSION) {
    throw new LecError('E-0702', 'refusing to store a non-envelope blob');
  }
  // Reject anything that starts with JSON/bracket/ASCII text after the header.
  const head = bytes.slice(0, 16);
  const printable = [...head].filter((b) => b >= 0x20 && b < 0x7f).length;
  if (printable > 12) {
    throw new LecError('E-0702', 'refusing to store plaintext-looking data');
  }
}

export function isValidStorageKey(key: string): boolean {
  return /^[a-z0-9][a-z0-9._-]{0,63}$/.test(key);
}

export interface StorageEnv {
  opfs?: unknown;
  indexedDB?: unknown;
}

export function selectStorageBackend(env: StorageEnv = {}): StorageBackend {
  const opfs = env.opfs ?? (typeof navigator !== 'undefined' && (navigator.storage as { getDirectory?: unknown } | undefined)?.getDirectory);
  if (typeof opfs === 'function') return 'opfs';
  const idb = env.indexedDB ?? (typeof indexedDB !== 'undefined' ? indexedDB : undefined);
  if (idb) return 'indexeddb';
  return 'memory';
}

export class MemoryBlobStore implements BlobStore {
  readonly backend: StorageBackend = 'memory';
  private readonly map = new Map<string, Uint8Array>();

  async get(key: string): Promise<Uint8Array | null> {
    this.checkKey(key);
    const v = this.map.get(key);
    return v ? new Uint8Array(v) : null;
  }
  async put(key: string, bytes: Uint8Array): Promise<void> {
    this.checkKey(key);
    assertEncryptedEnvelope(bytes);
    this.map.set(key, new Uint8Array(bytes));
  }
  async delete(key: string): Promise<void> {
    this.checkKey(key);
    this.map.delete(key);
  }
  async list(): Promise<string[]> {
    return [...this.map.keys()].sort();
  }
  private checkKey(key: string): void {
    if (!isValidStorageKey(key)) throw new LecError('E-0702', `invalid storage key: ${key}`);
  }
}

interface OpfsDirLike {
  getFileHandle(name: string, opts?: { create?: boolean }): Promise<{
    getFile(): Promise<{ arrayBuffer(): Promise<ArrayBuffer> }>;
    createWritable(): Promise<{ write(data: BufferSource): Promise<void>; close(): Promise<void> }>;
    remove(): Promise<void>;
  }>;
  entries(): AsyncIterable<[string, unknown]>;
}

export class OpfsBlobStore implements BlobStore {
  readonly backend: StorageBackend = 'opfs';
  constructor(private readonly dir: OpfsDirLike) {}

  static async open(): Promise<OpfsBlobStore> {
    const storage = (navigator as unknown as { storage: { getDirectory(): Promise<OpfsDirLike> } }).storage;
    const root = await storage.getDirectory();
    const sub = await (root as unknown as { getDirectoryHandle(name: string, opts?: { create?: boolean }): Promise<OpfsDirLike> }).getDirectoryHandle('lec-wallet', { create: true });
    return new OpfsBlobStore(sub);
  }

  async get(key: string): Promise<Uint8Array | null> {
    if (!isValidStorageKey(key)) throw new LecError('E-0702', 'invalid storage key');
    try {
      const fh = await this.dir.getFileHandle(`${key}.bin`);
      const file = await fh.getFile();
      return new Uint8Array(await file.arrayBuffer());
    } catch {
      return null;
    }
  }
  async put(key: string, bytes: Uint8Array): Promise<void> {
    if (!isValidStorageKey(key)) throw new LecError('E-0702', 'invalid storage key');
    assertEncryptedEnvelope(bytes);
    const fh = await this.dir.getFileHandle(`${key}.bin`, { create: true });
    const w = await fh.createWritable();
    await w.write(bytes);
    await w.close();
  }
  async delete(key: string): Promise<void> {
    if (!isValidStorageKey(key)) throw new LecError('E-0702', 'invalid storage key');
    try {
      const fh = await this.dir.getFileHandle(`${key}.bin`);
      await fh.remove();
    } catch {
      /* absent */
    }
  }
  async list(): Promise<string[]> {
    const out: string[] = [];
    for await (const [name] of this.dir.entries()) {
      if (name.endsWith('.bin')) out.push(name.slice(0, -4));
    }
    return out.sort();
  }
}

export class IndexedDbBlobStore implements BlobStore {
  readonly backend: StorageBackend = 'indexeddb';
  constructor(private readonly db: IDBDatabase) {}

  static async open(factory: IDBFactory = indexedDB): Promise<IndexedDbBlobStore> {
    const db = await new Promise<IDBDatabase>((resolve, reject) => {
      const req = factory.open('lec-wallet-v1', 1);
      req.onupgradeneeded = () => {
        const d = req.result;
        if (!d.objectStoreNames.contains('blobs')) d.createObjectStore('blobs');
      };
      req.onsuccess = () => resolve(req.result);
      req.onerror = () => reject(req.error);
    });
    return new IndexedDbBlobStore(db);
  }

  private tx<T>(mode: IDBTransactionMode, fn: (s: IDBObjectStore) => IDBRequest<T>): Promise<T> {
    return new Promise((resolve, reject) => {
      const t = this.db.transaction('blobs', mode);
      const req = fn(t.objectStore('blobs'));
      req.onsuccess = () => resolve(req.result);
      req.onerror = () => reject(req.error);
    });
  }

  async get(key: string): Promise<Uint8Array | null> {
    if (!isValidStorageKey(key)) throw new LecError('E-0702', 'invalid storage key');
    const v = await this.tx<ArrayBuffer | Uint8Array | undefined>('readonly', (s) => s.get(key));
    if (!v) return null;
    return v instanceof Uint8Array ? v : new Uint8Array(v);
  }
  async put(key: string, bytes: Uint8Array): Promise<void> {
    if (!isValidStorageKey(key)) throw new LecError('E-0702', 'invalid storage key');
    assertEncryptedEnvelope(bytes);
    await this.tx('readwrite', (s) => s.put(bytes, key));
  }
  async delete(key: string): Promise<void> {
    if (!isValidStorageKey(key)) throw new LecError('E-0702', 'invalid storage key');
    await this.tx('readwrite', (s) => s.delete(key));
  }
  async list(): Promise<string[]> {
    const keys = await this.tx<IDBValidKey[]>('readonly', (s) => s.getAllKeys());
    return keys.map(String).sort();
  }
}

/** Open the best available encrypted blob store. */
export async function openBlobStore(env?: StorageEnv): Promise<BlobStore> {
  const backend = selectStorageBackend(env);
  if (backend === 'opfs') {
    try {
      return await OpfsBlobStore.open();
    } catch {
      /* fall through to IndexedDB */
    }
  }
  if (backend !== 'memory') {
    try {
      return await IndexedDbBlobStore.open();
    } catch {
      /* fall through to memory */
    }
  }
  return new MemoryBlobStore();
}

/** Ask the browser to make storage persistent (best-effort, never throws). */
export async function requestPersistentStorage(): Promise<boolean> {
  try {
    const s = (navigator as unknown as { storage?: { persist?: () => Promise<boolean> } }).storage;
    if (s?.persist) return await s.persist();
  } catch {
    /* ignore */
  }
  return false;
}
