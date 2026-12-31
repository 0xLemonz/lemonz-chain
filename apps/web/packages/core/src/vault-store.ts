/**
 * Encrypted IndexedDB vault record for wallet-pwa (Wave 6 / Suçuk #672, Agent #673).
 *
 * The ONLY thing persisted on the device is an encrypted envelope:
 *
 *   { version, salt (16 B random), kdf_params, nonce, ciphertext, aad }
 *
 * — zero raw mnemonic / seed / DEK / plaintext vault body ever touches IndexedDB,
 * localStorage or sessionStorage. Encryption is WebCrypto AES-256-GCM with a key
 * derived from the user's passphrase via PBKDF2-HMAC-SHA256 (600k iterations).
 * The AAD explicitly binds `{ app: "lec-wallet", schema_version, network_id }`.
 *
 * A wrong passphrase is a fail-closed local E-0701 error only — the stored record
 * is never auto-deleted; Reset requires an explicit user confirmation in the UI.
 */
import { LecError } from './errors';

export const VAULT_RECORD_VERSION = 1;
export const VAULT_PBKDF2_ITERATIONS = 600_000;
export const VAULT_PBKDF2_MIN_ITERATIONS = 100_000;
export const VAULT_PBKDF2_MAX_ITERATIONS = 2_000_000;
export const VAULT_AAD_APP = 'lec-wallet';
export const VAULT_SCHEMA_VERSION = 1;
export const VAULT_SALT_BYTES = 16;
export const VAULT_NONCE_BYTES = 12;
export const VAULT_RECORD_KEY = 'vault';
export const VAULT_DB_NAME = 'lec-wallet-vault-v1';

export interface VaultKdfParams {
  alg: 'PBKDF2-HMAC-SHA256';
  iterations: number;
}

/** The exact shape persisted in IndexedDB — nothing else is stored. */
export interface EncryptedVaultRecord {
  version: 1;
  salt: Uint8Array;
  kdf_params: VaultKdfParams;
  nonce: Uint8Array;
  ciphertext: Uint8Array;
  aad: string;
}

const VALID_NETWORKS = new Set([0x4c, 0x54, 0x44, 0x52]);

/** Deterministic AAD binding app identity, schema version and network. */
export function buildVaultAad(networkId: number): string {
  return JSON.stringify({ app: VAULT_AAD_APP, schema_version: VAULT_SCHEMA_VERSION, network_id: networkId });
}

export interface ParsedVaultAad {
  app: string;
  schema_version: number;
  network_id: number;
}

/** Parse and validate the AAD binding (rejects foreign apps / unknown networks). */
export function parseVaultAad(aad: string): ParsedVaultAad | null {
  try {
    const j = JSON.parse(aad) as Record<string, unknown>;
    if (!j || typeof j !== 'object') return null;
    if (j.app !== VAULT_AAD_APP) return null;
    if (j.schema_version !== VAULT_SCHEMA_VERSION) return null;
    if (typeof j.network_id !== 'number' || !VALID_NETWORKS.has(j.network_id)) return null;
    return { app: j.app, schema_version: j.schema_version, network_id: j.network_id };
  } catch {
    return null;
  }
}

function isBytes(value: unknown, exactLength?: number): value is Uint8Array {
  if (!(value instanceof Uint8Array)) return false;
  if (exactLength !== undefined && value.length !== exactLength) return false;
  return true;
}

/** Strict shape validation for a stored encrypted vault record. */
export function validateVaultRecord(raw: unknown): raw is EncryptedVaultRecord {
  if (!raw || typeof raw !== 'object') return false;
  const r = raw as Record<string, unknown>;
  if (r.version !== VAULT_RECORD_VERSION) return false;
  if (!isBytes(r.salt, VAULT_SALT_BYTES)) return false;
  if (!isBytes(r.nonce, VAULT_NONCE_BYTES)) return false;
  if (!isBytes(r.ciphertext) || r.ciphertext.length < 16) return false;
  if (typeof r.aad !== 'string' || parseVaultAad(r.aad) === null) return false;
  const kdf = r.kdf_params as Record<string, unknown> | null;
  if (!kdf || typeof kdf !== 'object') return false;
  if (kdf.alg !== 'PBKDF2-HMAC-SHA256') return false;
  if (
    typeof kdf.iterations !== 'number' ||
    !Number.isInteger(kdf.iterations) ||
    kdf.iterations < VAULT_PBKDF2_MIN_ITERATIONS ||
    kdf.iterations > VAULT_PBKDF2_MAX_ITERATIONS
  ) {
    return false;
  }
  return true;
}

function webCrypto(): Crypto {
  const c = (globalThis as unknown as { crypto?: Crypto }).crypto;
  if (!c || !c.subtle) throw new LecError('E-0702', 'WebCrypto is unavailable in this browser');
  return c;
}

async function deriveAesKey(subtle: SubtleCrypto, passphrase: string, salt: Uint8Array, iterations: number): Promise<CryptoKey> {
  const pwBytes = new TextEncoder().encode(passphrase);
  try {
    const base = await subtle.importKey('raw', pwBytes, 'PBKDF2', false, ['deriveKey']);
    return await subtle.deriveKey(
      { name: 'PBKDF2', hash: 'SHA-256', salt: salt as unknown as BufferSource, iterations },
      base,
      { name: 'AES-GCM', length: 256 },
      false,
      ['encrypt', 'decrypt'],
    );
  } finally {
    pwBytes.fill(0);
  }
}

export interface VaultCryptoOptions {
  crypto?: Crypto;
  iterations?: number;
}

/**
 * Encrypt the WASM vault hex (already ciphertext, never a raw seed) into the stored
 * envelope bound to `networkId` via AAD. Sensitive byte buffers are zeroed.
 */
export async function encryptVaultRecord(
  vaultHex: string,
  passphrase: string,
  networkId: number,
  opts: VaultCryptoOptions = {},
): Promise<EncryptedVaultRecord> {
  if (typeof passphrase !== 'string' || passphrase.length === 0) {
    throw new LecError('E-0702', 'a passphrase is required to encrypt the local vault');
  }
  if (!VALID_NETWORKS.has(networkId)) throw new LecError('E-0702', 'invalid network id for vault AAD');
  const c = opts.crypto ?? webCrypto();
  const iterations = opts.iterations ?? VAULT_PBKDF2_ITERATIONS;
  if (
    !Number.isInteger(iterations) ||
    iterations < VAULT_PBKDF2_MIN_ITERATIONS ||
    iterations > VAULT_PBKDF2_MAX_ITERATIONS
  ) {
    throw new LecError('E-0702', 'invalid KDF parameters');
  }
  const salt = new Uint8Array(VAULT_SALT_BYTES);
  c.getRandomValues(salt);
  const nonce = new Uint8Array(VAULT_NONCE_BYTES);
  c.getRandomValues(nonce);
  const aad = buildVaultAad(networkId);
  const aadBytes = new TextEncoder().encode(aad);
  const key = await deriveAesKey(c.subtle, passphrase, salt, iterations);
  const plaintext = new TextEncoder().encode(vaultHex);
  try {
    const ct = await c.subtle.encrypt(
      { name: 'AES-GCM', iv: nonce as unknown as BufferSource, additionalData: aadBytes as unknown as BufferSource },
      key,
      plaintext as unknown as BufferSource,
    );
    return {
      version: VAULT_RECORD_VERSION,
      salt,
      kdf_params: { alg: 'PBKDF2-HMAC-SHA256', iterations },
      nonce,
      ciphertext: new Uint8Array(ct),
      aad,
    };
  } finally {
    plaintext.fill(0);
    aadBytes.fill(0);
  }
}

/**
 * Decrypt the stored envelope with the user's passphrase. Any failure is a local,
 * fail-closed E-0701 — the stored record is left untouched.
 */
export async function decryptVaultRecord(
  record: EncryptedVaultRecord,
  passphrase: string,
  opts: { crypto?: Crypto } = {},
): Promise<string> {
  if (!validateVaultRecord(record)) {
    throw new LecError('E-0702', 'stored vault record is malformed');
  }
  if (typeof passphrase !== 'string' || passphrase.length === 0) {
    throw new LecError('E-0701', 'vault unlock failed (empty passphrase)');
  }
  const c = opts.crypto ?? webCrypto();
  const aadBytes = new TextEncoder().encode(record.aad);
  const key = await deriveAesKey(c.subtle, passphrase, record.salt, record.kdf_params.iterations);
  let ptBuf: ArrayBuffer;
  try {
    ptBuf = await c.subtle.decrypt(
      { name: 'AES-GCM', iv: record.nonce as unknown as BufferSource, additionalData: aadBytes as unknown as BufferSource },
      key,
      record.ciphertext as unknown as BufferSource,
    );
  } catch {
    throw new LecError('E-0701', 'vault unlock failed (wrong passphrase)');
  } finally {
    aadBytes.fill(0);
  }
  const bytes = new Uint8Array(ptBuf);
  try {
    return new TextDecoder().decode(bytes);
  } finally {
    bytes.fill(0);
  }
}

/** Zero sensitive byte buffers (call on lock / after use). */
export function zeroizeBytes(...buffers: Array<Uint8Array | null | undefined>): void {
  for (const b of buffers) {
    if (b && typeof b.fill === 'function') b.fill(0);
  }
}

// ---------------------------------------------------------------------------------------------
// Storage backends — IndexedDB in the browser, in-memory fallback for tests / SSR.
// ---------------------------------------------------------------------------------------------

export interface VaultRecordStore {
  readonly backend: 'indexeddb' | 'memory';
  load(): Promise<unknown | null>;
  save(record: EncryptedVaultRecord): Promise<void>;
  clear(): Promise<void>;
}

function cloneRecord(record: EncryptedVaultRecord): EncryptedVaultRecord {
  return {
    version: VAULT_RECORD_VERSION,
    salt: new Uint8Array(record.salt),
    kdf_params: { alg: record.kdf_params.alg, iterations: record.kdf_params.iterations },
    nonce: new Uint8Array(record.nonce),
    ciphertext: new Uint8Array(record.ciphertext),
    aad: record.aad,
  };
}

export class MemoryVaultRecordStore implements VaultRecordStore {
  readonly backend = 'memory' as const;
  private record: EncryptedVaultRecord | null = null;

  async load(): Promise<unknown | null> {
    return this.record ? cloneRecord(this.record) : null;
  }
  async save(record: EncryptedVaultRecord): Promise<void> {
    if (!validateVaultRecord(record)) throw new LecError('E-0702', 'refusing to store an invalid vault record');
    this.record = cloneRecord(record);
  }
  async clear(): Promise<void> {
    this.record = null;
  }
}

export class IndexedDbVaultRecordStore implements VaultRecordStore {
  readonly backend = 'indexeddb' as const;
  constructor(private readonly db: IDBDatabase) {}

  static async open(factory: IDBFactory): Promise<IndexedDbVaultRecordStore> {
    const db = await new Promise<IDBDatabase>((resolve, reject) => {
      const req = factory.open(VAULT_DB_NAME, 1);
      req.onupgradeneeded = () => {
        const d = req.result;
        if (!d.objectStoreNames.contains('vault')) d.createObjectStore('vault');
      };
      req.onsuccess = () => resolve(req.result);
      req.onerror = () => reject(req.error);
    });
    return new IndexedDbVaultRecordStore(db);
  }

  private tx<T>(mode: IDBTransactionMode, fn: (s: IDBObjectStore) => IDBRequest<T>): Promise<T> {
    return new Promise((resolve, reject) => {
      const t = this.db.transaction('vault', mode);
      const req = fn(t.objectStore('vault'));
      req.onsuccess = () => resolve(req.result);
      req.onerror = () => reject(req.error);
      t.onabort = () => reject(t.error);
    });
  }

  async load(): Promise<unknown | null> {
    const v = await this.tx<unknown>('readonly', (s) => s.get(VAULT_RECORD_KEY));
    return v ?? null;
  }

  async save(record: EncryptedVaultRecord): Promise<void> {
    if (!validateVaultRecord(record)) throw new LecError('E-0702', 'refusing to store an invalid vault record');
    await this.tx('readwrite', (s) => s.put(cloneRecord(record), VAULT_RECORD_KEY));
  }

  async clear(): Promise<void> {
    await this.tx('readwrite', (s) => s.delete(VAULT_RECORD_KEY));
  }
}

/** Open the persisted encrypted vault store (IndexedDB) or an in-memory fallback. */
export async function openVaultRecordStore(env?: { indexedDB?: IDBFactory | null }): Promise<VaultRecordStore> {
  const factory =
    env && 'indexedDB' in env
      ? env.indexedDB ?? null
      : typeof indexedDB !== 'undefined'
        ? indexedDB
        : null;
  if (!factory) return new MemoryVaultRecordStore();
  try {
    return await IndexedDbVaultRecordStore.open(factory);
  } catch {
    return new MemoryVaultRecordStore();
  }
}

/** Ask the browser to keep storage persistent (best-effort, never throws). */
export async function requestVaultPersistence(): Promise<boolean> {
  try {
    const nav = (globalThis as unknown as { navigator?: { storage?: { persist?: () => Promise<boolean> } } }).navigator;
    if (nav?.storage?.persist) return await nav.storage.persist();
  } catch {
    /* ignore */
  }
  return false;
}

// ---------------------------------------------------------------------------------------------
// Recovery phrase normalization (restore + unlock inputs)
// ---------------------------------------------------------------------------------------------

/**
 * Normalize a pasted 24-word BIP-39 phrase: lowercase, collapse whitespace/newlines,
 * trim. Supports a single paste of all 24 words.
 */
export function normalizeRecoveryPhrase(raw: string): string {
  return String(raw ?? '')
    .toLowerCase()
    .trim()
    .split(/\s+/)
    .filter(Boolean)
    .join(' ');
}

export function recoveryWordCount(raw: string): number {
  const n = normalizeRecoveryPhrase(raw);
  return n ? n.split(' ').length : 0;
}

// ---------------------------------------------------------------------------------------------
// Wallet vault body (lives ONLY inside the WASM vault's AES/XChaCha-encrypted body)
// ---------------------------------------------------------------------------------------------

export interface WalletVaultBody {
  v: number;
  network: number;
  history: string[];
  phrase: string;
  addressCount: number;
}

function bytesToHex(bytes: Uint8Array): string {
  let out = '';
  for (const b of bytes) out += b.toString(16).padStart(2, '0');
  return out;
}

function hexToBytes(hex: string): Uint8Array | null {
  if (typeof hex !== 'string' || hex.length === 0 || hex.length % 2 !== 0 || !/^[0-9a-f]+$/i.test(hex)) return null;
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return out;
}

/** Encode the wallet vault body as hex for `LecVault` create/seal_body. */
export function encodeWalletVaultBodyHex(body: WalletVaultBody): string {
  return bytesToHex(
    new TextEncoder().encode(
      JSON.stringify({
        v: 2,
        network: body.network,
        history: Array.isArray(body.history) ? body.history : [],
        phrase: body.phrase,
        addressCount: Math.max(1, Math.floor(body.addressCount || 1)),
      }),
    ),
  );
}

/** Decode the decrypted `LecVault.decryptBodyHex()` output into the wallet vault body. */
export function parseWalletVaultBodyHex(hex: string): WalletVaultBody | null {
  const bytes = hexToBytes(hex);
  if (!bytes) return null;
  try {
    const j = JSON.parse(new TextDecoder().decode(bytes)) as Record<string, unknown>;
    if (!j || typeof j !== 'object') return null;
    if (typeof j.phrase !== 'string' || j.phrase.trim().length === 0) return null;
    if (typeof j.network !== 'number' || !VALID_NETWORKS.has(j.network)) return null;
    return {
      v: typeof j.v === 'number' ? j.v : 1,
      network: j.network,
      history: Array.isArray(j.history) ? j.history.filter((x): x is string => typeof x === 'string') : [],
      phrase: j.phrase,
      addressCount: typeof j.addressCount === 'number' && j.addressCount >= 1 ? Math.floor(j.addressCount) : 1,
    };
  } catch {
    return null;
  } finally {
    bytes.fill(0);
  }
}
