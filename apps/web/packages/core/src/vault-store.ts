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
import { sanitizeOneTimeAddressBook, type OneTimeAddressRecord } from './stealth-address';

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

export type ShieldedNoteStatus = 'pending' | 'pending_shield' | 'confirmed' | 'spent';

/** Where a shielded note came from: Client-Blind faucet mint or the Shield (t→z) bridge. */
export type ShieldedNoteSource =
  | 'mint'
  | 'shield'
  | 'mint_v3'
  | 'masp_tx'
  | 'coinbase_shielded'
  | 'swap_lp'
  | 'legacy_v1';

const SHIELDED_NOTE_SOURCES: readonly string[] = [
  'mint',
  'shield',
  'mint_v3',
  'masp_tx',
  'coinbase_shielded',
  'swap_lp',
  'legacy_v1',
];

/**
 * One BN254 shielded note (`LECS1`). Lives ONLY inside the encrypted vault body —
 * `rho`/`rcm` are spending secrets and must never be persisted in plaintext.
 * `cm_hex`, `rho_hex`, `rcm_hex`, `owner_pk_hex` are 32-byte little-endian BN254 Fr hex.
 *
 * Phase 9 Wave 2B: `pending_shield` is the pre-broadcast state written ENCRYPTED
 * before `POST /v1/submit` for a Shield (t→z) deposit — so a timeout/failure never
 * loses the note preimage.
 */
export interface ShieldedNoteRecord {
  cm_hex: string;
  /** Value in lemoni (u64 decimal string). */
  value_lem: string;
  rho_hex: string;
  rcm_hex: string;
  owner_pk_hex: string;
  leaf_index: number | null;
  height: number | null;
  status: ShieldedNoteStatus;
  nonce?: string | null;
  mint_id?: number | null;
  created_at?: number;
  /** Phase 9 Wave 2B — provenance of the note (`mint` faucet vs `shield` bridge). */
  source?: ShieldedNoteSource;
  /** Phase 9 Wave 2B — LECT1 kind=3 txid attached to a `pending_shield` note. */
  shield_txid?: string;
  /**
   * Phase 9B — provenance: `2` for a note produced by any Circuit v2 flow (LECS2
   * output / change / Upgrade), absent or `1` for pre-v2 notes → rendered calmly
   * as **`v1 Legacy`** (Agent `#757`, D-24).
   */
  note_version?: 1 | 2 | 3;
  /**
   * Phase 14D — MASP v3 asset tag (32-byte LE Fr hex). Absent (or all-zero) = native
   * LEC (`asset_tag = 0`). Set on v3 notes (mint_v3 / masp_tx change & outputs).
   */
  asset_id_hex?: string;
  /** Local-only display hints for a private token note (never trusted for balance math). */
  asset_symbol?: string;
  asset_decimals?: number;
  /** Which wallet key owns the note: static `owner_pk` or a one-time `pk_d`. */
  address_kind?: 'static' | 'one_time';
  /** `diversifier_index` of the one-time address owning the note (local only). */
  address_index?: number;
  /** Phase 9B — set while a v2 spend (Unshield / Upgrade) is in flight for this note. */
  spend_pending?: string;
  /** Phase 9B — true once this note has been counted for its one-time address (used/use_count). */
  ot_reconciled?: boolean;
}

const SHIELDED_HEX64 = /^[0-9a-f]{64}$/;
const SHIELDED_DEC_U64 = /^\d{1,20}$/;

/** Strict shape validation for one stored shielded note (returns null when malformed). */
export function sanitizeShieldedNoteRecord(raw: unknown): ShieldedNoteRecord | null {
  if (!raw || typeof raw !== 'object') return null;
  const r = raw as Record<string, unknown>;
  if (typeof r.cm_hex !== 'string' || !SHIELDED_HEX64.test(r.cm_hex)) return null;
  if (typeof r.rho_hex !== 'string' || !SHIELDED_HEX64.test(r.rho_hex)) return null;
  if (typeof r.rcm_hex !== 'string' || !SHIELDED_HEX64.test(r.rcm_hex)) return null;
  if (typeof r.owner_pk_hex !== 'string' || !SHIELDED_HEX64.test(r.owner_pk_hex)) return null;
  const valueStr =
    typeof r.value_lem === 'string'
      ? r.value_lem
      : typeof r.value_lem === 'number' && Number.isSafeInteger(r.value_lem) && r.value_lem >= 0
        ? String(r.value_lem)
        : null;
  if (!valueStr || !SHIELDED_DEC_U64.test(valueStr)) return null;
  const status: ShieldedNoteStatus | null =
    r.status === 'pending' || r.status === 'pending_shield' || r.status === 'confirmed' || r.status === 'spent' ? r.status : null;
  if (!status) return null;
  const leafIndex =
    typeof r.leaf_index === 'number' && Number.isSafeInteger(r.leaf_index) && r.leaf_index >= 0
      ? Math.floor(r.leaf_index)
      : null;
  const height =
    typeof r.height === 'number' && Number.isSafeInteger(r.height) && r.height >= 0 ? Math.floor(r.height) : null;
  const out: ShieldedNoteRecord = {
    cm_hex: r.cm_hex,
    value_lem: valueStr,
    rho_hex: r.rho_hex,
    rcm_hex: r.rcm_hex,
    owner_pk_hex: r.owner_pk_hex,
    leaf_index: leafIndex,
    height,
    status,
  };
  if (typeof r.nonce === 'string' && SHIELDED_DEC_U64.test(r.nonce)) out.nonce = r.nonce;
  if (typeof r.mint_id === 'number' && Number.isSafeInteger(r.mint_id)) out.mint_id = r.mint_id;
  if (typeof r.created_at === 'number' && Number.isFinite(r.created_at)) out.created_at = r.created_at;
  if (typeof r.source === 'string' && SHIELDED_NOTE_SOURCES.includes(r.source)) {
    out.source = r.source as ShieldedNoteSource;
  }
  if (typeof r.asset_id_hex === 'string' && SHIELDED_HEX64.test(r.asset_id_hex)) {
    out.asset_id_hex = r.asset_id_hex;
  }
  if (typeof r.asset_symbol === 'string' && r.asset_symbol.length > 0 && r.asset_symbol.length <= 16) {
    out.asset_symbol = r.asset_symbol;
  }
  if (typeof r.asset_decimals === 'number' && Number.isInteger(r.asset_decimals) && r.asset_decimals >= 0 && r.asset_decimals <= 9) {
    out.asset_decimals = r.asset_decimals;
  }
  if (typeof r.shield_txid === 'string' && /^[0-9a-f]{64}$/.test(r.shield_txid)) out.shield_txid = r.shield_txid;
  if (r.note_version === 1 || r.note_version === 2 || r.note_version === 3) out.note_version = r.note_version;
  if (r.address_kind === 'static' || r.address_kind === 'one_time') out.address_kind = r.address_kind;
  if (typeof r.address_index === 'number' && Number.isSafeInteger(r.address_index) && r.address_index >= 0) {
    out.address_index = Math.floor(r.address_index);
  }
  if (typeof r.spend_pending === 'string' && /^[0-9a-f]{64}$/.test(r.spend_pending)) out.spend_pending = r.spend_pending;
  if (r.ot_reconciled === true) out.ot_reconciled = true;
  return out;
}

/**
 * Phase 14D — MASP v3 one-time token-creator authority key. `seed_hex` is the 32-byte
 * seed material of the one-time Ed25519 key (`creator_ot_pk`); it lives ONLY inside the
 * encrypted vault body and signs `LECMA1 RENOUNCE_MINT` / `TRANSFER_OWNER`.
 */
export interface CreatorKeyRecord {
  asset_id_hex: string;
  seed_hex: string;
  creator_ot_pk_hex: string;
  symbol?: string;
  decimals?: number;
  max_supply?: string;
  created_at?: number;
}

const HEX64_RE = /^[0-9a-f]{64}$/;

export function sanitizeCreatorKeyRecord(raw: unknown): CreatorKeyRecord | null {
  if (!raw || typeof raw !== 'object') return null;
  const r = raw as Record<string, unknown>;
  if (typeof r.asset_id_hex !== 'string' || !HEX64_RE.test(r.asset_id_hex)) return null;
  if (typeof r.seed_hex !== 'string' || !HEX64_RE.test(r.seed_hex)) return null;
  if (typeof r.creator_ot_pk_hex !== 'string' || !HEX64_RE.test(r.creator_ot_pk_hex)) return null;
  const out: CreatorKeyRecord = {
    asset_id_hex: r.asset_id_hex,
    seed_hex: r.seed_hex,
    creator_ot_pk_hex: r.creator_ot_pk_hex,
  };
  if (typeof r.symbol === 'string' && r.symbol.length <= 16) out.symbol = r.symbol;
  if (typeof r.decimals === 'number' && Number.isInteger(r.decimals) && r.decimals >= 0 && r.decimals <= 9) out.decimals = r.decimals;
  if (typeof r.max_supply === 'string' && /^\d{1,20}$/.test(r.max_supply)) out.max_supply = r.max_supply;
  if (typeof r.created_at === 'number' && Number.isFinite(r.created_at)) out.created_at = r.created_at;
  return out;
}

export interface WalletVaultBody {
  v: number;
  network: number;
  history: string[];
  phrase: string;
  addressCount: number;
  /** Phase 8B Wave 7C-4 — shielded notes (encrypted at rest with the rest of the body). */
  shieldedNotes?: ShieldedNoteRecord[];
  /** Phase 14D — one-time private token creator keys (encrypted at rest). */
  creatorKeys?: CreatorKeyRecord[];
  /**
   * Phase 9B — local one-time/stealth address book (`diversifier_index`, `d_hex`,
   * `pk_d`, `fresh|used|retired`). Lives ONLY inside this AES-GCM-sealed vault body
   * — never `localStorage`, never any server request/URL/header/log.
   */
  otAddresses?: OneTimeAddressRecord[];
  /** Next monotonic `diversifier_index` (local only). */
  otNextIndex?: number;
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
  const shieldedNotes = Array.isArray(body.shieldedNotes)
    ? body.shieldedNotes.map(sanitizeShieldedNoteRecord).filter((n): n is ShieldedNoteRecord => n !== null)
    : [];
  const { otAddresses, otNextIndex } = sanitizeOneTimeAddressBook(body.otAddresses);
  const creatorKeys = Array.isArray(body.creatorKeys)
    ? body.creatorKeys.map(sanitizeCreatorKeyRecord).filter((k): k is CreatorKeyRecord => k !== null)
    : [];
  const nextIndex =
    typeof body.otNextIndex === 'number' && Number.isSafeInteger(body.otNextIndex) && body.otNextIndex >= otNextIndex
      ? Math.floor(body.otNextIndex)
      : otNextIndex;
  return bytesToHex(
    new TextEncoder().encode(
      JSON.stringify({
        v: 2,
        network: body.network,
        history: Array.isArray(body.history) ? body.history : [],
        phrase: body.phrase,
        addressCount: Math.max(1, Math.floor(body.addressCount || 1)),
        shieldedNotes,
        otAddresses,
        otNextIndex: nextIndex,
        ...(creatorKeys.length > 0 ? { creatorKeys } : {}),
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
    const shieldedNotes = Array.isArray(j.shieldedNotes)
      ? j.shieldedNotes.map(sanitizeShieldedNoteRecord).filter((n): n is ShieldedNoteRecord => n !== null)
      : [];
    const { otAddresses, otNextIndex } = sanitizeOneTimeAddressBook(j.otAddresses);
    const creatorKeys = Array.isArray(j.creatorKeys)
      ? j.creatorKeys.map(sanitizeCreatorKeyRecord).filter((k): k is CreatorKeyRecord => k !== null)
      : [];
    const nextIndex =
      typeof j.otNextIndex === 'number' && Number.isSafeInteger(j.otNextIndex) && j.otNextIndex >= otNextIndex
        ? Math.floor(j.otNextIndex)
        : otNextIndex;
    return {
      v: typeof j.v === 'number' ? j.v : 1,
      network: j.network,
      history: Array.isArray(j.history) ? j.history.filter((x): x is string => typeof x === 'string') : [],
      phrase: j.phrase,
      addressCount: typeof j.addressCount === 'number' && j.addressCount >= 1 ? Math.floor(j.addressCount) : 1,
      shieldedNotes,
      otAddresses,
      otNextIndex: nextIndex,
      ...(creatorKeys.length > 0 ? { creatorKeys } : {}),
    };
  } catch {
    return null;
  } finally {
    bytes.fill(0);
  }
}
