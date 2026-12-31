/**
 * Phase 9B Wave 2C — **One-Time Diversified / Stealth Address (`zuot1…`)**
 * + **Static Shielded Address (`zu21…`)** codec and local address-book helpers.
 *
 * Key ladder (blueprint §4.1, D-16/D-17):
 *   d_i      = 11 CSPRNG bytes (non-zero, unique in the wallet)
 *   d_fr     = int_le(d_i)                (< 2^88, canonical BN254 Fr)
 *   pk_d_i   = diversify(nk, d_i) = Poseidon1(TAG_DIV = 0x07, [nk, d_fr])
 *   static   = Poseidon1(TAG_PK = 0x04, [nk]) ≡ Poseidon1(0x04, [nk, 1])   (existing owner_pk)
 *
 * Address formats (bech32m, canonical lowercase, payload version byte 0x02):
 *   Static / Primary  `zu21…`   payload = 0x02 ‖ network(1) ‖ 0x01 ‖ owner_pk[32]   (35 B)
 *   One-Time          `zuot1…`  payload = 0x02 ‖ network(1) ‖ 0x02 ‖ d[11] ‖ pk_d[32] (46 B)
 *
 * ⚠️ Privacy contract (Bob `#754` #3 / Suçuk `#756`):
 *  - Retirement / `used` status is **local wallet policy only** — no server is ever
 *    called to generate, mark or retire a one-time address, and no on-chain used-set
 *    exists (consensus accepts any canonical `d`).
 *  - `otAddresses[]`, `otNextIndex`, `d_hex` and `diversifier_index` must live strictly
 *    inside the encrypted vault body (IndexedDB) — never `localStorage`, never a
 *    request/URL/header/log. The only `d` that leaves the device is the one embedded
 *    in the `zuot1…` address the payer receives out-of-band (by design — it *is* the
 *    address).
 *  - Funds sent to a reused (used/retired) address are ALWAYS spendable: the vault
 *    still holds `d` and the note is a normal leaf whose `owner_pk = pk_d`.
 */
import { bech32mDecode, bech32mEncode } from './address';
import type { NetworkId } from './tokens';
import {
  BN254_FR_MODULUS as BN254_FR_Q,
  frToLeHex,
  hashIvk,
  leBytesToBigInt,
  leHexToFrCanonical,
  poseidonHashDomain,
} from './poseidon1-bn254';

/** Payload version byte for v2 shielded addresses (`0x02`). */
export const SHIELDED_ADDRESS_VERSION = 0x02;
/** Key-type byte: static `owner_pk` (§0x01) / one-time `d ‖ pk_d` (§0x02). */
export const SHIELDED_STATIC_KEY_TYPE = 0x01;
export const SHIELDED_ONETIME_KEY_TYPE = 0x02;
/** `d_i` is exactly 11 CSPRNG bytes (22 hex chars). */
export const DIVERSIFIER_BYTES = 11;
export const DIVERSIFIER_HEX_LEN = DIVERSIFIER_BYTES * 2;
/** Static shielded address HRP (`zu2` + `1` + data ⇒ `zu21…`). */
export const STATIC_SHIELDED_HRP = 'zu2';
/** One-time address HRP (`zuot` + `1` + data ⇒ `zuot1…`). */
export const ONETIME_SHIELDED_HRP = 'zuot';
export const STATIC_SHIELDED_PAYLOAD_BYTES = 2 + 1 + 32; // 35 (version, network, key_type, owner_pk)
export const ONETIME_SHIELDED_PAYLOAD_BYTES = 3 + DIVERSIFIER_BYTES + 32; // 46 (version, network, key_type, d, pk_d)
/** Poseidon domain tag for diversification (`Div = 0x07`, batch 0x06 reserved). */
export const POSEIDON_TAG_DIV = 7n;

// ───────────────────────────── Diversifier + derivation ─────────────────────────────

function defaultRandomBytes(n: number): Uint8Array {
  const c = (globalThis as unknown as { crypto?: Crypto }).crypto;
  if (!c?.getRandomValues) throw new Error('CSPRNG unavailable');
  const out = new Uint8Array(n);
  c.getRandomValues(out);
  return out;
}

function bytesToHexLower(bytes: Uint8Array): string {
  let out = '';
  for (const b of bytes) out += b.toString(16).padStart(2, '0');
  return out;
}

function isZeroBytes(bytes: Uint8Array): boolean {
  for (const b of bytes) if (b !== 0) return false;
  return true;
}

/** True for a well-formed 11-byte non-zero diversifier (22 lowercase hex chars). */
export function isDiversifierHex(hex: string): boolean {
  if (typeof hex !== 'string' || !/^[0-9a-f]{22}$/.test(hex)) return false;
  return !/^0+$/.test(hex);
}

/**
 * CSPRNG 11-byte diversifier (`d_i`) → 22 lowercase hex chars. Never all-zero;
 * colliding values are rejected by the caller against the stored address book.
 * `randomBytes` is an injectable test seam (defaults to `crypto.getRandomValues`).
 */
export function generateDiversifierHex(randomBytes: (n: number) => Uint8Array = defaultRandomBytes): string {
  for (let attempt = 0; attempt < 64; attempt++) {
    let b: Uint8Array;
    try {
      b = randomBytes(DIVERSIFIER_BYTES);
    } catch {
      throw new Error('CSPRNG unavailable');
    }
    if (!(b instanceof Uint8Array) || b.length !== DIVERSIFIER_BYTES) {
      throw new Error('random source must return 11 bytes');
    }
    if (isZeroBytes(b)) continue;
    return bytesToHexLower(b);
  }
  throw new Error('could not generate a non-zero diversifier');
}

/** `d_fr = int_le(d_i)` as a 32-byte canonical LE Fr hex (`d_i` is 11 bytes, `< 2^88 < q`). */
export function diversifierToFrHex(dHex: string): string {
  if (!isDiversifierHex(dHex)) throw new Error('diversifier must be 11 non-zero bytes (22 lowercase hex)');
  const dBytes = new Uint8Array(DIVERSIFIER_BYTES);
  for (let i = 0; i < DIVERSIFIER_BYTES; i++) dBytes[i] = parseInt(dHex.slice(i * 2, i * 2 + 2), 16);
  return frToLeHex(leBytesToBigInt(dBytes));
}

/**
 * `pk_d = diversify(nk, d_i) = Poseidon1(TAG_DIV = 0x07, [nk, d_fr])` → 32-byte LE hex.
 * Pure local arithmetic — zero network calls.
 */
export function diversifiedPkHex(nkHex: string, dHex: string): string {
  const nk = leHexToFrCanonical(nkHex);
  if (nk === null || nk === 0n) throw new Error('nk must be a canonical non-zero BN254 Fr hex');
  const dFr = leHexToFrCanonical(diversifierToFrHex(dHex));
  if (dFr === null || dFr === 0n) throw new Error('diversifier is invalid');
  return frToLeHex(poseidonHashDomain(POSEIDON_TAG_DIV, [nk, dFr]));
}

/** Static owner key: `owner_pk = Poseidon1(TAG_PK = 0x04, [nk]) ≡ Poseidon1(0x04, [nk, 1])`. */
export function staticOwnerPkHexFromNk(nkHex: string): string {
  const nk = leHexToFrCanonical(nkHex);
  if (nk === null) throw new Error('nk must be a canonical BN254 Fr hex');
  return frToLeHex(hashIvk(nk, 1n));
}

// ───────────────────────────── Address codec ─────────────────────────────

function isCanonicalNonZeroFrBytes(bytes: Uint8Array): boolean {
  if (bytes.length !== 32) return false;
  const v = leBytesToBigInt(bytes);
  return v > 0n && v < BN254_FR_Q;
}

/** Encode the static shielded address `zu21…` from a 32-byte LE `owner_pk` hex. */
export function encodeStaticShieldedAddress(args: { ownerPkHex: string; networkId: number }): string {
  const owner = leHexToFrCanonical(args.ownerPkHex);
  if (owner === null || owner === 0n) throw new Error('owner_pk must be a canonical non-zero BN254 Fr hex');
  if (!Number.isInteger(args.networkId) || args.networkId < 0 || args.networkId > 0xff) {
    throw new Error('networkId must fit in one byte');
  }
  const payload = new Uint8Array(STATIC_SHIELDED_PAYLOAD_BYTES);
  payload[0] = SHIELDED_ADDRESS_VERSION;
  payload[1] = args.networkId;
  payload[2] = SHIELDED_STATIC_KEY_TYPE;
  for (let i = 0; i < 32; i++) payload[3 + i] = parseInt(args.ownerPkHex.slice(i * 2, i * 2 + 2), 16);
  return bech32mEncode(STATIC_SHIELDED_HRP, payload);
}

/** Encode the one-time address `zuot1…` from its 11-byte `d_i` and `pk_d`. */
export function encodeOneTimeShieldedAddress(args: {
  dHex: string;
  pkDHex: string;
  networkId: number;
}): string {
  if (!isDiversifierHex(args.dHex)) throw new Error('diversifier must be 11 non-zero bytes (22 lowercase hex)');
  const pkD = leHexToFrCanonical(args.pkDHex);
  if (pkD === null || pkD === 0n) throw new Error('pk_d must be a canonical non-zero BN254 Fr hex');
  if (!Number.isInteger(args.networkId) || args.networkId < 0 || args.networkId > 0xff) {
    throw new Error('networkId must fit in one byte');
  }
  const payload = new Uint8Array(ONETIME_SHIELDED_PAYLOAD_BYTES);
  payload[0] = SHIELDED_ADDRESS_VERSION;
  payload[1] = args.networkId;
  payload[2] = SHIELDED_ONETIME_KEY_TYPE;
  for (let i = 0; i < DIVERSIFIER_BYTES; i++) payload[3 + i] = parseInt(args.dHex.slice(i * 2, i * 2 + 2), 16);
  for (let i = 0; i < 32; i++) payload[3 + DIVERSIFIER_BYTES + i] = parseInt(args.pkDHex.slice(i * 2, i * 2 + 2), 16);
  return bech32mEncode(ONETIME_SHIELDED_HRP, payload);
}

export type ShieldedAddressDecodeErrReason =
  | 'empty'
  | 'whitespace'
  | 'uppercase'
  | 'not-shielded-v2'
  | 'wrong-network'
  | 'checksum'
  | 'encoding'
  | 'version'
  | 'key-type'
  | 'length'
  | 'key-invalid'
  | 'diversifier'
  | 'non-canonical';

export type ShieldedAddressDecodeResult =
  | { ok: true; kind: 'static'; ownerPkHex: string; address: string; networkId: number }
  | { ok: true; kind: 'one_time'; dHex: string; pkDHex: string; ownerPkHex: string; address: string; networkId: number }
  | { ok: false; code: 'E-0101'; reason: ShieldedAddressDecodeErrReason; message: string };

/**
 * Strict decode of a v2 shielded address (`zu21…` static / `zuot1…` one-time) for
 * `networkId`. Rejects legacy unified `zu1…`/`zut1…` addresses, uppercase, bad
 * checksum, wrong network, wrong version/key-type/length, zero or `≥ q` keys and a
 * zero/short diversifier. Re-encode must equal the input (canonical lowercase).
 */
export function decodeShieldedAddress(address: string, networkId: number): ShieldedAddressDecodeResult {
  const fail = (reason: ShieldedAddressDecodeErrReason, message: string): ShieldedAddressDecodeResult => ({
    ok: false,
    code: 'E-0101',
    reason,
    message,
  });
  if (typeof address !== 'string' || address.length === 0) return fail('empty', 'Address is empty.');
  if (/\s/.test(address)) return fail('whitespace', 'Address contains whitespace — remove it and retry.');
  if (/[A-Z]/.test(address)) return fail('uppercase', 'bech32m addresses must be lowercase.');
  const sep = address.lastIndexOf('1');
  const hrp = sep > 0 ? address.slice(0, sep) : '';
  if (hrp !== STATIC_SHIELDED_HRP && hrp !== ONETIME_SHIELDED_HRP) {
    return fail(
      'not-shielded-v2',
      'Not a v2 shielded address — expected zu21… (static) or zuot1… (one-time).',
    );
  }
  const dec = bech32mDecode(address);
  if ('error' in dec) {
    if (dec.error === 'checksum') {
      return fail('checksum', 'Shielded address checksum failed — a character was likely mistyped.');
    }
    return fail('encoding', 'Shielded address is malformed — recopy it.');
  }
  if (dec.hrp !== hrp) return fail('encoding', 'Address prefix mismatch.');
  const p = dec.payload;
  if (p.length < 3) return fail('length', 'Shielded address payload is too short.');
  if (p[0] !== SHIELDED_ADDRESS_VERSION) return fail('version', 'Unsupported shielded address version (expected 0x02).');
  if (p[1] !== networkId) {
    return fail(
      'wrong-network',
      `Shielded address belongs to a different network (network id 0x${p[1]!.toString(16)}).`,
    );
  }
  if (hrp === STATIC_SHIELDED_HRP) {
    if (p[2] !== SHIELDED_STATIC_KEY_TYPE) {
      return fail('key-type', 'zu2… address must carry key type 0x01 (static owner_pk).');
    }
    if (p.length !== STATIC_SHIELDED_PAYLOAD_BYTES) {
      return fail('length', `Static shielded address payload must be ${STATIC_SHIELDED_PAYLOAD_BYTES} B.`);
    }
    const ownerPk = p.slice(3, 35);
    if (!isCanonicalNonZeroFrBytes(ownerPk)) {
      return fail('key-invalid', 'owner_pk must be a canonical non-zero BN254 Fr.');
    }
    const canonical = encodeStaticShieldedAddress({ ownerPkHex: bytesToHexLower(ownerPk), networkId });
    if (canonical !== address) return fail('non-canonical', 'Address is not canonical.');
    return { ok: true, kind: 'static', ownerPkHex: bytesToHexLower(ownerPk), address, networkId };
  }
  // One-time zuot1…
  if (p[2] !== SHIELDED_ONETIME_KEY_TYPE) {
    return fail('key-type', 'zuot1… address must carry key type 0x02 (one-time d ‖ pk_d).');
  }
  if (p.length !== ONETIME_SHIELDED_PAYLOAD_BYTES) {
    return fail('length', `One-time address payload must be ${ONETIME_SHIELDED_PAYLOAD_BYTES} B.`);
  }
  const d = p.slice(3, 3 + DIVERSIFIER_BYTES);
  if (isZeroBytes(d)) return fail('diversifier', 'diversifier must not be all-zero.');
  const pkD = p.slice(3 + DIVERSIFIER_BYTES, 3 + DIVERSIFIER_BYTES + 32);
  if (!isCanonicalNonZeroFrBytes(pkD)) {
    return fail('key-invalid', 'pk_d must be a canonical non-zero BN254 Fr.');
  }
  const dHex = bytesToHexLower(d);
  const pkDHex = bytesToHexLower(pkD);
  const canonical = encodeOneTimeShieldedAddress({ dHex, pkDHex, networkId });
  if (canonical !== address) return fail('non-canonical', 'Address is not canonical.');
  return { ok: true, kind: 'one_time', dHex, pkDHex, ownerPkHex: pkDHex, address, networkId };
}

// ───────────────────────────── One-time address book (vault-only) ─────────────────────────────

export type OneTimeAddressStatus = 'fresh' | 'used' | 'retired';

/**
 * One local one-time address record. Lives ONLY inside the AES-GCM-sealed vault
 * body (`WalletVaultBody.otAddresses`, IndexedDB) — never `localStorage` and never
 * any server request/URL/log.
 */
export interface OneTimeAddressRecord {
  /** `diversifier_index` — monotonic u32, local to this wallet. */
  index: number;
  /** 11-byte diversifier (`22` lowercase hex). */
  d_hex: string;
  /** 32-byte LE hex of `pk_d = Poseidon1(0x07, [nk, d_fr])` (the note `owner_pk`). */
  owner_pk_hex: string;
  status: OneTimeAddressStatus;
  created_at: number;
  used_at?: number;
  /** First note `cm` that arrived at this address. */
  used_by_cm_hex?: string;
  /** > 1 signals the address was reused by a sender (funds still spendable). */
  use_count?: number;
}

const HEX22 = /^[0-9a-f]{22}$/;
const HEX64 = /^[0-9a-f]{64}$/;

/** Strict sanitizer for one stored one-time address record (`null` when malformed). */
export function sanitizeOneTimeAddressRecord(raw: unknown): OneTimeAddressRecord | null {
  if (!raw || typeof raw !== 'object') return null;
  const r = raw as Record<string, unknown>;
  if (typeof r.index !== 'number' || !Number.isSafeInteger(r.index) || r.index < 0 || r.index > 0xffffffff) return null;
  if (typeof r.d_hex !== 'string' || !HEX22.test(r.d_hex) || /^0+$/.test(r.d_hex)) return null;
  if (typeof r.owner_pk_hex !== 'string' || !HEX64.test(r.owner_pk_hex)) return null;
  if (leHexToFrCanonical(r.owner_pk_hex) === null || leHexToFrCanonical(r.owner_pk_hex) === 0n) return null;
  const status: OneTimeAddressStatus | null =
    r.status === 'fresh' || r.status === 'used' || r.status === 'retired' ? r.status : null;
  if (!status) return null;
  if (typeof r.created_at !== 'number' || !Number.isFinite(r.created_at)) return null;
  const out: OneTimeAddressRecord = {
    index: Math.floor(r.index),
    d_hex: r.d_hex,
    owner_pk_hex: r.owner_pk_hex,
    status,
    created_at: r.created_at,
  };
  if (typeof r.used_at === 'number' && Number.isFinite(r.used_at)) out.used_at = r.used_at;
  if (typeof r.used_by_cm_hex === 'string' && HEX64.test(r.used_by_cm_hex)) out.used_by_cm_hex = r.used_by_cm_hex;
  if (typeof r.use_count === 'number' && Number.isSafeInteger(r.use_count) && r.use_count >= 1) {
    out.use_count = r.use_count;
  }
  return out;
}

/**
 * Sanitize a whole address book (order preserved, duplicate `index` or duplicate
 * `d_hex` dropped, first occurrence wins) + derive the next monotonic index.
 */
export function sanitizeOneTimeAddressBook(raw: unknown): { otAddresses: OneTimeAddressRecord[]; otNextIndex: number } {
  const list: OneTimeAddressRecord[] = [];
  if (Array.isArray(raw)) {
    const seenIndex = new Set<number>();
    const seenD = new Set<string>();
    for (const item of raw) {
      const rec = sanitizeOneTimeAddressRecord(item);
      if (!rec) continue;
      if (seenIndex.has(rec.index) || seenD.has(rec.d_hex)) continue;
      seenIndex.add(rec.index);
      seenD.add(rec.d_hex);
      list.push(rec);
    }
  }
  let maxIdx = -1;
  for (const rec of list) if (rec.index > maxIdx) maxIdx = rec.index;
  return { otAddresses: list, otNextIndex: maxIdx + 1 };
}

function nowSeconds(): number {
  return Math.floor(Date.now() / 1000);
}

/** Build a fresh (`fresh`) one-time address record from a diversifier + `nk`. */
export function createOneTimeAddressRecord(args: {
  index: number;
  dHex: string;
  nkHex: string;
  nowSec?: number;
}): OneTimeAddressRecord {
  if (!Number.isSafeInteger(args.index) || args.index < 0 || args.index > 0xffffffff) {
    throw new Error('diversifier_index must be a u32');
  }
  if (!isDiversifierHex(args.dHex)) throw new Error('diversifier must be 11 non-zero bytes');
  return {
    index: args.index,
    d_hex: args.dHex,
    owner_pk_hex: diversifiedPkHex(args.nkHex, args.dHex),
    status: 'fresh',
    created_at: args.nowSec ?? nowSeconds(),
  };
}

export interface GenerateOneTimeAddressResult {
  record: OneTimeAddressRecord;
  /** Full address book after appending the new record. */
  otAddresses: OneTimeAddressRecord[];
  otNextIndex: number;
  address: string;
  pkDHex: string;
}

/**
 * Generate + append a fresh one-time address (`zuot1…`). Pure local arithmetic
 * (no network). Re-rolls the 11-byte CSPRNG diversifier if it collides with any
 * stored `d_hex`. The caller MUST persist the returned book inside the encrypted
 * vault body before displaying the address.
 */
export function generateOneTimeAddress(args: {
  nkHex: string;
  networkId: number;
  otAddresses: readonly OneTimeAddressRecord[];
  otNextIndex?: number;
  nowSec?: number;
  randomBytes?: (n: number) => Uint8Array;
}): GenerateOneTimeAddressResult {
  const existing = args.otAddresses ?? [];
  const maxIdx = existing.reduce((m, r) => (r.index > m ? r.index : m), -1);
  const index = typeof args.otNextIndex === 'number' && args.otNextIndex > maxIdx ? args.otNextIndex : maxIdx + 1;
  const usedD = new Set(existing.map((r) => r.d_hex));
  let dHex = '';
  for (let attempt = 0; attempt < 64; attempt++) {
    const candidate = generateDiversifierHex(args.randomBytes);
    if (!usedD.has(candidate)) {
      dHex = candidate;
      break;
    }
  }
  if (!dHex) throw new Error('could not generate a unique diversifier');
  const record = createOneTimeAddressRecord({ index, dHex, nkHex: args.nkHex, nowSec: args.nowSec });
  const address = encodeOneTimeShieldedAddress({
    dHex: record.d_hex,
    pkDHex: record.owner_pk_hex,
    networkId: args.networkId,
  });
  return {
    record,
    otAddresses: [...existing, record],
    otNextIndex: index + 1,
    address,
    pkDHex: record.owner_pk_hex,
  };
}

/** Newest `fresh` one-time address, falling back to the newest record (`undefined` when empty). */
export function activeOneTimeAddress(records: readonly OneTimeAddressRecord[]): OneTimeAddressRecord | undefined {
  for (let i = records.length - 1; i >= 0; i--) {
    if (records[i]!.status === 'fresh') return records[i]!;
  }
  return records[records.length - 1];
}

export function findOneTimeAddressByOwnerPk(
  records: readonly OneTimeAddressRecord[],
  ownerPkHex: string,
): OneTimeAddressRecord | undefined {
  const target = ownerPkHex.toLowerCase();
  return records.find((r) => r.owner_pk_hex.toLowerCase() === target);
}

/** Every `owner_pk` the wallet can still receive/spend at (fresh + used + retired — Suçuk `#756`). */
export function allKnownOneTimeOwnerPks(records: readonly OneTimeAddressRecord[]): string[] {
  return records.map((r) => r.owner_pk_hex);
}

export interface MarkOneTimeUsedResult {
  otAddresses: OneTimeAddressRecord[];
  changed: boolean;
  /** True when the address was already `used`/`retired` (a reuse — funds stay spendable). */
  wasReuse: boolean;
  matched: OneTimeAddressRecord | null;
}

/**
 * Mark the one-time address whose `owner_pk_hex` matches a received note as `used`.
 * A second note to the same address (or a note to a `retired` one) is ACCEPTED,
 * increments `use_count` and reports `wasReuse: true` — retirement is local policy
 * only and never blocks funds (`V2-44`). Callers then auto-rotate by generating a
 * fresh address via `generateOneTimeAddress`.
 */
export function markOneTimeAddressUsed(
  records: readonly OneTimeAddressRecord[],
  ownerPkHex: string,
  cmHex: string,
  nowSec?: number,
): MarkOneTimeUsedResult {
  const target = ownerPkHex.toLowerCase();
  let changed = false;
  let wasReuse = false;
  let matched: OneTimeAddressRecord | null = null;
  const ts = nowSec ?? nowSeconds();
  const out = records.map((r) => {
    if (r.owner_pk_hex.toLowerCase() !== target) return r;
    const count = r.use_count ?? 0;
    if (r.status === 'used' || r.status === 'retired' || count >= 1) {
      wasReuse = true;
      changed = true;
      matched = {
        ...r,
        status: 'used',
        used_at: r.used_at ?? ts,
        used_by_cm_hex: r.used_by_cm_hex ?? cmHex,
        use_count: (count || 1) + 1,
      };
      return matched;
    }
    changed = true;
    matched = { ...r, status: 'used', used_at: ts, used_by_cm_hex: cmHex, use_count: 1 };
    return matched;
  });
  return { otAddresses: out, changed, wasReuse, matched };
}

/** Retire a one-time address (purely local/cosmetic; funds stay spendable). */
export function retireOneTimeAddress(records: readonly OneTimeAddressRecord[], index: number): OneTimeAddressRecord[] {
  return records.map((r) => (r.index === index ? { ...r, status: 'retired' } : r));
}

/** True when `addr` is a network id accepted for v2 shielded addresses. */
export function isSupportedShieldedNetwork(id: number): id is NetworkId {
  return id === 0x4c || id === 0x54 || id === 0x44 || id === 0x52;
}
