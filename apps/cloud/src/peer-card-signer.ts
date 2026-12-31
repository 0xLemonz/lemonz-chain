/**
 * Phase 7 Wave 2 — `PeerCard` signer / verifier helper.
 *
 * A node builds its self-card every `every-15-min` minutes, signs the canonical JSON
 * (every field except `sig` — `peerCardSigningBytes`) with its Ed25519 `NODE_KEY`
 * seed and publishes it via `POST /internal/peers`. The miner verifies the card
 * with the pinned governance keys + `validatePeerCardWithSignature`, and matches
 * `pvk_sha256` + `solo_admission.enabled === true` before ever probing it.
 *
 * Key format: `NODE_KEY` is a 32-byte Ed25519 seed (hex or raw bytes). WebCrypto
 * `pkcs8` import uses the RFC 8410 prefix `302e020100300506032b657004220420 || seed`.
 * The public key is derived from the private JWK `x` member — no extra secret is
 * needed and no key ever leaves the isolate in logs.
 */

import { blake3 } from './blake3';
import { fromHex, isHexOfLength, sha256, toHex, utf8Encode } from './crypto';
import {
  peerCardSigningBytes,
  validatePeerCardWithSignature,
  validatePeerUrl,
  type PeerCard,
  type ValidatePeerCardOptions,
} from './peer-card';
import type { PeerSoloAdmission } from './peer-card';
import { PEER_CARD_MAX_TTL_SECONDS, SOLO_MAX_CLIENTS, SOLO_MIN_INTERVAL_S, SOLO_REQ_CAP } from './types';

const PKCS8_ED25519_PREFIX = new Uint8Array([
  0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
]);

export const ED25519_SEED_BYTES = 32;

export class PeerCardSignerError extends Error {
  constructor(
    readonly reason: 'BAD_SEED' | 'BAD_CARD' | 'SIGN_FAILED',
    message: string,
  ) {
    super(message);
    this.name = 'PeerCardSignerError';
  }
}

/** Normalise a 32-byte seed from hex (64 chars) or raw bytes. */
export function parseSeed(seed: Uint8Array | string): Uint8Array {
  let bytes: Uint8Array;
  if (typeof seed === 'string') {
    const s = seed.trim();
    if (/^[0-9a-fA-F]{64}$/.test(s)) bytes = fromHex(s);
    else if (s.length === ED25519_SEED_BYTES) bytes = utf8Encode(s);
    else throw new PeerCardSignerError('BAD_SEED', 'NODE_KEY seed must be 32 bytes (64 hex chars or 32-char text)');
  } else if (seed instanceof Uint8Array) {
    bytes = seed;
  } else {
    throw new PeerCardSignerError('BAD_SEED', 'NODE_KEY seed must be a Uint8Array or string');
  }
  if (bytes.length !== ED25519_SEED_BYTES) {
    throw new PeerCardSignerError('BAD_SEED', `NODE_KEY seed must be exactly ${ED25519_SEED_BYTES} bytes`);
  }
  return bytes;
}

function pkcs8FromSeed(seed: Uint8Array): Uint8Array {
  const out = new Uint8Array(PKCS8_ED25519_PREFIX.length + ED25519_SEED_BYTES);
  out.set(PKCS8_ED25519_PREFIX, 0);
  out.set(seed, PKCS8_ED25519_PREFIX.length);
  return out;
}

function base64ToBytes(s: string): Uint8Array | null {
  try {
    const norm = s.replace(/\s+/g, '').replace(/-/g, '+').replace(/_/g, '/');
    const b64 = norm + '='.repeat((4 - (norm.length % 4)) % 4);
    if (!/^[A-Za-z0-9+/]*={0,2}$/.test(b64)) return null;
    const bin = atob(b64);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  } catch {
    return null;
  }
}

function base64UrlDecode(s: string): Uint8Array {
  const b64 = s.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (s.length % 4)) % 4);
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

/**
 * Parse a `NODE_SIGNING_KEY` secret into the 32-byte Ed25519 seed used by
 * `buildSelfCard`/`signPeerCard`. Accepted formats (all fail-closed):
 *  - 64 hex chars (32-byte raw seed);
 *  - base64 / base64url of the 32-byte raw seed;
 *  - base64 / base64url PKCS#8 Ed25519 private key (48 bytes, RFC 8410 prefix);
 *  - PEM-wrapped PKCS#8 Ed25519 private key;
 *  - 32-char text (legacy `parseSeed` format).
 * The secret value is never included in an error message or log line.
 */
export function parseNodeSigningKey(raw: string): Uint8Array {
  if (typeof raw !== 'string') throw new PeerCardSignerError('BAD_SEED', 'NODE_SIGNING_KEY must be a string');
  const s = raw.trim();
  if (s.length === 0) throw new PeerCardSignerError('BAD_SEED', 'NODE_SIGNING_KEY is empty');
  if (/^[0-9a-fA-F]{64}$/.test(s)) return fromHex(s);
  const pem = /^-----BEGIN PRIVATE KEY-----([\s\S]+)-----END PRIVATE KEY-----$/.exec(s);
  if (pem) {
    const der = base64ToBytes(pem[1]!);
    if (der) return seedFromPkcs8(der);
    throw new PeerCardSignerError('BAD_SEED', 'NODE_SIGNING_KEY PEM is not valid base64');
  }
  const decoded = base64ToBytes(s);
  if (decoded) {
    if (decoded.length === ED25519_SEED_BYTES) return decoded;
    if (decoded.length === PKCS8_ED25519_PREFIX.length + ED25519_SEED_BYTES) return seedFromPkcs8(decoded);
  }
  if (s.length === ED25519_SEED_BYTES) return utf8Encode(s);
  throw new PeerCardSignerError('BAD_SEED', 'NODE_SIGNING_KEY must be 32-byte hex, base64 seed, base64/PEM PKCS#8 Ed25519 key, or 32-char text');
}

function seedFromPkcs8(der: Uint8Array): Uint8Array {
  if (der.length !== PKCS8_ED25519_PREFIX.length + ED25519_SEED_BYTES) {
    throw new PeerCardSignerError('BAD_SEED', `PKCS#8 Ed25519 key must be ${PKCS8_ED25519_PREFIX.length + ED25519_SEED_BYTES} bytes`);
  }
  for (let i = 0; i < PKCS8_ED25519_PREFIX.length; i++) {
    if (der[i] !== PKCS8_ED25519_PREFIX[i]) {
      throw new PeerCardSignerError('BAD_SEED', 'PKCS#8 key is not an Ed25519 private key');
    }
  }
  return der.slice(PKCS8_ED25519_PREFIX.length);
}

/** Import a 32-byte Ed25519 seed as a WebCrypto private key (sign-only in prod). */
export async function importSigningKey(seed: Uint8Array | string, extractable = true): Promise<CryptoKey> {
  const raw = parseSeed(seed);
  try {
    return await crypto.subtle.importKey('pkcs8', pkcs8FromSeed(raw), { name: 'Ed25519' }, extractable, ['sign']);
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    throw new PeerCardSignerError('BAD_SEED', `Ed25519 pkcs8 import failed: ${msg}`);
  }
}

/**
 * Bob #659: module-level (NOT `WeakMap(env)`) cache of derived Ed25519 signing
 * keys, keyed by the SHA-256 fingerprint of the seed (the seed itself is never
 * stored or logged). workerd hands each invocation a fresh `env` proxy, so a
 * `Map` keyed on a stable fingerprint is the only cache that survives per isolate.
 */
export interface CachedSigningKey {
  key: CryptoKey;
  publicKeyHex: string;
}

const SIGNING_KEY_CACHE_MAX = 8;
const signingKeyCache = new Map<string, Promise<CachedSigningKey>>();

function seedFingerprint(seed: Uint8Array): string {
  return toHex(sha256(seed));
}

/** Resolve + cache the Ed25519 signing key and its public key (hex) for this isolate. */
export async function getCachedSigningKey(seed: Uint8Array | string): Promise<CachedSigningKey> {
  const raw = parseSeed(seed);
  const id = seedFingerprint(raw);
  let pending = signingKeyCache.get(id);
  if (!pending) {
    if (signingKeyCache.size >= SIGNING_KEY_CACHE_MAX) {
      const oldest = signingKeyCache.keys().next().value;
      if (oldest !== undefined) signingKeyCache.delete(oldest);
    }
    pending = (async () => {
      const key = await importSigningKey(raw, true);
      const jwk = (await crypto.subtle.exportKey('jwk', key)) as { x?: string };
      if (!jwk.x) throw new PeerCardSignerError('SIGN_FAILED', 'Ed25519 private key JWK has no public x member');
      return { key, publicKeyHex: toHex(base64UrlDecode(jwk.x)) };
    })();
    signingKeyCache.set(id, pending);
    // A failed import must never poison the cache — evict so the next call retries.
    pending.catch(() => {
      if (signingKeyCache.get(id) === pending) signingKeyCache.delete(id);
    });
  }
  return pending;
}

/** Test/isolate helper: drop every cached signing key. */
export function resetSigningKeyCache(): void {
  signingKeyCache.clear();
}

/** Derive the 32-byte Ed25519 public key (hex) from a seed. */
export async function deriveEd25519PublicKey(seed: Uint8Array | string): Promise<string> {
  const cached = await getCachedSigningKey(seed);
  return cached.publicKeyHex;
}

/**
 * Sign a PeerCard: `sig = Ed25519(seed, canonicalJson(card without sig))`.
 * Returns a new object carrying the lowercase hex `sig`. Uses the per-isolate
 * cached CryptoKey (no per-request pkcs8 import).
 */
export async function signPeerCard<T extends Record<string, unknown>>(
  card: T,
  seed: Uint8Array | string,
): Promise<T & { sig: string }> {
  const { sig: _drop, ...unsigned } = card as Record<string, unknown>;
  void _drop;
  const { key } = await getCachedSigningKey(seed);
  try {
    const sigBytes = new Uint8Array(
      await crypto.subtle.sign({ name: 'Ed25519' }, key, peerCardSigningBytes(unsigned)),
    );
    return { ...(unsigned as T), sig: toHex(sigBytes) };
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    throw new PeerCardSignerError('SIGN_FAILED', `PeerCard sign failed: ${msg}`);
  }
}

export interface BuildSelfCardParams {
  url: string;
  genesis_hash: string;
  chain_id: string;
  network_id: number;
  operator_id: string;
  operator_tag?: string;
  storage_backend: 'neon' | 'supabase' | 'do' | 'purecf';
  capabilities: string[];
  height: number;
  finalized_height: number;
  head_root: string;
  checkpoint_hash: string;
  pvk_sha256: string;
  soloEnabled?: boolean;
  soloReqPerDay?: number;
  soloMaxClients?: number;
  soloMinIntervalS?: number;
  nowSec: number;
  ttlSeconds?: number;
}

/**
 * Build an unsigned self `PeerCard` from live node state. `url` must already be
 * a valid https origin (`validatePeerUrl`); `solo_admission` is emitted only
 * when `soloEnabled === true` so a card without it never receives solo traffic.
 */
export async function buildSelfCard(
  params: BuildSelfCardParams,
  seed: Uint8Array | string,
): Promise<PeerCard & { sig: string }> {
  validatePeerUrl(params.url);
  const node_id = await deriveEd25519PublicKey(seed);
  const ttl = Math.min(Math.max(60, params.ttlSeconds ?? PEER_CARD_MAX_TTL_SECONDS), PEER_CARD_MAX_TTL_SECONDS);
  const ts = params.nowSec;
  const solo_admission: PeerSoloAdmission | undefined =
    params.soloEnabled === true
      ? {
          enabled: true,
          req_per_day: Math.min(params.soloReqPerDay ?? SOLO_REQ_CAP, SOLO_REQ_CAP),
          max_clients: Math.min(params.soloMaxClients ?? SOLO_MAX_CLIENTS, 32),
          min_interval_s: Math.max(params.soloMinIntervalS ?? SOLO_MIN_INTERVAL_S, SOLO_MIN_INTERVAL_S),
        }
      : undefined;
  const unsigned: Record<string, unknown> = {
    node_id,
    url: params.url,
    genesis_hash: params.genesis_hash.toLowerCase(),
    chain_id: params.chain_id,
    network_id: params.network_id,
    operator_id: params.operator_id,
    ...(params.operator_tag !== undefined ? { operator_tag: params.operator_tag } : {}),
    storage_backend: params.storage_backend,
    capabilities: params.capabilities,
    height: params.height,
    finalized_height: params.finalized_height,
    head_root: params.head_root.toLowerCase(),
    checkpoint_hash: params.checkpoint_hash.toLowerCase(),
    pvk_sha256: params.pvk_sha256.toLowerCase(),
    ...(solo_admission ? { solo_admission } : {}),
    ts,
    valid_until: ts + ttl,
  };
  const signed = await signPeerCard(unsigned, seed);
  return signed as unknown as PeerCard & { sig: string };
}

/** Verify a signed card against pins/options and return the normalised card. */
export async function verifySignedPeerCard(card: unknown, opts: ValidatePeerCardOptions): Promise<PeerCard> {
  return validatePeerCardWithSignature(card, opts);
}

/** True when the card's `pvk_sha256` matches the pinned verifier-key digest. */
export function peerCardPvkMatches(card: Pick<PeerCard, 'pvk_sha256'>, expectedPvkSha256: string): boolean {
  return (
    isHexOfLength(card.pvk_sha256, 32) &&
    typeof expectedPvkSha256 === 'string' &&
    card.pvk_sha256.toLowerCase() === expectedPvkSha256.toLowerCase()
  );
}

/** Deterministic node id from a seed (same derivation as the public key). */
export async function nodeIdFromSeed(seed: Uint8Array | string): Promise<string> {
  return deriveEd25519PublicKey(seed);
}

/** Stable 16-byte hex miner id (`X-LEC-Miner-Id`) derived from a miner seed. */
export function deriveMinerId(seed: Uint8Array | null | undefined, fallback?: (n: number) => Uint8Array): string {
  if (seed && seed.length > 0) {
    const h = blake3(concatBytes(utf8Encode('LEC_MINER_ID_V1'), seed));
    return toHex(h.slice(0, 16));
  }
  const rng = fallback ?? ((n: number) => crypto.getRandomValues(new Uint8Array(n)));
  const bytes = rng(16);
  return toHex(bytes.slice(0, 16));
}

/** SHA-256 pin for a payout address (mirrors `byoc-miner` header derivation). */
export function minerPkFromAddress(address: string): Uint8Array {
  return sha256(utf8Encode(`LEC_BYOC_MINER_PK:${address}`));
}

export function payoutHashFromAddress(address: string): Uint8Array {
  return sha256(utf8Encode(`LEC_BYOC_PAYOUT:${address}`));
}

function concatBytes(a: Uint8Array, b: Uint8Array): Uint8Array {
  const out = new Uint8Array(a.length + b.length);
  out.set(a, 0);
  out.set(b, a.length);
  return out;
}
