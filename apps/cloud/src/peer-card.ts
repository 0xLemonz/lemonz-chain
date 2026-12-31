/**
 * Hardened `Signed PeerCard` validation + SSRF / DNS-rebinding guard.
 *
 * Contract (blueprint §4.5, Agent #510, Suçuk #550, Bob #552):
 *  - `valid_until > ts`, TTL ≤ 3600 s, card not expired;
 *  - `operator_id` is a stable Ed25519 key (`ed25519:<64hex>`) or domain;
 *  - `genesis_hash` / `chain_id` / `network_id` must match the local chain;
 *  - `capabilities` are an allowlist and the card is **data-only** (a PeerCard
 *    URL can never host or load JS/WASM);
 *  - URL: `https://` only, no userinfo, port 443 only, no IP literals,
 *    localhost/local/internal suffixes rejected, JS/WASM/HTML paths rejected,
 *    all private/loopback/link-local/CGNAT/metadata ranges rejected for both
 *    IPv4 and IPv6 (including IPv4-mapped), DNS resolution must yield only
 *    public IPs, and redirects (3xx) are never followed;
 *  - Ed25519 keys that are small-order points are rejected before verify;
 *  - `K=3` cards from `>=2` distinct verified operators must agree on
 *    `(finalized_height, checkpoint_hash)`; a single-operator Sybil cluster
 *    fails closed.
 */

import {
  PEER_ALLOWED_CAPABILITIES,
  PEER_CARD_MAX_FUTURE_SKEW_SECONDS,
  PEER_CARD_MAX_TTL_SECONDS,
  PEER_FORBIDDEN_CAPABILITIES,
  PEER_QUORUM_K,
  PEER_QUORUM_MIN_OPERATORS,
  SOLO_MAX_CLIENTS_HARD,
  SOLO_MAX_INTERVAL_S,
  SOLO_MIN_INTERVAL_S,
  SOLO_REQ_CAP,
} from './types';
import { canonicalJson, fromHex, isHexOfLength, toHex, utf8Encode } from './crypto';

export type PeerCardErrorReason =
  | 'INVALID_FIELD'
  | 'NOT_HTTPS'
  | 'CREDENTIALS_IN_URL'
  | 'FORBIDDEN_PORT'
  | 'SSRF_FORBIDDEN_IP'
  | 'SSRF_FORBIDDEN_HOST'
  | 'SSRF_FORBIDDEN_ADDRESS'
  | 'NON_DATA_ONLY_URL'
  | 'DNS_NO_RESULTS'
  | 'REDIRECT_FORBIDDEN'
  | 'FORBIDDEN_CAPABILITY'
  | 'EXPIRED'
  | 'TTL_TOO_LONG'
  | 'FUTURE_CARD'
  | 'WRONG_CHAIN'
  | 'WRONG_NETWORK'
  | 'HEIGHT_GAP'
  | 'UNVERIFIED_OPERATOR'
  | 'SMALL_ORDER_KEY'
  | 'BAD_SIGNATURE'
  | 'INSUFFICIENT_CARDS'
  | 'INSUFFICIENT_OPERATORS'
  | 'SYBIL_SINGLE_OPERATOR'
  | 'QUORUM_MISMATCH';

export class PeerCardError extends Error {
  constructor(
    readonly reason: PeerCardErrorReason,
    message: string,
  ) {
    super(message);
    this.name = 'PeerCardError';
  }
}

export interface PeerSoloAdmission {
  enabled: boolean;
  req_per_day: number;
  max_clients: number;
  min_interval_s: number;
}

export interface PeerCard {
  node_id: string;
  url: string;
  genesis_hash: string;
  chain_id: string;
  network_id?: number;
  operator_id: string;
  operator_tag?: string;
  storage_backend: 'neon' | 'supabase' | 'do' | 'purecf';
  capabilities: string[];
  height: number;
  finalized_height: number;
  head_root: string;
  checkpoint_hash: string;
  /** Phase 7 Wave 2: SHA-256 pin of the pinned verifying key set the node runs. */
  pvk_sha256?: string;
  /** Phase 7 Wave 2: explicit solo-miner opt-in (`req_per_day ≤ 6,500`). */
  solo_admission?: PeerSoloAdmission;
  ts: number;
  valid_until: number;
  sig: string;
}

export interface ValidatePeerCardOptions {
  now: number;
  genesisHash: string;
  chainId: string;
  expectedNetworkId?: number;
  /** Registry-verified operator ids (from the genesis-signed peers registry). */
  verifiedOperators?: ReadonlySet<string> | readonly string[];
  allowDevLoopback?: boolean;
  maxHeightDelta?: number;
}

// ───────────────────────────── IP address guards ─────────────────────────────

export function parseIPv4(host: string): number[] | null {
  const parts = host.split('.');
  if (parts.length !== 4) return null;
  const out: number[] = [];
  for (const p of parts) {
    if (!/^\d{1,3}$/.test(p)) return null;
    const n = Number(p);
    if (n > 255) return null;
    out.push(n);
  }
  return out;
}

function parseIPv6(hostRaw: string): number[] | null {
  let host = hostRaw;
  if (host.startsWith('[') && host.endsWith(']')) host = host.slice(1, -1);
  const zone = host.indexOf('%');
  if (zone >= 0) host = host.slice(0, zone);
  if (!host.includes(':')) return null;
  const doubleColon = host.split('::');
  if (doubleColon.length > 2) return null;
  const parseGroups = (s: string): number[] | null => {
    if (s === '') return [];
    const groups: number[] = [];
    for (const part of s.split(':')) {
      // Embedded IPv4 tail (e.g. ::ffff:127.0.0.1)
      if (part.includes('.')) {
        const v4 = parseIPv4(part);
        if (!v4) return null;
        groups.push((v4[0]! << 8) | v4[1]!, (v4[2]! << 8) | v4[3]!);
        continue;
      }
      if (!/^[0-9a-fA-F]{1,4}$/.test(part)) return null;
      groups.push(parseInt(part, 16));
    }
    return groups;
  };
  if (doubleColon.length === 2) {
    const head = parseGroups(doubleColon[0]!);
    const tail = parseGroups(doubleColon[1]!);
    if (!head || !tail) return null;
    const missing = 8 - (head.length + tail.length);
    if (missing < 0) return null;
    return [...head, ...new Array<number>(missing).fill(0), ...tail];
  }
  const groups = parseGroups(host);
  if (!groups || groups.length !== 8) return null;
  return groups;
}

function forbiddenIPv4Octets(o: number[]): boolean {
  const [a, b, c] = o as [number, number, number, number];
  if (a === 0) return true; // 0.0.0.0/8
  if (a === 10) return true; // 10/8
  if (a === 100 && b >= 64 && b <= 127) return true; // 100.64/10 CGNAT
  if (a === 127) return true; // 127/8 loopback
  if (a === 169 && b === 254) return true; // 169.254/16 link-local + metadata
  if (a === 172 && b >= 16 && b <= 31) return true; // 172.16/12
  if (a === 192 && b === 168) return true; // 192.168/16
  if (a === 192 && b === 0 && c === 0) return true; // 192.0.0.0/24
  if (a === 192 && b === 0 && c === 2) return true; // TEST-NET-1
  if (a === 192 && b === 88 && c === 99) return true; // deprecated 6to4 relay anycast (RFC 7526)
  if (a === 198 && (b === 18 || b === 19)) return true; // benchmarking
  if (a === 198 && b === 51 && c === 100) return true; // TEST-NET-2
  if (a === 203 && b === 0 && c === 113) return true; // TEST-NET-3
  if (a >= 224) return true; // multicast + reserved + broadcast
  return false;
}

export function isForbiddenIPv4(ip: string): boolean {
  const o = parseIPv4(ip);
  return o ? forbiddenIPv4Octets(o) : false;
}

export function isForbiddenIPv6(ip: string): boolean {
  const g = parseIPv6(ip);
  if (!g) return false;
  const allZero = g.every((x) => x === 0);
  if (allZero) return true; // ::
  if (g.slice(0, 7).every((x) => x === 0) && g[7] === 1) return true; // ::1
  const first = g[0]!;
  if ((first & 0xfe00) === 0xfc00) return true; // fc00::/7 (ULA, incl. fd00:ec2::254)
  if ((first & 0xffc0) === 0xfe80) return true; // fe80::/10 link-local
  if ((first & 0xffc0) === 0xfec0) return true; // fec0::/10 deprecated site-local
  if ((first & 0xff00) === 0xff00) return true; // multicast
  // 6to4 (2002::/16) and Teredo (2001:0::/32) embed an IPv4 address and are never a
  // legitimate peer answer — reject the whole transition ranges fail-closed.
  if (first === 0x2002) return true; // 6to4
  if (first === 0x2001 && g[1] === 0) return true; // Teredo 2001::/32
  if (first === 0x2001 && g[1] === 0x0db8) return true; // documentation 2001:db8::/32
  if (first === 0x0100 && g[1] === 0 && g[2] === 0 && g[3] === 0) return true; // discard 100::/64
  // IPv4-translated ::ffff:0:a.b.c.d (RFC 2765 SIIT) — never routable, reject outright.
  const isV4Translated = g.slice(0, 4).every((x) => x === 0) && g[4] === 0xffff && g[5] === 0;
  if (isV4Translated) return true;
  // IPv4-mapped ::ffff:a.b.c.d and NAT64 64:ff9b::/96
  const isV4Mapped = g.slice(0, 5).every((x) => x === 0) && g[5] === 0xffff;
  const isNat64 = first === 0x64 && g[1] === 0xff9b && g.slice(2, 6).every((x) => x === 0);
  const isCompatibleV4 = g.slice(0, 6).every((x) => x === 0);
  if (isV4Mapped || isNat64 || isCompatibleV4) {
    const a = g[6]! >> 8;
    const b = g[6]! & 0xff;
    const c = g[7]! >> 8;
    const d = g[7]! & 0xff;
    if (forbiddenIPv4Octets([a, b, c, d])) return true;
  }
  return false;
}

/** True if an IP literal (v4 or v6) is private/loopback/link-local/metadata/reserved. */
export function isForbiddenAddress(ip: string): boolean {
  return isForbiddenIPv4(ip) || isForbiddenIPv6(ip);
}

const IPV4_LIKE = /^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$/;
const NUMERIC_HOST = /^(?:\d+|0x[0-9a-fA-F]+)$/;
const OBFUSCATED_IP_LABEL = /^(?:0x[0-9a-fA-F]+|0[0-7]+|\d+)$/;

export function isIpLiteralHost(hostRaw: string): boolean {
  const host = hostRaw.toLowerCase();
  if (host.startsWith('[') || host.includes(':')) return true;
  if (IPV4_LIKE.test(host)) return true;
  if (NUMERIC_HOST.test(host)) return true; // decimal / hex IPv4 integer form
  const labels = host.split('.');
  if (labels.length > 1 && labels.every((l) => OBFUSCATED_IP_LABEL.test(l))) return true;
  return false;
}

function assertHostAllowed(hostRaw: string, opts: { allowDevLoopback?: boolean } = {}): void {
  let host = hostRaw.toLowerCase().replace(/\.$/, '');
  if (host.startsWith('[') && host.endsWith(']')) host = host.slice(1, -1);
  if (host === '') throw new PeerCardError('SSRF_FORBIDDEN_HOST', 'empty host');
  if (isIpLiteralHost(hostRaw)) {
    if (opts.allowDevLoopback && (host === '127.0.0.1' || host === '::1')) return;
    if (isForbiddenAddress(host)) {
      throw new PeerCardError('SSRF_FORBIDDEN_IP', `SSRF guard: forbidden address ${hostRaw}`);
    }
    throw new PeerCardError('SSRF_FORBIDDEN_IP', `SSRF guard: IP literal host not allowed (${hostRaw})`);
  }
  if (
    host === 'localhost' ||
    host.endsWith('.localhost') ||
    host.endsWith('.local') ||
    host.endsWith('.internal') ||
    host.endsWith('.home.arpa') ||
    host === 'metadata.google.internal' ||
    host === 'metadata' ||
    host === 'instance-data'
  ) {
    throw new PeerCardError('SSRF_FORBIDDEN_HOST', `SSRF guard: forbidden host ${hostRaw}`);
  }
}

const SCRIPT_PATH = /\.(?:js|mjs|cjs|wasm|html?|svg|swf)$/i;

/** Validate a PeerCard URL against the SSRF matrix. Returns the parsed URL. */
export function validatePeerUrl(urlStr: unknown, opts: { allowDevLoopback?: boolean } = {}): URL {
  if (typeof urlStr !== 'string' || urlStr.length === 0 || urlStr.length > 512) {
    throw new PeerCardError('INVALID_FIELD', 'peer url must be a non-empty string (<= 512 chars)');
  }
  let url: URL;
  try {
    url = new URL(urlStr);
  } catch {
    throw new PeerCardError('INVALID_FIELD', `peer url is not a valid URL: ${urlStr}`);
  }
  const isDevLoopback = opts.allowDevLoopback === true && url.hostname === '127.0.0.1' && url.protocol === 'http:';
  if (url.protocol !== 'https:' && !isDevLoopback) {
    throw new PeerCardError('NOT_HTTPS', `SSRF guard: only https:// peer urls are allowed (got ${url.protocol})`);
  }
  if (url.username !== '' || url.password !== '') {
    throw new PeerCardError('CREDENTIALS_IN_URL', 'SSRF guard: userinfo (user:pass@) is forbidden in peer urls');
  }
  if (url.port !== '' && url.port !== '443') {
    if (!(isDevLoopback && url.port !== '')) {
      throw new PeerCardError('FORBIDDEN_PORT', `SSRF guard: port ${url.port} is not allowed (only 443)`);
    }
  }
  assertHostAllowed(url.hostname, opts);
  if (SCRIPT_PATH.test(url.pathname)) {
    throw new PeerCardError('NON_DATA_ONLY_URL', `peer url must be a data endpoint, refusing script/wasm path ${url.pathname}`);
  }
  return url;
}

export type DnsResolver = (hostname: string) => Promise<string[]>;

/**
 * Resolve all A/AAAA answers and reject if ANY of them lands in a forbidden
 * range (the classic DNS-rebinding defence). `resolver` is injectable for
 * deterministic tests.
 */
export async function resolveAndValidatePeerUrl(
  urlStr: string,
  resolver: DnsResolver,
  opts: { allowDevLoopback?: boolean } = {},
): Promise<URL> {
  const url = validatePeerUrl(urlStr, opts);
  let host = url.hostname.toLowerCase();
  if (host.startsWith('[') && host.endsWith(']')) host = host.slice(1, -1);
  const answers = await resolver(host);
  if (!Array.isArray(answers) || answers.length === 0) {
    throw new PeerCardError('DNS_NO_RESULTS', `SSRF guard: no DNS answers for ${host}`);
  }
  for (const ip of answers) {
    if (isForbiddenAddress(ip)) {
      throw new PeerCardError('SSRF_FORBIDDEN_ADDRESS', `SSRF guard: ${host} resolves to forbidden address ${ip}`);
    }
  }
  return url;
}

export interface SafeFetchOptions extends ValidatePeerCardOptions {
  fetchImpl?: typeof fetch;
  resolver?: DnsResolver;
}

/**
 * Fetch a PeerCard endpoint fail-closed: validate URL, resolve DNS answers,
 * forbid redirects (`redirect: 'manual'` + reject any 3xx).
 */
export async function safePeerFetch(urlStr: string, opts: SafeFetchOptions): Promise<Response> {
  const fetchImpl = opts.fetchImpl ?? fetch;
  if (opts.resolver) {
    await resolveAndValidatePeerUrl(urlStr, opts.resolver, { allowDevLoopback: opts.allowDevLoopback });
  } else {
    validatePeerUrl(urlStr, { allowDevLoopback: opts.allowDevLoopback });
  }
  const res = await fetchImpl(urlStr, { method: 'GET', redirect: 'manual' });
  if (res.status >= 300 && res.status < 400) {
    throw new PeerCardError('REDIRECT_FORBIDDEN', `SSRF guard: redirect (${res.status}) is never followed`);
  }
  return res;
}

// ───────────────────────────── Ed25519 small-order points ─────────────────────────────

/** The 8 canonical small-order Ed25519 encodings (libsodium blocklist). */
export const SMALL_ORDER_ED25519 = new Set<string>([
  '0000000000000000000000000000000000000000000000000000000000000000',
  '0100000000000000000000000000000000000000000000000000000000000000',
  'e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800',
  '5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157',
  'ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f',
  'edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f',
  'eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f',
  'c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a',
  'c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa',
  '26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05',
]);

export function isSmallOrderEd25519Point(bytes: Uint8Array): boolean {
  if (bytes.length !== 32) return false;
  return SMALL_ORDER_ED25519.has(toHex(bytes));
}

// ───────────────────────────── PeerCard validation ─────────────────────────────

const STORAGE_BACKENDS = new Set(['neon', 'supabase', 'do', 'purecf']);

function isInt(v: unknown): v is number {
  return typeof v === 'number' && Number.isSafeInteger(v) && v >= 0;
}

function validateOperatorId(operatorId: unknown): asserts operatorId is string {
  if (typeof operatorId !== 'string' || operatorId.length === 0 || operatorId.length > 200) {
    throw new PeerCardError('INVALID_FIELD', 'operator_id must be a non-empty string');
  }
  const ed = /^ed25519:([0-9a-fA-F]{64})$/.exec(operatorId);
  if (ed) {
    const keyHex = ed[1]!.toLowerCase();
    if (SMALL_ORDER_ED25519.has(keyHex)) {
      throw new PeerCardError('SMALL_ORDER_KEY', 'operator_id is a small-order Ed25519 point');
    }
    return;
  }
  if (/^domain:[a-z0-9.-]+$/i.test(operatorId)) return;
  if (/^[a-z0-9-]+(\.[a-z0-9-]+)+$/i.test(operatorId)) return;
  throw new PeerCardError('INVALID_FIELD', `operator_id must be ed25519:<64hex>, domain:<fqdn> or an FQDN (got ${operatorId})`);
}

export function validateCapabilities(caps: unknown): string[] {
  if (!Array.isArray(caps)) throw new PeerCardError('INVALID_FIELD', 'capabilities must be an array');
  const out: string[] = [];
  const allowed = new Set<string>(PEER_ALLOWED_CAPABILITIES);
  const forbidden = new Set<string>(PEER_FORBIDDEN_CAPABILITIES);
  for (const c of caps) {
    if (typeof c !== 'string') throw new PeerCardError('INVALID_FIELD', 'capability must be a string');
    const norm = c.toLowerCase();
    if (forbidden.has(norm) || !allowed.has(norm)) {
      throw new PeerCardError(
        'FORBIDDEN_CAPABILITY',
        `capability "${c}" rejected: PeerCards are data-only (allowed: ${PEER_ALLOWED_CAPABILITIES.join(', ')})`,
      );
    }
    out.push(norm);
  }
  return out;
}

/** Structural validation of a PeerCard (synchronous). Signature checked separately. */
export function validatePeerCard(card: unknown, opts: ValidatePeerCardOptions): PeerCard {
  if (card === null || typeof card !== 'object') {
    throw new PeerCardError('INVALID_FIELD', 'PeerCard must be an object');
  }
  const c = card as Record<string, unknown>;
  if (!isHexOfLength(c.node_id, 32)) throw new PeerCardError('INVALID_FIELD', 'node_id must be 32-byte hex');
  const nodeHex = c.node_id.toLowerCase();
  if (SMALL_ORDER_ED25519.has(nodeHex)) {
    throw new PeerCardError('SMALL_ORDER_KEY', 'node_id is a small-order Ed25519 point');
  }
  if (typeof c.url !== 'string') throw new PeerCardError('INVALID_FIELD', 'url missing');
  validatePeerUrl(c.url, { allowDevLoopback: opts.allowDevLoopback });
  if (!isHexOfLength(c.genesis_hash, 32)) throw new PeerCardError('INVALID_FIELD', 'genesis_hash must be 32-byte hex');
  if (typeof c.chain_id !== 'string' || c.chain_id.length === 0) {
    throw new PeerCardError('INVALID_FIELD', 'chain_id missing');
  }
  validateOperatorId(c.operator_id);
  if (c.operator_tag !== undefined && (typeof c.operator_tag !== 'string' || c.operator_tag.length > 64)) {
    throw new PeerCardError('INVALID_FIELD', 'operator_tag must be <= 64 chars');
  }
  if (typeof c.storage_backend !== 'string' || !STORAGE_BACKENDS.has(c.storage_backend)) {
    throw new PeerCardError('INVALID_FIELD', 'storage_backend must be neon|supabase|do|purecf');
  }
  const capabilities = validateCapabilities(c.capabilities);
  if (!isInt(c.height) || !isInt(c.finalized_height)) {
    throw new PeerCardError('INVALID_FIELD', 'height/finalized_height must be non-negative integers');
  }
  if (!isHexOfLength(c.head_root, 32)) throw new PeerCardError('INVALID_FIELD', 'head_root must be 32-byte hex');
  if (!isHexOfLength(c.checkpoint_hash, 32)) {
    throw new PeerCardError('INVALID_FIELD', 'checkpoint_hash must be 32-byte hex');
  }
  if (!isInt(c.ts) || !isInt(c.valid_until)) {
    throw new PeerCardError('INVALID_FIELD', 'ts/valid_until must be unix seconds');
  }
  if (!isHexOfLength(c.sig, 64)) throw new PeerCardError('INVALID_FIELD', 'sig must be 64-byte hex');
  // Phase 7 Wave 2 additive fields (covered automatically by the signature because
  // `peerCardSigningBytes` is canonical JSON of every field except `sig`).
  if (c.pvk_sha256 !== undefined && !isHexOfLength(c.pvk_sha256, 32)) {
    throw new PeerCardError('INVALID_FIELD', 'pvk_sha256 must be 32-byte hex (64 chars)');
  }
  let soloAdmission: PeerSoloAdmission | undefined;
  if (c.solo_admission !== undefined) {
    const s = c.solo_admission as Record<string, unknown> | null;
    if (s === null || typeof s !== 'object' || Array.isArray(s)) {
      throw new PeerCardError('INVALID_FIELD', 'solo_admission must be an object');
    }
    if (typeof s.enabled !== 'boolean') {
      throw new PeerCardError('INVALID_FIELD', 'solo_admission.enabled must be a boolean');
    }
    if (typeof s.req_per_day !== 'number' || !Number.isSafeInteger(s.req_per_day) || s.req_per_day < 0 || s.req_per_day > SOLO_REQ_CAP) {
      throw new PeerCardError(
        'INVALID_FIELD',
        `solo_admission.req_per_day must be an integer in [0, ${SOLO_REQ_CAP}] (fail-closed)`,
      );
    }
    if (
      typeof s.max_clients !== 'number' ||
      !Number.isSafeInteger(s.max_clients) ||
      s.max_clients < 1 ||
      s.max_clients > SOLO_MAX_CLIENTS_HARD
    ) {
      throw new PeerCardError('INVALID_FIELD', `solo_admission.max_clients must be an integer in [1, ${SOLO_MAX_CLIENTS_HARD}]`);
    }
    if (
      typeof s.min_interval_s !== 'number' ||
      !Number.isSafeInteger(s.min_interval_s) ||
      s.min_interval_s < SOLO_MIN_INTERVAL_S ||
      s.min_interval_s > SOLO_MAX_INTERVAL_S
    ) {
      throw new PeerCardError(
        'INVALID_FIELD',
        `solo_admission.min_interval_s must be an integer in [${SOLO_MIN_INTERVAL_S}, ${SOLO_MAX_INTERVAL_S}]`,
      );
    }
    soloAdmission = {
      enabled: s.enabled,
      req_per_day: s.req_per_day,
      max_clients: s.max_clients,
      min_interval_s: s.min_interval_s,
    };
  }

  if (c.chain_id !== opts.chainId) {
    throw new PeerCardError('WRONG_CHAIN', `chain_id ${c.chain_id} does not match ${opts.chainId}`);
  }
  if (c.genesis_hash.toLowerCase() !== opts.genesisHash.toLowerCase()) {
    throw new PeerCardError('WRONG_CHAIN', 'genesis_hash does not match local genesis');
  }
  if (opts.expectedNetworkId !== undefined) {
    if (c.network_id !== opts.expectedNetworkId) {
      throw new PeerCardError('WRONG_NETWORK', `network_id ${String(c.network_id)} does not match ${opts.expectedNetworkId}`);
    }
  } else if (c.network_id !== undefined && !isInt(c.network_id)) {
    throw new PeerCardError('INVALID_FIELD', 'network_id must be an integer');
  }

  if (c.valid_until <= c.ts) throw new PeerCardError('INVALID_FIELD', 'valid_until must be > ts');
  if (c.valid_until - c.ts > PEER_CARD_MAX_TTL_SECONDS) {
    throw new PeerCardError('TTL_TOO_LONG', `PeerCard TTL ${c.valid_until - c.ts}s exceeds ${PEER_CARD_MAX_TTL_SECONDS}s`);
  }
  if (opts.now > c.valid_until) {
    throw new PeerCardError('EXPIRED', `PeerCard expired at ${c.valid_until} (now ${opts.now})`);
  }
  if (c.ts > opts.now + PEER_CARD_MAX_FUTURE_SKEW_SECONDS) {
    throw new PeerCardError('FUTURE_CARD', `PeerCard ts ${c.ts} is in the future`);
  }
  if (c.height < c.finalized_height) {
    throw new PeerCardError('INVALID_FIELD', 'height cannot be below finalized_height');
  }
  const maxDelta = opts.maxHeightDelta ?? 64;
  if (c.height - c.finalized_height > maxDelta) {
    throw new PeerCardError('HEIGHT_GAP', `height gap ${c.height - c.finalized_height} exceeds ${maxDelta}`);
  }
  if (opts.verifiedOperators) {
    const set = opts.verifiedOperators instanceof Set ? opts.verifiedOperators : new Set(opts.verifiedOperators);
    if (!set.has(c.operator_id)) {
      throw new PeerCardError('UNVERIFIED_OPERATOR', `operator ${c.operator_id} is not in the verified registry`);
    }
  }
  return {
    node_id: nodeHex,
    url: c.url,
    genesis_hash: c.genesis_hash.toLowerCase(),
    chain_id: c.chain_id,
    ...(c.network_id !== undefined ? { network_id: c.network_id as number } : {}),
    operator_id: c.operator_id,
    ...(c.operator_tag !== undefined ? { operator_tag: c.operator_tag as string } : {}),
    storage_backend: c.storage_backend as PeerCard['storage_backend'],
    capabilities,
    height: c.height,
    finalized_height: c.finalized_height,
    head_root: c.head_root.toLowerCase(),
    checkpoint_hash: c.checkpoint_hash.toLowerCase(),
    ...(c.pvk_sha256 !== undefined ? { pvk_sha256: (c.pvk_sha256 as string).toLowerCase() } : {}),
    ...(soloAdmission !== undefined ? { solo_admission: soloAdmission } : {}),
    ts: c.ts,
    valid_until: c.valid_until,
    sig: c.sig.toLowerCase(),
  };
}

/** Canonical bytes that `node_id` signs: canonical JSON without the `sig` field. */
export function peerCardSigningBytes(card: Record<string, unknown>): Uint8Array {
  const { sig: _sig, ...unsigned } = card;
  return utf8Encode(canonicalJson(unsigned));
}

/** Verify the Ed25519 signature with WebCrypto (spec Ed25519 verify). */
export async function verifyPeerCardSignature(card: PeerCard): Promise<boolean> {
  const keyBytes = fromHex(card.node_id);
  if (isSmallOrderEd25519Point(keyBytes)) return false;
  try {
    const key = await crypto.subtle.importKey('raw', keyBytes, { name: 'Ed25519' }, false, ['verify']);
    const ok = await crypto.subtle.verify({ name: 'Ed25519' }, key, fromHex(card.sig), peerCardSigningBytes(card as unknown as Record<string, unknown>));
    return ok === true;
  } catch {
    return false;
  }
}

export async function validatePeerCardWithSignature(card: unknown, opts: ValidatePeerCardOptions): Promise<PeerCard> {
  const valid = validatePeerCard(card, opts);
  const ok = await verifyPeerCardSignature(valid);
  if (!ok) throw new PeerCardError('BAD_SIGNATURE', 'PeerCard Ed25519 signature is invalid');
  return valid;
}

export interface PeerQuorum {
  finalized_height: number;
  finalized_hash: string;
  checkpoint_hash: string;
  operators: string[];
  nodes: string[];
  cards: PeerCard[];
}

/**
 * Anti-Sybil quorum: `K=3` distinct nodes from `>=2` distinct verified
 * operators must agree on `(finalized_height, checkpoint_hash)`.
 */
export function verifyPeerQuorum(cards: unknown[], opts: ValidatePeerCardOptions): PeerQuorum {
  if (!Array.isArray(cards) || cards.length < PEER_QUORUM_K) {
    throw new PeerCardError('INSUFFICIENT_CARDS', `need at least ${PEER_QUORUM_K} PeerCards, got ${Array.isArray(cards) ? cards.length : 0}`);
  }
  if (opts.verifiedOperators) {
    const set = opts.verifiedOperators instanceof Set ? opts.verifiedOperators : new Set(opts.verifiedOperators);
    if (set.size < PEER_QUORUM_MIN_OPERATORS) {
      throw new PeerCardError('INSUFFICIENT_OPERATORS', `fail-closed: only ${set.size} verified operator(s) in registry (need >= ${PEER_QUORUM_MIN_OPERATORS})`);
    }
  }
  // Validate every card; invalid cards are rejected fail-closed (never silently skipped).
  const byNode = new Map<string, PeerCard>();
  for (const raw of cards) {
    const card = validatePeerCard(raw, opts);
    if (!byNode.has(card.node_id)) byNode.set(card.node_id, card);
  }
  const distinctOperatorsInCards = new Set([...byNode.values()].map((c) => c.operator_id));
  if (distinctOperatorsInCards.size < PEER_QUORUM_MIN_OPERATORS) {
    throw new PeerCardError('SYBIL_SINGLE_OPERATOR', `single-operator Sybil rejected: ${byNode.size} cards share ${distinctOperatorsInCards.size} operator_id`);
  }
  // Group by finalized checkpoint.
  const groups = new Map<string, PeerCard[]>();
  for (const card of byNode.values()) {
    const key = `${card.finalized_height}:${card.checkpoint_hash}`;
    const g = groups.get(key) ?? [];
    g.push(card);
    groups.set(key, g);
  }
  for (const group of groups.values()) {
    const operators = [...new Set(group.map((c) => c.operator_id))];
    if (group.length >= PEER_QUORUM_K && operators.length >= PEER_QUORUM_MIN_OPERATORS) {
      const first = group[0]!;
      return {
        finalized_height: first.finalized_height,
        finalized_hash: first.head_root,
        checkpoint_hash: first.checkpoint_hash,
        operators,
        nodes: group.map((c) => c.node_id),
        cards: group,
      };
    }
  }
  throw new PeerCardError(
    'QUORUM_MISMATCH',
    `no finalized checkpoint has ${PEER_QUORUM_K} agreeing cards from >= ${PEER_QUORUM_MIN_OPERATORS} distinct operators`,
  );
}
