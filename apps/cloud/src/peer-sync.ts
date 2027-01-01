/**
 * Phase 22A — node-to-node automatic peer sync primitives (`lec-node` ↔ `lec-edge`).
 *
 * The syncing node's `ChainDO.alarm()` pulls blocks from healthy peers discovered via
 * `BOOTSTRAP_PEERS` / `PEER_SYNC_URLS` (comma-separated https origins), the optional
 * `PEERS_REGISTRY_URL` self-signed PeerCard registry, and its own stored peer cards.
 * This module holds the *stateless* half: URL/SSRF guards, registry parsing, peer
 * probe validation and bounded JSON fetch. The stateful half (scheduling, block
 * download, full fail-closed verification via `syncBranch`/`admitBlock`, status row)
 * lives in `chain-do.ts`.
 *
 * Security posture:
 *  - every peer origin is https-only, bare origin (no path/query/userinfo), DNS host
 *    (IP literals rejected), no loopback/private/link-local/CGNAT/internal suffix and
 *    (Phase 22A) strictly `https://*.workers.dev`;
 *  - redirects are never followed (`redirect: 'manual'`; any 3xx is a failure);
 *  - every response is read with a hard byte cap and a hard timeout;
 *  - nothing a peer says is trusted: chain/genesis/network/pvk must match local state
 *    and every block is re-validated through the real admission path.
 */

import { validatePeerCardWithSignature, type PeerCard } from './peer-card';
import { assertAllowedPeerOrigin, assertAllowedRegistryUrl } from './peer-selector';

// ───────────────────────────── Bounds ─────────────────────────────

/** Default sync attempt interval (seconds) inside the 60 s alarm loop. */
export const PEER_SYNC_DEFAULT_INTERVAL_S = 300;
export const PEER_SYNC_MIN_INTERVAL_S = 60;
export const PEER_SYNC_MAX_INTERVAL_S = 3600;
/** Hard cap for error backoff (seconds): interval × 2^failures, capped here. */
export const PEER_SYNC_MAX_BACKOFF_S = 900;
/** Default/max new blocks applied per alarm tick (Cloudflare Free CPU budget). */
export const PEER_SYNC_DEFAULT_BLOCKS_PER_TICK = 5;
export const PEER_SYNC_MAX_BLOCKS_PER_TICK = 5;
/** Max peer candidates probed per attempt. */
export const PEER_SYNC_MAX_CANDIDATES = 8;
export const PEER_SYNC_PROBE_TIMEOUT_MS = 4000;
export const PEER_SYNC_EXPORT_TIMEOUT_MS = 8000;
export const PEER_SYNC_REGISTRY_TIMEOUT_MS = 4000;
export const PEER_SYNC_STATUS_MAX_BYTES = 64 * 1024;
export const PEER_SYNC_REGISTRY_MAX_BYTES = 64 * 1024;
/** Max blocks returned by one `GET /v1/sync/blocks` page. */
export const PEER_SYNC_EXPORT_MAX_BLOCKS = 64;
export const PEER_SYNC_EXPORT_MAX_BYTES = 4 * 1024 * 1024;
/** Max full-branch reorg depth accepted by the auto-sync path. */
export const PEER_SYNC_MAX_FULL_BRANCH_BLOCKS = 2048;

export type PeerSyncStateName = 'disabled' | 'synced' | 'syncing' | 'behind' | 'error';

// ───────────────────────────── URL / SSRF guards ─────────────────────────────

/**
 * Phase 22A — sync peer origin guard: the same https + anti-SSRF checks as the
 * miner's `assertAllowedPeerOrigin` PLUS a strict `https://*.workers.dev` host
 * requirement (the brief's Phase 22A constraint). Returns the normalized URL.
 */
export function assertAllowedSyncPeerOrigin(raw: string): URL {
  const trimmed = raw.trim();
  const u = assertAllowedPeerOrigin(trimmed);
  const host = u.hostname.toLowerCase().replace(/\.$/, '');
  if (!host.endsWith('.workers.dev') || host === 'workers.dev') {
    throw new Error('peer sync origin must be an https://*.workers.dev host');
  }
  return new URL(u.origin);
}

export interface SyncPeerUrlResolution {
  urls: string[];
  rejected: Array<{ url: string; reason: string }>;
}

/** Parse one or more comma-separated peer lists (`BOOTSTRAP_PEERS` / `PEER_SYNC_URLS`). */
export function parsePeerSyncUrls(...raws: Array<string | undefined | null>): SyncPeerUrlResolution {
  const urls: string[] = [];
  const rejected: Array<{ url: string; reason: string }> = [];
  const seen = new Set<string>();
  for (const raw of raws) {
    if (typeof raw !== 'string') continue;
    for (const part of raw.split(',')) {
      const value = part.trim();
      if (value === '') continue;
      try {
        const u = assertAllowedSyncPeerOrigin(value);
        const origin = u.origin;
        if (!seen.has(origin)) {
          seen.add(origin);
          urls.push(origin);
        }
      } catch (err) {
        rejected.push({ url: value.slice(0, 160), reason: err instanceof Error ? err.message : String(err) });
      }
    }
  }
  return { urls, rejected };
}

export function normalizeOrigin(raw: string | undefined | null): string | null {
  if (typeof raw !== 'string' || raw.trim() === '') return null;
  try {
    return new URL(raw.trim()).origin;
  } catch {
    return null;
  }
}

// ───────────────────────────── Env parsing ─────────────────────────────

export function parsePeerSyncIntervalEnv(raw: string | undefined): number {
  const n = raw === undefined ? NaN : Number(raw.trim());
  if (!Number.isFinite(n)) return PEER_SYNC_DEFAULT_INTERVAL_S;
  return Math.max(PEER_SYNC_MIN_INTERVAL_S, Math.min(PEER_SYNC_MAX_INTERVAL_S, Math.floor(n)));
}

export function parsePeerSyncBlocksPerTickEnv(raw: string | undefined): number {
  const n = raw === undefined ? NaN : Number(raw.trim());
  if (!Number.isFinite(n)) return PEER_SYNC_DEFAULT_BLOCKS_PER_TICK;
  return Math.max(1, Math.min(PEER_SYNC_MAX_BLOCKS_PER_TICK, Math.floor(n)));
}

// ───────────────────────────── Peer status probe ─────────────────────────────

export interface LocalChainIdentity {
  chain_id: string;
  network_id: number;
  genesis_hash: string;
  pvk_sha256?: string;
}

export interface PeerStatusInfo {
  height: number;
  finalized_height: number;
}

export type PeerStatusParse = { ok: true; info: PeerStatusInfo } | { ok: false; reason: string };

/** Validate a peer `GET /v1/status` body against the local chain identity. */
export function parsePeerSyncStatus(body: unknown, local: LocalChainIdentity): PeerStatusParse {
  if (body === null || typeof body !== 'object' || Array.isArray(body)) {
    return { ok: false, reason: 'status body is not a JSON object' };
  }
  const b = body as Record<string, unknown>;
  if (b.ok !== true) return { ok: false, reason: 'peer status ok != true' };
  if (b.chain_id !== local.chain_id) return { ok: false, reason: `chain_id mismatch (${String(b.chain_id)})` };
  if (Number(b.network_id) !== local.network_id) return { ok: false, reason: `network_id mismatch (${String(b.network_id)})` };
  if (
    typeof b.genesis_hash !== 'string' ||
    b.genesis_hash.toLowerCase() !== local.genesis_hash.toLowerCase()
  ) {
    return { ok: false, reason: 'genesis_hash mismatch' };
  }
  if (
    local.pvk_sha256 &&
    typeof b.pvk_sha256 === 'string' &&
    b.pvk_sha256.toLowerCase() !== local.pvk_sha256.toLowerCase()
  ) {
    return { ok: false, reason: 'pvk_sha256 mismatch' };
  }
  const height = b.height;
  const finalized = b.finalized_height;
  if (typeof height !== 'number' || !Number.isSafeInteger(height) || height < 0) {
    return { ok: false, reason: 'invalid height' };
  }
  if (typeof finalized !== 'number' || !Number.isSafeInteger(finalized) || finalized < 0) {
    return { ok: false, reason: 'invalid finalized_height' };
  }
  return { ok: true, info: { height, finalized_height: finalized } };
}

// ───────────────────────────── Registry card discovery ─────────────────────────────

/** Normalize a registry body (array or `{ cards: [...] }`) into a card array. */
export function extractRegistryCards(body: unknown): unknown[] {
  if (Array.isArray(body)) return body;
  if (body !== null && typeof body === 'object') {
    const cards = (body as { cards?: unknown }).cards;
    if (Array.isArray(cards)) return cards;
  }
  return [];
}

export interface DiscoveredPeerCard {
  url: string;
  nodeId: string;
  height: number;
  finalized_height: number;
}

export type RegistryCardResolution =
  | { ok: true; card: DiscoveredPeerCard }
  | { ok: false; reason: string };

/**
 * Validate one registry/stored PeerCard (full Ed25519 self-signature, expiry, chain
 * pins) and extract its SSRF-guarded sync origin.
 */
export async function resolveSyncPeerCard(
  raw: unknown,
  opts: { nowSec: number; local: LocalChainIdentity },
): Promise<RegistryCardResolution> {
  try {
    const card: PeerCard = await validatePeerCardWithSignature(raw, {
      now: opts.nowSec,
      genesisHash: opts.local.genesis_hash,
      chainId: opts.local.chain_id,
      expectedNetworkId: opts.local.network_id,
    });
    if (opts.local.pvk_sha256 && (!card.pvk_sha256 || card.pvk_sha256.toLowerCase() !== opts.local.pvk_sha256.toLowerCase())) {
      return { ok: false, reason: 'card pvk_sha256 missing or mismatch' };
    }
    const origin = assertAllowedSyncPeerOrigin(card.url);
    return {
      ok: true,
      card: {
        url: origin.origin,
        nodeId: card.node_id.toLowerCase(),
        height: card.height,
        finalized_height: card.finalized_height,
      },
    };
  } catch (err) {
    return { ok: false, reason: err instanceof Error ? err.message : String(err) };
  }
}

export function isRegistryUrlUsable(raw: string | undefined | null): { ok: boolean; url: string | null; reason?: string } {
  if (typeof raw !== 'string' || raw.trim() === '') return { ok: false, url: null };
  try {
    const u = assertAllowedRegistryUrl(raw.trim());
    return { ok: true, url: u.toString() };
  } catch (err) {
    return { ok: false, url: null, reason: err instanceof Error ? err.message : String(err) };
  }
}

// ───────────────────────────── Peer selection ─────────────────────────────

export interface SyncPeerCandidate {
  url: string;
  height: number;
  finalized_height: number;
}

/** Highest chain wins; tie ⇒ higher finalized height; tie ⇒ lexicographically lowest URL. */
export function chooseBestSyncPeer<T extends SyncPeerCandidate>(peers: readonly T[]): T | null {
  if (peers.length === 0) return null;
  const sorted = [...peers].sort((a, b) => {
    if (b.height !== a.height) return b.height - a.height;
    if (b.finalized_height !== a.finalized_height) return b.finalized_height - a.finalized_height;
    return a.url < b.url ? -1 : a.url > b.url ? 1 : 0;
  });
  return sorted[0] ?? null;
}

// ───────────────────────────── Bounded JSON fetch ─────────────────────────────

export type FetchImpl = (input: string, init?: RequestInit) => Promise<Response>;

export interface BoundedJsonResult {
  ok: boolean;
  status: number;
  body?: unknown;
  error?: string;
}

async function readTextCapped(res: Response, maxBytes: number): Promise<string> {
  const body = res.body as { getReader?: () => ReadableStreamDefaultReader<Uint8Array> } | null;
  const reader = body && typeof body.getReader === 'function' ? body.getReader() : null;
  if (!reader) {
    const text = await res.text();
    if (text.length > maxBytes) throw new Error(`response exceeds ${maxBytes} B`);
    return text;
  }
  const chunks: Uint8Array[] = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    if (value) {
      total += value.byteLength;
      if (total > maxBytes) {
        try {
          await reader.cancel();
        } catch {
          /* best-effort cancel */
        }
        throw new Error(`response exceeds ${maxBytes} B`);
      }
      chunks.push(value);
    }
  }
  const out = new Uint8Array(total);
  let off = 0;
  for (const c of chunks) {
    out.set(c, off);
    off += c.byteLength;
  }
  return new TextDecoder().decode(out);
}

/**
 * GET a JSON document with a hard timeout, no redirects, no credentials and a hard
 * response-size cap. Never throws: all failures come back as `{ ok: false, error }`.
 */
export async function fetchJsonBounded(
  fetchImpl: FetchImpl,
  url: string,
  opts: { timeoutMs: number; maxBytes: number },
): Promise<BoundedJsonResult> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    const signal =
      typeof AbortSignal !== 'undefined' && typeof AbortSignal.timeout === 'function'
        ? AbortSignal.timeout(opts.timeoutMs)
        : undefined;
    const timeout = new Promise<never>((_, reject) => {
      timer = setTimeout(() => reject(new Error(`timeout after ${opts.timeoutMs} ms`)), opts.timeoutMs);
    });
    const init: RequestInit = {
      method: 'GET',
      redirect: 'manual',
      credentials: 'omit',
      headers: { accept: 'application/json' },
    };
    if (signal) (init as { signal?: AbortSignal }).signal = signal;
    const res = await Promise.race([fetchImpl(url, init), timeout]);
    if (res.type === 'opaqueredirect' || (res.status >= 300 && res.status < 400)) {
      try {
        await res.body?.cancel?.();
      } catch {
        /* ignore */
      }
      return { ok: false, status: res.status, error: `redirect rejected (HTTP ${res.status})` };
    }
    const text = await Promise.race([readTextCapped(res, opts.maxBytes), timeout]);
    if (res.status !== 200) return { ok: false, status: res.status, error: `HTTP ${res.status}` };
    let body: unknown;
    try {
      body = JSON.parse(text);
    } catch {
      return { ok: false, status: res.status, error: 'invalid JSON' };
    }
    return { ok: true, status: res.status, body };
  } catch (err) {
    return { ok: false, status: 0, error: err instanceof Error ? err.message : String(err) };
  } finally {
    if (timer !== undefined) clearTimeout(timer);
  }
}
