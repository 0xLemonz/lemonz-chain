/**
 * Versioned cache keys for Halo2 SRS parameters and verifying keys (VKs).
 *
 * Whenever the circuit definition changes (including `CIRCUIT_VERSION` bumps), cached
 * SRS/VK artifacts from older versions must never be reused: a stale v1 VK would accept
 * proofs produced under the old circuit that did NOT constrain `cv = [v]·V + [rcv]·R`.
 *
 * Phase F (in-circuit Pedersen `cv` ECC constraint, `CIRCUIT_VERSION = 2`) bumps the
 * SRS/VK cache tag from v1 to v2. The service worker shell cache is bumped alongside it
 * (`lec-wallet-shell-v2`) so a stale cached WASM bundle cannot survive the upgrade.
 */
export const SRS_VK_CACHE_VERSION = 2;
export const PROVING_CACHE_PREFIX = 'lec-proving';
export const SRS_CACHE_KEY_PREFIX = `${PROVING_CACHE_PREFIX}-srs-v${SRS_VK_CACHE_VERSION}`;
export const VK_CACHE_KEY_PREFIX = `${PROVING_CACHE_PREFIX}-vk-v${SRS_VK_CACHE_VERSION}`;

/** Circuit names whose parameters/VKs are cached client-side. */
export type CachedCircuitName = 'action_bundle_2_v1' | 'action_bundle_8_v1';

/** Versioned SRS parameter cache key for one circuit at degree log `k`. */
export function srsCacheKey(circuit: CachedCircuitName, k: number): string {
  return `${SRS_CACHE_KEY_PREFIX}-${circuit}-k${k}`;
}

/** Versioned verifying-key cache key for one circuit and VK digest (hex). */
export function vkCacheKey(circuit: CachedCircuitName, vkIdHex: string): string {
  return `${VK_CACHE_KEY_PREFIX}-${circuit}-${vkIdHex.toLowerCase()}`;
}

/**
 * Extract the cache version tag from a proving cache key, or `null` when the key is not
 * a versioned proving cache key. Used by storage adapters to evict stale v1 entries.
 */
export function parseProvingCacheVersion(key: string): number | null {
  const m = /^lec-proving-(?:srs|vk)-v(\d+)-/.exec(key);
  const raw = m?.[1];
  if (!raw) return null;
  const v = Number.parseInt(raw, 10);
  return Number.isFinite(v) ? v : null;
}

/** True when a cached key belongs to an older SRS/VK version and must be evicted. */
export function isStaleProvingCacheKey(key: string): boolean {
  const v = parseProvingCacheVersion(key);
  return v !== null && v < SRS_VK_CACHE_VERSION;
}
