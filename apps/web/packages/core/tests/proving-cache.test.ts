import { describe, expect, it } from 'vitest';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import {
  SRS_VK_CACHE_VERSION,
  SRS_CACHE_KEY_PREFIX,
  VK_CACHE_KEY_PREFIX,
  srsCacheKey,
  vkCacheKey,
  parseProvingCacheVersion,
  isStaleProvingCacheKey,
} from '../src/proving-cache';

describe('SRS/VK proving cache versioning (Phase F, CIRCUIT_VERSION = 2)', () => {
  it('bumps the SRS/VK cache version tag to v2 (in-circuit Pedersen cv)', () => {
    expect(SRS_VK_CACHE_VERSION).toBe(2);
    expect(SRS_CACHE_KEY_PREFIX).toBe('lec-proving-srs-v2');
    expect(VK_CACHE_KEY_PREFIX).toBe('lec-proving-vk-v2');
    expect(srsCacheKey('action_bundle_2_v1', 13)).toBe('lec-proving-srs-v2-action_bundle_2_v1-k13');
    expect(srsCacheKey('action_bundle_8_v1', 15)).toBe('lec-proving-srs-v2-action_bundle_8_v1-k15');
    expect(vkCacheKey('action_bundle_2_v1', 'AABB')).toBe('lec-proving-vk-v2-action_bundle_2_v1-aabb');
  });

  it('detects stale v1 proving cache entries for eviction', () => {
    expect(parseProvingCacheVersion('lec-proving-srs-v1-action_bundle_2_v1-k13')).toBe(1);
    expect(parseProvingCacheVersion('lec-proving-vk-v2-action_bundle_8_v1-abcd')).toBe(2);
    expect(parseProvingCacheVersion('lec-wallet-shell-v1')).toBeNull();
    expect(isStaleProvingCacheKey('lec-proving-srs-v1-action_bundle_2_v1-k13')).toBe(true);
    expect(isStaleProvingCacheKey('lec-proving-vk-v1-action_bundle_2_v1-abcd')).toBe(true);
    expect(isStaleProvingCacheKey(srsCacheKey('action_bundle_2_v1', 13))).toBe(false);
    expect(isStaleProvingCacheKey(vkCacheKey('action_bundle_8_v1', '00ff'))).toBe(false);
  });

  it('bumps the wallet service-worker shell cache to v2 and keeps COOP/COEP headers', () => {
    const swPath = fileURLToPath(new URL('../../../apps/wallet-pwa/public/sw.js', import.meta.url));
    const sw = readFileSync(swPath, 'utf8');
    expect(sw).toContain("const CACHE = 'lec-wallet-shell-v2';");
    expect(sw).not.toContain('lec-wallet-shell-v1');
    const headersPath = fileURLToPath(
      new URL('../../../apps/wallet-pwa/public/_headers', import.meta.url),
    );
    const headers = readFileSync(headersPath, 'utf8');
    expect(headers).toContain('Cross-Origin-Opener-Policy: same-origin');
    expect(headers).toContain('Cross-Origin-Embedder-Policy: require-corp');
  });
});
