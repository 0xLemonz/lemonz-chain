import { describe, expect, it } from 'vitest';
import { Blake3Hasher, blake3, blake3Hex, parseQuotaHeader, parseLoadHeaders, deriveLoadLevelFromQuota } from '@lec/core';

/**
 * Vectors from the Rust `blake3` crate (1.8.9) over `input[i] = i % 251`,
 * shared with `apps/cloud/tests/blake3.test.ts` — the browser WebWorker miner
 * uses this exact pure-TS implementation (LEC_LPOW_V1, no SHA-256 fallback).
 */
const VECTORS: Array<[number, string]> = [
  [0, 'af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262'],
  [1, '2d3adedff11b61f14c886e35afa036736dcd87a74d27b5c1510225d0f592e213'],
  [63, 'e9bc37a594daad83be9470df7f7b3798297c3d834ce80ba85d6e207627b7db7b'],
  [64, '4eed7141ea4a5cd4b788606bd23f46e212af9cacebacdc7d1f4c6dc7f2511b98'],
  [1024, '42214739f095a406f3fc83deb889744ac00df831c10daa55189b5d121c855af7'],
  [1025, 'd00278ae47eb27b34faecf67b4fe263f82d5412916c1ffd97c8cb7fb814b8444'],
  [2048, 'e776b6028c7cd22a4d0ba182a8bf62205d2ef576467e838ed6f2529b85fba24a'],
  [3072, 'b98cb0ff3623be03326b373de6b9095218513e64f1ee2edd2525c7ad1e5cffd2'],
  [4096, '015094013f57a5277b59d8475c0501042c0b642e531b0a1c8f58d2163229e969'],
  [65536, '68d647e619a930e7b1082f74f334b0c65a315725569bdc123f0ee11881717bfe'],
];

function pattern(n: number): Uint8Array {
  const out = new Uint8Array(n);
  for (let i = 0; i < n; i++) out[i] = i % 251;
  return out;
}

describe('@lec/core BLAKE3 (browser miner PoW hash)', () => {
  it('matches every Rust-crate vector including chunk and tree boundaries', () => {
    for (const [len, expected] of VECTORS) {
      expect(blake3Hex(pattern(len)), `len=${len}`).toBe(expected);
    }
  });

  it('domain tag "LEC_LPOW_V1" and clone() incremental hashing match', () => {
    expect(blake3Hex(new TextEncoder().encode('LEC_LPOW_V1'))).toBe('8fd2bcdac554a4e99ae63eeb53ea95d16064b8c7297213f08829091f21bb8e09');
    const prefix = pattern(370);
    const suffix = new Uint8Array([1, 2, 3, 4, 5, 6, 7, 8]);
    const base = new Blake3Hasher().update(prefix);
    const a = base.clone().update(suffix).finalize(32);
    const combined = new Uint8Array(prefix.length + suffix.length);
    combined.set(prefix, 0);
    combined.set(suffix, prefix.length);
    expect(Array.from(a)).toEqual(Array.from(blake3(combined)));
  });
});

describe('@lec/core load-header — Phase 7 solo field', () => {
  it('parseQuotaHeader keeps the legacy shape and parses solo when present', () => {
    expect(parseQuotaHeader('read=5;write=0;req=10;reset=1')).toEqual({ read: 5, write: 0, req: 10, reset: 1 });
    expect(parseQuotaHeader('read=5;write=0;req=10;solo=42;reset=1')).toEqual({
      read: 5,
      write: 0,
      req: 10,
      solo: 42,
      reset: 1,
    });
    // Agent #632: overshoot percentages up to 999 are still parsed (never silently dropped).
    expect(parseQuotaHeader('read=5;write=0;req=10;solo=101;reset=1')).toEqual({
      read: 5,
      write: 0,
      req: 10,
      solo: 101,
      reset: 1,
    });
    expect(parseQuotaHeader('read=5;write=0;req=10;solo=1000;reset=1')).toBeNull();
    expect(parseQuotaHeader('garbage')).toBeNull();
  });

  it('deriveLoadLevelFromQuota excludes solo from the max (P0-1: solo is /v1/work-only budget)', () => {
    // solo is the percentage of the 6,500/day SOLO_REQ_CAP, not account-wide load.
    expect(deriveLoadLevelFromQuota({ read: 4, write: 3, req: 32, solo: 70, reset: 1 })).toBe('ok');
    expect(deriveLoadLevelFromQuota({ read: 4, write: 3, req: 32, solo: 90, reset: 1 })).toBe('ok');
    expect(deriveLoadLevelFromQuota({ read: 4, write: 3, req: 32, solo: 99, reset: 1 })).toBe('ok');
    // read/write/req still drive the thresholds.
    expect(deriveLoadLevelFromQuota({ read: 65, write: 0, req: 0, solo: 1, reset: 1 })).toBe('warn');
    expect(deriveLoadLevelFromQuota({ read: 4, write: 3, req: 90, solo: 1, reset: 1 })).toBe('limit');
    expect(deriveLoadLevelFromQuota({ read: 90, write: 0, req: 0, solo: 1, reset: 1 })).toBe('limit');
    expect(deriveLoadLevelFromQuota({ read: 4, write: 3, req: 32, solo: 90, reset: 1 })).toBe('ok');
    expect(deriveLoadLevelFromQuota({ read: 1, write: 1, req: 1, reset: 1 })).toBe('ok');
    // parseLoadHeaders keeps solo= visible while deriving `ok` from read/write/req + X-LEC-Load.
    const h = parseLoadHeaders({ 'x-lec-load': 'ok', 'x-lec-quota': 'read=4;write=3;req=32;solo=90;reset=1' });
    expect(h.level).toBe('ok');
    expect(h.quota?.solo).toBe(90);
    // X-LEC-Load: ok can never mask a hot read/req quota.
    expect(parseLoadHeaders({ 'x-lec-load': 'ok', 'x-lec-quota': 'read=90;write=3;req=32;solo=10;reset=1' }).level).toBe('limit');
  });
});
