import { describe, expect, it } from 'vitest';
import { Blake3Hasher, blake3, blake3Hex } from '../src/blake3';
import { toHex } from '../src/crypto';

/**
 * Vectors generated with the Rust `blake3` crate (1.8.9, `pure` backend) over the
 * classic pattern `input[i] = i % 251`, covering chunk boundaries (1,023/1,024/1,025)
 * and multi-chunk trees (2,048 / 3,072 / 4,096 / 65,536).
 */
const VECTORS: Array<[number, string]> = [
  [0, 'af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262'],
  [1, '2d3adedff11b61f14c886e35afa036736dcd87a74d27b5c1510225d0f592e213'],
  [2, '7b7015bb92cf0b318037702a6cdd81dee41224f734684c2c122cd6359cb1ee63'],
  [3, 'e1be4d7a8ab5560aa4199eea339849ba8e293d55ca0a81006726d184519e647f'],
  [63, 'e9bc37a594daad83be9470df7f7b3798297c3d834ce80ba85d6e207627b7db7b'],
  [64, '4eed7141ea4a5cd4b788606bd23f46e212af9cacebacdc7d1f4c6dc7f2511b98'],
  [65, 'de1e5fa0be70df6d2be8fffd0e99ceaa8eb6e8c93a63f2d8d1c30ecb6b263dee'],
  [127, 'd81293fda863f008c09e92fc382a81f5a0b4a1251cba1634016a0f86a6bd640d'],
  [128, 'f17e570564b26578c33bb7f44643f539624b05df1a76c81f30acd548c44b45ef'],
  [129, '683aaae9f3c5ba37eaaf072aed0f9e30bac0865137bae68b1fde4ca2aebdcb12'],
  [1023, '10108970eeda3eb932baac1428c7a2163b0e924c9a9e25b35bba72b28f70bd11'],
  [1024, '42214739f095a406f3fc83deb889744ac00df831c10daa55189b5d121c855af7'],
  [1025, 'd00278ae47eb27b34faecf67b4fe263f82d5412916c1ffd97c8cb7fb814b8444'],
  [2048, 'e776b6028c7cd22a4d0ba182a8bf62205d2ef576467e838ed6f2529b85fba24a'],
  [2049, '5f4d72f40d7a5f82b15ca2b2e44b1de3c2ef86c426c95c1af0b6879522563030'],
  [3072, 'b98cb0ff3623be03326b373de6b9095218513e64f1ee2edd2525c7ad1e5cffd2'],
  [3090, '486a75ee9a8d6b58625fc9a7e6d0347a24ba0cae40dd67eb0472a25eb0f951d0'],
  [4096, '015094013f57a5277b59d8475c0501042c0b642e531b0a1c8f58d2163229e969'],
  [65536, '68d647e619a930e7b1082f74f334b0c65a315725569bdc123f0ee11881717bfe'],
];
const DOMAIN: [string, string] = ['LEC_LPOW_V1', '8fd2bcdac554a4e99ae63eeb53ea95d16064b8c7297213f08829091f21bb8e09'];

function pattern(n: number): Uint8Array {
  const out = new Uint8Array(n);
  for (let i = 0; i < n; i++) out[i] = i % 251;
  return out;
}

describe('BLAKE3 pure-TS implementation (Rust crate cross-check)', () => {
  it('matches every single-shot vector including chunk & tree boundaries', () => {
    for (const [len, expected] of VECTORS) {
      expect(blake3Hex(pattern(len)), `len=${len}`).toBe(expected);
    }
  });

  it('matches the domain tag "LEC_LPOW_V1" and incremental/cloned hashing', () => {
    expect(blake3Hex(new TextEncoder().encode(DOMAIN[0]))).toBe(DOMAIN[1]);
    // Incremental updates split at awkward boundaries must equal the one-shot hash.
    for (const split of [1, 7, 64, 100, 1024, 2000]) {
      const data = pattern(3090);
      const h = new Blake3Hasher();
      let off = 0;
      while (off < data.length) {
        const take = Math.min(split, data.length - off);
        h.update(data.subarray(off, off + take));
        off += take;
      }
      expect(toHex(h.finalize(32)), `split=${split}`).toBe(toHex(data.length ? blake3(data) : blake3(data)));
    }
    // Cloning a prefix state and appending a suffix equals hashing prefix||suffix.
    const prefix = pattern(370);
    const suffix = new Uint8Array([1, 2, 3, 4, 5, 6, 7, 8]);
    const base = new Blake3Hasher().update(prefix);
    const a = base.clone();
    a.update(suffix);
    const combined = new Uint8Array(prefix.length + suffix.length);
    combined.set(prefix, 0);
    combined.set(suffix, prefix.length);
    expect(toHex(a.finalize(32))).toBe(toHex(blake3(combined)));
    expect(toHex(blake3(new Uint8Array(0)))).toBe(VECTORS[0]![1]);
    void blake3Hex;
  });

  it('supports extended output lengths (64 B root block spread)', () => {
    // 64-byte output of the empty input from the BLAKE3 reference vectors.
    const out = new Blake3Hasher().finalize(64);
    expect(Buffer.from(out).toString('hex')).toBe(
      'af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262' +
        'e00f03e7b69af26b7faaf09fcd333050338ddfe085b8cc869ca98b206c08243a',
    );
  });
});
