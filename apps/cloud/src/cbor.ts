/**
 * Minimal, strict, deterministic CBOR (RFC 8949 core deterministic encoding)
 * for `chain_meta.v` (single-row CBOR blob per blueprint §5.1).
 *
 * Supported major types: 0 (uint), 1 (negint), 2 (bytes), 3 (text), 4 (array),
 * 5 (map, deterministic key order), 7 (false/true/null). Indefinite lengths and
 * tags are rejected; trailing bytes are rejected; maps with duplicate keys are
 * rejected. Bounded recursion depth + input size.
 */

import { utf8Decode, utf8Encode } from './crypto';

export type CborValue =
  | number
  | string
  | Uint8Array
  | boolean
  | null
  | CborValue[]
  | { [k: string]: CborValue };

const MAX_DEPTH = 32;

function encodeHead(major: number, n: number): Uint8Array {
  if (!Number.isSafeInteger(n) || n < 0) throw new Error('cbor: invalid integer');
  const m = major << 5;
  if (n < 24) return Uint8Array.of(m | n);
  if (n < 0x100) return Uint8Array.of(m | 24, n);
  if (n < 0x1_0000) return Uint8Array.of(m | 25, n >> 8, n & 0xff);
  if (n < 0x1_0000_0000) {
    return Uint8Array.of(m | 26, (n >>> 24) & 0xff, (n >>> 16) & 0xff, (n >>> 8) & 0xff, n & 0xff);
  }
  // 8-byte form: only safe-integer numbers (<= 2^53-1).
  const hi = Math.floor(n / 0x1_0000_0000);
  const lo = n >>> 0;
  return Uint8Array.of(
    m | 27,
    (hi >>> 24) & 0xff,
    (hi >>> 16) & 0xff,
    (hi >>> 8) & 0xff,
    hi & 0xff,
    (lo >>> 24) & 0xff,
    (lo >>> 16) & 0xff,
    (lo >>> 8) & 0xff,
    lo & 0xff,
  );
}

function concat(parts: Uint8Array[]): Uint8Array {
  let total = 0;
  for (const p of parts) total += p.length;
  const out = new Uint8Array(total);
  let pos = 0;
  for (const p of parts) {
    out.set(p, pos);
    pos += p.length;
  }
  return out;
}

function encodeInner(value: CborValue, depth: number): Uint8Array {
  if (depth > MAX_DEPTH) throw new Error('cbor: nesting too deep');
  if (value === null) return Uint8Array.of(0xf6);
  if (value === false) return Uint8Array.of(0xf4);
  if (value === true) return Uint8Array.of(0xf5);
  if (typeof value === 'number') {
    if (!Number.isSafeInteger(value)) throw new Error('cbor: only safe integers supported');
    if (value >= 0) return encodeHead(0, value);
    return encodeHead(1, -1 - value);
  }
  if (value instanceof Uint8Array) {
    return concat([encodeHead(2, value.length), value]);
  }
  if (typeof value === 'string') {
    const bytes = utf8Encode(value);
    return concat([encodeHead(3, bytes.length), bytes]);
  }
  if (Array.isArray(value)) {
    return concat([encodeHead(4, value.length), ...value.map((v) => encodeInner(v, depth + 1))]);
  }
  if (typeof value === 'object') {
    const entries = Object.entries(value).filter(([, v]) => v !== undefined);
    // RFC 8949 §4.2.1 deterministic order: encoded key length, then bytewise lexicographic.
    const encoded = entries.map(([k, v]) => ({
      keyBytes: encodeInner(k, depth + 1),
      valueBytes: encodeInner(v, depth + 1),
    }));
    encoded.sort((a, b) => {
      if (a.keyBytes.length !== b.keyBytes.length) return a.keyBytes.length - b.keyBytes.length;
      for (let i = 0; i < a.keyBytes.length; i++) {
        if (a.keyBytes[i]! !== b.keyBytes[i]!) return a.keyBytes[i]! - b.keyBytes[i]!;
      }
      return 0;
    });
    return concat([encodeHead(5, encoded.length), ...encoded.flatMap((e) => [e.keyBytes, e.valueBytes])]);
  }
  throw new Error('cbor: unsupported value');
}

export function cborEncode(value: CborValue): Uint8Array {
  return encodeInner(value, 0);
}

interface Reader {
  bytes: Uint8Array;
  pos: number;
}

function readUint(r: Reader, bytesCount: number): number {
  if (r.pos + bytesCount > r.bytes.length) throw new Error('cbor: truncated');
  let n = 0;
  for (let i = 0; i < bytesCount; i++) {
    n = n * 256 + r.bytes[r.pos++]!;
  }
  if (!Number.isSafeInteger(n)) throw new Error('cbor: integer exceeds safe range');
  return n;
}

function decodeInner(r: Reader, depth: number): CborValue {
  if (depth > MAX_DEPTH) throw new Error('cbor: nesting too deep');
  if (r.pos >= r.bytes.length) throw new Error('cbor: truncated');
  const head = r.bytes[r.pos++]!;
  const major = head >> 5;
  const minor = head & 0x1f;

  const readArg = (): number => {
    if (minor < 24) return minor;
    if (minor === 24) return readUint(r, 1);
    if (minor === 25) return readUint(r, 2);
    if (minor === 26) return readUint(r, 4);
    if (minor === 27) return readUint(r, 8);
    throw new Error('cbor: indefinite or reserved length not supported');
  };

  switch (major) {
    case 0:
      return readArg();
    case 1:
      return -1 - readArg();
    case 2: {
      const len = readArg();
      if (r.pos + len > r.bytes.length) throw new Error('cbor: truncated bytes');
      const out = r.bytes.slice(r.pos, r.pos + len);
      r.pos += len;
      return out;
    }
    case 3: {
      const len = readArg();
      if (r.pos + len > r.bytes.length) throw new Error('cbor: truncated text');
      const out = utf8Decode(r.bytes.subarray(r.pos, r.pos + len));
      r.pos += len;
      return out;
    }
    case 4: {
      const len = readArg();
      if (len > 65536) throw new Error('cbor: array too large');
      const out: CborValue[] = [];
      for (let i = 0; i < len; i++) out.push(decodeInner(r, depth + 1));
      return out;
    }
    case 5: {
      const len = readArg();
      if (len > 4096) throw new Error('cbor: map too large');
      const out: { [k: string]: CborValue } = {};
      const seen = new Set<string>();
      for (let i = 0; i < len; i++) {
        const k = decodeInner(r, depth + 1);
        if (typeof k !== 'string') throw new Error('cbor: map key must be text');
        if (seen.has(k)) throw new Error('cbor: duplicate map key');
        seen.add(k);
        out[k] = decodeInner(r, depth + 1);
      }
      return out;
    }
    case 7: {
      if (minor === 20) return false;
      if (minor === 21) return true;
      if (minor === 22) return null;
      throw new Error('cbor: unsupported simple value');
    }
    default:
      throw new Error(`cbor: unsupported major type ${major}`);
  }
}

export function cborDecode(bytes: Uint8Array): CborValue {
  if (bytes.length > 65536) throw new Error('cbor: input too large');
  const r: Reader = { bytes, pos: 0 };
  const value = decodeInner(r, 0);
  if (r.pos !== bytes.length) throw new Error('cbor: trailing bytes');
  return value;
}
