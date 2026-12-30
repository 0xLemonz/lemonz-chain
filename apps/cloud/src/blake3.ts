/**
 * Pure TypeScript BLAKE3 (256-bit default output) — zero dependencies, works in
 * Cloudflare Workers and Node 22 alike.
 *
 * Used by `LEC-Light-PoW` (`pow_hash = BLAKE3_256("LEC_LPOW_V1" || genesis_hash ||
 * chain_id || canonical_header_prefix || nonce)`). The implementation follows the
 * BLAKE3 reference design (chunked 1,024-byte Merkle tree, 64-byte blocks, 7 rounds)
 * and is verified against vectors produced by the Rust `blake3` crate in
 * `tests/blake3.test.ts` (lengths 0…65,536 including chunk boundaries).
 */

const IV = new Uint32Array([
  0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
]);

const MSG_PERMUTATION = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8] as const;

export const BLAKE3_BLOCK_LEN = 64;
export const BLAKE3_CHUNK_LEN = 1024;

const CHUNK_START = 1 << 0;
const CHUNK_END = 1 << 1;
const PARENT = 1 << 2;
const ROOT = 1 << 3;

function rotr32(x: number, n: number): number {
  return (x >>> n) | (x << (32 - n));
}

function g(s: Uint32Array, a: number, b: number, c: number, d: number, mx: number, my: number): void {
  s[a] = (s[a]! + s[b]! + mx) >>> 0;
  s[d] = rotr32(s[d]! ^ s[a]!, 16);
  s[c] = (s[c]! + s[d]!) >>> 0;
  s[b] = rotr32(s[b]! ^ s[c]!, 12);
  s[a] = (s[a]! + s[b]! + my) >>> 0;
  s[d] = rotr32(s[d]! ^ s[a]!, 8);
  s[c] = (s[c]! + s[d]!) >>> 0;
  s[b] = rotr32(s[b]! ^ s[c]!, 7);
}

function round(s: Uint32Array, m: Uint32Array): void {
  // Columns.
  g(s, 0, 4, 8, 12, m[0]!, m[1]!);
  g(s, 1, 5, 9, 13, m[2]!, m[3]!);
  g(s, 2, 6, 10, 14, m[4]!, m[5]!);
  g(s, 3, 7, 11, 15, m[6]!, m[7]!);
  // Diagonals.
  g(s, 0, 5, 10, 15, m[8]!, m[9]!);
  g(s, 1, 6, 11, 12, m[10]!, m[11]!);
  g(s, 2, 7, 8, 13, m[12]!, m[13]!);
  g(s, 3, 4, 9, 14, m[14]!, m[15]!);
}

function permute(m: Uint32Array): void {
  const tmp = new Uint32Array(16);
  for (let i = 0; i < 16; i++) tmp[i] = m[MSG_PERMUTATION[i]!]!;
  m.set(tmp);
}

/**
 * The BLAKE3 compression function. Writes the 16-word output block into `out`.
 * `counterLo`/`counterHi` hold the 64-bit block counter (little-endian words).
 */
export function blake3Compress(
  cv: Uint32Array,
  blockWords: Uint32Array,
  counterLo: number,
  counterHi: number,
  blockLen: number,
  flags: number,
  out: Uint32Array,
): void {
  const s = new Uint32Array(16);
  s[0] = cv[0]!;
  s[1] = cv[1]!;
  s[2] = cv[2]!;
  s[3] = cv[3]!;
  s[4] = cv[4]!;
  s[5] = cv[5]!;
  s[6] = cv[6]!;
  s[7] = cv[7]!;
  s[8] = IV[0]!;
  s[9] = IV[1]!;
  s[10] = IV[2]!;
  s[11] = IV[3]!;
  s[12] = counterLo >>> 0;
  s[13] = counterHi >>> 0;
  s[14] = blockLen >>> 0;
  s[15] = flags >>> 0;

  const m = new Uint32Array(16);
  m.set(blockWords);

  for (let r = 0; r < 7; r++) {
    round(s, m);
    if (r < 6) permute(m);
  }

  for (let i = 0; i < 8; i++) {
    out[i] = (s[i]! ^ s[i + 8]!) >>> 0;
    out[i + 8] = (s[i + 8]! ^ cv[i]!) >>> 0;
  }
}

function wordsFromLEBytes(bytes: Uint8Array): Uint32Array {
  const words = new Uint32Array(16);
  const dv = new DataView(bytes.buffer, bytes.byteOffset, BLAKE3_BLOCK_LEN);
  for (let i = 0; i < 16; i++) words[i] = dv.getUint32(i * 4, true);
  return words;
}

function outputWordsToBytes(words: Uint32Array): Uint8Array {
  const out = new Uint8Array(64);
  const dv = new DataView(out.buffer);
  for (let i = 0; i < 16; i++) dv.setUint32(i * 4, words[i]!, true);
  return out;
}

interface Output {
  inputCv: Uint32Array;
  blockWords: Uint32Array;
  counterLo: number;
  counterHi: number;
  blockLen: number;
  flags: number;
}

function outputChainingValue(o: Output): Uint32Array {
  const out = new Uint32Array(16);
  blake3Compress(o.inputCv, o.blockWords, o.counterLo, o.counterHi, o.blockLen, o.flags, out);
  return out.slice(0, 8);
}

function outputRootBytes(o: Output, outLen: number): Uint8Array {
  const result = new Uint8Array(outLen);
  let offset = 0;
  let blockCounter = 0;
  while (offset < outLen) {
    const out = new Uint32Array(16);
    blake3Compress(o.inputCv, o.blockWords, blockCounter, 0, o.blockLen, o.flags | ROOT, out);
    const bytes = outputWordsToBytes(out);
    const take = Math.min(64, outLen - offset);
    result.set(bytes.subarray(0, take), offset);
    offset += take;
    blockCounter++;
  }
  return result;
}

function parentOutput(left: Uint32Array, right: Uint32Array, flags: number): Output {
  const blockWords = new Uint32Array(16);
  blockWords.set(left, 0);
  blockWords.set(right, 8);
  return { inputCv: IV, blockWords, counterLo: 0, counterHi: 0, blockLen: 64, flags: flags | PARENT };
}

class ChunkState {
  cv: Uint32Array;
  blocksCompressed = 0;
  block = new Uint8Array(BLAKE3_BLOCK_LEN);
  blockLen = 0;
  counterLo: number;
  flags: number;

  constructor(keyWords: Uint32Array, counterLo: number, flags: number) {
    this.cv = keyWords;
    this.counterLo = counterLo;
    this.flags = flags;
  }

  len(): number {
    return this.blocksCompressed * BLAKE3_BLOCK_LEN + this.blockLen;
  }

  private startFlag(): number {
    return this.blocksCompressed === 0 ? CHUNK_START : 0;
  }

  update(data: Uint8Array, offset: number, length: number): void {
    let off = offset;
    let rem = length;
    while (rem > 0) {
      if (this.blockLen === BLAKE3_BLOCK_LEN) {
        const out = new Uint32Array(16);
        blake3Compress(
          this.cv,
          wordsFromLEBytes(this.block),
          this.counterLo,
          0,
          BLAKE3_BLOCK_LEN,
          this.flags | this.startFlag(),
          out,
        );
        this.cv = out.slice(0, 8);
        this.blocksCompressed++;
        this.block = new Uint8Array(BLAKE3_BLOCK_LEN);
        this.blockLen = 0;
      }
      const take = Math.min(BLAKE3_BLOCK_LEN - this.blockLen, rem);
      this.block.set(data.subarray(off, off + take), this.blockLen);
      this.blockLen += take;
      off += take;
      rem -= take;
    }
  }

  output(): Output {
    return {
      inputCv: this.cv,
      blockWords: wordsFromLEBytes(this.block),
      counterLo: this.counterLo,
      counterHi: 0,
      blockLen: this.blockLen,
      flags: this.flags | this.startFlag() | CHUNK_END,
    };
  }

  clone(): ChunkState {
    const c = new ChunkState(this.cv, this.counterLo, this.flags);
    c.blocksCompressed = this.blocksCompressed;
    c.block = this.block.slice();
    c.blockLen = this.blockLen;
    return c;
  }
}

/**
 * Incremental BLAKE3 hasher. `clone()` is O(chunk state) and lets the Light-PoW
 * solver keep the header-prefix state and re-hash only the 8-byte nonce per attempt.
 */
export class Blake3Hasher {
  private readonly flags: number;
  private chunkState: ChunkState;
  private readonly cvStack: Uint32Array[] = [];

  constructor(flags = 0) {
    this.flags = flags;
    this.chunkState = new ChunkState(IV, 0, flags);
  }

  update(data: Uint8Array): this {
    let off = 0;
    while (off < data.length) {
      if (this.chunkState.len() === BLAKE3_CHUNK_LEN) this.finishChunk();
      const take = Math.min(data.length - off, BLAKE3_CHUNK_LEN - this.chunkState.len());
      this.chunkState.update(data, off, take);
      off += take;
    }
    return this;
  }

  private finishChunk(): void {
    const chunkCv = outputChainingValue(this.chunkState.output());
    let totalChunks = this.chunkState.counterLo + 1;
    let cv = chunkCv;
    while ((totalChunks & 1) === 0) {
      const left = this.cvStack.pop();
      if (!left) throw new Error('blake3: internal cv stack underflow');
      cv = outputChainingValue(parentOutput(left, cv, this.flags));
      totalChunks = Math.floor(totalChunks / 2);
    }
    this.cvStack.push(cv);
    this.chunkState = new ChunkState(IV, this.chunkState.counterLo + 1, this.flags);
  }

  /** Finalize to `outLen` bytes (default 32 = BLAKE3-256). The hasher is consumed. */
  finalize(outLen = 32): Uint8Array {
    if (!Number.isInteger(outLen) || outLen < 1 || outLen > 65535) throw new Error('blake3: invalid outLen');
    let output = this.chunkState.output();
    let remaining = this.cvStack.length;
    while (remaining > 0) {
      remaining--;
      output = parentOutput(this.cvStack[remaining]!, outputChainingValue(output), this.flags);
    }
    return outputRootBytes(output, outLen);
  }

  clone(): Blake3Hasher {
    const h = new Blake3Hasher(this.flags);
    h.chunkState = this.chunkState.clone();
    h.cvStack.length = 0;
    for (const cv of this.cvStack) h.cvStack.push(cv.slice());
    return h;
  }
}

/** One-shot BLAKE3-256 over `data`. */
export function blake3(data: Uint8Array): Uint8Array {
  return new Blake3Hasher().update(data).finalize(32);
}

/** BLAKE3-256 of `dp` or `data` (for callers hashing arbitrary slices). */
export function blake3Hex(data: Uint8Array): string {
  const h = blake3(data);
  let s = '';
  for (const b of h) s += b.toString(16).padStart(2, '0');
  return s;
}
