#!/usr/bin/env node

// src/blake3.ts
var IV = new Uint32Array([
  1779033703,
  3144134277,
  1013904242,
  2773480762,
  1359893119,
  2600822924,
  528734635,
  1541459225
]);
var MSG_PERMUTATION = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8];
var BLAKE3_BLOCK_LEN = 64;
var BLAKE3_CHUNK_LEN = 1024;
var CHUNK_START = 1 << 0;
var CHUNK_END = 1 << 1;
var PARENT = 1 << 2;
var ROOT = 1 << 3;
function rotr32(x, n) {
  return x >>> n | x << 32 - n;
}
function g(s, a, b, c, d, mx, my) {
  s[a] = s[a] + s[b] + mx >>> 0;
  s[d] = rotr32(s[d] ^ s[a], 16);
  s[c] = s[c] + s[d] >>> 0;
  s[b] = rotr32(s[b] ^ s[c], 12);
  s[a] = s[a] + s[b] + my >>> 0;
  s[d] = rotr32(s[d] ^ s[a], 8);
  s[c] = s[c] + s[d] >>> 0;
  s[b] = rotr32(s[b] ^ s[c], 7);
}
function round(s, m) {
  g(s, 0, 4, 8, 12, m[0], m[1]);
  g(s, 1, 5, 9, 13, m[2], m[3]);
  g(s, 2, 6, 10, 14, m[4], m[5]);
  g(s, 3, 7, 11, 15, m[6], m[7]);
  g(s, 0, 5, 10, 15, m[8], m[9]);
  g(s, 1, 6, 11, 12, m[10], m[11]);
  g(s, 2, 7, 8, 13, m[12], m[13]);
  g(s, 3, 4, 9, 14, m[14], m[15]);
}
function permute(m) {
  const tmp = new Uint32Array(16);
  for (let i = 0; i < 16; i++) tmp[i] = m[MSG_PERMUTATION[i]];
  m.set(tmp);
}
function blake3Compress(cv, blockWords, counterLo, counterHi, blockLen, flags, out) {
  const s = new Uint32Array(16);
  s[0] = cv[0];
  s[1] = cv[1];
  s[2] = cv[2];
  s[3] = cv[3];
  s[4] = cv[4];
  s[5] = cv[5];
  s[6] = cv[6];
  s[7] = cv[7];
  s[8] = IV[0];
  s[9] = IV[1];
  s[10] = IV[2];
  s[11] = IV[3];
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
    out[i] = (s[i] ^ s[i + 8]) >>> 0;
    out[i + 8] = (s[i + 8] ^ cv[i]) >>> 0;
  }
}
function wordsFromLEBytes(bytes) {
  const words = new Uint32Array(16);
  const dv = new DataView(bytes.buffer, bytes.byteOffset, BLAKE3_BLOCK_LEN);
  for (let i = 0; i < 16; i++) words[i] = dv.getUint32(i * 4, true);
  return words;
}
function outputWordsToBytes(words) {
  const out = new Uint8Array(64);
  const dv = new DataView(out.buffer);
  for (let i = 0; i < 16; i++) dv.setUint32(i * 4, words[i], true);
  return out;
}
function outputChainingValue(o) {
  const out = new Uint32Array(16);
  blake3Compress(o.inputCv, o.blockWords, o.counterLo, o.counterHi, o.blockLen, o.flags, out);
  return out.slice(0, 8);
}
function outputRootBytes(o, outLen) {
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
function parentOutput(left, right, flags) {
  const blockWords = new Uint32Array(16);
  blockWords.set(left, 0);
  blockWords.set(right, 8);
  return { inputCv: IV, blockWords, counterLo: 0, counterHi: 0, blockLen: 64, flags: flags | PARENT };
}
var ChunkState = class _ChunkState {
  cv;
  blocksCompressed = 0;
  block = new Uint8Array(BLAKE3_BLOCK_LEN);
  blockLen = 0;
  counterLo;
  flags;
  constructor(keyWords, counterLo, flags) {
    this.cv = keyWords;
    this.counterLo = counterLo;
    this.flags = flags;
  }
  len() {
    return this.blocksCompressed * BLAKE3_BLOCK_LEN + this.blockLen;
  }
  startFlag() {
    return this.blocksCompressed === 0 ? CHUNK_START : 0;
  }
  update(data, offset, length) {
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
          out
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
  output() {
    return {
      inputCv: this.cv,
      blockWords: wordsFromLEBytes(this.block),
      counterLo: this.counterLo,
      counterHi: 0,
      blockLen: this.blockLen,
      flags: this.flags | this.startFlag() | CHUNK_END
    };
  }
  clone() {
    const c = new _ChunkState(this.cv, this.counterLo, this.flags);
    c.blocksCompressed = this.blocksCompressed;
    c.block = this.block.slice();
    c.blockLen = this.blockLen;
    return c;
  }
};
var Blake3Hasher = class _Blake3Hasher {
  flags;
  chunkState;
  cvStack = [];
  constructor(flags = 0) {
    this.flags = flags;
    this.chunkState = new ChunkState(IV, 0, flags);
  }
  update(data) {
    let off = 0;
    while (off < data.length) {
      if (this.chunkState.len() === BLAKE3_CHUNK_LEN) this.finishChunk();
      const take = Math.min(data.length - off, BLAKE3_CHUNK_LEN - this.chunkState.len());
      this.chunkState.update(data, off, take);
      off += take;
    }
    return this;
  }
  finishChunk() {
    const chunkCv = outputChainingValue(this.chunkState.output());
    let totalChunks = this.chunkState.counterLo + 1;
    let cv = chunkCv;
    while ((totalChunks & 1) === 0) {
      const left = this.cvStack.pop();
      if (!left) throw new Error("blake3: internal cv stack underflow");
      cv = outputChainingValue(parentOutput(left, cv, this.flags));
      totalChunks = Math.floor(totalChunks / 2);
    }
    this.cvStack.push(cv);
    this.chunkState = new ChunkState(IV, this.chunkState.counterLo + 1, this.flags);
  }
  /** Finalize to `outLen` bytes (default 32 = BLAKE3-256). The hasher is consumed. */
  finalize(outLen = 32) {
    if (!Number.isInteger(outLen) || outLen < 1 || outLen > 65535) throw new Error("blake3: invalid outLen");
    let output = this.chunkState.output();
    let remaining = this.cvStack.length;
    while (remaining > 0) {
      remaining--;
      output = parentOutput(this.cvStack[remaining], outputChainingValue(output), this.flags);
    }
    return outputRootBytes(output, outLen);
  }
  clone() {
    const h = new _Blake3Hasher(this.flags);
    h.chunkState = this.chunkState.clone();
    h.cvStack.length = 0;
    for (const cv of this.cvStack) h.cvStack.push(cv.slice());
    return h;
  }
};

// src/crypto.ts
var SHA256_K = new Uint32Array([
  1116352408,
  1899447441,
  3049323471,
  3921009573,
  961987163,
  1508970993,
  2453635748,
  2870763221,
  3624381080,
  310598401,
  607225278,
  1426881987,
  1925078388,
  2162078206,
  2614888103,
  3248222580,
  3835390401,
  4022224774,
  264347078,
  604807628,
  770255983,
  1249150122,
  1555081692,
  1996064986,
  2554220882,
  2821834349,
  2952996808,
  3210313671,
  3336571891,
  3584528711,
  113926993,
  338241895,
  666307205,
  773529912,
  1294757372,
  1396182291,
  1695183700,
  1986661051,
  2177026350,
  2456956037,
  2730485921,
  2820302411,
  3259730800,
  3345764771,
  3516065817,
  3600352804,
  4094571909,
  275423344,
  430227734,
  506948616,
  659060556,
  883997877,
  958139571,
  1322822218,
  1537002063,
  1747873779,
  1955562222,
  2024104815,
  2227730452,
  2361852424,
  2428436474,
  2756734187,
  3204031479,
  3329325298
]);
var INITIAL_H = new Uint32Array([
  1779033703,
  3144134277,
  1013904242,
  2773480762,
  1359893119,
  2600822924,
  528734635,
  1541459225
]);
function rotr(x, n) {
  return x >>> n | x << 32 - n;
}
function sha256(data) {
  const bitLen = data.length * 8;
  const padLen = data.length + 9 + 63 >> 6 << 6;
  const msg = new Uint8Array(padLen);
  msg.set(data);
  msg[data.length] = 128;
  const view = new DataView(msg.buffer);
  view.setUint32(padLen - 8, Math.floor(bitLen / 4294967296), false);
  view.setUint32(padLen - 4, bitLen >>> 0, false);
  const h = INITIAL_H.slice();
  const w = new Uint32Array(64);
  for (let offset = 0; offset < padLen; offset += 64) {
    for (let i = 0; i < 16; i++) {
      w[i] = view.getUint32(offset + i * 4, false);
    }
    for (let i = 16; i < 64; i++) {
      const s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ w[i - 15] >>> 3;
      const s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ w[i - 2] >>> 10;
      w[i] = w[i - 16] + s0 + w[i - 7] + s1 >>> 0;
    }
    let a = h[0];
    let b = h[1];
    let c = h[2];
    let d = h[3];
    let e = h[4];
    let f = h[5];
    let g2 = h[6];
    let hh = h[7];
    for (let i = 0; i < 64; i++) {
      const S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
      const ch = e & f ^ ~e & g2;
      const temp1 = hh + S1 + ch + SHA256_K[i] + w[i] >>> 0;
      const S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
      const maj = a & b ^ a & c ^ b & c;
      const temp2 = S0 + maj >>> 0;
      hh = g2;
      g2 = f;
      f = e;
      e = d + temp1 >>> 0;
      d = c;
      c = b;
      b = a;
      a = temp1 + temp2 >>> 0;
    }
    h[0] = h[0] + a >>> 0;
    h[1] = h[1] + b >>> 0;
    h[2] = h[2] + c >>> 0;
    h[3] = h[3] + d >>> 0;
    h[4] = h[4] + e >>> 0;
    h[5] = h[5] + f >>> 0;
    h[6] = h[6] + g2 >>> 0;
    h[7] = h[7] + hh >>> 0;
  }
  const out = new Uint8Array(32);
  const outView = new DataView(out.buffer);
  for (let i = 0; i < 8; i++) outView.setUint32(i * 4, h[i], false);
  return out;
}
var HEX_CHARS = "0123456789abcdef";
function toHex(bytes) {
  let s = "";
  for (let i = 0; i < bytes.length; i++) {
    const b = bytes[i];
    s += HEX_CHARS[b >> 4] + HEX_CHARS[b & 15];
  }
  return s;
}
function fromHex(hex) {
  if (typeof hex !== "string" || hex.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(hex)) {
    throw new Error("invalid hex string");
  }
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}
function utf8Encode(text) {
  return new TextEncoder().encode(text);
}

// src/types.ts
var ACTION_V1_WIRE = 1529;
var BUNDLE_HEADER_BYTES = 10;
var BUNDLE_ANCHOR_BYTES = 32;
var BUNDLE_EXT_DATA_HASH_BYTES = 32;
var BUNDLE_PROOF_BYTES = 128;
var BUNDLE_TRAILER_BYTES = 4;
var BUNDLE_OVERHEAD_BYTES = BUNDLE_HEADER_BYTES + BUNDLE_ANCHOR_BYTES + BUNDLE_EXT_DATA_HASH_BYTES + BUNDLE_PROOF_BYTES + BUNDLE_TRAILER_BYTES;
var BUNDLE_KIND_2 = 2;
var BUNDLE_KIND_8 = 8;
var BUNDLE_2_MAX_MEMO = 1024;
var BUNDLE_8_MAX_MEMO = 4096;
var BUNDLE_2_MAX_BYTES = BUNDLE_OVERHEAD_BYTES + BUNDLE_KIND_2 * ACTION_V1_WIRE + BUNDLE_2_MAX_MEMO;
var BUNDLE_8_MAX_BYTES = BUNDLE_OVERHEAD_BYTES + BUNDLE_KIND_8 * ACTION_V1_WIRE + BUNDLE_8_MAX_MEMO;
var MAX_TX_BODY_BYTES = 32768;
var MAX_BLOCK_BYTES = 65536;
var MAX_ACTION_WEIGHT = 8;
var MAX_BUNDLES_PER_BLOCK = 2;
var EPOCH_BLOCKS = 60;
var REQUESTS_LIMIT = 1e5;
var ROWS_READ_LIMIT = 5e6;
var ROWS_WRITTEN_LIMIT = 1e5;
var LEASE_CEILING_RATIO = 0.65;
var REQUESTS_LEASE_CAP = Math.floor(REQUESTS_LIMIT * LEASE_CEILING_RATIO);
var ROWS_READ_LEASE_CAP = Math.floor(ROWS_READ_LIMIT * LEASE_CEILING_RATIO);
var ROWS_WRITTEN_LEASE_CAP = Math.floor(ROWS_WRITTEN_LIMIT * LEASE_CEILING_RATIO);
var MAX_EPOCH_NULLIFIERS = EPOCH_BLOCKS * MAX_ACTION_WEIGHT;
var MAX_OUTBOX_BYTES_PENDING = 64 * 1024 * 1024;
var ERROR_HTTP_STATUS = {
  "E-0404": 404,
  "E-1101": 429,
  "E-1102": 503,
  "E-1103": 400,
  "E-1104": 409,
  "E-1105": 409,
  "E-1106": 413,
  "E-1107": 503,
  "E-1108": 409,
  "E-1109": 422,
  "E-1110": 400,
  "E-1111": 503,
  "E-1112": 413,
  "E-1113": 500,
  "E-1114": 503
};
var ERROR_NAME = {
  "E-0404": "NOT_FOUND",
  "E-1101": "RATE_LIMITED",
  "E-1102": "QUOTA_SHED",
  "E-1103": "PROOF_INVALID",
  "E-1104": "NULLIFIER_SPENT",
  "E-1105": "STALE_ANCHOR_OR_BAD_PARENT",
  "E-1106": "PAYLOAD_TOO_LARGE",
  "E-1107": "NODE_PAUSED",
  "E-1108": "IDEMPOTENCY_CONFLICT",
  "E-1109": "CIRCUIT_VERSION_MISMATCH",
  "E-1110": "POW_INVALID",
  "E-1111": "PQ_CAPABILITY_MISSING",
  "E-1112": "BUNDLE_WEIGHT_EXCEEDED",
  "E-1113": "ARCHIVE_CONFLICT",
  "E-1114": "VERIFIER_UNAVAILABLE"
};
var LecError = class extends Error {
  lecCode;
  httpStatus;
  retryAfterSeconds;
  extraHeaders;
  constructor(lecCode, message, opts = {}) {
    super(message, opts.cause === void 0 ? void 0 : { cause: opts.cause });
    this.name = "LecError";
    this.lecCode = lecCode;
    this.httpStatus = ERROR_HTTP_STATUS[lecCode];
    this.retryAfterSeconds = opts.retryAfterSeconds;
    this.extraHeaders = opts.headers ?? {};
  }
  toBody() {
    return {
      ok: false,
      error: { lec_code: this.lecCode, name: ERROR_NAME[this.lecCode], message: this.message }
    };
  }
};

// src/light-pow.ts
var CLOUD_HEADER_BYTES = 316;
var CLOUD_HEADER_PREFIX_BYTES = 308;
var CLOUD_HEADER_VERSION = 1;
var CLOUD_BLOCK_MAGIC = "LECBLK1";
var CLOUD_BLOCK_MAGIC_BYTES = 7;
var CLOUD_BLOCK_MIN_BYTES = CLOUD_BLOCK_MAGIC_BYTES + CLOUD_HEADER_BYTES + 1 + 4;
var LIGHT_POW_DOMAIN = "LEC_LPOW_V1";
var MAX_FUTURE_DRIFT_SECONDS = 90;
var U64_MAX = (1n << 64n) - 1n;
var MAX_TARGET_U64 = 1n << 52n;
var MAX_TARGET_256 = MAX_TARGET_U64 << 192n;
function isU64(v) {
  return v >= 0n && v <= U64_MAX;
}
function isU8(v) {
  return Number.isInteger(v) && v >= 0 && v <= 255;
}
function isU16(v) {
  return Number.isInteger(v) && v >= 0 && v <= 65535;
}
function writeU64LE(dv, off, v) {
  dv.setUint32(off, Number(v & 0xffffffffn), true);
  dv.setUint32(off + 4, Number(v >> 32n & 0xffffffffn), true);
}
function u64ToLE(v) {
  const out = new Uint8Array(8);
  writeU64LE(new DataView(out.buffer), 0, v);
  return out;
}
function assertBytes32(v, name) {
  if (!(v instanceof Uint8Array) || v.length !== 32) throw new Error(`${name} must be 32 bytes`);
}
function encodeLightPowHeader(h) {
  if (!isU8(h.version)) throw new Error("header.version must be u8");
  if (!isU8(h.networkId)) throw new Error("header.networkId must be u8");
  if (!isU64(h.height)) throw new Error("header.height must be u64");
  if (!isU64(h.timestamp)) throw new Error("header.timestamp must be u64");
  if (!isU64(h.noteTreeSize)) throw new Error("header.noteTreeSize must be u64");
  if (!isU64(h.nullifierTreeSize)) throw new Error("header.nullifierTreeSize must be u64");
  if (!isU64(h.feeStep)) throw new Error("header.feeStep must be u64");
  if (!isU16(h.circuitVersion)) throw new Error("header.circuitVersion must be u16");
  if (!isU64(h.target)) throw new Error("header.target must be u64");
  if (!isU64(h.nonce)) throw new Error("header.nonce must be u64");
  assertBytes32(h.prevHash, "prevHash");
  assertBytes32(h.noteRoot, "noteRoot");
  assertBytes32(h.nullifierRoot, "nullifierRoot");
  assertBytes32(h.valuePoolsRoot, "valuePoolsRoot");
  assertBytes32(h.turnstileRoot, "turnstileRoot");
  assertBytes32(h.validatorSetRoot, "validatorSetRoot");
  assertBytes32(h.minerPk, "minerPk");
  assertBytes32(h.payoutAddrHash, "payoutAddrHash");
  const out = new Uint8Array(CLOUD_HEADER_BYTES);
  const dv = new DataView(out.buffer);
  let o = 0;
  out[o++] = h.version;
  out[o++] = h.networkId;
  writeU64LE(dv, o, h.height);
  o += 8;
  out.set(h.prevHash, o);
  o += 32;
  writeU64LE(dv, o, h.timestamp);
  o += 8;
  out.set(h.noteRoot, o);
  o += 32;
  out.set(h.nullifierRoot, o);
  o += 32;
  out.set(h.valuePoolsRoot, o);
  o += 32;
  out.set(h.turnstileRoot, o);
  o += 32;
  out.set(h.validatorSetRoot, o);
  o += 32;
  writeU64LE(dv, o, h.noteTreeSize);
  o += 8;
  writeU64LE(dv, o, h.nullifierTreeSize);
  o += 8;
  writeU64LE(dv, o, h.feeStep);
  o += 8;
  dv.setUint16(o, h.circuitVersion, true);
  o += 2;
  out.set(h.minerPk, o);
  o += 32;
  out.set(h.payoutAddrHash, o);
  o += 32;
  writeU64LE(dv, o, h.target);
  o += 8;
  writeU64LE(dv, o, h.nonce);
  o += 8;
  if (o !== CLOUD_HEADER_BYTES) throw new Error(`header encoder drift: ${o} != ${CLOUD_HEADER_BYTES}`);
  return out;
}
function domainPrefix(domain) {
  const genesis = typeof domain.genesisHash === "string" ? fromHex(domain.genesisHash) : domain.genesisHash;
  if (genesis.length !== 32) throw new Error("genesisHash must be 32 bytes");
  const domainTag = utf8Encode(LIGHT_POW_DOMAIN);
  const chainId = utf8Encode(domain.chainId);
  const out = new Uint8Array(domainTag.length + 32 + chainId.length);
  out.set(domainTag, 0);
  out.set(genesis, domainTag.length);
  out.set(chainId, domainTag.length + 32);
  return out;
}
function powHashPrefix(headerBytes, domain) {
  if (headerBytes.length !== CLOUD_HEADER_BYTES) throw new Error("header must be 316 bytes");
  const dom = domainPrefix(domain);
  const out = new Uint8Array(dom.length + CLOUD_HEADER_PREFIX_BYTES);
  out.set(dom, 0);
  out.set(headerBytes.subarray(0, CLOUD_HEADER_PREFIX_BYTES), dom.length);
  return out;
}
function powPrefixHasher(headerBytes, domain) {
  return new Blake3Hasher().update(powHashPrefix(headerBytes, domain));
}
function bytesToBigIntBE(bytes) {
  let v = 0n;
  for (const b of bytes) v = v << 8n | BigInt(b);
  return v;
}
function target256FromCompact(targetU64) {
  if (!isU64(targetU64) || targetU64 < 1n || targetU64 > MAX_TARGET_U64) {
    throw new LecError(
      "E-1110",
      `POW_INVALID: target ${targetU64.toString()} is outside [1, MAX_TARGET=${MAX_TARGET_U64.toString()}]`
    );
  }
  return targetU64 << 192n;
}
var MAGIC_BYTES = Array.from(CLOUD_BLOCK_MAGIC, (c) => c.charCodeAt(0));
function encodeBlockWire(header, bundles) {
  if (bundles.length > MAX_BUNDLES_PER_BLOCK) {
    throw new LecError(
      "E-1112",
      `block carries ${bundles.length} bundles; MAX_BUNDLES_PER_BLOCK=${MAX_BUNDLES_PER_BLOCK}`
    );
  }
  const headerBytes = encodeLightPowHeader(header);
  let total = CLOUD_BLOCK_MIN_BYTES;
  for (const b of bundles) {
    if (b.length > MAX_TX_BODY_BYTES) {
      throw new LecError("E-1106", `PAYLOAD_TOO_LARGE: bundle is ${b.length} B > ${MAX_TX_BODY_BYTES} B`);
    }
    total += 4 + b.length;
  }
  if (total > MAX_BLOCK_BYTES) {
    throw new LecError("E-1106", `PAYLOAD_TOO_LARGE: block is ${total} B > ${MAX_BLOCK_BYTES} B`);
  }
  const out = new Uint8Array(total);
  out.set(MAGIC_BYTES, 0);
  out.set(headerBytes, CLOUD_BLOCK_MAGIC_BYTES);
  let o = CLOUD_BLOCK_MAGIC_BYTES + CLOUD_HEADER_BYTES;
  out[o++] = bundles.length;
  const dv = new DataView(out.buffer);
  for (const b of bundles) {
    dv.setUint32(o, b.length, true);
    o += 4;
    out.set(b, o);
    o += b.length;
  }
  dv.setUint32(o, total, true);
  return out;
}
async function solveLightPow(header, domain, opts = {}) {
  const target256 = target256FromCompact(header.target);
  const zeroHeader = { ...header, nonce: 0n };
  const headerBytes = encodeLightPowHeader(zeroHeader);
  const prefix = powPrefixHasher(headerBytes, domain);
  const start = opts.startNonce ?? 0n;
  const maxIter = opts.maxIterations ?? U64_MAX;
  const yieldEvery = opts.yieldEvery ?? 0;
  let nonce = start;
  let iterations = 0;
  while (iterations < maxIter) {
    const h = prefix.clone();
    h.update(u64ToLE(nonce));
    const hash = h.finalize(32);
    iterations++;
    if (bytesToBigIntBE(hash) < target256) {
      return { nonce, hash, hashHex: toHex(hash), iterations };
    }
    if (nonce === U64_MAX) break;
    nonce++;
    if (yieldEvery > 0 && iterations % yieldEvery === 0 && opts.onBatch) {
      await opts.onBatch();
    }
  }
  throw new LecError("E-1110", `POW_INVALID: no valid nonce found within ${maxIter.toString()} attempts`);
}

// tools/byoc-miner.ts
var LOAD_WARN_RATIO = 0.65;
var LOAD_LIMIT_RATIO = 0.85;
var MinerError = class extends Error {
  code;
  constructor(code, message) {
    super(`${code}: ${message}`);
    this.name = "MinerError";
    this.code = code;
  }
};
function computeLoadPolicy(loadRaw, baseIntervalMs, random = Math.random) {
  const load = (loadRaw ?? "ok").trim().toLowerCase();
  if (load === "ok" || load === "") return { kind: "proceed", multiplier: 1, delayMs: 0, reason: "ok (<65%)" };
  if (load === "warn") {
    const r = Math.min(1, Math.max(0, random()));
    const jitter = 0.8 + 0.4 * r;
    const delayMs = Math.max(0, Math.round(baseIntervalMs * 2 * jitter));
    return { kind: "backoff", multiplier: 2, delayMs, jitter, reason: "warn (\u226565%) \u2192 2\xD7 backoff \xB120% jitter" };
  }
  if (load === "limit" || load === "shed") {
    return { kind: "failover", multiplier: 0, delayMs: 0, reason: `${load} (\u226585%) \u2192 failover/stop` };
  }
  return { kind: "failover", multiplier: 0, delayMs: 0, reason: `unknown X-LEC-Load=${load} \u2192 fail-closed failover` };
}
function normalizeNodeUrl(raw, allowInsecureLocalhost = false) {
  let u;
  try {
    u = new URL(raw);
  } catch {
    throw new MinerError("INVALID_NODE_URL", `cannot parse node URL: ${raw}`);
  }
  if (u.username || u.password) {
    throw new MinerError("INVALID_NODE_URL", "node URL must not contain credentials");
  }
  if (u.search || u.hash) {
    throw new MinerError("INVALID_NODE_URL", "node URL must not contain a query string or fragment");
  }
  const isLocalhost = u.hostname === "127.0.0.1" || u.hostname === "localhost";
  if (u.protocol === "https:") return u.origin;
  if (u.protocol === "http:" && allowInsecureLocalhost && isLocalhost) return u.origin;
  throw new MinerError(
    "INSECURE_NODE_URL",
    `node URL must be https:// (got ${u.protocol}//${u.host}); plain http is allowed only for localhost with --allow-insecure-localhost`
  );
}
var HEX64 = /^[0-9a-f]{64}$/;
function assertHex64(v, label) {
  if (typeof v !== "string" || !HEX64.test(v.toLowerCase())) {
    throw new MinerError("BAD_NODE_RESPONSE", `${label} must be 64-char hex`);
  }
  return v.toLowerCase();
}
var ByocMiner = class {
  opts;
  fetchFn;
  sleepFn;
  randomFn;
  nowFn;
  log;
  nodeIndex = 0;
  preflightInfo = null;
  failovers = [];
  warnBackoffs = 0;
  constructor(options) {
    if (!options.nodes || options.nodes.length === 0) {
      throw new MinerError("MISSING_NODE", "at least one --node URL is required");
    }
    const mode = options.mode ?? "low";
    if (mode !== "off" && mode !== "low" && mode !== "balanced") {
      throw new MinerError("BAD_MODE", `unknown mode ${String(mode)} (expected off|low|balanced)`);
    }
    const nodes = options.nodes.map((n) => normalizeNodeUrl(n, options.allowInsecureLocalhost === true));
    this.opts = {
      ...options,
      nodes,
      mode,
      baseIntervalMs: options.baseIntervalMs ?? 250,
      maxHashAttempts: options.maxHashAttempts ?? 1n << 40n
    };
    const fetchImpl = options.fetchImpl ?? globalThis.fetch;
    if (!fetchImpl) throw new MinerError("NO_FETCH", "fetch() is unavailable in this runtime");
    this.fetchFn = fetchImpl;
    this.sleepFn = options.sleep ?? ((ms) => new Promise((r) => setTimeout(r, ms)));
    this.randomFn = options.random ?? Math.random;
    this.nowFn = options.now ?? (() => Math.floor(Date.now() / 1e3));
    this.log = options.logger ?? ((line) => process.stdout.write(`${line}
`));
  }
  get currentNode() {
    return this.opts.nodes[this.nodeIndex];
  }
  checkAborted() {
    if (this.opts.signal?.aborted) throw new MinerError("ABORTED", "miner aborted by signal");
  }
  async requestJson(baseUrl, path, init = {}) {
    const url = new URL(path, baseUrl).toString();
    let res;
    try {
      res = await this.fetchFn(url, {
        ...init,
        headers: { accept: "application/json", ...init.headers ?? {} }
      });
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      throw new MinerError("NETWORK_ERROR", `request to ${baseUrl}${path} failed: ${msg}`);
    }
    const text = await res.text();
    let body = null;
    try {
      body = text.length > 0 ? JSON.parse(text) : null;
    } catch {
      body = null;
    }
    return { res, body };
  }
  /** Preflight: fetch `/health`, validate pins and print them explicitly. */
  async preflight(nodeUrl = this.currentNode) {
    const { res, body } = await this.requestJson(nodeUrl, "/health");
    if (res.status !== 200 || !body || typeof body !== "object" || body.ok !== true) {
      const errBody = body;
      throw new MinerError(
        "PREFLIGHT_FAILED",
        `GET ${nodeUrl}/health returned HTTP ${res.status}${errBody?.error?.lec_code ? ` (${errBody.error.lec_code})` : ""}`
      );
    }
    const h = body;
    const genesis = assertHex64(h.genesis_hash, "health.genesis_hash");
    const pvk = assertHex64(h.pvk_sha256, "health.pvk_sha256");
    if (typeof h.chain_id !== "string" || h.chain_id.length === 0) {
      throw new MinerError("BAD_NODE_RESPONSE", "health.chain_id missing");
    }
    if (!Number.isInteger(h.circuit_version)) {
      throw new MinerError("BAD_NODE_RESPONSE", "health.circuit_version missing");
    }
    const headerGenesis = res.headers.get("x-lec-genesis");
    if (headerGenesis && headerGenesis.toLowerCase() !== genesis) {
      throw new MinerError("GENESIS_MISMATCH", "X-LEC-Genesis header disagrees with /health genesis_hash");
    }
    if (this.opts.expectGenesisHash && genesis !== this.opts.expectGenesisHash.toLowerCase()) {
      throw new MinerError(
        "GENESIS_MISMATCH",
        `node genesis_hash ${genesis} != expected ${this.opts.expectGenesisHash.toLowerCase()}`
      );
    }
    if (this.opts.expectPvkSha256 && pvk !== this.opts.expectPvkSha256.toLowerCase()) {
      throw new MinerError("PVK_MISMATCH", `node pvk_sha256 ${pvk} != expected ${this.opts.expectPvkSha256.toLowerCase()}`);
    }
    const prev = this.preflightInfo;
    if (prev) {
      if (prev.genesis_hash !== genesis || prev.pvk_sha256 !== pvk || prev.chain_id !== h.chain_id) {
        throw new MinerError(
          "NODE_PIN_MISMATCH",
          `failover node ${nodeUrl} pins (genesis=${genesis.slice(0, 12)}\u2026, pvk=${pvk.slice(0, 12)}\u2026) do not match the verified node`
        );
      }
    }
    const info = {
      node: nodeUrl,
      chain_id: h.chain_id,
      network_id: typeof h.network_id === "number" ? h.network_id : 1,
      genesis_hash: genesis,
      pvk_sha256: pvk,
      circuit_version: h.circuit_version,
      qc_phase: String(h.qc_phase ?? ""),
      height: Number(h.height ?? 0),
      finalized_height: Number(h.finalized_height ?? 0)
    };
    this.preflightInfo = info;
    this.log(
      `preflight: node=${info.node} chain_id=${info.chain_id} circuit_version=${info.circuit_version} genesis_hash=${info.genesis_hash} pvk_sha256=${info.pvk_sha256} height=${info.height} finalized_height=${info.finalized_height} qc_phase=${info.qc_phase}`
    );
    return info;
  }
  /** Handle `X-LEC-Load: limit/shed`: switch to the advertised/nodes failover or stop. */
  async failover(advertised) {
    const candidates = [];
    if (advertised) {
      try {
        candidates.push(normalizeNodeUrl(advertised, this.opts.allowInsecureLocalhost === true));
      } catch {
      }
    }
    for (const n of this.opts.nodes) {
      if (n !== this.currentNode && !candidates.includes(n)) candidates.push(n);
    }
    for (const cand of candidates) {
      try {
        const prevIndex = this.nodeIndex;
        const idx = this.opts.nodes.indexOf(cand);
        const target = idx >= 0 ? cand : this.currentNode;
        const saved = this.preflightInfo;
        this.preflightInfo = saved;
        const info = await this.probeNodePins(cand);
        if (info) {
          if (idx >= 0) this.nodeIndex = idx;
          this.failovers.push(cand);
          this.preflightInfo = saved;
          this.log(`failover: switched to ${cand} (X-LEC-Load limit/shed on ${this.currentNode})`);
          void prevIndex;
          return true;
        }
      } catch {
      }
    }
    return false;
  }
  async probeNodePins(nodeUrl) {
    const { res, body } = await this.requestJson(nodeUrl, "/health");
    if (res.status !== 200 || !body || body.ok !== true) return false;
    const h = body;
    let genesis;
    let pvk;
    try {
      genesis = assertHex64(h.genesis_hash, "genesis");
      pvk = assertHex64(h.pvk_sha256, "pvk");
    } catch {
      return false;
    }
    const pin = this.preflightInfo;
    if (!pin) return false;
    return genesis === pin.genesis_hash && pvk === pin.pvk_sha256 && h.chain_id === pin.chain_id;
  }
  /** Execute the mining loop. */
  async run() {
    if (this.opts.mode === "off") {
      this.log("mode=off: not mining (use --mode low|balanced to enable Light-PoW)");
      const pre = await this.preflight();
      return {
        mined: 0,
        blocks: [],
        stopped: "mode-off",
        dryRun: this.opts.dryRun === true,
        preflight: pre,
        failovers: [],
        warnBackoffs: 0
      };
    }
    const preflight = await this.preflight();
    const expectedGenesis = preflight.genesis_hash;
    const maxBlocks = this.opts.maxBlocks ?? Number.POSITIVE_INFINITY;
    const blocks = [];
    const dryRun = this.opts.dryRun === true;
    while (blocks.length < maxBlocks) {
      this.checkAborted();
      const tipOut = await this.requestJson(this.currentNode, "/v1/tip");
      const loadDecision = computeLoadPolicy(tipOut.res.headers.get("x-lec-load"), this.opts.baseIntervalMs, this.randomFn);
      if (loadDecision.kind === "failover" || tipOut.res.status === 503) {
        const switched = await this.failover(tipOut.res.headers.get("x-lec-failover"));
        if (!switched) {
          throw new MinerError(
            "LOAD_LIMIT",
            `${loadDecision.reason} on ${this.currentNode} and no failover node is available`
          );
        }
        continue;
      }
      if (loadDecision.kind === "backoff") {
        this.warnBackoffs++;
        this.log(`warn: ${loadDecision.reason} \u2192 sleeping ${loadDecision.delayMs}ms`);
        await this.sleepFn(loadDecision.delayMs);
        if (this.warnBackoffs > 8) {
          throw new MinerError("LOAD_WARN_PERSISTENT", "X-LEC-Load stayed warn after 8 \xD7 2\xD7 backoff cycles");
        }
        continue;
      }
      if (tipOut.res.status !== 200 || !tipOut.body) {
        const errBody = tipOut.body;
        throw new MinerError(
          "TIP_FAILED",
          `GET /v1/tip returned HTTP ${tipOut.res.status}${errBody?.error?.lec_code ? ` (${errBody.error.lec_code})` : ""}`
        );
      }
      const headerGenesis = tipOut.res.headers.get("x-lec-genesis");
      if (headerGenesis && headerGenesis.toLowerCase() !== expectedGenesis) {
        throw new MinerError("GENESIS_MISMATCH", "X-LEC-Genesis changed mid-run; refusing to mine");
      }
      const tip = tipOut.body;
      assertHex64(tip.hash, "tip.hash");
      assertHex64(tip.note_root, "tip.note_root");
      assertHex64(tip.nullifier_root, "tip.nullifier_root");
      assertHex64(tip.value_pools_root, "tip.value_pools_root");
      assertHex64(tip.turnstile_root, "tip.turnstile_root");
      assertHex64(tip.validator_set_root, "tip.validator_set_root");
      const powOut = await this.requestJson(this.currentNode, "/v1/pow");
      const powLoad = computeLoadPolicy(powOut.res.headers.get("x-lec-load"), this.opts.baseIntervalMs, this.randomFn);
      if (powLoad.kind === "failover" || powOut.res.status === 503) {
        const switched = await this.failover(powOut.res.headers.get("x-lec-failover"));
        if (!switched) throw new MinerError("LOAD_LIMIT", `${powLoad.reason} on /v1/pow`);
        continue;
      }
      if (powLoad.kind === "backoff") {
        this.warnBackoffs++;
        this.log(`warn: ${powLoad.reason} \u2192 sleeping ${powLoad.delayMs}ms`);
        await this.sleepFn(powLoad.delayMs);
        continue;
      }
      if (powOut.res.status !== 200 || !powOut.body) {
        throw new MinerError("POW_INFO_FAILED", `GET /v1/pow returned HTTP ${powOut.res.status}`);
      }
      const pow = powOut.body;
      if (pow.ok !== true || pow.genesis_hash.toLowerCase() !== expectedGenesis) {
        throw new MinerError("GENESIS_MISMATCH", "/v1/pow genesis_hash does not match the verified genesis");
      }
      if (pow.hash.toLowerCase() !== tip.hash.toLowerCase() || pow.next_height !== tip.height + 1) {
        continue;
      }
      if (pow.chain_id !== preflight.chain_id) {
        throw new MinerError("CHAIN_MISMATCH", "/v1/pow chain_id does not match preflight");
      }
      const nowSec = this.nowFn();
      const parentTs = BigInt(tip.timestamp);
      const timestamp = BigInt(Math.max(nowSec, tip.timestamp + 1));
      if (timestamp > BigInt(nowSec) + BigInt(MAX_FUTURE_DRIFT_SECONDS)) {
        throw new MinerError(
          "CLOCK_SKEW",
          `parent timestamp ${tip.timestamp} is ahead of local clock ${nowSec}; refusing to mine a future block`
        );
      }
      const address = this.opts.address ?? "byoc-miner";
      const header = {
        version: CLOUD_HEADER_VERSION,
        networkId: pow.network_id,
        height: BigInt(pow.next_height),
        prevHash: fromHex(tip.hash),
        timestamp,
        noteRoot: fromHex(tip.note_root),
        nullifierRoot: fromHex(tip.nullifier_root),
        valuePoolsRoot: fromHex(tip.value_pools_root),
        turnstileRoot: fromHex(tip.turnstile_root),
        validatorSetRoot: fromHex(tip.validator_set_root),
        noteTreeSize: BigInt(tip.note_tree_size),
        nullifierTreeSize: BigInt(tip.nullifier_tree_size),
        feeStep: BigInt(tip.fee_step),
        circuitVersion: pow.circuit_version,
        minerPk: sha256(utf8Encode(`LEC_BYOC_MINER_PK:${address}`)),
        payoutAddrHash: sha256(utf8Encode(`LEC_BYOC_PAYOUT:${address}`)),
        target: BigInt(pow.expected_target),
        nonce: 0n
      };
      if (parentTs > timestamp) throw new MinerError("BAD_TIMESTAMP", "computed timestamp behind parent");
      const solveStart = Date.now();
      let solved;
      try {
        solved = await solveLightPow(
          header,
          { genesisHash: expectedGenesis, chainId: preflight.chain_id },
          {
            maxIterations: this.opts.maxHashAttempts,
            yieldEvery: 1024,
            onBatch: () => this.sleepFn(0)
          }
        );
      } catch (err) {
        if (err instanceof Error && err.name === "LecError" && err.lecCode === "E-1110") {
          continue;
        }
        throw err;
      }
      const solveMs = Date.now() - solveStart;
      const minedHeader = { ...header, nonce: solved.nonce };
      const wire = encodeBlockWire(minedHeader, []);
      this.log(
        `solved block height=${header.height.toString()} target=${header.target.toString()} nonce=${solved.nonce.toString()} attempts=${solved.iterations} ms=${solveMs} hash=${solved.hashHex}`
      );
      if (dryRun) {
        this.log(`dry-run: would POST /v1/block (${wire.length} B) hash=${solved.hashHex} nonce=${solved.nonce}`);
        return {
          mined: 0,
          blocks: [],
          stopped: "dry-run",
          dryRun: true,
          preflight,
          failovers: [...this.failovers],
          warnBackoffs: this.warnBackoffs
        };
      }
      const submitRes = await this.submitBlock(this.currentNode, wire);
      if (submitRes.accepted) {
        const rec = {
          height: pow.next_height,
          hash: solved.hashHex,
          nonce: solved.nonce.toString(),
          attempts: solved.iterations,
          solveMs,
          target: header.target.toString(),
          node: this.currentNode
        };
        blocks.push(rec);
        this.log(`accepted: height=${rec.height} hash=${rec.hash} (${blocks.length}/${Number.isFinite(maxBlocks) ? maxBlocks : "\u221E"})`);
        if (blocks.length >= maxBlocks) break;
        if (this.opts.mode === "low" && this.opts.baseIntervalMs > 0) {
          await this.sleepFn(this.opts.baseIntervalMs);
        }
      } else if (submitRes.retry) {
        this.log(`retry: ${submitRes.reason}`);
        if (submitRes.retry === "failover") {
          const switched = await this.failover(submitRes.failoverUrl);
          if (!switched) throw new MinerError("LOAD_LIMIT", `${submitRes.reason}; no failover node available`);
        } else if (submitRes.retry === "backoff") {
          await this.sleepFn(submitRes.delayMs ?? this.opts.baseIntervalMs);
        }
        continue;
      }
    }
    return {
      mined: blocks.length,
      blocks,
      stopped: this.opts.signal?.aborted ? "aborted" : "max-blocks",
      dryRun,
      preflight,
      failovers: [...this.failovers],
      warnBackoffs: this.warnBackoffs
    };
  }
  async submitBlock(nodeUrl, wire) {
    let res;
    try {
      res = await this.fetchFn(new URL("/v1/block", nodeUrl).toString(), {
        method: "POST",
        headers: { "content-type": "application/lec-block", accept: "application/json" },
        body: wire
      });
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      return { accepted: false, retry: "backoff", reason: `network error: ${msg}` };
    }
    const text = await res.text();
    let body = null;
    try {
      body = text ? JSON.parse(text) : null;
    } catch {
      body = null;
    }
    const load = computeLoadPolicy(res.headers.get("x-lec-load"), this.opts.baseIntervalMs, this.randomFn);
    const errBody = body ?? {};
    const lecCode = errBody.error?.lec_code;
    const message = errBody.error?.message ?? `HTTP ${res.status}`;
    if (res.status === 202 || res.status === 200) {
      return { accepted: true, body: body ?? {} };
    }
    if (res.status === 503 || lecCode === "E-1102" || load.kind === "failover") {
      return {
        accepted: false,
        retry: "failover",
        reason: `${lecCode ?? "E-1102"}: ${message}`,
        failoverUrl: res.headers.get("x-lec-failover") ?? void 0
      };
    }
    if (lecCode === "E-1110" || lecCode === "E-1105") {
      return { accepted: false, retry: "refresh", reason: `${lecCode}: ${message}` };
    }
    if (load.kind === "backoff") {
      return { accepted: false, retry: "backoff", reason: `X-LEC-Load warn: ${message}`, delayMs: load.delayMs };
    }
    return { accepted: false, reason: `${lecCode ?? `HTTP_${res.status}`}: ${message}` };
  }
};
var CLI_HELP = `byoc-miner \u2014 Cloud-LEC LEC-Light-PoW miner (zero server credentials)

Usage:
  byoc-miner --node <https://node.example.org> [--node <backup url>] [options]

Options:
  --node <url>               Cloud-LEC Worker origin (repeatable; https only,
                             http://127.0.0.1 requires --allow-insecure-localhost)
  --address <string>         payout address label (minerPk/payoutAddrHash derived from it)
  --mode off|low|balanced    CPU preset (default: low; balanced is opt-in)
  --max-blocks <N>           stop after N accepted blocks
  --dry-run                  full preflight + solve, print the block, do NOT POST
  --expect-genesis <hex64>   refuse to mine unless /health genesis_hash matches
  --expect-pvk <hex64>       refuse to mine unless /health pvk_sha256 matches
  --base-interval-ms <N>     pacing interval for low mode + warn backoff (default 250)
  --allow-insecure-localhost allow http://127.0.0.1 / http://localhost (dev only)
  --json                     print the final summary as JSON
  --help                     show this help

This miner holds NO database URL, NO admin and NO service-role key; it only talks
to the node's public /health, /v1/tip, /v1/pow and /v1/block endpoints.
`;
function parseCliArgs(argv) {
  const out = {
    help: false,
    nodes: [],
    address: "byoc-miner",
    mode: "low",
    dryRun: false,
    baseIntervalMs: 250,
    allowInsecureLocalhost: false,
    json: false
  };
  const need = (i, flag) => {
    const v = argv[i + 1];
    if (v === void 0 || v.startsWith("--")) throw new MinerError("BAD_ARGS", `${flag} requires a value`);
    return v;
  };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    switch (a) {
      case "--help":
      case "-h":
        out.help = true;
        break;
      case "--node":
        out.nodes.push(need(i, a));
        i++;
        break;
      case "--address":
        out.address = need(i, a);
        i++;
        break;
      case "--mode": {
        const m = need(i, a);
        if (m !== "off" && m !== "low" && m !== "balanced") throw new MinerError("BAD_ARGS", `--mode must be off|low|balanced`);
        out.mode = m;
        i++;
        break;
      }
      case "--max-blocks": {
        const n = Number(need(i, a));
        if (!Number.isInteger(n) || n < 1) throw new MinerError("BAD_ARGS", "--max-blocks must be a positive integer");
        out.maxBlocks = n;
        i++;
        break;
      }
      case "--dry-run":
        out.dryRun = true;
        break;
      case "--expect-genesis":
        out.expectGenesisHash = need(i, a).toLowerCase();
        if (!HEX64.test(out.expectGenesisHash)) throw new MinerError("BAD_ARGS", "--expect-genesis must be 64 hex chars");
        i++;
        break;
      case "--expect-pvk":
        out.expectPvkSha256 = need(i, a).toLowerCase();
        if (!HEX64.test(out.expectPvkSha256)) throw new MinerError("BAD_ARGS", "--expect-pvk must be 64 hex chars");
        i++;
        break;
      case "--base-interval-ms": {
        const n = Number(need(i, a));
        if (!Number.isFinite(n) || n < 0) throw new MinerError("BAD_ARGS", "--base-interval-ms must be >= 0");
        out.baseIntervalMs = n;
        i++;
        break;
      }
      case "--allow-insecure-localhost":
        out.allowInsecureLocalhost = true;
        break;
      case "--json":
        out.json = true;
        break;
      default:
        throw new MinerError("BAD_ARGS", `unknown argument: ${a}`);
    }
  }
  if (!out.help && out.nodes.length === 0) {
    throw new MinerError("BAD_ARGS", "--node <url> is required (see --help)");
  }
  return out;
}
function buildMinerFromArgs(args, overrides = {}) {
  return new ByocMiner({
    nodes: args.nodes,
    allowInsecureLocalhost: args.allowInsecureLocalhost,
    address: args.address,
    mode: args.mode,
    ...args.maxBlocks !== void 0 ? { maxBlocks: args.maxBlocks } : {},
    dryRun: args.dryRun,
    ...args.expectGenesisHash ? { expectGenesisHash: args.expectGenesisHash } : {},
    ...args.expectPvkSha256 ? { expectPvkSha256: args.expectPvkSha256 } : {},
    baseIntervalMs: args.baseIntervalMs,
    ...overrides
  });
}
async function cliMain(argv) {
  let args;
  try {
    args = parseCliArgs(argv);
  } catch (err) {
    process.stderr.write(`${err instanceof Error ? err.message : String(err)}
`);
    return 2;
  }
  if (args.help) {
    process.stdout.write(CLI_HELP);
    return 0;
  }
  try {
    const miner = buildMinerFromArgs(args, {
      logger: args.json ? () => {
      } : (line) => process.stdout.write(`${line}
`)
    });
    const result = await miner.run();
    if (args.json) process.stdout.write(`${JSON.stringify(result)}
`);
    else {
      process.stdout.write(
        `done: mined=${result.mined} stopped=${result.stopped} genesis_hash=${result.preflight.genesis_hash} pvk_sha256=${result.preflight.pvk_sha256}
`
      );
    }
    return 0;
  } catch (err) {
    process.stderr.write(`${err instanceof Error ? err.message : String(err)}
`);
    return 1;
  }
}
var isEntrypoint = typeof process !== "undefined" && Array.isArray(process.argv) && process.argv[1] !== void 0 && (process.argv[1].endsWith("byoc-miner.ts") || process.argv[1].endsWith("byoc-miner.mjs") || process.argv[1].endsWith("byoc-miner.js"));
if (isEntrypoint && typeof process !== "undefined" && typeof process.exit === "function") {
  void cliMain(process.argv.slice(2)).then((code) => {
    process.exitCode = code;
  });
}
export {
  ByocMiner,
  CLI_HELP,
  LOAD_LIMIT_RATIO,
  LOAD_WARN_RATIO,
  MinerError,
  buildMinerFromArgs,
  computeLoadPolicy,
  normalizeNodeUrl,
  parseCliArgs
};
