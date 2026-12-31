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
var SOLO_REQ_CAP = 6500;
var SOLO_MAX_CLIENTS_HARD = 32;
var SOLO_MIN_INTERVAL_S = 60;
var SOLO_MAX_INTERVAL_S = 3600;
var HASHES_PER_INVOCATION = 96;
var CPU_GUARD_MS = 6;
var MINER_NONCE_DOMAIN = "LEC_MINER_NONCE_V1";
var MINER_CRON = "* * * * *";
var ECO_CRON = "*/2 * * * *";
var ALARM_BOOST_MS = 3e4;
var ALARM_BOOST_MAX_PER_DAY = 2880;
var MINER_GUARD_CRON = "*/15 * * * *";
var MAX_PROBES = 3;
var PROBE_TIMEOUT_MS = 3e3;
var MAX_WORK_RESPONSE_BYTES = 4096;
var PEER_SELECT_NOISE_WEIGHT = 0.35;
var PEER_SELECT_EWMA_WEIGHT = 0.25;
var LEASE_RATIO_BOTH_BOOST = 0.59;
var REQUESTS_LEASE_CAP_BOTH_BOOST = Math.floor(REQUESTS_LIMIT * LEASE_RATIO_BOTH_BOOST);
var ROWS_READ_LEASE_CAP_BOTH_BOOST = Math.floor(ROWS_READ_LIMIT * LEASE_RATIO_BOTH_BOOST);
var ROWS_WRITTEN_LEASE_CAP_BOTH_BOOST = Math.floor(ROWS_WRITTEN_LIMIT * LEASE_RATIO_BOTH_BOOST);
var MAX_DAILY_ROWS_WRITTEN_CEILING = Math.floor(ROWS_WRITTEN_LIMIT * 0.77);
var LOAD_WARN_RATIO = 0.65;
var MAX_EPOCH_NULLIFIERS = EPOCH_BLOCKS * MAX_ACTION_WEIGHT;
var MAX_OUTBOX_BYTES_PENDING = 64 * 1024 * 1024;
var PEER_CARD_MAX_TTL_SECONDS = 3600;
var PEER_CARD_MAX_FUTURE_SKEW_SECONDS = 60;
var PEER_ALLOWED_CAPABILITIES = ["edge", "archive", "ohttp-gw", "relay", "indexer", "data"];
var PEER_FORBIDDEN_CAPABILITIES = ["js", "wasm", "script", "scripts", "prove", "prover", "wallet", "wallet-script", "eval", "html"];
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

// src/sql.ts
function queryOne(sql, query, ...bindings) {
  const rows = sql.exec(query, ...bindings).toArray();
  return rows.length > 0 ? rows[0] : null;
}

// src/quota-lease.ts
function utcDay(nowSec) {
  if (!Number.isFinite(nowSec) || nowSec < 0) throw new RangeError(`invalid unix timestamp ${nowSec}`);
  return new Date(nowSec * 1e3).toISOString().slice(0, 10);
}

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
function blake3(data) {
  return new Blake3Hasher().update(data).finalize(32);
}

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
function isHexOfLength(v, byteLen) {
  return typeof v === "string" && v.length === byteLen * 2 && /^[0-9a-fA-F]+$/.test(v);
}
function utf8Encode(text) {
  return new TextEncoder().encode(text);
}
function canonicalJson(value) {
  if (value === null) return "null";
  const t = typeof value;
  if (t === "number") {
    if (!Number.isFinite(value)) throw new Error("canonicalJson: non-finite number");
    return JSON.stringify(value);
  }
  if (t === "string" || t === "boolean") return JSON.stringify(value);
  if (Array.isArray(value)) {
    return `[${value.map((v) => canonicalJson(v === void 0 ? null : v)).join(",")}]`;
  }
  if (t === "object") {
    const obj = value;
    const keys = Object.keys(obj).filter((k) => obj[k] !== void 0).sort();
    return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalJson(obj[k])}`).join(",")}}`;
  }
  throw new Error(`canonicalJson: unsupported value type ${t}`);
}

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

// src/peer-card.ts
var PeerCardError = class extends Error {
  constructor(reason, message) {
    super(message);
    this.reason = reason;
    this.name = "PeerCardError";
  }
};
function parseIPv4(host) {
  const parts = host.split(".");
  if (parts.length !== 4) return null;
  const out = [];
  for (const p of parts) {
    if (!/^\d{1,3}$/.test(p)) return null;
    const n = Number(p);
    if (n > 255) return null;
    out.push(n);
  }
  return out;
}
function parseIPv6(hostRaw) {
  let host = hostRaw;
  if (host.startsWith("[") && host.endsWith("]")) host = host.slice(1, -1);
  const zone = host.indexOf("%");
  if (zone >= 0) host = host.slice(0, zone);
  if (!host.includes(":")) return null;
  const doubleColon = host.split("::");
  if (doubleColon.length > 2) return null;
  const parseGroups = (s) => {
    if (s === "") return [];
    const groups2 = [];
    for (const part of s.split(":")) {
      if (part.includes(".")) {
        const v4 = parseIPv4(part);
        if (!v4) return null;
        groups2.push(v4[0] << 8 | v4[1], v4[2] << 8 | v4[3]);
        continue;
      }
      if (!/^[0-9a-fA-F]{1,4}$/.test(part)) return null;
      groups2.push(parseInt(part, 16));
    }
    return groups2;
  };
  if (doubleColon.length === 2) {
    const head = parseGroups(doubleColon[0]);
    const tail = parseGroups(doubleColon[1]);
    if (!head || !tail) return null;
    const missing = 8 - (head.length + tail.length);
    if (missing < 0) return null;
    return [...head, ...new Array(missing).fill(0), ...tail];
  }
  const groups = parseGroups(host);
  if (!groups || groups.length !== 8) return null;
  return groups;
}
function forbiddenIPv4Octets(o) {
  const [a, b, c] = o;
  if (a === 0) return true;
  if (a === 10) return true;
  if (a === 100 && b >= 64 && b <= 127) return true;
  if (a === 127) return true;
  if (a === 169 && b === 254) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  if (a === 192 && b === 0 && c === 0) return true;
  if (a === 192 && b === 0 && c === 2) return true;
  if (a === 192 && b === 88 && c === 99) return true;
  if (a === 198 && (b === 18 || b === 19)) return true;
  if (a === 198 && b === 51 && c === 100) return true;
  if (a === 203 && b === 0 && c === 113) return true;
  if (a >= 224) return true;
  return false;
}
function isForbiddenIPv4(ip) {
  const o = parseIPv4(ip);
  return o ? forbiddenIPv4Octets(o) : false;
}
function isForbiddenIPv6(ip) {
  const g2 = parseIPv6(ip);
  if (!g2) return false;
  const allZero = g2.every((x) => x === 0);
  if (allZero) return true;
  if (g2.slice(0, 7).every((x) => x === 0) && g2[7] === 1) return true;
  const first = g2[0];
  if ((first & 65024) === 64512) return true;
  if ((first & 65472) === 65152) return true;
  if ((first & 65472) === 65216) return true;
  if ((first & 65280) === 65280) return true;
  if (first === 8194) return true;
  if (first === 8193 && g2[1] === 0) return true;
  if (first === 8193 && g2[1] === 3512) return true;
  if (first === 256 && g2[1] === 0 && g2[2] === 0 && g2[3] === 0) return true;
  const isV4Translated = g2.slice(0, 4).every((x) => x === 0) && g2[4] === 65535 && g2[5] === 0;
  if (isV4Translated) return true;
  const isV4Mapped = g2.slice(0, 5).every((x) => x === 0) && g2[5] === 65535;
  const isNat64 = first === 100 && g2[1] === 65435 && g2.slice(2, 6).every((x) => x === 0);
  const isCompatibleV4 = g2.slice(0, 6).every((x) => x === 0);
  if (isV4Mapped || isNat64 || isCompatibleV4) {
    const a = g2[6] >> 8;
    const b = g2[6] & 255;
    const c = g2[7] >> 8;
    const d = g2[7] & 255;
    if (forbiddenIPv4Octets([a, b, c, d])) return true;
  }
  return false;
}
function isForbiddenAddress(ip) {
  return isForbiddenIPv4(ip) || isForbiddenIPv6(ip);
}
var IPV4_LIKE = /^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$/;
var NUMERIC_HOST = /^(?:\d+|0x[0-9a-fA-F]+)$/;
var OBFUSCATED_IP_LABEL = /^(?:0x[0-9a-fA-F]+|0[0-7]+|\d+)$/;
function isIpLiteralHost(hostRaw) {
  const host = hostRaw.toLowerCase();
  if (host.startsWith("[") || host.includes(":")) return true;
  if (IPV4_LIKE.test(host)) return true;
  if (NUMERIC_HOST.test(host)) return true;
  const labels = host.split(".");
  if (labels.length > 1 && labels.every((l) => OBFUSCATED_IP_LABEL.test(l))) return true;
  return false;
}
function assertHostAllowed(hostRaw, opts = {}) {
  let host = hostRaw.toLowerCase().replace(/\.$/, "");
  if (host.startsWith("[") && host.endsWith("]")) host = host.slice(1, -1);
  if (host === "") throw new PeerCardError("SSRF_FORBIDDEN_HOST", "empty host");
  if (isIpLiteralHost(hostRaw)) {
    if (opts.allowDevLoopback && (host === "127.0.0.1" || host === "::1")) return;
    if (isForbiddenAddress(host)) {
      throw new PeerCardError("SSRF_FORBIDDEN_IP", `SSRF guard: forbidden address ${hostRaw}`);
    }
    throw new PeerCardError("SSRF_FORBIDDEN_IP", `SSRF guard: IP literal host not allowed (${hostRaw})`);
  }
  if (host === "localhost" || host.endsWith(".localhost") || host.endsWith(".local") || host.endsWith(".internal") || host.endsWith(".home.arpa") || host === "metadata.google.internal" || host === "metadata" || host === "instance-data") {
    throw new PeerCardError("SSRF_FORBIDDEN_HOST", `SSRF guard: forbidden host ${hostRaw}`);
  }
}
var SCRIPT_PATH = /\.(?:js|mjs|cjs|wasm|html?|svg|swf)$/i;
function validatePeerUrl(urlStr, opts = {}) {
  if (typeof urlStr !== "string" || urlStr.length === 0 || urlStr.length > 512) {
    throw new PeerCardError("INVALID_FIELD", "peer url must be a non-empty string (<= 512 chars)");
  }
  let url;
  try {
    url = new URL(urlStr);
  } catch {
    throw new PeerCardError("INVALID_FIELD", `peer url is not a valid URL: ${urlStr}`);
  }
  const isDevLoopback = opts.allowDevLoopback === true && url.hostname === "127.0.0.1" && url.protocol === "http:";
  if (url.protocol !== "https:" && !isDevLoopback) {
    throw new PeerCardError("NOT_HTTPS", `SSRF guard: only https:// peer urls are allowed (got ${url.protocol})`);
  }
  if (url.username !== "" || url.password !== "") {
    throw new PeerCardError("CREDENTIALS_IN_URL", "SSRF guard: userinfo (user:pass@) is forbidden in peer urls");
  }
  if (url.port !== "" && url.port !== "443") {
    if (!(isDevLoopback && url.port !== "")) {
      throw new PeerCardError("FORBIDDEN_PORT", `SSRF guard: port ${url.port} is not allowed (only 443)`);
    }
  }
  assertHostAllowed(url.hostname, opts);
  if (SCRIPT_PATH.test(url.pathname)) {
    throw new PeerCardError("NON_DATA_ONLY_URL", `peer url must be a data endpoint, refusing script/wasm path ${url.pathname}`);
  }
  return url;
}
var SMALL_ORDER_ED25519 = /* @__PURE__ */ new Set([
  "0000000000000000000000000000000000000000000000000000000000000000",
  "0100000000000000000000000000000000000000000000000000000000000000",
  "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
  "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157",
  "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
  "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
  "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
  "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
  "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
  "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05"
]);
function isSmallOrderEd25519Point(bytes) {
  if (bytes.length !== 32) return false;
  return SMALL_ORDER_ED25519.has(toHex(bytes));
}
var STORAGE_BACKENDS = /* @__PURE__ */ new Set(["neon", "supabase", "do", "purecf"]);
function isInt(v) {
  return typeof v === "number" && Number.isSafeInteger(v) && v >= 0;
}
function validateOperatorId(operatorId) {
  if (typeof operatorId !== "string" || operatorId.length === 0 || operatorId.length > 200) {
    throw new PeerCardError("INVALID_FIELD", "operator_id must be a non-empty string");
  }
  const ed = /^ed25519:([0-9a-fA-F]{64})$/.exec(operatorId);
  if (ed) {
    const keyHex = ed[1].toLowerCase();
    if (SMALL_ORDER_ED25519.has(keyHex)) {
      throw new PeerCardError("SMALL_ORDER_KEY", "operator_id is a small-order Ed25519 point");
    }
    return;
  }
  if (/^domain:[a-z0-9.-]+$/i.test(operatorId)) return;
  if (/^[a-z0-9-]+(\.[a-z0-9-]+)+$/i.test(operatorId)) return;
  throw new PeerCardError("INVALID_FIELD", `operator_id must be ed25519:<64hex>, domain:<fqdn> or an FQDN (got ${operatorId})`);
}
function validateCapabilities(caps) {
  if (!Array.isArray(caps)) throw new PeerCardError("INVALID_FIELD", "capabilities must be an array");
  const out = [];
  const allowed = new Set(PEER_ALLOWED_CAPABILITIES);
  const forbidden = new Set(PEER_FORBIDDEN_CAPABILITIES);
  for (const c of caps) {
    if (typeof c !== "string") throw new PeerCardError("INVALID_FIELD", "capability must be a string");
    const norm = c.toLowerCase();
    if (forbidden.has(norm) || !allowed.has(norm)) {
      throw new PeerCardError(
        "FORBIDDEN_CAPABILITY",
        `capability "${c}" rejected: PeerCards are data-only (allowed: ${PEER_ALLOWED_CAPABILITIES.join(", ")})`
      );
    }
    out.push(norm);
  }
  return out;
}
function validatePeerCard(card, opts) {
  if (card === null || typeof card !== "object") {
    throw new PeerCardError("INVALID_FIELD", "PeerCard must be an object");
  }
  const c = card;
  if (!isHexOfLength(c.node_id, 32)) throw new PeerCardError("INVALID_FIELD", "node_id must be 32-byte hex");
  const nodeHex = c.node_id.toLowerCase();
  if (SMALL_ORDER_ED25519.has(nodeHex)) {
    throw new PeerCardError("SMALL_ORDER_KEY", "node_id is a small-order Ed25519 point");
  }
  if (typeof c.url !== "string") throw new PeerCardError("INVALID_FIELD", "url missing");
  validatePeerUrl(c.url, { allowDevLoopback: opts.allowDevLoopback });
  if (!isHexOfLength(c.genesis_hash, 32)) throw new PeerCardError("INVALID_FIELD", "genesis_hash must be 32-byte hex");
  if (typeof c.chain_id !== "string" || c.chain_id.length === 0) {
    throw new PeerCardError("INVALID_FIELD", "chain_id missing");
  }
  validateOperatorId(c.operator_id);
  if (c.operator_tag !== void 0 && (typeof c.operator_tag !== "string" || c.operator_tag.length > 64)) {
    throw new PeerCardError("INVALID_FIELD", "operator_tag must be <= 64 chars");
  }
  if (typeof c.storage_backend !== "string" || !STORAGE_BACKENDS.has(c.storage_backend)) {
    throw new PeerCardError("INVALID_FIELD", "storage_backend must be neon|supabase|do|purecf");
  }
  const capabilities = validateCapabilities(c.capabilities);
  if (!isInt(c.height) || !isInt(c.finalized_height)) {
    throw new PeerCardError("INVALID_FIELD", "height/finalized_height must be non-negative integers");
  }
  if (!isHexOfLength(c.head_root, 32)) throw new PeerCardError("INVALID_FIELD", "head_root must be 32-byte hex");
  if (!isHexOfLength(c.checkpoint_hash, 32)) {
    throw new PeerCardError("INVALID_FIELD", "checkpoint_hash must be 32-byte hex");
  }
  if (!isInt(c.ts) || !isInt(c.valid_until)) {
    throw new PeerCardError("INVALID_FIELD", "ts/valid_until must be unix seconds");
  }
  if (!isHexOfLength(c.sig, 64)) throw new PeerCardError("INVALID_FIELD", "sig must be 64-byte hex");
  if (c.pvk_sha256 !== void 0 && !isHexOfLength(c.pvk_sha256, 32)) {
    throw new PeerCardError("INVALID_FIELD", "pvk_sha256 must be 32-byte hex (64 chars)");
  }
  let soloAdmission;
  if (c.solo_admission !== void 0) {
    const s = c.solo_admission;
    if (s === null || typeof s !== "object" || Array.isArray(s)) {
      throw new PeerCardError("INVALID_FIELD", "solo_admission must be an object");
    }
    if (typeof s.enabled !== "boolean") {
      throw new PeerCardError("INVALID_FIELD", "solo_admission.enabled must be a boolean");
    }
    if (typeof s.req_per_day !== "number" || !Number.isSafeInteger(s.req_per_day) || s.req_per_day < 0 || s.req_per_day > SOLO_REQ_CAP) {
      throw new PeerCardError(
        "INVALID_FIELD",
        `solo_admission.req_per_day must be an integer in [0, ${SOLO_REQ_CAP}] (fail-closed)`
      );
    }
    if (typeof s.max_clients !== "number" || !Number.isSafeInteger(s.max_clients) || s.max_clients < 1 || s.max_clients > SOLO_MAX_CLIENTS_HARD) {
      throw new PeerCardError("INVALID_FIELD", `solo_admission.max_clients must be an integer in [1, ${SOLO_MAX_CLIENTS_HARD}]`);
    }
    if (typeof s.min_interval_s !== "number" || !Number.isSafeInteger(s.min_interval_s) || s.min_interval_s < SOLO_MIN_INTERVAL_S || s.min_interval_s > SOLO_MAX_INTERVAL_S) {
      throw new PeerCardError(
        "INVALID_FIELD",
        `solo_admission.min_interval_s must be an integer in [${SOLO_MIN_INTERVAL_S}, ${SOLO_MAX_INTERVAL_S}]`
      );
    }
    soloAdmission = {
      enabled: s.enabled,
      req_per_day: s.req_per_day,
      max_clients: s.max_clients,
      min_interval_s: s.min_interval_s
    };
  }
  if (c.chain_id !== opts.chainId) {
    throw new PeerCardError("WRONG_CHAIN", `chain_id ${c.chain_id} does not match ${opts.chainId}`);
  }
  if (c.genesis_hash.toLowerCase() !== opts.genesisHash.toLowerCase()) {
    throw new PeerCardError("WRONG_CHAIN", "genesis_hash does not match local genesis");
  }
  if (opts.expectedNetworkId !== void 0) {
    if (c.network_id !== opts.expectedNetworkId) {
      throw new PeerCardError("WRONG_NETWORK", `network_id ${String(c.network_id)} does not match ${opts.expectedNetworkId}`);
    }
  } else if (c.network_id !== void 0 && !isInt(c.network_id)) {
    throw new PeerCardError("INVALID_FIELD", "network_id must be an integer");
  }
  if (c.valid_until <= c.ts) throw new PeerCardError("INVALID_FIELD", "valid_until must be > ts");
  if (c.valid_until - c.ts > PEER_CARD_MAX_TTL_SECONDS) {
    throw new PeerCardError("TTL_TOO_LONG", `PeerCard TTL ${c.valid_until - c.ts}s exceeds ${PEER_CARD_MAX_TTL_SECONDS}s`);
  }
  if (opts.now > c.valid_until) {
    throw new PeerCardError("EXPIRED", `PeerCard expired at ${c.valid_until} (now ${opts.now})`);
  }
  if (c.ts > opts.now + PEER_CARD_MAX_FUTURE_SKEW_SECONDS) {
    throw new PeerCardError("FUTURE_CARD", `PeerCard ts ${c.ts} is in the future`);
  }
  if (c.height < c.finalized_height) {
    throw new PeerCardError("INVALID_FIELD", "height cannot be below finalized_height");
  }
  const maxDelta = opts.maxHeightDelta ?? 64;
  if (c.height - c.finalized_height > maxDelta) {
    throw new PeerCardError("HEIGHT_GAP", `height gap ${c.height - c.finalized_height} exceeds ${maxDelta}`);
  }
  if (opts.verifiedOperators) {
    const set = opts.verifiedOperators instanceof Set ? opts.verifiedOperators : new Set(opts.verifiedOperators);
    if (!set.has(c.operator_id)) {
      throw new PeerCardError("UNVERIFIED_OPERATOR", `operator ${c.operator_id} is not in the verified registry`);
    }
  }
  return {
    node_id: nodeHex,
    url: c.url,
    genesis_hash: c.genesis_hash.toLowerCase(),
    chain_id: c.chain_id,
    ...c.network_id !== void 0 ? { network_id: c.network_id } : {},
    operator_id: c.operator_id,
    ...c.operator_tag !== void 0 ? { operator_tag: c.operator_tag } : {},
    storage_backend: c.storage_backend,
    capabilities,
    height: c.height,
    finalized_height: c.finalized_height,
    head_root: c.head_root.toLowerCase(),
    checkpoint_hash: c.checkpoint_hash.toLowerCase(),
    ...c.pvk_sha256 !== void 0 ? { pvk_sha256: c.pvk_sha256.toLowerCase() } : {},
    ...soloAdmission !== void 0 ? { solo_admission: soloAdmission } : {},
    ts: c.ts,
    valid_until: c.valid_until,
    sig: c.sig.toLowerCase()
  };
}
function peerCardSigningBytes(card) {
  const { sig: _sig, ...unsigned } = card;
  return utf8Encode(canonicalJson(unsigned));
}
async function verifyPeerCardSignature(card) {
  const keyBytes = fromHex(card.node_id);
  if (isSmallOrderEd25519Point(keyBytes)) return false;
  try {
    const key = await crypto.subtle.importKey("raw", keyBytes, { name: "Ed25519" }, false, ["verify"]);
    const ok = await crypto.subtle.verify({ name: "Ed25519" }, key, fromHex(card.sig), peerCardSigningBytes(card));
    return ok === true;
  } catch {
    return false;
  }
}
async function validatePeerCardWithSignature(card, opts) {
  const valid = validatePeerCard(card, opts);
  const ok = await verifyPeerCardSignature(valid);
  if (!ok) throw new PeerCardError("BAD_SIGNATURE", "PeerCard Ed25519 signature is invalid");
  return valid;
}

// src/peer-selector.ts
function isHttpsOrigin(value) {
  try {
    const u = new URL(value);
    if (u.protocol !== "https:") return false;
    if (u.username || u.password) return false;
    if (u.pathname && u.pathname !== "/" || u.search || u.hash) return false;
    return Boolean(u.hostname);
  } catch {
    return false;
  }
}
function assertSsrfSafeHost(url) {
  const host = url.hostname.replace(/^\[|\]$/g, "");
  if (isIpLiteralHost(host) || host.includes(":")) {
    if (isForbiddenAddress(host)) {
      throw new Error(`SSRF guard: forbidden address ${host}`);
    }
    throw new Error(`SSRF guard: IP literal host not allowed (${host})`);
  }
}
function assertAllowedPeerOrigin(urlStr) {
  if (!isHttpsOrigin(urlStr)) {
    throw new Error("peer url must be a bare https origin (no path/query/credentials)");
  }
  const url = validatePeerUrl(urlStr);
  assertSsrfSafeHost(url);
  return url;
}
function assertAllowedRegistryUrl(urlStr) {
  const url = validatePeerUrl(urlStr);
  assertSsrfSafeHost(url);
  return url;
}
function parseQuotaHeader(value) {
  if (typeof value !== "string" || value.trim() === "") return null;
  const out = {};
  for (const part of value.split(";")) {
    const [k, v] = part.split("=").map((s) => s === void 0 ? "" : s.trim());
    if (!k || v === void 0 || v === "") continue;
    if (k === "read" || k === "write" || k === "req" || k === "solo") {
      if (!/^\d{1,3}$/.test(v)) return null;
      const n = Number(v);
      if (!Number.isSafeInteger(n) || n < 0 || n > 100) return null;
      out[k] = n;
    } else if (k === "reset") {
      if (!/^\d{1,12}$/.test(v)) return null;
      const n = Number(v);
      if (!Number.isSafeInteger(n) || n < 0) return null;
      out.reset = n;
    }
  }
  if (out.read === void 0 || out.write === void 0 || out.req === void 0 || out.solo === void 0 || out.reset === void 0) {
    return null;
  }
  const maxPct = Math.max(out.read, out.write, out.req, out.solo);
  return { read: out.read, write: out.write, req: out.req, solo: out.solo, reset: out.reset, maxPct };
}
function parseLoadHeader(value) {
  const v = (value ?? "").trim().toLowerCase();
  if (v === "ok") return "ok";
  if (v === "warn") return "warn";
  if (v === "limit") return "limit";
  if (v === "shed" || v === "paused") return "shed";
  return "limit";
}
var HEX64 = /^[0-9a-f]{64}$/;
var DECIMAL = /^\d{1,80}$/;
function validateWorkBody(body, pins, nowSec) {
  if (body === null || typeof body !== "object" || Array.isArray(body)) {
    return { ok: false, reason: "work_body_not_object" };
  }
  const b = body;
  const hex = (v) => typeof v === "string" && HEX64.test(v.toLowerCase());
  if (!hex(b.genesis_hash) || b.genesis_hash.toLowerCase() !== pins.genesisHash.toLowerCase()) {
    return { ok: false, reason: "genesis_mismatch", pinMismatch: true };
  }
  if (!hex(b.pvk_sha256) || b.pvk_sha256.toLowerCase() !== pins.pvkSha256.toLowerCase()) {
    return { ok: false, reason: "pvk_mismatch", pinMismatch: true };
  }
  if (typeof b.chain_id !== "string" || b.chain_id !== pins.chainId) {
    return { ok: false, reason: "chain_mismatch", pinMismatch: true };
  }
  const expectedCircuit = pins.circuitVersion ?? 3;
  if (b.circuit_version !== expectedCircuit) {
    return { ok: false, reason: "circuit_version_mismatch", pinMismatch: true };
  }
  if (pins.networkId !== void 0 && b.network_id !== pins.networkId) {
    return { ok: false, reason: "network_mismatch", pinMismatch: true };
  }
  if (typeof b.height !== "number" || !Number.isSafeInteger(b.height) || b.height < 0) {
    return { ok: false, reason: "bad_height" };
  }
  if (b.next_height !== b.height + 1) {
    return { ok: false, reason: "bad_next_height" };
  }
  if (!hex(b.hash)) return { ok: false, reason: "bad_hash" };
  if (!hex(b.prev_hash)) return { ok: false, reason: "bad_prev_hash" };
  if (typeof b.expected_target !== "string" || !DECIMAL.test(b.expected_target)) {
    return { ok: false, reason: "bad_expected_target" };
  }
  let target;
  try {
    target = BigInt(b.expected_target);
  } catch {
    return { ok: false, reason: "bad_expected_target" };
  }
  if (target <= 0n || target > MAX_TARGET_U64) {
    return { ok: false, reason: "expected_target_out_of_range" };
  }
  if (typeof b.timestamp !== "number" || !Number.isSafeInteger(b.timestamp) || b.timestamp < 0) {
    return { ok: false, reason: "bad_timestamp" };
  }
  if (b.timestamp > nowSec + MAX_FUTURE_DRIFT_SECONDS) {
    return { ok: false, reason: "timestamp_too_far_future" };
  }
  return { ok: true };
}
async function webcryptoHmacSha256(key, message) {
  const k = await crypto.subtle.importKey("raw", key, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return new Uint8Array(await crypto.subtle.sign("HMAC", k, message));
}
async function weightedNoise(minerId, nodeIdHex, nowSec, hmac = webcryptoHmacSha256) {
  const bucket = Math.floor(nowSec / 300);
  const nodeBytes = isHexOfLength(nodeIdHex, 32) ? fromHex(nodeIdHex) : utf8Encode(nodeIdHex);
  const bucketBytes = utf8Encode(String(bucket));
  const msg = new Uint8Array(nodeBytes.length + bucketBytes.length);
  msg.set(nodeBytes, 0);
  msg.set(bucketBytes, nodeBytes.length);
  const mac = await hmac(utf8Encode(minerId), msg);
  const u32 = (mac[0] << 24 | mac[1] << 16 | mac[2] << 8 | mac[3]) >>> 0;
  return u32 / 4294967296;
}
function ewmaPenalty(health) {
  if (!health) return 0;
  const err = Number.isFinite(health.ewmaErrorRate) ? Math.max(0, health.ewmaErrorRate ?? 0) : 0;
  const rtt = Number.isFinite(health.ewmaRttMs) ? Math.max(0, health.ewmaRttMs ?? 0) : 0;
  return Math.min(1, Math.max(0, 4 * err + rtt / 1e3));
}
function computeRankScore(knownMaxPct, noise, health) {
  const pct = Number.isFinite(knownMaxPct) ? Math.min(100, Math.max(0, knownMaxPct)) : 100;
  return pct / 100 + PEER_SELECT_NOISE_WEIGHT * noise + PEER_SELECT_EWMA_WEIGHT * ewmaPenalty(health);
}
function healthFor(map, nodeId) {
  if (!map) return void 0;
  if (typeof map.get === "function") {
    return map.get(nodeId);
  }
  return map[nodeId];
}
async function rankCandidates(cards, pins, minerId, nowSec, opts = {}) {
  const rejected = [];
  const valid = [];
  for (const raw of cards) {
    const maybe = raw && typeof raw === "object" ? raw : {};
    const nodeId = typeof maybe.node_id === "string" ? maybe.node_id.toLowerCase() : void 0;
    const url = typeof maybe.url === "string" ? maybe.url : void 0;
    try {
      const card = await validatePeerCardWithSignature(raw, {
        now: nowSec,
        genesisHash: pins.genesisHash,
        chainId: pins.chainId,
        ...pins.networkId !== void 0 ? { expectedNetworkId: pins.networkId } : {}
      });
      if (!isHexOfLength(card.pvk_sha256, 32) || card.pvk_sha256.toLowerCase() !== pins.pvkSha256.toLowerCase()) {
        rejected.push({ node_id: card.node_id, url: card.url, reason: "pvk_sha256_mismatch" });
        continue;
      }
      if (pins.pinnedPubkeys && pins.pinnedPubkeys.length > 0 && !pins.pinnedPubkeys.includes(card.node_id.toLowerCase())) {
        rejected.push({ node_id: card.node_id, url: card.url, reason: "pubkey_not_pinned" });
        continue;
      }
      if (card.solo_admission?.enabled !== true) {
        rejected.push({ node_id: card.node_id, url: card.url, reason: "solo_admission_disabled" });
        continue;
      }
      assertAllowedPeerOrigin(card.url);
      if (opts.excluded && opts.excluded.has(card.node_id)) continue;
      valid.push(card);
    } catch (err) {
      rejected.push({
        ...nodeId ? { node_id: nodeId } : {},
        ...url ? { url } : {},
        reason: err instanceof Error ? err.message : String(err)
      });
    }
  }
  const ranked = [];
  for (const card of valid) {
    const noise = await weightedNoise(minerId, card.node_id, nowSec);
    const h = healthFor(opts.health, card.node_id);
    const score = computeRankScore(h?.maxPct ?? 0, noise, h);
    ranked.push({ card, score, noise });
  }
  ranked.sort((a, b) => a.score === b.score ? a.card.node_id.localeCompare(b.card.node_id) : a.score - b.score);
  return { ranked, rejected };
}
async function readCappedText(res, maxBytes) {
  const body = res.body;
  if (body && typeof body.getReader === "function") {
    const reader = body.getReader();
    const chunks = [];
    let total = 0;
    try {
      for (; ; ) {
        const { done, value } = await reader.read();
        if (done) break;
        if (value && value.byteLength > 0) {
          total += value.byteLength;
          if (total > maxBytes) {
            try {
              await reader.cancel();
            } catch {
            }
            return { ok: false, reason: "response_too_large" };
          }
          chunks.push(value);
        }
      }
    } finally {
      try {
        reader.releaseLock();
      } catch {
      }
    }
    const out = new Uint8Array(total);
    let off = 0;
    for (const c of chunks) {
      out.set(c, off);
      off += c.byteLength;
    }
    return { ok: true, text: new TextDecoder().decode(out) };
  }
  const buf = new Uint8Array(await res.arrayBuffer());
  if (buf.byteLength > maxBytes) return { ok: false, reason: "response_too_large" };
  return { ok: true, text: new TextDecoder().decode(buf) };
}
function makeTimeoutSignal(ms) {
  if (typeof AbortSignal !== "undefined" && typeof AbortSignal.timeout === "function") {
    return { signal: AbortSignal.timeout(ms), clear: () => void 0 };
  }
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(new Error("probe timeout")), ms);
  return { signal: ctrl.signal, clear: () => clearTimeout(timer) };
}
async function probeWork(card, pins, minerId, nowSec, opts = {}) {
  const t0 = opts.nowMs ? opts.nowMs() : Date.now();
  const rtt = () => Math.max(0, Math.round((opts.nowMs ? opts.nowMs() : Date.now()) - t0));
  let origin;
  try {
    origin = assertAllowedPeerOrigin(card.url);
  } catch (err) {
    return {
      card,
      healthy: false,
      ok: false,
      permanentReject: true,
      reason: err instanceof Error ? err.message : String(err),
      rttMs: rtt()
    };
  }
  const fetchImpl = opts.fetchImpl ?? ((input, init) => fetch(input, init));
  const timeoutMs = Math.min(Math.max(1, opts.timeoutMs ?? PROBE_TIMEOUT_MS), PROBE_TIMEOUT_MS);
  const workUrl = `${origin.origin}/v1/work`;
  const timeout = makeTimeoutSignal(timeoutMs);
  let res;
  try {
    res = await fetchImpl(workUrl, {
      method: "GET",
      redirect: "error",
      credentials: "omit",
      headers: { accept: "application/json", "X-LEC-Miner-Id": minerId },
      signal: timeout.signal
    });
  } catch (err) {
    const msg = err instanceof Error ? `${err.name}: ${err.message}` : String(err);
    const isRedirect = /redirect/i.test(msg);
    const isAbort = /abort|timeout/i.test(msg);
    return {
      card,
      healthy: false,
      ok: false,
      permanentReject: isRedirect,
      reason: isRedirect ? "redirect_forbidden" : isAbort ? "timeout" : "network_error",
      rttMs: rtt()
    };
  } finally {
    timeout.clear();
  }
  const rttMs = rtt();
  if (res.status >= 300 && res.status < 400) {
    return { card, status: res.status, healthy: false, ok: false, permanentReject: true, reason: "redirect_forbidden", rttMs };
  }
  if (res.status !== 200) {
    return {
      card,
      status: res.status,
      healthy: false,
      ok: false,
      reason: `http_${res.status}`,
      rttMs
    };
  }
  let text;
  try {
    const capped = await readCappedText(res, MAX_WORK_RESPONSE_BYTES);
    if (!capped.ok) {
      return { card, status: res.status, healthy: false, ok: false, reason: capped.reason, rttMs };
    }
    text = capped.text;
  } catch {
    return { card, status: res.status, healthy: false, ok: false, reason: "body_read_error", rttMs };
  }
  let body;
  try {
    body = text.length > 0 ? JSON.parse(text) : null;
  } catch {
    return { card, status: res.status, healthy: false, ok: false, reason: "bad_json", rttMs };
  }
  const v = validateWorkBody(body, pins, nowSec);
  if (!v.ok) {
    return {
      card,
      status: res.status,
      healthy: false,
      ok: false,
      permanentReject: v.pinMismatch === true,
      reason: v.reason ?? "invalid_work_body",
      body,
      rttMs
    };
  }
  const load = parseLoadHeader(res.headers.get("x-lec-load"));
  const quota = parseQuotaHeader(res.headers.get("x-lec-quota"));
  if (!quota) {
    return { card, status: res.status, healthy: false, ok: false, load, quota: null, reason: "bad_quota_header", body, rttMs };
  }
  const belowWarn = quota.maxPct < Math.round(LOAD_WARN_RATIO * 100);
  const healthy = load === "ok" && belowWarn;
  return {
    card,
    status: res.status,
    healthy,
    ok: true,
    ...healthy ? {} : { reason: load !== "ok" ? `load_${load}` : "load_warn" },
    load,
    quota,
    maxPct: quota.maxPct,
    body,
    rttMs
  };
}
async function selectWorkNode(cards, pins, minerId, nowSec, opts = {}) {
  const { ranked, rejected } = await rankCandidates(cards, pins, minerId, nowSec, opts);
  const maxProbes = Math.min(Math.max(1, opts.maxProbes ?? MAX_PROBES), MAX_PROBES);
  const probes = [];
  const probed = /* @__PURE__ */ new Set();
  for (const cand of ranked) {
    if (probes.length >= maxProbes) break;
    if (probed.has(cand.card.node_id)) continue;
    probed.add(cand.card.node_id);
    const result = await probeWork(cand.card, pins, minerId, nowSec, opts);
    probes.push(result);
    if (result.permanentReject) {
      rejected.push({ node_id: cand.card.node_id, url: cand.card.url, reason: result.reason ?? "permanent_reject" });
      continue;
    }
    if (result.healthy) {
      return { node: result, probes, rejected, ranked };
    }
  }
  return { node: null, probes, rejected, ranked };
}
function shouldFailover(status, loadHeader, lecCode) {
  if (status === 202 || status === 200) return { failover: false, permanentReject: false, stale: false, reason: "accepted" };
  if (lecCode === "E-1105" || status === 409 && lecCode === "E-1105") {
    return { failover: false, permanentReject: false, stale: true, reason: "stale_parent" };
  }
  if (status !== null && status >= 300 && status < 400) {
    return { failover: true, permanentReject: true, stale: false, reason: "redirect_forbidden" };
  }
  if (status === 409) return { failover: false, permanentReject: false, stale: true, reason: "conflict" };
  const load = parseLoadHeader(loadHeader ?? "ok");
  if (status === 503 || status === 429 || status === null) {
    return { failover: true, permanentReject: false, stale: false, reason: status === null ? "timeout_or_network" : `http_${status}` };
  }
  if (load === "limit" || load === "shed") {
    return { failover: true, permanentReject: false, stale: false, reason: `load_${load}` };
  }
  if (lecCode === "E-1102" || lecCode === "E-1107") {
    return { failover: true, permanentReject: false, stale: false, reason: lecCode };
  }
  return { failover: false, permanentReject: false, stale: false, reason: `http_${status}` };
}

// src/cloud-miner.ts
var MinerError = class extends Error {
  constructor(code, message) {
    super(`${code}: ${message}`);
    this.code = code;
    this.name = "MinerError";
  }
};
var HEX642 = /^[0-9a-f]{64}$/;
var DECIMAL2 = /^\d{1,80}$/;
function hexField(b, name) {
  const v = b[name];
  if (typeof v !== "string" || !HEX642.test(v.toLowerCase())) {
    throw new MinerError("BAD_WORK", `${name} must be 64-char hex`);
  }
  return v.toLowerCase();
}
function intField(b, name, min = 0) {
  const v = b[name];
  if (typeof v !== "number" || !Number.isSafeInteger(v) || v < min) {
    throw new MinerError("BAD_WORK", `${name} must be a non-negative safe integer`);
  }
  return v;
}
function parseWorkBody(body, nowSec, pins) {
  if (body === null || typeof body !== "object" || Array.isArray(body)) {
    throw new MinerError("BAD_WORK", "work body must be a JSON object");
  }
  const b = body;
  const chain_id = typeof b.chain_id === "string" && b.chain_id.length > 0 ? b.chain_id : null;
  if (!chain_id) throw new MinerError("BAD_WORK", "chain_id missing");
  const pinnedNetworkId = pins?.networkId;
  let network_id;
  if (b.network_id !== void 0) {
    if (typeof b.network_id !== "number" || !Number.isSafeInteger(b.network_id) || b.network_id < 0 || b.network_id > 255) {
      throw new MinerError("BAD_WORK", "network_id must be a u8 safe integer (0..255)");
    }
    if (pinnedNetworkId !== void 0 && b.network_id !== pinnedNetworkId) {
      throw new MinerError("BAD_WORK", `network_id ${b.network_id} does not match pinned network ${pinnedNetworkId}`);
    }
    network_id = b.network_id;
  } else if (pinnedNetworkId !== void 0 && Number.isSafeInteger(pinnedNetworkId) && pinnedNetworkId >= 0 && pinnedNetworkId <= 255) {
    network_id = pinnedNetworkId;
  } else {
    throw new MinerError("BAD_WORK", "network_id missing");
  }
  const genesis_hash = hexField(b, "genesis_hash");
  const pvk_sha256 = hexField(b, "pvk_sha256");
  const circuit_version = intField(b, "circuit_version", 1);
  const height = intField(b, "height", 0);
  const next_height = intField(b, "next_height", 1);
  if (next_height !== height + 1) throw new MinerError("BAD_WORK", `next_height ${next_height} != height+1 (${height + 1})`);
  const hash = hexField(b, "hash");
  const prev_hash = hexField(b, "prev_hash");
  const timestamp = intField(b, "timestamp", 0);
  if (nowSec !== void 0 && timestamp > nowSec + MAX_FUTURE_DRIFT_SECONDS) {
    throw new MinerError("BAD_WORK", `timestamp ${timestamp} is too far in the future (now ${nowSec})`);
  }
  const note_root = hexField(b, "note_root");
  const nullifier_root = hexField(b, "nullifier_root");
  const value_pools_root = hexField(b, "value_pools_root");
  const turnstile_root = hexField(b, "turnstile_root");
  const validator_set_root = hexField(b, "validator_set_root");
  const note_tree_size = intField(b, "note_tree_size", 0);
  const nullifier_tree_size = intField(b, "nullifier_tree_size", 0);
  const fee_step = intField(b, "fee_step", 0);
  if (typeof b.expected_target !== "string" || !DECIMAL2.test(b.expected_target)) {
    throw new MinerError("BAD_WORK", "expected_target must be a decimal string");
  }
  let target;
  try {
    target = BigInt(b.expected_target);
  } catch {
    throw new MinerError("BAD_WORK", "expected_target is not an integer");
  }
  if (target <= 0n || target > MAX_TARGET_U64) {
    throw new MinerError("BAD_WORK", `expected_target ${target.toString()} outside [1, 2^52]`);
  }
  const tip_target = typeof b.tip_target === "string" && DECIMAL2.test(b.tip_target) ? b.tip_target : void 0;
  return {
    chain_id,
    network_id,
    genesis_hash,
    pvk_sha256,
    circuit_version,
    height,
    next_height,
    hash,
    prev_hash,
    timestamp,
    note_root,
    nullifier_root,
    value_pools_root,
    turnstile_root,
    validator_set_root,
    note_tree_size,
    nullifier_tree_size,
    fee_step,
    expected_target: b.expected_target,
    ...tip_target !== void 0 ? { tip_target } : {}
  };
}
function concatBytes(...parts) {
  let len = 0;
  for (const p of parts) len += p.length;
  const out = new Uint8Array(len);
  let off = 0;
  for (const p of parts) {
    out.set(p, off);
    off += p.length;
  }
  return out;
}
function leBytesToBigInt(bytes) {
  let v = 0n;
  for (let i = bytes.length - 1; i >= 0; i--) v = v << 8n | BigInt(bytes[i]);
  return v;
}
function deriveNonceBase(seed, height, prevHashHex, tickId, rng) {
  if (seed && seed.length > 0) {
    if (seed.length !== 32) throw new MinerError("BAD_SEED", "MINER_SECRET_SEED must be 32 bytes");
    if (!isHexOfLength(prevHashHex, 32)) throw new MinerError("BAD_SEED", "prev_hash must be 32-byte hex");
    const input = concatBytes(
      utf8Encode(MINER_NONCE_DOMAIN),
      seed,
      u64ToLE(BigInt(height)),
      fromHex(prevHashHex),
      u64ToLE(BigInt(tickId))
    );
    const digest = blake3(input);
    return leBytesToBigInt(digest.subarray(0, 8));
  }
  const bytes = rng ? rng(8) : crypto.getRandomValues(new Uint8Array(8));
  if (!bytes || bytes.length !== 8) throw new MinerError("BAD_SEED", "rng(8) must return 8 bytes");
  return leBytesToBigInt(bytes);
}
function tickIdFor(nowSec, periodSeconds = 60) {
  return Math.floor(nowSec / periodSeconds);
}
function buildCandidateHeader(work, opts) {
  const timestamp = BigInt(Math.max(opts.nowSec, work.timestamp + 1));
  if (timestamp > BigInt(opts.nowSec) + BigInt(MAX_FUTURE_DRIFT_SECONDS)) {
    throw new MinerError("CLOCK_SKEW", `parent timestamp ${work.timestamp} is ahead of local clock ${opts.nowSec}`);
  }
  return {
    version: CLOUD_HEADER_VERSION,
    networkId: work.network_id,
    height: BigInt(work.next_height),
    prevHash: fromHex(work.hash),
    timestamp,
    noteRoot: fromHex(work.note_root),
    nullifierRoot: fromHex(work.nullifier_root),
    valuePoolsRoot: fromHex(work.value_pools_root),
    turnstileRoot: fromHex(work.turnstile_root),
    validatorSetRoot: fromHex(work.validator_set_root),
    noteTreeSize: BigInt(work.note_tree_size),
    nullifierTreeSize: BigInt(work.nullifier_tree_size),
    feeStep: BigInt(work.fee_step),
    circuitVersion: work.circuit_version,
    minerPk: sha256(utf8Encode(`LEC_BYOC_MINER_PK:${opts.address}`)),
    payoutAddrHash: sha256(utf8Encode(`LEC_BYOC_PAYOUT:${opts.address}`)),
    target: BigInt(work.expected_target),
    nonce: 0n
  };
}
function solveBounded(opts) {
  const maxHashes = Math.max(0, Math.min(Math.floor(opts.maxHashes), HASHES_PER_INVOCATION));
  const deadlineMs = Math.max(0, Math.min(opts.deadlineMs, CPU_GUARD_MS));
  const target256 = opts.targetU256;
  const t0 = opts.solveStartMs;
  const base = powPrefixHasher(opts.headerBytes, opts.domain);
  const elapsed = () => Math.max(0, opts.nowMs() - t0);
  if (opts.nowMs() - t0 >= deadlineMs) {
    return { found: false, hashes: 0, elapsedMs: elapsed(), stoppedBy: "deadline" };
  }
  let hashes = 0;
  for (let i = 0; i < maxHashes; i++) {
    if (i > 0 && i % 16 === 0 && opts.nowMs() - t0 >= deadlineMs) {
      return { found: false, hashes, elapsedMs: elapsed(), stoppedBy: "deadline" };
    }
    const nonce = opts.nonceBase + BigInt(i) & 0xffffffffffffffffn;
    const hash = base.clone().update(u64ToLE(nonce)).finalize(32);
    hashes += 1;
    const value = bytesToBigIntBE(hash);
    if (target256 !== void 0 && value < target256) {
      return { found: true, nonce, hash, hashes, elapsedMs: elapsed(), stoppedBy: "found" };
    }
  }
  return { found: false, hashes, elapsedMs: elapsed(), stoppedBy: "budget" };
}
async function readCapped(res, maxBytes) {
  const body = res.body;
  if (body && typeof body.getReader === "function") {
    const reader = body.getReader();
    const chunks = [];
    let total = 0;
    for (; ; ) {
      const { done, value } = await reader.read();
      if (done) break;
      if (value && value.byteLength > 0) {
        total += value.byteLength;
        if (total > maxBytes) {
          try {
            await reader.cancel();
          } catch {
          }
          break;
        }
        chunks.push(value);
      }
    }
    const out = new Uint8Array(Math.min(total, maxBytes));
    let off = 0;
    for (const c of chunks) {
      const take = Math.min(c.byteLength, out.length - off);
      if (take <= 0) break;
      out.set(c.subarray(0, take), off);
      off += take;
    }
    return new TextDecoder().decode(out);
  }
  const buf = new Uint8Array(await res.arrayBuffer());
  return new TextDecoder().decode(buf.subarray(0, Math.min(buf.length, maxBytes)));
}
async function postBlock(origin, wire, minerId, opts = {}) {
  const fetchImpl = opts.fetchImpl ?? ((input, init) => fetch(input, init));
  const timeoutMs = Math.min(Math.max(1, opts.timeoutMs ?? PROBE_TIMEOUT_MS), PROBE_TIMEOUT_MS);
  let res;
  try {
    res = await fetchImpl(`${origin}/v1/block`, {
      method: "POST",
      redirect: "error",
      credentials: "omit",
      headers: {
        "content-type": "application/lec-block",
        accept: "application/json",
        "X-LEC-Miner-Id": minerId
      },
      body: wire,
      signal: AbortSignal.timeout(timeoutMs)
    });
  } catch (err) {
    const msg = err instanceof Error ? `${err.name}: ${err.message}` : String(err);
    const isRedirect = /redirect/i.test(msg);
    return {
      status: isRedirect ? 302 : null,
      ok: false,
      load: null,
      errorCode: null,
      body: null,
      reason: isRedirect ? "redirect_forbidden" : /abort|timeout/i.test(msg) ? "timeout" : "network_error"
    };
  }
  const load = res.headers.get("x-lec-load");
  const ra = res.headers.get("retry-after");
  let body = null;
  try {
    const text = await readCapped(res, MAX_WORK_RESPONSE_BYTES);
    body = text.length > 0 ? JSON.parse(text) : null;
  } catch {
    body = null;
  }
  const errObj = body?.error;
  const errorCode = typeof errObj?.lec_code === "string" ? errObj.lec_code : null;
  const ok = res.status === 202 || res.status === 200;
  return {
    status: res.status,
    ok,
    load,
    errorCode,
    body,
    ...ra && /^\d+$/.test(ra) ? { retryAfterSeconds: Number(ra) } : {}
  };
}
async function runMinerTick(deps) {
  const t0 = deps.nowMs();
  const excluded = /* @__PURE__ */ new Set();
  const probesLog = [];
  const log = deps.logger ?? (() => void 0);
  let probes = 0;
  let nodesTried = 0;
  let totalHashes = 0;
  let lastHeight;
  const getHealth = () => deps.health;
  const domain = { genesisHash: deps.pins.genesisHash, chainId: deps.pins.chainId };
  while (nodesTried < MAX_PROBES) {
    const sel = await selectWorkNode(deps.cards, deps.pins, deps.minerId, deps.nowSec, {
      ...deps.fetchImpl ? { fetchImpl: deps.fetchImpl } : {},
      nowMs: deps.nowMs,
      excluded,
      ...getHealth() !== void 0 ? { health: getHealth() } : {},
      logger: log
    });
    probes += sel.probes.length;
    probesLog.push(...sel.probes);
    if (!sel.node) {
      return {
        outcome: nodesTried === 0 ? "no_node" : "failover_exhausted",
        hashes: totalHashes,
        elapsedMs: Math.max(0, deps.nowMs() - t0),
        probes,
        nodesTried,
        selectedNode: null,
        ...lastHeight !== void 0 ? { height: lastHeight } : {},
        excluded: [...excluded],
        probesLog
      };
    }
    nodesTried += 1;
    const node = sel.node;
    const nodeId = node.card.node_id;
    let work;
    try {
      work = parseWorkBody(node.body, deps.nowSec, deps.pins);
    } catch (err) {
      log(JSON.stringify({ event: "miner_invalid_work", node_id: nodeId.slice(0, 8), reason: err instanceof Error ? err.message : String(err) }));
      excluded.add(nodeId);
      continue;
    }
    lastHeight = work.height;
    let header;
    try {
      header = buildCandidateHeader(work, { address: deps.payoutAddress, nowSec: deps.nowSec });
    } catch (err) {
      log(JSON.stringify({ event: "miner_header_rejected", node_id: nodeId.slice(0, 8), reason: err instanceof Error ? err.message : String(err) }));
      excluded.add(nodeId);
      continue;
    }
    const tickId = tickIdFor(deps.nowSec);
    let nonceBase;
    try {
      nonceBase = deriveNonceBase(deps.seed, work.height, work.hash, tickId, deps.rng);
    } catch (err) {
      log(JSON.stringify({ event: "miner_nonce_error", reason: err instanceof Error ? err.message : String(err) }));
      return {
        outcome: "invalid_work",
        hashes: totalHashes,
        elapsedMs: Math.max(0, deps.nowMs() - t0),
        probes,
        nodesTried,
        selectedNode: node.card.url,
        height: work.height,
        excluded: [...excluded],
        probesLog
      };
    }
    const headerBytes = encodeLightPowHeader(header);
    const solveStartMs = deps.nowMs();
    const solve = solveBounded({
      maxHashes: deps.maxHashes ?? HASHES_PER_INVOCATION,
      deadlineMs: deps.cpuGuardMs ?? CPU_GUARD_MS,
      nonceBase,
      nowMs: deps.nowMs,
      solveStartMs,
      targetU256: header.target << 192n,
      headerBytes,
      domain
    });
    totalHashes += solve.hashes;
    if (!solve.found || solve.nonce === void 0 || solve.hash === void 0) {
      return {
        outcome: "not_found",
        hashes: totalHashes,
        elapsedMs: Math.max(0, deps.nowMs() - t0),
        probes,
        nodesTried,
        selectedNode: node.card.url,
        height: work.height,
        found: false,
        stoppedBy: solve.stoppedBy,
        excluded: [...excluded],
        probesLog
      };
    }
    const minedHeader = { ...header, nonce: solve.nonce };
    const wire = encodeBlockWire(minedHeader, []);
    const post = await postBlock(new URL(node.card.url).origin, wire, deps.minerId, {
      ...deps.fetchImpl ? { fetchImpl: deps.fetchImpl } : {}
    });
    if (post.ok) {
      log(
        JSON.stringify({
          event: "miner_block_submitted",
          height: work.next_height,
          nonce: solve.nonce.toString(),
          hash: toHex(solve.hash),
          hashes: totalHashes,
          node: new URL(node.card.url).origin
        })
      );
      return {
        outcome: "submitted",
        hashes: totalHashes,
        elapsedMs: Math.max(0, deps.nowMs() - t0),
        probes,
        nodesTried,
        selectedNode: node.card.url,
        height: work.height,
        found: true,
        nonce: solve.nonce.toString(),
        hash: toHex(solve.hash),
        status: post.status,
        errorCode: post.errorCode,
        excluded: [...excluded],
        probesLog
      };
    }
    const decision = shouldFailover(post.status, post.load, post.errorCode);
    if (decision.stale) {
      return {
        outcome: "stale",
        hashes: totalHashes,
        elapsedMs: Math.max(0, deps.nowMs() - t0),
        probes,
        nodesTried,
        selectedNode: node.card.url,
        height: work.height,
        found: true,
        nonce: solve.nonce.toString(),
        hash: toHex(solve.hash),
        status: post.status,
        errorCode: post.errorCode,
        excluded: [...excluded],
        probesLog
      };
    }
    if (decision.failover) {
      excluded.add(nodeId);
      log(JSON.stringify({ event: "miner_failover", node_id: nodeId.slice(0, 8), reason: decision.reason }));
      continue;
    }
    return {
      outcome: "rejected",
      hashes: totalHashes,
      elapsedMs: Math.max(0, deps.nowMs() - t0),
      probes,
      nodesTried,
      selectedNode: node.card.url,
      height: work.height,
      found: true,
      nonce: solve.nonce.toString(),
      hash: toHex(solve.hash),
      status: post.status,
      errorCode: post.errorCode,
      excluded: [...excluded],
      probesLog
    };
  }
  return {
    outcome: "failover_exhausted",
    hashes: totalHashes,
    elapsedMs: Math.max(0, deps.nowMs() - t0),
    probes,
    nodesTried,
    selectedNode: null,
    ...lastHeight !== void 0 ? { height: lastHeight } : {},
    excluded: [...excluded],
    probesLog
  };
}
function parseSeedFromEnv(raw) {
  if (!raw) return null;
  const s = raw.trim();
  if (/^[0-9a-fA-F]{64}$/.test(s)) return fromHex(s);
  const bytes = utf8Encode(s);
  if (bytes.length === 32) return bytes;
  throw new MinerError("BAD_SEED", "MINER_SECRET_SEED must be 32 bytes (64 hex chars or 32-char text)");
}
function pinsFromEnv(env) {
  const genesisHash = (env.EXPECTED_GENESIS_HASH ?? env.CHAIN_ID ?? "").trim();
  if (!isHexOfLength(genesisHash, 32)) {
    throw new MinerError("MISSING_PINS", "EXPECTED_GENESIS_HASH (64-hex) is required");
  }
  if (!isHexOfLength(env.EXPECTED_PVK_SHA256, 32)) {
    throw new MinerError("MISSING_PINS", "EXPECTED_PVK_SHA256 (64-hex) is required");
  }
  let pinnedPubkeys;
  if (env.PINNED_PUBKEYS !== void 0 && env.PINNED_PUBKEYS.trim() !== "") {
    const parts = env.PINNED_PUBKEYS.split(/[,\s]+/).map((s) => s.trim().toLowerCase()).filter((s) => s.length > 0);
    if (parts.length === 0 || parts.some((p) => !isHexOfLength(p, 32))) {
      throw new MinerError("MISSING_PINS", "PINNED_PUBKEYS must be comma-separated 64-hex node ids");
    }
    pinnedPubkeys = parts;
  }
  return {
    genesisHash: genesisHash.toLowerCase(),
    chainId: env.CHAIN_ID ?? "lec-cloud-1",
    ...env.NETWORK_ID !== void 0 ? { networkId: Number(env.NETWORK_ID) } : {},
    pvkSha256: env.EXPECTED_PVK_SHA256.toLowerCase(),
    circuitVersion: env.CIRCUIT_VERSION ? Number(env.CIRCUIT_VERSION) : 3,
    ...pinnedPubkeys ? { pinnedPubkeys } : {}
  };
}
function parsePeersJson(raw) {
  if (!raw) return [];
  try {
    const parsed = JSON.parse(raw);
    if (Array.isArray(parsed)) return parsed;
    if (parsed && typeof parsed === "object" && Array.isArray(parsed.cards)) {
      return parsed.cards;
    }
    return [];
  } catch {
    return [];
  }
}
var REGISTRY_REFRESH_INTERVAL_S = 300;
var REGISTRY_RETRY_BACKOFF_S = 60;
var REGISTRY_EXPIRY_MARGIN_S = 300;
var registryState = null;
function registryKey(env, pins) {
  return [
    (env.PEERS_REGISTRY_URL ?? "").trim(),
    pins.genesisHash.toLowerCase(),
    pins.chainId,
    pins.networkId ?? "",
    pins.pvkSha256.toLowerCase(),
    (pins.pinnedPubkeys ?? []).join(",")
  ].join("|");
}
function isUsableRegistryCard(raw, pins, nowSec) {
  try {
    const card = validatePeerCard(raw, {
      now: nowSec,
      genesisHash: pins.genesisHash,
      chainId: pins.chainId,
      ...pins.networkId !== void 0 ? { expectedNetworkId: pins.networkId } : {}
    });
    if (!isHexOfLength(card.pvk_sha256, 32) || card.pvk_sha256.toLowerCase() !== pins.pvkSha256.toLowerCase()) return false;
    if (card.solo_admission?.enabled !== true) return false;
    if (pins.pinnedPubkeys && pins.pinnedPubkeys.length > 0 && !pins.pinnedPubkeys.includes(card.node_id.toLowerCase())) {
      return false;
    }
    return true;
  } catch {
    return false;
  }
}
async function resolvePeerCards(env, opts) {
  const pins = opts.pins ?? pinsFromEnv(env);
  const now = opts.nowSec;
  const envCards = parsePeersJson(env.PEERS_JSON);
  const urlRaw = env.PEERS_REGISTRY_URL?.trim();
  if (!urlRaw) {
    registryState = null;
    return envCards;
  }
  const key = registryKey(env, pins);
  if (!registryState || registryState.key !== key) {
    registryState = {
      key,
      cards: [],
      fetchedAtSec: 0,
      freshUntilSec: 0,
      minValidUntilSec: null,
      lastRefreshAtSec: null,
      lastAttemptAtSec: null,
      ok: null,
      error: null,
      seenTs: /* @__PURE__ */ new Map(),
      lastRejectedRollback: 0
    };
  }
  const state = registryState;
  const usableNow = () => state.cards.filter((c) => isUsableRegistryCard(c, pins, now));
  const currentUsable = usableNow();
  const nearExpiry = state.minValidUntilSec !== null && now >= state.minValidUntilSec - REGISTRY_EXPIRY_MARGIN_S;
  const due = state.lastAttemptAtSec === null || now >= state.freshUntilSec || currentUsable.length === 0 || nearExpiry;
  if (due) {
    state.lastAttemptAtSec = now;
    try {
      const registryUrl = assertAllowedRegistryUrl(urlRaw);
      const fetchImpl = opts.fetchImpl ?? env.FETCH ?? ((input, init) => fetch(input, init));
      const res = await fetchImpl(registryUrl.toString(), {
        method: "GET",
        redirect: "error",
        credentials: "omit",
        headers: { accept: "application/json" },
        signal: AbortSignal.timeout(PROBE_TIMEOUT_MS)
      });
      if (res.status !== 200) throw new Error(`registry HTTP ${res.status}`);
      const text = await readCapped(res, 64 * 1024);
      const parsed = JSON.parse(text);
      const rawCards = Array.isArray(parsed) ? parsed : parsed && typeof parsed === "object" && Array.isArray(parsed.cards) ? parsed.cards : null;
      if (!rawCards) throw new Error("registry JSON has no cards array");
      const accepted = [];
      let rollbackRejected = 0;
      for (const raw of rawCards) {
        if (!isUsableRegistryCard(raw, pins, now)) continue;
        const meta = raw;
        const nodeId = meta.node_id.toLowerCase();
        const prevTs = state.seenTs.get(nodeId);
        if (prevTs !== void 0 && meta.ts < prevTs) {
          rollbackRejected += 1;
          continue;
        }
        state.seenTs.set(nodeId, Math.max(prevTs ?? meta.ts, meta.ts));
        accepted.push(raw);
      }
      state.lastRejectedRollback = rollbackRejected;
      if (accepted.length === 0) {
        throw new Error(rollbackRejected > 0 ? "registry cards rejected by anti-rollback" : "registry returned no usable cards");
      }
      let minVu = null;
      for (const raw of accepted) {
        const vu = raw.valid_until;
        if (typeof vu === "number" && Number.isFinite(vu) && (minVu === null || vu < minVu)) minVu = vu;
      }
      state.cards = accepted;
      state.fetchedAtSec = now;
      state.freshUntilSec = now + REGISTRY_REFRESH_INTERVAL_S;
      state.minValidUntilSec = minVu;
      state.lastRefreshAtSec = now;
      state.ok = true;
      state.error = null;
    } catch (err) {
      state.ok = false;
      state.error = err instanceof Error ? err.message : String(err);
      state.freshUntilSec = now + REGISTRY_RETRY_BACKOFF_S;
    }
  }
  const usable = usableNow();
  if (usable.length > 0) return usable;
  return envCards;
}
function minerRegistryStatus(env, nowSec, pins) {
  const urlRaw = env.PEERS_REGISTRY_URL?.trim() ?? "";
  const configured = urlRaw.length > 0;
  let urlValid = false;
  if (configured) {
    try {
      assertAllowedRegistryUrl(urlRaw);
      urlValid = true;
    } catch {
      urlValid = false;
    }
  }
  const state = configured && pins && registryState && registryState.key === registryKey(env, pins) ? registryState : null;
  const usable = state && pins ? state.cards.filter((c) => isUsableRegistryCard(c, pins, nowSec)).length : 0;
  return {
    configured,
    url_valid: urlValid,
    ok: state ? state.ok : null,
    last_refresh_at: state ? state.lastRefreshAtSec : null,
    last_attempt_at: state ? state.lastAttemptAtSec : null,
    last_error: state ? state.error : null,
    cached_cards: usable,
    refresh_due: configured && (!state || usable === 0 || nowSec >= state.freshUntilSec),
    rollback_rejected: state ? state.lastRejectedRollback : 0
  };
}
function selectCardsForStatus(env, nowSec, pins) {
  const envCards = parsePeersJson(env.PEERS_JSON);
  const urlRaw = env.PEERS_REGISTRY_URL?.trim();
  if (urlRaw && pins && registryState && registryState.key === registryKey(env, pins)) {
    const usable = registryState.cards.filter((c) => isUsableRegistryCard(c, pins, nowSec));
    if (usable.length > 0) return { cards: usable, source: "registry" };
  }
  if (envCards.length > 0) return { cards: envCards, source: "peers_json" };
  return { cards: [], source: "none" };
}
function inspectPeerCardsHealth(cards, nowSec, pins) {
  let valid = 0;
  let expired = 0;
  let invalid = 0;
  let nearest = null;
  let maxVu = null;
  for (const raw of cards) {
    const obj = raw !== null && typeof raw === "object" ? raw : null;
    const vu = obj && typeof obj.valid_until === "number" && Number.isFinite(obj.valid_until) ? obj.valid_until : null;
    if (obj && vu !== null && vu < nowSec) {
      expired += 1;
      continue;
    }
    const ok = pins ? isUsableRegistryCard(raw, pins, nowSec) : obj !== null && vu !== null && typeof obj.ts === "number" && obj.ts <= nowSec + PEER_CARD_MAX_FUTURE_SKEW_SECONDS && typeof obj.node_id === "string" && typeof obj.sig === "string";
    if (!ok) {
      invalid += 1;
      continue;
    }
    valid += 1;
    if (vu !== null) {
      if (nearest === null || vu < nearest) nearest = vu;
      if (maxVu === null || vu > maxVu) maxVu = vu;
    }
  }
  return {
    total_cards: cards.length,
    valid_cards: valid,
    expired_cards: expired,
    invalid_cards: invalid,
    nearest_card_valid_until: nearest,
    card_valid_until: maxVu,
    next_expiry_ts: nearest,
    cards_expired: valid === 0 && expired > 0
  };
}
function ewmaUpdate(prev, sample, alpha = 0.25) {
  if (!Number.isFinite(prev)) return sample;
  return prev + alpha * (sample - prev);
}

// src/peer-card-signer.ts
var PKCS8_ED25519_PREFIX = new Uint8Array([
  48,
  46,
  2,
  1,
  0,
  48,
  5,
  6,
  3,
  43,
  101,
  112,
  4,
  34,
  4,
  32
]);
function deriveMinerId(seed, fallback) {
  if (seed && seed.length > 0) {
    const h = blake3(concatBytes2(utf8Encode("LEC_MINER_ID_V1"), seed));
    return toHex(h.slice(0, 16));
  }
  const rng = fallback ?? ((n) => crypto.getRandomValues(new Uint8Array(n)));
  const bytes = rng(16);
  return toHex(bytes.slice(0, 16));
}
function concatBytes2(a, b) {
  const out = new Uint8Array(a.length + b.length);
  out.set(a, 0);
  out.set(b, a.length);
  return out;
}

// src/miner-do.ts
var MINER_DO_DDL = `CREATE TABLE IF NOT EXISTS miner_state (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  day_utc TEXT NOT NULL DEFAULT '',
  alarms_today INTEGER NOT NULL DEFAULT 0,
  armed INTEGER NOT NULL DEFAULT 0,
  last_alarm_at INTEGER NOT NULL DEFAULT 0,
  total_hashes INTEGER NOT NULL DEFAULT 0,
  blocks_found INTEGER NOT NULL DEFAULT 0,
  last_outcome TEXT NOT NULL DEFAULT '',
  updated_at INTEGER NOT NULL DEFAULT 0
) WITHOUT ROWID`;
var MAX_NODE_HEALTH_ROWS = 64;
var MINER_DO_HEALTH_DDL = `CREATE TABLE IF NOT EXISTS miner_node_health (
  node_id TEXT PRIMARY KEY,
  max_pct REAL NOT NULL DEFAULT 0,
  ewma_error_rate REAL NOT NULL DEFAULT 0,
  ewma_rtt_ms REAL NOT NULL DEFAULT 0,
  updated_at INTEGER NOT NULL DEFAULT 0
) WITHOUT ROWID`;
var MinerDO = class {
  sql;
  ctx;
  env;
  constructor(ctx, env = {}) {
    this.ctx = ctx;
    this.env = env;
    this.sql = ctx.storage.sql;
    this.init();
  }
  nowSec() {
    if (this.env.NOW) return Math.floor(this.env.NOW());
    return Math.floor(Date.now() / 1e3);
  }
  nowMs() {
    if (this.env.NOW_MS) return this.env.NOW_MS();
    if (this.env.NOW) return this.env.NOW() * 1e3;
    return Date.now();
  }
  init() {
    this.sql.exec(MINER_DO_DDL);
    this.sql.exec(MINER_DO_HEALTH_DDL);
    this.sql.exec(
      `INSERT INTO miner_state (id, day_utc, alarms_today, armed, last_alarm_at, total_hashes, blocks_found, last_outcome, updated_at)
       VALUES (1, '', 0, 0, 0, 0, 0, '', 0) ON CONFLICT(id) DO NOTHING`
    );
  }
  readRow() {
    return queryOne(
      this.sql,
      `SELECT day_utc, alarms_today, armed, last_alarm_at, total_hashes, blocks_found, last_outcome, updated_at FROM miner_state WHERE id = 1`
    ) ?? {
      day_utc: "",
      alarms_today: 0,
      armed: 0,
      last_alarm_at: 0,
      total_hashes: 0,
      blocks_found: 0,
      last_outcome: "",
      updated_at: 0
    };
  }
  /** Read state, resetting the daily alarm counter when the UTC day rolls over. */
  readState(nowSec = this.nowSec()) {
    const day = utcDay(nowSec);
    let row = this.readRow();
    if (row.day_utc < day) {
      this.sql.exec(
        `UPDATE miner_state SET day_utc = ?1, alarms_today = 0, updated_at = ?2 WHERE id = 1`,
        day,
        nowSec
      );
      row = { ...row, day_utc: day, alarms_today: 0 };
    }
    const alarms_today = Number(row.alarms_today);
    return {
      day_utc: row.day_utc,
      alarms_today,
      armed: Number(row.armed) === 1,
      last_alarm_at: Number(row.last_alarm_at),
      total_hashes: Number(row.total_hashes),
      blocks_found: Number(row.blocks_found),
      last_outcome: row.last_outcome,
      updated_at: Number(row.updated_at),
      max_per_day: ALARM_BOOST_MAX_PER_DAY,
      interval_ms: ALARM_BOOST_MS,
      remaining_today: Math.max(0, ALARM_BOOST_MAX_PER_DAY - alarms_today)
    };
  }
  /** Arm the 30 s alarm (idempotent). Refuses once the daily cap is reached. */
  async arm() {
    const nowSec = this.nowSec();
    const state = this.readState(nowSec);
    if (state.alarms_today >= ALARM_BOOST_MAX_PER_DAY) {
      return state;
    }
    this.sql.exec(`UPDATE miner_state SET armed = 1, updated_at = ?1 WHERE id = 1`, nowSec);
    const existing = await this.ctx.storage.getAlarm();
    if (existing === null) {
      await this.ctx.storage.setAlarm(this.nowMs() + ALARM_BOOST_MS);
    }
    return this.readState(nowSec);
  }
  /** Disarm: armed = 0 and drop the pending alarm. */
  async disarm() {
    const nowSec = this.nowSec();
    this.sql.exec(`UPDATE miner_state SET armed = 0, updated_at = ?1 WHERE id = 1`, nowSec);
    await this.ctx.storage.deleteAlarm();
    return this.readState(nowSec);
  }
  readHealth() {
    const rows = this.sql.exec(
      `SELECT node_id, max_pct, ewma_error_rate, ewma_rtt_ms FROM miner_node_health`
    ).toArray();
    const out = {};
    for (const r of rows) {
      out[r.node_id] = {
        maxPct: Number(r.max_pct),
        ewmaErrorRate: Number(r.ewma_error_rate),
        ewmaRttMs: Number(r.ewma_rtt_ms)
      };
    }
    return out;
  }
  updateHealthFromProbes(probes, nowSec) {
    const health = this.readHealth();
    for (const p of probes) {
      const id = p.card.node_id;
      const prev = health[id] ?? { maxPct: 0, ewmaErrorRate: 0, ewmaRttMs: 0 };
      const next = {
        maxPct: p.healthy && typeof p.maxPct === "number" ? p.maxPct : prev.maxPct ?? 0,
        ewmaErrorRate: ewmaUpdate(prev.ewmaErrorRate ?? 0, p.healthy ? 0 : 1, 0.25),
        ewmaRttMs: ewmaUpdate(prev.ewmaRttMs ?? 0, p.rttMs, 0.25)
      };
      this.sql.exec(
        `INSERT INTO miner_node_health (node_id, max_pct, ewma_error_rate, ewma_rtt_ms, updated_at)
         VALUES (?1, ?2, ?3, ?4, ?5)
         ON CONFLICT(node_id) DO UPDATE SET max_pct = excluded.max_pct,
           ewma_error_rate = excluded.ewma_error_rate, ewma_rtt_ms = excluded.ewma_rtt_ms, updated_at = excluded.updated_at`,
        id,
        next.maxPct ?? 0,
        next.ewmaErrorRate ?? 0,
        next.ewmaRttMs ?? 0,
        nowSec
      );
    }
    const countRow = queryOne(this.sql, `SELECT COUNT(*) AS n FROM miner_node_health`);
    const total = Number(countRow?.n ?? 0);
    if (total > MAX_NODE_HEALTH_ROWS) {
      this.sql.exec(
        `DELETE FROM miner_node_health WHERE node_id IN (
           SELECT node_id FROM miner_node_health ORDER BY updated_at ASC, node_id ASC LIMIT ?1
         )`,
        total - MAX_NODE_HEALTH_ROWS
      );
    }
  }
  /** Alarm handler: one bounded miner tick every 30 s, capped at 2,880/day. */
  async alarm() {
    const nowSec = this.nowSec();
    const state = this.readState(nowSec);
    if (!state.armed) {
      return { ran: false, reason: "DISARMED", alarms_today: state.alarms_today, remaining: state.remaining_today, rearmed: false };
    }
    if (state.alarms_today >= ALARM_BOOST_MAX_PER_DAY) {
      this.sql.exec(`UPDATE miner_state SET armed = 0, updated_at = ?1 WHERE id = 1`, nowSec);
      await this.ctx.storage.deleteAlarm();
      return { ran: false, reason: "DAY_CAP", alarms_today: state.alarms_today, remaining: 0, rearmed: false };
    }
    let outcome = "error";
    let hashes = 0;
    let blocksFound = 0;
    try {
      const seed = parseSeedFromEnv(this.env.MINER_SECRET_SEED);
      const pins = pinsFromEnv(this.env);
      const cards = await resolvePeerCards(this.env, {
        nowSec,
        pins,
        ...this.env.FETCH ? { fetchImpl: this.env.FETCH } : {}
      });
      const minerId = this.env.MINER_ID && /^[0-9a-f]{16,32}$/.test(this.env.MINER_ID) ? this.env.MINER_ID : deriveMinerId(seed);
      const health = this.readHealth();
      const res = await runMinerTick({
        pins,
        cards,
        minerId,
        seed,
        payoutAddress: this.env.MINER_PAYOUT_ADDRESS ?? "cloud-miner",
        nowSec,
        nowMs: () => this.nowMs(),
        ...this.env.FETCH ? { fetchImpl: this.env.FETCH } : {},
        health
      });
      outcome = res.outcome;
      hashes = res.hashes;
      blocksFound = res.outcome === "submitted" ? 1 : 0;
      if (res.probesLog && res.probesLog.length > 0) {
        this.updateHealthFromProbes(res.probesLog, nowSec);
      }
    } catch (err) {
      outcome = `error:${err instanceof Error ? err.name : "unknown"}`;
    }
    const nextAlarms = state.alarms_today + 1;
    const capReached = nextAlarms >= ALARM_BOOST_MAX_PER_DAY;
    this.sql.exec(
      `UPDATE miner_state SET alarms_today = ?1, last_alarm_at = ?2, total_hashes = total_hashes + ?3,
         blocks_found = blocks_found + ?4, last_outcome = ?5, armed = ?6, updated_at = ?2 WHERE id = 1`,
      nextAlarms,
      nowSec,
      hashes,
      blocksFound,
      outcome,
      capReached ? 0 : 1
    );
    if (capReached) {
      await this.ctx.storage.deleteAlarm();
      return {
        ran: true,
        reason: "OK",
        alarms_today: nextAlarms,
        remaining: 0,
        outcome,
        hashes,
        blocks_found: blocksFound,
        rearmed: false
      };
    }
    await this.ctx.storage.setAlarm(this.nowMs() + ALARM_BOOST_MS);
    return {
      ran: true,
      reason: "OK",
      alarms_today: nextAlarms,
      remaining: ALARM_BOOST_MAX_PER_DAY - nextAlarms,
      outcome,
      hashes,
      blocks_found: blocksFound,
      rearmed: true
    };
  }
  async fetch(request) {
    const url = new URL(request.url);
    const path = url.pathname;
    const json = (body, status = 200) => new Response(JSON.stringify(body), {
      status,
      headers: { "content-type": "application/json; charset=utf-8", "cache-control": "no-store" }
    });
    try {
      if (request.method === "GET" && path === "/state") {
        return json({ ok: true, state: this.readState() });
      }
      if (request.method === "POST" && path === "/arm") {
        return json({ ok: true, state: await this.arm() });
      }
      if (request.method === "POST" && path === "/disarm") {
        return json({ ok: true, state: await this.disarm() });
      }
      return json({ ok: false, error: "not found" }, 404);
    } catch (err) {
      return json({ ok: false, error: err instanceof Error ? err.message : String(err) }, 500);
    }
  }
};

// src/miner-entry.ts
var PAYOUT_PLACEHOLDER_VALUES = /* @__PURE__ */ new Set(["", "cloud-miner"]);
function minerJson(status, body) {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      "content-type": "application/json; charset=utf-8",
      "cache-control": "no-store",
      "x-content-type-options": "nosniff",
      "x-robots-tag": "noindex, nofollow",
      "referrer-policy": "no-referrer",
      "cross-origin-resource-policy": "same-origin"
    }
  });
}
function nowSecOf(env) {
  if (env.NOW) return Math.floor(env.NOW());
  return Math.floor(Date.now() / 1e3);
}
function nowMsOf(env) {
  if (env.NOW_MS) return env.NOW_MS();
  if (env.NOW) return env.NOW() * 1e3;
  return Date.now();
}
function buildMinerStatus(env) {
  let pins = null;
  let parsedPins = null;
  try {
    const p = pinsFromEnv(env);
    parsedPins = p;
    pins = {
      chain_id: p.chainId,
      network_id: p.networkId ?? 1,
      genesis_hash: p.genesisHash,
      pvk_sha256: p.pvkSha256,
      circuit_version: p.circuitVersion ?? 3
    };
  } catch {
    pins = null;
    parsedPins = null;
  }
  const eco = env.ECO === "1";
  const boost = env.ALARM_BOOST === "1" && Boolean(env.MINER_DO);
  const ticksPerDay = boost ? ALARM_BOOST_MAX_PER_DAY : eco ? 720 : 1440;
  const nowSec = nowSecOf(env);
  const peersJsonCards = parsePeersJson(env.PEERS_JSON).length;
  const registry = minerRegistryStatus(env, nowSec, parsedPins);
  const active = selectCardsForStatus(env, nowSec, parsedPins);
  const health = inspectPeerCardsHealth(active.cards, nowSec, parsedPins);
  const payoutAddress = env.MINER_PAYOUT_ADDRESS ?? "";
  const payoutPlaceholder = PAYOUT_PLACEHOLDER_VALUES.has(payoutAddress.trim());
  return {
    ok: true,
    role: "cloud-miner",
    mode: boost ? "alarm-boost" : eco ? "cron-eco" : "cron-only",
    alarm_boost: boost,
    cron: boost ? MINER_GUARD_CRON : eco ? ECO_CRON : MINER_CRON,
    pins,
    pins_configured: pins !== null,
    seed_configured: Boolean(env.MINER_SECRET_SEED),
    payout_address_configured: !payoutPlaceholder,
    payout_is_placeholder: payoutPlaceholder,
    peers_json_cards: peersJsonCards,
    peers_registry_configured: registry.configured,
    registry_url_valid: registry.url_valid,
    registry_ok: registry.ok,
    registry_last_refresh_at: registry.last_refresh_at,
    registry_last_attempt_at: registry.last_attempt_at,
    registry_last_error: registry.last_error,
    registry_cached_cards: registry.cached_cards,
    registry_refresh_due: registry.refresh_due,
    registry_rollback_rejected: registry.rollback_rejected,
    card_source: active.source,
    total_peer_cards: health.total_cards,
    valid_peer_cards: health.valid_cards,
    expired_peer_cards: health.expired_cards,
    invalid_peer_cards: health.invalid_cards,
    valid_cards: health.valid_cards,
    expired_cards: health.expired_cards,
    nearest_card_valid_until: health.nearest_card_valid_until,
    card_valid_until: health.card_valid_until,
    next_expiry_ts: health.next_expiry_ts,
    cards_expired: health.cards_expired,
    ts: nowSec,
    budget: {
      hashes_per_invocation: HASHES_PER_INVOCATION,
      cpu_guard_ms: CPU_GUARD_MS,
      ticks_per_day: ticksPerDay,
      hashes_per_day: ticksPerDay * HASHES_PER_INVOCATION,
      alarm_boost_ms: ALARM_BOOST_MS,
      alarm_boost_max_per_day: ALARM_BOOST_MAX_PER_DAY,
      probe_timeout_ms: PROBE_TIMEOUT_MS
    }
  };
}
async function handleMinerFetch(request, env) {
  const url = new URL(request.url);
  const method = request.method.toUpperCase();
  if (method === "OPTIONS") {
    return minerJson(405, { ok: false, error: { lec_code: "E-0404", message: "CORS preflight not supported (same-origin only)" } });
  }
  if (method === "GET" && (url.pathname === "/status" || url.pathname === "/health")) {
    if (url.searchParams.get("refresh") === "1" && env.PEERS_REGISTRY_URL) {
      try {
        const p = pinsFromEnv(env);
        await resolvePeerCards(env, {
          nowSec: nowSecOf(env),
          pins: p,
          ...env.FETCH ? { fetchImpl: env.FETCH } : {}
        });
      } catch {
      }
    }
    return minerJson(200, buildMinerStatus(env));
  }
  return minerJson(404, { ok: false, error: { lec_code: "E-0404", message: `unknown route ${method} ${url.pathname}` } });
}
function logLine(env, rec) {
  const line = JSON.stringify(rec);
  if (env.LOGGER) env.LOGGER.log(line);
  else console.log(line);
}
function minerDoStub(env) {
  if (!env.MINER_DO) return null;
  const id = env.MINER_DO.idFromName("lec-miner-1");
  return env.MINER_DO.get(id);
}
async function handleMinerScheduled(env) {
  const nowSec = nowSecOf(env);
  const day = utcDay(nowSec);
  const boost = env.ALARM_BOOST === "1" && Boolean(env.MINER_DO);
  if (boost) {
    const stub = minerDoStub(env);
    if (!stub) return { mode: "alarm-boost", day_utc: day, error: "MINER_DO binding missing" };
    try {
      const res = await stub.fetch(new Request("https://miner-do.internal/arm", { method: "POST" }));
      const body = await res.json();
      const summary = {
        mode: "alarm-boost",
        day_utc: day,
        armed: body.state?.armed === true,
        alarms_today: body.state?.alarms_today ?? 0
      };
      logLine(env, { event: "miner_guard", ...summary });
      return summary;
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      logLine(env, { event: "miner_guard_error", error: msg });
      return { mode: "alarm-boost", day_utc: day, error: msg };
    }
  }
  try {
    const seed = parseSeedFromEnv(env.MINER_SECRET_SEED);
    const pins = pinsFromEnv(env);
    const cards = await resolvePeerCards(env, {
      nowSec,
      pins,
      ...env.FETCH ? { fetchImpl: env.FETCH } : {}
    });
    const minerId = env.MINER_ID && /^[0-9a-f]{16,32}$/.test(env.MINER_ID) ? env.MINER_ID : deriveMinerId(seed);
    const res = await runMinerTick({
      pins,
      cards,
      minerId,
      seed,
      payoutAddress: env.MINER_PAYOUT_ADDRESS ?? "cloud-miner",
      nowSec,
      nowMs: () => nowMsOf(env),
      ...env.FETCH ? { fetchImpl: env.FETCH } : {}
    });
    logLine(env, {
      event: "miner_tick",
      outcome: res.outcome,
      hashes: res.hashes,
      probes: res.probes,
      nodes: res.nodesTried,
      elapsed_ms: res.elapsedMs
    });
    return {
      mode: "cron-only",
      day_utc: day,
      outcome: res.outcome,
      hashes: res.hashes,
      probes: res.probes,
      nodesTried: res.nodesTried
    };
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    logLine(env, { event: "miner_tick_error", error: msg });
    return { mode: "cron-only", day_utc: day, error: msg };
  }
}
var miner_entry_default = {
  async fetch(request, env, _ctx) {
    void _ctx;
    return handleMinerFetch(request, env);
  },
  async scheduled(controller, env, ctx) {
    void controller;
    const p = handleMinerScheduled(env);
    if (ctx?.waitUntil) ctx.waitUntil(p);
    else await p;
  }
};
export {
  MinerDO,
  PAYOUT_PLACEHOLDER_VALUES,
  buildMinerStatus,
  miner_entry_default as default,
  handleMinerFetch,
  handleMinerScheduled
};
