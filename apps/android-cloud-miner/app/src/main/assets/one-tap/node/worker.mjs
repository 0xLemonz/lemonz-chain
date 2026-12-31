// src/entry.ts
import gateWasm from "./gate.wasm";

// src/types.ts
var ACTION_V1_WIRE = 1529;
var ACTION_V1_VIEW_TAG_OFFSET = 160;
var ACTION_V1_NF_OFFSET = 32;
var ACTION_V1_CMX_OFFSET = 0;
var ACTION_V1_NF_BYTES = 32;
var ACTION_V1_CV_OFFSET = 64;
var ACTION_V1_CV_BYTES = 32;
var ACTION_V1_RK_OFFSET = 96;
var ACTION_V1_RK_BYTES = 32;
var ACTION_V1_EPK_OFFSET = 128;
var BUNDLE_MAGIC = "LECB1";
var BUNDLE_VERSION = 2;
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
var MAX_PUBLIC_INPUTS_2 = 23;
var MAX_PUBLIC_INPUTS_8 = 71;
var CLOUD_CONSENSUS_BRANCH = 1;
var VERIFIER_INPUT_COUNTS = { 2: MAX_PUBLIC_INPUTS_2, 8: MAX_PUBLIC_INPUTS_8 };
var MAX_ACTION_WEIGHT = 8;
var MAX_BUNDLES_PER_BLOCK = 2;
var EPOCH_BLOCKS = 60;
var BOOTSTRAP_VALIDATORS = 7;
var BOOTSTRAP_QUORUM = 5;
var BOOTSTRAP_EPOCHS = 720;
var BOOTSTRAP_RENEWAL_EPOCHS = 120;
var HANDOFF_MIN_BONDED_VALIDATORS = 4;
var LIVE_VALIDATORS = 64;
var LIVE_QUORUM_CAP = 43;
var REQUESTS_LIMIT = 1e5;
var ROWS_READ_LIMIT = 5e6;
var ROWS_WRITTEN_LIMIT = 1e5;
var LEASE_CEILING_RATIO = 0.65;
var REQUESTS_LEASE_CAP = Math.floor(REQUESTS_LIMIT * LEASE_CEILING_RATIO);
var ROWS_READ_LEASE_CAP = Math.floor(ROWS_READ_LIMIT * LEASE_CEILING_RATIO);
var ROWS_WRITTEN_LEASE_CAP = Math.floor(ROWS_WRITTEN_LIMIT * LEASE_CEILING_RATIO);
var RING_FENCE_ALARM = 11520;
var ALARM_WRITES_PER_BLOCK = 8;
var SOLO_REQ_CAP = 6500;
var SOLO_QUANTUM = 500;
var SOLO_MAX_CLIENTS = 4;
var SOLO_MAX_CLIENTS_HARD = 32;
var SOLO_MIN_INTERVAL_S = 60;
var SOLO_MAX_INTERVAL_S = 3600;
var SOLO_SHARE_RATIO = 0.1;
var WORK_CACHE_TTL_SECONDS = 2;
var WORK_ROWS_READ_COST = 65;
var WORK_CLIENT_BURST = 2;
var WORK_CLIENT_REFILL_S = 50;
var BLOCK_CLIENT_BURST = 2;
var BLOCK_CLIENT_REFILL_S = 30;
var LEASE_RATIO_BOTH_BOOST = 0.59;
var REQUESTS_LEASE_CAP_BOTH_BOOST = Math.floor(REQUESTS_LIMIT * LEASE_RATIO_BOTH_BOOST);
var ROWS_READ_LEASE_CAP_BOTH_BOOST = Math.floor(ROWS_READ_LIMIT * LEASE_RATIO_BOTH_BOOST);
var ROWS_WRITTEN_LEASE_CAP_BOTH_BOOST = Math.floor(ROWS_WRITTEN_LIMIT * LEASE_RATIO_BOTH_BOOST);
var QUANTA = {
  requests: 2500,
  rows_read: 1e4,
  rows_written: 1e3,
  solo_requests: SOLO_QUANTUM
};
var LEASE_QUANTUM_LADDER = {
  requests: [32, 64, 128, 256, 512, 1024, 2500],
  rows_read: [256, 512, 1024, 2048, 4096, 1e4],
  rows_written: [32, 64, 128, 256, 512, 1e3],
  solo_requests: [8, 16, 32, 64, 128, 256, 500]
};
var MAX_DAILY_ROWS_WRITTEN_CEILING = Math.floor(ROWS_WRITTEN_LIMIT * 0.77);
var DAILY_LIMITS = {
  requests: REQUESTS_LIMIT,
  rows_read: ROWS_READ_LIMIT,
  rows_written: ROWS_WRITTEN_LIMIT,
  solo_requests: REQUESTS_LIMIT
};
var LEASE_CAPS = {
  requests: REQUESTS_LEASE_CAP,
  rows_read: ROWS_READ_LEASE_CAP,
  rows_written: ROWS_WRITTEN_LEASE_CAP,
  solo_requests: SOLO_REQ_CAP
};
function leaseCapsForRatio(ratio = LEASE_CEILING_RATIO) {
  if (!Number.isFinite(ratio) || ratio <= 0 || ratio > LEASE_CEILING_RATIO) {
    throw new RangeError(`lease ceiling ratio must be in (0, ${LEASE_CEILING_RATIO}], got ${ratio}`);
  }
  return {
    requests: Math.floor(REQUESTS_LIMIT * ratio),
    rows_read: Math.floor(ROWS_READ_LIMIT * ratio),
    rows_written: Math.floor(ROWS_WRITTEN_LIMIT * ratio),
    solo_requests: Math.min(SOLO_REQ_CAP, Math.floor(REQUESTS_LIMIT * ratio * SOLO_SHARE_RATIO))
  };
}
var LOAD_WARN_RATIO = 0.65;
var LOAD_LIMIT_RATIO = 0.85;
var LOAD_PAUSED_RATIO = 0.95;
var LEASE_RENEW_RATIO = 0.8;
var LEASE_TTL_SECONDS = 300;
var JITTER_MAX_SECONDS = 900;
var DAY_SECONDS = 86400;
var MAX_EPOCH_NULLIFIERS = EPOCH_BLOCKS * MAX_ACTION_WEIGHT;
var MAX_NOTE_BUNDLE_BYTES = 262144;
var MAX_OUTBOX_ROWS_PENDING = 2e3;
var MAX_OUTBOX_BYTES_PENDING = 64 * 1024 * 1024;
var SYNC_LEASE_SECONDS = 300;
var PEER_CARD_MAX_TTL_SECONDS = 3600;
var PEER_CARD_MAX_FUTURE_SKEW_SECONDS = 60;
var PEERS_MAX = 20;
var PEER_ALLOWED_CAPABILITIES = ["edge", "archive", "ohttp-gw", "relay", "indexer", "data"];
var PEER_FORBIDDEN_CAPABILITIES = ["js", "wasm", "script", "scripts", "prove", "prover", "wallet", "wallet-script", "eval", "html"];
var ACTIVE_CIRCUIT_VERSION = 3;
var STORAGE_TIMEOUT_MS = 3e3;
var ARCHIVE_SCHEMA_VERSION = 1;
var X_LEC_EXPOSE_HEADERS = "X-LEC-Load, X-LEC-Quota, X-LEC-Failover, Retry-After, ETag, X-LEC-Genesis";
var SENSITIVE_QUERY_PARAMS = [
  "viewkey",
  "view_key",
  "seed",
  "mnemonic",
  "phrase",
  "sk",
  "spending_key",
  "spendkey",
  "ivk",
  "ovk",
  "nk",
  "nfk",
  "password",
  "passphrase",
  "secret",
  "token",
  "apikey",
  "key"
];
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
function normalizeHash(value) {
  if (value instanceof Uint8Array) return value.length === 32 ? toHex(value) : null;
  if (typeof value !== "string") return null;
  let s = value;
  if (s.startsWith("\\x")) s = s.slice(2);
  if (s.length !== 64 || !/^[0-9a-fA-F]{64}$/.test(s)) return null;
  return s.toLowerCase();
}
function constantTimeEqual(a, b) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}
function utf8Encode(text) {
  return new TextEncoder().encode(text);
}
function utf8Decode(bytes) {
  return new TextDecoder().decode(bytes);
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
function toBytes(v) {
  if (v instanceof Uint8Array) return v;
  if (v instanceof ArrayBuffer) return new Uint8Array(v);
  if (ArrayBuffer.isView(v)) return new Uint8Array(v.buffer, v.byteOffset, v.byteLength);
  if (Array.isArray(v)) return Uint8Array.from(v);
  if (typeof v === "string") {
    if (v.startsWith("\\x")) return fromHex(v.slice(2));
    return utf8Encode(v);
  }
  throw new Error(`toBytes: unsupported sql value ${Object.prototype.toString.call(v)}`);
}
function toBlob(bytes) {
  const copy = new Uint8Array(bytes.length);
  copy.set(bytes);
  return copy.buffer;
}

// src/bundle.ts
var MAGIC_BYTES = Array.from(BUNDLE_MAGIC, (c) => c.charCodeAt(0));
function peekBundleHeader(bytes) {
  if (bytes.length < BUNDLE_HEADER_BYTES) {
    throw new LecError("E-1103", `bundle header truncated: need ${BUNDLE_HEADER_BYTES} bytes, got ${bytes.length}`);
  }
  for (let i = 0; i < MAGIC_BYTES.length; i++) {
    if (bytes[i] !== MAGIC_BYTES[i]) {
      throw new LecError("E-1103", "invalid bundle magic: expected LECB1");
    }
  }
  const version = bytes[5];
  const circuitVersion = bytes[6] | bytes[7] << 8;
  const kind = bytes[8];
  const reserved = bytes[9];
  return { version, circuitVersion, kind, reserved };
}
function assertBundleWeightAllowed(kind) {
  if (kind > MAX_ACTION_WEIGHT) {
    throw new LecError("E-1112", `bundle action weight ${kind} exceeds MAX_ACTION_WEIGHT=${MAX_ACTION_WEIGHT}`);
  }
  if (kind !== BUNDLE_KIND_2 && kind !== BUNDLE_KIND_8) {
    throw new LecError("E-1112", `bundle kind ${kind} is not an allowed shape (only 2 or 8)`);
  }
}
function bundleMaxBytes(kind) {
  return BUNDLE_OVERHEAD_BYTES + kind * ACTION_V1_WIRE + (kind === BUNDLE_KIND_2 ? BUNDLE_2_MAX_MEMO : BUNDLE_8_MAX_MEMO);
}
function parseBundle(bytes) {
  if (bytes.length > MAX_TX_BODY_BYTES) {
    throw new LecError("E-1106", `tx body ${bytes.length} B exceeds ${MAX_TX_BODY_BYTES} B`);
  }
  const header = peekBundleHeader(bytes);
  assertBundleWeightAllowed(header.kind);
  if (header.version !== BUNDLE_VERSION) {
    throw new LecError("E-1103", `unsupported bundle version ${header.version} (expected ${BUNDLE_VERSION})`);
  }
  if (header.reserved !== 0) {
    throw new LecError("E-1103", `bundle reserved byte must be 0, got ${header.reserved}`);
  }
  const kind = header.kind;
  const minLen = BUNDLE_OVERHEAD_BYTES + kind * ACTION_V1_WIRE;
  const maxLen = bundleMaxBytes(kind);
  if (bytes.length < minLen) {
    const actionBytes = bytes.length - BUNDLE_OVERHEAD_BYTES;
    throw new LecError(
      "E-1103",
      `invalid ACTION_V1_WIRE length: bundle of kind ${kind} needs ${kind * ACTION_V1_WIRE} B of actions (${ACTION_V1_WIRE} B each), got ${actionBytes} B`
    );
  }
  if (bytes.length > maxLen) {
    throw new LecError("E-1103", `bundle of kind ${kind} is ${bytes.length} B, max ${maxLen} B (memo cap exceeded)`);
  }
  const lenOffset = bytes.length - BUNDLE_TRAILER_BYTES;
  const declared = (bytes[lenOffset] | bytes[lenOffset + 1] << 8 | bytes[lenOffset + 2] << 16 | bytes[lenOffset + 3] << 24) >>> 0;
  if (declared !== bytes.length) {
    throw new LecError("E-1103", `bundle_len trailer ${declared} does not match byte length ${bytes.length}`);
  }
  const anchorStart = BUNDLE_HEADER_BYTES;
  const anchor = bytes.slice(anchorStart, anchorStart + BUNDLE_ANCHOR_BYTES);
  let cursor = anchorStart + BUNDLE_ANCHOR_BYTES + BUNDLE_EXT_DATA_HASH_BYTES;
  const extDataHash = bytes.slice(cursor - BUNDLE_EXT_DATA_HASH_BYTES, cursor);
  const proof = bytes.slice(cursor, cursor + BUNDLE_PROOF_BYTES);
  cursor += BUNDLE_PROOF_BYTES;
  const actions = [];
  const nullifiers = [];
  for (let i = 0; i < kind; i++) {
    const action = bytes.slice(cursor, cursor + ACTION_V1_WIRE);
    if (action.length !== ACTION_V1_WIRE) {
      throw new LecError("E-1103", `invalid ACTION_V1_WIRE length at action ${i}: got ${action.length}, expected ${ACTION_V1_WIRE}`);
    }
    actions.push(action);
    nullifiers.push(action.slice(ACTION_V1_NF_OFFSET, ACTION_V1_NF_OFFSET + ACTION_V1_NF_BYTES));
    cursor += ACTION_V1_WIRE;
  }
  const memo = bytes.slice(cursor, lenOffset);
  return {
    version: header.version,
    circuitVersion: header.circuitVersion,
    kind,
    actionWeight: kind,
    anchor,
    extDataHash,
    proof,
    actions,
    nullifiers,
    memo,
    sha256: sha256(bytes),
    raw: bytes,
    totalBytes: bytes.length
  };
}
function assertBlockShape(bundles) {
  if (bundles.length > MAX_BUNDLES_PER_BLOCK) {
    throw new LecError(
      "E-1112",
      `block carries ${bundles.length} bundles; MAX_BUNDLES_PER_BLOCK=${MAX_BUNDLES_PER_BLOCK}`
    );
  }
  let weight = 0;
  for (const b of bundles) {
    if (b.kind > MAX_ACTION_WEIGHT) {
      throw new LecError("E-1112", `bundle action weight ${b.kind} exceeds MAX_ACTION_WEIGHT=${MAX_ACTION_WEIGHT}`);
    }
    if (b.kind !== BUNDLE_KIND_2 && b.kind !== BUNDLE_KIND_8) {
      throw new LecError("E-1112", `bundle kind ${b.kind} is not an allowed shape (only 2 or 8)`);
    }
    weight += b.kind;
  }
  if (weight > MAX_ACTION_WEIGHT) {
    throw new LecError(
      "E-1112",
      `block action weight ${weight} exceeds MAX_ACTION_WEIGHT=${MAX_ACTION_WEIGHT} (shapes like [2,8] and [8,8] are rejected)`
    );
  }
  return weight;
}
function concatBytes(parts) {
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
function computeTxid(bundle) {
  const parts = [utf8Encode("LEC_TXID_V1"), bundle.anchor, bundle.extDataHash];
  for (const action of bundle.actions) {
    parts.push(action.slice(0, 160));
  }
  return sha256(concatBytes(parts));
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

// src/light-pow.ts
var CLOUD_HEADER_BYTES = 316;
var CLOUD_HEADER_PREFIX_BYTES = 308;
var CLOUD_HEADER_VERSION = 1;
var CLOUD_BLOCK_MAGIC = "LECBLK1";
var CLOUD_BLOCK_MAGIC_BYTES = 7;
var CLOUD_BLOCK_MIN_BYTES = CLOUD_BLOCK_MAGIC_BYTES + CLOUD_HEADER_BYTES + 1 + 4;
var LIGHT_POW_DOMAIN = "LEC_LPOW_V1";
var LWMA1_N = 60;
var LWMA1_T = 60n;
var LWMA1_MIN_STEP = 1n;
var LWMA1_MAX_STEP = 360n;
var LWMA1_CLAMP_NUM = 4n;
var LWMA1_CLAMP_DEN = 3n;
var MTP_WINDOW = 11;
var MAX_FUTURE_DRIFT_SECONDS = 90;
var U64_MAX = (1n << 64n) - 1n;
var MAX_TARGET_U64 = 1n << 52n;
var GENESIS_TARGET_U64 = MAX_TARGET_U64;
var MAX_TARGET_256 = MAX_TARGET_U64 << 192n;
var EMPTY_BLOCK_STARVATION_LIMIT = 3;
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
function readU64LE(dv, off) {
  const lo = BigInt(dv.getUint32(off, true));
  const hi = BigInt(dv.getUint32(off + 4, true));
  return lo | hi << 32n;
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
function decodeLightPowHeader(bytes) {
  if (bytes.length !== CLOUD_HEADER_BYTES) {
    throw new LecError(
      "E-1103",
      `CANONICAL_HEADER: header must be exactly ${CLOUD_HEADER_BYTES} bytes, got ${bytes.length}`
    );
  }
  const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  let o = 0;
  const version = bytes[o++];
  if (version !== CLOUD_HEADER_VERSION) {
    throw new LecError("E-1103", `CANONICAL_HEADER: unsupported version ${version} (expected ${CLOUD_HEADER_VERSION})`);
  }
  const networkId = bytes[o++];
  const height = readU64LE(dv, o);
  o += 8;
  const prevHash = bytes.slice(o, o + 32);
  o += 32;
  const timestamp = readU64LE(dv, o);
  o += 8;
  const noteRoot = bytes.slice(o, o + 32);
  o += 32;
  const nullifierRoot = bytes.slice(o, o + 32);
  o += 32;
  const valuePoolsRoot = bytes.slice(o, o + 32);
  o += 32;
  const turnstileRoot = bytes.slice(o, o + 32);
  o += 32;
  const validatorSetRoot = bytes.slice(o, o + 32);
  o += 32;
  const noteTreeSize = readU64LE(dv, o);
  o += 8;
  const nullifierTreeSize = readU64LE(dv, o);
  o += 8;
  const feeStep = readU64LE(dv, o);
  o += 8;
  const circuitVersion = dv.getUint16(o, true);
  o += 2;
  const minerPk = bytes.slice(o, o + 32);
  o += 32;
  const payoutAddrHash = bytes.slice(o, o + 32);
  o += 32;
  const target = readU64LE(dv, o);
  o += 8;
  const nonce = readU64LE(dv, o);
  o += 8;
  if (o !== CLOUD_HEADER_BYTES) throw new LecError("E-1103", "CANONICAL_HEADER: decode drift");
  return {
    version,
    networkId,
    height,
    prevHash,
    timestamp,
    noteRoot,
    nullifierRoot,
    valuePoolsRoot,
    turnstileRoot,
    validatorSetRoot,
    noteTreeSize,
    nullifierTreeSize,
    feeStep,
    circuitVersion,
    minerPk,
    payoutAddrHash,
    target,
    nonce
  };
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
function powHash(headerBytes, nonce, domain) {
  if (!isU64(nonce)) throw new Error("nonce must be u64");
  const h = powPrefixHasher(headerBytes, domain);
  h.update(u64ToLE(nonce));
  return h.finalize(32);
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
function verifyLightPow(header, headerBytes, domain) {
  const target256 = target256FromCompact(header.target);
  if (header.nonce < 0n || header.nonce > U64_MAX) {
    throw new LecError("E-1110", "POW_INVALID: nonce outside u64");
  }
  const reencoded = encodeLightPowHeader(header);
  if (reencoded.length !== headerBytes.length) throw new LecError("E-1103", "CANONICAL_HEADER: re-encode length mismatch");
  for (let i = 0; i < CLOUD_HEADER_BYTES; i++) {
    if (reencoded[i] !== headerBytes[i]) {
      throw new LecError("E-1110", `CANONICAL_HEADER: non-canonical header byte at offset ${i}`);
    }
  }
  const powHashBytes = powHash(headerBytes, header.nonce, domain);
  const powHashInt = bytesToBigIntBE(powHashBytes);
  if (!(powHashInt < target256)) {
    throw new LecError(
      "E-1110",
      `POW_INVALID: pow_hash ${toHex(powHashBytes).slice(0, 16)}\u2026 >= target ${target256.toString(16).slice(0, 16)}\u2026`
    );
  }
  return { powHash: powHashBytes, powHashHex: toHex(powHashBytes), target256 };
}
function lwma1NextTarget(prevTarget, timestampsAsc) {
  if (!isU64(prevTarget) || prevTarget < 1n || prevTarget > MAX_TARGET_U64) {
    throw new LecError(
      "E-1110",
      `POW_INVALID: LWMA prevTarget ${prevTarget.toString()} outside [1, ${MAX_TARGET_U64.toString()}]`
    );
  }
  if (timestampsAsc.length < 2) return prevTarget;
  const l = Math.min(LWMA1_N, timestampsAsc.length - 1);
  let weightedSum = 0n;
  let weightSum = 0n;
  for (let i = 1; i <= l; i++) {
    const newer = timestampsAsc[timestampsAsc.length - i];
    const older = timestampsAsc[timestampsAsc.length - i - 1];
    const raw = newer - older;
    const dt = raw < LWMA1_MIN_STEP ? LWMA1_MIN_STEP : raw > LWMA1_MAX_STEP ? LWMA1_MAX_STEP : raw;
    const weight = BigInt(l - i + 1);
    weightedSum += dt * weight;
    weightSum += weight;
  }
  const avg = weightedSum / weightSum;
  if (avg <= 0n) return prevTarget;
  const rawNext = prevTarget * avg / LWMA1_T;
  const lower = (prevTarget * LWMA1_CLAMP_DEN + (LWMA1_CLAMP_NUM - 1n)) / LWMA1_CLAMP_NUM;
  const upper = prevTarget * (LWMA1_CLAMP_NUM + 1n) / LWMA1_CLAMP_NUM;
  let next = rawNext < lower ? lower : rawNext > upper ? upper : rawNext;
  if (next < 1n) next = 1n;
  if (next > MAX_TARGET_U64) next = MAX_TARGET_U64;
  return next;
}
function workForTarget(targetU64) {
  const target256 = target256FromCompact(targetU64);
  return (1n << 256n) / (target256 + 1n);
}
function chooseForkTip(candidates) {
  if (candidates.length === 0) return null;
  const sticky = candidates.filter((c) => c.stickyFinalized === true);
  const pool = sticky.length > 0 ? sticky : candidates;
  let best = pool[0];
  for (let i = 1; i < pool.length; i++) {
    const c = pool[i];
    if (c.cumulativeWork > best.cumulativeWork) {
      best = c;
    } else if (c.cumulativeWork === best.cumulativeWork) {
      const ch = c.hash.toLowerCase();
      const bh = best.hash.toLowerCase();
      if (ch < bh) best = c;
    }
  }
  return best;
}
function medianTimePast11(recentTimestampsAsc) {
  if (recentTimestampsAsc.length === 0) return 0n;
  const window = recentTimestampsAsc.slice(-MTP_WINDOW);
  const sorted = [...window].sort((a, b) => a < b ? -1 : a > b ? 1 : 0);
  return sorted[Math.floor((sorted.length - 1) / 2)];
}
function validateBlockTimestamp(p) {
  if (typeof p.timestamp !== "bigint" || !isU64(p.timestamp)) {
    throw new LecError("E-1110", "POW_INVALID: timestamp must be an unsigned u64 integer");
  }
  if (typeof p.parentTimestamp !== "bigint" || !isU64(p.parentTimestamp)) {
    throw new LecError("E-1110", "POW_INVALID: parent timestamp must be an unsigned u64 integer");
  }
  const window = p.recentTimestampsAsc;
  for (let i = 0; i < window.length; i++) {
    const t = window[i];
    if (typeof t !== "bigint" || !isU64(t)) {
      throw new LecError("E-1110", "POW_INVALID: BROKEN_MTP_WINDOW: timestamp outside u64 range");
    }
    if (i > 0 && !(t > window[i - 1])) {
      throw new LecError("E-1110", "POW_INVALID: BROKEN_MTP_WINDOW: recent timestamps are not strictly increasing");
    }
  }
  const mtp = medianTimePast11(window);
  const minTs = p.parentTimestamp > mtp ? p.parentTimestamp : mtp;
  if (!(p.timestamp > minTs)) {
    throw new LecError(
      "E-1110",
      `POW_INVALID: timestamp ${p.timestamp.toString()} must exceed max(parent.timestamp=${p.parentTimestamp.toString()}, MTP(11)=${mtp.toString()}) = ${minTs.toString()}`
    );
  }
  const maxTs = BigInt(Math.floor(p.nowSec)) + BigInt(MAX_FUTURE_DRIFT_SECONDS);
  if (p.timestamp > maxTs) {
    throw new LecError(
      "E-1110",
      `POW_INVALID: timestamp ${p.timestamp.toString()} is more than ${MAX_FUTURE_DRIFT_SECONDS}s in the future (now=${Math.floor(p.nowSec)})`
    );
  }
}
function assertEmptyBlockAllowed(p) {
  if (p.bundleCount === 0 && p.verifiedPendingTxs > 0 && p.consecutiveEmptyBlocks >= EMPTY_BLOCK_STARVATION_LIMIT) {
    throw new LecError(
      "E-1110",
      `EMPTY_BLOCK_GUARD: ${p.verifiedPendingTxs} verified pending tx(s) waiting and ${p.consecutiveEmptyBlocks} consecutive empty blocks already admitted (limit ${EMPTY_BLOCK_STARVATION_LIMIT}); include at least one bundle`
    );
  }
}
var MAGIC_BYTES2 = Array.from(CLOUD_BLOCK_MAGIC, (c) => c.charCodeAt(0));
function parseBlockWire(bytes) {
  if (bytes.length > MAX_BLOCK_BYTES) {
    throw new LecError("E-1106", `PAYLOAD_TOO_LARGE: block body ${bytes.length} B exceeds ${MAX_BLOCK_BYTES} B`);
  }
  if (bytes.length < CLOUD_BLOCK_MIN_BYTES) {
    throw new LecError("E-1103", `BLOCK_WIRE: block truncated (${bytes.length} B < ${CLOUD_BLOCK_MIN_BYTES} B)`);
  }
  for (let i = 0; i < MAGIC_BYTES2.length; i++) {
    if (bytes[i] !== MAGIC_BYTES2[i]) throw new LecError("E-1103", "BLOCK_WIRE: invalid magic, expected LECBLK1");
  }
  const headerBytes = bytes.slice(CLOUD_BLOCK_MAGIC_BYTES, CLOUD_BLOCK_MAGIC_BYTES + CLOUD_HEADER_BYTES);
  const header = decodeLightPowHeader(headerBytes);
  const countOff = CLOUD_BLOCK_MAGIC_BYTES + CLOUD_HEADER_BYTES;
  const bundleCount = bytes[countOff];
  if (bundleCount > MAX_BUNDLES_PER_BLOCK) {
    throw new LecError(
      "E-1112",
      `block carries ${bundleCount} bundles; MAX_BUNDLES_PER_BLOCK=${MAX_BUNDLES_PER_BLOCK}`
    );
  }
  const trailerOff = bytes.length - 4;
  const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const declared = dv.getUint32(trailerOff, true);
  if (declared !== bytes.length) {
    throw new LecError("E-1103", `BLOCK_WIRE: block_len trailer ${declared} != byte length ${bytes.length}`);
  }
  let cursor = countOff + 1;
  const bundles = [];
  for (let i = 0; i < bundleCount; i++) {
    if (cursor + 4 > trailerOff) throw new LecError("E-1103", `BLOCK_WIRE: truncated bundle length at index ${i}`);
    const len = dv.getUint32(cursor, true);
    cursor += 4;
    if (len > MAX_TX_BODY_BYTES) {
      throw new LecError("E-1106", `PAYLOAD_TOO_LARGE: bundle ${i} is ${len} B > ${MAX_TX_BODY_BYTES} B`);
    }
    if (len === 0 || cursor + len > trailerOff) {
      throw new LecError("E-1103", `BLOCK_WIRE: bundle ${i} length ${len} overruns the block body`);
    }
    bundles.push(bytes.slice(cursor, cursor + len));
    cursor += len;
  }
  if (cursor !== trailerOff) {
    throw new LecError(
      "E-1103",
      `BLOCK_WIRE: ${trailerOff - cursor} trailing byte(s) between bundles and trailer`
    );
  }
  return { header, headerBytes, bundles, totalBytes: bytes.length };
}
function validateHeaderAgainstTip(p) {
  const h = p.header;
  if (h.networkId !== p.domain.networkId) {
    throw new LecError(
      "E-1110",
      `POW_INVALID: header network_id ${h.networkId} != chain network_id ${p.domain.networkId}`
    );
  }
  if (h.circuitVersion !== p.domain.circuitVersion) {
    throw new LecError(
      "E-1109",
      `CIRCUIT_VERSION_MISMATCH: header circuit_version ${h.circuitVersion} != active ${p.domain.circuitVersion}`
    );
  }
  if (h.height !== BigInt(p.tip.height + 1)) {
    throw new LecError("E-1105", `BAD_PARENT: header height ${h.height.toString()} != tip+1 (${p.tip.height + 1})`);
  }
  if (toHex(h.prevHash) !== p.tip.hash.toLowerCase()) {
    throw new LecError("E-1105", "BAD_PARENT: header prev_hash does not match tip hash");
  }
  const rootPairs = [
    ["note_root", p.tip.note_root, h.noteRoot],
    ["nullifier_root", p.tip.nullifier_root, h.nullifierRoot],
    ["value_pools_root", p.tip.value_pools_root, h.valuePoolsRoot],
    ["turnstile_root", p.tip.turnstile_root, h.turnstileRoot],
    ["validator_set_root", p.tip.validator_set_root, h.validatorSetRoot]
  ];
  for (const [name, tipHex, hBytes] of rootPairs) {
    if (toHex(hBytes) !== tipHex.toLowerCase()) {
      throw new LecError("E-1105", `BAD_PARENT: header ${name} does not match the tip state`);
    }
  }
  if (h.noteTreeSize !== BigInt(p.tip.note_tree_size)) {
    throw new LecError("E-1105", "BAD_PARENT: header note_tree_size does not match the tip state");
  }
  if (h.nullifierTreeSize !== BigInt(p.tip.nullifier_tree_size)) {
    throw new LecError("E-1105", "BAD_PARENT: header nullifier_tree_size does not match the tip state");
  }
  if (h.feeStep !== BigInt(p.tip.fee_step)) {
    throw new LecError("E-1105", "BAD_PARENT: header fee_step does not match the tip state");
  }
  if (h.target !== p.expectedTarget) {
    throw new LecError(
      "E-1110",
      `POW_INVALID: target ${h.target.toString()} != LWMA expected_target ${p.expectedTarget.toString()}`
    );
  }
  const target256 = target256FromCompact(h.target);
  validateBlockTimestamp({
    timestamp: h.timestamp,
    parentTimestamp: BigInt(p.tip.timestamp),
    recentTimestampsAsc: p.recentTimestampsAsc,
    nowSec: p.nowSec
  });
  const headerBytes = encodeLightPowHeader(h);
  const pow = verifyLightPow(h, headerBytes, p.domain);
  return { hash: pow.powHashHex, target256: target256.toString(), powHashHex: pow.powHashHex };
}
function windowTimestamps(rows) {
  return rows.map((r) => BigInt(r.timestamp));
}

// src/verifier.ts
var GATE_ABI_VERSION = 1;
var GATE_KEY_SLOT_BY_KIND = { 2: 0, 8: 1 };
var GATE_ERROR_CODES = {
  OK: 0,
  InvalidEncoding: -1,
  TrailingBytes: -2,
  SubgroupCheckFailed: -3,
  IdentityPoint: -4,
  DegenerateVerifyingKey: -5,
  EmptyGammaAbc: -6,
  TooManyPublicInputs: -7,
  MalformedPublicInput: -8,
  NonCanonicalScalar: -9,
  PublicInputCountMismatch: -10,
  PvkHashMismatch: -11,
  VerificationFailed: -12,
  VerifyError: -13,
  BadArgument: -14,
  NotInitialized: -15
};
function gateErrorTag(code) {
  for (const [name, value] of Object.entries(GATE_ERROR_CODES)) {
    if (value === code) return name;
  }
  return "UnknownError";
}
var SLOT_VK = 0;
var SLOT_PROOF = 1;
var SLOT_INPUTS = 2;
var SLOT_EXPECTED = 3;
var SLOT_G1_IN = 4;
var SLOT_G1_OUT = 5;
var FR_BYTES = 32;
var GateWasm = class _GateWasm {
  exports;
  wasmCalls = 0;
  constructor(instance) {
    const ex = instance.exports;
    if (!(ex.memory instanceof WebAssembly.Memory)) {
      throw new Error("lec-groth16-gate wasm: missing exported memory");
    }
    for (const fn of [
      "lec_gate_abi_version",
      "lec_gate_alloc",
      "lec_gate_ptr",
      "lec_gate_init",
      "lec_gate_input_count",
      "lec_gate_verify",
      "lec_gate_decompress_g1"
    ]) {
      if (typeof ex[fn] !== "function") {
        throw new Error(`lec-groth16-gate wasm: missing export ${fn}`);
      }
    }
    if (ex.lec_gate_abi_version() !== GATE_ABI_VERSION) {
      throw new Error(`lec-groth16-gate wasm: ABI ${ex.lec_gate_abi_version()} != ${GATE_ABI_VERSION}`);
    }
    this.exports = ex;
  }
  static async instantiate(source) {
    let mod;
    if (typeof WebAssembly.Module === "function" && source instanceof WebAssembly.Module) {
      mod = source;
    } else if (source instanceof Uint8Array) {
      mod = await WebAssembly.compile(source);
    } else if (source instanceof ArrayBuffer) {
      mod = await WebAssembly.compile(source);
    } else {
      throw new Error("lec-groth16-gate wasm: unsupported source (expected WebAssembly.Module or byte array)");
    }
    const instance = await WebAssembly.instantiate(mod, {});
    return new _GateWasm(instance);
  }
  writeSlot(slot, bytes) {
    const ptr = this.exports.lec_gate_alloc(slot, bytes.length) >>> 0;
    if (ptr === 0) throw new Error(`lec-groth16-gate: alloc failed for slot ${slot} (${bytes.length} B)`);
    new Uint8Array(this.exports.memory.buffer, ptr, bytes.length).set(bytes);
  }
  readSlot(slot, len) {
    const ptr = this.exports.lec_gate_ptr(slot) >>> 0;
    if (ptr === 0) throw new Error(`lec-groth16-gate: ptr failed for slot ${slot}`);
    return new Uint8Array(this.exports.memory.buffer, ptr, len).slice();
  }
  /** Write the pinned artifact + expected digest and initialize `keySlot`. Returns the gate code. */
  initKey(keySlot, circuitVersion, nPublicInputs, artifactKind, artifact, expectedSha256) {
    this.wasmCalls++;
    this.writeSlot(SLOT_VK, artifact);
    this.writeSlot(SLOT_EXPECTED, expectedSha256);
    return this.exports.lec_gate_init(keySlot, circuitVersion, nPublicInputs, artifactKind === "vk" ? 0 : 1);
  }
  inputCount(keySlot) {
    return this.exports.lec_gate_input_count(keySlot);
  }
  /** Verify a proof against `nPublicInputs × 32` canonical LE public-input bytes. */
  verifyRaw(keySlot, nPublicInputs, proof, publicInputs) {
    this.wasmCalls++;
    this.writeSlot(SLOT_PROOF, proof);
    this.writeSlot(SLOT_INPUTS, publicInputs);
    return this.exports.lec_gate_verify(keySlot, nPublicInputs);
  }
  /** Decompress a compressed BN254 G1 point (32 B) into `x || y` (64 B, LE). */
  decompressG1(compressed) {
    if (compressed.length !== 32) return { code: GATE_ERROR_CODES.BadArgument, coords: null };
    this.wasmCalls++;
    this.writeSlot(SLOT_G1_IN, compressed);
    this.writeSlot(SLOT_G1_OUT, new Uint8Array(64));
    const code = this.exports.lec_gate_decompress_g1();
    if (code !== 0) return { code, coords: null };
    return { code, coords: this.readSlot(SLOT_G1_OUT, 64) };
  }
};
function constantTimeEqualBytes(a, b) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}
function parsePinHex(pin) {
  if (typeof pin !== "string" || !/^[0-9a-fA-F]{64}$/.test(pin)) return null;
  try {
    return fromHex(pin.toLowerCase());
  } catch {
    return null;
  }
}
function u64ToFrBytes(v) {
  const out = new Uint8Array(FR_BYTES);
  let x = v;
  for (let i = 0; i < 8 && x > 0n; i++) {
    out[i] = Number(x & 0xffn);
    x >>= 8n;
  }
  return out;
}
var CloudProofVerifier = class _CloudProofVerifier {
  constructor(wasm, cfg) {
    this.wasm = wasm;
    if (!Number.isInteger(cfg.circuitVersion) || cfg.circuitVersion < 0 || cfg.circuitVersion > 65535) {
      throw new Error("verifier config: circuitVersion must be a u16");
    }
    if (!Number.isInteger(cfg.networkId) || cfg.networkId < 0 || cfg.networkId > 255) {
      throw new Error("verifier config: networkId must be a u8");
    }
    this.circuitVersion = cfg.circuitVersion;
    this.networkId = cfg.networkId;
    this.consensusBranch = cfg.consensusBranch ?? CLOUD_CONSENSUS_BRANCH;
    this.logger = cfg.logger;
    for (const k of cfg.keys) {
      if (k.kind !== BUNDLE_KIND_2 && k.kind !== BUNDLE_KIND_8) {
        throw new Error(`verifier config: unsupported bundle kind ${String(k.kind)}`);
      }
      if (this.keys.has(k.kind)) throw new Error(`verifier config: duplicate key for kind ${k.kind}`);
      if (!(k.artifact instanceof Uint8Array) || k.artifact.length === 0) {
        throw new Error(`verifier config: empty artifact for kind ${k.kind}`);
      }
      this.keys.set(k.kind, {
        kind: k.kind,
        keySlot: GATE_KEY_SLOT_BY_KIND[k.kind],
        nPublicInputs: k.nPublicInputs,
        artifactKind: k.artifactKind ?? "vk",
        artifact: k.artifact,
        pinSha256: (k.pinSha256 ?? "").toLowerCase(),
        pinBytes: parsePinHex(k.pinSha256)
      });
    }
  }
  stats = {
    fastFailRejections: 0,
    pinMismatches: 0,
    wasmInits: 0,
    wasmVerifyCalls: 0,
    accepted: 0,
    rejected: 0
  };
  keys = /* @__PURE__ */ new Map();
  initialized = /* @__PURE__ */ new Set();
  initFailures = /* @__PURE__ */ new Map();
  circuitVersion;
  networkId;
  consensusBranch;
  logger;
  static async create(wasmSource, cfg) {
    const wasm = await GateWasm.instantiate(wasmSource);
    return new _CloudProofVerifier(wasm, cfg);
  }
  get wasmCallCount() {
    return this.wasm.wasmCalls;
  }
  /**
   * Pure-TS, synchronous pre-WASM fast-fail. Throws `LecError` (E-1103/E-1109/E-1112)
   * without invoking WASM. Returns the matched pinned key on success.
   */
  preWasmFastFail(bundle) {
    const reject = (err) => {
      this.stats.fastFailRejections++;
      throw err;
    };
    if (!(bundle.raw instanceof Uint8Array) || bundle.raw.length > MAX_TX_BODY_BYTES) {
      return reject(new LecError("E-1106", `PAYLOAD_TOO_LARGE: bundle exceeds ${MAX_TX_BODY_BYTES} B`));
    }
    if (bundle.proof.length !== BUNDLE_PROOF_BYTES) {
      return reject(
        new LecError("E-1103", `BAD_WIRE_LEN: proof must be ${BUNDLE_PROOF_BYTES} B, got ${bundle.proof.length} B`)
      );
    }
    const kind = bundle.kind;
    if (kind !== BUNDLE_KIND_2 && kind !== BUNDLE_KIND_8) {
      return reject(new LecError("E-1112", `BUNDLE_WEIGHT_EXCEEDED: bundle kind ${String(kind)} is not allowed`));
    }
    if (bundle.actionWeight > MAX_ACTION_WEIGHT) {
      return reject(
        new LecError("E-1112", `BUNDLE_WEIGHT_EXCEEDED: action weight ${bundle.actionWeight} > ${MAX_ACTION_WEIGHT}`)
      );
    }
    const expectedLen = BUNDLE_OVERHEAD_BYTES + kind * ACTION_V1_WIRE + bundle.memo.length;
    if (bundle.raw.length !== expectedLen) {
      const actionBytes = bundle.raw.length - BUNDLE_OVERHEAD_BYTES - bundle.memo.length;
      return reject(
        new LecError(
          "E-1103",
          `BAD_WIRE_LEN: ACTION_V1_WIRE length must be ${kind * ACTION_V1_WIRE} B (${ACTION_V1_WIRE} B each), got ${actionBytes} B`
        )
      );
    }
    for (let i = 0; i < bundle.actions.length; i++) {
      if (bundle.actions[i].length !== ACTION_V1_WIRE) {
        return reject(
          new LecError("E-1103", `BAD_WIRE_LEN: action ${i} is ${bundle.actions[i].length} B != ${ACTION_V1_WIRE} B`)
        );
      }
    }
    if (!Number.isInteger(bundle.circuitVersion) || bundle.circuitVersion !== this.circuitVersion) {
      return reject(
        new LecError(
          "E-1109",
          `UNKNOWN_CIRCUIT_VERSION: bundle circuit_version ${bundle.circuitVersion} != active ${this.circuitVersion}`
        )
      );
    }
    const expectedInputs = VERIFIER_INPUT_COUNTS[kind];
    const key = this.keys.get(kind);
    if (!key || key.nPublicInputs !== expectedInputs) {
      return reject(
        new LecError(
          "E-1109",
          `CIRCUIT_VERSION_MISMATCH: no pinned key with N_PUBLIC_INPUTS=${expectedInputs} for kind ${kind}`
        )
      );
    }
    if (expectedInputs !== (kind === BUNDLE_KIND_2 ? MAX_PUBLIC_INPUTS_2 : MAX_PUBLIC_INPUTS_8)) {
      return reject(new LecError("E-1109", "CIRCUIT_VERSION_MISMATCH: public-input lock drift"));
    }
    if (!key.pinBytes) {
      this.stats.pinMismatches++;
      this.stats.fastFailRejections++;
      this.logger?.(JSON.stringify({ event: "pvk_pin_mismatch", reason: "missing_pin", kind }));
      throw new LecError("E-1109", `PVK_PIN_MISMATCH: missing EXPECTED_PVK_SHA256 pin for kind ${kind}`);
    }
    if (key.pinBytes.every((b) => b === 0)) {
      this.stats.pinMismatches++;
      this.stats.fastFailRejections++;
      this.logger?.(JSON.stringify({ event: "pvk_pin_mismatch", reason: "zero_pin", kind }));
      throw new LecError("E-1109", `PVK_PIN_MISMATCH: zero EXPECTED_PVK_SHA256 pin for kind ${kind}`);
    }
    const actualDigest = sha256(key.artifact);
    if (!constantTimeEqualBytes(actualDigest, key.pinBytes)) {
      this.stats.pinMismatches++;
      this.stats.fastFailRejections++;
      this.logger?.(JSON.stringify({ event: "pvk_pin_mismatch", reason: "digest_mismatch", kind }));
      throw new LecError(
        "E-1109",
        `PVK_PIN_MISMATCH: sha256(pinned key artifact for kind ${kind}) = ${toHex(actualDigest).slice(0, 16)}\u2026 != pinned ${key.pinSha256.slice(0, 16)}\u2026`
      );
    }
    return key;
  }
  /** Initialize the pinned gate for `key` once per isolate; fail-closed on any error. */
  ensureInitialized(key) {
    if (this.initialized.has(key.kind)) return;
    const failed = this.initFailures.get(key.kind);
    if (failed) {
      throw new LecError(
        "E-1114",
        `VERIFIER_UNAVAILABLE: gate init previously failed for kind ${key.kind} (${failed.tag})`
      );
    }
    this.stats.wasmInits++;
    const code = this.wasm.initKey(
      key.keySlot,
      this.circuitVersion,
      key.nPublicInputs,
      key.artifactKind,
      key.artifact,
      key.pinBytes
    );
    if (code !== GATE_ERROR_CODES.OK) {
      const tag = gateErrorTag(code);
      this.initFailures.set(key.kind, { code, tag });
      this.logger?.(JSON.stringify({ event: "verifier_unavailable", kind: key.kind, code, tag }));
      throw new LecError("E-1114", `VERIFIER_UNAVAILABLE: Groth16 gate init failed for kind ${key.kind}: ${tag}`);
    }
    const count = this.wasm.inputCount(key.keySlot);
    if (count !== key.nPublicInputs) {
      this.initFailures.set(key.kind, { code: GATE_ERROR_CODES.PublicInputCountMismatch, tag: "PublicInputCountMismatch" });
      throw new LecError(
        "E-1114",
        `VERIFIER_UNAVAILABLE: gate reports ${count} public inputs, pinned key expects ${key.nPublicInputs}`
      );
    }
    this.initialized.add(key.kind);
  }
  /**
   * Derive the 23/71 normative public inputs (concatenated 32-byte LE Fr words) from a
   * parsed bundle. Uses the WASM G1 decompressor for `cv`/`rk`; rejects off-curve,
   * identity or invalid encodings with `E-1103 PROOF_INVALID`.
   */
  derivePublicInputs(bundle) {
    const kind = bundle.kind;
    const nInputs = VERIFIER_INPUT_COUNTS[kind];
    const out = new Uint8Array(nInputs * FR_BYTES);
    let off = 0;
    const write = (bytes) => {
      if (bytes.length !== FR_BYTES) throw new LecError("E-1103", `PROOF_INVALID: public input must be ${FR_BYTES} B`);
      out.set(bytes, off);
      off += FR_BYTES;
    };
    write(u64ToFrBytes(BigInt(this.networkId)));
    write(u64ToFrBytes(BigInt(this.consensusBranch)));
    write(u64ToFrBytes(BigInt(kind)));
    write(bundle.anchor);
    write(new Uint8Array(FR_BYTES));
    write(new Uint8Array(FR_BYTES));
    write(new Uint8Array(FR_BYTES));
    for (let i = 0; i < bundle.actions.length; i++) {
      const action = bundle.actions[i];
      const cvCompressed = action.slice(ACTION_V1_CV_OFFSET, ACTION_V1_CV_OFFSET + ACTION_V1_CV_BYTES);
      const rkCompressed = action.slice(ACTION_V1_RK_OFFSET, ACTION_V1_RK_OFFSET + ACTION_V1_RK_BYTES);
      const cv = this.wasm.decompressG1(cvCompressed);
      if (cv.code !== 0 || !cv.coords) {
        throw new LecError(
          "E-1103",
          `PROOF_INVALID: action ${i} cv is not a valid non-identity BN254 G1 point (${gateErrorTag(cv.code)})`
        );
      }
      const rk = this.wasm.decompressG1(rkCompressed);
      if (rk.code !== 0 || !rk.coords) {
        throw new LecError(
          "E-1103",
          `PROOF_INVALID: action ${i} rk is not a valid non-identity BN254 G1 point (${gateErrorTag(rk.code)})`
        );
      }
      write(cv.coords.subarray(0, 32));
      write(cv.coords.subarray(32, 64));
      write(action.slice(ACTION_V1_NF_OFFSET, ACTION_V1_NF_OFFSET + 32));
      write(rk.coords.subarray(0, 32));
      write(rk.coords.subarray(32, 64));
      write(action.slice(ACTION_V1_CMX_OFFSET, ACTION_V1_CMX_OFFSET + 32));
      write(action.slice(ACTION_V1_EPK_OFFSET, ACTION_V1_EPK_OFFSET + 32));
      write(u64ToFrBytes(BigInt(action[ACTION_V1_VIEW_TAG_OFFSET])));
    }
    if (off !== nInputs * FR_BYTES) {
      throw new LecError("E-1103", `PROOF_INVALID: derived ${off} public-input bytes, expected ${nInputs * FR_BYTES}`);
    }
    return out;
  }
  /** Raw proof verify (after pin/length checks) — used by tests and `verifyBundle`. */
  verifyDerived(key, proof, publicInputs) {
    this.ensureInitialized(key);
    this.stats.wasmVerifyCalls++;
    return this.wasm.verifyRaw(key.keySlot, key.nPublicInputs, proof, publicInputs);
  }
  /**
   * Full bundle verification: pre-WASM fast-fail → gate init (once) → public-input
   * derivation → WASM pairing check. Returns `true` only when the gate accepts.
   * Throws `LecError` for fast-fail/config failures.
   */
  async verifyBundle(bundle) {
    const key = this.preWasmFastFail(bundle);
    const publicInputs = this.derivePublicInputs(bundle);
    const code = this.verifyDerived(key, bundle.proof, publicInputs);
    if (code === GATE_ERROR_CODES.OK) {
      this.stats.accepted++;
      return true;
    }
    this.stats.rejected++;
    this.logger?.(JSON.stringify({ event: "proof_rejected", kind: key.kind, code, tag: gateErrorTag(code) }));
    return false;
  }
  /** Direct proof verification against raw public inputs (array or concatenated bytes). */
  async verifyProof(kind, proof, publicInputs) {
    const key = this.keys.get(kind);
    if (!key) return { ok: false, code: GATE_ERROR_CODES.BadArgument, tag: "BadArgument" };
    if (!key.pinBytes || key.pinBytes.every((b) => b === 0)) {
      this.stats.pinMismatches++;
      return { ok: false, code: GATE_ERROR_CODES.PvkHashMismatch, tag: "PvkHashMismatch" };
    }
    const actual = sha256(key.artifact);
    if (!constantTimeEqualBytes(actual, key.pinBytes)) {
      this.stats.pinMismatches++;
      return { ok: false, code: GATE_ERROR_CODES.PvkHashMismatch, tag: "PvkHashMismatch" };
    }
    if (proof.length !== BUNDLE_PROOF_BYTES) {
      return { ok: false, code: GATE_ERROR_CODES.InvalidEncoding, tag: "InvalidEncoding" };
    }
    let packed;
    if (Array.isArray(publicInputs)) {
      if (publicInputs.length !== key.nPublicInputs) {
        return { ok: false, code: GATE_ERROR_CODES.PublicInputCountMismatch, tag: "PublicInputCountMismatch" };
      }
      packed = new Uint8Array(publicInputs.length * FR_BYTES);
      for (let i = 0; i < publicInputs.length; i++) {
        if (publicInputs[i].length !== FR_BYTES) {
          return { ok: false, code: GATE_ERROR_CODES.MalformedPublicInput, tag: "MalformedPublicInput" };
        }
        packed.set(publicInputs[i], i * FR_BYTES);
      }
    } else {
      if (publicInputs.length !== key.nPublicInputs * FR_BYTES) {
        return { ok: false, code: GATE_ERROR_CODES.MalformedPublicInput, tag: "MalformedPublicInput" };
      }
      packed = publicInputs;
    }
    const code = this.verifyDerived(key, proof, packed);
    if (code === GATE_ERROR_CODES.OK) this.stats.accepted++;
    else this.stats.rejected++;
    return { ok: code === GATE_ERROR_CODES.OK, code, tag: gateErrorTag(code) };
  }
};
function decodeBase64(b64) {
  const clean = b64.replace(/\s+/g, "");
  if (clean.length === 0 || clean.length % 4 !== 0 || !/^[A-Za-z0-9+/]*={0,2}$/.test(clean)) {
    throw new Error("invalid base64 string");
  }
  const atobFn = globalThis.atob;
  if (typeof atobFn !== "function") throw new Error("atob() unavailable in this runtime");
  const bin = atobFn(clean);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

// src/sql.ts
function queryAll(sql, query, ...bindings) {
  return sql.exec(query, ...bindings).toArray();
}
function queryOne(sql, query, ...bindings) {
  const rows = sql.exec(query, ...bindings).toArray();
  return rows.length > 0 ? rows[0] : null;
}
function execStatements(sql, statements) {
  for (const stmt of statements) {
    sql.exec(stmt);
  }
}

// src/quota-lease.ts
var QUOTA_LEASE_DDL = `CREATE TABLE IF NOT EXISTS quota_lease (
  day_utc TEXT PRIMARY KEY,
  req_reserved INTEGER NOT NULL DEFAULT 0,
  read_reserved INTEGER NOT NULL DEFAULT 0,
  write_reserved INTEGER NOT NULL DEFAULT 0,
  solo_req_reserved INTEGER NOT NULL DEFAULT 0,
  alarm_write_used INTEGER NOT NULL DEFAULT 0,
  ledger_writes INTEGER NOT NULL DEFAULT 0,
  active_leases INTEGER NOT NULL DEFAULT 0,
  state TEXT NOT NULL DEFAULT 'ok' CHECK (state IN ('ok','warn','limit','shed','paused')),
  updated_at INTEGER NOT NULL
) WITHOUT ROWID`;
var WATCHDOG_STATE_DDL = `CREATE TABLE IF NOT EXISTS watchdog_state (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  day_utc TEXT NOT NULL DEFAULT '',
  req_used INTEGER NOT NULL DEFAULT 0,
  do_req_used INTEGER NOT NULL DEFAULT 0,
  rows_read_used INTEGER NOT NULL DEFAULT 0,
  rows_written_used INTEGER NOT NULL DEFAULT 0,
  duration_used REAL NOT NULL DEFAULT 0,
  storage_used INTEGER NOT NULL DEFAULT 0,
  external_ratio REAL NOT NULL DEFAULT 0,
  state TEXT NOT NULL DEFAULT 'unknown',
  updated_at INTEGER NOT NULL DEFAULT 0
) WITHOUT ROWID`;
var RESOURCE_COLUMN = {
  requests: "req_reserved",
  rows_read: "read_reserved",
  rows_written: "write_reserved",
  solo_requests: "solo_req_reserved"
};
var LEDGER_COLUMNS = "day_utc, req_reserved, read_reserved, write_reserved, solo_req_reserved, alarm_write_used, ledger_writes, active_leases, state, updated_at";
function utcDay(nowSec) {
  if (!Number.isFinite(nowSec) || nowSec < 0) throw new RangeError(`invalid unix timestamp ${nowSec}`);
  return new Date(nowSec * 1e3).toISOString().slice(0, 10);
}
function nextUtcMidnight(nowSec) {
  return (Math.floor(nowSec / DAY_SECONDS) + 1) * DAY_SECONDS;
}
function secondsToUtcMidnight(nowSec) {
  return nextUtcMidnight(nowSec) - nowSec;
}
function deriveJitter(seed) {
  let bytes = seed;
  if (!bytes) {
    bytes = new Uint8Array(4);
    crypto.getRandomValues(bytes);
  }
  if (bytes.length < 4) throw new RangeError("jitter seed needs 4 bytes");
  const v = (bytes[0] << 24 | bytes[1] << 16 | bytes[2] << 8 | bytes[3]) >>> 0;
  return v % (JITTER_MAX_SECONDS + 1);
}
function quotaRatios(ledger) {
  const read = ledger.read_reserved / ROWS_READ_LIMIT;
  const write = (ledger.write_reserved + ledger.alarm_write_used + ledger.ledger_writes) / ROWS_WRITTEN_LIMIT;
  const req = ledger.req_reserved / REQUESTS_LIMIT;
  const solo = (ledger.solo_req_reserved ?? 0) / REQUESTS_LIMIT;
  return { read, write, req, solo, max: Math.max(read, write, req, solo) };
}
function computeLoadState(ledger, externalRatio = 0) {
  const ext = Number.isFinite(externalRatio) ? Math.max(0, externalRatio) : 0;
  const m = Math.max(quotaRatios(ledger).max, ext);
  if (m >= LOAD_PAUSED_RATIO) return "paused";
  if (m >= LOAD_LIMIT_RATIO) return "limit";
  if (m >= LOAD_WARN_RATIO) return "warn";
  return "ok";
}
function toLedgerView(row, externalRatio = 0, watchdogState) {
  const view = {
    day_utc: row.day_utc,
    req_reserved: Number(row.req_reserved),
    read_reserved: Number(row.read_reserved),
    write_reserved: Number(row.write_reserved),
    solo_req_reserved: Number(row.solo_req_reserved ?? 0),
    alarm_write_used: Number(row.alarm_write_used),
    ledger_writes: Number(row.ledger_writes),
    active_leases: Number(row.active_leases),
    state: "ok",
    updated_at: Number(row.updated_at),
    external_ratio: externalRatio,
    ...watchdogState !== void 0 ? { watchdog_state: watchdogState } : {}
  };
  view.state = computeLoadState(view, externalRatio);
  return view;
}
function quotaHeaderValue(ledger, nowSec) {
  const r = quotaRatios(ledger);
  const pct = (x) => Math.min(999, Math.floor(x * 100));
  const soloPct = Math.max(0, Math.min(100, Math.floor((ledger.solo_req_reserved ?? 0) / SOLO_REQ_CAP * 100)));
  return `read=${pct(r.read)};write=${pct(r.write)};req=${pct(r.req)};solo=${soloPct};reset=${nextUtcMidnight(nowSec)}`;
}
var QuotaLease = class {
  constructor(resource, dayUtc, quantum, issuedAt, expiresAt) {
    this.resource = resource;
    this.dayUtc = dayUtc;
    this.quantum = quantum;
    this.issuedAt = issuedAt;
    this.expiresAt = expiresAt;
    if (!Number.isSafeInteger(quantum) || quantum <= 0) throw new RangeError("quantum must be a positive integer");
  }
  used = 0;
  get consumed() {
    return this.used;
  }
  get remaining() {
    return this.quantum - this.used;
  }
  /** Consume `n` units atomically; returns false (no mutation) if insufficient. */
  consume(n = 1) {
    if (!Number.isSafeInteger(n) || n < 0) throw new RangeError("consume(n) requires n >= 0");
    if (this.used + n > this.quantum) return false;
    this.used += n;
    return true;
  }
  /** Local refund for an aborted guarded operation (never credits the ledger). */
  refund(n = 1) {
    if (!Number.isSafeInteger(n) || n < 0 || n > this.used) {
      throw new RangeError(`refund(${n}) exceeds consumed ${this.used}`);
    }
    this.used -= n;
  }
  /** Renew when 80% of the quantum has been consumed. */
  shouldRenew() {
    return this.used >= Math.ceil(this.quantum * LEASE_RENEW_RATIO);
  }
  isExpired(nowSec) {
    return nowSec >= this.expiresAt;
  }
};
var LeaseManager = class {
  constructor(sql, now = () => Math.floor(Date.now() / 1e3), opts = {}) {
    this.sql = sql;
    this.now = now;
    const ratio = opts.leaseCeilingRatio ?? LEASE_CEILING_RATIO;
    this.leaseCeilingRatio = ratio;
    this.caps = ratio === LEASE_CEILING_RATIO ? LEASE_CAPS : leaseCapsForRatio(ratio);
  }
  /** Effective lease caps for this manager (ratio 0.65 default; 0.59 for both+boost). */
  caps;
  soloColumnVerified = false;
  watchdogCache = null;
  leaseCeilingRatio;
  /** Guarded migration for DOs created before Phase 7 Wave 2 (adds `solo_req_reserved`). */
  ensureSoloColumn() {
    if (this.soloColumnVerified) return;
    try {
      const cols = this.sql.exec(`PRAGMA table_info(quota_lease)`).toArray();
      if (cols.length > 0 && !cols.some((c) => c.name === "solo_req_reserved")) {
        this.sql.exec(`ALTER TABLE quota_lease ADD COLUMN solo_req_reserved INTEGER NOT NULL DEFAULT 0`);
      }
      this.soloColumnVerified = true;
    } catch {
    }
  }
  /** L1 watchdog external ratio for the day (cached; 1 read per day unless invalidated). */
  externalRatioFor(day) {
    if (this.watchdogCache && this.watchdogCache.day === day) return this.watchdogCache;
    let ratio = 0;
    let state = "unknown";
    try {
      const row = queryOne(
        this.sql,
        `SELECT day_utc, external_ratio, state FROM watchdog_state WHERE id = 1`
      );
      if (row && row.day_utc === day) {
        ratio = Number.isFinite(Number(row.external_ratio)) ? Math.max(0, Number(row.external_ratio)) : 0;
        state = String(row.state ?? "unknown");
      }
    } catch {
      ratio = 0;
      state = "unknown";
    }
    this.watchdogCache = { day, ratio, state };
    return this.watchdogCache;
  }
  /** Drop the cached watchdog ratio (after a watchdog persist). */
  invalidateWatchdog() {
    this.watchdogCache = null;
  }
  readRow(dayUtc) {
    const row = queryOne(
      this.sql,
      `SELECT ${LEDGER_COLUMNS} FROM quota_lease WHERE day_utc = ?1`,
      dayUtc
    );
    if (!row) return null;
    const wd = this.externalRatioFor(dayUtc);
    return toLedgerView(row, wd.ratio, wd.state);
  }
  /** Create today's row if missing and drop older days (<= 2 row writes once per day). */
  ensureDay(nowSec) {
    this.ensureSoloColumn();
    const t = nowSec ?? this.now();
    const day = utcDay(t);
    const latest = queryOne(
      this.sql,
      `SELECT ${LEDGER_COLUMNS} FROM quota_lease ORDER BY day_utc DESC LIMIT 1`
    );
    if (latest && latest.day_utc >= day) {
      const wd = this.externalRatioFor(latest.day_utc);
      return toLedgerView(latest, wd.ratio, wd.state);
    }
    this.sql.exec(
      `INSERT INTO quota_lease (day_utc, req_reserved, read_reserved, write_reserved, solo_req_reserved, alarm_write_used, ledger_writes, active_leases, state, updated_at)
       VALUES (?1, 0, 0, 0, 0, 0, 0, 0, 'ok', ?2)
       ON CONFLICT(day_utc) DO NOTHING`,
      day,
      t
    );
    this.sql.exec(`DELETE FROM quota_lease WHERE day_utc < ?1`, day);
    return this.readRow(day);
  }
  ledger(nowSec) {
    return this.ensureDay(nowSec);
  }
  /**
   * Atomic reservation: read the remaining headroom, then a single guarded
   * `UPDATE ... RETURNING`. When fewer than `quantum` units remain under the
   * 65% ceiling, a partial lease of exactly the remaining headroom is granted
   * (`granted = min(quantum, cap - reserved)`); once the ceiling is reached
   * every further attempt is refused. No overshoot is possible because the
   * UPDATE itself re-checks `${col} + granted <= cap`.
   */
  grant(resource, quantum, nowSec) {
    const t = nowSec ?? this.now();
    const ledgerDay = this.ensureDay(t).day_utc;
    const day = ledgerDay;
    if (!(resource in RESOURCE_COLUMN)) {
      throw new RangeError(`unknown quota resource ${String(resource)}`);
    }
    const cap = this.caps[resource];
    if (!Number.isSafeInteger(quantum) || quantum <= 0 || quantum > cap) {
      const ledger2 = this.readRow(day);
      return { granted: false, reason: "INVALID_QUANTUM", quantum, ledger: ledger2 };
    }
    const col = RESOURCE_COLUMN[resource];
    const current = this.readRow(day);
    const currentReserved = resource === "requests" ? current.req_reserved : resource === "rows_read" ? current.read_reserved : resource === "rows_written" ? current.write_reserved : current.solo_req_reserved ?? 0;
    const granted = Math.min(quantum, cap - currentReserved);
    const writesAfter = current.write_reserved + (resource === "rows_written" ? granted : 0) + current.alarm_write_used + current.ledger_writes + 1;
    const overDailyWrites = writesAfter > MAX_DAILY_ROWS_WRITTEN_CEILING;
    if (granted <= 0) {
      let reason2 = "CAP_REACHED";
      if (current.state === "limit" || current.state === "shed" || current.state === "paused") reason2 = "STATE_BLOCKED";
      else if (overDailyWrites) reason2 = "LEDGER_WRITE_CAP";
      return { granted: false, reason: reason2, quantum, ledger: current };
    }
    const reqDelta = resource === "requests" ? "?1" : "0";
    const readDelta = resource === "rows_read" ? "?1" : "0";
    const writeDelta = resource === "rows_written" ? "?1" : "0";
    const soloDelta = resource === "solo_requests" ? "?1" : "0";
    const maxExpr = `MAX((req_reserved + ${reqDelta}) * 1.0 / ${REQUESTS_LIMIT},
                    (read_reserved + ${readDelta}) * 1.0 / ${ROWS_READ_LIMIT},
                    (write_reserved + ${writeDelta} + alarm_write_used + ledger_writes + 1) * 1.0 / ${ROWS_WRITTEN_LIMIT},
                    (solo_req_reserved + ${soloDelta}) * 1.0 / ${REQUESTS_LIMIT})`;
    const wd = this.externalRatioFor(day);
    const extBlocked = wd.ratio >= LOAD_LIMIT_RATIO;
    if (extBlocked) {
      const ledger2 = this.readRow(day);
      return { granted: false, reason: "STATE_BLOCKED", quantum, ledger: ledger2 };
    }
    const extLiteral = Number(wd.ratio).toFixed(6);
    const row = queryOne(
      this.sql,
      `UPDATE quota_lease SET
         ${col} = ${col} + ?1,
         ledger_writes = ledger_writes + 1,
         active_leases = active_leases + 1,
         updated_at = ?2,
         state = CASE
           WHEN MAX(${maxExpr}, ${extLiteral}) >= ${LOAD_PAUSED_RATIO} THEN 'paused'
           WHEN MAX(${maxExpr}, ${extLiteral}) >= ${LOAD_LIMIT_RATIO} THEN 'limit'
           WHEN MAX(${maxExpr}, ${extLiteral}) >= ${LOAD_WARN_RATIO} THEN 'warn'
           ELSE 'ok'
         END
       WHERE day_utc = ?3
         AND (write_reserved + ${writeDelta} + alarm_write_used + ledger_writes + 1) <= ?4
         AND ${col} + ?1 <= ?5
         AND state IN ('ok','warn')
       RETURNING ${LEDGER_COLUMNS}`,
      granted,
      t,
      day,
      MAX_DAILY_ROWS_WRITTEN_CEILING,
      cap
    );
    if (row) {
      const ledger2 = toLedgerView(row, wd.ratio, wd.state);
      const lease = new QuotaLease(resource, day, granted, t, t + LEASE_TTL_SECONDS);
      return { granted: true, quantum: granted, lease, ledger: ledger2 };
    }
    const ledger = this.readRow(day);
    const totalWritten = ledger.write_reserved + ledger.alarm_write_used + ledger.ledger_writes + 1;
    let reason = "CAP_REACHED";
    const currentReservedNow = resource === "requests" ? ledger.req_reserved : resource === "rows_read" ? ledger.read_reserved : resource === "rows_written" ? ledger.write_reserved : ledger.solo_req_reserved ?? 0;
    if (ledger.state === "limit" || ledger.state === "shed" || ledger.state === "paused") reason = "STATE_BLOCKED";
    else if (totalWritten > MAX_DAILY_ROWS_WRITTEN_CEILING) reason = "LEDGER_WRITE_CAP";
    else if (currentReservedNow >= cap) reason = "CAP_REACHED";
    return { granted: false, reason, quantum, ledger };
  }
  /**
   * Ring-fenced alarm/archival writes. This budget (`11,520/day`) is separate
   * from the 65% lease ceiling and only stops at `paused` (≥95%).
   */
  recordAlarmWrite(units, nowSec) {
    const t = nowSec ?? this.now();
    const day = this.ensureDay(t).day_utc;
    if (!Number.isSafeInteger(units) || units <= 0) throw new RangeError("recordAlarmWrite requires positive integer units");
    const wd = this.externalRatioFor(day);
    const extLiteral = Number(wd.ratio).toFixed(6);
    const maxExpr = `MAX(req_reserved * 1.0 / ${REQUESTS_LIMIT},
                    read_reserved * 1.0 / ${ROWS_READ_LIMIT},
                    (write_reserved + alarm_write_used + ?1 + ledger_writes) * 1.0 / ${ROWS_WRITTEN_LIMIT},
                    ${extLiteral})`;
    const row = queryOne(
      this.sql,
      `UPDATE quota_lease SET
         alarm_write_used = alarm_write_used + ?1,
         updated_at = ?2,
         state = CASE
           WHEN state = 'paused' OR ${maxExpr} >= ${LOAD_PAUSED_RATIO} THEN 'paused'
           WHEN state = 'limit' OR ${maxExpr} >= ${LOAD_LIMIT_RATIO} THEN 'limit'
           WHEN state = 'warn' OR ${maxExpr} >= ${LOAD_WARN_RATIO} THEN 'warn'
           ELSE 'ok'
         END
       WHERE day_utc = ?3
         AND alarm_write_used + ?1 <= ${RING_FENCE_ALARM}
         AND state <> 'paused'
       RETURNING ${LEDGER_COLUMNS}`,
      units,
      t,
      day
    );
    if (row) {
      return { ok: true, ledger: toLedgerView(row, wd.ratio, wd.state) };
    }
    return { ok: false, ledger: this.readRow(day) };
  }
};
var EdgeQuotaClient = class {
  leases = /* @__PURE__ */ new Map();
  ledger = null;
  deniedUntil = 0;
  deniedLoad = null;
  /** Solo-budget denial is isolated: exhausting `solo_requests` never opens the main breaker. */
  soloDeniedUntil = 0;
  soloDeniedLoad = null;
  grantFn;
  now;
  jitter;
  failoverUrl;
  /** Count of `grant()` DO round-trips; tests assert it stops after limit. */
  doGrantCalls = 0;
  constructor(opts) {
    this.grantFn = opts.grant;
    this.now = opts.now ?? (() => Math.floor(Date.now() / 1e3));
    this.jitter = opts.jitter ?? (() => deriveJitter());
    this.failoverUrl = opts.failoverUrl ?? null;
  }
  /**
   * Adaptive lease quantum for `resource`:
   *  - cold start / missing or expired lease → tiny `BOOTSTRAP_QUANTA` (an evicted
   *    isolate that served 1 request cannot burn a 2,500-request lease);
   *  - active isolate that consumed ≥80% of its current lease within TTL → ×2 ramp,
   *    hard-capped at the classic `QUANTA[resource]` maximum.
   */
  nextQuantum(resource, existing, now, day) {
    const ladder = LEASE_QUANTUM_LADDER[resource];
    if (existing && existing.dayUtc === day && !existing.isExpired(now) && existing.shouldRenew()) {
      const idx = ladder.findIndex((q) => q >= existing.quantum);
      if (idx === -1) return ladder[ladder.length - 1];
      return ladder[Math.min(ladder.length - 1, idx + 1)];
    }
    return Math.min(QUANTA[resource], ladder[0]);
  }
  /** Ledger view only if it belongs to the current UTC day (stale midnight data is ignored). */
  freshLedger(now) {
    if (this.ledger && this.ledger.day_utc === utcDay(now)) return this.ledger;
    return null;
  }
  currentLoad() {
    const now = this.now();
    if (now < this.deniedUntil && this.deniedLoad) return this.deniedLoad;
    const fresh = this.freshLedger(now);
    if (fresh) return computeLoadState(fresh, fresh.external_ratio ?? 0);
    return "ok";
  }
  ledgerView() {
    return this.freshLedger(this.now());
  }
  /** Single-flight: concurrent acquires for the same resource share one DO grant. */
  pendingGrants = /* @__PURE__ */ new Map();
  /** Obtain (or renew) a lease for `resource`. Never calls DO after a limit/shed/paused verdict. */
  async acquire(resource) {
    const now = this.now();
    const day = utcDay(now);
    const existing = this.leases.get(resource);
    if (existing && existing.dayUtc === day && !existing.isExpired(now) && !existing.shouldRenew()) {
      return { ok: true, load: this.currentLoad(), ledger: this.ledger, retryAfterSeconds: 0, lease: existing };
    }
    const pending = this.pendingGrants.get(resource);
    if (pending) {
      const r = await pending;
      if (r.ok) {
        const lease = this.leases.get(resource);
        if (lease && lease.dayUtc === day && !lease.isExpired(now)) {
          return { ok: true, load: this.currentLoad(), ledger: this.ledger, retryAfterSeconds: 0, lease };
        }
      }
      return r;
    }
    const p = this.acquireInner(resource, now, day).finally(() => {
      if (this.pendingGrants.get(resource) === p) this.pendingGrants.delete(resource);
    });
    this.pendingGrants.set(resource, p);
    return p;
  }
  async acquireInner(resource, now, day) {
    const isSolo = resource === "solo_requests";
    if (isSolo && now < this.soloDeniedUntil && this.soloDeniedLoad) {
      return {
        ok: false,
        load: this.soloDeniedLoad,
        ledger: this.ledger,
        retryAfterSeconds: Math.max(1, this.soloDeniedUntil - now),
        reason: "SOLO_CAP_REACHED"
      };
    }
    if (!isSolo && now < this.deniedUntil && this.deniedLoad) {
      return {
        ok: false,
        load: this.deniedLoad,
        ledger: this.ledger,
        retryAfterSeconds: Math.max(1, this.deniedUntil - now),
        reason: "LOCAL_BREAKER"
      };
    }
    if (this.ledger && this.ledger.day_utc === day) {
      const state = computeLoadState(this.ledger, this.ledger.external_ratio ?? 0);
      if (state === "limit" || state === "shed" || state === "paused") {
        return { ok: false, load: state, ledger: this.ledger, retryAfterSeconds: this.retryAfter(now), reason: "STATE_BLOCKED" };
      }
    }
    this.doGrantCalls += 1;
    let outcome;
    const quantum = this.nextQuantum(resource, this.leases.get(resource), now, day);
    try {
      outcome = await this.grantFn(resource, quantum, now);
    } catch {
      outcome = { granted: false, reason: "LEDGER_UNAVAILABLE", ledger: null };
    }
    if (outcome.ledger) this.ledger = outcome.ledger;
    if (outcome.granted) {
      const lease = new QuotaLease(resource, day, outcome.quantum ?? quantum, now, now + LEASE_TTL_SECONDS);
      this.leases.set(resource, lease);
      if (isSolo) {
        this.soloDeniedUntil = 0;
        this.soloDeniedLoad = null;
      } else {
        this.deniedUntil = 0;
        this.deniedLoad = null;
      }
      return { ok: true, load: this.currentLoad(), ledger: this.ledger, retryAfterSeconds: 0, lease };
    }
    const ledgerLoad = this.ledger ? computeLoadState(this.ledger, this.ledger.external_ratio ?? 0) : null;
    const load = outcome.reason === "LEDGER_UNAVAILABLE" ? "limit" : ledgerLoad === "paused" || ledgerLoad === "shed" ? ledgerLoad : "limit";
    const retryAfter = this.retryAfter(now);
    if (isSolo) {
      this.soloDeniedLoad = load;
      this.soloDeniedUntil = now + retryAfter;
      return { ok: false, load, ledger: this.ledger, retryAfterSeconds: retryAfter, reason: outcome.reason ?? "CAP_REACHED" };
    }
    this.deniedLoad = load;
    this.deniedUntil = now + retryAfter;
    return { ok: false, load, ledger: this.ledger, retryAfterSeconds: retryAfter, reason: outcome.reason ?? "CAP_REACHED" };
  }
  /** Consume units from an already-acquired lease. Returns false if absent/expired/empty. */
  consume(resource, units = 1) {
    const lease = this.leases.get(resource);
    if (!lease) return false;
    if (lease.isExpired(this.now())) return false;
    return lease.consume(units);
  }
  /** Consume up to `units` from the lease, returning how many were actually consumed. */
  consumeUpTo(resource, units) {
    const lease = this.leases.get(resource);
    if (!lease || lease.isExpired(this.now())) return 0;
    const n = Math.max(0, Math.min(units, lease.remaining));
    if (n > 0 && !lease.consume(n)) return 0;
    return n;
  }
  /** Local refund after a guarded operation aborts before doing the work. */
  refund(resource, units = 1) {
    const lease = this.leases.get(resource);
    if (lease && lease.consumed >= units) lease.refund(units);
  }
  retryAfter(now) {
    return secondsToUtcMidnight(now) + this.jitter();
  }
};
function loadHeaderValue(load) {
  return load === "paused" ? "shed" : load;
}
function quotaFailureCode(load) {
  return load === "paused" ? "E-1107" : "E-1102";
}
function parseLeaseCeilingRatio(raw) {
  if (raw === void 0 || raw === null || raw === "") return LEASE_CEILING_RATIO;
  const n = Number(raw);
  if (!Number.isFinite(n) || n <= 0 || n > LEASE_CEILING_RATIO) return LEASE_RATIO_BOTH_BOOST;
  if (n < LEASE_RATIO_BOTH_BOOST) return LEASE_RATIO_BOTH_BOOST;
  return n;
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
var ED25519_SEED_BYTES = 32;
var PeerCardSignerError = class extends Error {
  constructor(reason, message) {
    super(message);
    this.reason = reason;
    this.name = "PeerCardSignerError";
  }
};
function parseSeed(seed) {
  let bytes;
  if (typeof seed === "string") {
    const s = seed.trim();
    if (/^[0-9a-fA-F]{64}$/.test(s)) bytes = fromHex(s);
    else if (s.length === ED25519_SEED_BYTES) bytes = utf8Encode(s);
    else throw new PeerCardSignerError("BAD_SEED", "NODE_KEY seed must be 32 bytes (64 hex chars or 32-char text)");
  } else if (seed instanceof Uint8Array) {
    bytes = seed;
  } else {
    throw new PeerCardSignerError("BAD_SEED", "NODE_KEY seed must be a Uint8Array or string");
  }
  if (bytes.length !== ED25519_SEED_BYTES) {
    throw new PeerCardSignerError("BAD_SEED", `NODE_KEY seed must be exactly ${ED25519_SEED_BYTES} bytes`);
  }
  return bytes;
}
function pkcs8FromSeed(seed) {
  const out = new Uint8Array(PKCS8_ED25519_PREFIX.length + ED25519_SEED_BYTES);
  out.set(PKCS8_ED25519_PREFIX, 0);
  out.set(seed, PKCS8_ED25519_PREFIX.length);
  return out;
}
function base64ToBytes(s) {
  try {
    const norm = s.replace(/\s+/g, "").replace(/-/g, "+").replace(/_/g, "/");
    const b64 = norm + "=".repeat((4 - norm.length % 4) % 4);
    if (!/^[A-Za-z0-9+/]*={0,2}$/.test(b64)) return null;
    const bin = atob(b64);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  } catch {
    return null;
  }
}
function base64UrlDecode(s) {
  const b64 = s.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - s.length % 4) % 4);
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}
function parseNodeSigningKey(raw) {
  if (typeof raw !== "string") throw new PeerCardSignerError("BAD_SEED", "NODE_SIGNING_KEY must be a string");
  const s = raw.trim();
  if (s.length === 0) throw new PeerCardSignerError("BAD_SEED", "NODE_SIGNING_KEY is empty");
  if (/^[0-9a-fA-F]{64}$/.test(s)) return fromHex(s);
  const pem = /^-----BEGIN PRIVATE KEY-----([\s\S]+)-----END PRIVATE KEY-----$/.exec(s);
  if (pem) {
    const der = base64ToBytes(pem[1]);
    if (der) return seedFromPkcs8(der);
    throw new PeerCardSignerError("BAD_SEED", "NODE_SIGNING_KEY PEM is not valid base64");
  }
  const decoded = base64ToBytes(s);
  if (decoded) {
    if (decoded.length === ED25519_SEED_BYTES) return decoded;
    if (decoded.length === PKCS8_ED25519_PREFIX.length + ED25519_SEED_BYTES) return seedFromPkcs8(decoded);
  }
  if (s.length === ED25519_SEED_BYTES) return utf8Encode(s);
  throw new PeerCardSignerError("BAD_SEED", "NODE_SIGNING_KEY must be 32-byte hex, base64 seed, base64/PEM PKCS#8 Ed25519 key, or 32-char text");
}
function seedFromPkcs8(der) {
  if (der.length !== PKCS8_ED25519_PREFIX.length + ED25519_SEED_BYTES) {
    throw new PeerCardSignerError("BAD_SEED", `PKCS#8 Ed25519 key must be ${PKCS8_ED25519_PREFIX.length + ED25519_SEED_BYTES} bytes`);
  }
  for (let i = 0; i < PKCS8_ED25519_PREFIX.length; i++) {
    if (der[i] !== PKCS8_ED25519_PREFIX[i]) {
      throw new PeerCardSignerError("BAD_SEED", "PKCS#8 key is not an Ed25519 private key");
    }
  }
  return der.slice(PKCS8_ED25519_PREFIX.length);
}
async function importSigningKey(seed, extractable = true) {
  const raw = parseSeed(seed);
  try {
    return await crypto.subtle.importKey("pkcs8", pkcs8FromSeed(raw), { name: "Ed25519" }, extractable, ["sign"]);
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    throw new PeerCardSignerError("BAD_SEED", `Ed25519 pkcs8 import failed: ${msg}`);
  }
}
var SIGNING_KEY_CACHE_MAX = 8;
var signingKeyCache = /* @__PURE__ */ new Map();
function seedFingerprint(seed) {
  return toHex(sha256(seed));
}
async function getCachedSigningKey(seed) {
  const raw = parseSeed(seed);
  const id = seedFingerprint(raw);
  let pending = signingKeyCache.get(id);
  if (!pending) {
    if (signingKeyCache.size >= SIGNING_KEY_CACHE_MAX) {
      const oldest = signingKeyCache.keys().next().value;
      if (oldest !== void 0) signingKeyCache.delete(oldest);
    }
    pending = (async () => {
      const key = await importSigningKey(raw, true);
      const jwk = await crypto.subtle.exportKey("jwk", key);
      if (!jwk.x) throw new PeerCardSignerError("SIGN_FAILED", "Ed25519 private key JWK has no public x member");
      return { key, publicKeyHex: toHex(base64UrlDecode(jwk.x)) };
    })();
    signingKeyCache.set(id, pending);
    pending.catch(() => {
      if (signingKeyCache.get(id) === pending) signingKeyCache.delete(id);
    });
  }
  return pending;
}
async function deriveEd25519PublicKey(seed) {
  const cached = await getCachedSigningKey(seed);
  return cached.publicKeyHex;
}
async function signPeerCard(card, seed) {
  const { sig: _drop, ...unsigned } = card;
  void _drop;
  const { key } = await getCachedSigningKey(seed);
  try {
    const sigBytes = new Uint8Array(
      await crypto.subtle.sign({ name: "Ed25519" }, key, peerCardSigningBytes(unsigned))
    );
    return { ...unsigned, sig: toHex(sigBytes) };
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    throw new PeerCardSignerError("SIGN_FAILED", `PeerCard sign failed: ${msg}`);
  }
}
async function buildSelfCard(params, seed) {
  validatePeerUrl(params.url);
  const node_id = await deriveEd25519PublicKey(seed);
  const ttl = Math.min(Math.max(60, params.ttlSeconds ?? PEER_CARD_MAX_TTL_SECONDS), PEER_CARD_MAX_TTL_SECONDS);
  const ts = params.nowSec;
  const solo_admission = params.soloEnabled === true ? {
    enabled: true,
    req_per_day: Math.min(params.soloReqPerDay ?? SOLO_REQ_CAP, SOLO_REQ_CAP),
    max_clients: Math.min(params.soloMaxClients ?? SOLO_MAX_CLIENTS, 32),
    min_interval_s: Math.max(params.soloMinIntervalS ?? SOLO_MIN_INTERVAL_S, SOLO_MIN_INTERVAL_S)
  } : void 0;
  const unsigned = {
    node_id,
    url: params.url,
    genesis_hash: params.genesis_hash.toLowerCase(),
    chain_id: params.chain_id,
    network_id: params.network_id,
    operator_id: params.operator_id,
    ...params.operator_tag !== void 0 ? { operator_tag: params.operator_tag } : {},
    storage_backend: params.storage_backend,
    capabilities: params.capabilities,
    height: params.height,
    finalized_height: params.finalized_height,
    head_root: params.head_root.toLowerCase(),
    checkpoint_hash: params.checkpoint_hash.toLowerCase(),
    pvk_sha256: params.pvk_sha256.toLowerCase(),
    ...solo_admission ? { solo_admission } : {},
    ts,
    valid_until: ts + ttl
  };
  const signed = await signPeerCard(unsigned, seed);
  return signed;
}

// src/usage-watchdog.ts
var CF_GRAPHQL_ENDPOINT = "https://api.cloudflare.com/client/v4/graphql";
var WATCHDOG_TIMEOUT_MS = 3e3;
var USAGE_LIMITS = {
  requests: REQUESTS_LIMIT,
  do_requests: REQUESTS_LIMIT,
  rows_read: ROWS_READ_LIMIT,
  rows_written: ROWS_WRITTEN_LIMIT,
  duration_gbs: 13e3,
  storage_bytes: 5 * 1024 * 1024 * 1024
};
var LEC_DAILY_USAGE_QUERY = `query LecDailyUsage($accountTag: String!, $dayStart: DateTime!, $dayEnd: DateTime!, $day: Date!) {
  viewer {
    accounts(filter: { accountTag: $accountTag }) {
      workersInvocationsAdaptive(limit: 1000, filter: { datetime_geq: $dayStart, datetime_leq: $dayEnd }) {
        sum { requests errors subrequests }
        quantiles { cpuTimeP50 cpuTimeP99 }
        dimensions { datetime scriptName status }
      }
      durableObjectsInvocationsAdaptiveGroups(limit: 1000, filter: { date_geq: $day, date_leq: $day }) {
        sum { requests }
      }
      durableObjectsPeriodicGroups(limit: 1000, filter: { date_geq: $day, date_leq: $day }) {
        sum { rowsRead rowsWritten activeTime }
      }
      durableObjectsStorageGroups(limit: 100) {
        max { storedBytes }
      }
    }
  }
}`;
function asArray(v) {
  if (Array.isArray(v)) return v;
  if (v && typeof v === "object") return [v];
  return [];
}
function num(v) {
  const n = Number(v);
  return Number.isFinite(n) && n > 0 ? n : 0;
}
function activeTimeToGbSeconds(activeTimeMs) {
  return num(activeTimeMs) / 1e3 * 0.125;
}
function parseUsageResponse(json, dayUtc, nowSec = Math.floor(Date.now() / 1e3)) {
  if (json === null || typeof json !== "object") throw new Error("graphql: response is not an object");
  const root = json;
  if (Array.isArray(root.errors) && root.errors.length > 0) {
    throw new Error(`graphql: ${root.errors.length} error(s) in response`);
  }
  const viewer = root.data?.viewer;
  const accounts = viewer?.accounts;
  if (!Array.isArray(accounts) || accounts.length === 0) throw new Error("graphql: viewer.accounts missing");
  const acct = accounts[0];
  const workers = asArray(acct.workersInvocationsAdaptive);
  let req_used = 0;
  let cpu50 = 0;
  let cpu99 = 0;
  for (const g2 of workers) {
    req_used += num(g2.sum?.requests);
    cpu50 = Math.max(cpu50, num(g2.quantiles?.cpuTimeP50));
    cpu99 = Math.max(cpu99, num(g2.quantiles?.cpuTimeP99));
  }
  const doInv = asArray(acct.durableObjectsInvocationsAdaptiveGroups);
  let do_req_used = 0;
  for (const g2 of doInv) do_req_used += num(g2.sum?.requests);
  const periodic = asArray(acct.durableObjectsPeriodicGroups);
  let rows_read_used = 0;
  let rows_written_used = 0;
  let duration_used = 0;
  for (const g2 of periodic) {
    rows_read_used += num(g2.sum?.rowsRead);
    rows_written_used += num(g2.sum?.rowsWritten);
    duration_used += activeTimeToGbSeconds(num(g2.sum?.activeTime));
  }
  let storage_used = 0;
  for (const g2 of asArray(acct.durableObjectsStorageGroups)) {
    storage_used = Math.max(storage_used, num(g2.max?.storedBytes));
  }
  const snap = {
    day_utc: dayUtc,
    req_used,
    do_req_used,
    rows_read_used,
    rows_written_used,
    duration_used,
    storage_used,
    external_ratio: computeExternalRatio({
      req_used,
      do_req_used,
      rows_read_used,
      rows_written_used,
      duration_used,
      storage_used
    }),
    state: "ok",
    updated_at: nowSec,
    ...cpu50 > 0 ? { cpu_time_p50_us: cpu50 } : {},
    ...cpu99 > 0 ? { cpu_time_p99_us: cpu99 } : {}
  };
  return snap;
}
function computeExternalRatio(usage) {
  const ratios = [
    num(usage.req_used) / USAGE_LIMITS.requests,
    num(usage.do_req_used) / USAGE_LIMITS.do_requests,
    num(usage.rows_read_used) / USAGE_LIMITS.rows_read,
    num(usage.rows_written_used) / USAGE_LIMITS.rows_written,
    num(usage.duration_used) / USAGE_LIMITS.duration_gbs,
    num(usage.storage_used) / USAGE_LIMITS.storage_bytes
  ];
  const max = Math.max(0, ...ratios);
  return Math.min(1, Math.max(0, max));
}
function unknownUsageSnapshot(dayUtc, nowSec, error) {
  return {
    day_utc: dayUtc,
    req_used: 0,
    do_req_used: 0,
    rows_read_used: 0,
    rows_written_used: 0,
    duration_used: 0,
    storage_used: 0,
    external_ratio: 0,
    state: "unknown",
    updated_at: nowSec,
    ...error ? { error: error.slice(0, 200) } : {}
  };
}
function buildUsageRequestBody(accountTag, dayUtc) {
  const dayStart = `${dayUtc}T00:00:00Z`;
  const next = new Date((Math.floor(Date.parse(`${dayUtc}T00:00:00Z`) / 1e3) + 86400) * 1e3).toISOString();
  return JSON.stringify({
    query: LEC_DAILY_USAGE_QUERY,
    variables: { accountTag, dayStart, dayEnd: next, day: dayUtc }
  });
}
async function fetchAccountUsage(env, nowSec, fetchImpl) {
  const day = utcDay(nowSec);
  const token = env.CF_ANALYTICS_TOKEN;
  const account = env.CF_ACCOUNT_ID;
  if (!token || !account) {
    return unknownUsageSnapshot(day, nowSec, "watchdog_not_configured");
  }
  const f = fetchImpl ?? env.FETCH ?? ((input, init) => fetch(input, init));
  try {
    const res = await f(CF_GRAPHQL_ENDPOINT, {
      method: "POST",
      redirect: "error",
      credentials: "omit",
      headers: {
        authorization: `Bearer ${token}`,
        "content-type": "application/json",
        accept: "application/json"
      },
      body: buildUsageRequestBody(account, day),
      signal: AbortSignal.timeout(WATCHDOG_TIMEOUT_MS)
    });
    if (res.status !== 200) {
      return unknownUsageSnapshot(day, nowSec, `graphql_http_${res.status}`);
    }
    const json = await res.json();
    return parseUsageResponse(json, day, nowSec);
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    return unknownUsageSnapshot(day, nowSec, `graphql_error: ${msg}`);
  }
}
async function persistWatchdog(rpc, snapshot) {
  try {
    const r = await rpc("/internal/watchdog", {
      method: "POST",
      body: {
        day_utc: snapshot.day_utc,
        req_used: snapshot.req_used,
        do_req_used: snapshot.do_req_used,
        rows_read_used: snapshot.rows_read_used,
        rows_written_used: snapshot.rows_written_used,
        duration_used: snapshot.duration_used,
        storage_used: snapshot.storage_used,
        external_ratio: snapshot.external_ratio,
        state: snapshot.state
      }
    });
    return r.status === 200 || r.status === 201;
  } catch {
    return false;
  }
}
var WATCHDOG_DAILY_LIMITS = { ...DAILY_LIMITS };

// src/faucet.ts
var LEM_PER_LEC = 1e8;
var FAUCET_DRIP_LEM = 10 * LEM_PER_LEC;
var FAUCET_COOLDOWN_SECONDS = 600;
var MAX_FAUCET_CLAIMS_PER_DAY = 50;
var MAX_FAUCET_ROWS = 2048;
var FAUCET_ROW_TTL_SECONDS = 86400;
var MAX_FAUCET_BODY_BYTES = 4096;
var FAUCET_ADDRESS_MAX_CHARS = 4096;
var FAUCET_CLAIMS_WRITE_COST = 4;
var FAUCET_BALANCE_READ_COST = 2;
var FAUCET_TESTNET_CHAIN_ID = "lec-cloud-1";
var FAUCET_TESTNET_NETWORK_ID = 1;
var MAINNET_NETWORK_ID = 76;
function isTestnetChainId(chainId) {
  return chainId === FAUCET_TESTNET_CHAIN_ID;
}
function isFaucetEnabled(env) {
  if (env.TESTNET_FAUCET_ENABLED !== "1") return false;
  if (!isTestnetChainId(env.CHAIN_ID)) return false;
  if (env.NETWORK_ID === void 0 || env.NETWORK_ID === "") return false;
  if (Number(env.NETWORK_ID) !== FAUCET_TESTNET_NETWORK_ID) return false;
  return true;
}
var FAUCET_DISABLED_MESSAGE = "FAUCET_DISABLED: the testnet faucet is not enabled on this node (requires TESTNET_FAUCET_ENABLED=1, CHAIN_ID=lec-cloud-1 and NETWORK_ID=1)";
var BIDI_AND_FORMAT_RE = /[\u00AD\u061C\u200B-\u200F\u202A-\u202E\u2060-\u2064\u2066-\u206F\uFEFF]/g;
function canonicalAddressText(address) {
  return address.replace(BIDI_AND_FORMAT_RE, "").trim();
}
var CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
var BECH32M_CONST = 734539939;
function polymod(values) {
  const GEN = [996825010, 642813549, 513874426, 1027748829, 705979059];
  let chk = 1;
  for (const v of values) {
    const b = chk >>> 25;
    chk = ((chk & 33554431) << 5 ^ v) >>> 0;
    for (let i = 0; i < 5; i++) if ((b >>> i & 1) === 1) chk = (chk ^ GEN[i]) >>> 0;
  }
  return chk >>> 0;
}
function hrpExpand(hrp) {
  const out = [];
  for (const c of hrp) out.push(c.charCodeAt(0) >>> 5);
  out.push(0);
  for (const c of hrp) out.push(c.charCodeAt(0) & 31);
  return out;
}
function convertBits(data, from, to, pad) {
  let acc = 0;
  let bits = 0;
  const out = [];
  const maxv = (1 << to) - 1;
  for (let i = 0; i < data.length; i++) {
    const v = data[i];
    if (v < 0 || v >>> from !== 0) return null;
    acc = (acc << from | v) >>> 0;
    bits += from;
    while (bits >= to) {
      bits -= to;
      out.push(acc >>> bits & maxv);
    }
  }
  if (pad) {
    if (bits > 0) out.push(acc << to - bits & maxv);
  } else if (bits >= from || (acc << to - bits & maxv) !== 0) {
    return null;
  }
  return out;
}
var ADDRESS_HRP_NETWORK = {
  zu: { networkId: 76, shielded: true },
  zut: { networkId: 84, shielded: true },
  zud: { networkId: 68, shielded: true },
  zur: { networkId: 82, shielded: true },
  tu: { networkId: 76, shielded: false },
  tut: { networkId: 84, shielded: false },
  tud: { networkId: 68, shielded: false },
  tur: { networkId: 82, shielded: false }
};
function validateFaucetAddress(input) {
  if (typeof input !== "string") return { ok: false, reason: "address must be a string" };
  const s = input;
  if (s.length === 0) return { ok: false, reason: "address is empty" };
  if (s.length > FAUCET_ADDRESS_MAX_CHARS) return { ok: false, reason: "address is too long" };
  if (/[\u0000-\u001f\u007f\s]/.test(s) || /[^\x21-\x7e]/.test(s)) return { ok: false, reason: "address contains invalid characters" };
  if (/[A-Z]/.test(s)) return { ok: false, reason: "bech32m addresses must be lowercase" };
  const sep = s.lastIndexOf("1");
  if (sep <= 0 || sep + 7 > s.length) return { ok: false, reason: "not a bech32m address" };
  const hrp = s.slice(0, sep);
  const info = ADDRESS_HRP_NETWORK[hrp];
  if (!info) return { ok: false, reason: "unknown Lemonz address prefix" };
  const dataPart = s.slice(sep + 1);
  const data = [];
  for (const ch of dataPart) {
    const v = CHARSET.indexOf(ch);
    if (v < 0) return { ok: false, reason: "address contains a non-bech32 character" };
    data.push(v);
  }
  if (data.length < 7) return { ok: false, reason: "address payload is too short" };
  const check = [...hrpExpand(hrp), ...data];
  if (polymod(check) !== BECH32M_CONST) return { ok: false, reason: "address checksum failed" };
  const bytes = convertBits(data.slice(0, -6), 5, 8, false);
  if (!bytes || bytes.length < 2) return { ok: false, reason: "address payload is malformed" };
  const p = Uint8Array.from(bytes);
  if (p[0] !== 1) return { ok: false, reason: "unsupported address version" };
  if (p[1] !== info.networkId) return { ok: false, reason: "address network byte does not match its prefix" };
  if (info.networkId === MAINNET_NETWORK_ID) {
    return { ok: false, reason: "mainnet-network-id (0x4c) addresses are not accepted by the testnet faucet; use a testnet address (zut\u2026/tut\u2026)" };
  }
  if (!info.shielded) {
    if (p.length !== 22) return { ok: false, reason: "transparent address payload has the wrong length" };
    return { ok: true, address: s, kind: "transparent-tu" };
  }
  let pos = 2;
  let lastType = 0;
  let hasOrchard = false;
  let hasPq = false;
  let hasQk = false;
  while (pos < p.length) {
    if (pos + 3 > p.length) return { ok: false, reason: "shielded address is truncated" };
    const ty = p[pos];
    const len = p[pos + 1] | p[pos + 2] << 8;
    pos += 3;
    if (pos + len > p.length) return { ok: false, reason: "shielded address is truncated" };
    if (ty <= lastType) return { ok: false, reason: "shielded address has duplicate or out-of-order receivers" };
    lastType = ty;
    if (ty === 1 && len === 43) hasOrchard = true;
    else if (ty === 2 && len === 1602) hasPq = true;
    else if (ty === 3 && len === 32) hasQk = true;
    else if (ty === 4 && len === 20) {
    } else {
      return { ok: false, reason: "shielded address has an unknown receiver" };
    }
    pos += len;
  }
  if (!hasOrchard || !hasPq || !hasQk) {
    return { ok: false, reason: "shielded address needs Orchard + PQ + recovery receivers" };
  }
  return { ok: true, address: s, kind: "shielded-zu" };
}
function parseFaucetClaimBody(raw) {
  if (raw === null || typeof raw !== "object" || Array.isArray(raw)) {
    throw new LecError("E-1103", 'INVALID_BODY: body must be a JSON object {"address":"<address>"}');
  }
  const keys = Object.keys(raw);
  if (keys.length !== 1 || keys[0] !== "address") {
    throw new LecError("E-1103", 'INVALID_BODY: body must be exactly {"address":"<address>"} with no extra fields');
  }
  const checked = validateFaucetAddress(raw.address);
  if (!checked.ok) throw new LecError("E-1103", `INVALID_ADDRESS: ${checked.reason}`);
  return { ok: true, address: checked.address };
}
function faucetStatusSummary(env, claimsToday, totalDripped) {
  return {
    enabled: isFaucetEnabled(env),
    drip_lem: FAUCET_DRIP_LEM,
    cooldown_s: FAUCET_COOLDOWN_SECONDS,
    max_claims_per_day: MAX_FAUCET_CLAIMS_PER_DAY,
    claims_today: claimsToday,
    total_dripped_lem: totalDripped,
    testnet_only: true
  };
}

// src/cbor.ts
var MAX_DEPTH = 32;
function encodeHead(major, n) {
  if (!Number.isSafeInteger(n) || n < 0) throw new Error("cbor: invalid integer");
  const m = major << 5;
  if (n < 24) return Uint8Array.of(m | n);
  if (n < 256) return Uint8Array.of(m | 24, n);
  if (n < 65536) return Uint8Array.of(m | 25, n >> 8, n & 255);
  if (n < 4294967296) {
    return Uint8Array.of(m | 26, n >>> 24 & 255, n >>> 16 & 255, n >>> 8 & 255, n & 255);
  }
  const hi = Math.floor(n / 4294967296);
  const lo = n >>> 0;
  return Uint8Array.of(
    m | 27,
    hi >>> 24 & 255,
    hi >>> 16 & 255,
    hi >>> 8 & 255,
    hi & 255,
    lo >>> 24 & 255,
    lo >>> 16 & 255,
    lo >>> 8 & 255,
    lo & 255
  );
}
function concat(parts) {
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
function encodeInner(value, depth) {
  if (depth > MAX_DEPTH) throw new Error("cbor: nesting too deep");
  if (value === null) return Uint8Array.of(246);
  if (value === false) return Uint8Array.of(244);
  if (value === true) return Uint8Array.of(245);
  if (typeof value === "number") {
    if (!Number.isSafeInteger(value)) throw new Error("cbor: only safe integers supported");
    if (value >= 0) return encodeHead(0, value);
    return encodeHead(1, -1 - value);
  }
  if (value instanceof Uint8Array) {
    return concat([encodeHead(2, value.length), value]);
  }
  if (typeof value === "string") {
    const bytes = utf8Encode(value);
    return concat([encodeHead(3, bytes.length), bytes]);
  }
  if (Array.isArray(value)) {
    return concat([encodeHead(4, value.length), ...value.map((v) => encodeInner(v, depth + 1))]);
  }
  if (typeof value === "object") {
    const entries = Object.entries(value).filter(([, v]) => v !== void 0);
    const encoded = entries.map(([k, v]) => ({
      keyBytes: encodeInner(k, depth + 1),
      valueBytes: encodeInner(v, depth + 1)
    }));
    encoded.sort((a, b) => {
      if (a.keyBytes.length !== b.keyBytes.length) return a.keyBytes.length - b.keyBytes.length;
      for (let i = 0; i < a.keyBytes.length; i++) {
        if (a.keyBytes[i] !== b.keyBytes[i]) return a.keyBytes[i] - b.keyBytes[i];
      }
      return 0;
    });
    return concat([encodeHead(5, encoded.length), ...encoded.flatMap((e) => [e.keyBytes, e.valueBytes])]);
  }
  throw new Error("cbor: unsupported value");
}
function cborEncode(value) {
  return encodeInner(value, 0);
}
function readUint(r, bytesCount) {
  if (r.pos + bytesCount > r.bytes.length) throw new Error("cbor: truncated");
  let n = 0;
  for (let i = 0; i < bytesCount; i++) {
    n = n * 256 + r.bytes[r.pos++];
  }
  if (!Number.isSafeInteger(n)) throw new Error("cbor: integer exceeds safe range");
  return n;
}
function decodeInner(r, depth) {
  if (depth > MAX_DEPTH) throw new Error("cbor: nesting too deep");
  if (r.pos >= r.bytes.length) throw new Error("cbor: truncated");
  const head = r.bytes[r.pos++];
  const major = head >> 5;
  const minor = head & 31;
  const readArg = () => {
    if (minor < 24) return minor;
    if (minor === 24) return readUint(r, 1);
    if (minor === 25) return readUint(r, 2);
    if (minor === 26) return readUint(r, 4);
    if (minor === 27) return readUint(r, 8);
    throw new Error("cbor: indefinite or reserved length not supported");
  };
  switch (major) {
    case 0:
      return readArg();
    case 1:
      return -1 - readArg();
    case 2: {
      const len = readArg();
      if (r.pos + len > r.bytes.length) throw new Error("cbor: truncated bytes");
      const out = r.bytes.slice(r.pos, r.pos + len);
      r.pos += len;
      return out;
    }
    case 3: {
      const len = readArg();
      if (r.pos + len > r.bytes.length) throw new Error("cbor: truncated text");
      const out = utf8Decode(r.bytes.subarray(r.pos, r.pos + len));
      r.pos += len;
      return out;
    }
    case 4: {
      const len = readArg();
      if (len > 65536) throw new Error("cbor: array too large");
      const out = [];
      for (let i = 0; i < len; i++) out.push(decodeInner(r, depth + 1));
      return out;
    }
    case 5: {
      const len = readArg();
      if (len > 4096) throw new Error("cbor: map too large");
      const out = {};
      const seen = /* @__PURE__ */ new Set();
      for (let i = 0; i < len; i++) {
        const k = decodeInner(r, depth + 1);
        if (typeof k !== "string") throw new Error("cbor: map key must be text");
        if (seen.has(k)) throw new Error("cbor: duplicate map key");
        seen.add(k);
        out[k] = decodeInner(r, depth + 1);
      }
      return out;
    }
    case 7: {
      if (minor === 20) return false;
      if (minor === 21) return true;
      if (minor === 22) return null;
      throw new Error("cbor: unsupported simple value");
    }
    default:
      throw new Error(`cbor: unsupported major type ${major}`);
  }
}
function cborDecode(bytes) {
  if (bytes.length > 65536) throw new Error("cbor: input too large");
  const r = { bytes, pos: 0 };
  const value = decodeInner(r, 0);
  if (r.pos !== bytes.length) throw new Error("cbor: trailing bytes");
  return value;
}

// src/tokenomics.ts
var INITIAL_BLOCK_REWARD_LEM = 5e8;
var HALVING_INTERVAL_BLOCKS = 21e5;
var TAIL_EMISSION_LEM = 25e6;
var ERAS_BEFORE_TAIL = 5;
function splitReward(amount) {
  const miner = amount * 7000n / 10000n;
  const validators = amount * 2000n / 10000n;
  const lockbox = amount - miner - validators;
  return { miner, validators, lockbox };
}
function deriveValuePools(tipHeight, bootstrapEndHeight) {
  let transparent = 0n;
  let lockbox = 0n;
  let issued = 0n;
  if (tipHeight > 0) {
    let era = 0;
    while (era * HALVING_INTERVAL_BLOCKS < tipHeight) {
      const eraStart = Math.max(1, era * HALVING_INTERVAL_BLOCKS);
      const eraEnd = Math.min(tipHeight, (era + 1) * HALVING_INTERVAL_BLOCKS - 1);
      const n = BigInt(Math.max(0, eraEnd - eraStart + 1));
      if (n > 0n) {
        const subsidy = era < ERAS_BEFORE_TAIL ? BigInt(INITIAL_BLOCK_REWARD_LEM) >> BigInt(era) : BigInt(TAIL_EMISSION_LEM);
        const split = splitReward(subsidy);
        const bootEnd = Math.max(0, Math.min(tipHeight, Math.floor(bootstrapEndHeight)));
        const bootCount = eraStart <= bootEnd ? BigInt(Math.max(0, Math.min(eraEnd, bootEnd) - eraStart + 1)) : 0n;
        issued += n * subsidy;
        transparent += n * split.miner + (n - bootCount) * split.validators;
        lockbox += n * split.lockbox + bootCount * split.validators;
      }
      era += 1;
    }
  }
  const total = issued;
  const shielded = 0n;
  return {
    transparent_supply: transparent.toString(),
    shielded_pool_supply: shielded.toString(),
    lockbox_supply: lockbox.toString(),
    total_supply: total.toString(),
    cumulative_issuance: issued.toString(),
    cumulative_fees: "0"
  };
}

// src/archive-receipt.ts
var ArchiveConflictError = class extends LecError {
  key;
  existingSha256;
  existingByteLen;
  constructor(message, opts = {}) {
    super("E-1113", message, { cause: opts.cause });
    this.name = "ArchiveConflictError";
    this.key = opts.key ?? "";
    this.existingSha256 = opts.existingSha256 ?? null;
    this.existingByteLen = opts.existingByteLen ?? null;
  }
};
function normalizeHash32(value) {
  if (value instanceof Uint8Array) {
    return value.length === 32 ? toHex(value) : null;
  }
  if (typeof value !== "string") return null;
  let s = value;
  if (s.startsWith("\\x")) s = s.slice(2);
  if (s.length !== 64 || !/^[0-9a-fA-F]{64}$/.test(s)) return null;
  return s.toLowerCase();
}
function parseStrictByteLen(value) {
  if (typeof value === "number") {
    return Number.isSafeInteger(value) && value >= 0 ? value : Number.NaN;
  }
  if (typeof value === "string" && /^(?:0|[1-9][0-9]*)$/.test(value)) {
    const n = Number(value);
    return Number.isSafeInteger(n) ? n : Number.NaN;
  }
  return Number.NaN;
}
function buildArchiveExpectation(key, payload, prevCheckpointHash) {
  if (!(payload instanceof Uint8Array)) throw new TypeError("payload must be Uint8Array");
  const exp = {
    key,
    sha256: toHex(sha256(payload)),
    byte_len: payload.length
  };
  if (prevCheckpointHash !== void 0) exp.prev_checkpoint_hash = prevCheckpointHash;
  return exp;
}
function verifyCheckpointLink(expectedPrev, storedPrev) {
  if (expectedPrev === void 0) return;
  const want = expectedPrev === null ? null : normalizeHash32(expectedPrev);
  if (expectedPrev !== null && want === null) {
    throw new ArchiveConflictError(`ARCHIVE_CONFLICT: malformed expected prev_checkpoint_hash`);
  }
  const got = storedPrev === null || storedPrev === void 0 ? null : normalizeHash32(storedPrev);
  if (storedPrev !== null && storedPrev !== void 0 && got === null) {
    throw new ArchiveConflictError("ARCHIVE_CONFLICT: malformed stored prev_checkpoint_hash");
  }
  if (want !== got) {
    throw new ArchiveConflictError(
      `PREV_CHECKPOINT_HASH_MISMATCH: expected ${want ?? "null"}, stored ${got ?? "null"}`,
      { key: "prev_checkpoint_hash" }
    );
  }
}
function verifyArchiveReadBack(expected, readBack, inserted) {
  const expectedSha = normalizeHash32(expected.sha256);
  if (expectedSha === null) {
    throw new ArchiveConflictError(`ARCHIVE_CONFLICT: expected sha256 for ${expected.key} is not 32-byte hex`, {
      key: expected.key
    });
  }
  if (!Number.isSafeInteger(expected.byte_len) || expected.byte_len < 0) {
    throw new ArchiveConflictError(`ARCHIVE_CONFLICT: expected byte_len for ${expected.key} is invalid`, {
      key: expected.key
    });
  }
  if (readBack === null || readBack === void 0) {
    throw new ArchiveConflictError(`ARCHIVE_CONFLICT: read-back returned no row for ${expected.key}`, {
      key: expected.key
    });
  }
  const storedSha = normalizeHash32(readBack.sha256);
  const storedLen = parseStrictByteLen(readBack.byte_len);
  if (storedSha === null) {
    throw new ArchiveConflictError(`ARCHIVE_CONFLICT: stored sha256 for ${expected.key} is malformed`, {
      key: expected.key
    });
  }
  if (!constantTimeEqual(fromHex(storedSha), fromHex(expectedSha))) {
    throw new ArchiveConflictError(
      `ARCHIVE_CONFLICT: sha256 mismatch for ${expected.key} (expected ${expectedSha.slice(0, 16)}\u2026, stored ${storedSha.slice(0, 16)}\u2026)`,
      { key: expected.key, existingSha256: storedSha, existingByteLen: Number.isFinite(storedLen) ? storedLen : null }
    );
  }
  if (!Number.isSafeInteger(storedLen) || storedLen !== expected.byte_len) {
    throw new ArchiveConflictError(
      `ARCHIVE_CONFLICT: byte_len mismatch for ${expected.key} (expected ${expected.byte_len}, stored ${String(readBack.byte_len)})`,
      { key: expected.key, existingSha256: storedSha, existingByteLen: Number.isFinite(storedLen) ? storedLen : null }
    );
  }
  if (expected.prev_checkpoint_hash !== void 0) {
    verifyCheckpointLink(expected.prev_checkpoint_hash, readBack.prev_checkpoint_hash ?? null);
  }
  return { key: expected.key, sha256: expectedSha, byte_len: expected.byte_len, inserted, verified: true };
}
function verifyEpochRpcResult(expected, result) {
  if (result.status === "ARCHIVE_CONFLICT") {
    const existingSha = normalizeHash32(result.stored_sha256);
    throw new ArchiveConflictError(
      `ARCHIVE_CONFLICT: epoch ${expected.key} already archived with a different digest`,
      {
        key: expected.key,
        existingSha256: existingSha,
        existingByteLen: result.stored_byte_len === null ? null : Number(result.stored_byte_len)
      }
    );
  }
  if (result.status !== "OK") {
    throw new ArchiveConflictError(`ARCHIVE_CONFLICT: unexpected RPC status ${String(result.status)} for ${expected.key}`, {
      key: expected.key
    });
  }
  const rb = {
    sha256: result.stored_sha256 instanceof Uint8Array || typeof result.stored_sha256 === "string" ? result.stored_sha256 : null,
    byte_len: typeof result.stored_byte_len === "number" || typeof result.stored_byte_len === "string" ? result.stored_byte_len : null
  };
  return verifyArchiveReadBack(expected, rb, result.inserted === true);
}

// src/storage-adapter.ts
var StoragePrivilegeError = class extends Error {
  pgCode = "42501";
  httpStatus;
  constructor(message, httpStatus = 403) {
    super(`42501 permission denied: ${message}`);
    this.name = "StoragePrivilegeError";
    this.httpStatus = httpStatus;
  }
};
var StoragePgError = class extends Error {
  constructor(message, pgCode, httpStatus) {
    super(message);
    this.pgCode = pgCode;
    this.httpStatus = httpStatus;
    this.name = "StoragePgError";
  }
};
var StorageTimeoutError = class extends LecError {
  constructor(message, cause) {
    super("E-1102", message, {
      retryAfterSeconds: 30,
      headers: { "X-LEC-Failover": "true" },
      cause
    });
    this.name = "StorageTimeoutError";
  }
};
var StorageUnavailableError = class extends LecError {
  constructor(message, cause) {
    super("E-1102", message, {
      retryAfterSeconds: 30,
      headers: { "X-LEC-Failover": "true" },
      cause
    });
    this.name = "StorageUnavailableError";
  }
};
var CONN_STRING_RE = /postgres(?:ql)?:\/\/[^\s"']+/gi;
function redactSecrets(text, secrets) {
  let out = text.replace(CONN_STRING_RE, "postgresql://[REDACTED]");
  for (const secret of secrets) {
    if (!secret) continue;
    if (out.includes(secret)) out = out.split(secret).join("[REDACTED]");
    try {
      const u = new URL(secret);
      if (u.password) out = out.split(u.password).join("[REDACTED]");
    } catch {
    }
  }
  return out;
}
function toPgBytea(bytes) {
  return `\\x${toHex(bytes)}`;
}
function hashToPgBytea(hex) {
  const norm = normalizeHash32(hex);
  if (norm === null) throw new ArchiveConflictError(`invalid 32-byte hash ${hex}`);
  return `\\x${norm}`;
}
function decodePgBytea(value) {
  if (value === null || value === void 0) return null;
  if (value instanceof Uint8Array) return value;
  if (Array.isArray(value)) return Uint8Array.from(value);
  if (typeof value === "string") {
    const hex = value.startsWith("\\x") ? value.slice(2) : value;
    if (hex.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(hex)) return null;
    return fromHex(hex);
  }
  return null;
}
function decodePgHash(value) {
  const bytes = decodePgBytea(value);
  return bytes && bytes.length === 32 ? toHex(bytes) : null;
}
function decodePgInt8(value) {
  if (typeof value === "bigint") return value;
  if (typeof value === "number") {
    if (!Number.isSafeInteger(value)) throw new Error("int8 value lost precision before decoding");
    return BigInt(value);
  }
  if (typeof value === "string" && /^-?\d+$/.test(value)) return BigInt(value);
  throw new Error(`invalid int8 value ${JSON.stringify(value)}`);
}
function encodePgInt8(value) {
  if (typeof value === "bigint") return value.toString();
  if (typeof value === "number") {
    if (!Number.isSafeInteger(value)) throw new Error("int8 number exceeds safe integer range");
    return String(value);
  }
  if (/^-?\d+$/.test(value)) return value;
  throw new Error(`invalid int8 string ${value}`);
}
function safeNumber(v, field) {
  if (typeof v === "number" && Number.isSafeInteger(v)) return v;
  if (typeof v === "string" && /^-?\d+$/.test(v)) {
    const n = Number(v);
    if (Number.isSafeInteger(n)) return n;
  }
  throw new Error(`field ${field} is not a safe integer: ${String(v)}`);
}
var SingleFlight = class {
  inflight = /* @__PURE__ */ new Map();
  run(key, fn) {
    const existing = this.inflight.get(key);
    if (existing) return existing;
    const p = fn().finally(() => {
      if (this.inflight.get(key) === p) this.inflight.delete(key);
    });
    this.inflight.set(key, p);
    return p;
  }
};
async function fetchWithTimeout(fetchImpl, url, init, timeoutMs) {
  const controller = new AbortController();
  let timer;
  const timeoutPromise = new Promise((_, reject) => {
    timer = setTimeout(() => {
      controller.abort();
      reject(new StorageTimeoutError(`storage request timed out after ${timeoutMs} ms`));
    }, timeoutMs);
  });
  try {
    const res = await Promise.race([
      fetchImpl(url, { ...init, signal: controller.signal }),
      timeoutPromise
    ]);
    return res;
  } catch (err) {
    if (err instanceof LecError) throw err;
    if (controller.signal.aborted) throw new StorageTimeoutError(`storage request timed out after ${timeoutMs} ms`, err);
    throw new StorageUnavailableError("storage transport error", err);
  } finally {
    if (timer !== void 0) clearTimeout(timer);
  }
}
function parseJsonSafe(text) {
  try {
    return JSON.parse(text);
  } catch {
    return null;
  }
}
function classifyPgError(status, body, secrets) {
  const obj = body !== null && typeof body === "object" ? body : {};
  const rawCode = typeof obj.code === "string" ? obj.code : void 0;
  const rawMsg = typeof obj.message === "string" ? obj.message : `HTTP ${status}`;
  const msg = redactSecrets(rawMsg, secrets);
  if (status === 401 || status === 403 || rawCode === "42501" || /permission denied/i.test(msg)) {
    throw new StoragePrivilegeError(msg, status);
  }
  if (rawCode === "22023" || /PAYLOAD_SHA_MISMATCH|CONFLICT_MISMATCH|ARCHIVE_CONFLICT/i.test(msg)) {
    throw new ArchiveConflictError(`ARCHIVE_CONFLICT: ${msg}`);
  }
  throw new StoragePgError(msg, rawCode, status);
}
var NeonAdapter = class {
  kind = "neon";
  connStr;
  endpoint;
  fetchImpl;
  timeoutMs;
  singleFlight = new SingleFlight();
  secrets;
  constructor(opts) {
    if (typeof opts.connectionString !== "string" || !/^postgres(?:ql)?:\/\//.test(opts.connectionString)) {
      throw new Error("NeonAdapter requires a postgresql:// connection string");
    }
    let parsed;
    try {
      parsed = new URL(opts.connectionString);
    } catch {
      throw new Error("NeonAdapter connection string is not a valid URL");
    }
    if (!parsed.hostname) throw new Error("NeonAdapter connection string has no host");
    this.connStr = opts.connectionString;
    const ep = opts.endpoint ?? `https://${parsed.hostname}/sql`;
    const epUrl = new URL(ep);
    if (epUrl.protocol !== "https:") throw new Error("NeonAdapter endpoint must be https://");
    this.endpoint = epUrl.toString();
    this.fetchImpl = opts.fetchImpl ?? fetch;
    this.timeoutMs = opts.timeoutMs ?? STORAGE_TIMEOUT_MS;
    this.secrets = [opts.connectionString, parsed.password].filter((s) => Boolean(s));
  }
  sanitize(msg) {
    return redactSecrets(msg, this.secrets);
  }
  encodeParams(params) {
    return params.map((p) => {
      if (p instanceof Uint8Array) return toPgBytea(p);
      if (typeof p === "bigint") return p.toString();
      return p;
    });
  }
  headers() {
    return {
      "Neon-Connection-String": this.connStr,
      "Neon-Raw-Text-Output": "true",
      "Content-Type": "application/json",
      Accept: "application/json",
      "User-Agent": "lec-cloud-storage/1.0"
    };
  }
  /** Single SQL query via Neon HTTP. Returns raw rows (int8 stays decimal string). */
  async sqlQuery(sql, params = []) {
    const res = await fetchWithTimeout(
      this.fetchImpl,
      this.endpoint,
      { method: "POST", headers: this.headers(), body: JSON.stringify({ query: sql, params: this.encodeParams(params) }) },
      this.timeoutMs
    );
    const text = await res.text();
    const body = parseJsonSafe(text);
    if (!res.ok) classifyPgError(res.status, body, this.secrets);
    const result = body;
    if (!result || !Array.isArray(result.rows)) {
      throw new StoragePgError(this.sanitize("Neon SQL response missing rows array"), void 0, res.status);
    }
    return result.rows;
  }
  /** Non-interactive transaction batch (`{ queries: [{ query, params }] }`). */
  async sqlTransaction(queries) {
    const res = await fetchWithTimeout(
      this.fetchImpl,
      this.endpoint,
      {
        method: "POST",
        headers: this.headers(),
        body: JSON.stringify({
          queries: queries.map((q) => ({ query: q.query, params: this.encodeParams(q.params ?? []) }))
        })
      },
      this.timeoutMs
    );
    const text = await res.text();
    const body = parseJsonSafe(text);
    if (!res.ok) classifyPgError(res.status, body, this.secrets);
    if (Array.isArray(body)) return body;
    if (body !== null && typeof body === "object" && Array.isArray(body.results)) {
      return body.results;
    }
    throw new StoragePgError(this.sanitize("Neon transaction response malformed"), void 0, res.status);
  }
  async putTileBatch(tiles) {
    if (tiles.length === 0) return [];
    const expectations = [];
    const queries = [];
    for (const t of tiles) {
      const partial = t.partial ?? 0;
      const exp = buildArchiveExpectation(`tile:${t.level}/${t.idx}/${partial}`, t.data);
      expectations.push(exp);
      queries.push({
        query: `INSERT INTO public.tlog_tiles (level, idx, partial, data, sha256, byte_len) VALUES ($1, $2, $3, $4, $5, $6) ON CONFLICT (level, idx, partial) DO NOTHING`,
        params: [t.level, t.idx, partial, t.data, fromHex(exp.sha256), t.data.length]
      });
      queries.push({
        query: `SELECT sha256, octet_length(data) AS byte_len FROM public.tlog_tiles WHERE level = $1 AND idx = $2 AND partial = $3`,
        params: [t.level, t.idx, partial]
      });
    }
    const results = await this.sqlTransaction(queries);
    const receipts = [];
    for (let i = 0; i < tiles.length; i++) {
      const insertRes = results[i * 2];
      const readRes = results[i * 2 + 1];
      const row = readRes?.rows?.[0];
      if (!row) {
        throw new ArchiveConflictError(`ARCHIVE_CONFLICT: read-back returned no row for ${expectations[i].key}`, {
          key: expectations[i].key
        });
      }
      receipts.push(
        verifyArchiveReadBack(
          expectations[i],
          { sha256: decodePgHash(row.sha256), byte_len: safeNumber(row.byte_len, "byte_len") },
          (insertRes?.rowCount ?? 0) > 0
        )
      );
    }
    return receipts;
  }
  async getTile(level, idx, partial = 0) {
    return this.singleFlight.run(`tile:${level}/${idx}/${partial}`, async () => {
      const rows = await this.sqlQuery(
        `SELECT data FROM public.tlog_tiles WHERE level = $1 AND idx = $2 AND partial = $3`,
        [level, idx, partial]
      );
      const row = rows[0];
      if (!row) return null;
      return decodePgBytea(row.data);
    });
  }
  async putBlock(block) {
    const exp = buildArchiveExpectation(`block:${block.height}`, block.body);
    const epochOffset = block.height % 60;
    const insertRes = await this.sqlQuery(
      `INSERT INTO public.epoch_blocks (epoch, height, hash, prev_hash, epoch_offset, header, body_blob, sha256, byte_len)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9) ON CONFLICT (height) DO NOTHING
       RETURNING height`,
      [
        block.epoch,
        block.height,
        fromHex(normalizeHash32(block.hash) ?? ""),
        fromHex(normalizeHash32(block.prev_hash) ?? ""),
        epochOffset,
        block.header,
        block.body,
        fromHex(exp.sha256),
        exp.byte_len
      ]
    );
    const readBack = await this.sqlQuery(
      `SELECT sha256, octet_length(body_blob) AS byte_len, encode(hash, 'hex') AS hash FROM public.epoch_blocks WHERE height = $1`,
      [block.height]
    );
    const row = readBack[0];
    if (!row) {
      throw new ArchiveConflictError(`ARCHIVE_CONFLICT: block ${block.height} missing on read-back`, { key: exp.key });
    }
    const storedHash = decodePgHash(row.hash);
    if (storedHash !== normalizeHash32(block.hash)) {
      throw new ArchiveConflictError(`ARCHIVE_CONFLICT: block ${block.height} hash mismatch on read-back`, {
        key: exp.key,
        existingSha256: decodePgHash(row.sha256)
      });
    }
    return verifyArchiveReadBack(
      exp,
      { sha256: decodePgHash(row.sha256), byte_len: safeNumber(row.byte_len, "byte_len") },
      insertRes.length > 0
    );
  }
  checkpointPayload(cp) {
    return utf8Encode(
      canonicalJson({
        epoch: cp.epoch,
        height: cp.height,
        hash: cp.hash.toLowerCase(),
        prev_checkpoint_hash: cp.prev_checkpoint_hash ? cp.prev_checkpoint_hash.toLowerCase() : null,
        root: cp.root.toLowerCase(),
        sig_bundle: cp.sig_bundle,
        circuit_version: cp.circuit_version,
        pvk_sha256: cp.pvk_sha256.toLowerCase()
      })
    );
  }
  async putCheckpoint(cp) {
    const payload = this.checkpointPayload(cp);
    const exp = buildArchiveExpectation(`checkpoint:${cp.epoch}`, payload, cp.prev_checkpoint_hash);
    const insertEpoch = await this.sqlQuery(
      `INSERT INTO public.epochs (epoch, checkpoint_height, checkpoint_hash, prev_checkpoint_hash, state_root, sig_bundle, circuit_version, pvk_sha256)
       VALUES ($1, $2, $3, $4, $5, $6::jsonb, $7, $8) ON CONFLICT (epoch) DO NOTHING RETURNING epoch`,
      [
        cp.epoch,
        cp.height,
        fromHex(normalizeHash32(cp.hash) ?? ""),
        cp.prev_checkpoint_hash ? fromHex(normalizeHash32(cp.prev_checkpoint_hash) ?? "") : null,
        fromHex(normalizeHash32(cp.root) ?? ""),
        JSON.stringify(cp.sig_bundle),
        cp.circuit_version,
        fromHex(normalizeHash32(cp.pvk_sha256) ?? "")
      ]
    );
    const insertReceipt = await this.sqlQuery(
      `INSERT INTO public.archive_receipts (epoch, sha256, prev_checkpoint_hash, byte_len, blocks_applied, nullifiers_applied, tiles_applied)
       VALUES ($1, $2, $3, $4, 0, 0, 0) ON CONFLICT (epoch) DO NOTHING RETURNING epoch`,
      [
        cp.epoch,
        fromHex(exp.sha256),
        cp.prev_checkpoint_hash ? fromHex(normalizeHash32(cp.prev_checkpoint_hash) ?? "") : null,
        exp.byte_len
      ]
    );
    const readBack = await this.sqlQuery(
      `SELECT sha256, prev_checkpoint_hash, byte_len FROM public.archive_receipts WHERE epoch = $1`,
      [cp.epoch]
    );
    const row = readBack[0];
    if (!row) {
      throw new ArchiveConflictError(`ARCHIVE_CONFLICT: checkpoint ${cp.epoch} missing on read-back`, { key: exp.key });
    }
    return verifyArchiveReadBack(
      exp,
      {
        sha256: decodePgHash(row.sha256),
        byte_len: safeNumber(row.byte_len, "byte_len"),
        prev_checkpoint_hash: decodePgHash(row.prev_checkpoint_hash)
      },
      insertEpoch.length > 0 || insertReceipt.length > 0
    );
  }
  async putEpochBundle(bundle) {
    const exp = buildArchiveExpectation(`epoch:${bundle.epoch}`, bundle.payload);
    const blockHashHex = normalizeHash32(bundle.block_hash);
    const pvkHex = normalizeHash32(bundle.pvk_sha256);
    if (!blockHashHex || !pvkHex) {
      throw new ArchiveConflictError(
        `ARCHIVE_CONFLICT: epoch ${bundle.epoch} has a malformed block_hash/pvk_sha256`,
        { key: exp.key }
      );
    }
    const insert = await this.sqlQuery(
      `INSERT INTO public.note_bundles (epoch, height_from, height_to, bundle_sha256, byte_len, payload)
       VALUES ($1, $2, $3, $4, $5, $6) ON CONFLICT (epoch) DO NOTHING RETURNING epoch`,
      [
        bundle.epoch,
        bundle.height_from,
        bundle.height_to,
        fromHex(exp.sha256),
        exp.byte_len,
        bundle.payload
      ]
    );
    const readBack = await this.sqlQuery(
      `SELECT bundle_sha256, byte_len, height_from, height_to FROM public.note_bundles WHERE epoch = $1`,
      [bundle.epoch]
    );
    const row = readBack[0];
    if (!row) {
      throw new ArchiveConflictError(`ARCHIVE_CONFLICT: epoch bundle ${bundle.epoch} missing on read-back`, {
        key: exp.key
      });
    }
    const receipt = verifyArchiveReadBack(
      exp,
      { sha256: decodePgHash(row.bundle_sha256), byte_len: safeNumber(row.byte_len, "byte_len") },
      insert.length > 0
    );
    if (safeNumber(row.height_from, "height_from") !== bundle.height_from || safeNumber(row.height_to, "height_to") !== bundle.height_to) {
      throw new ArchiveConflictError(
        `ARCHIVE_CONFLICT: epoch ${bundle.epoch} stored range ${String(row.height_from)}-${String(row.height_to)} != ${bundle.height_from}-${bundle.height_to}`,
        { key: exp.key }
      );
    }
    const zeroPin = `\\x${"00".repeat(32)}`;
    const updated = await this.sqlQuery(
      `UPDATE public.sync_state SET
         last_epoch = GREATEST(last_epoch, $1),
         last_height = GREATEST(last_height, $2),
         last_block_hash = CASE WHEN $2::bigint > last_height THEN $3::bytea ELSE last_block_hash END,
         pvk_sha256 = CASE WHEN pvk_sha256 = $5 THEN $4::bytea ELSE pvk_sha256 END,
         updated_at = now()
       WHERE id = 1
         AND (pvk_sha256 = $5 OR pvk_sha256 = $4::bytea)
         AND NOT ($2::bigint = last_height AND $3::bytea <> last_block_hash)
       RETURNING last_epoch, last_height`,
      [
        bundle.epoch,
        bundle.height_to,
        `\\x${blockHashHex}`,
        `\\x${pvkHex}`,
        zeroPin
      ]
    );
    if (updated.length === 0) {
      const state = await this.sqlQuery(
        `SELECT encode(pvk_sha256, 'hex') AS pvk_sha256, last_height, encode(last_block_hash, 'hex') AS last_block_hash
           FROM public.sync_state WHERE id = 1`
      );
      const s = state[0];
      if (!s) {
        throw new ArchiveConflictError(
          "SYNC_STATE_MISSING: public.sync_state row id=1 is missing",
          { key: exp.key }
        );
      }
      const storedPin = String(s.pvk_sha256 ?? "").toLowerCase();
      if (storedPin !== "0".repeat(64) && storedPin !== pvkHex) {
        throw new ArchiveConflictError(
          `PVK_PIN_MISMATCH: sync_state pvk_sha256 ${storedPin.slice(0, 16)}\u2026 != ${pvkHex.slice(0, 16)}\u2026`,
          { key: exp.key }
        );
      }
      throw new ArchiveConflictError(
        `ARCHIVE_CONFLICT: sync_state replay at height ${bundle.height_to} with a different last_block_hash`,
        { key: exp.key }
      );
    }
    return receipt;
  }
  async getCheckpointLatest() {
    return this.singleFlight.run("checkpoint:latest", async () => {
      const rows = await this.sqlQuery(
        `SELECT epoch, checkpoint_height, encode(checkpoint_hash, 'hex') AS hash,
                encode(prev_checkpoint_hash, 'hex') AS prev_checkpoint_hash,
                encode(state_root, 'hex') AS root, sig_bundle, circuit_version,
                encode(pvk_sha256, 'hex') AS pvk_sha256
         FROM public.epochs ORDER BY epoch DESC LIMIT 1`
      );
      const row = rows[0];
      if (!row) return null;
      return {
        epoch: safeNumber(row.epoch, "epoch"),
        height: safeNumber(row.checkpoint_height, "checkpoint_height"),
        hash: String(row.hash ?? ""),
        prev_checkpoint_hash: row.prev_checkpoint_hash ? String(row.prev_checkpoint_hash) : null,
        root: String(row.root ?? ""),
        sig_bundle: row.sig_bundle,
        circuit_version: safeNumber(row.circuit_version, "circuit_version"),
        pvk_sha256: String(row.pvk_sha256 ?? "")
      };
    });
  }
  async getArchiveRange(from, to, limit) {
    const cap = Math.max(0, Math.min(limit, 1e3));
    return this.singleFlight.run(`range:${from}:${to}:${cap}`, async () => {
      const rows = await this.sqlQuery(
        `SELECT height, encode(hash, 'hex') AS hash, encode(prev_hash, 'hex') AS prev_hash, epoch, header, body_blob
         FROM public.epoch_blocks WHERE height >= $1 AND height <= $2 ORDER BY height ASC LIMIT $3`,
        [from, to, cap]
      );
      return rows.map((row) => ({
        height: safeNumber(row.height, "height"),
        hash: String(row.hash ?? ""),
        prev_hash: String(row.prev_hash ?? ""),
        epoch: safeNumber(row.epoch, "epoch"),
        header: decodePgBytea(row.header) ?? new Uint8Array(0),
        body: decodePgBytea(row.body_blob) ?? new Uint8Array(0)
      }));
    });
  }
  async compactEpoch(epoch) {
    const rows = await this.sqlQuery(
      `SELECT encode(e.checkpoint_hash, 'hex') AS checkpoint_hash, encode(e.state_root, 'hex') AS root,
              COUNT(b.height) AS block_count, COALESCE(SUM(b.byte_len), 0) AS total_bytes
       FROM public.epochs e LEFT JOIN public.epoch_blocks b ON b.epoch = e.epoch
       WHERE e.epoch = $1 GROUP BY e.epoch, e.checkpoint_hash, e.state_root`,
      [epoch]
    );
    const row = rows[0];
    if (!row) throw new ArchiveConflictError(`ARCHIVE_CONFLICT: unknown epoch ${epoch} for compactEpoch`);
    const checkpoint_hash = String(row.checkpoint_hash ?? "");
    const root = String(row.root ?? "");
    const block_count = safeNumber(row.block_count, "block_count");
    const total_bytes = safeNumber(row.total_bytes, "total_bytes");
    const digest = toHex(sha256(utf8Encode(canonicalJson({ epoch, checkpoint_hash, root, block_count, total_bytes }))));
    return { epoch, checkpoint_hash, root, block_count, total_bytes, digest, verified: true };
  }
  async verifySchemaVersion() {
    const rows = await this.sqlQuery(`SELECT version FROM public.lec_schema_version WHERE id = 1`);
    const row = rows[0];
    if (!row) return { ok: false, version: -1 };
    const version = safeNumber(row.version, "version");
    return { ok: version === ARCHIVE_SCHEMA_VERSION, version };
  }
  async healthPing() {
    const t0 = Date.now();
    try {
      await this.sqlQuery(`SELECT 1 AS ok`);
      return { ok: true, latencyMs: Date.now() - t0 };
    } catch {
      return { ok: false, latencyMs: Date.now() - t0 };
    }
  }
};
var SupabaseAdapter = class {
  kind = "supabase";
  restBase;
  serviceKey;
  fetchImpl;
  timeoutMs;
  singleFlight = new SingleFlight();
  secrets;
  constructor(opts) {
    const url = new URL(opts.projectUrl);
    if (url.protocol !== "https:") throw new Error("SupabaseAdapter projectUrl must be https://");
    if (typeof opts.serviceRoleKey !== "string" || opts.serviceRoleKey.length < 16) {
      throw new Error("SupabaseAdapter requires a service_role key");
    }
    this.restBase = `${url.origin}/rest/v1`;
    this.serviceKey = opts.serviceRoleKey;
    this.fetchImpl = opts.fetchImpl ?? fetch;
    this.timeoutMs = opts.timeoutMs ?? STORAGE_TIMEOUT_MS;
    this.secrets = [opts.serviceRoleKey];
  }
  headers(extra = {}) {
    return {
      apikey: this.serviceKey,
      Authorization: `Bearer ${this.serviceKey}`,
      "Content-Type": "application/json",
      Accept: "application/json",
      "User-Agent": "lec-cloud-storage/1.0",
      ...extra
    };
  }
  async request(method, path, opts = {}) {
    const extra = { ...opts.headers ?? {} };
    if (opts.prefer) extra.Prefer = opts.prefer;
    const res = await fetchWithTimeout(
      this.fetchImpl,
      `${this.restBase}${path}`,
      {
        method,
        headers: this.headers(extra),
        ...opts.body !== void 0 ? { body: JSON.stringify(opts.body) } : {}
      },
      this.timeoutMs
    );
    const text = await res.text();
    const parsed = text.length > 0 ? parseJsonSafe(text) : null;
    if (!res.ok) classifyPgError(res.status, parsed ?? { message: text }, this.secrets);
    return parsed;
  }
  async putEpochBundle(bundle) {
    const exp = buildArchiveExpectation(`epoch:${bundle.epoch}`, bundle.payload);
    const body = {
      p_epoch: encodePgInt8(bundle.epoch),
      p_height_from: encodePgInt8(bundle.height_from),
      p_height_to: encodePgInt8(bundle.height_to),
      p_bundle_sha256: hashToPgBytea(exp.sha256),
      p_payload: toPgBytea(bundle.payload),
      p_block_hash: hashToPgBytea(bundle.block_hash),
      p_pvk_sha256: hashToPgBytea(bundle.pvk_sha256)
    };
    const raw = await this.request("POST", "/rpc/lec_append_epoch", { body });
    const row = Array.isArray(raw) ? raw[0] : raw;
    if (!row || typeof row !== "object") {
      throw new ArchiveConflictError(`ARCHIVE_CONFLICT: lec_append_epoch returned no row for epoch ${bundle.epoch}`, {
        key: exp.key
      });
    }
    const r = row;
    return verifyEpochRpcResult(exp, {
      status: String(r.status ?? ""),
      stored_sha256: r.stored_sha256,
      stored_byte_len: r.stored_byte_len
    });
  }
  async putBlock(block) {
    const exp = buildArchiveExpectation(`block:${block.height}`, block.body);
    const row = {
      epoch: encodePgInt8(block.epoch),
      height: encodePgInt8(block.height),
      hash: hashToPgBytea(block.hash),
      prev_hash: hashToPgBytea(block.prev_hash),
      epoch_offset: block.height % 60,
      header: toPgBytea(block.header),
      body_blob: toPgBytea(block.body),
      sha256: hashToPgBytea(exp.sha256),
      byte_len: exp.byte_len
    };
    await this.request("POST", "/epoch_blocks", {
      body: [row],
      prefer: "resolution=ignore-duplicates,return=minimal"
    });
    const readRaw = await this.request(
      "GET",
      `/epoch_blocks?height=eq.${encodePgInt8(block.height)}&select=sha256,byte_len,hash`
    );
    const rows = Array.isArray(readRaw) ? readRaw : [];
    const rb = rows[0];
    if (!rb) {
      throw new ArchiveConflictError(`ARCHIVE_CONFLICT: block ${block.height} missing on read-back`, { key: exp.key });
    }
    const storedSha = decodePgHash(rb.sha256);
    if (storedSha !== exp.sha256) {
      throw new ArchiveConflictError(`ARCHIVE_CONFLICT: block ${block.height} sha mismatch on read-back`, {
        key: exp.key,
        existingSha256: storedSha,
        existingByteLen: rb.byte_len === null ? null : Number(rb.byte_len)
      });
    }
    const storedHash = decodePgHash(rb.hash);
    if (storedHash !== normalizeHash32(block.hash)) {
      throw new ArchiveConflictError(`ARCHIVE_CONFLICT: block ${block.height} hash mismatch on read-back`, {
        key: exp.key,
        existingSha256: storedSha
      });
    }
    return verifyArchiveReadBack(exp, { sha256: storedSha, byte_len: safeNumber(rb.byte_len, "byte_len") }, true);
  }
  async putTileBatch(tiles) {
    if (tiles.length === 0) return [];
    const expectations = [];
    const body = tiles.map((t) => {
      const partial = t.partial ?? 0;
      const exp = buildArchiveExpectation(`tile:${t.level}/${t.idx}/${partial}`, t.data);
      expectations.push(exp);
      return {
        level: t.level,
        idx: encodePgInt8(t.idx),
        partial,
        data: toPgBytea(t.data),
        sha256: hashToPgBytea(exp.sha256),
        byte_len: exp.byte_len
      };
    });
    await this.request("POST", "/tlog_tiles", {
      body,
      prefer: "resolution=ignore-duplicates,return=minimal"
    });
    const clauses = tiles.map((t) => `and(level.eq.${t.level},idx.eq.${t.idx},partial.eq.${t.partial ?? 0})`).join(",");
    const filter = `or=(${clauses})`;
    const readRaw = await this.request(
      "GET",
      `/tlog_tiles?${filter}&select=level,idx,partial,sha256,byte_len`
    );
    const rows = Array.isArray(readRaw) ? readRaw : [];
    const byKey = /* @__PURE__ */ new Map();
    for (const r of rows) {
      byKey.set(`${safeNumber(r.level, "level")}/${String(decodePgInt8(r.idx))}/${safeNumber(r.partial, "partial")}`, r);
    }
    return expectations.map((exp) => {
      const rb = byKey.get(exp.key.slice("tile:".length));
      if (!rb) {
        throw new ArchiveConflictError(`ARCHIVE_CONFLICT: read-back returned no row for ${exp.key}`, { key: exp.key });
      }
      return verifyArchiveReadBack(
        exp,
        { sha256: decodePgHash(rb.sha256), byte_len: safeNumber(rb.byte_len, "byte_len") },
        false
      );
    });
  }
  async getTile(level, idx, partial = 0) {
    return this.singleFlight.run(`tile:${level}/${idx}/${partial}`, async () => {
      const raw = await this.request(
        "GET",
        `/tlog_tiles?level=eq.${level}&idx=eq.${encodePgInt8(idx)}&partial=eq.${partial}&select=data`
      );
      const rows = Array.isArray(raw) ? raw : [];
      const row = rows[0];
      if (!row) return null;
      return decodePgBytea(row.data);
    });
  }
  async putCheckpoint(cp) {
    const payload = utf8Encode(
      canonicalJson({
        epoch: cp.epoch,
        height: cp.height,
        hash: cp.hash.toLowerCase(),
        prev_checkpoint_hash: cp.prev_checkpoint_hash ? cp.prev_checkpoint_hash.toLowerCase() : null,
        root: cp.root.toLowerCase(),
        sig_bundle: cp.sig_bundle,
        circuit_version: cp.circuit_version,
        pvk_sha256: cp.pvk_sha256.toLowerCase()
      })
    );
    const exp = buildArchiveExpectation(`checkpoint:${cp.epoch}`, payload, cp.prev_checkpoint_hash);
    await this.request("POST", "/epochs", {
      body: [
        {
          epoch: encodePgInt8(cp.epoch),
          checkpoint_height: encodePgInt8(cp.height),
          checkpoint_hash: hashToPgBytea(cp.hash),
          prev_checkpoint_hash: cp.prev_checkpoint_hash ? hashToPgBytea(cp.prev_checkpoint_hash) : null,
          state_root: hashToPgBytea(cp.root),
          sig_bundle: cp.sig_bundle,
          circuit_version: cp.circuit_version,
          pvk_sha256: hashToPgBytea(cp.pvk_sha256),
          block_count: 0
        }
      ],
      prefer: "resolution=ignore-duplicates,return=minimal"
    });
    await this.request("POST", "/archive_receipts", {
      body: [
        {
          epoch: encodePgInt8(cp.epoch),
          sha256: hashToPgBytea(exp.sha256),
          prev_checkpoint_hash: cp.prev_checkpoint_hash ? hashToPgBytea(cp.prev_checkpoint_hash) : null,
          byte_len: exp.byte_len,
          blocks_applied: 0,
          nullifiers_applied: 0,
          tiles_applied: 0
        }
      ],
      prefer: "resolution=ignore-duplicates,return=minimal"
    });
    const readRaw = await this.request(
      "GET",
      `/archive_receipts?epoch=eq.${encodePgInt8(cp.epoch)}&select=sha256,prev_checkpoint_hash,byte_len`
    );
    const rows = Array.isArray(readRaw) ? readRaw : [];
    const rb = rows[0];
    if (!rb) {
      throw new ArchiveConflictError(`ARCHIVE_CONFLICT: checkpoint ${cp.epoch} missing on read-back`, { key: exp.key });
    }
    return verifyArchiveReadBack(
      exp,
      {
        sha256: decodePgHash(rb.sha256),
        byte_len: safeNumber(rb.byte_len, "byte_len"),
        prev_checkpoint_hash: decodePgHash(rb.prev_checkpoint_hash)
      },
      true
    );
  }
  async getCheckpointLatest() {
    return this.singleFlight.run("checkpoint:latest", async () => {
      const raw = await this.request(
        "GET",
        "/epochs?select=epoch,checkpoint_height,checkpoint_hash,prev_checkpoint_hash,state_root,sig_bundle,circuit_version,pvk_sha256&order=epoch.desc&limit=1"
      );
      const rows = Array.isArray(raw) ? raw : [];
      const row = rows[0];
      if (!row) return null;
      return {
        epoch: Number(decodePgInt8(row.epoch)),
        height: Number(decodePgInt8(row.checkpoint_height)),
        hash: decodePgHash(row.checkpoint_hash) ?? "",
        prev_checkpoint_hash: decodePgHash(row.prev_checkpoint_hash),
        root: decodePgHash(row.state_root) ?? "",
        sig_bundle: row.sig_bundle,
        circuit_version: safeNumber(row.circuit_version, "circuit_version"),
        pvk_sha256: decodePgHash(row.pvk_sha256) ?? ""
      };
    });
  }
  async getArchiveRange(from, to, limit) {
    const cap = Math.max(0, Math.min(limit, 1e3));
    return this.singleFlight.run(`range:${from}:${to}:${cap}`, async () => {
      const raw = await this.request(
        "GET",
        `/epoch_blocks?height=gte.${encodePgInt8(from)}&height=lte.${encodePgInt8(to)}&order=height.asc&limit=${cap}&select=height,hash,prev_hash,epoch,header,body_blob`
      );
      const rows = Array.isArray(raw) ? raw : [];
      return rows.map((row) => ({
        height: Number(decodePgInt8(row.height)),
        hash: decodePgHash(row.hash) ?? "",
        prev_hash: decodePgHash(row.prev_hash) ?? "",
        epoch: Number(decodePgInt8(row.epoch)),
        header: decodePgBytea(row.header) ?? new Uint8Array(0),
        body: decodePgBytea(row.body_blob) ?? new Uint8Array(0)
      }));
    });
  }
  async compactEpoch(epoch) {
    const cpRaw = await this.request(
      "GET",
      `/epochs?epoch=eq.${encodePgInt8(epoch)}&select=checkpoint_hash,state_root`
    );
    const cpRows = Array.isArray(cpRaw) ? cpRaw : [];
    const cp = cpRows[0];
    if (!cp) throw new ArchiveConflictError(`ARCHIVE_CONFLICT: unknown epoch ${epoch} for compactEpoch`);
    const blkRaw = await this.request("GET", `/epoch_blocks?epoch=eq.${encodePgInt8(epoch)}&select=byte_len`);
    const blocks = Array.isArray(blkRaw) ? blkRaw : [];
    let total_bytes = 0;
    for (const b of blocks) total_bytes += safeNumber(b.byte_len, "byte_len");
    const checkpoint_hash = decodePgHash(cp.checkpoint_hash) ?? "";
    const root = decodePgHash(cp.state_root) ?? "";
    const digest = toHex(sha256(utf8Encode(canonicalJson({ epoch, checkpoint_hash, root, block_count: blocks.length, total_bytes }))));
    return { epoch, checkpoint_hash, root, block_count: blocks.length, total_bytes, digest, verified: true };
  }
  async verifySchemaVersion() {
    const raw = await this.request("GET", "/lec_schema_version?id=eq.1&select=version");
    const rows = Array.isArray(raw) ? raw : [];
    const row = rows[0];
    if (!row) return { ok: false, version: -1 };
    const version = safeNumber(row.version, "version");
    return { ok: version === ARCHIVE_SCHEMA_VERSION, version };
  }
  async healthPing() {
    const t0 = Date.now();
    try {
      await this.request("GET", "/epochs?select=epoch&order=epoch.desc&limit=1");
      return { ok: true, latencyMs: Date.now() - t0 };
    } catch {
      return { ok: false, latencyMs: Date.now() - t0 };
    }
  }
};

// src/chain-do.ts
var MAX_IDEMPOTENCY_ROWS = 4096;
var MAX_SYNC_BRANCH_BLOCKS = 1e4;
var MAX_SYNC_BRANCH_BUNDLE_BYTES = 16 * 1024 * 1024;
var CHAIN_SCHEMA_STATEMENTS = [
  `CREATE TABLE IF NOT EXISTS chain_meta (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    v BLOB NOT NULL
  ) WITHOUT ROWID`,
  `CREATE TABLE IF NOT EXISTS blocks (
    height INTEGER PRIMARY KEY,
    hash BLOB UNIQUE NOT NULL,
    prev_hash BLOB NOT NULL,
    header BLOB NOT NULL,
    ts INTEGER NOT NULL,
    epoch INTEGER NOT NULL,
    tx_count INTEGER NOT NULL DEFAULT 0,
    action_count INTEGER NOT NULL DEFAULT 0,
    cumulative_work BLOB NOT NULL,
    finality TEXT NOT NULL DEFAULT 'POW_UNFINALIZED' CHECK (finality IN ('FINALIZED_QC','POW_UNFINALIZED')),
    qc_phase TEXT NOT NULL DEFAULT 'bootstrap_5_7' CHECK (qc_phase IN ('bootstrap_5_7','bft_43_64')),
    compact BLOB
  )`,
  `CREATE TABLE IF NOT EXISTS orphan_blocks (
    hash BLOB PRIMARY KEY,
    height INTEGER NOT NULL,
    prev_hash BLOB NOT NULL,
    header BLOB NOT NULL,
    ts INTEGER NOT NULL,
    cumulative_work TEXT NOT NULL,
    orphaned_at INTEGER NOT NULL,
    reason TEXT NOT NULL
  )`,
  `CREATE TABLE IF NOT EXISTS nullifiers (
    nf BLOB PRIMARY KEY,
    height INTEGER NOT NULL,
    epoch INTEGER NOT NULL,
    leaf_index INTEGER NOT NULL
  ) WITHOUT ROWID`,
  `CREATE TABLE IF NOT EXISTS subtree_roots (
    pool_id INTEGER NOT NULL DEFAULT 1,
    subtree_index INTEGER NOT NULL,
    root BLOB NOT NULL,
    completing_height INTEGER NOT NULL,
    completing_hash BLOB NOT NULL,
    leaf_count INTEGER NOT NULL,
    PRIMARY KEY (pool_id, subtree_index)
  ) WITHOUT ROWID`,
  `CREATE TABLE IF NOT EXISTS tree_state (
    id TEXT PRIMARY KEY,
    size INTEGER NOT NULL,
    root BLOB NOT NULL,
    frontier BLOB NOT NULL
  ) WITHOUT ROWID`,
  `CREATE TABLE IF NOT EXISTS pending_txs (
    txid BLOB PRIMARY KEY,
    wtxid BLOB NOT NULL,
    received_at INTEGER NOT NULL,
    fee_lem INTEGER NOT NULL,
    payload BLOB NOT NULL CHECK(length(payload) <= 32768),
    verified INTEGER NOT NULL DEFAULT 0 CHECK (verified IN (0,1))
  ) WITHOUT ROWID`,
  `CREATE TABLE IF NOT EXISTS pending_nullifiers (
    nf BLOB PRIMARY KEY,
    txid BLOB NOT NULL,
    expires_at INTEGER NOT NULL
  ) WITHOUT ROWID`,
  `CREATE TABLE IF NOT EXISTS note_bundles (
    lo_height INTEGER PRIMARY KEY,
    hi_height INTEGER NOT NULL UNIQUE,
    data BLOB NOT NULL CHECK(length(data) <= 262144),
    sha256 BLOB NOT NULL
  ) WITHOUT ROWID`,
  `CREATE TABLE IF NOT EXISTS idempotency (
    key TEXT PRIMARY KEY,
    request_hash BLOB NOT NULL,
    txid BLOB,
    status INTEGER NOT NULL,
    created_at INTEGER NOT NULL
  ) WITHOUT ROWID`,
  `CREATE TABLE IF NOT EXISTS epoch_finality (
    epoch INTEGER PRIMARY KEY,
    checkpoint_height INTEGER NOT NULL,
    checkpoint_hash BLOB NOT NULL,
    roots BLOB NOT NULL,
    qc_bitmap BLOB NOT NULL,
    qc_sig BLOB NOT NULL,
    qc_phase TEXT NOT NULL,
    finalized_at INTEGER NOT NULL
  )`,
  `CREATE TABLE IF NOT EXISTS archive_outbox (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    kind TEXT NOT NULL,
    ref_id TEXT NOT NULL,
    payload BLOB NOT NULL CHECK(length(payload) <= 262144),
    sha256 BLOB NOT NULL,
    byte_len INTEGER NOT NULL,
    synced INTEGER NOT NULL DEFAULT 0,
    UNIQUE(kind, ref_id)
  )`,
  `CREATE TABLE IF NOT EXISTS sync_state (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    syncing INTEGER NOT NULL DEFAULT 0,
    lease_until INTEGER,
    last_ok_seq INTEGER,
    halted INTEGER NOT NULL DEFAULT 0,
    halt_reason TEXT
  ) WITHOUT ROWID`,
  QUOTA_LEASE_DDL,
  WATCHDOG_STATE_DDL,
  `CREATE TABLE IF NOT EXISTS usage_buckets (
    day_utc TEXT NOT NULL,
    bucket_key TEXT NOT NULL,
    node_id TEXT NOT NULL DEFAULT '',
    req_count INTEGER NOT NULL DEFAULT 0,
    read_count INTEGER NOT NULL DEFAULT 0,
    write_count INTEGER NOT NULL DEFAULT 0,
    invalid_count INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (day_utc, bucket_key)
  ) WITHOUT ROWID`,
  `CREATE TABLE IF NOT EXISTS peer_cards (
    node_id TEXT PRIMARY KEY,
    card TEXT NOT NULL,
    operator_id TEXT NOT NULL,
    valid_until INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
  ) WITHOUT ROWID`,
  // Testnet-only faucet ledger — separate from the shielded UTXO set and from the
  // consensus value pools (`deriveValuePools()` never reads these tables). Stores ONLY
  // `SHA-256(canonical address)` — never the raw address, IP or any PII. Row count is
  // hard-capped at MAX_FAUCET_ROWS (2,048) by `claimFaucet()` (expired rows pruned first,
  // fail-closed 429 if all rows are active within 24 h).
  `CREATE TABLE IF NOT EXISTS faucet_claims (
    address_hash TEXT PRIMARY KEY,
    balance_lem INTEGER NOT NULL CHECK(balance_lem > 0),
    claim_count INTEGER NOT NULL DEFAULT 1,
    first_grant_ts INTEGER NOT NULL,
    last_grant_ts INTEGER NOT NULL
  ) WITHOUT ROWID`,
  `CREATE INDEX IF NOT EXISTS faucet_claims_last_grant ON faucet_claims(last_grant_ts)`,
  // Single-row daily counter. Rollover is clock-skew-safe: only `day_utc < today` resets
  // the counter (a backwards clock never resets it).
  `CREATE TABLE IF NOT EXISTS faucet_state (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    day_utc TEXT NOT NULL,
    claims_today INTEGER NOT NULL DEFAULT 0,
    claim_seq INTEGER NOT NULL DEFAULT 0,
    updated_at INTEGER NOT NULL
  ) WITHOUT ROWID`
];
function metaToCborObject(m) {
  return {
    schema_version: m.schema_version,
    chain_id: m.chain_id,
    network_id: m.network_id,
    genesis_hash: m.genesis_hash,
    tip_height: m.tip_height,
    tip_hash: m.tip_hash,
    tip_prev_hash: m.tip_prev_hash,
    tip_timestamp: m.tip_timestamp,
    finalized_height: m.finalized_height,
    finalized_hash: m.finalized_hash,
    finalized_epoch: m.finalized_epoch,
    epoch: m.epoch,
    note_tree_size: m.note_tree_size,
    note_root: m.note_root,
    nullifier_tree_size: m.nullifier_tree_size,
    nullifier_root: m.nullifier_root,
    value_pools_root: m.value_pools_root,
    turnstile_root: m.turnstile_root,
    validator_set_root: m.validator_set_root,
    fee_step: m.fee_step,
    marginal_fee_lem: m.marginal_fee_lem,
    blocks_in_interval: m.blocks_in_interval,
    circuit_version: m.circuit_version,
    pvk_sha256: m.pvk_sha256,
    cumulative_work: m.cumulative_work,
    qc_phase: m.qc_phase,
    bootstrap_epoch_end: m.bootstrap_epoch_end,
    bootstrap_vote_authorized: m.bootstrap_vote_authorized,
    bonded_validators: m.bonded_validators,
    validator_transition: m.validator_transition ? {
      epoch: m.validator_transition.epoch,
      height: m.validator_transition.height,
      old_set_root: m.validator_transition.old_set_root,
      new_set_root: m.validator_transition.new_set_root,
      new_validator_count: m.validator_transition.new_validator_count,
      signer_bitmap: m.validator_transition.signer_bitmap,
      aggregate_sig: m.validator_transition.aggregate_sig
    } : null,
    quota_day: m.quota_day
  };
}
function encodeChainMeta(m) {
  return cborEncode(metaToCborObject(m));
}
function cborStr(o, k) {
  const v = o[k];
  if (typeof v !== "string") throw new Error(`chain_meta corrupt: ${k} must be string`);
  return v;
}
function cborNum(o, k) {
  const v = o[k];
  if (typeof v !== "number" || !Number.isSafeInteger(v)) throw new Error(`chain_meta corrupt: ${k} must be integer`);
  return v;
}
function cborBool(o, k) {
  const v = o[k];
  if (typeof v !== "boolean") throw new Error(`chain_meta corrupt: ${k} must be boolean`);
  return v;
}
function decodeChainMeta(bytes) {
  const v = cborDecode(bytes);
  if (v === null || typeof v !== "object" || Array.isArray(v) || v instanceof Uint8Array) {
    throw new Error("chain_meta corrupt: not a CBOR map");
  }
  const o = v;
  const qcRaw = cborStr(o, "qc_phase");
  if (qcRaw !== "bootstrap_5_7" && qcRaw !== "bft_43_64") throw new Error(`chain_meta corrupt: qc_phase ${qcRaw}`);
  const trRaw = o.validator_transition;
  let transition = null;
  if (trRaw !== null && trRaw !== void 0) {
    if (typeof trRaw !== "object" || Array.isArray(trRaw) || trRaw instanceof Uint8Array) {
      throw new Error("chain_meta corrupt: validator_transition must be map or null");
    }
    const t = trRaw;
    transition = {
      epoch: cborNum(t, "epoch"),
      height: cborNum(t, "height"),
      old_set_root: cborStr(t, "old_set_root"),
      new_set_root: cborStr(t, "new_set_root"),
      new_validator_count: cborNum(t, "new_validator_count"),
      signer_bitmap: cborStr(t, "signer_bitmap"),
      aggregate_sig: cborStr(t, "aggregate_sig")
    };
  }
  return {
    schema_version: cborNum(o, "schema_version"),
    chain_id: cborStr(o, "chain_id"),
    network_id: cborNum(o, "network_id"),
    genesis_hash: cborStr(o, "genesis_hash"),
    tip_height: cborNum(o, "tip_height"),
    tip_hash: cborStr(o, "tip_hash"),
    tip_prev_hash: cborStr(o, "tip_prev_hash"),
    tip_timestamp: cborNum(o, "tip_timestamp"),
    finalized_height: cborNum(o, "finalized_height"),
    finalized_hash: cborStr(o, "finalized_hash"),
    finalized_epoch: cborNum(o, "finalized_epoch"),
    epoch: cborNum(o, "epoch"),
    note_tree_size: cborNum(o, "note_tree_size"),
    note_root: cborStr(o, "note_root"),
    nullifier_tree_size: cborNum(o, "nullifier_tree_size"),
    nullifier_root: cborStr(o, "nullifier_root"),
    value_pools_root: cborStr(o, "value_pools_root"),
    turnstile_root: cborStr(o, "turnstile_root"),
    validator_set_root: cborStr(o, "validator_set_root"),
    fee_step: cborNum(o, "fee_step"),
    marginal_fee_lem: cborNum(o, "marginal_fee_lem"),
    blocks_in_interval: cborNum(o, "blocks_in_interval"),
    circuit_version: cborNum(o, "circuit_version"),
    pvk_sha256: cborStr(o, "pvk_sha256"),
    cumulative_work: cborStr(o, "cumulative_work"),
    qc_phase: qcRaw,
    bootstrap_epoch_end: cborNum(o, "bootstrap_epoch_end"),
    bootstrap_vote_authorized: cborBool(o, "bootstrap_vote_authorized"),
    bonded_validators: cborNum(o, "bonded_validators"),
    validator_transition: transition,
    quota_day: cborStr(o, "quota_day")
  };
}
function validateSignerBitmap(bitmapHex, totalValidators) {
  if (!Number.isSafeInteger(totalValidators) || totalValidators <= 0 || totalValidators > 1024) {
    return { count: 0, valid: false, reason: "INVALID_VALIDATOR_COUNT" };
  }
  const expectedBytes = Math.ceil(totalValidators / 8);
  if (typeof bitmapHex !== "string" || bitmapHex.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(bitmapHex)) {
    return { count: 0, valid: false, reason: "BITMAP_NOT_HEX" };
  }
  const bytes = fromHex(bitmapHex);
  if (bytes.length !== expectedBytes) {
    return { count: 0, valid: false, reason: `BITMAP_LENGTH expected ${expectedBytes} bytes, got ${bytes.length}` };
  }
  for (let i = totalValidators; i < expectedBytes * 8; i++) {
    if (bytes[i >> 3] >> (i & 7) & 1) {
      return { count: 0, valid: false, reason: `BITMAP_PADDING_BIT_SET index ${i}` };
    }
  }
  let count = 0;
  for (let i = 0; i < totalValidators; i++) {
    if (bytes[i >> 3] >> (i & 7) & 1) count++;
  }
  return { count, valid: true };
}
function liveQuorumRequired(nActive) {
  if (!Number.isSafeInteger(nActive) || nActive <= 0) return Number.POSITIVE_INFINITY;
  return Math.min(Math.floor(2 * nActive / 3) + 1, LIVE_QUORUM_CAP);
}
function validateQcForMeta(qc, meta) {
  if (!isHexOfLength(qc.checkpoint_hash, 32)) return { ok: false, count: 0, required: 0, reason: "QC_BAD_CHECKPOINT_HASH" };
  if (!isHexOfLength(qc.validator_set_root, 32)) return { ok: false, count: 0, required: 0, reason: "QC_BAD_SET_ROOT" };
  if (qc.validator_set_root.toLowerCase() !== meta.validator_set_root.toLowerCase()) {
    return { ok: false, count: 0, required: 0, reason: "QC_WRONG_VALIDATOR_SET_ROOT" };
  }
  if (meta.qc_phase === "bootstrap_5_7") {
    if (!meta.bootstrap_vote_authorized) {
      return { ok: false, count: 0, required: BOOTSTRAP_QUORUM, reason: "BOOTSTRAP_VOTES_REVOKED" };
    }
    const b2 = validateSignerBitmap(qc.signer_bitmap, qc.total_validators);
    if (qc.phase !== "bootstrap_5_7" || qc.total_validators !== BOOTSTRAP_VALIDATORS || !b2.valid) {
      return { ok: false, count: 0, required: BOOTSTRAP_QUORUM, reason: "QC_PHASE_MISMATCH" };
    }
    return b2.count >= BOOTSTRAP_QUORUM ? { ok: true, count: b2.count, required: BOOTSTRAP_QUORUM } : { ok: false, count: b2.count, required: BOOTSTRAP_QUORUM, reason: "BOOTSTRAP_QUORUM_NOT_MET" };
  }
  if (qc.phase === "bootstrap_5_7") {
    return { ok: false, count: 0, required: liveQuorumRequired(LIVE_VALIDATORS), reason: "BOOTSTRAP_VOTES_REVOKED" };
  }
  const b = validateSignerBitmap(qc.signer_bitmap, qc.total_validators);
  if (qc.phase !== "bft_43_64" || qc.total_validators !== LIVE_VALIDATORS || !b.valid) {
    return { ok: false, count: 0, required: liveQuorumRequired(LIVE_VALIDATORS), reason: "QC_PHASE_MISMATCH" };
  }
  const required = liveQuorumRequired(LIVE_VALIDATORS);
  return b.count >= required ? { ok: true, count: b.count, required } : { ok: false, count: b.count, required, reason: "LIVE_QUORUM_NOT_MET" };
}
function evaluateBootstrapWindow(meta, currentEpoch) {
  if (currentEpoch < meta.bootstrap_epoch_end) {
    return { endEpoch: meta.bootstrap_epoch_end, extended: false, transitionEligible: false };
  }
  if (meta.bonded_validators < HANDOFF_MIN_BONDED_VALIDATORS) {
    return {
      endEpoch: meta.bootstrap_epoch_end + BOOTSTRAP_RENEWAL_EPOCHS,
      extended: true,
      transitionEligible: false
    };
  }
  return { endEpoch: meta.bootstrap_epoch_end, extended: false, transitionEligible: true };
}
function applyValidatorSetTransition(meta, transition, qc, opts = {}) {
  if (meta.qc_phase !== "bootstrap_5_7" || !meta.bootstrap_vote_authorized) {
    throw new LecError("E-1103", "QC_INVALID: validator-set transition only allowed during bootstrap phase");
  }
  if (transition.new_validator_count !== LIVE_VALIDATORS) {
    throw new LecError("E-1103", `QC_INVALID: transition must install exactly ${LIVE_VALIDATORS} validators`);
  }
  if (!isHexOfLength(transition.new_set_root, 32) || !isHexOfLength(transition.old_set_root, 32)) {
    throw new LecError("E-1103", "QC_INVALID: transition set roots must be 32-byte hex");
  }
  if (transition.old_set_root.toLowerCase() !== meta.validator_set_root.toLowerCase()) {
    throw new LecError("E-1103", "QC_INVALID: transition old_set_root does not match current validator_set_root");
  }
  if (transition.new_set_root.toLowerCase() === transition.old_set_root.toLowerCase()) {
    throw new LecError("E-1103", "QC_INVALID: transition new_set_root equals old_set_root");
  }
  if (transition.epoch < meta.bootstrap_epoch_end) {
    throw new LecError("E-1103", `QC_INVALID: transition before bootstrap window end (${meta.bootstrap_epoch_end})`);
  }
  if (meta.bonded_validators < HANDOFF_MIN_BONDED_VALIDATORS) {
    throw new LecError(
      "E-1103",
      `QC_INVALID: handoff requires >= ${HANDOFF_MIN_BONDED_VALIDATORS} bonded validators (have ${meta.bonded_validators})`
    );
  }
  if (qc.phase !== "bootstrap_5_7" || qc.total_validators !== BOOTSTRAP_VALIDATORS) {
    throw new LecError("E-1103", "QC_INVALID: transition QC must be signed by the bootstrap 5/7 set");
  }
  if (qc.validator_set_root.toLowerCase() !== transition.new_set_root.toLowerCase()) {
    throw new LecError("E-1103", "QC_INVALID: transition QC must sign the new 64-validator set root");
  }
  const b = validateSignerBitmap(qc.signer_bitmap, BOOTSTRAP_VALIDATORS);
  if (!b.valid || b.count < BOOTSTRAP_QUORUM) {
    throw new LecError("E-1103", `QC_INVALID: transition QC needs ${BOOTSTRAP_QUORUM}/7 bootstrap signatures (got ${b.count})`);
  }
  const next = {
    ...meta,
    qc_phase: "bft_43_64",
    validator_set_root: transition.new_set_root.toLowerCase(),
    bootstrap_vote_authorized: false,
    validator_transition: {
      epoch: transition.epoch,
      height: transition.height,
      old_set_root: transition.old_set_root.toLowerCase(),
      new_set_root: transition.new_set_root.toLowerCase(),
      new_validator_count: transition.new_validator_count,
      signer_bitmap: qc.signer_bitmap.toLowerCase(),
      aggregate_sig: transition.aggregate_sig
    }
  };
  if (opts.nowSec !== void 0) next.quota_day = utcDay(opts.nowSec);
  return next;
}
function cumulativeFromBytes(v) {
  const hex = toHex(toBytes(v));
  if (hex === "") return "0";
  return BigInt(`0x${hex}`).toString(10);
}
var ChainDO = class {
  sql;
  ctx;
  env;
  leases;
  adapter;
  /** Count of data-path (non-ledger) SQL writes; used by adversarial tests. */
  dataWrites = 0;
  constructor(ctx, env = {}) {
    this.ctx = ctx;
    this.env = env;
    this.sql = ctx.storage.sql;
    this.adapter = resolveStorageAdapter(env);
    const leaseRatio = parseLeaseCeilingRatio(env.LEASE_CEILING_RATIO);
    this.leases = new LeaseManager(this.sql, () => this.nowSec(), { leaseCeilingRatio: leaseRatio });
    this.init();
    void ctx.blockConcurrencyWhile(async () => {
      this.init();
    });
  }
  nowSec() {
    if (this.env.NOW) return Math.floor(this.env.NOW());
    return Math.floor(Date.now() / 1e3);
  }
  /** Idempotent schema + seed. */
  init() {
    execStatements(this.sql, CHAIN_SCHEMA_STATEMENTS);
    this.sql.exec(
      `INSERT INTO sync_state (id, syncing, lease_until, last_ok_seq, halted, halt_reason)
       VALUES (1, 0, NULL, NULL, 0, NULL) ON CONFLICT(id) DO NOTHING`
    );
    const existing = queryOne(this.sql, `SELECT v FROM chain_meta WHERE id = 1`);
    if (!existing) {
      const meta = defaultGenesisMeta(this.env, this.nowSec());
      this.writeMeta(meta);
    }
  }
  readMeta() {
    const row = queryOne(this.sql, `SELECT v FROM chain_meta WHERE id = 1`);
    if (!row) throw new Error("chain_meta missing");
    return decodeChainMeta(toBytes(row.v));
  }
  writeMeta(meta) {
    const blob = toBlob(encodeChainMeta(meta));
    this.sql.exec(
      `INSERT INTO chain_meta (id, v) VALUES (1, ?1) ON CONFLICT(id) DO UPDATE SET v = excluded.v`,
      blob
    );
    this.dataWrites++;
  }
  /** Overwrite metadata (used by genesis/bootstrap tests and admin flows). */
  replaceMeta(meta) {
    this.writeMeta(meta);
  }
  // ─────────── Quota ledger (P0-01) ───────────
  grantLease(resource, quantum, nowSec) {
    return this.leases.grant(resource, quantum, nowSec);
  }
  getLedger(nowSec) {
    return this.leases.ledger(nowSec ?? this.nowSec());
  }
  syncState() {
    const row = queryOne(
      this.sql,
      `SELECT syncing, lease_until, last_ok_seq, halted, halt_reason FROM sync_state WHERE id = 1`
    );
    return row ?? { syncing: 0, lease_until: null, last_ok_seq: null, halted: 0, halt_reason: null };
  }
  // ─────────── Read views ───────────
  getTip() {
    const m = this.readMeta();
    const finality_state = m.finalized_height === m.tip_height && m.tip_height > 0 ? "FINALIZED_QC" : "POW_UNFINALIZED";
    return {
      snapshot: {
        height: m.tip_height,
        hash: m.tip_hash,
        tree_size: m.note_tree_size,
        checkpoint_epoch: m.finalized_epoch,
        provenance: "state"
      },
      height: m.tip_height,
      hash: m.tip_hash,
      prev_hash: m.tip_prev_hash,
      timestamp: m.tip_timestamp,
      epoch: m.epoch,
      finality_state,
      qc_phase: m.qc_phase,
      finalized_epoch: m.finalized_epoch,
      finalized_height: m.finalized_height,
      finalized_hash: m.finalized_hash,
      note_tree_size: m.note_tree_size,
      nullifier_tree_size: m.nullifier_tree_size,
      note_root: m.note_root,
      nullifier_root: m.nullifier_root,
      value_pools_root: m.value_pools_root,
      turnstile_root: m.turnstile_root,
      validator_set_root: m.validator_set_root,
      fee_step: m.fee_step,
      marginal_fee_lem: m.marginal_fee_lem
    };
  }
  getStatus(nowSec) {
    const now = nowSec ?? this.nowSec();
    const m = this.readMeta();
    const ledger = this.getLedger(now);
    const sync = this.syncState();
    const peerCount = queryOne(this.sql, `SELECT COUNT(*) AS c FROM peer_cards WHERE valid_until >= ?1`, now)?.c ?? 0;
    const watchdog = this.getWatchdog();
    const day = utcDay(now);
    const faucet = queryOne(
      this.sql,
      `SELECT COALESCE(SUM(balance_lem), 0) AS total FROM faucet_claims`
    );
    const faucetState = queryOne(
      this.sql,
      `SELECT day_utc, claims_today FROM faucet_state WHERE id = 1`
    );
    const faucetClaimsToday = faucetState && faucetState.day_utc >= day ? Number(faucetState.claims_today) : 0;
    return {
      ok: true,
      chain_id: m.chain_id,
      network_id: m.network_id,
      genesis_hash: m.genesis_hash,
      height: m.tip_height,
      finalized_height: m.finalized_height,
      finalized_epoch: m.finalized_epoch,
      epoch: m.epoch,
      qc_phase: m.qc_phase,
      bootstrap_epoch_end: m.bootstrap_epoch_end,
      circuit_version: m.circuit_version,
      pvk_sha256: m.pvk_sha256,
      note_tree_size: m.note_tree_size,
      nullifier_tree_size: m.nullifier_tree_size,
      cumulative_work: m.cumulative_work,
      storage_backend: this.env.LEC_STORAGE ?? "do",
      has_archive_adapter: this.adapter !== null,
      load: ledger.state,
      quota: ledger,
      solo: {
        cap: SOLO_REQ_CAP,
        reserved: ledger.solo_req_reserved ?? 0,
        pct: Math.max(0, Math.min(100, Math.floor((ledger.solo_req_reserved ?? 0) / SOLO_REQ_CAP * 100))),
        max_clients: SOLO_MAX_CLIENTS,
        min_interval_s: SOLO_MIN_INTERVAL_S
      },
      watchdog,
      lease_ceiling_ratio: this.leases.leaseCeilingRatio,
      sync: { syncing: sync.syncing === 1, halted: sync.halted === 1, halt_reason: sync.halt_reason },
      peers: peerCount,
      bootstrap_vote_authorized: m.bootstrap_vote_authorized,
      faucet_drip_total_lem: Number(faucet?.total ?? 0),
      faucet_claims_today: faucetClaimsToday,
      ts: now
    };
  }
  // ─────────── Testnet-only faucet (separate SQLite ledger; value pools untouched) ───────────
  /**
   * Record one faucet drip for a validated address. Enforces the per-address cooldown,
   * the global daily cap (clock-skew-safe `day_utc < today` rollover) and the hard
   * 2,048-row cap (prune expired rows first; fail-closed 429 if still full) inside one
   * synchronous transaction. Never touches `chain_meta`, `blocks` or the value pools.
   * Only `SHA-256(canonical address)` is persisted — the raw address is never stored.
   */
  claimFaucet(address, nowSec) {
    const checked = validateFaucetAddress(address);
    if (!checked.ok) throw new LecError("E-1103", `INVALID_ADDRESS: ${checked.reason}`);
    const canonical = canonicalAddressText(checked.address);
    const addressHash = toHex(sha256(utf8Encode(canonical)));
    const now = nowSec ?? this.nowSec();
    const today = utcDay(now);
    return this.ctx.storage.transactionSync(() => {
      const state = queryOne(
        this.sql,
        `SELECT day_utc, claims_today, claim_seq FROM faucet_state WHERE id = 1`
      );
      let stateDay;
      let todayCount;
      let seq;
      if (!state) {
        stateDay = today;
        todayCount = 0;
        seq = 0;
        this.sql.exec(
          `INSERT INTO faucet_state (id, day_utc, claims_today, claim_seq, updated_at) VALUES (1, ?1, 0, 0, ?2)`,
          today,
          now
        );
        this.dataWrites += 1;
      } else if (state.day_utc < today) {
        stateDay = today;
        todayCount = 0;
        seq = Number(state.claim_seq);
        this.sql.exec(
          `UPDATE faucet_state SET day_utc = ?1, claims_today = 0, updated_at = ?2 WHERE id = 1`,
          today,
          now
        );
        this.dataWrites += 1;
      } else {
        stateDay = state.day_utc;
        todayCount = Number(state.claims_today);
        seq = Number(state.claim_seq);
      }
      if (todayCount >= MAX_FAUCET_CLAIMS_PER_DAY) {
        const retry = Math.max(1, secondsToUtcMidnight(now));
        throw new LecError(
          "E-1101",
          `FAUCET_DAILY_CAP: ${MAX_FAUCET_CLAIMS_PER_DAY} claims/day reached; retry after ${retry}s`,
          { retryAfterSeconds: retry }
        );
      }
      const row = queryOne(
        this.sql,
        `SELECT balance_lem, claim_count, last_grant_ts FROM faucet_claims WHERE address_hash = ?1`,
        addressHash
      );
      if (row) {
        const elapsed = now - Number(row.last_grant_ts);
        if (elapsed < FAUCET_COOLDOWN_SECONDS) {
          const retry = elapsed < 0 ? FAUCET_COOLDOWN_SECONDS : FAUCET_COOLDOWN_SECONDS - elapsed;
          throw new LecError("E-1101", `FAUCET_COOLDOWN: address already claimed; retry in ${retry}s`, {
            retryAfterSeconds: Math.max(1, retry)
          });
        }
      }
      if (!row) {
        const count = Number(queryOne(this.sql, `SELECT COUNT(*) AS c FROM faucet_claims`)?.c ?? 0);
        if (count >= MAX_FAUCET_ROWS) {
          this.sql.exec(`DELETE FROM faucet_claims WHERE last_grant_ts < ?1`, now - FAUCET_ROW_TTL_SECONDS);
          this.dataWrites += 1;
          const afterPrune = Number(queryOne(this.sql, `SELECT COUNT(*) AS c FROM faucet_claims`)?.c ?? 0);
          if (afterPrune >= MAX_FAUCET_ROWS) {
            throw new LecError(
              "E-1101",
              `FAUCET_FULL: all ${MAX_FAUCET_ROWS} faucet rows are active within 24h; retry later`,
              { retryAfterSeconds: 600 }
            );
          }
        }
      }
      let balanceLem;
      let claimCount;
      if (row) {
        balanceLem = Number(row.balance_lem) + FAUCET_DRIP_LEM;
        claimCount = Number(row.claim_count) + 1;
        this.sql.exec(
          `UPDATE faucet_claims SET balance_lem = ?1, claim_count = ?2, last_grant_ts = ?3 WHERE address_hash = ?4`,
          balanceLem,
          claimCount,
          now,
          addressHash
        );
      } else {
        balanceLem = FAUCET_DRIP_LEM;
        claimCount = 1;
        this.sql.exec(
          `INSERT INTO faucet_claims (address_hash, balance_lem, claim_count, first_grant_ts, last_grant_ts) VALUES (?1, ?2, 1, ?3, ?3)`,
          addressHash,
          FAUCET_DRIP_LEM,
          now
        );
      }
      seq += 1;
      this.sql.exec(
        `UPDATE faucet_state SET claims_today = ?1, claim_seq = ?2, updated_at = ?3 WHERE id = 1`,
        todayCount + 1,
        seq,
        now
      );
      this.dataWrites += 2;
      return {
        ok: true,
        address: checked.address,
        amount_lem: FAUCET_DRIP_LEM,
        balance_lem: balanceLem,
        claim_id: seq,
        cooldown_s: FAUCET_COOLDOWN_SECONDS,
        next_claim_at: now + FAUCET_COOLDOWN_SECONDS,
        claimed_at: now,
        day_utc: stateDay,
        claims_today: todayCount + 1,
        max_claims_per_day: MAX_FAUCET_CLAIMS_PER_DAY,
        testnet_only: true
      };
    });
  }
  faucetReadDay(today) {
    const state = queryOne(
      this.sql,
      `SELECT day_utc, claims_today FROM faucet_state WHERE id = 1`
    );
    if (!state) return 0;
    return state.day_utc < today ? 0 : Number(state.claims_today);
  }
  /** Read-only: the server-persisted testnet faucet balance for one address. */
  getFaucetBalance(address, nowSec) {
    const checked = validateFaucetAddress(address);
    if (!checked.ok) throw new LecError("E-1103", `INVALID_ADDRESS: ${checked.reason}`);
    const canonical = canonicalAddressText(checked.address);
    const addressHash = toHex(sha256(utf8Encode(canonical)));
    const now = nowSec ?? this.nowSec();
    const today = utcDay(now);
    const row = queryOne(
      this.sql,
      `SELECT balance_lem, claim_count, last_grant_ts FROM faucet_claims WHERE address_hash = ?1`,
      addressHash
    );
    const lastAt = row ? Number(row.last_grant_ts) : null;
    const nextAt = lastAt === null ? null : lastAt + FAUCET_COOLDOWN_SECONDS;
    const remaining = nextAt === null ? 0 : Math.max(0, nextAt - now);
    return {
      ok: true,
      address: checked.address,
      balance_lem: row ? Number(row.balance_lem) : 0,
      claim_count: row ? Number(row.claim_count) : 0,
      last_claim_at: lastAt,
      next_claim_at: nextAt,
      cooldown_remaining_s: remaining,
      cooldown_s: FAUCET_COOLDOWN_SECONDS,
      day_utc: today,
      claims_today: this.faucetReadDay(today),
      max_claims_per_day: MAX_FAUCET_CLAIMS_PER_DAY,
      testnet_only: true
    };
  }
  // ─────────── Phase 7 Wave 2: L1 watchdog + combined /v1/work read view ───────────
  getWatchdog() {
    try {
      const row = queryOne(
        this.sql,
        `SELECT day_utc, req_used, do_req_used, rows_read_used, rows_written_used, duration_used, storage_used,
                external_ratio, state, updated_at FROM watchdog_state WHERE id = 1`
      );
      if (!row) return null;
      return {
        day_utc: row.day_utc,
        req_used: Number(row.req_used),
        do_req_used: Number(row.do_req_used),
        rows_read_used: Number(row.rows_read_used),
        rows_written_used: Number(row.rows_written_used),
        duration_used: Number(row.duration_used),
        storage_used: Number(row.storage_used),
        external_ratio: Number(row.external_ratio),
        state: row.state,
        updated_at: Number(row.updated_at)
      };
    } catch {
      return null;
    }
  }
  setWatchdog(snapshot, nowSec) {
    const now = nowSec ?? this.nowSec();
    const ratio = Number.isFinite(snapshot.external_ratio) ? Math.min(1, Math.max(0, snapshot.external_ratio)) : 0;
    this.sql.exec(
      `INSERT INTO watchdog_state (id, day_utc, req_used, do_req_used, rows_read_used, rows_written_used, duration_used, storage_used, external_ratio, state, updated_at)
       VALUES (1, ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
       ON CONFLICT(id) DO UPDATE SET day_utc = excluded.day_utc, req_used = excluded.req_used,
         do_req_used = excluded.do_req_used, rows_read_used = excluded.rows_read_used,
         rows_written_used = excluded.rows_written_used, duration_used = excluded.duration_used,
         storage_used = excluded.storage_used, external_ratio = excluded.external_ratio,
         state = excluded.state, updated_at = excluded.updated_at`,
      snapshot.day_utc,
      Math.max(0, Math.floor(snapshot.req_used)),
      Math.max(0, Math.floor(snapshot.do_req_used)),
      Math.max(0, Math.floor(snapshot.rows_read_used)),
      Math.max(0, Math.floor(snapshot.rows_written_used)),
      Math.max(0, snapshot.duration_used),
      Math.max(0, Math.floor(snapshot.storage_used)),
      ratio,
      snapshot.state.slice(0, 32),
      now
    );
    this.leases.invalidateWatchdog();
    this.dataWrites++;
    const view = this.getWatchdog();
    return view ?? {
      day_utc: snapshot.day_utc,
      req_used: snapshot.req_used,
      do_req_used: snapshot.do_req_used,
      rows_read_used: snapshot.rows_read_used,
      rows_written_used: snapshot.rows_written_used,
      duration_used: snapshot.duration_used,
      storage_used: snapshot.storage_used,
      external_ratio: ratio,
      state: snapshot.state,
      updated_at: now
    };
  }
  /**
   * One-RPC read model for `GET /v1/work`: status/chain + tip + LWMA window in a
   * single DO call (instead of two RPCs for `/v1/tip` + `/v1/pow`).
   */
  getWorkView(maxCount = LWMA1_N + 1) {
    const m = this.readMeta();
    const pw = this.getPowWindow(maxCount);
    return {
      ...pw,
      pvk_sha256: m.pvk_sha256,
      finalized_height: m.finalized_height,
      finalized_epoch: m.finalized_epoch,
      epoch: m.epoch,
      fee_step: m.fee_step,
      note_tree_size: m.note_tree_size,
      nullifier_tree_size: m.nullifier_tree_size
    };
  }
  // ─────────── Submission intake ───────────
  /**
   * Validate an action bundle at the edge-facing boundary and enqueue it.
   * `verified=true` may only be set by the edge after the Groth16 gate ran;
   * without it the bundle is stored with `pending_txs.verified = 0` and can
   * never be admitted into a block (N-1 invariant).
   */
  submitBundle(bytes, opts = {}) {
    const now = opts.nowSec ?? this.nowSec();
    const bundle = parseBundle(bytes);
    const meta = this.readMeta();
    if (bundle.circuitVersion !== meta.circuit_version) {
      throw new LecError(
        "E-1109",
        `UNKNOWN_CIRCUIT_VERSION: bundle circuit_version ${bundle.circuitVersion} != active ${meta.circuit_version}`
      );
    }
    const txidBytes = computeTxid(bundle);
    const txidHex = toHex(txidBytes);
    const verified = opts.verified === true;
    return this.ctx.storage.transactionSync(() => {
      if (opts.idempotencyKey) {
        const prev = queryOne(
          this.sql,
          `SELECT request_hash, txid, status FROM idempotency WHERE key = ?1`,
          opts.idempotencyKey
        );
        if (prev) {
          const prevHash = toHex(toBytes(prev.request_hash));
          if (prevHash !== txidHex) {
            throw new LecError("E-1108", "IDEMPOTENCY_CONFLICT: idempotency key reused with a different bundle");
          }
          return {
            ok: true,
            txid: prev.txid ? toHex(toBytes(prev.txid)) : txidHex,
            state: verified ? "accepted" : "pending_verification",
            bundleKind: bundle.kind,
            actionWeight: bundle.actionWeight,
            verified
          };
        }
      }
      const expiredReservationTxids = [];
      for (const nf of bundle.nullifiers) {
        const spent = queryOne(this.sql, `SELECT nf FROM nullifiers WHERE nf = ?1`, toBlob(nf));
        if (spent) throw new LecError("E-1104", "NULLIFIER_SPENT: nullifier already spent on chain");
        const reserved = queryOne(
          this.sql,
          `SELECT txid, expires_at FROM pending_nullifiers WHERE nf = ?1`,
          toBlob(nf)
        );
        if (reserved && reserved.expires_at > now) {
          throw new LecError("E-1104", "NULLIFIER_SPENT: nullifier reserved by a pending transaction");
        }
        if (reserved && reserved.expires_at <= now && reserved.txid) {
          const staleHex = toHex(toBytes(reserved.txid));
          if (staleHex !== txidHex) expiredReservationTxids.push(staleHex);
        }
      }
      const pendingCount = queryOne(this.sql, `SELECT COUNT(*) AS c FROM pending_txs`)?.c ?? 0;
      if (pendingCount >= 1024) {
        throw new LecError("E-1107", "NODE_PAUSED: mempool full (1024 pending txs)");
      }
      this.sql.exec(
        `INSERT INTO pending_txs (txid, wtxid, received_at, fee_lem, payload, verified) VALUES (?1, ?2, ?3, ?4, ?5, ?6)
         ON CONFLICT(txid) DO UPDATE SET received_at = excluded.received_at, verified = MAX(verified, excluded.verified)`,
        toBlob(txidBytes),
        toBlob(sha256(bytes)),
        now,
        0,
        toBlob(bytes),
        verified ? 1 : 0
      );
      for (const nf of bundle.nullifiers) {
        this.sql.exec(
          `INSERT INTO pending_nullifiers (nf, txid, expires_at) VALUES (?1, ?2, ?3)
           ON CONFLICT(nf) DO UPDATE SET txid = excluded.txid, expires_at = excluded.expires_at`,
          toBlob(nf),
          toBlob(txidBytes),
          now + 3600
        );
      }
      for (const staleHex of expiredReservationTxids) {
        const staleBlob = toBlob(fromHex(staleHex));
        this.sql.exec(`DELETE FROM pending_txs WHERE txid = ?1`, staleBlob);
        this.sql.exec(`DELETE FROM pending_nullifiers WHERE txid = ?1`, staleBlob);
      }
      if (opts.idempotencyKey) {
        this.sql.exec(
          `INSERT INTO idempotency (key, request_hash, txid, status, created_at) VALUES (?1, ?2, ?3, 202, ?4)`,
          opts.idempotencyKey,
          toBlob(txidBytes),
          toBlob(txidBytes),
          now
        );
        const idemCount = queryOne(this.sql, `SELECT COUNT(*) AS c FROM idempotency`)?.c ?? 0;
        if (idemCount > MAX_IDEMPOTENCY_ROWS) {
          this.sql.exec(
            `DELETE FROM idempotency WHERE key IN (
               SELECT key FROM idempotency ORDER BY created_at ASC, key ASC LIMIT ?1
             )`,
            idemCount - MAX_IDEMPOTENCY_ROWS
          );
        }
      }
      this.dataWrites += 1 + bundle.nullifiers.length;
      return {
        ok: true,
        txid: txidHex,
        state: verified ? "accepted" : "pending_verification",
        bundleKind: bundle.kind,
        actionWeight: bundle.actionWeight,
        verified
      };
    });
  }
  /** Mark a queued bundle as proof-verified (called by the edge Groth16 gate). */
  markBundleVerified(txidHex) {
    if (!isHexOfLength(txidHex, 32)) throw new LecError("E-1103", "txid must be 32-byte hex");
    return this.ctx.storage.transactionSync(() => {
      const row = queryOne(
        this.sql,
        `UPDATE pending_txs SET verified = 1 WHERE txid = ?1 AND verified = 0 RETURNING txid`,
        toBlob(fromHex(txidHex))
      );
      if (row) this.dataWrites++;
      return row !== null;
    });
  }
  // ─────────── Block admission (P0-04) ───────────
  /**
   * Admit a candidate block. All heavy verification (LWMA/PoW/Groth16 proofs)
   * happens on the edge; the DO enforces the structural shape gate, chain
   * linkage, nullifier uniqueness, timestamp rules, QC phase and applies state
   * inside ONE synchronous transaction.
   */
  admitBlock(candidate, nowSec) {
    const now = nowSec ?? this.nowSec();
    const parsed = candidate.bundles.map((b) => parseBundle(b.bytes));
    const actionWeight = assertBlockShape(parsed);
    for (let i = 0; i < parsed.length; i++) {
      if (!candidate.bundles[i].proofVerified) {
        throw new LecError("E-1103", `PROOF_NOT_VERIFIED: bundle ${i} has no edge Groth16 attestation`);
      }
    }
    if (parsed.length > MAX_BUNDLES_PER_BLOCK) {
      throw new LecError("E-1112", `block carries ${parsed.length} bundles > ${MAX_BUNDLES_PER_BLOCK}`);
    }
    if (!isHexOfLength(candidate.hash, 32) || !isHexOfLength(candidate.prevHash, 32)) {
      throw new LecError("E-1103", "block hash/prevHash must be 32-byte hex");
    }
    const meta = this.readMeta();
    for (const b of parsed) {
      if (b.circuitVersion !== meta.circuit_version) {
        throw new LecError(
          "E-1109",
          `CIRCUIT_VERSION_MISMATCH: bundle circuit_version ${b.circuitVersion} != active ${meta.circuit_version}`
        );
      }
    }
    if (candidate.height !== meta.tip_height + 1) {
      throw new LecError("E-1105", `BAD_PARENT: height ${candidate.height} != tip+1 (${meta.tip_height + 1})`);
    }
    if (candidate.prevHash.toLowerCase() !== meta.tip_hash.toLowerCase()) {
      throw new LecError("E-1105", "BAD_PARENT: prev_hash does not match tip");
    }
    if (!Number.isSafeInteger(candidate.timestamp)) {
      throw new LecError("E-1110", "POW_INVALID: non-integer timestamp");
    }
    const mtp = this.medianTimePast11();
    const minTs = Math.max(meta.tip_timestamp, mtp);
    if (!(candidate.timestamp > minTs)) {
      throw new LecError("E-1110", `POW_INVALID: timestamp ${candidate.timestamp} must exceed max(parent, MTP(11)) = ${minTs}`);
    }
    if (candidate.timestamp > now + 90) {
      throw new LecError("E-1110", `POW_INVALID: timestamp ${candidate.timestamp} is more than 90s in the future`);
    }
    if (typeof candidate.target !== "string" || !/^\d+$/.test(candidate.target) || candidate.target === "0") {
      throw new LecError("E-1110", "POW_INVALID: target must be a positive decimal integer");
    }
    if (candidate.header) {
      if (candidate.header.length !== CLOUD_HEADER_BYTES) {
        throw new LecError(
          "E-1103",
          `CANONICAL_HEADER: header must be exactly ${CLOUD_HEADER_BYTES} bytes, got ${candidate.header.length}`
        );
      }
      const h = decodeLightPowHeader(candidate.header);
      if (BigInt(candidate.target) !== h.target << 192n) {
        throw new LecError("E-1110", "POW_INVALID: candidate target != header.target << 192");
      }
      if (h.height !== BigInt(candidate.height)) {
        throw new LecError("E-1105", "BAD_PARENT: header height != candidate height");
      }
      if (toHex(h.prevHash) !== candidate.prevHash.toLowerCase()) {
        throw new LecError("E-1105", "BAD_PARENT: header prev_hash != candidate prevHash");
      }
      if (h.timestamp !== BigInt(candidate.timestamp)) {
        throw new LecError("E-1110", "POW_INVALID: header timestamp != candidate timestamp");
      }
      if (h.nonce !== BigInt(candidate.nonce)) {
        throw new LecError("E-1110", "POW_INVALID: header nonce != candidate nonce");
      }
      if (h.networkId !== meta.network_id) {
        throw new LecError("E-1110", "POW_INVALID: header network_id mismatch");
      }
      if (h.circuitVersion !== meta.circuit_version) {
        throw new LecError("E-1109", "CIRCUIT_VERSION_MISMATCH: header circuit_version mismatch");
      }
      const rootMatches = toHex(h.noteRoot) === meta.note_root.toLowerCase() && toHex(h.nullifierRoot) === meta.nullifier_root.toLowerCase() && toHex(h.valuePoolsRoot) === meta.value_pools_root.toLowerCase() && toHex(h.turnstileRoot) === meta.turnstile_root.toLowerCase() && toHex(h.validatorSetRoot) === meta.validator_set_root.toLowerCase() && h.noteTreeSize === BigInt(meta.note_tree_size) && h.nullifierTreeSize === BigInt(meta.nullifier_tree_size) && h.feeStep === BigInt(meta.fee_step);
      if (!rootMatches) {
        throw new LecError("E-1105", "BAD_PARENT: header state commitment does not match the tip state");
      }
      const win = this.getPowWindow(LWMA1_N + 1);
      const timestamps = win.window.map((r) => BigInt(r.timestamp));
      const expectedTarget = lwma1NextTarget(BigInt(win.tip.tip_target), timestamps);
      if (h.target !== expectedTarget) {
        throw new LecError(
          "E-1110",
          `POW_INVALID: header target ${h.target.toString()} != LWMA expected_target ${expectedTarget.toString()}`
        );
      }
      const pow = verifyLightPow(h, candidate.header, {
        genesisHash: meta.genesis_hash,
        chainId: meta.chain_id
      });
      if (pow.powHashHex !== candidate.hash.toLowerCase()) {
        throw new LecError("E-1110", "POW_INVALID: candidate hash != canonical BLAKE3 header hash");
      }
      assertEmptyBlockAllowed({
        bundleCount: parsed.length,
        consecutiveEmptyBlocks: win.consecutive_empty_blocks,
        verifiedPendingTxs: win.mempool.verified_pending
      });
    }
    let nextMeta = { ...meta };
    const epoch = Math.floor(candidate.height / EPOCH_BLOCKS);
    const isBoundary = candidate.height % EPOCH_BLOCKS === 0;
    let qcValidated = false;
    if (candidate.transition) {
      if (!candidate.qc) throw new LecError("E-1103", "QC_INVALID: transition requires a bootstrap 5/7 QC");
      nextMeta = applyValidatorSetTransition(nextMeta, candidate.transition, candidate.qc, { nowSec: now });
      qcValidated = true;
    }
    if (nextMeta.qc_phase === "bootstrap_5_7" && epoch >= nextMeta.bootstrap_epoch_end) {
      const win = evaluateBootstrapWindow(nextMeta, epoch);
      if (win.extended) nextMeta.bootstrap_epoch_end = win.endEpoch;
    }
    let finalized = false;
    if (candidate.qc && !qcValidated) {
      const qcCheck = validateQcForMeta(candidate.qc, nextMeta);
      if (!qcCheck.ok) {
        throw new LecError("E-1103", `QC_INVALID: ${qcCheck.reason ?? "quorum not met"} (${qcCheck.count}/${qcCheck.required})`);
      }
      qcValidated = true;
    }
    if (candidate.qc && qcValidated) {
      if (candidate.qc.checkpoint_hash.toLowerCase() !== candidate.hash.toLowerCase()) {
        throw new LecError("E-1103", "QC_INVALID: QC checkpoint_hash must equal block hash");
      }
      if (isBoundary) finalized = true;
    }
    const seenNf = /* @__PURE__ */ new Set();
    for (const b of parsed) {
      for (const nf of b.nullifiers) {
        const hex = toHex(nf);
        if (seenNf.has(hex)) throw new LecError("E-1104", "NULLIFIER_SPENT: duplicate nullifier inside block");
        seenNf.add(hex);
        const spent = queryOne(this.sql, `SELECT nf FROM nullifiers WHERE nf = ?1`, toBlob(nf));
        if (spent) throw new LecError("E-1104", "NULLIFIER_SPENT: nullifier already spent");
      }
    }
    return this.ctx.storage.transactionSync(() => {
      const prevCumWork = BigInt(meta.cumulative_work || "0");
      const target = BigInt(candidate.target);
      const work = (1n << 256n) / (target + 1n);
      const cumulative = (prevCumWork + work).toString(10);
      const header = candidate.header && candidate.header.length === 316 ? candidate.header : new Uint8Array(316).fill(0);
      const blockHashBytes = fromHex(candidate.hash);
      const prevHashBytes = fromHex(candidate.prevHash);
      const cumBytes = fromHex((prevCumWork + work).toString(16).padStart(32, "0"));
      const finality = finalized ? "FINALIZED_QC" : "POW_UNFINALIZED";
      const blockQcPhase = nextMeta.qc_phase;
      this.sql.exec(
        `INSERT INTO blocks (height, hash, prev_hash, header, ts, epoch, tx_count, action_count, cumulative_work, finality, qc_phase)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)`,
        candidate.height,
        toBlob(blockHashBytes),
        toBlob(prevHashBytes),
        toBlob(header),
        candidate.timestamp,
        epoch,
        parsed.length,
        actionWeight,
        toBlob(cumBytes),
        finality,
        blockQcPhase
      );
      let leafIndex = nextMeta.nullifier_tree_size;
      const txids = [];
      for (const b of parsed) {
        const bTxid = computeTxid(b);
        txids.push(bTxid);
        for (const nf of b.nullifiers) {
          this.sql.exec(
            `INSERT INTO nullifiers (nf, height, epoch, leaf_index) VALUES (?1, ?2, ?3, ?4)`,
            toBlob(nf),
            candidate.height,
            epoch,
            leafIndex++
          );
          this.sql.exec(`DELETE FROM pending_nullifiers WHERE nf = ?1`, toBlob(nf));
        }
        this.sql.exec(`DELETE FROM pending_txs WHERE txid = ?1`, toBlob(bTxid));
        const exp = sha256(b.raw);
        this.sql.exec(
          `INSERT INTO archive_outbox (kind, ref_id, payload, sha256, byte_len, synced)
           VALUES (?1, ?2, ?3, ?4, ?5, 0) ON CONFLICT(kind, ref_id) DO NOTHING`,
          `block:${candidate.height}:${b.kind}`,
          String(candidate.height),
          toBlob(b.raw),
          toBlob(exp),
          b.raw.length
        );
      }
      if (finalized && candidate.qc) {
        this.sql.exec(
          `INSERT INTO epoch_finality (epoch, checkpoint_height, checkpoint_hash, roots, qc_bitmap, qc_sig, qc_phase, finalized_at)
           VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8) ON CONFLICT(epoch) DO NOTHING`,
          epoch,
          candidate.height,
          toBlob(blockHashBytes),
          toBlob(sha256(utf8Encode(`${nextMeta.note_root}:${nextMeta.nullifier_root}`))),
          toBlob(fromHex(candidate.qc.signer_bitmap)),
          toBlob(fromHex(candidate.qc.aggregate_sig || "00")),
          candidate.qc.phase,
          now
        );
        nextMeta.finalized_height = candidate.height;
        nextMeta.finalized_hash = candidate.hash.toLowerCase();
        nextMeta.finalized_epoch = epoch;
      }
      nextMeta.tip_height = candidate.height;
      nextMeta.tip_hash = candidate.hash.toLowerCase();
      nextMeta.tip_prev_hash = candidate.prevHash.toLowerCase();
      nextMeta.tip_timestamp = candidate.timestamp;
      nextMeta.epoch = epoch;
      nextMeta.note_tree_size = nextMeta.note_tree_size + actionWeight;
      nextMeta.nullifier_tree_size = leafIndex;
      nextMeta.nullifier_root = toHex(sha256(utf8Encode(`${nextMeta.nullifier_root}:${actionWeight}`)));
      nextMeta.cumulative_work = cumulative;
      nextMeta.quota_day = utcDay(now);
      this.writeMeta(nextMeta);
      this.dataWrites += 6 + actionWeight;
      return {
        ok: true,
        height: candidate.height,
        hash: candidate.hash.toLowerCase(),
        actionWeight,
        bundleCount: parsed.length,
        qcPhase: nextMeta.qc_phase,
        finalized,
        finalizedEpoch: finalized ? epoch : null,
        cumulativeWork: cumulative
      };
    });
  }
  /**
   * LWMA/PoW window for the edge verifier and miners: tip snapshot + the last
   * `count ≤ 61` blocks' timestamps/compact targets (decoded from the stored 316-byte
   * canonical headers), verified-pending mempool count and the consecutive-empty streak.
   */
  getPowWindow(maxCount = LWMA1_N + 1) {
    const m = this.readMeta();
    const limit = Math.max(1, Math.min(Math.floor(maxCount), LWMA1_N + 1));
    const rowsDesc = queryAll(
      this.sql,
      `SELECT height, ts, header FROM blocks ORDER BY height DESC LIMIT ${limit}`
    );
    const rows = rowsDesc.slice().reverse();
    const window = rows.map((r) => {
      const h = decodeLightPowHeader(toBytes(r.header));
      if (h.height !== BigInt(r.height)) {
        throw new LecError(
          "E-1110",
          `POW_INVALID: stored header height ${h.height.toString()} != block height ${r.height}`
        );
      }
      return { height: Number(r.height), timestamp: Number(r.ts), target: h.target.toString() };
    });
    let tipTarget;
    if (m.tip_height === 0) {
      tipTarget = BigInt(this.env.LIGHT_POW_GENESIS_TARGET ?? GENESIS_TARGET_U64.toString());
      if (tipTarget < 1n || tipTarget > MAX_TARGET_U64) {
        throw new LecError("E-1110", "POW_INVALID: LIGHT_POW_GENESIS_TARGET is outside [1, MAX_TARGET]");
      }
    } else {
      const last = window[window.length - 1];
      if (!last || last.height !== m.tip_height) {
        throw new LecError("E-1110", "POW_INVALID: tip block header missing from window");
      }
      tipTarget = BigInt(last.target);
    }
    const pending = queryOne(
      this.sql,
      `SELECT COUNT(*) AS c, MIN(received_at) AS oldest FROM pending_txs WHERE verified = 1`
    );
    const lastNonEmpty = queryOne(
      this.sql,
      `SELECT MAX(height) AS h FROM blocks WHERE action_count > 0 AND height <= ?1`,
      m.tip_height
    );
    const lastNeHeight = Number(lastNonEmpty?.h ?? 0);
    const consecutiveEmpty = Math.max(0, m.tip_height - lastNeHeight);
    return {
      tip: {
        height: m.tip_height,
        hash: m.tip_hash,
        prev_hash: m.tip_prev_hash,
        timestamp: m.tip_timestamp,
        note_root: m.note_root,
        nullifier_root: m.nullifier_root,
        value_pools_root: m.value_pools_root,
        turnstile_root: m.turnstile_root,
        validator_set_root: m.validator_set_root,
        note_tree_size: m.note_tree_size,
        nullifier_tree_size: m.nullifier_tree_size,
        fee_step: m.fee_step,
        epoch: m.epoch,
        tip_target: tipTarget.toString(),
        cumulative_work: m.cumulative_work
      },
      chain: {
        chain_id: m.chain_id,
        network_id: m.network_id,
        genesis_hash: m.genesis_hash,
        circuit_version: m.circuit_version
      },
      window,
      mempool: {
        verified_pending: Number(pending?.c ?? 0),
        oldest_received_at: pending?.oldest !== null && pending?.oldest !== void 0 ? Number(pending.oldest) : null
      },
      consecutive_empty_blocks: consecutiveEmpty
    };
  }
  // ─────────── Sync: export, dry-run fork choice, reorg ───────────
  blockRow(height) {
    const r = queryOne(
      this.sql,
      `SELECT height, hash, prev_hash, header, ts, cumulative_work, action_count FROM blocks WHERE height = ?1`,
      height
    );
    if (!r) return null;
    return {
      height: Number(r.height),
      hash: toBytes(r.hash),
      prev_hash: toBytes(r.prev_hash),
      header: toBytes(r.header),
      ts: Number(r.ts),
      cumulative_work: cumulativeFromBytes(r.cumulative_work),
      action_count: Number(r.action_count)
    };
  }
  /**
   * Reconstructed chain state after block `height` (0 = genesis): the pre-state encoded in
   * block `height+1`'s canonical header, or the live meta when `height` is the tip.
   */
  stateAt(height, meta) {
    const genesisTarget = BigInt(this.env.LIGHT_POW_GENESIS_TARGET ?? GENESIS_TARGET_U64.toString());
    if (height === meta.tip_height) {
      let target = genesisTarget;
      if (meta.tip_height > 0) {
        const tipRow = this.blockRow(meta.tip_height);
        if (!tipRow) throw new LecError("E-1102", `state@${height}: tip block missing`);
        target = decodeLightPowHeader(tipRow.header).target;
      }
      return {
        hash: meta.tip_hash,
        prevHash: meta.tip_prev_hash,
        timestamp: meta.tip_timestamp,
        note_root: meta.note_root,
        nullifier_root: meta.nullifier_root,
        value_pools_root: meta.value_pools_root,
        turnstile_root: meta.turnstile_root,
        validator_set_root: meta.validator_set_root,
        note_tree_size: meta.note_tree_size,
        nullifier_tree_size: meta.nullifier_tree_size,
        fee_step: meta.fee_step,
        cumulative_work: meta.cumulative_work,
        target
      };
    }
    const nextRow = this.blockRow(height + 1);
    if (!nextRow) throw new LecError("E-1102", `state@${height}: block ${height + 1} missing`);
    const pre = decodeLightPowHeader(nextRow.header);
    if (height === 0) {
      return {
        hash: meta.genesis_hash,
        prevHash: "00".repeat(32),
        timestamp: 0,
        note_root: toHex(pre.noteRoot),
        nullifier_root: toHex(pre.nullifierRoot),
        value_pools_root: toHex(pre.valuePoolsRoot),
        turnstile_root: toHex(pre.turnstileRoot),
        validator_set_root: toHex(pre.validatorSetRoot),
        note_tree_size: Number(pre.noteTreeSize),
        nullifier_tree_size: Number(pre.nullifierTreeSize),
        fee_step: Number(pre.feeStep),
        cumulative_work: "0",
        target: genesisTarget
      };
    }
    const row = this.blockRow(height);
    if (!row) throw new LecError("E-1102", `state@${height}: block ${height} missing`);
    return {
      hash: toHex(row.hash),
      prevHash: toHex(row.prev_hash),
      timestamp: row.ts,
      note_root: toHex(pre.noteRoot),
      nullifier_root: toHex(pre.nullifierRoot),
      value_pools_root: toHex(pre.valuePoolsRoot),
      turnstile_root: toHex(pre.turnstileRoot),
      validator_set_root: toHex(pre.validatorSetRoot),
      note_tree_size: Number(pre.noteTreeSize),
      nullifier_tree_size: Number(pre.nullifierTreeSize),
      fee_step: Number(pre.feeStep),
      cumulative_work: row.cumulative_work,
      target: decodeLightPowHeader(row.header).target
    };
  }
  /** Export the canonical chain (heights 1..tip) with canonical headers + bundles for peer sync. */
  getSyncBlocks() {
    const rows = queryAll(
      this.sql,
      `SELECT height, hash, prev_hash, header, ts, cumulative_work FROM blocks ORDER BY height ASC`
    );
    const out = [];
    for (const r of rows) {
      const height = Number(r.height);
      const bundles = queryAll(
        this.sql,
        `SELECT payload FROM archive_outbox WHERE kind LIKE 'block:%' AND ref_id = ?1 ORDER BY kind ASC`,
        String(height)
      );
      out.push({
        height,
        hash: toHex(toBytes(r.hash)),
        prev_hash: toHex(toBytes(r.prev_hash)),
        timestamp: Number(r.ts),
        cumulative_work: cumulativeFromBytes(r.cumulative_work),
        header_hex: toHex(toBytes(r.header)),
        bundles: bundles.map((b) => ({ bytes_hex: toHex(toBytes(b.payload)) }))
      });
    }
    return out;
  }
  /** List orphaned blocks kept for audit (newest first). */
  listOrphanBlocks(limit = 100) {
    const rows = queryAll(
      this.sql,
      `SELECT hash, height, prev_hash, ts, cumulative_work, orphaned_at, reason FROM orphan_blocks ORDER BY orphaned_at DESC, height DESC LIMIT ?1`,
      Math.max(1, Math.min(1e3, Math.floor(limit)))
    );
    return rows.map((r) => ({
      hash: toHex(toBytes(r.hash)),
      height: Number(r.height),
      prev_hash: toHex(toBytes(r.prev_hash)),
      ts: Number(r.ts),
      cumulative_work: String(r.cumulative_work),
      orphaned_at: Number(r.orphaned_at),
      reason: String(r.reason)
    }));
  }
  /**
   * Converge this node to a peer's branch (`height 1..branchTip`, full canonical chain).
   *
   *  1. whole branch is re-verified (canonical header / PoW / LWMA / timestamp / shape / nullifiers)
   *     against a dry-run simulation that starts at the common ancestor with the local chain;
   *  2. **sticky finalized**: a branch that forks below `meta.finalized_height` is HARD-REJECTED
   *     (`E-1105 FINALIZED_REORG_REJECTED`) before any state change;
   *  3. fork choice: `chooseForkTip` on `cumulative_work` (heaviest wins; equal work breaks
   *     deterministically on the lexicographically smaller block hash);
   *  4. on a winning branch: local blocks above the fork go to `orphan_blocks` (never silently
   *     deleted), their bundles are returned to `pending_txs` + `pending_nullifiers`, their
   *     nullifiers are freed, then the branch suffix is admitted through `admitBlock`.
   */
  syncBranch(branch, nowSec) {
    const now = nowSec ?? this.nowSec();
    const meta = this.readMeta();
    const mkNoop = (forkHeight2, chosen2, reason) => ({
      ok: true,
      action: "noop",
      chosen: chosen2,
      forkHeight: forkHeight2,
      previousHeight: meta.tip_height,
      previousHash: meta.tip_hash,
      height: meta.tip_height,
      hash: meta.tip_hash,
      cumulativeWork: meta.cumulative_work,
      appliedBlocks: 0,
      orphanedBlocks: 0,
      orphanedTipHashes: [],
      requeuedTxs: 0,
      reason
    });
    if (!Array.isArray(branch) || branch.length === 0) return mkNoop(meta.tip_height, "local", "empty branch");
    if (branch.length > MAX_SYNC_BRANCH_BLOCKS) {
      throw new LecError(
        "E-1106",
        `SYNC_BRANCH: branch too large (${branch.length} blocks > ${MAX_SYNC_BRANCH_BLOCKS})`
      );
    }
    const domain = { genesisHash: meta.genesis_hash, chainId: meta.chain_id };
    const branchHeaders = [];
    const branchBytes = [];
    const branchHashes = [];
    let totalBundleHexChars = 0;
    for (let i = 0; i < branch.length; i++) {
      const item = branch[i];
      const rawBundles = item.bundles ?? [];
      if (!Array.isArray(rawBundles) || rawBundles.length > MAX_BUNDLES_PER_BLOCK) {
        throw new LecError(
          "E-1112",
          `SYNC_BRANCH: branch block ${i + 1} carries ${Array.isArray(rawBundles) ? rawBundles.length : "invalid"} bundles > ${MAX_BUNDLES_PER_BLOCK}`
        );
      }
      for (const b of rawBundles) {
        if (typeof b?.bytes_hex !== "string") {
          throw new LecError("E-1103", `SYNC_BRANCH: branch block ${i + 1} bundle without bytes_hex`);
        }
        totalBundleHexChars += b.bytes_hex.length;
        if (totalBundleHexChars > MAX_SYNC_BRANCH_BUNDLE_BYTES * 2) {
          throw new LecError(
            "E-1106",
            `SYNC_BRANCH: total branch bundle bytes exceed ${MAX_SYNC_BRANCH_BUNDLE_BYTES} B`
          );
        }
      }
      const raw = fromHex(item.header_hex ?? "");
      if (raw.length !== CLOUD_HEADER_BYTES) {
        throw new LecError("E-1103", `CANONICAL_HEADER: branch block ${i + 1} header must be ${CLOUD_HEADER_BYTES} B, got ${raw.length}`);
      }
      const h = decodeLightPowHeader(raw);
      if (h.height !== BigInt(i + 1)) {
        throw new LecError("E-1105", `BAD_PARENT: branch block at index ${i} has height ${h.height.toString()} != ${i + 1}`);
      }
      const expectedPrev = i === 0 ? meta.genesis_hash.toLowerCase() : branchHashes[i - 1];
      if (toHex(h.prevHash) !== expectedPrev) {
        throw new LecError(
          "E-1105",
          i === 0 ? "GENESIS_MISMATCH: branch block 1 prev_hash does not match this node genesis_hash" : `BAD_PARENT: branch block ${i + 1} prev_hash does not chain to block ${i}`
        );
      }
      const pow = verifyLightPow(h, raw, domain);
      branchHeaders.push(h);
      branchBytes.push(raw);
      branchHashes.push(pow.powHashHex);
    }
    const localRows = queryAll(
      this.sql,
      `SELECT height, hash FROM blocks ORDER BY height ASC`
    );
    const localHashes = /* @__PURE__ */ new Map();
    for (const r of localRows) localHashes.set(Number(r.height), toHex(toBytes(r.hash)));
    let forkHeight = 0;
    const maxCommon = Math.min(meta.tip_height, branch.length);
    for (let h = 1; h <= maxCommon; h++) {
      if (localHashes.get(h) === branchHashes[h - 1]) forkHeight = h;
      else break;
    }
    const finalizedH = meta.finalized_height;
    if (finalizedH > 0) {
      if (branch.length < finalizedH) {
        throw new LecError(
          "E-1105",
          `FINALIZED_REORG_REJECTED: branch height ${branch.length} is below finalized height ${finalizedH}`
        );
      }
      const atFinalized = branchHashes[finalizedH - 1];
      if (atFinalized !== meta.finalized_hash.toLowerCase()) {
        throw new LecError(
          "E-1105",
          `FINALIZED_REORG_REJECTED: branch block ${finalizedH} ${atFinalized.slice(0, 16)}\u2026 != finalized checkpoint ${meta.finalized_hash.slice(0, 16)}\u2026 (fork at ${forkHeight} < finalized ${finalizedH})`
        );
      }
    }
    const st = this.stateAt(forkHeight, meta);
    let simMeta = {
      ...meta,
      tip_height: forkHeight,
      tip_hash: st.hash,
      tip_prev_hash: st.prevHash,
      tip_timestamp: st.timestamp,
      note_root: st.note_root,
      nullifier_root: st.nullifier_root,
      value_pools_root: st.value_pools_root,
      turnstile_root: st.turnstile_root,
      validator_set_root: st.validator_set_root,
      note_tree_size: st.note_tree_size,
      nullifier_tree_size: st.nullifier_tree_size,
      fee_step: st.fee_step,
      cumulative_work: st.cumulative_work,
      epoch: Math.floor(forkHeight / EPOCH_BLOCKS)
    };
    const forkMeta = { ...simMeta };
    let simTarget = st.target;
    const winRows = queryAll(
      this.sql,
      `SELECT height, ts FROM blocks WHERE height <= ?1 ORDER BY height DESC LIMIT ?2`,
      forkHeight,
      LWMA1_N + 1
    ).slice().reverse();
    const simTimestamps = winRows.map((r) => BigInt(r.ts));
    const forkNullifiers = /* @__PURE__ */ new Set();
    for (const r of queryAll(this.sql, `SELECT nf FROM nullifiers WHERE height <= ?1`, forkHeight)) {
      forkNullifiers.add(toHex(toBytes(r.nf)));
    }
    const orphanedAsc = [];
    for (let h = forkHeight + 1; h <= meta.tip_height; h++) orphanedAsc.push(h);
    const orphanBundles = /* @__PURE__ */ new Map();
    for (const h of orphanedAsc) {
      const rows = queryAll(
        this.sql,
        `SELECT payload FROM archive_outbox WHERE kind LIKE 'block:%' AND ref_id = ?1 ORDER BY kind ASC`,
        String(h)
      );
      if (rows.length > 0) orphanBundles.set(h, rows.map((r) => toBytes(r.payload)));
    }
    const pendingPool = [];
    for (const r of queryAll(
      this.sql,
      `SELECT txid, payload FROM pending_txs WHERE verified = 1`
    )) {
      try {
        const b = parseBundle(toBytes(r.payload));
        const nfs = b.nullifiers.map((nf) => toHex(nf));
        if (!nfs.some((n) => forkNullifiers.has(n))) {
          pendingPool.push({ txid: toHex(toBytes(r.txid)), nfs });
        }
      } catch {
      }
    }
    for (const h of orphanedAsc) {
      for (const bytes of orphanBundles.get(h) ?? []) {
        try {
          const b = parseBundle(bytes);
          const txid = toHex(computeTxid(b));
          const nfs = b.nullifiers.map((nf) => toHex(nf));
          if (nfs.some((n) => forkNullifiers.has(n))) continue;
          if (!pendingPool.some((e) => e.txid === txid)) pendingPool.push({ txid, nfs });
        } catch {
        }
      }
    }
    const spentSuffix = /* @__PURE__ */ new Set();
    const plan = [];
    const lastNonEmptyRow = queryOne(
      this.sql,
      `SELECT MAX(height) AS h FROM blocks WHERE action_count > 0 AND height <= ?1`,
      forkHeight
    );
    let streak = Math.max(0, forkHeight - Number(lastNonEmptyRow?.h ?? 0));
    for (let i = forkHeight + 1; i <= branch.length; i++) {
      const item = branch[i - 1];
      const h = branchHeaders[i - 1];
      const raw = branchBytes[i - 1];
      const hashHex = branchHashes[i - 1];
      const prevHashHex = toHex(h.prevHash);
      if (prevHashHex !== simMeta.tip_hash.toLowerCase()) {
        throw new LecError("E-1105", `BAD_PARENT: branch block ${i} prev_hash does not match simulated parent ${simMeta.tip_hash.slice(0, 16)}\u2026`);
      }
      if (h.networkId !== simMeta.network_id) {
        throw new LecError("E-1110", `POW_INVALID: branch block ${i} network_id ${h.networkId} != chain ${simMeta.network_id}`);
      }
      if (h.circuitVersion !== simMeta.circuit_version) {
        throw new LecError("E-1109", `CIRCUIT_VERSION_MISMATCH: branch block ${i} circuit_version != active ${simMeta.circuit_version}`);
      }
      const rootsMatch = toHex(h.noteRoot) === simMeta.note_root.toLowerCase() && toHex(h.nullifierRoot) === simMeta.nullifier_root.toLowerCase() && toHex(h.valuePoolsRoot) === simMeta.value_pools_root.toLowerCase() && toHex(h.turnstileRoot) === simMeta.turnstile_root.toLowerCase() && toHex(h.validatorSetRoot) === simMeta.validator_set_root.toLowerCase() && h.noteTreeSize === BigInt(simMeta.note_tree_size) && h.nullifierTreeSize === BigInt(simMeta.nullifier_tree_size) && h.feeStep === BigInt(simMeta.fee_step);
      if (!rootsMatch) {
        throw new LecError("E-1105", `BAD_PARENT: branch block ${i} header state commitment does not match the simulated parent state`);
      }
      const expectedTarget = lwma1NextTarget(simTarget, simTimestamps);
      if (h.target !== expectedTarget) {
        throw new LecError(
          "E-1110",
          `POW_INVALID: branch block ${i} target ${h.target.toString()} != LWMA expected_target ${expectedTarget.toString()}`
        );
      }
      validateBlockTimestamp({
        timestamp: h.timestamp,
        parentTimestamp: BigInt(simMeta.tip_timestamp),
        recentTimestampsAsc: simTimestamps,
        nowSec: now
      });
      const bundles = (item.bundles ?? []).map((b) => {
        if (typeof b.bytes_hex !== "string") throw new LecError("E-1103", `SYNC_BRANCH: branch block ${i} bundle without bytes_hex`);
        return fromHex(b.bytes_hex);
      });
      if (bundles.length > MAX_BUNDLES_PER_BLOCK) {
        throw new LecError("E-1112", `branch block ${i} carries ${bundles.length} bundles > ${MAX_BUNDLES_PER_BLOCK}`);
      }
      const parsed = bundles.map((b) => parseBundle(b));
      for (const p of parsed) {
        if (p.circuitVersion !== simMeta.circuit_version) {
          throw new LecError("E-1109", `CIRCUIT_VERSION_MISMATCH: branch block ${i} bundle circuit_version ${p.circuitVersion} != active ${simMeta.circuit_version}`);
        }
      }
      const actionWeight = assertBlockShape(parsed);
      const seenNf = /* @__PURE__ */ new Set();
      for (const p of parsed) {
        for (const nf of p.nullifiers) {
          const hex = toHex(nf);
          if (seenNf.has(hex)) throw new LecError("E-1104", `NULLIFIER_SPENT: duplicate nullifier inside branch block ${i}`);
          if (forkNullifiers.has(hex) || spentSuffix.has(hex)) {
            throw new LecError("E-1104", `NULLIFIER_SPENT: branch block ${i} spends a nullifier already spent on the surviving chain`);
          }
          seenNf.add(hex);
        }
      }
      const verifiedPending = pendingPool.filter((e) => !e.nfs.some((n) => forkNullifiers.has(n) || spentSuffix.has(n))).length;
      assertEmptyBlockAllowed({
        bundleCount: parsed.length,
        consecutiveEmptyBlocks: streak,
        verifiedPendingTxs: verifiedPending
      });
      let nextMeta = { ...simMeta };
      const epoch = Math.floor(i / EPOCH_BLOCKS);
      const isBoundary = i % EPOCH_BLOCKS === 0;
      const qc = item.qc ?? null;
      const transition = item.transition ?? null;
      let qcValidated = false;
      if (transition) {
        if (!qc) throw new LecError("E-1103", "QC_INVALID: transition requires a bootstrap 5/7 QC");
        nextMeta = applyValidatorSetTransition(nextMeta, transition, qc, { nowSec: now });
        qcValidated = true;
      }
      if (nextMeta.qc_phase === "bootstrap_5_7" && epoch >= nextMeta.bootstrap_epoch_end) {
        const win = evaluateBootstrapWindow(nextMeta, epoch);
        if (win.extended) nextMeta.bootstrap_epoch_end = win.endEpoch;
      }
      let finalized = false;
      if (qc && !qcValidated) {
        const qcCheck = validateQcForMeta(qc, nextMeta);
        if (!qcCheck.ok) {
          throw new LecError("E-1103", `QC_INVALID: ${qcCheck.reason ?? "quorum not met"} (${qcCheck.count}/${qcCheck.required})`);
        }
        qcValidated = true;
      }
      if (qc && qcValidated) {
        if (qc.checkpoint_hash.toLowerCase() !== hashHex) {
          throw new LecError("E-1103", "QC_INVALID: QC checkpoint_hash must equal block hash");
        }
        if (isBoundary) finalized = true;
      }
      const nullCount = parsed.reduce((acc, p) => acc + p.nullifiers.length, 0);
      const cumulative = (BigInt(simMeta.cumulative_work || "0") + workForTarget(h.target)).toString(10);
      nextMeta.tip_height = i;
      nextMeta.tip_hash = hashHex;
      nextMeta.tip_prev_hash = prevHashHex;
      nextMeta.tip_timestamp = Number(h.timestamp);
      nextMeta.epoch = epoch;
      nextMeta.note_tree_size = simMeta.note_tree_size + actionWeight;
      nextMeta.nullifier_tree_size = simMeta.nullifier_tree_size + nullCount;
      nextMeta.nullifier_root = toHex(sha256(utf8Encode(`${simMeta.nullifier_root}:${actionWeight}`)));
      nextMeta.cumulative_work = cumulative;
      if (finalized && qc) {
        nextMeta.finalized_height = i;
        nextMeta.finalized_hash = hashHex;
        nextMeta.finalized_epoch = epoch;
      }
      for (const nf of seenNf) spentSuffix.add(nf);
      if (parsed.length > 0) streak = 0;
      else streak += 1;
      simMeta = nextMeta;
      simTarget = h.target;
      simTimestamps.push(h.timestamp);
      plan.push({ height: i, header: h, bytes: raw, hashHex, bundles, qc, transition });
    }
    const localTip = {
      hash: meta.tip_hash.toLowerCase(),
      height: meta.tip_height,
      cumulativeWork: BigInt(meta.cumulative_work || "0"),
      stickyFinalized: true
    };
    const branchTip = {
      hash: simMeta.tip_hash.toLowerCase(),
      height: branch.length,
      cumulativeWork: BigInt(simMeta.cumulative_work || "0"),
      stickyFinalized: true
    };
    const chosen = chooseForkTip([localTip, branchTip]);
    if (branchTip.hash === localTip.hash && branchTip.height === localTip.height) {
      return mkNoop(forkHeight, "local", "branch tip identical to local tip");
    }
    if (chosen !== branchTip) {
      return mkNoop(
        forkHeight,
        "local",
        `local tip wins fork choice (work ${localTip.cumulativeWork.toString()} >= branch ${branchTip.cumulativeWork.toString()}; equal work breaks on lower hash)`
      );
    }
    const previousHeight = meta.tip_height;
    const previousHash = meta.tip_hash;
    const orphanedTipHashes = [];
    let requeuedTxs = 0;
    this.ctx.storage.transactionSync(() => {
      for (const h of orphanedAsc) {
        const row = this.blockRow(h);
        if (!row) continue;
        const hashHex = toHex(row.hash);
        orphanedTipHashes.push(hashHex);
        this.sql.exec(
          `INSERT INTO orphan_blocks (hash, height, prev_hash, header, ts, cumulative_work, orphaned_at, reason)
           VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8) ON CONFLICT(hash) DO NOTHING`,
          toBlob(row.hash),
          h,
          toBlob(row.prev_hash),
          toBlob(row.header),
          row.ts,
          row.cumulative_work,
          now,
          `REORG: branch tip ${branchTip.hash.slice(0, 16)}\u2026 (work ${branchTip.cumulativeWork.toString()}) beats local tip ${localTip.hash.slice(0, 16)}\u2026 (work ${localTip.cumulativeWork.toString()})`
        );
        for (const bytes of orphanBundles.get(h) ?? []) {
          let b;
          try {
            b = parseBundle(bytes);
          } catch {
            continue;
          }
          const nfs = b.nullifiers;
          if (nfs.some((nf) => forkNullifiers.has(toHex(nf)) || spentSuffix.has(toHex(nf)))) continue;
          const txidBytes = computeTxid(b);
          const txidHex = toHex(txidBytes);
          const already = queryOne(this.sql, `SELECT txid FROM pending_txs WHERE txid = ?1`, toBlob(txidBytes));
          this.sql.exec(
            `INSERT INTO pending_txs (txid, wtxid, received_at, fee_lem, payload, verified) VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(txid) DO UPDATE SET received_at = excluded.received_at, verified = MAX(verified, excluded.verified)`,
            toBlob(txidBytes),
            toBlob(sha256(bytes)),
            now,
            0,
            toBlob(bytes),
            1
          );
          for (const nf of nfs) {
            this.sql.exec(
              `INSERT INTO pending_nullifiers (nf, txid, expires_at) VALUES (?1, ?2, ?3)
               ON CONFLICT(nf) DO UPDATE SET txid = excluded.txid, expires_at = excluded.expires_at`,
              toBlob(nf),
              toBlob(txidBytes),
              now + 3600
            );
          }
          if (!already) requeuedTxs += 1;
          this.dataWrites += 1 + nfs.length;
          void txidHex;
        }
        this.sql.exec(`DELETE FROM archive_outbox WHERE kind LIKE 'block:%' AND ref_id = ?1`, String(h));
        this.sql.exec(`DELETE FROM nullifiers WHERE height = ?1`, h);
        this.sql.exec(`DELETE FROM blocks WHERE height = ?1`, h);
        this.dataWrites += 4;
      }
      this.sql.exec(`DELETE FROM epoch_finality WHERE checkpoint_height > ?1`, forkHeight);
      this.replaceMeta(forkMeta);
    });
    let appliedBlocks = 0;
    for (const p of plan) {
      const candidate = {
        height: p.height,
        hash: p.hashHex,
        prevHash: toHex(p.header.prevHash),
        timestamp: Number(p.header.timestamp),
        target: (p.header.target << 192n).toString(),
        nonce: p.header.nonce.toString(),
        header: p.bytes,
        bundles: p.bundles.map((bytes) => ({ bytes, proofVerified: true })),
        qc: p.qc,
        transition: p.transition
      };
      this.admitBlock(candidate, now);
      appliedBlocks += 1;
    }
    const spentPending = queryAll(
      this.sql,
      `SELECT DISTINCT txid FROM pending_nullifiers WHERE nf IN (SELECT nf FROM nullifiers)`
    );
    for (const r of spentPending) {
      const txidBlob = toBlob(toBytes(r.txid));
      this.sql.exec(`DELETE FROM pending_txs WHERE txid = ?1`, txidBlob);
      this.sql.exec(`DELETE FROM pending_nullifiers WHERE txid = ?1`, txidBlob);
    }
    this.sql.exec(`DELETE FROM pending_nullifiers WHERE nf IN (SELECT nf FROM nullifiers)`);
    const after = this.readMeta();
    return {
      ok: true,
      action: orphanedAsc.length > 0 ? "reorged" : "extended",
      chosen: "branch",
      forkHeight,
      previousHeight,
      previousHash,
      height: after.tip_height,
      hash: after.tip_hash,
      cumulativeWork: after.cumulative_work,
      appliedBlocks,
      orphanedBlocks: orphanedAsc.length,
      orphanedTipHashes,
      requeuedTxs,
      reason: null
    };
  }
  // ─────────── Read views for the explorer: compact / header / value-pools ───────────
  getCompactPage(start, count) {
    const m = this.readMeta();
    const from = Math.max(0, Math.floor(start));
    const lim = Math.min(Math.max(1, Math.floor(count)), 64);
    const end = Math.min(m.tip_height, from + lim - 1);
    const blocks = [];
    for (let h = from; h <= end; h++) {
      if (h === 0) {
        const st = this.stateAt(0, m);
        blocks.push({
          height: 0,
          hash: m.genesis_hash,
          prev_hash: "00".repeat(32),
          timestamp: 0,
          finality: "FINALIZED_QC",
          finality_state: "FINALIZED_QC",
          metadata: {
            note_tree_size: st.note_tree_size,
            nullifier_tree_size: st.nullifier_tree_size,
            note_root: st.note_root,
            nullifier_root: st.nullifier_root,
            value_pools_root: st.value_pools_root,
            turnstile_root: st.turnstile_root,
            validator_set_root: st.validator_set_root
          },
          txs: []
        });
        continue;
      }
      const row = this.blockRow(h);
      if (!row) continue;
      const post = this.stateAt(h, m);
      const finality = h <= m.finalized_height ? "FINALIZED_QC" : "POW_UNFINALIZED";
      const txs = [];
      const bundleRows = queryAll(
        this.sql,
        `SELECT payload FROM archive_outbox WHERE kind LIKE 'block:%' AND ref_id = ?1 ORDER BY kind ASC`,
        String(h)
      );
      for (const br of bundleRows) {
        try {
          const b = parseBundle(toBytes(br.payload));
          txs.push({
            txid: toHex(computeTxid(b)),
            wtxid: toHex(sha256(b.raw)),
            fee_lem: 0,
            action_slots: b.kind,
            actions: b.actions.map((a) => ({
              cmx: toHex(a.slice(0, 32)),
              nullifier: toHex(a.slice(32, 64)),
              ephemeral_key: toHex(a.slice(128, 160)),
              view_tag: a[160]
            }))
          });
        } catch {
        }
      }
      blocks.push({
        height: h,
        hash: toHex(row.hash),
        prev_hash: toHex(row.prev_hash),
        timestamp: row.ts,
        finality,
        finality_state: finality,
        metadata: {
          note_tree_size: post.note_tree_size,
          nullifier_tree_size: post.nullifier_tree_size,
          note_root: post.note_root,
          nullifier_root: post.nullifier_root,
          value_pools_root: post.value_pools_root,
          turnstile_root: post.turnstile_root,
          validator_set_root: post.validator_set_root
        },
        txs
      });
    }
    return {
      snapshot: {
        height: m.tip_height,
        hash: m.tip_hash,
        tree_size: m.note_tree_size,
        checkpoint_epoch: m.finalized_epoch,
        provenance: "state"
      },
      start: from,
      count: blocks.length,
      blocks
    };
  }
  getHeaderView(height) {
    const m = this.readMeta();
    if (!Number.isSafeInteger(height) || height < 0 || height > m.tip_height) return null;
    if (height === 0) {
      const st = this.stateAt(0, m);
      return {
        snapshot: { height: m.tip_height, hash: m.tip_hash, tree_size: m.note_tree_size, checkpoint_epoch: m.finalized_epoch, provenance: "state" },
        height: 0,
        hash: m.genesis_hash,
        prev_hash: "00".repeat(32),
        timestamp: 0,
        epoch: 0,
        note_root: st.note_root,
        nullifier_root: st.nullifier_root,
        value_pools_root: st.value_pools_root,
        turnstile_root: st.turnstile_root,
        validator_set_root: st.validator_set_root,
        note_tree_size: st.note_tree_size,
        nullifier_tree_size: st.nullifier_tree_size,
        finalized_epoch: m.finalized_epoch,
        finalized_hash: m.finalized_hash,
        finality_state: "FINALIZED_QC",
        provenance: "state",
        cumulative_work: "0"
      };
    }
    const row = this.blockRow(height);
    if (!row) return null;
    const h = decodeLightPowHeader(row.header);
    const post = this.stateAt(height, m);
    const finality = height <= m.finalized_height ? "FINALIZED_QC" : "POW_UNFINALIZED";
    return {
      snapshot: { height: m.tip_height, hash: m.tip_hash, tree_size: m.note_tree_size, checkpoint_epoch: m.finalized_epoch, provenance: "state" },
      height,
      hash: toHex(row.hash),
      prev_hash: toHex(row.prev_hash),
      timestamp: row.ts,
      epoch: Math.floor(height / EPOCH_BLOCKS),
      note_root: post.note_root,
      nullifier_root: post.nullifier_root,
      value_pools_root: post.value_pools_root,
      turnstile_root: post.turnstile_root,
      validator_set_root: post.validator_set_root,
      note_tree_size: post.note_tree_size,
      nullifier_tree_size: post.nullifier_tree_size,
      finalized_epoch: m.finalized_epoch,
      finalized_hash: m.finalized_hash,
      finality_state: finality,
      provenance: "state",
      cumulative_work: row.cumulative_work,
      target: h.target.toString(),
      nonce: h.nonce.toString()
    };
  }
  getValuePoolsView() {
    const m = this.readMeta();
    const vp = deriveValuePools(m.tip_height, m.bootstrap_epoch_end * EPOCH_BLOCKS);
    return {
      snapshot: { height: m.tip_height, hash: m.tip_hash, tree_size: m.note_tree_size, checkpoint_epoch: m.finalized_epoch, provenance: "state" },
      transparent_supply: vp.transparent_supply,
      shielded_pool_supply: vp.shielded_pool_supply,
      lockbox_supply: vp.lockbox_supply,
      total_supply: vp.total_supply,
      cumulative_issuance: vp.cumulative_issuance,
      cumulative_fees: vp.cumulative_fees,
      turnstile_root: m.turnstile_root,
      value_pools_root: m.value_pools_root,
      height: m.tip_height,
      epoch: m.epoch
    };
  }
  getFeeScheduleView() {
    const m = this.readMeta();
    return {
      snapshot: { height: m.tip_height, hash: m.tip_hash, tree_size: m.note_tree_size, checkpoint_epoch: m.finalized_epoch, provenance: "state" },
      step: m.fee_step,
      marginal_fee_lem: m.marginal_fee_lem,
      blocks_in_interval: m.blocks_in_interval
    };
  }
  /**
   * Wave 5: `/v1/subtrees` page for wallet Subtree Grafting (`VERIFY_EVERY=16`).
   * Reads only the persisted `subtree_roots` table — an empty tree (tree_size 0)
   * honestly returns `entries: []`, never invented roots. `start`/`count` are
   * clamped to [0, ∞) / [1, 64].
   */
  getSubtreesPage(poolId, start, count) {
    const m = this.readMeta();
    const pool = Number.isSafeInteger(poolId) && poolId >= 0 ? poolId : 1;
    const from = Number.isSafeInteger(start) && start >= 0 ? start : 0;
    const lim = Number.isSafeInteger(count) ? Math.min(Math.max(1, count), 64) : 4;
    const rows = queryAll(
      this.sql,
      `SELECT pool_id, subtree_index, root, completing_height, completing_hash, leaf_count FROM subtree_roots
       WHERE pool_id = ?1 AND subtree_index >= ?2 AND subtree_index < ?3 ORDER BY subtree_index ASC LIMIT ?4`,
      pool,
      from,
      from + lim,
      lim
    );
    const entries = rows.map((r) => ({
      pool_id: Number(r.pool_id),
      subtree_index: Number(r.subtree_index),
      root: toHex(toBytes(r.root)),
      completing_height: Number(r.completing_height),
      completing_hash: toHex(toBytes(r.completing_hash)),
      leaf_count: Number(r.leaf_count)
    }));
    return {
      snapshot: {
        height: m.tip_height,
        hash: m.tip_hash,
        tree_size: m.note_tree_size,
        checkpoint_epoch: m.finalized_epoch,
        provenance: "state"
      },
      pool_id: pool,
      start: from,
      count: entries.length,
      entries
    };
  }
  medianTimePast11() {
    const rows = queryAll(this.sql, `SELECT ts FROM blocks ORDER BY height DESC LIMIT 11`);
    if (rows.length === 0) return 0;
    const sorted = rows.map((r) => Number(r.ts)).sort((a, b) => a - b);
    return sorted[Math.floor((sorted.length - 1) / 2)] ?? 0;
  }
  // ─────────── Epoch finality ───────────
  finalizeEpoch(epoch, qc, checkpoint, nowSec) {
    const now = nowSec ?? this.nowSec();
    const meta = this.readMeta();
    const check = validateQcForMeta(qc, meta);
    if (!check.ok) throw new LecError("E-1103", `QC_INVALID: ${check.reason} (${check.count}/${check.required})`);
    if (qc.epoch !== epoch) throw new LecError("E-1103", "QC_INVALID: qc.epoch mismatch");
    if (!Number.isSafeInteger(epoch) || epoch < 0) throw new LecError("E-1103", "epoch must be a non-negative integer");
    if (!Number.isSafeInteger(checkpoint.height) || checkpoint.height < 0) {
      throw new LecError("E-1103", "QC_INVALID: checkpoint.height must be a non-negative integer");
    }
    if (!isHexOfLength(checkpoint.hash, 32)) throw new LecError("E-1103", "QC_INVALID: checkpoint.hash must be 32-byte hex");
    const checkpointHash = checkpoint.hash.toLowerCase();
    if (qc.checkpoint_hash.toLowerCase() !== checkpointHash) {
      throw new LecError("E-1103", "QC_INVALID: qc checkpoint_hash mismatch");
    }
    return this.ctx.storage.transactionSync(() => {
      if (meta.finalized_height > 0 && checkpoint.height === meta.finalized_height && checkpointHash !== meta.finalized_hash.toLowerCase()) {
        throw new LecError(
          "E-1103",
          `FINALITY_EQUIVOCATION: height ${checkpoint.height} is already finalized as ${meta.finalized_hash.slice(0, 16)}\u2026 \u2014 conflicting hash ${checkpointHash.slice(0, 16)}\u2026 rejected`
        );
      }
      const existingEpoch = queryOne(
        this.sql,
        `SELECT checkpoint_height, checkpoint_hash FROM epoch_finality WHERE epoch = ?1`,
        epoch
      );
      if (existingEpoch) {
        const existingHash = toHex(toBytes(existingEpoch.checkpoint_hash));
        if (existingHash !== checkpointHash || Number(existingEpoch.checkpoint_height) !== checkpoint.height) {
          throw new LecError(
            "E-1103",
            `FINALITY_EQUIVOCATION: epoch ${epoch} already finalized at ${existingEpoch.checkpoint_height} ${existingHash.slice(0, 16)}\u2026 \u2014 conflicting checkpoint ${checkpoint.height} ${checkpointHash.slice(0, 16)}\u2026 rejected`
          );
        }
      }
      if (checkpoint.height > meta.tip_height) {
        throw new LecError(
          "E-1105",
          `STALE_ANCHOR_OR_BAD_PARENT: checkpoint height ${checkpoint.height} is above local tip ${meta.tip_height}`
        );
      }
      if (checkpoint.height === 0) {
        if (checkpointHash !== meta.genesis_hash.toLowerCase()) {
          throw new LecError("E-1105", "STALE_ANCHOR_OR_BAD_PARENT: height 0 checkpoint must be the genesis hash");
        }
      } else {
        const cpRow = this.blockRow(checkpoint.height);
        if (!cpRow || toHex(cpRow.hash) !== checkpointHash) {
          throw new LecError(
            "E-1105",
            `STALE_ANCHOR_OR_BAD_PARENT: checkpoint ${checkpoint.height} ${checkpointHash.slice(0, 16)}\u2026 is not on the canonical chain`
          );
        }
      }
      if (checkpoint.height < meta.finalized_height) {
        throw new LecError(
          "E-1105",
          `FINALITY_REGRESSION: checkpoint ${checkpoint.height} is below finalized height ${meta.finalized_height}`
        );
      }
      this.sql.exec(
        `INSERT INTO epoch_finality (epoch, checkpoint_height, checkpoint_hash, roots, qc_bitmap, qc_sig, qc_phase, finalized_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8) ON CONFLICT(epoch) DO NOTHING`,
        epoch,
        checkpoint.height,
        toBlob(fromHex(checkpointHash)),
        toBlob(sha256(utf8Encode(`${meta.note_root}:${meta.nullifier_root}`))),
        toBlob(fromHex(qc.signer_bitmap)),
        toBlob(fromHex(qc.aggregate_sig || "00")),
        qc.phase,
        now
      );
      const next = { ...meta };
      if (checkpoint.height >= meta.finalized_height) {
        next.finalized_height = checkpoint.height;
        next.finalized_hash = checkpointHash;
        next.finalized_epoch = epoch;
        this.writeMeta(next);
      }
      this.dataWrites += 2;
      return { ok: true, epoch, phase: qc.phase };
    });
  }
  // ─────────── Note bundles + archive outbox (P0-03) ───────────
  putNoteBundle(epoch, data, nowSec) {
    if (!Number.isSafeInteger(epoch) || epoch < 0) throw new LecError("E-1103", "epoch must be a non-negative integer");
    if (data.length > MAX_NOTE_BUNDLE_BYTES) throw new LecError("E-1106", `note bundle exceeds ${MAX_NOTE_BUNDLE_BYTES} B`);
    const lo = epoch * EPOCH_BLOCKS;
    const hi = lo + EPOCH_BLOCKS - 1;
    const digest = sha256(data);
    return this.ctx.storage.transactionSync(() => {
      const existing = queryOne(
        this.sql,
        `SELECT sha256 FROM note_bundles WHERE lo_height = ?1`,
        lo
      );
      if (existing) {
        const stored = toHex(toBytes(existing.sha256));
        if (stored !== toHex(digest)) {
          throw new ArchiveConflictError(`ARCHIVE_CONFLICT: note_bundle epoch ${epoch} exists with a different digest`, {
            key: `note_bundle:${lo}`,
            existingSha256: stored,
            existingByteLen: null
          });
        }
        return { ok: true, lo_height: lo, hi_height: hi, sha256: stored, byte_len: data.length };
      }
      this.sql.exec(
        `INSERT INTO note_bundles (lo_height, hi_height, data, sha256) VALUES (?1, ?2, ?3, ?4)`,
        lo,
        hi,
        toBlob(data),
        toBlob(digest)
      );
      this.sql.exec(
        `INSERT INTO archive_outbox (kind, ref_id, payload, sha256, byte_len, synced)
         VALUES ('note_bundle', ?1, ?2, ?3, ?4, 0) ON CONFLICT(kind, ref_id) DO NOTHING`,
        String(lo),
        toBlob(data),
        toBlob(digest),
        data.length
      );
      this.dataWrites += 2;
      return { ok: true, lo_height: lo, hi_height: hi, sha256: toHex(digest), byte_len: data.length };
    });
  }
  enqueueEpochOutbox(epoch, payload) {
    if (payload.length > MAX_NOTE_BUNDLE_BYTES) throw new LecError("E-1106", `outbox payload exceeds ${MAX_NOTE_BUNDLE_BYTES} B`);
    const digest = sha256(payload);
    this.sql.exec(
      `INSERT INTO archive_outbox (kind, ref_id, payload, sha256, byte_len, synced)
       VALUES ('epoch', ?1, ?2, ?3, ?4, 0) ON CONFLICT(kind, ref_id) DO NOTHING`,
      String(epoch),
      toBlob(payload),
      toBlob(digest),
      payload.length
    );
    const row = queryOne(
      this.sql,
      `SELECT seq, sha256, byte_len FROM archive_outbox WHERE kind = 'epoch' AND ref_id = ?1`,
      String(epoch)
    );
    return { seq: Number(row.seq), sha256: toHex(toBytes(row.sha256)), byte_len: Number(row.byte_len) };
  }
  outboxBackpressure() {
    const row = queryOne(
      this.sql,
      `SELECT COUNT(*) AS c, COALESCE(SUM(byte_len), 0) AS b FROM archive_outbox WHERE synced = 0`
    );
    const rows = Number(row?.c ?? 0);
    const bytes = Number(row?.b ?? 0);
    return { rows, bytes, blocked: rows > MAX_OUTBOX_ROWS_PENDING || bytes > MAX_OUTBOX_BYTES_PENDING };
  }
  haltSync(reason) {
    this.sql.exec(
      `UPDATE sync_state SET syncing = 0, lease_until = NULL, halted = 1, halt_reason = ?1 WHERE id = 1`,
      reason.slice(0, 512)
    );
  }
  /**
   * Apply the adapter read-back for an outbox row.
   *  - digest/length/predecessor mismatch ⇒ `ArchiveConflictError` (E-1113),
   *    `sync_state.halted = 1`, `synced` STAYS 0, nothing is pruned.
   *  - match ⇒ `synced = 1` and `last_ok_seq` advances (idempotent on repeat).
   */
  applyArchiveReadBack(kind, refId, readBack, inserted, rpcStatus) {
    return this.ctx.storage.transactionSync(() => {
      const row = queryOne(
        this.sql,
        `SELECT seq, sha256, byte_len, synced FROM archive_outbox WHERE kind = ?1 AND ref_id = ?2`,
        kind,
        refId
      );
      if (!row) {
        throw new ArchiveConflictError(`ARCHIVE_CONFLICT: no archive_outbox row for ${kind}:${refId}`);
      }
      const expected = {
        key: `${kind}:${refId}`,
        sha256: toHex(toBytes(row.sha256)),
        byte_len: Number(row.byte_len)
      };
      try {
        if (rpcStatus === "ARCHIVE_CONFLICT") {
          throw new ArchiveConflictError(`ARCHIVE_CONFLICT: remote archive reported digest conflict for ${expected.key}`, {
            key: expected.key,
            existingSha256: readBack?.sha256 ? normalizeHash(readBack.sha256) : null,
            existingByteLen: readBack?.byte_len !== null && readBack?.byte_len !== void 0 ? Number(readBack.byte_len) : null
          });
        }
        const receipt = verifyArchiveReadBack(expected, readBack, inserted);
        const alreadySynced = Number(row.synced) === 1;
        if (!alreadySynced) {
          this.sql.exec(
            `UPDATE archive_outbox SET synced = 1 WHERE kind = ?1 AND ref_id = ?2 AND synced = 0`,
            kind,
            refId
          );
          this.sql.exec(
            `UPDATE sync_state SET syncing = 0, lease_until = NULL, last_ok_seq = ?1, halted = 0, halt_reason = NULL WHERE id = 1`,
            Number(row.seq)
          );
          this.dataWrites += 2;
        }
        return {
          ok: true,
          synced: true,
          sha256: receipt.sha256,
          byte_len: receipt.byte_len,
          inserted: alreadySynced ? false : inserted
        };
      } catch (err) {
        if (err instanceof ArchiveConflictError) {
          this.haltSync(`ARCHIVE_CONFLICT ${expected.key}: ${err.message}`);
          this.dataWrites += 1;
        }
        throw err;
      }
    });
  }
  /**
   * Prune `note_bundles` that are older than `hi_height < minKeepHeight`
   * ONLY when their outbox row is `synced = 1` and sync is not halted.
   * Returns the number of deleted rows (`0` while `ARCHIVE_CONFLICT` halted).
   */
  pruneSyncedNoteBundles(minKeepHeight) {
    return this.ctx.storage.transactionSync(() => {
      const sync = this.syncState();
      if (sync.halted === 1) return 0;
      const rows = queryAll(
        this.sql,
        `SELECT nb.lo_height FROM note_bundles nb
         WHERE nb.hi_height < ?1
           AND EXISTS (
             SELECT 1 FROM archive_outbox o
             WHERE o.kind = 'note_bundle' AND o.ref_id = CAST(nb.lo_height AS TEXT) AND o.synced = 1
           )`,
        minKeepHeight
      );
      for (const r of rows) {
        this.sql.exec(`DELETE FROM note_bundles WHERE lo_height = ?1`, Number(r.lo_height));
      }
      if (rows.length > 0) this.dataWrites += rows.length;
      return rows.length;
    });
  }
  getBundleForHeight(height) {
    const row = queryOne(
      this.sql,
      `SELECT lo_height, hi_height, data, sha256 FROM note_bundles WHERE lo_height <= ?1 AND hi_height >= ?1 LIMIT 1`,
      height
    );
    if (!row) return null;
    const data = toBytes(row.data);
    return {
      height,
      epoch: Math.floor(Number(row.lo_height) / EPOCH_BLOCKS),
      lo_height: Number(row.lo_height),
      hi_height: Number(row.hi_height),
      sha256: toHex(toBytes(row.sha256)),
      byte_len: data.length,
      data_hex: toHex(data)
    };
  }
  getArchiveReceipt(epoch) {
    const sync = this.syncState();
    const row = queryOne(
      this.sql,
      `SELECT kind, ref_id, sha256, byte_len, synced FROM archive_outbox WHERE kind = 'epoch' AND ref_id = ?1`,
      String(epoch)
    ) ?? queryOne(
      this.sql,
      `SELECT kind, ref_id, sha256, byte_len, synced FROM archive_outbox WHERE kind = 'note_bundle' AND ref_id = ?1`,
      String(epoch * EPOCH_BLOCKS)
    );
    if (!row) return null;
    return {
      epoch,
      kind: row.kind,
      ref_id: row.ref_id,
      synced: Number(row.synced) === 1,
      sha256: toHex(toBytes(row.sha256)),
      byte_len: Number(row.byte_len),
      halted: sync.halted === 1,
      halt_reason: sync.halt_reason
    };
  }
  // ─────────── Peer cards ───────────
  async storePeerCard(card, nowSec) {
    const now = nowSec ?? this.nowSec();
    const meta = this.readMeta();
    const opts = this.peerValidationOptions(now, meta);
    const valid = await validatePeerCardWithSignature(card, opts);
    this.sql.exec(
      `INSERT INTO peer_cards (node_id, card, operator_id, valid_until, updated_at) VALUES (?1, ?2, ?3, ?4, ?5)
       ON CONFLICT(node_id) DO UPDATE SET card = excluded.card, operator_id = excluded.operator_id,
         valid_until = excluded.valid_until, updated_at = excluded.updated_at`,
      valid.node_id,
      JSON.stringify(valid),
      valid.operator_id,
      valid.valid_until,
      now
    );
    this.dataWrites++;
    return valid;
  }
  listPeerCards(nowSec) {
    const now = nowSec ?? this.nowSec();
    this.sql.exec(`DELETE FROM peer_cards WHERE valid_until < ?1`, now);
    const rows = queryAll(
      this.sql,
      `SELECT card FROM peer_cards WHERE valid_until >= ?1 ORDER BY valid_until DESC LIMIT ?2`,
      now,
      PEERS_MAX
    );
    const meta = this.readMeta();
    const opts = this.peerValidationOptions(now, meta);
    const cards = [];
    for (const r of rows) {
      try {
        cards.push(validatePeerCard(JSON.parse(r.card), opts));
      } catch {
      }
    }
    return cards;
  }
  peerValidationOptions(now, meta) {
    return {
      now,
      genesisHash: meta.genesis_hash,
      chainId: meta.chain_id,
      expectedNetworkId: meta.network_id,
      verifiedOperators: this.env.VERIFIED_OPERATORS ? this.env.VERIFIED_OPERATORS.split(",").map((s) => s.trim()).filter(Boolean) : void 0
    };
  }
  /**
   * Wave 5: live chain state needed by the edge to auto-sign this node's fresh
   * `PeerCard` on `GET /v1/peers` (never fabricated: read straight from chain_meta).
   */
  getPeerSigningState() {
    const m = this.readMeta();
    return {
      height: m.tip_height,
      finalized_height: m.finalized_height,
      finalized_hash: m.finalized_hash,
      head_hash: m.tip_hash,
      pvk_sha256: m.pvk_sha256,
      genesis_hash: m.genesis_hash,
      chain_id: m.chain_id,
      network_id: m.network_id,
      circuit_version: m.circuit_version,
      storage_backend: this.env.LEC_STORAGE ?? "do"
    };
  }
  // ─────────── Safe alarm handler ───────────
  async alarm() {
    const now = this.nowSec();
    await this.handleAlarm(now);
  }
  /**
   * One alarm tick per 60 s. Ring-fenced write budget = 8 per block
   * (`11,520/day`). Behavior:
   *  - `paused` quota ⇒ stop (cron resume re-arms after 00:00 UTC);
   *  - halted sync (`ARCHIVE_CONFLICT`) ⇒ never call the archive adapter,
   *    never prune, but keep the block alarm scheduled;
   *  - otherwise record 8 ring-fenced writes, opportunistically sync one
   *    unsynced outbox row through the adapter (fail-closed on conflict) and
   *    re-arm the single alarm for `now + 60`.
   */
  async handleAlarm(nowSec) {
    const ledger = this.leases.ledger(nowSec);
    if (ledger.state === "paused") {
      return { ran: false, archived: 0, reason: "QUOTA_PAUSED" };
    }
    const rec = this.leases.recordAlarmWrite(ALARM_WRITES_PER_BLOCK, nowSec);
    if (!rec.ok) {
      return { ran: false, archived: 0, reason: "RING_FENCE_EXHAUSTED" };
    }
    let archived = 0;
    const sync = this.syncState();
    if (sync.halted === 0 && this.adapter) {
      const row = queryOne(
        this.sql,
        `SELECT seq, kind, ref_id, payload, sha256, byte_len FROM archive_outbox WHERE synced = 0 ORDER BY seq ASC LIMIT 1`
      );
      if (row) {
        this.sql.exec(
          `UPDATE sync_state SET syncing = 1, lease_until = ?1 WHERE id = 1 AND syncing = 0 AND halted = 0`,
          nowSec + SYNC_LEASE_SECONDS
        );
        try {
          const payload = toBytes(row.payload);
          if (row.kind === "note_bundle") {
            const epoch = Math.floor(Number(row.ref_id) / EPOCH_BLOCKS);
            const lo = Number(row.ref_id);
            const meta = this.readMeta();
            const res = await this.adapter.putEpochBundle({
              epoch,
              height_from: lo,
              height_to: lo + EPOCH_BLOCKS - 1,
              payload,
              block_hash: meta.tip_hash,
              pvk_sha256: meta.pvk_sha256
            });
            const rb = queryOne(
              this.sql,
              `SELECT sha256, length(data) AS byte_len FROM note_bundles WHERE lo_height = ?1`,
              lo
            );
            this.applyArchiveReadBack(
              row.kind,
              row.ref_id,
              {
                sha256: rb ? toHex(toBytes(rb.sha256)) : res.sha256,
                byte_len: rb ? Number(rb.byte_len) : res.byte_len
              },
              res.inserted
            );
            archived = 1;
          } else if (row.kind === "epoch") {
            const epoch = Number(row.ref_id);
            const res = await this.adapter.putEpochBundle({
              epoch,
              height_from: epoch * EPOCH_BLOCKS,
              height_to: epoch * EPOCH_BLOCKS + EPOCH_BLOCKS - 1,
              payload,
              block_hash: this.readMeta().tip_hash,
              pvk_sha256: this.readMeta().pvk_sha256
            });
            this.applyArchiveReadBack(row.kind, row.ref_id, { sha256: res.sha256, byte_len: res.byte_len }, res.inserted);
            archived = 1;
          }
        } catch (err) {
          if (err instanceof ArchiveConflictError) {
            if (this.syncState().halted === 0) {
              this.haltSync(`ARCHIVE_CONFLICT ${row.kind}:${row.ref_id}: ${err.message}`);
              this.dataWrites += 1;
            }
            archived = 0;
          } else {
            this.sql.exec(`UPDATE sync_state SET syncing = 0, lease_until = NULL WHERE id = 1`);
          }
        }
      }
    }
    await this.ctx.storage.setAlarm((nowSec + 60) * 1e3);
    return { ran: true, archived, reason: sync.halted === 1 ? "SYNC_HALTED" : "OK" };
  }
  // ─────────── Internal RPC (Worker ↔ DO) ───────────
  async fetch(request) {
    const url = new URL(request.url);
    const path = url.pathname;
    try {
      if (request.method === "POST" && path === "/internal/quota/grant") {
        const body = await request.json();
        const now = body.nowSec ?? this.nowSec();
        const res = this.leases.grant(body.resource, body.quantum, now);
        return jsonResponse({
          granted: res.granted,
          reason: res.reason ?? null,
          quantum: res.granted ? res.quantum : 0,
          ledger: res.ledger,
          expires_at: res.granted ? now + 300 : null
        });
      }
      if (request.method === "GET" && path === "/internal/ledger") {
        const now = Number(url.searchParams.get("now") ?? this.nowSec());
        return jsonResponse({ ledger: this.getLedger(now) });
      }
      if (request.method === "GET" && path === "/internal/tip") {
        return jsonResponse({ tip: this.getTip() });
      }
      if (request.method === "GET" && path === "/internal/status") {
        const now = url.searchParams.get("now");
        return jsonResponse(this.getStatus(now ? Number(now) : void 0));
      }
      if (request.method === "POST" && path === "/internal/submit") {
        const body = await request.json();
        if (typeof body.bundle_hex !== "string") {
          throw new LecError("E-1103", "bundle_hex required");
        }
        const res = this.submitBundle(fromHex(body.bundle_hex), {
          idempotencyKey: body.idempotency_key,
          verified: body.verified === true,
          nowSec: body.nowSec
        });
        return jsonResponse(res, 202);
      }
      const bundleM = /^\/internal\/bundles\/(\d+)$/.exec(path);
      if (request.method === "GET" && bundleM) {
        const height = Number(bundleM[1]);
        const data = this.getBundleForHeight(height);
        if (!data) throw new LecError("E-0404", `bundle for height ${height} not found`);
        return jsonResponse(data);
      }
      const receiptM = /^\/internal\/archive\/receipt\/(\d+)$/.exec(path);
      if (request.method === "GET" && receiptM) {
        const epoch = Number(receiptM[1]);
        const rc = this.getArchiveReceipt(epoch);
        if (!rc) throw new LecError("E-0404", `archive receipt for epoch ${epoch} not found`);
        return jsonResponse(rc);
      }
      if (request.method === "GET" && path === "/internal/peers") {
        const now = Number(url.searchParams.get("now") ?? this.nowSec());
        return jsonResponse({ cards: this.listPeerCards(now) });
      }
      if (request.method === "GET" && path === "/internal/peers/state") {
        return jsonResponse(this.getPeerSigningState());
      }
      if (request.method === "GET" && path === "/internal/peers/sign") {
        const now = Number(url.searchParams.get("now") ?? this.nowSec());
        return jsonResponse({ state: this.getPeerSigningState(), cards: this.listPeerCards(now) });
      }
      if (request.method === "POST" && path === "/internal/peers") {
        const body = await request.json();
        const card = await this.storePeerCard(body.card, body.nowSec);
        return jsonResponse({ ok: true, card }, 201);
      }
      if (request.method === "GET" && path === "/internal/pow-window") {
        const count = Number(url.searchParams.get("count") ?? LWMA1_N + 1);
        return jsonResponse(this.getPowWindow(Number.isFinite(count) ? count : LWMA1_N + 1));
      }
      if (request.method === "GET" && path === "/internal/work") {
        const count = Number(url.searchParams.get("count") ?? LWMA1_N + 1);
        return jsonResponse(this.getWorkView(Number.isFinite(count) ? count : LWMA1_N + 1));
      }
      if (request.method === "GET" && path === "/internal/watchdog") {
        return jsonResponse({ ok: true, watchdog: this.getWatchdog() });
      }
      if (request.method === "POST" && path === "/internal/watchdog") {
        const body = await request.json();
        if (typeof body.day_utc !== "string" || !/^\d{4}-\d{2}-\d{2}$/.test(body.day_utc)) {
          throw new LecError("E-1103", "watchdog day_utc must be YYYY-MM-DD");
        }
        const view = this.setWatchdog(
          {
            day_utc: body.day_utc,
            req_used: Number(body.req_used ?? 0),
            do_req_used: Number(body.do_req_used ?? 0),
            rows_read_used: Number(body.rows_read_used ?? 0),
            rows_written_used: Number(body.rows_written_used ?? 0),
            duration_used: Number(body.duration_used ?? 0),
            storage_used: Number(body.storage_used ?? 0),
            external_ratio: Number(body.external_ratio ?? 0),
            state: typeof body.state === "string" ? body.state : "unknown"
          },
          body.nowSec
        );
        return jsonResponse({ ok: true, watchdog: view, ledger: this.getLedger(body.nowSec) }, 200);
      }
      if (request.method === "POST" && path === "/internal/block") {
        const body = await request.json();
        const c = body.candidate;
        const result = this.admitBlock(
          {
            height: c.height,
            hash: c.hash,
            prevHash: c.prevHash,
            timestamp: c.timestamp,
            target: c.target,
            nonce: c.nonce,
            ...c.header_hex ? { header: fromHex(c.header_hex) } : {},
            bundles: c.bundles.map((b) => ({ bytes: fromHex(b.bytes_hex), proofVerified: b.proofVerified })),
            qc: c.qc ?? null,
            transition: c.transition ?? null
          },
          body.nowSec
        );
        return jsonResponse(result, 202);
      }
      if (request.method === "POST" && path === "/internal/finalize") {
        const body = await request.json();
        return jsonResponse(this.finalizeEpoch(body.epoch, body.qc, body.checkpoint, body.nowSec));
      }
      if (request.method === "POST" && path === "/internal/note-bundle") {
        const body = await request.json();
        return jsonResponse(this.putNoteBundle(body.epoch, fromHex(body.data_hex)), 201);
      }
      if (request.method === "POST" && path === "/internal/sync") {
        const body = await request.json();
        if (!Array.isArray(body.branch)) throw new LecError("E-1103", "branch required");
        return jsonResponse(this.syncBranch(body.branch, body.nowSec), 202);
      }
      if (request.method === "GET" && path === "/internal/sync/blocks") {
        return jsonResponse({ blocks: this.getSyncBlocks() });
      }
      if (request.method === "GET" && path === "/internal/compact") {
        const start = Number(url.searchParams.get("start") ?? "0");
        const count = Number(url.searchParams.get("count") ?? "20");
        return jsonResponse(this.getCompactPage(start, count));
      }
      if (request.method === "GET" && path === "/internal/subtrees") {
        const pool = Number(url.searchParams.get("pool") ?? "1");
        const start = Number(url.searchParams.get("start") ?? "0");
        const count = Number(url.searchParams.get("count") ?? "4");
        return jsonResponse(this.getSubtreesPage(pool, start, count));
      }
      const headerM = /^\/internal\/headers\/(\d+)$/.exec(path);
      if (request.method === "GET" && headerM) {
        const view = this.getHeaderView(Number(headerM[1]));
        if (!view) throw new LecError("E-0404", `header for height ${headerM[1]} not found`);
        return jsonResponse(view);
      }
      if (request.method === "GET" && path === "/internal/value-pools") {
        return jsonResponse(this.getValuePoolsView());
      }
      if (request.method === "POST" && path === "/internal/faucet/claim") {
        if (!isFaucetEnabled({ TESTNET_FAUCET_ENABLED: this.env.TESTNET_FAUCET_ENABLED, CHAIN_ID: this.env.CHAIN_ID, NETWORK_ID: this.env.NETWORK_ID })) {
          throw new LecError("E-0404", "FAUCET_DISABLED: the testnet faucet is not enabled on this node");
        }
        const body = await request.json();
        return jsonResponse(this.claimFaucet(String(body.address ?? ""), body.nowSec));
      }
      if (request.method === "GET" && path === "/internal/faucet/balance") {
        if (!isFaucetEnabled({ TESTNET_FAUCET_ENABLED: this.env.TESTNET_FAUCET_ENABLED, CHAIN_ID: this.env.CHAIN_ID, NETWORK_ID: this.env.NETWORK_ID })) {
          throw new LecError("E-0404", "FAUCET_DISABLED: the testnet faucet is not enabled on this node");
        }
        const address = url.searchParams.get("address") ?? "";
        const nowParam = url.searchParams.get("now");
        return jsonResponse(this.getFaucetBalance(address, nowParam !== null ? Number(nowParam) : void 0));
      }
      if (request.method === "GET" && path === "/internal/fee-schedule") {
        return jsonResponse(this.getFeeScheduleView());
      }
      return jsonResponse({ ok: false, error: { lec_code: "E-0404", message: `unknown DO route ${request.method} ${path}` } }, 404);
    } catch (err) {
      if (err instanceof LecError) {
        const body = err.toBody();
        if (err.retryAfterSeconds !== void 0) body.retry_after_s = Math.max(1, Math.ceil(err.retryAfterSeconds));
        return jsonResponse(body, err.httpStatus);
      }
      const msg = err instanceof Error ? err.message : String(err);
      return jsonResponse({ ok: false, error: { lec_code: "E-1103", message: msg } }, 500);
    }
  }
};
function jsonResponse(body, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json; charset=utf-8" }
  });
}
function resolveStorageAdapter(env) {
  if (env.STORAGE_ADAPTER !== void 0) return env.STORAGE_ADAPTER;
  const kind = (env.LEC_STORAGE ?? "do").toLowerCase();
  if (kind === "neon" && env.DATABASE_URL) {
    try {
      return new NeonAdapter({ connectionString: env.DATABASE_URL, endpoint: env.NEON_ENDPOINT });
    } catch {
      return null;
    }
  }
  if (kind === "supabase" && env.SUPABASE_URL && env.SUPABASE_SERVICE_ROLE_KEY) {
    try {
      return new SupabaseAdapter({ projectUrl: env.SUPABASE_URL, serviceRoleKey: env.SUPABASE_SERVICE_ROLE_KEY });
    } catch {
      return null;
    }
  }
  return null;
}
function defaultGenesisMeta(env, nowSec) {
  const chainId = env.CHAIN_ID ?? "lec-cloud-1";
  const networkId = Number(env.NETWORK_ID ?? "1");
  const genesisHash = normalizeHash(env.GENESIS_HASH) ?? toHex(sha256(utf8Encode(`LEC_CLOUD_GENESIS:${chainId}:${networkId}`)));
  const pvk = normalizeHash(env.PVK_SHA256) ?? toHex(sha256(utf8Encode("LEC_CLOUD_PVK_PIN_PENDING_CEREMONY_V1")));
  const zero = "00".repeat(32);
  return {
    schema_version: 1,
    chain_id: chainId,
    network_id: networkId,
    genesis_hash: genesisHash,
    tip_height: 0,
    tip_hash: genesisHash,
    tip_prev_hash: zero,
    tip_timestamp: 0,
    finalized_height: 0,
    finalized_hash: genesisHash,
    finalized_epoch: 0,
    epoch: 0,
    note_tree_size: 0,
    note_root: zero,
    nullifier_tree_size: 0,
    nullifier_root: zero,
    value_pools_root: zero,
    turnstile_root: zero,
    validator_set_root: toHex(sha256(utf8Encode("LEC_BOOTSTRAP_7_V1"))),
    fee_step: 1,
    marginal_fee_lem: 1,
    blocks_in_interval: EPOCH_BLOCKS,
    circuit_version: Number(env.CIRCUIT_VERSION ?? String(ACTIVE_CIRCUIT_VERSION)),
    pvk_sha256: pvk,
    cumulative_work: "0",
    qc_phase: "bootstrap_5_7",
    bootstrap_epoch_end: BOOTSTRAP_EPOCHS,
    bootstrap_vote_authorized: true,
    bonded_validators: 0,
    validator_transition: null,
    quota_day: utcDay(nowSec)
  };
}

// src/worker.ts
var pqProbePromise = null;
function probePqCapability() {
  if (!pqProbePromise) {
    pqProbePromise = (async () => {
      const subtle = globalThis.crypto?.subtle;
      if (!subtle || typeof subtle.generateKey !== "function") {
        return { supported: false, algorithm: "ML-KEM-768", detail: "crypto.subtle unavailable" };
      }
      try {
        const key = await subtle.generateKey({ name: "ML-KEM-768" }, false, ["encapsulateBits", "decapsulateBits"]);
        if (key) return { supported: true, algorithm: "ML-KEM-768", detail: "webcrypto ML-KEM-768 available" };
        return { supported: false, algorithm: "ML-KEM-768", detail: "ML-KEM-768 generateKey returned null" };
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        return { supported: false, algorithm: "ML-KEM-768", detail: `webcrypto ML-KEM-768 unsupported: ${msg}` };
      }
    })();
  }
  return pqProbePromise;
}
function isolateKeyOf(env) {
  return `${env.CHAIN_ID ?? "lec-cloud-1"}|${env.NETWORK_ID ?? "1"}|${env.CHAIN_DO_NAME ?? "lec-cloud-2"}`;
}
var quotaClients = /* @__PURE__ */ new Map();
var currentQuotaEnvs = /* @__PURE__ */ new Map();
function nowOf(env) {
  return env.NOW ? Math.floor(env.NOW()) : Math.floor(Date.now() / 1e3);
}
var SELF_CARD_CACHE_TTL_SECONDS = 600;
var PEERS_HTTP_CACHE_SECONDS = 600;
var selfRegistryCache = null;
var HEX64_RE = /^[0-9a-f]{64}$/;
var PEER_BACKENDS = /* @__PURE__ */ new Set(["neon", "supabase", "do", "purecf"]);
function parsePeerSigningState(raw) {
  if (raw === null || typeof raw !== "object") return null;
  const s = raw;
  const hex = (v) => typeof v === "string" && HEX64_RE.test(v.toLowerCase());
  if (!hex(s.genesis_hash) || !hex(s.finalized_hash) || !hex(s.head_hash) || !hex(s.pvk_sha256)) return null;
  if (typeof s.chain_id !== "string" || s.chain_id.length === 0) return null;
  if (typeof s.height !== "number" || !Number.isSafeInteger(s.height) || s.height < 0) return null;
  if (typeof s.finalized_height !== "number" || !Number.isSafeInteger(s.finalized_height) || s.finalized_height < 0) return null;
  if (typeof s.network_id !== "number" || !Number.isSafeInteger(s.network_id)) return null;
  const backend = typeof s.storage_backend === "string" && PEER_BACKENDS.has(s.storage_backend) ? s.storage_backend : "do";
  return {
    height: s.height,
    finalized_height: s.finalized_height,
    finalized_hash: s.finalized_hash.toLowerCase(),
    head_hash: s.head_hash.toLowerCase(),
    pvk_sha256: s.pvk_sha256.toLowerCase(),
    genesis_hash: s.genesis_hash.toLowerCase(),
    chain_id: s.chain_id,
    network_id: s.network_id,
    storage_backend: backend
  };
}
function intEnv(raw, fallback) {
  if (raw === void 0 || raw.trim() === "") return fallback;
  const n = Number(raw);
  return Number.isSafeInteger(n) ? n : fallback;
}
function selfCardCapabilities(env) {
  const fallback = ["edge", "data"];
  if (env.NODE_CAPABILITIES === void 0) return fallback;
  try {
    const parsed = validateCapabilities(
      env.NODE_CAPABILITIES.split(",").map((c) => c.trim()).filter((c) => c.length > 0)
    );
    return parsed.length > 0 ? parsed : fallback;
  } catch {
    return fallback;
  }
}
function logPeersSignError(env, err) {
  const msg = err instanceof Error ? `${err.name}: ${err.message}` : "unknown";
  const line = JSON.stringify({ event: "peers_self_sign_failed", reason: msg });
  if (env.LOGGER) env.LOGGER.log(line);
  else console.log(line);
}
function safeFailoverUrl(env) {
  const raw = env.FAILOVER_URL;
  if (!raw) return null;
  try {
    validatePeerUrl(raw);
    return new URL(raw).origin;
  } catch {
    return null;
  }
}
function doStub(env) {
  const id = env.CHAIN_DO.idFromName(env.CHAIN_DO_NAME ?? "lec-cloud-2");
  return env.CHAIN_DO.get(id);
}
async function doRpc(env, path, init = {}) {
  const stub = doStub(env);
  const req = new Request(`https://chain-do.internal${path}`, {
    method: init.method ?? "GET",
    ...init.body !== void 0 ? { headers: { "content-type": "application/json" }, body: JSON.stringify(init.body) } : {}
  });
  const res = await stub.fetch(req);
  const text = await res.text();
  let body = null;
  try {
    body = text.length > 0 ? JSON.parse(text) : null;
  } catch {
    body = null;
  }
  return { status: res.status, body };
}
function quotaClientFor(env) {
  const key = isolateKeyOf(env);
  currentQuotaEnvs.set(key, env);
  let client = quotaClients.get(key);
  if (!client) {
    client = new EdgeQuotaClient({
      grant: async (resource, quantum, nowSec) => {
        const activeEnv = currentQuotaEnvs.get(key) ?? env;
        const r = await doRpc(activeEnv, "/internal/quota/grant", {
          method: "POST",
          body: { resource, quantum, nowSec }
        });
        const b = r.body ?? {};
        if (r.status !== 200 || typeof b.granted !== "boolean") {
          return { granted: false, reason: "LEDGER_UNAVAILABLE", ledger: b.ledger ?? null };
        }
        return {
          granted: b.granted,
          ...b.reason ? { reason: b.reason } : {},
          quantum: b.quantum,
          ledger: b.ledger ?? null
        };
      },
      now: () => nowOf(currentQuotaEnvs.get(key) ?? env),
      failoverUrl: safeFailoverUrl(env)
    });
    quotaClients.set(key, client);
  }
  return client;
}
var TokenBucketSet = class {
  constructor(burst, refillSeconds, maxEntries = 2048) {
    this.burst = burst;
    this.refillSeconds = refillSeconds;
    this.maxEntries = maxEntries;
  }
  map = /* @__PURE__ */ new Map();
  take(key, nowSec) {
    const e = this.map.get(key);
    if (!e) {
      if (this.map.size >= this.maxEntries) {
        const oldest = this.map.keys().next().value;
        if (oldest !== void 0) this.map.delete(oldest);
      }
      this.map.set(key, { tokens: this.burst - 1, last: nowSec });
      return { ok: true, retryAfterSeconds: 0 };
    }
    this.map.delete(key);
    const elapsed = Math.max(0, nowSec - e.last);
    e.tokens = Math.min(this.burst, e.tokens + elapsed / this.refillSeconds);
    e.last = nowSec;
    this.map.set(key, e);
    if (e.tokens >= 1) {
      e.tokens -= 1;
      return { ok: true, retryAfterSeconds: 0 };
    }
    return { ok: false, retryAfterSeconds: Math.max(1, Math.ceil((1 - e.tokens) * this.refillSeconds)) };
  }
  size() {
    return this.map.size;
  }
};
var bucketSets = /* @__PURE__ */ new Map();
function bucketsFor(env) {
  const key = isolateKeyOf(env);
  let b = bucketSets.get(key);
  if (!b) {
    b = {
      work: new TokenBucketSet(WORK_CLIENT_BURST, WORK_CLIENT_REFILL_S),
      block: new TokenBucketSet(BLOCK_CLIENT_BURST, BLOCK_CLIENT_REFILL_S)
    };
    bucketSets.set(key, b);
  }
  return b;
}
var MINER_ID_RE = /^[0-9a-f]{16,32}$/;
var isolateGateWasm = null;
var verifierCache = /* @__PURE__ */ new Map();
var VERIFIER_CACHE_MAX_ENTRIES = 16;
var wasmModuleIds = /* @__PURE__ */ new WeakMap();
var nextWasmModuleId = 1;
function wasmModuleId(mod) {
  let id = wasmModuleIds.get(mod);
  if (id === void 0) {
    id = nextWasmModuleId++;
    wasmModuleIds.set(mod, id);
  }
  return id;
}
function pinnedKeyFingerprint(keys) {
  return keys.map((k) => {
    const digest = k.pinSha256 || toHex(sha256(k.artifact));
    return `${k.kind}:${k.artifactKind ?? "vk"}:${k.nPublicInputs}:${digest}:${k.artifact.length}`;
  }).join(",");
}
function verifierCacheKey(env) {
  if (env.PROOF_VERIFIER !== void 0) return null;
  const mod = env.GATE_WASM_MODULE ?? isolateGateWasm ?? null;
  if (!mod) return null;
  let keys = env.PINNED_VERIFIER_KEYS ?? null;
  if (!keys || keys.length === 0) keys = keysFromEnvVars(env);
  if (!keys || keys.length === 0) {
    return `${isolateKeyOf(env)}|cv=${Number(env.CIRCUIT_VERSION ?? String(ACTIVE_CIRCUIT_VERSION))}|node=${env.NODE_ID ?? ""}|genesis=${env.GENESIS_HASH ?? ""}|mod=${wasmModuleId(mod)}|keys=missing`;
  }
  return `${isolateKeyOf(env)}|cv=${Number(env.CIRCUIT_VERSION ?? String(ACTIVE_CIRCUIT_VERSION))}|node=${env.NODE_ID ?? ""}|genesis=${env.GENESIS_HASH ?? ""}|mod=${wasmModuleId(mod)}|keys=${pinnedKeyFingerprint(keys)}`;
}
function injectGateWasm(env, mod) {
  isolateGateWasm = mod;
  return env;
}
function keysFromEnvVars(env) {
  if (!env.PINNED_VK_2_B64 && !env.PINNED_VK_8_B64) return null;
  const keys = [];
  if (env.PINNED_VK_2_B64) {
    keys.push({
      kind: 2,
      nPublicInputs: 23,
      artifactKind: "vk",
      artifact: decodeBase64(env.PINNED_VK_2_B64),
      pinSha256: env.PINNED_VK_2_SHA256 ?? ""
    });
  }
  if (env.PINNED_VK_8_B64) {
    keys.push({
      kind: 8,
      nPublicInputs: 71,
      artifactKind: "vk",
      artifact: decodeBase64(env.PINNED_VK_8_B64),
      pinSha256: env.PINNED_VK_8_SHA256 ?? ""
    });
  }
  return keys;
}
function resolveVerifier(env) {
  if (env.PROOF_VERIFIER !== void 0) {
    if (env.PROOF_VERIFIER === null) return Promise.resolve({ kind: "none" });
    return Promise.resolve({ kind: "custom", fn: env.PROOF_VERIFIER });
  }
  const wasmModule = env.GATE_WASM_MODULE ?? isolateGateWasm ?? null;
  if (!wasmModule) return Promise.resolve({ kind: "none" });
  const key = verifierCacheKey(env);
  let cached = verifierCache.get(key);
  if (!cached) {
    cached = (async () => {
      try {
        let keys = env.PINNED_VERIFIER_KEYS ?? null;
        if (!keys || keys.length === 0) keys = keysFromEnvVars(env);
        if (!keys || keys.length === 0) {
          throw new Error("no pinned verifying keys configured (PINNED_VERIFIER_KEYS / PINNED_VK_*_B64)");
        }
        const cfg = {
          circuitVersion: Number(env.CIRCUIT_VERSION ?? String(ACTIVE_CIRCUIT_VERSION)),
          networkId: Number(env.NETWORK_ID ?? "1"),
          keys,
          ...env.LOGGER ? { logger: (line) => env.LOGGER.log(line) } : {}
        };
        const verifier = await CloudProofVerifier.create(wasmModule, cfg);
        return { kind: "wasm", verifier };
      } catch (err) {
        const message = err instanceof Error ? err.message : String(err);
        if (env.LOGGER) env.LOGGER.log(JSON.stringify({ event: "verifier_unavailable", message }));
        return { kind: "failed", message };
      }
    })();
    if (verifierCache.size >= VERIFIER_CACHE_MAX_ENTRIES) {
      const oldest = verifierCache.keys().next().value;
      if (oldest !== void 0) verifierCache.delete(oldest);
    }
    verifierCache.set(key, cached);
  }
  return cached;
}
function buildHeaderContext(env, quota, genesisHash) {
  const now = nowOf(env);
  const ledger = quota.ledgerView();
  const load = quota.currentLoad();
  const quotaHeader = ledger ? quotaHeaderValue(ledger, now) : `read=0;write=0;req=0;solo=0;reset=${nextUtcMidnight(now)}`;
  const loadHeader = loadHeaderValue(load);
  return {
    load,
    quotaHeader,
    failoverUrl: loadHeader === "limit" || loadHeader === "shed" ? quota.failoverUrl : null,
    nodeId: (env.NODE_ID ?? "local-node").slice(0, 8),
    genesisHash
  };
}
function applyCommonHeaders(headers, ctx) {
  headers.set("X-LEC-Load", loadHeaderValue(ctx.load));
  headers.set("X-LEC-Quota", ctx.quotaHeader);
  if (ctx.failoverUrl && (ctx.load === "limit" || ctx.load === "shed" || ctx.load === "paused")) {
    headers.set("X-LEC-Failover", ctx.failoverUrl);
  }
  headers.set("X-LEC-Node", ctx.nodeId);
  headers.set("X-LEC-Genesis", ctx.genesisHash);
  headers.set("Access-Control-Expose-Headers", X_LEC_EXPOSE_HEADERS);
  headers.set("X-Robots-Tag", "noindex, nofollow");
  headers.set("X-Content-Type-Options", "nosniff");
  headers.set("Referrer-Policy", "no-referrer");
  headers.set("Cross-Origin-Resource-Policy", "same-origin");
}
function makeResponse(status, body, headers, ctx, extraHeaders = {}) {
  const h = new Headers(headers);
  for (const [k, v] of Object.entries(extraHeaders)) h.set(k, v);
  applyCommonHeaders(h, ctx);
  if (!h.has("Content-Type")) h.set("Content-Type", "application/json; charset=utf-8");
  if (!h.has("Cache-Control")) h.set("Cache-Control", "no-store");
  return new Response(body, { status, headers: h });
}
function jsonResponse2(status, payload, ctx, headers = {}, extra = {}) {
  return makeResponse(status, JSON.stringify(payload), { "Content-Type": "application/json; charset=utf-8", ...headers }, ctx, extra);
}
function breakerResponse(acquire, ctx) {
  const code = quotaFailureCode(acquire.load);
  const err = new LecError(
    code,
    acquire.load === "paused" ? "NODE_PAUSED: daily free-tier budget is paused until 00:00 UTC" : "QUOTA_SHED: daily free-tier budget exhausted; fail over to the next BYOC node",
    { retryAfterSeconds: acquire.retryAfterSeconds }
  );
  const retry = Math.max(1, Math.ceil(acquire.retryAfterSeconds));
  return jsonResponse2(err.httpStatus, err.toBody(), ctx, {
    "Cache-Control": "no-store",
    "Retry-After": String(retry)
  });
}
function degradedDiagnosticsResponse(kind, env, quota, ctx, pq) {
  const now = nowOf(env);
  const ledger = quota.ledgerView();
  const load = loadHeaderValue(ctx.load);
  const common = {
    ok: true,
    degraded: true,
    load,
    quota_state: load,
    quota: ledger,
    lease_ceiling_ratio: parseLeaseCeilingRatio(env.LEASE_CEILING_RATIO),
    ts: now
  };
  const payload = kind === "health" ? {
    ...common,
    chain_id: env.CHAIN_ID ?? "lec-cloud-1",
    network_id: Number(env.NETWORK_ID ?? "1"),
    genesis_hash: env.GENESIS_HASH ?? ctx.genesisHash,
    circuit_version: Number(env.CIRCUIT_VERSION ?? ACTIVE_CIRCUIT_VERSION),
    pvk_sha256: env.PVK_SHA256 ?? null,
    height: null,
    finalized_height: null,
    qc_phase: null,
    ...pq ? { pq_capability: pq } : {}
  } : {
    ...common,
    chain_id: env.CHAIN_ID ?? "lec-cloud-1",
    network_id: Number(env.NETWORK_ID ?? "1"),
    genesis_hash: env.GENESIS_HASH ?? ctx.genesisHash,
    height: null,
    finalized_height: null,
    epoch: null,
    qc_phase: null,
    solo: ledger ? {
      cap: SOLO_REQ_CAP,
      reserved: ledger.solo_req_reserved ?? 0,
      pct: Math.max(0, Math.min(100, Math.floor((ledger.solo_req_reserved ?? 0) / SOLO_REQ_CAP * 100)))
    } : null,
    sync: null,
    peers: null,
    storage_backend: env.LEC_STORAGE ?? "do",
    circuit_version: Number(env.CIRCUIT_VERSION ?? ACTIVE_CIRCUIT_VERSION),
    pvk_sha256: env.PVK_SHA256 ?? null
  };
  return jsonResponse2(200, payload, ctx, { "Cache-Control": "no-store" });
}
function errorResponse(err, ctx) {
  const headers = { "Cache-Control": "no-store" };
  if (err.retryAfterSeconds !== void 0) headers["Retry-After"] = String(Math.max(1, Math.ceil(err.retryAfterSeconds)));
  return jsonResponse2(err.httpStatus, err.toBody(), ctx, headers);
}
function getEdgeCache(env) {
  if (env.EDGE_CACHE !== void 0) return env.EDGE_CACHE;
  const c = globalThis.caches;
  return c?.default ?? null;
}
function cacheKey(path) {
  return new Request(`https://lec-edge-cache.internal${path}`, { method: "GET" });
}
async function cacheMatch(env, path) {
  const cache = getEdgeCache(env);
  if (!cache) return null;
  try {
    const hit = await cache.match(cacheKey(path));
    return hit ?? null;
  } catch {
    return null;
  }
}
async function cachePut(env, ctx, path, res) {
  const cache = getEdgeCache(env);
  if (!cache) return;
  try {
    const p = cache.put(cacheKey(path), res.clone());
    if (ctx.waitUntil) ctx.waitUntil(p);
    else await p;
  } catch {
  }
}
function fromCache(hit, ctx, request) {
  const h = new Headers();
  for (const name of ["Content-Type", "Cache-Control", "ETag"]) {
    const v = hit.headers.get(name);
    if (v) h.set(name, v);
  }
  applyCommonHeaders(h, ctx);
  h.set("X-LEC-Cache", "HIT");
  const etag = hit.headers.get("etag");
  const inm = request.headers.get("if-none-match");
  if (etag && inm && inm === etag) {
    return new Response(null, { status: 304, headers: h });
  }
  return new Response(hit.body, { status: hit.status, headers: h });
}
function findSensitiveQueryParam(url) {
  const sensitive = new Set(SENSITIVE_QUERY_PARAMS);
  for (const key of url.searchParams.keys()) {
    const norm = key.toLowerCase().replace(/[-_\s]/g, "");
    for (const s of sensitive) {
      if (norm === s.replace(/[-_]/g, "")) return key;
    }
  }
  return null;
}
function etagFor(body) {
  return `"${toHex(sha256(utf8Encode(body)))}"`;
}
function maybe304(request, body, isGet) {
  if (!isGet) return null;
  const etag = etagFor(body);
  const inm = request.headers.get("if-none-match");
  if (inm && inm === etag) {
    return new Response(null, { status: 304, headers: { ETag: etag } });
  }
  return null;
}
function logRequest(env, rec) {
  const line = JSON.stringify({ ...rec, path: rec.path.split("?")[0] });
  if (env.LOGGER) env.LOGGER.log(line);
  else console.log(line);
}
async function readBodyCapped(request, maxBytes) {
  const body = request.body;
  if (!body || typeof body.getReader !== "function") {
    const buf = new Uint8Array(await request.arrayBuffer());
    if (buf.length > maxBytes) {
      throw new LecError("E-1106", `PAYLOAD_TOO_LARGE: body ${buf.length} B exceeds ${maxBytes} B`);
    }
    return buf;
  }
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
          throw new LecError("E-1106", `PAYLOAD_TOO_LARGE: body exceeds ${maxBytes} B`);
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
  return out;
}
async function handleRequest(request, env, ctx = {}) {
  const t0 = Date.now();
  const url = new URL(request.url);
  const method = request.method.toUpperCase();
  const path = url.pathname;
  let response;
  let quota = quotaClientFor(env);
  let headerCtx = {
    load: "ok",
    quotaHeader: `read=0;write=0;req=0;solo=0;reset=${nextUtcMidnight(nowOf(env))}`,
    failoverUrl: null,
    nodeId: (env.NODE_ID ?? "local-node").slice(0, 8),
    genesisHash: env.GENESIS_HASH ?? "00".repeat(32)
  };
  const finalize = (res, ctx2) => {
    response = res;
    return res;
  };
  try {
    const sensitive = findSensitiveQueryParam(url);
    if (sensitive !== null) {
      const err = new LecError(
        "E-1103",
        `sensitive query parameter "${sensitive}" is rejected; secrets never travel in URLs`
      );
      return finalize(errorResponse(err, headerCtx), headerCtx);
    }
    if (method === "OPTIONS") {
      const err = new LecError("E-0404", "CORS preflight not supported (same-origin only)");
      const res = jsonResponse2(405, err.toBody(), headerCtx, { Allow: "GET, POST" });
      return finalize(res, headerCtx);
    }
    const origin = request.headers.get("origin");
    if (origin && origin !== url.origin) {
      const err = new LecError("E-1103", "cross-origin request rejected (same-origin only)");
      return finalize(jsonResponse2(403, err.toBody(), headerCtx), headerCtx);
    }
    const isHealth = method === "GET" && path === "/health";
    const isKnownRoute = method === "GET" && (path === "/v1/tip" || path === "/v1/status" || path === "/v1/work" || path === "/v1/miner/template" || path === "/v1/pow" || path === "/v1/peers" || path === "/v1/compact" || path === "/v1/subtrees" || path === "/v1/value-pools" || path === "/v1/turnstile" || path === "/v1/fee-schedule" || /^\/v1\/bundles\/\d+$/.test(path) || /^\/v1\/archive\/receipt\/\d+$/.test(path) || /^\/v1\/headers\/\d+$/.test(path) || path === "/v1/faucet/balance") || method === "POST" && (path === "/v1/submit" || path === "/v1/block" || path === "/v1/faucet");
    const baseCtx = () => {
      const fromEnv = env.GENESIS_HASH ?? headerCtx.genesisHash;
      return buildHeaderContext(env, quota, fromEnv);
    };
    if (!isHealth && !isKnownRoute) {
      const err = new LecError("E-0404", `unknown route ${method} ${path}`);
      return finalize(errorResponse(err, baseCtx()), baseCtx());
    }
    if ((path === "/v1/faucet" || path === "/v1/faucet/balance") && !isFaucetEnabled(env)) {
      const err = new LecError("E-0404", FAUCET_DISABLED_MESSAGE);
      return finalize(errorResponse(err, baseCtx()), baseCtx());
    }
    if (isHealth) {
      const pq = await probePqCapability();
      if (env.PQ_CAPABILITY_REQUIRED === "1" && !pq.supported) {
        const err = new LecError("E-1111", `PQ_CAPABILITY_MISSING: ${pq.detail}`);
        return finalize(errorResponse(err, baseCtx()), baseCtx());
      }
      const st = await doRpc(env, "/internal/status");
      if (st.status !== 200) {
        const b = st.body ?? {};
        throw new LecError(
          b.error?.lec_code ?? "E-1102",
          b.error?.message ?? "status unavailable"
        );
      }
      const s = st.body;
      const expectedPvk = env.EXPECTED_PVK_SHA256 ? env.EXPECTED_PVK_SHA256.toLowerCase() : null;
      if (expectedPvk && String(s.pvk_sha256 ?? "").toLowerCase() !== expectedPvk) {
        const err = new LecError(
          "E-1109",
          `PVK_PIN_MISMATCH: node pvk_sha256 ${String(s.pvk_sha256 ?? "").slice(0, 16)}\u2026 does not match pinned ${expectedPvk.slice(0, 16)}\u2026`
        );
        if (env.LOGGER) env.LOGGER.log(JSON.stringify({ event: "pvk_pin_mismatch", code: "E-1109" }));
        return finalize(errorResponse(err, baseCtx()), baseCtx());
      }
      const payload = {
        ok: true,
        height: s.height,
        finalized_height: s.finalized_height,
        chain_id: s.chain_id,
        network_id: s.network_id,
        genesis_hash: s.genesis_hash,
        circuit_version: s.circuit_version,
        pvk_sha256: s.pvk_sha256,
        qc_phase: s.qc_phase,
        quota_state: String(s.load ?? "unknown"),
        pq_capability: pq,
        ts: nowOf(env)
      };
      const body = JSON.stringify(payload);
      headerCtx = buildHeaderContext(env, quota, String(s.genesis_hash ?? headerCtx.genesisHash));
      const headers = { "Cache-Control": "public, max-age=30", ETag: etagFor(body) };
      const n304 = maybe304(request, body, true);
      if (n304) return finalize(new Response(null, { status: 304, headers: { ...headers, ...commonHeaderObject(headerCtx) } }), headerCtx);
      return finalize(makeResponse(200, body, headers, headerCtx), headerCtx);
    }
    const reqLease = await quota.acquire("requests");
    if (!reqLease.ok) {
      headerCtx = buildHeaderContext(env, quota, headerCtx.genesisHash);
      if (method === "GET" && path === "/v1/status") {
        return finalize(degradedDiagnosticsResponse("status", env, quota, headerCtx), headerCtx);
      }
      return finalize(breakerResponse(reqLease, headerCtx), headerCtx);
    }
    quota.consume("requests", 1);
    headerCtx = baseCtx();
    if (method === "GET" && path === "/v1/tip") {
      const readLease = await quota.acquire("rows_read");
      if (!readLease.ok) {
        headerCtx = baseCtx();
        return breakerResponse(readLease, headerCtx);
      }
      quota.consume("rows_read", 2);
      const r = await doRpc(env, "/internal/tip");
      if (r.status !== 200) throw mapDoError(r);
      const tip = r.body.tip;
      const body = JSON.stringify(tip);
      headerCtx = buildHeaderContext(env, quota, headerCtx.genesisHash);
      const headers = { "Cache-Control": "public, max-age=5", ETag: etagFor(body) };
      if (request.headers.get("if-none-match") === headers.ETag) {
        return finalize(
          new Response(null, { status: 304, headers: { ...headers, ...commonHeaderObject(headerCtx) } }),
          headerCtx
        );
      }
      return finalize(makeResponse(200, body, headers, headerCtx), headerCtx);
    }
    if (method === "GET" && path === "/v1/status") {
      const readLease = await quota.acquire("rows_read");
      if (!readLease.ok) {
        headerCtx = baseCtx();
        return breakerResponse(readLease, headerCtx);
      }
      quota.consume("rows_read", 2);
      const r = await doRpc(env, `/internal/status?now=${nowOf(env)}`);
      if (r.status !== 200) throw mapDoError(r);
      const s = r.body;
      const expectedPvk = env.EXPECTED_PVK_SHA256 ? env.EXPECTED_PVK_SHA256.toLowerCase() : null;
      if (expectedPvk && String(s.pvk_sha256 ?? "").toLowerCase() !== expectedPvk) {
        const err = new LecError(
          "E-1109",
          `PVK_PIN_MISMATCH: node pvk_sha256 ${String(s.pvk_sha256 ?? "").slice(0, 16)}\u2026 does not match pinned ${expectedPvk.slice(0, 16)}\u2026`
        );
        if (env.LOGGER) env.LOGGER.log(JSON.stringify({ event: "pvk_pin_mismatch", code: "E-1109" }));
        return finalize(errorResponse(err, baseCtx()), baseCtx());
      }
      headerCtx = buildHeaderContext(env, quota, String(s.genesis_hash ?? headerCtx.genesisHash));
      const payload = {
        ok: true,
        chain_id: s.chain_id,
        network_id: s.network_id,
        genesis_hash: s.genesis_hash,
        height: s.height,
        finalized_height: s.finalized_height,
        epoch: s.epoch,
        qc_phase: s.qc_phase,
        load: s.load,
        quota: s.quota,
        solo: s.solo,
        watchdog: s.watchdog,
        lease_ceiling_ratio: s.lease_ceiling_ratio,
        sync: s.sync,
        peers: s.peers,
        storage_backend: s.storage_backend,
        circuit_version: s.circuit_version,
        pvk_sha256: s.pvk_sha256,
        faucet_drip_total_lem: s.faucet_drip_total_lem ?? 0,
        faucet: faucetStatusSummary(
          env,
          typeof s.faucet_claims_today === "number" ? s.faucet_claims_today : null,
          typeof s.faucet_drip_total_lem === "number" ? s.faucet_drip_total_lem : null
        ),
        ts: nowOf(env)
      };
      const body = JSON.stringify(payload);
      const headers = { "Cache-Control": "no-store" };
      return finalize(makeResponse(200, body, headers, headerCtx), headerCtx);
    }
    if (method === "POST" && path === "/v1/faucet") {
      const faucetLoad = quota.currentLoad();
      if (faucetLoad !== "ok") {
        headerCtx = baseCtx();
        const retry = Math.max(1, secondsToUtcMidnight(nowOf(env)));
        const err = new LecError(
          "E-1102",
          `QUOTA_SHED: faucet paused while node load is "${faucetLoad}" (fast-fail so tip/block traffic is never starved)`,
          { retryAfterSeconds: retry }
        );
        return finalize(
          jsonResponse2(503, err.toBody(), headerCtx, { "Cache-Control": "no-store", "Retry-After": String(retry) }),
          headerCtx
        );
      }
      const declared = request.headers.get("content-length");
      if (declared !== null) {
        const n = Number(declared);
        if (!Number.isFinite(n) || n < 0 || n > MAX_FAUCET_BODY_BYTES) {
          throw new LecError("E-1106", `PAYLOAD_TOO_LARGE: faucet body ${declared} exceeds ${MAX_FAUCET_BODY_BYTES} B`);
        }
      }
      const ct = (request.headers.get("content-type") ?? "").toLowerCase();
      if (!ct.startsWith("application/json")) {
        throw new LecError("E-1103", "INVALID_BODY: content-type must be application/json");
      }
      const buf = await readBodyCapped(request, MAX_FAUCET_BODY_BYTES);
      let parsed;
      try {
        parsed = JSON.parse(new TextDecoder().decode(buf));
      } catch {
        throw new LecError("E-1103", "INVALID_BODY: body must be valid JSON");
      }
      const body = parseFaucetClaimBody(parsed);
      const writeLease = await quota.acquire("rows_written");
      if (!writeLease.ok) {
        headerCtx = baseCtx();
        return finalize(breakerResponse(writeLease, headerCtx), headerCtx);
      }
      quota.consume("rows_written", FAUCET_CLAIMS_WRITE_COST);
      const r = await doRpc(env, "/internal/faucet/claim", {
        method: "POST",
        body: { address: body.address, nowSec: nowOf(env) }
      });
      if (r.status !== 200) throw mapDoError(r);
      headerCtx = buildHeaderContext(env, quota, headerCtx.genesisHash);
      return finalize(jsonResponse2(200, r.body, headerCtx, { "Cache-Control": "no-store" }), headerCtx);
    }
    if (method === "GET" && path === "/v1/faucet/balance") {
      const checked = validateFaucetAddress(url.searchParams.get("address"));
      if (!checked.ok) throw new LecError("E-1103", `INVALID_ADDRESS: ${checked.reason}`);
      const readLease = await quota.acquire("rows_read");
      if (!readLease.ok) {
        headerCtx = baseCtx();
        return finalize(breakerResponse(readLease, headerCtx), headerCtx);
      }
      quota.consume("rows_read", FAUCET_BALANCE_READ_COST);
      const r = await doRpc(
        env,
        `/internal/faucet/balance?address=${encodeURIComponent(checked.address)}&now=${nowOf(env)}`
      );
      if (r.status !== 200) throw mapDoError(r);
      headerCtx = buildHeaderContext(env, quota, headerCtx.genesisHash);
      return finalize(jsonResponse2(200, r.body, headerCtx, { "Cache-Control": "no-store" }), headerCtx);
    }
    if (method === "POST" && path === "/v1/submit") {
      const declared = request.headers.get("content-length");
      if (declared !== null) {
        const n = Number(declared);
        if (!Number.isFinite(n) || n < 0 || n > MAX_TX_BODY_BYTES) {
          throw new LecError("E-1106", `PAYLOAD_TOO_LARGE: content-length ${declared} exceeds ${MAX_TX_BODY_BYTES} B`);
        }
      }
      const buf = await readBodyCapped(request, MAX_TX_BODY_BYTES);
      const bundle = parseBundle(buf);
      const activeVersion = Number(env.CIRCUIT_VERSION ?? String(ACTIVE_CIRCUIT_VERSION));
      if (bundle.circuitVersion !== activeVersion) {
        throw new LecError(
          "E-1109",
          `UNKNOWN_CIRCUIT_VERSION: bundle circuit_version ${bundle.circuitVersion} != active ${activeVersion}`
        );
      }
      let verified = false;
      const rv = await resolveVerifier(env);
      if (rv.kind === "failed") {
        throw new LecError("E-1114", `VERIFIER_UNAVAILABLE: ${rv.message}`);
      }
      if (rv.kind === "custom") {
        const ok = await rv.fn(bundle);
        if (!ok) throw new LecError("E-1103", "PROOF_INVALID: Groth16 gate rejected the bundle proof");
        verified = true;
      } else if (rv.kind === "wasm") {
        const ok = await rv.verifier.verifyBundle(bundle);
        if (!ok) throw new LecError("E-1103", "PROOF_INVALID: Groth16 gate rejected the bundle proof");
        verified = true;
      }
      const writeLease = await quota.acquire("rows_written");
      if (!writeLease.ok) {
        headerCtx = baseCtx();
        return breakerResponse(writeLease, headerCtx);
      }
      quota.consume("rows_written", 4);
      const idem = request.headers.get("idempotency-key") ?? void 0;
      const r = await doRpc(env, "/internal/submit", {
        method: "POST",
        body: { bundle_hex: toHex(buf), idempotency_key: idem, verified, nowSec: nowOf(env) }
      });
      if (r.status !== 202 && r.status !== 200) throw mapDoError(r);
      headerCtx = buildHeaderContext(env, quota, headerCtx.genesisHash);
      return finalize(jsonResponse2(202, r.body, headerCtx, { "Cache-Control": "no-store" }), headerCtx);
    }
    if (method === "GET" && (path === "/v1/work" || path === "/v1/miner/template")) {
      const minerId = request.headers.get("x-lec-miner-id");
      if (!minerId || !MINER_ID_RE.test(minerId)) {
        throw new LecError("E-1103", "X-LEC-Miner-Id header must match ^[0-9a-f]{16,32}$");
      }
      const now = nowOf(env);
      const tok = bucketsFor(env).work.take(minerId, now);
      if (!tok.ok) {
        headerCtx = baseCtx();
        const err = new LecError(
          "E-1101",
          "RATE_LIMITED: /v1/work token bucket empty (burst 2, refill 1 token / 50 s)",
          { retryAfterSeconds: tok.retryAfterSeconds }
        );
        return finalize(errorResponse(err, headerCtx), headerCtx);
      }
      const solo = await quota.acquire("solo_requests");
      if (!solo.ok) {
        const ctx2 = { ...baseCtx(), load: "limit", failoverUrl: quota.failoverUrl };
        const err = new LecError(
          "E-1102",
          "QUOTA_SHED: solo work budget exhausted for today (6,500 req/day); fail over to the next peer",
          { retryAfterSeconds: solo.retryAfterSeconds }
        );
        return finalize(
          jsonResponse2(err.httpStatus, err.toBody(), ctx2, {
            "Cache-Control": "no-store",
            "Retry-After": String(Math.max(1, Math.ceil(solo.retryAfterSeconds)))
          }),
          ctx2
        );
      }
      quota.consume("solo_requests", 1);
      const canonicalPath = "/v1/work";
      headerCtx = baseCtx();
      const hit = await cacheMatch(env, canonicalPath);
      if (hit) return finalize(fromCache(hit, headerCtx, request), headerCtx);
      const readLease = await quota.acquire("rows_read");
      if (!readLease.ok) return finalize(breakerResponse(readLease, headerCtx), headerCtx);
      quota.consumeUpTo("rows_read", WORK_ROWS_READ_COST);
      const r = await doRpc(env, `/internal/work?count=${LWMA1_N + 1}`);
      if (r.status !== 200) throw mapDoError(r);
      const wt = r.body;
      const expectedTarget = lwma1NextTarget(BigInt(wt.tip.tip_target), windowTimestamps(wt.window));
      const payload = {
        ok: true,
        chain_id: wt.chain.chain_id,
        network_id: wt.chain.network_id,
        genesis_hash: wt.chain.genesis_hash,
        pvk_sha256: wt.pvk_sha256,
        circuit_version: wt.chain.circuit_version,
        height: wt.tip.height,
        next_height: wt.tip.height + 1,
        hash: wt.tip.hash,
        prev_hash: wt.tip.prev_hash,
        timestamp: wt.tip.timestamp,
        note_root: wt.tip.note_root,
        nullifier_root: wt.tip.nullifier_root,
        value_pools_root: wt.tip.value_pools_root,
        turnstile_root: wt.tip.turnstile_root,
        validator_set_root: wt.tip.validator_set_root,
        note_tree_size: wt.tip.note_tree_size,
        nullifier_tree_size: wt.tip.nullifier_tree_size,
        fee_step: wt.tip.fee_step,
        tip_target: wt.tip.tip_target,
        expected_target: expectedTarget.toString(),
        ts: now
      };
      const body = JSON.stringify(payload);
      headerCtx = buildHeaderContext(env, quota, wt.chain.genesis_hash || headerCtx.genesisHash);
      const headers = {
        "Content-Type": "application/json; charset=utf-8",
        "Cache-Control": `public, max-age=${WORK_CACHE_TTL_SECONDS}`,
        ETag: etagFor(body)
      };
      if (request.headers.get("if-none-match") === headers.ETag) {
        return finalize(
          new Response(null, { status: 304, headers: { ...headers, ...commonHeaderObject(headerCtx) } }),
          headerCtx
        );
      }
      const res = makeResponse(200, body, headers, headerCtx);
      await cachePut(env, ctx, canonicalPath, res);
      return finalize(res, headerCtx);
    }
    if (method === "GET" && path === "/v1/pow") {
      const readLease = await quota.acquire("rows_read");
      if (!readLease.ok) {
        headerCtx = baseCtx();
        return breakerResponse(readLease, headerCtx);
      }
      quota.consume("rows_read", 2);
      const r = await doRpc(env, `/internal/pow-window?count=${LWMA1_N + 1}&now=${nowOf(env)}`);
      if (r.status !== 200) throw mapDoError(r);
      const win = r.body;
      const expectedTarget = lwma1NextTarget(BigInt(win.tip.tip_target), windowTimestamps(win.window));
      const payload = {
        ok: true,
        chain_id: win.chain.chain_id,
        network_id: win.chain.network_id,
        genesis_hash: win.chain.genesis_hash,
        circuit_version: win.chain.circuit_version,
        height: win.tip.height,
        hash: win.tip.hash,
        timestamp: win.tip.timestamp,
        next_height: win.tip.height + 1,
        tip_target: win.tip.tip_target,
        expected_target: expectedTarget.toString(),
        window: win.window,
        ts: nowOf(env)
      };
      const body = JSON.stringify(payload);
      headerCtx = buildHeaderContext(env, quota, win.chain.genesis_hash || headerCtx.genesisHash);
      const headers = { "Cache-Control": "public, max-age=2", ETag: etagFor(body) };
      if (request.headers.get("if-none-match") === headers.ETag) {
        return finalize(
          new Response(null, { status: 304, headers: { ...headers, ...commonHeaderObject(headerCtx) } }),
          headerCtx
        );
      }
      return finalize(makeResponse(200, body, headers, headerCtx), headerCtx);
    }
    if (method === "POST" && path === "/v1/block") {
      const blockMinerId = request.headers.get("x-lec-miner-id");
      if (blockMinerId && MINER_ID_RE.test(blockMinerId)) {
        const btok = bucketsFor(env).block.take(blockMinerId, nowOf(env));
        if (!btok.ok) {
          headerCtx = baseCtx();
          const err = new LecError(
            "E-1101",
            "RATE_LIMITED: /v1/block token bucket empty (burst 2, refill 1 token / 30 s)",
            { retryAfterSeconds: btok.retryAfterSeconds }
          );
          return finalize(errorResponse(err, headerCtx), headerCtx);
        }
      }
      const declared = request.headers.get("content-length");
      if (declared !== null) {
        const n = Number(declared);
        if (!Number.isFinite(n) || n < 0 || n > MAX_BLOCK_BYTES) {
          throw new LecError("E-1106", `PAYLOAD_TOO_LARGE: content-length ${declared} exceeds ${MAX_BLOCK_BYTES} B`);
        }
      }
      const raw = await readBodyCapped(request, MAX_BLOCK_BYTES);
      const block = parseBlockWire(raw);
      const parsedBundles = block.bundles.map((b) => parseBundle(b));
      assertBlockShape(parsedBundles);
      const activeVersion = Number(env.CIRCUIT_VERSION ?? String(ACTIVE_CIRCUIT_VERSION));
      for (const b of parsedBundles) {
        if (b.circuitVersion !== activeVersion) {
          throw new LecError(
            "E-1109",
            `UNKNOWN_CIRCUIT_VERSION: bundle circuit_version ${b.circuitVersion} != active ${activeVersion}`
          );
        }
      }
      if (block.header.height > BigInt(Number.MAX_SAFE_INTEGER) || block.header.timestamp > BigInt(Number.MAX_SAFE_INTEGER)) {
        throw new LecError("E-1110", "POW_INVALID: header height/timestamp outside the safe integer range");
      }
      const readLease = await quota.acquire("rows_read");
      if (!readLease.ok) {
        headerCtx = baseCtx();
        return breakerResponse(readLease, headerCtx);
      }
      quota.consume("rows_read", 2);
      const w = await doRpc(env, `/internal/pow-window?count=${LWMA1_N + 1}&now=${nowOf(env)}`);
      if (w.status !== 200) throw mapDoError(w);
      const win = w.body;
      const recentTimestamps = windowTimestamps(win.window);
      const expectedTarget = lwma1NextTarget(BigInt(win.tip.tip_target), recentTimestamps);
      headerCtx = buildHeaderContext(env, quota, win.chain.genesis_hash || headerCtx.genesisHash);
      const checked = validateHeaderAgainstTip({
        header: block.header,
        tip: win.tip,
        domain: {
          genesisHash: win.chain.genesis_hash,
          chainId: win.chain.chain_id,
          networkId: win.chain.network_id,
          circuitVersion: win.chain.circuit_version
        },
        recentTimestampsAsc: recentTimestamps,
        expectedTarget,
        nowSec: nowOf(env)
      });
      assertEmptyBlockAllowed({
        bundleCount: parsedBundles.length,
        consecutiveEmptyBlocks: win.consecutive_empty_blocks,
        verifiedPendingTxs: win.mempool.verified_pending
      });
      if (parsedBundles.length > 0) {
        const rv = await resolveVerifier(env);
        if (rv.kind === "failed") throw new LecError("E-1114", `VERIFIER_UNAVAILABLE: ${rv.message}`);
        if (rv.kind === "none") {
          throw new LecError(
            "E-1114",
            "VERIFIER_UNAVAILABLE: no proof verifier configured; block bundles cannot be attested"
          );
        }
        for (let i = 0; i < parsedBundles.length; i++) {
          const b = parsedBundles[i];
          const ok = rv.kind === "custom" ? await rv.fn(b) : await rv.verifier.verifyBundle(b);
          if (!ok) throw new LecError("E-1103", `PROOF_INVALID: Groth16 gate rejected bundle ${i} of the block`);
        }
      }
      const writeLease = await quota.acquire("rows_written");
      if (!writeLease.ok) {
        headerCtx = baseCtx();
        return breakerResponse(writeLease, headerCtx);
      }
      quota.consume("rows_written", 4);
      const r = await doRpc(env, "/internal/block", {
        method: "POST",
        body: {
          candidate: {
            height: Number(block.header.height),
            hash: checked.hash,
            prevHash: toHex(block.header.prevHash),
            timestamp: Number(block.header.timestamp),
            target: checked.target256,
            nonce: block.header.nonce.toString(),
            header_hex: toHex(block.headerBytes),
            bundles: block.bundles.map((b) => ({ bytes_hex: toHex(b), proofVerified: true })),
            qc: null,
            transition: null
          },
          nowSec: nowOf(env)
        }
      });
      if (r.status !== 202 && r.status !== 200) throw mapDoError(r);
      const admitted = r.body ?? {};
      headerCtx = buildHeaderContext(env, quota, headerCtx.genesisHash);
      return finalize(
        jsonResponse2(
          202,
          { ...admitted, ok: true, hash: checked.hash, status: "accepted" },
          headerCtx,
          { "Cache-Control": "no-store" }
        ),
        headerCtx
      );
    }
    const bundleMatch = /^\/v1\/bundles\/(\d+)$/.exec(path);
    if (method === "GET" && bundleMatch) {
      headerCtx = baseCtx();
      const height = Number(bundleMatch[1]);
      const canonicalPath = `/v1/bundles/${height}`;
      const hit = await cacheMatch(env, canonicalPath);
      if (hit) return finalize(fromCache(hit, headerCtx, request), headerCtx);
      const readLease = await quota.acquire("rows_read");
      if (!readLease.ok) return breakerResponse(readLease, headerCtx);
      quota.consume("rows_read", 2);
      const r = await doRpc(env, `/internal/bundles/${height}`);
      if (r.status === 404) {
        const err = new LecError("E-0404", `bundle for height ${height} not found`);
        const res2 = jsonResponse2(404, err.toBody(), headerCtx, { "Cache-Control": "public, max-age=30" });
        await cachePut(env, ctx, canonicalPath, res2);
        return finalize(res2, headerCtx);
      }
      if (r.status !== 200) throw mapDoError(r);
      const data = r.body;
      const body = JSON.stringify({ ok: true, ...data });
      const headers = {
        "Cache-Control": "public, max-age=31536000, immutable",
        ETag: `"${data.sha256}"`
      };
      const res = makeResponse(200, body, headers, headerCtx);
      await cachePut(env, ctx, canonicalPath, res);
      if (request.headers.get("if-none-match") === headers.ETag) {
        return finalize(
          new Response(null, { status: 304, headers: { ...headers, ...commonHeaderObject(headerCtx) } }),
          headerCtx
        );
      }
      return finalize(res, headerCtx);
    }
    const receiptMatch = /^\/v1\/archive\/receipt\/(\d+)$/.exec(path);
    if (method === "GET" && receiptMatch) {
      const readLease = await quota.acquire("rows_read");
      if (!readLease.ok) {
        headerCtx = baseCtx();
        return breakerResponse(readLease, headerCtx);
      }
      quota.consume("rows_read", 2);
      const epoch = Number(receiptMatch[1]);
      const r = await doRpc(env, `/internal/archive/receipt/${epoch}`);
      if (r.status === 404) {
        const err = new LecError("E-0404", `archive receipt for epoch ${epoch} not found`);
        headerCtx = baseCtx();
        return finalize(errorResponse(err, headerCtx), headerCtx);
      }
      if (r.status !== 200) throw mapDoError(r);
      const body = JSON.stringify({ ok: true, ...r.body });
      headerCtx = buildHeaderContext(env, quota, headerCtx.genesisHash);
      const headers = { "Cache-Control": "public, max-age=30", ETag: etagFor(body) };
      if (request.headers.get("if-none-match") === headers.ETag) {
        return finalize(
          new Response(null, { status: 304, headers: { ...headers, ...commonHeaderObject(headerCtx) } }),
          headerCtx
        );
      }
      return finalize(makeResponse(200, body, headers, headerCtx), headerCtx);
    }
    if (method === "GET" && path === "/v1/peers") {
      const now = nowOf(env);
      const rawKey = env.NODE_SIGNING_KEY?.trim();
      let seed = null;
      let nodeId = null;
      if (rawKey) {
        try {
          seed = parseNodeSigningKey(rawKey);
          nodeId = await deriveEd25519PublicKey(seed);
        } catch (err) {
          logPeersSignError(env, err);
          seed = null;
          nodeId = null;
        }
      }
      const serveStoredOnly = async () => {
        const readLease2 = await quota.acquire("rows_read");
        if (!readLease2.ok) {
          headerCtx = baseCtx();
          return breakerResponse(readLease2, headerCtx);
        }
        quota.consume("rows_read", 2);
        const r2 = await doRpc(env, `/internal/peers?now=${now}`);
        if (r2.status !== 200) throw mapDoError(r2);
        const cards = (r2.body?.cards ?? []).slice(0, PEERS_MAX);
        const body2 = JSON.stringify({ cards, self_signed: false, node_id: null });
        headerCtx = buildHeaderContext(env, quota, headerCtx.genesisHash);
        const headers2 = {
          "Cache-Control": `public, max-age=${PEERS_HTTP_CACHE_SECONDS}`,
          ETag: etagFor(body2)
        };
        if (request.headers.get("if-none-match") === headers2.ETag) {
          return finalize(new Response(null, { status: 304, headers: { ...headers2, ...commonHeaderObject(headerCtx) } }), headerCtx);
        }
        return finalize(makeResponse(200, body2, headers2, headerCtx), headerCtx);
      };
      if (!seed || !nodeId) return serveStoredOnly();
      const cacheTtl = Math.min(
        PEERS_HTTP_CACHE_SECONDS,
        Math.max(30, intEnv(env.PEERS_CACHE_TTL_SECONDS, SELF_CARD_CACHE_TTL_SECONDS))
      );
      const publicUrl = (env.NODE_PUBLIC_URL?.trim() || url.origin).replace(/\/+$/, "");
      const capabilities = selfCardCapabilities(env);
      const soloEnabled = env.NODE_SOLO_ENABLED !== "0";
      const soloReqPerDay = Math.min(
        SOLO_REQ_CAP,
        Math.max(0, intEnv(env.NODE_SOLO_REQ_PER_DAY, SOLO_REQ_CAP))
      );
      const soloMaxClients = Math.min(
        32,
        Math.max(1, intEnv(env.NODE_SOLO_MAX_CLIENTS, SOLO_MAX_CLIENTS))
      );
      const soloMinIntervalS = Math.min(
        3600,
        Math.max(SOLO_MIN_INTERVAL_S, intEnv(env.NODE_SOLO_MIN_INTERVAL_S, SOLO_MIN_INTERVAL_S))
      );
      const operatorId = env.NODE_OPERATOR_ID?.trim() || `ed25519:${nodeId}`;
      const cacheKey2 = [
        nodeId,
        publicUrl,
        env.CHAIN_ID ?? "",
        env.NETWORK_ID ?? "",
        env.GENESIS_HASH ?? "",
        capabilities.join(","),
        soloEnabled ? `solo:${soloReqPerDay}:${soloMaxClients}:${soloMinIntervalS}` : "solo:off",
        operatorId
      ].join("|");
      if (selfRegistryCache && selfRegistryCache.cacheKey === cacheKey2 && now < selfRegistryCache.expiresAtSec) {
        headerCtx = buildHeaderContext(env, quota, headerCtx.genesisHash);
        const headers2 = {
          "Cache-Control": `public, max-age=${cacheTtl}`,
          ETag: selfRegistryCache.etag
        };
        if (request.headers.get("if-none-match") === headers2.ETag) {
          return finalize(new Response(null, { status: 304, headers: { ...headers2, ...commonHeaderObject(headerCtx) } }), headerCtx);
        }
        return finalize(makeResponse(200, selfRegistryCache.body, headers2, headerCtx), headerCtx);
      }
      const readLease = await quota.acquire("rows_read");
      if (!readLease.ok) {
        headerCtx = baseCtx();
        return breakerResponse(readLease, headerCtx);
      }
      quota.consume("rows_read", 2);
      const r = await doRpc(env, `/internal/peers/sign?now=${now}`);
      if (r.status !== 200) throw mapDoError(r);
      const payload = r.body ?? {};
      const stored = Array.isArray(payload.cards) ? payload.cards : [];
      const state = parsePeerSigningState(payload.state);
      if (!state) {
        const err = new LecError("E-1102", "peer signing state unavailable from DO");
        return finalize(errorResponse(err, buildHeaderContext(env, quota, headerCtx.genesisHash)), headerCtx);
      }
      let selfCard = null;
      try {
        selfCard = await buildSelfCard(
          {
            url: publicUrl,
            genesis_hash: state.genesis_hash,
            chain_id: state.chain_id,
            network_id: state.network_id,
            operator_id: operatorId,
            storage_backend: state.storage_backend,
            capabilities,
            height: state.height,
            finalized_height: state.finalized_height,
            head_root: state.head_hash,
            checkpoint_hash: state.finalized_hash,
            pvk_sha256: state.pvk_sha256,
            soloEnabled,
            soloReqPerDay,
            soloMaxClients,
            soloMinIntervalS,
            nowSec: now,
            ttlSeconds: PEER_CARD_MAX_TTL_SECONDS
          },
          seed
        );
      } catch (err) {
        logPeersSignError(env, err);
        const body2 = JSON.stringify({ cards: stored.slice(0, PEERS_MAX), self_signed: false, node_id: null });
        headerCtx = buildHeaderContext(env, quota, headerCtx.genesisHash);
        const headers2 = {
          "Cache-Control": `public, max-age=${cacheTtl}`,
          ETag: etagFor(body2)
        };
        if (request.headers.get("if-none-match") === headers2.ETag) {
          return finalize(new Response(null, { status: 304, headers: { ...headers2, ...commonHeaderObject(headerCtx) } }), headerCtx);
        }
        return finalize(makeResponse(200, body2, headers2, headerCtx), headerCtx);
      }
      const merged = [selfCard, ...stored.filter((c) => c?.node_id?.toLowerCase() !== nodeId)].slice(
        0,
        PEERS_MAX
      );
      const body = JSON.stringify({ cards: merged, self_signed: true, node_id: nodeId });
      const etag = etagFor(body);
      const expiresAtSec = Math.min(now + cacheTtl, selfCard.valid_until - 60);
      selfRegistryCache = { cacheKey: cacheKey2, body, etag, signedAtSec: now, expiresAtSec, nodeId };
      headerCtx = buildHeaderContext(env, quota, headerCtx.genesisHash);
      const headers = {
        "Cache-Control": `public, max-age=${cacheTtl}`,
        ETag: etag
      };
      if (request.headers.get("if-none-match") === etag) {
        return finalize(new Response(null, { status: 304, headers: { ...headers, ...commonHeaderObject(headerCtx) } }), headerCtx);
      }
      return finalize(makeResponse(200, body, headers, headerCtx), headerCtx);
    }
    if (method === "GET" && path === "/v1/subtrees") {
      const poolRaw = url.searchParams.get("pool");
      const startRaw = url.searchParams.get("start");
      const countRaw = url.searchParams.get("count");
      const pool = poolRaw === null ? 1 : Number(poolRaw);
      const start = startRaw === null ? 0 : Number(startRaw);
      const count = countRaw === null ? 4 : Number(countRaw);
      if (!Number.isSafeInteger(pool) || pool < 0 || pool > 255) {
        throw new LecError("E-1103", `subtrees: pool must be an integer in [0, 255] (got ${String(poolRaw)})`);
      }
      if (!Number.isSafeInteger(start) || start < 0) {
        throw new LecError("E-1103", `subtrees: start must be a non-negative safe integer (got ${String(startRaw)})`);
      }
      if (!Number.isSafeInteger(count) || count < 1 || count > 64) {
        throw new LecError("E-1103", `subtrees: count must be in [1, 64] (got ${String(countRaw)})`);
      }
      const readLease = await quota.acquire("rows_read");
      if (!readLease.ok) {
        headerCtx = baseCtx();
        return breakerResponse(readLease, headerCtx);
      }
      quota.consume("rows_read", 2);
      const r = await doRpc(env, `/internal/subtrees?pool=${pool}&start=${start}&count=${count}`);
      if (r.status !== 200) throw mapDoError(r);
      const body = JSON.stringify(r.body);
      headerCtx = buildHeaderContext(env, quota, headerCtx.genesisHash);
      const headers = { "Cache-Control": "public, max-age=15", ETag: etagFor(body) };
      if (request.headers.get("if-none-match") === headers.ETag) {
        return finalize(new Response(null, { status: 304, headers: { ...headers, ...commonHeaderObject(headerCtx) } }), headerCtx);
      }
      return finalize(makeResponse(200, body, headers, headerCtx), headerCtx);
    }
    if (method === "GET" && path === "/v1/compact") {
      const startRaw = url.searchParams.get("start");
      const countRaw = url.searchParams.get("count");
      const start = startRaw === null ? 0 : Number(startRaw);
      const count = countRaw === null ? 20 : Number(countRaw);
      if (!Number.isSafeInteger(start) || start < 0) {
        throw new LecError("E-1103", `compact: start must be a non-negative safe integer (got ${String(startRaw)})`);
      }
      if (!Number.isSafeInteger(count) || count < 1 || count > 64) {
        throw new LecError("E-1103", `compact: count must be in [1, 64] (got ${String(countRaw)})`);
      }
      const readLease = await quota.acquire("rows_read");
      if (!readLease.ok) {
        headerCtx = baseCtx();
        return breakerResponse(readLease, headerCtx);
      }
      quota.consume("rows_read", 2);
      const r = await doRpc(env, `/internal/compact?start=${start}&count=${count}`);
      if (r.status !== 200) throw mapDoError(r);
      const body = JSON.stringify(r.body);
      headerCtx = buildHeaderContext(env, quota, headerCtx.genesisHash);
      const headers = { "Cache-Control": "public, max-age=5", ETag: etagFor(body) };
      if (request.headers.get("if-none-match") === headers.ETag) {
        return finalize(new Response(null, { status: 304, headers: { ...headers, ...commonHeaderObject(headerCtx) } }), headerCtx);
      }
      return finalize(makeResponse(200, body, headers, headerCtx), headerCtx);
    }
    const headerMatch = /^\/v1\/headers\/(\d+)$/.exec(path);
    if (method === "GET" && headerMatch) {
      const heightParam = headerMatch[1];
      const readLease = await quota.acquire("rows_read");
      if (!readLease.ok) {
        headerCtx = baseCtx();
        return breakerResponse(readLease, headerCtx);
      }
      quota.consume("rows_read", 2);
      const r = await doRpc(env, `/internal/headers/${heightParam}`);
      if (r.status === 404) {
        const err = new LecError("E-0404", `header for height ${heightParam} not found`);
        return finalize(errorResponse(err, baseCtx()), headerCtx);
      }
      if (r.status !== 200) throw mapDoError(r);
      const body = JSON.stringify({ ok: true, ...r.body });
      headerCtx = buildHeaderContext(env, quota, headerCtx.genesisHash);
      const headers = { "Cache-Control": "public, max-age=30", ETag: etagFor(body) };
      if (request.headers.get("if-none-match") === headers.ETag) {
        return finalize(new Response(null, { status: 304, headers: { ...headers, ...commonHeaderObject(headerCtx) } }), headerCtx);
      }
      return finalize(makeResponse(200, body, headers, headerCtx), headerCtx);
    }
    if (method === "GET" && (path === "/v1/value-pools" || path === "/v1/turnstile")) {
      const readLease = await quota.acquire("rows_read");
      if (!readLease.ok) {
        headerCtx = baseCtx();
        return breakerResponse(readLease, headerCtx);
      }
      quota.consume("rows_read", 2);
      const r = await doRpc(env, "/internal/value-pools");
      if (r.status !== 200) throw mapDoError(r);
      const body = JSON.stringify({ ok: true, ...r.body });
      headerCtx = buildHeaderContext(env, quota, headerCtx.genesisHash);
      const headers = { "Cache-Control": "public, max-age=15", ETag: etagFor(body) };
      if (request.headers.get("if-none-match") === headers.ETag) {
        return finalize(new Response(null, { status: 304, headers: { ...headers, ...commonHeaderObject(headerCtx) } }), headerCtx);
      }
      return finalize(makeResponse(200, body, headers, headerCtx), headerCtx);
    }
    if (method === "GET" && path === "/v1/fee-schedule") {
      const readLease = await quota.acquire("rows_read");
      if (!readLease.ok) {
        headerCtx = baseCtx();
        return breakerResponse(readLease, headerCtx);
      }
      quota.consume("rows_read", 2);
      const r = await doRpc(env, "/internal/fee-schedule");
      if (r.status !== 200) throw mapDoError(r);
      const body = JSON.stringify({ ok: true, ...r.body });
      headerCtx = buildHeaderContext(env, quota, headerCtx.genesisHash);
      const headers = { "Cache-Control": "public, max-age=15", ETag: etagFor(body) };
      if (request.headers.get("if-none-match") === headers.ETag) {
        return finalize(new Response(null, { status: 304, headers: { ...headers, ...commonHeaderObject(headerCtx) } }), headerCtx);
      }
      return finalize(makeResponse(200, body, headers, headerCtx), headerCtx);
    }
    throw new LecError("E-0404", `unknown route ${method} ${path}`);
  } catch (err) {
    if (err instanceof LecError) {
      return finalize(errorResponse(err, headerCtx), headerCtx);
    }
    const msg = err instanceof Error ? err.message : String(err);
    const lecErr = new LecError("E-1102", `edge failure: ${msg}`);
    return finalize(errorResponse(lecErr, headerCtx), headerCtx);
  } finally {
    const finalStatus = response ? response.status : 500;
    try {
      logRequest(env, { method, path, status: finalStatus, ms: Date.now() - t0 });
    } catch {
    }
  }
}
function mapDoError(r) {
  const b = r.body ?? {};
  const code = b.error?.lec_code ?? "E-1102";
  const known = code in ERROR_HTTP_STATUS ? code : "E-1102";
  const retry = typeof b.retry_after_s === "number" && Number.isFinite(b.retry_after_s) && b.retry_after_s > 0 ? { retryAfterSeconds: b.retry_after_s } : {};
  return new LecError(known, b.error?.message ?? `DO returned HTTP ${r.status}`, retry);
}
function commonHeaderObject(ctx) {
  const h = new Headers();
  applyCommonHeaders(h, ctx);
  const out = {};
  h.forEach((v, k) => {
    out[k] = v;
  });
  return out;
}
async function runWatchdogCron(env, nowSec) {
  const now = nowSec ?? nowOf(env);
  const snap = await fetchAccountUsage(env, now, env.FETCH);
  try {
    await persistWatchdog((p, init) => doRpc(env, p, init), snap);
  } catch {
  }
  if (env.LOGGER) {
    env.LOGGER.log(JSON.stringify({ event: "watchdog_cron", state: snap.state, external_ratio: snap.external_ratio }));
  }
  return snap;
}
var worker_default = {
  async fetch(request, env, ctx) {
    return handleRequest(request, env, ctx ?? {});
  },
  async scheduled(controller, env, ctx) {
    void controller;
    const p = runWatchdogCron(env);
    if (ctx?.waitUntil) ctx.waitUntil(p);
    else await p;
  }
};

// src/entry.ts
var entry_default = {
  async fetch(request, env, ctx) {
    return worker_default.fetch(request, injectGateWasm(env, gateWasm), ctx ?? {});
  },
  async scheduled(controller, env, ctx) {
    return worker_default.scheduled(controller, injectGateWasm(env, gateWasm), ctx ?? {});
  }
};
export {
  ChainDO,
  entry_default as default
};
