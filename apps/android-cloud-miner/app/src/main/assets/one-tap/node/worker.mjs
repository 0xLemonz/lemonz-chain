// src/entry.ts
import gateWasm from "./gate.wasm";
import gateV2Wasm from "./gate_v2.wasm";
import gateV3Wasm from "./gate_v3.wasm";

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
var MAX_MASP_PROOFS_PER_BLOCK = 2;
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
var LECT1_MAGIC = "LECT1";
var LECT1_MAGIC_BYTES = 5;
var LECT1_VERSION = 1;
var LECT1_KIND_TRANSFER = 1;
var LECT1_KIND_MINT = 2;
var LECT1_KIND_SHIELD = 3;
var LECT1_NETWORK_ID = 84;
var LECT1_MAX_TX_BYTES = 8192;
var LECT1_MAX_INPUTS = 8;
var LECT1_MAX_OUTPUTS = 16;
var LECT1_BASE_BYTES = 51;
var LECT1_INPUT_BYTES = 130;
var LECT1_OUTPUT_BYTES = 28;
var LECT1_MINT_TAIL_BYTES = 104;
var LECT1_SHIELD_TAIL_BYTES = 40;
var LECT1_SHIELD_FEE_LEM = 0n;
var LECT1_SHIELD_SIGHASH_DOMAIN = "LEC_SHIELD_V1\0";
var LECT1_MAX_SHIELD_OUTPUTS = 16;
var LECT1_MIN_SHIELD_BYTES = 51 + 130 + 40 + 4;
var LECT1_SHIELD_MAX_TX_BYTES = 4096;
var LECSHIELD1_MEDIA_TYPE = "application/lecshield1";
var LECUNSHIELD1_MEDIA_TYPE = "application/lecunshield1";
var LECS2_MEDIA_TYPE = "application/lecs2";
var LECUNSHIELD2_MEDIA_TYPE = "application/lecunshield2";
var LECS2_SUBMIT_MAX_BYTES = 2048;
var VALUE_POOLS_ROOT_V2_DOMAIN = "LEC_VALUE_POOLS_V2\0";
var TURNSTILE_ROOT_V1_DOMAIN = "LEC_TURNSTILE_V1\0";
var PENDING_CM_TTL_SECONDS = 3600;
var WORK_PUBLIC_HEX_RAW_BUDGET = 5e3;
var SYNC_MAX_VERIFY_WEIGHT = 8;
var LECT1_TRAILER_BYTES = 4;
var LECT1_MAX_VALUE_LEM = 10n ** 16n;
var PUBLIC_MEMPOOL_CAP = 256;
var PUBLIC_BLOCK_MAX_TXS = 8;
var LECBLK2_MAGIC = "LECBLK2";
var LECBLK3_MAGIC = "LECBLK3";
var LECBLK4_MAGIC = "LECBLK4";
var LECBLK5_MAGIC = "LECBLK5";
var PUBLIC_UTXO_ROOT_DOMAIN = "LEC_PUBLIC_UTXO_ROOT_V1\0";
var LECT1_SIGHASH_DOMAIN = "LECT1_SIGN_V1\0";
var LECT1_TXID_DOMAIN = "LECT1_TXID_V1\0";
var LECT1_ACCOUNT_DOMAIN = "LEC_TU_ED25519_V1";
var QC_SIGNING_DOMAIN = "LEC_QC_V1\0";
var MAX_SUPPLY_LEM = 21000000n * 100000000n;
var FINALITY_MODEL = "single-operator testnet bootstrap set (7 keys, 5/7)";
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
var MAX_WORK_RESPONSE_BYTES = 32 * 1024;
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
  "E-1114": 503,
  "E-1115": 409,
  "E-1116": 410,
  "E-1117": 409,
  "E-1118": 409,
  "E-1119": 409,
  "E-1120": 429,
  "E-1121": 400,
  "E-1122": 403,
  "E-1123": 410,
  "E-1124": 400,
  "E-1125": 409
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
  "E-1114": "VERIFIER_UNAVAILABLE",
  "E-1115": "TURNSTILE_VIOLATION",
  "E-1116": "SHIELDED_ONLY_CHAIN",
  "E-1117": "BATCH_FULL",
  "E-1118": "BATCH_NOT_READY",
  "E-1119": "BATCH_EXPIRED",
  "E-1120": "ASSET_CAP_REACHED",
  "E-1121": "ASSET_ID_INVALID",
  "E-1122": "MINT_NOT_AUTHORIZED",
  "E-1123": "LEGACY_SOURCE_FORBIDDEN",
  "E-1124": "V3_NOT_ACTIVE",
  "E-1125": "TURNSTILE_UNDERFLOW"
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
    this.httpStatus = opts.httpStatus ?? ERROR_HTTP_STATUS[lecCode];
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
function decodeFaucetAddressPayload(input) {
  const checked = validateFaucetAddress(input);
  if (!checked.ok) return checked;
  const s = checked.address;
  const sep = s.lastIndexOf("1");
  const hrp = s.slice(0, sep);
  const data = [];
  for (const ch of s.slice(sep + 1)) data.push(CHARSET.indexOf(ch));
  const bytes = convertBits(data.slice(0, -6), 5, 8, false);
  if (!bytes) return { ok: false, reason: "address payload is malformed" };
  return { ok: true, hrp, kind: checked.kind, payload: Uint8Array.from(bytes) };
}
function decodeTransparentAccountId(input) {
  const checked = validateFaucetAddress(input);
  if (!checked.ok) return checked;
  if (checked.kind !== "transparent-tu") {
    return { ok: false, reason: "LECT1 public path requires a transparent tut\u2026 address (shielded zut\u2026 has no public account_id)" };
  }
  const dec = decodeFaucetAddressPayload(checked.address);
  if (!dec.ok) return dec;
  if (dec.payload.length !== 22) return { ok: false, reason: "transparent address payload has the wrong length" };
  return { ok: true, accountId: dec.payload.slice(2, 22), address: checked.address };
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

// src/poseidon1-bn254-params.ts
var POSEIDON1_BN254_PARAMS_SHA256 = "1bfa5f1379b5ba72dfed97670b8c4d75599a5dac26fad7e68c01775c791fdcb5";
var POSEIDON1_BN254_MDS = [
  ["14592161914559516814830937163504850059032242933610689562465469457717205663745", "16416182153879456416684804308942956316411273300312025757773653139931856371713", "8755297148735710088898562298102910035419345760166413737479281674630323398247"],
  ["16416182153879456416684804308942956316411273300312025757773653139931856371713", "8755297148735710088898562298102910035419345760166413737479281674630323398247", "18240202393199396018538671454381062573790303667013361953081836822146507079681"],
  ["8755297148735710088898562298102910035419345760166413737479281674630323398247", "18240202393199396018538671454381062573790303667013361953081836822146507079681", "3126891838834182174606629392179610726935480628630862049099743455225115499374"]
];
var POSEIDON1_BN254_ROUND_CONSTANTS = [
  ["186181498126852516828288259983298361121625186578685754585395878863504236067", "20427273168824278199358322749753805237925396571414049753749842080049793901209", "6851794775906187229654471873892601472658290673886676349798503523300656383979"],
  ["19612003286753013245348183338262629780189905989491840895606658179924567909380", "6428860502743379736603137960467678041883876348782023168266924857545484438567", "17178673747745568410781677172217771436987236319567950287685790265715482333858"],
  ["19042222585309719171383208245935609659044664087910095522288502859786224479285", "14418981948220974048233688210364365230105200205000271557538077689050766746340", "4108691024577001276053232610030015491706224489683539472826977846623321821066"],
  ["10614909987388715936529282637947366780927870671357500577595957383873339682572", "15266723458109893065903896489143545162731761220813534624238814470618522113193", "13322058202695033576956210390185328964839067838514463392644585865122944430509"],
  ["7964789652983835267600437779074323619421865897655108599866442888953528640213", "4453553409118677486954969684580124499397166763565580349051390963664661752648", "12289577772495310834048858808876527082839987251307842550371152617516817298482"],
  ["18495160913535762237659525588020576153027548184902588468106812727364623039510", "9459639159863709310371146803494527573426255289067924888592232425245224018726", "406174252533158367388719741088106733203894360595670269752022075983234213742"],
  ["13664435369692648326266148864470453258886600830745978428174465471231429435067", "20175417712939061109117328172131215041302586352172546910516772038751000919348", "7193171173477355789798721960188621984687332900389046084903533272598965917680"],
  ["1095677781955607991720343164349174060002421006755680705167767703946508871863", "16386225725639232577710518887867733161673593338845510767960081919683908528762", "8286383882021236874335121233375397059335501042005862507811495311858783410494"],
  ["8986973615511892055492507613817578754614725477987684840313046828703403237813", "1350322591378308170958983570473523680704450038483796595237546053746116690577", "17289194638181974653594082895284781780896362686737070541436232900509225447425"],
  ["20071095159468277254398047204066158807708749365322622120306191475438122049388", "14937653689792881465392908196891022982118463144518378130411585354488041097348", "13735018734321910927206212817344483110272508179762170663383226994735286672154"],
  ["12157346233142299142807219318928026000614525333383742017027467841359900056008", "82577514321479708837966043580489165716835995958844669737365822048946442227", "19388943952849651316931718211191317406029104111981997407814273122896846507229"],
  ["14732601801503664935397201341183153752341770680032602449167608494893909536913", "4019667000427998353961046870014873232201146287686668754778002617731473291501", "17834764244636942517378719454322574996500019234460169645127027973097566346227"],
  ["10031115633943061579852066143539316575974251189317950063341014169734197841012", "16305345891519022000834020639825222287357427375646286254884201676186029000192", "14064138895910293096370628231500651023548155947612371754200798564730362499561"],
  ["17711288982798863438566692175711385423847771983666542751522115239165306861915", "9893102454426872360147862668544448884136195637271124628486332734925880367999", "6347169319700276981187071415466524263812391751741894613846073382709632239551"],
  ["1657952040044385430713614194177507588259526214461426878211842073011601415874", "18511897791558709886667135492535711922996375514703075303126831145286608043132", "5694518388630567221605467404398576168869601383157112677863015744689244456511"],
  ["20645086676791381238963066895785303084875653961826652121431446320839285333629", "17582474741801827633167485887792660082085371240858039509097394953108601998588", "11263235345409403130841620680998014765426107285706691964239067732989659007323"],
  ["940953084793302985810985587710036985807727679225730596176112208844685412018", "5192595640982710453980924949883339515916861184916155248297432537771582545169", "18063356177534240285319169179131201218591587740424887385466065966589491784101"],
  ["16911080722353216275872724361673184815393576256604259372839335475739545616191", "17973846949801262143237229649628487206071265117488562613299058349535715842146", "20663428264298235299929011206599204476565895060978216620003360427279263025782"],
  ["7424964907474046108039736016051837222421026146643240197541264221603171092338", "6591217705057671178367262313284166371752439598862677864457885386093713407828", "8583914773116597374727433977212070513618799284725090941575119539406455235013"],
  ["15469117961512678054205512911823102464093923675988939981886569442747811795041", "1773502256422514613914831512916519982493639734019452631610208635832205966465", "3284881648590681820920415199496914097366531352812864257164781303687784817478"],
  ["5353584904685932535916752035351118679289289211587239856682163086442070980621", "12247555342883042657112055117081391962639807905522011690097025073161821665100", "826920391831422827055807534239510431608300872783845545775374978839437851592"],
  ["5971320677354917862380578283633741709120878033486432547635468230201081999688", "10599205928915799711857210251006039029422561406156508241740762708861136350678", "3308075214620386673906851693833066206958773307288360461307052891329930551902"],
  ["589288603824773331182252152412356868366643135166161782453002441203444604773", "15610601325308703134811518397331263279419284853614019710142225648308061872150", "7929395261601208043757538298235954391844475592718005377018241172474944572806"],
  ["2684475104772809476573363093872908709189048923059846854205653133313452287805", "1694097032172249492414754617035318189991882044286154272608013901652859802098", "13527354729590995318789917869203219363924247632423570344279854786474317056053"],
  ["18519610416677972175731528261031312956864458958301281228031316269124978927812", "20050248646876834696285188625636227377042111281291338985484608954866050186269", "6686435786724513791665906383558717588481543971023796035978412616932275884649"],
  ["4426187495164639116764738093365365428622034887476442317912920581146131428704", "2167579985810473621610601128405986416715189898742526650452069762305419087662", "20790989656400216978795325069516018160290987594249327441076065029439781352620"],
  ["7644568231752652323061703271348056623747396761315297063005400928530372127425", "17176326215868909122417935132724422890188608584008805470697357189112541373346", "2597403221811929933295155198398358141583058310179026950026456431506143394435"],
  ["15322212798891440260269672566774248044760437487146311820217572726396330097879", "8527931726231042534014571603887120969205117340758780638162853951047377727142", "15273677534231597940073959071420547521815423673659413596546680952067768564524"],
  ["17035795463748201383640334452167203081247700966226930054104350457250697917471", "5723479359109982845378845670131260077979062386566711753809849457313395218742", "6711596640961825575165670369337970376700239340738579001178839826671623386626"],
  ["13107980902613194577320939299875277311913845168803324810299954914235828572251", "15859578846781878577274559117231109722745338347735054523393866476439405004250", "17798626846554181210794188427882669488706886336595365500331432204462068407381"],
  ["16433282373565572500272429138789530174950278189881935846567154365251563761086", "17779600011994534862023193070366431020928140783777441834433796898660516203115", "1437727198859026489644888467647488579077806215185128381321880434788435762997"],
  ["759000854653468615365212503558839436278973947005918763314087206129511993835", "7378286866125099533984274338196829921056488063772276742035985395976335660133", "434615939380142116642446705857920315401863729459380156852098524439384923051"],
  ["20463340321931979753931137323565357091131169070231665190341599186241662937801", "5493363542034901207446551303637665214856675674553195521234345436954138697840", "18806716996673101985095674523789023182503484532073248416077764863802690838047"],
  ["11630444305630048622525539193014902552629383830429108910010422141453159397564", "17219405739566741570901050267460492657625039037342279661196005991295636944513", "11495390782115132509753401068408573844669529179886402732839906932246025995924"],
  ["11965153002195933148090095146509291753859116006194751017049690285784903154911", "15399565534721286487954045460500755768820819164692638961823496571330904710219", "4866927261018222151331643840525660703923667597293990821880312748927309677046"],
  ["7374521509788743255113125416090749920105450633868843254912531573592298562793", "1891371075994706400351995716352872292949931499800713497759472829429102193215", "471225106330760460678289763705937795657901031096768305397197866558708783550"],
  ["658042355144115284919995539475396105348510722480997655537320620331158645014", "9970501056929672292325873467517984669210391624981067151690345999376101850624", "2651469363510799980140371250329139955379394465337746302060289858901124558912"],
  ["8198193880879808833135863187134574397806528700272698388447287129887916449580", "11305927263311726774010952900008564437525230370709370369933274083947715382395", "1247058213385418512748027383144074727693652947206892902746303461944307596870"],
  ["6300072154900701618284066587513104059161834062466354244199959072034947836357", "3974567278267206442310630741185520845239699809396309419030922569268548669956", "193535874262121257946422610594475892832546920473063638601588649337908480542"],
  ["10342163908418478452237280124219517624928506608905159511847274301364350331114", "10461353628943593866074649209470146402217197593508321140887029361874553504401", "2402601020050551125948559521024403085661251480881221087672220715868233328175"],
  ["4463809638302557936000129519373858838818179917607066775406666684264824745870", "18949068052780450192746603779356554077409206337486295090592346550376830635251", "2874916766838315873580134908565806197975424497840953006348045079913890159971"],
  ["3837936778848236719474627388757932605804708645554264398199990555038881124828", "18182803606931532752510319921249167564236764146568867181275973824849007132702", "6003457862174730803981898705921814487900603560615176357993154794466584086496"],
  ["16757806856957760584850452339257004790212640693597557225652803076392338481051", "4413671704714132314803868656521959003525740592638524363475530253952224704038", "16125960213440585888134370694411684449538784410608425911420930105296724025292"],
  ["4531539762318245973706988537616032589609465748718682542600904480216196837184", "17676817687788671266896356169755665690302870201727479297892140593537691242441", "7247408227313388611077590889908586702138819000772295252249933285783951239384"],
  ["17527582870648937206734052144293643609159071785846474708077230180878099690388", "13086148056709693124261088760176409175182201562400086788500408918204977041638", "21643374458099011340031925908709006166932235150212241576067028768384368603145"],
  ["4233726917683053874600615173431105899113756578104656838064298215907740720115", "12881306603303608162731752549603005564789815014135266069125144784030374910061", "9914224901705641914393024793840134384102910102027209947208437184388932560765"],
  ["11329398906146539464579907397200771402814430271813346079019861108123998796617", "1672938949263974961607024259499051783486618421714742411411055575065763701541", "10617285469593629391019486297241810145984163331149266707659442919240808472313"],
  ["17748270322392627441313717897188281129223596853954098924502353085922897024800", "1070543138125113485316408966179767755874145868043034721384664367299549626942", "21699609736617739004877876772466680729523561423896766167055126186490131791440"],
  ["3921654435243630713762383784872801121669933213083477673447325023122569444697", "14118902310773205583931264180474173937324814166674411409826876854673168253661", "6358181347849774341020642621440482639963083938251782385849222267690654913565"],
  ["15735458427477965613208196328393833195846852257725116116522272109781130208139", "19157654948282485371866369362031125800401931671905363550355746024830316884059", "12998123038724338405789842052478905220621867578789579307341626032274765471536"],
  ["12137923100492379139759827762150090834833472333262964472837348029694173294672", "9452370735649310734194960003596571043273664025985515463721055353835235231199", "17091331130491058516179170810747673491844415813296318242553357261894673896881"],
  ["9553322844152211416002734627694762862736017225113368528825479005415744210570", "19395753169044285585561603925462380632684423571178063552175695168255157076573", "6761679819681641075761747894766224138439185986303682839845073118301546664062"],
  ["17540553079276783162863548465069420501592686773686030356629450657602604411130", "17441746400890422689124368282499395888088703661838057339340726632139086347940", "13849019501122136466471823440213915134356326353056824091999037404297319654511"],
  ["18788936364639255732759585402085454480264994002879613385936113246801305007728", "6673248845951998835037669734215807388744035877423312447009291607156767096998", "17959517676173047815078495011233026176387594881528277233155690731472571996538"],
  ["12574787463845565344866388648934116872988834926800826573786004698471803084071", "20977159417113916343308432688746206177547571944886855486205859572739926907061", "4055981304031869882272775055543183620840426151518989819774398656652075254188"],
  ["14725163163376474472897371149760973879658167183568584162405404132501048451456", "16035283920196896137721803874165125608854336526586950459474203441743799261435", "16463979262992122559854075895018577783911513678523640504054074074782653694941"],
  ["944386276763893032896020672514249621450461703789259639865310331773447549956", "18399036825476486281205746143188043965638174461355798882035340245192052428148", "681112293984128221358572088150171437634585927129501527391284074418734231626"],
  ["12873334817659168813826786245029023206997058676795554993804807688254756728291", "6650633673557051849944477541765838567335755327955093338586190639631928127996", "3528082451998820149684116060269028548526417915584837223049869634304697448965"],
  ["6288896274105661424283295557150198457780122690102052251190831199957632188942", "6217653835597772232688080302326144939076132047538337430624250533080387246241", "155358616406974955059590582715606485932401044708457619546593255994760154298"],
  ["4914620551966027873663522099737252715712290321872715946354632259278507053343", "12119925995473998176209124456647324648276641110928761418637500999216619838444", "12625259964968042918902175575421807754892418467223711305792204846364219630961"],
  ["20787172124141322677293972003486874843366294246026940286224983744128477452528", "18730352890395304518122138752252959647818747792824520814746676865000634543997", "11586288208808225262510370103529516008822257578484698646032775265559160186634"],
  ["21627313855517065384772186554232524792203700867608642142878434559804854618415", "11013167172596728700969325449151220300916951024967244557523513912700002421320", "18777827591103356561087892768998287777958829500695407699044480753844138813331"],
  ["4874555185539724668349914262884519814865714250198737109984560198026685988662", "5142755693655866227545785646553755036346235949806941304864760793042571912721", "10805260078909690861437197145248341493954365926725461744452564300265953623056"],
  ["11816616258812044773455179057451263202813422554872490233560851415912756016595", "12796604250557974200908895217556935078170448229838009430707817431782638540345", "6000847048204758018172675965654080087346215838219424308660650347208292117144"]
];

// src/shielded-vk-embedded.ts
var SHIELDED_VK2_SHA256 = "7fb92c5dcfbf6657d96036c28fd5aee784115a0a827a439d43b601c91a02832f";
var SHIELDED_VK8_SHA256 = "f558bf1b1341844e48958cc7da1e91013a92e21f63a4ade2e14d13ab3e733f1b";
var SHIELDED_VK2_BYTES_LEN = 552;
var SHIELDED_VK8_BYTES_LEN = 1320;
var SHIELDED_VK2_B64 = "XuY5aKITuSvmX9zf12BLAUTFrEhLxBYCsAk9ZUDFpIhkhTsS3RYIN80ojCBYOAxGwcZAxPpUukRY3DtWBwTRAcNZimolB9tcEWBYkZhGJgTx9ia95TmpQRgB+AZ/sZoLz+pIHRmCHgYJxxI/+rh8fE2mv0NHbhR9lGaUlIpdNATm/rZwRM/SKmbIhgr8nn9N1pPPU61Ewog6MX3TPPHknWI51+tPw6+Gf6eChuyXg/rmSA4hFE+WJuFE991zmdsPXTFwxhL0YaBAReZRTfxt/Aph9Rs4JGQUvHXZX/FmDiMKAAAAAAAAAKJT2IHvIWXhg6zvUbl97Tp3zfTDQuwSrnJ+9OW8y8yfBMOnaZJc9Dm91B8vOtrvofDnYbR54XUku6VhO2XlZywCf1g0fBBuJUIGvcudP3sHSsoZwa8PZEnL1aJtzUP9ofZ/PPuL3HCT6ig2E1sZLJnI2qX3jmIN+oOmz4BI6cqtcAb1iXyURoEDqhkVYLHJlccDKw+rSPjvbNqPKs0zmYv/WP6i9h07vZVCk5UWgsddFlcHeImgsVOs1yun2ykfjFFj4e+uMF1+jrAefu/oYwiT71G17woxbTieB+ag0OccPIu38oBZSBzAhXIAvbj+fVcO7CaSrOukyQNAmGmvNRQmrGVnvg187LL1xnaRYAOaPyYQHip9adEPsAEH+fCggLx0WWsc+56F68obobbEX1MZb//iKNMruGyew5gon56O";
var SHIELDED_VK8_B64 = "5xin/+4/aD0QI+lqRhbv7/qXlSu5ZQ/P8selUIxlxoqLFHfQUPs88yRz+05NslvRhE7dXWhv6q2rEk9Ia2hsIPgdxroFEtC43OJQa6dUPkzQO2TBSrc1EfD8C5hiiCOqgf2u7lEtNIH3djxDjERw6Gp3ekYpv/nv/R8h7YzvegP1+D4xJmTxh07GPn10W7zlc9Rs3Um0L0k0bbibW+GpmxrJUrC5DwoXmVRhZkSUgJ7JLGu7QtPIFDGk4LoRzIEGx8pw1ZB5I2yDm0SHD9DxjLqhAlwxil5LcHl9wZbLNQ8iAAAAAAAAAIk3KJaLBN5jcMZxSlL1cHJUCsuZc4Xdr00TKQjWx4KU6m8C6z39Ef5AoVBp5/OSh5gQmUf32vHHIxtrTQVhX4rRPWaJERNJFeNR+zcNAedGQwdxi6uRFHMUd+l4yayIBS4fghl7hVATvnUlfnHXK77U2sqrKdESYyhRP6jDHToussCLV/q3GUEoRniyu0ezfuhrbEkLFgehHR5qKAGd+I9TCGiAnc16DXI/UZ6l5G6iFjupYtAWspDtfkLAbhNLm1+zCnRVQnMCcjs6K82xNJwhDlm6DE2coi18FRVAcF+WMzmlmlvGwxumsI2q1n2hp93K8Xa788CRi9K6gc8M1hJQ9/615Gy9u/89z6XZulPwr8zLdFNE4h8ZCtnxkcGHLQ3MgvAmyaMslzBqTT4tl5vM8UFp2NoAAtSKNXQARAOGP4yse8Eq+8H1vzuM2VbVqzQQCM91RuDetKpRs1jBvxcQqJLwi8gsKuLMfk9mv6CpJzJ6r7cgrJnt2I9Jz2W0lYVMbqDlwME6G7kveHo/8ZATyJ9tR+jkNY/cfxrNCIopEiUx1u3JcRBZSAfFqVbJzPd+BaM+CGzjAlQ9zpsbEiAej7GPmBc22sf6eMsWubiYbeq3KU7TaIMmr8BAwpYLF5HvSSpNWF5GMv1d8020xO9VXXG8hlGKlzNhYdaaVbSUJZJKiaiSpatU+Gv7JyiCKAtgOreEfAuEGzB9JIgtFyeP84LRifRP1XL4MpUj75AufvQ7rOyyT0mrq9U1QCvylso3iKIUjJ7qRfuM2vzRpdWxUPqslEHvZKp6bKMqztogqk4IDszbF4WE6D8eJ+dJBg0m4m9OLzPBu2h84HJwm4vozJTHtT65378dqTUf9VpsBxoo0uebF6MSNYy1a+zamYYjDbeR7ff6q0aHYHv0VKO4n7xWAabc4Ax4TCVEC6eJPoKGhr9Ywiey+niBah0oGETbG3oQdg19Gmo+BlUbx5gZEs9giPeu1nNk+uLZQmGIvaNLAbNNDk0OXxjybS2MhLOQWMIoStW66YIpLz87qDcSVIGKDuele7of/X8y+jkcUFC4uaqkhJLeGz7U5RnDF5+1jqyVQxBUYK+zJMFesQuejffijGkO5X6EL+098EpdV5NBzrUsBKpLvUITECTMB+6KafbJBQ5Nob8N1txcnE1z9WHxHhf2aQqXX4YmlpWZFWaVpoKxPkmVFfjQaYBSUq6XwVapJuHzy0EociCmeisC1A6F806It4KVcfLwAWPLcFzNcVAc9T3ouO2xpHdnLZxoQ2CIL5+wbPTWa1L5RHU3PwK6cj0RKRKibMt0QlithsSfbXiZw1mpyS2vdZxCWjdNgy8R4aJhLTPzVRtJWqdv6Ug6fhSOixdyE6B3HkVvu4HCgxHqtzsF7dms2YE1AXkAZKW0KMyuCdEHJ3oEW8ddxckgBldflCRb9Rkp4vcv";
var SHIELDED_VK2_V2_SHA256 = "0e246ab99253f8ee3a744965a3aba9e3b1fad00fef994dd307b539e1121ef6d4";
var SHIELDED_VK8_V2_SHA256 = "1c84a90c019a49088b91dca3ee681f0600b2a515a84af6304c646bd74bd19dd1";
var EMPTY_ROOTS_BN254_VECTOR_SHA256 = "9ab1a9d842ae70a3ca9c5ffb62436153fbae4b072f84c361f2f8de1b7383fc59";
var EMPTY_ROOT_BN254_HEX = "690b7d6db82b135f272dbc8323bac7ab67b83dd49d0868f84531200b5f043308";

// src/poseidon-bn254.ts
var POSEIDON_FULL_ROUNDS = 8;
var POSEIDON_PARTIAL_ROUNDS = 56;
var POSEIDON_TOTAL_ROUNDS = 64;
var BN254_FR_MODULUS = 21888242871839275222246405745257275088548364400416034343698204186575808495617n;
var POSEIDON_TAG = {
  Cm: 1n,
  Nf: 2n,
  Merkle: 3n,
  Ivk: 4n,
  Imt: 5n
};
var MDS = POSEIDON1_BN254_MDS.map((row) => row.map((v) => BigInt(v)));
var RC = POSEIDON1_BN254_ROUND_CONSTANTS.map(
  (row) => row.map((v) => BigInt(v))
);
var M00 = MDS[0][0];
var M01 = MDS[0][1];
var M02 = MDS[0][2];
var M10 = MDS[1][0];
var M11 = MDS[1][1];
var M12 = MDS[1][2];
var M20 = MDS[2][0];
var M21 = MDS[2][1];
var M22 = MDS[2][2];
var RC0 = RC.map((r) => r[0]);
var RC1 = RC.map((r) => r[1]);
var RC2 = RC.map((r) => r[2]);
var q = BN254_FR_MODULUS;
function sbox(x) {
  const x2 = x * x % q;
  const x4 = x2 * x2 % q;
  return x4 * x % q;
}
function poseidon1Permute(state) {
  let s0 = (state[0] % q + q) % q;
  let s1 = (state[1] % q + q) % q;
  let s2 = (state[2] % q + q) % q;
  const half = POSEIDON_FULL_ROUNDS / 2;
  for (let r = 0; r < POSEIDON_TOTAL_ROUNDS; r++) {
    s0 = (s0 + RC0[r]) % q;
    s1 = (s1 + RC1[r]) % q;
    s2 = (s2 + RC2[r]) % q;
    const full = r < half || r >= half + POSEIDON_PARTIAL_ROUNDS;
    if (full) {
      s0 = sbox(s0);
      s1 = sbox(s1);
      s2 = sbox(s2);
    } else {
      s0 = sbox(s0);
    }
    const n0 = (M00 * s0 + M01 * s1 + M02 * s2) % q;
    const n1 = (M10 * s0 + M11 * s1 + M12 * s2) % q;
    const n2 = (M20 * s0 + M21 * s1 + M22 * s2) % q;
    s0 = n0;
    s1 = n1;
    s2 = n2;
  }
  return [s0, s1, s2];
}
function poseidonHashDomain(tag, inputs) {
  const cap = tag % q;
  let s0 = 0n;
  let s1 = 0n;
  let s2 = cap;
  if (inputs.length === 0) {
    s0 = 1n;
    return poseidon1Permute([s0, s1, s2])[0];
  }
  let i = 0;
  while (i < inputs.length) {
    s0 = (s0 + inputs[i]) % q;
    if (i + 1 < inputs.length) s1 = (s1 + inputs[i + 1]) % q;
    else s1 = (s1 + 1n) % q;
    const out = poseidon1Permute([s0, s1, s2]);
    s0 = out[0];
    s1 = out[1];
    s2 = out[2];
    i += 2;
  }
  return s0;
}
function merkleNode(level, left, right) {
  if (!Number.isInteger(level) || level < 0 || level > 31) {
    throw new RangeError(`merkleNode: level must be an integer in 0..31, got ${String(level)}`);
  }
  return poseidonHashDomain(POSEIDON_TAG.Merkle, [BigInt(level), left, right]);
}
function frToLe32(v) {
  if (v < 0n || v >= q) throw new RangeError("frToLe32: value is not a canonical BN254 Fr element");
  const out = new Uint8Array(32);
  let x = v;
  for (let i = 0; i < 32; i++) {
    out[i] = Number(x & 0xffn);
    x >>= 8n;
  }
  return out;
}
function leBytesToBigInt(bytes) {
  let v = 0n;
  for (let i = bytes.length - 1; i >= 0; i--) v = v << 8n | BigInt(bytes[i]);
  return v;
}
function le32ToFrCanonical(bytes) {
  if (bytes.length !== 32) return null;
  const v = leBytesToBigInt(bytes);
  return v < q ? v : null;
}
function frToLeHex(v) {
  return Array.from(frToLe32(v), (b) => b.toString(16).padStart(2, "0")).join("");
}
var cachedEmptyRoots = null;
function emptyRootsBn254() {
  if (cachedEmptyRoots) return cachedEmptyRoots;
  const roots = new Array(33);
  roots[0] = 0n;
  for (let level = 0; level < 32; level++) {
    const r = roots[level];
    roots[level + 1] = merkleNode(level, r, r);
  }
  cachedEmptyRoots = roots;
  return roots;
}
function emptyRootsLeHex(roots) {
  const rs = roots ?? emptyRootsBn254();
  return Array.from(rs, (r) => frToLeHex(r));
}

// src/lect1.ts
var MAX_SAFE_BIGINT = BigInt(Number.MAX_SAFE_INTEGER);
var ED25519_L = (1n << 252n) + 27742317777372353535851937790883648493n;
var ED25519_P = (1n << 255n) - 19n;
function concatBytes2(parts) {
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
function writeU64LE(buf, off, v) {
  if (v < 0n || v > 0xffffffffffffffffn) throw new LecError("E-1103", "LECT1_INVALID: u64 out of range");
  const dv = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  dv.setUint32(off, Number(v & 0xffffffffn), true);
  dv.setUint32(off + 4, Number(v >> 32n & 0xffffffffn), true);
}
function readU64LE(buf, off) {
  const dv = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  const lo = BigInt(dv.getUint32(off, true));
  const hi = BigInt(dv.getUint32(off + 4, true));
  return lo | hi << 32n;
}
function leBytesToBigInt2(bytes) {
  let v = 0n;
  for (let i = bytes.length - 1; i >= 0; i--) v = v << 8n | BigInt(bytes[i]);
  return v;
}
function publicAccountId(pk) {
  if (!(pk instanceof Uint8Array) || pk.length !== 32) {
    throw new LecError("E-1103", "LECT1_INVALID: ed25519 public key must be exactly 32 bytes");
  }
  return sha256(concatBytes2([utf8Encode(LECT1_ACCOUNT_DOMAIN), pk])).slice(0, 20);
}
function isZeroBytes(b) {
  for (let i = 0; i < b.length; i++) if (b[i] !== 0) return false;
  return true;
}
function outpointKey(txidHex, vout) {
  return `${txidHex.toLowerCase()}:${vout}`;
}
function lect1KindName(kind) {
  if (kind === LECT1_KIND_MINT) return "mint";
  if (kind === LECT1_KIND_SHIELD) return "shield";
  return "public";
}
function lect1WireLength(kind, inputsCount, outputsCount) {
  return LECT1_BASE_BYTES + inputsCount * LECT1_INPUT_BYTES + outputsCount * LECT1_OUTPUT_BYTES + (kind === LECT1_KIND_MINT ? LECT1_MINT_TAIL_BYTES : 0) + (kind === LECT1_KIND_SHIELD ? LECT1_SHIELD_TAIL_BYTES : 0) + LECT1_TRAILER_BYTES;
}
function canonicalSignedBytes(tx) {
  const parts = [];
  parts.push(tx.genesisHash);
  parts.push(Uint8Array.from([tx.version & 255, tx.kind & 255, tx.networkId & 255]));
  const expiry = new Uint8Array(8);
  writeU64LE(expiry, 0, tx.expiryHeight);
  parts.push(expiry);
  parts.push(Uint8Array.from([tx.inputs.length & 255, tx.outputs.length & 255]));
  for (const inp of tx.inputs) {
    parts.push(inp.prevTxid);
    const vout = new Uint8Array(2);
    new DataView(vout.buffer).setUint16(0, inp.prevVout, true);
    parts.push(vout);
  }
  for (const out of tx.outputs) {
    const val = new Uint8Array(8);
    writeU64LE(val, 0, out.valueLem);
    parts.push(val);
    parts.push(out.accountId);
  }
  if (tx.kind === LECT1_KIND_MINT) {
    const nonce = new Uint8Array(8);
    writeU64LE(nonce, 0, tx.mintNonce ?? 0n);
    parts.push(nonce);
  }
  if (tx.kind === LECT1_KIND_SHIELD) {
    if (!tx.cmOut || tx.cmOut.length !== 32) {
      throw new LecError("E-1103", "LECT1_INVALID: shield tx requires a 32-byte cm_out");
    }
    parts.push(tx.cmOut);
    const val = new Uint8Array(8);
    writeU64LE(val, 0, tx.shieldValueLem ?? 0n);
    parts.push(val);
  }
  return concatBytes2(parts);
}
function shieldV1Preimage(tx) {
  if (tx.kind !== LECT1_KIND_SHIELD) {
    throw new LecError("E-1103", "LECT1_INVALID: shieldV1Preimage requires a kind=3 tx");
  }
  if (!tx.cmOut || tx.cmOut.length !== 32) {
    throw new LecError("E-1103", "LECT1_INVALID: shield tx requires a 32-byte cm_out");
  }
  const parts = [utf8Encode(LECT1_SHIELD_SIGHASH_DOMAIN)];
  parts.push(tx.genesisHash);
  parts.push(Uint8Array.of(tx.networkId & 255));
  const expiry = new Uint8Array(8);
  writeU64LE(expiry, 0, tx.expiryHeight);
  parts.push(expiry);
  parts.push(Uint8Array.of(tx.inputs.length & 255));
  for (const inp of tx.inputs) {
    parts.push(inp.prevTxid);
    const vout = new Uint8Array(2);
    new DataView(vout.buffer).setUint16(0, inp.prevVout, true);
    parts.push(vout);
    parts.push(inp.spenderPk);
  }
  parts.push(Uint8Array.of(tx.outputs.length & 255));
  for (const o of tx.outputs) {
    const val = new Uint8Array(8);
    writeU64LE(val, 0, o.valueLem);
    parts.push(val);
    parts.push(o.accountId);
  }
  parts.push(tx.cmOut);
  const shieldVal = new Uint8Array(8);
  writeU64LE(shieldVal, 0, tx.shieldValueLem ?? 0n);
  parts.push(shieldVal);
  const fee = new Uint8Array(8);
  writeU64LE(fee, 0, LECT1_SHIELD_FEE_LEM);
  parts.push(fee);
  return concatBytes2(parts);
}
function lect1SigHash(tx) {
  if (tx.kind === LECT1_KIND_SHIELD) return sha256(shieldV1Preimage(tx));
  return sha256(concatBytes2([utf8Encode(LECT1_SIGHASH_DOMAIN), canonicalSignedBytes(tx)]));
}
function lect1Txid(tx) {
  return sha256(concatBytes2([utf8Encode(LECT1_TXID_DOMAIN), canonicalSignedBytes(tx)]));
}
function lect1TxidHex(tx) {
  return toHex(lect1Txid(tx));
}
function encodeLect1Tx(tx) {
  const maxOut = tx.kind === LECT1_KIND_SHIELD ? LECT1_MAX_SHIELD_OUTPUTS : LECT1_MAX_OUTPUTS;
  if (tx.inputs.length > LECT1_MAX_INPUTS || tx.outputs.length > maxOut) {
    throw new LecError("E-1103", "LECT1_INVALID: input/output count out of range");
  }
  const total = lect1WireLength(tx.kind, tx.inputs.length, tx.outputs.length);
  if (total > LECT1_MAX_TX_BYTES) {
    throw new LecError("E-1106", `LECT1_INVALID: tx is ${total} B > ${LECT1_MAX_TX_BYTES} B`);
  }
  const out = new Uint8Array(total);
  let o = 0;
  for (let i = 0; i < LECT1_MAGIC_BYTES; i++) out[o++] = LECT1_MAGIC.charCodeAt(i);
  out[o++] = tx.version & 255;
  out[o++] = tx.kind & 255;
  out[o++] = 0;
  if (tx.genesisHash.length !== 32) throw new LecError("E-1103", "LECT1_INVALID: genesis_hash must be 32 bytes");
  out.set(tx.genesisHash, o);
  o += 32;
  out[o++] = tx.networkId & 255;
  writeU64LE(out, o, tx.expiryHeight);
  o += 8;
  out[o++] = tx.inputs.length & 255;
  out[o++] = tx.outputs.length & 255;
  for (const inp of tx.inputs) {
    if (inp.prevTxid.length !== 32 || inp.spenderPk.length !== 32 || inp.signature.length !== 64) {
      throw new LecError("E-1103", "LECT1_INVALID: input field length mismatch (txid 32 / pk 32 / sig 64)");
    }
    out.set(inp.prevTxid, o);
    o += 32;
    new DataView(out.buffer).setUint16(o, inp.prevVout, true);
    o += 2;
    out.set(inp.spenderPk, o);
    o += 32;
    out.set(inp.signature, o);
    o += 64;
  }
  for (const op of tx.outputs) {
    if (op.accountId.length !== 20) throw new LecError("E-1103", "LECT1_INVALID: account_id must be 20 bytes");
    writeU64LE(out, o, op.valueLem);
    o += 8;
    out.set(op.accountId, o);
    o += 20;
  }
  if (tx.kind === LECT1_KIND_MINT) {
    const pk = tx.faucetPk ?? new Uint8Array(32);
    const sig = tx.faucetSig ?? new Uint8Array(64);
    if (pk.length !== 32 || sig.length !== 64) {
      throw new LecError("E-1103", "LECT1_INVALID: mint tail length mismatch (pk 32 / sig 64)");
    }
    writeU64LE(out, o, tx.mintNonce ?? 0n);
    o += 8;
    out.set(pk, o);
    o += 32;
    out.set(sig, o);
    o += 64;
  }
  if (tx.kind === LECT1_KIND_SHIELD) {
    const cm = tx.cmOut;
    if (!cm || cm.length !== 32) throw new LecError("E-1103", "LECT1_INVALID: shield tx requires a 32-byte cm_out");
    out.set(cm, o);
    o += 32;
    writeU64LE(out, o, tx.shieldValueLem ?? 0n);
    o += 8;
  }
  new DataView(out.buffer).setUint32(o, total, true);
  o += 4;
  if (o !== total) throw new LecError("E-1103", "LECT1_INVALID: internal encoder length mismatch");
  return out;
}
function parseLect1Tx(bytes) {
  if (!(bytes instanceof Uint8Array)) throw new LecError("E-1103", "LECT1_INVALID: tx must be bytes");
  if (bytes.length > LECT1_MAX_TX_BYTES) {
    throw new LecError("E-1106", `LECT1_INVALID: tx ${bytes.length} B exceeds ${LECT1_MAX_TX_BYTES} B`);
  }
  if (bytes.length < LECT1_BASE_BYTES + LECT1_TRAILER_BYTES) {
    throw new LecError("E-1103", `LECT1_INVALID: tx truncated (${bytes.length} B)`);
  }
  for (let i = 0; i < LECT1_MAGIC_BYTES; i++) {
    if (bytes[i] !== LECT1_MAGIC.charCodeAt(i)) {
      throw new LecError("E-1103", "LECT1_INVALID: bad magic (expected LECT1)");
    }
  }
  let o = LECT1_MAGIC_BYTES;
  const version = bytes[o++];
  const kindRaw = bytes[o++];
  const reserved = bytes[o++];
  if (version !== LECT1_VERSION) {
    throw new LecError("E-1103", `LECT1_INVALID: unsupported version ${version}`);
  }
  if (kindRaw !== LECT1_KIND_TRANSFER && kindRaw !== LECT1_KIND_MINT && kindRaw !== LECT1_KIND_SHIELD) {
    throw new LecError("E-1103", `LECT1_INVALID: unknown kind ${kindRaw}`);
  }
  const kind = kindRaw;
  if (reserved !== 0) throw new LecError("E-1103", "LECT1_INVALID: reserved byte must be 0");
  const genesisHash = bytes.slice(o, o + 32);
  o += 32;
  const networkId = bytes[o++];
  if (networkId !== LECT1_NETWORK_ID) {
    throw new LecError(
      "E-1103",
      `LECT1_INVALID: network_id 0x${networkId.toString(16)} != expected testnet 0x${LECT1_NETWORK_ID.toString(16)}`
    );
  }
  const expiryHeight = readU64LE(bytes, o);
  o += 8;
  if (expiryHeight > MAX_SAFE_BIGINT) {
    throw new LecError("E-1103", "LECT1_INVALID: expiry_height outside the safe integer range");
  }
  const inputsCount = bytes[o++];
  const outputsCount = bytes[o++];
  if (kind === LECT1_KIND_MINT) {
    if (inputsCount !== 0) throw new LecError("E-1103", "LECT1_INVALID: mint must have 0 inputs");
    if (outputsCount !== 1) throw new LecError("E-1103", "LECT1_INVALID: mint must have exactly 1 output");
  } else if (kind === LECT1_KIND_SHIELD) {
    if (inputsCount < 1 || inputsCount > LECT1_MAX_INPUTS) {
      throw new LecError("E-1103", `LECT1_INVALID: shield inputs ${inputsCount} outside [1, ${LECT1_MAX_INPUTS}]`);
    }
    if (outputsCount > LECT1_MAX_SHIELD_OUTPUTS) {
      throw new LecError("E-1103", `LECT1_INVALID: shield outputs ${outputsCount} > ${LECT1_MAX_SHIELD_OUTPUTS}`);
    }
  } else {
    if (inputsCount < 1 || inputsCount > LECT1_MAX_INPUTS) {
      throw new LecError("E-1103", `LECT1_INVALID: transfer inputs ${inputsCount} outside [1, ${LECT1_MAX_INPUTS}]`);
    }
    if (outputsCount < 1 || outputsCount > LECT1_MAX_OUTPUTS) {
      throw new LecError("E-1103", `LECT1_INVALID: transfer outputs ${outputsCount} outside [1, ${LECT1_MAX_OUTPUTS}]`);
    }
  }
  const expectedLen = lect1WireLength(kind, inputsCount, outputsCount);
  if (bytes.length !== expectedLen) {
    throw new LecError(
      "E-1103",
      `LECT1_INVALID: wire length ${bytes.length} != expected ${expectedLen} (trailing bytes rejected)`
    );
  }
  const inputs = [];
  const seenOutpoints = /* @__PURE__ */ new Set();
  for (let i = 0; i < inputsCount; i++) {
    const prevTxid = bytes.slice(o, o + 32);
    o += 32;
    const prevVout = new DataView(bytes.buffer, bytes.byteOffset + o, 2).getUint16(0, true);
    o += 2;
    const spenderPk = bytes.slice(o, o + 32);
    o += 32;
    const signature = bytes.slice(o, o + 64);
    o += 64;
    const key = outpointKey(toHex(prevTxid), prevVout);
    if (seenOutpoints.has(key)) {
      throw new LecError("E-1103", `LECT1_INVALID: duplicate input outpoint ${key} inside one transaction`);
    }
    seenOutpoints.add(key);
    if (isZeroBytes(spenderPk)) throw new LecError("E-1103", "LECT1_INVALID: spender_pk must not be zero");
    inputs.push({ prevTxid, prevVout, spenderPk, signature });
  }
  const outputs = [];
  let outSum = 0n;
  for (let i = 0; i < outputsCount; i++) {
    const rawValue = readU64LE(bytes, o);
    o += 8;
    const accountId = bytes.slice(o, o + 20);
    o += 20;
    if (rawValue <= 0n) throw new LecError("E-1103", `LECT1_INVALID: output ${i} value_lem must be > 0`);
    if (rawValue > LECT1_MAX_VALUE_LEM || rawValue > MAX_SAFE_BIGINT) {
      throw new LecError("E-1103", `LECT1_INVALID: output ${i} value_lem exceeds the allowed cap`);
    }
    if (isZeroBytes(accountId)) throw new LecError("E-1103", `LECT1_INVALID: output ${i} account_id is zero`);
    outSum += rawValue;
    if (outSum > MAX_SUPPLY_LEM) {
      throw new LecError("E-1106", "LECT1_INVALID: total output value exceeds MAX_SUPPLY");
    }
    outputs.push({ valueLem: rawValue, accountId });
  }
  let mintNonce;
  let faucetPk;
  let faucetSig;
  let cmOut;
  let shieldValueLem;
  if (kind === LECT1_KIND_MINT) {
    mintNonce = readU64LE(bytes, o);
    o += 8;
    faucetPk = bytes.slice(o, o + 32);
    o += 32;
    faucetSig = bytes.slice(o, o + 64);
    o += 64;
    if (isZeroBytes(faucetPk)) throw new LecError("E-1103", "LECT1_INVALID: faucet_pk must not be zero");
    if (outputs[0].valueLem !== BigInt(FAUCET_DRIP_LEM)) {
      throw new LecError(
        "E-1103",
        `LECT1_INVALID: mint value_lem ${outputs[0].valueLem.toString()} != FAUCET_DRIP_LEM ${FAUCET_DRIP_LEM}`
      );
    }
  }
  if (kind === LECT1_KIND_SHIELD) {
    cmOut = bytes.slice(o, o + 32);
    o += 32;
    const cmFr = le32ToFrCanonical(cmOut);
    if (cmFr === null || cmFr === 0n) {
      throw new LecError("E-1103", "LECT1_INVALID: shield cm_out must be a canonical 0 < cm < q");
    }
    shieldValueLem = readU64LE(bytes, o);
    o += 8;
    if (shieldValueLem <= 0n) {
      throw new LecError("E-1103", "LECT1_INVALID: shield_value_lem must be > 0");
    }
    if (shieldValueLem > LECT1_MAX_VALUE_LEM || shieldValueLem > MAX_SAFE_BIGINT) {
      throw new LecError("E-1103", "LECT1_INVALID: shield_value_lem exceeds the allowed cap");
    }
    if (outSum + shieldValueLem > MAX_SUPPLY_LEM) {
      throw new LecError("E-1106", "LECT1_INVALID: total output value + shield_value exceeds MAX_SUPPLY");
    }
  }
  const declared = new DataView(bytes.buffer, bytes.byteOffset + o, 4).getUint32(0, true);
  o += 4;
  if (declared !== bytes.length || o !== bytes.length) {
    throw new LecError("E-1103", `LECT1_INVALID: tx_len trailer ${declared} != byte length ${bytes.length}`);
  }
  return {
    version,
    kind,
    genesisHash,
    networkId,
    expiryHeight,
    inputs,
    outputs,
    mintNonce,
    faucetPk,
    faucetSig,
    cmOut,
    shieldValueLem
  };
}
function ed25519StrictCheck(pubkey, sig) {
  if (!(pubkey instanceof Uint8Array) || pubkey.length !== 32) return { ok: false, reason: "pubkey must be exactly 32 bytes" };
  if (!(sig instanceof Uint8Array) || sig.length !== 64) return { ok: false, reason: "signature must be exactly 64 bytes" };
  const s = leBytesToBigInt2(sig.subarray(32, 64));
  if (s >= ED25519_L) return { ok: false, reason: "non-canonical signature: S >= L" };
  const rEnc = sig.slice(0, 32);
  rEnc[31] = rEnc[31] & 127;
  if (leBytesToBigInt2(rEnc) >= ED25519_P) return { ok: false, reason: "non-canonical signature: R encoding >= p" };
  const pkEnc = pubkey.slice();
  pkEnc[31] = pkEnc[31] & 127;
  if (leBytesToBigInt2(pkEnc) >= ED25519_P) return { ok: false, reason: "non-canonical public key encoding >= p" };
  return { ok: true };
}
async function verifyLect1Signatures(tx) {
  const msg = lect1SigHash(tx);
  if (tx.kind === LECT1_KIND_MINT) {
    if (!tx.faucetPk || !tx.faucetSig) return { ok: false, reason: "mint missing faucet signature" };
    const ok = await verifyEd25519(tx.faucetPk, tx.faucetSig, msg);
    return ok ? { ok: true } : { ok: false, reason: "mint faucet signature invalid" };
  }
  for (let i = 0; i < tx.inputs.length; i++) {
    const inp = tx.inputs[i];
    const ok = await verifyEd25519(inp.spenderPk, inp.signature, msg);
    if (!ok) return { ok: false, reason: `input ${i} Ed25519 signature invalid`, failedIndex: i };
  }
  return { ok: true };
}
async function verifyEd25519(pubkey, sig, msg) {
  const strict = ed25519StrictCheck(pubkey, sig);
  if (!strict.ok) return false;
  try {
    const key = await crypto.subtle.importKey("raw", pubkey, { name: "Ed25519" }, false, ["verify"]);
    const msgBuf = new Uint8Array(msg.length);
    msgBuf.set(msg);
    const sigBuf = new Uint8Array(sig.length);
    sigBuf.set(sig);
    return await crypto.subtle.verify({ name: "Ed25519" }, key, sigBuf, msgBuf);
  } catch {
    return false;
  }
}
function hasLect1Magic(bytes) {
  if (bytes.length < LECT1_MAGIC_BYTES) return false;
  for (let i = 0; i < LECT1_MAGIC_BYTES; i++) {
    if (bytes[i] !== LECT1_MAGIC.charCodeAt(i)) return false;
  }
  return true;
}
function publicUtxoRoot(entries) {
  const rows = entries.map((e) => {
    if (e.txid.length !== 32 || e.accountId.length !== 20) {
      throw new LecError("E-1103", "publicUtxoRoot: entry field length mismatch");
    }
    const row = new Uint8Array(64);
    row.set(e.txid, 0);
    new DataView(row.buffer).setUint32(32, e.vout, true);
    writeU64LE(row, 36, e.valueLem);
    row.set(e.accountId, 44);
    return row;
  });
  rows.sort((a, b) => {
    for (let i = 0; i < 36; i++) {
      if (a[i] !== b[i]) return a[i] - b[i];
    }
    return 0;
  });
  return toHex(sha256(concatBytes2([utf8Encode(PUBLIC_UTXO_ROOT_DOMAIN), ...rows])));
}

// src/tokens.ts
var LECTK1_MAGIC = "LECTK1";
var LECTK1_MAGIC_BYTES = 6;
var TOKEN_TX_VERSION = 1;
var LECTK1_OP_CREATE = 1;
var LECTK1_OP_MINT = 2;
var LECTK1_OP_BURN = 3;
var LECTK1_OP_TRANSFER = 4;
var LECTK1_OP_FREEZE = 5;
var LECTK1_OP_UNFREEZE = 6;
var LECTK1_OP_UPDATE_METADATA = 7;
var LECTK1_OP_LOCK_METADATA = 8;
var LECTK1_OP_TRANSFER_OWNERSHIP = 9;
var LECTK1_OP_RENOUNCE_AUTHORITY = 10;
var LECTK1_MAX_TX_BYTES = 8192;
var LECTK1_SUBMIT_MAX_BYTES = 40 * 1024;
var LECTK1_MEDIA_TYPE = "application/lectk1";
var LECAMM1_MAGIC = "LECAMM1";
var LECAMM1_MAGIC_BYTES = 7;
var LECAMM1_SUBMIT_MAX_BYTES = 4096;
var LECAMM1_MEDIA_TYPE = "application/lecamm1";
var LEC_CHAIN_ID_DOMAIN = "LEC_CHAIN_ID_V1\0";
var TOKEN_TXID_DOMAIN = "LEC_TXID_V1\0";
var ASSET_ID_DOMAIN = "LEC_ASSET_V1";
var POOL_ID_DOMAIN = "LEC_POOL_V1";
var ASSET_META_DOMAIN = "LEC_ASSET_META_V1\0";
var LEC_ASSET_ID_HEX = "00".repeat(32);
var DEAD_PKH_HEX = "00".repeat(20);
var ASSET_CREATION_FEE_LEM = 500000000n;
var ASSET_MAX_SUPPLY_BASE = 9000000000000000n;
var MAX_ASSETS = 128;
var MAX_POOLS = 64;
var MAX_ICON_BYTES = 32768;
var MAX_ICON_STORE_BYTES = 4 * 1024 * 1024;
var MAX_ICON_DIMENSION = 256;
var MAX_ICON_CHUNKS_PNG = 64;
var MAX_ASSET_OP_INPUTS = 8;
var MAX_ASSET_OP_OUTPUTS = 16;
var MAX_AMM_DEADLINE_BLOCKS = 720;
var LECTK1_FLAG_METADATA_MUTABLE = 1 << 0;
var LECTK1_FLAG_OFFICIAL_TESTNET = 1 << 1;
var LECTK1_FLAG_FREEZABLE = 1 << 3;
var RESERVED_SYMBOLS = /* @__PURE__ */ new Set([
  "LEC",
  "USDT",
  "USDC",
  "ETH",
  "WETH",
  "BTC",
  "WBTC",
  "SOL",
  "XMR",
  "ZEC",
  "DAI",
  "USD",
  "TUSD",
  "BUSD",
  "FDUSD",
  "EUR",
  // Official testnet demo symbols (mixed case, issuer-only).
  "tUSDT",
  "zETH",
  "zBTC"
]);
var OFFICIAL_DEMO_SYMBOLS = /* @__PURE__ */ new Set(["tUSDT", "zETH", "zBTC"]);
var LECTK1_OP_DOMAINS = {
  [LECTK1_OP_CREATE]: "LEC_ASSET_CREATE_V1\0",
  [LECTK1_OP_MINT]: "LEC_ASSET_MINT_V1\0",
  [LECTK1_OP_BURN]: "LEC_ASSET_BURN_V1\0",
  [LECTK1_OP_TRANSFER]: "LEC_ASSET_TRANSFER_V1\0",
  [LECTK1_OP_FREEZE]: "LEC_ASSET_FREEZE_V1\0",
  [LECTK1_OP_UNFREEZE]: "LEC_ASSET_FREEZE_V1\0",
  [LECTK1_OP_UPDATE_METADATA]: "LEC_ASSET_META_V1\0",
  [LECTK1_OP_LOCK_METADATA]: "LEC_ASSET_META_V1\0",
  [LECTK1_OP_TRANSFER_OWNERSHIP]: "LEC_ASSET_OWNER_V1\0",
  [LECTK1_OP_RENOUNCE_AUTHORITY]: "LEC_ASSET_RENOUNCE_V1\0"
};
function lectK1OpDomain(op) {
  const d = LECTK1_OP_DOMAINS[op];
  if (!d) throw new LecError("E-1103", `LECTK1_INVALID: unknown op ${op}`);
  return d;
}
function hasLectK1Magic(bytes) {
  if (bytes.length < LECTK1_MAGIC_BYTES) return false;
  for (let i = 0; i < LECTK1_MAGIC_BYTES; i++) {
    if (bytes[i] !== LECTK1_MAGIC.charCodeAt(i)) return false;
  }
  return true;
}
function chainIdHashOf(chainId) {
  return sha256(utf8Encode(`${LEC_CHAIN_ID_DOMAIN}${chainId}`)).slice(0, 8);
}
function deriveAssetId(creatorPkh, creationTxid) {
  if (creatorPkh.length !== 20 || creationTxid.length !== 32) {
    throw new LecError("E-1103", "LECTK1_INVALID: deriveAssetId field length mismatch");
  }
  const buf = new Uint8Array(ASSET_ID_DOMAIN.length + 20 + 32);
  buf.set(utf8Encode(ASSET_ID_DOMAIN), 0);
  buf.set(creatorPkh, ASSET_ID_DOMAIN.length);
  buf.set(creationTxid, ASSET_ID_DOMAIN.length + 20);
  return sha256(buf);
}
function shortAssetId(assetIdHex) {
  return `0x${assetIdHex.slice(0, 4)}\u2026${assetIdHex.slice(-4)}`;
}
function isZero32(b) {
  if (b.length !== 32) return false;
  for (let i = 0; i < 32; i++) if (b[i] !== 0) return false;
  return true;
}
function isZero20(b) {
  if (b.length !== 20) return false;
  for (let i = 0; i < 20; i++) if (b[i] !== 0) return false;
  return true;
}
var MAX_SAFE_BIGINT2 = BigInt(Number.MAX_SAFE_INTEGER);
function isCanonicalEd25519Pubkey(pk) {
  if (pk.length !== 32) return false;
  let allZero = true;
  for (let i = 0; i < 32; i++) if (pk[i] !== 0) allZero = false;
  if (allZero) return false;
  const dummySig = new Uint8Array(64);
  dummySig[32] = 1;
  return ed25519StrictCheck(pk, dummySig).ok;
}
function concatBytes3(parts) {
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
function readU64LE2(buf, off) {
  let x = 0n;
  for (let i = 7; i >= 0; i--) x = x << 8n | BigInt(buf[off + i] ?? 0);
  return x;
}
function readU32LE(buf, off) {
  return ((buf[off] ?? 0) | (buf[off + 1] ?? 0) << 8 | (buf[off + 2] ?? 0) << 16 | (buf[off + 3] ?? 0) << 24) >>> 0;
}
function readU16LE(buf, off) {
  return ((buf[off] ?? 0) | (buf[off + 1] ?? 0) << 8) & 65535;
}
var ByteReader = class {
  constructor(buf, offset, errPrefix) {
    this.buf = buf;
    this.offset = offset;
    this.errPrefix = errPrefix;
  }
  get remaining() {
    return this.buf.length - this.offset;
  }
  need(n, label) {
    if (this.offset + n > this.buf.length) {
      throw new LecError("E-1103", `${this.errPrefix}: truncated at ${label}`);
    }
  }
  u8(label) {
    this.need(1, label);
    return this.buf[this.offset++];
  }
  u16le(label) {
    this.need(2, label);
    const v = readU16LE(this.buf, this.offset);
    this.offset += 2;
    return v;
  }
  u16be(label) {
    this.need(2, label);
    const v = (this.buf[this.offset] ?? 0) << 8 | (this.buf[this.offset + 1] ?? 0);
    this.offset += 2;
    return v;
  }
  u32le(label) {
    this.need(4, label);
    const v = readU32LE(this.buf, this.offset);
    this.offset += 4;
    return v;
  }
  u64le(label) {
    this.need(8, label);
    const v = readU64LE2(this.buf, this.offset);
    this.offset += 8;
    return v;
  }
  bytes(n, label) {
    this.need(n, label);
    const out = this.buf.slice(this.offset, this.offset + n);
    this.offset += n;
    return out;
  }
};
var NAME_FORBIDDEN_RE = /[\u0000-\u001F\u0080-\u009F\u202A-\u202E\u2066-\u2069\u200E\u200F\u200B-\u200D\uFEFF]/;
var DESC_FORBIDDEN_RE = /[\u0000-\u001F\u0080-\u009F\u202A-\u202E\u2066-\u2069\u200E\u200F\u200B\u200D\uFEFF]/;
var utf8Fatal = new TextDecoder("utf-8", { fatal: true });
function validateAssetNameBytes(raw) {
  if (raw.length < 1 || raw.length > 32) {
    throw new LecError("E-1103", `NAME_INVALID: name must be 1..32 UTF-8 bytes (got ${raw.length})`);
  }
  let name;
  try {
    name = utf8Fatal.decode(raw);
  } catch {
    throw new LecError("E-1103", "NAME_INVALID: name is not valid UTF-8");
  }
  if (NAME_FORBIDDEN_RE.test(name)) {
    throw new LecError("E-1103", "NAME_INVALID: bidi/control/zero-width characters are not allowed in name");
  }
  const trimmed = name.trim();
  if (trimmed.length === 0) throw new LecError("E-1103", "NAME_INVALID: name must contain a visible character");
  return trimmed;
}
function validateAssetSymbolBytes(raw, allowOfficialDemo = false) {
  if (raw.length < 2 || raw.length > 10) {
    throw new LecError("E-1103", `SYMBOL_INVALID: symbol must be 2..10 ASCII bytes (got ${raw.length})`);
  }
  let symbol = "";
  for (let i = 0; i < raw.length; i++) {
    const c = raw[i];
    const isDigit = c >= 48 && c <= 57;
    const isUpper = c >= 65 && c <= 90;
    const isLower = c >= 97 && c <= 122;
    const mixedCaseAllowed = allowOfficialDemo && isLower;
    if (!isDigit && !isUpper && !mixedCaseAllowed) {
      throw new LecError("E-1103", "SYMBOL_INVALID: symbol must match ^[A-Z0-9]{2,10}$ (ASCII uppercase/digits only)");
    }
    symbol += String.fromCharCode(c);
  }
  if (!/^[A-Z0-9]{2,10}$/.test(symbol) && !OFFICIAL_DEMO_SYMBOLS.has(symbol)) {
    throw new LecError("E-1103", "SYMBOL_INVALID: symbol must match ^[A-Z0-9]{2,10}$ (ASCII uppercase/digits only)");
  }
  if (symbol.normalize("NFKC") !== symbol) {
    throw new LecError("E-1103", "SYMBOL_INVALID: symbol must equal its NFKC form");
  }
  return symbol;
}
function validateAssetDescriptionBytes(raw) {
  if (raw.length > 256) {
    throw new LecError("E-1103", `TEXT_INVALID: description must be \u2264 256 UTF-8 bytes (got ${raw.length})`);
  }
  let description;
  try {
    description = utf8Fatal.decode(raw);
  } catch {
    throw new LecError("E-1103", "TEXT_INVALID: description is not valid UTF-8");
  }
  if (DESC_FORBIDDEN_RE.test(description)) {
    throw new LecError("E-1103", "TEXT_INVALID: control/bidi/zero-width characters are not allowed in description");
  }
  return description;
}
var PNG_SIG = [137, 80, 78, 71, 13, 10, 26, 10];
var PNG_VALID_PAIRS = {
  0: [1, 2, 4, 8, 16],
  2: [8, 16],
  3: [1, 2, 4, 8],
  4: [8, 16],
  6: [8, 16]
};
function asciiAt(buf, off, len) {
  let s = "";
  for (let i = 0; i < len; i++) s += String.fromCharCode(buf[off + i] ?? 0);
  return s;
}
function u32beAt(buf, off) {
  return ((buf[off] ?? 0) << 24 | (buf[off + 1] ?? 0) << 16 | (buf[off + 2] ?? 0) << 8 | (buf[off + 3] ?? 0)) >>> 0;
}
function u24leAt(buf, off) {
  return ((buf[off] ?? 0) | (buf[off + 1] ?? 0) << 8 | (buf[off + 2] ?? 0) << 16) >>> 0;
}
function validatePng(bytes) {
  if (bytes.length < 8 + 12 + 13 + 12) {
    throw new LecError("E-1103", "ICON_TRUNCATED: PNG too short");
  }
  for (let i = 0; i < 8; i++) {
    if (bytes[i] !== PNG_SIG[i]) throw new LecError("E-1103", "ICON_INVALID_MAGIC: not a PNG signature");
  }
  let o = 8;
  let chunks = 0;
  let width = 0;
  let height = 0;
  let sawIhdr = false;
  let sawIend = false;
  while (o < bytes.length) {
    if (chunks >= MAX_ICON_CHUNKS_PNG) {
      throw new LecError("E-1103", "ICON_INVALID_MAGIC: PNG has more than 64 chunks");
    }
    if (o + 12 > bytes.length) throw new LecError("E-1103", "ICON_TRUNCATED: PNG chunk header overruns file");
    const len = u32beAt(bytes, o);
    const type = asciiAt(bytes, o + 4, 4);
    const dataOff = o + 8;
    if (len > bytes.length || dataOff + len + 4 > bytes.length) {
      throw new LecError("E-1103", "ICON_TRUNCATED: PNG chunk length overruns file");
    }
    if (!sawIhdr) {
      if (type !== "IHDR" || len !== 13) {
        throw new LecError("E-1103", "ICON_INVALID_MAGIC: first PNG chunk must be IHDR(13)");
      }
      width = u32beAt(bytes, dataOff);
      height = u32beAt(bytes, dataOff + 4);
      const bitDepth = bytes[dataOff + 8] ?? 0;
      const colorType = bytes[dataOff + 9] ?? 0;
      const compression = bytes[dataOff + 10] ?? 0;
      const filter = bytes[dataOff + 11] ?? 0;
      const interlace = bytes[dataOff + 12] ?? 0;
      if (width < 1 || height < 1) throw new LecError("E-1103", "ICON_INVALID_MAGIC: PNG zero dimension");
      if (width > MAX_ICON_DIMENSION || height > MAX_ICON_DIMENSION) {
        throw new LecError("E-1103", `ICON_DIMENSIONS: PNG ${width}x${height} exceeds ${MAX_ICON_DIMENSION}x${MAX_ICON_DIMENSION}`);
      }
      const allowedDepths = PNG_VALID_PAIRS[colorType];
      if (!allowedDepths || !allowedDepths.includes(bitDepth)) {
        throw new LecError("E-1103", "ICON_INVALID_MAGIC: PNG invalid bit depth/color type pair");
      }
      if (compression !== 0 || filter !== 0 || interlace > 1) {
        throw new LecError("E-1103", "ICON_INVALID_MAGIC: PNG invalid IHDR method flags");
      }
      sawIhdr = true;
    }
    chunks++;
    const next = dataOff + len + 4;
    if (type === "IEND") {
      if (len !== 0) throw new LecError("E-1103", "ICON_INVALID_MAGIC: PNG IEND must be empty");
      if (next !== bytes.length) {
        throw new LecError("E-1103", "ICON_TRUNCATED: trailing bytes after PNG IEND");
      }
      sawIend = true;
      o = next;
      break;
    }
    o = next;
  }
  if (!sawIhdr || !sawIend) throw new LecError("E-1103", "ICON_TRUNCATED: PNG missing IEND");
  return { width, height };
}
function validateWebp(bytes) {
  if (bytes.length < 20) throw new LecError("E-1103", "ICON_TRUNCATED: WebP too short");
  if (asciiAt(bytes, 0, 4) !== "RIFF" || asciiAt(bytes, 8, 4) !== "WEBP") {
    throw new LecError("E-1103", "ICON_INVALID_MAGIC: not a RIFF/WEBP container");
  }
  const riffSize = readU32LE(bytes, 4);
  if (riffSize + 8 !== bytes.length) {
    throw new LecError("E-1103", "ICON_INVALID_MAGIC: WebP RIFF size mismatch");
  }
  const fourcc = asciiAt(bytes, 12, 4);
  const chunkLen = readU32LE(bytes, 16);
  if (20 + chunkLen > bytes.length) {
    throw new LecError("E-1103", "ICON_TRUNCATED: WebP chunk overruns file");
  }
  const d = 20;
  let width = 0;
  let height = 0;
  if (fourcc === "VP8 ") {
    if (chunkLen < 10) throw new LecError("E-1103", "ICON_INVALID_MAGIC: WebP VP8 chunk too short");
    if (bytes[d + 3] !== 157 || bytes[d + 4] !== 1 || bytes[d + 5] !== 42) {
      throw new LecError("E-1103", "ICON_INVALID_MAGIC: WebP VP8 start code missing");
    }
    width = readU16LE(bytes, d + 6) & 16383;
    height = readU16LE(bytes, d + 8) & 16383;
  } else if (fourcc === "VP8L") {
    if (chunkLen < 5) throw new LecError("E-1103", "ICON_INVALID_MAGIC: WebP VP8L chunk too short");
    if (bytes[d] !== 47) throw new LecError("E-1103", "ICON_INVALID_MAGIC: WebP VP8L signature missing");
    const bits = readU32LE(bytes, d + 1);
    width = (bits & 16383) + 1;
    height = (bits >>> 14 & 16383) + 1;
  } else if (fourcc === "VP8X") {
    if (chunkLen < 10) throw new LecError("E-1103", "ICON_INVALID_MAGIC: WebP VP8X chunk too short");
    width = 1 + u24leAt(bytes, d + 4);
    height = 1 + u24leAt(bytes, d + 7);
  } else {
    throw new LecError("E-1103", "ICON_INVALID_MAGIC: unsupported WebP chunk");
  }
  if (width < 1 || height < 1) throw new LecError("E-1103", "ICON_INVALID_MAGIC: WebP zero dimension");
  if (width > MAX_ICON_DIMENSION || height > MAX_ICON_DIMENSION) {
    throw new LecError("E-1103", `ICON_DIMENSIONS: WebP ${width}x${height} exceeds ${MAX_ICON_DIMENSION}x${MAX_ICON_DIMENSION}`);
  }
  return { width, height };
}
function validateIconBytes(bytes, declaredMime) {
  if (bytes.length > MAX_ICON_BYTES) {
    throw new LecError("E-1106", `PAYLOAD_TOO_LARGE: icon ${bytes.length} B exceeds ${MAX_ICON_BYTES} B`);
  }
  if (bytes.length === 0) throw new LecError("E-1103", "ICON_INVALID_MAGIC: empty icon body");
  let mime;
  let dims;
  if (bytes.length >= 8 && PNG_SIG.every((b, i) => bytes[i] === b)) {
    dims = validatePng(bytes);
    mime = "image/png";
  } else if (bytes.length >= 12 && asciiAt(bytes, 0, 4) === "RIFF" && asciiAt(bytes, 8, 4) === "WEBP") {
    dims = validateWebp(bytes);
    mime = "image/webp";
  } else {
    throw new LecError("E-1103", "ICON_INVALID_MAGIC: icon must be a real PNG or WebP binary (SVG/HTML/JPEG rejected)");
  }
  if (declaredMime !== void 0 && declaredMime !== null) {
    const norm = declaredMime.split(";")[0].trim().toLowerCase();
    if (norm !== mime) {
      throw new LecError("E-1103", `ICON_MIME_MISMATCH: declared ${norm || "none"} but bytes are ${mime}`);
    }
  }
  return { mime, width: dims.width, height: dims.height, byte_len: bytes.length };
}
function iconCodeToMime(code) {
  if (code === 1) return "image/png";
  if (code === 2) return "image/webp";
  return null;
}
function computeAssetMetadataHash(p) {
  const iconSha = p.iconSha256Hex ? fromHex(p.iconSha256Hex) : new Uint8Array(32);
  const parts = [
    utf8Encode(ASSET_META_DOMAIN),
    utf8Encode(p.name),
    Uint8Array.of(0),
    utf8Encode(p.description),
    Uint8Array.of(0),
    iconSha,
    Uint8Array.of(p.iconMimeCode & 255)
  ];
  return toHex(sha256(concatBytes3(parts)));
}
function fixOutpointCheck(txidHex, vout) {
  return `${txidHex}:${vout}`;
}
function readUtxoInputs(r, max, label, seen) {
  const count = r.u8(`${label}.inputs_count`);
  if (count > max) throw new LecError("E-1103", `LECTK1_INVALID: ${label} has ${count} inputs > ${max}`);
  const inputs = [];
  for (let i = 0; i < count; i++) {
    const prevTxid = r.bytes(32, `${label}.inputs[${i}].prev_txid`);
    const prevVout = r.u16le(`${label}.inputs[${i}].prev_vout`);
    const key = `${toHex(prevTxid)}:${prevVout}`;
    if (seen.has(key)) {
      throw new LecError("E-1103", `LECTK1_INVALID: duplicate input outpoint ${key} inside one transaction`);
    }
    seen.add(key);
    inputs.push({ prevTxid, prevVout });
  }
  return inputs;
}
function readUtxoOutputs(r, max, label) {
  const count = r.u8(`${label}.outputs_count`);
  if (count > max) throw new LecError("E-1103", `LECTK1_INVALID: ${label} has ${count} outputs > ${max}`);
  const outputs = [];
  let outSum = 0n;
  for (let i = 0; i < count; i++) {
    const valueLem = r.u64le(`${label}.outputs[${i}].value`);
    const accountId = r.bytes(20, `${label}.outputs[${i}].account_id`);
    if (valueLem <= 0n) throw new LecError("E-1103", `LECTK1_INVALID: output ${i} value_lem must be > 0`);
    if (valueLem > LECT1_MAX_VALUE_LEM || valueLem > MAX_SAFE_BIGINT2) {
      throw new LecError("E-1103", `LECTK1_INVALID: output ${i} value_lem exceeds the allowed cap`);
    }
    if (isZero20(accountId)) throw new LecError("E-1103", `ACCOUNT_INVALID: output ${i} account_id is zero`);
    outSum += valueLem;
    if (outSum > MAX_SUPPLY_LEM) throw new LecError("E-1106", "LECTK1_INVALID: total output value exceeds MAX_SUPPLY");
    outputs.push({ valueLem, accountId });
  }
  return outputs;
}
function checkFlags(flags) {
  const allowed = LECTK1_FLAG_METADATA_MUTABLE | LECTK1_FLAG_OFFICIAL_TESTNET | LECTK1_FLAG_FREEZABLE;
  if ((flags & ~allowed) !== 0) {
    throw new LecError("E-1103", `FLAGS_INVALID: reserved flag bits set (flags=0x${flags.toString(16)})`);
  }
}
function checkDecimals(decimals) {
  if (!Number.isInteger(decimals) || decimals < 0 || decimals > 9) {
    throw new LecError("E-1103", `DECIMALS_RANGE: decimals ${decimals} outside [0, 9]`);
  }
}
function checkSupply(which, v) {
  if (v <= 0n || v > ASSET_MAX_SUPPLY_BASE) {
    throw new LecError("E-1103", `SUPPLY_INVALID: ${which} ${v.toString()} outside (0, ${ASSET_MAX_SUPPLY_BASE.toString()}]`);
  }
}
function checkAmount(v) {
  if (v === void 0 || v <= 0n || v > ASSET_MAX_SUPPLY_BASE) {
    throw new LecError("E-1103", `AMOUNT_INVALID: amount ${v === void 0 ? "missing" : v.toString()} outside (0, ${ASSET_MAX_SUPPLY_BASE.toString()}]`);
  }
  return v;
}
function lectK1TxidFromCanonical(op, canonical) {
  return sha256(concatBytes3([utf8Encode(TOKEN_TXID_DOMAIN), utf8Encode(lectK1OpDomain(op)), canonical]));
}
function parseLectK1Tx(bytes) {
  if (!(bytes instanceof Uint8Array)) throw new LecError("E-1103", "LECTK1_INVALID: tx must be bytes");
  if (bytes.length > LECTK1_MAX_TX_BYTES) {
    throw new LecError("E-1106", `PAYLOAD_TOO_LARGE: LECTK1 tx ${bytes.length} B exceeds ${LECTK1_MAX_TX_BYTES} B`);
  }
  const OVERHEAD = LECTK1_MAGIC_BYTES + 1 + 1 + 1 + 8 + 32 + 1 + 8 + 32 + 8 + 64 + 4;
  if (bytes.length < OVERHEAD) {
    throw new LecError("E-1103", `LECTK1_INVALID: tx truncated (${bytes.length} B < ${OVERHEAD} B)`);
  }
  for (let i = 0; i < LECTK1_MAGIC_BYTES; i++) {
    if (bytes[i] !== LECTK1_MAGIC.charCodeAt(i)) {
      throw new LecError("E-1103", "LECTK1_INVALID: bad magic (expected LECTK1)");
    }
  }
  const r = new ByteReader(bytes, LECTK1_MAGIC_BYTES, "LECTK1_INVALID");
  const version = r.u8("version");
  if (version !== TOKEN_TX_VERSION) throw new LecError("E-1103", `LECTK1_INVALID: unsupported version ${version}`);
  const op = r.u8("op");
  if (!LECTK1_OP_DOMAINS[op]) throw new LecError("E-1103", `LECTK1_INVALID: unknown op ${op}`);
  const reserved = r.u8("reserved");
  if (reserved !== 0) throw new LecError("E-1103", "LECTK1_INVALID: reserved byte must be 0");
  const chainIdHash = r.bytes(8, "chain_id_hash");
  const genesisHash = r.bytes(32, "genesis_hash");
  const networkId = r.u8("network_id");
  if (networkId !== LECT1_NETWORK_ID) {
    throw new LecError(
      "E-1103",
      `LECTK1_INVALID: network_id 0x${networkId.toString(16)} != expected testnet 0x${LECT1_NETWORK_ID.toString(16)}`
    );
  }
  const expiryHeight = r.u64le("expiry_height");
  if (expiryHeight > MAX_SAFE_BIGINT2) throw new LecError("E-1103", "LECTK1_INVALID: expiry_height outside the safe integer range");
  const signerPk = r.bytes(32, "signer_pk");
  if (isZero32(signerPk)) throw new LecError("E-1103", "LECTK1_INVALID: signer_pk must not be zero");
  const nonce = r.u64le("nonce");
  const tx = {
    version,
    op,
    chainIdHash,
    genesisHash,
    networkId,
    expiryHeight,
    signerPk,
    signerPkh: publicAccountId(signerPk),
    nonce,
    signature: new Uint8Array(64),
    raw: bytes,
    canonical: new Uint8Array(0),
    sigHash: new Uint8Array(0),
    txid: new Uint8Array(0),
    txidHex: "",
    inputs: [],
    outputs: []
  };
  const seenOutpoints = /* @__PURE__ */ new Set();
  switch (op) {
    case LECTK1_OP_CREATE: {
      const nameLen = r.u8("name_len");
      if (nameLen < 1 || nameLen > 32) throw new LecError("E-1103", `NAME_INVALID: name_len ${nameLen} outside 1..32`);
      const name = validateAssetNameBytes(r.bytes(nameLen, "name"));
      const symLen = r.u8("symbol_len");
      if (symLen < 2 || symLen > 10) throw new LecError("E-1103", `SYMBOL_INVALID: symbol_len ${symLen} outside 2..10`);
      const symbol = validateAssetSymbolBytes(r.bytes(symLen, "symbol"), true);
      const decimals = r.u8("decimals");
      checkDecimals(decimals);
      const initialSupply = r.u64le("initial_supply");
      const maxSupply = r.u64le("max_supply");
      checkSupply("initial_supply", initialSupply);
      checkSupply("max_supply", maxSupply);
      if (initialSupply > maxSupply) throw new LecError("E-1103", "SUPPLY_INVALID: initial_supply > max_supply");
      const flags = r.u8("flags");
      checkFlags(flags);
      const iconMime = r.u8("icon_mime");
      if (iconMime !== 0 && iconMime !== 1 && iconMime !== 2) throw new LecError("E-1103", "LECTK1_INVALID: icon_mime must be 0, 1 or 2");
      const iconSha = r.bytes(32, "icon_sha256");
      if (iconMime === 0 && !isZero32(iconSha)) throw new LecError("E-1103", "LECTK1_INVALID: icon_sha256 must be zero when icon_mime=0");
      if (iconMime !== 0 && isZero32(iconSha)) throw new LecError("E-1103", "LECTK1_INVALID: icon_sha256 must be non-zero when icon_mime!=0");
      const descLen = r.u16le("description_len");
      if (descLen > 256) throw new LecError("E-1103", `TEXT_INVALID: description_len ${descLen} > 256`);
      const description = validateAssetDescriptionBytes(r.bytes(descLen, "description"));
      const creationFeeLem = r.u64le("creation_fee_lem");
      if (creationFeeLem !== ASSET_CREATION_FEE_LEM) {
        throw new LecError("E-1103", `FEE_MISMATCH: creation_fee_lem ${creationFeeLem.toString()} != ${ASSET_CREATION_FEE_LEM.toString()}`);
      }
      const inputs = readUtxoInputs(r, MAX_ASSET_OP_INPUTS, "CREATE", seenOutpoints);
      if (inputs.length < 1) throw new LecError("E-1103", "LECTK1_INVALID: CREATE requires 1..8 inputs");
      const outputs = readUtxoOutputs(r, MAX_ASSET_OP_OUTPUTS, "CREATE");
      Object.assign(tx, {
        name,
        symbol,
        decimals,
        initialSupply,
        maxSupply,
        flags,
        iconMimeCode: iconMime,
        iconSha256: isZero32(iconSha) ? null : iconSha,
        description,
        creationFeeLem,
        inputs,
        outputs
      });
      break;
    }
    case LECTK1_OP_MINT: {
      const assetId = r.bytes(32, "asset_id");
      if (isZero32(assetId)) throw new LecError("E-1103", "LECTK1_INVALID: asset_id must not be native LEC");
      const toAccount = r.bytes(20, "to_account");
      if (isZero20(toAccount)) throw new LecError("E-1103", "ACCOUNT_INVALID: to_account is zero");
      const amount = checkAmount(r.u64le("amount"));
      Object.assign(tx, { assetId, toAccount, amount });
      break;
    }
    case LECTK1_OP_BURN: {
      const assetId = r.bytes(32, "asset_id");
      if (isZero32(assetId)) throw new LecError("E-1103", "LECTK1_INVALID: asset_id must not be native LEC");
      const amount = checkAmount(r.u64le("amount"));
      Object.assign(tx, { assetId, amount });
      break;
    }
    case LECTK1_OP_TRANSFER: {
      const assetId = r.bytes(32, "asset_id");
      if (isZero32(assetId)) throw new LecError("E-1103", "LECTK1_INVALID: asset_id must not be native LEC");
      const toAccount = r.bytes(20, "to_account");
      if (isZero20(toAccount)) throw new LecError("E-1103", "ACCOUNT_INVALID: to_account is zero");
      const amount = checkAmount(r.u64le("amount"));
      Object.assign(tx, { assetId, toAccount, amount });
      break;
    }
    case LECTK1_OP_FREEZE:
    case LECTK1_OP_UNFREEZE: {
      const assetId = r.bytes(32, "asset_id");
      if (isZero32(assetId)) throw new LecError("E-1103", "LECTK1_INVALID: asset_id must not be native LEC");
      const targetAccount = r.bytes(20, "target_account");
      if (isZero20(targetAccount)) throw new LecError("E-1103", "ACCOUNT_INVALID: target_account is zero");
      Object.assign(tx, { assetId, targetAccount });
      break;
    }
    case LECTK1_OP_UPDATE_METADATA: {
      const assetId = r.bytes(32, "asset_id");
      if (isZero32(assetId)) throw new LecError("E-1103", "LECTK1_INVALID: asset_id must not be native LEC");
      const nameLen = r.u8("name_len");
      if (nameLen < 1 || nameLen > 32) throw new LecError("E-1103", `NAME_INVALID: name_len ${nameLen} outside 1..32`);
      const name = validateAssetNameBytes(r.bytes(nameLen, "name"));
      const descLen = r.u16le("description_len");
      if (descLen > 256) throw new LecError("E-1103", `TEXT_INVALID: description_len ${descLen} > 256`);
      const description = validateAssetDescriptionBytes(r.bytes(descLen, "description"));
      const iconMime = r.u8("icon_mime");
      if (iconMime !== 0 && iconMime !== 1 && iconMime !== 2) throw new LecError("E-1103", "LECTK1_INVALID: icon_mime must be 0, 1 or 2");
      const iconSha = r.bytes(32, "icon_sha256");
      if (iconMime === 0 && !isZero32(iconSha)) throw new LecError("E-1103", "LECTK1_INVALID: icon_sha256 must be zero when icon_mime=0");
      if (iconMime !== 0 && isZero32(iconSha)) throw new LecError("E-1103", "LECTK1_INVALID: icon_sha256 must be non-zero when icon_mime!=0");
      Object.assign(tx, { assetId, name, description, iconMimeCode: iconMime, iconSha256: isZero32(iconSha) ? null : iconSha });
      break;
    }
    case LECTK1_OP_LOCK_METADATA: {
      const assetId = r.bytes(32, "asset_id");
      if (isZero32(assetId)) throw new LecError("E-1103", "LECTK1_INVALID: asset_id must not be native LEC");
      Object.assign(tx, { assetId });
      break;
    }
    case LECTK1_OP_TRANSFER_OWNERSHIP: {
      const assetId = r.bytes(32, "asset_id");
      if (isZero32(assetId)) throw new LecError("E-1103", "LECTK1_INVALID: asset_id must not be native LEC");
      const newOwnerPk = r.bytes(32, "new_owner_pk");
      if (!isCanonicalEd25519Pubkey(newOwnerPk)) {
        throw new LecError("E-1103", "PUBKEY_INVALID: new_owner_pk must be a canonical non-zero Ed25519 public key");
      }
      Object.assign(tx, { assetId, newOwnerPk });
      break;
    }
    case LECTK1_OP_RENOUNCE_AUTHORITY: {
      const assetId = r.bytes(32, "asset_id");
      if (isZero32(assetId)) throw new LecError("E-1103", "LECTK1_INVALID: asset_id must not be native LEC");
      const scope = r.u8("scope");
      if (scope < 1 || scope > 7) throw new LecError("E-1103", `RENOUNCE_SCOPE_INVALID: scope ${scope} outside 1..7`);
      Object.assign(tx, { assetId, scope });
      break;
    }
    default:
      throw new LecError("E-1103", `LECTK1_INVALID: unknown op ${op}`);
  }
  const canonicalEnd = bytes.length - 68;
  if (r.offset !== canonicalEnd) {
    throw new LecError(
      "E-1103",
      `LECTK1_INVALID: op body ends at ${r.offset} but canonical prefix must end at ${canonicalEnd} (trailing bytes rejected)`
    );
  }
  const canonical = bytes.slice(0, canonicalEnd);
  const signature = bytes.slice(canonicalEnd, canonicalEnd + 64);
  const declared = new DataView(bytes.buffer, bytes.byteOffset + canonicalEnd + 64, 4).getUint32(0, true);
  if (declared !== bytes.length) {
    throw new LecError("E-1103", `LECTK1_INVALID: tx_len trailer ${declared} != byte length ${bytes.length}`);
  }
  tx.canonical = canonical;
  tx.signature = signature;
  tx.sigHash = sha256(concatBytes3([utf8Encode(lectK1OpDomain(op)), canonical]));
  tx.txid = lectK1TxidFromCanonical(op, canonical);
  tx.txidHex = toHex(tx.txid);
  return tx;
}
async function verifyLectK1Signature(tx) {
  const strict = ed25519StrictCheck(tx.signerPk, tx.signature);
  if (!strict.ok) return { ok: false, reason: strict.reason ?? "non-canonical signature" };
  const ok = await verifyEd25519(tx.signerPk, tx.signature, tx.sigHash);
  return ok ? { ok: true } : { ok: false, reason: "Ed25519 signature invalid" };
}
function requireAsset(port, assetId) {
  const asset = port.getAsset(toHex(assetId));
  if (!asset) {
    throw new LecError("E-0404", `ASSET_NOT_FOUND: asset ${toHex(assetId).slice(0, 16)}\u2026 does not exist`);
  }
  return asset;
}
function requireSignerPkh(tx) {
  return toHex(tx.signerPkh);
}
function requireOwner(asset, signerPkh, kind) {
  if (asset.mint_authority_pkh === null) {
    if (kind === "mint") throw new LecError("E-1103", `MINT_RENOUNCED: mint authority of ${asset.symbol} is renounced (NULL)`, { httpStatus: 403 });
    if (kind === "meta") throw new LecError("E-1103", `METADATA_LOCKED: owner authority of ${asset.symbol} is renounced`, { httpStatus: 403 });
    throw new LecError("E-1103", `OWNER_MISMATCH: ${asset.symbol} has no owner authority`, { httpStatus: 403 });
  }
  if (asset.mint_authority_pkh !== signerPkh) {
    if (kind === "mint") throw new LecError("E-1103", `OWNER_MISMATCH: signer is not the mint authority of ${asset.symbol}`, { httpStatus: 403 });
    throw new LecError("E-1103", `OWNER_MISMATCH: signer is not the owner of ${asset.symbol}`, { httpStatus: 403 });
  }
}
function requireFreezeAuthority(asset, signerPkh) {
  if (asset.freeze_authority_pkh === null) {
    throw new LecError("E-1103", `FREEZE_RENOUNCED: freeze authority of ${asset.symbol} is renounced (NULL)`, { httpStatus: 403 });
  }
  if (asset.freeze_authority_pkh !== signerPkh) {
    throw new LecError("E-1103", `AUTHORITY_MISMATCH: signer is not the freeze authority of ${asset.symbol}`, { httpStatus: 403 });
  }
}
function creditBalance(port, assetIdHex, ownerHex, amount, height, asset) {
  const prev = port.getBalance(assetIdHex, ownerHex);
  if (prev?.frozen) {
    throw new LecError("E-1103", `ACCOUNT_FROZEN: account ${ownerHex.slice(0, 12)}\u2026 is frozen for ${asset.symbol}`, { httpStatus: 403 });
  }
  const prevAmount = prev?.amount ?? 0n;
  const nextAmount = prevAmount + amount;
  if (nextAmount > ASSET_MAX_SUPPLY_BASE) throw new LecError("E-1103", "SUPPLY_INVALID: balance overflow");
  port.putBalance(assetIdHex, ownerHex, { amount: nextAmount, frozen: prev?.frozen ?? false, updated_height: height });
  if (prevAmount === 0n && nextAmount > 0n) {
    port.putAsset({ ...asset, holders: asset.holders + 1 });
  }
}
function debitBalance(port, assetIdHex, ownerHex, amount, height, asset) {
  const prev = port.getBalance(assetIdHex, ownerHex);
  if (prev?.frozen) {
    throw new LecError("E-1103", `ACCOUNT_FROZEN: account ${ownerHex.slice(0, 12)}\u2026 is frozen for ${asset.symbol}`, { httpStatus: 403 });
  }
  if (!prev || prev.amount < amount) {
    throw new LecError(
      "E-1103",
      `INSUFFICIENT_ASSET_BALANCE: need ${amount.toString()} ${asset.symbol}, have ${(prev?.amount ?? 0n).toString()}`
    );
  }
  const nextAmount = prev.amount - amount;
  port.putBalance(assetIdHex, ownerHex, { amount: nextAmount, frozen: prev.frozen, updated_height: height });
  if (prev.amount > 0n && nextAmount === 0n) {
    port.putAsset({ ...asset, holders: Math.max(0, asset.holders - 1) });
  }
}
function settleLecInputs(port, inputs, outputs, signerPkhHex, txidHex, ctx) {
  const seen = /* @__PURE__ */ new Set();
  let inSum = 0n;
  const spentKeys = [];
  for (const inp of inputs) {
    const txidHexIn = toHex(inp.prevTxid);
    const key = fixOutpointCheck(txidHexIn, inp.prevVout);
    if (seen.has(key)) throw new LecError("E-1103", `LECTK1_INVALID: duplicate input outpoint ${key}`);
    seen.add(key);
    const utxo = port.getUtxo(txidHexIn, inp.prevVout);
    if (!utxo) throw new LecError("E-1104", `UNKNOWN_OUTPOINT: ${key} is not in the public UTXO set`, { httpStatus: 409 });
    if (utxo.spent) throw new LecError("E-1104", `NULLIFIER_SPENT: outpoint ${key} is already spent`, { httpStatus: 409 });
    if (utxo.accountIdHex !== signerPkhHex) {
      throw new LecError("E-1103", `INPUT_OWNER_MISMATCH: input ${key} is not owned by the signer`, { httpStatus: 422 });
    }
    inSum += utxo.valueLem;
    spentKeys.push(key);
  }
  let outSum = 0n;
  for (const o of outputs) outSum += o.valueLem;
  if (inSum > MAX_SUPPLY_LEM) throw new LecError("E-1106", "VALUE_OVERFLOW: input sum exceeds MAX_SUPPLY");
  for (const inp of inputs) {
    const utxo = port.getUtxo(toHex(inp.prevTxid), inp.prevVout);
    void utxo;
  }
  for (const inp of inputs) {
    port.spendUtxo(toHex(inp.prevTxid), inp.prevVout, txidHex, ctx.nowSec);
  }
  for (let vout = 0; vout < outputs.length; vout++) {
    const o = outputs[vout];
    port.insertUtxo(txidHex, vout, toHex(o.accountId), o.valueLem, ctx.height);
  }
  return { inSum, outSum, net: inSum - outSum, spentKeys };
}
function checkIconRef(port, iconMimeCode, iconSha) {
  if (iconMimeCode === 0 || !iconSha) return { shaHex: null, mime: null };
  const shaHex = toHex(iconSha);
  const meta = port.getIcon(shaHex);
  if (!meta) throw new LecError("E-1103", `ICON_NOT_FOUND: icon ${shaHex.slice(0, 16)}\u2026 was never uploaded`);
  const expectedMime = iconCodeToMime(iconMimeCode);
  if (meta.mime !== expectedMime) {
    throw new LecError("E-1103", `ICON_MIME_MISMATCH: tx declares ${expectedMime} but stored icon is ${meta.mime}`);
  }
  return { shaHex, mime: meta.mime };
}
function applyLectK1Op(port, tx, ctx) {
  const signerPkh = requireSignerPkh(tx);
  if (tx.expiryHeight !== 0n && BigInt(ctx.height) > tx.expiryHeight) {
    throw new LecError("E-1103", `LECTK1_EXPIRED: tx expired at height ${tx.expiryHeight.toString()} (candidate ${ctx.height})`);
  }
  switch (tx.op) {
    case LECTK1_OP_CREATE: {
      if (port.countAssets() >= MAX_ASSETS) {
        throw new LecError("E-1107", `ASSET_CAP_REACHED: free-tier cap ${MAX_ASSETS} assets reached`);
      }
      const symbol = tx.symbol;
      const signerPkHex = toHex(tx.signerPk);
      const isOperator = ctx.operatorPubkeyHex !== null && signerPkHex === ctx.operatorPubkeyHex.toLowerCase();
      const flags = tx.flags ?? 0;
      if ((flags & LECTK1_FLAG_OFFICIAL_TESTNET) !== 0 && !isOperator) {
        throw new LecError("E-1103", "OFFICIAL_FLAG_FORBIDDEN: official_testnet flag is reserved for the pinned testnet issuer key", { httpStatus: 403 });
      }
      if (RESERVED_SYMBOLS.has(symbol) && !isOperator) {
        throw new LecError("E-1103", `SYMBOL_RESERVED: symbol ${symbol} is reserved for the pinned testnet issuer`);
      }
      const icon = checkIconRef(port, tx.iconMimeCode ?? 0, tx.iconSha256 ?? null);
      const settled = settleLecInputs(port, tx.inputs ?? [], tx.outputs ?? [], signerPkh, ctx.txidHex, ctx);
      if (settled.inSum !== settled.outSum + ASSET_CREATION_FEE_LEM) {
        throw new LecError(
          "E-1103",
          `VALUE_CONSERVATION: \u03A3in ${settled.inSum.toString()} != \u03A3out ${settled.outSum.toString()} + fee ${ASSET_CREATION_FEE_LEM.toString()}`
        );
      }
      const creatorPkhBytes = tx.signerPkh;
      const assetIdBytes = deriveAssetId(creatorPkhBytes, tx.txid);
      const assetIdHex = toHex(assetIdBytes);
      if (port.getAsset(assetIdHex)) {
        throw new LecError("E-1104", `DUPLICATE_TXID: asset ${assetIdHex.slice(0, 16)}\u2026 already exists`, { httpStatus: 409 });
      }
      const metadataHash = computeAssetMetadataHash({
        name: tx.name,
        description: tx.description ?? "",
        iconSha256Hex: icon.shaHex,
        iconMimeCode: tx.iconMimeCode ?? 0
      });
      const initial = tx.initialSupply;
      const row = {
        asset_id: assetIdHex,
        creator_pkh: signerPkh,
        creator_pk: signerPkHex,
        creation_txid: ctx.txidHex,
        symbol,
        name: tx.name,
        decimals: tx.decimals,
        initial_supply: initial,
        total_supply: initial,
        max_supply: tx.maxSupply,
        minted_total: initial,
        burned_total: 0n,
        mint_authority_pkh: signerPkh,
        freeze_authority_pkh: (flags & LECTK1_FLAG_FREEZABLE) !== 0 ? signerPkh : null,
        metadata_mutable: (flags & LECTK1_FLAG_METADATA_MUTABLE) !== 0,
        metadata_locked: false,
        official_testnet: (flags & LECTK1_FLAG_OFFICIAL_TESTNET) !== 0,
        icon_sha256: icon.shaHex,
        icon_mime: icon.mime,
        description: tx.description ?? "",
        metadata_hash: metadataHash,
        holders: initial > 0n ? 1 : 0,
        created_height: ctx.height,
        updated_height: null,
        created_at: ctx.nowSec
      };
      port.putAsset(row);
      port.putBalance(assetIdHex, signerPkh, { amount: initial, frozen: false, updated_height: ctx.height });
      port.recordFee(ctx.txidHex, assetIdHex, signerPkh, ASSET_CREATION_FEE_LEM, ctx.height, ctx.nowSec);
      return { assetId: assetIdHex, actorPkh: signerPkh, op: tx.op, feeLem: ASSET_CREATION_FEE_LEM };
    }
    case LECTK1_OP_MINT: {
      const asset = requireAsset(port, tx.assetId);
      requireOwner(asset, signerPkh, "mint");
      const amount = tx.amount;
      const nextSupply = asset.total_supply + amount;
      if (nextSupply > asset.max_supply || nextSupply > ASSET_MAX_SUPPLY_BASE) {
        throw new LecError(
          "E-1103",
          `MAX_SUPPLY_EXCEEDED: total_supply ${asset.total_supply.toString()} + ${amount.toString()} > max_supply ${asset.max_supply.toString()}`
        );
      }
      const toHexAcct = toHex(tx.toAccount);
      const updated = {
        ...asset,
        total_supply: nextSupply,
        minted_total: asset.minted_total + amount,
        updated_height: ctx.height
      };
      const updatedForCredit = updated;
      creditBalance(port, asset.asset_id, toHexAcct, amount, ctx.height, updatedForCredit);
      const after = port.getAsset(asset.asset_id);
      port.putAsset({
        ...updatedForCredit,
        holders: after.holders,
        total_supply: nextSupply,
        minted_total: updatedForCredit.minted_total,
        updated_height: ctx.height
      });
      return { assetId: asset.asset_id, actorPkh: signerPkh, op: tx.op };
    }
    case LECTK1_OP_BURN: {
      const asset = requireAsset(port, tx.assetId);
      const amount = tx.amount;
      const bal = port.getBalance(asset.asset_id, signerPkh);
      if (bal?.frozen) {
        throw new LecError("E-1103", `ACCOUNT_FROZEN: frozen account cannot burn ${asset.symbol}`, { httpStatus: 403 });
      }
      if (!bal || bal.amount < amount) {
        throw new LecError(
          "E-1103",
          `INSUFFICIENT_ASSET_BALANCE: cannot burn ${amount.toString()} ${asset.symbol} with balance ${(bal?.amount ?? 0n).toString()}`
        );
      }
      debitBalance(port, asset.asset_id, signerPkh, amount, ctx.height, asset);
      const after = port.getAsset(asset.asset_id);
      port.putAsset({
        ...after,
        total_supply: asset.total_supply - amount,
        burned_total: asset.burned_total + amount,
        updated_height: ctx.height
      });
      return { assetId: asset.asset_id, actorPkh: signerPkh, op: tx.op };
    }
    case LECTK1_OP_TRANSFER: {
      const asset = requireAsset(port, tx.assetId);
      const amount = tx.amount;
      const toHexAcct = toHex(tx.toAccount);
      if (toHexAcct === signerPkh) {
        throw new LecError("E-1103", "AMOUNT_INVALID: self-transfer is not allowed");
      }
      debitBalance(port, asset.asset_id, signerPkh, amount, ctx.height, asset);
      const afterDebit = port.getAsset(asset.asset_id);
      creditBalance(port, asset.asset_id, toHexAcct, amount, ctx.height, afterDebit);
      const after = port.getAsset(asset.asset_id);
      port.putAsset({ ...after, updated_height: ctx.height });
      return { assetId: asset.asset_id, actorPkh: signerPkh, op: tx.op };
    }
    case LECTK1_OP_FREEZE: {
      const asset = requireAsset(port, tx.assetId);
      requireFreezeAuthority(asset, signerPkh);
      const target = toHex(tx.targetAccount);
      const prev = port.getBalance(asset.asset_id, target);
      port.putBalance(asset.asset_id, target, {
        amount: prev?.amount ?? 0n,
        frozen: true,
        updated_height: ctx.height
      });
      return { assetId: asset.asset_id, actorPkh: signerPkh, op: tx.op };
    }
    case LECTK1_OP_UNFREEZE: {
      const asset = requireAsset(port, tx.assetId);
      requireFreezeAuthority(asset, signerPkh);
      const target = toHex(tx.targetAccount);
      const prev = port.getBalance(asset.asset_id, target);
      port.putBalance(asset.asset_id, target, {
        amount: prev?.amount ?? 0n,
        frozen: false,
        updated_height: ctx.height
      });
      return { assetId: asset.asset_id, actorPkh: signerPkh, op: tx.op };
    }
    case LECTK1_OP_UPDATE_METADATA: {
      const asset = requireAsset(port, tx.assetId);
      if (asset.metadata_locked || !asset.metadata_mutable) {
        throw new LecError("E-1103", `METADATA_LOCKED: metadata of ${asset.symbol} is locked`, { httpStatus: 403 });
      }
      requireOwner(asset, signerPkh, "meta");
      const icon = checkIconRef(port, tx.iconMimeCode ?? 0, tx.iconSha256 ?? null);
      const metadataHash = computeAssetMetadataHash({
        name: tx.name,
        description: tx.description ?? "",
        iconSha256Hex: icon.shaHex,
        iconMimeCode: tx.iconMimeCode ?? 0
      });
      port.putAsset({
        ...asset,
        name: tx.name,
        description: tx.description ?? "",
        icon_sha256: icon.shaHex,
        icon_mime: icon.mime,
        metadata_hash: metadataHash,
        updated_height: ctx.height
      });
      return { assetId: asset.asset_id, actorPkh: signerPkh, op: tx.op };
    }
    case LECTK1_OP_LOCK_METADATA: {
      const asset = requireAsset(port, tx.assetId);
      if (asset.metadata_locked) {
        throw new LecError("E-1103", `METADATA_LOCKED: metadata of ${asset.symbol} is already locked`, { httpStatus: 403 });
      }
      requireOwner(asset, signerPkh, "meta");
      port.putAsset({ ...asset, metadata_mutable: false, metadata_locked: true, updated_height: ctx.height });
      return { assetId: asset.asset_id, actorPkh: signerPkh, op: tx.op };
    }
    case LECTK1_OP_TRANSFER_OWNERSHIP: {
      const asset = requireAsset(port, tx.assetId);
      requireOwner(asset, signerPkh, "owner");
      const newOwnerPkh = toHex(publicAccountId(tx.newOwnerPk));
      const freezeAuthority = asset.freeze_authority_pkh === signerPkh ? newOwnerPkh : asset.freeze_authority_pkh;
      port.putAsset({
        ...asset,
        mint_authority_pkh: newOwnerPkh,
        freeze_authority_pkh: freezeAuthority,
        updated_height: ctx.height
      });
      return { assetId: asset.asset_id, actorPkh: signerPkh, op: tx.op };
    }
    case LECTK1_OP_RENOUNCE_AUTHORITY: {
      const asset = requireAsset(port, tx.assetId);
      requireOwner(asset, signerPkh, "owner");
      const scope = tx.scope;
      const next = { ...asset, updated_height: ctx.height };
      if ((scope & 1) !== 0) next.mint_authority_pkh = null;
      if ((scope & 2) !== 0) next.freeze_authority_pkh = null;
      if ((scope & 4) !== 0) {
        next.metadata_mutable = false;
        next.metadata_locked = true;
      }
      port.putAsset(next);
      return { assetId: asset.asset_id, actorPkh: signerPkh, op: tx.op };
    }
    default:
      throw new LecError("E-1103", `LECTK1_INVALID: unknown op ${tx.op}`);
  }
}
var TOKEN_SCHEMA_STATEMENTS = [
  `CREATE TABLE IF NOT EXISTS assets (
    asset_id BLOB PRIMARY KEY CHECK(length(asset_id) = 32),
    creator_pkh BLOB NOT NULL CHECK(length(creator_pkh) = 20),
    creator_pk BLOB NOT NULL CHECK(length(creator_pk) = 32),
    creation_txid BLOB NOT NULL UNIQUE CHECK(length(creation_txid) = 32),
    symbol TEXT NOT NULL CHECK(length(symbol) BETWEEN 2 AND 10),
    name TEXT NOT NULL CHECK(length(CAST(name AS BLOB)) BETWEEN 1 AND 32),
    decimals INTEGER NOT NULL CHECK(decimals BETWEEN 0 AND 9),
    initial_supply INTEGER NOT NULL CHECK(initial_supply >= 0 AND initial_supply <= 9000000000000000),
    total_supply INTEGER NOT NULL CHECK(total_supply >= 0 AND total_supply <= 9000000000000000),
    max_supply INTEGER NOT NULL CHECK(max_supply >= 0 AND max_supply <= 9000000000000000),
    minted_total INTEGER NOT NULL DEFAULT 0,
    burned_total INTEGER NOT NULL DEFAULT 0,
    mint_authority_pkh BLOB CHECK(mint_authority_pkh IS NULL OR length(mint_authority_pkh) = 20),
    freeze_authority_pkh BLOB CHECK(freeze_authority_pkh IS NULL OR length(freeze_authority_pkh) = 20),
    metadata_mutable INTEGER NOT NULL DEFAULT 1 CHECK(metadata_mutable IN (0,1)),
    metadata_locked INTEGER NOT NULL DEFAULT 0 CHECK(metadata_locked IN (0,1)),
    official_testnet INTEGER NOT NULL DEFAULT 0 CHECK(official_testnet IN (0,1)),
    icon_sha256 BLOB CHECK(icon_sha256 IS NULL OR length(icon_sha256) = 32),
    icon_mime TEXT CHECK(icon_mime IS NULL OR icon_mime IN ('image/png','image/webp')),
    description TEXT NOT NULL DEFAULT '',
    metadata_hash BLOB NOT NULL CHECK(length(metadata_hash) = 32),
    holders INTEGER NOT NULL DEFAULT 0,
    created_height INTEGER NOT NULL,
    updated_height INTEGER,
    created_at INTEGER NOT NULL
  ) WITHOUT ROWID`,
  `CREATE INDEX IF NOT EXISTS assets_creator ON assets(creator_pkh)`,
  `CREATE INDEX IF NOT EXISTS assets_symbol ON assets(symbol)`,
  `CREATE TABLE IF NOT EXISTS asset_balances (
    asset_id BLOB NOT NULL CHECK(length(asset_id) = 32),
    owner_pkh BLOB NOT NULL CHECK(length(owner_pkh) = 20),
    amount INTEGER NOT NULL CHECK(amount >= 0 AND amount <= 9000000000000000),
    frozen INTEGER NOT NULL DEFAULT 0 CHECK(frozen IN (0,1)),
    updated_height INTEGER NOT NULL,
    PRIMARY KEY (asset_id, owner_pkh)
  ) WITHOUT ROWID`,
  `CREATE INDEX IF NOT EXISTS asset_balances_owner ON asset_balances(owner_pkh)`,
  `CREATE TABLE IF NOT EXISTS asset_icons (
    sha256 BLOB PRIMARY KEY CHECK(length(sha256) = 32),
    mime TEXT NOT NULL CHECK(mime IN ('image/png','image/webp')),
    width INTEGER NOT NULL CHECK(width BETWEEN 1 AND 256),
    height INTEGER NOT NULL CHECK(height BETWEEN 1 AND 256),
    byte_len INTEGER NOT NULL CHECK(byte_len > 0 AND byte_len <= 32768),
    bytes BLOB NOT NULL,
    created_at INTEGER NOT NULL
  ) WITHOUT ROWID`,
  `CREATE TABLE IF NOT EXISTS asset_ops (
    txid BLOB PRIMARY KEY CHECK(length(txid) = 32),
    op INTEGER NOT NULL,
    asset_id BLOB,
    actor_pkh BLOB,
    height INTEGER NOT NULL,
    raw BLOB NOT NULL CHECK(length(raw) <= 8192),
    received_at INTEGER NOT NULL
  )`,
  `CREATE INDEX IF NOT EXISTS asset_ops_height ON asset_ops(height)`,
  `CREATE INDEX IF NOT EXISTS asset_ops_asset ON asset_ops(asset_id, height)`,
  `CREATE TABLE IF NOT EXISTS asset_fees (
    txid BLOB PRIMARY KEY CHECK(length(txid) = 32),
    asset_id BLOB NOT NULL UNIQUE CHECK(length(asset_id) = 32),
    payer_pkh BLOB NOT NULL CHECK(length(payer_pkh) = 20),
    fee_lem INTEGER NOT NULL CHECK(fee_lem = 500000000),
    height INTEGER NOT NULL,
    created_at INTEGER NOT NULL
  )`,
  `CREATE INDEX IF NOT EXISTS asset_fees_height ON asset_fees(height)`,
  `CREATE TABLE IF NOT EXISTS asset_nonces (
    signer_pkh BLOB NOT NULL CHECK(length(signer_pkh) = 20),
    nonce TEXT NOT NULL,
    txid BLOB NOT NULL CHECK(length(txid) = 32),
    height INTEGER NOT NULL,
    PRIMARY KEY (signer_pkh, nonce)
  ) WITHOUT ROWID`,
  `CREATE TABLE IF NOT EXISTS asset_undo (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    height INTEGER NOT NULL,
    seq INTEGER NOT NULL,
    tbl TEXT NOT NULL,
    key_a TEXT NOT NULL,
    key_b TEXT NOT NULL DEFAULT '',
    prev_row TEXT
  )`,
  `CREATE INDEX IF NOT EXISTS asset_undo_height ON asset_undo(height)`
];

// src/amm.ts
var MINIMUM_LIQUIDITY = 1000n;
var AMM_FEE_BPS = 30;
var AMM_MAX_RESERVE = ASSET_MAX_SUPPLY_BASE;
var LECAMM1_OP_ADD_LIQUIDITY = 1;
var LECAMM1_OP_REMOVE_LIQUIDITY = 2;
var LECAMM1_OP_SWAP = 3;
var LECAMM1_OP_DOMAINS = {
  [LECAMM1_OP_ADD_LIQUIDITY]: "LEC_AMM_ADD_V1\0",
  [LECAMM1_OP_REMOVE_LIQUIDITY]: "LEC_AMM_REMOVE_V1\0",
  [LECAMM1_OP_SWAP]: "LEC_AMM_SWAP_V1\0"
};
function lecAmm1OpDomain(op) {
  const d = LECAMM1_OP_DOMAINS[op];
  if (!d) throw new LecError("E-1103", `LECAMM1_INVALID: unknown op ${op}`);
  return d;
}
function hasLecAmm1Magic(bytes) {
  if (bytes.length < LECAMM1_MAGIC_BYTES) return false;
  for (let i = 0; i < LECAMM1_MAGIC_BYTES; i++) {
    if (bytes[i] !== LECAMM1_MAGIC.charCodeAt(i)) return false;
  }
  return true;
}
function isqrt(n) {
  if (n < 0n) throw new RangeError("isqrt: negative");
  if (n < 2n) return n;
  let x = 1n << BigInt(n.toString(2).length + 1 >> 1);
  for (; ; ) {
    const y = x + n / x >> 1n;
    if (y >= x) return x;
    x = y;
  }
}
function getAmountOut(amountIn, reserveIn, reserveOut) {
  if (amountIn <= 0n) throw new LecError("E-1103", "AMOUNT_INVALID: amount_in must be > 0");
  if (reserveIn <= 0n || reserveOut <= 0n) throw new LecError("E-1103", "INSUFFICIENT_LIQUIDITY: reserve must be > 0");
  const inWithFee = amountIn * 997n;
  const numerator = inWithFee * reserveOut;
  const denominator = reserveIn * 1000n + inWithFee;
  return numerator / denominator;
}
function ceilDiv(num2, den) {
  if (den <= 0n) throw new RangeError("ceilDiv: denominator must be > 0");
  return (num2 + den - 1n) / den;
}
function addLiquidityFirst(amountA, amountB) {
  if (amountA <= 0n || amountB <= 0n) throw new LecError("E-1103", "AMOUNT_INVALID: both deposit amounts must be > 0");
  if (amountA > AMM_MAX_RESERVE || amountB > AMM_MAX_RESERVE) {
    throw new LecError("E-1103", "AMOUNT_INVALID: deposit exceeds reserve cap");
  }
  const lpUser = isqrt(amountA * amountB) - MINIMUM_LIQUIDITY;
  if (lpUser <= 0n) {
    throw new LecError("E-1103", "INSUFFICIENT_LIQUIDITY: isqrt(a*b) <= MINIMUM_LIQUIDITY(1000)");
  }
  return { lpUser, lpSupply: lpUser + MINIMUM_LIQUIDITY, lpLocked: MINIMUM_LIQUIDITY };
}
function addLiquidityNext(amountA, amountB, reserveA, reserveB, lpSupply) {
  if (amountA <= 0n || amountB <= 0n) throw new LecError("E-1103", "AMOUNT_INVALID: both deposit amounts must be > 0");
  if (reserveA <= 0n || reserveB <= 0n || lpSupply <= 0n) throw new LecError("E-1103", "INSUFFICIENT_LIQUIDITY: empty pool");
  const lpA = amountA * lpSupply / reserveA;
  const lpB = amountB * lpSupply / reserveB;
  const lpUser = lpA < lpB ? lpA : lpB;
  if (lpUser <= 0n) throw new LecError("E-1103", "INSUFFICIENT_LIQUIDITY: minted LP would be 0");
  const usedA = ceilDiv(lpUser * reserveA, lpSupply);
  const usedB = ceilDiv(lpUser * reserveB, lpSupply);
  if (usedA > amountA || usedB > amountB) {
    throw new LecError("E-1103", "SLIPPAGE_EXCEEDED: required deposit exceeds the signed maximum");
  }
  return { lpUser, usedA, usedB };
}
function removeLiquidityCalc(lpToBurn, reserveA, reserveB, lpSupply) {
  if (lpToBurn <= 0n) throw new LecError("E-1103", "AMOUNT_INVALID: lp_to_burn must be > 0");
  if (lpSupply <= 0n) throw new LecError("E-1103", "INSUFFICIENT_LIQUIDITY: empty pool");
  const outA = lpToBurn * reserveA / lpSupply;
  const outB = lpToBurn * reserveB / lpSupply;
  if (outA <= 0n || outB <= 0n) throw new LecError("E-1103", "INSUFFICIENT_OUTPUT: burn output would be 0");
  if (outA >= reserveA || outB >= reserveB) {
    throw new LecError("E-1103", "INSUFFICIENT_LIQUIDITY: cannot drain the entire reserve");
  }
  return { outA, outB };
}
function assertKInvariant(reserve0Old, reserve1Old, reserve0New, reserve1New, in0, in1) {
  const lhs = (reserve0New * 1000n - in0 * 3n) * (reserve1New * 1000n - in1 * 3n);
  const rhs = reserve0Old * reserve1Old * 1000000n;
  if (lhs < rhs) {
    throw new LecError(
      "E-1113",
      `K_INVARIANT_VIOLATION: (${reserve0New.toString()}*1000-${in0.toString()}*3)*(${reserve1New.toString()}*1000-${in1.toString()}*3) < ${rhs.toString()}`
    );
  }
}
function priceImpactBps(amountIn, reserveIn, reserveOut, amountOut) {
  if (amountIn <= 0n || reserveIn <= 0n || reserveOut <= 0n) return 0;
  const execScaled = amountOut * 10000n * reserveIn / (amountIn * reserveOut);
  const impact = 10000n - execScaled;
  if (impact <= 0n) return 0;
  if (impact > 10000n) return 1e4;
  return Number(impact);
}
function compareAssetIds(a, b) {
  for (let i = 0; i < 32; i++) {
    const x = a[i] ?? 0;
    const y = b[i] ?? 0;
    if (x !== y) return x < y ? -1 : 1;
  }
  return 0;
}
function pairIdOf(asset0, asset1) {
  const buf = new Uint8Array(POOL_ID_DOMAIN.length + 64);
  buf.set(utf8Encode(POOL_ID_DOMAIN), 0);
  buf.set(asset0, POOL_ID_DOMAIN.length);
  buf.set(asset1, POOL_ID_DOMAIN.length + 32);
  return sha256(buf);
}
function checkPositive(name, v) {
  if (v === void 0 || v <= 0n || v > AMM_MAX_RESERVE) {
    throw new LecError(
      "E-1103",
      `AMOUNT_INVALID: ${name} ${v === void 0 ? "missing" : v.toString()} outside (0, ${AMM_MAX_RESERVE.toString()}]`
    );
  }
  return v;
}
function readUtxoInputsAmm(r, max) {
  const count = r.u8("inputs_count");
  if (count > max) throw new LecError("E-1103", `LECAMM1_INVALID: ${count} inputs > ${max}`);
  const inputs = [];
  const seen = /* @__PURE__ */ new Set();
  for (let i = 0; i < count; i++) {
    const prevTxid = r.bytes(32, `inputs[${i}].prev_txid`);
    const prevVout = r.u16le(`inputs[${i}].prev_vout`);
    const key = `${toHex(prevTxid)}:${prevVout}`;
    if (seen.has(key)) throw new LecError("E-1103", `LECAMM1_INVALID: duplicate input outpoint ${key} inside one transaction`);
    seen.add(key);
    inputs.push({ prevTxid, prevVout });
  }
  return inputs;
}
function readUtxoOutputsAmm(r, max) {
  const count = r.u8("outputs_count");
  if (count > max) throw new LecError("E-1103", `LECAMM1_INVALID: ${count} outputs > ${max}`);
  const outputs = [];
  let outSum = 0n;
  for (let i = 0; i < count; i++) {
    const valueLem = r.u64le(`outputs[${i}].value`);
    const accountId = r.bytes(20, `outputs[${i}].account_id`);
    if (valueLem <= 0n) throw new LecError("E-1103", `LECAMM1_INVALID: output ${i} value must be > 0`);
    if (valueLem > MAX_SUPPLY_LEM) throw new LecError("E-1106", "LECAMM1_INVALID: output value exceeds MAX_SUPPLY");
    if (isZero20(accountId)) throw new LecError("E-1103", "ACCOUNT_INVALID: output account_id is zero");
    outSum += valueLem;
    if (outSum > MAX_SUPPLY_LEM) throw new LecError("E-1106", "LECAMM1_INVALID: total output value exceeds MAX_SUPPLY");
    outputs.push({ valueLem, accountId });
  }
  return outputs;
}
function checkPairOrder(assetA, assetB) {
  if (compareAssetIds(assetA, assetB) >= 0) {
    throw new LecError("E-1103", "PAIR_ORDER_INVALID: asset_a must be bytewise < asset_b (canonical sorted pair)");
  }
}
function lecAmm1TxidFromCanonical(op, canonical) {
  return sha256(concatBytes3([utf8Encode(TOKEN_TXID_DOMAIN), utf8Encode(lecAmm1OpDomain(op)), canonical]));
}
function parseLecAmm1Tx(bytes) {
  if (!(bytes instanceof Uint8Array)) throw new LecError("E-1103", "LECAMM1_INVALID: tx must be bytes");
  if (bytes.length > 8192) {
    throw new LecError("E-1106", `PAYLOAD_TOO_LARGE: LECAMM1 tx ${bytes.length} B exceeds 8192 B`);
  }
  const OVERHEAD = LECAMM1_MAGIC_BYTES + 1 + 1 + 1 + 8 + 32 + 1 + 8 + 32 + 8 + 64 + 4;
  if (bytes.length < OVERHEAD + 64) {
    throw new LecError("E-1103", `LECAMM1_INVALID: tx truncated (${bytes.length} B)`);
  }
  for (let i = 0; i < LECAMM1_MAGIC_BYTES; i++) {
    if (bytes[i] !== LECAMM1_MAGIC.charCodeAt(i)) {
      throw new LecError("E-1103", "LECAMM1_INVALID: bad magic (expected LECAMM1)");
    }
  }
  const r = new ByteReader(bytes, LECAMM1_MAGIC_BYTES, "LECAMM1_INVALID");
  const version = r.u8("version");
  if (version !== TOKEN_TX_VERSION) throw new LecError("E-1103", `LECAMM1_INVALID: unsupported version ${version}`);
  const op = r.u8("op");
  if (!LECAMM1_OP_DOMAINS[op]) throw new LecError("E-1103", `LECAMM1_INVALID: unknown op ${op}`);
  const reserved = r.u8("reserved");
  if (reserved !== 0) throw new LecError("E-1103", "LECAMM1_INVALID: reserved byte must be 0");
  const chainIdHash = r.bytes(8, "chain_id_hash");
  const genesisHash = r.bytes(32, "genesis_hash");
  const networkId = r.u8("network_id");
  if (networkId !== 84) {
    throw new LecError("E-1103", `LECAMM1_INVALID: network_id 0x${networkId.toString(16)} != expected testnet 0x54`);
  }
  const expiryHeight = r.u64le("expiry_height");
  if (expiryHeight === 0n) throw new LecError("E-1103", "LECAMM1_INVALID: deadline_height must not be 0 for LECAMM1");
  if (expiryHeight > BigInt(Number.MAX_SAFE_INTEGER)) {
    throw new LecError("E-1103", "LECAMM1_INVALID: deadline_height outside the safe integer range");
  }
  const signerPk = r.bytes(32, "signer_pk");
  if (isZero32(signerPk)) throw new LecError("E-1103", "LECAMM1_INVALID: signer_pk must not be zero");
  const nonce = r.u64le("nonce");
  const assetA = r.bytes(32, "asset_a");
  const assetB = r.bytes(32, "asset_b");
  checkPairOrder(assetA, assetB);
  const pairId = pairIdOf(assetA, assetB);
  const hasLec = toHex(assetA) === LEC_ASSET_ID_HEX;
  const tx = {
    version,
    op,
    chainIdHash,
    genesisHash,
    networkId,
    expiryHeight,
    signerPk,
    signerPkh: publicAccountId(signerPk),
    nonce,
    signature: new Uint8Array(64),
    raw: bytes,
    canonical: new Uint8Array(0),
    sigHash: new Uint8Array(0),
    txid: new Uint8Array(0),
    txidHex: "",
    pairId,
    pairIdHex: toHex(pairId),
    assetA,
    assetB,
    inputs: [],
    outputs: []
  };
  switch (op) {
    case LECAMM1_OP_ADD_LIQUIDITY: {
      const maxA = checkPositive("max_a", r.u64le("max_a"));
      const maxB = checkPositive("max_b", r.u64le("max_b"));
      const minLp = checkPositive("min_lp", r.u64le("min_lp"));
      const inputs = readUtxoInputsAmm(r, 8);
      const outputs = readUtxoOutputsAmm(r, 16);
      if (hasLec) {
        if (inputs.length < 1) throw new LecError("E-1103", "LECAMM1_INVALID: LEC-pair ADD_LIQUIDITY requires 1..8 LEC inputs");
      } else if (inputs.length !== 0 || outputs.length !== 0) {
        throw new LecError("E-1103", "LECAMM1_INVALID: token-token ADD_LIQUIDITY must carry 0 inputs and 0 outputs");
      }
      Object.assign(tx, { maxA, maxB, minLp, inputs, outputs });
      break;
    }
    case LECAMM1_OP_REMOVE_LIQUIDITY: {
      const lpToBurn = checkPositive("lp_to_burn", r.u64le("lp_to_burn"));
      const minAOut = checkPositive("min_a_out", r.u64le("min_a_out"));
      const minBOut = checkPositive("min_b_out", r.u64le("min_b_out"));
      const inputs = readUtxoInputsAmm(r, 8);
      const outputs = readUtxoOutputsAmm(r, 16);
      if (inputs.length !== 0) throw new LecError("E-1103", "LECAMM1_INVALID: REMOVE_LIQUIDITY must not spend inputs");
      if (hasLec) {
        if (outputs.length < 1) throw new LecError("E-1103", "LECAMM1_INVALID: LEC-pair REMOVE_LIQUIDITY requires 1..16 payout outputs");
      } else if (outputs.length !== 0) {
        throw new LecError("E-1103", "LECAMM1_INVALID: token-token REMOVE_LIQUIDITY must carry 0 outputs");
      }
      Object.assign(tx, { lpToBurn, minAOut, minBOut, inputs, outputs });
      break;
    }
    case LECAMM1_OP_SWAP: {
      const direction = r.u8("direction");
      if (direction !== 0 && direction !== 1) throw new LecError("E-1103", "LECAMM1_INVALID: direction must be 0 or 1");
      const amountIn = checkPositive("amount_in", r.u64le("amount_in"));
      const minAmountOut = checkPositive("min_amount_out", r.u64le("min_amount_out"));
      const inputs = readUtxoInputsAmm(r, 8);
      const outputs = readUtxoOutputsAmm(r, 16);
      const inIsLec = direction === 0 ? hasLec : toHex(assetB) === LEC_ASSET_ID_HEX;
      const outIsLec = direction === 0 ? toHex(assetB) === LEC_ASSET_ID_HEX : hasLec;
      if (inIsLec && inputs.length < 1) {
        throw new LecError("E-1103", "LECAMM1_INVALID: LEC-input SWAP requires 1..8 LEC inputs");
      }
      if (!inIsLec && inputs.length !== 0) {
        throw new LecError("E-1103", "LECAMM1_INVALID: token-input SWAP must carry 0 inputs");
      }
      if (outIsLec && outputs.length < 1) {
        throw new LecError("E-1103", "LECAMM1_INVALID: LEC-output SWAP requires 1..16 payout outputs");
      }
      if (!outIsLec && !inIsLec && outputs.length !== 0) {
        throw new LecError("E-1103", "LECAMM1_INVALID: token-to-token SWAP must carry 0 outputs");
      }
      Object.assign(tx, { direction, amountIn, minAmountOut, inputs, outputs });
      break;
    }
    default:
      throw new LecError("E-1103", `LECAMM1_INVALID: unknown op ${op}`);
  }
  const canonicalEnd = bytes.length - 68;
  if (r.offset !== canonicalEnd) {
    throw new LecError(
      "E-1103",
      `LECAMM1_INVALID: op body ends at ${r.offset} but canonical prefix must end at ${canonicalEnd}`
    );
  }
  const canonical = bytes.slice(0, canonicalEnd);
  const signature = bytes.slice(canonicalEnd, canonicalEnd + 64);
  const declared = new DataView(bytes.buffer, bytes.byteOffset + canonicalEnd + 64, 4).getUint32(0, true);
  if (declared !== bytes.length) {
    throw new LecError("E-1103", `LECAMM1_INVALID: tx_len trailer ${declared} != byte length ${bytes.length}`);
  }
  tx.canonical = canonical;
  tx.signature = signature;
  tx.sigHash = sha256(concatBytes3([utf8Encode(lecAmm1OpDomain(op)), canonical]));
  tx.txid = lecAmm1TxidFromCanonical(op, canonical);
  tx.txidHex = toHex(tx.txid);
  return tx;
}
async function verifyLecAmm1Signature(tx) {
  const strict = ed25519StrictCheck(tx.signerPk, tx.signature);
  if (!strict.ok) return { ok: false, reason: strict.reason ?? "non-canonical signature" };
  const ok = await verifyEd25519(tx.signerPk, tx.signature, tx.sigHash);
  return ok ? { ok: true } : { ok: false, reason: "Ed25519 signature invalid" };
}
function requirePool(port, pairIdHex) {
  const pool = port.getPool(pairIdHex);
  if (!pool) throw new LecError("E-0404", `POOL_NOT_FOUND: pool ${pairIdHex.slice(0, 16)}\u2026 does not exist`);
  return pool;
}
function settleLecLeg(port, inputs, outputs, signerPkhHex, txidHex, ctx, expectedNet) {
  const seen = /* @__PURE__ */ new Set();
  let inSum = 0n;
  for (const inp of inputs) {
    const key = `${toHex(inp.prevTxid)}:${inp.prevVout}`;
    if (seen.has(key)) throw new LecError("E-1103", "LECAMM1_INVALID: duplicate input outpoint");
    seen.add(key);
    const utxo = port.getUtxo(toHex(inp.prevTxid), inp.prevVout);
    if (!utxo) throw new LecError("E-1104", `UNKNOWN_OUTPOINT: ${key} is not in the public UTXO set`, { httpStatus: 409 });
    if (utxo.spent) throw new LecError("E-1104", `NULLIFIER_SPENT: outpoint ${key} is already spent`, { httpStatus: 409 });
    if (utxo.accountIdHex !== signerPkhHex) {
      throw new LecError("E-1103", `INPUT_OWNER_MISMATCH: input ${key} is not owned by the signer`, { httpStatus: 422 });
    }
    inSum += utxo.valueLem;
  }
  let outSum = 0n;
  for (const o of outputs) outSum += o.valueLem;
  if (inSum > MAX_SUPPLY_LEM) throw new LecError("E-1106", "VALUE_OVERFLOW: input sum exceeds MAX_SUPPLY");
  const net = inSum - outSum;
  if (net < 0n) throw new LecError("E-1103", `VALUE_CONSERVATION: \u03A3in ${inSum.toString()} < \u03A3out ${outSum.toString()}`);
  if (expectedNet !== void 0 && net !== expectedNet) {
    throw new LecError("E-1103", `VALUE_CONSERVATION: LEC leg net ${net.toString()} != signed amount ${expectedNet.toString()}`);
  }
  for (const inp of inputs) port.spendUtxo(toHex(inp.prevTxid), inp.prevVout, txidHex, ctx.nowSec);
  for (let vout = 0; vout < outputs.length; vout++) {
    const o = outputs[vout];
    port.insertUtxo(txidHex, vout, toHex(o.accountId), o.valueLem, ctx.height);
  }
  return { net, outSum };
}
function tokenDebit(port, assetIdHex, ownerHex, amount, ctx, symbol) {
  const asset = port.getAsset(assetIdHex);
  if (!asset) throw new LecError("E-0404", `ASSET_NOT_FOUND: asset ${assetIdHex.slice(0, 16)}\u2026 does not exist`);
  void symbol;
  const bal = port.getBalance(assetIdHex, ownerHex);
  if (bal?.frozen) throw new LecError("E-1103", `ACCOUNT_FROZEN: account is frozen for ${asset.symbol}`, { httpStatus: 403 });
  if (!bal || bal.amount < amount) {
    throw new LecError(
      "E-1103",
      `INSUFFICIENT_ASSET_BALANCE: need ${amount.toString()} ${asset.symbol}, have ${(bal?.amount ?? 0n).toString()}`
    );
  }
  const next = bal.amount - amount;
  port.putBalance(assetIdHex, ownerHex, { amount: next, frozen: bal.frozen, updated_height: ctx.height });
  if (bal.amount > 0n && next === 0n) {
    port.putAsset({ ...asset, holders: Math.max(0, asset.holders - 1) });
  }
  return asset;
}
function tokenCredit(port, assetIdHex, ownerHex, amount, ctx) {
  const asset = port.getAsset(assetIdHex);
  if (!asset) throw new LecError("E-0404", `ASSET_NOT_FOUND: asset ${assetIdHex.slice(0, 16)}\u2026 does not exist`);
  const bal = port.getBalance(assetIdHex, ownerHex);
  if (bal?.frozen) throw new LecError("E-1103", `ACCOUNT_FROZEN: account is frozen for ${asset.symbol}`, { httpStatus: 403 });
  const prevAmount = bal?.amount ?? 0n;
  const next = prevAmount + amount;
  if (next > ASSET_MAX_SUPPLY_BASE) throw new LecError("E-1103", "SUPPLY_INVALID: balance overflow");
  port.putBalance(assetIdHex, ownerHex, { amount: next, frozen: bal?.frozen ?? false, updated_height: ctx.height });
  if (prevAmount === 0n && next > 0n) {
    port.putAsset({ ...asset, holders: asset.holders + 1 });
  }
  return asset;
}
function applyLecAmm1Op(port, tx, ctx) {
  const signerPkh = toHex(tx.signerPkh);
  if (BigInt(ctx.height) > tx.expiryHeight) {
    throw new LecError("E-1103", `LECAMM_EXPIRED: deadline_height ${tx.expiryHeight.toString()} < candidate height ${ctx.height}`);
  }
  const aHex = toHex(tx.assetA);
  const bHex = toHex(tx.assetB);
  const aIsLec = aHex === LEC_ASSET_ID_HEX;
  const pairIdHex = tx.pairIdHex;
  switch (tx.op) {
    case LECAMM1_OP_ADD_LIQUIDITY: {
      const maxA = tx.maxA;
      const maxB = tx.maxB;
      const minLp = tx.minLp;
      const inputs = tx.inputs ?? [];
      const outputs = tx.outputs ?? [];
      let lecNet = 0n;
      if (aIsLec) {
        const settled = settleLecLeg(port, inputs, outputs, signerPkh, ctx.txidHex, ctx);
        lecNet = settled.net;
        if (lecNet <= 0n) throw new LecError("E-1103", "AMOUNT_INVALID: LEC deposit amount must be > 0");
        if (lecNet > maxA) {
          throw new LecError("E-1103", `SLIPPAGE_EXCEEDED: LEC deposit ${lecNet.toString()} > max_a ${maxA.toString()}`);
        }
      }
      const pool = port.getPool(pairIdHex);
      if (!pool) {
        if (port.countPools() >= MAX_POOLS) {
          throw new LecError("E-1107", `POOL_CAP_REACHED: free-tier cap ${MAX_POOLS} pools reached`);
        }
        const amtA2 = aIsLec ? lecNet : maxA;
        const amtB2 = maxB;
        if (amtA2 <= 0n || amtB2 <= 0n) throw new LecError("E-1103", "AMOUNT_INVALID: deposit amounts must be > 0");
        const first = addLiquidityFirst(amtA2, amtB2);
        if (first.lpUser < minLp) {
          throw new LecError("E-1103", `SLIPPAGE_EXCEEDED: lp_user ${first.lpUser.toString()} < min_lp ${minLp.toString()}`);
        }
        if (!aIsLec) tokenDebit(port, aHex, signerPkh, amtA2, ctx);
        tokenDebit(port, bHex, signerPkh, amtB2, ctx);
        const row = {
          pair_id: pairIdHex,
          asset_a: aHex,
          asset_b: bHex,
          reserve_a: amtA2,
          reserve_b: amtB2,
          lp_supply: first.lpSupply,
          lp_locked: MINIMUM_LIQUIDITY,
          k_last: (amtA2 * amtB2).toString(),
          fee_bps: AMM_FEE_BPS,
          created_height: ctx.height,
          created_at: ctx.nowSec,
          last_swap_height: null,
          swap_count: 0,
          volume_a: 0n,
          volume_b: 0n
        };
        port.putPool(row);
        port.putLp(pairIdHex, signerPkh, { lp: first.lpUser, updated_height: ctx.height });
        return { pairId: pairIdHex, actorPkh: signerPkh, op: tx.op, amountInA: amtA2, amountInB: amtB2, lpDelta: first.lpUser };
      }
      if (pool.lp_supply !== port.sumLp(pairIdHex) + MINIMUM_LIQUIDITY) {
        throw new LecError("E-1113", "LP_SUPPLY_INVARIANT: lp_supply != \u03A3 lp_balances + 1000");
      }
      const S = pool.lp_supply;
      let amtA;
      let amtB;
      let lpUser;
      let depA;
      let depB;
      if (aIsLec) {
        amtA = lecNet;
        amtB = maxB;
        const lpA = amtA * S / pool.reserve_a;
        const lpB = amtB * S / pool.reserve_b;
        lpUser = lpA < lpB ? lpA : lpB;
        if (lpUser <= 0n) throw new LecError("E-1103", "INSUFFICIENT_LIQUIDITY: minted LP would be 0");
        const usedB = ceilDiv(lpUser * pool.reserve_b, S);
        if (usedB > maxB) throw new LecError("E-1103", "SLIPPAGE_EXCEEDED: required token deposit exceeds max_b");
        if (lpUser < minLp) {
          throw new LecError("E-1103", `SLIPPAGE_EXCEEDED: lp_user ${lpUser.toString()} < min_lp ${minLp.toString()}`);
        }
        depA = amtA;
        depB = usedB;
        tokenDebit(port, bHex, signerPkh, depB, ctx);
      } else {
        amtA = maxA;
        amtB = maxB;
        const calc = addLiquidityNext(amtA, amtB, pool.reserve_a, pool.reserve_b, S);
        lpUser = calc.lpUser;
        if (lpUser < minLp) {
          throw new LecError("E-1103", `SLIPPAGE_EXCEEDED: lp_user ${lpUser.toString()} < min_lp ${minLp.toString()}`);
        }
        depA = calc.usedA;
        depB = calc.usedB;
        tokenDebit(port, aHex, signerPkh, depA, ctx);
        tokenDebit(port, bHex, signerPkh, depB, ctx);
      }
      const newRa = pool.reserve_a + depA;
      const newRb = pool.reserve_b + depB;
      if (newRa > AMM_MAX_RESERVE || newRb > AMM_MAX_RESERVE) {
        throw new LecError("E-1103", "AMOUNT_INVALID: reserve would exceed cap");
      }
      const newS = S + lpUser;
      if (newS > AMM_MAX_RESERVE) throw new LecError("E-1103", "AMOUNT_INVALID: lp_supply would exceed cap");
      port.putPool({
        ...pool,
        reserve_a: newRa,
        reserve_b: newRb,
        lp_supply: newS,
        k_last: (newRa * newRb).toString()
      });
      const prevLp = port.getLp(pairIdHex, signerPkh);
      port.putLp(pairIdHex, signerPkh, { lp: (prevLp?.lp ?? 0n) + lpUser, updated_height: ctx.height });
      return { pairId: pairIdHex, actorPkh: signerPkh, op: tx.op, amountInA: depA, amountInB: depB, lpDelta: lpUser };
    }
    case LECAMM1_OP_REMOVE_LIQUIDITY: {
      const pool = requirePool(port, pairIdHex);
      const lpToBurn = tx.lpToBurn;
      if (pool.lp_supply !== port.sumLp(pairIdHex) + MINIMUM_LIQUIDITY) {
        throw new LecError("E-1113", "LP_SUPPLY_INVARIANT: lp_supply != \u03A3 lp_balances + 1000");
      }
      const ownerLp = port.getLp(pairIdHex, signerPkh);
      if (!ownerLp || ownerLp.lp < lpToBurn) {
        throw new LecError(
          "E-1103",
          `INSUFFICIENT_LP: cannot burn ${lpToBurn.toString()} LP with balance ${(ownerLp?.lp ?? 0n).toString()}`
        );
      }
      const { outA, outB } = removeLiquidityCalc(lpToBurn, pool.reserve_a, pool.reserve_b, pool.lp_supply);
      if (outA < tx.minAOut || outB < tx.minBOut) {
        throw new LecError(
          "E-1103",
          `SLIPPAGE_EXCEEDED: out_a ${outA.toString()} / out_b ${outB.toString()} below min ${tx.minAOut.toString()}/${tx.minBOut.toString()}`
        );
      }
      let outputsSum = 0n;
      for (const o of tx.outputs ?? []) outputsSum += o.valueLem;
      if (aIsLec) {
        if (outputsSum !== outA) {
          throw new LecError("E-1103", `VALUE_CONSERVATION: LEC payout outputs ${outputsSum.toString()} != out_a ${outA.toString()}`);
        }
        for (let vout = 0; vout < (tx.outputs ?? []).length; vout++) {
          const o = tx.outputs[vout];
          port.insertUtxo(ctx.txidHex, vout, toHex(o.accountId), o.valueLem, ctx.height);
        }
        tokenCredit(port, bHex, signerPkh, outB, ctx);
      } else {
        tokenCredit(port, aHex, signerPkh, outA, ctx);
        tokenCredit(port, bHex, signerPkh, outB, ctx);
      }
      const newRa = pool.reserve_a - outA;
      const newRb = pool.reserve_b - outB;
      const newS = pool.lp_supply - lpToBurn;
      port.putPool({ ...pool, reserve_a: newRa, reserve_b: newRb, lp_supply: newS, k_last: (newRa * newRb).toString() });
      const remain = ownerLp.lp - lpToBurn;
      if (remain === 0n) port.deleteLp(pairIdHex, signerPkh);
      else port.putLp(pairIdHex, signerPkh, { lp: remain, updated_height: ctx.height });
      return { pairId: pairIdHex, actorPkh: signerPkh, op: tx.op, amountOutA: outA, amountOutB: outB, lpDelta: -lpToBurn };
    }
    case LECAMM1_OP_SWAP: {
      const pool = requirePool(port, pairIdHex);
      const direction = tx.direction;
      const amountIn = tx.amountIn;
      const minOut = tx.minAmountOut;
      const inIsA = direction === 0;
      const inAssetHex = inIsA ? aHex : bHex;
      const outAssetHex = inIsA ? bHex : aHex;
      const inIsLec = inAssetHex === LEC_ASSET_ID_HEX;
      const outIsLec = outAssetHex === LEC_ASSET_ID_HEX;
      const reserveIn = inIsA ? pool.reserve_a : pool.reserve_b;
      const reserveOut = inIsA ? pool.reserve_b : pool.reserve_a;
      if (inIsLec) {
        settleLecLeg(port, tx.inputs ?? [], tx.outputs ?? [], signerPkh, ctx.txidHex, ctx, amountIn);
      }
      const amountOut = getAmountOut(amountIn, reserveIn, reserveOut);
      if (amountOut <= 0n) throw new LecError("E-1103", "INSUFFICIENT_OUTPUT: amount_out floors to 0");
      if (amountOut < minOut) {
        throw new LecError("E-1103", `SLIPPAGE_EXCEEDED: amount_out ${amountOut.toString()} < min_amount_out ${minOut.toString()}`);
      }
      if (amountOut >= reserveOut) throw new LecError("E-1103", "INSUFFICIENT_LIQUIDITY: amount_out >= reserve_out");
      if (outIsLec) {
        let outSum = 0n;
        for (const o of tx.outputs ?? []) outSum += o.valueLem;
        if (outSum !== amountOut) {
          throw new LecError("E-1103", `VALUE_CONSERVATION: LEC payout outputs ${outSum.toString()} != amount_out ${amountOut.toString()}`);
        }
      }
      const tokenInHex = inIsLec ? null : inAssetHex;
      const tokenOutHex = outIsLec ? null : outAssetHex;
      if (tokenInHex) tokenDebit(port, tokenInHex, signerPkh, amountIn, ctx);
      if (tokenOutHex) tokenCredit(port, tokenOutHex, signerPkh, amountOut, ctx);
      if (outIsLec) {
        for (let vout = 0; vout < (tx.outputs ?? []).length; vout++) {
          const o = tx.outputs[vout];
          port.insertUtxo(ctx.txidHex, vout, toHex(o.accountId), o.valueLem, ctx.height);
        }
      }
      const newRa = inIsA ? pool.reserve_a + amountIn : pool.reserve_a - amountOut;
      const newRb = inIsA ? pool.reserve_b - amountOut : pool.reserve_b + amountIn;
      if (newRa <= 0n || newRb <= 0n) throw new LecError("E-1103", "INSUFFICIENT_LIQUIDITY: reserve would hit zero");
      if (newRa > AMM_MAX_RESERVE || newRb > AMM_MAX_RESERVE) {
        throw new LecError("E-1103", "AMOUNT_INVALID: reserve would exceed cap");
      }
      const inA = inIsA ? amountIn : 0n;
      const inB = inIsA ? 0n : amountIn;
      assertKInvariant(pool.reserve_a, pool.reserve_b, newRa, newRb, inA, inB);
      port.putPool({
        ...pool,
        reserve_a: newRa,
        reserve_b: newRb,
        k_last: (newRa * newRb).toString(),
        swap_count: pool.swap_count + 1,
        last_swap_height: ctx.height,
        volume_a: pool.volume_a + inA,
        volume_b: pool.volume_b + inB
      });
      return {
        pairId: pairIdHex,
        actorPkh: signerPkh,
        op: tx.op,
        amountInA: inA,
        amountInB: inB,
        amountOutA: inIsA ? 0n : amountOut,
        amountOutB: inIsA ? amountOut : 0n
      };
    }
    default:
      throw new LecError("E-1103", `LECAMM1_INVALID: unknown op ${tx.op}`);
  }
}
var AMM_SCHEMA_STATEMENTS = [
  `CREATE TABLE IF NOT EXISTS amm_pools (
    pair_id BLOB PRIMARY KEY CHECK(length(pair_id) = 32),
    asset_a BLOB NOT NULL CHECK(length(asset_a) = 32),
    asset_b BLOB NOT NULL CHECK(length(asset_b) = 32),
    reserve_a INTEGER NOT NULL CHECK(reserve_a > 0 AND reserve_a <= 9000000000000000),
    reserve_b INTEGER NOT NULL CHECK(reserve_b > 0 AND reserve_b <= 9000000000000000),
    lp_supply INTEGER NOT NULL CHECK(lp_supply >= 1000 AND lp_supply <= 9000000000000000),
    lp_locked INTEGER NOT NULL DEFAULT 1000 CHECK(lp_locked = 1000),
    k_last TEXT NOT NULL,
    fee_bps INTEGER NOT NULL DEFAULT 30 CHECK(fee_bps = 30),
    created_height INTEGER NOT NULL,
    created_at INTEGER NOT NULL,
    last_swap_height INTEGER,
    swap_count INTEGER NOT NULL DEFAULT 0,
    volume_a TEXT NOT NULL DEFAULT '0',
    volume_b TEXT NOT NULL DEFAULT '0',
    UNIQUE(asset_a, asset_b),
    CHECK(asset_a < asset_b)
  ) WITHOUT ROWID`,
  `CREATE TABLE IF NOT EXISTS amm_lp_balances (
    pair_id BLOB NOT NULL CHECK(length(pair_id) = 32),
    owner_pkh BLOB NOT NULL CHECK(length(owner_pkh) = 20),
    lp INTEGER NOT NULL CHECK(lp > 0 AND lp <= 9000000000000000),
    updated_height INTEGER NOT NULL,
    PRIMARY KEY (pair_id, owner_pkh)
  ) WITHOUT ROWID`,
  `CREATE INDEX IF NOT EXISTS amm_lp_balances_owner ON amm_lp_balances(owner_pkh)`,
  `CREATE TABLE IF NOT EXISTS amm_ops (
    txid BLOB PRIMARY KEY CHECK(length(txid) = 32),
    op INTEGER NOT NULL,
    pair_id BLOB NOT NULL CHECK(length(pair_id) = 32),
    actor_pkh BLOB NOT NULL CHECK(length(actor_pkh) = 20),
    height INTEGER NOT NULL,
    amount_in_a INTEGER NOT NULL DEFAULT 0,
    amount_in_b INTEGER NOT NULL DEFAULT 0,
    amount_out_a INTEGER NOT NULL DEFAULT 0,
    amount_out_b INTEGER NOT NULL DEFAULT 0,
    lp_delta INTEGER NOT NULL DEFAULT 0,
    raw BLOB NOT NULL CHECK(length(raw) <= 8192),
    received_at INTEGER NOT NULL
  )`,
  `CREATE INDEX IF NOT EXISTS amm_ops_height ON amm_ops(height)`,
  `CREATE INDEX IF NOT EXISTS amm_ops_pair ON amm_ops(pair_id, height)`,
  `CREATE TABLE IF NOT EXISTS amm_undo (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    height INTEGER NOT NULL,
    seq INTEGER NOT NULL,
    tbl TEXT NOT NULL,
    key_a TEXT NOT NULL,
    key_b TEXT NOT NULL DEFAULT '',
    prev_row TEXT
  )`,
  `CREATE INDEX IF NOT EXISTS amm_undo_height ON amm_undo(height)`
];

// src/public-tx.ts
function parsePublicTxAny(bytes) {
  if (hasLectK1Magic(bytes)) {
    const tx2 = parseLectK1Tx(bytes);
    return {
      family: "lectk1",
      publicKind: 4,
      raw: bytes,
      txid: tx2.txid,
      txidHex: tx2.txidHex,
      inputs: tx2.inputs ?? [],
      genesisHash: tx2.genesisHash,
      expiryHeight: tx2.expiryHeight,
      lectk1: tx2
    };
  }
  if (hasLecAmm1Magic(bytes)) {
    const tx2 = parseLecAmm1Tx(bytes);
    return {
      family: "lecamm1",
      publicKind: 5,
      raw: bytes,
      txid: tx2.txid,
      txidHex: tx2.txidHex,
      inputs: tx2.inputs ?? [],
      genesisHash: tx2.genesisHash,
      expiryHeight: tx2.expiryHeight,
      lecamm1: tx2
    };
  }
  const tx = parseLect1Tx(bytes);
  const txid = lect1Txid(tx);
  const txidHex = Array.from(txid, (b) => b.toString(16).padStart(2, "0")).join("");
  return {
    family: "lect1",
    publicKind: tx.kind,
    raw: bytes,
    txid,
    txidHex,
    inputs: tx.inputs.map((i) => ({ prevTxid: i.prevTxid, prevVout: i.prevVout })),
    genesisHash: tx.genesisHash,
    expiryHeight: tx.expiryHeight,
    lect1: tx
  };
}
async function verifyPublicTxAny(any) {
  if (any.family === "lectk1") return verifyLectK1Signature(any.lectk1);
  if (any.family === "lecamm1") return verifyLecAmm1Signature(any.lecamm1);
  return verifyLect1Signatures(any.lect1);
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

// src/finality.ts
function concatBytes4(parts) {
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
function u64le(v) {
  const out = new Uint8Array(8);
  const dv = new DataView(out.buffer);
  dv.setUint32(0, Number(v & 0xffffffffn), true);
  dv.setUint32(4, Number(v >> 32n & 0xffffffffn), true);
  return out;
}
function isZero64(slot) {
  for (let i = 0; i < slot.length; i++) if (slot[i] !== 0) return false;
  return true;
}
function deriveValidatorSeeds(env) {
  const rawKeys = env.VALIDATOR_SEED_KEYS?.trim();
  if (rawKeys) {
    let parsed;
    try {
      parsed = JSON.parse(rawKeys);
    } catch {
      throw new LecError("E-1103", "QC_INVALID: VALIDATOR_SEED_KEYS is not valid JSON");
    }
    if (!Array.isArray(parsed) || parsed.length !== BOOTSTRAP_VALIDATORS) {
      throw new LecError("E-1103", `QC_INVALID: VALIDATOR_SEED_KEYS must be a JSON array of ${BOOTSTRAP_VALIDATORS} hex seeds`);
    }
    return parsed.map((k, i) => {
      if (typeof k !== "string" || !isHexOfLength(k.trim(), 32)) {
        throw new LecError("E-1103", `QC_INVALID: VALIDATOR_SEED_KEYS[${i}] must be a 32-byte hex seed`);
      }
      return fromHex(k.trim());
    });
  }
  const master = env.BOOTSTRAP_VALIDATOR_MASTER_SEED?.trim();
  if (master) {
    const masterBytes = /^[0-9a-fA-F]{64}$/.test(master) ? fromHex(master) : utf8Encode(master);
    if (masterBytes.length < 32) {
      throw new LecError(
        "E-1103",
        `QC_INVALID: BOOTSTRAP_VALIDATOR_MASTER_SEED must provide at least 32 bytes of entropy (got ${masterBytes.length} B; use 64 hex chars or >= 32 UTF-8 bytes)`
      );
    }
    const seeds = [];
    for (let i = 0; i < BOOTSTRAP_VALIDATORS; i++) {
      seeds.push(sha256(concatBytes4([utf8Encode("LEC_BOOTSTRAP_VALIDATOR_KEY_V1"), masterBytes, Uint8Array.from([i])])));
    }
    return seeds;
  }
  return null;
}
function parseValidatorPubkeysEnv(raw) {
  const s = raw?.trim();
  if (!s) return null;
  let parsed;
  try {
    parsed = JSON.parse(s);
  } catch {
    throw new LecError("E-1103", "QC_INVALID: BOOTSTRAP_VALIDATORS is not valid JSON");
  }
  if (!Array.isArray(parsed) || parsed.length !== BOOTSTRAP_VALIDATORS) {
    throw new LecError("E-1103", `QC_INVALID: BOOTSTRAP_VALIDATORS must be a JSON array of ${BOOTSTRAP_VALIDATORS} hex pubkeys`);
  }
  const out = [];
  for (let i = 0; i < parsed.length; i++) {
    const k = parsed[i];
    if (typeof k !== "string" || !isHexOfLength(k.trim(), 32)) {
      throw new LecError("E-1103", `QC_INVALID: BOOTSTRAP_VALIDATORS[${i}] must be a 32-byte hex pubkey`);
    }
    out.push(k.trim().toLowerCase());
  }
  if (new Set(out).size !== out.length) {
    throw new LecError("E-1103", "QC_INVALID: BOOTSTRAP_VALIDATORS contains duplicate validator pubkeys");
  }
  return out;
}
async function resolveValidatorPubkeys(env) {
  const fromEnv = parseValidatorPubkeysEnv(env.BOOTSTRAP_VALIDATORS);
  if (fromEnv) return fromEnv;
  const seeds = deriveValidatorSeeds(env);
  if (!seeds) return null;
  const pubkeys = [];
  for (const seed of seeds) pubkeys.push((await deriveEd25519PublicKey(seed)).toLowerCase());
  if (new Set(pubkeys).size !== pubkeys.length) {
    throw new LecError("E-1103", "QC_INVALID: derived validator pubkeys are not distinct");
  }
  return pubkeys;
}
async function tryResolveValidatorPubkeys(env) {
  try {
    return await resolveValidatorPubkeys(env);
  } catch {
    return null;
  }
}
var QC_ROOTS_SIGNING_DOMAIN = "LEC_QC_V2\0";
function qcMessageDigest(p) {
  if (!Number.isSafeInteger(p.epoch) || p.epoch < 0) throw new LecError("E-1103", "QC_INVALID: bad epoch");
  if (!Number.isSafeInteger(p.height) || p.height < 0) throw new LecError("E-1103", "QC_INVALID: bad height");
  if (!isHexOfLength(p.genesisHash, 32) || !isHexOfLength(p.checkpointHash, 32) || !isHexOfLength(p.validatorSetRoot, 32)) {
    throw new LecError("E-1103", "QC_INVALID: 32-byte hex field expected");
  }
  const roots = p.roots === void 0 || p.roots === null ? null : p.roots;
  if (roots !== null && !isHexOfLength(roots, 32)) {
    throw new LecError("E-1103", "QC_INVALID: qc.roots must be 32-byte hex");
  }
  return sha256(
    concatBytes4([
      utf8Encode(roots === null ? QC_SIGNING_DOMAIN : QC_ROOTS_SIGNING_DOMAIN),
      utf8Encode(p.chainId),
      Uint8Array.from([p.networkId & 255]),
      fromHex(p.genesisHash),
      u64le(BigInt(p.epoch)),
      u64le(BigInt(p.height)),
      fromHex(p.checkpointHash),
      fromHex(p.validatorSetRoot),
      ...roots === null ? [] : [fromHex(roots)]
    ])
  );
}
function decodeSignerBitmap(bitmapHex, totalValidators) {
  if (typeof bitmapHex !== "string" || bitmapHex.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(bitmapHex)) {
    return { count: 0, ok: false, reason: "signer_bitmap is not hex" };
  }
  const bytes = fromHex(bitmapHex);
  const expectedBytes = Math.ceil(totalValidators / 8);
  if (bytes.length !== expectedBytes) return { count: 0, ok: false, reason: "signer_bitmap length mismatch" };
  for (let i = totalValidators; i < expectedBytes * 8; i++) {
    if (bytes[i >> 3] >> (i & 7) & 1) return { count: 0, ok: false, reason: "signer_bitmap padding bit set" };
  }
  let count = 0;
  for (let i = 0; i < totalValidators; i++) if (bytes[i >> 3] >> (i & 7) & 1) count++;
  return { count, ok: true };
}
async function verifyFinalityQc(qc, ctx) {
  const required = BOOTSTRAP_QUORUM;
  const fail = (reason, count = 0) => ({ ok: false, count, required, reason });
  if (!qc || typeof qc !== "object") return fail("QC_NOT_OBJECT");
  if (qc.phase !== "bootstrap_5_7") return fail("QC_PHASE_MISMATCH");
  if (qc.total_validators !== BOOTSTRAP_VALIDATORS) return fail("QC_TOTAL_VALIDATORS_MISMATCH");
  if (!isHexOfLength(qc.checkpoint_hash, 32)) return fail("QC_BAD_CHECKPOINT_HASH");
  if (!isHexOfLength(qc.validator_set_root, 32)) return fail("QC_BAD_SET_ROOT");
  if (qc.validator_set_root.toLowerCase() !== ctx.validatorSetRoot.toLowerCase()) {
    return fail("QC_WRONG_VALIDATOR_SET_ROOT");
  }
  if (!Number.isSafeInteger(qc.height) || qc.height < 0) return fail("QC_BAD_HEIGHT");
  if (!Number.isSafeInteger(qc.epoch) || qc.epoch < 0) return fail("QC_BAD_EPOCH");
  if (qc.epoch !== Math.floor(qc.height / EPOCH_BLOCKS)) {
    return fail(`QC_EPOCH_MISMATCH: epoch ${qc.epoch} != floor(${qc.height}/${EPOCH_BLOCKS})`);
  }
  const rootsPresent = qc.roots !== void 0 && qc.roots !== null;
  if (rootsPresent && (typeof qc.roots !== "string" || !isHexOfLength(qc.roots, 32))) {
    return fail("QC_BAD_ROOTS: qc.roots must be 32-byte hex when present");
  }
  const pubkeys = ctx.validatorPubkeys;
  if (!pubkeys || pubkeys.length !== BOOTSTRAP_VALIDATORS) {
    return fail("QC_VALIDATORS_UNCONFIGURED: BOOTSTRAP_VALIDATORS / validator seed secret is not configured");
  }
  if (new Set(pubkeys.map((p) => p.toLowerCase())).size !== BOOTSTRAP_VALIDATORS) {
    return fail("QC_VALIDATORS_DUPLICATE");
  }
  const bm = decodeSignerBitmap(qc.signer_bitmap, BOOTSTRAP_VALIDATORS);
  if (!bm.ok) return fail(`QC_BITMAP_INVALID: ${bm.reason}`);
  if (bm.count < BOOTSTRAP_QUORUM) {
    return fail(`BOOTSTRAP_QUORUM_NOT_MET: ${bm.count}/${required}`, bm.count);
  }
  if (typeof qc.aggregate_sig !== "string" || qc.aggregate_sig.length !== BOOTSTRAP_VALIDATORS * 64 * 2 || !/^[0-9a-fA-F]*$/.test(qc.aggregate_sig)) {
    return fail(
      `QC_BAD_AGGREGATE_SIG: aggregate_sig must be ${BOOTSTRAP_VALIDATORS}\xD764 B hex slots (got ${typeof qc.aggregate_sig === "string" ? qc.aggregate_sig.length / 2 : 0} B)`
    );
  }
  const agg = fromHex(qc.aggregate_sig);
  const digest = qcMessageDigest({
    chainId: ctx.chainId,
    networkId: ctx.networkId,
    genesisHash: ctx.genesisHash,
    epoch: qc.epoch,
    height: qc.height,
    checkpointHash: qc.checkpoint_hash.toLowerCase(),
    validatorSetRoot: qc.validator_set_root.toLowerCase(),
    ...rootsPresent ? { roots: qc.roots.toLowerCase() } : {}
  });
  const bitmapBytes = fromHex(qc.signer_bitmap);
  const seenSig = /* @__PURE__ */ new Set();
  let verifiedCount = 0;
  for (let i = 0; i < BOOTSTRAP_VALIDATORS; i++) {
    const signed = (bitmapBytes[i >> 3] >> (i & 7) & 1) === 1;
    const slot = agg.subarray(i * 64, (i + 1) * 64);
    if (!signed) {
      if (!isZero64(slot)) return fail(`QC_NON_SIGNER_SLOT_NOT_ZERO: validator ${i} is not in the bitmap but has a signature slot`);
      continue;
    }
    const sigHex = toHex(slot);
    if (seenSig.has(sigHex)) return fail(`QC_DUPLICATE_SIGNER: identical signature in two signer slots (index ${i})`);
    seenSig.add(sigHex);
    const ok = await verifyEd25519(fromHex(pubkeys[i]), slot, digest);
    if (!ok) return fail(`QC_SIGNATURE_INVALID: Ed25519 verification failed for validator ${i}`, verifiedCount);
    verifiedCount += 1;
  }
  if (verifiedCount < BOOTSTRAP_QUORUM) {
    return fail(`BOOTSTRAP_QUORUM_NOT_MET: ${verifiedCount}/${required}`, verifiedCount);
  }
  return { ok: true, count: verifiedCount, required };
}
async function buildFinalityQc(p) {
  const epoch = p.epoch ?? Math.floor(p.height / EPOCH_BLOCKS);
  if (p.seeds.length !== BOOTSTRAP_VALIDATORS) {
    throw new LecError("E-1103", `QC_INVALID: ${BOOTSTRAP_VALIDATORS} validator seeds required to build a QC`);
  }
  const roots = p.roots === void 0 || p.roots === null ? void 0 : p.roots.toLowerCase();
  const digest = qcMessageDigest({
    chainId: p.chainId,
    networkId: p.networkId,
    genesisHash: p.genesisHash,
    epoch,
    height: p.height,
    checkpointHash: p.hash.toLowerCase(),
    validatorSetRoot: p.validatorSetRoot.toLowerCase(),
    ...roots !== void 0 ? { roots } : {}
  });
  const slots = [];
  const bitmap = new Uint8Array(Math.ceil(BOOTSTRAP_VALIDATORS / 8));
  for (let i = 0; i < BOOTSTRAP_VALIDATORS; i++) {
    const { key } = await getCachedSigningKey(p.seeds[i]);
    const sig = new Uint8Array(await crypto.subtle.sign({ name: "Ed25519" }, key, digest));
    if (sig.length !== 64) throw new LecError("E-1103", "QC_INVALID: Ed25519 sign produced a non-64-byte signature");
    slots.push(sig);
    bitmap[i >> 3] |= 1 << (i & 7);
  }
  const agg = new Uint8Array(BOOTSTRAP_VALIDATORS * 64);
  slots.forEach((s, i) => agg.set(s, i * 64));
  return {
    phase: "bootstrap_5_7",
    epoch,
    height: p.height,
    checkpoint_hash: p.hash.toLowerCase(),
    validator_set_root: p.validatorSetRoot.toLowerCase(),
    signer_bitmap: toHex(bitmap),
    total_validators: BOOTSTRAP_VALIDATORS,
    aggregate_sig: toHex(agg),
    ...roots !== void 0 ? { roots } : {},
    round: 0
  };
}
function resolveFaucetSeed(env) {
  const explicit = env.FAUCET_SIGNING_KEY?.trim();
  if (explicit) return parseNodeSigningKey(explicit);
  const nodeSeedRaw = env.NODE_SIGNING_KEY?.trim();
  if (nodeSeedRaw) {
    const nodeSeed = parseNodeSigningKey(nodeSeedRaw);
    return sha256(concatBytes4([utf8Encode("LEC_FAUCET_KEY_V1"), nodeSeed]));
  }
  return null;
}
async function resolveFaucetOperatorPubkey(env) {
  const pinned = env.FAUCET_OPERATOR_PUBKEY?.trim();
  if (pinned) {
    if (!isHexOfLength(pinned, 32)) {
      throw new LecError("E-1103", "FAUCET_OPERATOR_PUBKEY must be a 32-byte hex Ed25519 public key");
    }
    return pinned.toLowerCase();
  }
  const seed = resolveFaucetSeed(env);
  if (!seed) return null;
  return (await deriveEd25519PublicKey(seed)).toLowerCase();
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

// src/shielded-v1.ts
var SHIELDED_MAGIC = "LECS1";
var SHIELDED_MAGIC_BYTES = 5;
var SHIELDED_WIRE_VERSION = 1;
var SHIELDED_CIRCUIT_VERSION = 1;
var SHIELDED_CHAIN_ID = 84;
var SHIELDED_DOMAIN_ID = SHIELDED_CHAIN_ID * 65536 + SHIELDED_CIRCUIT_VERSION;
var SHIELDED_SETUP_LABEL = "single-party testnet setup (NOT mainnet MPC ceremony)";
var SHIELDED_PROOF_BYTES = 128;
var SHIELDED_ACTION_PUBLIC_BYTES = 128;
var SHIELDED_HEADER_BYTES = SHIELDED_MAGIC_BYTES + 1 + 1 + 1 + 8;
var SHIELDED_TRAILER_BYTES = 4;
var SHIELDED_MAX_BUNDLE_BYTES = SHIELDED_HEADER_BYTES + SHIELDED_PROOF_BYTES + 8 * SHIELDED_ACTION_PUBLIC_BYTES + SHIELDED_TRAILER_BYTES;
var SHIELDED_KIND_VALUES = [2, 8];
var SHIELDED_PUBLIC_INPUT_COUNTS = { 2: 9, 8: 33 };
var SHIELDED_MAX_ACTION_WEIGHT = 8;
var SHIELDED_MAX_BUNDLES_PER_BLOCK = 2;
var SHIELDED_VK2_PIN = "7fb92c5dcfbf6657d96036c28fd5aee784115a0a827a439d43b601c91a02832f";
var SHIELDED_VK8_PIN = "f558bf1b1341844e48958cc7da1e91013a92e21f63a4ade2e14d13ab3e733f1b";
var DOMAIN_ID_LE32 = frToLe32(BigInt(SHIELDED_DOMAIN_ID));
function hasShieldedMagic(bytes) {
  if (bytes.length < SHIELDED_MAGIC_BYTES) return false;
  for (let i = 0; i < SHIELDED_MAGIC_BYTES; i++) {
    if (bytes[i] !== SHIELDED_MAGIC.charCodeAt(i)) return false;
  }
  return true;
}
function readU64LE3(bytes, off) {
  let v = 0n;
  for (let i = 7; i >= 0; i--) v = v << 8n | BigInt(bytes[off + i]);
  return v;
}
function readU32LE2(bytes, off) {
  return (bytes[off] | bytes[off + 1] << 8 | bytes[off + 2] << 16 | bytes[off + 3] << 24) >>> 0;
}
function parseFieldCanonical(bytes, label) {
  const v = le32ToFrCanonical(bytes);
  if (v === null) {
    throw new LecError(
      "E-1103",
      `SHIELDED_WIRE: ${label} is not a canonical BN254 Fr element (< q required; from_bigint semantics)`
    );
  }
  return v;
}
function parseShieldedBundle(bytes) {
  if (!(bytes instanceof Uint8Array)) throw new LecError("E-1103", "SHIELDED_WIRE: bundle must be bytes");
  if (bytes.length > 32768) {
    throw new LecError("E-1106", `PAYLOAD_TOO_LARGE: shielded bundle ${bytes.length} B exceeds 32768 B`);
  }
  if (bytes.length < SHIELDED_HEADER_BYTES + SHIELDED_PROOF_BYTES + SHIELDED_TRAILER_BYTES) {
    throw new LecError("E-1103", `SHIELDED_WIRE: bundle truncated (${bytes.length} B)`);
  }
  if (!hasShieldedMagic(bytes)) {
    throw new LecError("E-1103", "SHIELDED_WIRE: invalid magic, expected LECS1");
  }
  const wireVersion = bytes[5];
  if (wireVersion !== SHIELDED_WIRE_VERSION) {
    throw new LecError(
      "E-1109",
      `SHIELDED_WIRE_VERSION: wire version ${wireVersion} != supported ${SHIELDED_WIRE_VERSION}`
    );
  }
  const kindRaw = bytes[6];
  if (kindRaw !== 2 && kindRaw !== 8) {
    throw new LecError("E-1103", `SHIELDED_WIRE: unsupported bundle kind ${kindRaw} (expected 2 or 8)`);
  }
  const kind = kindRaw;
  if (bytes[7] !== 0) {
    throw new LecError("E-1103", `SHIELDED_WIRE: reserved flags byte must be 0, got ${bytes[7]}`);
  }
  const expectedLen = SHIELDED_HEADER_BYTES + SHIELDED_PROOF_BYTES + kind * SHIELDED_ACTION_PUBLIC_BYTES + SHIELDED_TRAILER_BYTES;
  if (bytes.length !== expectedLen) {
    throw new LecError(
      "E-1103",
      `SHIELDED_WIRE: bundle length ${bytes.length} B != ${expectedLen} B for kind ${kind}`
    );
  }
  const declared = readU32LE2(bytes, bytes.length - 4);
  if (declared !== bytes.length) {
    throw new LecError("E-1103", `SHIELDED_WIRE: total_len trailer ${declared} != byte length ${bytes.length}`);
  }
  const feeLem = readU64LE3(bytes, 8);
  if (feeLem >= BN254_FR_MODULUS) {
    throw new LecError("E-1103", "SHIELDED_WIRE: fee_lem must be < BN254 Fr modulus");
  }
  const proof = bytes.slice(SHIELDED_HEADER_BYTES, SHIELDED_HEADER_BYTES + SHIELDED_PROOF_BYTES);
  const nInputs = SHIELDED_PUBLIC_INPUT_COUNTS[kind];
  const publicInputs = new Uint8Array(nInputs * 32);
  publicInputs.set(DOMAIN_ID_LE32, 0);
  const actions = [];
  let cursor = SHIELDED_HEADER_BYTES + SHIELDED_PROOF_BYTES;
  for (let i = 0; i < kind; i++) {
    const anchor = bytes.slice(cursor, cursor + 32);
    const nf = bytes.slice(cursor + 32, cursor + 64);
    const cmOut = bytes.slice(cursor + 64, cursor + 96);
    const valueBalance = bytes.slice(cursor + 96, cursor + 128);
    cursor += 128;
    const anchorFr = parseFieldCanonical(anchor, `action[${i}].anchor`);
    const nfFr = parseFieldCanonical(nf, `action[${i}].nf`);
    const cmOutFr = parseFieldCanonical(cmOut, `action[${i}].cm_out`);
    const valueBalanceFr = parseFieldCanonical(valueBalance, `action[${i}].value_balance`);
    const off = (4 * i + 1) * 32;
    publicInputs.set(anchor, off);
    publicInputs.set(nf, off + 32);
    publicInputs.set(cmOut, off + 64);
    publicInputs.set(valueBalance, off + 96);
    actions.push({
      anchor,
      nf,
      cmOut,
      valueBalance,
      anchorFr,
      nfFr,
      cmOutFr,
      valueBalanceFr,
      isDummy: nfFr === 0n
    });
  }
  return {
    raw: bytes,
    wireVersion,
    kind,
    actionWeight: kind,
    feeLem,
    proof,
    actions,
    publicInputs
  };
}
function checkShieldedPolicy(bundle) {
  const nInputs = SHIELDED_PUBLIC_INPUT_COUNTS[bundle.kind];
  if (bundle.publicInputs.length !== nInputs * 32) {
    return { ok: false, code: "NON_CANONICAL", message: `SHIELDED_POLICY: public-input length ${bundle.publicInputs.length} != ${nInputs * 32}` };
  }
  for (let i = 0; i < nInputs; i++) {
    const v = le32ToFrCanonical(bundle.publicInputs.subarray(i * 32, i * 32 + 32));
    if (v === null) {
      return { ok: false, code: "NON_CANONICAL", message: `SHIELDED_POLICY: public input[${i}] is not < BN254 Fr modulus` };
    }
  }
  const domain = le32ToFrCanonical(bundle.publicInputs.subarray(0, 32));
  if (domain !== BigInt(SHIELDED_DOMAIN_ID)) {
    return {
      ok: false,
      code: "DOMAIN_ID",
      message: `SHIELDED_DOMAIN: public input[0] ${String(domain)} != SHIELDED_DOMAIN_ID ${SHIELDED_DOMAIN_ID}`
    };
  }
  const TWO_64 = 1n << 64n;
  let sum = 0n;
  let signedSum = 0n;
  const spendNullifiers = [];
  for (const a of bundle.actions) {
    sum = (sum + a.valueBalanceFr) % BN254_FR_MODULUS;
    const vb = a.valueBalanceFr;
    let signed;
    if (vb === 0n) signed = 0n;
    else if (vb < TWO_64) signed = vb;
    else if (vb > BN254_FR_MODULUS - TWO_64) signed = vb - BN254_FR_MODULUS;
    else {
      return {
        ok: false,
        code: "VALUE_BALANCE",
        message: `SHIELDED_VALUE_BALANCE: value_balance ${vb.toString()} is outside the signed-64 range (H-1)`
      };
    }
    signedSum += signed;
    if (!a.isDummy) spendNullifiers.push(a.nf);
  }
  if (sum !== bundle.feeLem % BN254_FR_MODULUS) {
    return {
      ok: false,
      code: "VALUE_BALANCE",
      message: `SHIELDED_VALUE_BALANCE: \u03A3 value_balance mod q = ${sum.toString()} != fee_lem ${bundle.feeLem.toString()}`
    };
  }
  if (signedSum !== bundle.feeLem) {
    return {
      ok: false,
      code: "VALUE_BALANCE",
      message: `SHIELDED_VALUE_BALANCE: integer \u03A3 value_balance ${signedSum.toString()} != fee_lem ${bundle.feeLem.toString()} (H-1: modular wraparound rejected)`
    };
  }
  return { ok: true, feeLem: bundle.feeLem, sumValueBalanceModQ: sum, spendNullifiers };
}
function pinBytes(hex) {
  if (!/^[0-9a-f]{64}$/.test(hex)) throw new Error(`bad pin ${hex}`);
  const out = new Uint8Array(32);
  for (let i = 0; i < 32; i++) out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return out;
}
function embeddedShieldedKeyMaterial() {
  const vk2 = decodeBase64(SHIELDED_VK2_B64);
  const vk8 = decodeBase64(SHIELDED_VK8_B64);
  if (vk2.length !== SHIELDED_VK2_BYTES_LEN || vk8.length !== SHIELDED_VK8_BYTES_LEN) {
    throw new Error("embedded shielded VK length drift");
  }
  if (toHex(sha256(vk2)) !== SHIELDED_VK2_PIN || SHIELDED_VK2_SHA256 !== SHIELDED_VK2_PIN) {
    throw new Error("embedded vk2_shielded.bin does not match pinned SHA-256");
  }
  if (toHex(sha256(vk8)) !== SHIELDED_VK8_PIN || SHIELDED_VK8_SHA256 !== SHIELDED_VK8_PIN) {
    throw new Error("embedded vk8_shielded.bin does not match pinned SHA-256");
  }
  return [
    { kind: 2, artifact: vk2, pinSha256: SHIELDED_VK2_PIN },
    { kind: 8, artifact: vk8, pinSha256: SHIELDED_VK8_PIN }
  ];
}
var SHIELDED_KEY_SLOT = { 2: 0, 8: 1 };
var ShieldedVerifier = class _ShieldedVerifier {
  constructor(wasm) {
    this.wasm = wasm;
  }
  failed = /* @__PURE__ */ new Map();
  ready = /* @__PURE__ */ new Set();
  static async create(wasmSource) {
    const wasm = await GateWasm.instantiate(wasmSource);
    return new _ShieldedVerifier(wasm);
  }
  get wasmCallCount() {
    return this.wasm.wasmCalls;
  }
  ensureKey(kind) {
    if (this.ready.has(kind)) return true;
    const failed = this.failed.get(kind);
    if (failed) return false;
    try {
      const key = embeddedShieldedKeyMaterial().find((k) => k.kind === kind);
      if (!key) throw new Error(`no embedded shielded VK for kind ${kind}`);
      const nInputs = SHIELDED_PUBLIC_INPUT_COUNTS[kind];
      const code = this.wasm.initKey(
        SHIELDED_KEY_SLOT[kind],
        SHIELDED_CIRCUIT_VERSION,
        nInputs,
        "vk",
        key.artifact,
        pinBytes(key.pinSha256)
      );
      if (code !== GATE_ERROR_CODES.OK) {
        this.failed.set(kind, { code, tag: gateErrorTag(code) });
        return false;
      }
      const count = this.wasm.inputCount(SHIELDED_KEY_SLOT[kind]);
      if (count !== nInputs) {
        this.failed.set(kind, { code: GATE_ERROR_CODES.PublicInputCountMismatch, tag: "PublicInputCountMismatch" });
        return false;
      }
      this.ready.add(kind);
      return true;
    } catch {
      this.failed.set(kind, { code: GATE_ERROR_CODES.BadArgument, tag: "BadArgument" });
      return false;
    }
  }
  initFailure(kind) {
    const f = this.failed.get(kind);
    return new LecError(
      "E-1114",
      `VERIFIER_UNAVAILABLE: shielded gate init failed for kind ${kind}: ${f?.tag ?? "UnknownError"}`
    );
  }
  /**
   * Verify a parsed `LECS1` bundle: policy (domain id, canonical `< q`, value sum)
   * then the real `128 B` BN254 Groth16 proof through the pinned gate.
   */
  verifyBundle(bundle) {
    const policy = checkShieldedPolicy(bundle);
    if (!policy.ok) {
      throw new LecError("E-1103", policy.message);
    }
    return this.verifyRaw(bundle.kind, bundle.proof, bundle.publicInputs);
  }
  /** Raw proof verification against `(1 + 4·K) × 32` canonical LE public inputs. */
  verifyRaw(kind, proof, publicInputs) {
    if (!this.ensureKey(kind)) throw this.initFailure(kind);
    if (proof.length !== SHIELDED_PROOF_BYTES) {
      return { ok: false, code: GATE_ERROR_CODES.InvalidEncoding, tag: "InvalidEncoding" };
    }
    const nInputs = SHIELDED_PUBLIC_INPUT_COUNTS[kind];
    if (publicInputs.length !== nInputs * 32) {
      return { ok: false, code: GATE_ERROR_CODES.MalformedPublicInput, tag: "MalformedPublicInput" };
    }
    const code = this.wasm.verifyRaw(SHIELDED_KEY_SLOT[kind], nInputs, proof, publicInputs);
    return { ok: code === GATE_ERROR_CODES.OK, code, tag: gateErrorTag(code) };
  }
};
function shieldedGateError(result) {
  if (result.code === GATE_ERROR_CODES.NotInitialized || result.code === GATE_ERROR_CODES.BadArgument) {
    return new LecError("E-1114", `VERIFIER_UNAVAILABLE: shielded gate error ${result.tag}`);
  }
  if (result.code === GATE_ERROR_CODES.TooManyPublicInputs || result.code === GATE_ERROR_CODES.PublicInputCountMismatch || result.code === GATE_ERROR_CODES.PvkHashMismatch) {
    return new LecError("E-1109", `SHIELDED_GATE: ${result.tag} (code ${result.code})`);
  }
  return new LecError("E-1103", `PROOF_INVALID: shielded Groth16 gate rejected the proof (${result.tag})`);
}
function shieldedParamsStatic() {
  return {
    ok: true,
    shielded_circuit_version: SHIELDED_CIRCUIT_VERSION,
    shielded_chain_id: SHIELDED_CHAIN_ID,
    shielded_domain_id: SHIELDED_DOMAIN_ID,
    shielded_setup_label: SHIELDED_SETUP_LABEL,
    shielded_wire_magic: SHIELDED_MAGIC,
    shielded_wire_version: SHIELDED_WIRE_VERSION,
    shielded_bundle_kinds: [...SHIELDED_KIND_VALUES],
    shielded_public_inputs: { "2": SHIELDED_PUBLIC_INPUT_COUNTS[2], "8": SHIELDED_PUBLIC_INPUT_COUNTS[8] },
    vk2_shielded_sha256: SHIELDED_VK2_PIN,
    vk8_shielded_sha256: SHIELDED_VK8_PIN,
    empty_root_bn254: EMPTY_ROOT_BN254_HEX,
    empty_roots_vector_sha256: EMPTY_ROOTS_BN254_VECTOR_SHA256,
    poseidon_params_sha256: POSEIDON1_BN254_PARAMS_SHA256,
    value_model: "v1 explicit value_balance public input per action; \u03A3 value_balance mod q == fee_lem"
  };
}

// src/shielded-v2.ts
var SHIELDED_V2_MAGIC = "LECS2";
var SHIELDED_V2_MAGIC_BYTES = 5;
var SHIELDED_V2_WIRE_VERSION = 1;
var SHIELDED_V2_CIRCUIT_VERSION = 2;
var SHIELDED_V2_CHAIN_ID = 84;
var SHIELDED_V2_DOMAIN_ID = SHIELDED_V2_CHAIN_ID * 65536 + SHIELDED_V2_CIRCUIT_VERSION;
var SHIELDED_V2_SETUP_LABEL = "single-party testnet setup (NOT mainnet MPC ceremony)";
var SHIELDED_V2_PROOF_BYTES = 128;
var SHIELDED_V2_ACTION_PUBLIC_BYTES = 128;
var SHIELDED_V2_HEADER_BYTES = 16;
var SHIELDED_V2_EXIT_META_BYTES = 80;
var SHIELDED_V2_TRAILER_BYTES = 4;
var SHIELDED_V2_K2_BYTES = 484;
var SHIELDED_V2_K8_BYTES = 1252;
var SHIELDED_V2_MAX_BUNDLE_BYTES = SHIELDED_V2_K8_BYTES;
var SHIELDED_V2_KIND_VALUES = [2, 8];
var SHIELDED_V2_PUBLIC_INPUT_COUNTS = { 2: 10, 8: 34 };
var EXT_DATA_DOMAIN = "LEC_EXT_DATA_V2";
var EXT_DATA_DOMAIN_BYTES = 15;
var ACTION_KIND_SHIELDED_TRANSFER = 0;
var ACTION_KIND_UNSHIELD = 1;
var EXT_DATA_HASH_BITS = 253;
var EXT_DATA_HASH_MASK = (1n << 253n) - 1n;
var SHIELDED_V2_TAG_DIV = 7;
var SHIELDED_V2_MAX_SUPPLY_LEM = 21000000n * 100000000n;
var LECS2_TXID_DOMAIN = "LECS2_TXID_V1";
var SHIELDED_VK2_V2_PIN = SHIELDED_VK2_V2_SHA256;
var SHIELDED_VK8_V2_PIN = SHIELDED_VK8_V2_SHA256;
var DOMAIN_V2_LE32 = frToLe32(BigInt(SHIELDED_V2_DOMAIN_ID));
function readU64LE4(bytes, off) {
  let v = 0n;
  for (let i = 7; i >= 0; i--) v = v << 8n | BigInt(bytes[off + i]);
  return v;
}
function writeU64LE2(out, off, v) {
  let x = v;
  for (let i = 0; i < 8; i++) {
    out[off + i] = Number(x & 0xffn);
    x >>= 8n;
  }
}
function readU32LE3(bytes, off) {
  return (bytes[off] | bytes[off + 1] << 8 | bytes[off + 2] << 16 | bytes[off + 3] << 24) >>> 0;
}
function u64leBytes(v) {
  const out = new Uint8Array(8);
  writeU64LE2(out, 0, v);
  return out;
}
function leBytesToBigIntUnsigned(bytes) {
  let v = 0n;
  for (let i = bytes.length - 1; i >= 0; i--) v = v << 8n | BigInt(bytes[i]);
  return v;
}
function hasShieldedV2Magic(bytes) {
  if (bytes.length < SHIELDED_V2_MAGIC_BYTES) return false;
  for (let i = 0; i < SHIELDED_V2_MAGIC_BYTES; i++) {
    if (bytes[i] !== SHIELDED_V2_MAGIC.charCodeAt(i)) return false;
  }
  return true;
}
function computeExtDataHashV2(args) {
  const pre = extDataHashPreimageV2(args);
  return leBytesToBigIntUnsigned(sha256(pre)) & EXT_DATA_HASH_MASK;
}
function extDataHashPreimageV2(args) {
  if (args.recipientPkh32.length !== 32) throw new Error("recipient_pkh_32 must be 32 B");
  if (args.actionKind !== ACTION_KIND_UNSHIELD && args.actionKind !== ACTION_KIND_SHIELDED_TRANSFER) {
    throw new Error(`invalid action_kind ${args.actionKind}`);
  }
  const chainId = args.chainId ?? SHIELDED_V2_CHAIN_ID;
  if (!Number.isInteger(chainId) || chainId < 0 || chainId > 255) {
    throw new Error("chain_id must fit in one byte (chain_id_len = 1)");
  }
  if (args.unshieldAmountLem < 0n || args.unshieldAmountLem > 0xffffffffffffffffn) {
    throw new Error("unshield_amount_lem out of u64 range");
  }
  if (args.feeLem < 0n || args.feeLem > 0xffffffffffffffffn) throw new Error("fee_lem out of u64 range");
  if (args.deadlineHeight < 0n || args.deadlineHeight > 0xffffffffffffffffn) {
    throw new Error("deadline_height out of u64 range");
  }
  const out = new Uint8Array(EXT_DATA_DOMAIN_BYTES + 1 + 1 + 1 + 32 + 8 + 8 + 8);
  let o = 0;
  for (let i = 0; i < EXT_DATA_DOMAIN.length; i++) out[o++] = EXT_DATA_DOMAIN.charCodeAt(i);
  out[o++] = 1;
  out[o++] = chainId;
  out[o++] = args.actionKind;
  out.set(args.recipientPkh32, o);
  o += 32;
  out.set(u64leBytes(args.unshieldAmountLem), o);
  o += 8;
  out.set(u64leBytes(args.feeLem), o);
  o += 8;
  out.set(u64leBytes(args.deadlineHeight), o);
  return out;
}
function computeShieldedV2Txid(raw) {
  const domain = new TextEncoder().encode(LECS2_TXID_DOMAIN);
  const buf = new Uint8Array(domain.length + raw.length);
  buf.set(domain, 0);
  buf.set(raw, domain.length);
  return sha256(buf);
}
function parseFieldCanonical2(bytes, label) {
  const v = le32ToFrCanonical(bytes);
  if (v === null) {
    throw new LecError(
      "E-1103",
      `SHIELDED_V2_WIRE: ${label} is not a canonical BN254 Fr element (< q required)`
    );
  }
  return v;
}
function parseShieldedBundleV2(bytes) {
  if (!(bytes instanceof Uint8Array)) throw new LecError("E-1103", "SHIELDED_V2_WIRE: bundle must be bytes");
  if (bytes.length > SHIELDED_V2_MAX_BUNDLE_BYTES) {
    throw new LecError(
      "E-1106",
      `PAYLOAD_TOO_LARGE: LECS2 bundle ${bytes.length} B exceeds ${SHIELDED_V2_MAX_BUNDLE_BYTES} B`
    );
  }
  const minLen = SHIELDED_V2_HEADER_BYTES + SHIELDED_V2_PROOF_BYTES + SHIELDED_V2_EXIT_META_BYTES + SHIELDED_V2_TRAILER_BYTES;
  if (bytes.length < minLen) {
    throw new LecError("E-1103", `SHIELDED_V2_WIRE: bundle truncated (${bytes.length} B < ${minLen} B)`);
  }
  if (!hasShieldedV2Magic(bytes)) {
    throw new LecError("E-1103", "SHIELDED_V2_WIRE: invalid magic, expected LECS2");
  }
  const wireVersion = bytes[5];
  if (wireVersion !== SHIELDED_V2_WIRE_VERSION) {
    throw new LecError(
      "E-1109",
      `SHIELDED_V2_WIRE_VERSION: wire version ${wireVersion} != supported ${SHIELDED_V2_WIRE_VERSION}`
    );
  }
  const kindRaw = bytes[6];
  if (kindRaw !== 2 && kindRaw !== 8) {
    throw new LecError("E-1103", `SHIELDED_V2_WIRE: unsupported bundle kind ${kindRaw} (expected 2 or 8)`);
  }
  const kind = kindRaw;
  if (bytes[7] !== 0) {
    throw new LecError("E-1103", `SHIELDED_V2_WIRE: reserved flags byte must be 0, got ${bytes[7]}`);
  }
  const expectedLen = SHIELDED_V2_HEADER_BYTES + SHIELDED_V2_PROOF_BYTES + kind * SHIELDED_V2_ACTION_PUBLIC_BYTES + SHIELDED_V2_EXIT_META_BYTES + SHIELDED_V2_TRAILER_BYTES;
  if (bytes.length !== expectedLen) {
    throw new LecError(
      "E-1103",
      `SHIELDED_V2_WIRE: bundle length ${bytes.length} B != ${expectedLen} B for kind ${kind}`
    );
  }
  const declared = readU32LE3(bytes, bytes.length - 4);
  if (declared !== bytes.length) {
    throw new LecError("E-1103", `SHIELDED_V2_WIRE: total_len trailer ${declared} != byte length ${bytes.length}`);
  }
  const feeLem = readU64LE4(bytes, 8);
  const proof = bytes.slice(SHIELDED_V2_HEADER_BYTES, SHIELDED_V2_HEADER_BYTES + SHIELDED_V2_PROOF_BYTES);
  const nInputs = SHIELDED_V2_PUBLIC_INPUT_COUNTS[kind];
  const publicInputs = new Uint8Array(nInputs * 32);
  publicInputs.set(DOMAIN_V2_LE32, 0);
  const actions = [];
  const spendNullifiers = [];
  let cursor = SHIELDED_V2_HEADER_BYTES + SHIELDED_V2_PROOF_BYTES;
  for (let i = 0; i < kind; i++) {
    const anchor = bytes.slice(cursor, cursor + 32);
    const nf = bytes.slice(cursor + 32, cursor + 64);
    const cmOut = bytes.slice(cursor + 64, cursor + 96);
    const valueBalance = bytes.slice(cursor + 96, cursor + 128);
    cursor += 128;
    const anchorFr = parseFieldCanonical2(anchor, `action[${i}].anchor`);
    const nfFr = parseFieldCanonical2(nf, `action[${i}].nf`);
    const cmOutFr = parseFieldCanonical2(cmOut, `action[${i}].cm_out`);
    const valueBalanceFr = parseFieldCanonical2(valueBalance, `action[${i}].value_balance`);
    const off = (4 * i + 1) * 32;
    publicInputs.set(anchor, off);
    publicInputs.set(nf, off + 32);
    publicInputs.set(cmOut, off + 64);
    publicInputs.set(valueBalance, off + 96);
    const isDummy = nfFr === 0n;
    actions.push({
      anchor,
      nf,
      cmOut,
      valueBalance,
      anchorFr,
      nfFr,
      cmOutFr,
      valueBalanceFr,
      isDummy
    });
    if (!isDummy) spendNullifiers.push(nf);
  }
  const extDataHashBytes = bytes.slice(cursor, cursor + 32);
  cursor += 32;
  if ((extDataHashBytes[31] & 224) !== 0) {
    throw new LecError(
      "E-1103",
      "SHIELDED_V2_WIRE: NON_CANONICAL ext_data_hash must be < 2^253 (top 3 bits of byte 31 zero)"
    );
  }
  const extDataHashFr = parseFieldCanonical2(extDataHashBytes, "ext_data_hash");
  publicInputs.set(extDataHashBytes, (4 * kind + 1) * 32);
  const recipientPkh32 = bytes.slice(cursor, cursor + 32);
  cursor += 32;
  const unshieldAmountLem = readU64LE4(bytes, cursor);
  cursor += 8;
  const deadlineHeight = readU64LE4(bytes, cursor);
  const actionKind = unshieldAmountLem > 0n ? ACTION_KIND_UNSHIELD : ACTION_KIND_SHIELDED_TRANSFER;
  return {
    version: 2,
    raw: bytes,
    wireVersion,
    kind,
    actionWeight: kind,
    feeLem,
    proof,
    actions,
    extDataHashFr,
    extDataHashBytes,
    recipientPkh32,
    unshieldAmountLem,
    deadlineHeight,
    actionKind,
    publicInputs,
    spendNullifiers
  };
}
function valueBalanceSigned64(v) {
  const TWO_64 = 1n << 64n;
  if (v === 0n) return 0n;
  if (v < TWO_64) return v;
  if (v > BN254_FR_MODULUS - TWO_64) return v - BN254_FR_MODULUS;
  return null;
}
function checkShieldedV2Policy(bundle) {
  const nInputs = SHIELDED_V2_PUBLIC_INPUT_COUNTS[bundle.kind];
  if (bundle.publicInputs.length !== nInputs * 32) {
    return {
      ok: false,
      code: "NON_CANONICAL",
      message: `SHIELDED_V2_POLICY: public-input length ${bundle.publicInputs.length} != ${nInputs * 32}`
    };
  }
  for (let i = 0; i < nInputs; i++) {
    if (le32ToFrCanonical(bundle.publicInputs.subarray(i * 32, i * 32 + 32)) === null) {
      return {
        ok: false,
        code: "NON_CANONICAL",
        message: `SHIELDED_V2_POLICY: public input[${i}] is not < BN254 Fr modulus`
      };
    }
  }
  const domain = le32ToFrCanonical(bundle.publicInputs.subarray(0, 32));
  if (domain !== BigInt(SHIELDED_V2_DOMAIN_ID)) {
    return {
      ok: false,
      code: "DOMAIN_ID",
      message: `SHIELDED_V2_DOMAIN: public input[0] ${String(domain)} != SHIELDED_V2_DOMAIN_ID ${SHIELDED_V2_DOMAIN_ID}`
    };
  }
  if ((bundle.extDataHashBytes[31] & 224) !== 0 || bundle.extDataHashFr >= 1n << 253n) {
    return {
      ok: false,
      code: "NON_CANONICAL",
      message: "SHIELDED_V2_POLICY: NON_CANONICAL ext_data_hash must be < 2^253"
    };
  }
  let signedSum = 0n;
  for (let i = 0; i < bundle.actions.length; i++) {
    const vb = bundle.actions[i].valueBalanceFr;
    const signed = valueBalanceSigned64(vb);
    if (signed === null) {
      return {
        ok: false,
        code: "VALUE_BALANCE",
        message: `SHIELDED_V2_VALUE_BALANCE: action[${i}].value_balance ${vb.toString()} does not fit in signed 64 bits (H-1)`
      };
    }
    signedSum += signed;
  }
  if (signedSum !== bundle.unshieldAmountLem) {
    return {
      ok: false,
      code: "VALUE_BALANCE",
      message: `SHIELDED_V2_VALUE_BALANCE: \u03A3 value_balance (signed) = ${signedSum.toString()} != unshield_amount_lem ${bundle.unshieldAmountLem.toString()}`
    };
  }
  if (bundle.feeLem !== 0n) {
    return {
      ok: false,
      code: "FEE_NONZERO",
      message: `SHIELDED_V2_FEE_NONZERO: testnet LECS2 fee_lem must be 0, got ${bundle.feeLem.toString()}`
    };
  }
  const pkh = bundle.recipientPkh32;
  if (bundle.unshieldAmountLem === 0n) {
    let anyPkh = false;
    for (let i = 0; i < 32; i++) if (pkh[i] !== 0) anyPkh = true;
    if (anyPkh || bundle.feeLem !== 0n || bundle.deadlineHeight !== 0n) {
      return {
        ok: false,
        code: "RECIPIENT_INVALID",
        message: "SHIELDED_V2_RECIPIENT_INVALID: z\u2192z bundle requires recipient_pkh_32 = 0^32, fee = 0, deadline = 0"
      };
    }
  } else {
    for (let i = 20; i < 32; i++) {
      if (pkh[i] !== 0) {
        return {
          ok: false,
          code: "RECIPIENT_INVALID",
          message: "SHIELDED_V2_RECIPIENT_INVALID: recipient_pkh_32[20..32] must be 0^12"
        };
      }
    }
    let anyAccount = false;
    for (let i = 0; i < 20; i++) if (pkh[i] !== 0) anyAccount = true;
    if (!anyAccount) {
      return {
        ok: false,
        code: "RECIPIENT_INVALID",
        message: "SHIELDED_V2_RECIPIENT_INVALID: recipient_pkh_32[0..20] must be non-zero"
      };
    }
    if (bundle.feeLem > bundle.unshieldAmountLem || bundle.unshieldAmountLem - bundle.feeLem < 1n) {
      return {
        ok: false,
        code: "VALUE_BALANCE",
        message: "SHIELDED_V2_VALUE_BALANCE: fee must be \u2264 amount and payout (amount \u2212 fee) \u2265 1"
      };
    }
    if (bundle.unshieldAmountLem > SHIELDED_V2_MAX_SUPPLY_LEM) {
      return {
        ok: false,
        code: "VALUE_BALANCE",
        message: "SHIELDED_V2_VALUE_BALANCE: unshield_amount_lem exceeds MAX_SUPPLY_LEM"
      };
    }
  }
  const expectedExt = computeExtDataHashV2({
    actionKind: bundle.actionKind,
    recipientPkh32: pkh,
    unshieldAmountLem: bundle.unshieldAmountLem,
    feeLem: bundle.feeLem,
    deadlineHeight: bundle.deadlineHeight
  });
  if (bundle.extDataHashFr !== expectedExt) {
    return {
      ok: false,
      code: "EXT_DATA_MISMATCH",
      message: 'SHIELDED_V2_EXT_DATA_MISMATCH: wire ext_data_hash != recomputed SHA-256("LEC_EXT_DATA_V2" \u2016 fields) & (2^253\u22121)'
    };
  }
  const payoutLem = bundle.unshieldAmountLem - bundle.feeLem;
  return {
    ok: true,
    actionKind: bundle.actionKind,
    spendNullifiers: bundle.spendNullifiers,
    unshieldAmountLem: bundle.unshieldAmountLem,
    payoutLem
  };
}
function isShieldedV2DeadlineExpired(bundle, currentHeight) {
  if (bundle.deadlineHeight === 0n) return false;
  return BigInt(currentHeight) > bundle.deadlineHeight;
}
var GATE_V2_ABI_VERSION = 1;
var GATE_V2_POLICY_ERROR_CODES = {
  DomainId: -20,
  ExtDataMismatch: -21,
  ValueBalance: -22,
  FeeNonzero: -23,
  RecipientInvalid: -24,
  NonCanonical: -25,
  WitnessInvalid: -26
};
function gateV2ErrorTag(code) {
  for (const [name, value] of Object.entries(GATE_ERROR_CODES)) {
    if (value === code) return name;
  }
  for (const [name, value] of Object.entries(GATE_V2_POLICY_ERROR_CODES)) {
    if (value === code) return name;
  }
  return "UnknownError";
}
var ShieldedV2Verifier = class _ShieldedV2Verifier {
  constructor(exports) {
    this.exports = exports;
  }
  /** Count of `verify_lecs2` wasm invocations (gate-order adversarial tests). */
  wasmVerifyCalls = 0;
  static async create(source) {
    let mod;
    if (typeof WebAssembly.Module === "function" && source instanceof WebAssembly.Module) {
      mod = source;
    } else if (source instanceof Uint8Array) {
      mod = await WebAssembly.compile(source);
    } else if (source instanceof ArrayBuffer) {
      mod = await WebAssembly.compile(source);
    } else {
      throw new Error("lec-groth16-gate-v2 wasm: unsupported source");
    }
    if (WebAssembly.Module.imports(mod).length !== 0) {
      throw new Error("lec-groth16-gate-v2 wasm: expected zero imports");
    }
    const instance = await WebAssembly.instantiate(mod, {});
    const ex = instance.exports;
    if (!(ex.memory instanceof WebAssembly.Memory)) {
      throw new Error("lec-groth16-gate-v2 wasm: missing exported memory");
    }
    for (const fn of [
      "lec_gate_v2_abi_version",
      "lec_gate_v2_alloc",
      "lec_gate_v2_ptr",
      "verify_lecs2",
      "lec_gate_v2_input_count"
    ]) {
      if (typeof ex[fn] !== "function") {
        throw new Error(`lec-groth16-gate-v2 wasm: missing export ${fn}`);
      }
    }
    if (ex.lec_gate_v2_abi_version() !== GATE_V2_ABI_VERSION) {
      throw new Error(
        `lec-groth16-gate-v2 wasm: ABI ${ex.lec_gate_v2_abi_version()} != ${GATE_V2_ABI_VERSION}`
      );
    }
    return new _ShieldedV2Verifier(ex);
  }
  /** Expected public-input count of the pinned v2 circuit for `kind` (10 / 34). */
  inputCount(kind) {
    return this.exports.lec_gate_v2_input_count(kind);
  }
  /**
   * Verify a parsed `LECS2` bundle: policy (domain, signed-64 H-1, exit rules,
   * testnet fee, canonical ext_data_hash recompute) then the real 128 B BN254
   * Groth16 proof through the pinned gate-v2 wasm.
   */
  verifyBundle(bundle) {
    const policy = checkShieldedV2Policy(bundle);
    if (!policy.ok) {
      throw new LecError("E-1103", policy.message);
    }
    return this.verifyRaw(bundle.raw);
  }
  /** Raw `verify_lecs2(len)` on the exact bundle bytes (parse + policy + pairing). */
  verifyRaw(raw) {
    if (raw.length === 0 || raw.length > SHIELDED_V2_MAX_BUNDLE_BYTES) {
      return { ok: false, code: GATE_ERROR_CODES.BadArgument, tag: "BadArgument" };
    }
    this.wasmVerifyCalls += 1;
    const ptr = this.exports.lec_gate_v2_alloc(raw.length) >>> 0;
    if (ptr === 0) {
      return { ok: false, code: GATE_ERROR_CODES.BadArgument, tag: "BadArgument" };
    }
    new Uint8Array(this.exports.memory.buffer, ptr, raw.length).set(raw);
    const code = this.exports.verify_lecs2(raw.length);
    return { ok: code === 0, code, tag: gateV2ErrorTag(code) };
  }
};
function shieldedV2GateError(result) {
  if (result.code === GATE_ERROR_CODES.NotInitialized || result.code === GATE_ERROR_CODES.BadArgument) {
    return new LecError("E-1114", `VERIFIER_UNAVAILABLE: gate-v2 error ${result.tag}`);
  }
  if (result.code === GATE_ERROR_CODES.TooManyPublicInputs || result.code === GATE_ERROR_CODES.PublicInputCountMismatch || result.code === GATE_ERROR_CODES.PvkHashMismatch) {
    return new LecError("E-1109", `SHIELDED_V2_GATE: ${result.tag} (code ${result.code})`);
  }
  if (result.code === GATE_V2_POLICY_ERROR_CODES.ExtDataMismatch) {
    return new LecError("E-1103", "SHIELDED_V2_EXT_DATA_MISMATCH: ext_data_hash does not bind these exit fields");
  }
  if (result.code === GATE_V2_POLICY_ERROR_CODES.FeeNonzero || result.code === GATE_V2_POLICY_ERROR_CODES.ValueBalance || result.code === GATE_V2_POLICY_ERROR_CODES.RecipientInvalid || result.code === GATE_V2_POLICY_ERROR_CODES.DomainId || result.code === GATE_V2_POLICY_ERROR_CODES.NonCanonical || result.code === GATE_V2_POLICY_ERROR_CODES.WitnessInvalid) {
    return new LecError("E-1103", `SHIELDED_V2_POLICY: gate-v2 rejected (${result.tag}, code ${result.code})`);
  }
  return new LecError("E-1103", `PROOF_INVALID: gate-v2 rejected the LECS2 proof (${result.tag})`);
}
function shieldedV2ParamsStatic() {
  return {
    circuit_version_v2: SHIELDED_V2_CIRCUIT_VERSION,
    vk2_v2_sha256: SHIELDED_VK2_V2_PIN,
    vk8_v2_sha256: SHIELDED_VK8_V2_PIN,
    unshield_v2_enabled: true,
    shielded_v2_circuit_version: SHIELDED_V2_CIRCUIT_VERSION,
    shielded_v2_chain_id: SHIELDED_V2_CHAIN_ID,
    shielded_v2_domain_id: SHIELDED_V2_DOMAIN_ID,
    shielded_v2_setup_label: SHIELDED_V2_SETUP_LABEL,
    shielded_v2_wire_magic: SHIELDED_V2_MAGIC,
    shielded_v2_wire_version: SHIELDED_V2_WIRE_VERSION,
    shielded_v2_bundle_kinds: [...SHIELDED_V2_KIND_VALUES],
    shielded_v2_public_inputs: {
      "2": SHIELDED_V2_PUBLIC_INPUT_COUNTS[2],
      "8": SHIELDED_V2_PUBLIC_INPUT_COUNTS[8]
    },
    shielded_v2_media: { unshield: "application/lecunshield2", transfer: "application/lecs2" },
    shielded_v2_bundle_bytes: { "2": SHIELDED_V2_K2_BYTES, "8": SHIELDED_V2_K8_BYTES },
    ext_data_hash_domain: EXT_DATA_DOMAIN,
    ext_data_hash_bits: EXT_DATA_HASH_BITS,
    poseidon_tag_div: SHIELDED_V2_TAG_DIV
  };
}

// src/shielded-mint.ts
var SHIELDED_MINT_DOMAIN = "LEC_SHIELDED_MINT_V1";
var SHIELDED_FAUCET_DRIP_LEM = 1000000000n;
var SHIELDED_MINT_RECORD_BYTES = 144;
var SHIELDED_MAX_MINTS_PER_BLOCK = 4;
var SHIELDED_MAX_MINTS_WIRE = 8;
var MAX_SHIELDED_FAUCET_BODY_BYTES = 256;
var MAX_SHIELDED_PENDING_MINTS = 256;
var SHIELDED_PENDING_UNSIGNED_TTL_SECONDS = 600;
var SHIELDED_LEAVES_DEFAULT_LIMIT = 128;
var SHIELDED_LEAVES_MAX_LIMIT = 512;
var SHIELDED_MINT_LABEL = "Public Mint \u2192 Private Spend (testnet only)";
function readU64LE5(bytes, off) {
  let v = 0n;
  for (let i = 7; i >= 0; i--) v = v << 8n | BigInt(bytes[off + i]);
  return v;
}
function writeU64LE3(out, off, v) {
  let x = v;
  for (let i = 0; i < 8; i++) {
    out[off + i] = Number(x & 0xffn);
    x >>= 8n;
  }
}
function concatParts(parts) {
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
function parseShieldedMintRecord(bytes) {
  if (!(bytes instanceof Uint8Array) || bytes.length !== SHIELDED_MINT_RECORD_BYTES) {
    throw new LecError(
      "E-1103",
      `SHIELDED_MINT: record must be exactly ${SHIELDED_MINT_RECORD_BYTES} B, got ${bytes instanceof Uint8Array ? bytes.length : typeof bytes}`
    );
  }
  const cm = bytes.slice(0, 32);
  const cmFr = le32ToFrCanonical(cm);
  if (cmFr === null || cmFr === 0n) {
    throw new LecError("E-1103", "SHIELDED_MINT: cm must be a non-zero canonical BN254 Fr element (< q)");
  }
  const valueLem = readU64LE5(bytes, 32);
  if (valueLem !== SHIELDED_FAUCET_DRIP_LEM) {
    throw new LecError(
      "E-1103",
      `SHIELDED_MINT_VALUE_INVALID: record value_lem ${valueLem.toString()} != fixed drip ${SHIELDED_FAUCET_DRIP_LEM.toString()}`
    );
  }
  const nonce = readU64LE5(bytes, 40);
  if (nonce === 0n) {
    throw new LecError("E-1103", "SHIELDED_MINT: nonce must be > 0");
  }
  const faucetPk = bytes.slice(48, 80);
  const sig = bytes.slice(80, 144);
  return {
    raw: bytes,
    cm,
    cmHex: toHex(cm),
    cmFr,
    valueLem,
    nonce,
    faucetPk,
    faucetPkHex: toHex(faucetPk),
    sig
  };
}
function encodeShieldedMintRecord(fields) {
  const { cm, valueLem, nonce, faucetPk, sig } = fields;
  if (!(cm instanceof Uint8Array) || cm.length !== 32) throw new Error("shielded mint: cm must be 32 B");
  if (!(faucetPk instanceof Uint8Array) || faucetPk.length !== 32) throw new Error("shielded mint: faucet_pk must be 32 B");
  if (!(sig instanceof Uint8Array) || sig.length !== 64) throw new Error("shielded mint: sig must be 64 B");
  if (valueLem !== SHIELDED_FAUCET_DRIP_LEM) throw new Error("shielded mint: value_lem must equal the fixed drip");
  if (nonce <= 0n || nonce > (1n << 64n) - 1n) throw new Error("shielded mint: nonce outside u64 / zero");
  const cmFr = le32ToFrCanonical(cm);
  if (cmFr === null || cmFr === 0n) throw new Error("shielded mint: cm is not a non-zero canonical Fr");
  const out = new Uint8Array(SHIELDED_MINT_RECORD_BYTES);
  out.set(cm, 0);
  writeU64LE3(out, 32, valueLem);
  writeU64LE3(out, 40, nonce);
  out.set(faucetPk, 48);
  out.set(sig, 80);
  return out;
}
function shieldedMintDigest(input) {
  const { chainId, networkId, genesisHashHex, cm, valueLem, nonce } = input;
  if (typeof chainId !== "string" || chainId.length === 0) throw new Error("shielded mint digest: chainId required");
  if (!Number.isInteger(networkId) || networkId < 0 || networkId > 255) {
    throw new Error("shielded mint digest: networkId must be u8");
  }
  if (!/^[0-9a-f]{64}$/i.test(genesisHashHex)) throw new Error("shielded mint digest: genesis hash must be 32-byte hex");
  if (!(cm instanceof Uint8Array) || cm.length !== 32) throw new Error("shielded mint digest: cm must be 32 B");
  if (valueLem < 0n || valueLem > (1n << 64n) - 1n) throw new Error("shielded mint digest: value out of u64");
  if (nonce <= 0n || nonce > (1n << 64n) - 1n) throw new Error("shielded mint digest: nonce out of u64 / zero");
  const genesis = new Uint8Array(32);
  for (let i = 0; i < 32; i++) genesis[i] = parseInt(genesisHashHex.slice(i * 2, i * 2 + 2), 16);
  const valueLe = new Uint8Array(8);
  writeU64LE3(valueLe, 0, valueLem);
  const nonceLe = new Uint8Array(8);
  writeU64LE3(nonceLe, 0, nonce);
  return sha256(
    concatParts([
      utf8Encode(SHIELDED_MINT_DOMAIN),
      utf8Encode(chainId),
      Uint8Array.of(networkId),
      genesis,
      cm,
      valueLe,
      nonceLe
    ])
  );
}
async function verifyShieldedMintRecord(record, ctx) {
  const pinned = ctx.faucetOperatorPubkeyHex?.toLowerCase() ?? null;
  if (!pinned || !/^[0-9a-f]{64}$/.test(pinned)) {
    return { ok: false, reason: "faucet operator public key is not configured" };
  }
  if (record.faucetPkHex !== pinned) {
    return { ok: false, reason: "faucet_pk does not match the pinned operator key" };
  }
  let digest;
  try {
    digest = shieldedMintDigest({
      chainId: ctx.chainId,
      networkId: ctx.networkId,
      genesisHashHex: ctx.genesisHashHex,
      cm: record.cm,
      valueLem: record.valueLem,
      nonce: record.nonce
    });
  } catch (err) {
    return { ok: false, reason: err instanceof Error ? err.message : String(err) };
  }
  const ok = await verifyEd25519(record.faucetPk, record.sig, digest);
  return ok ? { ok: true } : { ok: false, reason: "Ed25519 signature invalid" };
}
function shieldedMintTxid(recordBytes) {
  return sha256(concatParts([utf8Encode("LECSM1_TXID_V1"), recordBytes]));
}
function parseShieldedMintBody(raw) {
  if (raw === null || typeof raw !== "object" || Array.isArray(raw)) {
    throw new LecError("E-1103", 'INVALID_BODY: body must be a JSON object {"cm_hex":"<64 hex>"}');
  }
  const keys = Object.keys(raw);
  if (keys.length !== 1 || keys[0] !== "cm_hex") {
    throw new LecError("E-1103", 'INVALID_BODY: body must be exactly {"cm_hex":"<64 hex>"} with no extra fields');
  }
  const value = raw.cm_hex;
  if (typeof value !== "string" || !/^[0-9a-fA-F]{64}$/.test(value)) {
    throw new LecError("E-1103", "INVALID_CM: cm_hex must be 64 hex characters (32-byte little-endian BN254 Fr)");
  }
  const hex = value.toLowerCase();
  const cm = new Uint8Array(32);
  for (let i = 0; i < 32; i++) cm[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  const cmFr = le32ToFrCanonical(cm);
  if (cmFr === null) {
    throw new LecError("E-1103", `INVALID_CM: cm is not a canonical BN254 Fr element (< q = ${BN254_FR_MODULUS.toString().slice(0, 12)}\u2026)`);
  }
  if (cmFr === 0n) {
    throw new LecError("E-1103", "INVALID_CM: cm must not be zero");
  }
  return { cmHex: hex, cm, cmFr };
}

// src/shielded-v3.ts
var SHIELDED_V3_CIRCUIT_VERSION = 3;
var SHIELDED_V3_CHAIN_ID = 84;
var SHIELDED_V3_DOMAIN_ID = SHIELDED_V3_CHAIN_ID * 65536 + 3;
var SHIELDED_V3_MINT_DOMAIN_ID = SHIELDED_V3_CHAIN_ID * 65536 + 4;
var SHIELDED_V3_WIRE_VERSION = 1;
var SHIELDED_V3_BUNDLE_KIND = 2;
var SHIELDED_V3_SETUP_LABEL = "single-party testnet setup (NOT mainnet MPC ceremony)";
var LECS3_MAGIC = "LECS3";
var LECM3_MAGIC = "LECM3";
var LECMA1_MAGIC = "LECMA1";
var LECS3_K2_BYTES = 420;
var LECM3_BYTES = 388;
var LECS3_MAX_BUNDLE_BYTES = 512;
var LECM3_MAX_BUNDLE_BYTES = 512;
var LECMA1_MAX_BYTES = 4096;
var LECMA1_EMBEDDED_MINT_BYTES = 264;
var LECS3_MEDIA_TYPE = "application/lecs3";
var LECM3_MEDIA_TYPE = "application/lecm3";
var LECM3_MEDIA_TYPE_ALIAS = "application/lecmint3";
var LECMA1_MEDIA_TYPE = "application/lecma1";
var VK2_V3_SHA256 = "03d137e3d88bc53eab026e46530b69a521b3db2cc5fa91023a2da6e17e7bf315";
var VK_MINT_V3_SHA256 = "66cb9bee914c71a6c1188e8928393caedcc2c543648039d12541c614cd20b30f";
var GATE_V3_WASM_SHA256 = "bc2ccad1e7b618e8b45042eaa445b994408ac986b4fc0b55bc180b5faf474149";
var FEE_BURN_LEM = 500000000n;
var SHIELDED_FAUCET_DRIP_LEM2 = 1000000000n;
var LECS3_MAX_SUPPLY_LEM = 21000000n * 100000000n;
var MAX_MASP_ASSETS = MAX_ASSETS;
var MAX_MASP_PROOFS_PER_BLOCK2 = 2;
var MAX_MASP_ITEM_BYTES = LECMA1_MAX_BYTES;
var ACTION_KIND_TRANSFER = 0;
var ACTION_KIND_BURN = 1;
var EXT_DATA_DOMAIN_V3 = "LEC_EXT_DATA_V3";
var FEE_BURN_DOMAIN_V3 = "LEC_MASP_FEE_V3";
var MINT_DOMAIN_V3 = "LEC_MINT_V3";
var FAUCET_VOUCHER_DOMAIN_V3 = "LEC_FAUCET_VOUCHER_V3";
var FAUCET_VOUCHER_SIGN_DOMAIN_V3 = "LEC_FAUCET_VOUCHER_SIGN_V3\0";
var EXT_DATA_HASH_MASK2 = (1n << 253n) - 1n;
var LECS3_TXID_DOMAIN = "LECS3_TXID_V1";
var LECM3_TXID_DOMAIN = "LECM3_TXID_V1";
var LECMA1_TXID_DOMAIN = "LEC_MASP_TXID_V1\0";
var POSEIDON_TAG_CM_V3 = 17;
var POSEIDON_TAG_ASSET_V3 = 18;
var POSEIDON_TAG_LP_V3 = 19;
var POSEIDON_TAG_POS_V3 = 20;
var LECMA1_VERSION = 1;
var LECMA1_OP_CREATE_ASSET = 1;
var LECMA1_OP_MINT = 2;
var LECMA1_OP_RENOUNCE_MINT = 3;
var LECMA1_OP_TRANSFER_OWNER = 4;
var LECMA1_OP_DOMAIN = {
  [LECMA1_OP_CREATE_ASSET]: "LEC_MASP_CREATE_V3\0",
  [LECMA1_OP_MINT]: "LEC_MASP_MINT_V3\0",
  [LECMA1_OP_RENOUNCE_MINT]: "LEC_MASP_RENOUNCE_V3\0",
  [LECMA1_OP_TRANSFER_OWNER]: "LEC_MASP_OWNER_V3\0"
};
var LECMA1_OP_NAMES = {
  [LECMA1_OP_CREATE_ASSET]: "CREATE_ASSET",
  [LECMA1_OP_MINT]: "MINT",
  [LECMA1_OP_RENOUNCE_MINT]: "RENOUNCE_MINT",
  [LECMA1_OP_TRANSFER_OWNER]: "TRANSFER_OWNER"
};
var EXT_TRANSFER_NULL_HEX = "a2ea8d746addc4f8d5c9223f58db927952466f0b873a2059ff961b42b8114714";
function readU64LE6(bytes, off) {
  let v = 0n;
  for (let i = 7; i >= 0; i--) v = v << 8n | BigInt(bytes[off + i]);
  return v;
}
function writeU64LE4(out, off, v) {
  let x = v;
  for (let i = 0; i < 8; i++) {
    out[off + i] = Number(x & 0xffn);
    x >>= 8n;
  }
}
function readU32LE4(bytes, off) {
  return (bytes[off] | bytes[off + 1] << 8 | bytes[off + 2] << 16 | bytes[off + 3] << 24) >>> 0;
}
function readU16LE2(bytes, off) {
  return bytes[off] | bytes[off + 1] << 8;
}
function u64leBytes2(v) {
  const out = new Uint8Array(8);
  writeU64LE4(out, 0, v);
  return out;
}
function leBytesToBigIntUnsigned2(bytes) {
  let v = 0n;
  for (let i = bytes.length - 1; i >= 0; i--) v = v << 8n | BigInt(bytes[i]);
  return v;
}
function concat(parts) {
  let n = 0;
  for (const p of parts) n += p.length;
  const out = new Uint8Array(n);
  let o = 0;
  for (const p of parts) {
    out.set(p, o);
    o += p.length;
  }
  return out;
}
function ascii(s) {
  const out = new Uint8Array(s.length);
  for (let i = 0; i < s.length; i++) out[i] = s.charCodeAt(i) & 255;
  return out;
}
function hasMagic(bytes, magic) {
  if (bytes.length < magic.length) return false;
  for (let i = 0; i < magic.length; i++) if (bytes[i] !== magic.charCodeAt(i)) return false;
  return true;
}
function hasLecs3Magic(bytes) {
  return hasMagic(bytes, LECS3_MAGIC);
}
function hasLecm3Magic(bytes) {
  return hasMagic(bytes, LECM3_MAGIC);
}
function hasLecma1Magic(bytes) {
  return hasMagic(bytes, LECMA1_MAGIC);
}
function isZero322(b) {
  for (let i = 0; i < 32; i++) if (b[i] !== 0) return false;
  return true;
}
function parseCanonicalFr(bytes, label) {
  const v = le32ToFrCanonical(bytes);
  if (v === null) {
    throw new LecError("E-1103", `MASP_V3_WIRE: ${label} is not a canonical BN254 Fr element (< q required)`);
  }
  return v;
}
function extDataPreimageV3(args) {
  if (args.assetId.length !== 32) throw new Error("asset_id must be 32 B");
  const fee = args.feeLem ?? 0n;
  for (const v of [args.poolOut, fee, args.deadlineHeight]) {
    if (v < 0n || v > 0xffffffffffffffffn) throw new Error("u64 out of range");
  }
  const out = new Uint8Array(15 + 3 + 32 + 8 + 8 + 8);
  out.set(ascii(EXT_DATA_DOMAIN_V3), 0);
  out[15] = 1;
  out[16] = SHIELDED_V3_CHAIN_ID;
  out[17] = args.actionKind & 255;
  out.set(args.assetId, 18);
  out.set(u64leBytes2(args.poolOut), 50);
  out.set(u64leBytes2(fee), 58);
  out.set(u64leBytes2(args.deadlineHeight), 66);
  return out;
}
function computeExtDataHashV3(args) {
  return leBytesToBigIntUnsigned2(sha256(extDataPreimageV3(args))) & EXT_DATA_HASH_MASK2;
}
function extHashTransferNullV3() {
  return computeExtDataHashV3({
    actionKind: ACTION_KIND_TRANSFER,
    assetId: new Uint8Array(32),
    poolOut: 0n,
    deadlineHeight: 0n
  });
}
function computeBurnExtHashV3(assetId, poolOut, deadlineHeight) {
  return computeExtDataHashV3({
    actionKind: ACTION_KIND_BURN,
    assetId,
    poolOut,
    deadlineHeight
  });
}
function feeExtPreimageV3(createDigest, assetId, iconSha256) {
  if (createDigest.length !== 32 || assetId.length !== 32 || iconSha256.length !== 32) {
    throw new Error("feeExt inputs must be 32 B");
  }
  return concat([ascii(FEE_BURN_DOMAIN_V3), createDigest, assetId, iconSha256]);
}
function computeFeeExtV3(createDigest, assetId, iconSha256) {
  return leBytesToBigIntUnsigned2(sha256(feeExtPreimageV3(createDigest, assetId, iconSha256))) & EXT_DATA_HASH_MASK2;
}
function mintExtPreimageV3(genesisHash, authDigest, assetId, poolIn) {
  if (genesisHash.length !== 32 || authDigest.length !== 32 || assetId.length !== 32) {
    throw new Error("ext_mint inputs must be 32 B");
  }
  return concat([
    ascii(MINT_DOMAIN_V3),
    Uint8Array.of(1, SHIELDED_V3_CHAIN_ID, SHIELDED_V3_CHAIN_ID),
    genesisHash,
    authDigest,
    assetId,
    u64leBytes2(poolIn)
  ]);
}
function computeMintExtV3(genesisHash, authDigest, assetId, poolIn) {
  return leBytesToBigIntUnsigned2(sha256(mintExtPreimageV3(genesisHash, authDigest, assetId, poolIn))) & EXT_DATA_HASH_MASK2;
}
function voucherDigestPreimageV3(genesisHash, nonce, valueLem, expiryHeight) {
  if (genesisHash.length !== 32) throw new Error("genesis hash must be 32 B");
  return concat([
    ascii(FAUCET_VOUCHER_DOMAIN_V3),
    Uint8Array.of(1, SHIELDED_V3_CHAIN_ID, SHIELDED_V3_CHAIN_ID),
    genesisHash,
    u64leBytes2(nonce),
    u64leBytes2(valueLem),
    u64leBytes2(expiryHeight)
  ]);
}
function computeVoucherDigestV3(genesisHash, nonce, valueLem, expiryHeight) {
  return sha256(voucherDigestPreimageV3(genesisHash, nonce, valueLem, expiryHeight));
}
function voucherSignMessageV3(voucherDigest) {
  if (voucherDigest.length !== 32) throw new Error("voucher_digest must be 32 B");
  return sha256(concat([ascii(FAUCET_VOUCHER_SIGN_DOMAIN_V3), voucherDigest]));
}
function mask253Fr(bytes) {
  if (bytes.length !== 32) throw new Error("mask253Fr expects 32 B");
  const masked = bytes.slice();
  masked[31] = masked[31] & 31;
  return leBytesToBigIntUnsigned2(masked);
}
function deriveAssetTagV3(creatorOtPk, creationSalt, metadataHash) {
  const tag = poseidonHashDomain(BigInt(POSEIDON_TAG_ASSET_V3), [
    mask253Fr(creatorOtPk),
    mask253Fr(creationSalt),
    mask253Fr(metadataHash)
  ]);
  return tag;
}
function assetIdFromTag(tag) {
  return frToLe32(tag);
}
function domainPrefixed(domain, bodies) {
  return concat([ascii(domain), ...bodies]);
}
function sha256Domain(domain, bodies) {
  return sha256(domainPrefixed(domain, bodies));
}
function computeLecs3Txid(raw) {
  return sha256Domain(LECS3_TXID_DOMAIN, [raw]);
}
function computeLecm3Txid(raw) {
  return sha256Domain(LECM3_TXID_DOMAIN, [raw]);
}
function parseLecs3(bytes) {
  if (!(bytes instanceof Uint8Array)) throw new LecError("E-1103", "MASP_V3_WIRE: bundle must be bytes");
  if (bytes.length > LECS3_MAX_BUNDLE_BYTES) {
    throw new LecError("E-1106", `PAYLOAD_TOO_LARGE: LECS3 bundle ${bytes.length} B exceeds ${LECS3_MAX_BUNDLE_BYTES} B`);
  }
  if (bytes.length !== LECS3_K2_BYTES) {
    throw new LecError("E-1103", `MASP_V3_WIRE: LECS3 bundle length ${bytes.length} B != ${LECS3_K2_BYTES} B (WIRE_LEN_INVALID)`);
  }
  if (!hasLecs3Magic(bytes)) throw new LecError("E-1103", "MASP_V3_WIRE: invalid magic, expected LECS3");
  const wireVersion = bytes[5];
  if (wireVersion !== SHIELDED_V3_WIRE_VERSION) {
    throw new LecError("E-1109", `MASP_V3_WIRE: wire version ${wireVersion} != supported ${SHIELDED_V3_WIRE_VERSION}`);
  }
  if (bytes[6] !== SHIELDED_V3_BUNDLE_KIND) {
    throw new LecError("E-1103", `MASP_V3_WIRE: bundle kind ${bytes[6]} != 2 (K=2 only in v3)`);
  }
  if (bytes[7] !== 0) throw new LecError("E-1103", `MASP_V3_WIRE: reserved flags byte must be 0, got ${bytes[7]}`);
  const declared = readU32LE4(bytes, 416);
  if (declared !== LECS3_K2_BYTES) {
    throw new LecError("E-1103", `MASP_V3_WIRE: total_len trailer ${declared} != ${LECS3_K2_BYTES}`);
  }
  const feeLem = readU64LE6(bytes, 8);
  const proof = bytes.slice(16, 144);
  const actions = [];
  const spendNullifiers = [];
  const outputCms = [];
  for (let i = 0; i < 2; i++) {
    const off = 144 + i * 96;
    const anchor = bytes.slice(off, off + 32);
    const nf = bytes.slice(off + 32, off + 64);
    const cmOut = bytes.slice(off + 64, off + 96);
    const anchorFr = parseCanonicalFr(anchor, `action[${i}].anchor`);
    const nfFr = parseCanonicalFr(nf, `action[${i}].nf`);
    const cmOutFr = parseCanonicalFr(cmOut, `action[${i}].cm_out`);
    const isDummy = nfFr === 0n;
    actions[i] = { anchor, nf, cmOut, anchorFr, nfFr, cmOutFr, isDummy };
    if (!isDummy) spendNullifiers.push(nf);
    outputCms.push(cmOut);
  }
  const assetId = bytes.slice(336, 368);
  const assetIdFr = parseCanonicalFr(assetId, "asset_id");
  const poolOut = readU64LE6(bytes, 368);
  const deadlineHeight = readU64LE6(bytes, 376);
  const extDataHashBytes = bytes.slice(384, 416);
  if ((extDataHashBytes[31] & 224) !== 0) {
    throw new LecError("E-1103", "MASP_V3_WIRE: NON_CANONICAL ext_data_hash must be < 2^253 (top 3 bits of byte 31 zero)");
  }
  const extDataHash = parseCanonicalFr(extDataHashBytes, "ext_data_hash");
  const publicInputs = new Uint8Array(10 * 32);
  publicInputs.set(frToLe32(BigInt(SHIELDED_V3_DOMAIN_ID)), 0);
  for (let i = 0; i < 2; i++) {
    const a = actions[i];
    publicInputs.set(a.anchor, (1 + 3 * i) * 32);
    publicInputs.set(a.nf, (2 + 3 * i) * 32);
    publicInputs.set(a.cmOut, (3 + 3 * i) * 32);
  }
  const burnExt = computeBurnExtHashV3(assetId, poolOut, deadlineHeight);
  if (poolOut === 0n) {
    publicInputs.set(new Uint8Array(32), 7 * 32);
  } else if (extDataHash === burnExt) {
    publicInputs.set(assetId, 7 * 32);
  } else {
    publicInputs.set(new Uint8Array(32), 7 * 32);
  }
  publicInputs.set(frToLe32(poolOut), 8 * 32);
  publicInputs.set(extDataHashBytes, 9 * 32);
  return {
    version: 3,
    raw: bytes,
    wireVersion,
    bundleKind: 2,
    feeLem,
    proof,
    actions,
    assetId,
    assetIdFr,
    poolOut,
    deadlineHeight,
    extDataHash,
    extDataHashBytes,
    spendNullifiers,
    outputCms,
    publicInputs
  };
}
function classifyLecs3(parsed) {
  if (parsed.feeLem !== 0n) {
    throw new LecError("E-1103", `MASP_V3_FEE_NONZERO: testnet LECS3 fee_lem must be 0, got ${parsed.feeLem.toString()}`);
  }
  if (parsed.poolOut === 0n) {
    if (!isZero322(parsed.assetId)) {
      throw new LecError("E-1121", "ASSET_ID_INVALID: TRANSFER requires asset_id = 0^32 (asset is hidden)");
    }
    if (parsed.deadlineHeight !== 0n) {
      throw new LecError("E-1103", "MASP_V3_DEADLINE_INVALID: TRANSFER requires deadline_height = 0");
    }
    if (parsed.extDataHash !== extHashTransferNullV3()) {
      throw new LecError("E-1103", "MASP_V3_EXT_DATA_MISMATCH: TRANSFER ext_data_hash != constant null hash");
    }
    return { kind: "transfer" };
  }
  if (parsed.poolOut > LECS3_MAX_SUPPLY_LEM) {
    throw new LecError("E-1103", "MASP_V3_VALUE_BALANCE: pool_out exceeds MAX_SUPPLY_LEM");
  }
  const burnExt = computeBurnExtHashV3(parsed.assetId, parsed.poolOut, parsed.deadlineHeight);
  if (parsed.extDataHash === burnExt) return { kind: "burn" };
  if (parsed.poolOut === FEE_BURN_LEM && isZero322(parsed.assetId)) {
    return { kind: "fee_burn_shape" };
  }
  throw new LecError("E-1103", "MASP_V3_EXT_DATA_MISMATCH: ext_data_hash does not bind (kind, asset_id, pool_out, deadline)");
}
function checkLecs3FeeBurnPolicy(parsed, args) {
  if (parsed.feeLem !== 0n) {
    throw new LecError("E-1103", "MASP_V3_FEE_NONZERO: FEE_BURN fee_lem must be 0");
  }
  if (parsed.poolOut !== FEE_BURN_LEM) {
    throw new LecError("E-1103", `MASP_V3_VALUE_BALANCE: FEE_BURN pool_out ${parsed.poolOut.toString()} != ${FEE_BURN_LEM.toString()}`);
  }
  if (!isZero322(parsed.assetId)) {
    throw new LecError("E-1121", "ASSET_ID_INVALID: FEE_BURN asset_id must be 0^32 (native LEC)");
  }
  const expected = computeFeeExtV3(args.createDigest, args.createdAssetId, args.iconSha256);
  if (parsed.extDataHash !== expected) {
    throw new LecError(
      "E-1103",
      "MASP_V3_EXT_DATA_MISMATCH: FEE_BURN ext_data_hash != feeExt(create_digest, created_asset_id, icon_sha256) (dangling fee)"
    );
  }
}
function parseLecm3(bytes) {
  if (!(bytes instanceof Uint8Array)) throw new LecError("E-1103", "MASP_V3_WIRE: bundle must be bytes");
  if (bytes.length > LECM3_MAX_BUNDLE_BYTES) {
    throw new LecError("E-1106", `PAYLOAD_TOO_LARGE: LECM3 bundle ${bytes.length} B exceeds ${LECM3_MAX_BUNDLE_BYTES} B`);
  }
  if (bytes.length !== LECM3_BYTES) {
    throw new LecError("E-1103", `MASP_V3_WIRE: LECM3 bundle length ${bytes.length} B != ${LECM3_BYTES} B`);
  }
  if (!hasLecm3Magic(bytes)) throw new LecError("E-1103", "MASP_V3_WIRE: invalid magic, expected LECM3");
  if (bytes[5] !== SHIELDED_V3_WIRE_VERSION) {
    throw new LecError("E-1109", `MASP_V3_WIRE: LECM3 wire version ${bytes[5]} != ${SHIELDED_V3_WIRE_VERSION}`);
  }
  if (bytes[6] !== SHIELDED_V3_BUNDLE_KIND) {
    throw new LecError("E-1103", `MASP_V3_WIRE: LECM3 bundle kind ${bytes[6]} != 2`);
  }
  if (bytes[7] !== 0) throw new LecError("E-1103", `MASP_V3_WIRE: LECM3 reserved flags must be 0, got ${bytes[7]}`);
  const declared = readU32LE4(bytes, 384);
  if (declared !== LECM3_BYTES) throw new LecError("E-1103", `MASP_V3_WIRE: LECM3 total_len ${declared} != ${LECM3_BYTES}`);
  const poolIn = readU64LE6(bytes, 8);
  const proof = bytes.slice(16, 144);
  const cm0 = bytes.slice(144, 176);
  const cm1 = bytes.slice(176, 208);
  const cmOutFr = [
    parseCanonicalFr(cm0, "cm_out_0"),
    parseCanonicalFr(cm1, "cm_out_1")
  ];
  const assetId = bytes.slice(208, 240);
  parseCanonicalFr(assetId, "asset_id");
  const extDataHashBytes = bytes.slice(240, 272);
  if ((extDataHashBytes[31] & 224) !== 0) {
    throw new LecError("E-1103", "MASP_V3_WIRE: NON_CANONICAL LECM3 ext_data_hash must be < 2^253");
  }
  const extDataHash = parseCanonicalFr(extDataHashBytes, "ext_data_hash");
  const nonce = readU64LE6(bytes, 272);
  const expiryHeight = readU64LE6(bytes, 280);
  const faucetPk = bytes.slice(288, 320);
  const voucherSig = bytes.slice(320, 384);
  const publicInputs = new Uint8Array(6 * 32);
  publicInputs.set(frToLe32(BigInt(SHIELDED_V3_MINT_DOMAIN_ID)), 0);
  publicInputs.set(new Uint8Array(32), 32);
  publicInputs.set(frToLe32(poolIn), 64);
  publicInputs.set(extDataHashBytes, 96);
  publicInputs.set(cm0, 128);
  publicInputs.set(cm1, 160);
  return {
    version: 3,
    raw: bytes,
    wireVersion: 1,
    bundleKind: 2,
    poolIn,
    proof,
    cmOut: [cm0, cm1],
    cmOutFr,
    assetId,
    extDataHash,
    extDataHashBytes,
    nonce,
    expiryHeight,
    faucetPk,
    voucherSig,
    publicInputs
  };
}
function checkLecm3FaucetPolicy(parsed, genesisHash) {
  if (!isZero322(parsed.assetId)) {
    throw new LecError("E-1121", "ASSET_ID_INVALID: LECM3 faucet mint asset_id must be 0^32 (native LEC)");
  }
  if (parsed.poolIn !== SHIELDED_FAUCET_DRIP_LEM2) {
    throw new LecError(
      "E-1103",
      `MASP_V3_VALUE_BALANCE: LECM3 pool_in ${parsed.poolIn.toString()} != drip ${SHIELDED_FAUCET_DRIP_LEM2.toString()}`
    );
  }
  let pkZero = true;
  for (let i = 0; i < 32; i++) if (parsed.faucetPk[i] !== 0) pkZero = false;
  if (pkZero) throw new LecError("E-1103", "MASP_V3_WIRE: LECM3 faucet_pk must be non-zero");
  const vd = computeVoucherDigestV3(genesisHash, parsed.nonce, parsed.poolIn, parsed.expiryHeight);
  const expectedExt = computeMintExtV3(genesisHash, vd, parsed.assetId, parsed.poolIn);
  if (parsed.extDataHash !== expectedExt) {
    throw new LecError("E-1103", "MASP_V3_EXT_DATA_MISMATCH: LECM3 ext_data_hash != ext_mint(genesis, voucher_digest, 0, pool_in)");
  }
}
function isLecm3Expired(parsed, height) {
  if (parsed.expiryHeight === 0n) return false;
  return BigInt(height) > parsed.expiryHeight;
}
async function verifyLecm3VoucherSignature(parsed, args) {
  const expectedPkHex = args.operatorPubkeyHex.toLowerCase();
  if (toHex(parsed.faucetPk) !== expectedPkHex) {
    return { ok: false, reason: "faucet_pk does not match the pinned operator pubkey" };
  }
  const strict = ed25519StrictCheck(parsed.faucetPk, parsed.voucherSig);
  if (!strict.ok) return { ok: false, reason: strict.reason ?? "non-canonical Ed25519 voucher signature" };
  const vd = computeVoucherDigestV3(args.genesisHash, parsed.nonce, parsed.poolIn, parsed.expiryHeight);
  const msg = voucherSignMessageV3(vd);
  const ok = await verifyEd25519(parsed.faucetPk, parsed.voucherSig, msg);
  return ok ? { ok: true } : { ok: false, reason: "voucher Ed25519 signature invalid" };
}
async function signVoucherMessageV3(seed, message) {
  if (seed.length !== 32) throw new Error("Ed25519 seed must be 32 bytes");
  const pkcs8 = new Uint8Array(16 + 32);
  pkcs8.set([48, 46, 2, 1, 0, 48, 5, 6, 3, 43, 101, 112, 4, 34, 4, 32], 0);
  pkcs8.set(seed, 16);
  const key = await crypto.subtle.importKey("pkcs8", pkcs8, { name: "Ed25519" }, false, ["sign"]);
  const sig = await crypto.subtle.sign({ name: "Ed25519" }, key, message);
  return new Uint8Array(sig);
}
function parseMintNoteBundle(bytes) {
  if (!(bytes instanceof Uint8Array)) throw new LecError("E-1103", "MASP_V3_WIRE: embedded mint bundle must be bytes");
  if (bytes.length !== LECMA1_EMBEDDED_MINT_BYTES) {
    throw new LecError(
      "E-1103",
      `MASP_V3_WIRE: embedded mint bundle length ${bytes.length} B != ${LECMA1_EMBEDDED_MINT_BYTES} B`
    );
  }
  const poolIn = readU64LE6(bytes, 0);
  if (poolIn === 0n) {
    throw new LecError("E-1103", "MASP_V3_VALUE_BALANCE: embedded mint pool_in must be > 0");
  }
  if (poolIn > LECS3_MAX_SUPPLY_LEM) {
    throw new LecError("E-1103", "MASP_V3_VALUE_BALANCE: embedded mint pool_in exceeds MAX_SUPPLY_LEM");
  }
  const proof = bytes.slice(8, 136);
  const cm0 = bytes.slice(136, 168);
  const cm1 = bytes.slice(168, 200);
  const cmOutFr = [
    parseCanonicalFr(cm0, "mint cm_out_0"),
    parseCanonicalFr(cm1, "mint cm_out_1")
  ];
  const assetId = bytes.slice(200, 232);
  const assetIdFr = parseCanonicalFr(assetId, "mint asset_id");
  const extDataHashBytes = bytes.slice(232, 264);
  if ((extDataHashBytes[31] & 224) !== 0) {
    throw new LecError("E-1103", "MASP_V3_WIRE: NON_CANONICAL mint ext_data_hash must be < 2^253");
  }
  const extDataHash = parseCanonicalFr(extDataHashBytes, "mint ext_data_hash");
  const publicInputs = new Uint8Array(6 * 32);
  publicInputs.set(frToLe32(BigInt(SHIELDED_V3_MINT_DOMAIN_ID)), 0);
  publicInputs.set(assetId, 32);
  publicInputs.set(frToLe32(poolIn), 64);
  publicInputs.set(extDataHashBytes, 96);
  publicInputs.set(cm0, 128);
  publicInputs.set(cm1, 160);
  return {
    raw: bytes,
    poolIn,
    proof,
    cmOut: [cm0, cm1],
    cmOutFr,
    assetId,
    assetIdFr,
    extDataHash,
    extDataHashBytes,
    publicInputs
  };
}
function lecma1MintBodyDigest(args) {
  if (args.chainIdHash.length !== 8) throw new Error("chain_id_hash must be 8 B");
  if (args.genesisHash.length !== 32) throw new Error("genesis_hash must be 32 B");
  if (args.assetId.length !== 32) throw new Error("asset_id must be 32 B");
  return sha256(
    concat([
      ascii("LEC_MASP_MINT_BODY_V3\0"),
      args.chainIdHash,
      args.genesisHash,
      Uint8Array.of(args.networkId & 255),
      u64leBytes2(args.expiryHeight),
      args.assetId,
      u64leBytes2(args.amount)
    ])
  );
}
function sameBytes(a, b) {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
  return true;
}
function checkLecma1CreateMintPolicy(parsed, args) {
  if (parsed.poolIn !== args.initialSupply) {
    throw new LecError(
      "E-1103",
      `MASP_V3_VALUE_BALANCE: CREATE mint pool_in ${parsed.poolIn.toString()} != initial_supply ${args.initialSupply.toString()}`
    );
  }
  if (!sameBytes(parsed.assetId, args.assetId)) {
    throw new LecError("E-1121", "ASSET_ID_INVALID: CREATE mint bundle asset_id != derived asset_id");
  }
  const expectedExt = computeMintExtV3(args.genesisHash, args.createDigest, args.assetId, args.initialSupply);
  if (parsed.extDataHash !== expectedExt) {
    throw new LecError(
      "E-1103",
      "MASP_V3_EXT_DATA_MISMATCH: CREATE mint ext_data_hash != ext_mint(genesis, create_digest, asset_id, initial_supply)"
    );
  }
}
function checkLecma1MintPolicy(parsed, args) {
  if (parsed.poolIn !== args.amount) {
    throw new LecError(
      "E-1103",
      `MASP_V3_VALUE_BALANCE: MINT pool_in ${parsed.poolIn.toString()} != amount ${args.amount.toString()}`
    );
  }
  if (!sameBytes(parsed.assetId, args.assetId)) {
    throw new LecError("E-1121", "ASSET_ID_INVALID: MINT bundle asset_id != body asset_id");
  }
  const authDigest = lecma1MintBodyDigest({
    chainIdHash: args.chainIdHash,
    genesisHash: args.genesisHash,
    networkId: args.networkId,
    expiryHeight: args.expiryHeight,
    assetId: args.assetId,
    amount: args.amount
  });
  const expectedExt = computeMintExtV3(args.genesisHash, authDigest, args.assetId, args.amount);
  if (parsed.extDataHash !== expectedExt) {
    throw new LecError(
      "E-1103",
      "MASP_V3_EXT_DATA_MISMATCH: MINT ext_data_hash != ext_mint(genesis, mint_body_digest, asset_id, amount)"
    );
  }
}
var LECMA1_HEADER_BYTES = 58;
var LECMA1_SIG_BYTES = 64;
var LECMA1_TRAILER_BYTES = 4;
function parseLecma1(bytes) {
  if (!(bytes instanceof Uint8Array)) throw new LecError("E-1103", "LECMA1_WIRE: tx must be bytes");
  if (bytes.length > LECMA1_MAX_BYTES) {
    throw new LecError("E-1106", `PAYLOAD_TOO_LARGE: LECMA1 tx ${bytes.length} B exceeds ${LECMA1_MAX_BYTES} B`);
  }
  const minLen = LECMA1_HEADER_BYTES + LECMA1_SIG_BYTES + LECMA1_TRAILER_BYTES;
  if (bytes.length < minLen) throw new LecError("E-1103", `LECMA1_WIRE: tx truncated (${bytes.length} B < ${minLen} B)`);
  if (!hasLecma1Magic(bytes)) throw new LecError("E-1103", "LECMA1_WIRE: invalid magic, expected LECMA1");
  const version = bytes[6];
  if (version !== LECMA1_VERSION) throw new LecError("E-1109", `LECMA1_WIRE: version ${version} != ${LECMA1_VERSION}`);
  const op = bytes[7];
  if (!LECMA1_OP_DOMAIN[op]) throw new LecError("E-1103", `LECMA1_WIRE: unknown op ${op}`);
  if (bytes[8] !== 0) throw new LecError("E-1103", `LECMA1_WIRE: reserved byte must be 0, got ${bytes[8]}`);
  const declared = readU32LE4(bytes, bytes.length - 4);
  if (declared !== bytes.length) {
    throw new LecError("E-1103", `LECMA1_WIRE: total_len trailer ${declared} != byte length ${bytes.length}`);
  }
  const chainIdHash = bytes.slice(9, 17);
  const genesisHash = bytes.slice(17, 49);
  const networkId = bytes[49];
  const expiryHeight = readU64LE6(bytes, 50);
  const canonicalEnd = bytes.length - LECMA1_SIG_BYTES - LECMA1_TRAILER_BYTES;
  const canonicalBytes = bytes.slice(0, canonicalEnd);
  const signature = bytes.slice(canonicalEnd, canonicalEnd + LECMA1_SIG_BYTES);
  let cursor = LECMA1_HEADER_BYTES;
  const bodyEnd = canonicalEnd;
  const need = (n, label) => {
    if (cursor + n > bodyEnd) throw new LecError("E-1103", `LECMA1_WIRE: op body truncated at ${label}`);
  };
  let body;
  if (op === LECMA1_OP_CREATE_ASSET) {
    need(32 + 32 + 8, "creator");
    const creatorOtPk = bytes.slice(cursor, cursor + 32);
    cursor += 32;
    const creationSalt = bytes.slice(cursor, cursor + 32);
    cursor += 32;
    const nonce = readU64LE6(bytes, cursor);
    cursor += 8;
    need(1, "name_len");
    const nameLen = bytes[cursor++];
    need(nameLen, "name");
    const nameBytes = bytes.slice(cursor, cursor + nameLen);
    cursor += nameLen;
    need(1, "symbol_len");
    const symbolLen = bytes[cursor++];
    need(symbolLen, "symbol");
    const symbolBytes = bytes.slice(cursor, cursor + symbolLen);
    cursor += symbolLen;
    need(1 + 1 + 8 + 8, "decimals/flags/supplies");
    const decimals = bytes[cursor++];
    const flags = bytes[cursor++];
    const initialSupply = readU64LE6(bytes, cursor);
    cursor += 8;
    const maxSupply = readU64LE6(bytes, cursor);
    cursor += 8;
    need(1 + 32, "icon");
    const iconMime = bytes[cursor++];
    const iconSha256 = bytes.slice(cursor, cursor + 32);
    cursor += 32;
    need(2, "desc_len");
    const descLen = readU16LE2(bytes, cursor);
    cursor += 2;
    need(descLen, "description");
    const descriptionBytes = bytes.slice(cursor, cursor + descLen);
    cursor += descLen;
    need(4, "fee_bundle_len");
    const feeLen = readU32LE4(bytes, cursor);
    cursor += 4;
    if (feeLen !== LECS3_K2_BYTES) {
      throw new LecError("E-1103", `LECMA1_WIRE: fee_bundle_len ${feeLen} != ${LECS3_K2_BYTES}`);
    }
    need(feeLen, "fee_bundle");
    const feeBundle = bytes.slice(cursor, cursor + feeLen);
    cursor += feeLen;
    need(1, "has_mint");
    const hasMint = bytes[cursor++] !== 0;
    let mintBundle = null;
    if (hasMint) {
      need(4, "mint_bundle_len");
      const mLen = readU32LE4(bytes, cursor);
      cursor += 4;
      if (mLen !== LECMA1_EMBEDDED_MINT_BYTES) {
        throw new LecError("E-1103", `LECMA1_WIRE: mint_bundle_len ${mLen} != ${LECMA1_EMBEDDED_MINT_BYTES}`);
      }
      need(mLen, "mint_bundle");
      mintBundle = bytes.slice(cursor, cursor + mLen);
      cursor += mLen;
    }
    body = {
      creatorOtPk,
      creationSalt,
      nonce,
      nameBytes,
      symbolBytes,
      decimals,
      flags,
      initialSupply,
      maxSupply,
      iconMime,
      iconSha256,
      descriptionBytes,
      feeBundle,
      hasMint,
      mintBundle
    };
  } else if (op === LECMA1_OP_MINT) {
    need(32 + 8, "mint body");
    const assetId = bytes.slice(cursor, cursor + 32);
    cursor += 32;
    const amount = readU64LE6(bytes, cursor);
    cursor += 8;
    need(4, "mint_bundle_len");
    const mLen = readU32LE4(bytes, cursor);
    cursor += 4;
    if (mLen !== LECMA1_EMBEDDED_MINT_BYTES) {
      throw new LecError("E-1103", `LECMA1_WIRE: mint_bundle_len ${mLen} != ${LECMA1_EMBEDDED_MINT_BYTES}`);
    }
    need(mLen, "mint_bundle");
    const mintBundle = bytes.slice(cursor, cursor + mLen);
    cursor += mLen;
    body = { assetId, amount, mintBundle };
  } else if (op === LECMA1_OP_RENOUNCE_MINT) {
    need(32, "renounce body");
    const assetId = bytes.slice(cursor, cursor + 32);
    cursor += 32;
    body = { assetId };
  } else {
    need(64, "transfer_owner body");
    const assetId = bytes.slice(cursor, cursor + 32);
    cursor += 32;
    const newOwnerPk = bytes.slice(cursor, cursor + 32);
    cursor += 32;
    body = { assetId, newOwnerPk };
  }
  if (cursor !== bodyEnd) {
    throw new LecError("E-1103", `LECMA1_WIRE: ${bodyEnd - cursor} trailing byte(s) after the op body`);
  }
  const opDomain = LECMA1_OP_DOMAIN[op];
  const signingDigest = sha256Domain(opDomain, [canonicalBytes]);
  const txid = sha256Domain(LECMA1_TXID_DOMAIN, [ascii(opDomain), canonicalBytes]);
  return {
    version,
    op,
    opName: LECMA1_OP_NAMES[op],
    chainIdHash,
    genesisHash,
    networkId,
    expiryHeight,
    body,
    signature,
    canonicalBytes,
    signingDigest,
    txid,
    raw: bytes
  };
}
function lecma1CreateDigest(args) {
  const parts = [
    ascii(LECMA1_OP_DOMAIN[LECMA1_OP_CREATE_ASSET]),
    args.chainIdHash,
    args.genesisHash,
    Uint8Array.of(args.networkId & 255),
    u64leBytes2(args.expiryHeight),
    u64leBytes2(args.nonce),
    args.creatorOtPk,
    args.creationSalt,
    Uint8Array.of(args.decimals & 255, args.flags & 255),
    u64leBytes2(args.initialSupply),
    u64leBytes2(args.maxSupply),
    Uint8Array.of(args.iconMime & 255),
    args.iconSha256,
    Uint8Array.of(args.nameBytes.length & 255),
    args.nameBytes,
    Uint8Array.of(args.symbolBytes.length & 255),
    args.symbolBytes,
    Uint8Array.of(args.descriptionBytes.length & 255, args.descriptionBytes.length >>> 8 & 255),
    args.descriptionBytes
  ];
  return sha256(concat(parts));
}
function validateLecma1Create(parsed) {
  if (parsed.op !== LECMA1_OP_CREATE_ASSET) throw new Error("validateLecma1Create: not a CREATE_ASSET");
  const b = parsed.body;
  const name = validateAssetNameBytes(b.nameBytes);
  const symbol = validateAssetSymbolBytes(b.symbolBytes, false);
  if (OFFICIAL_DEMO_SYMBOLS.has(symbol) || RESERVED_SYMBOLS.has(symbol)) {
    throw new LecError("E-1103", `SYMBOL_RESERVED: symbol ${symbol} is reserved for the pinned testnet operator key`);
  }
  const description = validateAssetDescriptionBytes(b.descriptionBytes);
  if (b.decimals > 9) throw new LecError("E-1103", `DECIMALS_INVALID: decimals ${b.decimals} must be 0..9`);
  if ((b.flags & ~1) !== 0) throw new LecError("E-1103", `FLAGS_INVALID: only bit0 (metadata_mutable) is defined, got 0x${b.flags.toString(16)}`);
  if (b.maxSupply <= 0n) throw new LecError("E-1103", "SUPPLY_INVALID: max_supply must be > 0");
  if (b.maxSupply > ASSET_MAX_SUPPLY_BASE) {
    throw new LecError("E-1103", `SUPPLY_INVALID: max_supply exceeds ASSET_MAX_SUPPLY_BASE (${ASSET_MAX_SUPPLY_BASE.toString()})`);
  }
  if (b.initialSupply > b.maxSupply) throw new LecError("E-1103", "SUPPLY_INVALID: initial_supply > max_supply");
  if (!b.hasMint && b.initialSupply !== 0n) {
    throw new LecError("E-1103", "SUPPLY_INVALID: initial_supply > 0 requires a mint bundle (has_mint = 1)");
  }
  if (b.hasMint && b.initialSupply === 0n) {
    throw new LecError("E-1103", "SUPPLY_INVALID: has_mint = 1 requires initial_supply > 0");
  }
  if (b.iconMime !== 0 && b.iconMime !== 1 && b.iconMime !== 2) {
    throw new LecError("E-1103", `ICON_MIME_INVALID: icon_mime ${b.iconMime} must be 0 (none), 1 (png) or 2 (webp)`);
  }
  const iconShaZero = isZero322(b.iconSha256);
  if (b.iconMime === 0 && !iconShaZero) {
    throw new LecError("E-1103", "ICON_INVALID: icon_mime = 0 requires icon_sha256 = 0^32");
  }
  if (b.iconMime !== 0 && iconShaZero) {
    throw new LecError("E-1103", "ICON_INVALID: icon_mime != 0 requires a non-zero icon_sha256");
  }
  const iconSha256Hex = toHex(b.iconSha256);
  const metadataHashHex = computeAssetMetadataHash({
    name,
    description,
    iconSha256Hex: b.iconMime === 0 ? null : iconSha256Hex,
    iconMimeCode: b.iconMime
  });
  const metadataHash = fromHex(metadataHashHex);
  const assetTag = deriveAssetTagV3(b.creatorOtPk, b.creationSalt, metadataHash);
  if (assetTag === 0n || assetTag >= BN254_FR_MODULUS) {
    throw new LecError("E-1121", "ASSET_ID_INVALID: derived asset_id_fr is 0 (reserved for native LEC); re-roll creation_salt");
  }
  const assetId = assetIdFromTag(assetTag);
  const createDigest = lecma1CreateDigest({
    chainIdHash: parsed.chainIdHash,
    genesisHash: parsed.genesisHash,
    networkId: parsed.networkId,
    expiryHeight: parsed.expiryHeight,
    creatorOtPk: b.creatorOtPk,
    creationSalt: b.creationSalt,
    nonce: b.nonce,
    decimals: b.decimals,
    flags: b.flags,
    initialSupply: b.initialSupply,
    maxSupply: b.maxSupply,
    iconMime: b.iconMime,
    iconSha256: b.iconSha256,
    nameBytes: b.nameBytes,
    symbolBytes: b.symbolBytes,
    descriptionBytes: b.descriptionBytes
  });
  return {
    name,
    symbol,
    description,
    metadataHash,
    metadataHashHex,
    assetTag,
    assetId,
    assetIdHex: toHex(assetId),
    assetTagHex: toHex(assetId),
    createDigest,
    iconSha256Hex
  };
}
async function verifyLecma1Signature(parsed, signerPk) {
  const strict = ed25519StrictCheck(signerPk, parsed.signature);
  if (!strict.ok) return { ok: false, reason: strict.reason ?? "non-canonical Ed25519 signature" };
  const ok = await verifyEd25519(signerPk, parsed.signature, parsed.signingDigest);
  return ok ? { ok: true } : { ok: false, reason: "LECMA1 Ed25519 signature invalid" };
}
var GATE_V3_ABI_VERSION = 2;
var GATE_V3_POLICY_ERROR_CODES = {
  DomainId: -20,
  ExtDataMismatch: -21,
  ValueBalance: -22,
  FeeNonzero: -23,
  AssetIdInvalid: -24,
  NonCanonical: -25,
  WitnessInvalid: -26,
  DeadlineInvalid: -27
};
function gateV3ErrorTag(code) {
  for (const [name, value] of Object.entries(GATE_ERROR_CODES)) if (value === code) return name;
  for (const [name, value] of Object.entries(GATE_V3_POLICY_ERROR_CODES)) if (value === code) return name;
  return "UnknownError";
}
var ShieldedV3Verifier = class _ShieldedV3Verifier {
  constructor(exports) {
    this.exports = exports;
  }
  /** Count of wasm verify invocations (gate-order adversarial tests). */
  wasmVerifyCalls = 0;
  static async create(source) {
    let mod;
    if (typeof WebAssembly.Module === "function" && source instanceof WebAssembly.Module) {
      mod = source;
    } else if (source instanceof Uint8Array) {
      mod = await WebAssembly.compile(source);
    } else if (source instanceof ArrayBuffer) {
      mod = await WebAssembly.compile(source);
    } else {
      throw new Error("lec-groth16-gate-v3 wasm: unsupported source");
    }
    if (WebAssembly.Module.imports(mod).length !== 0) {
      throw new Error("lec-groth16-gate-v3 wasm: expected zero imports");
    }
    const instance = await WebAssembly.instantiate(mod, {});
    const ex = instance.exports;
    if (!(ex.memory instanceof WebAssembly.Memory)) {
      throw new Error("lec-groth16-gate-v3 wasm: missing exported memory");
    }
    for (const fn of [
      "lec_gate_v3_abi_version",
      "lec_gate_v3_alloc",
      "lec_gate_v3_ptr",
      "verify_lecs3",
      "lec_gate_v3_aux_alloc",
      "lec_gate_v3_aux_ptr",
      "verify_lecm3",
      "verify_mint_note",
      "lec_gate_v3_input_count"
    ]) {
      if (typeof ex[fn] !== "function") {
        throw new Error(`lec-groth16-gate-v3 wasm: missing export ${fn}`);
      }
    }
    if (ex.lec_gate_v3_abi_version() !== GATE_V3_ABI_VERSION) {
      throw new Error(
        `lec-groth16-gate-v3 wasm: ABI ${ex.lec_gate_v3_abi_version()} != ${GATE_V3_ABI_VERSION}`
      );
    }
    return new _ShieldedV3Verifier(ex);
  }
  /** Expected public-input count for a gate-v3 circuit slot (`0 → 10`, `1 → 6`). */
  inputCount(slot) {
    return this.exports.lec_gate_v3_input_count(slot);
  }
  /** Raw `verify_lecs3(len)` on the exact 420 B bundle (parse + v3 policy + pairing). */
  verifyLecs3Raw(raw) {
    if (raw.length === 0 || raw.length > LECS3_MAX_BUNDLE_BYTES) {
      return { ok: false, code: GATE_ERROR_CODES.BadArgument, tag: "BadArgument" };
    }
    this.wasmVerifyCalls += 1;
    const ptr = this.exports.lec_gate_v3_alloc(raw.length) >>> 0;
    if (ptr === 0) return { ok: false, code: GATE_ERROR_CODES.BadArgument, tag: "BadArgument" };
    new Uint8Array(this.exports.memory.buffer, ptr, raw.length).set(raw);
    const code = this.exports.verify_lecs3(raw.length);
    return { ok: code === 0, code, tag: gateV3ErrorTag(code) };
  }
  /**
   * Raw `verify_lecm3(len)` on the exact 388 B faucet mint bundle, after writing the
   * 32-byte `genesis_hash` through `lec_gate_v3_aux_alloc(32)` (no aux ⇒ `-14`).
   */
  verifyLecm3Raw(raw, genesisHash) {
    if (raw.length === 0 || raw.length > LECM3_MAX_BUNDLE_BYTES) {
      return { ok: false, code: GATE_ERROR_CODES.BadArgument, tag: "BadArgument" };
    }
    if (genesisHash.length !== 32) {
      return { ok: false, code: GATE_ERROR_CODES.BadArgument, tag: "BadArgument" };
    }
    this.wasmVerifyCalls += 1;
    const aux = this.exports.lec_gate_v3_aux_alloc(32) >>> 0;
    if (aux === 0) return { ok: false, code: GATE_ERROR_CODES.BadArgument, tag: "BadArgument" };
    new Uint8Array(this.exports.memory.buffer, aux, 32).set(genesisHash);
    const ptr = this.exports.lec_gate_v3_alloc(raw.length) >>> 0;
    if (ptr === 0) return { ok: false, code: GATE_ERROR_CODES.BadArgument, tag: "BadArgument" };
    new Uint8Array(this.exports.memory.buffer, ptr, raw.length).set(raw);
    const code = this.exports.verify_lecm3(raw.length);
    return { ok: code === 0, code, tag: gateV3ErrorTag(code) };
  }
  /** Verify a parsed `LECS3` bundle through the wasm gate (parse + policy + pairing). */
  verifyLecs3(parsed) {
    return this.verifyLecs3Raw(parsed.raw);
  }
  /** Verify a parsed `LECM3` bundle through the wasm gate against the chain genesis hash. */
  verifyLecm3(parsed, genesisHash) {
    return this.verifyLecm3Raw(parsed.raw, genesisHash);
  }
  /**
   * Raw `verify_mint_note(len)` on an embedded 264 B `LECMA1` mint bundle (canonical
   * parse + 7-point Groth16 check against the embedded pinned `vk_mint_v3`). The
   * `ext_mint(...)` binding and asset/supply policy are enforced by the caller.
   */
  verifyMintNoteRaw(raw) {
    if (raw.length === 0 || raw.length > LECMA1_EMBEDDED_MINT_BYTES) {
      return { ok: false, code: GATE_ERROR_CODES.BadArgument, tag: "BadArgument" };
    }
    this.wasmVerifyCalls += 1;
    const ptr = this.exports.lec_gate_v3_alloc(raw.length) >>> 0;
    if (ptr === 0) return { ok: false, code: GATE_ERROR_CODES.BadArgument, tag: "BadArgument" };
    new Uint8Array(this.exports.memory.buffer, ptr, raw.length).set(raw);
    const code = this.exports.verify_mint_note(raw.length);
    return { ok: code === 0, code, tag: gateV3ErrorTag(code) };
  }
  /** Verify a parsed embedded mint bundle through the wasm gate (`verify_mint_note`). */
  verifyMintNote(parsed) {
    return this.verifyMintNoteRaw(parsed.raw);
  }
};
function shieldedV3GateError(result) {
  if (result.code === GATE_ERROR_CODES.NotInitialized || result.code === GATE_ERROR_CODES.BadArgument) {
    return new LecError("E-1114", `VERIFIER_UNAVAILABLE: gate-v3 error ${result.tag}`);
  }
  if (result.code === GATE_ERROR_CODES.TooManyPublicInputs || result.code === GATE_ERROR_CODES.PublicInputCountMismatch || result.code === GATE_ERROR_CODES.PvkHashMismatch) {
    return new LecError("E-1109", `MASP_V3_GATE: ${result.tag} (code ${result.code})`);
  }
  if (result.code === GATE_V3_POLICY_ERROR_CODES.AssetIdInvalid) {
    return new LecError("E-1121", `ASSET_ID_INVALID: gate-v3 rejected (${result.tag})`);
  }
  return new LecError("E-1103", `PROOF_INVALID: gate-v3 rejected the MASP v3 item (${result.tag}, code ${result.code})`);
}
function shieldedV3ParamsStatic() {
  return {
    masp_v3_enabled: true,
    circuit_version_v3: SHIELDED_V3_CIRCUIT_VERSION,
    vk2_v3_sha256: VK2_V3_SHA256,
    vk_mint_v3_sha256: VK_MINT_V3_SHA256,
    gate_v3_wasm_sha256: GATE_V3_WASM_SHA256,
    shielded_v3_setup_label: SHIELDED_V3_SETUP_LABEL,
    shielded_v3_domain_id: SHIELDED_V3_DOMAIN_ID,
    shielded_v3_mint_domain_id: SHIELDED_V3_MINT_DOMAIN_ID,
    shielded_v3_chain_id: SHIELDED_V3_CHAIN_ID,
    v3_domain_ids: {
      v3: SHIELDED_V3_DOMAIN_ID,
      mint: SHIELDED_V3_MINT_DOMAIN_ID
    },
    v3_wire: {
      lecs3_bytes: LECS3_K2_BYTES,
      lecm3_bytes: LECM3_BYTES,
      lecma1_max_bytes: LECMA1_MAX_BYTES,
      lecs3_public_inputs: 10,
      lecm3_public_inputs: 6,
      mint_bundle_bytes: LECMA1_EMBEDDED_MINT_BYTES,
      lecs3_magic: LECS3_MAGIC,
      lecm3_magic: LECM3_MAGIC,
      lecma1_magic: LECMA1_MAGIC
    },
    v3_media: {
      lecs3: LECS3_MEDIA_TYPE,
      lecm3: LECM3_MEDIA_TYPE,
      lecm3_alias: LECM3_MEDIA_TYPE_ALIAS,
      lecma1: LECMA1_MEDIA_TYPE
    },
    v3_caps: {
      lecs3: LECS3_MAX_BUNDLE_BYTES,
      lecm3: LECM3_MAX_BUNDLE_BYTES,
      lecma1: LECMA1_MAX_BYTES,
      icon: MAX_ICON_BYTES,
      max_masp_proofs_per_block: MAX_MASP_PROOFS_PER_BLOCK2
    },
    fee_burn_lem: FEE_BURN_LEM.toString(),
    shielded_faucet_drip_lem: SHIELDED_FAUCET_DRIP_LEM2.toString(),
    max_masp_assets: MAX_MASP_ASSETS,
    ext_transfer_null_hash: EXT_TRANSFER_NULL_HEX,
    /** ABI 2 gate-v3 wasm exposes `verify_mint_note` (embedded 264 B `MintNoteCircuit` bundle). */
    lecma1_mint_bundle_verifier: true,
    poseidon_tags: {
      cm_v3: POSEIDON_TAG_CM_V3,
      asset_v3: POSEIDON_TAG_ASSET_V3,
      lp_v3: POSEIDON_TAG_LP_V3,
      pos_v3: POSEIDON_TAG_POS_V3
    },
    txid_domains: {
      lecs3: LECS3_TXID_DOMAIN,
      lecm3: LECM3_TXID_DOMAIN,
      lecma1: LECMA1_TXID_DOMAIN
    }
  };
}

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
function writeU64LE5(dv, off, v) {
  dv.setUint32(off, Number(v & 0xffffffffn), true);
  dv.setUint32(off + 4, Number(v >> 32n & 0xffffffffn), true);
}
function readU64LE7(dv, off) {
  const lo = BigInt(dv.getUint32(off, true));
  const hi = BigInt(dv.getUint32(off + 4, true));
  return lo | hi << 32n;
}
function u64ToLE(v) {
  const out = new Uint8Array(8);
  writeU64LE5(new DataView(out.buffer), 0, v);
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
  writeU64LE5(dv, o, h.height);
  o += 8;
  out.set(h.prevHash, o);
  o += 32;
  writeU64LE5(dv, o, h.timestamp);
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
  writeU64LE5(dv, o, h.noteTreeSize);
  o += 8;
  writeU64LE5(dv, o, h.nullifierTreeSize);
  o += 8;
  writeU64LE5(dv, o, h.feeStep);
  o += 8;
  dv.setUint16(o, h.circuitVersion, true);
  o += 2;
  out.set(h.minerPk, o);
  o += 32;
  out.set(h.payoutAddrHash, o);
  o += 32;
  writeU64LE5(dv, o, h.target);
  o += 8;
  writeU64LE5(dv, o, h.nonce);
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
  const height = readU64LE7(dv, o);
  o += 8;
  const prevHash = bytes.slice(o, o + 32);
  o += 32;
  const timestamp = readU64LE7(dv, o);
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
  const noteTreeSize = readU64LE7(dv, o);
  o += 8;
  const nullifierTreeSize = readU64LE7(dv, o);
  o += 8;
  const feeStep = readU64LE7(dv, o);
  o += 8;
  const circuitVersion = dv.getUint16(o, true);
  o += 2;
  const minerPk = bytes.slice(o, o + 32);
  o += 32;
  const payoutAddrHash = bytes.slice(o, o + 32);
  o += 32;
  const target = readU64LE7(dv, o);
  o += 8;
  const nonce = readU64LE7(dv, o);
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
var BODY_ROOT_DOMAIN = "LEC_BODY_ROOT_V1";
var BODY_ROOT_DOMAIN_V2 = "LEC_BODY_ROOT_V2";
var BODY_ROOT_DOMAIN_V3 = "LEC_BODY_ROOT_V3";
var BLOCK_ID_DOMAIN = "LEC_BLOCK_ID_V1";
function u32le(n) {
  if (!Number.isInteger(n) || n < 0 || n > 4294967295) throw new Error(`u32le: out of range ${n}`);
  const out = new Uint8Array(4);
  new DataView(out.buffer).setUint32(0, n, true);
  return out;
}
function computeBodyRoot(bundles, publicTxs = [], shieldedBundles = [], shieldedMints = [], maspItems = []) {
  const hasMasp = maspItems.length > 0;
  const hasMints = shieldedMints.length > 0;
  const domain = hasMasp ? BODY_ROOT_DOMAIN_V3 : hasMints ? BODY_ROOT_DOMAIN_V2 : BODY_ROOT_DOMAIN;
  const h = new Blake3Hasher().update(utf8Encode(domain));
  const writeSection = (items) => {
    h.update(u32le(items.length));
    for (const item of items) {
      if (!(item instanceof Uint8Array)) throw new Error("body_root: body item must be bytes");
      h.update(u32le(item.length));
      h.update(item);
    }
  };
  writeSection(bundles);
  writeSection(publicTxs);
  writeSection(shieldedBundles);
  if (hasMasp) {
    writeSection(shieldedMints);
    writeSection(maspItems);
  } else if (hasMints) {
    writeSection(shieldedMints);
  }
  return h.finalize(32);
}
function computeBodyRootHex(bundles, publicTxs = [], shieldedBundles = [], shieldedMints = [], maspItems = []) {
  return toHex(computeBodyRoot(bundles, publicTxs, shieldedBundles, shieldedMints, maspItems));
}
var EMPTY_BODY_ROOT_HEX = computeBodyRootHex([], [], []);
function computeBlockIdHex(powHashHex, bodyRootHex) {
  const pow = fromHex(powHashHex.toLowerCase());
  const body = fromHex(bodyRootHex.toLowerCase());
  if (pow.length !== 32) throw new Error("block_id: pow hash must be 32 bytes");
  if (body.length !== 32) throw new Error("block_id: body_root must be 32 bytes");
  const domain = utf8Encode(BLOCK_ID_DOMAIN);
  const out = new Uint8Array(domain.length + 64);
  out.set(domain, 0);
  out.set(pow, domain.length);
  out.set(body, domain.length + 32);
  return toHex(blake3(out));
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
var MAGIC_BYTES_V2 = Array.from(LECBLK2_MAGIC, (c) => c.charCodeAt(0));
var MAGIC_BYTES_V3 = Array.from(LECBLK3_MAGIC, (c) => c.charCodeAt(0));
var MAGIC_BYTES_V4 = Array.from(LECBLK4_MAGIC, (c) => c.charCodeAt(0));
var MAGIC_BYTES_V5 = Array.from(LECBLK5_MAGIC, (c) => c.charCodeAt(0));
function magicMatches(bytes, magic) {
  for (let i = 0; i < magic.length; i++) {
    if (bytes[i] !== magic[i]) return false;
  }
  return true;
}
function parseBlockWire(bytes) {
  if (bytes.length > MAX_BLOCK_BYTES) {
    throw new LecError("E-1106", `PAYLOAD_TOO_LARGE: block body ${bytes.length} B exceeds ${MAX_BLOCK_BYTES} B`);
  }
  if (bytes.length < CLOUD_BLOCK_MIN_BYTES) {
    throw new LecError("E-1103", `BLOCK_WIRE: block truncated (${bytes.length} B < ${CLOUD_BLOCK_MIN_BYTES} B)`);
  }
  let wireVersion;
  if (magicMatches(bytes, MAGIC_BYTES_V5)) {
    wireVersion = 5;
  } else if (magicMatches(bytes, MAGIC_BYTES_V4)) {
    wireVersion = 4;
  } else if (magicMatches(bytes, MAGIC_BYTES_V3)) {
    wireVersion = 3;
  } else if (magicMatches(bytes, MAGIC_BYTES_V2)) {
    wireVersion = 2;
  } else if (magicMatches(bytes, MAGIC_BYTES2)) {
    wireVersion = 1;
  } else {
    throw new LecError("E-1103", "BLOCK_WIRE: invalid magic, expected LECBLK1, LECBLK2, LECBLK3, LECBLK4 or LECBLK5");
  }
  const headerBytes = bytes.slice(CLOUD_BLOCK_MAGIC_BYTES, CLOUD_BLOCK_MAGIC_BYTES + CLOUD_HEADER_BYTES);
  const header = decodeLightPowHeader(headerBytes);
  const countOff = CLOUD_BLOCK_MAGIC_BYTES + CLOUD_HEADER_BYTES;
  const bundleCount = wireVersion === 5 ? 0 : bytes[countOff];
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
  if (wireVersion === 5) {
    let c = countOff;
    if (c + 1 > trailerOff) throw new LecError("E-1103", "BLOCK_WIRE: missing masp_count in LECBLK5 body");
    const maspCount = bytes[c++];
    if (maspCount === 0) {
      throw new LecError("E-1103", "BLOCK_WIRE: non-canonical LECBLK5 with zero masp items (encode empty blocks as LECBLK1)");
    }
    if (maspCount > MAX_MASP_PROOFS_PER_BLOCK) {
      throw new LecError(
        "E-1115",
        `BLOCK_CPU_BUDGET: block carries ${maspCount} MASP v3 proofs > budget ${MAX_MASP_PROOFS_PER_BLOCK}`
      );
    }
    const maspItems = [];
    for (let i = 0; i < maspCount; i++) {
      if (c + 4 > trailerOff) throw new LecError("E-1103", `BLOCK_WIRE: truncated masp item length at index ${i}`);
      const len = dv.getUint32(c, true);
      c += 4;
      if (len > LECMA1_MAX_BYTES) {
        throw new LecError("E-1106", `PAYLOAD_TOO_LARGE: masp item ${i} is ${len} B > ${LECMA1_MAX_BYTES} B`);
      }
      if (len === 0 || c + len > trailerOff) {
        throw new LecError("E-1103", `BLOCK_WIRE: masp item ${i} length ${len} overruns the block body`);
      }
      const item = bytes.slice(c, c + len);
      c += len;
      if (hasLecs3Magic(item)) parseLecs3(item);
      else if (hasLecm3Magic(item)) parseLecm3(item);
      else if (hasLecma1Magic(item)) parseLecma1(item);
      else throw new LecError("E-1103", `BLOCK_WIRE: masp item ${i} has an unknown magic`);
      maspItems.push(item);
    }
    if (c !== trailerOff) {
      throw new LecError("E-1103", `BLOCK_WIRE: ${trailerOff - c} trailing byte(s) before the LECBLK5 trailer`);
    }
    return {
      header,
      headerBytes,
      bundles: [],
      publicTxs: [],
      shieldedBundles: [],
      shieldedMints: [],
      maspItems,
      maspProofCount: maspCount,
      shieldedWeight: 0,
      wireVersion: 5,
      totalBytes: bytes.length
    };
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
  const publicTxs = [];
  if (wireVersion >= 2) {
    if (cursor + 1 > trailerOff) {
      throw new LecError("E-1103", `BLOCK_WIRE: missing public_count in ${wireVersion === 4 ? "LECBLK4" : wireVersion === 3 ? "LECBLK3" : "LECBLK2"} body`);
    }
    const publicCount = bytes[cursor++];
    if (publicCount > PUBLIC_BLOCK_MAX_TXS) {
      throw new LecError(
        "E-1112",
        `block carries ${publicCount} public txs; max ${PUBLIC_BLOCK_MAX_TXS}`
      );
    }
    for (let i = 0; i < publicCount; i++) {
      if (cursor + 4 > trailerOff) throw new LecError("E-1103", `BLOCK_WIRE: truncated public tx length at index ${i}`);
      const len = dv.getUint32(cursor, true);
      cursor += 4;
      if (len > LECT1_MAX_TX_BYTES) {
        throw new LecError("E-1106", `PAYLOAD_TOO_LARGE: public tx ${i} is ${len} B > ${LECT1_MAX_TX_BYTES} B`);
      }
      if (len === 0 || cursor + len > trailerOff) {
        throw new LecError("E-1103", `BLOCK_WIRE: public tx ${i} length ${len} overruns the block body`);
      }
      publicTxs.push(bytes.slice(cursor, cursor + len));
      cursor += len;
    }
  }
  const shieldedBundles = [];
  let shieldedWeight = 0;
  if (wireVersion >= 3) {
    if (cursor + 1 > trailerOff) {
      throw new LecError("E-1103", `BLOCK_WIRE: missing shielded_count in ${wireVersion === 4 ? "LECBLK4" : "LECBLK3"} body`);
    }
    const shieldedCount = bytes[cursor++];
    if (shieldedCount === 0 && wireVersion === 3) {
      throw new LecError(
        "E-1103",
        "BLOCK_WIRE: non-canonical LECBLK3 with zero shielded bundles (encode public-only blocks as LECBLK2)"
      );
    }
    if (shieldedCount > SHIELDED_MAX_BUNDLES_PER_BLOCK) {
      throw new LecError(
        "E-1112",
        `block carries ${shieldedCount} shielded bundles; max ${SHIELDED_MAX_BUNDLES_PER_BLOCK}`
      );
    }
    for (let i = 0; i < shieldedCount; i++) {
      if (cursor + 4 > trailerOff) {
        throw new LecError("E-1103", `BLOCK_WIRE: truncated shielded bundle length at index ${i}`);
      }
      const len = dv.getUint32(cursor, true);
      cursor += 4;
      const looksV2 = len >= 5 && cursor + 5 <= trailerOff && bytes[cursor] === 76 && bytes[cursor + 1] === 69 && bytes[cursor + 2] === 67 && bytes[cursor + 3] === 83 && bytes[cursor + 4] === 50;
      const itemLimit = looksV2 ? SHIELDED_V2_MAX_BUNDLE_BYTES : SHIELDED_MAX_BUNDLE_BYTES;
      if (len > itemLimit) {
        throw new LecError(
          "E-1106",
          `PAYLOAD_TOO_LARGE: shielded bundle ${i} is ${len} B > ${itemLimit} B`
        );
      }
      if (len === 0 || cursor + len > trailerOff) {
        throw new LecError("E-1103", `BLOCK_WIRE: shielded bundle ${i} length ${len} overruns the block body`);
      }
      const rawShielded = bytes.slice(cursor, cursor + len);
      cursor += len;
      const parsedShielded = hasShieldedV2Magic(rawShielded) ? parseShieldedBundleV2(rawShielded) : parseShieldedBundle(rawShielded);
      shieldedWeight += parsedShielded.actionWeight;
      if (shieldedWeight > SHIELDED_MAX_ACTION_WEIGHT) {
        throw new LecError(
          "E-1112",
          `shielded action weight ${shieldedWeight} > MAX_ACTION_WEIGHT=${SHIELDED_MAX_ACTION_WEIGHT}`
        );
      }
      shieldedBundles.push(rawShielded);
    }
  }
  const shieldedMints = [];
  if (wireVersion === 4) {
    if (cursor + 1 > trailerOff) throw new LecError("E-1103", "BLOCK_WIRE: missing mint_count in LECBLK4 body");
    const mintCount = bytes[cursor++];
    if (mintCount === 0) {
      throw new LecError(
        "E-1103",
        "BLOCK_WIRE: non-canonical LECBLK4 with zero shielded mints (encode without mints as LECBLK3/LECBLK2/LECBLK1)"
      );
    }
    if (mintCount > SHIELDED_MAX_MINTS_WIRE) {
      throw new LecError(
        "E-1112",
        `block carries ${mintCount} shielded mints; max ${SHIELDED_MAX_MINTS_WIRE}`
      );
    }
    for (let i = 0; i < mintCount; i++) {
      if (cursor + 4 > trailerOff) throw new LecError("E-1103", `BLOCK_WIRE: truncated shielded mint length at index ${i}`);
      const len = dv.getUint32(cursor, true);
      cursor += 4;
      if (len !== SHIELDED_MINT_RECORD_BYTES) {
        throw new LecError(
          "E-1103",
          `BLOCK_WIRE: shielded mint ${i} length ${len} != ${SHIELDED_MINT_RECORD_BYTES}`
        );
      }
      if (cursor + len > trailerOff) {
        throw new LecError("E-1103", `BLOCK_WIRE: shielded mint ${i} overruns the block body`);
      }
      const record = bytes.slice(cursor, cursor + len);
      cursor += len;
      parseShieldedMintRecord(record);
      shieldedMints.push(record);
    }
  }
  if (cursor !== trailerOff) {
    throw new LecError(
      "E-1103",
      `BLOCK_WIRE: ${trailerOff - cursor} trailing byte(s) between txs and trailer`
    );
  }
  return {
    header,
    headerBytes,
    bundles,
    publicTxs,
    shieldedBundles,
    shieldedMints,
    maspItems: [],
    maspProofCount: 0,
    shieldedWeight,
    wireVersion,
    totalBytes: bytes.length
  };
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
      const idx = ladder.findIndex((q2) => q2 >= existing.quantum);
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
function concat2(parts) {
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
    return concat2([encodeHead(2, value.length), value]);
  }
  if (typeof value === "string") {
    const bytes = utf8Encode(value);
    return concat2([encodeHead(3, bytes.length), bytes]);
  }
  if (Array.isArray(value)) {
    return concat2([encodeHead(4, value.length), ...value.map((v) => encodeInner(v, depth + 1))]);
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
    return concat2([encodeHead(5, encoded.length), ...encoded.flatMap((e) => [e.keyBytes, e.valueBytes])]);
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

// src/ledger-snapshot.ts
var B = (name) => ({ name, type: "blob" });
var G = (name) => ({ name, type: "big" });
var N = (name) => ({ name, type: "num" });
var T = (name) => ({ name, type: "text" });
var BT = (name) => ({ name, type: "bigtext" });
var LEDGER_TABLE_SPECS = {
  assets: {
    journal: "asset_undo",
    keyA: "asset_id",
    keyB: null,
    cols: [
      B("asset_id"),
      B("creator_pkh"),
      B("creator_pk"),
      B("creation_txid"),
      T("symbol"),
      T("name"),
      N("decimals"),
      G("initial_supply"),
      G("total_supply"),
      G("max_supply"),
      G("minted_total"),
      G("burned_total"),
      B("mint_authority_pkh"),
      B("freeze_authority_pkh"),
      N("metadata_mutable"),
      N("metadata_locked"),
      N("official_testnet"),
      B("icon_sha256"),
      T("icon_mime"),
      T("description"),
      B("metadata_hash"),
      N("holders"),
      N("created_height"),
      N("updated_height"),
      N("created_at")
    ]
  },
  asset_balances: {
    journal: "asset_undo",
    keyA: "asset_id",
    keyB: "owner_pkh",
    cols: [B("asset_id"), B("owner_pkh"), G("amount"), N("frozen"), N("updated_height")]
  },
  amm_pools: {
    journal: "amm_undo",
    keyA: "pair_id",
    keyB: null,
    cols: [
      B("pair_id"),
      B("asset_a"),
      B("asset_b"),
      G("reserve_a"),
      G("reserve_b"),
      G("lp_supply"),
      G("lp_locked"),
      T("k_last"),
      N("fee_bps"),
      N("created_height"),
      N("created_at"),
      N("last_swap_height"),
      N("swap_count"),
      BT("volume_a"),
      BT("volume_b")
    ]
  },
  amm_lp_balances: {
    journal: "amm_undo",
    keyA: "pair_id",
    keyB: "owner_pkh",
    cols: [B("pair_id"), B("owner_pkh"), G("lp"), N("updated_height")]
  }
};
function cellToJson(type, value) {
  if (value === null || value === void 0) return null;
  switch (type) {
    case "blob":
      return toHex(toBytes(value));
    case "big":
      return BigInt(typeof value === "number" ? Math.trunc(value) : String(value)).toString(10);
    case "num":
      return Number(value);
    case "text":
      return String(value);
    case "bigtext":
      return String(value);
  }
}
function serializeRow(kind, row) {
  const spec = LEDGER_TABLE_SPECS[kind];
  const obj = {};
  for (const c of spec.cols) {
    obj[c.name] = cellToJson(c.type, row[c.name]);
  }
  return JSON.stringify(obj);
}
function cellFromJson(type, value) {
  if (value === null || value === void 0) return null;
  switch (type) {
    case "blob":
      return toBlob(fromHex(String(value)));
    case "big":
      return Number(String(value));
    case "num":
      return Number(value);
    case "text":
      return String(value);
    case "bigtext":
      return String(value);
  }
}
function restoreRowFromSnapshot(sql, kind, json) {
  const spec = LEDGER_TABLE_SPECS[kind];
  const obj = JSON.parse(json);
  const vals = [];
  for (const c of spec.cols) vals.push(cellFromJson(c.type, obj[c.name]));
  const cols = spec.cols.map((c) => c.name).join(", ");
  const placeholders = spec.cols.map((_, i) => `?${i + 1}`).join(", ");
  sql.exec(`INSERT OR REPLACE INTO ${kind} (${cols}) VALUES (${placeholders})`, ...vals);
}
function deleteRowByKey(sql, kind, keyA, keyB) {
  const spec = LEDGER_TABLE_SPECS[kind];
  const a = toBlob(fromHex(keyA));
  if (spec.keyB) {
    sql.exec(`DELETE FROM ${kind} WHERE ${spec.keyA} = ?1 AND ${spec.keyB} = ?2`, a, toBlob(fromHex(keyB)));
  } else {
    sql.exec(`DELETE FROM ${kind} WHERE ${spec.keyA} = ?1`, a);
  }
}
function snapshotCurrentRow(sql, kind, keyA, keyB) {
  const spec = LEDGER_TABLE_SPECS[kind];
  const a = toBlob(fromHex(keyA));
  const row = spec.keyB ? queryOne(
    sql,
    `SELECT * FROM ${kind} WHERE ${spec.keyA} = ?1 AND ${spec.keyB} = ?2`,
    a,
    toBlob(fromHex(keyB))
  ) : queryOne(sql, `SELECT * FROM ${kind} WHERE ${spec.keyA} = ?1`, a);
  return row ? serializeRow(kind, row) : null;
}

// src/sql-ledger.ts
function hexOf(v) {
  return toHex(toBytes(v));
}
function hexOrNull(v) {
  return v === null || v === void 0 ? null : toHex(toBytes(v));
}
function bigOf(v) {
  return BigInt(typeof v === "number" ? Math.trunc(v) : String(v));
}
function assetRowFromSql(r) {
  return {
    asset_id: hexOf(r.asset_id),
    creator_pkh: hexOf(r.creator_pkh),
    creator_pk: hexOf(r.creator_pk),
    creation_txid: hexOf(r.creation_txid),
    symbol: String(r.symbol),
    name: String(r.name),
    decimals: Number(r.decimals),
    initial_supply: bigOf(r.initial_supply),
    total_supply: bigOf(r.total_supply),
    max_supply: bigOf(r.max_supply),
    minted_total: bigOf(r.minted_total),
    burned_total: bigOf(r.burned_total),
    mint_authority_pkh: hexOrNull(r.mint_authority_pkh),
    freeze_authority_pkh: hexOrNull(r.freeze_authority_pkh),
    metadata_mutable: Number(r.metadata_mutable) === 1,
    metadata_locked: Number(r.metadata_locked) === 1,
    official_testnet: Number(r.official_testnet) === 1,
    icon_sha256: hexOrNull(r.icon_sha256),
    icon_mime: r.icon_mime === null || r.icon_mime === void 0 ? null : String(r.icon_mime),
    description: String(r.description ?? ""),
    metadata_hash: hexOf(r.metadata_hash),
    holders: Number(r.holders),
    created_height: Number(r.created_height),
    updated_height: r.updated_height === null || r.updated_height === void 0 ? null : Number(r.updated_height),
    created_at: Number(r.created_at)
  };
}
function poolRowFromSql(r) {
  return {
    pair_id: hexOf(r.pair_id),
    asset_a: hexOf(r.asset_a),
    asset_b: hexOf(r.asset_b),
    reserve_a: bigOf(r.reserve_a),
    reserve_b: bigOf(r.reserve_b),
    lp_supply: bigOf(r.lp_supply),
    lp_locked: bigOf(r.lp_locked),
    k_last: String(r.k_last),
    fee_bps: Number(r.fee_bps),
    created_height: Number(r.created_height),
    created_at: Number(r.created_at),
    last_swap_height: r.last_swap_height === null || r.last_swap_height === void 0 ? null : Number(r.last_swap_height),
    swap_count: Number(r.swap_count),
    volume_a: bigOf(r.volume_a ?? "0"),
    volume_b: bigOf(r.volume_b ?? "0")
  };
}
function balanceRowFromSql(r) {
  return {
    amount: bigOf(r.amount),
    frozen: Number(r.frozen) === 1,
    updated_height: Number(r.updated_height)
  };
}
var ASSET_COLS = "asset_id, creator_pkh, creator_pk, creation_txid, symbol, name, decimals, initial_supply, total_supply, max_supply, minted_total, burned_total, mint_authority_pkh, freeze_authority_pkh, metadata_mutable, metadata_locked, official_testnet, icon_sha256, icon_mime, description, metadata_hash, holders, created_height, updated_height, created_at";
var POOL_COLS = "pair_id, asset_a, asset_b, reserve_a, reserve_b, lp_supply, lp_locked, k_last, fee_bps, created_height, created_at, last_swap_height, swap_count, volume_a, volume_b";
var SqlLedgerPort = class {
  constructor(sql, height) {
    this.sql = sql;
    this.height = height;
  }
  seq = 0;
  journal(kind, keyA, keyB) {
    const spec = LEDGER_TABLE_SPECS[kind];
    const prev = snapshotCurrentRow(this.sql, kind, keyA, keyB);
    this.sql.exec(
      `INSERT INTO ${spec.journal} (height, seq, tbl, key_a, key_b, prev_row) VALUES (?1, ?2, ?3, ?4, ?5, ?6)`,
      this.height,
      this.seq++,
      kind,
      keyA,
      keyB,
      prev
    );
  }
  getAsset(assetIdHex) {
    const r = queryOne(
      this.sql,
      `SELECT * FROM assets WHERE asset_id = ?1`,
      toBlob(fromHex(assetIdHex))
    );
    return r ? assetRowFromSql(r) : null;
  }
  countAssets() {
    return Number(queryOne(this.sql, `SELECT COUNT(*) AS c FROM assets`)?.c ?? 0);
  }
  putAsset(row) {
    this.journal("assets", row.asset_id, "");
    this.sql.exec(
      `INSERT OR REPLACE INTO assets (${ASSET_COLS}) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21, ?22, ?23, ?24, ?25)`,
      toBlob(fromHex(row.asset_id)),
      toBlob(fromHex(row.creator_pkh)),
      toBlob(fromHex(row.creator_pk)),
      toBlob(fromHex(row.creation_txid)),
      row.symbol,
      row.name,
      row.decimals,
      Number(row.initial_supply),
      Number(row.total_supply),
      Number(row.max_supply),
      Number(row.minted_total),
      Number(row.burned_total),
      row.mint_authority_pkh ? toBlob(fromHex(row.mint_authority_pkh)) : null,
      row.freeze_authority_pkh ? toBlob(fromHex(row.freeze_authority_pkh)) : null,
      row.metadata_mutable ? 1 : 0,
      row.metadata_locked ? 1 : 0,
      row.official_testnet ? 1 : 0,
      row.icon_sha256 ? toBlob(fromHex(row.icon_sha256)) : null,
      row.icon_mime,
      row.description,
      toBlob(fromHex(row.metadata_hash)),
      row.holders,
      row.created_height,
      row.updated_height,
      row.created_at
    );
  }
  getBalance(assetIdHex, ownerHex) {
    const r = queryOne(
      this.sql,
      `SELECT amount, frozen, updated_height FROM asset_balances WHERE asset_id = ?1 AND owner_pkh = ?2`,
      toBlob(fromHex(assetIdHex)),
      toBlob(fromHex(ownerHex))
    );
    return r ? balanceRowFromSql(r) : null;
  }
  putBalance(assetIdHex, ownerHex, row) {
    this.journal("asset_balances", assetIdHex, ownerHex);
    this.sql.exec(
      `INSERT OR REPLACE INTO asset_balances (asset_id, owner_pkh, amount, frozen, updated_height) VALUES (?1, ?2, ?3, ?4, ?5)`,
      toBlob(fromHex(assetIdHex)),
      toBlob(fromHex(ownerHex)),
      Number(row.amount),
      row.frozen ? 1 : 0,
      row.updated_height
    );
  }
  deleteBalance(assetIdHex, ownerHex) {
    this.journal("asset_balances", assetIdHex, ownerHex);
    this.sql.exec(
      `DELETE FROM asset_balances WHERE asset_id = ?1 AND owner_pkh = ?2`,
      toBlob(fromHex(assetIdHex)),
      toBlob(fromHex(ownerHex))
    );
  }
  getIcon(sha256Hex) {
    const r = queryOne(
      this.sql,
      `SELECT sha256, mime, width, height, byte_len FROM asset_icons WHERE sha256 = ?1`,
      toBlob(fromHex(sha256Hex))
    );
    if (!r) return null;
    return {
      sha256: hexOf(r.sha256),
      mime: String(r.mime),
      width: Number(r.width),
      height: Number(r.height),
      byte_len: Number(r.byte_len)
    };
  }
  countIcons() {
    return Number(queryOne(this.sql, `SELECT COUNT(*) AS c FROM asset_icons`)?.c ?? 0);
  }
  iconStoreBytes() {
    return Number(queryOne(this.sql, `SELECT COALESCE(SUM(byte_len), 0) AS s FROM asset_icons`)?.s ?? 0);
  }
  putIcon(meta, bytes, createdAt) {
    this.sql.exec(
      `INSERT OR REPLACE INTO asset_icons (sha256, mime, width, height, byte_len, bytes, created_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)`,
      toBlob(fromHex(meta.sha256)),
      meta.mime,
      meta.width,
      meta.height,
      meta.byte_len,
      toBlob(bytes),
      createdAt
    );
  }
  getPool(pairIdHex) {
    const r = queryOne(
      this.sql,
      `SELECT * FROM amm_pools WHERE pair_id = ?1`,
      toBlob(fromHex(pairIdHex))
    );
    return r ? poolRowFromSql(r) : null;
  }
  countPools() {
    return Number(queryOne(this.sql, `SELECT COUNT(*) AS c FROM amm_pools`)?.c ?? 0);
  }
  putPool(row) {
    this.journal("amm_pools", row.pair_id, "");
    this.sql.exec(
      `INSERT OR REPLACE INTO amm_pools (${POOL_COLS}) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)`,
      toBlob(fromHex(row.pair_id)),
      toBlob(fromHex(row.asset_a)),
      toBlob(fromHex(row.asset_b)),
      Number(row.reserve_a),
      Number(row.reserve_b),
      Number(row.lp_supply),
      Number(row.lp_locked),
      row.k_last,
      row.fee_bps,
      row.created_height,
      row.created_at,
      row.last_swap_height,
      row.swap_count,
      row.volume_a.toString(),
      row.volume_b.toString()
    );
  }
  deletePool(pairIdHex) {
    this.journal("amm_pools", pairIdHex, "");
    this.sql.exec(`DELETE FROM amm_pools WHERE pair_id = ?1`, toBlob(fromHex(pairIdHex)));
  }
  getLp(pairIdHex, ownerHex) {
    const r = queryOne(
      this.sql,
      `SELECT lp, updated_height FROM amm_lp_balances WHERE pair_id = ?1 AND owner_pkh = ?2`,
      toBlob(fromHex(pairIdHex)),
      toBlob(fromHex(ownerHex))
    );
    if (!r) return null;
    return { lp: bigOf(r.lp), updated_height: Number(r.updated_height) };
  }
  putLp(pairIdHex, ownerHex, row) {
    this.journal("amm_lp_balances", pairIdHex, ownerHex);
    this.sql.exec(
      `INSERT OR REPLACE INTO amm_lp_balances (pair_id, owner_pkh, lp, updated_height) VALUES (?1, ?2, ?3, ?4)`,
      toBlob(fromHex(pairIdHex)),
      toBlob(fromHex(ownerHex)),
      Number(row.lp),
      row.updated_height
    );
  }
  deleteLp(pairIdHex, ownerHex) {
    this.journal("amm_lp_balances", pairIdHex, ownerHex);
    this.sql.exec(
      `DELETE FROM amm_lp_balances WHERE pair_id = ?1 AND owner_pkh = ?2`,
      toBlob(fromHex(pairIdHex)),
      toBlob(fromHex(ownerHex))
    );
  }
  sumLp(pairIdHex) {
    const r = queryOne(
      this.sql,
      `SELECT COALESCE(SUM(lp), 0) AS s FROM amm_lp_balances WHERE pair_id = ?1`,
      toBlob(fromHex(pairIdHex))
    );
    return bigOf(r?.s ?? 0);
  }
  getUtxo(txidHex, vout) {
    const r = queryOne(
      this.sql,
      `SELECT account_id, value_lem, spent_at FROM public_utxos WHERE txid = ?1 AND vout = ?2`,
      toBlob(fromHex(txidHex)),
      vout
    );
    if (!r) return null;
    return {
      accountIdHex: hexOf(r.account_id),
      valueLem: bigOf(r.value_lem),
      spent: r.spent_at !== null && r.spent_at !== void 0
    };
  }
  spendUtxo(txidHex, vout, spentByTxidHex, nowSec) {
    this.sql.exec(
      `UPDATE public_utxos SET spent_at = ?1, spent_txid = ?2 WHERE txid = ?3 AND vout = ?4 AND spent_at IS NULL`,
      nowSec,
      toBlob(fromHex(spentByTxidHex)),
      toBlob(fromHex(txidHex)),
      vout
    );
  }
  insertUtxo(txidHex, vout, accountIdHex, valueLem, height) {
    this.sql.exec(
      `INSERT INTO public_utxos (txid, vout, account_id, value_lem, height, spent_at, spent_txid) VALUES (?1, ?2, ?3, ?4, ?5, NULL, NULL)`,
      toBlob(fromHex(txidHex)),
      vout,
      toBlob(fromHex(accountIdHex)),
      Number(valueLem),
      height
    );
  }
  recordFee(txidHex, assetIdHex, payerPkhHex, feeLem, height, nowSec) {
    this.sql.exec(
      `INSERT INTO asset_fees (txid, asset_id, payer_pkh, fee_lem, height, created_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6)`,
      toBlob(fromHex(txidHex)),
      toBlob(fromHex(assetIdHex)),
      toBlob(fromHex(payerPkhHex)),
      Number(feeLem),
      height,
      nowSec
    );
  }
  totalBurnedLem() {
    const r = queryOne(this.sql, `SELECT COALESCE(SUM(fee_lem), 0) AS t FROM asset_fees`);
    return bigOf(r?.t ?? 0);
  }
  ammLecReserveLem() {
    const r = queryOne(
      this.sql,
      `SELECT COALESCE(SUM(reserve_a), 0) AS t FROM amm_pools WHERE asset_a = ?1`,
      toBlob(fromHex(LEC_ASSET_ID_HEX))
    );
    return bigOf(r?.t ?? 0);
  }
};
function readLedgerTablesFromSql(sql) {
  const assets = queryAll(sql, `SELECT * FROM assets`).map(assetRowFromSql);
  const balances = queryAll(sql, `SELECT * FROM asset_balances`).map((r) => ({
    assetIdHex: hexOf(r.asset_id),
    ownerHex: hexOf(r.owner_pkh),
    row: balanceRowFromSql(r)
  }));
  const icons = queryAll(
    sql,
    `SELECT sha256, mime, width, height, byte_len FROM asset_icons`
  ).map((r) => ({
    sha256: hexOf(r.sha256),
    mime: String(r.mime),
    width: Number(r.width),
    height: Number(r.height),
    byte_len: Number(r.byte_len)
  }));
  const pools = queryAll(sql, `SELECT * FROM amm_pools`).map(poolRowFromSql);
  const lps = queryAll(sql, `SELECT * FROM amm_lp_balances`).map((r) => ({
    pairIdHex: hexOf(r.pair_id),
    ownerHex: hexOf(r.owner_pkh),
    row: { lp: bigOf(r.lp), updated_height: Number(r.updated_height) }
  }));
  const burned = queryOne(sql, `SELECT COALESCE(SUM(fee_lem), 0) AS t FROM asset_fees`);
  return { assets, balances, icons, pools, lps, burnedLem: bigOf(burned?.t ?? 0) };
}

// src/memory-ledger.ts
var OverlayUtxoAccess = class {
  constructor(base) {
    this.base = base;
  }
  overrides = /* @__PURE__ */ new Map();
  get(txidHex, vout) {
    const key = `${txidHex.toLowerCase()}:${vout}`;
    if (this.overrides.has(key)) return this.overrides.get(key);
    return this.base(txidHex, vout);
  }
  spend(txidHex, vout) {
    const key = `${txidHex.toLowerCase()}:${vout}`;
    const prev = this.get(txidHex, vout);
    if (prev) this.overrides.set(key, { ...prev, spent: true });
  }
  insert(txidHex, vout, accountIdHex, valueLem) {
    this.overrides.set(`${txidHex.toLowerCase()}:${vout}`, {
      accountIdHex: accountIdHex.toLowerCase(),
      valueLem,
      spent: false
    });
  }
};
var balKey = (assetIdHex, ownerHex) => `${assetIdHex}:${ownerHex}`;
var lpKey = (pairIdHex, ownerHex) => `${pairIdHex}:${ownerHex}`;
var MemoryLedgerPort = class {
  constructor(utxos, opts = {}) {
    this.utxos = utxos;
    this.burnedLem = opts.burnedLem ?? 0n;
  }
  assets = /* @__PURE__ */ new Map();
  balances = /* @__PURE__ */ new Map();
  icons = /* @__PURE__ */ new Map();
  pools = /* @__PURE__ */ new Map();
  lp = /* @__PURE__ */ new Map();
  burnedLem;
  getAsset(assetIdHex) {
    return this.assets.get(assetIdHex) ?? null;
  }
  countAssets() {
    return this.assets.size;
  }
  putAsset(row) {
    this.assets.set(row.asset_id, { ...row });
  }
  getBalance(assetIdHex, ownerHex) {
    return this.balances.get(balKey(assetIdHex, ownerHex)) ?? null;
  }
  putBalance(assetIdHex, ownerHex, row) {
    this.balances.set(balKey(assetIdHex, ownerHex), { ...row });
  }
  deleteBalance(assetIdHex, ownerHex) {
    this.balances.delete(balKey(assetIdHex, ownerHex));
  }
  getIcon(sha256Hex) {
    return this.icons.get(sha256Hex) ?? null;
  }
  countIcons() {
    return this.icons.size;
  }
  iconStoreBytes() {
    let s = 0;
    for (const i of this.icons.values()) s += i.byte_len;
    return s;
  }
  putIcon(meta) {
    this.icons.set(meta.sha256, { ...meta });
  }
  getPool(pairIdHex) {
    return this.pools.get(pairIdHex) ?? null;
  }
  countPools() {
    return this.pools.size;
  }
  putPool(row) {
    this.pools.set(row.pair_id, { ...row });
  }
  deletePool(pairIdHex) {
    this.pools.delete(pairIdHex);
  }
  getLp(pairIdHex, ownerHex) {
    return this.lp.get(lpKey(pairIdHex, ownerHex)) ?? null;
  }
  putLp(pairIdHex, ownerHex, row) {
    this.lp.set(lpKey(pairIdHex, ownerHex), { ...row });
  }
  deleteLp(pairIdHex, ownerHex) {
    this.lp.delete(lpKey(pairIdHex, ownerHex));
  }
  sumLp(pairIdHex) {
    let s = 0n;
    for (const [k, v] of this.lp) {
      if (k.startsWith(`${pairIdHex}:`)) s += v.lp;
    }
    return s;
  }
  getUtxo(txidHex, vout) {
    return this.utxos.get(txidHex, vout);
  }
  spendUtxo(txidHex, vout, spentByTxidHex, nowSec) {
    this.utxos.spend(txidHex, vout, spentByTxidHex, nowSec);
  }
  insertUtxo(txidHex, vout, accountIdHex, valueLem, height) {
    this.utxos.insert(txidHex, vout, accountIdHex, valueLem, height);
  }
  recordFee(_txidHex, _assetIdHex, _payerPkhHex, feeLem) {
    this.burnedLem += feeLem;
  }
  totalBurnedLem() {
    return this.burnedLem;
  }
  ammLecReserveLem() {
    let s = 0n;
    for (const p of this.pools.values()) {
      if (p.asset_a === LEC_ASSET_ID_HEX) s += p.reserve_a;
    }
    return s;
  }
};
function bigFromJson(v) {
  return BigInt(v === null || v === void 0 ? "0" : String(v));
}
function strOrNull(v) {
  return v === null || v === void 0 ? null : String(v);
}
function assetFromSnapshot(json) {
  const o = JSON.parse(json);
  return {
    asset_id: String(o.asset_id),
    creator_pkh: String(o.creator_pkh),
    creator_pk: String(o.creator_pk),
    creation_txid: String(o.creation_txid),
    symbol: String(o.symbol),
    name: String(o.name),
    decimals: Number(o.decimals),
    initial_supply: bigFromJson(o.initial_supply),
    total_supply: bigFromJson(o.total_supply),
    max_supply: bigFromJson(o.max_supply),
    minted_total: bigFromJson(o.minted_total),
    burned_total: bigFromJson(o.burned_total),
    mint_authority_pkh: strOrNull(o.mint_authority_pkh),
    freeze_authority_pkh: strOrNull(o.freeze_authority_pkh),
    metadata_mutable: Number(o.metadata_mutable) === 1,
    metadata_locked: Number(o.metadata_locked) === 1,
    official_testnet: Number(o.official_testnet) === 1,
    icon_sha256: strOrNull(o.icon_sha256),
    icon_mime: o.icon_mime === null || o.icon_mime === void 0 ? null : String(o.icon_mime),
    description: String(o.description ?? ""),
    metadata_hash: String(o.metadata_hash),
    holders: Number(o.holders),
    created_height: Number(o.created_height),
    updated_height: o.updated_height === null || o.updated_height === void 0 ? null : Number(o.updated_height),
    created_at: Number(o.created_at)
  };
}
function balanceFromSnapshot(json) {
  const o = JSON.parse(json);
  return { amount: bigFromJson(o.amount), frozen: Number(o.frozen) === 1, updated_height: Number(o.updated_height) };
}
function poolFromSnapshot(json) {
  const o = JSON.parse(json);
  return {
    pair_id: String(o.pair_id),
    asset_a: String(o.asset_a),
    asset_b: String(o.asset_b),
    reserve_a: bigFromJson(o.reserve_a),
    reserve_b: bigFromJson(o.reserve_b),
    lp_supply: bigFromJson(o.lp_supply),
    lp_locked: bigFromJson(o.lp_locked),
    k_last: String(o.k_last),
    fee_bps: Number(o.fee_bps),
    created_height: Number(o.created_height),
    created_at: Number(o.created_at),
    last_swap_height: o.last_swap_height === null || o.last_swap_height === void 0 ? null : Number(o.last_swap_height),
    swap_count: Number(o.swap_count),
    volume_a: bigFromJson(o.volume_a),
    volume_b: bigFromJson(o.volume_b)
  };
}
function lpFromSnapshot(json) {
  const o = JSON.parse(json);
  return { lp: bigFromJson(o.lp), updated_height: Number(o.updated_height) };
}
function memoryLedgerFromSql(sql, utxos, opts = {}) {
  const tables = readLedgerTablesFromSql(sql);
  let burnedLem = tables.burnedLem;
  const port = new MemoryLedgerPort(utxos, { burnedLem });
  for (const a of tables.assets) port.assets.set(a.asset_id, { ...a });
  for (const b of tables.balances) port.balances.set(balKey(b.assetIdHex, b.ownerHex), { ...b.row });
  for (const i of tables.icons) port.icons.set(i.sha256, { ...i });
  for (const p of tables.pools) port.pools.set(p.pair_id, { ...p });
  for (const l of tables.lps) port.lp.set(lpKey(l.pairIdHex, l.ownerHex), { ...l.row });
  if (opts.forkHeight !== void 0) {
    const fork = opts.forkHeight;
    const assetUndo = queryAll(
      sql,
      `SELECT tbl, key_a, key_b, prev_row FROM asset_undo WHERE height > ?1 ORDER BY id DESC`,
      fork
    );
    for (const u of assetUndo) {
      if (u.tbl === "assets") {
        if (u.prev_row === null) port.assets.delete(String(u.key_a));
        else port.assets.set(String(u.key_a), assetFromSnapshot(String(u.prev_row)));
      } else if (u.tbl === "asset_balances") {
        const k = balKey(String(u.key_a), String(u.key_b));
        if (u.prev_row === null) port.balances.delete(k);
        else port.balances.set(k, balanceFromSnapshot(String(u.prev_row)));
      }
    }
    const ammUndo = queryAll(
      sql,
      `SELECT tbl, key_a, key_b, prev_row FROM amm_undo WHERE height > ?1 ORDER BY id DESC`,
      fork
    );
    for (const u of ammUndo) {
      if (u.tbl === "amm_pools") {
        if (u.prev_row === null) port.pools.delete(String(u.key_a));
        else port.pools.set(String(u.key_a), poolFromSnapshot(String(u.prev_row)));
      } else if (u.tbl === "amm_lp_balances") {
        const k = lpKey(String(u.key_a), String(u.key_b));
        if (u.prev_row === null) port.lp.delete(k);
        else port.lp.set(k, lpFromSnapshot(String(u.prev_row)));
      }
    }
    const burnRow = queryAll(
      sql,
      `SELECT fee_lem FROM asset_fees WHERE height <= ?1`,
      fork
    );
    burnedLem = 0n;
    for (const r of burnRow) burnedLem += BigInt(Number(r.fee_lem));
    port.burnedLem = burnedLem;
  }
  return port;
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
          queries: queries.map((q2) => ({ query: q2.query, params: this.encodeParams(q2.params ?? []) }))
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

// src/nct.ts
var NCT_DEPTH = 32;
var NCT_FRONTIER_BYTES = NCT_DEPTH * 32;
var NCT_SUBTREE_HEIGHT = 16;
var NCT_SUBTREE_LEAVES = 1 << NCT_SUBTREE_HEIGHT;
var NCT_MAX_LEAVES = 2 ** NCT_DEPTH;
function emptyNctState() {
  const roots = emptyRootsBn254();
  const frontier = new Array(NCT_DEPTH);
  for (let l = 0; l < NCT_DEPTH; l++) frontier[l] = roots[l];
  return { treeSize: 0, frontier };
}
function bitAt(value, level) {
  return Math.floor(value / 2 ** level) & 1;
}
function nctRootFromFrontier(treeSize, frontier) {
  if (!Number.isSafeInteger(treeSize) || treeSize < 0 || treeSize > NCT_MAX_LEAVES) {
    throw new RangeError(`nctRootFromFrontier: bad treeSize ${String(treeSize)}`);
  }
  if (frontier.length !== NCT_DEPTH) {
    throw new RangeError(`nctRootFromFrontier: frontier must have ${NCT_DEPTH} entries`);
  }
  const roots = emptyRootsBn254();
  let cur = 0n;
  for (let l = 0; l < NCT_DEPTH; l++) {
    if (bitAt(treeSize, l) === 1) {
      cur = merkleNode(l, frontier[l], cur);
    } else {
      cur = merkleNode(l, cur, roots[l]);
    }
  }
  return cur;
}
function nctRoot(state) {
  return nctRootFromFrontier(state.treeSize, state.frontier);
}
function nctRootHex(state) {
  return frToLeHex(nctRoot(state));
}
function appendNctLeaves(state, leaves) {
  const roots = emptyRootsBn254();
  const frontier = state.frontier.slice();
  let size = state.treeSize;
  let hashes = 0;
  const completedSubtrees = [];
  for (const leaf of leaves) {
    if (typeof leaf !== "bigint" || leaf < 0n || leaf >= BN254_FR_MODULUS) {
      throw new RangeError("appendNctLeaves: leaf is not a canonical BN254 Fr element");
    }
    if (size >= NCT_MAX_LEAVES) {
      throw new RangeError("appendNctLeaves: tree is full (2^32 leaves)");
    }
    let cur = leaf;
    let l = 0;
    let pos = size;
    while (l < NCT_DEPTH && bitAt(pos, l) === 1) {
      const left = frontier[l];
      if (left >= BN254_FR_MODULUS) {
        throw new Error(`appendNctLeaves: frontier[${l}] is not a canonical Fr element`);
      }
      cur = merkleNode(l, left, cur);
      hashes += 1;
      l += 1;
    }
    if (l >= NCT_DEPTH) throw new Error("appendNctLeaves: tree overflow");
    frontier[l] = cur;
    for (let k = 0; k < l; k++) frontier[k] = roots[k];
    pos += 1;
    size = pos;
    if (size % NCT_SUBTREE_LEAVES === 0) {
      completedSubtrees.push({
        index: size / NCT_SUBTREE_LEAVES - 1,
        root: frontier[NCT_SUBTREE_HEIGHT],
        leafCount: NCT_SUBTREE_LEAVES,
        completedTreeSize: size
      });
    }
  }
  nctRootFromFrontier(size, frontier);
  hashes += NCT_DEPTH;
  return { state: { treeSize: size, frontier }, completedSubtrees, hashes };
}
function encodeNctFrontier(frontier) {
  if (frontier.length !== NCT_DEPTH) {
    throw new RangeError(`encodeNctFrontier: expected ${NCT_DEPTH} entries`);
  }
  const out = new Uint8Array(NCT_FRONTIER_BYTES);
  for (let l = 0; l < NCT_DEPTH; l++) out.set(frToLe32(frontier[l]), l * 32);
  return out;
}
function decodeNctFrontier(blob) {
  if (blob.length !== NCT_FRONTIER_BYTES) {
    throw new RangeError(`decodeNctFrontier: expected ${NCT_FRONTIER_BYTES} B, got ${blob.length} B`);
  }
  const frontier = new Array(NCT_DEPTH);
  for (let l = 0; l < NCT_DEPTH; l++) {
    const v = le32ToFrCanonical(blob.subarray(l * 32, l * 32 + 32));
    if (v === null) {
      throw new RangeError(`decodeNctFrontier: frontier[${l}] is not a canonical BN254 Fr element`);
    }
    frontier[l] = v;
  }
  return frontier;
}
function snapshotNctState(state) {
  return {
    prevTreeSize: state.treeSize,
    prevFrontierBlob: encodeNctFrontier(state.frontier),
    prevNoteRoot: nctRootHex(state)
  };
}
var EMPTY_NCT_ROOT_HEX = frToLeHex(emptyRootsBn254()[32]);
var NCT_SCHEMA_STATEMENTS = [
  `CREATE TABLE IF NOT EXISTS nct_frontier (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    tree_size INTEGER NOT NULL,
    note_root TEXT NOT NULL,
    frontier BLOB NOT NULL CHECK(length(frontier) = 1024),
    updated_height INTEGER NOT NULL
  ) WITHOUT ROWID`,
  `CREATE TABLE IF NOT EXISTS nct_subtrees (
    subtree_index INTEGER PRIMARY KEY,
    root TEXT NOT NULL,
    leaf_count INTEGER NOT NULL,
    completing_height INTEGER NOT NULL,
    completing_hash TEXT NOT NULL
  ) WITHOUT ROWID`,
  `CREATE TABLE IF NOT EXISTS shielded_nullifiers (
    nf BLOB PRIMARY KEY,
    height INTEGER NOT NULL,
    block_hash BLOB NOT NULL,
    leaf_index INTEGER NOT NULL
  ) WITHOUT ROWID`,
  `CREATE TABLE IF NOT EXISTS valid_anchors (
    anchor TEXT PRIMARY KEY,
    height INTEGER NOT NULL,
    tree_size INTEGER NOT NULL
  ) WITHOUT ROWID`,
  // Phase 8B Wave 7C-3 — every appended BN254 note commitment (leaf cell) with its
  // provenance. Phase 14C extended the CHECK vocabulary to all MASP v3 sources
  // (`masp_tx` = LECS3 outputs, `mint_v3` = LECM3 faucet / LECMA1 mint outputs,
  // `swap_lp` / `coinbase_shielded` reserved) so a brand-new DB created purely from
  // this base DDL accepts the same values as `migrateNctLeavesForMasp()`. Legacy
  // sources: `mint` = client-blind shielded faucet mint record, `shielded_tx` =
  // `LECS1` bundle `cm_out`, `shield` = Phase 9 `LECT1 kind=3` deposit. Rolled back
  // with the NCT on reorg (`height > forkHeight`). `UNIQUE(cm)` (nct_leaves_cm_unique)
  // closes Faerie-Gold: one commitment can only ever occupy one leaf position.
  `CREATE TABLE IF NOT EXISTS nct_leaves (
    leaf_index INTEGER PRIMARY KEY,
    cm BLOB NOT NULL CHECK(length(cm) = 32),
    height INTEGER NOT NULL,
    source TEXT NOT NULL CHECK(source IN ('mint','shielded_tx','shield','masp_tx','mint_v3','swap_lp','coinbase_shielded')),
    txid BLOB NOT NULL CHECK(length(txid) = 32)
  ) WITHOUT ROWID`,
  `CREATE INDEX IF NOT EXISTS nct_leaves_height ON nct_leaves(height)`,
  `CREATE UNIQUE INDEX IF NOT EXISTS nct_leaves_cm_unique ON nct_leaves(cm)`,
  `CREATE TABLE IF NOT EXISTS nct_undo (
    height INTEGER PRIMARY KEY,
    prev_tree_size INTEGER NOT NULL,
    prev_frontier_blob BLOB NOT NULL CHECK(length(prev_frontier_blob) = 1024),
    prev_note_root TEXT NOT NULL,
    prev_nullifier_root TEXT NOT NULL,
    added_nfs_blob BLOB
  ) WITHOUT ROWID`,
  `CREATE TABLE IF NOT EXISTS shielded_txs (
    txid BLOB PRIMARY KEY,
    kind INTEGER NOT NULL,
    height INTEGER NOT NULL,
    raw BLOB NOT NULL CHECK(length(raw) <= 32768),
    received_at INTEGER NOT NULL,
    bundle_version INTEGER NOT NULL DEFAULT 1
  )`,
  `CREATE INDEX IF NOT EXISTS shielded_txs_height ON shielded_txs(height)`,
  `CREATE TABLE IF NOT EXISTS shielded_pending (
    txid BLOB PRIMARY KEY,
    kind INTEGER NOT NULL,
    fee_lem TEXT NOT NULL,
    raw BLOB NOT NULL CHECK(length(raw) <= 32768),
    received_at INTEGER NOT NULL,
    verified INTEGER NOT NULL DEFAULT 0 CHECK (verified IN (0,1)),
    bundle_version INTEGER NOT NULL DEFAULT 1
  ) WITHOUT ROWID`,
  `CREATE TABLE IF NOT EXISTS pending_shielded_nullifiers (
    nf BLOB PRIMARY KEY,
    txid BLOB NOT NULL,
    expires_at INTEGER NOT NULL
  ) WITHOUT ROWID`
];
function loadNctState(sql) {
  const row = queryOne(
    sql,
    `SELECT tree_size, note_root, frontier, updated_height FROM nct_frontier WHERE id = 1`
  );
  if (!row) {
    const st = emptyNctState();
    return {
      ...st,
      rootHex: EMPTY_NCT_ROOT_HEX,
      updatedHeight: 0,
      exists: false
    };
  }
  const frontier = decodeNctFrontier(toBytes(row.frontier));
  const state = { treeSize: Number(row.tree_size), frontier };
  const derived = nctRootHex(state);
  if (derived !== String(row.note_root).toLowerCase()) {
    throw new Error(
      `nct_frontier corrupt: stored note_root ${String(row.note_root)} != frontier-derived ${derived}`
    );
  }
  return { ...state, rootHex: derived, updatedHeight: Number(row.updated_height), exists: true };
}
function writeNctState(sql, state, height) {
  const rootHex = nctRootHex(state);
  const blob = toBlob(encodeNctFrontier(state.frontier));
  sql.exec(
    `INSERT INTO nct_frontier (id, tree_size, note_root, frontier, updated_height) VALUES (1, ?1, ?2, ?3, ?4)
     ON CONFLICT(id) DO UPDATE SET tree_size = excluded.tree_size, note_root = excluded.note_root,
       frontier = excluded.frontier, updated_height = excluded.updated_height`,
    state.treeSize,
    rootHex,
    blob,
    height
  );
  return rootHex;
}
function recordNctSubtree(sql, sub, height, blockHashHex) {
  sql.exec(
    `INSERT INTO nct_subtrees (subtree_index, root, leaf_count, completing_height, completing_hash)
     VALUES (?1, ?2, ?3, ?4, ?5) ON CONFLICT(subtree_index) DO NOTHING`,
    sub.index,
    frToLeHex(sub.root),
    sub.leafCount,
    height,
    blockHashHex
  );
}
var NCT_LEAF_SOURCES = [
  "mint",
  "shielded_tx",
  "shield",
  "masp_tx",
  "mint_v3",
  "swap_lp",
  "coinbase_shielded"
];
function isNctLeafSource(v) {
  return typeof v === "string" && NCT_LEAF_SOURCES.includes(v);
}
function recordNctLeaf(sql, leaf) {
  if (!Number.isSafeInteger(leaf.leafIndex) || leaf.leafIndex < 0 || leaf.leafIndex >= NCT_MAX_LEAVES) {
    throw new RangeError(`recordNctLeaf: bad leafIndex ${String(leaf.leafIndex)}`);
  }
  if (leaf.cm.length !== 32) throw new RangeError("recordNctLeaf: cm must be 32 bytes");
  if (leaf.txid.length !== 32) throw new RangeError("recordNctLeaf: txid must be 32 bytes");
  if (!isNctLeafSource(leaf.source)) {
    throw new RangeError("recordNctLeaf: bad source");
  }
  sql.exec(
    `INSERT INTO nct_leaves (leaf_index, cm, height, source, txid) VALUES (?1, ?2, ?3, ?4, ?5)`,
    leaf.leafIndex,
    toBlob(leaf.cm),
    leaf.height,
    leaf.source,
    toBlob(leaf.txid)
  );
}
function listNctLeaves(sql, from, limit) {
  const rows = queryAll(
    sql,
    `SELECT leaf_index, cm, height, source, txid FROM nct_leaves
      WHERE leaf_index >= ?1 ORDER BY leaf_index ASC LIMIT ?2`,
    from,
    limit
  );
  return rows.map((r) => ({
    leaf_index: Number(r.leaf_index),
    cm_hex: toHex(toBytes(r.cm)),
    height: Number(r.height),
    source: isNctLeafSource(r.source) ? r.source : "shielded_tx",
    txid_hex: toHex(toBytes(r.txid))
  }));
}
function countNctLeavesBySource(sql) {
  const out = { mint: 0, shielded_tx: 0, shield: 0 };
  for (const r of queryAll(
    sql,
    `SELECT source, COUNT(*) AS c FROM nct_leaves GROUP BY source`
  )) {
    if (isNctLeafSource(r.source) && Number(r.c) > 0) out[r.source] = Number(r.c);
  }
  return out;
}
function countNctLeaves(sql) {
  return Number(queryOne(sql, `SELECT COUNT(*) AS c FROM nct_leaves`)?.c ?? 0);
}
function nctLeafExists(sql, cm) {
  return queryOne(sql, `SELECT leaf_index FROM nct_leaves WHERE cm = ?1 LIMIT 1`, toBlob(cm)) !== null;
}
function recordValidAnchor(sql, anchorHex, height, treeSize) {
  sql.exec(
    `INSERT INTO valid_anchors (anchor, height, tree_size) VALUES (?1, ?2, ?3) ON CONFLICT(anchor) DO NOTHING`,
    anchorHex.toLowerCase(),
    height,
    treeSize
  );
}
function isValidAnchor(sql, anchorHex) {
  const a = anchorHex.toLowerCase();
  if (a === EMPTY_NCT_ROOT_HEX) return true;
  const row = queryOne(sql, `SELECT anchor FROM valid_anchors WHERE anchor = ?1`, a);
  return row !== null;
}
function rollbackShieldedState(sql, forkHeight) {
  const undoRow = queryOne(
    sql,
    `SELECT height, prev_tree_size, prev_frontier_blob, prev_note_root, prev_nullifier_root, added_nfs_blob
       FROM nct_undo WHERE height > ?1 ORDER BY height ASC LIMIT 1`,
    forkHeight
  );
  sql.exec(`DELETE FROM nct_subtrees WHERE completing_height > ?1`, forkHeight);
  sql.exec(`DELETE FROM shielded_nullifiers WHERE height > ?1`, forkHeight);
  sql.exec(`DELETE FROM valid_anchors WHERE height > ?1 AND height > 0`, forkHeight);
  sql.exec(`DELETE FROM shielded_txs WHERE height > ?1`, forkHeight);
  sql.exec(`DELETE FROM nct_leaves WHERE height > ?1`, forkHeight);
  sql.exec(`DELETE FROM nct_undo WHERE height > ?1`, forkHeight);
  if (!undoRow) {
    return { restored: false, prevNoteRoot: null, prevNullifierRoot: null };
  }
  const state = {
    treeSize: Number(undoRow.prev_tree_size),
    frontier: decodeNctFrontier(toBytes(undoRow.prev_frontier_blob))
  };
  const rootHex = nctRootHex(state);
  if (state.treeSize > 0 && rootHex !== String(undoRow.prev_note_root).toLowerCase()) {
    throw new Error("nct_undo corrupt: prev_note_root does not match prev_frontier_blob");
  }
  const blob = toBlob(encodeNctFrontier(state.frontier));
  sql.exec(
    `INSERT INTO nct_frontier (id, tree_size, note_root, frontier, updated_height) VALUES (1, ?1, ?2, ?3, ?4)
     ON CONFLICT(id) DO UPDATE SET tree_size = excluded.tree_size, note_root = excluded.note_root,
       frontier = excluded.frontier, updated_height = excluded.updated_height`,
    state.treeSize,
    rootHex,
    blob,
    forkHeight
  );
  return {
    restored: true,
    prevNoteRoot: String(undoRow.prev_note_root).toLowerCase(),
    prevNullifierRoot: String(undoRow.prev_nullifier_root).toLowerCase()
  };
}
function encodeAddedNullifiers(nfs) {
  const out = new Uint8Array(nfs.length * 32);
  for (let i = 0; i < nfs.length; i++) {
    if (nfs[i].length !== 32) throw new Error("encodeAddedNullifiers: nf must be 32 bytes");
    out.set(nfs[i], i * 32);
  }
  return out;
}
function computeShieldedTxid(raw) {
  const domain = new TextEncoder().encode("LECS1_TXID_V1");
  const buf = new Uint8Array(domain.length + raw.length);
  buf.set(domain, 0);
  buf.set(raw, domain.length);
  return sha256(buf);
}

// src/chain-do.ts
var MAX_IDEMPOTENCY_ROWS = 4096;
var MAX_SYNC_BRANCH_BLOCKS = 1e4;
var MAX_SYNC_BRANCH_BUNDLE_BYTES = 16 * 1024 * 1024;
var EMPTY_NOTE_TREE_ROOT_HEX = "64a00486748725e63b49b556f9d0d763e8b53fcbc5fdc0733b91ec25ae16de0f";
var ZERO_NOTE_ROOT_HEX = "00".repeat(32);
function canonicalNoteRoot(noteTreeSize, noteRoot) {
  const size = typeof noteTreeSize === "bigint" ? Number(noteTreeSize) : noteTreeSize;
  const root = noteRoot.toLowerCase();
  if (size === 0 && root === ZERO_NOTE_ROOT_HEX) return EMPTY_NOTE_TREE_ROOT_HEX;
  return root;
}
function noteRootMatchesHeader(noteTreeSize, stateNoteRoot, headerNoteRoot) {
  const size = typeof noteTreeSize === "bigint" ? Number(noteTreeSize) : noteTreeSize;
  const header = headerNoteRoot.toLowerCase();
  const state = stateNoteRoot.toLowerCase();
  if (size === 0) {
    if (header === EMPTY_NOTE_TREE_ROOT_HEX || header === ZERO_NOTE_ROOT_HEX) return true;
    return header === state;
  }
  return header === state;
}
var MASP_SCHEMA_STATEMENTS = [
  `CREATE TABLE IF NOT EXISTS masp_value_pools (
    asset_id_hex TEXT PRIMARY KEY CHECK(length(asset_id_hex) = 64),
    asset_tag_hex TEXT NOT NULL UNIQUE CHECK(length(asset_tag_hex) = 64),
    kind TEXT NOT NULL CHECK(kind IN ('token','lp')),
    shielded_supply INTEGER NOT NULL CHECK(shielded_supply >= 0),
    max_supply INTEGER NOT NULL CHECK(max_supply >= 0),
    total_shielded_in INTEGER NOT NULL DEFAULT 0 CHECK(total_shielded_in >= 0),
    total_unshielded_out INTEGER NOT NULL DEFAULT 0 CHECK(total_unshielded_out >= 0),
    updated_height INTEGER NOT NULL
  ) WITHOUT ROWID`,
  `CREATE TABLE IF NOT EXISTS masp_pool_undo (
    height INTEGER NOT NULL,
    asset_id_hex TEXT NOT NULL,
    created_in_block INTEGER NOT NULL DEFAULT 0 CHECK(created_in_block IN (0,1)),
    prev_shielded_supply INTEGER,
    prev_total_shielded_in INTEGER,
    prev_total_unshielded_out INTEGER,
    prev_updated_height INTEGER,
    PRIMARY KEY(height, asset_id_hex)
  ) WITHOUT ROWID`,
  `CREATE TABLE IF NOT EXISTS masp_pool_flows (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    height INTEGER NOT NULL,
    txid_hex TEXT NOT NULL,
    asset_id_hex TEXT NOT NULL,
    delta INTEGER NOT NULL,
    kind TEXT NOT NULL
  )`,
  `CREATE INDEX IF NOT EXISTS masp_pool_flows_asset ON masp_pool_flows(asset_id_hex)`,
  `CREATE TABLE IF NOT EXISTS masp_assets (
    asset_id_hex TEXT PRIMARY KEY CHECK(length(asset_id_hex) = 64),
    asset_tag_hex TEXT NOT NULL UNIQUE CHECK(length(asset_tag_hex) = 64),
    name TEXT NOT NULL,
    symbol TEXT NOT NULL,
    symbol_lc TEXT NOT NULL UNIQUE,
    decimals INTEGER NOT NULL CHECK(decimals BETWEEN 0 AND 9),
    max_supply_u64 INTEGER NOT NULL CHECK(max_supply_u64 > 0),
    initial_supply_u64 INTEGER NOT NULL DEFAULT 0,
    total_supply_u64 INTEGER NOT NULL DEFAULT 0 CHECK(total_supply_u64 >= 0),
    minted_total_u64 INTEGER NOT NULL DEFAULT 0,
    burned_total_u64 INTEGER NOT NULL DEFAULT 0,
    description TEXT NOT NULL DEFAULT '',
    icon_mime TEXT NOT NULL DEFAULT '',
    icon_sha256 TEXT,
    mint_authority_pk TEXT,
    metadata_mutable INTEGER NOT NULL DEFAULT 0 CHECK(metadata_mutable IN (0,1)),
    creator_ot_pk TEXT NOT NULL CHECK(length(creator_ot_pk) = 64),
    creation_salt TEXT NOT NULL CHECK(length(creation_salt) = 64),
    metadata_hash TEXT NOT NULL CHECK(length(metadata_hash) = 64),
    created_height INTEGER NOT NULL,
    create_digest TEXT NOT NULL CHECK(length(create_digest) = 64),
    txid TEXT NOT NULL,
    created_at INTEGER NOT NULL
  ) WITHOUT ROWID`,
  `CREATE TABLE IF NOT EXISTS masp_voucher_nonces (
    nonce TEXT PRIMARY KEY,
    txid_hex TEXT NOT NULL,
    height INTEGER NOT NULL
  ) WITHOUT ROWID`,
  `CREATE TABLE IF NOT EXISTS masp_mints (
    txid_hex TEXT PRIMARY KEY CHECK(length(txid_hex) = 64),
    height INTEGER NOT NULL,
    block_hash BLOB NOT NULL CHECK(length(block_hash) = 32),
    asset_id_hex TEXT NOT NULL CHECK(length(asset_id_hex) = 64),
    amount_lem INTEGER NOT NULL CHECK(amount_lem > 0),
    kind TEXT NOT NULL CHECK(kind IN ('faucet','create','mint','coinbase')),
    nonce TEXT,
    received_at INTEGER NOT NULL
  )`,
  `CREATE INDEX IF NOT EXISTS masp_mints_asset ON masp_mints(asset_id_hex)`,
  `CREATE TABLE IF NOT EXISTS masp_burns (
    txid_hex TEXT PRIMARY KEY CHECK(length(txid_hex) = 64),
    height INTEGER NOT NULL,
    block_hash BLOB NOT NULL CHECK(length(block_hash) = 32),
    asset_id_hex TEXT NOT NULL CHECK(length(asset_id_hex) = 64),
    amount_lem INTEGER NOT NULL CHECK(amount_lem > 0),
    kind TEXT NOT NULL CHECK(kind IN ('burn','fee')),
    create_txid_hex TEXT,
    received_at INTEGER NOT NULL
  )`,
  `CREATE INDEX IF NOT EXISTS masp_burns_asset ON masp_burns(asset_id_hex)`,
  `CREATE TABLE IF NOT EXISTS masp_txs (
    txid_hex TEXT PRIMARY KEY CHECK(length(txid_hex) = 64),
    kind TEXT NOT NULL,
    height INTEGER NOT NULL,
    raw BLOB NOT NULL CHECK(length(raw) <= 4096),
    received_at INTEGER NOT NULL
  )`,
  `CREATE INDEX IF NOT EXISTS masp_txs_height ON masp_txs(height)`,
  `CREATE TABLE IF NOT EXISTS masp_pending (
    txid_hex TEXT PRIMARY KEY CHECK(length(txid_hex) = 64),
    kind TEXT NOT NULL,
    raw BLOB NOT NULL CHECK(length(raw) <= 4096),
    received_at INTEGER NOT NULL,
    verified INTEGER NOT NULL DEFAULT 0 CHECK(verified IN (0,1))
  ) WITHOUT ROWID`,
  `CREATE TABLE IF NOT EXISTS masp_pending_cm (
    cm BLOB PRIMARY KEY CHECK(length(cm) = 32),
    ref TEXT NOT NULL,
    expires_at INTEGER NOT NULL
  ) WITHOUT ROWID`
];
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
    compact BLOB,
    body_root TEXT,
    block_id BLOB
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
  ) WITHOUT ROWID`,
  // ── Phase 8 Wave 2A — public (transparent) LECT1 UTXO set, mempool and per-height finality ──
  // `public_utxos` is the real transparent UTXO set: the output of every admitted
  // LECT1 tx, spent atomically inside `admitBlock`'s transaction. `value_pools_root`
  // in chain_meta commits to this set (SHA-256 over the sorted unspent entries).
  `CREATE TABLE IF NOT EXISTS public_utxos (
    txid BLOB NOT NULL,
    vout INTEGER NOT NULL,
    account_id BLOB NOT NULL,
    value_lem INTEGER NOT NULL,
    height INTEGER NOT NULL,
    spent_at INTEGER,
    spent_txid BLOB,
    PRIMARY KEY (txid, vout)
  )`,
  `CREATE INDEX IF NOT EXISTS public_utxos_acct ON public_utxos(account_id, spent_at)`,
  `CREATE TABLE IF NOT EXISTS public_txs (
    txid BLOB PRIMARY KEY,
    kind INTEGER NOT NULL,
    height INTEGER NOT NULL,
    raw BLOB NOT NULL CHECK(length(raw) <= 8192),
    fee_lem INTEGER NOT NULL DEFAULT 0,
    received_at INTEGER NOT NULL
  )`,
  `CREATE INDEX IF NOT EXISTS public_txs_height ON public_txs(height)`,
  `CREATE TABLE IF NOT EXISTS pending_public_txs (
    txid BLOB PRIMARY KEY,
    kind INTEGER NOT NULL,
    received_at INTEGER NOT NULL,
    expiry_height INTEGER NOT NULL,
    payload BLOB NOT NULL CHECK(length(payload) <= 8192),
    verified INTEGER NOT NULL DEFAULT 0 CHECK (verified IN (0,1)),
    mint_nonce TEXT
  ) WITHOUT ROWID`,
  // Burned faucet mint nonces: one row per mint_nonce, forever bound to its txid.
  // A replay of the SAME mint tx is idempotent; any other tx with the same nonce
  // is rejected `409 DUPLICATE_MINT` (never a double mint, even across a reorg).
  `CREATE TABLE IF NOT EXISTS public_mints (
    mint_nonce TEXT PRIMARY KEY,
    txid BLOB NOT NULL UNIQUE,
    height INTEGER,
    created_at INTEGER NOT NULL
  ) WITHOUT ROWID`,
  `CREATE TABLE IF NOT EXISTS pending_public_inputs (
    outpoint TEXT PRIMARY KEY,
    txid BLOB NOT NULL,
    expires_at INTEGER NOT NULL
  ) WITHOUT ROWID`,
  `CREATE TABLE IF NOT EXISTS finality_checkpoints (
    height INTEGER PRIMARY KEY,
    hash BLOB NOT NULL,
    epoch INTEGER NOT NULL,
    qc_bitmap BLOB NOT NULL,
    qc_sig BLOB NOT NULL,
    qc_phase TEXT NOT NULL,
    roots BLOB NOT NULL,
    finalized_at INTEGER NOT NULL
  ) WITHOUT ROWID`,
  // Canonical note-root history for the LECB1 bundle anchor check (#679 / B-3).
  `CREATE TABLE IF NOT EXISTS note_roots_seen (
    note_root TEXT PRIMARY KEY,
    height INTEGER NOT NULL
  ) WITHOUT ROWID`,
  // Phase 8B Wave 2 — real depth-32 Poseidon1-BN254 NCT tables (nct_frontier,
  // nct_subtrees, nct_leaves, shielded_nullifiers, valid_anchors, nct_undo,
  // shielded_txs, shielded_pending, pending_shielded_nullifiers). Additive: blocks
  // without shielded bundles never touch these tables (zero re-genesis).
  ...NCT_SCHEMA_STATEMENTS,
  // Phase 8B Wave 7C-3 — Client-Blind shielded faucet mints (`LECSM1`).
  // `shielded_mints_pending` holds reserved (record NULL) then signed (record 144 B)
  // records offered by GET /v1/work; `shielded_minted` is the canonical admitted set
  // (UNIQUE cm + nonce, rolled back on reorg and re-queued into pending).
  `CREATE TABLE IF NOT EXISTS shielded_mints_pending (
    nonce TEXT PRIMARY KEY,
    cm BLOB NOT NULL UNIQUE CHECK(length(cm) = 32),
    value_lem INTEGER NOT NULL,
    faucet_pk BLOB NOT NULL CHECK(length(faucet_pk) = 32),
    record BLOB CHECK(record IS NULL OR length(record) = 144),
    received_at INTEGER NOT NULL
  ) WITHOUT ROWID`,
  `CREATE INDEX IF NOT EXISTS shielded_mints_pending_received ON shielded_mints_pending(received_at)`,
  `CREATE TABLE IF NOT EXISTS shielded_minted (
    cm BLOB PRIMARY KEY CHECK(length(cm) = 32),
    height INTEGER NOT NULL,
    mint_index INTEGER NOT NULL,
    block_hash BLOB NOT NULL CHECK(length(block_hash) = 32),
    value_lem INTEGER NOT NULL,
    nonce TEXT NOT NULL UNIQUE,
    faucet_pk BLOB NOT NULL CHECK(length(faucet_pk) = 32),
    record BLOB NOT NULL CHECK(length(record) = 144),
    received_at INTEGER NOT NULL
  ) WITHOUT ROWID`,
  `CREATE INDEX IF NOT EXISTS shielded_minted_height ON shielded_minted(height)`,
  // ── Phase 9 Wave 2A — `Shield` (public tut… → private BN254 note) accounting ──
  // `pending_cm` is the single cross-flow mempool commitment reservation shared by
  // shield txs (`shield`), shielded faucet mints (`mint`) and `LECS1` bundles
  // (`shielded_tx`): one commitment can never be pending twice across flows
  // (three-layer UNIQUE(cm) — Jack #740). `shield_txs` is the mined set: O(1)
  // indexed supply sums, rolled back on reorg like `shielded_minted`.
  `CREATE TABLE IF NOT EXISTS pending_cm (
    cm BLOB PRIMARY KEY CHECK(length(cm) = 32),
    source TEXT NOT NULL CHECK(source IN ('shield','mint','shielded_tx')),
    ref TEXT NOT NULL,
    expires_at INTEGER NOT NULL
  ) WITHOUT ROWID`,
  `CREATE INDEX IF NOT EXISTS pending_cm_expires ON pending_cm(expires_at)`,
  `CREATE TABLE IF NOT EXISTS shield_txs (
    txid BLOB PRIMARY KEY CHECK(length(txid) = 32),
    cm BLOB NOT NULL UNIQUE CHECK(length(cm) = 32),
    height INTEGER NOT NULL,
    block_hash BLOB NOT NULL CHECK(length(block_hash) = 32),
    value_lem INTEGER NOT NULL CHECK(value_lem > 0),
    received_at INTEGER NOT NULL
  ) WITHOUT ROWID`,
  `CREATE INDEX IF NOT EXISTS shield_txs_height ON shield_txs(height)`,
  // ── Phase 9B Wave 2B — `Unshield` (z→t, `LECS2` circuit v2) accounting ──
  // One row per admitted exit bundle. Derived sums: `unshieldedOutLem()` =
  // Σ unshield_amount_lem (gross pool debit), `unshieldFeesBurnedLem()` = Σ fee_lem,
  // `totalBurnedLem()` = asset_fees + unshield fees. The payout `public_utxos` row
  // (txid = LECS2 txid, vout 0) is a plain transparent UTXO (no `public_txs` row).
  `CREATE TABLE IF NOT EXISTS unshield_txs (
    txid BLOB PRIMARY KEY CHECK(length(txid) = 32),
    bundle_kind INTEGER NOT NULL CHECK(bundle_kind IN (2,8)),
    height INTEGER NOT NULL,
    block_hash BLOB NOT NULL CHECK(length(block_hash) = 32),
    ext_data_hash BLOB NOT NULL CHECK(length(ext_data_hash) = 32),
    recipient_pkh BLOB NOT NULL CHECK(length(recipient_pkh) = 32),
    unshield_amount_lem INTEGER NOT NULL CHECK(unshield_amount_lem > 0),
    fee_lem INTEGER NOT NULL DEFAULT 0 CHECK(fee_lem >= 0),
    payout_value_lem INTEGER NOT NULL CHECK(payout_value_lem > 0),
    deadline_height INTEGER NOT NULL DEFAULT 0,
    received_at INTEGER NOT NULL
  ) WITHOUT ROWID`,
  `CREATE INDEX IF NOT EXISTS unshield_txs_height ON unshield_txs(height)`,
  // Jack #755 — explicit reverse journal for public (transparent) UTXOs (LECT1 txs
  // + unshield payouts): concatenated outpoint keys `txid[32] ‖ vout u32le`.
  `CREATE TABLE IF NOT EXISTS public_undo (
    height INTEGER PRIMARY KEY,
    created_outpoints_blob BLOB NOT NULL,
    spent_outpoints_blob BLOB NOT NULL
  ) WITHOUT ROWID`,
  // ── Phase 10 Wave 2A — LECTK1 token factory + LECAMM1 AMM tables (additive) ──
  ...TOKEN_SCHEMA_STATEMENTS,
  ...AMM_SCHEMA_STATEMENTS,
  // ── Phase 14C — MASP v3 (Shielded-Only) tables ──
  ...MASP_SCHEMA_STATEMENTS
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
    quota_day: m.quota_day,
    public_utxo_supply_lem: m.public_utxo_supply_lem ?? "0",
    faucet_minted_lem: m.faucet_minted_lem ?? "0",
    shielded_pool_supply_lem: m.shielded_pool_supply_lem ?? "0",
    value_pools_v2: m.value_pools_v2 === true,
    value_pools_v3: m.value_pools_v3 === true,
    amm_lec_reserve_lem: m.amm_lec_reserve_lem ?? "0",
    total_burned_lem: m.total_burned_lem ?? "0",
    shielded_only_height: m.shielded_only_height ?? 0
  };
}
function cborStrOpt(o, k, dflt) {
  const v = o[k];
  return typeof v === "string" ? v : dflt;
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
function cborBoolOpt(o, k, dflt) {
  const v = o[k];
  return typeof v === "boolean" ? v : dflt;
}
function cborNumOpt(o, k, dflt) {
  const v = o[k];
  return typeof v === "number" && Number.isSafeInteger(v) ? v : dflt;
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
    quota_day: cborStr(o, "quota_day"),
    public_utxo_supply_lem: cborStrOpt(o, "public_utxo_supply_lem", "0"),
    faucet_minted_lem: cborStrOpt(o, "faucet_minted_lem", "0"),
    shielded_pool_supply_lem: cborStrOpt(o, "shielded_pool_supply_lem", "0"),
    value_pools_v2: cborBoolOpt(o, "value_pools_v2", false),
    value_pools_v3: cborBoolOpt(o, "value_pools_v3", false),
    amm_lec_reserve_lem: cborStrOpt(o, "amm_lec_reserve_lem", "0"),
    total_burned_lem: cborStrOpt(o, "total_burned_lem", "0"),
    shielded_only_height: cborNumOpt(o, "shielded_only_height", 0)
  };
}
function computeValuePoolsRootV2(utxoSetRootHex, transparentSupply, shieldedPool, totalShieldedIn, totalUnshieldedOut) {
  const parts = [utf8Encode(VALUE_POOLS_ROOT_V2_DOMAIN), fromHex(utxoSetRootHex)];
  for (const v of [transparentSupply, shieldedPool, totalShieldedIn, totalUnshieldedOut]) {
    const b = new Uint8Array(8);
    let x = BigInt.asUintN(64, v);
    for (let i = 0; i < 8; i++) {
      b[i] = Number(x & 0xffn);
      x >>= 8n;
    }
    parts.push(b);
  }
  let len = 0;
  for (const p of parts) len += p.length;
  const buf = new Uint8Array(len);
  let off = 0;
  for (const p of parts) {
    buf.set(p, off);
    off += p.length;
  }
  return toHex(sha256(buf));
}
function computeValuePoolsRootV3(utxoSetRootHex, transparentSupply, shieldedPool, totalShieldedIn, totalUnshieldedOut, ammLecReserve, totalBurned) {
  const parts = [utf8Encode("LEC_VALUE_POOLS_V3\0"), fromHex(utxoSetRootHex)];
  for (const v of [transparentSupply, shieldedPool, totalShieldedIn, totalUnshieldedOut, ammLecReserve, totalBurned]) {
    const b = new Uint8Array(8);
    let x = BigInt.asUintN(64, v);
    for (let i = 0; i < 8; i++) {
      b[i] = Number(x & 0xffn);
      x >>= 8n;
    }
    parts.push(b);
  }
  let len = 0;
  for (const p of parts) len += p.length;
  const buf = new Uint8Array(len);
  let off = 0;
  for (const p of parts) {
    buf.set(p, off);
    off += p.length;
  }
  return toHex(sha256(buf));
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
function maspItemProofWeight(item) {
  if (item.kind === "lecs3" || item.kind === "lecm3") return 1;
  if (item.kind === "lecma1") {
    if (item.lecma1.op === LECMA1_OP_CREATE_ASSET) return item.mint ? 2 : 1;
    if (item.lecma1.op === LECMA1_OP_MINT) return 1;
  }
  return 0;
}
function isTransientMaspPendingError(err) {
  const msg = err instanceof Error ? err.message : String(err);
  return msg.includes("reserved by a pending transaction") || msg.includes("reserved by pending MASP flow") || msg.includes("TURNSTILE_UNDERFLOW");
}
function cumulativeFromBytes(v) {
  const hex = toHex(toBytes(v));
  if (hex === "") return "0";
  return BigInt(`0x${hex}`).toString(10);
}
var PUBLIC_UNDO_OUTPOINT_BYTES = 36;
function encodeOutpointKeysBlob(keys) {
  const out = new Uint8Array(keys.length * PUBLIC_UNDO_OUTPOINT_BYTES);
  const dv = new DataView(out.buffer);
  for (let i = 0; i < keys.length; i++) {
    const [txidHex, voutRaw] = keys[i].split(":");
    if (!txidHex || !isHexOfLength(txidHex, 32)) throw new Error(`public_undo: bad outpoint key ${keys[i]}`);
    const vout = Number(voutRaw);
    if (!Number.isInteger(vout) || vout < 0 || vout > 4294967295) {
      throw new Error(`public_undo: bad outpoint vout ${keys[i]}`);
    }
    out.set(fromHex(txidHex), i * PUBLIC_UNDO_OUTPOINT_BYTES);
    dv.setUint32(i * PUBLIC_UNDO_OUTPOINT_BYTES + 32, vout >>> 0, true);
  }
  return out;
}
function decodeOutpointKeysBlob(blob) {
  if (blob.length % PUBLIC_UNDO_OUTPOINT_BYTES !== 0) {
    throw new Error("public_undo: outpoint blob length must be a multiple of 36");
  }
  const out = [];
  for (let off = 0; off < blob.length; off += PUBLIC_UNDO_OUTPOINT_BYTES) {
    const txid = blob.slice(off, off + 32);
    const vout = new DataView(blob.buffer, blob.byteOffset + off + 32, 4).getUint32(0, true);
    out.push({ txid, vout });
  }
  return out;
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
    this.migrateNctLeavesForShield();
    this.migrateNctLeavesForMasp();
    this.ensureColumn("blocks", "body_root", "body_root TEXT");
    this.ensureColumn("blocks", "block_id", "block_id BLOB");
    this.ensureColumn("shielded_txs", "bundle_version", "bundle_version INTEGER NOT NULL DEFAULT 1");
    this.ensureColumn("shielded_pending", "bundle_version", "bundle_version INTEGER NOT NULL DEFAULT 1");
    this.sql.exec(
      `INSERT INTO sync_state (id, syncing, lease_until, last_ok_seq, halted, halt_reason)
       VALUES (1, 0, NULL, NULL, 0, NULL) ON CONFLICT(id) DO NOTHING`
    );
    const existing = queryOne(this.sql, `SELECT v FROM chain_meta WHERE id = 1`);
    if (!existing) {
      const meta = defaultGenesisMeta(this.env, this.nowSec());
      this.writeMeta(meta);
    }
    this.applyShieldedOnlyHeightFromEnv();
  }
  /** Parse `SHIELDED_ONLY_HEIGHT` (`undefined` / `''` / `'0'` ⇒ disabled). */
  parseShieldedOnlyHeightEnv() {
    const raw = this.env.SHIELDED_ONLY_HEIGHT;
    if (raw === void 0 || raw.trim() === "" || raw.trim() === "0") return null;
    if (!/^\d{1,10}$/.test(raw.trim())) {
      throw new LecError("E-1103", `SHIELDED_ONLY_HEIGHT_INVALID: must be a non-negative integer, got ${JSON.stringify(raw)}`);
    }
    const h = Number(raw.trim());
    if (!Number.isSafeInteger(h) || h <= 0) {
      throw new LecError("E-1103", `SHIELDED_ONLY_HEIGHT_INVALID: must be a positive integer, got ${raw}`);
    }
    return h;
  }
  applyShieldedOnlyHeightFromEnv() {
    const envH = this.parseShieldedOnlyHeightEnv();
    if (envH === null) return;
    const meta = this.readMeta();
    const current = meta.shielded_only_height ?? 0;
    if (current === 0) {
      if (envH <= meta.finalized_height) {
        throw new LecError(
          "E-1103",
          `CUTOVER_HEIGHT_NOT_FINAL: SHIELDED_ONLY_HEIGHT ${envH} must exceed finalized_height ${meta.finalized_height}`
        );
      }
      this.writeMeta({ ...meta, shielded_only_height: envH });
    } else if (current !== envH) {
      throw new LecError(
        "E-1103",
        `SHIELDED_ONLY_HEIGHT_IMMUTABLE: chain_meta.shielded_only_height=${current} conflicts with env ${envH}`
      );
    }
  }
  /**
   * Phase 9 Wave 2A — guarded `nct_leaves` migration (idempotent). A fresh DB already
   * gets the 3-source CHECK from `NCT_SCHEMA_STATEMENTS`; a pre-Phase-9 DB is rebuilt
   * inside one transaction (`INSERT ... SELECT` preserves ALL live rows — live table
   * has 3 mint leaves — then DROP/RENAME + re-create the two indexes including
   * `nct_leaves_cm_unique`).
   */
  migrateNctLeavesForShield() {
    const row = queryOne(
      this.sql,
      `SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'nct_leaves'`
    );
    if (!row) return;
    const ddl = String(row.sql ?? "");
    if (ddl.includes("'shield'")) {
      this.sql.exec(`CREATE UNIQUE INDEX IF NOT EXISTS nct_leaves_cm_unique ON nct_leaves(cm)`);
      return;
    }
    this.ctx.storage.transactionSync(() => {
      this.sql.exec(
        `CREATE TABLE IF NOT EXISTS nct_leaves_v2 (
          leaf_index INTEGER PRIMARY KEY,
          cm BLOB NOT NULL CHECK(length(cm) = 32),
          height INTEGER NOT NULL,
          source TEXT NOT NULL CHECK(source IN ('mint','shielded_tx','shield')),
          txid BLOB NOT NULL CHECK(length(txid) = 32)
        ) WITHOUT ROWID`
      );
      this.sql.exec(
        `INSERT INTO nct_leaves_v2 (leaf_index, cm, height, source, txid)
         SELECT leaf_index, cm, height, source, txid FROM nct_leaves`
      );
      this.sql.exec(`DROP TABLE nct_leaves`);
      this.sql.exec(`ALTER TABLE nct_leaves_v2 RENAME TO nct_leaves`);
      this.sql.exec(`CREATE INDEX IF NOT EXISTS nct_leaves_height ON nct_leaves(height)`);
      this.sql.exec(`CREATE UNIQUE INDEX IF NOT EXISTS nct_leaves_cm_unique ON nct_leaves(cm)`);
    });
  }
  /**
   * Phase 14C (D-16 / `#782`) — atomic `nct_leaves` CHECK migration to the full MASP v3
   * source vocabulary. Idempotent (no-op once the DDL already contains `'masp_tx'`).
   * Rebuilds inside one `transactionSync`: `CREATE new → INSERT SELECT → DROP → RENAME →
   * recreate indexes (incl. UNIQUE(cm))`, then asserts every pre-migration row
   * (`leaf_index`, `cm`, `height`, `source`, `txid`) survived bit-for-bit.
   */
  migrateNctLeavesForMasp() {
    const row = queryOne(
      this.sql,
      `SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'nct_leaves'`
    );
    if (!row) return;
    const ddl = String(row.sql ?? "");
    if (ddl.includes("'masp_tx'")) {
      this.sql.exec(`CREATE UNIQUE INDEX IF NOT EXISTS nct_leaves_cm_unique ON nct_leaves(cm)`);
      return;
    }
    const snapshot = () => {
      const rows = queryAll(
        this.sql,
        `SELECT leaf_index, cm, height, source, txid FROM nct_leaves ORDER BY leaf_index ASC`
      );
      return rows.map(
        (r) => `${Number(r.leaf_index)}:${toHex(toBytes(r.cm))}:${Number(r.height)}:${String(r.source)}:${toHex(toBytes(r.txid))}`
      ).join("|");
    };
    this.ctx.storage.transactionSync(() => {
      const before = snapshot();
      const beforeRoot = queryOne(this.sql, `SELECT note_root FROM nct_frontier WHERE id = 1`);
      void beforeRoot;
      this.sql.exec(
        `CREATE TABLE IF NOT EXISTS nct_leaves_masp (
          leaf_index INTEGER PRIMARY KEY,
          cm BLOB NOT NULL CHECK(length(cm) = 32),
          height INTEGER NOT NULL,
          source TEXT NOT NULL CHECK(source IN ('mint','shielded_tx','shield','masp_tx','mint_v3','swap_lp','coinbase_shielded')),
          txid BLOB NOT NULL CHECK(length(txid) = 32)
        ) WITHOUT ROWID`
      );
      this.sql.exec(
        `INSERT INTO nct_leaves_masp (leaf_index, cm, height, source, txid)
         SELECT leaf_index, cm, height, source, txid FROM nct_leaves`
      );
      this.sql.exec(`DROP TABLE nct_leaves`);
      this.sql.exec(`ALTER TABLE nct_leaves_masp RENAME TO nct_leaves`);
      this.sql.exec(`CREATE INDEX IF NOT EXISTS nct_leaves_height ON nct_leaves(height)`);
      this.sql.exec(`CREATE UNIQUE INDEX IF NOT EXISTS nct_leaves_cm_unique ON nct_leaves(cm)`);
      const after = snapshot();
      if (after !== before) {
        throw new Error("nct_leaves migration corrupted rows (pre/post snapshot mismatch)");
      }
      const rootAfter = queryOne(this.sql, `SELECT note_root FROM nct_frontier WHERE id = 1`);
      if ((beforeRoot?.note_root ?? null) !== (rootAfter?.note_root ?? null)) {
        throw new Error("nct_leaves migration changed nct_frontier.note_root");
      }
    });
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
  /** Add a column to an existing SQLite table when it is missing (idempotent). */
  ensureColumn(table, column, ddl) {
    try {
      const cols = queryAll(this.sql, `PRAGMA table_info(${table})`);
      if (cols.some((c) => String(c.name).toLowerCase() === column.toLowerCase())) return;
    } catch {
    }
    try {
      this.sql.exec(`ALTER TABLE ${table} ADD COLUMN ${ddl}`);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      if (!/duplicate column/i.test(msg)) throw err;
    }
  }
  // ─────────── Phase 8B Wave 4 — block body commitment (`body_root` / `block_id`) ───────────
  /**
   * Canonical block body of a persisted block from its storage tables: legacy bundles
   * (`archive_outbox` `block:*`), `LECT1` public txs (`public_txs.raw`) and `LECS1`
   * shielded bundles (`shielded_txs.raw`) in wire order.
   */
  storedBlockBody(height) {
    const bundles = queryAll(
      this.sql,
      `SELECT payload FROM archive_outbox WHERE kind LIKE 'block:%' AND ref_id = ?1 ORDER BY kind ASC`,
      String(height)
    ).map((r) => toBytes(r.payload));
    const publicTxs = queryAll(
      this.sql,
      `SELECT raw FROM public_txs WHERE height = ?1 ORDER BY rowid ASC`,
      height
    ).map((r) => toBytes(r.raw));
    const shieldedBundles = queryAll(
      this.sql,
      `SELECT raw FROM shielded_txs WHERE height = ?1 ORDER BY rowid ASC`,
      height
    ).map((r) => toBytes(r.raw));
    const shieldedMints = queryAll(
      this.sql,
      `SELECT record FROM shielded_minted WHERE height = ?1 ORDER BY mint_index ASC`,
      height
    ).map((r) => toBytes(r.record));
    return { bundles, publicTxs, shieldedBundles, shieldedMints };
  }
  /**
   * Canonical `body_root` of a block on the local chain (genesis `0` ⇒ empty body root).
   * New blocks store `body_root` at admission; legacy blocks mined before Phase 8B Wave 4
   * (live heights `0..N`) derive it deterministically from their stored body — no
   * re-genesis, no header rewrite, `GENESIS_HASH` untouched.
   */
  blockBodyRootHex(height) {
    if (height === 0) return EMPTY_BODY_ROOT_HEX;
    const row = queryOne(
      this.sql,
      `SELECT body_root FROM blocks WHERE height = ?1`,
      height
    );
    if (!row) throw new LecError("E-1102", `body_root: block ${height} missing`);
    if (typeof row.body_root === "string" && /^[0-9a-f]{64}$/i.test(row.body_root)) {
      return row.body_root.toLowerCase();
    }
    const b = this.storedBlockBody(height);
    return computeBodyRootHex(b.bundles, b.publicTxs, b.shieldedBundles, b.shieldedMints);
  }
  /** Body-committed block identifier `BLAKE3("LEC_BLOCK_ID_V1" || hash || body_root)`. */
  blockIdHexFor(hashHex, bodyRootHex) {
    return computeBlockIdHex(hashHex, bodyRootHex);
  }
  // ─────────── Phase 8 Wave 2A — public UTXO set helpers ───────────
  publicUtxoEntries() {
    const rows = queryAll(
      this.sql,
      `SELECT txid, vout, value_lem, account_id FROM public_utxos WHERE spent_at IS NULL`
    );
    return rows.map((r) => ({
      txid: toBytes(r.txid),
      vout: Number(r.vout),
      valueLem: BigInt(Number(r.value_lem)),
      accountId: toBytes(r.account_id)
    }));
  }
  /** Deterministic canonical commitment over the live unspent public UTXO set. */
  publicUtxoRootHex() {
    return publicUtxoRoot(this.publicUtxoEntries());
  }
  publicUtxoSupplyLem() {
    let sum = 0n;
    for (const e of this.publicUtxoEntries()) sum += e.valueLem;
    return sum;
  }
  faucetMintedLem() {
    const row = queryOne(
      this.sql,
      `SELECT COALESCE(SUM(u.value_lem), 0) AS total FROM public_utxos u JOIN public_txs t ON t.txid = u.txid WHERE t.kind = 2`
    );
    return BigInt(Number(row?.total ?? 0));
  }
  // ─────────── Phase 8B Wave 7C-3 — shielded faucet supply helpers ───────────
  /** Phase 9 Wave 2A — cumulative `Shield` value admitted into the shielded pool. */
  shieldedInLem() {
    const row = queryOne(
      this.sql,
      `SELECT COALESCE(SUM(value_lem), 0) AS total FROM shield_txs`
    );
    return BigInt(Number(row?.total ?? 0));
  }
  /** Stage 1: `Unshield` (z→t) is disabled on circuit v1 ⇒ always 0 (never invented). */
  unshieldedOutLem() {
    const row = queryOne(
      this.sql,
      `SELECT COALESCE(SUM(unshield_amount_lem), 0) AS total FROM unshield_txs`
    );
    return BigInt(Number(row?.total ?? 0));
  }
  /** Phase 9B Wave 2B — Σ exit fee carved out of the gross amount (burned). */
  unshieldFeesBurnedLem() {
    const row = queryOne(
      this.sql,
      `SELECT COALESCE(SUM(fee_lem), 0) AS total FROM unshield_txs`
    );
    return BigInt(Number(row?.total ?? 0));
  }
  unshieldTxCount() {
    return Number(queryOne(this.sql, `SELECT COUNT(*) AS c FROM unshield_txs`)?.c ?? 0);
  }
  unshieldLastHeight() {
    const r = queryOne(this.sql, `SELECT MAX(height) AS h FROM unshield_txs`);
    return r?.h !== null && r?.h !== void 0 ? Number(r.h) : null;
  }
  unshieldPendingCount() {
    return Number(
      queryOne(this.sql, `SELECT COUNT(*) AS c FROM shielded_pending WHERE verified = 1 AND bundle_version = 2`)?.c ?? 0
    );
  }
  /** Cumulative admitted shielded-faucet (`LECSM1`) mint value. */
  shieldedFaucetMintedLem() {
    const row = queryOne(
      this.sql,
      `SELECT COALESCE(SUM(value_lem), 0) AS total FROM shielded_minted`
    );
    return BigInt(Number(row?.total ?? 0));
  }
  shieldTxCount() {
    return Number(queryOne(this.sql, `SELECT COUNT(*) AS c FROM shield_txs`)?.c ?? 0);
  }
  shieldCountAtHeight(height) {
    return Number(
      queryOne(this.sql, `SELECT COUNT(*) AS c FROM shield_txs WHERE height = ?1`, height)?.c ?? 0
    );
  }
  shieldLastHeight() {
    const r = queryOne(this.sql, `SELECT MAX(height) AS h FROM shield_txs`);
    return r?.h !== null && r?.h !== void 0 ? Number(r.h) : null;
  }
  /**
   * Real admitted shielded-pool supply = faucet shielded mints + shields in − unshields out
   * (Stage 1: unshield = 0). Includes every `LECS1` transfer which conserves value.
   */
  shieldedPoolSupplyLem() {
    return this.shieldedFaucetMintedLem() + this.shieldedInLem() - this.unshieldedOutLem();
  }
  // ─────────── Phase 14C — MASP v3 accounting, cutover & Shielded-Only views ───────────
  /** `SHIELDED_ONLY_HEIGHT` stored in `chain_meta` (`0` = cutover not scheduled). */
  shieldedOnlyHeight() {
    return this.readMeta().shielded_only_height ?? 0;
  }
  /** True when `nextHeight` is at/after the cutover (`H > 0`). */
  isShieldedOnlyNextHeight(nextHeight) {
    const h = this.shieldedOnlyHeight();
    return h > 0 && nextHeight >= h;
  }
  /** True once the canonical tip has reached `H`. */
  isShieldedOnlyActive() {
    const m = this.readMeta();
    const h = m.shielded_only_height ?? 0;
    return h > 0 && m.tip_height >= h;
  }
  /** True when MASP v3 items may be admitted at `height` (`H` unset ⇒ v3 enabled for dev/tests; `H > 0` ⇒ only `>= H`). */
  isMaspV3ActiveAt(height) {
    const h = this.shieldedOnlyHeight();
    return h === 0 ? true : height >= h;
  }
  /** Cheap cutover snapshot for the edge `410 E-1116` gate (`/internal/cutover`). */
  getCutoverView() {
    const m = this.readMeta();
    const h = m.shielded_only_height ?? 0;
    return {
      tip_height: m.tip_height,
      finalized_height: m.finalized_height,
      shielded_only_height: h,
      shielded_only_active: h > 0 && m.tip_height >= h,
      next_block_cutover: h > 0 && m.tip_height + 1 >= h,
      masp_v3_active: this.isMaspV3ActiveAt(m.tip_height + 1)
    };
  }
  /** Σ LEC minted through MASP v3 (`LECM3` faucet vouchers + `LECMA1` create-mint). */
  maspMintLem() {
    const row = queryOne(
      this.sql,
      `SELECT COALESCE(SUM(amount_lem), 0) AS t FROM masp_mints WHERE asset_id_hex = ?1`,
      "00".repeat(32)
    );
    return BigInt(Number(row?.t ?? 0));
  }
  /** Σ LEC burned through MASP v3 (`LECS3 BURN` + `LECMA1` 5 LEC fee burn). */
  maspBurnLem() {
    const row = queryOne(
      this.sql,
      `SELECT COALESCE(SUM(amount_lem), 0) AS t FROM masp_burns WHERE asset_id_hex = ?1`,
      "00".repeat(32)
    );
    return BigInt(Number(row?.t ?? 0));
  }
  /** Honest LEC pool supply: legacy v1/v2 pool + MASP v3 mints − MASP v3 burns (transfers conserve). */
  maspLecPoolLem() {
    return this.shieldedPoolSupplyLem() + this.maspMintLem() - this.maspBurnLem();
  }
  /**
   * Mahdi's locked `Q-8` decision (`#11021` / `#11026`): once Shielded-Only is active, every
   * remaining historical public UTXO is **permanently burned / unspendable** (zero sweep
   * into the shielded pool). Before activation this is `0`.
   */
  burnedPublicSupplyLem() {
    return this.isShieldedOnlyActive() ? this.publicUtxoSupplyLem() : 0n;
  }
  /** Active (spendable) public supply: `0` once Shielded-Only is active. */
  activePublicSupplyLem() {
    return this.isShieldedOnlyActive() ? 0n : this.publicUtxoSupplyLem();
  }
  maspAssetCount() {
    return Number(queryOne(this.sql, `SELECT COUNT(*) AS c FROM masp_assets`)?.c ?? 0);
  }
  maspAssetRow(assetIdHex) {
    const r = queryOne(
      this.sql,
      `SELECT asset_id_hex, asset_tag_hex, name, symbol, decimals, max_supply_u64, initial_supply_u64,
              total_supply_u64, minted_total_u64, burned_total_u64, icon_sha256, icon_mime, mint_authority_pk,
              metadata_mutable, creator_ot_pk, creation_salt, metadata_hash, created_height, create_digest, txid
         FROM masp_assets WHERE asset_id_hex = ?1`,
      assetIdHex.toLowerCase()
    );
    if (!r) return null;
    return {
      asset_id_hex: String(r.asset_id_hex),
      asset_tag_hex: String(r.asset_tag_hex),
      name: String(r.name),
      symbol: String(r.symbol),
      decimals: Number(r.decimals),
      max_supply_u64: Number(r.max_supply_u64),
      initial_supply_u64: Number(r.initial_supply_u64),
      total_supply_u64: Number(r.total_supply_u64),
      minted_total_u64: Number(r.minted_total_u64),
      burned_total_u64: Number(r.burned_total_u64),
      icon_sha256: r.icon_sha256 === null || r.icon_sha256 === void 0 ? null : String(r.icon_sha256),
      icon_mime: String(r.icon_mime),
      mint_authority_pk: r.mint_authority_pk === null || r.mint_authority_pk === void 0 ? null : String(r.mint_authority_pk),
      metadata_mutable: Number(r.metadata_mutable),
      creator_ot_pk: String(r.creator_ot_pk),
      creation_salt: String(r.creation_salt),
      metadata_hash: String(r.metadata_hash),
      created_height: Number(r.created_height),
      create_digest: String(r.create_digest),
      txid: String(r.txid)
    };
  }
  maspPoolRow(assetIdHex) {
    const r = queryOne(
      this.sql,
      `SELECT asset_id_hex, asset_tag_hex, kind, shielded_supply, max_supply, total_shielded_in, total_unshielded_out, updated_height
         FROM masp_value_pools WHERE asset_id_hex = ?1`,
      assetIdHex.toLowerCase()
    );
    if (!r) return null;
    return {
      asset_id_hex: String(r.asset_id_hex),
      asset_tag_hex: String(r.asset_tag_hex),
      kind: String(r.kind),
      shielded_supply: Number(r.shielded_supply),
      max_supply: Number(r.max_supply),
      total_shielded_in: Number(r.total_shielded_in),
      total_unshielded_out: Number(r.total_unshielded_out),
      updated_height: Number(r.updated_height)
    };
  }
  /**
   * Phase 14C — public asset registry view (`GET /v1/masp/assets`): ONLY the public
   * anti-inflation turnstile metadata of registered MASP v3 assets. Never returns the
   * creator key (`creator_ot_pk`), the mint authority pubkey (`mint_authority_pk`),
   * creation salt, metadata hash, icon, txid inputs or any note/amount detail.
   * `pending_count` is the aggregate number of verified MASP v3 items waiting in the
   * mempool (count only — no asset id, txid or owner).
   */
  listMaspAssets() {
    const now = this.nowSec();
    const rows = queryAll(
      this.sql,
      `SELECT asset_id_hex, name, symbol, decimals, max_supply_u64, total_supply_u64,
              mint_authority_pk, created_height, txid
         FROM masp_assets ORDER BY created_height ASC, asset_id_hex ASC LIMIT ?1`,
      MAX_MASP_ASSETS
    );
    const pendingCount = Number(
      queryOne(this.sql, `SELECT COUNT(*) AS c FROM masp_pending WHERE verified = 1`)?.c ?? 0
    );
    return {
      ok: true,
      assets: rows.map((r) => ({
        asset_id: String(r.asset_id_hex).toLowerCase(),
        symbol: String(r.symbol),
        name: String(r.name),
        decimals: Number(r.decimals),
        total_supply: String(r.total_supply_u64),
        max_supply: String(r.max_supply_u64),
        mint_enabled: r.mint_authority_pk !== null && r.mint_authority_pk !== void 0,
        created_height: Number(r.created_height),
        txid: String(r.txid).toLowerCase()
      })),
      count: rows.length,
      pending_count: pendingCount,
      ts: now
    };
  }
  /** Purge expired MASP v3 pending reservations (TTL 3,600 s mirrors legacy pending). */
  purgeExpiredMaspPending(now) {
    this.sql.exec(`DELETE FROM masp_pending_cm WHERE expires_at <= ?1`, now);
    this.sql.exec(
      `DELETE FROM masp_pending WHERE verified = 0 AND received_at < ?1`,
      now - 3600
    );
  }
  /**
   * Validate one MASP v3 item against chain state (cheap pre-gate checks: anchors,
   * nullifiers, commitments, deadline, asset registry, voucher nonce, asset cap).
   */
  parseMaspItem(bytes, opts) {
    const meta = this.readMeta();
    if (hasLecs3Magic(bytes)) {
      const lecs3 = parseLecs3(bytes);
      const c = classifyLecs3(lecs3);
      if (c.kind === "fee_burn_shape") {
        throw new LecError(
          "E-1103",
          "FEE_BURN_REQUIRES_CREATE: a 5 LEC FEE_BURN is only valid inside an atomic LECMA1 CREATE_ASSET"
        );
      }
      for (const a of lecs3.actions) {
        const anchorHex = toHex(a.anchor);
        if (!isValidAnchor(this.sql, anchorHex)) {
          throw new LecError(
            "E-1105",
            `BAD_ANCHOR: anchor ${anchorHex.slice(0, 16)}\u2026 is not a canonical BNCT root in valid_anchors history`,
            { httpStatus: 422 }
          );
        }
      }
      if (lecs3.deadlineHeight !== 0n && BigInt(opts.atHeight) > lecs3.deadlineHeight) {
        throw new LecError(
          "E-1103",
          `DEADLINE_EXPIRED: LECS3 deadline_height ${lecs3.deadlineHeight.toString()} < height ${opts.atHeight}`,
          { httpStatus: 400 }
        );
      }
      if (c.kind === "burn") {
        if (lecs3.assetIdFr === 0n) {
          const lecPool = this.maspLecPoolLem();
          if (lecs3.poolOut > lecPool) {
            throw new LecError(
              "E-1125",
              `TURNSTILE_UNDERFLOW: LEC burn ${lecs3.poolOut.toString()} exceeds LEC pool ${lecPool.toString()}`,
              { httpStatus: 409 }
            );
          }
        } else {
          const assetIdHex = toHex(lecs3.assetId);
          const asset = this.maspAssetRow(assetIdHex);
          if (!asset) {
            throw new LecError("E-1103", `UNKNOWN_MASP_ASSET: asset_id ${assetIdHex.slice(0, 16)}\u2026 is not a registered MASP asset`);
          }
          const pool = this.maspPoolRow(assetIdHex);
          const supply = pool ? BigInt(pool.shielded_supply) : 0n;
          if (lecs3.poolOut > supply) {
            throw new LecError(
              "E-1125",
              `TURNSTILE_UNDERFLOW: burn ${lecs3.poolOut.toString()} exceeds token pool supply ${supply.toString()}`,
              { httpStatus: 409 }
            );
          }
        }
      }
      const txidBytes = computeLecs3Txid(bytes);
      const txidHex = toHex(txidBytes);
      this.assertMaspSpendFresh(lecs3.spendNullifiers, lecs3.outputCms, txidHex, opts.now);
      return { kind: "lecs3", txidHex, txidBytes, lecs3, actionKind: c.kind };
    }
    if (hasLecm3Magic(bytes)) {
      const lecm3 = parseLecm3(bytes);
      checkLecm3FaucetPolicy(lecm3, fromHex(meta.genesis_hash));
      if (isLecm3Expired(lecm3, opts.atHeight)) {
        throw new LecError(
          "E-1103",
          `DEADLINE_EXPIRED: LECM3 expiry_height ${lecm3.expiryHeight.toString()} < height ${opts.atHeight}`,
          { httpStatus: 400 }
        );
      }
      const nonceKey = lecm3.nonce.toString();
      if (queryOne(this.sql, `SELECT nonce FROM masp_voucher_nonces WHERE nonce = ?1`, nonceKey)) {
        throw new LecError("E-1104", `DUPLICATE_MINT: faucet voucher nonce ${nonceKey} was already used`, { httpStatus: 409 });
      }
      const txidBytes = computeLecm3Txid(bytes);
      const txidHex = toHex(txidBytes);
      this.assertMaspSpendFresh([], [...lecm3.cmOut], txidHex, opts.now);
      return { kind: "lecm3", txidHex, txidBytes, lecm3 };
    }
    if (hasLecma1Magic(bytes)) {
      const lecma1 = parseLecma1(bytes);
      if (toHex(lecma1.genesisHash) !== meta.genesis_hash.toLowerCase()) {
        throw new LecError("E-1103", "GENESIS_MISMATCH: LECMA1 genesis_hash does not match this chain");
      }
      if (toHex(lecma1.chainIdHash) !== toHex(chainIdHashOf(meta.chain_id))) {
        throw new LecError("E-1103", "CHAIN_ID_MISMATCH: LECMA1 chain_id_hash does not match this chain");
      }
      if (lecma1.networkId !== 84) {
        throw new LecError("E-1103", `LECMA1_WIRE: network_id ${lecma1.networkId} != 0x54`);
      }
      if (lecma1.expiryHeight !== 0n && BigInt(opts.atHeight) > lecma1.expiryHeight) {
        throw new LecError(
          "E-1103",
          `DEADLINE_EXPIRED: LECMA1 expiry_height ${lecma1.expiryHeight.toString()} < height ${opts.atHeight}`,
          { httpStatus: 400 }
        );
      }
      const txidBytes = lecma1.txid;
      const txidHex = toHex(txidBytes);
      if (lecma1.op === LECMA1_OP_MINT) {
        const body = lecma1.body;
        const assetIdHex2 = toHex(body.assetId);
        const asset2 = this.maspAssetRow(assetIdHex2);
        if (!asset2) {
          throw new LecError("E-1103", `UNKNOWN_MASP_ASSET: asset_id ${assetIdHex2.slice(0, 16)}\u2026 is not a registered MASP asset`);
        }
        if (asset2.mint_authority_pk === null) {
          throw new LecError("E-1122", "MINT_NOT_AUTHORIZED: mint authority has been renounced", { httpStatus: 403 });
        }
        if (body.amount <= 0n) {
          throw new LecError("E-1103", "AMOUNT_INVALID: MINT amount must be > 0");
        }
        if (body.amount > ASSET_MAX_SUPPLY_BASE) {
          throw new LecError(
            "E-1103",
            `SUPPLY_INVALID: MINT amount exceeds ASSET_MAX_SUPPLY_BASE (${ASSET_MAX_SUPPLY_BASE.toString()})`
          );
        }
        const mint = parseMintNoteBundle(body.mintBundle);
        checkLecma1MintPolicy(mint, {
          genesisHash: fromHex(meta.genesis_hash),
          chainIdHash: lecma1.chainIdHash,
          networkId: lecma1.networkId,
          expiryHeight: lecma1.expiryHeight,
          assetId: body.assetId,
          amount: body.amount
        });
        const supply = BigInt(asset2.total_supply_u64);
        const maxSupply = BigInt(asset2.max_supply_u64);
        if (supply + body.amount > maxSupply) {
          throw new LecError(
            "E-1103",
            `MAX_SUPPLY_EXCEEDED: total_supply ${supply.toString()} + amount ${body.amount.toString()} > max_supply ${maxSupply.toString()}`
          );
        }
        if (supply + body.amount > ASSET_MAX_SUPPLY_BASE) {
          throw new LecError("E-1103", "MAX_SUPPLY_EXCEEDED: total supply would exceed ASSET_MAX_SUPPLY_BASE");
        }
        this.assertMaspSpendFresh([], [...mint.cmOut], txidHex, opts.now);
        return { kind: "lecma1", txidHex, txidBytes, lecma1, mint };
      }
      if (lecma1.op === LECMA1_OP_CREATE_ASSET) {
        const body = lecma1.body;
        const val = validateLecma1Create(lecma1);
        let mint;
        if (body.hasMint) {
          if (!body.mintBundle) {
            throw new LecError("E-1103", "MASP_V3_WIRE: has_mint = 1 requires a 264 B mint bundle");
          }
          mint = parseMintNoteBundle(body.mintBundle);
          checkLecma1CreateMintPolicy(mint, {
            genesisHash: fromHex(meta.genesis_hash),
            createDigest: val.createDigest,
            assetId: val.assetId,
            initialSupply: body.initialSupply
          });
        }
        if (this.maspAssetCount() >= MAX_MASP_ASSETS) {
          throw new LecError("E-1120", `ASSET_CAP_REACHED: MAX_MASP_ASSETS = ${MAX_MASP_ASSETS}`, { httpStatus: 429 });
        }
        if (this.maspAssetRow(val.assetIdHex) || this.maspPoolRow(val.assetIdHex)) {
          throw new LecError("E-1121", `ASSET_ID_INVALID: asset_id ${val.assetIdHex.slice(0, 16)}\u2026 already exists`);
        }
        if (queryOne(
          this.sql,
          `SELECT asset_id_hex FROM masp_assets WHERE symbol_lc = ?1`,
          val.symbol.toLowerCase()
        )) {
          throw new LecError("E-1103", `SYMBOL_TAKEN: symbol ${val.symbol} is already registered`);
        }
        if (body.iconMime !== 0) {
          const ic = queryOne(
            this.sql,
            `SELECT sha256 FROM asset_icons WHERE sha256 = ?1`,
            toBlob(fromHex(val.iconSha256Hex))
          );
          if (!ic) {
            throw new LecError(
              "E-1103",
              `ICON_NOT_UPLOADED: icon_sha256 ${val.iconSha256Hex.slice(0, 16)}\u2026 has not been uploaded via POST /v1/masp/icon`
            );
          }
        }
        const feeBundle = parseLecs3(body.feeBundle);
        checkLecs3FeeBurnPolicy(feeBundle, {
          createDigest: val.createDigest,
          createdAssetId: val.assetId,
          iconSha256: body.iconSha256
        });
        for (const a of feeBundle.actions) {
          const anchorHex = toHex(a.anchor);
          if (!isValidAnchor(this.sql, anchorHex)) {
            throw new LecError(
              "E-1105",
              `BAD_ANCHOR: fee bundle anchor ${anchorHex.slice(0, 16)}\u2026 is not a canonical BNCT root in valid_anchors history`,
              { httpStatus: 422 }
            );
          }
        }
        if (feeBundle.deadlineHeight !== 0n && BigInt(opts.atHeight) > feeBundle.deadlineHeight) {
          throw new LecError(
            "E-1103",
            `DEADLINE_EXPIRED: fee bundle deadline_height ${feeBundle.deadlineHeight.toString()} < height ${opts.atHeight}`,
            { httpStatus: 400 }
          );
        }
        if (FEE_BURN_LEM > this.maspLecPoolLem()) {
          throw new LecError(
            "E-1125",
            `TURNSTILE_UNDERFLOW: 5 LEC fee burn exceeds LEC pool ${this.maspLecPoolLem().toString()}`,
            { httpStatus: 409 }
          );
        }
        this.assertMaspSpendFresh(
          feeBundle.spendNullifiers,
          mint ? [...feeBundle.outputCms, ...mint.cmOut] : feeBundle.outputCms,
          txidHex,
          opts.now
        );
        return { kind: "lecma1", txidHex, txidBytes, lecma1, feeBundle, create: val, ...mint ? { mint } : {} };
      }
      const assetIdHex = toHex(lecma1.body.assetId);
      const asset = this.maspAssetRow(assetIdHex);
      if (!asset) {
        throw new LecError("E-1103", `UNKNOWN_MASP_ASSET: asset_id ${assetIdHex.slice(0, 16)}\u2026 is not a registered MASP asset`);
      }
      if (asset.mint_authority_pk === null) {
        throw new LecError("E-1122", "MINT_NOT_AUTHORIZED: mint authority has been renounced", { httpStatus: 403 });
      }
      return { kind: "lecma1", txidHex, txidBytes, lecma1 };
    }
    throw new LecError("E-1103", "MASP_V3_WIRE: unknown magic (expected LECS3, LECM3 or LECMA1)");
  }
  /** Nullifier + commitment freshness for a MASP v3 item (pre-gate, fail-closed). */
  assertMaspSpendFresh(nullifiers, cms, txidHex, now) {
    const seenNf = /* @__PURE__ */ new Set();
    for (const nf of nullifiers) {
      const hex = toHex(nf);
      if (seenNf.has(hex)) {
        throw new LecError("E-1104", "NULLIFIER_SPENT: duplicate nullifier inside one MASP v3 item", { httpStatus: 409 });
      }
      seenNf.add(hex);
      if (queryOne(this.sql, `SELECT nf FROM shielded_nullifiers WHERE nf = ?1`, toBlob(nf))) {
        throw new LecError("E-1104", "NULLIFIER_SPENT: nullifier already spent on chain", { httpStatus: 409 });
      }
      const reserved = queryOne(
        this.sql,
        `SELECT txid, expires_at FROM pending_shielded_nullifiers WHERE nf = ?1`,
        toBlob(nf)
      );
      if (reserved && Number(reserved.expires_at) > now && toHex(toBytes(reserved.txid)) !== txidHex) {
        throw new LecError("E-1104", "NULLIFIER_SPENT: nullifier reserved by a pending transaction", {
          httpStatus: 409
        });
      }
    }
    const seenCm = /* @__PURE__ */ new Set();
    for (const cm of cms) {
      const hex = toHex(cm);
      if (seenCm.has(hex)) {
        throw new LecError("E-1104", "DUPLICATE_CM: commitment repeats inside one MASP v3 item", { httpStatus: 409 });
      }
      seenCm.add(hex);
      if (nctLeafExists(this.sql, cm)) {
        throw new LecError("E-1104", `DUPLICATE_CM: commitment ${hex.slice(0, 16)}\u2026 is already an NCT leaf`, { httpStatus: 409 });
      }
      const reserved = queryOne(
        this.sql,
        `SELECT ref, expires_at FROM masp_pending_cm WHERE cm = ?1`,
        toBlob(cm)
      );
      if (reserved && Number(reserved.expires_at) > now && String(reserved.ref) !== `masp:${txidHex}`) {
        throw new LecError("E-1104", `DUPLICATE_CM: commitment ${hex.slice(0, 16)}\u2026 is reserved by pending MASP flow`, {
          httpStatus: 409
        });
      }
    }
  }
  /** Cheap txid of any MASP v3 item from its magic (structural parse for LECMA1). */
  maspTxidHexOf(bytes) {
    if (hasLecs3Magic(bytes)) return toHex(computeLecs3Txid(bytes));
    if (hasLecm3Magic(bytes)) return toHex(computeLecm3Txid(bytes));
    if (hasLecma1Magic(bytes)) {
      try {
        return toHex(parseLecma1(bytes).txid);
      } catch {
        return null;
      }
    }
    return null;
  }
  /**
   * Phase 14C — edge pre-check RPC for a MASP v3 item (`POST /internal/masp/precheck`):
   * cheap state-only validation BEFORE any Groth16 gate work. Returns the signer pubkey
   * the edge must verify the `LECMA1` Ed25519 signature against (`creator_ot_pk` for
   * CREATE_ASSET, current `mint_authority_pk` for RENOUNCE/TRANSFER). Already-mined or
   * pending items short-circuit as `duplicate: true` (idempotent-quiet resubmission).
   */
  precheckMaspItem(bytes) {
    const meta = this.readMeta();
    const now = this.nowSec();
    const nextHeight = meta.tip_height + 1;
    if (!this.isMaspV3ActiveAt(nextHeight)) {
      throw new LecError(
        "E-1124",
        `V3_NOT_ACTIVE: MASP v3 items activate at SHIELDED_ONLY_HEIGHT ${meta.shielded_only_height} (next height ${nextHeight})`
      );
    }
    const txidFast = this.maspTxidHexOf(bytes);
    if (txidFast !== null) {
      const dupMined = queryOne(this.sql, `SELECT txid_hex FROM masp_txs WHERE txid_hex = ?1`, txidFast) !== null;
      const dupPending = queryOne(this.sql, `SELECT txid_hex FROM masp_pending WHERE txid_hex = ?1`, txidFast) !== null;
      if (dupMined || dupPending) {
        const kind = hasLecs3Magic(bytes) ? "lecs3" : hasLecm3Magic(bytes) ? "lecm3" : hasLecma1Magic(bytes) ? "lecma1" : "unknown";
        return {
          ok: true,
          tip_height: meta.tip_height,
          txid: txidFast,
          kind,
          action_kind: "duplicate",
          signer_pk_hex: null,
          duplicate: true
        };
      }
    }
    const item = this.parseMaspItem(bytes, { atHeight: nextHeight, now });
    let signerPkHex = null;
    let actionKind = item.kind;
    if (item.kind === "lecs3") actionKind = item.actionKind;
    if (item.kind === "lecma1") {
      actionKind = item.lecma1.opName;
      if (item.lecma1.op === LECMA1_OP_CREATE_ASSET) {
        signerPkHex = toHex(item.lecma1.body.creatorOtPk);
      } else {
        const assetIdHex = toHex(item.lecma1.body.assetId);
        signerPkHex = this.maspAssetRow(assetIdHex)?.mint_authority_pk ?? null;
      }
    }
    return {
      ok: true,
      tip_height: meta.tip_height,
      txid: item.txidHex,
      kind: item.kind,
      action_kind: actionKind,
      signer_pk_hex: signerPkHex
    };
  }
  /**
   * Phase 14C — enqueue one proof-verified MASP v3 item (`POST /internal/submit-masp`).
   * Mirrors `submitShieldedV2Bundle`: cheap policy + pending reservations (`masp_pending`,
   * `masp_pending_cm`, `pending_shielded_nullifiers`), idempotent on duplicate txid.
   */
  submitMaspItem(bytes, opts = {}) {
    if (opts.verified !== true) {
      throw new LecError("E-1103", "PROOF_NOT_VERIFIED: MASP v3 item requires edge gate-v3 verification");
    }
    const now = opts.nowSec ?? this.nowSec();
    return this.ctx.storage.transactionSync(() => {
      this.purgeExpiredMaspPending(now);
      const meta = this.readMeta();
      const nextHeight = meta.tip_height + 1;
      if (!this.isMaspV3ActiveAt(nextHeight)) {
        throw new LecError(
          "E-1124",
          `V3_NOT_ACTIVE: MASP v3 items activate at SHIELDED_ONLY_HEIGHT ${meta.shielded_only_height} (next height ${nextHeight})`
        );
      }
      const txidFast = this.maspTxidHexOf(bytes);
      if (txidFast !== null) {
        const dupMined = queryOne(this.sql, `SELECT txid_hex FROM masp_txs WHERE txid_hex = ?1`, txidFast);
        const dupPending = queryOne(this.sql, `SELECT txid_hex FROM masp_pending WHERE txid_hex = ?1`, txidFast);
        if (dupMined || dupPending) {
          const kind = hasLecs3Magic(bytes) ? "lecs3" : hasLecm3Magic(bytes) ? "lecm3" : "lecma1";
          return { ok: true, txid: txidFast, state: "accepted", kind, masp: true, duplicate: true, tx_kind: "duplicate" };
        }
      }
      const item = this.parseMaspItem(bytes, { atHeight: nextHeight, now });
      let txKind = item.kind;
      if (item.kind === "lecs3") txKind = item.actionKind;
      if (item.kind === "lecma1") txKind = item.lecma1.opName;
      const needsSig = item.kind === "lecma1" && (item.lecma1.op === LECMA1_OP_CREATE_ASSET || item.lecma1.op === LECMA1_OP_MINT || item.lecma1.op === LECMA1_OP_RENOUNCE_MINT || item.lecma1.op === LECMA1_OP_TRANSFER_OWNER);
      if (needsSig && opts.sigVerified !== true) {
        throw new LecError("E-1103", "SIG_NOT_VERIFIED: LECMA1 requires edge Ed25519 verification");
      }
      const duplicate = queryOne(this.sql, `SELECT txid_hex FROM masp_txs WHERE txid_hex = ?1`, item.txidHex) !== null || queryOne(this.sql, `SELECT txid_hex FROM masp_pending WHERE txid_hex = ?1`, item.txidHex) !== null;
      if (duplicate) {
        return { ok: true, txid: item.txidHex, state: "accepted", kind: item.kind, masp: true, duplicate: true, tx_kind: txKind };
      }
      const pendingCount = Number(
        queryOne(this.sql, `SELECT COUNT(*) AS c FROM masp_pending WHERE verified = 1`)?.c ?? 0
      );
      if (pendingCount >= 256) {
        throw new LecError("E-1107", "NODE_PAUSED: MASP v3 mempool full (256 pending items)");
      }
      this.sql.exec(
        `INSERT INTO masp_pending (txid_hex, kind, raw, received_at, verified) VALUES (?1, ?2, ?3, ?4, 1)`,
        item.txidHex,
        item.kind,
        toBlob(bytes),
        now
      );
      const nullifiers = item.kind === "lecs3" ? item.lecs3.spendNullifiers : item.kind === "lecma1" && item.feeBundle ? item.feeBundle.spendNullifiers : [];
      const cms = item.kind === "lecs3" ? item.lecs3.outputCms : item.kind === "lecm3" ? [...item.lecm3.cmOut] : item.kind === "lecma1" ? [
        ...item.feeBundle ? item.feeBundle.outputCms : [],
        ...item.mint ? [...item.mint.cmOut] : []
      ] : [];
      for (const cm of cms) {
        this.sql.exec(
          `INSERT INTO masp_pending_cm (cm, ref, expires_at) VALUES (?1, ?2, ?3)
           ON CONFLICT(cm) DO UPDATE SET ref = excluded.ref, expires_at = excluded.expires_at`,
          toBlob(cm),
          `masp:${item.txidHex}`,
          now + 3600
        );
      }
      for (const nf of nullifiers) {
        this.sql.exec(
          `INSERT INTO pending_shielded_nullifiers (nf, txid, expires_at) VALUES (?1, ?2, ?3)
           ON CONFLICT(nf) DO UPDATE SET txid = excluded.txid, expires_at = excluded.expires_at`,
          toBlob(nf),
          toBlob(item.txidBytes),
          now + 3600
        );
      }
      this.dataWrites += 1 + cms.length + nullifiers.length;
      return { ok: true, txid: item.txidHex, state: "accepted", kind: item.kind, masp: true, tx_kind: txKind };
    });
  }
  /**
   * Phase 14C — apply parsed MASP v3 items inside the block's single `transactionSync`:
   * nullifiers (`shielded_nullifiers`), LECM3 faucet voucher nonces + `masp_mints`, LECMA1
   * CREATE_ASSET (asset registry row, `masp_value_pools` row, 5 LEC fee burn, undo rows),
   * `LECS3 BURN` token accounting, `RENOUNCE_MINT`/`TRANSFER_OWNER`, `masp_txs` archive.
   * Leaf appends (NCT + `nct_leaves`) happen in `admitBlock` in canonical wire order.
   */
  applyMaspItems(parsedMasp, ctx) {
    const LEC_HEX = "00".repeat(32);
    let nfCount = 0;
    const insertNf = (nf, txidHex) => {
      this.sql.exec(
        `INSERT INTO shielded_nullifiers (nf, height, block_hash, leaf_index) VALUES (?1, ?2, ?3, ?4)`,
        toBlob(nf),
        ctx.height,
        toBlob(ctx.blockHashBytes),
        ctx.nextNfIndex.v++
      );
      nfCount += 1;
      const holder = queryOne(
        this.sql,
        `SELECT txid FROM pending_shielded_nullifiers WHERE nf = ?1`,
        toBlob(nf)
      );
      if (holder) {
        const holderTxid = toBytes(holder.txid);
        if (toHex(holderTxid) !== txidHex) {
          this.evictPendingHolder(holderTxid);
        }
      }
      this.sql.exec(`DELETE FROM pending_shielded_nullifiers WHERE nf = ?1`, toBlob(nf));
    };
    const poolFlow = (txidHex, assetIdHex, delta, kind) => {
      this.sql.exec(
        `INSERT INTO masp_pool_flows (height, txid_hex, asset_id_hex, delta, kind) VALUES (?1, ?2, ?3, ?4, ?5)`,
        ctx.height,
        txidHex,
        assetIdHex,
        Number(delta),
        kind
      );
    };
    const snapshotPoolUndo = (assetIdHex, createdInBlock) => {
      const cur = this.maspPoolRow(assetIdHex);
      this.sql.exec(
        `INSERT INTO masp_pool_undo (height, asset_id_hex, created_in_block, prev_shielded_supply, prev_total_shielded_in, prev_total_unshielded_out, prev_updated_height)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
         ON CONFLICT(height, asset_id_hex) DO NOTHING`,
        ctx.height,
        assetIdHex,
        createdInBlock ? 1 : 0,
        cur ? cur.shielded_supply : null,
        cur ? cur.total_shielded_in : null,
        cur ? cur.total_unshielded_out : null,
        cur ? cur.updated_height : null
      );
    };
    const dropPending = (txidHex, cms) => {
      this.sql.exec(`DELETE FROM masp_pending WHERE txid_hex = ?1`, txidHex);
      for (const cm of cms) {
        ctx.removedPendingCms.add(toHex(cm));
        this.sql.exec(`DELETE FROM masp_pending_cm WHERE cm = ?1 AND ref = ?2`, toBlob(cm), `masp:${txidHex}`);
      }
    };
    for (const m of parsedMasp) {
      if (m.kind === "lecs3") {
        const sb = m.lecs3;
        for (const nf of sb.spendNullifiers) insertNf(nf, m.txidHex);
        if (sb.poolOut > 0n) {
          const assetIdHex = toHex(sb.assetId);
          if (assetIdHex === LEC_HEX) {
            this.sql.exec(
              `INSERT INTO masp_burns (txid_hex, height, block_hash, asset_id_hex, amount_lem, kind, create_txid_hex, received_at)
               VALUES (?1, ?2, ?3, ?4, ?5, 'burn', NULL, ?6)`,
              m.txidHex,
              ctx.height,
              toBlob(ctx.blockHashBytes),
              LEC_HEX,
              Number(sb.poolOut),
              ctx.now
            );
            poolFlow(m.txidHex, LEC_HEX, -sb.poolOut, "burn");
          } else {
            snapshotPoolUndo(assetIdHex, false);
            const pool = this.maspPoolRow(assetIdHex);
            const supply = pool ? BigInt(pool.shielded_supply) : 0n;
            if (sb.poolOut > supply) {
              throw new LecError("E-1125", `TURNSTILE_UNDERFLOW: burn ${sb.poolOut.toString()} exceeds token pool supply ${supply.toString()}`, { httpStatus: 409 });
            }
            this.sql.exec(
              `UPDATE masp_value_pools SET shielded_supply = shielded_supply - ?1, total_unshielded_out = total_unshielded_out + ?1, updated_height = ?2
               WHERE asset_id_hex = ?3`,
              Number(sb.poolOut),
              ctx.height,
              assetIdHex
            );
            this.sql.exec(
              `UPDATE masp_assets SET total_supply_u64 = total_supply_u64 - ?1, burned_total_u64 = burned_total_u64 + ?1 WHERE asset_id_hex = ?2`,
              Number(sb.poolOut),
              assetIdHex
            );
            this.sql.exec(
              `INSERT INTO masp_burns (txid_hex, height, block_hash, asset_id_hex, amount_lem, kind, create_txid_hex, received_at)
               VALUES (?1, ?2, ?3, ?4, ?5, 'burn', NULL, ?6)`,
              m.txidHex,
              ctx.height,
              toBlob(ctx.blockHashBytes),
              assetIdHex,
              Number(sb.poolOut),
              ctx.now
            );
            poolFlow(m.txidHex, assetIdHex, -sb.poolOut, "burn");
          }
        }
        this.sql.exec(
          `INSERT INTO masp_txs (txid_hex, kind, height, raw, received_at) VALUES (?1, ?2, ?3, ?4, ?5)`,
          m.txidHex,
          m.actionKind,
          ctx.height,
          toBlob(sb.raw),
          ctx.now
        );
        dropPending(m.txidHex, sb.outputCms);
      } else if (m.kind === "lecm3") {
        const lm = m.lecm3;
        const nonceKey = lm.nonce.toString();
        this.sql.exec(
          `INSERT INTO masp_voucher_nonces (nonce, txid_hex, height) VALUES (?1, ?2, ?3)`,
          nonceKey,
          m.txidHex,
          ctx.height
        );
        this.sql.exec(
          `INSERT INTO masp_mints (txid_hex, height, block_hash, asset_id_hex, amount_lem, kind, nonce, received_at)
           VALUES (?1, ?2, ?3, ?4, ?5, 'faucet', ?6, ?7)`,
          m.txidHex,
          ctx.height,
          toBlob(ctx.blockHashBytes),
          LEC_HEX,
          Number(lm.poolIn),
          nonceKey,
          ctx.now
        );
        poolFlow(m.txidHex, LEC_HEX, lm.poolIn, "faucet_mint");
        this.sql.exec(
          `INSERT INTO masp_txs (txid_hex, kind, height, raw, received_at) VALUES (?1, 'faucet_mint', ?2, ?3, ?4)`,
          m.txidHex,
          ctx.height,
          toBlob(lm.raw),
          ctx.now
        );
        dropPending(m.txidHex, lm.cmOut);
      } else {
        const lm = m.lecma1;
        if (lm.op === LECMA1_OP_CREATE_ASSET) {
          const body = lm.body;
          const val = m.create;
          const fb = m.feeBundle;
          const mint = m.mint;
          const initialSupply = body.hasMint ? Number(body.initialSupply) : 0;
          for (const nf of fb.spendNullifiers) insertNf(nf, m.txidHex);
          this.sql.exec(
            `INSERT INTO masp_burns (txid_hex, height, block_hash, asset_id_hex, amount_lem, kind, create_txid_hex, received_at)
             VALUES (?1, ?2, ?3, ?4, ?5, 'fee', ?1, ?6)`,
            m.txidHex,
            ctx.height,
            toBlob(ctx.blockHashBytes),
            LEC_HEX,
            Number(FEE_BURN_LEM),
            ctx.now
          );
          poolFlow(m.txidHex, LEC_HEX, -FEE_BURN_LEM, "create_fee");
          this.sql.exec(
            `INSERT INTO masp_assets (asset_id_hex, asset_tag_hex, name, symbol, symbol_lc, decimals, max_supply_u64,
               initial_supply_u64, total_supply_u64, minted_total_u64, burned_total_u64, description, icon_mime, icon_sha256,
               mint_authority_pk, metadata_mutable, creator_ot_pk, creation_salt, metadata_hash, created_height, create_digest, txid, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, 0, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21, ?22)`,
            val.assetIdHex,
            val.assetTagHex,
            val.name,
            val.symbol,
            val.symbol.toLowerCase(),
            body.decimals,
            Number(body.maxSupply),
            initialSupply,
            initialSupply,
            initialSupply,
            val.description,
            body.iconMime === 1 ? "image/png" : body.iconMime === 2 ? "image/webp" : "",
            body.iconMime === 0 ? null : val.iconSha256Hex,
            toHex(body.creatorOtPk),
            body.flags & 1,
            toHex(body.creatorOtPk),
            toHex(body.creationSalt),
            val.metadataHashHex,
            ctx.height,
            toHex(val.createDigest),
            m.txidHex,
            ctx.now
          );
          this.sql.exec(
            `INSERT INTO masp_value_pools (asset_id_hex, asset_tag_hex, kind, shielded_supply, max_supply, total_shielded_in, total_unshielded_out, updated_height)
             VALUES (?1, ?2, 'token', ?3, ?4, ?5, 0, ?6)`,
            val.assetIdHex,
            val.assetTagHex,
            initialSupply,
            Number(body.maxSupply),
            initialSupply,
            ctx.height
          );
          snapshotPoolUndo(val.assetIdHex, true);
          if (mint) {
            this.sql.exec(
              `INSERT INTO masp_mints (txid_hex, height, block_hash, asset_id_hex, amount_lem, kind, nonce, received_at)
               VALUES (?1, ?2, ?3, ?4, ?5, 'create', NULL, ?6)`,
              m.txidHex,
              ctx.height,
              toBlob(ctx.blockHashBytes),
              val.assetIdHex,
              initialSupply,
              ctx.now
            );
            poolFlow(m.txidHex, val.assetIdHex, body.initialSupply, "create_mint");
          }
          this.sql.exec(
            `INSERT INTO masp_txs (txid_hex, kind, height, raw, received_at) VALUES (?1, 'create', ?2, ?3, ?4)`,
            m.txidHex,
            ctx.height,
            toBlob(lm.raw),
            ctx.now
          );
          dropPending(m.txidHex, [...fb.outputCms, ...mint ? mint.cmOut : []]);
        } else if (lm.op === LECMA1_OP_MINT) {
          const body = lm.body;
          const mint = m.mint;
          const assetIdHex = toHex(body.assetId);
          const pool = this.maspPoolRow(assetIdHex);
          if (!pool) {
            throw new LecError("E-1103", `UNKNOWN_MASP_ASSET: value pool for ${assetIdHex.slice(0, 16)}\u2026 is missing`);
          }
          snapshotPoolUndo(assetIdHex, false);
          this.sql.exec(
            `UPDATE masp_value_pools SET shielded_supply = shielded_supply + ?1, total_shielded_in = total_shielded_in + ?1, updated_height = ?2
             WHERE asset_id_hex = ?3`,
            Number(body.amount),
            ctx.height,
            assetIdHex
          );
          this.sql.exec(
            `UPDATE masp_assets SET total_supply_u64 = total_supply_u64 + ?1, minted_total_u64 = minted_total_u64 + ?1 WHERE asset_id_hex = ?2`,
            Number(body.amount),
            assetIdHex
          );
          this.sql.exec(
            `INSERT INTO masp_mints (txid_hex, height, block_hash, asset_id_hex, amount_lem, kind, nonce, received_at)
             VALUES (?1, ?2, ?3, ?4, ?5, 'mint', NULL, ?6)`,
            m.txidHex,
            ctx.height,
            toBlob(ctx.blockHashBytes),
            assetIdHex,
            Number(body.amount),
            ctx.now
          );
          poolFlow(m.txidHex, assetIdHex, body.amount, "mint");
          this.sql.exec(
            `INSERT INTO masp_txs (txid_hex, kind, height, raw, received_at) VALUES (?1, 'mint', ?2, ?3, ?4)`,
            m.txidHex,
            ctx.height,
            toBlob(lm.raw),
            ctx.now
          );
          dropPending(m.txidHex, mint.cmOut);
        } else if (lm.op === LECMA1_OP_RENOUNCE_MINT) {
          const assetIdHex = toHex(lm.body.assetId);
          this.sql.exec(`UPDATE masp_assets SET mint_authority_pk = NULL WHERE asset_id_hex = ?1`, assetIdHex);
          this.sql.exec(
            `INSERT INTO masp_txs (txid_hex, kind, height, raw, received_at) VALUES (?1, 'renounce_mint', ?2, ?3, ?4)`,
            m.txidHex,
            ctx.height,
            toBlob(lm.raw),
            ctx.now
          );
          dropPending(m.txidHex, []);
        } else if (lm.op === LECMA1_OP_TRANSFER_OWNER) {
          const b = lm.body;
          this.sql.exec(
            `UPDATE masp_assets SET mint_authority_pk = ?1 WHERE asset_id_hex = ?2`,
            toHex(b.newOwnerPk),
            toHex(b.assetId)
          );
          this.sql.exec(
            `INSERT INTO masp_txs (txid_hex, kind, height, raw, received_at) VALUES (?1, 'transfer_owner', ?2, ?3, ?4)`,
            m.txidHex,
            ctx.height,
            toBlob(lm.raw),
            ctx.now
          );
          dropPending(m.txidHex, []);
        }
      }
    }
    return { nfCount };
  }
  /**
   * Phase 14C — reorg unwind of every MASP v3 table above `forkHeight` (descending restore
   * from `masp_pool_undo`, delete created assets, mint/burn/nonce/tx rows). Called inside
   * the `syncBranch` unwind transaction AFTER `rollbackShieldedState` (nullifiers/leaves).
   */
  rollbackMaspState(forkHeight) {
    const undos = queryAll(
      this.sql,
      `SELECT height, asset_id_hex, created_in_block, prev_shielded_supply, prev_total_shielded_in, prev_total_unshielded_out, prev_updated_height
         FROM masp_pool_undo WHERE height > ?1 ORDER BY height DESC, asset_id_hex ASC`,
      forkHeight
    );
    for (const u of undos) {
      if (Number(u.created_in_block) === 1) {
        this.sql.exec(`DELETE FROM masp_value_pools WHERE asset_id_hex = ?1`, u.asset_id_hex);
        this.sql.exec(`DELETE FROM masp_assets WHERE asset_id_hex = ?1`, u.asset_id_hex);
      } else if (u.prev_shielded_supply !== null) {
        this.sql.exec(
          `UPDATE masp_value_pools SET shielded_supply = ?1, total_shielded_in = ?2, total_unshielded_out = ?3, updated_height = ?4 WHERE asset_id_hex = ?5`,
          Number(u.prev_shielded_supply),
          Number(u.prev_total_shielded_in ?? 0),
          Number(u.prev_total_unshielded_out ?? 0),
          Number(u.prev_updated_height ?? forkHeight),
          u.asset_id_hex
        );
      }
    }
    this.sql.exec(`DELETE FROM masp_assets WHERE created_height > ?1`, forkHeight);
    this.sql.exec(`DELETE FROM masp_value_pools WHERE asset_id_hex NOT IN (SELECT asset_id_hex FROM masp_assets)`);
    this.sql.exec(`DELETE FROM masp_pool_undo WHERE height > ?1`, forkHeight);
    this.sql.exec(`DELETE FROM masp_pool_flows WHERE height > ?1`, forkHeight);
    this.sql.exec(`DELETE FROM masp_burns WHERE height > ?1`, forkHeight);
    this.sql.exec(`DELETE FROM masp_mints WHERE height > ?1`, forkHeight);
    this.sql.exec(`DELETE FROM masp_voucher_nonces WHERE height > ?1`, forkHeight);
    this.sql.exec(`DELETE FROM masp_txs WHERE height > ?1`, forkHeight);
    this.sql.exec(
      `UPDATE masp_assets SET
         minted_total_u64 = COALESCE((SELECT SUM(amount_lem) FROM masp_mints
           WHERE masp_mints.asset_id_hex = masp_assets.asset_id_hex AND kind IN ('create','mint')), 0),
         burned_total_u64 = COALESCE((SELECT SUM(amount_lem) FROM masp_burns
           WHERE masp_burns.asset_id_hex = masp_assets.asset_id_hex AND kind = 'burn'), 0),
         total_supply_u64 = COALESCE((SELECT SUM(amount_lem) FROM masp_mints
           WHERE masp_mints.asset_id_hex = masp_assets.asset_id_hex AND kind IN ('create','mint')), 0)
           - COALESCE((SELECT SUM(amount_lem) FROM masp_burns
           WHERE masp_burns.asset_id_hex = masp_assets.asset_id_hex AND kind = 'burn'), 0)`
    );
  }
  /** Purge the legacy mempool the first time a block at/after `SHIELDED_ONLY_HEIGHT` is admitted. */
  purgeLegacyMempoolForShieldedOnly() {
    this.sql.exec(`DELETE FROM pending_public_txs`);
    this.sql.exec(`DELETE FROM pending_public_inputs`);
    this.sql.exec(`DELETE FROM shielded_mints_pending`);
    this.sql.exec(`DELETE FROM shielded_pending`);
    this.sql.exec(`DELETE FROM pending_cm`);
    this.sql.exec(`DELETE FROM pending_shielded_nullifiers`);
    this.sql.exec(`DELETE FROM pending_txs`);
    this.sql.exec(`DELETE FROM pending_nullifiers`);
  }
  /**
   * Phase 9 Wave 2A (D-15 / Jack #740) — `value_pools_root` V2 composite commitment:
   * `SHA-256("LEC_VALUE_POOLS_V2\0" || utxo_set_root[32] || u64le(transparent) ||
   *  u64le(shielded_pool) || u64le(total_shielded_in) || u64le(total_unshielded_out))`.
   * Only active from the first admitted shield tx onward; blocks 0..N stay V1.
   */
  valuePoolsRootV2Hex(utxoSetRootHex, transparentSupply, shieldedPool, totalShieldedIn, totalUnshieldedOut) {
    const utxoRoot = utxoSetRootHex ?? this.publicUtxoRootHex();
    const transparent = transparentSupply ?? this.publicUtxoSupplyLem();
    const pool = shieldedPool ?? this.shieldedPoolSupplyLem();
    const shieldIn = totalShieldedIn ?? this.shieldedInLem();
    const unshieldOut = totalUnshieldedOut ?? this.unshieldedOutLem();
    return computeValuePoolsRootV2(utxoRoot, transparent, pool, shieldIn, unshieldOut);
  }
  /** Phase 10 Wave 2A — Σ LEC-side AMM reserves (pools always store native LEC as asset_a). */
  ammLecReserveLem() {
    const row = queryOne(
      this.sql,
      `SELECT COALESCE(SUM(reserve_a), 0) AS t FROM amm_pools WHERE asset_a = ?1`,
      toBlob(fromHex(LEC_ASSET_ID_HEX))
    );
    return BigInt(Number(row?.t ?? 0));
  }
  /** Phase 10 Wave 2A — Σ burned token creation fees (`asset_fees`) + Phase 9B v2 unshield exit fees + MASP v3 burns. */
  totalBurnedLem() {
    const row = queryOne(this.sql, `SELECT COALESCE(SUM(fee_lem), 0) AS t FROM asset_fees`);
    return BigInt(Number(row?.t ?? 0)) + this.unshieldFeesBurnedLem() + this.maspBurnLem();
  }
  /** Phase 10 Wave 2A (D-13) — V3 `value_pools_root` (active from the first token/AMM block). */
  valuePoolsRootV3Hex(utxoSetRootHex, transparentSupply, shieldedPool, totalShieldedIn, totalUnshieldedOut, ammLecReserve, totalBurned) {
    return computeValuePoolsRootV3(
      utxoSetRootHex ?? this.publicUtxoRootHex(),
      transparentSupply ?? this.publicUtxoSupplyLem(),
      shieldedPool ?? this.shieldedPoolSupplyLem(),
      totalShieldedIn ?? this.shieldedInLem(),
      totalUnshieldedOut ?? this.unshieldedOutLem(),
      ammLecReserve ?? this.ammLecReserveLem(),
      totalBurned ?? this.totalBurnedLem()
    );
  }
  /**
   * Phase 9 Wave 2A — honest Turnstile view derived ONLY from real tracked tables
   * (never from the height-schedule projection):
   *   tracked issuance = faucet_minted_lem (all mint outputs ever created) + shielded mints
   *   conserved ⇔ public_utxo_supply + shielded_pool_supply == tracked issuance AND pool ≥ 0
   * `turnstile_root_v1` is a derived read-only digest (header `turnstile_root` stays zero).
   */
  turnstileView() {
    const publicSupply = this.publicUtxoSupplyLem();
    const faucetMinted = this.faucetMintedLem();
    const shieldedFaucetMinted = this.shieldedFaucetMintedLem();
    const shieldIn = this.shieldedInLem();
    const unshieldOut = this.unshieldedOutLem();
    const maspMint = this.maspMintLem();
    const maspBurn = this.maspBurnLem();
    const pool = shieldedFaucetMinted + shieldIn - unshieldOut + maspMint - maspBurn;
    const ammLecReserve = this.ammLecReserveLem();
    const totalBurned = this.totalBurnedLem();
    const trackedIssuance = faucetMinted + shieldedFaucetMinted + maspMint;
    const publicPlusShielded = publicSupply + pool + ammLecReserve + totalBurned;
    const violation = pool < 0n;
    const ok = !violation && publicPlusShielded === trackedIssuance;
    const parts = [utf8Encode(TURNSTILE_ROOT_V1_DOMAIN)];
    for (const v of [publicSupply, pool, shieldIn, unshieldOut, 0n]) {
      const b = new Uint8Array(8);
      let x = BigInt.asUintN(64, v);
      for (let i = 0; i < 8; i++) {
        b[i] = Number(x & 0xffn);
        x >>= 8n;
      }
      parts.push(b);
    }
    let len = 0;
    for (const p of parts) len += p.length;
    const buf = new Uint8Array(len);
    let off = 0;
    for (const p of parts) {
      buf.set(p, off);
      off += p.length;
    }
    return {
      public_utxo_supply_lem: publicSupply,
      faucet_minted_lem: faucetMinted,
      shielded_faucet_minted_lem: shieldedFaucetMinted,
      total_shielded_in_lem: shieldIn,
      total_unshielded_out_lem: unshieldOut,
      shielded_pool_balance_lem: pool,
      amm_lec_reserve_lem: ammLecReserve,
      total_burned_lem: totalBurned,
      tracked_issuance_lem: trackedIssuance,
      public_plus_shielded_lem: publicPlusShielded,
      turnstile_ok: ok,
      turnstile_violation: violation,
      turnstile_root_v1: toHex(sha256(buf))
    };
  }
  shieldedMintCount() {
    return Number(queryOne(this.sql, `SELECT COUNT(*) AS c FROM shielded_minted`)?.c ?? 0);
  }
  shieldedPendingMintCount() {
    return Number(queryOne(this.sql, `SELECT COUNT(*) AS c FROM shielded_mints_pending`)?.c ?? 0);
  }
  recordNoteRootSeen(root, height) {
    this.sql.exec(
      `INSERT INTO note_roots_seen (note_root, height) VALUES (?1, ?2) ON CONFLICT(note_root) DO NOTHING`,
      root.toLowerCase(),
      height
    );
  }
  /**
   * LECB1 bundle anchor check against canonical note-root history (Suçuk #679 / B-3).
   * While the chain's Poseidon note tree is empty (`note_tree_size === 0`) the
   * dev-fixture Groth16 gate is the only bundle source and the anchor carries no
   * note commitment; once any note exists the anchor must equal the current
   * canonical note_root or a root previously committed on the canonical chain.
   */
  assertBundleAnchorCanonical(anchorHex, meta) {
    if (meta.note_tree_size <= 0) return;
    const current = canonicalNoteRoot(meta.note_tree_size, meta.note_root).toLowerCase();
    if (current === EMPTY_NOTE_TREE_ROOT_HEX.toLowerCase()) return;
    const anchor = anchorHex.toLowerCase();
    if (anchor === current) {
      this.recordNoteRootSeen(current, meta.tip_height);
      return;
    }
    const seen = queryOne(
      this.sql,
      `SELECT note_root FROM note_roots_seen WHERE note_root = ?1`,
      anchor
    );
    if (seen) return;
    throw new LecError(
      "E-1105",
      `STALE_ANCHOR_OR_BAD_PARENT: bundle anchor ${anchor.slice(0, 16)}\u2026 is not a canonical note_root in chain history`
    );
  }
  /** Drop expired pending public txs and stale outpoint reservations. */
  purgeExpiredPublicPending(tipHeight, now) {
    this.sql.exec(
      `DELETE FROM pending_public_txs WHERE expiry_height > 0 AND expiry_height < ?1`,
      tipHeight
    );
    this.sql.exec(
      `DELETE FROM pending_public_inputs WHERE expires_at <= ?1 OR txid NOT IN (SELECT txid FROM pending_public_txs)`,
      now
    );
    this.purgeExpiredPendingCm(now);
  }
  /**
   * Phase 9 Wave 2A — release expired / orphaned `pending_cm` reservations across all
   * three pending flows (shield txs, shielded faucet mints, `LECS1` bundles). Called
   * from every mempool purge path so one commitment can never be stuck reserved.
   */
  purgeExpiredPendingCm(now) {
    this.sql.exec(`DELETE FROM pending_cm WHERE expires_at <= ?1`, now);
    this.sql.exec(
      `DELETE FROM pending_cm WHERE source = 'shield' AND ref NOT IN (SELECT 't:' || lower(hex(txid)) FROM pending_public_txs)`
    );
    this.sql.exec(
      `DELETE FROM pending_cm WHERE source = 'shielded_tx' AND ref NOT IN (SELECT 'stx:' || lower(hex(txid)) FROM shielded_pending)`
    );
    this.sql.exec(
      `DELETE FROM pending_cm WHERE source = 'mint' AND ref NOT IN (SELECT 'mint:' || nonce FROM shielded_mints_pending)`
    );
  }
  /** Reserve one commitment in the cross-flow `pending_cm` table (caller checked uniqueness). */
  reservePendingCm(cm, source, ref, now) {
    this.sql.exec(
      `INSERT INTO pending_cm (cm, source, ref, expires_at) VALUES (?1, ?2, ?3, ?4)
       ON CONFLICT(cm) DO UPDATE SET source = excluded.source, ref = excluded.ref, expires_at = excluded.expires_at`,
      toBlob(cm),
      source,
      ref,
      now + PENDING_CM_TTL_SECONDS
    );
  }
  /**
   * Phase 9 Wave 2A — after a block admits leaves, evict any OTHER pending flow that
   * still held a `pending_cm` reservation for one of those commitments (mirror of the
   * nullifier-holder eviction) and drop the admitted reservations.
   */
  evictPendingCmConflicts(admittedCms) {
    if (admittedCms.size === 0) return;
    const rows = queryAll(
      this.sql,
      `SELECT cm, source, ref FROM pending_cm`
    );
    for (const r of rows) {
      const cmBytes = toBytes(r.cm);
      const hex = toHex(cmBytes);
      if (!admittedCms.has(hex)) continue;
      const source = String(r.source);
      const ref = String(r.ref);
      if (source === "mint") {
        this.sql.exec(`DELETE FROM shielded_mints_pending WHERE nonce = ?1`, ref.slice("mint:".length));
      } else if (source === "shield") {
        const txidHex = ref.slice("t:".length);
        if (isHexOfLength(txidHex, 32)) {
          this.sql.exec(`DELETE FROM pending_public_txs WHERE txid = ?1`, toBlob(fromHex(txidHex)));
          this.sql.exec(`DELETE FROM pending_public_inputs WHERE txid = ?1`, toBlob(fromHex(txidHex)));
        }
      } else if (source === "shielded_tx") {
        const txidHex = ref.slice("stx:".length);
        if (isHexOfLength(txidHex, 32)) {
          this.sql.exec(`DELETE FROM shielded_pending WHERE txid = ?1`, toBlob(fromHex(txidHex)));
          this.sql.exec(`DELETE FROM pending_shielded_nullifiers WHERE txid = ?1`, toBlob(fromHex(txidHex)));
        }
      }
      this.sql.exec(`DELETE FROM pending_cm WHERE cm = ?1`, toBlob(cmBytes));
    }
  }
  /** Whether `cm` is already mined / reserved in a way that forbids a new pending flow. */
  cmTakenForNewPending(cm) {
    if (nctLeafExists(this.sql, cm)) return "already an NCT leaf";
    const minted = queryOne(this.sql, `SELECT cm FROM shielded_minted WHERE cm = ?1`, toBlob(cm));
    if (minted) return "already minted (shielded faucet)";
    const mintPending = queryOne(this.sql, `SELECT nonce FROM shielded_mints_pending WHERE cm = ?1`, toBlob(cm));
    if (mintPending) return "pending shielded mint";
    return null;
  }
  verifiedPublicPendingCount(tipHeight) {
    const row = queryOne(
      this.sql,
      `SELECT COUNT(*) AS c FROM pending_public_txs WHERE verified = 1 AND (expiry_height = 0 OR expiry_height >= ?1)`,
      tipHeight
    );
    return Number(row?.c ?? 0);
  }
  /** Oldest-first hex payloads of verified, non-expired pending public txs (for /v1/work). */
  getPendingPublicHex(limit = 8) {
    const m = this.readMeta();
    const rows = queryAll(
      this.sql,
      `SELECT payload FROM pending_public_txs
       WHERE verified = 1 AND (expiry_height = 0 OR expiry_height >= ?1)
       ORDER BY received_at ASC, txid ASC LIMIT ?2`,
      m.tip_height,
      Math.max(1, Math.min(limit, 8))
    );
    const out = [];
    let budget = 0;
    for (const r of rows) {
      const bytes = toBytes(r.payload);
      if (out.length > 0 && budget + bytes.length > WORK_PUBLIC_HEX_RAW_BUDGET) break;
      out.push(toHex(bytes));
      budget += bytes.length;
    }
    return out;
  }
  /** Raw payload bytes of verified pending public txs (seed idempotency / introspection). */
  listPendingPublicPayloads(limit = 256) {
    return queryAll(
      this.sql,
      `SELECT payload FROM pending_public_txs WHERE verified = 1 ORDER BY received_at ASC, txid ASC LIMIT ?1`,
      Math.max(1, Math.min(256, limit))
    ).map((r) => toBytes(r.payload));
  }
  /**
   * Real confirmed + pending public balance for one 20-byte account id.
   * Transparent coins are public data; no key or address is stored here.
   */
  getPublicAccount(accountIdHex, nowSec) {
    const acct = accountIdHex.toLowerCase();
    if (!/^[0-9a-f]{40}$/.test(acct)) {
      throw new LecError("E-1103", "INVALID_ACCOUNT_ID: account_id must be 20-byte (40 hex)");
    }
    const now = nowSec ?? this.nowSec();
    const meta = this.readMeta();
    this.purgeExpiredPublicPending(meta.tip_height, now);
    const rows = queryAll(
      this.sql,
      `SELECT txid, vout, value_lem, height FROM public_utxos
       WHERE account_id = ?1 AND spent_at IS NULL ORDER BY height ASC, txid ASC, vout ASC`,
      toBlob(fromHex(acct))
    );
    let confirmed = 0n;
    let pendingOut = 0n;
    const utxos = rows.map((r) => {
      const txidHex = toHex(toBytes(r.txid));
      const reservation = queryOne(
        this.sql,
        `SELECT txid, expires_at FROM pending_public_inputs WHERE outpoint = ?1`,
        outpointKey(txidHex, Number(r.vout))
      );
      const reservedBy = reservation && Number(reservation.expires_at) > now ? toHex(toBytes(reservation.txid)) : null;
      const value = BigInt(Number(r.value_lem));
      confirmed += value;
      if (reservedBy !== null) pendingOut += value;
      const finalized = Number(r.height) <= meta.finalized_height;
      return {
        txid: txidHex,
        vout: Number(r.vout),
        value_lem: Number(r.value_lem),
        height: Number(r.height),
        finalized,
        spendable: finalized && reservedBy === null,
        reserved_by: reservedBy
      };
    });
    let pendingIn = 0n;
    const incoming = [];
    const pendingRows = queryAll(
      this.sql,
      `SELECT txid, payload FROM pending_public_txs WHERE verified = 1`
    );
    for (const pr of pendingRows) {
      try {
        const pt = parseLect1Tx(toBytes(pr.payload));
        for (let vout = 0; vout < pt.outputs.length; vout++) {
          const o = pt.outputs[vout];
          if (toHex(o.accountId) === acct) {
            pendingIn += o.valueLem;
            incoming.push({ txid: toHex(toBytes(pr.txid)), value_lem: Number(o.valueLem), vout });
          }
        }
      } catch {
      }
    }
    return {
      ok: true,
      account_id: acct,
      confirmed_lem: Number(confirmed),
      pending_in_lem: Number(pendingIn),
      pending_out_lem: Number(pendingOut),
      finalized_height: meta.finalized_height,
      height: meta.tip_height,
      utxo_count: utxos.length,
      utxos,
      incoming_pending: incoming
    };
  }
  /**
   * Validate and enqueue one `LECT1` public tx. Signature verification is the
   * caller's job (edge verifier / DO fetch handler sets `verified: true`).
   * All lem conservation math is bigint; value conservation needs the spent UTXOs.
   */
  submitPublicTx(bytes, opts = {}) {
    if (hasLectK1Magic(bytes)) {
      return this.submitTokenTx(bytes, {
        family: "lectk1",
        nowSec: opts.nowSec,
        verified: opts.verified,
        faucetOperatorPubkey: opts.faucetOperatorPubkey
      });
    }
    if (hasLecAmm1Magic(bytes)) {
      return this.submitTokenTx(bytes, {
        family: "lecamm1",
        nowSec: opts.nowSec,
        verified: opts.verified,
        faucetOperatorPubkey: opts.faucetOperatorPubkey
      });
    }
    const now = opts.nowSec ?? this.nowSec();
    const tx = parseLect1Tx(bytes);
    const meta = this.readMeta();
    if (toHex(tx.genesisHash) !== meta.genesis_hash.toLowerCase()) {
      throw new LecError("E-1103", "GENESIS_MISMATCH: tx genesis_hash does not match this chain");
    }
    if (opts.verified !== true) {
      throw new LecError("E-1103", "PROOF_NOT_VERIFIED: LECT1 tx requires edge Ed25519 verification");
    }
    const txidBytes = lect1Txid(tx);
    const txidHex = toHex(txidBytes);
    const kindName = lect1KindName(tx.kind);
    return this.ctx.storage.transactionSync(() => {
      const mined = queryOne(
        this.sql,
        `SELECT txid FROM public_txs WHERE txid = ?1`,
        toBlob(txidBytes)
      );
      if (mined) return { ok: true, txid: txidHex, state: "accepted", kind: kindName, duplicate: true };
      const pendingSame = queryOne(
        this.sql,
        `SELECT txid FROM pending_public_txs WHERE txid = ?1`,
        toBlob(txidBytes)
      );
      if (pendingSame) return { ok: true, txid: txidHex, state: "accepted", kind: kindName, duplicate: true };
      if (tx.expiryHeight !== 0n && BigInt(meta.tip_height) > tx.expiryHeight) {
        throw new LecError("E-1103", `LECT1_EXPIRED: tx expiry_height ${tx.expiryHeight.toString()} < tip ${meta.tip_height}`);
      }
      this.purgeExpiredPublicPending(meta.tip_height, now);
      if (this.verifiedPublicPendingCount(meta.tip_height) >= PUBLIC_MEMPOOL_CAP) {
        throw new LecError("E-1107", `NODE_PAUSED: public mempool full (${PUBLIC_MEMPOOL_CAP} pending txs)`);
      }
      if (tx.kind === LECT1_KIND_MINT) {
        if (opts.allowMint !== true) {
          throw new LecError("E-1103", "MINT_NOT_ALLOWED: mints are only created by the faucet flow (POST /v1/faucet)", {
            httpStatus: 403
          });
        }
        if (!isFaucetEnabled({
          TESTNET_FAUCET_ENABLED: this.env.TESTNET_FAUCET_ENABLED,
          CHAIN_ID: this.env.CHAIN_ID,
          NETWORK_ID: this.env.NETWORK_ID
        })) {
          throw new LecError("E-1103", "FAUCET_DISABLED: the testnet faucet is not enabled on this node", { httpStatus: 403 });
        }
        const expectedOp = opts.faucetOperatorPubkey ?? this.env.FAUCET_OPERATOR_PUBKEY ?? null;
        if (!expectedOp) {
          throw new LecError("E-1103", "FAUCET_OPERATOR_KEY_UNCONFIGURED: set FAUCET_SIGNING_KEY or FAUCET_OPERATOR_PUBKEY");
        }
        if (toHex(tx.faucetPk) !== expectedOp.toLowerCase()) {
          throw new LecError("E-1103", "MINT_OPERATOR_MISMATCH: faucet_pk does not match the pinned operator key");
        }
        const nonceKey = (tx.mintNonce ?? 0n).toString();
        const burned = queryOne(
          this.sql,
          `SELECT txid FROM public_mints WHERE mint_nonce = ?1`,
          nonceKey
        );
        if (burned && toHex(toBytes(burned.txid)) !== txidHex) {
          throw new LecError("E-1104", `DUPLICATE_MINT: mint_nonce ${nonceKey} is already bound to another mint tx`, {
            httpStatus: 409
          });
        }
        const pendNonce = queryOne(
          this.sql,
          `SELECT txid FROM pending_public_txs WHERE mint_nonce = ?1`,
          nonceKey
        );
        if (pendNonce && toHex(toBytes(pendNonce.txid)) !== txidHex) {
          throw new LecError("E-1104", `DUPLICATE_MINT: mint_nonce ${nonceKey} already pending`, { httpStatus: 409 });
        }
        this.sql.exec(
          `INSERT INTO pending_public_txs (txid, kind, received_at, expiry_height, payload, verified, mint_nonce)
           VALUES (?1, ?2, ?3, ?4, ?5, 1, ?6)`,
          toBlob(txidBytes),
          tx.kind,
          now,
          Number(tx.expiryHeight),
          toBlob(bytes),
          nonceKey
        );
        this.dataWrites += 1;
        return { ok: true, txid: txidHex, state: "accepted", kind: kindName };
      }
      const isShield = tx.kind === LECT1_KIND_SHIELD;
      const lockLem = isShield ? tx.shieldValueLem ?? 0n : 0n;
      if (isShield) {
        const cm = tx.cmOut;
        const cmHex = toHex(cm);
        const taken = this.cmTakenForNewPending(cm);
        if (taken !== null) {
          throw new LecError("E-1104", `DUPLICATE_CM: commitment ${cmHex.slice(0, 16)}\u2026 is ${taken}`, { httpStatus: 409 });
        }
        const reservedCm = queryOne(this.sql, `SELECT ref FROM pending_cm WHERE cm = ?1`, toBlob(cm));
        if (reservedCm && String(reservedCm.ref) !== `t:${txidHex}`) {
          throw new LecError(
            "E-1104",
            `DUPLICATE_CM: commitment ${cmHex.slice(0, 16)}\u2026 is already reserved by pending ${String(reservedCm.ref).split(":")[0]} flow`,
            { httpStatus: 409 }
          );
        }
      }
      const seenKeys = /* @__PURE__ */ new Set();
      let inSum = 0n;
      for (const inp of tx.inputs) {
        const prevHex = toHex(inp.prevTxid);
        const key = outpointKey(prevHex, inp.prevVout);
        if (seenKeys.has(key)) {
          throw new LecError("E-1103", `LECT1_INVALID: duplicate input outpoint ${key}`);
        }
        seenKeys.add(key);
        const utxo = queryOne(
          this.sql,
          `SELECT account_id, value_lem, spent_at FROM public_utxos WHERE txid = ?1 AND vout = ?2`,
          toBlob(inp.prevTxid),
          inp.prevVout
        );
        if (!utxo) throw new LecError("E-1104", `UNKNOWN_OUTPOINT: ${key} is not in the public UTXO set`, { httpStatus: 409 });
        if (utxo.spent_at !== null) {
          throw new LecError("E-1104", `NULLIFIER_SPENT: outpoint ${key} is already spent`, { httpStatus: 409 });
        }
        if (toHex(toBytes(utxo.account_id)).toLowerCase() !== toHex(publicAccountId(inp.spenderPk))) {
          throw new LecError(
            "E-1103",
            `INPUT_OWNER_MISMATCH: spender_pk of input ${key} does not own that UTXO`,
            { httpStatus: 422 }
          );
        }
        const reserved = queryOne(
          this.sql,
          `SELECT txid, expires_at FROM pending_public_inputs WHERE outpoint = ?1`,
          key
        );
        if (reserved && Number(reserved.expires_at) > now && toHex(toBytes(reserved.txid)) !== txidHex) {
          throw new LecError("E-1104", `OUTPOINT_RESERVED: ${key} is reserved by another pending tx`, {
            httpStatus: 409
          });
        }
        inSum += BigInt(Number(utxo.value_lem));
      }
      let outSum = 0n;
      for (const o of tx.outputs) outSum += o.valueLem;
      if (inSum !== outSum + lockLem + (isShield ? LECT1_SHIELD_FEE_LEM : 0n)) {
        throw new LecError(
          "E-1103",
          isShield ? `VALUE_CONSERVATION: \u03A3in ${inSum.toString()} != \u03A3out ${outSum.toString()} + shield ${lockLem.toString()} + fee 0 (fee must be 0 in testnet v1)` : `VALUE_CONSERVATION: \u03A3in ${inSum.toString()} != \u03A3out ${outSum.toString()} (fee must be 0 in testnet v1)`
        );
      }
      if (inSum > MAX_SUPPLY_LEM) {
        throw new LecError("E-1106", "VALUE_OVERFLOW: amount exceeds MAX_SUPPLY");
      }
      this.sql.exec(
        `INSERT INTO pending_public_txs (txid, kind, received_at, expiry_height, payload, verified, mint_nonce)
         VALUES (?1, ?2, ?3, ?4, ?5, 1, NULL)`,
        toBlob(txidBytes),
        tx.kind,
        now,
        Number(tx.expiryHeight),
        toBlob(bytes)
      );
      for (const inp of tx.inputs) {
        const key = outpointKey(toHex(inp.prevTxid), inp.prevVout);
        this.sql.exec(
          `INSERT INTO pending_public_inputs (outpoint, txid, expires_at) VALUES (?1, ?2, ?3)
           ON CONFLICT(outpoint) DO UPDATE SET txid = excluded.txid, expires_at = excluded.expires_at`,
          key,
          toBlob(txidBytes),
          now + 3600
        );
      }
      if (isShield) {
        this.reservePendingCm(tx.cmOut, "shield", `t:${txidHex}`, now);
        this.dataWrites += 1;
      }
      this.dataWrites += 2 + tx.inputs.length;
      return { ok: true, txid: txidHex, state: "accepted", kind: kindName };
    });
  }
  // ─────────── Phase 10 Wave 2A — token factory + AMM intake / views / icons ───────────
  /**
   * Validate and enqueue one `LECTK1` (kind 4) or `LECAMM1` (kind 5) tx. The
   * full stateful rules are dry-run against an in-memory overlay of the live
   * ledger; only the pending row + outpoint reservations are written.
   */
  submitTokenTx(bytes, opts) {
    const now = opts.nowSec ?? this.nowSec();
    const any = parsePublicTxAny(bytes);
    if (any.family !== opts.family) {
      throw new LecError("E-1103", "MEDIA_MAGIC_MISMATCH: declared media type does not match tx magic");
    }
    const meta = this.readMeta();
    if (toHex(any.genesisHash) !== meta.genesis_hash.toLowerCase()) {
      throw new LecError("E-1103", "GENESIS_MISMATCH: tx genesis_hash does not match this chain");
    }
    const tokenTx = any.family === "lectk1" ? any.lectk1 : any.lecamm1;
    if (toHex(tokenTx.chainIdHash) !== toHex(chainIdHashOf(meta.chain_id))) {
      throw new LecError("E-1103", "CHAIN_ID_MISMATCH: chain_id_hash does not match this chain");
    }
    if (opts.verified !== true) {
      throw new LecError("E-1103", "PROOF_NOT_VERIFIED: token tx requires edge Ed25519 verification");
    }
    if (any.family === "lecamm1") {
      const exp = any.expiryHeight;
      if (exp < BigInt(meta.tip_height + 1)) {
        throw new LecError("E-1103", `LECAMM_EXPIRED: deadline_height ${exp.toString()} < next height ${meta.tip_height + 1}`);
      }
      if (exp > BigInt(meta.tip_height + MAX_AMM_DEADLINE_BLOCKS)) {
        throw new LecError(
          "E-1103",
          `LECAMM1_INVALID: deadline_height ${exp.toString()} > tip ${meta.tip_height} + ${MAX_AMM_DEADLINE_BLOCKS}`
        );
      }
    } else if (any.expiryHeight !== 0n && BigInt(meta.tip_height) > any.expiryHeight) {
      throw new LecError("E-1103", `LECTK1_EXPIRED: tx expired at height ${any.expiryHeight.toString()}`);
    }
    const txidBytes = any.txid;
    const txidHex = any.txidHex;
    const kindName = any.family === "lectk1" ? "asset" : "amm";
    const signerPkhBytes = publicAccountId(tokenTx.signerPk);
    const signerAccountHex = toHex(signerPkhBytes);
    return this.ctx.storage.transactionSync(() => {
      const mined = queryOne(
        this.sql,
        `SELECT txid FROM public_txs WHERE txid = ?1`,
        toBlob(txidBytes)
      );
      if (mined) return { ok: true, txid: txidHex, state: "accepted", kind: kindName, duplicate: true };
      const pendingSame = queryOne(
        this.sql,
        `SELECT txid FROM pending_public_txs WHERE txid = ?1`,
        toBlob(txidBytes)
      );
      if (pendingSame) return { ok: true, txid: txidHex, state: "accepted", kind: kindName, duplicate: true };
      this.purgeExpiredPublicPending(meta.tip_height, now);
      if (this.verifiedPublicPendingCount(meta.tip_height) >= PUBLIC_MEMPOOL_CAP) {
        throw new LecError("E-1107", `NODE_PAUSED: public mempool full (${PUBLIC_MEMPOOL_CAP} pending txs)`);
      }
      if (tokenTx.nonce !== 0n) {
        const nonceKey = tokenTx.nonce.toString();
        const used = queryOne(
          this.sql,
          `SELECT txid FROM asset_nonces WHERE signer_pkh = ?1 AND nonce = ?2`,
          toBlob(signerPkhBytes),
          nonceKey
        );
        if (used && toHex(toBytes(used.txid)) !== txidHex) {
          throw new LecError("E-1104", `DUPLICATE_NONCE: (signer, nonce ${nonceKey}) is already bound to another tx`, {
            httpStatus: 409
          });
        }
        const pendRows = queryAll(
          this.sql,
          `SELECT txid, payload FROM pending_public_txs WHERE kind IN (4,5)`
        );
        for (const pr of pendRows) {
          if (toHex(toBytes(pr.txid)) === txidHex) continue;
          try {
            const other = parsePublicTxAny(toBytes(pr.payload));
            if (other.family === "lect1") continue;
            const otherTx = other.family === "lectk1" ? other.lectk1 : other.lecamm1;
            if (otherTx.nonce === tokenTx.nonce && toHex(otherTx.signerPkh) === signerAccountHex) {
              throw new LecError("E-1104", `DUPLICATE_NONCE: (signer, nonce ${nonceKey}) is already pending`, {
                httpStatus: 409
              });
            }
          } catch (err) {
            if (err instanceof LecError) throw err;
          }
        }
      }
      const keys = [];
      for (const inp of any.inputs) {
        const key = outpointKey(toHex(inp.prevTxid), inp.prevVout);
        const utxo = queryOne(
          this.sql,
          `SELECT account_id, value_lem, spent_at FROM public_utxos WHERE txid = ?1 AND vout = ?2`,
          toBlob(inp.prevTxid),
          inp.prevVout
        );
        if (!utxo) throw new LecError("E-1104", `UNKNOWN_OUTPOINT: ${key} is not in the public UTXO set`, { httpStatus: 409 });
        if (utxo.spent_at !== null) throw new LecError("E-1104", `NULLIFIER_SPENT: outpoint ${key} is already spent`, { httpStatus: 409 });
        if (toHex(toBytes(utxo.account_id)).toLowerCase() !== signerAccountHex) {
          throw new LecError("E-1103", `INPUT_OWNER_MISMATCH: input ${key} is not owned by the signer`, { httpStatus: 422 });
        }
        const reserved = queryOne(
          this.sql,
          `SELECT txid, expires_at FROM pending_public_inputs WHERE outpoint = ?1`,
          key
        );
        if (reserved && Number(reserved.expires_at) > now && toHex(toBytes(reserved.txid)) !== txidHex) {
          throw new LecError("E-1104", `OUTPOINT_RESERVED: ${key} is reserved by another pending tx`, { httpStatus: 409 });
        }
        keys.push(key);
      }
      const baseUtxo = (qTxid, qVout) => {
        const r = queryOne(
          this.sql,
          `SELECT account_id, value_lem, spent_at FROM public_utxos WHERE txid = ?1 AND vout = ?2`,
          toBlob(fromHex(qTxid)),
          qVout
        );
        if (!r) return null;
        return { accountIdHex: toHex(toBytes(r.account_id)), valueLem: BigInt(Number(r.value_lem)), spent: r.spent_at !== null };
      };
      const dryPort = memoryLedgerFromSql(this.sql, new OverlayUtxoAccess(baseUtxo));
      const dryCtx = {
        height: meta.tip_height + 1,
        nowSec: now,
        operatorPubkeyHex: opts.faucetOperatorPubkey ? opts.faucetOperatorPubkey.toLowerCase() : null,
        txidHex
      };
      if (any.family === "lectk1") applyLectK1Op(dryPort, any.lectk1, dryCtx);
      else applyLecAmm1Op(dryPort, any.lecamm1, dryCtx);
      this.sql.exec(
        `INSERT INTO pending_public_txs (txid, kind, received_at, expiry_height, payload, verified, mint_nonce)
         VALUES (?1, ?2, ?3, ?4, ?5, 1, NULL)`,
        toBlob(txidBytes),
        any.publicKind,
        now,
        Number(any.expiryHeight),
        toBlob(bytes)
      );
      for (const key of keys) {
        this.sql.exec(
          `INSERT INTO pending_public_inputs (outpoint, txid, expires_at) VALUES (?1, ?2, ?3)
           ON CONFLICT(outpoint) DO UPDATE SET txid = excluded.txid, expires_at = excluded.expires_at`,
          key,
          toBlob(txidBytes),
          now + 3600
        );
      }
      this.dataWrites += 2 + keys.length;
      return { ok: true, txid: txidHex, state: "accepted", kind: kindName };
    });
  }
  /** Validate + store a PNG/WebP icon (content-addressed, ≤ 32 KiB, ≤ 256×256). */
  uploadAssetIcon(bytes, declaredMime, nowSec) {
    if (bytes.length > MAX_ICON_BYTES) {
      throw new LecError("E-1106", `PAYLOAD_TOO_LARGE: icon ${bytes.length} B exceeds ${MAX_ICON_BYTES} B`);
    }
    const v = validateIconBytes(bytes, declaredMime);
    const sha = toHex(sha256(bytes));
    const port = new SqlLedgerPort(this.sql, 0);
    const existing = port.getIcon(sha);
    const iconOut = (m) => ({
      sha256: m.sha256,
      mime: m.mime,
      width: m.width,
      height: m.height,
      byte_len: m.byte_len,
      url: `/v1/tokens/icon/${m.sha256}`
    });
    if (existing) return { ok: true, icon: iconOut(existing), duplicate: true };
    if (port.countIcons() >= 1024 || port.iconStoreBytes() + v.byte_len > MAX_ICON_STORE_BYTES) {
      throw new LecError("E-1107", "ICON_STORE_FULL: free-tier icon store cap reached");
    }
    const now = nowSec ?? this.nowSec();
    const meta = { sha256: sha, mime: v.mime, width: v.width, height: v.height, byte_len: v.byte_len };
    this.ctx.storage.transactionSync(() => {
      port.putIcon(meta, bytes, now);
    });
    this.dataWrites += 1;
    return { ok: true, icon: iconOut(meta) };
  }
  /** Raw icon bytes by content hash (for `GET /v1/tokens/icon/:sha`). */
  getIconBySha(shaHex) {
    const r = queryOne(
      this.sql,
      `SELECT mime, bytes, byte_len FROM asset_icons WHERE sha256 = ?1`,
      toBlob(fromHex(shaHex))
    );
    if (!r) return null;
    const bytes = toBytes(r.bytes);
    return { mime: String(r.mime), bytes_hex: toHex(bytes), byte_len: Number(r.byte_len) };
  }
  /** Raw icon bytes for an asset (for `GET /v1/tokens/:asset_id/icon`). */
  getTokenIconByAsset(assetIdHex) {
    const r = queryOne(
      this.sql,
      `SELECT icon_sha256, icon_mime FROM assets WHERE asset_id = ?1`,
      toBlob(fromHex(assetIdHex))
    );
    if (!r || r.icon_sha256 === null || r.icon_sha256 === void 0) return null;
    return this.getIconBySha(toHex(toBytes(r.icon_sha256)));
  }
  iconMetaFor(shaHex) {
    if (!shaHex) return null;
    const r = queryOne(
      this.sql,
      `SELECT sha256, mime, width, height, byte_len FROM asset_icons WHERE sha256 = ?1`,
      toBlob(fromHex(shaHex))
    );
    if (!r) return null;
    return {
      sha256: toHex(toBytes(r.sha256)),
      mime: String(r.mime),
      width: Number(r.width),
      height: Number(r.height),
      byte_len: Number(r.byte_len)
    };
  }
  /** Token descriptor view (amounts as decimal strings; anti-spoof badges keyed by asset_id). */
  tokenView(asset) {
    const iconMeta = this.iconMetaFor(asset.icon_sha256);
    return {
      asset_id: asset.asset_id,
      asset_id_short: shortAssetId(asset.asset_id),
      symbol: asset.symbol,
      name: asset.name,
      decimals: asset.decimals,
      total_supply: asset.total_supply.toString(),
      max_supply: asset.max_supply.toString(),
      initial_supply: asset.initial_supply.toString(),
      minted_total: asset.minted_total.toString(),
      burned_total: asset.burned_total.toString(),
      mint_authority_pkh: asset.mint_authority_pkh,
      freeze_authority_pkh: asset.freeze_authority_pkh,
      metadata_mutable: asset.metadata_mutable,
      metadata_locked: asset.metadata_locked,
      official_testnet: asset.official_testnet,
      testnet_demo: asset.official_testnet,
      unverified: !asset.official_testnet,
      verified: asset.official_testnet ? "testnet_demo" : "unverified",
      has_icon: asset.icon_sha256 !== null,
      icon_sha256: asset.icon_sha256,
      icon_mime: asset.icon_mime,
      icon: asset.icon_sha256 && iconMeta ? {
        sha256: asset.icon_sha256,
        mime: iconMeta.mime,
        width: iconMeta.width,
        height: iconMeta.height,
        byte_len: iconMeta.byte_len,
        url: `/v1/tokens/${asset.asset_id}/icon`
      } : null,
      description: asset.description,
      metadata_hash: asset.metadata_hash,
      creator_pkh: asset.creator_pkh,
      creator_pk: asset.creator_pk,
      creation_txid: asset.creation_txid,
      created_height: asset.created_height,
      holders: asset.holders,
      labels: asset.official_testnet ? ["TESTNET DEMO \u2014 not real USD/ETH/BTC"] : []
    };
  }
  poolAssetDescriptor(assetIdHex) {
    if (assetIdHex === LEC_ASSET_ID_HEX) {
      return {
        asset_id: LEC_ASSET_ID_HEX,
        symbol: "LEC",
        name: "Lemonz Chain",
        decimals: 8,
        native: true,
        official_testnet: false,
        unverified: false,
        icon_url: null
      };
    }
    const r = queryOne(
      this.sql,
      `SELECT * FROM assets WHERE asset_id = ?1`,
      toBlob(fromHex(assetIdHex))
    );
    if (!r) {
      return {
        asset_id: assetIdHex,
        symbol: "?",
        name: "unknown asset",
        decimals: 0,
        native: false,
        official_testnet: false,
        unverified: true,
        icon_url: null
      };
    }
    const a = assetRowFromSql(r);
    return {
      asset_id: a.asset_id,
      symbol: a.symbol,
      name: a.name,
      decimals: a.decimals,
      native: false,
      official_testnet: a.official_testnet,
      unverified: !a.official_testnet,
      icon_url: a.icon_sha256 ? `/v1/tokens/${a.asset_id}/icon` : null
    };
  }
  ratioDecimal(num2, numDec, den, denDec) {
    if (den === 0n) return "0";
    const SCALE = 12n;
    const shift = denDec - numDec + Number(SCALE);
    const scaled = shift >= 0 ? num2 * 10n ** BigInt(shift) / den : num2 / (den * 10n ** BigInt(-shift));
    const intPart = scaled / 10n ** SCALE;
    const frac = (scaled % 10n ** SCALE).toString().padStart(Number(SCALE), "0").replace(/0+$/, "");
    return frac.length > 0 ? `${intPart.toString()}.${frac}` : intPart.toString();
  }
  poolView(pool) {
    const assetA = this.poolAssetDescriptor(pool.asset_a);
    const assetB = this.poolAssetDescriptor(pool.asset_b);
    const official = pool.asset_a === LEC_ASSET_ID_HEX && assetB.official_testnet;
    return {
      pair_id: pool.pair_id,
      asset_a: assetA,
      asset_b: assetB,
      reserve_a: pool.reserve_a.toString(),
      reserve_b: pool.reserve_b.toString(),
      spot: {
        asset_b_per_asset_a: this.ratioDecimal(pool.reserve_b, assetB.decimals, pool.reserve_a, assetA.decimals),
        asset_a_per_asset_b: this.ratioDecimal(pool.reserve_a, assetA.decimals, pool.reserve_b, assetB.decimals)
      },
      lp_supply: pool.lp_supply.toString(),
      lp_locked: pool.lp_locked.toString(),
      lp_locked_pkh: `0x${DEAD_PKH_HEX}`,
      fee_bps: pool.fee_bps,
      swap_count: pool.swap_count,
      created_height: pool.created_height,
      last_swap_height: pool.last_swap_height,
      volume_a: pool.volume_a.toString(),
      volume_b: pool.volume_b.toString(),
      k_last: pool.k_last,
      seed: official ? "official_testnet" : null,
      labels: official ? ["TESTNET LIQUIDITY", "TESTNET ONLY \u2014 not real USD/ETH/BTC"] : []
    };
  }
  getTokensView(opts = {}) {
    const lim = Math.max(1, Math.min(100, Math.floor(Number.isFinite(opts.limit) ? opts.limit : 50)));
    const off = Math.max(0, Math.floor(Number.isFinite(opts.offset) ? opts.offset : 0));
    const where = [];
    const params = [];
    if (opts.creator) {
      params.push(toBlob(fromHex(opts.creator)));
      where.push(`creator_pkh = ?${params.length}`);
    }
    if (opts.owner) {
      params.push(toBlob(fromHex(opts.owner)));
      const n = params.length;
      params.push(toBlob(fromHex(opts.owner)));
      const n2 = params.length;
      where.push(`(mint_authority_pkh = ?${n} OR asset_id IN (SELECT asset_id FROM asset_balances WHERE owner_pkh = ?${n2} AND amount > 0))`);
    }
    const whereSql = where.length > 0 ? `WHERE ${where.join(" AND ")}` : "";
    const total = Number(
      queryOne(this.sql, `SELECT COUNT(*) AS c FROM assets ${whereSql}`, ...params)?.c ?? 0
    );
    const rows = queryAll(
      this.sql,
      `SELECT * FROM assets ${whereSql} ORDER BY created_height ASC, asset_id ASC LIMIT ?${params.length + 1} OFFSET ?${params.length + 2}`,
      ...params,
      lim,
      off
    );
    return {
      ok: true,
      total,
      limit: lim,
      offset: off,
      tokens: rows.map((r) => this.tokenView(assetRowFromSql(r)))
    };
  }
  getTokenDetailView(assetIdHex) {
    const r = queryOne(
      this.sql,
      `SELECT * FROM assets WHERE asset_id = ?1`,
      toBlob(fromHex(assetIdHex))
    );
    if (!r) throw new LecError("E-0404", `ASSET_NOT_FOUND: asset ${assetIdHex.slice(0, 16)}\u2026 does not exist`);
    const pool = queryOne(
      this.sql,
      `SELECT * FROM amm_pools WHERE asset_a = ?1 OR asset_b = ?1`,
      toBlob(fromHex(assetIdHex))
    );
    return {
      ok: true,
      asset: this.tokenView(assetRowFromSql(r)),
      pool: pool ? this.poolView(poolRowFromSql(pool)) : null
    };
  }
  getBalancesView(accountIdHex) {
    const acct = accountIdHex.toLowerCase();
    if (!/^[0-9a-f]{40}$/.test(acct)) {
      throw new LecError("E-1103", "INVALID_ACCOUNT_ID: account_id must be 20-byte (40 hex)");
    }
    const rows = queryAll(
      this.sql,
      `SELECT b.amount AS b_amount, b.frozen AS b_frozen, b.updated_height AS b_updated_height, a.*
         FROM asset_balances b JOIN assets a ON a.asset_id = b.asset_id
        WHERE b.owner_pkh = ?1 ORDER BY a.created_height ASC, a.asset_id ASC LIMIT 256`,
      toBlob(fromHex(acct))
    );
    const balances = rows.map((row) => {
      const a = assetRowFromSql(row);
      const iconMeta = this.iconMetaFor(a.icon_sha256);
      return {
        asset_id: a.asset_id,
        asset_id_short: shortAssetId(a.asset_id),
        symbol: a.symbol,
        name: a.name,
        decimals: a.decimals,
        balance: BigInt(Number(row.b_amount)).toString(),
        frozen: Number(row.b_frozen) === 1,
        updated_height: Number(row.b_updated_height),
        official_testnet: a.official_testnet,
        unverified: !a.official_testnet,
        icon: a.icon_sha256 && iconMeta ? {
          sha256: a.icon_sha256,
          mime: iconMeta.mime,
          width: iconMeta.width,
          height: iconMeta.height,
          byte_len: iconMeta.byte_len,
          url: `/v1/tokens/${a.asset_id}/icon`
        } : null
      };
    });
    return { ok: true, account_id: acct, balances };
  }
  getPoolsView(opts = {}) {
    const lim = Math.max(1, Math.min(100, Math.floor(Number.isFinite(opts.limit) ? opts.limit : 50)));
    const off = Math.max(0, Math.floor(Number.isFinite(opts.offset) ? opts.offset : 0));
    const total = Number(queryOne(this.sql, `SELECT COUNT(*) AS c FROM amm_pools`)?.c ?? 0);
    const rows = queryAll(
      this.sql,
      `SELECT * FROM amm_pools ORDER BY created_height ASC, pair_id ASC LIMIT ?1 OFFSET ?2`,
      lim,
      off
    );
    return { ok: true, total, limit: lim, offset: off, pools: rows.map((r) => this.poolView(poolRowFromSql(r))) };
  }
  getPoolDetailView(pairIdHex, assetIdHex) {
    let row = null;
    if (pairIdHex) {
      row = queryOne(
        this.sql,
        `SELECT * FROM amm_pools WHERE pair_id = ?1`,
        toBlob(fromHex(pairIdHex))
      );
    } else if (assetIdHex) {
      row = queryOne(
        this.sql,
        `SELECT * FROM amm_pools WHERE asset_a = ?1 OR asset_b = ?1`,
        toBlob(fromHex(assetIdHex))
      );
    }
    if (!row) throw new LecError("E-0404", "POOL_NOT_FOUND: pool does not exist");
    return { ok: true, pool: this.poolView(poolRowFromSql(row)) };
  }
  quoteView(pairIdHex, direction, amountInStr) {
    if (!/^\d{1,17}$/.test(amountInStr)) throw new LecError("E-1103", "AMOUNT_INVALID: amount_in must be a decimal integer");
    const amountIn = BigInt(amountInStr);
    if (amountIn <= 0n || amountIn > ASSET_MAX_SUPPLY_BASE) {
      throw new LecError("E-1103", `AMOUNT_INVALID: amount_in outside (0, ${ASSET_MAX_SUPPLY_BASE.toString()}]`);
    }
    const row = queryOne(
      this.sql,
      `SELECT * FROM amm_pools WHERE pair_id = ?1`,
      toBlob(fromHex(pairIdHex))
    );
    if (!row) throw new LecError("E-0404", "POOL_NOT_FOUND: pool does not exist");
    const pool = poolRowFromSql(row);
    if (direction !== 0 && direction !== 1) throw new LecError("E-1103", "LECAMM1_INVALID: direction must be 0 or 1");
    const descA = this.poolAssetDescriptor(pool.asset_a);
    const descB = this.poolAssetDescriptor(pool.asset_b);
    const reserveIn = direction === 0 ? pool.reserve_a : pool.reserve_b;
    const reserveOut = direction === 0 ? pool.reserve_b : pool.reserve_a;
    const decIn = direction === 0 ? descA.decimals : descB.decimals;
    const decOut = direction === 0 ? descB.decimals : descA.decimals;
    const amountOut = getAmountOut(amountIn, reserveIn, reserveOut);
    const impact = priceImpactBps(amountIn, reserveIn, reserveOut, amountOut);
    return {
      ok: true,
      pair_id: pool.pair_id,
      direction,
      asset_in: direction === 0 ? descA.asset_id : descB.asset_id,
      asset_out: direction === 0 ? descB.asset_id : descA.asset_id,
      amount_in: amountIn.toString(),
      amount_out: amountOut.toString(),
      fee_bps: AMM_FEE_BPS,
      reserve_in: reserveIn.toString(),
      reserve_out: reserveOut.toString(),
      spot_price: this.ratioDecimal(reserveOut, decOut, reserveIn, decIn),
      price_impact_bps: impact,
      note: "pool reserve ratio only \u2014 no USD oracle"
    };
  }
  /** Reverse-replay `asset_undo` / `amm_undo` above `forkHeight` and drop token index rows > fork. */
  rollbackTokenLedger(forkHeight) {
    const assetUndo = queryAll(
      this.sql,
      `SELECT tbl, key_a, key_b, prev_row FROM asset_undo WHERE height > ?1 ORDER BY id DESC`,
      forkHeight
    );
    for (const u of assetUndo) {
      const kind = String(u.tbl);
      if (u.prev_row === null) deleteRowByKey(this.sql, kind, String(u.key_a), String(u.key_b));
      else restoreRowFromSnapshot(this.sql, kind, String(u.prev_row));
    }
    const ammUndo = queryAll(
      this.sql,
      `SELECT tbl, key_a, key_b, prev_row FROM amm_undo WHERE height > ?1 ORDER BY id DESC`,
      forkHeight
    );
    for (const u of ammUndo) {
      const kind = String(u.tbl);
      if (u.prev_row === null) deleteRowByKey(this.sql, kind, String(u.key_a), String(u.key_b));
      else restoreRowFromSnapshot(this.sql, kind, String(u.prev_row));
    }
    this.sql.exec(`DELETE FROM asset_undo WHERE height > ?1`, forkHeight);
    this.sql.exec(`DELETE FROM amm_undo WHERE height > ?1`, forkHeight);
    this.sql.exec(`DELETE FROM asset_ops WHERE height > ?1`, forkHeight);
    this.sql.exec(`DELETE FROM amm_ops WHERE height > ?1`, forkHeight);
    this.sql.exec(`DELETE FROM asset_fees WHERE height > ?1`, forkHeight);
    this.sql.exec(`DELETE FROM asset_nonces WHERE height > ?1`, forkHeight);
  }
  /**
   * Reorg requeue for orphaned token/AMM txs: dry-run the op against the restored
   * fork state; requeue into `pending_public_txs` only if it still validates.
   */
  requeueOrphanTokenTx(any, forkHeight, now, operatorPubkeyHex) {
    const txidBlob = toBlob(any.txid);
    if (queryOne(this.sql, `SELECT txid FROM public_txs WHERE txid = ?1`, txidBlob)) return false;
    if (queryOne(this.sql, `SELECT txid FROM pending_public_txs WHERE txid = ?1`, txidBlob)) return false;
    if (any.family === "lecamm1") {
      if (any.expiryHeight < BigInt(forkHeight + 1)) return false;
      if (any.expiryHeight > BigInt(forkHeight + MAX_AMM_DEADLINE_BLOCKS)) return false;
    } else if (any.expiryHeight !== 0n && BigInt(forkHeight) > any.expiryHeight) {
      return false;
    }
    const tokenTx = any.family === "lectk1" ? any.lectk1 : any.lecamm1;
    if (tokenTx.nonce !== 0n) {
      const used = queryOne(
        this.sql,
        `SELECT txid FROM asset_nonces WHERE signer_pkh = ?1 AND nonce = ?2`,
        toBlob(tokenTx.signerPkh),
        tokenTx.nonce.toString()
      );
      if (used && toHex(toBytes(used.txid)) !== any.txidHex) return false;
    }
    const baseUtxo = (qTxid, qVout) => {
      const r = queryOne(
        this.sql,
        `SELECT account_id, value_lem, spent_at FROM public_utxos WHERE txid = ?1 AND vout = ?2`,
        toBlob(fromHex(qTxid)),
        qVout
      );
      if (!r) return null;
      return { accountIdHex: toHex(toBytes(r.account_id)), valueLem: BigInt(Number(r.value_lem)), spent: r.spent_at !== null };
    };
    const dryPort = memoryLedgerFromSql(this.sql, new OverlayUtxoAccess(baseUtxo));
    const dryCtx = { height: forkHeight + 1, nowSec: now, operatorPubkeyHex, txidHex: any.txidHex };
    try {
      if (any.family === "lectk1") applyLectK1Op(dryPort, any.lectk1, dryCtx);
      else applyLecAmm1Op(dryPort, any.lecamm1, dryCtx);
    } catch (err) {
      const reason = err instanceof Error ? err.message : String(err);
      console.log(JSON.stringify({ event: "asset_requeue_dropped", txid: any.txidHex, reason }));
      return false;
    }
    this.sql.exec(
      `INSERT INTO pending_public_txs (txid, kind, received_at, expiry_height, payload, verified, mint_nonce)
       VALUES (?1, ?2, ?3, ?4, ?5, 1, NULL)`,
      txidBlob,
      any.publicKind,
      now,
      Number(any.expiryHeight),
      toBlob(any.raw)
    );
    for (const inp of any.inputs) {
      const key = outpointKey(toHex(inp.prevTxid), inp.prevVout);
      this.sql.exec(
        `INSERT INTO pending_public_inputs (outpoint, txid, expires_at) VALUES (?1, ?2, ?3)
         ON CONFLICT(outpoint) DO UPDATE SET txid = excluded.txid, expires_at = excluded.expires_at`,
        key,
        txidBlob,
        now + 3600
      );
    }
    return true;
  }
  /** Chain state needed by the worker finalizer to build a real 5/7 QC. */
  getFinalityState() {
    const m = this.readMeta();
    return {
      chain_id: m.chain_id,
      network_id: m.network_id,
      genesis_hash: m.genesis_hash,
      validator_set_root: m.validator_set_root,
      height: m.tip_height,
      hash: m.tip_hash,
      finalized_height: m.finalized_height,
      finalized_hash: m.finalized_hash,
      epoch: m.epoch,
      qc_phase: m.qc_phase
    };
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
      note_root: canonicalNoteRoot(m.note_tree_size, m.note_root),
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
      public_utxo_supply_lem: m.public_utxo_supply_lem ?? "0",
      faucet_minted_lem: m.faucet_minted_lem ?? "0",
      public_tx_count: Number(queryOne(this.sql, `SELECT COUNT(*) AS c FROM public_txs`)?.c ?? 0),
      asset_count: Number(queryOne(this.sql, `SELECT COUNT(*) AS c FROM assets`)?.c ?? 0),
      pool_count: Number(queryOne(this.sql, `SELECT COUNT(*) AS c FROM amm_pools`)?.c ?? 0),
      amm_lec_reserve_lem: this.ammLecReserveLem().toString(),
      total_burned_lem: this.totalBurnedLem().toString(),
      ...this.getShieldedStateView(),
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
  // ─────────── Phase 8B Wave 7C-3 — Client-Blind shielded faucet mint (LECSM1) ───────────
  /**
   * Step 1 of `POST /v1/faucet/shielded`: validate + reserve one commitment.
   *
   * Inside one synchronous transaction:
   *  - fail-closed triple-lock faucet gate (`isFaucetEnabled(this.env)` ⇒ 404);
   *  - canonical `0 < cm < q` (already parsed by the caller; re-checked here);
   *  - `cm` uniqueness across **pending**, **minted** and **existing NCT leaves** ⇒ 409;
   *  - shared daily cap `MAX_FAUCET_CLAIMS_PER_DAY` (50/UTC day, clock-skew-safe rollover
   *    in `faucet_state`; the same `claim_seq` yields the monotonic mint `nonce`);
   *  - pending row cap `MAX_SHIELDED_PENDING_MINTS` (unsigned leftovers older than
   *    `SHIELDED_PENDING_UNSIGNED_TTL_SECONDS` pruned first);
   *  - inserts `(nonce, cm, value_lem, faucet_pk, record NULL, received_at)` and returns
   *    the chain context the Worker needs to sign the `LEC_SHIELDED_MINT_V1` digest.
   * The signed 144-byte record is attached by `commitShieldedMint`.
   */
  reserveShieldedMint(args) {
    if (!isFaucetEnabled({
      TESTNET_FAUCET_ENABLED: this.env.TESTNET_FAUCET_ENABLED,
      CHAIN_ID: this.env.CHAIN_ID,
      NETWORK_ID: this.env.NETWORK_ID
    })) {
      throw new LecError("E-0404", "FAUCET_DISABLED: the testnet faucet is not enabled on this node");
    }
    const cmParsed = parseShieldedMintBody({ cm_hex: args.cmHex });
    if (typeof args.faucetPkHex !== "string" || !/^[0-9a-f]{64}$/i.test(args.faucetPkHex)) {
      throw new LecError("E-1103", "INVALID_FAUCET_PK: faucet_pk must be 32-byte hex");
    }
    const faucetPkHex = args.faucetPkHex.toLowerCase();
    const now = args.nowSec ?? this.nowSec();
    const today = utcDay(now);
    const meta = this.readMeta();
    return this.ctx.storage.transactionSync(() => {
      this.purgeExpiredPendingCm(now);
      const inPending = queryOne(
        this.sql,
        `SELECT nonce FROM shielded_mints_pending WHERE cm = ?1`,
        toBlob(cmParsed.cm)
      );
      if (inPending) {
        throw new LecError("E-1104", `DUPLICATE_CM: commitment ${cmParsed.cmHex.slice(0, 16)}\u2026 is already pending for a shielded mint`, {
          httpStatus: 409
        });
      }
      const inMinted = queryOne(
        this.sql,
        `SELECT cm FROM shielded_minted WHERE cm = ?1`,
        toBlob(cmParsed.cm)
      );
      if (inMinted) {
        throw new LecError("E-1104", `DUPLICATE_CM: commitment ${cmParsed.cmHex.slice(0, 16)}\u2026 was already minted`, {
          httpStatus: 409
        });
      }
      if (nctLeafExists(this.sql, cmParsed.cm)) {
        throw new LecError("E-1104", `DUPLICATE_CM: commitment ${cmParsed.cmHex.slice(0, 16)}\u2026 is already an NCT leaf`, {
          httpStatus: 409
        });
      }
      const reservedCm = queryOne(
        this.sql,
        `SELECT ref FROM pending_cm WHERE cm = ?1`,
        toBlob(cmParsed.cm)
      );
      if (reservedCm) {
        throw new LecError(
          "E-1104",
          `DUPLICATE_CM: commitment ${cmParsed.cmHex.slice(0, 16)}\u2026 is already reserved by pending ${String(reservedCm.ref).split(":")[0]} flow`,
          { httpStatus: 409 }
        );
      }
      const state = queryOne(
        this.sql,
        `SELECT day_utc, claims_today, claim_seq FROM faucet_state WHERE id = 1`
      );
      let todayCount;
      let seq;
      if (!state) {
        todayCount = 0;
        seq = 0;
        this.sql.exec(
          `INSERT INTO faucet_state (id, day_utc, claims_today, claim_seq, updated_at) VALUES (1, ?1, 0, 0, ?2)`,
          today,
          now
        );
        this.dataWrites += 1;
      } else if (state.day_utc < today) {
        todayCount = 0;
        seq = Number(state.claim_seq);
        this.sql.exec(
          `UPDATE faucet_state SET day_utc = ?1, claims_today = 0, updated_at = ?2 WHERE id = 1`,
          today,
          now
        );
        this.dataWrites += 1;
      } else {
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
      const pendingCount = Number(
        queryOne(this.sql, `SELECT COUNT(*) AS c FROM shielded_mints_pending`)?.c ?? 0
      );
      if (pendingCount >= MAX_SHIELDED_PENDING_MINTS) {
        this.sql.exec(
          `DELETE FROM shielded_mints_pending WHERE record IS NULL AND received_at < ?1`,
          now - SHIELDED_PENDING_UNSIGNED_TTL_SECONDS
        );
        this.dataWrites += 1;
        const after = Number(
          queryOne(this.sql, `SELECT COUNT(*) AS c FROM shielded_mints_pending`)?.c ?? 0
        );
        if (after >= MAX_SHIELDED_PENDING_MINTS) {
          throw new LecError(
            "E-1101",
            `FAUCET_FULL: ${MAX_SHIELDED_PENDING_MINTS} shielded mints are pending; retry later`,
            { retryAfterSeconds: 600 }
          );
        }
      }
      const nonce = seq + 1;
      this.sql.exec(
        `INSERT INTO shielded_mints_pending (nonce, cm, value_lem, faucet_pk, record, received_at)
         VALUES (?1, ?2, ?3, ?4, NULL, ?5)`,
        nonce.toString(),
        toBlob(cmParsed.cm),
        Number(SHIELDED_FAUCET_DRIP_LEM),
        toBlob(fromHex(faucetPkHex)),
        now
      );
      this.sql.exec(
        `UPDATE faucet_state SET claims_today = ?1, claim_seq = ?2, updated_at = ?3 WHERE id = 1`,
        todayCount + 1,
        nonce,
        now
      );
      this.reservePendingCm(cmParsed.cm, "mint", `mint:${nonce.toString()}`, now);
      this.dataWrites += 3;
      return {
        ok: true,
        state: "reserved",
        mint_id: nonce,
        nonce: nonce.toString(),
        cm_hex: cmParsed.cmHex,
        value_lem: SHIELDED_FAUCET_DRIP_LEM.toString(),
        chain_id: meta.chain_id,
        network_id: meta.network_id,
        genesis_hash: meta.genesis_hash,
        domain: SHIELDED_MINT_DOMAIN
      };
    });
  }
  /**
   * Step 2 of `POST /v1/faucet/shielded`: attach the Worker-signed 144-byte `LECSM1`
   * record to the pending row reserved by `reserveShieldedMint`. Idempotent when the
   * same record is committed again; rejects any record that does not match the
   * reservation (cm / value / faucet_pk / nonce). The Ed25519 signature itself is
   * verified at block admission (Worker `/v1/block` + DO `/internal/block`).
   */
  commitShieldedMint(args) {
    if (typeof args.nonce !== "string" || !/^\d+$/.test(args.nonce)) {
      throw new LecError("E-1103", "INVALID_NONCE: nonce must be a decimal string");
    }
    if (typeof args.recordHex !== "string" || !/^[0-9a-fA-F]{288}$/.test(args.recordHex)) {
      throw new LecError("E-1103", `INVALID_RECORD: record_hex must be ${SHIELDED_MINT_RECORD_BYTES * 2} hex characters`);
    }
    const recordBytes = new Uint8Array(SHIELDED_MINT_RECORD_BYTES);
    for (let i = 0; i < recordBytes.length; i++) {
      recordBytes[i] = parseInt(args.recordHex.slice(i * 2, i * 2 + 2), 16);
    }
    const rec = parseShieldedMintRecord(recordBytes);
    return this.ctx.storage.transactionSync(() => {
      const row = queryOne(
        this.sql,
        `SELECT nonce, cm, value_lem, faucet_pk, record FROM shielded_mints_pending WHERE nonce = ?1`,
        args.nonce
      );
      if (!row) {
        throw new LecError("E-0404", `SHIELDED_MINT_NOT_RESERVED: no pending reservation for nonce ${args.nonce}`);
      }
      if (rec.nonce.toString() !== args.nonce) {
        throw new LecError("E-1103", "SHIELDED_MINT_RECORD_MISMATCH: record nonce != reservation nonce");
      }
      if (toHex(toBytes(row.cm)) !== rec.cmHex) {
        throw new LecError("E-1103", "SHIELDED_MINT_RECORD_MISMATCH: record cm != reserved cm");
      }
      if (Number(row.value_lem) !== Number(rec.valueLem)) {
        throw new LecError("E-1103", "SHIELDED_MINT_RECORD_MISMATCH: record value != reserved value");
      }
      if (toHex(toBytes(row.faucet_pk)) !== rec.faucetPkHex) {
        throw new LecError("E-1103", "SHIELDED_MINT_RECORD_MISMATCH: record faucet_pk != reserved faucet_pk");
      }
      if (row.record !== null && row.record !== void 0) {
        const prevHex = toHex(toBytes(row.record));
        if (prevHex !== toHex(recordBytes)) {
          throw new LecError("E-1108", "IDEMPOTENCY_CONFLICT: reservation already committed with a different record");
        }
      } else {
        this.sql.exec(
          `UPDATE shielded_mints_pending SET record = ?1 WHERE nonce = ?2`,
          toBlob(recordBytes),
          args.nonce
        );
        this.dataWrites += 1;
      }
      return {
        ok: true,
        state: "pending",
        mint_id: Number(args.nonce),
        nonce: args.nonce,
        cm_hex: rec.cmHex,
        value_lem: rec.valueLem.toString(),
        record_hex: toHex(recordBytes)
      };
    });
  }
  /**
   * Signed, unmined `LECSM1` records the next block should pack (oldest first, ≤
   * `SHIELDED_MAX_MINTS_PER_BLOCK`). Each returned record is re-validated (canonical
   * parse, cm not already minted / leaf) so a block built purely from this list passes
   * admission; the Ed25519 signature is verified again at admission.
   */
  getPendingShieldedMintsHex(limit = SHIELDED_MAX_MINTS_PER_BLOCK) {
    const max = Math.max(1, Math.min(Math.floor(limit), SHIELDED_MAX_MINTS_WIRE));
    const rows = queryAll(
      this.sql,
      `SELECT record FROM shielded_mints_pending WHERE record IS NOT NULL
        ORDER BY received_at ASC, CAST(nonce AS INTEGER) ASC, nonce ASC LIMIT ?1`,
      max
    );
    const out = [];
    for (const r of rows) {
      let rec;
      try {
        rec = parseShieldedMintRecord(toBytes(r.record));
      } catch {
        continue;
      }
      const mined = queryOne(
        this.sql,
        `SELECT cm FROM shielded_minted WHERE cm = ?1 OR nonce = ?2`,
        toBlob(rec.cm),
        rec.nonce.toString()
      );
      if (mined) continue;
      if (nctLeafExists(this.sql, rec.cm)) continue;
      out.push(toHex(rec.raw));
    }
    return out;
  }
  /**
   * `GET /v1/shielded/leaves?from=&limit=` — canonical NCT leaf pages (`nct_leaves`)
   * so a browser wallet can build exact depth-32 BN254 Poseidon Merkle paths for real
   * `LECS1` spending. Hard cap `limit ≤ SHIELDED_LEAVES_MAX_LIMIT` (512) per call;
   * returns the current `note_tree_size`, `note_root` and the 33 canonical
   * `empty_roots` as a path-building hint.
   */
  getNctLeavesPage(fromRaw, limitRaw) {
    const from = Number.isSafeInteger(fromRaw) && fromRaw >= 0 ? Math.floor(fromRaw) : 0;
    if (!Number.isSafeInteger(limitRaw) || limitRaw < 1 || limitRaw > SHIELDED_LEAVES_MAX_LIMIT) {
      throw new LecError(
        "E-1103",
        `LEAVES_LIMIT: limit must be an integer in [1, ${SHIELDED_LEAVES_MAX_LIMIT}]`
      );
    }
    const limit = Math.floor(limitRaw);
    const nct = loadNctState(this.sql);
    const leaves = listNctLeaves(this.sql, from, limit);
    return {
      ok: true,
      leaf_index_start: from,
      leaf_index_end: leaves.length > 0 ? leaves[leaves.length - 1].leaf_index : from - 1,
      count: leaves.length,
      total: nct.treeSize,
      nct_leaf_rows: countNctLeaves(this.sql),
      note_tree_size: nct.treeSize,
      note_root: nct.rootHex,
      empty_roots_bn254: emptyRootsLeHex(),
      leaves: leaves.map((l) => ({
        leaf_index: l.leaf_index,
        cm_hex: l.cm_hex,
        height: l.height,
        source: l.source
      }))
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
    const now = this.nowSec();
    const pw = this.getPowWindow(maxCount);
    const shieldedHex = this.getPendingShieldedHex(now);
    const maspHex = this.getPendingMaspHex(now);
    return {
      ...pw,
      pvk_sha256: m.pvk_sha256,
      finalized_height: m.finalized_height,
      finalized_epoch: m.finalized_epoch,
      epoch: m.epoch,
      fee_step: m.fee_step,
      note_tree_size: m.note_tree_size,
      nullifier_tree_size: m.nullifier_tree_size,
      // Phase 8 Wave 2A: verified pending LECT1 txs the next block should pack.
      // Phase 14C: `masp_hex` carries verified MASP v3 items (LECS3/LECM3/LECMA1) for LECBLK5.
      pending: {
        public_hex: this.getPendingPublicHex(8),
        public_count: this.verifiedPublicPendingCount(m.tip_height),
        shielded_hex: shieldedHex,
        shielded_count: shieldedHex.length,
        shielded_mints_hex: this.getPendingShieldedMintsHex(),
        masp_hex: maspHex,
        masp_count: maspHex.length
      }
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
    {
      const seenNf = [];
      const set = /* @__PURE__ */ new Set();
      for (const nf of bundle.nullifiers) {
        const hex = toHex(nf);
        if (set.has(hex)) {
          throw new LecError("E-1104", "NULLIFIER_SPENT: duplicate nullifier inside bundle");
        }
        set.add(hex);
      }
      void seenNf;
    }
    this.assertBundleAnchorCanonical(toHex(bundle.anchor), meta);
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
          const storedRow = queryOne(
            this.sql,
            `SELECT verified FROM pending_txs WHERE txid = ?1`,
            toBlob(txidBytes)
          );
          let storedVerified = storedRow ? Number(storedRow.verified) === 1 : false;
          if (!storedRow && bundle.nullifiers.length > 0) {
            storedVerified = bundle.nullifiers.every(
              (nf) => queryOne(this.sql, `SELECT nf FROM nullifiers WHERE nf = ?1`, toBlob(nf)) !== null
            );
          }
          return {
            ok: true,
            txid: prev.txid ? toHex(toBytes(prev.txid)) : txidHex,
            state: storedVerified ? "accepted" : "pending_verification",
            bundleKind: bundle.kind,
            actionWeight: bundle.actionWeight,
            verified: storedVerified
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
      if (verified) {
        const pendingCount = queryOne(this.sql, `SELECT COUNT(*) AS c FROM pending_txs WHERE verified = 1`)?.c ?? 0;
        if (pendingCount >= 1024) {
          throw new LecError("E-1107", "NODE_PAUSED: mempool full (1024 verified pending txs)");
        }
      } else {
        const unverifiedCount = queryOne(this.sql, `SELECT COUNT(*) AS c FROM pending_txs WHERE verified = 0`)?.c ?? 0;
        if (unverifiedCount >= 1024) {
          this.sql.exec(
            `DELETE FROM pending_txs WHERE txid IN (
               SELECT txid FROM pending_txs WHERE verified = 0 ORDER BY received_at ASC, txid ASC LIMIT ?1
             )`,
            unverifiedCount - 1023
          );
        }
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
      if (verified) {
        for (const nf of bundle.nullifiers) {
          this.sql.exec(
            `INSERT INTO pending_nullifiers (nf, txid, expires_at) VALUES (?1, ?2, ?3)
             ON CONFLICT(nf) DO UPDATE SET txid = excluded.txid, expires_at = excluded.expires_at`,
            toBlob(nf),
            toBlob(txidBytes),
            now + 3600
          );
        }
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
      this.dataWrites += 1 + (verified ? bundle.nullifiers.length : 0);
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
  // ─────────── Phase 8B Wave 2 — real `LECS1` shielded bundles ───────────
  /** Current shielded NCT state + anchor/nullifier counts (read-only). */
  getShieldedStateView() {
    const nct = loadNctState(this.sql);
    const shieldedNullifiers = Number(
      queryOne(this.sql, `SELECT COUNT(*) AS c FROM shielded_nullifiers`)?.c ?? 0
    );
    const validAnchors = Number(
      queryOne(this.sql, `SELECT COUNT(*) AS c FROM valid_anchors`)?.c ?? 0
    );
    const subtrees = Number(
      queryOne(this.sql, `SELECT COUNT(*) AS c FROM nct_subtrees`)?.c ?? 0
    );
    return {
      shielded_note_tree_size: nct.treeSize,
      shielded_note_root: nct.rootHex,
      shielded_nullifier_count: shieldedNullifiers,
      shielded_valid_anchor_count: validAnchors,
      shielded_subtree_count: subtrees,
      shielded_pool_supply_lem: this.shieldedPoolSupplyLem().toString(),
      shielded_mint_count: this.shieldedMintCount(),
      shielded_pending_mint_count: this.shieldedPendingMintCount(),
      shielded_leaf_count: countNctLeaves(this.sql)
    };
  }
  /**
   * Phase 8B Wave 3 — live shielded-chain status for `GET /v1/shielded/status`:
   * canonical BN254 NCT state, nullifier / anchor / subtree counts, shielded tx and
   * block totals, plus the includable shielded mempool (what `/v1/work` would offer).
   * Read-only; every number is read from the real SQLite tables, never estimated.
   */
  getShieldedStatusView() {
    const m = this.readMeta();
    const now = this.nowSec();
    const nct = loadNctState(this.sql);
    const count = (where = "1=1") => Number(queryOne(this.sql, `SELECT COUNT(*) AS c FROM ${where}`)?.c ?? 0);
    const includable = this.getPendingShieldedHex(now);
    const maspIncludable = this.getPendingMaspHex(now);
    const lastRow = queryOne(this.sql, `SELECT MAX(height) AS h FROM shielded_txs`);
    const blockRow = queryOne(this.sql, `SELECT COUNT(DISTINCT height) AS c FROM shielded_txs`);
    const ts = this.turnstileView();
    const shieldTxCount = this.shieldTxCount();
    const shieldPendingCount = count(`pending_public_txs WHERE kind = ${LECT1_KIND_SHIELD} AND verified = 1`);
    const leafBySource = countNctLeavesBySource(this.sql);
    return {
      ok: true,
      height: m.tip_height,
      // Phase 14H audit — real finality height (matches `/health` / `/v1/status`,
      // never null on a live node) + explicit active circuit versions.
      finalized_height: m.finalized_height,
      shielded_circuit_version: SHIELDED_CIRCUIT_VERSION,
      active_shielded_versions: [SHIELDED_CIRCUIT_VERSION, SHIELDED_V2_CIRCUIT_VERSION, SHIELDED_V3_CIRCUIT_VERSION],
      masp_circuit_version: SHIELDED_V3_CIRCUIT_VERSION,
      shielded_domain_id: SHIELDED_DOMAIN_ID,
      // Live canonical shielded state (BN254 Poseidon1 NCT, depth 32).
      shielded_note_tree_size: nct.treeSize,
      shielded_note_root: nct.rootHex,
      note_tree_size: m.note_tree_size,
      note_root: canonicalNoteRoot(m.note_tree_size, m.note_root),
      shielded_nullifier_count: count("shielded_nullifiers"),
      shielded_valid_anchor_count: count("valid_anchors"),
      shielded_subtree_count: count("nct_subtrees"),
      // Admits
      shielded_tx_count: count("shielded_txs"),
      shielded_block_count: Number(blockRow?.c ?? 0),
      shielded_last_height: lastRow?.h !== null && lastRow?.h !== void 0 ? Number(lastRow.h) : null,
      // Shielded mempool (verified rows + what is currently includable in the next block)
      shielded_pending_count: count(`shielded_pending WHERE verified = 1`),
      shielded_pending_includable: includable.length,
      shielded_pending_nullifier_reservations: count("pending_shielded_nullifiers"),
      // Phase 8B Wave 7C-3 — Client-Blind shielded faucet mints + leaves
      shielded_pool_supply_lem: this.shieldedPoolSupplyLem().toString(),
      shielded_mint_count: count("shielded_minted"),
      shielded_pending_mint_count: count("shielded_mints_pending"),
      shielded_pending_mint_includable: this.getPendingShieldedMintsHex().length,
      shielded_leaf_count: count("nct_leaves"),
      shielded_leaf_count_by_source: leafBySource,
      // Phase 9 Wave 2A — `Shield` (public → private) counters + honest Turnstile.
      // All values are real table sums (never the height-schedule projection).
      shield_tx_count: shieldTxCount,
      public_to_shielded_count: shieldTxCount,
      shield_pending_count: shieldPendingCount,
      shield_last_height: this.shieldLastHeight(),
      total_shielded_in_lem: ts.total_shielded_in_lem.toString(),
      shielded_faucet_minted_lem: ts.shielded_faucet_minted_lem.toString(),
      total_unshielded_out_lem: ts.total_unshielded_out_lem.toString(),
      shielded_pool_balance_lem: ts.shielded_pool_balance_lem.toString(),
      tracked_issuance_lem: ts.tracked_issuance_lem.toString(),
      public_plus_shielded_lem: ts.public_plus_shielded_lem.toString(),
      turnstile_ok: ts.turnstile_ok,
      turnstile_violation: ts.turnstile_violation,
      turnstile_root_v1: ts.turnstile_root_v1,
      value_pools_v2_active: m.value_pools_v2 === true,
      shielded_mint_domain: SHIELDED_MINT_DOMAIN,
      shielded_faucet_drip_lem: SHIELDED_FAUCET_DRIP_LEM.toString(),
      // Phase 9B Wave 2B — circuit v2 / Unshield (z→t) counters (all real table sums).
      shielded_v2_circuit_version: SHIELDED_V2_CIRCUIT_VERSION,
      shielded_v2_domain_id: SHIELDED_V2_DOMAIN_ID,
      unshield_tx_count: this.unshieldTxCount(),
      unshield_last_height: this.unshieldLastHeight(),
      unshield_pending_count: this.unshieldPendingCount(),
      unshield_fee_burned_lem: this.unshieldFeesBurnedLem().toString(),
      total_burned_lem: ts.total_burned_lem.toString(),
      // Phase 14C — MASP v3 / Shielded-Only cutover (honest accounting).
      masp_v3_enabled: true,
      vk2_v3_sha256: VK2_V3_SHA256,
      vk_mint_v3_sha256: VK_MINT_V3_SHA256,
      shielded_only_height: m.shielded_only_height ?? 0,
      shielded_only_active: this.isShieldedOnlyActive(),
      burned_public_supply_lem: this.burnedPublicSupplyLem().toString(),
      active_public_supply_lem: this.activePublicSupplyLem().toString(),
      masp_lec_pool_lem: this.maspLecPoolLem().toString(),
      masp_asset_count: this.maspAssetCount(),
      masp_pending_count: count(`masp_pending WHERE verified = 1`),
      masp_pending_includable: maspIncludable.length,
      masp_tx_count: count("masp_txs"),
      masp_leaf_count: (leafBySource.masp_tx ?? 0) + (leafBySource.mint_v3 ?? 0) + (leafBySource.swap_lp ?? 0) + (leafBySource.coinbase_shielded ?? 0),
      ts: now
    };
  }
  /** Canonical anchor-history check (`BAD_ANCHOR` ⇒ 422 E-1105). */
  checkShieldedAnchors(anchorsHex) {
    for (const a of anchorsHex) {
      if (typeof a !== "string" || !/^[0-9a-fA-F]{64}$/.test(a)) {
        throw new LecError("E-1103", "SHIELDED_ANCHOR: anchor must be 32-byte hex");
      }
      if (!isValidAnchor(this.sql, a.toLowerCase())) {
        throw new LecError(
          "E-1105",
          `BAD_ANCHOR: anchor ${a.slice(0, 16)}\u2026 is not a canonical BNCT root in valid_anchors history`,
          { httpStatus: 422 }
        );
      }
    }
    return { ok: true, valid: true };
  }
  purgeExpiredShieldedPending(now) {
    this.sql.exec(`DELETE FROM pending_shielded_nullifiers WHERE expires_at <= ?1`, now);
    this.sql.exec(
      `DELETE FROM shielded_pending WHERE txid NOT IN (SELECT txid FROM pending_shielded_nullifiers)
         AND received_at < ?1`,
      now - 3600
    );
    this.purgeExpiredPendingCm(now);
  }
  /**
   * Validate and enqueue one real `LECS1` shielded bundle (proof verified by the
   * edge `ShieldedVerifier` through `lec-groth16-gate.wasm`).
   *
   *   - wire/policy re-check (`domain_id`, canonical `< q`, `Σ value_balance == fee`)
   *   - anchor must be in canonical anchor history (`422 BAD_ANCHOR`)
   *   - every non-zero `nf` is checked against `shielded_nullifiers` + pending
   *     reservations (`409 NULLIFIER_SPENT`); `nf == 0` dummy actions are skipped
   *     from the nullifier set (so a dummy bundle may be re-submitted freely)
   */
  /**
   * Phase 9B Wave 2B — cheap DO pre-check RPC for `LECS2` (`POST /internal/shield-v2-precheck`).
   * Runs BEFORE any Groth16 verification (CPU DoS protection per Suçuk #756 / Jack #755):
   *   - strict parse + `checkShieldedV2Policy` (canonical `< q`, domain 5,505,026, H-1
   *     signed-64 `Σ vb == unshield_amount`, exit/z→z canonical rules, testnet fee 0,
   *     `ext_data_hash == recomputed`);
   *   - anchors in canonical history (`422 E-1105`);
   *   - nullifiers unique in bundle, unspent (`shielded_nullifiers`), unreserved
   *     (`pending_shielded_nullifiers`) → `409 E-1104`;
   *   - deadline: `deadline_height != 0 && current_height > deadline_height` →
   *     `400 E-1103 DEADLINE_EXPIRED` (current_height = tip_height);
   *   - exit solvency: `shielded_pool_supply_lem >= unshield_amount_lem` else
   *     `409 E-1115 TURNSTILE_VIOLATION`;
   *   - every `cm_out` free (`409 DUPLICATE_CM`).
   * Returns `{ ok: true, tip_height }` so the edge can re-check the deadline before the gate.
   */
  precheckShieldedV2Bundle(bytes) {
    const bundle = parseShieldedBundleV2(bytes);
    const policy = checkShieldedV2Policy(bundle);
    if (!policy.ok) throw new LecError("E-1103", policy.message);
    const meta = this.readMeta();
    const tipHeight = meta.tip_height;
    const txidHex = toHex(computeShieldedV2Txid(bytes));
    for (const a of bundle.actions) {
      const anchorHex = toHex(a.anchor);
      if (!isValidAnchor(this.sql, anchorHex)) {
        throw new LecError(
          "E-1105",
          `BAD_ANCHOR: anchor ${anchorHex.slice(0, 16)}\u2026 is not a canonical BNCT root in valid_anchors history`,
          { httpStatus: 422 }
        );
      }
    }
    if (isShieldedV2DeadlineExpired(bundle, tipHeight)) {
      throw new LecError(
        "E-1103",
        `DEADLINE_EXPIRED: LECS2 deadline_height ${bundle.deadlineHeight.toString()} < current_height ${tipHeight}`,
        { httpStatus: 400 }
      );
    }
    const seen = /* @__PURE__ */ new Set();
    for (const nf of policy.spendNullifiers) {
      const hex = toHex(nf);
      if (seen.has(hex)) {
        throw new LecError("E-1104", "NULLIFIER_SPENT: duplicate nullifier inside LECS2 bundle", { httpStatus: 409 });
      }
      seen.add(hex);
      if (queryOne(this.sql, `SELECT nf FROM shielded_nullifiers WHERE nf = ?1`, toBlob(nf))) {
        throw new LecError("E-1104", "NULLIFIER_SPENT: nullifier already spent on chain", { httpStatus: 409 });
      }
      const reserved = queryOne(
        this.sql,
        `SELECT txid, expires_at FROM pending_shielded_nullifiers WHERE nf = ?1`,
        toBlob(nf)
      );
      if (reserved && Number(reserved.expires_at) > this.nowSec()) {
        throw new LecError("E-1104", "NULLIFIER_SPENT: nullifier reserved by a pending shielded transaction", {
          httpStatus: 409
        });
      }
    }
    if (policy.unshieldAmountLem > 0n && this.shieldedPoolSupplyLem() < policy.unshieldAmountLem) {
      throw new LecError(
        "E-1115",
        `TURNSTILE_VIOLATION: unshield_amount_lem ${policy.unshieldAmountLem.toString()} exceeds shielded_pool_supply_lem ${this.shieldedPoolSupplyLem().toString()}`,
        { httpStatus: 409 }
      );
    }
    for (const a of bundle.actions) {
      const cmHex = toHex(a.cmOut);
      const taken = this.cmTakenForNewPending(a.cmOut);
      if (taken !== null && taken !== `stx:${txidHex}`) {
        throw new LecError(
          "E-1104",
          `DUPLICATE_CM: commitment ${cmHex.slice(0, 16)}\u2026 is ${taken}`,
          { httpStatus: 409 }
        );
      }
    }
    return {
      ok: true,
      tip_height: tipHeight,
      bundle_kind: bundle.kind,
      action_kind: bundle.actionKind === 1 ? "unshield" : "shielded_transfer",
      action_weight: bundle.actionWeight,
      txid: txidHex,
      unshield_amount_lem: bundle.unshieldAmountLem.toString(),
      deadline_height: bundle.deadlineHeight.toString()
    };
  }
  /**
   * Phase 9B Wave 2B — validate and enqueue one real `LECS2` shielded bundle
   * (proof verified by the edge `ShieldedV2Verifier` through `lec_groth16_gate_v2.wasm`).
   * Mirrors `submitShieldedBundle` (v1) with the v2 policy, deadline, exit solvency
   * (`E-1115`) and `bundle_version = 2` reservation; dual-track.
   */
  submitShieldedV2Bundle(bytes, opts = {}) {
    const now = opts.nowSec ?? this.nowSec();
    const bundle = parseShieldedBundleV2(bytes);
    const policy = checkShieldedV2Policy(bundle);
    if (!policy.ok) throw new LecError("E-1103", policy.message);
    if (opts.verified !== true) {
      throw new LecError("E-1103", "PROOF_NOT_VERIFIED: LECS2 bundle requires edge Groth16 v2 verification");
    }
    const txidBytes = computeShieldedV2Txid(bytes);
    const txidHex = toHex(txidBytes);
    const actionKindName = bundle.actionKind === 1 ? "unshield" : "shielded_transfer";
    const meta = this.readMeta();
    if (bundle.deadlineHeight !== 0n && BigInt(meta.tip_height + 1) > bundle.deadlineHeight) {
      throw new LecError(
        "E-1103",
        `DEADLINE_EXPIRED: LECS2 deadline_height ${bundle.deadlineHeight.toString()} cannot be included at height ${meta.tip_height + 1}`,
        { httpStatus: 400 }
      );
    }
    for (const a of bundle.actions) {
      const anchorHex = toHex(a.anchor);
      if (!isValidAnchor(this.sql, anchorHex)) {
        throw new LecError(
          "E-1105",
          `BAD_ANCHOR: anchor ${anchorHex.slice(0, 16)}\u2026 is not a canonical BNCT root in valid_anchors history`,
          { httpStatus: 422 }
        );
      }
    }
    return this.ctx.storage.transactionSync(() => {
      this.purgeExpiredShieldedPending(now);
      const seen = /* @__PURE__ */ new Set();
      for (const nf of policy.spendNullifiers) {
        const hex = toHex(nf);
        if (seen.has(hex)) {
          throw new LecError("E-1104", "NULLIFIER_SPENT: duplicate nullifier inside LECS2 bundle", { httpStatus: 409 });
        }
        seen.add(hex);
        const spent = queryOne(
          this.sql,
          `SELECT nf FROM shielded_nullifiers WHERE nf = ?1`,
          toBlob(nf)
        );
        if (spent) throw new LecError("E-1104", "NULLIFIER_SPENT: nullifier already spent on chain", { httpStatus: 409 });
        const reserved = queryOne(
          this.sql,
          `SELECT txid, expires_at FROM pending_shielded_nullifiers WHERE nf = ?1`,
          toBlob(nf)
        );
        if (reserved && Number(reserved.expires_at) > now) {
          throw new LecError("E-1104", "NULLIFIER_SPENT: nullifier reserved by a pending shielded transaction", {
            httpStatus: 409
          });
        }
        if (reserved) {
          this.sql.exec(`DELETE FROM pending_shielded_nullifiers WHERE nf = ?1`, toBlob(nf));
        }
      }
      const minedSame = queryOne(
        this.sql,
        `SELECT txid FROM shielded_txs WHERE txid = ?1`,
        toBlob(txidBytes)
      );
      if (minedSame) {
        return {
          ok: true,
          txid: txidHex,
          state: "accepted",
          bundleKind: bundle.kind,
          actionWeight: bundle.actionWeight,
          verified: true,
          duplicate: true,
          bundleVersion: 2,
          circuit_version: SHIELDED_V2_CIRCUIT_VERSION,
          action_kind: actionKindName
        };
      }
      const pendingSame = queryOne(
        this.sql,
        `SELECT txid FROM shielded_pending WHERE txid = ?1`,
        toBlob(txidBytes)
      );
      if (pendingSame) {
        return {
          ok: true,
          txid: txidHex,
          state: "accepted",
          bundleKind: bundle.kind,
          actionWeight: bundle.actionWeight,
          verified: true,
          duplicate: true,
          bundleVersion: 2,
          circuit_version: SHIELDED_V2_CIRCUIT_VERSION,
          action_kind: actionKindName
        };
      }
      const pendingCount = Number(
        queryOne(this.sql, `SELECT COUNT(*) AS c FROM shielded_pending WHERE verified = 1`)?.c ?? 0
      );
      if (pendingCount >= 1024) {
        throw new LecError("E-1107", "NODE_PAUSED: shielded mempool full (1024 pending shielded bundles)");
      }
      if (policy.unshieldAmountLem > 0n) {
        const pool = this.shieldedPoolSupplyLem();
        if (pool < policy.unshieldAmountLem) {
          throw new LecError(
            "E-1115",
            `TURNSTILE_VIOLATION: unshield_amount_lem ${policy.unshieldAmountLem.toString()} exceeds shielded_pool_supply_lem ${pool.toString()}`,
            { httpStatus: 409 }
          );
        }
      }
      for (const a of bundle.actions) {
        const cmHex = toHex(a.cmOut);
        const reserved = queryOne(
          this.sql,
          `SELECT source, ref FROM pending_cm WHERE cm = ?1`,
          toBlob(a.cmOut)
        );
        if (reserved && String(reserved.ref) !== `stx:${txidHex}`) {
          throw new LecError(
            "E-1104",
            `DUPLICATE_CM: commitment ${cmHex.slice(0, 16)}\u2026 is already reserved by pending ${String(reserved.source)} flow`,
            { httpStatus: 409 }
          );
        }
      }
      this.sql.exec(
        `INSERT INTO shielded_pending (txid, kind, fee_lem, raw, received_at, verified, bundle_version) VALUES (?1, ?2, ?3, ?4, ?5, 1, 2)`,
        toBlob(txidBytes),
        bundle.kind,
        bundle.feeLem.toString(10),
        toBlob(bytes),
        now
      );
      for (const a of bundle.actions) {
        this.reservePendingCm(a.cmOut, "shielded_tx", `stx:${txidHex}`, now);
      }
      for (const nf of policy.spendNullifiers) {
        this.sql.exec(
          `INSERT INTO pending_shielded_nullifiers (nf, txid, expires_at) VALUES (?1, ?2, ?3)
           ON CONFLICT(nf) DO UPDATE SET txid = excluded.txid, expires_at = excluded.expires_at`,
          toBlob(nf),
          toBlob(txidBytes),
          now + 3600
        );
      }
      this.dataWrites += 1 + policy.spendNullifiers.length + bundle.actions.length;
      return {
        ok: true,
        txid: txidHex,
        state: "accepted",
        bundleKind: bundle.kind,
        actionWeight: bundle.actionWeight,
        verified: true,
        bundleVersion: 2,
        circuit_version: SHIELDED_V2_CIRCUIT_VERSION,
        action_kind: actionKindName
      };
    });
  }
  submitShieldedBundle(bytes, opts = {}) {
    if (hasShieldedV2Magic(bytes)) return this.submitShieldedV2Bundle(bytes, opts);
    const now = opts.nowSec ?? this.nowSec();
    const bundle = parseShieldedBundle(bytes);
    const policy = checkShieldedPolicy(bundle);
    if (!policy.ok) throw new LecError("E-1103", policy.message);
    if (opts.verified !== true) {
      throw new LecError("E-1103", "PROOF_NOT_VERIFIED: shielded bundle requires edge Groth16 verification");
    }
    const txidBytes = computeShieldedTxid(bytes);
    const txidHex = toHex(txidBytes);
    for (const a of bundle.actions) {
      const anchorHex = toHex(a.anchor);
      if (!isValidAnchor(this.sql, anchorHex)) {
        throw new LecError(
          "E-1105",
          `BAD_ANCHOR: anchor ${anchorHex.slice(0, 16)}\u2026 is not a canonical BNCT root in valid_anchors history`,
          { httpStatus: 422 }
        );
      }
    }
    return this.ctx.storage.transactionSync(() => {
      this.purgeExpiredShieldedPending(now);
      const seen = /* @__PURE__ */ new Set();
      for (const nf of policy.spendNullifiers) {
        const hex = toHex(nf);
        if (seen.has(hex)) {
          throw new LecError("E-1104", "NULLIFIER_SPENT: duplicate nullifier inside shielded bundle");
        }
        seen.add(hex);
        const spent = queryOne(
          this.sql,
          `SELECT nf FROM shielded_nullifiers WHERE nf = ?1`,
          toBlob(nf)
        );
        if (spent) throw new LecError("E-1104", "NULLIFIER_SPENT: nullifier already spent on chain");
        const reserved = queryOne(
          this.sql,
          `SELECT txid, expires_at FROM pending_shielded_nullifiers WHERE nf = ?1`,
          toBlob(nf)
        );
        if (reserved && Number(reserved.expires_at) > now) {
          throw new LecError("E-1104", "NULLIFIER_SPENT: nullifier reserved by a pending shielded transaction");
        }
        if (reserved) {
          this.sql.exec(`DELETE FROM pending_shielded_nullifiers WHERE nf = ?1`, toBlob(nf));
        }
      }
      const minedSame = queryOne(
        this.sql,
        `SELECT txid FROM shielded_txs WHERE txid = ?1`,
        toBlob(txidBytes)
      );
      if (minedSame) {
        return {
          ok: true,
          txid: txidHex,
          state: "accepted",
          bundleKind: bundle.kind,
          actionWeight: bundle.actionWeight,
          verified: true,
          duplicate: true
        };
      }
      const pendingSame = queryOne(
        this.sql,
        `SELECT txid FROM shielded_pending WHERE txid = ?1`,
        toBlob(txidBytes)
      );
      if (pendingSame) {
        return {
          ok: true,
          txid: txidHex,
          state: "accepted",
          bundleKind: bundle.kind,
          actionWeight: bundle.actionWeight,
          verified: true,
          duplicate: true
        };
      }
      const pendingCount = Number(
        queryOne(this.sql, `SELECT COUNT(*) AS c FROM shielded_pending WHERE verified = 1`)?.c ?? 0
      );
      if (pendingCount >= 1024) {
        throw new LecError("E-1107", "NODE_PAUSED: shielded mempool full (1024 pending shielded bundles)");
      }
      for (const a of bundle.actions) {
        const cmHex = toHex(a.cmOut);
        const reserved = queryOne(
          this.sql,
          `SELECT source, ref FROM pending_cm WHERE cm = ?1`,
          toBlob(a.cmOut)
        );
        if (reserved && String(reserved.ref) !== `stx:${txidHex}`) {
          throw new LecError(
            "E-1104",
            `DUPLICATE_CM: commitment ${cmHex.slice(0, 16)}\u2026 is already reserved by pending ${String(reserved.source)} flow`,
            { httpStatus: 409 }
          );
        }
      }
      this.sql.exec(
        `INSERT INTO shielded_pending (txid, kind, fee_lem, raw, received_at, verified) VALUES (?1, ?2, ?3, ?4, ?5, 1)`,
        toBlob(txidBytes),
        bundle.kind,
        bundle.feeLem.toString(10),
        toBlob(bytes),
        now
      );
      for (const a of bundle.actions) {
        this.reservePendingCm(a.cmOut, "shielded_tx", `stx:${txidHex}`, now);
      }
      for (const nf of policy.spendNullifiers) {
        this.sql.exec(
          `INSERT INTO pending_shielded_nullifiers (nf, txid, expires_at) VALUES (?1, ?2, ?3)
           ON CONFLICT(nf) DO UPDATE SET txid = excluded.txid, expires_at = excluded.expires_at`,
          toBlob(nf),
          toBlob(txidBytes),
          now + 3600
        );
      }
      this.dataWrites += 1 + policy.spendNullifiers.length + bundle.actions.length;
      return {
        ok: true,
        txid: txidHex,
        state: "accepted",
        bundleKind: bundle.kind,
        actionWeight: bundle.actionWeight,
        verified: true
      };
    });
  }
  /**
   * Phase 8B Wave 3 — verified, currently-includable `LECS1` shielded bundles for
   * `GET /v1/work` → `pending.shielded_hex` (oldest first, ≤ 2 bundles / weight ≤ 8).
   *
   * A queued bundle is offered ONLY while it can still be included in the next block:
   *  - canonical `LECS1` parse + policy (`domain_id`, `< q`, `Σ value_balance == fee`);
   *  - every action anchor is still in canonical anchor history (`valid_anchors`);
   *  - every non-zero nullifier is unspent (`shielded_nullifiers`) and still actively
   *    reserved for THIS bundle (`pending_shielded_nullifiers.txid == txid`, not expired);
   *  - it fits the block cap: ≤ `SHIELDED_MAX_BUNDLES_PER_BLOCK` bundles and total
   *    `SHIELDED_MAX_ACTION_WEIGHT` action weight (greedy, oldest first).
   * Stale entries (expired reservation, spent nf, reorged anchor) are skipped, never
   * offered — a block built purely from this list must pass block admission.
   */
  getPendingShieldedHex(nowSec, limit = SHIELDED_MAX_BUNDLES_PER_BLOCK) {
    const now = nowSec ?? this.nowSec();
    const maxCount = Math.max(1, Math.min(Math.floor(limit), SHIELDED_MAX_BUNDLES_PER_BLOCK));
    const rows = queryAll(
      this.sql,
      `SELECT txid, kind, raw FROM shielded_pending WHERE verified = 1 ORDER BY received_at ASC, txid ASC LIMIT ?1`,
      Math.max(maxCount * 8, 16)
    );
    const out = [];
    const chosenNf = /* @__PURE__ */ new Set();
    let weight = 0;
    let poolRemaining = this.shieldedPoolSupplyLem();
    const tipHeight = this.readMeta().tip_height;
    for (const r of rows) {
      if (out.length >= maxCount) break;
      if (Number(r.kind) !== 2 && Number(r.kind) !== 8) continue;
      const raw = toBytes(r.raw);
      let actionWeight;
      let actions;
      let spendNullifiers;
      let exitAmount = 0n;
      if (hasShieldedV2Magic(raw)) {
        let sb;
        try {
          sb = parseShieldedBundleV2(raw);
        } catch {
          continue;
        }
        if (sb.kind !== Number(r.kind)) continue;
        const policy = checkShieldedV2Policy(sb);
        if (!policy.ok) continue;
        if (sb.deadlineHeight !== 0n && BigInt(tipHeight + 1) > sb.deadlineHeight) continue;
        if (policy.unshieldAmountLem > 0n && policy.unshieldAmountLem > poolRemaining) continue;
        exitAmount = policy.unshieldAmountLem;
        actionWeight = sb.actionWeight;
        actions = sb.actions;
        spendNullifiers = policy.spendNullifiers;
      } else {
        let sb;
        try {
          sb = parseShieldedBundle(raw);
        } catch {
          continue;
        }
        if (sb.kind !== Number(r.kind)) continue;
        const policy = checkShieldedPolicy(sb);
        if (!policy.ok) continue;
        actionWeight = sb.actionWeight;
        actions = sb.actions;
        spendNullifiers = policy.spendNullifiers;
      }
      if (weight + actionWeight > SHIELDED_MAX_ACTION_WEIGHT) continue;
      const txidHex = toHex(toBytes(r.txid));
      let ok = true;
      for (const a of actions) {
        if (!isValidAnchor(this.sql, toHex(a.anchor))) {
          ok = false;
          break;
        }
      }
      if (!ok) continue;
      for (const nf of spendNullifiers) {
        const hex = toHex(nf);
        if (chosenNf.has(hex)) {
          ok = false;
          break;
        }
        const spent = queryOne(this.sql, `SELECT nf FROM shielded_nullifiers WHERE nf = ?1`, toBlob(nf));
        if (spent) {
          ok = false;
          break;
        }
        const reservation = queryOne(
          this.sql,
          `SELECT txid, expires_at FROM pending_shielded_nullifiers WHERE nf = ?1`,
          toBlob(nf)
        );
        if (!reservation || Number(reservation.expires_at) <= now || toHex(toBytes(reservation.txid)) !== txidHex) {
          ok = false;
          break;
        }
      }
      if (!ok) continue;
      if (exitAmount > 0n) poolRemaining -= exitAmount;
      for (const nf of spendNullifiers) chosenNf.add(toHex(nf));
      weight += actionWeight;
      out.push(toHex(raw));
    }
    return out;
  }
  /** Spend nullifiers + output commitments of one parsed MASP v3 item. */
  maspItemNullifiersAndCms(item) {
    if (item.kind === "lecs3") {
      return { nfs: [...item.lecs3.spendNullifiers], cms: [...item.lecs3.outputCms] };
    }
    if (item.kind === "lecm3") {
      return { nfs: [], cms: [...item.lecm3.cmOut] };
    }
    return {
      nfs: item.feeBundle ? [...item.feeBundle.spendNullifiers] : [],
      cms: [
        ...item.feeBundle ? [...item.feeBundle.outputCms] : [],
        ...item.mint ? [...item.mint.cmOut] : []
      ]
    };
  }
  /**
   * Phase 14C — drop one pending flow that lost a reservation race: delete the pending
   * row plus every reservation it still holds (`masp_pending_cm`,
   * `pending_shielded_nullifiers`, legacy `pending_cm`, `shielded_pending`). Keeps the
   * pending tables free of stale rows that could never be included again.
   */
  evictPendingHolder(holderTxid) {
    const hex = toHex(holderTxid);
    this.sql.exec(`DELETE FROM masp_pending WHERE txid_hex = ?1`, hex);
    this.sql.exec(`DELETE FROM masp_pending_cm WHERE ref = ?1`, `masp:${hex}`);
    this.sql.exec(`DELETE FROM shielded_pending WHERE txid = ?1`, toBlob(holderTxid));
    this.sql.exec(`DELETE FROM pending_cm WHERE ref = ?1`, `stx:${hex}`);
    this.sql.exec(`DELETE FROM pending_shielded_nullifiers WHERE txid = ?1`, toBlob(holderTxid));
  }
  /**
   * Phase 14C — verified, currently-includable MASP v3 items for `GET /v1/work` →
   * `pending.masp_hex` (oldest first, ≤ `MAX_MASP_PROOFS_PER_BLOCK = 2`, ≤ 4,096 B each).
   *
   * Mirrors `getPendingShieldedHex`: every offered item is re-validated against chain
   * state at the next block height (`parseMaspItem`: canonical anchors, unspent
   * nullifiers, fresh commitments, deadline, asset registry/supply, voucher nonces) so
   * a `LECBLK5` block built purely from this list passes `admitBlock`. Two selected items
   * never share a nullifier or commitment (an in-block PK collision would roll back the
   * whole block).
   *
   * Phase 14H audit — Head-of-Line Poisoning fix: a queued row that is **hard-invalid**
   * at `tip_height + 1` (expired deadline, anchor outside the window, already-spent
   * nullifier, commitment already a leaf, used voucher nonce, renounced mint authority,
   * exceeded max_supply / symbol taken / asset cap, already mined, malformed) can never
   * become includable again and is evicted here (`masp_pending` + `masp_pending_cm` +
   * `pending_shielded_nullifiers`). Without this, the scan window would keep returning
   * only stale rows and the block producer would see an empty `pending.masp_hex` forever.
   * Rows whose rejection is transient (`reserved by a pending transaction` / pool
   * underflow that a pending mint can top up) stay queued untouched.
   */
  getPendingMaspHex(nowSec, limit = MAX_MASP_PROOFS_PER_BLOCK) {
    const now = nowSec ?? this.nowSec();
    const meta = this.readMeta();
    const nextHeight = meta.tip_height + 1;
    if (!this.isMaspV3ActiveAt(nextHeight)) return [];
    const maxCount = Math.max(1, Math.min(Math.floor(limit), MAX_MASP_PROOFS_PER_BLOCK));
    const rows = queryAll(
      this.sql,
      `SELECT txid_hex, raw FROM masp_pending WHERE verified = 1 ORDER BY received_at ASC, txid_hex ASC LIMIT 256`
    );
    const out = [];
    const chosenNfs = /* @__PURE__ */ new Set();
    const chosenCms = /* @__PURE__ */ new Set();
    let chosenProofWeight = 0;
    for (const r of rows) {
      if (out.length >= maxCount) break;
      const rowTxidHex = String(r.txid_hex).toLowerCase();
      const raw = toBytes(r.raw);
      if (raw.length === 0 || raw.length > MAX_MASP_ITEM_BYTES) {
        this.evictMaspPendingRow(rowTxidHex);
        continue;
      }
      let item;
      try {
        item = this.parseMaspItem(raw, { atHeight: nextHeight, now });
      } catch (err) {
        if (!isTransientMaspPendingError(err)) this.evictMaspPendingRow(rowTxidHex);
        continue;
      }
      if (item.txidHex !== rowTxidHex) {
        this.evictMaspPendingRow(rowTxidHex);
        continue;
      }
      const weight = maspItemProofWeight(item);
      if (chosenProofWeight + weight > maxCount) continue;
      if (queryOne(
        this.sql,
        `SELECT txid_hex FROM masp_txs WHERE txid_hex = ?1`,
        item.txidHex
      )) {
        this.evictMaspPendingRow(item.txidHex);
        continue;
      }
      const { nfs, cms } = this.maspItemNullifiersAndCms(item);
      if (nfs.some((nf) => chosenNfs.has(toHex(nf))) || cms.some((cm) => chosenCms.has(toHex(cm)))) continue;
      for (const nf of nfs) chosenNfs.add(toHex(nf));
      for (const cm of cms) chosenCms.add(toHex(cm));
      chosenProofWeight += weight;
      out.push(toHex(raw));
    }
    return out;
  }
  /** Evict one `masp_pending` row by its stored txid hex (malformed hex ⇒ row-only delete). */
  evictMaspPendingRow(txidHex) {
    const hex = txidHex.toLowerCase();
    if (isHexOfLength(hex, 32)) {
      this.evictPendingHolder(fromHex(hex));
    } else {
      this.sql.exec(`DELETE FROM masp_pending WHERE txid_hex = ?1`, txidHex);
    }
  }
  /** Mark a queued bundle as proof-verified (called by the edge Groth16 gate). */
  markBundleVerified(txidHex) {
    if (!isHexOfLength(txidHex, 32)) throw new LecError("E-1103", "txid must be 32-byte hex");
    const now = this.nowSec();
    return this.ctx.storage.transactionSync(() => {
      const row = queryOne(
        this.sql,
        `UPDATE pending_txs SET verified = 1 WHERE txid = ?1 AND verified = 0 RETURNING txid`,
        toBlob(fromHex(txidHex))
      );
      if (!row) return false;
      const payloadRow = queryOne(
        this.sql,
        `SELECT payload FROM pending_txs WHERE txid = ?1`,
        toBlob(fromHex(txidHex))
      );
      if (payloadRow) {
        try {
          const b = parseBundle(toBytes(payloadRow.payload));
          for (const nf of b.nullifiers) {
            this.sql.exec(
              `INSERT INTO pending_nullifiers (nf, txid, expires_at) VALUES (?1, ?2, ?3)
               ON CONFLICT(nf) DO UPDATE SET txid = excluded.txid, expires_at = excluded.expires_at`,
              toBlob(nf),
              toBlob(fromHex(txidHex)),
              now + 3600
            );
          }
        } catch {
        }
      }
      this.dataWrites++;
      return true;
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
    const shieldedInputs = candidate.shieldedBundles ?? [];
    if (shieldedInputs.length > SHIELDED_MAX_BUNDLES_PER_BLOCK) {
      throw new LecError(
        "E-1112",
        `block carries ${shieldedInputs.length} shielded bundles > ${SHIELDED_MAX_BUNDLES_PER_BLOCK}`
      );
    }
    const parsedShielded = [];
    const parsedShieldedV2 = [];
    const shieldedItems = [];
    let shieldedWeight = 0;
    for (let i = 0; i < shieldedInputs.length; i++) {
      if (!shieldedInputs[i].proofVerified) {
        throw new LecError("E-1103", `PROOF_NOT_VERIFIED: shielded bundle ${i} has no edge Groth16 attestation`);
      }
      const rawSb = shieldedInputs[i].bytes;
      if (hasShieldedV2Magic(rawSb)) {
        const sb = parseShieldedBundleV2(rawSb);
        const policy = checkShieldedV2Policy(sb);
        if (!policy.ok) throw new LecError("E-1103", policy.message);
        if (sb.deadlineHeight !== 0n && BigInt(candidate.height) > sb.deadlineHeight) {
          throw new LecError(
            "E-1103",
            `DEADLINE_EXPIRED: LECS2 shielded bundle ${i} deadline_height ${sb.deadlineHeight.toString()} < block height ${candidate.height}`,
            { httpStatus: 400 }
          );
        }
        parsedShieldedV2.push(sb);
        shieldedItems.push({ v: 2, sb });
        shieldedWeight += sb.actionWeight;
      } else {
        const sb = parseShieldedBundle(rawSb);
        const policy = checkShieldedPolicy(sb);
        if (!policy.ok) throw new LecError("E-1103", policy.message);
        parsedShielded.push(sb);
        shieldedItems.push({ v: 1, sb });
        shieldedWeight += sb.actionWeight;
      }
    }
    if (shieldedWeight > SHIELDED_MAX_ACTION_WEIGHT) {
      throw new LecError(
        "E-1112",
        `shielded action weight ${shieldedWeight} > MAX_ACTION_WEIGHT=${SHIELDED_MAX_ACTION_WEIGHT}`
      );
    }
    if (parsedShieldedV2.length > 0) {
      let poolSim = this.shieldedPoolSupplyLem();
      for (const it of shieldedItems) {
        if (it.v !== 2) continue;
        const amt = it.sb.unshieldAmountLem;
        if (amt === 0n) continue;
        if (amt > poolSim) {
          throw new LecError(
            "E-1115",
            `TURNSTILE_VIOLATION: unshield_amount_lem ${amt.toString()} exceeds shielded_pool_supply_lem ${poolSim.toString()}`,
            { httpStatus: 409 }
          );
        }
        poolSim -= amt;
      }
    }
    const mintInputs = candidate.shieldedMints ?? [];
    if (mintInputs.length > SHIELDED_MAX_MINTS_WIRE) {
      throw new LecError(
        "E-1112",
        `block carries ${mintInputs.length} shielded mints > ${SHIELDED_MAX_MINTS_WIRE}`
      );
    }
    const parsedMints = [];
    if (mintInputs.length > 0) {
      const faucetEnabledHere = isFaucetEnabled({
        TESTNET_FAUCET_ENABLED: this.env.TESTNET_FAUCET_ENABLED,
        CHAIN_ID: this.env.CHAIN_ID,
        NETWORK_ID: this.env.NETWORK_ID
      });
      if (!faucetEnabledHere) {
        throw new LecError("E-1103", "FAUCET_DISABLED: shielded mint in block but the testnet faucet is disabled");
      }
      const expectedFaucet = candidate.faucetOperatorPubkey ?? this.env.FAUCET_OPERATOR_PUBKEY ?? null;
      if (!expectedFaucet) {
        throw new LecError(
          "E-1103",
          "FAUCET_OPERATOR_KEY_UNCONFIGURED: cannot validate a shielded mint without the pinned faucet operator pubkey"
        );
      }
      for (let i = 0; i < mintInputs.length; i++) {
        if (!mintInputs[i].sigVerified) {
          throw new LecError("E-1103", `MINT_SIG_NOT_VERIFIED: shielded mint ${i} has no verified Ed25519 attestation`);
        }
        const rec = parseShieldedMintRecord(mintInputs[i].bytes);
        if (rec.faucetPkHex !== expectedFaucet.toLowerCase()) {
          throw new LecError("E-1103", `MINT_OPERATOR_MISMATCH: shielded mint ${i} faucet_pk does not match the pinned operator key`);
        }
        parsedMints.push(rec);
      }
    }
    const maspInputs = candidate.maspItems ?? [];
    if (maspInputs.length > 0 && !this.isMaspV3ActiveAt(candidate.height)) {
      throw new LecError(
        "E-1124",
        `V3_NOT_ACTIVE: block ${candidate.height} carries MASP v3 items before SHIELDED_ONLY_HEIGHT ${this.shieldedOnlyHeight()}`
      );
    }
    if (maspInputs.length > MAX_MASP_PROOFS_PER_BLOCK) {
      throw new LecError(
        "E-1115",
        `BLOCK_CPU_BUDGET: block carries ${maspInputs.length} MASP v3 proofs > budget ${MAX_MASP_PROOFS_PER_BLOCK}`
      );
    }
    const parsedMasp = [];
    for (let i = 0; i < maspInputs.length; i++) {
      const mi = maspInputs[i];
      if (!mi.proofVerified) {
        throw new LecError("E-1103", `PROOF_NOT_VERIFIED: MASP v3 item ${i} has no edge gate-v3 attestation`);
      }
      parsedMasp.push(this.parseMaspItem(mi.bytes, { atHeight: candidate.height, now }));
    }
    const maspProofWeight = parsedMasp.reduce((sum, it) => sum + maspItemProofWeight(it), 0);
    if (maspProofWeight > MAX_MASP_PROOFS_PER_BLOCK) {
      throw new LecError(
        "E-1115",
        `BLOCK_CPU_BUDGET: block carries ${maspProofWeight} MASP v3 Groth16 proofs > budget ${MAX_MASP_PROOFS_PER_BLOCK}`
      );
    }
    if (!isHexOfLength(candidate.hash, 32) || !isHexOfLength(candidate.prevHash, 32)) {
      throw new LecError("E-1103", "block hash/prevHash must be 32-byte hex");
    }
    const computedBodyRoot = computeBodyRootHex(
      candidate.bundles.map((b) => b.bytes),
      (candidate.publicTxs ?? []).map((p) => p.bytes),
      (candidate.shieldedBundles ?? []).map((s) => s.bytes),
      (candidate.shieldedMints ?? []).map((m) => m.bytes),
      (candidate.maspItems ?? []).map((m) => m.bytes)
    );
    if (candidate.bodyRoot !== void 0) {
      if (typeof candidate.bodyRoot !== "string" || !/^[0-9a-f]{64}$/i.test(candidate.bodyRoot)) {
        throw new LecError("E-1103", "BODY_ROOT_INVALID: body_root must be 32-byte hex");
      }
      if (candidate.bodyRoot.toLowerCase() !== computedBodyRoot) {
        throw new LecError(
          "E-1103",
          `BODY_ROOT_MISMATCH: declared body_root ${candidate.bodyRoot.toLowerCase().slice(0, 16)}\u2026 != computed ${computedBodyRoot.slice(0, 16)}\u2026`
        );
      }
    }
    const computedBlockId = computeBlockIdHex(candidate.hash.toLowerCase(), computedBodyRoot);
    const meta = this.readMeta();
    for (const b of parsed) {
      if (b.circuitVersion !== meta.circuit_version) {
        throw new LecError(
          "E-1109",
          `CIRCUIT_VERSION_MISMATCH: bundle circuit_version ${b.circuitVersion} != active ${meta.circuit_version}`
        );
      }
    }
    const publicInputs = candidate.publicTxs ?? [];
    if (publicInputs.length > PUBLIC_BLOCK_MAX_TXS) {
      throw new LecError("E-1112", `block carries ${publicInputs.length} public txs > ${PUBLIC_BLOCK_MAX_TXS}`);
    }
    const parsedPublic = [];
    {
      const seenBlockOutpoints = /* @__PURE__ */ new Set();
      const seenTxids = /* @__PURE__ */ new Set();
      for (let i = 0; i < publicInputs.length; i++) {
        const pi = publicInputs[i];
        if (!pi.sigVerified) {
          throw new LecError("E-1103", `PUBLIC_TX_NOT_VERIFIED: public tx ${i} has no edge Ed25519 attestation`);
        }
        const any = parsePublicTxAny(pi.bytes);
        if (toHex(any.genesisHash) !== meta.genesis_hash.toLowerCase()) {
          throw new LecError("E-1103", `GENESIS_MISMATCH: public tx ${i} genesis_hash does not match this chain`);
        }
        if (any.family !== "lect1") {
          const tokenTx = any.family === "lectk1" ? any.lectk1 : any.lecamm1;
          if (toHex(tokenTx.chainIdHash) !== toHex(chainIdHashOf(meta.chain_id))) {
            throw new LecError("E-1103", "CHAIN_ID_MISMATCH: token tx chain_id_hash does not match this chain");
          }
        }
        const txid = any.txid;
        const txidHex = any.txidHex;
        if (seenTxids.has(txidHex)) {
          throw new LecError("E-1104", `DUPLICATE_TXID: public tx ${txidHex} appears twice in one block`, { httpStatus: 409 });
        }
        seenTxids.add(txidHex);
        for (const inp of any.inputs) {
          const key = outpointKey(toHex(inp.prevTxid), inp.prevVout);
          if (seenBlockOutpoints.has(key)) {
            throw new LecError(
              "E-1104",
              `NULLIFIER_SPENT: duplicate outpoint ${key} across two public txs in one block`,
              { httpStatus: 409 }
            );
          }
          seenBlockOutpoints.add(key);
        }
        parsedPublic.push({ any, tx: any.lect1 ?? null, raw: pi.bytes, txid, txidHex });
      }
    }
    const parsedTokenCount = parsedPublic.filter((p) => p.any.family !== "lect1").length;
    const parsedShieldTxs = [];
    for (const p of parsedPublic) {
      if (p.tx && p.tx.kind === LECT1_KIND_SHIELD) parsedShieldTxs.push({ tx: p.tx, txid: p.txid, txidHex: p.txidHex });
    }
    if (parsedShieldTxs.length > 0) {
      const blockLeafCms = /* @__PURE__ */ new Set();
      for (const it of shieldedItems) {
        for (const a of it.sb.actions) {
          const hex = toHex(a.cmOut);
          if (blockLeafCms.has(hex)) {
            throw new LecError("E-1104", `DUPLICATE_CM: shielded cm_out ${hex.slice(0, 16)}\u2026 repeats inside one block`, { httpStatus: 409 });
          }
          blockLeafCms.add(hex);
          if (nctLeafExists(this.sql, a.cmOut)) {
            throw new LecError("E-1104", `DUPLICATE_CM: shielded cm_out ${hex.slice(0, 16)}\u2026 is already an NCT leaf`, { httpStatus: 409 });
          }
        }
      }
      for (const rec of parsedMints) {
        if (blockLeafCms.has(rec.cmHex)) {
          throw new LecError("E-1104", `DUPLICATE_CM: shielded mint cm ${rec.cmHex.slice(0, 16)}\u2026 repeats inside one block`, { httpStatus: 409 });
        }
        blockLeafCms.add(rec.cmHex);
      }
      for (const st of parsedShieldTxs) {
        const cm = st.tx.cmOut;
        const hex = toHex(cm);
        if (blockLeafCms.has(hex)) {
          throw new LecError("E-1104", `DUPLICATE_CM: shield cm ${hex.slice(0, 16)}\u2026 collides with another leaf in the same block`, { httpStatus: 409 });
        }
        blockLeafCms.add(hex);
        const taken = this.cmTakenForNewPending(cm);
        if (taken !== null) {
          throw new LecError("E-1104", `DUPLICATE_CM: commitment ${hex.slice(0, 16)}\u2026 is ${taken}`, { httpStatus: 409 });
        }
        if (queryOne(this.sql, `SELECT cm FROM shield_txs WHERE cm = ?1`, toBlob(cm))) {
          throw new LecError("E-1104", `DUPLICATE_CM: commitment ${hex.slice(0, 16)}\u2026 was already used by a shield tx`, { httpStatus: 409 });
        }
      }
    }
    if (this.isShieldedOnlyNextHeight(candidate.height)) {
      if (parsed.length > 0 || parsedPublic.length > 0 || shieldedItems.length > 0 || parsedMints.length > 0 || parsedShieldTxs.length > 0) {
        throw new LecError(
          "E-1123",
          `LEGACY_SOURCE_FORBIDDEN: block ${candidate.height} >= SHIELDED_ONLY_HEIGHT ${this.shieldedOnlyHeight()} carries legacy sections`,
          { httpStatus: 410 }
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
      const rootMatches = noteRootMatchesHeader(meta.note_tree_size, meta.note_root, toHex(h.noteRoot)) && toHex(h.nullifierRoot) === meta.nullifier_root.toLowerCase() && toHex(h.valuePoolsRoot) === meta.value_pools_root.toLowerCase() && toHex(h.turnstileRoot) === meta.turnstile_root.toLowerCase() && toHex(h.validatorSetRoot) === meta.validator_set_root.toLowerCase() && h.noteTreeSize === BigInt(meta.note_tree_size) && h.nullifierTreeSize === BigInt(meta.nullifier_tree_size) && h.feeStep === BigInt(meta.fee_step);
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
        bundleCount: parsed.length + parsedPublic.length + shieldedItems.length + parsedMints.length,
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
    const shieldedSeenNf = /* @__PURE__ */ new Set();
    for (const it of shieldedItems) {
      for (const a of it.sb.actions) {
        const anchorHex = toHex(a.anchor);
        if (!isValidAnchor(this.sql, anchorHex)) {
          throw new LecError(
            "E-1105",
            `BAD_ANCHOR: anchor ${anchorHex.slice(0, 16)}\u2026 is not a canonical BNCT root in valid_anchors history`,
            { httpStatus: 422 }
          );
        }
        if (a.isDummy) continue;
        const hex = toHex(a.nf);
        if (shieldedSeenNf.has(hex)) {
          throw new LecError("E-1104", "NULLIFIER_SPENT: duplicate shielded nullifier inside block");
        }
        shieldedSeenNf.add(hex);
        const spent = queryOne(
          this.sql,
          `SELECT nf FROM shielded_nullifiers WHERE nf = ?1`,
          toBlob(a.nf)
        );
        if (spent) throw new LecError("E-1104", "NULLIFIER_SPENT: shielded nullifier already spent on chain");
      }
    }
    const shieldedSeenTxid = /* @__PURE__ */ new Set();
    for (const it of shieldedItems) {
      const sbTxid = it.v === 2 ? computeShieldedV2Txid(it.sb.raw) : computeShieldedTxid(it.sb.raw);
      const sbTxidHex = toHex(sbTxid);
      if (shieldedSeenTxid.has(sbTxidHex)) {
        throw new LecError("E-1104", "DUPLICATE_TXID: shielded bundle appears twice in one block", { httpStatus: 409 });
      }
      shieldedSeenTxid.add(sbTxidHex);
      const mined = queryOne(
        this.sql,
        `SELECT txid FROM shielded_txs WHERE txid = ?1`,
        toBlob(sbTxid)
      );
      if (mined) {
        throw new LecError("E-1104", "DUPLICATE_TXID: shielded bundle already mined", { httpStatus: 409 });
      }
    }
    if (parsedMints.length > 0) {
      const blockBundleLeaves = /* @__PURE__ */ new Set();
      for (const it of shieldedItems) for (const a of it.sb.actions) blockBundleLeaves.add(toHex(a.cmOut));
      const blockMintCms = /* @__PURE__ */ new Set();
      const blockMintNonces = /* @__PURE__ */ new Set();
      for (const rec of parsedMints) {
        if (blockMintCms.has(rec.cmHex)) {
          throw new LecError("E-1104", "DUPLICATE_CM: same shielded mint commitment appears twice in one block", {
            httpStatus: 409
          });
        }
        blockMintCms.add(rec.cmHex);
        if (blockMintNonces.has(rec.nonce.toString())) {
          throw new LecError("E-1104", "DUPLICATE_MINT: same shielded mint nonce appears twice in one block", {
            httpStatus: 409
          });
        }
        blockMintNonces.add(rec.nonce.toString());
        if (blockBundleLeaves.has(rec.cmHex)) {
          throw new LecError("E-1104", "DUPLICATE_CM: shielded mint cm collides with a LECS1 cm_out leaf in the same block", {
            httpStatus: 409
          });
        }
        const alreadyMinted = queryOne(
          this.sql,
          `SELECT cm FROM shielded_minted WHERE cm = ?1`,
          toBlob(rec.cm)
        );
        if (alreadyMinted) {
          throw new LecError("E-1104", `DUPLICATE_CM: commitment ${rec.cmHex.slice(0, 16)}\u2026 was already minted`, {
            httpStatus: 409
          });
        }
        const nonceUsed = queryOne(
          this.sql,
          `SELECT nonce FROM shielded_minted WHERE nonce = ?1`,
          rec.nonce.toString()
        );
        if (nonceUsed) {
          throw new LecError("E-1104", `DUPLICATE_MINT: shielded mint nonce ${rec.nonce.toString()} was already used`, {
            httpStatus: 409
          });
        }
        if (nctLeafExists(this.sql, rec.cm)) {
          throw new LecError("E-1104", `DUPLICATE_CM: commitment ${rec.cmHex.slice(0, 16)}\u2026 is already an NCT leaf`, {
            httpStatus: 409
          });
        }
      }
    }
    if (parsedMasp.length > 0) {
      const nfSeen = /* @__PURE__ */ new Set();
      const cmSeen = /* @__PURE__ */ new Set();
      for (const it of shieldedItems) for (const a of it.sb.actions) cmSeen.add(toHex(a.cmOut));
      for (const rec of parsedMints) cmSeen.add(rec.cmHex);
      for (const st of parsedShieldTxs) cmSeen.add(toHex(st.tx.cmOut));
      for (const m of parsedMasp) {
        const nfs = m.kind === "lecs3" ? m.lecs3.spendNullifiers : m.kind === "lecma1" && m.feeBundle ? m.feeBundle.spendNullifiers : [];
        for (const nf of nfs) {
          const h = toHex(nf);
          if (nfSeen.has(h)) {
            throw new LecError("E-1104", "NULLIFIER_SPENT: duplicate nullifier across MASP v3 items in one block", { httpStatus: 409 });
          }
          nfSeen.add(h);
        }
        const cms = m.kind === "lecs3" ? m.lecs3.outputCms : m.kind === "lecm3" ? [...m.lecm3.cmOut] : m.kind === "lecma1" && m.feeBundle ? m.feeBundle.outputCms : [];
        for (const cm of cms) {
          const h = toHex(cm);
          if (cmSeen.has(h)) {
            throw new LecError("E-1104", `DUPLICATE_CM: commitment ${h.slice(0, 16)}\u2026 repeats inside one block`, { httpStatus: 409 });
          }
          cmSeen.add(h);
        }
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
        `INSERT INTO blocks (height, hash, prev_hash, header, ts, epoch, tx_count, action_count, cumulative_work, finality, qc_phase, body_root, block_id)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)`,
        candidate.height,
        toBlob(blockHashBytes),
        toBlob(prevHashBytes),
        toBlob(header),
        candidate.timestamp,
        epoch,
        // Phase 8B Wave 3: a shielded bundle counts as one tx and its action weight
        // (`kind`) is added to `action_count`; a LECSM1 mint counts as one tx so the
        // empty-block streak resets on a mint block; legacy blocks keep the exact
        // pre-Wave-3 numbers.
        parsed.length + parsedPublic.length + parsedShielded.length + parsedMints.length,
        actionWeight + shieldedWeight + parsedMints.length + parsedShieldTxs.length + parsedTokenCount,
        toBlob(cumBytes),
        finality,
        blockQcPhase,
        computedBodyRoot,
        toBlob(fromHex(computedBlockId))
      );
      const publicUndoSpent = [];
      const publicUndoCreated = [];
      if (parsedPublic.length > 0) {
        const faucetEnabledHere = isFaucetEnabled({
          TESTNET_FAUCET_ENABLED: this.env.TESTNET_FAUCET_ENABLED,
          CHAIN_ID: this.env.CHAIN_ID,
          NETWORK_ID: this.env.NETWORK_ID
        });
        const expectedFaucet = candidate.faucetOperatorPubkey ?? this.env.FAUCET_OPERATOR_PUBKEY ?? null;
        const spentOutpoints = publicUndoSpent;
        for (const pt of parsedPublic) {
          const existing = queryOne(
            this.sql,
            `SELECT txid FROM public_txs WHERE txid = ?1`,
            toBlob(pt.txid)
          );
          if (existing) {
            throw new LecError("E-1104", `DUPLICATE_TXID: public tx ${pt.txidHex} already mined`, { httpStatus: 409 });
          }
          if (pt.any.family !== "lect1") {
            const anyTok = pt.any;
            const tokCtx = {
              height: candidate.height,
              nowSec: now,
              operatorPubkeyHex: expectedFaucet ? expectedFaucet.toLowerCase() : null,
              txidHex: pt.txidHex
            };
            const ledger = new SqlLedgerPort(this.sql, candidate.height);
            if (anyTok.family === "lectk1") {
              const txK = anyTok.lectk1;
              if (txK.expiryHeight !== 0n && BigInt(candidate.height) > txK.expiryHeight) {
                throw new LecError(
                  "E-1103",
                  `LECTK1_EXPIRED: token tx ${pt.txidHex} expired at height ${txK.expiryHeight.toString()}`
                );
              }
              const res = applyLectK1Op(ledger, txK, tokCtx);
              this.sql.exec(
                `INSERT INTO asset_ops (txid, op, asset_id, actor_pkh, height, raw, received_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)`,
                toBlob(pt.txid),
                txK.op,
                toBlob(fromHex(res.assetId)),
                toBlob(fromHex(res.actorPkh)),
                candidate.height,
                toBlob(pt.raw),
                now
              );
              if (txK.nonce !== 0n) {
                this.sql.exec(
                  `INSERT OR REPLACE INTO asset_nonces (signer_pkh, nonce, txid, height) VALUES (?1, ?2, ?3, ?4)`,
                  toBlob(publicAccountId(txK.signerPk)),
                  txK.nonce.toString(),
                  toBlob(pt.txid),
                  candidate.height
                );
              }
            } else {
              const txA = anyTok.lecamm1;
              if (BigInt(candidate.height) > txA.expiryHeight) {
                throw new LecError(
                  "E-1103",
                  `LECAMM_EXPIRED: AMM tx ${pt.txidHex} deadline ${txA.expiryHeight.toString()} < height ${candidate.height}`
                );
              }
              const res = applyLecAmm1Op(ledger, txA, tokCtx);
              this.sql.exec(
                `INSERT INTO amm_ops (txid, op, pair_id, actor_pkh, height, amount_in_a, amount_in_b, amount_out_a, amount_out_b, lp_delta, raw, received_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)`,
                toBlob(pt.txid),
                txA.op,
                toBlob(fromHex(res.pairId)),
                toBlob(fromHex(res.actorPkh)),
                candidate.height,
                Number(res.amountInA ?? 0n),
                Number(res.amountInB ?? 0n),
                Number(res.amountOutA ?? 0n),
                Number(res.amountOutB ?? 0n),
                Number(res.lpDelta ?? 0n),
                toBlob(pt.raw),
                now
              );
              if (txA.nonce !== 0n) {
                this.sql.exec(
                  `INSERT OR REPLACE INTO asset_nonces (signer_pkh, nonce, txid, height) VALUES (?1, ?2, ?3, ?4)`,
                  toBlob(txA.signerPkh),
                  txA.nonce.toString(),
                  toBlob(pt.txid),
                  candidate.height
                );
              }
            }
            this.sql.exec(
              `INSERT INTO public_txs (txid, kind, height, raw, fee_lem, received_at) VALUES (?1, ?2, ?3, ?4, 0, ?5)`,
              toBlob(pt.txid),
              anyTok.publicKind,
              candidate.height,
              toBlob(pt.raw),
              now
            );
            for (const inp of anyTok.inputs) spentOutpoints.push(outpointKey(toHex(inp.prevTxid), inp.prevVout));
            this.sql.exec(`DELETE FROM pending_public_txs WHERE txid = ?1`, toBlob(pt.txid));
            this.sql.exec(`DELETE FROM pending_public_inputs WHERE txid = ?1`, toBlob(pt.txid));
            continue;
          }
          const tx = pt.tx;
          if (tx.expiryHeight !== 0n && BigInt(candidate.height) > tx.expiryHeight) {
            throw new LecError(
              "E-1103",
              `LECT1_EXPIRED: public tx ${pt.txidHex} expired at height ${tx.expiryHeight.toString()}`
            );
          }
          if (tx.kind === LECT1_KIND_MINT) {
            if (!faucetEnabledHere) {
              throw new LecError("E-1103", "FAUCET_DISABLED: mint tx in block but the testnet faucet is disabled");
            }
            if (!expectedFaucet) {
              throw new LecError(
                "E-1103",
                "FAUCET_OPERATOR_KEY_UNCONFIGURED: cannot validate a mint without the pinned faucet operator pubkey"
              );
            }
            if (toHex(tx.faucetPk) !== expectedFaucet.toLowerCase()) {
              throw new LecError("E-1103", "MINT_OPERATOR_MISMATCH: faucet_pk does not match the pinned operator key");
            }
            const nonceKey = (tx.mintNonce ?? 0n).toString();
            const burned = queryOne(
              this.sql,
              `SELECT txid FROM public_mints WHERE mint_nonce = ?1`,
              nonceKey
            );
            if (burned && toHex(toBytes(burned.txid)) !== pt.txidHex) {
              throw new LecError(
                "E-1104",
                `DUPLICATE_MINT: mint_nonce ${nonceKey} already bound to another mint tx`,
                { httpStatus: 409 }
              );
            }
            this.sql.exec(
              `INSERT INTO public_mints (mint_nonce, txid, height, created_at) VALUES (?1, ?2, ?3, ?4)
               ON CONFLICT(mint_nonce) DO NOTHING`,
              nonceKey,
              toBlob(pt.txid),
              candidate.height,
              now
            );
            for (let vout = 0; vout < tx.outputs.length; vout++) {
              const o = tx.outputs[vout];
              if (o.valueLem > BigInt(Number.MAX_SAFE_INTEGER)) {
                throw new LecError("E-1106", "VALUE_OVERFLOW: output exceeds safe integer");
              }
              this.sql.exec(
                `INSERT INTO public_utxos (txid, vout, account_id, value_lem, height, spent_at, spent_txid)
                 VALUES (?1, ?2, ?3, ?4, ?5, NULL, NULL)`,
                toBlob(pt.txid),
                vout,
                toBlob(o.accountId),
                Number(o.valueLem),
                candidate.height
              );
              publicUndoCreated.push(outpointKey(pt.txidHex, vout));
            }
          } else {
            let inSum = 0n;
            let outSum = 0n;
            const lockLem = tx.kind === LECT1_KIND_SHIELD ? tx.shieldValueLem ?? 0n : 0n;
            for (const inp of tx.inputs) {
              const prevHex = toHex(inp.prevTxid);
              const key = outpointKey(prevHex, inp.prevVout);
              const utxo = queryOne(
                this.sql,
                `SELECT account_id, value_lem, spent_at FROM public_utxos WHERE txid = ?1 AND vout = ?2`,
                toBlob(inp.prevTxid),
                inp.prevVout
              );
              if (!utxo) {
                throw new LecError("E-1104", `UNKNOWN_OUTPOINT: ${key} is not in the public UTXO set`, { httpStatus: 409 });
              }
              if (utxo.spent_at !== null) {
                throw new LecError("E-1104", `NULLIFIER_SPENT: outpoint ${key} already spent`, { httpStatus: 409 });
              }
              if (toHex(toBytes(utxo.account_id)).toLowerCase() !== toHex(publicAccountId(inp.spenderPk))) {
                throw new LecError(
                  "E-1103",
                  `INPUT_OWNER_MISMATCH: spender_pk of input ${key} does not own that UTXO`,
                  { httpStatus: 422 }
                );
              }
              this.sql.exec(
                `UPDATE public_utxos SET spent_at = ?1, spent_txid = ?2 WHERE txid = ?3 AND vout = ?4 AND spent_at IS NULL`,
                now,
                toBlob(pt.txid),
                toBlob(inp.prevTxid),
                inp.prevVout
              );
              spentOutpoints.push(key);
              inSum += BigInt(Number(utxo.value_lem));
            }
            for (const o of tx.outputs) outSum += o.valueLem;
            if (inSum !== outSum + lockLem + (tx.kind === LECT1_KIND_SHIELD ? LECT1_SHIELD_FEE_LEM : 0n)) {
              throw new LecError(
                "E-1103",
                tx.kind === LECT1_KIND_SHIELD ? `VALUE_CONSERVATION: \u03A3in ${inSum.toString()} != \u03A3out ${outSum.toString()} + shield ${lockLem.toString()} + fee 0 (fee must be 0 in testnet v1)` : `VALUE_CONSERVATION: \u03A3in ${inSum.toString()} != \u03A3out ${outSum.toString()} (fee must be 0 in testnet v1)`
              );
            }
            if (inSum > MAX_SUPPLY_LEM) {
              throw new LecError("E-1106", "VALUE_OVERFLOW: amount exceeds MAX_SUPPLY");
            }
            for (let vout = 0; vout < tx.outputs.length; vout++) {
              const o = tx.outputs[vout];
              if (o.valueLem > BigInt(Number.MAX_SAFE_INTEGER)) {
                throw new LecError("E-1106", "VALUE_OVERFLOW: output exceeds safe integer");
              }
              this.sql.exec(
                `INSERT INTO public_utxos (txid, vout, account_id, value_lem, height, spent_at, spent_txid)
                 VALUES (?1, ?2, ?3, ?4, ?5, NULL, NULL)`,
                toBlob(pt.txid),
                vout,
                toBlob(o.accountId),
                Number(o.valueLem),
                candidate.height
              );
              publicUndoCreated.push(outpointKey(pt.txidHex, vout));
            }
          }
          this.sql.exec(
            `INSERT INTO public_txs (txid, kind, height, raw, fee_lem, received_at) VALUES (?1, ?2, ?3, ?4, 0, ?5)`,
            toBlob(pt.txid),
            tx.kind,
            candidate.height,
            toBlob(pt.raw),
            now
          );
          if (tx.kind === LECT1_KIND_SHIELD) {
            const lockLem = tx.shieldValueLem;
            if (lockLem > BigInt(Number.MAX_SAFE_INTEGER)) {
              throw new LecError("E-1106", "VALUE_OVERFLOW: shield_value_lem exceeds safe integer");
            }
            this.sql.exec(
              `INSERT INTO shield_txs (txid, cm, height, block_hash, value_lem, received_at)
               VALUES (?1, ?2, ?3, ?4, ?5, ?6)`,
              toBlob(pt.txid),
              toBlob(tx.cmOut),
              candidate.height,
              toBlob(blockHashBytes),
              Number(lockLem),
              now
            );
            this.sql.exec(`DELETE FROM pending_cm WHERE cm = ?1`, toBlob(tx.cmOut));
          }
          this.sql.exec(`DELETE FROM pending_public_txs WHERE txid = ?1`, toBlob(pt.txid));
          this.sql.exec(`DELETE FROM pending_public_inputs WHERE txid = ?1`, toBlob(pt.txid));
        }
        for (const key of spentOutpoints) {
          const conflicts = queryAll(
            this.sql,
            `SELECT DISTINCT txid FROM pending_public_inputs WHERE outpoint = ?1`,
            key
          );
          for (const c of conflicts) {
            const cHex = toHex(toBytes(c.txid));
            this.sql.exec(`DELETE FROM pending_public_txs WHERE txid = ?1`, toBlob(toBytes(c.txid)));
            this.sql.exec(`DELETE FROM pending_public_inputs WHERE txid = ?1`, toBlob(toBytes(c.txid)));
            this.sql.exec(`DELETE FROM pending_cm WHERE ref = ?1`, `t:${cHex}`);
          }
        }
      }
      this.sql.exec(`DELETE FROM pending_public_txs WHERE expiry_height > 0 AND expiry_height < ?1`, candidate.height);
      this.sql.exec(
        `DELETE FROM pending_public_inputs WHERE expires_at <= ?1 OR txid NOT IN (SELECT txid FROM pending_public_txs)`,
        now
      );
      if (this.isShieldedOnlyNextHeight(candidate.height) && candidate.height === this.shieldedOnlyHeight()) {
        this.purgeLegacyMempoolForShieldedOnly();
      }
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
      let shieldedLeafCount = 0;
      let shieldedRootHex = null;
      const shieldedNfHex = [];
      const leavesToAppend = [];
      for (const it of shieldedItems) for (const a of it.sb.actions) leavesToAppend.push(a.cmOutFr);
      for (const rec of parsedMints) leavesToAppend.push(rec.cmFr);
      for (const st of parsedShieldTxs) leavesToAppend.push(le32ToFrCanonical(st.tx.cmOut));
      const maspLeafRecords = [];
      for (const m of parsedMasp) {
        if (m.kind === "lecs3") {
          for (const a of m.lecs3.actions) {
            maspLeafRecords.push({ cm: a.cmOut, cmFr: a.cmOutFr, source: "masp_tx", txid: m.txidBytes });
          }
        } else if (m.kind === "lecm3") {
          for (let i = 0; i < 2; i++) {
            maspLeafRecords.push({ cm: m.lecm3.cmOut[i], cmFr: m.lecm3.cmOutFr[i], source: "mint_v3", txid: m.txidBytes });
          }
        } else if (m.kind === "lecma1") {
          if (m.feeBundle) {
            for (const a of m.feeBundle.actions) {
              maspLeafRecords.push({ cm: a.cmOut, cmFr: a.cmOutFr, source: "masp_tx", txid: m.txidBytes });
            }
          }
          if (m.mint) {
            for (let i = 0; i < 2; i++) {
              maspLeafRecords.push({
                cm: m.mint.cmOut[i],
                cmFr: m.mint.cmOutFr[i],
                source: "mint_v3",
                txid: m.txidBytes
              });
            }
          }
        }
      }
      for (const r of maspLeafRecords) leavesToAppend.push(r.cmFr);
      {
        const admittedCms = /* @__PURE__ */ new Set();
        for (const it of shieldedItems) for (const a of it.sb.actions) admittedCms.add(toHex(a.cmOut));
        for (const rec of parsedMints) admittedCms.add(rec.cmHex);
        for (const st of parsedShieldTxs) admittedCms.add(toHex(st.tx.cmOut));
        for (const r of maspLeafRecords) admittedCms.add(toHex(r.cm));
        this.evictPendingCmConflicts(admittedCms);
      }
      if (leavesToAppend.length > 0) {
        const stored = loadNctState(this.sql);
        const prevState = { treeSize: stored.treeSize, frontier: stored.frontier.slice() };
        const snap = snapshotNctState(prevState);
        const appended = appendNctLeaves(prevState, leavesToAppend);
        shieldedLeafCount = leavesToAppend.length;
        shieldedRootHex = writeNctState(this.sql, appended.state, candidate.height);
        for (const sub of appended.completedSubtrees) {
          recordNctSubtree(this.sql, sub, candidate.height, candidate.hash.toLowerCase());
        }
        let leafPos = prevState.treeSize;
        for (const it of shieldedItems) {
          const sbTxid = it.v === 2 ? computeShieldedV2Txid(it.sb.raw) : computeShieldedTxid(it.sb.raw);
          for (const a of it.sb.actions) {
            recordNctLeaf(this.sql, {
              leafIndex: leafPos++,
              cm: a.cmOut,
              height: candidate.height,
              source: "shielded_tx",
              txid: sbTxid
            });
          }
        }
        for (const rec of parsedMints) {
          recordNctLeaf(this.sql, {
            leafIndex: leafPos++,
            cm: rec.cm,
            height: candidate.height,
            source: "mint",
            txid: shieldedMintTxid(rec.raw)
          });
        }
        for (const st of parsedShieldTxs) {
          recordNctLeaf(this.sql, {
            leafIndex: leafPos++,
            cm: st.tx.cmOut,
            height: candidate.height,
            source: "shield",
            txid: st.txid
          });
        }
        for (const r of maspLeafRecords) {
          recordNctLeaf(this.sql, {
            leafIndex: leafPos++,
            cm: r.cm,
            height: candidate.height,
            source: r.source,
            txid: r.txid
          });
        }
        const addedNfBytes = [];
        for (const it of shieldedItems) {
          for (const a of it.sb.actions) {
            if (a.isDummy) continue;
            addedNfBytes.push(a.nf);
            shieldedNfHex.push(toHex(a.nf));
          }
        }
        this.sql.exec(
          `INSERT INTO nct_undo (height, prev_tree_size, prev_frontier_blob, prev_note_root, prev_nullifier_root, added_nfs_blob)
           VALUES (?1, ?2, ?3, ?4, ?5, ?6)
           ON CONFLICT(height) DO UPDATE SET prev_tree_size = excluded.prev_tree_size,
             prev_frontier_blob = excluded.prev_frontier_blob, prev_note_root = excluded.prev_note_root,
             prev_nullifier_root = excluded.prev_nullifier_root, added_nfs_blob = excluded.added_nfs_blob`,
          candidate.height,
          snap.prevTreeSize,
          toBlob(snap.prevFrontierBlob),
          meta.note_root.toLowerCase(),
          meta.nullifier_root.toLowerCase(),
          addedNfBytes.length === 0 ? null : toBlob(encodeAddedNullifiers(addedNfBytes))
        );
        for (const it of shieldedItems) {
          const sb = it.sb;
          const sbTxid = it.v === 2 ? computeShieldedV2Txid(sb.raw) : computeShieldedTxid(sb.raw);
          const sbTxidHex = toHex(sbTxid);
          for (const a of sb.actions) {
            if (a.isDummy) continue;
            this.sql.exec(
              `INSERT INTO shielded_nullifiers (nf, height, block_hash, leaf_index) VALUES (?1, ?2, ?3, ?4)`,
              toBlob(a.nf),
              candidate.height,
              toBlob(blockHashBytes),
              leafIndex++
            );
            const holder = queryOne(
              this.sql,
              `SELECT txid FROM pending_shielded_nullifiers WHERE nf = ?1`,
              toBlob(a.nf)
            );
            if (holder) {
              const holderTxid = toBytes(holder.txid);
              if (toHex(holderTxid) !== sbTxidHex) {
                this.evictPendingHolder(holderTxid);
              }
            }
            this.sql.exec(`DELETE FROM pending_shielded_nullifiers WHERE nf = ?1`, toBlob(a.nf));
          }
          this.sql.exec(
            `INSERT INTO shielded_txs (txid, kind, height, raw, received_at, bundle_version) VALUES (?1, ?2, ?3, ?4, ?5, ?6)`,
            toBlob(sbTxid),
            sb.kind,
            candidate.height,
            toBlob(sb.raw),
            now,
            it.v
          );
          this.sql.exec(`DELETE FROM shielded_pending WHERE txid = ?1`, toBlob(sbTxid));
          if (it.v === 2 && it.sb.unshieldAmountLem > 0n) {
            const payout = it.sb.unshieldAmountLem - sb.feeLem;
            if (payout < 1n || payout > BigInt(Number.MAX_SAFE_INTEGER)) {
              throw new LecError("E-1106", "VALUE_OVERFLOW: unshield payout out of range");
            }
            if (it.sb.unshieldAmountLem > BigInt(Number.MAX_SAFE_INTEGER)) {
              throw new LecError("E-1106", "VALUE_OVERFLOW: unshield_amount_lem exceeds safe integer");
            }
            const accountId = it.sb.recipientPkh32.slice(0, 20);
            this.sql.exec(
              `INSERT INTO public_utxos (txid, vout, account_id, value_lem, height, spent_at, spent_txid)
               VALUES (?1, 0, ?2, ?3, ?4, NULL, NULL)`,
              toBlob(sbTxid),
              toBlob(accountId),
              Number(payout),
              candidate.height
            );
            publicUndoCreated.push(outpointKey(sbTxidHex, 0));
            this.sql.exec(
              `INSERT INTO unshield_txs (txid, bundle_kind, height, block_hash, ext_data_hash, recipient_pkh, unshield_amount_lem, fee_lem, payout_value_lem, deadline_height, received_at)
               VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)`,
              toBlob(sbTxid),
              sb.kind,
              candidate.height,
              toBlob(blockHashBytes),
              toBlob(it.sb.extDataHashBytes),
              toBlob(it.sb.recipientPkh32),
              Number(it.sb.unshieldAmountLem),
              Number(sb.feeLem),
              Number(payout),
              Number(it.sb.deadlineHeight),
              now
            );
          }
          this.sql.exec(
            `INSERT INTO archive_outbox (kind, ref_id, payload, sha256, byte_len, synced)
             VALUES (?1, ?2, ?3, ?4, ?5, 0) ON CONFLICT(kind, ref_id) DO NOTHING`,
            `${it.v === 2 ? "shielded2" : "shielded"}:${candidate.height}:${sb.kind}`,
            String(candidate.height),
            toBlob(sb.raw),
            toBlob(sha256(sb.raw)),
            sb.raw.length
          );
        }
        let mintIdx = 0;
        for (const rec of parsedMints) {
          this.sql.exec(
            `INSERT INTO shielded_minted (cm, height, mint_index, block_hash, value_lem, nonce, faucet_pk, record, received_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)`,
            toBlob(rec.cm),
            candidate.height,
            mintIdx,
            toBlob(blockHashBytes),
            Number(rec.valueLem),
            rec.nonce.toString(),
            toBlob(rec.faucetPk),
            toBlob(rec.raw),
            now
          );
          this.sql.exec(
            `DELETE FROM shielded_mints_pending WHERE cm = ?1 OR nonce = ?2`,
            toBlob(rec.cm),
            rec.nonce.toString()
          );
          this.sql.exec(
            `INSERT INTO archive_outbox (kind, ref_id, payload, sha256, byte_len, synced)
             VALUES (?1, ?2, ?3, ?4, ?5, 0) ON CONFLICT(kind, ref_id) DO NOTHING`,
            `shielded_mint:${candidate.height}:${String(mintIdx).padStart(2, "0")}`,
            String(candidate.height),
            toBlob(rec.raw),
            toBlob(sha256(rec.raw)),
            rec.raw.length
          );
          mintIdx += 1;
        }
        recordValidAnchor(this.sql, shieldedRootHex, candidate.height, appended.state.treeSize);
      }
      if (parsedMasp.length > 0) {
        const nfRef = { v: leafIndex };
        const removedCms = /* @__PURE__ */ new Set();
        this.applyMaspItems(parsedMasp, {
          height: candidate.height,
          now,
          blockHashBytes,
          nextNfIndex: nfRef,
          removedPendingCms: removedCms
        });
        leafIndex = nfRef.v;
        const admittedMaspCms = /* @__PURE__ */ new Set();
        for (const r of maspLeafRecords) admittedMaspCms.add(toHex(r.cm));
        const leftoverCmRows = queryAll(
          this.sql,
          `SELECT cm, ref FROM masp_pending_cm`
        );
        for (const r of leftoverCmRows) {
          if (!admittedMaspCms.has(toHex(toBytes(r.cm)))) continue;
          const ref = String(r.ref);
          if (ref.startsWith("masp:")) {
            const holderHex = ref.slice("masp:".length);
            if (isHexOfLength(holderHex, 32)) this.evictPendingHolder(fromHex(holderHex));
          }
        }
        for (const r of maspLeafRecords) {
          this.sql.exec(`DELETE FROM masp_pending_cm WHERE cm = ?1`, toBlob(r.cm));
        }
        this.dataWrites += 4 + parsedMasp.length * 3;
      }
      if (publicUndoCreated.length > 0 || publicUndoSpent.length > 0) {
        this.sql.exec(
          `INSERT OR REPLACE INTO public_undo (height, created_outpoints_blob, spent_outpoints_blob) VALUES (?1, ?2, ?3)`,
          candidate.height,
          toBlob(encodeOutpointKeysBlob(publicUndoCreated)),
          toBlob(encodeOutpointKeysBlob(publicUndoSpent))
        );
      }
      if (finalized && candidate.qc) {
        this.sql.exec(
          `INSERT INTO epoch_finality (epoch, checkpoint_height, checkpoint_hash, roots, qc_bitmap, qc_sig, qc_phase, finalized_at)
           VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8) ON CONFLICT(epoch) DO NOTHING`,
          epoch,
          candidate.height,
          toBlob(blockHashBytes),
          toBlob(
            sha256(
              utf8Encode(
                `${canonicalNoteRoot(nextMeta.note_tree_size, nextMeta.note_root)}:${nextMeta.nullifier_root}`
              )
            )
          ),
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
      nextMeta.note_root = canonicalNoteRoot(nextMeta.note_tree_size, nextMeta.note_root);
      nextMeta.nullifier_tree_size = leafIndex;
      nextMeta.nullifier_root = toHex(sha256(utf8Encode(`${nextMeta.nullifier_root}:${actionWeight}`)));
      if (leavesToAppend.length > 0 && shieldedRootHex !== null) {
        nextMeta.note_tree_size = nextMeta.note_tree_size + shieldedLeafCount;
        nextMeta.note_root = shieldedRootHex;
        if (shieldedNfHex.length > 0) {
          nextMeta.nullifier_root = toHex(
            sha256(utf8Encode(`${nextMeta.nullifier_root}:shield:${shieldedNfHex.join(",")}`))
          );
        }
      }
      nextMeta.cumulative_work = cumulative;
      nextMeta.quota_day = utcDay(now);
      const utxoRootHexNow = this.publicUtxoRootHex();
      const transparentSupplyNow = this.publicUtxoSupplyLem();
      const poolSupplyNow = this.shieldedPoolSupplyLem();
      const shieldInNow = this.shieldedInLem();
      const unshieldOutNow = this.unshieldedOutLem();
      const ammLecReserveNow = this.ammLecReserveLem();
      const totalBurnedNow = this.totalBurnedLem();
      if (meta.value_pools_v3 === true || parsedTokenCount > 0) {
        nextMeta.value_pools_v3 = true;
        nextMeta.value_pools_root = this.valuePoolsRootV3Hex(
          utxoRootHexNow,
          transparentSupplyNow,
          poolSupplyNow,
          shieldInNow,
          unshieldOutNow,
          ammLecReserveNow,
          totalBurnedNow
        );
      } else if (meta.value_pools_v2 === true || parsedShieldTxs.length > 0 || parsedShieldedV2.some((sb) => sb.unshieldAmountLem > 0n)) {
        nextMeta.value_pools_v2 = true;
        nextMeta.value_pools_root = this.valuePoolsRootV2Hex(
          utxoRootHexNow,
          transparentSupplyNow,
          poolSupplyNow,
          shieldInNow,
          unshieldOutNow
        );
      } else if (parsedPublic.length > 0 || meta.value_pools_root.toLowerCase() !== ZERO_NOTE_ROOT_HEX) {
        nextMeta.value_pools_root = utxoRootHexNow;
      }
      nextMeta.public_utxo_supply_lem = transparentSupplyNow.toString();
      nextMeta.faucet_minted_lem = this.faucetMintedLem().toString();
      nextMeta.shielded_pool_supply_lem = poolSupplyNow.toString();
      nextMeta.amm_lec_reserve_lem = ammLecReserveNow.toString();
      nextMeta.total_burned_lem = totalBurnedNow.toString();
      this.recordNoteRootSeen(nextMeta.note_root, candidate.height);
      this.writeMeta(nextMeta);
      const unshieldExitCount = parsedShieldedV2.filter((sb) => sb.unshieldAmountLem > 0n).length;
      this.dataWrites += 6 + actionWeight + parsedPublic.length + (shieldedItems.length > 0 ? 4 + shieldedItems.length : 0) + (parsedMints.length > 0 ? 4 + parsedMints.length : 0) + (parsedShieldTxs.length > 0 ? 4 + parsedShieldTxs.length : 0) + (unshieldExitCount > 0 ? 2 * unshieldExitCount : 0) + (parsedTokenCount > 0 ? 4 + parsedTokenCount * 6 : 0);
      return {
        ok: true,
        height: candidate.height,
        hash: candidate.hash.toLowerCase(),
        actionWeight,
        bundleCount: parsed.length,
        publicTxCount: parsedPublic.length,
        shieldedBundleCount: shieldedItems.length,
        shieldedLeafCount,
        shieldedMintCount: parsedMints.length,
        shieldTxCount: parsedShieldTxs.length,
        qcPhase: nextMeta.qc_phase,
        finalized,
        finalizedEpoch: finalized ? epoch : null,
        cumulativeWork: cumulative,
        bodyRoot: computedBodyRoot,
        blockId: computedBlockId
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
        note_root: canonicalNoteRoot(m.note_tree_size, m.note_root),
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
        verified_pending: Number(pending?.c ?? 0) + this.verifiedPublicPendingCount(m.tip_height) + this.getPendingShieldedHex(this.nowSec()).length + this.getPendingMaspHex(this.nowSec()).length,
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
        note_root: canonicalNoteRoot(meta.note_tree_size, meta.note_root),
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
        note_root: canonicalNoteRoot(Number(pre.noteTreeSize), toHex(pre.noteRoot)),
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
      note_root: canonicalNoteRoot(Number(pre.noteTreeSize), toHex(pre.noteRoot)),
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
      const publicTxs = queryAll(
        this.sql,
        `SELECT raw FROM public_txs WHERE height = ?1 ORDER BY rowid ASC`,
        height
      );
      const shielded = queryAll(
        this.sql,
        `SELECT raw FROM shielded_txs WHERE height = ?1 ORDER BY rowid ASC`,
        height
      );
      const shieldedMints = queryAll(
        this.sql,
        `SELECT record FROM shielded_minted WHERE height = ?1 ORDER BY mint_index ASC`,
        height
      );
      const hashHex = toHex(toBytes(r.hash));
      const bodyRoot = this.blockBodyRootHex(height);
      out.push({
        height,
        hash: hashHex,
        prev_hash: toHex(toBytes(r.prev_hash)),
        timestamp: Number(r.ts),
        cumulative_work: cumulativeFromBytes(r.cumulative_work),
        header_hex: toHex(toBytes(r.header)),
        bundles: bundles.map((b) => ({ bytes_hex: toHex(toBytes(b.payload)) })),
        ...publicTxs.length > 0 ? { public_txs: publicTxs.map((p) => ({ bytes_hex: toHex(toBytes(p.raw)) })) } : {},
        ...shielded.length > 0 ? { shielded_bundles: shielded.map((s) => ({ bytes_hex: toHex(toBytes(s.raw)) })) } : {},
        ...shieldedMints.length > 0 ? { shielded_mints: shieldedMints.map((m) => ({ bytes_hex: toHex(toBytes(m.record)) })) } : {},
        body_root: bodyRoot,
        block_id: this.blockIdHexFor(hashHex, bodyRoot)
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
   *
   * Phase 8B Wave 4 (consensus hardening):
   *  - **body commitment**: the common-ancestor scan compares the PoW hash AND the canonical
   *    `body_root` of every height (`body_root` over bundles + public txs + shielded
   *    bundles). Two blocks with identical headers but different bodies (empty vs shielded)
   *    are NEVER treated as a common ancestor; the fork starts below them.
   *  - **fail-closed `LECS1`**: a peer-synced shielded bundle must carry `proof_verified: true`
   *    (set only by the Worker layer after a real `ShieldedVerifier.verifyBundle` Groth16
   *    check through `lec-groth16-gate.wasm`) or already be locally verified in
   *    `shielded_pending`/`shielded_txs`; otherwise `E-1103 SHIELDED_NOT_VERIFIED` with
   *    zero state mutation.
   *  - **`LECT1` public txs**: carried in the branch, Ed25519-verified by the DO fetch handler
   *    (`publicSigsVerified`), dry-run against a virtual UTXO overlay and applied atomically.
   */
  syncBranch(branch, nowSec, opts = {}) {
    const now = nowSec ?? this.nowSec();
    const meta = this.readMeta();
    const tipBodyRoot = this.blockBodyRootHex(meta.tip_height);
    const tipBlockId = this.blockIdHexFor(meta.tip_hash.toLowerCase(), tipBodyRoot);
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
      reason,
      bodyRoot: tipBodyRoot,
      blockId: tipBlockId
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
    const branchBundleBytes = [];
    const branchPublicBytes = [];
    const branchShieldedBytes = [];
    const branchMintBytes = [];
    const branchBodyRoots = [];
    let totalBundleHexChars = 0;
    const addHexBudget = (hexLen) => {
      totalBundleHexChars += hexLen;
      if (totalBundleHexChars > MAX_SYNC_BRANCH_BUNDLE_BYTES * 2) {
        throw new LecError(
          "E-1106",
          `SYNC_BRANCH: total branch bundle bytes exceed ${MAX_SYNC_BRANCH_BUNDLE_BYTES} B`
        );
      }
    };
    for (let i = 0; i < branch.length; i++) {
      const item = branch[i];
      const rawBundles = item.bundles ?? [];
      if (!Array.isArray(rawBundles) || rawBundles.length > MAX_BUNDLES_PER_BLOCK) {
        throw new LecError(
          "E-1112",
          `SYNC_BRANCH: branch block ${i + 1} carries ${Array.isArray(rawBundles) ? rawBundles.length : "invalid"} bundles > ${MAX_BUNDLES_PER_BLOCK}`
        );
      }
      const bundleBytes = [];
      for (const b of rawBundles) {
        if (typeof b?.bytes_hex !== "string") {
          throw new LecError("E-1103", `SYNC_BRANCH: branch block ${i + 1} bundle without bytes_hex`);
        }
        addHexBudget(b.bytes_hex.length);
        bundleBytes.push(fromHex(b.bytes_hex));
      }
      const rawPublicIn = item.public_txs ?? [];
      if (!Array.isArray(rawPublicIn) || rawPublicIn.length > PUBLIC_BLOCK_MAX_TXS) {
        throw new LecError(
          "E-1112",
          `SYNC_BRANCH: branch block ${i + 1} carries ${Array.isArray(rawPublicIn) ? rawPublicIn.length : "invalid"} public txs > ${PUBLIC_BLOCK_MAX_TXS}`
        );
      }
      const publicBytes = [];
      for (let pi = 0; pi < rawPublicIn.length; pi++) {
        const p = rawPublicIn[pi];
        if (typeof p?.bytes_hex !== "string") {
          throw new LecError("E-1103", `SYNC_BRANCH: branch block ${i + 1} public tx ${pi} without bytes_hex`);
        }
        if (p.bytes_hex.length > LECT1_MAX_TX_BYTES * 2) {
          throw new LecError("E-1106", `PAYLOAD_TOO_LARGE: branch block ${i + 1} public tx ${pi} exceeds ${LECT1_MAX_TX_BYTES} B`);
        }
        addHexBudget(p.bytes_hex.length);
        publicBytes.push(fromHex(p.bytes_hex));
      }
      if (publicBytes.length > 0 && opts.publicSigsVerified !== true) {
        throw new LecError(
          "E-1103",
          `PUBLIC_TX_NOT_VERIFIED: branch block ${i + 1} carries public txs whose Ed25519 signatures were not verified by the DO sync handler`
        );
      }
      const rawShieldedIn = item.shielded_bundles ?? [];
      if (!Array.isArray(rawShieldedIn) || rawShieldedIn.length > SHIELDED_MAX_BUNDLES_PER_BLOCK) {
        throw new LecError(
          "E-1112",
          `SYNC_BRANCH: branch block ${i + 1} carries ${Array.isArray(rawShieldedIn) ? rawShieldedIn.length : "invalid"} shielded bundles > ${SHIELDED_MAX_BUNDLES_PER_BLOCK}`
        );
      }
      const shieldedBytes = [];
      for (let si = 0; si < rawShieldedIn.length; si++) {
        const s = rawShieldedIn[si];
        if (typeof s?.bytes_hex !== "string") {
          throw new LecError("E-1103", `SYNC_BRANCH: branch block ${i + 1} shielded bundle without bytes_hex`);
        }
        addHexBudget(s.bytes_hex.length);
        const rawSb = fromHex(s.bytes_hex);
        if (s.proof_verified !== true) {
          let txidBlob = null;
          try {
            if (hasShieldedV2Magic(rawSb)) {
              parseShieldedBundleV2(rawSb);
              txidBlob = toBlob(computeShieldedV2Txid(rawSb));
            } else {
              parseShieldedBundle(rawSb);
              txidBlob = toBlob(computeShieldedTxid(rawSb));
            }
          } catch {
            txidBlob = null;
          }
          const pendingOk = txidBlob ? queryOne(
            this.sql,
            `SELECT txid FROM shielded_pending WHERE txid = ?1 AND verified = 1`,
            txidBlob
          ) : null;
          const minedOk = pendingOk ? null : txidBlob ? queryOne(this.sql, `SELECT txid FROM shielded_txs WHERE txid = ?1`, txidBlob) : null;
          if (!pendingOk && !minedOk) {
            throw new LecError(
              "E-1103",
              `SHIELDED_NOT_VERIFIED: branch block ${i + 1} shielded bundle ${si} has no Worker Groth16 attestation (proof_verified) and is not locally verified`
            );
          }
        }
        shieldedBytes.push(rawSb);
      }
      const rawMintsIn = item.shielded_mints ?? [];
      if (!Array.isArray(rawMintsIn) || rawMintsIn.length > SHIELDED_MAX_MINTS_WIRE) {
        throw new LecError(
          "E-1112",
          `SYNC_BRANCH: branch block ${i + 1} carries ${Array.isArray(rawMintsIn) ? rawMintsIn.length : "invalid"} shielded mints > ${SHIELDED_MAX_MINTS_WIRE}`
        );
      }
      const mintBytes = [];
      if (rawMintsIn.length > 0) {
        const faucetEnabledHere2 = isFaucetEnabled({
          TESTNET_FAUCET_ENABLED: this.env.TESTNET_FAUCET_ENABLED,
          CHAIN_ID: this.env.CHAIN_ID,
          NETWORK_ID: this.env.NETWORK_ID
        });
        if (!faucetEnabledHere2) {
          throw new LecError("E-1103", `FAUCET_DISABLED: branch block ${i + 1} carries a shielded mint but the testnet faucet is disabled`);
        }
        const expectedFaucet2 = opts.faucetOperatorPubkey ?? this.env.FAUCET_OPERATOR_PUBKEY ?? null;
        if (!expectedFaucet2) {
          throw new LecError(
            "E-1103",
            `FAUCET_OPERATOR_KEY_UNCONFIGURED: branch block ${i + 1} shielded mint cannot be validated without the pinned faucet operator pubkey`
          );
        }
        for (let mi = 0; mi < rawMintsIn.length; mi++) {
          const mm = rawMintsIn[mi];
          if (typeof mm?.bytes_hex !== "string") {
            throw new LecError("E-1103", `SYNC_BRANCH: branch block ${i + 1} shielded mint ${mi} without bytes_hex`);
          }
          addHexBudget(mm.bytes_hex.length);
          const rawMint = fromHex(mm.bytes_hex);
          const rec = parseShieldedMintRecord(rawMint);
          if (rec.faucetPkHex !== expectedFaucet2.toLowerCase()) {
            throw new LecError("E-1103", `MINT_OPERATOR_MISMATCH: branch block ${i + 1} shielded mint ${mi} faucet_pk does not match the pinned operator key`);
          }
          if (mm.sig_verified !== true && opts.mintSigsVerified !== true) {
            throw new LecError(
              "E-1103",
              `MINT_SIG_NOT_VERIFIED: branch block ${i + 1} shielded mint ${mi} has no verified Ed25519 attestation`
            );
          }
          mintBytes.push(rawMint);
        }
      }
      const rawMaspIn = item.masp_items;
      if (rawMaspIn !== void 0 && (!Array.isArray(rawMaspIn) || rawMaspIn.length > 0)) {
        throw new LecError(
          "E-1103",
          `SYNC_BRANCH: branch block ${i + 1} carries MASP v3 items (LECBLK5) \u2014 peer-branch sync for v3 items is not enabled in Phase 14C; use POST /v1/block`
        );
      }
      const bodyRoot = computeBodyRootHex(bundleBytes, publicBytes, shieldedBytes, mintBytes);
      if (item.body_root !== void 0) {
        if (typeof item.body_root !== "string" || !/^[0-9a-f]{64}$/i.test(item.body_root)) {
          throw new LecError("E-1103", `BODY_ROOT_INVALID: branch block ${i + 1} body_root must be 32-byte hex`);
        }
        if (item.body_root.toLowerCase() !== bodyRoot) {
          throw new LecError(
            "E-1103",
            `BODY_ROOT_MISMATCH: branch block ${i + 1} declared body_root ${item.body_root.toLowerCase().slice(0, 16)}\u2026 != computed ${bodyRoot.slice(0, 16)}\u2026`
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
      branchBundleBytes.push(bundleBytes);
      branchPublicBytes.push(publicBytes);
      branchShieldedBytes.push(shieldedBytes);
      branchMintBytes.push(mintBytes);
      branchBodyRoots.push(bodyRoot);
    }
    const localRows = queryAll(
      this.sql,
      `SELECT height, hash FROM blocks ORDER BY height ASC`
    );
    const localHashes = /* @__PURE__ */ new Map();
    for (const r of localRows) localHashes.set(Number(r.height), toHex(toBytes(r.hash)));
    let forkHeight = 0;
    const maxCommon = Math.min(meta.tip_height, branch.length);
    const localBodyRoots = /* @__PURE__ */ new Map();
    for (let h = 1; h <= maxCommon; h++) {
      const localHash = localHashes.get(h);
      if (localHash !== branchHashes[h - 1]) break;
      let localBodyRoot = localBodyRoots.get(h);
      if (localBodyRoot === void 0) {
        localBodyRoot = this.blockBodyRootHex(h);
        localBodyRoots.set(h, localBodyRoot);
      }
      if (localBodyRoot !== branchBodyRoots[h - 1]) break;
      forkHeight = h;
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
    const forkShieldRow = queryOne(
      this.sql,
      `SELECT COALESCE(SUM(value_lem), 0) AS total, COUNT(*) AS c FROM shield_txs WHERE height <= ?1`,
      forkHeight
    );
    let simShieldedIn = BigInt(Number(forkShieldRow?.total ?? 0));
    let simShieldedFaucetMinted = BigInt(
      Number(
        queryOne(
          this.sql,
          `SELECT COALESCE(SUM(value_lem), 0) AS total FROM shielded_minted WHERE height <= ?1`,
          forkHeight
        )?.total ?? 0
      )
    );
    const simUnshieldedOutForkRow = queryOne(
      this.sql,
      `SELECT COALESCE(SUM(unshield_amount_lem), 0) AS total, COALESCE(SUM(fee_lem), 0) AS fee, COUNT(*) AS c FROM unshield_txs WHERE height <= ?1`,
      forkHeight
    );
    let simUnshieldedOut = BigInt(Number(simUnshieldedOutForkRow?.total ?? 0));
    let simUnshieldFeesBurned = BigInt(Number(simUnshieldedOutForkRow?.fee ?? 0));
    let simValuePoolsV2 = Number(forkShieldRow?.c ?? 0) > 0 || Number(simUnshieldedOutForkRow?.c ?? 0) > 0;
    simMeta.value_pools_v2 = simValuePoolsV2;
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
    const storedNctFork = loadNctState(this.sql);
    let simNct = { treeSize: storedNctFork.treeSize, frontier: storedNctFork.frontier.slice() };
    if (forkHeight < meta.tip_height) {
      const undoRow = queryOne(
        this.sql,
        `SELECT prev_tree_size, prev_frontier_blob FROM nct_undo WHERE height > ?1 ORDER BY height ASC LIMIT 1`,
        forkHeight
      );
      if (undoRow) {
        simNct = {
          treeSize: Number(undoRow.prev_tree_size),
          frontier: decodeNctFrontier(toBytes(undoRow.prev_frontier_blob))
        };
      }
    }
    const simAnchors = /* @__PURE__ */ new Set([EMPTY_NCT_ROOT_HEX]);
    for (const r of queryAll(
      this.sql,
      `SELECT anchor FROM valid_anchors WHERE height <= ?1`,
      forkHeight
    )) {
      simAnchors.add(String(r.anchor).toLowerCase());
    }
    const simShieldedNf = /* @__PURE__ */ new Set();
    for (const r of queryAll(
      this.sql,
      `SELECT nf FROM shielded_nullifiers WHERE height <= ?1`,
      forkHeight
    )) {
      simShieldedNf.add(toHex(toBytes(r.nf)));
    }
    const simShieldedMintCms = /* @__PURE__ */ new Set();
    for (const r of queryAll(
      this.sql,
      `SELECT cm FROM shielded_minted WHERE height <= ?1`,
      forkHeight
    )) {
      simShieldedMintCms.add(toHex(toBytes(r.cm)));
    }
    const simShieldedMintNonces = /* @__PURE__ */ new Set();
    for (const r of queryAll(
      this.sql,
      `SELECT nonce FROM shielded_minted WHERE height <= ?1`,
      forkHeight
    )) {
      simShieldedMintNonces.add(String(r.nonce));
    }
    const simLeafCms = /* @__PURE__ */ new Set();
    for (const r of queryAll(
      this.sql,
      `SELECT cm FROM nct_leaves WHERE height <= ?1`,
      forkHeight
    )) {
      simLeafCms.add(toHex(toBytes(r.cm)));
    }
    const orphanPublicTxids = /* @__PURE__ */ new Set();
    for (const r of queryAll(this.sql, `SELECT txid FROM public_txs WHERE height > ?1`, forkHeight)) {
      orphanPublicTxids.add(toHex(toBytes(r.txid)));
    }
    const simPublicUtxos = /* @__PURE__ */ new Map();
    const simSpentPublicKeys = /* @__PURE__ */ new Set();
    for (const r of queryAll(
      this.sql,
      `SELECT txid, vout, value_lem, account_id, spent_txid FROM public_utxos WHERE height <= ?1`,
      forkHeight
    )) {
      const txid = toBytes(r.txid);
      const vout = Number(r.vout);
      const key = outpointKey(toHex(txid), vout);
      const spentTxid = r.spent_txid === null || r.spent_txid === void 0 ? null : toHex(toBytes(r.spent_txid));
      if (spentTxid !== null && !orphanPublicTxids.has(spentTxid)) {
        simSpentPublicKeys.add(key);
        continue;
      }
      simPublicUtxos.set(key, {
        txid,
        vout,
        valueLem: BigInt(Number(r.value_lem)),
        accountId: toBytes(r.account_id)
      });
    }
    const simMinedPublicTxids = /* @__PURE__ */ new Set();
    for (const r of queryAll(this.sql, `SELECT txid FROM public_txs WHERE height <= ?1`, forkHeight)) {
      simMinedPublicTxids.add(toHex(toBytes(r.txid)));
    }
    const simMintNonces = /* @__PURE__ */ new Map();
    for (const r of queryAll(
      this.sql,
      `SELECT mint_nonce, txid FROM public_mints`
    )) {
      simMintNonces.set(String(r.mint_nonce), toHex(toBytes(r.txid)));
    }
    const faucetEnabledHere = isFaucetEnabled({
      TESTNET_FAUCET_ENABLED: this.env.TESTNET_FAUCET_ENABLED,
      CHAIN_ID: this.env.CHAIN_ID,
      NETWORK_ID: this.env.NETWORK_ID
    });
    const expectedFaucet = opts.faucetOperatorPubkey ?? this.env.FAUCET_OPERATOR_PUBKEY ?? null;
    const simTokenTxAtFork = queryOne(
      this.sql,
      `SELECT COUNT(*) AS c FROM public_txs WHERE kind IN (4,5) AND height <= ?1`,
      forkHeight
    );
    let simValuePoolsV3 = Number(simTokenTxAtFork?.c ?? 0) > 0;
    simMeta.value_pools_v3 = simValuePoolsV3;
    const simUtxoAccess = {
      get: (qTxid, qVout) => {
        const key = outpointKey(qTxid, qVout);
        const u = simPublicUtxos.get(key);
        if (u) return { accountIdHex: toHex(u.accountId), valueLem: u.valueLem, spent: false };
        if (simSpentPublicKeys.has(key)) return { accountIdHex: DEAD_PKH_HEX, valueLem: 0n, spent: true };
        return null;
      },
      spend: (qTxid, qVout) => {
        const key = outpointKey(qTxid, qVout);
        simPublicUtxos.delete(key);
        simSpentPublicKeys.add(key);
      },
      insert: (qTxid, qVout, accountIdHex, valueLem) => {
        simPublicUtxos.set(outpointKey(qTxid, qVout), {
          txid: fromHex(qTxid),
          vout: qVout,
          valueLem,
          accountId: fromHex(accountIdHex)
        });
      }
    };
    const simLedger = memoryLedgerFromSql(this.sql, simUtxoAccess, { forkHeight });
    forkMeta.value_pools_v3 = simValuePoolsV3;
    forkMeta.amm_lec_reserve_lem = simLedger.ammLecReserveLem().toString();
    forkMeta.total_burned_lem = (simLedger.totalBurnedLem() + simUnshieldFeesBurned).toString();
    const simTokenNonces = /* @__PURE__ */ new Map();
    for (const r of queryAll(
      this.sql,
      `SELECT signer_pkh, nonce, txid FROM asset_nonces WHERE height <= ?1`,
      forkHeight
    )) {
      simTokenNonces.set(`${toHex(toBytes(r.signer_pkh))}:${String(r.nonce)}`, toHex(toBytes(r.txid)));
    }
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
      const rootsMatch = noteRootMatchesHeader(simMeta.note_tree_size, simMeta.note_root, toHex(h.noteRoot)) && toHex(h.nullifierRoot) === simMeta.nullifier_root.toLowerCase() && toHex(h.valuePoolsRoot) === simMeta.value_pools_root.toLowerCase() && toHex(h.turnstileRoot) === simMeta.turnstile_root.toLowerCase() && toHex(h.validatorSetRoot) === simMeta.validator_set_root.toLowerCase() && h.noteTreeSize === BigInt(simMeta.note_tree_size) && h.nullifierTreeSize === BigInt(simMeta.nullifier_tree_size) && h.feeStep === BigInt(simMeta.fee_step);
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
      const bundles = branchBundleBytes[i - 1];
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
      const shieldedBytes = branchShieldedBytes[i - 1];
      const parsedShielded = [];
      const parsedShieldedV2 = [];
      const shieldedItems = [];
      for (const b of shieldedBytes) {
        if (hasShieldedV2Magic(b)) {
          const sb = parseShieldedBundleV2(b);
          parsedShieldedV2.push(sb);
          shieldedItems.push({ v: 2, sb });
        } else {
          const sb = parseShieldedBundle(b);
          parsedShielded.push(sb);
          shieldedItems.push({ v: 1, sb });
        }
      }
      const poolAtBlockStart = simShieldedFaucetMinted + simShieldedIn - simUnshieldedOut;
      let blockExitDebit = 0n;
      let shieldWeight = 0;
      for (const it of shieldedItems) {
        if (it.v === 2) {
          const policy = checkShieldedV2Policy(it.sb);
          if (!policy.ok) throw new LecError("E-1103", policy.message);
          if (it.sb.deadlineHeight !== 0n && BigInt(i) > it.sb.deadlineHeight) {
            throw new LecError(
              "E-1103",
              `DEADLINE_EXPIRED: branch block ${i} LECS2 deadline_height ${it.sb.deadlineHeight.toString()} < block height ${i}`,
              { httpStatus: 400 }
            );
          }
          if (policy.unshieldAmountLem > 0n) {
            blockExitDebit += policy.unshieldAmountLem;
            if (blockExitDebit > poolAtBlockStart) {
              throw new LecError(
                "E-1115",
                `TURNSTILE_VIOLATION: branch block ${i} unshield_amount_lem exceeds shielded_pool_supply_lem ${poolAtBlockStart.toString()}`,
                { httpStatus: 409 }
              );
            }
          }
        } else {
          const policy = checkShieldedPolicy(it.sb);
          if (!policy.ok) throw new LecError("E-1103", policy.message);
        }
        for (const a of it.sb.actions) {
          const anchorHex = toHex(a.anchor);
          if (!simAnchors.has(anchorHex)) {
            throw new LecError(
              "E-1105",
              `BAD_ANCHOR: branch block ${i} anchor ${anchorHex.slice(0, 16)}\u2026 is not a canonical BNCT root in valid_anchors history`,
              { httpStatus: 422 }
            );
          }
          if (a.isDummy) continue;
          const hex = toHex(a.nf);
          if (simShieldedNf.has(hex)) {
            throw new LecError("E-1104", `NULLIFIER_SPENT: branch block ${i} re-spends a shielded nullifier`);
          }
        }
        shieldWeight += it.sb.actionWeight;
      }
      if (shieldWeight > SHIELDED_MAX_ACTION_WEIGHT) {
        throw new LecError(
          "E-1112",
          `shielded action weight ${shieldWeight} > MAX_ACTION_WEIGHT=${SHIELDED_MAX_ACTION_WEIGHT}`
        );
      }
      const mintBytes = branchMintBytes[i - 1];
      const parsedMints = mintBytes.map((b) => parseShieldedMintRecord(b));
      {
        const seenCms = /* @__PURE__ */ new Set();
        const seenNonces = /* @__PURE__ */ new Set();
        for (const rec of parsedMints) {
          if (seenCms.has(rec.cmHex)) {
            throw new LecError("E-1104", `DUPLICATE_CM: branch block ${i} repeats a shielded mint commitment`, { httpStatus: 409 });
          }
          seenCms.add(rec.cmHex);
          if (seenNonces.has(rec.nonce.toString())) {
            throw new LecError("E-1104", `DUPLICATE_MINT: branch block ${i} repeats a shielded mint nonce`, { httpStatus: 409 });
          }
          seenNonces.add(rec.nonce.toString());
          if (simShieldedMintCms.has(rec.cmHex) || simLeafCms.has(rec.cmHex)) {
            throw new LecError("E-1104", `DUPLICATE_CM: branch block ${i} shielded mint commitment already exists`, { httpStatus: 409 });
          }
          if (simShieldedMintNonces.has(rec.nonce.toString())) {
            throw new LecError("E-1104", `DUPLICATE_MINT: branch block ${i} shielded mint nonce ${rec.nonce.toString()} already used`, { httpStatus: 409 });
          }
        }
        for (const it of shieldedItems) {
          for (const a of it.sb.actions) {
            if (seenCms.has(toHex(a.cmOut))) {
              throw new LecError("E-1104", `DUPLICATE_CM: branch block ${i} shielded mint cm collides with a LECS1 cm_out leaf`, { httpStatus: 409 });
            }
          }
        }
      }
      const publicBytes = branchPublicBytes[i - 1];
      const parsedPublic = [];
      let blockTokenTxCount = 0;
      const parsedShieldTxsLocal = [];
      const blockShieldCms = /* @__PURE__ */ new Set();
      const blockBundleCms = /* @__PURE__ */ new Set();
      for (const it of shieldedItems) for (const a of it.sb.actions) blockBundleCms.add(toHex(a.cmOut));
      const blockMintCms = /* @__PURE__ */ new Set();
      for (const rec of parsedMints) blockMintCms.add(rec.cmHex);
      for (let pi = 0; pi < publicBytes.length; pi++) {
        const rawPt = publicBytes[pi];
        const anyTx = parsePublicTxAny(rawPt);
        const txid = anyTx.txid;
        const txidHex = anyTx.txidHex;
        if (toHex(anyTx.genesisHash) !== simMeta.genesis_hash.toLowerCase()) {
          throw new LecError("E-1103", `GENESIS_MISMATCH: branch block ${i} public tx ${pi} genesis_hash does not match this chain`);
        }
        if (parsedPublic.some((p) => p.txidHex === txidHex)) {
          throw new LecError("E-1104", `DUPLICATE_TXID: public tx ${txidHex} appears twice in branch block ${i}`, { httpStatus: 409 });
        }
        if (simMinedPublicTxids.has(txidHex)) {
          throw new LecError("E-1104", `DUPLICATE_TXID: public tx ${txidHex} already mined on the surviving chain`, { httpStatus: 409 });
        }
        if (anyTx.family !== "lect1") {
          const tok = anyTx.family === "lectk1" ? anyTx.lectk1 : anyTx.lecamm1;
          if (toHex(tok.chainIdHash) !== toHex(chainIdHashOf(simMeta.chain_id))) {
            throw new LecError("E-1103", "CHAIN_ID_MISMATCH: branch token tx chain_id_hash does not match this chain");
          }
          if (anyTx.family === "lecamm1") {
            if (anyTx.expiryHeight < BigInt(i)) {
              throw new LecError("E-1103", `LECAMM_EXPIRED: branch block ${i} AMM tx deadline ${anyTx.expiryHeight.toString()} expired`);
            }
          } else if (anyTx.expiryHeight !== 0n && BigInt(i) > anyTx.expiryHeight) {
            throw new LecError("E-1103", `LECTK1_EXPIRED: branch block ${i} token tx expired at height ${anyTx.expiryHeight.toString()}`);
          }
          if (tok.nonce !== 0n) {
            const nonceKey = `${toHex(tok.signerPkh)}:${tok.nonce.toString()}`;
            const bound = simTokenNonces.get(nonceKey);
            if (bound !== void 0 && bound !== txidHex) {
              throw new LecError("E-1104", `DUPLICATE_NONCE: branch block ${i} reuses a mined (signer, nonce) pair`, { httpStatus: 409 });
            }
          }
          const dryCtx = {
            height: i,
            nowSec: now,
            operatorPubkeyHex: expectedFaucet ? expectedFaucet.toLowerCase() : null,
            txidHex
          };
          if (anyTx.family === "lectk1") applyLectK1Op(simLedger, anyTx.lectk1, dryCtx);
          else applyLecAmm1Op(simLedger, anyTx.lecamm1, dryCtx);
          if (tok.nonce !== 0n) simTokenNonces.set(`${toHex(tok.signerPkh)}:${tok.nonce.toString()}`, txidHex);
          blockTokenTxCount++;
          parsedPublic.push({ tx: null, raw: rawPt, txid, txidHex });
          continue;
        }
        const tx = anyTx.lect1;
        if (tx.expiryHeight !== 0n && BigInt(i) > tx.expiryHeight) {
          throw new LecError(
            "E-1103",
            `LECT1_EXPIRED: branch block ${i} public tx ${txidHex} expired at height ${tx.expiryHeight.toString()}`
          );
        }
        if (tx.kind === LECT1_KIND_MINT) {
          if (!faucetEnabledHere) {
            throw new LecError("E-1103", `FAUCET_DISABLED: branch block ${i} carries a mint tx but the testnet faucet is disabled`);
          }
          if (!expectedFaucet) {
            throw new LecError(
              "E-1103",
              `FAUCET_OPERATOR_KEY_UNCONFIGURED: branch block ${i} mint cannot be validated without the pinned faucet operator pubkey`
            );
          }
          if (toHex(tx.faucetPk) !== expectedFaucet.toLowerCase()) {
            throw new LecError("E-1103", `MINT_OPERATOR_MISMATCH: branch block ${i} faucet_pk does not match the pinned operator key`);
          }
          const nonceKey = (tx.mintNonce ?? 0n).toString();
          const burned = simMintNonces.get(nonceKey);
          if (burned !== void 0 && burned !== txidHex) {
            throw new LecError(
              "E-1104",
              `DUPLICATE_MINT: mint_nonce ${nonceKey} already bound to another mint tx`,
              { httpStatus: 409 }
            );
          }
          simMintNonces.set(nonceKey, txidHex);
          for (let vout = 0; vout < tx.outputs.length; vout++) {
            const o = tx.outputs[vout];
            if (o.valueLem > BigInt(Number.MAX_SAFE_INTEGER)) {
              throw new LecError("E-1106", "VALUE_OVERFLOW: output exceeds safe integer");
            }
            simPublicUtxos.set(outpointKey(txidHex, vout), { txid, vout, valueLem: o.valueLem, accountId: o.accountId });
          }
        } else {
          let inSum = 0n;
          let outSum = 0n;
          const lockLem = tx.kind === LECT1_KIND_SHIELD ? tx.shieldValueLem ?? 0n : 0n;
          const spendKeys = [];
          for (const inp of tx.inputs) {
            const key = outpointKey(toHex(inp.prevTxid), inp.prevVout);
            const utxo = simPublicUtxos.get(key);
            if (!utxo) {
              if (simSpentPublicKeys.has(key)) {
                throw new LecError("E-1104", `NULLIFIER_SPENT: outpoint ${key} already spent`, { httpStatus: 409 });
              }
              throw new LecError("E-1104", `UNKNOWN_OUTPOINT: ${key} is not in the public UTXO set`, { httpStatus: 409 });
            }
            if (toHex(utxo.accountId).toLowerCase() !== toHex(publicAccountId(inp.spenderPk))) {
              throw new LecError(
                "E-1103",
                `INPUT_OWNER_MISMATCH: spender_pk of input ${key} does not own that UTXO`,
                { httpStatus: 422 }
              );
            }
            if (spendKeys.includes(key)) {
              throw new LecError("E-1104", `NULLIFIER_SPENT: duplicate outpoint ${key} inside one public tx`, { httpStatus: 409 });
            }
            spendKeys.push(key);
            inSum += utxo.valueLem;
          }
          for (const o of tx.outputs) outSum += o.valueLem;
          if (inSum !== outSum + lockLem) {
            throw new LecError(
              "E-1103",
              tx.kind === LECT1_KIND_SHIELD ? `VALUE_CONSERVATION: \u03A3in ${inSum.toString()} != \u03A3out ${outSum.toString()} + shield ${lockLem.toString()} + fee 0 (fee must be 0 in testnet v1)` : `VALUE_CONSERVATION: \u03A3in ${inSum.toString()} != \u03A3out ${outSum.toString()} (fee must be 0 in testnet v1)`
            );
          }
          if (inSum > MAX_SUPPLY_LEM) {
            throw new LecError("E-1106", "VALUE_OVERFLOW: amount exceeds MAX_SUPPLY");
          }
          for (const key of spendKeys) {
            simPublicUtxos.delete(key);
            simSpentPublicKeys.add(key);
          }
          for (let vout = 0; vout < tx.outputs.length; vout++) {
            const o = tx.outputs[vout];
            if (o.valueLem > BigInt(Number.MAX_SAFE_INTEGER)) {
              throw new LecError("E-1106", "VALUE_OVERFLOW: output exceeds safe integer");
            }
            simPublicUtxos.set(outpointKey(txidHex, vout), { txid, vout, valueLem: o.valueLem, accountId: o.accountId });
          }
          if (tx.kind === LECT1_KIND_SHIELD) {
            const cm = tx.cmOut;
            const cmHex = toHex(cm);
            if (blockShieldCms.has(cmHex) || blockBundleCms.has(cmHex) || blockMintCms.has(cmHex)) {
              throw new LecError("E-1104", `DUPLICATE_CM: branch block ${i} shield cm ${cmHex.slice(0, 16)}\u2026 collides with another leaf in the same block`, { httpStatus: 409 });
            }
            blockShieldCms.add(cmHex);
            if (simLeafCms.has(cmHex) || simShieldedMintCms.has(cmHex)) {
              throw new LecError("E-1104", `DUPLICATE_CM: branch block ${i} shield cm ${cmHex.slice(0, 16)}\u2026 already exists on the surviving chain`, { httpStatus: 409 });
            }
            parsedShieldTxsLocal.push({ tx, txid, txidHex, cmHex, cmFr: le32ToFrCanonical(cm), valueLem: lockLem });
          }
        }
        parsedPublic.push({ tx, raw: rawPt, txid, txidHex });
      }
      for (const p of parsedPublic) simMinedPublicTxids.add(p.txidHex);
      let simShieldLeafCount = 0;
      let simShieldRootHex = null;
      const simShieldNfHex = [];
      if (shieldedItems.length > 0 || parsedMints.length > 0 || parsedShieldTxsLocal.length > 0) {
        const simLeaves = [];
        const simAddedNf = /* @__PURE__ */ new Set();
        for (const it of shieldedItems) {
          for (const a of it.sb.actions) {
            simLeaves.push(a.cmOutFr);
            if (!a.isDummy) {
              const hex = toHex(a.nf);
              if (simAddedNf.has(hex)) {
                throw new LecError("E-1104", `NULLIFIER_SPENT: duplicate shielded nullifier inside branch block ${i}`);
              }
              simAddedNf.add(hex);
              simShieldedNf.add(hex);
              simShieldNfHex.push(hex);
            }
          }
        }
        for (const it of shieldedItems) for (const a of it.sb.actions) simLeafCms.add(toHex(a.cmOut));
        for (const rec of parsedMints) {
          simLeaves.push(rec.cmFr);
          simShieldedMintCms.add(rec.cmHex);
          simShieldedMintNonces.add(rec.nonce.toString());
          simLeafCms.add(rec.cmHex);
          simShieldedFaucetMinted += rec.valueLem;
        }
        for (const st2 of parsedShieldTxsLocal) {
          simLeaves.push(st2.cmFr);
          simLeafCms.add(st2.cmHex);
          simShieldedIn += st2.valueLem;
        }
        const simOut = appendNctLeaves(simNct, simLeaves);
        simNct = simOut.state;
        simShieldLeafCount = simLeaves.length;
        simShieldRootHex = nctRootHex(simNct);
        simAnchors.add(simShieldRootHex);
      }
      for (const it of shieldedItems) {
        if (it.v !== 2 || it.sb.unshieldAmountLem === 0n) continue;
        const payout = it.sb.unshieldAmountLem - it.sb.feeLem;
        simUnshieldedOut += it.sb.unshieldAmountLem;
        simUnshieldFeesBurned += it.sb.feeLem;
        const sbTxid = computeShieldedV2Txid(it.sb.raw);
        simPublicUtxos.set(outpointKey(toHex(sbTxid), 0), {
          txid: sbTxid,
          vout: 0,
          valueLem: payout,
          accountId: it.sb.recipientPkh32.slice(0, 20)
        });
      }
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
      const verifiedPending = pendingPool.filter((e) => !e.nfs.some((n) => forkNullifiers.has(n) || spentSuffix.has(n))).length + this.verifiedPublicPendingCount(forkHeight) + this.getPendingShieldedHex(now).length;
      assertEmptyBlockAllowed({
        bundleCount: parsed.length + parsedPublic.length + shieldedItems.length + parsedMints.length,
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
      nextMeta.note_root = canonicalNoteRoot(nextMeta.note_tree_size, nextMeta.note_root);
      nextMeta.nullifier_tree_size = simMeta.nullifier_tree_size + nullCount;
      nextMeta.nullifier_root = toHex(sha256(utf8Encode(`${simMeta.nullifier_root}:${actionWeight}`)));
      if ((shieldedItems.length > 0 || parsedMints.length > 0 || parsedShieldTxsLocal.length > 0) && simShieldRootHex !== null) {
        nextMeta.note_tree_size = nextMeta.note_tree_size + simShieldLeafCount;
        nextMeta.note_root = simShieldRootHex;
        if (simShieldNfHex.length > 0) {
          nextMeta.nullifier_root = toHex(
            sha256(utf8Encode(`${nextMeta.nullifier_root}:shield:${simShieldNfHex.join(",")}`))
          );
        }
      }
      let transparentNow = 0n;
      for (const u of simPublicUtxos.values()) transparentNow += u.valueLem;
      const poolNow = simShieldedFaucetMinted + simShieldedIn - simUnshieldedOut;
      const totalBurnedNow = simLedger.totalBurnedLem() + simUnshieldFeesBurned;
      if (simValuePoolsV3 || blockTokenTxCount > 0) {
        simValuePoolsV3 = true;
        const utxoRootNow = publicUtxoRoot([...simPublicUtxos.values()]);
        nextMeta.value_pools_v3 = true;
        nextMeta.value_pools_root = computeValuePoolsRootV3(
          utxoRootNow,
          transparentNow,
          poolNow,
          simShieldedIn,
          simUnshieldedOut,
          simLedger.ammLecReserveLem(),
          totalBurnedNow
        );
      } else if (simValuePoolsV2 || parsedShieldTxsLocal.length > 0 || parsedShieldedV2.some((sb) => sb.unshieldAmountLem > 0n)) {
        simValuePoolsV2 = true;
        const utxoRootNow = publicUtxoRoot([...simPublicUtxos.values()]);
        nextMeta.value_pools_v2 = true;
        nextMeta.value_pools_root = computeValuePoolsRootV2(
          utxoRootNow,
          transparentNow,
          poolNow,
          simShieldedIn,
          simUnshieldedOut
        );
      } else if (parsedPublic.length > 0 || simMeta.value_pools_root.toLowerCase() !== ZERO_NOTE_ROOT_HEX) {
        nextMeta.value_pools_root = publicUtxoRoot([...simPublicUtxos.values()]);
      }
      nextMeta.public_utxo_supply_lem = transparentNow.toString();
      nextMeta.shielded_pool_supply_lem = poolNow.toString();
      nextMeta.total_burned_lem = totalBurnedNow.toString();
      nextMeta.cumulative_work = cumulative;
      if (finalized && qc) {
        nextMeta.finalized_height = i;
        nextMeta.finalized_hash = hashHex;
        nextMeta.finalized_epoch = epoch;
      }
      for (const nf of seenNf) spentSuffix.add(nf);
      if (parsed.length > 0 || parsedPublic.length > 0 || shieldedItems.length > 0 || parsedMints.length > 0 || parsedShieldTxsLocal.length > 0) {
        streak = 0;
      } else streak += 1;
      simMeta = nextMeta;
      simTarget = h.target;
      simTimestamps.push(h.timestamp);
      plan.push({
        height: i,
        header: h,
        bytes: raw,
        hashHex,
        bundles,
        publicTxs: publicBytes,
        shieldedBundles: shieldedBytes,
        shieldedMints: mintBytes,
        bodyRoot: branchBodyRoots[i - 1],
        qc,
        transition
      });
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
    let requeuedShielded = 0;
    let requeuedMasp = 0;
    let shieldRequeued = 0;
    let shieldRequeueDropped = 0;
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
      const orphanPublicRows = queryAll(
        this.sql,
        `SELECT txid, kind, raw FROM public_txs WHERE height > ?1 ORDER BY height ASC, rowid ASC`,
        forkHeight
      );
      const publicUndoRows = queryAll(
        this.sql,
        `SELECT height, created_outpoints_blob, spent_outpoints_blob FROM public_undo WHERE height > ?1 ORDER BY height DESC`,
        forkHeight
      );
      for (const row of publicUndoRows) {
        for (const op of decodeOutpointKeysBlob(toBytes(row.spent_outpoints_blob))) {
          this.sql.exec(
            `UPDATE public_utxos SET spent_at = NULL, spent_txid = NULL WHERE txid = ?1 AND vout = ?2`,
            toBlob(op.txid),
            op.vout
          );
        }
        for (const op of decodeOutpointKeysBlob(toBytes(row.created_outpoints_blob))) {
          this.sql.exec(`DELETE FROM public_utxos WHERE txid = ?1 AND vout = ?2`, toBlob(op.txid), op.vout);
        }
      }
      this.sql.exec(`DELETE FROM public_undo WHERE height > ?1`, forkHeight);
      this.sql.exec(
        `UPDATE public_utxos SET spent_at = NULL, spent_txid = NULL WHERE spent_txid IN (SELECT txid FROM public_txs WHERE height > ?1)`,
        forkHeight
      );
      this.sql.exec(`DELETE FROM public_utxos WHERE height > ?1`, forkHeight);
      this.sql.exec(`DELETE FROM public_txs WHERE height > ?1`, forkHeight);
      this.sql.exec(`DELETE FROM shield_txs WHERE height > ?1`, forkHeight);
      this.sql.exec(`DELETE FROM unshield_txs WHERE height > ?1`, forkHeight);
      this.rollbackTokenLedger(forkHeight);
      this.sql.exec(`DELETE FROM finality_checkpoints WHERE height > ?1`, forkHeight);
      this.sql.exec(`DELETE FROM note_roots_seen WHERE height > ?1`, forkHeight);
      this.sql.exec(`DELETE FROM pending_public_inputs`);
      const survivingPending = queryAll(
        this.sql,
        `SELECT txid, payload, received_at, expiry_height, kind, mint_nonce FROM pending_public_txs ORDER BY received_at ASC`
      );
      for (const row of survivingPending) {
        const txidBlob = toBlob(toBytes(row.txid));
        let anySurv;
        try {
          anySurv = parsePublicTxAny(toBytes(row.payload));
        } catch {
          this.sql.exec(`DELETE FROM pending_public_txs WHERE txid = ?1`, txidBlob);
          continue;
        }
        if (anySurv.family !== "lect1") {
          if (anySurv.expiryHeight !== 0n && BigInt(forkHeight) > anySurv.expiryHeight) {
            this.sql.exec(`DELETE FROM pending_public_txs WHERE txid = ?1`, txidBlob);
            continue;
          }
          let validTok = true;
          const keysTok = [];
          for (const inp of anySurv.inputs) {
            const key = outpointKey(toHex(inp.prevTxid), inp.prevVout);
            const u = queryOne(
              this.sql,
              `SELECT spent_at FROM public_utxos WHERE txid = ?1 AND vout = ?2`,
              toBlob(inp.prevTxid),
              inp.prevVout
            );
            if (!u || u.spent_at !== null) {
              validTok = false;
              break;
            }
            keysTok.push(key);
          }
          if (!validTok) {
            this.sql.exec(`DELETE FROM pending_public_txs WHERE txid = ?1`, txidBlob);
            continue;
          }
          for (const key of keysTok) {
            this.sql.exec(
              `INSERT INTO pending_public_inputs (outpoint, txid, expires_at) VALUES (?1, ?2, ?3)
               ON CONFLICT(outpoint) DO UPDATE SET txid = excluded.txid, expires_at = excluded.expires_at`,
              key,
              txidBlob,
              now + 3600
            );
          }
          continue;
        }
        const t = anySurv.lect1;
        if (t.expiryHeight !== 0n && BigInt(forkHeight) > t.expiryHeight) {
          this.sql.exec(`DELETE FROM pending_public_txs WHERE txid = ?1`, txidBlob);
          continue;
        }
        if (t.kind === LECT1_KIND_SHIELD) {
          const cmHex = toHex(t.cmOut);
          if (simLeafCms.has(cmHex) || simShieldedMintCms.has(cmHex)) {
            this.sql.exec(`DELETE FROM pending_public_txs WHERE txid = ?1`, txidBlob);
            continue;
          }
        }
        let valid = true;
        const keys = [];
        for (const inp of t.inputs) {
          const key = outpointKey(toHex(inp.prevTxid), inp.prevVout);
          const u = queryOne(
            this.sql,
            `SELECT spent_at FROM public_utxos WHERE txid = ?1 AND vout = ?2`,
            toBlob(inp.prevTxid),
            inp.prevVout
          );
          if (!u || u.spent_at !== null) {
            valid = false;
            break;
          }
          keys.push(key);
        }
        if (!valid) {
          this.sql.exec(`DELETE FROM pending_public_txs WHERE txid = ?1`, txidBlob);
          continue;
        }
        for (const key of keys) {
          this.sql.exec(
            `INSERT INTO pending_public_inputs (outpoint, txid, expires_at) VALUES (?1, ?2, ?3)
             ON CONFLICT(outpoint) DO UPDATE SET txid = excluded.txid, expires_at = excluded.expires_at`,
            key,
            txidBlob,
            now + 3600
          );
        }
      }
      for (const row of orphanPublicRows) {
        const rawOrphan = toBytes(row.raw);
        let anyOrphan;
        try {
          anyOrphan = parsePublicTxAny(rawOrphan);
        } catch {
          continue;
        }
        if (anyOrphan.family !== "lect1") {
          if (this.requeueOrphanTokenTx(anyOrphan, forkHeight, now, expectedFaucet ? expectedFaucet.toLowerCase() : null)) {
            requeuedTxs += 1;
          }
          continue;
        }
        const t = anyOrphan.lect1;
        const txidBytes = toBytes(row.txid);
        const txidHex = toHex(txidBytes);
        if (queryOne(this.sql, `SELECT txid FROM public_txs WHERE txid = ?1`, toBlob(txidBytes))) continue;
        if (queryOne(this.sql, `SELECT txid FROM pending_public_txs WHERE txid = ?1`, toBlob(txidBytes))) continue;
        if (t.expiryHeight !== 0n && BigInt(forkHeight) > t.expiryHeight) continue;
        if (t.kind === LECT1_KIND_MINT) {
          const nonceKey = (t.mintNonce ?? 0n).toString();
          const burned = queryOne(
            this.sql,
            `SELECT txid FROM public_mints WHERE mint_nonce = ?1`,
            nonceKey
          );
          if (burned && toHex(toBytes(burned.txid)) !== txidHex) continue;
          const pendNonce = queryOne(
            this.sql,
            `SELECT txid FROM pending_public_txs WHERE mint_nonce = ?1`,
            nonceKey
          );
          if (pendNonce && toHex(toBytes(pendNonce.txid)) !== txidHex) continue;
          this.sql.exec(
            `INSERT INTO pending_public_txs (txid, kind, received_at, expiry_height, payload, verified, mint_nonce)
             VALUES (?1, 2, ?2, ?3, ?4, 1, ?5)`,
            toBlob(txidBytes),
            now,
            Number(t.expiryHeight),
            toBlob(toBytes(row.raw)),
            nonceKey
          );
          requeuedTxs += 1;
        } else {
          const isShieldTx = t.kind === LECT1_KIND_SHIELD;
          const lockLem = isShieldTx ? t.shieldValueLem ?? 0n : 0n;
          let ok = true;
          let dropReason = null;
          let inSum = 0n;
          const keys = [];
          for (const inp of t.inputs) {
            const key = outpointKey(toHex(inp.prevTxid), inp.prevVout);
            const u = queryOne(
              this.sql,
              `SELECT value_lem, spent_at FROM public_utxos WHERE txid = ?1 AND vout = ?2`,
              toBlob(inp.prevTxid),
              inp.prevVout
            );
            if (!u || u.spent_at !== null) {
              ok = false;
              dropReason = !u ? "input_unknown" : "input_spent_on_winning_branch";
              break;
            }
            const res = queryOne(
              this.sql,
              `SELECT txid, expires_at FROM pending_public_inputs WHERE outpoint = ?1`,
              key
            );
            if (res && Number(res.expires_at) > now && toHex(toBytes(res.txid)) !== txidHex) {
              ok = false;
              dropReason = "input_reserved_by_other_pending";
              break;
            }
            keys.push(key);
            inSum += BigInt(Number(u.value_lem));
          }
          let outSum = 0n;
          for (const o of t.outputs) outSum += o.valueLem;
          if (ok && inSum !== outSum + lockLem) {
            ok = false;
            dropReason = "value_conservation";
          }
          if (ok && isShieldTx) {
            const cm = t.cmOut;
            const cmHex = toHex(cm);
            if (simLeafCms.has(cmHex) || simShieldedMintCms.has(cmHex)) {
              ok = false;
              dropReason = "cm_in_winning_branch";
            } else {
              const cmRes = queryOne(
                this.sql,
                `SELECT ref FROM pending_cm WHERE cm = ?1`,
                toBlob(cm)
              );
              if (cmRes && String(cmRes.ref) !== `t:${txidHex}`) {
                ok = false;
                dropReason = "cm_reserved_by_other_pending";
              }
            }
          }
          if (!ok) {
            if (isShieldTx) {
              shieldRequeueDropped += 1;
              console.log(
                JSON.stringify({
                  event: "shield_requeue_dropped",
                  txid: txidHex,
                  reason: dropReason ?? "invalid"
                })
              );
            }
            continue;
          }
          this.sql.exec(
            `INSERT INTO pending_public_txs (txid, kind, received_at, expiry_height, payload, verified, mint_nonce)
             VALUES (?1, ?2, ?3, ?4, ?5, 1, NULL)`,
            toBlob(txidBytes),
            t.kind,
            now,
            Number(t.expiryHeight),
            toBlob(toBytes(row.raw))
          );
          for (const key of keys) {
            this.sql.exec(
              `INSERT INTO pending_public_inputs (outpoint, txid, expires_at) VALUES (?1, ?2, ?3)
               ON CONFLICT(outpoint) DO UPDATE SET txid = excluded.txid, expires_at = excluded.expires_at`,
              key,
              toBlob(txidBytes),
              now + 3600
            );
          }
          if (isShieldTx) {
            this.reservePendingCm(t.cmOut, "shield", `t:${txidHex}`, now);
            shieldRequeued += 1;
          }
          requeuedTxs += 1;
        }
      }
      this.sql.exec(`DELETE FROM epoch_finality WHERE checkpoint_height > ?1`, forkHeight);
      const orphanShieldedRows = queryAll(
        this.sql,
        `SELECT txid, raw FROM shielded_txs WHERE height > ?1 ORDER BY height ASC, rowid ASC`,
        forkHeight
      );
      for (const r of orphanShieldedRows) {
        const rawOrphanSb = toBytes(r.raw);
        const txidBlob = toBlob(toBytes(r.txid));
        const txidHex = toHex(toBytes(r.txid));
        if (hasShieldedV2Magic(rawOrphanSb)) {
          let sb2;
          try {
            sb2 = parseShieldedBundleV2(rawOrphanSb);
          } catch {
            continue;
          }
          const policy2 = checkShieldedV2Policy(sb2);
          if (!policy2.ok) continue;
          if (sb2.actions.some((a) => !simAnchors.has(toHex(a.anchor)))) continue;
          if (policy2.spendNullifiers.some((nf) => simShieldedNf.has(toHex(nf)))) {
            console.log(JSON.stringify({ event: "unshield_requeue_dropped", txid: txidHex, reason: "nullifier_spent_on_winning_branch" }));
            continue;
          }
          if (sb2.unshieldAmountLem > 0n) {
            if (simPublicUtxos.has(outpointKey(txidHex, 0)) || queryOne(this.sql, `SELECT txid FROM unshield_txs WHERE txid = ?1`, txidBlob)) {
              console.log(JSON.stringify({ event: "unshield_requeue_dropped", txid: txidHex, reason: "payout_in_winning_branch" }));
              continue;
            }
          }
          const alreadyPending2 = queryOne(
            this.sql,
            `SELECT txid FROM shielded_pending WHERE txid = ?1`,
            txidBlob
          );
          if (!alreadyPending2) {
            this.sql.exec(
              `INSERT INTO shielded_pending (txid, kind, fee_lem, raw, received_at, verified, bundle_version) VALUES (?1, ?2, ?3, ?4, ?5, 1, 2)`,
              txidBlob,
              sb2.kind,
              sb2.feeLem.toString(10),
              toBlob(rawOrphanSb),
              now
            );
            requeuedShielded += 1;
          }
          for (const nf of policy2.spendNullifiers) {
            const res = queryOne(
              this.sql,
              `SELECT txid, expires_at FROM pending_shielded_nullifiers WHERE nf = ?1`,
              toBlob(nf)
            );
            if (res && Number(res.expires_at) > now && toHex(toBytes(res.txid)) !== txidHex) continue;
            this.sql.exec(
              `INSERT INTO pending_shielded_nullifiers (nf, txid, expires_at) VALUES (?1, ?2, ?3)
               ON CONFLICT(nf) DO UPDATE SET txid = excluded.txid, expires_at = excluded.expires_at`,
              toBlob(nf),
              txidBlob,
              now + 3600
            );
          }
          for (const a of sb2.actions) {
            if (simLeafCms.has(toHex(a.cmOut)) || simShieldedMintCms.has(toHex(a.cmOut))) continue;
            this.reservePendingCm(a.cmOut, "shielded_tx", `stx:${txidHex}`, now);
          }
          this.dataWrites += 1 + policy2.spendNullifiers.length;
          continue;
        }
        let sb;
        try {
          sb = parseShieldedBundle(rawOrphanSb);
        } catch {
          continue;
        }
        const policy = checkShieldedPolicy(sb);
        if (!policy.ok) continue;
        if (sb.actions.some((a) => !simAnchors.has(toHex(a.anchor)))) continue;
        if (policy.spendNullifiers.some((nf) => simShieldedNf.has(toHex(nf)))) continue;
        const alreadyPending = queryOne(
          this.sql,
          `SELECT txid FROM shielded_pending WHERE txid = ?1`,
          txidBlob
        );
        if (!alreadyPending) {
          this.sql.exec(
            `INSERT INTO shielded_pending (txid, kind, fee_lem, raw, received_at, verified, bundle_version) VALUES (?1, ?2, ?3, ?4, ?5, 1, 1)`,
            txidBlob,
            sb.kind,
            sb.feeLem.toString(10),
            toBlob(rawOrphanSb),
            now
          );
          requeuedShielded += 1;
        }
        for (const nf of policy.spendNullifiers) {
          const res = queryOne(
            this.sql,
            `SELECT txid, expires_at FROM pending_shielded_nullifiers WHERE nf = ?1`,
            toBlob(nf)
          );
          if (res && Number(res.expires_at) > now && toHex(toBytes(res.txid)) !== txidHex) continue;
          this.sql.exec(
            `INSERT INTO pending_shielded_nullifiers (nf, txid, expires_at) VALUES (?1, ?2, ?3)
             ON CONFLICT(nf) DO UPDATE SET txid = excluded.txid, expires_at = excluded.expires_at`,
            toBlob(nf),
            txidBlob,
            now + 3600
          );
        }
        this.dataWrites += 1 + policy.spendNullifiers.length;
      }
      const orphanMintRows = queryAll(
        this.sql,
        `SELECT cm, value_lem, nonce, faucet_pk, record FROM shielded_minted
          WHERE height > ?1 ORDER BY height ASC, mint_index ASC`,
        forkHeight
      );
      for (const r of orphanMintRows) {
        const cmBlob = toBlob(toBytes(r.cm));
        const recBlob = toBlob(toBytes(r.record));
        const existsMinted = queryOne(
          this.sql,
          `SELECT cm FROM shielded_minted WHERE height <= ?1 AND (cm = ?2 OR nonce = ?3)`,
          forkHeight,
          cmBlob,
          String(r.nonce)
        );
        if (existsMinted) continue;
        this.sql.exec(
          `INSERT OR IGNORE INTO shielded_mints_pending (nonce, cm, value_lem, faucet_pk, record, received_at)
           VALUES (?1, ?2, ?3, ?4, ?5, ?6)`,
          String(r.nonce),
          cmBlob,
          Number(r.value_lem),
          toBlob(toBytes(r.faucet_pk)),
          recBlob,
          now
        );
        this.dataWrites += 1;
        requeuedShielded += 1;
      }
      this.sql.exec(`DELETE FROM shielded_minted WHERE height > ?1`, forkHeight);
      this.purgeExpiredPendingCm(now);
      rollbackShieldedState(this.sql, forkHeight);
      const orphanMaspRows = queryAll(
        this.sql,
        `SELECT txid_hex, raw FROM masp_txs WHERE height > ?1 ORDER BY height ASC, rowid ASC`,
        forkHeight
      );
      this.rollbackMaspState(forkHeight);
      forkMeta.public_utxo_supply_lem = this.publicUtxoSupplyLem().toString();
      forkMeta.faucet_minted_lem = this.faucetMintedLem().toString();
      forkMeta.shielded_pool_supply_lem = this.shieldedPoolSupplyLem().toString();
      forkMeta.total_burned_lem = this.totalBurnedLem().toString();
      this.replaceMeta(forkMeta);
      for (const r of orphanMaspRows) {
        const raw = toBytes(r.raw);
        if (raw.length === 0 || raw.length > MAX_MASP_ITEM_BYTES) continue;
        let item;
        try {
          item = this.parseMaspItem(raw, { atHeight: forkHeight + 1, now });
        } catch {
          continue;
        }
        if (item.txidHex !== String(r.txid_hex).toLowerCase()) continue;
        const { nfs, cms } = this.maspItemNullifiersAndCms(item);
        if (nfs.some((nf) => simShieldedNf.has(toHex(nf)))) continue;
        if (cms.some((cm) => simLeafCms.has(toHex(cm)) || simShieldedMintCms.has(toHex(cm)))) continue;
        if (queryOne(this.sql, `SELECT txid_hex FROM masp_pending WHERE txid_hex = ?1`, item.txidHex) || queryOne(this.sql, `SELECT txid_hex FROM masp_txs WHERE txid_hex = ?1`, item.txidHex)) {
          continue;
        }
        const pendingCount = Number(
          queryOne(this.sql, `SELECT COUNT(*) AS c FROM masp_pending WHERE verified = 1`)?.c ?? 0
        );
        if (pendingCount >= 256) break;
        this.sql.exec(
          `INSERT INTO masp_pending (txid_hex, kind, raw, received_at, verified) VALUES (?1, ?2, ?3, ?4, 1)`,
          item.txidHex,
          item.kind,
          toBlob(raw),
          now
        );
        for (const cm of cms) {
          this.sql.exec(
            `INSERT INTO masp_pending_cm (cm, ref, expires_at) VALUES (?1, ?2, ?3)
             ON CONFLICT(cm) DO UPDATE SET ref = excluded.ref, expires_at = excluded.expires_at`,
            toBlob(cm),
            `masp:${item.txidHex}`,
            now + 3600
          );
        }
        for (const nf of nfs) {
          this.sql.exec(
            `INSERT INTO pending_shielded_nullifiers (nf, txid, expires_at) VALUES (?1, ?2, ?3)
             ON CONFLICT(nf) DO UPDATE SET txid = excluded.txid, expires_at = excluded.expires_at`,
            toBlob(nf),
            toBlob(item.txidBytes),
            now + 3600
          );
        }
        requeuedMasp += 1;
        this.dataWrites += 1 + cms.length + nfs.length;
      }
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
        publicTxs: p.publicTxs.map((bytes) => ({ bytes, sigVerified: true })),
        shieldedBundles: p.shieldedBundles.map((bytes) => ({ bytes, proofVerified: true })),
        shieldedMints: p.shieldedMints.map((bytes) => ({ bytes, sigVerified: true })),
        bodyRoot: p.bodyRoot,
        faucetOperatorPubkey: opts.faucetOperatorPubkey ?? null,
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
    const spentShieldedPending = queryAll(
      this.sql,
      `SELECT DISTINCT txid FROM pending_shielded_nullifiers WHERE nf IN (SELECT nf FROM shielded_nullifiers)`
    );
    for (const r of spentShieldedPending) {
      const txidBlob = toBlob(toBytes(r.txid));
      this.sql.exec(`DELETE FROM shielded_pending WHERE txid = ?1`, txidBlob);
      this.sql.exec(`DELETE FROM pending_shielded_nullifiers WHERE txid = ?1`, txidBlob);
    }
    this.sql.exec(`DELETE FROM pending_shielded_nullifiers WHERE nf IN (SELECT nf FROM shielded_nullifiers)`);
    this.sql.exec(`DELETE FROM shielded_pending WHERE txid IN (SELECT txid FROM shielded_txs)`);
    const maspPendingAfter = queryAll(
      this.sql,
      `SELECT txid_hex, raw FROM masp_pending`
    );
    for (const r of maspPendingAfter) {
      const hex = String(r.txid_hex).toLowerCase();
      if (!isHexOfLength(hex, 32)) {
        this.sql.exec(`DELETE FROM masp_pending WHERE txid_hex = ?1`, r.txid_hex);
        continue;
      }
      if (queryOne(this.sql, `SELECT txid_hex FROM masp_txs WHERE txid_hex = ?1`, hex)) {
        this.evictPendingHolder(fromHex(hex));
        continue;
      }
      let nfs;
      let cms;
      try {
        const item = this.parseMaspItem(toBytes(r.raw), {
          atHeight: this.readMeta().tip_height + 1,
          now
        });
        const parsed = this.maspItemNullifiersAndCms(item);
        nfs = parsed.nfs;
        cms = parsed.cms;
      } catch {
        this.evictPendingHolder(fromHex(hex));
        continue;
      }
      const spent = nfs.some(
        (nf) => queryOne(this.sql, `SELECT nf FROM shielded_nullifiers WHERE nf = ?1`, toBlob(nf)) !== null
      );
      const leaf = cms.some((cm) => nctLeafExists(this.sql, cm));
      if (spent || leaf) this.evictPendingHolder(fromHex(hex));
    }
    requeuedTxs += requeuedShielded;
    requeuedTxs += requeuedMasp;
    const after = this.readMeta();
    const afterBodyRoot = this.blockBodyRootHex(after.tip_height);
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
      reason: null,
      bodyRoot: afterBodyRoot,
      blockId: this.blockIdHexFor(after.tip_hash.toLowerCase(), afterBodyRoot),
      shieldRequeued,
      shieldRequeueDropped
    };
  }
  // ─────────── Read views for the explorer: compact / header / value-pools ───────────
  getCompactPage(start, count) {
    const m = this.readMeta();
    const from = Math.max(0, Math.floor(start));
    const lim = Math.min(Math.max(1, Math.floor(count)), 64);
    const end = Math.min(m.tip_height, from + lim - 1);
    const shieldedByHeight = /* @__PURE__ */ new Map();
    if (end >= 1) {
      const sRows = queryAll(
        this.sql,
        `SELECT height, COUNT(*) AS c, COALESCE(SUM(kind), 0) AS s FROM shielded_txs
         WHERE height >= ?1 AND height <= ?2 GROUP BY height`,
        Math.max(1, from),
        end
      );
      for (const r of sRows) {
        shieldedByHeight.set(Number(r.height), { bundles: Number(r.c), leaves: Number(r.s) });
      }
    }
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
          shielded_bundle_count: 0,
          shielded_leaf_count: 0,
          shield_tx_count: 0,
          body_root: EMPTY_BODY_ROOT_HEX,
          block_id: this.blockIdHexFor(m.genesis_hash.toLowerCase(), EMPTY_BODY_ROOT_HEX),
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
      const publicRows = queryAll(
        this.sql,
        `SELECT txid, kind, raw FROM public_txs WHERE height = ?1 ORDER BY rowid ASC`,
        h
      );
      for (const pr of publicRows) {
        try {
          const raw = toBytes(pr.raw);
          const pt = parseLect1Tx(raw);
          txs.push({
            txid: toHex(toBytes(pr.txid)),
            wtxid: toHex(sha256(raw)),
            fee_lem: 0,
            action_slots: 0,
            actions: [],
            nullifiers: [],
            kind: "public",
            transparent: { vin_count: pt.inputs.length, vout_count: pt.outputs.length },
            public: {
              type: lect1KindName(pt.kind),
              in_count: pt.inputs.length,
              out_count: pt.outputs.length,
              inputs: pt.inputs.map((i) => ({ txid: toHex(i.prevTxid), vout: i.prevVout })),
              outputs: pt.outputs.map((o) => ({ value_lem: Number(o.valueLem), account_id: toHex(o.accountId) })),
              ...pt.kind === LECT1_KIND_SHIELD ? { shield_value_lem: Number(pt.shieldValueLem ?? 0n), cm_out: toHex(pt.cmOut) } : {}
            }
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
        shielded_bundle_count: shieldedByHeight.get(h)?.bundles ?? 0,
        shielded_leaf_count: (shieldedByHeight.get(h)?.leaves ?? 0) + (this.shieldCountAtHeight(h) ?? 0),
        shield_tx_count: this.shieldCountAtHeight(h) ?? 0,
        // Phase 8B Wave 4 — body commitment + body-committed block identifier.
        ...(() => {
          const bodyRoot = this.blockBodyRootHex(h);
          return { body_root: bodyRoot, block_id: this.blockIdHexFor(toHex(row.hash), bodyRoot) };
        })(),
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
        shielded_bundle_count: 0,
        shielded_leaf_count: 0,
        shielded_mint_count: 0,
        body_root: EMPTY_BODY_ROOT_HEX,
        block_id: this.blockIdHexFor(m.genesis_hash.toLowerCase(), EMPTY_BODY_ROOT_HEX),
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
    const shieldedRow = queryOne(
      this.sql,
      `SELECT COUNT(*) AS c, COALESCE(SUM(kind), 0) AS s FROM shielded_txs WHERE height = ?1`,
      height
    );
    const mintRow = queryOne(
      this.sql,
      `SELECT COUNT(*) AS c FROM shielded_minted WHERE height = ?1`,
      height
    );
    const shieldTxCountHere = this.shieldCountAtHeight(height);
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
      shielded_bundle_count: Number(shieldedRow?.c ?? 0),
      shielded_leaf_count: Number(shieldedRow?.s ?? 0) + shieldTxCountHere,
      shield_tx_count: shieldTxCountHere,
      shielded_mint_count: Number(mintRow?.c ?? 0),
      ...(() => {
        const bodyRoot = this.blockBodyRootHex(height);
        return { body_root: bodyRoot, block_id: this.blockIdHexFor(toHex(row.hash), bodyRoot) };
      })(),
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
    const publicTxCount = Number(queryOne(this.sql, `SELECT COUNT(*) AS c FROM public_txs`)?.c ?? 0);
    const ts = this.turnstileView();
    const shieldTxCount = this.shieldTxCount();
    return {
      snapshot: { height: m.tip_height, hash: m.tip_hash, tree_size: m.note_tree_size, checkpoint_epoch: m.finalized_epoch, provenance: "state" },
      transparent_supply: vp.transparent_supply,
      shielded_pool_supply: vp.shielded_pool_supply,
      lockbox_supply: vp.lockbox_supply,
      total_supply: vp.total_supply,
      cumulative_issuance: vp.cumulative_issuance,
      cumulative_fees: vp.cumulative_fees,
      // The four fields above are a height-schedule PROJECTION — never a ledger.
      projection_note: "transparent_supply/shielded_pool_supply/lockbox_supply/cumulative_issuance are a height-schedule projection, not a UTXO ledger",
      // Phase 8 Wave 2A — real on-chain sums (the fields above stay the schedule projection).
      public_utxo_supply_lem: Number(this.publicUtxoSupplyLem()),
      testnet_faucet_minted_lem: Number(m.faucet_minted_lem ?? "0"),
      // Phase 8B Wave 7C-3 — real shielded-faucet mint supply.
      shielded_pool_supply_lem: this.shieldedPoolSupplyLem().toString(),
      shielded_mint_count: this.shieldedMintCount(),
      // Phase 9 Wave 2A — honest Turnstile fields (real tables only).
      shield_tx_count: shieldTxCount,
      public_to_shielded_count: shieldTxCount,
      shielded_faucet_minted_lem: ts.shielded_faucet_minted_lem.toString(),
      total_shielded_in_lem: ts.total_shielded_in_lem.toString(),
      total_unshielded_out_lem: ts.total_unshielded_out_lem.toString(),
      shielded_pool_balance_lem: ts.shielded_pool_balance_lem.toString(),
      tracked_issuance_lem: ts.tracked_issuance_lem.toString(),
      public_plus_shielded_lem: ts.public_plus_shielded_lem.toString(),
      turnstile_ok: ts.turnstile_ok,
      turnstile_violation: ts.turnstile_violation,
      turnstile_root_v1: ts.turnstile_root_v1,
      value_pools_v2_active: m.value_pools_v2 === true,
      value_pools_root_v2: this.valuePoolsRootV2Hex(),
      value_pools_v3_active: m.value_pools_v3 === true,
      value_pools_root_v3: m.value_pools_v3 === true ? this.valuePoolsRootV3Hex() : null,
      amm_lec_reserve_lem: this.ammLecReserveLem().toString(),
      total_burned_lem: this.totalBurnedLem().toString(),
      // Phase 9B Wave 2B — circuit v2 Unshield (z→t) counters.
      unshield_tx_count: this.unshieldTxCount(),
      unshield_pending_count: this.unshieldPendingCount(),
      unshield_fee_burned_lem: this.unshieldFeesBurnedLem().toString(),
      asset_count: Number(queryOne(this.sql, `SELECT COUNT(*) AS c FROM assets`)?.c ?? 0),
      pool_count: Number(queryOne(this.sql, `SELECT COUNT(*) AS c FROM amm_pools`)?.c ?? 0),
      public_tx_count: publicTxCount,
      public_utxo_count: this.publicUtxoEntries().length,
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
  /**
   * Phase 8 Wave 2A — per-height finality (fixes Jack #678 J-3).
   *
   *  - structural QC checks (phase, 5/7 bitmap, validator-set root) +
   *    `qc.height === checkpoint.height` and `qc.epoch === floor(height / EPOCH_BLOCKS)`;
   *  - real Ed25519 signature verification happens asynchronously BEFORE this call
   *    (DO `/internal/finalize` handler → `verifyFinalityQc`);
   *  - sticky finalized: a conflicting hash at any height `≤ finalized_height` throws
   *    `FINALITY_EQUIVOCATION`; a height below `finalized_height` throws `FINALITY_REGRESSION`;
   *  - the checkpoint must exist on the canonical chain (hash match at that height);
   *  - per-height `finality_checkpoints` row is inserted and `epoch_finality` is upserted
   *    to the highest checkpoint in that epoch, so finality advances inside an epoch;
   *  - `roots` are computed from `stateAt(checkpoint.height)`, never the current meta,
   *    and a supplied `qc.roots` must match them exactly (it is signed inside the
   *    QC digest under `LEC_QC_V2` when present — `verifyFinalityQc`).
   */
  finalizeEpoch(epoch, qc, checkpoint, nowSec) {
    const now = nowSec ?? this.nowSec();
    const meta = this.readMeta();
    const check = validateQcForMeta(qc, meta);
    if (!check.ok) throw new LecError("E-1103", `QC_INVALID: ${check.reason} (${check.count}/${check.required})`);
    if (!Number.isSafeInteger(epoch) || epoch < 0) throw new LecError("E-1103", "epoch must be a non-negative integer");
    if (qc.epoch !== epoch) throw new LecError("E-1103", "QC_INVALID: qc.epoch mismatch");
    if (!Number.isSafeInteger(checkpoint.height) || checkpoint.height < 0) {
      throw new LecError("E-1103", "QC_INVALID: checkpoint.height must be a non-negative integer");
    }
    if (!isHexOfLength(checkpoint.hash, 32)) throw new LecError("E-1103", "QC_INVALID: checkpoint.hash must be 32-byte hex");
    const checkpointHash = checkpoint.hash.toLowerCase();
    if (qc.checkpoint_hash.toLowerCase() !== checkpointHash) {
      throw new LecError("E-1103", "QC_INVALID: qc checkpoint_hash mismatch");
    }
    if (qc.height !== checkpoint.height) {
      throw new LecError("E-1103", `QC_INVALID: qc.height ${qc.height} != checkpoint.height ${checkpoint.height}`);
    }
    if (epoch !== Math.floor(checkpoint.height / EPOCH_BLOCKS)) {
      throw new LecError(
        "E-1103",
        `QC_INVALID: epoch ${epoch} != floor(${checkpoint.height}/${EPOCH_BLOCKS})`
      );
    }
    if (qc.roots !== void 0 && qc.roots !== null && (typeof qc.roots !== "string" || !isHexOfLength(qc.roots, 32))) {
      throw new LecError("E-1103", "QC_INVALID: qc.roots must be 32-byte hex");
    }
    if (checkpoint.height > meta.tip_height) {
      throw new LecError(
        "E-1105",
        `STALE_ANCHOR_OR_BAD_PARENT: checkpoint height ${checkpoint.height} is above local tip ${meta.tip_height}`
      );
    }
    const st = this.stateAt(checkpoint.height, meta);
    const rootsHex = toHex(sha256(utf8Encode(`${st.note_root}:${st.nullifier_root}`)));
    if (qc.roots !== void 0 && qc.roots !== null && qc.roots.toLowerCase() !== rootsHex) {
      throw new LecError(
        "E-1103",
        `QC_ROOTS_MISMATCH: qc.roots ${String(qc.roots).slice(0, 16)}\u2026 != stateAt(${checkpoint.height}) roots ${rootsHex.slice(0, 16)}\u2026`
      );
    }
    return this.ctx.storage.transactionSync(() => {
      if (meta.finalized_height > 0 && checkpoint.height < meta.finalized_height) {
        const conflicting = checkpointHash !== meta.finalized_hash.toLowerCase();
        throw new LecError(
          "E-1105",
          `FINALITY_REGRESSION: checkpoint ${checkpoint.height} is below finalized height ${meta.finalized_height}${conflicting ? " (conflicting hash rejected)" : ""}`
        );
      }
      if (meta.finalized_height > 0 && checkpoint.height === meta.finalized_height && checkpointHash !== meta.finalized_hash.toLowerCase()) {
        throw new LecError(
          "E-1103",
          `FINALITY_EQUIVOCATION: height ${checkpoint.height} is already finalized as ${meta.finalized_hash.slice(0, 16)}\u2026 \u2014 conflicting hash ${checkpointHash.slice(0, 16)}\u2026 rejected`
        );
      }
      const cpSame = queryOne(
        this.sql,
        `SELECT hash FROM finality_checkpoints WHERE height = ?1`,
        checkpoint.height
      );
      if (cpSame && toHex(toBytes(cpSame.hash)) !== checkpointHash) {
        throw new LecError(
          "E-1103",
          `FINALITY_EQUIVOCATION: checkpoint height ${checkpoint.height} already recorded with a different hash`
        );
      }
      if (checkpoint.height < meta.finalized_height) {
        throw new LecError(
          "E-1105",
          `FINALITY_REGRESSION: checkpoint ${checkpoint.height} is below finalized height ${meta.finalized_height}`
        );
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
      this.sql.exec(
        `INSERT INTO finality_checkpoints (height, hash, epoch, qc_bitmap, qc_sig, qc_phase, roots, finalized_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8) ON CONFLICT(height) DO NOTHING`,
        checkpoint.height,
        toBlob(fromHex(checkpointHash)),
        epoch,
        toBlob(fromHex(qc.signer_bitmap)),
        toBlob(fromHex(qc.aggregate_sig || "00")),
        qc.phase,
        toBlob(fromHex(rootsHex)),
        now
      );
      const existingEpoch = queryOne(
        this.sql,
        `SELECT checkpoint_height, checkpoint_hash FROM epoch_finality WHERE epoch = ?1`,
        epoch
      );
      if (existingEpoch) {
        const eh = Number(existingEpoch.checkpoint_height);
        const ehash = toHex(toBytes(existingEpoch.checkpoint_hash));
        if (eh === checkpoint.height && ehash !== checkpointHash) {
          throw new LecError(
            "E-1103",
            `FINALITY_EQUIVOCATION: epoch ${epoch} checkpoint ${checkpoint.height} hash conflict`
          );
        }
        if (eh > checkpoint.height) {
          throw new LecError(
            "E-1103",
            `FINALITY_EQUIVOCATION: epoch ${epoch} already finalized at higher checkpoint ${eh} > ${checkpoint.height}`
          );
        }
        if (eh < checkpoint.height) {
          this.sql.exec(
            `UPDATE epoch_finality SET checkpoint_height = ?2, checkpoint_hash = ?3, roots = ?4, qc_bitmap = ?5, qc_sig = ?6, qc_phase = ?7, finalized_at = ?8 WHERE epoch = ?1`,
            epoch,
            checkpoint.height,
            toBlob(fromHex(checkpointHash)),
            toBlob(fromHex(rootsHex)),
            toBlob(fromHex(qc.signer_bitmap)),
            toBlob(fromHex(qc.aggregate_sig || "00")),
            qc.phase,
            now
          );
        }
      } else {
        this.sql.exec(
          `INSERT INTO epoch_finality (epoch, checkpoint_height, checkpoint_hash, roots, qc_bitmap, qc_sig, qc_phase, finalized_at)
           VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)`,
          epoch,
          checkpoint.height,
          toBlob(fromHex(checkpointHash)),
          toBlob(fromHex(rootsHex)),
          toBlob(fromHex(qc.signer_bitmap)),
          toBlob(fromHex(qc.aggregate_sig || "00")),
          qc.phase,
          now
        );
      }
      const next = { ...meta };
      if (checkpoint.height > meta.finalized_height) {
        next.finalized_height = checkpoint.height;
        next.finalized_hash = checkpointHash;
        next.finalized_epoch = epoch;
        this.writeMeta(next);
      } else if (checkpoint.height === meta.finalized_height) {
        next.finalized_hash = checkpointHash;
        next.finalized_epoch = epoch;
      }
      this.dataWrites += 2;
      return {
        ok: true,
        epoch,
        phase: qc.phase,
        height: checkpoint.height,
        finalized_height: Math.max(meta.finalized_height, checkpoint.height),
        roots: rootsHex
      };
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
    let conflict = null;
    const out = this.ctx.storage.transactionSync(() => {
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
          conflict = err;
          return null;
        }
        throw err;
      }
    });
    if (conflict) throw conflict;
    return out;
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
      if (request.method === "GET" && path === "/internal/shielded/params") {
        return jsonResponse({
          ...shieldedParamsStatic(),
          // Phase 9B Wave 2B — v2 metadata (`circuit_version_v2: 2`, `vk2_v2_sha256`,
          // `vk8_v2_sha256`, `unshield_v2_enabled: true`); every v1 field stays untouched.
          ...shieldedV2ParamsStatic(),
          ...this.getShieldedStateView(),
          shielded_faucet_enabled: isFaucetEnabled({
            TESTNET_FAUCET_ENABLED: this.env.TESTNET_FAUCET_ENABLED,
            CHAIN_ID: this.env.CHAIN_ID,
            NETWORK_ID: this.env.NETWORK_ID
          }),
          shielded_mint_domain: SHIELDED_MINT_DOMAIN,
          shielded_mint_record_bytes: SHIELDED_MINT_RECORD_BYTES,
          shielded_max_mints_per_block: SHIELDED_MAX_MINTS_PER_BLOCK,
          shielded_faucet_drip_lem: SHIELDED_FAUCET_DRIP_LEM.toString(),
          shielded_mint_label: SHIELDED_MINT_LABEL
        });
      }
      if (request.method === "GET" && path === "/internal/shielded/v3/params") {
        const m = this.readMeta();
        const h = m.shielded_only_height ?? 0;
        return jsonResponse({
          ...shieldedV3ParamsStatic(),
          ok: true,
          tip_height: m.tip_height,
          finalized_height: m.finalized_height,
          shielded_only_height: h,
          shielded_only_active: h > 0 && m.tip_height >= h,
          masp_v3_active: this.isMaspV3ActiveAt(m.tip_height + 1),
          masp_asset_count: this.maspAssetCount(),
          masp_asset_cap: MAX_MASP_ASSETS
        });
      }
      if (request.method === "GET" && path === "/internal/cutover") {
        return jsonResponse(this.getCutoverView());
      }
      if (request.method === "GET" && path === "/internal/shielded/leaves") {
        const fromRaw = Number(url.searchParams.get("from") ?? "0");
        const limitRaw = Number(url.searchParams.get("limit") ?? String(SHIELDED_LEAVES_DEFAULT_LIMIT));
        return jsonResponse(this.getNctLeavesPage(fromRaw, limitRaw));
      }
      if (request.method === "POST" && path === "/internal/faucet/shielded") {
        if (!isFaucetEnabled({
          TESTNET_FAUCET_ENABLED: this.env.TESTNET_FAUCET_ENABLED,
          CHAIN_ID: this.env.CHAIN_ID,
          NETWORK_ID: this.env.NETWORK_ID
        })) {
          throw new LecError("E-0404", "FAUCET_DISABLED: the testnet faucet is not enabled on this node");
        }
        const body = await request.json();
        return jsonResponse(
          this.reserveShieldedMint({
            cmHex: String(body.cm_hex ?? ""),
            faucetPkHex: String(body.faucet_pk_hex ?? ""),
            nowSec: body.nowSec
          }),
          200
        );
      }
      if (request.method === "POST" && path === "/internal/faucet/shielded/commit") {
        if (!isFaucetEnabled({
          TESTNET_FAUCET_ENABLED: this.env.TESTNET_FAUCET_ENABLED,
          CHAIN_ID: this.env.CHAIN_ID,
          NETWORK_ID: this.env.NETWORK_ID
        })) {
          throw new LecError("E-0404", "FAUCET_DISABLED: the testnet faucet is not enabled on this node");
        }
        const body = await request.json();
        return jsonResponse(
          this.commitShieldedMint({
            nonce: String(body.nonce ?? ""),
            recordHex: String(body.record_hex ?? "")
          }),
          200
        );
      }
      if (request.method === "GET" && path === "/internal/shielded/status") {
        return jsonResponse(this.getShieldedStatusView());
      }
      if (request.method === "POST" && path === "/internal/shielded/anchor-check") {
        const body = await request.json();
        const anchors = Array.isArray(body.anchors) ? body.anchors.map((a) => String(a)) : [];
        return jsonResponse(this.checkShieldedAnchors(anchors));
      }
      if (request.method === "POST" && path === "/internal/submit-shielded") {
        const body = await request.json();
        if (typeof body.bytes_hex !== "string") {
          throw new LecError("E-1103", "bytes_hex required");
        }
        const res = this.submitShieldedBundle(fromHex(body.bytes_hex), {
          verified: body.verified === true,
          nowSec: body.nowSec
        });
        return jsonResponse(res, 202);
      }
      if (request.method === "POST" && path === "/internal/shield-v2-precheck") {
        const body = await request.json();
        if (typeof body.bytes_hex !== "string") {
          throw new LecError("E-1103", "bytes_hex required");
        }
        const res = this.precheckShieldedV2Bundle(fromHex(body.bytes_hex));
        return jsonResponse(res, 200);
      }
      if (request.method === "POST" && path === "/internal/masp/precheck") {
        const body = await request.json();
        if (typeof body.bytes_hex !== "string") {
          throw new LecError("E-1103", "bytes_hex required");
        }
        const res = this.precheckMaspItem(fromHex(body.bytes_hex));
        return jsonResponse(res, 200);
      }
      if (request.method === "POST" && path === "/internal/submit-masp") {
        const body = await request.json();
        if (typeof body.bytes_hex !== "string") {
          throw new LecError("E-1103", "bytes_hex required");
        }
        const res = this.submitMaspItem(fromHex(body.bytes_hex), {
          verified: body.verified === true,
          sigVerified: body.sig_verified === true,
          nowSec: body.nowSec
        });
        return jsonResponse(res, 202);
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
      if (request.method === "GET" && path === "/internal/masp/assets") {
        return jsonResponse(this.listMaspAssets());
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
        if (typeof c.body_root !== "string" || !/^[0-9a-f]{64}$/i.test(c.body_root)) {
          throw new LecError("E-1103", "BODY_ROOT_REQUIRED: candidate.body_root must be 32-byte hex");
        }
        const rawPublic = c.public_txs ?? [];
        if (!Array.isArray(rawPublic) || rawPublic.length > PUBLIC_BLOCK_MAX_TXS) {
          throw new LecError("E-1112", `block carries ${Array.isArray(rawPublic) ? rawPublic.length : "invalid"} public txs > ${PUBLIC_BLOCK_MAX_TXS}`);
        }
        const publicTxs = [];
        for (let i = 0; i < rawPublic.length; i++) {
          const pi = rawPublic[i];
          if (typeof pi.bytes_hex !== "string") throw new LecError("E-1103", `LECT1_INVALID: public_txs[${i}].bytes_hex required`);
          let rawTx;
          try {
            rawTx = fromHex(pi.bytes_hex);
          } catch {
            throw new LecError("E-1103", `LECT1_INVALID: public_txs[${i}].bytes_hex is not valid hex`);
          }
          const anyTx = parsePublicTxAny(rawTx);
          const sig = await verifyPublicTxAny(anyTx);
          if (!sig.ok) {
            throw new LecError("E-1103", `PROOF_INVALID: public tx ${i} ${sig.reason ?? "Ed25519 signature invalid"}`);
          }
          publicTxs.push({ bytes: rawTx, sigVerified: true });
        }
        let faucetOperatorPubkey = null;
        try {
          faucetOperatorPubkey = await resolveFaucetOperatorPubkey(this.env);
        } catch (err) {
          if (err instanceof LecError) throw err;
          throw new LecError("E-1103", `FAUCET_OPERATOR_KEY_INVALID: ${err instanceof Error ? err.message : String(err)}`);
        }
        const rawShieldedIn = c.shielded_bundles ?? [];
        if (!Array.isArray(rawShieldedIn) || rawShieldedIn.length > SHIELDED_MAX_BUNDLES_PER_BLOCK) {
          throw new LecError(
            "E-1112",
            `block carries ${Array.isArray(rawShieldedIn) ? rawShieldedIn.length : "invalid"} shielded bundles > ${SHIELDED_MAX_BUNDLES_PER_BLOCK}`
          );
        }
        const shieldedBundles = rawShieldedIn.map((s, i) => {
          if (typeof s?.bytes_hex !== "string") {
            throw new LecError("E-1103", `SHIELDED_INVALID: shielded_bundles[${i}].bytes_hex required`);
          }
          let rawSb;
          try {
            rawSb = fromHex(s.bytes_hex);
          } catch {
            throw new LecError("E-1103", `SHIELDED_INVALID: shielded_bundles[${i}].bytes_hex is not valid hex`);
          }
          if (hasShieldedV2Magic(rawSb)) {
            parseShieldedBundleV2(rawSb);
          } else {
            parseShieldedBundle(rawSb);
          }
          const sbTxidBlob = toBlob(
            hasShieldedV2Magic(rawSb) ? computeShieldedV2Txid(rawSb) : computeShieldedTxid(rawSb)
          );
          const verifiedAtEdge = queryOne(
            this.sql,
            `SELECT txid FROM shielded_pending WHERE txid = ?1 AND verified = 1`,
            sbTxidBlob
          );
          const alreadyMined = verifiedAtEdge ? null : queryOne(this.sql, `SELECT txid FROM shielded_txs WHERE txid = ?1`, sbTxidBlob);
          if (!verifiedAtEdge && !alreadyMined) {
            throw new LecError(
              "E-1103",
              `SHIELDED_NOT_VERIFIED: shielded bundle ${i} never passed the edge Groth16 gate (not in shielded_pending)`
            );
          }
          return { bytes: rawSb, proofVerified: true };
        });
        const rawMintsIn = c.shielded_mints ?? [];
        if (!Array.isArray(rawMintsIn) || rawMintsIn.length > SHIELDED_MAX_MINTS_WIRE) {
          throw new LecError(
            "E-1112",
            `block carries ${Array.isArray(rawMintsIn) ? rawMintsIn.length : "invalid"} shielded mints > ${SHIELDED_MAX_MINTS_WIRE}`
          );
        }
        const shieldedMints = [];
        if (rawMintsIn.length > 0) {
          const faucetEnabledHere = isFaucetEnabled({
            TESTNET_FAUCET_ENABLED: this.env.TESTNET_FAUCET_ENABLED,
            CHAIN_ID: this.env.CHAIN_ID,
            NETWORK_ID: this.env.NETWORK_ID
          });
          if (!faucetEnabledHere) {
            throw new LecError("E-1103", "FAUCET_DISABLED: shielded mint in block but the testnet faucet is disabled");
          }
          let opPk = null;
          try {
            opPk = await resolveFaucetOperatorPubkey(this.env);
          } catch (err) {
            if (err instanceof LecError) throw err;
            throw new LecError("E-1103", `FAUCET_OPERATOR_KEY_INVALID: ${err instanceof Error ? err.message : String(err)}`);
          }
          if (!opPk) {
            throw new LecError(
              "E-1103",
              "FAUCET_OPERATOR_KEY_UNCONFIGURED: cannot validate a shielded mint without the pinned faucet operator pubkey"
            );
          }
          const chainNow = this.readMeta();
          for (let i = 0; i < rawMintsIn.length; i++) {
            const mi = rawMintsIn[i];
            if (typeof mi?.bytes_hex !== "string") {
              throw new LecError("E-1103", `SHIELDED_MINT_INVALID: shielded_mints[${i}].bytes_hex required`);
            }
            let rawMint;
            try {
              rawMint = fromHex(mi.bytes_hex);
            } catch {
              throw new LecError("E-1103", `SHIELDED_MINT_INVALID: shielded_mints[${i}].bytes_hex is not valid hex`);
            }
            const rec = parseShieldedMintRecord(rawMint);
            const v = await verifyShieldedMintRecord(rec, {
              chainId: chainNow.chain_id,
              networkId: chainNow.network_id,
              genesisHashHex: chainNow.genesis_hash,
              faucetOperatorPubkeyHex: opPk
            });
            if (!v.ok) {
              throw new LecError("E-1103", `MINT_SIG_INVALID: shielded mint ${i} ${v.reason}`);
            }
            shieldedMints.push({ bytes: rawMint, sigVerified: true });
          }
        }
        if (c.qc && !c.transition) {
          const metaNow = this.readMeta();
          let pks;
          try {
            pks = await resolveValidatorPubkeys(this.env);
          } catch (err) {
            if (err instanceof LecError) throw err;
            throw new LecError("E-1103", `QC_INVALID: ${err instanceof Error ? err.message : String(err)}`);
          }
          const verifiedQc = await verifyFinalityQc(c.qc, {
            chainId: metaNow.chain_id,
            networkId: metaNow.network_id,
            genesisHash: metaNow.genesis_hash,
            validatorSetRoot: metaNow.validator_set_root,
            validatorPubkeys: pks
          });
          if (!verifiedQc.ok) {
            throw new LecError("E-1103", `QC_INVALID: ${verifiedQc.reason ?? "quorum not met"} (${verifiedQc.count}/${verifiedQc.required})`);
          }
        }
        for (let i = 0; i < (c.masp_items ?? []).length; i++) {
          const mi = c.masp_items[i];
          if (typeof mi?.bytes_hex !== "string") continue;
          let rawItem;
          try {
            rawItem = fromHex(mi.bytes_hex);
          } catch {
            continue;
          }
          if (!hasLecma1Magic(rawItem)) continue;
          const lm = parseLecma1(rawItem);
          let signerPk;
          if (lm.op === LECMA1_OP_CREATE_ASSET) {
            signerPk = lm.body.creatorOtPk;
          } else {
            const assetIdHex = toHex(lm.body.assetId);
            const asset = this.maspAssetRow(assetIdHex);
            if (!asset) {
              throw new LecError("E-1103", `UNKNOWN_MASP_ASSET: masp_items[${i}] asset_id ${assetIdHex.slice(0, 16)}\u2026 is not registered`);
            }
            if (asset.mint_authority_pk === null) {
              throw new LecError("E-1122", "MINT_NOT_AUTHORIZED: mint authority has been renounced", { httpStatus: 403 });
            }
            signerPk = fromHex(asset.mint_authority_pk);
          }
          const sig = await verifyLecma1Signature(lm, signerPk);
          if (!sig.ok) {
            throw new LecError("E-1103", `PROOF_INVALID: LECMA1 masp_items[${i}] ${sig.reason ?? "authority signature invalid"}`);
          }
        }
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
            publicTxs,
            shieldedBundles,
            shieldedMints,
            maspItems: (() => {
              const raw = c.masp_items ?? [];
              if (!Array.isArray(raw) || raw.length > MAX_MASP_PROOFS_PER_BLOCK) {
                throw new LecError(
                  "E-1115",
                  `BLOCK_CPU_BUDGET: block carries ${Array.isArray(raw) ? raw.length : "invalid"} MASP v3 items > budget ${MAX_MASP_PROOFS_PER_BLOCK}`
                );
              }
              return raw.map((mi, idx) => {
                if (typeof mi?.bytes_hex !== "string") {
                  throw new LecError("E-1103", `MASP_V3_INVALID: masp_items[${idx}].bytes_hex required`);
                }
                const rawItem = fromHex(mi.bytes_hex);
                const expectedTxid = hasLecs3Magic(rawItem) ? toHex(computeLecs3Txid(rawItem)) : hasLecm3Magic(rawItem) ? toHex(computeLecm3Txid(rawItem)) : hasLecma1Magic(rawItem) ? toHex(parseLecma1(rawItem).txid) : null;
                const localVerified = expectedTxid !== null && (queryOne(this.sql, `SELECT txid_hex FROM masp_pending WHERE txid_hex = ?1 AND verified = 1`, expectedTxid) !== null || queryOne(this.sql, `SELECT txid_hex FROM masp_txs WHERE txid_hex = ?1`, expectedTxid) !== null);
                const proofVerified = mi.proof_verified === true || localVerified;
                if (!proofVerified) {
                  throw new LecError(
                    "E-1103",
                    `MASP_V3_NOT_VERIFIED: block masp item ${idx} never passed the edge gate-v3 wasm (not in masp_pending)`
                  );
                }
                return { bytes: rawItem, proofVerified: true, sigVerified: mi.sig_verified === true || localVerified };
              });
            })(),
            bodyRoot: c.body_root,
            faucetOperatorPubkey,
            qc: c.qc ?? null,
            transition: c.transition ?? null
          },
          body.nowSec
        );
        return jsonResponse(result, 202);
      }
      if (request.method === "POST" && path === "/internal/finalize") {
        const body = await request.json();
        if (body.side_blocks !== void 0 && body.side_blocks !== null && (!Array.isArray(body.side_blocks) || body.side_blocks.length > 0)) {
          throw new LecError("E-1103", "SIDE_BLOCKS_NOT_ALLOWED: side_blocks are not part of a finality QC");
        }
        if (!body.qc || typeof body.qc !== "object") throw new LecError("E-1103", "QC_INVALID: qc required");
        const qc = body.qc;
        const checkpoint = body.checkpoint ?? { height: qc.height, hash: qc.checkpoint_hash };
        const meta = this.readMeta();
        let pubkeys;
        try {
          pubkeys = await resolveValidatorPubkeys(this.env);
        } catch (err) {
          if (err instanceof LecError) throw err;
          throw new LecError("E-1103", `QC_INVALID: ${err instanceof Error ? err.message : String(err)}`);
        }
        const verified = await verifyFinalityQc(qc, {
          chainId: meta.chain_id,
          networkId: meta.network_id,
          genesisHash: meta.genesis_hash,
          validatorSetRoot: meta.validator_set_root,
          validatorPubkeys: pubkeys
        });
        if (!verified.ok) {
          throw new LecError("E-1103", `QC_INVALID: ${verified.reason ?? "quorum not met"} (${verified.count}/${verified.required})`);
        }
        const epoch = body.epoch ?? qc.epoch;
        return jsonResponse(this.finalizeEpoch(epoch, qc, checkpoint, body.nowSec));
      }
      if (request.method === "POST" && path === "/internal/note-bundle") {
        const body = await request.json();
        return jsonResponse(this.putNoteBundle(body.epoch, fromHex(body.data_hex)), 201);
      }
      if (request.method === "POST" && path === "/internal/sync") {
        const body = await request.json();
        if (!Array.isArray(body.branch)) throw new LecError("E-1103", "branch required");
        for (let bi = 0; bi < body.branch.length; bi++) {
          const item = body.branch[bi];
          const pts = item?.public_txs ?? [];
          if (!Array.isArray(pts) || pts.length > PUBLIC_BLOCK_MAX_TXS) {
            throw new LecError(
              "E-1112",
              `SYNC_BRANCH: branch block ${bi + 1} carries ${Array.isArray(pts) ? pts.length : "invalid"} public txs > ${PUBLIC_BLOCK_MAX_TXS}`
            );
          }
          for (let i = 0; i < pts.length; i++) {
            const pi = pts[i];
            if (typeof pi?.bytes_hex !== "string") {
              throw new LecError("E-1103", `LECT1_INVALID: branch block ${bi + 1} public_txs[${i}].bytes_hex required`);
            }
            let rawTx;
            try {
              rawTx = fromHex(pi.bytes_hex);
            } catch {
              throw new LecError("E-1103", `LECT1_INVALID: branch block ${bi + 1} public_txs[${i}].bytes_hex is not valid hex`);
            }
            const anyTx = parsePublicTxAny(rawTx);
            const sig = await verifyPublicTxAny(anyTx);
            if (!sig.ok) {
              throw new LecError(
                "E-1103",
                `PROOF_INVALID: branch block ${bi + 1} public tx ${i} ${sig.reason ?? "Ed25519 signature invalid"}`
              );
            }
          }
        }
        let faucetOperatorPubkey = null;
        try {
          faucetOperatorPubkey = await resolveFaucetOperatorPubkey(this.env);
        } catch (err) {
          if (err instanceof LecError) throw err;
          throw new LecError("E-1103", `FAUCET_OPERATOR_KEY_INVALID: ${err instanceof Error ? err.message : String(err)}`);
        }
        const metaSync = this.readMeta();
        const branchSanitized = [];
        for (let bi = 0; bi < body.branch.length; bi++) {
          const item = body.branch[bi];
          const rawMints = item.shielded_mints ?? [];
          if (!Array.isArray(rawMints) || rawMints.length > SHIELDED_MAX_MINTS_WIRE) {
            throw new LecError(
              "E-1112",
              `SYNC_BRANCH: branch block ${bi + 1} carries ${Array.isArray(rawMints) ? rawMints.length : "invalid"} shielded mints > ${SHIELDED_MAX_MINTS_WIRE}`
            );
          }
          if (rawMints.length === 0) {
            branchSanitized.push(item);
            continue;
          }
          if (!faucetOperatorPubkey) {
            throw new LecError(
              "E-1103",
              `FAUCET_OPERATOR_KEY_UNCONFIGURED: branch block ${bi + 1} shielded mint cannot be validated without the pinned faucet operator pubkey`
            );
          }
          const sanitizedMints = [];
          for (let mi = 0; mi < rawMints.length; mi++) {
            const mm = rawMints[mi];
            if (typeof mm?.bytes_hex !== "string") {
              throw new LecError("E-1103", `SHIELDED_MINT_INVALID: branch block ${bi + 1} shielded_mints[${mi}].bytes_hex required`);
            }
            let rawMint;
            try {
              rawMint = fromHex(mm.bytes_hex);
            } catch {
              throw new LecError("E-1103", `SHIELDED_MINT_INVALID: branch block ${bi + 1} shielded_mints[${mi}].bytes_hex is not valid hex`);
            }
            const rec = parseShieldedMintRecord(rawMint);
            const v = await verifyShieldedMintRecord(rec, {
              chainId: metaSync.chain_id,
              networkId: metaSync.network_id,
              genesisHashHex: metaSync.genesis_hash,
              faucetOperatorPubkeyHex: faucetOperatorPubkey
            });
            if (!v.ok) {
              throw new LecError("E-1103", `MINT_SIG_INVALID: branch block ${bi + 1} shielded mint ${mi} ${v.reason}`);
            }
            sanitizedMints.push({ bytes_hex: toHex(rawMint), sig_verified: true });
          }
          branchSanitized.push({ ...item, shielded_mints: sanitizedMints });
        }
        return jsonResponse(
          this.syncBranch(branchSanitized, body.nowSec, {
            publicSigsVerified: true,
            faucetOperatorPubkey,
            mintSigsVerified: true
          }),
          202
        );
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
      if (request.method === "POST" && path === "/internal/submit-public") {
        const body = await request.json();
        if (typeof body.bytes_hex !== "string") throw new LecError("E-1103", "bytes_hex required");
        let raw;
        try {
          raw = fromHex(body.bytes_hex);
        } catch {
          throw new LecError("E-1103", "LECT1_INVALID: bytes_hex is not valid hex");
        }
        if (raw.length > 8192) throw new LecError("E-1106", "PAYLOAD_TOO_LARGE: public tx exceeds 8192 B");
        const anySub = parsePublicTxAny(raw);
        if (anySub.family !== "lect1") {
          const sigAny = await verifyPublicTxAny(anySub);
          if (!sigAny.ok) throw new LecError("E-1103", `PROOF_INVALID: ${sigAny.reason ?? "Ed25519 signature invalid"}`);
          if (body.source === "asset" && anySub.family !== "lectk1") {
            throw new LecError("E-1103", "MEDIA_MAGIC_MISMATCH: application/lectk1 requires magic LECTK1");
          }
          if (body.source === "amm" && anySub.family !== "lecamm1") {
            throw new LecError("E-1103", "MEDIA_MAGIC_MISMATCH: application/lecamm1 requires magic LECAMM1");
          }
          let opPk = null;
          try {
            opPk = await resolveFaucetOperatorPubkey(this.env);
          } catch (err) {
            if (err instanceof LecError) throw err;
            throw new LecError("E-1103", `FAUCET_OPERATOR_KEY_INVALID: ${err instanceof Error ? err.message : String(err)}`);
          }
          const resTok = this.submitTokenTx(raw, {
            family: anySub.family,
            nowSec: body.nowSec,
            verified: body.verified === true,
            faucetOperatorPubkey: opPk
          });
          return jsonResponse(resTok, 202);
        }
        const tx = anySub.lect1;
        const source = body.source === "faucet" ? "faucet" : "public";
        if (tx.kind === LECT1_KIND_MINT && source !== "faucet") {
          throw new LecError("E-1103", "MINT_NOT_ALLOWED: mints are only created by the faucet flow (POST /v1/faucet)", {
            httpStatus: 403
          });
        }
        const sig = await verifyLect1Signatures(tx);
        if (!sig.ok) throw new LecError("E-1103", `PROOF_INVALID: ${sig.reason ?? "LECT1 Ed25519 signature invalid"}`);
        let faucetOperatorPubkey = null;
        try {
          faucetOperatorPubkey = await resolveFaucetOperatorPubkey(this.env);
        } catch (err) {
          if (err instanceof LecError) throw err;
          throw new LecError("E-1103", `FAUCET_OPERATOR_KEY_INVALID: ${err instanceof Error ? err.message : String(err)}`);
        }
        const res = this.submitPublicTx(raw, {
          nowSec: body.nowSec,
          verified: body.verified === true,
          allowMint: source === "faucet",
          faucetOperatorPubkey
        });
        return jsonResponse(res, 202);
      }
      if (request.method === "GET" && path === "/internal/public-account") {
        const acctParam = url.searchParams.get("account_id");
        const addrParam = url.searchParams.get("address");
        const nowParam = url.searchParams.get("now");
        let accountId = null;
        let address = null;
        if (acctParam !== null && acctParam !== "") {
          accountId = acctParam.toLowerCase();
        } else if (addrParam !== null && addrParam !== "") {
          const dec = decodeTransparentAccountId(addrParam);
          if (!dec.ok) throw new LecError("E-1103", `INVALID_ADDRESS: ${dec.reason}`);
          accountId = toHex(dec.accountId);
          address = dec.address;
        }
        if (accountId === null) throw new LecError("E-1103", "address or account_id query parameter required");
        const view = this.getPublicAccount(accountId, nowParam !== null ? Number(nowParam) : void 0);
        return jsonResponse({ ...view, ...address ? { address } : {} });
      }
      if (request.method === "GET" && path === "/internal/finality-state") {
        return jsonResponse(this.getFinalityState());
      }
      if (request.method === "GET" && path === "/internal/fee-schedule") {
        return jsonResponse(this.getFeeScheduleView());
      }
      if (request.method === "GET" && path === "/internal/tokens") {
        const limit = Number(url.searchParams.get("limit") ?? "50");
        const offset = Number(url.searchParams.get("offset") ?? "0");
        const creator = url.searchParams.get("creator");
        const owner = url.searchParams.get("owner");
        if (creator && !/^[0-9a-f]{40}$/i.test(creator)) throw new LecError("E-1103", "creator must be 40-hex account id");
        if (owner && !/^[0-9a-f]{40}$/i.test(owner)) throw new LecError("E-1103", "owner must be 40-hex account id");
        if (!Number.isFinite(limit) || !Number.isFinite(offset) || limit < 0 || offset < 0) {
          throw new LecError("E-1103", "limit/offset must be non-negative numbers");
        }
        return jsonResponse(
          this.getTokensView({
            limit,
            offset,
            creator: creator ? creator.toLowerCase() : null,
            owner: owner ? owner.toLowerCase() : null
          })
        );
      }
      const tokenDetailM = /^\/internal\/tokens\/([0-9a-fA-F]{64})$/.exec(path);
      if (request.method === "GET" && tokenDetailM) {
        return jsonResponse(this.getTokenDetailView(tokenDetailM[1].toLowerCase()));
      }
      const tokenIconM = /^\/internal\/tokens\/([0-9a-fA-F]{64})\/icon$/.exec(path);
      if (request.method === "GET" && tokenIconM) {
        const ic = this.getTokenIconByAsset(tokenIconM[1].toLowerCase());
        if (!ic) throw new LecError("E-0404", "ICON_NOT_FOUND: asset has no icon");
        return jsonResponse({ ok: true, ...ic });
      }
      const iconByShaM = /^\/internal\/icon\/([0-9a-fA-F]{64})$/.exec(path);
      if (request.method === "GET" && iconByShaM) {
        const ic = this.getIconBySha(iconByShaM[1].toLowerCase());
        if (!ic) throw new LecError("E-0404", "ICON_NOT_FOUND: unknown icon hash");
        return jsonResponse({ ok: true, ...ic });
      }
      if (request.method === "POST" && path === "/internal/tokens/icon") {
        const body = await request.json();
        if (typeof body.bytes_hex !== "string") throw new LecError("E-1103", "bytes_hex required");
        let iconBytes;
        try {
          iconBytes = fromHex(body.bytes_hex);
        } catch {
          throw new LecError("E-1103", "ICON_INVALID_MAGIC: bytes_hex is not valid hex");
        }
        const resIcon = this.uploadAssetIcon(iconBytes, typeof body.declared_mime === "string" ? body.declared_mime : null, body.nowSec);
        return jsonResponse(resIcon, 200);
      }
      const balM = /^\/internal\/balances\/([0-9a-fA-F]{40})$/.exec(path);
      if (request.method === "GET" && balM) {
        return jsonResponse(this.getBalancesView(balM[1].toLowerCase()));
      }
      if (request.method === "GET" && path === "/internal/pools") {
        const limit = Number(url.searchParams.get("limit") ?? "50");
        const offset = Number(url.searchParams.get("offset") ?? "0");
        if (!Number.isFinite(limit) || !Number.isFinite(offset) || limit < 0 || offset < 0) {
          throw new LecError("E-1103", "limit/offset must be non-negative numbers");
        }
        return jsonResponse(this.getPoolsView({ limit, offset }));
      }
      if (request.method === "GET" && path === "/internal/pools/quote") {
        const pairId = (url.searchParams.get("pair_id") ?? "").toLowerCase();
        const direction = Number(url.searchParams.get("direction") ?? "0");
        const amountIn = url.searchParams.get("amount_in") ?? "";
        if (!/^[0-9a-f]{64}$/.test(pairId)) throw new LecError("E-1103", "pair_id must be 64-hex");
        return jsonResponse(this.quoteView(pairId, direction, amountIn));
      }
      const poolM = /^\/internal\/pools\/([0-9a-fA-F]{64})$/.exec(path);
      if (request.method === "GET" && poolM) {
        return jsonResponse(this.getPoolDetailView(poolM[1].toLowerCase(), null));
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
    note_root: EMPTY_NOTE_TREE_ROOT_HEX,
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
    quota_day: utcDay(nowSec),
    public_utxo_supply_lem: "0",
    faucet_minted_lem: "0",
    shielded_only_height: 0
  };
}

// src/worker.ts
var SUBMIT_ALLOWED_CONTENT_TYPES = [
  "application/lecs1",
  "application/lect1",
  // Phase 9 Wave 2A (D-16) — dedicated media type for `LECT1` v1 kind=3 (Shield).
  "application/lecshield1",
  // Phase 9B Wave 2B (D-10) — circuit-v2 `LECS2` media types: unshield exit + z→z.
  "application/lecs2",
  "application/lecunshield2",
  // Phase 10 Wave 2A — token factory (`LECTK1`) and AMM (`LECAMM1`) public txs.
  "application/lectk1",
  "application/lecamm1",
  "application/lecb1",
  "application/lec-action-bundle",
  "application/octet-stream",
  // Phase 14C — MASP v3 media types (strict media ↔ magic, 413 before body/magic).
  "application/lecs3",
  "application/lecm3",
  "application/lecmint3",
  "application/lecma1"
];
var LEGACY_SUBMIT_MEDIA_TYPES = [
  "application/lecs1",
  "application/lect1",
  "application/lecshield1",
  "application/lecs2",
  "application/lecunshield2",
  "application/lecunshield1",
  "application/lectk1",
  "application/lecamm1",
  "application/lecb1",
  "application/lec-action-bundle",
  "application/octet-stream"
];
var MAX_SYNC_REQUEST_BYTES = 40 * 1024 * 1024;
var MAX_SYNC_BRANCH_BLOCKS2 = 1e4;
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
var cutoverCache = /* @__PURE__ */ new Map();
var CUTOVER_CACHE_TTL_MS = 5e3;
async function assertLegacyEndpointOpen(env, what) {
  const key = isolateKeyOf(env);
  const nowMs = Date.now();
  let c = cutoverCache.get(key);
  if (!c || nowMs - c.atMs > CUTOVER_CACHE_TTL_MS) {
    const r = await doRpc(env, "/internal/cutover");
    if (r.status !== 200) throw mapDoError(r);
    const body = r.body ?? {};
    c = {
      atMs: nowMs,
      next: body.next_block_cutover === true,
      height: body.shielded_only_height ?? 0
    };
    cutoverCache.set(key, c);
  }
  if (c.next) {
    throw new LecError(
      "E-1116",
      `SHIELDED_ONLY_CHAIN: ${what} is permanently closed at/after SHIELDED_ONLY_HEIGHT ${c.height} \u2014 use the private MASP v3 endpoints`
    );
  }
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
var isolateGateV2Wasm = null;
var isolateGateV3Wasm = null;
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
function injectGateV2Wasm(env, mod) {
  isolateGateV2Wasm = mod;
  return env;
}
function injectGateV3Wasm(env, mod) {
  isolateGateV3Wasm = mod;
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
var shieldedVerifierCache = /* @__PURE__ */ new Map();
function shieldedVerifierCacheKey(env) {
  const mod = env.GATE_WASM_MODULE ?? isolateGateWasm ?? null;
  if (!mod) return null;
  return `${isolateKeyOf(env)}|mod=${wasmModuleId(mod)}|shielded-v1`;
}
function resolveShieldedVerifier(env) {
  const mod = env.GATE_WASM_MODULE ?? isolateGateWasm ?? null;
  if (!mod) return Promise.resolve({ kind: "none" });
  const key = shieldedVerifierCacheKey(env);
  let cached = shieldedVerifierCache.get(key);
  if (!cached) {
    cached = (async () => {
      try {
        const verifier = await ShieldedVerifier.create(mod);
        return { kind: "wasm", verifier };
      } catch (err) {
        const message = err instanceof Error ? err.message : String(err);
        if (env.LOGGER) env.LOGGER.log(JSON.stringify({ event: "shielded_verifier_unavailable", message }));
        return { kind: "failed", message };
      }
    })();
    if (shieldedVerifierCache.size >= VERIFIER_CACHE_MAX_ENTRIES) {
      const oldest = shieldedVerifierCache.keys().next().value;
      if (oldest !== void 0) shieldedVerifierCache.delete(oldest);
    }
    shieldedVerifierCache.set(key, cached);
  }
  return cached;
}
var shieldedV2VerifierCache = /* @__PURE__ */ new Map();
function shieldedV2VerifierCacheKey(env) {
  const mod = env.GATE_V2_WASM_MODULE ?? isolateGateV2Wasm ?? null;
  if (!mod) return null;
  return `${isolateKeyOf(env)}|mod=${wasmModuleId(mod)}|shielded-v2`;
}
function resolveShieldedV2Verifier(env) {
  const mod = env.GATE_V2_WASM_MODULE ?? isolateGateV2Wasm ?? null;
  if (!mod) return Promise.resolve({ kind: "none" });
  const key = shieldedV2VerifierCacheKey(env);
  let cached = shieldedV2VerifierCache.get(key);
  if (!cached) {
    cached = (async () => {
      try {
        const verifier = await ShieldedV2Verifier.create(mod);
        return { kind: "wasm", verifier };
      } catch (err) {
        const message = err instanceof Error ? err.message : String(err);
        if (env.LOGGER) env.LOGGER.log(JSON.stringify({ event: "shielded_v2_verifier_unavailable", message }));
        return { kind: "failed", message };
      }
    })();
    if (shieldedV2VerifierCache.size >= VERIFIER_CACHE_MAX_ENTRIES) {
      const oldest = shieldedV2VerifierCache.keys().next().value;
      if (oldest !== void 0) shieldedV2VerifierCache.delete(oldest);
    }
    shieldedV2VerifierCache.set(key, cached);
  }
  return cached;
}
var shieldedV3VerifierCache = /* @__PURE__ */ new Map();
function shieldedV3VerifierCacheKey(env) {
  const mod = env.GATE_V3_WASM_MODULE ?? isolateGateV3Wasm ?? null;
  if (!mod) return null;
  return `${isolateKeyOf(env)}|mod=${wasmModuleId(mod)}|shielded-v3`;
}
function resolveShieldedV3Verifier(env) {
  const mod = env.GATE_V3_WASM_MODULE ?? isolateGateV3Wasm ?? null;
  if (!mod) return Promise.resolve({ kind: "none" });
  const key = shieldedV3VerifierCacheKey(env);
  let cached = shieldedV3VerifierCache.get(key);
  if (!cached) {
    cached = (async () => {
      try {
        const verifier = await ShieldedV3Verifier.create(mod);
        return { kind: "wasm", verifier };
      } catch (err) {
        const message = err instanceof Error ? err.message : String(err);
        if (env.LOGGER) env.LOGGER.log(JSON.stringify({ event: "shielded_v3_verifier_unavailable", message }));
        return { kind: "failed", message };
      }
    })();
    if (shieldedV3VerifierCache.size >= VERIFIER_CACHE_MAX_ENTRIES) {
      const oldest = shieldedV3VerifierCache.keys().next().value;
      if (oldest !== void 0) shieldedV3VerifierCache.delete(oldest);
    }
    shieldedV3VerifierCache.set(key, cached);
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
function makeBinaryResponse(status, bytes, headers, ctx) {
  const h = new Headers(headers);
  applyCommonHeaders(h, ctx);
  if (!h.has("Content-Type")) h.set("Content-Type", "application/octet-stream");
  if (!h.has("Cache-Control")) h.set("Cache-Control", "no-store");
  return new Response(bytes, { status, headers: h });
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
var PUBLIC_CORS_GET_PATHS = [
  "/health",
  "/v1/tip",
  "/v1/status",
  "/v1/peers",
  "/v1/shielded/status",
  "/v1/shielded/v3/params",
  "/v1/masp/assets"
];
function isPublicCorsGet(method, path) {
  return method.toUpperCase() === "GET" && PUBLIC_CORS_GET_PATHS.includes(path);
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
async function finalizeTip(env, nowSec) {
  let seeds;
  try {
    seeds = deriveValidatorSeeds(env);
  } catch (err) {
    return { ok: false, reason: err instanceof Error ? err.message : String(err) };
  }
  if (!seeds) return { ok: false, reason: "no_validator_keys" };
  const fs = await doRpc(env, "/internal/finality-state");
  if (fs.status !== 200) return { ok: false, reason: "finality_state_unavailable" };
  const st = fs.body ?? {};
  if (st.height <= st.finalized_height || st.height === 0) {
    return { ok: true, reason: "already_finalized", height: st.height, finalized_height: st.finalized_height };
  }
  let qc;
  try {
    qc = await buildFinalityQc({
      chainId: st.chain_id,
      networkId: st.network_id,
      genesisHash: st.genesis_hash,
      validatorSetRoot: st.validator_set_root,
      height: st.height,
      hash: st.hash,
      seeds
    });
  } catch (err) {
    return { ok: false, reason: `qc_build_failed: ${err instanceof Error ? err.message : String(err)}` };
  }
  const r = await doRpc(env, "/internal/finalize", {
    method: "POST",
    body: {
      epoch: qc.epoch,
      qc,
      checkpoint: { height: st.height, hash: st.hash },
      nowSec: nowSec ?? nowOf(env)
    }
  });
  if (r.status !== 200) {
    const b = r.body ?? {};
    return { ok: false, reason: b.error?.message ?? `finalize_http_${r.status}` };
  }
  const out = r.body ?? {};
  return { ok: true, reason: "finalized", height: st.height, finalized_height: out.finalized_height ?? st.height };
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
  let corsReadable = false;
  const finalize = (res, ctx2) => {
    if (corsReadable) {
      try {
        res.headers.set("Access-Control-Allow-Origin", "*");
        res.headers.set("Cross-Origin-Resource-Policy", "cross-origin");
      } catch {
      }
    }
    response = res;
    return res;
  };
  try {
    const hasCredentials = Boolean(request.headers.get("authorization") || request.headers.get("cookie"));
    corsReadable = isPublicCorsGet(method, path) && !hasCredentials;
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
    if (origin && origin !== url.origin && !corsReadable) {
      const err = new LecError("E-1103", "cross-origin request rejected (same-origin only)");
      return finalize(jsonResponse2(403, err.toBody(), headerCtx), headerCtx);
    }
    const isHealth = method === "GET" && path === "/health";
    const isKnownRoute = method === "GET" && (path === "/v1/tip" || path === "/v1/status" || path === "/v1/work" || path === "/v1/miner/template" || path === "/v1/pow" || path === "/v1/peers" || path === "/v1/compact" || path === "/v1/subtrees" || path === "/v1/value-pools" || path === "/v1/turnstile" || path === "/v1/fee-schedule" || path === "/v1/shielded/params" || path === "/v1/shielded/v3/params" || path === "/v1/shielded/status" || path === "/v1/shielded/leaves" || path === "/v1/masp/assets" || path === "/v1/public/account" || path === "/v1/tokens" || path === "/v1/pools" || path === "/v1/pools/quote" || /^\/v1\/tokens\/[0-9a-f]{64}$/.test(path) || /^\/v1\/tokens\/[0-9a-f]{64}\/icon$/.test(path) || /^\/v1\/tokens\/icon\/[0-9a-f]{64}$/.test(path) || /^\/v1\/balances\/[0-9a-f]{40}$/.test(path) || /^\/v1\/pools\/[0-9a-f]{64}$/.test(path) || /^\/v1\/bundles\/\d+$/.test(path) || /^\/v1\/archive\/receipt\/\d+$/.test(path) || /^\/v1\/headers\/\d+$/.test(path) || path === "/v1/faucet/balance") || method === "POST" && (path === "/v1/submit" || path === "/v1/block" || path === "/v1/faucet" || path === "/v1/faucet/voucher" || path === "/v1/faucet/shielded" || path === "/v1/tokens/icon" || path === "/v1/checkpoint" || path === "/v1/sync");
    const baseCtx = () => {
      const fromEnv = env.GENESIS_HASH ?? headerCtx.genesisHash;
      return buildHeaderContext(env, quota, fromEnv);
    };
    if (!isHealth && !isKnownRoute) {
      const err = new LecError("E-0404", `unknown route ${method} ${path}`);
      return finalize(errorResponse(err, baseCtx()), baseCtx());
    }
    if ((path === "/v1/faucet" || path === "/v1/faucet/balance" || path === "/v1/faucet/shielded" || path === "/v1/faucet/voucher") && !isFaucetEnabled(env)) {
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
        finality_model: FINALITY_MODEL,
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
    const legacyGatedGet = (path === "/v1/public/account" || path === "/v1/faucet/balance" || path === "/v1/tokens") && method === "GET";
    const legacyGatedPost = (path === "/v1/faucet" || path === "/v1/faucet/shielded") && method === "POST";
    if (legacyGatedGet || legacyGatedPost) {
      await assertLegacyEndpointOpen(env, `${method} ${path}`);
    }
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
      const validatorPubkeys = await tryResolveValidatorPubkeys(env) ?? [];
      const payload = {
        ok: true,
        chain_id: s.chain_id,
        network_id: s.network_id,
        genesis_hash: s.genesis_hash,
        height: s.height,
        finalized_height: s.finalized_height,
        epoch: s.epoch,
        qc_phase: s.qc_phase,
        // Honest testnet finality label (never "decentralized").
        finality_model: FINALITY_MODEL,
        finality_quorum: "5/7",
        validator_count: BOOTSTRAP_VALIDATORS,
        validators: validatorPubkeys.map((pubkey, index) => ({ index, pubkey })),
        public_utxo_supply_lem: s.public_utxo_supply_lem ?? "0",
        faucet_minted_lem: s.faucet_minted_lem ?? "0",
        public_tx_count: s.public_tx_count ?? 0,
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
        shielded_circuit_version: SHIELDED_CIRCUIT_VERSION,
        shielded_domain_id: SHIELDED_DOMAIN_ID,
        shielded_setup_label: SHIELDED_SETUP_LABEL,
        vk2_shielded_sha256: SHIELDED_VK2_PIN,
        vk8_shielded_sha256: SHIELDED_VK8_PIN,
        // Phase 9B Wave 2B — circuit v2 (`LECS2`) static metadata (additive).
        circuit_version_v2: SHIELDED_V2_CIRCUIT_VERSION,
        vk2_v2_sha256: SHIELDED_VK2_V2_PIN,
        vk8_v2_sha256: SHIELDED_VK8_V2_PIN,
        unshield_v2_enabled: true,
        shielded_v2_circuit_version: SHIELDED_V2_CIRCUIT_VERSION,
        shielded_v2_domain_id: SHIELDED_V2_DOMAIN_ID,
        shielded_v2_setup_label: SHIELDED_V2_SETUP_LABEL,
        empty_root_bn254: EMPTY_ROOT_BN254_HEX,
        shielded_note_tree_size: s.shielded_note_tree_size ?? 0,
        shielded_note_root: s.shielded_note_root ?? EMPTY_ROOT_BN254_HEX,
        shielded_nullifier_count: s.shielded_nullifier_count ?? 0,
        shielded_valid_anchor_count: s.shielded_valid_anchor_count ?? 0,
        // Phase 8B Wave 7C-3 — real shielded-faucet supply / mint / leaf counters.
        shielded_pool_supply_lem: s.shielded_pool_supply_lem ?? "0",
        shielded_mint_count: s.shielded_mint_count ?? 0,
        shielded_pending_mint_count: s.shielded_pending_mint_count ?? 0,
        shielded_leaf_count: typeof s.shielded_leaf_count === "number" ? s.shielded_leaf_count : 0,
        shielded_mint_domain: SHIELDED_MINT_DOMAIN,
        shielded_faucet_drip_lem: SHIELDED_FAUCET_DRIP_LEM.toString(),
        shielded_faucet_enabled: isFaucetEnabled(env),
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
    if (method === "GET" && path === "/v1/shielded/params") {
      const readLease = await quota.acquire("rows_read");
      if (!readLease.ok) {
        headerCtx = baseCtx();
        return breakerResponse(readLease, headerCtx);
      }
      quota.consume("rows_read", 2);
      const r = await doRpc(env, "/internal/shielded/params");
      if (r.status !== 200) throw mapDoError(r);
      headerCtx = buildHeaderContext(env, quota, headerCtx.genesisHash);
      return finalize(jsonResponse2(200, r.body, headerCtx, { "Cache-Control": "no-store" }), headerCtx);
    }
    if (method === "GET" && path === "/v1/shielded/v3/params") {
      const readLease = await quota.acquire("rows_read");
      if (!readLease.ok) {
        headerCtx = baseCtx();
        return breakerResponse(readLease, headerCtx);
      }
      quota.consume("rows_read", 2);
      const r = await doRpc(env, "/internal/shielded/v3/params");
      if (r.status !== 200) throw mapDoError(r);
      headerCtx = buildHeaderContext(env, quota, headerCtx.genesisHash);
      return finalize(jsonResponse2(200, r.body, headerCtx, { "Cache-Control": "no-store" }), headerCtx);
    }
    if (method === "GET" && path === "/v1/shielded/status") {
      const readLease = await quota.acquire("rows_read");
      if (!readLease.ok) {
        headerCtx = baseCtx();
        return breakerResponse(readLease, headerCtx);
      }
      quota.consume("rows_read", 4);
      const r = await doRpc(env, "/internal/shielded/status");
      if (r.status !== 200) throw mapDoError(r);
      const body = JSON.stringify({ ...r.body, ok: true });
      headerCtx = buildHeaderContext(env, quota, headerCtx.genesisHash);
      const headers = { "Cache-Control": "no-store" };
      return finalize(makeResponse(200, body, headers, headerCtx), headerCtx);
    }
    if (method === "GET" && path === "/v1/shielded/leaves") {
      const fromRaw = url.searchParams.get("from");
      const limitRaw = url.searchParams.get("limit");
      if (fromRaw !== null && !/^\d{1,10}$/.test(fromRaw)) {
        throw new LecError("E-1103", "INVALID_QUERY: from must be a non-negative decimal integer");
      }
      if (limitRaw !== null && !/^\d{1,10}$/.test(limitRaw)) {
        throw new LecError("E-1103", "INVALID_QUERY: limit must be a positive decimal integer");
      }
      const from = fromRaw === null ? 0 : Number(fromRaw);
      const limit = limitRaw === null ? SHIELDED_LEAVES_DEFAULT_LIMIT : Number(limitRaw);
      if (!Number.isSafeInteger(limit) || limit < 1 || limit > SHIELDED_LEAVES_MAX_LIMIT) {
        throw new LecError(
          "E-1103",
          `LEAVES_LIMIT: limit must be an integer in [1, ${SHIELDED_LEAVES_MAX_LIMIT}]`
        );
      }
      const readLease = await quota.acquire("rows_read");
      if (!readLease.ok) {
        headerCtx = baseCtx();
        return breakerResponse(readLease, headerCtx);
      }
      quota.consume("rows_read", 4);
      const r = await doRpc(env, `/internal/shielded/leaves?from=${from}&limit=${limit}`);
      if (r.status !== 200) throw mapDoError(r);
      headerCtx = buildHeaderContext(env, quota, headerCtx.genesisHash);
      return finalize(jsonResponse2(200, r.body, headerCtx, { "Cache-Control": "no-store" }), headerCtx);
    }
    if (method === "GET" && path === "/v1/masp/assets") {
      const readLease = await quota.acquire("rows_read");
      if (!readLease.ok) {
        headerCtx = baseCtx();
        return breakerResponse(readLease, headerCtx);
      }
      quota.consume("rows_read", 4);
      const r = await doRpc(env, "/internal/masp/assets");
      if (r.status !== 200) throw mapDoError(r);
      headerCtx = buildHeaderContext(env, quota, headerCtx.genesisHash);
      return finalize(jsonResponse2(200, r.body, headerCtx, { "Cache-Control": "public, max-age=2" }), headerCtx);
    }
    if (method === "POST" && path === "/v1/faucet/voucher") {
      const declared = request.headers.get("content-length");
      if (declared !== null) {
        const n = Number(declared);
        if (!Number.isFinite(n) || n < 0 || n > 256) {
          throw new LecError("E-1106", `PAYLOAD_TOO_LARGE: voucher body ${declared} exceeds 256 B`);
        }
      }
      await readBodyCapped(request, 256);
      let seed = null;
      try {
        seed = resolveFaucetSeed(env);
      } catch (err) {
        throw new LecError("E-1103", `FAUCET_OPERATOR_KEY_INVALID: ${err instanceof Error ? err.message : String(err)}`);
      }
      if (!seed) {
        throw new LecError("E-1103", "FAUCET_OPERATOR_KEY_UNCONFIGURED: faucet signing key is not configured");
      }
      const stateRes = await doRpc(env, "/internal/finality-state");
      if (stateRes.status !== 200) throw mapDoError(stateRes);
      const chainState = stateRes.body;
      if (!chainState.genesis_hash || !/^[0-9a-f]{64}$/i.test(chainState.genesis_hash)) {
        throw new LecError("E-1102", "GENESIS_UNAVAILABLE: chain genesis hash unavailable for the faucet voucher");
      }
      const cutRes = await doRpc(env, "/internal/cutover");
      if (cutRes.status !== 200) throw mapDoError(cutRes);
      const cut = cutRes.body;
      const tipHeight = typeof cut.tip_height === "number" ? cut.tip_height : 0;
      const rand = new Uint8Array(8);
      crypto.getRandomValues(rand);
      let nonce = 0n;
      for (let i = 7; i >= 0; i--) nonce = nonce << 8n | BigInt(rand[i]);
      nonce &= (1n << 63n) - 1n;
      if (nonce === 0n) nonce = 1n;
      const valueLem = SHIELDED_FAUCET_DRIP_LEM2;
      const expiryHeight = BigInt(tipHeight + 720);
      const genesis = fromHex(chainState.genesis_hash.toLowerCase());
      const voucherDigest = computeVoucherDigestV3(genesis, nonce, valueLem, expiryHeight);
      const signMsg = voucherSignMessageV3(voucherDigest);
      const voucherSig = await signVoucherMessageV3(seed, signMsg);
      const { publicKeyHex } = await getCachedSigningKey(seed);
      headerCtx = buildHeaderContext(env, quota, headerCtx.genesisHash);
      return finalize(
        jsonResponse2(
          200,
          {
            ok: true,
            nonce: nonce.toString(),
            value_lem: valueLem.toString(),
            expiry_height: expiryHeight.toString(),
            faucet_pk: publicKeyHex,
            voucher_sig: toHex(voucherSig),
            voucher_digest: toHex(voucherDigest),
            voucher_sign_message: toHex(signMsg)
          },
          headerCtx,
          { "Cache-Control": "no-store" }
        ),
        headerCtx
      );
    }
    if (method === "POST" && path === "/v1/faucet/shielded") {
      const sLoad = quota.currentLoad();
      if (sLoad !== "ok") {
        headerCtx = baseCtx();
        const retry = Math.max(1, secondsToUtcMidnight(nowOf(env)));
        const err = new LecError(
          "E-1102",
          `QUOTA_SHED: shielded faucet paused while node load is "${sLoad}" (fast-fail so tip/block traffic is never starved)`,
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
        if (!Number.isFinite(n) || n < 0 || n > MAX_SHIELDED_FAUCET_BODY_BYTES) {
          throw new LecError(
            "E-1106",
            `PAYLOAD_TOO_LARGE: shielded faucet body ${declared} exceeds ${MAX_SHIELDED_FAUCET_BODY_BYTES} B`
          );
        }
      }
      const ct = (request.headers.get("content-type") ?? "").toLowerCase();
      if (!ct.startsWith("application/json")) {
        throw new LecError("E-1103", "INVALID_BODY: content-type must be application/json");
      }
      const buf = await readBodyCapped(request, MAX_SHIELDED_FAUCET_BODY_BYTES);
      let parsed;
      try {
        parsed = JSON.parse(new TextDecoder().decode(buf));
      } catch {
        throw new LecError("E-1103", "INVALID_BODY: body must be valid JSON");
      }
      const mintBody = parseShieldedMintBody(parsed);
      const writeLease = await quota.acquire("rows_written");
      if (!writeLease.ok) {
        headerCtx = baseCtx();
        return finalize(breakerResponse(writeLease, headerCtx), headerCtx);
      }
      quota.consume("rows_written", FAUCET_CLAIMS_WRITE_COST);
      let faucetSeed = null;
      try {
        faucetSeed = resolveFaucetSeed(env);
      } catch (err) {
        faucetSeed = null;
        throw new LecError("E-1103", `FAUCET_KEY_INVALID: ${err instanceof Error ? err.message : String(err)}`);
      }
      if (!faucetSeed) {
        throw new LecError("E-1107", "FAUCET_KEY_UNCONFIGURED: shielded faucet signing key is not configured on this node");
      }
      const { key, publicKeyHex } = await getCachedSigningKey(faucetSeed);
      const res = await doRpc(env, "/internal/faucet/shielded", {
        method: "POST",
        body: { cm_hex: mintBody.cmHex, faucet_pk_hex: publicKeyHex, nowSec: nowOf(env) }
      });
      if (res.status !== 200) throw mapDoError(res);
      const reserved = res.body;
      const valueLem = BigInt(reserved.value_lem);
      const nonce = BigInt(reserved.nonce);
      if (valueLem !== SHIELDED_FAUCET_DRIP_LEM) {
        throw new LecError("E-1103", "SHIELDED_MINT_VALUE_INVALID: reserved value differs from the fixed drip");
      }
      const digest = shieldedMintDigest({
        chainId: reserved.chain_id,
        networkId: reserved.network_id,
        genesisHashHex: reserved.genesis_hash,
        cm: mintBody.cm,
        valueLem,
        nonce
      });
      const sig = new Uint8Array(await crypto.subtle.sign({ name: "Ed25519" }, key, digest));
      const record = encodeShieldedMintRecord({
        cm: mintBody.cm,
        valueLem,
        nonce,
        faucetPk: fromHex(publicKeyHex),
        sig
      });
      const com = await doRpc(env, "/internal/faucet/shielded/commit", {
        method: "POST",
        body: { nonce: reserved.nonce, record_hex: toHex(record) }
      });
      if (com.status !== 200) throw mapDoError(com);
      headerCtx = buildHeaderContext(env, quota, headerCtx.genesisHash);
      return finalize(
        jsonResponse2(
          202,
          {
            ok: true,
            state: "pending",
            mint_id: reserved.mint_id,
            nonce: reserved.nonce,
            cm_hex: reserved.cm_hex,
            value_lem: reserved.value_lem,
            record_hex: toHex(record),
            domain: SHIELDED_MINT_DOMAIN,
            label: SHIELDED_MINT_LABEL,
            testnet_only: true
          },
          headerCtx,
          { "Cache-Control": "no-store" }
        ),
        headerCtx
      );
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
      let claimPayload = r.body;
      let mintTxid = null;
      let mintState = "unsupported_address";
      let mintError;
      const claim = claimPayload;
      const acct = decodeTransparentAccountId(claim.address ?? body.address);
      if (acct.ok) {
        let faucetSeed = null;
        try {
          faucetSeed = resolveFaucetSeed(env);
        } catch (err) {
          faucetSeed = null;
          mintError = err instanceof Error ? err.message : String(err);
        }
        if (!faucetSeed) {
          mintState = "unconfigured";
        } else {
          mintState = "rejected";
          try {
            const stateRes = await doRpc(env, "/internal/finality-state");
            if (stateRes.status !== 200) throw new Error("finality state unavailable");
            const chainState = stateRes.body;
            const { key, publicKeyHex } = await getCachedSigningKey(faucetSeed);
            const tx = {
              version: LECT1_VERSION,
              kind: LECT1_KIND_MINT,
              genesisHash: fromHex(chainState.genesis_hash),
              networkId: LECT1_NETWORK_ID,
              expiryHeight: 0n,
              inputs: [],
              outputs: [{ valueLem: BigInt(FAUCET_DRIP_LEM), accountId: acct.accountId }],
              mintNonce: BigInt(claim.claim_id ?? 0),
              faucetPk: fromHex(publicKeyHex),
              faucetSig: new Uint8Array(64)
            };
            const digest = lect1SigHash(tx);
            const sig = new Uint8Array(await crypto.subtle.sign({ name: "Ed25519" }, key, digest));
            tx.faucetSig = sig;
            const wire = encodeLect1Tx(tx);
            const txid = lect1TxidHex(tx);
            const sub = await doRpc(env, "/internal/submit-public", {
              method: "POST",
              body: { bytes_hex: toHex(wire), verified: true, source: "faucet", nowSec: nowOf(env) }
            });
            if (sub.status === 202 || sub.status === 200) {
              mintTxid = txid;
              mintState = "pending";
            } else {
              const errBody = sub.body ?? {};
              mintError = errBody.error?.message ?? `http_${sub.status}`;
            }
          } catch (err) {
            mintError = err instanceof Error ? err.message : String(err);
          }
        }
      }
      claimPayload = {
        ...claimPayload,
        mint_txid: mintTxid,
        mint_state: mintState,
        ...mintError ? { mint_error: mintError } : {}
      };
      headerCtx = buildHeaderContext(env, quota, headerCtx.genesisHash);
      return finalize(jsonResponse2(200, claimPayload, headerCtx, { "Cache-Control": "no-store" }), headerCtx);
    }
    if (method === "GET" && path === "/v1/public/account") {
      const address = url.searchParams.get("address");
      const accountId = url.searchParams.get("account_id");
      let query = "";
      if (accountId !== null && accountId !== "") {
        if (!/^[0-9a-fA-F]{40}$/.test(accountId)) {
          throw new LecError("E-1103", "INVALID_ACCOUNT_ID: account_id must be 40 hex chars (20 bytes)");
        }
        query = `account_id=${accountId.toLowerCase()}`;
      } else if (address !== null && address !== "") {
        const dec = decodeTransparentAccountId(address);
        if (!dec.ok) throw new LecError("E-1103", `INVALID_ADDRESS: ${dec.reason}`);
        query = `address=${encodeURIComponent(dec.address)}`;
      } else {
        throw new LecError("E-1103", "address or account_id query parameter required");
      }
      const readLease = await quota.acquire("rows_read");
      if (!readLease.ok) {
        headerCtx = baseCtx();
        return finalize(breakerResponse(readLease, headerCtx), headerCtx);
      }
      quota.consume("rows_read", 2);
      const r = await doRpc(env, `/internal/public-account?${query}&now=${nowOf(env)}`);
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
    if (method === "GET" && path === "/v1/tokens") {
      const readLease = await quota.acquire("rows_read");
      if (!readLease.ok) {
        headerCtx = baseCtx();
        return breakerResponse(readLease, headerCtx);
      }
      quota.consume("rows_read", 4);
      const q2 = new URLSearchParams();
      const limit = url.searchParams.get("limit");
      const offset = url.searchParams.get("offset");
      const creator = url.searchParams.get("creator");
      const owner = url.searchParams.get("owner");
      if (limit !== null) {
        if (!/^\d{1,4}$/.test(limit)) throw new LecError("E-1103", "limit must be an integer 0..100");
        q2.set("limit", String(Math.min(100, Number(limit))));
      }
      if (offset !== null) {
        if (!/^\d{1,9}$/.test(offset)) throw new LecError("E-1103", "offset must be a non-negative integer");
        q2.set("offset", offset);
      }
      if (creator !== null) {
        if (!/^[0-9a-fA-F]{40}$/.test(creator)) throw new LecError("E-1103", "creator must be 40-hex account id");
        q2.set("creator", creator.toLowerCase());
      }
      if (owner !== null) {
        if (!/^[0-9a-fA-F]{40}$/.test(owner)) throw new LecError("E-1103", "owner must be 40-hex account id");
        q2.set("owner", owner.toLowerCase());
      }
      const r = await doRpc(env, `/internal/tokens?${q2.toString()}`);
      if (r.status !== 200) throw mapDoError(r);
      headerCtx = buildHeaderContext(env, quota, headerCtx.genesisHash);
      return finalize(jsonResponse2(200, r.body, headerCtx, { "Cache-Control": "public, max-age=5" }), headerCtx);
    }
    const tokenIconM = /^\/v1\/tokens\/([0-9a-f]{64})\/icon$/.exec(path);
    if (method === "GET" && tokenIconM) {
      const readLease = await quota.acquire("rows_read");
      if (!readLease.ok) {
        headerCtx = baseCtx();
        return breakerResponse(readLease, headerCtx);
      }
      quota.consume("rows_read", 2);
      const r = await doRpc(env, `/internal/tokens/${tokenIconM[1]}/icon`);
      if (r.status !== 200) throw mapDoError(r);
      const ic = r.body ?? {};
      if (ic.mime !== "image/png" && ic.mime !== "image/webp" || typeof ic.bytes_hex !== "string") {
        throw new LecError("E-0404", "ICON_NOT_FOUND: asset has no icon");
      }
      const bytes = fromHex(ic.bytes_hex);
      headerCtx = buildHeaderContext(env, quota, headerCtx.genesisHash);
      return finalize(
        makeBinaryResponse(
          200,
          bytes,
          {
            "Content-Type": ic.mime,
            "Content-Security-Policy": "sandbox; default-src 'none'",
            "Cache-Control": "public, max-age=31536000, immutable",
            "Content-Length": String(bytes.length)
          },
          headerCtx
        ),
        headerCtx
      );
    }
    const iconShaM = /^\/v1\/tokens\/icon\/([0-9a-f]{64})$/.exec(path);
    if (method === "GET" && iconShaM) {
      const readLease = await quota.acquire("rows_read");
      if (!readLease.ok) {
        headerCtx = baseCtx();
        return breakerResponse(readLease, headerCtx);
      }
      quota.consume("rows_read", 2);
      const r = await doRpc(env, `/internal/icon/${iconShaM[1]}`);
      if (r.status !== 200) throw mapDoError(r);
      const ic = r.body ?? {};
      if (ic.mime !== "image/png" && ic.mime !== "image/webp" || typeof ic.bytes_hex !== "string") {
        throw new LecError("E-0404", "ICON_NOT_FOUND: unknown icon hash");
      }
      const bytes = fromHex(ic.bytes_hex);
      headerCtx = buildHeaderContext(env, quota, headerCtx.genesisHash);
      return finalize(
        makeBinaryResponse(
          200,
          bytes,
          {
            "Content-Type": ic.mime,
            "Content-Security-Policy": "sandbox; default-src 'none'",
            "Cache-Control": "public, max-age=31536000, immutable",
            "Content-Length": String(bytes.length)
          },
          headerCtx
        ),
        headerCtx
      );
    }
    if (method === "POST" && path === "/v1/tokens/icon") {
      const ct = (request.headers.get("content-type") ?? "").split(";")[0].trim().toLowerCase();
      if (ct !== "image/png" && ct !== "image/webp") {
        throw new LecError(
          "E-1103",
          `UNSUPPORTED_MEDIA_TYPE: icon upload requires Content-Type image/png or image/webp (got ${ct === "" ? "none" : ct})`,
          { httpStatus: 415 }
        );
      }
      const declared = request.headers.get("content-length");
      if (declared !== null) {
        const n = Number(declared);
        if (!Number.isFinite(n) || n < 0 || n > MAX_ICON_BYTES) {
          throw new LecError("E-1106", `PAYLOAD_TOO_LARGE: icon content-length ${declared} exceeds ${MAX_ICON_BYTES} B`);
        }
      }
      const iconBytes = await readBodyCapped(request, MAX_ICON_BYTES);
      const writeLease = await quota.acquire("rows_written");
      if (!writeLease.ok) {
        headerCtx = baseCtx();
        return breakerResponse(writeLease, headerCtx);
      }
      quota.consume("rows_written", 2);
      const r = await doRpc(env, "/internal/tokens/icon", {
        method: "POST",
        body: { bytes_hex: toHex(iconBytes), declared_mime: ct, nowSec: nowOf(env) }
      });
      if (r.status !== 200) throw mapDoError(r);
      headerCtx = buildHeaderContext(env, quota, headerCtx.genesisHash);
      return finalize(jsonResponse2(200, r.body, headerCtx, { "Cache-Control": "no-store" }), headerCtx);
    }
    const balM = /^\/v1\/balances\/([0-9a-f]{40})$/.exec(path);
    if (method === "GET" && balM) {
      const readLease = await quota.acquire("rows_read");
      if (!readLease.ok) {
        headerCtx = baseCtx();
        return breakerResponse(readLease, headerCtx);
      }
      quota.consume("rows_read", 4);
      const r = await doRpc(env, `/internal/balances/${balM[1]}`);
      if (r.status !== 200) throw mapDoError(r);
      headerCtx = buildHeaderContext(env, quota, headerCtx.genesisHash);
      return finalize(jsonResponse2(200, r.body, headerCtx, { "Cache-Control": "public, max-age=5" }), headerCtx);
    }
    if (method === "GET" && path === "/v1/pools") {
      const readLease = await quota.acquire("rows_read");
      if (!readLease.ok) {
        headerCtx = baseCtx();
        return breakerResponse(readLease, headerCtx);
      }
      quota.consume("rows_read", 4);
      const q2 = new URLSearchParams();
      const limit = url.searchParams.get("limit");
      const offset = url.searchParams.get("offset");
      if (limit !== null) {
        if (!/^\d{1,4}$/.test(limit)) throw new LecError("E-1103", "limit must be an integer 0..100");
        q2.set("limit", String(Math.min(100, Number(limit))));
      }
      if (offset !== null) {
        if (!/^\d{1,9}$/.test(offset)) throw new LecError("E-1103", "offset must be a non-negative integer");
        q2.set("offset", offset);
      }
      const r = await doRpc(env, `/internal/pools?${q2.toString()}`);
      if (r.status !== 200) throw mapDoError(r);
      headerCtx = buildHeaderContext(env, quota, headerCtx.genesisHash);
      return finalize(jsonResponse2(200, r.body, headerCtx, { "Cache-Control": "public, max-age=5" }), headerCtx);
    }
    if (method === "GET" && path === "/v1/pools/quote") {
      const readLease = await quota.acquire("rows_read");
      if (!readLease.ok) {
        headerCtx = baseCtx();
        return breakerResponse(readLease, headerCtx);
      }
      quota.consume("rows_read", 2);
      const pairId = (url.searchParams.get("pair_id") ?? "").toLowerCase();
      const direction = url.searchParams.get("direction") ?? "0";
      const amountIn = url.searchParams.get("amount_in") ?? "";
      if (!/^[0-9a-f]{64}$/.test(pairId)) throw new LecError("E-1103", "pair_id must be 64-hex");
      if (direction !== "0" && direction !== "1") throw new LecError("E-1103", "direction must be 0 or 1");
      if (!/^\d{1,17}$/.test(amountIn)) throw new LecError("E-1103", "amount_in must be a decimal integer");
      const r = await doRpc(env, `/internal/pools/quote?pair_id=${pairId}&direction=${direction}&amount_in=${amountIn}`);
      if (r.status !== 200) throw mapDoError(r);
      headerCtx = buildHeaderContext(env, quota, headerCtx.genesisHash);
      return finalize(jsonResponse2(200, r.body, headerCtx, { "Cache-Control": "public, max-age=2" }), headerCtx);
    }
    const poolM = /^\/v1\/pools\/([0-9a-f]{64})$/.exec(path);
    if (method === "GET" && poolM) {
      const readLease = await quota.acquire("rows_read");
      if (!readLease.ok) {
        headerCtx = baseCtx();
        return breakerResponse(readLease, headerCtx);
      }
      quota.consume("rows_read", 2);
      const r = await doRpc(env, `/internal/pools/${poolM[1]}`);
      if (r.status !== 200) throw mapDoError(r);
      headerCtx = buildHeaderContext(env, quota, headerCtx.genesisHash);
      return finalize(jsonResponse2(200, r.body, headerCtx, { "Cache-Control": "public, max-age=5" }), headerCtx);
    }
    const tokenM = /^\/v1\/tokens\/([0-9a-f]{64})$/.exec(path);
    if (method === "GET" && tokenM) {
      const readLease = await quota.acquire("rows_read");
      if (!readLease.ok) {
        headerCtx = baseCtx();
        return breakerResponse(readLease, headerCtx);
      }
      quota.consume("rows_read", 2);
      const r = await doRpc(env, `/internal/tokens/${tokenM[1]}`);
      if (r.status !== 200) throw mapDoError(r);
      headerCtx = buildHeaderContext(env, quota, headerCtx.genesisHash);
      return finalize(jsonResponse2(200, r.body, headerCtx, { "Cache-Control": "public, max-age=5" }), headerCtx);
    }
    if (method === "POST" && path === "/v1/submit") {
      const submitCt = (request.headers.get("content-type") ?? "").split(";")[0].trim().toLowerCase();
      if (LEGACY_SUBMIT_MEDIA_TYPES.includes(submitCt)) {
        await assertLegacyEndpointOpen(env, `POST /v1/submit (${submitCt})`);
      }
      if (submitCt === LECUNSHIELD1_MEDIA_TYPE) {
        throw new LecError(
          "E-1103",
          "UNSHIELD_DISABLED: Unshield (z\u2192t) requires ShieldedActionCircuit v2 (recipient binding in the proof) \u2014 not available in Stage 1",
          { httpStatus: 501 }
        );
      }
      if (!SUBMIT_ALLOWED_CONTENT_TYPES.includes(submitCt)) {
        throw new LecError(
          "E-1103",
          `UNSUPPORTED_MEDIA_TYPE: /v1/submit requires Content-Type one of ${SUBMIT_ALLOWED_CONTENT_TYPES.join(", ")} (got ${submitCt === "" ? "none" : submitCt})`,
          { httpStatus: 415 }
        );
      }
      const bodyCap = submitCt === LECSHIELD1_MEDIA_TYPE ? LECT1_SHIELD_MAX_TX_BYTES : submitCt === LECS2_MEDIA_TYPE || submitCt === LECUNSHIELD2_MEDIA_TYPE ? LECS2_SUBMIT_MAX_BYTES : submitCt === LECTK1_MEDIA_TYPE ? LECTK1_SUBMIT_MAX_BYTES : submitCt === LECAMM1_MEDIA_TYPE ? LECAMM1_SUBMIT_MAX_BYTES : submitCt === LECS3_MEDIA_TYPE ? LECS3_MAX_BUNDLE_BYTES : submitCt === LECM3_MEDIA_TYPE || submitCt === LECM3_MEDIA_TYPE_ALIAS ? LECM3_MAX_BUNDLE_BYTES : submitCt === LECMA1_MEDIA_TYPE ? LECMA1_MAX_BYTES : MAX_TX_BODY_BYTES;
      const declared = request.headers.get("content-length");
      if (declared !== null) {
        const n = Number(declared);
        if (!Number.isFinite(n) || n < 0 || n > bodyCap) {
          throw new LecError("E-1106", `PAYLOAD_TOO_LARGE: content-length ${declared} exceeds ${bodyCap} B`);
        }
      }
      const buf = await readBodyCapped(request, bodyCap);
      const isV3Media = submitCt === LECS3_MEDIA_TYPE || submitCt === LECM3_MEDIA_TYPE || submitCt === LECM3_MEDIA_TYPE_ALIAS || submitCt === LECMA1_MEDIA_TYPE;
      if (isV3Media || hasLecs3Magic(buf) || hasLecm3Magic(buf) || hasLecma1Magic(buf)) {
        if (submitCt === LECS3_MEDIA_TYPE) {
          if (!hasLecs3Magic(buf)) {
            throw new LecError("E-1103", `MEDIA_MAGIC_MISMATCH: ${LECS3_MEDIA_TYPE} requires magic LECS3`);
          }
        } else if (submitCt === LECM3_MEDIA_TYPE || submitCt === LECM3_MEDIA_TYPE_ALIAS) {
          if (!hasLecm3Magic(buf)) {
            throw new LecError("E-1103", `MEDIA_MAGIC_MISMATCH: ${submitCt} requires magic LECM3`);
          }
        } else if (submitCt === LECMA1_MEDIA_TYPE) {
          if (!hasLecma1Magic(buf)) {
            throw new LecError("E-1103", `MEDIA_MAGIC_MISMATCH: ${LECMA1_MEDIA_TYPE} requires magic LECMA1`);
          }
        } else {
          throw new LecError(
            "E-1103",
            `MEDIA_MAGIC_MISMATCH: MASP v3 item requires Content-Type ${LECS3_MEDIA_TYPE}, ${LECM3_MEDIA_TYPE} or ${LECMA1_MEDIA_TYPE}, got ${submitCt}`
          );
        }
        let lecs3 = null;
        let lecm3 = null;
        let lecma1 = null;
        if (hasLecs3Magic(buf)) lecs3 = parseLecs3(buf);
        else if (hasLecm3Magic(buf)) lecm3 = parseLecm3(buf);
        else lecma1 = parseLecma1(buf);
        let mintNote = null;
        if (lecma1) {
          const body = lecma1.body;
          if (lecma1.op === LECMA1_OP_MINT || lecma1.op === LECMA1_OP_CREATE_ASSET && body.hasMint === true) {
            if (!body.mintBundle) {
              throw new LecError("E-1103", "MASP_V3_WIRE: LECMA1 mint op requires a 264 B embedded mint bundle");
            }
            mintNote = parseMintNoteBundle(body.mintBundle);
          }
        }
        const pre3 = await doRpc(env, "/internal/masp/precheck", {
          method: "POST",
          body: { bytes_hex: toHex(buf) }
        });
        if (pre3.status !== 200) throw mapDoError(pre3);
        const pre3Body = pre3.body ?? {};
        let sigVerified = false;
        if (pre3Body.duplicate !== true) {
          if (lecma1) {
            if (lecma1.op === LECMA1_OP_CREATE_ASSET) {
              const creatorPk = lecma1.body.creatorOtPk;
              const sig = await verifyLecma1Signature(lecma1, creatorPk);
              if (!sig.ok) throw new LecError("E-1103", `PROOF_INVALID: LECMA1 ${sig.reason ?? "signature invalid"}`);
              sigVerified = true;
            } else {
              if (!pre3Body.signer_pk_hex) {
                throw new LecError("E-1122", "MINT_NOT_AUTHORIZED: mint authority is renounced or unknown", { httpStatus: 403 });
              }
              const sig = await verifyLecma1Signature(lecma1, fromHex(pre3Body.signer_pk_hex));
              if (!sig.ok) throw new LecError("E-1103", `PROOF_INVALID: LECMA1 ${sig.reason ?? "signature invalid"}`);
              sigVerified = true;
            }
          }
          const chainGenesisHex = (env.GENESIS_HASH ?? headerCtx.genesisHash).toLowerCase();
          if (lecm3) {
            let opPk = null;
            try {
              opPk = await resolveFaucetOperatorPubkey(env);
            } catch (err) {
              if (err instanceof LecError) throw err;
              throw new LecError("E-1103", `FAUCET_OPERATOR_KEY_INVALID: ${err instanceof Error ? err.message : String(err)}`);
            }
            if (!opPk) {
              throw new LecError("E-1103", "FAUCET_OPERATOR_KEY_UNCONFIGURED: cannot verify a LECM3 voucher without the pinned faucet operator pubkey");
            }
            const vs = await verifyLecm3VoucherSignature(lecm3, {
              genesisHash: fromHex(chainGenesisHex),
              operatorPubkeyHex: opPk
            });
            if (!vs.ok) throw new LecError("E-1103", `PROOF_INVALID: LECM3 ${vs.reason ?? "voucher signature invalid"}`);
          }
          let gate3 = { ok: true, code: 0, tag: "no_proof" };
          const feeBundle = lecma1 && lecma1.op === LECMA1_OP_CREATE_ASSET ? parseLecs3(lecma1.body.feeBundle) : null;
          if (lecs3 || lecm3 || feeBundle || mintNote) {
            const srv3 = await resolveShieldedV3Verifier(env);
            if (srv3.kind === "failed") throw new LecError("E-1114", `VERIFIER_UNAVAILABLE: ${srv3.message}`);
            if (srv3.kind === "none") {
              throw new LecError("E-1114", "VERIFIER_UNAVAILABLE: no MASP v3 proof verifier configured");
            }
            if (lecs3) gate3 = srv3.verifier.verifyLecs3(lecs3);
            else if (lecm3) gate3 = srv3.verifier.verifyLecm3(lecm3, fromHex(chainGenesisHex));
            if (!gate3.ok) throw shieldedV3GateError(gate3);
            if (feeBundle) {
              const g2 = srv3.verifier.verifyLecs3(feeBundle);
              if (!g2.ok) throw shieldedV3GateError(g2);
            }
            if (mintNote) {
              const g2 = srv3.verifier.verifyMintNote(mintNote);
              if (!g2.ok) throw shieldedV3GateError(g2);
            }
          }
        }
        const writeLease3 = await quota.acquire("rows_written");
        if (!writeLease3.ok) {
          headerCtx = baseCtx();
          return finalize(breakerResponse(writeLease3, headerCtx), headerCtx);
        }
        quota.consume("rows_written", 2);
        const r3 = await doRpc(env, "/internal/submit-masp", {
          method: "POST",
          body: { bytes_hex: toHex(buf), verified: true, sig_verified: sigVerified, nowSec: nowOf(env) }
        });
        if (r3.status !== 202 && r3.status !== 200) throw mapDoError(r3);
        headerCtx = buildHeaderContext(env, quota, headerCtx.genesisHash);
        return finalize(jsonResponse2(202, r3.body, headerCtx, { "Cache-Control": "no-store" }), headerCtx);
      }
      const isV2Media = submitCt === LECS2_MEDIA_TYPE || submitCt === LECUNSHIELD2_MEDIA_TYPE;
      if (isV2Media || hasShieldedV2Magic(buf)) {
        if (!isV2Media) {
          throw new LecError(
            "E-1103",
            `MEDIA_MAGIC_MISMATCH: LECS2 shielded bundle requires Content-Type ${LECUNSHIELD2_MEDIA_TYPE} (unshield) or ${LECS2_MEDIA_TYPE} (z\u2192z), got ${submitCt}`
          );
        }
        if (!hasShieldedV2Magic(buf)) {
          throw new LecError("E-1103", `MEDIA_MAGIC_MISMATCH: ${submitCt} requires magic LECS2`);
        }
        if (buf.length > SHIELDED_V2_MAX_BUNDLE_BYTES) {
          throw new LecError(
            "E-1106",
            `PAYLOAD_TOO_LARGE: LECS2 bundle ${buf.length} B exceeds ${SHIELDED_V2_MAX_BUNDLE_BYTES} B`
          );
        }
        const sb2 = parseShieldedBundleV2(buf);
        const policy2 = checkShieldedV2Policy(sb2);
        if (!policy2.ok) throw new LecError("E-1103", policy2.message);
        if (submitCt === LECUNSHIELD2_MEDIA_TYPE && sb2.unshieldAmountLem === 0n) {
          throw new LecError(
            "E-1103",
            `MEDIA_MAGIC_MISMATCH: ${LECUNSHIELD2_MEDIA_TYPE} requires an Unshield exit bundle (unshield_amount_lem > 0, action_kind 0x01)`
          );
        }
        if (submitCt === LECS2_MEDIA_TYPE && sb2.unshieldAmountLem > 0n) {
          throw new LecError(
            "E-1103",
            `MEDIA_MAGIC_MISMATCH: ${LECS2_MEDIA_TYPE} requires a z\u2192z bundle (unshield_amount_lem == 0, action_kind 0x00); use ${LECUNSHIELD2_MEDIA_TYPE} for exits`
          );
        }
        const preRes = await doRpc(env, "/internal/shield-v2-precheck", {
          method: "POST",
          body: { bytes_hex: toHex(buf) }
        });
        if (preRes.status !== 200) throw mapDoError(preRes);
        const preBody = preRes.body ?? {};
        const tipHeight = typeof preBody.tip_height === "number" ? preBody.tip_height : 0;
        if (isShieldedV2DeadlineExpired(sb2, tipHeight)) {
          throw new LecError(
            "E-1103",
            `DEADLINE_EXPIRED: LECS2 deadline_height ${sb2.deadlineHeight.toString()} < current_height ${tipHeight}`,
            { httpStatus: 400 }
          );
        }
        const srv2 = await resolveShieldedV2Verifier(env);
        if (srv2.kind === "failed") {
          throw new LecError("E-1114", `VERIFIER_UNAVAILABLE: ${srv2.message}`);
        }
        if (srv2.kind === "none") {
          throw new LecError("E-1114", "VERIFIER_UNAVAILABLE: no shielded v2 proof verifier configured");
        }
        const gate2 = srv2.verifier.verifyBundle(sb2);
        if (!gate2.ok) throw shieldedV2GateError(gate2);
        const writeLease2 = await quota.acquire("rows_written");
        if (!writeLease2.ok) {
          headerCtx = baseCtx();
          return finalize(breakerResponse(writeLease2, headerCtx), headerCtx);
        }
        quota.consume("rows_written", 2);
        const r2 = await doRpc(env, "/internal/submit-shielded", {
          method: "POST",
          body: { bytes_hex: toHex(buf), verified: true, v2: true, nowSec: nowOf(env) }
        });
        if (r2.status !== 202 && r2.status !== 200) throw mapDoError(r2);
        headerCtx = buildHeaderContext(env, quota, headerCtx.genesisHash);
        return finalize(jsonResponse2(202, r2.body, headerCtx, { "Cache-Control": "no-store" }), headerCtx);
      }
      if (hasLectK1Magic(buf)) {
        if (submitCt !== LECTK1_MEDIA_TYPE) {
          throw new LecError(
            "E-1103",
            `MEDIA_MAGIC_MISMATCH: LECTK1 token tx requires Content-Type ${LECTK1_MEDIA_TYPE}, got ${submitCt}`
          );
        }
        const tx = parseLectK1Tx(buf);
        if (env.GENESIS_HASH && toHex(tx.genesisHash) !== env.GENESIS_HASH.toLowerCase()) {
          throw new LecError("E-1103", "GENESIS_MISMATCH: tx genesis_hash does not match this chain");
        }
        if (env.CHAIN_ID && toHex(tx.chainIdHash) !== toHex(chainIdHashOf(env.CHAIN_ID))) {
          throw new LecError("E-1103", "CHAIN_ID_MISMATCH: chain_id_hash does not match this chain");
        }
        const sig = await verifyLectK1Signature(tx);
        if (!sig.ok) throw new LecError("E-1103", `PROOF_INVALID: ${sig.reason ?? "LECTK1 Ed25519 signature invalid"}`);
        const writeLease2 = await quota.acquire("rows_written");
        if (!writeLease2.ok) {
          headerCtx = baseCtx();
          return finalize(breakerResponse(writeLease2, headerCtx), headerCtx);
        }
        quota.consume("rows_written", 2);
        const r2 = await doRpc(env, "/internal/submit-public", {
          method: "POST",
          body: { bytes_hex: toHex(buf), verified: true, source: "asset", nowSec: nowOf(env) }
        });
        if (r2.status !== 202 && r2.status !== 200) throw mapDoError(r2);
        headerCtx = buildHeaderContext(env, quota, headerCtx.genesisHash);
        return finalize(jsonResponse2(202, r2.body, headerCtx, { "Cache-Control": "no-store" }), headerCtx);
      }
      if (hasLecAmm1Magic(buf)) {
        if (submitCt !== LECAMM1_MEDIA_TYPE) {
          throw new LecError(
            "E-1103",
            `MEDIA_MAGIC_MISMATCH: LECAMM1 AMM tx requires Content-Type ${LECAMM1_MEDIA_TYPE}, got ${submitCt}`
          );
        }
        const tx = parseLecAmm1Tx(buf);
        if (env.GENESIS_HASH && toHex(tx.genesisHash) !== env.GENESIS_HASH.toLowerCase()) {
          throw new LecError("E-1103", "GENESIS_MISMATCH: tx genesis_hash does not match this chain");
        }
        if (env.CHAIN_ID && toHex(tx.chainIdHash) !== toHex(chainIdHashOf(env.CHAIN_ID))) {
          throw new LecError("E-1103", "CHAIN_ID_MISMATCH: chain_id_hash does not match this chain");
        }
        const sig = await verifyLecAmm1Signature(tx);
        if (!sig.ok) throw new LecError("E-1103", `PROOF_INVALID: ${sig.reason ?? "LECAMM1 Ed25519 signature invalid"}`);
        const writeLease2 = await quota.acquire("rows_written");
        if (!writeLease2.ok) {
          headerCtx = baseCtx();
          return finalize(breakerResponse(writeLease2, headerCtx), headerCtx);
        }
        quota.consume("rows_written", 2);
        const r2 = await doRpc(env, "/internal/submit-public", {
          method: "POST",
          body: { bytes_hex: toHex(buf), verified: true, source: "amm", nowSec: nowOf(env) }
        });
        if (r2.status !== 202 && r2.status !== 200) throw mapDoError(r2);
        headerCtx = buildHeaderContext(env, quota, headerCtx.genesisHash);
        return finalize(jsonResponse2(202, r2.body, headerCtx, { "Cache-Control": "no-store" }), headerCtx);
      }
      if (submitCt === LECTK1_MEDIA_TYPE || submitCt === LECAMM1_MEDIA_TYPE) {
        throw new LecError(
          "E-1103",
          `MEDIA_MAGIC_MISMATCH: ${submitCt} requires its matching magic (${submitCt === LECTK1_MEDIA_TYPE ? "LECTK1" : "LECAMM1"})`
        );
      }
      if (hasLect1Magic(buf) && buf.length > 6 && buf[6] === LECT1_KIND_SHIELD && submitCt !== LECSHIELD1_MEDIA_TYPE) {
        throw new LecError(
          "E-1103",
          `MEDIA_MAGIC_MISMATCH: Shield (LECT1 kind=3) requires Content-Type ${LECSHIELD1_MEDIA_TYPE}, got ${submitCt}`
        );
      }
      if ((submitCt === LECSHIELD1_MEDIA_TYPE || submitCt === "application/lect1") && hasShieldedMagic(buf)) {
        throw new LecError(
          "E-1103",
          `MEDIA_MAGIC_MISMATCH: LECS1 shielded bundle requires Content-Type application/lecs1, got ${submitCt}`
        );
      }
      if (hasShieldedMagic(buf)) {
        if (buf.length > SHIELDED_MAX_BUNDLE_BYTES) {
          throw new LecError("E-1106", `PAYLOAD_TOO_LARGE: shielded bundle ${buf.length} B exceeds ${SHIELDED_MAX_BUNDLE_BYTES} B`);
        }
        const sb = parseShieldedBundle(buf);
        const anchorRes = await doRpc(env, "/internal/shielded/anchor-check", {
          method: "POST",
          body: { anchors: sb.actions.map((a) => toHex(a.anchor)) }
        });
        if (anchorRes.status !== 200) throw mapDoError(anchorRes);
        const srv = await resolveShieldedVerifier(env);
        if (srv.kind === "failed") {
          throw new LecError("E-1114", `VERIFIER_UNAVAILABLE: ${srv.message}`);
        }
        if (srv.kind === "none") {
          throw new LecError("E-1114", "VERIFIER_UNAVAILABLE: no shielded proof verifier configured");
        }
        const gateResult = srv.verifier.verifyBundle(sb);
        if (!gateResult.ok) throw shieldedGateError(gateResult);
        const writeLease2 = await quota.acquire("rows_written");
        if (!writeLease2.ok) {
          headerCtx = baseCtx();
          return finalize(breakerResponse(writeLease2, headerCtx), headerCtx);
        }
        quota.consume("rows_written", 2);
        const r2 = await doRpc(env, "/internal/submit-shielded", {
          method: "POST",
          body: { bytes_hex: toHex(buf), verified: true, nowSec: nowOf(env) }
        });
        if (r2.status !== 202 && r2.status !== 200) throw mapDoError(r2);
        headerCtx = buildHeaderContext(env, quota, headerCtx.genesisHash);
        return finalize(jsonResponse2(202, r2.body, headerCtx, { "Cache-Control": "no-store" }), headerCtx);
      }
      if (hasLect1Magic(buf)) {
        if (submitCt === LECSHIELD1_MEDIA_TYPE && (buf.length < 8 || buf[6] !== LECT1_KIND_SHIELD)) {
          throw new LecError(
            "E-1103",
            `MEDIA_MAGIC_MISMATCH: ${LECSHIELD1_MEDIA_TYPE} requires LECT1 v1 kind=${LECT1_KIND_SHIELD} (got kind ${buf.length > 6 ? buf[6] : -1})`
          );
        }
        if (submitCt === LECSHIELD1_MEDIA_TYPE && buf.length > LECT1_SHIELD_MAX_TX_BYTES) {
          throw new LecError("E-1106", `PAYLOAD_TOO_LARGE: shield tx ${buf.length} B exceeds ${LECT1_SHIELD_MAX_TX_BYTES} B`);
        }
        if (buf.length > LECT1_MAX_TX_BYTES) {
          throw new LecError("E-1106", `PAYLOAD_TOO_LARGE: LECT1 tx ${buf.length} B exceeds ${LECT1_MAX_TX_BYTES} B`);
        }
        const tx = parseLect1Tx(buf);
        if (tx.kind === LECT1_KIND_SHIELD && submitCt !== LECSHIELD1_MEDIA_TYPE) {
          throw new LecError(
            "E-1103",
            `MEDIA_MAGIC_MISMATCH: Shield (LECT1 kind=3) requires Content-Type ${LECSHIELD1_MEDIA_TYPE}, got ${submitCt}`
          );
        }
        if (tx.kind === LECT1_KIND_MINT) {
          throw new LecError("E-1103", "MINT_NOT_ALLOWED: mints are only created by the faucet flow (POST /v1/faucet)", {
            httpStatus: 403
          });
        }
        if (env.GENESIS_HASH && toHex(tx.genesisHash) !== env.GENESIS_HASH.toLowerCase()) {
          throw new LecError("E-1103", "GENESIS_MISMATCH: tx genesis_hash does not match this chain");
        }
        const sig = await verifyLect1Signatures(tx);
        if (!sig.ok) throw new LecError("E-1103", `PROOF_INVALID: ${sig.reason ?? "LECT1 Ed25519 signature invalid"}`);
        const writeLease2 = await quota.acquire("rows_written");
        if (!writeLease2.ok) {
          headerCtx = baseCtx();
          return finalize(breakerResponse(writeLease2, headerCtx), headerCtx);
        }
        quota.consume("rows_written", 2);
        const r2 = await doRpc(env, "/internal/submit-public", {
          method: "POST",
          body: { bytes_hex: toHex(buf), verified: true, source: "public", nowSec: nowOf(env) }
        });
        if (r2.status !== 202 && r2.status !== 200) throw mapDoError(r2);
        headerCtx = buildHeaderContext(env, quota, headerCtx.genesisHash);
        return finalize(jsonResponse2(202, r2.body, headerCtx, { "Cache-Control": "no-store" }), headerCtx);
      }
      if (submitCt === LECSHIELD1_MEDIA_TYPE || submitCt === "application/lect1") {
        throw new LecError(
          "E-1103",
          `MEDIA_MAGIC_MISMATCH: ${submitCt} requires magic LECT1 (LECT1 kind=${submitCt === LECSHIELD1_MEDIA_TYPE ? LECT1_KIND_SHIELD : 1})`
        );
      }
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
        // Phase 8 Wave 2A: verified pending LECT1 txs to pack into a LECBLK2 block.
        // Phase 8B Wave 3: verified pending LECS1 shielded bundles (≤ 2, weight ≤ 8)
        // to pack into a LECBLK3 block.
        // Phase 8B Wave 7C-3: signed pending LECSM1 shielded mints (≤ 4) → LECBLK4.
        pending: {
          public_hex: Array.isArray(wt.pending?.public_hex) ? wt.pending.public_hex : [],
          shielded_hex: Array.isArray(wt.pending?.shielded_hex) ? wt.pending.shielded_hex : [],
          shielded_mints_hex: Array.isArray(wt.pending?.shielded_mints_hex) ? wt.pending.shielded_mints_hex : [],
          masp_hex: Array.isArray(wt.pending?.masp_hex) ? wt.pending.masp_hex : [],
          masp_count: Array.isArray(wt.pending?.masp_hex) ? wt.pending.masp_hex.length : 0
        },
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
      const publicTxsRaw = block.publicTxs ?? [];
      if (publicTxsRaw.length > PUBLIC_BLOCK_MAX_TXS) {
        throw new LecError("E-1112", `block carries ${publicTxsRaw.length} public txs > ${PUBLIC_BLOCK_MAX_TXS}`);
      }
      for (let i = 0; i < publicTxsRaw.length; i++) {
        const anyTx = parsePublicTxAny(publicTxsRaw[i]);
        if (anyTx.family !== "lect1") {
          const tok = anyTx.family === "lectk1" ? anyTx.lectk1 : anyTx.lecamm1;
          if (env.CHAIN_ID && toHex(tok.chainIdHash) !== toHex(chainIdHashOf(env.CHAIN_ID))) {
            throw new LecError("E-1103", "CHAIN_ID_MISMATCH: token tx chain_id_hash does not match this chain");
          }
          if (anyTx.family === "lecamm1") {
            if (block.header.height > anyTx.expiryHeight) {
              throw new LecError("E-1103", `LECAMM_EXPIRED: public tx ${i} deadline expired at height ${anyTx.expiryHeight.toString()}`);
            }
          } else if (anyTx.expiryHeight !== 0n && block.header.height > anyTx.expiryHeight) {
            throw new LecError("E-1103", `LECTK1_EXPIRED: public tx ${i} expired at height ${anyTx.expiryHeight.toString()}`);
          }
          const sigTok = await verifyPublicTxAny(anyTx);
          if (!sigTok.ok) throw new LecError("E-1103", `PROOF_INVALID: public tx ${i} ${sigTok.reason ?? "Ed25519 signature invalid"}`);
          continue;
        }
        const tx = anyTx.lect1;
        if (tx.kind === LECT1_KIND_MINT && !isFaucetEnabled(env)) {
          throw new LecError("E-1103", "FAUCET_DISABLED: mint tx in block but the testnet faucet is disabled");
        }
        if (tx.expiryHeight !== 0n && block.header.height > tx.expiryHeight) {
          throw new LecError("E-1103", `LECT1_EXPIRED: public tx ${i} expired at height ${tx.expiryHeight.toString()}`);
        }
        const sig = await verifyLect1Signatures(tx);
        if (!sig.ok) throw new LecError("E-1103", `PROOF_INVALID: public tx ${i} ${sig.reason ?? "Ed25519 signature invalid"}`);
      }
      const shieldedRaw = block.shieldedBundles ?? [];
      if (shieldedRaw.length > SHIELDED_MAX_BUNDLES_PER_BLOCK) {
        throw new LecError(
          "E-1112",
          `block carries ${shieldedRaw.length} shielded bundles > ${SHIELDED_MAX_BUNDLES_PER_BLOCK}`
        );
      }
      const parsedShielded = [];
      const parsedShieldedV2 = [];
      const parsedShieldedAll = [];
      let shieldedWeight = 0;
      for (let i = 0; i < shieldedRaw.length; i++) {
        const rawSb = shieldedRaw[i];
        if (hasShieldedV2Magic(rawSb)) {
          const sb2 = parseShieldedBundleV2(rawSb);
          const policy2 = checkShieldedV2Policy(sb2);
          if (!policy2.ok) throw new LecError("E-1103", policy2.message);
          if (isShieldedV2DeadlineExpired(sb2, block.header.height)) {
            throw new LecError(
              "E-1103",
              `DEADLINE_EXPIRED: LECS2 shielded bundle ${i} deadline_height ${sb2.deadlineHeight.toString()} < block height ${block.header.height.toString()}`,
              { httpStatus: 400 }
            );
          }
          parsedShieldedV2.push(sb2);
          parsedShieldedAll.push({ v: 2, sb: sb2 });
          shieldedWeight += sb2.actionWeight;
        } else {
          const sb = parseShieldedBundle(rawSb);
          const policy = checkShieldedPolicy(sb);
          if (!policy.ok) throw new LecError("E-1103", policy.message);
          parsedShielded.push(sb);
          parsedShieldedAll.push({ v: 1, sb });
          shieldedWeight += sb.actionWeight;
        }
      }
      if (shieldedWeight > SHIELDED_MAX_ACTION_WEIGHT) {
        throw new LecError(
          "E-1112",
          `shielded action weight ${shieldedWeight} > MAX_ACTION_WEIGHT=${SHIELDED_MAX_ACTION_WEIGHT}`
        );
      }
      const activeVersion = Number(env.CIRCUIT_VERSION ?? String(ACTIVE_CIRCUIT_VERSION));
      for (const b of parsedBundles) {
        if (b.circuitVersion !== activeVersion) {
          throw new LecError(
            "E-1109",
            `UNKNOWN_CIRCUIT_VERSION: bundle circuit_version ${b.circuitVersion} != active ${activeVersion}`
          );
        }
      }
      const shieldedMintsRaw = block.shieldedMints ?? [];
      if (shieldedMintsRaw.length > SHIELDED_MAX_MINTS_WIRE) {
        throw new LecError("E-1112", `block carries ${shieldedMintsRaw.length} shielded mints > ${SHIELDED_MAX_MINTS_WIRE}`);
      }
      const parsedMints = shieldedMintsRaw.map((m) => parseShieldedMintRecord(m));
      if (parsedMints.length > 0 && !isFaucetEnabled(env)) {
        throw new LecError("E-1103", "FAUCET_DISABLED: shielded mint in block but the testnet faucet is disabled");
      }
      const maspRaw = block.maspItems ?? [];
      if (maspRaw.length > MAX_MASP_PROOFS_PER_BLOCK2) {
        throw new LecError(
          "E-1115",
          `BLOCK_CPU_BUDGET: block carries ${maspRaw.length} MASP v3 proofs > budget ${MAX_MASP_PROOFS_PER_BLOCK2}`
        );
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
        bundleCount: parsedBundles.length + publicTxsRaw.length + parsedShieldedAll.length + parsedMints.length + maspRaw.length,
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
      if (parsedShieldedAll.length > 0) {
        const anchorRes = await doRpc(env, "/internal/shielded/anchor-check", {
          method: "POST",
          body: { anchors: parsedShieldedAll.flatMap((it) => it.sb.actions.map((a) => toHex(a.anchor))) }
        });
        if (anchorRes.status !== 200) throw mapDoError(anchorRes);
        if (parsedShielded.length > 0) {
          const srv = await resolveShieldedVerifier(env);
          if (srv.kind === "failed") {
            throw new LecError("E-1114", `VERIFIER_UNAVAILABLE: ${srv.message}`);
          }
          if (srv.kind === "none") {
            throw new LecError("E-1114", "VERIFIER_UNAVAILABLE: no shielded proof verifier configured");
          }
          for (let i = 0; i < parsedShielded.length; i++) {
            const gateResult = srv.verifier.verifyBundle(parsedShielded[i]);
            if (!gateResult.ok) throw shieldedGateError(gateResult);
          }
        }
        if (parsedShieldedV2.length > 0) {
          const srv2 = await resolveShieldedV2Verifier(env);
          if (srv2.kind === "failed") {
            throw new LecError("E-1114", `VERIFIER_UNAVAILABLE: ${srv2.message}`);
          }
          if (srv2.kind === "none") {
            throw new LecError("E-1114", "VERIFIER_UNAVAILABLE: no shielded v2 proof verifier configured");
          }
          for (let i = 0; i < parsedShieldedV2.length; i++) {
            const gateResult2 = srv2.verifier.verifyBundle(parsedShieldedV2[i]);
            if (!gateResult2.ok) throw shieldedV2GateError(gateResult2);
          }
        }
      }
      const writeLease = await quota.acquire("rows_written");
      if (!writeLease.ok) {
        headerCtx = baseCtx();
        return breakerResponse(writeLease, headerCtx);
      }
      quota.consume("rows_written", 4);
      if (maspRaw.length > 0) {
        let srv3 = null;
        let proofWeight = 0;
        for (let i = 0; i < maspRaw.length; i++) {
          const item = maspRaw[i];
          if (hasLecma1Magic(item)) {
            const lm = parseLecma1(item);
            if (lm.op === LECMA1_OP_CREATE_ASSET) {
              const body = lm.body;
              proofWeight += body.hasMint ? 2 : 1;
            } else if (lm.op === LECMA1_OP_MINT) {
              proofWeight += 1;
            }
          } else if (hasLecs3Magic(item) || hasLecm3Magic(item)) {
            proofWeight += 1;
          } else {
            throw new LecError("E-1103", `BLOCK_WIRE: MASP v3 item ${i} has an unknown magic`);
          }
          if (proofWeight > MAX_MASP_PROOFS_PER_BLOCK2) {
            throw new LecError(
              "E-1115",
              `BLOCK_CPU_BUDGET: block carries ${proofWeight} MASP v3 Groth16 proofs > budget ${MAX_MASP_PROOFS_PER_BLOCK2}`
            );
          }
          if (hasLecma1Magic(item)) {
            const lm = parseLecma1(item);
            if (lm.op !== LECMA1_OP_CREATE_ASSET && lm.op !== LECMA1_OP_MINT) continue;
            if (!srv3) srv3 = await resolveShieldedV3Verifier(env);
            if (srv3.kind === "failed") throw new LecError("E-1114", `VERIFIER_UNAVAILABLE: ${srv3.message}`);
            if (srv3.kind === "none") throw new LecError("E-1114", "VERIFIER_UNAVAILABLE: no MASP v3 proof verifier configured");
            if (lm.op === LECMA1_OP_CREATE_ASSET) {
              const body = lm.body;
              const feeBundle = parseLecs3(body.feeBundle);
              const g3 = srv3.verifier.verifyLecs3(feeBundle);
              if (!g3.ok) throw shieldedV3GateError(g3);
              if (body.hasMint) {
                if (!body.mintBundle) throw new LecError("E-1103", "MASP_V3_WIRE: has_mint = 1 requires a 264 B mint bundle");
                const g32 = srv3.verifier.verifyMintNote(parseMintNoteBundle(body.mintBundle));
                if (!g32.ok) throw shieldedV3GateError(g32);
              }
            } else {
              const body = lm.body;
              const g3 = srv3.verifier.verifyMintNote(parseMintNoteBundle(body.mintBundle));
              if (!g3.ok) throw shieldedV3GateError(g3);
            }
            continue;
          }
          if (!srv3) srv3 = await resolveShieldedV3Verifier(env);
          if (srv3.kind === "failed") throw new LecError("E-1114", `VERIFIER_UNAVAILABLE: ${srv3.message}`);
          if (srv3.kind === "none") throw new LecError("E-1114", "VERIFIER_UNAVAILABLE: no MASP v3 proof verifier configured");
          let g2;
          if (hasLecs3Magic(item)) g2 = srv3.verifier.verifyLecs3(parseLecs3(item));
          else if (hasLecm3Magic(item)) g2 = srv3.verifier.verifyLecm3(parseLecm3(item), fromHex(win.chain.genesis_hash));
          else throw new LecError("E-1103", `BLOCK_WIRE: MASP v3 item ${i} has an unknown magic`);
          if (!g2.ok) throw shieldedV3GateError(g2);
        }
      }
      if (parsedMints.length > 0) {
        let opPk = null;
        try {
          opPk = await resolveFaucetOperatorPubkey(env);
        } catch (err) {
          if (err instanceof LecError) throw err;
          throw new LecError("E-1103", `FAUCET_OPERATOR_KEY_INVALID: ${err instanceof Error ? err.message : String(err)}`);
        }
        if (!opPk) {
          throw new LecError(
            "E-1103",
            "FAUCET_OPERATOR_KEY_UNCONFIGURED: cannot validate a shielded mint without the pinned faucet operator pubkey"
          );
        }
        for (let i = 0; i < parsedMints.length; i++) {
          const v = await verifyShieldedMintRecord(parsedMints[i], {
            chainId: win.chain.chain_id,
            networkId: win.chain.network_id,
            genesisHashHex: win.chain.genesis_hash,
            faucetOperatorPubkeyHex: opPk
          });
          if (!v.ok) {
            throw new LecError("E-1103", `MINT_SIG_INVALID: shielded mint ${i} ${v.reason}`);
          }
        }
      }
      const blockBodyRoot = computeBodyRootHex(block.bundles, publicTxsRaw, shieldedRaw, shieldedMintsRaw, maspRaw);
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
            public_txs: publicTxsRaw.map((p) => ({ bytes_hex: toHex(p) })),
            shielded_bundles: shieldedRaw.map((s) => ({ bytes_hex: toHex(s) })),
            shielded_mints: shieldedMintsRaw.map((m) => ({ bytes_hex: toHex(m) })),
            masp_items: maspRaw.map((m) => ({ bytes_hex: toHex(m), proof_verified: true, sig_verified: false })),
            body_root: blockBodyRoot,
            qc: null,
            transition: null
          },
          nowSec: nowOf(env)
        }
      });
      if (r.status !== 202 && r.status !== 200) throw mapDoError(r);
      const admitted = r.body ?? {};
      const finP = finalizeTip(env, nowOf(env)).catch(() => void 0);
      if (ctx.waitUntil) ctx.waitUntil(finP);
      else await finP;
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
    if (method === "POST" && path === "/v1/checkpoint") {
      const declared = request.headers.get("content-length");
      if (declared !== null) {
        const n = Number(declared);
        if (!Number.isFinite(n) || n < 0 || n > 65536) {
          throw new LecError("E-1106", `PAYLOAD_TOO_LARGE: checkpoint body ${declared} exceeds 65536 B`);
        }
      }
      const ct = (request.headers.get("content-type") ?? "").toLowerCase();
      if (!ct.startsWith("application/json")) {
        throw new LecError("E-1103", "INVALID_BODY: content-type must be application/json");
      }
      const raw = await readBodyCapped(request, 65536);
      let parsedBody;
      try {
        parsedBody = JSON.parse(new TextDecoder().decode(raw));
      } catch {
        throw new LecError("E-1103", "INVALID_BODY: checkpoint body must be valid JSON");
      }
      if (parsedBody === null || typeof parsedBody !== "object" || Array.isArray(parsedBody)) {
        throw new LecError("E-1103", "INVALID_BODY: checkpoint body must be a JSON object");
      }
      const writeLease = await quota.acquire("rows_written");
      if (!writeLease.ok) {
        headerCtx = baseCtx();
        return finalize(breakerResponse(writeLease, headerCtx), headerCtx);
      }
      quota.consume("rows_written", 2);
      const r = await doRpc(env, "/internal/finalize", {
        method: "POST",
        body: { ...parsedBody, nowSec: nowOf(env) }
      });
      if (r.status !== 200) throw mapDoError(r);
      headerCtx = buildHeaderContext(env, quota, headerCtx.genesisHash);
      return finalize(jsonResponse2(200, r.body, headerCtx, { "Cache-Control": "no-store" }), headerCtx);
    }
    if (method === "POST" && path === "/v1/sync") {
      const ct = (request.headers.get("content-type") ?? "").split(";")[0].trim().toLowerCase();
      if (ct !== "application/json") {
        throw new LecError("E-1103", "INVALID_BODY: content-type must be application/json", { httpStatus: 415 });
      }
      const declared = request.headers.get("content-length");
      if (declared !== null) {
        const n = Number(declared);
        if (!Number.isFinite(n) || n < 0 || n > MAX_SYNC_REQUEST_BYTES) {
          throw new LecError("E-1106", `PAYLOAD_TOO_LARGE: sync body ${declared} exceeds ${MAX_SYNC_REQUEST_BYTES} B`);
        }
      }
      const raw = await readBodyCapped(request, MAX_SYNC_REQUEST_BYTES);
      let parsedBody;
      try {
        parsedBody = JSON.parse(new TextDecoder().decode(raw));
      } catch {
        throw new LecError("E-1103", "INVALID_BODY: sync body must be valid JSON");
      }
      if (parsedBody === null || typeof parsedBody !== "object" || Array.isArray(parsedBody)) {
        throw new LecError("E-1103", "INVALID_BODY: sync body must be a JSON object");
      }
      const branchIn = parsedBody.branch;
      if (!Array.isArray(branchIn)) throw new LecError("E-1103", "INVALID_BODY: branch array required");
      if (branchIn.length > MAX_SYNC_BRANCH_BLOCKS2) {
        throw new LecError(
          "E-1106",
          `SYNC_BRANCH: branch too large (${branchIn.length} blocks > ${MAX_SYNC_BRANCH_BLOCKS2})`
        );
      }
      const parsedShieldedAll = [];
      const sanitizedBranch = [];
      let totalShieldedWeight = 0;
      let totalVerifyWeight = 0;
      for (let bi = 0; bi < branchIn.length; bi++) {
        const item = branchIn[bi];
        if (item === null || typeof item !== "object" || Array.isArray(item)) {
          throw new LecError("E-1103", `INVALID_BODY: branch[${bi}] must be an object`);
        }
        const itemObj = item;
        const rawBranchMasp = itemObj.masp_items;
        if (rawBranchMasp !== void 0 && (!Array.isArray(rawBranchMasp) || rawBranchMasp.length > 0)) {
          throw new LecError(
            "E-1103",
            `SYNC_BRANCH: branch block ${bi + 1} carries MASP v3 items (LECBLK5) \u2014 peer-branch sync for v3 items is disabled; use POST /v1/block`
          );
        }
        const rawShielded = itemObj.shielded_bundles ?? [];
        if (!Array.isArray(rawShielded)) {
          throw new LecError("E-1103", `SYNC_BRANCH: branch block ${bi + 1} shielded_bundles must be an array`);
        }
        if (rawShielded.length > SHIELDED_MAX_BUNDLES_PER_BLOCK) {
          throw new LecError(
            "E-1112",
            `SYNC_BRANCH: branch block ${bi + 1} carries ${rawShielded.length} shielded bundles > ${SHIELDED_MAX_BUNDLES_PER_BLOCK}`
          );
        }
        const sanitizedShielded = [];
        let blockShieldedWeight = 0;
        for (let si = 0; si < rawShielded.length; si++) {
          const s = rawShielded[si];
          if (!s || typeof s.bytes_hex !== "string") {
            throw new LecError("E-1103", `SYNC_BRANCH: branch block ${bi + 1} shielded bundle ${si} without bytes_hex`);
          }
          let bundleBytes;
          try {
            bundleBytes = fromHex(s.bytes_hex);
          } catch {
            throw new LecError("E-1103", `SYNC_BRANCH: branch block ${bi + 1} shielded bundle ${si} bytes_hex is not valid hex`);
          }
          const parsed = hasShieldedV2Magic(bundleBytes) ? parseShieldedBundleV2(bundleBytes) : parseShieldedBundle(bundleBytes);
          if (hasShieldedV2Magic(bundleBytes)) {
            const policy2 = checkShieldedV2Policy(parsed);
            if (!policy2.ok) throw new LecError("E-1103", policy2.message);
          }
          blockShieldedWeight += parsed.actionWeight;
          if (blockShieldedWeight > SHIELDED_MAX_ACTION_WEIGHT) {
            throw new LecError(
              "E-1112",
              `SYNC_BRANCH: branch block ${bi + 1} shielded action weight ${blockShieldedWeight} > MAX_ACTION_WEIGHT=${SHIELDED_MAX_ACTION_WEIGHT}`
            );
          }
          totalShieldedWeight += parsed.actionWeight;
          totalVerifyWeight += parsed.actionWeight;
          if (totalShieldedWeight > SHIELDED_MAX_ACTION_WEIGHT) {
            throw new LecError(
              "E-1112",
              `SYNC_BRANCH: total shielded action weight ${totalShieldedWeight} > MAX_ACTION_WEIGHT=${SHIELDED_MAX_ACTION_WEIGHT} per /v1/sync call`
            );
          }
          if (totalVerifyWeight > SYNC_MAX_VERIFY_WEIGHT) {
            throw new LecError(
              "E-1112",
              `SYNC_BRANCH: total verify weight ${totalVerifyWeight} > SYNC_MAX_VERIFY_WEIGHT=${SYNC_MAX_VERIFY_WEIGHT} per /v1/sync call`
            );
          }
          parsedShieldedAll.push({ blockIndex: bi, bundleIndex: si, parsed });
          sanitizedShielded.push({ bytes_hex: toHex(bundleBytes), proof_verified: true });
        }
        const rawMints = itemObj.shielded_mints ?? [];
        if (!Array.isArray(rawMints)) {
          throw new LecError("E-1103", `SYNC_BRANCH: branch block ${bi + 1} shielded_mints must be an array`);
        }
        if (rawMints.length > SHIELDED_MAX_MINTS_WIRE) {
          throw new LecError(
            "E-1112",
            `SYNC_BRANCH: branch block ${bi + 1} carries ${rawMints.length} shielded mints > ${SHIELDED_MAX_MINTS_WIRE}`
          );
        }
        const sanitizedMints = [];
        for (let mi = 0; mi < rawMints.length; mi++) {
          const mm = rawMints[mi];
          if (!mm || typeof mm.bytes_hex !== "string") {
            throw new LecError("E-1103", `SYNC_BRANCH: branch block ${bi + 1} shielded mint ${mi} without bytes_hex`);
          }
          let mintBytes;
          try {
            mintBytes = fromHex(mm.bytes_hex);
          } catch {
            throw new LecError("E-1103", `SYNC_BRANCH: branch block ${bi + 1} shielded mint ${mi} bytes_hex is not valid hex`);
          }
          parseShieldedMintRecord(mintBytes);
          sanitizedMints.push({ bytes_hex: toHex(mintBytes) });
        }
        const rest = { ...itemObj };
        delete rest.shielded_bundles;
        delete rest.shielded_mints;
        delete rest.proof_verified;
        if (sanitizedShielded.length > 0) rest.shielded_bundles = sanitizedShielded;
        if (sanitizedMints.length > 0) rest.shielded_mints = sanitizedMints;
        const rawBranchPublic = itemObj.public_txs ?? [];
        if (!Array.isArray(rawBranchPublic)) {
          throw new LecError("E-1103", `SYNC_BRANCH: branch block ${bi + 1} public_txs must be an array`);
        }
        if (rawBranchPublic.length > PUBLIC_BLOCK_MAX_TXS) {
          throw new LecError(
            "E-1112",
            `SYNC_BRANCH: branch block ${bi + 1} carries ${rawBranchPublic.length} public txs > ${PUBLIC_BLOCK_MAX_TXS}`
          );
        }
        for (let pi = 0; pi < rawBranchPublic.length; pi++) {
          const pp = rawBranchPublic[pi];
          if (!pp || typeof pp.bytes_hex !== "string") {
            throw new LecError("E-1103", `SYNC_BRANCH: branch block ${bi + 1} public tx ${pi} without bytes_hex`);
          }
          let pBytes;
          try {
            pBytes = fromHex(pp.bytes_hex);
          } catch {
            throw new LecError("E-1103", `SYNC_BRANCH: branch block ${bi + 1} public tx ${pi} bytes_hex is not valid hex`);
          }
          if (pBytes.length > LECT1_MAX_TX_BYTES) {
            throw new LecError("E-1106", `PAYLOAD_TOO_LARGE: branch block ${bi + 1} public tx ${pi} exceeds ${LECT1_MAX_TX_BYTES} B`);
          }
          const ptx = parseLect1Tx(pBytes);
          if (ptx.kind === LECT1_KIND_SHIELD) {
            totalVerifyWeight += 1 + Math.ceil(ptx.inputs.length / 4);
            if (totalVerifyWeight > SYNC_MAX_VERIFY_WEIGHT) {
              throw new LecError(
                "E-1112",
                `SYNC_BRANCH: total verify weight ${totalVerifyWeight} > SYNC_MAX_VERIFY_WEIGHT=${SYNC_MAX_VERIFY_WEIGHT} per /v1/sync call`
              );
            }
          }
        }
        sanitizedBranch.push(rest);
      }
      if (parsedShieldedAll.length > 0) {
        let srv = null;
        let srv2 = null;
        for (const entry of parsedShieldedAll) {
          const isV2 = hasShieldedV2Magic(entry.parsed.raw);
          if (isV2) {
            if (!srv2) {
              srv2 = await resolveShieldedV2Verifier(env);
              if (srv2.kind === "failed") throw new LecError("E-1114", `VERIFIER_UNAVAILABLE: ${srv2.message}`);
              if (srv2.kind === "none") {
                throw new LecError("E-1114", "VERIFIER_UNAVAILABLE: no shielded v2 proof verifier configured");
              }
            }
            const gateResult2 = srv2.verifier.verifyBundle(entry.parsed);
            if (!gateResult2.ok) {
              const gateErr = shieldedV2GateError(gateResult2);
              throw new LecError(
                gateErr.lecCode,
                `branch block ${entry.blockIndex + 1} shielded bundle ${entry.bundleIndex}: ${gateErr.message}`,
                { httpStatus: gateErr.httpStatus }
              );
            }
          } else {
            if (!srv) {
              srv = await resolveShieldedVerifier(env);
              if (srv.kind === "failed") throw new LecError("E-1114", `VERIFIER_UNAVAILABLE: ${srv.message}`);
              if (srv.kind === "none") {
                throw new LecError("E-1114", "VERIFIER_UNAVAILABLE: no shielded proof verifier configured");
              }
            }
            const gateResult = srv.verifier.verifyBundle(entry.parsed);
            if (!gateResult.ok) {
              const gateErr = shieldedGateError(gateResult);
              throw new LecError(
                gateErr.lecCode,
                `branch block ${entry.blockIndex + 1} shielded bundle ${entry.bundleIndex}: ${gateErr.message}`,
                { httpStatus: gateErr.httpStatus }
              );
            }
          }
        }
      }
      const writeLease = await quota.acquire("rows_written");
      if (!writeLease.ok) {
        headerCtx = baseCtx();
        return finalize(breakerResponse(writeLease, headerCtx), headerCtx);
      }
      quota.consume("rows_written", 8);
      const r = await doRpc(env, "/internal/sync", {
        method: "POST",
        body: { branch: sanitizedBranch, nowSec: nowOf(env) }
      });
      if (r.status !== 202 && r.status !== 200) throw mapDoError(r);
      headerCtx = buildHeaderContext(env, quota, headerCtx.genesisHash);
      return finalize(jsonResponse2(202, r.body, headerCtx, { "Cache-Control": "no-store" }), headerCtx);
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
  const statusOverride = r.status >= 400 && r.status <= 599 ? r.status : void 0;
  return new LecError(known, b.error?.message ?? `DO returned HTTP ${r.status}`, {
    ...retry,
    ...statusOverride !== void 0 && statusOverride !== ERROR_HTTP_STATUS[known] ? { httpStatus: statusOverride } : {}
  });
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
    const p = runWatchdogCron(env).then(() => finalizeTip(env)).catch(() => void 0);
    if (ctx?.waitUntil) ctx.waitUntil(p);
    else await p;
  }
};

// src/entry.ts
function withGateModules(env) {
  injectGateWasm(env, gateWasm);
  injectGateV2Wasm(env, gateV2Wasm);
  injectGateV3Wasm(env, gateV3Wasm);
  return env;
}
var entry_default = {
  async fetch(request, env, ctx) {
    return worker_default.fetch(request, withGateModules(env), ctx ?? {});
  },
  async scheduled(controller, env, ctx) {
    return worker_default.scheduled(controller, withGateModules(env), ctx ?? {});
  }
};
export {
  ChainDO,
  entry_default as default
};
