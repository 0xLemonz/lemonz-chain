// tests/bench-cpu.ts
import fs from "node:fs";
import path from "node:path";
import zlib from "node:zlib";
import { fileURLToPath } from "node:url";
import { performance } from "node:perf_hooks";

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
var MAX_PUBLIC_INPUTS_2 = 23;
var MAX_PUBLIC_INPUTS_8 = 71;
var CLOUD_CONSENSUS_BRANCH = 1;
var VERIFIER_INPUT_COUNTS = { 2: MAX_PUBLIC_INPUTS_2, 8: MAX_PUBLIC_INPUTS_8 };
var MAX_ACTION_WEIGHT = 8;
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
    let g = h[6];
    let hh = h[7];
    for (let i = 0; i < 64; i++) {
      const S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
      const ch = e & f ^ ~e & g;
      const temp1 = hh + S1 + ch + SHA256_K[i] + w[i] >>> 0;
      const S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
      const maj = a & b ^ a & c ^ b & c;
      const temp2 = S0 + maj >>> 0;
      hh = g;
      g = f;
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
    h[6] = h[6] + g >>> 0;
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

// tests/bench-cpu.ts
var HERE = path.dirname(fileURLToPath(import.meta.url));
var FIXTURE_DIR = path.resolve(HERE, "fixtures/groth16");
var WASM_PATH = path.resolve(HERE, "../wasm/lec_groth16_gate.wasm");
var OUT_JSON = path.resolve(HERE, "../bench/cpu-results.json");
var COLD_RUNS = 120;
var WARM_RUNS = 180;
var FASTFAIL_RUNS = 1e3;
var CEILING_MS = 10;
function readFixture(name) {
  return new Uint8Array(fs.readFileSync(path.join(FIXTURE_DIR, name)));
}
function pct(sorted, q) {
  if (sorted.length === 0) return 0;
  const idx = Math.min(sorted.length - 1, Math.max(0, Math.ceil(q * sorted.length) - 1));
  return sorted[idx];
}
function stats(samples) {
  const s = [...samples].sort((a, b) => a - b);
  const sum = s.reduce((a, b) => a + b, 0);
  return {
    n: s.length,
    min: round(s[0] ?? 0),
    p50: round(pct(s, 0.5)),
    p95: round(pct(s, 0.95)),
    p99: round(pct(s, 0.99)),
    max: round(s[s.length - 1] ?? 0),
    mean: round(sum / Math.max(1, s.length))
  };
}
function round(v) {
  return Math.round(v * 1e3) / 1e3;
}
function pinnedKeys(overridePin) {
  const vk2 = readFixture("vk23.bin");
  const vk8 = readFixture("vk71.bin");
  const pin = (b) => overridePin ?? toHex(sha256(b));
  return [
    { kind: 2, nPublicInputs: 23, artifactKind: "vk", artifact: vk2, pinSha256: pin(vk2) },
    { kind: 8, nPublicInputs: 71, artifactKind: "vk", artifact: vk8, pinSha256: pin(vk8) }
  ];
}
var SHAPES = [
  { name: "[2]", bundleNames: ["bundle23.bin"] },
  { name: "[2,2]", bundleNames: ["bundle23.bin", "bundle23.bin"] },
  { name: "[8]", bundleNames: ["bundle71.bin"] }
];
async function timeAsync(fn) {
  const t0 = performance.now();
  const value = await fn();
  return { ms: performance.now() - t0, value };
}
async function main() {
  const wasmBytes = new Uint8Array(fs.readFileSync(WASM_PATH));
  const wasmModule = await WebAssembly.compile(wasmBytes);
  const keys = pinnedKeys();
  const bundles = {};
  for (const name of ["bundle23.bin", "bundle71.bin"]) bundles[name] = parseBundle(readFixture(name));
  const fastFailBundles = {
    "bundle23.bin": { ...bundles["bundle23.bin"], proof: bundles["bundle23.bin"].proof.subarray(0, 120) },
    "bundle71.bin": { ...bundles["bundle71.bin"], proof: bundles["bundle71.bin"].proof.subarray(0, 120) }
  };
  const verifier = await CloudProofVerifier.create(wasmModule, {
    circuitVersion: 3,
    networkId: 1,
    keys
  });
  for (const shape of SHAPES) {
    for (const b of shape.bundleNames) {
      expectOk(await verifier.verifyBundle(bundles[b]));
    }
  }
  const results = {
    node: process.version,
    platform: `${process.platform}-${process.arch}`,
    wasm: {
      rawBytes: wasmBytes.length,
      gzip9Bytes: zlib.gzipSync(wasmBytes, { level: 9 }).length
    },
    fixtures: {
      "kind2(23 inputs)": {
        bundleBytes: bundles["bundle23.bin"].totalBytes,
        proofBytes: bundles["bundle23.bin"].proof.length
      },
      "kind8(71 inputs)": {
        bundleBytes: bundles["bundle71.bin"].totalBytes,
        proofBytes: bundles["bundle71.bin"].proof.length
      }
    },
    runs: { cold: COLD_RUNS, warm: WARM_RUNS, fastFail: FASTFAIL_RUNS },
    ceilingMs: CEILING_MS
  };
  const fastFail = {};
  for (const shape of SHAPES) {
    const list = shape.bundleNames.map((n) => fastFailBundles[n]);
    for (let i = 0; i < 50; i++) {
      for (const b of list) {
        try {
          verifier.preWasmFastFail(b);
        } catch {
        }
      }
    }
    const samples = [];
    for (let i = 0; i < FASTFAIL_RUNS; i++) {
      const t0 = performance.now();
      for (const b of list) {
        try {
          verifier.preWasmFastFail(b);
        } catch {
        }
      }
      samples.push(performance.now() - t0);
    }
    fastFail[shape.name] = stats(samples);
  }
  const pinVerifier = await CloudProofVerifier.create(wasmModule, {
    circuitVersion: 3,
    networkId: 1,
    keys: pinnedKeys("ff".repeat(32))
  });
  {
    const samples = [];
    for (let i = 0; i < FASTFAIL_RUNS; i++) {
      const t0 = performance.now();
      try {
        pinVerifier.preWasmFastFail(bundles["bundle23.bin"]);
      } catch {
      }
      samples.push(performance.now() - t0);
    }
    fastFail["[2] wrong-pin (SHA-256 pin check)"] = stats(samples);
  }
  {
    const samples = [];
    for (let i = 0; i < FASTFAIL_RUNS; i++) {
      const t0 = performance.now();
      verifier.preWasmFastFail(bundles["bundle23.bin"]);
      samples.push(performance.now() - t0);
    }
    fastFail["[2] valid-shape pin pass"] = stats(samples);
  }
  results.fastFailMs = fastFail;
  console.log("pre-WASM fast-fail (ms):");
  for (const [k, v] of Object.entries(fastFail)) console.log(`  ${k.padEnd(34)}`, JSON.stringify(v));
  const cold = {};
  {
    const samples = [];
    for (let i = 0; i < COLD_RUNS; i++) {
      const { ms } = await timeAsync(async () => {
        const m = await WebAssembly.compile(wasmBytes);
        return WebAssembly.instantiate(m, {});
      });
      samples.push(ms);
    }
    cold["compile+instantiate (module bytes)"] = stats(samples);
  }
  {
    const samples = [];
    for (let i = 0; i < COLD_RUNS; i++) {
      const { ms } = await timeAsync(async () => {
        return WebAssembly.instantiate(wasmModule, {});
      });
      samples.push(ms);
    }
    cold["instantiate (precompiled module)"] = stats(samples);
  }
  for (const shape of SHAPES) {
    const samples = [];
    for (let i = 0; i < COLD_RUNS; i++) {
      const { ms } = await timeAsync(async () => {
        const v = await CloudProofVerifier.create(wasmModule, { circuitVersion: 3, networkId: 1, keys });
        for (const name of shape.bundleNames) {
          expectOk(await v.verifyBundle(bundles[name]));
        }
        return v;
      });
      samples.push(ms);
    }
    cold[`cold block verify ${shape.name}`] = stats(samples);
  }
  results.coldMs = cold;
  console.log("cold isolate (ms):");
  for (const [k, v] of Object.entries(cold)) console.log(`  ${k.padEnd(34)}`, JSON.stringify(v));
  const warm = {};
  for (const shape of SHAPES) {
    for (let i = 0; i < 30; i++) for (const name of shape.bundleNames) expectOk(await verifier.verifyBundle(bundles[name]));
    const samples = [];
    for (let i = 0; i < WARM_RUNS; i++) {
      const t0 = performance.now();
      for (const name of shape.bundleNames) {
        const ok = await verifier.verifyBundle(bundles[name]);
        if (!ok) throw new Error("warm verify failed");
      }
      samples.push(performance.now() - t0);
    }
    warm[`warm block verify ${shape.name}`] = stats(samples);
  }
  {
    const proof23 = readFixture("proof23.bin");
    const inputs23 = readFixture("inputs23.bin");
    const proof71 = readFixture("proof71.bin");
    const inputs71 = readFixture("inputs71.bin");
    for (let i = 0; i < 30; i++) {
      await verifier.verifyProof(2, proof23, inputs23);
      await verifier.verifyProof(8, proof71, inputs71);
    }
    const s23 = [];
    for (let i = 0; i < WARM_RUNS; i++) {
      const t0 = performance.now();
      const r = await verifier.verifyProof(2, proof23, inputs23);
      s23.push(performance.now() - t0);
      if (!r.ok) throw new Error("verifyProof 23 failed");
    }
    warm["warm pairing only [2] (23 inputs)"] = stats(s23);
    const s71 = [];
    for (let i = 0; i < WARM_RUNS; i++) {
      const t0 = performance.now();
      const r = await verifier.verifyProof(8, proof71, inputs71);
      s71.push(performance.now() - t0);
      if (!r.ok) throw new Error("verifyProof 71 failed");
    }
    warm["warm pairing only [8] (71 inputs)"] = stats(s71);
  }
  {
    const samples = [];
    for (let i = 0; i < WARM_RUNS; i++) {
      const t0 = performance.now();
      verifier.preWasmFastFail(bundles["bundle23.bin"]);
      verifier.derivePublicInputs(bundles["bundle23.bin"]);
      samples.push(performance.now() - t0);
    }
    warm["warm fast-fail + derive [2]"] = stats(samples);
  }
  results.warmMs = warm;
  console.log("warm (ms):");
  for (const [k, v] of Object.entries(warm)) console.log(`  ${k.padEnd(34)}`, JSON.stringify(v));
  const gm = globalThis;
  if (typeof gm.gc === "function") gm.gc();
  const memBefore = process.memoryUsage();
  const wasmMem = {};
  const memVerifier = await CloudProofVerifier.create(wasmModule, { circuitVersion: 3, networkId: 1, keys });
  {
    const g = await GateWasm.instantiate(wasmModule);
    const k2 = keys.find((k) => k.kind === 2);
    const k8 = keys.find((k) => k.kind === 8);
    wasmMem["before_init"] = g.exports.memory.buffer.byteLength;
    g.initKey(0, 3, 23, "vk", k2.artifact, sha256(k2.artifact));
    wasmMem["after_init_kind2"] = g.exports.memory.buffer.byteLength;
    g.verifyRaw(0, 23, readFixture("proof23.bin"), readFixture("inputs23.bin"));
    wasmMem["after_verify_kind2"] = g.exports.memory.buffer.byteLength;
    g.initKey(1, 3, 71, "vk", k8.artifact, sha256(k8.artifact));
    g.verifyRaw(1, 71, readFixture("proof71.bin"), readFixture("inputs71.bin"));
    wasmMem["after_verify_kind8"] = g.exports.memory.buffer.byteLength;
  }
  const peak = { heapUsed: 0, rss: 0 };
  for (let i = 0; i < 60; i++) {
    for (const name of ["bundle23.bin", "bundle23.bin", "bundle71.bin"]) {
      expectOk(await memVerifier.verifyBundle(bundles[name]));
    }
    const m = process.memoryUsage();
    peak.heapUsed = Math.max(peak.heapUsed, m.heapUsed);
    peak.rss = Math.max(peak.rss, m.rss);
  }
  const memAfter = process.memoryUsage();
  results.memory = {
    workersFreeIsolateLimitBytes: 128 * 1024 * 1024,
    wasmLinearMemoryBytes: wasmMem,
    nodeBaselineRssBytes: memBefore.rss,
    nodeBaselineHeapUsedBytes: memBefore.heapUsed,
    nodePeakRssBytes: peak.rss,
    nodePeakHeapUsedBytes: peak.heapUsed,
    nodeRssDeltaBytes: memAfter.rss - memBefore.rss,
    nodeHeapDeltaBytes: memAfter.heapUsed - memBefore.heapUsed,
    under128MiB: peak.rss < 128 * 1024 * 1024 && (wasmMem["after_verify_kind8"] ?? 0) < 128 * 1024 * 1024,
    note: "Node RSS includes the V8 runtime (~50 MB baseline) and vitest-free bare process; WASM linear memory is the isolate-owned part and is far below 128 MB."
  };
  console.log("memory:", JSON.stringify(results.memory, null, 2));
  const verdict = {};
  for (const shape of SHAPES) {
    const w = warm[`warm block verify ${shape.name}`];
    const c = cold[`cold block verify ${shape.name}`];
    verdict[shape.name] = {
      warmP50Ms: w.p50,
      warmP99Ms: w.p99,
      coldP50Ms: c.p50,
      coldP99Ms: c.p99,
      warmP99Under10ms: w.p99 <= CEILING_MS,
      coldP50Under10ms: c.p50 <= CEILING_MS,
      coldP99Under10ms: c.p99 <= CEILING_MS
    };
  }
  results.verdictVs10ms = verdict;
  console.log("verdict vs 10 ms ceiling:", JSON.stringify(verdict, null, 2));
  fs.mkdirSync(path.dirname(OUT_JSON), { recursive: true });
  fs.writeFileSync(OUT_JSON, `${JSON.stringify(results, null, 2)}
`);
  console.log(`wrote ${OUT_JSON}`);
}
function expectOk(ok) {
  if (!ok) throw new Error("benchmark: expected verification to succeed");
}
main().catch((err) => {
  console.error(err);
  process.exitCode = 1;
});
