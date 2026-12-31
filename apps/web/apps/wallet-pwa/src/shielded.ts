/**
 * Phase 8B Wave 5 — Shielded pool (`LECS1`, BN254 Groth16) client helpers.
 *
 * This module is deliberately honest about what exists today:
 * - Live chain state comes from `GET /v1/shielded/status` and pinned circuit
 *   metadata from `GET /v1/shielded/params` (both through the same-origin proxy).
 * - The `LECS1` wire header is parsed/validated client-side so a tester can
 *   inspect a real bundle before posting it to `POST /v1/submit` with
 *   `Content-Type: application/lecs1` (the edge re-verifies the Groth16 proof).
 * - This build does NOT contain the compiled `ark-groth16` **prover** WASM
 *   (`proving_key` for `ShieldedActionCircuit<2>`). No proof is ever fabricated
 *   here and no fake "Send Shielded" button is offered.
 */

export const SHIELDED_WIRE_MAGIC = 'LECS1';
export const SHIELDED_WIRE_VERSION = 1;
export const SHIELDED_LECS1_HEADER_BYTES = 16;
export const SHIELDED_LECS1_PROOF_BYTES = 128;
export const SHIELDED_LECS1_ACTION_BYTES = 128;
export const SHIELDED_LECS1_TRAILER_BYTES = 4;
export const SHIELDED_MAX_BUNDLE_BYTES = 1172;
export const SHIELDED_MIN_BUNDLE_BYTES = 404;
export const SHIELDED_BUNDLE_KINDS = [2, 8] as const;
export const SHIELDED_DOMAIN_ID = 5_505_025; // 0x540001 = chain_id 0x54 · 2^16 + circuit v1
export const SHIELDED_SETUP_LABEL_FALLBACK = 'single-party testnet setup (NOT mainnet MPC ceremony)';

/**
 * Build-time fact (Phase 8B Wave 7C-4): the real `ark-groth16` prover WASM
 * (`lec-shielded-prover-wasm`, 1.07 MB) + lazy-fetched SHA-256-pinned `pk2`
 * (7.50 MB) are shipped under `/prover/` and run in a dedicated same-origin Web
 * Worker (`prover.worker.ts`). No fake state: the flag reflects the real bundle.
 */
export const SHIELDED_PROVER_WASM_BUNDLED = true;

/** BN254 scalar field modulus `q` (Fr). */
export const BN254_FR_MODULUS =
  21888242871839275222246405745257275088548364400416034343698204186575808495617n;

export interface Lecs1ActionMeta {
  index: number;
  anchorHex: string;
  nfHex: string;
  cmOutHex: string;
  valueBalanceHex: string;
  valueBalanceFr: bigint;
  /** `nf == 0` ⇒ output-only dummy action (never enters `seenNf` / IMT). */
  isDummy: boolean;
}

export interface Lecs1Meta {
  byteLength: number;
  wireVersion: number;
  kind: 2 | 8;
  actionWeight: number;
  flags: number;
  feeLem: bigint;
  proofHex: string;
  totalLenTrailer: number;
  actions: Lecs1ActionMeta[];
  /** Σ value_balance mod q — must equal `fee_lem` for the edge policy to accept. */
  sumValueBalanceModQ: bigint;
  /** Client-side mirror of the edge value-balance policy check (proof is still verified by the edge). */
  valueBalanceMatchesFee: boolean;
}

export type Lecs1ParseResult =
  | { ok: true; bytes: Uint8Array; meta: Lecs1Meta }
  | { ok: false; code: string; message: string };

export function bytesToHex(bytes: Uint8Array): string {
  let out = '';
  for (const b of bytes) out += b.toString(16).padStart(2, '0');
  return out;
}

function readU32LE(bytes: Uint8Array, off: number): number {
  return (
    ((bytes[off] ?? 0) | ((bytes[off + 1] ?? 0) << 8) | ((bytes[off + 2] ?? 0) << 16) | ((bytes[off + 3] ?? 0) << 24)) >>> 0
  );
}

function readU64LE(bytes: Uint8Array, off: number): bigint {
  let v = 0n;
  for (let i = 7; i >= 0; i--) v = (v << 8n) | BigInt(bytes[off + i] ?? 0);
  return v;
}

function le32ToBigInt(bytes: Uint8Array, off: number): bigint {
  let v = 0n;
  for (let i = 31; i >= 0; i--) v = (v << 8n) | BigInt(bytes[off + i] ?? 0);
  return v;
}

export function truncateMiddle(hex: string, head = 12, tail = 8): string {
  if (hex.length <= head + tail + 1) return hex;
  return `${hex.slice(0, head)}…${hex.slice(-tail)}`;
}

/**
 * Strict client-side `LECS1` wire parse (mirrors `parseShieldedBundle` in
 * `apps/cloud/src/shielded-v1.ts` for the wire layout):
 *   magic(5) | version(1) | kind(1) | flags(1) | fee_lem u64 LE(8) |
 *   proof(128) | K×128 action bytes | total_len u32 LE(4)
 * Validates magic, version, kind ∈ {2, 8}, flags == 0, exact length, trailer and
 * canonical `< q` BN254 Fr fields. Does NOT verify the Groth16 proof — only the
 * edge's `lec-groth16-gate.wasm` shielded verifier can do that.
 */
export function parseLecs1Wire(bytes: Uint8Array): Lecs1ParseResult {
  if (!(bytes instanceof Uint8Array)) {
    return { ok: false, code: 'E-1103', message: 'LECS1 bundle must be raw bytes' };
  }
  if (bytes.length > SHIELDED_MAX_BUNDLE_BYTES) {
    return {
      ok: false,
      code: 'E-1106',
      message: `LECS1 bundle is ${bytes.length} B > ${SHIELDED_MAX_BUNDLE_BYTES} B cap`,
    };
  }
  if (bytes.length < SHIELDED_MIN_BUNDLE_BYTES) {
    return {
      ok: false,
      code: 'E-1103',
      message: `LECS1 bundle truncated (${bytes.length} B < ${SHIELDED_MIN_BUNDLE_BYTES} B)`,
    };
  }
  for (let i = 0; i < SHIELDED_WIRE_MAGIC.length; i++) {
    if (bytes[i] !== SHIELDED_WIRE_MAGIC.charCodeAt(i)) {
      return { ok: false, code: 'E-1103', message: 'invalid magic — expected LECS1' };
    }
  }
  const wireVersion = bytes[5] ?? 0;
  if (wireVersion !== SHIELDED_WIRE_VERSION) {
    return { ok: false, code: 'E-1109', message: `unsupported wire version ${wireVersion} (expected ${SHIELDED_WIRE_VERSION})` };
  }
  const kindRaw = bytes[6] ?? 0;
  if (kindRaw !== 2 && kindRaw !== 8) {
    return { ok: false, code: 'E-1103', message: `unsupported bundle kind ${kindRaw} (expected 2 or 8)` };
  }
  const kind = kindRaw as 2 | 8;
  const flags = bytes[7] ?? 0;
  if (flags !== 0) {
    return { ok: false, code: 'E-1103', message: `reserved flags byte must be 0, got ${flags}` };
  }
  const expectedLen = 148 + 128 * kind;
  if (bytes.length !== expectedLen) {
    return {
      ok: false,
      code: 'E-1103',
      message: `bundle length ${bytes.length} B != ${expectedLen} B for kind ${kind}`,
    };
  }
  const trailer = readU32LE(bytes, bytes.length - 4);
  if (trailer !== bytes.length) {
    return { ok: false, code: 'E-1103', message: `total_len trailer ${trailer} != byte length ${bytes.length}` };
  }
  const feeLem = readU64LE(bytes, 8);
  if (feeLem >= BN254_FR_MODULUS) {
    return { ok: false, code: 'E-1103', message: 'fee_lem must be < BN254 Fr modulus' };
  }
  const proof = bytes.slice(SHIELDED_LECS1_HEADER_BYTES, SHIELDED_LECS1_HEADER_BYTES + SHIELDED_LECS1_PROOF_BYTES);
  const actions: Lecs1ActionMeta[] = [];
  let cursor = SHIELDED_LECS1_HEADER_BYTES + SHIELDED_LECS1_PROOF_BYTES;
  let sum = 0n;
  for (let i = 0; i < kind; i++) {
    const fields = new Map<string, bigint>();
    for (const name of ['anchor', 'nf', 'cm_out', 'value_balance'] as const) {
      const v = le32ToBigInt(bytes, cursor);
      if (v >= BN254_FR_MODULUS) {
        return {
          ok: false,
          code: 'E-1103',
          message: `action[${i}].${name} is not a canonical BN254 Fr element (< q required)`,
        };
      }
      fields.set(name, v);
      cursor += 32;
    }
    const anchorHex = bytesToHex(bytes.slice(cursor - 128, cursor - 96));
    const nfHex = bytesToHex(bytes.slice(cursor - 96, cursor - 64));
    const cmOutHex = bytesToHex(bytes.slice(cursor - 64, cursor - 32));
    const valueBalanceHex = bytesToHex(bytes.slice(cursor - 32, cursor));
    const valueBalanceFr = fields.get('value_balance') ?? 0n;
    const nfFr = fields.get('nf') ?? 0n;
    sum = (sum + valueBalanceFr) % BN254_FR_MODULUS;
    actions.push({
      index: i,
      anchorHex,
      nfHex,
      cmOutHex,
      valueBalanceHex,
      valueBalanceFr,
      isDummy: nfFr === 0n,
    });
  }
  return {
    ok: true,
    bytes,
    meta: {
      byteLength: bytes.length,
      wireVersion,
      kind,
      actionWeight: kind,
      flags,
      feeLem,
      proofHex: bytesToHex(proof),
      totalLenTrailer: trailer,
      actions,
      sumValueBalanceModQ: sum,
      valueBalanceMatchesFee: sum === feeLem % BN254_FR_MODULUS,
    },
  };
}

/**
 * Parse a hex string (whitespace, `:`/`-` separators and an optional `0x` prefix
 * tolerated) into bytes and validate the `LECS1` wire layout.
 */
export function parseLecs1Hex(input: string): Lecs1ParseResult {
  if (typeof input !== 'string') {
    return { ok: false, code: 'E-1103', message: 'bundle hex must be a string' };
  }
  let clean = input.trim();
  if (clean.startsWith('0x') || clean.startsWith('0X')) clean = clean.slice(2);
  clean = clean.replace(/[\s:_-]/g, '');
  if (clean.length === 0) {
    return { ok: false, code: 'E-1103', message: 'paste a LECS1 bundle as hex or choose a binary file' };
  }
  if (!/^[0-9a-fA-F]+$/.test(clean)) {
    return { ok: false, code: 'E-1103', message: 'bundle hex contains non-hex characters' };
  }
  if (clean.length % 2 !== 0) {
    return { ok: false, code: 'E-1103', message: 'bundle hex has an odd number of digits' };
  }
  if (clean.length / 2 > SHIELDED_MAX_BUNDLE_BYTES) {
    return {
      ok: false,
      code: 'E-1106',
      message: `bundle hex is ${clean.length / 2} B > ${SHIELDED_MAX_BUNDLE_BYTES} B cap`,
    };
  }
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  return parseLecs1Wire(out);
}

/** Encode `LECS1` bytes from a parsed proof + per-action public fields (for tests/tools only — never fabricates a proof). */
export function encodeLecs1Wire(args: {
  kind: 2 | 8;
  feeLem: bigint;
  proof: Uint8Array;
  actions: ReadonlyArray<{ anchor: Uint8Array; nf: Uint8Array; cmOut: Uint8Array; valueBalance: Uint8Array }>;
}): Uint8Array {
  const { kind, feeLem, proof, actions } = args;
  if (actions.length !== kind) throw new Error(`kind ${kind} requires ${kind} actions`);
  if (proof.length !== SHIELDED_LECS1_PROOF_BYTES) throw new Error('proof must be 128 B');
  const total = 148 + 128 * kind;
  const out = new Uint8Array(total);
  for (let i = 0; i < SHIELDED_WIRE_MAGIC.length; i++) out[i] = SHIELDED_WIRE_MAGIC.charCodeAt(i);
  out[5] = SHIELDED_WIRE_VERSION;
  out[6] = kind;
  out[7] = 0;
  let fee = feeLem;
  for (let i = 0; i < 8; i++) {
    out[8 + i] = Number(fee & 0xffn);
    fee >>= 8n;
  }
  out.set(proof, SHIELDED_LECS1_HEADER_BYTES);
  let cursor = SHIELDED_LECS1_HEADER_BYTES + SHIELDED_LECS1_PROOF_BYTES;
  for (const a of actions) {
    for (const f of [a.anchor, a.nf, a.cmOut, a.valueBalance]) {
      if (f.length !== 32) throw new Error('action field must be 32 B');
      out.set(f, cursor);
      cursor += 32;
    }
  }
  out[total - 4] = total & 0xff;
  out[total - 3] = (total >>> 8) & 0xff;
  out[total - 2] = (total >>> 16) & 0xff;
  out[total - 1] = (total >>> 24) & 0xff;
  return out;
}

/** Little-endian 32-byte BN254 Fr encoding helper (for UI/test fixtures). */
export function frToLe32(v: bigint): Uint8Array {
  const out = new Uint8Array(32);
  let x = v;
  for (let i = 0; i < 32; i++) {
    out[i] = Number(x & 0xffn);
    x >>= 8n;
  }
  return out;
}
