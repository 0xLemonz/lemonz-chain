/**
 * Phase 8 Wave 2A — `LECT1`: public (transparent) LEC UTXO transaction wire.
 *
 * The transparent pool is explicitly **public**: every input outpoint, spender
 * Ed25519 public key and output `(value_lem, account_id)` is visible on chain.
 * Nothing here fakes shielded privacy — the shielded Groth16 path is Phase 8B.
 *
 * Canonical little-endian wire (§5.2 of `PHASE8-REAL-TRANSFER-BLUEPRINT.md`):
 *
 *   magic  "LECT1"                     5 B
 *   version u8 = 1                     1 B
 *   kind    u8  (1=transfer, 2=mint, 3=shield)  1 B
 *   reserved u8 = 0                    1 B
 *   genesis_hash  [32]                32 B
 *   network_id  u8 (0x54 testnet)      1 B
 *   expiry_height u64 LE               8 B   (0 = no expiry)
 *   inputs_count  u8                   1 B   (0 for mint; 1..8 transfer)
 *   outputs_count u8                   1 B   (1..16; mint exactly 1)
 *   inputs   × inputs_count, each 130 B:
 *       prev_txid[32] | prev_vout u16 LE | spender_pk[32] | signature[64]
 *   outputs  × outputs_count, each 28 B:
 *       value_lem u64 LE | account_id[20]
 *   mint_nonce u64 LE (kind=2 only)     8 B   (== faucet claim_id)
 *   mint tail (kind=2 only): faucet_pk[32] | signature[64]  96 B
 *   kind=3 tail: cm_out[32] | shield_value_lem u64 LE  40 B
 *   tx_len  u32 LE                     4 B   (== total bytes; trailing bytes rejected)
 *
 * Binary domain separation (never JSON; Bob #685):
 *   canonical_signed_bytes(tx) = genesis_hash || version || kind || network_id ||
 *       expiry_height || inputs_count || outputs_count ||
 *       (prev_txid || prev_vout_u16le)×inputs || (value_lem || account_id)×outputs ||
 *       (kind==2 ? mint_nonce : nothing) ||
 *       (kind==3 ? cm_out[32] || shield_value_lem u64le : nothing)
 *   signing_digest (kind 1/2) = SHA-256("LECT1_SIGN_V1\0" || canonical_signed_bytes)
 *   signing_digest (kind 3)   = SHA-256(shield_v1_preimage)  — dedicated LEC_SHIELD_V1\0
 *       preimage = "LEC_SHIELD_V1\0" || genesis_hash || network_id || expiry_height ||
 *       inputs_count || (prev_txid || prev_vout || spender_pk)×inputs || outputs_count ||
 *       (value_lem || account_id)×outputs || cm_out || shield_value_lem || fee_lem
 *   txid           = SHA-256("LECT1_TXID_V1\0" || canonical_signed_bytes)
 *
 *   account_id = SHA-256("LEC_TU_ED25519_V1" || ed25519_pk)[0..20]
 *
 * All amount arithmetic is `bigint` exclusively. Ed25519 verification uses
 * WebCrypto plus strict RFC 8032 canonical checks (`S < L`, canonical `R`/`pk`
 * field encoding) so a non-canonical `S + L` signature is rejected even on a
 * runtime whose WebCrypto is lenient (Bob #685).
 */

import {
  LecError,
  LECT1_ACCOUNT_DOMAIN,
  LECT1_BASE_BYTES,
  LECT1_INPUT_BYTES,
  LECT1_KIND_MINT,
  LECT1_KIND_SHIELD,
  LECT1_KIND_TRANSFER,
  LECT1_MAGIC,
  LECT1_MAGIC_BYTES,
  LECT1_MAX_INPUTS,
  LECT1_MAX_OUTPUTS,
  LECT1_MAX_SHIELD_OUTPUTS,
  LECT1_MAX_TX_BYTES,
  LECT1_MAX_VALUE_LEM,
  LECT1_MINT_TAIL_BYTES,
  LECT1_NETWORK_ID,
  LECT1_OUTPUT_BYTES,
  LECT1_SHIELD_FEE_LEM,
  LECT1_SHIELD_SIGHASH_DOMAIN,
  LECT1_SHIELD_TAIL_BYTES,
  LECT1_SIGHASH_DOMAIN,
  LECT1_TRAILER_BYTES,
  LECT1_TXID_DOMAIN,
  LECT1_VERSION,
  MAX_SUPPLY_LEM,
  PUBLIC_UTXO_ROOT_DOMAIN,
} from './types';
import { sha256, toHex, utf8Encode } from './crypto';
import { FAUCET_DRIP_LEM } from './faucet';
import { le32ToFrCanonical } from './poseidon-bn254';

export interface Lect1TxInput {
  prevTxid: Uint8Array; // exactly 32
  prevVout: number; // u16
  spenderPk: Uint8Array; // exactly 32
  signature: Uint8Array; // exactly 64
}

export interface Lect1TxOutput {
  /** Always `bigint` — never a float amount (Suçuk #684). */
  valueLem: bigint;
  accountId: Uint8Array; // exactly 20
}

export interface Lect1Tx {
  version: number;
  kind: typeof LECT1_KIND_TRANSFER | typeof LECT1_KIND_MINT | typeof LECT1_KIND_SHIELD;
  genesisHash: Uint8Array; // 32
  networkId: number;
  expiryHeight: bigint; // u64
  inputs: Lect1TxInput[];
  outputs: Lect1TxOutput[];
  /** kind=2 only */
  mintNonce?: bigint;
  faucetPk?: Uint8Array;
  faucetSig?: Uint8Array;
  /** kind=3 only: canonical BN254 Fr, 32-byte LE, `0 < cm < q`. */
  cmOut?: Uint8Array;
  /** kind=3 only: amount entering the shielded pool (u64, `> 0`). */
  shieldValueLem?: bigint;
}

export type Lect1KindName = 'public' | 'mint' | 'shield';

export interface Lect1SigVerifyResult {
  ok: boolean;
  reason?: string;
  failedIndex?: number;
}

const MAX_SAFE_BIGINT = BigInt(Number.MAX_SAFE_INTEGER);
/** Ed25519 group order L = 2^252 + 27742317777372353535851937790883648493. */
const ED25519_L = (1n << 252n) + 27742317777372353535851937790883648493n;
/** Ed25519 base field prime p = 2^255 - 19. */
const ED25519_P = (1n << 255n) - 19n;

function concatBytes(parts: Uint8Array[]): Uint8Array {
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

function writeU64LE(buf: Uint8Array, off: number, v: bigint): void {
  if (v < 0n || v > 0xffff_ffff_ffff_ffffn) throw new LecError('E-1103', 'LECT1_INVALID: u64 out of range');
  const dv = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  dv.setUint32(off, Number(v & 0xffffffffn), true);
  dv.setUint32(off + 4, Number((v >> 32n) & 0xffffffffn), true);
}

function readU64LE(buf: Uint8Array, off: number): bigint {
  const dv = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  const lo = BigInt(dv.getUint32(off, true));
  const hi = BigInt(dv.getUint32(off + 4, true));
  return lo | (hi << 32n);
}

function leBytesToBigInt(bytes: Uint8Array): bigint {
  let v = 0n;
  for (let i = bytes.length - 1; i >= 0; i--) v = (v << 8n) | BigInt(bytes[i]!);
  return v;
}

/** `account_id = SHA-256("LEC_TU_ED25519_V1" || ed25519_pk)[0..20]`. */
export function publicAccountId(pk: Uint8Array): Uint8Array {
  if (!(pk instanceof Uint8Array) || pk.length !== 32) {
    throw new LecError('E-1103', 'LECT1_INVALID: ed25519 public key must be exactly 32 bytes');
  }
  return sha256(concatBytes([utf8Encode(LECT1_ACCOUNT_DOMAIN), pk])).slice(0, 20);
}

export function publicAccountIdHex(pk: Uint8Array): string {
  return toHex(publicAccountId(pk));
}

export function isZeroBytes(b: Uint8Array): boolean {
  for (let i = 0; i < b.length; i++) if (b[i] !== 0) return false;
  return true;
}

export function outpointKey(txidHex: string, vout: number): string {
  return `${txidHex.toLowerCase()}:${vout}`;
}

export function lect1KindName(kind: number): Lect1KindName {
  if (kind === LECT1_KIND_MINT) return 'mint';
  if (kind === LECT1_KIND_SHIELD) return 'shield';
  return 'public';
}

/** Expected total byte length of a transaction with these counts. */
export function lect1WireLength(kind: number, inputsCount: number, outputsCount: number): number {
  return (
    LECT1_BASE_BYTES +
    inputsCount * LECT1_INPUT_BYTES +
    outputsCount * LECT1_OUTPUT_BYTES +
    (kind === LECT1_KIND_MINT ? LECT1_MINT_TAIL_BYTES : 0) +
    (kind === LECT1_KIND_SHIELD ? LECT1_SHIELD_TAIL_BYTES : 0) +
    LECT1_TRAILER_BYTES
  );
}

/**
 * `canonical_signed_bytes`: the exact byte string bound by the Ed25519 signature
 * and by the txid. Signatures and spender pubkeys are NOT included.
 */
export function canonicalSignedBytes(tx: Lect1Tx): Uint8Array {
  const parts: Uint8Array[] = [];
  parts.push(tx.genesisHash);
  parts.push(Uint8Array.from([tx.version & 0xff, tx.kind & 0xff, tx.networkId & 0xff]));
  const expiry = new Uint8Array(8);
  writeU64LE(expiry, 0, tx.expiryHeight);
  parts.push(expiry);
  parts.push(Uint8Array.from([tx.inputs.length & 0xff, tx.outputs.length & 0xff]));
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
      throw new LecError('E-1103', 'LECT1_INVALID: shield tx requires a 32-byte cm_out');
    }
    parts.push(tx.cmOut);
    const val = new Uint8Array(8);
    writeU64LE(val, 0, tx.shieldValueLem ?? 0n);
    parts.push(val);
  }
  return concatBytes(parts);
}

/**
 * Phase 9 Wave 2A (Bob #739, D-3) — dedicated kind-3 signing preimage:
 *   `"LEC_SHIELD_V1\0" || genesis_hash || network_id || expiry_height ||
 *    inputs_count || (prev_txid || prev_vout || spender_pk)×inputs ||
 *    outputs_count || (value_lem || account_id)×outputs ||
 *    cm_out[32] || shield_value_lem u64le || fee_lem u64le`
 * `spender_pk` and `fee_lem` are INCLUDED (unlike the kind-1 preimage), and the
 * domain is separate from `LECT1_SIGN_V1\0` so a kind-3 tx can never be replayed
 * as a kind-1 signature (or vice versa).
 */
export function shieldV1Preimage(tx: Lect1Tx): Uint8Array {
  if (tx.kind !== LECT1_KIND_SHIELD) {
    throw new LecError('E-1103', 'LECT1_INVALID: shieldV1Preimage requires a kind=3 tx');
  }
  if (!tx.cmOut || tx.cmOut.length !== 32) {
    throw new LecError('E-1103', 'LECT1_INVALID: shield tx requires a 32-byte cm_out');
  }
  const parts: Uint8Array[] = [utf8Encode(LECT1_SHIELD_SIGHASH_DOMAIN)];
  parts.push(tx.genesisHash);
  parts.push(Uint8Array.of(tx.networkId & 0xff));
  const expiry = new Uint8Array(8);
  writeU64LE(expiry, 0, tx.expiryHeight);
  parts.push(expiry);
  parts.push(Uint8Array.of(tx.inputs.length & 0xff));
  for (const inp of tx.inputs) {
    parts.push(inp.prevTxid);
    const vout = new Uint8Array(2);
    new DataView(vout.buffer).setUint16(0, inp.prevVout, true);
    parts.push(vout);
    parts.push(inp.spenderPk);
  }
  parts.push(Uint8Array.of(tx.outputs.length & 0xff));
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
  return concatBytes(parts);
}

/** `signing_digest = SHA-256("LECT1_SIGN_V1\0" || canonical_signed_bytes)` (kind 3: LEC_SHIELD_V1). */
export function lect1SigHash(tx: Lect1Tx): Uint8Array {
  if (tx.kind === LECT1_KIND_SHIELD) return sha256(shieldV1Preimage(tx));
  return sha256(concatBytes([utf8Encode(LECT1_SIGHASH_DOMAIN), canonicalSignedBytes(tx)]));
}

/** `txid = SHA-256("LECT1_TXID_V1\0" || canonical_signed_bytes)` (domain-separated from signing). */
export function lect1Txid(tx: Lect1Tx): Uint8Array {
  return sha256(concatBytes([utf8Encode(LECT1_TXID_DOMAIN), canonicalSignedBytes(tx)]));
}

export function lect1TxidHex(tx: Lect1Tx): string {
  return toHex(lect1Txid(tx));
}

/** Canonical encode (round-trips through `parseLect1Tx`). */
export function encodeLect1Tx(tx: Lect1Tx): Uint8Array {
  const maxOut = tx.kind === LECT1_KIND_SHIELD ? LECT1_MAX_SHIELD_OUTPUTS : LECT1_MAX_OUTPUTS;
  if (tx.inputs.length > LECT1_MAX_INPUTS || tx.outputs.length > maxOut) {
    throw new LecError('E-1103', 'LECT1_INVALID: input/output count out of range');
  }
  const total = lect1WireLength(tx.kind, tx.inputs.length, tx.outputs.length);
  if (total > LECT1_MAX_TX_BYTES) {
    throw new LecError('E-1106', `LECT1_INVALID: tx is ${total} B > ${LECT1_MAX_TX_BYTES} B`);
  }
  const out = new Uint8Array(total);
  let o = 0;
  for (let i = 0; i < LECT1_MAGIC_BYTES; i++) out[o++] = LECT1_MAGIC.charCodeAt(i);
  out[o++] = tx.version & 0xff;
  out[o++] = tx.kind & 0xff;
  out[o++] = 0; // reserved
  if (tx.genesisHash.length !== 32) throw new LecError('E-1103', 'LECT1_INVALID: genesis_hash must be 32 bytes');
  out.set(tx.genesisHash, o);
  o += 32;
  out[o++] = tx.networkId & 0xff;
  writeU64LE(out, o, tx.expiryHeight);
  o += 8;
  out[o++] = tx.inputs.length & 0xff;
  out[o++] = tx.outputs.length & 0xff;
  for (const inp of tx.inputs) {
    if (inp.prevTxid.length !== 32 || inp.spenderPk.length !== 32 || inp.signature.length !== 64) {
      throw new LecError('E-1103', 'LECT1_INVALID: input field length mismatch (txid 32 / pk 32 / sig 64)');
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
    if (op.accountId.length !== 20) throw new LecError('E-1103', 'LECT1_INVALID: account_id must be 20 bytes');
    writeU64LE(out, o, op.valueLem);
    o += 8;
    out.set(op.accountId, o);
    o += 20;
  }
  if (tx.kind === LECT1_KIND_MINT) {
    const pk = tx.faucetPk ?? new Uint8Array(32);
    const sig = tx.faucetSig ?? new Uint8Array(64);
    if (pk.length !== 32 || sig.length !== 64) {
      throw new LecError('E-1103', 'LECT1_INVALID: mint tail length mismatch (pk 32 / sig 64)');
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
    if (!cm || cm.length !== 32) throw new LecError('E-1103', 'LECT1_INVALID: shield tx requires a 32-byte cm_out');
    out.set(cm, o);
    o += 32;
    writeU64LE(out, o, tx.shieldValueLem ?? 0n);
    o += 8;
  }
  new DataView(out.buffer).setUint32(o, total, true);
  o += 4;
  if (o !== total) throw new LecError('E-1103', 'LECT1_INVALID: internal encoder length mismatch');
  return out;
}

/**
 * Structural parse + rule checks that do not need chain state:
 * magic/lengths/trailer (no trailing bytes), genesis/network binding,
 * kind-specific shape, duplicate inputs within the tx, value bounds (bigint),
 * conservation overflow ceiling, mint value == FAUCET_DRIP_LEM.
 * Ed25519 signatures and UTXO ownership/conservation are verified separately.
 */
export function parseLect1Tx(bytes: Uint8Array): Lect1Tx {
  if (!(bytes instanceof Uint8Array)) throw new LecError('E-1103', 'LECT1_INVALID: tx must be bytes');
  if (bytes.length > LECT1_MAX_TX_BYTES) {
    throw new LecError('E-1106', `LECT1_INVALID: tx ${bytes.length} B exceeds ${LECT1_MAX_TX_BYTES} B`);
  }
  if (bytes.length < LECT1_BASE_BYTES + LECT1_TRAILER_BYTES) {
    throw new LecError('E-1103', `LECT1_INVALID: tx truncated (${bytes.length} B)`);
  }
  for (let i = 0; i < LECT1_MAGIC_BYTES; i++) {
    if (bytes[i] !== LECT1_MAGIC.charCodeAt(i)) {
      throw new LecError('E-1103', 'LECT1_INVALID: bad magic (expected LECT1)');
    }
  }
  let o = LECT1_MAGIC_BYTES;
  const version = bytes[o++]!;
  const kindRaw = bytes[o++]!;
  const reserved = bytes[o++]!;
  if (version !== LECT1_VERSION) {
    throw new LecError('E-1103', `LECT1_INVALID: unsupported version ${version}`);
  }
  if (kindRaw !== LECT1_KIND_TRANSFER && kindRaw !== LECT1_KIND_MINT && kindRaw !== LECT1_KIND_SHIELD) {
    throw new LecError('E-1103', `LECT1_INVALID: unknown kind ${kindRaw}`);
  }
  const kind = kindRaw as Lect1Tx['kind'];
  if (reserved !== 0) throw new LecError('E-1103', 'LECT1_INVALID: reserved byte must be 0');
  const genesisHash = bytes.slice(o, o + 32);
  o += 32;
  const networkId = bytes[o++]!;
  if (networkId !== LECT1_NETWORK_ID) {
    throw new LecError(
      'E-1103',
      `LECT1_INVALID: network_id 0x${networkId.toString(16)} != expected testnet 0x${LECT1_NETWORK_ID.toString(16)}`,
    );
  }
  const expiryHeight = readU64LE(bytes, o);
  o += 8;
  if (expiryHeight > MAX_SAFE_BIGINT) {
    throw new LecError('E-1103', 'LECT1_INVALID: expiry_height outside the safe integer range');
  }
  const inputsCount = bytes[o++]!;
  const outputsCount = bytes[o++]!;
  if (kind === LECT1_KIND_MINT) {
    if (inputsCount !== 0) throw new LecError('E-1103', 'LECT1_INVALID: mint must have 0 inputs');
    if (outputsCount !== 1) throw new LecError('E-1103', 'LECT1_INVALID: mint must have exactly 1 output');
  } else if (kind === LECT1_KIND_SHIELD) {
    if (inputsCount < 1 || inputsCount > LECT1_MAX_INPUTS) {
      throw new LecError('E-1103', `LECT1_INVALID: shield inputs ${inputsCount} outside [1, ${LECT1_MAX_INPUTS}]`);
    }
    if (outputsCount > LECT1_MAX_SHIELD_OUTPUTS) {
      throw new LecError('E-1103', `LECT1_INVALID: shield outputs ${outputsCount} > ${LECT1_MAX_SHIELD_OUTPUTS}`);
    }
  } else {
    if (inputsCount < 1 || inputsCount > LECT1_MAX_INPUTS) {
      throw new LecError('E-1103', `LECT1_INVALID: transfer inputs ${inputsCount} outside [1, ${LECT1_MAX_INPUTS}]`);
    }
    if (outputsCount < 1 || outputsCount > LECT1_MAX_OUTPUTS) {
      throw new LecError('E-1103', `LECT1_INVALID: transfer outputs ${outputsCount} outside [1, ${LECT1_MAX_OUTPUTS}]`);
    }
  }
  const expectedLen = lect1WireLength(kind, inputsCount, outputsCount);
  if (bytes.length !== expectedLen) {
    throw new LecError(
      'E-1103',
      `LECT1_INVALID: wire length ${bytes.length} != expected ${expectedLen} (trailing bytes rejected)`,
    );
  }
  const inputs: Lect1TxInput[] = [];
  const seenOutpoints = new Set<string>();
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
      throw new LecError('E-1103', `LECT1_INVALID: duplicate input outpoint ${key} inside one transaction`);
    }
    seenOutpoints.add(key);
    if (isZeroBytes(spenderPk)) throw new LecError('E-1103', 'LECT1_INVALID: spender_pk must not be zero');
    inputs.push({ prevTxid, prevVout, spenderPk, signature });
  }
  const outputs: Lect1TxOutput[] = [];
  let outSum = 0n;
  for (let i = 0; i < outputsCount; i++) {
    const rawValue = readU64LE(bytes, o);
    o += 8;
    const accountId = bytes.slice(o, o + 20);
    o += 20;
    if (rawValue <= 0n) throw new LecError('E-1103', `LECT1_INVALID: output ${i} value_lem must be > 0`);
    if (rawValue > LECT1_MAX_VALUE_LEM || rawValue > MAX_SAFE_BIGINT) {
      throw new LecError('E-1103', `LECT1_INVALID: output ${i} value_lem exceeds the allowed cap`);
    }
    if (isZeroBytes(accountId)) throw new LecError('E-1103', `LECT1_INVALID: output ${i} account_id is zero`);
    outSum += rawValue;
    if (outSum > MAX_SUPPLY_LEM) {
      throw new LecError('E-1106', 'LECT1_INVALID: total output value exceeds MAX_SUPPLY');
    }
    outputs.push({ valueLem: rawValue, accountId });
  }
  let mintNonce: bigint | undefined;
  let faucetPk: Uint8Array | undefined;
  let faucetSig: Uint8Array | undefined;
  let cmOut: Uint8Array | undefined;
  let shieldValueLem: bigint | undefined;
  if (kind === LECT1_KIND_MINT) {
    mintNonce = readU64LE(bytes, o);
    o += 8;
    faucetPk = bytes.slice(o, o + 32);
    o += 32;
    faucetSig = bytes.slice(o, o + 64);
    o += 64;
    if (isZeroBytes(faucetPk)) throw new LecError('E-1103', 'LECT1_INVALID: faucet_pk must not be zero');
    if (outputs[0]!.valueLem !== BigInt(FAUCET_DRIP_LEM)) {
      throw new LecError(
        'E-1103',
        `LECT1_INVALID: mint value_lem ${outputs[0]!.valueLem.toString()} != FAUCET_DRIP_LEM ${FAUCET_DRIP_LEM}`,
      );
    }
  }
  if (kind === LECT1_KIND_SHIELD) {
    cmOut = bytes.slice(o, o + 32);
    o += 32;
    const cmFr = le32ToFrCanonical(cmOut);
    if (cmFr === null || cmFr === 0n) {
      throw new LecError('E-1103', 'LECT1_INVALID: shield cm_out must be a canonical 0 < cm < q');
    }
    shieldValueLem = readU64LE(bytes, o);
    o += 8;
    if (shieldValueLem <= 0n) {
      throw new LecError('E-1103', 'LECT1_INVALID: shield_value_lem must be > 0');
    }
    if (shieldValueLem > LECT1_MAX_VALUE_LEM || shieldValueLem > MAX_SAFE_BIGINT) {
      throw new LecError('E-1103', 'LECT1_INVALID: shield_value_lem exceeds the allowed cap');
    }
    if (outSum + shieldValueLem > MAX_SUPPLY_LEM) {
      throw new LecError('E-1106', 'LECT1_INVALID: total output value + shield_value exceeds MAX_SUPPLY');
    }
  }
  const declared = new DataView(bytes.buffer, bytes.byteOffset + o, 4).getUint32(0, true);
  o += 4;
  if (declared !== bytes.length || o !== bytes.length) {
    throw new LecError('E-1103', `LECT1_INVALID: tx_len trailer ${declared} != byte length ${bytes.length}`);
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
    shieldValueLem,
  };
}

/** RFC 8032 strict-canonical component checks (before WebCrypto verify). */
export function ed25519StrictCheck(pubkey: Uint8Array, sig: Uint8Array): { ok: boolean; reason?: string } {
  if (!(pubkey instanceof Uint8Array) || pubkey.length !== 32) return { ok: false, reason: 'pubkey must be exactly 32 bytes' };
  if (!(sig instanceof Uint8Array) || sig.length !== 64) return { ok: false, reason: 'signature must be exactly 64 bytes' };
  const s = leBytesToBigInt(sig.subarray(32, 64));
  if (s >= ED25519_L) return { ok: false, reason: 'non-canonical signature: S >= L' };
  // R and pk are compressed points: y must be < p (top bit is the x-sign bit).
  const rEnc = sig.slice(0, 32);
  rEnc[31] = rEnc[31]! & 0x7f;
  if (leBytesToBigInt(rEnc) >= ED25519_P) return { ok: false, reason: 'non-canonical signature: R encoding >= p' };
  const pkEnc = pubkey.slice();
  pkEnc[31] = pkEnc[31]! & 0x7f;
  if (leBytesToBigInt(pkEnc) >= ED25519_P) return { ok: false, reason: 'non-canonical public key encoding >= p' };
  return { ok: true };
}

/**
 * Real WebCrypto Ed25519 verification over `lect1SigHash(tx)`.
 * Transfer: every input signature is verified against its `spender_pk`.
 * Mint: the single faucet signature is verified against `faucet_pk`.
 */
export async function verifyLect1Signatures(tx: Lect1Tx): Promise<Lect1SigVerifyResult> {
  const msg = lect1SigHash(tx);
  if (tx.kind === LECT1_KIND_MINT) {
    if (!tx.faucetPk || !tx.faucetSig) return { ok: false, reason: 'mint missing faucet signature' };
    const ok = await verifyEd25519(tx.faucetPk, tx.faucetSig, msg);
    return ok ? { ok: true } : { ok: false, reason: 'mint faucet signature invalid' };
  }
  for (let i = 0; i < tx.inputs.length; i++) {
    const inp = tx.inputs[i]!;
    const ok = await verifyEd25519(inp.spenderPk, inp.signature, msg);
    if (!ok) return { ok: false, reason: `input ${i} Ed25519 signature invalid`, failedIndex: i };
  }
  return { ok: true };
}

/** Strict-canonical WebCrypto Ed25519 verify (exact 32 B pk / 64 B sig / RFC 8032 S < L). */
export async function verifyEd25519(pubkey: Uint8Array, sig: Uint8Array, msg: Uint8Array): Promise<boolean> {
  const strict = ed25519StrictCheck(pubkey, sig);
  if (!strict.ok) return false;
  try {
    const key = await crypto.subtle.importKey('raw', pubkey, { name: 'Ed25519' }, false, ['verify']);
    const msgBuf = new Uint8Array(msg.length);
    msgBuf.set(msg);
    const sigBuf = new Uint8Array(sig.length);
    sigBuf.set(sig);
    return await crypto.subtle.verify({ name: 'Ed25519' }, key, sigBuf, msgBuf);
  } catch {
    return false;
  }
}

/** If `bytes` starts with the LECT1 magic, returns true (used for /v1/submit dispatch). */
export function hasLect1Magic(bytes: Uint8Array): boolean {
  if (bytes.length < LECT1_MAGIC_BYTES) return false;
  for (let i = 0; i < LECT1_MAGIC_BYTES; i++) {
    if (bytes[i] !== LECT1_MAGIC.charCodeAt(i)) return false;
  }
  return true;
}

export interface PublicUtxoRootEntry {
  txid: Uint8Array; // 32
  vout: number; // u32
  valueLem: bigint;
  accountId: Uint8Array; // 20
}

/**
 * Canonical sorted public-UTXO-set commitment (Bob #685):
 *   entry = outpoint_36B (txid[32] || vout_u32_le[4]) || value_lem_u64_le[8] || account_id[20]
 *   root  = SHA-256("LEC_PUBLIC_UTXO_ROOT_V1\0" || concat(entries sorted lexicographically by outpoint))
 * The outpoint is unique, so sorting by the 36-byte prefix is a total order.
 */
export function publicUtxoRoot(entries: PublicUtxoRootEntry[]): string {
  const rows = entries.map((e) => {
    if (e.txid.length !== 32 || e.accountId.length !== 20) {
      throw new LecError('E-1103', 'publicUtxoRoot: entry field length mismatch');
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
      if (a[i] !== b[i]) return a[i]! - b[i]!;
    }
    return 0;
  });
  return toHex(sha256(concatBytes([utf8Encode(PUBLIC_UTXO_ROOT_DOMAIN), ...rows])));
}
