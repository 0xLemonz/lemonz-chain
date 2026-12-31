/**
 * Phase 10 Wave 2A — `LECAMM1`: constant-product AMM (`x·y = k`) wire codec,
 * 100% BigInt math (zero floats) and the stateful apply function.
 *
 * Reference: `research/PHASE10-TOKEN-FACTORY-AMM-BLUEPRINT.md` §4.
 *
 *   pair sorting     asset0 < asset1 (bytewise lexicographic, native LEC = 0x00…00)
 *   pair_id          SHA-256("LEC_POOL_V1" || asset0[32] || asset1[32])
 *   fee              30 bps on input: amount_in_with_fee = amount_in * 997
 *   amount_out       floor(amount_in_with_fee * reserve_out / (reserve_in * 1000 + amount_in_with_fee))
 *   MINIMUM_LIQUIDITY 1,000 LP locked forever at DEAD_PKH = 0x00…00 (first add)
 *   first add        lp_user = isqrt(amount_a * amount_b) - 1000
 *   later add        lp_user = min(amount_a * S / Ra, amount_b * S / Rb)
 *   remove           out_a = lp_to_burn * Ra / S (floor), out_b = lp_to_burn * Rb / S (floor)
 *   post-swap        (r0_new*1000 - in0*3) * (r1_new*1000 - in1*3) >= r0_old*r1_old*1_000_000
 *
 * Per-op signature domains (NUL-terminated):
 *   op 1 ADD_LIQUIDITY    → "LEC_AMM_ADD_V1\0"
 *   op 2 REMOVE_LIQUIDITY → "LEC_AMM_REMOVE_V1\0"
 *   op 3 SWAP             → "LEC_AMM_SWAP_V1\0"
 */

import { LecError, MAX_SUPPLY_LEM } from './types';
import { sha256, toHex, utf8Encode } from './crypto';
import { ed25519StrictCheck, publicAccountId, verifyEd25519 } from './lect1';
import {
  ASSET_MAX_SUPPLY_BASE,
  ByteReader,
  ByteWriter,
  MAX_POOLS,
  TOKEN_TXID_DOMAIN,
  TOKEN_TX_VERSION,
  concatBytes,
  isZero20,
  isZero32,
  LEC_ASSET_ID_HEX,
  LECAMM1_MAGIC,
  LECAMM1_MAGIC_BYTES,
  POOL_ID_DOMAIN,
  type ApplyCtx,
  type AssetRow,
  type LedgerPort,
  type UtxoInput,
  type UtxoOutput,
} from './tokens';

export const MINIMUM_LIQUIDITY = 1000n;
export const AMM_FEE_BPS = 30;
/** Exact per-asset cap for reserves/supply (same SQLite INTEGER bound as ledger rows). */
export const AMM_MAX_RESERVE = ASSET_MAX_SUPPLY_BASE;

export const LECAMM1_OP_ADD_LIQUIDITY = 1;
export const LECAMM1_OP_REMOVE_LIQUIDITY = 2;
export const LECAMM1_OP_SWAP = 3;

export const LECAMM1_OP_NAMES: Record<number, string> = {
  1: 'add_liquidity',
  2: 'remove_liquidity',
  3: 'swap',
};

export const LECAMM1_OP_DOMAINS: Record<number, string> = {
  [LECAMM1_OP_ADD_LIQUIDITY]: 'LEC_AMM_ADD_V1\0',
  [LECAMM1_OP_REMOVE_LIQUIDITY]: 'LEC_AMM_REMOVE_V1\0',
  [LECAMM1_OP_SWAP]: 'LEC_AMM_SWAP_V1\0',
};

export function lecAmm1OpDomain(op: number): string {
  const d = LECAMM1_OP_DOMAINS[op];
  if (!d) throw new LecError('E-1103', `LECAMM1_INVALID: unknown op ${op}`);
  return d;
}

export function hasLecAmm1Magic(bytes: Uint8Array): boolean {
  if (bytes.length < LECAMM1_MAGIC_BYTES) return false;
  for (let i = 0; i < LECAMM1_MAGIC_BYTES; i++) {
    if (bytes[i] !== LECAMM1_MAGIC.charCodeAt(i)) return false;
  }
  return true;
}

// ───────────────────────────── pure BigInt math (zero floats) ─────────────────────────────

/** floor(sqrt(n)) for n >= 0n, Newton's method on BigInt. */
export function isqrt(n: bigint): bigint {
  if (n < 0n) throw new RangeError('isqrt: negative');
  if (n < 2n) return n;
  let x = 1n << BigInt((n.toString(2).length + 1) >> 1);
  for (;;) {
    const y = (x + n / x) >> 1n;
    if (y >= x) return x;
    x = y;
  }
}

/** Exact Uniswap-v2 floor output with the 30 bps input fee. */
export function getAmountOut(amountIn: bigint, reserveIn: bigint, reserveOut: bigint): bigint {
  if (amountIn <= 0n) throw new LecError('E-1103', 'AMOUNT_INVALID: amount_in must be > 0');
  if (reserveIn <= 0n || reserveOut <= 0n) throw new LecError('E-1103', 'INSUFFICIENT_LIQUIDITY: reserve must be > 0');
  const inWithFee = amountIn * 997n;
  const numerator = inWithFee * reserveOut;
  const denominator = reserveIn * 1000n + inWithFee;
  return numerator / denominator;
}

export function ceilDiv(num: bigint, den: bigint): bigint {
  if (den <= 0n) throw new RangeError('ceilDiv: denominator must be > 0');
  return (num + den - 1n) / den;
}

export interface FirstLiquidityResult {
  lpUser: bigint;
  lpSupply: bigint;
  lpLocked: bigint;
}

export function addLiquidityFirst(amountA: bigint, amountB: bigint): FirstLiquidityResult {
  if (amountA <= 0n || amountB <= 0n) throw new LecError('E-1103', 'AMOUNT_INVALID: both deposit amounts must be > 0');
  if (amountA > AMM_MAX_RESERVE || amountB > AMM_MAX_RESERVE) {
    throw new LecError('E-1103', 'AMOUNT_INVALID: deposit exceeds reserve cap');
  }
  const lpUser = isqrt(amountA * amountB) - MINIMUM_LIQUIDITY;
  if (lpUser <= 0n) {
    throw new LecError('E-1103', 'INSUFFICIENT_LIQUIDITY: isqrt(a*b) <= MINIMUM_LIQUIDITY(1000)');
  }
  return { lpUser, lpSupply: lpUser + MINIMUM_LIQUIDITY, lpLocked: MINIMUM_LIQUIDITY };
}

export interface NextLiquidityResult {
  lpUser: bigint;
  usedA: bigint;
  usedB: bigint;
}

/**
 * Subsequent deposit: `lp = min(a*S/Ra, b*S/Rb)`; amounts actually pulled are
 * `ceil(lp*R/S)` (never above the caller's max) — floor LP, ceil pull favors the pool.
 */
export function addLiquidityNext(
  amountA: bigint,
  amountB: bigint,
  reserveA: bigint,
  reserveB: bigint,
  lpSupply: bigint,
): NextLiquidityResult {
  if (amountA <= 0n || amountB <= 0n) throw new LecError('E-1103', 'AMOUNT_INVALID: both deposit amounts must be > 0');
  if (reserveA <= 0n || reserveB <= 0n || lpSupply <= 0n) throw new LecError('E-1103', 'INSUFFICIENT_LIQUIDITY: empty pool');
  const lpA = (amountA * lpSupply) / reserveA;
  const lpB = (amountB * lpSupply) / reserveB;
  const lpUser = lpA < lpB ? lpA : lpB;
  if (lpUser <= 0n) throw new LecError('E-1103', 'INSUFFICIENT_LIQUIDITY: minted LP would be 0');
  const usedA = ceilDiv(lpUser * reserveA, lpSupply);
  const usedB = ceilDiv(lpUser * reserveB, lpSupply);
  if (usedA > amountA || usedB > amountB) {
    throw new LecError('E-1103', 'SLIPPAGE_EXCEEDED: required deposit exceeds the signed maximum');
  }
  return { lpUser, usedA, usedB };
}

export interface RemoveLiquidityResult {
  outA: bigint;
  outB: bigint;
}

export function removeLiquidityCalc(
  lpToBurn: bigint,
  reserveA: bigint,
  reserveB: bigint,
  lpSupply: bigint,
): RemoveLiquidityResult {
  if (lpToBurn <= 0n) throw new LecError('E-1103', 'AMOUNT_INVALID: lp_to_burn must be > 0');
  if (lpSupply <= 0n) throw new LecError('E-1103', 'INSUFFICIENT_LIQUIDITY: empty pool');
  const outA = (lpToBurn * reserveA) / lpSupply;
  const outB = (lpToBurn * reserveB) / lpSupply;
  if (outA <= 0n || outB <= 0n) throw new LecError('E-1103', 'INSUFFICIENT_OUTPUT: burn output would be 0');
  if (outA >= reserveA || outB >= reserveB) {
    throw new LecError('E-1103', 'INSUFFICIENT_LIQUIDITY: cannot drain the entire reserve');
  }
  return { outA, outB };
}

/**
 * Mandatory post-swap invariant (literal Bob #749 formula):
 *   (r0_new*1000 - in0*3) * (r1_new*1000 - in1*3) >= r0_old * r1_old * 1_000_000
 */
export function assertKInvariant(
  reserve0Old: bigint,
  reserve1Old: bigint,
  reserve0New: bigint,
  reserve1New: bigint,
  in0: bigint,
  in1: bigint,
): void {
  const lhs = (reserve0New * 1000n - in0 * 3n) * (reserve1New * 1000n - in1 * 3n);
  const rhs = reserve0Old * reserve1Old * 1_000_000n;
  if (lhs < rhs) {
    throw new LecError(
      'E-1113',
      `K_INVARIANT_VIOLATION: (${reserve0New.toString()}*1000-${in0.toString()}*3)*(${reserve1New.toString()}*1000-${in1.toString()}*3) < ${rhs.toString()}`,
    );
  }
}

/** Integer price impact in bps: `10000 - floor(amount_out * 10000 * reserve_in / (amount_in * reserve_out))`. */
export function priceImpactBps(
  amountIn: bigint,
  reserveIn: bigint,
  reserveOut: bigint,
  amountOut: bigint,
): number {
  if (amountIn <= 0n || reserveIn <= 0n || reserveOut <= 0n) return 0;
  const execScaled = (amountOut * 10000n * reserveIn) / (amountIn * reserveOut);
  const impact = 10000n - execScaled;
  if (impact <= 0n) return 0;
  if (impact > 10000n) return 10000;
  return Number(impact);
}

/** Canonical bytewise order (a < b) and pair id. */
export function compareAssetIds(a: Uint8Array, b: Uint8Array): number {
  for (let i = 0; i < 32; i++) {
    const x = a[i] ?? 0;
    const y = b[i] ?? 0;
    if (x !== y) return x < y ? -1 : 1;
  }
  return 0;
}

export function sortAssets(a: Uint8Array, b: Uint8Array): [Uint8Array, Uint8Array] {
  return compareAssetIds(a, b) <= 0 ? [a, b] : [b, a];
}

export function pairIdOf(asset0: Uint8Array, asset1: Uint8Array): Uint8Array {
  const buf = new Uint8Array(POOL_ID_DOMAIN.length + 64);
  buf.set(utf8Encode(POOL_ID_DOMAIN), 0);
  buf.set(asset0, POOL_ID_DOMAIN.length);
  buf.set(asset1, POOL_ID_DOMAIN.length + 32);
  return sha256(buf);
}

export function pairIdHexOf(assetAHex: string, assetBHex: string): string {
  const a = hexToBytes32(assetAHex);
  const b = hexToBytes32(assetBHex);
  return toHex(pairIdOf(a, b));
}

function hexToBytes32(hex: string): Uint8Array {
  if (!/^[0-9a-f]{64}$/i.test(hex)) throw new LecError('E-1103', 'LECAMM1_INVALID: asset_id must be 32-byte hex');
  const out = new Uint8Array(32);
  for (let i = 0; i < 32; i++) out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return out;
}

export function isNativeLec(assetIdHex: string): boolean {
  return assetIdHex.toLowerCase() === LEC_ASSET_ID_HEX;
}

// ───────────────────────────── wire codec ─────────────────────────────

export interface LecAmm1TxData {
  op: number;
  chainIdHash: Uint8Array;
  genesisHash: Uint8Array;
  networkId: number;
  expiryHeight: bigint;
  signerPk: Uint8Array;
  nonce: bigint;
  signature: Uint8Array;
  assetA: Uint8Array; // 32
  assetB: Uint8Array; // 32
  maxA?: bigint;
  maxB?: bigint;
  minLp?: bigint;
  lpToBurn?: bigint;
  minAOut?: bigint;
  minBOut?: bigint;
  direction?: number; // 0 = a→b, 1 = b→a
  amountIn?: bigint;
  minAmountOut?: bigint;
  inputs?: UtxoInput[];
  outputs?: UtxoOutput[];
}

export interface ParsedLecAmm1Tx extends LecAmm1TxData {
  version: number;
  raw: Uint8Array;
  canonical: Uint8Array;
  sigHash: Uint8Array;
  txid: Uint8Array;
  txidHex: string;
  signerPkh: Uint8Array;
  pairId: Uint8Array;
  pairIdHex: string;
  inputs: UtxoInput[];
  outputs: UtxoOutput[];
}

function checkPositive(name: string, v: bigint | undefined): bigint {
  if (v === undefined || v <= 0n || v > AMM_MAX_RESERVE) {
    throw new LecError(
      'E-1103',
      `AMOUNT_INVALID: ${name} ${v === undefined ? 'missing' : v.toString()} outside (0, ${AMM_MAX_RESERVE.toString()}]`,
    );
  }
  return v;
}

function writeUtxoLegAmm(w: ByteWriter, inputs: UtxoInput[], outputs: UtxoOutput[]): void {
  w.u8(inputs.length);
  for (const inp of inputs) {
    w.bytes(inp.prevTxid);
    w.u16le(inp.prevVout);
  }
  w.u8(outputs.length);
  for (const o of outputs) {
    w.u64le(o.valueLem);
    w.bytes(o.accountId);
  }
}

function readUtxoInputsAmm(r: ByteReader, max: number): UtxoInput[] {
  const count = r.u8('inputs_count');
  if (count > max) throw new LecError('E-1103', `LECAMM1_INVALID: ${count} inputs > ${max}`);
  const inputs: UtxoInput[] = [];
  const seen = new Set<string>();
  for (let i = 0; i < count; i++) {
    const prevTxid = r.bytes(32, `inputs[${i}].prev_txid`);
    const prevVout = r.u16le(`inputs[${i}].prev_vout`);
    const key = `${toHex(prevTxid)}:${prevVout}`;
    if (seen.has(key)) throw new LecError('E-1103', `LECAMM1_INVALID: duplicate input outpoint ${key} inside one transaction`);
    seen.add(key);
    inputs.push({ prevTxid, prevVout });
  }
  return inputs;
}

function readUtxoOutputsAmm(r: ByteReader, max: number): UtxoOutput[] {
  const count = r.u8('outputs_count');
  if (count > max) throw new LecError('E-1103', `LECAMM1_INVALID: ${count} outputs > ${max}`);
  const outputs: UtxoOutput[] = [];
  let outSum = 0n;
  for (let i = 0; i < count; i++) {
    const valueLem = r.u64le(`outputs[${i}].value`);
    const accountId = r.bytes(20, `outputs[${i}].account_id`);
    if (valueLem <= 0n) throw new LecError('E-1103', `LECAMM1_INVALID: output ${i} value must be > 0`);
    if (valueLem > MAX_SUPPLY_LEM) throw new LecError('E-1106', 'LECAMM1_INVALID: output value exceeds MAX_SUPPLY');
    if (isZero20(accountId)) throw new LecError('E-1103', 'ACCOUNT_INVALID: output account_id is zero');
    outSum += valueLem;
    if (outSum > MAX_SUPPLY_LEM) throw new LecError('E-1106', 'LECAMM1_INVALID: total output value exceeds MAX_SUPPLY');
    outputs.push({ valueLem, accountId });
  }
  return outputs;
}

function checkPairOrder(assetA: Uint8Array, assetB: Uint8Array): void {
  if (compareAssetIds(assetA, assetB) >= 0) {
    throw new LecError('E-1103', 'PAIR_ORDER_INVALID: asset_a must be bytewise < asset_b (canonical sorted pair)');
  }
}

/** Serialize the signed canonical prefix of a `LECAMM1` tx. */
export function canonicalLecAmm1(tx: LecAmm1TxData): Uint8Array {
  checkPairOrder(tx.assetA, tx.assetB);
  const w = new ByteWriter();
  w.ascii(LECAMM1_MAGIC);
  w.u8(TOKEN_TX_VERSION);
  w.u8(tx.op);
  w.u8(0);
  if (tx.chainIdHash.length !== 8) throw new LecError('E-1103', 'LECAMM1_INVALID: chain_id_hash must be 8 bytes');
  w.bytes(tx.chainIdHash);
  if (tx.genesisHash.length !== 32) throw new LecError('E-1103', 'LECAMM1_INVALID: genesis_hash must be 32 bytes');
  w.bytes(tx.genesisHash);
  w.u8(tx.networkId & 0xff);
  w.u64le(tx.expiryHeight);
  if (tx.signerPk.length !== 32) throw new LecError('E-1103', 'LECAMM1_INVALID: signer_pk must be 32 bytes');
  w.bytes(tx.signerPk);
  w.u64le(tx.nonce);

  const inputs = tx.inputs ?? [];
  const outputs = tx.outputs ?? [];
  w.bytes(tx.assetA);
  w.bytes(tx.assetB);
  switch (tx.op) {
    case LECAMM1_OP_ADD_LIQUIDITY: {
      const maxA = checkPositive('max_a', tx.maxA);
      const maxB = checkPositive('max_b', tx.maxB);
      const minLp = checkPositive('min_lp', tx.minLp);
      w.u64le(maxA);
      w.u64le(maxB);
      w.u64le(minLp);
      writeUtxoLegAmm(w, inputs, outputs);
      break;
    }
    case LECAMM1_OP_REMOVE_LIQUIDITY: {
      const lpToBurn = checkPositive('lp_to_burn', tx.lpToBurn);
      const minAOut = checkPositive('min_a_out', tx.minAOut);
      const minBOut = checkPositive('min_b_out', tx.minBOut);
      w.u64le(lpToBurn);
      w.u64le(minAOut);
      w.u64le(minBOut);
      writeUtxoLegAmm(w, inputs, outputs);
      break;
    }
    case LECAMM1_OP_SWAP: {
      const direction = tx.direction ?? 0;
      if (direction !== 0 && direction !== 1) throw new LecError('E-1103', 'LECAMM1_INVALID: direction must be 0 or 1');
      const amountIn = checkPositive('amount_in', tx.amountIn);
      const minAmountOut = checkPositive('min_amount_out', tx.minAmountOut);
      w.u8(direction);
      w.u64le(amountIn);
      w.u64le(minAmountOut);
      writeUtxoLegAmm(w, inputs, outputs);
      break;
    }
    default:
      throw new LecError('E-1103', `LECAMM1_INVALID: unknown op ${tx.op}`);
  }
  return w.toBytes();
}

export function lecAmm1SigHash(tx: LecAmm1TxData): Uint8Array {
  return sha256(concatBytes([utf8Encode(lecAmm1OpDomain(tx.op)), canonicalLecAmm1(tx)]));
}

export function lecAmm1TxidFromCanonical(op: number, canonical: Uint8Array): Uint8Array {
  return sha256(concatBytes([utf8Encode(TOKEN_TXID_DOMAIN), utf8Encode(lecAmm1OpDomain(op)), canonical]));
}

export function encodeLecAmm1Tx(tx: LecAmm1TxData): Uint8Array {
  const canonical = canonicalLecAmm1(tx);
  if (tx.signature.length !== 64) throw new LecError('E-1103', 'LECAMM1_INVALID: signature must be 64 bytes');
  const total = canonical.length + 68;
  if (total > 8192) throw new LecError('E-1106', `PAYLOAD_TOO_LARGE: LECAMM1 tx ${total} B exceeds 8192 B`);
  const out = new Uint8Array(total);
  out.set(canonical, 0);
  out.set(tx.signature, canonical.length);
  new DataView(out.buffer).setUint32(total - 4, total, true);
  return out;
}

export function parseLecAmm1Tx(bytes: Uint8Array): ParsedLecAmm1Tx {
  if (!(bytes instanceof Uint8Array)) throw new LecError('E-1103', 'LECAMM1_INVALID: tx must be bytes');
  if (bytes.length > 8192) {
    throw new LecError('E-1106', `PAYLOAD_TOO_LARGE: LECAMM1 tx ${bytes.length} B exceeds 8192 B`);
  }
  const OVERHEAD = LECAMM1_MAGIC_BYTES + 1 + 1 + 1 + 8 + 32 + 1 + 8 + 32 + 8 + 64 + 4;
  if (bytes.length < OVERHEAD + 64) {
    throw new LecError('E-1103', `LECAMM1_INVALID: tx truncated (${bytes.length} B)`);
  }
  for (let i = 0; i < LECAMM1_MAGIC_BYTES; i++) {
    if (bytes[i] !== LECAMM1_MAGIC.charCodeAt(i)) {
      throw new LecError('E-1103', 'LECAMM1_INVALID: bad magic (expected LECAMM1)');
    }
  }
  const r = new ByteReader(bytes, LECAMM1_MAGIC_BYTES, 'LECAMM1_INVALID');
  const version = r.u8('version');
  if (version !== TOKEN_TX_VERSION) throw new LecError('E-1103', `LECAMM1_INVALID: unsupported version ${version}`);
  const op = r.u8('op');
  if (!LECAMM1_OP_DOMAINS[op]) throw new LecError('E-1103', `LECAMM1_INVALID: unknown op ${op}`);
  const reserved = r.u8('reserved');
  if (reserved !== 0) throw new LecError('E-1103', 'LECAMM1_INVALID: reserved byte must be 0');
  const chainIdHash = r.bytes(8, 'chain_id_hash');
  const genesisHash = r.bytes(32, 'genesis_hash');
  const networkId = r.u8('network_id');
  if (networkId !== 0x54) {
    throw new LecError('E-1103', `LECAMM1_INVALID: network_id 0x${networkId.toString(16)} != expected testnet 0x54`);
  }
  const expiryHeight = r.u64le('expiry_height');
  if (expiryHeight === 0n) throw new LecError('E-1103', 'LECAMM1_INVALID: deadline_height must not be 0 for LECAMM1');
  if (expiryHeight > BigInt(Number.MAX_SAFE_INTEGER)) {
    throw new LecError('E-1103', 'LECAMM1_INVALID: deadline_height outside the safe integer range');
  }
  const signerPk = r.bytes(32, 'signer_pk');
  if (isZero32(signerPk)) throw new LecError('E-1103', 'LECAMM1_INVALID: signer_pk must not be zero');
  const nonce = r.u64le('nonce');

  const assetA = r.bytes(32, 'asset_a');
  const assetB = r.bytes(32, 'asset_b');
  checkPairOrder(assetA, assetB);
  const pairId = pairIdOf(assetA, assetB);
  const hasLec = toHex(assetA) === LEC_ASSET_ID_HEX;

  const tx: ParsedLecAmm1Tx = {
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
    txidHex: '',
    pairId,
    pairIdHex: toHex(pairId),
    assetA,
    assetB,
    inputs: [],
    outputs: [],
  };

  switch (op) {
    case LECAMM1_OP_ADD_LIQUIDITY: {
      const maxA = checkPositive('max_a', r.u64le('max_a'));
      const maxB = checkPositive('max_b', r.u64le('max_b'));
      const minLp = checkPositive('min_lp', r.u64le('min_lp'));
      const inputs = readUtxoInputsAmm(r, 8);
      const outputs = readUtxoOutputsAmm(r, 16);
      if (hasLec) {
        if (inputs.length < 1) throw new LecError('E-1103', 'LECAMM1_INVALID: LEC-pair ADD_LIQUIDITY requires 1..8 LEC inputs');
      } else if (inputs.length !== 0 || outputs.length !== 0) {
        throw new LecError('E-1103', 'LECAMM1_INVALID: token-token ADD_LIQUIDITY must carry 0 inputs and 0 outputs');
      }
      Object.assign(tx, { maxA, maxB, minLp, inputs, outputs });
      break;
    }
    case LECAMM1_OP_REMOVE_LIQUIDITY: {
      const lpToBurn = checkPositive('lp_to_burn', r.u64le('lp_to_burn'));
      const minAOut = checkPositive('min_a_out', r.u64le('min_a_out'));
      const minBOut = checkPositive('min_b_out', r.u64le('min_b_out'));
      const inputs = readUtxoInputsAmm(r, 8);
      const outputs = readUtxoOutputsAmm(r, 16);
      if (inputs.length !== 0) throw new LecError('E-1103', 'LECAMM1_INVALID: REMOVE_LIQUIDITY must not spend inputs');
      if (hasLec) {
        if (outputs.length < 1) throw new LecError('E-1103', 'LECAMM1_INVALID: LEC-pair REMOVE_LIQUIDITY requires 1..16 payout outputs');
      } else if (outputs.length !== 0) {
        throw new LecError('E-1103', 'LECAMM1_INVALID: token-token REMOVE_LIQUIDITY must carry 0 outputs');
      }
      Object.assign(tx, { lpToBurn, minAOut, minBOut, inputs, outputs });
      break;
    }
    case LECAMM1_OP_SWAP: {
      const direction = r.u8('direction');
      if (direction !== 0 && direction !== 1) throw new LecError('E-1103', 'LECAMM1_INVALID: direction must be 0 or 1');
      const amountIn = checkPositive('amount_in', r.u64le('amount_in'));
      const minAmountOut = checkPositive('min_amount_out', r.u64le('min_amount_out'));
      const inputs = readUtxoInputsAmm(r, 8);
      const outputs = readUtxoOutputsAmm(r, 16);
      const inIsLec = direction === 0 ? hasLec : toHex(assetB) === LEC_ASSET_ID_HEX;
      const outIsLec = direction === 0 ? toHex(assetB) === LEC_ASSET_ID_HEX : hasLec;
      if (inIsLec && inputs.length < 1) {
        throw new LecError('E-1103', 'LECAMM1_INVALID: LEC-input SWAP requires 1..8 LEC inputs');
      }
      if (!inIsLec && inputs.length !== 0) {
        throw new LecError('E-1103', 'LECAMM1_INVALID: token-input SWAP must carry 0 inputs');
      }
      if (outIsLec && outputs.length < 1) {
        throw new LecError('E-1103', 'LECAMM1_INVALID: LEC-output SWAP requires 1..16 payout outputs');
      }
      if (!outIsLec && !inIsLec && outputs.length !== 0) {
        throw new LecError('E-1103', 'LECAMM1_INVALID: token-to-token SWAP must carry 0 outputs');
      }
      Object.assign(tx, { direction, amountIn, minAmountOut, inputs, outputs });
      break;
    }
    default:
      throw new LecError('E-1103', `LECAMM1_INVALID: unknown op ${op}`);
  }

  const canonicalEnd = bytes.length - 68;
  if (r.offset !== canonicalEnd) {
    throw new LecError(
      'E-1103',
      `LECAMM1_INVALID: op body ends at ${r.offset} but canonical prefix must end at ${canonicalEnd}`,
    );
  }
  const canonical = bytes.slice(0, canonicalEnd);
  const signature = bytes.slice(canonicalEnd, canonicalEnd + 64);
  const declared = new DataView(bytes.buffer, bytes.byteOffset + canonicalEnd + 64, 4).getUint32(0, true);
  if (declared !== bytes.length) {
    throw new LecError('E-1103', `LECAMM1_INVALID: tx_len trailer ${declared} != byte length ${bytes.length}`);
  }
  tx.canonical = canonical;
  tx.signature = signature;
  tx.sigHash = sha256(concatBytes([utf8Encode(lecAmm1OpDomain(op)), canonical]));
  tx.txid = lecAmm1TxidFromCanonical(op, canonical);
  tx.txidHex = toHex(tx.txid);
  return tx;
}

export async function verifyLecAmm1Signature(tx: ParsedLecAmm1Tx): Promise<{ ok: boolean; reason?: string }> {
  const strict = ed25519StrictCheck(tx.signerPk, tx.signature);
  if (!strict.ok) return { ok: false, reason: strict.reason ?? 'non-canonical signature' };
  const ok = await verifyEd25519(tx.signerPk, tx.signature, tx.sigHash);
  return ok ? { ok: true } : { ok: false, reason: 'Ed25519 signature invalid' };
}

// ───────────────────────────── apply ─────────────────────────────

export interface AmmApplyResult {
  pairId: string;
  actorPkh: string;
  op: number;
  amountInA?: bigint;
  amountInB?: bigint;
  amountOutA?: bigint;
  amountOutB?: bigint;
  lpDelta?: bigint;
}

function requirePool(port: LedgerPort, pairIdHex: string) {
  const pool = port.getPool(pairIdHex);
  if (!pool) throw new LecError('E-0404', `POOL_NOT_FOUND: pool ${pairIdHex.slice(0, 16)}… does not exist`);
  return pool;
}

function settleLecLeg(
  port: LedgerPort,
  inputs: UtxoInput[],
  outputs: UtxoOutput[],
  signerPkhHex: string,
  txidHex: string,
  ctx: ApplyCtx,
  expectedNet?: bigint,
): { net: bigint; outSum: bigint } {
  const seen = new Set<string>();
  let inSum = 0n;
  for (const inp of inputs) {
    const key = `${toHex(inp.prevTxid)}:${inp.prevVout}`;
    if (seen.has(key)) throw new LecError('E-1103', 'LECAMM1_INVALID: duplicate input outpoint');
    seen.add(key);
    const utxo = port.getUtxo(toHex(inp.prevTxid), inp.prevVout);
    if (!utxo) throw new LecError('E-1104', `UNKNOWN_OUTPOINT: ${key} is not in the public UTXO set`, { httpStatus: 409 });
    if (utxo.spent) throw new LecError('E-1104', `NULLIFIER_SPENT: outpoint ${key} is already spent`, { httpStatus: 409 });
    if (utxo.accountIdHex !== signerPkhHex) {
      throw new LecError('E-1103', `INPUT_OWNER_MISMATCH: input ${key} is not owned by the signer`, { httpStatus: 422 });
    }
    inSum += utxo.valueLem;
  }
  let outSum = 0n;
  for (const o of outputs) outSum += o.valueLem;
  if (inSum > MAX_SUPPLY_LEM) throw new LecError('E-1106', 'VALUE_OVERFLOW: input sum exceeds MAX_SUPPLY');
  const net = inSum - outSum;
  if (net < 0n) throw new LecError('E-1103', `VALUE_CONSERVATION: Σin ${inSum.toString()} < Σout ${outSum.toString()}`);
  if (expectedNet !== undefined && net !== expectedNet) {
    throw new LecError('E-1103', `VALUE_CONSERVATION: LEC leg net ${net.toString()} != signed amount ${expectedNet.toString()}`);
  }
  for (const inp of inputs) port.spendUtxo(toHex(inp.prevTxid), inp.prevVout, txidHex, ctx.nowSec);
  for (let vout = 0; vout < outputs.length; vout++) {
    const o = outputs[vout]!;
    port.insertUtxo(txidHex, vout, toHex(o.accountId), o.valueLem, ctx.height);
  }
  return { net, outSum };
}

function tokenDebit(port: LedgerPort, assetIdHex: string, ownerHex: string, amount: bigint, ctx: ApplyCtx, symbol?: string): AssetRow {
  const asset = port.getAsset(assetIdHex);
  if (!asset) throw new LecError('E-0404', `ASSET_NOT_FOUND: asset ${assetIdHex.slice(0, 16)}… does not exist`);
  void symbol;
  const bal = port.getBalance(assetIdHex, ownerHex);
  if (bal?.frozen) throw new LecError('E-1103', `ACCOUNT_FROZEN: account is frozen for ${asset.symbol}`, { httpStatus: 403 });
  if (!bal || bal.amount < amount) {
    throw new LecError(
      'E-1103',
      `INSUFFICIENT_ASSET_BALANCE: need ${amount.toString()} ${asset.symbol}, have ${(bal?.amount ?? 0n).toString()}`,
    );
  }
  const next = bal.amount - amount;
  port.putBalance(assetIdHex, ownerHex, { amount: next, frozen: bal.frozen, updated_height: ctx.height });
  if (bal.amount > 0n && next === 0n) {
    port.putAsset({ ...asset, holders: Math.max(0, asset.holders - 1) });
  }
  return asset;
}

function tokenCredit(port: LedgerPort, assetIdHex: string, ownerHex: string, amount: bigint, ctx: ApplyCtx): AssetRow {
  const asset = port.getAsset(assetIdHex);
  if (!asset) throw new LecError('E-0404', `ASSET_NOT_FOUND: asset ${assetIdHex.slice(0, 16)}… does not exist`);
  const bal = port.getBalance(assetIdHex, ownerHex);
  if (bal?.frozen) throw new LecError('E-1103', `ACCOUNT_FROZEN: account is frozen for ${asset.symbol}`, { httpStatus: 403 });
  const prevAmount = bal?.amount ?? 0n;
  const next = prevAmount + amount;
  if (next > ASSET_MAX_SUPPLY_BASE) throw new LecError('E-1103', 'SUPPLY_INVALID: balance overflow');
  port.putBalance(assetIdHex, ownerHex, { amount: next, frozen: bal?.frozen ?? false, updated_height: ctx.height });
  if (prevAmount === 0n && next > 0n) {
    port.putAsset({ ...asset, holders: asset.holders + 1 });
  }
  return asset;
}

/** Stateful apply of one `LECAMM1` op (pool create/add/remove/swap) inside the block transaction. */
export function applyLecAmm1Op(port: LedgerPort, tx: ParsedLecAmm1Tx, ctx: ApplyCtx): AmmApplyResult {
  const signerPkh = toHex(tx.signerPkh);
  if (BigInt(ctx.height) > tx.expiryHeight) {
    throw new LecError('E-1103', `LECAMM_EXPIRED: deadline_height ${tx.expiryHeight.toString()} < candidate height ${ctx.height}`);
  }
  const aHex = toHex(tx.assetA);
  const bHex = toHex(tx.assetB);
  const aIsLec = aHex === LEC_ASSET_ID_HEX;
  const pairIdHex = tx.pairIdHex;

  switch (tx.op) {
    case LECAMM1_OP_ADD_LIQUIDITY: {
      const maxA = tx.maxA!;
      const maxB = tx.maxB!;
      const minLp = tx.minLp!;
      const inputs = tx.inputs ?? [];
      const outputs = tx.outputs ?? [];
      // LEC side amount is fixed by the signed UTXO equation; compute before mutating reserves.
      let lecNet = 0n;
      if (aIsLec) {
        const settled = settleLecLeg(port, inputs, outputs, signerPkh, ctx.txidHex, ctx);
        lecNet = settled.net;
        if (lecNet <= 0n) throw new LecError('E-1103', 'AMOUNT_INVALID: LEC deposit amount must be > 0');
        if (lecNet > maxA) {
          throw new LecError('E-1103', `SLIPPAGE_EXCEEDED: LEC deposit ${lecNet.toString()} > max_a ${maxA.toString()}`);
        }
      }
      const pool = port.getPool(pairIdHex);
      if (!pool) {
        if (port.countPools() >= MAX_POOLS) {
          throw new LecError('E-1107', `POOL_CAP_REACHED: free-tier cap ${MAX_POOLS} pools reached`);
        }
        const amtA = aIsLec ? lecNet : maxA;
        const amtB = maxB;
        if (amtA <= 0n || amtB <= 0n) throw new LecError('E-1103', 'AMOUNT_INVALID: deposit amounts must be > 0');
        const first = addLiquidityFirst(amtA, amtB);
        if (first.lpUser < minLp) {
          throw new LecError('E-1103', `SLIPPAGE_EXCEEDED: lp_user ${first.lpUser.toString()} < min_lp ${minLp.toString()}`);
        }
        if (!aIsLec) tokenDebit(port, aHex, signerPkh, amtA, ctx);
        tokenDebit(port, bHex, signerPkh, amtB, ctx);
        const row = {
          pair_id: pairIdHex,
          asset_a: aHex,
          asset_b: bHex,
          reserve_a: amtA,
          reserve_b: amtB,
          lp_supply: first.lpSupply,
          lp_locked: MINIMUM_LIQUIDITY,
          k_last: (amtA * amtB).toString(),
          fee_bps: AMM_FEE_BPS,
          created_height: ctx.height,
          created_at: ctx.nowSec,
          last_swap_height: null,
          swap_count: 0,
          volume_a: 0n,
          volume_b: 0n,
        };
        port.putPool(row);
        port.putLp(pairIdHex, signerPkh, { lp: first.lpUser, updated_height: ctx.height });
        return { pairId: pairIdHex, actorPkh: signerPkh, op: tx.op, amountInA: amtA, amountInB: amtB, lpDelta: first.lpUser };
      }
      // Existing pool.
      if (pool.lp_supply !== port.sumLp(pairIdHex) + MINIMUM_LIQUIDITY) {
        throw new LecError('E-1113', 'LP_SUPPLY_INVARIANT: lp_supply != Σ lp_balances + 1000');
      }
      const S = pool.lp_supply;
      let amtA: bigint;
      let amtB: bigint;
      let lpUser: bigint;
      let depA: bigint;
      let depB: bigint;
      if (aIsLec) {
        amtA = lecNet; // full signed LEC amount is deposited
        amtB = maxB;
        const lpA = (amtA * S) / pool.reserve_a;
        const lpB = (amtB * S) / pool.reserve_b;
        lpUser = lpA < lpB ? lpA : lpB;
        if (lpUser <= 0n) throw new LecError('E-1103', 'INSUFFICIENT_LIQUIDITY: minted LP would be 0');
        const usedB = ceilDiv(lpUser * pool.reserve_b, S);
        if (usedB > maxB) throw new LecError('E-1103', 'SLIPPAGE_EXCEEDED: required token deposit exceeds max_b');
        if (lpUser < minLp) {
          throw new LecError('E-1103', `SLIPPAGE_EXCEEDED: lp_user ${lpUser.toString()} < min_lp ${minLp.toString()}`);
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
          throw new LecError('E-1103', `SLIPPAGE_EXCEEDED: lp_user ${lpUser.toString()} < min_lp ${minLp.toString()}`);
        }
        depA = calc.usedA;
        depB = calc.usedB;
        tokenDebit(port, aHex, signerPkh, depA, ctx);
        tokenDebit(port, bHex, signerPkh, depB, ctx);
      }
      const newRa = pool.reserve_a + depA;
      const newRb = pool.reserve_b + depB;
      if (newRa > AMM_MAX_RESERVE || newRb > AMM_MAX_RESERVE) {
        throw new LecError('E-1103', 'AMOUNT_INVALID: reserve would exceed cap');
      }
      const newS = S + lpUser;
      if (newS > AMM_MAX_RESERVE) throw new LecError('E-1103', 'AMOUNT_INVALID: lp_supply would exceed cap');
      port.putPool({
        ...pool,
        reserve_a: newRa,
        reserve_b: newRb,
        lp_supply: newS,
        k_last: (newRa * newRb).toString(),
      });
      const prevLp = port.getLp(pairIdHex, signerPkh);
      port.putLp(pairIdHex, signerPkh, { lp: (prevLp?.lp ?? 0n) + lpUser, updated_height: ctx.height });
      return { pairId: pairIdHex, actorPkh: signerPkh, op: tx.op, amountInA: depA, amountInB: depB, lpDelta: lpUser };
    }

    case LECAMM1_OP_REMOVE_LIQUIDITY: {
      const pool = requirePool(port, pairIdHex);
      const lpToBurn = tx.lpToBurn!;
      if (pool.lp_supply !== port.sumLp(pairIdHex) + MINIMUM_LIQUIDITY) {
        throw new LecError('E-1113', 'LP_SUPPLY_INVARIANT: lp_supply != Σ lp_balances + 1000');
      }
      const ownerLp = port.getLp(pairIdHex, signerPkh);
      if (!ownerLp || ownerLp.lp < lpToBurn) {
        throw new LecError(
          'E-1103',
          `INSUFFICIENT_LP: cannot burn ${lpToBurn.toString()} LP with balance ${(ownerLp?.lp ?? 0n).toString()}`,
        );
      }
      const { outA, outB } = removeLiquidityCalc(lpToBurn, pool.reserve_a, pool.reserve_b, pool.lp_supply);
      if (outA < tx.minAOut! || outB < tx.minBOut!) {
        throw new LecError(
          'E-1103',
          `SLIPPAGE_EXCEEDED: out_a ${outA.toString()} / out_b ${outB.toString()} below min ${tx.minAOut!.toString()}/${tx.minBOut!.toString()}`,
        );
      }
      // Settlement checks BEFORE state writes.
      let outputsSum = 0n;
      for (const o of tx.outputs ?? []) outputsSum += o.valueLem;
      if (aIsLec) {
        if (outputsSum !== outA) {
          throw new LecError('E-1103', `VALUE_CONSERVATION: LEC payout outputs ${outputsSum.toString()} != out_a ${outA.toString()}`);
        }
        for (let vout = 0; vout < (tx.outputs ?? []).length; vout++) {
          const o = tx.outputs![vout]!;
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
      const direction = tx.direction!;
      const amountIn = tx.amountIn!;
      const minOut = tx.minAmountOut!;
      const inIsA = direction === 0;
      const inAssetHex = inIsA ? aHex : bHex;
      const outAssetHex = inIsA ? bHex : aHex;
      const inIsLec = inAssetHex === LEC_ASSET_ID_HEX;
      const outIsLec = outAssetHex === LEC_ASSET_ID_HEX;
      const reserveIn = inIsA ? pool.reserve_a : pool.reserve_b;
      const reserveOut = inIsA ? pool.reserve_b : pool.reserve_a;

      // LEC input: the signed UTXO net must equal amount_in exactly.
      if (inIsLec) {
        settleLecLeg(port, tx.inputs ?? [], tx.outputs ?? [], signerPkh, ctx.txidHex, ctx, amountIn);
      }

      const amountOut = getAmountOut(amountIn, reserveIn, reserveOut);
      if (amountOut <= 0n) throw new LecError('E-1103', 'INSUFFICIENT_OUTPUT: amount_out floors to 0');
      if (amountOut < minOut) {
        throw new LecError('E-1103', `SLIPPAGE_EXCEEDED: amount_out ${amountOut.toString()} < min_amount_out ${minOut.toString()}`);
      }
      if (amountOut >= reserveOut) throw new LecError('E-1103', 'INSUFFICIENT_LIQUIDITY: amount_out >= reserve_out');

      // LEC output: payout outputs must sum exactly to amount_out.
      if (outIsLec) {
        let outSum = 0n;
        for (const o of tx.outputs ?? []) outSum += o.valueLem;
        if (outSum !== amountOut) {
          throw new LecError('E-1103', `VALUE_CONSERVATION: LEC payout outputs ${outSum.toString()} != amount_out ${amountOut.toString()}`);
        }
      }

      // Token legs (debit in-asset, credit out-asset).
      const tokenInHex = inIsLec ? null : inAssetHex;
      const tokenOutHex = outIsLec ? null : outAssetHex;
      if (tokenInHex) tokenDebit(port, tokenInHex, signerPkh, amountIn, ctx);
      if (tokenOutHex) tokenCredit(port, tokenOutHex, signerPkh, amountOut, ctx);
      if (outIsLec) {
        for (let vout = 0; vout < (tx.outputs ?? []).length; vout++) {
          const o = tx.outputs![vout]!;
          port.insertUtxo(ctx.txidHex, vout, toHex(o.accountId), o.valueLem, ctx.height);
        }
      }

      const newRa = inIsA ? pool.reserve_a + amountIn : pool.reserve_a - amountOut;
      const newRb = inIsA ? pool.reserve_b - amountOut : pool.reserve_b + amountIn;
      if (newRa <= 0n || newRb <= 0n) throw new LecError('E-1103', 'INSUFFICIENT_LIQUIDITY: reserve would hit zero');
      if (newRa > AMM_MAX_RESERVE || newRb > AMM_MAX_RESERVE) {
        throw new LecError('E-1103', 'AMOUNT_INVALID: reserve would exceed cap');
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
        volume_b: pool.volume_b + inB,
      });
      return {
        pairId: pairIdHex,
        actorPkh: signerPkh,
        op: tx.op,
        amountInA: inA,
        amountInB: inB,
        amountOutA: inIsA ? 0n : amountOut,
        amountOutB: inIsA ? amountOut : 0n,
      };
    }

    default:
      throw new LecError('E-1103', `LECAMM1_INVALID: unknown op ${tx.op}`);
  }
}

// ───────────────────────────── SQL schema ─────────────────────────────

/** Additive AMM tables (pools, LP balances, ops index, undo journal). */
export const AMM_SCHEMA_STATEMENTS: readonly string[] = [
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
  `CREATE INDEX IF NOT EXISTS amm_undo_height ON amm_undo(height)`,
];
