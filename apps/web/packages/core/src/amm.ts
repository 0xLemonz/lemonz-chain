/**
 * Phase 10 Wave 2B — browser-side `LECAMM1` constant-product AMM (`x·y = k`)
 * codec + 100 % BigInt math, bit-for-bit identical to `apps/cloud/src/amm.ts`.
 *
 *   pair sorting     asset0 < asset1 (bytewise, native LEC = 0x00…00)
 *   pair_id          SHA-256("LEC_POOL_V1" || asset0[32] || asset1[32])
 *   fee              30 bps: amount_in_with_fee = amount_in * 997
 *   amount_out       floor(in*997*reserve_out / (reserve_in*1000 + in*997))
 *   MINIMUM_LIQUIDITY 1000 LP locked forever at DEAD_PKH = 0x00…00
 *
 * No floats anywhere. Everything here is public/transparent (`tut…`).
 */
import {
  ByteReader,
  ByteWriter,
  LECAMM1_MAGIC,
  LECAMM1_MAGIC_BYTES,
  LECAMM1_MEDIA_TYPE,
  LECAMM1_SUBMIT_MAX_BYTES,
  LEC_ASSET_ID_HEX,
  MAX_ASSETS as _UNUSED_MAX_ASSETS,
  POOL_ID_DOMAIN,
  TOKEN_TXID_DOMAIN,
  TOKEN_TX_VERSION,
  TokenCodecError,
  ASSET_MAX_SUPPLY_BASE,
  concatBytes,
  deriveAssetId as _UNUSED_DERIVE,
  hasLectK1Magic as _UNUSED_LECTK1,
  hexToBytesStrict,
  isZero20,
  isZero32,
  sha256Sync,
  toHexLower,
  utf8Encode,
  type UtxoInput,
  type UtxoOutput,
} from './asset-tokens';
import { MAX_SUPPLY_LEM, ed25519StrictCheck, type PublicEd25519Keypair } from './lect1';

export const LECAMM1_MAX_TX_BYTES = 8192;
export const MINIMUM_LIQUIDITY = 1000n;
export const AMM_FEE_BPS = 30;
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

void LECAMM1_MEDIA_TYPE;
void LECAMM1_SUBMIT_MAX_BYTES;
void _UNUSED_MAX_ASSETS;
void _UNUSED_DERIVE;
void _UNUSED_LECTK1;

export function lecAmm1OpDomain(op: number): string {
  const d = LECAMM1_OP_DOMAINS[op];
  if (!d) throw new TokenCodecError('E-1103', `LECAMM1_INVALID: unknown op ${op}`);
  return d;
}

export function hasLecAmm1Magic(bytes: Uint8Array): boolean {
  if (bytes.length < LECAMM1_MAGIC_BYTES) return false;
  for (let i = 0; i < LECAMM1_MAGIC_BYTES; i++) {
    if (bytes[i] !== LECAMM1_MAGIC.charCodeAt(i)) return false;
  }
  return true;
}

// ───────────────────────────── pure BigInt math ─────────────────────────────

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

export function getAmountOut(amountIn: bigint, reserveIn: bigint, reserveOut: bigint): bigint {
  if (amountIn <= 0n) throw new TokenCodecError('E-1103', 'AMOUNT_INVALID: amount_in must be > 0');
  if (reserveIn <= 0n || reserveOut <= 0n) throw new TokenCodecError('E-1103', 'INSUFFICIENT_LIQUIDITY: reserve must be > 0');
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
  if (amountA <= 0n || amountB <= 0n) throw new TokenCodecError('E-1103', 'AMOUNT_INVALID: both deposit amounts must be > 0');
  if (amountA > AMM_MAX_RESERVE || amountB > AMM_MAX_RESERVE) throw new TokenCodecError('E-1103', 'AMOUNT_INVALID: deposit exceeds reserve cap');
  const lpUser = isqrt(amountA * amountB) - MINIMUM_LIQUIDITY;
  if (lpUser <= 0n) throw new TokenCodecError('E-1103', 'INSUFFICIENT_LIQUIDITY: isqrt(a*b) <= MINIMUM_LIQUIDITY(1000)');
  return { lpUser, lpSupply: lpUser + MINIMUM_LIQUIDITY, lpLocked: MINIMUM_LIQUIDITY };
}

export interface NextLiquidityResult {
  lpUser: bigint;
  usedA: bigint;
  usedB: bigint;
}

export function addLiquidityNext(
  amountA: bigint,
  amountB: bigint,
  reserveA: bigint,
  reserveB: bigint,
  lpSupply: bigint,
): NextLiquidityResult {
  if (amountA <= 0n || amountB <= 0n) throw new TokenCodecError('E-1103', 'AMOUNT_INVALID: both deposit amounts must be > 0');
  if (reserveA <= 0n || reserveB <= 0n || lpSupply <= 0n) throw new TokenCodecError('E-1103', 'INSUFFICIENT_LIQUIDITY: empty pool');
  const lpA = (amountA * lpSupply) / reserveA;
  const lpB = (amountB * lpSupply) / reserveB;
  const lpUser = lpA < lpB ? lpA : lpB;
  if (lpUser <= 0n) throw new TokenCodecError('E-1103', 'INSUFFICIENT_LIQUIDITY: minted LP would be 0');
  const usedA = ceilDiv(lpUser * reserveA, lpSupply);
  const usedB = ceilDiv(lpUser * reserveB, lpSupply);
  if (usedA > amountA || usedB > amountB) throw new TokenCodecError('E-1103', 'SLIPPAGE_EXCEEDED: required deposit exceeds the signed maximum');
  return { lpUser, usedA, usedB };
}

export interface RemoveLiquidityResult {
  outA: bigint;
  outB: bigint;
}

export function removeLiquidityCalc(lpToBurn: bigint, reserveA: bigint, reserveB: bigint, lpSupply: bigint): RemoveLiquidityResult {
  if (lpToBurn <= 0n) throw new TokenCodecError('E-1103', 'AMOUNT_INVALID: lp_to_burn must be > 0');
  if (lpSupply <= 0n) throw new TokenCodecError('E-1103', 'INSUFFICIENT_LIQUIDITY: empty pool');
  const outA = (lpToBurn * reserveA) / lpSupply;
  const outB = (lpToBurn * reserveB) / lpSupply;
  if (outA <= 0n || outB <= 0n) throw new TokenCodecError('E-1103', 'INSUFFICIENT_OUTPUT: burn output would be 0');
  if (outA >= reserveA || outB >= reserveB) throw new TokenCodecError('E-1103', 'INSUFFICIENT_LIQUIDITY: cannot drain the entire reserve');
  return { outA, outB };
}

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
    throw new TokenCodecError(
      'E-1113',
      `K_INVARIANT_VIOLATION: (${reserve0New.toString()}*1000-${in0.toString()}*3)*(${reserve1New.toString()}*1000-${in1.toString()}*3) < ${rhs.toString()}`,
    );
  }
}

/** Integer price impact in bps: `10000 - floor(amount_out * 10000 * reserve_in / (amount_in * reserve_out))`. */
export function priceImpactBps(amountIn: bigint, reserveIn: bigint, reserveOut: bigint, amountOut: bigint): number {
  if (amountIn <= 0n || reserveIn <= 0n || reserveOut <= 0n) return 0;
  const execScaled = (amountOut * 10000n * reserveIn) / (amountIn * reserveOut);
  const impact = 10000n - execScaled;
  if (impact <= 0n) return 0;
  if (impact > 10000n) return 10000;
  return Number(impact);
}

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
  return sha256Sync(buf);
}

function hexToBytes32(hex: string): Uint8Array {
  if (!/^[0-9a-f]{64}$/i.test(hex)) throw new TokenCodecError('E-1103', 'LECAMM1_INVALID: asset_id must be 32-byte hex');
  const out = new Uint8Array(32);
  for (let i = 0; i < 32; i++) out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return out;
}

export function pairIdHexOf(assetAHex: string, assetBHex: string): string {
  const a = hexToBytes32(assetAHex);
  const b = hexToBytes32(assetBHex);
  return toHexLower(pairIdOf(a, b));
}

export function isNativeLec(assetIdHex: string): boolean {
  return assetIdHex.toLowerCase() === LEC_ASSET_ID_HEX;
}

/** Canonical pair for a token vs native LEC (used by the wallet swap UI). */
export function lecPairAssets(tokenAssetIdHex: string): { assetA: Uint8Array; assetB: Uint8Array; pairIdHex: string } {
  const a = hexToBytes32(LEC_ASSET_ID_HEX);
  const b = hexToBytes32(tokenAssetIdHex.toLowerCase());
  const [assetA, assetB] = sortAssets(a, b);
  return { assetA, assetB, pairIdHex: toHexLower(pairIdOf(assetA, assetB)) };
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
  assetA: Uint8Array;
  assetB: Uint8Array;
  maxA?: bigint;
  maxB?: bigint;
  minLp?: bigint;
  lpToBurn?: bigint;
  minAOut?: bigint;
  minBOut?: bigint;
  direction?: number;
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
    throw new TokenCodecError(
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
  if (count > max) throw new TokenCodecError('E-1103', `LECAMM1_INVALID: ${count} inputs > ${max}`);
  const inputs: UtxoInput[] = [];
  const seen = new Set<string>();
  for (let i = 0; i < count; i++) {
    const prevTxid = r.bytes(32, `inputs[${i}].prev_txid`);
    const prevVout = r.u16le(`inputs[${i}].prev_vout`);
    const key = `${toHexLower(prevTxid)}:${prevVout}`;
    if (seen.has(key)) throw new TokenCodecError('E-1103', `LECAMM1_INVALID: duplicate input outpoint ${key} inside one transaction`);
    seen.add(key);
    inputs.push({ prevTxid, prevVout });
  }
  return inputs;
}

function readUtxoOutputsAmm(r: ByteReader, max: number): UtxoOutput[] {
  const count = r.u8('outputs_count');
  if (count > max) throw new TokenCodecError('E-1103', `LECAMM1_INVALID: ${count} outputs > ${max}`);
  const outputs: UtxoOutput[] = [];
  let outSum = 0n;
  for (let i = 0; i < count; i++) {
    const valueLem = r.u64le(`outputs[${i}].value`);
    const accountId = r.bytes(20, `outputs[${i}].account_id`);
    if (valueLem <= 0n) throw new TokenCodecError('E-1103', `LECAMM1_INVALID: output ${i} value must be > 0`);
    if (valueLem > MAX_SUPPLY_LEM) throw new TokenCodecError('E-1106', 'LECAMM1_INVALID: output value exceeds MAX_SUPPLY');
    if (isZero20(accountId)) throw new TokenCodecError('E-1103', 'ACCOUNT_INVALID: output account_id is zero');
    outSum += valueLem;
    if (outSum > MAX_SUPPLY_LEM) throw new TokenCodecError('E-1106', 'LECAMM1_INVALID: total output value exceeds MAX_SUPPLY');
    outputs.push({ valueLem, accountId });
  }
  return outputs;
}

function checkPairOrder(assetA: Uint8Array, assetB: Uint8Array): void {
  if (compareAssetIds(assetA, assetB) >= 0) {
    throw new TokenCodecError('E-1103', 'PAIR_ORDER_INVALID: asset_a must be bytewise < asset_b (canonical sorted pair)');
  }
}

export function canonicalLecAmm1(tx: LecAmm1TxData): Uint8Array {
  checkPairOrder(tx.assetA, tx.assetB);
  const w = new ByteWriter();
  w.ascii(LECAMM1_MAGIC);
  w.u8(TOKEN_TX_VERSION);
  w.u8(tx.op);
  w.u8(0);
  if (tx.chainIdHash.length !== 8) throw new TokenCodecError('E-1103', 'LECAMM1_INVALID: chain_id_hash must be 8 bytes');
  w.bytes(tx.chainIdHash);
  if (tx.genesisHash.length !== 32) throw new TokenCodecError('E-1103', 'LECAMM1_INVALID: genesis_hash must be 32 bytes');
  w.bytes(tx.genesisHash);
  w.u8(tx.networkId & 0xff);
  w.u64le(tx.expiryHeight);
  if (tx.signerPk.length !== 32) throw new TokenCodecError('E-1103', 'LECAMM1_INVALID: signer_pk must be 32 bytes');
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
      if (direction !== 0 && direction !== 1) throw new TokenCodecError('E-1103', 'LECAMM1_INVALID: direction must be 0 or 1');
      const amountIn = checkPositive('amount_in', tx.amountIn);
      const minAmountOut = checkPositive('min_amount_out', tx.minAmountOut);
      w.u8(direction);
      w.u64le(amountIn);
      w.u64le(minAmountOut);
      writeUtxoLegAmm(w, inputs, outputs);
      break;
    }
    default:
      throw new TokenCodecError('E-1103', `LECAMM1_INVALID: unknown op ${tx.op}`);
  }
  return w.toBytes();
}

export function lecAmm1SigHash(tx: LecAmm1TxData): Uint8Array {
  return sha256Sync(concatBytes([utf8Encode(lecAmm1OpDomain(tx.op)), canonicalLecAmm1(tx)]));
}

export function lecAmm1TxidFromCanonical(op: number, canonical: Uint8Array): Uint8Array {
  return sha256Sync(concatBytes([utf8Encode(TOKEN_TXID_DOMAIN), utf8Encode(lecAmm1OpDomain(op)), canonical]));
}

export function encodeLecAmm1Tx(tx: LecAmm1TxData): Uint8Array {
  const canonical = canonicalLecAmm1(tx);
  if (tx.signature.length !== 64) throw new TokenCodecError('E-1103', 'LECAMM1_INVALID: signature must be 64 bytes');
  const total = canonical.length + 68;
  if (total > LECAMM1_MAX_TX_BYTES) throw new TokenCodecError('E-1106', `PAYLOAD_TOO_LARGE: LECAMM1 tx ${total} B exceeds 8192 B`);
  const out = new Uint8Array(total);
  out.set(canonical, 0);
  out.set(tx.signature, canonical.length);
  new DataView(out.buffer).setUint32(total - 4, total, true);
  return out;
}

export function parseLecAmm1Tx(bytes: Uint8Array): ParsedLecAmm1Tx {
  if (!(bytes instanceof Uint8Array)) throw new TokenCodecError('E-1103', 'LECAMM1_INVALID: tx must be bytes');
  if (bytes.length > LECAMM1_MAX_TX_BYTES) {
    throw new TokenCodecError('E-1106', `PAYLOAD_TOO_LARGE: LECAMM1 tx ${bytes.length} B exceeds 8192 B`);
  }
  const OVERHEAD = LECAMM1_MAGIC_BYTES + 1 + 1 + 1 + 8 + 32 + 1 + 8 + 32 + 8 + 64 + 4;
  if (bytes.length < OVERHEAD + 64) throw new TokenCodecError('E-1103', `LECAMM1_INVALID: tx truncated (${bytes.length} B)`);
  for (let i = 0; i < LECAMM1_MAGIC_BYTES; i++) {
    if (bytes[i] !== LECAMM1_MAGIC.charCodeAt(i)) throw new TokenCodecError('E-1103', 'LECAMM1_INVALID: bad magic (expected LECAMM1)');
  }
  const r = new ByteReader(bytes, LECAMM1_MAGIC_BYTES, 'LECAMM1_INVALID');
  const version = r.u8('version');
  if (version !== TOKEN_TX_VERSION) throw new TokenCodecError('E-1103', `LECAMM1_INVALID: unsupported version ${version}`);
  const op = r.u8('op');
  if (!LECAMM1_OP_DOMAINS[op]) throw new TokenCodecError('E-1103', `LECAMM1_INVALID: unknown op ${op}`);
  const reserved = r.u8('reserved');
  if (reserved !== 0) throw new TokenCodecError('E-1103', 'LECAMM1_INVALID: reserved byte must be 0');
  const chainIdHash = r.bytes(8, 'chain_id_hash');
  const genesisHash = r.bytes(32, 'genesis_hash');
  const networkId = r.u8('network_id');
  if (networkId !== 0x54) throw new TokenCodecError('E-1103', `LECAMM1_INVALID: network_id 0x${networkId.toString(16)} != expected testnet 0x54`);
  const expiryHeight = r.u64le('expiry_height');
  if (expiryHeight === 0n) throw new TokenCodecError('E-1103', 'LECAMM1_INVALID: deadline_height must not be 0 for LECAMM1');
  if (expiryHeight > BigInt(Number.MAX_SAFE_INTEGER)) throw new TokenCodecError('E-1103', 'LECAMM1_INVALID: deadline_height outside the safe integer range');
  const signerPk = r.bytes(32, 'signer_pk');
  if (isZero32(signerPk)) throw new TokenCodecError('E-1103', 'LECAMM1_INVALID: signer_pk must not be zero');
  const nonce = r.u64le('nonce');

  const assetA = r.bytes(32, 'asset_a');
  const assetB = r.bytes(32, 'asset_b');
  checkPairOrder(assetA, assetB);
  const pairId = pairIdOf(assetA, assetB);
  const hasLec = toHexLower(assetA) === LEC_ASSET_ID_HEX;

  const tx: ParsedLecAmm1Tx = {
    version,
    op,
    chainIdHash,
    genesisHash,
    networkId,
    expiryHeight,
    signerPk,
    signerPkh: sha256Sync(concatBytes([utf8Encode('LEC_TU_ED25519_V1'), signerPk])).slice(0, 20),
    nonce,
    signature: new Uint8Array(64),
    raw: bytes,
    canonical: new Uint8Array(0),
    sigHash: new Uint8Array(0),
    txid: new Uint8Array(0),
    txidHex: '',
    pairId,
    pairIdHex: toHexLower(pairId),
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
        if (inputs.length < 1) throw new TokenCodecError('E-1103', 'LECAMM1_INVALID: LEC-pair ADD_LIQUIDITY requires 1..8 LEC inputs');
      } else if (inputs.length !== 0 || outputs.length !== 0) {
        throw new TokenCodecError('E-1103', 'LECAMM1_INVALID: token-token ADD_LIQUIDITY must carry 0 inputs and 0 outputs');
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
      if (inputs.length !== 0) throw new TokenCodecError('E-1103', 'LECAMM1_INVALID: REMOVE_LIQUIDITY must not spend inputs');
      if (hasLec) {
        if (outputs.length < 1) throw new TokenCodecError('E-1103', 'LECAMM1_INVALID: LEC-pair REMOVE_LIQUIDITY requires 1..16 payout outputs');
      } else if (outputs.length !== 0) {
        throw new TokenCodecError('E-1103', 'LECAMM1_INVALID: token-token REMOVE_LIQUIDITY must carry 0 outputs');
      }
      Object.assign(tx, { lpToBurn, minAOut, minBOut, inputs, outputs });
      break;
    }
    case LECAMM1_OP_SWAP: {
      const direction = r.u8('direction');
      if (direction !== 0 && direction !== 1) throw new TokenCodecError('E-1103', 'LECAMM1_INVALID: direction must be 0 or 1');
      const amountIn = checkPositive('amount_in', r.u64le('amount_in'));
      const minAmountOut = checkPositive('min_amount_out', r.u64le('min_amount_out'));
      const inputs = readUtxoInputsAmm(r, 8);
      const outputs = readUtxoOutputsAmm(r, 16);
      const inIsLec = direction === 0 ? hasLec : toHexLower(assetB) === LEC_ASSET_ID_HEX;
      const outIsLec = direction === 0 ? toHexLower(assetB) === LEC_ASSET_ID_HEX : hasLec;
      if (inIsLec && inputs.length < 1) throw new TokenCodecError('E-1103', 'LECAMM1_INVALID: LEC-input SWAP requires 1..8 LEC inputs');
      if (!inIsLec && inputs.length !== 0) throw new TokenCodecError('E-1103', 'LECAMM1_INVALID: token-input SWAP must carry 0 inputs');
      if (outIsLec && outputs.length < 1) throw new TokenCodecError('E-1103', 'LECAMM1_INVALID: LEC-output SWAP requires 1..16 payout outputs');
      if (!outIsLec && !inIsLec && outputs.length !== 0) throw new TokenCodecError('E-1103', 'LECAMM1_INVALID: token-to-token SWAP must carry 0 outputs');
      Object.assign(tx, { direction, amountIn, minAmountOut, inputs, outputs });
      break;
    }
    default:
      throw new TokenCodecError('E-1103', `LECAMM1_INVALID: unknown op ${op}`);
  }

  const canonicalEnd = bytes.length - 68;
  if (r.offset !== canonicalEnd) {
    throw new TokenCodecError('E-1103', `LECAMM1_INVALID: op body ends at ${r.offset} but canonical prefix must end at ${canonicalEnd}`);
  }
  const canonical = bytes.slice(0, canonicalEnd);
  const signature = bytes.slice(canonicalEnd, canonicalEnd + 64);
  const declared = new DataView(bytes.buffer, bytes.byteOffset + canonicalEnd + 64, 4).getUint32(0, true);
  if (declared !== bytes.length) {
    throw new TokenCodecError('E-1103', `LECAMM1_INVALID: tx_len trailer ${declared} != byte length ${bytes.length}`);
  }
  tx.canonical = canonical;
  tx.signature = signature;
  tx.sigHash = sha256Sync(concatBytes([utf8Encode(lecAmm1OpDomain(op)), canonical]));
  tx.txid = lecAmm1TxidFromCanonical(op, canonical);
  tx.txidHex = toHexLower(tx.txid);
  return tx;
}

function webCrypto(): Crypto {
  const c = (globalThis as unknown as { crypto?: Crypto }).crypto;
  if (!c?.subtle) throw new TokenCodecError('E-0611', 'WebCrypto is unavailable');
  return c;
}

export interface SignedLecAmm1 {
  bytes: Uint8Array;
  txid: Uint8Array;
  txidHex: string;
  canonical: Uint8Array;
  sigHash: Uint8Array;
  pairIdHex: string;
}

/** Sign a `LECAMM1` tx with the unlocked wallet Ed25519 key and encode the wire bytes. */
export async function signLecAmm1Tx(tx: LecAmm1TxData, keypair: PublicEd25519Keypair): Promise<SignedLecAmm1> {
  const canonical = canonicalLecAmm1(tx);
  const sigHash = sha256Sync(concatBytes([utf8Encode(lecAmm1OpDomain(tx.op)), canonical]));
  const sigBuf = await webCrypto().subtle.sign({ name: 'Ed25519' }, keypair.privateKey, sigHash as unknown as BufferSource);
  const signature = new Uint8Array(sigBuf);
  const strict = ed25519StrictCheck(keypair.publicKey, signature);
  if (!strict.ok) throw new TokenCodecError('E-0204', `local signature self-check failed: ${strict.reason ?? 'non-canonical'}`);
  const bytes = encodeLecAmm1Tx({ ...tx, signature });
  const txid = lecAmm1TxidFromCanonical(tx.op, canonical);
  return { bytes, txid, txidHex: toHexLower(txid), canonical, sigHash, pairIdHex: toHexLower(pairIdOf(tx.assetA, tx.assetB)) };
}

/** Encode a 64-hex `asset_id` into 32 bytes (throws on malformed input). */
export function assetIdHexToBytes(assetIdHex: string): Uint8Array {
  if (!/^[0-9a-f]{64}$/i.test(assetIdHex)) throw new TokenCodecError('E-1103', 'asset_id must be 64 hex chars');
  return hexToBytesStrict(assetIdHex.toLowerCase(), 32);
}

/** Readable UI helper: human decimal string from base units + decimals (exact BigInt). */
export function formatTokenAmount(base: bigint | string, decimals: number): string {
  const v = typeof base === 'string' ? BigInt(base) : base;
  const d = Math.max(0, Math.min(9, Math.floor(decimals)));
  if (d === 0) return v.toString();
  const neg = v < 0n;
  const abs = neg ? -v : v;
  const scale = 10n ** BigInt(d);
  const whole = abs / scale;
  const frac = (abs % scale).toString().padStart(d, '0').replace(/0+$/, '');
  return `${neg ? '-' : ''}${whole.toString()}${frac.length ? `.${frac}` : ''}`;
}

/** Parse a decimal token amount (≤ `decimals` places) into exact base units; null if invalid. */
export function parseTokenAmount(text: string, decimals: number): bigint | null {
  const t = text.trim();
  const d = Math.max(0, Math.min(9, Math.floor(decimals)));
  if (d === 0) {
    if (!/^\d{1,17}$/.test(t)) return null;
    return BigInt(t);
  }
  if (!new RegExp(`^\\d{1,17}(\\.\\d{1,${d}})?$`).test(t)) return null;
  const [w, f = ''] = t.split('.');
  const scale = 10n ** BigInt(d);
  return BigInt(w ?? '0') * scale + BigInt((f + '0'.repeat(d)).slice(0, d));
}
