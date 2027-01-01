/**
 * Phase 14C — **MASP v3** (`Shielded-Only` privacy pool) cloud module:
 * `LECS3` (420 B) shielded action wire, `LECM3` (388 B) faucet voucher mint,
 * `LECMA1` private token factory envelope, canonical hash bindings
 * (`ext_data_hash_v3`, `feeExt`, `ext_mint`, faucet voucher digest, asset tag),
 * verification policies and the dedicated **`lec_groth16_gate_v3.wasm`** bridge.
 *
 * Every formula here is byte-for-byte identical to the Rust reference in
 * `crates/lec-groth16-shielded/src/v3/{ext,witness,lecs3,lecm3}.rs` and to
 * `crates/lec-groth16-gate-v3/src/lib.rs` (Phase 14B, pins:
 * `vk2_v3_sha256 03d137e3…f315`, `vk_mint_v3_sha256 66cb9bee…b30f`,
 * `lec_groth16_gate_v3.wasm bc2ccad1…4149`, ABI 2: `verify_lecs3` / `verify_lecm3` /
 * `verify_mint_note` for the embedded 264 B `MintNoteCircuit` bundle).
 *
 *   LECS3 (K = 2 only, 420 B):
 *     0..5    "LECS3"   5..6 wire_version = 1   6..7 bundle_kind = 2   7..8 flags = 0
 *     8..16   fee_lem u64le (testnet: 0)
 *     16..144 proof (128 B compressed BN254 Groth16)
 *     144..240 action 0: anchor[32] | nf[32] | cm_out[32]
 *     240..336 action 1: anchor[32] | nf[32] | cm_out[32]
 *     336..368 asset_id[32]   (0^32 TRANSFER/FEE_BURN; LE32(asset_tag) BURN)
 *     368..376 pool_out u64le
 *     376..384 deadline_height u64le
 *     384..416 ext_data_hash_v3[32] (top 3 bits zero, < 2^253)
 *     416..420 total_len u32le == 420
 *   Public inputs (10 words): [domain_v3, a0.anchor, a0.nf, a0.cm_out,
 *     a1.anchor, a1.nf, a1.cm_out, boundary_asset_tag, pool_out, ext_data_hash].
 *   txid = SHA-256("LECS3_TXID_V1" ‖ raw).
 *
 *   LECM3 (faucet voucher mint, 388 B):
 *     0..5 "LECM3" | 5 ver=1 | 6 kind=2 | 7 flags=0 | 8..16 pool_in u64le
 *     16..144 proof | 144..176 cm_out_0 | 176..208 cm_out_1 | 208..240 asset_id
 *     240..272 ext | 272..280 nonce u64le | 280..288 expiry u64le
 *     288..320 faucet_pk | 320..384 voucher_sig[64] | 384..388 total_len=388.
 *   txid = SHA-256("LECM3_TXID_V1" ‖ raw).
 *
 *   LECMA1 (private token factory envelope, ≤ 4,096 B):
 *     0..6 "LECMA1" | 6 ver=1 | 7 op ∈ {1 CREATE_ASSET, 2 MINT, 3 RENOUNCE_MINT,
 *     4 TRANSFER_OWNER} | 8 reserved=0 | 9..17 chain_id_hash[8] | 17..49 genesis_hash
 *     49 network_id | 50..58 expiry_height u64le | 58.. body | len-68..len-4 sig[64]
 *     | len-4..len total_len u32le.
 */
import { sha256, toHex, fromHex } from './crypto';
import { LecError } from './types';
import { GATE_ERROR_CODES } from './verifier';
import {
  BN254_FR_MODULUS,
  frToLe32,
  le32ToFrCanonical,
  poseidonHashDomain,
} from './poseidon-bn254';
import { ed25519StrictCheck, verifyEd25519 } from './lect1';
import {
  ASSET_MAX_SUPPLY_BASE,
  MAX_ASSETS,
  MAX_ICON_BYTES,
  OFFICIAL_DEMO_SYMBOLS,
  RESERVED_SYMBOLS,
  computeAssetMetadataHash,
  validateAssetDescriptionBytes,
  validateAssetNameBytes,
  validateAssetSymbolBytes,
} from './tokens';

// ───────────────────────────── Constants / pins ─────────────────────────────

export const SHIELDED_V3_CIRCUIT_VERSION = 3;
export const SHIELDED_V3_CHAIN_ID = 0x54;
export const SHIELDED_V3_DOMAIN_ID = SHIELDED_V3_CHAIN_ID * 0x10000 + 3; // 5,505,027
export const SHIELDED_V3_MINT_DOMAIN_ID = SHIELDED_V3_CHAIN_ID * 0x10000 + 4; // 5,505,028
export const SHIELDED_V3_WIRE_VERSION = 1;
export const SHIELDED_V3_BUNDLE_KIND = 2;
export const SHIELDED_V3_SETUP_LABEL = 'single-party testnet setup (NOT mainnet MPC ceremony)';

export const LECS3_MAGIC = 'LECS3';
export const LECM3_MAGIC = 'LECM3';
export const LECMA1_MAGIC = 'LECMA1';
export const LECS3_K2_BYTES = 420;
export const LECM3_BYTES = 388;
export const LECS3_MAX_BUNDLE_BYTES = 512;
export const LECM3_MAX_BUNDLE_BYTES = 512;
export const LECMA1_MAX_BYTES = 4096;
export const LECMA1_EMBEDDED_MINT_BYTES = 264;

/** Strict media types (`POST /v1/submit`). `application/lecmint3` is a documented alias. */
export const LECS3_MEDIA_TYPE = 'application/lecs3';
export const LECM3_MEDIA_TYPE = 'application/lecm3';
export const LECM3_MEDIA_TYPE_ALIAS = 'application/lecmint3';
export const LECMA1_MEDIA_TYPE = 'application/lecma1';

/** Official Phase 14B pins (must equal `crates/lec-groth16-shielded/fixtures/manifest_v3.json`). */
export const VK2_V3_SHA256 = '03d137e3d88bc53eab026e46530b69a521b3db2cc5fa91023a2da6e17e7bf315';
export const VK_MINT_V3_SHA256 = '66cb9bee914c71a6c1188e8928393caedcc2c543648039d12541c614cd20b30f';
export const VK2_V3_BYTES_LEN = 584;
export const VK_MINT_V3_BYTES_LEN = 456;
export const GATE_V3_WASM_SHA256 = 'bc2ccad1e7b618e8b45042eaa445b994408ac986b4fc0b55bc180b5faf474149';

export const FEE_BURN_LEM = 500_000_000n; // 5 LEC
export const SHIELDED_FAUCET_DRIP_LEM = 1_000_000_000n; // 10 LEC
export const LECS3_MAX_SUPPLY_LEM = 21_000_000n * 100_000_000n;

/** `MAX_MASP_ASSETS = 128` — fail-closed `429 E-1120` cap. */
export const MAX_MASP_ASSETS = MAX_ASSETS;
/** Block-level verify budget: at most 2 Groth16 v3 proofs per block (3.89 ms p50 each). */
export const MAX_MASP_PROOFS_PER_BLOCK = 2;
export const MAX_MASP_ITEM_BYTES = LECMA1_MAX_BYTES;

export const ACTION_KIND_TRANSFER = 0x00;
export const ACTION_KIND_BURN = 0x01;
export const ACTION_KIND_FEE_BURN = 0x02;

export const EXT_DATA_DOMAIN_V3 = 'LEC_EXT_DATA_V3';
export const FEE_BURN_DOMAIN_V3 = 'LEC_MASP_FEE_V3';
export const MINT_DOMAIN_V3 = 'LEC_MINT_V3';
export const FAUCET_VOUCHER_DOMAIN_V3 = 'LEC_FAUCET_VOUCHER_V3';
export const FAUCET_VOUCHER_SIGN_DOMAIN_V3 = 'LEC_FAUCET_VOUCHER_SIGN_V3\0';
export const EXT_DATA_HASH_MASK = (1n << 253n) - 1n;

export const LECS3_TXID_DOMAIN = 'LECS3_TXID_V1';
export const LECM3_TXID_DOMAIN = 'LECM3_TXID_V1';
export const LECMA1_TXID_DOMAIN = 'LEC_MASP_TXID_V1\0';

export const POSEIDON_TAG_CM_V3 = 0x11;
export const POSEIDON_TAG_ASSET_V3 = 0x12;
export const POSEIDON_TAG_LP_V3 = 0x13;
export const POSEIDON_TAG_POS_V3 = 0x14;

export const LECMA1_VERSION = 1;
export const LECMA1_OP_CREATE_ASSET = 1;
export const LECMA1_OP_MINT = 2;
export const LECMA1_OP_RENOUNCE_MINT = 3;
export const LECMA1_OP_TRANSFER_OWNER = 4;

export const LECMA1_OP_DOMAIN: Record<number, string> = {
  [LECMA1_OP_CREATE_ASSET]: 'LEC_MASP_CREATE_V3\0',
  [LECMA1_OP_MINT]: 'LEC_MASP_MINT_V3\0',
  [LECMA1_OP_RENOUNCE_MINT]: 'LEC_MASP_RENOUNCE_V3\0',
  [LECMA1_OP_TRANSFER_OWNER]: 'LEC_MASP_OWNER_V3\0',
};

export const LECMA1_OP_NAMES: Record<number, string> = {
  [LECMA1_OP_CREATE_ASSET]: 'CREATE_ASSET',
  [LECMA1_OP_MINT]: 'MINT',
  [LECMA1_OP_RENOUNCE_MINT]: 'RENOUNCE_MINT',
  [LECMA1_OP_TRANSFER_OWNER]: 'TRANSFER_OWNER',
};

/** `ext_data_hash_v3` of a canonical TRANSFER bundle (the constant null hash). */
export const EXT_TRANSFER_NULL_HEX = 'a2ea8d746addc4f8d5c9223f58db927952466f0b873a2059ff961b42b8114714';

// ───────────────────────────── little-endian helpers ─────────────────────────────

function readU64LE(bytes: Uint8Array, off: number): bigint {
  let v = 0n;
  for (let i = 7; i >= 0; i--) v = (v << 8n) | BigInt(bytes[off + i]!);
  return v;
}

function writeU64LE(out: Uint8Array, off: number, v: bigint): void {
  let x = v;
  for (let i = 0; i < 8; i++) {
    out[off + i] = Number(x & 0xffn);
    x >>= 8n;
  }
}

function readU32LE(bytes: Uint8Array, off: number): number {
  return (
    (bytes[off]! | (bytes[off + 1]! << 8) | (bytes[off + 2]! << 16) | (bytes[off + 3]! << 24)) >>> 0
  );
}

function writeU32LE(out: Uint8Array, off: number, v: number): void {
  out[off] = v & 0xff;
  out[off + 1] = (v >>> 8) & 0xff;
  out[off + 2] = (v >>> 16) & 0xff;
  out[off + 3] = (v >>> 24) & 0xff;
}

function readU16LE(bytes: Uint8Array, off: number): number {
  return bytes[off]! | (bytes[off + 1]! << 8);
}

function writeU16LE(out: Uint8Array, off: number, v: number): void {
  out[off] = v & 0xff;
  out[off + 1] = (v >>> 8) & 0xff;
}

function u64leBytes(v: bigint): Uint8Array {
  const out = new Uint8Array(8);
  writeU64LE(out, 0, v);
  return out;
}

function leBytesToBigIntUnsigned(bytes: Uint8Array): bigint {
  let v = 0n;
  for (let i = bytes.length - 1; i >= 0; i--) v = (v << 8n) | BigInt(bytes[i]!);
  return v;
}

function concat(parts: readonly Uint8Array[]): Uint8Array {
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

function ascii(s: string): Uint8Array {
  const out = new Uint8Array(s.length);
  for (let i = 0; i < s.length; i++) out[i] = s.charCodeAt(i) & 0xff;
  return out;
}

function hasMagic(bytes: Uint8Array, magic: string): boolean {
  if (bytes.length < magic.length) return false;
  for (let i = 0; i < magic.length; i++) if (bytes[i] !== magic.charCodeAt(i)) return false;
  return true;
}

export function hasLecs3Magic(bytes: Uint8Array): boolean {
  return hasMagic(bytes, LECS3_MAGIC);
}
export function hasLecm3Magic(bytes: Uint8Array): boolean {
  return hasMagic(bytes, LECM3_MAGIC);
}
export function hasLecma1Magic(bytes: Uint8Array): boolean {
  return hasMagic(bytes, LECMA1_MAGIC);
}

function isZero32(b: Uint8Array): boolean {
  for (let i = 0; i < 32; i++) if (b[i] !== 0) return false;
  return true;
}

function parseCanonicalFr(bytes: Uint8Array, label: string): bigint {
  const v = le32ToFrCanonical(bytes);
  if (v === null) {
    throw new LecError('E-1103', `MASP_V3_WIRE: ${label} is not a canonical BN254 Fr element (< q required)`);
  }
  return v;
}

// ───────────────────────────── canonical hash bindings ─────────────────────────────

/** 74-byte `ext_data_hash_v3` preimage: `"LEC_EXT_DATA_V3" ‖ 1 ‖ 0x54 ‖ kind ‖ asset_id[32] ‖ u64le pool_out ‖ u64le fee ‖ u64le deadline`. */
export function extDataPreimageV3(args: {
  actionKind: number;
  assetId: Uint8Array;
  poolOut: bigint;
  feeLem?: bigint;
  deadlineHeight: bigint;
}): Uint8Array {
  if (args.assetId.length !== 32) throw new Error('asset_id must be 32 B');
  const fee = args.feeLem ?? 0n;
  for (const v of [args.poolOut, fee, args.deadlineHeight]) {
    if (v < 0n || v > 0xffffffffffffffffn) throw new Error('u64 out of range');
  }
  const out = new Uint8Array(15 + 3 + 32 + 8 + 8 + 8); // 74
  out.set(ascii(EXT_DATA_DOMAIN_V3), 0);
  out[15] = 0x01;
  out[16] = SHIELDED_V3_CHAIN_ID;
  out[17] = args.actionKind & 0xff;
  out.set(args.assetId, 18);
  out.set(u64leBytes(args.poolOut), 50);
  out.set(u64leBytes(fee), 58);
  out.set(u64leBytes(args.deadlineHeight), 66);
  return out;
}

/** `ext_data_hash_v3 = int_le(SHA-256(preimage)) & (2^253 − 1)`. */
export function computeExtDataHashV3(args: {
  actionKind: number;
  assetId: Uint8Array;
  poolOut: bigint;
  feeLem?: bigint;
  deadlineHeight: bigint;
}): bigint {
  return leBytesToBigIntUnsigned(sha256(extDataPreimageV3(args))) & EXT_DATA_HASH_MASK;
}

export function extHashTransferNullV3(): bigint {
  return computeExtDataHashV3({
    actionKind: ACTION_KIND_TRANSFER,
    assetId: new Uint8Array(32),
    poolOut: 0n,
    deadlineHeight: 0n,
  });
}

export function computeBurnExtHashV3(assetId: Uint8Array, poolOut: bigint, deadlineHeight: bigint): bigint {
  return computeExtDataHashV3({
    actionKind: ACTION_KIND_BURN,
    assetId,
    poolOut,
    deadlineHeight,
  });
}

/** 111-byte `feeExt` preimage: `"LEC_MASP_FEE_V3" ‖ create_digest[32] ‖ asset_id[32] ‖ icon_sha256[32]`. */
export function feeExtPreimageV3(createDigest: Uint8Array, assetId: Uint8Array, iconSha256: Uint8Array): Uint8Array {
  if (createDigest.length !== 32 || assetId.length !== 32 || iconSha256.length !== 32) {
    throw new Error('feeExt inputs must be 32 B');
  }
  return concat([ascii(FEE_BURN_DOMAIN_V3), createDigest, assetId, iconSha256]);
}

/** `feeExt(create_digest, asset_id, icon_sha256)` — masked 253-bit binding of the 5 LEC FEE_BURN. */
export function computeFeeExtV3(createDigest: Uint8Array, assetId: Uint8Array, iconSha256: Uint8Array): bigint {
  return leBytesToBigIntUnsigned(sha256(feeExtPreimageV3(createDigest, assetId, iconSha256))) & EXT_DATA_HASH_MASK;
}

/** 114-byte `ext_mint` preimage: `"LEC_MINT_V3" ‖ 1 ‖ 0x54 ‖ 0x54 ‖ genesis[32] ‖ auth_digest[32] ‖ asset_id[32] ‖ u64le pool_in`. */
export function mintExtPreimageV3(
  genesisHash: Uint8Array,
  authDigest: Uint8Array,
  assetId: Uint8Array,
  poolIn: bigint,
): Uint8Array {
  if (genesisHash.length !== 32 || authDigest.length !== 32 || assetId.length !== 32) {
    throw new Error('ext_mint inputs must be 32 B');
  }
  return concat([
    ascii(MINT_DOMAIN_V3),
    Uint8Array.of(0x01, SHIELDED_V3_CHAIN_ID, SHIELDED_V3_CHAIN_ID),
    genesisHash,
    authDigest,
    assetId,
    u64leBytes(poolIn),
  ]);
}

export function computeMintExtV3(
  genesisHash: Uint8Array,
  authDigest: Uint8Array,
  assetId: Uint8Array,
  poolIn: bigint,
): bigint {
  return leBytesToBigIntUnsigned(sha256(mintExtPreimageV3(genesisHash, authDigest, assetId, poolIn))) & EXT_DATA_HASH_MASK;
}

/** 80-byte faucet voucher digest preimage. */
export function voucherDigestPreimageV3(
  genesisHash: Uint8Array,
  nonce: bigint,
  valueLem: bigint,
  expiryHeight: bigint,
): Uint8Array {
  if (genesisHash.length !== 32) throw new Error('genesis hash must be 32 B');
  return concat([
    ascii(FAUCET_VOUCHER_DOMAIN_V3),
    Uint8Array.of(0x01, SHIELDED_V3_CHAIN_ID, SHIELDED_V3_CHAIN_ID),
    genesisHash,
    u64leBytes(nonce),
    u64leBytes(valueLem),
    u64leBytes(expiryHeight),
  ]);
}

export function computeVoucherDigestV3(
  genesisHash: Uint8Array,
  nonce: bigint,
  valueLem: bigint,
  expiryHeight: bigint,
): Uint8Array {
  return sha256(voucherDigestPreimageV3(genesisHash, nonce, valueLem, expiryHeight));
}

export function voucherSignMessageV3(voucherDigest: Uint8Array): Uint8Array {
  if (voucherDigest.length !== 32) throw new Error('voucher_digest must be 32 B');
  return sha256(concat([ascii(FAUCET_VOUCHER_SIGN_DOMAIN_V3), voucherDigest]));
}

/** `*_fr = int_le(x) & (2^253 − 1)` (canonical `< 2^253 < q`). */
export function mask253Fr(bytes: Uint8Array): bigint {
  if (bytes.length !== 32) throw new Error('mask253Fr expects 32 B');
  const masked = bytes.slice();
  masked[31] = masked[31]! & 0x1f;
  return leBytesToBigIntUnsigned(masked);
}

/** `cm3 = Poseidon1(0x11, [asset_tag, value, owner_pk, rho, rcm])`. */
export function hashCm3(
  assetTag: bigint,
  value: bigint,
  ownerPk: bigint,
  rho: bigint,
  rcm: bigint,
): bigint {
  return poseidonHashDomain(BigInt(POSEIDON_TAG_CM_V3), [assetTag, value, ownerPk, rho, rcm]);
}

/** `asset_tag_fr = Poseidon1(0x12, [creator_ot_pk_fr, creation_salt_fr, metadata_hash_fr])` (`#773`). */
export function deriveAssetTagV3(
  creatorOtPk: Uint8Array,
  creationSalt: Uint8Array,
  metadataHash: Uint8Array,
): bigint {
  const tag = poseidonHashDomain(BigInt(POSEIDON_TAG_ASSET_V3), [
    mask253Fr(creatorOtPk),
    mask253Fr(creationSalt),
    mask253Fr(metadataHash),
  ]);
  return tag;
}

export function assetIdFromTag(tag: bigint): Uint8Array {
  return frToLe32(tag);
}

/** Synthetic LP-share asset tag `Poseidon1(0x13, [asset0_tag, asset1_tag])`. */
export function lpAssetTagV3(asset0Tag: bigint, asset1Tag: bigint): bigint {
  return poseidonHashDomain(BigInt(POSEIDON_TAG_LP_V3), [asset0Tag, asset1Tag]);
}

function domainPrefixed(domain: string, bodies: readonly Uint8Array[]): Uint8Array {
  return concat([ascii(domain), ...bodies]);
}

function sha256Domain(domain: string, bodies: readonly Uint8Array[]): Uint8Array {
  return sha256(domainPrefixed(domain, bodies));
}

export function computeLecs3Txid(raw: Uint8Array): Uint8Array {
  return sha256Domain(LECS3_TXID_DOMAIN, [raw]);
}
export function computeLecm3Txid(raw: Uint8Array): Uint8Array {
  return sha256Domain(LECM3_TXID_DOMAIN, [raw]);
}

// ───────────────────────────── LECS3 wire codec ─────────────────────────────

export interface Lecs3ActionPublic {
  anchor: Uint8Array;
  nf: Uint8Array;
  cmOut: Uint8Array;
  anchorFr: bigint;
  nfFr: bigint;
  cmOutFr: bigint;
  /** `nf == 0` ⇒ dummy output action (never a nullifier). */
  isDummy: boolean;
}

export interface ParsedLecs3 {
  version: 3;
  raw: Uint8Array;
  wireVersion: number;
  bundleKind: number;
  feeLem: bigint;
  proof: Uint8Array;
  actions: [Lecs3ActionPublic, Lecs3ActionPublic];
  assetId: Uint8Array;
  assetIdFr: bigint;
  poolOut: bigint;
  deadlineHeight: bigint;
  extDataHash: bigint;
  extDataHashBytes: Uint8Array;
  /** Non-zero nullifiers (dummy actions contribute none). */
  spendNullifiers: Uint8Array[];
  /** All output commitments (both actions, dummy included — both become NCT leaves). */
  outputCms: Uint8Array[];
  /** 10 × 32 B canonical public-input words. */
  publicInputs: Uint8Array;
}

export type Lecs3Kind = 'transfer' | 'burn' | 'fee_burn_shape';

export function parseLecs3(bytes: Uint8Array): ParsedLecs3 {
  if (!(bytes instanceof Uint8Array)) throw new LecError('E-1103', 'MASP_V3_WIRE: bundle must be bytes');
  if (bytes.length > LECS3_MAX_BUNDLE_BYTES) {
    throw new LecError('E-1106', `PAYLOAD_TOO_LARGE: LECS3 bundle ${bytes.length} B exceeds ${LECS3_MAX_BUNDLE_BYTES} B`);
  }
  if (bytes.length !== LECS3_K2_BYTES) {
    throw new LecError('E-1103', `MASP_V3_WIRE: LECS3 bundle length ${bytes.length} B != ${LECS3_K2_BYTES} B (WIRE_LEN_INVALID)`);
  }
  if (!hasLecs3Magic(bytes)) throw new LecError('E-1103', 'MASP_V3_WIRE: invalid magic, expected LECS3');
  const wireVersion = bytes[5]!;
  if (wireVersion !== SHIELDED_V3_WIRE_VERSION) {
    throw new LecError('E-1109', `MASP_V3_WIRE: wire version ${wireVersion} != supported ${SHIELDED_V3_WIRE_VERSION}`);
  }
  if (bytes[6] !== SHIELDED_V3_BUNDLE_KIND) {
    throw new LecError('E-1103', `MASP_V3_WIRE: bundle kind ${bytes[6]} != 2 (K=2 only in v3)`);
  }
  if (bytes[7] !== 0) throw new LecError('E-1103', `MASP_V3_WIRE: reserved flags byte must be 0, got ${bytes[7]}`);
  const declared = readU32LE(bytes, 416);
  if (declared !== LECS3_K2_BYTES) {
    throw new LecError('E-1103', `MASP_V3_WIRE: total_len trailer ${declared} != ${LECS3_K2_BYTES}`);
  }
  const feeLem = readU64LE(bytes, 8);
  const proof = bytes.slice(16, 144);
  const actions = [] as unknown as [Lecs3ActionPublic, Lecs3ActionPublic];
  const spendNullifiers: Uint8Array[] = [];
  const outputCms: Uint8Array[] = [];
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
  const assetIdFr = parseCanonicalFr(assetId, 'asset_id');
  const poolOut = readU64LE(bytes, 368);
  const deadlineHeight = readU64LE(bytes, 376);
  const extDataHashBytes = bytes.slice(384, 416);
  if ((extDataHashBytes[31]! & 0xe0) !== 0) {
    throw new LecError('E-1103', 'MASP_V3_WIRE: NON_CANONICAL ext_data_hash must be < 2^253 (top 3 bits of byte 31 zero)');
  }
  const extDataHash = parseCanonicalFr(extDataHashBytes, 'ext_data_hash');
  // 10 public inputs: [domain, a0.(anchor,nf,cm), a1.(anchor,nf,cm), boundary, pool_out, ext].
  const publicInputs = new Uint8Array(10 * 32);
  publicInputs.set(frToLe32(BigInt(SHIELDED_V3_DOMAIN_ID)), 0);
  for (let i = 0; i < 2; i++) {
    const a = actions[i]!;
    publicInputs.set(a.anchor, (1 + 3 * i) * 32);
    publicInputs.set(a.nf, (2 + 3 * i) * 32);
    publicInputs.set(a.cmOut, (3 + 3 * i) * 32);
  }
  // boundary_asset_tag: 0 for TRANSFER; LE32(asset_id) for BURN; 0 for FEE_BURN shape.
  const burnExt = computeBurnExtHashV3(assetId, poolOut, deadlineHeight);
  if (poolOut === 0n) {
    publicInputs.set(new Uint8Array(32), 7 * 32);
  } else if (extDataHash === burnExt) {
    publicInputs.set(assetId, 7 * 32);
  } else {
    publicInputs.set(new Uint8Array(32), 7 * 32); // FEE_BURN shape (validated by policy)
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
    publicInputs,
  };
}

/** Encode a canonical K=2 `LECS3` bundle from explicit fields (tests / wallets). */
export function encodeLecs3(args: {
  feeLem?: bigint;
  proof: Uint8Array;
  actions: ReadonlyArray<{ anchor: Uint8Array; nf: Uint8Array; cmOut: Uint8Array }>;
  assetId: Uint8Array;
  poolOut: bigint;
  deadlineHeight: bigint;
  extDataHash: bigint | Uint8Array;
}): Uint8Array {
  if (args.actions.length !== 2) throw new Error('LECS3 K=2 requires exactly 2 actions');
  if (args.proof.length !== 128) throw new Error('proof must be 128 B');
  if (args.assetId.length !== 32) throw new Error('asset_id must be 32 B');
  const ext = typeof args.extDataHash === 'bigint' ? frToLe32(args.extDataHash) : args.extDataHash.slice();
  if (ext.length !== 32) throw new Error('ext_data_hash must be 32 B');
  const out = new Uint8Array(LECS3_K2_BYTES);
  for (let i = 0; i < 5; i++) out[i] = LECS3_MAGIC.charCodeAt(i);
  out[5] = SHIELDED_V3_WIRE_VERSION;
  out[6] = SHIELDED_V3_BUNDLE_KIND;
  out[7] = 0;
  writeU64LE(out, 8, args.feeLem ?? 0n);
  out.set(args.proof, 16);
  let c = 144;
  for (const a of args.actions) {
    for (const f of [a.anchor, a.nf, a.cmOut]) {
      if (f.length !== 32) throw new Error('action field must be 32 B');
      out.set(f, c);
      c += 32;
    }
  }
  out.set(args.assetId, 336);
  writeU64LE(out, 368, args.poolOut);
  writeU64LE(out, 376, args.deadlineHeight);
  out.set(ext, 384);
  writeU32LE(out, 416, LECS3_K2_BYTES);
  return out;
}

/**
 * Classify a strictly parsed `LECS3` bundle against the v3 wire policy (cheap, pre-gate):
 *   - TRANSFER: `pool_out == 0`, `asset_id == 0^32`, `deadline == 0`, `ext == null hash`;
 *   - BURN: `pool_out > 0`, `ext == ext_v3(0x01, asset_id, pool_out, 0, deadline)`;
 *   - FEE_BURN **shape**: `pool_out == 500_000_000`, `asset_id == 0^32` — its
 *     `feeExt(create_digest, created_asset_id, icon_sha256)` binding is checked ONLY
 *     inside `LECMA1 CREATE_ASSET` (`checkLecs3FeeBurnPolicy`); standalone FEE_BURN is
 *     always rejected (`E-1103 FEE_BURN_REQUIRES_CREATE`).
 */
export function classifyLecs3(parsed: ParsedLecs3): { kind: Lecs3Kind } {
  if (parsed.feeLem !== 0n) {
    throw new LecError('E-1103', `MASP_V3_FEE_NONZERO: testnet LECS3 fee_lem must be 0, got ${parsed.feeLem.toString()}`);
  }
  if (parsed.poolOut === 0n) {
    if (!isZero32(parsed.assetId)) {
      throw new LecError('E-1121', 'ASSET_ID_INVALID: TRANSFER requires asset_id = 0^32 (asset is hidden)');
    }
    if (parsed.deadlineHeight !== 0n) {
      throw new LecError('E-1103', 'MASP_V3_DEADLINE_INVALID: TRANSFER requires deadline_height = 0');
    }
    if (parsed.extDataHash !== extHashTransferNullV3()) {
      throw new LecError('E-1103', 'MASP_V3_EXT_DATA_MISMATCH: TRANSFER ext_data_hash != constant null hash');
    }
    return { kind: 'transfer' };
  }
  if (parsed.poolOut > LECS3_MAX_SUPPLY_LEM) {
    throw new LecError('E-1103', 'MASP_V3_VALUE_BALANCE: pool_out exceeds MAX_SUPPLY_LEM');
  }
  const burnExt = computeBurnExtHashV3(parsed.assetId, parsed.poolOut, parsed.deadlineHeight);
  if (parsed.extDataHash === burnExt) return { kind: 'burn' };
  if (parsed.poolOut === FEE_BURN_LEM && isZero32(parsed.assetId)) {
    return { kind: 'fee_burn_shape' };
  }
  throw new LecError('E-1103', 'MASP_V3_EXT_DATA_MISMATCH: ext_data_hash does not bind (kind, asset_id, pool_out, deadline)');
}

/** Standalone `LECS3` policy: FEE_BURN is never valid outside `LECMA1`. */
export function checkLecs3StandalonePolicy(parsed: ParsedLecs3): { kind: 'transfer' | 'burn' } {
  const c = classifyLecs3(parsed);
  if (c.kind === 'fee_burn_shape') {
    throw new LecError('E-1103', 'FEE_BURN_REQUIRES_CREATE: a 5 LEC FEE_BURN is only valid inside an atomic LECMA1 CREATE_ASSET');
  }
  return { kind: c.kind };
}

/**
 * FEE_BURN policy inside `LECMA1 CREATE_ASSET` (D-13):
 * `pool_out == 500_000_000`, `asset_id == 0^32`, `fee == 0`, and
 * `ext == feeExt(create_digest, created_asset_id, icon_sha256)`.
 */
export function checkLecs3FeeBurnPolicy(
  parsed: ParsedLecs3,
  args: { createDigest: Uint8Array; createdAssetId: Uint8Array; iconSha256: Uint8Array },
): void {
  if (parsed.feeLem !== 0n) {
    throw new LecError('E-1103', 'MASP_V3_FEE_NONZERO: FEE_BURN fee_lem must be 0');
  }
  if (parsed.poolOut !== FEE_BURN_LEM) {
    throw new LecError('E-1103', `MASP_V3_VALUE_BALANCE: FEE_BURN pool_out ${parsed.poolOut.toString()} != ${FEE_BURN_LEM.toString()}`);
  }
  if (!isZero32(parsed.assetId)) {
    throw new LecError('E-1121', 'ASSET_ID_INVALID: FEE_BURN asset_id must be 0^32 (native LEC)');
  }
  const expected = computeFeeExtV3(args.createDigest, args.createdAssetId, args.iconSha256);
  if (parsed.extDataHash !== expected) {
    throw new LecError(
      'E-1103',
      'MASP_V3_EXT_DATA_MISMATCH: FEE_BURN ext_data_hash != feeExt(create_digest, created_asset_id, icon_sha256) (dangling fee)',
    );
  }
  // `boundary_asset_tag` for the FEE_BURN public inputs is 0 (native LEC).
}

// ───────────────────────────── LECM3 wire codec ─────────────────────────────

export interface ParsedLecm3 {
  version: 3;
  raw: Uint8Array;
  wireVersion: number;
  bundleKind: number;
  poolIn: bigint;
  proof: Uint8Array;
  cmOut: [Uint8Array, Uint8Array];
  cmOutFr: [bigint, bigint];
  assetId: Uint8Array;
  extDataHash: bigint;
  extDataHashBytes: Uint8Array;
  nonce: bigint;
  expiryHeight: bigint;
  faucetPk: Uint8Array;
  voucherSig: Uint8Array;
  /** 6 × 32 B canonical public-input words. */
  publicInputs: Uint8Array;
}

export function parseLecm3(bytes: Uint8Array): ParsedLecm3 {
  if (!(bytes instanceof Uint8Array)) throw new LecError('E-1103', 'MASP_V3_WIRE: bundle must be bytes');
  if (bytes.length > LECM3_MAX_BUNDLE_BYTES) {
    throw new LecError('E-1106', `PAYLOAD_TOO_LARGE: LECM3 bundle ${bytes.length} B exceeds ${LECM3_MAX_BUNDLE_BYTES} B`);
  }
  if (bytes.length !== LECM3_BYTES) {
    throw new LecError('E-1103', `MASP_V3_WIRE: LECM3 bundle length ${bytes.length} B != ${LECM3_BYTES} B`);
  }
  if (!hasLecm3Magic(bytes)) throw new LecError('E-1103', 'MASP_V3_WIRE: invalid magic, expected LECM3');
  if (bytes[5] !== SHIELDED_V3_WIRE_VERSION) {
    throw new LecError('E-1109', `MASP_V3_WIRE: LECM3 wire version ${bytes[5]} != ${SHIELDED_V3_WIRE_VERSION}`);
  }
  if (bytes[6] !== SHIELDED_V3_BUNDLE_KIND) {
    throw new LecError('E-1103', `MASP_V3_WIRE: LECM3 bundle kind ${bytes[6]} != 2`);
  }
  if (bytes[7] !== 0) throw new LecError('E-1103', `MASP_V3_WIRE: LECM3 reserved flags must be 0, got ${bytes[7]}`);
  const declared = readU32LE(bytes, 384);
  if (declared !== LECM3_BYTES) throw new LecError('E-1103', `MASP_V3_WIRE: LECM3 total_len ${declared} != ${LECM3_BYTES}`);
  const poolIn = readU64LE(bytes, 8);
  const proof = bytes.slice(16, 144);
  const cm0 = bytes.slice(144, 176);
  const cm1 = bytes.slice(176, 208);
  const cmOutFr: [bigint, bigint] = [
    parseCanonicalFr(cm0, 'cm_out_0'),
    parseCanonicalFr(cm1, 'cm_out_1'),
  ];
  const assetId = bytes.slice(208, 240);
  parseCanonicalFr(assetId, 'asset_id');
  const extDataHashBytes = bytes.slice(240, 272);
  if ((extDataHashBytes[31]! & 0xe0) !== 0) {
    throw new LecError('E-1103', 'MASP_V3_WIRE: NON_CANONICAL LECM3 ext_data_hash must be < 2^253');
  }
  const extDataHash = parseCanonicalFr(extDataHashBytes, 'ext_data_hash');
  const nonce = readU64LE(bytes, 272);
  const expiryHeight = readU64LE(bytes, 280);
  const faucetPk = bytes.slice(288, 320);
  const voucherSig = bytes.slice(320, 384);
  const publicInputs = new Uint8Array(6 * 32);
  publicInputs.set(frToLe32(BigInt(SHIELDED_V3_MINT_DOMAIN_ID)), 0);
  publicInputs.set(new Uint8Array(32), 32); // boundary_asset_tag = le32(0)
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
    publicInputs,
  };
}

export function encodeLecm3(args: {
  poolIn?: bigint;
  proof: Uint8Array;
  cmOut: [Uint8Array, Uint8Array];
  assetId?: Uint8Array;
  extDataHash: bigint | Uint8Array;
  nonce: bigint;
  expiryHeight: bigint;
  faucetPk: Uint8Array;
  voucherSig: Uint8Array;
}): Uint8Array {
  if (args.proof.length !== 128) throw new Error('proof must be 128 B');
  if (args.cmOut[0].length !== 32 || args.cmOut[1].length !== 32) throw new Error('cm_out must be 32 B');
  if (args.faucetPk.length !== 32) throw new Error('faucet_pk must be 32 B');
  if (args.voucherSig.length !== 64) throw new Error('voucher_sig must be 64 B');
  const ext = typeof args.extDataHash === 'bigint' ? frToLe32(args.extDataHash) : args.extDataHash.slice();
  const out = new Uint8Array(LECM3_BYTES);
  for (let i = 0; i < 5; i++) out[i] = LECM3_MAGIC.charCodeAt(i);
  out[5] = SHIELDED_V3_WIRE_VERSION;
  out[6] = SHIELDED_V3_BUNDLE_KIND;
  out[7] = 0;
  writeU64LE(out, 8, args.poolIn ?? SHIELDED_FAUCET_DRIP_LEM);
  out.set(args.proof, 16);
  out.set(args.cmOut[0], 144);
  out.set(args.cmOut[1], 176);
  out.set(args.assetId ?? new Uint8Array(32), 208);
  out.set(ext, 240);
  writeU64LE(out, 272, args.nonce);
  writeU64LE(out, 280, args.expiryHeight);
  out.set(args.faucetPk, 288);
  out.set(args.voucherSig, 320);
  writeU32LE(out, 384, LECM3_BYTES);
  return out;
}

/**
 * Cheap LECM3 faucet-voucher policy (before gate):
 * `asset_id == 0^32`, `pool_in == drip (10 LEC)`, non-zero `faucet_pk`,
 * `ext == ext_mint(genesis, voucher_digest(genesis, nonce, pool_in, expiry), 0, pool_in)`.
 * The Ed25519 voucher signature (`voucher_sign_message_v3(voucher_digest)`) is
 * verified asynchronously by the edge (`verifyLecm3VoucherSignature`).
 */
export function checkLecm3FaucetPolicy(parsed: ParsedLecm3, genesisHash: Uint8Array): void {
  if (!isZero32(parsed.assetId)) {
    throw new LecError('E-1121', 'ASSET_ID_INVALID: LECM3 faucet mint asset_id must be 0^32 (native LEC)');
  }
  if (parsed.poolIn !== SHIELDED_FAUCET_DRIP_LEM) {
    throw new LecError(
      'E-1103',
      `MASP_V3_VALUE_BALANCE: LECM3 pool_in ${parsed.poolIn.toString()} != drip ${SHIELDED_FAUCET_DRIP_LEM.toString()}`,
    );
  }
  let pkZero = true;
  for (let i = 0; i < 32; i++) if (parsed.faucetPk[i] !== 0) pkZero = false;
  if (pkZero) throw new LecError('E-1103', 'MASP_V3_WIRE: LECM3 faucet_pk must be non-zero');
  const vd = computeVoucherDigestV3(genesisHash, parsed.nonce, parsed.poolIn, parsed.expiryHeight);
  const expectedExt = computeMintExtV3(genesisHash, vd, parsed.assetId, parsed.poolIn);
  if (parsed.extDataHash !== expectedExt) {
    throw new LecError('E-1103', 'MASP_V3_EXT_DATA_MISMATCH: LECM3 ext_data_hash != ext_mint(genesis, voucher_digest, 0, pool_in)');
  }
}

export function isLecm3Expired(parsed: ParsedLecm3, height: number | bigint): boolean {
  if (parsed.expiryHeight === 0n) return false;
  return BigInt(height) > parsed.expiryHeight;
}

/**
 * Verify the faucet Ed25519 voucher signature: `faucet_pk` must equal the pinned
 * operator pubkey and `voucher_sig` must verify over
 * `SHA-256("LEC_FAUCET_VOUCHER_SIGN_V3\0" ‖ voucher_digest)`.
 */
export async function verifyLecm3VoucherSignature(
  parsed: ParsedLecm3,
  args: { genesisHash: Uint8Array; operatorPubkeyHex: string },
): Promise<{ ok: boolean; reason?: string }> {
  const expectedPkHex = args.operatorPubkeyHex.toLowerCase();
  if (toHex(parsed.faucetPk) !== expectedPkHex) {
    return { ok: false, reason: 'faucet_pk does not match the pinned operator pubkey' };
  }
  const strict = ed25519StrictCheck(parsed.faucetPk, parsed.voucherSig);
  if (!strict.ok) return { ok: false, reason: strict.reason ?? 'non-canonical Ed25519 voucher signature' };
  const vd = computeVoucherDigestV3(args.genesisHash, parsed.nonce, parsed.poolIn, parsed.expiryHeight);
  const msg = voucherSignMessageV3(vd);
  const ok = await verifyEd25519(parsed.faucetPk, parsed.voucherSig, msg);
  return ok ? { ok: true } : { ok: false, reason: 'voucher Ed25519 signature invalid' };
}

/** Sign a faucet voucher message with a 32-byte Ed25519 seed (used by `POST /v1/faucet/voucher`). */
export async function signVoucherMessageV3(seed: Uint8Array, message: Uint8Array): Promise<Uint8Array> {
  if (seed.length !== 32) throw new Error('Ed25519 seed must be 32 bytes');
  // WebCrypto raw import of an Ed25519 key is a PUBLIC key; signing needs the RFC 8410 pkcs8 form.
  const pkcs8 = new Uint8Array(16 + 32);
  pkcs8.set([0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20], 0);
  pkcs8.set(seed, 16);
  const key = await crypto.subtle.importKey('pkcs8', pkcs8 as unknown as BufferSource, { name: 'Ed25519' }, false, ['sign']);
  const sig = await crypto.subtle.sign({ name: 'Ed25519' }, key, message as unknown as BufferSource);
  return new Uint8Array(sig);
}

// ───────────────────────────── embedded mint bundle (264 B) ─────────────────────────────

/**
 * Embedded `MintNoteCircuit` bundle inside `LECMA1` (blueprint §3.10, 264 B):
 * `pool_in u64le(8) | proof(128) | cm_out_0[32] | cm_out_1[32] | asset_id[32] |
 * ext_data_hash[32]`.
 * Public inputs (6 words): `[domain_mint, le32ToFr(asset_id), pool_in, ext_data_hash,
 * cm_out_0, cm_out_1]`.
 */
export interface ParsedMintNote {
  raw: Uint8Array;
  poolIn: bigint;
  proof: Uint8Array;
  cmOut: [Uint8Array, Uint8Array];
  cmOutFr: [bigint, bigint];
  assetId: Uint8Array;
  assetIdFr: bigint;
  extDataHash: bigint;
  extDataHashBytes: Uint8Array;
  /** `6 × 32 B` canonical public-input words. */
  publicInputs: Uint8Array;
}

export function parseMintNoteBundle(bytes: Uint8Array): ParsedMintNote {
  if (!(bytes instanceof Uint8Array)) throw new LecError('E-1103', 'MASP_V3_WIRE: embedded mint bundle must be bytes');
  if (bytes.length !== LECMA1_EMBEDDED_MINT_BYTES) {
    throw new LecError(
      'E-1103',
      `MASP_V3_WIRE: embedded mint bundle length ${bytes.length} B != ${LECMA1_EMBEDDED_MINT_BYTES} B`,
    );
  }
  const poolIn = readU64LE(bytes, 0);
  if (poolIn === 0n) {
    throw new LecError('E-1103', 'MASP_V3_VALUE_BALANCE: embedded mint pool_in must be > 0');
  }
  if (poolIn > LECS3_MAX_SUPPLY_LEM) {
    throw new LecError('E-1103', 'MASP_V3_VALUE_BALANCE: embedded mint pool_in exceeds MAX_SUPPLY_LEM');
  }
  const proof = bytes.slice(8, 136);
  const cm0 = bytes.slice(136, 168);
  const cm1 = bytes.slice(168, 200);
  const cmOutFr: [bigint, bigint] = [
    parseCanonicalFr(cm0, 'mint cm_out_0'),
    parseCanonicalFr(cm1, 'mint cm_out_1'),
  ];
  const assetId = bytes.slice(200, 232);
  const assetIdFr = parseCanonicalFr(assetId, 'mint asset_id');
  const extDataHashBytes = bytes.slice(232, 264);
  if ((extDataHashBytes[31]! & 0xe0) !== 0) {
    throw new LecError('E-1103', 'MASP_V3_WIRE: NON_CANONICAL mint ext_data_hash must be < 2^253');
  }
  const extDataHash = parseCanonicalFr(extDataHashBytes, 'mint ext_data_hash');
  const publicInputs = new Uint8Array(6 * 32);
  publicInputs.set(frToLe32(BigInt(SHIELDED_V3_MINT_DOMAIN_ID)), 0);
  publicInputs.set(assetId, 32); // boundary_asset_tag = le32ToFr(asset_id)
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
    publicInputs,
  };
}

export function encodeMintNoteBundle(args: {
  poolIn: bigint;
  proof: Uint8Array;
  cmOut: [Uint8Array, Uint8Array];
  assetId: Uint8Array;
  extDataHash: bigint | Uint8Array;
}): Uint8Array {
  if (args.proof.length !== 128) throw new Error('proof must be 128 B');
  if (args.cmOut[0].length !== 32 || args.cmOut[1].length !== 32) throw new Error('cm_out must be 32 B');
  if (args.assetId.length !== 32) throw new Error('asset_id must be 32 B');
  const ext = typeof args.extDataHash === 'bigint' ? frToLe32(args.extDataHash) : args.extDataHash.slice();
  if (ext.length !== 32) throw new Error('ext_data_hash must be 32 B');
  const out = new Uint8Array(LECMA1_EMBEDDED_MINT_BYTES);
  writeU64LE(out, 0, args.poolIn);
  out.set(args.proof, 8);
  out.set(args.cmOut[0], 136);
  out.set(args.cmOut[1], 168);
  out.set(args.assetId, 200);
  out.set(ext, 232);
  return out;
}

/**
 * `mint_body_digest = SHA-256("LEC_MASP_MINT_BODY_V3\0" ‖ chain_id_hash[8] ‖
 * genesis_hash[32] ‖ network_id ‖ u64le(expiry) ‖ asset_id[32] ‖ u64le(amount))` — the
 * `auth_digest` mixed into `ext_mint` for a `LECMA1 MINT` (op 2) bundle.
 */
export function lecma1MintBodyDigest(args: {
  chainIdHash: Uint8Array;
  genesisHash: Uint8Array;
  networkId: number;
  expiryHeight: bigint;
  assetId: Uint8Array;
  amount: bigint;
}): Uint8Array {
  if (args.chainIdHash.length !== 8) throw new Error('chain_id_hash must be 8 B');
  if (args.genesisHash.length !== 32) throw new Error('genesis_hash must be 32 B');
  if (args.assetId.length !== 32) throw new Error('asset_id must be 32 B');
  return sha256(
    concat([
      ascii('LEC_MASP_MINT_BODY_V3\0'),
      args.chainIdHash,
      args.genesisHash,
      Uint8Array.of(args.networkId & 0xff),
      u64leBytes(args.expiryHeight),
      args.assetId,
      u64leBytes(args.amount),
    ]),
  );
}

function sameBytes(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
  return true;
}

/**
 * Cheap policy for the embedded mint bundle of `LECMA1 CREATE_ASSET` (`has_mint = 1`):
 * `pool_in == initial_supply`, `asset_id == derived asset_id`,
 * `ext_data_hash == ext_mint(genesis_hash, create_digest, asset_id, initial_supply)`.
 */
export function checkLecma1CreateMintPolicy(
  parsed: ParsedMintNote,
  args: { genesisHash: Uint8Array; createDigest: Uint8Array; assetId: Uint8Array; initialSupply: bigint },
): void {
  if (parsed.poolIn !== args.initialSupply) {
    throw new LecError(
      'E-1103',
      `MASP_V3_VALUE_BALANCE: CREATE mint pool_in ${parsed.poolIn.toString()} != initial_supply ${args.initialSupply.toString()}`,
    );
  }
  if (!sameBytes(parsed.assetId, args.assetId)) {
    throw new LecError('E-1121', 'ASSET_ID_INVALID: CREATE mint bundle asset_id != derived asset_id');
  }
  const expectedExt = computeMintExtV3(args.genesisHash, args.createDigest, args.assetId, args.initialSupply);
  if (parsed.extDataHash !== expectedExt) {
    throw new LecError(
      'E-1103',
      'MASP_V3_EXT_DATA_MISMATCH: CREATE mint ext_data_hash != ext_mint(genesis, create_digest, asset_id, initial_supply)',
    );
  }
}

/**
 * Cheap policy for the embedded mint bundle of `LECMA1 MINT` (op 2):
 * `pool_in == amount`, `asset_id == body asset_id`, `ext_data_hash == ext_mint(genesis_hash,
 * mint_body_digest, asset_id, amount)`.
 */
export function checkLecma1MintPolicy(
  parsed: ParsedMintNote,
  args: {
    genesisHash: Uint8Array;
    chainIdHash: Uint8Array;
    networkId: number;
    expiryHeight: bigint;
    assetId: Uint8Array;
    amount: bigint;
  },
): void {
  if (parsed.poolIn !== args.amount) {
    throw new LecError(
      'E-1103',
      `MASP_V3_VALUE_BALANCE: MINT pool_in ${parsed.poolIn.toString()} != amount ${args.amount.toString()}`,
    );
  }
  if (!sameBytes(parsed.assetId, args.assetId)) {
    throw new LecError('E-1121', 'ASSET_ID_INVALID: MINT bundle asset_id != body asset_id');
  }
  const authDigest = lecma1MintBodyDigest({
    chainIdHash: args.chainIdHash,
    genesisHash: args.genesisHash,
    networkId: args.networkId,
    expiryHeight: args.expiryHeight,
    assetId: args.assetId,
    amount: args.amount,
  });
  const expectedExt = computeMintExtV3(args.genesisHash, authDigest, args.assetId, args.amount);
  if (parsed.extDataHash !== expectedExt) {
    throw new LecError(
      'E-1103',
      'MASP_V3_EXT_DATA_MISMATCH: MINT ext_data_hash != ext_mint(genesis, mint_body_digest, asset_id, amount)',
    );
  }
}

// ───────────────────────────── LECMA1 envelope codec ─────────────────────────────

export interface ParsedLecma1Create {
  creatorOtPk: Uint8Array;
  creationSalt: Uint8Array;
  nonce: bigint;
  nameBytes: Uint8Array;
  symbolBytes: Uint8Array;
  decimals: number;
  flags: number;
  initialSupply: bigint;
  maxSupply: bigint;
  iconMime: number;
  iconSha256: Uint8Array;
  descriptionBytes: Uint8Array;
  feeBundle: Uint8Array;
  hasMint: boolean;
  mintBundle: Uint8Array | null;
}

export interface ParsedLecma1Mint {
  assetId: Uint8Array;
  amount: bigint;
  mintBundle: Uint8Array;
}

export interface ParsedLecma1Renounce {
  assetId: Uint8Array;
}

export interface ParsedLecma1TransferOwner {
  assetId: Uint8Array;
  newOwnerPk: Uint8Array;
}

export interface ParsedLecma1 {
  version: number;
  op: number;
  opName: string;
  chainIdHash: Uint8Array;
  genesisHash: Uint8Array;
  networkId: number;
  expiryHeight: bigint;
  body: ParsedLecma1Create | ParsedLecma1Mint | ParsedLecma1Renounce | ParsedLecma1TransferOwner;
  signature: Uint8Array;
  /** `bytes[0 .. len-68)` — the signed canonical envelope. */
  canonicalBytes: Uint8Array;
  signingDigest: Uint8Array;
  txid: Uint8Array;
  raw: Uint8Array;
}

const LECMA1_HEADER_BYTES = 58;
const LECMA1_SIG_BYTES = 64;
const LECMA1_TRAILER_BYTES = 4;

/**
 * Phase 16C (D-4) — a `TRANSFER_OWNER new_owner_pk` must be a usable Ed25519 public key:
 * exactly 32 bytes, not all-zero, and a canonical compressed-point encoding (masked
 * y < 2^255 − 19). Burning mint authority permanently is only `RENOUNCE_MINT`.
 */
function isValidNewOwnerPk(pk: Uint8Array): boolean {
  if (pk.length !== 32) return false;
  if (pk.every((b) => b === 0)) return false;
  const enc = pk.slice();
  enc[31] = enc[31]! & 0x7f;
  let v = 0n;
  for (let i = 31; i >= 0; i--) v = (v << 8n) | BigInt(enc[i]!);
  return v < (1n << 255n) - 19n;
}

export function parseLecma1(bytes: Uint8Array): ParsedLecma1 {
  if (!(bytes instanceof Uint8Array)) throw new LecError('E-1103', 'LECMA1_WIRE: tx must be bytes');
  if (bytes.length > LECMA1_MAX_BYTES) {
    throw new LecError('E-1106', `PAYLOAD_TOO_LARGE: LECMA1 tx ${bytes.length} B exceeds ${LECMA1_MAX_BYTES} B`);
  }
  const minLen = LECMA1_HEADER_BYTES + LECMA1_SIG_BYTES + LECMA1_TRAILER_BYTES;
  if (bytes.length < minLen) throw new LecError('E-1103', `LECMA1_WIRE: tx truncated (${bytes.length} B < ${minLen} B)`);
  if (!hasLecma1Magic(bytes)) throw new LecError('E-1103', 'LECMA1_WIRE: invalid magic, expected LECMA1');
  const version = bytes[6]!;
  if (version !== LECMA1_VERSION) throw new LecError('E-1109', `LECMA1_WIRE: version ${version} != ${LECMA1_VERSION}`);
  const op = bytes[7]!;
  if (!LECMA1_OP_DOMAIN[op]) throw new LecError('E-1103', `LECMA1_WIRE: unknown op ${op}`);
  if (bytes[8] !== 0) throw new LecError('E-1103', `LECMA1_WIRE: reserved byte must be 0, got ${bytes[8]}`);
  const declared = readU32LE(bytes, bytes.length - 4);
  if (declared !== bytes.length) {
    throw new LecError('E-1103', `LECMA1_WIRE: total_len trailer ${declared} != byte length ${bytes.length}`);
  }
  const chainIdHash = bytes.slice(9, 17);
  const genesisHash = bytes.slice(17, 49);
  const networkId = bytes[49]!;
  const expiryHeight = readU64LE(bytes, 50);
  const canonicalEnd = bytes.length - LECMA1_SIG_BYTES - LECMA1_TRAILER_BYTES;
  const canonicalBytes = bytes.slice(0, canonicalEnd);
  const signature = bytes.slice(canonicalEnd, canonicalEnd + LECMA1_SIG_BYTES);
  let cursor = LECMA1_HEADER_BYTES;
  const bodyEnd = canonicalEnd;
  const need = (n: number, label: string): void => {
    if (cursor + n > bodyEnd) throw new LecError('E-1103', `LECMA1_WIRE: op body truncated at ${label}`);
  };
  let body: ParsedLecma1['body'];
  if (op === LECMA1_OP_CREATE_ASSET) {
    need(32 + 32 + 8, 'creator');
    const creatorOtPk = bytes.slice(cursor, cursor + 32);
    cursor += 32;
    const creationSalt = bytes.slice(cursor, cursor + 32);
    cursor += 32;
    const nonce = readU64LE(bytes, cursor);
    cursor += 8;
    need(1, 'name_len');
    const nameLen = bytes[cursor++]!;
    need(nameLen, 'name');
    const nameBytes = bytes.slice(cursor, cursor + nameLen);
    cursor += nameLen;
    need(1, 'symbol_len');
    const symbolLen = bytes[cursor++]!;
    need(symbolLen, 'symbol');
    const symbolBytes = bytes.slice(cursor, cursor + symbolLen);
    cursor += symbolLen;
    need(1 + 1 + 8 + 8, 'decimals/flags/supplies');
    const decimals = bytes[cursor++]!;
    const flags = bytes[cursor++]!;
    const initialSupply = readU64LE(bytes, cursor);
    cursor += 8;
    const maxSupply = readU64LE(bytes, cursor);
    cursor += 8;
    need(1 + 32, 'icon');
    const iconMime = bytes[cursor++]!;
    const iconSha256 = bytes.slice(cursor, cursor + 32);
    cursor += 32;
    need(2, 'desc_len');
    const descLen = readU16LE(bytes, cursor);
    cursor += 2;
    need(descLen, 'description');
    const descriptionBytes = bytes.slice(cursor, cursor + descLen);
    cursor += descLen;
    need(4, 'fee_bundle_len');
    const feeLen = readU32LE(bytes, cursor);
    cursor += 4;
    if (feeLen !== LECS3_K2_BYTES) {
      throw new LecError('E-1103', `LECMA1_WIRE: fee_bundle_len ${feeLen} != ${LECS3_K2_BYTES}`);
    }
    need(feeLen, 'fee_bundle');
    const feeBundle = bytes.slice(cursor, cursor + feeLen);
    cursor += feeLen;
    need(1, 'has_mint');
    const hasMint = bytes[cursor++] !== 0;
    let mintBundle: Uint8Array | null = null;
    if (hasMint) {
      need(4, 'mint_bundle_len');
      const mLen = readU32LE(bytes, cursor);
      cursor += 4;
      if (mLen !== LECMA1_EMBEDDED_MINT_BYTES) {
        throw new LecError('E-1103', `LECMA1_WIRE: mint_bundle_len ${mLen} != ${LECMA1_EMBEDDED_MINT_BYTES}`);
      }
      need(mLen, 'mint_bundle');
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
      mintBundle,
    };
  } else if (op === LECMA1_OP_MINT) {
    need(32 + 8, 'mint body');
    const assetId = bytes.slice(cursor, cursor + 32);
    cursor += 32;
    const amount = readU64LE(bytes, cursor);
    cursor += 8;
    need(4, 'mint_bundle_len');
    const mLen = readU32LE(bytes, cursor);
    cursor += 4;
    if (mLen !== LECMA1_EMBEDDED_MINT_BYTES) {
      throw new LecError('E-1103', `LECMA1_WIRE: mint_bundle_len ${mLen} != ${LECMA1_EMBEDDED_MINT_BYTES}`);
    }
    need(mLen, 'mint_bundle');
    const mintBundle = bytes.slice(cursor, cursor + mLen);
    cursor += mLen;
    body = { assetId, amount, mintBundle };
  } else if (op === LECMA1_OP_RENOUNCE_MINT) {
    need(32, 'renounce body');
    const assetId = bytes.slice(cursor, cursor + 32);
    cursor += 32;
    body = { assetId };
  } else {
    need(64, 'transfer_owner body');
    const assetId = bytes.slice(cursor, cursor + 32);
    cursor += 32;
    const newOwnerPk = bytes.slice(cursor, cursor + 32);
    cursor += 32;
    // Phase 16C (D-4): an all-zero (or non-canonical) `new_owner_pk` would make the
    // asset impossible to renounce forever (`mint_authority_pk` = 64 zero hex,
    // `mint_enabled` stays true). Burning mint authority must be explicit `RENOUNCE_MINT`.
    if (!isValidNewOwnerPk(newOwnerPk)) {
      throw new LecError(
        'E-1103',
        'INVALID_OWNER_KEY: TRANSFER_OWNER new_owner_pk must be a non-zero canonical Ed25519 public key — use RENOUNCE_MINT to burn mint authority permanently',
      );
    }
    body = { assetId, newOwnerPk };
  }
  if (cursor !== bodyEnd) {
    throw new LecError('E-1103', `LECMA1_WIRE: ${bodyEnd - cursor} trailing byte(s) after the op body`);
  }
  const opDomain = LECMA1_OP_DOMAIN[op]!;
  const signingDigest = sha256Domain(opDomain, [canonicalBytes]);
  const txid = sha256Domain(LECMA1_TXID_DOMAIN, [ascii(opDomain), canonicalBytes]);
  return {
    version,
    op,
    opName: LECMA1_OP_NAMES[op]!,
    chainIdHash,
    genesisHash,
    networkId,
    expiryHeight,
    body,
    signature,
    canonicalBytes,
    signingDigest,
    txid,
    raw: bytes,
  };
}

/** The signer public key of a `LECMA1` op: `creator_ot_pk` (create) or the current `mint_authority_pk`. */
export function lecma1CreateDigest(args: {
  chainIdHash: Uint8Array;
  genesisHash: Uint8Array;
  networkId: number;
  expiryHeight: bigint;
  creatorOtPk: Uint8Array;
  creationSalt: Uint8Array;
  nonce: bigint;
  decimals: number;
  flags: number;
  initialSupply: bigint;
  maxSupply: bigint;
  iconMime: number;
  iconSha256: Uint8Array;
  nameBytes: Uint8Array;
  symbolBytes: Uint8Array;
  descriptionBytes: Uint8Array;
}): Uint8Array {
  const parts: Uint8Array[] = [
    ascii(LECMA1_OP_DOMAIN[LECMA1_OP_CREATE_ASSET]!),
    args.chainIdHash,
    args.genesisHash,
    Uint8Array.of(args.networkId & 0xff),
    u64leBytes(args.expiryHeight),
    u64leBytes(args.nonce),
    args.creatorOtPk,
    args.creationSalt,
    Uint8Array.of(args.decimals & 0xff, args.flags & 0xff),
    u64leBytes(args.initialSupply),
    u64leBytes(args.maxSupply),
    Uint8Array.of(args.iconMime & 0xff),
    args.iconSha256,
    Uint8Array.of(args.nameBytes.length & 0xff),
    args.nameBytes,
    Uint8Array.of(args.symbolBytes.length & 0xff),
    args.symbolBytes,
    Uint8Array.of(args.descriptionBytes.length & 0xff, (args.descriptionBytes.length >>> 8) & 0xff),
    args.descriptionBytes,
  ];
  return sha256(concat(parts));
}

export interface Lecma1CreateValidation {
  name: string;
  symbol: string;
  description: string;
  metadataHash: Uint8Array;
  metadataHashHex: string;
  assetTag: bigint;
  assetId: Uint8Array;
  assetIdHex: string;
  assetTagHex: string;
  createDigest: Uint8Array;
  iconSha256Hex: string;
}

/**
 * Cheap `LECMA1 CREATE_ASSET` validation (pre-gate, no proof work):
 * metadata rules (reusing the v1 pure validators), asset tag derivation
 * (`asset_id_fr == 0` ⇒ `E-1121`), `initial_supply ≤ max_supply ≤ 9e15`,
 * `has_mint == 0 ⇒ initial_supply == 0`, icon binding, `create_digest` recompute.
 * `feeExt` binding of the embedded fee bundle is checked separately by caller
 * (`checkLecs3FeeBurnPolicy`).
 */
export function validateLecma1Create(parsed: ParsedLecma1): Lecma1CreateValidation {
  if (parsed.op !== LECMA1_OP_CREATE_ASSET) throw new Error('validateLecma1Create: not a CREATE_ASSET');
  const b = parsed.body as ParsedLecma1Create;
  const name = validateAssetNameBytes(b.nameBytes);
  const symbol = validateAssetSymbolBytes(b.symbolBytes, false);
  if (OFFICIAL_DEMO_SYMBOLS.has(symbol) || RESERVED_SYMBOLS.has(symbol)) {
    // Reserved / operator-only symbols stay operator-only in the v3 registry (Q-10).
    throw new LecError('E-1103', `SYMBOL_RESERVED: symbol ${symbol} is reserved for the pinned testnet operator key`);
  }
  const description = validateAssetDescriptionBytes(b.descriptionBytes);
  if (b.decimals > 9) throw new LecError('E-1103', `DECIMALS_INVALID: decimals ${b.decimals} must be 0..9`);
  if ((b.flags & ~0x01) !== 0) throw new LecError('E-1103', `FLAGS_INVALID: only bit0 (metadata_mutable) is defined, got 0x${b.flags.toString(16)}`);
  if (b.maxSupply <= 0n) throw new LecError('E-1103', 'SUPPLY_INVALID: max_supply must be > 0');
  if (b.maxSupply > ASSET_MAX_SUPPLY_BASE) {
    throw new LecError('E-1103', `SUPPLY_INVALID: max_supply exceeds ASSET_MAX_SUPPLY_BASE (${ASSET_MAX_SUPPLY_BASE.toString()})`);
  }
  if (b.initialSupply > b.maxSupply) throw new LecError('E-1103', 'SUPPLY_INVALID: initial_supply > max_supply');
  if (!b.hasMint && b.initialSupply !== 0n) {
    throw new LecError('E-1103', 'SUPPLY_INVALID: initial_supply > 0 requires a mint bundle (has_mint = 1)');
  }
  if (b.hasMint && b.initialSupply === 0n) {
    throw new LecError('E-1103', 'SUPPLY_INVALID: has_mint = 1 requires initial_supply > 0');
  }
  if (b.iconMime !== 0 && b.iconMime !== 1 && b.iconMime !== 2) {
    throw new LecError('E-1103', `ICON_MIME_INVALID: icon_mime ${b.iconMime} must be 0 (none), 1 (png) or 2 (webp)`);
  }
  const iconShaZero = isZero32(b.iconSha256);
  if (b.iconMime === 0 && !iconShaZero) {
    throw new LecError('E-1103', 'ICON_INVALID: icon_mime = 0 requires icon_sha256 = 0^32');
  }
  if (b.iconMime !== 0 && iconShaZero) {
    throw new LecError('E-1103', 'ICON_INVALID: icon_mime != 0 requires a non-zero icon_sha256');
  }
  const iconSha256Hex = toHex(b.iconSha256);
  const metadataHashHex = computeAssetMetadataHash({
    name,
    description,
    iconSha256Hex: b.iconMime === 0 ? null : iconSha256Hex,
    iconMimeCode: b.iconMime,
  });
  const metadataHash = fromHex(metadataHashHex);
  const assetTag = deriveAssetTagV3(b.creatorOtPk, b.creationSalt, metadataHash);
  if (assetTag === 0n || assetTag >= BN254_FR_MODULUS) {
    throw new LecError('E-1121', 'ASSET_ID_INVALID: derived asset_id_fr is 0 (reserved for native LEC); re-roll creation_salt');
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
    descriptionBytes: b.descriptionBytes,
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
    iconSha256Hex,
  };
}

/** Encode a `LECMA1` envelope from an op body + signature (tests / wallets). */
export function encodeLecma1(args: {
  op: number;
  chainIdHash: Uint8Array;
  genesisHash: Uint8Array;
  networkId: number;
  expiryHeight: bigint;
  body: Uint8Array;
  signature: Uint8Array;
}): Uint8Array {
  if (!LECMA1_OP_DOMAIN[args.op]) throw new Error(`unsupported LECMA1 op ${args.op}`);
  if (args.chainIdHash.length !== 8) throw new Error('chain_id_hash must be 8 B');
  if (args.genesisHash.length !== 32) throw new Error('genesis_hash must be 32 B');
  if (args.signature.length !== 64) throw new Error('signature must be 64 B');
  const head = new Uint8Array(LECMA1_HEADER_BYTES);
  for (let i = 0; i < 6; i++) head[i] = LECMA1_MAGIC.charCodeAt(i);
  head[6] = LECMA1_VERSION;
  head[7] = args.op;
  head[8] = 0;
  head.set(args.chainIdHash, 9);
  head.set(args.genesisHash, 17);
  head[49] = args.networkId & 0xff;
  writeU64LE(head, 50, args.expiryHeight);
  const total = LECMA1_HEADER_BYTES + args.body.length + LECMA1_SIG_BYTES + LECMA1_TRAILER_BYTES;
  const out = new Uint8Array(total);
  out.set(head, 0);
  out.set(args.body, LECMA1_HEADER_BYTES);
  out.set(args.signature, LECMA1_HEADER_BYTES + args.body.length);
  writeU32LE(out, total - 4, total);
  return out;
}

/** Encode a `CREATE_ASSET` op body (excludes envelope header / signature / trailer). */
export function encodeLecma1CreateBody(args: {
  creatorOtPk: Uint8Array;
  creationSalt: Uint8Array;
  nonce: bigint;
  nameBytes: Uint8Array;
  symbolBytes: Uint8Array;
  decimals: number;
  flags: number;
  initialSupply: bigint;
  maxSupply: bigint;
  iconMime: number;
  iconSha256: Uint8Array;
  descriptionBytes: Uint8Array;
  feeBundle: Uint8Array;
  hasMint: boolean;
  mintBundle?: Uint8Array | null;
}): Uint8Array {
  const parts: Uint8Array[] = [
    args.creatorOtPk,
    args.creationSalt,
    u64leBytes(args.nonce),
    Uint8Array.of(args.nameBytes.length & 0xff),
    args.nameBytes,
    Uint8Array.of(args.symbolBytes.length & 0xff),
    args.symbolBytes,
    Uint8Array.of(args.decimals & 0xff, args.flags & 0xff),
    u64leBytes(args.initialSupply),
    u64leBytes(args.maxSupply),
    Uint8Array.of(args.iconMime & 0xff),
    args.iconSha256,
  ];
  const descLen = new Uint8Array(2);
  writeU16LE(descLen, 0, args.descriptionBytes.length);
  parts.push(descLen, args.descriptionBytes);
  const feeLen = new Uint8Array(4);
  writeU32LE(feeLen, 0, args.feeBundle.length);
  parts.push(feeLen, args.feeBundle);
  parts.push(Uint8Array.of(args.hasMint ? 1 : 0));
  if (args.hasMint) {
    if (!args.mintBundle) throw new Error('has_mint requires a mint bundle');
    const mLen = new Uint8Array(4);
    writeU32LE(mLen, 0, args.mintBundle.length);
    parts.push(mLen, args.mintBundle);
  }
  return concat(parts);
}

export function encodeLecma1OpBody(op: number, body: Record<string, unknown>): Uint8Array {
  if (op === LECMA1_OP_MINT) {
    const m = body as { assetId: Uint8Array; amount: bigint; mintBundle: Uint8Array };
    const len = new Uint8Array(4);
    writeU32LE(len, 0, m.mintBundle.length);
    return concat([m.assetId, u64leBytes(m.amount), len, m.mintBundle]);
  }
  if (op === LECMA1_OP_RENOUNCE_MINT) {
    return (body as { assetId: Uint8Array }).assetId.slice();
  }
  if (op === LECMA1_OP_TRANSFER_OWNER) {
    const t = body as { assetId: Uint8Array; newOwnerPk: Uint8Array };
    return concat([t.assetId, t.newOwnerPk]);
  }
  throw new Error(`encodeLecma1OpBody: op ${op} has no simple body encoder`);
}

/** Verify a `LECMA1` Ed25519 signature against `signerPk` (strict RFC 8032). */
export async function verifyLecma1Signature(
  parsed: ParsedLecma1,
  signerPk: Uint8Array,
): Promise<{ ok: boolean; reason?: string }> {
  const strict = ed25519StrictCheck(signerPk, parsed.signature);
  if (!strict.ok) return { ok: false, reason: strict.reason ?? 'non-canonical Ed25519 signature' };
  const ok = await verifyEd25519(signerPk, parsed.signature, parsed.signingDigest);
  return ok ? { ok: true } : { ok: false, reason: 'LECMA1 Ed25519 signature invalid' };
}

// ───────────────────────────── gate-v3 wasm bridge ─────────────────────────────

export interface GateV3WasmExports {
  memory: WebAssembly.Memory;
  lec_gate_v3_abi_version(): number;
  lec_gate_v3_alloc(len: number): number;
  lec_gate_v3_ptr(): number;
  verify_lecs3(len: number): number;
  lec_gate_v3_aux_alloc(len: number): number;
  lec_gate_v3_aux_ptr(): number;
  verify_lecm3(len: number): number;
  verify_mint_note(len: number): number;
  lec_gate_v3_input_count(slot: number): number;
}

export const GATE_V3_ABI_VERSION = 2;

/** v3 gate policy codes layered on top of the shared v1 gate codes. */
export const GATE_V3_POLICY_ERROR_CODES = {
  DomainId: -20,
  ExtDataMismatch: -21,
  ValueBalance: -22,
  FeeNonzero: -23,
  AssetIdInvalid: -24,
  NonCanonical: -25,
  WitnessInvalid: -26,
  DeadlineInvalid: -27,
} as const;

export function gateV3ErrorTag(code: number): string {
  for (const [name, value] of Object.entries(GATE_ERROR_CODES)) if (value === code) return name;
  for (const [name, value] of Object.entries(GATE_V3_POLICY_ERROR_CODES)) if (value === code) return name;
  return 'UnknownError';
}

export interface ShieldedV3GateResult {
  ok: boolean;
  code: number;
  tag: string;
}

/**
 * Dedicated `lec_groth16_gate_v3.wasm` instance (zero imports, embedded pinned
 * `vk2_v3` / `vk_mint_v3`, `circuit_version = 3` and `4`). Separate from the v1/v2
 * gates: a v1/v2 proof never verifies here and vice-versa.
 */
export class ShieldedV3Verifier {
  /** Count of wasm verify invocations (gate-order adversarial tests). */
  wasmVerifyCalls = 0;

  private constructor(private readonly exports: GateV3WasmExports) {}

  static async create(source: WebAssembly.Module | Uint8Array | ArrayBuffer): Promise<ShieldedV3Verifier> {
    let mod: WebAssembly.Module;
    if (typeof WebAssembly.Module === 'function' && source instanceof WebAssembly.Module) {
      mod = source;
    } else if (source instanceof Uint8Array) {
      mod = await WebAssembly.compile(source as unknown as BufferSource);
    } else if (source instanceof ArrayBuffer) {
      mod = await WebAssembly.compile(source);
    } else {
      throw new Error('lec-groth16-gate-v3 wasm: unsupported source');
    }
    if (WebAssembly.Module.imports(mod).length !== 0) {
      throw new Error('lec-groth16-gate-v3 wasm: expected zero imports');
    }
    const instance = (await WebAssembly.instantiate(mod, {})) as unknown as WebAssembly.Instance;
    const ex = instance.exports as unknown as Partial<GateV3WasmExports>;
    if (!(ex.memory instanceof WebAssembly.Memory)) {
      throw new Error('lec-groth16-gate-v3 wasm: missing exported memory');
    }
    for (const fn of [
      'lec_gate_v3_abi_version',
      'lec_gate_v3_alloc',
      'lec_gate_v3_ptr',
      'verify_lecs3',
      'lec_gate_v3_aux_alloc',
      'lec_gate_v3_aux_ptr',
      'verify_lecm3',
      'verify_mint_note',
      'lec_gate_v3_input_count',
    ] as const) {
      if (typeof (ex as unknown as Record<string, unknown>)[fn] !== 'function') {
        throw new Error(`lec-groth16-gate-v3 wasm: missing export ${fn}`);
      }
    }
    if (ex.lec_gate_v3_abi_version!() !== GATE_V3_ABI_VERSION) {
      throw new Error(
        `lec-groth16-gate-v3 wasm: ABI ${ex.lec_gate_v3_abi_version!()} != ${GATE_V3_ABI_VERSION}`,
      );
    }
    return new ShieldedV3Verifier(ex as GateV3WasmExports);
  }

  /** Expected public-input count for a gate-v3 circuit slot (`0 → 10`, `1 → 6`). */
  inputCount(slot: 0 | 1): number {
    return this.exports.lec_gate_v3_input_count(slot);
  }

  /** Raw `verify_lecs3(len)` on the exact 420 B bundle (parse + v3 policy + pairing). */
  verifyLecs3Raw(raw: Uint8Array): ShieldedV3GateResult {
    if (raw.length === 0 || raw.length > LECS3_MAX_BUNDLE_BYTES) {
      return { ok: false, code: GATE_ERROR_CODES.BadArgument, tag: 'BadArgument' };
    }
    this.wasmVerifyCalls += 1;
    const ptr = this.exports.lec_gate_v3_alloc(raw.length) >>> 0;
    if (ptr === 0) return { ok: false, code: GATE_ERROR_CODES.BadArgument, tag: 'BadArgument' };
    new Uint8Array(this.exports.memory.buffer, ptr, raw.length).set(raw);
    const code = this.exports.verify_lecs3(raw.length);
    return { ok: code === 0, code, tag: gateV3ErrorTag(code) };
  }

  /**
   * Raw `verify_lecm3(len)` on the exact 388 B faucet mint bundle, after writing the
   * 32-byte `genesis_hash` through `lec_gate_v3_aux_alloc(32)` (no aux ⇒ `-14`).
   */
  verifyLecm3Raw(raw: Uint8Array, genesisHash: Uint8Array): ShieldedV3GateResult {
    if (raw.length === 0 || raw.length > LECM3_MAX_BUNDLE_BYTES) {
      return { ok: false, code: GATE_ERROR_CODES.BadArgument, tag: 'BadArgument' };
    }
    if (genesisHash.length !== 32) {
      return { ok: false, code: GATE_ERROR_CODES.BadArgument, tag: 'BadArgument' };
    }
    this.wasmVerifyCalls += 1;
    const aux = this.exports.lec_gate_v3_aux_alloc(32) >>> 0;
    if (aux === 0) return { ok: false, code: GATE_ERROR_CODES.BadArgument, tag: 'BadArgument' };
    new Uint8Array(this.exports.memory.buffer, aux, 32).set(genesisHash);
    const ptr = this.exports.lec_gate_v3_alloc(raw.length) >>> 0;
    if (ptr === 0) return { ok: false, code: GATE_ERROR_CODES.BadArgument, tag: 'BadArgument' };
    new Uint8Array(this.exports.memory.buffer, ptr, raw.length).set(raw);
    const code = this.exports.verify_lecm3(raw.length);
    return { ok: code === 0, code, tag: gateV3ErrorTag(code) };
  }

  /** Verify a parsed `LECS3` bundle through the wasm gate (parse + policy + pairing). */
  verifyLecs3(parsed: ParsedLecs3): ShieldedV3GateResult {
    return this.verifyLecs3Raw(parsed.raw);
  }

  /** Verify a parsed `LECM3` bundle through the wasm gate against the chain genesis hash. */
  verifyLecm3(parsed: ParsedLecm3, genesisHash: Uint8Array): ShieldedV3GateResult {
    return this.verifyLecm3Raw(parsed.raw, genesisHash);
  }

  /**
   * Raw `verify_mint_note(len)` on an embedded 264 B `LECMA1` mint bundle (canonical
   * parse + 7-point Groth16 check against the embedded pinned `vk_mint_v3`). The
   * `ext_mint(...)` binding and asset/supply policy are enforced by the caller.
   */
  verifyMintNoteRaw(raw: Uint8Array): ShieldedV3GateResult {
    if (raw.length === 0 || raw.length > LECMA1_EMBEDDED_MINT_BYTES) {
      return { ok: false, code: GATE_ERROR_CODES.BadArgument, tag: 'BadArgument' };
    }
    this.wasmVerifyCalls += 1;
    const ptr = this.exports.lec_gate_v3_alloc(raw.length) >>> 0;
    if (ptr === 0) return { ok: false, code: GATE_ERROR_CODES.BadArgument, tag: 'BadArgument' };
    new Uint8Array(this.exports.memory.buffer, ptr, raw.length).set(raw);
    const code = this.exports.verify_mint_note(raw.length);
    return { ok: code === 0, code, tag: gateV3ErrorTag(code) };
  }

  /** Verify a parsed embedded mint bundle through the wasm gate (`verify_mint_note`). */
  verifyMintNote(parsed: ParsedMintNote): ShieldedV3GateResult {
    return this.verifyMintNoteRaw(parsed.raw);
  }
}

/** Map a gate-v3 failure to the canonical fail-closed `LecError`. */
export function shieldedV3GateError(result: ShieldedV3GateResult): LecError {
  if (result.code === GATE_ERROR_CODES.NotInitialized || result.code === GATE_ERROR_CODES.BadArgument) {
    return new LecError('E-1114', `VERIFIER_UNAVAILABLE: gate-v3 error ${result.tag}`);
  }
  if (
    result.code === GATE_ERROR_CODES.TooManyPublicInputs ||
    result.code === GATE_ERROR_CODES.PublicInputCountMismatch ||
    result.code === GATE_ERROR_CODES.PvkHashMismatch
  ) {
    return new LecError('E-1109', `MASP_V3_GATE: ${result.tag} (code ${result.code})`);
  }
  if (result.code === GATE_V3_POLICY_ERROR_CODES.AssetIdInvalid) {
    return new LecError('E-1121', `ASSET_ID_INVALID: gate-v3 rejected (${result.tag})`);
  }
  return new LecError('E-1103', `PROOF_INVALID: gate-v3 rejected the MASP v3 item (${result.tag}, code ${result.code})`);
}

// ───────────────────────────── static params ─────────────────────────────

/** Stable `GET /v1/shielded/v3/params` payload (pins from Phase 14B `manifest_v3.json`). */
export function shieldedV3ParamsStatic() {
  return {
    masp_v3_enabled: true as const,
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
      mint: SHIELDED_V3_MINT_DOMAIN_ID,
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
      lecma1_magic: LECMA1_MAGIC,
    },
    v3_media: {
      lecs3: LECS3_MEDIA_TYPE,
      lecm3: LECM3_MEDIA_TYPE,
      lecm3_alias: LECM3_MEDIA_TYPE_ALIAS,
      lecma1: LECMA1_MEDIA_TYPE,
    },
    v3_caps: {
      lecs3: LECS3_MAX_BUNDLE_BYTES,
      lecm3: LECM3_MAX_BUNDLE_BYTES,
      lecma1: LECMA1_MAX_BYTES,
      icon: MAX_ICON_BYTES,
      max_masp_proofs_per_block: MAX_MASP_PROOFS_PER_BLOCK,
    },
    fee_burn_lem: FEE_BURN_LEM.toString(),
    shielded_faucet_drip_lem: SHIELDED_FAUCET_DRIP_LEM.toString(),
    max_masp_assets: MAX_MASP_ASSETS,
    ext_transfer_null_hash: EXT_TRANSFER_NULL_HEX,
    /** ABI 2 gate-v3 wasm exposes `verify_mint_note` (embedded 264 B `MintNoteCircuit` bundle). */
    lecma1_mint_bundle_verifier: true,
    poseidon_tags: {
      cm_v3: POSEIDON_TAG_CM_V3,
      asset_v3: POSEIDON_TAG_ASSET_V3,
      lp_v3: POSEIDON_TAG_LP_V3,
      pos_v3: POSEIDON_TAG_POS_V3,
    },
    txid_domains: {
      lecs3: LECS3_TXID_DOMAIN,
      lecm3: LECM3_TXID_DOMAIN,
      lecma1: LECMA1_TXID_DOMAIN,
    },
  };
}
