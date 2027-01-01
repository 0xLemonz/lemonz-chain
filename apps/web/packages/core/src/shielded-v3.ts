/**
 * Phase 14D — **MASP v3 (Shielded-Only) pure client codec & hash bindings**.
 *
 * Mirrors `apps/cloud/src/shielded-v3.ts`, `crates/lec-groth16-shielded/src/v3/witness.rs`
 * and the Phase 14B `prover-wasm` exports bit-for-bit (verified against the golden
 * fixtures `lecw3_k2_transfer_lec.hex`, `lecw3f_k2_fee_burn.hex`, `lemw3_faucet.hex`
 * and `apps/cloud/tests/fixtures/masp-v3/meta.json`):
 *
 *  - `LECW3`  (2,795 B) — v3 action witness (TRANSFER / BURN) → `prove_lecs3` → 420 B `LECS3`
 *  - `LECW3F` (2,859 B) — fee-burn witness (`LECMA1 CREATE_ASSET`, 5 LEC) → `prove_lecs3`
 *  - `LEMW3`  (368 B)   — faucet voucher mint witness → `prove_lecm3` → 388 B `LECM3`
 *  - `LECMA1` envelope (CREATE_ASSET / RENOUNCE_MINT / TRANSFER_OWNER)
 *
 * No secrets ever leave this module: callers wipe witness bytes after proving.
 */
import { sha256Sync, toHexLower, utf8Encode, concatBytes, writeU64LE, readU64LE, readU32LE } from './asset-tokens';
import { poseidonHashDomain, frToLe32, leHexToFrCanonical } from './poseidon1-bn254';

// ───────────────────────────── constants / pins ─────────────────────────────

export const SHIELDED_V3_CHAIN_ID = 0x54;
export const SHIELDED_V3_DOMAIN_ID = SHIELDED_V3_CHAIN_ID * 0x10000 + 3; // 5,505,027
export const SHIELDED_V3_MINT_DOMAIN_ID = SHIELDED_V3_CHAIN_ID * 0x10000 + 4; // 5,505,028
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

export const LECW3_MAGIC = 'LECW3';
export const LECW3F_MAGIC = 'LECW3F';
export const LEMW3_MAGIC = 'LEMW3';
export const LECW3_HEADER_BYTES = 65;
export const LECW3_ACTION_BYTES = 1365;
export const LECW3_K2_BYTES = LECW3_HEADER_BYTES + 2 * LECW3_ACTION_BYTES; // 2,795
export const LECW3F_HEADER_BYTES = 129;
export const LECW3F_K2_BYTES = LECW3F_HEADER_BYTES + 2 * LECW3_ACTION_BYTES; // 2,859
export const LEMW3_BYTES = 368;

/** Atomic private token-create fee burned from a shielded LEC note (5 LEC). */
export const FEE_BURN_LEM = 500_000_000n;
/** Faucet voucher drip (10 LEC) — mirrors `MASP_V3_FAUCET_DRIP_LEM`. */
export const FAUCET_VOUCHER_DRIP_LEM = 1_000_000_000n;
export const LECS3_MAX_SUPPLY_LEM = 21_000_000n * 100_000_000n;
/** `max_supply` cap of the v3 asset registry (mirrors `ASSET_MAX_SUPPLY_BASE`). */
export const ASSET_MAX_SUPPLY_V3 = 9_000_000_000_000_000n;

export const ACTION_KIND_TRANSFER = 0x00;
export const ACTION_KIND_BURN = 0x01;
export const ACTION_KIND_FEE_BURN = 0x02;

export const EXT_DATA_DOMAIN_V3 = 'LEC_EXT_DATA_V3';
export const FEE_BURN_DOMAIN_V3 = 'LEC_MASP_FEE_V3';
export const MINT_DOMAIN_V3 = 'LEC_MINT_V3';
export const FAUCET_VOUCHER_DOMAIN_V3 = 'LEC_FAUCET_VOUCHER_V3';
export const FAUCET_VOUCHER_SIGN_DOMAIN_V3 = 'LEC_FAUCET_VOUCHER_SIGN_V3\0';
export const EXT_DATA_HASH_MASK_V3 = (1n << 253n) - 1n;
export const LEC_CHAIN_ID_DOMAIN_V1 = 'LEC_CHAIN_ID_V1\0';
export const ASSET_META_DOMAIN_V3 = 'LEC_ASSET_META_V1\0';

export const POSEIDON_TAG_CM_V3 = 0x11n;
export const POSEIDON_TAG_ASSET_V3 = 0x12n;
export const POSEIDON_TAG_LP_V3 = 0x13n;
export const POSEIDON_TAG_POS_V3 = 0x14n;

export const LECMA1_VERSION = 1;
export const LECMA1_OP_CREATE_ASSET = 1;
export const LECMA1_OP_MINT = 2;
export const LECMA1_OP_RENOUNCE_MINT = 3;
export const LECMA1_OP_TRANSFER_OWNER = 4;
export const LECMA1_HEADER_BYTES = 58;
export const LECMA1_SIG_BYTES = 64;
export const LECMA1_TRAILER_BYTES = 4;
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
export const LECMA1_TXID_DOMAIN = 'LEC_MASP_TXID_V1\0';

export class ShieldedV3Error extends Error {
  constructor(
    readonly code: string,
    message: string,
  ) {
    super(`${code}: ${message}`);
    this.name = 'ShieldedV3Error';
  }
}

const utf8 = new TextEncoder();

function ascii(text: string): Uint8Array {
  return utf8Encode(text);
}

function fromHex(hex: string): Uint8Array {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return out;
}

function sha256(data: Uint8Array): Uint8Array {
  return sha256Sync(data);
}

function leBytesToBigInt(bytes: Uint8Array): bigint {
  let v = 0n;
  for (let i = bytes.length - 1; i >= 0; i--) v = (v << 8n) | BigInt(bytes[i]!);
  return v;
}

function writeU32LE(out: Uint8Array, off: number, v: number): void {
  if (!Number.isInteger(v) || v < 0 || v > 0xffffffff) throw new ShieldedV3Error('E-1103', 'u32 out of range');
  out[off] = v & 0xff;
  out[off + 1] = (v >>> 8) & 0xff;
  out[off + 2] = (v >>> 16) & 0xff;
  out[off + 3] = (v >>> 24) & 0xff;
}

function writeU16LE(out: Uint8Array, off: number, v: number): void {
  out[off] = v & 0xff;
  out[off + 1] = (v >>> 8) & 0xff;
}


// ───────────────────────────── canonical hash bindings ─────────────────────────────

/** `*_fr = int_le(x) & (2^253 − 1)` (canonical `< 2^253 < q`). */
export function mask253Fr(bytes: Uint8Array): bigint {
  if (bytes.length !== 32) throw new ShieldedV3Error('E-1103', 'mask253Fr expects 32 B');
  const masked = bytes.slice();
  masked[31] = masked[31]! & 0x1f;
  return leBytesToBigInt(masked);
}

/** `cm3 = Poseidon1(0x11, [asset_tag, value, owner_pk, rho, rcm])`. */
export function hashCm3(
  assetTag: bigint,
  value: bigint,
  ownerPk: bigint,
  rho: bigint,
  rcm: bigint,
): bigint {
  return poseidonHashDomain(POSEIDON_TAG_CM_V3, [assetTag, value, ownerPk, rho, rcm]);
}

/** `chain_id_hash = SHA-256("LEC_CHAIN_ID_V1\0" || chain_id)[0..8]`. */
export function chainIdHashOfV3(chainId: string): Uint8Array {
  return sha256(ascii(`${LEC_CHAIN_ID_DOMAIN_V1}${chainId}`)).slice(0, 8);
}

/** `metadata_hash = SHA-256("LEC_ASSET_META_V1\0" ‖ name ‖ 0 ‖ description ‖ 0 ‖ icon_sha256 ‖ icon_mime)`. */
export function computeAssetMetadataHashV3(p: {
  name: string;
  description: string;
  iconSha256Hex: string | null;
  iconMimeCode: number;
}): Uint8Array {
  const iconSha = p.iconSha256Hex ? fromHex(p.iconSha256Hex) : new Uint8Array(32);
  return sha256(
    concatBytes([
      ascii(ASSET_META_DOMAIN_V3),
      utf8.encode(p.name),
      Uint8Array.of(0),
      utf8.encode(p.description),
      Uint8Array.of(0),
      iconSha,
      Uint8Array.of(p.iconMimeCode & 0xff),
    ]),
  );
}

/** `asset_tag_fr = Poseidon1(0x12, [mask253(creator_ot_pk), mask253(creation_salt), mask253(metadata_hash)])`. */
export function deriveAssetTagV3(
  creatorOtPk: Uint8Array,
  creationSalt: Uint8Array,
  metadataHash: Uint8Array,
): bigint {
  return poseidonHashDomain(POSEIDON_TAG_ASSET_V3, [
    mask253Fr(creatorOtPk),
    mask253Fr(creationSalt),
    mask253Fr(metadataHash),
  ]);
}

/** `asset_id = LE32(asset_tag_fr)` (also the note's `asset_id_hex`). */
export function assetIdFromTag(tag: bigint): Uint8Array {
  return frToLe32(tag);
}

/** `ext_data_hash_v3` preimage: `"LEC_EXT_DATA_V3" ‖ 1 ‖ 0x54 ‖ kind ‖ asset_id[32] ‖ u64 pool_out ‖ u64 fee ‖ u64 deadline`. */
export function extDataPreimageV3(args: {
  actionKind: number;
  assetId: Uint8Array;
  poolOut: bigint;
  feeLem?: bigint;
  deadlineHeight: bigint;
}): Uint8Array {
  if (args.assetId.length !== 32) throw new ShieldedV3Error('E-1103', 'asset_id must be 32 B');
  const fee = args.feeLem ?? 0n;
  for (const v of [args.poolOut, fee, args.deadlineHeight]) {
    if (v < 0n || v > 0xffffffffffffffffn) throw new ShieldedV3Error('E-1103', 'u64 out of range');
  }
  const out = new Uint8Array(15 + 3 + 32 + 8 + 8 + 8); // 74
  out.set(ascii(EXT_DATA_DOMAIN_V3), 0);
  out[15] = 0x01;
  out[16] = SHIELDED_V3_CHAIN_ID;
  out[17] = args.actionKind & 0xff;
  out.set(args.assetId, 18);
  out.set(u64le(args.poolOut), 50);
  out.set(u64le(fee), 58);
  out.set(u64le(args.deadlineHeight), 66);
  return out;
}

function u64le(v: bigint): Uint8Array {
  const out = new Uint8Array(8);
  writeU64LE(out, 0, v);
  return out;
}

export function computeExtDataHashV3(args: {
  actionKind: number;
  assetId: Uint8Array;
  poolOut: bigint;
  feeLem?: bigint;
  deadlineHeight: bigint;
}): bigint {
  return leBytesToBigInt(sha256(extDataPreimageV3(args))) & EXT_DATA_HASH_MASK_V3;
}

/** TRANSFER null ext hash — `a2ea8d74…4714` (must match `LEC_EXT_DATA_V3` golden). */
export function extHashTransferNullV3(): bigint {
  return computeExtDataHashV3({
    actionKind: ACTION_KIND_TRANSFER,
    assetId: new Uint8Array(32),
    poolOut: 0n,
    deadlineHeight: 0n,
  });
}

/** `feeExt(create_digest, asset_id, icon_sha256) = SHA-256("LEC_MASP_FEE_V3" ‖ …) & (2^253−1)`. */
export function computeFeeExtV3(createDigest: Uint8Array, assetId: Uint8Array, iconSha256: Uint8Array): bigint {
  if (createDigest.length !== 32 || assetId.length !== 32 || iconSha256.length !== 32) {
    throw new ShieldedV3Error('E-1103', 'feeExt inputs must be 32 B');
  }
  return leBytesToBigInt(sha256(concatBytes([ascii(FEE_BURN_DOMAIN_V3), createDigest, assetId, iconSha256]))) & EXT_DATA_HASH_MASK_V3;
}

/** `ext_mint = SHA-256("LEC_MINT_V3" ‖ 1 ‖ 0x54 ‖ 0x54 ‖ genesis ‖ auth_digest ‖ asset_id ‖ u64 pool_in) & mask`. */
export function computeMintExtV3(
  genesisHash: Uint8Array,
  authDigest: Uint8Array,
  assetId: Uint8Array,
  poolIn: bigint,
): bigint {
  if (genesisHash.length !== 32 || authDigest.length !== 32 || assetId.length !== 32) {
    throw new ShieldedV3Error('E-1103', 'ext_mint inputs must be 32 B');
  }
  const pre = concatBytes([
    ascii(MINT_DOMAIN_V3),
    Uint8Array.of(0x01, SHIELDED_V3_CHAIN_ID, SHIELDED_V3_CHAIN_ID),
    genesisHash,
    authDigest,
    assetId,
    u64le(poolIn),
  ]);
  return leBytesToBigInt(sha256(pre)) & EXT_DATA_HASH_MASK_V3;
}

/** 80-byte faucet voucher digest preimage. */
export function computeVoucherDigestV3(
  genesisHash: Uint8Array,
  nonce: bigint,
  valueLem: bigint,
  expiryHeight: bigint,
): Uint8Array {
  if (genesisHash.length !== 32) throw new ShieldedV3Error('E-1103', 'genesis hash must be 32 B');
  return sha256(
    concatBytes([
      ascii(FAUCET_VOUCHER_DOMAIN_V3),
      Uint8Array.of(0x01, SHIELDED_V3_CHAIN_ID, SHIELDED_V3_CHAIN_ID),
      genesisHash,
      u64le(nonce),
      u64le(valueLem),
      u64le(expiryHeight),
    ]),
  );
}

// ───────────────────────────── LECMA1 (private token factory) ─────────────────────────────

export interface Lecma1CreateFields {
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
}

/** `create_digest = SHA-256("LEC_MASP_CREATE_V3\0" ‖ chain_id_hash ‖ genesis ‖ net ‖ expiry ‖ nonce ‖ creator ‖ salt ‖ dec/flags ‖ init/max ‖ icon_mime ‖ icon_sha ‖ name ‖ symbol ‖ desc)`. */
export function lecma1CreateDigest(a: Lecma1CreateFields): Uint8Array {
  return sha256(
    concatBytes([
      ascii(LECMA1_OP_DOMAIN[LECMA1_OP_CREATE_ASSET]!),
      a.chainIdHash,
      a.genesisHash,
      Uint8Array.of(a.networkId & 0xff),
      u64le(a.expiryHeight),
      u64le(a.nonce),
      a.creatorOtPk,
      a.creationSalt,
      Uint8Array.of(a.decimals & 0xff, a.flags & 0xff),
      u64le(a.initialSupply),
      u64le(a.maxSupply),
      Uint8Array.of(a.iconMime & 0xff),
      a.iconSha256,
      Uint8Array.of(a.nameBytes.length & 0xff),
      a.nameBytes,
      Uint8Array.of(a.symbolBytes.length & 0xff),
      a.symbolBytes,
      Uint8Array.of(a.descriptionBytes.length & 0xff, (a.descriptionBytes.length >>> 8) & 0xff),
      a.descriptionBytes,
    ]),
  );
}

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
    u64le(args.nonce),
    Uint8Array.of(args.nameBytes.length & 0xff),
    args.nameBytes,
    Uint8Array.of(args.symbolBytes.length & 0xff),
    args.symbolBytes,
    Uint8Array.of(args.decimals & 0xff, args.flags & 0xff),
    u64le(args.initialSupply),
    u64le(args.maxSupply),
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
    if (!args.mintBundle) throw new ShieldedV3Error('E-1103', 'has_mint requires a mint bundle');
    const mLen = new Uint8Array(4);
    writeU32LE(mLen, 0, args.mintBundle.length);
    parts.push(mLen, args.mintBundle);
  }
  return concatBytes(parts);
}

/** `LECMA1` op body for `RENOUNCE_MINT` (op 3) or `TRANSFER_OWNER` (op 4). */
export function encodeLecma1SimpleBody(op: number, args: { assetId: Uint8Array; newOwnerPk?: Uint8Array }): Uint8Array {
  if (op === LECMA1_OP_RENOUNCE_MINT) {
    if (args.assetId.length !== 32) throw new ShieldedV3Error('E-1103', 'asset_id must be 32 B');
    return args.assetId.slice();
  }
  if (op === LECMA1_OP_TRANSFER_OWNER) {
    if (args.assetId.length !== 32 || !args.newOwnerPk || args.newOwnerPk.length !== 32) {
      throw new ShieldedV3Error('E-1103', 'transfer owner body needs asset_id and new_owner_pk (32 B)');
    }
    return concatBytes([args.assetId, args.newOwnerPk]);
  }
  throw new ShieldedV3Error('E-1103', `LECMA1 op ${op} has no simple body encoder`);
}

/** Encode a `LECMA1` envelope: 58 B header + op body + 64 B Ed25519 signature + u32 total_len. */
export function encodeLecma1Envelope(args: {
  op: number;
  chainIdHash: Uint8Array;
  genesisHash: Uint8Array;
  networkId: number;
  expiryHeight: bigint;
  body: Uint8Array;
  signature: Uint8Array;
}): Uint8Array {
  if (!LECMA1_OP_DOMAIN[args.op]) throw new ShieldedV3Error('E-1103', `unsupported LECMA1 op ${args.op}`);
  if (args.chainIdHash.length !== 8) throw new ShieldedV3Error('E-1103', 'chain_id_hash must be 8 B');
  if (args.genesisHash.length !== 32) throw new ShieldedV3Error('E-1103', 'genesis_hash must be 32 B');
  if (args.signature.length !== 64) throw new ShieldedV3Error('E-1103', 'signature must be 64 B');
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

/** `signing_digest = SHA-256(op_domain ‖ canonical_bytes)` (everything before the signature). */
export function lecma1SigningDigest(op: number, canonicalBytes: Uint8Array): Uint8Array {
  const domain = LECMA1_OP_DOMAIN[op];
  if (!domain) throw new ShieldedV3Error('E-1103', `unknown LECMA1 op ${op}`);
  return sha256(concatBytes([ascii(domain), canonicalBytes]));
}

// ───────────────────────────── embedded mint bundle (264 B) + LECMA1 MINT ─────────────────────────────

/**
 * `mint_body_digest = SHA-256("LEC_MASP_MINT_BODY_V3\0" ‖ chain_id_hash[8] ‖
 * genesis_hash[32] ‖ network_id ‖ u64le(expiry) ‖ asset_id[32] ‖ u64le(amount))` — the
 * `auth_digest` mixed into `ext_mint` for a `LECMA1 MINT` (op 2) bundle.
 * Bit-for-bit identical to `lecma1MintBodyDigest` in `apps/cloud/src/shielded-v3.ts`.
 */
export function lecma1MintBodyDigest(args: {
  chainIdHash: Uint8Array;
  genesisHash: Uint8Array;
  networkId: number;
  expiryHeight: bigint;
  assetId: Uint8Array;
  amount: bigint;
}): Uint8Array {
  if (args.chainIdHash.length !== 8) throw new ShieldedV3Error('E-1103', 'chain_id_hash must be 8 B');
  if (args.genesisHash.length !== 32) throw new ShieldedV3Error('E-1103', 'genesis_hash must be 32 B');
  if (args.assetId.length !== 32) throw new ShieldedV3Error('E-1103', 'asset_id must be 32 B');
  return sha256(
    concatBytes([
      ascii('LEC_MASP_MINT_BODY_V3\0'),
      args.chainIdHash,
      args.genesisHash,
      Uint8Array.of(args.networkId & 0xff),
      u64le(args.expiryHeight),
      args.assetId,
      u64le(args.amount),
    ]),
  );
}

/** Encode a `LECMA1 MINT` (op 2) op body: `asset_id[32] | amount u64le | mint_len u32le (= 264) | mint_bundle[264]`. */
export function encodeLecma1MintBody(args: {
  assetId: Uint8Array;
  amount: bigint;
  mintBundle: Uint8Array;
}): Uint8Array {
  if (args.assetId.length !== 32) throw new ShieldedV3Error('E-1103', 'asset_id must be 32 B');
  if (args.mintBundle.length !== LECMA1_EMBEDDED_MINT_BYTES) {
    throw new ShieldedV3Error(
      'E-1103',
      `mint_bundle must be ${LECMA1_EMBEDDED_MINT_BYTES} B, got ${args.mintBundle.length} B`,
    );
  }
  const len = new Uint8Array(4);
  writeU32LE(len, 0, args.mintBundle.length);
  return concatBytes([args.assetId, u64le(args.amount), len, args.mintBundle]);
}

/**
 * Encode a canonical 264-byte embedded `MintNoteCircuit` bundle inside `LECMA1`:
 * `pool_in u64le(8) | proof(128) | cm_out_0[32] | cm_out_1[32] | asset_id[32] |
 * ext_data_hash[32]`. Bit-for-bit identical to `encodeMintNoteBundle` in
 * `apps/cloud/src/shielded-v3.ts`.
 */
export function encodeMintNoteBundle(args: {
  poolIn: bigint;
  proof: Uint8Array;
  cmOut: readonly [Uint8Array, Uint8Array];
  assetId: Uint8Array;
  extDataHash: bigint | Uint8Array;
}): Uint8Array {
  if (args.proof.length !== 128) throw new ShieldedV3Error('E-1103', 'proof must be 128 B');
  if (args.cmOut[0].length !== 32 || args.cmOut[1].length !== 32) {
    throw new ShieldedV3Error('E-1103', 'cm_out must be 32 B');
  }
  if (args.assetId.length !== 32) throw new ShieldedV3Error('E-1103', 'asset_id must be 32 B');
  if (args.poolIn <= 0n || args.poolIn > 0xffffffffffffffffn) {
    throw new ShieldedV3Error('E-1103', 'pool_in must be a positive u64');
  }
  const ext = typeof args.extDataHash === 'bigint' ? frToLe32(args.extDataHash) : args.extDataHash.slice();
  if (ext.length !== 32) throw new ShieldedV3Error('E-1103', 'ext_data_hash must be 32 B');
  const out = new Uint8Array(LECMA1_EMBEDDED_MINT_BYTES);
  writeU64LE(out, 0, args.poolIn);
  out.set(args.proof, 8);
  out.set(args.cmOut[0], 136);
  out.set(args.cmOut[1], 168);
  out.set(args.assetId, 200);
  out.set(ext, 232);
  return out;
}

export interface ParsedMintNoteHead {
  poolIn: bigint;
  proof: Uint8Array;
  cmOut: [Uint8Array, Uint8Array];
  assetId: Uint8Array;
  extDataHash: Uint8Array;
}

/** Strict header parse of a 264-byte embedded mint bundle (mirrors `parseMintNoteBundle`). */
export function parseMintNoteHead(bytes: Uint8Array): ParsedMintNoteHead {
  if (!(bytes instanceof Uint8Array) || bytes.length !== LECMA1_EMBEDDED_MINT_BYTES) {
    throw new ShieldedV3Error(
      'E-1103',
      `embedded mint bundle must be exactly ${LECMA1_EMBEDDED_MINT_BYTES} B`,
    );
  }
  const poolIn = readU64LE(bytes, 0);
  if (poolIn <= 0n || poolIn > LECS3_MAX_SUPPLY_LEM) {
    throw new ShieldedV3Error('E-1103', 'embedded mint pool_in out of range');
  }
  const cm0 = bytes.slice(136, 168);
  const cm1 = bytes.slice(168, 200);
  const assetId = bytes.slice(200, 232);
  const extDataHash = bytes.slice(232, 264);
  if ((extDataHash[31]! & 0xe0) !== 0) {
    throw new ShieldedV3Error('E-1103', 'mint ext_data_hash must be < 2^253');
  }
  for (const [label, word] of [['cm_out_0', cm0], ['cm_out_1', cm1], ['asset_id', assetId], ['ext_data_hash', extDataHash]] as const) {
    if (leHexToFrCanonical(toHexLower(word)) === null) {
      throw new ShieldedV3Error('E-1103', `mint ${label} is not a canonical BN254 Fr`);
    }
  }
  return {
    poolIn,
    proof: bytes.slice(8, 136),
    cmOut: [cm0, cm1],
    assetId,
    extDataHash,
  };
}

// ───────────────────────────── LECW3 / LECW3F / LEMW3 witness codecs ─────────────────────────────

export interface ActionWitnessV3Input {
  isDummy: boolean;
  isStatic: boolean;
  isLegacy: boolean;
  anchor: bigint;
  assetIn: bigint;
  valueIn: bigint;
  valueOut: bigint;
  rcmIn: bigint;
  ownerPkIn: bigint;
  nk: bigint;
  rho: bigint;
  merklePath: readonly bigint[];
  merkleIndex: number;
  rcmOut: bigint;
  ownerPkOut: bigint;
  assetOut: bigint;
  d: bigint;
}


function pushActionV3(out: Uint8Array, off: number, a: ActionWitnessV3Input): number {
  let flags = 0;
  if (a.isDummy) flags |= 0x01;
  if (!a.isDummy && a.isStatic) flags |= 0x02;
  if (!a.isDummy && a.isLegacy) flags |= 0x04;
  out[off] = flags;
  off += 1;
  out.set(frToLe32(a.anchor), off);
  off += 32;
  out.set(frToLe32(a.assetIn), off);
  off += 32;
  writeU64LE(out, off, a.valueIn);
  off += 8;
  writeU64LE(out, off, a.valueOut);
  off += 8;
  out.set(frToLe32(a.rcmIn), off);
  off += 32;
  out.set(frToLe32(a.ownerPkIn), off);
  off += 32;
  out.set(frToLe32(a.nk), off);
  off += 32;
  out.set(frToLe32(a.rho), off);
  off += 32;
  if (a.merklePath.length !== 32) throw new ShieldedV3Error('E-1103', 'merkle_path must have 32 nodes');
  for (let level = 0; level < 32; level++) {
    out.set(frToLe32(a.merklePath[level]!), off);
    off += 32;
  }
  writeU32LE(out, off, a.merkleIndex);
  off += 4;
  out.set(frToLe32(a.rcmOut), off);
  off += 32;
  out.set(frToLe32(a.ownerPkOut), off);
  off += 32;
  out.set(frToLe32(a.assetOut), off);
  off += 32;
  out.set(frToLe32(a.d), off);
  off += 32;
  return off;
}

/** Serialize a canonical K = 2 `LECW3` witness (2,795 B) — TRANSFER when `poolOut == 0`. */
export function encodeLecw3K2(args: {
  poolOut: bigint;
  deadlineHeight: bigint;
  assetId: Uint8Array;
  actions: readonly [ActionWitnessV3Input, ActionWitnessV3Input];
}): Uint8Array {
  if (args.assetId.length !== 32) throw new ShieldedV3Error('E-1103', 'asset_id must be 32 B');
  const out = new Uint8Array(LECW3_K2_BYTES);
  for (let i = 0; i < 5; i++) out[i] = LECW3_MAGIC.charCodeAt(i);
  out[5] = 1;
  out[6] = 2;
  out[7] = 0;
  out[8] = 0;
  writeU64LE(out, 9, 0n); // fee_lem = 0 (testnet)
  writeU64LE(out, 17, args.poolOut);
  writeU64LE(out, 25, args.deadlineHeight);
  out.set(args.assetId, 33);
  let off = LECW3_HEADER_BYTES;
  off = pushActionV3(out, off, args.actions[0]);
  off = pushActionV3(out, off, args.actions[1]);
  if (off !== LECW3_K2_BYTES) throw new ShieldedV3Error('E-1103', `LECW3 length drift ${off}`);
  return out;
}

/** Serialize a canonical K = 2 `LECW3F` fee-burn witness (2,859 B) for `LECMA1 CREATE_ASSET`. */
export function encodeLecw3FeeK2(args: {
  deadlineHeight: bigint;
  createDigest: Uint8Array;
  createdAssetId: Uint8Array;
  iconSha256: Uint8Array;
  actions: readonly [ActionWitnessV3Input, ActionWitnessV3Input];
}): Uint8Array {
  if (args.createDigest.length !== 32 || args.createdAssetId.length !== 32 || args.iconSha256.length !== 32) {
    throw new ShieldedV3Error('E-1103', 'LECW3F context fields must be 32 B');
  }
  const out = new Uint8Array(LECW3F_K2_BYTES);
  for (let i = 0; i < 6; i++) out[i] = LECW3F_MAGIC.charCodeAt(i);
  out[6] = 1;
  out[7] = 2;
  out[8] = 0;
  writeU64LE(out, 9, 0n); // fee_lem
  writeU64LE(out, 17, FEE_BURN_LEM); // pool_out = 5 LEC
  writeU64LE(out, 25, args.deadlineHeight);
  out.set(args.createDigest, 33);
  out.set(args.createdAssetId, 65);
  out.set(args.iconSha256, 97);
  let off = LECW3F_HEADER_BYTES;
  off = pushActionV3(out, off, args.actions[0]);
  off = pushActionV3(out, off, args.actions[1]);
  if (off !== LECW3F_K2_BYTES) throw new ShieldedV3Error('E-1103', `LECW3F length drift ${off}`);
  return out;
}

export interface MintOutputWitnessInput {
  value: bigint;
  ownerPk: bigint;
  rcm: bigint;
}

/** Serialize a canonical `LEMW3` faucet-voucher mint witness (368 B). */
export function encodeLemw3(args: {
  poolIn: bigint;
  assetId: Uint8Array;
  genesisHash: Uint8Array;
  authDigest: Uint8Array;
  nonce: bigint;
  expiryHeight: bigint;
  faucetPk: Uint8Array;
  voucherSig: Uint8Array;
  outputs: readonly [MintOutputWitnessInput, MintOutputWitnessInput];
}): Uint8Array {
  if (args.assetId.length !== 32 || args.genesisHash.length !== 32 || args.authDigest.length !== 32) {
    throw new ShieldedV3Error('E-1103', 'LEMW3 32-byte fields invalid');
  }
  if (args.faucetPk.length !== 32 || args.voucherSig.length !== 64) {
    throw new ShieldedV3Error('E-1103', 'LEMW3 faucet pk / voucher sig length invalid');
  }
  const out = new Uint8Array(LEMW3_BYTES);
  for (let i = 0; i < 5; i++) out[i] = LEMW3_MAGIC.charCodeAt(i);
  out[5] = 1;
  out[6] = 2;
  out[7] = 0;
  writeU64LE(out, 8, args.poolIn);
  out.set(args.assetId, 16);
  out.set(args.genesisHash, 48);
  out.set(args.authDigest, 80);
  writeU64LE(out, 112, args.nonce);
  writeU64LE(out, 120, args.expiryHeight);
  out.set(args.faucetPk, 128);
  out.set(args.voucherSig, 160);
  let off = 224;
  for (const o of args.outputs) {
    writeU64LE(out, off, o.value);
    off += 8;
    out.set(frToLe32(o.ownerPk), off);
    off += 32;
    out.set(frToLe32(o.rcm), off);
    off += 32;
  }
  if (off !== LEMW3_BYTES) throw new ShieldedV3Error('E-1103', `LEMW3 length drift ${off}`);
  return out;
}

// ───────────────────────────── small parsers (UI display only) ─────────────────────────────

export interface ParsedLecm3Head {
  poolIn: bigint;
  cmOut: [Uint8Array, Uint8Array];
  assetId: Uint8Array;
  extDataHash: Uint8Array;
  nonce: bigint;
  expiryHeight: bigint;
  faucetPk: Uint8Array;
  voucherSig: Uint8Array;
  totalLen: number;
}

/** Cheap header read of a 388 B `LECM3` bundle (for status display / tests). */
export function parseLecm3Head(bytes: Uint8Array): ParsedLecm3Head {
  if (
    !(bytes instanceof Uint8Array) ||
    bytes.length !== LECM3_BYTES ||
    toHexLower(bytes.subarray(0, 5)) !== toHexLower(ascii(LECM3_MAGIC))
  ) {
    throw new ShieldedV3Error('E-1103', 'LECM3 bundle must be exactly 388 B with LECM3 magic');
  }
  return {
    poolIn: readU64LE(bytes, 8),
    cmOut: [bytes.slice(144, 176), bytes.slice(176, 208)],
    assetId: bytes.slice(208, 240),
    extDataHash: bytes.slice(240, 272),
    nonce: readU64LE(bytes, 272),
    expiryHeight: readU64LE(bytes, 280),
    faucetPk: bytes.slice(288, 320),
    voucherSig: bytes.slice(320, 384),
    totalLen: readU32LE(bytes, 384),
  };
}

export interface ParsedLecs3Head {
  feeLem: bigint;
  poolOut: bigint;
  deadlineHeight: bigint;
  assetId: Uint8Array;
  extDataHash: Uint8Array;
  nullifiers: Uint8Array[];
  outputCms: [Uint8Array, Uint8Array];
  totalLen: number;
}

/** Cheap header read of a 420 B `LECS3` bundle (public inputs only). */
export function parseLecs3Head(bytes: Uint8Array): ParsedLecs3Head {
  if (
    !(bytes instanceof Uint8Array) ||
    bytes.length !== LECS3_K2_BYTES ||
    toHexLower(bytes.subarray(0, 5)) !== toHexLower(ascii(LECS3_MAGIC))
  ) {
    throw new ShieldedV3Error('E-1103', 'LECS3 bundle must be exactly 420 B with LECS3 magic');
  }
  const nullifiers: Uint8Array[] = [];
  for (let i = 0; i < 2; i++) {
    const off = 144 + i * 96;
    const nf = bytes.slice(off + 32, off + 64);
    let zero = true;
    for (const b of nf) if (b !== 0) zero = false;
    if (!zero) nullifiers.push(nf);
  }
  return {
    feeLem: readU64LE(bytes, 8),
    poolOut: readU64LE(bytes, 368),
    deadlineHeight: readU64LE(bytes, 376),
    assetId: bytes.slice(336, 368),
    extDataHash: bytes.slice(384, 416),
    nullifiers,
    outputCms: [bytes.slice(144 + 64, 144 + 96), bytes.slice(240 + 64, 240 + 96)],
    totalLen: readU32LE(bytes, 416),
  };
}

/** True iff `hex` is a canonical 64-hex little-endian BN254 Fr. */
export function isCanonicalFrHexV3(hex: string): boolean {
  return leHexToFrCanonical(hex) !== null;
}
