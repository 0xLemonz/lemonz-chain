/**
 * Phase 14D — **MASP v3 witness builders** for the Shielded-Only wallet.
 *
 * Produces the canonical byte-exact witnesses that the Phase 14B prover wasm
 * `prove_lecs3` / `prove_lecm3` consume:
 *
 *  - `LECW3`  (2,795 B) private transfer (TRANSFER, `pool_out = 0`) — hides sender,
 *             receiver, amount AND asset type; spends either a v3 `cm3` note or a
 *             legacy v1/v2 LEC note via the circuit's `is_legacy` branch;
 *  - `LECW3F` (2,859 B) 5 LEC fee-burn for `LECMA1 CREATE_ASSET`;
 *  - `LEMW3`  (368 B)   faucet voucher mint (`POST /v1/faucet/voucher` → `LECM3`) or
 *                       generic private-token mint (`LECMA1 MINT` / `CREATE has_mint`
 *                       → 264 B embedded `MintNoteCircuit` bundle via `prove_mint_note`).
 *
 * Every builder fails closed: confirmed note + canonical leaf list + rebuilt
 * depth-32 root must match the chain `note_root` before any proof is attempted.
 */
import type { OneTimeAddressRecord, ShieldedNoteRecord } from '@lec/core';
import {
  FEE_BURN_LEM,
  ShieldedV3Error,
  deriveAssetTagV3,
  encodeLecw3FeeK2,
  encodeLecw3K2,
  encodeLemw3,
  hashCm3,
  computeAssetMetadataHashV3,
  computeVoucherDigestV3,
  chainIdHashOfV3,
  lecma1CreateDigest,
  encodeLecma1CreateBody,
  encodeLecma1Envelope,
  lecma1SigningDigest,
  encodeLecma1SimpleBody,
  encodeLecma1MintBody,
  lecma1MintBodyDigest,
  computeMintExtV3,
  diversifierToFrHex,
  LECMA1_OP_CREATE_ASSET,
  LECMA1_OP_MINT,
  LECMA1_OP_RENOUNCE_MINT,
  LECMA1_OP_TRANSFER_OWNER,
  assetIdFromTag,
  type ActionWitnessV3Input,
} from '@lec/core';
import {
  NCT_DEPTH,
  buildMerklePath,
  emptyRootsBn254,
  frToLe32,
  frToLeHex,
  hashCm,
  hashNf,
  leHexToFrCanonical,
} from './shielded-poseidon';
import { randomFrHex } from './shielded-keys';

export class ShieldedV3WitnessError extends Error {
  constructor(
    readonly code: string,
    message: string,
  ) {
    super(`${code}: ${message}`);
    this.name = 'ShieldedV3WitnessError';
  }
}

const ZERO_HEX = frToLeHex(0n);
const ZERO_BYTES = new Uint8Array(32);

function frBytes(hex: string, what: string): { bytes: Uint8Array; value: bigint } {
  const value = leHexToFrCanonical(hex);
  if (value === null) throw new ShieldedV3WitnessError('E-1103', `${what} must be a canonical BN254 Fr hex`);
  return { bytes: frToLe32(value), value };
}

function leavesHexToFr(leavesHex: readonly string[]): bigint[] {
  return leavesHex.map((cm, i) => {
    const v = leHexToFrCanonical(cm);
    if (v === null) throw new ShieldedV3WitnessError('E-1103', `leaf[${i}] is not a canonical BN254 Fr hex`);
    return v;
  });
}

/** Asset tag of a stored note: `0n` = native LEC; else the 32-byte LE Fr `asset_id_hex`. */
export function assetTagOfNote(note: Pick<ShieldedNoteRecord, 'asset_id_hex'>): bigint {
  if (!note.asset_id_hex) return 0n;
  const tag = leHexToFrCanonical(note.asset_id_hex);
  if (tag === null) throw new ShieldedV3WitnessError('E-1103', 'note asset_id_hex is not a canonical Fr');
  return tag;
}

/** True when the note was produced by a MASP v3 circuit (cm3 commitment, `note_version === 3`). */
export function isV3Note(note: Pick<ShieldedNoteRecord, 'note_version'>): boolean {
  return note.note_version === 3;
}

interface SpendCore {
  valueIn: bigint;
  assetTag: bigint;
  isLegacy: boolean;
  isStatic: boolean;
  d: bigint;
  ownerPkIn: bigint;
  rho: bigint;
  rcmIn: bigint;
  nk: bigint;
  anchor: bigint;
  path: bigint[];
  leafIndex: number;
  nf: bigint;
  staticOwnerPk: bigint;
}

function prepareSpendV3(args: {
  note: ShieldedNoteRecord;
  nkHex: string;
  staticOwnerPkHex: string;
  otAddresses: readonly OneTimeAddressRecord[];
  leavesHex: readonly string[];
  expectedRootHex: string;
}): SpendCore {
  const { note, nkHex, staticOwnerPkHex, otAddresses, leavesHex, expectedRootHex } = args;
  if (note.status !== 'confirmed' || typeof note.leaf_index !== 'number' || note.leaf_index < 0) {
    throw new ShieldedV3WitnessError('E-1103', 'note must be confirmed with a leaf_index before spending');
  }
  const valueIn = BigInt(note.value_lem);
  if (valueIn <= 0n) throw new ShieldedV3WitnessError('E-1103', 'note value must be > 0');
  const nk = frBytes(nkHex, 'nk').value;
  const staticOwnerPk = frBytes(staticOwnerPkHex, 'owner_pk').value;
  const ownerPkIn = frBytes(note.owner_pk_hex, 'note owner_pk').value;
  const rho = frBytes(note.rho_hex, 'note rho').value;
  const rcmIn = frBytes(note.rcm_hex, 'note rcm').value;
  const noteCm = frBytes(note.cm_hex, 'note cm').value;
  const isLegacy = !isV3Note(note);
  const assetTag = isLegacy ? 0n : assetTagOfNote(note);

  let isStatic: boolean;
  let d = 0n;
  if (ownerPkIn === staticOwnerPk) {
    isStatic = true;
  } else {
    const ot = otAddresses.find((r) => r.owner_pk_hex.toLowerCase() === note.owner_pk_hex.toLowerCase());
    if (!ot) {
      throw new ShieldedV3WitnessError('E-1103', 'note owner_pk is not derived from this wallet');
    }
    isStatic = false;
    d = leHexToFrCanonical(diversifierToFrHex(ot.d_hex))!;
  }

  // Recompute the note commitment from the stored preimage; must match the leaf.
  const recomputed = isLegacy ? hashCm(valueIn, ownerPkIn, rho, rcmIn) : hashCm3(assetTag, valueIn, ownerPkIn, rho, rcmIn);
  if (recomputed !== noteCm) {
    throw new ShieldedV3WitnessError('E-1109', 'note cm does not match its stored preimage');
  }
  if (leavesHex.length === 0) throw new ShieldedV3WitnessError('E-1103', 'no shielded leaves available');
  if (note.leaf_index >= leavesHex.length) {
    throw new ShieldedV3WitnessError('E-1109', `leaf_index ${note.leaf_index} is beyond the fetched leaf list (${leavesHex.length})`);
  }
  const leaves = leavesHexToFr(leavesHex);
  if (leaves[note.leaf_index] !== noteCm) {
    throw new ShieldedV3WitnessError('E-1109', 'note cm does not match the leaf at leaf_index');
  }
  const expectedRoot = leHexToFrCanonical(expectedRootHex);
  if (expectedRoot === null) throw new ShieldedV3WitnessError('E-1103', 'expectedRootHex is not a canonical Fr');
  const { path, root } = buildMerklePath(leaves, note.leaf_index);
  if (root !== expectedRoot) {
    throw new ShieldedV3WitnessError(
      'E-1109',
      `rebuilt Merkle root ${frToLeHex(root).slice(0, 16)}… != chain note_root ${expectedRootHex.slice(0, 16)}…`,
    );
  }
  const nf = hashNf(nk, rho, BigInt(note.leaf_index));
  return {
    valueIn,
    assetTag,
    isLegacy,
    isStatic,
    d,
    ownerPkIn,
    rho,
    rcmIn,
    nk,
    anchor: root,
    path,
    leafIndex: note.leaf_index,
    nf,
    staticOwnerPk,
  };
}

function emptyRoot(): bigint {
  return emptyRootsBn254()[NCT_DEPTH]!;
}

function dummyAction(args: { assetTag: bigint; valueOut: bigint; ownerPkOut: bigint; rcmOut: bigint }): ActionWitnessV3Input {
  return {
    isDummy: true,
    isStatic: false,
    isLegacy: false,
    anchor: emptyRoot(),
    assetIn: 0n,
    valueIn: 0n,
    valueOut: args.valueOut,
    rcmIn: 0n,
    ownerPkIn: 0n,
    nk: 0n,
    rho: 0n,
    merklePath: new Array<bigint>(NCT_DEPTH).fill(0n),
    merkleIndex: 0,
    rcmOut: args.rcmOut,
    ownerPkOut: args.ownerPkOut,
    assetOut: args.assetTag,
    d: 0n,
  };
}

function realAction(args: {
  spend: SpendCore;
  valueOut: bigint;
  ownerPkOut: bigint;
  rcmOut: bigint;
}): ActionWitnessV3Input {
  const { spend } = args;
  return {
    isDummy: false,
    isStatic: spend.isStatic,
    isLegacy: spend.isLegacy,
    anchor: spend.anchor,
    assetIn: spend.assetTag,
    valueIn: spend.valueIn,
    valueOut: args.valueOut,
    rcmIn: spend.rcmIn,
    ownerPkIn: spend.ownerPkIn,
    nk: spend.nk,
    rho: spend.rho,
    merklePath: spend.path,
    merkleIndex: spend.leafIndex,
    rcmOut: args.rcmOut,
    ownerPkOut: args.ownerPkOut,
    assetOut: spend.assetTag,
    d: spend.d,
  };
}

function makeNote(args: {
  cm: bigint;
  value: bigint;
  rhoHex: string;
  rcmHex: string;
  ownerPkHex: string;
  assetTag: bigint;
  source: ShieldedNoteRecord['source'];
  nowSec: number;
  assetSymbol?: string;
  assetDecimals?: number;
  nonce?: string | null;
}): ShieldedNoteRecord {
  const out: ShieldedNoteRecord = {
    cm_hex: frToLeHex(args.cm),
    value_lem: args.value.toString(),
    rho_hex: args.rhoHex,
    rcm_hex: args.rcmHex,
    owner_pk_hex: args.ownerPkHex,
    leaf_index: null,
    height: null,
    status: 'pending',
    created_at: args.nowSec,
    note_version: 3,
    source: args.source,
  };
  if (args.assetTag !== 0n) out.asset_id_hex = frToLeHex(args.assetTag);
  if (args.assetSymbol) out.asset_symbol = args.assetSymbol;
  if (args.assetDecimals !== undefined) out.asset_decimals = args.assetDecimals;
  if (args.nonce) out.nonce = args.nonce;
  return out;
}

// ───────────────────────────── Private transfer (LECS3) ─────────────────────────────

export interface Lecs3TransferResult {
  /** Exact 2,795 B `LECW3` witness (wipe after proving). */
  witness: Uint8Array;
  anchorHex: string;
  nullifierHex: string;
  assetTag: bigint;
  /** Output note paid to the recipient (pending until seen in NCT leaves). */
  recipientNote: ShieldedNoteRecord;
  /** Change note back to this wallet's static `owner_pk` (pending). */
  changeNote: ShieldedNoteRecord;
  changeLem: bigint;
}

export interface BuildLecs3TransferArgs {
  note: ShieldedNoteRecord;
  nkHex: string;
  staticOwnerPkHex: string;
  otAddresses: readonly OneTimeAddressRecord[];
  leavesHex: readonly string[];
  expectedRootHex: string;
  recipientOwnerPkHex: string;
  amountLem: bigint;
  nowSec?: number;
}

/**
 * Build the real K=2 `LECW3` witness for a **private transfer (z→z)**:
 *   action 0 spends the confirmed note and pays `amountLem` to the recipient's
 *   `owner_pk` (output `rho = nf`); action 1 is an output-only dummy carrying the
 *   change back to this wallet's static key. `pool_out = 0`, `asset_id = 0^32`
 *   — the asset type (LEC or any private token) stays hidden on the wire.
 */
export function buildLecs3TransferWitness(args: BuildLecs3TransferArgs): Lecs3TransferResult {
  const { note, amountLem, recipientOwnerPkHex } = args;
  if (typeof amountLem !== 'bigint' || amountLem <= 0n) {
    throw new ShieldedV3WitnessError('E-1103', 'amount must be > 0');
  }
  const spend = prepareSpendV3(args);
  if (amountLem > spend.valueIn) throw new ShieldedV3WitnessError('E-1103', 'amount exceeds note value');
  const recipientPk = frBytes(recipientOwnerPkHex, 'recipient owner_pk').value;
  if (recipientPk === 0n) throw new ShieldedV3WitnessError('E-1103', 'recipient owner_pk must not be zero');
  const changeLem = spend.valueIn - amountLem;

  const rcmOutHex = randomFrHex();
  const rcmChangeHex = randomFrHex();
  const rcmOut = leHexToFrCanonical(rcmOutHex)!;
  const rcmChange = leHexToFrCanonical(rcmChangeHex)!;

  const recipientCm = hashCm3(spend.assetTag, amountLem, recipientPk, spend.nf, rcmOut);
  const changeCm = hashCm3(spend.assetTag, changeLem, spend.staticOwnerPk, 0n, rcmChange);

  const witness = encodeLecw3K2({
    poolOut: 0n,
    deadlineHeight: 0n,
    assetId: ZERO_BYTES,
    actions: [
      realAction({ spend, valueOut: amountLem, ownerPkOut: recipientPk, rcmOut }),
      dummyAction({ assetTag: spend.assetTag, valueOut: changeLem, ownerPkOut: spend.staticOwnerPk, rcmOut: rcmChange }),
    ],
  });

  const nowSec = args.nowSec ?? Math.floor(Date.now() / 1000);
  const nfHex = frToLeHex(spend.nf);
  const recipientNote = makeNote({
    cm: recipientCm,
    value: amountLem,
    rhoHex: nfHex,
    rcmHex: rcmOutHex,
    ownerPkHex: frToLeHex(recipientPk),
    assetTag: spend.assetTag,
    source: 'masp_tx',
    nowSec,
    assetSymbol: note.asset_symbol,
    assetDecimals: note.asset_decimals,
  });
  const changeNote = makeNote({
    cm: changeCm,
    value: changeLem,
    rhoHex: ZERO_HEX,
    rcmHex: rcmChangeHex,
    ownerPkHex: frToLeHex(spend.staticOwnerPk),
    assetTag: spend.assetTag,
    source: 'masp_tx',
    nowSec,
    assetSymbol: note.asset_symbol,
    assetDecimals: note.asset_decimals,
  });
  return {
    witness,
    anchorHex: frToLeHex(spend.anchor),
    nullifierHex: nfHex,
    assetTag: spend.assetTag,
    recipientNote,
    changeNote,
    changeLem,
  };
}

// ───────────────────────────── Faucet voucher mint (LECM3) ─────────────────────────────

export interface FaucetVoucherFields {
  nonce: string;
  value_lem: string;
  expiry_height: string;
  faucet_pk: string;
  voucher_sig: string;
  voucher_digest: string;
  voucher_sign_message: string;
}

export interface Lecm3FaucetResult {
  /** Exact 368 B `LEMW3` witness (wipe after proving). */
  witness: Uint8Array;
  /** Minted 10 LEC note (0-value padding output is not stored). */
  note: ShieldedNoteRecord;
  valueLem: bigint;
  nonce: string;
}

function hexToBytesV3(hex: string, expectedBytes: number, label: string): Uint8Array {
  const h = hex.trim().toLowerCase();
  if (!new RegExp(`^[0-9a-f]{${expectedBytes * 2}}$`).test(h)) {
    throw new ShieldedV3WitnessError('E-1103', `${label} must be ${expectedBytes}-byte hex`);
  }
  const out = new Uint8Array(expectedBytes);
  for (let i = 0; i < expectedBytes; i++) out[i] = parseInt(h.slice(i * 2, i * 2 + 2), 16);
  return out;
}

/**
 * Build the `LEMW3` witness for `POST /v1/faucet/voucher` → 388 B `LECM3`.
 * The voucher is bearer; the recipient owner key and output randomness are CSPRNG
 * and never sent. Output 0 = full drip to `ownerPkHex`; output 1 = 0-value padding.
 */
export function buildLecm3FaucetWitness(args: {
  voucher: FaucetVoucherFields;
  genesisHashHex: string;
  ownerPkHex: string;
  nowSec?: number;
}): Lecm3FaucetResult {
  const v = args.voucher;
  const genesisHash = hexToBytesV3(args.genesisHashHex, 32, 'genesis_hash');
  const faucetPk = hexToBytesV3(v.faucet_pk, 32, 'faucet_pk');
  const voucherSig = hexToBytesV3(v.voucher_sig, 64, 'voucher_sig');
  const authDigest = hexToBytesV3(v.voucher_digest, 32, 'voucher_digest');
  const poolIn = BigInt(v.value_lem);
  const nonce = BigInt(v.nonce);
  const expiry = BigInt(v.expiry_height);
  if (poolIn <= 0n) throw new ShieldedV3WitnessError('E-1103', 'voucher value_lem must be > 0');
  // Bind the digest to the voucher fields we received (defense in depth).
  const expectDigest = computeVoucherDigestV3(genesisHash, nonce, poolIn, expiry);
  for (let i = 0; i < 32; i++) {
    if (expectDigest[i] !== authDigest[i]) {
      throw new ShieldedV3WitnessError('E-1109', 'voucher_digest does not match genesis/nonce/value/expiry');
    }
  }
  const ownerPk = frBytes(args.ownerPkHex, 'owner_pk').value;
  if (ownerPk === 0n) throw new ShieldedV3WitnessError('E-1103', 'owner_pk must not be zero');
  const rcm0Hex = randomFrHex();
  const rcm1Hex = randomFrHex();
  const rcm0 = leHexToFrCanonical(rcm0Hex)!;
  const rcm1 = leHexToFrCanonical(rcm1Hex)!;
  const cm0 = hashCm3(0n, poolIn, ownerPk, 0n, rcm0);
  // Output 1 carries value 0 — its cm is still a leaf (computed by the prover).
  hashCm3(0n, 0n, ownerPk, 0n, rcm1);

  const witness = encodeLemw3({
    poolIn,
    assetId: ZERO_BYTES,
    genesisHash,
    authDigest,
    nonce,
    expiryHeight: expiry,
    faucetPk,
    voucherSig,
    outputs: [
      { value: poolIn, ownerPk, rcm: rcm0 },
      { value: 0n, ownerPk, rcm: rcm1 },
    ],
  });
  const nowSec = args.nowSec ?? Math.floor(Date.now() / 1000);
  const note = makeNote({
    cm: cm0,
    value: poolIn,
    rhoHex: ZERO_HEX,
    rcmHex: rcm0Hex,
    ownerPkHex: frToLeHex(ownerPk),
    assetTag: 0n,
    source: 'mint_v3',
    nowSec,
    nonce: nonce.toString(),
  });
  return { witness, note, valueLem: poolIn, nonce: nonce.toString() };
}

// ───────────────────────────── Private token factory (LECMA1) ─────────────────────────────

export interface Lecma1CreateResult {
  /** Exact 2,859 B `LECW3F` fee-burn witness (wipe after proving). */
  feeWitness: Uint8Array;
  assetTag: bigint;
  assetIdHex: string;
  metadataHashHex: string;
  createDigest: Uint8Array;
  iconSha256: Uint8Array;
  /** Encrypted-vault material: 32-byte owner key seed (hex) + one-time Ed25519 pk. */
  creatorSeedHex: string;
  creatorOtPkHex: string;
  creationSaltHex: string;
  nonce: string;
  expiryHeight: string;
  networkId: number;
  chainIdHashHex: string;
  genesisHashHex: string;
  /** Change note from the 5 LEC fee spend (only when > 0). */
  feeChangeNote: ShieldedNoteRecord | null;
  feeChangeLem: bigint;
}

export interface CreateAssetFeePlanArgs {
  chainId: string;
  genesisHashHex: string;
  creatorSeedHex: string;
  creatorOtPkHex: string;
  creationSaltHex: string;
  nonce: string;
  name: string;
  symbol: string;
  description: string;
  decimals: number;
  maxSupply: bigint;
  iconMime: number;
  iconSha256Hex: string | null;
  feeNote: ShieldedNoteRecord;
  nkHex: string;
  staticOwnerPkHex: string;
  otAddresses: readonly OneTimeAddressRecord[];
  leavesHex: readonly string[];
  expectedRootHex: string;
  nowSec?: number;
}

/**
 * Assemble the `LECW3F` fee-burn witness + `LECMA1 CREATE_ASSET` body fields
 * (has_mint = 0 — `initial_supply = 0`, fully supported; private tokens are minted
 * afterwards in Owner controls through `LECMA1 MINT` + `prove_mint_note`, which is
 * live and verified on chain).
 */
export function buildLecma1CreateFeeWitness(args: CreateAssetFeePlanArgs): Lecma1CreateResult {
  // G-13 — refuse a zero shielded owner key BEFORE building the witness (the fee-change /
  // dummy outputs go to `staticOwnerPkHex`; an all-zero owner makes them unspendable and
  // wastes the 5 LEC burn). Fail closed before any proof work.
  const staticOwnerCheck = frBytes(args.staticOwnerPkHex, 'owner_pk');
  if (staticOwnerCheck.value === 0n) {
    throw new ShieldedV3WitnessError(
      'E-1103',
      'owner_pk is all-zero (000…000) — refusing to build the CREATE_ASSET witness before proving; no fee is burned',
    );
  }
  const nameBytes = new TextEncoder().encode(args.name);
  const symbolBytes = new TextEncoder().encode(args.symbol);
  const descriptionBytes = new TextEncoder().encode(args.description);
  // creator_ot_pk = raw 32-byte Ed25519 public key derived from the seed (caller passes pk hex).
  const creatorOtPk = hexToBytesV3(args.creatorOtPkHex, 32, 'creator_ot_pk');
  if (creatorOtPk.every((b) => b === 0)) {
    throw new ShieldedV3WitnessError(
      'E-1103',
      'creator_ot_pk is all-zero (000…000) — refusing to build the CREATE_ASSET witness (token authority key must not be zero)',
    );
  }
  const creationSalt = hexToBytesV3(args.creationSaltHex, 32, 'creation_salt');
  const genesisHash = hexToBytesV3(args.genesisHashHex, 32, 'genesis_hash');
  const chainIdHash = chainIdHashOfV3(args.chainId);
  const nonce = BigInt(args.nonce);
  const networkId = 0x54;
  const expiryHeight = 0n;
  const iconMime = args.iconMime;
  const iconSha = args.iconSha256Hex ? hexToBytesV3(args.iconSha256Hex, 32, 'icon_sha256') : new Uint8Array(32);
  const metadataHash = computeAssetMetadataHashV3({
    name: args.name,
    description: args.description,
    iconSha256Hex: iconMime === 0 ? null : args.iconSha256Hex,
    iconMimeCode: iconMime,
  });
  const assetTag = deriveAssetTagV3(creatorOtPk, creationSalt, metadataHash);
  if (assetTag === 0n) throw new ShieldedV3WitnessError('E-1121', 'derived asset tag is zero — re-roll creation_salt');
  const assetId = assetIdFromTag(assetTag);
  const createDigest = lecma1CreateDigest({
    chainIdHash,
    genesisHash,
    networkId,
    expiryHeight,
    creatorOtPk,
    creationSalt,
    nonce,
    decimals: args.decimals,
    flags: 0,
    initialSupply: 0n,
    maxSupply: args.maxSupply,
    iconMime,
    iconSha256: iconSha,
    nameBytes,
    symbolBytes,
    descriptionBytes,
  });

  // 5 LEC fee burn: spend the LEC fee note, change back to static self.
  const spend = prepareSpendV3({
    note: args.feeNote,
    nkHex: args.nkHex,
    staticOwnerPkHex: args.staticOwnerPkHex,
    otAddresses: args.otAddresses,
    leavesHex: args.leavesHex,
    expectedRootHex: args.expectedRootHex,
  });
  if (spend.assetTag !== 0n) throw new ShieldedV3WitnessError('E-1103', 'the 5 LEC token-create fee must be paid from a LEC note');
  if (spend.valueIn < FEE_BURN_LEM) throw new ShieldedV3WitnessError('E-1103', 'fee note does not cover the 5 LEC create fee');
  const changeLem = spend.valueIn - FEE_BURN_LEM;
  const rcmOutHex = randomFrHex();
  const rcmDummyHex = randomFrHex();
  const rcmOut = leHexToFrCanonical(rcmOutHex)!;
  const rcmDummy = leHexToFrCanonical(rcmDummyHex)!;
  const changeCm = hashCm3(0n, changeLem, spend.staticOwnerPk, spend.nf, rcmOut);
  hashCm3(0n, 0n, spend.staticOwnerPk, 0n, rcmDummy);

  const feeWitness = encodeLecw3FeeK2({
    deadlineHeight: 0n,
    createDigest,
    createdAssetId: assetId,
    iconSha256: iconSha,
    actions: [
      realAction({ spend, valueOut: changeLem, ownerPkOut: spend.staticOwnerPk, rcmOut }),
      dummyAction({ assetTag: 0n, valueOut: 0n, ownerPkOut: spend.staticOwnerPk, rcmOut: rcmDummy }),
    ],
  });
  const nowSec = args.nowSec ?? Math.floor(Date.now() / 1000);
  const feeChangeNote =
    changeLem > 0n
      ? makeNote({
          cm: changeCm,
          value: changeLem,
          rhoHex: frToLeHex(spend.nf),
          rcmHex: rcmOutHex,
          ownerPkHex: frToLeHex(spend.staticOwnerPk),
          assetTag: 0n,
          source: 'masp_tx',
          nowSec,
        })
      : null;
  return {
    feeWitness,
    assetTag,
    assetIdHex: frToLeHex(assetTag),
    metadataHashHex: bytesToHex(metadataHash),
    createDigest,
    iconSha256: iconSha,
    creatorSeedHex: args.creatorSeedHex,
    creatorOtPkHex: args.creatorOtPkHex,
    creationSaltHex: args.creationSaltHex,
    nonce: args.nonce,
    expiryHeight: expiryHeight.toString(),
    networkId,
    chainIdHashHex: bytesToHex(chainIdHash),
    genesisHashHex: args.genesisHashHex,
    feeChangeNote,
    feeChangeLem: changeLem,
  };
}

function bytesToHex(bytes: Uint8Array): string {
  let out = '';
  for (const b of bytes) out += b.toString(16).padStart(2, '0');
  return out;
}

export interface Lecma1CreateTxArgs {
  chainId: string;
  genesisHashHex: string;
  creatorSeedHex: string;
  creatorOtPkHex: string;
  creationSaltHex: string;
  nonce: string;
  name: string;
  symbol: string;
  description: string;
  decimals: number;
  maxSupply: bigint;
  iconMime: number;
  iconSha256Hex: string | null;
  feeBundle: Uint8Array;
  sign: (digest: Uint8Array) => Promise<Uint8Array>;
}

/** Encode + sign the final `LECMA1 CREATE_ASSET` envelope (has_mint = 0). */
export async function encodeSignedLecma1Create(args: Lecma1CreateTxArgs): Promise<Uint8Array> {
  const creatorOtPk = hexToBytesV3(args.creatorOtPkHex, 32, 'creator_ot_pk');
  const creationSalt = hexToBytesV3(args.creationSaltHex, 32, 'creation_salt');
  const genesisHash = hexToBytesV3(args.genesisHashHex, 32, 'genesis_hash');
  const chainIdHash = chainIdHashOfV3(args.chainId);
  const iconSha = args.iconMime === 0 || !args.iconSha256Hex ? new Uint8Array(32) : hexToBytesV3(args.iconSha256Hex, 32, 'icon_sha256');
  const body = encodeLecma1CreateBody({
    creatorOtPk,
    creationSalt,
    nonce: BigInt(args.nonce),
    nameBytes: new TextEncoder().encode(args.name),
    symbolBytes: new TextEncoder().encode(args.symbol),
    decimals: args.decimals,
    flags: 0,
    initialSupply: 0n,
    maxSupply: args.maxSupply,
    iconMime: args.iconMime,
    iconSha256: iconSha,
    descriptionBytes: new TextEncoder().encode(args.description),
    feeBundle: args.feeBundle,
    hasMint: false,
  });
  const unsigned = encodeLecma1Envelope({
    op: LECMA1_OP_CREATE_ASSET,
    chainIdHash,
    genesisHash,
    networkId: 0x54,
    expiryHeight: 0n,
    body,
    signature: new Uint8Array(64),
  });
  const canonical = unsigned.slice(0, unsigned.length - 68);
  const digest = lecma1SigningDigest(LECMA1_OP_CREATE_ASSET, canonical);
  const sig = await args.sign(digest);
  if (!(sig instanceof Uint8Array) || sig.length !== 64) throw new ShieldedV3WitnessError('E-1103', 'Ed25519 signature must be 64 B');
  return encodeLecma1Envelope({
    op: LECMA1_OP_CREATE_ASSET,
    chainIdHash,
    genesisHash,
    networkId: 0x54,
    expiryHeight: 0n,
    body,
    signature: sig,
  });
}

/** Encode + sign a `LECMA1 RENOUNCE_MINT` or `TRANSFER_OWNER` envelope (authority Ed25519 key). */
export async function encodeSignedLecma1OwnerOp(args: {
  op: typeof LECMA1_OP_RENOUNCE_MINT | typeof LECMA1_OP_TRANSFER_OWNER;
  assetIdHex: string;
  newOwnerPkHex?: string;
  chainId: string;
  genesisHashHex: string;
  sign: (digest: Uint8Array) => Promise<Uint8Array>;
}): Promise<Uint8Array> {
  const assetId = hexToBytesV3(args.assetIdHex, 32, 'asset_id');
  const body = encodeLecma1SimpleBody(args.op, {
    assetId,
    newOwnerPk: args.newOwnerPkHex ? hexToBytesV3(args.newOwnerPkHex, 32, 'new_owner_pk') : undefined,
  });
  const chainIdHash = chainIdHashOfV3(args.chainId);
  const genesisHash = hexToBytesV3(args.genesisHashHex, 32, 'genesis_hash');
  const unsigned = encodeLecma1Envelope({
    op: args.op,
    chainIdHash,
    genesisHash,
    networkId: 0x54,
    expiryHeight: 0n,
    body,
    signature: new Uint8Array(64),
  });
  const canonical = unsigned.slice(0, unsigned.length - 68);
  const digest = lecma1SigningDigest(args.op, canonical);
  const sig = await args.sign(digest);
  return encodeLecma1Envelope({
    op: args.op,
    chainIdHash,
    genesisHash,
    networkId: 0x54,
    expiryHeight: 0n,
    body,
    signature: sig,
  });
}


// ───────────────────────────── Generic LECMA1 MINT (MintNoteCircuit) ─────────────────────────────

export interface BuildLecma1MintWitnessArgs {
  /** 32-byte LE canonical Fr asset id (non-zero). */
  assetIdHex: string;
  /** Whole minted amount in base token units (`0 < amount <= u64`). */
  amount: bigint;
  /** Recipient owner_pk (32-byte LE canonical Fr; static `zu21…` or one-time `zuot1…` pk_d). */
  recipientOwnerPkHex: string;
  /** Chain id string (hashed with `LEC_CHAIN_ID_V1\0` into `chain_id_hash`). */
  chainId: string;
  /** Chain genesis hash (32-byte hex). */
  genesisHashHex: string;
  assetSymbol?: string;
  assetDecimals?: number;
  /** LECMA1 envelope expiry height (`0` = none). Must match the signed envelope. */
  expiryHeight?: bigint;
  nowSec?: number;
}

export interface Lecma1MintResult {
  /** Exact 368 B `LEMW3` mint witness for `prove_mint_note` (wipe after proving). */
  witness: Uint8Array;
  assetIdHex: string;
  assetTag: bigint;
  amount: bigint;
  /** Public `ext_mint(genesis, mint_body_digest, asset_id, amount)` (< 2^253). */
  extDataHash: bigint;
  /** Unsigned body digest mixed into `ext_mint`. */
  mintBodyDigest: Uint8Array;
  expiryHeight: bigint;
  networkId: number;
  chainIdHashHex: string;
  genesisHashHex: string;
  /** Pending `cm3` note (output 0) to pre-save in the encrypted vault BEFORE `POST /v1/submit`. */
  note: ShieldedNoteRecord;
}

/**
 * Build the generic `LEMW3` witness + pending minted `cm3` note for `LECMA1 MINT`
 * (op 2). Output 0 carries the full `amount` to `recipientOwnerPkHex`; output 1 is a
 * 0-value padding output required by the two-output `MintNoteCircuit`. Minted notes
 * carry `rho_out = 0`, so the stored note uses `rho_hex = 0`.
 *
 * `ext_data_hash = ext_mint(genesis_hash, mint_body_digest, asset_id, amount)` — the
 * exact binding `checkLecma1MintPolicy` recomputes on the cloud.
 */
export function buildLecma1MintWitness(args: BuildLecma1MintWitnessArgs): Lecma1MintResult {
  if (args.amount <= 0n || args.amount > 0xffffffffffffffffn) {
    throw new ShieldedV3WitnessError('E-1103', 'mint amount must be a positive u64');
  }
  const assetId = hexToBytesV3(args.assetIdHex, 32, 'asset_id');
  const assetTag = frBytes(args.assetIdHex, 'asset_id').value;
  if (assetTag === 0n) {
    throw new ShieldedV3WitnessError('E-1121', 'asset_id must not be zero (reserved for native LEC)');
  }
  const recipientPk = frBytes(args.recipientOwnerPkHex, 'recipient owner_pk').value;
  if (recipientPk === 0n) {
    throw new ShieldedV3WitnessError('E-1103', 'recipient owner_pk must not be zero');
  }
  const genesisHash = hexToBytesV3(args.genesisHashHex, 32, 'genesis_hash');
  const chainIdHash = chainIdHashOfV3(args.chainId);
  const networkId = 0x54;
  const expiryHeight = args.expiryHeight ?? 0n;
  const mintBodyDigest = lecma1MintBodyDigest({
    chainIdHash,
    genesisHash,
    networkId,
    expiryHeight,
    assetId,
    amount: args.amount,
  });
  const extDataHash = computeMintExtV3(genesisHash, mintBodyDigest, assetId, args.amount);
  const rcm0Hex = randomFrHex();
  const rcm1Hex = randomFrHex();
  const rcm0 = leHexToFrCanonical(rcm0Hex)!;
  const rcm1 = leHexToFrCanonical(rcm1Hex)!;
  // Minted notes always have rho = 0; cm3 = P(0x11, [asset_tag, value, owner_pk, 0, rcm]).
  const cm0 = hashCm3(assetTag, args.amount, recipientPk, 0n, rcm0);
  hashCm3(assetTag, 0n, recipientPk, 0n, rcm1);
  const witness = encodeLemw3({
    poolIn: args.amount,
    assetId,
    genesisHash,
    authDigest: mintBodyDigest,
    nonce: 0n,
    expiryHeight,
    faucetPk: new Uint8Array(32),
    voucherSig: new Uint8Array(64),
    outputs: [
      { value: args.amount, ownerPk: recipientPk, rcm: rcm0 },
      { value: 0n, ownerPk: recipientPk, rcm: rcm1 },
    ],
  });
  const nowSec = args.nowSec ?? Math.floor(Date.now() / 1000);
  const note = makeNote({
    cm: cm0,
    value: args.amount,
    rhoHex: ZERO_HEX,
    rcmHex: rcm0Hex,
    ownerPkHex: frToLeHex(recipientPk),
    assetTag,
    source: 'mint_v3',
    nowSec,
    assetSymbol: args.assetSymbol,
    assetDecimals: args.assetDecimals,
  });
  return {
    witness,
    assetIdHex: frToLeHex(assetTag),
    assetTag,
    amount: args.amount,
    extDataHash,
    mintBodyDigest,
    expiryHeight,
    networkId,
    chainIdHashHex: bytesToHex(chainIdHash),
    genesisHashHex: args.genesisHashHex.toLowerCase(),
    note,
  };
}

export interface Lecma1MintTxArgs {
  assetIdHex: string;
  amount: bigint;
  mintBundle: Uint8Array;
  chainId: string;
  genesisHashHex: string;
  expiryHeight?: bigint;
  sign: (digest: Uint8Array) => Promise<Uint8Array>;
}

/** Encode + sign the final `LECMA1 MINT` (op 2) envelope. */
export async function encodeSignedLecma1Mint(args: Lecma1MintTxArgs): Promise<Uint8Array> {
  if (args.amount <= 0n || args.amount > 0xffffffffffffffffn) {
    throw new ShieldedV3WitnessError('E-1103', 'mint amount must be a positive u64');
  }
  const assetId = hexToBytesV3(args.assetIdHex, 32, 'asset_id');
  const body = encodeLecma1MintBody({ assetId, amount: args.amount, mintBundle: args.mintBundle });
  const chainIdHash = chainIdHashOfV3(args.chainId);
  const genesisHash = hexToBytesV3(args.genesisHashHex, 32, 'genesis_hash');
  const expiryHeight = args.expiryHeight ?? 0n;
  const unsigned = encodeLecma1Envelope({
    op: LECMA1_OP_MINT,
    chainIdHash,
    genesisHash,
    networkId: 0x54,
    expiryHeight,
    body,
    signature: new Uint8Array(64),
  });
  const canonical = unsigned.slice(0, unsigned.length - 68);
  const digest = lecma1SigningDigest(LECMA1_OP_MINT, canonical);
  const sig = await args.sign(digest);
  if (!(sig instanceof Uint8Array) || sig.length !== 64) {
    throw new ShieldedV3WitnessError('E-1103', 'Ed25519 signature must be 64 B');
  }
  return encodeLecma1Envelope({
    op: LECMA1_OP_MINT,
    chainIdHash,
    genesisHash,
    networkId: 0x54,
    expiryHeight,
    body,
    signature: sig,
  });
}
