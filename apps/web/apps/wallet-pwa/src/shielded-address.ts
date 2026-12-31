/**
 * Phase 9B Wave 2C — wallet-side helpers for the **One-Time Diversified / Stealth
 * Address (`zuot1…`)** + static `zu21…` address and the Unshield pre-sign preview.
 *
 * Wraps the shared core codec (`@lec/core` `stealth-address` / `shielded-v2`) with
 * the wallet's local key ladder and the pre-sign `ext_data_hash` summary fields.
 *
 * Privacy contract: every function here is pure local arithmetic — ZERO network
 * calls. The address book (`otAddresses`, `otNextIndex`, `d_hex`, `index`) is only
 * ever persisted inside the encrypted vault body (IndexedDB) by `App.tsx`; nothing
 * here touches `localStorage` or any server request.
 */
import {
  ACTION_KIND_SHIELDED_TRANSFER,
  ACTION_KIND_UNSHIELD,
  activeOneTimeAddress,
  buildRecipientPkh32,
  computeExtDataHashV2,
  createOneTimeAddressRecord,
  decodePublicAddress,
  decodeShieldedAddress,
  diversifiedPkHex,
  encodeOneTimeShieldedAddress,
  encodeStaticShieldedAddress,
  extDataHashHexV2,
  findOneTimeAddressByOwnerPk,
  generateOneTimeAddress,
  markOneTimeAddressUsed,
  staticOwnerPkHexFromNk,
  type GenerateOneTimeAddressResult,
  type MarkOneTimeUsedResult,
  type OneTimeAddressRecord,
  type ShieldedAddressDecodeResult,
} from '@lec/core';

export type { OneTimeAddressRecord, OneTimeAddressStatus, GenerateOneTimeAddressResult } from '@lec/core';

/** Encode a stored one-time record as its `zuot1…` address (canonical lowercase). */
export function oneTimeAddressString(record: Pick<OneTimeAddressRecord, 'd_hex' | 'owner_pk_hex'>, networkId: number): string {
  return encodeOneTimeShieldedAddress({ dHex: record.d_hex, pkDHex: record.owner_pk_hex, networkId });
}

/** Encode the static/primary shielded address (`zu21…`) from the wallet owner_pk. */
export function staticShieldedAddress(ownerPkHex: string | null, networkId: number): string | null {
  if (!ownerPkHex) return null;
  try {
    return encodeStaticShieldedAddress({ ownerPkHex, networkId });
  } catch {
    return null;
  }
}

/**
 * Generate + append a fresh one-time address (`zuot1…`) to the local book. Pure
 * local CSPRNG + Poseidon — zero network calls. Caller persists the returned book
 * inside the encrypted vault body BEFORE showing the address.
 */
export function generateNewOneTimeAddress(args: {
  nkHex: string;
  networkId: number;
  otAddresses: readonly OneTimeAddressRecord[];
  otNextIndex?: number;
  nowSec?: number;
  randomBytes?: (n: number) => Uint8Array;
}): GenerateOneTimeAddressResult {
  return generateOneTimeAddress({
    nkHex: args.nkHex,
    networkId: args.networkId,
    otAddresses: args.otAddresses,
    otNextIndex: args.otNextIndex,
    nowSec: args.nowSec,
    randomBytes: args.randomBytes,
  });
}

/** Newest fresh (or last) one-time record — what the Receive tab shows as "Active". */
export function activeOneTimeRecord(records: readonly OneTimeAddressRecord[]): OneTimeAddressRecord | undefined {
  return activeOneTimeAddress(records);
}

/** True when `ownerPkHex` belongs to this wallet: static owner_pk OR any one-time pk_d (any status). */
export function ownerPkBelongsToWallet(
  ownerPkHex: string,
  staticOwnerPkHex: string | null,
  otAddresses: readonly OneTimeAddressRecord[],
): boolean {
  const target = ownerPkHex.toLowerCase();
  if (staticOwnerPkHex && staticOwnerPkHex.toLowerCase() === target) return true;
  return findOneTimeAddressByOwnerPk(otAddresses, target) !== undefined;
}

/**
 * Re-derive `pk_d = Poseidon1(0x07, [nk, d_fr])` for a one-time record and check it
 * matches the stored `owner_pk_hex` (note import integrity — blueprint §4.5).
 */
export function verifyOneTimeRecordDerivation(nkHex: string, record: Pick<OneTimeAddressRecord, 'd_hex' | 'owner_pk_hex'>): boolean {
  try {
    return diversifiedPkHex(nkHex, record.d_hex).toLowerCase() === record.owner_pk_hex.toLowerCase();
  } catch {
    return false;
  }
}

/**
 * Mark the one-time address that owns a freshly received note as `used` (a repeat
 * note increments `use_count` and reports `wasReuse`). Retirement is LOCAL policy
 * only: the note is always spendable and prior `d_i`s stay in the scan set.
 */
export function markOwnerOneTimeUsed(
  records: readonly OneTimeAddressRecord[],
  ownerPkHex: string,
  cmHex: string,
  nowSec?: number,
): MarkOneTimeUsedResult {
  return markOneTimeAddressUsed(records, ownerPkHex, cmHex, nowSec);
}

/** Decode a v2 shielded address (`zu21…` static / `zuot1…` one-time) or return a clear error. */
export function decodeShieldedDestination(address: string, networkId: number): ShieldedAddressDecodeResult {
  return decodeShieldedAddress(address, networkId);
}

/** Extract the 20-byte account id from a transparent `tut1…` address for an Unshield recipient. */
export function decodeUnshieldRecipient(
  address: string,
  networkId: number,
):
  | { ok: true; accountId: Uint8Array; accountIdHex: string; pkh32Hex: string; address: string }
  | { ok: false; reason: string; message: string } {
  const res = decodePublicAddress(address.trim(), networkId);
  if (!res.ok) {
    return { ok: false, reason: res.reason, message: res.reason };
  }
  const pkh32 = buildRecipientPkh32(res.accountId);
  return { ok: true, accountId: res.accountId, accountIdHex: res.accountIdHex, pkh32Hex: bytesToHex(pkh32), address: res.address };
}

function bytesToHex(bytes: Uint8Array): string {
  let out = '';
  for (const b of bytes) out += b.toString(16).padStart(2, '0');
  return out;
}

export interface UnshieldPreview {
  ok: boolean;
  reason?: 'recipient' | 'amount' | 'fee';
  /** Gross exit amount (`unshield_amount_lem`). */
  amountLem: bigint;
  /** Testnet fee is pinned to 0. */
  feeLem: bigint;
  /** `amount − fee` (the public payout UTXO value). */
  payoutLem: bigint;
  deadlineHeight: bigint;
  recipientPkh32Hex: string;
  /** Canonical 253-bit `ext_data_hash` bound by the proof (public input `4K+1`). */
  extDataHashFr: bigint;
  extDataHashHex: string;
  actionKind: number;
}

/**
 * Pre-sign Unshield summary — the EXACT `ext_data_hash`-bound fields (Agent `#757`):
 * recipient, gross amount, fee (0), deadline_height → recomputed `ext_data_hash`
 * that the proof public input binds. The edge/DO recompute the same digest (Jack
 * `#755`) and reject any mismatch.
 */
export function buildUnshieldPreview(args: {
  amountLem: bigint | null;
  recipient: { ok: true; pkh32Hex: string } | { ok: false; message: string } | null;
  deadlineHeight: bigint;
  feeLem?: bigint;
}): UnshieldPreview {
  const feeLem = args.feeLem ?? 0n;
  const amountLem = args.amountLem ?? 0n;
  const pkhHex = args.recipient && args.recipient.ok ? args.recipient.pkh32Hex : '00'.repeat(32);
  const pkh = new Uint8Array(32);
  for (let i = 0; i < 32; i++) pkh[i] = parseInt(pkhHex.slice(i * 2, i * 2 + 2), 16);
  const amountOk = amountLem > 0n;
  const recipientOk = !!(args.recipient && args.recipient.ok);
  const feeOk = feeLem === 0n;
  const actionKind = amountLem > 0n ? ACTION_KIND_UNSHIELD : ACTION_KIND_SHIELDED_TRANSFER;
  const extDataHashFr = computeExtDataHashV2({
    actionKind,
    recipientPkh32: pkh,
    unshieldAmountLem: amountLem > 0n ? amountLem : 0n,
    feeLem,
    deadlineHeight: args.deadlineHeight,
  });
  const extDataHashHex = extDataHashHexV2({
    actionKind,
    recipientPkh32: pkh,
    unshieldAmountLem: amountLem > 0n ? amountLem : 0n,
    feeLem,
    deadlineHeight: args.deadlineHeight,
  });
  const ok = amountOk && recipientOk && feeOk;
  return {
    ok,
    reason: !recipientOk ? 'recipient' : !amountOk ? 'amount' : !feeOk ? 'fee' : undefined,
    amountLem: amountLem > 0n ? amountLem : 0n,
    feeLem,
    payoutLem: amountLem > 0n ? amountLem - feeLem : 0n,
    deadlineHeight: args.deadlineHeight,
    recipientPkh32Hex: pkhHex,
    extDataHashFr,
    extDataHashHex,
    actionKind,
  };
}

/** Default Unshield deadline: `tip + 720` when the tip height is known, else `0` (no deadline). */
export function defaultUnshieldDeadline(tipHeight: number | null | undefined): bigint {
  if (typeof tipHeight !== 'number' || !Number.isFinite(tipHeight) || tipHeight <= 0) return 0n;
  return BigInt(Math.floor(tipHeight)) + 720n;
}

/** Default deadline label for the pre-sign summary ("none" / digits). */
export function formatDeadlineHeight(deadline: bigint): string {
  return deadline === 0n ? 'none' : deadline.toString();
}

export { createOneTimeAddressRecord, staticOwnerPkHexFromNk };
