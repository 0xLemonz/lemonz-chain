/**
 * Testnet-only LEC faucet — honest, bounded, opt-in.
 *
 * Two coupled layers (Phase 8 Wave 2A and later):
 *
 * 1. **Claim ledger (`faucet_claims` SQLite, `claimFaucet()`)** — every drip is
 *    recorded here (per-address hash, balance, cooldown/daily caps, row cap). It
 *    stores only `SHA-256(canonical address)` and is surfaced to the wallet as
 *    **Testnet Faucet balance**.
 * 2. **Real on-chain `LECT1` mint** — for a transparent testnet `tut…` address, when
 *    the faucet operator key secret is configured (`FAUCET_SIGNING_KEY`, else a
 *    domain key of `NODE_SIGNING_KEY`), `POST /v1/faucet` ALSO signs a real `LECT1`
 *    `mint` tx (10 LEC) and enqueues it into the DO mempool (`pending_public_txs`).
 *    Once a miner packs it into a `LECBLK2` block, `ChainDO.admitBlock` atomically
 *    credits one `public_utxos` row (spendable public balance) and recomputes the
 *    real `value_pools_root`, `public_utxo_supply_lem` and `faucet_minted_lem`.
 *
 * It is still NOT a shielded (Groth16) mint: it never creates shielded notes and
 * never touches the shielded note tree or the shielded/lockbox pools (shielded
 * `zut…` addresses get `mint_state: "unsupported_address"`; the claim ledger still
 * validates and records their address format). The `deriveValuePools()` schedule
 * projection (`transparent_supply + shielded_pool_supply + lockbox_supply ==
 * cumulative_issuance`) stays a pure function of the committed tip height; the live
 * minted public coins are reported separately by `public_utxo_supply_lem` /
 * `faucet_minted_lem` and committed by `value_pools_root`.
 *
 * Activation is fail-closed and requires ALL THREE explicitly (no `??` fallback):
 *   1. `TESTNET_FAUCET_ENABLED === "1"` (default OFF in code; only set in
 *      `apps/cloud/wrangler.toml` for the live testnet chain `lec-cloud-1`),
 *   2. `CHAIN_ID === "lec-cloud-1"` (exact match; unset/empty rejects), and
 *   3. `NETWORK_ID === "1"` (explicit testnet network id; unset/empty and the
 *      mainnet id `0x4c`/76 both reject).
 * Addresses with the mainnet network byte (`0x4c`, `zu…`/`tu…`) are also rejected
 * by `validateFaucetAddress` — the faucet only accepts testnet-format addresses.
 *
 * Anti-abuse bounds (all enforced in `ChainDO` SQLite):
 *   - per-address cooldown `FAUCET_COOLDOWN_SECONDS` (600 s);
 *   - global daily cap `MAX_FAUCET_CLAIMS_PER_DAY` (50 / UTC day);
 *   - hard row cap `MAX_FAUCET_ROWS` (2,048 rows) — the oldest rows are pruned
 *     before insert so the table can never grow past the cap.
 */

import { LecError } from './types';

// ───────────────────────────── Constants ─────────────────────────────

/** 1 LEC = 10^8 lemoni. */
export const LEM_PER_LEC = 100_000_000;
/** Fixed small testnet drip: 10 LEC = 10 × 10^8 = 1_000_000_000 lemoni (repo unit: 1 LEC = 10^8 lem). */
export const FAUCET_DRIP_LEM = 10 * LEM_PER_LEC;
/** Per-address cooldown between claims (seconds). */
export const FAUCET_COOLDOWN_SECONDS = 600;
/** Global daily claim cap (bounded well under DO Free write limits). */
export const MAX_FAUCET_CLAIMS_PER_DAY = 50;
/** Hard cap on persisted `faucet_claims` rows (one row per address). */
export const MAX_FAUCET_ROWS = 2048;
/** Rows idle longer than this (24 h) are expired and pruned first when the table is full. */
export const FAUCET_ROW_TTL_SECONDS = 86_400;
/**
 * Server-side strict JSON body cap. A single unified shielded `zut…` address is 2,711
 * chars in the wallet WASM (Orchard + PQ + recovery receivers) so its JSON envelope
 * is ~2,727 B — 2 KiB would reject every real wallet address. 4 KiB admits exactly
 * one address + envelope and rejects anything larger. (The browser-facing Pages
 * proxy enforces a tighter 1 KiB actual-byte cap for `POST /v1/faucet`; the wallet
 * sends its compact 45/46-char public receiving `tu…`/`tut…` address, ~59–60 B of
 * JSON — the 1 KiB proxy cap intentionally rejects the 2.7 kB shielded form.)
 */
export const MAX_FAUCET_BODY_BYTES = 4096;
/** Absolute address length ceiling (mirrors the wallet's MAX_ADDRESS_CHARS). */
export const FAUCET_ADDRESS_MAX_CHARS = 4096;
/** `rows_written` lease units consumed per faucet claim at the edge. */
export const FAUCET_CLAIMS_WRITE_COST = 4;
/** `rows_read` lease units consumed per faucet balance lookup at the edge. */
export const FAUCET_BALANCE_READ_COST = 2;

/** The ONLY chain id the faucet can ever activate on (the live testnet chain). */
export const FAUCET_TESTNET_CHAIN_ID = 'lec-cloud-1';
/** The ONLY chain network id the faucet can activate on (`NETWORK_ID=1`, testnet). */
export const FAUCET_TESTNET_NETWORK_ID = 1;
/** Mainnet network id (`0x4c`, mirrors `NETWORKS[0x4c]` in the web wallet). */
export const MAINNET_NETWORK_ID = 0x4c;

// ───────────────────────────── Opt-in gate ─────────────────────────────

export interface FaucetGateEnv {
  TESTNET_FAUCET_ENABLED?: string;
  CHAIN_ID?: string;
  NETWORK_ID?: string;
}

/** True ONLY for the exact testnet chain id `lec-cloud-1` (no trim, no fallback). */
export function isTestnetChainId(chainId: string | undefined): boolean {
  return chainId === FAUCET_TESTNET_CHAIN_ID;
}

/**
 * Fail-closed triple-lock faucet gate (steering Wave 3 #649–#651 + Jack #653):
 *   1. `TESTNET_FAUCET_ENABLED === "1"` (default OFF in code),
 *   2. `CHAIN_ID === "lec-cloud-1"` (exact match — unset/empty or any other chain
 *      id, mainnet included, disables the faucet), and
 *   3. `NETWORK_ID` is present, non-empty and strictly the testnet id `1` — unset,
 *      empty, or mainnet `76` (`0x4c`) all disable the faucet.
 */
export function isFaucetEnabled(env: FaucetGateEnv): boolean {
  if (env.TESTNET_FAUCET_ENABLED !== '1') return false;
  if (!isTestnetChainId(env.CHAIN_ID)) return false;
  if (env.NETWORK_ID === undefined || env.NETWORK_ID === '') return false;
  if (Number(env.NETWORK_ID) !== FAUCET_TESTNET_NETWORK_ID) return false;
  return true;
}

export const FAUCET_DISABLED_MESSAGE =
  'FAUCET_DISABLED: the testnet faucet is not enabled on this node (requires TESTNET_FAUCET_ENABLED=1, CHAIN_ID=lec-cloud-1 and NETWORK_ID=1)';

/** Zero-width / Bidi / format controls stripped before hashing an address (PII hygiene). */
const BIDI_AND_FORMAT_RE = /[\u00AD\u061C\u200B-\u200F\u202A-\u202E\u2060-\u2064\u2066-\u206F\uFEFF]/g;

/** Canonical address input for hashing: strip Bidi/zero-width controls, then trim. */
export function canonicalAddressText(address: string): string {
  return address.replace(BIDI_AND_FORMAT_RE, '').trim();
}

// ───────────────────────────── bech32m address validation ─────────────────────────────

const CHARSET = 'qpzry9x8gf2tvdw0s3jn54khce6mua7l';
const BECH32M_CONST = 0x2bc830a3;

function polymod(values: number[]): number {
  const GEN = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];
  let chk = 1;
  for (const v of values) {
    const b = chk >>> 25;
    chk = (((chk & 0x01ffffff) << 5) ^ v) >>> 0;
    for (let i = 0; i < 5; i++) if (((b >>> i) & 1) === 1) chk = (chk ^ GEN[i]!) >>> 0;
  }
  return chk >>> 0;
}

function hrpExpand(hrp: string): number[] {
  const out: number[] = [];
  for (const c of hrp) out.push(c.charCodeAt(0) >>> 5);
  out.push(0);
  for (const c of hrp) out.push(c.charCodeAt(0) & 31);
  return out;
}

function convertBits(data: ArrayLike<number>, from: number, to: number, pad: boolean): number[] | null {
  let acc = 0;
  let bits = 0;
  const out: number[] = [];
  const maxv = (1 << to) - 1;
  for (let i = 0; i < data.length; i++) {
    const v = data[i]!;
    if (v < 0 || v >>> from !== 0) return null;
    acc = ((acc << from) | v) >>> 0;
    bits += from;
    while (bits >= to) {
      bits -= to;
      out.push((acc >>> bits) & maxv);
    }
  }
  if (pad) {
    if (bits > 0) out.push((acc << (to - bits)) & maxv);
  } else if (bits >= from || ((acc << (to - bits)) & maxv) !== 0) {
    return null;
  }
  return out;
}

/** HRP → network id byte (`zu/tu` → 0x4c mainnet, `zut/tut` testnet, `zud/tud` devnet, `zur/tur` regtest). */
export const ADDRESS_HRP_NETWORK: Readonly<Record<string, { networkId: number; shielded: boolean }>> = {
  zu: { networkId: 0x4c, shielded: true },
  zut: { networkId: 0x54, shielded: true },
  zud: { networkId: 0x44, shielded: true },
  zur: { networkId: 0x52, shielded: true },
  tu: { networkId: 0x4c, shielded: false },
  tut: { networkId: 0x54, shielded: false },
  tud: { networkId: 0x44, shielded: false },
  tur: { networkId: 0x52, shielded: false },
};

export type FaucetAddressCheck = { ok: true; address: string; kind: 'shielded-zu' | 'transparent-tu' } | { ok: false; reason: string };

/**
 * Strict Lemonz address validation (mirrors `apps/web/packages/core/src/address.ts`):
 * bech32m checksum, version 1, HRP ↔ payload network byte, transparent payload
 * length 22, shielded unified TLV receivers (Orchard 43 + PQ 1602 + QK 32, optional
 * transparent 20, strictly increasing types). Anything else is rejected.
 */
export function validateFaucetAddress(input: unknown): FaucetAddressCheck {
  if (typeof input !== 'string') return { ok: false, reason: 'address must be a string' };
  const s = input;
  if (s.length === 0) return { ok: false, reason: 'address is empty' };
  if (s.length > FAUCET_ADDRESS_MAX_CHARS) return { ok: false, reason: 'address is too long' };
  // eslint-disable-next-line no-control-regex
  if (/[\u0000-\u001f\u007f\s]/.test(s) || /[^\x21-\x7e]/.test(s)) return { ok: false, reason: 'address contains invalid characters' };
  if (/[A-Z]/.test(s)) return { ok: false, reason: 'bech32m addresses must be lowercase' };
  const sep = s.lastIndexOf('1');
  if (sep <= 0 || sep + 7 > s.length) return { ok: false, reason: 'not a bech32m address' };
  const hrp = s.slice(0, sep);
  const info = ADDRESS_HRP_NETWORK[hrp];
  if (!info) return { ok: false, reason: 'unknown Lemonz address prefix' };
  const dataPart = s.slice(sep + 1);
  const data: number[] = [];
  for (const ch of dataPart) {
    const v = CHARSET.indexOf(ch);
    if (v < 0) return { ok: false, reason: 'address contains a non-bech32 character' };
    data.push(v);
  }
  if (data.length < 7) return { ok: false, reason: 'address payload is too short' };
  const check = [...hrpExpand(hrp), ...data];
  if (polymod(check) !== BECH32M_CONST) return { ok: false, reason: 'address checksum failed' };
  const bytes = convertBits(data.slice(0, -6), 5, 8, false);
  if (!bytes || bytes.length < 2) return { ok: false, reason: 'address payload is malformed' };
  const p = Uint8Array.from(bytes);
  if (p[0] !== 1) return { ok: false, reason: 'unsupported address version' };
  if (p[1] !== info.networkId) return { ok: false, reason: 'address network byte does not match its prefix' };
  // Jack #653: the testnet faucet must never accept a mainnet-network-id address
  // (`0x4c` — `zu…`/`tu…`), so a user cannot claim testnet funds to a mainnet address.
  if (info.networkId === MAINNET_NETWORK_ID) {
    return { ok: false, reason: 'mainnet-network-id (0x4c) addresses are not accepted by the testnet faucet; use a testnet address (zut…/tut…)' };
  }

  if (!info.shielded) {
    if (p.length !== 22) return { ok: false, reason: 'transparent address payload has the wrong length' };
    return { ok: true, address: s, kind: 'transparent-tu' };
  }

  // Unified shielded address: version(1) || network(1) || TLV receivers.
  let pos = 2;
  let lastType = 0;
  let hasOrchard = false;
  let hasPq = false;
  let hasQk = false;
  while (pos < p.length) {
    if (pos + 3 > p.length) return { ok: false, reason: 'shielded address is truncated' };
    const ty = p[pos]!;
    const len = p[pos + 1]! | (p[pos + 2]! << 8);
    pos += 3;
    if (pos + len > p.length) return { ok: false, reason: 'shielded address is truncated' };
    if (ty <= lastType) return { ok: false, reason: 'shielded address has duplicate or out-of-order receivers' };
    lastType = ty;
    if (ty === 1 && len === 43) hasOrchard = true;
    else if (ty === 2 && len === 1602) hasPq = true;
    else if (ty === 3 && len === 32) hasQk = true;
    else if (ty === 4 && len === 20) {
      /* optional transparent receiver */
    } else {
      return { ok: false, reason: 'shielded address has an unknown receiver' };
    }
    pos += len;
  }
  if (!hasOrchard || !hasPq || !hasQk) {
    return { ok: false, reason: 'shielded address needs Orchard + PQ + recovery receivers' };
  }
  return { ok: true, address: s, kind: 'shielded-zu' };
}

/** Decode the bech32m payload of an already-validated Lemonz address (`version||network||data`). */
export function decodeFaucetAddressPayload(
  input: unknown,
): { ok: true; hrp: string; kind: 'shielded-zu' | 'transparent-tu'; payload: Uint8Array } | { ok: false; reason: string } {
  const checked = validateFaucetAddress(input);
  if (!checked.ok) return checked;
  const s = checked.address;
  const sep = s.lastIndexOf('1');
  const hrp = s.slice(0, sep);
  const data: number[] = [];
  for (const ch of s.slice(sep + 1)) data.push(CHARSET.indexOf(ch));
  const bytes = convertBits(data.slice(0, -6), 5, 8, false);
  if (!bytes) return { ok: false, reason: 'address payload is malformed' };
  return { ok: true, hrp, kind: checked.kind, payload: Uint8Array.from(bytes) };
}

/** Extract the 20-byte Ed25519 `account_id` from a testnet transparent `tut…` address (Wave 2A LECT1). */
export function decodeTransparentAccountId(
  input: unknown,
): { ok: true; accountId: Uint8Array; address: string } | { ok: false; reason: string } {
  const checked = validateFaucetAddress(input);
  if (!checked.ok) return checked;
  if (checked.kind !== 'transparent-tu') {
    return { ok: false, reason: 'LECT1 public path requires a transparent tut… address (shielded zut… has no public account_id)' };
  }
  const dec = decodeFaucetAddressPayload(checked.address);
  if (!dec.ok) return dec;
  if (dec.payload.length !== 22) return { ok: false, reason: 'transparent address payload has the wrong length' };
  return { ok: true, accountId: dec.payload.slice(2, 22), address: checked.address };
}

/** Parse the strict faucet claim body: exactly `{"address":"<valid address>"}`. */
export function parseFaucetClaimBody(raw: unknown): { ok: true; address: string } {
  if (raw === null || typeof raw !== 'object' || Array.isArray(raw)) {
    throw new LecError('E-1103', 'INVALID_BODY: body must be a JSON object {"address":"<address>"}');
  }
  const keys = Object.keys(raw as Record<string, unknown>);
  if (keys.length !== 1 || keys[0] !== 'address') {
    throw new LecError('E-1103', 'INVALID_BODY: body must be exactly {"address":"<address>"} with no extra fields');
  }
  const checked = validateFaucetAddress((raw as { address?: unknown }).address);
  if (!checked.ok) throw new LecError('E-1103', `INVALID_ADDRESS: ${checked.reason}`);
  return { ok: true, address: checked.address };
}

// ───────────────────────────── Wire shapes ─────────────────────────────

export interface FaucetClaimResponse {
  ok: true;
  address: string;
  amount_lem: number;
  balance_lem: number;
  claim_id: number;
  cooldown_s: number;
  next_claim_at: number;
  claimed_at: number;
  day_utc: string;
  claims_today: number;
  max_claims_per_day: number;
  testnet_only: true;
}

export interface FaucetBalanceResponse {
  ok: true;
  address: string;
  balance_lem: number;
  claim_count: number;
  last_claim_at: number | null;
  next_claim_at: number | null;
  cooldown_remaining_s: number;
  cooldown_s: number;
  day_utc: string;
  claims_today: number;
  max_claims_per_day: number;
  testnet_only: true;
}

export interface FaucetStatusSummary {
  enabled: boolean;
  drip_lem: number;
  cooldown_s: number;
  max_claims_per_day: number;
  claims_today: number | null;
  total_dripped_lem: number | null;
  testnet_only: true;
}

export function faucetStatusSummary(env: FaucetGateEnv, claimsToday: number | null, totalDripped: number | null): FaucetStatusSummary {
  return {
    enabled: isFaucetEnabled(env),
    drip_lem: FAUCET_DRIP_LEM,
    cooldown_s: FAUCET_COOLDOWN_SECONDS,
    max_claims_per_day: MAX_FAUCET_CLAIMS_PER_DAY,
    claims_today: claimsToday,
    total_dripped_lem: totalDripped,
    testnet_only: true,
  };
}
