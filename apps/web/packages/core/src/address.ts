/**
 * Client-side address handling (matches `lec-primitives::address` + Rust wallet-core):
 * strict bech32m `zu…`/`tu…` validation, actionable errors distinguishing transparent
 * `tu…` vs shielded `zu…` / network mismatch, and the **Address Poisoning** defense
 * (prefix/suffix lookalike detection with a side-by-side red diff, Jack #311).
 */
import { NETWORKS, type NetworkId } from './tokens';

const CHARSET = 'qpzry9x8gf2tvdw0s3jn54khce6mua7l';
const BECH32M_CONST = 0x2bc830a3;
const MAX_ADDRESS_CHARS = 4096;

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

export type Bech32mError = 'checksum' | 'encoding' | 'too-long';

export function bech32mDecode(s: string): { hrp: string; payload: Uint8Array } | { error: Bech32mError } {
  if (s.length > MAX_ADDRESS_CHARS) return { error: 'too-long' };
  if (s.length === 0 || /[^\x21-\x7e]/.test(s)) return { error: 'encoding' };
  if (s !== s.toLowerCase()) return { error: 'encoding' };
  const sep = s.lastIndexOf('1');
  if (sep <= 0 || sep + 7 > s.length) return { error: 'encoding' };
  const hrp = s.slice(0, sep);
  const dataPart = s.slice(sep + 1);
  const data: number[] = [];
  for (const ch of dataPart) {
    const v = CHARSET.indexOf(ch);
    if (v < 0) return { error: 'encoding' };
    data.push(v);
  }
  const check = [...hrpExpand(hrp), ...data];
  if (polymod(check) !== BECH32M_CONST) return { error: 'checksum' };
  const payload5 = data.slice(0, -6);
  const bytes = convertBits(payload5, 5, 8, false);
  if (!bytes) return { error: 'encoding' };
  return { hrp, payload: Uint8Array.from(bytes) };
}

export function bech32mEncode(hrp: string, payload: Uint8Array): string {
  const data = convertBits(payload, 8, 5, true);
  if (!data) throw new Error('convert_bits');
  const values = [...hrpExpand(hrp), ...data, 0, 0, 0, 0, 0, 0];
  const pm = (polymod(values) ^ BECH32M_CONST) >>> 0;
  let out = hrp + '1';
  for (const d of data) out += CHARSET[d]!;
  for (let i = 0; i < 6; i++) out += CHARSET[(pm >>> (5 * (5 - i))) & 31]!;
  return out;
}

export type AddressKind = 'shielded-zu' | 'transparent-tu';

export interface DestinationOk {
  ok: true;
  kind: AddressKind;
  shielded: boolean;
  transparent: boolean;
  memoAllowed: boolean;
  canonical: string;
  networkId: NetworkId;
}

export interface DestinationErr {
  ok: false;
  code: 'E-0101';
  reason:
    | 'empty'
    | 'whitespace'
    | 'non-ascii'
    | 'uppercase'
    | 'not-lemonz'
    | 'unknown-prefix'
    | 'wrong-network'
    | 'checksum'
    | 'malformed-payload'
    | 'transparent-address';
  message: string;
}

export type DestinationResult = DestinationOk | DestinationErr;

function headerSplit(s: string): { hrp: string; payloadStart: number } | null {
  const sep = s.lastIndexOf('1');
  if (sep <= 0 || sep + 7 > s.length) return null;
  const hrp = s.slice(0, sep);
  if (!/^[a-z]+$/.test(hrp)) return null;
  return { hrp, payloadStart: sep + 1 };
}

/**
 * Validate a `zu…`/`tu…` destination for `networkId` with actionable errors.
 * Mirrors `lec_wallet_core::address::validate_destination`.
 */
export function validateDestination(address: string, networkId: NetworkId): DestinationResult {
  const net = NETWORKS[networkId];
  const fail = (reason: DestinationErr['reason'], message: string): DestinationErr => ({
    ok: false,
    code: 'E-0101',
    reason,
    message,
  });
  if (address.length === 0) return fail('empty', 'Address is empty — paste or scan a Lemonz address.');
  if (address.length > MAX_ADDRESS_CHARS)
    return fail('malformed-payload', 'Address is longer than 4,096 characters.');
  if (/\s/.test(address))
    return fail('whitespace', 'Address contains spaces or newlines — remove them and retry.');
  if (/[^\x21-\x7e]/.test(address))
    return fail('non-ascii', 'Address contains non-ASCII characters — copy it again as plain text.');
  if (/[A-Z]/.test(address))
    return fail('uppercase', 'bech32m addresses must be lowercase — do not mix upper and lower case.');

  const hdr = headerSplit(address);
  if (!hdr) return fail('not-lemonz', "Not a Lemonz address (missing the bech32m '1' separator).");

  const transparentHrps = ['tu', 'tut', 'tud', 'tur'];
  const shieldedHrps = ['zu', 'zut', 'zud', 'zur'];
  const isTu = transparentHrps.includes(hdr.hrp);
  const isZu = shieldedHrps.includes(hdr.hrp);

  if (!isTu && !isZu) {
    return fail(
      'not-lemonz',
      'This is not a Lemonz address — Lemonz uses zu… (shielded) or tu… (transparent).',
    );
  }
  const expectedHrp = isTu ? net.tuHrp : net.zuHrp;
  if (hdr.hrp !== expectedHrp) {
    return fail(
      'wrong-network',
      isTu
        ? `Transparent address belongs to a different network (${hdr.hrp}… on ${net.name}) — switch network or paste the matching ${net.tuHrp}… address.`
        : `Shielded address belongs to a different network (${hdr.hrp}… on ${net.name}) — switch network or paste the matching ${net.zuHrp}… address.`,
    );
  }
  const dec = bech32mDecode(address);
  if ('error' in dec) {
    if (dec.error === 'checksum') {
      return fail(
        'checksum',
        isTu
          ? 'Transparent tu… address checksum failed — a character was likely mistyped.'
          : 'Shielded zu… address checksum failed — a character was likely mistyped.',
      );
    }
    return fail(
      'malformed-payload',
      isTu
        ? 'Transparent tu… address is malformed — recopy it from the sender.'
        : 'Shielded zu… address is malformed — recopy the full address.',
    );
  }
  const p = dec.payload;
  if (p.length < 2 || p[0] !== 1) {
    return fail('malformed-payload', 'Unsupported address version.');
  }
  if (p[1] !== networkId) {
    return fail(
      'wrong-network',
      `Address belongs to a different network (network id 0x${p[1]!.toString(16)}) — switch network.`,
    );
  }
  if (isTu) {
    if (p.length !== 22) {
      return fail('malformed-payload', 'Transparent tu… address payload has the wrong length.');
    }
    return {
      ok: true,
      kind: 'transparent-tu',
      shielded: false,
      transparent: true,
      memoAllowed: false,
      canonical: bech32mEncode(net.tuHrp, p),
      networkId,
    };
  }
  // Unified shielded address payload: version(1) || network(1) || TLV receivers.
  let pos = 2;
  let lastType = 0;
  let hasOrchard = false;
  let hasPq = false;
  let hasQk = false;
  while (pos < p.length) {
    if (pos + 3 > p.length) return fail('malformed-payload', 'Shielded zu… address is truncated.');
    const ty = p[pos]!;
    const len = p[pos + 1]! | (p[pos + 2]! << 8);
    pos += 3;
    if (pos + len > p.length) return fail('malformed-payload', 'Shielded zu… address is truncated.');
    if (ty <= lastType) {
      return fail('malformed-payload', 'Shielded zu… address has duplicate or out-of-order receivers.');
    }
    lastType = ty;
    if (ty === 1 && len === 43) hasOrchard = true;
    else if (ty === 2 && len === 1602) hasPq = true;
    else if (ty === 3 && len === 32) hasQk = true;
    else if (ty === 4 && len === 20) {
      /* optional transparent receiver */
    } else {
      return fail('malformed-payload', 'Shielded zu… address has an unknown receiver.');
    }
    pos += len;
  }
  if (!hasOrchard || !hasPq || !hasQk) {
    return fail(
      'malformed-payload',
      'Shielded zu… address is incomplete — it needs Orchard + PQ + recovery receivers; recopy the full address.',
    );
  }
  return {
    ok: true,
    kind: 'shielded-zu',
    shielded: true,
    transparent: false,
    memoAllowed: true,
    canonical: bech32mEncode(net.zuHrp, p),
    networkId,
  };
}

/** Quick shielded check (lightweight, for search boxes). */
export function looksShielded(address: string): boolean {
  const t = address.toLowerCase();
  return t.startsWith('zu1') || t.startsWith('zut1') || t.startsWith('zud1') || t.startsWith('zur1');
}

/** Middle-truncated display (visual aid only; copy copies the full value). */
export function shortAddress(addr: string, head = 10, tail = 8): string {
  if (addr.length <= head + tail + 3) return addr;
  return `${addr.slice(0, head)}…${addr.slice(-tail)}`;
}

// ---------------------------------------------------------------------------------------------
// Address Poisoning (Jack #311)
// ---------------------------------------------------------------------------------------------

export interface DiffCell {
  candidate: string | null;
  previous: string | null;
  differs: boolean;
}

export interface PoisoningFinding {
  previous: string;
  candidate: string;
  sharedPrefix: number;
  sharedSuffix: number;
  reason: string;
  diff: DiffCell[];
}

function payloadOf(s: string): { header: string; payload: string } {
  const i = s.lastIndexOf('1');
  if (i < 0) return { header: '', payload: s };
  return { header: s.slice(0, i + 1), payload: s.slice(i + 1) };
}

function commonPrefix(a: string, b: string): number {
  const n = Math.min(a.length, b.length);
  let i = 0;
  while (i < n && a.charCodeAt(i) === b.charCodeAt(i)) i++;
  return i;
}

function commonSuffix(a: string, b: string): number {
  const n = Math.min(a.length, b.length);
  let i = 0;
  while (i < n && a.charCodeAt(a.length - 1 - i) === b.charCodeAt(b.length - 1 - i)) i++;
  return i;
}

export function buildAddressDiff(candidate: string, previous: string): DiffCell[] {
  const n = Math.max(candidate.length, previous.length);
  const out: DiffCell[] = [];
  for (let i = 0; i < n; i++) {
    const c = i < candidate.length ? candidate[i]! : null;
    const p = i < previous.length ? previous[i]! : null;
    out.push({ candidate: c, previous: p, differs: c !== p });
  }
  return out;
}

/**
 * Flag a new destination that mimics a previously used address with a vanity
 * prefix/suffix. Thresholds mirror `lec_wallet_core::address::check_address_poisoning`:
 * `(prefix >= 10 && suffix >= 6) || prefix >= 14` over the payload after the separator.
 */
export function checkAddressPoisoning(
  candidate: string,
  history: readonly string[],
): PoisoningFinding | null {
  const c = payloadOf(candidate);
  let best: PoisoningFinding | null = null;
  for (const prev of history) {
    if (prev === candidate) continue;
    const p = payloadOf(prev);
    if (c.header !== p.header) continue;
    const cp = commonPrefix(c.payload, p.payload);
    const cs = commonSuffix(c.payload, p.payload);
    const minLen = Math.min(c.payload.length, p.payload.length);
    if (cp + cs > minLen) continue;
    if (!((cp >= 10 && cs >= 6) || cp >= 14)) continue;
    const finding: PoisoningFinding = {
      previous: prev,
      candidate,
      sharedPrefix: cp,
      sharedSuffix: cs,
      reason:
        cp >= 10 && cs >= 6
          ? 'shares both prefix and suffix with a previously used address'
          : 'shares a long prefix with a previously used address',
      diff: buildAddressDiff(candidate, prev),
    };
    if (
      !best ||
      finding.sharedPrefix + finding.sharedSuffix > best.sharedPrefix + best.sharedSuffix
    ) {
      best = finding;
    }
  }
  return best;
}
