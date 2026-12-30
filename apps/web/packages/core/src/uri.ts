/**
 * Strict ZIP-321 (`lec-uri`) parser/builder (mirrors `lec-primitives::uri`).
 * `lemonz:<zu|tu>?amount=<decimal>&memo=<base64url>&message=<percent>&req-<key>=<value>`
 */
import { validateDestination } from './address';
import type { DestinationOk } from './address';
import type { NetworkId } from './tokens';
import { stripDangerousBidi } from './sanitize';

export const MAX_URI_BYTES = 4096;
export const MAX_URI_MEMO_BYTES = 1024;
export const MAX_URI_MESSAGE_BYTES = 256;

export interface ParsedUri {
  address: string;
  destination: DestinationOk;
  amountLem: bigint | null;
  memo: Uint8Array | null;
  message: string | null;
  required: Array<[string, string]>;
}

export type UriParseResult =
  | { ok: true; uri: ParsedUri }
  | { ok: false; code: string; message: string; action: string };

const B64URL = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';

export function base64UrlEncodeUnpadded(bytes: Uint8Array): string {
  let out = '';
  let acc = 0;
  let bits = 0;
  for (const b of bytes) {
    acc = (acc << 8) | b;
    bits += 8;
    while (bits >= 6) {
      bits -= 6;
      out += B64URL[(acc >>> bits) & 63]!;
    }
  }
  if (bits > 0) out += B64URL[(acc << (6 - bits)) & 63]!;
  return out;
}

export function base64UrlDecodeStrict(s: string): Uint8Array | null {
  if (s.includes('=')) return null;
  if (s.length % 4 === 1) return null;
  const out: number[] = [];
  let acc = 0;
  let bits = 0;
  for (const ch of s) {
    const v = B64URL.indexOf(ch);
    if (v < 0) return null;
    acc = (acc << 6) | v;
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      out.push((acc >>> bits) & 0xff);
    }
  }
  if (bits > 0 && (acc & ((1 << bits) - 1)) !== 0) return null;
  return Uint8Array.from(out);
}

export function formatAmountLem(lem: bigint): string {
  const whole = lem / 100_000_000n;
  const frac = lem % 100_000_000n;
  if (frac === 0n) return whole.toString();
  const fs = frac.toString().padStart(8, '0').replace(/0+$/, '');
  return `${whole.toString()}.${fs}`;
}

export function parseAmountLem(s: string): bigint | null {
  if (!s || !/^[0-9.]+$/.test(s)) return null;
  const parts = s.split('.');
  if (parts.length > 2) return null;
  const [intPart = '', fracPart] = parts;
  if (!intPart) return null; // ".5" non-canonical
  if (intPart.length > 1 && intPart.startsWith('0')) return null;
  if (fracPart !== undefined) {
    if (fracPart.length === 0) return null; // "1." non-canonical
    if (fracPart.length > 8) return null;
  }
  let whole: bigint;
  try {
    whole = BigInt(intPart);
  } catch {
    return null;
  }
  const frac = fracPart ? BigInt(fracPart.padEnd(8, '0')) : 0n;
  const lem = whole * 100_000_000n + frac;
  if (lem <= 0n || lem > 0xffffffffffffffffn) return null;
  return lem;
}

function percentDecode(s: string): string | null {
  try {
    return decodeURIComponent(s);
  } catch {
    return null;
  }
}

function percentEncode(s: string): string {
  const bytes = new TextEncoder().encode(s);
  let out = '';
  for (const b of bytes) {
    const c = String.fromCharCode(b);
    if (/[A-Za-z0-9\-._~]/.test(c)) out += c;
    else out += '%' + b.toString(16).toUpperCase().padStart(2, '0');
  }
  return out;
}

const FORBIDDEN_KEYS = ['view_key', 'viewkey', 'spend_key', 'seed', 'tx_key', 'ivk', 'ovk'];

export function parseUri(raw: string, networkId: NetworkId): UriParseResult {
  const fail = (code: string, message: string, action: string): UriParseResult => ({
    ok: false,
    code,
    message,
    action,
  });
  if (raw.length > MAX_URI_BYTES) return fail('E-0107', 'URI is longer than 4 KiB.', 'Ask the sender to share the address again.');
  if (/[^\x00-\x7f]/.test(raw)) return fail('E-0107', 'URI must be ASCII.', 'Re-scan the QR code.');
  if (raw.includes('#')) return fail('E-0107', 'URI fragments are not allowed.', 'Ask the sender to share the address again.');
  if (!raw.startsWith('lemonz:')) {
    return fail('E-0107', "URI scheme must be lemonz:.", 'Ask the sender for a lemonz: URI or the address.');
  }
  const rest = raw.slice('lemonz:'.length);
  const qIdx = rest.indexOf('?');
  const addrStr = qIdx >= 0 ? rest.slice(0, qIdx) : rest;
  const query = qIdx >= 0 ? rest.slice(qIdx + 1) : null;
  if (!addrStr) return fail('E-0107', 'URI is missing the address.', 'Ask the sender to share the address again.');
  const dest = validateDestination(addrStr, networkId);
  if (!dest.ok) return fail(dest.code, dest.message, 'Re-copy the address from the sender.');
  if (query === '') return fail('E-0107', 'URI has an empty query.', 'Ask the sender to share the address again.');

  let amountLem: bigint | null = null;
  let memo: Uint8Array | null = null;
  let message: string | null = null;
  const required: Array<[string, string]> = [];
  if (query) {
    const seen = new Set<string>();
    for (const pair of query.split('&')) {
      if (!pair) return fail('E-0107', 'URI has an empty query parameter.', 'Re-scan the QR code.');
      const eq = pair.indexOf('=');
      if (eq <= 0) return fail('E-0107', 'URI query parameter is malformed.', 'Re-scan the QR code.');
      const key = pair.slice(0, eq);
      const value = pair.slice(eq + 1);
      if (seen.has(key)) return fail('E-0105', `Duplicate parameter: ${key}`, 'Do not pay this URI.');
      seen.add(key);
      const lowerKey = key.toLowerCase();
      if (FORBIDDEN_KEYS.some((k) => lowerKey.includes(k))) {
        return fail('E-0105', 'URI contains a secret key parameter — rejected.', 'Do not pay this URI.');
      }
      switch (key) {
        case 'amount': {
          if (amountLem !== null) return fail('E-0105', 'Duplicate amount.', 'Do not pay this URI.');
          const v = parseAmountLem(value);
          if (v === null) {
            return fail(
              'E-0106',
              'URI amount is invalid — plain digits with at most 8 decimals, > 0.',
              'Ask the sender for a corrected URI.',
            );
          }
          amountLem = v;
          break;
        }
        case 'memo': {
          if (dest.transparent) {
            return fail(
              'E-0103',
              'Memo is not allowed on a transparent tu… address.',
              'Ask the recipient for a shielded zu… address.',
            );
          }
          const m = base64UrlDecodeStrict(value);
          if (!m || m.length > MAX_URI_MEMO_BYTES) {
            return fail('E-0104', 'URI memo is not valid unpadded base64url or is too large.', 'Ask the sender for a corrected URI.');
          }
          memo = m;
          break;
        }
        case 'message': {
          const msg = percentDecode(value);
          if (msg === null || new TextEncoder().encode(msg).length > MAX_URI_MESSAGE_BYTES) {
            return fail('E-0106', 'URI message is invalid UTF-8 or too long.', 'Ask the sender for a corrected URI.');
          }
          // Bidi/zero-width spoof controls are stripped before the message reaches the UI
          // (Persian ZWNJ U+200C is preserved).
          message = stripDangerousBidi(msg);
          break;
        }
        case 'req-memo-hash':
        case 'req-expiry': {
          required.push([key, value]);
          break;
        }
        default:
          return fail(
            'E-0105',
            `Unknown or unexecutable URI parameter: ${key}`,
            'Do not pay this URI; this wallet does not support that requirement.',
          );
      }
    }
  }
  return {
    ok: true,
    uri: {
      address: dest.canonical,
      destination: dest,
      amountLem,
      memo,
      message,
      required,
    },
  };
}

export interface BuildUriParts {
  address: string;
  networkId: NetworkId;
  amountLem?: bigint | null;
  memo?: Uint8Array | null;
  message?: string | null;
}

export function buildUri(parts: BuildUriParts): { ok: true; uri: string } | { ok: false; code: string; message: string } {
  const dest = validateDestination(parts.address, parts.networkId);
  if (!dest.ok) return { ok: false, code: dest.code, message: dest.message };
  const params: string[] = [];
  if (parts.amountLem !== undefined && parts.amountLem !== null) {
    if (parts.amountLem <= 0n) return { ok: false, code: 'E-0106', message: 'Amount must be > 0.' };
    params.push(`amount=${formatAmountLem(parts.amountLem)}`);
  }
  if (parts.memo && parts.memo.length > 0) {
    if (dest.transparent) {
      return { ok: false, code: 'E-0103', message: 'Memo is not allowed on a transparent tu… address.' };
    }
    if (parts.memo.length > MAX_URI_MEMO_BYTES) {
      return { ok: false, code: 'E-0104', message: 'Memo is larger than 1,024 bytes.' };
    }
    params.push(`memo=${base64UrlEncodeUnpadded(parts.memo)}`);
  }
  if (parts.message && parts.message.length > 0) {
    const cleanMessage = stripDangerousBidi(parts.message);
    if (new TextEncoder().encode(cleanMessage).length > MAX_URI_MESSAGE_BYTES) {
      return { ok: false, code: 'E-0106', message: 'Message is longer than 256 bytes.' };
    }
    params.push(`message=${percentEncode(cleanMessage)}`);
  }
  const uri = `lemonz:${dest.canonical}${params.length ? '?' + params.join('&') : ''}`;
  if (uri.length > MAX_URI_BYTES) return { ok: false, code: 'E-0107', message: 'URI is longer than 4 KiB.' };
  return { ok: true, uri };
}
