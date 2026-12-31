/**
 * Explorer URL safety + local-only decode (Agent #314, steering #4).
 *
 * * NEVER place `viewkey`, `txid`, memo plaintext or secrets in the URL query string
 *   or browser history: decoded inputs live in in-memory module state only.
 * * Any incoming URL with sensitive query/hash params is sanitized via
 *   `history.replaceState` before React renders.
 * * All memo/tx decoding happens locally in WASM (compact JSON from `/v1/compact`);
 *   the explorer never calls `/v1/tx/{txid}`.
 */
import { bech32mDecode } from './address';

const SECRET_PARAM_KEYS = ['viewkey', 'view_key', 'ivk', 'ovk', 'fvk', 'seed', 'mnemonic', 'tx_key', 'spend_key', 'memo', 'txid', 'tx', 'wtxid'];

export interface ExplorerRoute {
  name: 'home' | 'block' | 'tx' | 'mempool' | 'verify' | 'epoch' | 'dex' | 'tokens';
  height?: number;
}

export interface LocalDecodeState {
  kind: 'compact-tx' | 'compact-block' | 'memo' | 'uri';
  rawInput: string;
  parsed?: unknown;
  errorCode?: string;
}

/** In-memory decode state (never serialized to URL/history/storage). */
let localDecode: LocalDecodeState | null = null;

export function setLocalDecode(state: LocalDecodeState | null): void {
  localDecode = state;
}

export function getLocalDecode(): LocalDecodeState | null {
  return localDecode ? { ...localDecode } : null;
}

/** Build an explorer route path WITHOUT any query string. */
export function explorerPath(route: ExplorerRoute): string {
  switch (route.name) {
    case 'home':
      return '/';
    case 'block':
      return route.height !== undefined ? `/block/${encodeURIComponent(String(route.height))}` : '/blocks';
    case 'tx':
      return '/tx';
    case 'mempool':
      return '/mempool';
    case 'verify':
      return '/verify';
    case 'epoch':
      return '/epoch';
    case 'dex':
      return '/dex';
    case 'tokens':
      return '/tokens';
  }
}

/** Return the list of sensitive parameter keys present in a URL (query or hash). */
export function findSensitiveUrlParams(url: string): string[] {
  let u: URL;
  try {
    u = new URL(url, 'https://lec.local');
  } catch {
    return [];
  }
  const found: string[] = [];
  for (const key of u.searchParams.keys()) {
    const lk = key.toLowerCase();
    if (SECRET_PARAM_KEYS.some((s) => lk === s || lk.includes(s))) found.push(key);
  }
  const hash = u.hash.replace(/^#/, '');
  if (hash) {
    const q = hash.includes('?') ? hash.slice(hash.indexOf('?') + 1) : '';
    if (hash.includes('=') || q) {
      for (const pair of q.split('&')) {
        const k = pair.split('=')[0]?.toLowerCase() ?? '';
        if (k && SECRET_PARAM_KEYS.some((s) => k === s || k.includes(s))) found.push(`#${k}`);
      }
      if (!q && SECRET_PARAM_KEYS.some((s) => hash.toLowerCase().includes(s))) found.push('#hash');
    }
  }
  return found;
}

/** True if a URL is safe to place in history (no secret query/hash params). */
export function isSafeExplorerUrl(url: string): boolean {
  return findSensitiveUrlParams(url).length === 0;
}

/** Assert and throw if a URL carries secret parameters (used in tests/CI). */
export function assertNoSecretsInUrl(url: string): void {
  const found = findSensitiveUrlParams(url);
  if (found.length) {
    throw new Error(`explorer URL must not contain sensitive parameters: ${found.join(', ')}`);
  }
}

export interface HistoryLike {
  replaceState(data: unknown, unused: string, url?: string | URL | null): void;
}

/**
 * On load, strip any sensitive query/hash from the current location using
 * `replaceState` so the browser history never keeps them.
 */
export function sanitizeExplorerLocation(
  loc: { pathname: string; search: string; hash: string },
  history: HistoryLike,
): boolean {
  const current = `${loc.pathname}${loc.search}${loc.hash}`;
  if (isSafeExplorerUrl(current)) return false;
  const clean = current.split('?')[0]!.split('#')[0] ?? '/';
  history.replaceState(null, '', clean || '/');
  return true;
}

/** Local decode helpers (pure, no network). */

export interface DecodedCompactTx {
  txid: string;
  feeLem: string;
  actionSlots: number;
  actions: Array<{
    index: number;
    cmx: string;
    viewTag: string | null;
    ephemeralKey: string | null;
    nullifier: string | null;
    ephemeralKeyPresent: boolean;
    ciphertextBytes: number;
    prefixOnly: boolean;
  }>;
}

function isHex(s: string): boolean {
  return /^[0-9a-f]*$/i.test(s) && s.length % 2 === 0;
}

function hexLen(s: unknown): number {
  return typeof s === 'string' && isHex(s) ? s.length / 2 : 0;
}

/** Decode one compact tx JSON object locally (never fetched by txid). */
export function decodeCompactTxLocal(txJson: unknown): { ok: true; tx: DecodedCompactTx } | { ok: false; code: string } {
  if (!txJson || typeof txJson !== 'object') return { ok: false, code: 'E-0611' };
  const t = txJson as Record<string, unknown>;
  const txid = typeof t.txid === 'string' ? t.txid : '';
  if (!txid || !isHex(txid)) return { ok: false, code: 'E-0611' };
  const rawActions = Array.isArray(t.actions) ? t.actions : [];
  const actions = rawActions.map((a, i) => {
    const o = (a ?? {}) as Record<string, unknown>;
    const ct = o.enc_ciphertext;
    const prefix = o.enc_ciphertext_prefix;
    const ctBytes = hexLen(ct);
    const prefixBytes = hexLen(prefix);
    return {
      index: i,
      cmx: typeof o.cmx === 'string' ? o.cmx : '',
      viewTag: typeof o.view_tag === 'number' ? `0x${o.view_tag.toString(16).padStart(2, '0')}` : null,
      ephemeralKey: typeof o.ephemeral_key === 'string' ? o.ephemeral_key : null,
      nullifier: typeof o.nullifier === 'string' ? o.nullifier : null,
      ephemeralKeyPresent: typeof o.ephemeral_key === 'string' && o.ephemeral_key.length === 64,
      ciphertextBytes: ctBytes || prefixBytes,
      prefixOnly: ctBytes === 0 && prefixBytes > 0,
    };
  });
  return {
    ok: true,
    tx: {
      txid,
      feeLem: typeof t.fee_lem === 'number' ? String(t.fee_lem) : '0',
      actionSlots: typeof t.action_slots === 'number' ? t.action_slots : rawActions.length,
      actions,
    },
  };
}

/** Decode a hex memo into UTF-8 text (lossy) locally; returns null on invalid hex. */
export function decodeMemoHexLocal(hex: string): { ok: true; text: string; bytes: number } | { ok: false; code: string } {
  if (!isHex(hex)) return { ok: false, code: 'E-0611' };
  const bytes = new Uint8Array(hex.length / 2);
  for (let i = 0; i < bytes.length; i++) bytes[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  let text: string;
  try {
    text = new TextDecoder('utf-8', { fatal: false }).decode(bytes);
  } catch {
    return { ok: false, code: 'E-0611' };
  }
  // Strip NUL padding only for display.
  return { ok: true, text: text.replace(/\0+$/, ''), bytes: bytes.length };
}

/** Human-readable key fingerprints for disclosure verification (no secret shown). */
export function viewingKeyFingerprintHex(fvkHex: string): string | null {
  if (!isHex(fvkHex) || fvkHex.length < 64) return null;
  return fvkHex.slice(0, 16) + '…' + fvkHex.slice(-8);
}

/** Validate that an address string embedded in decoded output is sane (sanity helper). */
export function decodeZuHrp(address: string): string | null {
  const d = bech32mDecode(address);
  return 'error' in d ? null : d.hrp;
}

/**
 * Security headers / URL policy check for explorer routes: no analytics allowed on
 * sensitive routes (decode/verify). Returns whether analytics may load.
 */
export function analyticsAllowedOnRoute(routeName: ExplorerRoute['name']): boolean {
  return routeName === 'home';
}
