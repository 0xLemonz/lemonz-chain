/**
 * Vault client: WebAuthn PRF multi-wrap DEK model (Argon2id password wrap, recovery
 * phrase wrap, credentialId-bound WebAuthn PRF wrap) backed by the WASM `LecVault`
 * session (the DEK never enters JS).
 */
import type { LecWasm } from './wasm';
import { parseJson } from './wasm';
import { LecError } from './errors';
import { VIEWING_KEY_EXPORT_WARNING } from './privacy-sheet';

export interface VaultInfo {
  wraps: string[];
  policyOk: boolean;
  policyCode: string | null;
  hasRecovery: boolean;
  unlocked: boolean;
  vaultId: string;
  createdAt: number;
}

/** Parse `LecVault.info_json()` output into a typed object. */
export function parseVaultInfo(raw: string): VaultInfo {
  const j = parseJson<Record<string, unknown>>(raw);
  if (j.ok !== true) {
    return {
      wraps: [],
      policyOk: false,
      policyCode: typeof j.code === 'string' ? j.code : 'E-0702',
      hasRecovery: false,
      unlocked: false,
      vaultId: '',
      createdAt: 0,
    };
  }
  return {
    wraps: Array.isArray(j.wraps) ? (j.wraps as string[]) : [],
    policyOk: j.policy_ok === true,
    policyCode: typeof j.policy_code === 'string' ? j.policy_code : null,
    hasRecovery: j.has_recovery === true,
    unlocked: j.unlocked === true,
    vaultId: typeof j.vault_id === 'string' ? j.vault_id : '',
    createdAt: typeof j.created_at === 'number' ? j.created_at : 0,
  };
}

/** Client wrapper around the WASM `LecVault` handle. */
type VaultHandle = Awaited<ReturnType<LecWasm['LecVault']['create']>>;

export class VaultClient {
  private constructor(
    private readonly wasm: LecWasm,
    private readonly handle: VaultHandle,
  ) {}

  static async create(
    wasm: LecWasm,
    opts: {
      createdAt: number;
      password?: string;
      recoveryPhrase?: string;
      prfOutputHex?: string;
      credentialId?: string;
      body?: string;
    },
  ): Promise<VaultClient> {
    try {
      const handle = wasm.LecVault.create(
        BigInt(opts.createdAt),
        opts.password ?? '',
        opts.recoveryPhrase ?? '',
        opts.prfOutputHex ?? '',
        opts.credentialId ?? '',
        hexHex(opts.body ?? '{}'),
      );
      return new VaultClient(wasm, handle);
    } catch (e) {
      throw new LecError(extractCode(e), (e as Error).message);
    }
  }

  static async load(wasm: LecWasm, vaultHex: string): Promise<VaultClient> {
    try {
      const handle = wasm.LecVault.fromBytesHex(vaultHex);
      return new VaultClient(wasm, handle);
    } catch (e) {
      throw new LecError(extractCode(e), (e as Error).message);
    }
  }

  info(): VaultInfo {
    return parseVaultInfo(this.handle.info_json());
  }

  isUnlocked(): boolean {
    return this.handle.is_unlocked();
  }

  toBytesHex(): string {
    return this.handle.toBytesHex();
  }

  unlockWithPassword(password: string): void {
    try {
      this.handle.open_password(password);
    } catch (e) {
      throw new LecError(extractCode(e, 'E-0701'), (e as Error).message);
    }
  }

  unlockWithRecovery(phrase: string): void {
    try {
      this.handle.open_recovery(phrase);
    } catch (e) {
      throw new LecError(extractCode(e, 'E-0701'), (e as Error).message);
    }
  }

  unlockWithPrf(prfOutputHex: string, credentialId: string): void {
    try {
      this.handle.openPrf(prfOutputHex, credentialId);
    } catch (e) {
      throw new LecError(extractCode(e, 'E-0703'), (e as Error).message);
    }
  }

  addPasswordWrap(password: string): number {
    try {
      return this.handle.add_password_wrap(password);
    } catch (e) {
      throw new LecError(extractCode(e), (e as Error).message);
    }
  }

  addRecoveryWrap(phrase: string): number {
    try {
      return this.handle.add_recovery_wrap(phrase);
    } catch (e) {
      throw new LecError(extractCode(e), (e as Error).message);
    }
  }

  addPrfWrap(prfOutputHex: string, credentialId: string): number {
    try {
      return this.handle.addPrfWrap(prfOutputHex, credentialId);
    } catch (e) {
      throw new LecError(extractCode(e), (e as Error).message);
    }
  }

  sealBodyJson(value: unknown): void {
    try {
      this.handle.seal_body(hexHex(JSON.stringify(value)));
    } catch (e) {
      throw new LecError(extractCode(e), (e as Error).message);
    }
  }

  readBodyJson<T = unknown>(): T | null {
    try {
      const hex = this.handle.decryptBodyHex();
      return JSON.parse(new TextDecoder().decode(hexBytes(hex))) as T;
    } catch {
      return null;
    }
  }

  lock(): void {
    this.handle.lock();
  }

  free(): void {
    this.handle.free();
  }
}

function extractCode(e: unknown, fallback = 'E-0611'): string {
  const msg = (e as Error)?.message ?? '';
  const m = /E-\d{4}/.exec(msg);
  return m ? m[0] : fallback;
}

function hexHex(text: string): string {
  const bytes = new TextEncoder().encode(text);
  let out = '';
  for (const b of bytes) out += b.toString(16).padStart(2, '0');
  return out;
}

function hexBytes(hex: string): Uint8Array {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return out;
}

// ---------------------------------------------------------------------------------------------
// WebAuthn PRF (real browser API; capability detection is pure and testable)
// ---------------------------------------------------------------------------------------------

export interface PrfEnv {
  credentials?: boolean;
  publicKeyCredential?: boolean;
  clientCapabilitiesPrf?: boolean | null;
  secureContext?: boolean;
}

export interface PrfSupport {
  supported: boolean;
  reason: 'ok' | 'insecure-context' | 'no-webauthn' | 'no-prf-extension' | 'unavailable';
}

/** Pure capability detection for WebAuthn PRF. */
export function detectPrfSupport(env: PrfEnv = {}): PrfSupport {
  const secure = env.secureContext ?? (typeof globalThis !== 'undefined' && (globalThis as { isSecureContext?: boolean }).isSecureContext !== false);
  if (!secure) return { supported: false, reason: 'insecure-context' };
  const creds = env.credentials ?? (typeof navigator !== 'undefined' && !!navigator.credentials);
  const pkc = env.publicKeyCredential ?? (typeof PublicKeyCredential !== 'undefined');
  if (!creds || !pkc) return { supported: false, reason: 'no-webauthn' };
  const cap = env.clientCapabilitiesPrf;
  if (cap === false) return { supported: false, reason: 'no-prf-extension' };
  return { supported: true, reason: 'ok' };
}

/**
 * Wave 6 / P2: honest PRF capability probe before calling `navigator.credentials`.
 * Browsers without the PRF extension used to fail only after a silent ~2.5 s wait;
 * this checks `PublicKeyCredential.getClientCapabilities()` (when available) and
 * answers immediately so the Vault can show E-0703 without waiting.
 */
export async function probePrfSupport(): Promise<PrfSupport> {
  const base = detectPrfSupport();
  if (!base.supported) return base;
  try {
    const PKC = (globalThis as unknown as { PublicKeyCredential?: { getClientCapabilities?: () => Promise<Record<string, boolean>> } }).PublicKeyCredential;
    if (PKC && typeof PKC.getClientCapabilities === 'function') {
      const caps = await Promise.race([
        PKC.getClientCapabilities(),
        new Promise<null>((resolve) => setTimeout(() => resolve(null), 250)),
      ]);
      if (caps && typeof caps === 'object' && 'prf' in caps) {
        return caps.prf === true ? { supported: true, reason: 'ok' } : { supported: false, reason: 'no-prf-extension' };
      }
    }
  } catch {
    /* fall through to the base check */
  }
  return base;
}

/** Curve helper: derive the PRF salt for a vault slot (domain-separated, 32 bytes). */
export function prfSalt(vaultIdHex: string): Uint8Array {
  const enc = new TextEncoder();
  const label = enc.encode('LEC-vault-v1-prf-salt:');
  const id = hexBytes(vaultIdHex.padEnd(64, '0').slice(0, 64));
  const out = new Uint8Array(label.length + id.length);
  out.set(label, 0);
  out.set(id, label.length);
  return out;
}

export interface CreatedPrfCredential {
  credentialId: Uint8Array;
  prfOutput: Uint8Array | null;
}

function b64urlDecode(input: string): Uint8Array {
  const pad = input.replace(/-/g, '+').replace(/_/g, '/');
  const bin = atob(pad + '='.repeat((4 - (pad.length % 4)) % 4));
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function b64urlEncode(bytes: Uint8Array): string {
  let bin = '';
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

export function bytesToHex(bytes: Uint8Array): string {
  let out = '';
  for (const b of bytes) out += b.toString(16).padStart(2, '0');
  return out;
}

/**
 * Create a platform credential with the WebAuthn PRF extension and evaluate the salt.
 * Returns `null` when PRF is not supported (caller falls back to password/recovery).
 */
export async function createPrfCredential(
  rpId: string,
  userName: string,
  displayName: string,
  salt: Uint8Array,
): Promise<CreatedPrfCredential | null> {
  if (!detectPrfSupport().supported) return null;
  try {
    const cred = (await navigator.credentials.create({
      publicKey: {
        rp: { id: rpId, name: 'Lemonz Wallet' },
        user: { id: crypto.getRandomValues(new Uint8Array(16)), name: userName, displayName },
        challenge: crypto.getRandomValues(new Uint8Array(32)),
        pubKeyCredParams: [{ type: 'public-key', alg: -7 }],
        authenticatorSelection: { authenticatorAttachment: 'platform', userVerification: 'required', residentKey: 'preferred' },
        extensions: { prf: { eval: { first: salt } } } as AuthenticationExtensionsClientInputs,
      },
    })) as PublicKeyCredential | null;
    if (!cred) return null;
    const ext = cred.getClientExtensionResults() as { prf?: { enabled?: boolean; results?: { first?: ArrayBuffer } } };
    if (ext.prf?.enabled === false) return null;
    const first = ext.prf?.results?.first;
    return {
      credentialId: new Uint8Array(cred.rawId),
      prfOutput: first ? new Uint8Array(first) : null,
    };
  } catch {
    return null;
  }
}

/** Evaluate the PRF output for an existing credential (unlock step). */
export async function evalPrfAssertion(credentialId: Uint8Array, salt: Uint8Array): Promise<Uint8Array | null> {
  if (!detectPrfSupport().supported) return null;
  try {
    const cred = (await navigator.credentials.get({
      publicKey: {
        challenge: crypto.getRandomValues(new Uint8Array(32)),
        allowCredentials: [{ type: 'public-key', id: credentialId }],
        userVerification: 'required',
        extensions: { prf: { eval: { first: salt } } } as AuthenticationExtensionsClientInputs,
      },
    })) as PublicKeyCredential | null;
    if (!cred) return null;
    const ext = cred.getClientExtensionResults() as { prf?: { results?: { first?: ArrayBuffer } } };
    const first = ext.prf?.results?.first;
    return first ? new Uint8Array(first) : null;
  } catch {
    return null;
  }
}

export { VIEWING_KEY_EXPORT_WARNING };
export { b64urlEncode, b64urlDecode };
