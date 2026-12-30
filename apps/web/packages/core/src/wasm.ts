/**
 * WASM loader + capability detection for `lec_wasm` (Rust core built for
 * `wasm32-unknown-unknown`).
 *
 * COOP/COEP + Safari WASM memory cap (Suçuk #312):
 * * multi-thread (`wasm-bindgen-rayon`) requires `crossOriginIsolated` and
 *   `SharedArrayBuffer`; otherwise a **single-thread fallback** is used;
 * * the web wallet caps WASM linear memory at **512 MB** (Safari-safe), well below the
 *   native 4 GiB ceiling — proving-heavy calls are offered via the desktop wallet when
 *   the cap is insufficient.
 */
import initWasm, * as wasmExports from './wasm/pkg/lec_wasm.js';

export type LecWasm = typeof wasmExports;

export const WEB_WASM_MEMORY_CAP_BYTES = 512 * 1024 * 1024;

export interface WasmCapabilities {
  crossOriginIsolated: boolean;
  sharedArrayBuffer: boolean;
  threads: 'multi-thread' | 'single-thread-fallback';
  memoryCapBytes: number;
  webAuthnPrfAvailable: boolean;
  opfsAvailable: boolean;
  secureContext: boolean;
}

export interface CapabilityEnv {
  crossOriginIsolated?: boolean;
  sharedArrayBuffer?: boolean;
  webAuthn?: boolean;
  storageGetDirectory?: boolean;
  isSecureContext?: boolean;
}

/** Pure capability detection (testable with an injected env). */
export function detectWasmCapabilities(env: CapabilityEnv = {}): WasmCapabilities {
  const coi =
    env.crossOriginIsolated ??
    (typeof globalThis !== 'undefined' && (globalThis as { crossOriginIsolated?: boolean }).crossOriginIsolated === true);
  const sab =
    env.sharedArrayBuffer ?? (typeof SharedArrayBuffer !== 'undefined');
  const webAuthn =
    env.webAuthn ??
    (typeof navigator !== 'undefined' && !!navigator.credentials);
  const opfs =
    env.storageGetDirectory ??
    (typeof navigator !== 'undefined' &&
      !!navigator.storage &&
      typeof (navigator.storage as { getDirectory?: unknown }).getDirectory === 'function');
  const secure =
    env.isSecureContext ??
    (typeof globalThis !== 'undefined' && (globalThis as { isSecureContext?: boolean }).isSecureContext !== false);
  return {
    crossOriginIsolated: coi,
    sharedArrayBuffer: sab,
    threads: coi && sab ? 'multi-thread' : 'single-thread-fallback',
    memoryCapBytes: WEB_WASM_MEMORY_CAP_BYTES,
    webAuthnPrfAvailable: webAuthn && secure,
    opfsAvailable: opfs,
    secureContext: secure,
  };
}

let loaded: LecWasm | null = null;
let loading: Promise<LecWasm> | null = null;

/** Load the WASM module in a browser (fetches `lec_wasm_bg.wasm` next to the JS glue). */
export async function loadWasm(): Promise<LecWasm> {
  if (loaded) return loaded;
  if (!loading) {
    loading = initWasm()
      .then(() => {
        loaded = wasmExports;
        return wasmExports;
      })
      .catch((err) => {
        loading = null;
        throw err;
      });
  }
  return loading;
}

/** Initialize WASM from explicit bytes (Node tests / bundlers with inlined wasm). */
export async function initWasmFromBytes(bytes: BufferSource | WebAssembly.Module): Promise<LecWasm> {
  if (loaded) return loaded;
  // Single-flight guard (same as loadWasm): concurrent callers share one init.
  if (!loading) {
    loading = initWasm({ module_or_path: bytes as BufferSource })
      .then(() => {
        loaded = wasmExports;
        return wasmExports;
      })
      .catch((err) => {
        loading = null;
        throw err;
      });
  }
  return loading;
}

export function isWasmLoaded(): boolean {
  return loaded !== null;
}

/** Reset the module state (tests only). */
export function __resetWasmForTests(): void {
  loaded = null;
  loading = null;
}

/** Safe JSON parse of WASM string output. */
export function parseJson<T = Record<string, unknown>>(raw: string): T {
  try {
    return JSON.parse(raw) as T;
  } catch {
    return { ok: false, code: 'E-0611', message: 'invalid WASM response' } as T;
  }
}
