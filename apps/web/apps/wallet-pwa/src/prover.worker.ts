/**
 * Phase 8B Wave 7C-4 + Phase 9B Wave 2C — dedicated same-origin **shielded prover
 * Web Worker** (`worker-src 'self'`, no `blob:`).
 *
 * Runs the real `lec-shielded-prover-wasm` (rebuilt in Wave 2A with BOTH circuit
 * versions): `ShieldedActionCircuit<2>` (v1, `LECW1` → 404 B `LECS1`) and
 * `ShieldedActionCircuitV2<2>` (v2, `LECW2` → 484 B `LECS2`).
 *
 * v1 flow (`msg.version` absent/1):
 *   1. `downloading_pk`: Cache API warm hit (`lec-shielded-prover-v1`) OR lazy
 *      fetch of `/prover/pk2_shielded_compressed.bin` + SHA-256 pin (`e7107e87…`),
 *      `decompress_and_serialize_pk` (cold ~14 s) + best-effort cache store.
 *   2. `preparing_witness`: validate the 2,555 B `LECW1` witness.
 *   3. `proving_groth16`: `prove_shielded_bundle_lecs1(witness)` → 404 B `LECS1`.
 *
 * v2 flow (`msg.version === 2`):
 *   1. `downloading_pk`: Cache API warm hit (`lec-shielded-prover-v2`, 15,377,904 B
 *      uncompressed frame verified by SHA-256) OR lazy fetch of
 *      `/prover/pk2_v2_shielded_compressed.bin` (7,688,976 B, pin `205fa4b3…`),
 *      `prover_init_pk_v2(2, compressed, true)` (pin + validated deserialize inside
 *      the wasm against `vk2_v2 ∈ 0e246ab9…`), then `prover_pk_uncompressed_v2(2)`
 *      verified against the uncompressed pin and cached best-effort.
 *   2. `preparing_witness`: validate the 2,667 B `LECW2` witness.
 *   3. `proving_groth16`: `prove_shielded_bundle_lecs2(witness)` → 484 B `LECS2`.
 *
 * `cancel()` on the main thread calls `worker.terminate()`, immediately freeing the
 * WASM linear memory.
 */
import {
  LECW1_K2_WITNESS_BYTES,
  LECW2_K2_WITNESS_BYTES,
  LECW3F_K2_WITNESS_BYTES,
  LECW3_K2_WITNESS_BYTES,
  LECS2_K2_BUNDLE_BYTES,
  LECM3_BUNDLE_BYTES,
  LECS3_K2_BUNDLE_BYTES,
  MINT_NOTE_BUNDLE_BYTES,
  LEMW3_WITNESS_BYTES,
  PK2_CACHE_NAME,
  PK2_CACHE_URL,
  PK2_COMPRESSED_BYTES,
  PK2_SHA256_PIN,
  PK2_UNCOMPRESSED_BYTES,
  PK2_UNCOMPRESSED_SHA256_PIN,
  PK2_V2_CACHE_NAME,
  PK2_V2_CACHE_URL,
  PK2_V2_COMPRESSED_BYTES,
  PK2_V2_SHA256_PIN,
  PK2_V2_UNCOMPRESSED_BYTES,
  PK2_V2_UNCOMPRESSED_SHA256_PIN,
  PK2_V3_CACHE_NAME,
  PK2_V3_CACHE_URL,
  PK2_V3_COMPRESSED_BYTES,
  PK2_V3_SHA256_PIN,
  PK2_V3_UNCOMPRESSED_BYTES,
  PK2_V3_UNCOMPRESSED_SHA256_PIN,
  PK_MINT_V3_CACHE_NAME,
  PK_MINT_V3_CACHE_URL,
  PK_MINT_V3_COMPRESSED_BYTES,
  PK_MINT_V3_SHA256_PIN,
  PK_MINT_V3_UNCOMPRESSED_BYTES,
  PK_MINT_V3_UNCOMPRESSED_SHA256_PIN,
  PROVER_PK_URL,
  PROVER_PK_V2_URL,
  PROVER_PK_V3_URL,
  PROVER_PK_MINT_V3_URL,
  PROVER_WASM_BIN_URL,
  PROVER_WASM_JS_URL,
  ProverError,
  VK2_SHA256_PIN,
  VK2_V2_SHA256_PIN,
  VK2_V3_SHA256_PIN,
  VK_MINT_V3_SHA256_PIN,
  encodePkCacheFrame,
  sha256HexOf,
  verifyPkCacheFrame,
  type ProverCircuit,
  type ProverEventMsg,
  type ProverRequestMsg,
  type ProverStageMsg,
  type ProverWasmModule,
} from './prover-protocol';

const LECW1_MAGIC = 'LECW1';
const LECW2_MAGIC = 'LECW2';
const LECW3_MAGIC = 'LECW3';
const LECW3F_MAGIC = 'LECW3F';

interface WorkerScopeLike {
  onmessage: ((ev: MessageEvent) => void) | null;
  postMessage(message: unknown, transfer?: Transferable[]): void;
}

const scope = self as unknown as WorkerScopeLike;

let wasmModule: ProverWasmModule | null = null;

async function loadWasm(): Promise<ProverWasmModule> {
  if (wasmModule) return wasmModule;
  // Static runtime URL served from `/prover/` (copied verbatim from the built pkg).
  const modUrl: string = PROVER_WASM_JS_URL;
  const mod = (await import(/* @vite-ignore */ modUrl)) as ProverWasmModule;
  await mod.default({ module_or_path: PROVER_WASM_BIN_URL });
  if (mod.pk_sha256_pin() !== PK2_SHA256_PIN) {
    throw new ProverError('E-1109', 'PK_PIN_MISMATCH: wasm pk pin differs from the wallet constant');
  }
  if (mod.pk_uncompressed_sha256_pin() !== PK2_UNCOMPRESSED_SHA256_PIN) {
    throw new ProverError('E-1109', 'PK_PIN_MISMATCH: wasm uncompressed pk pin differs');
  }
  if (mod.vk2_sha256_pin() !== VK2_SHA256_PIN) {
    throw new ProverError('E-1109', 'VK_PIN_MISMATCH: wasm vk2 pin differs');
  }
  // Phase 9B v2 pins (same wasm binary).
  if (
    typeof mod.pk_sha256_pin_v2 !== 'function' ||
    mod.pk_sha256_pin_v2() !== PK2_V2_SHA256_PIN ||
    mod.pk_uncompressed_sha256_pin_v2() !== PK2_V2_UNCOMPRESSED_SHA256_PIN ||
    mod.vk2_sha256_pin_v2() !== VK2_V2_SHA256_PIN
  ) {
    throw new ProverError('E-1109', 'PK_PIN_MISMATCH: wasm v2 pins differ from the wallet constants');
  }
  wasmModule = mod;
  return mod;
}

type EmitStage = (
  stage: 'downloading_pk' | 'preparing_witness' | 'proving_groth16',
  extra?: Partial<Pick<ProverStageMsg, 'loaded' | 'total' | 'source' | 'message'>>,
) => void;

// ───────────────────────────── v1 proving key (unchanged) ─────────────────────────────

async function tryCacheWarmPath(mod: ProverWasmModule, emit: EmitStage): Promise<boolean> {
  if (typeof caches === 'undefined') return false;
  try {
    const cache = await caches.open(PK2_CACHE_NAME);
    const hit = await cache.match(PK2_CACHE_URL);
    if (!hit) return false;
    const frame = new Uint8Array(await hit.arrayBuffer());
    const payload = await verifyPkCacheFrame(frame);
    if (!payload) {
      // Integrity mismatch — drop the entry and fall back to the cold verified fetch.
      try {
        await cache.delete(PK2_CACHE_URL);
      } catch {
        /* best effort */
      }
      return false;
    }
    emit('downloading_pk', {
      source: 'cache',
      loaded: payload.length,
      total: payload.length,
      message: 'proving key loaded from local cache (integrity verified)',
    });
    mod.load_pk_uncompressed_unchecked(payload);
    return true;
  } catch {
    return false;
  }
}

async function fetchCompressedPkWithProgress(
  url: string,
  expectedBytes: number,
  emit: EmitStage,
): Promise<Uint8Array> {
  emit('downloading_pk', { source: 'network', loaded: 0, total: expectedBytes });
  const res = await fetch(url, { credentials: 'omit', cache: 'no-store', redirect: 'error' });
  if (!res.ok) throw new ProverError('E-1109', `PK_FETCH_FAILED: HTTP ${res.status}`);
  const declared = Number(res.headers.get('content-length') ?? '');
  const total = Number.isFinite(declared) && declared > 0 ? declared : expectedBytes;
  const reader = res.body?.getReader();
  if (!reader) {
    const buf = new Uint8Array(await res.arrayBuffer());
    emit('downloading_pk', { source: 'network', loaded: buf.length, total: expectedBytes });
    return buf;
  }
  const chunks: Uint8Array[] = [];
  let loaded = 0;
  let lastEmit = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    if (value && value.byteLength > 0) {
      loaded += value.byteLength;
      if (loaded > expectedBytes) {
        try {
          await reader.cancel();
        } catch {
          /* ignore */
        }
        throw new ProverError('E-1109', `PK_PIN_MISMATCH: download exceeds ${expectedBytes} B`);
      }
      chunks.push(value);
      const now = Date.now();
      if (now - lastEmit >= 100 || loaded === total) {
        lastEmit = now;
        emit('downloading_pk', { source: 'network', loaded, total: Math.max(total, expectedBytes) });
      }
    }
  }
  const out = new Uint8Array(loaded);
  let off = 0;
  for (const c of chunks) {
    out.set(c, off);
    off += c.byteLength;
  }
  emit('downloading_pk', { source: 'network', loaded, total: expectedBytes });
  return out;
}

async function ensureProvingKey(mod: ProverWasmModule, emit: EmitStage): Promise<void> {
  // Tier 1: local Cache API frame (`sha256 || uncompressed`, integrity-checked).
  if (await tryCacheWarmPath(mod, emit)) return;

  // Tier 2 (cold): lazy same-origin fetch + streaming bytes/total progress.
  const compressed = await fetchCompressedPkWithProgress(PROVER_PK_URL, PK2_COMPRESSED_BYTES, emit);
  const compressedPin = mod.pk_sha256_pin();
  if (compressed.length !== mod.pk_compressed_bytes() || compressed.length !== PK2_COMPRESSED_BYTES) {
    throw new ProverError('E-1109', `PK_PIN_MISMATCH: compressed pk is ${compressed.length} B, expected ${PK2_COMPRESSED_BYTES} B`);
  }
  emit('downloading_pk', {
    source: 'network',
    loaded: compressed.length,
    total: PK2_COMPRESSED_BYTES,
    message: 'verifying SHA-256 pin',
  });
  const actualPin = await sha256HexOf(compressed);
  if (actualPin !== PK2_SHA256_PIN || compressedPin !== PK2_SHA256_PIN) {
    throw new ProverError(
      'E-1109',
      `PK_PIN_MISMATCH: pk2 SHA-256 ${actualPin.slice(0, 16)}… != pinned ${PK2_SHA256_PIN.slice(0, 16)}…`,
    );
  }
  emit('downloading_pk', {
    source: 'network',
    loaded: PK2_COMPRESSED_BYTES,
    total: PK2_COMPRESSED_BYTES,
    message: 'decompressing proving key (first run only, ~15 s)',
  });
  // Pin-checked + Validate::Yes deserialize; stores the PK in Worker RAM.
  const uncompressed = mod.decompress_and_serialize_pk(compressed);
  if (!(uncompressed instanceof Uint8Array) || uncompressed.length !== PK2_UNCOMPRESSED_BYTES) {
    throw new ProverError('E-1109', `PK_DESERIALIZE: unexpected uncompressed length ${uncompressed?.length ?? 0}`);
  }
  const uncompressedPin = await sha256HexOf(uncompressed);
  if (uncompressedPin !== PK2_UNCOMPRESSED_SHA256_PIN) {
    throw new ProverError('E-1109', `PK_PIN_MISMATCH: uncompressed pk SHA-256 ${uncompressedPin.slice(0, 16)}… != pinned`);
  }
  // Tier-1 cache store (best-effort; quota errors are ignored).
  if (typeof caches !== 'undefined') {
    try {
      const cache = await caches.open(PK2_CACHE_NAME);
      const frame = encodePkCacheFrame(uncompressedPin, uncompressed);
      await cache.put(PK2_CACHE_URL, new Response(frame as unknown as BodyInit, { headers: { 'content-type': 'application/octet-stream' } }));
    } catch {
      /* Cache API quota/unavailable — the warm path is an optimization only */
    }
  }
}

// ───────────────────────────── v2 proving key (Phase 9B) ─────────────────────────────

function decodeV2CacheFrame(frame: Uint8Array): { digestHex: string; payload: Uint8Array } | null {
  if (!(frame instanceof Uint8Array) || frame.length !== 32 + PK2_V2_UNCOMPRESSED_BYTES) return null;
  let digestHex = '';
  for (let i = 0; i < 32; i++) digestHex += frame[i]!.toString(16).padStart(2, '0');
  const payload = frame.slice(32);
  if (payload.length !== PK2_V2_UNCOMPRESSED_BYTES) return null;
  return { digestHex, payload };
}

async function tryCacheWarmPathV2(mod: ProverWasmModule, emit: EmitStage): Promise<boolean> {
  if (typeof caches === 'undefined') return false;
  try {
    const cache = await caches.open(PK2_V2_CACHE_NAME);
    const hit = await cache.match(PK2_V2_CACHE_URL);
    if (!hit) return false;
    const frame = new Uint8Array(await hit.arrayBuffer());
    const decoded = decodeV2CacheFrame(frame);
    if (!decoded || decoded.digestHex !== PK2_V2_UNCOMPRESSED_SHA256_PIN) {
      try {
        await cache.delete(PK2_V2_CACHE_URL);
      } catch {
        /* best effort */
      }
      return false;
    }
    const actual = await sha256HexOf(decoded.payload);
    if (actual !== PK2_V2_UNCOMPRESSED_SHA256_PIN) {
      try {
        await cache.delete(PK2_V2_CACHE_URL);
      } catch {
        /* best effort */
      }
      return false;
    }
    emit('downloading_pk', {
      source: 'cache',
      loaded: decoded.payload.length,
      total: decoded.payload.length,
      message: 'v2 proving key loaded from local cache (integrity verified)',
    });
    mod.prover_init_pk_v2(2, decoded.payload, false);
    return true;
  } catch {
    return false;
  }
}

async function ensureProvingKeyV2(mod: ProverWasmModule, emit: EmitStage): Promise<void> {
  if (await tryCacheWarmPathV2(mod, emit)) return;
  const compressed = await fetchCompressedPkWithProgress(PROVER_PK_V2_URL, PK2_V2_COMPRESSED_BYTES, emit);
  if (compressed.length !== PK2_V2_COMPRESSED_BYTES || compressed.length !== mod.pk_compressed_bytes_v2()) {
    throw new ProverError('E-1109', `PK_PIN_MISMATCH: compressed v2 pk is ${compressed.length} B, expected ${PK2_V2_COMPRESSED_BYTES} B`);
  }
  emit('downloading_pk', {
    source: 'network',
    loaded: compressed.length,
    total: PK2_V2_COMPRESSED_BYTES,
    message: 'verifying v2 SHA-256 pin',
  });
  const actualPin = await sha256HexOf(compressed);
  if (actualPin !== PK2_V2_SHA256_PIN || mod.pk_sha256_pin_v2() !== PK2_V2_SHA256_PIN) {
    throw new ProverError(
      'E-1109',
      `PK_PIN_MISMATCH: pk2_v2 SHA-256 ${actualPin.slice(0, 16)}… != pinned ${PK2_V2_SHA256_PIN.slice(0, 16)}…`,
    );
  }
  emit('downloading_pk', {
    source: 'network',
    loaded: PK2_V2_COMPRESSED_BYTES,
    total: PK2_V2_COMPRESSED_BYTES,
    message: 'deserializing v2 proving key (first run only, ~15 s)',
  });
  // Pin-checked + Validate::Yes deserialize inside the wasm (vk2_v2 check included).
  mod.prover_init_pk_v2(2, compressed, true);
  // Uncompressed bytes for the Cache API warm path; verified against the pinned hash.
  const uncompressed = mod.prover_pk_uncompressed_v2(2);
  if (!(uncompressed instanceof Uint8Array) || uncompressed.length !== PK2_V2_UNCOMPRESSED_BYTES) {
    throw new ProverError('E-1109', `PK_DESERIALIZE: unexpected v2 uncompressed length ${uncompressed?.length ?? 0}`);
  }
  const uncompressedPin = await sha256HexOf(uncompressed);
  if (uncompressedPin !== PK2_V2_UNCOMPRESSED_SHA256_PIN) {
    throw new ProverError('E-1109', `PK_PIN_MISMATCH: uncompressed v2 pk SHA-256 ${uncompressedPin.slice(0, 16)}… != pinned`);
  }
  if (typeof caches !== 'undefined') {
    try {
      const cache = await caches.open(PK2_V2_CACHE_NAME);
      const digest = new Uint8Array(32);
      for (let i = 0; i < 32; i++) digest[i] = parseInt(uncompressedPin.slice(i * 2, i * 2 + 2), 16);
      const frame = new Uint8Array(32 + uncompressed.length);
      frame.set(digest, 0);
      frame.set(uncompressed, 32);
      await cache.put(PK2_V2_CACHE_URL, new Response(frame as unknown as BodyInit, { headers: { 'content-type': 'application/octet-stream' } }));
    } catch {
      /* Cache API quota/unavailable — the warm path is an optimization only */
    }
  }
}

// ───────────────────────────── v3 proving keys (Phase 14D) ─────────────────────────────

interface V3SlotCfg {
  url: string;
  cacheName: string;
  cacheUrl: string;
  compressedBytes: number;
  compressedPin: string;
  uncompressedBytes: number;
  uncompressedPin: string;
  vkPin: string;
  label: string;
}

const V3_SLOT_CFG: readonly V3SlotCfg[] = [
  {
    url: PROVER_PK_V3_URL,
    cacheName: PK2_V3_CACHE_NAME,
    cacheUrl: PK2_V3_CACHE_URL,
    compressedBytes: PK2_V3_COMPRESSED_BYTES,
    compressedPin: PK2_V3_SHA256_PIN,
    uncompressedBytes: PK2_V3_UNCOMPRESSED_BYTES,
    uncompressedPin: PK2_V3_UNCOMPRESSED_SHA256_PIN,
    vkPin: VK2_V3_SHA256_PIN,
    label: 'v3 (ShieldedActionCircuitV3)',
  },
  {
    url: PROVER_PK_MINT_V3_URL,
    cacheName: PK_MINT_V3_CACHE_NAME,
    cacheUrl: PK_MINT_V3_CACHE_URL,
    compressedBytes: PK_MINT_V3_COMPRESSED_BYTES,
    compressedPin: PK_MINT_V3_SHA256_PIN,
    uncompressedBytes: PK_MINT_V3_UNCOMPRESSED_BYTES,
    uncompressedPin: PK_MINT_V3_UNCOMPRESSED_SHA256_PIN,
    vkPin: VK_MINT_V3_SHA256_PIN,
    label: 'v3 mint (MintNoteCircuit)',
  },
];

function v3SlotOf(circuit: ProverCircuit): number | null {
  if (circuit === 'lecm3' || circuit === 'mint_note') return 1;
  if (circuit === 'lecs3') return 0;
  return null;
}

async function ensureProvingKeyV3(mod: ProverWasmModule, slot: number, emit: EmitStage): Promise<void> {
  const cfg = V3_SLOT_CFG[slot];
  if (!cfg) throw new ProverError('E-1113', `unknown v3 proving-key slot ${slot}`);
  if (typeof mod.prover_init_pk_v3 !== 'function' || typeof mod.prove_lecs3 !== 'function') {
    throw new ProverError('E-1109', 'PROVER_V3_UNAVAILABLE: this prover wasm has no MASP v3 exports');
  }
  // Pin-check the embedded v3 verification keys + compiled compressed-pk pins.
  if (
    mod.vk_v3_sha256_pin(slot) !== cfg.vkPin ||
    mod.pk_v3_sha256_pin(slot) !== cfg.compressedPin ||
    mod.pk_v3_uncompressed_sha256_pin(slot) !== cfg.uncompressedPin ||
    mod.pk_v3_compressed_bytes(slot) !== cfg.compressedBytes ||
    mod.pk_v3_uncompressed_bytes(slot) !== cfg.uncompressedBytes
  ) {
    throw new ProverError('E-1109', 'PK_PIN_MISMATCH: wasm v3 pin differs from the wallet constants');
  }
  // Warm path: Cache API frame `sha256(uncompressed) || uncompressed`.
  if (typeof caches !== 'undefined') {
    try {
      const cache = await caches.open(cfg.cacheName);
      const hit = await cache.match(cfg.cacheUrl);
      if (hit) {
        const frame = new Uint8Array(await hit.arrayBuffer());
        if (frame.length === 32 + cfg.uncompressedBytes) {
          let digestHex = '';
          for (let i = 0; i < 32; i++) digestHex += frame[i]!.toString(16).padStart(2, '0');
          const payload = frame.slice(32);
          if (digestHex === cfg.uncompressedPin && (await sha256HexOf(payload)) === cfg.uncompressedPin) {
            emit('downloading_pk', {
              source: 'cache',
              loaded: payload.length,
              total: payload.length,
              message: `${cfg.label} proving key loaded from local cache (integrity verified)`,
            });
            mod.prover_init_pk_v3(slot, payload, false);
            return;
          }
        }
        try {
          await cache.delete(cfg.cacheUrl);
        } catch {
          /* best effort */
        }
      }
    } catch {
      /* Cache API unavailable — fall through to the cold verified fetch */
    }
  }
  const compressed = await fetchCompressedPkWithProgress(cfg.url, cfg.compressedBytes, emit);
  if (compressed.length !== cfg.compressedBytes) {
    throw new ProverError('E-1109', `PK_PIN_MISMATCH: compressed ${cfg.label} pk is ${compressed.length} B, expected ${cfg.compressedBytes} B`);
  }
  emit('downloading_pk', {
    source: 'network',
    loaded: compressed.length,
    total: cfg.compressedBytes,
    message: `verifying ${cfg.label} SHA-256 pin`,
  });
  const actualPin = await sha256HexOf(compressed);
  if (actualPin !== cfg.compressedPin) {
    throw new ProverError(
      'E-1109',
      `PK_PIN_MISMATCH: ${cfg.label} pk SHA-256 ${actualPin.slice(0, 16)}… != pinned ${cfg.compressedPin.slice(0, 16)}…`,
    );
  }
  emit('downloading_pk', {
    source: 'network',
    loaded: cfg.compressedBytes,
    total: cfg.compressedBytes,
    message: `deserializing ${cfg.label} proving key (first run only)`,
  });
  // Pin-checked + validated deserialize inside the wasm (slot 0 / slot 1).
  mod.prover_init_pk_v3(slot, compressed, true);
  const uncompressed = mod.prover_pk_uncompressed_v3(slot);
  if (!(uncompressed instanceof Uint8Array) || uncompressed.length !== cfg.uncompressedBytes) {
    throw new ProverError('E-1109', `PK_DESERIALIZE: unexpected ${cfg.label} uncompressed length ${uncompressed?.length ?? 0}`);
  }
  const uncompressedPin = await sha256HexOf(uncompressed);
  if (uncompressedPin !== cfg.uncompressedPin) {
    throw new ProverError('E-1109', `PK_PIN_MISMATCH: uncompressed ${cfg.label} pk SHA-256 ${uncompressedPin.slice(0, 16)}… != pinned`);
  }
  if (typeof caches !== 'undefined') {
    try {
      const cache = await caches.open(cfg.cacheName);
      const digest = new Uint8Array(32);
      for (let i = 0; i < 32; i++) digest[i] = parseInt(uncompressedPin.slice(i * 2, i * 2 + 2), 16);
      const frame = new Uint8Array(32 + uncompressed.length);
      frame.set(digest, 0);
      frame.set(uncompressed, 32);
      await cache.put(cfg.cacheUrl, new Response(frame as unknown as BodyInit, { headers: { 'content-type': 'application/octet-stream' } }));
    } catch {
      /* Cache API quota/unavailable — the warm path is an optimization only */
    }
  }
}

function codeOf(e: unknown): string {
  if (e && typeof e === 'object' && typeof (e as { code?: unknown }).code === 'string') {
    const c = (e as { code: string }).code;
    if (/^E-\d{4}$/.test(c)) return c;
  }
  const msg = e instanceof Error ? e.message : String(e ?? '');
  const m = /E-\d{4}/.exec(msg);
  return m ? m[0] : 'E-1113';
}

async function handleProve(msg: ProverRequestMsg): Promise<void> {
  const id = msg.id;
  const circuit: ProverCircuit = msg.circuit ?? (msg.version === 2 ? 'lecs2' : 'lecs1');
  const start = Date.now();
  const emit: EmitStage = (stage, extra) => {
    const ev: ProverStageMsg = { id, type: 'stage', stage, elapsedMs: Date.now() - start, ...(extra ?? {}) };
    scope.postMessage(ev);
  };
  let witnessView: Uint8Array | null = null;
  try {
    const mod = await loadWasm();
    const v3Slot = v3SlotOf(circuit);
    if (v3Slot !== null) await ensureProvingKeyV3(mod, v3Slot, emit);
    else if (circuit === 'lecs2') await ensureProvingKeyV2(mod, emit);
    else await ensureProvingKey(mod, emit);

    emit('preparing_witness');
    witnessView = new Uint8Array(msg.witness);

    let bundle: Uint8Array;
    let expectedBundleBytes: number;
    if (circuit === 'lecs3') {
      if (witnessView.length !== LECW3_K2_WITNESS_BYTES && witnessView.length !== LECW3F_K2_WITNESS_BYTES) {
        throw new ProverError(
          'E-1113',
          `WITNESS_INVALID: expected ${LECW3_K2_WITNESS_BYTES} B LECW3 or ${LECW3F_K2_WITNESS_BYTES} B LECW3F, got ${witnessView.length} B`,
        );
      }
      const magic = String.fromCharCode(...witnessView.subarray(0, witnessView.length === LECW3F_K2_WITNESS_BYTES ? 6 : 5));
      if (witnessView.length === LECW3_K2_WITNESS_BYTES && magic !== LECW3_MAGIC) {
        throw new ProverError('E-1113', 'WITNESS_INVALID: bad LECW3 magic');
      }
      if (witnessView.length === LECW3F_K2_WITNESS_BYTES && magic !== LECW3F_MAGIC) {
        throw new ProverError('E-1113', 'WITNESS_INVALID: bad LECW3F magic');
      }
      emit('proving_groth16');
      bundle = mod.prove_lecs3(witnessView);
      expectedBundleBytes = LECS3_K2_BUNDLE_BYTES;
    } else if (circuit === 'lecm3') {
      if (witnessView.length !== LEMW3_WITNESS_BYTES) {
        throw new ProverError('E-1113', `WITNESS_INVALID: expected ${LEMW3_WITNESS_BYTES} B LEMW3, got ${witnessView.length} B`);
      }
      if (String.fromCharCode(...witnessView.subarray(0, 5)) !== 'LEMW3') {
        throw new ProverError('E-1113', 'WITNESS_INVALID: bad LEMW3 magic');
      }
      emit('proving_groth16');
      bundle = mod.prove_lecm3(witnessView);
      expectedBundleBytes = LECM3_BUNDLE_BYTES;
    } else if (circuit === 'mint_note') {
      if (typeof mod.prove_mint_note !== 'function') {
        throw new ProverError('E-1109', 'PROVER_MINT_NOTE_UNAVAILABLE: this prover wasm has no prove_mint_note export');
      }
      if (witnessView.length !== LEMW3_WITNESS_BYTES) {
        throw new ProverError('E-1113', `WITNESS_INVALID: expected ${LEMW3_WITNESS_BYTES} B LEMW3, got ${witnessView.length} B`);
      }
      if (String.fromCharCode(...witnessView.subarray(0, 5)) !== 'LEMW3') {
        throw new ProverError('E-1113', 'WITNESS_INVALID: bad LEMW3 magic');
      }
      emit('proving_groth16');
      bundle = mod.prove_mint_note(witnessView);
      expectedBundleBytes = MINT_NOTE_BUNDLE_BYTES;
    } else if (circuit === 'lecs2') {
      if (witnessView.length !== LECW2_K2_WITNESS_BYTES) {
        throw new ProverError('E-1113', `WITNESS_INVALID: expected ${LECW2_K2_WITNESS_BYTES} B, got ${witnessView.length} B`);
      }
      for (let i = 0; i < LECW2_MAGIC.length; i++) {
        if (witnessView[i] !== LECW2_MAGIC.charCodeAt(i)) {
          throw new ProverError('E-1113', 'WITNESS_INVALID: bad LECW2 magic');
        }
      }
      emit('proving_groth16');
      bundle = mod.prove_shielded_bundle_lecs2(witnessView);
      expectedBundleBytes = LECS2_K2_BUNDLE_BYTES;
    } else {
      if (witnessView.length !== LECW1_K2_WITNESS_BYTES) {
        throw new ProverError('E-1113', `WITNESS_INVALID: expected ${LECW1_K2_WITNESS_BYTES} B, got ${witnessView.length} B`);
      }
      for (let i = 0; i < LECW1_MAGIC.length; i++) {
        if (witnessView[i] !== LECW1_MAGIC.charCodeAt(i)) {
          throw new ProverError('E-1113', 'WITNESS_INVALID: bad LECW1 magic');
        }
      }
      emit('proving_groth16');
      bundle = mod.prove_shielded_bundle_lecs1(witnessView);
      expectedBundleBytes = 404;
    }
    // Wipe the worker copy of the witness immediately after proving.
    witnessView.fill(0);
    witnessView = null;
    if (!(bundle instanceof Uint8Array) || bundle.length !== expectedBundleBytes) {
      throw new ProverError('E-1113', `PROOF_INVALID: unexpected ${circuit} bundle length ${bundle?.length ?? 0}`);
    }
    const out = new Uint8Array(bundle);
    const done: ProverEventMsg = { id, type: 'done', bundle: out.buffer, elapsedMs: Date.now() - start };
    scope.postMessage(done, [out.buffer]);
  } catch (e) {
    if (witnessView) {
      try {
        witnessView.fill(0);
      } catch {
        /* detached */
      }
    }
    const message = e instanceof Error ? e.message : String(e ?? 'prover error');
    const err: ProverEventMsg = { id, type: 'error', code: codeOf(e), message, elapsedMs: Date.now() - start };
    scope.postMessage(err);
  }
}

scope.onmessage = (ev: MessageEvent) => {
  const msg = ev.data as ProverRequestMsg;
  if (!msg || typeof msg !== 'object' || msg.type !== 'prove') return;
  void handleProve(msg);
};
