/**
 * Phase 8B Wave 7C-4 — dedicated same-origin **shielded prover Web Worker**
 * (`worker-src 'self'`, no `blob:`).
 *
 * Runs the real `lec-shielded-prover-wasm` (BN254 Groth16 `ShieldedActionCircuit<2>`):
 *   1. `downloading_pk`: Cache API warm hit (~66 ms) OR lazy same-origin fetch of
 *      `/prover/pk2_shielded_compressed.bin` with real `bytes / total` progress,
 *      SHA-256 pin verification (`e7107e87…`) BEFORE deserializing, then
 *      `decompress_and_serialize_pk` (cold ~14 s) and a best-effort Cache API store
 *      of `sha256(uncompressed) || uncompressed` (14,993,584 B, verified on read).
 *   2. `preparing_witness`: validate the 2,555 B canonical `LECW1` witness.
 *   3. `proving_groth16`: `prove_shielded_bundle_lecs1(witness)` → 404 B `LECS1`.
 *
 * `cancel()` on the main thread calls `worker.terminate()`, immediately freeing the
 * WASM linear memory (~132 MiB with the loaded proving key).
 */
import {
  LECW1_K2_WITNESS_BYTES,
  PK2_CACHE_NAME,
  PK2_CACHE_URL,
  PK2_COMPRESSED_BYTES,
  PK2_SHA256_PIN,
  PK2_UNCOMPRESSED_BYTES,
  PK2_UNCOMPRESSED_SHA256_PIN,
  PROVER_PK_URL,
  PROVER_WASM_BIN_URL,
  PROVER_WASM_JS_URL,
  ProverError,
  VK2_SHA256_PIN,
  encodePkCacheFrame,
  sha256HexOf,
  verifyPkCacheFrame,
  type ProverEventMsg,
  type ProverRequestMsg,
  type ProverStageMsg,
  type ProverWasmModule,
} from './prover-protocol';

const LECW1_MAGIC = 'LECW1';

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
  wasmModule = mod;
  return mod;
}

type EmitStage = (
  stage: 'downloading_pk' | 'preparing_witness' | 'proving_groth16',
  extra?: Partial<Pick<ProverStageMsg, 'loaded' | 'total' | 'source' | 'message'>>,
) => void;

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

async function fetchCompressedPkWithProgress(emit: EmitStage): Promise<Uint8Array> {
  emit('downloading_pk', { source: 'network', loaded: 0, total: PK2_COMPRESSED_BYTES });
  const res = await fetch(PROVER_PK_URL, { credentials: 'omit', cache: 'no-store', redirect: 'error' });
  if (!res.ok) throw new ProverError('E-1109', `PK_FETCH_FAILED: HTTP ${res.status}`);
  const declared = Number(res.headers.get('content-length') ?? '');
  const total = Number.isFinite(declared) && declared > 0 ? declared : PK2_COMPRESSED_BYTES;
  const reader = res.body?.getReader();
  if (!reader) {
    const buf = new Uint8Array(await res.arrayBuffer());
    emit('downloading_pk', { source: 'network', loaded: buf.length, total: PK2_COMPRESSED_BYTES });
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
      if (loaded > PK2_COMPRESSED_BYTES) {
        try {
          await reader.cancel();
        } catch {
          /* ignore */
        }
        throw new ProverError('E-1109', `PK_PIN_MISMATCH: download exceeds ${PK2_COMPRESSED_BYTES} B`);
      }
      chunks.push(value);
      const now = Date.now();
      if (now - lastEmit >= 100 || loaded === total) {
        lastEmit = now;
        emit('downloading_pk', { source: 'network', loaded, total: Math.max(total, PK2_COMPRESSED_BYTES) });
      }
    }
  }
  const out = new Uint8Array(loaded);
  let off = 0;
  for (const c of chunks) {
    out.set(c, off);
    off += c.byteLength;
  }
  emit('downloading_pk', { source: 'network', loaded, total: PK2_COMPRESSED_BYTES });
  return out;
}

async function ensureProvingKey(mod: ProverWasmModule, emit: EmitStage): Promise<void> {
  // Tier 1: local Cache API frame (`sha256 || uncompressed`, integrity-checked).
  if (await tryCacheWarmPath(mod, emit)) return;

  // Tier 2 (cold): lazy same-origin fetch + streaming bytes/total progress.
  const compressed = await fetchCompressedPkWithProgress(emit);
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
  const start = Date.now();
  const emit: EmitStage = (stage, extra) => {
    const ev: ProverStageMsg = { id, type: 'stage', stage, elapsedMs: Date.now() - start, ...(extra ?? {}) };
    scope.postMessage(ev);
  };
  let witnessView: Uint8Array | null = null;
  try {
    const mod = await loadWasm();
    await ensureProvingKey(mod, emit);

    emit('preparing_witness');
    witnessView = new Uint8Array(msg.witness);
    if (witnessView.length !== LECW1_K2_WITNESS_BYTES) {
      throw new ProverError('E-1113', `WITNESS_INVALID: expected ${LECW1_K2_WITNESS_BYTES} B, got ${witnessView.length} B`);
    }
    for (let i = 0; i < LECW1_MAGIC.length; i++) {
      if (witnessView[i] !== LECW1_MAGIC.charCodeAt(i)) {
        throw new ProverError('E-1113', 'WITNESS_INVALID: bad LECW1 magic');
      }
    }

    emit('proving_groth16');
    const bundle = mod.prove_shielded_bundle_lecs1(witnessView);
    // Wipe the worker copy of the witness immediately after proving.
    witnessView.fill(0);
    witnessView = null;
    if (!(bundle instanceof Uint8Array) || bundle.length !== 404) {
      throw new ProverError('E-1113', `PROOF_INVALID: unexpected LECS1 bundle length ${bundle?.length ?? 0}`);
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
