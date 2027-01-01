import { createHash } from 'node:crypto';
import { existsSync, readFileSync, statSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import {
  PK2_COMPRESSED_BYTES,
  PK2_SHA256_PIN,
  PK2_UNCOMPRESSED_BYTES,
  PK2_V2_COMPRESSED_BYTES,
  PK2_V2_SHA256_PIN,
  PK2_V2_UNCOMPRESSED_BYTES,
  PK2_V2_UNCOMPRESSED_SHA256_PIN,
  PROVER_WASM_BIN_URL,
  PROVER_WASM_BYTES,
  PROVER_WASM_JS_URL,
  PROVER_WASM_SHA256_PIN,
  PROVER_WASM_VERSION,
  VK2_V2_SHA256_PIN,
} from '../src/prover-protocol';

const APP_DIR = resolve(process.cwd(), 'apps/wallet-pwa');
const PROVER_DIR = resolve(APP_DIR, 'public/prover');
const MAX_CF_PAGES_ASSET_BYTES = 25 * 1024 * 1024; // Cloudflare Pages per-asset limit

function sha256File(path: string): string {
  return createHash('sha256').update(readFileSync(path)).digest('hex');
}

describe('Phase 8B Wave 7C-4 — bundled prover WASM + lazy pk2 artifacts (same-origin, no CDN)', () => {
  it('ships the real prover wasm, JS glue and the SHA-256-pinned compressed pk2 under public/prover/', () => {
    const wasmPath = resolve(PROVER_DIR, 'lec_shielded_prover_wasm_bg.wasm');
    const jsPath = resolve(PROVER_DIR, 'lec_shielded_prover_wasm.js');
    const dtsPath = resolve(PROVER_DIR, 'lec_shielded_prover_wasm.d.ts');
    const pkPath = resolve(PROVER_DIR, 'pk2_shielded_compressed.bin');
    for (const p of [wasmPath, jsPath, dtsPath, pkPath]) expect(existsSync(p), p).toBe(true);

    // wasm ~1.19 MB (rebuilt Wave 2A with v1 + v2 exports), pk 7.50 MB — each well under the
    // Cloudflare Pages 25 MiB single-asset limit.
    const wasmSize = statSync(wasmPath).size;
    const pkSize = statSync(pkPath).size;
    expect(wasmSize).toBe(PROVER_WASM_BYTES);
    expect(wasmSize).toBe(1_435_327);
    expect(sha256File(wasmPath)).toBe(PROVER_WASM_SHA256_PIN);
    expect(PROVER_WASM_SHA256_PIN).toBe('f80a9003dd8f841e97bd3a1b09f71a3430559717c8dab5be73e949595235cbc7');
    expect(wasmSize).toBeLessThan(MAX_CF_PAGES_ASSET_BYTES);
    expect(pkSize).toBe(PK2_COMPRESSED_BYTES);
    expect(pkSize).toBe(7_496_816);
    expect(pkSize).toBeLessThan(MAX_CF_PAGES_ASSET_BYTES);
    expect(PK2_UNCOMPRESSED_BYTES).toBe(14_993_584);

    // pk2 SHA-256 matches the compile-time wasm pin exactly (verified before deserializing).
    expect(sha256File(pkPath)).toBe(PK2_SHA256_PIN);
    expect(PK2_SHA256_PIN).toBe('e7107e874cc0e02bfab63bc7450a7fb7e704290343dc6951d7358e31e94cf877');

    // The wasm-bindgen glue exports the pinned API used by the worker (v1 + Phase 9B v2).
    const js = readFileSync(jsPath, 'utf8');
    for (const fn of [
      'decompress_and_serialize_pk',
      'load_pk_uncompressed_unchecked',
      'prove_shielded_bundle_lecs1',
      'verify_lecs1',
      'pk_sha256_pin',
      'derive_shielded_keys',
      'note_cm',
      'prove_shielded_bundle_lecs2',
      'verify_lecs2',
      'prover_init_pk_v2',
      'prover_pk_uncompressed_v2',
      'prover_drop_pk_v2',
      'pk_sha256_pin_v2',
      'pk_uncompressed_sha256_pin_v2',
      'vk2_sha256_pin_v2',
      'pk_compressed_bytes_v2',
      'pk_uncompressed_bytes_v2',
      'derive_diversified_pk',
      'prover_version_v2',
      'prove_lecs3',
      'prove_lecm3',
      'prove_mint_note',
      'verify_mint_note',
      'verify_lecs3',
      'verify_lecm3',
      'prover_init_pk_v3',
      'prover_pk_uncompressed_v3',
      'pk_v3_sha256_pin',
      'vk_v3_sha256_pin',
    ]) {
      expect(js).toContain(`export function ${fn}`);
    }
  });

  it('Phase 14D — ships the v3 proving keys (pk2_v3 8,007,376 B + pk_mint_v3 368,880 B, SHA-256 pinned) with clean single headers', () => {
    const pkV3 = resolve(PROVER_DIR, 'pk2_v3_compressed.bin');
    const pkMint = resolve(PROVER_DIR, 'pk_mint_v3_compressed.bin');
    expect(existsSync(pkV3)).toBe(true);
    expect(existsSync(pkMint)).toBe(true);
    expect(statSync(pkV3).size).toBe(8_007_376);
    expect(statSync(pkMint).size).toBe(368_880);
    expect(statSync(pkV3).size).toBeLessThan(MAX_CF_PAGES_ASSET_BYTES);
    expect(sha256File(pkV3)).toBe('0f0d17c9f92c8c999256a055fb9e088881d9c922075a53f5dede9b026c37146d');
    expect(sha256File(pkMint)).toBe('c154469935e0cfce7897d0984e894c16cfae8bf1d4ed75cb60f4be3e31834b18');
    const headers = readFileSync(resolve(APP_DIR, 'public/_headers'), 'utf8');
    expect(headers).toContain('/prover/pk2_v3_compressed.bin');
    expect(headers).toContain('/prover/pk_mint_v3_compressed.bin');
    for (const name of ['/prover/pk2_v3_compressed.bin', '/prover/pk_mint_v3_compressed.bin']) {
      const block = headers.slice(headers.indexOf(name)).split('\n\n')[0]!.split('\n');
      expect(block.filter((l) => l.trim().startsWith('Content-Type:')).length).toBe(1);
      expect(block.filter((l) => l.trim().startsWith('Cache-Control:')).length).toBe(1);
    }
  });

  it('Phase 9B Wave 2C — ships pk2_v2_shielded_compressed.bin (7,688,976 B, SHA-256 pinned) alongside v1 + clean single headers', () => {
    const pkV2Path = resolve(PROVER_DIR, 'pk2_v2_shielded_compressed.bin');
    expect(existsSync(pkV2Path)).toBe(true);
    expect(statSync(pkV2Path).size).toBe(PK2_V2_COMPRESSED_BYTES);
    expect(statSync(pkV2Path).size).toBe(7_688_976);
    expect(statSync(pkV2Path).size).toBeLessThan(MAX_CF_PAGES_ASSET_BYTES);
    // Pins from Wave 2A (`proving_key_pins_v2.json` / `pk_store_v2.rs`).
    expect(sha256File(pkV2Path)).toBe(PK2_V2_SHA256_PIN);
    expect(PK2_V2_SHA256_PIN).toBe('205fa4b3ce2272b5e8f3aa0fbdbce7574fb5ce1ad0fde7be2803441b3b36a457');
    expect(PK2_V2_UNCOMPRESSED_SHA256_PIN).toBe('aba98ca24675b618b849484f774f599a06f972f4a2c4b48eb5ba694c92904e6e');
    expect(PK2_V2_UNCOMPRESSED_BYTES).toBe(15_377_904);
    expect(VK2_V2_SHA256_PIN).toBe('0e246ab99253f8ee3a744965a3aba9e3b1fad00fef994dd307b539e1121ef6d4');

    // `_headers` stays clean: a single application/wasm content-type for /prover/*.wasm, a
    // single immutable cache-control, and one octet-stream rule per proving key (no duplicates).
    const headers = readFileSync(resolve(APP_DIR, 'public/_headers'), 'utf8');
    expect(headers.match(/Content-Type: application\/wasm/g)?.length).toBe(1);
    expect(headers).toContain('/prover/pk2_v2_shielded_compressed.bin');
    expect(headers).toContain('/prover/pk2_shielded_compressed.bin');
    const v2Block = headers.slice(headers.indexOf('/prover/pk2_v2_shielded_compressed.bin'));
    const block = v2Block.slice(0, v2Block.indexOf('\n\n')) .split('\n');
    expect(block.filter((l) => l.trim().startsWith('Content-Type:')).length).toBe(1);
    expect(block.filter((l) => l.trim().startsWith('Cache-Control:')).length).toBe(1);
    expect(block.some((l) => l.includes('Content-Type: application/octet-stream'))).toBe(true);
    expect(block.some((l) => l.includes('Cache-Control: public, max-age=31536000, immutable'))).toBe(true);
  });

  it('serves /prover/* same-origin with application/wasm, revalidated wasm/js cache and a worker-src self CSP (no blob:)', () => {
    const headers = readFileSync(resolve(APP_DIR, 'public/_headers'), 'utf8');
    expect(headers).toContain('/prover/*.wasm');
    expect(headers).toContain('Content-Type: application/wasm');
    expect(headers).toContain('/prover/pk2_shielded_compressed.bin');
    expect(headers).toContain('Cache-Control: public, max-age=31536000, immutable');
    expect(headers).toContain('worker-src \'self\'');
    expect(headers).not.toMatch(/worker-src[^;]*blob:/);
    expect(headers).toContain("script-src 'self' 'wasm-unsafe-eval'");
    // Zero duplicate header lines anywhere in _headers (single content-type/cache-control per block).
    const blocks = headers.split(/\n\s*\n/);
    for (const b of blocks) {
      const lines = b.split('\n').map((l) => l.trim()).filter(Boolean);
      const cts = lines.filter((l) => l.startsWith('Content-Type:')).length;
      const ccs = lines.filter((l) => l.startsWith('Cache-Control:')).length;
      expect(cts).toBeLessThanOrEqual(1);
      expect(ccs).toBeLessThanOrEqual(1);
    }
    // No third-party CDN anywhere in the prover client/worker or index.html.
    const index = readFileSync(resolve(APP_DIR, 'index.html'), 'utf8');
    expect(index).not.toMatch(/https?:\/\//);
    const workerSrc = readFileSync(resolve(APP_DIR, 'src/prover.worker.ts'), 'utf8');
    expect(workerSrc).toContain('PROVER_WASM_JS_URL');
    expect(workerSrc).not.toMatch(/https?:\/\//);
    const protocolSrc = readFileSync(resolve(APP_DIR, 'src/prover-protocol.ts'), 'utf8');
    // Stable filenames must carry a content-hash cache-buster derived from the wasm digest
    // (E-1109 `PROVER_MINT_NOTE_UNAVAILABLE` regression: phones served the stale immutable wasm).
    expect(PROVER_WASM_VERSION).toBe('f80a9003');
    expect(PROVER_WASM_VERSION).toBe(PROVER_WASM_SHA256_PIN.slice(0, 8));
    expect(PROVER_WASM_JS_URL).toBe('/prover/lec_shielded_prover_wasm.js?v=f80a9003');
    expect(PROVER_WASM_BIN_URL).toBe('/prover/lec_shielded_prover_wasm_bg.wasm?v=f80a9003');
    expect(protocolSrc).toContain('PROVER_WASM_VERSION = PROVER_WASM_SHA256_PIN.slice(0, 8)');
    expect(protocolSrc).not.toMatch(/https?:\/\//);
    // wasm/js must be revalidated hourly — NOT immutable — while the .bin proving keys stay immutable.
    const wasmBlock = headers.slice(headers.indexOf('/prover/*.wasm')).split('\n\n')[0]!;
    expect(wasmBlock).toContain('Content-Type: application/wasm');
    expect(wasmBlock).toContain('Cache-Control: public, max-age=3600, must-revalidate');
    expect(wasmBlock).not.toContain('immutable');
    const jsBlock = headers.slice(headers.indexOf('/prover/*.js')).split('\n\n')[0]!;
    expect(jsBlock).toContain('Content-Type: text/javascript; charset=utf-8');
    expect(jsBlock).toContain('Cache-Control: public, max-age=3600, must-revalidate');
    expect(jsBlock).not.toContain('immutable');
    const clientSrc = readFileSync(resolve(APP_DIR, 'src/prover-client.ts'), 'utf8');
    expect(clientSrc).toContain("new Worker(new URL('./prover.worker.ts', import.meta.url)");
    expect(clientSrc).not.toMatch(/https?:\/\//);
  });
});
