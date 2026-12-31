#!/usr/bin/env node
// Phase 8B Wave 7C-2 — real end-to-end test of the compiled wasm prover (Node 22 V8,
// single-thread wasm32).
//
//   node crates/lec-shielded-prover-wasm/scripts/e2e_wasm_prove.mjs \
//     <witness_lecw1.hex> <pk2_shielded_compressed.bin> <out_lecs1.bin> [out_json]
//
// It drives the exact JS exports the wallet Worker will call:
//   prover_version / pk_sha256_pin / vk2_sha256_pin / verify_vk_pin /
//   sha256_hex / decompress_and_serialize_pk / prover_pk_uncompressed /
//   prover_drop_pk / prover_init_pk / prove_shielded_bundle_lecs1 / prove_lecs1 /
//   verify_lecs1 / derive_shielded_keys / note_cm
// and writes the real 404-byte LECS1 bundle so the apps/cloud verifier can be run
// against it.

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const pkgDir = path.resolve(here, '../pkg');
const wasmPath = path.join(pkgDir, 'lec_shielded_prover_wasm_bg.wasm');

const [, , witnessHexPath, pkPath, outBundlePath, outJsonPath] = process.argv;
if (!witnessHexPath || !pkPath || !outBundlePath) {
  console.error('usage: e2e_wasm_prove.mjs <witness_hex> <pk2_compressed.bin> <out_lecs1.bin> [out_json]');
  process.exit(2);
}

const mod = await import(path.join(pkgDir, 'lec_shielded_prover_wasm.js'));
const init = mod.default;
const wasmBytes = fs.readFileSync(wasmPath);
const tInit = performance.now();
await init({ module_or_path: wasmBytes });
const initMs = performance.now() - tInit;

const report = {
  wasm_bytes: wasmBytes.length,
  node: process.version,
  instantiate_ms: +initMs.toFixed(1),
  checks: {},
  timings_ms: {},
};
const check = (name, cond, detail) => {
  report.checks[name] = cond ? true : { failed: detail ?? true };
  if (!cond) {
    console.error(`CHECK FAILED: ${name}`, detail ?? '');
    process.exitCode = 1;
  }
};

// ── pins / version ─────────────────────────────────────────────────────────────
report.version = mod.prover_version();
check('pk_sha256_pin', mod.pk_sha256_pin() === 'e7107e874cc0e02bfab63bc7450a7fb7e704290343dc6951d7358e31e94cf877', mod.pk_sha256_pin());
check('vk2_sha256_pin', mod.vk2_sha256_pin() === '7fb92c5dcfbf6657d96036c28fd5aee784115a0a827a439d43b601c91a02832f', mod.vk2_sha256_pin());
check('pk_uncompressed_sha256_pin', mod.pk_uncompressed_sha256_pin() === 'c3a0658a5f5dc8297a64b4cac531549ce46bede99876209e8f30c776ac09da0a', mod.pk_uncompressed_sha256_pin());
check('pk_bytes', mod.pk_compressed_bytes() === 7496816, String(mod.pk_compressed_bytes()));
check('pk_uncompressed_bytes', mod.pk_uncompressed_bytes() === 14993584, String(mod.pk_uncompressed_bytes()));
mod.verify_vk_pin();
check('verify_vk_pin', true);
check('sha256_hex("abc")', mod.sha256_hex(new TextEncoder().encode('abc')) === 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');

// ── key/commitment helpers (wasm path) ─────────────────────────────────────────
const seedHex = '11'.repeat(32);
const derived = JSON.parse(mod.derive_shielded_keys(seedHex, 0));
check('derive_shielded_keys_shape', /^[0-9a-f]{64}$/.test(derived.nk) && /^[0-9a-f]{64}$/.test(derived.owner_pk), derived);
// canonical LE Fr words (< q): small values zero-padded to 32 bytes
const rhoHex = '2a' + '00'.repeat(31);
const rcmHex = '4d' + '00'.repeat(31);
const cm = mod.note_cm(123456n, derived.owner_pk, rhoHex, rcmHex);
check('note_cm_shape', /^[0-9a-f]{64}$/.test(cm), cm);
report.sample_note_cm = cm;

// ── error paths (fail closed) ──────────────────────────────────────────────────
const compressed = new Uint8Array(fs.readFileSync(pkPath));
check('pk_file_length', compressed.length === 7496816, String(compressed.length));
check('pk_file_sha256', mod.sha256_hex(compressed) === mod.pk_sha256_pin());

const witness = hexToBytes(fs.readFileSync(witnessHexPath, 'utf8').trim());
check('lecw1_length', witness.length === 2555, String(witness.length));

const expectThrow = (name, fn, needle) => {
  try {
    fn();
    check(name, false, 'did not throw');
  } catch (e) {
    const msg = String(e && e.message ? e.message : e);
    check(name, msg.includes(needle), msg);
  }
};
expectThrow('prove_without_pk_fails', () => mod.prove_shielded_bundle_lecs1(witness), 'E-1109 PK_NOT_INITIALIZED');
const badPk = compressed.slice();
badPk[1234] ^= 0x01;
expectThrow('compressed_pk_pin_mismatch', () => mod.decompress_and_serialize_pk(badPk), 'E-1109 PK_PIN_MISMATCH');
expectThrow('compressed_pk_short', () => mod.decompress_and_serialize_pk(compressed.subarray(0, compressed.length - 1)), 'E-1109 PK_PIN_MISMATCH');

// ── cold path: compressed → validated → uncompressed (14.8 s expected in wasm) ──
let t = performance.now();
const uncompressed = mod.decompress_and_serialize_pk(compressed);
report.timings_ms.decompress_and_serialize_pk = +(performance.now() - t).toFixed(1);
check('uncompressed_length', uncompressed.length === 14993584, String(uncompressed.length));
check('uncompressed_sha256', mod.sha256_hex(uncompressed) === mod.pk_uncompressed_sha256_pin());

t = performance.now();
const pkExport = mod.prover_pk_uncompressed(2);
report.timings_ms.prover_pk_uncompressed = +(performance.now() - t).toFixed(1);
check('pk_export_length', pkExport.length === 14993584, String(pkExport.length));
check('pk_export_sha256', mod.sha256_hex(pkExport) === mod.pk_uncompressed_sha256_pin());

// ── warm path: pin-checked unchecked deserialize (~53 ms expected in wasm) ─────
mod.prover_drop_pk(2);
const badUnc = uncompressed.slice();
badUnc[0] ^= 0x01;
expectThrow('uncompressed_pin_mismatch', () => mod.load_pk_uncompressed_unchecked(badUnc), 'E-1109 PK_PIN_MISMATCH');

t = performance.now();
const initJson = mod.prover_init_pk(2, uncompressed, false);
report.timings_ms.prover_init_pk_cache = +(performance.now() - t).toFixed(1);
report.init_cache_json = JSON.parse(initJson);
check('init_cache_mode', report.init_cache_json.ok === true && report.init_cache_json.mode === 'cache', initJson);

// ── real prove #1 through prove_shielded_bundle_lecs1 ──────────────────────────
t = performance.now();
const bundle = mod.prove_shielded_bundle_lecs1(witness);
report.timings_ms.prove_1 = +(performance.now() - t).toFixed(1);
check('bundle_length_404', bundle.length === 404, String(bundle.length));
check('verify_lecs1_true', mod.verify_lecs1(bundle) === true);
check('bundle_magic', new TextDecoder().decode(bundle.subarray(0, 5)) === 'LECS1');
check('bundle_header', bundle[5] === 1 && bundle[6] === 2 && bundle[7] === 0);
const trailer = bundle[400] | (bundle[401] << 8) | (bundle[402] << 16) | (bundle[403] << 24);
check('bundle_trailer_404', (trailer >>> 0) === 404, String(trailer >>> 0));
fs.writeFileSync(outBundlePath, bundle);

// ── real prove #2 via the `prove_lecs1` alias: fresh CSPRNG randomness ─────────
t = performance.now();
const bundle2 = mod.prove_lecs1(witness);
report.timings_ms.prove_2 = +(performance.now() - t).toFixed(1);
check('bundle2_length_404', bundle2.length === 404, String(bundle2.length));
check('bundle2_verifies', mod.verify_lecs1(bundle2) === true);
const proof1 = Buffer.from(bundle.subarray(16, 144)).toString('hex');
const proof2 = Buffer.from(bundle2.subarray(16, 144)).toString('hex');
check('two_proofs_differ', proof1 !== proof2, 'identical proof bytes');
check('two_proofs_same_public_inputs', Buffer.from(bundle.subarray(144, 400)).equals(Buffer.from(bundle2.subarray(144, 400))));
report.bundle_sha256 = mod.sha256_hex(bundle);
report.proof_1_prefix = proof1.slice(0, 32);
report.proof_2_prefix = proof2.slice(0, 32);

// tampered bundle must not verify
const tampered = bundle.slice();
tampered[20] ^= 0x01;
check('tampered_bundle_rejected', mod.verify_lecs1(tampered) === false);

// ── cold init JSON via prover_init_pk(compressed=true) after making sure a
//    dropped PK fails closed and the compressed path works on the wasm too ─────
mod.prover_drop_pk(2);
expectThrow('prove_after_drop_fails', () => mod.prove_shielded_bundle_lecs1(witness), 'E-1109 PK_NOT_INITIALIZED');

console.log(JSON.stringify(report, null, 2));
if (outJsonPath) fs.writeFileSync(outJsonPath, JSON.stringify(report, null, 2));
if (process.exitCode) process.exit(process.exitCode);

function hexToBytes(hex) {
  const clean = hex.replace(/^0x/, '');
  if (clean.length % 2 !== 0) throw new Error('odd hex length');
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  return out;
}
