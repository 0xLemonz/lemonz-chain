#!/usr/bin/env node
// Phase 9B Wave 2A — real end-to-end test of the rebuilt wasm prover's **v2** surface
// (Node 22 V8, single-thread wasm32), while also re-confirming the untouched v1 exports.
//
//   node crates/lec-shielded-prover-wasm/scripts/e2e_wasm_prove_v2.mjs \
//     <pk2_v2_shielded_compressed.bin> <out_lecs2.bin> [out_json]
//
// Fixtures are read from crates/lec-groth16-shielded/fixtures/.
// Drives the exact JS exports the wallet Worker will call:
//   prover_version_v2 / pk_sha256_pin_v2 / vk2_sha256_pin_v2 /
//   pk_uncompressed_sha256_pin_v2 / pk_compressed_bytes_v2 / pk_uncompressed_bytes_v2 /
//   verify_vk_pin_v2 / prover_init_pk_v2 / prover_pk_uncompressed_v2 / prover_drop_pk_v2 /
//   prove_shielded_bundle_lecs2 / prove_lecs2 / verify_lecs2 / derive_diversified_pk
// and the untouched v1 exports (prover_version / verify_lecs1 / prove_shielded_bundle_lecs1).

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const pkgDir = path.resolve(here, '../pkg');
const fixturesDir = path.resolve(here, '../../lec-groth16-shielded/fixtures');
const wasmPath = path.join(pkgDir, 'lec_shielded_prover_wasm_bg.wasm');

const [, , pkPath, outBundlePath, outJsonPath] = process.argv;
if (!pkPath || !outBundlePath) {
  console.error('usage: e2e_wasm_prove_v2.mjs <pk2_v2_compressed.bin> <out_lecs2.bin> [out_json]');
  process.exit(2);
}

const mod = await import(path.join(pkgDir, 'lec_shielded_prover_wasm.js'));
const init = mod.default;
const wasmBytes = fs.readFileSync(wasmPath);
const tInit = performance.now();
const wasmExports = await init({ module_or_path: wasmBytes });
const initMs = performance.now() - tInit;

const report = {
  wasm_bytes: wasmBytes.length,
  wasm_sha256: mod.sha256_hex(wasmBytes),
  node: process.version,
  instantiate_ms: +initMs.toFixed(1),
  checks: {},
  timings_ms: {},
};
let failed = 0;
const check = (name, cond, detail) => {
  report.checks[name] = cond ? true : { failed: detail ?? true };
  if (!cond) {
    failed += 1;
    console.error(`CHECK FAILED: ${name}`, detail ?? '');
  }
};
const fx = (name) => new Uint8Array(fs.readFileSync(path.join(fixturesDir, name)));
const fxHex = (name) => fs.readFileSync(path.join(fixturesDir, name), 'utf8').trim();
const hexToBytes = (hex) => {
  const clean = hex.replace(/^0x/, '');
  if (clean.length % 2 !== 0) throw new Error('odd hex length');
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  return out;
};
const bytesToHex = (b) => Buffer.from(b).toString('hex');
const expectThrow = (name, fn, needle) => {
  try {
    fn();
    check(name, false, 'did not throw');
  } catch (e) {
    const msg = String(e && e.message ? e.message : e);
    check(name, msg.includes(needle), msg);
  }
};

// ── pins / version (v2 additive, v1 untouched) ────────────────────────────────
report.version_v2 = mod.prover_version_v2();
report.version_v1 = mod.prover_version();
check('v2_version_prefix', report.version_v2.startsWith('lec-shielded-prover-wasm/2 (K=2 v2, vk 0e246ab9'), report.version_v2);
check('v1_version_prefix', report.version_v1.startsWith('lec-shielded-prover-wasm/1 (K=2, vk 7fb92c5d'), report.version_v1);
check('pk_v2_pin', mod.pk_sha256_pin_v2() === '205fa4b3ce2272b5e8f3aa0fbdbce7574fb5ce1ad0fde7be2803441b3b36a457', mod.pk_sha256_pin_v2());
check('pk_v2_uncompressed_pin', mod.pk_uncompressed_sha256_pin_v2() === 'aba98ca24675b618b849484f774f599a06f972f4a2c4b48eb5ba694c92904e6e', mod.pk_uncompressed_sha256_pin_v2());
check('vk2_v2_pin', mod.vk2_sha256_pin_v2() === '0e246ab99253f8ee3a744965a3aba9e3b1fad00fef994dd307b539e1121ef6d4', mod.vk2_sha256_pin_v2());
check('pk_v2_bytes', mod.pk_compressed_bytes_v2() === 7688976, String(mod.pk_compressed_bytes_v2()));
check('pk_v2_uncompressed_bytes', mod.pk_uncompressed_bytes_v2() === 15377904, String(mod.pk_uncompressed_bytes_v2()));
mod.verify_vk_pin_v2();
check('verify_vk_pin_v2', true);
// v1 pins unchanged
check('v1_pk_pin', mod.pk_sha256_pin() === 'e7107e874cc0e02bfab63bc7450a7fb7e704290343dc6951d7358e31e94cf877', mod.pk_sha256_pin());
check('v1_vk2_pin', mod.vk2_sha256_pin() === '7fb92c5dcfbf6657d96036c28fd5aee784115a0a827a439d43b601c91a02832f', mod.vk2_sha256_pin());
mod.verify_vk_pin();
check('verify_vk_pin_v1', true);

// ── derive_diversified_pk golden vector (V2-42) ───────────────────────────────
const nk7 = '07' + '00'.repeat(31);
const d11 = '0102030405060708090a0b';
const pkD = mod.derive_diversified_pk(nk7, d11);
check('derive_diversified_pk_golden', pkD === '12220cd312173ed973ffa6a5dcd4d70e347eac6e0594f670422bb6f1e7cc8526', pkD);
expectThrow('derive_diversified_pk_zero_d', () => mod.derive_diversified_pk(nk7, '00'.repeat(11)), 'E-1113 WITNESS_INVALID');

// ── verify_lecs2 on fixtures + tamper matrix (no PK needed) ───────────────────
const bundleUnshield = fx('lecs2_k2_unshield.bin');
const bundleZz = fx('lecs2_k2_zz.bin');
const bundleDiv = fx('lecs2_k2_diversified.bin');
const bundleK8 = fx('lecs2_k8_unshield.bin');
check('fixture_unshield_len_484', bundleUnshield.length === 484, String(bundleUnshield.length));
check('verify_lecs2_fixture_unshield', mod.verify_lecs2(bundleUnshield) === true);
check('verify_lecs2_fixture_zz', mod.verify_lecs2(bundleZz) === true);
check('verify_lecs2_fixture_diversified', mod.verify_lecs2(bundleDiv) === true);
check('verify_lecs2_rejects_k8_fixture', mod.verify_lecs2(bundleK8) === false);

// 1-bit flip in the proof / public inputs / exit fields → false
for (const pos of [16, 20, 100, 144, 160, 400, 420, 432, 440, 464, 480]) {
  const tampered = bundleUnshield.slice();
  tampered[pos] ^= 0x01;
  check(`verify_lecs2_rejects_bitflip_${pos}`, mod.verify_lecs2(tampered) === false);
}
// v1 LECS1 bundle (built from untouched v1 fixtures): LECS2 verifier rejects it, v1 verifier accepts it
const proof2v1 = fx('proof2_shielded.bin');
const inputs2v1 = fx('inputs2_shielded.bin');
const lecs1 = new Uint8Array(404);
lecs1.set(new TextEncoder().encode('LECS1'), 0);
lecs1[5] = 1; lecs1[6] = 2; lecs1[7] = 0;
lecs1.set(proof2v1, 16);
lecs1.set(inputs2v1.subarray(32, 288), 144);
new DataView(lecs1.buffer).setUint32(400, 404, true);
check('v1_bundle_rejected_by_v2_verifier', mod.verify_lecs2(lecs1) === false);
check('v1_bundle_still_verified_by_v1_verifier', mod.verify_lecs1(lecs1) === true);

// ── PK path: fail closed before init ──────────────────────────────────────────
const lecw2Unshield = hexToBytes(fxHex('lecw2_k2_unshield.hex'));
const lecw2Zz = hexToBytes(fxHex('lecw2_k2_zz.hex'));
const lecw2Div = hexToBytes(fxHex('lecw2_k2_diversified.hex'));
check('lecw2_len_2667', lecw2Unshield.length === 2667, String(lecw2Unshield.length));
expectThrow('prove_v2_without_pk_fails', () => mod.prove_shielded_bundle_lecs2(lecw2Unshield), 'E-1109 PK_NOT_INITIALIZED');

const compressed = new Uint8Array(fs.readFileSync(pkPath));
check('pk_v2_file_length', compressed.length === 7688976, String(compressed.length));
check('pk_v2_file_sha256', mod.sha256_hex(compressed) === mod.pk_sha256_pin_v2());
const badPk = compressed.slice();
badPk[1234] ^= 0x01;
expectThrow('pk_v2_pin_mismatch', () => mod.prover_init_pk_v2(2, badPk, true), 'E-1109 PK_PIN_MISMATCH');
expectThrow('pk_v2_short', () => mod.prover_init_pk_v2(2, compressed.subarray(0, compressed.length - 1), true), 'E-1109 PK_PIN_MISMATCH');

// ── cold path: compressed → validated deserialize (~15 s expected in wasm) ────
let t = performance.now();
const initJson = mod.prover_init_pk_v2(2, compressed, true);
report.timings_ms.init_pk_v2_cold = +(performance.now() - t).toFixed(1);
report.init_cold_json = JSON.parse(initJson);
check('init_cold_mode', report.init_cold_json.ok === true && report.init_cold_json.mode === 'compressed' && report.init_cold_json.v === 2, initJson);

t = performance.now();
const uncompressed = mod.prover_pk_uncompressed_v2(2);
report.timings_ms.pk_uncompressed_export = +(performance.now() - t).toFixed(1);
check('uncompressed_v2_length', uncompressed.length === 15377904, String(uncompressed.length));
check('uncompressed_v2_sha256', mod.sha256_hex(uncompressed) === mod.pk_uncompressed_sha256_pin_v2());
report.mem_after_cold_bytes = wasmExports && wasmExports.memory ? wasmExports.memory.buffer.byteLength : null;

// ── warm path: pin-checked unchecked deserialize (~54 ms expected in wasm) ────
mod.prover_drop_pk_v2(2);
const badUnc = uncompressed.slice();
badUnc[0] ^= 0x01;
expectThrow('uncompressed_v2_pin_mismatch', () => mod.prover_init_pk_v2(2, badUnc, false), 'E-1109 PK_PIN_MISMATCH');
t = performance.now();
const warmJson = mod.prover_init_pk_v2(2, uncompressed, false);
report.timings_ms.init_pk_v2_warm = +(performance.now() - t).toFixed(1);
report.init_warm_json = JSON.parse(warmJson);
check('init_warm_mode', report.init_warm_json.ok === true && report.init_warm_json.mode === 'cache', warmJson);

// ── real v2 prove #1: LECW2 Unshield → 484 B LECS2 ────────────────────────────
t = performance.now();
const bundle = mod.prove_shielded_bundle_lecs2(lecw2Unshield);
report.timings_ms.prove_v2_1 = +(performance.now() - t).toFixed(1);
check('bundle_len_484', bundle.length === 484, String(bundle.length));
check('bundle_magic', new TextDecoder().decode(bundle.subarray(0, 5)) === 'LECS2');
check('bundle_header', bundle[5] === 1 && bundle[6] === 2 && bundle[7] === 0);
const trailer = new DataView(bundle.buffer, bundle.byteOffset, bundle.byteLength).getUint32(480, true);
check('bundle_trailer_484', trailer === 484, String(trailer));
check('verify_lecs2_proved', mod.verify_lecs2(bundle) === true);
check('proved_ext_matches_golden', bytesToHex(bundle.subarray(400, 432)) === '50adefea2835c6c4e75f0b637067a5728bb660ff8e274057550f58e5a5f8a617');
const amount = new DataView(bundle.buffer, bundle.byteOffset, bundle.byteLength).getBigUint64(464, true);
check('proved_amount_7_lec', amount === 700000000n, String(amount));
const recipient = bytesToHex(bundle.subarray(432, 464));
check('proved_recipient_pkh', recipient === '1c6ec113335b3bf68f8bafab38fdfeed384aafc2' + '00'.repeat(12), recipient);
fs.writeFileSync(outBundlePath, bundle);
report.bundle_sha256 = mod.sha256_hex(bundle);

// ── real v2 prove #2 (alias prove_lecs2): fresh CSPRNG randomness ─────────────
t = performance.now();
const bundle2 = mod.prove_lecs2(lecw2Unshield);
report.timings_ms.prove_v2_2 = +(performance.now() - t).toFixed(1);
check('bundle2_len_484', bundle2.length === 484, String(bundle2.length));
check('bundle2_verifies', mod.verify_lecs2(bundle2) === true);
check('two_v2_proofs_differ', bytesToHex(bundle.subarray(16, 144)) !== bytesToHex(bundle2.subarray(16, 144)));
check('two_v2_same_public_words', bytesToHex(bundle.subarray(144, 484)) === bytesToHex(bundle2.subarray(144, 484)));

// ── 1-bit flip after prove → false ────────────────────────────────────────────
const tampered = bundle.slice();
tampered[16 + 5] ^= 0x01;
check('tampered_v2_proof_rejected', mod.verify_lecs2(tampered) === false);
const tamperedExt = bundle.slice();
tamperedExt[400] ^= 0x01;
check('tampered_v2_ext_rejected', mod.verify_lecs2(tamperedExt) === false);

// ── z→z (kind 0x00) and diversified-branch (is_static=0) proves ───────────────
t = performance.now();
const bundleZzProved = mod.prove_lecs2(lecw2Zz);
report.timings_ms.prove_v2_zz = +(performance.now() - t).toFixed(1);
check('zz_proved_len_484', bundleZzProved.length === 484);
check('zz_proved_verifies', mod.verify_lecs2(bundleZzProved) === true);
check('zz_proved_ext_golden', bytesToHex(bundleZzProved.subarray(400, 432)) === 'fb7becc01088aa7bf7c24dc8b126511bf7b0993fd6d80e273975439047b6b91f');

t = performance.now();
const bundleDivProved = mod.prove_lecs2(lecw2Div);
report.timings_ms.prove_v2_diversified = +(performance.now() - t).toFixed(1);
check('div_proved_len_484', bundleDivProved.length === 484);
check('div_proved_verifies', mod.verify_lecs2(bundleDivProved) === true);

// ── nk_B != nk_A → error (circuit unsatisfiable before proving) ───────────────
const wrongNk = lecw2Unshield.slice();
wrongNk[178] = 8; // action0.nk: 7 → 8 (owner_pk_in stays H(7))
t = performance.now();
expectThrow('nk_b_ne_nk_a_rejected', () => mod.prove_shielded_bundle_lecs2(wrongNk), 'E-1113 UNSATISFIABLE');
report.timings_ms.reject_wrong_nk = +(performance.now() - t).toFixed(1);

// ── witness-level errors (no prove attempted) ─────────────────────────────────
const feeBad = lecw2Unshield.slice();
feeBad[9] = 1;
expectThrow('fee_nonzero_rejected', () => mod.prove_lecs2(feeBad), 'E-1113 FEE_NONZERO');
const tailBad = lecw2Unshield.slice();
tailBad[33 + 20] = 1;
expectThrow('recipient_tail_nonzero_rejected', () => mod.prove_lecs2(tailBad), 'E-1113 WITNESS_INVALID');
const sumBad = lecw2Unshield.slice();
sumBad[17] = (sumBad[17] + 1) & 0xff;
expectThrow('value_balance_rejected', () => mod.prove_lecs2(sumBad), 'E-1113 VALUE_BALANCE');
expectThrow('lecw1_input_rejected', () => mod.prove_lecs2(lecs1), 'E-1113 WITNESS_INVALID');

// ── failure paths ─────────────────────────────────────────────────────────────
expectThrow('k8_kind_unsupported', () => mod.prover_init_pk_v2(8, compressed, true), 'E-1109 UNSUPPORTED_KIND');
report.mem_after_prove_bytes = wasmExports && wasmExports.memory ? wasmExports.memory.buffer.byteLength : null;
mod.prover_drop_pk_v2(2);
expectThrow('prove_after_drop_fails', () => mod.prove_shielded_bundle_lecs2(lecw2Unshield), 'E-1109 PK_NOT_INITIALIZED');

report.failed_checks = failed;
console.log(JSON.stringify(report, null, 2));
if (outJsonPath) fs.writeFileSync(outJsonPath, JSON.stringify(report, null, 2));
if (failed > 0) process.exit(1);
