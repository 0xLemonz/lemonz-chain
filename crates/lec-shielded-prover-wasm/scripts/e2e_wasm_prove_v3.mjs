#!/usr/bin/env node
// Phase 14B — real end-to-end test of the rebuilt wasm prover's **v3** surface
// (Node 22 V8, single-thread wasm32), while also re-confirming v1/v2 exports.
//
//   node crates/lec-shielded-prover-wasm/scripts/e2e_wasm_prove_v3.mjs \
//     <pk2_v3_compressed.bin> <pk_mint_v3_compressed.bin> <out_dir> [out_json]
//
// Fixtures are read from crates/lec-groth16-shielded/fixtures/.

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const pkgDir = path.resolve(here, '../pkg');
const fixturesDir = path.resolve(here, '../../lec-groth16-shielded/fixtures');
const wasmPath = path.join(pkgDir, 'lec_shielded_prover_wasm_bg.wasm');

const [, , pkV3Path, pkMintPath, outDir, outJsonPath] = process.argv;
if (!pkV3Path || !pkMintPath || !outDir) {
  console.error(
    'usage: e2e_wasm_prove_v3.mjs <pk2_v3_compressed.bin> <pk_mint_v3_compressed.bin> <out_dir> [out_json]'
  );
  process.exit(2);
}
fs.mkdirSync(outDir, { recursive: true });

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

const GENESIS_HEX = '997ac206c5c151922e4346b7c9fa77787a9c9d9ef393688d62cccc7503ba0c64';
const GENESIS_BAD = 'aa' + GENESIS_HEX.slice(2);

// ── pins / version (v3 additive, v1/v2 untouched) ────────────────────────────
report.version_v3 = mod.prover_version_v3();
report.version_v2 = mod.prover_version_v2();
report.version_v1 = mod.prover_version();
check('v3_version_prefix', report.version_v3.startsWith('lec-shielded-prover-wasm/3 (v3 K=2 vk 03d137e3'), report.version_v3);
check('v2_version_prefix', report.version_v2.startsWith('lec-shielded-prover-wasm/2 (K=2 v2, vk 0e246ab9'), report.version_v2);
check('v1_version_prefix', report.version_v1.startsWith('lec-shielded-prover-wasm/1 (K=2, vk 7fb92c5d'), report.version_v1);
check('pk_v3_pin', mod.pk_v3_sha256_pin(0) === '0f0d17c9f92c8c999256a055fb9e088881d9c922075a53f5dede9b026c37146d', mod.pk_v3_sha256_pin(0));
check('pk_v3_unc_pin', mod.pk_v3_uncompressed_sha256_pin(0) === '6ca1403065d3cd2fa6bdad115d3eb2934ffe3142061a12938c19c48fb6dc2852', mod.pk_v3_uncompressed_sha256_pin(0));
check('vk_v3_pin', mod.vk_v3_sha256_pin(0) === '03d137e3d88bc53eab026e46530b69a521b3db2cc5fa91023a2da6e17e7bf315', mod.vk_v3_sha256_pin(0));
check('pk_mint_pin', mod.pk_v3_sha256_pin(1) === 'c154469935e0cfce7897d0984e894c16cfae8bf1d4ed75cb60f4be3e31834b18', mod.pk_v3_sha256_pin(1));
check('pk_mint_unc_pin', mod.pk_v3_uncompressed_sha256_pin(1) === '8ba0ef2071bd048485eb9e1ee25f7b1da0838b9ab3a5b8c3fbc6d3e7b03e0b4f', mod.pk_v3_uncompressed_sha256_pin(1));
check('vk_mint_pin', mod.vk_v3_sha256_pin(1) === '66cb9bee914c71a6c1188e8928393caedcc2c543648039d12541c614cd20b30f', mod.vk_v3_sha256_pin(1));
check('pk_v3_bytes', mod.pk_v3_compressed_bytes(0) === 8007376, String(mod.pk_v3_compressed_bytes(0)));
check('pk_v3_unc_bytes', mod.pk_v3_uncompressed_bytes(0) === 16014704, String(mod.pk_v3_uncompressed_bytes(0)));
check('pk_mint_bytes', mod.pk_v3_compressed_bytes(1) === 368880, String(mod.pk_v3_compressed_bytes(1)));
check('pk_mint_unc_bytes', mod.pk_v3_uncompressed_bytes(1) === 737712, String(mod.pk_v3_uncompressed_bytes(1)));
mod.verify_vk_pin_v3(0);
mod.verify_vk_pin_v3(1);
check('verify_vk_pin_v3_slots', true);
expectThrow('unsupported_slot', () => mod.pk_v3_sha256_pin(2), 'E-1109 UNSUPPORTED_KIND');
// v1/v2 pins unchanged
check('v2_pk_pin', mod.pk_sha256_pin_v2() === '205fa4b3ce2272b5e8f3aa0fbdbce7574fb5ce1ad0fde7be2803441b3b36a457');
check('v1_pk_pin', mod.pk_sha256_pin() === 'e7107e874cc0e02bfab63bc7450a7fb7e704290343dc6951d7358e31e94cf877');
mod.verify_vk_pin_v2();
mod.verify_vk_pin();
check('v1_v2_vk_pins_still_ok', true);

// ── verify_lecs3 / verify_lecm3 on fixtures + tamper matrix (no PK needed) ────
const fl = {
  lec: fx('lecs3_k2_transfer_lec.bin'),
  token: fx('lecs3_k2_transfer_token.bin'),
  legacy: fx('lecs3_k2_transfer_legacy.bin'),
  burn: fx('lecs3_k2_burn_sample.bin'),
  fee: fx('lecs3_k2_fee_burn.bin'),
};
for (const [k, b] of Object.entries(fl)) {
  check(`verify_lecs3_fixture_${k}`, b.length === 420 && mod.verify_lecs3(b) === true, `${b.length}`);
}
const lecm3Fixture = fx('lecm3_faucet.bin');
check('verify_lecm3_fixture', lecm3Fixture.length === 388 && mod.verify_lecm3(lecm3Fixture, GENESIS_HEX) === true);
check('verify_lecm3_wrong_genesis', mod.verify_lecm3(lecm3Fixture, GENESIS_BAD) === false);
check('verify_lecm3_bad_genesis_hex', mod.verify_lecm3(lecm3Fixture, 'zz') === false);
for (const pos of [16, 24, 100, 144, 160, 336, 368, 376, 384]) {
  const t = fl.lec.slice();
  t[pos] ^= 0x01;
  check(`verify_lecs3_rejects_bitflip_${pos}`, mod.verify_lecs3(t) === false);
}
check('verify_lecs3_rejects_v2_bundle', mod.verify_lecs3(fx('lecs2_k2_zz.bin')) === false);
check('verify_lecs2_v2_fixture_still_true', mod.verify_lecs2(fx('lecs2_k2_zz.bin')) === true);
for (const pos of [16, 144, 208, 240, 272, 280]) {
  const t = lecm3Fixture.slice();
  t[pos] ^= 0x01;
  check(`verify_lecm3_rejects_bitflip_${pos}`, mod.verify_lecm3(t, GENESIS_HEX) === false);
}

// ── witness inputs ───────────────────────────────────────────────────────────
const wLec = hexToBytes(fxHex('lecw3_k2_transfer_lec.hex'));
const wToken = hexToBytes(fxHex('lecw3_k2_transfer_token.hex'));
const wBurn = hexToBytes(fxHex('lecw3_k2_burn_sample.hex'));
const wLegacy = hexToBytes(fxHex('lecw3_k2_transfer_legacy.hex'));
const wFee = hexToBytes(fxHex('lecw3f_k2_fee_burn.hex'));
const wMint = hexToBytes(fxHex('lemw3_faucet.hex'));
const wMintToken = hexToBytes(fxHex('lemw3_token.hex'));
check('lecw3_len_2795', wLec.length === 2795, String(wLec.length));
check('lecw3f_len_2859', wFee.length === 2859, String(wFee.length));
check('lemw3_len_368', wMint.length === 368, String(wMint.length));

// fail closed before PK init
expectThrow('prove_lecs3_without_pk', () => mod.prove_lecs3(wLec), 'E-1109 PK_NOT_INITIALIZED');
expectThrow('prove_lecm3_without_pk', () => mod.prove_lecm3(wMint), 'E-1109 PK_NOT_INITIALIZED');
expectThrow('prove_lecs3_bad_witness', () => mod.prove_lecs3(wLec.subarray(0, 100)), 'E-1113 WITNESS_INVALID');
expectThrow('prove_lecm3_bad_witness', () => mod.prove_lecm3(wMint.subarray(0, 360)), 'E-1113 WITNESS_INVALID');

// ── slot 0: pk2_v3 compressed (cold) → uncompressed export → warm load ────────
const compressed = new Uint8Array(fs.readFileSync(pkV3Path));
check('pk_v3_file_len', compressed.length === 8007376, String(compressed.length));
check('pk_v3_file_sha', mod.sha256_hex(compressed) === mod.pk_v3_sha256_pin(0));
const badPk = compressed.slice();
badPk[1234] ^= 0x01;
expectThrow('pk_v3_pin_mismatch', () => mod.prover_init_pk_v3(0, badPk, true), 'E-1109 PK_PIN_MISMATCH');
expectThrow('pk_v3_short', () => mod.prover_init_pk_v3(0, compressed.subarray(0, compressed.length - 1), true), 'E-1109 PK_PIN_MISMATCH');

let t = performance.now();
const initJson = mod.prover_init_pk_v3(0, compressed, true);
report.timings_ms.init_pk_v3_cold = +(performance.now() - t).toFixed(1);
report.init_cold_json = JSON.parse(initJson);
check('init_cold_mode', report.init_cold_json.ok === true && report.init_cold_json.mode === 'compressed' && report.init_cold_json.slot === 0, initJson);

t = performance.now();
const uncompressed = mod.prover_pk_uncompressed_v3(0);
report.timings_ms.pk_v3_uncompressed_export = +(performance.now() - t).toFixed(1);
check('v3_uncompressed_len', uncompressed.length === 16014704, String(uncompressed.length));
check('v3_uncompressed_sha', mod.sha256_hex(uncompressed) === mod.pk_v3_uncompressed_sha256_pin(0));
report.mem_after_cold_bytes = wasmExports && wasmExports.memory ? wasmExports.memory.buffer.byteLength : null;

mod.prover_drop_pk_v3(0);
const badUnc = uncompressed.slice();
badUnc[0] ^= 0x01;
expectThrow('v3_uncompressed_pin_mismatch', () => mod.prover_init_pk_v3(0, badUnc, false), 'E-1109 PK_PIN_MISMATCH');
t = performance.now();
const warmJson = mod.prover_init_pk_v3(0, uncompressed, false);
report.timings_ms.init_pk_v3_warm = +(performance.now() - t).toFixed(1);
report.init_warm_json = JSON.parse(warmJson);
check('init_warm_mode', report.init_warm_json.ok === true && report.init_warm_json.mode === 'cache', warmJson);

// ── real v3 prove: LEC z→z TRANSFER → 420 B LECS3 ─────────────────────────────
t = performance.now();
const lecs3 = mod.prove_lecs3(wLec);
report.timings_ms.prove_lecs3_zz = +(performance.now() - t).toFixed(1);
check('lecs3_len_420', lecs3.length === 420, String(lecs3.length));
check('lecs3_magic', new TextDecoder().decode(lecs3.subarray(0, 5)) === 'LECS3');
check('lecs3_header', lecs3[5] === 1 && lecs3[6] === 2 && lecs3[7] === 0);
const trailer = new DataView(lecs3.buffer, lecs3.byteOffset, lecs3.byteLength).getUint32(416, true);
check('lecs3_trailer_420', trailer === 420, String(trailer));
check('lecs3_verify', mod.verify_lecs3(lecs3) === true);
check('lecs3_ext_null_golden', bytesToHex(lecs3.subarray(384, 416)) === 'a2ea8d746addc4f8d5c9223f58db927952466f0b873a2059ff961b42b8114714');
check('lecs3_transfer_asset_zero', lecs3.subarray(336, 368).every((b) => b === 0));
check('lecs3_transfer_pool_zero', lecs3.subarray(368, 384).every((b) => b === 0));
fs.writeFileSync(path.join(outDir, 'wasm_lecs3_zz.bin'), lecs3);
report.lecs3_zz_sha256 = mod.sha256_hex(lecs3);

// second proof (fresh CSPRNG randomness) differs only in proof bytes
t = performance.now();
const lecs3b = mod.prove_lecs3(wLec);
report.timings_ms.prove_lecs3_zz_2 = +(performance.now() - t).toFixed(1);
check('lecs3b_verify', mod.verify_lecs3(lecs3b) === true);
check('two_proofs_differ', bytesToHex(lecs3.subarray(16, 144)) !== bytesToHex(lecs3b.subarray(16, 144)));
check('same_public_words', bytesToHex(lecs3.subarray(144, 420)) === bytesToHex(lecs3b.subarray(144, 420)));

// token transfer / legacy spend / burn / fee-burn / fee-burn with created asset binding
for (const [label, w] of [['token', wToken], ['legacy', wLegacy]]) {
  t = performance.now();
  const b = mod.prove_lecs3(w);
  report.timings_ms[`prove_lecs3_${label}`] = +(performance.now() - t).toFixed(1);
  check(`lecs3_${label}_verify`, b.length === 420 && mod.verify_lecs3(b) === true);
  check(`lecs3_${label}_hidden`, bytesToHex(b.subarray(336, 384)) === '00'.repeat(48));
}
t = performance.now();
const burnBundle = mod.prove_lecs3(wBurn);
report.timings_ms.prove_lecs3_burn = +(performance.now() - t).toFixed(1);
check('lecs3_burn_verify', mod.verify_lecs3(burnBundle) === true);
check('lecs3_burn_reveals_asset', bytesToHex(burnBundle.subarray(336, 368)) === 'e2da5a665287526fba7149ea9ef1a32daa53ef20562055b42014446b359e7912');
check('lecs3_burn_reveals_amount', new DataView(burnBundle.buffer, burnBundle.byteOffset, burnBundle.byteLength).getBigUint64(368, true) === 250000000n);
fs.writeFileSync(path.join(outDir, 'wasm_lecs3_burn.bin'), burnBundle);

t = performance.now();
const feeBundle = mod.prove_lecs3(wFee);
report.timings_ms.prove_lecs3_fee = +(performance.now() - t).toFixed(1);
check('lecs3_fee_verify', mod.verify_lecs3(feeBundle) === true);
check('lecs3_fee_amount', new DataView(feeBundle.buffer, feeBundle.byteOffset, feeBundle.byteLength).getBigUint64(368, true) === 500000000n);
const feeExtHex = bytesToHex(feeBundle.subarray(384, 416));
check('lecs3_fee_ext_nonzero', feeExtHex !== '00'.repeat(32));
fs.writeFileSync(path.join(outDir, 'wasm_lecs3_fee.bin'), feeBundle);

// adversarial witness: nk 7 → 8 → UNSATISFIABLE (before proof)
const wrongNk = wLec.slice();
wrongNk[65 + 1 + 32 + 32 + 8 + 8 + 32 + 32] = 8;
t = performance.now();
expectThrow('nk_b_ne_nk_a_rejected', () => mod.prove_lecs3(wrongNk), 'E-1113 UNSATISFIABLE');
report.timings_ms.reject_wrong_nk = +(performance.now() - t).toFixed(1);
const feeBad = wLec.slice();
feeBad[9] = 1;
expectThrow('fee_nonzero_rejected', () => mod.prove_lecs3(feeBad), 'E-1113 FEE_NONZERO');
const truncW = wLec.slice(0, 2700);
expectThrow('witness_truncated_rejected', () => mod.prove_lecs3(truncW), 'E-1113 WITNESS_INVALID');
report.mem_after_v3_prove_bytes = wasmExports && wasmExports.memory ? wasmExports.memory.buffer.byteLength : null;

// ── slot 1: mint PK → 388 B LECM3 ─────────────────────────────────────────────
const mintPk = new Uint8Array(fs.readFileSync(pkMintPath));
check('pk_mint_file_len', mintPk.length === 368880, String(mintPk.length));
check('pk_mint_file_sha', mod.sha256_hex(mintPk) === mod.pk_v3_sha256_pin(1));
t = performance.now();
const mintInitJson = mod.prover_init_pk_v3(1, mintPk, true);
report.timings_ms.init_pk_mint_cold = +(performance.now() - t).toFixed(1);
check('mint_init_ok', JSON.parse(mintInitJson).slot === 1, mintInitJson);
// slot 0 must still be loaded independently
check('slot0_still_loaded_after_slot1', mod.prove_lecs3(wLec).length === 420);

t = performance.now();
const lecm3 = mod.prove_lecm3(wMint);
report.timings_ms.prove_lecm3_faucet = +(performance.now() - t).toFixed(1);
check('lecm3_len_388', lecm3.length === 388, String(lecm3.length));
check('lecm3_magic', new TextDecoder().decode(lecm3.subarray(0, 5)) === 'LECM3');
check('lecm3_verify', mod.verify_lecm3(lecm3, GENESIS_HEX) === true);
check('lecm3_wrong_genesis_false', mod.verify_lecm3(lecm3, GENESIS_BAD) === false);
fs.writeFileSync(path.join(outDir, 'wasm_lecm3_faucet.bin'), lecm3);
report.lecm3_faucet_sha256 = mod.sha256_hex(lecm3);
const lecm3b = mod.prove_lecm3(wMint);
check('lecm3b_verify', mod.verify_lecm3(lecm3b, GENESIS_HEX) === true);
check('mint_proofs_differ', bytesToHex(lecm3.subarray(16, 144)) !== bytesToHex(lecm3b.subarray(16, 144)));
check('mint_public_words_same', bytesToHex(lecm3.subarray(144, 388)) === bytesToHex(lecm3b.subarray(144, 388)));

// mint witness-level errors
const badAuth = wMint.slice();
badAuth[80] ^= 1;
expectThrow('mint_bad_auth_digest', () => mod.prove_lecm3(badAuth), 'E-1113 WITNESS_INVALID');
expectThrow('mint_token_witness_rejected', () => mod.prove_lecm3(wMintToken), 'E-1113 ASSET_ID_INVALID');
const wrongPool = wMint.slice();
wrongPool[8] = 1; // pool_in 1,000,000,000 → 1,000,000,001
expectThrow('mint_wrong_pool_in', () => mod.prove_lecm3(wrongPool), 'E-1113 VALUE_BALANCE');
const sumBad = wMint.slice();
sumBad[224] = 1; // out0 value 600,000,000 → 600,000,001
// fix pool_in to match so the parser accepts, then auth binding still refers to old pool → WITNESS_INVALID
expectThrow('mint_output_sum_rejected', () => mod.prove_lecm3(sumBad), 'E-1113 VALUE_BALANCE');

// drop + cleanup
mod.prover_drop_pk_v3(0);
expectThrow('prove_lecs3_after_drop', () => mod.prove_lecs3(wLec), 'E-1109 PK_NOT_INITIALIZED');
mod.prover_drop_pk_v3(1);
expectThrow('prove_lecm3_after_drop', () => mod.prove_lecm3(wMint), 'E-1109 PK_NOT_INITIALIZED');

report.mem_final_bytes = wasmExports && wasmExports.memory ? wasmExports.memory.buffer.byteLength : null;
report.failed_checks = failed;
console.log(JSON.stringify(report, null, 2));
if (outJsonPath) fs.writeFileSync(outJsonPath, JSON.stringify(report, null, 2));
if (failed > 0) process.exit(1);
