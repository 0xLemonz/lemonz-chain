#!/usr/bin/env node
// Phase 14F — real Node 22 V8 wasm smoke test for generic `prove_mint_note`
// (`LEMW3` token mint witness → canonical 264-byte embedded `LECMA1` mint bundle)
// and cross-verification through the real `lec_groth16_gate_v3.wasm` `verify_mint_note`.
//
//   node crates/lec-shielded-prover-wasm/scripts/e2e_wasm_prove_mint_note.mjs \
//     <pk_mint_v3_compressed.bin> <lec_groth16_gate_v3.wasm> <out_dir> [out_json]

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(here, '../../..');
const pkgDir = path.resolve(here, '../pkg');
const fixturesDir = path.resolve(here, '../../lec-groth16-shielded/fixtures');
const cloudFixDir = path.join(repoRoot, 'apps/cloud/tests/fixtures/masp-v3');
const wasmPath = path.join(pkgDir, 'lec_shielded_prover_wasm_bg.wasm');

const [, , pkMintPath, gatePath, outDir, outJsonPath] = process.argv;
if (!pkMintPath || !gatePath || !outDir) {
  console.error(
    'usage: e2e_wasm_prove_mint_note.mjs <pk_mint_v3_compressed.bin> <lec_groth16_gate_v3.wasm> <out_dir> [out_json]'
  );
  process.exit(2);
}
fs.mkdirSync(outDir, { recursive: true });

const mod = await import(path.join(pkgDir, 'lec_shielded_prover_wasm.js'));
const wasmBytes = fs.readFileSync(wasmPath);
const tInit = performance.now();
const wasmExports = await mod.default({ module_or_path: wasmBytes });
const initMs = performance.now() - tInit;

const gateBytes = fs.readFileSync(gatePath);
const gateInstance = (await WebAssembly.instantiate(gateBytes, {})).instance;
const gate = gateInstance.exports;
if (typeof gate.verify_mint_note !== 'function') {
  throw new Error('gate-v3 wasm has no verify_mint_note export');
}
function gateVerifyMintNote(bundle) {
  const ptr = gate.lec_gate_v3_alloc(bundle.length) >>> 0;
  if (ptr === 0) throw new Error('gate lec_gate_v3_alloc returned 0');
  new Uint8Array(gate.memory.buffer, ptr, bundle.length).set(bundle);
  return gate.verify_mint_note(bundle.length);
}

const report = {
  wasm_bytes: wasmBytes.length,
  wasm_sha256: mod.sha256_hex(wasmBytes),
  gate_wasm_bytes: gateBytes.length,
  gate_wasm_sha256: mod.sha256_hex(new Uint8Array(gateBytes)),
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

check('version_v3_prefix', mod.prover_version_v3().startsWith('lec-shielded-prover-wasm/3 (v3 K=2 vk 03d137e3'));
check('has_prove_mint_note', typeof mod.prove_mint_note === 'function');
check('has_verify_mint_note', typeof mod.verify_mint_note === 'function');
check('pk_mint_pin', mod.pk_v3_sha256_pin(1) === 'c154469935e0cfce7897d0984e894c16cfae8bf1d4ed75cb60f4be3e31834b18');
check('vk_mint_pin', mod.vk_v3_sha256_pin(1) === '66cb9bee914c71a6c1188e8928393caedcc2c543648039d12541c614cd20b30f');

// Cloud Phase 14F fixture bundle (LECMA1 MINT op 2, 264 B) accepted by both
// the wasm self-verifier and the real gate-v3 wasm.
const lemonBundle = new Uint8Array(fs.readFileSync(path.join(cloudFixDir, 'mint_note_lemon.bin')));
check('fixture_lemon_len_264', lemonBundle.length === 264, String(lemonBundle.length));
check('fixture_lemon_verify_mint_note', mod.verify_mint_note(lemonBundle) === true);
check('fixture_lemon_gate_verify_mint_note', gateVerifyMintNote(lemonBundle) === 0, String(gateVerifyMintNote(lemonBundle)));
for (const pos of [8, 136, 168, 200, 232]) {
  const t = lemonBundle.slice();
  t[pos] ^= 0x01;
  check(`fixture_lemon_tamper_${pos}`, mod.verify_mint_note(t) === false && gateVerifyMintNote(t) !== 0);
}

// Generic token mint witness (asset_id != 0, pool_in 1,000, auth = create_digest).
const wToken = hexToBytes(fxHex('lemw3_token.hex'));
check('witness_token_len_368', wToken.length === 368, String(wToken.length));
const pkMint = new Uint8Array(fs.readFileSync(pkMintPath));
check('pk_mint_file_len', pkMint.length === 368880, String(pkMint.length));
check('pk_mint_file_sha', mod.sha256_hex(pkMint) === mod.pk_v3_sha256_pin(1));

// Fail closed before PK init.
expectThrow('prove_mint_note_without_pk', () => mod.prove_mint_note(wToken), 'E-1109 PK_NOT_INITIALIZED');
expectThrow('prove_mint_note_short_witness', () => mod.prove_mint_note(wToken.subarray(0, 360)), 'E-1113 WITNESS_INVALID');

let t = performance.now();
const initJson = mod.prover_init_pk_v3(1, pkMint, true);
report.timings_ms.init_pk_mint_cold = +(performance.now() - t).toFixed(1);
check('init_mint_ok', JSON.parse(initJson).slot === 1, initJson);

t = performance.now();
const bundle = mod.prove_mint_note(wToken);
report.timings_ms.prove_mint_note_token = +(performance.now() - t).toFixed(1);
check('bundle_len_264', bundle.length === 264, String(bundle.length));
check('bundle_pool_in_1000', new DataView(bundle.buffer, bundle.byteOffset, bundle.byteLength).getBigUint64(0, true) === 1000n);
check('bundle_asset_id_matches_witness', bytesToHex(bundle.subarray(200, 232)) === bytesToHex(wToken.subarray(16, 48)));
check('wasm_verify_mint_note_true', mod.verify_mint_note(bundle) === true);
const gateCode = gateVerifyMintNote(bundle);
report.gate_verify_mint_note_code = gateCode;
check('gate_wasm_verify_mint_note_zero', gateCode === 0, String(gateCode));
fs.writeFileSync(path.join(outDir, 'wasm_mint_note_token.bin'), bundle);
report.mint_note_token_sha256 = mod.sha256_hex(bundle);

// Second proof: fresh CSPRNG randomness differs only in the 128 proof bytes.
const bundle2 = mod.prove_mint_note(wToken);
check('bundle2_verify', mod.verify_mint_note(bundle2) === true && gateVerifyMintNote(bundle2) === 0);
check('two_proofs_differ', bytesToHex(bundle.subarray(8, 136)) !== bytesToHex(bundle2.subarray(8, 136)));
check('same_public_words', bytesToHex(bundle.subarray(136, 264)) === bytesToHex(bundle2.subarray(136, 264)));

// Faucet LEMW3 witness also works through the generic path.
const wFaucet = hexToBytes(fxHex('lemw3_faucet.hex'));
t = performance.now();
const faucetBundle = mod.prove_mint_note(wFaucet);
report.timings_ms.prove_mint_note_faucet = +(performance.now() - t).toFixed(1);
check('faucet_bundle_verify', faucetBundle.length === 264 && mod.verify_mint_note(faucetBundle) && gateVerifyMintNote(faucetBundle) === 0);
check('faucet_pool_in_1e9', new DataView(faucetBundle.buffer, faucetBundle.byteOffset, faucetBundle.byteLength).getBigUint64(0, true) === 1000000000n);

// Adversarial witness: output sum mismatch fails closed before proof.
const badSum = wToken.slice();
badSum[224] = 0xe7; // 600 -> 487? low byte change breaks out0+out1 == pool_in
expectThrow('witness_sum_mismatch', () => mod.prove_mint_note(badSum), 'E-1113 VALUE_BALANCE');

mod.prover_drop_pk_v3(1);
expectThrow('prove_mint_note_after_drop', () => mod.prove_mint_note(wToken), 'E-1109 PK_NOT_INITIALIZED');

report.mem_final_bytes = wasmExports && wasmExports.memory ? wasmExports.memory.buffer.byteLength : null;
report.failed_checks = failed;
console.log(JSON.stringify(report, null, 2));
if (outJsonPath) fs.writeFileSync(outJsonPath, JSON.stringify(report, null, 2));
if (failed > 0) process.exit(1);
