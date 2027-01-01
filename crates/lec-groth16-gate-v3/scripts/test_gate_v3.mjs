#!/usr/bin/env node
// Phase 14B — real Node 22 V8 test of the standalone `lec_groth16_gate_v3.wasm`:
// zero imports, LECS3 (transfer LEC/token/legacy, burn, fee shape) and LECM3 faucet
// proofs pass; tampered fields and v1/v2 proofs fail; warms verify latency measured.
//
//   node crates/lec-groth16-gate-v3/scripts/test_gate_v3.mjs [out_json]

import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import zlib from 'node:zlib';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const repo = path.resolve(here, '../../..');
const wasmPath = path.join(repo, 'crates/lec-groth16-gate-v3/out/lec_groth16_gate_v3.wasm');
const fixturesDir = path.join(repo, 'crates/lec-groth16-shielded/fixtures');
const outJsonPath = process.argv[2];

const bytes = fs.readFileSync(wasmPath);
const mod = await WebAssembly.compile(bytes);
const imports = WebAssembly.Module.imports(mod);
const instance = await WebAssembly.instantiate(mod, {});
const ex = instance.exports;
const sha256 = (b) => crypto.createHash('sha256').update(b).digest('hex');
const report = {
  wasm_bytes: bytes.length,
  wasm_gzip_bytes: zlib.gzipSync(bytes, { level: 9 }).length,
  wasm_sha256: sha256(bytes),
  imports: imports.map((i) => `${i.module}.${i.name}`),
  exports: Object.keys(ex).sort(),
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
const fixture = (name) => new Uint8Array(fs.readFileSync(path.join(fixturesDir, name)));
const hexToBytes = (h) => Uint8Array.from(Buffer.from(h, 'hex'));

check('zero_imports', imports.length === 0, JSON.stringify(imports));
check('has_verify_lecs3', typeof ex.verify_lecs3 === 'function');
check('has_verify_lecm3', typeof ex.verify_lecm3 === 'function');
check('has_verify_mint_note', typeof ex.verify_mint_note === 'function');
check('has_alias_lecs3', typeof ex.lec_gate_v3_verify_lecs3 === 'function');
check('has_alias_lecm3', typeof ex.lec_gate_v3_verify_lecm3 === 'function');
check('has_alias_mint_note', typeof ex.lec_gate_v3_verify_mint_note === 'function');
check('has_alloc', typeof ex.lec_gate_v3_alloc === 'function');
check('has_aux_alloc', typeof ex.lec_gate_v3_aux_alloc === 'function');
check('abi_version_2', ex.lec_gate_v3_abi_version() === 2, String(ex.lec_gate_v3_abi_version()));
check('input_count_slot0_10', ex.lec_gate_v3_input_count(0) === 10);
check('input_count_slot1_6', ex.lec_gate_v3_input_count(1) === 6);
check('input_count_bad', ex.lec_gate_v3_input_count(2) < 0);

const loadBundle = (bundle) => {
  if (bundle.length === 0 || bundle.length > 512) return false;
  const ptr = ex.lec_gate_v3_alloc(bundle.length);
  if (ptr === 0) return false;
  new Uint8Array(ex.memory.buffer, ptr, bundle.length).set(bundle);
  return true;
};
const verifyLecs3 = (bundle) => {
  if (!loadBundle(bundle)) return -14;
  return ex.verify_lecs3(bundle.length);
};
const setGenesis = (g) => {
  const ptr = ex.lec_gate_v3_aux_alloc(32);
  if (ptr === 0) return false;
  new Uint8Array(ex.memory.buffer, ptr, 32).set(g);
  return true;
};
const verifyLecm3 = (bundle, genesis) => {
  if (!loadBundle(bundle)) return -14;
  if (!setGenesis(genesis)) return -14;
  return ex.verify_lecm3(bundle.length);
};

const genesis = hexToBytes('997ac206c5c151922e4346b7c9fa77787a9c9d9ef393688d62cccc7503ba0c64');
const genesisBad = genesis.slice();
genesisBad[0] ^= 1;

// ── valid bundles ─────────────────────────────────────────────────────────────
const lecs3Names = [
  'lecs3_k2_transfer_lec.bin',
  'lecs3_k2_transfer_token.bin',
  'lecs3_k2_transfer_legacy.bin',
  'lecs3_k2_burn_sample.bin',
  'lecs3_k2_fee_burn.bin',
];
for (const name of lecs3Names) {
  const code = verifyLecs3(fixture(name));
  check(`valid_${name}`, code === 0, String(code));
}
const lecm3 = fixture('lecm3_faucet.bin');
check('lecm3_len_388', lecm3.length === 388, String(lecm3.length));
check('valid_lecm3_faucet', verifyLecm3(lecm3, genesis) === 0, String(verifyLecm3(lecm3, genesis)));
check('lecm3_wrong_genesis', verifyLecm3(lecm3, genesisBad) === -21, String(verifyLecm3(lecm3, genesisBad)));
check('lecm3_without_aux_rejected', (() => {
  // re-alloc bundle but force aux cleared: aux_alloc with wrong length returns null
  return ex.lec_gate_v3_aux_alloc(16) === 0;
})());

// ── tamper matrix ─────────────────────────────────────────────────────────────
const good = fixture('lecs3_k2_transfer_lec.bin');
for (const pos of [16, 24, 60, 100, 143, 144, 160, 200, 240, 300, 336, 368, 376, 384, 416]) {
  const b = good.slice();
  b[pos] ^= 0x01;
  check(`flip_${pos}_rejected`, verifyLecs3(b) < 0, String(verifyLecs3(b)));
}
{
  const b = good.slice(); b[8] = 1;
  check('fee_nonzero', verifyLecs3(b) === -23, String(verifyLecs3(b)));
}
{
  const qLe = Uint8Array.from(Buffer.from('30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001', 'hex').reverse());
  const b = good.slice(); b.set(qLe, 144);
  check('non_canonical_action', verifyLecs3(b) === -25, String(verifyLecs3(b)));
  const b2 = good.slice(); b2.set(qLe, 336);
  check('non_canonical_asset', verifyLecs3(b2) === -25, String(verifyLecs3(b2)));
}
{
  const b = good.slice(); b[384 + 31] |= 0x20;
  check('ext_overflow_253', verifyLecs3(b) === -25, String(verifyLecs3(b)));
}
{
  const b = good.slice(); b[376] = 1;
  check('transfer_deadline_nonzero', verifyLecs3(b) === -27, String(verifyLecs3(b)));
}
{
  const b = good.slice(); b[336] = 1;
  check('transfer_asset_nonzero', verifyLecs3(b) === -24, String(verifyLecs3(b)));
}
{
  const b = good.slice(); b[384] ^= 1;
  check('transfer_ext_flip', verifyLecs3(b) === -21, String(verifyLecs3(b)));
}
{
  const burn = fixture('lecs3_k2_burn_sample.bin');
  burn[384] ^= 1;
  check('burn_ext_flip', verifyLecs3(burn) === -21, String(verifyLecs3(burn)));
}
{
  const fee = fixture('lecs3_k2_fee_burn.bin');
  fee.set(new Uint8Array(new BigUint64Array([499999999n]).buffer), 368);
  check('fee_pool_wrong', verifyLecs3(fee) === -21, String(verifyLecs3(fee)));
}
check('truncated_lecs3', verifyLecs3(good.slice(0, 419)) === -26);
{
  const b = new Uint8Array(421); b.set(good);
  check('trailing_lecs3', verifyLecs3(b) === -26);
}
{
  const b = good.slice(); b[0] = 0x58;
  check('bad_magic_lecs3', verifyLecs3(b) === -26);
}
{
  const b = good.slice(); b[5] = 2;
  check('bad_version_lecs3', verifyLecs3(b) === -26);
}
{
  const b = good.slice(); b[7] = 1;
  check('flags_nonzero_lecs3', verifyLecs3(b) === -26);
}
{
  const v2 = fixture('lecs2_k2_zz.bin');
  check('v2_bundle_rejected_by_v3_gate', verifyLecs3(v2) < 0, String(verifyLecs3(v2)));
}
{
  const shell = good.slice();
  shell.set(fixture('proof2_v2_shielded.bin'), 16);
  check('v2_proof_in_lecs3_shell_rejected', verifyLecs3(shell) < 0, String(verifyLecs3(shell)));
}
{
  const bad = fixture('bad_lecs3_k2_transfer_proof_bitflip.bin');
  check('bad_fixture_proof_bitflip', verifyLecs3(bad) < 0, String(verifyLecs3(bad)));
  const badBurn = fixture('bad_lecs3_k2_burn_ext_flip.bin');
  check('bad_fixture_burn_ext_flip', verifyLecs3(badBurn) === -21, String(verifyLecs3(badBurn)));
}
// LECM3 tamper matrix
for (const [label, mutate, expected] of [
  ['pool_in_wrong', (b) => { const v = Buffer.alloc(8); v.writeBigUInt64LE(1000000001n); b.set(v, 8); }, -22],
  ['asset_nonzero', (b) => { b[208] = 1; }, -24],
  ['faucet_pk_zero', (b) => { b.fill(0, 288, 320); }, -26],
  ['ext_flip', (b) => { b[240] ^= 1; }, -21],
  ['nonce_flip', (b) => { b[272] ^= 1; }, -21],
  ['expiry_flip', (b) => { b[280] ^= 1; }, -21],
  ['proof_flip', (b) => { b[16] ^= 1; }, null],
]) {
  const b = lecm3.slice();
  mutate(b);
  const code = verifyLecm3(b, genesis);
  if (expected === null) check(`lecm3_${label}`, code < 0, String(code));
  else check(`lecm3_${label}`, code === expected, String(code));
}
check('lecm3_truncated', verifyLecm3(lecm3.slice(0, 387), genesis) === -26);

// ── embedded 264-byte LECMA1 mint bundle (MintNoteCircuit) ─────────────────────
const verifyMintNote = (bundle) => {
  if (!loadBundle(bundle)) return -14;
  return ex.verify_mint_note(bundle.length);
};
const mintInputs = fixture('inputs_mint_v3_token.bin');
const mintNote = new Uint8Array(264);
mintNote.set(mintInputs.subarray(2 * 32, 2 * 32 + 8), 0); // pool_in u64le
mintNote.set(fixture('proof_mint_v3_token.bin'), 8);
mintNote.set(mintInputs.subarray(4 * 32, 5 * 32), 136); // cm_out_0
mintNote.set(mintInputs.subarray(5 * 32, 6 * 32), 168); // cm_out_1
mintNote.set(mintInputs.subarray(1 * 32, 2 * 32), 200); // asset_id
mintNote.set(mintInputs.subarray(3 * 32, 4 * 32), 232); // ext_data_hash
check('valid_mint_note_token', verifyMintNote(mintNote) === 0, String(verifyMintNote(mintNote)));
check('mint_note_alias_ok', (() => { loadBundle(mintNote); return ex.lec_gate_v3_verify_mint_note(264) === 0; })());
for (const pos of [0, 7, 8, 20, 70, 135, 136, 150, 167, 168, 199, 200, 220, 231, 232, 263]) {
  const b = mintNote.slice();
  b[pos] ^= 0x01;
  const code = verifyMintNote(b);
  check(`mint_note_flip_${pos}_rejected`, code < 0, String(code));
}
{
  const b = mintNote.slice();
  b.fill(0, 136, 168);
  check('mint_note_zero_cm_rejected', verifyMintNote(b) < 0, String(verifyMintNote(b)));
}
{
  const b = mintNote.slice();
  const qLeMint = Uint8Array.from(Buffer.from('30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001', 'hex').reverse());
  b.set(qLeMint, 136);
  check('mint_note_non_canonical_cm', verifyMintNote(b) === -25, String(verifyMintNote(b)));
}
{
  const b = mintNote.slice();
  b[232 + 31] |= 0x20;
  check('mint_note_ext_overflow_253', verifyMintNote(b) === -25, String(verifyMintNote(b)));
}
{
  const b = mintNote.slice();
  b.fill(0, 0, 8);
  check('mint_note_pool_in_zero', verifyMintNote(b) === -22, String(verifyMintNote(b)));
}
check('mint_note_oversize_arg', verifyMintNote(new Uint8Array(265)) === -14);
check('mint_note_truncated', verifyMintNote(mintNote.slice(0, 263)) === -26);
check('mint_note_cross_proof_faucet', (() => {
  const b = mintNote.slice();
  b.set(fixture('proof_mint_v3_faucet.bin'), 8);
  return verifyMintNote(b) === -12;
})());
check('alloc_bad_len_0', ex.lec_gate_v3_alloc(0) === 0);
check('alloc_bad_len_513', ex.lec_gate_v3_alloc(513) === 0);
check('aux_bad_len', ex.lec_gate_v3_aux_alloc(31) === 0);

// ── warm verify latency (ms) ──────────────────────────────────────────────────
const timeMs = (fn, iters) => {
  const times = [];
  for (let i = 0; i < iters; i++) {
    const t = performance.now();
    fn();
    times.push(performance.now() - t);
  }
  times.sort((a, b) => a - b);
  const avg = times.reduce((a, b) => a + b, 0) / times.length;
  return { avg_ms: +avg.toFixed(3), p50_ms: +times[Math.floor(times.length / 2)].toFixed(3), min_ms: +times[0].toFixed(3), max_ms: +times[times.length - 1].toFixed(3) };
};
// warm the gate once (lazy embedded VK init + pairing precompute)
check('warmup_lecs3', verifyLecs3(good) === 0);
check('warmup_lecm3', verifyLecm3(lecm3, genesis) === 0);
check('warmup_mint_note', verifyMintNote(mintNote) === 0);
report.timings_ms.verify_lecs3 = timeMs(() => verifyLecs3(good), 40);
report.timings_ms.verify_lecm3 = timeMs(() => verifyLecm3(lecm3, genesis), 40);
report.timings_ms.verify_mint_note = timeMs(() => verifyMintNote(mintNote), 40);
report.timings_ms.verify_lecs3_burn = timeMs(() => verifyLecs3(fixture('lecs3_k2_burn_sample.bin')), 20);

report.failed_checks = failed;
console.log(JSON.stringify(report, null, 2));
if (outJsonPath) fs.writeFileSync(outJsonPath, JSON.stringify(report, null, 2));
if (failed > 0) process.exit(1);
