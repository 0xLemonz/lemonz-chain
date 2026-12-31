#!/usr/bin/env node
// Phase 9B Wave 2A — real Node test of the standalone `lec_groth16_gate_v2.wasm`:
// v2 LECS2 proofs pass (exit / z→z / diversified / K=8), tampered fields and v1
// proofs fail. The v1 gate `apps/cloud/wasm/lec_groth16_gate.wasm` stays untouched.
//
//   node crates/lec-groth16-gate-v2/scripts/test_gate_v2.mjs [out_json]

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const repo = path.resolve(here, '../../..');
const wasmPath = path.join(repo, 'apps/cloud/wasm/lec_groth16_gate_v2.wasm');
const fixturesDir = path.join(repo, 'crates/lec-groth16-shielded/fixtures');
const v1WasmPath = path.join(repo, 'apps/cloud/wasm/lec_groth16_gate.wasm');
const outJsonPath = process.argv[2];

const bytes = fs.readFileSync(wasmPath);
const mod = await WebAssembly.compile(bytes);
const instance = await WebAssembly.instantiate(mod, {});
const ex = instance.exports;
const report = {
  wasm_bytes: bytes.length,
  wasm_sha256: (await import('node:crypto')).createHash('sha256').update(bytes).digest('hex'),
  v1_gate_untouched_sha256: (await import('node:crypto')).createHash('sha256').update(fs.readFileSync(v1WasmPath)).digest('hex'),
  exports: Object.keys(ex).sort(),
  checks: {},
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

// ABI surface
check('has_verify_lecs2', typeof ex.verify_lecs2 === 'function');
check('has_alloc', typeof ex.lec_gate_v2_alloc === 'function');
check('has_ptr', typeof ex.lec_gate_v2_ptr === 'function');
check('abi_version_1', ex.lec_gate_v2_abi_version() === 1, String(ex.lec_gate_v2_abi_version()));
check('input_count_k2_10', ex.lec_gate_v2_input_count(2) === 10);
check('input_count_k8_34', ex.lec_gate_v2_input_count(8) === 34);
check('input_count_bad', ex.lec_gate_v2_input_count(3) < 0);

const verify = (bundle) => {
  if (bundle.length === 0 || bundle.length > 1252) return -14;
  const ptr = ex.lec_gate_v2_alloc(bundle.length);
  if (ptr === 0) return -14;
  new Uint8Array(ex.memory.buffer, ptr, bundle.length).set(bundle);
  return ex.verify_lecs2(bundle.length);
};

// valid v2 bundles → 0
for (const name of ['lecs2_k2_unshield.bin', 'lecs2_k2_zz.bin', 'lecs2_k2_diversified.bin', 'lecs2_k8_unshield.bin']) {
  const code = verify(fixture(name));
  check(`valid_${name}`, code === 0, String(code));
}

const good = fixture('lecs2_k2_unshield.bin');
check('len_484', good.length === 484, String(good.length));

// 1-bit flips: proof / action words / ext / recipient / amount / fee / flags
const expectReject = (name, mutated, expected) => {
  const code = verify(mutated);
  if (expected !== undefined) check(name, code === expected, String(code));
  else check(name, code < 0, String(code));
};
for (const pos of [16, 24, 40, 144, 160, 300, 480]) {
  const b = good.slice();
  b[pos] ^= 0x01;
  expectReject(`flip_${pos}_rejected`, b);
}
{
  const b = good.slice(); b[400] ^= 0x01; // ext
  expectReject('ext_flip_ext_mismatch', b, -21);
}
{
  const b = good.slice(); b[432] ^= 0x01; // recipient
  expectReject('recipient_flip_ext_mismatch', b, -21);
}
{
  const b = good.slice(); b[464] = (b[464] + 1) & 0xff; // amount
  expectReject('amount_flip_value_balance', b, -22);
}
{
  const b = good.slice(); b[8] = 1; // fee
  expectReject('fee_nonzero', b, -23);
}
{
  const b = good.slice(); b[7] = 1; // flags
  expectReject('flags_nonzero', b, -26);
}
{
  const b = good.slice(); b[6] = 8; // kind byte on a 484 B bundle
  expectReject('kind_mismatch', b, -26);
}
expectReject('truncated_rejected', good.slice(0, 483), -26);
{
  const b = new Uint8Array(485); b.set(good);
  expectReject('trailing_rejected', b, -26);
}
// non-canonical q in action0 anchor
{
  const qBe = '30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001';
  const qLe = Uint8Array.from(Buffer.from(qBe, 'hex').reverse());
  const b = good.slice(); b.set(qLe, 144);
  expectReject('non_canonical_q', b, -25);
}
// ext >= 2^253
{
  const b = good.slice(); b[400 + 31] |= 0x20;
  expectReject('ext_overflow_253', b, -25);
}

// v1 LECS1 bundle → rejected; v1 proof inside LECS2 shell → rejected
const proof1 = fixture('proof2_shielded.bin');
const inputs1 = fixture('inputs2_shielded.bin');
const lecs1 = new Uint8Array(404);
lecs1.set(new TextEncoder().encode('LECS1'), 0);
lecs1[5] = 1; lecs1[6] = 2; lecs1[7] = 0;
lecs1.set(proof1, 16);
lecs1.set(inputs1.subarray(32, 288), 144);
new DataView(lecs1.buffer).setUint32(400, 404, true);
expectReject('v1_lecs1_rejected', lecs1);
{
  const b = good.slice(); b.set(proof1, 16);
  expectReject('v1_proof_in_lecs2_shell_rejected', b);
}
// K=8 fixture with ext flipped → EXT_DATA_MISMATCH
{
  const k8 = fixture('lecs2_k8_unshield.bin');
  const b = k8.slice(); b[144 + 128 * 8] ^= 0x01;
  expectReject('k8_ext_flip', b, -21);
}
// alloc bounds
check('alloc_bad_len_0', ex.lec_gate_v2_alloc(0) === 0);
check('alloc_bad_len_1253', ex.lec_gate_v2_alloc(1253) === 0);
check('verify_bad_len_arg', ex.verify_lecs2(9999) < 0);

report.failed_checks = failed;
console.log(JSON.stringify(report, null, 2));
if (outJsonPath) fs.writeFileSync(outJsonPath, JSON.stringify(report, null, 2));
if (failed > 0) process.exit(1);
