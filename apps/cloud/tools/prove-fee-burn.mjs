#!/usr/bin/env node
// Phase 14C — offline helper: prove a `LECW3F` fee-burn witness with the Phase 14B
// `prover-wasm` (real Groth16 proof, ~7 s). Used only by `tools/gen-phase14c-fixture.ts`
// to mint the deterministic `LECMA1 CREATE_ASSET` test fixture — never at test time.
//
//   node tools/prove-fee-burn.mjs <witness.hex> <pk2_v3_compressed.bin> <out.bin>
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const repo = path.resolve(here, '../../..');
const pkgDir = path.join(repo, 'crates/lec-shielded-prover-wasm/pkg');
const [, , witnessHexPath, pkPath, outPath] = process.argv;
if (!witnessHexPath || !pkPath || !outPath) {
  console.error('usage: prove-fee-burn.mjs <witness.hex> <pk2_v3_compressed.bin> <out.bin>');
  process.exit(2);
}
const mod = await import(pathToFileURL(path.join(pkgDir, 'lec_shielded_prover_wasm.js')).href);
await mod.default({
  module_or_path: new Uint8Array(fs.readFileSync(path.join(pkgDir, 'lec_shielded_prover_wasm_bg.wasm'))),
});
const witness = new Uint8Array(Buffer.from(fs.readFileSync(witnessHexPath, 'utf8').trim(), 'hex'));
console.log(mod.prover_init_pk_v3(0, new Uint8Array(fs.readFileSync(pkPath)), true));
const t0 = performance.now();
const out = mod.prove_lecs3(witness);
if (out.length !== 420 || mod.verify_lecs3(out) !== true) throw new Error('fee-burn proof failed');
fs.writeFileSync(outPath, out);
console.log(`prove_lecs3 ok in ${(performance.now() - t0).toFixed(1)} ms → ${outPath}`);
