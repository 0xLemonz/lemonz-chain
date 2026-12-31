/**
 * Phase 8B Wave 2 — real shielded (`LECS1`) end-to-end suite.
 *
 * Covers:
 *  - Poseidon1-BN254 conformance parity against `poseidon1_bn254.json` vectors,
 *    `params_sha256` / `mds_sha256` and the canonical `EMPTY_ROOTS_BN254` vector;
 *  - depth-32 NCT batch frontier parity vs single-leaf Rust anchors (K2/K8 fixture
 *    witnesses), `append(A,B) → rollback(B) → append(C) === append(A,C)` bit-for-bit,
 *    `O(K+32)` hash count and `2^16`-subtree checkpoint emission;
 *  - real `proof2_shielded.bin` + `inputs2_shielded.bin` and `proof8_shielded.bin` +
 *    `inputs8_shielded.bin` verified OK through `lec_groth16_gate.wasm`; every
 *    negative fixture rejected (400/422);
 *  - HTTP `POST /v1/submit` `LECS1` dispatch (202 / 400 / 409 / 422), `GET
 *    /v1/shielded/params`, `/v1/status` shielded fields, double-spend 409,
 *    forged anchor 422 BAD_ANCHOR, `nf == 0` dummy allowed twice;
 *  - ChainDO shielded admission: NCT frontier update, undo journal, nullifier set,
 *    `nct_undo` reorg rollback on a heavier branch, and untouched legacy blocks.
 */
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { beforeAll, describe, expect, it } from 'vitest';

import {
  BN254_FR_MODULUS,
  EMPTY_ROOT_BN254_HEX,
  EMPTY_ROOTS_BN254_LE_HEX,
  EMPTY_ROOTS_BN254_VECTOR_SHA256,
  POSEIDON1_BN254_MDS_SHA256,
  POSEIDON1_BN254_PARAMS_SHA256,
  computeEmptyRootsVectorSha256Hex,
  computePoseidonMdsSha256Hex,
  computePoseidonParamsSha256Hex,
  emptyRootsBn254,
  emptyRootsLeHex,
  frToLe32,
  frToLeHex,
  hashCm,
  hashIvk,
  hashNf,
  le32ToFrCanonical,
  leHexToFrCanonical,
  merkleNode,
  poseidonHash2,
} from '../src/poseidon-bn254';
import { POSEIDON1_BN254_MDS, POSEIDON1_BN254_ROUND_CONSTANTS } from '../src/poseidon1-bn254-params';
import {
  EMPTY_NCT_ROOT_HEX,
  NCT_FRONTIER_BYTES,
  NCT_SCHEMA_STATEMENTS,
  appendNctLeaves,
  computeShieldedTxid,
  decodeAddedNullifiers,
  encodeNctFrontier,
  emptyNctState,
  loadNctState,
  nctRootFromFrontier,
  nctRootHex,
  recordValidAnchor,
  restoreNctState,
  singleLeafAnchor,
  snapshotNctState,
  writeNctState,
  decodeNctFrontier,
  isValidAnchor,
} from '../src/nct';
import {
  SHIELDED_CIRCUIT_VERSION,
  SHIELDED_DOMAIN_ID,
  SHIELDED_SETUP_LABEL,
  SHIELDED_VK2_PIN,
  SHIELDED_VK8_PIN,
  ShieldedVerifier,
  checkShieldedPolicy,
  encodeShieldedBundle,
  parseShieldedBundle,
  shieldedFixtureToBundle,
  shieldedGateError,
  shieldedParamsStatic,
  type ParsedShieldedBundle,
} from '../src/shielded-v1';
import {
  handleRequest,
  resetAllIsolateState,
  type WorkerEnv,
} from '../src/worker';
import { EMPTY_NOTE_TREE_ROOT_HEX, canonicalNoteRoot, type ChainMeta } from '../src/chain-do';
import { LecError } from '../src/types';
import { toHex, fromHex, sha256, utf8Encode } from '../src/crypto';
import { makeTestDo, InProcessDoNamespace, NodeSqlStorage } from './helpers/node-sql';
import { compileGateWasm } from './helpers/groth16-fixtures';
import { bytes32, hashHex, headerForTip } from './helpers/block-builder';
import { buildBundle } from './helpers/bundle';
import {
  decodeLightPowHeader,
  encodeLightPowHeader,
  lwma1NextTarget,
  solveLightPow,
  windowTimestamps,
} from '../src/light-pow';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const FIX_DIR = path.resolve(HERE, '../../../crates/lec-groth16-shielded/fixtures');
const NOW = 1_800_000_000;
const ORIGIN = 'https://lec.example.org';
const UNIT = 100_000_000n;

function readFix(name: string): Uint8Array {
  return new Uint8Array(fs.readFileSync(path.join(FIX_DIR, name)));
}
function readFixText(name: string): string {
  return fs.readFileSync(path.join(FIX_DIR, name), 'utf8');
}
function readFixJson<T = Record<string, any>>(name: string): T {
  return JSON.parse(readFixText(name)) as T;
}

function bigintToLE32(v: bigint): Uint8Array {
  const out = new Uint8Array(32);
  let x = v;
  for (let i = 0; i < 32; i++) {
    out[i] = Number(x & 0xffn);
    x >>= 8n;
  }
  return out;
}

function wordAt(inputs: Uint8Array, idx: number): bigint {
  const v = le32ToFrCanonical(inputs.subarray(idx * 32, idx * 32 + 32));
  if (v === null) throw new Error(`fixture input[${idx}] is not canonical`);
  return v;
}

/** Parse fixture inputs into LECS1 action fields (ignores the fixture domain word). */
function actionsFromInputs(inputs: Uint8Array, kind: 2 | 8) {
  const out: Array<{ anchor: Uint8Array; nf: Uint8Array; cmOut: Uint8Array; valueBalance: Uint8Array }> = [];
  for (let i = 0; i < kind; i++) {
    const base = (4 * i + 1) * 32;
    out.push({
      anchor: inputs.slice(base, base + 32),
      nf: inputs.slice(base + 32, base + 64),
      cmOut: inputs.slice(base + 64, base + 96),
      valueBalance: inputs.slice(base + 96, base + 128),
    });
  }
  return out;
}

const inputs2 = readFix('inputs2_shielded.bin');
const proof2 = readFix('proof2_shielded.bin');
const inputs8 = readFix('inputs8_shielded.bin');
const proof8 = readFix('proof8_shielded.bin');
const bundle2Bytes = shieldedFixtureToBundle(proof2, inputs2);
const bundle8Bytes = shieldedFixtureToBundle(proof8, inputs8);
const parsed2 = parseShieldedBundle(bundle2Bytes);
const parsed8 = parseShieldedBundle(bundle8Bytes);

const manifest = readFixJson('manifest.json');
const poseidonJson = readFixJson('poseidon1_bn254.json');
const emptyRootsJson = readFixJson('empty_roots_bn254.json');

let wasmModule: WebAssembly.Module;
let verifier: ShieldedVerifier;

beforeAll(async () => {
  wasmModule = await compileGateWasm();
  verifier = await ShieldedVerifier.create(wasmModule);
});

// ───────────────────────────── 1) Poseidon1-BN254 parity ─────────────────────────────

describe('Poseidon1-BN254 — embedded params, pins, conformance vectors, EMPTY_ROOTS_BN254', () => {
  it('embeds the EXACT MDS + round constants from poseidon1_bn254.json (no floats)', () => {
    expect(POSEIDON1_BN254_MDS).toEqual(poseidonJson.mds_matrix);
    expect(POSEIDON1_BN254_ROUND_CONSTANTS).toEqual(poseidonJson.round_constants);
    expect(POSEIDON1_BN254_ROUND_CONSTANTS).toHaveLength(64);
    expect(POSEIDON1_BN254_ROUND_CONSTANTS.every((r) => r.length === 3)).toBe(true);
    expect(poseidonJson.width).toBe(3);
    expect(poseidonJson.alpha).toBe(5);
    expect(poseidonJson.full_rounds).toBe(8);
    expect(poseidonJson.partial_rounds).toBe(56);
  });

  it('pins params_sha256 / mds_sha256 to the manifest', () => {
    expect(POSEIDON1_BN254_PARAMS_SHA256).toBe('1bfa5f1379b5ba72dfed97670b8c4d75599a5dac26fad7e68c01775c791fdcb5');
    expect(POSEIDON1_BN254_MDS_SHA256).toBe('18a064b41a870aa82560ee57795e83798bc5521ef73b04d1572e7817292bdf89');
    expect(computePoseidonParamsSha256Hex()).toBe(POSEIDON1_BN254_PARAMS_SHA256);
    expect(computePoseidonParamsSha256Hex()).toBe(poseidonJson.params_sha256);
    expect(computePoseidonParamsSha256Hex()).toBe(manifest.poseidon.params_sha256);
    expect(computePoseidonMdsSha256Hex()).toBe(POSEIDON1_BN254_MDS_SHA256);
    expect(computePoseidonMdsSha256Hex()).toBe(poseidonJson.mds_sha256);
  });

  it('matches every conformance vector in poseidon1_bn254.json', () => {
    const v = poseidonJson.vectors as Record<string, string>;
    expect(poseidonHash2(1n, 2n).toString()).toBe(v['poseidon_hash_2(1,2)']);
    const cm = hashCm(10n, 42n, 99n, 123456n);
    expect(cm.toString()).toBe(v['hash_cm(v=10,owner_pk_x=42,rho=99,rcm=123456)']);
    const nf = hashNf(7n, 99n, 3n);
    expect(nf.toString()).toBe(v['hash_nf(nk=7,rho=99,pos=3)']);
    expect(merkleNode(0, cm, nf).toString()).toBe(v['merkle_node(level=0,cm,nf)']);
    expect(hashIvk(7n, 42n).toString()).toBe(v['hash_ivk(nk=7,ak_x=42)']);
  });

  it('computeEmptyRootsBn254() is bit-for-bit the canonical empty_roots_bn254.json vector', () => {
    const roots = emptyRootsBn254();
    expect(roots).toHaveLength(33);
    expect(roots[0]).toBe(0n);
    expect(emptyRootsLeHex()).toEqual(emptyRootsJson.le_hex);
    expect(EMPTY_ROOTS_BN254_LE_HEX).toEqual(emptyRootsJson.le_hex);
    expect(computeEmptyRootsVectorSha256Hex()).toBe('9ab1a9d842ae70a3ca9c5ffb62436153fbae4b072f84c361f2f8de1b7383fc59');
    expect(computeEmptyRootsVectorSha256Hex()).toBe(emptyRootsJson.sha256);
    expect(EMPTY_ROOTS_BN254_VECTOR_SHA256).toBe(emptyRootsJson.sha256);
    expect(roots[32]).toBe(leHexToFrCanonical('690b7d6db82b135f272dbc8323bac7ab67b83dd49d0868f84531200b5f043308'));
    expect(EMPTY_ROOT_BN254_HEX).toBe('690b7d6db82b135f272dbc8323bac7ab67b83dd49d0868f84531200b5f043308');
    expect(EMPTY_NCT_ROOT_HEX).toBe(EMPTY_ROOT_BN254_HEX);
  });

  it('canonical Fr decode rejects q and x+q (from_bigint semantics, no mod-order aliasing)', () => {
    expect(le32ToFrCanonical(frToLe32(BN254_FR_MODULUS - 1n))).toBe(BN254_FR_MODULUS - 1n);
    expect(le32ToFrCanonical(bigintToLE32(BN254_FR_MODULUS))).toBeNull();
    expect(le32ToFrCanonical(bigintToLE32(BN254_FR_MODULUS + 5n))).toBeNull();
    expect(le32ToFrCanonical(bigintToLE32(2n * BN254_FR_MODULUS - 1n))).toBeNull();
    expect(() => frToLe32(BN254_FR_MODULUS)).toThrow();
  });
});

// ───────────────────────────── 2) NCT parity + undo ─────────────────────────────

describe('depth-32 NCT frontier — batch parity, O(K+32) hashes, undo parity, 2^16 subtrees', () => {
  it('empty state root is the canonical BN254 empty depth-32 root and frontier is 1,024 B', () => {
    const st = emptyNctState();
    expect(st.treeSize).toBe(0);
    expect(nctRootHex(st)).toBe(EMPTY_ROOT_BN254_HEX);
    expect(nctRootFromFrontier(0, st.frontier)).toBe(leHexToFrCanonical(EMPTY_ROOT_BN254_HEX));
    const blob = encodeNctFrontier(st.frontier);
    expect(blob.length).toBe(NCT_FRONTIER_BYTES);
    expect(blob.length).toBe(1024);
    expect(encodeNctFrontier(decodeNctFrontier(blob))).toEqual(blob);
    expect(() => decodeNctFrontier(new Uint8Array(1023))).toThrow();
    const bad = blob.slice();
    bad.set(bigintToLE32(BN254_FR_MODULUS), 0);
    expect(() => decodeNctFrontier(bad)).toThrow();
  });

  it('reproduces the Rust K=2 fixture anchor (7 empty leaves + cm_in at pos 7) and K=8 anchors', () => {
    // K=2 fixture witness seed 1: value_in 10 LEC, pos 7 (see export_shielded_vk.rs)
    const seed = 1n;
    const cmIn = hashCm(10n * UNIT, 2000n + seed, 4000n + seed, 1000n + seed);
    const rustAnchor = wordAt(inputs2, 1);
    expect(singleLeafAnchor(cmIn, 7)).toBe(rustAnchor);

    // Append 7 empty leaves then cm_in through the real frontier as two batches.
    let st = emptyNctState();
    st = appendNctLeaves(st, [0n, 0n, 0n, 0n, 0n, 0n, 0n]).state;
    st = appendNctLeaves(st, [cmIn]).state;
    expect(nctRootFromFrontier(st.treeSize, st.frontier)).toBe(rustAnchor);
    expect(nctRootHex(st)).toBe(frToLeHex(rustAnchor));

    // K=8 fixture: 7 spends at pos 3i+1, seed i+10, value_in 2 LEC.
    for (let i = 0; i < 7; i++) {
      const s = BigInt(i + 10);
      const cm = hashCm(2n * UNIT, 2000n + s, 4000n + s, 1000n + s);
      expect(singleLeafAnchor(cm, i * 3 + 1), `k8 action ${i}`).toBe(wordAt(inputs8, 1 + 4 * i));
    }
  });

  it('batch append === sequential single-leaf append (bit-for-bit frontier + root)', () => {
    const leaves = [11n, 22n, 33n, 44n, 55n, 66n, 77n, 88n, 99n];
    const batched = appendNctLeaves(emptyNctState(), leaves).state;
    let seq = emptyNctState();
    for (const l of leaves) seq = appendNctLeaves(seq, [l]).state;
    expect(batched.treeSize).toBe(seq.treeSize);
    expect(batched.frontier).toEqual(seq.frontier);
    expect(encodeNctFrontier(batched.frontier)).toEqual(encodeNctFrontier(seq.frontier));
    expect(nctRootHex(batched)).toBe(nctRootHex(seq));
  });

  it('REQUIRED parity: append(A, B) → rollback(B) → append(C) === append(A, C) bit-for-bit', () => {
    const A = [101n, 102n, 103n];
    const B = [201n, 202n, 203n, 204n, 205n];
    const C = [301n, 302n, 303n, 304n, 305n, 306n, 307n, 308n, 309n];
    const sA = appendNctLeaves(emptyNctState(), A).state;
    const snap = snapshotNctState(sA); // undo snapshot before B
    const sAB = appendNctLeaves(sA, B).state;
    expect(sAB.treeSize).toBe(A.length + B.length);
    const rolledBack = restoreNctState(snap);
    expect(rolledBack.treeSize).toBe(sA.treeSize);
    expect(encodeNctFrontier(rolledBack.frontier)).toEqual(encodeNctFrontier(sA.frontier));
    const sAC = appendNctLeaves(rolledBack, C).state;
    // Reference: append(A, C) from an independent scratch tree.
    const sACRef = appendNctLeaves(appendNctLeaves(emptyNctState(), A).state, C).state;
    expect(sAC.treeSize).toBe(A.length + C.length);
    expect(sAC.treeSize).toBe(sACRef.treeSize);
    expect(encodeNctFrontier(sAC.frontier)).toEqual(encodeNctFrontier(sACRef.frontier));
    expect(nctRootHex(sAC)).toBe(nctRootHex(sACRef));
    // Continuing without the rollback would place C at a different position (different root).
    const sABC = appendNctLeaves(sAB, C).state;
    expect(sABC.treeSize).toBe(A.length + B.length + C.length);
    expect(nctRootHex(sABC)).not.toBe(nctRootHex(sAC));
    // And the snapshot blob is exactly 1,024 B with the pre-B root.
    expect(snap.prevFrontierBlob.length).toBe(1024);
    expect(snap.prevNoteRoot).toBe(nctRootHex(sA));
  });

  it('uses O(K + 32) Merkle hashes per batch (aligned appends)', () => {
    const r1 = appendNctLeaves(emptyNctState(), [1n, 2n, 3n, 4n, 5n, 6n, 7n, 8n]);
    expect(r1.hashes).toBeLessThanOrEqual(8 + 32);
    expect(r1.hashes).toBe(7 + 32); // 7 merges inside the batch + 32-hash root fold
    const r2 = appendNctLeaves(r1.state, [9n, 10n]);
    expect(r2.hashes).toBeLessThanOrEqual(2 + 32 + 3); // carries at the 8-leaf boundary
  });

  it('emits a 2^16 subtree checkpoint ONLY when the 65,536th leaf completes', () => {
    const roots = emptyRootsBn254();
    // Synthetic frontier at treeSize 65,535 (bits 0..15 set): frontier[l] is the
    // completed left sibling at level l; levels >= 16 are canonical empty roots.
    const frontier = new Array<bigint>(32);
    for (let l = 0; l < 32; l++) frontier[l] = roots[l]!;
    for (let l = 0; l < 16; l++) frontier[l] = BigInt(7000 + l);
    const before = appendNctLeaves({ treeSize: 65534, frontier }, [42n]);
    expect(before.completedSubtrees).toEqual([]);
    expect(before.state.treeSize).toBe(65535);

    const done = appendNctLeaves({ treeSize: 65535, frontier }, [42n]);
    expect(done.state.treeSize).toBe(65536);
    expect(done.completedSubtrees).toHaveLength(1);
    const sub = done.completedSubtrees[0]!;
    expect(sub.index).toBe(0);
    expect(sub.leafCount).toBe(65536);
    expect(sub.completedTreeSize).toBe(65536);
    expect(sub.root).toBe(done.state.frontier[16]);
    expect(frToLeHex(sub.root)).toMatch(/^[0-9a-f]{64}$/);

    const next = appendNctLeaves(done.state, [43n]);
    expect(next.completedSubtrees).toEqual([]);
    expect(next.state.treeSize).toBe(65537);
  });

  it('SQL helpers: empty load → append → write → reload round-trip; valid_anchors history', () => {
    const sql = new NodeSqlStorage();
    for (const stmt of NCT_SCHEMA_STATEMENTS) sql.exec(stmt);
    const loaded = loadNctState(sql);
    expect(loaded.exists).toBe(false);
    expect(loaded.treeSize).toBe(0);
    expect(loaded.rootHex).toBe(EMPTY_NCT_ROOT_HEX);
    const appended = appendNctLeaves(loaded, [5n, 6n]).state;
    const rootHex = writeNctState(sql, appended, 3);
    expect(rootHex).toBe(nctRootHex(appended));
    const reloaded = loadNctState(sql);
    expect(reloaded.exists).toBe(true);
    expect(reloaded.treeSize).toBe(2);
    expect(reloaded.rootHex).toBe(rootHex);
    expect(encodeNctFrontier(reloaded.frontier)).toEqual(encodeNctFrontier(appended.frontier));
    // valid anchor history: BN254 empty root always valid; appended root once recorded.
    expect(isValidAnchor(sql, EMPTY_NCT_ROOT_HEX)).toBe(true);
    expect(isValidAnchor(sql, rootHex)).toBe(false);
    recordValidAnchor(sql, rootHex, 3, 2);
    expect(isValidAnchor(sql, rootHex)).toBe(true);
    expect(isValidAnchor(sql, hashHex('forged-anchor'))).toBe(false);
    sql.close();
  });
});

// ───────────────────────────── 3) Real proof verification via WASM ─────────────────────────────

describe('lec-groth16-gate.wasm — real 128 B BN254 shielded proofs (K=2 / K=8) + negatives', () => {
  it('parses the LECS1 wire from fixtures with canonical inputs and domain_id 5505025', () => {
    expect(SHIELDED_CIRCUIT_VERSION).toBe(1);
    expect(SHIELDED_DOMAIN_ID).toBe(5505025);
    expect(parsed2.kind).toBe(2);
    expect(parsed2.actionWeight).toBe(2);
    expect(parsed2.publicInputs.length).toBe(9 * 32);
    expect(parsed2.feeLem).toBe(0n);
    expect(wordAt(parsed2.publicInputs, 0)).toBe(5505025n);
    expect(parsed2.actions[1]!.isDummy).toBe(true); // action1 nf == 0
    expect(parsed2.actions[0]!.isDummy).toBe(false);
    expect(parsed8.kind).toBe(8);
    expect(parsed8.publicInputs.length).toBe(33 * 32);
    expect(parsed8.actions[7]!.isDummy).toBe(true);
    expect(parsed8.actions.filter((a) => !a.isDummy)).toHaveLength(7);
    // fee == Σ value_balance mod q (350M + (q-350M) = q → 0)
    const sum = parsed2.actions.reduce((acc, a) => (acc + a.valueBalanceFr) % BN254_FR_MODULUS, 0n);
    expect(sum).toBe(parsed2.feeLem);
    const policy = checkShieldedPolicy(parsed2);
    expect(policy.ok).toBe(true);
    if (policy.ok) expect(policy.spendNullifiers).toHaveLength(1);
  });

  it('verifies real proof2_shielded.bin + inputs2_shielded.bin OK through WASM', () => {
    const raw = verifier.verifyRaw(2, proof2, inputs2);
    expect(raw).toMatchObject({ ok: true, code: 0, tag: 'OK' });
    const b = verifier.verifyBundle(parsed2);
    expect(b).toMatchObject({ ok: true, code: 0 });
  });

  it('verifies real proof8_shielded.bin + inputs8_shielded.bin OK through WASM', () => {
    const raw = verifier.verifyRaw(8, proof8, inputs8);
    expect(raw).toMatchObject({ ok: true, code: 0, tag: 'OK' });
    const b = verifier.verifyBundle(parsed8);
    expect(b).toMatchObject({ ok: true, code: 0 });
  });

  it('rejects ALL bad_inputs2_* fixtures (public-input tampering)', () => {
    const names = [
      'bad_inputs2_domain_id_plus1.bin',
      'bad_inputs2_anchor_plus1.bin',
      'bad_inputs2_nf_plus1.bin',
      'bad_inputs2_cm_out_plus1.bin',
      'bad_inputs2_value_balance_plus1.bin',
    ];
    for (const name of names) {
      const badInputs = readFix(name);
      expect(toHex(sha256(badInputs)), name).toBe(manifest.negative_samples[name].sha256);
      const res = verifier.verifyRaw(2, proof2, badInputs);
      expect(res.ok, name).toBe(false);
      const err = shieldedGateError(res);
      expect([400, 422], name).toContain(err.httpStatus);
    }
  });

  it('rejects ALL bad_proof2_* fixtures (wrong instance, neg c, bitflip, truncated, trailing byte)', () => {
    const names = [
      'bad_proof2_wrong_instance.bin',
      'bad_proof2_neg_c.bin',
      'bad_proof2_bitflip.bin',
      'bad_proof2_truncated.bin',
      'bad_proof2_trailing_byte.bin',
    ];
    for (const name of names) {
      const badProof = readFix(name);
      expect(toHex(sha256(badProof)), name).toBe(manifest.negative_samples[name].sha256);
      const res = verifier.verifyRaw(2, badProof, inputs2);
      expect(res.ok, name).toBe(false);
      const err = shieldedGateError(res);
      expect([400, 422], name).toContain(err.httpStatus);
    }
  });

  it('gate rejects non-canonical public inputs (q and x+q) with NonCanonicalScalar', () => {
    const withQ = inputs2.slice();
    withQ.set(bigintToLE32(BN254_FR_MODULUS), 4 * 32);
    const r1 = verifier.verifyRaw(2, proof2, withQ);
    expect(r1.ok).toBe(false);
    expect(r1.tag).toBe('NonCanonicalScalar');
    const withXPlusQ = inputs2.slice();
    withXPlusQ.set(bigintToLE32(wordAt(inputs2, 4) + BN254_FR_MODULUS), 4 * 32);
    const r2 = verifier.verifyRaw(2, proof2, withXPlusQ);
    expect(r2.ok).toBe(false);
    expect(r2.tag).toBe('NonCanonicalScalar');
  });

  it('LECS1 wire parser rejects non-canonical fields, bad length/trailer, bad magic/version', () => {
    const nonCanon = bundle2Bytes.slice();
    nonCanon.set(bigintToLE32(BN254_FR_MODULUS), 144 + 32); // nf = q
    expect(() => parseShieldedBundle(nonCanon)).toThrow(/canonical BN254 Fr/);
    expect(() => parseShieldedBundle(bundle2Bytes.slice(0, bundle2Bytes.length - 1))).toThrow(LecError);
    const badLen = new Uint8Array(bundle2Bytes.length + 1);
    badLen.set(bundle2Bytes);
    expect(() => parseShieldedBundle(badLen)).toThrow(LecError);
    const badMagic = bundle2Bytes.slice();
    badMagic[0] = 0x58;
    expect(() => parseShieldedBundle(badMagic)).toThrow(/magic/);
    const badVer = bundle2Bytes.slice();
    badVer[5] = 2;
    try {
      parseShieldedBundle(badVer);
      throw new Error('expected throw');
    } catch (e) {
      expect(e).toBeInstanceOf(LecError);
      expect((e as LecError).lecCode).toBe('E-1109');
    }
  });

  it('policy enforces domain_id, canonical inputs and Σ value_balance mod q == fee_lem', () => {
    const badDomain = {
      ...parsed2,
      publicInputs: parsed2.publicInputs.slice(),
    };
    badDomain.publicInputs.set(frToLe32(BigInt(SHIELDED_DOMAIN_ID + 1)), 0);
    const d = checkShieldedPolicy(badDomain as ParsedShieldedBundle);
    expect(d.ok).toBe(false);
    if (!d.ok) expect(d.code).toBe('DOMAIN_ID');

    const nonCanon = {
      ...parsed2,
      publicInputs: parsed2.publicInputs.slice(),
    };
    nonCanon.publicInputs.set(bigintToLE32(BN254_FR_MODULUS), 32);
    const n = checkShieldedPolicy(nonCanon as ParsedShieldedBundle);
    expect(n.ok).toBe(false);
    if (!n.ok) expect(n.code).toBe('NON_CANONICAL');

    const wrongFee = parseShieldedBundle(
      encodeShieldedBundle({ kind: 2, feeLem: 1n, proof: proof2, actions: actionsFromInputs(inputs2, 2) }),
    );
    const f = checkShieldedPolicy(wrongFee);
    expect(f.ok).toBe(false);
    if (!f.ok) expect(f.code).toBe('VALUE_BALANCE');
    expect(() => verifier.verifyBundle(wrongFee)).toThrow(/SHIELDED_VALUE_BALANCE/);

    // Domain replay: a proof for domain 5505026 cannot verify on this chain's 5505025.
    const replay = verifier.verifyRaw(2, proof2, badDomain.publicInputs);
    expect(replay.ok).toBe(false);
  });

  it('static params payload carries every exact pin', () => {
    const p = shieldedParamsStatic();
    expect(p).toMatchObject({
      ok: true,
      shielded_circuit_version: 1,
      shielded_domain_id: 5505025,
      shielded_setup_label: 'single-party testnet setup (NOT mainnet MPC ceremony)',
      vk2_shielded_sha256: '7fb92c5dcfbf6657d96036c28fd5aee784115a0a827a439d43b601c91a02832f',
      vk8_shielded_sha256: 'f558bf1b1341844e48958cc7da1e91013a92e21f63a4ade2e14d13ab3e733f1b',
      empty_root_bn254: '690b7d6db82b135f272dbc8323bac7ab67b83dd49d0868f84531200b5f043308',
    });
    expect(p.shielded_chain_id).toBe(0x54);
    expect(p.empty_roots_vector_sha256).toBe('9ab1a9d842ae70a3ca9c5ffb62436153fbae4b072f84c361f2f8de1b7383fc59');
    expect(p.poseidon_params_sha256).toBe('1bfa5f1379b5ba72dfed97670b8c4d75599a5dac26fad7e68c01775c791fdcb5');
  });
});

// ───────────────────────────── 4) HTTP + ChainDO e2e ─────────────────────────────

interface ShieldedWorker {
  tdo: Awaited<ReturnType<typeof makeTestDo>>;
  env: WorkerEnv;
  sql: NodeSqlStorage;
  doObj: Awaited<ReturnType<typeof makeTestDo>>['doObj'];
}

async function makeShieldedWorker(): Promise<ShieldedWorker> {
  resetAllIsolateState();
  const tdo = await makeTestDo({}, NOW);
  const namespace = new InProcessDoNamespace(tdo.doObj);
  const meta = tdo.doObj.readMeta();
  const env: WorkerEnv = {
    CHAIN_DO: namespace,
    GENESIS_HASH: meta.genesis_hash,
    CHAIN_ID: 'lec-cloud-1',
    NETWORK_ID: '1',
    CIRCUIT_VERSION: '3',
    PVK_SHA256: meta.pvk_sha256,
    NODE_ID: 'shield01',
    LEC_STORAGE: 'do',
    LOGGER: { log: () => undefined },
    NOW: () => NOW,
    GATE_WASM_MODULE: wasmModule,
  };
  return { tdo, env, sql: tdo.sql, doObj: tdo.doObj };
}

function req(pathname: string, init: RequestInit = {}): Request {
  return new Request(`${ORIGIN}${pathname}`, init);
}
function postBytes(pathname: string, body: Uint8Array, headers: Record<string, string> = {}): Request {
  const hdrs: Record<string, string> = { ...headers };
  // Phase 8B Wave 4: POST /v1/submit requires an allowed binary media type (415 otherwise).
  if (pathname === '/v1/submit' && hdrs['content-type'] === undefined && hdrs['Content-Type'] === undefined) {
    hdrs['content-type'] = 'application/lecs1';
  }
  return new Request(`${ORIGIN}${pathname}`, {
    method: 'POST',
    body: body as unknown as BodyInit,
    headers: hdrs,
  });
}

/** Test-chain anchor history: seed the fixture anchors at height 0 (testnet fixture setup). */
function seedFixtureAnchors(sql: NodeSqlStorage): void {
  for (const inputs of [inputs2, inputs8]) {
    const kind = inputs === inputs2 ? 2 : 8;
    for (let i = 0; i < kind; i++) {
      const anchorHex = toHex(inputs.slice((4 * i + 1) * 32, (4 * i + 1) * 32 + 32));
      sql.exec(
        `INSERT INTO valid_anchors (anchor, height, tree_size) VALUES (?1, 0, 0) ON CONFLICT(anchor) DO NOTHING`,
        anchorHex.toLowerCase(),
      );
    }
  }
}

function count(sql: NodeSqlStorage, table: string, where = '1=1', ...args: unknown[]): number {
  const r = sql.db.prepare(`SELECT COUNT(*) AS c FROM ${table} WHERE ${where}`).get(...(args as never[])) as
    | { c: number }
    | undefined;
  return Number(r?.c ?? 0);
}

describe('HTTP — GET /v1/shielded/params + /v1/status shielded fields', () => {
  it('exposes the pinned shielded params and dynamic NCT state', async () => {
    const w = await makeShieldedWorker();
    const res = await handleRequest(req('/v1/shielded/params'), w.env);
    expect(res.status).toBe(200);
    const body = (await res.json()) as Record<string, any>;
    expect(body).toMatchObject({
      ok: true,
      shielded_circuit_version: 1,
      shielded_domain_id: 5505025,
      shielded_setup_label: SHIELDED_SETUP_LABEL,
      vk2_shielded_sha256: SHIELDED_VK2_PIN,
      vk8_shielded_sha256: SHIELDED_VK8_PIN,
      empty_root_bn254: EMPTY_ROOT_BN254_HEX,
      shielded_note_tree_size: 0,
      shielded_note_root: EMPTY_NCT_ROOT_HEX,
      shielded_nullifier_count: 0,
    });
    const st = await handleRequest(req('/v1/status'), w.env);
    expect(st.status).toBe(200);
    const s = (await st.json()) as Record<string, any>;
    expect(s).toMatchObject({
      shielded_circuit_version: 1,
      shielded_domain_id: 5505025,
      shielded_setup_label: SHIELDED_SETUP_LABEL,
      vk2_shielded_sha256: SHIELDED_VK2_PIN,
      vk8_shielded_sha256: SHIELDED_VK8_PIN,
      empty_root_bn254: EMPTY_ROOT_BN254_HEX,
      shielded_note_tree_size: 0,
      shielded_note_root: EMPTY_NCT_ROOT_HEX,
    });
  });
});

describe('HTTP POST /v1/submit — real LECS1 shielded bundles (proof2 / proof8 / negatives)', () => {
  it('accepts the real K=2 fixture bundle (202), reserves only non-zero nf, rejects replay 409', async () => {
    const w = await makeShieldedWorker();
    seedFixtureAnchors(w.sql);
    const res = await handleRequest(postBytes('/v1/submit', bundle2Bytes), w.env);
    expect(res.status).toBe(202);
    const body = (await res.json()) as Record<string, any>;
    expect(body).toMatchObject({
      ok: true,
      state: 'accepted',
      bundleKind: 2,
      actionWeight: 2,
      verified: true,
    });
    expect(body.txid).toBe(toHex(computeShieldedTxid(bundle2Bytes)));
    expect(count(w.sql, 'shielded_pending')).toBe(1);
    // Only action0's nf (non-zero) is reserved — the dummy action1 nf == 0 is NOT.
    expect(count(w.sql, 'pending_shielded_nullifiers')).toBe(1);
    const reserved = w.sql.db.prepare(`SELECT nf FROM pending_shielded_nullifiers`).all() as Array<{ nf: Uint8Array }>;
    expect(toHex(new Uint8Array(reserved[0]!.nf))).toBe(toHex(parsed2.actions[0]!.nf));

    // Reusing the non-zero nullifier (same bundle again) ⇒ 409 NULLIFIER_SPENT.
    const replay = await handleRequest(postBytes('/v1/submit', bundle2Bytes), w.env);
    expect(replay.status).toBe(409);
    const err = (await replay.json()) as { error: { lec_code: string; name: string; message: string } };
    expect(err.error.lec_code).toBe('E-1104');
    expect(err.error.name).toBe('NULLIFIER_SPENT');
  });

  it('accepts the real K=8 fixture bundle (actionWeight 8, 7 non-zero nullifiers + 1 dummy)', async () => {
    const w = await makeShieldedWorker();
    seedFixtureAnchors(w.sql);
    const res = await handleRequest(postBytes('/v1/submit', bundle8Bytes), w.env);
    expect(res.status).toBe(202);
    const body = (await res.json()) as Record<string, any>;
    expect(body).toMatchObject({ ok: true, state: 'accepted', bundleKind: 8, actionWeight: 8, verified: true });
    expect(count(w.sql, 'shielded_pending')).toBe(1);
    expect(count(w.sql, 'pending_shielded_nullifiers')).toBe(7);
  });

  it('forged anchor ⇒ 422 BAD_ANCHOR (before proof work)', async () => {
    const w = await makeShieldedWorker();
    seedFixtureAnchors(w.sql);
    const forgedInputs = readFix('bad_inputs2_anchor_plus1.bin');
    const forgedBundle = encodeShieldedBundle({
      kind: 2,
      feeLem: 0n,
      proof: proof2,
      actions: actionsFromInputs(forgedInputs, 2),
    });
    const res = await handleRequest(postBytes('/v1/submit', forgedBundle), w.env);
    expect([400, 422]).toContain(res.status);
    expect(res.status).toBe(422);
    const body = (await res.json()) as { error: { lec_code: string; message: string } };
    expect(body.error.lec_code).toBe('E-1105');
    expect(body.error.message).toMatch(/BAD_ANCHOR/);
    expect(count(w.sql, 'shielded_pending')).toBe(0);
  });

  it('every negative fixture variant fails cleanly 400/422 with zero state change', async () => {
    const w = await makeShieldedWorker();
    seedFixtureAnchors(w.sql);
    const validActions = actionsFromInputs(inputs2, 2);
    const cases: Array<{ name: string; bytes: Uint8Array; allowed: number[] }> = [];

    for (const name of [
      'bad_inputs2_anchor_plus1.bin',
      'bad_inputs2_nf_plus1.bin',
      'bad_inputs2_cm_out_plus1.bin',
      'bad_inputs2_value_balance_plus1.bin',
    ]) {
      cases.push({
        name,
        bytes: encodeShieldedBundle({ kind: 2, feeLem: 0n, proof: proof2, actions: actionsFromInputs(readFix(name), 2) }),
        allowed: [400, 422],
      });
    }
    for (const name of ['bad_proof2_wrong_instance.bin', 'bad_proof2_neg_c.bin', 'bad_proof2_bitflip.bin']) {
      cases.push({
        name,
        bytes: encodeShieldedBundle({ kind: 2, feeLem: 0n, proof: readFix(name), actions: validActions }),
        allowed: [400, 422],
      });
    }
    // Truncated / trailing byte / 129-byte proof wire corruption.
    cases.push({ name: 'bad_proof2_truncated.bin', bytes: bundle2Bytes.slice(0, bundle2Bytes.length - 1), allowed: [400, 422] });
    const trailing = new Uint8Array(bundle2Bytes.length + 1);
    trailing.set(bundle2Bytes);
    trailing[trailing.length - 1] = 0;
    cases.push({ name: 'bad_proof2_trailing_byte.bin', bytes: trailing, allowed: [400, 422] });

    for (const c of cases) {
      const res = await handleRequest(postBytes('/v1/submit', c.bytes), w.env);
      expect(c.allowed, `${c.name} status=${res.status}`).toContain(res.status);
      const body = (await res.json()) as { ok: boolean; error?: { lec_code: string; message: string } };
      expect(body.ok, c.name).toBe(false);
      expect(['E-1103', 'E-1105', 'E-1109', 'E-1106'], c.name).toContain(body.error?.lec_code);
      expect(res.status, c.name).not.toBe(500);
    }
    // Nothing was enqueued / reserved by any rejected submission.
    expect(count(w.sql, 'shielded_pending')).toBe(0);
    expect(count(w.sql, 'pending_shielded_nullifiers')).toBe(0);
  });
});

describe('ChainDO shielded admission — NCT state, nct_undo, double-spend, dummy twice, reorg', () => {
  it('admits the K=2 fixture bundle: appends 2 cm_out leaves, commits NCT root, sets undo + nullifier', async () => {
    const w = await makeShieldedWorker();
    seedFixtureAnchors(w.sql);
    const meta0 = w.doObj.readMeta();
    expect(meta0.note_tree_size).toBe(0);
    // submit so the pending state is exercised too
    const sub = await handleRequest(postBytes('/v1/submit', bundle2Bytes), w.env);
    expect(sub.status).toBe(202);

    const expectedState = appendNctLeaves(emptyNctState(), parsed2.actions.map((a) => a.cmOutFr)).state;
    const expectedRoot = nctRootHex(expectedState);
    const expectedFresh = appendNctLeaves(emptyNctState(), parsed2.actions.map((a) => a.cmOutFr));

    const res = w.doObj.admitBlock(
      {
        height: 1,
        hash: hashHex('shielded-block-1'),
        prevHash: meta0.tip_hash,
        timestamp: NOW + 1,
        target: '1000000',
        nonce: 0,
        bundles: [],
        shieldedBundles: [{ bytes: bundle2Bytes, proofVerified: true }],
      },
      NOW + 1,
    );
    expect(res.ok).toBe(true);
    expect(res.shieldedBundleCount).toBe(1);
    expect(res.shieldedLeafCount).toBe(2);

    const meta1 = w.doObj.readMeta();
    expect(meta1.tip_height).toBe(1);
    expect(meta1.note_tree_size).toBe(2);
    expect(meta1.note_root).toBe(expectedRoot);
    expect(meta1.note_root).not.toBe(EMPTY_NOTE_TREE_ROOT_HEX);
    const nct = loadNctState(w.sql);
    expect(nct.exists).toBe(true);
    expect(nct.treeSize).toBe(2);
    expect(nct.rootHex).toBe(expectedRoot);
    expect(encodeNctFrontier(nct.frontier)).toEqual(encodeNctFrontier(expectedState.frontier));
    expect(expectedFresh.hashes).toBeLessThanOrEqual(2 + 32);

    // shielded_nullifiers: only the non-zero nf; dummy nf == 0 never inserted.
    expect(count(w.sql, 'shielded_nullifiers')).toBe(1);
    const nfRows = w.sql.db.prepare(`SELECT nf, height FROM shielded_nullifiers`).all() as Array<{
      nf: Uint8Array;
      height: number;
    }>;
    expect(toHex(new Uint8Array(nfRows[0]!.nf))).toBe(toHex(parsed2.actions[0]!.nf));
    expect(Number(nfRows[0]!.height)).toBe(1);

    // nct_undo row holds the exact pre-block NCT snapshot + added non-zero nfs.
    const undo = w.sql.db.prepare(`SELECT * FROM nct_undo WHERE height = 1`).get() as Record<string, any>;
    expect(undo).toBeTruthy();
    expect(Number(undo.prev_tree_size)).toBe(0);
    expect(Number(undo.prev_frontier_blob.length)).toBe(1024);
    expect(String(undo.prev_note_root)).toBe(EMPTY_NOTE_TREE_ROOT_HEX.toLowerCase());
    expect(String(undo.prev_nullifier_root)).toBe(meta0.nullifier_root.toLowerCase());
    expect(decodeAddedNullifiers(new Uint8Array(undo.added_nfs_blob))).toHaveLength(1);

    // New root committed to canonical anchor history; pending rows consumed.
    expect(isValidAnchor(w.sql, expectedRoot)).toBe(true);
    expect(count(w.sql, 'shielded_pending')).toBe(0);
    expect(count(w.sql, 'pending_shielded_nullifiers')).toBe(0);
    expect(count(w.sql, 'shielded_txs')).toBe(1);

    // Resubmitting the same bundle after it was mined ⇒ 409 NULLIFIER_SPENT.
    const again = await handleRequest(postBytes('/v1/submit', bundle2Bytes), w.env);
    expect(again.status).toBe(409);
    const err = (await again.json()) as { error: { lec_code: string } };
    expect(err.error.lec_code).toBe('E-1104');
  });

  it('writes nct_subtrees ONLY when a 2^16 subtree completes during ChainDO admission', async () => {
    const w = await makeShieldedWorker();
    seedFixtureAnchors(w.sql);
    const roots = emptyRootsBn254();
    const frontier = roots.slice(0, 32) as bigint[];
    for (let l = 0; l < 16; l++) frontier[l] = BigInt(9000 + l);
    const preState = { treeSize: 65535, frontier };
    const blob = encodeNctFrontier(frontier);
    w.sql.exec(
      `INSERT INTO nct_frontier (id, tree_size, note_root, frontier, updated_height) VALUES (1, ?1, ?2, ?3, ?4)`,
      65535,
      nctRootHex(preState),
      blob,
      0,
    );
    expect(count(w.sql, 'nct_subtrees')).toBe(0);
    const meta0 = w.doObj.readMeta();
    // Admission appends the K=2 fixture's two cm_out leaves at 65535 and 65536:
    // the first one completes subtree #0 (65,536 leaves), the second does not.
    const res = w.doObj.admitBlock(
      {
        height: 1,
        hash: hashHex('subtree-block-1'),
        prevHash: meta0.tip_hash,
        timestamp: NOW + 1,
        target: '1000000',
        nonce: 0,
        bundles: [],
        shieldedBundles: [{ bytes: bundle2Bytes, proofVerified: true }],
      },
      NOW + 1,
    );
    expect(res.shieldedLeafCount).toBe(2);
    expect(count(w.sql, 'nct_subtrees')).toBe(1);
    const expectedSub = appendNctLeaves(preState, [parsed2.actions[0]!.cmOutFr]).completedSubtrees[0]!;
    const row = w.sql.db.prepare(`SELECT * FROM nct_subtrees WHERE subtree_index = 0`).get() as Record<string, any>;
    expect(Number(row.leaf_count)).toBe(65536);
    expect(Number(row.completing_height)).toBe(1);
    expect(String(row.root)).toBe(frToLeHex(expectedSub.root));
    expect(loadNctState(w.sql).treeSize).toBe(65537);
    // No second checkpoint is emitted by the 65,537th leaf.
    expect(count(w.sql, 'nct_subtrees')).toBe(1);
  });

  it('nf == 0 dummy actions are allowed twice (never enter shielded_nullifiers / reservations)', async () => {
    const tdo = await makeTestDo({}, NOW);
    // Synthetic dummy-only LECS1 bundle (K=2, both nf == 0, value_balance 0, fee 0).
    const zero = new Uint8Array(32);
    const dummyBundle = encodeShieldedBundle({
      kind: 2,
      feeLem: 0n,
      proof: new Uint8Array(128),
      actions: [
        { anchor: frToLe32(emptyRootsBn254()[32]!), nf: zero, cmOut: frToLe32(7n), valueBalance: zero },
        { anchor: frToLe32(emptyRootsBn254()[32]!), nf: zero, cmOut: frToLe32(8n), valueBalance: zero },
      ],
    });
    const parsedDummy = parseShieldedBundle(dummyBundle);
    const policy = checkShieldedPolicy(parsedDummy);
    expect(policy.ok).toBe(true);
    if (policy.ok) expect(policy.spendNullifiers).toEqual([]);
    expect(parsedDummy.actions.every((a) => a.isDummy)).toBe(true);

    const first = tdo.doObj.submitShieldedBundle(dummyBundle, { verified: true, nowSec: NOW });
    expect(first).toMatchObject({ ok: true, state: 'accepted', bundleKind: 2, actionWeight: 2, verified: true });
    expect(count(tdo.sql, 'pending_shielded_nullifiers')).toBe(0);
    // Second submission while pending ⇒ idempotent accepted (dummy nf == 0 allowed twice).
    const second = tdo.doObj.submitShieldedBundle(dummyBundle, { verified: true, nowSec: NOW });
    expect(second.ok).toBe(true);
    expect(second.duplicate).toBe(true);
    expect(count(tdo.sql, 'shielded_pending')).toBe(1);

    // Admit it: still zero rows in shielded_nullifiers, leaves appended.
    const meta0 = tdo.doObj.readMeta();
    const admitted = tdo.doObj.admitBlock(
      {
        height: 1,
        hash: hashHex('dummy-block-1'),
        prevHash: meta0.tip_hash,
        timestamp: NOW + 1,
        target: '1000000',
        nonce: 0,
        bundles: [],
        shieldedBundles: [{ bytes: dummyBundle, proofVerified: true }],
      },
      NOW + 1,
    );
    expect(admitted.shieldedLeafCount).toBe(2);
    expect(count(tdo.sql, 'shielded_nullifiers')).toBe(0);
    expect(loadNctState(tdo.sql).treeSize).toBe(2);
    // Submitting the same dummy bundle again after mining is still accepted (allowed twice!).
    const third = tdo.doObj.submitShieldedBundle(dummyBundle, { verified: true, nowSec: NOW + 2 });
    expect(third.ok).toBe(true);
    expect(third.duplicate).toBe(true);
  });

  it('reorg on a heavier shielded-free branch atomically rolls back NCT, nullifiers, anchors and undo', async () => {
    const A = await makeTestDo({}, NOW);
    seedFixtureAnchors(A.sql);
    const metaA0 = A.doObj.readMeta();

    // Mine block 1 on A with a real canonical Light-PoW header carrying the shielded bundle.
    const winA = A.doObj.getPowWindow();
    const targetA = lwma1NextTarget(BigInt(winA.tip.tip_target), windowTimestamps(winA.window));
    const headerA = headerForTip(winA.tip, {
      networkId: winA.chain.network_id,
      circuitVersion: winA.chain.circuit_version,
      target: targetA,
      timestamp: BigInt(NOW + 1),
      minerPk: bytes32('shielded-miner'),
      payoutAddrHash: bytes32('shielded-payout'),
    });
    const solvedA = await solveLightPow(
      headerA,
      { genesisHash: winA.chain.genesis_hash, chainId: winA.chain.chain_id },
      { maxIterations: 10_000_000n },
    );
    const headerAWithNonce = { ...headerA, nonce: solvedA.nonce };
    const bytesA = encodeLightPowHeader(headerAWithNonce);
    const admitA = A.doObj.admitBlock(
      {
        height: 1,
        hash: solvedA.hashHex,
        prevHash: toHex(headerAWithNonce.prevHash),
        timestamp: Number(headerAWithNonce.timestamp),
        target: (headerAWithNonce.target << 192n).toString(),
        nonce: headerAWithNonce.nonce.toString(),
        header: bytesA,
        bundles: [],
        shieldedBundles: [{ bytes: bundle2Bytes, proofVerified: true }],
      },
      NOW + 1,
    );
    expect(admitA.height).toBe(1);
    const rootAfterShield = A.doObj.readMeta().note_root;
    expect(rootAfterShield).toBe(nctRootHex(loadNctState(A.sql)));
    expect(loadNctState(A.sql).treeSize).toBe(2);
    expect(count(A.sql, 'shielded_nullifiers')).toBe(1);
    expect(count(A.sql, 'nct_undo')).toBe(1);
    expect(isValidAnchor(A.sql, rootAfterShield)).toBe(true);
    // The branch export carries the real shielded bundle bytes at height 1.
    const exportedA = A.doObj.getSyncBlocks();
    expect(exportedA).toHaveLength(1);
    expect(exportedA[0]!.shielded_bundles).toEqual([{ bytes_hex: toHex(bundle2Bytes) }]);

    // Node B: two shielded-free (legacy) blocks from the same genesis.
    const B = await makeTestDo({}, NOW);
    let ts = NOW;
    for (let h = 1; h <= 2; h++) {
      ts += 1;
      const winB = B.doObj.getPowWindow();
      const targetB = lwma1NextTarget(BigInt(winB.tip.tip_target), windowTimestamps(winB.window));
      const hdr = headerForTip(winB.tip, {
        networkId: winB.chain.network_id,
        circuitVersion: winB.chain.circuit_version,
        target: targetB,
        timestamp: BigInt(ts),
        minerPk: bytes32(`plain-miner-${h}`),
        payoutAddrHash: bytes32(`plain-payout-${h}`),
      });
      const solved = await solveLightPow(
        hdr,
        { genesisHash: winB.chain.genesis_hash, chainId: winB.chain.chain_id },
        { maxIterations: 10_000_000n },
      );
      const withNonce = { ...hdr, nonce: solved.nonce };
      const bytes = encodeLightPowHeader(withNonce);
      B.doObj.admitBlock(
        {
          height: h,
          hash: solved.hashHex,
          prevHash: toHex(withNonce.prevHash),
          timestamp: Number(withNonce.timestamp),
          target: (withNonce.target << 192n).toString(),
          nonce: withNonce.nonce.toString(),
          header: bytes,
          bundles: [],
          shieldedBundles: [],
        },
        ts,
      );
    }
    expect(B.doObj.getTip().height).toBe(2);
    expect(B.doObj.readMeta().note_root).toBe(EMPTY_NOTE_TREE_ROOT_HEX);
    expect(count(B.sql, 'nct_frontier')).toBe(0); // untouched: no shielded bundle

    // A syncs B's heavier (height 2 > height 1) branch ⇒ reorg away from the shielded block.
    const sync = A.doObj.syncBranch(B.doObj.getSyncBlocks(), NOW + 100);
    expect(sync.ok).toBe(true);
    expect(sync.action).toBe('reorged');
    expect(sync.forkHeight).toBe(0);
    expect(sync.orphanedBlocks).toBe(1);
    expect(sync.appliedBlocks).toBe(2);

    const metaAfter = A.doObj.readMeta();
    expect(metaAfter.tip_height).toBe(2);
    expect(metaAfter.note_root).toBe(EMPTY_NOTE_TREE_ROOT_HEX); // restored pre-shield note_root
    // After the rollback the branch's two empty legacy blocks re-apply on the restored meta:
    expect(metaAfter.nullifier_root).toBe(B.doObj.readMeta().nullifier_root);
    // Shielded state fully rolled back: frontier restored to empty, orphan rows gone.
    const nctAfter = loadNctState(A.sql);
    expect(nctAfter.treeSize).toBe(0);
    expect(nctAfter.rootHex).toBe(EMPTY_NCT_ROOT_HEX);
    expect(encodeNctFrontier(nctAfter.frontier)).toEqual(encodeNctFrontier(emptyNctState().frontier));
    expect(count(A.sql, 'shielded_nullifiers')).toBe(0);
    expect(count(A.sql, 'nct_undo')).toBe(0);
    expect(count(A.sql, 'nct_subtrees')).toBe(0);
    expect(count(A.sql, 'shielded_txs')).toBe(0);
    // Orphaned anchor is no longer canonical; the seeded height-0 fixture anchors remain.
    expect(isValidAnchor(A.sql, rootAfterShield)).toBe(false);
    expect(isValidAnchor(A.sql, EMPTY_NCT_ROOT_HEX)).toBe(true);
    expect(count(A.sql, 'valid_anchors', 'height = 0')).toBeGreaterThan(0);
  });

  it('syncBranch dry-run simulates shielded bundles carried by a branch (extension to height 3)', async () => {
    // Node E: two empty legacy blocks, then block 3 carrying the real K=2 shielded bundle.
    const E = await makeTestDo({}, NOW);
    seedFixtureAnchors(E.sql);
    const mine = async (node: Awaited<ReturnType<typeof makeTestDo>>, h: number, ts: number, shielded?: Uint8Array) => {
      const win = node.doObj.getPowWindow();
      const target = lwma1NextTarget(BigInt(win.tip.tip_target), windowTimestamps(win.window));
      const hdr = headerForTip(win.tip, {
        networkId: win.chain.network_id,
        circuitVersion: win.chain.circuit_version,
        target,
        timestamp: BigInt(ts),
        minerPk: bytes32(`sync-miner-${h}`),
        payoutAddrHash: bytes32(`sync-payout-${h}`),
      });
      const solved = await solveLightPow(
        hdr,
        { genesisHash: win.chain.genesis_hash, chainId: win.chain.chain_id },
        { maxIterations: 10_000_000n },
      );
      const withNonce = { ...hdr, nonce: solved.nonce };
      return node.doObj.admitBlock(
        {
          height: h,
          hash: solved.hashHex,
          prevHash: toHex(withNonce.prevHash),
          timestamp: Number(withNonce.timestamp),
          target: (withNonce.target << 192n).toString(),
          nonce: withNonce.nonce.toString(),
          header: encodeLightPowHeader(withNonce),
          bundles: [],
          shieldedBundles: shielded ? [{ bytes: shielded, proofVerified: true }] : [],
        },
        ts,
      );
    };
    await mine(E, 1, NOW + 1);
    await mine(E, 2, NOW + 2);
    const res3 = await mine(E, 3, NOW + 3, bundle2Bytes);
    expect(res3.shieldedBundleCount).toBe(1);
    const metaE = E.doObj.readMeta();
    expect(metaE.tip_height).toBe(3);
    expect(metaE.note_tree_size).toBe(2);
    const expectedRoot = nctRootHex(appendNctLeaves(emptyNctState(), parsed2.actions.map((a) => a.cmOutFr)).state);
    expect(metaE.note_root).toBe(expectedRoot);
    expect(count(E.sql, 'shielded_nullifiers')).toBe(1);
    expect(count(E.sql, 'nct_undo')).toBe(1);

    // Node F starts at genesis (anchors seeded) and syncs E's 3-block branch.
    // Phase 8B Wave 4: a peer-synced `LECS1` bundle must carry the Worker-layer Groth16
    // attestation (`proof_verified: true`), which the Worker `/v1/sync` route sets after
    // a real `ShieldedVerifier.verifyBundle` check; mimic that attestation here.
    const F = await makeTestDo({}, NOW);
    seedFixtureAnchors(F.sql);
    const branchE = E.doObj.getSyncBlocks().map((b) =>
      b.shielded_bundles
        ? { ...b, shielded_bundles: b.shielded_bundles.map((s) => ({ ...s, proof_verified: true })) }
        : b,
    );
    const sync = F.doObj.syncBranch(branchE, NOW + 100);
    expect(sync.ok).toBe(true);
    expect(sync.action).toBe('extended');
    expect(sync.appliedBlocks).toBe(3);
    const metaF = F.doObj.readMeta();
    expect(metaF.tip_height).toBe(3);
    expect(metaF.tip_hash).toBe(metaE.tip_hash);
    expect(metaF.note_tree_size).toBe(2);
    expect(metaF.note_root).toBe(expectedRoot);
    expect(metaF.nullifier_root).toBe(metaE.nullifier_root);
    expect(loadNctState(F.sql).treeSize).toBe(2);
    expect(loadNctState(F.sql).rootHex).toBe(expectedRoot);
    expect(count(F.sql, 'shielded_nullifiers')).toBe(1);
    expect(count(F.sql, 'nct_undo')).toBe(1);
  });

  it('blocks without shielded bundles stay 100% untouched (zero re-genesis, no NCT rows)', async () => {
    const tdo = await makeTestDo({}, NOW);
    const meta0 = tdo.doObj.readMeta();
    const legacy = buildBundle(2, { seed: 5, anchorFill: 0x11, circuitVersion: 3 });
    const res = tdo.doObj.admitBlock(
      {
        height: 1,
        hash: hashHex('legacy-block-1'),
        prevHash: meta0.tip_hash,
        timestamp: NOW + 1,
        target: '1000000',
        nonce: 0,
        bundles: [{ bytes: legacy, proofVerified: true }],
      },
      NOW + 1,
    );
    expect(res.ok).toBe(true);
    expect(res.shieldedBundleCount).toBe(0);
    expect(res.shieldedLeafCount).toBe(0);
    const meta1 = tdo.doObj.readMeta();
    // Legacy accounting is byte-identical to pre-Wave-2: note_tree_size += actionWeight (2),
    // note_root stays the canonical legacy empty root.
    expect(meta1.note_tree_size).toBe(2);
    expect(meta1.note_root).toBe(canonicalNoteRoot(2, EMPTY_NOTE_TREE_ROOT_HEX));
    expect(meta1.note_root).toBe(EMPTY_NOTE_TREE_ROOT_HEX);
    expect(count(tdo.sql, 'nct_frontier')).toBe(0);
    expect(count(tdo.sql, 'nct_undo')).toBe(0);
    expect(count(tdo.sql, 'shielded_nullifiers')).toBe(0);
    expect(count(tdo.sql, 'valid_anchors')).toBe(0);
    // Legacy nullifier table still gets its rows as before.
    expect(count(tdo.sql, 'nullifiers')).toBe(2);
  });
});
