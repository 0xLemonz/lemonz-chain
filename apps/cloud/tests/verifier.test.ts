import { describe, expect, it } from 'vitest';
import {
  CloudProofVerifier,
  GATE_ABI_VERSION,
  GATE_ERROR_CODES,
  GateWasm,
  decodeBase64,
  gateErrorTag,
} from '../src/verifier';
import { parseBundle, type ParsedBundle } from '../src/bundle';
import { sha256, toHex } from '../src/crypto';
import { LecError } from '../src/types';
import { buildBundle } from './helpers/bundle';
import {
  FR_MODULUS,
  compileGateWasm,
  fixturePinnedKeys,
  le32ToBigInt,
  loadGateWasmBytes,
  makeFixtureVerifier,
  readFixture,
  readFixtureHex,
  frToLE32,
} from './helpers/groth16-fixtures';

const IDENTITY_G1 = (() => {
  const b = new Uint8Array(32);
  b[31] = 0x40; // arkworks SWFlags::PointAtInfinity in bit 6 of the MSB
  return b;
})();

async function expectLecError(fn: () => unknown | Promise<unknown>, code: string, pattern?: RegExp): Promise<LecError> {
  let caught: unknown;
  try {
    await fn();
  } catch (e) {
    caught = e;
  }
  expect(caught).toBeInstanceOf(LecError);
  const err = caught as LecError;
  expect(err.lecCode).toBe(code);
  if (pattern) expect(err.message).toMatch(pattern);
  return err;
}

describe('lec-groth16-gate WASM bridge — real BN254 proofs', () => {
  it('loads the wasm ABI, reports version + error-code mapping consistent with Rust', async () => {
    const wasm = await GateWasm.instantiate(loadGateWasmBytes());
    expect(GATE_ABI_VERSION).toBe(1);
    expect(wasm.exports.lec_gate_abi_version()).toBe(1);
    expect(gateErrorTag(0)).toBe('OK');
    expect(gateErrorTag(-1)).toBe('InvalidEncoding');
    expect(gateErrorTag(-2)).toBe('TrailingBytes');
    expect(gateErrorTag(-4)).toBe('IdentityPoint');
    expect(gateErrorTag(-9)).toBe('NonCanonicalScalar');
    expect(gateErrorTag(-11)).toBe('PvkHashMismatch');
    expect(gateErrorTag(-12)).toBe('VerificationFailed');
    expect(gateErrorTag(-15)).toBe('NotInitialized');
    expect(gateErrorTag(-999)).toBe('UnknownError');
  });

  it('accepts a valid real Groth16 proof for raw inputs (23 and 71) through the WASM gate', async () => {
    const verifier = await makeFixtureVerifier();
    for (const [kind, n] of [
      [2, 23],
      [8, 71],
    ] as const) {
      const name = String(n);
      const proof = readFixture(`proof${name}.bin`);
      const inputs = readFixture(`inputs${name}.bin`);
      const res = await verifier.verifyProof(kind, proof, inputs);
      expect(res, `kind ${kind}`).toEqual({ ok: true, code: 0, tag: 'OK' });
    }
    // Each key was initialized exactly once (kind 2 + kind 8).
    expect(verifier.stats.wasmInits).toBe(2);
    expect(verifier.stats.wasmVerifyCalls).toBe(2);
    expect(verifier.stats.accepted).toBe(2);
    // Gate init reports the exact public-input count per kind.
    const wasm = await GateWasm.instantiate(await compileGateWasm());
    const keys = fixturePinnedKeys();
    for (const k of keys) {
      const code = wasm.initKey(
        k.kind === 2 ? 0 : 1,
        3,
        k.nPublicInputs,
        'vk',
        k.artifact,
        sha256(k.artifact),
      );
      expect(code, `init kind ${k.kind}`).toBe(0);
      expect(wasm.inputCount(k.kind === 2 ? 0 : 1)).toBe(k.nPublicInputs);
    }
  });

  it('accepts real LECB1 bundles whose wire fields derive the exact public inputs (kind 2 and kind 8)', async () => {
    const verifier = await makeFixtureVerifier();
    for (const [name, kind] of [
      ['23', 2],
      ['71', 8],
    ] as const) {
      const bundle = parseBundle(readFixture(`bundle${name}.bin`));
      expect(bundle.kind).toBe(kind);
      // The derivation from raw bundle bytes must equal the fixture public inputs byte-for-byte.
      const derived = verifier.derivePublicInputs(bundle);
      expect(toHex(derived)).toBe(toHex(readFixture(`inputs${name}.bin`)));
      expect(await verifier.verifyBundle(bundle)).toBe(true);
    }
    expect(verifier.stats.accepted).toBe(2);
  });

  it('accepts a PreparedVerifyingKey artifact (artifact_kind = pvk) pinned by its own SHA-256', async () => {
    const pvk = readFixture('pvk23.bin');
    const verifier = await CloudProofVerifier.create(await compileGateWasm(), {
      circuitVersion: 3,
      networkId: 1,
      keys: [
        {
          kind: 2,
          nPublicInputs: 23,
          artifactKind: 'pvk',
          artifact: pvk,
          pinSha256: readFixtureHex('pvk23.sha256'),
        },
      ],
    });
    const res = await verifier.verifyProof(2, readFixture('proof23.bin'), readFixture('inputs23.bin'));
    expect(res.ok).toBe(true);
  });

  it('rejects a tampered proof (valid encoding, wrong pairing) with VerificationFailed', async () => {
    const verifier = await makeFixtureVerifier();
    const proof = readFixture('proof23.bin');
    const inputs = readFixture('inputs23.bin');
    // Flip a bit in `c` (offset 96..128): still a canonical point, pairing fails.
    const tampered = proof.slice();
    tampered[100] = tampered[100]! ^ 0x01;
    const res = await verifier.verifyProof(2, tampered, inputs);
    expect(res.ok).toBe(false);
    expect([GATE_ERROR_CODES.VerificationFailed, GATE_ERROR_CODES.InvalidEncoding, GATE_ERROR_CODES.SubgroupCheckFailed]).toContain(res.code);
    // Flip a byte in the public input: derives a different statement → rejected.
    const wrongInputs = inputs.slice();
    wrongInputs[0] = wrongInputs[0]! ^ 0x01;
    const res2 = await verifier.verifyProof(2, proof, wrongInputs);
    expect(res2.ok).toBe(false);
    expect(res2.code).toBe(GATE_ERROR_CODES.VerificationFailed);
  });

  it('rejects a proof from another circuit key (wrong VK) with VerificationFailed', async () => {
    const verifier = await makeFixtureVerifier();
    const altProof = readFixture('proof23_alt.bin');
    const altInputs = readFixture('inputs23_alt.bin');
    const res = await verifier.verifyProof(2, altProof, altInputs);
    expect(res.ok).toBe(false);
    expect(res.code).toBe(GATE_ERROR_CODES.VerificationFailed);
  });

  it('WASM gate rejects trailing bytes, identity points and non-canonical Fr inputs with exact codes', async () => {
    const wasm = await GateWasm.instantiate(loadGateWasmBytes());
    const keys = fixturePinnedKeys();
    const k2 = keys[0]!;
    expect(wasm.initKey(0, 3, 23, 'vk', k2.artifact, sha256(k2.artifact))).toBe(0);
    const proof = readFixture('proof23.bin');
    const inputs = readFixture('inputs23.bin');

    // Trailing byte on the proof → TrailingBytes (-2) from the WASM gate itself.
    const trailing = new Uint8Array(proof.length + 1);
    trailing.set(proof, 0);
    trailing[proof.length] = 0x00;
    expect(wasm.verifyRaw(0, 23, trailing, inputs)).toBe(GATE_ERROR_CODES.TrailingBytes);

    // Identity point in proof.a (offset 0..32) → IdentityPoint (-4).
    const withIdentity = proof.slice();
    withIdentity.set(IDENTITY_G1, 0);
    expect(wasm.verifyRaw(0, 23, withIdentity, inputs)).toBe(GATE_ERROR_CODES.IdentityPoint);

    // Truncated proof → InvalidEncoding (-1).
    expect(wasm.verifyRaw(0, 23, proof.subarray(0, 120), inputs)).toBe(GATE_ERROR_CODES.InvalidEncoding);

    // Non-canonical Fr input: x + FR_MODULUS aliases to x under from_le_bytes_mod_order.
    const first = le32ToBigInt(inputs.subarray(0, 32));
    const nonCanonical = frToLE32(first + FR_MODULUS);
    const badInputs = inputs.slice();
    badInputs.set(nonCanonical, 0);
    expect(wasm.verifyRaw(0, 23, proof, badInputs)).toBe(GATE_ERROR_CODES.NonCanonicalScalar);

    // Wrong input count (buffer shorter than n*32) → MalformedPublicInput (-8).
    expect(wasm.verifyRaw(0, 23, proof, inputs.subarray(0, 22 * 32))).toBe(GATE_ERROR_CODES.MalformedPublicInput);
    // Gate not initialized for key slot 1 → NotInitialized (-15).
    expect(wasm.verifyRaw(1, 71, proof, inputs)).toBe(GATE_ERROR_CODES.NotInitialized);
  });

  it('WASM gate enforces the pin in constant time and rejects trailing VK bytes / wrong counts at init', async () => {
    const wasm = await GateWasm.instantiate(loadGateWasmBytes());
    const vk = readFixture('vk23.bin');
    const goodPin = sha256(vk);
    const badPin = goodPin.slice();
    badPin[0] = badPin[0]! ^ 0xff;
    // Wrong expected digest → PvkHashMismatch (-11).
    expect(wasm.initKey(0, 3, 23, 'vk', vk, badPin)).toBe(GATE_ERROR_CODES.PvkHashMismatch);
    // All-zero pin is fail-closed.
    expect(wasm.initKey(0, 3, 23, 'vk', vk, new Uint8Array(32))).toBe(GATE_ERROR_CODES.PvkHashMismatch);
    // Wrong public-input count for this key → PublicInputCountMismatch (-10).
    expect(wasm.initKey(0, 3, 71, 'vk', vk, goodPin)).toBe(GATE_ERROR_CODES.PublicInputCountMismatch);
    // Trailing byte on the VK, pinned to its own hash → TrailingBytes (-2).
    const trailingVk = new Uint8Array(vk.length + 1);
    trailingVk.set(vk, 0);
    expect(wasm.initKey(0, 3, 23, 'vk', trailingVk, sha256(trailingVk))).toBe(GATE_ERROR_CODES.TrailingBytes);
    // Valid init still works afterwards.
    expect(wasm.initKey(0, 3, 23, 'vk', vk, goodPin)).toBe(0);
  });

  it('decompresses compressed BN254 G1 points; rejects identity and garbage', async () => {
    const wasm = await GateWasm.instantiate(loadGateWasmBytes());
    const bundle = parseBundle(readFixture('bundle23.bin'));
    const cv = bundle.actions[0]!.slice(64, 96);
    const ok = wasm.decompressG1(cv);
    expect(ok.code).toBe(0);
    expect(ok.coords!.length).toBe(64);
    // Coordinates correspond to the fixture public inputs (cv_x, cv_y at indices 7, 8).
    const inputs = readFixture('inputs23.bin');
    expect(toHex(ok.coords!.subarray(0, 32))).toBe(toHex(inputs.subarray(7 * 32, 8 * 32)));
    expect(toHex(ok.coords!.subarray(32, 64))).toBe(toHex(inputs.subarray(8 * 32, 9 * 32)));
    // Identity point (x=0 + infinity flag) → IdentityPoint (-4).
    expect(wasm.decompressG1(IDENTITY_G1).code).toBe(GATE_ERROR_CODES.IdentityPoint);
    // Non-canonical x (x >= Fq modulus p) → InvalidEncoding (-1).
    const overflowX = new Uint8Array(32).fill(0xff);
    overflowX[31] = 0x3f; // top flag bits clear, value >= p
    expect(wasm.decompressG1(overflowX).code).toBe(GATE_ERROR_CODES.InvalidEncoding);
    // Both flag bits set (0xC0) is a non-canonical infinity encoding → InvalidEncoding.
    const badFlags = new Uint8Array(32);
    badFlags[31] = 0xc0;
    expect(wasm.decompressG1(badFlags).code).toBe(GATE_ERROR_CODES.InvalidEncoding);
  });
});

describe('CloudProofVerifier — pre-WASM fast-fail (zero WASM invocations)', () => {
  it('rejects a missing / mismatched pin BEFORE invoking WASM (422 E-1109)', async () => {
    const keys = fixturePinnedKeys();
    const wrongPin = keys.map((k) => ({ ...k, pinSha256: 'ff'.repeat(32) }));
    const verifier = await CloudProofVerifier.create(await compileGateWasm(), {
      circuitVersion: 3,
      networkId: 1,
      keys: wrongPin,
    });
    const bundle = parseBundle(readFixture('bundle23.bin'));
    const callsBefore = verifier.wasmCallCount;
    await expectLecError(() => verifier.verifyBundle(bundle), 'E-1109', /PVK_PIN_MISMATCH/);
    expect(verifier.wasmCallCount).toBe(callsBefore); // zero WASM calls
    expect(verifier.stats.fastFailRejections).toBe(1);
    expect(verifier.stats.pinMismatches).toBe(1);

    // Missing / malformed pin.
    const missing = keys.map((k) => ({ ...k, pinSha256: '' }));
    const v2 = await CloudProofVerifier.create(await compileGateWasm(), {
      circuitVersion: 3,
      networkId: 1,
      keys: missing,
    });
    const c2 = v2.wasmCallCount;
    await expectLecError(() => v2.verifyBundle(bundle), 'E-1109', /PVK_PIN_MISMATCH/);
    expect(v2.wasmCallCount).toBe(c2);
  });

  it('rejects bad wire length, wrong circuit_version, wrong public-input count and over-weight shapes BEFORE WASM', async () => {
    const verifier = await makeFixtureVerifier();
    const valid = parseBundle(readFixture('bundle23.bin'));

    // 1) proof length != 128 → E-1103 BAD_WIRE_LEN.
    const shortProof: ParsedBundle = { ...valid, proof: valid.proof.subarray(0, 127) };
    const c0 = verifier.wasmCallCount;
    await expectLecError(() => verifier.verifyBundle(shortProof), 'E-1103', /BAD_WIRE_LEN/);
    // 2) raw wire length inconsistent with kind/memo → E-1103.
    const badLen: ParsedBundle = { ...valid, raw: valid.raw.subarray(0, valid.raw.length - 1) };
    await expectLecError(() => verifier.verifyBundle(badLen), 'E-1103', /BAD_WIRE_LEN/);
    // 3) circuit_version != active → E-1109.
    const wrongVersion: ParsedBundle = { ...valid, circuitVersion: 2 };
    await expectLecError(() => verifier.verifyBundle(wrongVersion), 'E-1109', /UNKNOWN_CIRCUIT_VERSION/);
    // 4) over-weight / disallowed bundle kind (defense in depth if the parser was bypassed) → E-1112.
    const kind9 = { ...valid, kind: 9 as unknown as 2, actionWeight: 9 as unknown as 2 };
    await expectLecError(() => verifier.verifyBundle(kind9), 'E-1112', /BUNDLE_WEIGHT_EXCEEDED/);
    const weight10 = { ...valid, actionWeight: 10 as unknown as 2 };
    await expectLecError(() => verifier.verifyBundle(weight10), 'E-1112', /BUNDLE_WEIGHT_EXCEEDED/);
    // 5) no pinned key for a kind / wrong expected count → E-1109.
    const onlyKind2 = await CloudProofVerifier.create(await compileGateWasm(), {
      circuitVersion: 3,
      networkId: 1,
      keys: [fixturePinnedKeys()[0]!],
    });
    const bundle71 = parseBundle(readFixture('bundle71.bin'));
    await expectLecError(() => onlyKind2.verifyBundle(bundle71), 'E-1109', /N_PUBLIC_INPUTS=71/);
    // Every rejection above happened with zero WASM calls.
    expect(verifier.wasmCallCount).toBe(c0);
    expect(onlyKind2.wasmCallCount).toBe(0);
    expect(verifier.stats.wasmInits).toBe(0);
  });

  it('tampering any bound bundle field changes the derived inputs and fails the gate', async () => {
    const verifier = await makeFixtureVerifier();
    const raw = readFixture('bundle23.bin');
    // Flip one bit in action0 cmx (offset: header 10 + anchor 32 + ext 32 + proof 128 = 202).
    const cmxTampered = raw.slice();
    cmxTampered[202] = cmxTampered[202]! ^ 0x01;
    const b1 = parseBundle(cmxTampered);
    expect(await verifier.verifyBundle(b1)).toBe(false);
    // Flip one bit in anchor (offset 10).
    const anchorTampered = raw.slice();
    anchorTampered[10] = anchorTampered[10]! ^ 0x01;
    expect(await verifier.verifyBundle(parseBundle(anchorTampered))).toBe(false);
    // Replace the compressed cv point with the identity encoding → fail-closed E-1103.
    const cvTampered = raw.slice();
    const cvOff = 202 + 64;
    cvTampered.set(IDENTITY_G1, cvOff);
    await expectLecError(() => verifier.verifyBundle(parseBundle(cvTampered)), 'E-1103', /PROOF_INVALID/);
    // Any single-bit corruption of cv either fails decompression (E-1103) or the pairing (false).
    const cvFlip = raw.slice();
    cvFlip[cvOff] = cvFlip[cvOff]! ^ 0xff;
    let cvFlipRejected = false;
    try {
      cvFlipRejected = !(await verifier.verifyBundle(parseBundle(cvFlip)));
    } catch (e) {
      cvFlipRejected = e instanceof LecError && e.lecCode === 'E-1103';
    }
    expect(cvFlipRejected).toBe(true);
    expect(verifier.stats.accepted).toBe(0);
  });

  it('a pinned-but-structurally-broken artifact fails closed with E-1114 VERIFIER_UNAVAILABLE (no fallback)', async () => {
    const vk = readFixture('vk23.bin');
    const broken = new Uint8Array(vk.length + 1);
    broken.set(vk, 0);
    const verifier = await CloudProofVerifier.create(await compileGateWasm(), {
      circuitVersion: 3,
      networkId: 1,
      keys: [
        {
          kind: 2,
          nPublicInputs: 23,
          artifactKind: 'vk',
          artifact: broken,
          pinSha256: toHex(sha256(broken)), // pin matches, structure is invalid (trailing byte)
        },
      ],
    });
    const bundle = parseBundle(readFixture('bundle23.bin'));
    const err = await expectLecError(() => verifier.verifyBundle(bundle), 'E-1114', /VERIFIER_UNAVAILABLE/);
    expect(err.httpStatus).toBe(503);
    // Cached failure: second call also E-1114 without a new init attempt.
    const initsAfterFirst = verifier.stats.wasmInits;
    await expectLecError(() => verifier.verifyBundle(bundle), 'E-1114', /VERIFIER_UNAVAILABLE/);
    expect(verifier.stats.wasmInits).toBe(initsAfterFirst);
  });

  it('dummy test-helper bundles (random wire bytes) are rejected by the real verifier (fail-closed)', async () => {
    const verifier = await makeFixtureVerifier();
    const dummy = parseBundle(buildBundle(2, { seed: 42 }));
    // `buildBundle` fills random bytes; cv/rk are not valid BN254 G1 points (or the proof
    // is garbage) → the verifier must never accept.
    let rejected = false;
    try {
      rejected = !(await verifier.verifyBundle(dummy));
    } catch (e) {
      rejected = e instanceof LecError && (e.lecCode === 'E-1103' || e.lecCode === 'E-1109' || e.lecCode === 'E-1112');
    }
    expect(rejected).toBe(true);
  });

  it('decodeBase64 round-trips and rejects malformed input', () => {
    const bytes = readFixture('vk23.bin');
    const b64 = Buffer.from(bytes).toString('base64');
    expect(toHex(decodeBase64(b64))).toBe(toHex(bytes));
    expect(() => decodeBase64('not base64!!')).toThrow();
    expect(() => decodeBase64('abc')).toThrow();
  });
});
