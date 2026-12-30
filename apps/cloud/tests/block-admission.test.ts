import { describe, expect, it } from 'vitest';
import type { ChainDO, ChainMeta, QuorumCertificate, ValidatorSetTransition } from '../src/chain-do';
import {
  applyValidatorSetTransition,
  bootstrapQuorumValid,
  evaluateBootstrapWindow,
  liveQuorumRequired,
  liveQuorumValid,
  validateQcForMeta,
  validateSignerBitmap,
} from '../src/chain-do';
import { parseBundle, assertBlockShape } from '../src/bundle';
import { sha256, toHex, utf8Encode } from '../src/crypto';
import { LecError, ACTION_V1_WIRE } from '../src/types';
import { makeTestDo } from './helpers/node-sql';
import { buildBundle, buildTruncatedActionBundle, corruptTrailer } from './helpers/bundle';

const NOW = 1_800_000_000;

function hashOf(label: string): string {
  return toHex(sha256(utf8Encode(label)));
}

function bitmap(total: number, signers: number[]): string {
  const bytes = new Uint8Array(Math.ceil(total / 8));
  for (const i of signers) bytes[i >> 3]! |= 1 << (i & 7);
  return toHex(bytes);
}

function candidateFor(
  doObj: ChainDO,
  shapes: Array<2 | 8 | number>,
  overrides: Record<string, unknown> = {},
) {
  const meta = doObj.readMeta();
  const height = (overrides.height as number) ?? meta.tip_height + 1;
  const blockHash = (overrides.hash as string) ?? hashOf(`block-${height}`);
  const bundles = shapes.map((k, i) => ({
    bytes: buildBundle(k as 2 | 8, { seed: height * 10 + i + 1, circuitVersion: meta.circuit_version }),
    proofVerified: true,
  }));
  return {
    height,
    hash: blockHash,
    prevHash: meta.tip_hash,
    timestamp: NOW,
    target: '1000000000000000000',
    nonce: '1',
    bundles,
    ...overrides,
  };
}

async function expectLecError(fn: () => unknown, code: string, pattern?: RegExp): Promise<LecError> {
  let caught: unknown;
  try {
    fn();
  } catch (e) {
    caught = e;
  }
  expect(caught).toBeInstanceOf(LecError);
  const err = caught as LecError;
  expect(err.lecCode).toBe(code);
  if (pattern) expect(err.message).toMatch(pattern);
  return err;
}

describe('P0-04 block admission shape gate', () => {
  it('accepts [2], [2,2], [8]', async () => {
    for (const shape of [[2], [2, 2], [8]] as Array<Array<2>>) {
      const { doObj } = await makeTestDo({}, NOW);
      const res = doObj.admitBlock(candidateFor(doObj, shape), NOW);
      expect(res.ok).toBe(true);
      expect(res.bundleCount).toBe(shape.length);
      expect(res.actionWeight).toBe(shape.reduce((a, b) => a + b, 0));
      expect(res.finalized).toBe(false);
      expect(doObj.getTip().height).toBe(1);
      expect(doObj.getTip().note_tree_size).toBe(res.actionWeight);
    }
  });

  it('rejects [2,8] and [8,8] with E-1112 before any state change', async () => {
    for (const shape of [[2, 8], [8, 8]] as Array<Array<2 | 8>>) {
      const { doObj } = await makeTestDo({}, NOW);
      const err = await expectLecError(() => doObj.admitBlock(candidateFor(doObj, shape), NOW), 'E-1112', /MAX_ACTION_WEIGHT=8/);
      expect(err.httpStatus).toBe(413);
      expect(doObj.getTip().height).toBe(0); // rejected before any write
    }
  });

  it('rejects bundle kind 9 and 3-bundle [2,2,2] with E-1112', async () => {
    const { doObj } = await makeTestDo({}, NOW);
    await expectLecError(() => doObj.admitBlock(candidateFor(doObj, [9]), NOW), 'E-1112');
    await expectLecError(() => doObj.admitBlock(candidateFor(doObj, [7]), NOW), 'E-1112');
    await expectLecError(() => doObj.admitBlock(candidateFor(doObj, [2, 2, 2]), NOW), 'E-1112', /MAX_BUNDLES_PER_BLOCK=2/);
  });

  it('rejects invalid ACTION_V1_WIRE length (≠ 1,529) and bad trailer', async () => {
    const { doObj } = await makeTestDo({}, NOW);
    const meta = doObj.readMeta();
    expect(ACTION_V1_WIRE).toBe(1529);
    const truncated = buildTruncatedActionBundle(1);
    await expectLecError(
      () =>
        doObj.admitBlock(
          {
            height: 1,
            hash: hashOf('b1'),
            prevHash: meta.tip_hash,
            timestamp: NOW,
            target: '1000',
            nonce: '1',
            bundles: [{ bytes: truncated, proofVerified: true }],
          },
          NOW,
        ),
      'E-1103',
      /ACTION_V1_WIRE length.*1529/,
    );
    // Trailer corruption is caught too.
    const badTrailer = corruptTrailer(buildBundle(2, { seed: 5 }));
    await expectLecError(
      () =>
        doObj.admitBlock(
          {
            height: 1,
            hash: hashOf('b1'),
            prevHash: meta.tip_hash,
            timestamp: NOW,
            target: '1000',
            nonce: '1',
            bundles: [{ bytes: badTrailer, proofVerified: true }],
          },
          NOW,
        ),
      'E-1103',
      /bundle_len trailer/,
    );
    // parseBundle/assertBlockShape behave independently of the DO too.
    expect(() => parseBundle(truncated)).toThrow(LecError);
    expect(() => assertBlockShape([{ kind: 2 }, { kind: 8 }])).toThrow(LecError);
    expect(assertBlockShape([])).toBe(0);
    expect(assertBlockShape([{ kind: 8 }])).toBe(8);
  });

  it('rejects bundles without edge proof attestation, wrong circuit version, bad parent, bad timestamp, duplicate nullifier', async () => {
    const { doObj } = await makeTestDo({}, NOW);
    // proofVerified=false ⇒ E-1103
    const c = candidateFor(doObj, [2]);
    c.bundles[0]!.proofVerified = false;
    await expectLecError(() => doObj.admitBlock(c, NOW), 'E-1103', /PROOF_NOT_VERIFIED/);

    // wrong circuit_version (2) ⇒ E-1109 422
    const wrongCircuit = candidateFor(doObj, [2]);
    wrongCircuit.bundles[0]!.bytes = buildBundle(2, { seed: 2, circuitVersion: 2 });
    const e1109 = await expectLecError(() => doObj.admitBlock(wrongCircuit, NOW), 'E-1109');
    expect(e1109.httpStatus).toBe(422);

    // bad parent height / hash ⇒ E-1105
    await expectLecError(() => doObj.admitBlock(candidateFor(doObj, [2], { height: 5 }), NOW), 'E-1105', /BAD_PARENT/);
    await expectLecError(() => doObj.admitBlock(candidateFor(doObj, [2], { prevHash: hashOf('nope') }), NOW), 'E-1105', /BAD_PARENT/);

    // stale timestamp and > now+90 ⇒ E-1110
    await expectLecError(() => doObj.admitBlock(candidateFor(doObj, [2], { timestamp: 0 }), NOW), 'E-1110');
    await expectLecError(() => doObj.admitBlock(candidateFor(doObj, [2], { timestamp: NOW + 91 }), NOW), 'E-1110');
    // target 0 ⇒ E-1110
    await expectLecError(() => doObj.admitBlock(candidateFor(doObj, [2], { target: '0' }), NOW), 'E-1110');

    // duplicate nullifier inside the same block ⇒ E-1104
    const dupBytes = buildBundle(2, { seed: 9 });
    const uniqBytes = buildBundle(2, { seed: 10 });
    const dupCandidate = {
      height: 1,
      hash: hashOf('b1'),
      prevHash: doObj.readMeta().tip_hash,
      timestamp: NOW,
      target: '1000',
      nonce: '1',
      bundles: [
        { bytes: dupBytes, proofVerified: true },
        { bytes: dupBytes, proofVerified: true },
      ],
    };
    await expectLecError(() => doObj.admitBlock(dupCandidate, NOW), 'E-1104');
    // Two distinct [2,2] bundles work.
    const ok = doObj.admitBlock(
      {
        ...dupCandidate,
        bundles: [
          { bytes: uniqBytes, proofVerified: true },
          { bytes: buildBundle(2, { seed: 11 }), proofVerified: true },
        ],
      },
      NOW,
    );
    expect(ok.ok).toBe(true);
    expect(ok.actionWeight).toBe(4);
  });

  it('rejects a block spending a nullifier already spent on chain', async () => {
    const { doObj } = await makeTestDo({}, NOW);
    const first = doObj.admitBlock(candidateFor(doObj, [2]), NOW);
    expect(first.ok).toBe(true);
    const meta = doObj.readMeta();
    const replay = {
      height: 2,
      hash: hashOf('b2'),
      prevHash: meta.tip_hash,
      timestamp: NOW + 60,
      target: '1000',
      nonce: '1',
      bundles: [{ bytes: buildBundle(2, { seed: 11 }), proofVerified: true }], // seed 11 used in block 1 bundle 0
    };
    // Block 1 seed was height*10+0+1 = 11 → duplicate nf on chain.
    await expectLecError(() => doObj.admitBlock(replay, NOW + 60), 'E-1104');
  });
});

describe('B-20 two-phase finality: bootstrap 5/7 → ValidatorSetTransition → live 43/64', () => {
  it('bitmap validation enforces length, range and zero padding bits', () => {
    expect(validateSignerBitmap(bitmap(7, [0, 1, 2, 3, 4]), 7)).toEqual({ count: 5, valid: true });
    expect(validateSignerBitmap('0f', 7)).toEqual({ count: 4, valid: true });
    expect(validateSignerBitmap('1f00', 7).valid).toBe(false); // wrong byte length
    expect(validateSignerBitmap('9f', 7)).toMatchObject({ valid: false, reason: 'BITMAP_PADDING_BIT_SET index 7' });
    expect(validateSignerBitmap('zz', 7).valid).toBe(false);
    // 64-validator bitmap
    expect(validateSignerBitmap('ffffffffff070000', 64)).toEqual({ count: 43, valid: true });
    expect(validateSignerBitmap('ffffffffffffffffff', 64).valid).toBe(false); // 9 bytes
  });

  it('bootstrap quorum is 5/7; live quorum is 43/64 (floor(2n/3)+1 capped at 43)', () => {
    expect(bootstrapQuorumValid({ phase: 'bootstrap_5_7', total_validators: 7, signer_bitmap: bitmap(7, [0, 1, 2, 3, 4]) })).toBe(true);
    expect(bootstrapQuorumValid({ phase: 'bootstrap_5_7', total_validators: 7, signer_bitmap: bitmap(7, [0, 1, 2, 3]) })).toBe(false);
    expect(bootstrapQuorumValid({ phase: 'bft_43_64', total_validators: 7, signer_bitmap: bitmap(7, [0, 1, 2, 3, 4]) })).toBe(false);
    expect(liveQuorumRequired(64)).toBe(43);
    expect(liveQuorumRequired(10)).toBe(7); // floor(20/3)+1
    expect(liveQuorumRequired(0)).toBe(Number.POSITIVE_INFINITY);
    const q43 = bitmap(64, Array.from({ length: 43 }, (_, i) => i));
    const q42 = bitmap(64, Array.from({ length: 42 }, (_, i) => i));
    expect(liveQuorumValid({ phase: 'bft_43_64', total_validators: 64, signer_bitmap: q43 })).toBe(true);
    expect(liveQuorumValid({ phase: 'bft_43_64', total_validators: 64, signer_bitmap: q42 })).toBe(false);
    expect(liveQuorumValid({ phase: 'bootstrap_5_7', total_validators: 64, signer_bitmap: q43 })).toBe(false);
    expect(liveQuorumValid({ phase: 'bft_43_64', total_validators: 64, signer_bitmap: q43 }, 65)).toBe(false);
  });

  it('bootstrap window extends +120 epochs when bonded < 4, otherwise awaits transition', () => {
    const base = { bootstrap_epoch_end: 720, bonded_validators: 0 };
    expect(evaluateBootstrapWindow(base, 700)).toEqual({ endEpoch: 720, extended: false, transitionEligible: false });
    expect(evaluateBootstrapWindow(base, 720)).toEqual({ endEpoch: 840, extended: true, transitionEligible: false });
    expect(evaluateBootstrapWindow({ bootstrap_epoch_end: 720, bonded_validators: 4 }, 720)).toEqual({
      endEpoch: 720,
      extended: false,
      transitionEligible: true,
    });
  });

  function sampleMeta(overrides: Partial<ChainMeta> = {}): ChainMeta {
    return {
      schema_version: 1,
      chain_id: 'lec-cloud-1',
      network_id: 1,
      genesis_hash: hashOf('genesis'),
      tip_height: 0,
      tip_hash: hashOf('genesis'),
      tip_prev_hash: '00'.repeat(32),
      tip_timestamp: 0,
      finalized_height: 0,
      finalized_hash: hashOf('genesis'),
      finalized_epoch: 0,
      epoch: 0,
      note_tree_size: 0,
      note_root: '00'.repeat(32),
      nullifier_tree_size: 0,
      nullifier_root: '00'.repeat(32),
      value_pools_root: '00'.repeat(32),
      turnstile_root: '00'.repeat(32),
      validator_set_root: hashOf('bootstrap-7-set'),
      fee_step: 1,
      marginal_fee_lem: 1,
      blocks_in_interval: 60,
      circuit_version: 3,
      pvk_sha256: hashOf('pvk'),
      cumulative_work: '0',
      qc_phase: 'bootstrap_5_7',
      bootstrap_epoch_end: 720,
      bootstrap_vote_authorized: true,
      bonded_validators: 4,
      validator_transition: null,
      quota_day: '2026-12-30',
      ...overrides,
    };
  }

  function qc(overrides: Partial<QuorumCertificate> = {}): QuorumCertificate {
    return {
      phase: 'bootstrap_5_7',
      epoch: 720,
      height: 43200,
      checkpoint_hash: hashOf('cp-720'),
      validator_set_root: hashOf('bootstrap-7-set'),
      signer_bitmap: bitmap(7, [0, 1, 2, 3, 4]),
      total_validators: 7,
      aggregate_sig: 'aa'.repeat(64),
      ...overrides,
    };
  }

  it('rejects transition before bootstrap window end, with < 4 bonded, or with < 5/7 signatures', () => {
    const newSetRoot = hashOf('live-64-set');
    const transition: ValidatorSetTransition = {
      epoch: 720,
      height: 43200,
      old_set_root: hashOf('bootstrap-7-set'),
      new_set_root: newSetRoot,
      new_validator_count: 64,
      aggregate_sig: 'bb'.repeat(64),
    };
    const meta = sampleMeta();
    // Valid transition: needs the QC to sign the NEW 64-set root.
    const okQc = qc({ validator_set_root: newSetRoot });
    const next = applyValidatorSetTransition(meta, transition, okQc);
    expect(next.qc_phase).toBe('bft_43_64');
    expect(next.bootstrap_vote_authorized).toBe(false);
    expect(next.validator_set_root).toBe(newSetRoot);
    expect(next.validator_transition?.new_validator_count).toBe(64);

    expect(() => applyValidatorSetTransition(meta, { ...transition, epoch: 719 }, okQc)).toThrowError(/before bootstrap window end/);
    expect(() => applyValidatorSetTransition({ ...meta, bonded_validators: 3 }, transition, okQc)).toThrowError(/bonded validators/);
    expect(() =>
      applyValidatorSetTransition(meta, transition, qc({ validator_set_root: newSetRoot, signer_bitmap: bitmap(7, [0, 1, 2, 3]) })),
    ).toThrowError(/5\/7 bootstrap/);
    expect(() => applyValidatorSetTransition(meta, transition, qc({ validator_set_root: hashOf('bootstrap-7-set') }))).toThrowError(
      /new 64-validator set root/,
    );
    expect(() => applyValidatorSetTransition(meta, { ...transition, new_validator_count: 7 }, okQc)).toThrowError(/exactly 64/);
    // Already in live mode: transition is refused.
    expect(() => applyValidatorSetTransition(next, transition, okQc)).toThrowError(/only allowed during bootstrap/);
  });

  it('QC validation keys off the current phase; bootstrap keys are revoked forever in live mode', () => {
    const liveRoot = hashOf('live-64-set');
    const bootMeta = sampleMeta();
    expect(validateQcForMeta(qc(), bootMeta)).toMatchObject({ ok: true, count: 5, required: 5 });
    expect(validateQcForMeta(qc({ signer_bitmap: bitmap(7, [0, 1, 2, 3]) }), bootMeta)).toMatchObject({
      ok: false,
      reason: 'BOOTSTRAP_QUORUM_NOT_MET',
    });
    expect(validateQcForMeta(qc({ validator_set_root: hashOf('other') }), bootMeta).reason).toBe('QC_WRONG_VALIDATOR_SET_ROOT');
    // live meta
    const liveMeta = sampleMeta({ qc_phase: 'bft_43_64', bootstrap_vote_authorized: false, validator_set_root: liveRoot });
    const q43 = bitmap(64, Array.from({ length: 43 }, (_, i) => i));
    const q42 = bitmap(64, Array.from({ length: 42 }, (_, i) => i));
    const liveQc = qc({ phase: 'bft_43_64', total_validators: 64, signer_bitmap: q43, validator_set_root: liveRoot });
    expect(validateQcForMeta(liveQc, liveMeta)).toMatchObject({ ok: true, count: 43, required: 43 });
    expect(validateQcForMeta({ ...liveQc, signer_bitmap: q42 }, liveMeta)).toMatchObject({
      ok: false,
      reason: 'LIVE_QUORUM_NOT_MET',
    });
    // bootstrap 5/7 signature can never finalize in live mode
    expect(validateQcForMeta(qc({ validator_set_root: liveRoot }), liveMeta).reason).toBe('BOOTSTRAP_VOTES_REVOKED');
  });

  it('admitBlock finalizes an epoch boundary with a valid bootstrap 5/7 QC and rejects 4/7', async () => {
    const { doObj } = await makeTestDo({}, NOW);
    // Advance meta to height 59 so the next block is the epoch-1 boundary.
    const meta = doObj.readMeta();
    const tip59 = hashOf('block-59');
    doObj.replaceMeta({
      ...meta,
      tip_height: 59,
      tip_hash: tip59,
      tip_prev_hash: hashOf('block-58'),
      tip_timestamp: NOW - 60,
      epoch: 0,
    });
    const block60 = hashOf('block-60');
    const block60Bytes = buildBundle(2, { seed: 6000 });
    const base = {
      height: 60,
      hash: block60,
      prevHash: tip59,
      timestamp: NOW,
      target: '1000',
      nonce: '1',
      bundles: [{ bytes: block60Bytes, proofVerified: true }],
    };
    const badQc = qc({
      epoch: 1,
      height: 60,
      checkpoint_hash: block60,
      validator_set_root: meta.validator_set_root,
      signer_bitmap: bitmap(7, [0, 1, 2, 3]),
    });
    await expectLecError(() => doObj.admitBlock({ ...base, qc: badQc }, NOW), 'E-1103', /BOOTSTRAP_QUORUM_NOT_MET/);

    const goodQc = qc({
      epoch: 1,
      height: 60,
      checkpoint_hash: block60,
      validator_set_root: meta.validator_set_root,
    });
    const res = doObj.admitBlock({ ...base, qc: goodQc }, NOW);
    expect(res.ok).toBe(true);
    expect(res.finalized).toBe(true);
    expect(res.finalizedEpoch).toBe(1);
    expect(res.qcPhase).toBe('bootstrap_5_7');
    const m2 = doObj.readMeta();
    expect(m2.finalized_height).toBe(60);
    expect(m2.finalized_hash).toBe(block60);
    expect(m2.finalized_epoch).toBe(1);
    expect(doObj.getTip().finality_state).toBe('FINALIZED_QC');
    expect(doObj.getTip().qc_phase).toBe('bootstrap_5_7');
    // epoch_finality row written
    const row = doObj.sql.exec<{ epoch: number }>(`SELECT epoch FROM epoch_finality WHERE epoch = 1`).toArray();
    expect(row).toHaveLength(1);
  });

  it('admitBlock applies a ValidatorSetTransition at epoch 720 and switches to bft_43_64', async () => {
    const { doObj } = await makeTestDo({}, NOW);
    const meta = doObj.readMeta();
    const liveRoot = hashOf('live-64-set');
    const tip = hashOf('block-43199');
    doObj.replaceMeta({
      ...meta,
      tip_height: 43199,
      tip_hash: tip,
      tip_timestamp: NOW - 60,
      epoch: 719,
      bootstrap_epoch_end: 720,
      bonded_validators: 4,
    });
    const blockHash = hashOf('block-43200');
    const transition: ValidatorSetTransition = {
      epoch: 720,
      height: 43200,
      old_set_root: meta.validator_set_root,
      new_set_root: liveRoot,
      new_validator_count: 64,
      aggregate_sig: 'cc'.repeat(64),
    };
    const qcForTransition = qc({
      epoch: 720,
      height: 43200,
      checkpoint_hash: blockHash,
      validator_set_root: liveRoot,
    });
    const res = doObj.admitBlock(
      {
        height: 43200,
        hash: blockHash,
        prevHash: tip,
        timestamp: NOW,
        target: '1000',
        nonce: '1',
        bundles: [{ bytes: buildBundle(2, { seed: 43200 }), proofVerified: true }],
        qc: qcForTransition,
        transition,
      },
      NOW,
    );
    expect(res.ok).toBe(true);
    expect(res.qcPhase).toBe('bft_43_64');
    const m2 = doObj.readMeta();
    expect(m2.qc_phase).toBe('bft_43_64');
    expect(m2.bootstrap_vote_authorized).toBe(false);
    expect(m2.validator_set_root).toBe(liveRoot);
    expect(m2.validator_transition?.new_set_root).toBe(liveRoot);
    expect(doObj.getTip().qc_phase).toBe('bft_43_64');
  });
});

describe('Phase 6 — syncBranch giant-branch / bundle-budget DoS caps', () => {
  it('rejects a branch over MAX_SYNC_BRANCH_BLOCKS with E-1106 before parsing any header', async () => {
    const { doObj } = await makeTestDo({}, NOW);
    const { MAX_SYNC_BRANCH_BLOCKS } = await import('../src/chain-do');
    const huge = new Array(MAX_SYNC_BRANCH_BLOCKS + 1).fill(null).map(() => ({ header_hex: '', bundles: [] }));
    await expectLecError(() => doObj.syncBranch(huge, NOW), 'E-1106', /branch too large/);
    expect(doObj.getTip().height).toBe(0);
    expect(doObj.getTip().hash).toBe(doObj.readMeta().genesis_hash);
  });

  it('rejects a branch block with more bundles than MAX_BUNDLES_PER_BLOCK before PoW/bundle parse', async () => {
    const { doObj } = await makeTestDo({}, NOW);
    const bad = [
      {
        header_hex: '',
        bundles: [
          { bytes_hex: '00' },
          { bytes_hex: '00' },
          { bytes_hex: '00' },
        ],
      },
    ];
    await expectLecError(() => doObj.syncBranch(bad, NOW), 'E-1112', /bundles > 2/);
    expect(doObj.getTip().height).toBe(0);
  });

  it('rejects a branch whose total bundle bytes exceed the 16 MiB per-call budget', async () => {
    const { doObj } = await makeTestDo({}, NOW);
    // One block carrying 2 bundles whose hex exceeds the 16 MiB byte budget (32 MiB hex).
    const half = 'a'.repeat(16 * 1024 * 1024 + 2);
    const bad = [
      {
        header_hex: '',
        bundles: [{ bytes_hex: half }, { bytes_hex: half }],
      },
    ];
    await expectLecError(() => doObj.syncBranch(bad, NOW), 'E-1106', /total branch bundle bytes/);
    expect(doObj.getTip().height).toBe(0);
  });
});
