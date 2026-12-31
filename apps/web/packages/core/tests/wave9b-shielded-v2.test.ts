/**
 * Phase 9B Wave 2C — Shared core `shielded-v2` codec + `stealth-address` tests.
 *
 * Cross-checks the web `packages/core/src/shielded-v2.ts` codec + `ext_data_hash`
 * BIT-FOR-BIT against `apps/cloud/src/shielded-v2.ts` (Wave 2B reference) and the
 * blueprint golden vectors (§3.10 / §4.10), and locks:
 *   - LECS2 strict wire parse/encode (K=2 484 B, K=8 1,252 B) + rejection matrix;
 *   - policy mirror (`Σ vb`, fee 0, exit/z→z recipient rules, ext recompute);
 *   - LECW2 2,667 B witness encode/parse;
 *   - `zu21…` static / `zuot1…` one-time address codec + diversification vectors;
 *   - local one-time address book (generate / markUsed / reuse / sanitize);
 *   - vault-body persistence (`otAddresses`, `otNextIndex`, `note_version`);
 *   - `IndexerClient.submitShieldedV2` media split (`lecunshield2` vs `lecs2`).
 */
import { describe, expect, it } from 'vitest';
import {
  ACTION_KIND_SHIELDED_TRANSFER,
  ACTION_KIND_UNSHIELD,
  EXT_DATA_DOMAIN,
  LECW2_ACTION_BYTES,
  LECW2_HEADER_BYTES,
  LECW2_K2_BYTES,
  LECS2_MEDIA_TYPE,
  LECUNSHIELD2_MEDIA_TYPE,
  SHIELDED_V2_DOMAIN_ID,
  SHIELDED_V2_K2_BYTES,
  SHIELDED_V2_K8_BYTES,
  SHIELDED_V2_MAGIC,
  buildRecipientPkh32,
  checkShieldedV2PolicyV2,
  computeExtDataHashV2,
  computeShieldedV2Txid,
  encodeLecw2K2,
  encodeShieldedBundleV2,
  extDataHashHexV2,
  extDataHashPreimageV2,
  parseLecw2K2,
  parseShieldedBundleV2,
  type Lecw2ActionInput,
} from '../src/shielded-v2';
import {
  ONETIME_SHIELDED_HRP,
  STATIC_SHIELDED_HRP,
  activeOneTimeAddress,
  allKnownOneTimeOwnerPks,
  createOneTimeAddressRecord,
  decodeShieldedAddress,
  diversifiedPkHex,
  diversifierToFrHex,
  encodeOneTimeShieldedAddress,
  encodeStaticShieldedAddress,
  findOneTimeAddressByOwnerPk,
  generateDiversifierHex,
  generateOneTimeAddress,
  isDiversifierHex,
  markOneTimeAddressUsed,
  retireOneTimeAddress,
  sanitizeOneTimeAddressBook,
  staticOwnerPkHexFromNk,
} from '../src/stealth-address';
import {
  encodeWalletVaultBodyHex,
  parseWalletVaultBodyHex,
  type ShieldedNoteRecord,
  type WalletVaultBody,
} from '../src/vault-store';
import { IndexerClient } from '../src/api';
import { bech32mEncode } from '../src/address';
import * as cloudV2 from '../../../../cloud/src/shielded-v2';

// ───────────────────────────── helpers ─────────────────────────────

function frLeHex(v: bigint): string {
  let x = v;
  const out = new Uint8Array(32);
  for (let i = 0; i < 32; i++) {
    out[i] = Number(x & 0xffn);
    x >>= 8n;
  }
  let s = '';
  for (const b of out) s += b.toString(16).padStart(2, '0');
  return s;
}

function le32(v: bigint): Uint8Array {
  const out = new Uint8Array(32);
  let x = v;
  for (let i = 0; i < 32; i++) {
    out[i] = Number(x & 0xffn);
    x >>= 8n;
  }
  return out;
}

function hexToBytes(h: string): Uint8Array {
  const out = new Uint8Array(h.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(h.slice(i * 2, i * 2 + 2), 16);
  return out;
}

function bytesToHex(b: Uint8Array): string {
  let s = '';
  for (const x of b) s += x.toString(16).padStart(2, '0');
  return s;
}

/** Blueprint §3.10 exit vector: account_id = 1c6ec113…afc2, 7 LEC, fee 0, deadline 0. */
const EXIT_ACCOUNT_ID = hexToBytes('1c6ec113335b3bf68f8bafab38fdfeed384aafc2');
const EXIT_PKH32 = buildRecipientPkh32(EXIT_ACCOUNT_ID);
const ZERO32 = new Uint8Array(32);

function unshieldBundle(opts: {
  kind?: 2 | 8;
  unshield?: bigint;
  deadline?: bigint;
  recipientPkh32?: Uint8Array;
  fee?: bigint;
  action0Nf?: bigint;
  action0CmOut?: bigint;
  vb0?: bigint;
  extOverride?: bigint;
} = {}): Uint8Array {
  const kind = opts.kind ?? 2;
  const amount = opts.unshield ?? 700_000_000n;
  const deadline = opts.deadline ?? 0n;
  const pkh = opts.recipientPkh32 ?? EXIT_PKH32;
  const fee = opts.fee ?? 0n;
  const ext = opts.extOverride ?? computeExtDataHashV2({
    actionKind: amount > 0n ? ACTION_KIND_UNSHIELD : ACTION_KIND_SHIELDED_TRANSFER,
    recipientPkh32: pkh,
    unshieldAmountLem: amount,
    feeLem: fee,
    deadlineHeight: deadline,
  });
  const actions = Array.from({ length: kind }, (_, i) => ({
    anchor: le32(0x1111n + BigInt(i)),
    nf: i === 0 ? le32(opts.action0Nf ?? 0x77n) : new Uint8Array(32),
    cmOut: le32(opts.action0CmOut ?? 0x22n),
    valueBalance: i === 0 ? le32(opts.vb0 ?? amount) : new Uint8Array(32),
  }));
  return encodeShieldedBundleV2({
    kind,
    feeLem: fee,
    proof: new Uint8Array(128).fill(0x42),
    actions,
    extDataHash: ext,
    recipientPkh32: pkh,
    unshieldAmountLem: amount,
    deadlineHeight: deadline,
  });
}

function zToZBundle(): Uint8Array {
  return unshieldBundle({ unshield: 0n, recipientPkh32: new Uint8Array(32), vb0: 0n });
}

// ───────────────────────────── ext_data_hash ─────────────────────────────

describe('Phase 9B Wave 2C — canonical ext_data_hash (Jack #755) golden vectors + cloud parity', () => {
  it('matches the exit golden vector (blueprint §3.10) exactly (digest → 253-bit mask, LE hex)', () => {
    const args = {
      actionKind: ACTION_KIND_UNSHIELD,
      recipientPkh32: EXIT_PKH32,
      unshieldAmountLem: 700_000_000n,
      feeLem: 0n,
      deadlineHeight: 0n,
    };
    const pre = extDataHashPreimageV2(args);
    expect(pre.length).toBe(74);
    expect(new TextDecoder().decode(pre.subarray(0, 15))).toBe(EXT_DATA_DOMAIN);
    expect(EXT_DATA_DOMAIN).toBe('LEC_EXT_DATA_V2');
    // 15 B domain ‖ 01 ‖ 54 ‖ 01 ‖ pkh32 ‖ 0027b92900000000 ‖ 0 ‖ 0
    expect(bytesToHex(pre.subarray(0, 18))).toBe('4c45435f4558545f444154415f5632015401');
    expect(bytesToHex(pre.subarray(18, 50))).toBe('1c6ec113335b3bf68f8bafab38fdfeed384aafc2' + '00'.repeat(12));
    expect(bytesToHex(pre.subarray(50, 58))).toBe('0027b92900000000');
    const h = computeExtDataHashV2(args);
    expect(h.toString()).toBe('10698208235806283403096485264153908351399152938850563116054127181716205317456');
    expect(extDataHashHexV2(args)).toBe('50adefea2835c6c4e75f0b637067a5728bb660ff8e274057550f58e5a5f8a617');
    // Always < 2^253 < q.
    expect(h).toBeLessThan(1n << 253n);
  });

  it('matches the z→z null-exit + deadline-1234 golden vectors', () => {
    const nullExit = computeExtDataHashV2({
      actionKind: ACTION_KIND_SHIELDED_TRANSFER,
      recipientPkh32: new Uint8Array(32),
      unshieldAmountLem: 0n,
      feeLem: 0n,
      deadlineHeight: 0n,
    });
    expect(nullExit.toString()).toBe('14349823060249308962961739134485134919735617366864767554444537780280228609019');
    expect(frLeHex(nullExit)).toBe('fb7becc01088aa7bf7c24dc8b126511bf7b0993fd6d80e273975439047b6b91f');

    const withDeadline = computeExtDataHashV2({
      actionKind: ACTION_KIND_UNSHIELD,
      recipientPkh32: EXIT_PKH32,
      unshieldAmountLem: 700_000_000n,
      feeLem: 0n,
      deadlineHeight: 1234n,
    });
    expect(withDeadline.toString()).toBe('3598158410358287163209714153015452103912023337794106561405193678583433043600');
    expect(frLeHex(withDeadline)).toBe('909ef4658a4bd58d9de74082d78f4425f2ed6b422a72d49b08528811497cf407');
  });

  it('cross-checks BIT-FOR-BIT against apps/cloud/src/shielded-v2.ts over a matrix of fields', () => {
    const cases = [
      { kind: 1, pkh: EXIT_PKH32, amount: 700_000_000n, fee: 0n, deadline: 0n },
      { kind: 0, pkh: new Uint8Array(32), amount: 0n, fee: 0n, deadline: 0n },
      { kind: 1, pkh: EXIT_PKH32, amount: 1n, fee: 0n, deadline: 1234n },
      { kind: 1, pkh: EXIT_PKH32, amount: 21_000_000n * 100_000_000n, fee: 0n, deadline: 999_999n },
      { kind: 1, pkh: buildRecipientPkh32(new Uint8Array(20).fill(0xab)), amount: 123_456_789n, fee: 42n, deadline: 5n },
    ];
    for (const c of cases) {
      const ours = computeExtDataHashV2({
        actionKind: c.kind,
        recipientPkh32: c.pkh,
        unshieldAmountLem: c.amount,
        feeLem: c.fee,
        deadlineHeight: c.deadline,
      });
      const cloud = cloudV2.computeExtDataHashV2({
        actionKind: c.kind,
        recipientPkh32: c.pkh,
        unshieldAmountLem: c.amount,
        feeLem: c.fee,
        deadlineHeight: c.deadline,
      });
      expect(ours).toBe(cloud);
      expect(extDataHashPreimageV2({
        actionKind: c.kind,
        recipientPkh32: c.pkh,
        unshieldAmountLem: c.amount,
        feeLem: c.fee,
        deadlineHeight: c.deadline,
      })).toEqual(cloudV2.extDataHashPreimageV2({
        actionKind: c.kind,
        recipientPkh32: c.pkh,
        unshieldAmountLem: c.amount,
        feeLem: c.fee,
        deadlineHeight: c.deadline,
      }));
    }
  });
});

// ───────────────────────────── LECS2 wire codec ─────────────────────────────

describe('Phase 9B Wave 2C — LECS2 wire codec (484 B / 1,252 B) × cloud parity', () => {
  it('locks the K=2 / K=8 sizes and the exact 228 + 128·K layout', () => {
    expect(SHIELDED_V2_MAGIC).toBe('LECS2');
    expect(SHIELDED_V2_DOMAIN_ID).toBe(5_505_026);
    expect(SHIELDED_V2_K2_BYTES).toBe(484);
    expect(SHIELDED_V2_K8_BYTES).toBe(1252);
    const k2 = unshieldBundle({ kind: 2 });
    const k8 = unshieldBundle({ kind: 8 });
    expect(k2.length).toBe(484);
    expect(k8.length).toBe(1252);
    expect(new TextDecoder().decode(k2.subarray(0, 5))).toBe('LECS2');
    expect(k2[5]).toBe(1); // wire_version
    expect(k2[6]).toBe(2); // kind
    expect(k2[7]).toBe(0); // flags
    expect(new DataView(k2.buffer).getUint32(k2.length - 4, true)).toBe(484);
  });

  it('encodes BYTE-FOR-BYTE identically to apps/cloud/src/shielded-v2.ts and parses both ways', () => {
    const ours = unshieldBundle({ kind: 2, deadline: 1234n });
    const cloud = cloudV2.encodeShieldedBundleV2({
      kind: 2,
      feeLem: 0n,
      proof: new Uint8Array(128).fill(0x42),
      actions: [
        { anchor: le32(0x1111n), nf: le32(0x77n), cmOut: le32(0x22n), valueBalance: le32(700_000_000n) },
        { anchor: le32(0x1112n), nf: new Uint8Array(32), cmOut: le32(0x22n), valueBalance: new Uint8Array(32) },
      ],
      extDataHash: computeExtDataHashV2({
        actionKind: 1,
        recipientPkh32: EXIT_PKH32,
        unshieldAmountLem: 700_000_000n,
        feeLem: 0n,
        deadlineHeight: 1234n,
      }),
      recipientPkh32: EXIT_PKH32,
      unshieldAmountLem: 700_000_000n,
      deadlineHeight: 1234n,
    });
    expect(Array.from(ours)).toEqual(Array.from(cloud));
    expect(bytesToHex(computeShieldedV2Txid(ours))).toBe(bytesToHex(cloudV2.computeShieldedV2Txid(cloud)));
    // cloud → our parser
    const parsed = parseShieldedBundleV2(cloud);
    expect(parsed.ok).toBe(true);
    if (!parsed.ok) return;
    expect(parsed.meta.kind).toBe(2);
    expect(parsed.meta.unshieldAmountLem).toBe(700_000_000n);
    expect(parsed.meta.deadlineHeight).toBe(1234n);
    expect(parsed.meta.actionKind).toBe(ACTION_KIND_UNSHIELD);
    expect(parsed.meta.recipientPkh32Hex).toBe(bytesToHex(EXIT_PKH32));
    expect(parsed.meta.extDataHashFr).toBe(computeExtDataHashV2({
      actionKind: 1,
      recipientPkh32: EXIT_PKH32,
      unshieldAmountLem: 700_000_000n,
      feeLem: 0n,
      deadlineHeight: 1234n,
    }));
    expect(parsed.meta.publicInputs.length).toBe(10 * 32);
    expect(bytesToHex(parsed.meta.publicInputs.subarray(0, 32))).toBe('02005400' + '00'.repeat(28));
    expect(parsed.meta.spendNullifiersHex).toEqual([frLeHex(0x77n)]);
    // our parser's view == cloud parser + policy for K=2 & K=8
    for (const b of [ours, unshieldBundle({ kind: 8 })]) {
      const p = parseShieldedBundleV2(b);
      expect(p.ok).toBe(true);
      if (!p.ok) return;
      const c = cloudV2.parseShieldedBundleV2(b);
      expect(p.meta.kind).toBe(c.kind);
      expect(p.meta.extDataHashFr).toBe(c.extDataHashFr);
      expect(p.meta.publicInputs.length).toBe(c.publicInputs.length);
      const policy = checkShieldedV2PolicyV2(p.meta);
      expect(policy.ok).toBe(true);
      expect(cloudV2.checkShieldedV2Policy(c).ok).toBe(true);
    }
  });

  it('rejects truncated / oversize / bad magic / bad version / flags / kind / trailer (E-1103/E-1106/E-1109)', () => {
    const good = unshieldBundle();
    const trunc = parseShieldedBundleV2(good.slice(0, 483));
    expect(trunc.ok).toBe(false);
    if (!trunc.ok) expect(trunc.code).toBe('E-1103');

    const oversize = new Uint8Array(1253);
    const o = parseShieldedBundleV2(oversize);
    expect(o.ok).toBe(false);
    if (!o.ok) expect(o.code).toBe('E-1106');

    const badMagic = good.slice();
    badMagic[0] = 'X'.charCodeAt(0);
    expect(parseShieldedBundleV2(badMagic).ok).toBe(false);

    const badVer = good.slice();
    badVer[5] = 2;
    const v = parseShieldedBundleV2(badVer);
    expect(v.ok).toBe(false);
    if (!v.ok) expect(v.code).toBe('E-1109');

    const badKind = good.slice();
    badKind[6] = 3;
    expect(parseShieldedBundleV2(badKind).ok).toBe(false);

    const badFlags = good.slice();
    badFlags[7] = 1;
    expect(parseShieldedBundleV2(badFlags).ok).toBe(false);

    const badTrailer = good.slice();
    badTrailer[badTrailer.length - 4] = 0; // LSB of total_len
    expect(parseShieldedBundleV2(badTrailer).ok).toBe(false);

    // length mismatch for kind (say 484 with kind 8) → E-1103
    const kind8len = good.slice();
    kind8len[6] = 8;
    // trailer still says 484 so either check fails → not ok
    expect(parseShieldedBundleV2(kind8len).ok).toBe(false);
  });

  it('rejects non-canonical Fr fields (q) and non-canonical ext_data_hash (≥ 2^253)', () => {
    const good = unshieldBundle();
    const Q = 21888242871839275222246405745257275088548364400416034343698204186575808495617n;
    const badField = good.slice();
    badField.set(le32(Q), 16 + 128); // action[0].anchor = q (non-canonical)
    const r1 = parseShieldedBundleV2(badField);
    expect(r1.ok).toBe(false);
    if (!r1.ok) expect(r1.message).toContain('canonical');

    const badExt = good.slice();
    const extOff = 16 + 128 + 2 * 128;
    badExt[extOff + 31] = 0x80; // top bits set (≥ 2^253)
    const r2 = parseShieldedBundleV2(badExt);
    expect(r2.ok).toBe(false);
    if (!r2.ok) expect(r2.message).toContain('2^253');
  });
});

// ───────────────────────────── policy mirror ─────────────────────────────

describe('Phase 9B Wave 2C — client-side v2 policy mirror', () => {
  it('accepts a canonical exit bundle and computes payout = amount − fee (fee 0)', () => {
    const p = parseShieldedBundleV2(unshieldBundle());
    expect(p.ok).toBe(true);
    if (!p.ok) return;
    const policy = checkShieldedV2PolicyV2(p.meta);
    expect(policy.ok).toBe(true);
    if (policy.ok) {
      expect(policy.actionKind).toBe(ACTION_KIND_UNSHIELD);
      expect(policy.payoutLem).toBe(700_000_000n);
    }
  });

  it('rejects value-balance mismatch, ext mismatch, non-zero fee, bad recipient and non-canonical z→z', () => {
    // Σ vb (vb0=1) != unshield amount 700,000,000 → VALUE_BALANCE
    const vb = parseShieldedBundleV2(unshieldBundle({ vb0: 1n }));
    expect(vb.ok).toBe(true);
    if (vb.ok) {
      const r = checkShieldedV2PolicyV2(vb.meta);
      expect(r.ok).toBe(false);
      if (!r.ok) expect(r.code).toBe('VALUE_BALANCE');
    }
    // ext_data_hash tampered → EXT_DATA_MISMATCH
    const extTamper = unshieldBundle({ extOverride: 0x1234n });
    const p2 = parseShieldedBundleV2(extTamper);
    expect(p2.ok).toBe(true);
    if (p2.ok) {
      const r = checkShieldedV2PolicyV2(p2.meta);
      expect(r.ok).toBe(false);
      if (!r.ok) expect(r.code).toBe('EXT_DATA_MISMATCH');
    }
    // fee != 0 → FEE_NONZERO (ext computed with fee for wire validity)
    const fee = parseShieldedBundleV2(unshieldBundle({ fee: 5n }));
    expect(fee.ok).toBe(true);
    if (fee.ok) {
      const r = checkShieldedV2PolicyV2(fee.meta);
      expect(r.ok).toBe(false);
      if (!r.ok) expect(r.code).toBe('FEE_NONZERO');
    }
    // exit recipient with zero account → RECIPIENT_INVALID (ext computed with the zero pkh)
    const zeroPkh = parseShieldedBundleV2(unshieldBundle({ recipientPkh32: new Uint8Array(32) }));
    expect(zeroPkh.ok).toBe(true);
    if (zeroPkh.ok) {
      const r = checkShieldedV2PolicyV2(zeroPkh.meta);
      expect(r.ok).toBe(false);
      if (!r.ok) expect(r.code).toBe('RECIPIENT_INVALID');
    }
    // z→z with a deadline != 0 → RECIPIENT_INVALID
    const zzDeadline = unshieldBundle({ unshield: 0n, recipientPkh32: ZERO32, vb0: 0n, deadline: 9n });
    const pz = parseShieldedBundleV2(zzDeadline);
    expect(pz.ok).toBe(true);
    if (pz.ok) {
      const r = checkShieldedV2PolicyV2(pz.meta);
      expect(r.ok).toBe(false);
      if (!r.ok) expect(r.code).toBe('RECIPIENT_INVALID');
    }
    // canonical z→z passes
    const zz = parseShieldedBundleV2(zToZBundle());
    expect(zz.ok).toBe(true);
    if (zz.ok) {
      const r = checkShieldedV2PolicyV2(zz.meta);
      expect(r.ok).toBe(true);
      if (r.ok) expect(r.actionKind).toBe(ACTION_KIND_SHIELDED_TRANSFER);
    }
  });
});

// ───────────────────────────── LECW2 witness ─────────────────────────────

const NK = 7n;
const D_HEX = '0102030405060708090a0b';
const PK_D_HEX = '12220cd312173ed973ffa6a5dcd4d70e347eac6e0594f670422bb6f1e7cc8526';
const STATIC_OWNER_HEX = '94771768cd5542ab6bf691c59b0ad87293cbec2444863c9bc1932b9a9bf58f18';

function path32(fill = 0x00n): string[] {
  return Array.from({ length: 32 }, (_, i) => frLeHex(fill + BigInt(i)));
}

function dummyAction(overrides: Partial<Lecw2ActionInput> = {}): Lecw2ActionInput {
  return {
    isDummy: true,
    isStatic: false,
    anchorHex: frLeHex(0xaa01n),
    valueIn: 0n,
    valueOut: 0n,
    rcmInHex: frLeHex(0n),
    ownerPkInHex: frLeHex(0n),
    nkHex: frLeHex(0n),
    rhoHex: frLeHex(0n),
    merklePathHex: path32(0n),
    merkleIndex: 0,
    rcmOutHex: frLeHex(0x33n),
    ownerPkOutHex: STATIC_OWNER_HEX,
    dHex: frLeHex(0n),
    ...overrides,
  };
}

function unshieldWitness(): Uint8Array {
  return encodeLecw2K2({
    feeLem: 0n,
    unshieldAmountLem: 700_000_000n,
    deadlineHeight: 1234n,
    recipientPkh32: EXIT_PKH32,
    actions: [
      {
        isDummy: false,
        isStatic: false,
        anchorHex: frLeHex(0xbb01n),
        valueIn: 1_000_000_000n,
        valueOut: 300_000_000n,
        rcmInHex: frLeHex(0x44n),
        ownerPkInHex: PK_D_HEX,
        nkHex: frLeHex(NK),
        rhoHex: frLeHex(0x55n),
        merklePathHex: path32(0x10n),
        merkleIndex: 3,
        rcmOutHex: frLeHex(0x66n),
        ownerPkOutHex: STATIC_OWNER_HEX,
        dHex: diversifierToFrHex(D_HEX),
      },
      dummyAction(),
    ],
  });
}

describe('Phase 9B Wave 2C — LECW2 v2 witness codec (2,667 B)', () => {
  it('locks the layout (65 B header + 2 × 1,301 B actions) and round-trips encode → parse', () => {
    expect(LECW2_HEADER_BYTES).toBe(65);
    expect(LECW2_ACTION_BYTES).toBe(1301);
    expect(LECW2_K2_BYTES).toBe(2667);
    const w = unshieldWitness();
    expect(w.length).toBe(2667);
    expect(new TextDecoder().decode(w.subarray(0, 5))).toBe('LECW2');
    expect(w[5]).toBe(1);
    expect(w[6]).toBe(2);
    expect(w[7]).toBe(0);
    expect(w[8]).toBe(0);
    const dv = new DataView(w.buffer);
    expect(dv.getBigUint64(9, true)).toBe(0n); // fee
    expect(dv.getBigUint64(17, true)).toBe(700_000_000n); // unshield_amount
    expect(dv.getBigUint64(25, true)).toBe(1234n); // deadline
    // action[0] flags: real spend, diversified (is_static = 0)
    expect(w[65]).toBe(0);
    // action[1] flags: dummy
    expect(w[65 + 1301]).toBe(1);
    const parsed = parseLecw2K2(w);
    expect(parsed.ok).toBe(true);
    if (!parsed.ok) return;
    expect(parsed.meta.feeLem).toBe(0n);
    expect(parsed.meta.unshieldAmountLem).toBe(700_000_000n);
    expect(parsed.meta.deadlineHeight).toBe(1234n);
    expect(parsed.meta.recipientPkh32Hex).toBe(bytesToHex(EXIT_PKH32));
    expect(parsed.meta.actionKind).toBe(ACTION_KIND_UNSHIELD);
    expect(parsed.meta.actions[0]!.isDummy).toBe(false);
    expect(parsed.meta.actions[0]!.isStatic).toBe(false);
    expect(parsed.meta.actions[0]!.valueIn).toBe(1_000_000_000n);
    expect(parsed.meta.actions[0]!.valueOut).toBe(300_000_000n);
    expect(parsed.meta.actions[0]!.dHex).toBe(diversifierToFrHex(D_HEX));
    expect(parsed.meta.actions[0]!.ownerPkInHex).toBe(PK_D_HEX);
    expect(parsed.meta.actions[1]!.isDummy).toBe(true);
  });

  it('marks is_static spends with flag bit 1 and d = 0; rejects bad length/magic/fee/balance/recipient', () => {
    const staticW = encodeLecw2K2({
      feeLem: 0n,
      unshieldAmountLem: 0n,
      deadlineHeight: 0n,
      recipientPkh32: new Uint8Array(32),
      actions: [
        dummyAction({
          isDummy: false,
          isStatic: true,
          valueIn: 1_000_000_000n,
          valueOut: 1_000_000_000n,
          rcmInHex: frLeHex(0x44n),
          ownerPkInHex: STATIC_OWNER_HEX,
          nkHex: frLeHex(NK),
          rhoHex: frLeHex(0x55n),
          merklePathHex: path32(0x10n),
          merkleIndex: 0,
          dHex: frLeHex(0n),
        }),
        dummyAction({ valueOut: 0n }),
      ],
    });
    expect(staticW[65]).toBe(2); // is_static bit
    expect(staticW[65 + 1301]).toBe(1);

    expect(parseLecw2K2(staticW.slice(0, 2666)).ok).toBe(false);
    const badMagic = staticW.slice();
    badMagic[0] = 0;
    expect(parseLecw2K2(badMagic).ok).toBe(false);

    // fee != 0 → not ok
    const feeW = staticW.slice();
    feeW[9] = 1;
    expect(parseLecw2K2(feeW).ok).toBe(false);

    // Σ(value_in − value_out) != unshield_amount → VALUE_BALANCE
    const balW = staticW.slice();
    const dvb = new DataView(balW.buffer);
    dvb.setBigUint64(65 + 1 + 32, 1n, true); // action[0].value_in = 1 (≠ value_out 1,000,000,000)
    const r = parseLecw2K2(balW);
    expect(r.ok).toBe(false);
    if (!r.ok) expect(r.message).toContain('VALUE_BALANCE');

    // exit with zero recipient_pkh → rejected
    const badPkh = staticW.slice();
    badPkh[17] = 5;
    const rp = parseLecw2K2(badPkh);
    expect(rp.ok).toBe(false);
  });
});

// ───────────────────────────── stealth address ─────────────────────────────

describe('Phase 9B Wave 2C — One-Time Diversified / Stealth Address (zuot1…) + static zu21… codec', () => {
  it('matches the blueprint §4.10 dilution/derivation golden vectors (diversify + static owner_pk)', () => {
    expect(diversifierToFrHex(D_HEX)).toBe(frLeHex(13345574279723976512176641n));
    expect(diversifiedPkHex(frLeHex(NK), D_HEX)).toBe(PK_D_HEX);
    expect(staticOwnerPkHexFromNk(frLeHex(NK))).toBe(STATIC_OWNER_HEX);
    // Diversified pk differs from static owner_pk (ladder separation).
    expect(PK_D_HEX).not.toBe(STATIC_OWNER_HEX);
  });

  it('encodes/decodes static zu21… (35 B payload) and one-time zuot1… (46 B payload) round-trip', () => {
    const zu2 = encodeStaticShieldedAddress({ ownerPkHex: STATIC_OWNER_HEX, networkId: 0x54 });
    expect(zu2.startsWith('zu21')).toBe(true);
    expect(zu2.startsWith(STATIC_SHIELDED_HRP + '1')).toBe(true);
    const dec2 = decodeShieldedAddress(zu2, 0x54);
    expect(dec2.ok).toBe(true);
    if (dec2.ok && dec2.kind === 'static') {
      expect(dec2.ownerPkHex).toBe(STATIC_OWNER_HEX);
      expect(dec2.kind).toBe('static');
    }

    const zuot = encodeOneTimeShieldedAddress({ dHex: D_HEX, pkDHex: PK_D_HEX, networkId: 0x54 });
    expect(zuot.startsWith('zuot1')).toBe(true);
    expect(zuot.startsWith(ONETIME_SHIELDED_HRP + '1')).toBe(true);
    const dec = decodeShieldedAddress(zuot, 0x54);
    expect(dec.ok).toBe(true);
    if (dec.ok && dec.kind === 'one_time') {
      expect(dec.kind).toBe('one_time');
      expect(dec.dHex).toBe(D_HEX);
      expect(dec.pkDHex).toBe(PK_D_HEX);
      expect(dec.ownerPkHex).toBe(PK_D_HEX);
    }
  });

  it('rejects bad checksum / uppercase / wrong network / wrong version / key-type / lengths / zero keys / zero d', () => {
    const zuot = encodeOneTimeShieldedAddress({ dHex: D_HEX, pkDHex: PK_D_HEX, networkId: 0x54 });
    const badChecksum = zuot.slice(0, -1) + (zuot.endsWith('q') ? 'p' : 'q');
    expect(decodeShieldedAddress(badChecksum, 0x54)).toMatchObject({ ok: false, reason: 'checksum' });
    expect(decodeShieldedAddress(zuot.toUpperCase(), 0x54)).toMatchObject({ ok: false, reason: 'uppercase' });
    expect(decodeShieldedAddress(zuot, 0x4c)).toMatchObject({ ok: false, reason: 'wrong-network' });
    expect(decodeShieldedAddress('', 0x54)).toMatchObject({ ok: false, reason: 'empty' });
    expect(decodeShieldedAddress('zut1abcdef', 0x54)).toMatchObject({ ok: false, reason: 'not-shielded-v2' });

    // Craft payload-level faults directly via bech32m.
    const badVersion = bech32mEncode('zuot', Uint8Array.from([0x01, 0x54, 0x02, ...hexToBytes(D_HEX), ...hexToBytes(PK_D_HEX)]));
    expect(decodeShieldedAddress(badVersion, 0x54)).toMatchObject({ ok: false, reason: 'version' });
    const badKeyType = bech32mEncode('zuot', Uint8Array.from([0x02, 0x54, 0x01, ...hexToBytes(D_HEX), ...hexToBytes(PK_D_HEX)]));
    expect(decodeShieldedAddress(badKeyType, 0x54)).toMatchObject({ ok: false, reason: 'key-type' });
    const shortPayload = bech32mEncode('zuot', Uint8Array.from([0x02, 0x54, 0x02, ...hexToBytes(D_HEX)]));
    expect(decodeShieldedAddress(shortPayload, 0x54)).toMatchObject({ ok: false, reason: 'length' });
    const zeroD = bech32mEncode('zuot', Uint8Array.from([0x02, 0x54, 0x02, ...new Uint8Array(11), ...hexToBytes(PK_D_HEX)]));
    expect(decodeShieldedAddress(zeroD, 0x54)).toMatchObject({ ok: false, reason: 'diversifier' });
    const zeroPk = bech32mEncode('zu2', Uint8Array.from([0x02, 0x54, 0x01, ...new Uint8Array(32)]));
    expect(decodeShieldedAddress(zeroPk, 0x54)).toMatchObject({ ok: false, reason: 'key-invalid' });
  });

  it('generates a CSPRNG 11-byte non-zero diversifier and rejects all-zero random sources', () => {
    const d = generateDiversifierHex();
    expect(isDiversifierHex(d)).toBe(true);
    expect(d.length).toBe(22);
    expect(d).not.toBe('00'.repeat(11));
    // Deterministic seam: first all-zero draw is skipped, next accepted.
    let calls = 0;
    const d2 = generateDiversifierHex(() => {
      calls += 1;
      return calls === 1 ? new Uint8Array(11) : Uint8Array.from([1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11]);
    });
    expect(calls).toBe(2);
    expect(d2).toBe('0102030405060708090a0b');
  });
});

describe('Phase 9B Wave 2C — local one-time address book (generate / used / reuse / rotate)', () => {
  const NK_HEX = frLeHex(NK);

  it('generateOneTimeAddress appends fresh records with incrementing diversifier_index and unique d', () => {
    let seq = 0;
    const rb = () => {
      seq += 1;
      return Uint8Array.from([seq, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11]);
    };
    const g1 = generateOneTimeAddress({ nkHex: NK_HEX, networkId: 0x54, otAddresses: [], nowSec: 100, randomBytes: rb });
    expect(g1.record.status).toBe('fresh');
    expect(g1.record.index).toBe(0);
    expect(g1.otNextIndex).toBe(1);
    expect(g1.address.startsWith('zuot1')).toBe(true);
    expect(g1.record.owner_pk_hex).toBe(diversifiedPkHex(NK_HEX, g1.record.d_hex));

    const g2 = generateOneTimeAddress({
      nkHex: NK_HEX,
      networkId: 0x54,
      otAddresses: g1.otAddresses,
      otNextIndex: g1.otNextIndex,
      nowSec: 101,
      randomBytes: rb,
    });
    expect(g2.record.index).toBe(1);
    expect(g2.otNextIndex).toBe(2);
    expect(g2.record.d_hex).not.toBe(g1.record.d_hex);
    expect(g2.record.owner_pk_hex).not.toBe(g1.record.owner_pk_hex);
    // deterministic seam: repeated d collides → re-roll (sequence advances)
    expect(activeOneTimeAddress(g2.otAddresses)!.index).toBe(1);
  });

  it('markOneTimeAddressUsed sets used/use_count=1 and a second note reports reuse (funds stay spendable)', () => {
    const rec = createOneTimeAddressRecord({ index: 0, dHex: D_HEX, nkHex: NK_HEX, nowSec: 10 });
    const first = markOneTimeAddressUsed([rec], rec.owner_pk_hex, 'ab'.repeat(32), 20);
    expect(first.changed).toBe(true);
    expect(first.wasReuse).toBe(false);
    expect(first.matched!.status).toBe('used');
    expect(first.matched!.use_count).toBe(1);
    expect(first.matched!.used_at).toBe(20);
    expect(first.matched!.used_by_cm_hex).toBe('ab'.repeat(32));

    const second = markOneTimeAddressUsed(first.otAddresses, rec.owner_pk_hex, 'cd'.repeat(32), 30);
    expect(second.changed).toBe(true);
    expect(second.wasReuse).toBe(true);
    expect(second.matched!.use_count).toBe(2);
    // Still in the wallet's owner_pk scan set (used/retired are accepted — Suçuk #756).
    expect(allKnownOneTimeOwnerPks(second.otAddresses)).toContain(rec.owner_pk_hex);

    // A note to a retired address is still matched (accepted, wasReuse).
    const retired = retireOneTimeAddress([rec], 0);
    expect(retired[0]!.status).toBe('retired');
    const hit = findOneTimeAddressByOwnerPk(retired, rec.owner_pk_hex);
    expect(hit?.d_hex).toBe(D_HEX);
    const third = markOneTimeAddressUsed(retired, rec.owner_pk_hex, 'ef'.repeat(32), 40);
    expect(third.matched!.status).toBe('used');
    expect(third.wasReuse).toBe(true);
  });

  it('sanitizeOneTimeAddressBook drops malformed/duplicate records and derives otNextIndex', () => {
    const rec0 = createOneTimeAddressRecord({ index: 0, dHex: D_HEX, nkHex: NK_HEX, nowSec: 10 });
    const rec2 = { ...rec0, index: 2, d_hex: '0a0b0c0d0e0f1011121314', owner_pk_hex: diversifiedPkHex(NK_HEX, '0a0b0c0d0e0f1011121314') };
    const book = sanitizeOneTimeAddressBook([
      rec0,
      { ...rec0, index: 5 }, // duplicate d_hex → dropped
      null,
      { ...rec0, d_hex: 'zz', index: 3 }, // bad d_hex → dropped
      rec2,
    ]);
    expect(book.otAddresses).toHaveLength(2);
    expect(book.otAddresses.map((r) => r.index)).toEqual([0, 2]);
    expect(book.otNextIndex).toBe(3);
  });

  it('round-trips otAddresses + otNextIndex + note_version through the encrypted-vault body codec', () => {
    const rec0 = createOneTimeAddressRecord({ index: 0, dHex: D_HEX, nkHex: NK_HEX, nowSec: 10 });
    const used = markOneTimeAddressUsed([rec0], rec0.owner_pk_hex, 'ab'.repeat(32), 20).otAddresses;
    const z2Note: ShieldedNoteRecord = {
      cm_hex: '11'.repeat(32),
      value_lem: '250000000',
      rho_hex: '22'.repeat(32),
      rcm_hex: '33'.repeat(32),
      owner_pk_hex: PK_D_HEX,
      leaf_index: 2,
      height: 9,
      status: 'confirmed',
      note_version: 2,
      address_kind: 'one_time',
      address_index: 0,
    };
    const legacyNote: ShieldedNoteRecord = {
      ...z2Note,
      cm_hex: '44'.repeat(32),
      owner_pk_hex: STATIC_OWNER_HEX,
      note_version: 1,
      address_kind: 'static',
      address_index: undefined,
    };
    const body: WalletVaultBody = {
      v: 2,
      network: 0x54,
      history: [],
      phrase: 'word '.repeat(23) + 'word',
      addressCount: 1,
      shieldedNotes: [z2Note, legacyNote],
      otAddresses: used,
      otNextIndex: 1,
    };
    const hex = encodeWalletVaultBodyHex(body);
    const back = parseWalletVaultBodyHex(hex);
    expect(back).not.toBeNull();
    expect(back!.otAddresses).toEqual(used);
    expect(back!.otNextIndex).toBe(1);
    expect(back!.shieldedNotes![1]).toMatchObject({ note_version: 1, address_kind: 'static' });
    expect(back!.shieldedNotes![0]).toMatchObject({ note_version: 2, address_kind: 'one_time', address_index: 0 });
    // Plain-text body never contains the phrase? (it is inside the WASM vault in prod; here the body hex is the sealed plaintext) — just sanity: otNextIndex present.
    expect(JSON.parse(new TextDecoder().decode(hexToBytes(hex))).otNextIndex).toBe(1);
  });
});

// ───────────────────────────── api.ts submitShieldedV2 ─────────────────────────────

describe('Phase 9B Wave 2C — IndexerClient.submitShieldedV2 media split', () => {
  function capturingClient() {
    const calls: Array<{ path: string; init: RequestInit }> = [];
    const transport = {
      fetch: async (path: string, init: RequestInit) => {
        calls.push({ path, init });
        return new Response(JSON.stringify({ ok: true, txid: 'ab'.repeat(32), state: 'accepted' }), {
          status: 202,
          headers: { 'content-type': 'application/json' },
        });
      },
      trustState: 'live',
    } as unknown as ConstructorParameters<typeof IndexerClient>[0];
    return { client: new IndexerClient(transport), calls };
  }

  it('posts an exit bundle with Content-Type: application/lecunshield2 and z→z with application/lecs2', async () => {
    const { client, calls } = capturingClient();
    const exit = unshieldBundle();
    await client.submitShieldedV2(exit);
    expect(calls[0]!.path).toBe('/v1/submit');
    expect(new Headers(calls[0]!.init.headers).get('content-type')).toBe(LECUNSHIELD2_MEDIA_TYPE);
    expect(LECUNSHIELD2_MEDIA_TYPE).toBe('application/lecunshield2');
    expect((calls[0]!.init.body as Uint8Array).length).toBe(484);

    const zz = zToZBundle();
    await client.submitShieldedV2(zz);
    expect(new Headers(calls[1]!.init.headers).get('content-type')).toBe(LECS2_MEDIA_TYPE);
    expect(LECS2_MEDIA_TYPE).toBe('application/lecs2');
  });

  it('rejects LECS1 bytes, wrong mode and oversize before any transport call', async () => {
    const { client, calls } = capturingClient();
    const lecs1 = new Uint8Array(404);
    for (let i = 0; i < 5; i++) lecs1[i] = 'LECS1'.charCodeAt(i);
    lecs1[5] = 1;
    lecs1[6] = 2;
    await expect(client.submitShieldedV2(lecs1)).rejects.toMatchObject({ code: 'E-1103' });
    // mode mismatch: z→z through unshield media
    await expect(client.submitShieldedV2(zToZBundle(), { mode: 'unshield' })).rejects.toMatchObject({ code: 'E-1103' });
    // exit through lecs2 transfer media
    await expect(client.submitShieldedV2(unshieldBundle(), { mode: 'transfer' })).rejects.toMatchObject({ code: 'E-1103' });
    // > 1,252 B cap
    await expect(client.submitShieldedV2(new Uint8Array(1253))).rejects.toMatchObject({ code: 'E-1106' });
    expect(calls).toHaveLength(0);
  });
});
