/**
 * Phase 9 Wave 2B — `LECT1` v1 kind=3 (`SHIELD`, public `tut…` → private BN254 note)
 * client builder tests. Cross-checks the browser codec + Ed25519 signing directly
 * against `apps/cloud/src/lect1.ts` (the Wave 2A reference) and locks the golden
 * 383-byte vector `txid = 81614e82…24d5` bit-for-bit.
 *
 * Invariant mapping: SH-01..SH-17 (parse/signature vectors), golden-vector parity.
 */
import { describe, expect, it } from 'vitest';
import {
  BN254_FR_MODULUS,
  LECSHIELD1_MEDIA_TYPE,
  LECUNSHIELD1_MEDIA_TYPE,
  LECT1_KIND_SHIELD,
  LECT1_MAX_SHIELD_OUTPUTS,
  LECT1_MIN_SHIELD_BYTES,
  LECT1_SHIELD_FEE_LEM,
  LECT1_SHIELD_MAX_TX_BYTES,
  LECT1_SHIELD_SIGHASH_DOMAIN,
  LECT1_SHIELD_TAIL_BYTES,
  LECT1_SIGHASH_DOMAIN,
  buildAndSignShieldTx,
  canonicalSignedBytes,
  encodeLect1Tx,
  ed25519StrictCheck,
  isCanonicalNonZeroFrHex,
  lect1SigHash,
  lect1Txid,
  lect1TxidHex,
  lect1WireLength,
  parseLect1Tx,
  planLect1Transfer,
  publicAccountId,
  shieldV1Preimage,
  signLect1ShieldTx,
  verifyEd25519,
  verifyLect1Signatures,
  type Lect1Tx,
  type PublicEd25519Keypair,
} from '../src/lect1';
import {
  canonicalSignedBytes as cloudCanonicalSignedBytes,
  encodeLect1Tx as cloudEncodeLect1Tx,
  lect1SigHash as cloudLect1SigHash,
  lect1TxidHex as cloudLect1TxidHex,
  parseLect1Tx as cloudParseLect1Tx,
  shieldV1Preimage as cloudShieldV1Preimage,
  verifyLect1Signatures as cloudVerifyLect1Signatures,
} from '../../../../cloud/src/lect1';
import * as cloudTypes from '../../../../cloud/src/types';
import { BN254_FR_MODULUS as CLOUD_BN254_FR_MODULUS, hashCm as cloudHashCm, frToLeHex as cloudFrToLeHex } from '../../../../cloud/src/poseidon-bn254';
import { hashCm as webHashCm, frToLeHex as webFrToLeHex } from '../../../apps/wallet-pwa/src/shielded-poseidon';
import {
  encodeWalletVaultBodyHex,
  parseWalletVaultBodyHex,
  sanitizeShieldedNoteRecord,
  type ShieldedNoteRecord,
} from '../src/vault-store';

const GENESIS = 'ab'.repeat(32);
const PKCS8_ED25519_PREFIX = new Uint8Array([
  0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
]);

function hex(b: Uint8Array): string {
  let out = '';
  for (const x of b) out += x.toString(16).padStart(2, '0');
  return out;
}

function bytes(h: string): Uint8Array {
  const out = new Uint8Array(h.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(h.slice(i * 2, i * 2 + 2), 16);
  return out;
}

const utf8 = (s: string) => new TextEncoder().encode(s);

async function sha256(data: Uint8Array): Promise<Uint8Array> {
  return new Uint8Array(await crypto.subtle.digest('SHA-256', data as unknown as BufferSource));
}

function concat(...parts: Uint8Array[]): Uint8Array {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let o = 0;
  for (const p of parts) {
    out.set(p, o);
    o += p.length;
  }
  return out;
}

function base64UrlDecode(s: string): Uint8Array {
  const b64 = s.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (s.length % 4)) % 4);
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

/** Deterministic Ed25519 keypair from a raw 32-byte seed (RFC 8410 PKCS#8) — same as cloud `seedKey`. */
async function rawSeedKeypair(seed: Uint8Array): Promise<PublicEd25519Keypair> {
  const pkcs8 = concat(PKCS8_ED25519_PREFIX, seed);
  const tempKey = await crypto.subtle.importKey('pkcs8', pkcs8 as unknown as BufferSource, { name: 'Ed25519' }, true, ['sign']);
  const jwk = (await crypto.subtle.exportKey('jwk', tempKey)) as JsonWebKey & { x?: string };
  if (!jwk?.x) throw new Error('no jwk.x');
  const publicKey = base64UrlDecode(jwk.x);
  const privateKey = await crypto.subtle.importKey('pkcs8', pkcs8 as unknown as BufferSource, { name: 'Ed25519' }, false, ['sign']);
  const accountId = await publicAccountId(publicKey);
  return { publicKey, accountId, accountIdHex: hex(accountId), privateKey };
}

/** BN254 Fr modulus and q±1 as 32-byte LE hex. */
function frLeHex(v: bigint): string {
  const out = new Uint8Array(32);
  let x = v;
  for (let i = 0; i < 32; i++) {
    out[i] = Number(x & 0xffn);
    x >>= 8n;
  }
  return hex(out);
}

async function expectLect1Error(fn: () => unknown, pattern: RegExp): Promise<void> {
  let caught: unknown;
  try {
    await fn();
  } catch (err) {
    caught = err;
  }
  expect(caught, 'expected an error').toBeInstanceOf(Error);
  const e = caught as { code?: string; message?: string };
  expect(e.code).toBe('E-1103');
  expect(String(e.message)).toMatch(pattern);
}

describe('Phase 9 Wave 2B — LECT1 kind=3 constants mirror apps/cloud/src/types.ts', () => {
  it('locks every shield wire constant to the live edge constants', () => {
    expect(LECT1_KIND_SHIELD).toBe(cloudTypes.LECT1_KIND_SHIELD);
    expect(LECT1_KIND_SHIELD).toBe(3);
    expect(LECT1_SHIELD_TAIL_BYTES).toBe(cloudTypes.LECT1_SHIELD_TAIL_BYTES);
    expect(LECT1_SHIELD_TAIL_BYTES).toBe(40);
    expect(LECT1_SHIELD_FEE_LEM).toBe(cloudTypes.LECT1_SHIELD_FEE_LEM);
    expect(LECT1_SHIELD_FEE_LEM).toBe(0n);
    expect(LECT1_SHIELD_SIGHASH_DOMAIN).toBe(cloudTypes.LECT1_SHIELD_SIGHASH_DOMAIN);
    expect(LECT1_SHIELD_SIGHASH_DOMAIN).toBe('LEC_SHIELD_V1\0');
    expect(LECT1_MAX_SHIELD_OUTPUTS).toBe(cloudTypes.LECT1_MAX_SHIELD_OUTPUTS);
    expect(LECT1_MIN_SHIELD_BYTES).toBe(cloudTypes.LECT1_MIN_SHIELD_BYTES);
    expect(LECT1_MIN_SHIELD_BYTES).toBe(225);
    expect(LECT1_SHIELD_MAX_TX_BYTES).toBe(cloudTypes.LECT1_SHIELD_MAX_TX_BYTES);
    expect(LECT1_SHIELD_MAX_TX_BYTES).toBe(4096);
    expect(LECSHIELD1_MEDIA_TYPE).toBe(cloudTypes.LECSHIELD1_MEDIA_TYPE);
    expect(LECSHIELD1_MEDIA_TYPE).toBe('application/lecshield1');
    expect(LECUNSHIELD1_MEDIA_TYPE).toBe(cloudTypes.LECUNSHIELD1_MEDIA_TYPE);
    expect(LECUNSHIELD1_MEDIA_TYPE).toBe('application/lecunshield1');
    expect(BN254_FR_MODULUS).toBe(CLOUD_BN254_FR_MODULUS);
    expect(lect1WireLength(LECT1_KIND_SHIELD, 1, 0)).toBe(225);
    expect(lect1WireLength(LECT1_KIND_SHIELD, 2, 1)).toBe(383);
  });
});

describe('Phase 9 Wave 2B — golden 383-byte kind=3 vector, bit-for-bit with apps/cloud/src/lect1.ts', () => {
  const CM_CASE = { value: 420000000n, ownerPk: 1n, rho: 2n, rcm: 3n };

  it('builds the exact golden vector (383 B, txid 81614e82…24d5, sigHash 9be4ce91…9f99)', async () => {
    // The web Poseidon cm MUST equal the cloud Poseidon cm (same params).
    const cmHex = webFrToLeHex(webHashCm(CM_CASE.value, CM_CASE.ownerPk, CM_CASE.rho, CM_CASE.rcm));
    expect(cmHex).toBe(cloudFrToLeHex(cloudHashCm(CM_CASE.value, CM_CASE.ownerPk, CM_CASE.rho, CM_CASE.rcm)));
    expect(isCanonicalNonZeroFrHex(cmHex)).toBe(true);

    const k = await rawSeedKeypair(new Uint8Array(32).fill(0x22));
    const genesis = await sha256(utf8('lec-phase9-golden-genesis'));
    const utxo1 = hex(await sha256(utf8('utxo-1')));
    const utxo2 = hex(await sha256(utf8('utxo-2')));

    const signed = await signLect1ShieldTx({
      genesisHash: genesis,
      keypair: k,
      inputs: [
        { txid: utxo1, vout: 0, valueLem: 500000000n },
        { txid: utxo2, vout: 1, valueLem: 500000000n },
      ],
      outputs: [{ valueLem: 580000000n, accountId: k.accountId }],
      cmHex,
      shieldValueLem: 420000000n,
    });

    expect(signed.bytes.length).toBe(383);
    expect(signed.txid).toBe('81614e822f913f6c1d284bbb8fc3a7d8709c94c8625d96e0b08aa80ec32124d5');
    expect(hex(await lect1SigHash(signed.tx))).toBe('9be4ce9125341be77c82ca728694d548b265c2256dc08281267ce2a1e1139f99');
    expect(hex(signed.bytes).slice(-8)).toBe('7f010000'); // trailer 383 LE
    expect(hex(shieldV1Preimage(signed.tx)).startsWith('4c45435f534849454c445f563100')).toBe(true); // "LEC_SHIELD_V1\0"

    // ── Direct cross-check against the cloud reference implementation ──
    const cloudParsed = cloudParseLect1Tx(signed.bytes);
    expect(cloudParsed.kind).toBe(cloudTypes.LECT1_KIND_SHIELD);
    expect(cloudParsed.inputs).toHaveLength(2);
    expect(cloudParsed.outputs).toHaveLength(1);
    expect(cloudParsed.outputs[0]!.valueLem).toBe(580000000n);
    expect(hex(cloudParsed.cmOut!)).toBe(cmHex);
    expect(cloudParsed.shieldValueLem).toBe(420000000n);
    expect(cloudLect1TxidHex(cloudParsed)).toBe(signed.txid);
    expect(hex(cloudLect1SigHash(cloudParsed))).toBe(hex(await lect1SigHash(signed.tx)));
    expect(hex(cloudShieldV1Preimage(cloudParsed))).toBe(hex(shieldV1Preimage(signed.tx)));
    expect(hex(cloudCanonicalSignedBytes(cloudParsed))).toBe(hex(canonicalSignedBytes(signed.tx)));
    expect(hex(cloudEncodeLect1Tx(cloudParsed))).toBe(hex(signed.bytes));
    expect((await cloudVerifyLect1Signatures(cloudParsed)).ok).toBe(true);

    // Browser parse round-trips identically and WebCrypto verifies every input signature.
    const parsed = parseLect1Tx(signed.bytes);
    expect(parsed.kind).toBe(LECT1_KIND_SHIELD);
    expect(hex(parsed.cmOut!)).toBe(cmHex);
    expect(parsed.shieldValueLem).toBe(420000000n);
    expect(hex(encodeLect1Tx(parsed))).toBe(hex(signed.bytes));
    expect((await verifyLect1Signatures(parsed)).ok).toBe(true);
    expect(await lect1TxidHex(parsed)).toBe(signed.txid);
    expect(hex(await lect1Txid(parsed))).toBe(signed.txid);
  });

  it('plan + buildAndSignShieldTx: full shield (0 change outputs) is the minimal 225-byte tx', async () => {
    const k = await rawSeedKeypair(new Uint8Array(32).fill(0x22));
    const cmHex = webFrToLeHex(webHashCm(10_000n, 20_000n, 30_000n, 40_000n));
    const utxos = [{ txid: hex(await sha256(utf8('utxo-single'))), vout: 3, valueLem: 1_000_000_000n }];
    const plan = planLect1Transfer({ utxos, amountLem: 1_000_000_000n });
    expect(plan.ok).toBe(true);
    if (plan.ok) expect(plan.changeLem).toBe(0n);

    const built = await buildAndSignShieldTx({
      genesisHash: GENESIS,
      keypair: k,
      utxos,
      amountLem: 1_000_000_000n,
      cmHex,
    });
    expect(built.bytes.length).toBe(LECT1_MIN_SHIELD_BYTES);
    expect(built.bytes.length).toBe(225);
    expect(built.outputsCount).toBe(0);
    expect(built.changeLem).toBe(0n);
    expect(built.feeLem).toBe(0n);
    expect(built.totalInLem).toBe(1_000_000_000n);
    expect(built.shieldValueLem).toBe(1_000_000_000n);
    expect(built.inputs).toHaveLength(1);
    expect(built.tx.outputs).toHaveLength(0);
    expect(parseLect1Tx(built.bytes).shieldValueLem).toBe(1_000_000_000n);
    expect((await cloudVerifyLect1Signatures(cloudParseLect1Tx(built.bytes))).ok).toBe(true);
  });

  it('plan + buildAndSignShieldTx: change output back to self, Σin == Σchange + shield_value (fee 0)', async () => {
    const k = await rawSeedKeypair(new Uint8Array(32).fill(0x33));
    const cmHex = webFrToLeHex(webHashCm(4_200_000_000n, 5n, 6n, 7n));
    const utxos = [
      { txid: hex(await sha256(utf8('u-a'))), vout: 0, valueLem: 600_000_000n },
      { txid: hex(await sha256(utf8('u-b'))), vout: 2, valueLem: 600_000_000n },
      { txid: hex(await sha256(utf8('u-c'))), vout: 1, valueLem: 1_000n },
    ];
    const built = await buildAndSignShieldTx({
      genesisHash: GENESIS,
      keypair: k,
      utxos,
      amountLem: 1_000_000_000n, // 10 LEC
      cmHex,
    });
    expect(built.outputsCount).toBe(1);
    expect(built.changeLem).toBe(200_000_000n);
    expect(built.totalInLem).toBe(built.changeLem + built.shieldValueLem);
    expect(built.feeLem).toBe(0n);
    const parsed = parseLect1Tx(built.bytes);
    expect(parsed.kind).toBe(LECT1_KIND_SHIELD);
    expect(parsed.outputs).toHaveLength(1);
    expect(parsed.outputs[0]!.valueLem).toBe(200_000_000n);
    expect(hex(parsed.outputs[0]!.accountId)).toBe(k.accountIdHex);
    expect(hex(parsed.cmOut!)).toBe(cmHex);
    expect(parsed.shieldValueLem).toBe(1_000_000_000n);
    // The wire never carries rho/rcm/owner_pk — only cm_out.
    expect((await verifyLect1Signatures(parsed)).ok).toBe(true);
    expect((await cloudVerifyLect1Signatures(cloudParseLect1Tx(built.bytes))).ok).toBe(true);
  });

  it('rejects malformed build inputs (zero/q/short cm, zero amount, non-testnet, insufficient UTXOs)', async () => {
    const k = await rawSeedKeypair(new Uint8Array(32).fill(0x44));
    const utxos = [{ txid: hex(await sha256(utf8('u-x'))), vout: 0, valueLem: 1_000_000_000n }];
    const okCm = webFrToLeHex(webHashCm(1n, 2n, 3n, 4n));
    await expectLect1Error(
      () => buildAndSignShieldTx({ genesisHash: GENESIS, keypair: k, utxos, amountLem: 100n, cmHex: '00'.repeat(32) }),
      /cm_hex/,
    );
    await expectLect1Error(
      () => buildAndSignShieldTx({ genesisHash: GENESIS, keypair: k, utxos, amountLem: 100n, cmHex: frLeHex(BN254_FR_MODULUS) }),
      /cm_hex/,
    );
    await expectLect1Error(
      () => buildAndSignShieldTx({ genesisHash: GENESIS, keypair: k, utxos, amountLem: 100n, cmHex: 'ff'.repeat(32) }),
      /cm_hex/,
    );
    await expectLect1Error(
      () => buildAndSignShieldTx({ genesisHash: GENESIS, keypair: k, utxos, amountLem: 100n, cmHex: okCm.slice(0, 62) }),
      /cm_hex/,
    );
    await expectLect1Error(
      () => buildAndSignShieldTx({ genesisHash: GENESIS, keypair: k, utxos, amountLem: 0n, cmHex: okCm }),
      /shield amount_lem/,
    );
    await expectLect1Error(
      () => buildAndSignShieldTx({ genesisHash: GENESIS, keypair: k, utxos, amountLem: 100n, cmHex: okCm, networkId: 0x4c }),
      /testnet-only/,
    );
    // q−1 is a valid canonical Fr (accepted by both builders).
    const qMinus1 = frLeHex(BN254_FR_MODULUS - 1n);
    expect(isCanonicalNonZeroFrHex(qMinus1)).toBe(true);
    const accepted = await buildAndSignShieldTx({ genesisHash: GENESIS, keypair: k, utxos, amountLem: 100n, cmHex: qMinus1 });
    expect(parseLect1Tx(accepted.bytes).shieldValueLem).toBe(100n);
    // Insufficient spendable UTXOs → E-0102 (not a fake tx).
    let caught: unknown;
    try {
      await buildAndSignShieldTx({ genesisHash: GENESIS, keypair: k, utxos, amountLem: 2_000_000_000n, cmHex: okCm });
    } catch (e) {
      caught = e;
    }
    expect((caught as { code?: string })?.code).toBe('E-0102');
  });
});

describe('Phase 9 Wave 2B — parse rejects + signature domain separation (SH-01..SH-17)', () => {
  const CM_GOLD = { value: 420000000n, ownerPk: 1n, rho: 2n, rcm: 3n };

  async function freshSigned(): Promise<{ k: PublicEd25519Keypair; signed: Awaited<ReturnType<typeof signLect1ShieldTx>>; cmHex: string }> {
    const k = await rawSeedKeypair(new Uint8Array(32).fill(0x55));
    const cmHex = webFrToLeHex(webHashCm(CM_GOLD.value, CM_GOLD.ownerPk, CM_GOLD.rho, CM_GOLD.rcm));
    const signed = await signLect1ShieldTx({
      genesisHash: GENESIS,
      keypair: k,
      inputs: [{ txid: hex(await sha256(utf8('u-1'))), vout: 0, valueLem: 1_000_000_000n }],
      outputs: [{ valueLem: 580_000_000n, accountId: k.accountId }],
      cmHex,
      shieldValueLem: 420_000_000n,
    });
    return { k, signed, cmHex };
  }

  it('SH-03..SH-08: rejects shield_value=0, cm=0, cm=q, trailer mismatch and trailing bytes', async () => {
    const { signed } = await freshSigned();
    const base = new Uint8Array(signed.bytes);
    const cmOff = 51 + 130 + 28;

    // SH-03 shield_value = 0
    const zeroVal = new Uint8Array(base);
    for (let i = 0; i < 8; i++) zeroVal[cmOff + 32 + i] = 0;
    await expectLect1Error(() => parseLect1Tx(zeroVal), /shield_value_lem must be > 0/);

    // SH-05 cm = 32 zero bytes
    const zeroCm = new Uint8Array(base);
    for (let i = 0; i < 32; i++) zeroCm[cmOff + i] = 0;
    await expectLect1Error(() => parseLect1Tx(zeroCm), /cm_out/);

    // SH-06 cm = q (non-canonical) and q+1
    for (const bad of [BN254_FR_MODULUS, BN254_FR_MODULUS + 1n]) {
      const nonCanon = new Uint8Array(base);
      nonCanon.set(bytes(frLeHex(bad)), cmOff);
      await expectLect1Error(() => parseLect1Tx(nonCanon), /cm_out/);
    }

    // SH-08 trailer mismatch
    const badTrailer = new Uint8Array(base);
    badTrailer[badTrailer.length - 1] = badTrailer[badTrailer.length - 1]! ^ 0xff;
    await expectLect1Error(() => parseLect1Tx(badTrailer), /tx_len trailer/);

    // SH-08 trailing byte (length != expected)
    const trailing = new Uint8Array(base.length + 1);
    trailing.set(base);
    await expectLect1Error(() => parseLect1Tx(trailing), /wire length|tx_len/);
  });

  it('SH-09..SH-11: rejects bad magic/version/reserved/network, duplicate inputs, zero change value', async () => {
    const { signed, k } = await freshSigned();
    const base = new Uint8Array(signed.bytes);
    const mutated = (fn: (b: Uint8Array) => void) => {
      const b = new Uint8Array(base);
      fn(b);
      return b;
    };
    await expectLect1Error(() => parseLect1Tx(mutated((b) => (b[4] = 0x32))), /bad magic/);
    await expectLect1Error(() => parseLect1Tx(mutated((b) => (b[5] = 2))), /unsupported version/);
    await expectLect1Error(() => parseLect1Tx(mutated((b) => (b[7] = 1))), /reserved byte/);
    await expectLect1Error(() => parseLect1Tx(mutated((b) => (b[40] = 0x55))), /network_id/);
    await expectLect1Error(() => parseLect1Tx(mutated((b) => (b[6] = 9))), /unknown kind/);
    // SH-10 duplicate input outpoint inside one tx: build a 2-input tx, clone input-1 into input-2
    const cmHex = webFrToLeHex(webHashCm(1n, 2n, 3n, 4n));
    const twoIn = await signLect1ShieldTx({
      genesisHash: GENESIS,
      keypair: k,
      inputs: [
        { txid: hex(await sha256(utf8('dup-a'))), vout: 0, valueLem: 500_000_000n },
        { txid: hex(await sha256(utf8('dup-b'))), vout: 1, valueLem: 500_000_000n },
      ],
      outputs: [{ valueLem: 580_000_000n, accountId: k.accountId }],
      cmHex,
      shieldValueLem: 420_000_000n,
    });
    const dup = new Uint8Array(twoIn.bytes);
    dup.set(dup.subarray(51, 51 + 130), 51 + 130);
    await expectLect1Error(() => parseLect1Tx(dup), /duplicate input outpoint/);
    // SH-11 change output value 0
    const outOff = 51 + 130;
    const zeroOut = mutated((b) => {
      for (let i = 0; i < 8; i++) b[outOff + i] = 0;
    });
    await expectLect1Error(() => parseLect1Tx(zeroOut), /value_lem must be > 0/);
    // SH-01 inputs_count = 0 / SH-02 outputs_count = 17
    const noInputs = new Uint8Array(51 + 28 + 40 + 4);
    noInputs.set(base.subarray(0, 40), 0);
    noInputs[40] = 0x54;
    noInputs[49] = 0;
    noInputs[50] = 1;
    await expectLect1Error(() => parseLect1Tx(noInputs), /shield inputs 0/);
    const tooManyOut = mutated((b) => (b[50] = 17));
    await expectLect1Error(() => parseLect1Tx(tooManyOut), /shield outputs 17/);
    // Sanity: k is a real keypair for this vector
    expect(k.publicKey).toHaveLength(32);
  });

  it('SH-13..SH-17: forged sig / high-S / kind-1 domain / swapped cm / changed shield_value all fail verification', async () => {
    const { k, signed, cmHex } = await freshSigned();
    const parsed = parseLect1Tx(signed.bytes);

    // SH-13: flip one byte in the signature
    const forged = parseLect1Tx(signed.bytes);
    forged.inputs[0]!.signature = new Uint8Array(forged.inputs[0]!.signature);
    forged.inputs[0]!.signature[10] = forged.inputs[0]!.signature[10]! ^ 0x01;
    expect((await verifyLect1Signatures(forged)).ok).toBe(false);
    expect((await cloudVerifyLect1Signatures(forged as never)).ok).toBe(false);

    // SH-14: high-S malleation (S + L) rejected by the strict RFC 8032 check
    const sig = new Uint8Array(parsed.inputs[0]!.signature);
    const ED_L = (1n << 252n) + 27742317777372353535851937790883648493n;
    let s = 0n;
    for (let i = 31; i >= 0; i--) s = (s << 8n) | BigInt(sig[32 + i]!);
    const sPlusL = s + ED_L;
    let x = sPlusL;
    for (let i = 0; i < 32; i++) {
      sig[32 + i] = Number(x & 0xffn);
      x >>= 8n;
    }
    expect(ed25519StrictCheck(k.publicKey, sig).ok).toBe(false);
    const highS = parseLect1Tx(signed.bytes);
    highS.inputs[0]!.signature = sig;
    expect((await verifyLect1Signatures(highS)).ok).toBe(false);

    // SH-15: kind-3 tx signed with the kind-1 `LECT1_SIGN_V1\0` digest is rejected
    const kind1Signed: Lect1Tx = {
      ...parsed,
      inputs: parsed.inputs.map((i) => ({ ...i, signature: new Uint8Array(64) })),
    };
    const kind1Digest = await sha256(concat(utf8(LECT1_SIGHASH_DOMAIN), canonicalSignedBytes(kind1Signed)));
    const kind1Sig = new Uint8Array(
      await crypto.subtle.sign({ name: 'Ed25519' }, k.privateKey, kind1Digest as unknown as BufferSource),
    );
    expect(await verifyEd25519(k.publicKey, kind1Sig, await lect1SigHash(kind1Signed))).toBe(false);
    for (const inp of kind1Signed.inputs) inp.signature = new Uint8Array(kind1Sig);
    expect((await verifyLect1Signatures(kind1Signed)).ok).toBe(false);

    // SH-16: swap cm_out to an attacker note after signing → signature invalid
    const swappedCm = parseLect1Tx(signed.bytes);
    swappedCm.cmOut = new Uint8Array(swappedCm.cmOut!);
    swappedCm.cmOut[0] = swappedCm.cmOut[0]! ^ 0x01;
    expect(hex(swappedCm.cmOut) === cmHex).toBe(false);
    expect((await verifyLect1Signatures(swappedCm)).ok).toBe(false);
    expect((await cloudVerifyLect1Signatures(swappedCm as never)).ok).toBe(false);

    // SH-17: change shield_value ±1 after signing → signature invalid
    const changedVal = parseLect1Tx(signed.bytes);
    changedVal.shieldValueLem = (changedVal.shieldValueLem ?? 0n) + 1n;
    expect((await verifyLect1Signatures(changedVal)).ok).toBe(false);
    expect((await cloudVerifyLect1Signatures(changedVal as never)).ok).toBe(false);
  });

  it('hex media / kind bytes: wire has kind=3 at byte 6 and reserved 0 at byte 7', async () => {
    const { signed } = await freshSigned();
    expect(signed.bytes[5]).toBe(1);
    expect(signed.bytes[6]).toBe(3);
    expect(signed.bytes[7]).toBe(0);
    expect(new TextDecoder().decode(signed.bytes.subarray(0, 5))).toBe('LECT1');
  });
});

describe('Phase 9 Wave 2B — vault-store: pending_shield notes round-trip encrypted body (SH-40)', () => {
  const note: ShieldedNoteRecord = {
    cm_hex: '11'.repeat(31) + '01',
    value_lem: '420000000',
    rho_hex: '22'.repeat(32),
    rcm_hex: '33'.repeat(32),
    owner_pk_hex: '44'.repeat(32),
    leaf_index: null,
    height: null,
    status: 'pending_shield',
    source: 'shield',
    shield_txid: '55'.repeat(32),
    created_at: 1_800_000_000,
  };

  it('sanitizeShieldedNoteRecord accepts pending_shield + source + shield_txid and rejects bad ones', () => {
    expect(sanitizeShieldedNoteRecord(note)).toEqual(note);
    expect(sanitizeShieldedNoteRecord({ ...note, status: 'bogus' })).toBeNull();
    expect(sanitizeShieldedNoteRecord({ ...note, source: 'other' })?.source).toBeUndefined();
    expect(sanitizeShieldedNoteRecord({ ...note, shield_txid: 'zz' })?.shield_txid).toBeUndefined();
  });

  it('encodeWalletVaultBodyHex → parseWalletVaultBodyHex preserves the pending_shield note verbatim', () => {
    const hexBody = encodeWalletVaultBodyHex({
      v: 2,
      network: 0x54,
      history: [],
      phrase: 'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art',
      addressCount: 1,
      shieldedNotes: [note],
    });
    const parsed = parseWalletVaultBodyHex(hexBody);
    expect(parsed).not.toBeNull();
    expect(parsed!.shieldedNotes).toHaveLength(1);
    expect(parsed!.shieldedNotes![0]).toEqual(note);
  });
});
