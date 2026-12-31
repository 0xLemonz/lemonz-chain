import { describe, expect, it } from 'vitest';
import {
  buildAndSignTransferTx,
  decodePublicAddress,
  derivePublicEd25519KeypairFromSeed,
  encodeLect1Tx,
  encodePublicAddress,
  lect1SigHash,
  lect1TxidHex,
  parseLect1AmountLem,
  parseLect1Tx,
  planLect1Transfer,
  publicAccountId,
  verifyLect1Signatures,
  LECT1_ACCOUNT_DOMAIN,
  LECT1_BASE_BYTES,
  LECT1_MAX_OUTPUT_LEM,
  LECT1_MAX_TX_BYTES,
  LECT1_NETWORK_ID,
  LECT1_SIGHASH_DOMAIN,
  LECT1_TXID_DOMAIN,
  LECT1_VERSION,
  type Lect1Tx,
} from '../src/lect1';
import {
  canonicalSignedBytes as cloudCanonicalSignedBytes,
  encodeLect1Tx as cloudEncodeLect1Tx,
  lect1TxidHex as cloudLect1TxidHex,
  parseLect1Tx as cloudParseLect1Tx,
  publicAccountIdHex as cloudPublicAccountIdHex,
  verifyLect1Signatures as cloudVerifyLect1Signatures,
} from '../../../../cloud/src/lect1';
import * as cloudTypes from '../../../../cloud/src/types';

const PHRASE = 'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art';
const GENESIS = '99'.repeat(32);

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

describe('Wave 2B — constants mirror apps/cloud/src/lect1.ts byte-for-byte', () => {
  it('locks the wire constants to the live edge constants', () => {
    expect(LECT1_VERSION).toBe(cloudTypes.LECT1_VERSION);
    expect(LECT1_NETWORK_ID).toBe(cloudTypes.LECT1_NETWORK_ID);
    expect(LECT1_BASE_BYTES).toBe(cloudTypes.LECT1_BASE_BYTES);
    expect(LECT1_MAX_TX_BYTES).toBe(cloudTypes.LECT1_MAX_TX_BYTES);
    expect(LECT1_NETWORK_ID).toBe(0x54);
    expect(LECT1_ACCOUNT_DOMAIN).toBe(cloudTypes.LECT1_ACCOUNT_DOMAIN);
    expect(LECT1_SIGHASH_DOMAIN).toBe(cloudTypes.LECT1_SIGHASH_DOMAIN);
    expect(LECT1_TXID_DOMAIN).toBe(cloudTypes.LECT1_TXID_DOMAIN);
    expect(LECT1_MAX_OUTPUT_LEM).toBe(
      cloudTypes.LECT1_MAX_VALUE_LEM < BigInt(Number.MAX_SAFE_INTEGER) ? cloudTypes.LECT1_MAX_VALUE_LEM : BigInt(Number.MAX_SAFE_INTEGER),
    );
  });
});

describe('Wave 2B — deterministic public Ed25519 identity + tut… address', () => {
  it('derives the same keypair/account_id deterministically and matches the edge account_id formula', async () => {
    const kp1 = await derivePublicEd25519KeypairFromSeed(PHRASE);
    const kp2 = await derivePublicEd25519KeypairFromSeed(`  ${PHRASE.toUpperCase().replace(/ /g, '\n ')} `);
    expect(kp1.publicKey).toHaveLength(32);
    expect(kp1.accountId).toHaveLength(20);
    expect(hex(kp1.publicKey)).toBe(hex(kp2.publicKey));
    expect(kp1.accountIdHex).toBe(kp2.accountIdHex);

    // Independent account_id = SHA-256("LEC_TU_ED25519_V1" || pk)[0..20]
    const expected = (await sha256(concat(utf8('LEC_TU_ED25519_V1'), kp1.publicKey))).slice(0, 20);
    expect(kp1.accountIdHex).toBe(hex(expected));
    // Cross-check with the cloud helper.
    expect(cloudPublicAccountIdHex(kp1.publicKey)).toBe(kp1.accountIdHex);
    expect(hex(await publicAccountId(kp1.publicKey))).toBe(kp1.accountIdHex);

    // Different phrases → different keys.
    const other = await derivePublicEd25519KeypairFromSeed('a different recovery phrase');
    expect(other.accountIdHex).not.toBe(kp1.accountIdHex);
  });

  it('encodes a 46-char testnet tut1… address that round-trips and matches the edge faucet decoder', async () => {
    const kp = await derivePublicEd25519KeypairFromSeed(PHRASE);
    const addr = encodePublicAddress(kp.accountId, LECT1_NETWORK_ID);
    expect(addr.startsWith('tut1')).toBe(true);
    expect(addr).toHaveLength(46);
    const dec = decodePublicAddress(addr);
    expect(dec.ok).toBe(true);
    if (dec.ok) {
      expect(dec.accountIdHex).toBe(kp.accountIdHex);
      expect(dec.networkId).toBe(0x54);
    }
    const again = encodePublicAddress(kp.accountId, LECT1_NETWORK_ID);
    expect(again).toBe(addr);

    // Cross-check with the cloud/edge faucet transparent-address decoder.
    const { decodeTransparentAccountId } = await import('../../../../cloud/src/faucet');
    const edge = decodeTransparentAccountId(addr);
    expect(edge.ok).toBe(true);
    if (edge.ok) expect(hex(edge.accountId)).toBe(kp.accountIdHex);

    // Mainnet hrp `tu…` is rejected for the testnet public path.
    const mainnet = encodePublicAddress(kp.accountId, 0x4c);
    expect(mainnet.startsWith('tu1')).toBe(true);
    expect(decodePublicAddress(mainnet).ok).toBe(false);
  });

  it('rejects malformed, uppercase, wrong-network, shielded and checksum-broken addresses', async () => {
    const kp = await derivePublicEd25519KeypairFromSeed(PHRASE);
    const addr = encodePublicAddress(kp.accountId, LECT1_NETWORK_ID);
    expect(decodePublicAddress(addr.toUpperCase()).ok).toBe(false);
    expect(decodePublicAddress(addr.slice(0, -1) + (addr.endsWith('q') ? 'p' : 'q')).ok).toBe(false);
    expect(decodePublicAddress('zut1' + addr.slice(4)).ok).toBe(false);
    expect(decodePublicAddress('tu1' + addr.slice(4)).ok).toBe(false);
    expect(decodePublicAddress('').ok).toBe(false);
    expect(decodePublicAddress('tut1').ok).toBe(false);
    expect(decodePublicAddress(null).ok).toBe(false);
    expect(decodePublicAddress(addr + 'x').ok).toBe(false);
  });
});

describe('Wave 2B — strict BigInt amount parser (rejects negative, zero, overflow, invalid decimals)', () => {
  it('parses canonical decimal LEC amounts into lem exactly (no floats)', () => {
    expect(parseLect1AmountLem('1')).toEqual({ ok: true, lem: 100_000_000n });
    expect(parseLect1AmountLem('1.25')).toEqual({ ok: true, lem: 125_000_000n });
    expect(parseLect1AmountLem('0.00000001')).toEqual({ ok: true, lem: 1n });
    expect(parseLect1AmountLem('10')).toEqual({ ok: true, lem: 1_000_000_000n });
    expect(parseLect1AmountLem(' 100.5 ')).toEqual({ ok: true, lem: 10_050_000_000n });
  });

  it('rejects negative, zero, exponent, comma, >8 decimals, malformed and overflow values', () => {
    expect(parseLect1AmountLem('-1').ok).toBe(false);
    expect(parseLect1AmountLem('+1').ok).toBe(false);
    expect(parseLect1AmountLem('0').ok).toBe(false);
    expect(parseLect1AmountLem('0.0').ok).toBe(false);
    expect(parseLect1AmountLem('0.00000000').ok).toBe(false);
    expect(parseLect1AmountLem('1e3').ok).toBe(false);
    expect(parseLect1AmountLem('1,5').ok).toBe(false);
    expect(parseLect1AmountLem('1.000000001').ok).toBe(false);
    expect(parseLect1AmountLem('1.').ok).toBe(false);
    expect(parseLect1AmountLem('.5').ok).toBe(false);
    expect(parseLect1AmountLem('01').ok).toBe(false);
    expect(parseLect1AmountLem('abc').ok).toBe(false);
    expect(parseLect1AmountLem('').ok).toBe(false);
    expect(parseLect1AmountLem('1 000').ok).toBe(false);
    expect(parseLect1AmountLem('NaN').ok).toBe(false);
    // 10^16 lem + 1 exceeds the per-output cap (LECT1_MAX_OUTPUT_LEM ≈ 9.007e15).
    expect(parseLect1AmountLem('99999999999999999').ok).toBe(false);
    expect(parseLect1AmountLem('9007199254740991', LECT1_MAX_OUTPUT_LEM).ok).toBe(false); // 90071992.54740991 LEC > 8 decimals
    expect(parseLect1AmountLem('90071992.54740991').ok).toBe(true);
    expect(parseLect1AmountLem('90071992.54740992').ok).toBe(false);
    const over = parseLect1AmountLem('99999999999999999999999999999999999999999');
    expect(over.ok).toBe(false);
    if (!over.ok) expect(over.reason).toBe('overflow');
  });
});

describe('Wave 2B — coin selection (change back to self, fee 0)', () => {
  const u = (txid: string, vout: number, lec: string) => ({ txid, vout, valueLem: BigInt(lec) * 100_000_000n });

  it('selects largest-first, computes change, and reports insufficient / too-many-inputs', () => {
    const utxos = [
      u('11'.repeat(32), 0, '3'),
      u('22'.repeat(32), 1, '10'),
      u('33'.repeat(32), 0, '5'),
    ];
    const p = planLect1Transfer({ utxos, amountLem: 1_200_000_000n });
    expect(p.ok).toBe(true);
    if (p.ok) {
      expect(p.selected.map((s) => s.txid.slice(0, 2))).toEqual(['22', '33']);
      expect(p.totalInLem).toBe(1_500_000_000n);
      expect(p.changeLem).toBe(300_000_000n);
      expect(p.feeLem).toBe(0n);
    }
    const exact = planLect1Transfer({ utxos, amountLem: 1_000_000_000n });
    expect(exact.ok).toBe(true);
    if (exact.ok) {
      expect(exact.selected).toHaveLength(1);
      expect(exact.selected[0]!.txid.slice(0, 2)).toBe('22');
      expect(exact.changeLem).toBe(0n);
    }
    const exactAll = planLect1Transfer({ utxos, amountLem: 1_500_000_000n });
    expect(exactAll.ok).toBe(true);
    if (exactAll.ok) expect(exactAll.changeLem).toBe(0n);

    const ins = planLect1Transfer({ utxos, amountLem: 1_800_000_001n });
    expect(ins).toEqual({ ok: false, reason: 'insufficient' });

    const many = planLect1Transfer({ utxos, amountLem: 1_800_000_001n, maxInputs: 2 });
    expect(many).toEqual({ ok: false, reason: 'too_many_inputs' });

    expect(planLect1Transfer({ utxos, amountLem: 0n })).toEqual({ ok: false, reason: 'invalid_amount' });
    expect(planLect1Transfer({ utxos, amountLem: -1n })).toEqual({ ok: false, reason: 'invalid_amount' });
    expect(planLect1Transfer({ utxos, amountLem: LECT1_MAX_OUTPUT_LEM + 1n })).toEqual({ ok: false, reason: 'invalid_amount' });
  });
});

describe('Wave 2B — LECT1 build/sign + byte-exact cross-check against apps/cloud/src/lect1.ts', () => {
  it('builds a signed transfer that the live edge parser, txid, and Ed25519 verifier accept', async () => {
    const keypair = await derivePublicEd25519KeypairFromSeed(PHRASE);
    const recipientKp = await derivePublicEd25519KeypairFromSeed('recipient phrase for public lec');
    const built = await buildAndSignTransferTx({
      genesisHash: GENESIS,
      keypair,
      recipientAccountId: recipientKp.accountId,
      utxos: [
        { txid: 'aa'.repeat(32), vout: 0, valueLem: 1_500_000_000n },
        { txid: 'bb'.repeat(32), vout: 2, valueLem: 500_000_000n },
      ],
      amountLem: 1_000_000_000n,
    });

    expect(built.bytes.length).toBe(51 + 130 + 2 * 28 + 4);
    expect(built.txid).toHaveLength(64);
    // Largest-first: the 15 LEC UTXO covers 10 LEC → 5 LEC change back to self.
    expect(built.inputs).toHaveLength(1);
    expect(built.changeLem).toBe(500_000_000n);
    expect(built.totalInLem).toBe(1_500_000_000n);
    expect(built.totalInLem).toBe(built.totalOutLem);
    expect(built.outputsCount).toBe(2);
    expect(built.feeLem).toBe(0n);

    // Our own structural parse round-trips.
    const ours = parseLect1Tx(built.bytes);
    expect(await lect1TxidHex(ours)).toBe(built.txid);
    expect((await verifyLect1Signatures(ours)).ok).toBe(true);
    expect(hex(encodeLect1Tx(ours))).toBe(hex(built.bytes));

    // ---- THE CROSS-CHECK: the live edge (apps/cloud/src/lect1.ts) accepts our bytes ----
    const cloudTx = cloudParseLect1Tx(built.bytes);
    expect(cloudTx.kind).toBe(cloudTypes.LECT1_KIND_TRANSFER);
    expect(cloudTx.networkId).toBe(LECT1_NETWORK_ID);
    expect(cloudTx.version).toBe(LECT1_VERSION);
    expect(hex(cloudTx.genesisHash)).toBe(GENESIS);
    expect(cloudTx.inputs).toHaveLength(1);
    expect(cloudTx.outputs).toHaveLength(2);
    expect(cloudTx.outputs[0]!.valueLem).toBe(1_000_000_000n);
    expect(hex(cloudTx.outputs[0]!.accountId)).toBe(recipientKp.accountIdHex);
    expect(cloudTx.outputs[1]!.valueLem).toBe(500_000_000n);
    expect(hex(cloudTx.outputs[1]!.accountId)).toBe(keypair.accountIdHex);

    // canonical bytes + txid + signature agree with the edge logic.
    expect(hex(cloudCanonicalSignedBytes(cloudTx))).toBe(hex(cloudCanonicalSignedBytes(ours)));
    expect(cloudLect1TxidHex(cloudTx)).toBe(built.txid);
    expect(cloudPublicAccountIdHex(cloudTx.inputs[0]!.spenderPk)).toBe(keypair.accountIdHex);
    const cloudVerify = await cloudVerifyLect1Signatures(cloudTx);
    expect(cloudVerify.ok).toBe(true);

    // Re-encode with the edge encoder → identical bytes.
    expect(hex(cloudEncodeLect1Tx(cloudTx))).toBe(hex(built.bytes));

    // Domain separation: signing digest != txid preimage.
    const sigDigest = await lect1SigHash(ours);
    expect(hex(sigDigest)).not.toBe(built.txid);
  });

  it('signs the exact domain-separated digest (independent SHA-256 recomputation)', async () => {
    const keypair = await derivePublicEd25519KeypairFromSeed(PHRASE);
    const recipientKp = await derivePublicEd25519KeypairFromSeed('recipient phrase for public lec');
    const built = await buildAndSignTransferTx({
      genesisHash: GENESIS,
      keypair,
      recipientAccountId: recipientKp.accountId,
      utxos: [{ txid: 'cc'.repeat(32), vout: 7, valueLem: 250_000_000n }],
      amountLem: 250_000_000n,
    });
    const tx = built.tx;
    // Independently assemble canonical_signed_bytes per the spec (no inputs pk/sig).
    const expiry = new Uint8Array(8);
    const vout = new Uint8Array(2);
    new DataView(vout.buffer).setUint16(0, 7, true);
    const outVal = new Uint8Array(8);
    new DataView(outVal.buffer).setUint32(0, 250_000_000, true);
    const canonical = concat(
      bytes(GENESIS),
      Uint8Array.from([1, 1, 0x54]),
      expiry,
      Uint8Array.from([1, 1]),
      bytes('cc'.repeat(32)),
      vout,
      outVal,
      recipientKp.accountId,
    );
    expect(hex(canonical)).toBe(hex(cloudCanonicalSignedBytes(tx)));
    const expectedSigDigest = await sha256(concat(utf8('LECT1_SIGN_V1\0'), canonical));
    const expectedTxid = await sha256(concat(utf8('LECT1_TXID_V1\0'), canonical));
    expect(hex(expectedSigDigest)).toBe(hex(await lect1SigHash(tx)));
    expect(hex(expectedTxid)).toBe(built.txid);

    // The signature is a real Ed25519 signature over the digest under spender_pk.
    const msg = expectedSigDigest;
    const pub = await crypto.subtle.importKey('raw', keypair.publicKey as unknown as BufferSource, { name: 'Ed25519' }, false, ['verify']);
    const ok = await crypto.subtle.verify(
      { name: 'Ed25519' },
      pub,
      tx.inputs[0]!.signature as unknown as BufferSource,
      msg as unknown as BufferSource,
    );
    expect(ok).toBe(true);
  });

  it('tampering any byte breaks the edge verification (and parse rejects malformed wires)', async () => {
    const keypair = await derivePublicEd25519KeypairFromSeed(PHRASE);
    const recipientKp = await derivePublicEd25519KeypairFromSeed('recipient phrase for public lec');
    const built = await buildAndSignTransferTx({
      genesisHash: GENESIS,
      keypair,
      recipientAccountId: recipientKp.accountId,
      utxos: [{ txid: 'dd'.repeat(32), vout: 0, valueLem: 1_000_000_000n }],
      amountLem: 400_000_000n,
    });
    // Flip one byte in the amount (outputs start after header 51 + input 130 = 181)
    const tampered = new Uint8Array(built.bytes);
    tampered[51 + 130] = (tampered[51 + 130] ?? 0) ^ 0x01;
    const parsedTampered: Lect1Tx = cloudParseLect1Tx(tampered);
    const v = await cloudVerifyLect1Signatures(parsedTampered);
    expect(v.ok).toBe(false);

    // Trailing byte rejected
    const trailing = new Uint8Array(built.bytes.length + 1);
    trailing.set(built.bytes);
    expect(() => parseLect1Tx(trailing)).toThrow();
    expect(() => cloudParseLect1Tx(trailing)).toThrow();

    // Wrong network rejected
    const wrongNet = new Uint8Array(built.bytes);
    wrongNet[5 + 1 + 1 + 1 + 32] = 0x4c;
    expect(() => parseLect1Tx(wrongNet)).toThrow();

    // Bad magic rejected
    const badMagic = new Uint8Array(built.bytes);
    badMagic[0] = 0x00;
    expect(() => parseLect1Tx(badMagic)).toThrow();
  });

  it('rejects transfers with insufficient funds or an invalid recipient id', async () => {
    const keypair = await derivePublicEd25519KeypairFromSeed(PHRASE);
    const recipientKp = await derivePublicEd25519KeypairFromSeed('recipient phrase for public lec');
    await expect(
      buildAndSignTransferTx({
        genesisHash: GENESIS,
        keypair,
        recipientAccountId: recipientKp.accountId,
        utxos: [{ txid: 'ee'.repeat(32), vout: 0, valueLem: 100_000_000n }],
        amountLem: 200_000_000n,
      }),
    ).rejects.toThrow(/E-0102/);
    await expect(
      buildAndSignTransferTx({
        genesisHash: GENESIS,
        keypair,
        recipientAccountId: new Uint8Array(20),
        utxos: [{ txid: 'ee'.repeat(32), vout: 0, valueLem: 500_000_000n }],
        amountLem: 100_000_000n,
      }),
    ).rejects.toThrow(/E-1103/);
    await expect(
      buildAndSignTransferTx({
        genesisHash: GENESIS,
        keypair,
        recipientAccountId: recipientKp.accountId,
        networkId: 0x4c,
        utxos: [{ txid: 'ee'.repeat(32), vout: 0, valueLem: 500_000_000n }],
        amountLem: 100_000_000n,
      }),
    ).rejects.toThrow(/testnet-only/);
  });
});
