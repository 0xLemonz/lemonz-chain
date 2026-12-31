/**
 * Phase 10 Wave 2B — golden-vector cross-check of the browser `LECTK1`/`LECAMM1`
 * codecs against `apps/cloud/src/tokens.ts` and `apps/cloud/src/amm.ts`.
 */
import { describe, expect, it } from 'vitest';
import * as cloudT from '../../../../../apps/cloud/src/tokens';
import * as cloudA from '../../../../../apps/cloud/src/amm';
import {
  ASSET_CREATION_FEE_LEM,
  canonicalLectK1,
  chainIdHashOf,
  computeAssetMetadataHash,
  deriveAssetId,
  encodeLectK1Tx,
  lectK1SigHash,
  lectK1TxidFromCanonical,
  parseLectK1Tx,
  signLectK1Tx,
  sha256Sync,
  toHexLower,
  utf8Encode,
  validateAssetDescriptionBytes,
  validateAssetNameBytes,
  validateAssetSymbolBytes,
  validateIconBytes,
  type LectK1TxData,
  type UtxoInput,
  type UtxoOutput,
} from '../src/asset-tokens';
import {
  LECAMM1_OP_ADD_LIQUIDITY,
  LECAMM1_OP_REMOVE_LIQUIDITY,
  LECAMM1_OP_SWAP,
  addLiquidityFirst,
  addLiquidityNext,
  canonicalLecAmm1,
  encodeLecAmm1Tx,
  getAmountOut,
  isqrt,
  lecAmm1SigHash,
  lecAmm1TxidFromCanonical,
  pairIdHexOf,
  parseLecAmm1Tx,
  priceImpactBps,
  removeLiquidityCalc,
  signLecAmm1Tx,
  type LecAmm1TxData,
} from '../src/amm';
import { derivePublicEd25519KeypairFromSeed, verifyEd25519 } from '../src/lect1';

const hex = (b: Uint8Array): string => toHexLower(b);
const fromHex = (s: string): Uint8Array => {
  const out = new Uint8Array(s.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(s.slice(i * 2, i * 2 + 2), 16);
  return out;
};
const repeat = (byte: number, n: number): Uint8Array => Uint8Array.from({ length: n }, () => byte);

const CHAIN_ID = 'lec-cloud-1';
const GENESIS = repeat(0x11, 32);
const SIGNER = repeat(0x22, 32);
const ASSET = repeat(0xaa, 32);
const ACCOUNT = repeat(0x33, 20);
const TXID = repeat(0x44, 32);

const IN1: UtxoInput = { prevTxid: repeat(0x55, 32), prevVout: 2 };
const OUT1: UtxoOutput = { valueLem: 123_456_789n, accountId: ACCOUNT };

function baseEnvelope() {
  return {
    chainIdHash: chainIdHashOf(CHAIN_ID),
    genesisHash: GENESIS,
    networkId: 0x54,
    expiryHeight: 0n,
    signerPk: SIGNER,
    nonce: 7n,
    signature: new Uint8Array(64),
  };
}

function lectkCases(): LectK1TxData[] {
  const b = baseEnvelope();
  return [
    {
      ...b,
      op: cloudT.LECTK1_OP_CREATE,
      name: 'Lemonz Demo',
      symbol: 'LEMD',
      decimals: 6,
      initialSupply: 1_000_000n,
      maxSupply: 9_000_000n,
      flags: cloudT.LECTK1_FLAG_METADATA_MUTABLE | cloudT.LECTK1_FLAG_FREEZABLE,
      iconMimeCode: 1,
      iconSha256: repeat(0x77, 32),
      description: 'Test token — not a real asset',
      creationFeeLem: ASSET_CREATION_FEE_LEM,
      inputs: [IN1],
      outputs: [OUT1],
    },
    { ...b, op: cloudT.LECTK1_OP_MINT, assetId: ASSET, toAccount: ACCOUNT, amount: 5_000n },
    { ...b, op: cloudT.LECTK1_OP_BURN, assetId: ASSET, amount: 123n },
    { ...b, op: cloudT.LECTK1_OP_TRANSFER, assetId: ASSET, toAccount: ACCOUNT, amount: 456n },
    { ...b, op: cloudT.LECTK1_OP_FREEZE, assetId: ASSET, targetAccount: ACCOUNT },
    { ...b, op: cloudT.LECTK1_OP_UNFREEZE, assetId: ASSET, targetAccount: ACCOUNT },
    {
      ...b,
      op: cloudT.LECTK1_OP_UPDATE_METADATA,
      assetId: ASSET,
      name: 'New Name',
      description: 'updated',
      iconMimeCode: 0,
      iconSha256: null,
    },
    { ...b, op: cloudT.LECTK1_OP_LOCK_METADATA, assetId: ASSET },
    { ...b, op: cloudT.LECTK1_OP_TRANSFER_OWNERSHIP, assetId: ASSET, newOwnerPk: repeat(0x66, 32) },
    { ...b, op: cloudT.LECTK1_OP_RENOUNCE_AUTHORITY, assetId: ASSET, scope: 5 },
  ];
}

describe('Wave 10 — LECTK1 golden vectors vs apps/cloud/src/tokens.ts', () => {
  it('sha256Sync matches NIST FIPS 180-4 vectors', () => {
    expect(hex(sha256Sync(utf8Encode('')))).toBe('e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855');
    expect(hex(sha256Sync(utf8Encode('abc')))).toBe('ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
    expect(hex(sha256Sync(utf8Encode('abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq')))).toBe(
      '248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1',
    );
  });

  it('chainIdHashOf + deriveAssetId match cloud bit-for-bit', () => {
    expect(hex(chainIdHashOf(CHAIN_ID))).toBe(hex(cloudT.chainIdHashOf(CHAIN_ID)));
    expect(hex(deriveAssetId(ACCOUNT, TXID))).toBe(hex(cloudT.deriveAssetId(ACCOUNT, TXID)));
  });

  it('metadata hash + short id match cloud', () => {
    const p = { name: 'Lemonz Demo', description: 'desc', iconSha256Hex: hex(repeat(0x77, 32)), iconMimeCode: 1 };
    expect(computeAssetMetadataHash(p)).toBe(cloudT.computeAssetMetadataHash(p));
    expect(computeAssetMetadataHash({ ...p, iconSha256Hex: null, iconMimeCode: 0 })).toBe(
      cloudT.computeAssetMetadataHash({ ...p, iconSha256Hex: null, iconMimeCode: 0 }),
    );
  });

  it.each(lectkCases().map((tx, i) => [cloudT.LECTK1_OP_NAMES[tx.op] ?? String(i), tx] as const))(
    'LECTK1 %s canonical bytes, sigHash, txid and encoded wire match cloud',
    (_name, tx) => {
      const cc = cloudT.canonicalLectK1(tx);
      const wc = canonicalLectK1(tx);
      expect(hex(wc)).toBe(hex(cc));
      expect(hex(lectK1SigHash(tx))).toBe(hex(cloudT.lectK1SigHash(tx)));
      expect(hex(lectK1TxidFromCanonical(tx.op, wc))).toBe(hex(cloudT.lectK1TxidFromCanonical(tx.op, cc)));
      expect(hex(encodeLectK1Tx(tx))).toBe(hex(cloudT.encodeLectK1Tx(tx)));
      // Round-trip: web parse of cloud bytes + cloud parse of web bytes.
      const parsed = parseLectK1Tx(cloudT.encodeLectK1Tx(tx));
      expect(parsed.txidHex).toBe(hex(cloudT.lectK1TxidFromCanonical(tx.op, cc)));
      const cloudParsed = cloudT.parseLectK1Tx(encodeLectK1Tx(tx));
      expect(cloudParsed.txidHex).toBe(parsed.txidHex);
    },
  );

  it('signLectK1Tx produces a strict low-S signature verified by both libs', async () => {
    const keypair = await derivePublicEd25519KeypairFromSeed('lemonz wave10 test phrase');
    const tx = lectkCases()[1]!;
    const signed = await signLectK1Tx({ ...tx, signerPk: keypair.publicKey }, keypair);
    const parsed = cloudT.parseLectK1Tx(signed.bytes);
    expect(parsed.txidHex).toBe(signed.txidHex);
    expect(await verifyEd25519(keypair.publicKey, parsed.signature, parsed.sigHash)).toBe(true);
    const res = await cloudT.verifyLectK1Signature(parsed);
    expect(res.ok).toBe(true);
  });

  it('CREATE sign derives asset_id from the creator pkh + own txid', async () => {
    const keypair = await derivePublicEd25519KeypairFromSeed('lemonz wave10 creator');
    const tx = lectkCases()[0]!;
    const signed = await signLectK1Tx({ ...tx, signerPk: keypair.publicKey }, keypair);
    expect(signed.assetId).toBe(hex(deriveAssetId(keypair.accountId, signed.txid)));
  });
});

function ammCases(): LecAmm1TxData[] {
  const b = {
    chainIdHash: chainIdHashOf(CHAIN_ID),
    genesisHash: GENESIS,
    networkId: 0x54,
    expiryHeight: 1234n,
    signerPk: SIGNER,
    nonce: 9n,
    signature: new Uint8Array(64),
    assetA: new Uint8Array(32), // native LEC sorts first
    assetB: ASSET,
  };
  return [
    { ...b, op: LECAMM1_OP_ADD_LIQUIDITY, maxA: 10_000n, maxB: 20_000n, minLp: 1n, inputs: [IN1], outputs: [OUT1] },
    { ...b, op: LECAMM1_OP_REMOVE_LIQUIDITY, lpToBurn: 500n, minAOut: 100n, minBOut: 200n, inputs: [], outputs: [OUT1] },
    { ...b, op: LECAMM1_OP_SWAP, direction: 0, amountIn: 1_000n, minAmountOut: 900n, inputs: [IN1], outputs: [OUT1] },
    { ...b, op: LECAMM1_OP_SWAP, direction: 1, amountIn: 700n, minAmountOut: 300n, inputs: [], outputs: [OUT1] },
  ];
}

describe('Wave 10 — LECAMM1 golden vectors vs apps/cloud/src/amm.ts', () => {
  it.each(ammCases().map((tx, i) => [`${cloudA.LECAMM1_OP_NAMES[tx.op]}#${i}`, tx] as const))(
    'LECAMM1 %s canonical/sigHash/txid/wire match cloud and parse round-trips',
    (_name, tx) => {
      const cc = cloudA.canonicalLecAmm1(tx);
      const wc = canonicalLecAmm1(tx);
      expect(hex(wc)).toBe(hex(cc));
      expect(hex(lecAmm1SigHash(tx))).toBe(hex(cloudA.lecAmm1SigHash(tx)));
      expect(hex(lecAmm1TxidFromCanonical(tx.op, wc))).toBe(hex(cloudA.lecAmm1TxidFromCanonical(tx.op, cc)));
      expect(hex(encodeLecAmm1Tx(tx))).toBe(hex(cloudA.encodeLecAmm1Tx(tx)));
      const parsed = parseLecAmm1Tx(cloudA.encodeLecAmm1Tx(tx));
      expect(parsed.pairIdHex).toBe(hex(cloudA.pairIdOf(tx.assetA, tx.assetB)));
      const cloudParsed = cloudA.parseLecAmm1Tx(encodeLecAmm1Tx(tx));
      expect(cloudParsed.txidHex).toBe(parsed.txidHex);
    },
  );

  it('signLecAmm1Tx signature verifies with the cloud verifier', async () => {
    const keypair = await derivePublicEd25519KeypairFromSeed('lemonz wave10 amm signer');
    const tx = { ...ammCases()[2]!, signerPk: keypair.publicKey };
    const signed = await signLecAmm1Tx(tx, keypair);
    const parsed = cloudA.parseLecAmm1Tx(signed.bytes);
    expect((await cloudA.verifyLecAmm1Signature(parsed)).ok).toBe(true);
  });

  it('BigInt AMM math matches cloud exactly (no floats)', () => {
    const values: Array<[bigint, bigint, bigint]> = [
      [1n, 997n, 1000n],
      [123_456n, 30_000_000_000n, 100_000_000n],
      [1_000_000_000n, 3_000_000_000n, 90_000_000_000n],
      [9_000_000_000_000_000n, 9_000_000_000_000_000n, 1n],
    ];
    for (const [a, b, c] of values) {
      expect(getAmountOut(a, b, c)).toBe(cloudA.getAmountOut(a, b, c));
      expect(priceImpactBps(a, b, c, getAmountOut(a, b, c))).toBe(
        cloudA.priceImpactBps(a, b, c, cloudA.getAmountOut(a, b, c)),
      );
    }
    for (const n of [0n, 1n, 2n, 3n, 15n, 16n, 99n, 10_000n, 123_456_789n, 10n ** 24n + 7n]) {
      expect(isqrt(n)).toBe(cloudA.isqrt(n));
    }
    expect(addLiquidityFirst(1_000_000n, 4_000_000n)).toEqual(cloudA.addLiquidityFirst(1_000_000n, 4_000_000n));
    expect(addLiquidityNext(5_000n, 7_000n, 100_000n, 300_000n, 50_000n)).toEqual(
      cloudA.addLiquidityNext(5_000n, 7_000n, 100_000n, 300_000n, 50_000n),
    );
    expect(removeLiquidityCalc(500n, 100_000n, 300_000n, 50_000n)).toEqual(
      cloudA.removeLiquidityCalc(500n, 100_000n, 300_000n, 50_000n),
    );
    expect(priceImpactBps(10n, 1_000n, 1_000n, getAmountOut(10n, 1_000n, 1_000n))).toBeGreaterThan(0);
    expect(pairIdHexOf('00'.repeat(32), hex(ASSET))).toBe(cloudA.pairIdHexOf('00'.repeat(32), hex(ASSET)));
  });
});

describe('Wave 10 — text + icon validation matches cloud', () => {
  it('rejects bidi/zero-width names and accepts a normal one', () => {
    expect(() => validateAssetNameBytes(utf8Encode('bad\u202Ename'))).toThrow();
    expect(() => cloudT.validateAssetNameBytes(utf8Encode('bad\u202Ename'))).toThrow();
    expect(validateAssetNameBytes(utf8Encode('  Lemonz  '))).toBe(cloudT.validateAssetNameBytes(utf8Encode('  Lemonz  ')));
  });

  it('validates symbol against ^[A-Z0-9]{2,10}$', () => {
    expect(validateAssetSymbolBytes(utf8Encode('LEMD'))).toBe('LEMD');
    expect(() => validateAssetSymbolBytes(utf8Encode('bad'))).toThrow();
    expect(() => cloudT.validateAssetSymbolBytes(utf8Encode('bad'))).toThrow();
  });

  it('description allows Persian ZWNJ but rejects controls', () => {
    const faText = 'توکن آزمایشی می‌شود';
    expect(validateAssetDescriptionBytes(utf8Encode(faText))).toBe(cloudT.validateAssetDescriptionBytes(utf8Encode(faText)));
    expect(() => validateAssetDescriptionBytes(utf8Encode('bad\u0007'))).toThrow();
  });

  it('accepts a header-valid minimal PNG and rejects SVG/JPEG/oversize', () => {
    const png = new Uint8Array([
      ...hexToBytes('89504e470d0a1a0a'),
      ...hexToBytes('0000000d49484452'),
      ...hexToBytes('00000010000000100806000000'),
      ...hexToBytes('00000000'),
      ...hexToBytes('0000000049454e44'),
      ...hexToBytes('00000000'),
    ]);
    const v = validateIconBytes(png, 'image/png');
    expect(v).toEqual(cloudT.validateIconBytes(png, 'image/png'));
    expect(v.width).toBe(16);
    expect(v.height).toBe(16);
    const svg = utf8Encode('<svg xmlns="http://www.w3.org/2000/svg"></svg>');
    expect(() => validateIconBytes(svg, 'image/svg+xml')).toThrow();
    expect(() => cloudT.validateIconBytes(svg, 'image/svg+xml')).toThrow();
    const jpeg = Uint8Array.from([0xff, 0xd8, 0xff, 0xe0, 0, 16, ...'JFIF'.split('').map((c) => c.charCodeAt(0))]);
    expect(() => validateIconBytes(jpeg)).toThrow();
    expect(() => validateIconBytes(new Uint8Array(32769))).toThrow();
  });
});

function hexToBytes(s: string): Uint8Array {
  return fromHex(s);
}
