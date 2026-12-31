/**
 * Phase 14D — MASP v3 codec golden-vector tests.
 *
 * Verifies the web-side `LECW3` / `LECW3F` / `LEMW3` witness encoders and the v3
 * hash bindings bit-for-bit against the Phase 14B Rust golden fixtures
 * (`crates/lec-groth16-shielded/fixtures/`) and the Phase 14C `LECMA1` fixture meta.
 */
import { describe, expect, it } from 'vitest';
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import {
  ACTION_KIND_BURN,
  ACTION_KIND_TRANSFER,
  FEE_BURN_LEM,
  LECMA1_OP_CREATE_ASSET,
  LECW3F_K2_BYTES,
  LECW3_K2_BYTES,
  LEMW3_BYTES,
  computeAssetMetadataHashV3,
  computeExtDataHashV3,
  computeFeeExtV3,
  computeVoucherDigestV3,
  deriveAssetTagV3,
  encodeLecw3FeeK2,
  encodeLecw3K2,
  encodeLecma1CreateBody,
  encodeLecma1Envelope,
  encodeLemw3,
  extHashTransferNullV3,
  hashCm3,
  lecma1CreateDigest,
  chainIdHashOfV3,
  type ActionWitnessV3Input,
} from '../src/index';
import { buildMerklePath, hashCm, frToLeHex, leHexToFrCanonical, emptyRootsBn254, NCT_DEPTH } from '../../core/src/poseidon1-bn254';

const REPO = path.resolve(__dirname, '../../../../..');
const FIX = path.join(REPO, 'crates/lec-groth16-shielded/fixtures');
const META = path.join(REPO, 'apps/cloud/tests/fixtures/masp-v3/meta.json');

function hexToBytes(hex: string): Uint8Array {
  const h = hex.trim();
  const out = new Uint8Array(h.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(h.slice(i * 2, i * 2 + 2), 16);
  return out;
}
function bytesToHex(b: Uint8Array): string {
  let s = '';
  for (const x of b) s += x.toString(16).padStart(2, '0');
  return s;
}
function sha256Hex(text: string): string {
  return crypto.createHash('sha256').update(text, 'utf8').digest('hex');
}

const OWNER_PK_HEX = '94771768cd5542ab6bf691c59b0ad87293cbec2444863c9bc1932b9a9bf58f18';
const OWNER_PK = leHexToFrCanonical(OWNER_PK_HEX)!;
const NK = 7n;
const UNIT = 100_000_000n;

function emptyRoot(): bigint {
  return emptyRootsBn254()[NCT_DEPTH]!;
}

function spendStatic(args: {
  assetTag: bigint;
  valueIn: bigint;
  valueOut: bigint;
  index: number;
  rcmIn: bigint;
  rho: bigint;
  rcmOut: bigint;
}): ActionWitnessV3Input {
  const cmIn = hashCm3(args.assetTag, args.valueIn, OWNER_PK, args.rho, args.rcmIn);
  const leaves: bigint[] = new Array<bigint>(args.index + 1).fill(0n);
  leaves[args.index] = cmIn;
  const { path: merklePath, root } = buildMerklePath(leaves, args.index);
  return {
    isDummy: false,
    isStatic: true,
    isLegacy: false,
    anchor: root,
    assetIn: args.assetTag,
    valueIn: args.valueIn,
    valueOut: args.valueOut,
    rcmIn: args.rcmIn,
    ownerPkIn: OWNER_PK,
    nk: NK,
    rho: args.rho,
    merklePath,
    merkleIndex: args.index,
    rcmOut: args.rcmOut,
    ownerPkOut: OWNER_PK,
    assetOut: args.assetTag,
    d: 0n,
  };
}

function dummy(assetTag: bigint, valueOut: bigint, rcmOut: bigint): ActionWitnessV3Input {
  return {
    isDummy: true,
    isStatic: false,
    isLegacy: false,
    anchor: emptyRoot(),
    assetIn: 0n,
    valueIn: 0n,
    valueOut,
    rcmIn: 0n,
    ownerPkIn: 0n,
    nk: 0n,
    rho: 0n,
    merklePath: new Array<bigint>(NCT_DEPTH).fill(0n),
    merkleIndex: 0,
    rcmOut,
    ownerPkOut: OWNER_PK,
    assetOut: assetTag,
    d: 0n,
  };
}

describe('Phase 14D — MASP v3 golden vectors (web codec ↔ Rust fixtures)', () => {
  it('hashCm3 matches the §3.11 golden vectors (LEC + sample token)', () => {
    expect(frToLeHex(hashCm3(0n, 1000n, OWNER_PK, 5n, 6n))).toBe(
      'bc833719693ff2eda88c3921f21fb2db602ef891d7f1a99e1e61f3e139547f17',
    );
    const tag = deriveAssetTagV3(
      hexToBytes(sha256Hex('LEC_SAMPLE_OT_PK_V3')),
      hexToBytes(sha256Hex('LEC_SAMPLE_SALT_V3')),
      hexToBytes(sha256Hex('LEC_ASSET_META_V1\0sample')),
    );
    expect(frToLeHex(tag)).toBe('e2da5a665287526fba7149ea9ef1a32daa53ef20562055b42014446b359e7912');
    expect(frToLeHex(hashCm3(tag, 1000n, OWNER_PK, 5n, 6n))).toBe(
      '9fc4fa69706f7368dd02acff02805625cdb49a185c3c05411e7c00c08fd4ab2e',
    );
  });

  it('ext_data_hash_v3 TRANSFER null + BURN sample match golden', () => {
    expect(frToLeHex(extHashTransferNullV3())).toBe('a2ea8d746addc4f8d5c9223f58db927952466f0b873a2059ff961b42b8114714');
    const sampleAsset = 'e2da5a665287526fba7149ea9ef1a32daa53ef20562055b42014446b359e7912';
    const burn = computeExtDataHashV3({
      actionKind: ACTION_KIND_BURN,
      assetId: hexToBytes(sampleAsset),
      poolOut: 250_000_000n,
      deadlineHeight: 0n,
    });
    expect(frToLeHex(burn)).toBe('62b71735e179d613e2548fd0af1778de8acba1826944fc1f5c55c94411805b1a');
    void ACTION_KIND_TRANSFER;
  });

  it('LECW3 transfer (LEC) witness is byte-identical to lecw3_k2_transfer_lec.hex', () => {
    const w = encodeLecw3K2({
      poolOut: 0n,
      deadlineHeight: 0n,
      assetId: new Uint8Array(32),
      actions: [
        spendStatic({ assetTag: 0n, valueIn: 10n * UNIT, valueOut: 650_000_000n, index: 7, rcmIn: 2011n, rho: 4011n, rcmOut: 5011n }),
        dummy(0n, 350_000_000n, 5012n),
      ],
    });
    expect(w.length).toBe(LECW3_K2_BYTES);
    expect(bytesToHex(w)).toBe(fs.readFileSync(path.join(FIX, 'lecw3_k2_transfer_lec.hex'), 'utf8').trim());
  });

  it('LECW3 token transfer witness is byte-identical to lecw3_k2_transfer_token.hex', () => {
    const tag = leHexToFrCanonical('e2da5a665287526fba7149ea9ef1a32daa53ef20562055b42014446b359e7912')!;
    const w = encodeLecw3K2({
      poolOut: 0n,
      deadlineHeight: 0n,
      assetId: new Uint8Array(32),
      actions: [
        spendStatic({ assetTag: tag, valueIn: 10n * UNIT, valueOut: 650_000_000n, index: 7, rcmIn: 2021n, rho: 4021n, rcmOut: 5021n }),
        dummy(tag, 350_000_000n, 5022n),
      ],
    });
    expect(bytesToHex(w)).toBe(fs.readFileSync(path.join(FIX, 'lecw3_k2_transfer_token.hex'), 'utf8').trim());
  });

  it('LECW3F fee-burn witness is byte-identical to lecw3f_k2_fee_burn.hex', () => {
    const createDigest = hexToBytes(sha256Hex('LEC_SAMPLE_CREATE_DIGEST_V3'));
    const iconSha = hexToBytes(sha256Hex('LEC_SAMPLE_ICON_V3'));
    const sampleAsset = hexToBytes('e2da5a665287526fba7149ea9ef1a32daa53ef20562055b42014446b359e7912');
    const w = encodeLecw3FeeK2({
      deadlineHeight: 0n,
      createDigest,
      createdAssetId: sampleAsset,
      iconSha256: iconSha,
      actions: [
        spendStatic({ assetTag: 0n, valueIn: 10n * UNIT, valueOut: 500_000_000n, index: 7, rcmIn: 2061n, rho: 4061n, rcmOut: 5061n }),
        dummy(0n, 0n, 5062n),
      ],
    });
    expect(w.length).toBe(LECW3F_K2_BYTES);
    expect(bytesToHex(w)).toBe(fs.readFileSync(path.join(FIX, 'lecw3f_k2_fee_burn.hex'), 'utf8').trim());
    void FEE_BURN_LEM;
  });

  it('LEMW3 faucet voucher witness is byte-identical to lemw3_faucet.hex', () => {
    const genesis = hexToBytes('997ac206c5c151922e4346b7c9fa77787a9c9d9ef393688d62cccc7503ba0c64');
    const authDigest = computeVoucherDigestV3(genesis, 42n, 1_000_000_000n, 10_000n);
    const faucetPk = hexToBytes(sha256Hex('LEC_SAMPLE_FAUCET_PK_V3'));
    const voucherSig = new Uint8Array(64);
    voucherSig.set(hexToBytes(sha256Hex('LEC_SAMPLE_VOUCHER_SIG_V3_A')), 0);
    voucherSig.set(hexToBytes(sha256Hex('LEC_SAMPLE_VOUCHER_SIG_V3_B')), 32);
    const w = encodeLemw3({
      poolIn: 1_000_000_000n,
      assetId: new Uint8Array(32),
      genesisHash: genesis,
      authDigest,
      nonce: 42n,
      expiryHeight: 10_000n,
      faucetPk,
      voucherSig,
      outputs: [
        { value: 600_000_000n, ownerPk: OWNER_PK, rcm: 7011n },
        { value: 400_000_000n, ownerPk: OWNER_PK, rcm: 7012n },
      ],
    });
    expect(w.length).toBe(LEMW3_BYTES);
    expect(bytesToHex(w)).toBe(fs.readFileSync(path.join(FIX, 'lemw3_faucet.hex'), 'utf8').trim());
  });

  it('LECMA1 CREATE_ASSET digest + body reproduce the Phase 14C fixture meta', () => {
    const meta = JSON.parse(fs.readFileSync(META, 'utf8')) as Record<string, string | number>;
    const creatorOtPk = hexToBytes(String(meta.creator_pubkey_hex));
    const creationSalt = hexToBytes(String(meta.creation_salt_hex));
    const genesis = hexToBytes(String(meta.genesis_hash_hex));
    const chainIdHash = chainIdHashOfV3(String(meta.chain_id));
    expect(bytesToHex(chainIdHash)).toBe(String(meta.chain_id_hash_hex));
    const utf8 = new TextEncoder();
    const nameBytes = utf8.encode(String(meta.name));
    const symbolBytes = utf8.encode(String(meta.symbol));
    const descriptionBytes = utf8.encode(String(meta.description));
    const metaHash = computeAssetMetadataHashV3({ name: String(meta.name), description: String(meta.description), iconSha256Hex: null, iconMimeCode: 0 });
    expect(bytesToHex(metaHash)).toBe(String(meta.metadata_hash_hex));
    const tag = deriveAssetTagV3(creatorOtPk, creationSalt, metaHash);
    expect(frToLeHex(tag)).toBe(String(meta.asset_id_hex));
    const digest = lecma1CreateDigest({
      chainIdHash,
      genesisHash: genesis,
      networkId: 0x54,
      expiryHeight: 0n,
      creatorOtPk,
      creationSalt,
      nonce: 1n,
      decimals: Number(meta.decimals),
      flags: Number(meta.flags),
      initialSupply: 0n,
      maxSupply: BigInt(String(meta.max_supply)),
      iconMime: 0,
      iconSha256: new Uint8Array(32),
      nameBytes,
      symbolBytes,
      descriptionBytes,
    });
    expect(bytesToHex(digest)).toBe(String(meta.create_digest_hex));

    const feeExt = computeFeeExtV3(digest, hexToBytes(String(meta.asset_id_hex)), new Uint8Array(32));
    expect(feeExt).toBeGreaterThan(0n);

    // Full 737-byte LECMA1 envelope length matches the fixture byte-for-byte with the fixture fee bundle.
    const fee = fs.readFileSync(path.join(REPO, 'apps/cloud/tests/fixtures/masp-v3/lecma1_fee_burn.bin'));
    const body = encodeLecma1CreateBody({
      creatorOtPk,
      creationSalt,
      nonce: 1n,
      nameBytes,
      symbolBytes,
      decimals: Number(meta.decimals),
      flags: Number(meta.flags),
      initialSupply: 0n,
      maxSupply: BigInt(String(meta.max_supply)),
      iconMime: 0,
      iconSha256: new Uint8Array(32),
      descriptionBytes,
      feeBundle: new Uint8Array(fee),
      hasMint: false,
    });
    const fixture = fs.readFileSync(path.join(REPO, 'apps/cloud/tests/fixtures/masp-v3/lecma1_create.bin'));
    expect(body.length).toBe(fixture.length - 58 - 64 - 4);
    // Canonical bytes (header+body) — compare directly with the fixture's first bytes.
    const env = encodeLecma1Envelope({
      op: LECMA1_OP_CREATE_ASSET,
      chainIdHash,
      genesisHash: genesis,
      networkId: 0x54,
      expiryHeight: 0n,
      body,
      signature: new Uint8Array(64),
    });
    expect(bytesToHex(env.slice(0, 58 + body.length))).toBe(bytesToHex(new Uint8Array(fixture).slice(0, 58 + body.length)));
  });

  it('hashCm legacy still matches the v1 golden (unchanged primitive)', () => {
    expect(frToLeHex(hashCm(1000n, OWNER_PK, 5n, 6n))).toBe('63510a2206718dfcbb2e34bd46edf5374bb3855c5cc2342b37afe86fa5560f03');
  });
});
