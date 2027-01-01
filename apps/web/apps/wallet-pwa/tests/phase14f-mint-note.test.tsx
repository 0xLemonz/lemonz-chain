/**
 * Phase 14F — generic `MintNoteCircuit` mint UX + `LECMA1 MINT` (op 2) web contract.
 *
 * Locks:
 *  1. `@lec/core` `LECMA1 MINT` wire helpers (`lecma1MintBodyDigest`,
 *     `encodeLecma1MintBody`, `encodeMintNoteBundle`, `parseMintNoteHead`) are
 *     BIT-FOR-BIT identical to `apps/cloud/src/shielded-v3.ts` (cross-checked directly
 *     against Cloud's `parseLecma1` / `parseMintNoteBundle` / `checkLecma1MintPolicy`).
 *  2. `buildLecma1MintWitness` + `encodeSignedLecma1Mint` build the real 368 B `LEMW3`
 *     witness, pending `cm3` note (`rho = 0`) and signed envelope accepted by Cloud.
 *  3. `ShieldedProverClient.prove(..., 'mint_note')` posts `circuit: 'mint_note'` and
 *     resolves the 264-byte embedded mint bundle.
 *  4. `Owner controls` (EN + FA) renders the Mint form cleanly and the outdated
 *     "501 E-1114 / not deployed yet" honesty notes are gone.
 */
import { describe, expect, it } from 'vitest';
import fs from 'node:fs';
import path from 'node:path';
import { renderToStaticMarkup } from 'react-dom/server';
import * as core from '@lec/core';
import * as cloud from '../../../../cloud/src/shielded-v3';
import { frToLe32, leHexToFrCanonical } from '../../../packages/core/src/poseidon1-bn254';
import { buildLecma1MintWitness, encodeSignedLecma1Mint } from '../src/shielded-v3-witness';
import { TokensScreen } from '../src/tokens-screens';
import { ShieldedProverClient, type ProverWorkerLike } from '../src/prover-client';

const REPO = path.resolve(process.cwd(), '../..');
const MASP_FIX = path.join(REPO, 'apps/cloud/tests/fixtures/masp-v3');
const META = JSON.parse(fs.readFileSync(path.join(MASP_FIX, 'meta.json'), 'utf8')) as {
  chain_id: string;
  genesis_hash_hex: string;
  chain_id_hash_hex: string;
  asset_id_hex: string;
  creator_pubkey_hex: string;
  decimals: number;
  symbol: string;
};
const MINT_META = JSON.parse(fs.readFileSync(path.join(MASP_FIX, 'mint_meta.json'), 'utf8')) as {
  chain_id: string;
  genesis_hash_hex: string;
  chain_id_hash_hex: string;
  owner_pk_le_hex: string;
  mint: {
    asset_id_hex: string;
    amount: string;
    mint_body_digest_hex: string;
    ext_data_hash_le_hex: string;
    mint_bundle_sha256: string;
  };
};
const LECMA1_MINT_FIXTURE = new Uint8Array(fs.readFileSync(path.join(MASP_FIX, 'lecma1_mint.bin')));

function hexToBytes(hex: string): Uint8Array {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return out;
}
function bytesToHex(b: Uint8Array): string {
  let s = '';
  for (const x of b) s += x.toString(16).padStart(2, '0');
  return s;
}
function leHexToBigInt(hex: string): bigint {
  const b = hexToBytes(hex);
  let v = 0n;
  for (let i = b.length - 1; i >= 0; i--) v = (v << 8n) | BigInt(b[i]!);
  return v;
}
function bigIntToLeHex(v: bigint, len = 32): string {
  const out = new Uint8Array(len);
  let x = v;
  for (let i = 0; i < len; i++) {
    out[i] = Number(x & 0xffn);
    x >>= 8n;
  }
  return bytesToHex(out);
}

describe('Phase 14F — LECMA1 MINT wire codec cross-checked against apps/cloud/src/shielded-v3.ts', () => {
  it('reproduces the cloud Phase 14F MINT fixture bundle, body digest and ext_mint bit-for-bit', () => {
    const parsed = cloud.parseLecma1(LECMA1_MINT_FIXTURE);
    expect(parsed.op).toBe(cloud.LECMA1_OP_MINT);
    expect(parsed.opName).toBe('MINT');
    const body = parsed.body as cloud.ParsedLecma1Mint;
    expect(body.mintBundle.length).toBe(264);

    // Our strict header parser reads the cloud fixture exactly.
    const head = core.parseMintNoteHead(body.mintBundle);
    expect(head.poolIn).toBe(BigInt(MINT_META.mint.amount));
    expect(bytesToHex(head.assetId)).toBe(MINT_META.mint.asset_id_hex);
    expect(bytesToHex(head.extDataHash)).toBe(MINT_META.mint.ext_data_hash_le_hex);

    // encodeMintNoteBundle reproduces the cloud fixture bundle byte-for-byte.
    const reencoded = core.encodeMintNoteBundle({
      poolIn: head.poolIn,
      proof: head.proof,
      cmOut: head.cmOut,
      assetId: head.assetId,
      extDataHash: head.extDataHash,
    });
    expect(bytesToHex(reencoded)).toBe(bytesToHex(body.mintBundle));

    // lecma1MintBodyDigest + computeMintExtV3 match the cloud function + fixture meta.
    const chainIdHash = hexToBytes(MINT_META.chain_id_hash_hex);
    expect(bytesToHex(chainIdHash)).toBe(META.chain_id_hash_hex);
    const genesis = hexToBytes(MINT_META.genesis_hash_hex);
    const assetId = hexToBytes(MINT_META.mint.asset_id_hex);
    const amount = BigInt(MINT_META.mint.amount);
    const ourDigest = core.lecma1MintBodyDigest({
      chainIdHash,
      genesisHash: genesis,
      networkId: 0x54,
      expiryHeight: 0n,
      assetId,
      amount,
    });
    expect(bytesToHex(ourDigest)).toBe(MINT_META.mint.mint_body_digest_hex);
    expect(bytesToHex(cloud.lecma1MintBodyDigest({
      chainIdHash,
      genesisHash: genesis,
      networkId: 0x54,
      expiryHeight: 0n,
      assetId,
      amount,
    }))).toBe(bytesToHex(ourDigest));
    const ourExt = core.computeMintExtV3(genesis, ourDigest, assetId, amount);
    expect(bigIntToLeHex(ourExt)).toBe(MINT_META.mint.ext_data_hash_le_hex);
    expect(ourExt).toBe(cloud.computeMintExtV3(genesis, ourDigest, assetId, amount));

    // encodeLecma1MintBody matches cloud `encodeLecma1OpBody(LECMA1_OP_MINT, …)`.
    const ourBody = core.encodeLecma1MintBody({ assetId: body.assetId, amount: body.amount, mintBundle: body.mintBundle });
    const cloudBody = cloud.encodeLecma1OpBody(cloud.LECMA1_OP_MINT, {
      assetId: body.assetId,
      amount: body.amount,
      mintBundle: body.mintBundle,
    });
    expect(bytesToHex(ourBody)).toBe(bytesToHex(cloudBody));

    // Envelope built by our core equals the cloud encoder with the same signature.
    const ourEnv = core.encodeLecma1Envelope({
      op: core.LECMA1_OP_MINT,
      chainIdHash: parsed.chainIdHash,
      genesisHash: parsed.genesisHash,
      networkId: parsed.networkId,
      expiryHeight: parsed.expiryHeight,
      body: ourBody,
      signature: parsed.signature,
    });
    expect(bytesToHex(ourEnv)).toBe(bytesToHex(LECMA1_MINT_FIXTURE));
    expect(bytesToHex(core.lecma1SigningDigest(core.LECMA1_OP_MINT, parsed.canonicalBytes))).toBe(
      bytesToHex(parsed.signingDigest),
    );
  });

  it('builds the LEMW3 token-mint witness, pending cm3 note and signed LECMA1 MINT envelope accepted by Cloud policy', async () => {
    const built = buildLecma1MintWitness({
      assetIdHex: MINT_META.mint.asset_id_hex,
      amount: BigInt(MINT_META.mint.amount),
      recipientOwnerPkHex: MINT_META.owner_pk_le_hex,
      chainId: MINT_META.chain_id,
      genesisHashHex: MINT_META.genesis_hash_hex,
      assetSymbol: 'LEMON',
      assetDecimals: 2,
      nowSec: 1_800_000_000,
    });
    expect(built.witness.length).toBe(368);
    expect(new TextDecoder().decode(built.witness.subarray(0, 5))).toBe('LEMW3');
    // fields: pool_in u64le at 8, asset_id at 16, genesis at 48, auth at 80, out0 at 224, out1 at 296.
    const w = built.witness;
    const dv = new DataView(w.buffer, w.byteOffset, w.byteLength);
    expect(dv.getBigUint64(8, true)).toBe(BigInt(MINT_META.mint.amount));
    expect(bytesToHex(w.subarray(16, 48))).toBe(MINT_META.mint.asset_id_hex);
    expect(bytesToHex(w.subarray(48, 80))).toBe(MINT_META.genesis_hash_hex);
    expect(bytesToHex(w.subarray(80, 112))).toBe(MINT_META.mint.mint_body_digest_hex);
    expect(dv.getBigUint64(224, true)).toBe(BigInt(MINT_META.mint.amount));
    expect(bytesToHex(w.subarray(232, 264))).toBe(MINT_META.owner_pk_le_hex);
    expect(dv.getBigUint64(296, true)).toBe(0n);
    expect(bigIntToLeHex(built.extDataHash)).toBe(MINT_META.mint.ext_data_hash_le_hex);
    expect(bytesToHex(built.mintBodyDigest)).toBe(MINT_META.mint.mint_body_digest_hex);

    // Pending cm3 note: rho = 0, cm = hashCm3(asset_tag, amount, owner, 0, rcm), full asset metadata.
    const note = built.note;
    expect(note.note_version).toBe(3);
    expect(note.status).toBe('pending');
    expect(note.source).toBe('mint_v3');
    expect(note.rho_hex).toBe('0'.repeat(64));
    expect(note.value_lem).toBe(MINT_META.mint.amount);
    expect(note.owner_pk_hex).toBe(MINT_META.owner_pk_le_hex);
    expect(note.asset_id_hex).toBe(MINT_META.mint.asset_id_hex);
    expect(note.asset_symbol).toBe('LEMON');
    expect(note.asset_decimals).toBe(2);
    const rcm = leHexToFrCanonical(note.rcm_hex)!;
    const owner = leHexToFrCanonical(MINT_META.owner_pk_le_hex)!;
    expect(bytesToHex(frToLe32(core.hashCm3(built.assetTag, BigInt(MINT_META.mint.amount), owner, 0n, rcm)))).toBe(
      note.cm_hex,
    );

    // Embed a dummy 128-byte proof with our cm outputs + ext, encode the envelope with our
    // builder, and let the CLOUD parser + checkLecma1MintPolicy validate the wire.
    const rcm1 = leHexToFrCanonical(bytesToHex(w.subarray(336, 368)))!;
    const cm0 = core.hashCm3(built.assetTag, BigInt(MINT_META.mint.amount), owner, 0n, rcm);
    const cm1 = core.hashCm3(built.assetTag, 0n, owner, 0n, rcm1);
    const dummyProof = new Uint8Array(128).fill(0x11);
    const mintBundle = core.encodeMintNoteBundle({
      poolIn: BigInt(MINT_META.mint.amount),
      proof: dummyProof,
      cmOut: [frToLe32(cm0), frToLe32(cm1)],
      assetId: w.subarray(16, 48).slice(),
      extDataHash: built.extDataHash,
    });
    let signedDigest: Uint8Array | null = null;
    const tx = await encodeSignedLecma1Mint({
      assetIdHex: MINT_META.mint.asset_id_hex,
      amount: BigInt(MINT_META.mint.amount),
      mintBundle,
      chainId: MINT_META.chain_id,
      genesisHashHex: MINT_META.genesis_hash_hex,
      sign: async (digest) => {
        signedDigest = digest;
        return new Uint8Array(64).fill(0x22);
      },
    });
    expect(signedDigest).not.toBeNull();
    const cloudParsed = cloud.parseLecma1(tx);
    expect(cloudParsed.op).toBe(cloud.LECMA1_OP_MINT);
    expect(cloudParsed.opName).toBe('MINT');
    expect(bytesToHex(cloudParsed.signingDigest)).toBe(bytesToHex(signedDigest!));
    expect(bytesToHex(cloudParsed.chainIdHash)).toBe(MINT_META.chain_id_hash_hex);
    const cloudBody = cloudParsed.body as cloud.ParsedLecma1Mint;
    expect(bytesToHex(cloudBody.assetId)).toBe(MINT_META.mint.asset_id_hex);
    expect(cloudBody.amount).toBe(BigInt(MINT_META.mint.amount));
    expect(bytesToHex(cloudBody.mintBundle)).toBe(bytesToHex(mintBundle));
    const parsedMint = cloud.parseMintNoteBundle(cloudBody.mintBundle);
    expect(() =>
      cloud.checkLecma1MintPolicy(parsedMint, {
        genesisHash: hexToBytes(MINT_META.genesis_hash_hex),
        chainIdHash: hexToBytes(MINT_META.chain_id_hash_hex),
        networkId: 0x54,
        expiryHeight: 0n,
        assetId: hexToBytes(MINT_META.mint.asset_id_hex),
        amount: BigInt(MINT_META.mint.amount),
      }),
    ).not.toThrow();

    // Local fail-closed checks.
    expect(() =>
      buildLecma1MintWitness({
        assetIdHex: MINT_META.mint.asset_id_hex,
        amount: 0n,
        recipientOwnerPkHex: MINT_META.owner_pk_le_hex,
        chainId: MINT_META.chain_id,
        genesisHashHex: MINT_META.genesis_hash_hex,
      }),
    ).toThrow();
    expect(() =>
      buildLecma1MintWitness({
        assetIdHex: '0'.repeat(64),
        amount: 1n,
        recipientOwnerPkHex: MINT_META.owner_pk_le_hex,
        chainId: MINT_META.chain_id,
        genesisHashHex: MINT_META.genesis_hash_hex,
      }),
    ).toThrow();
  });
});

describe('Phase 14F — prover client mint_note circuit routing', () => {
  it('posts circuit=mint_note with the 368 B witness and resolves the 264 B bundle', async () => {
    const posted: Array<Record<string, unknown>> = [];
    let onmessage: ((ev: MessageEvent) => void) | null = null;
    let terminated = 0;
    const fake: ProverWorkerLike = {
      postMessage(message: unknown) {
        posted.push(message as Record<string, unknown>);
      },
      terminate() {
        terminated += 1;
      },
      onmessage: null,
      onerror: null,
    };
    const client = new ShieldedProverClient({ workerFactory: () => fake });
    const witness = new Uint8Array(368);
    witness.set(new TextEncoder().encode('LEMW3'), 0);
    const p = client.prove(witness, () => {}, 'mint_note');
    expect(posted).toHaveLength(1);
    expect(posted[0]!.circuit).toBe('mint_note');
    expect(posted[0]!.version).toBe(3);
    expect((posted[0]!.witness as ArrayBuffer).byteLength).toBe(368);
    onmessage = fake.onmessage;
    // attach handler was set synchronously by prove() on the fake worker object
    const bundle = new Uint8Array(264).fill(0x33);
    fake.onmessage?.({ data: { id: posted[0]!.id, type: 'done', bundle: bundle.buffer, elapsedMs: 5 } } as MessageEvent);
    void onmessage;
    const got = await p;
    expect(got.length).toBe(264);
    expect(terminated).toBe(1);
  });
});

const CREATOR_KEY = {
  asset_id_hex: MINT_META.mint.asset_id_hex,
  seed_hex: '11'.repeat(32),
  creator_ot_pk_hex: '22'.repeat(32),
  symbol: 'LEMON',
  decimals: 2,
  max_supply: '1000000',
  created_at: 1_800_000_000,
};

function renderTokens(lang: 'en' | 'fa', subTab: 'create' | 'manage'): string {
  return renderToStaticMarkup(
    <TokensScreen
      lang={lang}
      transport={null as never}
      liveNode={null}
      notes={[]}
      shieldedIdentity={{ nkHex: '11'.repeat(32), ownerPkHex: MINT_META.owner_pk_le_hex }}
      otAddresses={[]}
      creatorKeys={[CREATOR_KEY]}
      onApplyNotes={async () => true}
      onSaveCreatorKey={async () => true}
      onFetchLeaves={async () => ({ leaves: [], noteRoot: '' }) as never}
      blocked={false}
      initialSubTab={subTab}
      networkId={0x54}
    />,
  );
}

describe('Phase 14F — Owner controls Mint form + updated honesty notes (EN + FA)', () => {
  it('EN: renders the Mint section per token with amount, recipient (default self) and button; old 501 note is gone', () => {
    const html = renderTokens('en', 'manage');
    expect(html).toContain('data-testid="token-manage-card"');
    expect(html).toContain('data-testid="token-manage-mint-section"');
    expect(html).toContain('data-testid="token-manage-mint-amount"');
    expect(html).toContain('data-testid="token-manage-mint-recipient"');
    expect(html).toContain('data-testid="token-manage-mint-button"');
    expect(html).toContain('Mint LEMON private tokens (MINT / LECMA1 op 2)');
    expect(html).toContain('Recipient — zuot1…/zu21… (blank = self)');
    expect(html).toContain('max_supply');
    expect(html).toContain('token-manage-renounce');
    expect(html).toContain('token-manage-transfer');
    // Old outdated honesty note is gone; new truthful note present.
    expect(html).not.toContain('501 E-1114');
    expect(html).not.toContain('not deployed yet');
    expect(html).toContain('data-testid="token-manage-mint-note"');
    expect(html).toContain('MINT (op 2) is live and verified on chain');
    expect(html).toContain('verify_mint_note');
    expect(html).toContain('UNKNOWN_MASP_ASSET');
    expect(html).toContain('MAX_SUPPLY_EXCEEDED');
    expect(html).toContain('MINT_NOT_AUTHORIZED');
  });

  it('FA (RTL): renders the Persian Mint section and updated honesty notes without any 501 claim', () => {
    const html = renderTokens('fa', 'manage');
    expect(html).toContain('data-testid="token-manage-mint-section"');
    expect(html).toContain('data-testid="token-manage-mint-amount"');
    expect(html).toContain('data-testid="token-manage-mint-button"');
    expect(html).toContain('ضرب (Mint)');
    expect(html).toContain('ضرب توکن خصوصی LEMON (MINT / LECMA1 op 2)');
    expect(html).not.toContain('501 E-1114');
    expect(html).not.toContain('هنوز روی لبه مستقر نیست');
    expect(html).toContain('زنده و تأییدشده روی زنجیره');
  });

  it('Create tab honesty banner now says MINT is live instead of claiming 501 E-1114', () => {
    for (const lang of ['en', 'fa'] as const) {
      const html = renderTokens(lang, 'create');
      expect(html).toContain('data-testid="token-create-card"');
      expect(html).toContain('data-testid="token-create-honesty"');
      expect(html).not.toContain('501 E-1114');
      expect(html).not.toContain('not deployed yet');
      expect(html).not.toContain('هنوز مستقر نیست');
      if (lang === 'en') expect(html).toContain('Minting (MINT / op 2) is now live and verified on chain');
      else expect(html).toContain('ضرب توکن (MINT / op 2) اکنون زنده و تأییدشده روی زنجیره است');
    }
  });
});
