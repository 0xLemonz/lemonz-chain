/**
 * Phase 14F — one-off fixture generator for the `LECMA1 MINT` (op 2) and
 * `LECMA1 CREATE_ASSET (has_mint = 1)` acceptance paths.
 *
 * Builds **real** embedded 264 B `MintNoteCircuit` bundles (proved offline with the
 * Rust `prove_mint_note_fixture` example against the pinned `vk_mint_v3.bin`) and,
 * for the create-with-initial-supply fixture, a **real** 5 LEC `FEE_BURN` `LECS3`
 * proof bound to that create (`tools/prove-fee-burn.mjs` + prover-wasm v3).
 *
 * Output (apps/cloud/tests/fixtures/masp-v3/):
 *   - `lecma1_mint.bin`             — LECMA1 MINT (op 2) for the existing `lecma1_create.bin`
 *                                     asset (LEMON, max_supply 1,000,000), amount 250,000.
 *   - `lecma1_create_mint.bin`      — LECMA1 CREATE_ASSET (has_mint=1, initial_supply 500,000).
 *   - `mint_meta.json`              — asset ids, digests, txids, embedded bundle hashes.
 *
 * Run once (offline, ~8 s; build the Rust mint prover first):
 *   `cargo build -p lec-groth16-shielded --release --offline --example prove_mint_note_fixture`
 *   `./node_modules/.bin/vite-node tools/gen-phase14c-mint-fixture.ts`
 * (if vite-node cannot resolve localhost in a sandbox, bundle + run with esbuild instead:
 *   `./node_modules/.bin/esbuild tools/gen-phase14c-mint-fixture.ts --bundle --platform=node --format=esm --outfile=tools/.gen.tmp.mjs && node tools/.gen.tmp.mjs && rm tools/.gen.tmp.mjs`)
 */
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

import {
  LECMA1_OP_CREATE_ASSET,
  LECMA1_OP_MINT,
  computeMintExtV3,
  encodeLecma1,
  encodeLecma1CreateBody,
  encodeLecma1OpBody,
  lecma1CreateDigest,
  lecma1MintBodyDigest,
  parseLecma1,
  validateLecma1Create,
  type ParsedLecma1,
} from '../src/shielded-v3';
import { chainIdHashOf, computeAssetMetadataHash } from '../src/tokens';
import { sha256, toHex, utf8Encode, fromHex } from '../src/crypto';
import { frToLe32 } from '../src/poseidon-bn254';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const CLOUD_ROOT = path.resolve(HERE, '..');
const REPO_ROOT = path.resolve(CLOUD_ROOT, '../..');
const FIX_DIR = path.join(REPO_ROOT, 'crates/lec-groth16-shielded/fixtures');
const OUT_DIR = path.join(CLOUD_ROOT, 'tests/fixtures/masp-v3');
const PK_V3_PATH = path.join(REPO_ROOT, 'research/params/proving_key/pk2_v3_compressed.bin');
const PK_MINT_PATH = path.join(REPO_ROOT, 'research/params/proving_key/pk_mint_v3_compressed.bin');
const RUST_MINT_PROVER = path.join(REPO_ROOT, 'target/release/examples/prove_mint_note_fixture');

/** Canonical `Fr` LE hex of `P(0x04, [7])` (manifest_v3 golden `owner_pk_7_le_hex`). */
const OWNER_PK_LE_HEX = '94771768cd5542ab6bf691c59b0ad87293cbec2444863c9bc1932b9a9bf58f18';
const RCM_0 = '1000001';
const RCM_1 = '2000002';
const MINT_SEED_0 = '14020001';
const MINT_SEED_1 = '14020002';

function proveMintNote(args: {
  assetIdHex: string;
  poolIn: bigint;
  ext: bigint;
  v0: bigint;
  v1: bigint;
  seed: string;
  outName: string;
}): Uint8Array {
  const outPath = path.join(OUT_DIR, args.outName);
  const extLe = toHex(frToLe32(args.ext));
  console.log(
    execFileSync(
      RUST_MINT_PROVER,
      [
        PK_MINT_PATH,
        args.assetIdHex,
        args.poolIn.toString(),
        extLe,
        args.v0.toString(),
        OWNER_PK_LE_HEX,
        toHex(frToLe32(BigInt(RCM_0))),
        args.v1.toString(),
        OWNER_PK_LE_HEX,
        toHex(frToLe32(BigInt(RCM_1))),
        args.seed,
        outPath,
      ],
      { encoding: 'utf8', stdio: ['ignore', 'pipe', 'inherit'] },
    ).trim(),
  );
  const bundle = new Uint8Array(fs.readFileSync(outPath));
  if (bundle.length !== 264) throw new Error(`mint bundle ${args.outName} is ${bundle.length} B != 264`);
  return bundle;
}

function signWithSeed(seed: Uint8Array, digest: Uint8Array): { priv: crypto.KeyObject; pub: Uint8Array } {
  const pkcs8 = Buffer.concat([
    Buffer.from('302e020100300506032b657004220420', 'hex'),
    Buffer.from(seed),
  ]);
  const priv = crypto.createPrivateKey({ key: pkcs8, format: 'der', type: 'pkcs8' });
  const pub = new Uint8Array(crypto.createPublicKey(priv).export({ format: 'der', type: 'spki' }).subarray(-32));
  void digest;
  return { priv, pub };
}

async function main(): Promise<void> {
  fs.mkdirSync(OUT_DIR, { recursive: true });
  if (!fs.existsSync(RUST_MINT_PROVER)) {
    throw new Error(
      `missing ${RUST_MINT_PROVER}; build it first:\n  cargo build -p lec-groth16-shielded --release --offline --example prove_mint_note_fixture`,
    );
  }
  const prevMetaPath = path.join(OUT_DIR, 'meta.json');
  const prevMeta = JSON.parse(fs.readFileSync(prevMetaPath, 'utf8')) as {
    creator_seed_hex: string;
    creator_pubkey_hex: string;
    chain_id: string;
    genesis_hash_hex: string;
    chain_id_hash_hex: string;
    asset_id_hex: string;
    max_supply: string;
  };

  const seed = fromHex(prevMeta.creator_seed_hex);
  const { priv, pub } = signWithSeed(seed, new Uint8Array());
  if (toHex(pub) !== prevMeta.creator_pubkey_hex) throw new Error('creator key mismatch vs meta.json');

  const chainId = prevMeta.chain_id;
  const networkId = 0x54;
  const genesisHash = fromHex(prevMeta.genesis_hash_hex);
  const chainIdHash = chainIdHashOf(chainId);
  if (toHex(chainIdHash) !== prevMeta.chain_id_hash_hex) throw new Error('chain_id_hash mismatch vs meta.json');

  // ── Fixture 1: LECMA1 MINT (op 2) for the existing LEMON asset (max 1,000,000) ──
  const lemonAssetId = fromHex(prevMeta.asset_id_hex);
  const mintAmount = 250_000n;
  const mintBodyDigest = lecma1MintBodyDigest({
    chainIdHash,
    genesisHash,
    networkId,
    expiryHeight: 0n,
    assetId: lemonAssetId,
    amount: mintAmount,
  });
  const mintExt = computeMintExtV3(genesisHash, mintBodyDigest, lemonAssetId, mintAmount);
  const mintBundle = proveMintNote({
    assetIdHex: prevMeta.asset_id_hex,
    poolIn: mintAmount,
    ext: mintExt,
    v0: 150_000n,
    v1: 100_000n,
    seed: MINT_SEED_0,
    outName: 'mint_note_lemon.bin',
  });

  const mintBody = encodeLecma1OpBody(LECMA1_OP_MINT, {
    assetId: lemonAssetId,
    amount: mintAmount,
    mintBundle,
  });
  const unsignedMint = encodeLecma1({
    op: LECMA1_OP_MINT,
    chainIdHash,
    genesisHash,
    networkId,
    expiryHeight: 0n,
    body: mintBody,
    signature: new Uint8Array(64),
  });
  const parsedUnsignedMint = parseLecma1(unsignedMint);
  const mintSig = new Uint8Array(crypto.sign(null, parsedUnsignedMint.signingDigest, priv));
  const mintTx = encodeLecma1({
    op: LECMA1_OP_MINT,
    chainIdHash,
    genesisHash,
    networkId,
    expiryHeight: 0n,
    body: mintBody,
    signature: mintSig,
  });
  const parsedMintTx = parseLecma1(mintTx);
  fs.writeFileSync(path.join(OUT_DIR, 'lecma1_mint.bin'), mintTx);

  // ── Fixture 2: LECMA1 CREATE_ASSET with has_mint = 1 (initial_supply 500,000) ──
  const name = 'Lemon Minted';
  const symbol = 'LEMINT';
  const description = 'MASP v3 create with initial supply (Phase 14F fixture)';
  const nameBytes = utf8Encode(name);
  const symbolBytes = utf8Encode(symbol);
  const descriptionBytes = utf8Encode(description);
  const creationSalt = sha256(utf8Encode('LEC14C_TEST_SALT_MINT_V3'));
  const metadataHashHex = computeAssetMetadataHash({
    name,
    description,
    iconSha256Hex: null,
    iconMimeCode: 0,
  });
  const decimals = 2;
  const flags = 0;
  const initialSupply = 500_000n;
  const maxSupply = 1_000_000n;
  const iconMime = 0;
  const iconSha256 = new Uint8Array(32);
  const nonce = 2n;
  const expiryHeight = 0n;

  const createDigest = lecma1CreateDigest({
    chainIdHash,
    genesisHash,
    networkId,
    expiryHeight,
    creatorOtPk: pub,
    creationSalt,
    nonce,
    decimals,
    flags,
    initialSupply,
    maxSupply,
    iconMime,
    iconSha256,
    nameBytes,
    symbolBytes,
    descriptionBytes,
  });

  const placeholderEnv = encodeLecma1({
    op: LECMA1_OP_CREATE_ASSET,
    chainIdHash,
    genesisHash,
    networkId,
    expiryHeight,
    body: encodeLecma1CreateBody({
      creatorOtPk: pub,
      creationSalt,
      nonce,
      nameBytes,
      symbolBytes,
      decimals,
      flags,
      initialSupply,
      maxSupply,
      iconMime,
      iconSha256,
      descriptionBytes,
      feeBundle: new Uint8Array(420),
      hasMint: true,
      mintBundle: new Uint8Array(264),
    }),
    signature: new Uint8Array(64),
  });
  const placeholder = parseLecma1(placeholderEnv);
  const val = validateLecma1Create(placeholder as ParsedLecma1);
  console.log('create-mint asset_id', val.assetIdHex, 'create_digest', toHex(createDigest));

  // Real 5 LEC FEE_BURN proof bound to feeExt(create_digest, asset_id, icon_sha256).
  const witnessHex = fs.readFileSync(path.join(FIX_DIR, 'lecw3f_k2_fee_burn.hex'), 'utf8').trim();
  const witness = new Uint8Array(Buffer.from(witnessHex, 'hex'));
  if (witness.length !== 2859) throw new Error('unexpected LECW3F witness length');
  witness.fill(0, 25, 33);
  witness.set(createDigest, 33);
  witness.set(val.assetId, 65);
  witness.set(iconSha256, 97);
  const witnessPath = path.join(OUT_DIR, 'lecw3f_create_mint.hex');
  const feeOutPath = path.join(OUT_DIR, 'lecma1_create_mint_fee_burn.bin');
  fs.writeFileSync(witnessPath, toHex(witness) + '\n');
  console.log(
    execFileSync(
      process.execPath,
      [path.join(CLOUD_ROOT, 'tools/prove-fee-burn.mjs'), witnessPath, PK_V3_PATH, feeOutPath],
      { encoding: 'utf8', stdio: ['ignore', 'pipe', 'inherit'] },
    ).trim(),
  );
  fs.rmSync(witnessPath, { force: true });
  const createFeeBundle = new Uint8Array(fs.readFileSync(feeOutPath));
  if (createFeeBundle.length !== 420) throw new Error('create-mint fee-burn proof failed');
  fs.rmSync(feeOutPath, { force: true });

  // Real embedded MintNoteCircuit bundle for CREATE has_mint=1.
  const createMintExt = computeMintExtV3(genesisHash, createDigest, val.assetId, initialSupply);
  const createMintBundle = proveMintNote({
    assetIdHex: val.assetIdHex,
    poolIn: initialSupply,
    ext: createMintExt,
    v0: 300_000n,
    v1: 200_000n,
    seed: MINT_SEED_1,
    outName: 'mint_note_create.bin',
  });

  const createBody = encodeLecma1CreateBody({
    creatorOtPk: pub,
    creationSalt,
    nonce,
    nameBytes,
    symbolBytes,
    decimals,
    flags,
    initialSupply,
    maxSupply,
    iconMime,
    iconSha256,
    descriptionBytes,
    feeBundle: createFeeBundle,
    hasMint: true,
    mintBundle: createMintBundle,
  });
  const unsignedCreate = encodeLecma1({
    op: LECMA1_OP_CREATE_ASSET,
    chainIdHash,
    genesisHash,
    networkId,
    expiryHeight,
    body: createBody,
    signature: new Uint8Array(64),
  });
  const parsedUnsignedCreate = parseLecma1(unsignedCreate);
  const createSig = new Uint8Array(crypto.sign(null, parsedUnsignedCreate.signingDigest, priv));
  const createTx = encodeLecma1({
    op: LECMA1_OP_CREATE_ASSET,
    chainIdHash,
    genesisHash,
    networkId,
    expiryHeight,
    body: createBody,
    signature: createSig,
  });
  const parsedCreateTx = parseLecma1(createTx);
  fs.writeFileSync(path.join(OUT_DIR, 'lecma1_create_mint.bin'), createTx);

  fs.writeFileSync(
    path.join(OUT_DIR, 'mint_meta.json'),
    JSON.stringify(
      {
        schema: 'lec-phase14c-masp-v3-mint-fixtures-v1',
        note: 'Real embedded MintNoteCircuit bundles (264 B) + real FEE_BURN proof for LECMA1 MINT / CREATE_ASSET has_mint=1 (Phase 14F).',
        creator_seed_hex: toHex(seed),
        creator_pubkey_hex: toHex(pub),
        chain_id: chainId,
        genesis_hash_hex: toHex(genesisHash),
        chain_id_hash_hex: toHex(chainIdHash),
        network_id_envelope: networkId,
        owner_pk_le_hex: OWNER_PK_LE_HEX,
        rcm_0: RCM_0,
        rcm_1: RCM_1,
        mint: {
          asset_id_hex: prevMeta.asset_id_hex,
          amount: mintAmount.toString(),
          mint_body_digest_hex: toHex(mintBodyDigest),
          ext_data_hash_le_hex: toHex(frToLe32(mintExt)),
          mint_bundle_bytes: mintBundle.length,
          mint_bundle_sha256: toHex(sha256(mintBundle)),
          txid_hex: toHex(parsedMintTx.txid),
          lecma1_bytes: mintTx.length,
        },
        create_mint: {
          name,
          symbol,
          description,
          decimals,
          flags,
          initial_supply: initialSupply.toString(),
          max_supply: maxSupply.toString(),
          creation_salt_hex: toHex(creationSalt),
          metadata_hash_hex: metadataHashHex,
          asset_id_hex: val.assetIdHex,
          create_digest_hex: toHex(createDigest),
          mint_bundle_bytes: createMintBundle.length,
          mint_bundle_sha256: toHex(sha256(createMintBundle)),
          txid_hex: toHex(parsedCreateTx.txid),
          lecma1_bytes: createTx.length,
        },
      },
      null,
      2,
    ) + '\n',
  );
  console.log('wrote mint fixtures to', OUT_DIR);
  console.log('mint txid', toHex(parsedMintTx.txid), 'create-mint txid', toHex(parsedCreateTx.txid));
}

await main();
