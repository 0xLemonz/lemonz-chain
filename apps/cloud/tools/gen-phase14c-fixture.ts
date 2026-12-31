/**
 * Phase 14C — one-off fixture generator for the `LECMA1 CREATE_ASSET` acceptance path.
 *
 * Builds a **real** `LECMA1` CREATE envelope whose 5 LEC fee-burn `LECS3` bundle is proved
 * with the Phase 14B `prover-wasm` (`prove_lecs3(LECW3F)`, ~7 s offline — NOT at test time)
 * and whose `ext_data_hash == feeExt(create_digest, asset_id, icon_sha256)` binds exactly
 * this create. Output: `tests/fixtures/masp-v3/{lecma1_create.bin, lecma1_fee_burn.bin, meta.json}`.
 *
 * Run once:  `./node_modules/.bin/vite-node tools/gen-phase14c-fixture.ts`
 */
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';

import {
  LECMA1_OP_CREATE_ASSET,
  encodeLecma1,
  encodeLecma1CreateBody,
  lecma1CreateDigest,
  validateLecma1Create,
  parseLecma1,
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

async function main(): Promise<void> {
  fs.mkdirSync(OUT_DIR, { recursive: true });

  // Deterministic creator one-time Ed25519 key (RFC 8032 seed → pkcs8 DER).
  const seed = sha256(utf8Encode('LEC14C_TEST_CREATOR_SEED_V3'));
  const pkcs8 = Buffer.concat([
    Buffer.from('302e020100300506032b657004220420', 'hex'),
    Buffer.from(seed),
  ]);
  const priv = crypto.createPrivateKey({ key: pkcs8, format: 'der', type: 'pkcs8' });
  const pub = crypto.createPublicKey(priv);
  const rawPub = new Uint8Array(pub.export({ format: 'der', type: 'spki' }).subarray(-32));
  if (rawPub.length !== 32) throw new Error('creator pubkey export failed');

  const chainId = 'lec-cloud-1';
  const networkId = 1;
  const genesisHash = sha256(utf8Encode(`LEC_CLOUD_GENESIS:${chainId}:${networkId}`));
  const chainIdHash = chainIdHashOf(chainId);

  const name = 'Lemon Private';
  const symbol = 'LEMON';
  const description = 'MASP v3 private token (Phase 14C fixture)';
  const nameBytes = utf8Encode(name);
  const symbolBytes = utf8Encode(symbol);
  const descriptionBytes = utf8Encode(description);
  const creationSalt = sha256(utf8Encode('LEC14C_TEST_SALT_V3'));
  const metadataHashHex = computeAssetMetadataHash({
    name,
    description,
    iconSha256Hex: null,
    iconMimeCode: 0,
  });
  const metadataHash = fromHex(metadataHashHex);
  const decimals = 2;
  const flags = 0;
  const initialSupply = 0n;
  const maxSupply = 1_000_000n;
  const iconMime = 0;
  const iconSha256 = new Uint8Array(32);
  const nonce = 1n;
  const expiryHeight = 0n;

  const createDigest = lecma1CreateDigest({
    chainIdHash,
    genesisHash,
    networkId: 0x54,
    expiryHeight,
    creatorOtPk: rawPub,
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

  // Derive the asset id through the real TS validator (placeholder fee bundle is not read here).
  const placeholderEnv = encodeLecma1({
    op: LECMA1_OP_CREATE_ASSET,
    chainIdHash,
    genesisHash,
    networkId: 0x54,
    expiryHeight,
    body: encodeLecma1CreateBody({
      creatorOtPk: rawPub,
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
      hasMint: false,
    }),
    signature: new Uint8Array(64),
  });
  const placeholder = parseLecma1(placeholderEnv);
  const val = validateLecma1Create(placeholder as ParsedLecma1);
  console.log('asset_id', val.assetIdHex, 'create_digest', toHex(createDigest));

  // Patch the LECW3F fee-burn witness header (create_digest@33, created_asset_id@65, icon@97, deadline@25).
  const witnessHex = fs.readFileSync(path.join(FIX_DIR, 'lecw3f_k2_fee_burn.hex'), 'utf8').trim();
  const witness = new Uint8Array(Buffer.from(witnessHex, 'hex'));
  if (witness.length !== 2859) throw new Error('unexpected LECW3F witness length');
  witness.fill(0, 25, 33); // deadline_height = 0
  witness.set(createDigest, 33);
  witness.set(val.assetId, 65);
  witness.set(iconSha256, 97);
  if (toHex(witness.subarray(33, 65)) !== toHex(createDigest)) throw new Error('witness patch failed');

  // Real Groth16 proof through the Phase 14B prover-wasm (offline, once — child process
  // because the wasm-bindgen ESM glue is outside the Vite root).
  const { execFileSync } = await import('node:child_process');
  const witnessPath = path.join(OUT_DIR, 'lecw3f_custom.hex');
  const feeOutPath = path.join(OUT_DIR, 'lecma1_fee_burn.bin');
  fs.writeFileSync(witnessPath, toHex(witness) + '\n');
  console.log(
    execFileSync(
      process.execPath,
      [path.join(CLOUD_ROOT, 'tools/prove-fee-burn.mjs'), witnessPath, PK_V3_PATH, feeOutPath],
      { encoding: 'utf8', stdio: ['ignore', 'pipe', 'inherit'] },
    ),
  );
  const feeBundle = new Uint8Array(fs.readFileSync(feeOutPath));
  if (feeBundle.length !== 420) throw new Error('fee-burn proof failed');
  fs.rmSync(witnessPath, { force: true });

  // Build + sign the LECMA1 CREATE envelope.
  const body = encodeLecma1CreateBody({
    creatorOtPk: rawPub,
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
    feeBundle,
    hasMint: false,
  });
  const unsigned = encodeLecma1({
    op: LECMA1_OP_CREATE_ASSET,
    chainIdHash,
    genesisHash,
    networkId: 0x54,
    expiryHeight,
    body,
    signature: new Uint8Array(64),
  });
  const parsedUnsigned = parseLecma1(unsigned);
  const sig = new Uint8Array(crypto.sign(null, parsedUnsigned.signingDigest, priv));
  const tx = encodeLecma1({
    op: LECMA1_OP_CREATE_ASSET,
    chainIdHash,
    genesisHash,
    networkId: 0x54,
    expiryHeight,
    body,
    signature: sig,
  });
  const parsedTx = parseLecma1(tx);
  fs.writeFileSync(path.join(OUT_DIR, 'lecma1_create.bin'), tx);
  fs.writeFileSync(
    path.join(OUT_DIR, 'meta.json'),
    JSON.stringify(
      {
        schema: 'lec-phase14c-masp-v3-fixtures-v1',
        note: 'Real LECMA1 CREATE_ASSET (has_mint=0) + real FEE_BURN proof bound by feeExt(create_digest, asset_id, icon_sha256).',
        creator_seed_hex: toHex(seed),
        creator_pubkey_hex: toHex(rawPub),
        chain_id: chainId,
        genesis_hash_hex: toHex(genesisHash),
        chain_id_hash_hex: toHex(chainIdHash),
        network_id_envelope: 0x54,
        name,
        symbol,
        description,
        creation_salt_hex: toHex(creationSalt),
        metadata_hash_hex: metadataHashHex,
        decimals,
        flags,
        max_supply: maxSupply.toString(),
        asset_id_hex: val.assetIdHex,
        create_digest_hex: toHex(createDigest),
        lecma1_txid_hex: toHex(parsedTx.txid),
        lecma1_bytes: tx.length,
        fee_burn_bytes: feeBundle.length,
        fee_burn_txid_hex: toHex(sha256(Buffer.concat([Buffer.from('LECS3_TXID_V1'), Buffer.from(feeBundle)]))),
      },
      null,
      2,
    ) + '\n',
  );
  console.log('wrote fixtures to', OUT_DIR);
  console.log('txid', toHex(parsedTx.txid));
  void metadataHash;
  void frToLe32;
}

await main();
