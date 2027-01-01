//! Phase 14F — offline fixture prover for an **embedded 264-byte `LECMA1` mint bundle**
//! (`MintNoteCircuit`, domain `0x540004`) against the pinned `vk_mint_v3.bin`.
//!
//! Unlike `prove_lecm3` (faucet voucher policy only: asset `0^32`, drip `1e9`), this
//! helper proves an arbitrary token mint statement `(asset_id, pool_in, ext_data_hash,
//! outputs)` and writes the canonical `LECMA1` embedded bundle:
//!
//! ```text
//! 0    8   pool_in u64le
//! 8    128 proof (compressed BN254 Groth16)
//! 136  32  cm_out_0   = P(0x11, [asset_tag, v0, owner_pk0, 0, rcm0])
//! 168  32  cm_out_1   = P(0x11, [asset_tag, v1, owner_pk1, 0, rcm1])
//! 200  32  asset_id   = LE32(asset_tag)
//! 232  32  ext_data_hash
//! ```
//!
//! Deterministic (`StdRng` seed) — fixtures only, NEVER run at test time.
//!
//! ```sh
//! cargo run -p lec-groth16-shielded --release --offline --example prove_mint_note_fixture -- \
//!   <pk_mint_v3_compressed.bin> <asset_id_le_hex> <pool_in> <ext_le_hex> \
//!   <v0> <owner_pk0_le_hex> <rcm0> <v1> <owner_pk1_le_hex> <rcm1> <seed_u64> <out_bundle.bin>
//! ```

use ark_bn254::{Bn254, Fr};
use ark_ff::PrimeField;
use ark_groth16::ProvingKey;
use ark_serialize::{CanonicalDeserialize, Compress, Validate};
use lec_groth16_shielded::v3::mint::{domain_id_mint, MintNoteCircuit, MintOutputWitness};
use lec_groth16_shielded::v3::prover::{prove_mint_v3_seeded, verify_mint_v3};
use lec_groth16_shielded::{deserialize_vk, fr_to_le_bytes, serialize_proof};
use std::fs;
use std::path::PathBuf;

fn fr_from_le_hex(hex_str: &str, what: &str) -> Fr {
    let bytes = hex::decode(hex_str).unwrap_or_else(|e| panic!("{what}: bad hex ({e})"));
    if bytes.len() != 32 {
        panic!("{what}: expected 32 B, got {}", bytes.len());
    }
    Fr::from_le_bytes_mod_order(&bytes)
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() != 13 {
        eprintln!(
            "usage: prove_mint_note_fixture <pk.bin> <asset_id_le_hex> <pool_in> <ext_le_hex> \
             <v0> <owner0_le_hex> <rcm0> <v1> <owner1_le_hex> <rcm1> <seed> <out.bin>"
        );
        std::process::exit(2);
    }
    let pk_path = PathBuf::from(&args[1]);
    let asset_id_hex = args[2].to_lowercase();
    let asset_id_bytes = hex::decode(&asset_id_hex).expect("asset_id hex");
    assert_eq!(asset_id_bytes.len(), 32, "asset_id must be 32 B");
    let pool_in: u64 = args[3].parse().expect("pool_in u64");
    let ext = fr_from_le_hex(&args[4], "ext_data_hash");
    let v0: u64 = args[5].parse().expect("v0 u64");
    let owner0 = fr_from_le_hex(&args[6], "owner_pk0");
    let rcm0 = fr_from_le_hex(&args[7], "rcm0");
    let v1: u64 = args[8].parse().expect("v1 u64");
    let owner1 = fr_from_le_hex(&args[9], "owner_pk1");
    let rcm1 = fr_from_le_hex(&args[10], "rcm1");
    let seed: u64 = args[11].parse().expect("seed u64");
    let out_path = PathBuf::from(&args[12]);
    assert_eq!(
        v0.checked_add(v1).expect("sum overflow"),
        pool_in,
        "v0 + v1 != pool_in"
    );

    let asset_tag = Fr::from_le_bytes_mod_order(&asset_id_bytes);
    assert_eq!(
        fr_to_le_bytes(&asset_tag),
        asset_id_bytes.as_slice(),
        "asset_id not canonical Fr"
    );

    let pk_bytes = fs::read(&pk_path).expect("read pk");
    let pk =
        ProvingKey::<Bn254>::deserialize_with_mode(&pk_bytes[..], Compress::Yes, Validate::Yes)
            .expect("deserialize pk_mint_v3_compressed.bin");

    let circuit = MintNoteCircuit::new(
        domain_id_mint(),
        asset_tag,
        Fr::from(pool_in),
        ext,
        asset_tag,
        [
            MintOutputWitness {
                value: Fr::from(v0),
                owner_pk: owner0,
                rcm: rcm0,
            },
            MintOutputWitness {
                value: Fr::from(v1),
                owner_pk: owner1,
                rcm: rcm1,
            },
        ],
    );
    let inputs = circuit.public_inputs();
    assert_eq!(inputs.len(), 6);
    assert_eq!(fr_to_le_bytes(&inputs[1]), asset_id_bytes.as_slice());

    let proof = prove_mint_v3_seeded(&pk, &circuit, seed).expect("prove MintNoteCircuit");
    let vk_bytes = fs::read(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/fixtures/vk_mint_v3.bin"
    ))
    .expect("read vk_mint_v3.bin");
    let vk = deserialize_vk(&vk_bytes).expect("deserialize vk_mint_v3");
    assert!(
        verify_mint_v3(&vk, &proof, &inputs).expect("verify"),
        "generated mint proof must verify against vk_mint_v3"
    );
    let proof_bytes = serialize_proof(&proof);
    assert_eq!(proof_bytes.len(), 128);

    let mut bundle = Vec::with_capacity(264);
    bundle.extend_from_slice(&pool_in.to_le_bytes());
    bundle.extend_from_slice(&proof_bytes);
    bundle.extend_from_slice(&fr_to_le_bytes(&circuit.cm_out[0]));
    bundle.extend_from_slice(&fr_to_le_bytes(&circuit.cm_out[1]));
    bundle.extend_from_slice(&asset_id_bytes);
    bundle.extend_from_slice(&fr_to_le_bytes(&ext));
    assert_eq!(bundle.len(), 264);
    fs::write(&out_path, &bundle).expect("write out bundle");
    println!(
        "wrote {} B embedded mint bundle → {} (cm_out_0={}, cm_out_1={})",
        bundle.len(),
        out_path.display(),
        hex::encode(fr_to_le_bytes(&circuit.cm_out[0])),
        hex::encode(fr_to_le_bytes(&circuit.cm_out[1])),
    );
}
