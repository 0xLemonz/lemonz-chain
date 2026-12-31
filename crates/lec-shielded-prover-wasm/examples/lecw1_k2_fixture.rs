//! Emit the canonical K = 2 `LECW1` fixture witness (2,555 B) as lowercase hex —
//! the exact fixture witness of `lec-groth16-shielded/fixtures/inputs2_shielded.bin`
//! (action0 spend 10 LEC → 6.5 LEC, action1 dummy output 3.5 LEC, fee 0).
//!
//! Used by `scripts/e2e_wasm_prove.mjs` to feed the real `.wasm` prover:
//!   `cargo run -p lec-shielded-prover-wasm --example lecw1_k2_fixture > witness.hex`

use ark_bn254::Fr;
use lec_groth16_shielded::{
    empty_merkle_root, hash_cm, single_leaf_merkle_path, ActionWitness,
};
use lec_shielded_prover_wasm::encode_lecw1_k2;

const UNIT: u64 = 100_000_000;

fn note(seed: u64) -> (Fr, Fr, Fr, Fr, Fr, Fr) {
    (
        Fr::from(1000 + seed),
        Fr::from(2000 + seed),
        Fr::from(3000 + seed),
        Fr::from(4000 + seed),
        Fr::from(5000 + seed),
        Fr::from(6000 + seed),
    )
}

fn spend_witness(value_in: u64, value_out: u64, index: u32, seed: u64) -> ActionWitness {
    let (rcm_in, owner_pk_in, nk, rho, rcm_out, owner_pk_out) = note(seed);
    let cm_in = hash_cm(Fr::from(value_in), owner_pk_in, rho, rcm_in);
    let (anchor, path) = single_leaf_merkle_path(cm_in, index);
    ActionWitness::spend(
        anchor,
        value_in,
        rcm_in,
        owner_pk_in,
        nk,
        rho,
        path,
        index,
        value_out,
        rcm_out,
        owner_pk_out,
    )
}

fn dummy_witness(value_out: u64, seed: u64) -> ActionWitness {
    let (_rcm_in, _pk_in, _nk, _rho, rcm_out, owner_pk_out) = note(seed);
    ActionWitness::dummy(empty_merkle_root(), value_out, rcm_out, owner_pk_out)
}

fn main() {
    let actions = [
        spend_witness(10 * UNIT, 650_000_000, 7, 1),
        dummy_witness(350_000_000, 2),
    ];
    let witness = encode_lecw1_k2(0, &actions);
    println!("{}", hex::encode(witness));
}
