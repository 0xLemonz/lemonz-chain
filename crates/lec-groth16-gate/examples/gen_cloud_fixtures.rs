//! Deterministic generator for the **real BN254 Groth16 fixtures** used by the
//! Cloud-LEC edge verifier bridge tests (`apps/cloud/tests/fixtures/groth16/`).
//!
//! Two kinds of fixtures are produced for each arity (`23` for `ActionBundleCircuit<2>`,
//! `71` for `ActionBundleCircuit<8>`):
//!
//! * `proof{n}.bin` / `inputs{n}.bin` / `vk{n}.bin` / `pvk{n}.bin` — a real BN254 Groth16
//!   proof for a circuit with exactly `n` public inputs (`w_i * 1 = x_i` binds each
//!   public input to a witnessed scalar).
//! * `bundle{n}.bin` — a complete canonical `LECB1` bundle (1,529 B actions, 128 B proof,
//!   trailer) whose wire fields **derive exactly** `inputs{n}.bin` through the Cloud-LEC
//!   verifier's public-input derivation (`cv`/`rk` are real compressed BN254 G1 points,
//!   `anchor`/`cmx`/`nf`/`epk_x` are canonical `Fr` values).
//!
//! These are **test fixtures for the verifier bridge**, not the production Cloud-LEC
//! ceremony artifacts (Phase 6).
//!
//! Usage:
//! ```sh
//! cargo run -p lec-groth16-gate --example gen_cloud_fixtures --offline -- <out_dir>
//! ```

use ark_bn254::{Bn254, Fr, G1Projective};
use ark_ec::{AffineRepr, CurveGroup};
use ark_ff::{BigInteger, PrimeField, UniformRand};
use ark_groth16::{Groth16, PreparedVerifyingKey, Proof, VerifyingKey};
use ark_relations::lc;
use ark_relations::r1cs::{ConstraintSynthesizer, ConstraintSystemRef, SynthesisError, Variable};
use ark_serialize::CanonicalSerialize;
use ark_snark::SNARK;
use lec_groth16_gate::{fr_to_le_bytes, parse_public_input, sha256};
use rand::SeedableRng;
use std::fs;
use std::path::PathBuf;

pub const CIRCUIT_VERSION: u16 = 3;
pub const NETWORK_ID: u8 = 1;
pub const CONSENSUS_BRANCH: u64 = 1;
pub const ACTION_V1_WIRE: usize = 1529;
pub const BUNDLE_OVERHEAD: usize = 10 + 32 + 32 + 128 + 4;

#[derive(Clone)]
struct InputBindingCircuit {
    values: Vec<Fr>,
}

impl ConstraintSynthesizer<Fr> for InputBindingCircuit {
    fn generate_constraints(self, cs: ConstraintSystemRef<Fr>) -> Result<(), SynthesisError> {
        for v in self.values {
            let w = cs.new_witness_variable(|| Ok(v))?;
            let x = cs.new_input_variable(|| Ok(v))?;
            // w * 1 = x: the public input is bound to the witnessed scalar.
            cs.enforce_constraint(lc!() + w, lc!() + Variable::One, lc!() + x)?;
        }
        Ok(())
    }
}

fn ser<T: CanonicalSerialize>(v: &T) -> Vec<u8> {
    let mut out = Vec::new();
    v.serialize_compressed(&mut out).expect("serialize");
    out
}

fn hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

fn fr_bytes(v: u64) -> [u8; 32] {
    fr_to_le_bytes(&Fr::from(v))
}

/// One synthetic action's wire fields (only the fields bound by the proof are non-zero;
/// ciphertext bytes are zero — the verifier never inspects them).
struct ActionFixture {
    cmx: [u8; 32],
    nf: [u8; 32],
    cv: [u8; 32],
    rk: [u8; 32],
    epk: [u8; 32],
    view_tag: u8,
}

fn random_g1<R: rand::Rng>(rng: &mut R) -> (G1Projective, [u8; 32], [u8; 32], [u8; 32]) {
    loop {
        let p = G1Projective::rand(rng);
        let aff = p.into_affine();
        if aff.is_zero() {
            continue;
        }
        let mut bytes = Vec::new();
        aff.serialize_compressed(&mut bytes).expect("point serialize");
        let x = aff.x.into_bigint().to_bytes_le();
        let y = aff.y.into_bigint().to_bytes_le();
        let mut xb = [0u8; 32];
        let mut yb = [0u8; 32];
        xb.copy_from_slice(&x);
        yb.copy_from_slice(&y);
        // Coordinates are Fr public inputs: both must be canonical (< FR_MODULUS).
        if parse_public_input(&xb).is_ok() && parse_public_input(&yb).is_ok() {
            let mut cb = [0u8; 32];
            cb.copy_from_slice(&bytes);
            return (p, cb, xb, yb);
        }
    }
}

fn build_bundle_fixture(kind: usize, tag: u64, seed: u64) -> (Vec<u8>, Vec<u8>) {
    // `Vec<u8>` = (bundle wire bytes, concatenated 32-byte public inputs).
    let mut rng = rand::rngs::StdRng::seed_from_u64(seed ^ 0xB0D1_E023);
    let anchor = fr_bytes(0xA0C_0000 + tag);
    let ext_data_hash = fr_bytes(0xE7D_0000 + tag);
    let anchor_fr = Fr::from(0xA0C_0000 + tag);

    let mut actions: Vec<ActionFixture> = Vec::with_capacity(kind);
    for i in 0..kind {
        let (_p_cv, cv, cv_x, cv_y) = random_g1(&mut rng);
        let (_p_rk, rk, rk_x, rk_y) = random_g1(&mut rng);
        let cmx = fr_bytes(0xC00_0000 + tag * 100 + i as u64);
        let nf = fr_bytes(0x0F0_0000 + tag * 100 + i as u64);
        let epk = fr_bytes(0xEEE_0000 + tag * 100 + i as u64);
        let view_tag = ((i as u8).wrapping_mul(37).wrapping_add(tag as u8)) & 0xff;
        actions.push(ActionFixture {
            cmx,
            nf,
            cv,
            rk,
            epk,
            view_tag,
        });
        // Coordinates were validated canonical inside random_g1; reuse them below.
        let _ = (cv_x, cv_y, rk_x, rk_y);
    }

    // Public inputs in the normative order (blueprint §3.3 / Cloud-LEC v2 wire derivation):
    //   0 network_id, 1 consensus_branch, 2 padded_count, 3 anchor, 4 fee_lem,
    //   5 value_balance_mag, 6 value_balance_neg,
    //   then per action: cv_x, cv_y, nullifier, rk_x, rk_y, cmx, epk_x, view_tag.
    let mut inputs: Vec<[u8; 32]> = Vec::with_capacity(7 + kind * 8);
    inputs.push(fr_bytes(NETWORK_ID as u64));
    inputs.push(fr_bytes(CONSENSUS_BRANCH));
    inputs.push(fr_bytes(kind as u64));
    inputs.push(anchor);
    inputs.push(fr_bytes(0));
    inputs.push(fr_bytes(0));
    inputs.push(fr_bytes(0));
    // Recompute coordinates from the already-generated wire bytes so the derivation
    // stays 100% consistent with what the JS/Rust decompressor sees.
    for a in &actions {
        let (cv_x, cv_y) = decompress_coords(&a.cv);
        let (rk_x, rk_y) = decompress_coords(&a.rk);
        inputs.push(cv_x);
        inputs.push(cv_y);
        inputs.push(a.nf);
        inputs.push(rk_x);
        inputs.push(rk_y);
        inputs.push(a.cmx);
        inputs.push(a.epk);
        inputs.push(fr_bytes(a.view_tag as u64));
    }
    let _ = anchor_fr;

    // Prove the circuit over exactly these public inputs.
    let values: Vec<Fr> = inputs
        .iter()
        .map(|b| parse_public_input(b).expect("canonical Fr public input"))
        .collect();
    let circuit = InputBindingCircuit {
        values: values.clone(),
    };
    let mut setup_rng = rand::rngs::StdRng::seed_from_u64(seed);
    let (pk, vk) = Groth16::<Bn254>::circuit_specific_setup(circuit.clone(), &mut setup_rng).expect("setup");
    let mut prove_rng = rand::rngs::StdRng::seed_from_u64(seed ^ 0xF00D);
    let proof = Groth16::<Bn254>::prove(&pk, circuit, &mut prove_rng).expect("prove");
    let pvk = PreparedVerifyingKey::from(vk.clone());
    assert!(
        Groth16::<Bn254>::verify_proof(&pvk, &proof, &values).expect("verify"),
        "generated fixture proof must verify"
    );
    let proof_bytes = ser(&proof);
    assert_eq!(proof_bytes.len(), 128);

    // Assemble the canonical bundle wire.
    let mut bundle = Vec::with_capacity(BUNDLE_OVERHEAD + kind * ACTION_V1_WIRE);
    bundle.extend_from_slice(b"LECB1");
    bundle.push(2u8); // version
    bundle.extend_from_slice(&CIRCUIT_VERSION.to_le_bytes());
    bundle.push(kind as u8);
    bundle.push(0u8); // reserved
    bundle.extend_from_slice(&anchor);
    bundle.extend_from_slice(&ext_data_hash);
    bundle.extend_from_slice(&proof_bytes);
    for a in &actions {
        let mut act = vec![0u8; ACTION_V1_WIRE];
        act[0..32].copy_from_slice(&a.cmx);
        act[32..64].copy_from_slice(&a.nf);
        act[64..96].copy_from_slice(&a.cv);
        act[96..128].copy_from_slice(&a.rk);
        act[128..160].copy_from_slice(&a.epk);
        act[160] = a.view_tag;
        bundle.extend_from_slice(&act);
    }
    // no memo
    let total = bundle.len() + 4;
    bundle.extend_from_slice(&(total as u32).to_le_bytes());

    // Return bundle + inputs; the caller also needs vk/proof to write fixtures, so
    // write them via the dedicated function below.
    let mut in_bytes = Vec::with_capacity(inputs.len() * 32);
    for i in &inputs {
        in_bytes.extend_from_slice(i);
    }
    (bundle, in_bytes)
}

fn decompress_coords(compressed: &[u8; 32]) -> ([u8; 32], [u8; 32]) {
    use ark_bn254::G1Affine;
    use ark_ec::AffineRepr;
    use ark_serialize::CanonicalDeserialize;
    let mut cursor: &[u8] = compressed;
    let p = G1Affine::deserialize_compressed(&mut cursor).expect("valid compressed point");
    assert!(!p.is_zero());
    let x = p.x.into_bigint().to_bytes_le();
    let y = p.y.into_bigint().to_bytes_le();
    let mut xb = [0u8; 32];
    let mut yb = [0u8; 32];
    xb.copy_from_slice(&x);
    yb.copy_from_slice(&y);
    (xb, yb)
}

/// Generate a bundle fixture + its pinned key/proof. Because [`build_bundle_fixture`]
/// derives the public inputs from the wire, this function re-derives the proof inside
/// and returns everything needed to serialize.
struct BundleFixture {
    bundle: Vec<u8>,
    inputs: Vec<u8>,
    vk: VerifyingKey<Bn254>,
    pvk: PreparedVerifyingKey<Bn254>,
    proof: Proof<Bn254>,
}

fn make_bundle_fixture(kind: usize, tag: u64, seed: u64) -> BundleFixture {
    // Build wire + inputs first (build_bundle_fixture internally proves with a seeded
    // RNG; regenerate the exact same VK/proof here by reusing the same seed path).
    let (bundle, inputs) = build_bundle_fixture(kind, tag, seed);
    // Reproduce the setup/prove deterministically from the same derived inputs.
    let mut in_vec: Vec<[u8; 32]> = Vec::new();
    for chunk in inputs.chunks_exact(32) {
        let mut b = [0u8; 32];
        b.copy_from_slice(chunk);
        in_vec.push(b);
    }
    let values: Vec<Fr> = in_vec
        .iter()
        .map(|b| parse_public_input(b).expect("canonical Fr"))
        .collect();
    let circuit = InputBindingCircuit {
        values: values.clone(),
    };
    let mut setup_rng = rand::rngs::StdRng::seed_from_u64(seed);
    let (pk, vk) = Groth16::<Bn254>::circuit_specific_setup(circuit.clone(), &mut setup_rng).expect("setup");
    let mut prove_rng = rand::rngs::StdRng::seed_from_u64(seed ^ 0xF00D);
    let proof = Groth16::<Bn254>::prove(&pk, circuit, &mut prove_rng).expect("prove");
    // Verify the proof bytes embedded in `bundle` match this proof (deterministic RNG).
    let mut pb = Vec::new();
    proof.serialize_compressed(&mut pb).expect("proof");
    assert_eq!(&bundle[74..202], &pb[..], "bundle proof must equal regenerated proof");
    BundleFixture {
        bundle,
        inputs,
        pvk: PreparedVerifyingKey::from(vk.clone()),
        vk,
        proof,
    }
}

fn write_fixture(dir: &PathBuf, name: &str, f: &BundleFixture, tag: u64, kind: usize) {
    let vk_bytes = ser(&f.vk);
    let pvk_bytes = ser(&f.pvk);
    let proof_bytes = ser(&f.proof);
    assert_eq!(proof_bytes.len(), 128, "compressed Groth16 proof must be 128 B");
    assert_eq!(&f.bundle[74..202], &proof_bytes[..]);
    fs::write(dir.join(format!("vk{name}.bin")), &vk_bytes).expect("write vk");
    fs::write(dir.join(format!("vk{name}.sha256")), format!("{}\n", hex(&sha256(&vk_bytes)))).expect("write sha");
    fs::write(dir.join(format!("pvk{name}.bin")), &pvk_bytes).expect("write pvk");
    fs::write(dir.join(format!("pvk{name}.sha256")), format!("{}\n", hex(&sha256(&pvk_bytes)))).expect("write pvk sha");
    fs::write(dir.join(format!("proof{name}.bin")), &proof_bytes).expect("write proof");
    fs::write(dir.join(format!("inputs{name}.bin")), &f.inputs).expect("write inputs");
    fs::write(dir.join(format!("bundle{name}.bin")), &f.bundle).expect("write bundle");
    let _ = (tag, kind);
    println!(
        "fixture {name}: kind={} n_inputs={} vk={} B pvk={} B proof={} B inputs={} B bundle={} B vk_sha256={}",
        kind,
        f.inputs.len() / 32,
        vk_bytes.len(),
        pvk_bytes.len(),
        proof_bytes.len(),
        f.inputs.len(),
        f.bundle.len(),
        hex(&sha256(&vk_bytes))
    );
}

fn main() {
    let out = std::env::args().nth(1).unwrap_or_else(|| ".".to_string());
    let dir = PathBuf::from(out);
    fs::create_dir_all(&dir).expect("create out dir");

    let f23 = make_bundle_fixture(2, 1, 0x5EED_0C10_0023);
    write_fixture(&dir, "23", &f23, 1, 2);

    let f71 = make_bundle_fixture(8, 2, 0x5EED_0C10_0071);
    write_fixture(&dir, "71", &f71, 2, 8);

    // Distinct circuit/key/bundle at the same arity (wrong-key / wrong-pin tests).
    let f23b = make_bundle_fixture(2, 3, 0xA11C_E5EE_D023);
    write_fixture(&dir, "23_alt", &f23b, 3, 2);
}
