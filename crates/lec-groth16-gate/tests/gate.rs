//! Adversarial + regression tests for the Cloud-LEC Groth16 gate (`#538` 7-point gate).
//! Every error variant has at least one negative test; a real BN254 Groth16 proof is
//! generated with `ark-groth16` to prove the positive path.

use ark_bn254::{Bn254, Fq, Fq2, Fr, G2Affine};
use ark_ff::{BigInteger, BigInteger256, PrimeField};
use ark_groth16::{Groth16, PreparedVerifyingKey, Proof, VerifyingKey};
use ark_relations::lc;
use ark_relations::r1cs::{ConstraintSynthesizer, ConstraintSystemRef, SynthesisError};
use ark_serialize::CanonicalSerialize;
use ark_snark::SNARK;
use lec_groth16_gate::*;
use rand::SeedableRng;

#[derive(Clone)]
struct SquareCircuit {
    a: Option<Fr>,
}

impl ConstraintSynthesizer<Fr> for SquareCircuit {
    fn generate_constraints(self, cs: ConstraintSystemRef<Fr>) -> Result<(), SynthesisError> {
        let a_val = self.a.ok_or(SynthesisError::AssignmentMissing);
        let a_var = cs.new_witness_variable(|| a_val)?;
        let y_var = cs.new_input_variable(|| a_val.map(|a| a * a))?;
        cs.enforce_constraint(lc!() + a_var, lc!() + a_var, lc!() + y_var)?;
        Ok(())
    }
}

fn ser<T: CanonicalSerialize>(v: &T) -> Vec<u8> {
    let mut out = Vec::new();
    v.serialize_compressed(&mut out).unwrap();
    out
}

struct Fixture {
    vk: VerifyingKey<Bn254>,
    vk_bytes: Vec<u8>,
    proof: Proof<Bn254>,
    proof_bytes: Vec<u8>,
    /// Public input 3^2 = 9 as canonical 32-byte LE.
    input: [u8; 32],
}

fn fixture() -> Fixture {
    let mut rng = rand::rngs::StdRng::seed_from_u64(0x5EED_1234);
    let (pk, vk) = Groth16::<Bn254>::circuit_specific_setup(
        SquareCircuit {
            a: Some(Fr::from(3u64)),
        },
        &mut rng,
    )
    .unwrap();
    let proof = Groth16::<Bn254>::prove(
        &pk,
        SquareCircuit {
            a: Some(Fr::from(3u64)),
        },
        &mut rng,
    )
    .unwrap();
    let input = fr_to_le_bytes(&Fr::from(9u64));
    let vk_bytes = ser(&vk);
    let proof_bytes = ser(&proof);
    Fixture {
        vk,
        vk_bytes,
        proof,
        proof_bytes,
        input,
    }
}

#[test]
fn test_groth16_gate_accepts_valid_proof_and_rejects_wrong_inputs() {
    let f = fixture();
    let sha = sha256(&f.vk_bytes);
    let gate = Groth16Gate::from_pinned_vk(1, &f.vk_bytes, sha).unwrap();
    assert_eq!(gate.circuit_version(), 1);
    assert_eq!(gate.vk_sha256(), sha);
    assert_eq!(gate.n_public_inputs(), 1);
    gate.verify(&f.proof_bytes, &[f.input]).unwrap();

    // Wrong public input value → VerificationFailed (not a codec error).
    let wrong = fr_to_le_bytes(&Fr::from(10u64));
    assert_eq!(
        gate.verify(&f.proof_bytes, &[wrong]),
        Err(GateError::VerificationFailed)
    );
    // Wrong count: 0 and 2 inputs.
    assert_eq!(
        gate.verify(&f.proof_bytes, &[]),
        Err(GateError::PublicInputCountMismatch {
            expected: 1,
            got: 0
        })
    );
    assert_eq!(
        gate.verify(&f.proof_bytes, &[f.input, f.input]),
        Err(GateError::PublicInputCountMismatch {
            expected: 1,
            got: 2
        })
    );
}

#[test]
fn test_groth16_reject_non_canonical_fr_input() {
    let f = fixture();
    let gate = Groth16Gate::from_pinned_vk(1, &f.vk_bytes, sha256(&f.vk_bytes)).unwrap();
    // x + FR_MODULUS: 32-byte LE encoding still fits in 32 bytes for a small x.
    let mut sum = BigInteger256::new([9u64, 0, 0, 0]);
    sum.add_with_carry(&Fr::MODULUS);
    let mut non_canonical = [0u8; 32];
    non_canonical.copy_from_slice(&sum.to_bytes_le());
    assert_ne!(non_canonical, f.input);
    // Proof that the forbidden `from_le_bytes_mod_order` would have aliased it to 9:
    assert_eq!(Fr::from_le_bytes_mod_order(&non_canonical), Fr::from(9u64));
    // The gate rejects it explicitly.
    assert_eq!(
        parse_public_input(&non_canonical),
        Err(GateError::NonCanonicalScalar { index: 0 })
    );
    assert_eq!(
        gate.verify(&f.proof_bytes, &[non_canonical]),
        Err(GateError::NonCanonicalScalar { index: 0 })
    );
    // Wrong length also rejected.
    assert_eq!(
        parse_public_input(&[0u8; 31]),
        Err(GateError::MalformedPublicInput { index: 0, len: 31 })
    );
    // Too many public inputs (DoS bound).
    let too_many = vec![[0u8; 32]; MAX_PUBLIC_INPUTS + 1];
    assert_eq!(
        decode_public_inputs(&too_many),
        Err(GateError::TooManyPublicInputs(MAX_PUBLIC_INPUTS + 1))
    );
}

#[test]
fn test_groth16_reject_trailing_bytes_on_proof_and_vk() {
    let f = fixture();
    let gate = Groth16Gate::from_pinned_vk(1, &f.vk_bytes, sha256(&f.vk_bytes)).unwrap();
    for suffix in [vec![0u8], vec![0xDE, 0xAD]] {
        let mut bad = f.proof_bytes.clone();
        bad.extend_from_slice(&suffix);
        assert_eq!(
            gate.verify(&bad, &[f.input]),
            Err(GateError::TrailingBytes),
            "trailing bytes on proof must be rejected"
        );
    }
    // Trailing byte on the verifying key bytes.
    let mut bad_vk = f.vk_bytes.clone();
    bad_vk.push(0x00);
    assert_eq!(
        Groth16Gate::from_pinned_vk(1, &bad_vk, sha256(&bad_vk)).map(|_| ()),
        Err(GateError::TrailingBytes)
    );
    // Trailing byte on a prepared verifying key.
    let pvk = PreparedVerifyingKey::from(f.vk.clone());
    let mut pvk_bytes = ser(&pvk);
    pvk_bytes.push(0x00);
    assert_eq!(
        Groth16Gate::from_pinned_pvk(1, &pvk_bytes, sha256(&pvk_bytes)).map(|_| ()),
        Err(GateError::TrailingBytes)
    );
    // Truncated encodings are InvalidEncoding.
    let truncated = &f.proof_bytes[..f.proof_bytes.len() - 5];
    assert_eq!(
        deserialize_proof_strict(truncated),
        Err(GateError::InvalidEncoding)
    );
}

#[test]
fn test_groth16_reject_mismatched_gamma_delta() {
    let f = fixture();
    let mut degenerate = f.vk.clone();
    degenerate.gamma_g2 = degenerate.delta_g2;
    let degenerate_bytes = ser(&degenerate);
    assert_eq!(
        validate_verifying_key(&degenerate),
        Err(GateError::DegenerateVerifyingKey)
    );
    // Pinned to its own (attacker) digest, the gate still rejects the key structure.
    assert_eq!(
        Groth16Gate::from_pinned_vk(1, &degenerate_bytes, sha256(&degenerate_bytes)).map(|_| ()),
        Err(GateError::DegenerateVerifyingKey)
    );
    // With the honest pin, the hash mismatch fires first.
    assert_eq!(
        Groth16Gate::from_pinned_vk(1, &degenerate_bytes, sha256(&f.vk_bytes)).map(|_| ()),
        Err(GateError::PvkHashMismatch)
    );
}

#[test]
fn test_groth16_reject_identity_proof_element() {
    let f = fixture();
    let gate = Groth16Gate::from_pinned_vk(1, &f.vk_bytes, sha256(&f.vk_bytes)).unwrap();
    let id_g1 = ark_bn254::G1Affine::identity();
    let id_g2 = G2Affine::identity();
    // proof.a identity
    let mut p = f.proof.clone();
    p.a = id_g1;
    assert_eq!(
        gate.verify(&ser(&p), &[f.input]),
        Err(GateError::IdentityPoint)
    );
    // proof.b identity
    let mut p = f.proof.clone();
    p.b = id_g2;
    assert_eq!(
        gate.verify(&ser(&p), &[f.input]),
        Err(GateError::IdentityPoint)
    );
    // proof.c identity
    let mut p = f.proof.clone();
    p.c = id_g1;
    assert_eq!(
        gate.verify(&ser(&p), &[f.input]),
        Err(GateError::IdentityPoint)
    );
}

#[test]
fn test_groth16_reject_identity_vk_elements() {
    let f = fixture();
    let id_g1 = ark_bn254::G1Affine::identity();
    let id_g2 = G2Affine::identity();
    let mut v = f.vk.clone();
    v.alpha_g1 = id_g1;
    assert_eq!(validate_verifying_key(&v), Err(GateError::IdentityPoint));
    let mut v = f.vk.clone();
    v.beta_g2 = id_g2;
    assert_eq!(validate_verifying_key(&v), Err(GateError::IdentityPoint));
    let mut v = f.vk.clone();
    v.gamma_g2 = id_g2;
    assert_eq!(validate_verifying_key(&v), Err(GateError::IdentityPoint));
    let mut v = f.vk.clone();
    v.delta_g2 = id_g2;
    assert_eq!(validate_verifying_key(&v), Err(GateError::IdentityPoint));
    let mut v = f.vk.clone();
    v.gamma_abc_g1[0] = id_g1;
    assert_eq!(validate_verifying_key(&v), Err(GateError::IdentityPoint));
    // Empty gamma_abc_g1 and oversized gamma_abc_g1.
    let mut v = f.vk.clone();
    v.gamma_abc_g1.clear();
    assert_eq!(validate_verifying_key(&v), Err(GateError::EmptyGammaAbc));
    let mut v = f.vk.clone();
    v.gamma_abc_g1 = vec![v.gamma_abc_g1[0]; MAX_PUBLIC_INPUTS + 2];
    assert_eq!(
        validate_verifying_key(&v),
        Err(GateError::TooManyPublicInputs(MAX_PUBLIC_INPUTS + 1))
    );
}

#[test]
fn test_groth16_reject_subgroup_proof_and_vk_elements() {
    let f = fixture();
    // Find an on-curve G2 point outside the prime-order subgroup (BN254 G2 has a large
    // cofactor, so almost every on-curve point is outside the subgroup).
    let mut bad_g2 = None;
    for i in 0u64..1_000 {
        let x = Fq2::new(Fq::from(i + 1), Fq::from(i + 2));
        if let Some(pt) = G2Affine::get_point_from_x_unchecked(x, false) {
            if pt.is_on_curve() && !pt.is_in_correct_subgroup_assuming_on_curve() {
                bad_g2 = Some(pt);
                break;
            }
        }
    }
    let bad_b = bad_g2.expect("an on-curve non-subgroup G2 point must exist");
    let mut p = f.proof.clone();
    p.b = bad_b;
    assert_eq!(validate_proof(&p), Err(GateError::SubgroupCheckFailed));
    // Serialized through the gate: canonical deserialization (Validate::Yes) or the
    // explicit subgroup check must reject it — never accept.
    let gate = Groth16Gate::from_pinned_vk(1, &f.vk_bytes, sha256(&f.vk_bytes)).unwrap();
    assert!(matches!(
        gate.verify(&ser(&p), &[f.input]),
        Err(GateError::SubgroupCheckFailed) | Err(GateError::InvalidEncoding)
    ));
    // Same for a verifying key element.
    let mut v = f.vk.clone();
    v.gamma_g2 = bad_b;
    assert!(v.gamma_g2 != v.delta_g2);
    assert_eq!(
        validate_verifying_key(&v),
        Err(GateError::SubgroupCheckFailed)
    );
}

#[test]
fn test_groth16_reject_pvk_hash_mismatch_and_pinning_registry() {
    let f = fixture();
    let vk_sha = sha256(&f.vk_bytes);
    // Wrong digest → PvkHashMismatch.
    let mut wrong_sha = vk_sha;
    wrong_sha[0] ^= 0x01;
    assert_eq!(
        Groth16Gate::from_pinned_vk(1, &f.vk_bytes, wrong_sha).map(|_| ()),
        Err(GateError::PvkHashMismatch)
    );
    // Any mutated byte in the key also fails the pin.
    let mut mutated = f.vk_bytes.clone();
    mutated[10] ^= 0x01;
    assert_eq!(
        Groth16Gate::from_pinned_vk(1, &mutated, vk_sha).map(|_| ()),
        Err(GateError::PvkHashMismatch)
    );

    // Runtime registry: register → init → verify; unknown version and duplicates fail.
    let mut reg = PvkPinRegistry::new();
    let pin = PvkPin {
        circuit_version: 7,
        sha256: vk_sha,
        artifact: PinnedArtifact::VerifyingKey,
    };
    reg.register(pin).unwrap();
    assert_eq!(reg.register(pin), Err(GateError::DuplicatePin(7)));
    let zero_pin = PvkPin {
        circuit_version: 8,
        sha256: [0u8; 32],
        artifact: PinnedArtifact::VerifyingKey,
    };
    assert_eq!(reg.register(zero_pin), Err(GateError::PvkHashMismatch));
    assert_eq!(
        reg.init(99, &f.vk_bytes).map(|_| ()),
        Err(GateError::UnknownCircuit(99))
    );
    reg.verify(7, &f.vk_bytes, &f.proof_bytes, &[f.input])
        .unwrap();
    assert_eq!(
        reg.verify(7, &f.vk_bytes, &f.proof_bytes, &[fr_to_le_bytes(&Fr::from(4u64))]),
        Err(GateError::VerificationFailed)
    );
    assert_eq!(
        reg.verify(7, &mutated, &f.proof_bytes, &[f.input]),
        Err(GateError::PvkHashMismatch)
    );

    // PreparedVerifyingKey artifact support: precomputed fields are recomputed from vk.
    let pvk = PreparedVerifyingKey::from(f.vk.clone());
    let pvk_bytes = ser(&pvk);
    let mut reg_pvk = PvkPinRegistry::new();
    reg_pvk
        .register(PvkPin {
            circuit_version: 9,
            sha256: sha256(&pvk_bytes),
            artifact: PinnedArtifact::PreparedVerifyingKey,
        })
        .unwrap();
    reg_pvk
        .verify(9, &pvk_bytes, &f.proof_bytes, &[f.input])
        .unwrap();

    // Tampering a precomputed field does not change verification (it is never trusted;
    // the gate rebuilds it from the validated vk).
    let mut tampered = pvk.clone();
    tampered.alpha_g1_beta_g2 = Default::default();
    let tampered_bytes = ser(&tampered);
    let gate = Groth16Gate::from_pinned_pvk(9, &tampered_bytes, sha256(&tampered_bytes)).unwrap();
    gate.verify(&f.proof_bytes, &[f.input]).unwrap();
}

#[test]
fn test_groth16_reject_proof_from_another_circuit_key() {
    let f = fixture();
    let mut rng = rand::rngs::StdRng::seed_from_u64(0x5EED_9999);
    let (pk2, _vk2) = Groth16::<Bn254>::circuit_specific_setup(
        SquareCircuit {
            a: Some(Fr::from(4u64)),
        },
        &mut rng,
    )
    .unwrap();
    // Proof of 4^2 = 16 under a different proving key, verified against the first gate.
    let proof2 = Groth16::<Bn254>::prove(
        &pk2,
        SquareCircuit {
            a: Some(Fr::from(4u64)),
        },
        &mut rng,
    )
    .unwrap();
    let gate = Groth16Gate::from_pinned_vk(1, &f.vk_bytes, sha256(&f.vk_bytes)).unwrap();
    assert_eq!(
        gate.verify(&ser(&proof2), &[fr_to_le_bytes(&Fr::from(16u64))]),
        Err(GateError::VerificationFailed)
    );
}
