//! Phase F adversarial / property / fuzz tests for `lec-crypto`:
//! Poseidon permutation & sponge, Kemeleon ML-KEM-1024 encoding, Pedersen commitments,
//! note commitments / nullifiers, and hybrid note encryption tamper resistance.

use group::Group as _;
use lec_crypto::encryption::*;
use lec_crypto::error::Observed;
use lec_crypto::field::*;
use lec_crypto::kem::*;
use lec_crypto::keys::derive_account_keys;
use lec_crypto::note::*;
use lec_crypto::pedersen::*;
use lec_crypto::poseidon::*;
use lec_primitives::constants::Network;
use pasta_curves::{pallas, Fp, Fq};
use std::collections::HashSet;

/// Deterministic xorshift64* PRNG for reproducible property/fuzz iterations.
struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Rng(seed | 1)
    }
    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x.wrapping_mul(0x9E37_79B9_7F4A_7C15)
    }
    fn bytes(&mut self, out: &mut [u8]) {
        for chunk in out.chunks_mut(8) {
            let v = self.next_u64().to_le_bytes();
            chunk.copy_from_slice(&v[..chunk.len()]);
        }
    }
    fn fp(&mut self) -> Fp {
        let mut b = [0u8; 64];
        self.bytes(&mut b);
        fp_from_uniform_bytes(&b)
    }
    fn fq(&mut self) -> Fq {
        let mut b = [0u8; 64];
        self.bytes(&mut b);
        fq_from_uniform_bytes(&b)
    }
}

#[test]
fn poseidon_permutation_and_sponge_properties() {
    let mut rng = Rng::new(0x1234_5678_9ABC_DEF0);
    let mut seen = HashSet::new();
    for _ in 0..128 {
        let state = [rng.fp(), rng.fp(), rng.fp()];
        let out = permute(state);
        // Deterministic.
        assert_eq!(out, permute(state));
        // Collision-free on the sampled states (at least the first coordinate is unique).
        assert!(seen.insert(fp_to_repr(out[0])), "permutation collision");
        assert_ne!(out, state);
        // Single-field perturbation avalanche: the output must change.
        for i in 0..3 {
            let mut mod_state = state;
            mod_state[i] += Fp::one();
            assert_ne!(permute(mod_state), out);
        }
    }

    // Domain separation and sponge semantics over variable lengths.
    for len in 0..=10usize {
        let inputs: Vec<Fp> = (0..len).map(|_| rng.fp()).collect();
        let h = hash(DomainTag::Cm, &inputs);
        assert_eq!(h, hash_slice(DomainTag::Cm, &inputs));
        assert_eq!(h, hash(DomainTag::Cm, &inputs.clone()));
        for other in DomainTag::ALL {
            if other != DomainTag::Cm {
                assert_ne!(hash(other, &inputs), h, "tag collision len={len}");
            }
        }
        if len > 0 {
            let mut mod_inputs = inputs.clone();
            mod_inputs[len / 2] += Fp::one();
            assert_ne!(hash(DomainTag::Cm, &mod_inputs), h, "input not bound");
        }
    }

    // Tree node compression binds order.
    let l = rng.fp();
    let r = rng.fp();
    assert_ne!(hash_nct_node(l, r), hash_nct_node(r, l));
    assert_ne!(hash_imt_node(l, r), hash_nct_node(l, r));

    // Note commitment binds all six inputs.
    let rcm = rng.fp();
    let d = rng.fp();
    let pkx = rng.fp();
    let pky = rng.fp();
    let value = rng.next_u64();
    let rho = rng.fp();
    let base = hash_cm(rcm, d, pkx, pky, value, rho);
    assert_ne!(hash_cm(rcm + Fp::one(), d, pkx, pky, value, rho), base);
    assert_ne!(hash_cm(rcm, d + Fp::one(), pkx, pky, value, rho), base);
    assert_ne!(hash_cm(rcm, d, pkx + Fp::one(), pky, value, rho), base);
    assert_ne!(hash_cm(rcm, d, pkx, pky + Fp::one(), value, rho), base);
    assert_ne!(hash_cm(rcm, d, pkx, pky, value + 1, rho), base);
    assert_ne!(hash_cm(rcm, d, pkx, pky, value, rho + Fp::one()), base);

    // Nullifier binds nk, rho and cm.
    let nk = rng.fp();
    let nf = hash_nf(nk, rho, base);
    assert_ne!(hash_nf(nk + Fp::one(), rho, base), nf);
    assert_ne!(hash_nf(nk, rho + Fp::one(), base), nf);
    assert_ne!(hash_nf(nk, rho, base + Fp::one()), nf);
    // ivk binds ak.x, ak.y, nk.
    let ivk = hash_ivk(pkx, pky, nk);
    assert_ne!(hash_ivk(pkx + Fp::one(), pky, nk), ivk);
    assert_ne!(hash_ivk(pkx, pky + Fp::one(), nk), ivk);
    assert_ne!(hash_ivk(pkx, pky, nk + Fp::one()), ivk);
}

#[test]
fn kemeleon_mlkem_adversarial_and_property_fuzz() {
    let mut rng = Rng::new(0xCAFE_BABE_1234_5678);

    for i in 0..8u8 {
        let mut seed = [0u8; 64];
        rng.bytes(&mut seed);
        let (ek_kem, ek_raw) = mlkem_keypair_from_seed(&seed).unwrap();
        assert_eq!(kemeleon_decode_ek(&ek_kem), ek_raw);

        // Deterministic XofRng re-encoding is reproducible and decodes to the same raw ek.
        let mut xr = XofRng::new(seed[..32].try_into().unwrap());
        let ek_again = kemeleon_encode_ek_with_rng(&ek_raw, &mut xr).unwrap();
        let mut xr_same = XofRng::new(seed[..32].try_into().unwrap());
        assert_eq!(
            ek_again,
            kemeleon_encode_ek_with_rng(&ek_raw, &mut xr_same).unwrap()
        );
        assert_eq!(kemeleon_decode_ek(&ek_again), ek_raw);

        // A different mask RNG yields different encoded bytes for the same key.
        let mut xr2 = XofRng::new([i.wrapping_add(0x70); 32]);
        let ek_masked = kemeleon_encode_ek_with_rng(&ek_raw, &mut xr2).unwrap();
        assert_ne!(ek_masked, ek_again);
        assert_eq!(kemeleon_decode_ek(&ek_masked), ek_raw);

        // Encaps / decaps through Kemeleon.
        let (ct_kem, ss1) = mlkem_encaps(&ek_kem).unwrap();
        assert_eq!(mlkem_decaps(&seed, &ct_kem).unwrap(), ss1);

        // Tampering a Kemeleon ciphertext changes the decoded ML-KEM ciphertext for some
        // positions (low-bit preimage tweaks can remain inside the same rounding interval,
        // which is Kemeleon's non-rejecting design) and then yields a different shared key
        // via ML-KEM implicit rejection — no panic, no error.
        let orig_raw_ct = kemeleon_decode_ct(&ct_kem);
        let mut tampered = None;
        for pos in (0..KEMELEON_CT_BYTES).step_by(17) {
            let mut t = ct_kem;
            t[pos] ^= 0x01;
            if kemeleon_decode_ct(&t) != orig_raw_ct {
                tampered = Some(t);
                break;
            }
        }
        let bad_ct = tampered.expect("at least one tampered position changes the decoded ct");
        assert_ne!(kemeleon_decode_ct(&bad_ct), orig_raw_ct);
        let ss_bad = mlkem_decaps(&seed, &bad_ct).unwrap();
        assert_ne!(ss_bad, ss1);
    }

    // Arbitrary 1,568-byte strings always decode to a canonical, re-encodable raw ek.
    for _ in 0..16 {
        let mut ek = [0u8; KEMELEON_EK_BYTES];
        rng.bytes(&mut ek);
        let raw = kemeleon_decode_ek(&ek);
        let re = kemeleon_encode_ek(&raw).unwrap();
        assert_eq!(kemeleon_decode_ek(&re), raw);
        assert!(mlkem_parse_ek(&raw).is_ok());
    }

    // Malformed raw ek (12-bit coefficients 0xFFF = 4095 >= q = 3329) must be rejected.
    let bad_raw = [0xFFu8; MLKEM_EK_BYTES];
    let err = kemeleon_encode_ek(&bad_raw).unwrap_err();
    assert_eq!(err.code(), "E-0303");

    // Arbitrary raw ciphertexts roundtrip through EncodeCtxt/DecodeCtxt.
    for _ in 0..8 {
        let mut raw_ct = [0u8; MLKEM_CT_BYTES];
        rng.bytes(&mut raw_ct);
        let enc = kemeleon_encode_ct(&raw_ct).unwrap();
        assert_eq!(kemeleon_decode_ct(&enc), raw_ct);

        let mut ct_kemeleon = [0u8; KEMELEON_CT_BYTES];
        rng.bytes(&mut ct_kemeleon);
        let raw = kemeleon_decode_ct(&ct_kemeleon);
        assert_eq!(raw.len(), MLKEM_CT_BYTES);
        let re = kemeleon_encode_ct(&raw).unwrap();
        assert_eq!(kemeleon_decode_ct(&re), raw);
    }

    // Compress_d / SamplePreimage soundness across the whole domain for d ∈ {DU, DV}.
    let mut xr = XofRng::new([0x5Eu8; 32]);
    for d in [DU, DV] {
        for y in 0..(1u32 << d) {
            let x = sample_preimage_with_rng(y as u16, d, &mut xr);
            assert_eq!(compress_d(x, d), y as u16);
            assert!((x as u32) < MLKEM_Q);
        }
    }

    // VectorDecode never rejects and always yields coefficients < q.
    for _ in 0..32 {
        let mut block = [0u8; KEMELEON_BLOCK_BYTES];
        rng.bytes(&mut block);
        let poly = vector_decode(&block);
        assert!(poly.iter().all(|&c| (c as u32) < MLKEM_Q));
        let re = vector_encode_with_rng(&poly, &mut xr);
        assert_eq!(vector_decode(&re), poly);
    }
}

#[test]
fn pedersen_commitment_properties_and_malformed_points() {
    let mut rng = Rng::new(0xDEAD_BEEF_0BAD_F00D);
    for _ in 0..32 {
        let v1 = rng.next_u64() % 1_000_000_000;
        let v2 = rng.next_u64() % 1_000_000_000;
        let r1 = rng.fq();
        let r2 = rng.fq();
        let c1 = value_commit(v1, r1);
        let c2 = value_commit(v2, r2);
        // Additive homomorphism.
        assert_eq!(c1 + c2, value_commit(v1 + v2, r1 + r2));
        // Blinding homomorphism.
        assert_eq!(
            value_commit(v1, r1) + value_commit(0, r2),
            value_commit(v1, r1 + r2)
        );
        // Byte encoding roundtrip and validity.
        let bytes = value_commit_bytes(v1, r1);
        assert_eq!(point_to_bytes(&c1), bytes);
        assert_eq!(point_from_bytes(&bytes).unwrap(), c1);
        assert!(validate_commitment(&bytes).is_ok());
    }

    // (v = 0, rcv = 0) is the identity point and must be rejected as a commitment.
    assert_eq!(value_commit(0, Fq::zero()), pallas::Point::identity());
    let id_bytes = value_commit_bytes(0, Fq::zero());
    assert_eq!(validate_commitment(&id_bytes).unwrap_err().code(), "E-0302");

    // Random 32-byte strings never panic during point decoding; most are invalid points.
    let mut valid = 0usize;
    for _ in 0..64 {
        let mut b = [0u8; 32];
        rng.bytes(&mut b);
        if point_from_bytes(&b).is_ok() {
            valid += 1;
        }
    }
    assert!(valid < 64, "all random byte strings decoded as points?");

    // Non-canonical field/scalar bytes are rejected.
    assert!(fp_from_repr(&[0xFFu8; 32]).is_err());
    assert!(fq_from_repr(&[0xFFu8; 32]).is_err());
}

#[test]
fn note_and_encryption_tamper_adversarial() {
    let mut rng = Rng::new(0x0F0F_1111_2222_3333);
    let keys = derive_account_keys(&[0x99u8; 32]).unwrap();
    let addr = keys.unified_address(Network::Mainnet, 0).unwrap();
    let other = derive_account_keys(&[0x9Au8; 32]).unwrap();
    let other_addr = other.unified_address(Network::Mainnet, 0).unwrap();
    let ctx = NoteContext {
        network_id: Network::Mainnet.network_id(),
        consensus_branch: 1,
    };
    let material = keys.decryption_material();
    let ovk = keys.viewing.ovk;

    for i in 0..4u64 {
        let rho = fp_to_repr(rng.fp());
        let mut rseed = [0u8; 32];
        rng.bytes(&mut rseed);
        let value = (rng.next_u64() % 1_000_000_000_000) + 1;
        let note =
            NotePlaintext::new_with_rseed(value, rseed, rho, addr.orchard.d, addr.orchard.pk_d)
                .unwrap();
        let cm = compute_cm(&note).unwrap();
        let cmx = fp_to_repr(cm);
        let enc = encrypt_note(&addr.pq, &note, &cmx, &ctx, &ovk).unwrap();
        assert_eq!(decrypt_note(&material, &enc, &cmx, &ctx).unwrap(), note);
        // Sender recovery roundtrip.
        let rec =
            decrypt_out_ciphertext(&ovk, &enc.out_ciphertext, &cmx, &enc.epk_x25519, &ctx).unwrap();
        assert_eq!(rec.value_lem, value);

        // Tamper view tag → Observed::Unknown("E-0301") via fast scan.
        let mut bad = enc.clone();
        bad.view_tag ^= 0x01;
        let obs = try_decrypt_note(&material, &bad, &cmx, &ctx);
        assert!(obs.is_unknown());
        assert_eq!(obs.code(), Some("E-0301"));

        // Tamper epk → decryption fails E-0301.
        let mut bad = enc.clone();
        bad.epk_x25519[i as usize % 32] ^= 0x80;
        assert_eq!(
            decrypt_note(&material, &bad, &cmx, &ctx)
                .unwrap_err()
                .code(),
            "E-0301"
        );

        // Tamper ML-KEM/Kemeleon region or AEAD tail → E-0301.
        for pos in [0usize, 500, 1919, 1920, 2103] {
            let mut bad = enc.clone();
            bad.enc_ciphertext[pos] ^= 0x01;
            let r = decrypt_note(&material, &bad, &cmx, &ctx);
            assert!(r.is_err(), "tampered ciphertext byte {pos} decrypted");
            assert_eq!(r.unwrap_err().code(), "E-0301");
        }

        // Tamper out_ciphertext → sender recovery fails.
        let mut bad = enc.clone();
        bad.out_ciphertext[i as usize % 64] ^= 0x01;
        assert!(
            decrypt_out_ciphertext(&ovk, &bad.out_ciphertext, &cmx, &enc.epk_x25519, &ctx).is_err()
        );

        // Wrong cmx / wrong account / wrong context → E-0301.
        let mut wrong_cmx = cmx;
        wrong_cmx[i as usize % 32] ^= 0x02;
        assert!(decrypt_note(&material, &enc, &wrong_cmx, &ctx).is_err());
        let other_material = other.decryption_material();
        assert!(decrypt_note(&other_material, &enc, &cmx, &ctx).is_err());
        let wrong_ctx = NoteContext {
            network_id: Network::Testnet.network_id(),
            consensus_branch: 1,
        };
        assert!(decrypt_note(&material, &enc, &cmx, &wrong_ctx).is_err());

        // Note commitment binds value, rseed, rho, diversifier, pk_d.
        assert_ne!(
            compute_cm(&NotePlaintext {
                value_lem: value + 1,
                ..note
            })
            .unwrap(),
            cm
        );
        let mut rseed2 = rseed;
        rseed2[0] ^= 0x01;
        assert_ne!(
            compute_cm(&NotePlaintext {
                rseed: rseed2,
                ..note
            })
            .unwrap(),
            cm
        );
        let rho2 = fp_to_repr(rng.fp());
        assert_ne!(
            compute_cm(&NotePlaintext { rho: rho2, ..note }).unwrap(),
            cm
        );
        let mut d2 = addr.orchard.d;
        d2[0] ^= 0x01;
        assert_ne!(
            compute_cm(&NotePlaintext {
                diversifier: d2,
                ..note
            })
            .unwrap(),
            cm
        );
        assert_ne!(
            compute_cm(&NotePlaintext {
                pk_d: other_addr.orchard.pk_d,
                ..note
            })
            .unwrap(),
            cm
        );

        // Nullifier binds nk, rho and cm.
        let nk = rng.fp();
        let nf = compute_nf(nk, &note, cm).unwrap();
        assert_ne!(compute_nf(nk + Fp::one(), &note, cm).unwrap(), nf);
        assert_ne!(compute_nf(nk, &note, cm + Fp::one()).unwrap(), nf);
        assert_ne!(
            compute_nf(nk, &NotePlaintext { rho: rho2, ..note }, cm).unwrap(),
            nf
        );

        // Note plaintext codec rejects non-canonical encodings.
        let mut bytes = note.to_bytes();
        bytes[0] = 9; // bad version
        assert!(NotePlaintext::from_bytes(&bytes).is_err());
        let mut bytes = note.to_bytes();
        bytes[167] = 1; // non-zero reserved byte
        assert!(NotePlaintext::from_bytes(&bytes).is_err());
        let mut bytes_vec = note.to_bytes().to_vec();
        bytes_vec.push(0); // trailing byte
        assert!(NotePlaintext::from_bytes(&bytes_vec).is_err());
    }
    let _ = Observed::<NotePlaintext>::Unknown("E-0301");
}
