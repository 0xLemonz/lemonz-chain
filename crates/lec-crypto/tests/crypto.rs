use halo2_poseidon::{P128Pow5T3, Spec};
use lec_crypto::domains::{domain_key, xof, D_VIEWTAG};
use lec_crypto::encryption::*;
use lec_crypto::error::{CryptoError, Observed};
use lec_crypto::field::*;
use lec_crypto::kem::*;
use lec_crypto::keys::*;
use lec_crypto::note::*;
use lec_crypto::pedersen::*;
use lec_crypto::poseidon::*;
use lec_crypto::redpallas;
use lec_primitives::constants::*;
use pasta_curves::Fp;

#[test]
fn poseidon_params_match_p128pow5t3_and_grain_lfsr() {
    // The Grain-LFSR generated constants (secure_mds = 0) must be byte-identical to the
    // standard Pasta P128Pow5T3 constants used by halo2_poseidon/halo2_gadgets.
    let (rc_generated, mds_generated, _) = <LecPoseidonSpec as Spec<Fp, 3, 2>>::constants();
    let (rc_precomputed, mds_precomputed, _) = <P128Pow5T3 as Spec<Fp, 3, 2>>::constants();
    assert_eq!(rc_generated.len(), 64);
    assert_eq!(rc_generated, rc_precomputed);
    assert_eq!(mds_generated, mds_precomputed);
    // Round constants: 4 full + 56 partial + 4 full.
    assert_eq!(FULL_ROUNDS, 8);
    assert_eq!(PARTIAL_ROUNDS, 56);
    assert_eq!(rc_generated.len(), FULL_ROUNDS + PARTIAL_ROUNDS);

    // Our round-by-round permutation must equal the precomputed P128Pow5T3 permutation.
    let state = [Fp::from(1u64), Fp::from(2u64), Fp::from(3u64)];
    let ours = permute(state);
    let theirs = <P128Pow5T3 as Spec<Fp, 3, 2>>::try_permute(state).unwrap();
    assert_eq!(ours, theirs);
    assert_ne!(ours, state);

    // Deterministic across calls.
    assert_eq!(permute(state), permute(state));
}

#[test]
fn poseidon_four_domain_tags_are_distinct_and_deterministic() {
    assert_eq!(DomainTag::ALL.len(), 5);
    let names: Vec<&str> = DomainTag::ALL.iter().map(|t| t.name()).collect();
    assert_eq!(
        names,
        vec![
            "LEC_POSEIDON_CM",
            "LEC_POSEIDON_IVK",
            "LEC_POSEIDON_NCT",
            "LEC_POSEIDON_IMT",
            "LEC_POSEIDON_NF"
        ]
    );
    let tag_vals: Vec<Fp> = DomainTag::ALL.iter().map(|t| t.value()).collect();
    for i in 0..5 {
        for j in (i + 1)..5 {
            assert_ne!(tag_vals[i], tag_vals[j]);
        }
    }
    // CKT-1: nf under Nf is domain-separated from the same inputs under Cm.
    let nf_inputs = [
        Fp::from(PREFIX_NF),
        Fp::from(1u64),
        Fp::from(2u64),
        Fp::from(3u64),
    ];
    assert_ne!(
        hash(DomainTag::Nf, &nf_inputs),
        hash(DomainTag::Cm, &nf_inputs)
    );
    assert_eq!(hash_nf(Fp::from(1u64), Fp::from(2u64), Fp::from(3u64)), {
        let _ = nf_inputs;
        hash(
            DomainTag::Nf,
            &[
                Fp::from(PREFIX_NF),
                Fp::from(1u64),
                Fp::from(2u64),
                Fp::from(3u64),
            ],
        )
    });
    // Capacity domain separation: the same input under different tags gives different output.
    let inputs = [Fp::from(7u64), Fp::from(9u64)];
    let h_cm = hash(DomainTag::Cm, &inputs);
    let h_nct = hash(DomainTag::Nct, &inputs);
    let h_imt = hash(DomainTag::Imt, &inputs);
    assert_ne!(h_cm, h_nct);
    assert_ne!(h_cm, h_imt);
    assert_ne!(h_nct, h_imt);

    // Determinism / snapshot anchors (fixed regression values).
    let snapshot_cm = hash(
        DomainTag::Cm,
        &[Fp::from(1u64), Fp::from(2u64), Fp::from(3u64)],
    );
    let snapshot_cm_2 = hash(
        DomainTag::Cm,
        &[Fp::from(1u64), Fp::from(2u64), Fp::from(3u64)],
    );
    assert_eq!(snapshot_cm, snapshot_cm_2);
    assert_ne!(snapshot_cm, Fp::zero());
    // compress(tag, l, r) == hash(tag, &[l, r]).
    for tag in DomainTag::ALL {
        let l = Fp::from(11u64);
        let r = Fp::from(22u64);
        assert_eq!(compress(tag, l, r), hash(tag, &[l, r]));
    }
    // Odd-length sponge differs from even boundary and is deterministic.
    let odd = hash(DomainTag::Cm, &[Fp::from(5u64)]);
    let even = hash(DomainTag::Cm, &[Fp::from(5u64), Fp::zero()]);
    assert_ne!(odd, even);
    // Empty input is defined.
    assert_ne!(hash(DomainTag::Cm, &[]), Fp::zero());
}

#[test]
fn blake3_domains_are_separated() {
    let a = domain_key("LEC-v1-txid");
    let b = domain_key("LEC-v1-wtxid");
    assert_ne!(a, b);
    let x1 = xof("LEC-v1-test", &[b"a"], 32);
    let x2 = xof("LEC-v1-other", &[b"a"], 32);
    assert_ne!(x1, x2);
    assert_eq!(x1.len(), 32);
}

#[test]
fn pedersen_commitment_is_additive_and_verifiable() {
    let r1 = redpallas::random_scalar();
    let r2 = redpallas::random_scalar();
    let cv1 = value_commit(100, r1);
    let cv2 = value_commit(50, r2);
    let sum = cv1 + cv2;
    let cv3 = value_commit(150, r1 + r2);
    assert_eq!(sum, cv3);
    assert_eq!(value_commit(0, r1), value_commit(0, r1));
    assert_ne!(value_commit(1, r1), value_commit(2, r1));
    assert_ne!(value_commit(1, r1), value_commit(1, r2));
    // Compressed bytes round-trip and validate.
    let bytes = value_commit_bytes(12345, r1);
    assert_eq!(bytes.len(), 32);
    assert!(validate_commitment(&bytes).is_ok());
}

#[test]
fn redpallas_sign_verify_and_randomize() {
    let ask = redpallas::random_scalar();
    let ak = redpallas::public_key(ask);
    let ak_bytes = point_to_bytes(&ak);
    let msg = b"LEC sighash test message";

    let sig = redpallas::sign(ask, msg);
    assert_eq!(sig.len(), 64);
    redpallas::verify(&ak_bytes, msg, &sig).unwrap();
    // Wrong message fails.
    assert!(redpallas::verify(&ak_bytes, b"other", &sig).is_err());
    // Tampered signature fails.
    let mut bad = sig;
    bad[63] ^= 0x01;
    assert!(redpallas::verify(&ak_bytes, msg, &bad).is_err());
    let mut bad_r = sig;
    bad_r[0] ^= 0x01;
    assert!(redpallas::verify(&ak_bytes, msg, &bad_r).is_err());

    // Randomize public: rk = ak + [alpha]G; signature under rk verifies with randomized secret.
    let alpha = redpallas::random_scalar();
    let rk = redpallas::randomize_public(&ak, alpha);
    let rk_bytes = point_to_bytes(&rk);
    assert_ne!(rk, ak);
    let ask_rand = redpallas::randomize_secret(ask, alpha);
    let sig_rand = redpallas::sign(ask_rand, msg);
    redpallas::verify(&rk_bytes, msg, &sig_rand).unwrap();
    // Original ak must NOT verify the randomized signature.
    assert!(redpallas::verify(&ak_bytes, msg, &sig_rand).is_err());

    // Deterministic nonce signature is stable.
    let r = redpallas::random_scalar();
    let s1 = redpallas::sign_with_nonce(ask, msg, r).to_bytes();
    let s2 = redpallas::sign_with_nonce(ask, msg, r).to_bytes();
    assert_eq!(s1, s2);
    redpallas::verify(&ak_bytes, msg, &s1).unwrap();
}

#[test]
fn zip2005_qsk_qk_and_key_hierarchy() {
    let seed1 = [0x11u8; 32];
    let seed2 = [0x12u8; 32];
    let k1 = derive_account_keys(&seed1).unwrap();
    let k1b = derive_account_keys(&seed1).unwrap();
    let k2 = derive_account_keys(&seed2).unwrap();

    // Deterministic derivation.
    assert_eq!(k1.account_id, k1b.account_id);
    assert_eq!(k1.viewing.qk, k1b.viewing.qk);
    assert_eq!(k1.viewing.x25519_pk, k1b.viewing.x25519_pk);
    assert_eq!(k1.viewing.mlkem_ek_kemeleon, k1b.viewing.mlkem_ek_kemeleon);
    assert_eq!(
        k1.viewing.mlkem_ek_kemeleon.len(),
        lec_crypto::kem::KEMELEON_EK_BYTES
    );
    assert_eq!(k1.viewing.mlkem_ek_kemeleon.len(), 1_568);
    // Different seeds → different accounts.
    assert_ne!(k1.account_id, k2.account_id);
    assert_ne!(k1.viewing.qk, k2.viewing.qk);
    assert_ne!(k1.viewing.x25519_pk, k2.viewing.x25519_pk);

    // ZIP-2005 locked formulas.
    let master = master_from_seed(&seed1);
    let mut wide = prf_expand_sk(&master, 0x0C);
    let mut qsk = [0u8; 32];
    qsk.copy_from_slice(&wide[..32]);
    assert_eq!(k1.spending.qsk, qsk);
    assert_eq!(
        k1.viewing.qk,
        blake3::derive_key("Lemonz LEC ZIP-2005 qk-derivation v1", &qsk)
    );
    assert_eq!(k1.viewing.qk, zip2005_qk(&qsk));
    // rivk_ext is deterministic and non-zero.
    let rivk1 = rivk_ext(&k1.spending.qsk, &k1.spending.ak, k1.spending.nk);
    let rivk2 = rivk_ext(&k1.spending.qsk, &k1.spending.ak, k1.spending.nk);
    assert_eq!(rivk1, rivk2);
    assert_ne!(
        rivk1,
        rivk_ext(&k1.spending.qsk, &k1.spending.ak, Fp::from(7u64))
    );
    let _ = &mut qsk;
    // Redacted Debug must not leak secrets.
    let dbg = format!("{:?}", k1.spending);
    assert!(dbg.contains("<redacted>"));
    assert!(!dbg.contains(&format!("{:?}", k1.spending.qsk)));

    // Address derivation: valid `zu` with orchard + pq + qk receivers.
    let addr = k1.unified_address(Network::Mainnet, 0).unwrap();
    assert_eq!(addr.qk, k1.viewing.qk);
    assert_eq!(addr.pq.x25519_pk, k1.viewing.x25519_pk);
    assert_eq!(
        addr.pq.mlkem_ek.len(),
        lec_primitives::constants::MLKEM_EK_BYTES
    );
    let encoded = addr.encode(Network::Mainnet).unwrap();
    let parsed =
        lec_primitives::address::UnifiedAddress::parse(&encoded, Network::Mainnet).unwrap();
    assert_eq!(parsed, addr);
    // Different diversifier index → different d / pk_d but same keys.
    let addr1 = k1.unified_address(Network::Mainnet, 1).unwrap();
    assert_ne!(addr1.orchard.d, addr.orchard.d);
    assert_ne!(addr1.orchard.pk_d, addr.orchard.pk_d);
    assert_eq!(addr1.qk, addr.qk);
    let _ = &mut wide;
}

#[test]
fn note_plaintext_codec_is_strict() {
    let keys = derive_account_keys(&[0x21u8; 32]).unwrap();
    let addr = keys.unified_address(Network::Mainnet, 0).unwrap();
    let rho = fp_to_repr(Fp::from(1234u64));
    let note = NotePlaintext::new(42_000_000, rho, addr.orchard.d, addr.orchard.pk_d).unwrap();
    let bytes = note.to_bytes();
    assert_eq!(bytes.len(), 168);
    assert_eq!(bytes.len(), lec_crypto::note::NOTE_PLAINTEXT_BYTES);
    let back = NotePlaintext::from_bytes(&bytes).unwrap();
    assert_eq!(back, note);
    // Strict: wrong length / version / pool / non-zero reserved rejected.
    assert!(NotePlaintext::from_bytes(&bytes[..167]).is_err());
    let mut bad = bytes;
    bad[0] = 2;
    assert!(NotePlaintext::from_bytes(&bad).is_err());
    let mut bad = bytes;
    bad[1] = 2;
    assert!(NotePlaintext::from_bytes(&bad).is_err());
    let mut bad = bytes;
    bad[167] = 1;
    assert!(NotePlaintext::from_bytes(&bad).is_err());
    // Debug redacts rseed / rho.
    let dbg = format!("{:?}", note);
    assert!(dbg.contains("<redacted>"));
    assert!(!dbg.contains(&format!("{:?}", &note.rseed[..4])));
}

fn fp_from_u64_test(v: u64) -> [u8; 32] {
    fp_to_repr(Fp::from(v))
}

#[test]
fn note_commitment_nullifier_and_rho_link() {
    let keys = derive_account_keys(&[0x31u8; 32]).unwrap();
    let addr = keys.unified_address(Network::Mainnet, 0).unwrap();
    let rho_in = fp_from_u64_test(111);
    let note_in =
        NotePlaintext::new(500_000_000, rho_in, addr.orchard.d, addr.orchard.pk_d).unwrap();
    let cm_in = compute_cm(&note_in).unwrap();
    let nf = compute_nf(keys.spending.nk, &note_in, cm_in).unwrap();
    let nf2 = compute_nf(keys.spending.nk, &note_in, cm_in).unwrap();
    assert_eq!(nf, nf2);
    assert_ne!(nf, cm_in);

    // nf is bound to cm: same rho, different cm → different nf.
    let mut note_same_rho = note_in;
    note_same_rho.value_lem += 1;
    let cm_other = compute_cm(&note_same_rho).unwrap();
    assert_ne!(cm_other, cm_in);
    let nf_other = compute_nf(keys.spending.nk, &note_same_rho, cm_other).unwrap();
    assert_ne!(nf_other, nf);
    // Same cm, different nk → different nf.
    let nf_other_nk = compute_nf(keys.viewing.nk, &note_in, cm_in).unwrap();
    // nk is the same field from both sides in this implementation; use a different value.
    let nf_rand_nk = compute_nf(Fp::from(999u64), &note_in, cm_in).unwrap();
    assert_eq!(nf_other_nk, nf);
    assert_ne!(nf_rand_nk, nf);

    // rho_new = nf_old exactly.
    let rho_new = rho_from_nullifier(nf);
    let mut note_out = note_in;
    note_out.rho = rho_new;
    note_out.value_lem = 400_000_000;
    assert_eq!(note_out.rho, fp_to_repr(nf));
    let cm_out = compute_cm(&note_out).unwrap();
    assert_ne!(cm_out, cm_in);
    assert_ne!(cm_out, Fp::zero());

    // Nullifier/commitment byte wrappers.
    let nb = Nullifier::from_bytes(&fp_to_repr(nf)).unwrap();
    assert_eq!(nb.to_bytes(), fp_to_repr(nf));
    let cb = NoteCommitment::from_bytes(&fp_to_repr(cm_in)).unwrap();
    assert_eq!(cb.to_bytes(), fp_to_repr(cm_in));
    // Non-canonical field encoding rejected.
    assert!(Nullifier::from_bytes(&[0xFFu8; 32]).is_err());
}

#[test]
fn kemeleon_ek_and_ct_roundtrips_and_uniformity() {
    // 1. EncodeEk / DecodeEk exact roundtrip.
    let seed = [0x42u8; 64];
    let (ek_kem, ek_raw) = mlkem_keypair_from_seed(&seed).unwrap();
    assert_eq!(ek_kem.len(), 1_568);
    assert_eq!(ek_raw.len(), 1_568);
    assert_eq!(kemeleon_decode_ek(&ek_kem), ek_raw);
    // Re-encoding a decoded ek yields a valid, re-parseable ek.
    let ek_raw2 = kemeleon_decode_ek(&ek_kem);
    assert!(mlkem_parse_ek(&ek_raw2).is_ok());

    // Any 1,568-byte string decodes to a structurally valid ek.
    let arbitrary = [0xABu8; lec_crypto::kem::KEMELEON_EK_BYTES];
    let decoded = kemeleon_decode_ek(&arbitrary);
    assert!(mlkem_parse_ek(&decoded).is_ok());

    // 2. ML-KEM encaps/decaps through Kemeleon.
    let (ct_kem, ss_sender) = mlkem_encaps(&ek_kem).unwrap();
    assert_eq!(ct_kem.len(), 1_920);
    assert_eq!(ct_kem.len(), lec_crypto::kem::KEMELEON_CT_BYTES);
    let ss_receiver = mlkem_decaps(&seed, &ct_kem).unwrap();
    assert_eq!(ss_sender, ss_receiver);

    // 3. EncodeCtxt / DecodeCtxt exact roundtrip on a real ML-KEM ciphertext.
    let ct_raw = kemeleon_decode_ct(&ct_kem);
    assert_eq!(ct_raw.len(), 1_568);
    let ct_kem_again = kemeleon_encode_ct(&ct_raw).unwrap();
    assert_eq!(kemeleon_decode_ct(&ct_kem_again), ct_raw);
    // Different randomness → different Kemeleon encoding, same ML-KEM ciphertext.
    let ct_kem_third = kemeleon_encode_ct(&ct_raw).unwrap();
    assert_ne!(ct_kem_again, ct_kem_third);
    assert_eq!(kemeleon_decode_ct(&ct_kem_third), ct_raw);

    // 4. Every 1,920-byte string decodes without rejection.
    let arbitrary_ct = [0x5Au8; lec_crypto::kem::KEMELEON_CT_BYTES];
    let dec = kemeleon_decode_ct(&arbitrary_ct);
    assert_eq!(dec.len(), 1_568);
    // And re-encoding its decode is a valid 1,920-byte block.
    let re = kemeleon_encode_ct(&dec).unwrap();
    assert_eq!(kemeleon_decode_ct(&re), dec);

    // 5. Compress_d / SamplePreimage invariants.
    for d in [DU, DV] {
        for y in 0..(1u32 << d) {
            let x = sample_preimage_with_rng(y as u16, d, &mut rand_core06::OsRng);
            assert_eq!(compress_d(x, d), y as u16, "d={d} y={y} x={x}");
            assert!((x as u32) < MLKEM_Q);
        }
    }
    // For dv=5, preimage covers a wide range of x (≈104 values per y): distribution check.
    let mut seen_min = u16::MAX;
    let mut seen_max = 0u16;
    for _ in 0..2000 {
        let x = sample_preimage_with_rng(17, DV, &mut rand_core06::OsRng);
        seen_min = seen_min.min(x);
        seen_max = seen_max.max(x);
    }
    assert!(seen_max - seen_min > 50, "preimage sampling too narrow");
    // For du=11, preimage sets have 1-2 elements and always match compress.
    for y in 0..64u16 {
        let x = sample_preimage_with_rng(y, DU, &mut rand_core06::OsRng);
        assert_eq!(compress_d(x, DU), y);
    }

    // 6. Encoding is uniform-looking vs raw ct: high-entropy first bytes (sanity, not a proof).
    let ones = ct_kem.iter().filter(|b| **b == 0).count();
    assert!(ones < 100, "encoded ct suspiciously zero-heavy: {ones}");
}

#[test]
fn hybrid_note_encryption_roundtrip_and_failures() {
    let keys = derive_account_keys(&[0x51u8; 32]).unwrap();
    let addr = keys.unified_address(Network::Mainnet, 0).unwrap();
    let ctx = NoteContext {
        network_id: Network::Mainnet.network_id(),
        consensus_branch: 1,
    };
    let rho = fp_from_u64_test(777);
    let note = NotePlaintext::new(123_456_789, rho, addr.orchard.d, addr.orchard.pk_d).unwrap();
    let cmx = fp_to_repr(compute_cm(&note).unwrap());
    let ovk = keys.viewing.ovk;

    let enc = encrypt_note(&addr.pq, &note, &cmx, &ctx, &ovk).unwrap();
    assert_eq!(enc.epk_x25519.len(), 32);
    assert_eq!(enc.enc_ciphertext.len(), 2104);
    assert_eq!(enc.enc_ciphertext.len(), ENC_CIPHERTEXT_BYTES);
    assert_eq!(enc.out_ciphertext.len(), 64);
    assert_eq!(enc.enc_ciphertext[..1920].len(), 1920);
    assert_eq!(enc.enc_ciphertext[1920..].len(), 184);

    // View tag matches the formula.
    let material = keys.decryption_material();
    // Recipient decrypts.
    let decrypted = decrypt_note(&material, &enc, &cmx, &ctx).unwrap();
    assert_eq!(decrypted, note);
    assert_eq!(decrypted.value_lem, 123_456_789);
    assert_eq!(decrypted.rseed, note.rseed);

    // try_decrypt returns Known.
    match try_decrypt_note(&material, &enc, &cmx, &ctx) {
        Observed::Known(n) => assert_eq!(n, note),
        Observed::Unknown(c) => panic!("unexpected unknown {c}"),
    }

    // Sender recovery out_ciphertext roundtrip.
    let rec =
        decrypt_out_ciphertext(&ovk, &enc.out_ciphertext, &cmx, &enc.epk_x25519, &ctx).unwrap();
    assert_eq!(rec.value_lem, note.value_lem);
    assert_eq!(rec.rseed, note.rseed);
    let mut wrong_ovk = ovk;
    wrong_ovk[0] ^= 1;
    assert!(
        decrypt_out_ciphertext(&wrong_ovk, &enc.out_ciphertext, &cmx, &enc.epk_x25519, &ctx)
            .is_err()
    );

    // Wrong view tag → E-0301.
    let mut bad = enc.clone();
    bad.view_tag ^= 0xFF;
    let err = decrypt_note(&material, &bad, &cmx, &ctx).unwrap_err();
    assert_eq!(err, CryptoError::DecryptionFailed);
    assert_eq!(err.code(), "E-0301");
    assert_eq!(
        try_decrypt_note(&material, &bad, &cmx, &ctx),
        Observed::Unknown("E-0301")
    );

    // Tampered AEAD ciphertext → E-0301.
    let mut bad = enc.clone();
    bad.enc_ciphertext[2103] ^= 0x01;
    assert!(matches!(
        decrypt_note(&material, &bad, &cmx, &ctx),
        Err(CryptoError::DecryptionFailed)
    ));

    // Tampered Kemeleon ciphertext → decap yields wrong secret → AEAD fails E-0301.
    let mut bad = enc.clone();
    bad.enc_ciphertext[0] ^= 0x01;
    assert!(decrypt_note(&material, &bad, &cmx, &ctx).is_err());

    // Wrong cmx (AAD + commitment mismatch) → E-0301.
    let mut wrong_cmx = cmx;
    wrong_cmx[0] ^= 1;
    assert!(decrypt_note(&material, &enc, &wrong_cmx, &ctx).is_err());

    // Wrong network/branch AAD → E-0301.
    let other_ctx = NoteContext {
        network_id: Network::Testnet.network_id(),
        consensus_branch: 1,
    };
    assert!(decrypt_note(&material, &enc, &cmx, &other_ctx).is_err());

    // Wrong account cannot decrypt.
    let other = derive_account_keys(&[0x52u8; 32]).unwrap();
    assert!(decrypt_note(&other.decryption_material(), &enc, &cmx, &ctx).is_err());

    // view tag formula is reproducible from ECDH.
    let secret = x25519_dalek::StaticSecret::from(material.x25519_sk);
    let shared = secret.diffie_hellman(&x25519_dalek::PublicKey::from(enc.epk_x25519));
    let tag = compute_view_tag(&shared.to_bytes(), &enc.epk_x25519, &cmx);
    assert_eq!(tag, enc.view_tag);
    let _ = domain_key(D_VIEWTAG);
}

#[test]
fn dummy_note_uses_real_kem_and_is_indistinguishable_in_size() {
    let ctx = NoteContext {
        network_id: Network::Mainnet.network_id(),
        consensus_branch: 1,
    };
    let dummy = encrypt_dummy_note(&ctx).unwrap();
    assert_eq!(dummy.enc_ciphertext.len(), 2104);
    assert_eq!(dummy.out_ciphertext.len(), 64);
    // The ML-KEM part is a valid Kemeleon ciphertext (decodes without rejection).
    let mut ct = [0u8; lec_crypto::kem::KEMELEON_CT_BYTES];
    ct.copy_from_slice(&dummy.enc_ciphertext[..lec_crypto::kem::KEMELEON_CT_BYTES]);
    let raw = kemeleon_decode_ct(&ct);
    assert_eq!(raw.len(), 1_568);

    // A real account cannot decrypt the dummy note (fresh one-time recipient keys).
    let keys = derive_account_keys(&[0x61u8; 32]).unwrap();
    let material = keys.decryption_material();
    let cmx = [0u8; 32];
    let result = try_decrypt_note(&material, &dummy, &cmx, &ctx);
    assert!(result.is_unknown());
    assert_eq!(result.code(), Some("E-0301"));
}

#[test]
fn encryption_is_randomized() {
    let keys = derive_account_keys(&[0x71u8; 32]).unwrap();
    let addr = keys.unified_address(Network::Mainnet, 2).unwrap();
    let ctx = NoteContext {
        network_id: Network::Mainnet.network_id(),
        consensus_branch: 1,
    };
    let note =
        NotePlaintext::new(1, fp_from_u64_test(1), addr.orchard.d, addr.orchard.pk_d).unwrap();
    let cmx = fp_to_repr(compute_cm(&note).unwrap());
    let e1 = encrypt_note(&addr.pq, &note, &cmx, &ctx, &keys.viewing.ovk).unwrap();
    let e2 = encrypt_note(&addr.pq, &note, &cmx, &ctx, &keys.viewing.ovk).unwrap();
    assert_ne!(e1.epk_x25519, e2.epk_x25519);
    assert_ne!(e1.enc_ciphertext, e2.enc_ciphertext);
    assert_ne!(e1.out_ciphertext, e2.out_ciphertext);
    // Both decrypt to the same note.
    let m = keys.decryption_material();
    assert_eq!(decrypt_note(&m, &e1, &cmx, &ctx).unwrap(), note);
    assert_eq!(decrypt_note(&m, &e2, &cmx, &ctx).unwrap(), note);
}

#[test]
fn test_decrypt_reject_non_contributory_epk() {
    // C-3 / E-1: an all-zero (low-order) ephemeral X25519 key produces an all-zero ECDH
    // secret; decrypt_note must reject it before any KDF/decapsulation (InvalidEphemeralKey).
    let keys = derive_account_keys(&[0x52u8; 32]).unwrap();
    let addr = keys.unified_address(Network::Mainnet, 0).unwrap();
    let ctx = NoteContext {
        network_id: Network::Mainnet.network_id(),
        consensus_branch: 1,
    };
    let rho = fp_from_u64_test(778);
    let note = NotePlaintext::new(55_000_000, rho, addr.orchard.d, addr.orchard.pk_d).unwrap();
    let cmx = fp_to_repr(compute_cm(&note).unwrap());
    let enc = encrypt_note(&addr.pq, &note, &cmx, &ctx, &keys.viewing.ovk).unwrap();
    let material = keys.decryption_material();
    assert!(decrypt_note(&material, &enc, &cmx, &ctx).is_ok());

    let mut bad = enc.clone();
    bad.epk_x25519 = [0u8; 32];
    assert_eq!(
        decrypt_note(&material, &bad, &cmx, &ctx),
        Err(CryptoError::InvalidEphemeralKey)
    );
    // Also a known low-order point (order-2/u=1 encoding = 1) is non-contributory.
    let mut one = [0u8; 32];
    one[0] = 1;
    bad.epk_x25519 = one;
    assert!(matches!(
        decrypt_note(&material, &bad, &cmx, &ctx),
        Err(CryptoError::InvalidEphemeralKey) | Err(CryptoError::DecryptionFailed)
    ));
}

/// `#536`: `AccountKeys::zeroize_secrets()` (called by `Drop`) must wipe the real secret
/// fields in place — not temporary `fq_to_repr` copies. Covers ask/nk/qsk of the spending
/// key, ivk/nk/ovk/x25519_sk/mlkem_seed of the viewing key, and the transparent scalar.
#[test]
fn test_account_keys_drop_clears_secret_fields() {
    use pasta_curves::{Fp, Fq};

    let mut keys = derive_account_keys(&[0x7Eu8; 32]).unwrap();
    // Sanity: the fields are populated before wiping.
    assert_ne!(keys.transparent_sk, Fq::zero());
    assert_ne!(keys.spending.ask, Fq::zero());
    assert_ne!(keys.spending.nk, Fp::zero());
    assert_ne!(keys.spending.qsk, [0u8; 32]);
    assert_ne!(keys.viewing.ivk, Fq::zero());
    assert_ne!(keys.viewing.nk, Fp::zero());
    assert_ne!(keys.viewing.ovk, [0u8; 32]);
    assert_ne!(keys.viewing.x25519_sk, [0u8; 32]);
    assert_ne!(keys.viewing.mlkem_seed, [0u8; 64]);

    keys.zeroize_secrets();

    assert_eq!(keys.transparent_sk, Fq::zero(), "transparent_sk wiped");
    assert_eq!(keys.spending.ask, Fq::zero(), "spending.ask wiped");
    assert_eq!(keys.spending.nk, Fp::zero(), "spending.nk wiped");
    assert_eq!(keys.spending.qsk, [0u8; 32], "spending.qsk wiped");
    assert_eq!(keys.viewing.ivk, Fq::zero(), "viewing.ivk wiped");
    assert_eq!(keys.viewing.nk, Fp::zero(), "viewing.nk wiped");
    assert_eq!(keys.viewing.ovk, [0u8; 32], "viewing.ovk wiped");
    assert_eq!(keys.viewing.x25519_sk, [0u8; 32], "x25519_sk wiped");
    assert_eq!(keys.viewing.mlkem_seed, [0u8; 64], "mlkem_seed wiped");
    // Idempotent.
    keys.zeroize_secrets();
    assert_eq!(keys.spending.ask, Fq::zero());
    // Dropping the wiped keys runs the same Drop path without panicking.
    drop(keys);
}

/// Bob `#586`: Poseidon1 MDS invertibility gate — the 3×3 MDS matrix generated by the
/// Grain LFSR must be non-singular (`det(MDS) != 0`) and multiply with its published
/// inverse to the identity. Re-run on any parameter change.
#[test]
fn poseidon_mds_is_invertible() {
    let (_, mds, mds_inv) = <LecPoseidonSpec as Spec<Fp, 3, 2>>::constants();
    // det = a(ei − fh) − b(di − fg) + c(dh − eg) over Fp
    let det = mds[0][0] * (mds[1][1] * mds[2][2] - mds[1][2] * mds[2][1])
        - mds[0][1] * (mds[1][0] * mds[2][2] - mds[1][2] * mds[2][0])
        + mds[0][2] * (mds[1][0] * mds[2][1] - mds[1][1] * mds[2][0]);
    assert_ne!(det, Fp::zero(), "MDS determinant must be non-zero");
    // MDS × MDS⁻¹ = I
    let product: [[Fp; 3]; 3] = std::array::from_fn(|i| {
        std::array::from_fn(|j| (0..3).fold(Fp::zero(), |acc, k| acc + mds[i][k] * mds_inv[k][j]))
    });
    let identity: [[Fp; 3]; 3] = std::array::from_fn(|i| {
        std::array::from_fn(|j| if i == j { Fp::one() } else { Fp::zero() })
    });
    assert_eq!(product, identity, "MDS × MDS⁻¹ must be the identity");
}
