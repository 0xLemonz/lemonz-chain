//! X-Wing Cloud-LEC note encryption tests (`#520/#521`, `#530`, `#533`, `#535`).

use lec_crypto::encryption::NoteContext;
use lec_crypto::error::CryptoError;
use lec_crypto::field::fp_to_repr;
use lec_crypto::note::{compute_cm, compute_pk_d, diversify_base_point, NotePlaintext};
use lec_crypto::xwing::{
    cloud_note_aad_hash, decrypt_note_xwing, encrypt_note_xwing, xwing_decaps, xwing_encaps,
    xwing_keypair_from_seed, CloudNoteAad, CLOUD_ENC_CT_BYTES, XWING_CT_BYTES,
};
use pasta_curves::Fq;

fn aad(seed: u8) -> CloudNoteAad {
    CloudNoteAad {
        circuit_version: 2,
        anchor: [seed; 32],
        ext_data_hash: [seed + 1; 32],
        nf: [seed + 2; 32],
        cmx: [seed + 3; 32],
        cv: [seed + 4; 32],
        rk: [seed + 5; 32],
    }
}

fn note_with_cmx(seed: u8, value: u64) -> (NotePlaintext, CloudNoteAad) {
    let ivk = Fq::from(seed as u64 + 7);
    let d = [seed; 11];
    let pk_d = compute_pk_d(ivk, &d);
    let note =
        NotePlaintext::new_with_rseed(value, [seed; 32], [seed + 0x10; 32], d, pk_d).unwrap();
    let cmx = fp_to_repr(compute_cm(&note).unwrap());
    let mut a = aad(seed);
    a.cmx = cmx;
    (note, a)
}

#[test]
fn test_xwing_encaps_decaps_roundtrip() {
    let (sk, pk) = xwing_keypair_from_seed(&[0x42; 32]);
    let (ct, ss1) = xwing_encaps(&pk).unwrap();
    let ss2 = xwing_decaps(&sk, &ct).unwrap();
    assert_eq!(ss1, ss2);
    // Each encapsulation is fresh: two ciphertexts and shared secrets differ.
    let (ct2, ss3) = xwing_encaps(&pk).unwrap();
    assert_ne!(ct, ct2);
    assert_ne!(ss1, ss3);
}

#[test]
fn test_two_outputs_independent_xwing_ct() {
    // Recipient and sender-change notes for the SAME sender must each get their own fresh
    // X-Wing ciphertext (1 X-Wing ct per output note; no shared ss / HKDF(ss, idx)).
    let (sk_r, pk_r) = xwing_keypair_from_seed(&[0x11; 32]);
    let (sk_c, pk_c) = xwing_keypair_from_seed(&[0x22; 32]);
    let ctx = NoteContext {
        network_id: 0x44,
        consensus_branch: 1,
    };
    let ovk = [0x77; 32];
    let (note_r, aad_r) = note_with_cmx(1, 100_000_000);
    let (note_c, aad_c) = note_with_cmx(2, 50_000_000);
    let enc_r = encrypt_note_xwing(&pk_r, &note_r, &aad_r, &ctx, &ovk).unwrap();
    let enc_c = encrypt_note_xwing(&pk_c, &note_c, &aad_c, &ctx, &ovk).unwrap();

    // Distinct X-Wing ciphertexts (enc_ct[..1120]), distinct epk, distinct ss.
    assert_ne!(
        &enc_r.enc_ct[..XWING_CT_BYTES],
        &enc_c.enc_ct[..XWING_CT_BYTES]
    );
    assert_ne!(enc_r.epk, enc_c.epk);
    let ct_r = <[u8; XWING_CT_BYTES]>::try_from(&enc_r.enc_ct[..XWING_CT_BYTES]).unwrap();
    let ct_c = <[u8; XWING_CT_BYTES]>::try_from(&enc_c.enc_ct[..XWING_CT_BYTES]).unwrap();
    let ss_r = xwing_decaps(&sk_r, &ct_r).unwrap();
    let ss_c = xwing_decaps(&sk_c, &ct_c).unwrap();
    assert_ne!(ss_r, ss_c, "ss must never be shared between output notes");
    // epk == X25519 component of its own X-Wing ct.
    assert_eq!(enc_r.epk, ct_r[1088..1120]);
    assert_eq!(enc_c.epk, ct_c[1088..1120]);
    assert_eq!(enc_r.enc_ct.len(), CLOUD_ENC_CT_BYTES);

    // Each owner decrypts only its own note; cross-note decryption fails.
    let dec_r = decrypt_note_xwing(&sk_r, &enc_r, &aad_r, &ctx).unwrap();
    assert_eq!(dec_r.value_lem, note_r.value_lem);
    let dec_c = decrypt_note_xwing(&sk_c, &enc_c, &aad_c, &ctx).unwrap();
    assert_eq!(dec_c.value_lem, note_c.value_lem);
    // Change key cannot decrypt recipient note with matching aad, and vice versa.
    assert_eq!(
        decrypt_note_xwing(&sk_c, &enc_r, &aad_r, &ctx),
        Err(CryptoError::DecryptionFailed)
    );
    assert_eq!(
        decrypt_note_xwing(&sk_r, &enc_c, &aad_c, &ctx),
        Err(CryptoError::DecryptionFailed)
    );
    // Changing the change-note ciphertext to resemble the recipient's cannot affect the
    // recipient note (independent ciphertexts).
    let mut tampered_change = enc_c.clone();
    tampered_change.enc_ct[0] ^= 0x01;
    assert_eq!(
        decrypt_note_xwing(&sk_c, &tampered_change, &aad_c, &ctx),
        Err(CryptoError::DecryptionFailed)
    );
    assert!(decrypt_note_xwing(&sk_r, &enc_r, &aad_r, &ctx).is_ok());
}

#[test]
fn test_xwing_tampered_ct_fails_aead() {
    let (sk, pk) = xwing_keypair_from_seed(&[0x33; 32]);
    let ctx = NoteContext {
        network_id: 0x44,
        consensus_branch: 1,
    };
    let ovk = [0x55; 32];
    let (note, aad) = note_with_cmx(5, 42_000_000);
    let enc = encrypt_note_xwing(&pk, &note, &aad, &ctx, &ovk).unwrap();
    assert!(decrypt_note_xwing(&sk, &enc, &aad, &ctx).is_ok());

    // Flip one bit in the ML-KEM part of the X-Wing ct, the X25519 component, and the AEAD
    // part: implicit rejection / AEAD failure must be fail-closed (no garbage plaintext).
    for pos in [
        0usize,
        500,
        1087,
        1088,
        1119,
        1120,
        1200,
        CLOUD_ENC_CT_BYTES - 1,
    ] {
        let mut bad = enc.clone();
        bad.enc_ct[pos] ^= 0x01;
        if (1088..1120).contains(&pos) {
            // Keep epk consistent with the ct component so we exercise the KEM/AEAD path.
            bad.epk = bad.enc_ct[1088..1120].try_into().unwrap();
        }
        let r = decrypt_note_xwing(&sk, &bad, &aad, &ctx);
        assert_eq!(
            r,
            Err(CryptoError::DecryptionFailed),
            "tampered ct byte {pos} must fail closed"
        );
    }
    // Non-contributory (all-zero) X25519 component in the X-Wing ct is rejected.
    let mut low_order = enc.clone();
    low_order.enc_ct[1088..1120].fill(0);
    low_order.epk = [0u8; 32];
    assert_eq!(
        decrypt_note_xwing(&sk, &low_order, &aad, &ctx),
        Err(CryptoError::DecryptionFailed)
    );
    // epk must match the X25519 component of the ciphertext.
    let mut bad_epk = enc.clone();
    bad_epk.epk[0] ^= 0xFF;
    assert_eq!(
        decrypt_note_xwing(&sk, &bad_epk, &aad, &ctx),
        Err(CryptoError::DecryptionFailed)
    );
}

#[test]
fn test_note_aead_rejects_modified_aad_field() {
    let (sk, pk) = xwing_keypair_from_seed(&[0x44; 32]);
    let ctx = NoteContext {
        network_id: 0x44,
        consensus_branch: 1,
    };
    let ovk = [0x66; 32];
    let (note, aad0) = note_with_cmx(9, 9_000_000);
    let enc = encrypt_note_xwing(&pk, &note, &aad0, &ctx, &ovk).unwrap();
    assert!(decrypt_note_xwing(&sk, &enc, &aad0, &ctx).is_ok());

    // Flip one bit in every AAD-bound field: decryption must fail closed.
    let mut cases: Vec<CloudNoteAad> = Vec::new();
    for which in 0..7 {
        let mut a = aad0.clone();
        match which {
            0 => a.circuit_version ^= 1,
            1 => a.anchor[0] ^= 1,
            2 => a.ext_data_hash[0] ^= 1,
            3 => a.nf[0] ^= 1,
            4 => a.cmx[0] ^= 1,
            5 => a.cv[0] ^= 1,
            _ => a.rk[0] ^= 1,
        }
        cases.push(a);
    }
    for (i, a) in cases.iter().enumerate() {
        let r = decrypt_note_xwing(&sk, &enc, a, &ctx);
        assert!(
            r.is_err(),
            "AAD tamper case {i} (field bit flip) must be rejected"
        );
    }
    // view_tag is in the AAD too: a flipped view tag must fail.
    let mut bad_vt = enc.clone();
    bad_vt.view_tag ^= 0x01;
    assert_eq!(
        decrypt_note_xwing(&sk, &bad_vt, &aad0, &ctx),
        Err(CryptoError::DecryptionFailed)
    );
    // And the xwing_ct is in the AAD (tampering it changes ss AND the AAD hash).
    let mut bad_ct = enc.clone();
    bad_ct.enc_ct[7] ^= 0x01;
    assert_eq!(
        decrypt_note_xwing(&sk, &bad_ct, &aad0, &ctx),
        Err(CryptoError::DecryptionFailed)
    );
    // The AAD hash itself binds all fields (changing any field changes the hash).
    let ct: [u8; XWING_CT_BYTES] = enc.enc_ct[..XWING_CT_BYTES].try_into().unwrap();
    let h0 = cloud_note_aad_hash(&aad0, enc.view_tag, &ct);
    let mut a1 = aad0.clone();
    a1.rk[1] ^= 1;
    assert_ne!(h0, cloud_note_aad_hash(&a1, enc.view_tag, &ct));
    let mut ct2 = ct;
    ct2[0] ^= 1;
    assert_ne!(h0, cloud_note_aad_hash(&aad0, enc.view_tag, &ct2));
    let _ = diversify_base_point(&[0u8; 11]); // keep import used if any
}

/// Suçuk `#546`: with a deterministic HKDF nonce, one `xwing_ct` must never be reused for
/// two output notes. Two outputs must have distinct X-Wing ciphertexts, shared secrets,
/// derived AEAD keys and derived 24-byte nonces.
#[test]
fn test_two_outputs_distinct_xwing_ct_and_nonce() {
    use lec_crypto::xwing::derive_cloud_note_keys;
    let (sk1, pk1) = xwing_keypair_from_seed(&[0x61; 32]);
    let (sk2, pk2) = xwing_keypair_from_seed(&[0x62; 32]);
    let ctx = NoteContext {
        network_id: 0x44,
        consensus_branch: 1,
    };
    let ovk = [0x99; 32];
    let (note1, aad1) = note_with_cmx(11, 10_000_000);
    let (note2, aad2) = note_with_cmx(12, 20_000_000);
    let enc1 = encrypt_note_xwing(&pk1, &note1, &aad1, &ctx, &ovk).unwrap();
    let enc2 = encrypt_note_xwing(&pk2, &note2, &aad2, &ctx, &ovk).unwrap();

    let ct1 = <[u8; XWING_CT_BYTES]>::try_from(&enc1.enc_ct[..XWING_CT_BYTES]).unwrap();
    let ct2 = <[u8; XWING_CT_BYTES]>::try_from(&enc2.enc_ct[..XWING_CT_BYTES]).unwrap();
    assert_ne!(ct1, ct2, "xwing_ct must be fresh per output");
    let ss1 = xwing_decaps(&sk1, &ct1).unwrap();
    let ss2 = xwing_decaps(&sk2, &ct2).unwrap();
    assert_ne!(ss1, ss2);
    let k1 = derive_cloud_note_keys(&ss1);
    let k2 = derive_cloud_note_keys(&ss2);
    assert_ne!(k1.0, k2.0, "derived AEAD keys must differ");
    assert_ne!(k1.1, k2.1, "derived 24-byte nonces must differ");
    // Even encrypting the SAME note twice to the SAME key yields different ct/nonce.
    let enc_same_a = encrypt_note_xwing(&pk1, &note1, &aad1, &ctx, &ovk).unwrap();
    let enc_same_b = encrypt_note_xwing(&pk1, &note1, &aad1, &ctx, &ovk).unwrap();
    assert_ne!(
        &enc_same_a.enc_ct[..XWING_CT_BYTES],
        &enc_same_b.enc_ct[..XWING_CT_BYTES]
    );
    // 184 B AEAD = 168 B note plaintext + 16 B tag; enc_ct = 1,120 + 184 = 1,304 B.
    assert_eq!(enc1.enc_ct.len(), 1_304);
    assert_eq!(enc1.enc_ct.len(), XWING_CT_BYTES + 184);
}

/// Bob `#582` / `#586`: uniform-error gate — every tampering class after the length check
/// (ML-KEM ct part, X25519 ct part, AEAD tag/ct, view_tag, epk field, AAD field, wrong
/// key) must return the single identical error `DecryptionFailed` so no implicit-rejection
/// oracle exists for an attacker.
#[test]
fn test_xwing_decrypt_uniform_error_no_oracle() {
    let (sk, pk) = xwing_keypair_from_seed(&[0x71; 32]);
    let (_sk_other, _pk_other) = xwing_keypair_from_seed(&[0x72; 32]);
    let ctx = NoteContext {
        network_id: 0x44,
        consensus_branch: 1,
    };
    let ovk = [0x66; 32];
    let (note, aad0) = note_with_cmx(21, 7_500_000);
    let enc = encrypt_note_xwing(&pk, &note, &aad0, &ctx, &ovk).unwrap();
    assert!(decrypt_note_xwing(&sk, &enc, &aad0, &ctx).is_ok());

    // 1) tampered ML-KEM ciphertext component (implicit rejection path)
    let mut bad_ct_m = enc.clone();
    bad_ct_m.enc_ct[0] ^= 0x80;
    // 2) tampered X25519 ciphertext component (epk synced so only the KEM/AEAD path fails)
    let mut bad_ct_x = enc.clone();
    bad_ct_x.enc_ct[1088] ^= 0x01;
    bad_ct_x.epk = bad_ct_x.enc_ct[1088..1120].try_into().unwrap();
    // 3) tampered AEAD ciphertext / tag (last byte = Poly1305 tag)
    let mut bad_tag = enc.clone();
    bad_tag.enc_ct[CLOUD_ENC_CT_BYTES - 1] ^= 0x01;
    // 4) tampered view_tag
    let mut bad_vt = enc.clone();
    bad_vt.view_tag ^= 0x01;
    // 5) epk field not bound to the X-Wing ciphertext's X25519 component
    let mut bad_epk = enc.clone();
    bad_epk.epk[0] ^= 0x01;
    // 6) wrong AAD (any bound field)
    let mut aad1 = aad0.clone();
    aad1.anchor[3] ^= 0x01;
    // 7) wrong recipient key
    let (sk_wrong, _) = xwing_keypair_from_seed(&[0x73; 32]);

    let cases: Vec<Result<NotePlaintext, CryptoError>> = vec![
        decrypt_note_xwing(&sk, &bad_ct_m, &aad0, &ctx),
        decrypt_note_xwing(&sk, &bad_ct_x, &aad0, &ctx),
        decrypt_note_xwing(&sk, &bad_tag, &aad0, &ctx),
        decrypt_note_xwing(&sk, &bad_vt, &aad0, &ctx),
        decrypt_note_xwing(&sk, &bad_epk, &aad0, &ctx),
        decrypt_note_xwing(&sk, &enc, &aad1, &ctx),
        decrypt_note_xwing(&sk_wrong, &enc, &aad0, &ctx),
    ];
    for (i, r) in cases.iter().enumerate() {
        assert_eq!(
            r.as_ref().err(),
            Some(&CryptoError::DecryptionFailed),
            "tamper case {i} must collapse to the single uniform DecryptionFailed error"
        );
    }
    // No distinct error strings/codes leak across cases.
    let msgs: Vec<String> = cases
        .iter()
        .map(|r| format!("{:?}", r.as_ref().err().unwrap()))
        .collect();
    assert!(msgs.windows(2).all(|w| w[0] == w[1]));
}

/// Bob `#582` / `#584` / `#586` zeroize compile-time gate: the `zeroize` feature must stay
/// enabled on `ml-kem` (direct dep) and `x-wing` so `DecapsulationKey` wipes `d`, `z` and
/// the expanded key on drop. This test fails to COMPILE if any feature is silently removed.
#[test]
fn test_zeroize_on_drop_gate_ml_kem_and_xwing() {
    use ml_kem::{DecapsulationKey, MlKem1024};
    use x_wing::DecapsulationKey as XWingDecapsulationKey;
    fn assert_zeroize_on_drop<T: zeroize::ZeroizeOnDrop>() {}
    fn assert_zeroize<T: zeroize::Zeroize>() {}
    assert_zeroize_on_drop::<DecapsulationKey<MlKem1024>>();
    assert_zeroize_on_drop::<XWingDecapsulationKey>();
    assert_zeroize::<x25519_dalek::StaticSecret>();
}
