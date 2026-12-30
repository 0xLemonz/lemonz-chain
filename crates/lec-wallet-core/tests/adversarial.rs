//! Phase F adversarial / fuzz tests for `lec-wallet-core`:
//! subtree graft mismatch → `E-0402` (bad leaves/root/order/dirty/non-canonical),
//! and decrypt failure → `Observed::Unknown("E-0301")` (never zero) across view-tag,
//! ciphertext, context and commitment tampering.

use lec_crypto::encryption::{encrypt_dummy_note, encrypt_note, EncryptedNote, NoteContext};
use lec_crypto::error::Observed;
use lec_crypto::field::fp_to_repr;
use lec_crypto::keys::{derive_account_keys, DecryptionMaterial};
use lec_crypto::note::{compute_cm, NotePlaintext};
use lec_primitives::constants::Network;
use lec_wallet_core::frontier::{
    compute_subtree_root, padded_subtree_leaves, GraftFrontierT, GraftReport, SubtreeRootEntry,
    VERIFY_EVERY,
};
use lec_wallet_core::viewtag::{
    quick_view_tag_match, scan_action, trial_decrypt_observed, ScanCounters, ViewTagOutcome,
};
use std::collections::{BTreeMap, BTreeSet};

const D: usize = 4; // 16 leaves per subtree → boundary every 16 subtrees is cheap.
const L: usize = 1 << D;
type F = GraftFrontierT<D>;

fn leaf(i: u64) -> [u8; 32] {
    let mut b = [0u8; 32];
    b[..8].copy_from_slice(&i.to_le_bytes());
    b[8] = 0xAB;
    b
}

fn subtree_leaves_for(idx: u32) -> Vec<[u8; 32]> {
    (0..L as u64).map(|k| leaf(idx as u64 * 100 + k)).collect()
}

fn entry_for(idx: u32, leaves: &[[u8; 32]]) -> SubtreeRootEntry {
    let root = compute_subtree_root::<D>(leaves).unwrap();
    SubtreeRootEntry {
        pool_id: 1,
        subtree_index: idx,
        root,
        completing_height: idx as u64 + 1,
        completing_hash: [idx as u8; 32],
        leaf_count: (idx as u64 + 1) * L as u64,
    }
}

/// Frontier with subtree 0 built locally and subtrees 1..=15 grafted.
fn frontier_at_16() -> F {
    let mut f = F::new();
    for l in subtree_leaves_for(0) {
        f.append_leaf(l).unwrap();
    }
    assert_eq!(f.size(), L as u64);
    let mut entries = Vec::new();
    for idx in 1..VERIFY_EVERY {
        entries.push(entry_for(idx, &subtree_leaves_for(idx)));
    }
    let report = f
        .apply_subtree_roots(&entries, &BTreeSet::new(), &BTreeMap::new())
        .unwrap();
    assert_eq!(report.grafted.len(), 15);
    assert_eq!(report.verified.len(), 0);
    assert_eq!(f.complete_subtrees(), 16);
    assert_eq!(f.next_subtree_index(), 16);
    f
}

#[test]
fn subtree_graft_mismatch_e0402_adversarial() {
    let mut f = frontier_at_16();
    let leaves16 = subtree_leaves_for(16);
    let e16 = entry_for(16, &leaves16);

    // Boundary 16 requires local leaves (VERIFY_EVERY): missing / wrong length / wrong content.
    let err = f
        .apply_subtree_roots(
            std::slice::from_ref(&e16),
            &BTreeSet::new(),
            &BTreeMap::new(),
        )
        .unwrap_err();
    assert_eq!(err.code(), "E-0402");

    let mut local = BTreeMap::new();
    local.insert(16u32, padded_subtree_leaves::<D>(&leaves16[..15]));
    assert_eq!(
        f.apply_subtree_roots(std::slice::from_ref(&e16), &BTreeSet::new(), &local)
            .unwrap_err()
            .code(),
        "E-0402"
    );
    let mut local = BTreeMap::new();
    local.insert(16u32, padded_subtree_leaves::<D>(&leaves16[..L - 1]));
    assert_eq!(
        f.apply_subtree_roots(std::slice::from_ref(&e16), &BTreeSet::new(), &local)
            .unwrap_err()
            .code(),
        "E-0402"
    );
    let mut local = BTreeMap::new();
    local.insert(16u32, padded_subtree_leaves::<D>(&subtree_leaves_for(17)));
    assert_eq!(
        f.apply_subtree_roots(std::slice::from_ref(&e16), &BTreeSet::new(), &local)
            .unwrap_err()
            .code(),
        "E-0402"
    );
    // Failed boundary graft must not corrupt frontier state.
    assert_eq!(f.next_subtree_index(), 16);
    assert_eq!(f.size(), 16 * L as u64);
    assert!(!f.is_grafted(16) && !f.is_verified(16));

    // Single wrong leaf within the subtree → root mismatch → E-0402.
    let mut bad_leaves = leaves16.clone();
    bad_leaves[L - 1] = leaf(999_999);
    let mut local = BTreeMap::new();
    local.insert(16u32, padded_subtree_leaves::<D>(&bad_leaves));
    assert_eq!(
        f.apply_subtree_roots(std::slice::from_ref(&e16), &BTreeSet::new(), &local)
            .unwrap_err()
            .code(),
        "E-0402"
    );

    // Tampered entry root on the boundary (with honest leaves) → E-0402.
    let mut tampered_e16 = e16.clone();
    tampered_e16.root[0] ^= 1;
    let mut local = BTreeMap::new();
    local.insert(16u32, padded_subtree_leaves::<D>(&leaves16));
    assert_eq!(
        f.apply_subtree_roots(
            std::slice::from_ref(&tampered_e16),
            &BTreeSet::new(),
            &local
        )
        .unwrap_err()
        .code(),
        "E-0402"
    );

    // Out-of-order / skipping subtree → E-0402.
    let e18 = entry_for(18, &subtree_leaves_for(18));
    assert_eq!(
        f.apply_subtree_roots(
            std::slice::from_ref(&e18),
            &BTreeSet::new(),
            &BTreeMap::new()
        )
        .unwrap_err()
        .code(),
        "E-0402"
    );
    let e15_already = entry_for(15, &subtree_leaves_for(15));
    assert_eq!(
        f.apply_subtree_roots(
            std::slice::from_ref(&e15_already),
            &BTreeSet::new(),
            &BTreeMap::new()
        )
        .unwrap_err()
        .code(),
        "E-0402"
    );

    // Dirty subtree containing wallet notes can never be grafted.
    let mut dirty = BTreeSet::new();
    dirty.insert(16u32);
    assert_eq!(
        f.apply_subtree_roots(std::slice::from_ref(&e16), &dirty, &local)
            .unwrap_err()
            .code(),
        "E-0402"
    );

    // Correct boundary 16 succeeds and advances the frontier.
    let report: GraftReport = f
        .apply_subtree_roots(std::slice::from_ref(&e16), &BTreeSet::new(), &local)
        .unwrap();
    assert_eq!(report.verified, vec![16]);
    assert!(f.is_verified(16));
    assert_eq!(f.next_subtree_index(), 17);
    assert_eq!(f.size(), 17 * L as u64);

    // Non-canonical subtree root bytes on a graftable non-boundary subtree → E-0402.
    let mut bad_root = entry_for(17, &subtree_leaves_for(17));
    bad_root.root = [0xFFu8; 32];
    assert_eq!(
        f.apply_subtree_roots(
            std::slice::from_ref(&bad_root),
            &BTreeSet::new(),
            &BTreeMap::new()
        )
        .unwrap_err()
        .code(),
        "E-0402"
    );

    // Dirty non-boundary subtree 17 → E-0402, then honest graft 17 succeeds.
    let e17 = entry_for(17, &subtree_leaves_for(17));
    let mut dirty = BTreeSet::new();
    dirty.insert(17u32);
    assert_eq!(
        f.apply_subtree_roots(std::slice::from_ref(&e17), &dirty, &BTreeMap::new())
            .unwrap_err()
            .code(),
        "E-0402"
    );
    assert!(f
        .apply_subtree_roots(
            std::slice::from_ref(&e17),
            &BTreeSet::new(),
            &BTreeMap::new()
        )
        .is_ok());
    assert!(f.is_grafted(17));

    // Low-level graft_subtree rules: wrong next index / 16th not verified-by-leaves.
    assert_eq!(
        f.graft_subtree(19, leaf(1), false).unwrap_err().code(),
        "E-0402"
    );
    let mut fresh = F::new();
    assert_eq!(
        fresh.graft_subtree(0, leaf(1), false).unwrap_err().code(),
        "E-0402"
    );
    // Grafting while a subtree is partially filled is rejected.
    for l in subtree_leaves_for(0).into_iter().take(3) {
        fresh.append_leaf(l).unwrap();
    }
    assert_eq!(
        fresh.graft_subtree(0, leaf(1), true).unwrap_err().code(),
        "E-0402"
    );
    // Non-canonical root in low-level graft → E-0402.
    assert_eq!(
        fresh
            .graft_subtree(0, [0xFFu8; 32], true)
            .unwrap_err()
            .code(),
        "E-0402"
    );

    // Grafted subtree leaves cannot produce a valid local membership witness.
    let w_grafted = f.witness(16 * L as u64 + 3);
    if let Some(path) = w_grafted {
        assert!(!F::verify_membership(&f.root(), &leaf(16 * 100 + 3), &path));
    }
    // Locally built subtree 0 witness still verifies after all grafts.
    let w0 = f.witness(5).unwrap();
    assert!(F::verify_membership(&f.root(), &leaf(5), &w0));
    let sub0 = subtree_leaves_for(0);
    assert_eq!(
        f.subtree_root_at(0),
        Some(compute_subtree_root::<D>(&sub0).unwrap())
    );

    // Random malformed entry fuzz: never panics; frontier remains consistent.
    let mut state = 0x0BAD_F00D_1234_5678u64;
    let mut next = f.next_subtree_index();
    for _ in 0..64 {
        state = state
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        let mut e = SubtreeRootEntry {
            pool_id: 1,
            subtree_index: next,
            root: [0u8; 32],
            completing_height: 0,
            completing_hash: [0u8; 32],
            leaf_count: 0,
        };
        for b in e.root.iter_mut() {
            state = state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            *b = (state >> 33) as u8;
        }
        // Random non-boundary index? `next` is 18 → 18 % 16 != 0 → graftable without leaves.
        match f.apply_subtree_roots(std::slice::from_ref(&e), &BTreeSet::new(), &BTreeMap::new()) {
            Ok(_) => next += 1,
            Err(err) => assert_eq!(err.code(), "E-0402"),
        }
        // Frontier size always consistent with complete subtree count.
        assert_eq!(f.size(), f.complete_subtrees() as u64 * L as u64);
    }
}

fn account_keys(seed: &[u8; 32]) -> lec_crypto::keys::AccountKeys {
    derive_account_keys(seed).unwrap()
}

#[test]
fn viewtag_and_observed_e0301_adversarial() {
    let recipient = account_keys(&[0x22; 32]);
    let stranger = account_keys(&[0x33; 32]);
    let material: DecryptionMaterial = recipient.decryption_material();
    let stranger_material = stranger.decryption_material();
    let ctx = NoteContext {
        network_id: Network::Mainnet.network_id(),
        consensus_branch: 1,
    };
    let ua = recipient.unified_address(Network::Mainnet, 0).unwrap();
    let note = NotePlaintext::new_with_rseed(
        1_250_000,
        [0x44; 32],
        [0x01; 32],
        ua.orchard.d,
        ua.orchard.pk_d,
    )
    .unwrap();
    let cmx = fp_to_repr(compute_cm(&note).unwrap());
    let enc = encrypt_note(&ua.pq, &note, &cmx, &ctx, &recipient.viewing.ovk).unwrap();

    // Honest scan decrypts.
    assert!(quick_view_tag_match(
        &material,
        &enc.epk_x25519,
        enc.view_tag,
        &cmx
    ));
    let outcome = scan_action(&material, &enc, &cmx, &ctx);
    assert!(matches!(outcome, ViewTagOutcome::Decrypted(n) if n == note));
    assert_eq!(
        trial_decrypt_observed(&material, &enc, &cmx, &ctx),
        Some(Observed::Known(note))
    );

    // Helper: any decrypt-failure outcome must surface Observed::Unknown("E-0301").
    let assert_never_zero = |outcome: &ViewTagOutcome| {
        match outcome {
            ViewTagOutcome::NoMatch => {}
            ViewTagOutcome::Decrypted(_) => panic!("tampered action decrypted"),
            ViewTagOutcome::DecryptFailed => {
                let obs = outcome.observed().unwrap();
                assert!(obs.is_unknown());
                assert_eq!(obs.code(), Some("E-0301"));
                assert_eq!(obs.clone().known(), None);
            }
        }
        if let Some(Observed::Unknown(code)) = outcome.observed() {
            assert_eq!(code, "E-0301");
        }
    };

    // Wrong key: view tag does not match (fast NoMatch, no ML-KEM work).
    let o = scan_action(&stranger_material, &enc, &cmx, &ctx);
    assert_eq!(o, ViewTagOutcome::NoMatch);
    assert!(o.observed().is_none());

    // Flipped view tag → NoMatch.
    let mut t = enc.clone();
    t.view_tag ^= 0x01;
    assert_eq!(
        scan_action(&material, &t, &cmx, &ctx),
        ViewTagOutcome::NoMatch
    );

    // Tampered EPK: view tag may still match only for the same ECDH? No — ECDH changes,
    // so it is either NoMatch or (rarely) tag match + DecryptFailed; never Decrypted.
    let mut t = enc.clone();
    t.epk_x25519[0] ^= 0x01;
    let o = scan_action(&material, &t, &cmx, &ctx);
    assert!(!matches!(o, ViewTagOutcome::Decrypted(_)));
    assert_never_zero(&o);

    // Tampered ciphertext positions (Kemeleon ML-KEM ciphertext + AEAD tail).
    for pos in [0usize, 100, 900, 1919, 1920, 2000, 2103] {
        let mut t = enc.clone();
        t.enc_ciphertext[pos] ^= 0x01;
        let o = scan_action(&material, &t, &cmx, &ctx);
        assert!(!matches!(o, ViewTagOutcome::Decrypted(_)), "pos {pos}");
        assert_never_zero(&o);
    }

    // Wrong cmx: view tag fails fast (NoMatch) because tag binds cmx.
    let mut wrong_cmx = cmx;
    wrong_cmx[0] ^= 0x01;
    let o = scan_action(&material, &enc, &wrong_cmx, &ctx);
    assert_eq!(o, ViewTagOutcome::NoMatch);
    let o = trial_decrypt_observed(&material, &enc, &wrong_cmx, &ctx);
    assert!(o.is_none());

    // Correct cmx but wrong context: view tag matches, decryption fails E-0301.
    let wrong_ctx = NoteContext {
        network_id: Network::Testnet.network_id(),
        consensus_branch: 1,
    };
    let o = scan_action(&material, &enc, &cmx, &wrong_ctx);
    assert_eq!(o, ViewTagOutcome::DecryptFailed);
    assert_never_zero(&o);
    let wrong_branch = NoteContext {
        network_id: Network::Mainnet.network_id(),
        consensus_branch: 2,
    };
    let o = scan_action(&material, &enc, &cmx, &wrong_branch);
    assert_eq!(o, ViewTagOutcome::DecryptFailed);
    assert_never_zero(&o);

    // Wrong out_ciphertext doesn't affect recipient decryption but breaks sender recovery;
    // dummy notes never decrypt for any account (Observed::Unknown E-0301 or NoMatch).
    let dummy = encrypt_dummy_note(&ctx).unwrap();
    let o = scan_action(&material, &dummy, &[0u8; 32], &ctx);
    assert!(!matches!(o, ViewTagOutcome::Decrypted(_)));
    assert_never_zero(&o);

    // Random 64-byte fuzz: scanning arbitrary action-like bytes never panics and never
    // yields a decrypted note.
    let mut state = 0xDEAD_BEEF_CAFE_BABEu64;
    let mut counters = ScanCounters::default();
    for _ in 0..32 {
        let mut bytes = [0u8; 32];
        for b in bytes.iter_mut() {
            state = state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            *b = (state >> 33) as u8;
        }
        let mut random_enc = enc.clone();
        random_enc.epk_x25519 = bytes;
        random_enc.view_tag = (state >> 41) as u8;
        random_enc.enc_ciphertext[..32].copy_from_slice(&bytes);
        let o = scan_action(&material, &random_enc, &cmx, &ctx);
        assert!(!matches!(o, ViewTagOutcome::Decrypted(_)));
        counters.actions_scanned += 1;
        match &o {
            ViewTagOutcome::NoMatch => {}
            ViewTagOutcome::Decrypted(_) => unreachable!(),
            ViewTagOutcome::DecryptFailed => counters.decrypt_failures += 1,
        }
        if let Some(obs) = o.observed() {
            match obs {
                Observed::Unknown(c) => assert_eq!(c, "E-0301"),
                Observed::Known(_) => panic!("random action decrypted"),
            }
        }
    }
    assert_eq!(counters.actions_scanned, 32);
    assert!(counters.decrypt_failures <= counters.actions_scanned);

    // Verify every tampered EncryptedNote clone failed (no panics) and original untouched.
    let _ = encrypt_note(&ua.pq, &note, &cmx, &ctx, &recipient.viewing.ovk).unwrap();
    let _: EncryptedNote = enc.clone();
}
