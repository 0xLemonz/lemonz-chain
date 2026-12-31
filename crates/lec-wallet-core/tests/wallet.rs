use lec_crypto::encryption::{encrypt_note, EncryptedNote, NoteContext};
use lec_crypto::field::{fp_to_repr, point_to_bytes};
use lec_crypto::keys::{derive_account_keys, DecryptionMaterial};
use lec_crypto::note::{compute_cm, NotePlaintext};
use lec_primitives::constants::Network;
use lec_primitives::fee::FeeSchedule;
use lec_state::anchor::AnchorRef;
use lec_wallet_core::address::{
    check_address_poisoning, middle_truncated, validate_destination, validate_shielded_destination,
    Destination, PoolCrossing, VIEWING_KEY_EXPORT_WARNING,
};
use lec_wallet_core::anchor::{anchor_expired, anchor_remaining_seconds, spend_anchor_before_sync};
use lec_wallet_core::balance::{compute_balance, BalanceContext, WalletFinality, WalletNote};
use lec_wallet_core::frontier::{
    compute_subtree_root, padded_subtree_leaves, GraftFrontierT, SubtreeRootEntry,
};
use lec_wallet_core::sync::{
    assert_wallet_sync_path, compact_page_to_json, compute_progress, parse_compact_response,
    parse_subtrees_response, subtrees_to_json, CompactAction, CompactBlock, CompactPage, CompactTx,
    PrivacySyncTransport, WalletScanner,
};
use lec_wallet_core::tx::{
    decrypt_memo_bundle, verify_transfer_local, SenderMaterial, TransferParams,
};
use lec_wallet_core::uri::{build_zip321, parse_zip321};
use lec_wallet_core::vault::VaultFile;
use lec_wallet_core::viewtag::{quick_view_tag_match, scan_action, ViewTagOutcome};
use lec_wallet_core::{mnemonic, support, Observed, WalletAccount, WalletError};
use std::collections::{BTreeMap, BTreeSet};

const SEED_A: [u8; 32] = [0x11; 32];
const SEED_B: [u8; 32] = [0x22; 32];
const SEED_C: [u8; 32] = [0x33; 32];

fn account(seed: &[u8; 32], idx: u32) -> WalletAccount {
    WalletAccount::from_seed(seed, idx).unwrap()
}

#[test]
fn zip32_hardened_paths_and_addresses() {
    let a0 = account(&SEED_A, 0);
    assert_eq!(a0.path().render(), "m/32'/19525'/0'/0'");
    assert_eq!(a0.child_path(1).unwrap(), "m/32'/19525'/0'/1'");
    assert_eq!(a0.child_path(5).unwrap(), "m/32'/19525'/0'/5'");

    // Strict parse: hardened only.
    let p = lec_wallet_core::KeyPath::parse("m/32'/19525'/3'/2'").unwrap();
    assert_eq!(p.account, 3);
    assert_eq!(p.child, 2);
    for bad in [
        "m/32'/19525'/0/1'",
        "m/32/19525'/0'/1'",
        "m/44'/19525'/0'/1'",
        "m/32'/19525'/0'",
        "m/32'/19525'/0'/9'",
        "m/32'/19525'/2147483648'/0'",
    ] {
        assert!(
            lec_wallet_core::KeyPath::parse(bad).is_err(),
            "path {bad} must be rejected"
        );
    }

    // Account 0 matches the base Phase A–D derivation byte-for-byte.
    let base = derive_account_keys(&SEED_A).unwrap();
    let base_zu = base
        .unified_address(Network::Mainnet, 0)
        .unwrap()
        .encode(Network::Mainnet)
        .unwrap();
    let a0_zu = a0.zu_address(Network::Mainnet, 0).unwrap();
    assert_eq!(base_zu, a0_zu);
    assert!(a0_zu.starts_with("zu1"));
    let a0_tu = a0.tu_address(Network::Mainnet).unwrap();
    assert!(a0_tu.starts_with("tu1"));

    // Diversifier index changes the zu address; higher account differs.
    let a0_zu1 = a0.zu_address(Network::Mainnet, 1).unwrap();
    assert_ne!(a0_zu, a0_zu1);
    let a1 = account(&SEED_A, 1);
    assert_ne!(a0_zu, a1.zu_address(Network::Mainnet, 0).unwrap());
    // Testnet HRP.
    assert!(a0
        .zu_address(Network::Testnet, 0)
        .unwrap()
        .starts_with("zut1"));
    assert!(a0.tu_address(Network::Testnet).unwrap().starts_with("tut1"));

    // Debug never prints secrets.
    let dbg = format!("{:?}", a0);
    assert!(!dbg.contains("ask"));
    assert!(dbg.contains("redacted"));
}

#[test]
fn view_tag_fast_scan_and_observed_error() {
    let recipient = account(&SEED_B, 0);
    let stranger = account(&SEED_C, 0);
    let ctx = NoteContext {
        network_id: Network::Mainnet.network_id(),
        consensus_branch: 1,
    };
    let vh = recipient.viewing_handle();
    let (d, pk_d) = recipient.diversifier_and_pk_d(0);
    let note = NotePlaintext::new_with_rseed(1_250_000, [0x44; 32], [0x01; 32], d, pk_d).unwrap();
    let cm = fp_to_repr(compute_cm(&note).unwrap());
    let ua = recipient.zu_unified(Network::Mainnet, 0).unwrap();
    let enc = encrypt_note(&ua.pq, &note, &cm, &ctx, &vh.material.ovk).unwrap();

    // Fast 1-byte view tag path + full decrypt for the owner.
    assert!(lec_wallet_core::viewtag::quick_view_tag_match(
        &vh.material,
        &enc.epk_x25519,
        enc.view_tag,
        &cm
    ));
    let outcome = lec_wallet_core::viewtag::scan_action(&vh.material, &enc, &cm, &ctx);
    match outcome {
        lec_wallet_core::viewtag::ViewTagOutcome::Decrypted(found) => {
            assert_eq!(found.value_lem, 1_250_000);
            assert_eq!(found.rho, note.rho);
        }
        other => panic!("expected decrypted, got {other:?}"),
    }
    match outcome.observed() {
        Some(lec_crypto::error::Observed::Known(n)) => assert_eq!(n, note),
        other => panic!("expected Known(note), got {other:?}"),
    }

    // Wrong key: view tag does not match (no ML-KEM work).
    let stranger_vh = stranger.viewing_handle();
    assert_eq!(
        lec_wallet_core::viewtag::scan_action(&stranger_vh.material, &enc, &cm, &ctx),
        lec_wallet_core::viewtag::ViewTagOutcome::NoMatch
    );

    // Flipped view tag → NoMatch.
    let mut bad_tag_enc = enc.clone();
    bad_tag_enc.view_tag ^= 0x01;
    assert_eq!(
        lec_wallet_core::viewtag::scan_action(&vh.material, &bad_tag_enc, &cm, &ctx),
        lec_wallet_core::viewtag::ViewTagOutcome::NoMatch
    );

    // Matching view tag but corrupted ciphertext → DecryptFailed → Observed::Unknown(E-0301).
    let mut corrupt = enc.clone();
    corrupt.enc_ciphertext[2000] ^= 0xff;
    let outcome = lec_wallet_core::viewtag::scan_action(&vh.material, &corrupt, &cm, &ctx);
    assert_eq!(
        outcome,
        lec_wallet_core::viewtag::ViewTagOutcome::DecryptFailed
    );
    match outcome.observed() {
        Some(lec_crypto::error::Observed::Unknown(c)) => assert_eq!(c, "E-0301"),
        other => panic!("expected Unknown(E-0301), got {other:?}"),
    }
    assert!(outcome.observed().unwrap().is_unknown());
}

#[test]
fn subtree_grafting_verify_every_16() {
    // Subtree depth 4 → 16 leaves per subtree, so the 16-subtree boundary is cheap.
    const D: usize = 4;
    const L: usize = 1 << D;
    type F = GraftFrontierT<D>;

    let leaf = |i: u64| -> [u8; 32] {
        let mut b = [0u8; 32];
        b[..8].copy_from_slice(&i.to_le_bytes());
        b[8] = 0xAB;
        b
    };

    let mut frontier = F::new();
    // Subtree 0 built locally (16 leaves).
    let sub0: Vec<[u8; 32]> = (0..L as u64).map(leaf).collect();
    let r0 = compute_subtree_root::<D>(&sub0).unwrap();
    for cm in &sub0 {
        frontier.append_leaf(*cm).unwrap();
    }
    assert_eq!(frontier.size(), L as u64);
    assert_eq!(frontier.size() / frontier.leaves_per_subtree(), 1);
    assert_eq!(frontier.subtree_root_at(0), Some(r0));
    assert!(frontier.is_verified(0) && !frontier.is_grafted(0));

    // Graft subtrees 1..15 (index % 16 != 0) without leaves.
    let mut entries = Vec::new();
    for idx in 1u32..16 {
        let leaves: Vec<[u8; 32]> = (0..L as u64).map(|k| leaf(idx as u64 * 100 + k)).collect();
        let root = compute_subtree_root::<D>(&leaves).unwrap();
        entries.push(SubtreeRootEntry {
            pool_id: 1,
            subtree_index: idx,
            root,
            completing_height: idx as u64,
            completing_hash: [1u8; 32],
            leaf_count: (idx as u64 + 1) * L as u64,
        });
    }
    let report = frontier
        .apply_subtree_roots(&entries, &BTreeSet::new(), &BTreeMap::new())
        .unwrap();
    assert_eq!(report.grafted.len(), 15);
    assert_eq!(report.verified.len(), 0);
    assert_eq!(frontier.complete_subtrees(), 16);
    assert_eq!(frontier.grafted_count(), 15);

    // Subtree 16 is a VERIFY_EVERY boundary: 16 % 16 == 0 → must verify from leaves.
    let sub16_leaves: Vec<[u8; 32]> = (0..L as u64).map(|k| leaf(16 * 100 + k)).collect();
    let r16 = compute_subtree_root::<D>(&sub16_leaves).unwrap();
    let e16 = SubtreeRootEntry {
        pool_id: 1,
        subtree_index: 16,
        root: r16,
        completing_height: 17,
        completing_hash: [2u8; 32],
        leaf_count: 17 * L as u64,
    };
    // (a) No leaves → rejected (E-0402).
    let err = frontier
        .apply_subtree_roots(
            std::slice::from_ref(&e16),
            &BTreeSet::new(),
            &BTreeMap::new(),
        )
        .unwrap_err();
    assert_eq!(err.code(), "E-0402");
    // (b) Wrong leaves (root mismatch) → rejected.
    let mut wrong_leaves = BTreeMap::new();
    wrong_leaves.insert(16u32, padded_subtree_leaves::<D>(&sub2_dummy(16)));
    let err = frontier
        .apply_subtree_roots(std::slice::from_ref(&e16), &BTreeSet::new(), &wrong_leaves)
        .unwrap_err();
    assert_eq!(err.code(), "E-0402");
    // (c) Correct leaves → verified.
    let mut good_leaves = BTreeMap::new();
    good_leaves.insert(16u32, sub16_leaves.clone());
    let report = frontier
        .apply_subtree_roots(std::slice::from_ref(&e16), &BTreeSet::new(), &good_leaves)
        .unwrap();
    assert_eq!(report.verified, vec![16]);
    assert!(frontier.is_verified(16));
    assert_eq!(frontier.size(), 17 * L as u64);

    // Dirty subtree cannot be grafted.
    let r17 = compute_subtree_root::<D>(
        &(0..L as u64)
            .map(|k| leaf(17 * 100 + k))
            .collect::<Vec<_>>(),
    )
    .unwrap();
    let e17 = SubtreeRootEntry {
        pool_id: 1,
        subtree_index: 17,
        root: r17,
        completing_height: 18,
        completing_hash: [3u8; 32],
        leaf_count: 18 * L as u64,
    };
    let mut dirty = BTreeSet::new();
    dirty.insert(17u32);
    let err = frontier
        .apply_subtree_roots(std::slice::from_ref(&e17), &dirty, &BTreeMap::new())
        .unwrap_err();
    assert_eq!(err.code(), "E-0402");
    // Out-of-order graft (skipping 17) is rejected too.
    let err = frontier
        .apply_subtree_roots(std::slice::from_ref(&e16), &BTreeSet::new(), &good_leaves)
        .unwrap_err();
    assert_eq!(err.code(), "E-0402");

    // A witness for a leaf inside locally built subtree 0 validates against the
    // frontier root even after 16 grafted subtrees were added.
    let w = frontier.witness(5).unwrap();
    assert!(F::verify_membership(&frontier.root(), &sub0[5], &w));

    // Production (depth 16) frontier: empty root + append + witness works.
    let mut prod = lec_wallet_core::GraftFrontier::new();
    assert_eq!(prod.size(), 0);
    let path = prod.witness(0);
    assert!(path.is_none());
    prod.append_leaf(leaf(0)).unwrap();
    let w0 = prod.witness(0).unwrap();
    assert!(lec_wallet_core::GraftFrontier::verify_membership(
        &prod.root(),
        &leaf(0),
        &w0
    ));
}

fn sub2_dummy(idx: u32) -> Vec<[u8; 32]> {
    (0..16u64)
        .map(|k| {
            let mut b = [0u8; 32];
            b[..8].copy_from_slice(&(idx as u64 * 100 + k).to_le_bytes());
            b[8] = 0xCD; // different byte → wrong root
            b
        })
        .collect()
}

#[test]
fn spend_before_sync_anchor_window() {
    let mut f = lec_wallet_core::GraftFrontier::new();
    f.append_leaf([1u8; 32]).unwrap();
    f.append_leaf([2u8; 32]).unwrap();

    // Scan is at height 10, tip is at 100 (still syncing) → anchor valid.
    let anchor = spend_anchor_before_sync(&f, 10, 1_000, 100, 2_000).unwrap();
    assert_eq!(anchor.root, f.root());
    assert_eq!(anchor.height, 10);
    assert!(!anchor_expired(&anchor, 100, 2_000));
    assert_eq!(anchor_remaining_seconds(&anchor, 2_000), 86_400 - 1_000);

    // Outside the 1,440-block window → E-0604.
    let err = spend_anchor_before_sync(&f, 10, 1_000, 10 + 1_441, 2_000).unwrap_err();
    assert_eq!(err.code(), "E-0604");
    // AW-M-02: anchor older than 24 h → E-0604.
    let err = spend_anchor_before_sync(&f, 10, 1_000, 100, 1_000 + 86_401).unwrap_err();
    assert_eq!(err.code(), "E-0604");
    assert_eq!(err.code(), WalletError::AnchorInvalid("x").code());
    // Anchor time ahead of tip time + 120 s → E-0604.
    let err = spend_anchor_before_sync(&f, 10, 5_000, 100, 4_000).unwrap_err();
    assert_eq!(err.code(), "E-0604");
    assert!(anchor_expired(&anchor, 10 + 1_441, 2_000));

    // Empty frontier cannot anchor.
    let empty = lec_wallet_core::GraftFrontier::new();
    assert_eq!(
        spend_anchor_before_sync(&empty, 0, 0, 1, 1)
            .unwrap_err()
            .code(),
        "E-0604"
    );
}

fn sample_note(leaf_index: u64, value: u64, height: u64, finality: WalletFinality) -> WalletNote {
    let mut cm = [0u8; 32];
    cm[..8].copy_from_slice(&leaf_index.to_le_bytes());
    let mut nf = [0u8; 32];
    nf[0] = 0x99;
    nf[..8].copy_from_slice(&leaf_index.to_le_bytes());
    WalletNote {
        cm,
        leaf_index,
        value_lem: value,
        rho: [1u8; 32],
        rseed: [2u8; 32],
        diversifier: [3u8; 11],
        pk_d: [4u8; 32],
        nullifier: nf,
        height,
        finality,
        spent: false,
        restricted: false,
        spendable_anchor_ok: true,
        coinbase: false,
    }
}

#[test]
fn four_state_balance_observed_never_zero() {
    let mut notes = vec![
        sample_note(0, 5_000_000, 100, WalletFinality::FinalizedQc), // spendable
        sample_note(1, 300_000, 100, WalletFinality::PowUnfinalized), // pending
        sample_note(2, 40_000, 100, WalletFinality::FinalizedQc),    // → incomplete (anchor flag)
        sample_note(3, 70_000, 100, WalletFinality::FinalizedQc),    // → restricted
    ];
    notes[2].spendable_anchor_ok = false;
    notes[3].restricted = true;

    let ctx = BalanceContext {
        tip_height: 200,
        tip_time: 100_000,
        scan_complete: true,
        decrypt_failures: 0,
        incomplete_candidates: 0,
    };
    let b = compute_balance(&notes, &ctx, Some([0x55; 32]));
    assert_eq!(b.spendable, Observed::Known(5_000_000));
    assert_eq!(b.pending, Observed::Known(300_000));
    assert_eq!(b.incomplete, Observed::Known(40_000));
    assert_eq!(b.restricted, Observed::Known(70_000));
    assert!(b.is_complete());
    assert_eq!(b.total_known(), Some(5_410_000));
    assert_eq!(b.as_of.unwrap().height, 200);

    // Incomplete scan: never 0 — spendable/pending are Unknown(E-0404).
    let mut scan_ctx = ctx;
    scan_ctx.scan_complete = false;
    let b2 = compute_balance(&notes, &scan_ctx, Some([0x55; 32]));
    assert_eq!(b2.spendable, Observed::Unknown("E-0404"));
    assert_eq!(b2.pending, Observed::Unknown("E-0404"));
    assert!(b2.spendable.known_value().is_none());
    assert_eq!(b2.spendable.value_or_zero_for_display_is_forbidden(), None);

    // Decrypt failure: spendable is Unknown(E-0301), not 0.
    let mut fail_ctx = ctx;
    fail_ctx.decrypt_failures = 1;
    let b3 = compute_balance(&notes, &fail_ctx, Some([0x55; 32]));
    assert_eq!(b3.spendable, Observed::Unknown("E-0301"));
    assert_eq!(b3.pending, Observed::Known(300_000));

    // Prefix-only candidates: incomplete is Unknown(E-0403).
    let mut inc_ctx = ctx;
    inc_ctx.incomplete_candidates = 2;
    let b4 = compute_balance(&notes, &inc_ctx, Some([0x55; 32]));
    assert_eq!(b4.incomplete, Observed::Unknown("E-0403"));

    // Spent notes are excluded; coinbase immature becomes Restricted.
    notes[0].spent = true;
    let mut cb = sample_note(9, 500_000_000, 150, WalletFinality::FinalizedQc);
    cb.coinbase = true;
    notes.push(cb);
    let b5 = compute_balance(&notes, &ctx, None);
    assert_eq!(b5.spendable, Observed::Known(0)); // complete scan + no failure: real 0 is allowed
    assert_eq!(b5.restricted, Observed::Known(70_000 + 500_000_000));
    assert!(b5.as_of.is_none());
}

#[test]
fn address_errors_poisoning_and_view_key_warning() {
    let a = account(&SEED_A, 0);
    let c = account(&SEED_C, 0);
    let zu = a.zu_address(Network::Mainnet, 0).unwrap();
    let tu = a.tu_address(Network::Mainnet).unwrap();
    let zu_test = a.zu_address(Network::Testnet, 0).unwrap();

    // Actionable destination classification.
    assert!(matches!(
        validate_destination(&zu, Network::Mainnet).unwrap(),
        Destination::Shielded(_)
    ));
    assert!(matches!(
        validate_destination(&tu, Network::Mainnet).unwrap(),
        Destination::Transparent(_)
    ));
    let e = validate_destination(&zu_test, Network::Mainnet).unwrap_err();
    assert_eq!(e.code(), "E-0101");
    assert!(e.to_string().contains("different network"));
    let e = validate_shielded_destination(&tu, Network::Mainnet).unwrap_err();
    assert!(e.to_string().contains("shielded zu"));
    assert!(validate_shielded_destination(&zu, Network::Mainnet).is_ok());
    // Corrupted checksum → checksum message.
    let mut bad = zu.clone();
    let last = bad.pop().unwrap();
    bad.push(if last == 'q' { 'p' } else { 'q' });
    let e = validate_destination(&bad, Network::Mainnet).unwrap_err();
    assert!(e.to_string().contains("checksum"));
    // Empty / spaces / uppercase.
    assert!(validate_destination("", Network::Mainnet)
        .unwrap_err()
        .to_string()
        .contains("empty"));
    assert!(validate_destination(&format!("{zu} "), Network::Mainnet)
        .unwrap_err()
        .to_string()
        .contains("whitespace"));

    // Pool crossing classes.
    let dest = validate_destination(&tu, Network::Mainnet).unwrap();
    assert!(PoolCrossing::classify(true, &dest).crosses_pools());
    assert_eq!(
        PoolCrossing::classify(true, &dest),
        PoolCrossing::ShieldedToTransparent
    );
    let dest_zu = validate_destination(&zu, Network::Mainnet).unwrap();
    assert!(!PoolCrossing::classify(true, &dest_zu).crosses_pools());

    // Address poisoning: lookalike shares long prefix & suffix with a used address.
    let mut chars: Vec<char> = zu.chars().collect();
    let mid = chars.len() / 2;
    chars[mid] = if chars[mid] == 'q' { 'p' } else { 'q' };
    let lookalike: String = chars.into_iter().collect();
    let finding = check_address_poisoning(&lookalike, std::slice::from_ref(&zu)).unwrap();
    assert!(finding.shared_prefix >= 6);
    assert!(finding.shared_suffix >= 6);
    assert!(!finding.differing_positions().is_empty());
    assert_eq!(
        finding.diff.len(),
        lookalike.chars().count().max(zu.chars().count())
    );
    assert!(finding
        .side_by_side()
        .iter()
        .any(|d| d.differs && d.candidate != d.previous));
    // same address is not poisoning.
    assert!(check_address_poisoning(&zu, std::slice::from_ref(&zu)).is_none());
    // Unrelated account address (different PQ keys) is not flagged.
    let unrelated = c.zu_address(Network::Mainnet, 0).unwrap();
    let unrelated_finding = check_address_poisoning(&unrelated, std::slice::from_ref(&zu));
    assert!(unrelated_finding.is_none());

    // Middle truncation is visual only.
    let mt = middle_truncated(&zu, 8, 6);
    assert!(mt.contains('…'));
    assert!(mt.len() < zu.len());

    // Viewing key permanence warning (Jack #311).
    assert!(VIEWING_KEY_EXPORT_WARNING.contains("cannot be revoked"));
    assert!(VIEWING_KEY_EXPORT_WARNING.len() > 60);
}

#[test]
fn zip321_uri_roundtrip_and_strict_errors() {
    let a = account(&SEED_A, 0);
    let zu = a.zu_address(Network::Mainnet, 0).unwrap();
    let tu = a.tu_address(Network::Mainnet).unwrap();
    let addr_zu = lec_primitives::address::Address::parse(&zu, Network::Mainnet).unwrap();
    let addr_tu = lec_primitives::address::Address::parse(&tu, Network::Mainnet).unwrap();

    let uri = build_zip321(
        &addr_zu,
        Some(125_000_000),
        Some(b"for lunch"),
        Some("hello world"),
    )
    .unwrap();
    assert!(uri.starts_with("lemonz:zu1"));
    assert!(uri.contains("amount=1.25"));
    let parsed = parse_zip321(&uri, Network::Mainnet).unwrap();
    assert_eq!(parsed.amount_lem, Some(125_000_000));
    assert_eq!(parsed.memo, Some(b"for lunch".to_vec()));
    assert_eq!(parsed.message.as_deref(), Some("hello world"));

    // Memo on transparent tu → rejected.
    assert!(build_zip321(&addr_tu, Some(1), Some(b"m"), None).is_err());
    let err = parse_zip321(&format!("lemonz:{tu}?memo=aGVsbG8"), Network::Mainnet).unwrap_err();
    assert_eq!(err.code(), "E-0103");
    // Comma decimal rejected.
    let err = parse_zip321(&format!("lemonz:{zu}?amount=1,5"), Network::Mainnet).unwrap_err();
    assert_eq!(err.code(), "E-0106");
    // Unknown parameter rejected.
    let err = parse_zip321(&format!("lemonz:{zu}?viewkey=abc"), Network::Mainnet).unwrap_err();
    assert_eq!(err.code(), "E-0105");
    // Zero amount rejected by builder.
    assert_eq!(
        build_zip321(&addr_zu, Some(0), None, None)
            .unwrap_err()
            .code(),
        "E-0103"
    );
}

#[test]
fn vault_multiwrap_webauthn_prf_recovery_password() {
    let phrase = mnemonic::entropy_to_mnemonic(&[0x77u8; 32]).unwrap();
    assert_eq!(phrase.split_whitespace().count(), 24);
    let entropy = mnemonic::mnemonic_to_entropy(&phrase).unwrap();
    assert_eq!(entropy, vec![0x77u8; 32]);
    // BIP-39 standard vector: "abandon × 23 + art" → known seed prefix check.
    let abandon24 = format!("{} art", vec!["abandon"; 23].join(" "));
    assert_eq!(
        mnemonic::mnemonic_to_entropy(&abandon24).unwrap(),
        vec![0u8; 32]
    );
    // Official BIP-39 vector (12 words "abandon … about", passphrase TREZOR).
    let abandon12 = format!("{} about", ["abandon"; 11].join(" "));
    let seed_vec = mnemonic::mnemonic_seed(&abandon12, "TREZOR").unwrap();
    assert_eq!(
        hex::encode(&seed_vec[..16]),
        "c55257c360c07c72029aebc1b53c05ed"
    );
    // 24-word phrase seed derives deterministically (64 bytes, PBKDF2 2048 rounds).
    assert_eq!(
        mnemonic::mnemonic_seed(&abandon24, "TREZOR").unwrap(),
        mnemonic::mnemonic_seed(&abandon24, "TREZOR").unwrap()
    );
    // Checksum mismatch rejected.
    let bad_phrase = phrase.replace("abandon", "ability");
    if bad_phrase != phrase {
        assert!(mnemonic::mnemonic_to_entropy(&bad_phrase).is_err());
    }

    let dek = [0x5Au8; 32];
    let prf_out = [0x90u8; 32];
    let cred_id = b"credential-id-test-001";
    let mut vault = VaultFile::new(1_767_000_000).unwrap();
    assert_eq!(vault.policy_ok().unwrap_err().code(), "E-0702");

    let pw_slot = vault
        .add_password_wrap(&dek, "correct horse battery staple")
        .unwrap();
    assert_eq!(pw_slot, 1);
    // Password-only (deferred backup) is allowed to open but policy is incomplete.
    let opened = vault
        .open_with_password("correct horse battery staple")
        .unwrap();
    assert_eq!(*opened, dek);
    assert_eq!(vault.policy_ok().unwrap_err().code(), "E-0702");

    let rec_slot = vault.add_recovery_wrap(&dek, &phrase).unwrap();
    let prf_slot = vault
        .add_webauthn_prf_wrap(&dek, &prf_out, cred_id)
        .unwrap();
    assert_eq!(rec_slot, 2);
    assert_eq!(prf_slot, 3);
    assert!(vault.has_recovery());
    vault.policy_ok().unwrap();
    vault.seal_body(&dek, b"{\"notes\":[]}").unwrap();

    // Binary round-trip.
    let bytes = vault.to_bytes();
    let restored = VaultFile::from_bytes(&bytes).unwrap();
    assert_eq!(restored.wraps.len(), 3);
    assert_eq!(
        restored.wrap_types(),
        vec![
            lec_wallet_core::WrapType::Password,
            lec_wallet_core::WrapType::Recovery,
            lec_wallet_core::WrapType::WebAuthnPrf,
        ]
    );
    // Trailing bytes rejected.
    let mut trailing = bytes.clone();
    trailing.push(0);
    assert!(VaultFile::from_bytes(&trailing).is_err());

    // Unlock via all three factors.
    let d1 = restored
        .open_with_password("correct horse battery staple")
        .unwrap();
    let d2 = restored.open_with_recovery(&phrase).unwrap();
    let d3 = restored.open_with_prf(&prf_out, cred_id).unwrap();
    assert_eq!(*d1, dek);
    assert_eq!(*d2, dek);
    assert_eq!(*d3, dek);
    assert_eq!(&*restored.decrypt_body(&d1).unwrap(), b"{\"notes\":[]}");

    // Wrong factors fail closed with E-0701 (never a wrong key / zero DEK).
    assert_eq!(
        restored
            .open_with_password("wrong password")
            .unwrap_err()
            .code(),
        "E-0701"
    );
    let wrong_prf = [0x91u8; 32];
    assert_eq!(
        restored
            .open_with_prf(&wrong_prf, cred_id)
            .unwrap_err()
            .code(),
        "E-0701"
    );
    // CredentialId is bound: another credential cannot use the same PRF slot.
    assert_eq!(
        restored
            .open_with_prf(&prf_out, b"other-credential")
            .unwrap_err()
            .code(),
        "E-0703"
    );
    // Tampered body fails AEAD.
    let mut tampered = restored.clone();
    let n = tampered.body_ciphertext.len();
    tampered.body_ciphertext[n - 1] ^= 0x01;
    assert_eq!(tampered.decrypt_body(&d1).unwrap_err().code(), "E-0701");
}

#[test]
fn support_data_generator_scrubs_all_secrets() {
    let a = account(&SEED_A, 0);
    let zu = a.zu_address(Network::Mainnet, 0).unwrap();
    let tu = a.tu_address(Network::Mainnet).unwrap();
    let txid_hex = "ab".repeat(32);
    let seed_hex = "cd".repeat(32);
    let key_hex = "ef".repeat(64);
    let memo_secret = "meet-me-at-the-docks";
    let message = format!(
        "send failed for {zu} and {tu} txid {txid_hex} seed: {seed_hex} private_key={key_hex} amount 12.5 LEC memo: {memo_secret}"
    );
    let env = support::SupportEnvironment {
        app_version: "0.1.0".into(),
        os_version: "Android 16".into(),
        device_model: "Pixel 10".into(),
        locale: "fa-IR".into(),
        free_disk_bytes: 123_456_789,
        tor_enabled: true,
        permissions: vec!["notifications:denied".into()],
    };
    let report =
        support::SupportDataGenerator::generate(&env, 1_767_000_000, Some("E-0404"), &message);
    let rendered = support::SupportDataGenerator::render(&report);
    for secret in [
        zu.as_str(),
        tu.as_str(),
        txid_hex.as_str(),
        seed_hex.as_str(),
        key_hex.as_str(),
        memo_secret,
        "12.5",
    ] {
        assert!(
            !rendered.contains(secret),
            "scrubbed report still contains {secret}"
        );
    }
    assert!(rendered.contains("error_code: E-0404"));
    assert!(rendered.contains("tor_enabled: true"));
    assert!(rendered.contains("app_version: 0.1.0"));
    assert!(rendered.contains("[REDACTED-ADDR]"));
    assert!(rendered.contains("[REDACTED]"));
    // Plain scrub of a free-form address in text.
    let scrubbed = support::scrub(&format!("paid to {zu} ok"));
    assert!(!scrubbed.contains(&zu));
    assert!(scrubbed.contains("[REDACTED-ADDR]"));
}

fn make_funding_action(
    acc: &WalletAccount,
    network: Network,
    branch: u32,
    div_index: u32,
    value: u64,
    rseed: [u8; 32],
    rho: [u8; 32],
) -> (NotePlaintext, [u8; 32], EncryptedNote, CompactAction) {
    let ctx = NoteContext {
        network_id: network.network_id(),
        consensus_branch: branch,
    };
    let (d, pk_d) = acc.diversifier_and_pk_d(div_index);
    let note = NotePlaintext::new_with_rseed(value, rseed, rho, d, pk_d).unwrap();
    let cm = fp_to_repr(compute_cm(&note).unwrap());
    let ua = acc.zu_unified(network, div_index).unwrap();
    let ovk = acc.viewing_handle().material.ovk;
    let enc = encrypt_note(&ua.pq, &note, &cm, &ctx, &ovk).unwrap();
    let ca = CompactAction {
        cmx: cm,
        nullifier: [0u8; 32],
        ephemeral_key: enc.epk_x25519,
        view_tag: enc.view_tag,
        enc_ciphertext: enc.enc_ciphertext.to_vec(),
        out_ciphertext: Some(enc.out_ciphertext),
        rk: None,
        cv: None,
    };
    (note, cm, enc, ca)
}

fn note_root_for(cms: &[[u8; 32]]) -> ([u8; 32], u64) {
    let mut f = lec_wallet_core::GraftFrontier::new();
    for cm in cms {
        f.append_leaf(*cm).unwrap();
    }
    (f.root(), f.size())
}

/// Deterministic test guard for the 1-byte view tag on **non-owned** actions.
///
/// `encrypt_note` draws a fresh X25519 ephemeral key from `OsRng` on every build, so a
/// foreign action's 1-byte view tag collides with this scanner's trial tag with
/// `p = 1/256` per action. With several non-owned checks in this test that is a ~1–2%
/// per-run false positive that (correctly) trips the fail-closed `E-0301` path in
/// `balance.rs:253`. The foreign action was not encrypted for this scanner, so for the
/// scanner's copy of the block we rewrite the colliding byte to any non-matching value:
/// 0 false positives, 100% deterministic. Production scan/balance logic is untouched;
/// an owned note still decrypts (a `DecryptFailed` on an owned note would mean a real
/// bug and stays visible through the `notes_found` assertions).
fn neutralize_foreign_view_tags(
    block: &mut CompactBlock,
    material: &DecryptionMaterial,
    ctx: &NoteContext,
) {
    const ENC_BYTES: usize = lec_primitives::constants::ENC_CIPHERTEXT_BYTES;
    for tx in block.txs.iter_mut() {
        for action in tx.actions.iter_mut() {
            if action.enc_ciphertext.len() != ENC_BYTES {
                continue;
            }
            let mut enc_ciphertext = [0u8; ENC_BYTES];
            enc_ciphertext.copy_from_slice(&action.enc_ciphertext);
            let enc = EncryptedNote {
                epk_x25519: action.ephemeral_key,
                view_tag: action.view_tag,
                enc_ciphertext,
                out_ciphertext: action.out_ciphertext.unwrap_or([0u8; 64]),
            };
            if matches!(
                scan_action(material, &enc, &action.cmx, ctx),
                ViewTagOutcome::DecryptFailed
            ) {
                let safe = (0u8..=255)
                    .find(|&candidate| {
                        !quick_view_tag_match(material, &action.ephemeral_key, candidate, &action.cmx)
                    })
                    .expect("at most one of 256 tag bytes matches the trial tag");
                action.view_tag = safe;
            }
        }
    }
}

#[test]
fn sync_privacy_allowlist_and_end_to_end_2action_transfer() {
    // ---- 1) Privacy allowlist ----
    assert!(assert_wallet_sync_path("/v1/compact?start=0&count=10").is_ok());
    assert!(assert_wallet_sync_path("/v1/subtrees?pool=1&start=0&count=16").is_ok());
    for forbidden in [
        "/v1/tx/abc",
        "/v1/tx/0000000000000000000000000000000000000000000000000000000000000000",
        "/v1/compact?viewkey=zu1",
        "/v1/compact?address=zu1abc",
        "/v1/headers/1",
    ] {
        assert_eq!(
            assert_wallet_sync_path(forbidden).unwrap_err().code(),
            "E-0404",
            "path {forbidden} must be rejected"
        );
    }
    let transport = PrivacySyncTransport::new(|path: &str| {
        if path.starts_with("/v1/compact") {
            Ok(b"{\"blocks\":[]}".to_vec())
        } else {
            Ok(b"{\"entries\":[]}".to_vec())
        }
    });
    assert_eq!(
        transport.get("/v1/tx/deadbeef").unwrap_err().code(),
        "E-0404"
    );
    assert!(transport.fetch_compact(0, 1).is_ok());
    assert!(transport.fetch_subtrees(0, 16).is_ok());
    assert_eq!(
        transport.requested_paths(),
        vec![
            "/v1/compact?start=0&count=1".to_string(),
            "/v1/subtrees?pool=1&start=0&count=16".to_string()
        ]
    );

    // ---- 2) Progress rules ----
    let p = compute_progress(10, 1_000, 0, 500);
    assert!(p.show_blocks_only && p.eta_seconds.is_none());
    let p = compute_progress(500, 1_000, 0, 30_000);
    assert!(!p.show_blocks_only);
    assert_eq!(p.blocks_left, 500);
    assert_eq!(p.pct, 50);
    assert!(p.eta_seconds.is_some());
    let p = compute_progress(950, 1_000, 0, 30_000);
    assert!(
        p.eta_seconds.is_none(),
        "less than 100 blocks left → hide ETA"
    );
    assert!(lec_wallet_core::SyncPhase::Unprepared.blocks_spending());

    // ---- 3) Funding notes to A in block 1 (height 1, FINALIZED_QC) ----
    let network = Network::Mainnet;
    let branch = 1u32;
    let alice = account(&SEED_A, 0);
    let bob = account(&SEED_B, 0);

    let (_n0, cm0, _e0, act0) = make_funding_action(
        &alice,
        network,
        branch,
        0,
        500_000_000,
        [0x10; 32],
        [0x01; 32],
    );
    let (_n1, cm1, _e1, act1) = make_funding_action(
        &alice,
        network,
        branch,
        1,
        300_000_000,
        [0x20; 32],
        [0x02; 32],
    );
    let (root1, size1) = note_root_for(&[cm0, cm1]);
    assert_eq!(size1, 2);

    let block1 = CompactBlock {
        height: 1,
        hash: [0xA1; 32],
        prev_hash: [0x00; 32],
        timestamp: 500,
        note_tree_size: 2,
        note_root: root1,
        nullifier_tree_size: 0,
        nullifier_root: [0u8; 32],
        finality: WalletFinality::FinalizedQc,
        txs: vec![CompactTx {
            txid: [0xB1; 32],
            wtxid: [0xC1; 32],
            fee_lem: 0,
            action_slots: 2,
            actions: vec![act0, act1],
            nullifiers: vec![],
            transparent_inputs: 0,
            transparent_outputs: 0,
        }],
    };
    let page1 = CompactPage {
        snapshot: None,
        blocks: vec![block1.clone()],
    };
    let json1 = compact_page_to_json(&page1);
    let parsed1 = parse_compact_response(&json1).unwrap();
    assert_eq!(parsed1.blocks.len(), 1);
    assert_eq!(
        parsed1.blocks[0].txs[0].actions[0].enc_ciphertext.len(),
        2104
    );

    let alice_vh = alice.viewing_handle();
    let mut alice_scanner = WalletScanner::new(
        alice_vh.material.clone(),
        alice_vh.material.nk,
        network,
        branch,
    );
    alice_scanner.target_height = 2;
    let rep1 = alice_scanner.scan_page(&parsed1).unwrap();
    assert_eq!(rep1.blocks_scanned, 1);
    assert_eq!(rep1.notes_found, 2);
    assert_eq!(rep1.decrypt_failures, 0);
    assert_eq!(alice_scanner.frontier.root(), root1);
    assert_eq!(alice_scanner.frontier.size(), 2);
    assert_eq!(alice_scanner.notes.len(), 2);
    assert_eq!(alice_scanner.notes[0].value_lem, 500_000_000);
    assert_eq!(alice_scanner.notes[0].leaf_index, 0);
    assert_eq!(alice_scanner.notes[1].value_lem, 300_000_000);
    assert_eq!(alice_scanner.notes[1].leaf_index, 1);
    assert_eq!(alice_scanner.notes[0].finality, WalletFinality::FinalizedQc);
    assert!(!alice_scanner.scan_complete);

    // Scan incomplete → spendable is Unknown(E-0404), never 0.
    let bal_syncing = alice_scanner.balance(4, 700, Some([0xA1; 32]));
    assert_eq!(bal_syncing.spendable, Observed::Unknown("E-0404"));

    // Spend-before-sync anchor from the frontier at height 1 (scan behind tip 4;
    // note height 1 + FINALITY_LAG_BLOCKS(2) <= 4 so the notes are Spendable).
    let anchor = spend_anchor_before_sync(&alice_scanner.frontier, 1, 500, 4, 700).unwrap();
    alice_scanner.refresh_anchor_flags(Some(&anchor), 4, 700);
    let inputs = alice_scanner.spendable_inputs(4, 700).unwrap();
    assert_eq!(inputs.len(), 2);
    assert_eq!(inputs[0].nullifier, alice_scanner.notes[0].nullifier);

    // ---- 4) Build a real 2-Action (k = 13) transfer A → B (with memo) ----
    let bob_zu = bob.zu_address(network, 7).unwrap();
    let bob_ua = bob.zu_unified(network, 7).unwrap();
    let amount = 125_000_000u64; // 1.25 LEC
    let fee_schedule = FeeSchedule::initial();
    let params = TransferParams {
        network,
        consensus_branch: branch,
        anchor,
        fee_schedule,
        expiry_height: 1_000,
        recipient: bob_ua,
        recipient_address: bob_zu.clone(),
        amount_lem: amount,
        inputs: inputs.clone(),
        dummy_input: None,
        change: alice.zu_unified(network, 2).unwrap(),
        sender: SenderMaterial::from_account(&alice),
        memo: Some(b"hello bob".to_vec()),
        rng_seed: Some([0xEE; 32]),
    };
    let built = lec_wallet_core::build_transfer_2(&params).unwrap();
    assert_eq!(built.padded_count, 2);
    assert!(built.locally_verified);
    assert_eq!(built.amount_lem, amount);
    let expected_fee = fee_schedule.required_fee(2).unwrap();
    assert_eq!(built.fee_lem, expected_fee);
    assert_eq!(
        built.change_lem,
        500_000_000 + 300_000_000 - amount - expected_fee
    );
    assert_eq!(built.bundle.actions.len(), 2);
    assert!(built.bundle.proof.len() <= lec_primitives::frame::MAX_PROOF_2_ACTION_BYTES);
    assert!(
        built.proof_bytes > 1_000,
        "real Halo2 IPA proof, not a stub"
    );
    assert_eq!(built.bundle.value_balance, 0);
    assert_ne!(built.txid, built.wtxid);
    assert!(built.envelope.memo_bundle.is_some());

    // Local verify again with tip (anchor window) — and reject an expired anchor.
    verify_transfer_local(&built, Some((4, 700))).unwrap();
    assert_eq!(
        verify_transfer_local(&built, Some((4, 500 + 86_401)))
            .unwrap_err()
            .code(),
        "E-0604"
    );
    // Tampered proof fails local verify (E-0204).
    let mut tampered = built.clone();
    tampered.bundle.proof[10] ^= 0xff;
    assert_eq!(
        verify_transfer_local(&tampered, None).unwrap_err().code(),
        "E-0204"
    );

    // ---- Pedersen cv ↔ binding_sig mismatch (Steering Phase F checklist) ----
    // Replacing a valid cv with another valid Pallas point must invalidate the binding
    // signature over the bundle effecting digest AND fail local Halo2 verification.
    let ak = alice.ak_bytes();
    let bmsg_ok = lec_wallet_core::tx::binding_message(&built.bundle.effecting_digest());
    assert!(lec_crypto::redpallas::verify(&ak, &bmsg_ok, &built.bundle.binding_sig).is_ok());
    let attacker_cv = lec_crypto::pedersen::value_commit_bytes(
        999_999_999,
        lec_crypto::field::fq_from_uniform_bytes(&[0x5A; 64]),
    );
    assert_ne!(attacker_cv, built.bundle.actions[0].cv);
    let mut bad_cv = built.clone();
    bad_cv.bundle.actions[0].cv = attacker_cv;
    let bmsg_bad = lec_wallet_core::tx::binding_message(&bad_cv.bundle.effecting_digest());
    assert_ne!(bmsg_ok, bmsg_bad);
    assert!(
        lec_crypto::redpallas::verify(&ak, &bmsg_bad, &bad_cv.bundle.binding_sig).is_err(),
        "binding_sig must not verify after cv tampering"
    );
    assert_eq!(
        verify_transfer_local(&bad_cv, None).unwrap_err().code(),
        "E-0204"
    );
    // Tampered binding_sig bytes alone must not verify under the sender's ak.
    let mut bad_sig = built.clone();
    bad_sig.bundle.binding_sig[0] ^= 0x01;
    assert!(
        lec_crypto::redpallas::verify(&ak, &bmsg_ok, &bad_sig.bundle.binding_sig).is_err(),
        "tampered binding_sig must not verify"
    );

    // Memo decrypts for the sender with their OVK.
    let memo_bundle = built.envelope.memo_bundle.as_ref().unwrap();
    let alice_ovk = alice.viewing_handle().material.ovk;
    assert_eq!(
        decrypt_memo_bundle(memo_bundle, &alice_ovk, &anchor.root).unwrap(),
        b"hello bob".to_vec()
    );

    // ---- 5) Block 2 carries the transfer's 2 actions (FINALIZED_QC) ----
    let tx_actions: Vec<CompactAction> = built
        .bundle
        .actions
        .iter()
        .map(|a| CompactAction {
            cmx: a.cmx,
            nullifier: a.nullifier,
            ephemeral_key: a.epk_x25519,
            view_tag: a.view_tag,
            enc_ciphertext: a.enc_ciphertext.to_vec(),
            out_ciphertext: Some(a.out_ciphertext),
            rk: Some(a.rk),
            cv: Some(a.cv),
        })
        .collect();
    let (root2, size2) = note_root_for(&[
        cm0,
        cm1,
        built.bundle.actions[0].cmx,
        built.bundle.actions[1].cmx,
    ]);
    assert_eq!(size2, 4);
    let make_block2 = |finality: WalletFinality| CompactBlock {
        height: 2,
        hash: [0xA2; 32],
        prev_hash: [0xA1; 32],
        timestamp: 600,
        note_tree_size: 4,
        note_root: root2,
        nullifier_tree_size: 2,
        nullifier_root: [0x77; 32],
        finality,
        txs: vec![CompactTx {
            txid: built.txid,
            wtxid: built.wtxid,
            fee_lem: built.fee_lem,
            action_slots: 2,
            actions: tx_actions.clone(),
            nullifiers: vec![
                built.bundle.actions[0].nullifier,
                built.bundle.actions[1].nullifier,
            ],
            transparent_inputs: 0,
            transparent_outputs: 0,
        }],
    };
    let ctx = NoteContext {
        network_id: network.network_id(),
        consensus_branch: branch,
    };
    // Alice's view of block 2: neutralise the random 1-byte view-tag collision
    // possible on Bob's output (action 0, non-owned by Alice).
    let mut block2_alice = make_block2(WalletFinality::FinalizedQc);
    neutralize_foreign_view_tags(&mut block2_alice, &alice_vh.material, &ctx);
    let page2 = CompactPage {
        snapshot: None,
        blocks: vec![block2_alice],
    };
    let json2 = compact_page_to_json(&page2);
    let parsed2 = parse_compact_response(&json2).unwrap();

    let rep2 = alice_scanner.scan_page(&parsed2).unwrap();
    assert_eq!(rep2.blocks_scanned, 1);
    assert_eq!(rep2.notes_found, 1, "change note decrypted by Alice");
    assert_eq!(rep2.decrypt_failures, 0, "zero view-tag false positives");
    assert!(alice_scanner.scan_complete);
    assert_eq!(alice_scanner.frontier.size(), 4);
    // Both original inputs are now marked spent; change note is unspent.
    assert!(alice_scanner.notes[0].spent);
    assert!(alice_scanner.notes[1].spent);
    let change_note = alice_scanner
        .notes
        .iter()
        .find(|n| !n.spent)
        .expect("change note");
    assert_eq!(change_note.value_lem, built.change_lem);
    assert_eq!(change_note.leaf_index, 3);
    assert_eq!(change_note.finality, WalletFinality::FinalizedQc);

    // Tip at height 4 (>= note height + FINALITY_LAG_BLOCKS): change is Spendable.
    alice_scanner.refresh_anchor_flags(
        Some(&AnchorRef {
            root: root2,
            height: 2,
            block_time: 600,
        }),
        4,
        700,
    );
    let bal_alice = alice_scanner.balance(4, 700, Some([0xA2; 32]));
    assert_eq!(bal_alice.spendable, Observed::Known(built.change_lem));
    assert_eq!(bal_alice.pending, Observed::Known(0));
    assert!(bal_alice.is_complete());

    // ---- 6) Bob scans blocks 1+2 via compact blocks only ----
    let bob_vh = bob.viewing_handle();
    // Bob's copies: neutralise the random view-tag collision on Alice's actions
    // (block 1: two funding actions; block 2: Alice's change note — all non-owned by Bob).
    let mut block1_bob = block1.clone();
    neutralize_foreign_view_tags(&mut block1_bob, &bob_vh.material, &ctx);
    let parsed1_bob = parse_compact_response(&compact_page_to_json(&CompactPage {
        snapshot: None,
        blocks: vec![block1_bob],
    }))
    .unwrap();
    let mut block2_bob = make_block2(WalletFinality::FinalizedQc);
    neutralize_foreign_view_tags(&mut block2_bob, &bob_vh.material, &ctx);
    let parsed2_bob = parse_compact_response(&compact_page_to_json(&CompactPage {
        snapshot: None,
        blocks: vec![block2_bob],
    }))
    .unwrap();

    let mut bob_scanner =
        WalletScanner::new(bob_vh.material.clone(), bob_vh.material.nk, network, branch);
    bob_scanner.target_height = 2;
    let rep_b1 = bob_scanner.scan_page(&parsed1_bob).unwrap();
    assert_eq!(rep_b1.notes_found, 0);
    assert_eq!(rep_b1.decrypt_failures, 0, "zero view-tag false positives on block 1");
    assert_eq!(bob_scanner.notes.len(), 0);
    let rep_b = bob_scanner.scan_page(&parsed2_bob).unwrap();
    assert_eq!(rep_b.notes_found, 1, "Bob decrypts his output");
    assert_eq!(rep_b.decrypt_failures, 0, "zero view-tag false positives on block 2");
    // Bob's output is action index 0 (leaf index 2) in the 2-real-input layout.
    let bob_note = &bob_scanner.notes[0];
    assert_eq!(bob_note.value_lem, amount);
    assert_eq!(bob_note.leaf_index, 2);
    bob_scanner.refresh_anchor_flags(
        Some(&AnchorRef {
            root: root2,
            height: 2,
            block_time: 600,
        }),
        4,
        700,
    );
    let bal_bob = bob_scanner.balance(4, 700, Some([0xA2; 32]));
    assert_eq!(bal_bob.spendable, Observed::Known(amount));

    // POW_UNFINALIZED block → Bob's note is Pending, NOT spendable.
    let mut block2_pow_bob = make_block2(WalletFinality::PowUnfinalized);
    neutralize_foreign_view_tags(&mut block2_pow_bob, &bob_vh.material, &ctx);
    let page2_pow = CompactPage {
        snapshot: None,
        blocks: vec![block2_pow_bob],
    };
    let parsed2_pow = parse_compact_response(&compact_page_to_json(&page2_pow)).unwrap();
    let mut bob_pow =
        WalletScanner::new(bob_vh.material.clone(), bob_vh.material.nk, network, branch);
    bob_pow.target_height = 2;
    let rep_pow1 = bob_pow.scan_page(&parsed1_bob).unwrap();
    assert_eq!(rep_pow1.decrypt_failures, 0);
    let rep_pow2 = bob_pow.scan_page(&parsed2_pow).unwrap();
    assert_eq!(rep_pow2.decrypt_failures, 0);
    assert_eq!(bob_pow.notes.len(), 1);
    assert_eq!(bob_pow.notes[0].finality, WalletFinality::PowUnfinalized);
    bob_pow.refresh_anchor_flags(
        Some(&AnchorRef {
            root: root2,
            height: 2,
            block_time: 600,
        }),
        4,
        700,
    );
    let bal_pow = bob_pow.balance(4, 700, Some([0xA2; 32]));
    assert_eq!(bal_pow.pending, Observed::Known(amount));
    assert_eq!(bal_pow.spendable, Observed::Known(0));
    assert!(bob_pow.spendable_inputs(4, 700).unwrap().is_empty());

    // ---- 7) Subtree JSON codec ----
    let entries = vec![SubtreeRootEntry {
        pool_id: 1,
        subtree_index: 0,
        root: root1,
        completing_height: 2,
        completing_hash: [0xA2; 32],
        leaf_count: 4,
    }];
    let sj = subtrees_to_json(&entries);
    let parsed_entries = parse_subtrees_response(&sj).unwrap();
    assert_eq!(parsed_entries, entries);
}

#[test]
fn prefix_only_compact_action_is_incomplete_not_zero() {
    let alice = account(&SEED_A, 0);
    let network = Network::Mainnet;
    let branch = 1u32;
    let (_n, cm, enc, mut ca) =
        make_funding_action(&alice, network, branch, 0, 42_000, [0x31; 32], [0x03; 32]);
    // Keep only the first 64 bytes (indexer prefix format).
    ca.enc_ciphertext = enc.enc_ciphertext[..64].to_vec();
    let (root, _) = note_root_for(&[cm]);
    let page = CompactPage {
        snapshot: None,
        blocks: vec![CompactBlock {
            height: 1,
            hash: [0x99; 32],
            prev_hash: [0; 32],
            timestamp: 10,
            note_tree_size: 1,
            note_root: root,
            nullifier_tree_size: 0,
            nullifier_root: [0; 32],
            finality: WalletFinality::FinalizedQc,
            txs: vec![CompactTx {
                txid: [1; 32],
                wtxid: [2; 32],
                fee_lem: 0,
                action_slots: 2,
                actions: vec![ca],
                nullifiers: vec![],
                transparent_inputs: 0,
                transparent_outputs: 0,
            }],
        }],
    };
    let json = compact_page_to_json(&page);
    // compact_page_to_json writes `enc_ciphertext_prefix` for non-full ciphertexts.
    assert!(json.contains("enc_ciphertext_prefix"));
    let parsed = parse_compact_response(&json).unwrap();
    assert!(!parsed.blocks[0].txs[0].actions[0].has_full_ciphertext());
    let vh = alice.viewing_handle();
    let mut scanner = WalletScanner::new(vh.material.clone(), vh.material.nk, network, branch);
    scanner.target_height = 1;
    let rep = scanner.scan_page(&parsed).unwrap();
    assert_eq!(rep.view_tag_matches, 1);
    assert_eq!(rep.incomplete_matches, 1);
    assert_eq!(rep.notes_found, 0);
    assert_eq!(rep.decrypt_failures, 0);
    let bal = scanner.balance(4, 20, Some([0x99; 32]));
    assert_eq!(bal.incomplete, Observed::Unknown("E-0403"));
    assert_eq!(bal.spendable, Observed::Known(0));
}

#[test]
fn chain_root_mismatch_is_rejected_with_e0402() {
    let alice = account(&SEED_A, 0);
    let network = Network::Mainnet;
    let branch = 1u32;
    let (_n, cm, _enc, ca) =
        make_funding_action(&alice, network, branch, 0, 1_000, [0x41; 32], [0x04; 32]);
    let (mut root, _) = note_root_for(&[cm]);
    root[0] ^= 0x01;
    let page = CompactPage {
        snapshot: None,
        blocks: vec![CompactBlock {
            height: 1,
            hash: [0x11; 32],
            prev_hash: [0; 32],
            timestamp: 10,
            note_tree_size: 1,
            note_root: root,
            nullifier_tree_size: 0,
            nullifier_root: [0; 32],
            finality: WalletFinality::FinalizedQc,
            txs: vec![CompactTx {
                txid: [1; 32],
                wtxid: [2; 32],
                fee_lem: 0,
                action_slots: 2,
                actions: vec![ca],
                nullifiers: vec![],
                transparent_inputs: 0,
                transparent_outputs: 0,
            }],
        }],
    };
    let vh = alice.viewing_handle();
    let mut scanner = WalletScanner::new(vh.material.clone(), vh.material.nk, network, branch);
    let err = scanner.scan_page(&page).unwrap_err();
    assert_eq!(err.code(), "E-0402");
}

#[test]
fn account_convenience_builder_is_exposed() {
    // Sanity: WalletAccount::build_transfer_2 exists and reports missing inputs cleanly.
    let a = account(&SEED_A, 0);
    let b = account(&SEED_B, 0);
    let err = a
        .build_transfer_2(
            Network::Mainnet,
            1,
            AnchorRef {
                root: [1; 32],
                height: 0,
                block_time: 0,
            },
            FeeSchedule::initial(),
            10,
            b.zu_unified(Network::Mainnet, 0).unwrap(),
            b.zu_address(Network::Mainnet, 0).unwrap(),
            100,
            vec![],
            None,
            0,
            None,
            None,
        )
        .unwrap_err();
    assert_eq!(err.code(), "E-0201");
    // SenderMaterial can be created from an account but Debug is absent by design.
    let _sm = SenderMaterial::from_account(&a);
    let _ = point_to_bytes;
}

#[test]
fn test_bip39_all_word_counts_no_panic() {
    use lec_wallet_core::mnemonic::{
        entropy_to_mnemonic, mnemonic_seed, mnemonic_to_entropy, wallet_seed_from_mnemonic,
    };
    // LW-1: valid 12/15/18/21-word phrases used to panic on `&entropy[..32]`.
    for (words, len) in [(12usize, 16usize), (15, 20), (18, 24), (21, 28), (24, 32)] {
        let entropy = vec![0x11u8 + len as u8; len];
        let phrase = entropy_to_mnemonic(&entropy).unwrap();
        assert_eq!(phrase.split_whitespace().count(), words);
        assert_eq!(mnemonic_to_entropy(&phrase).unwrap(), entropy);
        // Must never panic; deterministic across calls.
        let seed = wallet_seed_from_mnemonic(&phrase).expect("valid phrase must derive a seed");
        let seed2 = wallet_seed_from_mnemonic(&phrase).unwrap();
        assert_eq!(seed, seed2);
        if len == 32 {
            // 24-word legacy mapping preserved: seed == entropy.
            assert_eq!(seed.to_vec(), entropy);
        } else {
            // Shorter phrases use standard BIP-39 PBKDF2 seed[:32].
            let full = mnemonic_seed(&phrase, "").unwrap();
            assert_eq!(seed, full[..32]);
        }
    }
    // Official BIP-39 24-word vector: "abandon × 23 + art" → zero entropy seed.
    let abandon24 = format!("{} art", vec!["abandon"; 23].join(" "));
    assert_eq!(wallet_seed_from_mnemonic(&abandon24).unwrap(), [0u8; 32]);
    // Invalid word count (23 words) and bad checksum must return Err, never panic.
    let words: Vec<&str> = abandon24.split_whitespace().collect();
    let bad23 = words[..23].join(" ");
    assert!(wallet_seed_from_mnemonic(&bad23).is_err());
    let mut bad = words.clone();
    bad[0] = "ability";
    assert!(wallet_seed_from_mnemonic(&bad.join(" ")).is_err());
    // 12-word official vector ("abandon × 11 + about") derives cleanly too.
    let abandon12 = format!("{} about", ["abandon"; 11].join(" "));
    let seed12 = wallet_seed_from_mnemonic(&abandon12).unwrap();
    assert_eq!(seed12[..16], mnemonic_seed(&abandon12, "").unwrap()[..16]);
}

/// `Wave 2 item 6`: the wallet's batch append path (`GraftFrontierT::append_batch`, used by
/// `WalletScanner::scan_page`) must be bit-for-bit equivalent to single-leaf `append_leaf`
/// and to `lec_state::frontier::BatchFrontier` (root / size / witnesses / completed subtree
/// roots), including batches that complete or cross a subtree boundary.
#[test]
fn wallet_graft_frontier_append_batch_matches_single_leaf_and_batch_frontier() {
    use lec_state::frontier::BatchFrontier;

    const D: usize = 4; // 16 leaves per subtree → boundary is cheap to exercise
    const L: u64 = 1 << D;
    type F = GraftFrontierT<D>;

    let leaf = |i: u64| -> [u8; 32] {
        let mut b = [0u8; 32];
        b[..8].copy_from_slice(&(i + 1).to_le_bytes());
        b[8] = 0x5A;
        b
    };
    let total = 99usize;
    let all: Vec<[u8; 32]> = (0..total as u64).map(leaf).collect();

    let mut batch_f = F::new();
    let mut single_f = F::new();
    let mut state_bf = BatchFrontier::new();

    let plan = [1usize, 3, 7, 16, 20, 2, 30, 20];
    let mut offset = 0usize;
    for &take in &plan {
        let end = (offset + take).min(total);
        if offset >= end {
            break;
        }
        let chunk = &all[offset..end];
        let s1 = batch_f.append_batch(chunk).unwrap();
        assert_eq!(s1, offset as u64);
        for cm in chunk {
            single_f.append_leaf(*cm).unwrap();
        }
        state_bf.append_batch(chunk).unwrap();
        assert_eq!(batch_f.size(), single_f.size());
        assert_eq!(batch_f.root(), single_f.root(), "root differs from single-leaf at {end}");
        assert_eq!(batch_f.root(), state_bf.root(), "root differs from BatchFrontier at {end}");
        for idx in [0u64, 1, 15, 16, 33] {
            if idx < end as u64 {
                assert_eq!(batch_f.witness(idx), single_f.witness(idx));
                assert_eq!(batch_f.witness(idx), state_bf.witness(idx));
            }
        }
        // Complete subtree roots (auto-recorded when a subtree fills) must match.
        let completed = (end as u64) / L;
        for si in 0..completed as u32 {
            let slice = &all[(si as usize) * (L as usize)..(si as usize + 1) * (L as usize)];
            let expected = compute_subtree_root::<D>(slice).unwrap();
            assert_eq!(batch_f.subtree_root_at(si), Some(expected));
            assert!(batch_f.is_verified(si));
        }
        offset = end;
    }
    assert_eq!(offset, total);
    assert_eq!(batch_f.size(), total as u64);
    assert_eq!(batch_f.root(), state_bf.root());

    // Atomicity: a batch with one non-canonical leaf leaves the frontier untouched.
    let before_root = batch_f.root();
    let before_size = batch_f.size();
    let bad = [0xFFu8; 32]; // >= Fp modulus (non-canonical)
    let err = batch_f
        .append_batch(&[leaf(1001), bad, leaf(1002)])
        .unwrap_err();
    assert_eq!(err.code(), "E-0201");
    assert_eq!(batch_f.root(), before_root);
    assert_eq!(batch_f.size(), before_size);
    // Empty batch is a no-op.
    assert_eq!(batch_f.append_batch(&[]).unwrap(), before_size);
    assert_eq!(batch_f.root(), before_root);
}

/// `Wave 2 item 6`: `WalletScanner::scan_page` batch-syncs every block's actions through
/// `append_batch`; the scanner frontier must equal `BatchFrontier` over the same sequence.
#[test]
fn wallet_scanner_batch_sync_matches_batch_frontier() {
    use lec_state::frontier::BatchFrontier;

    let network = Network::Mainnet;
    let branch = 1u32;
    let alice = account(&SEED_A, 0);

    let cm = |i: u64| -> [u8; 32] {
        let mut b = [0u8; 32];
        b[..8].copy_from_slice(&(i + 7).to_le_bytes());
        b[8] = 0x33;
        b
    };
    let batch_plan = [3usize, 7, 20, 5, 1];
    let total: usize = batch_plan.iter().sum();
    let mut all_cms = Vec::new();
    let mut blocks = Vec::new();
    let mut prev_hash = [0u8; 32];
    let mut running = 0usize;
    for (bi, &count) in batch_plan.iter().enumerate() {
        let start = running;
        running += count;
        let block_cms: Vec<[u8; 32]> = (start..running).map(|i| cm(i as u64)).collect();
        all_cms.extend_from_slice(&block_cms);
        let mut bf_prefix = BatchFrontier::new();
        bf_prefix.append_batch(&all_cms).unwrap();
        let height = bi as u64 + 1;
        let hash = [0xA0u8 + bi as u8; 32];
        // Split the block's actions into two transactions to exercise multi-tx ordering.
        let split = block_cms.len() / 2;
        let mk_tx = |tx_i: u8, cms: &[[u8; 32]]| CompactTx {
            txid: [0xB0u8 + tx_i; 32],
            wtxid: [0xC0u8 + tx_i; 32],
            fee_lem: 0,
            action_slots: cms.len() as u32,
            actions: cms
                .iter()
                .map(|c| CompactAction {
                    cmx: *c,
                    nullifier: [0u8; 32],
                    ephemeral_key: [0u8; 32],
                    view_tag: 0,
                    enc_ciphertext: Vec::new(),
                    out_ciphertext: None,
                    rk: None,
                    cv: None,
                })
                .collect(),
            nullifiers: vec![],
            transparent_inputs: 0,
            transparent_outputs: 0,
        };
        let txs = if split == 0 {
            vec![mk_tx(0, &block_cms)]
        } else {
            vec![
                mk_tx(0, &block_cms[..split]),
                mk_tx(1, &block_cms[split..]),
            ]
        };
        blocks.push(CompactBlock {
            height,
            hash,
            prev_hash,
            timestamp: 1000 + height,
            note_tree_size: running as u64,
            note_root: bf_prefix.root(),
            nullifier_tree_size: 0,
            nullifier_root: [0u8; 32],
            finality: WalletFinality::FinalizedQc,
            txs,
        });
        prev_hash = hash;
    }
    let page = CompactPage {
        snapshot: None,
        blocks,
    };
    // Round-trip through the compact JSON serializer like the real sync path.
    let parsed = parse_compact_response(&compact_page_to_json(&page)).unwrap();
    let vh = alice.viewing_handle();
    let mut scanner = WalletScanner::new(vh.material.clone(), vh.material.nk, network, branch);
    scanner.target_height = batch_plan.len() as u64;
    let rep = scanner.scan_page(&parsed).unwrap();
    assert_eq!(rep.actions_scanned, total as u64);
    assert_eq!(rep.notes_found, 0);
    assert_eq!(scanner.frontier.size(), total as u64);

    let mut bf = BatchFrontier::new();
    bf.append_batch(&all_cms).unwrap();
    assert_eq!(scanner.frontier.root(), bf.root());
    // Compare a GraftFrontier built one leaf at a time (pre-batch reference).
    let mut single = GraftFrontierT::<16>::new();
    for c in &all_cms {
        single.append_leaf(*c).unwrap();
    }
    assert_eq!(scanner.frontier.root(), single.root());
    for idx in [0u64, 2, 3, 9, 10, 35] {
        assert_eq!(scanner.frontier.witness(idx), bf.witness(idx));
    }
}

#[test]
fn empty_frontier_root_is_canonical_poseidon_depth32_empty() {
    let root = lec_wallet_core::GraftFrontier::new().root();
    let state_root = lec_crypto::field::fp_to_repr(lec_state::merkle::empty_subtree(32));
    assert_eq!(root, state_root, "GraftFrontier::new().root() must equal lec_state empty_subtree(32)");
    let tree = lec_state::merkle::NoteCommitmentTree::new();
    assert_eq!(root, tree.root(), "and match the node NCT empty root");
    println!("EMPTY_NOTE_TREE_ROOT_HEX={}", hex::encode(root));
}
