use lec_crypto::encryption::{encrypt_note, NoteContext};
use lec_crypto::field::fp_to_repr;
use lec_crypto::note::{compute_cm, NotePlaintext};
use lec_json::parse as jparse;
use lec_primitives::constants::Network;
use lec_wallet_core::frontier::SubtreeRootEntry;
use lec_wallet_core::sync::{
    compact_page_to_json, subtrees_to_json, CompactAction, CompactBlock, CompactPage, CompactTx,
};
use lec_wallet_core::WalletFinality;
use lec_wasm::*;

const MAINNET: u8 = 0x4C;
const SEED: &str = "1111111111111111111111111111111111111111111111111111111111111111";

#[test]
fn validate_address_uri_and_poisoning_json() {
    assert_eq!(lec_wasm_version(), "0.1.0");
    let derived = jparse(&derive_keys_json(SEED, 0, MAINNET, 0)).unwrap();
    assert_eq!(derived.get("ok").unwrap().as_bool(), Some(true));
    let zu = derived.get("zu").unwrap().as_str().unwrap().to_string();
    let tu = derived.get("tu").unwrap().as_str().unwrap().to_string();
    let zu_next = derived
        .get("zu_next")
        .unwrap()
        .as_str()
        .unwrap()
        .to_string();
    assert!(zu.starts_with("zu1"));
    assert!(tu.starts_with("tu1"));
    assert_ne!(zu, zu_next);
    assert_eq!(
        derived.get("path").unwrap().as_str(),
        Some("m/32'/19525'/0'/0'")
    );
    // No secret material in the derived JSON (addresses/path only).
    for secret_key in ["seed", "ask", "ivk", "ovk", "qsk", "viewing_handle_debug"] {
        assert!(
            derived.get(secret_key).is_none(),
            "unexpected secret key {secret_key}"
        );
    }

    // Address validation: shielded / transparent / wrong network / corrupted.
    let v = jparse(&validate_address_json(&zu, MAINNET)).unwrap();
    assert_eq!(v.get("ok").unwrap().as_bool(), Some(true));
    assert_eq!(v.get("kind").unwrap().as_str(), Some("shielded-zu"));
    assert_eq!(v.get("memo_allowed").unwrap().as_bool(), Some(true));
    let v = jparse(&validate_address_json(&tu, MAINNET)).unwrap();
    assert_eq!(v.get("ok").unwrap().as_bool(), Some(true));
    assert_eq!(v.get("kind").unwrap().as_str(), Some("transparent-tu"));
    assert_eq!(v.get("memo_allowed").unwrap().as_bool(), Some(false));
    let v = jparse(&validate_address_json(&zu, 0x54)).unwrap();
    assert_eq!(v.get("ok").unwrap().as_bool(), Some(false));
    assert_eq!(v.get("code").unwrap().as_str(), Some("E-0101"));
    let v = jparse(&validate_address_json("", MAINNET)).unwrap();
    assert_eq!(v.get("reason").unwrap().as_str(), Some("empty"));

    // Address poisoning red diff.
    let mut chars: Vec<char> = zu.chars().collect();
    let mid = chars.len() / 2;
    chars[mid] = if chars[mid] == 'q' { 'p' } else { 'q' };
    let lookalike: String = chars.into_iter().collect();
    let history = format!("[\"{zu}\"]");
    let v = jparse(&address_poisoning_json(&lookalike, &history)).unwrap();
    assert_eq!(v.get("poisoning").unwrap().as_bool(), Some(true));
    let diff = v.get("diff").unwrap().as_array().unwrap();
    assert!(diff
        .iter()
        .any(|d| d.get("differs").unwrap().as_bool() == Some(true)));
    let v = jparse(&address_poisoning_json(&zu, &history)).unwrap();
    assert_eq!(v.get("poisoning").unwrap().as_bool(), Some(false));

    // ZIP-321 build + parse.
    let built = jparse(&build_uri_json(&zu, MAINNET, 125_000_000, "6869", "hi")).unwrap();
    assert_eq!(built.get("ok").unwrap().as_bool(), Some(true));
    let uri = built.get("uri").unwrap().as_str().unwrap().to_string();
    assert!(uri.starts_with("lemonz:zu1"));
    let parsed = jparse(&parse_uri_json(&uri, MAINNET)).unwrap();
    assert_eq!(parsed.get("ok").unwrap().as_bool(), Some(true));
    assert_eq!(
        parsed.get("amount_lem").unwrap().as_u64(),
        Some(125_000_000)
    );
    assert_eq!(parsed.get("memo_hex").unwrap().as_str(), Some("6869"));
    assert_eq!(parsed.get("message").unwrap().as_str(), Some("hi"));
    // Memo on tu → E-0103 (rejected).
    let bad = jparse(&parse_uri_json(&format!("lemonz:{tu}?memo=aGk"), MAINNET)).unwrap();
    assert_eq!(bad.get("ok").unwrap().as_bool(), Some(false));
    assert_eq!(bad.get("code").unwrap().as_str(), Some("E-0103"));
}

#[test]
fn subtree_root_and_grafting_json_exports() {
    // Depth-4 subtree: 16 leaves.
    let leaves: Vec<[u8; 32]> = (0..16u64)
        .map(|i| {
            let mut b = [0u8; 32];
            b[..8].copy_from_slice(&i.to_le_bytes());
            b[8] = 0xAB;
            b
        })
        .collect();
    let leaves_json = format!(
        "[{}]",
        leaves
            .iter()
            .map(|l| format!("\"{}\"", hex::encode(l)))
            .collect::<Vec<_>>()
            .join(",")
    );
    let root_resp = jparse(&subtree_root_hex(&leaves_json, 4)).unwrap();
    assert_eq!(root_resp.get("ok").unwrap().as_bool(), Some(true));
    let root_hex = root_resp.get("root").unwrap().as_str().unwrap().to_string();

    // Graft with an empty frontier: subtree 0 is a VERIFY_EVERY boundary → requires
    // local leaves; missing leaves → E-0402 fail-closed.
    let entries = vec![SubtreeRootEntry {
        pool_id: 1,
        subtree_index: 0,
        root: hex::decode(&root_hex).unwrap().try_into().unwrap(),
        completing_height: 1,
        completing_hash: [1u8; 32],
        leaf_count: 16,
    }];
    let entries_json = subtrees_to_json(&entries);
    let fail = jparse(&graft_entries_json(&entries_json, "[]", "")).unwrap();
    assert_eq!(fail.get("ok").unwrap().as_bool(), Some(false));
    assert_eq!(fail.get("code").unwrap().as_str(), Some("E-0402"));
    // No local leaves exported for depth-16 frontier here; verify error path is enough.
}

#[test]
fn view_tag_scan_and_wallet_scan_balance_flow() {
    let network = Network::Mainnet;
    let branch = 1u32;
    // Derive Alice's account in wasm-land to get her zu address via WASM.
    let derived = jparse(&derive_keys_json(SEED, 0, MAINNET, 0)).unwrap();
    let zu = derived.get("zu").unwrap().as_str().unwrap().to_string();
    assert_eq!(
        jparse(&validate_address_json(&zu, MAINNET))
            .unwrap()
            .get("ok")
            .unwrap()
            .as_bool(),
        Some(true)
    );

    // Build a funding note to that address using the SDK crypto (same key derivation).
    let seed = [0x11u8; 32];
    let keys = lec_crypto::keys::derive_account_keys(&seed).unwrap();
    let addr = lec_primitives::address::UnifiedAddress::parse(&zu, network).unwrap();
    let ctx = NoteContext {
        network_id: network.network_id(),
        consensus_branch: branch,
    };
    let note = NotePlaintext::new_with_rseed(
        250_000_000,
        [0x42; 32],
        [0x05; 32],
        addr.orchard.d,
        addr.orchard.pk_d,
    )
    .unwrap();
    let cm = fp_to_repr(compute_cm(&note).unwrap());
    let enc = encrypt_note(&addr.pq, &note, &cm, &ctx, &keys.viewing.ovk).unwrap();

    // 1) One-shot view_tag_scan_json export.
    let scan = jparse(&view_tag_scan_json(
        SEED,
        0,
        MAINNET,
        branch,
        &hex::encode(enc.epk_x25519),
        enc.view_tag,
        &hex::encode(cm),
        &hex::encode(enc.enc_ciphertext),
        &hex::encode(enc.out_ciphertext),
    ))
    .unwrap();
    assert_eq!(scan.get("ok").unwrap().as_bool(), Some(true));
    assert_eq!(scan.get("result").unwrap().as_str(), Some("decrypted"));
    assert_eq!(scan.get("value_lem").unwrap().as_u64(), Some(250_000_000));
    // Wrong view tag → nomatch (no error).
    let scan_nomatch = jparse(&view_tag_scan_json(
        SEED,
        0,
        MAINNET,
        branch,
        &hex::encode(enc.epk_x25519),
        enc.view_tag ^ 1,
        &hex::encode(cm),
        &hex::encode(enc.enc_ciphertext),
        &hex::encode(enc.out_ciphertext),
    ))
    .unwrap();
    assert_eq!(
        scan_nomatch.get("result").unwrap().as_str(),
        Some("nomatch")
    );
    // Corrupted ciphertext with matching view tag → unknown E-0301 (never 0).
    let mut bad_ct = enc.enc_ciphertext;
    bad_ct[1500] ^= 0xff;
    let scan_bad = jparse(&view_tag_scan_json(
        SEED,
        0,
        MAINNET,
        branch,
        &hex::encode(enc.epk_x25519),
        enc.view_tag,
        &hex::encode(cm),
        &hex::encode(bad_ct),
        &hex::encode(enc.out_ciphertext),
    ))
    .unwrap();
    assert_eq!(scan_bad.get("result").unwrap().as_str(), Some("unknown"));
    assert_eq!(scan_bad.get("code").unwrap().as_str(), Some("E-0301"));

    // 2) Stateful LecWallet: compact block scan → balance JSON.
    let mut frontier = lec_wallet_core::GraftFrontier::new();
    frontier.append_leaf(cm).unwrap();
    let root = frontier.root();
    let page = CompactPage {
        snapshot: None,
        blocks: vec![CompactBlock {
            height: 1,
            hash: [0xAA; 32],
            prev_hash: [0; 32],
            timestamp: 500,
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
                actions: vec![CompactAction {
                    cmx: cm,
                    nullifier: [0; 32],
                    ephemeral_key: enc.epk_x25519,
                    view_tag: enc.view_tag,
                    enc_ciphertext: enc.enc_ciphertext.to_vec(),
                    out_ciphertext: Some(enc.out_ciphertext),
                    rk: None,
                    cv: None,
                }],
                nullifiers: vec![],
                transparent_inputs: 0,
                transparent_outputs: 0,
            }],
        }],
    };
    let page_json = compact_page_to_json(&page);
    // echo roundtrip export.
    let echoed = jparse(&echo_compact_page_json(&page_json)).unwrap();
    assert!(echoed.get("blocks").is_some());

    let mut wallet = LecWallet::new(SEED, 0, MAINNET, branch).unwrap();
    assert_eq!(wallet.account_path(), "m/32'/19525'/0'/0'");
    // Unprepared balance: every bucket unknown E-0404, never 0.
    let b0 = jparse(&wallet.balance_json(4, 700)).unwrap();
    assert_eq!(
        b0.get("spendable")
            .unwrap()
            .get("unknown")
            .unwrap()
            .as_str(),
        Some("E-0404")
    );
    let rep = jparse(&wallet.scan_compact_page(&page_json, 1)).unwrap();
    assert_eq!(rep.get("ok").unwrap().as_bool(), Some(true));
    assert_eq!(rep.get("notes_found").unwrap().as_u64(), Some(1));
    assert_eq!(rep.get("scan_complete").unwrap().as_bool(), Some(true));
    assert_eq!(rep.get("frontier_size").unwrap().as_u64(), Some(1));
    let fs = jparse(&wallet.frontier_status_json()).unwrap();
    assert_eq!(fs.get("size").unwrap().as_u64(), Some(1));
    assert_eq!(fs.get("verified").unwrap().as_u64(), Some(0));

    // Tip height 4 → note at height 1 is QC-finalized + finality lag satisfied +
    // anchor valid (≤1,440 blocks / ≤24 h) → Spendable 250,000,000.
    let b = jparse(&wallet.balance_json(4, 700)).unwrap();
    assert_eq!(b.get("ok").unwrap().as_bool(), Some(true));
    assert_eq!(
        b.get("spendable").unwrap().get("known").unwrap().as_u64(),
        Some(250_000_000)
    );
    assert_eq!(
        b.get("pending").unwrap().get("known").unwrap().as_u64(),
        Some(0)
    );
    // Anchor before sync is exposed and valid.
    let a = jparse(&wallet.anchor_before_sync_json(4, 700)).unwrap();
    assert_eq!(a.get("ok").unwrap().as_bool(), Some(true));
    assert_eq!(a.get("height").unwrap().as_u64(), Some(1));
    // Expired anchor (24h+) → E-0604.
    let a_exp = jparse(&wallet.anchor_before_sync_json(4, 500 + 86_401)).unwrap();
    assert_eq!(a_exp.get("code").unwrap().as_str(), Some("E-0604"));
    // Sync progress export: first 3 s blocks-only, <100 blocks hides ETA.
    let p = jparse(&sync_progress_json(10, 1000, 0, 500)).unwrap();
    assert_eq!(
        p.get("progress")
            .unwrap()
            .get("show_blocks_only")
            .unwrap()
            .as_bool(),
        Some(true)
    );
    let p2 = jparse(&sync_progress_json(950, 1000, 0, 30_000)).unwrap();
    assert!(p2
        .get("progress")
        .unwrap()
        .get("eta_seconds")
        .unwrap()
        .as_i128()
        .is_none());
    // Observed formatting helper: unknown → "—".
    let f = jparse(&format_observed_json(false, 0, "E-0301")).unwrap();
    assert_eq!(f.get("display").unwrap().as_str(), Some("—"));
}

#[test]
fn ohttp_exports_roundtrip_with_real_gateway() {
    let bundle = lec_net::ohttp::generate_key_bundle(5).unwrap();
    let config_hex = hex::encode(&bundle.encoded_list);
    let gateway = lec_net::ohttp::OhttpGateway::new(bundle).unwrap();
    let sealed_resp = jparse(&ohttp_seal_request_json(
        &config_hex,
        16_384,
        "POST",
        "gw.lemonz.example",
        "/v1/pool/lease",
        "application/json",
        &hex::encode(br#"{"requested_hps":1}"#),
    ))
    .unwrap();
    assert_eq!(sealed_resp.get("ok").unwrap().as_bool(), Some(true));
    let request_id = sealed_resp.get("request_id").unwrap().as_u64().unwrap() as u32;
    assert!(request_id >= 1);
    assert_eq!(
        sealed_resp.get("request_overhead").unwrap().as_u64(),
        Some(55)
    );
    let sealed = hex::decode(sealed_resp.get("request_hex").unwrap().as_str().unwrap()).unwrap();
    assert_eq!(sealed.len(), 16_384);
    let response = gateway
        .handle(&sealed, |req| {
            assert_eq!(req.path, "/v1/pool/lease");
            assert_eq!(req.body, br#"{"requested_hps":1}"#);
            lec_net::ohttp::OhttpHttpResponse::json(200, br#"{"lease_id":"ls_1"}"#.to_vec())
        })
        .unwrap();
    let opened =
        jparse(&ohttp_open_response_json(request_id, &hex::encode(&response))).unwrap();
    assert_eq!(opened.get("ok").unwrap().as_bool(), Some(true));
    assert_eq!(opened.get("status").unwrap().as_u64(), Some(200));
    let body = hex::decode(opened.get("body_hex").unwrap().as_str().unwrap()).unwrap();
    assert_eq!(body, br#"{"lease_id":"ls_1"}"#);
    // Second open for the same request id (already consumed) fails closed.
    let again = jparse(&ohttp_open_response_json(request_id, &hex::encode(&response))).unwrap();
    assert_eq!(again.get("ok").unwrap().as_bool(), Some(false));
    assert_eq!(again.get("code").unwrap().as_str(), Some("E-0202"));
    // Non-bucket bucket rejected.
    let bad = jparse(&ohttp_seal_request_json(
        &config_hex,
        1000,
        "GET",
        "a",
        "/x",
        "",
        "",
    ))
    .unwrap();
    assert_eq!(bad.get("code").unwrap().as_str(), Some("E-0201"));
}

/// `#537` bug 1: two (or more) in-flight OHTTP exchanges must not clobber each other's
/// HPKE response context; opening in reverse order must succeed for both.
#[test]
fn ohttp_concurrent_two_exchanges_both_open_ok() {
    let bundle = lec_net::ohttp::generate_key_bundle(6).unwrap();
    let config_hex = hex::encode(&bundle.encoded_list);
    let gateway = lec_net::ohttp::OhttpGateway::new(bundle).unwrap();

    let s1 = jparse(&ohttp_seal_request_json(
        &config_hex,
        16_384,
        "GET",
        "gw.lemonz.example",
        "/v1/tip",
        "",
        "",
    ))
    .unwrap();
    let s2 = jparse(&ohttp_seal_request_json(
        &config_hex,
        16_384,
        "POST",
        "gw.lemonz.example",
        "/v1/submit",
        "application/json",
        &hex::encode(br#"{"tx":"abc"}"#),
    ))
    .unwrap();
    assert_eq!(s1.get("ok").unwrap().as_bool(), Some(true));
    assert_eq!(s2.get("ok").unwrap().as_bool(), Some(true));
    let id1 = s1.get("request_id").unwrap().as_u64().unwrap() as u32;
    let id2 = s2.get("request_id").unwrap().as_u64().unwrap() as u32;
    assert_ne!(id1, id2);
    let req1 = hex::decode(s1.get("request_hex").unwrap().as_str().unwrap()).unwrap();
    let req2 = hex::decode(s2.get("request_hex").unwrap().as_str().unwrap()).unwrap();

    let resp1 = gateway
        .handle(&req1, |req| {
            assert_eq!(req.path, "/v1/tip");
            lec_net::ohttp::OhttpHttpResponse::json(200, br#"{"height":1}"#.to_vec())
        })
        .unwrap();
    let resp2 = gateway
        .handle(&req2, |req| {
            assert_eq!(req.path, "/v1/submit");
            lec_net::ohttp::OhttpHttpResponse::json(200, br#"{"accepted":true}"#.to_vec())
        })
        .unwrap();

    // Reverse-order open: previously the second seal overwrote the first context.
    let o2 = jparse(&ohttp_open_response_json(id2, &hex::encode(&resp2))).unwrap();
    let o1 = jparse(&ohttp_open_response_json(id1, &hex::encode(&resp1))).unwrap();
    assert_eq!(o2.get("ok").unwrap().as_bool(), Some(true));
    assert_eq!(o1.get("ok").unwrap().as_bool(), Some(true));
    assert_eq!(
        hex::decode(o1.get("body_hex").unwrap().as_str().unwrap()).unwrap(),
        br#"{"height":1}"#
    );
    assert_eq!(
        hex::decode(o2.get("body_hex").unwrap().as_str().unwrap()).unwrap(),
        br#"{"accepted":true}"#
    );
}

/// Pending map is bounded at `MAX_PENDING = 16` and fails closed (never overwrites).
#[test]
fn ohttp_pending_capacity_fails_closed_and_clears() {
    lec_wasm::ohttp_export::ohttp_clear_pending();
    let bundle = lec_net::ohttp::generate_key_bundle(7).unwrap();
    let config_hex = hex::encode(&bundle.encoded_list);
    let mut ids = Vec::new();
    for _ in 0..lec_wasm::ohttp_export::MAX_PENDING_EXCHANGES {
        let s = jparse(&ohttp_seal_request_json(
            &config_hex,
            16_384,
            "GET",
            "gw",
            "/v1/tip",
            "",
            "",
        ))
        .unwrap();
        assert_eq!(s.get("ok").unwrap().as_bool(), Some(true));
        ids.push(s.get("request_id").unwrap().as_u64().unwrap() as u32);
    }
    assert_eq!(
        lec_wasm::ohttp_export::pending_count(),
        lec_wasm::ohttp_export::MAX_PENDING_EXCHANGES
    );
    let over = jparse(&ohttp_seal_request_json(
        &config_hex,
        16_384,
        "GET",
        "gw",
        "/v1/tip",
        "",
        "",
    ))
    .unwrap();
    assert_eq!(over.get("ok").unwrap().as_bool(), Some(false));
    assert_eq!(over.get("code").unwrap().as_str(), Some("E-0202"));
    // The 16 original ids are still distinct and pending (none overwritten).
    let mut uniq = ids.clone();
    uniq.sort_unstable();
    uniq.dedup();
    assert_eq!(uniq.len(), ids.len());
    assert_eq!(
        lec_wasm::ohttp_export::pending_count(),
        lec_wasm::ohttp_export::MAX_PENDING_EXCHANGES
    );
    lec_wasm::ohttp_export::ohttp_clear_pending();
    assert_eq!(lec_wasm::ohttp_export::pending_count(), 0);
}

/// `#537` bug 5: X-Wing readiness (dynamic 1,143 B overhead) + key_id pinning.
#[test]
fn ohttp_xwing_bundle_and_key_id_pinning_roundtrip() {
    let bundle = lec_net::ohttp::generate_key_bundle_for_kem(9, lec_net::ohttp::OhttpKem::XWing)
        .unwrap();
    let config_hex = hex::encode(&bundle.encoded_list);
    let gateway = lec_net::ohttp::OhttpGateway::new(bundle).unwrap();

    // Pin mismatch fails closed before any crypto.
    let wrong_pin = jparse(&ohttp_seal_request_pinned_json(
        &config_hex,
        8,
        16_384,
        "GET",
        "gw",
        "/v1/tip",
        "",
        "",
    ))
    .unwrap();
    assert_eq!(wrong_pin.get("ok").unwrap().as_bool(), Some(false));
    assert_eq!(wrong_pin.get("code").unwrap().as_str(), Some("E-0510"));

    let sealed = jparse(&ohttp_seal_request_pinned_json(
        &config_hex,
        9,
        16_384,
        "POST",
        "gw.lemonz.example",
        "/v1/pool/lease",
        "application/json",
        &hex::encode(br#"{"xwing":true}"#),
    ))
    .unwrap();
    assert_eq!(sealed.get("ok").unwrap().as_bool(), Some(true));
    assert_eq!(
        sealed.get("request_overhead").unwrap().as_u64(),
        Some(1_143)
    );
    let id = sealed.get("request_id").unwrap().as_u64().unwrap() as u32;
    let req = hex::decode(sealed.get("request_hex").unwrap().as_str().unwrap()).unwrap();
    assert_eq!(req.len(), 16_384);
    let resp = gateway
        .handle(&req, |r| {
            assert_eq!(r.path, "/v1/pool/lease");
            assert_eq!(r.body, br#"{"xwing":true}"#);
            lec_net::ohttp::OhttpHttpResponse {
                status: 200,
                headers: vec![
                    ("content-type".into(), "application/json".into()),
                    ("cf-connecting-ip".into(), "1.2.3.4".into()),
                    ("true-client-ip".into(), "5.6.7.8".into()),
                    ("x-real-ip".into(), "9.9.9.9".into()),
                    ("set-cookie2".into(), "a=b".into()),
                    ("x-custom".into(), "kept".into()),
                ],
                body: br#"{"ok":1}"#.to_vec(),
            }
        })
        .unwrap();
    let opened = jparse(&ohttp_open_response_json(id, &hex::encode(&resp))).unwrap();
    assert_eq!(opened.get("ok").unwrap().as_bool(), Some(true));
    let headers = opened.get("headers").unwrap().as_array().unwrap();
    let names: Vec<String> = headers
        .iter()
        .map(|h| {
            h.as_array().unwrap()[0]
                .as_str()
                .unwrap()
                .to_string()
        })
        .collect();
    assert!(names.contains(&"x-custom".to_string()));
    for banned in [
        "cf-connecting-ip",
        "true-client-ip",
        "x-real-ip",
        "set-cookie2",
    ] {
        assert!(!names.contains(&banned.to_string()), "{banned} leaked");
    }
    assert_eq!(
        hex::decode(opened.get("body_hex").unwrap().as_str().unwrap()).unwrap(),
        br#"{"ok":1}"#
    );
}

#[test]
fn scrubbed_diagnostics_and_vault_info_exports() {
    let zu = jparse(&derive_keys_json(SEED, 0, MAINNET, 0))
        .unwrap()
        .get("zu")
        .unwrap()
        .as_str()
        .unwrap()
        .to_string();
    let env = r#"{"app_version":"0.1.0","os_version":"Android 16","device_model":"Pixel 10","locale":"fa-IR","free_disk_bytes":1000,"tor_enabled":true,"permissions":["notifications:denied"],"error_code":"E-0404"}"#;
    let msg = format!(
        "failed for {zu} txid {} seed: {}",
        "ab".repeat(32),
        "cd".repeat(32)
    );
    let out = jparse(&scrub_diagnostics_json(&msg, env)).unwrap();
    let report = out.get("report").unwrap().as_str().unwrap();
    assert!(!report.contains(&zu));
    assert!(!report.contains(&"ab".repeat(32)));
    assert!(!report.contains(&"cd".repeat(32)));
    assert!(report.contains("error_code: E-0404"));
    assert!(report.contains("tor_enabled: true"));
    assert!(report.contains("[REDACTED-ADDR]"));

    // Vault wrap info export (no secrets): create a vault via wallet-core, inspect.
    use lec_wallet_core::vault::VaultFile;
    let dek = [3u8; 32];
    let mut v = VaultFile::new(1).unwrap();
    v.add_password_wrap(&dek, "pw").unwrap();
    v.add_webauthn_prf_wrap(&dek, &[9u8; 32], b"cred").unwrap();
    let info = jparse(&vault_wrap_info_json(&hex::encode(v.to_bytes()))).unwrap();
    assert_eq!(info.get("ok").unwrap().as_bool(), Some(true));
    assert_eq!(info.get("wraps").unwrap().as_array().unwrap().len(), 2);
    assert_eq!(info.get("policy_ok").unwrap().as_bool(), Some(false));
    assert_eq!(info.get("has_recovery").unwrap().as_bool(), Some(false));

    // Recovery phrase generation + validation + LecVault session flow.
    let phrase = generate_recovery_phrase().unwrap();
    assert_eq!(phrase.split_whitespace().count(), 24);
    assert!(validate_recovery_phrase(&phrase));
    assert!(!validate_recovery_phrase("not a valid phrase"));

    let prf_hex = "99".repeat(32);
    let body_hex = hex::encode(b"{\"notes\":[]}");
    let mut vault = LecVault::create(
        1_767_000_000,
        "pw-123",
        &phrase,
        &prf_hex,
        "cred-1",
        &body_hex,
    )
    .unwrap();
    assert!(vault.is_unlocked());
    let vinfo = jparse(&vault.info_json()).unwrap();
    assert_eq!(vinfo.get("policy_ok").unwrap().as_bool(), Some(true));
    assert_eq!(vinfo.get("wraps").unwrap().as_array().unwrap().len(), 3);
    assert_eq!(
        vault.decrypt_body_hex().unwrap(),
        body_hex,
        "body roundtrip after create"
    );
    let vault_hex = vault.to_bytes_hex();
    vault.lock();
    assert!(!vault.is_unlocked());
    assert!(vault.decrypt_body_hex().is_err());

    // Open with password, recovery, and PRF from the persisted ciphertext.
    let mut v1 = LecVault::from_bytes_hex(&vault_hex).unwrap();
    assert!(v1.open_password("wrong").is_err());
    v1.open_password("pw-123").unwrap();
    assert_eq!(v1.decrypt_body_hex().unwrap(), body_hex);
    v1.lock();
    assert!(v1.open_recovery(&phrase).is_ok());
    assert_eq!(v1.decrypt_body_hex().unwrap(), body_hex);
    v1.lock();
    // PRF is credential-bound; wrong credential is rejected.
    assert!(v1.open_prf(&prf_hex, "other-cred").is_err());
    v1.open_prf(&prf_hex, "cred-1").unwrap();
    assert_eq!(v1.decrypt_body_hex().unwrap(), body_hex);
    // Add a wrap while unlocked and seal a new body.
    let new_body = hex::encode(b"{\"notes\":[1]}");
    v1.seal_body(&new_body).unwrap();
    assert_eq!(v1.decrypt_body_hex().unwrap(), new_body);
}

/// `#547`: aborted exchanges free their slot; a bad/mismatched response CONSUMES the
/// pending entry (replay-safe: an attacker cannot probe the same request_id repeatedly).
#[test]
fn ohttp_abort_frees_slot_and_bad_response_consumes_entry() {
    lec_wasm::ohttp_export::ohttp_clear_pending();
    let bundle = lec_net::ohttp::generate_key_bundle(8).unwrap();
    let config_hex = hex::encode(&bundle.encoded_list);

    let s = jparse(&ohttp_seal_request_json(
        &config_hex, 16_384, "GET", "gw", "/v1/tip", "", "",
    ))
    .unwrap();
    let id = s.get("request_id").unwrap().as_u64().unwrap() as u32;
    assert_eq!(lec_wasm::ohttp_export::pending_count(), 1);
    assert!(ohttp_abort_request(id));
    assert!(!ohttp_abort_request(id));
    assert_eq!(lec_wasm::ohttp_export::pending_count(), 0);

    // Corrupt (all-zero) bucket-sized response → decapsulation error AND entry consumed.
    let s2 = jparse(&ohttp_seal_request_json(
        &config_hex, 16_384, "GET", "gw", "/v1/tip", "", "",
    ))
    .unwrap();
    let id2 = s2.get("request_id").unwrap().as_u64().unwrap() as u32;
    let garbage = "00".repeat(16_384);
    let bad = jparse(&ohttp_open_response_json(id2, &garbage)).unwrap();
    assert_eq!(bad.get("ok").unwrap().as_bool(), Some(false));
    assert_eq!(lec_wasm::ohttp_export::pending_count(), 0);
    let replay = jparse(&ohttp_open_response_json(id2, &garbage)).unwrap();
    assert_eq!(replay.get("ok").unwrap().as_bool(), Some(false));
    assert_eq!(
        replay.get("message").unwrap().as_str(),
        Some("no pending OHTTP exchange for request_id")
    );

    // Response bucket mismatch also consumes the entry.
    let s3 = jparse(&ohttp_seal_request_json(
        &config_hex, 16_384, "GET", "gw", "/v1/tip", "", "",
    ))
    .unwrap();
    let id3 = s3.get("request_id").unwrap().as_u64().unwrap() as u32;
    let wrong_bucket = "00".repeat(32_768);
    let mismatch = jparse(&ohttp_open_response_json(id3, &wrong_bucket)).unwrap();
    assert_eq!(
        mismatch.get("message").unwrap().as_str(),
        Some("OHTTP response bucket != request bucket")
    );
    assert_eq!(lec_wasm::ohttp_export::pending_count(), 0);
}
