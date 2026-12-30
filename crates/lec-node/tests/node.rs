use lec_crypto::field::{fp_from_u64, fp_to_repr};
use lec_finality::{BootstrapPolicy, ChainHead, FinalityCheckpoint, ForkChoice, StickyRejection};
use lec_node::node::{committee_snapshot, evaluate_epoch_boundary};
use lec_node::{CircuitVerifier2, Node, NodeConfig, NodeError, RpcServer};
use lec_primitives::constants::{Network, B_VAL_LEM, EPOCH_BLOCKS};
use lec_primitives::fee::logical_actions;
use lec_state::stf::{Block as StateBlock, ChainState, StateTx};
use lec_storage::{FinalizedRecord, SnapshotPayload, Storage, StoredBlock};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::Duration;

static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

fn tmp_dir(name: &str) -> std::path::PathBuf {
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    let p = std::env::current_dir().unwrap().join(format!(
        ".test-node-{}-{}-{}",
        name,
        std::process::id(),
        n
    ));
    let _ = std::fs::remove_dir_all(&p);
    std::fs::create_dir_all(&p).unwrap();
    p
}

fn cfg(dir: &std::path::Path) -> NodeConfig {
    NodeConfig::new(Network::Devnet, dir).with_genesis_time(1_700_000_000)
}

#[test]
fn node_init_open_template_and_restart() {
    let dir = tmp_dir("init");
    let config = cfg(&dir);
    let mut node = Node::init(config.clone()).unwrap();
    assert_eq!(node.storage.tip_height(), Some(0));
    let tpl = node
        .get_block_template(Some("tud1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqq".into()))
        .unwrap();
    assert_eq!(tpl.height, 1);
    assert_eq!(tpl.epoch, 0);
    assert_eq!(tpl.target, [0xffu8; 32]);
    assert_eq!(tpl.nonce_offset, lec_pow::header::NONCE_OFFSET);
    assert_eq!(tpl.header_prefix.len(), lec_pow::header::HEADER_PREFIX_LEN);
    assert!(
        tpl.bft_to_lockbox,
        "epoch 0 is bootstrap -> BFT 20% to Lockbox"
    );
    assert_eq!(tpl.subsidy_lem, 500_000_000);
    assert!(tpl.txs.is_empty());
    assert_eq!(node.storage.tip_block().unwrap().chainwork, 1);
    let tip_hash = node.storage.tip_block().unwrap().hash;
    drop(node);

    let reopened = Node::open(config.clone()).unwrap();
    assert_eq!(reopened.storage.tip_height(), Some(0));
    assert_eq!(reopened.storage.tip_block().unwrap().hash, tip_hash);
    assert_eq!(reopened.state.tip_height, 0);
    assert!(reopened.finality.policy.is_bootstrap_epoch(0));
    // Re-init must fail.
    assert!(matches!(
        Node::init(config),
        Err(NodeError::AlreadyInitialized)
    ));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn tx_codec_roundtrip_and_rejects_trailing() {
    use lec_node::tx_codec::{decode_tx, decode_txs, encode_tx, encode_txs};
    use lec_state::anchor::AnchorRef;
    let tx = StateTx {
        txid: [0xab; 32],
        fee_lem: 800_000,
        expiry_height: 100,
        action_slots: 2,
        transparent_inputs: 1,
        transparent_outputs: 0,
        anchor: Some(AnchorRef {
            root: [0x11; 32],
            height: 5,
            block_time: 1_800_000_300,
        }),
        nullifiers: vec![[0x22; 32]],
        note_commitments: vec![[0x33; 32]],
        transparent_in: 900_000,
        transparent_out: 100_000,
        shielded_in: 0,
        shielded_out: 0,
        value_balance: -800_000,
        actions: Vec::new(),
    };
    let bytes = encode_tx(&tx);
    assert_eq!(decode_tx(&bytes).unwrap(), tx);
    let mut extra = bytes.clone();
    extra.push(0);
    assert!(decode_tx(&extra).is_err());
    let body = encode_txs(&[tx.clone(), tx.clone()]);
    assert_eq!(decode_txs(&body).unwrap(), vec![tx.clone(), tx]);
    let mut bad_body = body;
    bad_body.push(0);
    assert!(decode_txs(&bad_body).is_err());
}

#[test]
fn reorg_rollback_restores_trees_anchor_turnstile_and_frees_nullifier() {
    let dir = tmp_dir("reorg");
    let mut storage = Storage::open(dir.join("store")).unwrap();
    let mut state = ChainState::genesis(Network::Devnet, 1, 1_800_000_000);
    let commit = |s: &Storage, h: u64, state: &ChainState, txids: Vec<[u8; 32]>| {
        let hash = [0xC0 + h as u8; 32];
        let block = StoredBlock {
            height: h,
            hash,
            epoch: (h / EPOCH_BLOCKS) as u32,
            timestamp: 1_800_000_000 + h * 60,
            chainwork: 1 + h as u128,
            header_bytes: vec![0u8; 419],
            body_bytes: vec![],
            txids,
            subtree_roots: vec![],
            snapshot: None,
        };
        let snap = SnapshotPayload {
            height: h,
            hash,
            state_blob: state.snapshot_bytes(),
            finality_blob: b"FIN-PLACEHOLDER".to_vec(),
        };
        let _ = s;
        (block, snap, hash)
    };

    // Genesis block 0 snapshot.
    let (b0, s0, _h0) = commit(&storage, 0, &state, vec![]);
    storage.commit_block(b0, Some(s0)).unwrap();

    // Block 1: empty block under bootstrap policy (20% BFT to Lockbox).
    let sb1 = state
        .build_block_with_policy(1, 1_800_000_060, vec![], true)
        .unwrap();
    state.apply_block_with_policy(&sb1, true).unwrap();
    assert_eq!(state.turnstile.transparent_supply, 350_000_000);
    assert_eq!(state.turnstile.lockbox_supply, 150_000_000);
    let (b1, s1, h1) = commit(&storage, 1, &state, vec![]);
    storage.commit_block(b1, Some(s1)).unwrap();
    storage
        .set_finalized(FinalizedRecord {
            epoch: 0,
            height: 1,
            hash: h1,
            certificate_digest: [0x77; 32],
        })
        .unwrap();

    // Block 2: tx spending transparent fee and inserting a real nullifier + note commitment.
    let anchor = state.tip_anchor();
    let fee = state
        .fee_schedule
        .required_fee(logical_actions(2, 1, 0))
        .unwrap();
    assert_eq!(fee, 800_000);
    let nf = fp_to_repr(fp_from_u64(12345));
    let cm = fp_to_repr(fp_from_u64(67890));
    let txid2 = [0xB2; 32];
    let tx = StateTx {
        txid: txid2,
        fee_lem: fee,
        expiry_height: 0,
        action_slots: 2,
        transparent_inputs: 1,
        transparent_outputs: 0,
        anchor: Some(anchor),
        nullifiers: vec![nf],
        note_commitments: vec![cm],
        transparent_in: fee as u128,
        transparent_out: 0,
        shielded_in: 0,
        shielded_out: 0,
        value_balance: -(fee as i64),
        actions: Vec::new(),
    };
    let sb2: StateBlock = state
        .build_block_with_policy(2, 1_800_000_120, vec![tx.clone()], true)
        .unwrap();
    state.apply_block_with_policy(&sb2, true).unwrap();
    assert!(state.nullifier_imt.contains(&fp_from_u64(12345)));
    assert_eq!(state.note_tree.size(), 1);
    let snapshot_roundtrip = ChainState::from_snapshot_bytes(&state.snapshot_bytes()).unwrap();
    assert_eq!(snapshot_roundtrip, state);
    let root2 = state.note_tree.root();
    let null_root2 = state.nullifier_imt.root();
    let anchor2 = state.anchor_ring.latest().unwrap();
    let turnstile2 = state.turnstile.clone();
    let (b2, s2, _h2) = commit(&storage, 2, &state, vec![txid2]);
    storage.commit_block(b2, Some(s2)).unwrap();
    assert_eq!(storage.tx_height(&txid2), Some(2));

    // Reorg back to finalized height 1 (non-finalized block 2 rolled back atomically).
    let rb = storage.rollback_to(1).unwrap();
    assert_eq!(rb.removed_heights, vec![2]);
    assert_eq!(rb.freed_txids, 1);
    assert!(!storage.has_txid(&txid2), "rolled back txid must be freed");
    let snap1 = storage.load_snapshot(1).unwrap().unwrap();
    let restored = ChainState::from_snapshot_bytes(&snap1.state_blob).unwrap();
    assert_eq!(restored.tip_height, 1);
    assert_eq!(
        restored.note_tree.size(),
        0,
        "NCT restored to before rollback"
    );
    assert_eq!(restored.note_tree.root(), h0_root(&restored));
    assert!(!restored.nullifier_imt.contains(&fp_from_u64(12345)));
    assert_ne!(restored.nullifier_imt.root(), null_root2);
    assert_eq!(restored.anchor_ring.latest().unwrap().height, 1);
    assert_eq!(restored.turnstile.height, 1);
    assert_eq!(restored.turnstile.transparent_supply, 350_000_000);
    assert_eq!(restored.turnstile.lockbox_supply, 150_000_000);
    assert_eq!(restored.turnstile.total_supply, 500_000_000);
    assert!(restored.turnstile.invariant().is_ok());
    assert_ne!(restored.turnstile.turnstile_root, turnstile2.turnstile_root);
    assert_ne!(restored.anchor_ring.latest().unwrap().root, anchor2.root);
    assert_ne!(restored.note_tree.root(), root2);

    // The freed nullifier can be used again on an alternate block 2' with no ghost state.
    let mut restored_mut = restored.clone();
    let anchor_alt = restored_mut.tip_anchor();
    let tx_alt = StateTx {
        txid: [0xB3; 32],
        anchor: Some(anchor_alt),
        ..tx
    };
    let sb2_alt = restored_mut
        .build_block_with_policy(2, 1_800_000_121, vec![tx_alt.clone()], true)
        .unwrap();
    restored_mut
        .apply_block_with_policy(&sb2_alt, true)
        .unwrap();
    assert!(restored_mut.nullifier_imt.contains(&fp_from_u64(12345)));
    assert_eq!(restored_mut.note_tree.size(), 1);

    // Persist alternate block 2' and index its txid; finalize at 2, then reject reorg to 1.
    let (b2_alt, s2_alt, h2_alt) = commit(&storage, 2, &restored_mut, vec![[0xB3; 32]]);
    storage.commit_block(b2_alt, Some(s2_alt)).unwrap();
    storage
        .set_finalized(FinalizedRecord {
            epoch: 0,
            height: 2,
            hash: h2_alt,
            certificate_digest: [0x88; 32],
        })
        .unwrap();
    assert!(matches!(
        storage.rollback_to(1),
        Err(lec_storage::StorageError::FinalizedReorg {
            finalized_height: 2,
            target_height: 1
        })
    ));
    let _ = std::fs::remove_dir_all(&dir);
}

fn h0_root(restored: &ChainState) -> [u8; 32] {
    // Genesis note root is the empty depth-32 NCT root, available from history[0].
    restored.history[&0].note_root
}

fn http_post(bind: SocketAddr, body: &str, auth: Option<&str>) -> (u16, String) {
    let mut stream = TcpStream::connect(bind).unwrap();
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let auth_line = match auth {
        Some(t) => format!("Authorization: Bearer {t}\r\n"),
        None => String::new(),
    };
    let req = format!(
        "POST / HTTP/1.1\r\nHost: {bind}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n{auth_line}Connection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(req.as_bytes()).unwrap();
    let mut buf = Vec::new();
    stream.read_to_end(&mut buf).unwrap();
    let text = String::from_utf8_lossy(&buf).to_string();
    let split = text.find("\r\n\r\n").unwrap();
    let status = text[..split]
        .lines()
        .next()
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse::<u16>()
        .unwrap();
    (status, text[split + 4..].to_string())
}

#[test]
fn rpc_auth_cookie_0600_loopback_and_cleanup() {
    let dir = tmp_dir("rpc");
    let config = cfg(&dir);
    let cookie_path = config.cookie_path();
    let node = Arc::new(Mutex::new(Node::init(config).unwrap()));
    // Non-loopback bind must be rejected.
    assert!(matches!(
        RpcServer::start(
            SocketAddr::from(([0, 0, 0, 0], 0)),
            cookie_path.clone(),
            node.clone()
        ),
        Err(NodeError::RpcBindNotLoopback)
    ));
    let server = RpcServer::start(
        SocketAddr::from(([127, 0, 0, 1], 0)),
        cookie_path.clone(),
        node.clone(),
    )
    .unwrap();
    assert!(server.bind.ip().is_loopback());
    assert!(cookie_path.exists());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&cookie_path)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "cookie file must be mode 0600");
    }
    let token = std::fs::read_to_string(&cookie_path)
        .unwrap()
        .trim()
        .to_string();
    assert_eq!(token.len(), 64);
    let body = r#"{"jsonrpc":"2.0","id":1,"method":"getinfo","params":[]}"#;
    let (st, _) = http_post(server.bind, body, None);
    assert_eq!(st, 401);
    let (st, _) = http_post(server.bind, body, Some("wrong"));
    assert_eq!(st, 401);
    let (st, resp) = http_post(server.bind, body, Some(&token));
    assert_eq!(st, 200);
    let v = lec_json::parse(&resp).unwrap();
    let result = v.get("result").unwrap();
    assert_eq!(result.get("height").unwrap().as_u64(), Some(0));
    assert_eq!(result.get("bootstrap").unwrap().as_bool(), Some(true));
    assert_eq!(
        result.get("bootstrap_end_epoch").unwrap().as_u64(),
        Some(720)
    );

    // getblocktemplate via RPC
    let tpl_req = r#"{"jsonrpc":"2.0","id":2,"method":"getblocktemplate","params":{"coinbase_address":"tud1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq"}}"#;
    let (st, resp) = http_post(server.bind, tpl_req, Some(&token));
    assert_eq!(st, 200);
    let v = lec_json::parse(&resp).unwrap();
    let tpl = v.get("result").unwrap();
    assert_eq!(tpl.get("height").unwrap().as_u64(), Some(1));
    assert_eq!(
        tpl.get("target").unwrap().as_str().unwrap(),
        "ff".repeat(32)
    );
    assert_eq!(
        tpl.get("header_prefix").unwrap().as_str().unwrap().len(),
        419 * 2
    );

    // getturnstile / getfinality / getblock
    for (id, method) in [(3, "getturnstile"), (4, "getfinality"), (5, "getblock")] {
        let params = if method == "getblock" { "[0]" } else { "[]" };
        let req = format!(r#"{{"jsonrpc":"2.0","id":{id},"method":"{method}","params":{params}}}"#);
        let (st, resp) = http_post(server.bind, &req, Some(&token));
        assert_eq!(st, 200, "{method}");
        let v = lec_json::parse(&resp).unwrap();
        assert!(v.get("result").is_some(), "{method}: {resp}");
    }

    // Unknown method is a JSON-RPC error with lec_code, not a secret.
    let req = r#"{"jsonrpc":"2.0","id":9,"method":"nope","params":[]}"#;
    let (st, resp) = http_post(server.bind, req, Some(&token));
    assert_eq!(st, 200);
    assert!(resp.contains("E-0903"));
    assert!(!resp.contains(&token));

    drop(server);
    assert!(!cookie_path.exists(), "cookie removed on clean shutdown");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn node_sticky_fork_choice_and_bootstrap_handoff_policy() {
    let dir = tmp_dir("fork");
    let node = Node::init(cfg(&dir)).unwrap();
    // Inject a finalized checkpoint and test a heavier conflicting candidate.
    let mut node = node;
    node.finality.finalized = Some(FinalityCheckpoint {
        epoch: 1,
        height: 60,
        hash: [0xaa; 32],
        parent_finalized_hash: node.finality.genesis_hash,
        validator_set_root: [0x22; 32],
        certificate_digest: [0x33; 32],
    });
    let heavy_conflict = ChainHead {
        hash: [0x01; 32],
        height: 100,
        chainwork: u128::MAX,
        extends_finalized: false,
    };
    assert!(matches!(
        node.fork_choice_for(&heavy_conflict),
        ForkChoice::RejectCandidate(StickyRejection::ConflictsWithFinality)
    ));

    // Bootstrap auto-sunset at epoch 720: <4 bonded extends, >=4 hands off.
    let policy = BootstrapPolicy::new(node.finality.policy.genesis_keys.clone()).unwrap();
    let mut book3 = lec_finality::FinalityBook::new(0x44, [0x11; 32], policy.clone());
    let mut state3 = ChainState::genesis(Network::Devnet, 1, 1_800_000_000);
    for i in 0u8..3 {
        state3
            .register_validator([0x50 + i; 32], B_VAL_LEM)
            .unwrap();
    }
    evaluate_epoch_boundary(&state3, 720, &mut book3);
    assert_eq!(book3.policy.bootstrap_end_epoch, 840);
    assert!(!book3.policy.handed_off);

    let mut book4 = lec_finality::FinalityBook::new(0x44, [0x11; 32], policy);
    let mut state4 = ChainState::genesis(Network::Devnet, 1, 1_800_000_000);
    for i in 0u8..4 {
        state4
            .register_validator([0x60 + i; 32], B_VAL_LEM)
            .unwrap();
    }
    evaluate_epoch_boundary(&state4, 720, &mut book4);
    assert!(book4.policy.handed_off);
    for k in &book4.policy.genesis_keys {
        assert!(!book4.policy.bootstrap_vote_authorized(k, 720));
    }
    // After handoff, a genesis bootstrap key is permanently rejected as a committee member
    // even if it tries to register with a normal bond.
    let mut state_post = ChainState::genesis(Network::Devnet, 1, 1_800_000_000);
    let boot_key = book4.policy.genesis_keys[0];
    state_post.register_validator(boot_key, B_VAL_LEM).unwrap();
    for i in 0u8..4 {
        state_post
            .register_validator([0x70 + i; 32], B_VAL_LEM)
            .unwrap();
    }
    let snap = committee_snapshot(720, &state_post, &book4).unwrap();
    assert_eq!(snap.len(), 4);
    assert!(!snap.members.iter().any(|m| m.pubkey == boot_key));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn circuit_verifier_wiring_uses_real_halo2_vk() {
    let v = CircuitVerifier2::load().unwrap();
    assert_eq!(v.vk_id.circuit_name, "action_bundle_2_v1");
    assert_eq!(v.vk_id.k, 14); // CKT-1 k bump
    assert_eq!(v.instance_len(), 7 + 2 * 8);
    // Invalid proof bytes must fail closed.
    let instances = vec![halo2_proofs::pasta::Fp::from(0u64); 7 + 2 * 8];
    assert!(v.verify(&instances, &[0u8; 8]).is_err());
}
