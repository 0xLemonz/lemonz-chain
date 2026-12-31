use lec_finality::{assemble_certificate, FinalityVote, VotePhase};
use lec_indexer::{parity_check, BlockSource, FetchBackend, Indexer, IndexerServer, StateBackend};
use lec_json::{parse, JsonValue};
use lec_net::ohttp::generate_key_bundle;
use lec_net::p2p::P2PConfig;
use lec_net::transport::{FailClosedTransport, TransportConfig, TransportMode, TransportRequest};
use lec_net::wire::WireMessage;
use lec_node::config::devnet_bootstrap_signers;
use lec_node::mempool::{max_ciphertext_len, EncryptedEnvelope};
use lec_node::node::committee_snapshot;
use lec_node::p2p::NodeNetwork;
use lec_node::{Node, NodeConfig, RpcServer};
use lec_pow::header::BlockHeader;
use lec_primitives::constants::Network;
use lec_primitives::fee::logical_actions;
use lec_state::stf::{StateAction, StateTx};
use lec_storage::Storage;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(9000);

fn tmp_dir(name: &str) -> PathBuf {
    let n = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let p = std::env::current_dir().unwrap().join(format!(
        ".test-multinode-{}-{}-{}",
        name,
        std::process::id(),
        n
    ));
    let _ = std::fs::remove_dir_all(&p);
    std::fs::create_dir_all(&p).unwrap();
    p
}

fn mine_next(node: &mut Node, interval: Option<u64>) -> (BlockHeader, Vec<StateTx>) {
    let tpl = node.get_block_template(None).expect("template");
    let mut prefix = tpl.header_prefix.clone();
    if let Some(delta) = interval {
        // Keep LWMA-1 interval at 60 s so the devnet target stays at max (any solution
        // passes) and the timestamp stays within the +90 s future drift while solving.
        let parent_time = node.tip_header().unwrap().timestamp;
        let ts = parent_time + delta;
        prefix[345..353].copy_from_slice(&ts.to_le_bytes());
    }
    // One Equihash(144,5) probe finds a solution with probability ≈ 87% (~2 expected per
    // nonce), so 8 nonces had a small but non-zero chance of running out on CI. 1024
    // probes make exhaustion astronomically unlikely without relaxing any PoW check.
    for nonce in 0u64..1024 {
        prefix[tpl.nonce_offset..tpl.nonce_offset + 8].copy_from_slice(&nonce.to_le_bytes());
        let sol = match lec_pow::solve_with_threads(&prefix, 4).expect("solver") {
            Some(s) => s,
            None => continue,
        };
        let mut hb = prefix.clone();
        hb.extend_from_slice(&sol);
        let header = BlockHeader::from_bytes(&hb).expect("header");
        if header.validate_pow(&header.target).is_err() {
            continue;
        }
        let res = node
            .submit_block(&header, tpl.txs.clone())
            .expect("submit mined block");
        assert!(res.accepted);
        return (header, tpl.txs);
    }
    panic!("no PoW solution in 1024 nonces");
}

fn cp_u64(dst: &mut [u8; 32], v: u64) {
    dst[..8].copy_from_slice(&v.to_le_bytes());
}

fn simple_tx(byte: u8) -> StateTx {
    StateTx::simple([byte; 32], 320_000)
}

fn http_get(addr: SocketAddr, path: &str, extra: &str) -> (u16, String, String) {
    let mut s = TcpStream::connect(addr).unwrap();
    let _ = s.set_read_timeout(Some(Duration::from_secs(10)));
    let req = format!("GET {path} HTTP/1.1\r\nHost: {addr}\r\n{extra}Connection: close\r\n\r\n");
    s.write_all(req.as_bytes()).unwrap();
    let mut raw = Vec::new();
    s.read_to_end(&mut raw).unwrap();
    let split = raw.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    let head = String::from_utf8_lossy(&raw[..split]).to_string();
    let status = head
        .lines()
        .next()
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse::<u16>()
        .unwrap();
    (
        status,
        head,
        String::from_utf8_lossy(&raw[split + 4..]).to_string(),
    )
}

#[test]
fn real_multinode_p2p_finality_and_indexer_fetch_state_parity() {
    // Heavy test: two Equihash solutions (~18 s each) on 4 vCPUs.
    let dir_a = tmp_dir("a");
    let dir_b = tmp_dir("b");
    let scratch = dir_a.join("solver-scratch");
    std::fs::create_dir_all(&scratch).unwrap();
    std::env::set_var("LEC_SOLVER_SCRATCH_DIR", &scratch);

    let genesis_time = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let cfg_a = NodeConfig::new(Network::Devnet, &dir_a).with_genesis_time(genesis_time);
    let cfg_b = NodeConfig::new(Network::Devnet, &dir_b).with_genesis_time(genesis_time);
    let node_a = Arc::new(Mutex::new(Node::init(cfg_a).unwrap()));
    let node_b = Arc::new(Mutex::new(Node::init(cfg_b).unwrap()));

    // ---- Mine block 1 (empty, bootstrap subsidy) on A ----
    let (b1_header, _) = {
        let mut a = node_a.lock().unwrap();
        mine_next(&mut a, None)
    };
    let b1_hash = b1_header.hash();

    // ---- Build block 2 tx with shielded action metadata + nullifier ----
    let txid = [0xB2u8; 32];
    let tx = {
        let a = node_a.lock().unwrap();
        let anchor = a.state.tip_anchor();
        let fee = a
            .state
            .fee_schedule
            .required_fee(logical_actions(2, 0, 0))
            .unwrap();
        assert_eq!(fee, 320_000);
        let mut cm1 = [0u8; 32];
        cp_u64(&mut cm1, 111_111);
        let mut cm2 = [0u8; 32];
        cp_u64(&mut cm2, 222_222);
        let mut nf1 = [0u8; 32];
        cp_u64(&mut nf1, 333_333);
        StateTx {
            txid,
            fee_lem: fee,
            expiry_height: 0,
            action_slots: 2,
            transparent_inputs: 0,
            transparent_outputs: 0,
            anchor: Some(anchor),
            nullifiers: vec![nf1],
            note_commitments: vec![cm1, cm2],
            transparent_in: 1_000_000 + fee as u128,
            transparent_out: 0,
            shielded_in: 0,
            shielded_out: 1_000_000,
            value_balance: -(1_000_000i64 + fee as i64),
            actions: vec![
                StateAction {
                    cmx: cm1,
                    nullifier: nf1,
                    ephemeral_key: [0xEE; 32],
                    view_tag: 7,
                    enc_ciphertext_prefix: vec![1, 2, 3, 4, 5],
                },
                StateAction {
                    cmx: cm2,
                    nullifier: [0u8; 32],
                    ephemeral_key: [0xEF; 32],
                    view_tag: 9,
                    enc_ciphertext_prefix: vec![6, 7, 8],
                },
            ],
        }
    };
    // ---- Mine block 2 with tx on A ----
    let (b2_header, b2_txs) = {
        let mut a = node_a.lock().unwrap();
        a.send_raw_transaction(tx.clone()).unwrap();
        mine_next(&mut a, Some(60))
    };
    assert_eq!(b2_txs.len(), 1);
    assert_eq!(b2_txs[0].txid, txid);
    let b2_hash = b2_header.hash();
    assert_eq!(node_a.lock().unwrap().storage.tip_height(), Some(2));

    // ---- Real multi-node libp2p (2 nodes, localhost TCP+Noise) ----
    let net_a = NodeNetwork::start(node_a.clone(), P2PConfig::default()).unwrap();
    let net_b = NodeNetwork::start(node_b.clone(), P2PConfig::default()).unwrap();
    let a_peer = net_a.local_peer_id();
    let b_peer = net_b.local_peer_id();
    net_b.dial(a_peer, net_a.listen_addr().clone()).unwrap();

    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    loop {
        if net_b.p2p.connected_peers().unwrap().contains(&a_peer) {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "P2P connection timed out"
        );
        std::thread::sleep(Duration::from_millis(20));
    }

    // Push block 1 via BLOCK_ANNOUNCE -> GET_BLOCK -> BLOCK_DATA on /lec/block/v1.
    assert!(net_a
        .announce_block(b_peer, 1, b1_hash, b1_header.prev_hash)
        .unwrap());
    assert_eq!(node_b.lock().unwrap().storage.tip_height(), Some(1));
    // Pull block 2 over /lec/block/v1 and submit on B.
    let submitted = net_b.request_and_submit_block(a_peer, 2).unwrap();
    assert_eq!(submitted.hash, b2_hash);
    assert_eq!(node_b.lock().unwrap().storage.tip_height(), Some(2));
    assert_eq!(
        node_a.lock().unwrap().storage.tip_block().unwrap().hash,
        node_b.lock().unwrap().storage.tip_block().unwrap().hash
    );

    // ---- Public tx over /lec/tx/v1 ----
    let pub_tx = simple_tx(0x99);
    net_a.push_public_tx(b_peer, &pub_tx).unwrap();
    assert!(node_b
        .lock()
        .unwrap()
        .mempool
        .iter()
        .any(|t| t.txid == pub_tx.txid));
    let bad = WireMessage::new(lec_net::wire::kinds::TX_PUSH, vec![0u8; 10])
        .with_bucket(8_192)
        .to_frame(lec_net::Channel::Tx, None)
        .unwrap_err();
    assert_eq!(bad.code(), "E-0201");

    // ---- Dandelion Stempool: private tx stays out of mempool/RPC/template ----
    let now = genesis_time + 1000;
    let priv_tx = simple_tx(0xAA);
    let priv_key = node_b
        .lock()
        .unwrap()
        .submit_private_transaction(priv_tx.clone(), now)
        .unwrap();
    {
        let b = node_b.lock().unwrap();
        assert!(b.stempool.contains(&priv_key));
        assert!(!b.mempool.iter().any(|t| t.txid == priv_tx.txid));
    }
    // Send a stem tx over /lec/dandelion/v1 from A to B; B keeps it private only.
    let stem_tx = simple_tx(0xAB);
    net_a
        .send_stem_tx(b_peer, &stem_tx, 1, 0, now + 40)
        .unwrap();
    {
        let b = node_b.lock().unwrap();
        assert!(b.stempool.contains_txid(&stem_tx.txid));
        assert!(!b.mempool.iter().any(|t| t.txid == stem_tx.txid));
    }

    // ---- Non-finalized reorg rollback preserves stempool; then re-sync block 2 ----
    {
        let mut b = node_b.lock().unwrap();
        let rb = b.rollback_to(1).unwrap();
        assert_eq!(rb.removed_heights, vec![2]);
        assert!(
            b.stempool.contains(&priv_key),
            "stempool survives non-finalized reorg"
        );
        assert!(b.stempool.contains_txid(&stem_tx.txid));
    }
    let submitted = net_b.request_and_submit_block(a_peer, 2).unwrap();
    assert_eq!(submitted.hash, b2_hash);
    assert_eq!(node_b.lock().unwrap().storage.tip_height(), Some(2));

    // ---- Encrypted mempool envelope over /lec/encmempool/v1 (32,768 B bucket) ----
    let env32 = EncryptedEnvelope::new(
        0,
        [0x44; 32],
        32_768,
        vec![0x77u8; max_ciphertext_len(32_768)],
        1_000_000,
        5,
        [0x88; 32],
    )
    .unwrap();
    let commitment = net_a.submit_encrypted(b_peer, &env32).unwrap();
    assert!(node_b
        .lock()
        .unwrap()
        .encrypted_mempool
        .contains(&commitment));
    assert!(!net_a
        .send_enc_share(b_peer, commitment, 0, [1; 32])
        .unwrap());

    // ---- Finality QC over /lec/finality/v1 ----
    let cert = {
        let a = node_a.lock().unwrap();
        let snapshot = committee_snapshot(1, &a.state, &a.finality).unwrap();
        let policy = a.finality.policy.clone();
        let signers = devnet_bootstrap_signers();
        let mut votes = Vec::new();
        for signer in signers.iter().take(5) {
            let idx = snapshot
                .members
                .iter()
                .find(|m| m.pubkey == signer.pubkey)
                .unwrap()
                .index;
            let mut v = FinalityVote::new(
                Network::Devnet.network_id(),
                1,
                0,
                [0xAB; 32],
                a.finality.genesis_hash,
                snapshot.validator_set_root,
                idx,
                VotePhase::Precommit,
            );
            v.sign_with(signer).unwrap();
            votes.push(v);
        }
        assemble_certificate(&votes, &snapshot, &policy)
            .unwrap()
            .expect("quorum certificate")
    };
    assert!(net_a.send_finality_cert(b_peer, &cert).unwrap());
    {
        let b = node_b.lock().unwrap();
        let fin = b
            .finality
            .finalized
            .as_ref()
            .expect("finalized checkpoint on B");
        assert_eq!(fin.epoch, 1);
        assert_eq!(fin.height, 60);
        assert_eq!(fin.hash, [0xAB; 32]);
        assert_eq!(b.storage.finalized_height(), 60);
    }

    // ---- Indexer: FetchBackend (RPC) vs StateBackend parity on B ----
    let rpc = RpcServer::start(
        SocketAddr::from(([127, 0, 0, 1], 0)),
        dir_b.join("rpc.cookie"),
        node_b.clone(),
    )
    .unwrap();
    let fetch = FetchBackend::new(format!("http://{}", rpc.bind), rpc.token().to_string());
    let state = StateBackend::open(&dir_b).unwrap();
    let tip = fetch.tip_height().unwrap();
    assert_eq!(tip, 2);
    let parity = parity_check(&fetch, &state, 0, tip).unwrap();
    assert_eq!(parity.heights_compared, 3);
    assert_eq!(parity.state_rpc_calls, 0);
    assert!(parity.fetch_rpc_calls >= 3);

    // ---- Indexer sync: A (no QC) -> POW_UNFINALIZED; B (QC) -> FINALIZED_QC ----
    let mut idx_a = Indexer::new();
    let rep_a = idx_a
        .sync_from(&StateBackend::open(&dir_a).unwrap())
        .unwrap();
    assert_eq!(rep_a.tip_height, 2);
    assert_eq!(rep_a.blocks_ingested, 3);
    assert_eq!(rep_a.nullifiers_indexed, 1);
    assert_eq!(
        idx_a.store.tip().unwrap().finality_state.as_str(),
        "POW_UNFINALIZED"
    );

    let mut idx_b = Indexer::new();
    let rep_b = idx_b.sync_from(&state).unwrap();
    assert_eq!(rep_b.tip_height, 2);
    assert_eq!(rep_b.blocks_ingested, 3);
    assert_eq!(rep_b.nullifiers_indexed, 1);
    assert_eq!(
        idx_b.store.tip().unwrap().finality_state.as_str(),
        "FINALIZED_QC"
    );
    let block2 = idx_b.store.block(2).unwrap().clone();
    assert_eq!(
        block2.finality_state,
        lec_indexer::FinalityState::FinalizedQc
    );
    assert_eq!(block2.compact.txs.len(), 1);
    let ctx = &block2.compact.txs[0];
    assert_eq!(ctx.txid, txid);
    assert_eq!(ctx.actions.len(), 2);
    assert_eq!(ctx.actions[0].cmx, tx.actions[0].cmx);
    assert_eq!(ctx.actions[0].nullifier, tx.actions[0].nullifier);
    assert_eq!(ctx.actions[0].ephemeral_key, [0xEE; 32]);
    assert_eq!(ctx.actions[0].view_tag, 7);
    assert_eq!(ctx.actions[0].enc_ciphertext_prefix, vec![1, 2, 3, 4, 5]);
    assert_eq!(ctx.actions[1].view_tag, 9);
    let nfs = idx_b.store.nullifiers(0, 10).unwrap();
    assert_eq!(nfs.len(), 1);
    assert_eq!(nfs[0].nullifier, tx.nullifiers[0]);
    assert_eq!(nfs[0].height, 2);
    let fs = idx_b.store.fee_schedule().unwrap();
    assert_eq!(fs.marginal_fee_lem(), 160_000);
    // After ingest: indexed queries need zero node RPC calls.
    let calls_before = fetch.rpc_calls();
    let _ = idx_b.store.subtree_roots(1, 0, 256).unwrap();
    assert_eq!(fetch.rpc_calls(), calls_before);
    // Strict stempool/mempool exclusion.
    assert!(idx_b.store.mempool_entries().is_empty());
    assert!(idx_b.store.tx(&priv_tx.txid).is_err());
    assert!(idx_b.store.tx(&pub_tx.txid).is_err());

    // ---- Indexer HTTP + OHTTP gateway ----
    let bundle = generate_key_bundle(3).unwrap();
    let pinned = bundle.encoded_list.clone();
    let store_arc = Arc::new(Mutex::new(idx_b.store.clone()));
    let mut server =
        IndexerServer::start(SocketAddr::from(([127, 0, 0, 1], 0)), store_arc, bundle).unwrap();

    let txid_hex = hex::encode(txid);
    let (st, head, body) = http_get(
        server.bind,
        &format!("/v1/tx/{txid_hex}"),
        "X-Forwarded-For: 203.0.113.9\r\n",
    );
    assert_eq!(st, 200, "{body}");
    assert!(!head.to_ascii_lowercase().contains("set-cookie"));
    assert!(!head.contains("203.0.113.9"));
    assert!(head
        .to_ascii_lowercase()
        .contains("cache-control: no-store"));
    let v = parse(&body).unwrap();
    assert_eq!(
        v.get("finality_state").unwrap().as_str(),
        Some("FINALIZED_QC")
    );
    assert_eq!(v.get("block_height").unwrap().as_u64(), Some(2));

    let (st, _, body) = http_get(server.bind, "/v1/compact?start=2&count=1", "");
    assert_eq!(st, 200, "{body}");
    let v = parse(&body).unwrap();
    let blk = &v.get("blocks").unwrap().as_array().unwrap()[0];
    assert_eq!(
        blk.get("finality_state").unwrap().as_str(),
        Some("FINALIZED_QC")
    );
    let act = &blk.get("txs").unwrap().as_array().unwrap()[0]
        .get("actions")
        .unwrap()
        .as_array()
        .unwrap()[0];
    assert_eq!(act.get("view_tag").unwrap().as_u64(), Some(7));
    let (st, _, body) = http_get(server.bind, "/v1/mempool", "");
    assert_eq!(st, 200);
    assert!(!body.contains(&hex::encode(priv_tx.txid)));
    assert!(!body.contains(&hex::encode(stem_tx.txid)));
    let (st, _, body) = http_get(server.bind, "/v1/nullifiers?start=0&count=10", "");
    assert_eq!(st, 200);
    assert!(body.contains(&hex::encode(tx.nullifiers[0])));
    let (st, _, body) = http_get(server.bind, "/v1/fee-schedule", "");
    assert_eq!(st, 200);
    assert!(body.contains("marginal_fee_lem"));
    let (st, _, body) = http_get(server.bind, "/v1/subtrees?pool=1&start=0&count=10", "");
    assert_eq!(st, 200);
    assert!(body.contains("entries"));

    // ohttp-config endpoint serves pinned HPKE config bytes.
    let mut s = TcpStream::connect(server.bind).unwrap();
    s.write_all(b"GET /ohttp-config HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .unwrap();
    let mut raw = Vec::new();
    s.read_to_end(&mut raw).unwrap();
    let split = raw.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    assert_eq!(&raw[split + 4..], pinned.as_slice());

    // OHTTP gateway client (fail-closed transport) end-to-end.
    let transport = FailClosedTransport::new(TransportConfig {
        mode: TransportMode::Ohttp,
        relay_url: Some(format!("http://{}/ohttp", server.bind)),
        pinned_ohttp_config: Some(pinned.clone()),
        ..Default::default()
    });
    let resp = transport
        .request(&TransportRequest::get("/v1/tip", 16_384))
        .unwrap();
    assert_eq!(resp.status, 200);
    assert_eq!(transport.clearnet_attempts(), 0);
    let tip_json: JsonValue = parse(&String::from_utf8(resp.body).unwrap()).unwrap();
    assert_eq!(
        tip_json.get("finality_state").unwrap().as_str(),
        Some("FINALIZED_QC")
    );
    assert!(resp
        .headers
        .iter()
        .any(|(k, v)| k == "cache-control" && v == "no-store"));
    assert!(!resp.headers.iter().any(|(k, _)| k == "set-cookie"));

    let resp = transport
        .request(&TransportRequest::get(
            "/v1/compact?start=2&count=1",
            16_384,
        ))
        .unwrap();
    assert_eq!(resp.status, 200);
    let compact_json: JsonValue = parse(&String::from_utf8(resp.body).unwrap()).unwrap();
    let blk = &compact_json.get("blocks").unwrap().as_array().unwrap()[0];
    assert_eq!(
        blk.get("finality_state").unwrap().as_str(),
        Some("FINALIZED_QC")
    );
    let resp = transport
        .request(&TransportRequest::get(
            &format!("/v1/tx/{txid_hex}"),
            16_384,
        ))
        .unwrap();
    assert_eq!(resp.status, 200);
    let tx_json: JsonValue = parse(&String::from_utf8(resp.body).unwrap()).unwrap();
    assert_eq!(
        tx_json.get("finality_state").unwrap().as_str(),
        Some("FINALIZED_QC")
    );
    assert_eq!(
        transport
            .request(&TransportRequest::get("/v1/tip", 8_192))
            .unwrap_err()
            .code(),
        "E-0201"
    );

    // OHTTP gateway fails closed when relay is unreachable: no clearnet fallback.
    let dead = FailClosedTransport::new(TransportConfig {
        mode: TransportMode::Ohttp,
        relay_url: Some("http://127.0.0.1:1/ohttp".into()),
        pinned_ohttp_config: Some(pinned),
        ..Default::default()
    });
    assert_eq!(
        dead.request(&TransportRequest::get("/v1/tip", 16_384))
            .unwrap_err()
            .code(),
        "E-0202"
    );
    assert_eq!(dead.clearnet_attempts(), 0);

    server.shutdown();
    drop(rpc);
    drop(net_a);
    drop(net_b);
    let _ = Storage::open(dir_b.join("store"));
    let _ = std::fs::remove_dir_all(&dir_a);
    let _ = std::fs::remove_dir_all(&dir_b);
    let _ = BlockSource::provenance(&state);
}
