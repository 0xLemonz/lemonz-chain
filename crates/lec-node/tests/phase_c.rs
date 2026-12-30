use lec_json::{parse, JsonValue};
use lec_node::mempool::{
    max_ciphertext_len, EncryptedEnvelope, MempoolError, FIXED_ESCROW_DENOMINATIONS_LEM,
};
use lec_node::{Node, NodeConfig, RpcServer};
use lec_primitives::constants::Network;
use lec_state::stf::StateTx;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::{Arc, Mutex};
use std::time::Duration;

static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

fn tmp_dir(name: &str) -> std::path::PathBuf {
    let n = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let p = std::env::current_dir().unwrap().join(format!(
        ".test-phase-c-{}-{}-{}",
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

fn http_post(bind: SocketAddr, body: &str, auth: &str) -> (u16, String) {
    let mut stream = TcpStream::connect(bind).unwrap();
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let req = format!(
        "POST / HTTP/1.1\r\nHost: {bind}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nAuthorization: Bearer {auth}\r\nConnection: close\r\n\r\n{body}",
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

fn rpc_call(bind: SocketAddr, token: &str, method: &str, params: &str, id: u32) -> JsonValue {
    let body =
        format!("{{\"jsonrpc\":\"2.0\",\"id\":{id},\"method\":\"{method}\",\"params\":{params}}}");
    let (st, resp) = http_post(bind, &body, token);
    assert_eq!(st, 200, "{method}: {resp}");
    parse(&resp).unwrap()
}

fn simple_tx(byte: u8) -> StateTx {
    let mut txid = [byte; 32];
    txid[0] = byte;
    // Logical actions = 0 → exact fee = 2 × marginal = 320,000 lem.
    StateTx::simple(txid, 320_000)
}

#[test]
fn stempool_isolation_from_rpc_template_and_public_mempool() {
    let dir = tmp_dir("stempool");
    let config = cfg(&dir);
    let node = Arc::new(Mutex::new(Node::init(config).unwrap()));
    let server = RpcServer::start(
        SocketAddr::from(([127, 0, 0, 1], 0)),
        dir.join("rpc.cookie"),
        node.clone(),
    )
    .unwrap();
    let token = server.token().to_string();
    let tx = simple_tx(0xA1);
    let txid_hex = hex::encode(tx.txid);
    let now = 1_700_000_100u64;

    let key = {
        let mut n = node.lock().unwrap();
        let key = n.submit_private_transaction(tx.clone(), now).unwrap();
        assert_eq!(n.stempool.len(), 1);
        assert!(n.stempool.contains(&key));
        assert_eq!(n.mempool.len(), 0, "stempool must not enter public mempool");
        assert!(n.public_mempool_txids().is_empty());
        assert_eq!(n.public_mempool_stats(), (0, 0));
        // Block template reads only public mempool.
        let tpl = n.get_block_template(None).unwrap();
        assert!(
            tpl.txs.is_empty(),
            "stempool tx must never be in a template"
        );
        key
    };

    // RPC paths must never expose stempool.
    let raw = rpc_call(server.bind, &token, "getrawmempool", "[]", 1);
    assert_eq!(raw.get("result").unwrap().as_array().unwrap().len(), 0);
    let info = rpc_call(server.bind, &token, "getmempoolinfo", "[]", 2);
    assert_eq!(
        info.get("result").unwrap().get("size").unwrap().as_u64(),
        Some(0)
    );
    let ginfo = rpc_call(server.bind, &token, "getinfo", "[]", 3);
    assert_eq!(
        ginfo
            .get("result")
            .unwrap()
            .get("mempool_count")
            .unwrap()
            .as_u64(),
        Some(0)
    );
    let tpl = rpc_call(server.bind, &token, "getblocktemplate", "[]", 4);
    assert_eq!(
        tpl.get("result")
            .unwrap()
            .get("txs")
            .unwrap()
            .as_array()
            .unwrap()
            .len(),
        0
    );
    // Even the full RPC response text must not contain the private txid.
    let (_, raw_text) = http_post(
        server.bind,
        "{\"jsonrpc\":\"2.0\",\"id\":9,\"method\":\"getrawmempool\",\"params\":[]}",
        &token,
    );
    assert!(!raw_text.contains(&txid_hex));

    // Before embargo: nothing flushes. At embargo deadline: fluff → public mempool.
    {
        let mut n = node.lock().unwrap();
        assert!(n.fluff_due_stempool(now + 29).is_empty());
        assert_eq!(n.stempool.len(), 1);
        assert_eq!(n.mempool.len(), 0);
        let flushed = n.fluff_due_stempool(now + 60);
        assert_eq!(flushed, vec![key]);
        assert_eq!(n.stempool.len(), 0);
        assert_eq!(n.mempool.len(), 1);
    }
    let raw = rpc_call(server.bind, &token, "getrawmempool", "[]", 5);
    let arr = raw.get("result").unwrap().as_array().unwrap();
    assert_eq!(arr.len(), 1);
    assert_eq!(arr[0].as_str().unwrap(), txid_hex);
    let info = rpc_call(server.bind, &token, "getmempoolinfo", "[]", 6);
    assert_eq!(
        info.get("result").unwrap().get("size").unwrap().as_u64(),
        Some(1)
    );

    // Stempool is preserved across rollback_to (non-finalized reorg path).
    let tx2 = simple_tx(0xA2);
    let key2 = {
        let mut n = node.lock().unwrap();
        let key2 = n.submit_private_transaction(tx2, now + 100).unwrap();
        assert_eq!(n.stempool.len(), 1);
        n.rollback_to(0).unwrap();
        assert!(
            n.stempool.contains(&key2),
            "stempool preserved across reorg rollback"
        );
        assert_eq!(n.stempool.len(), 1);
        key2
    };
    assert!(key2.0[0] != 0);

    drop(server);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn encrypted_mempool_buckets_escrow_expiry_and_threshold() {
    let dir = tmp_dir("encmem");
    let mut node = Node::init(cfg(&dir)).unwrap();
    let key_set_root = [0x42u8; 32];
    let escrow_note = [0x55u8; 32];
    assert_eq!(FIXED_ESCROW_DENOMINATIONS_LEM.len(), 3);

    // 16,385 B ciphertext / bucket rejected E-0201 (no splitting).
    let e = EncryptedEnvelope::new(
        0,
        key_set_root,
        16_385,
        vec![1u8; 16_385],
        1_000_000,
        5,
        escrow_note,
    )
    .unwrap_err();
    assert_eq!(e.code(), "E-0201");
    assert!(matches!(e, MempoolError::InvalidBucket { .. }));
    // Bucket 16,384 but ciphertext length 8,192 mismatch → rejected.
    let e = EncryptedEnvelope::new(
        0,
        key_set_root,
        16_384,
        vec![1u8; 8_192],
        1_000_000,
        5,
        escrow_note,
    )
    .unwrap_err();
    assert_eq!(e.code(), "E-0201");

    // Valid 16,384 and 32,768 envelopes (DEX/Intent payload up to 32,768 B).
    let env16 = EncryptedEnvelope::new(
        0,
        key_set_root,
        16_384,
        vec![0x11u8; max_ciphertext_len(16_384)],
        1_000_000,
        5,
        escrow_note,
    )
    .unwrap();
    let c16 = node.submit_encrypted_envelope(env16.clone(), 0).unwrap();
    assert_eq!(
        c16,
        EncryptedEnvelope::compute_commitment(&vec![0x11u8; max_ciphertext_len(16_384)])
    );
    assert!(node.encrypted_mempool.contains(&c16));
    assert_eq!(node.encrypted_mempool.len(), 1);
    // Duplicate rejected.
    assert_eq!(
        node.submit_encrypted_envelope(env16.clone(), 0)
            .unwrap_err()
            .code(),
        "E-0203"
    );

    let env32 = EncryptedEnvelope::new(
        0,
        key_set_root,
        32_768,
        vec![0x22u8; max_ciphertext_len(32_768)],
        100_000_000,
        5,
        escrow_note,
    )
    .unwrap();
    let c32 = node.submit_encrypted_envelope(env32.clone(), 0).unwrap();
    assert!(node.encrypted_mempool.contains(&c32));

    // Encode/decode roundtrip and tamper detection.
    let bytes = env32.encode();
    assert_eq!(EncryptedEnvelope::decode(&bytes).unwrap(), env32);
    let mut bad = bytes.clone();
    bad[100] ^= 0xff;
    assert_eq!(
        EncryptedEnvelope::decode(&bad).unwrap_err().code(),
        "E-0201"
    );

    // Wrong escrow reject, expired reject.
    let bad_escrow = EncryptedEnvelope {
        fee_escrow_lem: 500_000,
        ..env16.clone()
    };
    let e = node.submit_encrypted_envelope(bad_escrow, 0).unwrap_err();
    assert_eq!(e.code(), "E-0201");
    let expired = EncryptedEnvelope::new(
        0,
        key_set_root,
        16_384,
        vec![0x33u8; max_ciphertext_len(16_384)],
        1_000_000,
        0,
        escrow_note,
    )
    .unwrap();
    assert_eq!(
        node.submit_encrypted_envelope(expired, 0)
            .unwrap_err()
            .code(),
        "E-0203"
    );

    // Threshold-sealed: 43 shares required (default 43-of-64).
    assert_eq!(node.encrypted_mempool.threshold(), 43);
    for i in 0..42u8 {
        assert!(!node
            .encrypted_mempool
            .record_share(&c16, i, [i.wrapping_add(1); 32])
            .unwrap());
    }
    let ready = node
        .encrypted_mempool
        .record_share(&c16, 42, [0xAA; 32])
        .unwrap();
    assert!(ready);
    assert_eq!(node.encrypted_mempool.ready_commitments(), vec![c16]);
    assert!(node.encrypted_mempool.remove_committed(&c16).is_some());
    assert!(!node.encrypted_mempool.contains(&c16));

    let _ = std::fs::remove_dir_all(&dir);
}
