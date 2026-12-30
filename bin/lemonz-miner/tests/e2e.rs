use lec_node::node::now_unix;
use lec_node::{Node, NodeConfig, RpcServer};
use lec_primitives::constants::Network;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

static SEQ: AtomicU64 = AtomicU64::new(0);

fn tmp_dir(name: &str) -> std::path::PathBuf {
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    let p = std::env::current_dir().unwrap().join(format!(
        ".test-miner-{}-{}-{}",
        name,
        std::process::id(),
        n
    ));
    let _ = std::fs::remove_dir_all(&p);
    std::fs::create_dir_all(&p).unwrap();
    p
}

fn miner_bin() -> &'static str {
    env!("CARGO_BIN_EXE_lemonz-miner")
}

#[test]
fn miner_rejects_secret_key_flags_and_bad_address() {
    for flag in [
        "--spend-key",
        "--view-key",
        "--seed",
        "--ask",
        "--ivk",
        "--ovk",
        "--qsk",
    ] {
        let out = Command::new(miner_bin())
            .args([flag, "deadbeef"])
            .output()
            .unwrap();
        assert_eq!(
            out.status.code(),
            Some(2),
            "{flag} must be rejected with usage exit 2"
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("refused secret key option"),
            "{flag}: {stderr}"
        );
    }
    let out = Command::new(miner_bin())
        .args(["--coinbase-address", "not-an-address"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
}

#[test]
fn end_to_end_node_and_miner_mine_real_devnet_block() {
    let dir = tmp_dir("e2e");
    let config = NodeConfig::new(Network::Devnet, &dir).with_genesis_time(now_unix() - 120);
    let cookie_path = config.cookie_path();
    let node = Arc::new(Mutex::new(Node::init(config).unwrap()));
    let server = RpcServer::start(
        std::net::SocketAddr::from(([127, 0, 0, 1], 0)),
        cookie_path.clone(),
        node.clone(),
    )
    .unwrap();

    let out = Command::new(miner_bin())
        .args([
            "--rpc-url",
            &format!("http://{}", server.bind),
            "--cookie-file",
            cookie_path.to_str().unwrap(),
            "--coinbase-address",
            "tud1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq",
            "--threads",
            "4",
            "--once",
        ])
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success(),
        "miner failed: status={:?}\nstdout={stdout}\nstderr={stderr}",
        out.status
    );
    assert!(stdout.contains("mined height=1"), "stdout: {stdout}");
    // No cookie secret / txid in logs.
    let token = std::fs::read_to_string(&cookie_path)
        .unwrap()
        .trim()
        .to_string();
    assert!(!stdout.contains(&token));
    assert!(!stderr.contains(&token));

    {
        let g = node.lock().unwrap();
        assert_eq!(g.storage.tip_height(), Some(1));
        assert_eq!(g.state.tip_height, 1);
        let b1 = g.storage.block_by_height(1).unwrap();
        let header = lec_pow::BlockHeader::from_bytes(&b1.header_bytes).unwrap();
        assert_eq!(header.height, 1);
        assert_eq!(header.equihash_solution.len(), 100);
        assert_eq!(header.target, [0xffu8; 32]);
        assert!(lec_pow::verify_solution(
            &header.header_without_solution_bytes(),
            &header.equihash_solution
        )
        .is_ok());
        // Bootstrap epoch 0: 70% miner transparent, 20% BFT + 10% lockbox -> Lockbox.
        assert_eq!(g.state.turnstile.transparent_supply, 350_000_000);
        assert_eq!(g.state.turnstile.lockbox_supply, 150_000_000);
        assert_eq!(g.state.turnstile.total_supply, 500_000_000);
        assert!(g.state.turnstile.invariant().is_ok());
        assert_eq!(g.finality.policy.bootstrap_end_epoch, 720);
    }

    drop(server);
    assert!(!cookie_path.exists(), "cookie removed on clean shutdown");
    // Node can reopen the mined chain from its crash-safe store.
    let reopened = Node::open(NodeConfig::new(Network::Devnet, &dir)).unwrap();
    assert_eq!(reopened.storage.tip_height(), Some(1));
    assert_eq!(
        reopened.state.note_tree.root(),
        node.lock().unwrap().state.note_tree.root()
    );
    let _ = std::fs::remove_dir_all(&dir);
}
