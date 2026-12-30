use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

static SEQ: AtomicU64 = AtomicU64::new(0);

fn tmp_dir(name: &str) -> std::path::PathBuf {
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    let p = std::env::current_dir().unwrap().join(format!(
        ".test-lemonzd-{}-{}-{}",
        name,
        std::process::id(),
        n
    ));
    let _ = std::fs::remove_dir_all(&p);
    std::fs::create_dir_all(&p).unwrap();
    p
}

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_lemonzd")
}

#[test]
fn version_genesis_init_status_and_clean_run_shutdown() {
    let out = Command::new(bin()).arg("--version").output().unwrap();
    assert!(out.status.success());
    assert!(String::from_utf8_lossy(&out.stdout).contains("lemonzd"));

    // gen-genesis prints parseable JSON without touching a data dir.
    let out = Command::new(bin())
        .args([
            "gen-genesis",
            "--network",
            "devnet",
            "--genesis-time",
            "1700000000",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let text = String::from_utf8_lossy(&out.stdout);
    let v = lec_json::parse(&text).unwrap();
    assert_eq!(v.get("genesis_time").unwrap().as_u64(), Some(1_700_000_000));
    assert_eq!(v.get("network").unwrap().as_str(), Some("devnet"));
    assert_eq!(v.get("genesis_hash").unwrap().as_str().unwrap().len(), 64);

    let dir = tmp_dir("dir");
    let out = Command::new(bin())
        .args([
            "init",
            "--network",
            "devnet",
            "--data-dir",
            dir.to_str().unwrap(),
            "--genesis-time",
            "1700000000",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let status = Command::new(bin())
        .args([
            "status",
            "--network",
            "devnet",
            "--data-dir",
            dir.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(status.status.success());
    let st = lec_json::parse(&String::from_utf8_lossy(&status.stdout)).unwrap();
    assert_eq!(st.get("height").unwrap().as_u64(), Some(0));
    assert_eq!(st.get("bootstrap_end_epoch").unwrap().as_u64(), Some(720));

    // Clean run: shutdown-file triggers graceful stop, cookie removed, no cookie in logs.
    let shutdown_file = dir.join("stop.flag");
    let cookie_path = dir.join("rpc.cookie");
    let out = Command::new(bin())
        .args([
            "run",
            "--network",
            "devnet",
            "--data-dir",
            dir.to_str().unwrap(),
            "--rpc-bind",
            "127.0.0.1:0",
            "--run-for-seconds",
            "1",
            "--shutdown-file",
            shutdown_file.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "run failed: {stdout}\n{stderr}");
    assert!(stderr.contains("lemonzd started"));
    assert!(stderr.contains("lemonzd stopped cleanly"));
    assert!(
        !cookie_path.exists(),
        "cookie must be removed on clean shutdown"
    );

    // Non-loopback RPC bind rejected (fail closed).
    let out = Command::new(bin())
        .args([
            "run",
            "--network",
            "devnet",
            "--data-dir",
            dir.to_str().unwrap(),
            "--rpc-bind",
            "0.0.0.0:0",
            "--run-for-seconds",
            "1",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(6));
    assert!(String::from_utf8_lossy(&out.stderr).contains("loopback"));
    let _ = std::fs::remove_dir_all(&dir);
}
