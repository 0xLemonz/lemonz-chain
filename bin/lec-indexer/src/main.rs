//! `lec-indexer` CLI: sync / serve / parity for the Pure-Rust Lemonz Chain Indexer.

use lec_indexer::{parity_check, BlockSource, FetchBackend, Indexer, IndexerServer, StateBackend};
use lec_json::JsonValue;
use lec_net::ohttp::generate_key_bundle;
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

const VERSION: &str = "0.1.0-phase-c";

fn usage() -> ! {
    eprintln!(
        "lec-indexer {VERSION}\nUSAGE:\n  lec-indexer --version\n  lec-indexer sync --node-data-dir DIR | --rpc-url URL [--cookie-file FILE]\n  lec-indexer serve --bind ADDR --node-data-dir DIR [--run-for-seconds N]\n  lec-indexer parity --node-data-dir DIR --rpc-url URL --cookie-file FILE [--from N --to N]"
    );
    std::process::exit(2);
}

fn parse_flags(args: &[String]) -> HashMap<String, String> {
    let mut map = HashMap::new();
    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        if let Some(key) = a.strip_prefix("--") {
            if let Some((k, v)) = key.split_once('=') {
                map.insert(k.to_string(), v.to_string());
                i += 1;
                continue;
            }
            if i + 1 < args.len() && !args[i + 1].starts_with("--") {
                map.insert(key.to_string(), args[i + 1].clone());
                i += 2;
                continue;
            }
            map.insert(key.to_string(), "true".into());
        }
        i += 1;
    }
    map
}

fn cookie_from(flags: &HashMap<String, String>) -> Result<String, String> {
    if let Some(t) = flags.get("cookie") {
        return Ok(t.clone());
    }
    let path = flags
        .get("cookie-file")
        .ok_or_else(|| "missing --cookie-file or --cookie".to_string())?;
    std::fs::read_to_string(path)
        .map(|s| s.trim().to_string())
        .map_err(|e| format!("cannot read cookie file: {e}"))
}

fn sync_store(flags: &HashMap<String, String>) -> Result<Indexer, String> {
    if let Some(dir) = flags.get("node-data-dir") {
        let state = StateBackend::open(&PathBuf::from(dir)).map_err(|e| e.to_string())?;
        let mut idx = Indexer::new();
        idx.sync_from(&state).map_err(|e| e.to_string())?;
        Ok(idx)
    } else if let Some(url) = flags.get("rpc-url") {
        let cookie = cookie_from(flags)?;
        let fetch = FetchBackend::new(url.clone(), cookie);
        let mut idx = Indexer::new();
        idx.sync_from(&fetch).map_err(|e| e.to_string())?;
        Ok(idx)
    } else {
        Err("provide --node-data-dir or --rpc-url".into())
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() {
        usage();
    }
    if args[0] == "--version" || args[0] == "version" {
        println!("lec-indexer {VERSION}");
        return;
    }
    let cmd = args[0].as_str();
    let flags = parse_flags(&args[1..]);
    match cmd {
        "sync" => {
            let idx = match sync_store(&flags) {
                Ok(i) => i,
                Err(e) => {
                    eprintln!("sync failed: {e}");
                    std::process::exit(1);
                }
            };
            let tip = idx.store.tip().unwrap();
            let out = JsonValue::Object(vec![
                ("ok".into(), JsonValue::Bool(true)),
                ("command".into(), JsonValue::Str("sync".into())),
                (
                    "blocks".into(),
                    JsonValue::Int(idx.store.block_count() as i128),
                ),
                ("tip_height".into(), JsonValue::Int(tip.height as i128)),
                ("tip_hash".into(), JsonValue::Str(hex::encode(tip.hash))),
                (
                    "subtree_roots".into(),
                    JsonValue::Int(idx.store.subtree_count() as i128),
                ),
                (
                    "nullifiers".into(),
                    JsonValue::Int(idx.store.nullifier_count() as i128),
                ),
                (
                    "finalized_epoch".into(),
                    JsonValue::Int(idx.store.finalized_epoch() as i128),
                ),
                (
                    "finalized_height".into(),
                    JsonValue::Int(idx.store.finalized_height() as i128),
                ),
                (
                    "finality_state".into(),
                    JsonValue::Str(tip.finality_state.as_str().into()),
                ),
            ]);
            println!("{}", out.encode());
        }
        "serve" => {
            let bind_str = flags
                .get("bind")
                .cloned()
                .unwrap_or_else(|| "127.0.0.1:37102".into());
            let bind = match bind_str.parse() {
                Ok(b) => b,
                Err(_) => {
                    eprintln!("bad --bind address");
                    std::process::exit(2);
                }
            };
            let idx = match sync_store(&flags) {
                Ok(i) => i,
                Err(e) => {
                    eprintln!("sync failed: {e}");
                    std::process::exit(1);
                }
            };
            let store = Arc::new(Mutex::new(idx.store));
            let bundle = match generate_key_bundle(1) {
                Ok(b) => b,
                Err(e) => {
                    eprintln!("OHTTP keygen failed: {e}");
                    std::process::exit(1);
                }
            };
            let mut server = match IndexerServer::start(bind, store, bundle) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("server start failed: {e}");
                    std::process::exit(1);
                }
            };
            println!("READY {}", server.bind);
            let secs = flags
                .get("run-for-seconds")
                .and_then(|s| s.parse::<u64>().ok())
                .unwrap_or(0);
            if secs > 0 {
                std::thread::sleep(Duration::from_secs(secs));
            } else {
                loop {
                    std::thread::sleep(Duration::from_secs(3600));
                }
            }
            server.shutdown();
        }
        "parity" => {
            let dir = match flags.get("node-data-dir") {
                Some(d) => d,
                None => {
                    eprintln!("parity requires --node-data-dir");
                    std::process::exit(2);
                }
            };
            let url = match flags.get("rpc-url") {
                Some(u) => u,
                None => {
                    eprintln!("parity requires --rpc-url");
                    std::process::exit(2);
                }
            };
            let cookie = match cookie_from(&flags) {
                Ok(c) => c,
                Err(e) => {
                    eprintln!("{e}");
                    std::process::exit(2);
                }
            };
            let state = match StateBackend::open(&PathBuf::from(dir)) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("state backend: {e}");
                    std::process::exit(1);
                }
            };
            let fetch = FetchBackend::new(url.clone(), cookie);
            let tip = match state.tip_height() {
                Ok(t) => t,
                Err(e) => {
                    eprintln!("tip: {e}");
                    std::process::exit(1);
                }
            };
            let from = flags
                .get("from")
                .and_then(|s| s.parse::<u64>().ok())
                .unwrap_or(0);
            let to = flags
                .get("to")
                .and_then(|s| s.parse::<u64>().ok())
                .unwrap_or(tip);
            match parity_check(&fetch, &state, from, to) {
                Ok(rep) => {
                    let out = JsonValue::Object(vec![
                        ("ok".into(), JsonValue::Bool(true)),
                        ("command".into(), JsonValue::Str("parity".into())),
                        (
                            "heights_compared".into(),
                            JsonValue::Int(rep.heights_compared as i128),
                        ),
                        (
                            "fetch_rpc_calls".into(),
                            JsonValue::Int(rep.fetch_rpc_calls as i128),
                        ),
                        (
                            "state_rpc_calls".into(),
                            JsonValue::Int(rep.state_rpc_calls as i128),
                        ),
                    ]);
                    println!("{}", out.encode());
                }
                Err(e) => {
                    eprintln!("parity failed: {e}");
                    std::process::exit(1);
                }
            }
        }
        _ => usage(),
    }
}
