//! `lemonzd` — Lemonz Chain Phase B full node CLI:
//! `init`, `run`, `status`, `gen-genesis`, `--version`.

use lec_json::JsonValue;
use lec_node::{Node, NodeConfig, NodeError, RpcServer};
use lec_primitives::constants::Network;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

static SIGNAL_STOP: AtomicBool = AtomicBool::new(false);

#[cfg(unix)]
extern "C" fn on_signal(_sig: libc::c_int) {
    SIGNAL_STOP.store(true, Ordering::SeqCst);
}

fn install_signal_handlers() {
    #[cfg(unix)]
    {
        // Minimal signal handler: only sets a lock-free AtomicBool; no allocation/logging.
        unsafe {
            libc::signal(libc::SIGINT, on_signal as *const () as libc::sighandler_t);
            libc::signal(libc::SIGTERM, on_signal as *const () as libc::sighandler_t);
        }
    }
}

fn usage() -> String {
    "lemonzd <init|run|status|gen-genesis> [options]\n\
     common: --network mainnet|testnet|devnet|regtest  --data-dir PATH\n\
     init:   [--genesis-time UNIX] [--bootstrap-key HEX]...\n\
     run:    [--rpc-bind 127.0.0.1:PORT] [--shutdown-file PATH] [--run-for-seconds N]\n\
     status: [--network ...] [--data-dir PATH]\n\
     gen-genesis: [--network ...] [--genesis-time UNIX] [--bootstrap-key HEX]... [--out PATH]"
        .to_string()
}

struct Args {
    command: String,
    network: Network,
    data_dir: PathBuf,
    genesis_time: Option<u64>,
    rpc_bind: Option<SocketAddr>,
    shutdown_file: Option<PathBuf>,
    run_for_seconds: Option<u64>,
    bootstrap_keys: Vec<[u8; 32]>,
    out: Option<PathBuf>,
    version: bool,
}

fn parse_network(s: &str) -> Result<Network, String> {
    match s {
        "mainnet" => Ok(Network::Mainnet),
        "testnet" => Ok(Network::Testnet),
        "devnet" => Ok(Network::Devnet),
        "regtest" => Ok(Network::Regtest),
        _ => Err(format!("unknown network: {s}")),
    }
}

fn default_data_dir(network: Network) -> PathBuf {
    let base = std::env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(".lemonz"));
    base.join(".lemonz")
        .join(format!("{network:?}").to_lowercase())
}

fn parse_args() -> Result<Args, String> {
    let mut it = std::env::args().skip(1);
    let mut command = String::new();
    let mut network = Network::Devnet;
    let mut data_dir: Option<PathBuf> = None;
    let mut genesis_time = None;
    let mut rpc_bind = None;
    let mut shutdown_file = None;
    let mut run_for_seconds = None;
    let mut bootstrap_keys = Vec::new();
    let mut out = None;
    let mut version = false;
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--version" | "-V" => version = true,
            "--help" | "-h" => return Err(usage()),
            "--network" => {
                let v = it.next().ok_or("--network requires a value")?;
                network = parse_network(&v)?;
            }
            "--data-dir" => {
                data_dir = Some(PathBuf::from(
                    it.next().ok_or("--data-dir requires a value")?,
                ));
            }
            "--genesis-time" => {
                let v = it.next().ok_or("--genesis-time requires a value")?;
                genesis_time = Some(v.parse::<u64>().map_err(|_| "bad --genesis-time")?);
            }
            "--rpc-bind" => {
                let v = it.next().ok_or("--rpc-bind requires a value")?;
                rpc_bind = Some(v.parse::<SocketAddr>().map_err(|_| "bad --rpc-bind")?);
            }
            "--shutdown-file" => {
                shutdown_file = Some(PathBuf::from(
                    it.next().ok_or("--shutdown-file requires a value")?,
                ));
            }
            "--run-for-seconds" => {
                let v = it.next().ok_or("--run-for-seconds requires a value")?;
                run_for_seconds = Some(v.parse::<u64>().map_err(|_| "bad --run-for-seconds")?);
            }
            "--bootstrap-key" => {
                let v = it.next().ok_or("--bootstrap-key requires a value")?;
                let bytes = hex::decode(v.trim_start_matches("0x"))
                    .map_err(|_| "bad --bootstrap-key hex")?;
                if bytes.len() != 32 {
                    return Err("--bootstrap-key must be 32 bytes".into());
                }
                let mut k = [0u8; 32];
                k.copy_from_slice(&bytes);
                bootstrap_keys.push(k);
            }
            "--out" => {
                out = Some(PathBuf::from(it.next().ok_or("--out requires a value")?));
            }
            s if s.starts_with("--") => return Err(format!("unknown option: {s}")),
            s if command.is_empty() => command = s.to_string(),
            s => return Err(format!("unexpected positional argument: {s}")),
        }
    }
    if version {
        return Ok(Args {
            command: "version".into(),
            network,
            data_dir: data_dir.unwrap_or_else(|| default_data_dir(network)),
            genesis_time,
            rpc_bind,
            shutdown_file,
            run_for_seconds,
            bootstrap_keys,
            out,
            version,
        });
    }
    if command.is_empty() {
        return Err(usage());
    }
    Ok(Args {
        command,
        network,
        data_dir: data_dir.unwrap_or_else(|| default_data_dir(network)),
        genesis_time,
        rpc_bind,
        shutdown_file,
        run_for_seconds,
        bootstrap_keys,
        out,
        version,
    })
}

fn config_from(args: &Args) -> NodeConfig {
    let mut cfg = NodeConfig::new(args.network, &args.data_dir);
    cfg.genesis_time = args.genesis_time;
    if !args.bootstrap_keys.is_empty() {
        cfg.bootstrap_keys = Some(args.bootstrap_keys.clone());
    }
    if let Some(bind) = args.rpc_bind {
        cfg.rpc_bind = bind;
    }
    cfg
}

fn node_error_exit(e: &NodeError) -> i32 {
    match e {
        NodeError::InvalidConfig(_) | NodeError::InvalidRequest(_) => 2,
        NodeError::State(_)
        | NodeError::Equihash(_)
        | NodeError::Lwma(_)
        | NodeError::Header(_)
        | NodeError::Finality(_)
        | NodeError::Circuit(_) => 4,
        NodeError::Unauthorized | NodeError::RpcBindNotLoopback => 6,
        _ => 1,
    }
}

fn demo_info_json(node: &Node) -> JsonValue {
    let mut fields = Vec::new();
    for (k, v) in node.info_map() {
        let val = if matches!(
            k,
            "height"
                | "finalized_epoch"
                | "finalized_height"
                | "mempool_count"
                | "bootstrap_end_epoch"
                | "lec_per_lem"
        ) {
            v.parse::<i128>()
                .map(JsonValue::Int)
                .unwrap_or(JsonValue::Str(v))
        } else if matches!(k, "bootstrap" | "bootstrap_handed_off") {
            JsonValue::Bool(v == "true")
        } else {
            JsonValue::Str(v)
        };
        fields.push((k.to_string(), val));
    }
    fields.push((
        "store_dir".into(),
        JsonValue::Str(node.storage.dir().display().to_string()),
    ));
    fields.push((
        "block_count".into(),
        JsonValue::Int(node.storage.block_count() as i128),
    ));
    fields.push((
        "repaired_tail".into(),
        JsonValue::Bool(node.storage.repaired_tail()),
    ));
    JsonValue::Object(fields)
}

fn cmd_gen_genesis(args: &Args) -> Result<(), String> {
    let tmp = std::env::temp_dir().join(format!(
        "lemonz-genesis-{}-{}",
        std::process::id(),
        lec_node::node::now_unix()
    ));
    let mut cfg = config_from(args);
    cfg.data_dir = tmp.clone();
    cfg.snapshot_every = 1;
    let node = Node::init(cfg).map_err(|e| e.to_string())?;
    let b0 = node
        .storage
        .block_by_height(0)
        .ok_or("missing genesis block")?
        .clone();
    let header = lec_pow::BlockHeader::from_bytes(&b0.header_bytes).map_err(|e| e.to_string())?;
    let genesis_json = JsonValue::Object(vec![
        ("version".into(), JsonValue::Int(header.version as i128)),
        (
            "network".into(),
            JsonValue::Str(format!("{:?}", args.network).to_lowercase()),
        ),
        (
            "network_id".into(),
            JsonValue::Int(header.network_id as i128),
        ),
        (
            "consensus_branch".into(),
            JsonValue::Int(header.consensus_branch as i128),
        ),
        (
            "genesis_time".into(),
            JsonValue::Int(header.timestamp as i128),
        ),
        (
            "genesis_hash".into(),
            JsonValue::Str(hex::encode(header.hash())),
        ),
        (
            "note_root".into(),
            JsonValue::Str(hex::encode(header.note_root)),
        ),
        (
            "nullifier_root".into(),
            JsonValue::Str(hex::encode(header.nullifier_root)),
        ),
        (
            "turnstile_root".into(),
            JsonValue::Str(hex::encode(header.turnstile_root)),
        ),
        (
            "validator_set_root".into(),
            JsonValue::Str(hex::encode(header.validator_set_root)),
        ),
        ("target".into(), JsonValue::Str(hex::encode(header.target))),
    ]);
    let encoded = genesis_json.encode();
    if let Some(out) = &args.out {
        std::fs::write(out, &encoded).map_err(|e| e.to_string())?;
    } else {
        println!("{encoded}");
    }
    let _ = std::fs::remove_dir_all(&tmp);
    Ok(())
}

fn main() {
    let args = match parse_args() {
        Ok(a) => a,
        Err(e) => {
            eprintln!("{e}");
            std::process::exit(2);
        }
    };
    if args.version {
        println!("lemonzd {}", lec_node::node::VERSION_STRING);
        return;
    }
    let result: Result<(), String> = match args.command.as_str() {
        "init" => {
            let cfg = config_from(&args);
            match Node::init(cfg) {
                Ok(node) => {
                    let info = demo_info_json(&node);
                    println!("{}", info.encode());
                    Ok(())
                }
                Err(e) => Err(e.to_string()),
            }
        }
        "status" => {
            let cfg = config_from(&args);
            match Node::open(cfg) {
                Ok(node) => {
                    println!("{}", demo_info_json(&node).encode());
                    Ok(())
                }
                Err(e) => Err(e.to_string()),
            }
        }
        "gen-genesis" => cmd_gen_genesis(&args),
        "run" => {
            let cfg = config_from(&args);
            let bind = cfg.rpc_bind;
            let cookie_path = cfg.cookie_path();
            let node = match Node::open(cfg) {
                Ok(n) => n,
                Err(e) => {
                    eprintln!("{e}");
                    std::process::exit(node_error_exit(&e));
                }
            };
            install_signal_handlers();
            let shared = std::sync::Arc::new(std::sync::Mutex::new(node));
            let server = match RpcServer::start(bind, cookie_path.clone(), shared.clone()) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("{e}");
                    std::process::exit(node_error_exit(&e));
                }
            };
            let (height, network_hint) = {
                let g = shared.lock().unwrap();
                (
                    g.storage.tip_height().unwrap_or(0),
                    format!("{:?}", g.config.network),
                )
            };
            // No cookie / secret / txid in logs.
            eprintln!(
                "lemonzd started rpc={} network={} height={}",
                bind, network_hint, height
            );
            let started = Instant::now();
            loop {
                if SIGNAL_STOP.load(Ordering::SeqCst) {
                    break;
                }
                if let Some(path) = &args.shutdown_file {
                    if path.exists() {
                        break;
                    }
                }
                if let Some(secs) = args.run_for_seconds {
                    if started.elapsed() >= Duration::from_secs(secs) {
                        break;
                    }
                }
                std::thread::sleep(Duration::from_millis(100));
            }
            server.shutdown();
            if cookie_path.exists() {
                let _ = std::fs::remove_file(&cookie_path);
            }
            eprintln!("lemonzd stopped cleanly");
            Ok(())
        }
        other => Err(format!("unknown command: {other}\n{}", usage())),
    };
    if let Err(e) = result {
        eprintln!("{e}");
        std::process::exit(2);
    }
}
