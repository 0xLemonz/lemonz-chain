//! `lec-pool` — Lemonz Chain Cloud Mining Pool CLI.
//!
//! ```text
//! lec-pool serve --rpc-url http://127.0.0.1:37101 --cookie-file ~/.lemonz/devnet/rpc.cookie \
//!                --bind 127.0.0.1:3433 --network devnet \
//!                --worker-pool pool-eu-1:8:500000000000
//! lec-pool version
//! ```
//!
//! Secrets (pool seed, cookie, OHTTP IKM) are never printed. Logs are scrubbed.

use lec_json::JsonValue;
use lec_net::ohttp::{derive_key_bundle, OhttpKeyBundle};
use lec_pool::{
    now_unix, PinnedManifest, PoolConfig, PoolCoordinator, PoolPayoutKeys, PoolServer,
    WorkerPoolConfig,
};
use lec_primitives::constants::Network;
use lec_primitives::fee::FeeSchedule;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

const VERSION: &str = "0.1.0-phase-d";

const USAGE: &str = "lec-pool serve --rpc-url URL [--cookie-file PATH] [--bind 127.0.0.1:3433]\n\
  --network devnet|testnet|mainnet [--pool-fee-bps 200] [--min-payout-lec 0.05]\n\
  [--share-ratio N] [--worker-pool ID:COUNT:HPS]... [--template-payout-address tu...]\n\
  [--pool-seed-hex 64-hex] [--ohttp-key-id N] [--pins-file PATH]\n\
  [--flush-interval-seconds 15] [--run-for-seconds N] [--shutdown-file PATH]\n\
  [--state-file PATH]\n\n\
lec-pool version\n\
lec-pool pins --config-sequence N --valid-until TS --root-seed-hex HEX\n\
  --spki-current HEX --spki-next HEX [--now TS]\n\n\
lec-pool rejects --spend-key/--view-key/--seed and any transparent payout address.";

struct ServeArgs {
    rpc_url: String,
    cookie_file: Option<String>,
    bind: SocketAddr,
    network: Network,
    pool_fee_bps: u32,
    min_payout_lem: u64,
    share_ratio: u32,
    worker_pools: Vec<WorkerPoolConfig>,
    template_payout_address: Option<String>,
    pool_seed_hex: Option<String>,
    ohttp_key_id: u8,
    state_file: Option<String>,
    flush_interval_seconds: u64,
    run_for_seconds: Option<u64>,
    shutdown_file: Option<String>,
}

fn is_secret_flag(flag: &str) -> bool {
    matches!(
        flag,
        "--spend-key"
            | "--spending-key"
            | "--view-key"
            | "--view_key"
            | "--spending_key"
            | "--seed"
            | "--ask"
            | "--ivk"
            | "--ovk"
            | "--qsk"
            | "--private-key"
    )
}

fn parse_network(s: &str) -> Result<Network, String> {
    match s.to_ascii_lowercase().as_str() {
        "mainnet" => Ok(Network::Mainnet),
        "testnet" => Ok(Network::Testnet),
        "devnet" => Ok(Network::Devnet),
        "regtest" => Ok(Network::Regtest),
        _ => Err("unknown --network".into()),
    }
}

fn parse_worker_pool(spec: &str) -> Result<WorkerPoolConfig, String> {
    let parts: Vec<&str> = spec.split(':').collect();
    if parts.len() != 3 {
        return Err("--worker-pool expects ID:COUNT:HPS".into());
    }
    let worker_pool_id = parts[0].to_string();
    let worker_count: u32 = parts[1].parse().map_err(|_| "bad worker count")?;
    let worker_hps: u64 = parts[2].parse().map_err(|_| "bad worker hps")?;
    if worker_pool_id.is_empty() || worker_count == 0 || worker_hps == 0 {
        return Err("worker pool needs real capacity (count/hps > 0)".into());
    }
    Ok(WorkerPoolConfig {
        worker_pool_id,
        worker_count,
        worker_hps,
    })
}

fn parse_serve() -> Result<ServeArgs, String> {
    let mut args = ServeArgs {
        rpc_url: "http://127.0.0.1:37101".into(),
        cookie_file: None,
        bind: "127.0.0.1:3433".parse().unwrap(),
        network: Network::Devnet,
        pool_fee_bps: 200,
        min_payout_lem: lec_pool::DEFAULT_MIN_PAYOUT_LEM,
        share_ratio: 1,
        worker_pools: Vec::new(),
        template_payout_address: None,
        pool_seed_hex: None,
        ohttp_key_id: 1,
        state_file: None,
        flush_interval_seconds: 15,
        run_for_seconds: None,
        shutdown_file: None,
    };
    let mut it = std::env::args().skip(2);
    while let Some(arg) = it.next() {
        if is_secret_flag(&arg) {
            return Err(format!(
                "refused secret key option {arg}: lec-pool never accepts spend/view/seed keys"
            ));
        }
        let mut next = |name: &str| it.next().ok_or(format!("{name} requires a value"));
        match arg.as_str() {
            "--rpc-url" => args.rpc_url = next("--rpc-url")?,
            "--cookie-file" => args.cookie_file = Some(next("--cookie-file")?),
            "--bind" => {
                args.bind = next("--bind")?
                    .parse()
                    .map_err(|_| "bad --bind address".to_string())?;
            }
            "--network" => args.network = parse_network(&next("--network")?)?,
            "--pool-fee-bps" => {
                args.pool_fee_bps = next("--pool-fee-bps")?
                    .parse()
                    .map_err(|_| "bad --pool-fee-bps")?;
            }
            "--min-payout-lec" => {
                let lec: f64 = next("--min-payout-lec")?
                    .parse()
                    .map_err(|_| "bad --min-payout-lec")?;
                if !lec.is_finite() || lec <= 0.0 {
                    return Err("--min-payout-lec must be > 0".into());
                }
                args.min_payout_lem = (lec * 100_000_000.0).round() as u64;
            }
            "--share-ratio" => {
                args.share_ratio = next("--share-ratio")?
                    .parse()
                    .map_err(|_| "bad --share-ratio")?;
            }
            "--worker-pool" => args
                .worker_pools
                .push(parse_worker_pool(&next("--worker-pool")?)?),
            "--template-payout-address" => {
                args.template_payout_address = Some(next("--template-payout-address")?)
            }
            "--pool-seed-hex" => args.pool_seed_hex = Some(next("--pool-seed-hex")?),
            "--ohttp-key-id" => {
                args.ohttp_key_id = next("--ohttp-key-id")?
                    .parse()
                    .map_err(|_| "bad --ohttp-key-id")?;
            }
            "--state-file" => args.state_file = Some(next("--state-file")?),
            "--flush-interval-seconds" => {
                args.flush_interval_seconds = next("--flush-interval-seconds")?
                    .parse()
                    .map_err(|_| "bad --flush-interval-seconds")?;
            }
            "--run-for-seconds" => {
                args.run_for_seconds = Some(
                    next("--run-for-seconds")?
                        .parse()
                        .map_err(|_| "bad --run-for-seconds")?,
                );
            }
            "--shutdown-file" => args.shutdown_file = Some(next("--shutdown-file")?),
            other => return Err(format!("unknown option {other}")),
        }
    }
    if args.worker_pools.is_empty() {
        return Err("at least one --worker-pool ID:COUNT:HPS is required (real capacity)".into());
    }
    Ok(args)
}

fn random_bytes32() -> Result<[u8; 32], String> {
    let mut b = [0u8; 32];
    getrandom::getrandom(&mut b).map_err(|_| "OS RNG unavailable".to_string())?;
    Ok(b)
}

fn run_serve(args: ServeArgs) -> Result<(), String> {
    let mut cfg = PoolConfig::new(args.network, args.worker_pools.clone());
    cfg.pool_fee_bps = args.pool_fee_bps;
    cfg.min_payout_lem = args.min_payout_lem;
    cfg.share_ratio = args.share_ratio;
    cfg.template_payout_address = args.template_payout_address.clone();
    cfg.fee_schedule = FeeSchedule::initial();

    let seed = match &args.pool_seed_hex {
        Some(h) => {
            let bytes = hex::decode(h).map_err(|_| "--pool-seed-hex must be hex")?;
            let arr: [u8; 32] = bytes
                .try_into()
                .map_err(|_| "--pool-seed-hex must be 32 bytes")?;
            arr
        }
        None => random_bytes32()?,
    };
    let keys = PoolPayoutKeys::from_seed(&seed);
    let mut coord =
        PoolCoordinator::new(cfg, keys).map_err(|e| format!("pool config error: {e}"))?;
    let cookie_path = args.cookie_file.as_ref().map(std::path::PathBuf::from);
    let node = lec_pool::NodeClient::from_cookie_file(&args.rpc_url, cookie_path.as_deref())
        .map_err(|e| e.to_string())?;
    coord = coord.with_node(node);

    let mut ikm = [0u8; 32];
    ikm.copy_from_slice(&lec_primitives::hash::domain_hash(
        "LEC-pool-v1-ohttp-ikm",
        &[&seed],
    ));
    let bundle: OhttpKeyBundle =
        derive_key_bundle(args.ohttp_key_id, &ikm).map_err(|e| e.to_string())?;

    let coord = Arc::new(Mutex::new(coord));
    let mut server =
        PoolServer::start(args.bind, coord.clone(), bundle).map_err(|e| e.to_string())?;
    println!(
        "lec-pool {VERSION} listening on {} (network={:?}, workers={}, fee_bps={})",
        server.bind,
        args.network,
        args.worker_pools
            .iter()
            .map(|p| p.worker_count)
            .sum::<u32>(),
        args.pool_fee_bps
    );

    let stop = Arc::new(AtomicBool::new(false));
    let start = std::time::Instant::now();
    let mut last_flush = start;
    let mut last_job = start - Duration::from_secs(60);
    while !stop.load(Ordering::SeqCst) {
        let now = now_unix();
        {
            let mut guard = coord.lock().map_err(|_| "coordinator lock poisoned")?;
            if last_job.elapsed() >= Duration::from_secs(5) {
                let _ = guard.refresh_job(now);
                last_job = std::time::Instant::now();
            }
            guard.promote_payout_changes(now);
            guard.leases.tick(now);
            let _ = guard.sync_payouts(now);
            let queued = guard.pending_payouts.len();
            if queued >= 8
                || (queued > 0
                    && last_flush.elapsed() >= Duration::from_secs(args.flush_interval_seconds))
            {
                let _ = guard.flush_payouts(now);
                last_flush = std::time::Instant::now();
            }
        }
        if let Some(secs) = args.run_for_seconds {
            if start.elapsed() >= Duration::from_secs(secs) {
                break;
            }
        }
        if let Some(path) = &args.shutdown_file {
            if std::path::Path::new(path).exists() {
                break;
            }
        }
        std::thread::sleep(Duration::from_millis(250));
    }
    server.shutdown();
    Ok(())
}

fn run_pins(args: Vec<String>) -> Result<(), String> {
    let mut seq = 1u64;
    let mut valid_until = now_unix() + 30 * 86_400;
    let mut root_seed = [0u8; 32];
    let mut spki_current: Option<[u8; 32]> = None;
    let mut spki_next: Option<[u8; 32]> = None;
    let mut now = now_unix();
    let mut it = args.into_iter();
    while let Some(a) = it.next() {
        let mut next = |n: &str| it.next().ok_or(format!("{n} requires a value"));
        match a.as_str() {
            "--config-sequence" => {
                seq = next("--config-sequence")?.parse().map_err(|_| "bad seq")?
            }
            "--valid-until" => {
                valid_until = next("--valid-until")?
                    .parse()
                    .map_err(|_| "bad valid-until")?
            }
            "--now" => now = next("--now")?.parse().map_err(|_| "bad now")?,
            "--root-seed-hex" => {
                let b = hex::decode(next("--root-seed-hex")?).map_err(|_| "bad root seed hex")?;
                root_seed = b.try_into().map_err(|_| "root seed must be 32 bytes")?;
            }
            "--spki-current" => {
                let b = hex::decode(next("--spki-current")?).map_err(|_| "bad spki hex")?;
                spki_current = Some(b.try_into().map_err(|_| "spki must be 32 bytes")?);
            }
            "--spki-next" => {
                let b = hex::decode(next("--spki-next")?).map_err(|_| "bad spki hex")?;
                spki_next = Some(b.try_into().map_err(|_| "spki must be 32 bytes")?);
            }
            other => return Err(format!("unknown pins option {other}")),
        }
    }
    let current = spki_current.ok_or("--spki-current required")?;
    let next = spki_next.ok_or("--spki-next required")?;
    let root_key = ed25519_dalek::SigningKey::from_bytes(&root_seed);
    let mut m = PinnedManifest {
        config_sequence: seq,
        valid_until,
        min_app_version: "1.0.0".into(),
        network: "devnet".into(),
        root_key_id: "lec-pool-root".into(),
        tls_spki_pins: vec![
            lec_pool::PinEntry {
                epoch: seq,
                spki_sha256: current,
                not_before: now.saturating_sub(3600),
                not_after: now + 30 * 86_400,
            },
            lec_pool::PinEntry {
                epoch: seq + 1,
                spki_sha256: next,
                not_before: now + 14 * 86_400,
                not_after: now + 60 * 86_400,
            },
        ],
        ohttp_hpke_configs: vec![lec_pool::HpkeEntry {
            config_id: 1,
            hpke_key: vec![0xaa; 40],
            not_after: now + 30 * 86_400,
        }],
        gateway_urls: vec!["https://gw1.pool.lemonz.example".into()],
        relay_urls: vec![],
        signature: Vec::new(),
    };
    m.sign(&root_key);
    println!(
        "{}",
        JsonValue::Object(m.to_json().as_object().unwrap().to_vec()).encode()
    );
    Ok(())
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 2 {
        eprintln!("{USAGE}");
        std::process::exit(2);
    }
    match args[1].as_str() {
        "version" | "--version" | "-V" => println!("lec-pool {VERSION}"),
        "help" | "--help" | "-h" => println!("{USAGE}"),
        "serve" => match parse_serve() {
            Ok(a) => {
                if let Err(e) = run_serve(a) {
                    eprintln!("lec-pool: {e}");
                    std::process::exit(1);
                }
            }
            Err(e) => {
                eprintln!("lec-pool: {e}\n{USAGE}");
                std::process::exit(2);
            }
        },
        "pins" => {
            if let Err(e) = run_pins(args[2..].to_vec()) {
                eprintln!("lec-pool pins: {e}");
                std::process::exit(2);
            }
        }
        other => {
            eprintln!("lec-pool: unknown command {other}\n{USAGE}");
            std::process::exit(2);
        }
    }
}
