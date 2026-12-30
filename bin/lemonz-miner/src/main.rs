//! `lemonz-miner` — cross-platform CPU miner (Linux / Windows) for Lemonz Chain.
//!
//! * Polls `getblocktemplate` from local `lemonzd` JSON-RPC.
//! * Solves real Equihash(144,5) `LemonzPoW_144_5` for each nonce and submits blocks.
//! * Accepts only a payout/coinbase **address** (`--coinbase-address`,
//!   `--coinbase_address`, or `--reward-address` alias). Secret key flags
//!   (`--spend-key`, `--view-key`, `--seed`, `--ask`, `--ivk`, `--ovk`, `--qsk`, ...) are
//!   rejected with exit code 2.
//! * Reads the local RPC auth cookie from `--cookie-file` (or `LEMONZD_COOKIE_FILE`);
//!   never logs the cookie or transaction ids.

use lec_json::{parse, JsonValue};
use lec_pow::header::{HEADER_PREFIX_LEN, NONCE_OFFSET};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::{Duration, Instant};

const USAGE: &str = "lemonz-miner --rpc-url http://127.0.0.1:37101 --coinbase-address ADDRESS\n\
  [--threads N] [--cookie-file PATH] [--once] [--nonce-start N] [--benchmark]\n\
  --coinbase-address / --coinbase_address / --reward-address accept ONLY an address.\n\
  Secret key options (--spend-key, --view-key, --seed, --ask, --ivk, --ovk, --qsk) are rejected.";

struct MinerArgs {
    rpc_url: String,
    threads: usize,
    coinbase_address: Option<String>,
    cookie_file: Option<String>,
    once: bool,
    nonce_start: u64,
    benchmark: bool,
    version: bool,
}

fn is_secret_flag(flag: &str) -> bool {
    matches!(
        flag,
        "--spend-key"
            | "--spend_key"
            | "--view-key"
            | "--view_key"
            | "--seed"
            | "--ask"
            | "--ivk"
            | "--ovk"
            | "--qsk"
            | "--secret"
            | "--secret-key"
            | "--private-key"
            | "--sk"
    )
}

fn looks_like_address(s: &str) -> bool {
    if s.is_empty() || s.len() > 4096 || !s.is_ascii() {
        return false;
    }
    if s.bytes()
        .any(|b| b.is_ascii_whitespace() || !(33..=126).contains(&b))
    {
        return false;
    }
    let lower = s.to_ascii_lowercase();
    let prefixes = ["tu1", "tut1", "tud1", "tur1", "zu1", "zut1", "zud1", "zur1"];
    prefixes.iter().any(|p| lower.starts_with(p)) && s.len() >= 16
}

fn parse_args() -> Result<MinerArgs, String> {
    let mut args = MinerArgs {
        rpc_url: "http://127.0.0.1:37101".into(),
        threads: std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1),
        coinbase_address: None,
        cookie_file: std::env::var("LEMONZD_COOKIE_FILE").ok(),
        once: false,
        nonce_start: 0,
        benchmark: false,
        version: false,
    };
    let mut it = std::env::args().skip(1);
    while let Some(arg) = it.next() {
        if is_secret_flag(&arg) {
            return Err(format!(
                "refused secret key option {arg}: lemonz-miner accepts only --coinbase-address"
            ));
        }
        match arg.as_str() {
            "--help" | "-h" => return Err(USAGE.to_string()),
            "--version" | "-V" => args.version = true,
            "--rpc-url" => {
                args.rpc_url = it.next().ok_or("--rpc-url requires a value")?;
            }
            "--threads" => {
                let v = it.next().ok_or("--threads requires a value")?;
                let n: usize = v.parse().map_err(|_| "bad --threads")?;
                args.threads = if n == 0 {
                    std::thread::available_parallelism()
                        .map(|p| p.get())
                        .unwrap_or(1)
                } else {
                    n
                };
            }
            "--coinbase-address" | "--coinbase_address" | "--reward-address"
            | "--reward_address" => {
                let v = it.next().ok_or("address option requires a value")?;
                if !looks_like_address(&v) {
                    return Err("coinbase address is not a valid tu/zu bech32m address".into());
                }
                args.coinbase_address = Some(v);
            }
            "--cookie-file" | "--cookie_file" => {
                args.cookie_file = Some(it.next().ok_or("--cookie-file requires a value")?);
            }
            "--once" => args.once = true,
            "--benchmark" | "--bench" => args.benchmark = true,
            "--nonce-start" | "--nonce_start" => {
                let v = it.next().ok_or("--nonce-start requires a value")?;
                args.nonce_start = v.parse().map_err(|_| "bad --nonce-start")?;
            }
            other => return Err(format!("unknown option: {other}\n{USAGE}")),
        }
    }
    Ok(args)
}

fn parse_http_url(url: &str) -> Result<(String, String), String> {
    let rest = url
        .strip_prefix("http://")
        .ok_or("only http:// loopback RPC is supported")?;
    let (host_port, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    if host_port.is_empty() {
        return Err("missing rpc host".into());
    }
    Ok((host_port.to_string(), path.to_string()))
}

fn http_post_json(url: &str, body: &str, cookie: &str) -> Result<String, String> {
    let (host_port, path) = parse_http_url(url)?;
    let mut stream =
        TcpStream::connect(&host_port).map_err(|e| format!("connect {host_port}: {e}"))?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(15)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(15)));
    let req = format!(
        "POST {path} HTTP/1.1\r\nHost: {host_port}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nAuthorization: Bearer {}\r\nConnection: close\r\n\r\n{}",
        body.len(),
        cookie.trim(),
        body
    );
    stream
        .write_all(req.as_bytes())
        .map_err(|e| format!("write: {e}"))?;
    let mut resp = Vec::new();
    stream
        .read_to_end(&mut resp)
        .map_err(|e| format!("read: {e}"))?;
    let text = String::from_utf8_lossy(&resp).to_string();
    let split = text.find("\r\n\r\n").ok_or("malformed HTTP response")?;
    let headers = &text[..split];
    let body = &text[split + 4..];
    let status_line = headers.lines().next().unwrap_or("");
    if !status_line.contains(" 200 ") {
        return Err(format!("RPC HTTP error: {status_line}"));
    }
    Ok(body.to_string())
}

fn rpc_call(
    url: &str,
    cookie: &str,
    id: u64,
    method: &str,
    params: JsonValue,
) -> Result<JsonValue, String> {
    let req = JsonValue::Object(vec![
        ("jsonrpc".into(), JsonValue::Str("2.0".into())),
        ("id".into(), JsonValue::Int(id as i128)),
        ("method".into(), JsonValue::Str(method.into())),
        ("params".into(), params),
    ]);
    let body = http_post_json(url, &req.encode(), cookie)?;
    let resp = parse(&body).map_err(|e| e.to_string())?;
    if let Some(err) = resp.get("error") {
        let msg = err
            .get("message")
            .and_then(|v| v.as_str())
            .unwrap_or("RPC error");
        let code = err
            .get("data")
            .and_then(|d| d.get("lec_code"))
            .and_then(|v| v.as_str())
            .unwrap_or("");
        return Err(format!("RPC {method} failed: {msg} ({code})"));
    }
    resp.get("result")
        .cloned()
        .ok_or_else(|| "missing RPC result".to_string())
}

fn read_cookie(path: &str) -> Result<String, String> {
    let s = std::fs::read_to_string(path).map_err(|e| format!("cannot read cookie file: {e}"))?;
    let t = s.trim().to_string();
    if t.is_empty() {
        return Err("empty cookie file".into());
    }
    Ok(t)
}

fn benchmark(threads: usize) -> Result<(), String> {
    // Fixed benchmark input with a known valid 144,5 solution (deterministic vector).
    let mut input = b"LemonzPoW_144_5 devnet benchmark input ".to_vec();
    input.extend_from_slice(&0u32.to_le_bytes());
    let t0 = Instant::now();
    let sol = lec_pow::solve_with_threads(&input, threads).map_err(|e| e.to_string())?;
    let elapsed = t0.elapsed();
    let ms = elapsed.as_millis().max(1);
    let sols_per_sec = 1000.0 / (ms as f64);
    let out = JsonValue::Object(vec![
        ("algorithm".into(), JsonValue::Str("equihash-144-5".into())),
        (
            "personalization".into(),
            JsonValue::Str("LemonzPoW_144_5".into()),
        ),
        ("threads".into(), JsonValue::Int(threads as i128)),
        ("elapsed_ms".into(), JsonValue::Int(ms as i128)),
        ("solution_found".into(), JsonValue::Bool(sol.is_some())),
        (
            "solutions_per_second".into(),
            JsonValue::Str(format!("{sols_per_sec:.4}")),
        ),
    ]);
    println!("{}", out.encode());
    Ok(())
}

fn solve_template(
    rpc_url: &str,
    cookie: &str,
    coinbase_address: Option<&str>,
    threads: usize,
    nonce_start: u64,
) -> Result<(u64, String), String> {
    let params = match coinbase_address {
        Some(a) => JsonValue::Object(vec![(
            "coinbase_address".into(),
            JsonValue::Str(a.to_string()),
        )]),
        None => JsonValue::Object(vec![]),
    };
    let tpl = rpc_call(rpc_url, cookie, 1, "getblocktemplate", params)?;
    let height = tpl
        .get("height")
        .and_then(|v| v.as_u64())
        .ok_or("template missing height")?;
    let prefix_hex = tpl
        .get("header_prefix")
        .and_then(|v| v.as_str())
        .ok_or("template missing header_prefix")?;
    let prefix_bytes = hex::decode(prefix_hex).map_err(|_| "bad header_prefix hex")?;
    if prefix_bytes.len() != HEADER_PREFIX_LEN {
        return Err(format!(
            "header_prefix length {} != {HEADER_PREFIX_LEN}",
            prefix_bytes.len()
        ));
    }
    let target_hex = tpl
        .get("target")
        .and_then(|v| v.as_str())
        .ok_or("template missing target")?;
    let target_bytes = hex::decode(target_hex).map_err(|_| "bad target hex")?;
    if target_bytes.len() != 32 {
        return Err("target not 32 bytes".into());
    }
    let mut target = [0u8; 32];
    target.copy_from_slice(&target_bytes);
    let txs: Vec<JsonValue> = tpl
        .get("txs")
        .and_then(|v| v.as_array())
        .map(|a| a.to_vec())
        .unwrap_or_default();

    let mut nonce = nonce_start;
    loop {
        let mut input = prefix_bytes.clone();
        // Zero the 32-byte nonce field, then write the 64-bit nonce LE.
        for b in &mut input[NONCE_OFFSET..NONCE_OFFSET + 32] {
            *b = 0;
        }
        input[NONCE_OFFSET..NONCE_OFFSET + 8].copy_from_slice(&nonce.to_le_bytes());
        let sol = lec_pow::solve_with_threads(&input, threads).map_err(|e| e.to_string())?;
        nonce = nonce.wrapping_add(1);
        if let Some(solution) = sol {
            let pow_hash = lec_pow::pow_hash(&input, &solution);
            if lec_pow::equihash::big_endian_le(&pow_hash, &target) {
                let mut full_header = input.clone();
                full_header.extend_from_slice(&solution);
                let submit_params = JsonValue::Object(vec![
                    ("header".into(), JsonValue::Str(hex::encode(&full_header))),
                    ("txs".into(), JsonValue::Array(txs.clone())),
                ]);
                match rpc_call(rpc_url, cookie, 2, "submitblock", submit_params) {
                    Ok(res) => {
                        let accepted = res
                            .get("accepted")
                            .and_then(|v| v.as_bool())
                            .unwrap_or(false);
                        if accepted {
                            let hash = res.get("hash").and_then(|v| v.as_str()).unwrap_or("");
                            return Ok((height, hash.to_string()));
                        }
                        return Err("submitblock rejected".into());
                    }
                    Err(e) => {
                        // Stale template/prev hash: caller will fetch a fresh template.
                        return Err(e);
                    }
                }
            }
        }
    }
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
        println!("lemonz-miner 0.1.0-phase-b");
        return;
    }
    if args.benchmark {
        if let Err(e) = benchmark(args.threads) {
            eprintln!("{e}");
            std::process::exit(1);
        }
        return;
    }
    let Some(cookie_file) = args.cookie_file.as_deref() else {
        eprintln!("--cookie-file (or LEMONZD_COOKIE_FILE) is required for authenticated local RPC");
        std::process::exit(2);
    };
    let cookie = match read_cookie(cookie_file) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("{e}");
            std::process::exit(2);
        }
    };
    let coinbase = args.coinbase_address.as_deref();
    let mut nonce = args.nonce_start;
    loop {
        match solve_template(&args.rpc_url, &cookie, coinbase, args.threads, nonce) {
            Ok((height, hash)) => {
                // Never log txids/cookies; height and block hash only.
                println!("mined height={height} hash={hash}");
                if args.once {
                    break;
                }
                nonce = nonce.wrapping_add(1);
            }
            Err(e) => {
                eprintln!("miner: {e}");
                if args.once {
                    std::process::exit(1);
                }
                std::thread::sleep(Duration::from_secs(2));
            }
        }
    }
}
