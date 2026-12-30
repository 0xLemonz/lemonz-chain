//! Loopback-only JSON-RPC HTTP server with mandatory auth cookie file.
//!
//! * Bind is forced to loopback (default `127.0.0.1:<network.rpc_port()>`).
//! * On start, a 32-byte random token is written to `<data_dir>/rpc.cookie` with mode
//!   `0600` on Unix (best effort ACL default on Windows), and removed on clean shutdown
//!   (DROP / `shutdown()`).
//! * Every request must carry `Authorization: Bearer <cookie>`.
//! * No request bodies, txids or cookie values are logged.

use crate::error::NodeError;
use crate::node::{now_unix, BlockTemplate, Node};
use crate::tx_codec::{decode_tx_hex, decode_txs, encode_tx_hex};
use lec_json::{parse, JsonValue};
use lec_pow::header::BlockHeader;
use std::fs::OpenOptions;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

/// Local RPC server handle. Dropping it stops the accept loop and removes the cookie.
pub struct RpcServer {
    pub bind: SocketAddr,
    pub cookie_path: PathBuf,
    token: String,
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl RpcServer {
    /// Start the loopback RPC server in a background thread.
    pub fn start(
        bind: SocketAddr,
        cookie_path: PathBuf,
        node: Arc<Mutex<Node>>,
    ) -> Result<Self, NodeError> {
        if !bind.ip().is_loopback() {
            return Err(NodeError::RpcBindNotLoopback);
        }
        let token = generate_token()?;
        write_cookie_file(&cookie_path, &token)?;
        let listener = TcpListener::bind(bind).map_err(|e| NodeError::Io(e.to_string()))?;
        let actual_bind = listener
            .local_addr()
            .map_err(|e| NodeError::Io(e.to_string()))?;
        listener
            .set_nonblocking(true)
            .map_err(|e| NodeError::Io(e.to_string()))?;
        let stop = Arc::new(AtomicBool::new(false));
        let stop_thread = stop.clone();
        let token_thread = token.clone();
        let handle = std::thread::Builder::new()
            .name("lemonzd-rpc".into())
            .spawn(move || {
                while !stop_thread.load(Ordering::SeqCst) {
                    match listener.accept() {
                        Ok((stream, _addr)) => {
                            let _ = handle_connection(stream, &node, &token_thread);
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                            std::thread::sleep(Duration::from_millis(20));
                        }
                        Err(_) => std::thread::sleep(Duration::from_millis(50)),
                    }
                }
            })
            .map_err(|e| NodeError::Io(e.to_string()))?;
        Ok(RpcServer {
            bind: actual_bind,
            cookie_path,
            token,
            stop,
            handle: Some(handle),
        })
    }

    /// Stop the server cleanly, join the thread, and remove the cookie file.
    pub fn shutdown(mut self) {
        self.stop_and_cleanup();
    }

    fn stop_and_cleanup(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
        let _ = std::fs::remove_file(&self.cookie_path);
    }

    /// Read the cookie token (tests/in-process miner).
    pub fn token(&self) -> &str {
        &self.token
    }
}

impl Drop for RpcServer {
    fn drop(&mut self) {
        self.stop_and_cleanup();
    }
}

fn generate_token() -> Result<String, NodeError> {
    let mut bytes = [0u8; 32];
    getrandom::getrandom(&mut bytes).map_err(|e| NodeError::Io(e.to_string()))?;
    Ok(hex::encode(bytes))
}

fn write_cookie_file(path: &Path, token: &str) -> Result<(), NodeError> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| NodeError::Io(e.to_string()))?;
    }
    let mut opts = OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(path).map_err(|e| NodeError::Io(e.to_string()))?;
    f.write_all(token.as_bytes())
        .and_then(|_| f.write_all(b"\n"))
        .and_then(|_| f.sync_all())
        .map_err(|e| NodeError::Io(e.to_string()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for i in 0..a.len() {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

fn read_cookie(path: &Path) -> Result<String, NodeError> {
    let s = std::fs::read_to_string(path).map_err(|e| NodeError::Io(e.to_string()))?;
    Ok(s.trim().to_string())
}

fn handle_connection(
    mut stream: TcpStream,
    node: &Arc<Mutex<Node>>,
    token: &str,
) -> Result<(), NodeError> {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
    let mut buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 2048];
    let header_end = loop {
        if let Some(pos) = find_subslice(&buf, b"\r\n\r\n") {
            break pos;
        }
        if buf.len() > 65_536 {
            write_http(
                &mut stream,
                431,
                &error_json_value(&JsonValue::Null, -32600, "headers too large", "E-0903").encode(),
            )?;
            return Ok(());
        }
        let n = stream
            .read(&mut tmp)
            .map_err(|e| NodeError::Io(e.to_string()))?;
        if n == 0 {
            return Ok(());
        }
        buf.extend_from_slice(&tmp[..n]);
    };
    let header_text = String::from_utf8_lossy(&buf[..header_end]).to_string();
    let mut lines = header_text.lines();
    let Some(request_line) = lines.next() else {
        write_http(
            &mut stream,
            400,
            &error_json_value(&JsonValue::Null, -32700, "bad request", "E-0903").encode(),
        )?;
        return Ok(());
    };
    let parts: Vec<&str> = request_line.split_whitespace().collect();
    if parts.len() < 2 || parts[0] != "POST" {
        write_http(
            &mut stream,
            405,
            &error_json_value(&JsonValue::Null, -32600, "POST only", "E-0903").encode(),
        )?;
        return Ok(());
    }
    let mut headers = std::collections::HashMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }
    let content_len = headers
        .get("content-length")
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(0);
    if content_len > 131_072 {
        write_http(
            &mut stream,
            413,
            &error_json_value(&JsonValue::Null, -32600, "body too large", "E-0903").encode(),
        )?;
        return Ok(());
    }
    let body_start = header_end + 4;
    while buf.len() < body_start + content_len {
        let n = stream
            .read(&mut tmp)
            .map_err(|e| NodeError::Io(e.to_string()))?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&tmp[..n]);
    }
    if buf.len() < body_start + content_len {
        write_http(
            &mut stream,
            400,
            &error_json_value(&JsonValue::Null, -32700, "truncated body", "E-0903").encode(),
        )?;
        return Ok(());
    }
    let body = &buf[body_start..body_start + content_len];

    // Mandatory auth cookie check.
    let auth_ok = headers
        .get("authorization")
        .map(|h| {
            h.strip_prefix("Bearer ")
                .map(|got| constant_time_eq(got.as_bytes(), token.as_bytes()))
                .unwrap_or(false)
        })
        .unwrap_or(false);
    if !auth_ok {
        write_http(
            &mut stream,
            401,
            &error_json_value(&JsonValue::Null, -32001, "unauthorized", "E-0901").encode(),
        )?;
        return Ok(());
    }

    let body_str = match std::str::from_utf8(body) {
        Ok(s) => s,
        Err(_) => {
            write_http(
                &mut stream,
                400,
                &error_json_value(&JsonValue::Null, -32700, "invalid utf8", "E-0903").encode(),
            )?;
            return Ok(());
        }
    };
    let request = match parse(body_str) {
        Ok(v) => v,
        Err(_) => {
            write_http(
                &mut stream,
                400,
                &error_json_value(&JsonValue::Null, -32700, "parse error", "E-0903").encode(),
            )?;
            return Ok(());
        }
    };
    let response = dispatch_json_rpc(node, &request);
    write_http(&mut stream, 200, &response.encode())
}

fn write_http(stream: &mut TcpStream, status: u16, body: &str) -> Result<(), NodeError> {
    let reason = match status {
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        405 => "Method Not Allowed",
        413 => "Payload Too Large",
        431 => "Request Header Fields Too Large",
        _ => "Error",
    };
    let head = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream
        .write_all(head.as_bytes())
        .and_then(|_| stream.write_all(body.as_bytes()))
        .and_then(|_| stream.flush())
        .map_err(|e| NodeError::Io(e.to_string()))
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn error_json_value(id: &JsonValue, code: i128, message: &str, lec_code: &str) -> JsonValue {
    JsonValue::Object(vec![
        ("jsonrpc".into(), JsonValue::Str("2.0".into())),
        ("id".into(), id.clone()),
        (
            "error".into(),
            JsonValue::Object(vec![
                ("code".into(), JsonValue::Int(code)),
                ("message".into(), JsonValue::Str(message.into())),
                (
                    "data".into(),
                    JsonValue::Object(vec![("lec_code".into(), JsonValue::Str(lec_code.into()))]),
                ),
            ]),
        ),
    ])
}

fn result_json_value(id: &JsonValue, result: JsonValue) -> JsonValue {
    JsonValue::Object(vec![
        ("jsonrpc".into(), JsonValue::Str("2.0".into())),
        ("id".into(), id.clone()),
        ("result".into(), result),
    ])
}

fn dispatch_json_rpc(node: &Arc<Mutex<Node>>, req: &JsonValue) -> JsonValue {
    let id = req.get("id").cloned().unwrap_or(JsonValue::Null);
    if req.as_object().is_none() {
        return error_json_value(&id, -32600, "invalid request", "E-0903");
    }
    if req.get("jsonrpc").and_then(|v| v.as_str()) != Some("2.0") {
        return error_json_value(&id, -32600, "jsonrpc must be 2.0", "E-0903");
    }
    let Some(method) = req.get("method").and_then(|v| v.as_str()) else {
        return error_json_value(&id, -32600, "missing method", "E-0903");
    };
    let params = req.get("params").cloned().unwrap_or(JsonValue::Null);
    let mut guard = match node.lock() {
        Ok(g) => g,
        Err(_) => return error_json_value(&id, -32000, "node lock poisoned", "E-0905"),
    };
    let outcome: Result<JsonValue, NodeError> = match method {
        "getinfo" | "lec_getInfo" => Ok(info_json(&guard)),
        "getblocktemplate" | "lec_getMiningTemplate" => {
            let payout = extract_address_param(&params);
            guard.get_block_template(payout).map(|t| template_json(&t))
        }
        "submitblock" | "lec_submitBlock" => submit_block_rpc(&mut guard, &params),
        "getblock" | "lec_getBlock" => get_block_rpc(&guard, &params),
        "sendrawtransaction" | "lec_sendRawTransaction" => send_tx_rpc(&mut guard, &params),
        "getfinality" | "lec_getFinality" => get_finality_rpc(&guard, &params),
        "getturnstile" | "lec_getTurnstile" => Ok(get_turnstile_rpc(&guard)),
        "getrawmempool" | "lec_getRawMempool" => Ok(get_raw_mempool_rpc(&guard)),
        "getmempoolinfo" | "lec_getMempoolInfo" => Ok(get_mempool_info_rpc(&guard)),
        "getindexdata" | "lec_getIndexData" => get_index_data_rpc(&guard, &params),
        _ => Err(NodeError::InvalidRequest("unknown method")),
    };
    match outcome {
        Ok(v) => result_json_value(&id, v),
        Err(e) => {
            let code = match e {
                NodeError::InvalidRequest(_) => -32602,
                _ => -32000,
            };
            error_json_value(&id, code, &e.to_string(), e.code())
        }
    }
}

fn extract_address_param(params: &JsonValue) -> Option<String> {
    let s = match params {
        JsonValue::Object(_) => params
            .get("coinbase_address")
            .or_else(|| params.get("payout_address"))
            .and_then(|v| v.as_str()),
        JsonValue::Array(a) => a.first().and_then(|v| v.as_str()),
        _ => None,
    }?;
    Some(s.to_string())
}

fn info_json(node: &Node) -> JsonValue {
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
    JsonValue::Object(fields)
}

fn template_json(t: &BlockTemplate) -> JsonValue {
    let txs = t
        .txs_hex
        .iter()
        .map(|s| JsonValue::Str(s.clone()))
        .collect();
    JsonValue::Object(vec![
        ("height".into(), JsonValue::Int(t.height as i128)),
        ("epoch".into(), JsonValue::Int(t.epoch as i128)),
        ("timestamp".into(), JsonValue::Int(t.timestamp as i128)),
        ("target".into(), JsonValue::Str(hex::encode(t.target))),
        ("prev_hash".into(), JsonValue::Str(hex::encode(t.prev_hash))),
        (
            "header_prefix".into(),
            JsonValue::Str(hex::encode(&t.header_prefix)),
        ),
        (
            "nonce_offset".into(),
            JsonValue::Int(t.nonce_offset as i128),
        ),
        ("txs".into(), JsonValue::Array(txs)),
        (
            "payout_address".into(),
            match &t.payout_address {
                Some(s) => JsonValue::Str(s.clone()),
                None => JsonValue::Null,
            },
        ),
        ("subsidy_lem".into(), JsonValue::Int(t.subsidy_lem as i128)),
        ("bft_to_lockbox".into(), JsonValue::Bool(t.bft_to_lockbox)),
    ])
}

fn submit_block_rpc(node: &mut Node, params: &JsonValue) -> Result<JsonValue, NodeError> {
    let header_hex = match params {
        JsonValue::Object(_) => params
            .get("header")
            .and_then(|v| v.as_str())
            .ok_or(NodeError::InvalidRequest("missing header"))?,
        JsonValue::Array(a) => a
            .first()
            .and_then(|v| v.as_str())
            .ok_or(NodeError::InvalidRequest("missing header"))?,
        _ => return Err(NodeError::InvalidRequest("missing header")),
    };
    let header_bytes =
        hex::decode(header_hex).map_err(|_| NodeError::InvalidRequest("invalid header hex"))?;
    let header = BlockHeader::from_bytes(&header_bytes)?;
    let tx_values: Vec<&str> = match params {
        JsonValue::Object(_) => params
            .get("txs")
            .and_then(|v| v.as_array())
            .map(|a| a.iter().filter_map(|v| v.as_str()).collect())
            .unwrap_or_default(),
        JsonValue::Array(a) => a
            .get(1)
            .and_then(|v| v.as_array())
            .map(|arr| arr.iter().filter_map(|v| v.as_str()).collect())
            .unwrap_or_default(),
        _ => Vec::new(),
    };
    let mut txs = Vec::with_capacity(tx_values.len());
    for s in tx_values {
        txs.push(decode_tx_hex(s)?);
    }
    let res = node.submit_block(&header, txs)?;
    Ok(JsonValue::Object(vec![
        ("accepted".into(), JsonValue::Bool(res.accepted)),
        ("height".into(), JsonValue::Int(res.height as i128)),
        ("hash".into(), JsonValue::Str(hex::encode(res.hash))),
        ("pow_hash".into(), JsonValue::Str(hex::encode(res.pow_hash))),
        ("tx_count".into(), JsonValue::Int(res.tx_count as i128)),
        (
            "subsidy_lem".into(),
            JsonValue::Int(res.subsidy_lem as i128),
        ),
    ]))
}

fn get_block_rpc(node: &Node, params: &JsonValue) -> Result<JsonValue, NodeError> {
    let first = match params {
        JsonValue::Object(_) => params
            .get("height")
            .or_else(|| params.get("hash"))
            .ok_or(NodeError::InvalidRequest("missing height/hash"))?,
        JsonValue::Array(a) => a
            .first()
            .ok_or(NodeError::InvalidRequest("missing height/hash"))?,
        _ => return Err(NodeError::InvalidRequest("missing height/hash")),
    };
    let stored = if let Some(h) = first.as_u64() {
        node.storage.block_by_height(h)
    } else if let Some(s) = first.as_str() {
        let bytes = hex::decode(s).map_err(|_| NodeError::InvalidRequest("bad hash hex"))?;
        if bytes.len() != 32 {
            return Err(NodeError::InvalidRequest("hash must be 32 bytes"));
        }
        let mut hash = [0u8; 32];
        hash.copy_from_slice(&bytes);
        node.storage.block_by_hash(&hash)
    } else {
        return Err(NodeError::InvalidRequest("height/hash type"));
    };
    let Some(block) = stored else {
        return Err(NodeError::InvalidRequest("block not found"));
    };
    let header = BlockHeader::from_bytes(&block.header_bytes)?;
    let txs = decode_txs(&block.body_bytes)?;
    let txids = txs
        .iter()
        .map(|tx| JsonValue::Str(hex::encode(tx.txid)))
        .collect();
    let tx_hex = txs
        .iter()
        .map(|tx| JsonValue::Str(encode_tx_hex(tx)))
        .collect();
    Ok(JsonValue::Object(vec![
        ("height".into(), JsonValue::Int(header.height as i128)),
        ("epoch".into(), JsonValue::Int(header.epoch as i128)),
        ("hash".into(), JsonValue::Str(hex::encode(block.hash))),
        (
            "prev_hash".into(),
            JsonValue::Str(hex::encode(header.prev_hash)),
        ),
        ("timestamp".into(), JsonValue::Int(header.timestamp as i128)),
        ("target".into(), JsonValue::Str(hex::encode(header.target))),
        ("nonce".into(), JsonValue::Str(hex::encode(header.nonce))),
        (
            "solution".into(),
            JsonValue::Str(hex::encode(&header.equihash_solution)),
        ),
        (
            "tx_commitment".into(),
            JsonValue::Str(hex::encode(header.tx_commitment)),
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
            "chainwork".into(),
            JsonValue::Str(block.chainwork.to_string()),
        ),
        ("txids".into(), JsonValue::Array(txids)),
        ("txs".into(), JsonValue::Array(tx_hex)),
    ]))
}

fn send_tx_rpc(node: &mut Node, params: &JsonValue) -> Result<JsonValue, NodeError> {
    let tx_hex = match params {
        JsonValue::Str(s) => s.as_str(),
        JsonValue::Array(a) => a
            .first()
            .and_then(|v| v.as_str())
            .ok_or(NodeError::InvalidRequest("missing tx hex"))?,
        JsonValue::Object(_) => params
            .get("tx")
            .or_else(|| params.get("raw"))
            .and_then(|v| v.as_str())
            .ok_or(NodeError::InvalidRequest("missing tx hex"))?,
        _ => return Err(NodeError::InvalidRequest("missing tx hex")),
    };
    let tx = decode_tx_hex(tx_hex)?;
    let txid = node.send_raw_transaction(tx)?;
    Ok(JsonValue::Str(hex::encode(txid)))
}

fn get_finality_rpc(node: &Node, params: &JsonValue) -> Result<JsonValue, NodeError> {
    let epoch = match params {
        JsonValue::Object(_) => params.get("epoch").and_then(|v| v.as_u32()),
        JsonValue::Array(a) => a.first().and_then(|v| v.as_u32()),
        _ => None,
    };
    if let Some(e) = epoch {
        let Some(cert) = node.finality.certificates.get(&e) else {
            return Ok(JsonValue::Null);
        };
        let sigs = cert
            .signatures
            .iter()
            .map(|s| {
                JsonValue::Object(vec![
                    (
                        "validator_index".into(),
                        JsonValue::Int(s.validator_index as i128),
                    ),
                    ("sig".into(), JsonValue::Str(hex::encode(s.sig))),
                ])
            })
            .collect();
        return Ok(JsonValue::Object(vec![
            ("epoch".into(), JsonValue::Int(cert.epoch as i128)),
            ("round".into(), JsonValue::Int(cert.round as i128)),
            (
                "checkpoint_height".into(),
                JsonValue::Int(cert.checkpoint_height as i128),
            ),
            (
                "checkpoint_hash".into(),
                JsonValue::Str(hex::encode(cert.checkpoint_hash)),
            ),
            (
                "parent_finalized_hash".into(),
                JsonValue::Str(hex::encode(cert.parent_finalized_hash)),
            ),
            (
                "validator_set_root".into(),
                JsonValue::Str(hex::encode(cert.validator_set_root)),
            ),
            (
                "signer_bitmap".into(),
                JsonValue::Str(format!("{:016x}", cert.signer_bitmap)),
            ),
            (
                "vote_digest".into(),
                JsonValue::Str(hex::encode(cert.vote_digest)),
            ),
            (
                "aggregate_sig".into(),
                JsonValue::Str(hex::encode(cert.aggregate_sig)),
            ),
            ("signatures".into(), JsonValue::Array(sigs)),
        ]));
    }
    let finalized = match &node.finality.finalized {
        Some(f) => JsonValue::Object(vec![
            ("epoch".into(), JsonValue::Int(f.epoch as i128)),
            ("height".into(), JsonValue::Int(f.height as i128)),
            ("hash".into(), JsonValue::Str(hex::encode(f.hash))),
            (
                "parent_finalized_hash".into(),
                JsonValue::Str(hex::encode(f.parent_finalized_hash)),
            ),
            (
                "validator_set_root".into(),
                JsonValue::Str(hex::encode(f.validator_set_root)),
            ),
            (
                "certificate_digest".into(),
                JsonValue::Str(hex::encode(f.certificate_digest)),
            ),
        ]),
        None => JsonValue::Null,
    };
    Ok(JsonValue::Object(vec![
        ("finalized".into(), finalized),
        (
            "bootstrap_active".into(),
            JsonValue::Bool(
                node.finality
                    .policy
                    .is_bootstrap_epoch(node.state.tip_height as u32 / 60),
            ),
        ),
        (
            "bootstrap_end_epoch".into(),
            JsonValue::Int(node.finality.policy.bootstrap_end_epoch as i128),
        ),
        (
            "bootstrap_handed_off".into(),
            JsonValue::Bool(node.finality.policy.handed_off),
        ),
        (
            "quorum".into(),
            JsonValue::Int(node.finality.policy.quorum_for(
                node.state.tip_height as u32 / 60,
                node.bonded_validator_count(node.state.tip_height as u32 / 60),
            ) as i128),
        ),
    ]))
}

fn get_turnstile_rpc(node: &Node) -> JsonValue {
    let t = &node.state.turnstile;
    let invariant_ok = t.invariant().is_ok();
    JsonValue::Object(vec![
        ("height".into(), JsonValue::Int(t.height as i128)),
        ("epoch".into(), JsonValue::Int(t.epoch as i128)),
        (
            "transparent_supply".into(),
            JsonValue::Str(t.transparent_supply.to_string()),
        ),
        (
            "shielded_pool_supply".into(),
            JsonValue::Str(t.shielded_pool_supply.to_string()),
        ),
        (
            "lockbox_supply".into(),
            JsonValue::Str(t.lockbox_supply.to_string()),
        ),
        (
            "total_supply".into(),
            JsonValue::Str(t.total_supply.to_string()),
        ),
        (
            "cumulative_issuance".into(),
            JsonValue::Str(t.cumulative_issuance.to_string()),
        ),
        (
            "cumulative_fees".into(),
            JsonValue::Str(t.cumulative_fees.to_string()),
        ),
        (
            "turnstile_root".into(),
            JsonValue::Str(hex::encode(t.turnstile_root)),
        ),
        (
            "epoch_enc_key_commitment".into(),
            JsonValue::Str(hex::encode(t.epoch_enc_key_commitment)),
        ),
        ("invariant_ok".into(), JsonValue::Bool(invariant_ok)),
        ("timestamp".into(), JsonValue::Int(now_unix() as i128)),
    ])
}

fn get_raw_mempool_rpc(node: &Node) -> JsonValue {
    // Strictly public fluffed mempool only: stempool has no RPC path.
    JsonValue::Array(
        node.mempool
            .iter()
            .map(|tx| JsonValue::Str(hex::encode(tx.txid)))
            .collect(),
    )
}

fn get_mempool_info_rpc(node: &Node) -> JsonValue {
    let (count, bytes) = node.public_mempool_stats();
    JsonValue::Object(vec![
        ("size".into(), JsonValue::Int(count as i128)),
        ("bytes".into(), JsonValue::Int(bytes as i128)),
        ("loaded".into(), JsonValue::Bool(true)),
    ])
}

fn parse_height_param(params: &JsonValue) -> Option<u64> {
    match params {
        JsonValue::Object(_) => params.get("height").and_then(|v| v.as_u64()),
        JsonValue::Array(a) => a.first().and_then(|v| v.as_u64()),
        JsonValue::Int(v) => u64::try_from(*v).ok(),
        _ => None,
    }
}

fn get_index_data_rpc(node: &Node, params: &JsonValue) -> Result<JsonValue, NodeError> {
    let height = parse_height_param(params).unwrap_or(node.state.tip_height);
    let d = node.index_block_data(height)?;
    Ok(index_data_json(&d))
}

pub fn index_data_json(d: &crate::node::IndexBlockData) -> JsonValue {
    let txs = d
        .txs
        .iter()
        .map(|tx| JsonValue::Str(encode_tx_hex(tx)))
        .collect();
    let subtrees = d
        .subtree_roots
        .iter()
        .map(|sr| {
            JsonValue::Object(vec![
                ("pool_id".into(), JsonValue::Int(sr.pool_id as i128)),
                (
                    "subtree_index".into(),
                    JsonValue::Int(sr.subtree_index as i128),
                ),
                ("root".into(), JsonValue::Str(hex::encode(sr.root))),
                (
                    "completing_height".into(),
                    JsonValue::Int(sr.completing_height as i128),
                ),
                (
                    "completing_hash".into(),
                    JsonValue::Str(hex::encode(sr.completing_hash)),
                ),
                ("leaf_count".into(), JsonValue::Int(sr.leaf_count as i128)),
            ])
        })
        .collect();
    let t = &d.turnstile;
    let turnstile = JsonValue::Object(vec![
        (
            "transparent_supply".into(),
            JsonValue::Str(t.transparent_supply.to_string()),
        ),
        (
            "shielded_pool_supply".into(),
            JsonValue::Str(t.shielded_pool_supply.to_string()),
        ),
        (
            "lockbox_supply".into(),
            JsonValue::Str(t.lockbox_supply.to_string()),
        ),
        (
            "total_supply".into(),
            JsonValue::Str(t.total_supply.to_string()),
        ),
        (
            "cumulative_issuance".into(),
            JsonValue::Str(t.cumulative_issuance.to_string()),
        ),
        (
            "cumulative_fees".into(),
            JsonValue::Str(t.cumulative_fees.to_string()),
        ),
        (
            "epoch_enc_key_commitment".into(),
            JsonValue::Str(hex::encode(t.epoch_enc_key_commitment)),
        ),
        (
            "turnstile_root".into(),
            JsonValue::Str(hex::encode(t.turnstile_root)),
        ),
        ("height".into(), JsonValue::Int(t.height as i128)),
        ("epoch".into(), JsonValue::Int(t.epoch as i128)),
    ]);
    let fee = JsonValue::Object(vec![
        ("step".into(), JsonValue::Int(d.fee_schedule.step() as i128)),
        (
            "marginal_fee_lem".into(),
            JsonValue::Int(d.fee_schedule.marginal_fee_lem() as i128),
        ),
        (
            "blocks_in_interval".into(),
            JsonValue::Int(d.fee_schedule.blocks_in_interval() as i128),
        ),
    ]);
    let finalized = match &d.finalized_record {
        Some(f) => JsonValue::Object(vec![
            ("epoch".into(), JsonValue::Int(f.epoch as i128)),
            ("height".into(), JsonValue::Int(f.height as i128)),
            ("hash".into(), JsonValue::Str(hex::encode(f.hash))),
            (
                "certificate_digest".into(),
                JsonValue::Str(hex::encode(f.certificate_digest)),
            ),
        ]),
        None => JsonValue::Null,
    };
    JsonValue::Object(vec![
        ("height".into(), JsonValue::Int(d.height as i128)),
        (
            "header".into(),
            JsonValue::Str(hex::encode(&d.header_bytes)),
        ),
        ("hash".into(), JsonValue::Str(hex::encode(d.hash))),
        ("prev_hash".into(), JsonValue::Str(hex::encode(d.prev_hash))),
        ("timestamp".into(), JsonValue::Int(d.timestamp as i128)),
        ("epoch".into(), JsonValue::Int(d.epoch as i128)),
        (
            "tx_commitment".into(),
            JsonValue::Str(hex::encode(d.tx_commitment)),
        ),
        ("note_root".into(), JsonValue::Str(hex::encode(d.note_root))),
        (
            "nullifier_root".into(),
            JsonValue::Str(hex::encode(d.nullifier_root)),
        ),
        (
            "turnstile_root".into(),
            JsonValue::Str(hex::encode(d.turnstile_root)),
        ),
        (
            "value_pools_root".into(),
            JsonValue::Str(hex::encode(d.value_pools_root)),
        ),
        (
            "validator_set_root".into(),
            JsonValue::Str(hex::encode(d.validator_set_root)),
        ),
        (
            "subtree_roots_digest".into(),
            JsonValue::Str(hex::encode(d.subtree_roots_digest)),
        ),
        (
            "finalized_epoch".into(),
            JsonValue::Int(d.finalized_epoch as i128),
        ),
        (
            "finalized_hash".into(),
            JsonValue::Str(hex::encode(d.finalized_hash)),
        ),
        (
            "note_tree_size".into(),
            JsonValue::Int(d.note_tree_size as i128),
        ),
        (
            "nullifier_tree_size".into(),
            JsonValue::Int(d.nullifier_tree_size as i128),
        ),
        ("txs".into(), JsonValue::Array(txs)),
        ("subtree_roots".into(), JsonValue::Array(subtrees)),
        ("turnstile".into(), turnstile),
        (
            "turnstile_blob".into(),
            JsonValue::Str(hex::encode(d.turnstile.snapshot_bytes())),
        ),
        ("fee_schedule".into(), fee),
        (
            "fee_schedule_blob".into(),
            JsonValue::Str(hex::encode(d.fee_schedule.snapshot_bytes())),
        ),
        ("finalized_record".into(), finalized),
    ])
}

/// Read a cookie file (exported for miner/tests).
pub fn load_cookie(path: &Path) -> Result<String, NodeError> {
    read_cookie(path)
}

/// Re-export for tests that need the exact loopback check.
pub fn is_loopback_bind(bind: &SocketAddr) -> bool {
    bind.ip().is_loopback()
}

// Keep `lec_json` path used by external tests.
pub use lec_json as json;
