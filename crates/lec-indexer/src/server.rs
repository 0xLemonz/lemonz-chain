//! Indexer HTTP REST + OHTTP gateway (strictly stateless: no cookies, no client IP
//! logging, no `X-Forwarded-For` echo). Every response carries `Cache-Control: no-store`.

use crate::error::IndexError;
use crate::model::{
    BlockRecord, CompactAction, CompactBlock, CompactTx, FinalityState, NullifierEntry, Provenance,
    SnapshotInfo, SubtreeRootEntry, TxRecord, COMPACT_PAGE_MAX,
};
use crate::store::IndexStore;
use lec_json::JsonValue;
use lec_net::ohttp::{OhttpGateway, OhttpHttpRequest, OhttpHttpResponse, OhttpKeyBundle};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

pub struct IndexerServer {
    pub bind: SocketAddr,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl IndexerServer {
    /// Start the indexer HTTP server on `bind` (tests use loopback ephemeral ports).
    /// `ohttp_bundle` supplies the pinned OHTTP key config; `gateway` is derived from it.
    pub fn start(
        bind: SocketAddr,
        store: Arc<Mutex<IndexStore>>,
        ohttp_bundle: OhttpKeyBundle,
    ) -> Result<Self, IndexError> {
        let gateway = Arc::new(OhttpGateway::new(ohttp_bundle)?);
        let listener = TcpListener::bind(bind).map_err(|e| IndexError::Http(e.to_string()))?;
        let actual = listener
            .local_addr()
            .map_err(|e| IndexError::Http(e.to_string()))?;
        listener
            .set_nonblocking(true)
            .map_err(|e| IndexError::Http(e.to_string()))?;
        let stop = Arc::new(AtomicBool::new(false));
        let stop_thread = stop.clone();
        let thread = std::thread::Builder::new()
            .name("lec-indexer-http".into())
            .spawn(move || {
                while !stop_thread.load(Ordering::SeqCst) {
                    match listener.accept() {
                        Ok((stream, _peer)) => {
                            // Deliberately do not store/log the peer address.
                            let _ = handle_connection(stream, &store, &gateway);
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                            std::thread::sleep(Duration::from_millis(15));
                        }
                        Err(_) => std::thread::sleep(Duration::from_millis(40)),
                    }
                }
            })
            .map_err(|e| IndexError::Http(e.to_string()))?;
        Ok(IndexerServer {
            bind: actual,
            stop,
            thread: Some(thread),
        })
    }

    pub fn shutdown(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(h) = self.thread.take() {
            let _ = h.join();
        }
    }
}

impl Drop for IndexerServer {
    fn drop(&mut self) {
        self.shutdown();
    }
}

struct RouteResult {
    status: u16,
    content_type: &'static str,
    body: Vec<u8>,
    snapshot: Option<(u64, String)>,
    provenance: &'static str,
    finality_state: Option<&'static str>,
}

impl RouteResult {
    fn json(
        status: u16,
        value: JsonValue,
        snapshot: Option<SnapshotInfo>,
        fs: Option<FinalityState>,
    ) -> Self {
        let snap_header = snapshot.as_ref().map(|s| (s.height, hex::encode(s.hash)));
        let provenance = snapshot
            .as_ref()
            .map(|s| s.provenance.as_str())
            .unwrap_or("state");
        RouteResult {
            status,
            content_type: "application/json",
            body: value.encode().into_bytes(),
            snapshot: snap_header,
            provenance,
            finality_state: fs.map(FinalityState::as_str),
        }
    }

    fn error(status: u16, error: &IndexError) -> Self {
        let body = JsonValue::Object(vec![
            ("ok".into(), JsonValue::Bool(false)),
            (
                "error".into(),
                JsonValue::Object(vec![
                    ("lec_code".into(), JsonValue::Str(error.code().into())),
                    ("message".into(), JsonValue::Str(error.to_string())),
                ]),
            ),
        ]);
        RouteResult::json(status, body, None, None)
    }
}

fn handle_connection(
    mut stream: TcpStream,
    store: &Arc<Mutex<IndexStore>>,
    gateway: &Arc<OhttpGateway>,
) -> Result<(), IndexError> {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));
    let mut buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 4096];
    let header_end = loop {
        if let Some(p) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break p;
        }
        if buf.len() > 65_536 {
            write_response(
                &mut stream,
                &RouteResult::error(
                    431,
                    &IndexError::InvalidArgument("headers too large".into()),
                ),
            )?;
            return Ok(());
        }
        let n = stream
            .read(&mut tmp)
            .map_err(|e| IndexError::Http(e.to_string()))?;
        if n == 0 {
            return Ok(());
        }
        buf.extend_from_slice(&tmp[..n]);
    };
    let head = String::from_utf8_lossy(&buf[..header_end]).to_string();
    let mut lines = head.lines();
    let Some(request_line) = lines.next() else {
        write_response(
            &mut stream,
            &RouteResult::error(
                400,
                &IndexError::InvalidArgument("empty request line".into()),
            ),
        )?;
        return Ok(());
    };
    let parts: Vec<&str> = request_line.split_whitespace().collect();
    if parts.len() < 2 {
        write_response(
            &mut stream,
            &RouteResult::error(
                400,
                &IndexError::InvalidArgument("malformed request".into()),
            ),
        )?;
        return Ok(());
    }
    let method = parts[0].to_string();
    let path = parts[1].to_string();
    let mut content_len = 0usize;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("content-length") {
                content_len = v.trim().parse::<usize>().unwrap_or(0);
            }
        }
    }
    // Only POST /ohttp may carry a body, and it must be one bucket (≤32,768 B).
    let max_body = if path == "/ohttp" { 32_768 } else { 4_096 };
    if content_len > max_body {
        write_response(
            &mut stream,
            &RouteResult::error(413, &IndexError::InvalidArgument("body too large".into())),
        )?;
        return Ok(());
    }
    let body_start = header_end + 4;
    while buf.len() < body_start + content_len {
        let n = stream
            .read(&mut tmp)
            .map_err(|e| IndexError::Http(e.to_string()))?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&tmp[..n]);
    }
    let body = if buf.len() >= body_start + content_len {
        buf[body_start..body_start + content_len].to_vec()
    } else {
        write_response(
            &mut stream,
            &RouteResult::error(400, &IndexError::InvalidArgument("truncated body".into())),
        )?;
        return Ok(());
    };
    if path == "/ohttp-config" && method == "GET" {
        // Public HPKE config list (`application/ohttp-keys`), stateless, no cookies.
        let cfg = gateway.encoded_config_list().to_vec();
        let head = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/ohttp-keys\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",
            cfg.len()
        );
        stream
            .write_all(head.as_bytes())
            .and_then(|_| stream.write_all(&cfg))
            .and_then(|_| stream.flush())
            .map_err(|e| IndexError::Http(e.to_string()))?;
        return Ok(());
    }
    if path == "/ohttp" {
        if method != "POST" {
            write_response(
                &mut stream,
                &RouteResult::error(405, &IndexError::InvalidArgument("use POST /ohttp".into())),
            )?;
            return Ok(());
        }
        // Gateway enforces exact 16,384/32,768 B single-frame request and response.
        match gateway.handle(&body, |req| handle_ohttp_request(store, req)) {
            Ok(sealed) => {
                let head = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: message/ohttp-res\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",
                    sealed.len()
                );
                stream
                    .write_all(head.as_bytes())
                    .and_then(|_| stream.write_all(&sealed))
                    .and_then(|_| stream.flush())
                    .map_err(|e| IndexError::Http(e.to_string()))?;
                return Ok(());
            }
            Err(e) => {
                write_response(&mut stream, &RouteResult::error(400, &IndexError::Ohttp(e)))?;
                return Ok(());
            }
        }
    }
    let route = route_request(store, &method, &path);
    write_response(&mut stream, &route)
}

fn write_response(stream: &mut TcpStream, res: &RouteResult) -> Result<(), IndexError> {
    let reason = match res.status {
        200 => "OK",
        400 => "Bad Request",
        404 => "Not Found",
        405 => "Method Not Allowed",
        413 => "Payload Too Large",
        429 => "Too Many Requests",
        431 => "Request Header Fields Too Large",
        500 => "Internal Server Error",
        _ => "Error",
    };
    let mut head = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n",
        res.status,
        reason,
        res.content_type,
        res.body.len()
    );
    if let Some((h, hash)) = &res.snapshot {
        head.push_str(&format!("X-Lec-Snapshot: {h}:{hash}\r\n"));
    }
    head.push_str(&format!("X-Lec-Provenance: {}\r\n", res.provenance));
    if let Some(fs) = res.finality_state {
        head.push_str(&format!("X-Lec-Finality-State: {fs}\r\n"));
    }
    // Never emit Set-Cookie, never echo client-supplied forwarding headers.
    head.push_str("\r\n");
    stream
        .write_all(head.as_bytes())
        .and_then(|_| stream.write_all(&res.body))
        .and_then(|_| stream.flush())
        .map_err(|e| IndexError::Http(e.to_string()))
}

// ---------------------------------------------------------------------------------------------
// Request routing (shared by REST and OHTTP gateway)
// ---------------------------------------------------------------------------------------------

fn handle_ohttp_request(
    store: &Arc<Mutex<IndexStore>>,
    req: OhttpHttpRequest,
) -> OhttpHttpResponse {
    let path = if req.path.is_empty() {
        "/v1/tip"
    } else {
        &req.path
    };
    if path == "/ohttp-config" {
        let mut lock = store.lock().unwrap_or_else(|e| e.into_inner());
        let _ = &mut *lock;
        // Key config is served directly over REST; inside OHTTP return 404 to avoid loops.
        return OhttpHttpResponse::json(
            404,
            br#"{"ok":false,"error":{"lec_code":"E-0903","message":"use REST /ohttp-config"}}"#
                .to_vec(),
        );
    }
    let res = route_request(store, &req.method, path);
    let mut headers = vec![
        ("content-type".to_string(), "application/json".to_string()),
        ("cache-control".to_string(), "no-store".to_string()),
    ];
    if let Some((h, hash)) = &res.snapshot {
        headers.push(("x-lec-snapshot".to_string(), format!("{h}:{hash}")));
    }
    headers.push(("x-lec-provenance".to_string(), res.provenance.to_string()));
    if let Some(fs) = res.finality_state {
        headers.push(("x-lec-finality-state".to_string(), fs.to_string()));
    }
    // Stateless guarantee: strip any cookie/forwarded header (also enforced in OhttpGateway).
    headers.retain(|(k, _)| {
        let lk = k.to_ascii_lowercase();
        lk != "set-cookie" && lk != "x-forwarded-for" && lk != "forwarded"
    });
    OhttpHttpResponse {
        status: res.status,
        headers,
        body: res.body,
    }
}

fn parse_query(path: &str) -> (String, Vec<(String, String)>) {
    let (p, q) = match path.split_once('?') {
        Some((p, q)) => (p.to_string(), q.to_string()),
        None => (path.to_string(), String::new()),
    };
    let mut out = Vec::new();
    for pair in q.split('&') {
        if pair.is_empty() {
            continue;
        }
        if let Some((k, v)) = pair.split_once('=') {
            out.push((k.to_string(), v.to_string()));
        } else {
            out.push((pair.to_string(), String::new()));
        }
    }
    (p, out)
}

fn q_u64(q: &[(String, String)], key: &str, default: u64) -> Result<u64, IndexError> {
    match q.iter().find(|(k, _)| k == key) {
        Some((_, v)) => v
            .parse::<u64>()
            .map_err(|_| IndexError::InvalidArgument(format!("bad {key}"))),
        None => Ok(default),
    }
}

fn route_request(store: &Arc<Mutex<IndexStore>>, method: &str, path: &str) -> RouteResult {
    let (clean_path, query) = parse_query(path);
    if method != "GET" {
        return RouteResult::error(
            405,
            &IndexError::InvalidArgument("GET only on data endpoints".into()),
        );
    }
    let mut guard = match store.lock() {
        Ok(g) => g,
        Err(_) => {
            return RouteResult::error(
                500,
                &IndexError::InvalidArgument("index store lock poisoned".into()),
            )
        }
    };
    let Ok(snapshot) = guard.snapshot_info(Provenance::State) else {
        return RouteResult::error(
            404,
            &IndexError::NotFound("indexer has no blocks yet".into()),
        );
    };
    let tip_fs = guard.tip().map(|r| r.finality_state);
    if clean_path == "/v1/tip" {
        let tip = guard.tip().unwrap().clone();
        let value = JsonValue::Object(vec![
            ("snapshot".into(), snapshot_json(&snapshot)),
            ("height".into(), JsonValue::Int(tip.height as i128)),
            ("hash".into(), JsonValue::Str(hex::encode(tip.hash))),
            (
                "prev_hash".into(),
                JsonValue::Str(hex::encode(tip.prev_hash)),
            ),
            ("timestamp".into(), JsonValue::Int(tip.timestamp as i128)),
            ("epoch".into(), JsonValue::Int(tip.epoch as i128)),
            (
                "finality_state".into(),
                JsonValue::Str(tip.finality_state.as_str().into()),
            ),
            (
                "finalized_epoch".into(),
                JsonValue::Int(guard.finalized_epoch() as i128),
            ),
            (
                "finalized_height".into(),
                JsonValue::Int(guard.finalized_height() as i128),
            ),
            (
                "finalized_hash".into(),
                match guard.finalized_hash() {
                    Some(h) => JsonValue::Str(hex::encode(h)),
                    None => JsonValue::Null,
                },
            ),
            (
                "note_tree_size".into(),
                JsonValue::Int(tip.note_tree_size as i128),
            ),
            (
                "nullifier_tree_size".into(),
                JsonValue::Int(tip.nullifier_tree_size as i128),
            ),
            (
                "note_root".into(),
                JsonValue::Str(hex::encode(tip.note_root)),
            ),
            (
                "nullifier_root".into(),
                JsonValue::Str(hex::encode(tip.nullifier_root)),
            ),
            (
                "value_pools_root".into(),
                JsonValue::Str(hex::encode(tip.value_pools_root)),
            ),
            (
                "turnstile_root".into(),
                JsonValue::Str(hex::encode(tip.turnstile_root)),
            ),
            (
                "validator_set_root".into(),
                JsonValue::Str(hex::encode(tip.validator_set_root)),
            ),
            (
                "fee_step".into(),
                JsonValue::Int(tip.fee_schedule.step() as i128),
            ),
            (
                "marginal_fee_lem".into(),
                JsonValue::Int(tip.fee_schedule.marginal_fee_lem() as i128),
            ),
        ]);
        return RouteResult::json(200, value, Some(snapshot), tip_fs);
    }
    if clean_path == "/v1/mempool" {
        // Indexer is stateless: no mempool and no stempool data exist here.
        let value = JsonValue::Object(vec![
            ("mempool".into(), JsonValue::Array(Vec::new())),
            (
                "note".into(),
                JsonValue::Str("indexer holds no mempool or stempool data".into()),
            ),
        ]);
        return RouteResult::json(200, value, Some(snapshot), tip_fs);
    }
    if clean_path == "/v1/fee-schedule" {
        let fs = match guard.fee_schedule() {
            Ok(f) => f,
            Err(e) => return RouteResult::error(404, &e),
        };
        let value = JsonValue::Object(vec![
            ("snapshot".into(), snapshot_json(&snapshot)),
            ("step".into(), JsonValue::Int(fs.step() as i128)),
            (
                "marginal_fee_lem".into(),
                JsonValue::Int(fs.marginal_fee_lem() as i128),
            ),
            (
                "blocks_in_interval".into(),
                JsonValue::Int(fs.blocks_in_interval() as i128),
            ),
        ]);
        return RouteResult::json(200, value, Some(snapshot), tip_fs);
    }
    if clean_path == "/v1/value-pools" || clean_path == "/v1/turnstile" {
        let t = match guard.turnstile() {
            Ok(t) => t.clone(),
            Err(e) => return RouteResult::error(404, &e),
        };
        let mut fields = vec![
            ("snapshot".into(), snapshot_json(&snapshot)),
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
        ];
        if clean_path == "/v1/value-pools" {
            fields.push((
                "value_pools_root".into(),
                JsonValue::Str(hex::encode(guard.tip().unwrap().value_pools_root)),
            ));
        }
        return RouteResult::json(200, JsonValue::Object(fields), Some(snapshot), tip_fs);
    }
    if clean_path == "/v1/compact" {
        let start = match q_u64(&query, "start", 0) {
            Ok(v) => v,
            Err(e) => return RouteResult::error(400, &e),
        };
        let count = match q_u64(&query, "count", 1) {
            Ok(v) => v as usize,
            Err(e) => return RouteResult::error(400, &e),
        };
        if count > COMPACT_PAGE_MAX {
            return RouteResult::error(
                400,
                &IndexError::InvalidArgument(format!("count > {COMPACT_PAGE_MAX}")),
            );
        }
        let blocks = match guard.compact_blocks(start, count) {
            Ok(b) => b,
            Err(e) => return RouteResult::error(400, &e),
        };
        let mut block_vals = Vec::with_capacity(blocks.len());
        for b in &blocks {
            let state = guard
                .block(b.height)
                .map(|r| r.finality_state)
                .unwrap_or(FinalityState::PowUnfinalized);
            block_vals.push(compact_block_json(b, state));
        }
        let value = JsonValue::Object(vec![
            ("snapshot".into(), snapshot_json(&snapshot)),
            ("start".into(), JsonValue::Int(start as i128)),
            ("count".into(), JsonValue::Int(block_vals.len() as i128)),
            ("blocks".into(), JsonValue::Array(block_vals)),
        ]);
        return RouteResult::json(200, value, Some(snapshot), tip_fs);
    }
    if clean_path == "/v1/subtrees" {
        let pool = match q_u64(&query, "pool", 1) {
            Ok(v) => v as u8,
            Err(e) => return RouteResult::error(400, &e),
        };
        let start = match q_u64(&query, "start", 0) {
            Ok(v) => v as u32,
            Err(e) => return RouteResult::error(400, &e),
        };
        let count = match q_u64(&query, "count", 1) {
            Ok(v) => v as u16,
            Err(e) => return RouteResult::error(400, &e),
        };
        let entries = match guard.subtree_roots(pool, start, count) {
            Ok(e) => e,
            Err(e) => return RouteResult::error(400, &e),
        };
        let vals = entries.iter().map(subtree_json).collect();
        let value = JsonValue::Object(vec![
            ("snapshot".into(), snapshot_json(&snapshot)),
            ("pool_id".into(), JsonValue::Int(pool as i128)),
            ("start".into(), JsonValue::Int(start as i128)),
            ("count".into(), JsonValue::Int(entries.len() as i128)),
            ("entries".into(), JsonValue::Array(vals)),
        ]);
        return RouteResult::json(200, value, Some(snapshot), tip_fs);
    }
    if clean_path == "/v1/nullifiers" {
        let start = match q_u64(&query, "start", 0) {
            Ok(v) => v as usize,
            Err(e) => return RouteResult::error(400, &e),
        };
        let count = match q_u64(&query, "count", 256) {
            Ok(v) => v as usize,
            Err(e) => return RouteResult::error(400, &e),
        };
        let entries = match guard.nullifiers(start, count) {
            Ok(e) => e,
            Err(e) => return RouteResult::error(400, &e),
        };
        let vals = entries.iter().map(nullifier_json).collect();
        let value = JsonValue::Object(vec![
            ("snapshot".into(), snapshot_json(&snapshot)),
            ("start".into(), JsonValue::Int(start as i128)),
            ("count".into(), JsonValue::Int(entries.len() as i128)),
            (
                "total".into(),
                JsonValue::Int(guard.nullifier_count() as i128),
            ),
            ("entries".into(), JsonValue::Array(vals)),
        ]);
        return RouteResult::json(200, value, Some(snapshot), tip_fs);
    }
    // Parameterized routes
    if let Some(rest) = clean_path.strip_prefix("/v1/headers/") {
        let Ok(height) = rest.parse::<u64>() else {
            return RouteResult::error(400, &IndexError::InvalidArgument("bad height".into()));
        };
        let Ok(rec) = guard.header(height) else {
            return RouteResult::error(404, &IndexError::NotFound(format!("block {height}")));
        };
        let value = JsonValue::Object(vec![
            ("snapshot".into(), snapshot_json(&snapshot)),
            ("height".into(), JsonValue::Int(rec.height as i128)),
            ("hash".into(), JsonValue::Str(hex::encode(rec.hash))),
            (
                "prev_hash".into(),
                JsonValue::Str(hex::encode(rec.prev_hash)),
            ),
            ("timestamp".into(), JsonValue::Int(rec.timestamp as i128)),
            ("epoch".into(), JsonValue::Int(rec.epoch as i128)),
            (
                "note_root".into(),
                JsonValue::Str(hex::encode(rec.note_root)),
            ),
            (
                "nullifier_root".into(),
                JsonValue::Str(hex::encode(rec.nullifier_root)),
            ),
            (
                "turnstile_root".into(),
                JsonValue::Str(hex::encode(rec.turnstile_root)),
            ),
            (
                "value_pools_root".into(),
                JsonValue::Str(hex::encode(rec.value_pools_root)),
            ),
            (
                "validator_set_root".into(),
                JsonValue::Str(hex::encode(rec.validator_set_root)),
            ),
            (
                "subtree_roots_digest".into(),
                JsonValue::Str(hex::encode(rec.subtree_roots_digest)),
            ),
            (
                "note_tree_size".into(),
                JsonValue::Int(rec.note_tree_size as i128),
            ),
            (
                "nullifier_tree_size".into(),
                JsonValue::Int(rec.nullifier_tree_size as i128),
            ),
            (
                "finalized_epoch".into(),
                JsonValue::Int(rec.finalized_epoch as i128),
            ),
            (
                "finalized_hash".into(),
                JsonValue::Str(hex::encode(rec.finalized_hash)),
            ),
            (
                "finality_state".into(),
                JsonValue::Str(rec.finality_state.as_str().into()),
            ),
            (
                "provenance".into(),
                JsonValue::Str(snapshot.provenance.as_str().into()),
            ),
        ]);
        return RouteResult::json(200, value, Some(snapshot), Some(rec.finality_state));
    }
    if let Some(rest) = clean_path.strip_prefix("/v1/tx/") {
        let Ok(txid_b) = hex::decode(rest) else {
            return RouteResult::error(400, &IndexError::InvalidArgument("bad txid hex".into()));
        };
        if txid_b.len() != 32 {
            return RouteResult::error(
                400,
                &IndexError::InvalidArgument("txid must be 32 bytes".into()),
            );
        }
        let txid: [u8; 32] = txid_b.try_into().unwrap();
        match guard.tx(&txid) {
            Ok(rec) => {
                let value = tx_json(&rec, &snapshot);
                return RouteResult::json(200, value, Some(snapshot), Some(rec.finality_state));
            }
            Err(e) => return RouteResult::error(404, &e),
        }
    }
    if let Some(rest) = clean_path.strip_prefix("/v1/finality/") {
        let Ok(epoch) = rest.parse::<u32>() else {
            return RouteResult::error(400, &IndexError::InvalidArgument("bad epoch".into()));
        };
        match guard.finality_for_epoch(epoch) {
            Some(f) => {
                let value = JsonValue::Object(vec![
                    ("snapshot".into(), snapshot_json(&snapshot)),
                    ("finalized".into(), JsonValue::Bool(true)),
                    ("epoch".into(), JsonValue::Int(f.epoch as i128)),
                    ("height".into(), JsonValue::Int(f.height as i128)),
                    ("hash".into(), JsonValue::Str(hex::encode(f.hash))),
                    (
                        "certificate_digest".into(),
                        JsonValue::Str(hex::encode(f.certificate_digest)),
                    ),
                    (
                        "finality_state".into(),
                        JsonValue::Str(FinalityState::FinalizedQc.as_str().into()),
                    ),
                ]);
                return RouteResult::json(
                    200,
                    value,
                    Some(snapshot),
                    Some(FinalityState::FinalizedQc),
                );
            }
            None => {
                return RouteResult::error(
                    404,
                    &IndexError::NotFound(format!("finality epoch {epoch}")),
                );
            }
        }
    }
    RouteResult::error(404, &IndexError::NotFound(clean_path))
}

fn snapshot_json(s: &SnapshotInfo) -> JsonValue {
    JsonValue::Object(vec![
        ("height".into(), JsonValue::Int(s.height as i128)),
        ("hash".into(), JsonValue::Str(hex::encode(s.hash))),
        ("tree_size".into(), JsonValue::Int(s.tree_size as i128)),
        (
            "checkpoint_epoch".into(),
            JsonValue::Int(s.checkpoint_epoch as i128),
        ),
        (
            "provenance".into(),
            JsonValue::Str(s.provenance.as_str().into()),
        ),
    ])
}

fn action_json(a: &CompactAction) -> JsonValue {
    JsonValue::Object(vec![
        ("cmx".into(), JsonValue::Str(hex::encode(a.cmx))),
        ("nullifier".into(), JsonValue::Str(hex::encode(a.nullifier))),
        (
            "ephemeral_key".into(),
            JsonValue::Str(hex::encode(a.ephemeral_key)),
        ),
        ("view_tag".into(), JsonValue::Int(a.view_tag as i128)),
        (
            "enc_ciphertext_prefix".into(),
            JsonValue::Str(hex::encode(&a.enc_ciphertext_prefix)),
        ),
    ])
}

fn compact_tx_json(tx: &CompactTx) -> JsonValue {
    JsonValue::Object(vec![
        ("txid".into(), JsonValue::Str(hex::encode(tx.txid))),
        ("wtxid".into(), JsonValue::Str(hex::encode(tx.wtxid))),
        ("fee_lem".into(), JsonValue::Int(tx.fee_lem as i128)),
        (
            "action_slots".into(),
            JsonValue::Int(tx.action_slots as i128),
        ),
        (
            "actions".into(),
            JsonValue::Array(tx.actions.iter().map(action_json).collect()),
        ),
        (
            "transparent".into(),
            JsonValue::Object(vec![
                (
                    "vin_count".into(),
                    JsonValue::Int(tx.transparent_inputs as i128),
                ),
                (
                    "vout_count".into(),
                    JsonValue::Int(tx.transparent_outputs as i128),
                ),
            ]),
        ),
    ])
}

fn compact_block_json(b: &CompactBlock, fs: FinalityState) -> JsonValue {
    JsonValue::Object(vec![
        ("height".into(), JsonValue::Int(b.height as i128)),
        ("hash".into(), JsonValue::Str(hex::encode(b.hash))),
        ("prev_hash".into(), JsonValue::Str(hex::encode(b.prev_hash))),
        ("timestamp".into(), JsonValue::Int(b.timestamp as i128)),
        ("finality_state".into(), JsonValue::Str(fs.as_str().into())),
        (
            "metadata".into(),
            JsonValue::Object(vec![
                (
                    "note_tree_size".into(),
                    JsonValue::Int(b.note_tree_size as i128),
                ),
                (
                    "nullifier_tree_size".into(),
                    JsonValue::Int(b.nullifier_tree_size as i128),
                ),
                ("note_root".into(), JsonValue::Str(hex::encode(b.note_root))),
                (
                    "nullifier_root".into(),
                    JsonValue::Str(hex::encode(b.nullifier_root)),
                ),
                (
                    "value_pools_root".into(),
                    JsonValue::Str(hex::encode(b.value_pools_root)),
                ),
                (
                    "turnstile_root".into(),
                    JsonValue::Str(hex::encode(b.turnstile_root)),
                ),
                (
                    "validator_set_root".into(),
                    JsonValue::Str(hex::encode(b.validator_set_root)),
                ),
            ]),
        ),
        (
            "txs".into(),
            JsonValue::Array(b.txs.iter().map(compact_tx_json).collect()),
        ),
    ])
}

fn subtree_json(s: &SubtreeRootEntry) -> JsonValue {
    JsonValue::Object(vec![
        ("pool_id".into(), JsonValue::Int(s.pool_id as i128)),
        (
            "subtree_index".into(),
            JsonValue::Int(s.subtree_index as i128),
        ),
        ("root".into(), JsonValue::Str(hex::encode(s.root))),
        (
            "completing_height".into(),
            JsonValue::Int(s.completing_height as i128),
        ),
        (
            "completing_hash".into(),
            JsonValue::Str(hex::encode(s.completing_hash)),
        ),
        ("leaf_count".into(), JsonValue::Int(s.leaf_count as i128)),
    ])
}

fn nullifier_json(n: &NullifierEntry) -> JsonValue {
    JsonValue::Object(vec![
        ("nullifier".into(), JsonValue::Str(hex::encode(n.nullifier))),
        ("height".into(), JsonValue::Int(n.height as i128)),
        ("tx_index".into(), JsonValue::Int(n.tx_index as i128)),
        (
            "action_index".into(),
            JsonValue::Int(n.action_index as i128),
        ),
    ])
}

fn tx_json(tx: &TxRecord, snapshot: &SnapshotInfo) -> JsonValue {
    JsonValue::Object(vec![
        ("snapshot".into(), snapshot_json(snapshot)),
        ("txid".into(), JsonValue::Str(hex::encode(tx.txid))),
        ("wtxid".into(), JsonValue::Str(hex::encode(tx.wtxid))),
        (
            "block_height".into(),
            JsonValue::Int(tx.block_height as i128),
        ),
        (
            "block_hash".into(),
            JsonValue::Str(hex::encode(tx.block_hash)),
        ),
        ("tx_index".into(), JsonValue::Int(tx.tx_index as i128)),
        ("fee_lem".into(), JsonValue::Int(tx.fee_lem as i128)),
        (
            "action_slots".into(),
            JsonValue::Int(tx.action_slots as i128),
        ),
        (
            "actions".into(),
            JsonValue::Array(tx.actions.iter().map(action_json).collect()),
        ),
        (
            "finality_state".into(),
            JsonValue::Str(tx.finality_state.as_str().into()),
        ),
    ])
}

/// Serve the OHTTP public key config as `application/ohttp-keys` bytes. Used by tests and
/// clients that pin the config out-of-band.
pub fn ohttp_config_bytes(bundle: &OhttpKeyBundle) -> &[u8] {
    &bundle.encoded_list
}

/// Re-export for server tests.
pub fn block_record_finality_state(rec: &BlockRecord) -> FinalityState {
    rec.finality_state
}
