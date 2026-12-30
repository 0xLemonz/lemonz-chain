//! Indexer sources: `StateBackend` (direct `lec-storage` snapshot/state) and
//! `FetchBackend` (node JSON-RPC `getindexdata`), with RPC-call instrumentation.

use crate::error::IndexError;
use crate::model::Provenance;
use lec_json::{parse, JsonValue};
use lec_node::node::{index_block_data_from_storage, IndexBlockData};
use lec_primitives::fee::FeeSchedule;
use lec_primitives::turnstile::TurnstileState;
use lec_state::stf::StateTx;
use lec_storage::{FinalizedRecord, Storage, SubtreeRootRecord};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

pub trait BlockSource {
    fn provenance(&self) -> Provenance;
    fn tip_height(&self) -> Result<u64, IndexError>;
    fn fetch_block(&self, height: u64) -> Result<IndexBlockData, IndexError>;
    /// Number of node RPC/storage calls made so far (instrumentation).
    fn rpc_calls(&self) -> u64;
}

/// Direct/State backend: reads committed blocks + snapshots straight from `lec-storage`.
pub struct StateBackend {
    storage: Storage,
}

impl StateBackend {
    pub fn open(node_data_dir: &Path) -> Result<Self, IndexError> {
        let storage = Storage::open(node_data_dir.join("store"))?;
        Ok(StateBackend { storage })
    }

    pub fn from_storage(storage: Storage) -> Self {
        StateBackend { storage }
    }
}

impl BlockSource for StateBackend {
    fn provenance(&self) -> Provenance {
        Provenance::State
    }

    fn tip_height(&self) -> Result<u64, IndexError> {
        self.storage
            .tip_height()
            .ok_or_else(|| IndexError::NotFound("node storage has no blocks".into()))
    }

    fn fetch_block(&self, height: u64) -> Result<IndexBlockData, IndexError> {
        Ok(index_block_data_from_storage(&self.storage, height)?)
    }

    fn rpc_calls(&self) -> u64 {
        0
    }
}

/// HTTP JSON-RPC client for the loopback node (`Authorization: Bearer <cookie>`).
pub struct NodeRpcClient {
    url: String,
    cookie: String,
    calls: AtomicU64,
}

impl NodeRpcClient {
    pub fn new(url: impl Into<String>, cookie: impl Into<String>) -> Self {
        NodeRpcClient {
            url: url.into(),
            cookie: cookie.into(),
            calls: AtomicU64::new(0),
        }
    }

    pub fn calls(&self) -> u64 {
        self.calls.load(Ordering::SeqCst)
    }

    pub fn call(&self, method: &str, params: &str) -> Result<JsonValue, IndexError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let body = format!(
            "{{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"{}\",\"params\":{}}}",
            method, params
        );
        let raw = http_post_json(&self.url, &self.cookie, &body)?;
        let parsed = parse(&raw).map_err(|_| IndexError::Json("invalid RPC JSON".into()))?;
        if let Some(err) = parsed.get("error") {
            let code = err
                .get("message")
                .and_then(|v| v.as_str())
                .unwrap_or("node RPC error");
            return Err(IndexError::Source(code.to_string()));
        }
        parsed
            .get("result")
            .cloned()
            .ok_or_else(|| IndexError::Json("RPC response missing result".into()))
    }
}

fn http_post_json(url: &str, cookie: &str, body: &str) -> Result<String, IndexError> {
    let rest = url.strip_prefix("http://").ok_or_else(|| {
        IndexError::Http("only http:// loopback node RPC URLs are supported".into())
    })?;
    let (hostport, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    let (host, port) = match hostport.rsplit_once(':') {
        Some((h, p)) => (
            h.to_string(),
            p.parse::<u16>()
                .map_err(|_| IndexError::Http("bad port".into()))?,
        ),
        None => (hostport.to_string(), 80u16),
    };
    let mut stream = TcpStream::connect((host.as_str(), port))
        .map_err(|e| IndexError::Http(format!("node RPC connect failed: {e}")))?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));
    let req = format!(
        "POST {path} HTTP/1.1\r\nHost: {hostport}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nAuthorization: Bearer {cookie}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream
        .write_all(req.as_bytes())
        .and_then(|_| stream.flush())
        .map_err(|e| IndexError::Http(format!("node RPC write failed: {e}")))?;
    let mut raw = Vec::new();
    stream
        .read_to_end(&mut raw)
        .map_err(|e| IndexError::Http(format!("node RPC read failed: {e}")))?;
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| IndexError::Http("malformed RPC response".into()))?;
    let head = String::from_utf8_lossy(&raw[..split]);
    let status: u16 = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    if status != 200 {
        return Err(IndexError::Http(format!("node RPC HTTP status {status}")));
    }
    Ok(String::from_utf8_lossy(&raw[split + 4..]).to_string())
}

/// Fetch backend: node JSON-RPC `getinfo` + `getindexdata` for every height.
pub struct FetchBackend {
    client: NodeRpcClient,
}

impl FetchBackend {
    pub fn new(rpc_url: impl Into<String>, cookie: impl Into<String>) -> Self {
        FetchBackend {
            client: NodeRpcClient::new(rpc_url, cookie),
        }
    }

    pub fn client(&self) -> &NodeRpcClient {
        &self.client
    }
}

impl BlockSource for FetchBackend {
    fn provenance(&self) -> Provenance {
        Provenance::Fetch
    }

    fn tip_height(&self) -> Result<u64, IndexError> {
        let info = self.client.call("getinfo", "[]")?;
        info.get("height")
            .and_then(|v| v.as_u64())
            .ok_or_else(|| IndexError::Json("getinfo missing height".into()))
    }

    fn fetch_block(&self, height: u64) -> Result<IndexBlockData, IndexError> {
        let v = self.client.call("getindexdata", &format!("[{height}]"))?;
        parse_index_data(&v)
    }

    fn rpc_calls(&self) -> u64 {
        self.client.calls()
    }
}

fn hex_bytes(s: &str) -> Result<Vec<u8>, IndexError> {
    hex::decode(s).map_err(|_| IndexError::Json("invalid hex field".into()))
}

fn hex32(v: &JsonValue) -> Result<[u8; 32], IndexError> {
    let s = v
        .as_str()
        .ok_or_else(|| IndexError::Json("expected hex string".into()))?;
    let b = hex_bytes(s)?;
    if b.len() != 32 {
        return Err(IndexError::Json("expected 32-byte hex".into()));
    }
    Ok(b.try_into().unwrap())
}

fn req<'a>(v: &'a JsonValue, key: &str) -> Result<&'a JsonValue, IndexError> {
    v.get(key)
        .ok_or_else(|| IndexError::Json(format!("missing field {key}")))
}

/// Parse the `getindexdata` RPC result into `IndexBlockData` (byte-exact blobs).
pub fn parse_index_data(v: &JsonValue) -> Result<IndexBlockData, IndexError> {
    let height = req(v, "height")?
        .as_u64()
        .ok_or_else(|| IndexError::Json("height".into()))?;
    let epoch = req(v, "epoch")?
        .as_u32()
        .ok_or_else(|| IndexError::Json("epoch".into()))?;
    let timestamp = req(v, "timestamp")?
        .as_u64()
        .ok_or_else(|| IndexError::Json("timestamp".into()))?;
    let note_tree_size = req(v, "note_tree_size")?
        .as_u64()
        .ok_or_else(|| IndexError::Json("note_tree_size".into()))?;
    let nullifier_tree_size = req(v, "nullifier_tree_size")?
        .as_u64()
        .ok_or_else(|| IndexError::Json("nullifier_tree_size".into()))?;
    let finalized_epoch = req(v, "finalized_epoch")?
        .as_u32()
        .ok_or_else(|| IndexError::Json("finalized_epoch".into()))?;
    let txs_arr = req(v, "txs")?
        .as_array()
        .ok_or_else(|| IndexError::Json("txs".into()))?;
    let mut txs = Vec::with_capacity(txs_arr.len());
    for tv in txs_arr {
        let s = tv
            .as_str()
            .ok_or_else(|| IndexError::Json("tx hex".into()))?;
        txs.push(
            lec_node::tx_codec::decode_tx_hex(s)
                .map_err(|e| IndexError::Json(format!("tx decode: {e}")))?,
        );
    }
    let sr_arr = req(v, "subtree_roots")?
        .as_array()
        .ok_or_else(|| IndexError::Json("subtree_roots".into()))?;
    let mut subtree_roots = Vec::with_capacity(sr_arr.len());
    for sv in sr_arr {
        subtree_roots.push(SubtreeRootRecord {
            pool_id: req(sv, "pool_id")?
                .as_u64()
                .ok_or_else(|| IndexError::Json("pool_id".into()))? as u8,
            subtree_index: req(sv, "subtree_index")?
                .as_u64()
                .ok_or_else(|| IndexError::Json("subtree_index".into()))?
                as u32,
            root: hex32(req(sv, "root")?)?,
            completing_height: req(sv, "completing_height")?
                .as_u64()
                .ok_or_else(|| IndexError::Json("completing_height".into()))?,
            completing_hash: hex32(req(sv, "completing_hash")?)?,
            leaf_count: req(sv, "leaf_count")?
                .as_u64()
                .ok_or_else(|| IndexError::Json("leaf_count".into()))?,
        });
    }
    let turnstile_blob = req(v, "turnstile_blob")?;
    let turnstile = TurnstileState::from_snapshot_bytes(&hex_bytes(
        turnstile_blob
            .as_str()
            .ok_or_else(|| IndexError::Json("turnstile_blob".into()))?,
    )?)
    .map_err(|e| IndexError::Json(format!("turnstile blob: {e}")))?;
    let fee_blob = req(v, "fee_schedule_blob")?;
    let fee_schedule = FeeSchedule::from_snapshot_bytes(&hex_bytes(
        fee_blob
            .as_str()
            .ok_or_else(|| IndexError::Json("fee_schedule_blob".into()))?,
    )?)
    .map_err(|e| IndexError::Json(format!("fee blob: {e}")))?;
    let finalized_record = match req(v, "finalized_record")? {
        JsonValue::Null => None,
        fr => Some(FinalizedRecord {
            epoch: req(fr, "epoch")?
                .as_u32()
                .ok_or_else(|| IndexError::Json("finalized epoch".into()))?,
            height: req(fr, "height")?
                .as_u64()
                .ok_or_else(|| IndexError::Json("finalized height".into()))?,
            hash: hex32(req(fr, "hash")?)?,
            certificate_digest: hex32(req(fr, "certificate_digest")?)?,
        }),
    };
    let header_bytes = hex_bytes(
        req(v, "header")?
            .as_str()
            .ok_or_else(|| IndexError::Json("header".into()))?,
    )?;
    Ok(IndexBlockData {
        height,
        hash: hex32(req(v, "hash")?)?,
        prev_hash: hex32(req(v, "prev_hash")?)?,
        timestamp,
        epoch,
        tx_commitment: hex32(req(v, "tx_commitment")?)?,
        note_root: hex32(req(v, "note_root")?)?,
        nullifier_root: hex32(req(v, "nullifier_root")?)?,
        turnstile_root: hex32(req(v, "turnstile_root")?)?,
        value_pools_root: hex32(req(v, "value_pools_root")?)?,
        validator_set_root: hex32(req(v, "validator_set_root")?)?,
        subtree_roots_digest: hex32(req(v, "subtree_roots_digest")?)?,
        finalized_epoch,
        finalized_hash: hex32(req(v, "finalized_hash")?)?,
        note_tree_size,
        nullifier_tree_size,
        txs,
        subtree_roots,
        turnstile,
        fee_schedule,
        finalized_record,
        header_bytes,
    })
}

/// Utility used by tests/parity to decode a transaction list.
pub fn decode_txs_hex(list: &[String]) -> Result<Vec<StateTx>, IndexError> {
    list.iter()
        .map(|s| lec_node::tx_codec::decode_tx_hex(s).map_err(|e| IndexError::Json(e.to_string())))
        .collect()
}
