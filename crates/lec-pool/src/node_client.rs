//! Loopback JSON-RPC client for `lemonzd` (`getblocktemplate`, `submitblock`,
//! `sendrawtransaction`, `getinfo`, `getblock`). Reuses the same HTTP/JSON-RPC 2.0 wire
//! shape as `lemonz-miner`; the auth cookie is sent as `Authorization: Bearer` and is
//! never logged.

use crate::error::PoolError;
use lec_json::{parse, JsonValue};
use lec_pow::header::{HEADER_PREFIX_LEN, NONCE_OFFSET};
use lec_state::anchor::AnchorRef;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::Duration;

/// Parsed `getblocktemplate` result.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NodeTemplate {
    pub height: u64,
    pub epoch: u32,
    pub timestamp: u64,
    pub target: [u8; 32],
    pub prev_hash: [u8; 32],
    pub header_prefix: Vec<u8>,
    pub nonce_offset: usize,
    pub txs_hex: Vec<String>,
    pub subsidy_lem: u64,
    pub bft_to_lockbox: bool,
}

/// Minimal blocking JSON-RPC 2.0 client over loopback TCP.
#[derive(Clone, Debug)]
pub struct NodeClient {
    host: String,
    port: u16,
    cookie: Option<String>,
    timeout: Duration,
}

impl NodeClient {
    /// `rpc_addr` may be `127.0.0.1:37101` or `http://127.0.0.1:37101`.
    pub fn new(rpc_addr: &str, cookie: Option<String>) -> Result<Self, PoolError> {
        let addr = rpc_addr
            .strip_prefix("http://")
            .unwrap_or(rpc_addr)
            .trim_end_matches('/');
        let (host, port) = addr
            .rsplit_once(':')
            .ok_or(PoolError::InvalidRequest("rpc addr must be host:port"))?;
        let port: u16 = port
            .parse()
            .map_err(|_| PoolError::InvalidRequest("invalid rpc port"))?;
        Ok(NodeClient {
            host: host.to_string(),
            port,
            cookie,
            timeout: Duration::from_secs(10),
        })
    }

    pub fn from_cookie_file(
        rpc_addr: &str,
        cookie_file: Option<&std::path::Path>,
    ) -> Result<Self, PoolError> {
        let cookie = match cookie_file {
            Some(p) => Some(
                std::fs::read_to_string(p)
                    .map_err(|e| PoolError::NodeRpc(format!("cannot read cookie file: {e}")))?
                    .trim()
                    .to_string(),
            ),
            None => None,
        };
        Self::new(rpc_addr, cookie)
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Raw JSON-RPC 2.0 call; returns the `result` field or a `NodeRpc` error.
    pub fn call(&self, method: &str, params: JsonValue) -> Result<JsonValue, PoolError> {
        let body = JsonValue::Object(vec![
            ("jsonrpc".into(), JsonValue::Str("2.0".into())),
            ("id".into(), JsonValue::Int(1)),
            ("method".into(), JsonValue::Str(method.to_string())),
            ("params".into(), params),
        ])
        .encode();
        let response = self.http_post(&body)?;
        let v =
            parse(&response).map_err(|_| PoolError::NodeRpc("invalid JSON from node".into()))?;
        if let Some(err) = v.get("error") {
            if !matches!(err, JsonValue::Null) {
                let msg = err
                    .get("message")
                    .and_then(|m| m.as_str())
                    .unwrap_or("node error");
                let code = err
                    .get("data")
                    .and_then(|d| d.get("lec_code"))
                    .and_then(|c| c.as_str())
                    .unwrap_or("E-0905");
                return Err(PoolError::NodeRpc(format!("{code}: {msg}")));
            }
        }
        v.get("result")
            .cloned()
            .ok_or_else(|| PoolError::NodeRpc("missing result".into()))
    }

    fn http_post(&self, body: &str) -> Result<String, PoolError> {
        let addr = format!("{}:{}", self.host, self.port);
        let mut stream = TcpStream::connect(&addr)
            .map_err(|e| PoolError::NodeRpc(format!("connect {addr}: {e}")))?;
        let _ = stream.set_read_timeout(Some(self.timeout));
        let _ = stream.set_write_timeout(Some(self.timeout));
        let mut head = format!(
            "POST / HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n",
            addr,
            body.len()
        );
        if let Some(cookie) = &self.cookie {
            head.push_str(&format!("Authorization: Bearer {cookie}\r\n"));
        }
        head.push_str("\r\n");
        stream
            .write_all(head.as_bytes())
            .and_then(|_| stream.write_all(body.as_bytes()))
            .and_then(|_| stream.flush())
            .map_err(|e| PoolError::NodeRpc(format!("write: {e}")))?;
        let mut buf = Vec::new();
        stream
            .read_to_end(&mut buf)
            .map_err(|e| PoolError::NodeRpc(format!("read: {e}")))?;
        let text = String::from_utf8_lossy(&buf).to_string();
        let Some((_, body)) = text.split_once("\r\n\r\n") else {
            return Err(PoolError::NodeRpc("malformed HTTP response".into()));
        };
        Ok(body.to_string())
    }

    pub fn get_info(&self) -> Result<JsonValue, PoolError> {
        self.call("getinfo", JsonValue::Object(vec![]))
    }

    /// `getblocktemplate` with the pool's transparent treasury payout metadata address.
    pub fn get_block_template(
        &self,
        payout_address: Option<&str>,
    ) -> Result<NodeTemplate, PoolError> {
        let params = match payout_address {
            Some(a) => JsonValue::Object(vec![(
                "payout_address".into(),
                JsonValue::Str(a.to_string()),
            )]),
            None => JsonValue::Object(vec![]),
        };
        let tpl = self.call("getblocktemplate", params)?;
        let err = || PoolError::NodeRpc("malformed getblocktemplate result".into());
        let height = tpl.get("height").and_then(|v| v.as_u64()).ok_or_else(err)?;
        let epoch = tpl.get("epoch").and_then(|v| v.as_u64()).unwrap_or(0) as u32;
        let timestamp = tpl
            .get("timestamp")
            .and_then(|v| v.as_u64())
            .ok_or_else(err)?;
        let target_bytes = hex::decode(tpl.get("target").and_then(|v| v.as_str()).ok_or_else(err)?)
            .map_err(|_| err())?;
        let target: [u8; 32] = target_bytes.try_into().map_err(|_| err())?;
        let prev_bytes = hex::decode(
            tpl.get("prev_hash")
                .and_then(|v| v.as_str())
                .ok_or_else(err)?,
        )
        .map_err(|_| err())?;
        let prev_hash: [u8; 32] = prev_bytes.try_into().map_err(|_| err())?;
        let header_prefix = hex::decode(
            tpl.get("header_prefix")
                .and_then(|v| v.as_str())
                .ok_or_else(err)?,
        )
        .map_err(|_| err())?;
        if header_prefix.len() != HEADER_PREFIX_LEN {
            return Err(PoolError::NodeRpc(format!(
                "header_prefix length {} != {HEADER_PREFIX_LEN}",
                header_prefix.len()
            )));
        }
        let nonce_offset = tpl
            .get("nonce_offset")
            .and_then(|v| v.as_u64())
            .map(|n| n as usize)
            .unwrap_or(NONCE_OFFSET);
        let txs_hex = tpl
            .get("txs")
            .and_then(|v| v.as_array())
            .map(|a| {
                a.iter()
                    .filter_map(|v| v.as_str().map(|s| s.to_string()))
                    .collect()
            })
            .unwrap_or_default();
        let subsidy_lem = tpl.get("subsidy_lem").and_then(|v| v.as_u64()).unwrap_or(0);
        let bft_to_lockbox = tpl
            .get("bft_to_lockbox")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        Ok(NodeTemplate {
            height,
            epoch,
            timestamp,
            target,
            prev_hash,
            header_prefix,
            nonce_offset,
            txs_hex,
            subsidy_lem,
            bft_to_lockbox,
        })
    }

    /// Submit a full consensus header (`header_prefix || solution`) with the template txs.
    pub fn submit_block(
        &self,
        header_full: &[u8],
        txs_hex: &[String],
    ) -> Result<JsonValue, PoolError> {
        let params = JsonValue::Object(vec![
            ("header".into(), JsonValue::Str(hex::encode(header_full))),
            (
                "txs".into(),
                JsonValue::Array(txs_hex.iter().map(|s| JsonValue::Str(s.clone())).collect()),
            ),
        ]);
        self.call("submitblock", params)
    }

    /// Broadcast a `StateTx` summary (`LECSTX1` hex) via `sendrawtransaction`.
    pub fn send_raw_transaction_hex(&self, tx_hex: &str) -> Result<[u8; 32], PoolError> {
        let res = self.call(
            "sendrawtransaction",
            JsonValue::Array(vec![JsonValue::Str(tx_hex.to_string())]),
        )?;
        let s = res
            .as_str()
            .ok_or_else(|| PoolError::NodeRpc("sendrawtransaction did not return a txid".into()))?;
        let bytes = hex::decode(s).map_err(|_| PoolError::NodeRpc("bad txid hex".into()))?;
        bytes
            .try_into()
            .map_err(|_| PoolError::NodeRpc("txid must be 32 bytes".into()))
    }

    pub fn get_block(&self, height: u64) -> Result<JsonValue, PoolError> {
        self.call(
            "getblock",
            JsonValue::Array(vec![JsonValue::Int(height as i128)]),
        )
    }

    /// Current tip anchor `{root, height, block_time}` (used to anchor shield payouts).
    pub fn get_tip_anchor(&self) -> Result<AnchorRef, PoolError> {
        let info = self.get_info()?;
        let height = info
            .get("height")
            .and_then(|v| v.as_u64())
            .ok_or_else(|| PoolError::NodeRpc("getinfo missing height".into()))?;
        let block = self.get_block(height)?;
        let ts = block
            .get("timestamp")
            .and_then(|v| v.as_u64())
            .ok_or_else(|| PoolError::NodeRpc("getblock missing timestamp".into()))?;
        let root_hex = block
            .get("note_root")
            .and_then(|v| v.as_str())
            .ok_or_else(|| PoolError::NodeRpc("getblock missing note_root".into()))?;
        let root_bytes =
            hex::decode(root_hex).map_err(|_| PoolError::NodeRpc("bad note_root hex".into()))?;
        let root: [u8; 32] = root_bytes
            .try_into()
            .map_err(|_| PoolError::NodeRpc("note_root length".into()))?;
        Ok(AnchorRef {
            root,
            height,
            block_time: ts,
        })
    }
}
