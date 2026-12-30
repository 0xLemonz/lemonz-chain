//! Fail-closed OHTTP / Tor client transport (Blueprint §6.3, Phase C brief).
//!
//! **Hard rule:** every network operation goes through `Transport::request`. When the
//! mode is `BlockedFailClosed`, the pinned OHTTP config is missing, the relay fails, or
//! Tor/Arti is unreachable, the wrapper returns `E-0202` and opens **zero** direct
//! clearnet sockets or DNS lookups. There is no silent fallback path.

use crate::error::NetError;
use crate::frame::is_bucket_size;
use crate::ohttp::{
    open_http_response, seal_http_request, OhttpExchange, OhttpHttpRequest, OhttpHttpResponse,
    PAD_PREFIX_BYTES,
};
use core::fmt;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum TransportMode {
    LocalNode,
    Ohttp,
    TorArti,
    #[default]
    BlockedFailClosed,
}

impl fmt::Display for TransportMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            TransportMode::LocalNode => "LocalNode",
            TransportMode::Ohttp => "Remote+OHTTP",
            TransportMode::TorArti => "Tor",
            TransportMode::BlockedFailClosed => "BlockedFailClosed",
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TransportRequest {
    pub method: String,
    pub path: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    /// Single-frame bucket to use (16,384 or 32,768 exactly).
    pub bucket: usize,
}

impl TransportRequest {
    pub fn get(path: &str, bucket: usize) -> Self {
        TransportRequest {
            method: "GET".into(),
            path: path.into(),
            headers: Vec::new(),
            body: Vec::new(),
            bucket,
        }
    }

    pub fn post_json(path: &str, body: Vec<u8>, bucket: usize) -> Self {
        TransportRequest {
            method: "POST".into(),
            path: path.into(),
            headers: vec![("content-type".into(), "application/json".into())],
            body,
            bucket,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TransportResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    pub mode: TransportMode,
}

/// Low-level relay transport (the only place bytes leave the process for OHTTP).
pub trait RelayChannel: Send + Sync {
    fn exchange(&self, relay_url: &str, encapsulated: &[u8]) -> Result<Vec<u8>, NetError>;
}

/// Minimal HTTP/1.1 POST relay over TCP. Talks only to the configured relay URL.
pub struct HttpRelay;

impl RelayChannel for HttpRelay {
    fn exchange(&self, relay_url: &str, encapsulated: &[u8]) -> Result<Vec<u8>, NetError> {
        let target =
            parse_http_url(relay_url).ok_or(NetError::FailClosed("invalid OHTTP relay URL"))?;
        let addrs: Vec<SocketAddr> = (target.0.as_str(), target.1)
            .to_socket_addrs()
            .map_err(|_| NetError::FailClosed("OHTTP relay name resolution failed"))?
            .collect();
        if addrs.is_empty() {
            return Err(NetError::FailClosed("OHTTP relay has no address"));
        }
        let mut last_err = None;
        for addr in addrs {
            match TcpStream::connect_timeout(&addr, Duration::from_secs(5)) {
                Ok(mut stream) => {
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
                    let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));
                    let head = format!(
                        "POST {} HTTP/1.1\r\nHost: {}\r\nContent-Type: message/ohttp-req\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        target.2, target.0, encapsulated.len()
                    );
                    if stream.write_all(head.as_bytes()).is_err()
                        || stream.write_all(encapsulated).is_err()
                        || stream.flush().is_err()
                    {
                        last_err = Some("OHTTP relay write failed");
                        continue;
                    }
                    let mut raw = Vec::new();
                    if stream.read_to_end(&mut raw).is_err() {
                        last_err = Some("OHTTP relay read failed");
                        continue;
                    }
                    return http_response_body(&raw);
                }
                Err(_) => last_err = Some("OHTTP relay unreachable"),
            }
        }
        Err(NetError::FailClosed(
            last_err.unwrap_or("OHTTP relay unreachable"),
        ))
    }
}

fn parse_http_url(url: &str) -> Option<(String, u16, String)> {
    let rest = url.strip_prefix("http://")?;
    let (hostport, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    if hostport.is_empty() {
        return None;
    }
    let (host, port) = match hostport.rsplit_once(':') {
        Some((h, p)) => (h.to_string(), p.parse::<u16>().ok()?),
        None => (hostport.to_string(), 80),
    };
    if host.is_empty() {
        return None;
    }
    Some((host, port, path.to_string()))
}

fn http_response_body(raw: &[u8]) -> Result<Vec<u8>, NetError> {
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or(NetError::FailClosed("malformed OHTTP relay response"))?;
    let head = String::from_utf8_lossy(&raw[..split]);
    let mut lines = head.lines();
    let status_line = lines.next().unwrap_or("");
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or(NetError::FailClosed("OHTTP relay bad status line"))?;
    let mut content_len = None;
    for l in lines {
        if let Some((k, v)) = l.split_once(':') {
            if k.trim().eq_ignore_ascii_case("content-length") {
                content_len = v.trim().parse::<usize>().ok();
            }
        }
    }
    let body = &raw[split + 4..];
    let body = match content_len {
        Some(n) if body.len() >= n => &body[..n],
        _ => body,
    };
    if status != 200 {
        return Err(NetError::FailClosed("OHTTP relay returned non-200"));
    }
    Ok(body.to_vec())
}

#[derive(Clone, Debug, Default)]
pub struct TransportConfig {
    pub mode: TransportMode,
    pub relay_url: Option<String>,
    /// Pinned `application/ohttp-keys` encoded config list.
    pub pinned_ohttp_config: Option<Vec<u8>>,
    /// `.onion` gateway URL (e.g. `http://<host>.onion:80/ohttp`).
    pub tor_onion_url: Option<String>,
    /// Local Tor/Arti SOCKS5 endpoint (default `127.0.0.1:9050` when configured).
    pub tor_socks: Option<SocketAddr>,
}

/// Fail-closed transport wrapper. Has no clearnet code path; `clearnet_attempts` is
/// tracked for audit tests and remains zero by construction.
pub struct FailClosedTransport {
    config: TransportConfig,
    relay: Box<dyn RelayChannel>,
    relay_attempts: AtomicU64,
    clearnet_attempts: AtomicU64,
}

impl FailClosedTransport {
    pub fn new(config: TransportConfig) -> Self {
        FailClosedTransport {
            config,
            relay: Box::new(HttpRelay),
            relay_attempts: AtomicU64::new(0),
            clearnet_attempts: AtomicU64::new(0),
        }
    }

    pub fn with_relay(config: TransportConfig, relay: Box<dyn RelayChannel>) -> Self {
        FailClosedTransport {
            config,
            relay,
            relay_attempts: AtomicU64::new(0),
            clearnet_attempts: AtomicU64::new(0),
        }
    }

    pub fn mode(&self) -> TransportMode {
        self.config.mode
    }

    pub fn relay_attempts(&self) -> u64 {
        self.relay_attempts.load(Ordering::SeqCst)
    }

    /// By construction always zero: there is no clearnet fallback branch.
    pub fn clearnet_attempts(&self) -> u64 {
        self.clearnet_attempts.load(Ordering::SeqCst)
    }

    pub fn broadcast_allowed(&self) -> bool {
        self.config.mode != TransportMode::BlockedFailClosed
    }

    /// Every request passes through here. Fail-closed on any missing config/unreachable
    /// relay/Tor; never falls back.
    pub fn request(&self, req: &TransportRequest) -> Result<TransportResponse, NetError> {
        if !is_bucket_size(req.bucket) {
            return Err(NetError::InvalidFrameSize { got: req.bucket });
        }
        match self.config.mode {
            TransportMode::BlockedFailClosed => Err(NetError::FailClosed(
                "TransportMode::BlockedFailClosed rejects all network operations",
            )),
            TransportMode::LocalNode => Err(NetError::FailClosed(
                "LocalNode is handled by the local node RPC, not this remote transport",
            )),
            TransportMode::Ohttp => self.request_ohttp(req),
            TransportMode::TorArti => self.request_tor(req),
        }
    }

    fn request_ohttp(&self, req: &TransportRequest) -> Result<TransportResponse, NetError> {
        let pinned = self
            .config
            .pinned_ohttp_config
            .as_ref()
            .ok_or(NetError::FailClosed("missing pinned OHTTP/HPKE config"))?;
        let relay_url = self
            .config
            .relay_url
            .as_ref()
            .ok_or(NetError::FailClosed("missing OHTTP relay URL"))?;
        let exchange = seal_http_request(
            pinned,
            req.bucket,
            &req.method,
            &req.path,
            &req.headers,
            &req.body,
        )?;
        self.relay_attempts.fetch_add(1, Ordering::SeqCst);
        let enc_response = self
            .relay
            .exchange(relay_url, &exchange.enc_request)
            .map_err(|e| {
                NetError::FailClosed(match e {
                    NetError::FailClosed(s) => s,
                    _ => "OHTTP relay exchange failed",
                })
            })?;
        let resp = open_http_response(exchange, &enc_response)?;
        self.finish_response(resp)
    }

    fn request_tor(&self, req: &TransportRequest) -> Result<TransportResponse, NetError> {
        let onion_url = self
            .config
            .tor_onion_url
            .as_ref()
            .ok_or(NetError::FailClosed("missing Tor .onion gateway URL"))?;
        let socks = self
            .config
            .tor_socks
            .ok_or(NetError::FailClosed("missing Tor SOCKS endpoint"))?;
        let target =
            parse_http_url(onion_url).ok_or(NetError::FailClosed("invalid .onion gateway URL"))?;
        if !target.0.ends_with(".onion") {
            return Err(NetError::FailClosed(
                "TorArti mode requires a configured .onion gateway (no clearnet host)",
            ));
        }
        // Build a padded binary HTTP request body is not needed for Tor; TLS/Tor carries
        // the request. But single-frame bucket policy still caps the body.
        if PAD_PREFIX_BYTES + req.body.len() > req.bucket {
            return Err(NetError::PayloadTooLarge {
                bucket: req.bucket,
                needed: req.body.len(),
            });
        }
        self.relay_attempts.fetch_add(1, Ordering::SeqCst);
        let resp = socks5_http_post(
            socks,
            &target.0,
            target.1,
            &target.2,
            &req.method,
            &req.headers,
            &req.body,
        )?;
        let mut out = Vec::new();
        out.extend_from_slice(&resp.0.to_be_bytes());
        out.extend_from_slice(&(resp.2.len() as u32).to_le_bytes());
        out.extend_from_slice(&resp.2);
        let status = resp.0;
        let headers = resp.1.clone();
        let body = resp.2;
        self.finish_response(OhttpHttpResponse {
            status,
            headers,
            body,
        })
    }

    fn finish_response(&self, resp: OhttpHttpResponse) -> Result<TransportResponse, NetError> {
        if resp
            .headers
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("set-cookie"))
        {
            return Err(NetError::Ohttp("gateway returned forbidden Set-Cookie"));
        }
        Ok(TransportResponse {
            status: resp.status,
            headers: resp.headers,
            body: resp.body,
            mode: self.config.mode,
        })
    }

    /// Gateway-side helper: handle an incoming OHTTP request with a closure returning
    /// an HTTP response. Header/IP/cookie logging never happens here.
    pub fn gateway_handle<F>(
        gateway: &crate::ohttp::OhttpGateway,
        enc_request: &[u8],
        f: F,
    ) -> Result<Vec<u8>, NetError>
    where
        F: FnOnce(OhttpHttpRequest) -> OhttpHttpResponse,
    {
        gateway.handle(enc_request, f)
    }
}

type SocksHttpResponse = (u16, Vec<(String, String)>, Vec<u8>);

/// Real SOCKS5 CONNECT to a Tor/Arti local proxy and HTTP POST over that tunnel.
#[allow(clippy::too_many_arguments)]
fn socks5_http_post(
    socks: SocketAddr,
    onion_host: &str,
    onion_port: u16,
    path: &str,
    method: &str,
    headers: &[(String, String)],
    body: &[u8],
) -> Result<SocksHttpResponse, NetError> {
    let mut stream = TcpStream::connect_timeout(&socks, Duration::from_secs(5))
        .map_err(|_| NetError::Tor("Tor SOCKS endpoint unreachable"))?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(15)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(15)));
    stream
        .write_all(&[0x05, 0x01, 0x00])
        .map_err(|_| NetError::Tor("SOCKS5 greeting write failed"))?;
    let mut greet = [0u8; 2];
    stream
        .read_exact(&mut greet)
        .map_err(|_| NetError::Tor("SOCKS5 greeting read failed"))?;
    if greet != [0x05, 0x00] {
        return Err(NetError::Tor("SOCKS5 no-auth method rejected"));
    }
    let host = onion_host.as_bytes();
    if host.is_empty() || host.len() > 255 {
        return Err(NetError::Tor("invalid .onion host length"));
    }
    let mut connect = Vec::with_capacity(7 + host.len());
    connect.extend_from_slice(&[0x05, 0x01, 0x00, 0x03]);
    connect.push(host.len() as u8);
    connect.extend_from_slice(host);
    connect.extend_from_slice(&onion_port.to_be_bytes());
    stream
        .write_all(&connect)
        .map_err(|_| NetError::Tor("SOCKS5 CONNECT write failed"))?;
    let mut reply = [0u8; 4];
    stream
        .read_exact(&mut reply)
        .map_err(|_| NetError::Tor("SOCKS5 CONNECT read failed"))?;
    if reply[0] != 0x05 || reply[1] != 0x00 {
        return Err(NetError::Tor("SOCKS5 CONNECT rejected"));
    }
    let addr_len = match reply[3] {
        0x01 => 4usize + 2,
        0x03 => {
            let mut l = [0u8; 1];
            stream
                .read_exact(&mut l)
                .map_err(|_| NetError::Tor("SOCKS5 addr length read failed"))?;
            l[0] as usize + 2
        }
        0x04 => 16usize + 2,
        _ => return Err(NetError::Tor("SOCKS5 unknown address type")),
    };
    let mut discard = vec![0u8; addr_len];
    stream
        .read_exact(&mut discard)
        .map_err(|_| NetError::Tor("SOCKS5 bound addr read failed"))?;

    let mut head = format!("{method} {path} HTTP/1.1\r\nHost: {onion_host}\r\nContent-Length: {}\r\nConnection: close\r\n", body.len());
    for (k, v) in headers {
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    head.push_str("\r\n");
    stream
        .write_all(head.as_bytes())
        .and_then(|_| stream.write_all(body))
        .and_then(|_| stream.flush())
        .map_err(|_| NetError::Tor("Tor HTTP write failed"))?;
    let mut raw = Vec::new();
    stream
        .read_to_end(&mut raw)
        .map_err(|_| NetError::Tor("Tor HTTP read failed"))?;
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or(NetError::Tor("malformed Tor gateway response"))?;
    let head_text = String::from_utf8_lossy(&raw[..split]);
    let mut lines = head_text.lines();
    let status: u16 = lines
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse().ok())
        .ok_or(NetError::Tor("bad Tor gateway status"))?;
    let hs: Vec<(String, String)> = lines
        .filter_map(|l| l.split_once(':'))
        .map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim().to_string()))
        .collect();
    let content_len = hs
        .iter()
        .find(|(k, _)| k == "content-length")
        .and_then(|(_, v)| v.parse::<usize>().ok());
    let body_raw = &raw[split + 4..];
    let body = match content_len {
        Some(n) if body_raw.len() >= n => body_raw[..n].to_vec(),
        _ => body_raw.to_vec(),
    };
    Ok((status, hs, body))
}

/// Convenience: keep exchange type referenced for external clients.
pub type SealedExchange = OhttpExchange;
