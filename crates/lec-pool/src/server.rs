//! Stateless HTTP server hosting the pool API (`/v1/pool/*`), the signed dual-SPKI pin
//! manifest (`/v1/pool/pins`) and an RFC 9458 OHTTP gateway (`/ohttp`, `/ohttp-config`).
//!
//! * Every response is `Cache-Control: no-store`, never sets cookies, never echoes
//!   `X-Forwarded-For`/`Forwarded`.
//! * The socket peer address is discarded on accept and never stored or logged.
//! * OHTTP requests/responses are single-frame buckets (16,384 or 32,768 B) via
//!   `lec_net::ohttp::OhttpGateway` (HPKE X25519/HKDF-SHA256/ChaCha20Poly1305).

use crate::api::handle_api_request;
use crate::coordinator::{now_unix, PoolCoordinator};
use crate::error::PoolError;
use lec_net::ohttp::{OhttpGateway, OhttpHttpResponse, OhttpKeyBundle};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

/// Maximum plain JSON request body (64 KiB).
pub const MAX_JSON_BODY: usize = 65_536;
/// Maximum OHTTP body (one 32,768 B single-frame bucket).
pub const MAX_OHTTP_BODY: usize = 32_768;

pub struct PoolServer {
    pub bind: SocketAddr,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl PoolServer {
    /// Start the stateless pool server in a background thread.
    pub fn start(
        bind: SocketAddr,
        coord: Arc<Mutex<PoolCoordinator>>,
        ohttp_bundle: OhttpKeyBundle,
    ) -> Result<Self, PoolError> {
        let gateway = Arc::new(
            OhttpGateway::new(ohttp_bundle)
                .map_err(|_| PoolError::Transport("OHTTP gateway setup failed"))?,
        );
        let listener =
            TcpListener::bind(bind).map_err(|e| PoolError::Internal(leak(&e.to_string())))?;
        let actual = listener
            .local_addr()
            .map_err(|e| PoolError::Internal(leak(&e.to_string())))?;
        listener
            .set_nonblocking(true)
            .map_err(|e| PoolError::Internal(leak(&e.to_string())))?;
        let stop = Arc::new(AtomicBool::new(false));
        let stop_thread = stop.clone();
        let thread = std::thread::Builder::new()
            .name("lec-pool-http".into())
            .spawn(move || {
                while !stop_thread.load(Ordering::SeqCst) {
                    match listener.accept() {
                        Ok((stream, _peer)) => {
                            // Peer address intentionally ignored: zero client-IP logging.
                            let _ = handle_connection(stream, &coord, &gateway);
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                            std::thread::sleep(Duration::from_millis(15));
                        }
                        Err(_) => std::thread::sleep(Duration::from_millis(40)),
                    }
                }
            })
            .map_err(|e| PoolError::Internal(leak(&e.to_string())))?;
        Ok(PoolServer {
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

impl Drop for PoolServer {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn leak(s: &str) -> &'static str {
    // Static error strings keep the error type allocation-free; the detail is omitted
    // from client responses anyway.
    let _ = s;
    "pool server I/O error"
}

fn write_http(
    stream: &mut TcpStream,
    status: u16,
    content_type: &str,
    body: &[u8],
) -> std::io::Result<()> {
    let reason = match status {
        200 => "OK",
        201 => "Created",
        202 => "Accepted",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        409 => "Conflict",
        410 => "Gone",
        413 => "Payload Too Large",
        422 => "Unprocessable Entity",
        429 => "Too Many Requests",
        431 => "Request Header Fields Too Large",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        _ => "Error",
    };
    let head = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(head.as_bytes())?;
    stream.write_all(body)?;
    stream.flush()
}

fn handle_connection(
    mut stream: TcpStream,
    coord: &Arc<Mutex<PoolCoordinator>>,
    gateway: &Arc<OhttpGateway>,
) -> std::io::Result<()> {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));
    let mut buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 4096];
    let header_end = loop {
        if let Some(p) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break p;
        }
        if buf.len() > 65_536 {
            write_http(
                &mut stream,
                431,
                "application/json",
                br#"{"ok":false,"error":{"lec_code":"E-0903","message":"headers too large"}}"#,
            )?;
            return Ok(());
        }
        let n = stream.read(&mut tmp)?;
        if n == 0 {
            return Ok(());
        }
        buf.extend_from_slice(&tmp[..n]);
    };
    let head = String::from_utf8_lossy(&buf[..header_end]).to_string();
    let mut lines = head.lines();
    let Some(request_line) = lines.next() else {
        return Ok(());
    };
    let parts: Vec<&str> = request_line.split_whitespace().collect();
    if parts.len() < 2 {
        write_http(
            &mut stream,
            400,
            "application/json",
            br#"{"ok":false,"error":{"lec_code":"E-0903","message":"malformed request"}}"#,
        )?;
        return Ok(());
    }
    let method = parts[0].to_string();
    let path_full = parts[1].to_string();
    let path = path_full.split('?').next().unwrap_or("/").to_string();
    let mut content_len = 0usize;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("content-length") {
                content_len = v.trim().parse::<usize>().unwrap_or(0);
            }
        }
    }
    let max_body = if path == "/ohttp" {
        MAX_OHTTP_BODY
    } else {
        MAX_JSON_BODY
    };
    if content_len > max_body {
        write_http(
            &mut stream,
            413,
            "application/json",
            br#"{"ok":false,"error":{"lec_code":"E-0201","message":"body exceeds single-frame limit"}}"#,
        )?;
        return Ok(());
    }
    let body_start = header_end + 4;
    while buf.len() < body_start + content_len {
        let n = stream.read(&mut tmp)?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&tmp[..n]);
    }
    let body = if buf.len() >= body_start + content_len {
        buf[body_start..body_start + content_len].to_vec()
    } else {
        write_http(
            &mut stream,
            400,
            "application/json",
            br#"{"ok":false,"error":{"lec_code":"E-0903","message":"truncated body"}}"#,
        )?;
        return Ok(());
    };

    if method == "GET" && path == "/ohttp-config" {
        return write_http(
            &mut stream,
            200,
            "application/ohttp-keys",
            gateway.encoded_config_list(),
        );
    }
    if method == "POST" && path == "/ohttp" {
        let sealed = {
            let gateway = gateway.clone();
            let coord = coord.clone();
            let body_clone = body.clone();
            gateway.handle(&body_clone, |req| {
                let inner_path = req.path.split('?').next().unwrap_or("/").to_string();
                let now = now_unix();
                let mut guard = match coord.lock() {
                    Ok(g) => g,
                    Err(_) => {
                        return OhttpHttpResponse::error(500, "E-0905", "coordinator lock poisoned")
                    }
                };
                let resp = handle_api_request(&mut guard, &req.method, &inner_path, &req.body, now);
                OhttpHttpResponse {
                    status: resp.status,
                    headers: vec![("content-type".into(), resp.content_type.to_string())],
                    body: resp.body,
                }
            })
        };
        return match sealed {
            Ok(bytes) => write_http(&mut stream, 200, "application/octet-stream", &bytes),
            Err(e) => {
                let body = format!(
                    "{{\"ok\":false,\"error\":{{\"lec_code\":\"{}\",\"message\":\"OHTTP gateway error\"}}}}",
                    e.code()
                );
                write_http(&mut stream, 400, "application/json", body.as_bytes())
            }
        };
    }

    let now = now_unix();
    let resp = {
        let mut guard = match coord.lock() {
            Ok(g) => g,
            Err(_) => {
                write_http(
                    &mut stream,
                    500,
                    "application/json",
                    br#"{"ok":false,"error":{"lec_code":"E-0905","message":"coordinator unavailable"}}"#,
                )?;
                return Ok(());
            }
        };
        handle_api_request(&mut guard, &method, &path, &body, now)
    };
    write_http(&mut stream, resp.status, resp.content_type, &resp.body)
}
