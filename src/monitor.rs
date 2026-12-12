//! Minimal HTTP monitor exposing `GET /info` (compatible with the Node server).
//!
//! It is reachable from the internet, so it is defensive by construction:
//! - at most [`MonitorConfig::max_connections`] connections are served at once; further ones are
//!   closed immediately (no queue, no per-connection state);
//! - the whole request head must arrive within [`MonitorConfig::read_timeout`] (a total deadline,
//!   not per read, so a byte-per-second Slowloris client cannot hold a slot) and the response must
//!   be written within [`MonitorConfig::write_timeout`];
//! - the request head is capped at [`MonitorConfig::max_header_bytes`] and may arrive in any number
//!   of TCP segments;
//! - accept errors (e.g. out of file descriptors) never stop the server.
//!
//! All work is bounded per connection and independent of the UDP relay state.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;
use tokio::time;

pub struct MonitorState {
    pub online: AtomicUsize,
    pub version: String,
    /// `version` as a JSON string literal (quotes included), escaped once at construction.
    version_json: Box<str>,
}

impl MonitorState {
    pub fn new(version: impl Into<String>) -> Arc<Self> {
        let version = version.into();
        let version_json = serde_json::to_string(&version)
            .expect("a string always serialises")
            .into_boxed_str();
        Arc::new(Self {
            online: AtomicUsize::new(0),
            version,
            version_json,
        })
    }

    pub fn set_online(&self, n: usize) {
        self.online.store(n, Ordering::Relaxed);
    }
}

/// Limits for the HTTP monitor.
#[derive(Debug, Clone, Copy)]
pub struct MonitorConfig {
    pub max_connections: usize,
    /// Total time allowed for receiving the request head.
    pub read_timeout: Duration,
    /// Total time allowed for sending the response.
    pub write_timeout: Duration,
    pub max_header_bytes: usize,
}

impl Default for MonitorConfig {
    fn default() -> Self {
        Self {
            max_connections: 64,
            read_timeout: Duration::from_secs(5),
            write_timeout: Duration::from_secs(5),
            max_header_bytes: 8 * 1024,
        }
    }
}

const PREFLIGHT: &[u8] = b"HTTP/1.1 204 No Content\r\n\
Access-Control-Allow-Origin: *\r\n\
Access-Control-Allow-Methods: GET, OPTIONS\r\n\
Access-Control-Allow-Headers: *\r\n\
Content-Length: 0\r\n\
Connection: close\r\n\
\r\n";

// Fixed error responses, assembled at compile time. A unit test checks each Content-Length.
const NOT_FOUND: &[u8] = b"HTTP/1.1 404 Not Found\r\n\
Content-Type: application/json\r\n\
Access-Control-Allow-Origin: *\r\n\
Access-Control-Allow-Methods: GET, OPTIONS\r\n\
Access-Control-Allow-Headers: *\r\n\
Content-Length: 21\r\n\
Connection: close\r\n\
\r\n\
{\"error\":\"not found\"}";
const METHOD_NOT_ALLOWED: &[u8] = b"HTTP/1.1 405 Method Not Allowed\r\n\
Content-Type: application/json\r\n\
Access-Control-Allow-Origin: *\r\n\
Access-Control-Allow-Methods: GET, OPTIONS\r\n\
Access-Control-Allow-Headers: *\r\n\
Content-Length: 30\r\n\
Connection: close\r\n\
\r\n\
{\"error\":\"method not allowed\"}";
const BAD_REQUEST: &[u8] = b"HTTP/1.1 400 Bad Request\r\n\
Content-Type: application/json\r\n\
Access-Control-Allow-Origin: *\r\n\
Access-Control-Allow-Methods: GET, OPTIONS\r\n\
Access-Control-Allow-Headers: *\r\n\
Content-Length: 23\r\n\
Connection: close\r\n\
\r\n\
{\"error\":\"bad request\"}";
const HEADER_TOO_LARGE: &[u8] = b"HTTP/1.1 431 Request Header Fields Too Large\r\n\
Content-Type: application/json\r\n\
Access-Control-Allow-Origin: *\r\n\
Access-Control-Allow-Methods: GET, OPTIONS\r\n\
Access-Control-Allow-Headers: *\r\n\
Content-Length: 28\r\n\
Connection: close\r\n\
\r\n\
{\"error\":\"header too large\"}";

/// Serve a tiny HTTP API on `port` (TCP). Only `GET /info` is implemented.
pub async fn serve(port: u16, state: Arc<MonitorState>) -> std::io::Result<()> {
    let listener = TcpListener::bind(("0.0.0.0", port)).await?;
    eprintln!("\nMonitor service started on port {port}/tcp");
    eprintln!("***************************************");
    serve_listener(listener, state, MonitorConfig::default()).await
}

/// Accept loop on an existing listener. Never returns unless the listener is unusable.
pub async fn serve_listener(
    listener: TcpListener,
    state: Arc<MonitorState>,
    config: MonitorConfig,
) -> std::io::Result<()> {
    let slots = Arc::new(Semaphore::new(config.max_connections));
    loop {
        let stream = match listener.accept().await {
            Ok((stream, _)) => stream,
            Err(e) => {
                // EMFILE/ENFILE/ECONNABORTED...: back off instead of dying or spinning.
                tracing::warn!("monitor accept error: {e}");
                time::sleep(Duration::from_millis(50)).await;
                continue;
            }
        };
        let Ok(permit) = Arc::clone(&slots).try_acquire_owned() else {
            continue; // over the limit: drop the connection right away
        };
        let state = Arc::clone(&state);
        tokio::spawn(async move {
            let _permit = permit;
            if let Err(e) = handle_connection(stream, &state, &config).await {
                tracing::debug!("monitor connection error: {e}");
            }
        });
    }
}

enum Head {
    /// A complete request head of this many bytes.
    Complete(usize),
    TooLarge,
    /// The peer closed before finishing the head.
    Closed,
}

/// Read until the blank line that ends the head, in as many segments as needed.
async fn read_head(
    stream: &mut TcpStream,
    buf: &mut [u8],
    max: usize,
) -> std::io::Result<(Head, usize)> {
    let max = max.min(buf.len());
    let mut filled = 0;
    loop {
        if filled == max {
            return Ok((Head::TooLarge, filled));
        }
        let n = stream.read(&mut buf[filled..max]).await?;
        if n == 0 {
            return Ok((Head::Closed, filled));
        }
        // The terminator may straddle two reads: rescan the last 3 bytes of the old data.
        let from = filled.saturating_sub(3);
        filled += n;
        if let Some(pos) = buf[from..filled].windows(4).position(|w| w == b"\r\n\r\n") {
            return Ok((Head::Complete(from + pos + 4), filled));
        }
    }
}

async fn handle_connection(
    mut stream: TcpStream,
    state: &MonitorState,
    config: &MonitorConfig,
) -> std::io::Result<()> {
    let mut buf = [0u8; 16 * 1024];
    let head = time::timeout(
        config.read_timeout,
        read_head(&mut stream, &mut buf, config.max_header_bytes),
    )
    .await;
    let (head, _) = match head {
        Ok(r) => r?,
        Err(_) => return Ok(()), // too slow: just close
    };

    let head_len = match head {
        Head::Closed => return Ok(()),
        Head::TooLarge => return respond(&mut stream, HEADER_TOO_LARGE, config).await,
        Head::Complete(n) => n,
    };

    // Request line: `METHOD SP target SP version`.
    let line = buf[..head_len]
        .split(|&b| b == b'\n')
        .next()
        .unwrap_or_default();
    let mut parts = line
        .split(|&b| b == b' ')
        .map(|p| p.strip_suffix(b"\r").unwrap_or(p));
    let (Some(method), Some(target), Some(_version)) = (parts.next(), parts.next(), parts.next())
    else {
        return respond(&mut stream, BAD_REQUEST, config).await;
    };
    if target.first() != Some(&b'/') {
        return respond(&mut stream, BAD_REQUEST, config).await;
    }

    // CORS preflight first: it needs no state and no generated response.
    if method == b"OPTIONS" {
        return respond(&mut stream, PREFLIGHT, config).await;
    }

    let path = target.split(|&b| b == b'?').next().unwrap_or(target);
    match (method, path) {
        (b"GET" | b"HEAD", b"/info") => {
            let online = state.online.load(Ordering::Relaxed);
            let body = format!("{{\"online\":{online},\"version\":{}}}", state.version_json);
            let mut resp = format!(
                "HTTP/1.1 200 OK\r\n\
                 Content-Type: application/json\r\n\
                 Access-Control-Allow-Origin: *\r\n\
                 Access-Control-Allow-Methods: GET, OPTIONS\r\n\
                 Access-Control-Allow-Headers: *\r\n\
                 Content-Length: {}\r\n\
                 Connection: close\r\n\
                 \r\n",
                body.len()
            );
            if method == b"GET" {
                resp.push_str(&body);
            }
            respond(&mut stream, resp.as_bytes(), config).await
        }
        (b"GET" | b"HEAD", _) => respond(&mut stream, NOT_FOUND, config).await,
        _ => respond(&mut stream, METHOD_NOT_ALLOWED, config).await,
    }
}

async fn respond(
    stream: &mut TcpStream,
    bytes: &[u8],
    config: &MonitorConfig,
) -> std::io::Result<()> {
    let write = async {
        stream.write_all(bytes).await?;
        stream.shutdown().await
    };
    match time::timeout(config.write_timeout, write).await {
        Ok(r) => r,
        Err(_) => Ok(()), // client not reading: give up
    }
}

/// Bind address helper for tests.
pub fn addr(port: u16) -> SocketAddr {
    SocketAddr::from(([0, 0, 0, 0], port))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fixed_responses_declare_their_exact_body_length() {
        for resp in [NOT_FOUND, METHOD_NOT_ALLOWED, BAD_REQUEST, HEADER_TOO_LARGE] {
            let text = std::str::from_utf8(resp).unwrap();
            let (head, body) = text.split_once("\r\n\r\n").unwrap();
            let declared: usize = head
                .lines()
                .find_map(|l| l.strip_prefix("Content-Length: "))
                .unwrap()
                .parse()
                .unwrap();
            assert_eq!(declared, body.len(), "{text}");
        }
    }
}
