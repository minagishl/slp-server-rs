//! Minimal HTTP monitor exposing `GET /info` (compatible with the Node server).

use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

pub struct MonitorState {
    pub online: AtomicUsize,
    pub version: String,
}

impl MonitorState {
    pub fn new(version: impl Into<String>) -> Arc<Self> {
        Arc::new(Self {
            online: AtomicUsize::new(0),
            version: version.into(),
        })
    }

    pub fn set_online(&self, n: usize) {
        self.online.store(n, Ordering::Relaxed);
    }
}

/// Serve a tiny HTTP API on `port` (TCP). Only `GET /info` is implemented.
pub async fn serve(port: u16, state: Arc<MonitorState>) -> std::io::Result<()> {
    let listener = TcpListener::bind(("0.0.0.0", port)).await?;
    eprintln!("\nMonitor service started on port {port}/tcp");
    eprintln!("***************************************");

    loop {
        let (stream, _) = listener.accept().await?;
        let state = Arc::clone(&state);
        tokio::spawn(async move {
            if let Err(e) = handle_connection(stream, &state).await {
                tracing::debug!("monitor connection error: {e}");
            }
        });
    }
}

async fn handle_connection(mut stream: TcpStream, state: &MonitorState) -> std::io::Result<()> {
    let mut buf = [0u8; 1024];
    let n = stream.read(&mut buf).await?;
    if n == 0 {
        return Ok(());
    }
    let req = String::from_utf8_lossy(&buf[..n]);
    let path = req.lines().next().and_then(|line| {
        // "GET /info HTTP/1.1"
        let mut parts = line.split_whitespace();
        let method = parts.next()?;
        let path = parts.next()?;
        Some((method, path))
    });

    let (status, body) = match path {
        Some(("GET", p)) if p == "/info" || p.starts_with("/info?") => {
            let online = state.online.load(Ordering::Relaxed);
            let body = format!(
                "{{\"online\":{},\"version\":\"{}\"}}",
                online,
                escape_json(&state.version)
            );
            ("200 OK", body)
        }
        Some(("GET", _)) => ("404 Not Found", "{\"error\":\"not found\"}".to_string()),
        Some((_, _)) => (
            "405 Method Not Allowed",
            "{\"error\":\"method not allowed\"}".to_string(),
        ),
        None => ("400 Bad Request", "{\"error\":\"bad request\"}".to_string()),
    };

    let resp = format!(
        "HTTP/1.1 {status}\r\n\
         Content-Type: application/json\r\n\
         Access-Control-Allow-Origin: *\r\n\
         Access-Control-Allow-Methods: GET, OPTIONS\r\n\
         Access-Control-Allow-Headers: *\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\
         \r\n\
         {body}",
        body.len()
    );

    // Handle CORS preflight quickly if needed.
    if req.starts_with("OPTIONS ") {
        let preflight = "HTTP/1.1 204 No Content\r\n\
             Access-Control-Allow-Origin: *\r\n\
             Access-Control-Allow-Methods: GET, OPTIONS\r\n\
             Access-Control-Allow-Headers: *\r\n\
             Content-Length: 0\r\n\
             Connection: close\r\n\
             \r\n";
        stream.write_all(preflight.as_bytes()).await?;
        return Ok(());
    }

    stream.write_all(resp.as_bytes()).await?;
    Ok(())
}

fn escape_json(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

/// Bind address helper for tests.
pub fn addr(port: u16) -> SocketAddr {
    SocketAddr::from(([0, 0, 0, 0], port))
}
