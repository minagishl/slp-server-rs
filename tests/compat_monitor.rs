//! Compatibility tests for the HTTP monitor (`GET /info`).
//!
//! Spec: `server/src/monitor.ts`
//! - `GET /info` → `{ online, version }`
//! - CORS enabled
//! - `online` reflects live peer count (`getClientSize()`)

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::*;
use slp_server_rs::monitor::MonitorState;
use slp_server_rs::protocol::ForwarderType;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

async fn start_monitor(version: &str) -> (u16, Arc<MonitorState>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);

    let state = MonitorState::new(version);
    let s = Arc::clone(&state);
    tokio::spawn(async move {
        slp_server_rs::monitor::serve(port, s).await.unwrap();
    });
    tokio::time::sleep(Duration::from_millis(30)).await;
    (port, state)
}

async fn http_get(port: u16, path: &str) -> (u16, String, String) {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let req = format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
    stream.write_all(req.as_bytes()).await.unwrap();

    let mut buf = Vec::new();
    stream.read_to_end(&mut buf).await.unwrap();
    let text = String::from_utf8_lossy(&buf).into_owned();
    let (headers, body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    let status: u16 = headers
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    (status, headers.to_string(), body.to_string())
}

#[tokio::test]
async fn info_json_shape_matches_upstream() {
    let (port, state) = start_monitor("1.0.0-alpha.2").await;
    state.set_online(42);

    let (status, headers, body) = http_get(port, "/info").await;
    assert_eq!(status, 200);
    assert!(headers.to_lowercase().contains("application/json"));
    assert!(headers
        .to_lowercase()
        .contains("access-control-allow-origin: *"));
    assert_eq!(body, "{\"online\":42,\"version\":\"1.0.0-alpha.2\"}");
}

#[tokio::test]
async fn info_tracks_live_udp_peers() {
    let h = start_server(None).await;

    // Bind monitor on the same port as UDP (upstream does this).
    let mon_port = {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let p = listener.local_addr().unwrap().port();
        drop(listener);
        let state = Arc::clone(&h.monitor);
        tokio::spawn(async move {
            slp_server_rs::monitor::serve(p, state).await.unwrap();
        });
        tokio::time::sleep(Duration::from_millis(30)).await;
        p
    };

    let (_, _, body0) = http_get(mon_port, "/info").await;
    assert!(body0.contains("\"online\":0"), "body={body0}");

    let a = client(h.port).await;
    let b = client(h.port).await;
    a.send(&[ForwarderType::Keepalive.as_u8()]).await.unwrap();
    b.send(&[ForwarderType::Keepalive.as_u8()]).await.unwrap();
    tokio::time::sleep(Duration::from_millis(30)).await;

    let (_, _, body) = http_get(mon_port, "/info").await;
    assert!(
        body.contains("\"online\":2"),
        "expected online=2, body={body}"
    );
}

#[tokio::test]
async fn cors_preflight_returns_204() {
    let (port, _) = start_monitor("test").await;

    let mut stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let req = "OPTIONS /info HTTP/1.1\r\nHost: localhost\r\nOrigin: http://example.com\r\nConnection: close\r\n\r\n";
    stream.write_all(req.as_bytes()).await.unwrap();
    let mut buf = Vec::new();
    stream.read_to_end(&mut buf).await.unwrap();
    let text = String::from_utf8_lossy(&buf);
    assert!(text.contains("204"), "got {text}");
    assert!(text
        .to_lowercase()
        .contains("access-control-allow-origin: *"));
}
