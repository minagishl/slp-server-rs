//! Regression tests for the hardened HTTP monitor.

use std::sync::Arc;
use std::time::{Duration, Instant};

use slp_server_rs::monitor::{serve_listener, MonitorConfig, MonitorState};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

async fn start(version: &str, config: MonitorConfig) -> (u16, Arc<MonitorState>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let state = MonitorState::new(version);
    tokio::spawn(serve_listener(listener, Arc::clone(&state), config));
    (port, state)
}

async fn read_all(stream: &mut TcpStream) -> String {
    let mut out = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut out)).await;
    String::from_utf8_lossy(&out).into_owned()
}

fn status(resp: &str) -> u16 {
    resp.split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0)
}

#[tokio::test]
async fn request_split_across_tcp_segments_is_served() {
    let (port, state) = start("1.2.3", MonitorConfig::default()).await;
    state.set_online(7);
    let mut s = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    s.set_nodelay(true).unwrap();
    for part in ["GE", "T /in", "fo HTTP/1.1\r\nHo", "st: x\r\n\r", "\n"] {
        s.write_all(part.as_bytes()).await.unwrap();
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
    let resp = read_all(&mut s).await;
    assert_eq!(status(&resp), 200, "{resp}");
    assert!(
        resp.ends_with("{\"online\":7,\"version\":\"1.2.3\"}"),
        "{resp}"
    );
}

#[tokio::test]
async fn slow_client_is_cut_off_by_a_total_deadline() {
    let cfg = MonitorConfig {
        read_timeout: Duration::from_millis(300),
        ..MonitorConfig::default()
    };
    let (port, _) = start("t", cfg).await;
    let mut s = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let started = Instant::now();
    // One byte every 100 ms never finishes the head; each read alone would be "fast".
    let mut buf = [0u8; 64];
    for b in b"GET /info HTTP/1.1\r\nX-Slow: " {
        if s.write_all(&[*b]).await.is_err() {
            break;
        }
        tokio::select! {
            r = s.read(&mut buf) => { assert!(matches!(r, Ok(0) | Err(_))); break; }
            _ = tokio::time::sleep(Duration::from_millis(100)) => {}
        }
    }
    let n = tokio::time::timeout(Duration::from_secs(2), s.read(&mut buf)).await;
    assert!(
        matches!(n, Ok(Ok(0)) | Ok(Err(_))),
        "connection must be closed"
    );
    assert!(started.elapsed() < Duration::from_secs(2));
}

#[tokio::test]
async fn oversized_head_gets_431() {
    let (port, _) = start("t", MonitorConfig::default()).await;
    let mut s = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let junk = vec![b'a'; 20 * 1024];
    let _ = s.write_all(b"GET /info HTTP/1.1\r\nX: ").await;
    let _ = s.write_all(&junk).await;
    let resp = read_all(&mut s).await;
    assert_eq!(status(&resp), 431, "{resp}");
}

#[tokio::test]
async fn connection_limit_sheds_load_and_recovers() {
    let cfg = MonitorConfig {
        max_connections: 3,
        read_timeout: Duration::from_millis(600),
        ..MonitorConfig::default()
    };
    let (port, _) = start("t", cfg).await;
    // Three idle connections occupy every slot.
    let mut idle = Vec::new();
    for _ in 0..3 {
        idle.push(TcpStream::connect(("127.0.0.1", port)).await.unwrap());
    }
    tokio::time::sleep(Duration::from_millis(100)).await;

    let mut extra = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let _ = extra
        .write_all(b"GET /info HTTP/1.1\r\nHost: x\r\n\r\n")
        .await;
    let resp = read_all(&mut extra).await;
    assert!(
        resp.is_empty(),
        "over-limit connection must be dropped, got {resp:?}"
    );

    // The idle ones time out and free their slots.
    tokio::time::sleep(Duration::from_millis(800)).await;
    let mut ok = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    ok.write_all(b"GET /info HTTP/1.1\r\nHost: x\r\n\r\n")
        .await
        .unwrap();
    assert_eq!(status(&read_all(&mut ok).await), 200);
    drop(idle);
}

#[tokio::test]
async fn options_is_answered_without_a_body_for_any_path() {
    let (port, _) = start("t", MonitorConfig::default()).await;
    let mut s = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    s.write_all(b"OPTIONS /whatever HTTP/1.1\r\nOrigin: http://a\r\nAccess-Control-Request-Method: GET\r\n\r\n")
        .await
        .unwrap();
    let resp = read_all(&mut s).await.to_lowercase();
    assert_eq!(status(&resp), 204);
    assert!(resp.contains("access-control-allow-origin: *"));
    assert!(resp.contains("content-length: 0"));
}

#[tokio::test]
async fn info_shape_head_and_error_statuses() {
    let (port, state) = start("1.0.0-alpha.2", MonitorConfig::default()).await;
    state.set_online(3);
    let get = |req: &'static str| async move {
        let mut s = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        s.write_all(req.as_bytes()).await.unwrap();
        read_all(&mut s).await
    };

    let r = get("GET /info?x=1 HTTP/1.1\r\nHost: x\r\n\r\n").await;
    assert_eq!(status(&r), 200);
    assert!(r.to_lowercase().contains("access-control-allow-origin: *"));
    assert!(r.ends_with("{\"online\":3,\"version\":\"1.0.0-alpha.2\"}"));

    let r = get("HEAD /info HTTP/1.1\r\nHost: x\r\n\r\n").await;
    assert_eq!(status(&r), 200);
    assert!(r.ends_with("\r\n\r\n"), "HEAD has no body: {r:?}");

    assert_eq!(status(&get("GET /nope HTTP/1.1\r\n\r\n").await), 404);
    assert_eq!(status(&get("POST /info HTTP/1.1\r\n\r\n").await), 405);
    assert_eq!(status(&get("garbage\r\n\r\n").await), 400);
}

#[tokio::test]
async fn version_is_json_escaped_once() {
    let nasty = "1.0\"\\\n\u{1}x";
    let (port, _) = start(nasty, MonitorConfig::default()).await;
    let mut s = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    s.write_all(b"GET /info HTTP/1.1\r\n\r\n").await.unwrap();
    let resp = read_all(&mut s).await;
    let body = resp.split_once("\r\n\r\n").unwrap().1;
    let v: serde_json::Value = serde_json::from_str(body).expect("valid JSON");
    assert_eq!(v["version"], nasty);
}
