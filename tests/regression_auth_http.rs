//! The HTTP auth provider against a local mock backend (needs the `http-auth` feature).
#![cfg(feature = "http-auth")]

use std::sync::{Arc, Mutex};

use sha1::{Digest, Sha1};
use slp_server_rs::auth::{sha1_bytes, AuthErrorKind, AuthProvider, HttpAuthProvider};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

fn response_for(password: &str, challenge: &[u8]) -> [u8; 20] {
    let mut h = Sha1::new();
    h.update(sha1_bytes(password));
    h.update(challenge);
    h.finalize().into()
}

const CHALLENGE: [u8; 63] = [7; 63];

/// Tiny HTTP server: records request lines, answers every request with `reply(path)`.
async fn mock_http(
    reply: impl Fn(&str) -> Vec<u8> + Send + Sync + 'static,
) -> (String, Arc<Mutex<Vec<String>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/auth", listener.local_addr().unwrap());
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = Arc::clone(&seen);
    let reply = Arc::new(reply);
    tokio::spawn(async move {
        loop {
            let (mut s, _) = listener.accept().await.unwrap();
            let (log, reply) = (Arc::clone(&log), Arc::clone(&reply));
            tokio::spawn(async move {
                let mut buf = vec![0u8; 8192];
                let mut n = 0;
                while !buf[..n].windows(4).any(|w| w == b"\r\n\r\n") {
                    let r = s.read(&mut buf[n..]).await.unwrap_or(0);
                    if r == 0 {
                        return;
                    }
                    n += r;
                }
                let head = String::from_utf8_lossy(&buf[..n]).into_owned();
                let line = head.lines().next().unwrap_or("").to_string();
                let target = line.split_whitespace().nth(1).unwrap_or("").to_string();
                log.lock().unwrap().push(target.clone());
                let _ = s.write_all(&reply(&target)).await;
                let _ = s.shutdown().await;
            });
        }
    });
    (url, seen)
}

fn http_json(body: &str) -> Vec<u8> {
    format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

#[tokio::test]
async fn http_provider_encodes_the_username_and_verifies_the_hash() {
    let hash: String = sha1_bytes("pw")
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let body = format!(r#"{{"passwordSHA1":"{hash}"}}"#);
    let (url, seen) = mock_http(move |_| http_json(&body)).await;
    let p = HttpAuthProvider::new(url);

    let user = "a b&c=d#é";
    assert!(p
        .verify(user, &CHALLENGE, &response_for("pw", &CHALLENGE))
        .await
        .unwrap());
    assert!(!p
        .verify(user, &CHALLENGE, &response_for("other", &CHALLENGE))
        .await
        .unwrap());
    assert_eq!(
        seen.lock().unwrap()[0],
        "/auth?username=a%20b%26c%3Dd%23%C3%A9"
    );
}

#[tokio::test]
async fn http_provider_rejects_oversized_and_malformed_answers() {
    let (url, _) = mock_http(|target| {
        if target.contains("big") {
            let pad = " ".repeat(64 * 1024);
            http_json(&format!(r#"{{"passwordSHA1":"{}"{pad}}}"#, "0".repeat(40)))
        } else if target.contains("err") {
            http_json(r#"{"error":"nope\u001b[31m"}"#)
        } else if target.contains("short") {
            http_json(r#"{"passwordSHA1":"abcd"}"#)
        } else {
            http_json("not json")
        }
    })
    .await;
    let p = HttpAuthProvider::new(url);
    for user in ["big", "err", "short", "junk"] {
        let e = p.verify(user, &CHALLENGE, &[0; 20]).await.unwrap_err();
        assert_eq!(e.kind, AuthErrorKind::UpstreamError, "{user}");
    }
}
