//! Provider-level behaviour: JSON hot reload and the HTTP provider's request/response handling.

use std::fs::{self, File};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use sha1::{Digest, Sha1};
use slp_server_rs::auth::{
    sha1_bytes, AuthErrorKind, AuthProvider, HttpAuthProvider, JsonAuthProvider,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

fn response_for(password: &str, challenge: &[u8]) -> [u8; 20] {
    let mut h = Sha1::new();
    h.update(sha1_bytes(password));
    h.update(challenge);
    h.finalize().into()
}

const CHALLENGE: [u8; 63] = [7; 63];

/// Rewrite the file and force a distinct modification time, whatever the FS timestamp granularity.
fn write_users(path: &std::path::Path, json: &str, generation: u64) {
    fs::write(path, json).unwrap();
    let f = File::options().write(true).open(path).unwrap();
    f.set_modified(SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000 + generation))
        .unwrap();
}

#[tokio::test]
async fn json_provider_picks_up_edits() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("users.json");
    write_users(&path, r#"{"alice":"one"}"#, 1);
    let p = JsonAuthProvider::open_with_interval(&path, Duration::ZERO)
        .await
        .unwrap();

    assert!(p
        .verify("alice", &CHALLENGE, &response_for("one", &CHALLENGE))
        .await
        .unwrap());
    assert!(p.verify("bob", &CHALLENGE, &[0; 20]).await.is_err());

    write_users(&path, r#"{"alice":"two","bob":"three"}"#, 2);
    assert!(!p
        .verify("alice", &CHALLENGE, &response_for("one", &CHALLENGE))
        .await
        .unwrap());
    assert!(p
        .verify("alice", &CHALLENGE, &response_for("two", &CHALLENGE))
        .await
        .unwrap());
    assert!(p
        .verify("bob", &CHALLENGE, &response_for("three", &CHALLENGE))
        .await
        .unwrap());
}

#[tokio::test]
async fn json_provider_keeps_previous_users_when_the_file_breaks_or_vanishes() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("users.json");
    write_users(&path, r#"{"alice":"one"}"#, 1);
    let p = JsonAuthProvider::open_with_interval(&path, Duration::ZERO)
        .await
        .unwrap();

    write_users(&path, "{ this is not json", 2);
    assert!(p
        .verify("alice", &CHALLENGE, &response_for("one", &CHALLENGE))
        .await
        .unwrap());

    write_users(&path, r#"{"alice":{"sha1":"zz"}}"#, 3);
    assert!(p
        .verify("alice", &CHALLENGE, &response_for("one", &CHALLENGE))
        .await
        .unwrap());

    fs::remove_file(&path).unwrap();
    assert!(p
        .verify("alice", &CHALLENGE, &response_for("one", &CHALLENGE))
        .await
        .unwrap());

    // Recovery once the file is valid again.
    write_users(&path, r#"{"alice":"fixed"}"#, 4);
    assert!(p
        .verify("alice", &CHALLENGE, &response_for("fixed", &CHALLENGE))
        .await
        .unwrap());
}

#[tokio::test]
async fn json_provider_survives_concurrent_verifies_during_reloads() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("users.json");
    write_users(&path, r#"{"alice":"one"}"#, 1);
    let p = Arc::new(
        JsonAuthProvider::open_with_interval(&path, Duration::ZERO)
            .await
            .unwrap(),
    );

    let mut tasks = Vec::new();
    for _ in 0..16 {
        let p = Arc::clone(&p);
        tasks.push(tokio::spawn(async move {
            for _ in 0..200 {
                // A reload must never expose a half-built table: alice exists in every snapshot
                // (which password matches depends on the moment, so only the result's presence
                // is asserted).
                for pw in ["one", "two"] {
                    p.verify("alice", &CHALLENGE, &response_for(pw, &CHALLENGE))
                        .await
                        .expect("alice must always exist");
                }
            }
        }));
    }
    for g in 2..40u64 {
        let json = if g % 2 == 0 {
            r#"{"alice":"two"}"#
        } else {
            r#"{"alice":"one"}"#
        };
        write_users(&path, json, g);
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
    for t in tasks {
        t.await.unwrap();
    }
}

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
