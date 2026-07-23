//! Compatibility tests for AUTH_ME / INFO auth flow.
//!
//! Spec:
//! - `udpserver.ts` `onNeedAuth` / `BasicAuthProvider.verify`
//! - C client: `hash = sha1(sha1(password) + challenge)` ; response = hash || username
//! - Wrong password → INFO `"Error when login: Wrong password"`
//! - Unknown user → INFO `"Error when login: No such user"`
//! - Unencrypted PING bypasses auth
//! - Challenge is reused until login succeeds
//! - After login, IPV4 relay works normally

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::*;
use sha1::Digest;
use slp_server_rs::auth::{JsonAuthProvider, SimpleAuthProvider};
use slp_server_rs::protocol::ForwarderType;
use tempfile::NamedTempFile;

#[tokio::test]
async fn auth_challenge_format_matches_upstream() {
    let auth = Arc::new(SimpleAuthProvider::new("alice", "secret"));
    let h = start_server(Some(auth)).await;
    let c = client(h.port).await;

    c.send(&[ForwarderType::Keepalive.as_u8()]).await.unwrap();
    let pkt = recv_exact(&c, Duration::from_secs(2)).await;

    // type AuthMe | auth_type=0 | 64 random bytes
    assert_eq!(pkt[0], ForwarderType::AuthMe.as_u8());
    assert_eq!(pkt[1], 0x00);
    assert_eq!(pkt.len(), 1 + 1 + 64);
}

#[tokio::test]
async fn auth_challenge_is_stable_across_retries() {
    let auth = Arc::new(SimpleAuthProvider::new("alice", "secret"));
    let h = start_server(Some(auth)).await;
    let c = client(h.port).await;

    c.send(&[ForwarderType::Keepalive.as_u8()]).await.unwrap();
    let first = recv_exact(&c, Duration::from_secs(2)).await;

    c.send(&[ForwarderType::Keepalive.as_u8()]).await.unwrap();
    let second = recv_exact(&c, Duration::from_secs(2)).await;

    assert_eq!(
        first, second,
        "upstream reuses the same challenge buffer until login"
    );
}

#[tokio::test]
async fn ping_works_without_logging_in() {
    let auth = Arc::new(SimpleAuthProvider::new("alice", "secret"));
    let h = start_server(Some(auth)).await;
    let c = client(h.port).await;

    let ping = [ForwarderType::Ping.as_u8(), 1, 2, 3, 4, 5];
    c.send(&ping).await.unwrap();
    assert_eq!(recv_exact(&c, Duration::from_secs(2)).await, ping[..4]);
}

#[tokio::test]
async fn wrong_password_sends_info_error() {
    let auth = Arc::new(SimpleAuthProvider::new("alice", "secret"));
    let h = start_server(Some(auth)).await;
    let c = client(h.port).await;

    c.send(&[ForwarderType::Keepalive.as_u8()]).await.unwrap();
    let ch = recv_exact(&c, Duration::from_secs(2)).await;
    let challenge = &ch[2..];

    let bad = build_auth_me(b"wrong", challenge, "alice");
    c.send(&bad).await.unwrap();

    let info = recv_exact(&c, Duration::from_secs(2)).await;
    assert_eq!(info[0], ForwarderType::Info.as_u8());
    let msg = std::str::from_utf8(&info[1..]).unwrap();
    assert_eq!(msg, "Error when login: Wrong password");
}

#[tokio::test]
async fn unknown_user_sends_info_error() {
    let auth = Arc::new(SimpleAuthProvider::new("alice", "secret"));
    let h = start_server(Some(auth)).await;
    let c = client(h.port).await;

    c.send(&[ForwarderType::Keepalive.as_u8()]).await.unwrap();
    let ch = recv_exact(&c, Duration::from_secs(2)).await;
    let challenge = &ch[2..];

    // Correct password hash for "secret" but wrong username → No such user
    let bad = build_auth_me(b"secret", challenge, "bob");
    c.send(&bad).await.unwrap();

    let info = recv_exact(&c, Duration::from_secs(2)).await;
    assert_eq!(info[0], ForwarderType::Info.as_u8());
    let msg = std::str::from_utf8(&info[1..]).unwrap();
    assert!(
        msg.contains("No such user"),
        "expected No such user info, got {msg:?}"
    );
}

#[tokio::test]
async fn auth_response_without_username_is_ignored() {
    let auth = Arc::new(SimpleAuthProvider::new("alice", "secret"));
    let h = start_server(Some(auth)).await;
    let c = client(h.port).await;

    c.send(&[ForwarderType::Keepalive.as_u8()]).await.unwrap();
    let ch = recv_exact(&c, Duration::from_secs(2)).await;
    let challenge = &ch[2..];

    // Upstream: `if (payload.byteLength <= 20) return;`
    let mut pkt = vec![ForwarderType::AuthMe.as_u8()];
    pkt.extend_from_slice(&auth_response_hash(b"secret", challenge));
    assert_eq!(pkt.len(), 21);
    c.send(&pkt).await.unwrap();

    assert!(
        recv_opt(&c, Duration::from_millis(200)).await.is_none(),
        "auth payload with only the 20-byte hash must be ignored"
    );

    // Still unauthenticated → another keepalive yields challenge again.
    c.send(&[ForwarderType::Keepalive.as_u8()]).await.unwrap();
    let again = recv_exact(&c, Duration::from_secs(2)).await;
    assert_eq!(again[0], ForwarderType::AuthMe.as_u8());
}

#[tokio::test]
async fn successful_login_then_ipv4_relay() {
    let auth = Arc::new(SimpleAuthProvider::new("alice", "secret"));
    let h = start_server(Some(auth)).await;

    let a = client(h.port).await;
    let b = client(h.port).await;

    login(&a, "alice", b"secret").await.unwrap();
    login(&b, "alice", b"secret").await.unwrap();

    // After auth, IPv4 should relay (broadcast first).
    drain(&a).await;
    drain(&b).await;

    let pkt = ipv4_packet(IP_A, [10, 13, 37, 99], 0x44);
    a.send(&pkt).await.unwrap();
    assert_eq!(recv_exact(&b, Duration::from_secs(2)).await, pkt);
}

#[tokio::test]
async fn ipv4_before_login_does_not_relay() {
    let auth = Arc::new(SimpleAuthProvider::new("alice", "secret"));
    let h = start_server(Some(auth)).await;

    let a = client(h.port).await;
    let b = client(h.port).await;

    // Both get challenged; neither is logged in.
    a.send(&ipv4_packet(IP_A, IP_B, 1)).await.unwrap();
    let _ = recv_exact(&a, Duration::from_secs(2)).await; // AuthMe
    b.send(&[ForwarderType::Keepalive.as_u8()]).await.unwrap();
    let _ = recv_exact(&b, Duration::from_secs(2)).await; // AuthMe

    assert!(
        recv_opt(&b, Duration::from_millis(200)).await.is_none(),
        "unauthenticated IPV4 must not be relayed to other peers"
    );
}

#[tokio::test]
async fn json_auth_plaintext_and_sha1_entries() {
    // Mirrors upstream users.json:
    //   "user1": "password"
    //   "user2": { "sha1": "5baa61e4..." }  // sha1("password")
    let file = NamedTempFile::new().unwrap();
    std::fs::write(
        file.path(),
        r#"{
            "$schema": "./users_schema.json",
            "user1": "password",
            "user2": { "sha1": "5baa61e4c9b93f3f0682250b6cf8331b7ee68fd8" }
        }"#,
    )
    .unwrap();

    let provider = JsonAuthProvider::open(file.path()).await.unwrap();
    let h = start_server(Some(Arc::new(provider))).await;

    let a = client(h.port).await;
    login(&a, "user1", b"password").await.unwrap();

    let b = client(h.port).await;
    login(&b, "user2", b"password").await.unwrap();

    drain(&a).await;
    drain(&b).await;
    let pkt = ipv4_packet(IP_A, [10, 13, 37, 9], 0x10);
    a.send(&pkt).await.unwrap();
    assert_eq!(recv_exact(&b, Duration::from_secs(2)).await, pkt);
}

#[tokio::test]
async fn auth_hash_matches_known_upstream_vector() {
    // password="password" → sha1 = 5baa61e4c9b93f3f0682250b6cf8331b7ee68fd8
    // (same constant used in upstream server/users.json)
    let pw_sha1 = sha1(b"password");
    let hex: String = pw_sha1.iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(hex, "5baa61e4c9b93f3f0682250b6cf8331b7ee68fd8");

    let challenge = [0x42u8; 64];
    let hash = auth_response_hash(b"password", &challenge);

    let mut hasher = sha1::Sha1::new();
    hasher.update(pw_sha1);
    hasher.update(challenge);
    let expected: [u8; 20] = hasher.finalize().into();
    assert_eq!(hash, expected);
}
