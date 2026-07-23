//! Shared helpers for compatibility tests against upstream switch-lan-play server semantics.
//!
//! Behaviour is defined by `server/src/udpserver.ts` + `server/src/auth/*` and
//! the C client's `lan_client_process_auth_me` in `src/lan-client.c`.

#![allow(dead_code)]

use std::sync::Arc;
use std::time::Duration;

use sha1::{Digest, Sha1};
use slp_server_rs::auth::AuthProvider;
use slp_server_rs::monitor::MonitorState;
use slp_server_rs::protocol::ForwarderType;
use slp_server_rs::{ServerConfig, SlpServer};
use tokio::net::UdpSocket;
use tokio::time::timeout;

pub const IP_A: [u8; 4] = [10, 13, 37, 1];
pub const IP_B: [u8; 4] = [10, 13, 37, 2];
pub const IP_C: [u8; 4] = [10, 13, 37, 3];

pub struct TestHarness {
    pub port: u16,
    pub monitor: Arc<MonitorState>,
    pub server: Arc<SlpServer>,
}

pub async fn start_server(auth: Option<Arc<dyn AuthProvider>>) -> TestHarness {
    start_server_with(ServerConfig::default(), auth).await
}

pub async fn start_server_with(
    mut config: ServerConfig,
    auth: Option<Arc<dyn AuthProvider>>,
) -> TestHarness {
    config.port = 0;
    let monitor = MonitorState::new("compat-test");
    let server = SlpServer::bind_with(config, auth, Arc::clone(&monitor))
        .await
        .expect("bind");
    let port = server.local_addr().unwrap().port();
    let running = Arc::clone(&server);
    tokio::spawn(async move {
        running.run().await;
    });
    // Tiny settle for the accept loop.
    tokio::time::sleep(Duration::from_millis(10)).await;
    TestHarness {
        port,
        monitor,
        server,
    }
}

pub async fn client(port: u16) -> UdpSocket {
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    sock.connect(("127.0.0.1", port)).await.unwrap();
    sock
}

pub fn sha1(data: &[u8]) -> [u8; 20] {
    let mut h = Sha1::new();
    h.update(data);
    h.finalize().into()
}

/// Upstream formula: `SHA1(SHA1(password) || challenge)`.
pub fn auth_response_hash(password: &[u8], challenge: &[u8]) -> [u8; 20] {
    let pw = sha1(password);
    let mut h = Sha1::new();
    h.update(pw);
    h.update(challenge);
    h.finalize().into()
}

pub fn build_auth_me(password: &[u8], challenge: &[u8], username: &str) -> Vec<u8> {
    let mut pkt = vec![ForwarderType::AuthMe.as_u8()];
    pkt.extend_from_slice(&auth_response_hash(password, challenge));
    pkt.extend_from_slice(username.as_bytes());
    pkt
}

/// Build an IPV4 forwarder packet. Payload must be > 20 bytes (upstream rejects `<= 20`).
pub fn ipv4_packet(src: [u8; 4], dst: [u8; 4], marker: u8) -> Vec<u8> {
    let mut pkt = vec![ForwarderType::Ipv4.as_u8()];
    let mut ip = vec![0u8; 20];
    ip[12..16].copy_from_slice(&src);
    ip[16..20].copy_from_slice(&dst);
    pkt.extend_from_slice(&ip);
    pkt.push(marker);
    pkt
}

/// Build an IPV4_FRAG forwarder packet. Payload must be > 20 bytes.
pub fn ipv4_frag_packet(src: [u8; 4], dst: [u8; 4], marker: u8) -> Vec<u8> {
    let mut pkt = vec![ForwarderType::Ipv4Frag.as_u8()];
    // LC_FRAG header is 16 bytes; upstream still requires payload.len() > 20.
    let mut hdr = vec![0u8; 20];
    hdr[0..4].copy_from_slice(&src);
    hdr[4..8].copy_from_slice(&dst);
    // id / part / total / len / pmtu left zero; server only routes on src/dst.
    pkt.extend_from_slice(&hdr);
    pkt.push(marker);
    pkt
}

pub async fn recv_opt(sock: &UdpSocket, wait: Duration) -> Option<Vec<u8>> {
    let mut buf = vec![0u8; 2048];
    match timeout(wait, sock.recv(&mut buf)).await {
        Ok(Ok(n)) => {
            buf.truncate(n);
            Some(buf)
        }
        _ => None,
    }
}

pub async fn recv_exact(sock: &UdpSocket, wait: Duration) -> Vec<u8> {
    recv_opt(sock, wait)
        .await
        .unwrap_or_else(|| panic!("timed out waiting for UDP packet ({wait:?})"))
}

pub async fn drain(sock: &UdpSocket) {
    while recv_opt(sock, Duration::from_millis(30)).await.is_some() {}
}

/// Register a peer by sending keepalive (and, if auth is on, completing login).
pub async fn register_keepalive(sock: &UdpSocket) {
    sock.send(&[ForwarderType::Keepalive.as_u8()])
        .await
        .unwrap();
}

pub async fn login(sock: &UdpSocket, username: &str, password: &[u8]) -> Result<(), String> {
    sock.send(&[ForwarderType::Keepalive.as_u8()])
        .await
        .map_err(|e| e.to_string())?;

    let challenge_pkt = recv_exact(sock, Duration::from_secs(2)).await;
    if challenge_pkt.first() != Some(&ForwarderType::AuthMe.as_u8()) {
        return Err(format!("expected AuthMe, got {challenge_pkt:?}"));
    }
    if challenge_pkt.get(1) != Some(&0) {
        return Err(format!("expected auth type 0, got {challenge_pkt:?}"));
    }
    let challenge = &challenge_pkt[2..];
    if challenge.len() != 64 {
        return Err(format!(
            "expected 64-byte challenge, got {}",
            challenge.len()
        ));
    }

    let resp = build_auth_me(password, challenge, username);
    sock.send(&resp).await.map_err(|e| e.to_string())?;
    // Give the server a moment to mark the peer authenticated.
    tokio::time::sleep(Duration::from_millis(20)).await;
    Ok(())
}
