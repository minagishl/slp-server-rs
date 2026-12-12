//! With auth enabled, peers that have not logged in must not receive other peers' LAN traffic
//! unless the legacy (reference server) behaviour is requested explicitly.

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::*;
use slp_server_rs::auth::SimpleAuthProvider;
use slp_server_rs::ServerConfig;

async fn setup(legacy: bool) -> (TestHarness, tokio::net::UdpSocket, tokio::net::UdpSocket) {
    let auth = Arc::new(SimpleAuthProvider::new("alice", "secret"));
    let h = start_server_with(
        ServerConfig {
            legacy_unauthenticated_broadcast: legacy,
            stats_line: false,
            ..ServerConfig::default()
        },
        Some(auth),
    )
    .await;
    let alice = client(h.port).await;
    login(&alice, "alice", b"secret").await.expect("login");
    let lurker = client(h.port).await;
    register_keepalive(&lurker).await; // never answers the challenge
    tokio::time::sleep(Duration::from_millis(30)).await;
    drain(&lurker).await;
    (h, alice, lurker)
}

#[tokio::test]
async fn unauthenticated_peer_does_not_receive_broadcasts_by_default() {
    let (_h, alice, lurker) = setup(false).await;
    alice
        .send(&ipv4_packet(IP_A, [10, 13, 37, 99], 1))
        .await
        .unwrap();
    assert!(recv_opt(&lurker, Duration::from_millis(200))
        .await
        .is_none());
}

#[tokio::test]
async fn legacy_flag_restores_reference_behaviour() {
    let (_h, alice, lurker) = setup(true).await;
    let pkt = ipv4_packet(IP_A, [10, 13, 37, 99], 2);
    alice.send(&pkt).await.unwrap();
    assert_eq!(recv_exact(&lurker, Duration::from_secs(2)).await, pkt);
}

#[tokio::test]
async fn authenticated_peers_still_receive_broadcasts() {
    let (h, alice, _lurker) = setup(false).await;
    let bob = client(h.port).await;
    login(&bob, "alice", b"secret").await.expect("login");
    drain(&bob).await;
    let pkt = ipv4_packet(IP_A, [10, 13, 37, 99], 3);
    alice.send(&pkt).await.unwrap();
    assert_eq!(recv_exact(&bob, Duration::from_secs(2)).await, pkt);
}
