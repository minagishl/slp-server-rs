//! Memory bounds: floods of new source addresses must not grow the tables without limit, and
//! must never push out peers that are still alive.

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::*;
use slp_server_rs::auth::SimpleAuthProvider;
use slp_server_rs::ServerConfig;

fn config(max_peers: usize, max_pending: usize, max_ip_cache: usize) -> ServerConfig {
    ServerConfig {
        max_peers,
        max_pending,
        max_ip_cache,
        stats_line: false,
        ..ServerConfig::default()
    }
}

#[tokio::test]
async fn peer_table_is_bounded_and_live_peers_survive_a_flood() {
    let h = start_server_with(config(3, 1024, 1024), None).await;
    let a = client(h.port).await;
    let b = client(h.port).await;
    register_keepalive(&a).await;
    register_keepalive(&b).await;

    let mut flood = Vec::new();
    for _ in 0..50 {
        let c = client(h.port).await;
        register_keepalive(&c).await;
        flood.push(c);
    }
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(h.server.client_count().await, 3);

    // The established peers still relay to each other.
    drain(&b).await;
    let pkt = ipv4_packet(IP_A, [10, 13, 37, 99], 1);
    a.send(&pkt).await.unwrap();
    assert_eq!(recv_exact(&b, Duration::from_secs(2)).await, pkt);
}

#[tokio::test]
async fn refused_peers_get_no_traffic_and_capacity_returns_after_expiry() {
    let h = start_server_with(
        ServerConfig {
            peer_timeout: Duration::from_millis(300),
            ..config(2, 1024, 1024)
        },
        None,
    )
    .await;
    let (a, b, c) = (
        client(h.port).await,
        client(h.port).await,
        client(h.port).await,
    );
    register_keepalive(&a).await;
    register_keepalive(&b).await;
    tokio::time::sleep(Duration::from_millis(30)).await;

    register_keepalive(&c).await;
    drain(&c).await;
    a.send(&ipv4_packet(IP_A, [10, 13, 37, 99], 2))
        .await
        .unwrap();
    assert!(recv_opt(&c, Duration::from_millis(100)).await.is_none());

    tokio::time::sleep(Duration::from_millis(400)).await;
    register_keepalive(&c).await;
    register_keepalive(&a).await;
    tokio::time::sleep(Duration::from_millis(30)).await;
    drain(&c).await;
    let pkt = ipv4_packet(IP_A, [10, 13, 37, 99], 3);
    a.send(&pkt).await.unwrap();
    assert_eq!(recv_exact(&c, Duration::from_secs(2)).await, pkt);
}

#[tokio::test]
async fn ip_cache_is_bounded_and_keeps_live_entries() {
    let h = start_server_with(config(64, 1024, 2), None).await;
    let (a, b, c) = (
        client(h.port).await,
        client(h.port).await,
        client(h.port).await,
    );
    // A and B claim the two available cache slots.
    a.send(&ipv4_packet(IP_A, [10, 13, 37, 99], 0))
        .await
        .unwrap();
    b.send(&ipv4_packet(IP_B, [10, 13, 37, 99], 0))
        .await
        .unwrap();
    // C cannot claim a third.
    c.send(&ipv4_packet(IP_C, [10, 13, 37, 99], 0))
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;
    drain(&a).await;
    drain(&b).await;
    drain(&c).await;

    // B → A is still unicast (A's entry survived): C hears nothing.
    let pkt = ipv4_packet(IP_B, IP_A, 7);
    b.send(&pkt).await.unwrap();
    assert_eq!(recv_exact(&a, Duration::from_secs(2)).await, pkt);
    assert!(recv_opt(&c, Duration::from_millis(100)).await.is_none());

    // Traffic towards the unregistered address degrades to broadcast instead of being lost.
    let pkt = ipv4_packet(IP_A, IP_C, 8);
    a.send(&pkt).await.unwrap();
    assert_eq!(recv_exact(&c, Duration::from_secs(2)).await, pkt);
    assert_eq!(recv_exact(&b, Duration::from_secs(2)).await, pkt);
}

#[tokio::test]
async fn unauthenticated_flood_is_capped_without_blocking_authenticated_peers() {
    let auth = Arc::new(SimpleAuthProvider::new("alice", "secret"));
    let h = start_server_with(config(1024, 4, 1024), Some(auth)).await;

    let alice = client(h.port).await;
    login(&alice, "alice", b"secret").await.expect("login");
    let bob = client(h.port).await;
    login(&bob, "alice", b"secret").await.expect("login");

    let mut flood = Vec::new();
    for _ in 0..40 {
        let c = client(h.port).await;
        register_keepalive(&c).await;
        flood.push(c);
    }
    tokio::time::sleep(Duration::from_millis(100)).await;
    // Two authenticated peers plus at most `max_pending` waiting ones.
    assert!(
        h.server.client_count().await <= 2 + 4,
        "pending peers exceeded the cap"
    );

    // A full pending queue does not affect established peers.
    drain(&bob).await;
    let pkt = ipv4_packet(IP_A, [10, 13, 37, 99], 9);
    alice.send(&pkt).await.unwrap();
    assert_eq!(recv_exact(&bob, Duration::from_secs(2)).await, pkt);
}
