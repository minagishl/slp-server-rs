//! Socket setup: listen address selection and best-effort buffer sizing.

mod common;

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::Duration;

use common::*;
use slp_server_rs::udp::{BufferSizes, Listen};
use slp_server_rs::ServerConfig;
use tokio::net::UdpSocket;

#[tokio::test]
async fn default_listen_serves_ipv4_clients() {
    let h = start_server(None).await;
    let (a, b) = (client(h.port).await, client(h.port).await);
    register_keepalive(&b).await;
    drain(&b).await;
    let pkt = ipv4_packet(IP_A, [10, 13, 37, 99], 1);
    a.send(&pkt).await.unwrap();
    assert_eq!(recv_exact(&b, Duration::from_secs(2)).await, pkt);
}

#[tokio::test]
async fn explicit_loopback_listen_is_honoured() {
    let h = start_server_with(
        ServerConfig {
            listen: Listen::Addr(Ipv4Addr::LOCALHOST.into()),
            stats_line: false,
            ..ServerConfig::default()
        },
        None,
    )
    .await;
    assert_eq!(
        h.server.local_addr().unwrap().ip(),
        IpAddr::V4(Ipv4Addr::LOCALHOST)
    );
}

/// IPv6 may be missing in the test environment (some CI containers); skip rather than fail.
#[tokio::test]
async fn ipv6_listen_relays_between_ipv6_clients() {
    if UdpSocket::bind("[::1]:0").await.is_err() {
        eprintln!("skipped: no IPv6 loopback");
        return;
    }
    let h = start_server_with(
        ServerConfig {
            listen: Listen::Addr(Ipv6Addr::LOCALHOST.into()),
            stats_line: false,
            ..ServerConfig::default()
        },
        None,
    )
    .await;
    let port = h.server.local_addr().unwrap().port();
    let mut clients = Vec::new();
    for _ in 0..2 {
        let c = UdpSocket::bind("[::1]:0").await.unwrap();
        c.connect(("::1", port)).await.unwrap();
        clients.push(c);
    }
    register_keepalive(&clients[1]).await;
    drain(&clients[1]).await;
    let pkt = ipv4_packet(IP_A, [10, 13, 37, 99], 2);
    clients[0].send(&pkt).await.unwrap();
    assert_eq!(recv_exact(&clients[1], Duration::from_secs(2)).await, pkt);
}

#[tokio::test]
async fn buffer_request_is_reported_and_never_fatal() {
    for buffers in [
        BufferSizes {
            recv: Some(1 << 20),
            send: Some(4 << 20),
        },
        BufferSizes {
            recv: None,
            send: None,
        },
        // Far beyond any OS limit: clamped or ignored, but startup must still succeed.
        BufferSizes {
            recv: Some(1 << 40),
            send: Some(1 << 40),
        },
    ] {
        let h = start_server_with(
            ServerConfig {
                buffers,
                stats_line: false,
                ..ServerConfig::default()
            },
            None,
        )
        .await;
        let applied = h.server.applied_buffers();
        assert!(applied.recv > 0 && applied.send > 0, "{applied:?}");
    }
}
