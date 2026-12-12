//! Compatibility tests for UDP relay behaviour.
//!
//! Spec source: spacemeowx2/switch-lan-play `server/src/udpserver.ts`
//! - onPing: echo `msg.slice(0, 4)`
//! - onIpv4 / onIpv4Frag: cache src→peer; unicast if dst known else broadcast
//! - broadcast excludes the sender
//! - packets with payload length `<= 20` are ignored
//! - keepalive is silent
//! - empty datagrams are ignored
//! - unencrypted ping is answered before auth

mod common;

use std::time::Duration;

use common::*;
use slp_server_rs::protocol::ForwarderType;

#[tokio::test]
async fn ping_echoes_first_four_bytes_like_upstream() {
    let h = start_server(None).await;
    let c = client(h.port).await;

    // Upstream: `sendToRaw(rinfo, msg.slice(0, 4))`
    let ping = [ForwarderType::Ping.as_u8(), 0xaa, 0xbb, 0xcc, 0xdd, 0xee];
    c.send(&ping).await.unwrap();
    let reply = recv_exact(&c, Duration::from_secs(2)).await;
    assert_eq!(reply, ping[..4]);
}

#[tokio::test]
async fn ping_short_message_echoes_entire_datagram() {
    let h = start_server(None).await;
    let c = client(h.port).await;

    let ping = [ForwarderType::Ping.as_u8(), 0x01];
    c.send(&ping).await.unwrap();
    let reply = recv_exact(&c, Duration::from_secs(2)).await;
    assert_eq!(reply, ping);
}

#[tokio::test]
async fn encrypted_ping_is_not_echoed_without_auth() {
    // Upstream only special-cases `Ping && !isEncrypted`.
    let h = start_server(None).await;
    let c = client(h.port).await;

    let encrypted_ping = [0x82, 0x11, 0x22, 0x33, 0x44];
    c.send(&encrypted_ping).await.unwrap();
    assert!(
        recv_opt(&c, Duration::from_millis(200)).await.is_none(),
        "encrypted ping must not get an echo reply"
    );
}

#[tokio::test]
async fn keepalive_is_silent() {
    let h = start_server(None).await;
    let c = client(h.port).await;

    c.send(&[ForwarderType::Keepalive.as_u8()]).await.unwrap();
    assert!(recv_opt(&c, Duration::from_millis(150)).await.is_none());
    assert_eq!(h.server.client_count().await, 1);
}

#[tokio::test]
async fn empty_datagram_is_ignored() {
    let h = start_server(None).await;
    let c = client(h.port).await;
    // Tokio/UDP may reject 0-byte send on some platforms; use a connected socket.
    let _ = c.send(&[]).await;
    assert!(recv_opt(&c, Duration::from_millis(100)).await.is_none());
    assert_eq!(h.server.client_count().await, 0);
}

#[tokio::test]
async fn ipv4_too_short_is_ignored() {
    let h = start_server(None).await;
    let a = client(h.port).await;
    let b = client(h.port).await;

    // Register both peers.
    register_keepalive(&a).await;
    register_keepalive(&b).await;
    drain(&b).await;

    // Exactly 20-byte payload → upstream `payload.length <= 20` ignores.
    let mut pkt = vec![ForwarderType::Ipv4.as_u8()];
    let mut ip = vec![0u8; 20];
    ip[12..16].copy_from_slice(&IP_A);
    ip[16..20].copy_from_slice(&IP_B);
    pkt.extend_from_slice(&ip);
    assert_eq!(pkt.len(), 21); // type + 20
    a.send(&pkt).await.unwrap();

    assert!(
        recv_opt(&b, Duration::from_millis(200)).await.is_none(),
        "IPv4 payload of exactly 20 bytes must be dropped"
    );
}

#[tokio::test]
async fn ipv4_broadcast_excludes_sender() {
    let h = start_server(None).await;
    let a = client(h.port).await;
    let b = client(h.port).await;
    let c = client(h.port).await;

    register_keepalive(&a).await;
    register_keepalive(&b).await;
    register_keepalive(&c).await;
    drain(&a).await;
    drain(&b).await;
    drain(&c).await;

    let pkt = ipv4_packet(IP_A, [10, 13, 37, 99], 0x42); // unknown dst → broadcast
    a.send(&pkt).await.unwrap();

    let got_b = recv_exact(&b, Duration::from_secs(2)).await;
    let got_c = recv_exact(&c, Duration::from_secs(2)).await;
    assert_eq!(got_b, pkt);
    assert_eq!(got_c, pkt);

    assert!(
        recv_opt(&a, Duration::from_millis(150)).await.is_none(),
        "sender must not receive its own broadcast"
    );
}

#[tokio::test]
async fn ipv4_unicast_when_dst_cached() {
    let h = start_server(None).await;
    let a = client(h.port).await;
    let b = client(h.port).await;
    let c = client(h.port).await;

    // A announces IP_A, B announces IP_B (both may broadcast first).
    a.send(&ipv4_packet(IP_A, IP_B, 0x01)).await.unwrap();
    tokio::time::sleep(Duration::from_millis(20)).await;
    b.send(&ipv4_packet(IP_B, IP_A, 0x02)).await.unwrap();
    register_keepalive(&c).await;

    drain(&a).await;
    drain(&b).await;
    drain(&c).await;

    let pkt = ipv4_packet(IP_A, IP_B, 0x99);
    a.send(&pkt).await.unwrap();

    let got = recv_exact(&b, Duration::from_secs(2)).await;
    assert_eq!(got, pkt);
    assert!(
        recv_opt(&c, Duration::from_millis(150)).await.is_none(),
        "third peer must not receive unicast"
    );
    assert!(recv_opt(&a, Duration::from_millis(100)).await.is_none());
}

#[tokio::test]
async fn ipv4_frag_broadcast_and_unicast() {
    let h = start_server(None).await;
    let a = client(h.port).await;
    let b = client(h.port).await;

    register_keepalive(&a).await;
    register_keepalive(&b).await;
    drain(&a).await;
    drain(&b).await;

    // Unknown dst → broadcast frag
    let frag = ipv4_frag_packet(IP_A, [10, 13, 37, 200], 0x71);
    a.send(&frag).await.unwrap();
    assert_eq!(recv_exact(&b, Duration::from_secs(2)).await, frag);

    // Register B's LAN IP via frag header src, then unicast A→B.
    b.send(&ipv4_frag_packet(IP_B, IP_A, 0x72)).await.unwrap();
    drain(&a).await;
    drain(&b).await;

    let frag2 = ipv4_frag_packet(IP_A, IP_B, 0x73);
    a.send(&frag2).await.unwrap();
    assert_eq!(recv_exact(&b, Duration::from_secs(2)).await, frag2);
}

#[tokio::test]
async fn sole_peer_broadcast_reaches_nobody() {
    let h = start_server(None).await;
    let a = client(h.port).await;
    register_keepalive(&a).await;

    a.send(&ipv4_packet(IP_A, [255, 255, 255, 255], 0x55))
        .await
        .unwrap();
    assert!(
        recv_opt(&a, Duration::from_millis(150)).await.is_none(),
        "alone in the room: broadcast has no recipients"
    );
}

#[tokio::test]
async fn peer_timeout_removes_idle_clients() {
    use slp_server_rs::ServerConfig;

    let h = start_server_with(
        ServerConfig {
            port: 0,
            peer_timeout: Duration::from_millis(150),
            ..ServerConfig::default()
        },
        None,
    )
    .await;

    let a = client(h.port).await;
    register_keepalive(&a).await;
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert_eq!(h.server.client_count().await, 1);

    tokio::time::sleep(Duration::from_millis(200)).await;
    h.server.clear_expire().await;
    assert_eq!(
        h.server.client_count().await,
        0,
        "idle peer must expire after peer_timeout"
    );
}

#[tokio::test]
async fn ip_cache_timeout_falls_back_to_broadcast() {
    use slp_server_rs::ServerConfig;

    let h = start_server_with(
        ServerConfig {
            port: 0,
            peer_timeout: Duration::from_millis(150),
            ..ServerConfig::default()
        },
        None,
    )
    .await;

    let a = client(h.port).await;
    let b = client(h.port).await;
    let c = client(h.port).await;

    // Populate IP cache.
    a.send(&ipv4_packet(IP_A, IP_B, 1)).await.unwrap();
    tokio::time::sleep(Duration::from_millis(20)).await;
    b.send(&ipv4_packet(IP_B, IP_A, 2)).await.unwrap();
    register_keepalive(&c).await;
    tokio::time::sleep(Duration::from_millis(20)).await;
    drain(&a).await;
    drain(&b).await;
    drain(&c).await;

    // Expire IP cache entries (and peers).
    tokio::time::sleep(Duration::from_millis(200)).await;
    h.server.clear_expire().await;
    assert_eq!(h.server.client_count().await, 0);

    // Re-register peers without recreating IP cache entries for IP_B.
    // Keepalive does not touch the IP cache.
    register_keepalive(&a).await;
    register_keepalive(&b).await;
    register_keepalive(&c).await;
    tokio::time::sleep(Duration::from_millis(20)).await;
    drain(&a).await;
    drain(&b).await;
    drain(&c).await;

    // Dst IP_B is unknown again → broadcast to B and C.
    let pkt = ipv4_packet(IP_A, IP_B, 0xee);
    a.send(&pkt).await.unwrap();
    assert_eq!(recv_exact(&b, Duration::from_secs(2)).await, pkt);
    assert_eq!(recv_exact(&c, Duration::from_secs(2)).await, pkt);
}
