//! Byte-level behaviour of the forwarding path that the zero-copy implementation must preserve.

mod common;

use std::time::Duration;

use common::*;
use slp_server_rs::protocol::ForwarderType;

#[tokio::test]
async fn encrypted_flag_is_cleared_and_everything_else_is_forwarded_verbatim() {
    let h = start_server(None).await;
    let (a, b) = (client(h.port).await, client(h.port).await);
    register_keepalive(&a).await;
    register_keepalive(&b).await;
    drain(&b).await;

    for (sent_type, forwarded_type) in [(0x81u8, 0x01u8), (0x83, 0x03), (0x01, 0x01), (0x03, 0x03)]
    {
        let mut pkt = if sent_type & 0x7f == 1 {
            ipv4_packet(IP_A, [10, 13, 37, 99], 0x5a)
        } else {
            ipv4_frag_packet(IP_A, [10, 13, 37, 99], 0x5a)
        };
        pkt[0] = sent_type;
        a.send(&pkt).await.unwrap();
        let got = recv_exact(&b, Duration::from_secs(2)).await;
        assert_eq!(got[0], forwarded_type, "type byte for {sent_type:#x}");
        assert_eq!(&got[1..], &pkt[1..], "payload must be untouched");
    }
}

#[tokio::test]
async fn datagrams_of_many_sizes_arrive_intact() {
    let h = start_server(None).await;
    let (a, b) = (client(h.port).await, client(h.port).await);
    register_keepalive(&a).await;
    register_keepalive(&b).await;
    drain(&b).await;

    for size in [22usize, 100, 1400, 1500, 4000, 8000] {
        let mut pkt = ipv4_packet(IP_A, [10, 13, 37, 99], 0);
        pkt.resize(size, 0);
        for (i, byte) in pkt.iter_mut().enumerate().skip(22) {
            *byte = (i * 31 % 251) as u8;
        }
        a.send(&pkt).await.unwrap();
        let mut buf = vec![0u8; 16 * 1024];
        let n = tokio::time::timeout(Duration::from_secs(2), b.recv(&mut buf))
            .await
            .expect("timeout")
            .unwrap();
        assert_eq!(&buf[..n], &pkt[..], "size {size}");
    }
}

#[tokio::test]
async fn broadcast_reaches_every_other_peer_identically() {
    let h = start_server(None).await;
    let mut peers = Vec::new();
    for _ in 0..6 {
        let c = client(h.port).await;
        register_keepalive(&c).await;
        peers.push(c);
    }
    for p in &peers {
        drain(p).await;
    }
    let pkt = ipv4_packet(IP_A, [10, 13, 37, 99], 0x33);
    peers[0].send(&pkt).await.unwrap();
    for p in &peers[1..] {
        assert_eq!(recv_exact(p, Duration::from_secs(2)).await, pkt);
    }
    assert!(recv_opt(&peers[0], Duration::from_millis(150))
        .await
        .is_none());
}

#[tokio::test]
async fn a_burst_is_delivered_complete_and_in_order() {
    let h = start_server(None).await;
    let (a, b) = (client(h.port).await, client(h.port).await);
    b.send(&ipv4_packet(IP_B, IP_A, 0)).await.unwrap();
    a.send(&ipv4_packet(IP_A, IP_B, 0)).await.unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;
    drain(&a).await;
    drain(&b).await;

    // Bursts stay below the client's default receive buffer (Linux: ~200 KiB, about 250
    // small datagrams) so that only the server's behaviour is under test.
    for burst in 0..10u32 {
        for k in 0..150u32 {
            let i = burst * 150 + k;
            let mut pkt = ipv4_packet(IP_A, IP_B, 0);
            pkt.extend_from_slice(&i.to_be_bytes());
            a.send(&pkt).await.unwrap();
        }
        for k in 0..150u32 {
            let i = burst * 150 + k;
            let got = recv_exact(&b, Duration::from_secs(2)).await;
            assert_eq!(&got[got.len() - 4..], &i.to_be_bytes(), "packet {i}");
        }
    }
}

#[tokio::test]
async fn unknown_packet_types_act_as_keepalives_like_the_reference() {
    // The reference server registers the sender of any datagram except an unencrypted Ping, and
    // never answers an unknown type (tests/differential.rs pins the same behaviour).
    let h = start_server(None).await;
    let c = client(h.port).await;
    c.send(&[0x7f, 1, 2, 3]).await.unwrap();
    c.send(&[0x55, 1, 2, 3]).await.unwrap();
    assert!(recv_opt(&c, Duration::from_millis(150)).await.is_none());
    assert_eq!(h.server.client_count().await, 1);
}

#[tokio::test]
async fn server_keeps_serving_after_garbage() {
    let h = start_server(None).await;
    let (a, b) = (client(h.port).await, client(h.port).await);
    register_keepalive(&a).await;
    register_keepalive(&b).await;
    drain(&b).await;
    // Truncated headers of every kind, single bytes, and a type with no payload.
    for len in 0..25 {
        for ty in [0x01u8, 0x03, 0x04, 0x02, 0x10, 0x81, 0xff] {
            let mut pkt = vec![ty];
            pkt.resize(len.max(1), 0);
            let _ = a.send(&pkt).await;
        }
    }
    drain(&b).await;
    let pkt = ipv4_packet(IP_A, [10, 13, 37, 99], 0x77);
    a.send(&pkt).await.unwrap();
    assert_eq!(recv_exact(&b, Duration::from_secs(2)).await, pkt);
}

#[tokio::test]
async fn self_addressed_packet_is_unicast_back_to_the_sender() {
    // Reference behaviour: the source is cached before the destination is looked up.
    let h = start_server(None).await;
    let (a, b) = (client(h.port).await, client(h.port).await);
    register_keepalive(&b).await;
    drain(&b).await;
    let pkt = ipv4_packet(IP_A, IP_A, 0x11);
    a.send(&pkt).await.unwrap();
    assert_eq!(recv_exact(&a, Duration::from_secs(2)).await, pkt);
    assert!(recv_opt(&b, Duration::from_millis(150)).await.is_none());
    let _ = ForwarderType::Ipv4;
}
