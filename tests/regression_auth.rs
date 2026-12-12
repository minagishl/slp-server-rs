//! Regression tests for asynchronous authentication.
//!
//! Verification runs in its own task, so a slow provider must not stall the receive loop, and
//! its result must only ever be applied to the peer incarnation it was started for.

mod common;

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use common::*;
use slp_server_rs::auth::{AuthError, AuthProvider, BoxFuture};
use slp_server_rs::protocol::ForwarderType;
use slp_server_rs::ServerConfig;
use tokio::sync::Semaphore;

/// Provider whose behaviour depends on the username:
/// `fast*` succeed at once, `slow*` wait for the gate, `hang*` never finish,
/// `boom*` panic. `slow*` succeed (or fail, see `slow_result`) once released.
struct TestProvider {
    gate: Semaphore,
    calls: AtomicUsize,
    running: AtomicUsize,
    max_running: AtomicUsize,
    slow_result: bool,
}

impl TestProvider {
    fn new(slow_result: bool) -> Arc<Self> {
        Arc::new(Self {
            gate: Semaphore::new(0),
            calls: AtomicUsize::new(0),
            running: AtomicUsize::new(0),
            max_running: AtomicUsize::new(0),
            slow_result,
        })
    }

    fn release(&self, n: usize) {
        self.gate.add_permits(n);
    }

    fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

impl AuthProvider for TestProvider {
    fn verify<'a>(
        &'a self,
        username: &'a str,
        _challenge: &'a [u8],
        _response: &'a [u8],
    ) -> BoxFuture<'a, Result<bool, AuthError>> {
        Box::pin(async move {
            self.calls.fetch_add(1, Ordering::SeqCst);
            let now = self.running.fetch_add(1, Ordering::SeqCst) + 1;
            self.max_running.fetch_max(now, Ordering::SeqCst);
            let result = if username.starts_with("fast") {
                Ok(true)
            } else if username.starts_with("slow") {
                self.gate.acquire().await.unwrap().forget();
                Ok(self.slow_result)
            } else if username.starts_with("hang") {
                std::future::pending::<()>().await;
                unreachable!()
            } else {
                self.running.fetch_sub(1, Ordering::SeqCst);
                panic!("provider exploded for {username}");
            };
            self.running.fetch_sub(1, Ordering::SeqCst);
            result
        })
    }
}

async fn expect_challenge(sock: &tokio::net::UdpSocket) -> Vec<u8> {
    let pkt = recv_exact(sock, Duration::from_secs(2)).await;
    assert_eq!(pkt[0], ForwarderType::AuthMe.as_u8());
    pkt
}

/// Keepalive → challenge → AUTH_ME, without waiting for the verdict.
async fn start_login(sock: &tokio::net::UdpSocket, username: &str) -> Vec<u8> {
    sock.send(&[ForwarderType::Keepalive.as_u8()])
        .await
        .unwrap();
    let challenge = expect_challenge(sock).await;
    sock.send(&build_auth_me(b"pw", &challenge[2..], username))
        .await
        .unwrap();
    challenge
}

async fn settle() {
    tokio::time::sleep(Duration::from_millis(60)).await;
}

#[tokio::test]
async fn forwarding_continues_while_another_peer_authenticates() {
    let provider = TestProvider::new(true);
    let h = start_server(Some(provider.clone())).await;
    let (a, b, c) = (
        client(h.port).await,
        client(h.port).await,
        client(h.port).await,
    );

    login(&a, "fast-a", b"pw").await.unwrap();
    login(&b, "fast-b", b"pw").await.unwrap();
    drain(&a).await;
    drain(&b).await;

    // C's verification is stuck in the provider.
    start_login(&c, "slow-c").await;
    settle().await;
    assert_eq!(provider.calls(), 3);

    let pkt = ipv4_packet(IP_A, [10, 13, 37, 99], 0x42);
    let sent = Instant::now();
    a.send(&pkt).await.unwrap();
    assert_eq!(recv_exact(&b, Duration::from_secs(1)).await, pkt);
    assert!(
        sent.elapsed() < Duration::from_millis(500),
        "relay must not wait for a pending verification (took {:?})",
        sent.elapsed()
    );

    // Once released, C becomes a normal peer.
    provider.release(1);
    settle().await;
    drain(&a).await;
    let from_c = ipv4_packet(IP_C, [10, 13, 37, 98], 0x43);
    c.send(&from_c).await.unwrap();
    assert_eq!(recv_exact(&a, Duration::from_secs(2)).await, from_c);
}

#[tokio::test]
async fn duplicate_auth_me_runs_one_verification() {
    let provider = TestProvider::new(true);
    let h = start_server(Some(provider.clone())).await;
    let c = client(h.port).await;

    let challenge = start_login(&c, "slow-c").await;
    for _ in 0..5 {
        c.send(&build_auth_me(b"pw", &challenge[2..], "slow-c"))
            .await
            .unwrap();
    }
    settle().await;
    assert_eq!(
        provider.calls(),
        1,
        "in-flight verification must be deduplicated"
    );

    provider.release(1);
    settle().await;
    // The slot is free again, but the peer is authenticated now: further AUTH_ME is ignored.
    c.send(&build_auth_me(b"pw", &challenge[2..], "slow-c"))
        .await
        .unwrap();
    settle().await;
    assert_eq!(provider.calls(), 1);
}

#[tokio::test]
async fn auth_concurrency_is_limited_without_blocking_the_relay() {
    let provider = TestProvider::new(true);
    let h = start_server_with(
        ServerConfig {
            max_auth_in_flight: 2,
            ..ServerConfig::default()
        },
        Some(provider.clone()),
    )
    .await;

    let (a, b) = (client(h.port).await, client(h.port).await);
    login(&a, "fast-a", b"pw").await.unwrap();
    login(&b, "fast-b", b"pw").await.unwrap();
    drain(&a).await;
    drain(&b).await;
    let baseline_calls = provider.calls();

    let mut slow = Vec::new();
    let mut challenges = Vec::new();
    for i in 0..5 {
        let s = client(h.port).await;
        challenges.push(start_login(&s, &format!("slow-{i}")).await);
        slow.push(s);
    }
    settle().await;
    assert_eq!(provider.calls() - baseline_calls, 2, "only 2 slots exist");
    assert!(provider.max_running.load(Ordering::SeqCst) <= 2);

    // The receive loop is not waiting for a slot.
    let pkt = ipv4_packet(IP_A, [10, 13, 37, 99], 0x01);
    a.send(&pkt).await.unwrap();
    assert_eq!(recv_exact(&b, Duration::from_millis(500)).await, pkt);

    // Finish the two running verifications; a dropped client can then retry successfully.
    provider.release(2);
    settle().await;
    // Clients 0 and 1 got the slots; client 2 was dropped but still holds its challenge.
    let retry_idx = 2;
    slow[retry_idx]
        .send(&build_auth_me(
            b"pw",
            &challenges[retry_idx][2..],
            &format!("slow-{retry_idx}"),
        ))
        .await
        .unwrap();
    settle().await;
    assert_eq!(
        provider.calls() - baseline_calls,
        3,
        "freed slot is reusable"
    );
}

async fn stale_result_case(slow_result: bool) {
    let provider = TestProvider::new(slow_result);
    let h = start_server_with(
        ServerConfig {
            peer_timeout: Duration::from_millis(150),
            ..ServerConfig::default()
        },
        Some(provider.clone()),
    )
    .await;

    // X starts a verification that will only finish later.
    let x = client(h.port).await;
    let old_challenge = start_login(&x, "slow-x").await;
    settle().await;

    // X goes idle, expires and reconnects from the same address: a new incarnation.
    tokio::time::sleep(Duration::from_millis(250)).await;
    h.server.clear_expire().await;
    assert_eq!(h.server.client_count().await, 0);
    x.send(&[ForwarderType::Keepalive.as_u8()]).await.unwrap();
    let new_challenge = expect_challenge(&x).await;
    assert_ne!(
        old_challenge, new_challenge,
        "a new session gets a fresh challenge"
    );

    // The old verification now completes.
    provider.release(1);
    settle().await;

    // Another authenticated player observes whether X is trusted.
    let y = client(h.port).await;
    login(&y, "fast-y", b"pw").await.unwrap();
    drain(&y).await;
    drain(&x).await;
    x.send(&ipv4_packet(IP_A, [10, 13, 37, 99], 0x77))
        .await
        .unwrap();
    assert!(
        recv_opt(&y, Duration::from_millis(300)).await.is_none(),
        "a stale result must not authenticate the reconnected peer"
    );
    // X is still challenged (not silently trusted) and receives no stale error either.
    let reply = recv_exact(&x, Duration::from_secs(2)).await;
    assert_eq!(reply[0], ForwarderType::AuthMe.as_u8(), "got {reply:?}");
}

#[tokio::test]
async fn stale_success_is_not_applied_to_reconnected_peer() {
    stale_result_case(true).await;
}

#[tokio::test]
async fn stale_failure_is_not_reported_to_reconnected_peer() {
    stale_result_case(false).await;
}

#[tokio::test]
async fn timeout_reports_error_and_releases_in_flight_state() {
    let provider = TestProvider::new(true);
    let h = start_server_with(
        ServerConfig {
            auth_timeout: Duration::from_millis(200),
            ..ServerConfig::default()
        },
        Some(provider.clone()),
    )
    .await;
    let c = client(h.port).await;

    let challenge = start_login(&c, "hang-c").await;
    let info = recv_exact(&c, Duration::from_secs(2)).await;
    assert_eq!(info[0], ForwarderType::Info.as_u8());
    assert_eq!(&info[1..], b"Error when login: Timeout");
    assert_eq!(provider.calls(), 1);

    // The in-flight flag was released: the client may try again.
    c.send(&build_auth_me(b"pw", &challenge[2..], "hang-c"))
        .await
        .unwrap();
    settle().await;
    assert_eq!(provider.calls(), 2);
}

#[tokio::test]
async fn provider_panic_releases_in_flight_state() {
    let provider = TestProvider::new(true);
    let h = start_server(Some(provider.clone())).await;
    let c = client(h.port).await;

    let challenge = start_login(&c, "boom-c").await;
    settle().await;
    assert_eq!(provider.calls(), 1);

    c.send(&build_auth_me(b"pw", &challenge[2..], "boom-c"))
        .await
        .unwrap();
    settle().await;
    assert_eq!(
        provider.calls(),
        2,
        "a crashed verification must not wedge the peer"
    );

    // The server keeps serving everybody else.
    let (a, b) = (client(h.port).await, client(h.port).await);
    login(&a, "fast-a", b"pw").await.unwrap();
    login(&b, "fast-b", b"pw").await.unwrap();
    drain(&a).await;
    drain(&b).await;
    let pkt = ipv4_packet(IP_A, [10, 13, 37, 5], 0x09);
    a.send(&pkt).await.unwrap();
    assert_eq!(recv_exact(&b, Duration::from_secs(1)).await, pkt);
}
