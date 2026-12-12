//! The steady-state forwarding path must not touch the heap.
//!
//! A counting global allocator tallies allocations made by the test thread. The server runs on
//! the same (current-thread) runtime, so its receive loop is counted too.

mod common;

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::time::Duration;

use common::*;
use slp_server_rs::protocol::ForwarderType;
use slp_server_rs::ServerConfig;

thread_local! {
    static COUNT: Cell<u64> = const { Cell::new(0) };
}

struct Counting;

fn bump() {
    let _ = COUNT.try_with(|c| c.set(c.get() + 1));
}

// SAFETY: forwards to `System`; the counter is thread-local bookkeeping that never allocates.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        bump();
        System.alloc(l)
    }
    unsafe fn alloc_zeroed(&self, l: Layout) -> *mut u8 {
        bump();
        System.alloc_zeroed(l)
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        System.dealloc(p, l)
    }
    unsafe fn realloc(&self, p: *mut u8, l: Layout, n: usize) -> *mut u8 {
        bump();
        System.realloc(p, l, n)
    }
}

#[global_allocator]
static ALLOC: Counting = Counting;

fn allocs() -> u64 {
    COUNT.with(|c| c.get())
}

#[tokio::test]
async fn steady_state_forwarding_allocates_nothing() {
    let h = start_server_with(
        ServerConfig {
            stats_line: false,
            ..ServerConfig::default()
        },
        None,
    )
    .await;
    let (a, b, c) = (
        client(h.port).await,
        client(h.port).await,
        client(h.port).await,
    );

    // Register every LAN address (and the peers) before measuring.
    a.send(&ipv4_packet(IP_A, IP_B, 0)).await.unwrap();
    b.send(&ipv4_packet(IP_B, IP_A, 0)).await.unwrap();
    c.send(&ipv4_packet(IP_C, IP_A, 0)).await.unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;
    drain(&a).await;
    drain(&b).await;
    drain(&c).await;

    let unicast = ipv4_packet(IP_A, IP_B, 1);
    let broadcast = ipv4_packet(IP_A, [10, 13, 37, 99], 2);
    let mut encrypted_frag = ipv4_frag_packet(IP_A, IP_B, 3);
    encrypted_frag[0] |= 0x80;
    let ping = [ForwarderType::Ping.as_u8(), 1, 2, 3, 4, 5];
    let keepalive = [ForwarderType::Keepalive.as_u8()];
    let mut buf = [0u8; 2048];

    let mut round = async || {
        a.send(&unicast).await.unwrap();
        b.recv(&mut buf).await.unwrap();
        a.send(&broadcast).await.unwrap();
        b.recv(&mut buf).await.unwrap();
        c.recv(&mut buf).await.unwrap();
        a.send(&encrypted_frag).await.unwrap();
        b.recv(&mut buf).await.unwrap();
        a.send(&ping).await.unwrap();
        a.recv(&mut buf).await.unwrap();
        a.send(&keepalive).await.unwrap();
    };

    for _ in 0..300 {
        round().await; // warm-up: lazily initialised runtime/socket state may allocate once
    }
    let before = allocs();
    for _ in 0..3000 {
        round().await;
    }
    let delta = allocs() - before;
    assert_eq!(
        delta, 0,
        "{delta} heap allocations while forwarding 15000 datagrams"
    );
}
