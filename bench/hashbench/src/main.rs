use std::collections::hash_map::RandomState;
use std::hash::BuildHasher;
use std::hint::black_box;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::time::Instant;

use indexmap::IndexMap;

fn bench<S: BuildHasher + Default>(name: &str, n: usize) {
    let addrs: Vec<SocketAddr> = (0..n)
        .map(|i| {
            SocketAddr::V4(SocketAddrV4::new(
                Ipv4Addr::from(0x0a000000 + i as u32 * 7),
                1024 + (i % 60000) as u16,
            ))
        })
        .collect();
    let ips: Vec<u32> = (0..n as u32).map(|i| 0x0a0d2500 + i).collect();
    let mut peers: IndexMap<SocketAddr, u64, S> = IndexMap::with_hasher(S::default());
    let mut cache: IndexMap<u32, u64, S> = IndexMap::with_hasher(S::default());
    for (i, a) in addrs.iter().enumerate() {
        peers.insert(*a, i as u64);
    }
    for (i, ip) in ips.iter().enumerate() {
        cache.insert(*ip, i as u64);
    }
    let reps = 5_000_000 / n.max(1) + 1;
    let mut best = (f64::MAX, f64::MAX);
    for _ in 0..7 {
        let t = Instant::now();
        let mut s = 0u64;
        for _ in 0..reps {
            for a in &addrs {
                s = s.wrapping_add(*peers.get(black_box(a)).unwrap());
            }
        }
        black_box(s);
        let peer_ns = t.elapsed().as_nanos() as f64 / (reps * n) as f64;
        let t = Instant::now();
        let mut s = 0u64;
        for _ in 0..reps {
            for ip in &ips {
                s = s.wrapping_add(*cache.get(black_box(ip)).unwrap());
            }
        }
        black_box(s);
        let ip_ns = t.elapsed().as_nanos() as f64 / (reps * n) as f64;
        best = (best.0.min(peer_ns), best.1.min(ip_ns));
    }
    println!(
        "{name:8} n={n:6}  peer lookup {:6.1} ns   ip lookup {:6.1} ns",
        best.0, best.1
    );
}

fn main() {
    for n in [16, 256, 8192] {
        bench::<RandomState>("std", n);
        bench::<ahash::RandomState>("ahash", n);
    }
}
