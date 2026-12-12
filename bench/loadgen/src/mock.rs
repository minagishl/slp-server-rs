//! Mock HTTP auth backend, HTTP flood client and reference reflector.

use std::collections::HashMap;
use std::net::{SocketAddr, UdpSocket as StdUdp};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use crate::proto::{self, AUTH_PASSWORD};

/// Serve `GET /auth?username=..` → `{"passwordSHA1": "<sha1(pw)>"}` after `delay`.
pub async fn serve_auth(listener: TcpListener, delay: Duration, served: Arc<AtomicU64>) {
    let hex: String = proto::sha1(AUTH_PASSWORD.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let body = format!("{{\"passwordSHA1\":\"{hex}\"}}");
    let resp = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    loop {
        let Ok((mut stream, _)) = listener.accept().await else {
            continue;
        };
        let resp = resp.clone();
        let served = Arc::clone(&served);
        tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            let mut got = 0;
            while got < buf.len() {
                match stream.read(&mut buf[got..]).await {
                    Ok(0) | Err(_) => return,
                    Ok(n) => got += n,
                }
                if buf[..got].windows(4).any(|w| w == b"\r\n\r\n") {
                    break;
                }
            }
            tokio::time::sleep(delay).await;
            let _ = stream.write_all(resp.as_bytes()).await;
            served.fetch_add(1, Ordering::Relaxed);
        });
    }
}

/// `concurrency` tasks hammering `GET /info` on the monitor until `stop` is set.
pub async fn http_flood(addr: SocketAddr, concurrency: usize, stop: Arc<AtomicBool>) -> (u64, u64) {
    let ok = Arc::new(AtomicU64::new(0));
    let failed = Arc::new(AtomicU64::new(0));
    let mut tasks = Vec::new();
    for _ in 0..concurrency {
        let (ok, failed, stop) = (Arc::clone(&ok), Arc::clone(&failed), Arc::clone(&stop));
        tasks.push(tokio::spawn(async move {
            while !stop.load(Ordering::Relaxed) {
                let res = async {
                    let mut s = TcpStream::connect(addr).await?;
                    s.write_all(b"GET /info HTTP/1.1\r\nHost: bench\r\nConnection: close\r\n\r\n")
                        .await?;
                    let mut out = Vec::new();
                    s.read_to_end(&mut out).await?;
                    std::io::Result::Ok(out.starts_with(b"HTTP/1.1 200"))
                }
                .await;
                match res {
                    Ok(true) => ok.fetch_add(1, Ordering::Relaxed),
                    _ => failed.fetch_add(1, Ordering::Relaxed),
                };
            }
        }));
    }
    for t in tasks {
        let _ = t.await;
    }
    (ok.load(Ordering::Relaxed), failed.load(Ordering::Relaxed))
}

/// Minimal single-threaded relay with identical routing semantics and no extras
/// (no auth, no expiry, blocking sockets). It is the "floor" a UDP relay on this machine
/// can reach and also verifies the generator itself is not the bottleneck.
pub fn run_reflector(port: u16) -> std::io::Result<()> {
    let sock = StdUdp::bind(("127.0.0.1", port))?;
    let mut buf = vec![0u8; 65535];
    let mut cache: HashMap<[u8; 4], SocketAddr> = HashMap::new();
    let mut peers: Vec<SocketAddr> = Vec::new();
    eprintln!("reflector listening on 127.0.0.1:{port}");
    loop {
        let Ok((n, from)) = sock.recv_from(&mut buf) else {
            continue;
        };
        if n == 0 {
            continue;
        }
        let ty = buf[0] & 0x7f;
        if ty == 2 {
            let _ = sock.send_to(&buf[..n.min(4)], from);
            continue;
        }
        if !peers.contains(&from) {
            peers.push(from);
        }
        if (ty == 1 && n > 21) || (ty == 3 && n > 21) {
            let (src, dst): ([u8; 4], [u8; 4]) = if ty == 1 {
                (
                    buf[13..17].try_into().unwrap(),
                    buf[17..21].try_into().unwrap(),
                )
            } else {
                (buf[1..5].try_into().unwrap(), buf[5..9].try_into().unwrap())
            };
            cache.insert(src, from);
            buf[0] = ty;
            if let Some(t) = cache.get(&dst) {
                let _ = sock.send_to(&buf[..n], t);
            } else {
                for p in peers.iter().filter(|p| **p != from) {
                    let _ = sock.send_to(&buf[..n], p);
                }
            }
        }
    }
}
