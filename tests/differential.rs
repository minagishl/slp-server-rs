//! Packet-level differential tests against the reference (Node.js) server.
//!
//! Every scenario drives a server with a fixed sequence of UDP datagrams and records everything the
//! clients receive (`tests/golden/differential.json`). The golden file was recorded from the
//! reference server (see `tests/golden/record.sh`, which pins the upstream commit); the normal test
//! replays the same scenarios against this crate and compares the traces line by line.
//!
//! * `rust_matches_reference_golden` – runs everywhere, no Node.js needed.
//! * `record_reference` – `#[ignore]`d; talks to a live reference server and rewrites the golden
//!   file. Only needed when a scenario is added or changed.
//!
//! What a trace contains: for every step the datagrams sent (`A> ...`) and, after a short settling
//! time, the datagrams each client received (`B< ...`, clients in A..D order, arrival order within
//! one client). Random auth challenges are replaced by a number in order of first appearance, so
//! "the same challenge was resent" is part of the comparison.
//!
//! Known, intentional differences are normalised in [`canonical`] and documented there.

mod common;

use std::collections::BTreeMap;
use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use common::*;
use slp_server_rs::auth::SimpleAuthProvider;
use slp_server_rs::ServerConfig;
use tokio::net::UdpSocket;

const SETTLE: Duration = Duration::from_millis(120);
const X: [u8; 4] = [10, 13, 37, 99];
const PASSWORD: &str = "secret";
const USER: &str = "alice";

type Fut<'a> = Pin<Box<dyn Future<Output = ()> + Send + 'a>>;

struct Scenario {
    name: &'static str,
    auth: bool,
    /// Peer timeout for the Rust server (the reference always uses 30 s). Only scenarios that
    /// wait for expiry set it, and they use [`Net::wait`] to scale their delays.
    rust_timeout_ms: Option<u64>,
    run: for<'a> fn(&'a mut Net) -> Fut<'a>,
}

struct Net {
    clients: Vec<UdpSocket>,
    trace: Vec<String>,
    challenges: Vec<Vec<u8>>,
    last_challenge: [Option<Vec<u8>>; 4],
    reference: bool,
}

const NAMES: [char; 4] = ['A', 'B', 'C', 'D'];
const A: usize = 0;
const B: usize = 1;
const C: usize = 2;
const D: usize = 3;

impl Net {
    async fn new(target: SocketAddr, reference: bool) -> Self {
        let mut clients = Vec::new();
        for _ in 0..4 {
            let s = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            s.connect(target).await.unwrap();
            clients.push(s);
        }
        Self {
            clients,
            trace: Vec::new(),
            challenges: Vec::new(),
            last_challenge: Default::default(),
            reference,
        }
    }

    /// Send without settling (several datagrams back to back).
    async fn send(&mut self, who: usize, bytes: &[u8]) {
        self.trace
            .push(format!("{}> {}", NAMES[who], describe_sent(bytes)));
        self.clients[who].send(bytes).await.unwrap();
    }

    async fn settle(&mut self) {
        tokio::time::sleep(SETTLE).await;
        for who in 0..self.clients.len() {
            let mut buf = vec![0u8; 65536];
            while let Ok(n) = self.clients[who].try_recv(&mut buf) {
                let line = self.normalise(who, &buf[..n]);
                self.trace.push(format!("{}< {line}", NAMES[who]));
            }
        }
    }

    async fn step(&mut self, who: usize, bytes: &[u8]) {
        self.send(who, bytes).await;
        self.settle().await;
    }

    fn normalise(&mut self, who: usize, pkt: &[u8]) -> String {
        if pkt.len() == 66 && pkt[0] == 4 && pkt[1] == 0 {
            let challenge = pkt[2..].to_vec();
            let idx = match self.challenges.iter().position(|c| *c == challenge) {
                Some(i) => i,
                None => {
                    self.challenges.push(challenge.clone());
                    self.challenges.len() - 1
                }
            };
            self.last_challenge[who] = Some(challenge);
            return format!("04 00 <challenge #{}>", idx + 1);
        }
        if pkt.first() == Some(&0x10) {
            return format!("INFO {:?}", String::from_utf8_lossy(&pkt[1..]));
        }
        describe(pkt)
    }

    /// Keepalive, wait for the challenge, answer it with `password` as `username`.
    async fn login(&mut self, who: usize, username: &str, password: &str) {
        self.step(who, &[0]).await;
        let challenge = self.last_challenge[who]
            .clone()
            .expect("no challenge received");
        let resp = build_auth_me(password.as_bytes(), &challenge, username);
        self.step(who, &resp).await;
    }

    /// Sleep `rust_ms` against this crate and `reference_ms` against the reference server.
    async fn wait(&mut self, rust_ms: u64, reference_ms: u64) {
        let ms = if self.reference {
            reference_ms
        } else {
            rust_ms
        };
        self.trace.push("~ wait".to_string());
        tokio::time::sleep(Duration::from_millis(ms)).await;
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<Vec<_>>()
        .join(" ")
}

/// Like [`describe`], but an `AuthMe` response depends on the random challenge, so only its shape
/// is recorded.
fn describe_sent(bytes: &[u8]) -> String {
    if bytes.first() == Some(&4) && bytes.len() > 21 {
        return format!("04 <response> {:?}", String::from_utf8_lossy(&bytes[21..]));
    }
    describe(bytes)
}

/// Readable, bounded representation of a datagram.
fn describe(bytes: &[u8]) -> String {
    if bytes.is_empty() {
        return "(empty)".into();
    }
    if bytes.len() <= 48 {
        return hex(bytes);
    }
    let digest = sha1(bytes);
    format!(
        "{} ... (len {}, sha1 {})",
        hex(&bytes[..16]),
        bytes.len(),
        hex(&digest[..4])
    )
}

/// Known, intentional differences between the reference server and this crate.
///
/// 1. After a wrong password the reference sends the `INFO` error twice (a bug: it is sent both in
///    the `else` branch and again from the shared error path). This crate sends it once.
///    Consecutive identical `INFO` lines are therefore collapsed before comparing.
fn canonical(lines: &[String]) -> Vec<String> {
    let mut out: Vec<String> = Vec::with_capacity(lines.len());
    for l in lines {
        if l.contains("< INFO ") && out.last() == Some(l) {
            continue;
        }
        out.push(l.clone());
    }
    out
}

// ---------------------------------------------------------------------------------------------
// Scenarios
// ---------------------------------------------------------------------------------------------

fn broadcast(n: &mut Net) -> Fut<'_> {
    Box::pin(async move {
        n.step(B, &[0]).await;
        n.step(C, &[0]).await;
        n.step(A, &ipv4_packet(IP_A, X, 1)).await;
        n.step(A, &ipv4_frag_packet(IP_A, X, 2)).await;
        n.step(B, &ipv4_packet(IP_B, X, 3)).await;
        n.step(C, &ipv4_frag_packet(IP_C, X, 4)).await;
    })
}

fn unicast(n: &mut Net) -> Fut<'_> {
    Box::pin(async move {
        for who in [A, B, C] {
            n.step(who, &[0]).await;
        }
        n.step(B, &ipv4_packet(IP_B, X, 1)).await; // registers IP_B, broadcast
        n.step(A, &ipv4_packet(IP_A, IP_B, 2)).await; // -> B only
        n.step(C, &ipv4_packet(IP_C, IP_B, 3)).await; // -> B only
        n.step(A, &ipv4_frag_packet(IP_A, IP_B, 4)).await; // -> B only
        n.step(B, &ipv4_packet(IP_B, IP_A, 5)).await; // -> A only
        n.step(B, &ipv4_frag_packet(IP_B, IP_C, 6)).await; // -> C only
        n.step(A, &ipv4_packet(IP_A, [10, 13, 37, 77], 7)).await; // unknown dst: broadcast
    })
}

fn encrypted_flag(n: &mut Net) -> Fut<'_> {
    Box::pin(async move {
        n.step(A, &[0]).await;
        n.step(B, &[0]).await;
        let mut p = ipv4_packet(IP_A, X, 1);
        p[0] = 0x81;
        n.step(A, &p).await;
        let mut p = ipv4_frag_packet(IP_A, X, 2);
        p[0] = 0x83;
        n.step(A, &p).await;
        n.step(B, &ipv4_packet(IP_B, X, 3)).await;
        let mut p = ipv4_packet(IP_A, IP_B, 4);
        p[0] = 0x81;
        n.step(A, &p).await; // encrypted unicast
        let mut p = ipv4_frag_packet(IP_A, IP_B, 5);
        p[0] = 0x83;
        n.step(A, &p).await;
        n.step(A, &[0x80]).await; // encrypted keepalive
        n.step(A, &[0x00]).await;
    })
}

fn ping(n: &mut Net) -> Fut<'_> {
    Box::pin(async move {
        n.step(B, &[0]).await;
        for len in 1..=8u8 {
            let mut p = vec![2u8];
            p.extend((1..len).collect::<Vec<_>>());
            n.step(A, &p).await;
        }
        // Encrypted pings are not echoed. Probe whether they register the sender as a peer by
        // checking whether it later receives a broadcast.
        n.step(C, &[0x82, 9, 9, 9]).await;
        n.step(B, &ipv4_packet(IP_B, X, 1)).await;
        n.step(D, &[0x82]).await;
        n.step(B, &ipv4_packet(IP_B, X, 2)).await;
    })
}

fn malformed(n: &mut Net) -> Fut<'_> {
    Box::pin(async move {
        n.step(A, &[0]).await;
        n.step(B, &[0]).await;
        n.step(A, &[]).await; // empty datagram
        let ip_short = |ty: u8, len: usize| {
            let mut p = vec![ty];
            p.extend(vec![0u8; len]);
            p
        };
        n.step(A, &ip_short(1, 0)).await;
        n.step(A, &ip_short(1, 19)).await;
        n.step(A, &ip_short(1, 20)).await; // too short: ignored
        n.step(A, &ip_short(1, 21)).await; // smallest accepted packet (src = dst = 0)
        n.step(A, &ip_short(3, 20)).await;
        n.step(A, &ip_short(3, 21)).await;
        n.step(A, &[0x05, 1, 2, 3]).await; // unknown types
        n.step(A, &[0x7f, 1, 2, 3]).await;
        n.step(A, &[0x10, b'h', b'i']).await; // INFO from a client
        n.step(A, &[0x04, 1, 2, 3]).await; // AuthMe on a server without auth
                                           // Does an unknown type register a peer? C only ever sent one, then receives a broadcast
                                           // only if the server tracked it.
        n.step(C, &[0x55, 1, 2, 3]).await;
        n.step(A, &ipv4_packet(IP_A, X, 9)).await;
    })
}

fn ip_claims(n: &mut Net) -> Fut<'_> {
    Box::pin(async move {
        for who in [A, B, C] {
            n.step(who, &[0]).await;
        }
        let shared = [10, 13, 37, 50];
        n.step(B, &ipv4_packet(shared, X, 1)).await;
        n.step(A, &ipv4_packet(IP_A, shared, 2)).await; // -> B
        n.step(C, &ipv4_packet(shared, X, 3)).await; // C claims the same address
        n.step(A, &ipv4_packet(IP_A, shared, 4)).await; // -> C
        n.step(B, &ipv4_frag_packet(shared, X, 5)).await; // B claims it back (frag path)
        n.step(A, &ipv4_packet(IP_A, shared, 6)).await; // -> B
    })
}

fn self_addressed(n: &mut Net) -> Fut<'_> {
    Box::pin(async move {
        n.step(B, &[0]).await;
        n.step(A, &ipv4_packet(IP_A, IP_A, 1)).await;
        n.step(A, &ipv4_frag_packet(IP_A, IP_A, 2)).await;
    })
}

fn sizes(n: &mut Net) -> Fut<'_> {
    Box::pin(async move {
        n.step(A, &[0]).await;
        n.step(B, &[0]).await;
        for size in [22usize, 100, 1400, 1500, 4000, 9000] {
            let mut p = ipv4_packet(IP_A, X, 0);
            p.resize(size, 0);
            for (i, b) in p.iter_mut().enumerate().skip(22) {
                *b = (i * 31 % 251) as u8;
            }
            n.step(A, &p).await;
        }
    })
}

/// Peers and IP-cache entries expire; a peer may come back from the same address.
fn expiry(n: &mut Net) -> Fut<'_> {
    Box::pin(async move {
        // Rust: timeout 800 ms, reference: 30 s. Every step also settles for 120 ms, so A idles
        // about 860 ms / 32.7 s before C sends, while B (refreshed halfway) idles 420 ms / 12.7 s.
        n.step(A, &ipv4_packet(IP_A, X, 1)).await; // registers A and IP_A
        n.step(B, &[0]).await;
        n.wait(200, 20_000).await;
        n.step(B, &[0]).await; // keeps B alive
        n.wait(300, 12_500).await;
        // A and its IP cache entry are gone; B is alive.
        n.step(C, &ipv4_packet(IP_C, X, 2)).await; // -> B only
        n.step(C, &ipv4_packet(IP_C, IP_A, 3)).await; // IP_A unknown now: broadcast, B only
                                                      // A comes back from the same address.
        n.step(A, &[0]).await;
        n.step(B, &[0]).await;
        n.step(C, &ipv4_packet(IP_C, X, 4)).await; // -> A and B
    })
}

fn auth_success(n: &mut Net) -> Fut<'_> {
    Box::pin(async move {
        n.login(A, USER, PASSWORD).await;
        n.login(B, USER, PASSWORD).await;
        n.step(A, &[0]).await; // authenticated keepalive: no new challenge
        n.step(A, &ipv4_packet(IP_A, X, 1)).await;
        n.step(B, &ipv4_packet(IP_B, IP_A, 2)).await;
        let mut p = ipv4_packet(IP_A, X, 3);
        p[0] = 0x81;
        n.step(A, &p).await;
        n.step(A, &[2, 7, 7, 7]).await; // ping works as usual
    })
}

fn auth_wrong_password(n: &mut Net) -> Fut<'_> {
    Box::pin(async move {
        n.login(C, USER, PASSWORD).await; // observer
        n.login(A, USER, "not-the-password").await;
        n.step(A, &[0]).await; // asked again with the same challenge
        n.step(A, &ipv4_packet(IP_A, X, 1)).await; // not relayed
        n.step(C, &ipv4_packet(IP_C, X, 2)).await;
        // A can still log in afterwards.
        let challenge = n.last_challenge[A].clone().unwrap();
        let resp = build_auth_me(PASSWORD.as_bytes(), &challenge, USER);
        n.step(A, &resp).await;
        n.step(A, &ipv4_packet(IP_A, X, 3)).await; // now relayed to C
    })
}

fn auth_unknown_user(n: &mut Net) -> Fut<'_> {
    Box::pin(async move {
        n.login(A, "mallory", "whatever").await;
        n.step(A, &[0]).await;
    })
}

fn auth_before_challenge(n: &mut Net) -> Fut<'_> {
    Box::pin(async move {
        let resp = build_auth_me(PASSWORD.as_bytes(), &[0u8; 64], USER);
        n.step(A, &resp).await; // no challenge issued yet: ignored
        n.step(A, &[0]).await; // challenge
        n.step(A, &resp).await; // answered with a made-up challenge: rejected
    })
}

fn auth_short_payload(n: &mut Net) -> Fut<'_> {
    Box::pin(async move {
        n.step(A, &[0]).await;
        let mut p = vec![4u8];
        p.extend([7u8; 20]);
        n.step(A, &p).await; // 20 bytes: no room for a username, ignored
        p.push(b'x');
        n.step(A, &p).await; // 21 bytes: username "x"
        n.step(A, &[4]).await; // empty AuthMe
    })
}

/// The reference server also forwards LAN traffic to peers that never authenticated. This crate
/// does that only with `legacy_unauthenticated_broadcast` (default off, see README).
fn auth_unauthenticated_peers(n: &mut Net) -> Fut<'_> {
    Box::pin(async move {
        n.login(A, USER, PASSWORD).await;
        n.step(D, &[0]).await; // lurker: challenge only
        n.step(A, &ipv4_packet(IP_A, X, 1)).await; // legacy: the lurker receives it
        n.step(D, &ipv4_packet(IP_C, X, 2)).await; // lurker cannot inject: challenge again
        let mut p = ipv4_packet(IP_C, X, 3);
        p[0] = 0x81;
        n.step(D, &p).await;
        n.step(D, &[2, 5, 5, 5]).await; // ping works without auth
        n.step(D, &[0x82, 5, 5, 5]).await; // encrypted ping does not
    })
}

fn scenarios() -> Vec<Scenario> {
    macro_rules! s {
        ($name:ident) => {
            s!($name, false, None)
        };
        ($name:ident, auth) => {
            s!($name, true, None)
        };
        ($name:ident, $auth:expr, $timeout:expr) => {
            Scenario {
                name: stringify!($name),
                auth: $auth,
                rust_timeout_ms: $timeout,
                run: $name,
            }
        };
    }
    vec![
        s!(broadcast),
        s!(unicast),
        s!(encrypted_flag),
        s!(ping),
        s!(malformed),
        s!(ip_claims),
        s!(self_addressed),
        s!(sizes),
        s!(expiry, false, Some(800)),
        s!(auth_success, auth),
        s!(auth_wrong_password, auth),
        s!(auth_unknown_user, auth),
        s!(auth_before_challenge, auth),
        s!(auth_short_payload, auth),
        s!(auth_unauthenticated_peers, auth),
    ]
}

// ---------------------------------------------------------------------------------------------
// Drivers
// ---------------------------------------------------------------------------------------------

async fn run_on_rust(sc: &Scenario) -> Vec<String> {
    let auth: Option<Arc<dyn slp_server_rs::AuthProvider>> = sc
        .auth
        .then(|| Arc::new(SimpleAuthProvider::new(USER, PASSWORD)) as _);
    let mut config = ServerConfig {
        // The reference forwards to unauthenticated peers; match it for the comparison.
        legacy_unauthenticated_broadcast: true,
        stats_line: false,
        ..ServerConfig::default()
    };
    if let Some(ms) = sc.rust_timeout_ms {
        config.peer_timeout = Duration::from_millis(ms);
    }
    let h = start_server_with(config, auth).await;
    let mut net = Net::new(SocketAddr::from(([127, 0, 0, 1], h.port)), false).await;
    (sc.run)(&mut net).await;
    net.trace
}

async fn run_on_reference(sc: &Scenario, addr: SocketAddr) -> Vec<String> {
    let mut net = Net::new(addr, true).await;
    (sc.run)(&mut net).await;
    net.trace
}

const GOLDEN: &str = include_str!("golden/differential.json");

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rust_matches_reference_golden() {
    let golden: serde_json::Value = serde_json::from_str(GOLDEN).expect("golden file");
    let expected = golden["scenarios"].as_object().expect("scenarios");

    let mut tasks = Vec::new();
    for sc in scenarios() {
        tasks.push(tokio::spawn(async move {
            let got = run_on_rust(&sc).await;
            (sc.name, got)
        }));
    }
    let mut failures = Vec::new();
    for t in tasks {
        let (name, got) = t.await.unwrap();
        let want: Vec<String> = expected
            .get(name)
            .unwrap_or_else(|| panic!("scenario {name} missing from the golden file: re-record it"))
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap().to_string())
            .collect();
        let (got, want) = (canonical(&got), canonical(&want));
        if got != want {
            failures.push(format!(
                "scenario `{name}` differs from the reference\n--- reference\n{}\n--- this crate\n{}\n",
                want.join("\n"),
                got.join("\n")
            ));
        }
    }
    assert!(failures.is_empty(), "\n{}", failures.join("\n"));
    assert_eq!(
        expected.len(),
        scenarios().len(),
        "golden file has scenarios the test no longer runs"
    );
}

/// A fresh reference server per scenario: the reference keeps LAN-address claims, so scenarios
/// must not share one.
struct Reference {
    child: std::process::Child,
    addr: SocketAddr,
}

impl Reference {
    async fn start(main_js: &str, auth: bool) -> Self {
        let port = {
            let s = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
            s.local_addr().unwrap().port()
        };
        let mut cmd = std::process::Command::new("node");
        cmd.arg(main_js).args(["--port", &port.to_string()]);
        if auth {
            cmd.args(["--simpleAuth", &format!("{USER}:{PASSWORD}")]);
        }
        let child = cmd
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .expect("failed to start node");
        let me = Self {
            child,
            addr: SocketAddr::from(([127, 0, 0, 1], port)),
        };
        // The monitor listens on the same port over TCP: use it as the readiness signal.
        for _ in 0..100 {
            if tokio::net::TcpStream::connect(("127.0.0.1", port))
                .await
                .is_ok()
            {
                return me;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        panic!("reference server did not start");
    }
}

impl Drop for Reference {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// `tests/golden/record.sh` sets `SLP_REFERENCE_MAIN` (the reference's `dist/main.js`),
/// `SLP_GOLDEN_OUT` and `SLP_REFERENCE_SOURCE` (repository + commit, stored in the file).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs the reference server; run tests/golden/record.sh"]
async fn record_reference() {
    let main_js = std::env::var("SLP_REFERENCE_MAIN").expect("SLP_REFERENCE_MAIN=path/to/main.js");
    let out = std::env::var("SLP_GOLDEN_OUT").expect("SLP_GOLDEN_OUT=path");
    let source = std::env::var("SLP_REFERENCE_SOURCE").unwrap_or_default();

    let mut tasks = Vec::new();
    for sc in scenarios() {
        let main_js = main_js.clone();
        tasks.push(tokio::spawn(async move {
            let reference = Reference::start(&main_js, sc.auth).await;
            let trace = run_on_reference(&sc, reference.addr).await;
            eprintln!("recorded {} ({} lines)", sc.name, trace.len());
            (sc.name.to_string(), trace)
        }));
    }
    let mut recorded = BTreeMap::new();
    for t in tasks {
        let (name, trace) = t.await.unwrap();
        recorded.insert(name, trace);
    }
    let doc = serde_json::json!({
        "reference": source,
        "note": "recorded by tests/golden/record.sh; do not edit by hand",
        "scenarios": recorded,
    });
    std::fs::write(out, serde_json::to_string_pretty(&doc).unwrap() + "\n").unwrap();
}
