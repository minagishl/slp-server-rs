//! Load generator for switch-lan-play relay servers (Node original, Rust baseline/optimized).
//!
//! Open-loop sender thread(s) pace packets on a monotonic schedule and stamp each datagram
//! with its send time; receiver tasks compute one-way latency on arrival (same process, same
//! clock). Output is a single JSON document on stdout.

mod mock;
mod proto;
mod stats;

use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use clap::{Parser, ValueEnum};
use serde_json::{json, Value};
use tokio::net::{TcpListener, UdpSocket};

use proto::*;

#[derive(Clone, Copy, Debug, ValueEnum, PartialEq, Eq)]
enum Scenario {
    /// Disjoint pairs exchange packets (fan-out 1).
    Unicast,
    /// `--senders` clients send to an unknown address → relayed to everyone else.
    Broadcast,
    /// Unicast pairs sending `--burst` back-to-back packets every `--burst-interval-ms`.
    Burst,
    /// Unicast pairs, unpaced senders: finds the maximum forwarding rate.
    Saturate,
    /// Unicast pairs of authenticated players while new players log in via a slow HTTP backend.
    Auth,
}

#[derive(Parser, Debug)]
#[command(about = "SLP relay load generator")]
struct Args {
    /// Run the reference reflector (ideal single-thread relay) instead of a scenario.
    #[arg(long)]
    reflector: bool,
    #[arg(long, default_value = "127.0.0.1:11451")]
    target: SocketAddr,
    #[arg(long, value_enum, default_value = "unicast")]
    scenario: Scenario,
    #[arg(long, default_value_t = 8)]
    clients: usize,
    /// Packets per second per sending client (ignored for `saturate`).
    #[arg(long, default_value_t = 500.0)]
    pps: f64,
    /// Total datagram size in bytes.
    #[arg(long, default_value_t = 100)]
    size: usize,
    #[arg(long, default_value_t = 3.0)]
    warmup: f64,
    #[arg(long, default_value_t = 10.0)]
    duration: f64,
    #[arg(long, default_value_t = 1000)]
    drain_ms: u64,
    #[arg(long, default_value_t = 1)]
    senders: usize,
    #[arg(long, default_value_t = 16)]
    burst: usize,
    #[arg(long, default_value_t = 100)]
    burst_interval_ms: u64,
    /// Receiver runtime worker threads.
    #[arg(long, default_value_t = 4)]
    rx_threads: usize,
    /// Sender threads (clients are split evenly between them).
    #[arg(long, default_value_t = 1)]
    tx_threads: usize,
    /// Client socket receive buffer (bytes).
    #[arg(long, default_value_t = 4 << 20)]
    client_rcvbuf: usize,
    // auth scenario ---------------------------------------------------------
    #[arg(long, default_value = "127.0.0.1:18080")]
    auth_listen: SocketAddr,
    #[arg(long, default_value_t = 100)]
    auth_delay_ms: u64,
    /// New players starting a login per second while measuring.
    #[arg(long, default_value_t = 20.0)]
    joins_per_sec: f64,
    // monitor flood ---------------------------------------------------------
    #[arg(long, default_value_t = 0)]
    http_flood: usize,
    /// Monitor TCP address (defaults to `--target`).
    #[arg(long)]
    http_target: Option<SocketAddr>,
    /// Port for `--reflector`.
    #[arg(long, default_value_t = 11451)]
    port: u16,
}

#[derive(Default)]
struct SendStats {
    sent_total: u64,
    sent_measured: u64,
    errors: u64,
    lag_ns: Vec<u64>,
}

struct Window {
    from_ns: u64,
    to_ns: u64,
}

impl Window {
    fn contains(&self, t: u64) -> bool {
        t >= self.from_ns && t < self.to_ns
    }
}

struct Sender {
    sock: Arc<UdpSocket>,
    pkt: Vec<u8>,
    seq: u32,
}

fn rlimit_nofile() {
    // SAFETY: plain getrlimit/setrlimit calls on a zero-initialised struct.
    unsafe {
        let mut lim = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        if libc::getrlimit(libc::RLIMIT_NOFILE, &mut lim) == 0 {
            lim.rlim_cur = lim.rlim_max.min(10_000);
            libc::setrlimit(libc::RLIMIT_NOFILE, &lim);
        }
    }
}

fn cpu_seconds() -> f64 {
    // SAFETY: getrusage fills the zero-initialised struct.
    unsafe {
        let mut ru: libc::rusage = std::mem::zeroed();
        libc::getrusage(libc::RUSAGE_SELF, &mut ru);
        let t = |tv: libc::timeval| tv.tv_sec as f64 + tv.tv_usec as f64 / 1e6;
        t(ru.ru_utime) + t(ru.ru_stime)
    }
}

async fn new_client(target: SocketAddr, rcvbuf: usize) -> std::io::Result<Arc<UdpSocket>> {
    let sock = UdpSocket::bind("127.0.0.1:0").await?;
    sock.connect(target).await?;
    let r = socket2::SockRef::from(&sock);
    let _ = r.set_recv_buffer_size(rcvbuf);
    let _ = r.set_send_buffer_size(1 << 20);
    Ok(Arc::new(sock))
}

/// Complete the challenge/response login; returns after the response was sent.
async fn login(sock: &UdpSocket, username: &str) -> Result<(), String> {
    let mut buf = [0u8; 2048];
    sock.send(&[T_KEEPALIVE]).await.map_err(|e| e.to_string())?;
    for _ in 0..3 {
        let n = tokio::time::timeout(Duration::from_secs(5), sock.recv(&mut buf))
            .await
            .map_err(|_| "challenge timeout".to_string())?
            .map_err(|e| e.to_string())?;
        if n == 66 && buf[0] == T_AUTH_ME {
            let resp = auth_me(AUTH_PASSWORD, &buf[2..66], username);
            sock.send(&resp).await.map_err(|e| e.to_string())?;
            return Ok(());
        }
    }
    Err("no challenge".into())
}

/// Sleep only for long gaps and spin for the last 3 ms: OS timers (notably on macOS) oversleep
/// by milliseconds, which would show up as generator lag instead of server latency.
#[inline]
fn wait_until(sched: u64, now: u64) {
    const SPIN_NS: u64 = 3_000_000;
    if sched - now > SPIN_NS + 1_000_000 {
        std::thread::sleep(Duration::from_nanos(sched - now - SPIN_NS));
    } else {
        std::hint::spin_loop();
    }
}

/// Paced (or unpaced when `rate == 0`) send loop on a dedicated thread.
fn paced_sender(
    mut senders: Vec<Sender>,
    rate: f64,
    end_ns: u64,
    window: Window,
    stop: Arc<AtomicBool>,
) -> SendStats {
    let mut st = SendStats::default();
    let n = senders.len();
    if n == 0 {
        return st;
    }
    let dt = if rate > 0.0 { 1e9 / rate } else { 0.0 };
    let t0 = now_ns();
    let mut j: u64 = 0;
    loop {
        // Unpaced mode (`dt == 0`): the schedule is "now", the loop ends at the deadline.
        let sched = if dt > 0.0 {
            t0 + (j as f64 * dt) as u64
        } else {
            now_ns()
        };
        if sched >= end_ns || stop.load(Ordering::Relaxed) {
            break;
        }
        if dt > 0.0 {
            loop {
                let now = now_ns();
                if now >= sched {
                    break;
                }
                wait_until(sched, now);
            }
        }
        let s = &mut senders[(j % n as u64) as usize];
        loop {
            let t = now_ns();
            stamp(&mut s.pkt, s.seq, t);
            match s.sock.try_send(&s.pkt) {
                Ok(_) => {
                    s.seq = s.seq.wrapping_add(1);
                    st.sent_total += 1;
                    if window.contains(t) {
                        st.sent_measured += 1;
                        st.lag_ns.push(t.saturating_sub(sched));
                    }
                    break;
                }
                Err(_) => {
                    // Send queue full (ENOBUFS/EAGAIN): retry until the deadline, never forever.
                    st.errors += 1;
                    if stop.load(Ordering::Relaxed) || now_ns() >= end_ns {
                        return st;
                    }
                    std::thread::yield_now();
                }
            }
        }
        j += 1;
    }
    st
}

/// Bursts: every sender fires `burst` back-to-back packets each period (phases staggered).
fn burst_sender(
    mut senders: Vec<Sender>,
    burst: usize,
    period: Duration,
    end_ns: u64,
    window: Window,
) -> SendStats {
    let mut st = SendStats::default();
    let n = senders.len().max(1) as u64;
    let period_ns = period.as_nanos() as u64;
    let t0 = now_ns();
    let mut round: u64 = 0;
    'outer: loop {
        for (i, s) in senders.iter_mut().enumerate() {
            let sched = t0 + round * period_ns + (i as u64 * period_ns) / n;
            if sched >= end_ns {
                break 'outer;
            }
            loop {
                let now = now_ns();
                if now >= sched {
                    break;
                }
                wait_until(sched, now);
            }
            for _ in 0..burst {
                let t = now_ns();
                stamp(&mut s.pkt, s.seq, t);
                if s.sock.try_send(&s.pkt).is_ok() {
                    s.seq = s.seq.wrapping_add(1);
                    st.sent_total += 1;
                    if window.contains(t) {
                        st.sent_measured += 1;
                        st.lag_ns.push(t.saturating_sub(sched));
                    }
                } else {
                    st.errors += 1;
                }
            }
        }
        round += 1;
    }
    st
}

#[derive(Default)]
struct RxResult {
    latency_ns: Vec<u64>,
    jitter_ns: Vec<u64>,
    received_total: u64,
    bytes: u64,
}

async fn receiver(
    sock: Arc<UdpSocket>,
    clients: usize,
    window: Window,
    stop: Arc<AtomicBool>,
) -> RxResult {
    let mut res = RxResult::default();
    let mut last: Vec<i64> = vec![-1; clients];
    let mut buf = vec![0u8; 4096];
    while !stop.load(Ordering::Relaxed) {
        let n = match tokio::time::timeout(Duration::from_millis(50), sock.recv(&mut buf)).await {
            Ok(Ok(n)) => n,
            Ok(Err(_)) => continue,
            Err(_) => continue,
        };
        let now = now_ns();
        let Some((sender, t_send)) = parse_measured(&buf[..n]) else {
            continue;
        };
        res.received_total += 1;
        if !window.contains(t_send) {
            continue;
        }
        let lat = now.saturating_sub(t_send);
        res.latency_ns.push(lat);
        res.bytes += n as u64;
        if let Some(prev) = last.get_mut(sender as usize) {
            if *prev >= 0 {
                res.jitter_ns.push((lat as i64 - *prev).unsigned_abs());
            }
            *prev = lat as i64;
        }
    }
    res
}

fn main() {
    let args = Args::parse();
    if args.reflector {
        mock::run_reflector(args.port).expect("reflector");
        return;
    }
    rlimit_nofile();
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(args.rx_threads)
        .enable_all()
        .build()
        .unwrap();
    let out = rt.block_on(run(args));
    println!("{}", serde_json::to_string_pretty(&out).unwrap());
}

async fn run(args: Args) -> Value {
    let _ = now_ns();
    let cpu_start = cpu_seconds();
    let wall_start = std::time::Instant::now();
    let served = Arc::new(AtomicU64::new(0));

    if args.scenario == Scenario::Auth {
        let l = TcpListener::bind(args.auth_listen)
            .await
            .expect("auth bind");
        tokio::spawn(mock::serve_auth(
            l,
            Duration::from_millis(args.auth_delay_ms),
            Arc::clone(&served),
        ));
    }

    // --- connect clients ----------------------------------------------------
    let n = args.clients;
    let mut socks = Vec::with_capacity(n);
    for _ in 0..n {
        socks.push(
            new_client(args.target, args.client_rcvbuf)
                .await
                .expect("client socket"),
        );
    }

    // --- optional login (auth scenario) --------------------------------------
    let mut setup_errors = 0usize;
    if args.scenario == Scenario::Auth {
        for (i, s) in socks.iter().enumerate() {
            if login(s, &format!("player{i}")).await.is_err() {
                setup_errors += 1;
            }
        }
        // No success response exists in the protocol; wait for the server to finish.
        let wait = args.auth_delay_ms * n as u64 + 500;
        tokio::time::sleep(Duration::from_millis(wait)).await;
    }

    // --- register LAN addresses (client 0 first, others unicast to it) -------
    for (i, s) in socks.iter().enumerate() {
        let _ = s.send(&hello_packet(ip_of(i), ip_of(0))).await;
        if i % 50 == 49 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }
    tokio::time::sleep(Duration::from_millis(500)).await;

    // --- timeline --------------------------------------------------------------
    let setup_done = now_ns();
    let t0 = setup_done + 300_000_000;
    let m_from = t0 + (args.warmup * 1e9) as u64;
    let m_to = m_from + (args.duration * 1e9) as u64;
    let window = || Window {
        from_ns: m_from,
        to_ns: m_to,
    };

    // --- receivers ---------------------------------------------------------------
    let stop = Arc::new(AtomicBool::new(false));
    let rx_tasks: Vec<_> = socks
        .iter()
        .map(|s| tokio::spawn(receiver(Arc::clone(s), n, window(), Arc::clone(&stop))))
        .collect();

    // --- senders -------------------------------------------------------------------
    let (sender_ids, fanout): (Vec<usize>, usize) = match args.scenario {
        Scenario::Broadcast => ((0..args.senders.min(n)).collect(), n.saturating_sub(1)),
        _ => ((0..n).collect(), 1),
    };
    let make_senders = |ids: &[usize]| -> Vec<Sender> {
        ids.iter()
            .map(|&i| {
                let dst = if args.scenario == Scenario::Broadcast {
                    UNKNOWN_IP
                } else {
                    ip_of(i ^ 1)
                };
                Sender {
                    sock: Arc::clone(&socks[i]),
                    pkt: measured_packet(ip_of(i), dst, i as u32, args.size),
                    seq: 0,
                }
            })
            .collect()
    };
    let rate_total = match args.scenario {
        Scenario::Saturate => 0.0,
        _ => args.pps * sender_ids.len() as f64,
    };
    let end_ns = m_to;
    let tx_threads = args.tx_threads.max(1);
    let mut handles = Vec::new();
    for t in 0..tx_threads {
        let ids: Vec<usize> = sender_ids
            .iter()
            .copied()
            .skip(t)
            .step_by(tx_threads)
            .collect();
        let senders = make_senders(&ids);
        let stop_s = Arc::clone(&stop);
        let (burst, period) = (args.burst, Duration::from_millis(args.burst_interval_ms));
        let is_burst = args.scenario == Scenario::Burst;
        let rate = rate_total / tx_threads as f64;
        let w = window();
        handles.push(std::thread::spawn(move || {
            // wait for the common start
            while now_ns() < t0 {
                std::thread::sleep(Duration::from_micros(200));
            }
            if is_burst {
                burst_sender(senders, burst, period, end_ns, w)
            } else {
                paced_sender(senders, rate, end_ns, w, stop_s)
            }
        }));
    }

    // --- background actors: joiners, HTTP flood -------------------------------------
    let joiner_stop = Arc::new(AtomicBool::new(false));
    let joiners = Arc::new(AtomicU64::new(0));
    let joiner_task = if args.scenario == Scenario::Auth {
        let (target, rcv, js, cnt, jps) = (
            args.target,
            args.client_rcvbuf,
            Arc::clone(&joiner_stop),
            Arc::clone(&joiners),
            args.joins_per_sec,
        );
        Some(tokio::spawn(async move {
            while now_ns() < m_from.saturating_sub(1_000_000_000) {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            let mut i = 0u64;
            let tick = Duration::from_secs_f64(1.0 / jps.max(0.001));
            let mut next = tokio::time::Instant::now();
            while !js.load(Ordering::Relaxed) {
                next += tick;
                tokio::time::sleep_until(next).await;
                i += 1;
                cnt.fetch_add(1, Ordering::Relaxed);
                tokio::spawn(async move {
                    if let Ok(s) = new_client(target, rcv).await {
                        let _ = login(&s, &format!("joiner{i}")).await;
                        tokio::time::sleep(Duration::from_secs(1)).await;
                    }
                });
            }
        }))
    } else {
        None
    };
    let flood_stop = Arc::new(AtomicBool::new(false));
    let flood_task = (args.http_flood > 0).then(|| {
        let addr = args.http_target.unwrap_or(args.target);
        tokio::spawn(mock::http_flood(
            addr,
            args.http_flood,
            Arc::clone(&flood_stop),
        ))
    });

    // --- collect -----------------------------------------------------------------------
    let mut send = SendStats::default();
    for h in handles {
        let r = tokio::task::spawn_blocking(move || h.join().expect("sender"))
            .await
            .unwrap();
        send.sent_total += r.sent_total;
        send.sent_measured += r.sent_measured;
        send.errors += r.errors;
        send.lag_ns.extend(r.lag_ns);
    }
    joiner_stop.store(true, Ordering::Relaxed);
    flood_stop.store(true, Ordering::Relaxed);
    tokio::time::sleep(Duration::from_millis(args.drain_ms)).await;
    stop.store(true, Ordering::Relaxed);
    let mut rx = RxResult::default();
    for t in rx_tasks {
        let r = t.await.unwrap();
        rx.latency_ns.extend(r.latency_ns);
        rx.jitter_ns.extend(r.jitter_ns);
        rx.received_total += r.received_total;
        rx.bytes += r.bytes;
    }
    if let Some(t) = joiner_task {
        let _ = t.await;
    }
    let flood = match flood_task {
        Some(t) => Some(t.await.unwrap_or((0, 0))),
        None => None,
    };

    let expected = send.sent_measured * fanout as u64;
    let received = rx.latency_ns.len() as u64;
    let loss_pct = if expected == 0 {
        0.0
    } else {
        100.0 * (expected.saturating_sub(received)) as f64 / expected as f64
    };
    let secs = args.duration;
    let wall = wall_start.elapsed().as_secs_f64();
    let cpu = cpu_seconds() - cpu_start;
    let mut lat = rx.latency_ns;
    let mut jit = rx.jitter_ns;
    let mut lag = send.lag_ns;
    let lag_json = stats::summarize(&mut lag);
    let lag_p99 = lag_json["p99_us"].as_f64().unwrap_or(0.0);
    json!({
        "scenario": format!("{:?}", args.scenario).to_lowercase(),
        "params": {
            "clients": n, "pps_per_sender": args.pps, "size": args.size,
            "senders": sender_ids.len(), "fanout": fanout,
            "warmup_s": args.warmup, "duration_s": args.duration,
            "burst": args.burst, "burst_interval_ms": args.burst_interval_ms,
            "auth_delay_ms": args.auth_delay_ms, "joins_per_sec": args.joins_per_sec,
            "http_flood": args.http_flood, "tx_threads": tx_threads, "rx_threads": args.rx_threads,
        },
        "sent_measured": send.sent_measured,
        "sent_total": send.sent_total,
        "hello_packets": n,
        "expected_deliveries": expected,
        "received_deliveries": received,
        "loss_pct": loss_pct,
        "send_errors": send.errors,
        "offered_pps": send.sent_measured as f64 / secs,
        "delivered_pps": received as f64 / secs,
        "delivered_mbps": rx.bytes as f64 * 8.0 / 1e6 / secs,
        "latency": stats::summarize(&mut lat),
        "jitter": stats::summarize(&mut jit),
        "sender_lag": lag_json,
        "generator": {
            "cpu_s": cpu, "wall_s": wall, "cpu_pct_of_one_core": 100.0 * cpu / wall,
            "setup_errors": setup_errors,
            // The generator is considered saturated when it cannot keep its own schedule.
            "saturated": lag_p99 > 1000.0 && args.scenario != Scenario::Saturate,
        },
        "auth": { "backend_requests_served": served.load(Ordering::Relaxed),
                  "joins_started": joiners.load(Ordering::Relaxed) },
        "http_flood": flood.map(|(ok, failed)| json!({"ok": ok, "failed": failed})),
    })
}
