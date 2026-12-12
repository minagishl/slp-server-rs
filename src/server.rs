//! UDP switch-lan-play relay server (protocol-compatible).
//!
//! # Packet path
//!
//! One task receives datagrams into [`RxBatch`] slots and processes the whole batch under a
//! single short, non-blocking critical section ([`State::handle`]): peer touch, IP cache
//! registration/lookup and the routing decision. Forwarded datagrams are *not* copied: the type
//! byte is rewritten in place (clearing the `0x80` "encrypted" flag, as the reference server
//! does) and the very same slot is queued for sending, once per destination. After the lock is
//! released the queue is flushed (`sendmmsg` on Linux). No lock is held across any I/O, and the
//! steady-state path performs no heap allocation.
//!
//! Packets the server generates itself (auth challenge, `INFO` errors) take a separate route:
//! a challenge is written over the finished slot, `INFO` is sent straight from the auth task.
//!
//! Authentication never runs on the receive path: `AUTH_ME` becomes an [`AuthJob`] that is
//! spawned as its own task (see [`SlpServer::run_auth`]).

use std::io::{self, IsTerminal};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use socket2::{Domain, Protocol, Socket, Type};
use tokio::net::UdpSocket;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::time::{self, MissedTickBehavior};

use crate::auth::AuthProvider;
use crate::monitor::MonitorState;
use crate::peer::{
    read_ipv4_be, IpCache, Peer, PeerLimits, PeerManager, DEFAULT_MAX_IP_CACHE, DEFAULT_MAX_PEERS,
    DEFAULT_MAX_PENDING,
};
use crate::protocol::{
    ForwarderType, PacketHead, AUTH_RESPONSE_HASH_LEN, CHALLENGE_LEN, FRAG_HEADER_MIN,
    FRAG_OFF_DST, FRAG_OFF_SRC, IPV4_HEADER_MIN, IPV4_OFF_DST, IPV4_OFF_SRC, PEER_TIMEOUT_MS,
};
use crate::udp::{self, RxBatch, Tx};

/// Default for [`ServerConfig::max_auth_in_flight`].
pub const DEFAULT_MAX_AUTH_IN_FLIGHT: usize = 64;
/// Reference server timeout for a single verification.
const AUTH_TIMEOUT_SECS: u64 = 5;
/// `recvmmsg`/`try_recv_from` rounds per wake-up before yielding to other tasks.
const MAX_ROUNDS: usize = 16;
/// Table entries examined per lock acquisition by the background sweep.
const SWEEP_CHUNK: usize = 256;

/// Server construction options.
#[derive(Clone)]
pub struct ServerConfig {
    pub port: u16,
    pub peer_timeout: Duration,
    /// Authentications that may run at the same time. When all slots are busy, further `AUTH_ME`
    /// packets are dropped (the client retries on its next keepalive); the receive loop never
    /// waits for a slot.
    pub max_auth_in_flight: usize,
    /// Upper bound for one verification (`AuthProvider::verify`).
    pub auth_timeout: Duration,
    /// Print the in-place traffic line to stderr every second (default: only on a terminal).
    pub stats_line: bool,
    /// Peers tracked at once. New peers are refused (never evicting live ones) beyond this.
    pub max_peers: usize,
    /// Peers allowed to sit unauthenticated at once (only meaningful with auth enabled).
    pub max_pending: usize,
    /// LAN addresses remembered for unicast routing.
    pub max_ip_cache: usize,
    /// Forward broadcasts to peers that have not authenticated yet. The reference server does
    /// this; it lets anyone who can reach the port read all LAN traffic of an auth-protected
    /// server, so it is off by default. Only relevant when auth is enabled.
    pub legacy_unauthenticated_broadcast: bool,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            port: 11451,
            peer_timeout: Duration::from_millis(PEER_TIMEOUT_MS),
            max_auth_in_flight: DEFAULT_MAX_AUTH_IN_FLIGHT,
            auth_timeout: Duration::from_secs(AUTH_TIMEOUT_SECS),
            stats_line: io::stderr().is_terminal(),
            max_peers: DEFAULT_MAX_PEERS,
            max_pending: DEFAULT_MAX_PENDING,
            max_ip_cache: DEFAULT_MAX_IP_CACHE,
            legacy_unauthenticated_broadcast: false,
        }
    }
}

/// Poisoning only means another thread panicked while holding the lock; the tables stay usable.
fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Everything a spawned verification needs; owned so the receive loop can move on.
struct AuthJob {
    addr: SocketAddr,
    session: u64,
    username: String,
    response: [u8; AUTH_RESPONSE_HASH_LEN],
    challenge: [u8; CHALLENGE_LEN - 1],
    /// Held for the lifetime of the verification; releases the concurrency slot on drop.
    _permit: OwnedSemaphorePermit,
}

/// Clears `auth_in_flight` however the verification task ends (done, timed out, panicked or
/// cancelled), but only for the peer incarnation it was started for.
struct InFlightGuard {
    server: Arc<SlpServer>,
    addr: SocketAddr,
    session: u64,
}

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        let mut state = lock(&self.server.state);
        if let Some(peer) = state.peers.get_mut(self.addr) {
            if peer.session == self.session {
                peer.auth_in_flight = false;
            }
        }
    }
}

/// Traffic counters. Relaxed atomics: they are statistics, not synchronisation.
#[derive(Default)]
struct Counters {
    upload: AtomicU64,
    download: AtomicU64,
    /// Datagrams dropped because the kernel send queue was full.
    dropped: AtomicU64,
}

/// Mutable relay state, guarded by one lock that is only ever held for pure in-memory work.
struct State {
    peers: PeerManager,
    ip_cache: IpCache,
    /// Last value published to the monitor.
    online: usize,
}

/// Per-batch constants for [`State::handle`].
struct Cx<'a> {
    auth_slots: &'a Arc<Semaphore>,
    legacy_unauth_broadcast: bool,
    /// Receive time, read once per batch and shared by the peer table and the IP cache.
    now: Instant,
}

/// A received datagram: `buf[..n]` of receive slot `slot`, sent by `from`.
struct Dgram<'a> {
    slot: usize,
    buf: &'a mut [u8],
    n: usize,
    from: SocketAddr,
}

/// Scratch buffers owned by the receive loop and reused for every batch.
struct Scratch {
    tx: Vec<Tx>,
    jobs: Vec<AuthJob>,
    failed: Vec<SocketAddr>,
}

impl State {
    /// Publish the peer count to the monitor, only when it changed.
    fn publish_online(&mut self, monitor: &MonitorState) {
        let n = self.peers.len();
        if n != self.online {
            self.online = n;
            monitor.set_online(n);
        }
    }

    /// Handle one received datagram. Pure computation: queues replies/forwards in `scratch.tx`
    /// (referencing the datagram's slot) and verification work in `scratch.jobs`.
    fn handle(&mut self, cx: &Cx, d: &mut Dgram, scratch: &mut Scratch) {
        let Some(head) = PacketHead::parse(d.buf[0]) else {
            return;
        };

        // Unencrypted Ping is answered before auth (latency probes): echo the first bytes.
        if head.ty == ForwarderType::Ping && !head.is_encrypted {
            scratch.tx.push(Tx {
                slot: d.slot,
                len: d.n.min(4),
                addr: d.from,
            });
            return;
        }

        let Some((peer, _created)) = self.peers.touch(d.from, cx.now) else {
            return; // table full: new peers are refused, existing ones keep working
        };

        if !peer.is_authenticated() {
            on_need_auth(peer, cx, head.ty, d, scratch);
            return;
        }

        match head.ty {
            ForwarderType::Ipv4 | ForwarderType::Ipv4Frag => self.forward(cx, head.ty, d, scratch),
            // Keepalive only refreshes the peer; an encrypted Ping, AuthMe or Info from an
            // authenticated peer has no meaning for the relay.
            _ => {}
        }
    }

    /// Route an `Ipv4` / `Ipv4Frag` packet: unicast if the destination is known, else broadcast.
    fn forward(&mut self, cx: &Cx, ty: ForwarderType, d: &mut Dgram, scratch: &mut Scratch) {
        let (min_len, off_src, off_dst) = match ty {
            ForwarderType::Ipv4Frag => (FRAG_HEADER_MIN, FRAG_OFF_SRC, FRAG_OFF_DST),
            _ => (IPV4_HEADER_MIN, IPV4_OFF_SRC, IPV4_OFF_DST),
        };
        let payload = &d.buf[1..d.n];
        if payload.len() <= min_len {
            return; // too short: ignore, like the reference server
        }
        let (Some(src), Some(dst)) = (
            read_ipv4_be(payload, off_src),
            read_ipv4_be(payload, off_dst),
        ) else {
            return;
        };

        // Forward the received bytes as they are; only the type byte changes (flag cleared).
        d.buf[0] = ty.as_u8();

        let (slot, len) = (d.slot, d.n);
        match self.ip_cache.register_and_lookup(src, d.from, dst, cx.now) {
            Some(target) => scratch.tx.push(Tx {
                slot,
                len,
                addr: target,
            }),
            None => {
                scratch.tx.reserve(self.peers.len());
                scratch.tx.extend(
                    self.peers
                        .broadcast_targets(d.from, cx.now, cx.legacy_unauth_broadcast)
                        .map(|addr| Tx { slot, len, addr }),
                );
            }
        }
    }
}

/// Packets from a peer that has not authenticated: answer with the challenge, or start the
/// verification of its `AUTH_ME` response.
fn on_need_auth(peer: &mut Peer, cx: &Cx, ty: ForwarderType, d: &mut Dgram, scratch: &mut Scratch) {
    if ty == ForwarderType::AuthMe {
        let payload = &d.buf[1..d.n];
        if payload.len() <= AUTH_RESPONSE_HASH_LEN {
            return; // no room for a username
        }
        // A response is only meaningful for a challenge we issued, and only one verification
        // per peer may run at a time.
        let Some(challenge) = peer.challenge.as_ref() else {
            return;
        };
        if peer.auth_in_flight {
            return;
        }
        let Ok(username) = std::str::from_utf8(&payload[AUTH_RESPONSE_HASH_LEN..]) else {
            return;
        };
        let Ok(permit) = Arc::clone(cx.auth_slots).try_acquire_owned() else {
            tracing::debug!("auth slots exhausted; dropping AUTH_ME from {}", d.from);
            return;
        };

        let mut job = AuthJob {
            addr: d.from,
            session: peer.session,
            username: username.to_owned(),
            response: [0; AUTH_RESPONSE_HASH_LEN],
            challenge: [0; CHALLENGE_LEN - 1],
            _permit: permit,
        };
        job.response
            .copy_from_slice(&payload[..AUTH_RESPONSE_HASH_LEN]);
        job.challenge.copy_from_slice(&challenge[1..]);
        peer.auth_in_flight = true;
        scratch.jobs.push(job);
        return;
    }

    // Any other packet: (re)send the challenge. It is stable until the peer logs in.
    if peer.challenge.is_none() {
        let mut challenge = Box::new([0u8; CHALLENGE_LEN]);
        // If the OS cannot provide randomness no challenge is issued: a predictable one would
        // make the handshake worthless, and the client simply retries.
        if let Err(e) = getrandom::getrandom(&mut challenge[1..]) {
            tracing::error!("getrandom failed, not issuing an auth challenge: {e}");
            return;
        }
        challenge[0] = 0; // status: ready
        peer.challenge = Some(challenge);
    }
    if let Some(challenge) = peer.challenge.as_ref() {
        // The finished datagram's slot is reused for the reply: `[AuthMe][status][random x 64]`.
        d.buf[0] = ForwarderType::AuthMe.as_u8();
        d.buf[1..=CHALLENGE_LEN].copy_from_slice(&challenge[..]);
        scratch.tx.push(Tx {
            slot: d.slot,
            len: 1 + CHALLENGE_LEN,
            addr: d.from,
        });
    }
}

pub struct SlpServer {
    socket: UdpSocket,
    state: Mutex<State>,
    counters: Counters,
    auth: Option<Arc<dyn AuthProvider>>,
    auth_slots: Arc<Semaphore>,
    auth_timeout: Duration,
    stats_line: bool,
    legacy_unauth_broadcast: bool,
    monitor: Arc<MonitorState>,
}

impl SlpServer {
    pub async fn bind(
        port: u16,
        auth: Option<Arc<dyn AuthProvider>>,
        monitor: Arc<MonitorState>,
    ) -> io::Result<Arc<Self>> {
        Self::bind_with(
            ServerConfig {
                port,
                ..ServerConfig::default()
            },
            auth,
            monitor,
        )
        .await
    }

    pub async fn bind_with(
        config: ServerConfig,
        auth: Option<Arc<dyn AuthProvider>>,
        monitor: Arc<MonitorState>,
    ) -> io::Result<Arc<Self>> {
        let socket = bind_udp(config.port)?;
        let limits = PeerLimits {
            max_peers: config.max_peers,
            max_pending: config.max_pending,
        };
        Ok(Arc::new(Self {
            socket,
            state: Mutex::new(State {
                peers: PeerManager::with_config(config.peer_timeout, limits, auth.is_some()),
                ip_cache: IpCache::with_config(config.peer_timeout, config.max_ip_cache),
                online: 0,
            }),
            counters: Counters::default(),
            auth,
            auth_slots: Arc::new(Semaphore::new(config.max_auth_in_flight)),
            auth_timeout: config.auth_timeout,
            stats_line: config.stats_line,
            legacy_unauth_broadcast: config.legacy_unauthenticated_broadcast,
            monitor,
        }))
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.socket.local_addr()
    }

    /// Live peer count (same as Node `getClientSize()`).
    ///
    /// `async` is kept for API compatibility; it does not wait.
    pub async fn client_count(&self) -> usize {
        lock(&self.state).peers.len()
    }

    /// Drop every idle peer / IP cache entry now (the background sweep does this incrementally).
    ///
    /// `async` is kept for API compatibility; it does not wait.
    pub async fn clear_expire(&self) {
        let now = Instant::now();
        let mut state = lock(&self.state);
        state.peers.clear_expire(now);
        state.ip_cache.clear_expire(now);
        state.publish_online(&self.monitor);
    }

    pub async fn run(self: Arc<Self>) {
        let stats = Arc::clone(&self);
        tokio::spawn(async move {
            stats.stats_loop().await;
        });

        let mut rx = RxBatch::new();
        let mut scratch = Scratch {
            tx: Vec::with_capacity(256),
            jobs: Vec::new(),
            failed: Vec::new(),
        };

        loop {
            if let Err(e) = self.socket.readable().await {
                tracing::error!("udp readiness error: {e}");
                time::sleep(Duration::from_millis(10)).await;
                continue;
            }
            // Bounded continuous receive: drain what is queued without going back to the
            // reactor, but give other tasks a turn after MAX_ROUNDS batches.
            let mut rounds = 0;
            while rounds < MAX_ROUNDS {
                rounds += 1;
                match rx.try_recv(&self.socket) {
                    Ok(n) => self.process(&mut rx, n, &mut scratch),
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                    Err(e)
                        if matches!(
                            e.kind(),
                            io::ErrorKind::Interrupted | io::ErrorKind::ConnectionReset
                        ) =>
                    {
                        // e.g. Windows reports an earlier ICMP "port unreachable" this way
                    }
                    Err(e) => {
                        tracing::error!("udp recv error: {e}");
                        break;
                    }
                }
            }
            if rounds == MAX_ROUNDS {
                tokio::task::yield_now().await;
            }
        }
    }

    /// Process one received batch: route under the lock, then send without it.
    fn process(self: &Arc<Self>, rx: &mut RxBatch, n: usize, scratch: &mut Scratch) {
        let cx = Cx {
            auth_slots: &self.auth_slots,
            legacy_unauth_broadcast: self.legacy_unauth_broadcast,
            now: Instant::now(), // one clock read for the whole batch
        };

        let mut received = 0u64;
        {
            let mut state = lock(&self.state);
            for i in 0..n {
                let (buf, n, from) = rx.packet_mut(i);
                if n == 0 {
                    continue; // empty (or unparsable-source) datagram
                }
                received += n as u64;
                state.handle(
                    &cx,
                    &mut Dgram {
                        slot: i,
                        buf,
                        n,
                        from,
                    },
                    scratch,
                );
            }
            state.publish_online(&self.monitor);
        }
        self.counters
            .download
            .fetch_add(received, Ordering::Relaxed);

        // Network I/O: no lock held.
        let stats = rx.flush(&self.socket, &scratch.tx, &mut scratch.failed);
        scratch.tx.clear();
        self.counters
            .upload
            .fetch_add(stats.bytes, Ordering::Relaxed);
        if stats.dropped > 0 {
            self.counters
                .dropped
                .fetch_add(stats.dropped, Ordering::Relaxed);
        }
        self.forget_failed(&mut scratch.failed);

        for job in scratch.jobs.drain(..) {
            let server = Arc::clone(self);
            tokio::spawn(async move { server.run_auth(job).await });
        }
    }

    /// A send that failed hard means the destination is gone: forget it (reference behaviour).
    fn forget_failed(&self, failed: &mut Vec<SocketAddr>) {
        if failed.is_empty() {
            return;
        }
        let mut state = lock(&self.state);
        for addr in failed.drain(..) {
            tracing::debug!("send error to {addr}; dropping peer");
            state.peers.remove(addr);
        }
        state.publish_online(&self.monitor);
    }

    /// Verify one `AUTH_ME` response off the receive path and apply the verdict.
    async fn run_auth(self: Arc<Self>, job: AuthJob) {
        let Some(provider) = self.auth.as_ref() else {
            return;
        };
        let _guard = InFlightGuard {
            server: Arc::clone(&self),
            addr: job.addr,
            session: job.session,
        };

        let result = time::timeout(
            self.auth_timeout,
            provider.verify(&job.username, &job.challenge, &job.response),
        )
        .await;

        let failure = match result {
            Ok(Ok(true)) => {
                let mut state = lock(&self.state);
                // Rejected silently if the peer is a different incarnation by now.
                state
                    .peers
                    .mark_authenticated(job.addr, job.session, &job.username);
                return;
            }
            Ok(Ok(false)) => "Error when login: Wrong password".to_string(),
            Ok(Err(e)) => format!("Error when login: {e}"),
            Err(_) => "Error when login: Timeout".to_string(),
        };

        // The peer may have expired or reconnected while we waited: that is a different
        // session now, and an error meant for the old one must not reach it.
        let current = lock(&self.state)
            .peers
            .get(job.addr)
            .is_some_and(|peer| peer.session == job.session);
        if current {
            eprintln!("{failure} user: {:?}", job.username);
            self.send_info(job.addr, &failure);
        }
    }

    /// Server-generated `INFO` packet (separate from the forwarding path).
    fn send_info(&self, addr: SocketAddr, info: &str) {
        let mut pkt = Vec::with_capacity(1 + info.len());
        pkt.push(ForwarderType::Info.as_u8());
        pkt.extend_from_slice(info.as_bytes());
        match udp::send_direct(&self.socket, &pkt, addr) {
            Ok(n) => {
                self.counters.upload.fetch_add(n as u64, Ordering::Relaxed);
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
            Err(e) => {
                tracing::debug!("send error to {addr}: {e}");
                let mut state = lock(&self.state);
                state.peers.remove(addr);
                state.publish_online(&self.monitor);
            }
        }
    }

    /// Once per second: expire idle entries (in bounded steps) and report traffic.
    async fn stats_loop(self: Arc<Self>) {
        let mut interval = time::interval(Duration::from_secs(1));
        interval.set_missed_tick_behavior(MissedTickBehavior::Skip);
        loop {
            interval.tick().await;
            let clients = self.sweep().await;

            let up = self.counters.upload.swap(0, Ordering::Relaxed);
            let down = self.counters.download.swap(0, Ordering::Relaxed);
            let dropped = self.counters.dropped.swap(0, Ordering::Relaxed);
            if dropped > 0 {
                tracing::warn!("send queue full: dropped {dropped} datagrams in the last second");
            }

            if self.stats_line {
                let line = format!(
                    "  Client count: {clients} upload: {:.1}KB/s download: {:.1}KB/s",
                    up as f64 / 1000.0,
                    down as f64 / 1000.0
                );
                // One write: the line followed by backspaces that rewind the cursor over it.
                eprint!("{line}{}", "\u{8}".repeat(line.chars().count()));
            }
        }
    }

    /// Remove expired entries a few hundred at a time, releasing the lock (and yielding)
    /// between steps so cleanup can never stall packet forwarding for long.
    async fn sweep(&self) -> usize {
        let target = {
            let state = lock(&self.state);
            state.peers.len().max(state.ip_cache.len())
        };
        let mut done = 0;
        while done < target {
            {
                let now = Instant::now();
                let mut state = lock(&self.state);
                state.peers.sweep(now, SWEEP_CHUNK);
                state.ip_cache.sweep(now, SWEEP_CHUNK);
                state.publish_online(&self.monitor);
            }
            done += SWEEP_CHUNK;
            if done < target {
                tokio::task::yield_now().await;
            }
        }
        lock(&self.state).peers.len()
    }
}

fn bind_udp(port: u16) -> io::Result<UdpSocket> {
    // lan-play clients almost always speak IPv4. Prefer a plain IPv4 bind so
    // replies are accepted by connected IPv4 UDP sockets (macOS dual-stack
    // IPv6 sockets often break that path).
    if let Ok(sock) = bind_v4(port) {
        return Ok(sock);
    }
    // Fall back to dual-stack IPv6 when IPv4 is unavailable.
    try_bind_v6_dual(port)
}

fn bind_v4(port: u16) -> io::Result<UdpSocket> {
    let std_sock = std::net::UdpSocket::bind(("0.0.0.0", port))?;
    std_sock.set_nonblocking(true)?;
    UdpSocket::from_std(std_sock)
}

fn try_bind_v6_dual(port: u16) -> io::Result<UdpSocket> {
    let socket = Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP))?;
    socket.set_reuse_address(true)?;
    socket.set_only_v6(false)?;
    let addr = SocketAddr::from(([0u8; 16], port));
    socket.bind(&addr.into())?;
    socket.set_nonblocking(true)?;
    let std_sock: std::net::UdpSocket = socket.into();
    UdpSocket::from_std(std_sock)
}
