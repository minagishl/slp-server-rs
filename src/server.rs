//! UDP switch-lan-play relay server (protocol-compatible).

use std::net::SocketAddr;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use socket2::{Domain, Protocol, Socket, Type};
use tokio::net::UdpSocket;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::time;

use crate::auth::AuthProvider;
use crate::monitor::MonitorState;
use crate::peer::{read_ipv4_be, IpCache, PeerManager};
use crate::protocol::{
    ForwarderType, PacketHead, AUTH_RESPONSE_HASH_LEN, CHALLENGE_LEN, FRAG_HEADER_MIN,
    FRAG_OFF_DST, FRAG_OFF_SRC, IPV4_HEADER_MIN, IPV4_OFF_DST, IPV4_OFF_SRC, PEER_TIMEOUT_MS,
};

struct Traffic {
    upload: u64,
    download: u64,
}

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
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            port: 11451,
            peer_timeout: Duration::from_millis(PEER_TIMEOUT_MS),
            max_auth_in_flight: DEFAULT_MAX_AUTH_IN_FLIGHT,
            auth_timeout: Duration::from_secs(AUTH_TIMEOUT_SECS),
        }
    }
}

/// Default for [`ServerConfig::max_auth_in_flight`].
pub const DEFAULT_MAX_AUTH_IN_FLIGHT: usize = 64;
/// Reference server timeout for a single verification.
const AUTH_TIMEOUT_SECS: u64 = 5;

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
        let mut peers = lock(&self.server.peers);
        if let Some(peer) = peers.get_mut(self.addr) {
            if peer.session == self.session {
                peer.auth_in_flight = false;
            }
        }
    }
}

pub struct SlpServer {
    socket: Arc<UdpSocket>,
    peers: Mutex<PeerManager>,
    ip_cache: Mutex<IpCache>,
    traffic: Mutex<Traffic>,
    auth: Option<Arc<dyn AuthProvider>>,
    auth_slots: Arc<Semaphore>,
    auth_timeout: Duration,
    monitor: Arc<MonitorState>,
}

impl SlpServer {
    pub async fn bind(
        port: u16,
        auth: Option<Arc<dyn AuthProvider>>,
        monitor: Arc<MonitorState>,
    ) -> std::io::Result<Arc<Self>> {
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
    ) -> std::io::Result<Arc<Self>> {
        let socket = bind_udp(config.port)?;
        Ok(Arc::new(Self {
            socket: Arc::new(socket),
            peers: Mutex::new(PeerManager::with_timeout(config.peer_timeout)),
            ip_cache: Mutex::new(IpCache::with_timeout(config.peer_timeout)),
            traffic: Mutex::new(Traffic {
                upload: 0,
                download: 0,
            }),
            auth,
            auth_slots: Arc::new(Semaphore::new(config.max_auth_in_flight)),
            auth_timeout: config.auth_timeout,
            monitor,
        }))
    }

    pub fn local_addr(&self) -> std::io::Result<SocketAddr> {
        self.socket.local_addr()
    }

    /// Live peer count (same as Node `getClientSize()`).
    pub async fn client_count(&self) -> usize {
        lock(&self.peers).len()
    }

    /// Drop idle peers / IP cache entries (same work as the 1s stats tick).
    pub async fn clear_expire(&self) {
        let mut peers = lock(&self.peers);
        peers.clear_expire();
        let n = peers.len();
        drop(peers);
        self.monitor.set_online(n);
        lock(&self.ip_cache).clear_expire();
    }

    fn sync_online(&self) {
        let n = lock(&self.peers).len();
        self.monitor.set_online(n);
    }

    pub async fn run(self: Arc<Self>) {
        let stats = Arc::clone(&self);
        tokio::spawn(async move {
            stats.stats_loop().await;
        });

        let mut buf = vec![0u8; 65535];
        loop {
            match self.socket.recv_from(&mut buf).await {
                Ok((n, addr)) => {
                    if n == 0 {
                        continue;
                    }
                    self.on_message(&buf[..n], addr).await;
                }
                Err(e) => {
                    tracing::error!("udp recv error: {e}");
                }
            }
        }
    }

    async fn stats_loop(self: Arc<Self>) {
        let mut interval = time::interval(Duration::from_secs(1));
        loop {
            interval.tick().await;
            let (clients, up, down) = {
                let mut peers = lock(&self.peers);
                peers.clear_expire();
                let clients = peers.len();
                self.monitor.set_online(clients);

                let mut ip_cache = lock(&self.ip_cache);
                ip_cache.clear_expire();

                let mut traffic = lock(&self.traffic);
                let up = traffic.upload;
                let down = traffic.download;
                traffic.upload = 0;
                traffic.download = 0;
                (clients, up, down)
            };

            let line = format!(
                "  Client count: {clients} upload: {:.1}KB/s download: {:.1}KB/s",
                up as f64 / 1000.0,
                down as f64 / 1000.0
            );
            eprint!("{line}");
            eprint!("{}", "\u{8}".repeat(line.chars().count()));
        }
    }

    async fn on_message(self: &Arc<Self>, msg: &[u8], addr: SocketAddr) {
        {
            let mut traffic = lock(&self.traffic);
            traffic.download += msg.len() as u64;
        }

        let Some(head) = PacketHead::parse(msg[0]) else {
            return;
        };

        // Unencrypted Ping is answered before auth (latency probes).
        if head.ty == ForwarderType::Ping && !head.is_encrypted {
            self.on_ping(addr, msg).await;
            return;
        }

        let payload = &msg[1..];

        if self.auth.is_some() {
            let needs_auth = {
                let mut peers = lock(&self.peers);
                let peer = peers.get_or_insert(addr);
                !peer.is_authenticated()
            };
            self.sync_online();
            if needs_auth {
                self.on_need_auth(addr, head.ty, payload).await;
                return;
            }
        } else {
            lock(&self.peers).get_or_insert(addr);
            self.sync_online();
        }

        self.on_packet(addr, head.ty, payload).await;
    }

    async fn on_packet(&self, addr: SocketAddr, ty: ForwarderType, payload: &[u8]) {
        match ty {
            ForwarderType::Keepalive => {}
            ForwarderType::Ipv4 => self.on_ipv4(addr, payload).await,
            ForwarderType::Ping => tracing::error!("never reach here"),
            ForwarderType::Ipv4Frag => self.on_ipv4_frag(addr, payload).await,
            ForwarderType::AuthMe | ForwarderType::Info => {}
        }
    }

    async fn on_need_auth(self: &Arc<Self>, addr: SocketAddr, ty: ForwarderType, payload: &[u8]) {
        if self.auth.is_none() {
            return;
        }

        if ty == ForwarderType::AuthMe {
            self.start_auth(addr, payload);
            return;
        }

        let challenge = {
            let mut peers = lock(&self.peers);
            let peer = peers.get_or_insert(addr);
            if peer.challenge.is_none() {
                let mut buf = vec![0u8; CHALLENGE_LEN];
                buf[0] = 0xFF;
                getrandom_fill(&mut buf[1..]);
                buf[0] = 0;
                peer.challenge = Some(buf);
            } else if peer.challenge.as_ref().map(|c| c[0]) == Some(0xFF) {
                return;
            }
            peer.challenge.clone().unwrap()
        };

        self.send_to(addr, ForwarderType::AuthMe, &challenge).await;
    }

    /// Validate an `AUTH_ME` packet and hand the verification to its own task, so a slow
    /// provider (HTTP, disk) never stalls the receive loop. Nothing here awaits.
    fn start_auth(self: &Arc<Self>, addr: SocketAddr, payload: &[u8]) {
        if payload.len() <= AUTH_RESPONSE_HASH_LEN {
            return;
        }
        let Ok(username) = std::str::from_utf8(&payload[AUTH_RESPONSE_HASH_LEN..]) else {
            return;
        };

        let job = {
            let mut peers = lock(&self.peers);
            let peer = peers.get_or_insert(addr);
            // A response is only meaningful for a challenge we issued, and only one verification
            // per peer may run at a time.
            let Some(challenge) = peer.challenge.as_ref() else {
                return;
            };
            if peer.auth_in_flight {
                return;
            }
            let Ok(permit) = Arc::clone(&self.auth_slots).try_acquire_owned() else {
                tracing::debug!("auth slots exhausted; dropping AUTH_ME from {addr}");
                return;
            };
            peer.auth_in_flight = true;

            let mut job = AuthJob {
                addr,
                session: peer.session,
                username: username.to_owned(),
                response: [0; AUTH_RESPONSE_HASH_LEN],
                challenge: [0; CHALLENGE_LEN - 1],
                _permit: permit,
            };
            job.response
                .copy_from_slice(&payload[..AUTH_RESPONSE_HASH_LEN]);
            job.challenge.copy_from_slice(&challenge[1..]);
            job
        };

        let server = Arc::clone(self);
        tokio::spawn(async move { server.run_auth(job).await });
    }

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
                lock(&self.peers).mark_authenticated(job.addr, job.session, &job.username);
                return;
            }
            Ok(Ok(false)) => "Error when login: Wrong password".to_string(),
            Ok(Err(e)) => format!("Error when login: {e}"),
            Err(_) => "Error when login: Timeout".to_string(),
        };

        // The peer may have expired or reconnected while we waited: that is a different
        // session now, and an error meant for the old one must not reach it.
        let current = lock(&self.peers)
            .get(job.addr)
            .is_some_and(|peer| peer.session == job.session);
        if current {
            eprintln!("{failure} user: {:?}", job.username);
            self.send_info(job.addr, &failure).await;
        }
    }

    async fn on_ipv4(&self, addr: SocketAddr, payload: &[u8]) {
        if payload.len() <= IPV4_HEADER_MIN {
            return;
        }
        let Some(src) = read_ipv4_be(payload, IPV4_OFF_SRC) else {
            return;
        };
        let Some(dst) = read_ipv4_be(payload, IPV4_OFF_DST) else {
            return;
        };

        {
            let mut cache = lock(&self.ip_cache);
            cache.set(src, addr);
        }

        self.forward(addr, ForwarderType::Ipv4, payload, dst).await;
    }

    async fn on_ipv4_frag(&self, addr: SocketAddr, payload: &[u8]) {
        if payload.len() <= FRAG_HEADER_MIN {
            return;
        }
        let Some(src) = read_ipv4_be(payload, FRAG_OFF_SRC) else {
            return;
        };
        let Some(dst) = read_ipv4_be(payload, FRAG_OFF_DST) else {
            return;
        };

        {
            let mut cache = lock(&self.ip_cache);
            cache.set(src, addr);
        }

        self.forward(addr, ForwarderType::Ipv4Frag, payload, dst)
            .await;
    }

    async fn forward(&self, from: SocketAddr, ty: ForwarderType, payload: &[u8], dst_ip: u32) {
        let target = {
            let cache = lock(&self.ip_cache);
            cache.get(dst_ip)
        };

        if let Some(target) = target {
            self.send_to(target, ty, payload).await;
        } else {
            self.send_broadcast(from, ty, payload).await;
        }
    }

    async fn on_ping(&self, addr: SocketAddr, msg: &[u8]) {
        let reply_len = msg.len().min(4);
        self.send_raw(addr, &msg[..reply_len]).await;
    }

    async fn send_info(&self, addr: SocketAddr, info: &str) {
        self.send_to(addr, ForwarderType::Info, info.as_bytes())
            .await;
    }

    async fn send_to(&self, addr: SocketAddr, ty: ForwarderType, payload: &[u8]) {
        let mut msg = Vec::with_capacity(1 + payload.len());
        msg.push(ty.as_u8());
        msg.extend_from_slice(payload);
        self.send_raw(addr, &msg).await;
    }

    async fn send_raw(&self, addr: SocketAddr, msg: &[u8]) {
        {
            let mut traffic = lock(&self.traffic);
            traffic.upload += msg.len() as u64;
        }
        if let Err(e) = self.socket.send_to(msg, addr).await {
            tracing::debug!("send error to {addr}: {e}");
            let mut peers = lock(&self.peers);
            peers.remove(addr);
            let n = peers.len();
            drop(peers);
            self.monitor.set_online(n);
        }
    }

    async fn send_broadcast(&self, except: SocketAddr, ty: ForwarderType, payload: &[u8]) {
        let targets: Vec<SocketAddr> = {
            let peers = lock(&self.peers);
            peers.all_except(except).map(|p| p.addr).collect()
        };
        for addr in targets {
            self.send_to(addr, ty, payload).await;
        }
    }
}

fn bind_udp(port: u16) -> std::io::Result<UdpSocket> {
    // lan-play clients almost always speak IPv4. Prefer a plain IPv4 bind so
    // replies are accepted by connected IPv4 UDP sockets (macOS dual-stack
    // IPv6 sockets often break that path).
    if let Ok(sock) = bind_v4(port) {
        return Ok(sock);
    }
    // Fall back to dual-stack IPv6 when IPv4 is unavailable.
    try_bind_v6_dual(port)
}

fn bind_v4(port: u16) -> std::io::Result<UdpSocket> {
    let std_sock = std::net::UdpSocket::bind(("0.0.0.0", port))?;
    std_sock.set_nonblocking(true)?;
    UdpSocket::from_std(std_sock)
}

fn try_bind_v6_dual(port: u16) -> std::io::Result<UdpSocket> {
    let socket = Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP))?;
    socket.set_reuse_address(true)?;
    socket.set_only_v6(false)?;
    let addr = SocketAddr::from(([0u8; 16], port));
    socket.bind(&addr.into())?;
    socket.set_nonblocking(true)?;
    let std_sock: std::net::UdpSocket = socket.into();
    UdpSocket::from_std(std_sock)
}

fn getrandom_fill(buf: &mut [u8]) {
    if getrandom::getrandom(buf).is_err() {
        tracing::error!("getrandom failed while building auth challenge");
    }
}
