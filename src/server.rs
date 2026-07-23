//! UDP switch-lan-play relay server (protocol-compatible).

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use socket2::{Domain, Protocol, Socket, Type};
use tokio::net::UdpSocket;
use tokio::sync::Mutex;
use tokio::time;

use crate::auth::AuthProvider;
use crate::monitor::MonitorState;
use crate::peer::{read_ipv4_be, IpCache, PeerManager, User};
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
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            port: 11451,
            peer_timeout: Duration::from_millis(PEER_TIMEOUT_MS),
        }
    }
}

pub struct SlpServer {
    socket: Arc<UdpSocket>,
    peers: Mutex<PeerManager>,
    ip_cache: Mutex<IpCache>,
    traffic: Mutex<Traffic>,
    auth: Option<Arc<dyn AuthProvider>>,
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
            monitor,
        }))
    }

    pub fn local_addr(&self) -> std::io::Result<SocketAddr> {
        self.socket.local_addr()
    }

    /// Live peer count (same as Node `getClientSize()`).
    pub async fn client_count(&self) -> usize {
        self.peers.lock().await.len()
    }

    /// Drop idle peers / IP cache entries (same work as the 1s stats tick).
    pub async fn clear_expire(&self) {
        let mut peers = self.peers.lock().await;
        peers.clear_expire();
        let n = peers.len();
        drop(peers);
        self.monitor.set_online(n);
        self.ip_cache.lock().await.clear_expire();
    }

    async fn sync_online(&self) {
        let n = self.peers.lock().await.len();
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
                let mut peers = self.peers.lock().await;
                peers.clear_expire();
                let clients = peers.len();
                self.monitor.set_online(clients);

                let mut ip_cache = self.ip_cache.lock().await;
                ip_cache.clear_expire();

                let mut traffic = self.traffic.lock().await;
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

    async fn on_message(&self, msg: &[u8], addr: SocketAddr) {
        {
            let mut traffic = self.traffic.lock().await;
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
                let mut peers = self.peers.lock().await;
                let peer = peers.get_or_insert(addr);
                !peer.is_authenticated()
            };
            self.sync_online().await;
            if needs_auth {
                self.on_need_auth(addr, head.ty, payload).await;
                return;
            }
        } else {
            let mut peers = self.peers.lock().await;
            peers.get_or_insert(addr);
            drop(peers);
            self.sync_online().await;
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

    async fn on_need_auth(&self, addr: SocketAddr, ty: ForwarderType, payload: &[u8]) {
        let Some(provider) = self.auth.as_ref() else {
            return;
        };

        if ty == ForwarderType::AuthMe {
            let challenge = {
                let mut peers = self.peers.lock().await;
                peers.get_or_insert(addr).challenge.clone()
            };

            let Some(challenge) = challenge else {
                return;
            };
            if payload.len() <= AUTH_RESPONSE_HASH_LEN {
                return;
            }

            let response = &payload[..AUTH_RESPONSE_HASH_LEN];
            let username = match std::str::from_utf8(&payload[AUTH_RESPONSE_HASH_LEN..]) {
                Ok(s) => s,
                Err(_) => return,
            };
            let challenge_bytes = &challenge[1..];

            let result = tokio::time::timeout(
                Duration::from_secs(5),
                provider.verify(username, challenge_bytes, response),
            )
            .await;

            match result {
                Ok(Ok(true)) => {
                    let mut peers = self.peers.lock().await;
                    if let Some(peer) = peers.get_mut(addr) {
                        peer.user = Some(User {
                            username: username.to_string(),
                        });
                    }
                }
                Ok(Ok(false)) => {
                    let err = "Error when login: Wrong password";
                    eprintln!("{err} user: {username}");
                    self.send_info(addr, err).await;
                }
                Ok(Err(e)) => {
                    let err = format!("Error when login: {e}");
                    eprintln!("{err} user: {username}");
                    self.send_info(addr, &err).await;
                }
                Err(_) => {
                    let err = "Error when login: Timeout";
                    eprintln!("{err} user: {username}");
                    self.send_info(addr, err).await;
                }
            }
            return;
        }

        let challenge = {
            let mut peers = self.peers.lock().await;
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
            let mut cache = self.ip_cache.lock().await;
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
            let mut cache = self.ip_cache.lock().await;
            cache.set(src, addr);
        }

        self.forward(addr, ForwarderType::Ipv4Frag, payload, dst)
            .await;
    }

    async fn forward(&self, from: SocketAddr, ty: ForwarderType, payload: &[u8], dst_ip: u32) {
        let target = {
            let cache = self.ip_cache.lock().await;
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
            let mut traffic = self.traffic.lock().await;
            traffic.upload += msg.len() as u64;
        }
        if let Err(e) = self.socket.send_to(msg, addr).await {
            tracing::debug!("send error to {addr}: {e}");
            let mut peers = self.peers.lock().await;
            peers.remove(addr);
            let n = peers.len();
            drop(peers);
            self.monitor.set_online(n);
        }
    }

    async fn send_broadcast(&self, except: SocketAddr, ty: ForwarderType, payload: &[u8]) {
        let targets: Vec<SocketAddr> = {
            let peers = self.peers.lock().await;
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
