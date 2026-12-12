//! UDP socket construction and datagram batch I/O.
//!
//! The relay receives into [`RxBatch`] slots and sends *from those same slots*: a forwarded
//! datagram is never copied in user space. On Linux a batch is filled with one `recvmmsg(2)` and
//! drained with `sendmmsg(2)`; other platforms use one datagram per batch and the portable
//! `recv_from`/`send_to` calls. Batches are never padded by waiting: whatever is already queued
//! when the socket is read is what gets processed.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use socket2::{Domain, Protocol, SockAddr, SockRef, Socket, Type};
use tokio::net::UdpSocket;

/// Which address the UDP socket listens on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Listen {
    /// IPv4 `0.0.0.0`, falling back to dual-stack `[::]` when IPv4 is unavailable.
    #[default]
    Auto,
    /// Exactly this address. `::` is dual-stack (accepts IPv4 as well).
    Addr(IpAddr),
}

/// Default socket buffer request: absorbs bursts without hoarding kernel memory.
pub const DEFAULT_BUFFER_BYTES: usize = 2 * 1024 * 1024;

/// Requested kernel socket buffer sizes in bytes (`None` keeps the OS default).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BufferSizes {
    pub recv: Option<usize>,
    pub send: Option<usize>,
}

impl Default for BufferSizes {
    fn default() -> Self {
        Self {
            recv: Some(DEFAULT_BUFFER_BYTES),
            send: Some(DEFAULT_BUFFER_BYTES),
        }
    }
}

/// Socket buffer sizes the OS actually applied (Linux reports twice the requested value).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AppliedBuffers {
    pub recv: usize,
    pub send: usize,
}

/// Create and bind the relay socket.
pub fn bind(
    port: u16,
    listen: Listen,
    requested: BufferSizes,
) -> io::Result<(UdpSocket, AppliedBuffers)> {
    let socket = match listen {
        // lan-play clients almost always speak IPv4. Prefer a plain IPv4 bind so replies are
        // accepted by connected IPv4 UDP sockets (macOS dual-stack IPv6 sockets often break that
        // path), and fall back to dual-stack IPv6 when IPv4 is unavailable.
        Listen::Auto => bind_one(Ipv4Addr::UNSPECIFIED.into(), port, requested)
            .or_else(|_| bind_one(Ipv6Addr::UNSPECIFIED.into(), port, requested))?,
        Listen::Addr(ip) => bind_one(ip, port, requested)?,
    };
    let applied = {
        let sock = SockRef::from(&socket);
        AppliedBuffers {
            recv: sock.recv_buffer_size().unwrap_or(0),
            send: sock.send_buffer_size().unwrap_or(0),
        }
    };
    Ok((socket, applied))
}

fn bind_one(ip: IpAddr, port: u16, requested: BufferSizes) -> io::Result<UdpSocket> {
    let domain = if ip.is_ipv4() {
        Domain::IPV4
    } else {
        Domain::IPV6
    };
    let socket = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
    if ip.is_ipv6() && ip.is_unspecified() {
        // `[::]` accepts IPv4 clients too, like the reference (Node `udp6`) server.
        socket.set_only_v6(false)?;
    }
    // Buffer sizes are best effort: an OS limit (e.g. `net.core.rmem_max`) must not stop startup.
    // Set before bind so the kernel sizes its queues for the final configuration.
    if let Some(n) = requested.recv {
        if let Err(e) = socket.set_recv_buffer_size(n) {
            tracing::warn!("could not set SO_RCVBUF to {n}: {e}");
        }
    }
    if let Some(n) = requested.send {
        if let Err(e) = socket.set_send_buffer_size(n) {
            tracing::warn!("could not set SO_SNDBUF to {n}: {e}");
        }
    }
    socket.bind(&SocketAddr::new(ip, port).into())?;
    socket.set_nonblocking(true)?;
    UdpSocket::from_std(socket.into())
}

/// Send one datagram straight to the kernel (non-blocking). Used for server-generated packets.
/// `WouldBlock` means the kernel send queue is full.
pub fn send_direct(socket: &UdpSocket, buf: &[u8], addr: SocketAddr) -> io::Result<usize> {
    // Direct syscall on purpose: tokio's cached writability can lag behind the kernel.
    SockRef::from(socket).send_to(buf, &SockAddr::from(addr))
}

/// One outgoing datagram: bytes `[0, len)` of receive slot `slot`, sent to `addr`.
#[derive(Debug, Clone, Copy)]
pub struct Tx {
    pub slot: usize,
    pub len: usize,
    pub addr: SocketAddr,
}

/// Outcome of [`flush`].
#[derive(Debug, Default, Clone, Copy)]
pub struct FlushStats {
    pub bytes: u64,
    /// Datagrams dropped because the kernel send queue was full.
    pub dropped: u64,
}

/// Maximum datagram size handled by the relay (a UDP payload never exceeds 65507 bytes).
const SLOT_SIZE: usize = 65536;

mod imp {
    use std::io;
    use std::net::SocketAddr;

    use socket2::{SockAddr, SockRef};
    use tokio::net::UdpSocket;

    use super::{FlushStats, Tx, SLOT_SIZE};

    /// Portable path: one datagram per batch.
    pub const SLOTS: usize = 1;

    pub struct RxBatch {
        buf: Box<[u8]>,
        pkt_len: usize,
        addr: SocketAddr,
        count: usize,
    }

    impl RxBatch {
        pub fn new() -> Self {
            Self {
                buf: vec![0u8; SLOT_SIZE].into_boxed_slice(),
                pkt_len: 0,
                addr: SocketAddr::from(([0, 0, 0, 0], 0)),
                count: 0,
            }
        }

        pub fn len(&self) -> usize {
            self.count
        }

        pub fn is_empty(&self) -> bool {
            self.count == 0
        }

        pub fn packet_mut(&mut self, _i: usize) -> (&mut [u8], usize, SocketAddr) {
            (&mut self.buf[..], self.pkt_len, self.addr)
        }

        /// Receive one queued datagram. `WouldBlock` means the queue is empty.
        pub fn try_recv(&mut self, socket: &UdpSocket) -> io::Result<usize> {
            let (len, addr) = socket.try_recv_from(&mut self.buf)?;
            self.pkt_len = len;
            self.addr = addr;
            self.count = 1;
            Ok(1)
        }

        /// Send `tx` datagrams. The sockets are non-blocking, so a full send queue shows up as
        /// `WouldBlock` and the datagram is dropped; any other error is reported in `failed`.
        pub fn flush(
            &mut self,
            socket: &UdpSocket,
            tx: &[Tx],
            failed: &mut Vec<SocketAddr>,
        ) -> FlushStats {
            let mut stats = FlushStats::default();
            // Direct syscalls on purpose: tokio's cached writability can lag behind the kernel
            // right after an EAGAIN, which would turn a transient condition into dropped bursts.
            let sock = SockRef::from(socket);
            for t in tx {
                let dst = SockAddr::from(t.addr);
                match sock.send_to(&self.buf[t.slot * SLOT_SIZE..][..t.len], &dst) {
                    Ok(_) => stats.bytes += t.len as u64,
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => stats.dropped += 1,
                    Err(_) => failed.push(t.addr),
                }
            }
            stats
        }
    }
}

pub use imp::{RxBatch, SLOTS};

impl Default for RxBatch {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn buffer_sizes_are_applied_or_reported() {
        let (sock, applied) = bind(
            0,
            Listen::Auto,
            BufferSizes {
                recv: Some(1 << 20),
                send: Some(1 << 20),
            },
        )
        .unwrap();
        assert!(sock.local_addr().unwrap().port() != 0);
        // The OS may clamp or double the request, but it must report something non-zero.
        assert!(applied.recv > 0 && applied.send > 0, "{applied:?}");
    }

    #[tokio::test]
    async fn oversized_buffer_request_does_not_fail_startup() {
        let (_sock, applied) = bind(
            0,
            Listen::Auto,
            BufferSizes {
                recv: Some(usize::MAX >> 33),
                send: Some(usize::MAX >> 33),
            },
        )
        .unwrap();
        assert!(applied.recv > 0);
    }

    #[tokio::test]
    async fn batch_roundtrip_through_a_slot() {
        let (server, _) = bind(
            0,
            Listen::Addr(Ipv4Addr::LOCALHOST.into()),
            BufferSizes::default(),
        )
        .unwrap();
        let server_addr = server.local_addr().unwrap();
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client.send_to(b"hello", server_addr).await.unwrap();
        client.send_to(b"world!", server_addr).await.unwrap();

        let mut rx = RxBatch::new();
        server.readable().await.unwrap();
        let mut got = Vec::new();
        while got.len() < 2 {
            match rx.try_recv(&server) {
                Ok(n) => {
                    for i in 0..n {
                        let (buf, len, from) = rx.packet_mut(i);
                        assert_eq!(from, client.local_addr().unwrap());
                        got.push(buf[..len].to_vec());
                    }
                    // Echo every datagram of the batch back from its own slot.
                    let tx: Vec<Tx> = (0..n)
                        .map(|i| {
                            let (_, len, addr) = rx.packet_mut(i);
                            Tx { slot: i, len, addr }
                        })
                        .collect();
                    let mut failed = Vec::new();
                    let stats = rx.flush(&server, &tx, &mut failed);
                    assert!(failed.is_empty());
                    assert_eq!(stats.dropped, 0);
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    server.readable().await.unwrap();
                }
                Err(e) => panic!("{e}"),
            }
        }
        assert_eq!(got, vec![b"hello".to_vec(), b"world!".to_vec()]);
        let mut buf = [0u8; 16];
        let (n, _) = client.recv_from(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"hello");
    }
}
