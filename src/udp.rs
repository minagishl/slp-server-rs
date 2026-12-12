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

/// Default socket buffer request. Benchmarks (bench/README.md) show no loss difference between the
/// OS default and 1-4 MiB with realistic traffic, while under overload the queueing delay grows
/// with the buffer (macOS, saturated: ~27 ms OS default, ~37 ms 1 MiB, ~81 ms 2 MiB, ~150 ms
/// 4 MiB). 1 MiB keeps burst headroom (Linux defaults to ~208 KiB) at the smallest delay cost.
pub const DEFAULT_BUFFER_BYTES: usize = 1024 * 1024;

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

fn clamp_buffer(n: usize) -> usize {
    n.min(i32::MAX as usize)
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
    // socket2 casts the size to a C `int`: an oversized request would wrap to 0 (or negative) and
    // on Windows really shrink the buffer to nothing. Clamp it; the OS then caps it further.
    if let Some(n) = requested.recv.map(clamp_buffer) {
        if let Err(e) = socket.set_recv_buffer_size(n) {
            tracing::warn!("could not set SO_RCVBUF to {n}: {e}");
        }
    }
    if let Some(n) = requested.send.map(clamp_buffer) {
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

#[cfg(target_os = "linux")]
mod imp {
    use std::mem::{size_of, zeroed};
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
    use std::os::fd::AsRawFd;
    use std::{io, ptr};

    use tokio::io::Interest;
    use tokio::net::UdpSocket;

    use super::{FlushStats, Tx, SLOT_SIZE};

    /// Datagrams received per `recvmmsg` call.
    pub const SLOTS: usize = 32;
    /// Datagrams submitted per `sendmmsg` call.
    const SEND_CHUNK: usize = 64;

    /// Receive slots backed by one lazily-mapped allocation (untouched pages cost no memory).
    pub struct RxBatch {
        buf: Box<[u8]>,
        lens: [usize; SLOTS],
        addrs: [SocketAddr; SLOTS],
        count: usize,
        names: Box<[libc::sockaddr_storage; SLOTS]>,
        /// Referenced only through the raw pointers in `hdrs`; owned here to keep them valid.
        _iovs: Box<[libc::iovec; SLOTS]>,
        hdrs: Box<[libc::mmsghdr; SLOTS]>,
        tx: TxScratch,
    }

    struct TxScratch {
        names: Box<[libc::sockaddr_storage; SEND_CHUNK]>,
        iovs: Box<[libc::iovec; SEND_CHUNK]>,
        hdrs: Box<[libc::mmsghdr; SEND_CHUNK]>,
    }

    // SAFETY: the raw pointers inside `hdrs`/`iovs` point into this struct's own heap
    // allocations (`buf`, `names`, `iovs`), which move together with it and are never shared.
    unsafe impl Send for RxBatch {}

    impl RxBatch {
        pub fn new() -> Self {
            let mut buf = vec![0u8; SLOTS * SLOT_SIZE].into_boxed_slice();
            // SAFETY: these are plain-old-data C structs for which all-zero is a valid value.
            let mut names: Box<[libc::sockaddr_storage; SLOTS]> = Box::new(unsafe { zeroed() });
            let mut iovs: Box<[libc::iovec; SLOTS]> = Box::new(unsafe { zeroed() });
            let mut hdrs: Box<[libc::mmsghdr; SLOTS]> = Box::new(unsafe { zeroed() });
            for i in 0..SLOTS {
                iovs[i].iov_base = buf[i * SLOT_SIZE..].as_mut_ptr().cast();
                iovs[i].iov_len = SLOT_SIZE;
                let h = &mut hdrs[i].msg_hdr;
                h.msg_name = ptr::addr_of_mut!(names[i]).cast();
                h.msg_namelen = size_of::<libc::sockaddr_storage>() as _;
                h.msg_iov = ptr::addr_of_mut!(iovs[i]);
                h.msg_iovlen = 1;
            }
            Self {
                buf,
                lens: [0; SLOTS],
                addrs: [SocketAddr::from(([0, 0, 0, 0], 0)); SLOTS],
                count: 0,
                names,
                _iovs: iovs,
                hdrs,
                tx: TxScratch::new(),
            }
        }

        /// Datagrams received by the last successful [`RxBatch::try_recv`].
        pub fn len(&self) -> usize {
            self.count
        }

        pub fn is_empty(&self) -> bool {
            self.count == 0
        }

        /// Slot `i`: the full slot buffer, the datagram length and its source.
        pub fn packet_mut(&mut self, i: usize) -> (&mut [u8], usize, SocketAddr) {
            let len = self.lens[i];
            let addr = self.addrs[i];
            (&mut self.buf[i * SLOT_SIZE..(i + 1) * SLOT_SIZE], len, addr)
        }

        /// Receive every datagram that is already queued (up to [`SLOTS`]) with one syscall.
        /// `WouldBlock` means the queue is empty.
        pub fn try_recv(&mut self, socket: &UdpSocket) -> io::Result<usize> {
            for h in self.hdrs.iter_mut() {
                h.msg_hdr.msg_namelen = size_of::<libc::sockaddr_storage>() as _;
                h.msg_hdr.msg_flags = 0;
                h.msg_len = 0;
            }
            let fd = socket.as_raw_fd();
            let hdrs = self.hdrs.as_mut_ptr();
            let mut received = 0usize;
            let res = socket.try_io(Interest::READABLE, || {
                loop {
                    // SAFETY: `hdrs` points to SLOTS initialised `mmsghdr`s whose iovecs and name
                    // buffers are owned by `self` and outlive the call.
                    let r = unsafe { libc::recvmmsg(fd, hdrs, SLOTS as _, 0, ptr::null_mut()) };
                    if r >= 0 {
                        received = r as usize;
                        // A short batch means the queue was drained: report WouldBlock so tokio
                        // clears the readiness flag and the next `readable()` really waits,
                        // instead of costing one extra EAGAIN syscall per batch. A packet that
                        // arrives after the syscall bumps the readiness tick, so it is not lost.
                        return if received < SLOTS {
                            Err(io::ErrorKind::WouldBlock.into())
                        } else {
                            Ok(())
                        };
                    }
                    let err = io::Error::last_os_error();
                    if err.kind() != io::ErrorKind::Interrupted {
                        return Err(err);
                    }
                }
            });
            match res {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::WouldBlock && received > 0 => {}
                Err(e) => return Err(e),
            }
            for i in 0..received {
                let namelen = self.hdrs[i].msg_hdr.msg_namelen as usize;
                match parse_sockaddr(&self.names[i], namelen) {
                    Some(addr) => {
                        self.addrs[i] = addr;
                        self.lens[i] = self.hdrs[i].msg_len as usize;
                    }
                    None => self.lens[i] = 0,
                }
            }
            self.count = received;
            Ok(received)
        }

        /// Send `tx` datagrams from this batch's slots with as few syscalls as possible.
        /// Destinations whose send failed hard are appended to `failed`.
        pub fn flush(
            &mut self,
            socket: &UdpSocket,
            tx: &[Tx],
            failed: &mut Vec<SocketAddr>,
        ) -> FlushStats {
            let mut stats = FlushStats::default();
            let fd = socket.as_raw_fd();
            for chunk in tx.chunks(SEND_CHUNK) {
                let s = &mut self.tx;
                for (i, t) in chunk.iter().enumerate() {
                    s.iovs[i].iov_base = self.buf[t.slot * SLOT_SIZE..].as_ptr().cast_mut().cast();
                    s.iovs[i].iov_len = t.len;
                    let namelen = fill_sockaddr(&t.addr, &mut s.names[i]);
                    let h = &mut s.hdrs[i].msg_hdr;
                    h.msg_name = ptr::addr_of_mut!(s.names[i]).cast();
                    h.msg_namelen = namelen;
                    h.msg_iov = ptr::addr_of_mut!(s.iovs[i]);
                    h.msg_iovlen = 1;
                    h.msg_control = ptr::null_mut();
                    h.msg_controllen = 0;
                    h.msg_flags = 0;
                }
                let mut start = 0;
                while start < chunk.len() {
                    // SAFETY: entries `start..chunk.len()` were initialised above and point into
                    // `self.buf` / `self.tx`, which stay alive and unmoved for the call.
                    let r = unsafe {
                        libc::sendmmsg(
                            fd,
                            s.hdrs.as_mut_ptr().add(start),
                            (chunk.len() - start) as _,
                            0,
                        )
                    };
                    if r >= 0 {
                        for t in &chunk[start..start + r as usize] {
                            stats.bytes += t.len as u64;
                        }
                        start += r as usize;
                        continue;
                    }
                    let err = io::Error::last_os_error();
                    match err.kind() {
                        io::ErrorKind::Interrupted => {}
                        // Send queue full: real-time traffic is better dropped than delayed.
                        io::ErrorKind::WouldBlock => {
                            stats.dropped += (chunk.len() - start) as u64;
                            break;
                        }
                        // The datagram at `start` is bad (unreachable, not permitted, ...): skip
                        // it and report the destination so the caller can forget the peer.
                        _ => {
                            failed.push(chunk[start].addr);
                            start += 1;
                        }
                    }
                }
            }
            stats
        }
    }

    impl TxScratch {
        fn new() -> Self {
            // SAFETY: plain-old-data C structs; all-zero is valid.
            Self {
                names: Box::new(unsafe { zeroed() }),
                iovs: Box::new(unsafe { zeroed() }),
                hdrs: Box::new(unsafe { zeroed() }),
            }
        }
    }

    fn parse_sockaddr(st: &libc::sockaddr_storage, len: usize) -> Option<SocketAddr> {
        match st.ss_family as libc::c_int {
            libc::AF_INET if len >= size_of::<libc::sockaddr_in>() => {
                // SAFETY: family and length checked; sockaddr_storage is large and aligned enough.
                let sin = unsafe { &*(st as *const _ as *const libc::sockaddr_in) };
                Some(SocketAddr::V4(SocketAddrV4::new(
                    Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr)),
                    u16::from_be(sin.sin_port),
                )))
            }
            libc::AF_INET6 if len >= size_of::<libc::sockaddr_in6>() => {
                // SAFETY: as above.
                let sin6 = unsafe { &*(st as *const _ as *const libc::sockaddr_in6) };
                Some(SocketAddr::V6(SocketAddrV6::new(
                    Ipv6Addr::from(sin6.sin6_addr.s6_addr),
                    u16::from_be(sin6.sin6_port),
                    sin6.sin6_flowinfo,
                    sin6.sin6_scope_id,
                )))
            }
            _ => None,
        }
    }

    fn fill_sockaddr(addr: &SocketAddr, st: &mut libc::sockaddr_storage) -> libc::socklen_t {
        match addr {
            SocketAddr::V4(a) => {
                // SAFETY: sockaddr_storage can hold any sockaddr; zero is a valid sockaddr_in.
                let mut sin: libc::sockaddr_in = unsafe { zeroed() };
                sin.sin_family = libc::AF_INET as _;
                sin.sin_port = a.port().to_be();
                sin.sin_addr.s_addr = u32::from(*a.ip()).to_be();
                unsafe { ptr::write((st as *mut libc::sockaddr_storage).cast(), sin) };
                size_of::<libc::sockaddr_in>() as _
            }
            SocketAddr::V6(a) => {
                // SAFETY: as above for sockaddr_in6.
                let mut sin6: libc::sockaddr_in6 = unsafe { zeroed() };
                sin6.sin6_family = libc::AF_INET6 as _;
                sin6.sin6_port = a.port().to_be();
                sin6.sin6_flowinfo = a.flowinfo();
                sin6.sin6_addr.s6_addr = a.ip().octets();
                sin6.sin6_scope_id = a.scope_id();
                unsafe { ptr::write((st as *mut libc::sockaddr_storage).cast(), sin6) };
                size_of::<libc::sockaddr_in6>() as _
            }
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn sockaddr_roundtrip() {
            for addr in [
                "10.1.2.3:4567".parse::<SocketAddr>().unwrap(),
                "[2001:db8::1]:9".parse().unwrap(),
                "[::ffff:192.0.2.1]:65535".parse().unwrap(),
            ] {
                let mut st: libc::sockaddr_storage = unsafe { zeroed() };
                let len = fill_sockaddr(&addr, &mut st);
                assert_eq!(parse_sockaddr(&st, len as usize), Some(addr));
            }
        }
    }
}

#[cfg(not(target_os = "linux"))]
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
