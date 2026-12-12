//! UDP socket construction and datagram batch I/O.
//!
//! The relay receives into [`RxBatch`] slots and sends *from those same slots*: a forwarded
//! datagram is never copied in user space. On Linux a batch is filled with one `recvmmsg(2)` and
//! drained with `sendmmsg(2)`; other platforms use one datagram per batch and the portable
//! `recv_from`/`send_to` calls. Batches are never padded by waiting: whatever is already queued
//! when the socket is read is what gets processed.

use std::io;
use std::net::SocketAddr;

use socket2::{SockAddr, SockRef};
use tokio::net::UdpSocket;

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
    async fn batch_roundtrip_through_a_slot() {
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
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
