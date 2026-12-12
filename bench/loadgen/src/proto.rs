//! Wire helpers for the switch-lan-play forwarder protocol.

use std::sync::OnceLock;
use std::time::Instant;

use sha1::{Digest, Sha1};

pub const T_KEEPALIVE: u8 = 0x00;
pub const T_IPV4: u8 = 0x01;
pub const T_AUTH_ME: u8 = 0x04;

pub const IP_HEADER: usize = 20;
/// Offset of the measurement record inside a datagram (`type` + IPv4 header).
pub const META_OFF: usize = 1 + IP_HEADER;
/// magic(4) + sender(4) + seq(4) + t_send_ns(8)
pub const META_LEN: usize = 20;
pub const MIN_PACKET: usize = META_OFF + META_LEN;
pub const MAGIC: u32 = 0x534c_5042;

pub const AUTH_PASSWORD: &str = "pw";

static START: OnceLock<Instant> = OnceLock::new();

/// Monotonic nanoseconds since the first call (shared by sender and receivers).
#[inline]
pub fn now_ns() -> u64 {
    START.get_or_init(Instant::now).elapsed().as_nanos() as u64
}

/// Virtual LAN address of client `idx` (unique for idx < 64_000).
pub fn ip_of(idx: usize) -> [u8; 4] {
    [10, 13, (idx / 250) as u8, (idx % 250) as u8 + 1]
}

/// An address that no client ever announces, so packets to it are broadcast.
pub const UNKNOWN_IP: [u8; 4] = [10, 13, 255, 254];

/// Build a measured IPv4 packet of `size` bytes (padded with zeros).
pub fn measured_packet(src: [u8; 4], dst: [u8; 4], sender: u32, size: usize) -> Vec<u8> {
    let mut p = vec![0u8; size.max(MIN_PACKET)];
    p[0] = T_IPV4;
    p[1] = 0x45;
    p[1 + 12..1 + 16].copy_from_slice(&src);
    p[1 + 16..1 + 20].copy_from_slice(&dst);
    p[META_OFF..META_OFF + 4].copy_from_slice(&MAGIC.to_be_bytes());
    p[META_OFF + 4..META_OFF + 8].copy_from_slice(&sender.to_be_bytes());
    p
}

#[inline]
pub fn stamp(pkt: &mut [u8], seq: u32, t_ns: u64) {
    pkt[META_OFF + 8..META_OFF + 12].copy_from_slice(&seq.to_be_bytes());
    pkt[META_OFF + 12..META_OFF + 20].copy_from_slice(&t_ns.to_be_bytes());
}

/// Parse `(sender, t_send_ns)` from a measured packet as forwarded by the relay.
#[inline]
pub fn parse_measured(pkt: &[u8]) -> Option<(u32, u64)> {
    if pkt.len() < MIN_PACKET || pkt[0] != T_IPV4 {
        return None;
    }
    let magic = u32::from_be_bytes(pkt[META_OFF..META_OFF + 4].try_into().ok()?);
    if magic != MAGIC {
        return None;
    }
    let sender = u32::from_be_bytes(pkt[META_OFF + 4..META_OFF + 8].try_into().ok()?);
    let t = u64::from_be_bytes(pkt[META_OFF + 12..META_OFF + 20].try_into().ok()?);
    Some((sender, t))
}

/// Registration packet: announces `src` and unicasts to `dst` (no measurement record).
pub fn hello_packet(src: [u8; 4], dst: [u8; 4]) -> Vec<u8> {
    let mut p = vec![0u8; 1 + IP_HEADER + 4];
    p[0] = T_IPV4;
    p[1] = 0x45;
    p[1 + 12..1 + 16].copy_from_slice(&src);
    p[1 + 16..1 + 20].copy_from_slice(&dst);
    p
}

pub fn sha1(data: &[u8]) -> [u8; 20] {
    let mut h = Sha1::new();
    h.update(data);
    h.finalize().into()
}

/// `AUTH_ME` response: `SHA1(SHA1(password) || challenge) || username`.
pub fn auth_me(password: &str, challenge: &[u8], username: &str) -> Vec<u8> {
    let mut h = Sha1::new();
    h.update(sha1(password.as_bytes()));
    h.update(challenge);
    let mut pkt = vec![T_AUTH_ME];
    pkt.extend_from_slice(&h.finalize());
    pkt.extend_from_slice(username.as_bytes());
    pkt
}
