//! Packet types for the switch-lan-play forwarder protocol.
//!
//! Wire format: `uint8 type | payload...`
//! High bit of type (`0x80`) marks encryption (unused by the reference server).

#![allow(dead_code)]

/// Forwarder packet types (compatible with spacemeowx2/switch-lan-play).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ForwarderType {
    Keepalive = 0x00,
    Ipv4 = 0x01,
    Ping = 0x02,
    Ipv4Frag = 0x03,
    AuthMe = 0x04,
    Info = 0x10,
}

impl ForwarderType {
    pub fn from_u8(value: u8) -> Option<Self> {
        match value & 0x7f {
            0x00 => Some(Self::Keepalive),
            0x01 => Some(Self::Ipv4),
            0x02 => Some(Self::Ping),
            0x03 => Some(Self::Ipv4Frag),
            0x04 => Some(Self::AuthMe),
            0x10 => Some(Self::Info),
            _ => None,
        }
    }

    pub const fn as_u8(self) -> u8 {
        self as u8
    }
}

/// Parsed packet header.
#[derive(Debug, Clone, Copy)]
pub struct PacketHead {
    pub ty: ForwarderType,
    pub is_encrypted: bool,
}

impl PacketHead {
    pub fn parse(first_byte: u8) -> Option<Self> {
        Some(Self {
            ty: ForwarderType::from_u8(first_byte)?,
            is_encrypted: (first_byte & 0x80) != 0,
        })
    }
}

/// Offsets inside a raw IPv4 header (payload of `Ipv4` packets).
pub const IPV4_OFF_SRC: usize = 12;
pub const IPV4_OFF_DST: usize = 16;
pub const IPV4_HEADER_MIN: usize = 20;

/// Offsets inside an `Ipv4Frag` payload (fragment header before chunk data).
pub const FRAG_OFF_SRC: usize = 0;
pub const FRAG_OFF_DST: usize = 4;
pub const FRAG_HEADER_MIN: usize = 20;

/// Peer / IP cache idle timeout (matches reference: 30s).
pub const PEER_TIMEOUT_MS: u64 = 30_000;

/// Auth challenge size: 1 status byte + 64 random bytes.
pub const CHALLENGE_LEN: usize = 1 + 64;
pub const CHALLENGE_RANDOM_LEN: usize = 64;
pub const AUTH_RESPONSE_HASH_LEN: usize = 20;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_types() {
        assert_eq!(PacketHead::parse(0x01).unwrap().ty, ForwarderType::Ipv4);
        assert!(PacketHead::parse(0x81).unwrap().is_encrypted);
        assert_eq!(PacketHead::parse(0x10).unwrap().ty, ForwarderType::Info);
        assert!(PacketHead::parse(0x7f).is_none());
    }
}
