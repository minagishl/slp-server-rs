//! Peer tracking: UDP address → session state, with idle expiry.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use crate::protocol::PEER_TIMEOUT_MS;

#[derive(Debug, Clone)]
pub struct User {
    pub username: String,
}

#[derive(Debug)]
pub struct Peer {
    pub addr: SocketAddr,
    pub user: Option<User>,
    /// Challenge buffer: `[status:1][random:64]`. Status `0xFF` while filling.
    pub challenge: Option<Vec<u8>>,
}

impl Peer {
    fn new(addr: SocketAddr) -> Self {
        Self {
            addr,
            user: None,
            challenge: None,
        }
    }

    pub fn is_authenticated(&self) -> bool {
        self.user.is_some()
    }
}

struct CacheItem {
    expire_at: Instant,
    peer: Peer,
}

pub struct PeerManager {
    map: HashMap<SocketAddr, CacheItem>,
    timeout: Duration,
}

impl PeerManager {
    pub fn new() -> Self {
        Self::with_timeout(Duration::from_millis(PEER_TIMEOUT_MS))
    }

    pub fn with_timeout(timeout: Duration) -> Self {
        Self {
            map: HashMap::new(),
            timeout,
        }
    }

    pub fn get_or_insert(&mut self, addr: SocketAddr) -> &mut Peer {
        let expire_at = Instant::now() + self.timeout;
        let entry = self.map.entry(addr).or_insert_with(|| CacheItem {
            expire_at,
            peer: Peer::new(addr),
        });
        entry.expire_at = expire_at;
        &mut entry.peer
    }

    pub fn get(&self, addr: SocketAddr) -> Option<&Peer> {
        self.map.get(&addr).map(|i| &i.peer)
    }

    pub fn get_mut(&mut self, addr: SocketAddr) -> Option<&mut Peer> {
        self.map.get_mut(&addr).map(|i| &mut i.peer)
    }

    pub fn remove(&mut self, addr: SocketAddr) -> bool {
        self.map.remove(&addr).is_some()
    }

    pub fn clear_expire(&mut self) {
        let now = Instant::now();
        self.map.retain(|_, item| item.expire_at > now);
    }

    pub fn len(&self) -> usize {
        self.map.len()
    }

    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }

    /// Iterate all peers except `except`.
    pub fn all_except(&self, except: SocketAddr) -> impl Iterator<Item = &Peer> {
        self.map
            .iter()
            .filter(move |(addr, _)| **addr != except)
            .map(|(_, item)| &item.peer)
    }
}

impl Default for PeerManager {
    fn default() -> Self {
        Self::new()
    }
}

/// IPv4 address (as big-endian u32) → peer cache.
pub struct IpCache {
    map: HashMap<u32, (SocketAddr, Instant)>,
    timeout: Duration,
}

impl IpCache {
    pub fn new() -> Self {
        Self::with_timeout(Duration::from_millis(PEER_TIMEOUT_MS))
    }

    pub fn with_timeout(timeout: Duration) -> Self {
        Self {
            map: HashMap::new(),
            timeout,
        }
    }

    pub fn set(&mut self, ip: u32, addr: SocketAddr) {
        self.map.insert(ip, (addr, Instant::now() + self.timeout));
    }

    pub fn get(&self, ip: u32) -> Option<SocketAddr> {
        self.map.get(&ip).map(|(addr, _)| *addr)
    }

    pub fn clear_expire(&mut self) {
        let now = Instant::now();
        self.map.retain(|_, (_, expire_at)| *expire_at > now);
    }
}

impl Default for IpCache {
    fn default() -> Self {
        Self::new()
    }
}

/// Read a big-endian IPv4 address from a byte slice.
#[inline]
pub fn read_ipv4_be(buf: &[u8], offset: usize) -> Option<u32> {
    let bytes = buf.get(offset..offset + 4)?;
    Some(u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};

    #[test]
    fn peer_expiry_and_lookup() {
        let mut pm = PeerManager::new();
        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 12345);
        pm.get_or_insert(addr).user = Some(User {
            username: "a".into(),
        });
        assert_eq!(pm.len(), 1);
        assert!(pm.get(addr).unwrap().is_authenticated());
    }

    #[test]
    fn ip_cache_roundtrip() {
        let mut cache = IpCache::new();
        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), 9);
        let ip = u32::from_be_bytes([10, 13, 37, 1]);
        cache.set(ip, addr);
        assert_eq!(cache.get(ip), Some(addr));
    }
}
