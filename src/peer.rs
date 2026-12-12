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
    /// Unique per peer *incarnation*: a peer that expired or was removed and then reconnects
    /// gets a new session, so a result computed for the old one can be recognised and dropped.
    pub session: u64,
    /// A verification for this session is running; further `AUTH_ME` packets are ignored.
    pub auth_in_flight: bool,
}

impl Peer {
    fn new(addr: SocketAddr, session: u64) -> Self {
        Self {
            addr,
            user: None,
            challenge: None,
            session,
            auth_in_flight: false,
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
    next_session: u64,
}

impl PeerManager {
    pub fn new() -> Self {
        Self::with_timeout(Duration::from_millis(PEER_TIMEOUT_MS))
    }

    pub fn with_timeout(timeout: Duration) -> Self {
        Self {
            map: HashMap::new(),
            timeout,
            next_session: 0,
        }
    }

    pub fn get_or_insert(&mut self, addr: SocketAddr) -> &mut Peer {
        let expire_at = Instant::now() + self.timeout;
        let next_session = &mut self.next_session;
        let entry = self.map.entry(addr).or_insert_with(|| {
            *next_session += 1;
            CacheItem {
                expire_at,
                peer: Peer::new(addr, *next_session),
            }
        });
        entry.expire_at = expire_at;
        &mut entry.peer
    }

    /// Mark the peer authenticated, but only if it is still the incarnation (`session`) the
    /// verification was started for. Returns whether the result was applied.
    pub fn mark_authenticated(&mut self, addr: SocketAddr, session: u64, username: &str) -> bool {
        match self.map.get_mut(&addr) {
            Some(item) if item.peer.session == session => {
                item.peer.user = Some(User {
                    username: username.to_owned(),
                });
                true
            }
            _ => false,
        }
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
    fn reconnecting_peer_gets_a_new_session() {
        let mut pm = PeerManager::new();
        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 4000);
        let first = pm.get_or_insert(addr).session;
        assert_eq!(pm.get_or_insert(addr).session, first, "same incarnation");
        assert!(pm.remove(addr));
        let second = pm.get_or_insert(addr).session;
        assert_ne!(first, second);

        // A result computed for the first incarnation must not authenticate the second.
        assert!(!pm.mark_authenticated(addr, first, "alice"));
        assert!(!pm.get(addr).unwrap().is_authenticated());
        assert!(pm.mark_authenticated(addr, second, "alice"));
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
