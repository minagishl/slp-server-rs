//! Peer tracking: UDP address → session state, and LAN IPv4 → peer address cache.
//!
//! Both tables
//! - are bounded (`max_*`), so a flood of spoofed sources cannot grow memory without limit;
//! - expire entries lazily (an expired entry is invisible to lookups) and physically remove them
//!   with a *bounded* amount of work per call ([`PeerManager::sweep`]), so cleanup never causes a
//!   latency spike on the packet path;
//! - take the current time from the caller, so one `Instant::now()` is shared by everything that
//!   handles the same receive batch.
//!
//! Entries live in an [`IndexMap`]: a hash table over a contiguous `Vec`. That makes the sweep
//! cursor-based (`swap_remove_index`) and makes broadcast iteration a linear scan.
//!
//! Keys are attacker-controlled (source addresses, claimed LAN IPs), so the hasher is a keyed,
//! randomly seeded one ([`std::collections::hash_map::RandomState`]). Fast non-keyed hashers
//! (`FxHash`, `foldhash` defaults) are deliberately not used.

use std::collections::hash_map::RandomState;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use indexmap::map::Entry;
use indexmap::IndexMap;

use crate::protocol::{CHALLENGE_LEN, PEER_TIMEOUT_MS};

/// Default upper bound for tracked peers.
pub const DEFAULT_MAX_PEERS: usize = 8192;
/// Default upper bound for peers that have not authenticated yet (only with auth enabled).
pub const DEFAULT_MAX_PENDING: usize = 1024;
/// Default upper bound for cached LAN IP → peer mappings.
pub const DEFAULT_MAX_IP_CACHE: usize = 16384;

/// Entries examined to make room when a table is full.
const RECLAIM_BUDGET: usize = 64;

#[derive(Debug, Clone)]
pub struct User {
    pub username: String,
}

#[derive(Debug)]
pub struct Peer {
    pub addr: SocketAddr,
    pub user: Option<User>,
    /// `[status:1][random:64]`; dropped as soon as the peer authenticates.
    pub challenge: Option<Box<[u8; CHALLENGE_LEN]>>,
    /// Unique per peer *incarnation*: an expired or removed peer that reconnects gets a new
    /// session, so results computed for the old one (e.g. a slow HTTP auth) can be discarded.
    pub session: u64,
    /// A verification for this session is running; further `AUTH_ME` packets are ignored.
    pub auth_in_flight: bool,
    authenticated: bool,
}

impl Peer {
    fn new(addr: SocketAddr, session: u64, authenticated: bool) -> Self {
        Self {
            addr,
            user: None,
            challenge: None,
            session,
            auth_in_flight: false,
            authenticated,
        }
    }

    /// `true` once the peer may exchange traffic (always, when the server has no auth).
    pub fn is_authenticated(&self) -> bool {
        self.authenticated
    }
}

struct CacheItem {
    expire_at: Instant,
    peer: Peer,
}

/// Bounds for [`PeerManager`].
#[derive(Debug, Clone, Copy)]
pub struct PeerLimits {
    pub max_peers: usize,
    /// Peers allowed to wait for authentication at the same time.
    pub max_pending: usize,
}

impl Default for PeerLimits {
    fn default() -> Self {
        Self {
            max_peers: DEFAULT_MAX_PEERS,
            max_pending: DEFAULT_MAX_PENDING,
        }
    }
}

pub struct PeerManager {
    map: IndexMap<SocketAddr, CacheItem, RandomState>,
    timeout: Duration,
    limits: PeerLimits,
    /// Whether new peers must authenticate before they are trusted.
    require_auth: bool,
    /// Peers currently waiting for authentication.
    pending: usize,
    next_session: u64,
    cursor: usize,
}

impl PeerManager {
    pub fn new() -> Self {
        Self::with_timeout(Duration::from_millis(PEER_TIMEOUT_MS))
    }

    pub fn with_timeout(timeout: Duration) -> Self {
        Self::with_config(timeout, PeerLimits::default(), false)
    }

    pub fn with_config(timeout: Duration, limits: PeerLimits, require_auth: bool) -> Self {
        Self {
            map: IndexMap::with_hasher(RandomState::new()),
            timeout,
            limits,
            require_auth,
            pending: 0,
            next_session: 0,
            cursor: 0,
        }
    }

    /// Look up (or create) the peer for `addr` and refresh its idle timer to `now + timeout`.
    ///
    /// Returns `None` when the peer is new and a limit is reached. The `bool` is `true` when a
    /// fresh peer was created (including replacing an expired one).
    pub fn touch(&mut self, addr: SocketAddr, now: Instant) -> Option<(&mut Peer, bool)> {
        if self.map.len() >= self.limits.max_peers && !self.map.contains_key(&addr) {
            self.sweep(now, RECLAIM_BUDGET);
            if self.map.len() >= self.limits.max_peers {
                return None;
            }
        }
        if self.require_auth
            && self.pending >= self.limits.max_pending
            && !self.map.contains_key(&addr)
        {
            self.sweep(now, RECLAIM_BUDGET);
            if self.pending >= self.limits.max_pending {
                return None;
            }
        }

        let expire_at = now + self.timeout;
        match self.map.entry(addr) {
            Entry::Occupied(o) => {
                let item = o.into_mut();
                if item.expire_at > now {
                    item.expire_at = expire_at;
                    return Some((&mut item.peer, false));
                }
                // Expired but not swept yet: it is a new incarnation, not a continuation.
                if !item.peer.is_authenticated() {
                    self.pending -= 1;
                }
                self.next_session += 1;
                let authenticated = !self.require_auth;
                if !authenticated {
                    self.pending += 1;
                }
                *item = CacheItem {
                    expire_at,
                    peer: Peer::new(addr, self.next_session, authenticated),
                };
                Some((&mut item.peer, true))
            }
            Entry::Vacant(v) => {
                self.next_session += 1;
                let authenticated = !self.require_auth;
                if !authenticated {
                    self.pending += 1;
                }
                let item = v.insert(CacheItem {
                    expire_at,
                    peer: Peer::new(addr, self.next_session, authenticated),
                });
                Some((&mut item.peer, true))
            }
        }
    }

    /// Peer lookup that does not refresh the idle timer.
    pub fn get(&self, addr: SocketAddr) -> Option<&Peer> {
        self.map.get(&addr).map(|i| &i.peer)
    }

    pub fn get_mut(&mut self, addr: SocketAddr) -> Option<&mut Peer> {
        self.map.get_mut(&addr).map(|i| &mut i.peer)
    }

    /// Mark the peer authenticated, but only if it is still the same incarnation (`session`).
    /// Returns whether the result was applied.
    pub fn mark_authenticated(&mut self, addr: SocketAddr, session: u64, username: &str) -> bool {
        let Some(item) = self.map.get_mut(&addr) else {
            return false;
        };
        if item.peer.session != session {
            return false;
        }
        if !item.peer.authenticated {
            item.peer.authenticated = true;
            self.pending -= 1;
        }
        item.peer.user = Some(User {
            username: username.to_owned(),
        });
        // The challenge has served its purpose; free it.
        item.peer.challenge = None;
        true
    }

    pub fn remove(&mut self, addr: SocketAddr) -> bool {
        match self.map.swap_remove(&addr) {
            Some(item) => {
                if !item.peer.is_authenticated() {
                    self.pending -= 1;
                }
                true
            }
            None => false,
        }
    }

    /// Remove every expired peer at once (O(n); for tests and shutdown paths).
    pub fn clear_expire(&mut self, now: Instant) {
        self.map.retain(|_, item| item.expire_at > now);
        self.pending = self
            .map
            .values()
            .filter(|i| !i.peer.is_authenticated())
            .count();
        self.cursor = 0;
    }

    /// Examine at most `budget` entries starting at the sweep cursor and drop expired ones.
    /// Returns the number of entries examined.
    pub fn sweep(&mut self, now: Instant, budget: usize) -> usize {
        let mut examined = 0;
        while examined < budget && !self.map.is_empty() {
            if self.cursor >= self.map.len() {
                self.cursor = 0;
            }
            let expired = self
                .map
                .get_index(self.cursor)
                .is_some_and(|(_, item)| item.expire_at <= now);
            if expired {
                if let Some((_, item)) = self.map.swap_remove_index(self.cursor) {
                    if !item.peer.is_authenticated() {
                        self.pending -= 1;
                    }
                }
            } else {
                self.cursor += 1;
            }
            examined += 1;
        }
        examined
    }

    pub fn len(&self) -> usize {
        self.map.len()
    }

    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }

    /// Peers waiting for authentication.
    pub fn pending(&self) -> usize {
        self.pending
    }

    /// Addresses of peers that should receive a broadcast from `except`.
    ///
    /// Expired entries are skipped. With auth enabled, unauthenticated peers are skipped unless
    /// `include_unauthenticated` (legacy behaviour of the reference server).
    pub fn broadcast_targets(
        &self,
        except: SocketAddr,
        now: Instant,
        include_unauthenticated: bool,
    ) -> impl Iterator<Item = SocketAddr> + '_ {
        self.map.iter().filter_map(move |(addr, item)| {
            let eligible = item.expire_at > now
                && *addr != except
                && (include_unauthenticated || item.peer.is_authenticated());
            eligible.then_some(*addr)
        })
    }
}

impl Default for PeerManager {
    fn default() -> Self {
        Self::new()
    }
}

struct IpItem {
    addr: SocketAddr,
    expire_at: Instant,
}

/// IPv4 address (as big-endian u32) → peer cache.
pub struct IpCache {
    map: IndexMap<u32, IpItem, RandomState>,
    timeout: Duration,
    max_entries: usize,
    cursor: usize,
}

impl IpCache {
    pub fn new() -> Self {
        Self::with_timeout(Duration::from_millis(PEER_TIMEOUT_MS))
    }

    pub fn with_timeout(timeout: Duration) -> Self {
        Self::with_config(timeout, DEFAULT_MAX_IP_CACHE)
    }

    pub fn with_config(timeout: Duration, max_entries: usize) -> Self {
        Self {
            map: IndexMap::with_hasher(RandomState::new()),
            timeout,
            max_entries,
            cursor: 0,
        }
    }

    /// Record that LAN address `ip` lives behind `addr`. A new key is ignored when the cache is
    /// full of live entries (existing mappings are never evicted by newcomers).
    pub fn set(&mut self, ip: u32, addr: SocketAddr, now: Instant) {
        if self.map.len() >= self.max_entries && !self.map.contains_key(&ip) {
            self.sweep(now, RECLAIM_BUDGET);
            if self.map.len() >= self.max_entries {
                return;
            }
        }
        let expire_at = now + self.timeout;
        match self.map.entry(ip) {
            Entry::Occupied(mut o) => {
                let item = o.get_mut();
                item.addr = addr;
                item.expire_at = expire_at;
            }
            Entry::Vacant(v) => {
                v.insert(IpItem { addr, expire_at });
            }
        }
    }

    /// Live mapping for `ip`; expired entries read as absent.
    pub fn get(&self, ip: u32, now: Instant) -> Option<SocketAddr> {
        self.map
            .get(&ip)
            .filter(|item| item.expire_at > now)
            .map(|item| item.addr)
    }

    /// Register `src → addr`, then look up `dst`, in one call (one critical section).
    /// Order matters: a packet addressed to its own source resolves to the sender.
    pub fn register_and_lookup(
        &mut self,
        src: u32,
        addr: SocketAddr,
        dst: u32,
        now: Instant,
    ) -> Option<SocketAddr> {
        self.set(src, addr, now);
        self.get(dst, now)
    }

    pub fn clear_expire(&mut self, now: Instant) {
        self.map.retain(|_, item| item.expire_at > now);
        self.cursor = 0;
    }

    /// Bounded incremental cleanup; see [`PeerManager::sweep`].
    pub fn sweep(&mut self, now: Instant, budget: usize) -> usize {
        let mut examined = 0;
        while examined < budget && !self.map.is_empty() {
            if self.cursor >= self.map.len() {
                self.cursor = 0;
            }
            let expired = self
                .map
                .get_index(self.cursor)
                .is_some_and(|(_, item)| item.expire_at <= now);
            if expired {
                self.map.swap_remove_index(self.cursor);
            } else {
                self.cursor += 1;
            }
            examined += 1;
        }
        examined
    }

    pub fn len(&self) -> usize {
        self.map.len()
    }

    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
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

    fn addr(port: u16) -> SocketAddr {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port)
    }

    #[test]
    fn peer_expiry_and_lookup() {
        let now = Instant::now();
        let mut pm = PeerManager::new();
        let a = addr(12345);
        let (peer, created) = pm.touch(a, now).unwrap();
        assert!(created);
        assert!(
            peer.is_authenticated(),
            "no auth configured: peers are trusted"
        );
        assert_eq!(pm.len(), 1);
        assert!(pm.get(a).unwrap().is_authenticated());
    }

    #[test]
    fn touch_refreshes_and_expires() {
        let t0 = Instant::now();
        let mut pm = PeerManager::with_timeout(Duration::from_millis(100));
        let a = addr(1);
        let session = pm.touch(a, t0).unwrap().0.session;
        // refreshed before expiry: same incarnation
        let (p, created) = pm.touch(a, t0 + Duration::from_millis(60)).unwrap();
        assert!(!created);
        assert_eq!(p.session, session);
        // idle past the refreshed deadline: a new incarnation with a new session
        let (p, created) = pm.touch(a, t0 + Duration::from_millis(200)).unwrap();
        assert!(created);
        assert_ne!(p.session, session);
        assert_eq!(pm.len(), 1);
    }

    #[test]
    fn peer_limit_rejects_new_but_keeps_existing() {
        let now = Instant::now();
        let limits = PeerLimits {
            max_peers: 2,
            max_pending: 10,
        };
        let mut pm = PeerManager::with_config(Duration::from_secs(30), limits, false);
        assert!(pm.touch(addr(1), now).is_some());
        assert!(pm.touch(addr(2), now).is_some());
        assert!(pm.touch(addr(3), now).is_none(), "table full of live peers");
        assert!(
            pm.touch(addr(1), now).is_some(),
            "existing peers keep working"
        );
        assert_eq!(pm.len(), 2);
    }

    #[test]
    fn full_table_reclaims_expired_entries() {
        let t0 = Instant::now();
        let limits = PeerLimits {
            max_peers: 2,
            max_pending: 10,
        };
        let mut pm = PeerManager::with_config(Duration::from_millis(50), limits, false);
        pm.touch(addr(1), t0);
        pm.touch(addr(2), t0);
        let later = t0 + Duration::from_millis(100);
        assert!(
            pm.touch(addr(3), later).is_some(),
            "expired peers make room"
        );
    }

    #[test]
    fn pending_limit_applies_only_to_unauthenticated() {
        let now = Instant::now();
        let limits = PeerLimits {
            max_peers: 100,
            max_pending: 2,
        };
        let mut pm = PeerManager::with_config(Duration::from_secs(30), limits, true);
        let s1 = pm.touch(addr(1), now).unwrap().0.session;
        pm.touch(addr(2), now).unwrap();
        assert!(pm.touch(addr(3), now).is_none(), "pending slots exhausted");
        assert_eq!(pm.pending(), 2);

        // Authenticating frees a pending slot for newcomers.
        assert!(pm.mark_authenticated(addr(1), s1, "alice"));
        assert_eq!(pm.pending(), 1);
        assert!(pm.touch(addr(3), now).is_some());
    }

    #[test]
    fn stale_session_cannot_authenticate() {
        let t0 = Instant::now();
        let mut pm =
            PeerManager::with_config(Duration::from_millis(50), PeerLimits::default(), true);
        let old = pm.touch(addr(1), t0).unwrap().0.session;
        let later = t0 + Duration::from_millis(100);
        let new = pm.touch(addr(1), later).unwrap().0.session;
        assert_ne!(old, new);
        assert!(!pm.mark_authenticated(addr(1), old, "alice"));
        assert!(!pm.get(addr(1)).unwrap().is_authenticated());
        assert!(pm.mark_authenticated(addr(1), new, "alice"));
        assert_eq!(pm.pending(), 0);
    }

    #[test]
    fn authentication_releases_challenge() {
        let now = Instant::now();
        let mut pm = PeerManager::with_config(Duration::from_secs(30), PeerLimits::default(), true);
        let (peer, _) = pm.touch(addr(1), now).unwrap();
        peer.challenge = Some(Box::new([0u8; CHALLENGE_LEN]));
        let session = peer.session;
        pm.mark_authenticated(addr(1), session, "alice");
        assert!(pm.get(addr(1)).unwrap().challenge.is_none());
    }

    #[test]
    fn remove_keeps_pending_count_consistent() {
        let now = Instant::now();
        let mut pm = PeerManager::with_config(Duration::from_secs(30), PeerLimits::default(), true);
        pm.touch(addr(1), now);
        pm.touch(addr(2), now);
        assert_eq!(pm.pending(), 2);
        assert!(pm.remove(addr(1)));
        assert_eq!(pm.pending(), 1);
        assert!(!pm.remove(addr(1)));
    }

    #[test]
    fn sweep_is_bounded_and_complete() {
        let t0 = Instant::now();
        let mut pm = PeerManager::with_timeout(Duration::from_millis(10));
        for i in 0..100 {
            pm.touch(addr(i), t0);
        }
        // Two live peers refreshed later survive.
        let later = t0 + Duration::from_millis(50);
        pm.touch(addr(7), later);
        pm.touch(addr(8), later);

        let examined = pm.sweep(later, 10);
        assert_eq!(examined, 10, "a sweep step never exceeds its budget");
        let mut guard = 0;
        while pm.len() > 2 && guard < 100 {
            pm.sweep(later, 10);
            guard += 1;
        }
        assert_eq!(pm.len(), 2);
    }

    #[test]
    fn broadcast_targets_skip_sender_expired_and_unauthenticated() {
        let t0 = Instant::now();
        let mut pm =
            PeerManager::with_config(Duration::from_millis(100), PeerLimits::default(), true);
        let s_a = pm.touch(addr(1), t0).unwrap().0.session;
        let s_b = pm.touch(addr(2), t0).unwrap().0.session;
        pm.touch(addr(3), t0); // never authenticates
        pm.mark_authenticated(addr(1), s_a, "a");
        pm.mark_authenticated(addr(2), s_b, "b");

        let targets: Vec<_> = pm.broadcast_targets(addr(1), t0, false).collect();
        assert_eq!(targets, vec![addr(2)]);
        let legacy: Vec<_> = pm.broadcast_targets(addr(1), t0, true).collect();
        assert_eq!(legacy.len(), 2);
        let expired: Vec<_> = pm
            .broadcast_targets(addr(1), t0 + Duration::from_millis(200), false)
            .collect();
        assert!(expired.is_empty());
    }

    #[test]
    fn ip_cache_roundtrip() {
        let now = Instant::now();
        let mut cache = IpCache::new();
        let a = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), 9);
        let ip = u32::from_be_bytes([10, 13, 37, 1]);
        cache.set(ip, a, now);
        assert_eq!(cache.get(ip, now), Some(a));
    }

    #[test]
    fn ip_cache_entries_expire() {
        let t0 = Instant::now();
        let mut cache = IpCache::with_timeout(Duration::from_millis(50));
        cache.set(1, addr(1), t0);
        assert_eq!(cache.get(1, t0 + Duration::from_millis(10)), Some(addr(1)));
        assert_eq!(cache.get(1, t0 + Duration::from_millis(60)), None);
    }

    #[test]
    fn ip_cache_register_then_lookup_resolves_self() {
        let now = Instant::now();
        let mut cache = IpCache::new();
        assert_eq!(cache.register_and_lookup(5, addr(1), 6, now), None);
        assert_eq!(cache.register_and_lookup(6, addr(2), 5, now), Some(addr(1)));
        // A packet addressed to its own source resolves to the sender.
        assert_eq!(cache.register_and_lookup(7, addr(3), 7, now), Some(addr(3)));
    }

    #[test]
    fn ip_cache_limit_keeps_existing_and_ignores_newcomers() {
        let now = Instant::now();
        let mut cache = IpCache::with_config(Duration::from_secs(30), 2);
        cache.set(1, addr(1), now);
        cache.set(2, addr(2), now);
        cache.set(3, addr(3), now);
        assert_eq!(cache.len(), 2);
        assert_eq!(cache.get(3, now), None);
        // Updating an existing key still works at capacity.
        cache.set(1, addr(9), now);
        assert_eq!(cache.get(1, now), Some(addr(9)));
    }

    #[test]
    fn ip_cache_sweep_removes_only_expired() {
        let t0 = Instant::now();
        let mut cache = IpCache::with_timeout(Duration::from_millis(10));
        for i in 0..50 {
            cache.set(i, addr(i as u16), t0);
        }
        let later = t0 + Duration::from_millis(50);
        cache.set(1000, addr(1), later);
        let mut guard = 0;
        while cache.len() > 1 && guard < 100 {
            cache.sweep(later, 8);
            guard += 1;
        }
        assert_eq!(cache.len(), 1);
        assert_eq!(cache.get(1000, later), Some(addr(1)));
    }
}
