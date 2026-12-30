//! Eclipse/Sybil-resistant address manager (Blueprint §6.1, Phase C brief).
//!
//! * Daily `nKey = BLAKE3("LEC-nKey-v1" || utc_day || peer_id)` drives bucket routing.
//! * Subnet bucketing: `/16` for IPv4, `/32` for IPv6, separate Onion/I2P group.
//! * Separate slot budgets: Clearnet `8 out / 24 in`, Onion/I2P `4 out`.
//! * At most one peer per IP, at most `MAX_PEERS_PER_ASN = 4` per ASN (when known).
//! * Temporary bans are private: no public ban-list enumerator; `Debug` redacts peers.

use crate::error::NetError;
use core::fmt;
use libp2p::multiaddr::{Multiaddr, Protocol};
use libp2p::PeerId;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::{IpAddr, Ipv6Addr};

pub const CLEARNET_OUTBOUND_SLOTS: usize = 8;
pub const CLEARNET_INBOUND_SLOTS: usize = 24;
pub const ONION_OUTBOUND_SLOTS: usize = 4;
pub const MAX_PEERS_PER_IP: usize = 1;
pub const MAX_PEERS_PER_ASN: usize = 4;
pub const BUCKET_COUNT: u8 = 64;
pub const MAX_PEERS_PER_BUCKET: usize = 4;

/// Subnet group used for bucket routing.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum NetGroup {
    Ipv4([u8; 2]),
    Ipv6([u8; 4]),
    Onion([u8; 16]),
    Other([u8; 4]),
}

impl NetGroup {
    pub fn is_onion_like(self) -> bool {
        matches!(self, NetGroup::Onion(_))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Direction {
    Outbound,
    Inbound,
}

#[derive(Clone, Debug)]
pub struct PeerRecord {
    pub peer_id: PeerId,
    pub addr: Multiaddr,
    pub group: NetGroup,
    pub ip: Option<IpAddr>,
    pub asn: u32,
    pub nkey: [u8; 32],
    pub direction: Direction,
    pub last_seen: u64,
}

/// Daily nKey `BLAKE3("LEC-nKey-v1" || utc_day || peer_id_bytes)`.
pub fn nkey_for_day(utc_day: u64, peer: &PeerId) -> [u8; 32] {
    let mut buf = Vec::with_capacity(12 + 4 + 32);
    buf.extend_from_slice(b"LEC-nKey-v1");
    buf.extend_from_slice(&utc_day.to_le_bytes());
    let pid = peer.to_bytes();
    buf.extend_from_slice(&(pid.len() as u32).to_le_bytes());
    buf.extend_from_slice(&pid);
    *blake3::hash(&buf).as_bytes()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
struct BucketKey {
    group: NetGroup,
    bucket: u8,
}

#[derive(Default)]
pub struct AddrMan {
    utc_day: u64,
    peers: HashMap<PeerId, PeerRecord>,
    ip_owner: HashMap<IpAddr, PeerId>,
    bucket_members: BTreeMap<BucketKey, Vec<PeerId>>,
    asn_counts: HashMap<u32, usize>,
    outbound_clearnet: HashSet<PeerId>,
    inbound_clearnet: HashSet<PeerId>,
    outbound_onion: HashSet<PeerId>,
    /// Private temporary bans: peer -> ban_until_unix. Never enumerated publicly.
    bans: HashMap<PeerId, u64>,
}

impl fmt::Debug for AddrMan {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Deliberately redacts peer IDs and neighbors: ban list must not leak.
        f.debug_struct("AddrMan")
            .field("utc_day", &self.utc_day)
            .field("peers", &self.peers.len())
            .field("banned", &self.bans.len())
            .field("outbound_clearnet", &self.outbound_clearnet.len())
            .field("inbound_clearnet", &self.inbound_clearnet.len())
            .field("outbound_onion", &self.outbound_onion.len())
            .finish()
    }
}

impl AddrMan {
    pub fn new(utc_day: u64) -> Self {
        AddrMan {
            utc_day,
            ..Default::default()
        }
    }

    pub fn set_utc_day(&mut self, utc_day: u64) {
        self.utc_day = utc_day;
        for rec in self.peers.values_mut() {
            rec.nkey = nkey_for_day(utc_day, &rec.peer_id);
        }
        self.rebuild_buckets();
    }

    pub fn peer_count(&self) -> usize {
        self.peers.len()
    }

    pub fn outbound_clearnet_count(&self) -> usize {
        self.outbound_clearnet.len()
    }

    pub fn inbound_clearnet_count(&self) -> usize {
        self.inbound_clearnet.len()
    }

    pub fn outbound_onion_count(&self) -> usize {
        self.outbound_onion.len()
    }

    /// Number of currently banned peers (count only; identity is not exposed).
    pub fn banned_count(&self, now: u64) -> usize {
        self.bans.iter().filter(|(_, until)| **until > now).count()
    }

    /// Private temporary ban; identity is never exposed through any list API.
    pub fn ban(&mut self, peer: PeerId, until: u64) {
        self.bans.insert(peer, until);
    }

    /// Publicly queryable only as an allow/deny decision (no ban list enumeration).
    pub fn is_allowed(&mut self, peer: &PeerId, now: u64) -> bool {
        self.unban_expired(now);
        !self.bans.contains_key(peer)
    }

    fn unban_expired(&mut self, now: u64) {
        self.bans.retain(|_, until| *until > now);
    }

    /// Insert or update a peer. Enforces subnet buckets, IP/ASN caps and slot budgets.
    pub fn add_peer(
        &mut self,
        peer_id: PeerId,
        addr: Multiaddr,
        asn: u32,
        direction: Direction,
        now: u64,
    ) -> Result<(), NetError> {
        self.unban_expired(now);
        if self.bans.contains_key(&peer_id) {
            return Err(NetError::InvalidInput("peer is temporarily banned"));
        }
        if let Some(existing) = self.peers.get(&peer_id) {
            // Already known: refresh timestamp (do not double count slots).
            if existing.addr == addr {
                let rec = self.peers.get_mut(&peer_id).unwrap();
                rec.last_seen = now;
                return Ok(());
            }
        }
        let (group, ip) = parse_group(&addr);
        let onion = group.is_onion_like();
        if let Some(ip_addr) = ip {
            if let Some(owner) = self.ip_owner.get(&ip_addr) {
                if owner != &peer_id {
                    return Err(NetError::InvalidInput("max 1 peer per IP"));
                }
            }
        }
        if asn != 0 {
            let current = self.asn_counts.get(&asn).copied().unwrap_or(0);
            let replacing_same_asn = self
                .peers
                .get(&peer_id)
                .map(|p| p.asn == asn)
                .unwrap_or(false);
            if current >= MAX_PEERS_PER_ASN && !replacing_same_asn {
                return Err(NetError::InvalidInput("max 4 peers per ASN (Sybil cap)"));
            }
        }
        // Remove existing record first so slot/bucket accounting stays exact.
        if self.peers.contains_key(&peer_id) {
            self.remove_peer(&peer_id);
        }
        match direction {
            Direction::Outbound => {
                if onion {
                    if self.outbound_onion.len() >= ONION_OUTBOUND_SLOTS {
                        return Err(NetError::InvalidInput("onion outbound slots full (4)"));
                    }
                } else if self.outbound_clearnet.len() >= CLEARNET_OUTBOUND_SLOTS {
                    return Err(NetError::InvalidInput("clearnet outbound slots full (8)"));
                }
            }
            Direction::Inbound => {
                if onion {
                    return Err(NetError::InvalidInput(
                        "onion inbound slots disabled; onion is outbound-only (4)",
                    ));
                }
                if self.inbound_clearnet.len() >= CLEARNET_INBOUND_SLOTS {
                    return Err(NetError::InvalidInput("clearnet inbound slots full (24)"));
                }
            }
        }
        let nkey = nkey_for_day(self.utc_day, &peer_id);
        let bucket = nkey[0] % BUCKET_COUNT;
        let bkey = BucketKey { group, bucket };
        let members = self.bucket_members.entry(bkey).or_default();
        if members.len() >= MAX_PEERS_PER_BUCKET && !members.contains(&peer_id) {
            return Err(NetError::InvalidInput("subnet bucket full"));
        }
        let rec = PeerRecord {
            peer_id,
            addr: addr.clone(),
            group,
            ip,
            asn,
            nkey,
            direction,
            last_seen: now,
        };
        if let Some(ip_addr) = ip {
            self.ip_owner.insert(ip_addr, peer_id);
        }
        self.peers.insert(peer_id, rec);
        if let Some(members) = self.bucket_members.get_mut(&bkey) {
            if !members.contains(&peer_id) {
                members.push(peer_id);
            }
        }
        match direction {
            Direction::Outbound => {
                if onion {
                    self.outbound_onion.insert(peer_id);
                } else {
                    self.outbound_clearnet.insert(peer_id);
                }
            }
            Direction::Inbound => {
                self.inbound_clearnet.insert(peer_id);
            }
        }
        if asn != 0 {
            *self.asn_counts.entry(asn).or_insert(0) += 1;
        }
        Ok(())
    }

    fn remove_peer(&mut self, peer_id: &PeerId) {
        if let Some(rec) = self.peers.remove(peer_id) {
            if let Some(ip) = rec.ip {
                self.ip_owner.remove(&ip);
            }
            self.outbound_clearnet.remove(peer_id);
            self.outbound_onion.remove(peer_id);
            self.inbound_clearnet.remove(peer_id);
            if rec.asn != 0 {
                if let Some(c) = self.asn_counts.get_mut(&rec.asn) {
                    *c = c.saturating_sub(1);
                }
            }
            let bkey = BucketKey {
                group: rec.group,
                bucket: rec.nkey[0] % BUCKET_COUNT,
            };
            if let Some(members) = self.bucket_members.get_mut(&bkey) {
                members.retain(|p| p != peer_id);
            }
        }
    }

    fn rebuild_buckets(&mut self) {
        self.bucket_members.clear();
        for (peer_id, rec) in self.peers.iter() {
            let bkey = BucketKey {
                group: rec.group,
                bucket: rec.nkey[0] % BUCKET_COUNT,
            };
            self.bucket_members.entry(bkey).or_default().push(*peer_id);
        }
    }

    /// Select up to `count` outbound peers deterministically by nKey ordering, drawing
    /// from the clearnet and onion pools (separate slot budgets).
    pub fn select_outbound(&self, count: usize, include_onion: bool) -> Vec<PeerRecord> {
        let mut out: Vec<PeerRecord> = self
            .peers
            .values()
            .filter(|r| {
                r.direction == Direction::Outbound && (include_onion || !r.group.is_onion_like())
            })
            .cloned()
            .collect();
        out.sort_by_key(|r| (r.nkey, r.peer_id));
        out.truncate(count);
        out
    }

    pub fn select_onion_outbound(&self, count: usize) -> Vec<PeerRecord> {
        let mut out: Vec<PeerRecord> = self
            .peers
            .values()
            .filter(|r| r.direction == Direction::Outbound && r.group.is_onion_like())
            .cloned()
            .collect();
        out.sort_by_key(|r| (r.nkey, r.peer_id));
        out.truncate(count);
        out
    }

    /// Remove a peer (disconnect) freeing its slot.
    pub fn remove(&mut self, peer_id: &PeerId) {
        self.remove_peer(peer_id);
    }
}

/// Parse a Multiaddr into subnet group + optional IP.
pub fn parse_group(addr: &Multiaddr) -> (NetGroup, Option<IpAddr>) {
    for proto in addr.iter() {
        match proto {
            Protocol::Ip4(v) => {
                let o = v.octets();
                return (NetGroup::Ipv4([o[0], o[1]]), Some(IpAddr::V4(v)));
            }
            Protocol::Ip6(v) => {
                let o = v.octets();
                return (
                    NetGroup::Ipv6([o[0], o[1], o[2], o[3]]),
                    Some(IpAddr::V6(v)),
                );
            }
            Protocol::Onion3(onion) => {
                let bytes = onion.hash();
                let mut g = [0u8; 16];
                g.copy_from_slice(&bytes[..16]);
                return (NetGroup::Onion(g), None);
            }
            Protocol::Onion(addr, port) => {
                let mut g = [0u8; 16];
                let n = addr.len().min(16);
                g[..n].copy_from_slice(&addr[..n]);
                let _ = port;
                return (NetGroup::Onion(g), None);
            }
            Protocol::Memory(v) => {
                let b = v.to_be_bytes();
                return (NetGroup::Other([b[4], b[5], b[6], b[7]]), None);
            }
            _ => {}
        }
    }
    (NetGroup::Other([0; 4]), None)
}

/// Convenience type re-export for constructing IPv6 test addresses.
pub fn v6_addr(first: [u8; 4], rest: [u8; 12]) -> IpAddr {
    let mut o = [0u8; 16];
    o[..4].copy_from_slice(&first);
    o[4..].copy_from_slice(&rest);
    IpAddr::V6(Ipv6Addr::from(o))
}
