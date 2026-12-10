// SPDX-License-Identifier: AGPL-3.0-only
//! The in-memory registry: (kind, tag) → slots → (owner key, blob, last
//! write, expiry). No database: a restart loses everything, and clients
//! write their slots again within minutes (spec 83.4).
//!
//! Peer and pairing slots have one memory (`max_slots`, `max_bytes`).
//! Cards have a pool of their own and intros, letters and receipts another
//! (spec 93.2), so letters can never push out a card, and neither pool can
//! take a peer or pairing slot's place. Inside a pool every order is the
//! order of arrival at this server (a counter), never a time a client
//! wrote.

use crate::proto::{
    Blob, DeleteSlot, ErrorCode, Hex, Kind, LookupAnswer, PutAnswer, PutSlot, Slot, SlotEntry, Tag,
};
use base64::Engine as _;
use std::collections::{BTreeSet, HashMap};
use std::net::IpAddr;
use std::sync::Arc;

/// How many sizes of address group a source is counted in.
pub const LEVELS: usize = 3;

/// Where a write came from, as the groups its address belongs to: for
/// IPv4 the address and its /24, for IPv6 the /64, the /48 and the /32.
/// Each is a nonzero hash; 0 means "no group of this size".
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Source {
    pub groups: [u64; LEVELS],
}

fn group_id(level: u8, family: u8, prefix: &[u8]) -> u64 {
    let mut h = blake3::Hasher::new();
    h.update(&[level, family]);
    h.update(prefix);
    let mut b = [0u8; 8];
    b.copy_from_slice(&h.finalize().as_bytes()[..8]);
    u64::from_le_bytes(b) | 1
}

impl Source {
    /// No address known (a test, a tool): the owner key stands in.
    pub const UNKNOWN: Source = Source {
        groups: [0; LEVELS],
    };

    pub fn of(ip: IpAddr) -> Source {
        let v4 = match ip {
            IpAddr::V4(a) => Some(a),
            IpAddr::V6(a) => a.to_ipv4_mapped(),
        };
        if let Some(a) = v4 {
            let o = a.octets();
            return Source {
                groups: [group_id(0, 4, &o), group_id(1, 4, &o[..3]), 0],
            };
        }
        let IpAddr::V6(a) = ip else {
            return Source::UNKNOWN;
        };
        let o = a.octets();
        Source {
            groups: [
                group_id(0, 6, &o[..8]),
                group_id(1, 6, &o[..6]),
                group_id(2, 6, &o[..4]),
            ],
        }
    }

    /// A source made by hand (tests): one id for each size of group.
    pub fn groups(g: [u64; LEVELS]) -> Source {
        Source { groups: g }
    }

    fn or_owner(self, owner: &[u8; 32]) -> Source {
        if self.groups[0] != 0 {
            return self;
        }
        Source {
            groups: [group_id(0, 0, owner), 0, 0],
        }
    }
}

/// One slot.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SlotData {
    pub owner: [u8; 32],
    /// Shared with in-flight lookup answers so a reader does not take
    /// a second copy of the bytes.
    pub blob: Arc<[u8]>,
    /// The `ts` of the last accepted write (writes must rise). It orders
    /// nothing else: a client chooses it.
    pub ts: u64,
    pub expires: u64,
    /// The address groups the slot is counted against: who wrote it
    /// last, or for a peer or pairing slot written again from an address
    /// without room, where it was counted before.
    pub src: Source,
    /// When the slot first arrived, by this server's counter. A slot
    /// written again keeps it.
    pub arrival: u64,
    /// The bytes it counts for in its pool (at least the pool's floor).
    pub charged: usize,
}

/// One tag of one kind: its slots.
#[derive(Clone, Debug)]
pub struct TagData {
    pub kind: Kind,
    pub slots: HashMap<Slot, SlotData>,
}

/// A tag is kept per kind.
type Key = (Kind, Tag);

/// The two memories of the letter kinds.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Pool {
    /// Contact cards.
    Card,
    /// Intros, letters and receipts.
    Letter,
}

impl Pool {
    pub fn of(kind: Kind) -> Option<Pool> {
        match kind {
            Kind::Card => Some(Pool::Card),
            Kind::LetterIntro | Kind::Letter => Some(Pool::Letter),
            Kind::Peer | Kind::Pair => None,
        }
    }
    fn index(self) -> usize {
        match self {
            Pool::Card => 0,
            Pool::Letter => 1,
        }
    }
}

/// Default memory of the letter pool (intros, letters, receipts).
pub const DEFAULT_MAX_LETTER_BYTES: usize = 128 * 1024 * 1024;
/// Default memory of the card pool.
pub const DEFAULT_MAX_CARD_BYTES: usize = 128 * 1024 * 1024;
/// A card counts for at least this much: a one-device card is about
/// 10 KiB, so every such card weighs the same and tiny blobs cannot
/// multiply the number of cards a share holds.
pub const CARD_FLOOR: usize = 16 * 1024;
/// An intro, a letter or a receipt counts for at least this much.
pub const LETTER_FLOOR: usize = 4 * 1024;

/// A peer or pairing slot counts for at least this much against the share
/// of its address groups. A real peer record is one padded size class:
/// its blob is 70 448 bytes (format-3 record padded to 64 KiB of body,
/// sealed for the rendezvous), whatever addresses it lists, so every
/// honest device counts the same and a refresh never grows.
pub const PEER_FLOOR: usize = 80 * 1024;

/// Counted bytes of peer and pairing slots one address group may write,
/// by size of group ([`Source`]): an address (IPv6 /64) 1024 devices,
/// an IPv4 /24 or IPv6 /48 twice that, an IPv6 /32 four times. A share
/// holds 640 full blobs (128 KiB), ten full tags: the 16 full tags that
/// fill the bytes lookup answers may hold need at least two groups.
pub const PEER_GROUP_SHARE: [usize; LEVELS] =
    [1024 * PEER_FLOOR, 2048 * PEER_FLOOR, 4096 * PEER_FLOOR];

/// The limits of one pool.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PoolLimits {
    /// Counted bytes the pool holds at most.
    pub max_bytes: usize,
    /// Slots the pool holds at most.
    pub max_slots: usize,
    /// Counted bytes of one owner key.
    pub owner_quota: usize,
    /// Counted bytes of one address group, by size of group.
    pub group_quota: [usize; LEVELS],
    /// The least a slot counts for.
    pub floor: usize,
}

impl PoolLimits {
    /// The shares of a pool of `max_bytes`: an owner key and an address
    /// (or IPv6 /64) a sixteenth each, an IPv4 /24 or IPv6 /48 an eighth,
    /// an IPv6 /32 a quarter; never less than four of the largest blob.
    pub fn for_cap(max_bytes: usize, floor: usize, largest_blob: usize) -> PoolLimits {
        let least = 4 * largest_blob.max(floor);
        PoolLimits {
            max_bytes,
            max_slots: max_bytes.checked_div(floor).unwrap_or(usize::MAX).max(1),
            owner_quota: (max_bytes / 16).max(least),
            group_quota: [
                (max_bytes / 16).max(least),
                (max_bytes / 8).max(least),
                (max_bytes / 4).max(least),
            ],
            floor,
        }
    }
}

/// What one owner key or one address group holds in a pool.
#[derive(Debug, Default)]
struct Holder {
    bytes: usize,
    /// The arrivals of its slots: the first is its oldest.
    order: BTreeSet<u64>,
}

#[derive(Debug)]
struct PoolState {
    lim: PoolLimits,
    bytes: usize,
    slots: usize,
    owners: HashMap<[u8; 32], Holder>,
    groups: [HashMap<u64, Holder>; LEVELS],
}

impl PoolState {
    fn new(lim: PoolLimits) -> PoolState {
        PoolState {
            lim,
            bytes: 0,
            slots: 0,
            owners: HashMap::new(),
            groups: Default::default(),
        }
    }

    fn group_bytes(&self, level: usize, id: u64) -> usize {
        self.groups[level].get(&id).map_or(0, |h| h.bytes)
    }

    fn add(&mut self, s: &SlotData) {
        self.bytes += s.charged;
        self.slots += 1;
        let o = self.owners.entry(s.owner).or_default();
        o.bytes += s.charged;
        o.order.insert(s.arrival);
        for (level, id) in s.src.groups.iter().copied().enumerate() {
            if id == 0 {
                continue;
            }
            let h = self.groups[level].entry(id).or_default();
            h.bytes += s.charged;
            h.order.insert(s.arrival);
        }
    }

    fn sub(&mut self, s: &SlotData) {
        self.bytes -= s.charged;
        self.slots -= 1;
        if let Some(o) = self.owners.get_mut(&s.owner) {
            o.bytes -= s.charged;
            o.order.remove(&s.arrival);
            if o.order.is_empty() {
                self.owners.remove(&s.owner);
            }
        }
        for (level, id) in s.src.groups.iter().copied().enumerate() {
            if id == 0 {
                continue;
            }
            let Some(h) = self.groups[level].get_mut(&id) else {
                continue;
            };
            h.bytes -= s.charged;
            h.order.remove(&s.arrival);
            if h.order.is_empty() {
                self.groups[level].remove(&id);
            }
        }
    }
}

/// Every slot the server holds.
#[derive(Debug)]
pub struct Registry {
    tags: HashMap<Key, TagData>,
    /// Arrival → where the slot is.
    by_arrival: HashMap<u64, (Key, Slot)>,
    next_arrival: u64,
    /// Peer and pairing slots, and their bytes.
    slots_total: usize,
    max_slots_total: usize,
    bytes_total: usize,
    max_bytes_total: usize,
    /// Counted bytes of peer and pairing slots per address group, by
    /// size of group (the group a slot is charged to: `SlotData.src`).
    peer_groups: [HashMap<u64, usize>; LEVELS],
    pools: [PoolState; 2],
}

/// Counts for `/health`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Counts {
    pub tags: usize,
    /// Peer and pairing slots.
    pub slots: usize,
    pub pair_offers: usize,
    /// Bytes of the peer and pairing slots.
    pub bytes: usize,
    /// Counted bytes and slots of the letter pool.
    pub letter_bytes: usize,
    pub letter_slots: usize,
    /// Counted bytes and slots of the card pool.
    pub card_bytes: usize,
    pub card_slots: usize,
}

/// A slot taken out while room is made, to put back if the put is refused.
type Undo = Vec<(Key, Slot, SlotData)>;

impl Registry {
    /// `max_slots_total` and `max_bytes_total` bound the peer and pairing
    /// slots; past them a new slot is refused `unavailable`. The card and
    /// letter pools start at their defaults.
    pub fn new(max_slots_total: usize, max_bytes_total: usize) -> Registry {
        Registry {
            tags: HashMap::new(),
            by_arrival: HashMap::new(),
            next_arrival: 1,
            slots_total: 0,
            max_slots_total,
            bytes_total: 0,
            max_bytes_total,
            peer_groups: Default::default(),
            pools: [
                PoolState::new(PoolLimits::for_cap(
                    DEFAULT_MAX_CARD_BYTES,
                    CARD_FLOOR,
                    crate::proto::CARD_BLOB_MAX,
                )),
                PoolState::new(PoolLimits::for_cap(
                    DEFAULT_MAX_LETTER_BYTES,
                    LETTER_FLOOR,
                    crate::proto::LETTER_BLOB_MAX,
                )),
            ],
        }
    }

    /// Set the memory of the letter pool (intros, letters, receipts) with
    /// the default shares.
    pub fn with_letter_cap(self, bytes: usize) -> Registry {
        self.with_pool(
            Pool::Letter,
            PoolLimits::for_cap(bytes, LETTER_FLOOR, crate::proto::LETTER_BLOB_MAX),
        )
    }

    /// Set the memory of the card pool with the default shares.
    pub fn with_card_cap(self, bytes: usize) -> Registry {
        self.with_pool(
            Pool::Card,
            PoolLimits::for_cap(bytes, CARD_FLOOR, crate::proto::CARD_BLOB_MAX),
        )
    }

    /// Set every limit of a pool.
    pub fn with_pool(mut self, pool: Pool, lim: PoolLimits) -> Registry {
        self.pools[pool.index()].lim = lim;
        self
    }

    /// The limits of a pool.
    pub fn pool_limits(&self, pool: Pool) -> PoolLimits {
        self.pools[pool.index()].lim
    }

    /// Counted bytes a group of addresses holds in a pool.
    pub fn group_bytes(&self, pool: Pool, level: usize, id: u64) -> usize {
        self.pools[pool.index()].group_bytes(level, id)
    }

    // ---- the two primitives: every count changes here and nowhere else

    fn attach(&mut self, key: Key, slot: Slot, data: SlotData) {
        match Pool::of(key.0) {
            Some(p) => self.pools[p.index()].add(&data),
            None => {
                self.slots_total += 1;
                self.bytes_total += data.blob.len();
                for (level, id) in data.src.groups.iter().copied().enumerate() {
                    if id != 0 {
                        *self.peer_groups[level].entry(id).or_default() += data.charged;
                    }
                }
            }
        }
        self.by_arrival.insert(data.arrival, (key, slot));
        self.tags
            .entry(key)
            .or_insert_with(|| TagData {
                kind: key.0,
                slots: HashMap::new(),
            })
            .slots
            .insert(slot, data);
    }

    fn detach(&mut self, key: &Key, slot: &Slot) -> Option<SlotData> {
        let t = self.tags.get_mut(key)?;
        let s = t.slots.remove(slot)?;
        if t.slots.is_empty() {
            self.tags.remove(key);
        }
        self.by_arrival.remove(&s.arrival);
        match Pool::of(key.0) {
            Some(p) => self.pools[p.index()].sub(&s),
            None => {
                self.slots_total -= 1;
                self.bytes_total -= s.blob.len();
                for (level, id) in s.src.groups.iter().copied().enumerate() {
                    if id == 0 {
                        continue;
                    }
                    if let Some(b) = self.peer_groups[level].get_mut(&id) {
                        *b -= s.charged;
                        if *b == 0 {
                            self.peer_groups[level].remove(&id);
                        }
                    }
                }
            }
        }
        Some(s)
    }

    /// Take the slot that arrived as `arrival` out, remembering it.
    fn evict(&mut self, arrival: u64, undo: &mut Undo) -> bool {
        let Some((key, slot)) = self.by_arrival.get(&arrival).copied() else {
            return false;
        };
        match self.detach(&key, &slot) {
            Some(s) => {
                undo.push((key, slot, s));
                true
            }
            None => false,
        }
    }

    /// The oldest slot of `owner` in `pool`, of the address group
    /// (`level`, `id`) when one is given.
    fn oldest_of_owner(
        &self,
        pool: Pool,
        owner: &[u8; 32],
        group: Option<(usize, u64)>,
    ) -> Option<u64> {
        let h = self.pools[pool.index()].owners.get(owner)?;
        h.order.iter().copied().find(|a| match group {
            None => true,
            Some((level, id)) => self
                .by_arrival
                .get(a)
                .and_then(|(k, sl)| self.tags.get(k)?.slots.get(sl))
                .is_some_and(|s| s.src.groups[level] == id),
        })
    }

    /// Make room in `pool` for `add` counted bytes of `owner` from `src`.
    ///
    /// 1. An owner over its quota loses its own oldest slots.
    /// 2. An address group over its quota loses the oldest slots **of the
    ///    writing owner** in that group, never another owner's; when that
    ///    is not enough the put is refused.
    /// 3. A full pool, by bytes or by number of slots: the writing owner's
    ///    own oldest slots go; when it has none left, the put is refused.
    ///
    /// So a put never costs another owner a slot, whoever holds how much:
    /// a refusal can be tried again, a slot taken from its owner could be
    /// taken by anyone with a fresh key.
    ///
    /// What was taken out is in `undo`; the caller puts it back when this
    /// answers false.
    fn make_room(
        &mut self,
        pool: Pool,
        owner: &[u8; 32],
        src: Source,
        add: usize,
        undo: &mut Undo,
    ) -> bool {
        let pi = pool.index();
        let lim = self.pools[pi].lim;
        loop {
            let held = self.pools[pi].owners.get(owner).map_or(0, |h| h.bytes);
            if held + add <= lim.owner_quota {
                break;
            }
            let Some(a) = self.oldest_of_owner(pool, owner, None) else {
                return false;
            };
            self.evict(a, undo);
        }
        for (level, id) in src.groups.iter().copied().enumerate() {
            if id == 0 {
                continue;
            }
            while self.pools[pi].group_bytes(level, id) + add > lim.group_quota[level] {
                let Some(a) = self.oldest_of_owner(pool, owner, Some((level, id))) else {
                    return false;
                };
                self.evict(a, undo);
            }
        }
        while self.pools[pi].bytes + add > lim.max_bytes || self.pools[pi].slots >= lim.max_slots {
            let Some(a) = self.oldest_of_owner(pool, owner, None) else {
                return false;
            };
            self.evict(a, undo);
        }
        true
    }

    fn restore(&mut self, undo: Undo) {
        for (key, slot, data) in undo.into_iter().rev() {
            self.attach(key, slot, data);
        }
    }

    fn has_live(&self, key: &Key, now: u64) -> bool {
        self.tags
            .get(key)
            .is_some_and(|t| t.slots.values().any(|s| s.expires > now))
    }

    /// Write a slot from an unknown address: [`Registry::put_from`].
    pub fn put(&mut self, p: &PutSlot, now: u64) -> Result<PutAnswer, ErrorCode> {
        self.put_from(p, now, Source::UNKNOWN)
    }

    /// Check a put (`PutSlot::verify`: version, sizes, tag binding, replay
    /// window, signature) and write it: [`Registry::put_verified`].
    pub fn put_from(&mut self, p: &PutSlot, now: u64, src: Source) -> Result<PutAnswer, ErrorCode> {
        p.verify(now)?;
        self.put_verified(p, now, src)
    }

    /// Write a slot whose put the caller has verified. Put-if-absent for a
    /// new slot (when the tag has room); an existing live slot takes the
    /// write only from its owner key and only with a newer `ts`. An
    /// expired slot counts as absent. A put that is refused changes
    /// nothing: every check that needs no room comes first, and what was
    /// taken out to make room is put back.
    pub fn put_verified(
        &mut self,
        p: &PutSlot,
        now: u64,
        src: Source,
    ) -> Result<PutAnswer, ErrorCode> {
        self.put_prepared(p, Arc::from(p.blob.0.as_slice()), now, src)
    }

    /// [`Registry::put_verified`] with the blob already copied into the
    /// bytes the registry keeps (`blob` must be `p.blob`), so a caller
    /// that holds a lock on the registry does not copy under it.
    pub fn put_prepared(
        &mut self,
        p: &PutSlot,
        blob: Arc<[u8]>,
        now: u64,
        src: Source,
    ) -> Result<PutAnswer, ErrorCode> {
        debug_assert!(blob.as_ref() == p.blob.0.as_slice());
        let expires = now + p.ttl as u64;
        let tag = p.tag.0;
        let slot = p.slot.0;
        let key: Key = (p.kind, tag);
        self.drop_expired_in(&key, now);
        let blob_len = blob.len();
        let existing = self
            .tags
            .get(&key)
            .and_then(|t| t.slots.get(&slot))
            .map(|s| (s.owner, s.ts, s.arrival, s.blob.len()));
        if let Some((owner, ts, _, _)) = existing {
            if owner != p.owner.0 {
                return Err(ErrorCode::NotOwner);
            }
            if p.ts <= ts {
                return Err(ErrorCode::Stale);
            }
        }
        let created = existing.is_none();
        let tag_len = self.tags.get(&key).map_or(0, |t| t.slots.len());
        let tag_full = created && tag_len >= p.kind.slots_max();
        if tag_full && !p.kind.evicts_oldest() {
            return Err(ErrorCode::TagFull);
        }
        let Some(pool) = Pool::of(p.kind) else {
            // Peer and pairing slots: one memory, nothing is ever evicted.
            let old_len = existing.map_or(0, |e| e.3);
            if (created && self.slots_total >= self.max_slots_total)
                || self.bytes_total - old_len + blob_len > self.max_bytes_total
            {
                return Err(ErrorCode::Unavailable);
            }
            // Each address group writes up to its share. A slot written
            // again by its owner is charged where it was when the new
            // address has no room (a device that roamed keeps its slot);
            // only growth past what it was charged needs room.
            let charged = blob_len.max(PEER_FLOOR);
            let old = self
                .tags
                .get(&key)
                .and_then(|t| t.slots.get(&slot))
                .map(|s| (s.src, s.charged));
            let src = if self.peer_share_fits(src, charged, old) {
                src
            } else {
                match old {
                    Some((was, c)) if charged <= c || self.peer_share_fits(was, charged, old) => {
                        was
                    }
                    _ => return Err(ErrorCode::Full),
                }
            };
            let arrival = match self.detach(&key, &slot) {
                Some(old) => old.arrival,
                None => self.arrival(),
            };
            self.attach(
                key,
                slot,
                SlotData {
                    owner: p.owner.0,
                    blob,
                    ts: p.ts,
                    expires,
                    src,
                    arrival,
                    charged,
                },
            );
            return Ok(PutAnswer { expires, created });
        };
        // A pooled slot.
        let src = src.or_owner(&p.owner.0);
        let lim = self.pools[pool.index()].lim;
        let charged = blob_len.max(lim.floor);
        let over_group = src
            .groups
            .iter()
            .enumerate()
            .any(|(level, id)| *id != 0 && charged > lim.group_quota[level]);
        if charged > lim.owner_quota || charged > lim.max_bytes || over_group {
            return Err(ErrorCode::Full);
        }
        let mut undo: Undo = Vec::new();
        let arrival = match existing {
            Some((_, _, arrival, _)) => {
                // Written again: the old bytes go, the place in the order
                // of arrival stays.
                self.evict(arrival, &mut undo);
                arrival
            }
            None => self.arrival(),
        };
        if tag_full {
            let oldest = self
                .tags
                .get(&key)
                .and_then(|t| t.slots.values().map(|s| s.arrival).min());
            if let Some(a) = oldest {
                self.evict(a, &mut undo);
            }
        }
        if !self.make_room(pool, &p.owner.0, src, charged, &mut undo) {
            self.restore(undo);
            return Err(ErrorCode::Full);
        }
        self.attach(
            key,
            slot,
            SlotData {
                owner: p.owner.0,
                blob,
                ts: p.ts,
                expires,
                src,
                arrival,
                charged,
            },
        );
        Ok(PutAnswer { expires, created })
    }

    /// Whether every group of `src` has room for a peer or pairing slot
    /// that counts `charged`, when the slot written over (`old`: where it
    /// is charged, and how much) no longer counts.
    fn peer_share_fits(&self, src: Source, charged: usize, old: Option<(Source, usize)>) -> bool {
        src.groups.iter().copied().enumerate().all(|(level, id)| {
            if id == 0 {
                return true;
            }
            let mut held = self.peer_groups[level].get(&id).copied().unwrap_or(0);
            if let Some((was, c)) = old {
                if was.groups[level] == id {
                    held -= c;
                }
            }
            held + charged <= PEER_GROUP_SHARE[level]
        })
    }

    /// Counted bytes of peer and pairing slots an address group holds.
    pub fn peer_group_bytes(&self, level: usize, id: u64) -> usize {
        self.peer_groups[level].get(&id).copied().unwrap_or(0)
    }

    fn arrival(&mut self) -> u64 {
        let a = self.next_arrival;
        self.next_arrival += 1;
        a
    }

    /// Remove a slot of the kind the request names: signed by its owner,
    /// inside the replay window, and not older than the slot's last write.
    pub fn delete(&mut self, d: &DeleteSlot, now: u64) -> Result<(), ErrorCode> {
        d.verify(now)?;
        let key: Key = (d.kind, d.tag.0);
        self.drop_expired_in(&key, now);
        let Some(s) = self.tags.get(&key).and_then(|t| t.slots.get(&d.slot.0)) else {
            return Err(ErrorCode::NotFound);
        };
        if s.owner != d.owner.0 {
            return Err(ErrorCode::NotOwner);
        }
        if d.ts < s.ts {
            return Err(ErrorCode::Stale);
        }
        self.detach(&key, &d.slot.0);
        Ok(())
    }

    /// Every live slot of one kind under a tag; nothing (not an error) for
    /// an unknown tag. The blobs are the registry's own bytes (`Arc`
    /// clones), not copies. Slots of another kind under the same tag are
    /// never part of the answer.
    pub fn lookup_snap(&self, kind: Kind, tag: &Tag, now: u64) -> LookupSnap {
        let mut slots: Vec<LookupSlot> = self
            .tags
            .get(&(kind, *tag))
            .into_iter()
            .flat_map(|t| t.slots.iter())
            .filter(|(_, s)| s.expires > now)
            .map(|(id, s)| LookupSlot {
                slot: *id,
                ts: s.ts,
                expires: s.expires,
                blob: Arc::clone(&s.blob),
            })
            .collect();
        slots.sort_by_key(|e| e.slot);
        LookupSnap { kind, slots }
    }

    /// Every live slot of one kind under a tag.
    pub fn lookup(&self, kind: Kind, tag: &Tag, now: u64) -> LookupAnswer {
        let snap = self.lookup_snap(kind, tag, now);
        LookupAnswer {
            kind,
            slots: snap
                .slots
                .into_iter()
                .map(|s| SlotEntry {
                    slot: Hex(s.slot),
                    ts: s.ts,
                    expires: s.expires,
                    blob: Blob(s.blob.as_ref().to_vec()),
                })
                .collect(),
        }
    }

    /// The owner key of a live slot of `kind`.
    pub fn owner(&self, kind: Kind, tag: &Tag, slot: &Slot, now: u64) -> Option<[u8; 32]> {
        self.tags
            .get(&(kind, *tag))?
            .slots
            .get(slot)
            .filter(|s| s.expires > now)
            .map(|s| s.owner)
    }

    /// Whether a tag of `kind` has a live slot.
    pub fn exists(&self, kind: Kind, tag: &Tag, now: u64) -> bool {
        self.has_live(&(kind, *tag), now)
    }

    fn drop_expired_in(&mut self, key: &Key, now: u64) {
        let gone: Vec<Slot> = match self.tags.get(key) {
            Some(t) => t
                .slots
                .iter()
                .filter(|(_, s)| s.expires <= now)
                .map(|(k, _)| *k)
                .collect(),
            None => return,
        };
        for sl in gone {
            self.detach(key, &sl);
        }
    }

    /// Drop every expired slot (and empty tags); returns how many went.
    pub fn expire(&mut self, now: u64) -> usize {
        let before = self.by_arrival.len();
        let keys: Vec<Key> = self.tags.keys().copied().collect();
        for k in keys {
            self.drop_expired_in(&k, now);
        }
        before - self.by_arrival.len()
    }

    pub fn counts(&self) -> Counts {
        let card = &self.pools[Pool::Card.index()];
        let letter = &self.pools[Pool::Letter.index()];
        Counts {
            tags: self.tags.len(),
            slots: self.slots_total,
            pair_offers: self.tags.keys().filter(|k| k.0 == Kind::Pair).count(),
            bytes: self.bytes_total,
            letter_bytes: letter.bytes,
            letter_slots: letter.slots,
            card_bytes: card.bytes,
            card_slots: card.slots,
        }
    }

    /// Every count again from the slots themselves, compared with the
    /// running ones (tests).
    #[cfg(test)]
    fn check_counts(&self) {
        let mut slots = 0;
        let mut bytes = 0;
        let mut pool_bytes = [0usize; 2];
        let mut pool_slots = [0usize; 2];
        // What every owner and every address group holds, from the slots.
        let mut owners: [HashMap<[u8; 32], (usize, usize)>; 2] = Default::default();
        let mut groups: [[HashMap<u64, (usize, usize)>; LEVELS]; 2] = Default::default();
        let mut peer_groups: [HashMap<u64, usize>; LEVELS] = Default::default();
        for (k, t) in &self.tags {
            assert!(!t.slots.is_empty(), "an empty tag is kept");
            for s in t.slots.values() {
                assert!(self.by_arrival.contains_key(&s.arrival));
                match Pool::of(k.0) {
                    Some(p) => {
                        pool_bytes[p.index()] += s.charged;
                        pool_slots[p.index()] += 1;
                        let o = owners[p.index()].entry(s.owner).or_default();
                        *o = (o.0 + s.charged, o.1 + 1);
                        for (level, id) in s.src.groups.iter().enumerate() {
                            if *id != 0 {
                                let g = groups[p.index()][level].entry(*id).or_default();
                                *g = (g.0 + s.charged, g.1 + 1);
                            }
                        }
                    }
                    None => {
                        slots += 1;
                        bytes += s.blob.len();
                        assert_eq!(s.charged, s.blob.len().max(PEER_FLOOR));
                        for (level, id) in s.src.groups.iter().enumerate() {
                            if *id != 0 {
                                *peer_groups[level].entry(*id).or_default() += s.charged;
                            }
                        }
                    }
                }
            }
        }
        assert_eq!((slots, bytes), (self.slots_total, self.bytes_total));
        assert_eq!(peer_groups, self.peer_groups, "peer bytes of each group");
        for (i, ps) in self.pools.iter().enumerate() {
            assert_eq!((pool_bytes[i], pool_slots[i]), (ps.bytes, ps.slots));
            let held = |m: &HashMap<_, Holder>| -> HashMap<_, (usize, usize)> {
                m.iter()
                    .map(|(k, h)| (*k, (h.bytes, h.order.len())))
                    .collect()
            };
            let kept: HashMap<[u8; 32], (usize, usize)> = ps
                .owners
                .iter()
                .map(|(k, h)| (*k, (h.bytes, h.order.len())))
                .collect();
            assert_eq!(kept, owners[i], "what each owner holds");
            for level in 0..LEVELS {
                assert_eq!(
                    held(&ps.groups[level]),
                    groups[i][level],
                    "groups of size {level}"
                );
            }
        }
    }
}

/// One live slot as a lookup will send it. `blob` is the registry's copy.
#[derive(Clone, Debug)]
pub struct LookupSlot {
    pub slot: Slot,
    pub ts: u64,
    pub expires: u64,
    pub blob: Arc<[u8]>,
}

/// A lookup answer without the JSON built yet.
#[derive(Clone, Debug)]
pub struct LookupSnap {
    pub kind: Kind,
    pub slots: Vec<LookupSlot>,
}

/// Largest piece of lookup JSON held while it is written out. A full tag
/// is about 11 MiB on the wire; one request must not allocate that.
pub const LOOKUP_JSON_CHUNK: usize = 16 * 1024;

/// Same alphabet [`crate::proto::Blob`] serializes with.
const B64: base64::engine::GeneralPurpose = base64::engine::general_purpose::URL_SAFE_NO_PAD;

/// Writes the JSON `serde_json` would produce for [`LookupAnswer`], one
/// bounded chunk at a time. The blob bytes are base64-encoded straight
/// into the chunk; they are not copied into one string first.
pub struct LookupEncoder {
    slots: Vec<LookupSlot>,
    index: usize,
    phase: Phase,
    fixed: String,
    fixed_at: usize,
    raw_at: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    Prologue,
    SlotHead,
    Blob,
    SlotTail,
    Comma,
    Tail,
    Done,
}

impl LookupEncoder {
    pub fn from_snap(snap: LookupSnap) -> LookupEncoder {
        LookupEncoder {
            slots: snap.slots,
            index: 0,
            phase: Phase::Prologue,
            fixed: prologue(snap.kind),
            fixed_at: 0,
            raw_at: 0,
        }
    }

    /// The next piece of the answer, or `None` when it is finished.
    /// Every piece is at most [`LOOKUP_JSON_CHUNK`] bytes.
    pub fn next_chunk(&mut self) -> Option<Vec<u8>> {
        if self.phase == Phase::Done {
            return None;
        }
        let mut buf = Vec::with_capacity(LOOKUP_JSON_CHUNK);
        loop {
            if self.phase == Phase::Done || buf.len() >= LOOKUP_JSON_CHUNK {
                break;
            }
            match self.phase {
                Phase::Blob => match self.write_blob(&mut buf) {
                    BlobWrite::NeedRoom => break,
                    BlobWrite::Wrote => {}
                    BlobWrite::Finished => {
                        // Close the blob string and the slot object.
                        self.phase = Phase::SlotTail;
                        self.fixed = "\"}".to_string();
                        self.fixed_at = 0;
                    }
                },
                Phase::Done => break,
                Phase::Prologue
                | Phase::SlotHead
                | Phase::SlotTail
                | Phase::Comma
                | Phase::Tail => {
                    if !self.copy_fixed(&mut buf) {
                        break;
                    }
                    self.advance_after_fixed();
                }
            }
        }
        if buf.is_empty() {
            self.phase = Phase::Done;
            None
        } else {
            Some(buf)
        }
    }

    fn copy_fixed(&mut self, buf: &mut Vec<u8>) -> bool {
        let bytes = self.fixed.as_bytes();
        let room = LOOKUP_JSON_CHUNK - buf.len();
        let left = bytes.len().saturating_sub(self.fixed_at);
        let n = room.min(left);
        buf.extend_from_slice(&bytes[self.fixed_at..self.fixed_at + n]);
        self.fixed_at += n;
        self.fixed_at >= bytes.len()
    }

    fn advance_after_fixed(&mut self) {
        match self.phase {
            Phase::Prologue => {
                if self.slots.is_empty() {
                    self.phase = Phase::Tail;
                    self.fixed = "]}".to_string();
                    self.fixed_at = 0;
                } else {
                    self.begin_slot();
                }
            }
            Phase::SlotHead => {
                self.phase = Phase::Blob;
                self.raw_at = 0;
            }
            Phase::SlotTail => {
                self.index += 1;
                if self.index < self.slots.len() {
                    self.phase = Phase::Comma;
                    self.fixed = ",".to_string();
                    self.fixed_at = 0;
                } else {
                    self.phase = Phase::Tail;
                    self.fixed = "]}".to_string();
                    self.fixed_at = 0;
                }
            }
            Phase::Comma => self.begin_slot(),
            Phase::Tail => self.phase = Phase::Done,
            Phase::Blob | Phase::Done => {}
        }
    }

    fn begin_slot(&mut self) {
        let s = &self.slots[self.index];
        self.fixed = format!(
            "{{\"slot\":\"{}\",\"ts\":{},\"expires\":{},\"blob\":\"",
            hex::encode(s.slot),
            s.ts,
            s.expires
        );
        self.fixed_at = 0;
        self.phase = Phase::SlotHead;
    }

    fn write_blob(&mut self, buf: &mut Vec<u8>) -> BlobWrite {
        let blob = &self.slots[self.index].blob;
        if self.raw_at >= blob.len() {
            return BlobWrite::Finished;
        }
        let left = blob.len() - self.raw_at;
        let room = LOOKUP_JSON_CHUNK - buf.len();
        let n = bytes_that_fit(left, room);
        if n == 0 {
            return BlobWrite::NeedRoom;
        }
        let start = buf.len();
        let out_len = b64_len(n);
        buf.resize(start + out_len, 0);
        let wrote = B64
            .encode_slice(&blob[self.raw_at..self.raw_at + n], &mut buf[start..])
            .expect("base64 output length");
        debug_assert_eq!(wrote, out_len);
        if wrote != out_len {
            buf.truncate(start + wrote);
        }
        self.raw_at += n;
        if self.raw_at == blob.len() {
            BlobWrite::Finished
        } else {
            BlobWrite::Wrote
        }
    }
}

enum BlobWrite {
    NeedRoom,
    Wrote,
    Finished,
}

fn prologue(kind: Kind) -> String {
    let k = match kind {
        Kind::Peer => "peer",
        Kind::Pair => "pair",
        Kind::Card => "card",
        Kind::LetterIntro => "letter_intro",
        Kind::Letter => "letter",
    };
    format!("{{\"kind\":\"{k}\",\"slots\":[")
}

/// Base64url (no padding) length of `n` raw bytes.
fn b64_len(n: usize) -> usize {
    match n % 3 {
        0 => n / 3 * 4,
        1 => n / 3 * 4 + 2,
        _ => n / 3 * 4 + 3,
    }
}

/// How many raw bytes of a blob fit in `room` output bytes without
/// splitting a 3-byte group, unless that finishes the blob.
fn bytes_that_fit(left: usize, room: usize) -> usize {
    if left == 0 || room == 0 {
        return 0;
    }
    if b64_len(left) <= room {
        return left;
    }
    let groups = room / 4;
    (groups * 3).min(left - left % 3)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proto::{PAIR_SLOT, PAIR_TTL_MAX};
    use ed25519_dalek::SigningKey;

    const NOW: u64 = 1_800_000_000;

    fn key(n: u8) -> SigningKey {
        SigningKey::from_bytes(&[n; 32])
    }

    fn put(kind: Kind, tag: u8, slot: u8, k: &SigningKey, ts: u64, ttl: u32) -> PutSlot {
        let s = if kind == Kind::Pair {
            PAIR_SLOT
        } else {
            [slot; 16]
        };
        PutSlot::sign(kind, [tag; 16], s, k, ts, ttl, vec![slot; 10])
    }

    fn reg() -> Registry {
        Registry::new(1000, 1 << 20)
    }

    #[test]
    fn first_writer_owns_the_slot_and_later_writes_must_be_newer() {
        let mut r = reg();
        let a = r
            .put(&put(Kind::Peer, 1, 1, &key(1), NOW, 100), NOW)
            .unwrap();
        assert!(a.created);
        assert_eq!(a.expires, NOW + 100);
        // Another key cannot take or overwrite it.
        assert_eq!(
            r.put(&put(Kind::Peer, 1, 1, &key(2), NOW + 1, 100), NOW + 1),
            Err(ErrorCode::NotOwner)
        );
        // The owner again, but not newer: a replay.
        assert_eq!(
            r.put(&put(Kind::Peer, 1, 1, &key(1), NOW, 100), NOW + 1),
            Err(ErrorCode::Stale)
        );
        let b = r
            .put(&put(Kind::Peer, 1, 1, &key(1), NOW + 2, 100), NOW + 2)
            .unwrap();
        assert!(!b.created);
        assert_eq!(
            r.owner(Kind::Peer, &[1; 16], &[1; 16], NOW + 2),
            Some(crate::proto::owner_id_of(&key(1)))
        );
        assert_eq!(r.counts().slots, 1);
    }

    #[test]
    fn slots_expire_and_then_anyone_may_take_them() {
        let mut r = reg();
        r.put(&put(Kind::Peer, 1, 1, &key(1), NOW, 100), NOW)
            .unwrap();
        assert_eq!(r.lookup(Kind::Peer, &[1; 16], NOW + 99).slots.len(), 1);
        assert!(r.lookup(Kind::Peer, &[1; 16], NOW + 100).slots.is_empty());
        assert_eq!(r.owner(Kind::Peer, &[1; 16], &[1; 16], NOW + 100), None);
        let a = r
            .put(&put(Kind::Peer, 1, 1, &key(2), NOW + 101, 100), NOW + 101)
            .unwrap();
        assert!(a.created);
        assert_eq!(r.expire(NOW + 1000), 1);
        assert_eq!(r.counts(), Counts::default());
    }

    #[test]
    fn a_tag_is_bounded_and_keeps_its_kind() {
        let mut r = reg();
        for i in 0..crate::proto::MAX_SLOTS_PER_TAG as u8 {
            r.put(&put(Kind::Peer, 1, i, &key(i), NOW, 100), NOW)
                .unwrap();
        }
        assert_eq!(
            r.put(&put(Kind::Peer, 1, 200, &key(200), NOW, 100), NOW),
            Err(ErrorCode::TagFull)
        );
        // Tags are kept per kind: a pairing offer under the same tag name
        // is a tag of its own, and one pairing tag holds one offer.
        r.put(&put(Kind::Pair, 1, 0, &key(9), NOW, 60), NOW)
            .unwrap();
        assert!(r.exists(Kind::Peer, &[1; 16], NOW) && r.exists(Kind::Pair, &[1; 16], NOW));
        assert_eq!(r.lookup(Kind::Peer, &[1; 16], NOW).slots.len(), 64);
        assert_eq!(r.lookup(Kind::Pair, &[1; 16], NOW).slots.len(), 1);
        r.put(&put(Kind::Pair, 2, 0, &key(9), NOW, PAIR_TTL_MAX), NOW)
            .unwrap();
        assert_eq!(
            r.put(&put(Kind::Pair, 2, 0, &key(10), NOW, 60), NOW),
            Err(ErrorCode::NotOwner)
        );
        assert!(r.exists(Kind::Pair, &[2; 16], NOW) && !r.exists(Kind::Peer, &[2; 16], NOW));
        assert_eq!(r.counts().pair_offers, 2);
    }

    #[test]
    fn memory_caps_refuse_new_slots() {
        let mut r = Registry::new(2, 1 << 20);
        r.put(&put(Kind::Peer, 1, 1, &key(1), NOW, 100), NOW)
            .unwrap();
        r.put(&put(Kind::Peer, 2, 1, &key(1), NOW, 100), NOW)
            .unwrap();
        assert_eq!(
            r.put(&put(Kind::Peer, 3, 1, &key(1), NOW, 100), NOW),
            Err(ErrorCode::Unavailable)
        );
        let mut small = Registry::new(100, 15);
        small
            .put(&put(Kind::Peer, 1, 1, &key(1), NOW, 100), NOW)
            .unwrap();
        assert_eq!(
            small.put(&put(Kind::Peer, 1, 2, &key(1), NOW, 100), NOW),
            Err(ErrorCode::Unavailable)
        );
    }

    #[test]
    fn only_the_owner_deletes() {
        let mut r = reg();
        r.put(&put(Kind::Pair, 3, 0, &key(1), NOW, 60), NOW)
            .unwrap();
        let wrong = DeleteSlot::sign(Kind::Pair, [3; 16], PAIR_SLOT, &key(2), NOW + 1);
        assert_eq!(r.delete(&wrong, NOW + 1), Err(ErrorCode::NotOwner));
        let old = DeleteSlot::sign(Kind::Pair, [3; 16], PAIR_SLOT, &key(1), NOW - 1);
        assert_eq!(r.delete(&old, NOW + 1), Err(ErrorCode::Stale));
        let ok = DeleteSlot::sign(Kind::Pair, [3; 16], PAIR_SLOT, &key(1), NOW + 1);
        r.delete(&ok, NOW + 1).unwrap();
        assert_eq!(r.delete(&ok, NOW + 1), Err(ErrorCode::NotFound));
        assert_eq!(r.counts(), Counts::default());
    }

    #[test]
    fn forged_puts_never_reach_the_registry() {
        let mut r = reg();
        let mut p = put(Kind::Peer, 1, 1, &key(1), NOW, 100);
        p.blob.0[0] ^= 1;
        assert_eq!(r.put(&p, NOW), Err(ErrorCode::BadSignature));
        assert_eq!(r.counts().slots, 0);
    }

    #[test]
    fn a_lookup_answer_is_written_in_bounded_chunks() {
        let mut r = Registry::new(64, 64 * crate::proto::MAX_BLOB);
        let k = key(1);
        // Out of order, and lengths that hit every base64 group, including
        // one blob larger than a chunk (a full tag is the same writer).
        let specs: &[(u8, usize)] = &[
            (5, 0),
            (1, crate::proto::MAX_BLOB),
            (3, 1),
            (2, 2),
            (4, 4),
            (6, 5),
        ];
        for (slot, n) in specs {
            r.put(
                &PutSlot::sign(
                    Kind::Peer,
                    [9; 16],
                    [*slot; 16],
                    &k,
                    NOW + u64::from(*slot),
                    100,
                    vec![*slot; *n],
                ),
                NOW,
            )
            .unwrap();
        }
        let expect = serde_json::to_string(&r.lookup(Kind::Peer, &[9; 16], NOW)).unwrap();
        assert!(
            expect.len() > LOOKUP_JSON_CHUNK,
            "the fixture must span more than one chunk"
        );
        let mut enc = LookupEncoder::from_snap(r.lookup_snap(Kind::Peer, &[9; 16], NOW));
        let mut got = Vec::new();
        let mut chunks = 0usize;
        while let Some(c) = enc.next_chunk() {
            assert!(!c.is_empty());
            assert!(c.len() <= LOOKUP_JSON_CHUNK, "{}", c.len());
            got.extend_from_slice(&c);
            chunks += 1;
        }
        assert!(chunks > 1, "a max blob was not split");
        assert!(enc.next_chunk().is_none());
        assert_eq!(String::from_utf8(got).unwrap(), expect);

        // Unknown tag, and a pairing tag: same bytes as serde, one small chunk.
        let empty = Registry::new(4, 1000);
        let expect = serde_json::to_string(&empty.lookup(Kind::Peer, &[1; 16], NOW)).unwrap();
        let mut enc = LookupEncoder::from_snap(empty.lookup_snap(Kind::Peer, &[1; 16], NOW));
        let one = enc.next_chunk().unwrap();
        assert!(one.len() <= LOOKUP_JSON_CHUNK);
        assert!(enc.next_chunk().is_none());
        assert_eq!(String::from_utf8(one).unwrap(), expect);

        let mut pair = Registry::new(4, 1000);
        pair.put(&put(Kind::Pair, 2, 0, &key(9), NOW, 60), NOW)
            .unwrap();
        let expect = serde_json::to_string(&pair.lookup(Kind::Pair, &[2; 16], NOW)).unwrap();
        let mut enc = LookupEncoder::from_snap(pair.lookup_snap(Kind::Pair, &[2; 16], NOW));
        let mut got = Vec::new();
        while let Some(c) = enc.next_chunk() {
            assert!(c.len() <= LOOKUP_JSON_CHUNK);
            got.extend_from_slice(&c);
        }
        assert_eq!(String::from_utf8(got).unwrap(), expect);
    }

    // ---- cards, intros and letters: pools, quotas, order of arrival

    /// A key for each number (tests need more than 256 of them).
    fn keyn(n: u32) -> SigningKey {
        let mut b = [0x5a; 32];
        b[..4].copy_from_slice(&n.to_le_bytes());
        SigningKey::from_bytes(&b)
    }

    fn tag_of(k: &SigningKey) -> Tag {
        crate::proto::bound_tag(&crate::proto::owner_id_of(k))
    }

    /// A put of a bound kind under the tag its owner key binds.
    fn bound(kind: Kind, k: &SigningKey, slot: u8, ts: u64, blob: Vec<u8>) -> PutSlot {
        let slot = if kind == Kind::Card {
            PAIR_SLOT
        } else {
            [slot; 16]
        };
        PutSlot::sign(kind, tag_of(k), slot, k, ts, 600, blob)
    }

    fn letter(k: &SigningKey, slot: u8, len: usize) -> PutSlot {
        bound(Kind::Letter, k, slot, NOW, vec![slot; len])
    }

    fn intro(tag: Tag, slot: u8, k: &SigningKey, ts: u64, len: usize) -> PutSlot {
        PutSlot::sign(
            Kind::LetterIntro,
            tag,
            [slot; 16],
            k,
            ts,
            600,
            vec![slot; len],
        )
    }

    /// A source with a group of its own at every size.
    fn alone(n: u64) -> Source {
        Source::groups([n, 1000 + n, 2000 + n])
    }

    fn lim(max_bytes: usize, owner: usize, groups: [usize; LEVELS], floor: usize) -> PoolLimits {
        PoolLimits {
            max_bytes,
            max_slots: 10_000,
            owner_quota: owner,
            group_quota: groups,
            floor,
        }
    }

    fn letters_reg(l: PoolLimits) -> Registry {
        Registry::new(1000, 1 << 20).with_pool(Pool::Letter, l)
    }

    fn held(r: &Registry, k: &SigningKey) -> usize {
        r.lookup(Kind::Letter, &tag_of(k), NOW + 1).slots.len()
    }

    #[test]
    fn a_source_is_counted_by_address_and_by_the_networks_around_it() {
        let ip = |s: &str| Source::of(s.parse().unwrap());
        // IPv6: the /64, the /48 and the /32.
        let a = ip("2001:db8:1:1::10");
        let same64 = ip("2001:db8:1:1:ffff::1");
        let same48 = ip("2001:db8:1:2::10");
        let same32 = ip("2001:db8:2:1::10");
        let other = ip("3fff:0:1:1::10");
        assert_eq!(a, same64);
        assert_ne!(a.groups[0], same48.groups[0]);
        assert_eq!(a.groups[1], same48.groups[1]);
        assert_ne!(a.groups[1], same32.groups[1]);
        assert_eq!(a.groups[2], same32.groups[2]);
        assert!((0..LEVELS).all(|l| a.groups[l] != other.groups[l]));
        // IPv4: the address and its /24; no third group.
        let v4 = ip("192.0.2.7");
        let v4n = ip("192.0.2.8");
        assert_ne!(v4.groups[0], v4n.groups[0]);
        assert_eq!(v4.groups[1], v4n.groups[1]);
        assert_eq!(v4.groups[2], 0);
        assert_ne!(v4.groups[1], ip("198.51.100.7").groups[1]);
        // A mapped IPv4 address is that IPv4 address.
        assert_eq!(ip("::ffff:192.0.2.7"), v4);
        assert!(a.groups.iter().chain(&v4.groups[..2]).all(|g| *g != 0));
    }

    #[test]
    fn letter_tags_are_bound_to_their_owner_and_capped() {
        let mut r = reg();
        let k = key(1);
        // The owner fills its own tag up to 16 slots, then it is full.
        for n in 0..16u8 {
            r.put(&letter(&k, n, 100), NOW).unwrap();
        }
        let before = r.counts();
        assert_eq!(r.put(&letter(&k, 99, 100), NOW), Err(ErrorCode::TagFull));
        assert_eq!(r.counts(), before, "a refused put changes nothing");
        // Nobody else can write under it, even knowing the tag.
        let stranger = PutSlot::sign(
            Kind::Letter,
            tag_of(&k),
            [77; 16],
            &key(2),
            NOW,
            600,
            vec![1; 10],
        );
        assert_eq!(r.put(&stranger, NOW), Err(ErrorCode::BadRequest));
        // A blob over the kind's cap is too large, a card has one slot.
        let big = bound(
            Kind::Letter,
            &key(3),
            1,
            NOW,
            vec![0; crate::proto::LETTER_BLOB_MAX + 1],
        );
        assert_eq!(r.put(&big, NOW), Err(ErrorCode::TooLarge));
        let big = bound(
            Kind::Card,
            &key(4),
            1,
            NOW,
            vec![0; crate::proto::CARD_BLOB_MAX + 1],
        );
        assert_eq!(r.put(&big, NOW), Err(ErrorCode::TooLarge));
        r.put(&bound(Kind::Card, &key(4), 0, NOW, vec![1; 100]), NOW)
            .unwrap();
        let two = PutSlot::sign(
            Kind::Card,
            tag_of(&key(4)),
            [5; 16],
            &key(4),
            NOW,
            600,
            vec![1; 10],
        );
        assert_eq!(r.put(&two, NOW), Err(ErrorCode::BadRequest));
        r.check_counts();
    }

    #[test]
    fn a_slot_of_one_kind_never_stands_in_for_another_under_the_same_tag() {
        let mut r = reg();
        // The victim: a card, a peer slot and a pairing offer.
        let card_key = key(1);
        let card_tag = tag_of(&card_key);
        r.put(&bound(Kind::Card, &card_key, 0, NOW, vec![1; 100]), NOW)
            .unwrap();
        let peer_tag = [0x21; 16];
        r.put(
            &PutSlot::sign(
                Kind::Peer,
                peer_tag,
                [1; 16],
                &key(2),
                NOW,
                100,
                vec![2; 10],
            ),
            NOW,
        )
        .unwrap();
        let pair_tag = [0x22; 16];
        r.put(
            &PutSlot::sign(
                Kind::Pair,
                pair_tag,
                PAIR_SLOT,
                &key(3),
                NOW,
                60,
                vec![3; 10],
            ),
            NOW,
        )
        .unwrap();
        // The attacker writes an intro (any tag, any slot id, any key)
        // under each of those tags, with the victim's slot id.
        let bad = key(66);
        for (tag, slot) in [
            (card_tag, PAIR_SLOT),
            (peer_tag, [1; 16]),
            (pair_tag, PAIR_SLOT),
        ] {
            r.put(
                &PutSlot::sign(Kind::LetterIntro, tag, slot, &bad, NOW, 600, vec![9; 50]),
                NOW,
            )
            .unwrap();
        }
        // Every lookup answers only the kind asked for.
        for (kind, tag, blob) in [
            (Kind::Card, card_tag, vec![1u8; 100]),
            (Kind::Peer, peer_tag, vec![2; 10]),
            (Kind::Pair, pair_tag, vec![3; 10]),
        ] {
            let a = r.lookup(kind, &tag, NOW);
            assert_eq!(a.kind, kind);
            assert_eq!(a.slots.len(), 1, "{kind:?}");
            assert_eq!(a.slots[0].blob.0, blob, "{kind:?}");
            let i = r.lookup(Kind::LetterIntro, &tag, NOW);
            assert_eq!((i.kind, i.slots.len()), (Kind::LetterIntro, 1));
            assert_eq!(i.slots[0].blob.0, vec![9; 50]);
        }
        // The owner of a slot is the owner of the slot of that kind.
        assert_eq!(
            r.owner(Kind::Peer, &peer_tag, &[1; 16], NOW),
            Some(crate::proto::owner_id_of(&key(2)))
        );
        assert_eq!(
            r.owner(Kind::LetterIntro, &peer_tag, &[1; 16], NOW),
            Some(crate::proto::owner_id_of(&bad))
        );
        // A kind with nothing under the tag has nothing, whatever else is.
        assert!(!r.exists(Kind::Pair, &peer_tag, NOW));
        assert!(r.lookup(Kind::Letter, &card_tag, NOW).slots.is_empty());
        // A delete names its kind: the attacker cannot delete the card
        // with its intro key, and the card's owner still can.
        let d = DeleteSlot::sign(Kind::Card, card_tag, PAIR_SLOT, &bad, NOW + 1);
        assert_eq!(r.delete(&d, NOW + 1), Err(ErrorCode::NotOwner));
        let d = DeleteSlot::sign(Kind::Card, card_tag, PAIR_SLOT, &card_key, NOW + 1);
        r.delete(&d, NOW + 1).unwrap();
        assert_eq!(r.lookup(Kind::LetterIntro, &card_tag, NOW).slots.len(), 1);
        // ... and a delete of one kind is not a delete of the other.
        let d = DeleteSlot::sign(Kind::Peer, peer_tag, [1; 16], &bad, NOW + 1);
        assert_eq!(r.delete(&d, NOW + 1), Err(ErrorCode::NotOwner));
        let d = DeleteSlot::sign(Kind::LetterIntro, peer_tag, [1; 16], &bad, NOW + 1);
        r.delete(&d, NOW + 1).unwrap();
        assert_eq!(r.lookup(Kind::Peer, &peer_tag, NOW).slots.len(), 1);
        r.check_counts();
    }

    #[test]
    fn a_full_intro_tag_gives_up_its_first_arrival_whatever_time_the_writers_claim() {
        let mut r = reg();
        let tag = [0x44; 16];
        let n = crate::proto::INTRO_SLOTS_MAX as u8;
        // A flood fills the tag, every slot stamped in the future (as far
        // as the replay window allows, less what the test adds later).
        let late = NOW + crate::proto::REPLAY_WINDOW_SECS - 10;
        for i in 0..n {
            r.put(&intro(tag, i, &key(i + 1), late, 50), NOW).unwrap();
        }
        // An honest intro with the present time takes the place of the
        // slot that arrived first, not of "the oldest" by a client's word.
        r.put(&intro(tag, 200, &key(100), NOW, 50), NOW).unwrap();
        let ids = |r: &Registry| -> Vec<u8> {
            r.lookup(Kind::LetterIntro, &tag, NOW)
                .slots
                .iter()
                .map(|s| s.slot.0[0])
                .collect()
        };
        assert_eq!(ids(&r).len(), n as usize);
        assert!(!ids(&r).contains(&0) && ids(&r).contains(&200));
        // The flood writes one of its slots again with a newer time: the
        // slot keeps its place in the order of arrival.
        r.put(&intro(tag, 5, &key(6), late + 5, 60), NOW).unwrap();
        // The flood goes on: each new slot pushes out the next of its own.
        // Slots 1 to 31 go first, the one written again in its old turn.
        for i in 0..(n - 1) {
            r.put(&intro(tag, 100 + i, &key(150), late, 50), NOW)
                .unwrap();
            assert!(ids(&r).contains(&200), "after {} more", i + 1);
            assert_eq!(ids(&r).contains(&5), i < 4, "after {} more", i + 1);
        }
        // Only a whole tag of new slots (32 puts for one) pushes it out.
        r.put(&intro(tag, 250, &key(151), late, 50), NOW).unwrap();
        assert!(!ids(&r).contains(&200));
        assert_eq!(ids(&r).len(), n as usize);
        // An intro over 16 KiB is refused.
        let big = intro(tag, 201, &key(101), NOW, crate::proto::INTRO_BLOB_MAX + 1);
        assert_eq!(r.put(&big, NOW), Err(ErrorCode::TooLarge));
        r.check_counts();
    }

    #[test]
    fn a_new_intro_refused_for_room_leaves_the_full_tag_as_it_was() {
        // A full intro tag would give the place of its first arrival to a
        // new intro. When that intro is then refused (its address is over
        // its share and its key has nothing to give), the first arrival is
        // back and nothing has changed.
        let n = crate::proto::INTRO_SLOTS_MAX as u8;
        let mut r = letters_reg(lim(100_000, 100_000, [500, 100_000, 100_000], 0));
        let tag = [0x45; 16];
        for i in 0..n {
            r.put_from(
                &intro(tag, i, &key(i + 1), NOW, 50),
                NOW,
                alone(1 + i as u64),
            )
            .unwrap();
        }
        // The writer's address already holds its share under another key.
        let crowded = alone(900);
        r.put_from(&letter(&key(200), 1, 480), NOW, crowded)
            .unwrap();
        let before = r.counts();
        let slots = |r: &Registry| -> Vec<u8> {
            r.lookup(Kind::LetterIntro, &tag, NOW)
                .slots
                .iter()
                .map(|s| s.slot.0[0])
                .collect()
        };
        let had = slots(&r);
        assert_eq!(had.len(), n as usize);
        assert_eq!(
            r.put_from(&intro(tag, 250, &key(201), NOW, 50), NOW, crowded),
            Err(ErrorCode::Full)
        );
        assert_eq!(r.counts(), before);
        assert_eq!(slots(&r), had);
        assert_eq!(held(&r, &key(200)), 1);
        r.check_counts();
        // The first arrival is still the first to go: from an address with
        // room the new intro takes exactly its place.
        r.put_from(&intro(tag, 250, &key(201), NOW, 50), NOW, alone(901))
            .unwrap();
        let now_there = slots(&r);
        assert!(!now_there.contains(&0) && now_there.contains(&250));
        assert_eq!(now_there.len(), n as usize);
        r.check_counts();
    }

    #[test]
    fn cards_letters_and_peer_slots_each_have_their_own_memory() {
        // Room for two letters, two cards and two peer slots.
        let mut r = Registry::new(2, 1 << 20)
            .with_pool(Pool::Letter, lim(200, 200, [200; LEVELS], 0))
            .with_pool(Pool::Card, lim(200, 200, [200; LEVELS], 0));
        let card_a = key(1);
        r.put_from(
            &bound(Kind::Card, &card_a, 0, NOW, vec![1; 100]),
            NOW,
            alone(1),
        )
        .unwrap();
        // A flood of letters and intros from many addresses fills the
        // letter pool and is refused there ...
        let mut full = 0;
        for i in 0..20u32 {
            let k = keyn(i);
            let p = if i % 2 == 0 {
                letter(&k, 1, 100)
            } else {
                intro([0x31; 16], i as u8, &k, NOW, 100)
            };
            match r.put_from(&p, NOW, alone(100 + i as u64)) {
                Ok(_) => {}
                Err(e) => {
                    assert_eq!(e, ErrorCode::Full);
                    full += 1;
                }
            }
        }
        assert_eq!(full, 18);
        // ... the card is untouched, a second card still fits,
        assert_eq!(r.lookup(Kind::Card, &tag_of(&card_a), NOW).slots.len(), 1);
        r.put_from(
            &bound(Kind::Card, &key(2), 0, NOW, vec![1; 100]),
            NOW,
            alone(2),
        )
        .unwrap();
        // and so do the peer and pairing slots, whose count the letters
        // are no part of.
        let c = r.counts();
        assert_eq!((c.slots, c.letter_slots, c.card_slots), (0, 2, 2));
        r.put(&put(Kind::Peer, 1, 1, &key(9), NOW, 100), NOW)
            .unwrap();
        r.put(&put(Kind::Pair, 2, 0, &key(9), NOW, 60), NOW)
            .unwrap();
        assert_eq!(
            r.put(&put(Kind::Peer, 3, 1, &key(9), NOW, 100), NOW),
            Err(ErrorCode::Unavailable)
        );
        // Letters still come and go at their own cap.
        assert_eq!(r.counts().letter_bytes, 200);
        r.expire(NOW + 100_000);
        assert_eq!(r.counts(), Counts::default());
        r.check_counts();
    }

    #[test]
    fn the_pools_count_slots_too_and_a_small_blob_counts_for_the_floor() {
        // A floor of 100: ten slots at most, however small the blobs.
        let mut l = lim(1000, 1000, [1000; LEVELS], 100);
        l.max_slots = 1000;
        let mut r = letters_reg(l);
        for i in 0..10u32 {
            r.put_from(&letter(&keyn(i), 1, 1), NOW, alone(i as u64 + 1))
                .unwrap();
        }
        assert_eq!(r.counts().letter_bytes, 1000);
        assert_eq!(
            r.put_from(&letter(&keyn(50), 1, 1), NOW, alone(60)),
            Err(ErrorCode::Full)
        );
        // A cap on the number of slots works like the cap on bytes: the
        // writer's own oldest slot makes room, nobody else's does.
        let mut l = lim(1000, 1000, [1000; LEVELS], 0);
        l.max_slots = 3;
        let mut r = letters_reg(l);
        let k = key(1);
        for n in 0..3u8 {
            r.put(&letter(&k, n, 10), NOW).unwrap();
        }
        assert_eq!(
            r.put_from(&letter(&key(2), 0, 10), NOW, alone(2)),
            Err(ErrorCode::Full)
        );
        assert_eq!(held(&r, &k), 3);
        r.put(&letter(&k, 3, 10), NOW).unwrap();
        let slots = r.lookup(Kind::Letter, &tag_of(&k), NOW).slots;
        assert_eq!(slots.len(), 3);
        assert_eq!(slots[0].slot.0, [1; 16], "its own first arrival went");
        r.check_counts();
        // The default limits come from the floors.
        let d = Registry::new(1, 1);
        let l = d.pool_limits(Pool::Letter);
        assert_eq!(l.max_slots, DEFAULT_MAX_LETTER_BYTES / LETTER_FLOOR);
        assert_eq!(l.owner_quota, DEFAULT_MAX_LETTER_BYTES / 16);
        assert_eq!(
            l.group_quota,
            [
                DEFAULT_MAX_LETTER_BYTES / 16,
                DEFAULT_MAX_LETTER_BYTES / 8,
                DEFAULT_MAX_LETTER_BYTES / 4
            ]
        );
        assert_eq!(d.pool_limits(Pool::Card).floor, CARD_FLOOR);
    }

    #[test]
    fn an_owner_over_its_quota_loses_its_own_oldest_slots() {
        let mut r = letters_reg(lim(10_000, 300, [10_000; LEVELS], 0));
        let victim = key(1);
        r.put_from(&letter(&victim, 1, 100), NOW, alone(1)).unwrap();
        let spam = key(2);
        for n in 0..12u8 {
            r.put_from(&letter(&spam, n, 100), NOW, alone(2)).unwrap();
        }
        assert_eq!(r.counts().letter_bytes, 100 + 300);
        let left: Vec<u8> = r
            .lookup(Kind::Letter, &tag_of(&spam), NOW)
            .slots
            .iter()
            .map(|s| s.slot.0[0])
            .collect();
        assert_eq!(left, vec![9, 10, 11], "its newest three");
        assert_eq!(held(&r, &victim), 1);
        // A blob larger than the quota is refused, not stored.
        assert_eq!(
            r.put_from(&letter(&key(9), 1, 400), NOW, alone(9)),
            Err(ErrorCode::Full)
        );
        r.check_counts();
    }

    #[test]
    fn a_source_over_its_quota_never_costs_another_owner_a_slot() {
        // One address (say a NAT that a victim and an attacker share).
        let nat = alone(7);
        let mut r = letters_reg(lim(10_000, 300, [500, 10_000, 10_000], 0));
        let victim = key(1);
        r.put_from(&letter(&victim, 1, 100), NOW, nat).unwrap();
        // The attacker writes under many owner keys from the same address.
        let mut refused = 0;
        for i in 0..30u32 {
            match r.put_from(&letter(&keyn(i), 1, 100), NOW, nat) {
                Ok(_) => {}
                Err(e) => {
                    assert_eq!(e, ErrorCode::Full);
                    refused += 1;
                }
            }
        }
        assert_eq!(
            refused, 26,
            "four fit beside the victim's, the rest are refused"
        );
        assert_eq!(r.group_bytes(Pool::Letter, 0, 7), 500);
        assert_eq!(held(&r, &victim), 1, "the victim's letter is still there");
        // One owner that fills the address's quota by itself pays itself.
        let mut r = letters_reg(lim(10_000, 1000, [500, 10_000, 10_000], 0));
        r.put_from(&letter(&victim, 1, 100), NOW, nat).unwrap();
        let spam = key(2);
        for n in 0..12u8 {
            r.put_from(&letter(&spam, n, 100), NOW, nat).unwrap();
        }
        assert_eq!(r.group_bytes(Pool::Letter, 0, 7), 500);
        assert_eq!((held(&r, &victim), held(&r, &spam)), (1, 4));
        // The same holds for the network around an address.
        let mut r = letters_reg(lim(10_000, 300, [10_000, 500, 10_000], 0));
        r.put_from(&letter(&victim, 1, 100), NOW, Source::groups([1, 70, 700]))
            .unwrap();
        for i in 0..30u32 {
            let _ = r.put_from(
                &letter(&keyn(i), 1, 100),
                NOW,
                Source::groups([100 + i as u64, 70, 700]),
            );
        }
        assert_eq!(r.group_bytes(Pool::Letter, 1, 70), 500);
        assert_eq!(held(&r, &victim), 1);
        r.check_counts();
    }

    #[test]
    fn a_refused_put_leaves_everything_as_it_was() {
        let nat = alone(7);
        let mut r = letters_reg(lim(10_000, 1000, [500, 10_000, 10_000], 0));
        // The writer has two slots at the address, others fill the rest.
        let w = key(1);
        r.put_from(&letter(&w, 1, 100), NOW, nat).unwrap();
        r.put_from(&letter(&w, 2, 100), NOW, nat).unwrap();
        for i in 0..3u32 {
            r.put_from(&letter(&keyn(i), 1, 100), NOW, nat).unwrap();
        }
        let before = r.counts();
        // Writing slot 1 again, now too large even after the writer's own
        // other slot went: refused, and both slots are back as they were.
        let again = bound(Kind::Letter, &w, 1, NOW + 1, vec![7; 350]);
        assert_eq!(r.put_from(&again, NOW + 1, nat), Err(ErrorCode::Full));
        assert_eq!(r.counts(), before);
        let slots = r.lookup(Kind::Letter, &tag_of(&w), NOW + 1).slots;
        assert_eq!(slots.len(), 2);
        assert!(slots.iter().all(|s| s.blob.0.len() == 100 && s.ts == NOW));
        r.check_counts();
        // The same write within the quota goes through and keeps the
        // slot's place: it is still the writer's oldest.
        let again = bound(Kind::Letter, &w, 1, NOW + 1, vec![7; 150]);
        r.put_from(&again, NOW + 1, nat).unwrap();
        assert_eq!(r.group_bytes(Pool::Letter, 0, 7), 450, "slot 2 made room");
        let slots = r.lookup(Kind::Letter, &tag_of(&w), NOW + 1).slots;
        assert_eq!(slots.len(), 1);
        assert_eq!(slots[0].blob.0.len(), 150);
        r.check_counts();
    }

    #[test]
    fn a_full_pool_refuses_a_new_holder_rather_than_evict_an_equal_one() {
        // Ten holders of 100 bytes fill the pool. (This was the flaky
        // case: who went used to depend on a hash map's order, then on a
        // time the writers chose.)
        let mut r = letters_reg(lim(1000, 300, [300, 500, 1000], 0));
        let first = key(1);
        r.put_from(&letter(&first, 1, 100), NOW, alone(1)).unwrap();
        for i in 2..=10u32 {
            // The others claim to be older than the first.
            let p = bound(
                Kind::Letter,
                &keyn(i),
                1,
                NOW - crate::proto::REPLAY_WINDOW_SECS,
                vec![1; 100],
            );
            r.put_from(&p, NOW, alone(i as u64)).unwrap();
        }
        let before = r.counts();
        // A victim that writes last, at the same size: it has no slot of
        // its own to give up, so it is told the server is full.
        let last = key(99);
        assert_eq!(
            r.put_from(&letter(&last, 1, 100), NOW, alone(99)),
            Err(ErrorCode::Full)
        );
        assert_eq!(r.counts(), before);
        assert_eq!(held(&r, &first), 1);
        // The same for a flood: one more address of the same size gets
        // nothing, and takes nothing from the first holder.
        for i in 200..230u32 {
            assert_eq!(
                r.put_from(&letter(&keyn(i), 1, 100), NOW, alone(i as u64)),
                Err(ErrorCode::Full)
            );
        }
        assert_eq!(held(&r, &first), 1);
        // When a slot is deleted there is room again.
        let d = DeleteSlot::sign(Kind::Letter, tag_of(&keyn(5)), [1; 16], &keyn(5), NOW + 1);
        r.delete(&d, NOW + 1).unwrap();
        r.put_from(&letter(&last, 1, 100), NOW, alone(99)).unwrap();
        r.check_counts();
    }

    #[test]
    fn a_smaller_blob_does_not_push_out_a_holder_at_the_floor() {
        // The victim holds one 150-byte slot, the flood writes 100-byte
        // slots: both count for the floor, so they are equals.
        let mut r = letters_reg(lim(2000, 600, [600, 1000, 2000], 200));
        let victim = key(1);
        r.put_from(&letter(&victim, 1, 150), NOW, alone(1)).unwrap();
        let mut stored = 0;
        for i in 0..40u32 {
            if r.put_from(&letter(&keyn(i), 1, 100), NOW, alone(10 + i as u64))
                .is_ok()
            {
                stored += 1;
            }
        }
        assert_eq!(stored, 9);
        assert_eq!(r.counts().letter_bytes, 2000);
        assert_eq!(held(&r, &victim), 1, "a small holder keeps its letter");
        r.check_counts();
    }

    #[test]
    fn many_small_sources_of_one_network_share_one_quota() {
        // Forty /64s of one /48, a fresh owner key each: the /48 has an
        // eighth... here 500 bytes, and the flood stops there.
        let mut r = letters_reg(lim(1000, 300, [300, 500, 1000], 0));
        let mut stored = 0;
        for i in 0..40u32 {
            let src = Source::groups([100 + i as u64, 7, 70]);
            if r.put_from(&letter(&keyn(i), 1, 100), NOW, src).is_ok() {
                stored += 1;
            }
        }
        assert_eq!(stored, 5);
        assert_eq!(r.group_bytes(Pool::Letter, 1, 7), 500);
        // A victim that comes after it gets in, and its second letter too.
        let victim = key(1);
        r.put_from(&letter(&victim, 1, 100), NOW, alone(1)).unwrap();
        r.put_from(&letter(&victim, 2, 100), NOW, alone(1)).unwrap();
        // More /48s of the same /32: the /32 has its own, larger, share.
        let mut r = letters_reg(lim(2000, 300, [300, 500, 1000], 0));
        let mut stored = 0;
        for i in 0..60u32 {
            let src = Source::groups([100 + i as u64, 10 + (i / 5) as u64, 70]);
            if r.put_from(&letter(&keyn(i), 1, 100), NOW, src).is_ok() {
                stored += 1;
            }
        }
        assert_eq!(stored, 10);
        assert_eq!(r.group_bytes(Pool::Letter, 2, 70), 1000);
        r.check_counts();
    }

    #[test]
    fn a_full_pool_only_ever_costs_the_writers_own_slots() {
        // A big network: two /48s of one /32, 500 bytes each, under many
        // owner keys and /64s. The rest of the pool: a victim with two
        // letters and eight single holders elsewhere.
        let mut r = letters_reg(lim(2000, 300, [300, 500, 2000], 0));
        for i in 0..10u32 {
            let src = Source::groups([100 + i as u64, 10 + (i / 5) as u64, 70]);
            r.put_from(&letter(&keyn(i), 1, 100), NOW, src).unwrap();
        }
        let victim = key(1);
        r.put_from(&letter(&victim, 1, 100), NOW, alone(1)).unwrap();
        r.put_from(&letter(&victim, 2, 100), NOW, alone(1)).unwrap();
        for i in 0..8u32 {
            r.put_from(&letter(&keyn(500 + i), 1, 100), NOW, alone(20 + i as u64))
                .unwrap();
        }
        assert_eq!(r.counts().letter_bytes, 2000);
        let everyone = |r: &Registry| {
            (0..10u32)
                .chain(500..508)
                .map(|i| held(r, &keyn(i)))
                .collect::<Vec<_>>()
        };
        let before = everyone(&r);
        // New keys, from the big network or from anywhere else, small or
        // not: refused, and nobody loses a slot. However much another
        // holder has, a fresh key cannot take any of it.
        for i in 0..10u32 {
            let src = Source::groups([300 + i as u64, 12 + (i / 5) as u64, 70]);
            assert_eq!(
                r.put_from(&letter(&keyn(600 + i), 1, 100), NOW, src),
                Err(ErrorCode::Full)
            );
        }
        assert_eq!(
            r.put_from(&letter(&key(77), 1, 10), NOW, alone(77)),
            Err(ErrorCode::Full)
        );
        assert_eq!(everyone(&r), before);
        assert_eq!(held(&r, &victim), 2);
        // A holder writes again or writes more: its own oldest slot makes
        // the room.
        r.put_from(&letter(&victim, 3, 100), NOW, alone(1)).unwrap();
        let slots = r.lookup(Kind::Letter, &tag_of(&victim), NOW).slots;
        assert_eq!(slots.len(), 2);
        assert_eq!(slots[0].slot.0, [2; 16]);
        r.put_from(
            &bound(Kind::Letter, &keyn(3), 1, NOW + 1, vec![9; 100]),
            NOW + 1,
            Source::groups([103, 10, 70]),
        )
        .unwrap();
        // A bigger blob than the writer's own slots can pay for is refused
        // and leaves the writer's slots where they were.
        assert_eq!(
            r.put_from(&letter(&keyn(500), 2, 250), NOW, alone(20)),
            Err(ErrorCode::Full)
        );
        assert_eq!(everyone(&r), before);
        assert_eq!(r.counts().letter_bytes, 2000);
        r.check_counts();
    }

    /// A put that the caller is taken to have verified: no signature, so
    /// thousands are cheap.
    fn raw(kind: Kind, tag: Tag, slot: u32, owner: u32, len: usize) -> PutSlot {
        let mut o = [0x77u8; 32];
        o[..4].copy_from_slice(&owner.to_le_bytes());
        let mut sl = [0u8; 16];
        sl[..4].copy_from_slice(&slot.to_le_bytes());
        PutSlot {
            v: crate::proto::VERSION,
            kind,
            tag: Hex(tag),
            slot: Hex(if kind == Kind::Card { PAIR_SLOT } else { sl }),
            owner: Hex(o),
            owner_key: Blob(Vec::new()),
            ts: NOW,
            ttl: 600,
            blob: Blob(vec![1; len]),
            sig: Blob(Vec::new()),
        }
    }

    fn tagn(n: u32) -> Tag {
        let mut t = [0x33u8; 16];
        t[..4].copy_from_slice(&n.to_le_bytes());
        t
    }

    #[test]
    fn a_squatter_inside_its_quotas_can_fill_a_default_pool_but_costs_nobody_a_slot() {
        // The limits a server starts with (`PoolLimits::for_cap`): what
        // sixteen addresses in eight IPv4 /24s can do with one-byte blobs,
        // and what they cannot.
        let mut r = Registry::new(1000, 1 << 20);
        let addr = |a: u32| Source::of(format!("10.9.{}.{}", a / 2, 1 + a % 2).parse().unwrap());
        let elsewhere = Source::of("192.0.2.7".parse().unwrap());

        // Cards: one slot per tag, a key per card.
        let cl = r.pool_limits(Pool::Card);
        assert_eq!(cl.max_slots, DEFAULT_MAX_CARD_BYTES / CARD_FLOOR);
        let per_addr = cl.group_quota[0] / CARD_FLOOR;
        let victim = raw(Kind::Card, tagn(1), 0, 1, 9000);
        r.put_verified(&victim, NOW, elsewhere).unwrap();
        let mut stored = 0;
        let mut n = 1000u32;
        for a in 0..16u32 {
            // One more than its share from every address.
            for _ in 0..per_addr + 1 {
                n += 1;
                if r.put_verified(&raw(Kind::Card, tagn(n), 0, n, 1), NOW, addr(a))
                    .is_ok()
                {
                    stored += 1;
                }
            }
        }
        // Every address got its share and no more, except that the pool
        // was one card short of sixteen shares.
        assert_eq!(stored, cl.max_slots - 1);
        assert_eq!(r.counts().card_slots, cl.max_slots);
        // No address holds more than its share, no /24 more than its own.
        for a in 0..16u32 {
            let g = addr(a).groups;
            let short = if a == 15 { CARD_FLOOR } else { 0 };
            assert_eq!(
                r.group_bytes(Pool::Card, 0, g[0]),
                cl.group_quota[0] - short,
                "address {a}"
            );
            assert!(r.group_bytes(Pool::Card, 1, g[1]) <= cl.group_quota[1]);
        }
        assert_eq!(r.counts().card_bytes, DEFAULT_MAX_CARD_BYTES);
        // What it costs the others: a newcomer is refused for as long as
        // the squatter keeps its slots alive...
        let newcomer = raw(Kind::Card, tagn(2), 0, 2, 9000);
        assert_eq!(
            r.put_verified(&newcomer, NOW, Source::of("192.0.2.8".parse().unwrap())),
            Err(ErrorCode::Full)
        );
        // ...and that is all: who has a card keeps it and can renew it.
        let mut again = victim.clone();
        again.ts = NOW + 1;
        r.put_verified(&again, NOW + 1, elsewhere).unwrap();
        assert_eq!(r.lookup(Kind::Card, &tagn(1), NOW + 1).slots.len(), 1);
        // The card pool being full says nothing about the letter pool.
        assert_eq!(r.counts().letter_slots, 0);
        // When the squatter's slots run out, there is room again.
        r.expire(NOW + 601);
        r.put_verified(&newcomer, NOW + 601, elsewhere).unwrap();

        // Intros, letters and receipts: here one key may hold a whole
        // share (intro tags are anyone's to write under, 32 slots a tag).
        let ll = r.pool_limits(Pool::Letter);
        assert_eq!(ll.max_slots, DEFAULT_MAX_LETTER_BYTES / LETTER_FLOOR);
        let per_addr = (ll.group_quota[0] / LETTER_FLOOR) as u32;
        let mine = raw(Kind::Letter, tagn(3), 1, 3, 8192);
        r.put_verified(&mine, NOW, elsewhere).unwrap();
        for a in 0..16u32 {
            // One more than the share: the key's own oldest slot goes.
            for i in 0..per_addr + 1 {
                let p = raw(
                    Kind::LetterIntro,
                    tagn(5000 + a * 1000 + i / 32),
                    i,
                    100 + a,
                    1,
                );
                let _ = r.put_verified(&p, NOW, addr(a));
            }
        }
        // The victim's letter counts for two floors here.
        assert_eq!(r.counts().letter_bytes, DEFAULT_MAX_LETTER_BYTES);
        assert_eq!(r.counts().letter_slots, ll.max_slots - 1);
        assert_eq!(r.lookup(Kind::Letter, &tagn(3), NOW).slots.len(), 1);
        for a in 0..16u32 {
            let g = addr(a).groups;
            assert!(r.group_bytes(Pool::Letter, 0, g[0]) <= ll.group_quota[0]);
            assert!(r.group_bytes(Pool::Letter, 0, g[0]) >= ll.group_quota[0] - 2 * LETTER_FLOOR);
            assert!(r.group_bytes(Pool::Letter, 1, g[1]) <= ll.group_quota[1]);
        }
        assert_eq!(
            r.put_verified(&raw(Kind::Letter, tagn(4), 1, 4, 100), NOW, elsewhere),
            Err(ErrorCode::Full)
        );
        // A holder's next letter takes the place of its own oldest one.
        r.put_verified(&raw(Kind::Letter, tagn(3), 2, 3, 8192), NOW, elsewhere)
            .unwrap();
        let slots = r.lookup(Kind::Letter, &tagn(3), NOW).slots;
        assert_eq!(slots.len(), 1);
        assert_eq!(slots[0].slot.0[0], 2);
        assert_eq!(r.counts().letter_slots, ll.max_slots - 1);
        r.check_counts();
    }

    #[test]
    fn a_writer_alone_at_the_top_pays_with_its_own_oldest_slot() {
        // Everyone holds 100 bytes; the writer wants a second letter.
        let mut r = letters_reg(lim(1000, 300, [300, 500, 1000], 0));
        for i in 0..10u32 {
            r.put_from(&letter(&keyn(i), 1, 100), NOW, alone(1 + i as u64))
                .unwrap();
        }
        let w = keyn(3);
        // Slot 1 is written again first: it keeps its place in the order
        // of arrival although its time is now the newest.
        r.put_from(
            &bound(Kind::Letter, &w, 1, NOW + 5, vec![1; 100]),
            NOW + 5,
            alone(4),
        )
        .unwrap();
        r.put_from(&letter(&w, 2, 100), NOW, alone(4)).unwrap();
        let slots = r.lookup(Kind::Letter, &tag_of(&w), NOW).slots;
        assert_eq!(slots.len(), 1);
        assert_eq!(slots[0].slot.0, [2; 16], "its older slot made room");
        assert_eq!(r.counts().letter_bytes, 1000);
        for i in 0..10u32 {
            assert_eq!(held(&r, &keyn(i)), 1);
        }
        r.check_counts();
    }

    // ---- peer and pairing slots: the share of an address group

    fn peer_put(tag: u8, slot: u16, ts: u64, len: usize) -> PutSlot {
        let mut sl = [0u8; 16];
        sl[..2].copy_from_slice(&slot.to_be_bytes());
        PutSlot::sign(Kind::Peer, [tag; 16], sl, &key(1), ts, 3600, vec![7; len])
    }

    /// The blob of a real peer record (`publish_peer_at`): one padded
    /// size class, whatever the record lists.
    const REAL_PEER_BLOB: usize = 70_448;

    #[test]
    fn one_address_cannot_write_sixteen_full_tags() {
        let mut r = Registry::new(200_000, 512 << 20);
        let a = Source::of("192.0.2.1".parse().unwrap());
        let mut written = 0;
        let mut refused_at = None;
        'tags: for tag in 0..16u8 {
            for slot in 0..crate::proto::MAX_SLOTS_PER_TAG as u16 {
                match r.put_from(&peer_put(tag, slot, NOW, crate::proto::MAX_BLOB), NOW, a) {
                    Ok(_) => written += 1,
                    Err(e) => {
                        assert_eq!(e, ErrorCode::Full);
                        refused_at = Some(tag);
                        break 'tags;
                    }
                }
            }
        }
        // Ten full tags, not sixteen.
        assert_eq!(written, PEER_GROUP_SHARE[0] / crate::proto::MAX_BLOB);
        assert_eq!(written, 640);
        assert!(r.peer_group_bytes(0, a.groups[0]) <= PEER_GROUP_SHARE[0]);
        // Another address still writes the same tag, and so does one of
        // the same /24 (its share is larger).
        let tag = refused_at.unwrap();
        let b = Source::of("203.0.113.7".parse().unwrap());
        r.put_from(&peer_put(tag, 1000, NOW, crate::proto::MAX_BLOB), NOW, b)
            .unwrap();
        let near = Source::of("192.0.2.2".parse().unwrap());
        r.put_from(&peer_put(tag, 1001, NOW, crate::proto::MAX_BLOB), NOW, near)
            .unwrap();
        // Nothing of the first address was taken out for them.
        assert_eq!(r.counts().slots, written + 2);
        r.check_counts();
    }

    #[test]
    fn a_thousand_real_devices_fit_behind_one_address_and_refresh_at_the_share() {
        let mut r = Registry::new(200_000, 512 << 20);
        let a = Source::of("198.51.100.20".parse().unwrap());
        // 1024 devices with real records behind one address, in 16 vaults.
        for d in 0..1024u16 {
            r.put_from(&peer_put((d / 64) as u8, d, NOW, REAL_PEER_BLOB), NOW, a)
                .unwrap();
        }
        assert_eq!(r.peer_group_bytes(0, a.groups[0]), PEER_GROUP_SHARE[0]);
        // The address is at its share: one more device is refused...
        assert_eq!(
            r.put_from(&peer_put(16, 0, NOW, REAL_PEER_BLOB), NOW, a),
            Err(ErrorCode::Full)
        );
        // ...but every device there writes its own slot again (the 6 h
        // refresh), and a record that shrinks too.
        for d in [0u16, 500, 1023] {
            r.put_from(
                &peer_put((d / 64) as u8, d, NOW + 1, REAL_PEER_BLOB),
                NOW + 1,
                a,
            )
            .unwrap();
        }
        r.put_from(&peer_put(0, 1, NOW + 1, 100), NOW + 1, a)
            .unwrap();
        // A device that roamed here from elsewhere writes its slot again
        // too; it stays counted where it was, so the full address does
        // not grow past its share.
        let c = Source::of("203.0.113.50".parse().unwrap());
        r.put_from(&peer_put(20, 0, NOW, REAL_PEER_BLOB), NOW, c)
            .unwrap();
        r.put_from(&peer_put(20, 0, NOW + 2, REAL_PEER_BLOB), NOW + 2, a)
            .unwrap();
        assert_eq!(r.peer_group_bytes(0, a.groups[0]), PEER_GROUP_SHARE[0]);
        assert_eq!(r.peer_group_bytes(0, c.groups[0]), PEER_FLOOR);
        // Back where there is room, it is counted there again.
        let d = Source::of("203.0.113.51".parse().unwrap());
        r.put_from(&peer_put(20, 0, NOW + 3, REAL_PEER_BLOB), NOW + 3, d)
            .unwrap();
        assert_eq!(r.peer_group_bytes(0, c.groups[0]), 0);
        assert_eq!(r.peer_group_bytes(0, d.groups[0]), PEER_FLOOR);
        r.check_counts();
    }

    #[test]
    fn a_slot_written_again_grows_only_into_room() {
        let mut r = Registry::new(200_000, 512 << 20);
        let a = Source::of("192.0.2.9".parse().unwrap());
        // Small slots up to the share: each counts the floor.
        for d in 0..1024u16 {
            r.put_from(&peer_put((d / 64) as u8, d, NOW, 10), NOW, a)
                .unwrap();
        }
        assert_eq!(r.peer_group_bytes(0, a.groups[0]), PEER_GROUP_SHARE[0]);
        // Up to the floor a slot may grow; past it there is no room...
        r.put_from(&peer_put(0, 0, NOW + 1, PEER_FLOOR), NOW + 1, a)
            .unwrap();
        assert_eq!(
            r.put_from(&peer_put(0, 0, NOW + 2, crate::proto::MAX_BLOB), NOW + 2, a),
            Err(ErrorCode::Full)
        );
        // ...nor from another full address it roams to (the growth would
        // land where it is counted).
        let b = Source::of("203.0.113.90".parse().unwrap());
        for d in 0..1024u16 {
            r.put_from(&peer_put(40 + (d / 64) as u8, d, NOW, 10), NOW, b)
                .unwrap();
        }
        assert_eq!(
            r.put_from(&peer_put(0, 0, NOW + 3, crate::proto::MAX_BLOB), NOW + 3, b),
            Err(ErrorCode::Full)
        );
        // From an address with room it grows, counted there.
        let c = Source::of("203.0.114.1".parse().unwrap());
        r.put_from(&peer_put(0, 0, NOW + 4, crate::proto::MAX_BLOB), NOW + 4, c)
            .unwrap();
        assert_eq!(r.peer_group_bytes(0, c.groups[0]), crate::proto::MAX_BLOB);
        assert_eq!(
            r.peer_group_bytes(0, a.groups[0]),
            PEER_GROUP_SHARE[0] - PEER_FLOOR
        );
        // A slot that expires or is deleted gives its share back.
        r.expire(NOW + 3601 + 4);
        assert_eq!(r.peer_group_bytes(0, a.groups[0]), 0);
        assert_eq!(r.peer_group_bytes(0, c.groups[0]), 0);
        r.check_counts();
    }
}
