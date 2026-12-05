// SPDX-License-Identifier: AGPL-3.0-only
//! Records read once per sync round.
//!
//! A sync round reads the vault's records (membership, devices, folders,
//! grants, epochs, revocations, placement, requests, escrow and the
//! organization's manifest) at its start, again at every folder's pull and
//! again in the upkeep steps. Over mobile data each read costs about half a
//! second, and most of them find what the round has already read.
//!
//! [`RoundRecords`] is a cache that lives for one round (`Engine::sync_round`,
//! or the service's sync plus upkeep: `begin`/`end`). Outside a round it
//! holds nothing and passes every call through. Inside one, `get`, `list`
//! and `list_after` under `vault/` and `org/` are asked of each storage once;
//! the answer, also "not there", is kept for the later calls.
//!
//! What keeps it correct:
//!
//! - A write or delete through any handle of this engine drops every kept
//!   answer that could have changed: the key itself and every listing whose
//!   prefix covers it (`CachedRecords::put_if_absent`, `delete`).
//! - An entry older than [`MAX_AGE`] is read again, so a revocation or an
//!   epoch published by another device while a round runs for a long time is
//!   seen after at most that long (the pull of a folder re-read them every
//!   time before; a long round is mostly file transfer).
//! - Errors are never kept, and an error from a storage drops everything kept
//!   for it. The cache sits outside the health layer: a hit is not a sign
//!   that the storage answers, so it never reports success or failure.
//! - A read that began before a write under the vault's records is not kept
//!   (a generation counter), so a slow reader cannot put an old answer back.
//! - Letters (`vault/letters/`), the storage identity (`vault/storage-id`,
//!   checked fresh each time) and blocks are not cached.
//! - The service suspends the cache (no hits, no keeps) while it hands the
//!   engine to a request between two upkeep steps (`suspend`).
//! - At most `MAX_ENTRIES` entries and `MAX_BYTES` bytes; expired entries go
//!   first, and what does not fit is simply not kept.
//! - A change of the storage list, a secret, or the device directory
//!   (`Engine::forget_storages`) clears everything.
//! - The cache has no key for "any storage": entries are per storage name, so
//!   one storage's answer is never used for another.

use crate::storage::Storage;
use anyhow::Result;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// How long an answer is used inside one round.
pub const MAX_AGE: Duration = Duration::from_secs(300);

/// An answer larger than this is not kept (records are small).
const MAX_VALUE: usize = 1 << 20;

/// The most entries and bytes kept at once.
pub const MAX_ENTRIES: usize = 2000;
pub const MAX_BYTES: usize = 16 << 20;

/// Whether the objects under `key` (a key or a listing prefix) are records
/// that may be kept for the round.
fn cacheable(key: &str) -> bool {
    (key.starts_with("vault/") || key.starts_with("org/"))
        && !key.starts_with("vault/letters/")
        // Who a storage is: always asked of the storage itself.
        && !key.starts_with("vault/storage-id")
}

/// Whether a write to `key` can change a kept answer.
fn may_affect(key: &str) -> bool {
    key.starts_with("vault/") || key.starts_with("org/")
}

#[derive(Clone, PartialEq, Eq, Hash)]
enum Key {
    Get(String, String),
    List(String, String),
    ListAfter(String, String, String),
}

#[derive(Clone)]
enum Value {
    Object(Option<Vec<u8>>),
    Keys(Vec<String>),
}

/// Counts of one round, for tests and the debug log.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RoundStats {
    /// Calls answered from what the round had read.
    pub hits: u64,
    /// Calls that went to the storage and were kept.
    pub misses: u64,
    /// Kept answers dropped because this engine wrote under them.
    pub invalidated: u64,
}

struct Inner {
    /// Tests: kept reads switched off (`set_enabled`).
    disabled: bool,
    active: bool,
    /// No hits and no keeps (`suspend`).
    suspended: bool,
    /// Counts the writes under the records; a read keeps its answer only if
    /// none happened since it began.
    generation: u64,
    max_age: Duration,
    entries: HashMap<Key, (Instant, Value)>,
    bytes: usize,
    stats: RoundStats,
}

impl Default for Inner {
    fn default() -> Self {
        Inner {
            disabled: false,
            active: false,
            suspended: false,
            generation: 0,
            max_age: MAX_AGE,
            entries: HashMap::new(),
            bytes: 0,
            stats: RoundStats::default(),
        }
    }
}

impl Inner {
    fn reset(&mut self) {
        self.entries.clear();
        self.bytes = 0;
        self.suspended = false;
    }
    fn recount(&mut self) {
        self.bytes = self.entries.values().map(|(_, v)| size_of(v)).sum();
    }
}

fn size_of(v: &Value) -> usize {
    64 + match v {
        Value::Object(o) => o.as_ref().map(|b| b.len()).unwrap_or(0),
        Value::Keys(k) => k.iter().map(|s| s.len() + 24).sum(),
    }
}

/// The round's kept record reads. Cloning shares them.
#[derive(Clone, Default)]
pub struct RoundRecords {
    inner: Arc<Mutex<Inner>>,
}

impl RoundRecords {
    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Start a round. True when this call started it, false when one was
    /// already running (the caller must not end it then).
    pub fn begin(&self) -> bool {
        let mut i = self.lock();
        if i.active || i.disabled {
            return false;
        }
        i.active = true;
        i.reset();
        i.stats = RoundStats::default();
        true
    }

    /// Start a round, also when a stale one is marked running (a caller that
    /// owns the round's whole span and ends it itself).
    pub fn restart(&self) {
        let mut i = self.lock();
        i.active = !i.disabled;
        i.reset();
        i.stats = RoundStats::default();
    }

    /// Tests and measurements: with `false`, no round keeps anything.
    pub fn set_enabled(&self, on: bool) {
        let mut i = self.lock();
        i.disabled = !on;
        if !on {
            i.active = false;
            i.reset();
        }
    }

    /// End the round: nothing is kept.
    pub fn end(&self) -> RoundStats {
        let mut i = self.lock();
        i.active = false;
        i.reset();
        std::mem::take(&mut i.stats)
    }

    /// Drop what is kept, the round goes on (something other than this
    /// engine may have changed the records).
    pub fn clear(&self) {
        let mut i = self.lock();
        i.entries.clear();
        i.bytes = 0;
    }

    /// While suspended nothing is answered from or added to what is kept;
    /// writes still drop what they change. For the moments the engine is
    /// handed to someone else inside a round.
    pub fn suspend(&self, on: bool) {
        self.lock().suspended = on;
    }

    /// Tests: how old a kept answer may get.
    pub fn set_max_age(&self, age: Duration) {
        self.lock().max_age = age;
    }

    /// Drop everything kept for `storage` (it failed).
    fn forget_storage(&self, storage: &str) {
        let mut i = self.lock();
        if i.entries.is_empty() {
            return;
        }
        i.entries.retain(|k, _| match k {
            Key::Get(s, _) | Key::List(s, _) | Key::ListAfter(s, _, _) => s != storage,
        });
        i.recount();
    }

    fn generation(&self) -> u64 {
        self.lock().generation
    }

    pub fn is_active(&self) -> bool {
        self.lock().active
    }

    pub fn stats(&self) -> RoundStats {
        self.lock().stats
    }

    fn lookup(&self, key: &Key) -> Option<Value> {
        let mut i = self.lock();
        if !i.active || i.suspended {
            return None;
        }
        let max_age = i.max_age;
        match i.entries.get(key) {
            Some((at, v)) if at.elapsed() < max_age => {
                let v = v.clone();
                i.stats.hits += 1;
                Some(v)
            }
            _ => None,
        }
    }

    /// Keep `value` read under generation `since` (`generation()` taken
    /// before the read began).
    fn keep(&self, key: Key, value: Value, since: u64) {
        let mut i = self.lock();
        if !i.active || i.suspended || i.generation != since {
            return;
        }
        let size = size_of(&value);
        if size > MAX_VALUE {
            return;
        }
        if i.entries.len() >= MAX_ENTRIES || i.bytes + size > MAX_BYTES {
            let max_age = i.max_age;
            i.entries.retain(|_, (at, _)| at.elapsed() < max_age);
            i.recount();
            if i.entries.len() >= MAX_ENTRIES || i.bytes + size > MAX_BYTES {
                return;
            }
        }
        i.stats.misses += 1;
        if let Some((_, old)) = i.entries.insert(key, (Instant::now(), value)) {
            i.bytes = i.bytes.saturating_sub(size_of(&old));
        }
        i.bytes += size;
    }

    /// A write or delete of `key` on `storage`: forget what it may change.
    fn written(&self, storage: &str, key: &str) {
        if !may_affect(key) {
            return;
        }
        let mut i = self.lock();
        i.generation += 1;
        if i.entries.is_empty() {
            return;
        }
        let before = i.entries.len();
        i.entries.retain(|k, _| match k {
            Key::Get(s, o) => !(s == storage && o == key),
            Key::List(s, p) | Key::ListAfter(s, p, _) => !(s == storage && key.starts_with(p)),
        });
        i.recount();
        let dropped = (before - i.entries.len()) as u64;
        i.stats.invalidated += dropped;
    }
}

/// A storage whose record reads are kept for the round (`RoundRecords`).
pub struct CachedRecords {
    inner: Box<dyn Storage>,
    round: RoundRecords,
}

impl CachedRecords {
    pub fn new(inner: Box<dyn Storage>, round: RoundRecords) -> Self {
        CachedRecords { inner, round }
    }

    /// A failed call drops what is kept for this storage: it may be down,
    /// and its older answers must not stand in for it.
    fn failed<T>(&self, r: Result<T>) -> Result<T> {
        if r.is_err() {
            self.round.forget_storage(self.inner.name());
        }
        r
    }

    fn name_owned(&self) -> String {
        self.inner.name().to_string()
    }
}

impl Storage for CachedRecords {
    fn name(&self) -> &str {
        self.inner.name()
    }
    fn put_if_absent(&self, key: &str, data: &[u8]) -> Result<bool> {
        // Before and after: a reader on another thread between the two must
        // not keep the old answer.
        self.round.written(self.inner.name(), key);
        let r = self.inner.put_if_absent(key, data);
        self.round.written(self.inner.name(), key);
        self.failed(r)
    }
    fn get(&self, key: &str) -> Result<Option<Vec<u8>>> {
        if !cacheable(key) {
            return self.failed(self.inner.get(key));
        }
        let k = Key::Get(self.name_owned(), key.to_string());
        if let Some(Value::Object(o)) = self.round.lookup(&k) {
            return Ok(o);
        }
        let since = self.round.generation();
        let out = self.failed(self.inner.get(key))?;
        self.round.keep(k, Value::Object(out.clone()), since);
        Ok(out)
    }
    fn get_bounded(&self, key: &str, max: u64) -> Result<Option<Vec<u8>>> {
        if !cacheable(key) {
            return self.failed(self.inner.get_bounded(key, max));
        }
        let k = Key::Get(self.name_owned(), key.to_string());
        if let Some(Value::Object(o)) = self.round.lookup(&k) {
            return match o {
                Some(b) if b.len() as u64 > max => {
                    Err(crate::storage::too_large(key, b.len() as u64, max))
                }
                other => Ok(other),
            };
        }
        // Not kept when it is too large: the backend refuses it.
        let since = self.round.generation();
        let out = self.failed(self.inner.get_bounded(key, max))?;
        self.round.keep(k, Value::Object(out.clone()), since);
        Ok(out)
    }
    fn exists(&self, key: &str) -> Result<bool> {
        self.failed(self.inner.exists(key))
    }
    fn list(&self, prefix: &str) -> Result<Vec<String>> {
        if !cacheable(prefix) {
            return self.failed(self.inner.list(prefix));
        }
        let k = Key::List(self.name_owned(), prefix.to_string());
        if let Some(Value::Keys(v)) = self.round.lookup(&k) {
            return Ok(v);
        }
        let since = self.round.generation();
        let out = self.failed(self.inner.list(prefix))?;
        self.round.keep(k, Value::Keys(out.clone()), since);
        Ok(out)
    }
    fn list_after(&self, prefix: &str, start_after: &str) -> Result<Vec<String>> {
        if !cacheable(prefix) {
            return self.failed(self.inner.list_after(prefix, start_after));
        }
        let k = Key::ListAfter(
            self.name_owned(),
            prefix.to_string(),
            start_after.to_string(),
        );
        if let Some(Value::Keys(v)) = self.round.lookup(&k) {
            return Ok(v);
        }
        let since = self.round.generation();
        let out = self.failed(self.inner.list_after(prefix, start_after))?;
        self.round.keep(k, Value::Keys(out.clone()), since);
        Ok(out)
    }
    fn delete(&self, key: &str) -> Result<()> {
        self.round.written(self.inner.name(), key);
        let r = self.inner.delete(key);
        self.round.written(self.inner.name(), key);
        self.failed(r)
    }
    fn get_range(&self, key: &str, offset: u64, len: u64) -> Result<Option<Vec<u8>>> {
        self.failed(self.inner.get_range(key, offset, len))
    }
    fn put_pack(&self, members: &[(String, &[u8])]) -> Result<Vec<bool>> {
        self.failed(self.inner.put_pack(members))
    }
    fn put_built_pack(
        &self,
        id: &str,
        data: &[u8],
        members: &[(String, crate::packs::PackLoc)],
    ) -> Result<Option<Vec<bool>>> {
        self.failed(self.inner.put_built_pack(id, data, members))
    }
    fn pack_target(&self) -> usize {
        self.inner.pack_target()
    }
    fn pack_location(&self, object: &str) -> Option<crate::packs::PackLoc> {
        self.inner.pack_location(object)
    }
    fn take_new_packs(&self) -> Vec<crate::packs::NewPack> {
        self.inner.take_new_packs()
    }
    fn conditional_writes(&self) -> Option<bool> {
        self.inner.conditional_writes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::{CountingStorage, StorageCalls};
    use std::sync::atomic::Ordering;

    struct Mem(Mutex<std::collections::BTreeMap<String, Vec<u8>>>);
    impl Storage for Mem {
        fn name(&self) -> &str {
            "mem"
        }
        fn put_if_absent(&self, key: &str, data: &[u8]) -> Result<bool> {
            let mut m = self.0.lock().unwrap();
            if m.contains_key(key) {
                return Ok(false);
            }
            m.insert(key.into(), data.to_vec());
            Ok(true)
        }
        fn get(&self, key: &str) -> Result<Option<Vec<u8>>> {
            Ok(self.0.lock().unwrap().get(key).cloned())
        }
        fn exists(&self, key: &str) -> Result<bool> {
            Ok(self.0.lock().unwrap().contains_key(key))
        }
        fn list(&self, prefix: &str) -> Result<Vec<String>> {
            Ok(self
                .0
                .lock()
                .unwrap()
                .keys()
                .filter(|k| k.starts_with(prefix))
                .cloned()
                .collect())
        }
        fn delete(&self, key: &str) -> Result<()> {
            self.0.lock().unwrap().remove(key);
            Ok(())
        }
    }

    fn setup() -> (CachedRecords, Arc<StorageCalls>, RoundRecords) {
        let calls = Arc::new(StorageCalls::default());
        let counted =
            CountingStorage::new(Box::new(Mem(Mutex::new(Default::default()))), calls.clone());
        let rr = RoundRecords::default();
        (CachedRecords::new(Box::new(counted), rr.clone()), calls, rr)
    }

    #[test]
    fn outside_a_round_every_call_goes_through() {
        let (s, calls, _) = setup();
        s.get("vault/x").unwrap();
        s.get("vault/x").unwrap();
        s.list("vault/").unwrap();
        s.list("vault/").unwrap();
        assert_eq!(calls.gets.load(Ordering::Relaxed), 2);
        assert_eq!(calls.lists.load(Ordering::Relaxed), 2);
    }

    #[test]
    fn a_round_reads_each_record_and_listing_once() {
        let (s, calls, rr) = setup();
        s.put_if_absent("vault/devices/a/1", b"x").unwrap();
        assert!(rr.begin());
        for _ in 0..3 {
            assert_eq!(s.get("vault/devices/a/1").unwrap(), Some(b"x".to_vec()));
            assert_eq!(s.get("vault/devices/a/2").unwrap(), None);
            assert_eq!(s.list("vault/devices/").unwrap().len(), 1);
            assert_eq!(
                s.list_after("vault/devices/", "vault/devices/a")
                    .unwrap()
                    .len(),
                1
            );
            assert!(s
                .list_after("vault/devices/", "vault/devices/b")
                .unwrap()
                .is_empty());
        }
        assert_eq!(calls.gets.load(Ordering::Relaxed), 2);
        assert_eq!(calls.lists.load(Ordering::Relaxed), 3);
        // Not records: always read.
        s.get("chunks/aa/x").unwrap();
        s.get("chunks/aa/x").unwrap();
        s.get("vault/letters/1").unwrap();
        s.get("vault/letters/1").unwrap();
        assert_eq!(calls.gets.load(Ordering::Relaxed), 6);
        let st = rr.end();
        assert_eq!(st.misses, 5);
        assert_eq!(st.hits, 10);
        s.get("vault/devices/a/1").unwrap();
        assert_eq!(calls.gets.load(Ordering::Relaxed), 7);
    }

    #[test]
    fn an_own_write_drops_what_it_changes() {
        let (s, calls, rr) = setup();
        rr.begin();
        assert_eq!(s.get("vault/folders/f/1").unwrap(), None);
        assert!(s.list("vault/folders/").unwrap().is_empty());
        assert!(s.list("vault/grants/").unwrap().is_empty());
        s.put_if_absent("vault/folders/f/1", b"v").unwrap();
        assert_eq!(s.get("vault/folders/f/1").unwrap(), Some(b"v".to_vec()));
        assert_eq!(s.list("vault/folders/").unwrap().len(), 1);
        // Another prefix stays kept.
        s.list("vault/grants/").unwrap();
        assert_eq!(calls.lists.load(Ordering::Relaxed), 3);
        s.delete("vault/folders/f/1").unwrap();
        assert_eq!(s.get("vault/folders/f/1").unwrap(), None);
        assert!(s.list("vault/folders/").unwrap().is_empty());
        rr.end();
    }

    #[test]
    fn old_answers_are_read_again() {
        let (s, calls, rr) = setup();
        rr.begin();
        s.get("vault/epochs/1").unwrap();
        {
            let mut i = rr.lock();
            for (at, _) in i.entries.values_mut() {
                *at = Instant::now() - MAX_AGE - Duration::from_secs(1);
            }
        }
        s.get("vault/epochs/1").unwrap();
        assert_eq!(calls.gets.load(Ordering::Relaxed), 2);
        rr.end();
    }

    #[test]
    fn a_read_that_began_before_a_write_is_not_kept() {
        let (s, calls, rr) = setup();
        rr.begin();
        let since = rr.generation();
        // The write lands while the reader is away.
        s.put_if_absent("vault/devices/a/1", b"new").unwrap();
        rr.keep(
            Key::Get("mem".into(), "vault/devices/a/1".into()),
            Value::Object(None),
            since,
        );
        assert_eq!(
            s.get("vault/devices/a/1").unwrap(),
            Some(b"new".to_vec()),
            "the old answer was kept"
        );
        assert_eq!(calls.gets.load(Ordering::Relaxed), 1);
        rr.end();
    }

    #[test]
    fn the_storage_identity_and_a_suspended_round_are_not_served_from_the_cache() {
        let (s, calls, rr) = setup();
        rr.begin();
        s.get("vault/storage-id.json").unwrap();
        s.get("vault/storage-id.json").unwrap();
        assert_eq!(calls.gets.load(Ordering::Relaxed), 2);
        s.get("vault/epochs/1").unwrap();
        rr.suspend(true);
        s.get("vault/epochs/1").unwrap();
        s.get("vault/epochs/2").unwrap();
        rr.suspend(false);
        s.get("vault/epochs/2").unwrap();
        s.get("vault/epochs/1").unwrap();
        // 2 identity + 1 first + 2 suspended + epochs/2 again (not kept while
        // suspended); epochs/1 is still kept.
        assert_eq!(calls.gets.load(Ordering::Relaxed), 6);
        rr.end();
    }

    #[test]
    fn the_cache_is_bounded() {
        let (s, _, rr) = setup();
        rr.begin();
        for n in 0..(MAX_ENTRIES + 50) {
            s.get(&format!("vault/devices/x/{n}")).unwrap();
        }
        assert!(rr.lock().entries.len() <= MAX_ENTRIES);
        rr.end();
    }
}
