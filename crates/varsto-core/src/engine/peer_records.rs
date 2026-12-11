// SPDX-License-Identifier: AGPL-3.0-only
//! Signed records through a peer (`alpha-0-format.md` section 77.11,
//! `p2p::v3::records`): when no storage answers, the membership and the
//! folders' map and manifest records are read from a full device of the
//! vault that reaches its storages, and verified here exactly as when read
//! from a storage.
//!
//! - Answering: `StorageRecords` reads what this device holds itself
//!   first (the records it sealed while no storage answered, its own copies
//!   of the map and manifest records it wrote, its mirror of the
//!   membership), then its hot metadata storages (opened on the
//!   first request, not per snapshot). So two devices that both reach no
//!   storage still exchange their records.
//! - A storage this device knows to be away (down in this run, resting
//!   after failures, no network: the engine's `Health`) is not asked: the
//!   answer comes from this device's own copies at once. A storage that
//!   fails while answering a peer is noted there too, so only the first
//!   request waits for a dead storage, not every list of a sync.
//! - Asking: `PeerRecords` is a read-only `Storage` over one peer at a
//!   time (the one that answered last first). A record this device holds
//!   itself (its mirror, the records it kept) is not asked for again: a
//!   round over a peer costs the lists and only the records new to it.
//!   It is never written to: what this device writes while no storage
//!   answers waits in its outbox and in the storages' heal queues as before.

use super::*;
use crate::p2p::v3::records;
use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock};

/// This device's storages as a record source for peers.
pub(super) struct StorageRecords {
    /// This device's own copies: kept records and the membership mirror.
    local: Vec<crate::storage::LocalDirStorage>,
    specs: Vec<(StorageSpec, crate::storage::OpenOptions)>,
    secrets: Vec<(String, zeroize::Zeroizing<String>)>,
    /// The storages, each seen through the engine's health layer.
    opened: OnceLock<Vec<Box<dyn Storage>>>,
    /// The engine's storage health (shared): which storages are away.
    health: super::health::Health,
    /// The full devices of the vault: the only ones answered.
    readers: BTreeSet<DeviceId>,
}

impl StorageRecords {
    fn storages(&self) -> &[Box<dyn Storage>] {
        self.opened.get_or_init(|| {
            let lookup = |r: &str| {
                self.secrets
                    .iter()
                    .find(|(k, _)| k == r)
                    .map(|(_, v)| v.to_string())
            };
            self.specs
                .iter()
                .filter_map(|(spec, o)| match spec.open_with_options(&lookup, o) {
                    Ok(s) => Some(Box::new(super::health::HealthStorage::new(
                        s,
                        self.health.clone(),
                    )) as Box<dyn Storage>),
                    Err(e) => {
                        log::debug!(storage = spec.name(); "not opened for peers: {e:#}");
                        None
                    }
                })
                .collect()
        })
    }

    /// The storages to ask now: those not known to be away. A storage that
    /// fails is noted by the health layer and left out of the next request.
    fn reachable(&self) -> impl Iterator<Item = &Box<dyn Storage>> {
        self.storages()
            .iter()
            .filter(|s| !self.health.away(s.name()))
    }
}

impl records::RecordSource for StorageRecords {
    fn list(&self, prefix: &str) -> Result<Vec<String>> {
        let mut out = BTreeSet::new();
        let mut answered = false;
        let mut last = None;
        for l in &self.local {
            if let Ok(names) = l.list(prefix) {
                answered = true;
                out.extend(names);
            }
        }
        for s in self.reachable() {
            match s.list(prefix) {
                Ok(names) => {
                    answered = true;
                    out.extend(names);
                }
                Err(e) => last = Some(e),
            }
        }
        if !answered {
            return Err(last.unwrap_or_else(|| anyhow!("no storage")));
        }
        Ok(out.into_iter().collect())
    }

    fn get(&self, name: &str) -> Result<Option<Vec<u8>>> {
        // This device's own copies first. That they lack a record says
        // nothing: only a storage that answers may say "not here" (404);
        // with none answering, it is 503 and the asker tries another peer.
        for l in &self.local {
            if let Ok(Some(b)) = l.get_bounded(name, crate::record::MAX_PART_READ) {
                return Ok(Some(b));
            }
        }
        let mut answered = false;
        let mut last = None;
        for s in self.reachable() {
            match s.get_bounded(name, crate::record::MAX_PART_READ) {
                Ok(Some(b)) => return Ok(Some(b)),
                Ok(None) => answered = true,
                Err(e) => last = Some(e),
            }
        }
        if !answered {
            return Err(last.unwrap_or_else(|| anyhow!("no storage")));
        }
        Ok(None)
    }

    fn may_read(&self, device: &DeviceId) -> bool {
        self.readers.contains(device)
    }
}

/// Records of one or more peers, read-only, as a `Storage`.
pub(super) struct PeerRecords {
    peers: Arc<crate::p2p::Peers>,
    /// This device's own copies, read before a peer is asked (record names
    /// are unique per writer and seq; every read is verified as usual).
    local: Vec<crate::storage::LocalDirStorage>,
    /// Counts the requests (tests).
    health: super::health::Health,
    /// Full devices of the vault, in the peer table's order.
    candidates: Vec<DeviceId>,
    /// The device that answered last: asked first.
    chosen: Mutex<Option<DeviceId>>,
    /// Lists already answered in this read (the readers list one prefix
    /// several times).
    lists: Mutex<HashMap<String, Vec<String>>>,
}

impl PeerRecords {
    /// One request: the chosen peer first, then the others. A peer that
    /// answers 200 is chosen. One that does not hold a record (404 "not
    /// here"), cannot read its own storages (503), serves no records, or
    /// does not know the path (an older version: 404 "not found") is
    /// skipped and the next one asked: a record the ledger announces may
    /// be on another peer. Only when no peer has it and one said "not
    /// here" is it missing (`missing_ok`).
    fn ask(&self, path: &str, missing_ok: bool) -> Result<(u16, Vec<u8>)> {
        let first = self.chosen.lock().unwrap().clone();
        let order: Vec<&DeviceId> = first
            .iter()
            .chain(
                self.candidates
                    .iter()
                    .filter(|d| Some(*d) != first.as_ref()),
            )
            .collect();
        let mut missing = false;
        for d in order {
            self.health
                .note_peer_ask(path.starts_with(records::LIST_PREFIX));
            match self.peers.ask(d, path) {
                Some((200, b)) => {
                    *self.chosen.lock().unwrap() = Some(d.clone());
                    return Ok((200, b));
                }
                Some((404, b)) if missing_ok && b == b"not here" => missing = true,
                Some((s, _)) => log::debug!("p2p: {path} from {}: {s}", d.short()),
                None => {}
            }
        }
        if missing {
            return Ok((404, b"not here".to_vec()));
        }
        Err(crate::storage::network_unavailable(
            "records from peers",
            "no full device of the vault answered",
        ))
    }
}

impl Storage for PeerRecords {
    fn name(&self) -> &str {
        "peers"
    }
    fn put_if_absent(&self, _key: &str, _data: &[u8]) -> Result<bool> {
        bail!("records read through a peer are read-only")
    }
    fn get(&self, key: &str) -> Result<Option<Vec<u8>>> {
        if !records::name_ok(key) {
            return Ok(None);
        }
        for l in &self.local {
            if let Ok(Some(b)) = l.get_bounded(key, crate::record::MAX_PART_READ) {
                return Ok(Some(b));
            }
        }
        let (status, body) = self.ask(&records::get_path(key), true)?;
        Ok((status == 200).then_some(body))
    }
    fn get_bounded(&self, key: &str, max: u64) -> Result<Option<Vec<u8>>> {
        match self.get(key)? {
            Some(b) if b.len() as u64 > max => {
                Err(crate::storage::too_large(key, b.len() as u64, max))
            }
            other => Ok(other),
        }
    }
    fn exists(&self, key: &str) -> Result<bool> {
        Ok(self.get(key)?.is_some())
    }
    fn list(&self, prefix: &str) -> Result<Vec<String>> {
        if let Some(l) = self.lists.lock().unwrap().get(prefix) {
            return Ok(l.clone());
        }
        if !records::prefix_ok(prefix) {
            return Ok(Vec::new());
        }
        let (_, body) = self.ask(&records::list_path(prefix), false)?;
        let names: Vec<String> = records::parse_list(&body)
            .into_iter()
            .filter(|n| n.starts_with(prefix))
            .collect();
        self.lists
            .lock()
            .unwrap()
            .insert(prefix.to_string(), names.clone());
        Ok(names)
    }
    fn delete(&self, _key: &str) -> Result<()> {
        bail!("records read through a peer are read-only")
    }
}

impl Engine {
    /// What this device answers to peers that ask for records: its hot
    /// metadata storages. `None` for a member device or without a storage.
    pub(super) fn peer_record_source(
        &self,
    ) -> Option<Arc<dyn crate::p2p::v3::records::RecordSource>> {
        if self.vault.member {
            return None;
        }
        let drained = self.drained_storages();
        let specs: Vec<(StorageSpec, crate::storage::OpenOptions)> = self
            .config
            .storages
            .iter()
            .filter(|s| {
                !s.is_cold()
                    && !s.is_data_only()
                    && !matches!(s, StorageSpec::Pool { .. })
                    && !drained.contains(s.name())
            })
            .map(|s| {
                (
                    s.clone(),
                    crate::storage::OpenOptions {
                        conditional_writes: self.config.conditional_writes.get(s.name()).copied(),
                    },
                )
            })
            .collect();
        if specs.is_empty() {
            return None;
        }
        let local = [
            self.pending_records(),
            self.own_records(),
            self.records_mirror(),
        ]
        .into_iter()
        .filter_map(|l| l.ok())
        .collect();
        let secrets = self
            .secret_store()
            .map(|s| {
                s.secrets
                    .iter()
                    .map(|(k, v)| (k.clone(), zeroize::Zeroizing::new(v.clone())))
                    .collect()
            })
            .unwrap_or_default();
        let readers = self
            .full_device_keys()
            .keys()
            .map(|d| DeviceId::from_bytes(d))
            .collect();
        Some(Arc::new(StorageRecords {
            local,
            specs,
            secrets,
            opened: OnceLock::new(),
            health: self.health.clone(),
            readers,
        }))
    }

    /// The records of the full devices of the vault this device reaches
    /// over peer-to-peer, for a read while no storage answers. `None`
    /// without a peer table or a full device in it.
    pub(super) fn peer_records(&self) -> Option<PeerRecords> {
        let peers = self.peers.clone()?;
        let full: BTreeSet<DeviceId> = self
            .full_device_keys()
            .keys()
            .map(|d| DeviceId::from_bytes(d))
            .collect();
        let candidates: Vec<DeviceId> = peers
            .ordered_devices()
            .into_iter()
            .filter(|d| full.contains(d))
            .collect();
        if candidates.is_empty() {
            return None;
        }
        let local = [self.records_mirror(), self.pending_records()]
            .into_iter()
            .filter_map(|l| l.ok())
            .collect();
        Some(PeerRecords {
            peers,
            local,
            health: self.health.clone(),
            candidates,
            chosen: Mutex::new(None),
            lists: Mutex::new(HashMap::new()),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::p2p::v3::records::RecordSource;
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

    /// A storage behind a link that may be black-holed: while `up` is
    /// false every call fails with a network error (at once here; a real
    /// one waits for its timeout first). Every call is counted.
    struct Link {
        up: Arc<AtomicBool>,
        calls: Arc<AtomicU64>,
    }

    impl Link {
        fn call<T>(&self, v: T) -> Result<T> {
            self.calls.fetch_add(1, Ordering::Relaxed);
            if self.up.load(Ordering::Relaxed) {
                Ok(v)
            } else {
                Err(crate::storage::network_unavailable(
                    "GET s3",
                    "timed out (simulated)",
                ))
            }
        }
    }

    impl Storage for Link {
        fn name(&self) -> &str {
            "s3"
        }
        fn put_if_absent(&self, _: &str, _: &[u8]) -> Result<bool> {
            self.call(true)
        }
        fn get(&self, _: &str) -> Result<Option<Vec<u8>>> {
            self.call(None)
        }
        fn exists(&self, _: &str) -> Result<bool> {
            self.call(false)
        }
        fn list(&self, _: &str) -> Result<Vec<String>> {
            self.call(Vec::new())
        }
        fn delete(&self, _: &str) -> Result<()> {
            self.call(())
        }
    }

    const DEV: &str = "vault/devices/00112233445566778899aabbccddeeff/";

    fn rec(seq: u64) -> String {
        format!("{DEV}{seq:016}-0000.rec")
    }

    struct Fixture {
        _dir: tempfile::TempDir,
        health: super::super::health::Health,
        up: Arc<AtomicBool>,
        calls: Arc<AtomicU64>,
        source: StorageRecords,
    }

    /// A device whose own copy holds record 1 and whose one storage is
    /// black-holed.
    fn fixture() -> Fixture {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("state")).unwrap();
        let health = super::super::health::Health::new(dir.path());
        let mirror =
            crate::storage::LocalDirStorage::new("mirror".into(), dir.path().join("mirror"))
                .unwrap();
        mirror.put_if_absent(&rec(1), b"one").unwrap();
        let up = Arc::new(AtomicBool::new(false));
        let calls = Arc::new(AtomicU64::new(0));
        let link: Box<dyn Storage> = Box::new(Link {
            up: up.clone(),
            calls: calls.clone(),
        });
        let source = StorageRecords {
            local: vec![mirror],
            specs: Vec::new(),
            secrets: Vec::new(),
            opened: OnceLock::from(vec![Box::new(super::super::health::HealthStorage::new(
                link,
                health.clone(),
            )) as Box<dyn Storage>]),
            health: health.clone(),
            readers: BTreeSet::new(),
        };
        Fixture {
            _dir: dir,
            health,
            up,
            calls,
            source,
        }
    }

    /// With the WAN black-holed, a peer's sync asks for many lists in a
    /// row. Only the first may wait for the dead storage: the others are
    /// answered from this device's own copy without asking it again (each
    /// used to wait for the storage's timeout).
    #[test]
    fn a_dead_storage_is_asked_once_not_per_peer_request() {
        let f = fixture();
        assert_eq!(f.source.list("vault/").unwrap(), vec![rec(1)]);
        assert_eq!(f.calls.load(Ordering::Relaxed), 1);
        for _ in 0..15 {
            assert_eq!(f.source.list("vault/devices/").unwrap(), vec![rec(1)]);
            assert_eq!(f.source.get(&rec(1)).unwrap().unwrap(), b"one");
            // Not in the own copy and no storage answers: "no storage
            // answers" (503), the asker tries another peer.
            assert!(f.source.get(&rec(2)).is_err());
        }
        assert_eq!(
            f.calls.load(Ordering::Relaxed),
            1,
            "the dead storage was asked again"
        );
        // Between runs (the run's marks are gone) it still rests.
        f.health.end_run();
        f.source.list("vault/").unwrap();
        assert_eq!(f.calls.load(Ordering::Relaxed), 1);

        // It answers again and the rest ends ("Retry"): asked again.
        f.up.store(true, Ordering::Relaxed);
        f.health.clear();
        assert_eq!(f.source.list("vault/").unwrap(), vec![rec(1)]);
        assert_eq!(f.source.get(&rec(2)).unwrap(), None);
        assert_eq!(f.calls.load(Ordering::Relaxed), 3);
    }

    /// A storage the device's own sync found down is not asked at all for
    /// a peer.
    #[test]
    fn a_storage_the_sync_found_down_is_not_asked_for_a_peer() {
        let f = fixture();
        let e = crate::storage::network_unavailable("GET s3", "timed out");
        assert!(f.health.failed("s3", &e));
        assert_eq!(f.source.list("vault/").unwrap(), vec![rec(1)]);
        assert!(f.source.get(&rec(2)).is_err());
        assert_eq!(f.calls.load(Ordering::Relaxed), 0);
    }
}
