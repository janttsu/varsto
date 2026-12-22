// SPDX-License-Identifier: AGPL-3.0-only
//! Storage health: one storage that cannot be reached never fails a whole
//! run (`docs/spec/alpha-0-format.md` section 79.1).
//!
//! - **Per run.** The first network error of a storage (refused or reset
//!   connection, timeout, unknown host, an HTTP 502/503/504, an rclone
//!   remote that cannot be dialled) marks it down for the rest of the
//!   operation: `open_storages` leaves it out, and a backend opened before
//!   answers every later call at once with `StorageDown` instead of waiting
//!   for the network again. The marks end with the operation
//!   (`finish_storages`) and are set afresh when a sync starts.
//! - **Name lookups.** A name that does not resolve (DNS) fails at once
//!   like any network error: nothing sleeps or asks again inside a call
//!   (the engine lock is held, and the round's peer-to-peer work waits).
//!   The storage rests `FIRST_REST_SECS`, doubling up to
//!   `MAX_RESOLVE_REST_SECS`, shorter than other failures: a travelling
//!   phone's lost lookups end soon, yet broken DNS does not cost every round.
//! - **No network.** While the device's conditions say there is no network
//!   at all (`conditions::Network::None`), a storage call fails at once
//!   without being tried, nothing rests and nothing is warned about.
//! - **Across runs.** A storage that failed rests: `state/storage-health.json`
//!   keeps when it last failed and when it is tried next (30 s, doubling
//!   up to 10 minutes). A sync that starts while it rests leaves it out
//!   from the start; the first call that succeeds clears the entry.
//!   `Engine::retry_storages_now` ends every rest (a "Retry" button).
//! - **Warnings.** One warning per storage per outage (when it starts) and
//!   one line when it answers again, with how long it was away; the
//!   failures between are debug lines. `Health::warn_once` does the same
//!   for other messages of an outage (the membership read).
//! - **Partial writes heal.** A record or organization object that reached
//!   only some storages is queued for the others (`heal`), and
//!   `heal_partial_writes` copies it there once they answer again.
//! - **Report.** `Engine::storage_health` lists the storages that are
//!   down or resting, for `status` and the UI.

use super::*;
use std::sync::{Arc, Mutex};

const HEALTH_FILE: &str = "storage-health.json";
/// The first rest after a failure, doubled per failure in a row up to
/// `MAX_REST_SECS`.
const FIRST_REST_SECS: i64 = 30;
const MAX_REST_SECS: i64 = 600;
/// The longest rest after failed name lookups (they double from
/// `FIRST_REST_SECS` like other failures, but stop sooner).
const MAX_RESOLVE_REST_SECS: i64 = 240;
/// At most this many objects wait per storage to be copied there later;
/// beyond it, the oldest are dropped (`replicate_records3` and the
/// readers' merging over all storages cover them too).
const HEAL_MAX: usize = 10_000;

/// A storage that failed with a network error, as `state/storage-health.json`
/// keeps it.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
struct Rest {
    /// When the failures in a row began (UTC seconds).
    since_utc: i64,
    last_failure_utc: i64,
    /// Not tried by a sync before this time.
    next_try_utc: i64,
    failures: u32,
    error: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct HealthFile {
    #[serde(default)]
    down: BTreeMap<String, Rest>,
    /// Storage identities (`verify::storage_identity`) by name, so a pull
    /// can report an unreachable storage to the rollback judge.
    #[serde(default)]
    ids: BTreeMap<String, String>,
    /// Objects written to some storages but not to these (by storage name),
    /// copied there by `heal_partial_writes`.
    #[serde(default)]
    heal: BTreeMap<String, BTreeSet<String>>,
    /// The highest seq this device wrote of a record stream while one of
    /// its storages was down (`records3_io::write_record3`): a storage
    /// that holds that record may be the one that is down now.
    #[serde(default)]
    written: BTreeMap<String, u64>,
}

#[derive(Default)]
struct Inner {
    /// Storages marked down in this run: name -> why.
    dead: BTreeMap<String, String>,
    /// Storages left out of a round's first pass because they answer
    /// slowly (`Engine::announce_first`): left out like a storage that is
    /// down, but nothing is counted against them, nothing rests and
    /// nothing is warned about; they are read in the full pass after.
    deferred: BTreeSet<String>,
    /// Seconds a listing of each storage took, as a moving mean, and how
    /// many were measured (`slow_storages`).
    latency: BTreeMap<String, (f64, u32)>,
    file: Option<HealthFile>,
    /// Tests: storages that fail calls as if unreachable (`Fault`).
    simulated: BTreeMap<String, Fault>,
    /// Messages of an outage warned about already (`warn_once`); cleared
    /// when a storage answers again.
    warned: BTreeSet<String>,
    /// The device's conditions: no network means no storage call, a
    /// camera link no failure (`set_conditions`); none: the process's.
    conditions: Option<Arc<crate::conditions::Conditions>>,
    /// Warnings logged so far (tests of the rate limit).
    warnings: u64,
    /// Requests for records sent to peers: lists and gets (tests).
    peer_asks: (u64, u64),
    /// `Some` while a sync round runs (`Engine::sync_round`): the forks
    /// the round's ledger pull found, once it pulled.
    round: Option<Option<Vec<DeviceId>>>,
}

/// A simulated outage of a storage (tests).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fault {
    /// Every call fails like a refused connection.
    Refused,
    /// The next `n` calls fail like a name that does not resolve (DNS);
    /// `u32::MAX` for every call.
    Resolve(u32),
    /// Every call answers, after this many milliseconds (a slow link).
    Slow(u64),
}

/// The health of the storages of one engine; cheap to clone (shared).
#[derive(Clone)]
pub(super) struct Health {
    path: PathBuf,
    inner: Arc<Mutex<Inner>>,
}

/// The error a storage marked down answers with, without asking it again.
#[derive(Debug, Clone)]
pub struct StorageDown {
    pub storage: String,
    pub reason: String,
}

impl std::fmt::Display for StorageDown {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.storage.is_empty() {
            write!(f, "storage unreachable: {}", self.reason)
        } else {
            write!(
                f,
                "storage {} is unreachable ({}); skipped until it answers again",
                self.storage, self.reason
            )
        }
    }
}

impl std::error::Error for StorageDown {}

/// One storage that is down or resting, for `status` and the UI.
#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct StorageHealth {
    pub storage: String,
    /// Marked down during the current or last operation.
    pub down_now: bool,
    /// Failing since (UTC seconds); 0 when only this run saw it fail.
    pub since_utc: i64,
    pub last_failure_utc: i64,
    /// A sync does not try it before this time (UTC seconds).
    pub next_try_utc: i64,
    pub failures: u32,
    pub error: String,
    /// Objects waiting to be copied there once it answers.
    pub pending_writes: usize,
}

/// Whether `e` says that a storage could not be reached (as opposed to an
/// answer that was wrong: a refused key, a damaged object, a full disk).
/// Network trouble is tolerated per storage; anything else stops as before.
/// One classifier for all of Varsto: `storage::is_network_error`.
pub use crate::storage::is_network_error;
use crate::storage::is_resolve_error;

/// The rest after `failures` failures in a row.
fn rest_secs(failures: u32) -> i64 {
    let shift = failures.saturating_sub(1).min(10);
    (FIRST_REST_SECS << shift).min(MAX_REST_SECS)
}

impl Health {
    pub(super) fn new(home: &Path) -> Health {
        Health {
            path: home.join("state").join(HEALTH_FILE),
            inner: Arc::new(Mutex::new(Inner::default())),
        }
    }

    pub(super) fn with_conditions(home: &Path, c: Arc<crate::conditions::Conditions>) -> Health {
        let h = Health::new(home);
        h.set_conditions(c);
        h
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn file<'a>(&self, inner: &'a mut Inner) -> &'a mut HealthFile {
        inner
            .file
            .get_or_insert_with(|| util::read_json_or_default(&self.path).unwrap_or_default())
    }

    fn save(&self, inner: &mut Inner) {
        let f = self.file(inner).clone();
        if let Some(dir) = self.path.parent() {
            if !dir.is_dir() {
                return; // a wiped device directory: nothing to keep
            }
        }
        if let Err(e) = util::write_json(&self.path, &f) {
            log::debug!("{}: {e:#}", self.path.display());
        }
    }

    pub(super) fn set_conditions(&self, c: Arc<crate::conditions::Conditions>) {
        self.lock().conditions = Some(c);
    }

    /// Why `storage` is down in this run (or left out of a round's first
    /// pass), if it is.
    pub(super) fn dead(&self, storage: &str) -> Option<String> {
        let inner = self.lock();
        if inner.deferred.contains(storage) {
            return Some("left for the full pass of the round (slow)".into());
        }
        inner.dead.get(storage).cloned()
    }

    /// Leave `storages` out until `undefer` (`Engine::announce_first`).
    pub(super) fn defer(&self, storages: &[String]) {
        self.lock().deferred.extend(storages.iter().cloned());
    }

    pub(super) fn undefer(&self) {
        self.lock().deferred.clear();
    }

    /// A listing of `storage` that answered after `secs`.
    pub(super) fn note_latency(&self, storage: &str, secs: f64) {
        let mut inner = self.lock();
        let e = inner
            .latency
            .entry(storage.to_string())
            .or_insert((secs, 0));
        e.0 = if e.1 == 0 {
            secs
        } else {
            0.7 * e.0 + 0.3 * secs
        };
        e.1 = e.1.saturating_add(1);
    }

    /// Mean seconds per listing of `storage` and how many were measured.
    pub(super) fn latency(&self, storage: &str) -> Option<(f64, u32)> {
        self.lock().latency.get(storage).copied()
    }

    /// The next step of the round pulls the ledger again (after the first
    /// pass left storages out).
    pub(super) fn forget_round_pull(&self) {
        let mut inner = self.lock();
        if inner.round.is_some() {
            inner.round = Some(None);
        }
    }

    /// Whether `storage` is not to be asked now: down in this run, resting
    /// after failures (also between runs, when the marks of a run are
    /// gone), or the device has no network at all. For callers outside a
    /// run, such as the answers to peers (`peer_records`).
    pub(super) fn away(&self, storage: &str) -> bool {
        if self.offline() {
            return true;
        }
        let now = util::now_utc();
        let mut inner = self.lock();
        if inner.dead.contains_key(storage) {
            return true;
        }
        self.file(&mut inner)
            .down
            .get(storage)
            .is_some_and(|r| r.next_try_utc > now)
    }

    /// Note a failed call of `storage`. A network error marks it down for
    /// this run (once) and makes it rest; true when it was one.
    pub(super) fn failed(&self, storage: &str, e: &anyhow::Error) -> bool {
        if !is_network_error(e) {
            return false;
        }
        let offline = self.offline();
        let mut inner = self.lock();
        if inner.dead.contains_key(storage) || inner.deferred.contains(storage) {
            return true;
        }
        // Joined to a camera's Wi-Fi the phone has no other network: the
        // failure is the link's, not the storage's. Skip the storage for
        // this run, but count no failure and set no rest.
        let conditions = inner
            .conditions
            .clone()
            .unwrap_or_else(crate::conditions::process);
        if conditions.camera_link() {
            log::debug!(storage = storage; "storage skipped while the phone is on the camera's network: {e:#}");
            inner.dead.insert(
                storage.to_string(),
                crate::conditions::Reason::Camera.describe().to_string(),
            );
            return true;
        }
        let why = format!("{e:#}");
        inner.dead.insert(storage.to_string(), why.clone());
        if offline {
            // No network at all: not the storage's fault, nothing rests
            // and nothing is warned about.
            log::debug!(storage = storage; "no network, storage skipped in this run: {why}");
            return true;
        }
        // A transfer that stalls now shows what it waits for (`activity`).
        crate::activity::note_trouble(crate::activity::WAIT_STORAGE, storage);
        let now = util::now_utc();
        let f = self.file(&mut inner);
        let r = f.down.entry(storage.to_string()).or_default();
        // One warning per outage, when it starts.
        let warned = r.failures == 0;
        if warned {
            r.since_utc = now;
            log::warn!(storage = storage; "storage unreachable, skipped for the rest of this run: {why}");
        } else {
            log::debug!(storage = storage; "storage still unreachable ({} failures since {}): {why}", r.failures + 1, r.since_utc);
        }
        r.failures = r.failures.saturating_add(1);
        r.last_failure_utc = now;
        // A name that does not resolve says this device's network is away:
        // it rests shorter than a storage that refuses.
        r.next_try_utc = now
            + if is_resolve_error(e) {
                rest_secs(r.failures).min(MAX_RESOLVE_REST_SECS)
            } else {
                rest_secs(r.failures)
            };
        r.error = why;
        if warned {
            inner.warnings += 1;
        }
        self.save(&mut inner);
        true
    }

    /// Note a call of `storage` that succeeded: a rest it was in ends.
    pub(super) fn succeeded(&self, storage: &str) {
        let mut inner = self.lock();
        if let Some(r) = self.file(&mut inner).down.remove(storage) {
            crate::activity::trouble_over(storage);
            let away = (util::now_utc() - r.since_utc).max(0);
            log::info!(storage = storage; "storage answers again after {away} s away ({} failures)", r.failures);
            inner.warned.clear();
            self.save(&mut inner);
        }
    }

    /// Warn about `message` once per outage (`key` names the message): a
    /// debug line while it lasts, a warning again after a storage answered.
    pub(super) fn warn_once(&self, key: &str, message: &str) {
        let first = self.lock().warned.insert(key.to_string());
        if first && !self.offline() {
            log::warn!("{message}");
            self.lock().warnings += 1;
        } else {
            log::debug!("{message}");
        }
    }

    /// Count one request for records sent to a peer.
    pub(super) fn note_peer_ask(&self, list: bool) {
        let mut inner = self.lock();
        if list {
            inner.peer_asks.0 += 1;
        } else {
            inner.peer_asks.1 += 1;
        }
    }

    /// Whether the device's conditions say there is no network at all.
    fn offline(&self) -> bool {
        let c = self.lock().conditions.clone();
        c.is_some_and(|c| c.no_network())
    }

    /// A new run: forget this run's marks, read what another process of
    /// this device learned, and mark the storages that still rest.
    pub(super) fn begin_run(&self) {
        let mut inner = self.lock();
        inner.dead.clear();
        inner.file = None;
        let now = util::now_utc();
        let resting: Vec<(String, String)> = self
            .file(&mut inner)
            .down
            .iter()
            .filter(|(_, r)| r.next_try_utc > now)
            .map(|(n, r)| (n.clone(), format!("resting after: {}", r.error)))
            .collect();
        for (name, why) in resting {
            log::debug!(storage = name.as_str(); "storage skipped by this sync: {why}");
            inner.dead.insert(name, why);
        }
    }

    /// The end of an operation: its marks go (the rests stay).
    pub(super) fn end_run(&self) {
        self.lock().dead.clear();
    }

    /// End every rest and mark: every storage is tried again at once.
    pub(super) fn clear(&self) {
        let mut inner = self.lock();
        inner.dead.clear();
        self.file(&mut inner).down.clear();
        self.save(&mut inner);
    }

    pub(super) fn simulate_down(&self, storage: &str, down: bool) {
        self.simulate(storage, down.then_some(Fault::Refused));
    }

    pub(super) fn simulate(&self, storage: &str, fault: Option<Fault>) {
        let mut inner = self.lock();
        match fault {
            Some(f) => inner.simulated.insert(storage.to_string(), f),
            None => inner.simulated.remove(storage),
        };
    }

    /// The simulated failure of the next call of `storage`, if any.
    fn simulated(&self, storage: &str) -> Option<anyhow::Error> {
        let mut inner = self.lock();
        let fault = inner.simulated.get_mut(storage)?;
        if let Fault::Slow(ms) = *fault {
            drop(inner);
            std::thread::sleep(std::time::Duration::from_millis(ms));
            return None;
        }
        Some(match fault {
            Fault::Refused => anyhow::Error::new(std::io::Error::new(
                std::io::ErrorKind::ConnectionRefused,
                "simulated outage",
            ))
            .context(format!("storage {storage}")),
            Fault::Resolve(0) => {
                inner.simulated.remove(storage);
                return None;
            }
            Fault::Slow(_) => return None,
            Fault::Resolve(n) => {
                if *n != u32::MAX {
                    *n -= 1;
                }
                crate::storage::network_unavailable(
                    format!("GET {storage}"),
                    "dns error: failed to lookup address information: Name or service not known (simulated)",
                )
            }
        })
    }

    pub(super) fn remember_id(&self, storage: &str, id: &str) {
        let mut inner = self.lock();
        let f = self.file(&mut inner);
        if f.ids.get(storage).map(String::as_str) != Some(id) {
            f.ids.insert(storage.to_string(), id.to_string());
            self.save(&mut inner);
        }
    }

    pub(super) fn known_id(&self, storage: &str) -> Option<String> {
        let mut inner = self.lock();
        self.file(&mut inner).ids.get(storage).cloned()
    }

    /// Queue `names` to be copied to `storage` once it answers.
    pub(super) fn queue_heal(&self, storage: &str, names: impl IntoIterator<Item = String>) {
        let mut inner = self.lock();
        let q = self
            .file(&mut inner)
            .heal
            .entry(storage.to_string())
            .or_default();
        q.extend(names);
        while q.len() > HEAL_MAX {
            let first = q.iter().next().cloned();
            match first {
                Some(n) => q.remove(&n),
                None => break,
            };
        }
        self.save(&mut inner);
    }

    /// `names` reached every storage: no queue waits for them any more.
    pub(super) fn forget_heal(&self, names: &BTreeSet<String>) {
        if names.is_empty() {
            return;
        }
        let mut inner = self.lock();
        let f = self.file(&mut inner);
        for q in f.heal.values_mut() {
            q.retain(|n| !names.contains(n));
        }
        f.heal.retain(|_, q| !q.is_empty());
        self.save(&mut inner);
    }

    fn heal_queue(&self) -> BTreeMap<String, BTreeSet<String>> {
        let mut inner = self.lock();
        self.file(&mut inner).heal.clone()
    }

    fn healed(&self, storage: &str, done: &BTreeSet<String>) {
        if done.is_empty() {
            return;
        }
        let mut inner = self.lock();
        let f = self.file(&mut inner);
        if let Some(q) = f.heal.get_mut(storage) {
            q.retain(|n| !done.contains(n));
            if q.is_empty() {
                f.heal.remove(storage);
            }
        }
        self.save(&mut inner);
    }

    pub(super) fn written_seq(&self, stream: &str) -> u64 {
        let mut inner = self.lock();
        self.file(&mut inner)
            .written
            .get(stream)
            .copied()
            .unwrap_or(0)
    }

    pub(super) fn note_written_seq(&self, stream: &str, seq: u64) {
        let mut inner = self.lock();
        let f = self.file(&mut inner);
        let e = f.written.entry(stream.to_string()).or_insert(0);
        if *e < seq {
            *e = seq;
            self.save(&mut inner);
        }
    }

    fn report(&self, configured: &[String]) -> Vec<StorageHealth> {
        let mut inner = self.lock();
        let dead = inner.dead.clone();
        let f = self.file(&mut inner).clone();
        let mut out = Vec::new();
        for name in configured {
            let rest = f.down.get(name);
            let now_dead = dead.get(name);
            if rest.is_none() && now_dead.is_none() {
                continue;
            }
            let r = rest.cloned().unwrap_or_default();
            out.push(StorageHealth {
                storage: name.clone(),
                down_now: now_dead.is_some(),
                since_utc: r.since_utc,
                last_failure_utc: r.last_failure_utc,
                next_try_utc: r.next_try_utc,
                failures: r.failures,
                error: if r.error.is_empty() {
                    now_dead.cloned().unwrap_or_default()
                } else {
                    r.error
                },
                pending_writes: f.heal.get(name).map_or(0, |q| q.len()),
            });
        }
        out
    }

    /// Start a sync round (`Engine::sync_round`); false when one runs.
    fn begin_round(&self) -> bool {
        let mut inner = self.lock();
        if inner.round.is_some() {
            return false;
        }
        inner.round = Some(None);
        true
    }

    fn end_round(&self) {
        self.lock().round = None;
    }

    /// The forks the current round's ledger pull found, once it pulled.
    pub(super) fn round_forks(&self) -> Option<Vec<DeviceId>> {
        self.lock().round.clone().flatten()
    }

    pub(super) fn set_round_forks(&self, forks: &[DeviceId]) {
        let mut inner = self.lock();
        if let Some(r) = inner.round.as_mut() {
            *r = Some(forks.to_vec());
        }
    }
}

/// A storage seen through the health layer: every call of a storage marked
/// down fails at once with `StorageDown`; a network error marks it down;
/// a call that succeeds ends its rest.
pub(super) struct HealthStorage {
    inner: Box<dyn Storage>,
    health: Health,
    name: String,
}

impl HealthStorage {
    pub(super) fn new(inner: Box<dyn Storage>, health: Health) -> HealthStorage {
        let name = inner.name().to_string();
        HealthStorage {
            inner,
            health,
            name,
        }
    }

    fn call<T>(&self, f: impl FnOnce(&dyn Storage) -> Result<T>) -> Result<T> {
        if let Some(reason) = self.health.dead(&self.name) {
            crate::activity::note_trouble(crate::activity::WAIT_STORAGE, &self.name);
            return Err(anyhow::Error::new(StorageDown {
                storage: self.name.clone(),
                reason,
            }));
        }
        if self.health.offline() {
            let e = crate::storage::network_unavailable(
                format!("storage {}", self.name),
                "this device has no network",
            );
            self.health.failed(&self.name, &e);
            return Err(e);
        }
        // One try: a failure (a failed name lookup too) marks the storage
        // down at once; the next round asks again after its rest.
        let r = match self.health.simulated(&self.name) {
            Some(e) => Err(e),
            None => f(self.inner.as_ref()),
        };
        match r {
            Ok(v) => {
                self.health.succeeded(&self.name);
                Ok(v)
            }
            Err(e) => {
                self.health.failed(&self.name, &e);
                Err(e)
            }
        }
    }
}

impl Storage for HealthStorage {
    fn name(&self) -> &str {
        self.inner.name()
    }
    fn put_if_absent(&self, key: &str, data: &[u8]) -> Result<bool> {
        self.call(|s| s.put_if_absent(key, data))
    }
    fn get(&self, key: &str) -> Result<Option<Vec<u8>>> {
        self.call(|s| s.get(key))
    }
    fn get_bounded(&self, key: &str, max: u64) -> Result<Option<Vec<u8>>> {
        self.call(|s| s.get_bounded(key, max))
    }
    fn exists(&self, key: &str) -> Result<bool> {
        self.call(|s| s.exists(key))
    }
    fn list(&self, prefix: &str) -> Result<Vec<String>> {
        let t = std::time::Instant::now();
        let out = self.call(|s| s.list(prefix));
        if out.is_ok() {
            self.health
                .note_latency(&self.name, t.elapsed().as_secs_f64());
        }
        out
    }
    fn list_after(&self, prefix: &str, start_after: &str) -> Result<Vec<String>> {
        let t = std::time::Instant::now();
        let out = self.call(|s| s.list_after(prefix, start_after));
        if out.is_ok() {
            self.health
                .note_latency(&self.name, t.elapsed().as_secs_f64());
        }
        out
    }
    fn delete(&self, key: &str) -> Result<()> {
        self.call(|s| s.delete(key))
    }
    fn get_range(&self, key: &str, offset: u64, len: u64) -> Result<Option<Vec<u8>>> {
        self.call(|s| s.get_range(key, offset, len))
    }
    fn put_pack(&self, members: &[(String, &[u8])]) -> Result<Vec<bool>> {
        self.call(|s| s.put_pack(members))
    }
    fn put_built_pack(
        &self,
        id: &str,
        data: &[u8],
        members: &[(String, crate::packs::PackLoc)],
    ) -> Result<Option<Vec<bool>>> {
        self.call(|s| s.put_built_pack(id, data, members))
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

impl Engine {
    /// `Ok(Some(v))`, or `Ok(None)` when `storage` failed with a network
    /// error (it is then down for the rest of this run); other errors stay
    /// errors.
    pub(super) fn tolerate<T>(&self, storage: &str, r: Result<T>) -> Result<Option<T>> {
        match r {
            Ok(v) => Ok(Some(v)),
            Err(e) if self.health.failed(storage, &e) => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// Whether `storage` is marked down in this run.
    pub(super) fn storage_down(&self, storage: &str) -> bool {
        self.health.dead(storage).is_some()
    }

    /// The storages that are down in this run or resting after failures,
    /// with why and when they are tried next.
    pub fn storage_health(&self) -> Vec<StorageHealth> {
        let names: Vec<String> = self
            .config
            .storages
            .iter()
            .map(|s| s.name().to_string())
            .collect();
        self.health.report(&names)
    }

    /// Try every storage again now: ends every rest (the user pressed
    /// "Retry", or the network came back).
    pub fn retry_storages_now(&mut self) {
        self.health.clear();
    }

    /// Tests: make `storage` fail every call as if it could not be reached
    /// (`down`), or answer again.
    #[doc(hidden)]
    pub fn set_storage_down_for_tests(&mut self, storage: &str, down: bool) {
        self.health.simulate_down(storage, down);
    }

    /// Tests: make `storage` fail calls as `fault` says (`None`: answer
    /// again).
    #[doc(hidden)]
    pub fn set_storage_fault_for_tests(&mut self, storage: &str, fault: Option<Fault>) {
        self.health.simulate(storage, fault);
    }

    /// Tests: the requests for records sent to peers so far, as (lists,
    /// gets).
    #[doc(hidden)]
    pub fn peer_record_asks_for_tests(&self) -> (u64, u64) {
        self.health.lock().peer_asks
    }

    /// Start the record cache's round for a span longer than one
    /// `sync_round` (the service: sync plus upkeep). End it with
    /// `end_records_round`.
    pub fn begin_records_round(&self) {
        self.records.restart();
    }

    /// Forget what the round read; the round goes on.
    pub fn clear_records_round(&self) {
        self.records.clear();
    }

    /// While `on`, the round's kept reads are neither used nor added to
    /// (the engine is handed to someone else for a moment, as the service
    /// does between upkeep steps).
    pub fn suspend_records_round(&self, on: bool) {
        self.records.suspend(on);
    }

    /// Tests and measurements: keep no record reads for the round (what a
    /// sync did before `round_records`).
    #[doc(hidden)]
    pub fn set_round_records_for_tests(&self, on: bool) {
        self.records.set_enabled(on);
    }

    /// Tests: how old a kept record read may get inside a round.
    #[doc(hidden)]
    pub fn set_round_records_max_age_for_tests(&self, age: std::time::Duration) {
        self.records.set_max_age(age);
    }

    /// A round for a step that reads records outside a sync (the device
    /// check), so that it uses the records kept (`round_records`); it
    /// ends when the guard is dropped. Inside a running round: a no-op.
    pub(super) fn records_round_guard(&self) -> RecordsRound {
        RecordsRound {
            records: self.records.clone(),
            owner: self.records.begin(),
        }
    }

    /// Tests: as if the kept records had been read `by` earlier.
    #[doc(hidden)]
    pub fn age_kept_records(&self, by: std::time::Duration) {
        self.records.age_records(by);
    }

    /// End the record cache's round.
    pub fn end_records_round(&self) {
        log_round(&self.records);
    }

    /// Run `f` as one sync round: every step in it that pulls the ledger
    /// once (`pull_ledger_once`) reuses the round's first pull instead of
    /// listing every storage again. Nested rounds join the outer one.
    pub fn sync_round<T>(&mut self, f: impl FnOnce(&mut Engine) -> Result<T>) -> Result<T> {
        // The record reads (`round_records`) are kept for the same span.
        let _round = RecordsRound {
            records: self.records.clone(),
            owner: self.records.begin(),
        };
        if self.health.begin_round() {
            let out = f(self);
            self.health.end_round();
            out
        } else {
            f(self)
        }
    }

    /// Copy the objects queued for storages that were down
    /// (`Health::queue_heal`) from a storage that holds them, now that they
    /// may answer. Best effort: what fails stays queued.
    pub(super) fn heal_partial_writes(&self) -> Result<usize> {
        let queue = self.health.heal_queue();
        // Records sealed while no storage answered wait on this device;
        // they are swept on their own (`heal_kept_records3`).
        let pending = self.pending_records().ok();
        let kept: BTreeSet<String> = pending
            .as_ref()
            .and_then(|p| p.list("").ok())
            .unwrap_or_default()
            .into_iter()
            .collect();
        if queue.is_empty() && kept.is_empty() {
            return Ok(0);
        }
        let storages = self.metadata_storages(true)?;
        let mut copied = 0;
        if !kept.is_empty() {
            match self.heal_kept_records3(&storages) {
                Ok(n) => copied += n,
                Err(e) => log::warn!("records kept on this device not copied: {e:#}"),
            }
        }
        let queue = self.health.heal_queue();
        for (target, names) in queue {
            let Some((_, to)) = storages.iter().find(|(s, _)| s.name() == target) else {
                if !self.config.storages.iter().any(|s| s.name() == target) {
                    // A storage removed meanwhile.
                    self.health.healed(&target, &names);
                }
                continue;
            };
            let mut done = BTreeSet::new();
            'names: for name in names {
                // A record still kept here is the sweep's (above).
                if pending
                    .as_ref()
                    .is_some_and(|p| p.exists(&name).unwrap_or(false))
                {
                    continue;
                }
                // Hot storages first: a cold one is read only when no hot
                // one has the object.
                let mut sources: Vec<&(StorageSpec, Box<dyn Storage>)> = storages
                    .iter()
                    .filter(|(s, _)| s.name() != target && !self.storage_down(s.name()))
                    .collect();
                sources.sort_by_key(|(s, _)| s.is_cold());
                for (spec, from) in sources {
                    let got = match self.tolerate(
                        spec.name(),
                        from.get_bounded(&name, crate::record::MAX_PART_READ),
                    ) {
                        Ok(Some(Some(b))) => b,
                        Ok(_) => continue,
                        Err(e) => {
                            log::debug!("heal {name}: {e:#}");
                            continue;
                        }
                    };
                    match self.tolerate(&target, to.put_if_absent(&name, &got)) {
                        Ok(Some(w)) => {
                            copied += usize::from(w);
                            done.insert(name);
                            continue 'names;
                        }
                        // The target is down again: the rest waits.
                        Ok(None) => break 'names,
                        Err(e) => {
                            log::warn!(storage = target.as_str(); "{name} not copied: {e:#}");
                            continue 'names;
                        }
                    }
                }
                // No reachable storage holds it any more (pruned, or only
                // on a storage that is down): kept while a source is down.
                if storages.iter().all(|(s, _)| !self.storage_down(s.name())) {
                    done.insert(name);
                }
            }
            self.health.healed(&target, &done);
        }
        Ok(copied)
    }
}

/// Ends the record cache's round it started, also when the round panics.
pub(super) struct RecordsRound {
    records: crate::round_records::RoundRecords,
    owner: bool,
}

impl Drop for RecordsRound {
    fn drop(&mut self) {
        if self.owner {
            log_round(&self.records);
        }
    }
}

fn log_round(records: &crate::round_records::RoundRecords) {
    let s = records.end();
    log::debug!(hits = s.hits, misses = s.misses, invalidated = s.invalidated; "round records");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn network_errors_are_told_apart() {
        let refused = anyhow::Error::new(std::io::Error::new(
            std::io::ErrorKind::ConnectionRefused,
            "x",
        ))
        .context("GET s3");
        assert!(is_network_error(&refused));
        let down = anyhow::Error::new(StorageDown {
            storage: "a".into(),
            reason: "r".into(),
        });
        assert!(is_network_error(&down));
        assert!(is_network_error(&anyhow!(
            "rclone lsf ledger/: dial tcp 10.0.0.1:443: i/o timeout"
        )));
        assert!(is_network_error(&anyhow!(
            "The storage asked to slow down (storage s: GET k: HTTP 503 SlowDown)"
        )));
        assert!(!is_network_error(&anyhow!("ledger batch is not a record")));
        assert!(!is_network_error(&anyhow!(
            "The storage refused access (storage s: GET k: HTTP 403 AccessDenied)"
        )));
        let missing = anyhow::Error::new(std::io::Error::new(std::io::ErrorKind::NotFound, "x"));
        assert!(!is_network_error(&missing));
    }

    #[test]
    fn rests_double_up_to_ten_minutes() {
        assert_eq!(rest_secs(1), 30);
        assert_eq!(rest_secs(2), 60);
        assert_eq!(rest_secs(5), 480);
        assert_eq!(rest_secs(6), 600);
        assert_eq!(rest_secs(60), 600);
    }

    #[test]
    fn a_failure_marks_the_run_and_rests_across_runs() {
        let t = tempfile::tempdir().unwrap();
        fs::create_dir_all(t.path().join("state")).unwrap();
        let h = Health::new(t.path());
        let e = anyhow::Error::new(std::io::Error::new(std::io::ErrorKind::TimedOut, "slow"));
        assert!(h.failed("s3", &e));
        assert!(h.dead("s3").is_some());
        // Not a network error: no mark.
        assert!(!h.failed("box", &anyhow!("bad record")));
        assert!(h.dead("box").is_none());
        h.end_run();
        assert!(h.dead("s3").is_none());
        // Another engine of the device (a new process) sees the rest.
        let h2 = Health::new(t.path());
        h2.begin_run();
        assert!(h2.dead("s3").is_some());
        let r = h2.report(&["s3".into(), "box".into()]);
        assert_eq!(r.len(), 1);
        assert_eq!(r[0].failures, 1);
        // An answer ends the rest.
        h2.succeeded("s3");
        let h3 = Health::new(t.path());
        h3.begin_run();
        assert!(h3.dead("s3").is_none());
    }

    fn resolve_failure() -> anyhow::Error {
        crate::storage::network_unavailable(
            "GET s3",
            "dns error: failed to lookup address information: Name or service not known",
        )
    }

    /// An outage of many rounds warns once when it starts and once for the
    /// membership, and again only after the storage answered.
    #[test]
    fn one_warning_per_outage() {
        let t = tempfile::tempdir().unwrap();
        fs::create_dir_all(t.path().join("state")).unwrap();
        let h = Health::new(t.path());
        for _ in 0..50 {
            h.begin_run();
            h.end_run();
            assert!(h.failed("s3", &resolve_failure()));
            h.warn_once("membership", "membership not read");
            h.end_run();
        }
        assert_eq!(h.lock().warnings, 2);
        assert_eq!(h.report(&["s3".into()])[0].failures, 50);
        h.succeeded("s3");
        assert!(h.failed("s3", &resolve_failure()));
        h.warn_once("membership", "membership not read");
        assert_eq!(h.lock().warnings, 4);
    }

    /// A name that does not resolve rests 30 s, doubling to a few minutes
    /// at most: broken DNS does not cost every round, and a lost lookup
    /// soon ends.
    #[test]
    fn a_failed_name_lookup_rests_briefly() {
        let t = tempfile::tempdir().unwrap();
        fs::create_dir_all(t.path().join("state")).unwrap();
        let h = Health::new(t.path());
        let mut rests = Vec::new();
        for _ in 0..8 {
            h.end_run();
            assert!(h.failed("s3", &resolve_failure()));
            let r = &h.report(&["s3".into()])[0];
            rests.push(r.next_try_utc - r.last_failure_utc);
        }
        assert_eq!(rests, [30, 60, 120, 240, 240, 240, 240, 240]);
        assert_eq!(rests[0], FIRST_REST_SECS);
        assert_eq!(h.report(&["s3".into()])[0].failures, 8);
        // Other network errors still double.
        let refused = anyhow::Error::new(std::io::Error::new(
            std::io::ErrorKind::ConnectionRefused,
            "x",
        ));
        h.end_run();
        assert!(h.failed("s3", &refused));
        let r = &h.report(&["s3".into()])[0];
        assert_eq!(r.next_try_utc - r.last_failure_utc, MAX_REST_SECS);
        assert!(crate::storage::is_resolve_error(&resolve_failure()));
        assert!(!crate::storage::is_resolve_error(&refused));
    }

    /// No network at all (the device's conditions): a call is not tried,
    /// nothing rests and nothing is warned about.
    #[test]
    fn no_network_skips_quietly() {
        let t = tempfile::tempdir().unwrap();
        fs::create_dir_all(t.path().join("state")).unwrap();
        let c = Arc::new(crate::conditions::Conditions::new(true));
        let mut none = crate::conditions::DeviceConditions::unrestricted();
        none.network = crate::conditions::Network::None;
        none.updated_utc = c.now();
        c.post(none);
        let h = Health::with_conditions(t.path(), c.clone());
        let dir = tempfile::tempdir().unwrap();
        let inner =
            crate::storage::LocalDirStorage::new("box".into(), dir.path().to_path_buf()).unwrap();
        let s = HealthStorage::new(Box::new(inner), h.clone());
        assert!(is_network_error(&s.get("a").unwrap_err()));
        assert!(h.report(&["box".into()]).iter().all(|r| r.failures == 0));
        h.warn_once("membership", "membership not read");
        assert_eq!(h.lock().warnings, 0);
        // The network is back: the call goes.
        let mut wifi = crate::conditions::DeviceConditions::unrestricted();
        wifi.network = crate::conditions::Network::Wifi;
        wifi.updated_utc = c.now();
        c.post(wifi);
        h.end_run();
        assert_eq!(s.get("a").unwrap(), None);
    }

    /// A call whose name lookup fails is not asked again inside the call
    /// (no sleep under the engine lock): the storage is down at once.
    #[test]
    fn a_failed_lookup_fails_at_once() {
        let t = tempfile::tempdir().unwrap();
        fs::create_dir_all(t.path().join("state")).unwrap();
        let h = Health::new(t.path());
        let dir = tempfile::tempdir().unwrap();
        let inner =
            crate::storage::LocalDirStorage::new("box".into(), dir.path().to_path_buf()).unwrap();
        let s = HealthStorage::new(Box::new(inner), h.clone());
        s.put_if_absent("a", b"1").unwrap();
        h.simulate("box", Some(Fault::Resolve(1)));
        let started = std::time::Instant::now();
        assert!(is_resolve_error(&s.get("a").unwrap_err()));
        assert!(started.elapsed() < std::time::Duration::from_secs(1));
        assert!(h.dead("box").is_some());
        // The next run asks again (the rest ended: a "Retry").
        h.clear();
        h.begin_run();
        assert_eq!(s.get("a").unwrap().unwrap(), b"1");
    }

    #[test]
    fn a_marked_storage_answers_at_once() {
        let t = tempfile::tempdir().unwrap();
        fs::create_dir_all(t.path().join("state")).unwrap();
        let h = Health::new(t.path());
        let dir = tempfile::tempdir().unwrap();
        let inner =
            crate::storage::LocalDirStorage::new("box".into(), dir.path().to_path_buf()).unwrap();
        let s = HealthStorage::new(Box::new(inner), h.clone());
        s.put_if_absent("a", b"1").unwrap();
        h.simulate_down("box", true);
        assert!(is_network_error(&s.get("a").unwrap_err()));
        h.simulate_down("box", false);
        // Still down for this run, without touching the storage.
        let e = s.get("a").unwrap_err();
        assert!(e.downcast_ref::<StorageDown>().is_some(), "{e:#}");
        h.end_run();
        assert_eq!(s.get("a").unwrap().unwrap(), b"1");
    }
}
