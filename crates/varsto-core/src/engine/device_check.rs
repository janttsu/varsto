// SPDX-License-Identifier: AGPL-3.0-only
//! The device check between syncs (`Engine::refresh_devices`): a listing
//! per storage, and the records are read only when it shows a change.
//!
//! Records are written once (put-if-absent), so what another device does
//! shows as a name that was not there before. Names are kept for each
//! storage on its own: a record one storage holds under a name that another
//! storage had already shown (two devices writing one epoch number) is new
//! on that storage and is read.
//!
//! A listing cannot show a storage that replaces the bytes under a name it
//! already had. That is found when a record is read from the storage again:
//! records read earlier are used for at most an hour, a day on a phone
//! (`round_records::full_read_every`), by the sync rounds and by this check,
//! which also reads through the membership once [`FULL_READ_SECS`] have
//! passed since it last did.
//!
//! A name counts as seen only when its record was got: a read that failed
//! or found nothing (`read_watch`) is tried again at the next check.

use super::p2p3::DirectoryRead;
use super::read_watch::ReadFaultHook;
use super::*;
use crate::p2p::v3::PeerDirectory;

/// The longest the check goes on listings alone.
pub(super) const FULL_READ_SECS: i64 = 3600;

/// The record names one storage listed.
#[derive(Clone, Default, PartialEq, Eq)]
struct Names {
    /// Membership and organization records.
    membership: BTreeSet<String>,
    /// Peer records (`vault/peers/`).
    peers: BTreeSet<String>,
}

impl Names {
    fn list(storage: &dyn Storage) -> Result<Names> {
        let mut out = Names::default();
        for name in storage.list("vault/")? {
            // Letters have their own service; other objects under
            // `vault/` that are not records (the storage's identity, a
            // probe) say nothing about the membership.
            if !name.ends_with(".rec") || name.starts_with("vault/letters/") {
                continue;
            }
            if name.starts_with("vault/peers/") {
                out.peers.insert(name);
            } else {
                out.membership.insert(name);
            }
        }
        out.membership.extend(storage.list("org/")?);
        Ok(out)
    }
}

/// What the check remembers between runs (in memory only: a service that
/// starts reads everything once).
#[derive(Default)]
pub(super) struct DeviceCheck {
    /// Per storage, the names listed before the last complete read.
    seen: BTreeMap<String, Names>,
    /// When the last complete read was (`util::now_utc`).
    full_utc: Option<i64>,
    /// Storages whose peer records may differ from those last read from
    /// them, and were not read since.
    peers_unread: BTreeSet<String>,
    /// Storages the last check could list.
    listed: BTreeSet<String>,
}

impl Engine {
    /// Look for what other devices published since (a device that just
    /// joined, a folder, a removal, a new key), without a sync: a listing
    /// of the records on every storage, and the records themselves only
    /// when a storage lists something new (see the module). True when the
    /// vault's device list changed. The service asks every few seconds
    /// after something that may have added a device and backs off.
    pub fn refresh_devices(&mut self) -> Result<bool> {
        // What this device wrote while a storage was away goes out first.
        if !self.vault.member && self.records_waiting3() > 0 {
            if let Err(e) = self.flush_records3() {
                log::warn!("membership changes not uploaded: {e:#}");
            }
        }
        // Records read before are not read again (`round_records`).
        let _round = self.records_round_guard();
        // Listed before the read: what lands during the read is new next
        // time.
        let listed = self.list_record_names()?;
        self.device_check.listed = listed.iter().map(|(s, _)| s.clone()).collect();
        let now = util::now_utc();
        let check = &self.device_check;
        let changed = |part: fn(&Names) -> &BTreeSet<String>| {
            listed
                .iter()
                .any(|(s, n)| check.seen.get(s).map(part) != Some(part(n)))
        };
        let membership = changed(|n| &n.membership);
        let peers = changed(|n| &n.peers);
        let old = check
            .full_utc
            .is_none_or(|t| now.saturating_sub(t).abs() >= FULL_READ_SECS);
        // An epoch this device started and has not finished is finished by
        // a read.
        let unfinished = !self.vault.member && self.has_pending_keys();
        if !membership && !old && !unfinished {
            if peers {
                self.mark_peer_records_unread();
                for (s, n) in listed {
                    self.device_check.seen.entry(s).or_default().peers = n.peers;
                }
            }
            return Ok(false);
        }
        let before = self.devices.devices.len();
        let watch = self.read_watch.clone();
        let (pulled, gaps) = watch.watch(|| self.pull_registry());
        pulled?;
        // The trust the peer records are judged by may have changed.
        self.mark_peer_records_unread();
        // A storage that was listed but then left out of the read
        // (`health`: it failed in between) has not been read.
        let read: BTreeSet<String> = self
            .member_storages()?
            .iter()
            .map(|(_, s)| s.name().to_string())
            .collect();
        for (storage, mut names) in listed {
            if !read.contains(&storage) {
                continue;
            }
            if gaps.storages.contains(&storage) {
                self.device_check.seen.remove(&storage);
                continue;
            }
            names
                .membership
                .retain(|k| !gaps.objects.contains(&(storage.clone(), k.clone())));
            self.device_check.seen.insert(storage, names);
        }
        self.device_check.full_utc = Some(now);
        Ok(self.devices.devices.len() != before)
    }

    /// The record names on every storage that answers; an error when none
    /// does. A storage that does not answer keeps the names it had.
    fn list_record_names(&self) -> Result<Vec<(String, Names)>> {
        let open = self.member_storages()?;
        let mut out = Vec::with_capacity(open.len());
        let mut failed = None;
        for (_, storage) in &open {
            match Names::list(&**storage) {
                Ok(n) => out.push((storage.name().to_string(), n)),
                Err(e) => {
                    log::debug!(storage = storage.name(); "records not listed: {e:#}");
                    failed.get_or_insert(e);
                }
            }
        }
        if out.is_empty() {
            if let Some(e) = failed {
                return Err(e.context("no storage could be listed for new records"));
            }
            if self.member_storages_left_out(open.len()) {
                return Err(anyhow::Error::new(super::health::StorageDown {
                    storage: String::new(),
                    reason: "every storage is down or resting in this run".into(),
                }));
            }
        }
        Ok(out)
    }

    fn mark_peer_records_unread(&mut self) {
        let all = self.config.storages.iter().map(|s| s.name().to_string());
        self.device_check.peers_unread.extend(all);
    }

    /// Whether a storage the last check could list may hold peer records
    /// that differ from those last read from it.
    pub fn peer_records_stale(&self) -> bool {
        !self
            .device_check
            .peers_unread
            .is_disjoint(&self.device_check.listed)
    }

    /// `peer_directory_read`, noting which storages gave all their peer
    /// records. One that was left out (down or resting), failed or did not
    /// give a record stays unread.
    pub fn read_peer_records(&mut self) -> (PeerDirectory, DirectoryRead) {
        let _round = self.records_round_guard();
        let watch = self.read_watch.clone();
        let ((directory, read), gaps) = watch.watch(|| self.peer_directory_read());
        if self.vault.member || self.peer_devices().is_empty() {
            self.device_check.peers_unread.clear();
        }
        for storage in read.read.iter().filter(|s| gaps.none_on(s)) {
            self.device_check.peers_unread.remove(storage);
        }
        (directory, read)
    }

    /// Tests: let `hook` answer reads in a storage's place.
    #[doc(hidden)]
    pub fn set_read_fault_hook(&mut self, hook: Option<ReadFaultHook>) {
        self.read_watch.set_fault(hook);
    }

    /// Tests: as if [`FULL_READ_SECS`] had passed since the last full read,
    /// and the kept records were old enough to be read again.
    #[doc(hidden)]
    pub fn age_device_check(&mut self) {
        let mobile = crate::conditions::process().view().mobile;
        self.age_kept_records(crate::round_records::full_read_every(mobile));
        if let Some(t) = self.device_check.full_utc.as_mut() {
            *t -= FULL_READ_SECS;
        }
    }
}
