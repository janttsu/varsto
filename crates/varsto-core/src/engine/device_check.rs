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
//! already had. That is found by the reads that have not changed: every
//! sync round reads the records from the storages, and this check does too
//! once [`FULL_READ_SECS`] have passed since its last full read.

use super::*;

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
    /// Peer records may have changed since they were last read.
    peers_stale: bool,
    /// The last membership read left something unread (a storage did not
    /// answer in the middle of it, a re-key failed): it is not complete.
    pub(super) read_gap: bool,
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
        // Listed before the read: what lands during the read is new next
        // time.
        let listed = self.list_record_names()?;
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
                self.device_check.peers_stale = true;
                for (s, n) in listed {
                    self.device_check.seen.entry(s).or_default().peers = n.peers;
                }
            }
            return Ok(false);
        }
        let before = self.devices.devices.len();
        self.device_check.read_gap = false;
        self.pull_registry()?;
        // The trust the peer records are judged by may have changed.
        self.device_check.peers_stale = true;
        if !self.device_check.read_gap {
            // A storage that was listed but then left out of the read
            // (`health`: it failed in between) has not been read.
            let read: BTreeSet<String> = self
                .member_storages()?
                .iter()
                .map(|(_, s)| s.name().to_string())
                .collect();
            self.device_check
                .seen
                .extend(listed.into_iter().filter(|(s, _)| read.contains(s)));
            self.device_check.full_utc = Some(now);
        }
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

    /// Whether the peer records may differ from those last read: a storage
    /// listed new ones, or the membership was read again.
    pub fn peer_records_stale(&self) -> bool {
        self.device_check.peers_stale
    }

    /// The peer records were read from every storage.
    pub fn peer_records_read(&mut self) {
        self.device_check.peers_stale = false;
    }

    /// Tests: as if [`FULL_READ_SECS`] had passed since the last full read.
    #[doc(hidden)]
    pub fn age_device_check(&mut self) {
        if let Some(t) = self.device_check.full_utc.as_mut() {
            *t -= FULL_READ_SECS;
        }
    }
}
