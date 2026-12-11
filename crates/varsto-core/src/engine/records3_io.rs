// SPDX-License-Identifier: AGPL-3.0-only
//! Reading and writing the record streams the engine keeps outside the
//! ledger's announcements (`docs/spec/format-3-design.md` section 5): the
//! records of snapshots (announced), access times, analyses and thumbnails
//! (not announced). One place seals a record of this device's stream onto
//! the hot metadata storages and one place reads other writers' streams
//! through the acceptance rule with the engine's keys and trust.

use super::*;
use crate::ledger3::LedgerView as View3;
use crate::record::{
    Acceptor, DeviceSigner, Id16, KeyId, RecordPublished, RecordStore, RecordWriter,
    RecordsRefused, StreamRef,
};

/// Where records of this device wait while no storage answers
/// (`state/pending-records3/`, storage names as keys): served to peers
/// (`peer_records`) and copied to the storages by `heal_partial_writes`.
pub(super) const PENDING_RECORDS: &str = "pending-records3";

/// This device's own map and manifest records as they went to the storages
/// (`state/own-records3/`): served to peers (`peer_records`), so a device
/// that reaches no storage can still read the records of this device it
/// has not read yet. Pruned below the newest base like the storages'
/// copies (`prune_records3`).
pub(super) const OWN_RECORDS: &str = "own-records3";

impl Engine {
    /// The records this device sealed while no storage answered.
    pub(super) fn pending_records(&self) -> Result<crate::storage::LocalDirStorage> {
        crate::storage::LocalDirStorage::new(
            PENDING_RECORDS.into(),
            self.home.join("state").join(PENDING_RECORDS),
        )
    }

    /// This device's own copies of its map and manifest records
    /// (`OWN_RECORDS`).
    pub(super) fn own_records(&self) -> Result<crate::storage::LocalDirStorage> {
        crate::storage::LocalDirStorage::new(
            OWN_RECORDS.into(),
            self.home.join("state").join(OWN_RECORDS),
        )
    }

    /// Keep a copy of a record a storage accepted, when it is one peers
    /// read in a pull (a map or manifest record). Best effort: the storage
    /// holds it, the copy only serves peers while no storage answers.
    pub(super) fn keep_own_copy(&self, parts: &[(String, Vec<u8>)]) {
        let Some(first) = parts.first() else { return };
        let kind = crate::record::RecordName::parse(&first.0).map(|r| r.kind);
        if !matches!(
            kind,
            Some(crate::record::Kind::Manifest | crate::record::Kind::BlockMap)
        ) {
            return;
        }
        let kept = self.own_records().and_then(|own| {
            for (name, bytes) in parts {
                own.put_if_absent(name, bytes)?;
            }
            Ok(())
        });
        if let Err(e) = kept {
            log::debug!("{}: no copy kept for peers: {e:#}", first.0);
        }
    }

    /// Run `f` for every storage of `storages` with a `RecordStore` that
    /// accepts records under this engine's keys and trust. Returns the
    /// records refused meanwhile. A storage that cannot be reached is
    /// skipped (`health`); when none answers, that is the error.
    pub(super) fn each_store(
        &self,
        storages: &OpenStorages,
        view: &View3,
        mut f: impl FnMut(&str, &RecordStore<'_>, &mut RecordsRefused) -> Result<()>,
    ) -> Result<RecordsRefused> {
        let vault = members3::bin(&self.vault.vault_id)?;
        let vault_keys = self.vault_keys3();
        let keys = self.keys3(&vault_keys);
        let trust = members3::EngineTrust {
            inner: self.f3.members.trust(),
            view,
        };
        let mut refused = RecordsRefused::default();
        let (mut answered, mut unreachable) = (0usize, None::<anyhow::Error>);
        for (spec, backend) in storages {
            let store = RecordStore {
                storage: backend.as_ref(),
                acceptor: Acceptor {
                    vault,
                    keys: &keys,
                    trust: &trust,
                },
            };
            match f(spec.name(), &store, &mut refused) {
                Ok(()) => answered += 1,
                Err(e) if self.health.failed(spec.name(), &e) => {
                    unreachable.get_or_insert(e);
                }
                Err(e) => return Err(e),
            }
        }
        match unreachable {
            Some(e) if answered == 0 => Err(e),
            _ => Ok(refused),
        }
    }

    /// Run `f` with a writer of records of this device.
    pub(super) fn with_writer3<R>(
        &self,
        f: impl FnOnce(&RecordWriter<'_>) -> Result<R>,
    ) -> Result<R> {
        let vault = members3::bin(&self.vault.vault_id)?;
        let vault_keys = self.vault_keys3();
        let keys = self.keys3(&vault_keys);
        let signer = DeviceSigner {
            device: self.me3(),
            key: &self.keys.signer,
        };
        let rw = RecordWriter {
            vault,
            signer: &signer,
            keys: &keys,
        };
        f(&rw)
    }

    /// The highest seq of `stream` on any of `storages` that answers (0:
    /// none), and never below a seq this device wrote of it while a
    /// storage was down (that storage may be the one not answering now).
    /// An error only when no storage answers.
    pub(super) fn highest_seq3(
        &self,
        storages: &[(StorageSpec, Box<dyn Storage>)],
        stream: &StreamRef,
    ) -> Result<u64> {
        let vault = members3::bin(&self.vault.vault_id)?;
        let vault_keys = self.vault_keys3();
        let keys = self.keys3(&vault_keys);
        let trust = crate::membership3::Trust {
            devices: &self.f3.members.devices,
            revoked: &self.f3.members.revoked,
            folders: None,
            members: None,
        };
        let mut highest = self.health.written_seq(&stream_key(stream));
        // Records sealed while no storage answered count too.
        if let Ok(pending) = self.pending_records() {
            let store = RecordStore {
                storage: &pending,
                acceptor: Acceptor {
                    vault,
                    keys: &keys,
                    trust: &trust,
                },
            };
            if let Ok(h) = store.highest_seq(stream) {
                highest = highest.max(h);
            }
        }
        let (mut answered, mut unreachable) = (0usize, None::<anyhow::Error>);
        for (spec, backend) in storages {
            let store = RecordStore {
                storage: backend.as_ref(),
                acceptor: Acceptor {
                    vault,
                    keys: &keys,
                    trust: &trust,
                },
            };
            match store.highest_seq(stream) {
                Ok(h) => {
                    highest = highest.max(h);
                    answered += 1;
                }
                Err(e) if self.health.failed(spec.name(), &e) => {
                    unreachable.get_or_insert(e);
                }
                Err(e) => return Err(e),
            }
        }
        if answered > 0 {
            // What a storage holds of this device's stream is known for a
            // later write while none answers.
            self.health.note_written_seq(&stream_key(stream), highest);
        }
        match unreachable {
            // No storage answers: the record waits on this device, numbered
            // after everything this device wrote (`put_record_parts3`).
            Some(_) if answered == 0 && self.may_keep_records_here(storages) => Ok(highest),
            Some(e) if answered == 0 => Err(e),
            _ => Ok(highest),
        }
    }

    /// Whether a record may wait on this device for storages that are
    /// configured but down (not when there is no storage at all).
    pub(super) fn may_keep_records_here(
        &self,
        storages: &[(StorageSpec, Box<dyn Storage>)],
    ) -> bool {
        !self.vault.member
            && (!self
                .down_storages_left_out(storages, Copies::Hot)
                .is_empty()
                || storages.iter().any(|(s, _)| self.storage_down(s.name())))
    }

    /// Write the parts of one sealed record: the first storage of
    /// `storages` that answers decides whether its seq is free (false:
    /// taken, by an interrupted earlier attempt or another copy of this
    /// device); the others take the parts where they are free. A storage
    /// that cannot be reached gets them later (`heal_partial_writes`), and
    /// `stream` remembers the seq so that it is not written twice. An error
    /// when no storage answers.
    pub(super) fn put_record_parts3(
        &self,
        storages: &OpenStorages,
        copies: Copies,
        stream: &StreamRef,
        seq: u64,
        parts: &[(String, Vec<u8>)],
    ) -> Result<bool> {
        let names = || parts.iter().map(|(n, _)| n.clone());
        let mut deciding = None;
        let mut unreachable = None::<anyhow::Error>;
        let mut missed: Vec<&str> = Vec::new();
        for (i, (spec, backend)) in storages.iter().enumerate() {
            let put = (|| -> Result<bool> {
                for (name, bytes) in parts {
                    if !backend.put_if_absent(name, bytes)? {
                        return Ok(false);
                    }
                }
                Ok(true)
            })();
            match put {
                Ok(true) => {
                    deciding = Some(i);
                    break;
                }
                Ok(false) => return Ok(false),
                Err(e) if self.health.failed(spec.name(), &e) => {
                    missed.push(spec.name());
                    unreachable.get_or_insert(e);
                }
                Err(e) => return Err(e),
            }
        }
        let Some(first) = deciding else {
            // No storage answers: the record is kept on this device, served
            // to peers, and copied to every storage once it answers. The
            // stream is this device's own, so the number is this device's
            // to give.
            if self.may_keep_records_here(storages) {
                let pending = self.pending_records()?;
                for (name, bytes) in parts {
                    if !pending.put_if_absent(name, bytes)? {
                        return Ok(false);
                    }
                }
                let mut targets: BTreeSet<String> = missed.iter().map(|s| s.to_string()).collect();
                targets.extend(self.down_storages_left_out(storages, copies));
                for storage in targets {
                    self.health.queue_heal(&storage, names());
                }
                self.health.note_written_seq(&stream_key(stream), seq);
                self.health.warn_once(
                    "records-here",
                    "no storage answers: records are kept on this device and served to peers until one does",
                );
                return Ok(true);
            }
            return Err(unreachable.unwrap_or_else(|| anyhow!("no storage to write the record to")));
        };
        for (spec, backend) in &storages[first + 1..] {
            let put = (|| -> Result<()> {
                for (name, bytes) in parts {
                    backend.put_if_absent(name, bytes)?;
                }
                Ok(())
            })();
            if self.tolerate(spec.name(), put)?.is_none() {
                missed.push(spec.name());
            }
        }
        let left_out = self.down_storages_left_out(storages, copies);
        for storage in missed.into_iter().map(str::to_string).chain(left_out) {
            self.health.queue_heal(&storage, names());
        }
        self.keep_own_copy(parts);
        // Every write is remembered: a later write while no storage
        // answers is numbered after it (`highest_seq3`).
        self.health.note_written_seq(&stream_key(stream), seq);
        Ok(true)
    }

    /// The configured storages of `copies` that this run left out of
    /// `storages` because they are down: a record written now reaches them
    /// later (`heal_partial_writes`).
    pub(super) fn down_storages_left_out(
        &self,
        storages: &[(StorageSpec, Box<dyn Storage>)],
        copies: Copies,
    ) -> Vec<String> {
        let drained = self.drained_storages();
        self.config
            .storages
            .iter()
            .filter(|s| !s.is_data_only() && !drained.contains(s.name()))
            .filter(|s| match copies {
                Copies::Hot => !s.is_cold(),
                Copies::Backup => !s.is_carrier(),
            })
            .filter(|s| self.storage_down(s.name()))
            .filter(|s| !storages.iter().any(|(o, _)| o.name() == s.name()))
            .map(|s| s.name().to_string())
            .collect()
    }

    /// Queue the parts `names` of a record written to `storages` for the
    /// storages of `copies` that are down now.
    pub(super) fn heal_later(
        &self,
        storages: &[(StorageSpec, Box<dyn Storage>)],
        copies: Copies,
        names: &[String],
    ) {
        for storage in self.down_storages_left_out(storages, copies) {
            self.health.queue_heal(&storage, names.iter().cloned());
        }
    }

    /// Every device that may have a stream of a record kind: the vault's
    /// devices and the members of shared folders.
    pub(super) fn stream_writers(&self) -> Vec<Id16> {
        let m = &self.f3.members;
        let mut out: BTreeSet<Id16> = m.devices.devices.keys().copied().collect();
        out.insert(self.me3());
        out.extend(m.members.members.keys().map(|(_, d)| *d));
        out.into_iter().collect()
    }

    /// Seal the next record of this device's `stream` with the body
    /// `body(seq)` and write its parts to `storages` (the first one that
    /// answers decides whether the seq is free; a seq taken by an
    /// interrupted attempt is skipped; `put_record_parts3`). Returns the
    /// record's announcement data.
    pub(super) fn write_record3<T: Serialize>(
        &self,
        storages: &OpenStorages,
        stream: &StreamRef,
        key: &KeyId,
        body: impl Fn(u64) -> T,
    ) -> Result<RecordPublished> {
        self.write_record3_after(storages, stream, key, 0, body)
    }

    /// [`Self::write_record3`] with a seq after `floor` as well as after
    /// every seq the storages list. A stream whose records are deleted
    /// (letters) passes the highest seq it ever wrote, so a deleted
    /// record's name is never written again.
    pub(super) fn write_record3_after<T: Serialize>(
        &self,
        storages: &OpenStorages,
        stream: &StreamRef,
        key: &KeyId,
        floor: u64,
        body: impl Fn(u64) -> T,
    ) -> Result<RecordPublished> {
        if storages.is_empty() && !self.may_keep_records_here(storages) {
            bail!("no storage to write the record to");
        }
        let highest = self.highest_seq3(storages, stream)?.max(floor);
        for highest in (highest + 1..).take(8) {
            let sealed =
                self.with_writer3(|rw| rw.seal(stream, highest, highest, key, &body(highest)))?;
            if !self.put_record_parts3(storages, Copies::Hot, stream, highest, &sealed.parts)? {
                continue;
            }
            return Ok(sealed.published);
        }
        bail!("no free sequence number for the next record")
    }

    /// Copy the record parts of the streams under `prefix` that a storage
    /// lacks from the others (a storage added later gets every record). A
    /// storage that cannot be reached is left out this time.
    pub(super) fn replicate_records3(
        &self,
        storages: &OpenStorages,
        prefix: &str,
    ) -> Result<usize> {
        let mut copied = 0;
        let mut names: BTreeMap<String, usize> = BTreeMap::new();
        // `None`: the storage did not answer the listing.
        let mut listed: Vec<Option<BTreeSet<String>>> = Vec::new();
        for (i, (spec, b)) in storages.iter().enumerate() {
            let Some(found) = self.tolerate(spec.name(), b.list(prefix))? else {
                listed.push(None);
                continue;
            };
            let set: BTreeSet<String> = found.into_iter().collect();
            for n in &set {
                names.entry(n.clone()).or_insert(i);
            }
            listed.push(Some(set));
        }
        if listed.iter().all(|l| l.is_none()) && !storages.is_empty() {
            bail!("no storage could be reached to copy records under {prefix}");
        }
        for (name, from) in names {
            let mut bytes = None;
            for (i, (spec, b)) in storages.iter().enumerate() {
                let Some(set) = &listed[i] else {
                    continue;
                };
                if set.contains(&name) || self.storage_down(spec.name()) {
                    continue;
                }
                if bytes.is_none() {
                    let (from_spec, from_b) = &storages[from];
                    bytes = self
                        .tolerate(
                            from_spec.name(),
                            from_b.get_bounded(&name, crate::record::MAX_PART_READ),
                        )?
                        .flatten();
                    if bytes.is_none() {
                        break;
                    }
                }
                if let Some(data) = &bytes {
                    if self.tolerate(spec.name(), b.put_if_absent(&name, data))? == Some(true) {
                        copied += 1;
                    }
                }
            }
        }
        if listed.iter().any(|l| l.is_none()) {
            // Not every storage was reached: the caller tries again later.
            bail!("a storage could not be reached to copy records under {prefix}");
        }
        Ok(copied)
    }
}

impl Engine {
    /// The records kept on this device while no storage answered
    /// (`pending-records3`), copied to every storage meant for them that
    /// answers now. Swept on its own, not through the heal queue: a crash
    /// before the queue was written, or a queue that overflowed, loses
    /// nothing. A record leaves this device only when every storage meant
    /// for it holds the same bytes; one whose number a storage holds with
    /// other bytes (the number was given twice) is sealed again at the
    /// next free number (`reseal_kept3`) and never just dropped.
    pub(super) fn heal_kept_records3(&self, storages: &OpenStorages) -> Result<usize> {
        let pending = self.pending_records()?;
        let mut records: BTreeMap<(String, u64), Vec<(u16, String)>> = BTreeMap::new();
        for name in pending.list("")? {
            let Some(r) = crate::record::RecordName::parse(&name) else {
                log::debug!("{name}: not a record name, left in {PENDING_RECORDS}");
                continue;
            };
            let dir = name
                .rsplit_once('/')
                .map(|(d, _)| d.to_string())
                .unwrap_or_default();
            records
                .entry((dir, r.seq))
                .or_default()
                .push((r.part, name));
        }
        let mut copied = 0;
        for (_, mut names) in records {
            names.sort();
            let mut parts = Vec::new();
            for (_, n) in &names {
                if let Some(b) = pending.get_bounded(n, crate::record::MAX_PART_READ)? {
                    parts.push((n.clone(), b));
                }
            }
            let Some(kind) = crate::record::RecordName::parse(&names[0].1).map(|r| r.kind) else {
                continue;
            };
            let copies = if kind == crate::record::Kind::Snapshot {
                Copies::Backup
            } else {
                Copies::Hot
            };
            let (mut everywhere, mut taken) = (true, false);
            for target in self.record_targets(copies) {
                let to = storages.iter().find(|(s, _)| s.name() == target);
                let Some((_, to)) = to.filter(|_| !self.storage_down(&target)) else {
                    everywhere = false;
                    continue;
                };
                for (name, bytes) in &parts {
                    let put = self.tolerate(&target, to.put_if_absent(name, bytes));
                    let held = match put {
                        Ok(Some(true)) => {
                            copied += 1;
                            continue;
                        }
                        Ok(Some(false)) => self
                            .tolerate(&target, to.get_bounded(name, crate::record::MAX_PART_READ)),
                        Ok(None) => Ok(None),
                        Err(e) => Err(e),
                    };
                    match held {
                        Ok(Some(Some(b))) if b == *bytes => {}
                        Ok(Some(Some(_))) => {
                            taken = true;
                            break;
                        }
                        Ok(_) => {
                            everywhere = false;
                            break;
                        }
                        Err(e) => {
                            log::warn!(storage = target.as_str(); "{name} not copied: {e:#}");
                            everywhere = false;
                            break;
                        }
                    }
                }
            }
            let done = if taken {
                match self.reseal_kept3(storages, &parts) {
                    Ok(true) => true,
                    Ok(false) => {
                        self.health.warn_once(
                            "kept-taken",
                            &format!("{}: its number is taken on a storage with another record; kept on this device", names[0].1),
                        );
                        false
                    }
                    Err(e) => {
                        log::warn!(
                            "{}: not sealed again under a free number: {e:#}",
                            names[0].1
                        );
                        false
                    }
                }
            } else {
                everywhere
            };
            if done {
                if !taken {
                    self.keep_own_copy(&parts);
                }
                let gone: BTreeSet<String> = names.into_iter().map(|(_, n)| n).collect();
                for n in &gone {
                    if let Err(e) = pending.delete(n) {
                        log::debug!("{n} kept here after its upload: {e:#}");
                    }
                }
                self.health.forget_heal(&gone);
            }
        }
        Ok(copied)
    }

    /// A kept record whose number a storage holds with other bytes, sealed
    /// again with the same body at the next free number of its stream.
    /// Only for kinds no ledger announces and whose body carries its own
    /// number (access times, notes, thumbnails, trash settings): for the
    /// others the number is part of what was announced, and `false` keeps
    /// the record here.
    fn reseal_kept3(&self, storages: &OpenStorages, parts: &[(String, Vec<u8>)]) -> Result<bool> {
        use crate::record::envelope::decode_body;
        use crate::record::{Kind, SignedRecord};
        let Some((_, first)) = parts.first() else {
            return Ok(false);
        };
        let rec = SignedRecord::decode(first).map_err(|j| anyhow!("kept record: {j:?}"))?;
        let (Some(kind), Some(key)) = (rec.kind(), rec.key()) else {
            return Ok(false);
        };
        if !matches!(
            kind,
            Kind::Access | Kind::Notes | Kind::Thumbs | Kind::Settings
        ) || rec.device != self.me3()
            || usize::from(rec.parts) != parts.len()
        {
            return Ok(false);
        }
        let stream = StreamRef::new(kind, rec.scope, rec.device);
        let vault_keys = self.vault_keys3();
        let keys = self.keys3(&vault_keys);
        let mut compressed = Vec::new();
        for (name, bytes) in parts {
            let r = SignedRecord::decode(bytes).map_err(|j| anyhow!("{name}: {j:?}"))?;
            compressed.extend(r.open_part(&keys).map_err(|j| anyhow!("{name}: {j:?}"))?);
        }
        let bad = |j| anyhow!("kept {kind} record: {j:?}");
        let highest = self.highest_seq3(storages, &stream)?.max(rec.seq);
        for seq in (highest + 1..).take(8) {
            let sealed = self.with_writer3(|rw| match kind {
                Kind::Access => {
                    let mut b: crate::records3::AccessBody =
                        decode_body(&compressed).map_err(bad)?;
                    b.seq = seq;
                    rw.seal(&stream, seq, seq, &key, &b)
                }
                Kind::Notes => {
                    let mut b: crate::records3::NotesBody =
                        decode_body(&compressed).map_err(bad)?;
                    b.seq = seq;
                    rw.seal(&stream, seq, seq, &key, &b)
                }
                Kind::Thumbs => {
                    let mut b: crate::records3::ThumbsBody =
                        decode_body(&compressed).map_err(bad)?;
                    b.seq = seq;
                    rw.seal(&stream, seq, seq, &key, &b)
                }
                _ => {
                    let mut b: crate::trash3::settings::SettingsBody =
                        decode_body(&compressed).map_err(bad)?;
                    b.seq = seq;
                    rw.seal(&stream, seq, seq, &key, &b)
                }
            })?;
            if self.put_record_parts3(storages, Copies::Hot, &stream, seq, &sealed.parts)? {
                log::info!("a {kind} record kept on this device took number {} on a storage; written again as {seq}", rec.seq);
                return Ok(true);
            }
        }
        bail!("no free sequence number for the kept {kind} record")
    }

    /// The configured storages a record of `copies` is meant for.
    fn record_targets(&self, copies: Copies) -> Vec<String> {
        let drained = self.drained_storages();
        self.config
            .storages
            .iter()
            .filter(|s| !s.is_data_only() && !drained.contains(s.name()))
            .filter(|s| match copies {
                Copies::Hot => !s.is_cold(),
                Copies::Backup => !s.is_carrier(),
            })
            .map(|s| s.name().to_string())
            .collect()
    }
}

/// Which storages a record is meant for: the hot metadata storages, or
/// those of a backup (cold ones too, no transferrer).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Copies {
    Hot,
    Backup,
}

/// A stream's name in `state/storage-health.json`.
fn stream_key(stream: &StreamRef) -> String {
    format!(
        "{}:{}:{}:{}:{}",
        stream.kind.code(),
        hex::encode(stream.scope),
        hex::encode(stream.device),
        stream.epoch.map(|e| e.to_string()).unwrap_or_default(),
        stream.recipient.map(hex::encode).unwrap_or_default()
    )
}
