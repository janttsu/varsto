// SPDX-License-Identifier: AGPL-3.0-only
//! Checking the copies a removal relies on right before it removes
//! anything (`storages3::confirm`): drains, moves, freeing local files and
//! dropping cached blocks. A copy that is missing, too short, damaged or on
//! a storage this device cannot reach now does not count, and the removal
//! keeps its own copy and says why.

use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Context, Result};

use super::Engine;
use crate::ids::{FolderId, Id, ObjectName};
use crate::storage::{Storage, StorageSpec};
use crate::storages3::{Check, Relied};

/// Storages opened for checks during one removal (a failure to open is
/// kept as the reason).
#[derive(Default)]
pub(crate) struct Checker {
    open: BTreeMap<String, std::result::Result<Box<dyn Storage>, String>>,
    /// Copies already checked in this removal.
    done: BTreeSet<(String, String)>,
    /// Each storage's place on disk ([`Engine::place_key`]).
    keys: BTreeMap<String, String>,
    /// The storage whose copy is about to go: a copy on the same directory
    /// or bucket under another name is that copy, never another one.
    pub(crate) source: Option<String>,
}

impl Checker {
    /// For removing a copy from `source`.
    pub(crate) fn removing_from(source: &str) -> Checker {
        Checker {
            source: Some(source.to_string()),
            ..Default::default()
        }
    }
}

impl Engine {
    /// How copies on `name` are checked before another copy goes: read
    /// back and hashed where the storage is marked untrusted (also when it
    /// is cold: a copy that cannot be read then does not count), by name on
    /// other cold storage, else present and long enough.
    pub(crate) fn copy_check(&self, name: &str) -> Check {
        let spec = self.config.storages.iter().find(|s| s.name() == name);
        if self.storage_settings(name).untrusted {
            Check::Hash
        } else if spec.is_some_and(|s| s.is_cold()) {
            Check::Presence
        } else {
            Check::Length
        }
    }

    /// Check one relied-on copy (opening its storage once per `checker`).
    pub(crate) fn check_copy(
        &self,
        checker: &mut Checker,
        relied: &Relied,
    ) -> std::result::Result<(), String> {
        let name = relied.storage().to_string();
        let key = format!("{relied:?}");
        if checker.done.contains(&(name.clone(), key.clone())) {
            return Ok(());
        }
        if let Some(src) = checker.source.clone() {
            if src != name && self.same_place(checker, &src, &name) {
                return Err(format!(
                    "{name} is the same storage as {src} under another name: it is not another copy"
                ));
            }
        }
        let st = self.opened(checker, &name)?;
        crate::storages3::confirm(st, relied, self.copy_check(&name))?;
        checker.done.insert((name, key));
        Ok(())
    }

    /// `name` opened once per `checker` (a failure is kept as the reason).
    fn opened<'c>(
        &self,
        checker: &'c mut Checker,
        name: &str,
    ) -> std::result::Result<&'c dyn Storage, String> {
        let st = checker.open.entry(name.to_string()).or_insert_with(|| {
            match self.config.storages.iter().find(|s| s.name() == name) {
                Some(spec) => self
                    .open_spec(spec)
                    .map_err(|e| format!("{name} cannot be opened now: {e:#}")),
                None => Err(format!("{name} is not a storage of this device")),
            }
        });
        match st {
            Ok(s) => Ok(&**s),
            Err(why) => Err(why.clone()),
        }
    }

    /// Where `name` keeps its objects: its identity (`vault/storage-id.json`)
    /// when it can be read, else its location (directory, bucket and
    /// prefix, rclone remote and path), else its name. Two names of one
    /// directory or bucket give one key.
    pub(crate) fn place_key(&self, checker: &mut Checker, name: &str) -> String {
        if let Some(k) = checker.keys.get(name) {
            return k.clone();
        }
        let id = self.opened(checker, name).ok().and_then(|st| {
            st.get(super::verify::STORAGE_ID_KEY)
                .ok()
                .flatten()
                .and_then(|raw| serde_json::from_slice::<super::verify::StorageIdentity>(&raw).ok())
                .map(|i| format!("id:{}", i.storage_id))
        });
        let key = id.unwrap_or_else(|| {
            self.config
                .storages
                .iter()
                .find(|s| s.name() == name)
                .and_then(|s| self.location_key_resolved(s))
                .map(|l| format!("at:{l}"))
                .unwrap_or_else(|| format!("name:{name}"))
        });
        checker.keys.insert(name.to_string(), key.clone());
        key
    }

    /// `a` and `b` keep their objects in one place: the same identity or
    /// the same location.
    pub(crate) fn same_place(&self, checker: &mut Checker, a: &str, b: &str) -> bool {
        let loc = |n: &str| {
            self.config
                .storages
                .iter()
                .find(|s| s.name() == n)
                .and_then(|s| self.location_key_resolved(s))
        };
        if let (Some(x), Some(y)) = (loc(a), loc(b)) {
            if x == y {
                return true;
            }
        }
        self.place_key(checker, a) == self.place_key(checker, b)
    }

    /// Another configured name of the directory or bucket `name` keeps its
    /// objects in, if there is one.
    pub(crate) fn other_name_of(&self, name: &str) -> Option<String> {
        let mut checker = Checker::default();
        self.config
            .storages
            .iter()
            .map(|s| s.name())
            .find(|n| *n != name && self.same_place(&mut checker, name, n))
            .map(str::to_string)
    }

    /// Refuse to delete what is on `name` unless every other storage is
    /// known to be somewhere else: by location, and by identity, read now
    /// or kept from before. One whose identity is unknown may be the same
    /// directory or bucket under another address.
    pub(crate) fn ensure_only_name(&self, name: &str) -> Result<()> {
        let same = |other: &str| {
            anyhow::anyhow!("{name} is the same storage as {other} under another name: deleting its data would delete theirs; remove it without deleting")
        };
        if let Some(other) = self.other_name_of(name) {
            return Err(same(&other));
        }
        let pool = |s: &&StorageSpec| matches!(s, StorageSpec::Pool { .. });
        let Some(spec) = self.config.storages.iter().find(|s| s.name() == name) else {
            anyhow::bail!("unknown storage {name}");
        };
        if pool(&spec) {
            return Ok(());
        }
        let own =
            super::verify::storage_identity(self.open_spec(spec)?.as_ref()).with_context(|| {
                format!("{name} must be reachable to delete what Varsto wrote there")
            })?;
        let own = Id::from_hex(&own).ok();
        let cached = self.cached_storage_keys();
        let mut unknown = Vec::new();
        for s in self.config.storages.iter().filter(|s| s.name() != name) {
            if pool(&s) {
                continue;
            }
            // Read only: a directory whose disk is not mounted must not
            // get an identity of its own and pass as somewhere else.
            let live = self
                .open_spec(s)
                .ok()
                .and_then(|b| b.get(super::verify::STORAGE_ID_KEY).ok().flatten())
                .and_then(|raw| serde_json::from_slice::<super::verify::StorageIdentity>(&raw).ok())
                .and_then(|i| Id::from_hex(&i.storage_id).ok());
            let kept = cached.get(s.name());
            if own.is_some() && (live.as_ref() == own.as_ref() || kept == own.as_ref()) {
                return Err(same(s.name()));
            }
            if live.is_none() && kept.is_none() {
                unknown.push(s.name());
            }
        }
        if !unknown.is_empty() {
            anyhow::bail!(
                "the data on {name} was not deleted: the identity of {} cannot be read, so it may be the same storage. Connect it and run `varsto sync`, or remove {name} without deleting its data",
                unknown.join(", ")
            );
        }
        Ok(())
    }

    /// Right before what is on `name` is deleted: every block the ledger
    /// places there has the copies the removal counts on, checked now, as
    /// before a drain drops a pack.
    pub(crate) fn ensure_copies_elsewhere(&self, name: &str) -> Result<()> {
        let view = self.view3()?;
        let gate = self.quota_gate(&view);
        let plan = self.drain_work_for_removal(name, &gate)?;
        let checker = std::cell::RefCell::new(Checker::removing_from(name));
        let confirm = |r: &Relied| self.check_copy(&mut checker.borrow_mut(), r);
        let same = |s: &str| self.place_key(&mut checker.borrow_mut(), s);
        let mut reasons: Vec<String> = Vec::new();
        let mut packs = 0u64;
        for item in &plan.items {
            let why = match &item.shortfall {
                Some(w) => Err(w.clone()),
                None if !item.copy_to.is_empty() => Err(format!(
                    "a block of {} is still to be copied to {}",
                    item.folder_name,
                    item.copy_to.join(", ")
                )),
                None => item.recheck(name, &confirm, &same),
            };
            if let Err(why) = why {
                packs += 1;
                if reasons.len() < 5 && !reasons.contains(&why) {
                    reasons.push(why);
                }
            }
        }
        if packs > 0 {
            anyhow::bail!(
                "the data on {name} was not deleted: {packs} pack{} there {} no checked copy elsewhere: {}. Reconnect what is missing or run `varsto repair`, then try again, or remove {name} without deleting its data",
                if packs == 1 { "" } else { "s" },
                if packs == 1 { "has" } else { "have" },
                reasons.join("; ")
            );
        }
        Ok(())
    }

    /// Some copy of the block `object` of `folder` on one of `durable` is
    /// there now: `Ok` names the storage, `Err` says why none counts.
    pub(crate) fn check_any_copy(
        &self,
        checker: &mut Checker,
        view: &crate::ledger3::LedgerView,
        folder: &FolderId,
        object: &ObjectName,
        durable: &dyn Fn(&str) -> bool,
    ) -> std::result::Result<String, String> {
        let Ok(f) = super::members3::bin(folder) else {
            return Err("unknown folder".into());
        };
        let table = self
            .table3(&f)
            .map_err(|e| format!("the folder's block map cannot be read: {e:#}"))?;
        let t = table.read().unwrap_or_else(|e| e.into_inner());
        let Ok(obj) = crate::storages3::object_bin(object) else {
            return Err(format!("object name {object} is not 32 bytes"));
        };
        let copies = crate::storages3::safe_block_copies(view, &*t, &obj);
        let mut why = Vec::new();
        for s in copies.iter().filter(|s| durable(s)) {
            let r = crate::storages3::block_on(view, &*t, &obj, s);
            match self.check_copy(checker, &r) {
                Ok(()) => return Ok(s.clone()),
                Err(w) => why.push(w),
            }
        }
        Err(if why.is_empty() {
            "no storage holds a copy of it yet".to_string()
        } else {
            why.join("; ")
        })
    }

    /// Mark a storage as on a machine you do not trust (or not): its copies
    /// count for removing another only after they were read back and
    /// hashed. Every device follows the setting.
    pub fn set_storage_untrusted(&mut self, name: &str, untrusted: bool) -> Result<()> {
        if !self.config.storages.iter().any(|s| s.name() == name) {
            anyhow::bail!("unknown storage {name}");
        }
        let mut s = self.storage_settings(name);
        s.untrusted = untrusted;
        self.publish_storage_settings(name, s)
    }
}
