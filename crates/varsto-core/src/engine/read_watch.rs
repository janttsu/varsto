// SPDX-License-Identifier: AGPL-3.0-only
//! What a read asked a storage for and did not get.
//!
//! Several readers go on without a record they could not fetch (an epoch
//! number is judged from the storages that gave it, say), so the outcome of
//! a read does not tell whether everything listed was read. The device
//! check must know: it does not read a name again once it has counted it as
//! read.

use super::*;
use crate::storage::TooLarge;
use std::sync::{Arc, Mutex};

/// What was not got while the watch was on.
#[derive(Default)]
pub(super) struct Gaps {
    /// (storage, key): the read failed, or found nothing under the key.
    pub(super) objects: BTreeSet<(String, String)>,
    /// Storages a listing failed on.
    pub(super) storages: BTreeSet<String>,
}

impl Gaps {
    /// Whether everything asked of `storage` was got.
    pub(super) fn none_on(&self, storage: &str) -> bool {
        !self.storages.contains(storage) && !self.objects.iter().any(|(s, _)| s == storage)
    }
}

/// Tests: what a storage answers instead of its own answer.
#[doc(hidden)]
pub enum ReadFault {
    Error,
    /// Nothing under the key (a listing answers as usual).
    Missing,
}

/// Tests: asked with (storage, "get" or "list", key or prefix).
#[doc(hidden)]
pub type ReadFaultHook = Arc<dyn Fn(&str, &str, &str) -> Option<ReadFault> + Send + Sync>;

#[derive(Default)]
pub(super) struct ReadWatch {
    gaps: Mutex<Option<Gaps>>,
    fault: Mutex<Option<ReadFaultHook>>,
}

impl ReadWatch {
    fn note(&self, f: impl FnOnce(&mut Gaps)) {
        if let Some(g) = self.gaps.lock().unwrap_or_else(|e| e.into_inner()).as_mut() {
            f(g);
        }
    }

    pub(super) fn set_fault(&self, hook: Option<ReadFaultHook>) {
        *self.fault.lock().unwrap_or_else(|e| e.into_inner()) = hook;
    }

    fn fault(&self, storage: &str, op: &str, key: &str) -> Option<ReadFault> {
        let hook = self.fault.lock().unwrap_or_else(|e| e.into_inner()).clone();
        hook.and_then(|h| h(storage, op, key))
    }

    /// Run `f` and say what it did not get from the storages.
    pub(super) fn watch<R>(&self, f: impl FnOnce() -> R) -> (R, Gaps) {
        *self.gaps.lock().unwrap_or_else(|e| e.into_inner()) = Some(Gaps::default());
        let out = f();
        let gaps = self.gaps.lock().unwrap_or_else(|e| e.into_inner()).take();
        (out, gaps.unwrap_or_default())
    }
}

/// The outermost layer of every opened storage.
pub(super) struct WatchedStorage {
    pub(super) inner: Box<dyn Storage>,
    pub(super) watch: Arc<ReadWatch>,
}

impl WatchedStorage {
    fn got(
        &self,
        key: &str,
        read: impl FnOnce() -> Result<Option<Vec<u8>>>,
    ) -> Result<Option<Vec<u8>>> {
        let got = match self.watch.fault(self.inner.name(), "get", key) {
            Some(ReadFault::Error) => Err(anyhow!("injected read error")),
            Some(ReadFault::Missing) => Ok(None),
            None => read(),
        };
        let missed = match &got {
            Ok(found) => found.is_none(),
            // Junk by its size: it was answered, and reading it again
            // changes nothing.
            Err(e) => e.downcast_ref::<TooLarge>().is_none(),
        };
        if missed {
            self.watch.note(|g| {
                g.objects
                    .insert((self.inner.name().to_string(), key.to_string()));
            });
        }
        got
    }

    fn listed(
        &self,
        prefix: &str,
        list: impl FnOnce() -> Result<Vec<String>>,
    ) -> Result<Vec<String>> {
        let got = match self.watch.fault(self.inner.name(), "list", prefix) {
            Some(ReadFault::Error) => Err(anyhow!("injected list error")),
            _ => list(),
        };
        if got.is_err() {
            self.watch.note(|g| {
                g.storages.insert(self.inner.name().to_string());
            });
        }
        got
    }
}

impl Storage for WatchedStorage {
    fn name(&self) -> &str {
        self.inner.name()
    }
    fn put_if_absent(&self, key: &str, data: &[u8]) -> Result<bool> {
        self.inner.put_if_absent(key, data)
    }
    fn get(&self, key: &str) -> Result<Option<Vec<u8>>> {
        self.got(key, || self.inner.get(key))
    }
    fn get_bounded(&self, key: &str, max: u64) -> Result<Option<Vec<u8>>> {
        self.got(key, || self.inner.get_bounded(key, max))
    }
    fn exists(&self, key: &str) -> Result<bool> {
        self.inner.exists(key)
    }
    fn list(&self, prefix: &str) -> Result<Vec<String>> {
        self.listed(prefix, || self.inner.list(prefix))
    }
    fn list_after(&self, prefix: &str, start_after: &str) -> Result<Vec<String>> {
        self.listed(prefix, || self.inner.list_after(prefix, start_after))
    }
    fn delete(&self, key: &str) -> Result<()> {
        self.inner.delete(key)
    }
    fn get_range(&self, key: &str, offset: u64, len: u64) -> Result<Option<Vec<u8>>> {
        self.inner.get_range(key, offset, len)
    }
    fn put_pack(&self, members: &[(String, &[u8])]) -> Result<Vec<bool>> {
        self.inner.put_pack(members)
    }
    fn put_built_pack(
        &self,
        id: &str,
        data: &[u8],
        members: &[(String, crate::packs::PackLoc)],
    ) -> Result<Option<Vec<bool>>> {
        self.inner.put_built_pack(id, data, members)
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
