// SPDX-License-Identifier: AGPL-3.0-only
//! One writer of a device directory at a time.
//!
//! The background service keeps its engine open; the command line opens
//! another on the same directory. Each engine holds parts of the local state
//! in memory (the ledger heads, the folders' block map tables, the pack
//! context), and an operation of one rewrote files the other then
//! overwrote from its stale copy ("a kept row lost its pack").
//!
//! An operation that writes the local state (`sync`, `pull`, `push`,
//! `fsck`, `repair`, `scrub`, trash upkeep, folder attach and detach, a
//! backup snapshot, and the short ones that rewrite a folder's state or the
//! configuration: fetching, freeing, writing and moving a file, the folder
//! mode, selective sync, the deletion guard, confirming or discarding held
//! deletions, reverting, overriding) runs holding `state/home.lock` (an
//! exclusive file lock, waited for). Recording that a file was used takes
//! the lock only when it is free and is left out otherwise. Each holder
//! bumps the counter in `state/home.gen` when it is done; an engine that
//! finds the counter changed since its own last operation read the state
//! again from disk before going on.

use super::*;
use std::sync::atomic::{AtomicBool, Ordering};

const LOCK_FILE: &str = "home.lock";
/// The process that took `home.lock` last, so that a waiting one can name it.
const PID_FILE: &str = "home.pid";
/// How long the background service waits for `home.lock` before it gives the
/// operation up, to try again in a later round. Commands wait without limit.
const SERVICE_WAIT: std::time::Duration = std::time::Duration::from_secs(60);
static BOUNDED: AtomicBool = AtomicBool::new(false);

/// From now on this process waits for `home.lock` at most [`SERVICE_WAIT`].
pub(crate) fn bound_waits() {
    BOUNDED.store(true, Ordering::Relaxed);
}

/// Note this process in `path`, replacing the file in one step so that a
/// reader never sees half a number. Only for messages: a failure is ignored.
pub(crate) fn write_pid(path: &Path) {
    let pid = std::process::id();
    let tmp = path.with_extension(format!("pid.tmp-{pid}"));
    if std::fs::write(&tmp, pid.to_string()).is_err() || std::fs::rename(&tmp, path).is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
}

/// Try for the lock on `file` until `limit` has passed; false when it has.
fn lock_within(file: &std::fs::File, limit: std::time::Duration) -> Result<bool> {
    let started = std::time::Instant::now();
    loop {
        if try_lock(file)? {
            return Ok(true);
        }
        if started.elapsed() >= limit {
            return Ok(false);
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
}
const GEN_FILE: &str = "home.gen";
/// Serialises `clock.json` reservations. Separate from `home.lock`: a
/// reservation must not bump `home.gen` or reload the whole device
/// directory, and a sync that already holds `home.lock` may still reserve.
const CLOCK_LOCK_FILE: &str = "clock.lock";

/// The counter another writer bumps: how often the state was written.
pub(super) fn read_generation(home: &Path) -> u64 {
    std::fs::read_to_string(home.join("state").join(GEN_FILE))
        .ok()
        .and_then(|s| s.trim().parse().ok())
        .unwrap_or(0)
}

/// The exclusive lock on `state/home.lock`, released when dropped.
struct HomeLock {
    _file: std::fs::File,
}

impl HomeLock {
    fn open(home: &Path) -> Result<(std::fs::File, PathBuf)> {
        let dir = home.join("state");
        std::fs::create_dir_all(&dir)?;
        let path = dir.join(LOCK_FILE);
        let file = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(&path)
            .with_context(|| format!("open {}", path.display()))?;
        Ok((file, path))
    }

    fn take(home: &Path) -> Result<HomeLock> {
        let (file, path) = Self::open(home)?;
        if !try_lock(&file)? {
            let holder = std::fs::read_to_string(path.with_file_name(PID_FILE)).unwrap_or_default();
            log::info!(
                holder = holder.trim();
                "another process is using this device directory; waiting for it"
            );
            if !BOUNDED.load(Ordering::Relaxed) {
                lock(&file).with_context(|| format!("lock {}", path.display()))?;
            } else if !lock_within(&file, SERVICE_WAIT)? {
                bail!(
                    "another process (process {}) has been using this device directory for over {} s; trying again later",
                    holder.trim(),
                    SERVICE_WAIT.as_secs()
                );
            }
        }
        Self::record_holder(&path);
        Ok(HomeLock { _file: file })
    }

    /// Note who has the lock.
    fn record_holder(lock_path: &Path) {
        write_pid(&lock_path.with_file_name(PID_FILE));
    }

    /// The lock when nobody holds it, without waiting.
    fn take_if_free(home: &Path) -> Result<Option<HomeLock>> {
        let (file, path) = Self::open(home)?;
        if !try_lock(&file)? {
            return Ok(None);
        }
        Self::record_holder(&path);
        Ok(Some(HomeLock { _file: file }))
    }
}

/// Exclusive lock on `state/clock.lock`, held only while `clock.json` is
/// read, raised and replaced. Released when dropped.
pub(super) struct ClockLock {
    _file: std::fs::File,
}

impl ClockLock {
    pub(super) fn take(home: &Path) -> Result<ClockLock> {
        let dir = home.join("state");
        std::fs::create_dir_all(&dir)?;
        let path = dir.join(CLOCK_LOCK_FILE);
        let file = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(&path)
            .with_context(|| format!("open {}", path.display()))?;
        if !try_lock(&file)? {
            lock(&file).with_context(|| format!("lock {}", path.display()))?;
        }
        Ok(ClockLock { _file: file })
    }
}

/// Take an exclusive lock on `file`, waiting for it (the replica's
/// `replica.lock`).
pub(crate) fn lock_file(file: &std::fs::File) -> Result<()> {
    if !try_lock(file)? {
        lock(file)?;
    }
    Ok(())
}

#[cfg(unix)]
pub(crate) fn try_lock(file: &std::fs::File) -> Result<bool> {
    use std::os::unix::io::AsRawFd;
    let r = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    if r == 0 {
        return Ok(true);
    }
    let e = std::io::Error::last_os_error();
    if e.raw_os_error() == Some(libc::EWOULDBLOCK) {
        Ok(false)
    } else {
        Err(e.into())
    }
}

#[cfg(unix)]
fn lock(file: &std::fs::File) -> Result<()> {
    use std::os::unix::io::AsRawFd;
    loop {
        let r = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) };
        if r == 0 {
            return Ok(());
        }
        let e = std::io::Error::last_os_error();
        if e.kind() != std::io::ErrorKind::Interrupted {
            return Err(e.into());
        }
    }
}

#[cfg(not(unix))]
#[allow(clippy::incompatible_msrv)]
pub(crate) fn try_lock(file: &std::fs::File) -> Result<bool> {
    match file.try_lock() {
        Ok(()) => Ok(true),
        Err(std::fs::TryLockError::WouldBlock) => Ok(false),
        Err(std::fs::TryLockError::Error(e)) => Err(e.into()),
    }
}

#[cfg(not(unix))]
#[allow(clippy::incompatible_msrv)]
fn lock(file: &std::fs::File) -> Result<()> {
    Ok(file.lock()?)
}

impl Engine {
    /// Run `f` as the only writer of this device directory: other engines
    /// on it (another process, or another engine of this one) wait, and
    /// what they wrote since this engine's last operation is read first.
    /// Nested calls run inside the outer one's lock.
    pub(crate) fn exclusive<T>(&mut self, f: impl FnOnce(&mut Engine) -> Result<T>) -> Result<T> {
        if self.home_held {
            return f(self);
        }
        let lock = HomeLock::take(&self.home)?;
        self.holding(lock, f)
    }

    /// [`Engine::exclusive`] for an update that may be left out (when a
    /// file was last used): while another engine holds the device
    /// directory, `f` is not run and `None` is returned instead of waiting
    /// for a sync to end.
    pub(crate) fn exclusive_if_free<T>(
        &mut self,
        f: impl FnOnce(&mut Engine) -> Result<T>,
    ) -> Result<Option<T>> {
        if self.home_held {
            return f(self).map(Some);
        }
        match HomeLock::take_if_free(&self.home)? {
            Some(lock) => self.holding(lock, f).map(Some),
            None => Ok(None),
        }
    }

    /// Run `f` with `lock` taken: read again what others wrote, then mark
    /// the directory written.
    fn holding<T>(
        &mut self,
        lock: HomeLock,
        f: impl FnOnce(&mut Engine) -> Result<T>,
    ) -> Result<T> {
        let found = read_generation(&self.home);
        if found != self.home_generation {
            log::debug!(
                generation = found;
                "the device directory was written by another engine; reading it again"
            );
            if let Err(e) = self.refresh_from_disk() {
                // Nothing is written with a state that could not be read.
                drop(lock);
                return Err(e.context("reading the device directory again"));
            }
        }
        self.home_held = true;
        let out = f(self);
        self.home_held = false;
        let next = found.wrapping_add(1);
        let state = self.home.join("state");
        // A wipe (this device was removed) leaves no state to mark.
        if state.is_dir() {
            let path = state.join(GEN_FILE);
            match util::write_atomic(&path, next.to_string().as_bytes()) {
                Ok(()) => self.home_generation = next,
                Err(e) => log::warn!("{}: {e:#}", path.display()),
            }
        }
        drop(lock);
        out
    }

    /// Before a report of this device: read what another process on it (the
    /// command line) wrote since this engine last looked, without waiting
    /// for the lock and without marking the directory written. True when
    /// the local configuration (storages, folders) turned out different.
    pub fn catch_up(&mut self) -> Result<bool> {
        if self.home_held {
            return Ok(false);
        }
        let changed = serde_json::to_string(&Config::load(&self.home)?)?
            != serde_json::to_string(&self.config)?;
        let found = read_generation(&self.home);
        let lock = if found != self.home_generation {
            HomeLock::take_if_free(&self.home)?
        } else {
            None
        };
        if lock.is_some() {
            self.refresh_from_disk()?;
            self.home_generation = found;
        } else if changed {
            self.reload_local_inner()?;
        }
        // Pairing writes the device list without taking the lock.
        self.devices = util::read_json_or_default(&self.home.join("devices.json"))?;
        Ok(changed)
    }

    /// Read again what another engine may have written: the ledger, the
    /// membership, the block map tables, the pack context, the local
    /// configuration. Events not yet in a batch and the session's recovery
    /// key stay.
    fn refresh_from_disk(&mut self) -> Result<()> {
        let mut f3 = ledger3_ops::Core3::open(&self.home, &self.vault.vault_id)?;
        f3.recovery = self.f3.recovery.take();
        f3.pending = std::mem::take(&mut self.f3.pending);
        f3.replicas = std::mem::take(&mut self.f3.replicas);
        f3.replica_requests = std::mem::take(&mut self.f3.replica_requests);
        self.f3 = f3;
        self.forget_storages();
        self.pack_caches = Default::default();
        self.prefetched.clear();
        self.last_scan = None;
        self.reload_local_inner()?;
        self.epochs = membership::VaultEpochs::load(
            &self.home,
            &self.keys,
            &self.vault.vault_id,
            &self.vault.device_id,
        )?;
        self.removal = util::read_json(&self.home.join("removed.json")).ok();
        self.devices = util::read_json_or_default(&self.home.join("devices.json"))?;
        self.org = crate::org::OrgState::load(&self.home);
        if let Err(e) = self.load_members3_local() {
            log::warn!("membership records kept here could not be read: {e:#}");
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_bounded_wait_gives_up_and_the_holder_is_recorded_whole() {
        let tmp = tempfile::tempdir().unwrap();
        let held = HomeLock::take(tmp.path()).unwrap();
        let state = tmp.path().join("state");
        assert_eq!(
            std::fs::read_to_string(state.join(PID_FILE)).unwrap(),
            std::process::id().to_string()
        );
        let (file, _) = HomeLock::open(tmp.path()).unwrap();
        let limit = std::time::Duration::from_millis(200);
        assert!(!lock_within(&file, limit).unwrap());
        drop(held);
        assert!(lock_within(&file, limit).unwrap());
        assert_eq!(std::fs::read_dir(&state).unwrap().count(), 2);
    }
}
