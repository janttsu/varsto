// SPDX-License-Identifier: AGPL-3.0-only
//! One background service per device directory, for as long as it lives.
//!
//! `service run` takes an exclusive lock on `<home>/service.lock` before it
//! binds or writes anything and keeps it until it exits; the operating
//! system releases it when the process dies, so it cannot be left behind. A
//! service that is stopped or hung still holds it: not answering is not the
//! same as not running.
//!
//! The lock is in the device directory itself, not under `state/`: a reset
//! or a wipe removes `state/` while the service lives, and a next service
//! would then lock a new file. The holder's process number is written beside
//! it (`service.pid`), since a locked file cannot be read on Windows.

use crate::engine::home_lock::{try_lock, write_pid};
use anyhow::{Context, Result};
use std::path::Path;
use std::time::{Duration, Instant};

const LOCK_FILE: &str = "service.lock";
const PID_FILE: &str = "service.pid";

/// The lock of the one service of a device directory, released when dropped.
pub struct ServiceLock {
    _file: std::fs::File,
}

/// Who holds the service lock.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Holder {
    pub pid: Option<u32>,
    /// The process is stopped (suspended). Known on Linux only.
    pub stopped: bool,
}

/// The error of [`ServiceLock::acquire`] when another service holds the lock.
#[derive(Debug)]
pub struct AlreadyRunning(pub Holder);

impl std::fmt::Display for AlreadyRunning {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "a Varsto service already runs for this device directory")?;
        if let Some(pid) = self.0.pid {
            write!(f, " (process {pid}")?;
            if self.0.stopped {
                write!(f, ", stopped: it is suspended and does not answer")?;
            }
            write!(f, ")")?;
        }
        write!(f, "; not starting another")
    }
}

impl std::error::Error for AlreadyRunning {}

fn open(path: &Path) -> Result<std::fs::File> {
    std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(path)
        .with_context(|| format!("open {}", path.display()))
}

#[cfg(target_os = "linux")]
fn is_stopped(pid: u32) -> bool {
    // "<pid> (<name>) <state> ...": the name may hold spaces and brackets.
    std::fs::read_to_string(format!("/proc/{pid}/stat"))
        .ok()
        .and_then(|s| {
            let (_, rest) = s.rsplit_once(')')?;
            rest.trim_start().chars().next()
        })
        .is_some_and(|state| state == 'T' || state == 't')
}

#[cfg(not(target_os = "linux"))]
fn is_stopped(_pid: u32) -> bool {
    false
}

fn read_holder(home: &Path) -> Holder {
    let pid: Option<u32> = std::fs::read_to_string(home.join(PID_FILE))
        .ok()
        .and_then(|s| s.trim().parse().ok());
    Holder {
        pid,
        stopped: pid.is_some_and(is_stopped),
    }
}

impl ServiceLock {
    /// Take the lock of `home`, trying for `wait` (a service that was just
    /// asked to quit may still be on its way out). Fails with
    /// [`AlreadyRunning`] when it stays taken, and with another error where
    /// the file system cannot lock: then no service starts.
    pub fn acquire(home: &Path, wait: Duration) -> Result<ServiceLock> {
        std::fs::create_dir_all(home)?;
        let path = home.join(LOCK_FILE);
        let file = open(&path)?;
        let started = Instant::now();
        while !try_lock(&file).with_context(|| format!("lock {}", path.display()))? {
            if started.elapsed() >= wait {
                return Err(AlreadyRunning(read_holder(home)).into());
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        write_pid(&home.join(PID_FILE));
        Ok(ServiceLock { _file: file })
    }
}

/// For the background service: its operations give up on a device directory
/// another process keeps, with a message, instead of waiting without limit.
pub fn bound_home_lock_waits() {
    crate::engine::home_lock::bound_waits();
}

/// Who holds the service lock of `home`, without waiting; `None` when no
/// service does (or the lock cannot be looked at).
pub fn holder(home: &Path) -> Option<Holder> {
    let path = home.join(LOCK_FILE);
    if !path.exists() {
        return None;
    }
    let file = open(&path).ok()?;
    match try_lock(&file) {
        Ok(false) => Some(read_holder(home)),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_holder_at_a_time_and_it_is_named() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().join("device");
        assert_eq!(holder(&home), None);
        assert!(!home.exists(), "looking creates nothing");
        let first = ServiceLock::acquire(&home, Duration::ZERO).unwrap();
        let me = std::process::id();
        assert_eq!(holder(&home).unwrap().pid, Some(me));
        let e = ServiceLock::acquire(&home, Duration::ZERO).err().unwrap();
        let held = e.downcast_ref::<AlreadyRunning>().unwrap();
        assert_eq!(held.0.pid, Some(me));
        assert!(e.to_string().contains(&format!("process {me}")), "{e}");
        drop(first);
        assert_eq!(holder(&home), None);
        ServiceLock::acquire(&home, Duration::ZERO).unwrap();
    }

    #[test]
    fn the_message_says_when_the_holder_is_stopped() {
        let e = AlreadyRunning(Holder {
            pid: Some(7),
            stopped: true,
        });
        assert!(e.to_string().contains("process 7, stopped"), "{e}");
        let unknown = AlreadyRunning(Holder {
            pid: None,
            stopped: false,
        });
        assert!(!unknown.to_string().contains("process"), "{unknown}");
    }
}
