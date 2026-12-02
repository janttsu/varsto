//! Long transfers that let other work in (spec section 88).
//!
//! A sync of a big folder, or a push that uploads hundreds of megabytes on
//! a slow link, holds the engine for minutes. The process that runs the
//! engine (the background service) installs a probe ([`set_probe`]) that
//! says whether someone else waits for it: a phone's upload, a file being
//! opened, a button in the interface. A push, a pull and a sync then stop
//! early at a safe point once they have worked for at least [`MIN_SLICE`]
//! and the probe, told how long they have worked, says so ([`due`]); the
//! probe may ask for more (the service gives its own sync rounds a few
//! seconds, a request one). Their reports carry
//! `yielded`, everything done so far is recorded as if the run had ended
//! there, and the caller hands the engine over and runs them again for
//! the rest.
//!
//! The safe points:
//!
//! - push: between blocks of the upload (`upload_missing`). The blocks
//!   collected for a pack but not handed to the writers are given back,
//!   batches queued for the writers are dropped, the packs being written
//!   are waited for and claimed; then the push ends through its normal
//!   tail (map record, file list, one ledger batch, folder state saved).
//!   The blocks left behind are found missing by the next push and
//!   uploaded then, once.
//! - pull: between files, outside a batch of small files fetched ahead.
//!   The writer whose files were being applied is not marked as applied,
//!   so the next pull merges its whole file list again after a fresh scan
//!   (files already taken merge as unchanged; a file changed here
//!   meanwhile is seen by the scan and merged as a local edit).
//! - sync: between folders, and after a folder whose pull or push stopped.
//!
//! Without a probe (the command line, tests that install none) nothing
//! ever stops early.

use std::cell::Cell;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

/// Says whether a run on this thread that has worked for the given time
/// should let another job have the engine now.
pub type Probe = Arc<dyn Fn(Duration) -> bool + Send + Sync>;

/// A run works at least this long before it lets others in, whatever the
/// probe says: every hand-over costs a little (the ledger is read again,
/// the folder scanned again), and the run must keep moving however many
/// requests come.
pub const MIN_SLICE: Duration = Duration::from_secs(1);

static PROBE: RwLock<Option<Probe>> = RwLock::new(None);
static MIN_SLICE_MS: AtomicU64 = AtomicU64::new(MIN_SLICE.as_millis() as u64);

thread_local! {
    /// When the outermost run on this thread started, if one runs.
    static STARTED: Cell<Option<Instant>> = const { Cell::new(None) };
    /// This run has decided to stop: every later safe point stops too.
    static STOPPING: Cell<bool> = const { Cell::new(false) };
    /// A run on this thread stopped early since the last
    /// [`take_left_work`].
    static LEFT: Cell<bool> = const { Cell::new(false) };
}

/// Install (or with `None` remove) the probe for the whole process.
pub fn set_probe(probe: Option<Probe>) {
    *PROBE.write().unwrap_or_else(|e| e.into_inner()) = probe;
}

/// Tests: work at least `d` before stopping (default [`MIN_SLICE`]).
#[doc(hidden)]
pub fn set_min_slice_for_tests(d: Duration) {
    MIN_SLICE_MS.store(d.as_millis() as u64, Ordering::Relaxed);
}

/// A run (sync, push, pull) on this thread. The outermost one starts the
/// clock; nested ones join it. Dropped when the run returns.
pub struct Slice {
    outer: bool,
}

/// Start a run on this thread, or join the one that runs.
pub fn slice() -> Slice {
    let outer = STARTED.with(|s| {
        if s.get().is_some() {
            false
        } else {
            s.set(Some(Instant::now()));
            true
        }
    });
    if outer {
        STOPPING.with(|s| s.set(false));
    }
    Slice { outer }
}

impl Drop for Slice {
    fn drop(&mut self) {
        if self.outer {
            STARTED.with(|s| s.set(None));
            STOPPING.with(|s| s.set(false));
        }
    }
}

/// At a safe point: stop here? Yes once the run has decided to, or when it
/// has worked for the minimum and the probe says someone waits.
pub fn due() -> bool {
    if STOPPING.with(|s| s.get()) {
        return true;
    }
    let Some(started) = STARTED.with(|s| s.get()) else {
        return false;
    };
    let worked = started.elapsed();
    if worked < Duration::from_millis(MIN_SLICE_MS.load(Ordering::Relaxed)) {
        return false;
    }
    let probe = PROBE.read().unwrap_or_else(|e| e.into_inner()).clone();
    let wanted = probe.is_some_and(|p| p(worked));
    if wanted {
        STOPPING.with(|s| s.set(true));
        LEFT.with(|s| s.set(true));
    }
    wanted
}

/// Whether a run on this thread stopped early since the last call (and
/// left work for a later sync); clears it.
pub fn take_left_work() -> bool {
    LEFT.with(|s| s.replace(false))
}

/// The run has decided to stop (a safe point said so).
pub fn stopping() -> bool {
    STOPPING.with(|s| s.get())
}

/// Tests of a whole process (the background service): every block a push
/// reads for upload takes `VARSTO_TEST_UPLOAD_DELAY_MS` milliseconds more,
/// so a sync round is long while scans stay quick.
pub(crate) fn upload_test_delay() {
    static DELAY: std::sync::OnceLock<u64> = std::sync::OnceLock::new();
    let ms = *DELAY.get_or_init(|| {
        std::env::var("VARSTO_TEST_UPLOAD_DELAY_MS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(0)
    });
    if ms > 0 {
        std::thread::sleep(Duration::from_millis(ms));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stops_only_inside_a_run_after_the_minimum_and_when_asked() {
        // No run on this thread: never.
        assert!(!due());
        let _s = slice();
        // Not asked: no probe answers yes on this thread's run (the probe
        // is process-wide; other tests in this binary install none).
        assert!(!due());
        assert!(!stopping());
    }

    #[test]
    fn nested_runs_join_the_outer_clock() {
        let outer = slice();
        let started = STARTED.with(|s| s.get());
        {
            let _inner = slice();
            assert_eq!(STARTED.with(|s| s.get()), started);
        }
        assert_eq!(STARTED.with(|s| s.get()), started);
        drop(outer);
        assert!(STARTED.with(|s| s.get()).is_none());
    }
}
