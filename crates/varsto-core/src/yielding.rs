//! Long transfers that let other work in (spec section 88).
//!
//! A sync of a big folder, or a push that uploads hundreds of megabytes on
//! a slow link, holds the engine for minutes. The process that runs the
//! engine (the background service) installs a probe ([`set_probe`]) that
//! says whether someone else waits for it: a phone's upload, a file being
//! opened, a button in the interface.
//!
//! Stopping early is opt-in. Only code that runs inside [`allowing`] (a
//! request that is safe to stop, such as the push of an upload) or the
//! folders' own pulls and pushes of [`crate::Engine::sync_part`] may stop;
//! everything else (`Engine::sync`, `pull`, `push` called by the command
//! line or by internal steps such as a Strongroom conversion, which trust
//! the folder to be complete afterwards) runs to its end. [`holding`]
//! forbids it again inside an allowed scope.
//!
//! A run stops at a safe point only after it has made progress there (a
//! file applied, a pack handed to the writers, a folder synced: see
//! [`progressed`]) and has worked for at least [`MIN_SLICE`] since its
//! first safe point (the preamble before it, reading the ledger and
//! scanning, does not count), and when the probe, told how long that is,
//! says so ([`due`]). Its report then carries `yielded`; everything done so
//! far is recorded as if the run had ended there, and the caller hands the
//! engine over and runs it again for the rest.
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
//! - pull: between files, while no block fetched ahead waits to be used.
//!   The writer whose files were being applied is not marked as applied,
//!   so the next pull merges its whole file list again after a fresh scan
//!   (files already taken merge as unchanged; a file changed here
//!   meanwhile is seen by the scan and merged as a local edit).
//! - sync: between folders, and after a folder whose pull or push stopped.
//!
//! Without a probe nothing ever stops early.

use std::cell::Cell;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

/// Says whether a run on this thread that has worked for the given time
/// should let another job have the engine now.
pub type Probe = Arc<dyn Fn(Duration) -> bool + Send + Sync>;

/// A run works at least this long after its first safe point before it
/// lets others in, whatever the probe says: every hand-over costs a little
/// (the ledger is read again, the folder scanned again), and the run must
/// keep moving however many requests come.
pub const MIN_SLICE: Duration = Duration::from_secs(1);

static PROBE: RwLock<Option<Probe>> = RwLock::new(None);
static MIN_SLICE_MS: AtomicU64 = AtomicU64::new(MIN_SLICE.as_millis() as u64);

thread_local! {
    /// A run (a [`Slice`]) is open on this thread.
    static OPEN: Cell<bool> = const { Cell::new(false) };
    /// Stopping early is allowed here ([`allowing`], [`holding`]).
    static ALLOWED: Cell<bool> = const { Cell::new(false) };
    /// The run's first safe point: its clock starts there.
    static STARTED: Cell<Option<Instant>> = const { Cell::new(None) };
    /// The run made progress since it started ([`progressed`]).
    static PROGRESS: Cell<bool> = const { Cell::new(false) };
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

/// A run on this thread. The outermost one starts fresh (no clock, no
/// progress); nested ones join it. Dropped when the run returns.
pub struct Slice {
    outer: bool,
}

/// Start a run on this thread, or join the one that runs.
pub fn slice() -> Slice {
    let outer = !OPEN.with(|o| o.replace(true));
    if outer {
        STARTED.with(|s| s.set(None));
        PROGRESS.with(|s| s.set(false));
        STOPPING.with(|s| s.set(false));
    }
    Slice { outer }
}

impl Drop for Slice {
    fn drop(&mut self) {
        if self.outer {
            OPEN.with(|o| o.set(false));
            STARTED.with(|s| s.set(None));
            PROGRESS.with(|s| s.set(false));
            STOPPING.with(|s| s.set(false));
        }
    }
}

/// Run `f` with stopping early `allowed` (or not), as part of the run on
/// this thread (one is started if none is open).
fn scoped<T>(allowed: bool, f: impl FnOnce() -> T) -> T {
    let _slice = slice();
    let before = ALLOWED.with(|a| a.replace(allowed));
    struct Restore(bool);
    impl Drop for Restore {
        fn drop(&mut self) {
            ALLOWED.with(|a| a.set(self.0));
        }
    }
    let _restore = Restore(before);
    f()
}

/// Run `f` where its pushes and pulls may stop early for another request
/// (the push of an upload; the folders of `Engine::sync_part`).
pub fn allowing<T>(f: impl FnOnce() -> T) -> T {
    scoped(true, f)
}

/// Run `f` to its end, also inside an allowed scope: for steps that trust
/// a pull or push to be complete afterwards.
pub fn holding<T>(f: impl FnOnce() -> T) -> T {
    scoped(false, f)
}

/// The run made progress (a file applied, a pack handed to the writers, a
/// folder synced): it may stop at the next safe point.
pub(crate) fn progressed() {
    PROGRESS.with(|p| p.set(true));
}

/// At a safe point: stop here? Only where allowed; yes once the run has
/// decided to, or when it has made progress, worked for the minimum since
/// its first safe point, and the probe says someone waits.
pub fn due() -> bool {
    if !ALLOWED.with(|a| a.get()) || !OPEN.with(|o| o.get()) {
        return false;
    }
    if STOPPING.with(|s| s.get()) {
        return true;
    }
    let started = match STARTED.with(|s| s.get()) {
        Some(t) => t,
        None => {
            STARTED.with(|s| s.set(Some(Instant::now())));
            return false;
        }
    };
    if !PROGRESS.with(|p| p.get()) {
        return false;
    }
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

/// The run has decided to stop (a safe point said so).
pub fn stopping() -> bool {
    STOPPING.with(|s| s.get())
}

/// Whether a run on this thread stopped early since the last call (and
/// left work for a later sync); clears it.
pub fn take_left_work() -> bool {
    LEFT.with(|s| s.replace(false))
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
    fn stops_only_where_allowed_after_progress_and_never_without_a_probe() {
        // No run, nothing allowed: never.
        assert!(!due());
        // A run, not allowed: never (and the clock does not start).
        let _s = slice();
        assert!(!due());
        assert!(STARTED.with(|s| s.get()).is_none());
        allowing(|| {
            // First safe point starts the clock; no progress yet.
            assert!(!due());
            assert!(STARTED.with(|s| s.get()).is_some());
            progressed();
            // No probe answers yes on this thread (the tests of this
            // binary install none).
            assert!(!due());
            holding(|| assert!(!due()));
        });
        assert!(!stopping());
    }

    #[test]
    fn nested_runs_join_the_outer_one() {
        let outer = slice();
        allowing(|| {
            let _ = due();
            let started = STARTED.with(|s| s.get());
            {
                let _inner = slice();
                assert_eq!(STARTED.with(|s| s.get()), started);
            }
            assert_eq!(STARTED.with(|s| s.get()), started);
        });
        drop(outer);
        assert!(STARTED.with(|s| s.get()).is_none());
        assert!(!ALLOWED.with(|a| a.get()));
    }
}
