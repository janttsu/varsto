// SPDX-License-Identifier: AGPL-3.0-only
//! Letters to any Varsto user in the service (spec 93): the routes under
//! `/api/contacts` and `/api/letters`, and the thread that delivers and
//! picks up on the rendezvous cycle.
//!
//! The routes need no engine: the letterbox keeps its own state file, and
//! all it needs of the engine is the identity (this device's keys and the
//! card it publishes), a snapshot taken while the state is idle and kept
//! for the next calls. So a letter call never waits for a sync, and the
//! rendezvous server is never called while the engine is checked out. The
//! `wait` route blocks its own thread, which the router gives to every
//! engine-free route.

use crate::desktop::Shared;
use anyhow::{anyhow, Result};
use serde_json::Value;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};
use varsto_core::letterapi::{self, Hooks};
use varsto_core::letterbox::{Identity, Letterbox};

/// How often the thread runs a cycle: the rendezvous cycle of the service.
pub const CYCLE: Duration = varsto_core::rendezvous::PEER_FETCH;
/// How long a snapshot of the identity is used without asking the engine.
const IDENTITY_MAX_AGE: Duration = Duration::from_secs(120);
/// How long a call waits for a busy state when it has no snapshot yet.
const BUSY_WAIT: Duration = Duration::from_secs(30);

static IDENTITY: Mutex<Option<(Instant, Arc<Identity>)>> = Mutex::new(None);
static WAKE: (Mutex<bool>, Condvar) = (Mutex::new(false), Condvar::new());

/// Ask the thread for a cycle now.
pub fn wake() {
    *WAKE.0.lock().unwrap_or_else(|e| e.into_inner()) = true;
    WAKE.1.notify_all();
}

/// The identity of this device: the snapshot, renewed from the engine when
/// it is older than [`IDENTITY_MAX_AGE`] and the state is idle. A locked
/// vault drops the snapshot.
pub fn identity(state: &Shared) -> Result<Arc<Identity>> {
    {
        let cached = IDENTITY.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((at, id)) = cached.as_ref() {
            if at.elapsed() < IDENTITY_MAX_AGE {
                return Ok(id.clone());
            }
        }
    }
    // The state is busy during a sync or a job: wait for it a while, the
    // route has a thread of its own.
    let t0 = Instant::now();
    loop {
        let fresh = match state.try_lock() {
            Ok(st) => match &st.engine {
                Some(e) => Some(e.letter_identity()),
                // A job has the engine out: the vault may still be open.
                None if st.busy.as_ref().is_some_and(|b| b.unlocked && !b.lock) => None,
                None => {
                    *IDENTITY.lock().unwrap_or_else(|e| e.into_inner()) = None;
                    return Err(anyhow!("Varsto is locked: unlock it to use letters"));
                }
            },
            Err(_) => None,
        };
        match fresh {
            Some(Ok(id)) => {
                let id = Arc::new(id);
                *IDENTITY.lock().unwrap_or_else(|e| e.into_inner()) =
                    Some((Instant::now(), id.clone()));
                return Ok(id);
            }
            Some(Err(e)) => return Err(e),
            None => {
                if let Some((_, id)) = IDENTITY.lock().unwrap_or_else(|e| e.into_inner()).as_ref() {
                    return Ok(id.clone());
                }
                if t0.elapsed() > BUSY_WAIT {
                    return Err(anyhow!("Varsto is busy; try again in a moment"));
                }
                std::thread::sleep(Duration::from_millis(200));
            }
        }
    }
}

struct ServiceHooks<'a> {
    state: &'a Shared,
}

impl Hooks for ServiceHooks<'_> {
    fn identity(&self) -> Result<Arc<Identity>> {
        identity(self.state)
    }
    fn wake(&self) {
        wake();
    }
}

/// Whether a request path belongs to the letter routes.
pub fn is_route(path: &str) -> bool {
    letterapi::is_route(path)
}

/// Answer one letter or contact route.
pub fn serve(
    home: &Path,
    state: &Shared,
    method: &str,
    path: &str,
    query: &str,
    input: &Value,
) -> Result<Value> {
    let lb = Letterbox::open(home);
    letterapi::handle(
        &lb,
        &ServiceHooks { state },
        method,
        path,
        query,
        input,
        varsto_core::util::now_utc(),
    )
}

/// The thread: a cycle every three minutes, and at once when something was
/// queued or accepted. It publishes `letters.changed` on the event bus when
/// something arrived or was delivered.
pub fn spawn_worker(state: Shared, home: std::path::PathBuf, stop: Arc<AtomicBool>) {
    let spawned = std::thread::Builder::new()
        .name("letters".into())
        .spawn(move || {
            let lb = Letterbox::open(&home);
            // A first look soon after the start, once the vault is open.
            let mut next = Instant::now() + Duration::from_secs(10);
            while !stop.load(Ordering::Relaxed) {
                let woken = {
                    let mut w = WAKE.0.lock().unwrap_or_else(|e| e.into_inner());
                    let left = next
                        .saturating_duration_since(Instant::now())
                        .min(Duration::from_secs(5));
                    if !*w && !left.is_zero() {
                        w = WAKE
                            .1
                            .wait_timeout(w, left)
                            .map(|(g, _)| g)
                            .unwrap_or_else(|e| e.into_inner().0);
                    }
                    std::mem::take(&mut *w)
                };
                varsto_core::wakeups::fired(varsto_core::wakeups::Timer::Letters);
                if !woken && Instant::now() < next {
                    continue;
                }
                next = Instant::now() + CYCLE;
                let id = match identity(&state) {
                    Ok(id) => id,
                    Err(e) => {
                        log::debug!("letters: no cycle: {e:#}");
                        continue;
                    }
                };
                let rep = lb.cycle(&id, varsto_core::util::now_utc(), false);
                // The same numbers every few minutes say nothing new: once an
                // hour, or when they change.
                static SAME: varsto_core::logging::RepeatGate =
                    varsto_core::logging::RepeatGate::new(Duration::from_secs(3600));
                let line = format!(
                    "letters: put {} ({} failed), intros {}, letters {}, quarantined {}, delivered {}, refused {}",
                    rep.put, rep.put_failed, rep.intros, rep.letters, rep.quarantined,
                    rep.delivered, rep.refused.len()
                );
                if SAME.allow(&line) {
                    log::debug!("{line}");
                }
                for e in rep.errors.iter().take(3) {
                    log::debug!("letters: {}", log_line(e));
                }
                if rep.letters + rep.quarantined + rep.delivered + rep.intros > 0 {
                    varsto_core::events::publish(
                        "letters.changed",
                        serde_json::json!({
                            "letters": rep.letters,
                            "quarantined": rep.quarantined,
                            "delivered": rep.delivered,
                        }),
                    );
                }
            }
        });
    if spawned.is_err() {
        log::warn!("cannot start the letters thread");
    }
}

/// A note of the cycle for the log: on one line and without control
/// characters (part of it may be text a server sent).
fn log_line(s: &str) -> String {
    s.chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect()
}
