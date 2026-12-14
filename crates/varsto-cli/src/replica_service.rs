// SPDX-License-Identifier: AGPL-3.0-only
//! The replica of this device directory (`<home>/replica/`, F-045), run by
//! `varsto service`: a round after each sync and every few minutes, on its
//! own thread. It needs no key of the vault, so it runs while the vault is
//! locked too, and it never takes the engine or its lock (the replica has
//! its own state and its own `replica.lock`).

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Condvar, Mutex};
use std::time::{Duration, Instant};

/// Time between rounds without a sync.
const CYCLE: Duration = Duration::from_secs(300);

static WAKE: (Mutex<bool>, Condvar) = (Mutex::new(false), Condvar::new());

/// What the page shows of the local replica.
#[derive(Clone, Debug, Default, serde::Serialize)]
pub struct Shown {
    pub present: bool,
    /// `replica status`: name, id, storage name, source and target.
    pub summary: Option<serde_json::Value>,
    pub last_round_utc: Option<i64>,
    pub last_report: Option<varsto_core::replica::ReplicaReport>,
    pub last_error: Option<String>,
}

static SHOWN: Mutex<Option<Shown>> = Mutex::new(None);

/// Ask for a round now (after a sync).
pub fn wake() {
    let mut w = WAKE.0.lock().unwrap_or_else(|e| e.into_inner());
    *w = true;
    WAKE.1.notify_all();
}

/// The local replica as the page shows it.
pub fn shown(home: &std::path::Path) -> Shown {
    if let Some(s) = SHOWN.lock().unwrap_or_else(|e| e.into_inner()).clone() {
        return s;
    }
    let present = varsto_core::replica::exists(home);
    Shown {
        present,
        summary: present
            .then(|| {
                varsto_core::replica::Replica::open(home)
                    .ok()
                    .map(|r| r.summary())
            })
            .flatten(),
        ..Default::default()
    }
}

/// One round, if this device directory holds a replica.
fn round(home: &std::path::Path) {
    if !varsto_core::replica::exists(home) {
        return;
    }
    let mut shown = shown(home);
    shown.present = true;
    match varsto_core::replica::Replica::open(home).and_then(|mut r| {
        let rep = r.run_once()?;
        Ok((r.summary(), rep))
    }) {
        Ok((summary, rep)) => {
            if rep.objects_copied > 0 || rep.objects_corrupt > 0 {
                log::info!(
                    "replica: copied {} ({} bytes), verified {}, damaged {}",
                    rep.objects_copied,
                    rep.bytes_copied,
                    rep.chunks_verified,
                    rep.objects_corrupt
                );
            }
            shown.summary = Some(summary);
            shown.last_report = Some(rep);
            shown.last_error = None;
        }
        Err(e) => {
            log::warn!("replica round failed: {e:#}");
            shown.last_error = Some(format!("{e:#}"));
        }
    }
    shown.last_round_utc = Some(varsto_core::util::now_utc());
    *SHOWN.lock().unwrap_or_else(|e| e.into_inner()) = Some(shown);
}

/// The replica thread of the service.
pub fn spawn_worker(home: PathBuf, stop: std::sync::Arc<AtomicBool>) {
    let spawned = std::thread::Builder::new()
        .name("replica".into())
        .spawn(move || {
            let mut next = Instant::now() + Duration::from_secs(20);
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
                if !woken && Instant::now() < next {
                    continue;
                }
                next = Instant::now() + CYCLE;
                round(&home);
            }
        });
    if let Err(e) = spawned {
        log::warn!("replica thread not started: {e}");
    }
}
