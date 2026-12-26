// SPDX-License-Identifier: AGPL-3.0-only
//! Local control API and desktop interface, served by the background service.
//!
//! The server binds to 127.0.0.1 only. Every API call must carry a per-session
//! token that is written to `service.json` in the device directory (mode 0600)
//! and handed to the browser through a one-time code in the start URL
//! (`/?boot=<code>`, valid for a minute, exchanged by `POST /api/session`).
//! The token is accepted only in a header, never in an address. The `Host` header is
//! checked against the bound address to defeat DNS rebinding, and no CORS
//! headers are ever sent. This is the first shape of the local control API of
//! the plan (6.8, 6.32); the menu-bar app and the CLI are its clients.

use crate::service::{self, ServiceState};
use anyhow::{anyhow, bail, Context, Result};
use serde_json::{json, Value};
use std::io::Read;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use tiny_http::{Header, Method, Request, Response, Server};
use varsto_core::storage::StorageSpec;
use varsto_core::wakeups;
use varsto_core::Engine;

const INDEX_HTML: &str = include_str!("../ui/index.html");
const APP_JS: &str = include_str!("../ui/app.js");
const FOLDERS_JS: &str = include_str!("../ui/folders.js");
const I18N_JS: &str = include_str!("../ui/i18n.js");
const I18N_FI: &str = include_str!("../ui/i18n/fi.json");
const I18N_SV: &str = include_str!("../ui/i18n/sv.json");
const I18N_DA: &str = include_str!("../ui/i18n/da.json");
const I18N_DE: &str = include_str!("../ui/i18n/de.json");
const I18N_ES: &str = include_str!("../ui/i18n/es.json");
const I18N_RU: &str = include_str!("../ui/i18n/ru.json");

/// The interface language chosen in the page, for the tray and the menu bar:
/// `home/ui-language`. English, Finnish, Swedish, Danish, German, Spanish or Russian.
/// English when unset. French is a website language only.
pub fn ui_language(home: &std::path::Path) -> String {
    std::fs::read_to_string(home.join("ui-language"))
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|l| matches!(l.as_str(), "en" | "fi" | "sv" | "da" | "de" | "es" | "ru"))
        .unwrap_or_else(|| "en".to_string())
}
const APP_CSS: &str = include_str!("../ui/app.css");
const VIZ_JS: &str = include_str!("../ui/viz.js");
const VIZ_CSS: &str = include_str!("../ui/viz.css");
/// Largest single upload through /api/upload (a phone video, not a disk image).
/// The body is streamed to disk (or encrypted into the block cache as it
/// arrives), never held in memory as a whole.
const MAX_UPLOAD: u64 = 16 << 30;

/// How long a bootstrap code opens the page.
const BOOT_TTL: std::time::Duration = std::time::Duration::from_secs(60);
/// How long a download or viewer ticket lives.
const TICKET_TTL: std::time::Duration = std::time::Duration::from_secs(600);
/// Most bootstrap codes and tickets kept at once.
const GRANTS_MAX: usize = 256;

/// Short-lived credentials that stand in for the session token where it must
/// not appear: a one-time bootstrap code in the address the browser opens,
/// and tickets for the plain links of downloads and the viewer.
struct Grants {
    boot: std::collections::BTreeMap<String, std::time::Instant>,
    /// ticket -> (what it opens: route, folder and path, expiry)
    tickets: std::collections::BTreeMap<String, (String, std::time::Instant)>,
}

static GRANTS: Mutex<Grants> = Mutex::new(Grants {
    boot: std::collections::BTreeMap::new(),
    tickets: std::collections::BTreeMap::new(),
});

fn random_hex() -> String {
    use rand::RngCore;
    let mut b = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut b);
    hex::encode(b)
}

/// A new one-time code that `POST /api/session` exchanges for the session
/// token within a minute.
pub fn mint_boot_code() -> String {
    mint_boot_code_in(&GRANTS, std::time::Instant::now())
}

fn mint_boot_code_in(grants: &Mutex<Grants>, now: std::time::Instant) -> String {
    let code = random_hex();
    let mut g = grants.lock().unwrap_or_else(|e| e.into_inner());
    g.boot.retain(|_, t| *t > now);
    while g.boot.len() >= GRANTS_MAX {
        let Some(k) = g.boot.keys().next().cloned() else {
            break;
        };
        g.boot.remove(&k);
    }
    g.boot.insert(code.clone(), now + BOOT_TTL);
    code
}

/// Use a bootstrap code: true once, and only before it expires.
fn redeem_boot_code_in(grants: &Mutex<Grants>, code: &str, now: std::time::Instant) -> bool {
    let mut g = grants.lock().unwrap_or_else(|e| e.into_inner());
    g.boot.retain(|_, t| *t > now);
    g.boot.remove(code).is_some()
}

fn ticket_scope(route: &str, folder: &str, path: &str) -> String {
    format!("{route}\0{folder}\0{path}")
}

fn mint_ticket(route: &str, folder: &str, path: &str) -> String {
    let now = std::time::Instant::now();
    let ticket = random_hex();
    let mut g = GRANTS.lock().unwrap_or_else(|e| e.into_inner());
    g.tickets.retain(|_, (_, t)| *t > now);
    while g.tickets.len() >= GRANTS_MAX {
        let Some(k) = g.tickets.keys().next().cloned() else {
            break;
        };
        g.tickets.remove(&k);
    }
    g.tickets.insert(
        ticket.clone(),
        (ticket_scope(route, folder, path), now + TICKET_TTL),
    );
    ticket
}

/// Whether `ticket` opens exactly this route, folder and path (it may be
/// used again within its lifetime: a video asks for ranges).
fn ticket_valid(ticket: &str, route: &str, folder: &str, path: &str) -> bool {
    let now = std::time::Instant::now();
    let mut g = GRANTS.lock().unwrap_or_else(|e| e.into_inner());
    g.tickets.retain(|_, (_, t)| *t > now);
    g.tickets
        .get(ticket)
        .is_some_and(|(scope, _)| *scope == ticket_scope(route, folder, path))
}

/// Whether the request carries the session token in `X-Varsto-Token` or as
/// `Authorization: Bearer`. The token is never accepted in the address.
fn header_token_ok(request: &Request, expected: &str) -> bool {
    request.headers().iter().any(|h| {
        (h.field.equiv("X-Varsto-Token") && token_matches(h.value.as_str(), expected))
            || (h.field.equiv("Authorization")
                && h.value
                    .as_str()
                    .strip_prefix("Bearer ")
                    .is_some_and(|t| token_matches(t.trim(), expected)))
    })
}

pub struct State {
    pub home: PathBuf,
    pub engine: Option<Engine>,
    pub token: String,
    pub bound: String,
    /// Peer-to-peer traffic counters, read by `/api/p2p/traffic` without the state lock.
    pub traffic: Arc<varsto_core::p2p::Traffic>,
    pub service: ServiceState,
    /// An open pairing offer (this device adding another one).
    pub pair: Option<varsto_core::pair::Offer>,
    /// A `varsto://` link the system handed to Varsto (`varsto open-link`),
    /// waiting for the interface to pick it up.
    pub link: Option<String>,
    /// Set while a job has the engine and the service's state out of this
    /// lock ([`checkout`]): a sync round, the watch tick, a request that
    /// works on the engine. Meanwhile `engine` is `None` (even though the
    /// vault may be unlocked) and `service` is a stand-in.
    pub busy: Option<Busy>,
}

pub type Shared = Arc<Mutex<State>>;

/// What the shared state shows while a job has the engine out ([`State::busy`]).
pub struct Busy {
    /// What the job does ("sync", "device check", a request's path).
    pub why: String,
    pub since: std::time::Instant,
    /// The vault was unlocked when the job took the engine.
    pub unlocked: bool,
    /// The service's summary when the job started: `/api/service` and
    /// `/api/state` answer with it meanwhile, marked busy.
    pub summary: Value,
    /// The folders of the vault when the job started (what `/api/folders`
    /// answers): kept so that the list of folders is never missing while the
    /// engine is out, whatever the read cache holds. `None`: locked.
    pub folders: Option<Value>,
    /// `/api/lock` came meanwhile: the keys go when the job hands them back.
    pub lock: bool,
    /// `/api/service/pause` came meanwhile: applied when the job is done.
    pub paused: Option<bool>,
}

/// A request that needs the engine waits at most this long for a job that
/// has it out (a sync of a big vault on a slow link), then is answered
/// "busy, try again".
pub const ENGINE_WAIT: std::time::Duration = std::time::Duration::from_secs(300);
/// `/api/upload` waits this long for the engine before it has read the
/// body (nothing is lost by answering "busy, try again" then: the phone has
/// sent no more than the request head), and [`UPLOAD_COMMIT_WAIT`] once the
/// body is staged. A sync round on a slow link has the engine out for
/// minutes: the phone's camera upload is told so at once (503 with
/// `Retry-After`) instead of hanging for [`ENGINE_WAIT`] and getting a 400.
const UPLOAD_WAIT: std::time::Duration = if cfg!(test) {
    std::time::Duration::from_millis(600)
} else {
    std::time::Duration::from_secs(10)
};
const UPLOAD_COMMIT_WAIT: std::time::Duration = std::time::Duration::from_secs(60);
/// `Retry-After` of a busy upload answer, in seconds.
const UPLOAD_RETRY_AFTER: u64 = 15;

/// The engine was out for the whole wait: `/api/upload` answers 503.
#[derive(Debug)]
struct UploadBusy(String);

impl std::fmt::Display for UploadBusy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Varsto is busy; try again in a moment")
    }
}

impl std::error::Error for UploadBusy {}

/// A route that needs no engine waits at most this long for the state lock
/// itself (held only briefly now: nothing waits on the network under it).
const FREE_WAIT: std::time::Duration = std::time::Duration::from_secs(5);

/// Threads waiting for the engine now (requests and the service's own
/// jobs); a job that hands it back between two steps lets them have it
/// first ([`requeue`]).
static WAITERS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
/// Of those, requests that wait at least [`HANDOVER_MIN_WAIT`]
/// ([`checkout_within`], [`lock_idle_within`]): a sync round stops for
/// them. A shorter wait (a thumbnail) gives up before a round could stop.
static REQUESTS_WAITING: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
/// Of those, the service's own jobs.
static SERVICE_WAITING: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
/// Since when (milliseconds on [`clock_ms`]) each job of the service waits
/// for the engine while a request holds it. After [`SERVICE_FIRST_AFTER`]
/// the requests let the oldest go first, so a stream of requests never
/// keeps a sync from going on.
static SERVICE_WAITING_SINCE: std::sync::Mutex<Vec<(u64, u64)>> = std::sync::Mutex::new(Vec::new());
/// See [`SERVICE_WAITING_SINCE`].
const SERVICE_FIRST_AFTER: std::time::Duration = std::time::Duration::from_secs(10);
/// Who holds the engine out now: 0 nobody (or a short job under the lock),
/// 1 a job of the service, 2 a request.
static HOLDER: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(0);
/// Since when (milliseconds on [`clock_ms`], 0: not) a job of the service
/// is stopping for waiting requests. A stop takes a moment (the packs
/// being written finish): the requests waiting then wait up to
/// [`HANDOVER_GRACE`] longer than they would, so the work is not given up
/// for a request that has gone.
static HANDOVER_SINCE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
/// See [`HANDOVER_SINCE`].
const HANDOVER_GRACE: std::time::Duration = std::time::Duration::from_secs(180);
/// A poll was answered with a kept status that predates a change (or is
/// old): a sync round stops at its next safe point, so that a new one is
/// computed ([`refresh_status`]).
static STATUS_WANTED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
/// A kept status this old is computed again when a page asks for it.
const STATUS_KEPT_FOR: std::time::Duration = std::time::Duration::from_secs(120);
/// Writes to the device directory alone (a sync writes all the time) renew a
/// kept status at most this often.
const STATUS_SETTLE: std::time::Duration = std::time::Duration::from_secs(10);
/// See [`REQUESTS_WAITING`].
const HANDOVER_MIN_WAIT: std::time::Duration = std::time::Duration::from_secs(5);

thread_local! {
    /// What this thread holds the engine for: `Some(true)` a job of the
    /// service ([`checkout`]), `Some(false)` a request.
    static HOLDING: std::cell::Cell<Option<bool>> = const { std::cell::Cell::new(None) };
}

/// Milliseconds since the first call (never 0).
fn clock_ms() -> u64 {
    static BASE: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();
    BASE.get_or_init(std::time::Instant::now)
        .elapsed()
        .as_millis() as u64
        + 1
}

/// A job of the service has waited long enough (while requests held the
/// engine): requests wait for it.
fn service_goes_first() -> bool {
    let oldest = SERVICE_WAITING_SINCE
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .iter()
        .map(|(_, since)| *since)
        .min();
    oldest.is_some_and(|since| {
        clock_ms().saturating_sub(since) >= SERVICE_FIRST_AFTER.as_millis() as u64
    })
}

/// A job of the service (a sync round) works at least this long before it
/// lets a waiting request in; a request stops after
/// `varsto_core::yielding::MIN_SLICE`.
pub const SERVICE_SLICE: std::time::Duration = std::time::Duration::from_secs(4);

/// The probe of `varsto_core::yielding` for this process: whether a long
/// push, pull or sync on this thread that has worked for `worked` (only
/// where stopping is allowed: the service's round, an upload's push)
/// should stop at its next safe point and let others have the engine. A
/// job of the service stops for a waiting request after [`SERVICE_SLICE`];
/// a request (an upload whose push would carry a whole folder) stops for
/// another such request or the service.
pub fn others_waiting(worked: std::time::Duration) -> bool {
    use std::sync::atomic::Ordering;
    match HOLDING.with(|h| h.get()) {
        Some(true) => {
            let wanted =
                REQUESTS_WAITING.load(Ordering::SeqCst) > 0 || STATUS_WANTED.load(Ordering::SeqCst);
            // The service's own look for new devices and peers is due
            // (`set_peer_check_due`): a long round stops too, so that a
            // device that joined or turned up on the LAN during a long
            // upload becomes a peer at once (the service checks between
            // the round's parts and so ends what made it due), not when
            // the upload ends. No request waits: no handover grace.
            if worked >= SERVICE_SLICE && !wanted && peer_check_due() {
                return true;
            }
            let stop = worked >= SERVICE_SLICE && wanted;
            if stop {
                let _ = HANDOVER_SINCE.compare_exchange(
                    0,
                    clock_ms(),
                    Ordering::SeqCst,
                    Ordering::SeqCst,
                );
            }
            stop
        }
        _ => {
            REQUESTS_WAITING.load(Ordering::SeqCst) > 0
                || SERVICE_WAITING.load(Ordering::SeqCst) > 0
        }
    }
}

/// Whether the service's check for new devices and peers is due now,
/// asked by a sync round of the service at its safe points
/// ([`others_waiting`]); installed by the service.
type PeerCheckDue = std::sync::Arc<dyn Fn() -> bool + Send + Sync>;
static PEER_CHECK_DUE: std::sync::Mutex<Option<PeerCheckDue>> = std::sync::Mutex::new(None);

/// Install what says that the service's check for new devices and peers
/// is due.
pub fn set_peer_check_due(f: PeerCheckDue) {
    *PEER_CHECK_DUE.lock().unwrap_or_else(|e| e.into_inner()) = Some(f);
}

fn peer_check_due() -> bool {
    let f = PEER_CHECK_DUE
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    f.is_some_and(|f| f())
}

/// The engine and the service's state, taken out of the shared state for
/// work that may wait on the network. The shared lock is free meanwhile:
/// pause, lock, quit, the service summary and the cached reads answer at
/// once. Handed back when dropped (also on an early return or a panic).
pub struct Work<'a> {
    state: &'a Shared,
    held: Option<State>,
}

impl<'a> Work<'a> {
    /// `held`, taken out by this thread for the service (`service`) or a
    /// request.
    fn new(state: &'a Shared, held: State, service: bool) -> Self {
        HOLDING.with(|h| h.set(Some(service)));
        HOLDER.store(
            if service { 1 } else { 2 },
            std::sync::atomic::Ordering::SeqCst,
        );
        if service {
            // The service has the engine back: a stop for requests is over.
            HANDOVER_SINCE.store(0, std::sync::atomic::Ordering::SeqCst);
        }
        Work {
            state,
            held: Some(held),
        }
    }
}

impl std::ops::Deref for Work<'_> {
    type Target = State;
    fn deref(&self) -> &State {
        self.held
            .as_ref()
            .expect("work state present until dropped")
    }
}

impl std::ops::DerefMut for Work<'_> {
    fn deref_mut(&mut self) -> &mut State {
        self.held
            .as_mut()
            .expect("work state present until dropped")
    }
}

impl Drop for Work<'_> {
    fn drop(&mut self) {
        let request = HOLDING.with(|h| h.replace(None)) == Some(false);
        HOLDER.store(0, std::sync::atomic::Ordering::SeqCst);
        if let Some(mut w) = self.held.take() {
            // A request's push or pull stopped early for another job
            // (`varsto_core::yielding`): a sync round does the rest.
            if request && varsto_core::yielding::take_left_work() {
                w.service.request_sync();
            }
            checkin(self.state, w);
        }
    }
}

/// Take the engine and the service's state out of `st` (which must not be
/// busy) into a work state of their own.
fn take_out(st: &mut State, why: &str) -> State {
    let summary = st.service.summary();
    let folders = st.engine.as_ref().map(folders_json);
    let work = State {
        home: st.home.clone(),
        engine: st.engine.take(),
        token: st.token.clone(),
        bound: st.bound.clone(),
        traffic: st.traffic.clone(),
        service: std::mem::take(&mut st.service),
        pair: None,
        link: None,
        busy: None,
    };
    st.busy = Some(Busy {
        why: why.to_string(),
        since: std::time::Instant::now(),
        unlocked: work.engine.is_some(),
        summary,
        folders,
        lock: false,
        paused: None,
    });
    work
}

/// Put a work state back: the engine as the job left it (gone after a
/// wipe, or when `/api/lock` came meanwhile), the service's state with what
/// was asked for meanwhile merged in.
fn checkin(state: &Shared, mut work: State) {
    let mut st = state.lock().unwrap_or_else(|e| e.into_inner());
    let busy = st.busy.take();
    let stand_in = std::mem::replace(&mut st.service, std::mem::take(&mut work.service));
    // Set meanwhile by threads that write the service's state without the
    // engine (the automatic update, a peer that published something).
    st.service.restart_requested |= stand_in.restart_requested;
    st.service.sync_requested |= stand_in.sync_requested;
    st.service.folders_changed |= stand_in.folders_changed;
    // Peer-to-peer started, or a probe of the peers ended, meanwhile.
    if stand_in.p2p_listen.is_some() {
        st.service.p2p_listen = stand_in.p2p_listen;
        st.service.p2p_cert_sha256 = stand_in.p2p_cert_sha256;
    }
    if !stand_in.p2p_paths.is_empty() {
        st.service.p2p_paths = stand_in.p2p_paths;
    }
    let mut engine = work.engine.take();
    if let Some(b) = busy {
        if let Some(p) = b.paused {
            st.service.paused = p;
        }
        if b.lock {
            engine = None;
            st.pair = None;
            log::info!("vault locked (asked for while {} ran)", b.why);
        }
    }
    // Given to the stand-in while the job had the service's state.
    if st.service.reads.is_none() {
        st.service.reads = stand_in.reads;
    }
    if st.engine.is_none() {
        st.engine = engine;
    } else {
        // Nothing sets one while a job has the engine out (those routes wait
        // for it); should it happen, the newer one stays.
        log::warn!("an engine was opened while a job had one out; keeping the newer one");
    }
    if work.pair.is_some() {
        st.pair = work.pair.take();
    }
    if work.link.is_some() {
        st.link = work.link.take();
    }
}

/// The engine, unless a job has it out: never waits for the lock either.
fn try_checkout<'a>(state: &'a Shared, why: &str) -> Option<Work<'a>> {
    try_checkout_for(state, why, false)
}

/// [`try_checkout`] for the service (`service`) or a request.
fn try_checkout_for<'a>(state: &'a Shared, why: &str, service: bool) -> Option<Work<'a>> {
    if !service && service_goes_first() {
        return None;
    }
    let mut st = match state.try_lock() {
        Ok(g) => g,
        Err(std::sync::TryLockError::Poisoned(p)) => p.into_inner(),
        Err(std::sync::TryLockError::WouldBlock) => return None,
    };
    if st.busy.is_some() {
        return None;
    }
    let held = take_out(&mut st, why);
    drop(st);
    let mut work = Work::new(state, held, service);
    if service || crate::readcache::RUNS.contains(&format!("/api/{why}").as_str()) {
        refresh_status(&mut work, false);
    }
    Some(work)
}

/// Keep a current `/api/status` answer, for the reads that come while a job
/// has the engine: before a long job (only when none is kept, the kept one
/// predates a change, or a page asked for a newer one) and after each sync
/// round (`force`). Without the state lock.
pub(crate) fn refresh_status(work: &mut State, force: bool) {
    let Some(reads) = work.service.reads.clone() else {
        return;
    };
    if work.engine.is_none() {
        return;
    }
    let stamp = crate::readcache::status_stamp(&work.home);
    let (generation, before) = {
        let mut c = reads.lock().unwrap_or_else(|e| e.into_inner());
        let wanted = STATUS_WANTED.swap(false, std::sync::atomic::Ordering::SeqCst);
        let kept = c.get("/api/status", std::time::Instant::now());
        if let Some((age, _)) = &kept {
            let settled = c.status_stamp.1 == stamp.1 || *age < STATUS_SETTLE;
            if !force && !wanted && c.status_stamp.0 == stamp.0 && settled {
                return;
            }
        }
        (c.generation(), kept.map(|(_, body)| body))
    };
    match api(work, Method::Get, "/api/status", "", &json!({})) {
        Ok(v) => {
            let body = Arc::new(v.to_string());
            let changed = before.is_some_and(|b| b != body);
            {
                let mut c = reads.lock().unwrap_or_else(|e| e.into_inner());
                if !c.store("/api/status", generation, body, std::time::Instant::now()) {
                    return;
                }
                c.status_stamp = stamp;
            }
            if changed {
                // Open pages ask again.
                varsto_core::events::publish("config.changed", json!({"source": "status"}));
            }
        }
        Err(e) => log::debug!("status not kept for the job: {e:#}"),
    }
}

/// A kept status is about to be sent: ask the running job for a new one when
/// this one predates a change or is old.
fn want_newer_status(reads: &Mutex<crate::readcache::ReadCache>, age: std::time::Duration) {
    let c = reads.lock().unwrap_or_else(|e| e.into_inner());
    let changed = c
        .home()
        .is_some_and(|h| crate::readcache::status_stamp(&h).0 != c.status_stamp.0);
    if changed || age >= STATUS_KEPT_FOR {
        STATUS_WANTED.store(true, std::sync::atomic::Ordering::SeqCst);
    }
}

/// What has the engine out now, if anything.
pub fn busy_with(state: &Shared) -> Option<String> {
    state
        .try_lock()
        .ok()
        .and_then(|st| st.busy.as_ref().map(|b| b.why.clone()))
}

/// Why the app should not install an update now: a job (a sync, a scrub) has
/// the engine out, or the state is not free to ask. `None`: nothing in progress.
fn apk_busy(state: &Shared) -> Option<String> {
    match state.try_lock() {
        Ok(st) => st.busy.as_ref().map(|b| b.why.clone()),
        Err(std::sync::TryLockError::Poisoned(p)) => {
            p.into_inner().busy.as_ref().map(|b| b.why.clone())
        }
        Err(std::sync::TryLockError::WouldBlock) => Some("service".to_string()),
    }
}

/// Who waits in [`wait_for`].
#[derive(Clone, Copy)]
enum Wait {
    /// A job of the service: as long as it takes.
    Service,
    /// A request for the engine, at most this long (longer while a job of
    /// the service stops for it: [`HANDOVER_GRACE`]).
    Request(std::time::Duration),
    /// A route that needs only the state lock: not counted as waiting for
    /// the engine.
    Lock(std::time::Duration),
}

/// Counts a waiter in [`wait_for`] and takes it out again however the wait
/// ends (also on a panic).
struct Waiting {
    kind: Wait,
    long: bool,
    id: u64,
}

impl Waiting {
    fn start(kind: Wait) -> Self {
        use std::sync::atomic::Ordering;
        static IDS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
        let id = IDS.fetch_add(1, Ordering::Relaxed);
        let mut long = false;
        match kind {
            Wait::Lock(_) => {}
            Wait::Service => {
                WAITERS.fetch_add(1, Ordering::SeqCst);
                SERVICE_WAITING.fetch_add(1, Ordering::SeqCst);
                SERVICE_WAITING_SINCE
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .push((id, clock_ms()));
            }
            Wait::Request(w) => {
                WAITERS.fetch_add(1, Ordering::SeqCst);
                long = w >= HANDOVER_MIN_WAIT;
                if long {
                    REQUESTS_WAITING.fetch_add(1, Ordering::SeqCst);
                }
            }
        }
        Waiting { kind, long, id }
    }

    /// A job of the service waits only from when a request holds the
    /// engine: the time another job of the service has it does not count.
    fn tick(&self) {
        if matches!(self.kind, Wait::Service)
            && HOLDER.load(std::sync::atomic::Ordering::SeqCst) != 2
        {
            let now = clock_ms();
            let mut list = SERVICE_WAITING_SINCE
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if let Some(e) = list.iter_mut().find(|(id, _)| *id == self.id) {
                e.1 = now;
            }
        }
    }
}

impl Drop for Waiting {
    fn drop(&mut self) {
        use std::sync::atomic::Ordering;
        match self.kind {
            Wait::Lock(_) => {}
            Wait::Service => {
                SERVICE_WAITING_SINCE
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .retain(|(id, _)| *id != self.id);
                SERVICE_WAITING.fetch_sub(1, Ordering::SeqCst);
                WAITERS.fetch_sub(1, Ordering::SeqCst);
            }
            Wait::Request(_) => {
                if self.long {
                    REQUESTS_WAITING.fetch_sub(1, Ordering::SeqCst);
                }
                WAITERS.fetch_sub(1, Ordering::SeqCst);
            }
        }
    }
}

/// Poll `take` until it gives something or the wait of `kind` is up.
fn wait_for<T>(kind: Wait, mut take: impl FnMut() -> Option<T>) -> Option<T> {
    use std::sync::atomic::Ordering;
    if let Some(t) = take() {
        return Some(t);
    }
    let started = std::time::Instant::now();
    let limit = match kind {
        Wait::Service => None,
        Wait::Request(w) | Wait::Lock(w) => Some(w),
    };
    let waiting = Waiting::start(kind);
    loop {
        if let Some(t) = take() {
            return Some(t);
        }
        if let Some(limit) = limit {
            let waited = started.elapsed();
            // A job of the service is stopping for the requests: a long
            // request waits for its turn (the stop takes a moment).
            let grace = waiting.long && HANDOVER_SINCE.load(Ordering::SeqCst) != 0;
            if waited >= limit && !(grace && waited < limit + HANDOVER_GRACE) {
                return None;
            }
        }
        waiting.tick();
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
}

/// The engine for a job, waiting while another job has it out, at most
/// `wait`; the error names what has it.
pub fn checkout_within<'a>(
    state: &'a Shared,
    why: &str,
    wait: std::time::Duration,
) -> std::result::Result<Work<'a>, String> {
    wait_for(Wait::Request(wait), || try_checkout(state, why))
        .ok_or_else(|| busy_with(state).unwrap_or_else(|| "another task".into()))
}

/// The engine for a job of the service itself: waits as long as it takes
/// (after [`SERVICE_FIRST_AFTER`], ahead of the requests).
pub fn checkout<'a>(state: &'a Shared, why: &str) -> Work<'a> {
    wait_for(Wait::Service, || try_checkout_for(state, why, true))
        .expect("waits until it has the engine")
}

/// Hand the engine back for a moment and take it again: a request waiting
/// for it gets it first. Between the steps of a long job.
pub fn requeue<'a>(work: Work<'a>, why: &str) -> Work<'a> {
    let state = work.state;
    // Whoever gets the engine in the gap does not see the round's kept
    // record reads, and adds none (`round_records`).
    if let Some(e) = work.engine.as_ref() {
        e.suspend_records_round(true);
    }
    drop(work);
    let pause = if WAITERS.load(std::sync::atomic::Ordering::SeqCst) > 0 {
        20
    } else {
        2
    };
    std::thread::sleep(std::time::Duration::from_millis(pause));
    let work = checkout(state, why);
    if let Some(e) = work.engine.as_ref() {
        e.suspend_records_round(false);
    }
    work
}

/// The shared state with the engine in it (no job has it out), waiting at
/// most `wait`. For short work on the engine that must see it in place.
pub fn lock_idle_within(
    state: &Shared,
    wait: std::time::Duration,
) -> std::result::Result<std::sync::MutexGuard<'_, State>, String> {
    wait_for(Wait::Request(wait), || {
        if service_goes_first() {
            return None;
        }
        let st = state.lock().unwrap_or_else(|e| e.into_inner());
        st.busy.is_none().then_some(st)
    })
    .ok_or_else(|| busy_with(state).unwrap_or_else(|| "another task".into()))
}

/// [`lock_idle_within`] without a limit (the service's own loop).
pub fn lock_idle(state: &Shared) -> std::sync::MutexGuard<'_, State> {
    wait_for(Wait::Service, || {
        let st = state.lock().unwrap_or_else(|e| e.into_inner());
        st.busy.is_none().then_some(st)
    })
    .expect("waits until the engine is back")
}

/// The shared state for a route that needs no engine: waits at most
/// [`FREE_WAIT`] for the lock itself, never for a job.
fn lock_within(
    state: &Shared,
    wait: std::time::Duration,
) -> Option<std::sync::MutexGuard<'_, State>> {
    wait_for(Wait::Lock(wait), || match state.try_lock() {
        Ok(g) => Some(g),
        Err(std::sync::TryLockError::Poisoned(p)) => Some(p.into_inner()),
        Err(std::sync::TryLockError::WouldBlock) => None,
    })
}

/// The service's summary: the live one, or while a job has the service's
/// state out, the one from when it started, marked busy.
pub fn service_summary(st: &State) -> Value {
    match &st.busy {
        None => st.service.summary(),
        Some(b) => {
            let mut v = b.summary.clone();
            v["busy"] = json!(b.why);
            v["busy_secs"] = json!(b.since.elapsed().as_secs());
            if let Some(p) = b.paused {
                v["paused"] = json!(p);
            }
            v
        }
    }
}

/// The vault is open: the engine is here, or a job has it out (and no lock
/// came meanwhile).
pub(crate) fn unlocked_now(st: &State) -> bool {
    st.engine.is_some() || st.busy.as_ref().is_some_and(|b| b.unlocked && !b.lock)
}

/// The answer of `GET /api/folders`.
fn folders_json(engine: &Engine) -> Value {
    Value::Array(
        engine
            .folders()
            .into_iter()
            .map(|(r, m)| json!({"id": r.folder_id.to_string(), "name": r.name, "path": m, "strongroom": r.is_strongroom(), "plain": !engine.folder_is_encrypted_here(&r.folder_id)}))
            .collect(),
    )
}

/// What a read answers while a job has the engine and nothing is kept in
/// memory for its address: the folder list the job started with, or the
/// answer a run left on disk (`readcache::DISK_ROUTES`). Never wrong about
/// which folders exist: a kept status that lists other folders than the job
/// started with is not used. Marked stale by the caller.
fn read_while_busy(
    state: &Shared,
    reads: &Mutex<crate::readcache::ReadCache>,
    path: &str,
    key: &str,
) -> Option<(std::time::Duration, String)> {
    let started_with = state
        .try_lock()
        .ok()
        .and_then(|st| st.busy.as_ref().and_then(|b| b.folders.clone()));
    if path == "/api/folders" {
        return started_with.map(|v| (std::time::Duration::ZERO, v.to_string()));
    }
    let (age, body) = reads
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get_disk(key)?;
    if path == "/api/status" {
        let kept: Value = serde_json::from_str(&body).ok()?;
        let ids = |v: &Value, field: &str| -> std::collections::BTreeSet<String> {
            v.as_array()
                .map(|a| {
                    a.iter()
                        .filter_map(|f| f.get(field).and_then(|i| i.as_str()).map(String::from))
                        .collect()
                })
                .unwrap_or_default()
        };
        let now = ids(started_with.as_ref()?, "id");
        if now != ids(kept.get("folders")?, "folder_id") {
            return None;
        }
    }
    Some((age, body))
}

/// What has the engine out now, read under the lock.
fn busy_now(st: &State) -> Option<String> {
    st.busy.as_ref().map(|b| b.why.clone())
}

/// "Busy, try again" for a request that needed the engine.
fn busy_answer(why: &str) -> Value {
    json!({
        // What runs stays out of the message people read; it is in `busy`.
        "error": "Varsto is busy; try again in a moment",
        "busy": why,
    })
}

/// Bind the server. Returns the server and the bound `host:port`.
pub fn bind(port: u16) -> Result<(Server, String)> {
    let server = Server::http(("127.0.0.1", port))
        .map_err(|e| anyhow!("cannot listen on 127.0.0.1:{port}: {e}"))?;
    let addr = server
        .server_addr()
        .to_ip()
        .ok_or_else(|| anyhow!("no ip address"))?;
    Ok((server, format!("127.0.0.1:{}", addr.port())))
}

/// Threads that read bodies and write responses. The dispatch thread only
/// queues: one stalled peer used to block it, and with it the liveness
/// probe and the tray. A full pool waits out the socket timeout
/// ([`tiny_http::SOCKET_IO_TIMEOUT`]) and then takes the next request.
const IO_THREADS: usize = 8;

/// Serve requests until the server is unblocked. Blocks.
///
/// The dispatch thread does no socket I/O. Bodies (including
/// `POST /api/session`, which needs no token) and responses (including the
/// page and its assets) run on [`IO_THREADS`] threads. Accepted sockets time
/// out on read and write, so a peer that sends or reads nothing gives its
/// thread back. Reads that only look at state go to threads of their own
/// (`read_elsewhere`), and so do the routes that need no engine (pause,
/// lock, quit, settings, the update check: `engine_free`). Everything else
/// goes to one worker thread, which works on the engine taken out of the
/// state ([`checkout`]). No network I/O runs under the state lock: a sync
/// on a slow or dead link holds the engine, not the lock (spec section
/// 79.3). The host name, token and counters it needs never change after
/// start, so they are copied here once.
pub fn serve_arc(server: Arc<Server>, state: Shared) {
    let fixed = {
        let mut st = state.lock().unwrap_or_else(|e| e.into_inner());
        let reads = Arc::new(Mutex::new(crate::readcache::ReadCache::with_disk(
            st.home.join("state").join("readcache"),
        )));
        st.service.reads = Some(reads.clone());
        Fixed {
            bound: st.bound.clone(),
            home: st.home.clone(),
            token: st.token.clone(),
            traffic: st.traffic.clone(),
            state: state.clone(),
            reads,
        }
    };
    let (tx, rx) = std::sync::mpsc::channel::<Request>();
    let worker_fixed = fixed.clone();
    let worker = std::thread::Builder::new()
        .name("http-api".into())
        .spawn(move || {
            for request in rx {
                handle_logged(&worker_fixed, request);
            }
        });
    if worker.is_err() {
        log::error!("cannot start the API worker thread");
        return;
    }
    let (io_tx, io_rx) = std::sync::mpsc::channel::<Request>();
    let io_rx = Arc::new(Mutex::new(io_rx));
    for _ in 0..IO_THREADS {
        let rx = io_rx.clone();
        let fixed = fixed.clone();
        let tx = tx.clone();
        let spawned = std::thread::Builder::new()
            .name("http-io".into())
            .spawn(move || {
                loop {
                    let request = {
                        let rx = rx.lock().unwrap_or_else(|e| e.into_inner());
                        rx.recv()
                    };
                    let Ok(request) = request else {
                        break;
                    };
                    // A panic answers 500 while the request drops, on this
                    // thread, and the thread stays up for the next one.
                    if std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        route_request(&fixed, &tx, request);
                    }))
                    .is_err()
                    {
                        log::error!("api I/O handler panicked");
                    }
                }
            });
        if spawned.is_err() {
            log::error!("cannot start an API I/O thread");
            return;
        }
    }
    drop(tx);
    for request in server.incoming_requests() {
        // Queuing does not read or write the socket. Dropping a request
        // here would: tiny_http writes a 500 from `Drop`.
        if io_tx.send(request).is_err() {
            break;
        }
    }
}

/// What the dispatch thread used to do itself: the unlocked routes, then
/// either a reader thread, an engine-free thread, or the single worker.
fn route_request(fixed: &Fixed, tx: &std::sync::mpsc::Sender<Request>, request: Request) {
    log::trace!(method = request.method().to_string(), path = loggable_url(request.url()); "api request received");
    match handle_unlocked(fixed, request) {
        Ok(None) => {}
        Ok(Some(request)) => {
            let Some(request) = read_elsewhere(fixed, request) else {
                return;
            };
            // A change is coming: no cached answer from before it (a
            // sync or a check keeps them until it has been answered).
            let change = *request.method() != Method::Get
                && crate::readcache::drops_answers(request.url().split('?').next().unwrap_or(""));
            if change {
                fixed
                    .reads
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .invalidate();
            }
            // Pause, lock, quit and the other routes that need no
            // engine: a thread of their own, so that they neither wait
            // behind a request the worker is busy with nor for a job.
            let Some(request) = elsewhere_if_engine_free(fixed, request) else {
                return;
            };
            if tx.send(request).is_err() {
                log::warn!("api worker is gone");
            }
        }
        Err(e) => log::warn!("request failed: {e:#}"),
    }
}

/// Answer one request with [`handle`] and log it; a panic answers 500 (the
/// dropped request does) and leaves the thread alive.
fn handle_logged(fixed: &Fixed, request: Request) {
    let (method, url) = (request.method().to_string(), loggable_url(request.url()));
    let t = varsto_core::logging::Timer::start();
    STATUS.with(|s| s.set(0));
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| handle(fixed, request)))
        .unwrap_or_else(|_| {
            log::error!(method = method, path = url; "api handler panicked");
            Err(anyhow::anyhow!("handler panicked"))
        });
    let path = url.split('?').next().unwrap_or("");
    if method != "GET" && crate::readcache::drops_answers(path) {
        // Reads computed while it ran may predate the change.
        fixed
            .reads
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .invalidate();
    }
    let status = STATUS.with(|s| s.get());
    match result {
        Ok(()) => {
            let ms = t.ms();
            if routine_poll(&method, &url, status, ms) {
                log::trace!(method = method, path = url, status = status, ms = ms; "api request")
            } else {
                log::debug!(method = method, path = url, status = status, ms = ms; "api request")
            }
        }
        Err(e) => log::warn!(method = method, path = url, ms = t.ms(); "api request failed: {e:#}"),
    }
}

/// The routes that need no engine (and no long hold of the state): each
/// answered on a thread of its own, at once, also while a sync runs.
pub(crate) fn engine_free(method: &Method, path: &str) -> bool {
    if crate::letters_service::is_route(path) {
        return true;
    }
    match method {
        Method::Get => matches!(
            path,
            "/api/ui-language"
                | "/api/update/check"
                | "/api/update/status"
                | "/api/pair/join-status"
                | "/api/providers"
                | "/api/logs"
                | "/api/notify"
                | "/api/notify/ntfy-topic"
                | "/api/device/conditions"
                | "/api/service/busy"
                | "/api/service/counters"
                | "/api/replica/local"
        ),
        Method::Post => matches!(
            path,
            // The logs must come out when the service is stuck: no engine,
            // no waiting for the state (the handler only try-locks it).
            "/api/logs/bundle"
                // The phone's network and battery: a shared object, no engine.
                // Behind a sync on the one API worker it was never posted
                // (`conditions: not posted: timeout` 231 times in a day).
                | "/api/device/conditions"
                | "/api/quit"
                | "/api/service/pause"
                | "/api/service/restart"
                | "/api/lock"
                | "/api/ui-language"
                | "/api/update"
                | "/api/update/settings"
                | "/api/pair/join"
                | "/api/logs/level"
                | "/api/notify/channel"
                | "/api/notify/channel/remove"
                | "/api/notify/test"
                | "/api/notify/telegram/chats"
                | "/api/notify/settings"
        ),
        _ => false,
    }
}

/// Threads answering the routes of [`engine_free`] now, at most this many.
const MAX_FREE: usize = 16;
static FREE: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// A request of an engine-free route goes to a thread of its own; anything
/// else is handed back for the worker.
fn elsewhere_if_engine_free(fixed: &Fixed, request: Request) -> Option<Request> {
    use std::sync::atomic::Ordering;
    let path = request.url().split('?').next().unwrap_or("").to_string();
    if !engine_free(request.method(), &path) {
        return Some(request);
    }
    if FREE.fetch_add(1, Ordering::SeqCst) >= MAX_FREE {
        FREE.fetch_sub(1, Ordering::SeqCst);
        return Some(request);
    }
    let fixed2 = fixed.clone();
    let slot = std::sync::Arc::new(Mutex::new(Some(request)));
    let slot2 = slot.clone();
    let spawned = std::thread::Builder::new()
        .name("http-free".into())
        .spawn(move || {
            struct Done;
            impl Drop for Done {
                fn drop(&mut self) {
                    FREE.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
                }
            }
            let _done = Done;
            let taken = slot2.lock().unwrap_or_else(|e| e.into_inner()).take();
            if let Some(request) = taken {
                handle_logged(&fixed2, request);
            }
        });
    if spawned.is_err() {
        FREE.fetch_sub(1, Ordering::SeqCst);
        log::warn!("cannot start a thread for {path}");
        // The request was not taken: the worker answers it.
        return slot.lock().unwrap_or_else(|e| e.into_inner()).take();
    }
    None
}

/// Reads answered on threads of their own, at most this many at a time.
const MAX_READERS: usize = 32;
static READERS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// A GET of a route that only reads (`readcache::ROUTES`), with the session
/// token: answered on a thread of its own, so that it neither waits behind
/// the changes queued for the worker nor, while a sync holds the state, for
/// the sync (the last answer is sent, marked stale). Anything else is handed
/// back for the worker.
fn read_elsewhere(fixed: &Fixed, request: Request) -> Option<Request> {
    use std::sync::atomic::Ordering;
    let path = request.url().split('?').next().unwrap_or("");
    if *request.method() != Method::Get
        || !crate::readcache::cacheable(path)
        || !header_token_ok(&request, &fixed.token)
    {
        return Some(request);
    }
    if READERS.fetch_add(1, Ordering::SeqCst) >= MAX_READERS {
        READERS.fetch_sub(1, Ordering::SeqCst);
        return Some(request);
    }
    let (state, reads) = (fixed.state.clone(), fixed.reads.clone());
    let spawned = std::thread::Builder::new()
        .name("http-read".into())
        .spawn(move || {
            struct Done;
            impl Drop for Done {
                fn drop(&mut self) {
                    READERS.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
                }
            }
            let _done = Done;
            let url = loggable_url(request.url());
            let t = varsto_core::logging::Timer::start();
            let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                serve_read(&state, &reads, request)
            }));
            match r {
                Ok(Ok(how)) => {
                    let ms = t.ms();
                    if routine_poll("GET", &url, 200, ms) {
                        log::trace!(method = "GET", path = url, answer = how, ms = ms; "api request")
                    } else {
                        log::debug!(method = "GET", path = url, answer = how, ms = ms; "api request")
                    }
                }
                Ok(Err(e)) => log::warn!(method = "GET", path = url, ms = t.ms(); "api request failed: {e:#}"),
                Err(_) => log::error!(method = "GET", path = url; "api read handler panicked"),
            }
        });
    if spawned.is_err() {
        READERS.fetch_sub(1, Ordering::SeqCst);
        log::warn!("cannot start a reader thread");
    }
    None
}

/// Reads answered from the state itself, without the engine: also while a
/// job has the engine out (with the summary from when it started).
fn read_without_engine(path: &str) -> bool {
    matches!(path, "/api/state" | "/api/service" | "/api/update/settings")
}

/// Answer a read: fresh when the state (or for most reads, the engine) is
/// free within `readcache::FRESH_WAIT`, else the last answer of the same
/// address; with no answer kept, "busy" once `readcache::BUSY_WAIT` is up
/// instead of waiting for a sync to finish.
fn serve_read(
    state: &Shared,
    reads: &Mutex<crate::readcache::ReadCache>,
    request: Request,
) -> Result<&'static str> {
    use crate::readcache::{self, Got};
    let url = request.url().to_string();
    let (path, query) = url.split_once('?').unwrap_or((url.as_str(), ""));
    // The address without the token parameters (none are accepted anyway).
    let key = loggable_url(&url);
    // Either the state lock (a read of the state itself) or the engine,
    // taken out of the state so that the lock stays free meanwhile.
    enum Hold<'a> {
        Lock(std::sync::MutexGuard<'a, State>),
        Work(Box<Work<'a>>),
    }
    let take = || {
        if read_without_engine(path) {
            match state.try_lock() {
                Ok(g) => Some(Hold::Lock(g)),
                Err(std::sync::TryLockError::Poisoned(p)) => Some(Hold::Lock(p.into_inner())),
                Err(std::sync::TryLockError::WouldBlock) => None,
            }
        } else {
            try_checkout(state, path).map(|w| Hold::Work(Box::new(w)))
        }
    };
    let mut take = take;
    // With a fallback (the job's folder list, an answer on disk) there is no
    // reason to wait for "busy" ...
    let fallback = path == "/api/folders" || readcache::kept_on_disk(&key);
    let mut got = readcache::take_or_cached(
        &mut take,
        reads,
        &key,
        readcache::FRESH_WAIT,
        if fallback {
            readcache::FRESH_WAIT
        } else {
            readcache::BUSY_WAIT
        },
    );
    // ... but the fallback may not be there (nothing on disk yet, or the job
    // handed the engine back just now): then wait as any read does.
    let mut kept = None;
    if matches!(got, Got::Busy) {
        kept = read_while_busy(state, reads, path, &key);
        if kept.is_none() && fallback {
            got = readcache::take_or_cached(
                &mut take,
                reads,
                &key,
                readcache::FRESH_WAIT,
                readcache::BUSY_WAIT,
            );
            if matches!(got, Got::Busy) {
                kept = read_while_busy(state, reads, path, &key);
            }
        }
    }
    match got {
        Got::Fresh(hold) => {
            let generation = reads.lock().unwrap_or_else(|e| e.into_inner()).generation();
            let stamp = (path == "/api/status")
                .then(|| reads.lock().unwrap_or_else(|e| e.into_inner()).home())
                .flatten()
                .map(|h| readcache::status_stamp(&h));
            let result = match hold {
                Hold::Lock(mut st) => api(&mut st, Method::Get, path, query, &json!({})),
                Hold::Work(mut work) => api(&mut work, Method::Get, path, query, &json!({})),
            };
            match result {
                Ok(v) => {
                    let body = Arc::new(v.to_string());
                    reads.lock().unwrap_or_else(|e| e.into_inner()).store(
                        &key,
                        generation,
                        body.clone(),
                        std::time::Instant::now(),
                    );
                    if let Some(stamp) = stamp {
                        reads.lock().unwrap_or_else(|e| e.into_inner()).status_stamp = stamp;
                    }
                    request.respond(json_text(200, body.as_str()))?;
                }
                Err(e) => {
                    request.respond(json_response(400, &json!({"error": format!("{e:#}")})))?
                }
            }
            Ok("fresh")
        }
        Got::Cached(age, body) => {
            if path == "/api/status" {
                want_newer_status(reads, age);
            }
            request.respond(
                json_text(200, &readcache::mark_stale(&body, age))
                    .with_header(header("X-Varsto-Stale", "1"))
                    .with_header(header("X-Varsto-Age-Ms", &age.as_millis().to_string())),
            )?;
            Ok("cached")
        }
        Got::Busy => {
            // Nothing kept in memory for this address and a job has the
            // engine: the folder list the job started with, or what an
            // earlier run left on disk (stale, as any kept answer).
            if let Some((age, body)) = kept {
                if path == "/api/status" {
                    want_newer_status(reads, age);
                }
                request.respond(
                    json_text(200, &readcache::mark_stale(&body, age))
                        .with_header(header("X-Varsto-Stale", "1"))
                        .with_header(header("X-Varsto-Age-Ms", &age.as_millis().to_string())),
                )?;
                return Ok("cached-disk");
            }
            // Otherwise the page tries again on its next poll instead of hanging.
            let why = busy_with(state).unwrap_or_else(|| "another task".into());
            request.respond(json_response(503, &busy_answer(&why)))?;
            Ok("busy")
        }
    }
}

thread_local! {
    /// Status of the last JSON answer on this thread, for the request log.
    static STATUS: std::cell::Cell<u16> = const { std::cell::Cell::new(0) };
}

/// What the tray and the phone app ask every few seconds for as long as
/// they run.
const POLLED: &[&str] = &["/api/state", "/api/service/busy", "/api/thumbnails/wanted"];

/// A poll that took longer than this is logged like any other request.
const POLL_SLOW_MS: u64 = 250;

/// Whether an answered request is one of the standing polls, answered well
/// and at once. Those go to the log at `trace` only: at `debug` they were a
/// quarter of a desktop's service log and pushed days of sync history out of
/// the kept files. A slow or refused poll is still logged at `debug`.
fn routine_poll(method: &str, url: &str, status: u16, ms: u64) -> bool {
    method == "GET"
        && status == 200
        && ms < POLL_SLOW_MS
        && POLLED.contains(&url.split('?').next().unwrap_or(""))
}

/// A request URL for the log: the path and query without the session token.
fn loggable_url(url: &str) -> String {
    match url.split_once('?') {
        None => url.to_string(),
        Some((path, query)) => {
            let kept: Vec<&str> = query
                .split('&')
                .filter(|kv| {
                    !(kv.starts_with("token=")
                        || kv.starts_with("boot=")
                        || kv.starts_with("ticket="))
                })
                .collect();
            if kept.is_empty() {
                path.to_string()
            } else {
                format!("{path}?{}", kept.join("&"))
            }
        }
    }
}

/// What the dispatching thread needs, copied from the state at start (the
/// address, the token and the device directory never change while the
/// service runs, so checking a request never takes the state lock).
#[derive(Clone)]
struct Fixed {
    bound: String,
    /// The device directory (job files are read without the state).
    home: PathBuf,
    token: String,
    traffic: Arc<varsto_core::p2p::Traffic>,
    state: Shared,
    /// The last answers of the reads (`readcache`), emptied by every change.
    reads: Arc<Mutex<crate::readcache::ReadCache>>,
}

/// Answer a request that needs no state, or hand it back for the worker.
fn handle_unlocked(fixed: &Fixed, request: Request) -> Result<Option<Request>> {
    let port = fixed.bound.rsplit(':').next().unwrap_or("");
    let host_ok = request
        .headers()
        .iter()
        .find(|h| h.field.equiv("Host"))
        .map(|h| h.value.as_str() == fixed.bound || h.value.as_str() == format!("localhost:{port}"))
        .unwrap_or(false);
    if !host_ok {
        request.respond(Response::from_string("bad host").with_status_code(400))?;
        return Ok(None);
    }
    let path = request.url().split('?').next().unwrap_or("").to_string();
    if *request.method() == Method::Post && path == "/api/activity/report" {
        // A command of this device reports the tasks it runs (answered
        // here, without the state: a sync may hold it).
        let mut request = request;
        let token_ok = header_token_ok(&request, &fixed.token);
        let mut body = String::new();
        let read = request
            .as_reader()
            .take(256 * 1024)
            .read_to_string(&mut body);
        #[derive(serde::Deserialize)]
        struct Report {
            pid: u32,
            tasks: Vec<varsto_core::activity::TaskView>,
        }
        let parsed = read
            .ok()
            .and_then(|_| serde_json::from_str::<Report>(&body).ok());
        match (token_ok, parsed) {
            (false, _) => request.respond(json_response(
                401,
                &json!({"error": "missing or wrong token; reopen the start URL"}),
            ))?,
            (true, None) => {
                request.respond(json_response(400, &json!({"error": "bad activity report"})))?
            }
            (true, Some(r)) => {
                varsto_core::activity::merge_external(r.pid, r.tasks);
                request.respond(json_response(200, &json!({"ok": true})))?;
            }
        }
        return Ok(None);
    }
    if *request.method() == Method::Post && path == "/api/session" {
        // The browser trades the one-time code from its start address for
        // the session token, which then lives in sessionStorage only.
        let mut request = request;
        let mut body = String::new();
        let read = request.as_reader().take(4096).read_to_string(&mut body);
        let code = read
            .ok()
            .and_then(|_| serde_json::from_str::<Value>(&body).ok())
            .and_then(|v| v["boot"].as_str().map(str::to_string));
        let ok = code.is_some_and(|c| redeem_boot_code_in(&GRANTS, &c, std::time::Instant::now()));
        if ok {
            request.respond(json_response(200, &json!({"token": fixed.token})))?;
        } else {
            request.respond(json_response(
                401,
                &json!({"error": "the start link was used already or has expired; open Varsto again"}),
            ))?;
        }
        return Ok(None);
    }
    if *request.method() == Method::Post && (path == "/api/session/boot" || path == "/api/ticket") {
        // A client that holds the token asks for a code to open the page
        // with, or for a ticket for a download or viewer link.
        let mut request = request;
        if !header_token_ok(&request, &fixed.token) {
            request.respond(json_response(
                401,
                &json!({"error": "missing or wrong token; reopen the start URL"}),
            ))?;
            return Ok(None);
        }
        if path == "/api/session/boot" {
            request.respond(json_response(200, &json!({"boot": mint_boot_code()})))?;
            return Ok(None);
        }
        let mut body = String::new();
        let _ = request.as_reader().take(65536).read_to_string(&mut body);
        let v: Value = serde_json::from_str(&body).unwrap_or(json!({}));
        let (route, folder, file) = (
            v["route"].as_str().unwrap_or(""),
            v["folder"].as_str().unwrap_or(""),
            v["path"].as_str().unwrap_or(""),
        );
        if !matches!(route, "/api/open" | "/api/view") || folder.is_empty() || file.is_empty() {
            request.respond(json_response(
                400,
                &json!({"error": "route, folder and path required"}),
            ))?;
        } else {
            request.respond(json_response(
                200,
                &json!({"ticket": mint_ticket(route, folder, file)}),
            ))?;
        }
        return Ok(None);
    }
    if path == "/api/import/start"
        || path == "/api/import/jobs"
        || path.starts_with("/api/import/jobs/")
        || path == "/api/gopro/settings"
    {
        // Every import of this device, and starting or changing one: never
        // waits for the state (an import or a sync may hold it for long).
        if !header_token_ok(&request, &fixed.token) {
            request.respond(json_response(
                401,
                &json!({"error": "missing or wrong token; reopen the start URL"}),
            ))?;
        } else {
            crate::import_jobs::serve(&fixed.state, &fixed.home, request)?;
        }
        return Ok(None);
    }
    if *request.method() != Method::Get {
        return Ok(Some(request));
    }
    if path == "/api/events" {
        // A stream of its own thread (`sse`); the token is a header, so the
        // page reads the stream with fetch.
        let query = request
            .url()
            .split_once('?')
            .map_or(String::new(), |(_, q)| q.to_string());
        let token_ok = header_token_ok(&request, &fixed.token);
        if !token_ok {
            request.respond(json_response(
                401,
                &json!({"error": "missing or wrong token; reopen the start URL"}),
            ))?;
            return Ok(None);
        }
        crate::sse::serve(request, &query, fixed.traffic.clone());
        return Ok(None);
    }
    if let Some((bytes, ctype)) = crate::viz::asset(&path) {
        // The visualization's sprites: static, no token.
        request.respond(
            Response::from_data(bytes)
                .with_header(header("Content-Type", ctype))
                .with_header(header("Cache-Control", "private, max-age=300")),
        )?;
        return Ok(None);
    }
    match path.as_str() {
        "/" => request.respond(html(INDEX_HTML))?,
        "/app.js" => request.respond(text(APP_JS, "text/javascript; charset=utf-8"))?,
        "/folders.js" => request.respond(text(FOLDERS_JS, "text/javascript; charset=utf-8"))?,
        "/i18n.js" => request.respond(text(I18N_JS, "text/javascript; charset=utf-8"))?,
        "/i18n/fi.json" => request.respond(text(I18N_FI, "application/json; charset=utf-8"))?,
        "/i18n/sv.json" => request.respond(text(I18N_SV, "application/json; charset=utf-8"))?,
        "/i18n/da.json" => request.respond(text(I18N_DA, "application/json; charset=utf-8"))?,
        "/i18n/de.json" => request.respond(text(I18N_DE, "application/json; charset=utf-8"))?,
        "/i18n/es.json" => request.respond(text(I18N_ES, "application/json; charset=utf-8"))?,
        "/i18n/ru.json" => request.respond(text(I18N_RU, "application/json; charset=utf-8"))?,
        "/app.css" => request.respond(text(APP_CSS, "text/css; charset=utf-8"))?,
        "/viz.js" => request.respond(text(VIZ_JS, "text/javascript; charset=utf-8"))?,
        "/viz.css" => request.respond(text(VIZ_CSS, "text/css; charset=utf-8"))?,
        "/api/viz" => {
            if !header_token_ok(&request, &fixed.token) {
                request.respond(json_response(
                    401,
                    &json!({"error": "missing or wrong token; reopen the start URL"}),
                ))?;
            } else {
                // The ledger passes behind it take a while on a big vault:
                // not on this thread, which answers the page's assets.
                let (state, traffic) = (fixed.state.clone(), fixed.traffic.clone());
                let spawned =
                    std::thread::Builder::new()
                        .name("http-viz".into())
                        .spawn(move || {
                            let v = crate::viz::snapshot(&state, &traffic);
                            if let Err(e) = request.respond(json_response(200, &v)) {
                                log::debug!("viz answer not sent: {e}");
                            }
                        });
                if spawned.is_err() {
                    log::warn!("cannot start the viz thread");
                }
            }
        }
        "/api/alive" => {
            // The liveness probe of the command line and the tray
            // (`service::status`): answered here, never behind the
            // state, so "busy" is not mistaken for "not running".
            if !header_token_ok(&request, &fixed.token) {
                request.respond(json_response(
                    401,
                    &json!({"error": "missing or wrong token; reopen the start URL"}),
                ))?;
            } else {
                request.respond(json_response(
                    200,
                    &json!({
                        "ok": true,
                        "pid": std::process::id(),
                        "version": env!("CARGO_PKG_VERSION"),
                        "busy": busy_with(&fixed.state),
                    }),
                ))?;
            }
        }
        "/api/p2p/traffic" | "/api/progress" | "/api/activity" => {
            let token_ok = header_token_ok(&request, &fixed.token);
            if !token_ok {
                request.respond(json_response(
                    401,
                    &json!({"error": "missing or wrong token; reopen the start URL"}),
                ))?;
            } else if path == "/api/activity"
                && query_param(request.url().split_once('?').map_or("", |(_, q)| q), "mine")
                    .is_some_and(|v| v == "1")
            {
                // This device's tasks only (the progress bar at the top of
                // the interface): the peers are not asked.
                request.respond(json_response(
                    200,
                    &json!({ "me": varsto_core::activity::local_here() }),
                ))?;
            } else if path == "/api/activity" {
                // What this device and the others are doing now. Asking
                // keeps the service asking the peers for the next 15 s.
                let peers = varsto_core::activity::global();
                peers.watch();
                request.respond(json_response(
                    200,
                    &json!({
                        "me": varsto_core::activity::local_here(),
                        "peers": peers.report(),
                    }),
                ))?;
            } else if path == "/api/progress" {
                // The download running now, answered while it holds the engine.
                let p = serde_json::to_value(varsto_core::progress::current())?;
                let all = serde_json::to_value(varsto_core::progress::all())?;
                request.respond(json_response(
                    200,
                    &json!({ "download": p, "transfers": all }),
                ))?;
            } else {
                let report = serde_json::to_value(fixed.traffic.report())?;
                request.respond(json_response(200, &report))?;
            }
        }
        _ => return Ok(Some(request)),
    }
    Ok(None)
}

pub fn open_in_browser(url: &str) {
    #[cfg(target_os = "macos")]
    let cmd = std::process::Command::new("open").arg(url).spawn();
    #[cfg(target_os = "windows")]
    let cmd = std::process::Command::new("cmd")
        .args(["/C", "start", "", url])
        .spawn();
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    let cmd = std::process::Command::new("xdg-open").arg(url).spawn();
    if cmd.is_err() {
        eprintln!("could not open a browser; open the URL by hand");
    }
}

/// A response header. Values are ASCII without control characters;
/// anything else is dropped from the value rather than tripping the
/// worker thread (a header value never carries user data verbatim).
fn header(name: &str, value: &str) -> Header {
    let clean: String = value
        .chars()
        .filter(|c| c.is_ascii() && !c.is_ascii_control())
        .collect();
    Header::from_bytes(name.as_bytes(), clean.as_bytes())
        .unwrap_or_else(|_| Header::from_bytes(name.as_bytes(), b"").expect("empty header"))
}

/// `Content-Disposition` for a download: an ASCII fallback name plus the
/// UTF-8 name percent-encoded (RFC 6266 / RFC 8187), so any file name works.
fn attachment(name: &str) -> String {
    let ascii: String = name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | ' ') {
                c
            } else {
                '_'
            }
        })
        .collect();
    let mut enc = String::new();
    for b in name.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_') {
            enc.push(b as char);
        } else {
            enc.push_str(&format!("%{b:02X}"));
        }
    }
    format!("attachment; filename=\"{ascii}\"; filename*=UTF-8''{enc}")
}

fn html(body: &str) -> Response<std::io::Cursor<Vec<u8>>> {
    Response::from_string(body)
        .with_header(header("Content-Type", "text/html; charset=utf-8"))
        .with_header(header("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data: blob:; media-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"))
        .with_header(header("X-Content-Type-Options", "nosniff"))
        .with_header(header("Referrer-Policy", "no-referrer"))
        .with_header(header("Cache-Control", "no-store"))
}

fn text(body: &str, content_type: &str) -> Response<std::io::Cursor<Vec<u8>>> {
    Response::from_string(body)
        .with_header(header("Content-Type", content_type))
        .with_header(header("Cache-Control", "no-store"))
}

/// A plain-text answer of an API route: never cached.
fn api_plain(status: u16, msg: &str) -> Response<std::io::Cursor<Vec<u8>>> {
    STATUS.with(|s| s.set(status));
    Response::from_string(msg)
        .with_status_code(status)
        .with_header(header("Cache-Control", "no-store"))
}

pub(crate) fn json_response(status: u16, value: &Value) -> Response<std::io::Cursor<Vec<u8>>> {
    json_text(status, &value.to_string())
}

/// A JSON answer already serialized. Always with a Content-Length, never
/// chunked: the command line's client (`service::http_call`) reads the
/// body as it is, and a letter or a list passes tiny_http's 32 KiB
/// threshold for chunking.
fn json_text(status: u16, body: &str) -> Response<std::io::Cursor<Vec<u8>>> {
    STATUS.with(|s| s.set(status));
    Response::from_string(body)
        .with_chunked_threshold(usize::MAX)
        .with_status_code(status)
        .with_header(header("Content-Type", "application/json"))
        .with_header(header("Cache-Control", "no-store"))
}

fn handle(fixed: &Fixed, mut request: Request) -> Result<()> {
    let state = &fixed.state;
    // The address and the token never change: checked without the state
    // lock, so that a route that needs no engine never waits for it.
    let host_ok = {
        let port = fixed.bound.rsplit(':').next().unwrap_or("").to_string();
        request
            .headers()
            .iter()
            .find(|h| h.field.equiv("Host"))
            .map(|h| {
                h.value.as_str() == fixed.bound || h.value.as_str() == format!("localhost:{port}")
            })
            .unwrap_or(false)
    };
    if !host_ok {
        return Ok(request.respond(Response::from_string("bad host").with_status_code(400))?);
    }
    let url = request.url().to_string();
    let (path, query) = url
        .split_once('?')
        .map(|(p, q)| (p.to_string(), q.to_string()))
        .unwrap_or((url.clone(), String::new()));
    match (request.method(), path.as_str()) {
        (Method::Get, "/") => return Ok(request.respond(html(INDEX_HTML))?),
        (Method::Get, "/app.js") => {
            return Ok(request.respond(text(APP_JS, "text/javascript; charset=utf-8"))?)
        }
        (Method::Get, "/folders.js") => {
            return Ok(request.respond(text(FOLDERS_JS, "text/javascript; charset=utf-8"))?)
        }
        (Method::Get, "/app.css") => {
            return Ok(request.respond(text(APP_CSS, "text/css; charset=utf-8"))?)
        }
        _ => {}
    }
    if !path.starts_with("/api/") {
        return Ok(request.respond(Response::from_string("not found").with_status_code(404))?);
    }
    let token_ok = {
        let in_header = header_token_ok(&request, &fixed.token);
        // Downloads and the viewer are plain links (<a>, <video>) that cannot
        // send a header: they carry a ticket for exactly that file, never the
        // session token.
        let in_ticket = (path == "/api/open" || path == "/api/view")
            && match (
                query_param(&query, "ticket"),
                query_param(&query, "folder"),
                query_param(&query, "path"),
            ) {
                (Some(t), Some(f), Some(p)) => ticket_valid(&t, &path, &f, &p),
                _ => false,
            };
        in_header || in_ticket
    };
    if !token_ok {
        return Ok(request.respond(json_response(
            401,
            &json!({"error": "missing or wrong token; reopen the start URL"}),
        ))?);
    }

    if path == "/api/open" {
        // Download a file through the browser; a plain link, so it carries a
        // ticket instead of the token. Counts as an access. The engine is
        // taken out of the state meanwhile (it may fetch from a storage).
        let (folder, file) = (query_param(&query, "folder"), query_param(&query, "path"));
        let result = match checkout_within(state, "download", ENGINE_WAIT) {
            Err(_) => {
                return Ok(request.respond(api_plain(503, "Varsto is busy; try again in a moment"))?)
            }
            Ok(mut work) => match (&mut work.engine, folder, file) {
                (Some(e), Some(f), Some(p)) => Some(e.read_file(&f, &p).map(|b| (b, p))),
                _ => None,
            },
        };
        return match result {
            Some(Ok((bytes, p))) => {
                let name = p.rsplit('/').next().unwrap_or("file");
                request.respond(
                    Response::from_data(bytes)
                        .with_header(header("Content-Type", "application/octet-stream"))
                        .with_header(header("Cache-Control", "no-store"))
                        .with_header(header("Content-Disposition", &attachment(name))),
                )?;
                Ok(())
            }
            Some(Err(e)) => {
                request.respond(api_plain(400, &e.to_string()))?;
                Ok(())
            }
            None => {
                request.respond(api_plain(400, "locked or missing parameters"))?;
                Ok(())
            }
        };
    }
    if path == "/api/view" {
        let (folder, file) = (query_param(&query, "folder"), query_param(&query, "path"));
        return crate::view::respond(state, request, folder, file);
    }
    if path == "/api/thumb" {
        let (folder, file) = (query_param(&query, "folder"), query_param(&query, "path"));
        // A missing thumbnail may be fetched from a storage: off the lock.
        // A page full of pictures does not wait for a sync: "busy" (503, try
        // again in a moment) is not the answer "this file has no thumbnail"
        // (404), or a phone would give up on every picture for good.
        let bytes: std::result::Result<Option<Vec<u8>>, u32> =
            match checkout_within(state, "thumbnail", std::time::Duration::from_secs(2)) {
                Ok(work) => match (&work.engine, folder, file) {
                    (Some(e), Some(f), Some(p)) => match e.thumbnail(&f, &p) {
                        Ok(found) => Ok(found),
                        Err(err) => {
                            log::debug!("thumbnail not available now: {err:#}");
                            Err(5)
                        }
                    },
                    _ => Ok(None),
                },
                Err(_) => Err(2),
            };
        match bytes {
            Ok(Some(b)) => request.respond(
                Response::from_data(b)
                    .with_header(header("Content-Type", "image/jpeg"))
                    // No decrypted thumbnail in any disk cache.
                    .with_header(header("Cache-Control", "no-store")),
            )?,
            Ok(None) => request.respond(api_plain(404, "no thumbnail"))?,
            Err(retry) => {
                let msg = if retry == 2 {
                    "busy"
                } else {
                    "not available now"
                };
                request.respond(
                    api_plain(503, msg).with_header(header("Retry-After", &retry.to_string())),
                )?
            }
        }
        return Ok(());
    }
    if *request.method() == Method::Post && path == "/api/upload" {
        // Raw upload: `POST /api/upload?folder=<name>&path=<relative path>` with the
        // file's bytes as the body (any content type). Writes the file into the
        // folder and pushes it, like /api/write for text. The body is streamed:
        // into a temporary file next to the target, or, in a folder kept
        // encrypted on this device, chunked and encrypted into the block cache
        // without holding the state while it arrives.
        let (folder, file) = (query_param(&query, "folder"), query_param(&query, "path"));
        let result = match (folder, file) {
            (Some(f), Some(p)) => upload(state, &mut request, f, p),
            _ => Err(anyhow!("folder and path query parameters required")),
        };
        if let Some(too_big) = result
            .as_ref()
            .err()
            .and_then(|e| e.chain().find_map(|c| c.downcast_ref::<std::io::Error>()))
            .filter(|io| io.kind() == std::io::ErrorKind::FileTooLarge)
        {
            return Ok(request.respond(json_response(413, &json!({"error": too_big.to_string()})))?);
        }
        if let Some(UploadBusy(why)) = result
            .as_ref()
            .err()
            .and_then(|e| e.downcast_ref::<UploadBusy>())
        {
            // The phone keeps the file and tries again: not an error.
            let answer = json_response(503, &busy_answer(why))
                .with_header(header("Retry-After", &UPLOAD_RETRY_AFTER.to_string()));
            return Ok(request.respond(answer)?);
        }
        return match result {
            Ok(v) => Ok(request.respond(json_response(200, &v))?),
            Err(e) => Ok(request.respond(json_response(400, &json!({"error": format!("{e:#}")})))?),
        };
    }
    if *request.method() == Method::Post && path == "/api/logs/bundle" {
        // `{"save": true}` (the Android shell, which cannot save a download):
        // write the bundle under `home/exports` and answer with its path, for
        // the shell to share. Removed with the other exports at the next start.
        let mut body = String::new();
        let _ = request.as_reader().take(4096).read_to_string(&mut body);
        let save = serde_json::from_str::<Value>(&body)
            .ok()
            .and_then(|v| v.get("save").and_then(Value::as_bool))
            .unwrap_or(false);
        let home = fixed.home.clone();
        // The service's view is a bonus: taken only if the lock is free this
        // instant (a sync or a stuck job may hold it), never waited for. The
        // logs are files and must come out whatever the engine does.
        let state_json = lock_within(state, std::time::Duration::ZERO).and_then(|mut st| {
            api(&mut st, Method::Get, "/api/state", "", &json!({}))
                .ok()
                .map(|v| v.to_string())
        });
        let extras = bundle_extras(&home, state_json);
        let name = format!("varsto-logs-{}.tar.zst", log_stamp());
        if save {
            let dir = home.join(varsto_core::engine::EXPORT_DIR);
            let target = dir.join(&name);
            let written = std::fs::create_dir_all(&dir)
                .and_then(|_| std::fs::File::create(&target))
                .and_then(|f| varsto_core::logging::bundle(&home, &extras, f))
                .and_then(|mut f| std::io::Write::flush(&mut f));
            return match written {
                Ok(()) => {
                    log::info!(path = target.display().to_string(); "log bundle saved for sharing");
                    Ok(request.respond(json_response(
                        200,
                        &json!({"ok": true, "path": target, "note": BUNDLE_REMINDER}),
                    ))?)
                }
                Err(e) => Ok(request.respond(json_response(
                    500,
                    &json!({"error": format!("log bundle: {e:#}")}),
                ))?),
            };
        }
        return match varsto_core::logging::bundle(&home, &extras, Vec::new()) {
            Ok(bytes) => {
                log::info!(bytes = bytes.len(); "log bundle made for the interface");
                STATUS.with(|s| s.set(200));
                Ok(request.respond(
                    Response::from_data(bytes)
                        .with_header(header("Content-Type", "application/zstd"))
                        .with_header(header("Cache-Control", "no-store"))
                        .with_header(header("Content-Disposition", &attachment(&name))),
                )?)
            }
            Err(e) => Ok(request.respond(json_response(
                500,
                &json!({"error": format!("log bundle: {e:#}")}),
            ))?),
        };
    }
    if *request.method() == Method::Post && path == "/api/qr/scan" {
        // A camera frame (`?w=&h=`, one grey byte a pixel) or an image file
        // (`?image=1`: a screenshot) as the raw body; returns the texts of
        // the QR codes in it. Nothing is kept.
        let result = qr_scan(&mut request, &query);
        return match result {
            Ok(v) => Ok(request.respond(json_response(200, &v))?),
            Err(e) => Ok(request.respond(json_response(400, &json!({"error": format!("{e:#}")})))?),
        };
    }
    let mut body = String::new();
    if *request.method() == Method::Post {
        request
            .as_reader()
            .take(1 << 20)
            .read_to_string(&mut body)?;
    }
    let input: Value = if body.trim().is_empty() {
        json!({})
    } else {
        serde_json::from_str(&body).unwrap_or(json!({}))
    };
    let method = request.method().clone();
    if method == Method::Post && path == "/api/pair/join" {
        // Pairing talks to the other device for up to ~25 seconds; do that
        // without holding the state, then join under it.
        let result = pair_join(state, &input);
        set_join_step(json!({"active": false}));
        return match result {
            Ok(v) => Ok(request.respond(json_response(200, &v))?),
            Err(e) => Ok(request.respond(json_response(400, &pair_join_error(&e)))?),
        };
    }
    if method == Method::Get && path == "/api/pair/join-status" {
        let v = JOIN_STEP
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
            .unwrap_or_else(|| json!({"active": false}));
        return Ok(request.respond(json_response(200, &v))?);
    }
    if method == Method::Post && path == "/api/quit" {
        request.respond(json_response(200, &json!({"ok": true})))?;
        service::request_quit(state);
        return Ok(());
    }
    if path == "/api/notify" || path.starts_with("/api/notify/") {
        // Push channels: a file in the device directory, so no engine and
        // no state lock (a test message may take 15 seconds). Works while
        // the vault is locked.
        let result = crate::notify_api::api(&fixed.home, &method, &path, &input);
        return match result {
            Ok(v) => Ok(request.respond(json_response(200, &v))?),
            Err(e) => Ok(request.respond(json_response(400, &json!({"error": format!("{e:#}")})))?),
        };
    }
    if method == Method::Get && path == "/api/service/busy" {
        // The phone app's poll, which also reports the wake-lock time it
        // held since the last one (no request of its own for that).
        wakeups::fired(wakeups::Timer::AppBusyPoll);
        if let Some(ms) = query_param(&query, "wake_lock_ms").and_then(|v| v.parse().ok()) {
            wakeups::wake_lock(ms);
        }
        return Ok(request.respond(json_response(200, &service_busy(fixed)))?);
    }
    if method == Method::Get && path == "/api/replica/local" {
        // This device directory's own replica (F-045): no key, no engine,
        // also while the vault is locked.
        let shown = crate::replica_service::shown(&fixed.home);
        return Ok(request.respond(json_response(200, &serde_json::to_value(shown)?))?);
    }
    if method == Method::Get && path == "/api/service/counters" {
        // Read from atomics: no engine, no state lock, nothing woken.
        return Ok(request.respond(json_response(200, &wakeups::snapshot()))?);
    }
    if path == "/api/device/conditions" {
        // The device's network and battery, posted by the phone app (or
        // read here): no engine and no state lock, so a post during a long
        // sync takes effect at once (the engine reads the same conditions).
        if method == Method::Post {
            wakeups::fired(wakeups::Timer::AppConditions);
        }
        let result = device_conditions(&method, &input);
        return match result {
            Ok(v) => Ok(request.respond(json_response(200, &v))?),
            Err(e) => Ok(request.respond(json_response(400, &json!({"error": format!("{e:#}")})))?),
        };
    }
    let post = method == Method::Post;
    let result = match run_api(fixed, method, &path, &query, &input) {
        Ok(r) => r,
        Err(why) => return Ok(request.respond(json_response(503, &busy_answer(&why)))?),
    };
    // Something was changed through the API: open pages load it again.
    if post && result.is_ok() && path != "/api/sync" {
        varsto_core::events::publish("config.changed", json!({"source": "api", "path": path}));
    }
    match result {
        Ok(v) => Ok(request.respond(json_response(200, &v))?),
        Err(e) => Ok(request.respond(json_response(400, &json!({"error": format!("{e:#}")})))?),
    }
}

/// The routes [`api`] answers itself, with the shared state: they set up or
/// drop the engine, the pairing offer or a link, or need none. Every other
/// route works on the engine (`api_unlocked`) and runs with the engine taken
/// out of the state ([`checkout`]), so the lock stays free meanwhile. Keep
/// this list in step with the arms of `api` before its last one.
const STATE_ROUTES: &[&str] = &[
    "/api/state",
    "/api/reset",
    "/api/service",
    "/api/sync/result",
    "/api/help",
    "/api/logs",
    "/api/logs/level",
    "/api/logs/open",
    "/api/update/check",
    "/api/update/status",
    "/api/update",
    "/api/update/settings",
    "/api/thumbnails/wanted",
    "/api/thumbnail",
    "/api/ui-language",
    "/api/providers",
    "/api/service/restart",
    "/api/service/pause",
    "/api/unlock",
    "/api/lock",
    "/api/pair/start",
    "/api/pair/status",
    "/api/qr",
    "/api/link/parse",
    "/api/link",
    "/api/pair/stop",
    "/api/init",
    "/api/share/request",
    "/api/org/request",
    "/api/org/join",
    "/api/share/accept",
    "/api/join",
];

/// Answer a route of [`api`]: an engine-free one at once, one of
/// [`STATE_ROUTES`] under the lock once no job has the engine out, any other
/// on the engine taken out of the state. `Err` names the job that kept the
/// engine for longer than [`ENGINE_WAIT`] (or the lock for [`FREE_WAIT`]).
fn run_api(
    fixed: &Fixed,
    method: Method,
    path: &str,
    query: &str,
    input: &Value,
) -> std::result::Result<Result<Value>, String> {
    let state = &fixed.state;
    if crate::letters_service::is_route(path) {
        return Ok(crate::letters_service::serve(
            &fixed.home,
            state,
            method.as_str(),
            path,
            query,
            input,
        ));
    }
    if engine_free(&method, path) {
        match (&method, path) {
            (Method::Get, "/api/update/check") if crate::apk_update::enabled() => {
                let mut s = crate::apk_update::status_now(&fixed.home);
                s.busy = apk_busy(state);
                return Ok(Ok(crate::apk_update::check_shaped(&s)));
            }
            (Method::Get, "/api/update/check") => {
                // Its own thread, without the state: offline it takes the
                // connect timeout, and the answer is kept a while.
                return Ok(crate::update::check_cached().and_then(|c| Ok(serde_json::to_value(c)?)));
            }
            (Method::Get, "/api/update/status") if crate::apk_update::enabled() => {
                // The package is prepared, never installed here: the app
                // installs it, and only while no sync has the engine out.
                let mut s = crate::apk_update::status_now(&fixed.home);
                s.busy = apk_busy(state);
                return Ok(Ok(serde_json::to_value(s).unwrap_or(Value::Null)));
            }
            (Method::Post, "/api/update") if crate::apk_update::enabled() => {
                let mode = match input.get("action").and_then(|a| a.as_str()) {
                    Some("check") => crate::apk_update::Mode::Check,
                    Some("resume") => crate::apk_update::Mode::Resume,
                    None | Some("download") => crate::apk_update::Mode::Download,
                    Some(other) => {
                        return Ok(Err(anyhow!(
                            "unknown update action {other:?} (check, download or resume)"
                        )))
                    }
                };
                return Ok(crate::apk_update::start(fixed.home.clone(), mode).map(|s| {
                    json!({
                        "ok": true,
                        "started": true,
                        "message": "looking for an update in the background; the package is only downloaded and verified here, the app installs it",
                        "status": s,
                    })
                }));
            }
            (Method::Get, "/api/update/status") => {
                return Ok(Ok(
                    serde_json::to_value(crate::update::job_status()).unwrap_or(Value::Null)
                ));
            }
            (Method::Post, "/api/update") => {
                let restart_state = state.clone();
                return Ok(crate::update::start_job(fixed.home.clone(), move || {
                    // A job may have the service's state out: the flag is
                    // merged when it hands it back.
                    restart_state
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .service
                        .restart_requested = true;
                })
                .map(|job| {
                    json!({
                        "ok": true,
                        "started": true,
                        "updated": false,
                        "message": "installing the update in the background; Varsto restarts when it is done",
                        "job": job,
                    })
                }));
            }
            _ => {}
        }
        let mut st = lock_within(state, FREE_WAIT).ok_or_else(|| "the service".to_string())?;
        return Ok(api(&mut st, method, path, query, input));
    }
    if STATE_ROUTES.contains(&path) {
        let mut st = lock_idle_within(state, ENGINE_WAIT)?;
        return Ok(api(&mut st, method, path, query, input));
    }
    let why = path.trim_start_matches("/api/");
    let mut work = checkout_within(state, why, ENGINE_WAIT)?;
    Ok(api(&mut work, method, path, query, input))
}

/// Reads at most `left` bytes, then fails: an upload larger than allowed is
/// refused before anything of it is recorded.
struct Capped<R> {
    inner: R,
    left: u64,
    read: u64,
}

impl<R: Read> Read for Capped<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.inner.read(buf)?;
        if n as u64 > self.left {
            return Err(std::io::Error::new(
                std::io::ErrorKind::FileTooLarge,
                format!("file larger than {} MiB", MAX_UPLOAD >> 20),
            ));
        }
        self.left -= n as u64;
        self.read += n as u64;
        Ok(n)
    }
}

/// Where `/api/upload` keeps the body of a file for a plain folder while it
/// arrives (under the device directory; removed once the file is in place).
const UPLOAD_SPOOL: &str = "upload-spool";

/// `/api/upload`: stream the request body into `folder/path` and push.
///
/// The body arrives with neither the state lock nor the engine held (a
/// phone on a slow link takes minutes): into the block cache for a folder
/// kept encrypted here, into a spool file under the device directory for a
/// plain one. Only then is the engine taken, off the state lock, to put the
/// file in place, and a sync is asked for, which carries it to the other
/// devices if the push could not.
fn upload(state: &Shared, request: &mut Request, folder: String, path: String) -> Result<Value> {
    let _running = UploadRunning::begin();
    let busy = |why: String| anyhow::Error::new(UploadBusy(why));
    let (writer, home) = {
        let st = lock_idle_within(state, UPLOAD_WAIT).map_err(busy)?;
        match &st.engine {
            None => bail!("vault is locked"),
            Some(e) => (e.block_writer(&folder)?, st.home.clone()),
        }
    };
    // Known for a file picked in the page or sent by the phone app: the
    // block sizes then follow the file size.
    let length = request.body_length().map(|n| n as u64);
    let mut body = Capped {
        inner: request.as_reader(),
        left: MAX_UPLOAD,
        read: 0,
    };
    let push = match writer {
        Some(w) => {
            let staged = w.write_sized(&mut body, length)?;
            let mut work = checkout_within(state, "upload", UPLOAD_COMMIT_WAIT).map_err(busy)?;
            let st = &mut *work;
            let e = st
                .engine
                .as_mut()
                .ok_or_else(|| anyhow!("vault is locked"))?;
            // Its push may stop early for the sync round or another
            // request (`varsto_core::yielding`); the round does the rest.
            let push = varsto_core::yielding::allowing(|| e.commit_staged(&folder, &path, staged))?;
            st.service.request_sync();
            push
        }
        None => {
            let dir = home.join(UPLOAD_SPOOL);
            std::fs::create_dir_all(&dir).with_context(|| format!("create {}", dir.display()))?;
            let mut spool = tempfile::Builder::new()
                .prefix(".upload-")
                .tempfile_in(&dir)
                .context("create the upload spool file")?;
            std::io::copy(&mut body, spool.as_file_mut())?;
            spool.as_file().sync_all()?;
            let size = body.read;
            let from = std::fs::File::open(spool.path())?;
            let mut work = checkout_within(state, "upload", UPLOAD_COMMIT_WAIT).map_err(busy)?;
            let st = &mut *work;
            let e = st
                .engine
                .as_mut()
                .ok_or_else(|| anyhow!("vault is locked"))?;
            let push = varsto_core::yielding::allowing(|| {
                e.write_from_reader_sized(&folder, &path, from, Some(size))
            })?;
            st.service.request_sync();
            push
        }
    };
    Ok(json!({"ok": true, "folder": folder, "path": path, "bytes": body.read, "push": push}))
}

/// Uploads whose body is arriving or being put in place now
/// (`/api/upload`), counted for [`service_busy`].
static UPLOADS_RUNNING: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// Counts one upload while it lives.
struct UploadRunning;

impl UploadRunning {
    fn begin() -> Self {
        UPLOADS_RUNNING.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        UploadRunning
    }
}

impl Drop for UploadRunning {
    fn drop(&mut self) {
        UPLOADS_RUNNING.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
    }
}

/// `GET /api/service/busy`, for the Android shell (and the heartbeat line):
/// whether a sync, an upload, an import or any other job runs now, so that
/// the shell holds a wake lock only then. No engine and no waiting for the
/// state lock (a state that is held counts as busy).
fn service_busy(fixed: &Fixed) -> Value {
    let job = match fixed.state.try_lock() {
        Ok(st) => st.busy.as_ref().map(|b| b.why.clone()),
        Err(std::sync::TryLockError::Poisoned(p)) => {
            p.into_inner().busy.as_ref().map(|b| b.why.clone())
        }
        Err(std::sync::TryLockError::WouldBlock) => Some("state".to_string()),
    };
    let tasks = varsto_core::activity::running_count();
    let uploads = UPLOADS_RUNNING.load(std::sync::atomic::Ordering::SeqCst);
    let camera = varsto_core::conditions::process().camera_link();
    json!({
        "busy": job.is_some() || tasks > 0 || uploads > 0,
        "job": job,
        "tasks": tasks,
        "uploads": uploads,
        "camera_link": camera,
        "utc": varsto_core::util::now_utc(),
    })
}

/// `GET /api/device/conditions`: what is known of this device's network and
/// battery; `POST`: new conditions from the phone app (`{"clear": true}`
/// forgets them). Answers with the view and, for a post, whether waiting
/// work may go now (a sync round follows by itself).
fn device_conditions(method: &Method, input: &Value) -> Result<Value> {
    let c = varsto_core::conditions::process();
    let mut freed = false;
    if *method == Method::Post {
        if input.get("clear").and_then(|v| v.as_bool()) == Some(true) {
            c.clear();
            netbind_release();
        } else {
            let mut posted: varsto_core::conditions::DeviceConditions =
                serde_json::from_value(input.clone()).context("device conditions")?;
            // The phone pinned the service to the Wi-Fi it reports: bind first, and
            // only a binding that holds lets the conditions say so (none made: the
            // traffic may ride mobile data, which is what they then say).
            if let Some(handle) = posted.net_handle {
                if let Err(e) = varsto_core::netbind::apply(Some(handle)) {
                    log::warn!("could not bind to the network the phone chose: {e}");
                    posted = posted.pin_failed();
                }
            }
            let pinned = posted.net_handle.is_some();
            freed = c.post(posted).freed;
            // Let go after the new conditions are in force, not before.
            if !pinned {
                netbind_release();
            }
        }
    }
    let mut v = serde_json::to_value(c.view())?;
    v["freed"] = json!(freed);
    Ok(v)
}

/// Let go of the network the service is bound to (`netbind`).
fn netbind_release() {
    if let Err(e) = varsto_core::netbind::apply(None) {
        log::warn!("could not let go of the network binding: {e}");
    }
}

/// What `pair_join` is doing now, for `GET /api/pair/join-status`.
static JOIN_STEP: Mutex<Option<Value>> = Mutex::new(None);

fn set_join_step(v: Value) {
    *JOIN_STEP.lock().unwrap_or_else(|e| e.into_inner()) = Some(v);
}

/// Nothing answered: the message plus what the page lists in its language.
#[derive(Debug)]
struct PairJoinFailed {
    message: String,
    tried: Value,
    found: usize,
}

impl std::fmt::Display for PairJoinFailed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for PairJoinFailed {}

/// The JSON body of a failed `/api/pair/join`.
fn pair_join_error(e: &anyhow::Error) -> Value {
    let mut v = json!({"error": format!("{e:#}")});
    if let Some(f) = e.downcast_ref::<PairJoinFailed>() {
        v["tried"] = f.tried.clone();
        v["found"] = json!(f.found);
    }
    v
}

fn pair_join(state: &Shared, input: &Value) -> Result<Value> {
    let (name, passphrase, code) = (
        s(input, "name")?,
        s(input, "passphrase")?,
        s(input, "code")?,
    );
    if passphrase.chars().count() < 8 {
        bail!("the passphrase needs at least 8 characters");
    }
    if state
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .home
        .join("vault.json")
        .exists()
    {
        bail!("this device already holds a vault");
    }
    // The typed address first, then the addresses of the scanned link, then
    // a search of the network; the page polls /api/pair/join-status.
    let offered = str_list(input, "addresses");
    // This device's keys: the other device shows their six words to its
    // person before it lets this one join, and the page shows them here.
    let keys = varsto_core::pair::v3::PairingKeys::generate();
    let words = keys.fingerprint(&name);
    set_join_step(json!({"active": true, "step": "start", "tried": [], "fingerprint": words}));
    let mut tried: Vec<String> = Vec::new();
    // The link's `rv=` token (from a scanned link), and the rendezvous a
    // joining device asks when nothing on this network answers (spec 83.9).
    let token = opt(input, "rv")
        .as_deref()
        .and_then(varsto_core::rendezvous::keys::parse_token);
    let rendezvous = if cfg!(test) {
        None
    } else {
        varsto_core::rendezvous::for_joining(opt(input, "rvu").as_deref())
    };
    let result = varsto_core::pair::receive_with_rendezvous(
        &code,
        &keys.join_keys(&name),
        opt(input, "address").as_deref(),
        &offered,
        rendezvous.as_deref(),
        token.as_ref(),
        &mut |step| match step {
            varsto_core::pair::Step::Rendezvous => {
                set_join_step(
                    json!({"active": true, "step": "rendezvous", "tried": tried, "fingerprint": words}),
                );
            }
            varsto_core::pair::Step::RendezvousRelay => {
                set_join_step(
                    json!({"active": true, "step": "rendezvous-relay", "tried": tried, "fingerprint": words}),
                );
            }
            varsto_core::pair::Step::Trying(a) => {
                tried.push(a.to_string());
                set_join_step(
                    json!({"active": true, "step": "trying", "address": a.to_string(), "tried": tried, "fingerprint": words}),
                );
            }
            varsto_core::pair::Step::Looking => {
                set_join_step(
                    json!({"active": true, "step": "looking", "tried": tried, "fingerprint": words}),
                );
            }
        },
    );
    set_join_step(json!({"active": false}));
    let bundle = match result {
        Ok(b) => b,
        Err(e) => {
            // The page lists what was tried in its own language.
            if let Some(nf) = e.downcast_ref::<varsto_core::pair::NotFound>() {
                return Err(PairJoinFailed {
                    message: e.to_string(),
                    tried: serde_json::to_value(&nf.tried)?,
                    found: nf.found,
                }
                .into());
            }
            return Err(e);
        }
    };
    // With no job holding the engine: a job handing it back would put its
    // own (none) over the new one.
    let mut st = lock_idle_within(state, ENGINE_WAIT)
        .map_err(|_| anyhow!("Varsto is busy; try again in a moment"))?;
    let (e, notes) = Engine::join_paired(&st.home, &name, &passphrase, &bundle, keys)?;
    st.engine = Some(e);
    st.service.request_sync();
    Ok(json!({"ok": true, "from": bundle.from, "storages": notes}))
}

/// The URIs to show for a link: one code, or parts when asked (a camera
/// that cannot read the dense code) or when one code cannot hold it.
fn qr_uris(link: &varsto_core::qr::Link, parts: bool) -> Result<Vec<String>> {
    use varsto_core::qr;
    if !parts {
        let uri = link.to_uri()?;
        if qr::code_for(&uri).is_ok() {
            return Ok(vec![uri]);
        }
    }
    link.to_uris(0, qr::PART_CHARS)
}

/// What the interface shows for a link: its kind, the text form and what
/// both sides compare (the fingerprint of a request code).
fn link_info(link: &varsto_core::qr::Link) -> Result<Value> {
    use varsto_core::qr::Link;
    let mut v = json!({"kind": link.kind(), "text": link.text(), "uri": link.to_uri()?});
    match link {
        Link::ShareRequest(code) => {
            let r = Engine::share_request_info(code)?;
            v["fingerprint"] = json!(r.fingerprint);
            v["name"] = json!(r.name);
        }
        Link::Pair {
            code,
            addresses,
            rendezvous,
            rendezvous_url,
        } => {
            v["code"] = json!(format!("{}-{}-{}", &code[0..3], &code[3..6], &code[6..9]));
            v["addresses"] = json!(addresses);
            v["rv"] = json!(rendezvous.map(hex::encode));
            v["rvu"] = json!(rendezvous_url);
        }
    }
    Ok(v)
}

/// The rendezvous service as the pages and `varsto p2p status` show it:
/// the configured URL (`null` = off), the default, and what the service
/// last saw (state, observed UDP address, relayed peers).
/// Take the peer paths and the rendezvous status from the engine's peer
/// table as they are now. The copies in the service's state are made at
/// the end of its own rounds and carried through a job that has the state
/// out: after a sync run on request they still told the peers it reached
/// over a relay meanwhile "unreachable".
fn refresh_p2p_view(engine: &Engine, service: &mut ServiceState) {
    if let Some(paths) = engine.p2p_paths_now() {
        service.p2p_paths = paths;
    }
    if let Some(rv) = engine.p2p_rendezvous_now() {
        service.p2p_rendezvous = rv;
    }
}

fn rendezvous_json(
    cfg: &varsto_core::vault::P2pConfig,
    st: &varsto_core::p2p::rendezvous::RendezvousStatus,
) -> Value {
    let state = match (&cfg.rendezvous, st.state.as_str()) {
        (None, _) => "off",
        // The service has not started its rendezvous thread (yet).
        (Some(_), "" | "off") => "connecting",
        (Some(_), s) => s,
    };
    json!({
        "url": cfg.rendezvous,
        "default_url": varsto_core::rendezvous::proto::DEFAULT_URL,
        "enabled": cfg.rendezvous.is_some(),
        "state": state,
        "observed": st.observed.map(|a| a.to_string()),
        "last_error": st.last_error,
        "clock_skew": st.clock_skew,
        "relayed_peers": st.relayed_peers,
        "slots_seen": st.slots_seen,
        "relay_sessions": st.relay_sessions,
    })
}

/// `POST /api/p2p` fields `rendezvous_on` (bool) and `rendezvous_url`
/// (text; empty or "default" = the default): the URL is checked before it
/// is saved. Returns whether the setting changed.
fn apply_rendezvous_input(c: &mut varsto_core::vault::P2pConfig, input: &Value) -> Result<bool> {
    let on = input.get("rendezvous_on").and_then(|v| v.as_bool());
    let url = input
        .get("rendezvous_url")
        .and_then(|v| v.as_str())
        .map(str::trim);
    if on.is_none() && url.is_none() {
        return Ok(false);
    }
    let before = c.rendezvous.clone();
    if on == Some(false) {
        c.rendezvous = None;
    } else {
        let default = varsto_core::rendezvous::proto::DEFAULT_URL.to_string();
        let u = match url {
            Some(u) if !u.is_empty() && !u.eq_ignore_ascii_case("default") => {
                u.trim_end_matches('/').to_string()
            }
            Some(_) => default,
            None => c.rendezvous.clone().unwrap_or(default),
        };
        varsto_core::rendezvous::BaseUrl::parse(&u)?;
        c.rendezvous = Some(u);
    }
    Ok(c.rendezvous != before)
}

/// A pairing offer's status with its `varsto://pair` link.
fn pair_status(st: varsto_core::pair::OfferStatus) -> Result<Value> {
    let mut v = serde_json::to_value(&st)?;
    if st.open {
        v["uri"] = json!(st.link().to_uri()?);
    }
    Ok(v)
}

fn qr_scan(request: &mut Request, query: &str) -> Result<Value> {
    use varsto_core::qr;
    let texts = if query_param(query, "image").is_some() {
        let mut b = Vec::new();
        request.as_reader().take(32 << 20).read_to_end(&mut b)?;
        qr::decode_image(&b)?
    } else {
        let dim = |k: &str| -> Result<usize> {
            query_param(query, k)
                .and_then(|x| x.parse().ok())
                .filter(|&x: &usize| x > 0 && x <= qr::MAX_IMAGE_SIDE as usize)
                .ok_or_else(|| anyhow!("{k} must be 1 to {}", qr::MAX_IMAGE_SIDE))
        };
        let (w, h) = (dim("w")?, dim("h")?);
        let mut b = Vec::with_capacity(w * h);
        request
            .as_reader()
            .take((w * h) as u64)
            .read_to_end(&mut b)?;
        qr::decode_luma(w, h, &b)?
    };
    Ok(json!({"texts": texts}))
}

fn s(v: &Value, key: &str) -> Result<String> {
    v.get(key)
        .and_then(|x| x.as_str())
        .map(|x| x.trim().to_string())
        .filter(|x| !x.is_empty())
        .ok_or_else(|| anyhow!("missing field {key}"))
}

/// A list of strings (absent: empty).
/// `min_free`: "5%", "10GB", or empty / "default" for the default.
fn min_free_input(v: &Value) -> Result<Option<varsto_core::freespace::MinFree>> {
    let t = v
        .get("min_free")
        .and_then(|x| x.as_str())
        .unwrap_or("")
        .trim();
    if t.is_empty() || t.eq_ignore_ascii_case("default") {
        return Ok(None);
    }
    Ok(Some(varsto_core::freespace::MinFree::parse(t)?))
}

fn str_list(v: &Value, key: &str) -> Vec<String> {
    v.get(key)
        .and_then(|x| x.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|x| x.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default()
}

/// Folder safety (`varsto_core::engine::folder_safety`): the folder marker,
/// held deletions and the send-only / receive-only modes. `input` names the
/// folder and the action; the command line calls this directly when no
/// service runs.
pub(crate) fn folder_safety_action(engine: &mut Engine, input: &Value) -> Result<Value> {
    let folder = s(input, "folder")?;
    let action = s(input, "action")?;
    Ok(match action.as_str() {
        "pending" => serde_json::to_value(engine.folder_changes(&folder)?)?,
        "repair-marker" => {
            let path = engine.repair_marker(&folder)?;
            json!({"ok": true, "path": path})
        }
        "confirm-deletions" => {
            json!({"ok": true, "deleted": engine.confirm_deletions(&folder)?})
        }
        "discard-deletions" => serde_json::to_value(engine.discard_deletions(&folder)?)?,
        "mode" => {
            let mode: varsto_core::vault::FolderMode = s(input, "mode")?.parse()?;
            engine.set_folder_mode(&folder, mode)?;
            json!({"ok": true, "mode": mode})
        }
        "override" => json!({"ok": true, "files": engine.override_remote(&folder)?}),
        "revert" => serde_json::to_value(engine.revert_local(&folder)?)?,
        "deletion-guard" => {
            let guard = match input.get("guard") {
                None | Some(Value::Null) => None,
                Some(g) => Some(serde_json::from_value::<varsto_core::vault::DeletionGuard>(
                    g.clone(),
                )?),
            };
            engine.set_deletion_guard(&folder, guard)?;
            let now = engine.folder_changes(&folder)?.deletion_guard;
            json!({"ok": true, "deletion_guard": now, "text": now.describe()})
        }
        other => bail!("unknown folder action {other}"),
    })
}

fn opt(v: &Value, key: &str) -> Option<String> {
    v.get(key)
        .and_then(|x| x.as_str())
        .map(|x| x.trim().to_string())
        .filter(|x| !x.is_empty())
}

/// A boolean field: `true`, or the strings "true", "1", "on" (a form).
fn flag(v: &Value, key: &str) -> bool {
    match v.get(key) {
        Some(Value::Bool(b)) => *b,
        Some(Value::String(s)) => matches!(s.trim(), "true" | "1" | "on"),
        _ => false,
    }
}

/// A backup schedule field: "daily", "weekly", "manual", or the form the
/// command line sends (`{"every_hours": N}`). Absent: none given.
fn backup_schedule(v: &Value) -> Result<Option<varsto_core::vault::BackupSchedule>> {
    use varsto_core::vault::BackupSchedule;
    Ok(match v.get("schedule") {
        None | Some(Value::Null) => None,
        Some(Value::String(t)) => Some(match t.as_str() {
            "daily" => BackupSchedule::EveryHours(24),
            "weekly" => BackupSchedule::EveryHours(168),
            "manual" => BackupSchedule::Manual,
            other => return Err(anyhow!("unknown schedule {other}")),
        }),
        Some(other) => Some(serde_json::from_value(other.clone())?),
    })
}

/// A list field: a JSON array of strings, or one comma-separated string.
fn string_list(v: &Value, key: &str) -> Vec<String> {
    match v.get(key) {
        Some(Value::Array(a)) => a
            .iter()
            .filter_map(|x| x.as_str().map(str::to_string))
            .collect(),
        Some(Value::String(t)) => t
            .split(',')
            .map(|x| x.trim().to_string())
            .filter(|x| !x.is_empty())
            .collect(),
        _ => Vec::new(),
    }
}

/// Whether a token a request carries is the session token, compared in
/// constant time so that the comparison's duration tells nothing about how
/// many leading bytes were right.
fn token_matches(given: &str, expected: &str) -> bool {
    varsto_core::crypto::ct_eq(given.as_bytes(), expected.as_bytes())
}

fn query_param(query: &str, key: &str) -> Option<String> {
    query.split('&').find_map(|kv| {
        kv.split_once('=')
            .filter(|(k, _)| *k == key)
            .map(|(_, v)| percent_decode(v))
    })
}

/// Where folders go when the interface does not ask for a path (phones, and
/// a sensible default on desktops): `VARSTO_FOLDER_ROOT`, else `<home>/../Varsto Folders`.
pub fn folder_root(home: &std::path::Path) -> PathBuf {
    if let Some(r) = std::env::var_os("VARSTO_FOLDER_ROOT") {
        return PathBuf::from(r);
    }
    if let Some(h) = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE")) {
        return PathBuf::from(h).join("Varsto");
    }
    home.join("folders")
}

/// Where "plain files on this device" folders go on a phone (`VARSTO_PLAIN_ROOT`,
/// set by the Android shell to the shared storage); elsewhere the folder root.
pub fn plain_root(home: &std::path::Path) -> PathBuf {
    match std::env::var_os("VARSTO_PLAIN_ROOT") {
        Some(r) => PathBuf::from(r),
        None => folder_root(home),
    }
}

/// Whether the plain root can be written now (on Android only after "all files
/// access" was granted): the directory is created and a probe file written.
fn plain_root_writable(root: &std::path::Path) -> bool {
    if std::fs::create_dir_all(root).is_err() {
        return false;
    }
    let probe = root.join(".varsto-probe");
    let ok = std::fs::write(&probe, b"").is_ok();
    let _ = std::fs::remove_file(&probe);
    ok
}

/// The storage a joining device reaches the vault through, from a setup
/// form: a directory (`storage_path`), or an S3-compatible bucket when
/// `kind` is "s3" or a bucket is given. Returns the spec and the S3 secret.
fn storage_from_input(
    input: &Value,
    storage_name: &str,
    default_place: &str,
) -> Result<(StorageSpec, Option<String>)> {
    let kind = opt(input, "kind").unwrap_or_default();
    if kind == "s3" || (kind.is_empty() && opt(input, "bucket").is_some_and(|b| !b.is_empty())) {
        let secret = s(input, "secret_access_key")?;
        return Ok((
            StorageSpec::S3 {
                name: storage_name.to_string(),
                endpoint: s(input, "endpoint")?.trim_end_matches('/').to_string(),
                region: opt(input, "region")
                    .filter(|r| !r.trim().is_empty())
                    .unwrap_or_else(|| "auto".into()),
                bucket: s(input, "bucket")?,
                prefix: opt(input, "prefix")
                    .unwrap_or_default()
                    .trim_matches('/')
                    .to_string(),
                access_key_id: s(input, "access_key_id")?,
                secret_ref: String::new(),
                path_style: true,
                storage_class: None,
                cold: false,
                place: opt(input, "place").unwrap_or_else(|| default_place.into()),
                allow_insecure_http: flag(input, "insecure_http"),
            },
            Some(secret),
        ));
    }
    Ok((
        StorageSpec::LocalDir {
            name: storage_name.to_string(),
            path: PathBuf::from(s(input, "storage_path")?),
            cold: false,
            carrier: false,
            place: String::new(),
            min_free: None,
        },
        None,
    ))
}

/// Phones keep their vault in cloud storage only: a local directory, a
/// disk pool or a transferrer (a removable disk) makes no sense on a phone.
fn storage_kind_allowed(kind: &str, on_phone: bool) -> Result<()> {
    if on_phone && !matches!(kind, "s3" | "rclone") {
        bail!("this device can only add S3-compatible buckets and rclone remotes as storages");
    }
    Ok(())
}

pub(crate) fn mobile() -> bool {
    std::env::var_os("VARSTO_MOBILE").is_some()
}

/// `POST /api/folder/attach`: attach a folder of the vault here, kept in
/// full or selective (`selective`), plain or encrypted on a phone (`plain`),
/// both ways, send-only or receive-only (`mode`; section 70). The mode is
/// checked before anything is attached, so a refused one leaves nothing.
fn attach_request(engine: &mut Engine, input: &Value) -> Result<varsto_core::ids::FolderId> {
    let selective = input
        .get("selective")
        .and_then(|c| c.as_bool())
        .unwrap_or(false);
    let name_or_id = s(input, "name_or_id")?;
    let plain = wants_plain(input);
    let mode: Option<varsto_core::vault::FolderMode> = opt(input, "mode")
        .filter(|m| !m.trim().is_empty())
        .map(|m| m.parse())
        .transpose()?;
    if mode == Some(varsto_core::vault::FolderMode::ReceiveOnly) && !plain {
        bail!("receive-only is for folders with plain files; this folder would be kept encrypted on this device");
    }
    let path = match opt(input, "path").filter(|p| !p.trim().is_empty()) {
        Some(p) => PathBuf::from(p),
        None => {
            let name = engine
                .folders()
                .into_iter()
                .find(|(r, _)| {
                    r.name == name_or_id || r.folder_id.as_str().starts_with(&name_or_id)
                })
                .map(|(r, _)| r.name.clone())
                .unwrap_or_else(|| name_or_id.clone());
            default_folder_path(engine.home(), &name, plain)?
        }
    };
    let id = engine.attach_folder(&name_or_id, &path, selective)?;
    if !plain {
        engine.set_encrypted_here(&name_or_id, true)?;
    }
    if let Some(mode) = mode.filter(|m| !m.is_normal()) {
        engine.set_folder_mode(&name_or_id, mode)?;
    }
    Ok(id)
}

/// The `plain` flag of a folder request: plain files unless the request says
/// otherwise; phones default to "encrypted on this device".
fn wants_plain(input: &Value) -> bool {
    input
        .get("plain")
        .and_then(|b| b.as_bool())
        .unwrap_or(!mobile())
}

/// Directory for a folder the interface did not name a path for.
fn default_folder_path(home: &std::path::Path, name: &str, plain: bool) -> Result<PathBuf> {
    if plain && mobile() {
        let root = plain_root(home);
        if !plain_root_writable(&root) {
            return Err(anyhow!(
                "cannot write to {}; allow all files access first",
                root.display()
            ));
        }
        return Ok(root.join(name));
    }
    Ok(folder_root(home).join(name))
}

/// Decode `%XX` escapes and `+` in a query value. Works on bytes so that a
/// multi-byte character after a `%` cannot split a character boundary.
pub(crate) fn percent_decode(v: &str) -> String {
    let bytes = v.as_bytes();
    let hex = |b: u8| (b as char).to_digit(16).map(|d| d as u8);
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(h), Some(l)) = (hex(bytes[i + 1]), hex(bytes[i + 2])) {
                out.push(h << 4 | l);
                i += 3;
                continue;
            }
        }
        out.push(if bytes[i] == b'+' { b' ' } else { bytes[i] });
        i += 1;
    }
    String::from_utf8_lossy(&out).to_string()
}

/// The S3-compatible providers in the built-in price data, for the Add
/// storage form: endpoints per region and headline prices with their sources.
fn providers_json(now: i64) -> Value {
    json!({
        "providers": varsto_core::providers::s3_providers(now),
        "stale_after_days": varsto_core::providers::STALE_AFTER_DAYS,
    })
}

fn api(st: &mut State, method: Method, path: &str, query: &str, input: &Value) -> Result<Value> {
    let has_vault = st.home.join("vault.json").exists();
    let method2 = method.clone();
    match (method, path) {
        (Method::Get, "/api/state") => Ok(json!({
            "home": st.home.display().to_string(),
            "has_vault": has_vault,
            // Prefills the setup forms (not on phones, whose name is "localhost").
            "device_name_default": (!has_vault && !mobile())
                .then(crate::device_name::default_device_name)
                .filter(|n| n != "this-device" && n != "localhost"),
            // A job (a sync) may have the engine out of the state meanwhile.
            "unlocked": unlocked_now(st),
            "busy": busy_now(st),
            "version": env!("CARGO_PKG_VERSION"),
            "platform": std::env::consts::OS,
            // Mobile shells set these so the interface can pick folder locations itself.
            "mobile": mobile(),
            "folder_root": folder_root(&st.home).display().to_string(),
            // Phones: where "plain files on this phone" folders go, and whether that is possible now.
            "plain_root": plain_root(&st.home).display().to_string(),
            "plain_root_writable": !mobile() || plain_root_writable(&plain_root(&st.home)),
            "service": service_summary(st),
            // Set when another device removed (and maybe wiped) this one.
            "removal": varsto_core::engine::removal_notice(&st.home),
            // Set when the vault here has records of an older format
            // (0.0.1-alpha.16 and .17): this version cannot open it.
            "old_format": varsto_core::old_records::home_records_format(&st.home)
                .map(varsto_core::old_records::old_records_message),
        })),
        (Method::Post, "/api/reset") => {
            if opt(input, "confirm").as_deref() != Some("reset") {
                return Err(anyhow!(
                    "send {{\"confirm\": \"reset\"}} to wipe this device's vault configuration"
                ));
            }
            crate::service::keep_locked();
            st.engine = None;
            let removed = varsto_core::engine::reset_device(&st.home)?;
            st.service.policies.clear();
            st.service.policy_worst = None;
            Ok(json!({"ok": true, "removed": removed}))
        }
        (Method::Get, "/api/service") => Ok(service_summary(st)),
        // The last whole round, once a waiting command sees it has ended.
        (Method::Get, "/api/sync/result") => {
            let unlocked = unlocked_now(st);
            Ok(match &st.service.last_round {
                Some(r) => json!({
                    "round": r.round,
                    "error": r.error,
                    // Reports name files: not while the vault is locked.
                    "reports": r.reports.iter().filter(|_| unlocked).collect::<Vec<_>>(),
                }),
                None => json!({"round": 0, "error": null, "reports": []}),
            })
        }
        // The Help page: where this device stands, where the data is and what
        // to do next. Works without a vault and while it is locked too.
        // Sentences come as {t, p} like the recovery guide's; `?format=text`
        // gives the English text of `varsto help-now`.
        (Method::Get, "/api/help") => {
            let observed = help_observed(&st.service);
            let h = match st.engine.as_mut() {
                Some(e) => e.help_state(observed)?,
                None => varsto_core::engine::help_without_vault(&st.home),
            };
            Ok(match query_param(query, "format").as_deref() {
                Some("text") => json!({ "text": varsto_core::help::render_text(&h) }),
                _ => serde_json::to_value(h)?,
            })
        }
        (Method::Get, "/api/logs") => Ok(logs_info(&st.home)),
        (Method::Post, "/api/logs/level") => {
            let level = s(input, "level")?;
            varsto_core::logging::Filter::parse(&level).map_err(|e| anyhow!(e))?;
            let mut cfg = varsto_core::vault::Config::load(&st.home)?;
            cfg.log_level = Some(level.clone());
            cfg.save(&st.home)?;
            // VARSTO_LOG and --log-level still win in this process.
            if !matches!(
                varsto_core::logging::level().map(|l| l.1),
                Some(varsto_core::logging::Source::Env | varsto_core::logging::Source::Flag)
            ) {
                varsto_core::logging::set_level(&level, varsto_core::logging::Source::Config)
                    .map_err(|e| anyhow!(e))?;
            }
            log::info!(level = level; "log level set in the interface");
            let mut v = logs_info(&st.home);
            v["ok"] = json!(true);
            Ok(v)
        }
        (Method::Post, "/api/logs/open") => {
            if mobile() {
                bail!("the log folder cannot be opened on a phone; save a log bundle instead");
            }
            let dir = varsto_core::logging::dir(&st.home);
            varsto_core::logging::files::ensure_dir(&dir)?;
            crate::filemanager::open_with_desktop(&dir)?;
            Ok(json!({"ok": true}))
        }
        // Answered by `run_api` without the state; here for the callers of
        // `api` itself (kept answer, never a new download under the lock).
        (Method::Get, "/api/update/check") => {
            Ok(serde_json::to_value(crate::update::check_cached()?)?)
        }
        (Method::Get, "/api/update/status") => {
            Ok(serde_json::to_value(crate::update::job_status())?)
        }
        (Method::Post, "/api/update") => {
            bail!("an update is installed in the background: POST /api/update to the service")
        }
        (Method::Get, "/api/update/settings") => Ok(json!({
            "auto": crate::update::auto_update_enabled(&st.home),
            "installs": crate::update::can_install_by_itself(),
            // Android: the user's channel, release or daily; the app installs.
            "android": crate::apk_update::enabled(),
            "channel": crate::apk_update::channel(&st.home).as_str(),
        })),
        (Method::Post, "/api/update/settings") => {
            let mut out = json!({"ok": true});
            if let Some(c) = input.get("channel").and_then(|c| c.as_str()) {
                if !crate::apk_update::enabled() {
                    bail!("the update channel is chosen on Android only");
                }
                let ch = crate::apk_update::Channel::parse(c)
                    .ok_or_else(|| anyhow!("the update channel is release or daily"))?;
                crate::apk_update::set_channel(&st.home, ch)?;
                out["channel"] = json!(ch.as_str());
                // The new channel is looked at now (a failure is shown in the status).
                let _ = crate::apk_update::start(st.home.clone(), crate::apk_update::Mode::Check);
            }
            if let Some(on) = input.get("auto").and_then(|b| b.as_bool()) {
                crate::update::set_auto_update(&st.home, on)?;
                out["auto"] = json!(on);
            } else if input.get("channel").is_none() {
                crate::update::set_auto_update(&st.home, true)?;
                out["auto"] = json!(true);
            }
            Ok(out)
        }
        // Phones make video frames with their own media framework.
        (Method::Get, "/api/thumbnails/wanted") => {
            let e = st
                .engine
                .as_ref()
                .ok_or_else(|| anyhow!("vault is locked"))?;
            let list: Vec<Value> = e
                .videos_without_thumbnails(20)?
                .into_iter()
                .map(|(folder, path, disk)| json!({"folder": folder, "path": path, "file": disk}))
                .collect();
            Ok(json!({ "videos": list }))
        }
        (Method::Post, "/api/thumbnail") => {
            use base64::Engine as _;
            let picture = base64::engine::general_purpose::STANDARD
                .decode(s(input, "jpeg")?)
                .map_err(|_| anyhow!("jpeg is not base64"))?;
            let folder = s(input, "folder")?;
            let path = s(input, "path")?;
            st.engine
                .as_mut()
                .ok_or_else(|| anyhow!("vault is locked"))?
                .store_thumbnail(&folder, &path, &picture)?;
            Ok(json!({"ok": true}))
        }
        (Method::Get, "/api/ui-language") => Ok(json!({"language": ui_language(&st.home)})),
        (Method::Get, "/api/providers") => Ok(providers_json(varsto_core::util::now_utc())),
        (Method::Post, "/api/ui-language") => {
            let l = s(input, "language")?;
            if !matches!(l.as_str(), "en" | "fi" | "sv" | "da" | "de" | "es" | "ru") {
                bail!("unknown language {l}");
            }
            std::fs::create_dir_all(&st.home)?;
            std::fs::write(st.home.join("ui-language"), &l)?;
            Ok(json!({"ok": true, "language": l}))
        }
        (Method::Post, "/api/service/restart") => {
            st.service.restart_requested = true;
            Ok(json!({"ok": true}))
        }
        (Method::Post, "/api/service/pause") => {
            let paused = input
                .get("paused")
                .and_then(|b| b.as_bool())
                .unwrap_or(true);
            // The user's pause is kept over a restart; a command's own
            // pause for its duration (`temporary`, `drives::ServicePause`)
            // is not.
            let temporary = input
                .get("temporary")
                .and_then(|b| b.as_bool())
                .unwrap_or(false);
            if !temporary {
                if let Err(e) = service::save_paused(&st.home, paused) {
                    log::warn!("could not save the pause of the service: {e}");
                }
            }
            // A job (a sync) has the service's state out: applied when it
            // hands it back; the summary says so at once.
            if let Some(b) = st.busy.as_mut() {
                b.paused = Some(paused);
            } else {
                st.service.paused = paused;
            }
            Ok(service_summary(st))
        }
        (Method::Post, "/api/unlock") => {
            let mut e = Engine::open(&st.home, &s(input, "passphrase")?)?;
            // `varsto unlock --with-recovery-key`: the recovery words stay
            // in this process's memory until it stops or is locked.
            if let Some(words) = opt(input, "recovery_words").filter(|w| !w.trim().is_empty()) {
                varsto_core::logging::register_secret(words.trim());
                e.set_recovery_key(Some(varsto_core::membership3::RecoveryKey::from_words(
                    words.trim(),
                )?));
            }
            st.engine = Some(e);
            st.service.request_sync();
            Ok(json!({"ok": true}))
        }
        (Method::Post, "/api/lock") => {
            crate::service::keep_locked();
            // The keys go. Folders kept "encrypted on this device" hold only
            // encrypted blocks; the decrypted copies handed to other apps go.
            // While a job (a sync) has the engine out, the keys go the
            // moment it hands it back; the answer does not wait for that.
            let pending = match st.busy.as_mut() {
                Some(b) => {
                    b.lock = true;
                    b.unlocked = false;
                    true
                }
                None => false,
            };
            st.engine = None;
            st.pair = None;
            let exports = Engine::clear_exports(&st.home);
            Ok(json!({"ok": true, "exports_removed": exports, "pending": pending}))
        }
        (Method::Post, "/api/pair/start") => {
            let e = st
                .engine
                .as_ref()
                .ok_or_else(|| anyhow!("unlock the vault first"))?;
            if let Some(old) = st.pair.take() {
                old.stop();
            }
            // The joining device's name and six words wait for the person
            // here (`ask` in the status) before anything is sent.
            let offer = f3_api::start_offer(e)?;
            let status = offer.status();
            st.pair = Some(offer);
            pair_status(status)
        }
        (Method::Get, "/api/pair/status") => {
            let mut v = match &st.pair {
                Some(o) => pair_status(o.status())?,
                None => json!({"open": false}),
            };
            f3_api::add_pair_ask(&mut v, st.engine.as_mut());
            Ok(v)
        }
        // QR invitations (section 51): the QR codes of a request code, a
        // sealed token or a pairing link, and what a scanned text is.
        (Method::Post, "/api/qr") => {
            let link = varsto_core::qr::Link::from_text(&s(input, "text")?)?;
            let parts = input["parts"].as_bool().unwrap_or(false);
            let uris = qr_uris(&link, parts)?;
            let codes = uris
                .iter()
                .map(|u| varsto_core::qr::to_svg(u))
                .collect::<Result<Vec<_>>>()?;
            let mut v = link_info(&link)?;
            v["codes"] = serde_json::to_value(&codes)?;
            Ok(v)
        }
        (Method::Post, "/api/link/parse") => {
            // One text, or every part of a split link scanned so far.
            let texts: Vec<String> = match input["texts"].as_array() {
                Some(a) => a
                    .iter()
                    .filter_map(|t| t.as_str().map(String::from))
                    .collect(),
                None => vec![s(input, "text")?],
            };
            let mut asm = varsto_core::qr::Assembler::new();
            let mut last = None;
            for t in &texts {
                let t = t.trim();
                let scanned = if varsto_core::qr::is_link(t) {
                    varsto_core::qr::parse(t)?
                } else {
                    varsto_core::qr::Scanned::Link(varsto_core::qr::Link::from_text(t)?)
                };
                match scanned {
                    varsto_core::qr::Scanned::Link(l) => return link_info(&l),
                    varsto_core::qr::Scanned::Part(p) => {
                        last = Some(p.clone());
                        if let Some(l) = asm.add(p)? {
                            return link_info(&l);
                        }
                    }
                }
            }
            let p = last.ok_or_else(|| anyhow!("nothing scanned"))?;
            let (have, count) = asm.progress();
            Ok(json!({"part": p, "have": have, "count": count}))
        }
        // A link the system opened Varsto with: kept until the interface takes it.
        (Method::Post, "/api/link") => {
            let uri = s(input, "uri")?;
            match varsto_core::qr::parse(&uri)? {
                varsto_core::qr::Scanned::Link(_) => {}
                varsto_core::qr::Scanned::Part(p) => bail!(
                    "this is part {} of {} of a split code: scan it in Varsto (Scan QR code)",
                    p.index,
                    p.count
                ),
            }
            st.link = Some(uri.trim().to_string());
            Ok(json!({"ok": true}))
        }
        (Method::Get, "/api/link") => Ok(match st.link.take() {
            Some(uri) => json!({"uri": uri}),
            None => json!({}),
        }),
        (Method::Post, "/api/pair/stop") => {
            if let Some(o) = st.pair.take() {
                o.stop();
            }
            Ok(json!({"ok": true}))
        }
        (Method::Post, "/api/init") => {
            let (e, key) = Engine::init(&st.home, &s(input, "name")?, &s(input, "passphrase")?)?;
            // The kit with the vault words and the recovery words, shown once:
            // a folder's recovery copy (`recovery_words` of /api/folder) needs them.
            let kit = e.recovery_kit_text()?;
            st.engine = Some(e);
            Ok(json!({"ok": true, "vault_key": key, "kit": kit}))
        }
        (Method::Post, "/api/share/request") => {
            let name = opt(input, "name").filter(|n| !n.trim().is_empty());
            // The passphrase of the accept form: the request's keys wait
            // sealed under it, and /api/share/accept opens them with it.
            let pass = s(input, "passphrase")?;
            let code =
                varsto_core::vault::ShareRequest::code_for_named(&st.home, name.as_deref(), &pass)?;
            Ok(json!({
                "request_code": code,
                "fingerprint": varsto_core::vault::ShareRequest::fingerprint_for(&st.home, &pass)?,
            }))
        }
        // Organization: a request code for this device, and joining with an approval token.
        (Method::Post, "/api/org/request") => {
            let name = s(input, "name")?;
            // The passphrase of the join form: the request's keys wait sealed
            // under it, and /api/org/join opens them with it.
            let pass = s(input, "passphrase")?;
            let code = varsto_core::org::OrgRequest::code_for(&st.home, Some(&name), &pass)?;
            Ok(json!({
                "request_code": code,
                "fingerprint": varsto_core::org::OrgRequest::fingerprint_for(&st.home, &pass)?,
            }))
        }
        (Method::Post, "/api/org/join") => {
            let (e, notes, approval) = Engine::org_join(
                &st.home,
                &s(input, "name")?,
                &s(input, "passphrase")?,
                &s(input, "token")?,
            )?;
            st.engine = Some(e);
            st.service.request_sync();
            Ok(
                json!({"ok": true, "organization": approval.org_name, "user": approval.user, "notes": notes}),
            )
        }
        (Method::Post, "/api/share/accept") => {
            // The owner device's six words, as the person typed them (none:
            // the only folder shared with this request is taken).
            let words = opt(input, "owner_words").filter(|w| !w.trim().is_empty());
            let storage_name = opt(input, "storage_name")
                .filter(|n| !n.trim().is_empty())
                .unwrap_or_else(|| "shared".into());
            let (spec, secret) = storage_from_input(input, &storage_name, "")?;
            let e = Engine::accept_share_with_secret(
                &st.home,
                &s(input, "name")?,
                &s(input, "passphrase")?,
                words.as_deref(),
                spec,
                secret,
            )?;
            let folder = e
                .folders()
                .into_iter()
                .next()
                .map(|(r, _)| r.name.clone())
                .unwrap_or_default();
            st.engine = Some(e);
            Ok(json!({"ok": true, "folder": folder}))
        }
        (Method::Post, "/api/join") => {
            // The storage that holds the vault: a directory, or an S3-compatible
            // bucket (the only choice on a phone). The S3 secret travels through the
            // environment for this process because the storage is opened before
            // the vault exists, then goes into the encrypted secret store.
            let storage_name = opt(input, "storage_name")
                .filter(|n| !n.trim().is_empty())
                .unwrap_or_else(|| "primary".into());
            let kind = opt(input, "kind").unwrap_or_default();
            let mut s3_secret: Option<String> = None;
            let spec = if kind == "s3" || (kind.is_empty() && opt(input, "bucket").is_some()) {
                let secret = s(input, "secret_access_key")?;
                let env_name = format!(
                    "VARSTO_S3_SECRET_{}",
                    storage_name
                        .to_uppercase()
                        .replace(|c: char| !c.is_ascii_alphanumeric(), "_")
                );
                std::env::set_var(env_name, &secret);
                s3_secret = Some(secret);
                StorageSpec::S3 {
                    name: storage_name.clone(),
                    endpoint: s(input, "endpoint")?.trim_end_matches('/').to_string(),
                    region: opt(input, "region")
                        .filter(|r| !r.trim().is_empty())
                        .unwrap_or_else(|| "auto".into()),
                    bucket: s(input, "bucket")?,
                    prefix: opt(input, "prefix")
                        .unwrap_or_default()
                        .trim_matches('/')
                        .to_string(),
                    access_key_id: s(input, "access_key_id")?,
                    secret_ref: String::new(),
                    path_style: true,
                    storage_class: None,
                    cold: false,
                    place: opt(input, "place").unwrap_or_else(|| "cloud".into()),
                    allow_insecure_http: flag(input, "insecure_http"),
                }
            } else {
                StorageSpec::LocalDir {
                    name: storage_name.clone(),
                    path: PathBuf::from(s(input, "storage_path")?),
                    cold: false,
                    carrier: false,
                    place: String::new(),
                    min_free: None,
                }
            };
            // The key in hex, or the 24 words of the recovery kit.
            let key = s(input, "vault_key")?;
            let key = if key.trim().contains(char::is_whitespace) {
                varsto_core::recovery::key_from_words(&key)?
            } else {
                zeroize::Zeroizing::new(key.trim().to_string())
            };
            let joined = Engine::join(
                &st.home,
                &s(input, "name")?,
                &s(input, "passphrase")?,
                &key,
                spec,
            );
            // The secret was needed only while the storage was opened
            // before the vault existed; children must not inherit it.
            std::env::remove_var(format!(
                "VARSTO_S3_SECRET_{}",
                storage_name
                    .to_uppercase()
                    .replace(|c: char| !c.is_ascii_alphanumeric(), "_")
            ));
            let mut e = joined?;
            if let Some(secret) = s3_secret {
                e.store_secret(&storage_name, &secret)?;
            }
            st.engine = Some(e);
            Ok(json!({"ok": true}))
        }
        _ => {
            let service = &mut st.service;
            let engine = st
                .engine
                .as_mut()
                .ok_or_else(|| anyhow!("vault is locked"))?;
            // One name per device id everywhere: the traffic view learns the vault's names
            // whenever the interface asks for devices or where the data is.
            if matches!(path, "/api/devices" | "/api/data/locations") {
                let names = engine.known_device_names();
                st.traffic
                    .learn_names(names.iter().map(|(d, n)| (d, n.as_str())));
            }
            api_unlocked(engine, service, method2, path, query, input)
        }
    }
}

/// What the service already knows, for the Help page.
pub fn help_observed(sv: &ServiceState) -> varsto_core::engine::HelpObserved {
    varsto_core::engine::HelpObserved {
        service: Some(varsto_core::help::ServiceIn {
            running: sv.running,
            paused: sv.paused,
            last_error: sv.last_error.clone(),
            p2p_listening: sv.p2p_listen.is_some(),
            p2p_reachable: sv.p2p_reachable,
            peers: sv.p2p_peers.len(),
        }),
        policies: (!sv.policies.is_empty()).then(|| sv.policies.clone()),
        disks: (!sv.disks.is_empty()).then(|| sv.disks.clone()),
        disk_suggest: sv.disk_suggest.clone(),
        repair: sv.repair.clone(),
        scrub: sv.scrub.clone(),
        backup_errors: sv.backup_errors.clone(),
        restic_text: sv.restic_text.clone(),
        quota_full: sv.quota_full.clone(),
    }
}

/// The interface asks for long work to run in the background service.
/// `20261013-133038` (UTC).
pub fn log_stamp() -> String {
    varsto_core::logging::rfc3339_millis(std::time::SystemTime::now())[..19]
        .replace(['-', ':'], "")
        .replace('T', "-")
}

/// Non-log files that go into a bundle: versions, the service's view of
/// things (when it runs) and the local configuration (no secrets in it).
pub fn bundle_extras(home: &std::path::Path, state: Option<String>) -> Vec<(String, Vec<u8>)> {
    let mut extras = Vec::new();
    let (level, source) = varsto_core::logging::level()
        .map(|(l, s)| (l, s.as_str()))
        .unwrap_or_else(|| (varsto_core::logging::DEFAULT_LEVEL.to_string(), "default"));
    let about = serde_json::json!({
        "version": env!("CARGO_PKG_VERSION"),
        "os": std::env::consts::OS,
        "arch": std::env::consts::ARCH,
        "family": std::env::consts::FAMILY,
        "log_level": level,
        "log_level_source": source,
        "created_utc": varsto_core::util::now_utc(),
    });
    extras.push((
        "about.json".to_string(),
        serde_json::to_vec_pretty(&about).unwrap_or_default(),
    ));
    if let Some(s) = state {
        extras.push(("status.json".to_string(), s.into_bytes()));
    }
    if let Ok(c) = std::fs::read(home.join("config.json")) {
        // Without the restic password source, S3 key ids and the logins in URLs.
        extras.push((
            "config.json".to_string(),
            varsto_core::logging::redact::redact_config_json(&c),
        ));
    }
    extras
}

pub const BUNDLE_REMINDER: &str = "The bundle holds no keys, passphrases or file contents, but it does contain file and folder names, device and storage names. Look through it before you share it.";

/// The interface's view of the log: where, how detailed, how big.
fn logs_info(home: &std::path::Path) -> Value {
    let (bytes, files) = varsto_core::logging::usage(home);
    let (level, source) = varsto_core::logging::level()
        .map(|(l, s)| (l, s.as_str()))
        .unwrap_or_else(|| {
            let (l, s) = varsto_core::logging::resolve_level(None, Some(home));
            (l, s.as_str())
        });
    json!({
        "dir": varsto_core::logging::dir(home).display().to_string(),
        "level": level,
        "source": source,
        "bytes": bytes,
        "files": files,
        "can_open": !mobile(),
    })
}

/// "Do it now" (`"now": true`): what waits for Wi-Fi or the charger goes,
/// on this network, for at most `DO_IT_NOW_SECS` (`conditions`).
fn do_it_now(engine: &Engine, input: &Value) {
    if input.get("now").and_then(|v| v.as_bool()) == Some(true) {
        engine.conditions().force_for(DO_IT_NOW_SECS);
    }
}

/// How long "Do it now" lasts at most (it ends sooner when the network changes).
const DO_IT_NOW_SECS: i64 = 6 * 3600;

fn background(input: &Value) -> bool {
    input
        .get("background")
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
}

/// Says on every folder row how this device stands with the folder's key:
/// `access` is `member` (the key is held), `none` (not asked), `requested`
/// (an owner has not answered) or `approved` (answered; the key arrives with
/// the next sync); `access_words` are the six words the owner compares.
/// From this device's copy of the records, no network per poll.
fn add_folder_access(status: &mut Value, engine: &mut Engine) {
    let keyless: Vec<String> = status["folders"]
        .as_array()
        .map(|rows| {
            rows.iter()
                .filter(|f| f["has_key"] == json!(false))
                .filter_map(|f| f["folder_id"].as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();
    let own = match engine.f3_own_access(&keyless) {
        Ok(list) => list,
        Err(e) => {
            log::debug!("folder access not checked: {e:#}");
            Vec::new()
        }
    };
    let Some(rows) = status["folders"].as_array_mut() else {
        return;
    };
    for f in rows {
        if f["has_key"] != json!(false) {
            f["access"] = json!("member");
            continue;
        }
        let found = own
            .iter()
            .find(|o| f["folder_id"].as_str() == Some(o.folder_id.as_str()));
        f["access"] = json!(found.map_or("none", |o| o.access.as_str()));
        if let Some(o) = found {
            f["access_words"] = json!(o.fingerprint);
        }
    }
}

fn api_unlocked(
    engine: &mut Engine,
    service: &mut ServiceState,
    method: Method,
    path: &str,
    query: &str,
    input: &Value,
) -> Result<Value> {
    match (method, path) {
        (Method::Get, "/api/status") => {
            // The command line may have added a storage, a folder or a device.
            match engine.catch_up() {
                Ok(true) => {
                    service.folders_changed = true;
                    service.request_sync();
                }
                Ok(false) => {}
                Err(e) => log::debug!("the device directory was not read again: {e:#}"),
            }
            let mut v = serde_json::to_value(engine.status()?)?;
            // From this device's copy of the records: no network per poll.
            match engine.f3_missing_escrows() {
                Ok(list) if !list.is_empty() => {
                    v["recovery_warnings"] = json!(list.iter().map(|m| &m.warning).collect::<Vec<_>>());
                }
                Ok(_) => {}
                Err(e) => log::debug!("recovery copies not checked: {e:#}"),
            }
            add_folder_access(&mut v, engine);
            // Work that waits for Wi-Fi or the charger (`conditions`).
            if let Some(w) = service.waiting_json() {
                v["waiting"] = w;
            }
            let cv = engine.conditions().view();
            if cv.conditions.is_some() {
                v["device_conditions"] = serde_json::to_value(cv)?;
            }
            let waiting = engine.records_waiting3();
            if waiting > 0 {
                v["records_waiting"] = json!(waiting);
                v["records_waiting_text"] = json!(format!(
                    "{waiting} {} waiting to upload",
                    if waiting == 1 { "change" } else { "changes" }
                ));
            }
            Ok(v)
        }
        (Method::Get, "/api/folders") => Ok(folders_json(engine)),
        // The fingerprint of a request code, shown before the token is sealed.
        (Method::Post, "/api/share/fingerprint") => {
            let r = Engine::share_request_info(&s(input, "code")?)?;
            Ok(json!({"fingerprint": r.fingerprint, "name": r.name}))
        }
        (Method::Post, "/api/share/create") => {
            let folder = s(input, "folder")?;
            let role = match opt(input, "role").filter(|r| !r.trim().is_empty()) {
                Some(r) => varsto_core::share::ShareRole::parse(&r)?,
                None => varsto_core::share::ShareRole::Editor,
            };
            let code = opt(input, "to")
                .filter(|c| !c.trim().is_empty())
                .ok_or_else(|| anyhow!("paste the recipient's request code"))?;
            // The interface sends the words the user confirmed; they must
            // be the code's.
            let confirmed = opt(input, "fingerprint").filter(|f| !f.trim().is_empty());
            let added = engine.share_add(&folder, &code, confirmed.as_deref(), role)?;
            service.request_sync();
            let mut v = serde_json::to_value(&added)?;
            v["ok"] = json!(true);
            Ok(v)
        }
        (Method::Get, "/api/share/members") => {
            let folder = query_param(query, "folder")
                .ok_or_else(|| anyhow!("folder query parameter required"))?;
            Ok(serde_json::to_value(engine.share_members(&folder)?)?)
        }
        (Method::Post, "/api/share/role") => {
            let role = varsto_core::share::ShareRole::parse(&s(input, "role")?)?;
            let r = engine.share_set_role(&s(input, "folder")?, &s(input, "member")?, role)?;
            service.request_sync();
            Ok(serde_json::to_value(r)?)
        }
        (Method::Post, "/api/share/revoke") => {
            // Like removing a device: the caller must confirm explicitly.
            if !input.get("confirm").and_then(|v| v.as_bool()).unwrap_or(false) {
                bail!("removing a member needs \"confirm\": true");
            }
            let r = engine.share_revoke(&s(input, "folder")?, &s(input, "member")?)?;
            service.request_sync();
            Ok(serde_json::to_value(r)?)
        }
        // The recovery package checklist: structured sentences ({t, p}) the
        // interface translates, or the English text for "Download as text".
        (Method::Get, "/api/recovery/guide") => {
            let guide = engine.recovery_guide();
            Ok(match query_param(query, "format").as_deref() {
                Some("text") => json!({ "text": varsto_core::recovery_guide::render_text(&guide) }),
                _ => serde_json::to_value(guide)?,
            })
        }
        (Method::Get, "/api/devices") => Ok(json!({
            "devices": engine.devices_list(),
            "key_epoch": engine.key_epoch(),
            "removal": engine.removal(),
        })),
        (Method::Post, "/api/device/revoke") => {
            let device = s(input, "device")?;
            let wipe = input.get("wipe").and_then(|v| v.as_bool()).unwrap_or(false);
            // The interface makes the user type the device's name; so does the API.
            let name = engine
                .devices_list()
                .into_iter()
                .find(|d| d.device_id == device || d.name == device)
                .map(|d| d.name)
                .ok_or_else(|| anyhow!("unknown device {device}"))?;
            if opt(input, "confirm").as_deref() != Some(name.as_str()) {
                bail!("send {{\"confirm\": \"{name}\"}} to remove this device");
            }
            let report = engine.revoke_device(&device, wipe)?;
            service.request_sync();
            Ok(serde_json::to_value(report)?)
        }
        (Method::Post, "/api/device/rotate-keys") => {
            // The passphrase seals the new key file: a wrong one is refused
            // before anything is written.
            let report = engine.rotate_device_keys(&s(input, "passphrase")?)?;
            service.request_sync();
            Ok(serde_json::to_value(report)?)
        }
        // Folder membership of storage format 3 (work package 8b). Only a
        // person at the page reaches these; the background service reads
        // requests and never answers one.
        (
            m,
            "/api/folder/requests"
            | "/api/folder/request"
            | "/api/folder/approve"
            | "/api/folder/deny"
            | "/api/folder/members"
            | "/api/folder/role"
            | "/api/folder/resolve-epoch"
            | "/api/recovery/escrow"
            | "/api/pair/answer",
        ) => f3_api::route(engine, service, m, path, query, input),
        (Method::Get, "/api/replica/token") => {
            Ok(json!({"token": engine.replica_token()?.encode()}))
        }
        // The vault's replicas (owner): approved, waiting, removed.
        (Method::Get, "/api/replicas") => {
            if engine.is_member() {
                return Ok(json!({"approved": [], "pending": [], "removed": [], "member": true}));
            }
            Ok(serde_json::to_value(engine.replica_list()?)?)
        }
        (Method::Post, "/api/replicas/approve") => {
            let who = input["id"].as_str().ok_or_else(|| anyhow!("give the replica's id"))?;
            Ok(serde_json::to_value(engine.replica_approve(who)?)?)
        }
        (Method::Post, "/api/replicas/remove") => {
            let who = input["id"].as_str().ok_or_else(|| anyhow!("give the replica's id"))?;
            Ok(serde_json::to_value(engine.replica_remove(who)?)?)
        }
        // Organization (section 27). Nothing here exists for a vault without one.
        (Method::Get, "/api/org") => Ok(match engine.org_summary() {
            Some(s) => serde_json::to_value(s)?,
            None => json!({"exists": false}),
        }),
        (Method::Get, "/api/org/log") => Ok(json!({"log": engine.org_log_entries()})),
        (Method::Post, "/api/org/create") => {
            let r = engine.org_create(&s(input, "name")?, &s(input, "user")?)?;
            service.request_sync();
            Ok(serde_json::to_value(r)?)
        }
        (Method::Post, "/api/org/fingerprint") => {
            let r = varsto_core::org::OrgRequest::parse(&s(input, "code")?)?;
            Ok(json!({"fingerprint": r.fingerprint, "name": r.name, "device_id": r.device.to_string(), "platform": r.platform}))
        }
        (Method::Post, "/api/org/approve") => {
            let fp = opt(input, "fingerprint").filter(|f| !f.trim().is_empty());
            let r = engine.org_approve(&s(input, "code")?, &s(input, "user")?, fp.as_deref())?;
            service.request_sync();
            Ok(serde_json::to_value(r)?)
        }
        (Method::Post, "/api/org/add-device") => {
            engine.org_add_device(&s(input, "device")?, &s(input, "user")?)?;
            service.request_sync();
            Ok(json!({"ok": true}))
        }
        (Method::Post, "/api/org/remove-user") => {
            let user = s(input, "user")?;
            if opt(input, "confirm").as_deref() != Some(user.as_str()) {
                bail!("send {{\"confirm\": \"{user}\"}} to remove this user and every device of theirs");
            }
            let wipe = input.get("wipe").and_then(|v| v.as_bool()).unwrap_or(false);
            let r = engine.org_remove_user(&user, wipe)?;
            service.request_sync();
            Ok(serde_json::to_value(r)?)
        }
        (Method::Post, "/api/org/policy") => {
            let p: varsto_core::org::OrgPolicy = serde_json::from_value(input.clone())?;
            engine.org_set_policy(p)?;
            service.request_sync();
            Ok(json!({"ok": true}))
        }
        (Method::Post, "/api/org/admin") => {
            let device = s(input, "device")?;
            let words = s(input, "root_words")?;
            match s(input, "action")?.as_str() {
                "add" => engine.org_admin_add(&device, &words)?,
                "remove" => engine.org_admin_remove(&device, &words)?,
                other => bail!("unknown action {other}: use add or remove"),
            }
            service.request_sync();
            Ok(json!({"ok": true}))
        }
        (Method::Get, "/api/storage/remove-plan") => Ok(serde_json::to_value(
            engine.plan_storage_removal(&query_param(query, "name").unwrap_or_default())?,
        )?),
        (Method::Post, "/api/storage/remove") => {
            let r = engine.remove_storage(
                &s(input, "name")?,
                input.get("delete_data").and_then(|v| v.as_bool()).unwrap_or(false),
            )?;
            service.request_sync();
            Ok(serde_json::to_value(r)?)
        }
        (Method::Get, "/api/storage/quotas") => Ok(serde_json::to_value(engine.quota_statuses()?)?),
        (Method::Post, "/api/storage/quota") => {
            let name = s(input, "name")?;
            let clear = input.get("clear").and_then(|v| v.as_bool()).unwrap_or(false);
            let status = if clear {
                engine.set_storage_quota(&name, Some(None), Some(None))?
            } else {
                // Empty fields clear that figure; sizes as text ("1TB") or bytes.
                let bytes = match input.get("bytes") {
                    Some(Value::Number(n)) => Some(n.as_u64()),
                    Some(Value::String(t)) if t.trim().is_empty() => Some(None),
                    Some(Value::String(t)) => Some(Some(varsto_core::storage_settings::parse_size(t)?)),
                    _ => None,
                };
                let objects = match input.get("objects") {
                    Some(Value::Number(n)) => Some(n.as_u64()),
                    Some(Value::String(t)) if t.trim().is_empty() => Some(None),
                    Some(Value::String(t)) => Some(Some(t.trim().parse::<u64>().map_err(|_| anyhow!("not a number of objects: {t}"))?)),
                    _ => None,
                };
                engine.set_storage_quota(&name, bytes, objects)?
            };
            service.request_sync();
            Ok(serde_json::to_value(status)?)
        }
        (Method::Get, "/api/storage/drains") => Ok(serde_json::to_value(engine.drain_statuses()?)?),
        (Method::Get, "/api/storage/drain-plan") => {
            let name = query_param(query, "name").unwrap_or_default();
            let opts = varsto_core::engine::DrainOptions {
                remove_when_empty: false,
                budget_bytes_per_day: query_param(query, "budget_gb_per_day")
                    .and_then(|v| v.trim().parse::<f64>().ok())
                    .filter(|g| g.is_finite() && *g > 0.0)
                    .map(|g| (g * 1e9) as u64),
                confirm_cold_read: query_param(query, "confirm_cold_read").as_deref() == Some("true"),
            };
            Ok(serde_json::to_value(engine.drain_plan(&name, &opts)?)?)
        }
        (Method::Post, "/api/storage/drain") => {
            let name = s(input, "name")?;
            if input.get("stop").and_then(|v| v.as_bool()).unwrap_or(false) {
                engine.drain_stop(&name)?;
                service.request_sync();
                return Ok(json!({"ok": true, "stopped": true}));
            }
            let flag = |k: &str| input.get(k).and_then(|v| v.as_bool()).unwrap_or(false);
            let budget = input
                .get("budget_gb_per_day")
                .and_then(|v| v.as_f64().or_else(|| v.as_str().and_then(|t| t.trim().parse().ok())))
                .filter(|g| g.is_finite() && *g > 0.0)
                .map(|g| (g * 1e9) as u64);
            let plan = engine.drain_start(
                &name,
                &varsto_core::engine::DrainOptions {
                    remove_when_empty: flag("remove_when_empty"),
                    budget_bytes_per_day: budget,
                    confirm_cold_read: flag("confirm_cold_read"),
                },
            )?;
            // The service moves the blocks after its next sync.
            service.request_sync();
            Ok(serde_json::to_value(plan)?)
        }
        (Method::Post, "/api/storage/carrier-for") => {
            let names = engine.set_carrier_for(&s(input, "name")?, &string_list(input, "devices"))?;
            Ok(json!({"ok": true, "devices": names}))
        }
        (Method::Post, "/api/storage") => {
            let cold = input.get("cold").and_then(|c| c.as_bool()).unwrap_or(false);
            let carrier = input
                .get("carrier")
                .and_then(|c| c.as_bool())
                .unwrap_or(false);
            let kind = opt(input, "kind").unwrap_or_else(|| "local-dir".into());
            storage_kind_allowed(&kind, mobile())?;
            match kind.as_str() {
                "s3" => {
                    let class = opt(input, "storage_class").filter(|c| !c.trim().is_empty());
                    let cold = cold
                        || class
                            .as_deref()
                            .is_some_and(|c| c.contains("GLACIER") || c.contains("ARCHIVE"));
                    engine.add_storage_with_secret(
                        StorageSpec::S3 {
                            name: s(input, "name")?,
                            endpoint: s(input, "endpoint")?.trim_end_matches('/').to_string(),
                            region: opt(input, "region")
                                .filter(|r| !r.trim().is_empty())
                                .unwrap_or_else(|| "us-east-1".into()),
                            bucket: s(input, "bucket")?,
                            prefix: opt(input, "prefix").unwrap_or_default().trim_matches('/').to_string(),
                            access_key_id: s(input, "access_key_id")?,
                            secret_ref: String::new(),
                            path_style: !input.get("virtual_host").and_then(|c| c.as_bool()).unwrap_or(false),
                            storage_class: class,
                            cold,
                            place: opt(input, "place").unwrap_or_default(),
                            allow_insecure_http: flag(input, "insecure_http"),
                        },
                        Some(s(input, "secret_access_key")?),
                    )?;
                }
                "rclone" => engine.add_storage(StorageSpec::Rclone {
                    name: s(input, "name")?,
                    remote: s(input, "remote")?,
                    cold,
                    place: opt(input, "place").unwrap_or_default(),
                })?,
                "pool" => engine.add_storage(StorageSpec::Pool {
                    name: s(input, "name")?,
                    place: opt(input, "place").unwrap_or_default(),
                    reserve_percent: opt(input, "reserve_percent")
                        .and_then(|r| r.parse().ok())
                        .unwrap_or(varsto_core::pool::DEFAULT_RESERVE_PERCENT),
                    min_reserve_bytes: varsto_core::pool::DEFAULT_MIN_RESERVE_BYTES,
                    disks: vec![],
                    scan_roots: vec![],
                    copies: input
                        .get("copies")
                        .and_then(|c| c.as_u64().or_else(|| c.as_str()?.trim().parse().ok()))
                        .unwrap_or(1)
                        .clamp(1, 16) as u32,
                    verify_after_days: varsto_core::pool::DEFAULT_VERIFY_AFTER_DAYS,
                })?,
                _ => {
                    let name = s(input, "name")?;
                    engine.add_storage(StorageSpec::LocalDir {
                        name: name.clone(),
                        path: PathBuf::from(s(input, "path")?),
                        cold,
                        carrier,
                        place: opt(input, "place").unwrap_or_default(),
                        min_free: None,
                    })?;
                    let targets = string_list(input, "carrier_for");
                    if carrier && !targets.is_empty() {
                        engine.set_carrier_for(&name, &targets)?;
                    }
                }
            }
            service.request_sync();
            // The sync this starts copies everything to the new storage and
            // holds the service meanwhile: the page shows this answer at once.
            Ok(json!({"ok": true, "status": engine.status()?}))
        }
        (Method::Post, "/api/folder") => {
            let name = s(input, "name")?;
            // No path given (phones, or the user left it empty): a directory named
            // after the folder under this device's Varsto root, or under the shared
            // storage for "plain files on this phone".
            let plain = wants_plain(input);
            let path = match opt(input, "path").filter(|p| !p.trim().is_empty()) {
                Some(p) => PathBuf::from(p),
                None => default_folder_path(engine.home(), &name, plain)?,
            };
            // The folder's recovery copy: the words given with the request,
            // or the session copy (`unlock --with-recovery-key`).
            let k1 = opt(input, "recovery_words")
                .filter(|w| !w.trim().is_empty())
                .map(|w| {
                    varsto_core::logging::register_secret(w.trim());
                    varsto_core::membership3::RecoveryKey::from_words(w.trim())
                })
                .transpose()?;
            let id = engine.add_folder_with_recovery(&name, &path, k1)?;
            if !plain {
                engine.set_encrypted_here(&name, true)?;
            }
            // E.g. camera upload: a folder that sends and never applies others' changes.
            if let Some(mode) = opt(input, "mode").filter(|m| !m.trim().is_empty()) {
                engine.set_folder_mode(&name, mode.parse()?)?;
            }
            service.folders_changed = true;
            service.request_sync();
            Ok(json!({"ok": true, "id": id.to_string()}))
        }
        (Method::Get, "/api/import/status") => {
            Ok(serde_json::to_value(engine.import_status(None)?)?)
        }
        (Method::Post, "/api/import/dir") => {
            let flag = |k: &str| input.get(k).and_then(|v| v.as_bool()).unwrap_or(false);
            let source = PathBuf::from(s(input, "source")?);
            let dest = opt(input, "dest")
                .filter(|p| !p.trim().is_empty())
                .map(PathBuf::from);
            let opts = varsto_core::engine::ImportOptions {
                folder: opt(input, "folder").filter(|f| !f.trim().is_empty()),
                selective: dest.is_none() || flag("selective"),
                dest,
                dry_run: false,
                remove_source: flag("remove_source"),
                no_verify: false,
                default_parent: Some(folder_root(engine.home())),
                staging: None,
            };
            let mut src = varsto_core::import::dir::DirSource::open(&source)?;
            let mut r = engine.import_run(&mut src, &opts)?;
            if opts.remove_source {
                r.cleanup = Some(engine.import_cleanup(&r.folder, false)?);
            }
            service.folders_changed = true;
            service.request_sync();
            Ok(serde_json::to_value(r)?)
        }
        (Method::Post, "/api/import/cleanup") => {
            let apply = input.get("apply").and_then(|v| v.as_bool()).unwrap_or(false);
            Ok(serde_json::to_value(
                engine.import_cleanup(&s(input, "folder")?, apply)?,
            )?)
        }
        (Method::Post, "/api/folder/detach") => {
            engine.detach_folder(&s(input, "name")?)?;
            service.folders_changed = true;
            Ok(json!({"ok": true}))
        }
        (Method::Post, "/api/folder/remove") if input.get("device").is_some() => {
            f3_api::remove_device(engine, service, input)
        }
        (Method::Post, "/api/folder/remove") => {
            let purge = input.get("purge").and_then(|v| v.as_bool()).unwrap_or(false);
            let deleted = engine.remove_folder(&s(input, "name")?, purge)?;
            service.folders_changed = true;
            Ok(json!({"ok": true, "objects_deleted": deleted}))
        }
        (Method::Post, "/api/folder/attach") => {
            let id = attach_request(engine, input)?;
            service.folders_changed = true;
            service.request_sync();
            Ok(json!({"ok": true, "id": id.to_string()}))
        }
        // Backups: snapshots of a directory of this device, on storages only.
        (Method::Get, "/api/backups") => Ok(serde_json::to_value(engine.backups()?)?),
        (Method::Get, "/api/backup/snapshots") => {
            let backup = query_param(query, "backup")
                .ok_or_else(|| anyhow!("backup query parameter required"))?;
            Ok(serde_json::to_value(engine.backup_snapshots(&backup)?)?)
        }
        (Method::Post, "/api/backup") => {
            let name = s(input, "name")?;
            let path = PathBuf::from(s(input, "path")?);
            let mut placement: Option<varsto_core::placement::Placement> = match input.get("placement") {
                Some(p) if !p.is_null() => Some(serde_json::from_value(p.clone())?),
                _ => None,
            };
            let storages = string_list(input, "storages");
            if !storages.is_empty() {
                placement = Some(varsto_core::placement::Placement {
                    storages,
                    ..Default::default()
                });
            }
            let opts = varsto_core::engine::BackupOptions {
                retention_days: input
                    .get("retention_days")
                    .and_then(|v| v.as_u64())
                    .map(|d| d.min(u32::MAX as u64) as u32)
                    .unwrap_or(varsto_core::vault::DEFAULT_BACKUP_RETENTION_DAYS),
                schedule: backup_schedule(input)?.unwrap_or_default(),
                placement,
            };
            let id = engine.add_backup(&name, &path, opts)?;
            let initial = input.get("initial").and_then(|v| v.as_bool()).unwrap_or(true);
            // `background`: the interface does not wait for a first snapshot
            // of a large directory; the service takes it on its next run.
            if initial && background(input) {
                engine.request_snapshot(id.as_str())?;
                service.request_sync();
                return Ok(json!({"ok": true, "id": id.to_string(), "snapshot": null, "queued": true}));
            }
            let snapshot = if initial { Some(engine.take_snapshot(id.as_str())?) } else { None };
            Ok(json!({"ok": true, "id": id.to_string(), "snapshot": snapshot}))
        }
        (Method::Post, "/api/backup/take") => {
            let backup = s(input, "backup")?;
            if background(input) {
                engine.request_snapshot(&backup)?;
                service.request_sync();
                return Ok(json!({"ok": true, "backup": backup, "queued": true}));
            }
            Ok(serde_json::to_value(engine.take_snapshot(&backup)?)?)
        }
        (Method::Post, "/api/backup/restore") => {
            let pick = varsto_core::engine::SnapshotPick::parse(
                &opt(input, "snapshot").unwrap_or_else(|| "latest".to_string()),
            )?;
            let flag = |k: &str| input.get(k).and_then(|v| v.as_bool()).unwrap_or(false);
            let r = engine.restore_snapshot(
                &s(input, "backup")?,
                pick,
                &PathBuf::from(s(input, "to")?),
                &string_list(input, "paths"),
                flag("overwrite"),
                flag("confirm_cold_read"),
            )?;
            Ok(serde_json::to_value(r)?)
        }
        (Method::Post, "/api/backup/set") => {
            let days = input
                .get("retention_days")
                .and_then(|v| v.as_u64())
                .map(|d| d.min(u32::MAX as u64) as u32);
            engine.set_backup(&s(input, "backup")?, days, backup_schedule(input)?)?;
            Ok(json!({"ok": true}))
        }
        (Method::Post, "/api/backup/stop") => {
            engine.stop_backup(&s(input, "backup")?)?;
            Ok(json!({"ok": true}))
        }
        (Method::Post, "/api/backup/expire") => {
            let r = engine.backup_upkeep()?;
            service.record_backup_upkeep(&r);
            Ok(serde_json::to_value(r)?)
        }
        // The trash: files deleted on any device of the vault.
        (Method::Get, "/api/trash") => {
            let folder = query_param(query, "folder").filter(|f| !f.is_empty());
            Ok(serde_json::to_value(engine.trash_list(folder.as_deref())?)?)
        }
        (Method::Get, "/api/trash/status") => Ok(serde_json::to_value(engine.trash_status()?)?),
        (Method::Post, "/api/trash/restore-plan") => {
            let to = opt(input, "to").filter(|t| !t.trim().is_empty());
            Ok(serde_json::to_value(engine.trash_restore_plan(
                &s(input, "folder")?,
                &string_list(input, "paths"),
                to.as_deref(),
            )?)?)
        }
        (Method::Post, "/api/trash/restore") => {
            let to = opt(input, "to").filter(|t| !t.trim().is_empty());
            let cold = input.get("confirm_cold_read").and_then(|v| v.as_bool()).unwrap_or(false);
            let r = engine.trash_restore(&s(input, "folder")?, &string_list(input, "paths"), to.as_deref(), cold)?;
            service.request_sync();
            Ok(serde_json::to_value(r)?)
        }
        (Method::Post, "/api/trash/purge") => {
            let folder = opt(input, "folder").filter(|f| !f.is_empty());
            let all = input.get("all").and_then(|v| v.as_bool()).unwrap_or(false);
            let r = engine.trash_purge(folder.as_deref(), &string_list(input, "paths"), all)?;
            Ok(serde_json::to_value(r)?)
        }
        (Method::Post, "/api/trash/set") => {
            let days = input
                .get("days")
                .and_then(|v| v.as_u64())
                .map(|d| d.min(u32::MAX as u64) as u32);
            let folder = opt(input, "folder").filter(|f| !f.is_empty());
            let storage: Option<Option<String>> = if input.get("no_storage").and_then(|v| v.as_bool()).unwrap_or(false) {
                Some(None)
            } else {
                opt(input, "storage").filter(|n| !n.is_empty()).map(Some)
            };
            let moved = matches!(storage, Some(Some(_)));
            let st = engine.trash_set(days, folder.as_deref(), storage)?;
            if moved {
                // What is in the trash now moves to the new trash storage.
                let r = engine.trash_upkeep()?;
                service.record_trash_upkeep(&r);
            }
            Ok(serde_json::to_value(st)?)
        }
        // The version history of overwritten files.
        (Method::Get, "/api/history") => {
            let folder = query_param(query, "folder").unwrap_or_default();
            let path = query_param(query, "path").unwrap_or_default();
            Ok(serde_json::to_value(engine.history_list(&folder, &path)?)?)
        }
        (Method::Get, "/api/history/status") => {
            Ok(serde_json::to_value(engine.history_status()?)?)
        }
        (Method::Post, "/api/history/restore-plan") | (Method::Post, "/api/history/restore") => {
            let plan_only = path.ends_with("-plan");
            let target = varsto_core::engine::HistoryTarget {
                to: opt(input, "to").filter(|t| !t.trim().is_empty()),
                as_name: opt(input, "as").filter(|t| !t.trim().is_empty()),
            };
            let (folder, path, version) =
                (s(input, "folder")?, s(input, "path")?, s(input, "version")?);
            if plan_only {
                return Ok(serde_json::to_value(
                    engine.history_restore_plan(&folder, &path, &version, &target)?,
                )?);
            }
            let cold = input.get("confirm_cold_read").and_then(|v| v.as_bool()).unwrap_or(false);
            let r = engine.history_restore(&folder, &path, &version, &target, cold)?;
            service.request_sync();
            Ok(serde_json::to_value(r)?)
        }
        (Method::Post, "/api/history/set") => {
            let days = input
                .get("days")
                .and_then(|v| v.as_u64())
                .map(|d| d.min(u32::MAX as u64) as u32);
            let folder = opt(input, "folder").filter(|f| !f.is_empty());
            let off = input.get("off").and_then(|v| v.as_bool()).unwrap_or(false);
            Ok(serde_json::to_value(engine.history_set(days, folder.as_deref(), off)?)?)
        }
        (Method::Post, "/api/trash/upkeep") => {
            let r = engine.trash_upkeep()?;
            service.record_trash_upkeep(&r);
            Ok(serde_json::to_value(r)?)
        }
        (Method::Post, "/api/sync") if background(input) => {
            // Queued for the service's own sync round, which runs with the
            // engine out of the state: the answer comes at once. Asked for
            // by hand: storages resting after failures are tried again.
            // A named folder is checked here: the round syncs every folder.
            let folder = match opt(input, "folder") {
                Some(f) => {
                    let (rec, path) = engine
                        .folders()
                        .into_iter()
                        .find(|(r, _)| {
                            let id = r.folder_id.to_string();
                            r.name == f || id == f || (f.len() >= 8 && id.starts_with(&f))
                        })
                        .ok_or_else(|| anyhow!("unknown folder {f}"))?;
                    if path.is_none() {
                        bail!("folder {} is not attached on this device", rec.name);
                    }
                    Some(json!({"id": rec.folder_id.to_string(), "name": rec.name}))
                }
                None => None,
            };
            do_it_now(engine, input);
            engine.retry_storages_now();
            engine.retry_peers_now();
            service.request_sync();
            // The first round to begin from now on serves this request.
            Ok(json!({"ok": true, "queued": true, "round": service.rounds + 1, "folder": folder}))
        }
        (Method::Post, "/api/sync") => {
            // Runs with the engine taken out of the state (`run_api`):
            // status, pause, lock and quit answer meanwhile. "Sync now": a
            // storage or peer resting after failures is tried again at once.
            do_it_now(engine, input);
            engine.retry_storages_now();
            engine.retry_peers_now();
            let folder = opt(input, "folder");
            varsto_core::events::publish("sync.started", json!({"reason": "requested", "folder": folder}));
            let reports = engine.sync(folder.as_deref())?;
            service.record_sync(&reports);
            // The routes this sync took are shown at once, not after the
            // service's next round.
            refresh_p2p_view(engine, service);
            Ok(serde_json::to_value(
                reports
                    .into_iter()
                    .map(|(pl, ps)| json!({"pull": pl, "push": ps}))
                    .collect::<Vec<_>>(),
            )?)
        }
        (Method::Post, "/api/fsck") => {
            let verify = input
                .get("verify")
                .and_then(|c| c.as_bool())
                .unwrap_or(false);
            let report = engine.fsck(verify)?;
            let mut out = serde_json::to_value(&report)?;
            if input
                .get("repair")
                .and_then(|c| c.as_bool())
                .unwrap_or(false)
                && report.repairs_queued > 0
            {
                let mut opts = varsto_core::engine::RepairOptions::manual();
                opts.scan = false;
                out["repair"] = serde_json::to_value(engine.repair(&opts)?)?;
            }
            service.repair = Some(engine.repair_status());
            Ok(out)
        }
        (Method::Get, "/api/repair") => Ok(serde_json::to_value(engine.repair_status())?),
        (Method::Post, "/api/repair") => {
            let flag = |k: &str| input.get(k).and_then(|v| v.as_bool());
            let mut opts = varsto_core::engine::RepairOptions::manual();
            opts.dry_run = flag("dry_run").unwrap_or(false);
            opts.from_cold = flag("from_cold").unwrap_or(false);
            opts.scan = flag("scan").unwrap_or(true);
            let r = engine.repair(&opts)?;
            service.repair = Some(engine.repair_status());
            if let Ok(reps) = engine.policy_check() {
                service.record_policies(reps);
            }
            Ok(json!({"report": r, "status": engine.repair_status()}))
        }
        (Method::Get, "/api/ledger") => Ok(serde_json::to_value(engine.ledger_entries()?)?),
        (Method::Get, "/api/ledger/health") => Ok(serde_json::to_value(engine.ledger_health())?),
        (Method::Get, "/api/ledger/status") => {
            let r = engine.ledger_status(true)?;
            service.ledger_health = Some(r.health.clone());
            Ok(serde_json::to_value(r)?)
        }
        (Method::Post, "/api/ledger/rebuild") => {
            // The interface's button and `varsto ledger rebuild` while the
            // service runs: the same safe restore the service runs by itself.
            let flag = |k: &str| input.get(k).and_then(|v| v.as_bool());
            let opts = varsto_core::engine::LedgerRebuildOptions {
                from_storage: flag("from_storage").unwrap_or(false),
                verify: flag("verify"),
                verify_budget_bytes: input
                    .get("verify_budget_mib")
                    .and_then(|v| v.as_u64())
                    .map(|m| m.saturating_mul(1 << 20))
                    .unwrap_or(varsto_core::engine::LedgerRebuildOptions::default().verify_budget_bytes),
                confirm_cold_read: flag("confirm_cold_read").unwrap_or(false),
                automatic: false,
            };
            let r = engine.ledger_rebuild(&opts);
            service.ledger_health = Some(engine.ledger_health());
            let r = r?;
            service.request_sync();
            Ok(serde_json::to_value(r)?)
        }
        // Change history of a folder or a file (`varsto changes`).
        (Method::Get, "/api/changes") => {
            let folder = query_param(query, "folder")
                .ok_or_else(|| anyhow!("folder query parameter required"))?;
            let since_utc = query_param(query, "since")
                .filter(|s| !s.is_empty())
                .map(|s| varsto_core::changes::parse_since(&s, varsto_core::util::now_utc()))
                .transpose()?;
            let q = varsto_core::engine::ChangesQuery {
                path: query_param(query, "path").filter(|s| !s.is_empty()),
                device: query_param(query, "device").filter(|s| !s.is_empty()),
                user: query_param(query, "user").filter(|s| !s.is_empty()),
                since_utc,
                limit: query_param(query, "limit")
                    .and_then(|l| l.parse().ok())
                    .unwrap_or(200),
            };
            Ok(serde_json::to_value(engine.changes(&folder, &q)?)?)
        }
        (Method::Get, "/api/files") => {
            let folder = query_param(query, "folder")
                .ok_or_else(|| anyhow!("folder query parameter required"))?;
            Ok(serde_json::to_value(engine.list_files_with_pending(&folder)?)?)
        }
        (Method::Post, "/api/fetch") => {
            // A large fetch whose blocks are on pool disks: return the plan
            // for the interface to run disk by disk (`/api/fetch/plan/*`),
            // unless it asks for the network.
            let (folder, path) = (s(input, "folder")?, s(input, "path")?);
            if opt(input, "from").as_deref() != Some("network")
                && engine.disks().is_ok_and(|d| !d.is_empty())
            {
                let plan = engine.fetch_plan(&folder, std::slice::from_ref(&path))?;
                if plan.recommend == "disks" {
                    return Ok(json!({ "plan": plan }));
                }
                engine.cancel_fetch_plan()?;
            }
            match engine.fetch_file(&folder, &path) {
                Ok(r) => Ok(serde_json::to_value(r)?),
                // The file is on a pool disk that is away: tell the interface which one.
                Err(e) => match varsto_core::pool::pool_error(&e) {
                    Some(varsto_core::pool::PoolError::NeedsDisk { label, disk_id, place }) => Ok(json!({
                        "needs_disk": {"label": label, "disk_id": disk_id, "place": place},
                        "error": e.to_string(),
                    })),
                    _ => Err(e),
                },
            }
        }
        (Method::Get, "/api/fetch/plan") => Ok(json!({ "plan": engine.load_fetch_plan() })),
        // The disk of step `step` was inserted: mount it, copy its blocks,
        // write the files that are complete, then sync, unmount and power
        // it off. A disk that is not there is answered with `needs_disk`.
        (Method::Post, "/api/fetch/plan/step") => {
            let k = input.get("step").and_then(|v| v.as_u64()).unwrap_or(0) as usize;
            let mut plan = engine
                .load_fetch_plan()
                .ok_or_else(|| anyhow!("no fetch plan is running"))?;
            let step = plan
                .steps
                .get(k)
                .cloned()
                .ok_or_else(|| anyhow!("the plan has no step {}", k + 1))?;
            if !step.attached {
                if let Err(e) = crate::drive_mount::mount_known(engine.home(), &step.label) {
                    if let Some(stop) = e.downcast_ref::<varsto_core::blockdev::FsckStopped>() {
                        return Ok(json!({"fsck_failed": stop.outcome, "error": stop.message}));
                    }
                    return Ok(json!({"needs_disk": {"label": step.label, "disk_id": step.disk_id, "place": step.place}, "error": format!("{e:#}")}));
                }
            }
            let (out, mount) = match engine.fetch_plan_step(&mut plan, k) {
                Ok(r) => r,
                Err(e) => {
                    return match varsto_core::pool::pool_error(&e) {
                        Some(varsto_core::pool::PoolError::NeedsDisk { label, disk_id, place }) => Ok(json!({
                            "needs_disk": {"label": label, "disk_id": disk_id, "place": place},
                            "error": e.to_string(),
                        })),
                        _ => Err(e),
                    };
                }
            };
            let unmount = if step.attached {
                Vec::new()
            } else {
                crate::drive_mount::release_mount(&mount)?
            };
            let mut files_done = out.files_done.clone();
            if !plan.steps.iter().any(|s| s.state == "pending") {
                files_done.extend(engine.fetch_plan_write_ready(&mut plan, true)?);
            }
            let finished = plan.files.iter().all(|f| f.done);
            Ok(json!({"outcome": out, "unmount": unmount, "plan": plan, "finished": finished, "files_done": files_done}))
        }
        // Skip a disk (its blocks come from the network), or give up on the
        // disks altogether and fetch the rest from the network.
        (Method::Post, "/api/fetch/plan/skip") | (Method::Post, "/api/fetch/plan/network") => {
            let mut plan = engine
                .load_fetch_plan()
                .ok_or_else(|| anyhow!("no fetch plan is running"))?;
            let all = path.ends_with("/network");
            for (i, st) in plan.steps.clone().iter().enumerate() {
                let this = input.get("step").and_then(|v| v.as_u64()) == Some(i as u64);
                if st.state == "pending" && (all || this) {
                    engine.fetch_plan_skip(&mut plan, i)?;
                }
            }
            let mut files_done = Vec::new();
            if !plan.steps.iter().any(|s| s.state == "pending") {
                files_done = engine.fetch_plan_write_ready(&mut plan, true)?;
            }
            let failed: Vec<Value> = plan
                .files
                .iter()
                .filter(|f| f.error.is_some() && !f.done)
                .map(|f| json!({"path": f.path, "error": f.error}))
                .collect();
            let finished = plan.files.iter().all(|f| f.done);
            Ok(json!({"plan": plan, "finished": finished, "files_done": files_done, "files_failed": failed}))
        }
        (Method::Post, "/api/fetch/plan/cancel") => {
            engine.cancel_fetch_plan()?;
            Ok(json!({"ok": true}))
        }
        // A decrypted copy for another app (phones: open in / share with), on
        // the user's explicit request; removed when the vault locks.
        (Method::Post, "/api/export") => {
            let path = engine.export_file(&s(input, "folder")?, &s(input, "path")?)?;
            Ok(json!({"ok": true, "path": path}))
        }
        // Every disk with its bookkeeping (space, reclaimable, check ages, fsck).
        (Method::Get, "/api/disks") => Ok(serde_json::to_value(engine.disk_report()?)?),
        // The next disk to dock, ranked with reasons, and the reminder setting.
        (Method::Get, "/api/disk/suggest") => {
            let pool = query_param(query, "pool");
            let s = engine.disk_suggestions_for(pool.as_deref())?;
            if pool.is_none() {
                service.disk_suggest = Some(s.clone());
            }
            Ok(json!({"suggestions": s, "settings": engine.disk_suggest_settings()}))
        }
        (Method::Post, "/api/disk/suggest/settings") => {
            let mut st = engine.disk_suggest_settings();
            if let Some(v) = input.get("notify_overdue").and_then(|v| v.as_bool()) {
                st.notify_overdue = v;
            }
            engine.set_disk_suggest_settings(st.clone())?;
            Ok(json!({"ok": true, "settings": st}))
        }
        (Method::Post, "/api/disk/add") => {
            let r = engine.disk_add_at(
                std::path::Path::new(&s(input, "mount")?),
                &s(input, "pool")?,
                &s(input, "label")?,
                &opt(input, "place").unwrap_or_default(),
            )?;
            service.request_sync();
            service.suggest_disks(engine);
            Ok(serde_json::to_value(r)?)
        }
        (Method::Post, "/api/disk/check") => {
            let full = input.get("full").and_then(|c| c.as_bool()).unwrap_or(false);
            let r = engine.disk_check(&s(input, "label")?, full)?;
            service.request_sync();
            service.suggest_disks(engine);
            Ok(serde_json::to_value(r)?)
        }
        (Method::Post, "/api/disk/eject") => {
            let label = s(input, "label")?;
            let mount = engine.disk_eject(&label)?;
            service.suggest_disks(engine);
            Ok(json!({"ok": true, "label": label, "mount": mount, "safe_to_remove": true, "message": format!("{label}: index written and synced; safe to remove")}))
        }
        (Method::Post, "/api/disk/retire") => {
            let label = s(input, "label")?;
            let only_here = engine.disk_retire(&label)?;
            service.suggest_disks(engine);
            Ok(json!({"ok": true, "label": label, "retired": true, "objects_only_here": only_here}))
        }
        (Method::Get, "/api/strongroom") => Ok(json!({
            "strongrooms": engine.strongrooms().into_iter().map(|(n, m, u)| json!({"folder": n, "method": m, "unlocked_until": u, "keys": engine.strongroom_keys(&n).unwrap_or_default()})).collect::<Vec<_>>(),
            "conversions": engine.strongroom_conversions().into_iter().map(|(n, switched)| json!({"folder": n, "cleanup_only": switched})).collect::<Vec<_>>(),
        })),
        // The command line touched the security key (it made the new key
        // and its wrap); the conversion runs here, where the folder state is.
        (Method::Post, "/api/strongroom/convert") => {
            let folder = s(input, "folder")?;
            let id = varsto_core::ids::FolderId::from_hex(&s(input, "folder_id")?)?;
            let key = varsto_core::crypto::SecretKey::from_hex(&s(input, "key_hex")?)?;
            let info: varsto_core::strongroom::StrongroomInfo = serde_json::from_value(input.get("info").cloned().unwrap_or_default())?;
            let minutes = input.get("minutes").and_then(|v| v.as_u64()).unwrap_or(15).clamp(1, 24 * 60);
            let r = engine.convert_to_strongroom_with(&folder, &id, &key, info, minutes)?;
            let mut out = serde_json::to_value(r)?;
            if input.get("free").and_then(|v| v.as_bool()).unwrap_or(false) {
                let (freed, kept) = engine.free_folder(&folder)?;
                out["freed"] = json!(freed);
                out["kept"] = json!(kept);
            }
            service.request_sync();
            Ok(out)
        }
        // Re-key: the command line unlocked the folder and wrapped the new
        // key for every enrolled security key; the re-encryption runs here.
        (Method::Post, "/api/strongroom/rekey") => {
            let folder = s(input, "folder")?;
            let id = varsto_core::ids::FolderId::from_hex(&s(input, "folder_id")?)?;
            let key = varsto_core::crypto::SecretKey::from_hex(&s(input, "key_hex")?)?;
            let info: varsto_core::strongroom::StrongroomInfo = serde_json::from_value(input.get("info").cloned().unwrap_or_default())?;
            let minutes = input.get("minutes").and_then(|v| v.as_u64()).unwrap_or(15).clamp(1, 24 * 60);
            engine.unlock_strongroom_with_key(&folder, &s(input, "old_key_hex")?, minutes)?;
            let r = engine.rekey_strongroom_with(&folder, &id, &key, info, minutes)?;
            service.request_sync();
            Ok(serde_json::to_value(r)?)
        }
        (Method::Post, "/api/strongroom/add-key") => {
            let key: varsto_core::strongroom::EnrolledKey = serde_json::from_value(input.get("key").cloned().unwrap_or_default())?;
            let n = engine.add_strongroom_key_enrolled(&s(input, "folder")?, key)?;
            Ok(json!({"ok": true, "keys": n}))
        }
        (Method::Post, "/api/strongroom/remove-key") => {
            let gone = engine.remove_strongroom_key(&s(input, "folder")?, &s(input, "key")?)?;
            Ok(json!({"ok": true, "removed": gone.short()}))
        }
        (Method::Post, "/api/strongroom/unlock") => {
            let minutes = input.get("minutes").and_then(|v| v.as_u64()).unwrap_or(15).clamp(1, 24 * 60);
            engine.unlock_strongroom_with_key(&s(input, "folder")?, &s(input, "key_hex")?, minutes)?;
            service.request_sync();
            Ok(json!({"ok": true}))
        }
        (Method::Post, "/api/strongroom/lock") => {
            engine.lock_strongroom(&s(input, "folder")?)?;
            Ok(json!({"ok": true}))
        }
        (Method::Get, "/api/p2p") => {
            refresh_p2p_view(engine, service);
            Ok(json!({
            "config": engine.p2p_config(),
            "listen": service.p2p_listen,
            "peers": service.p2p_peers,
            "lan_peers": service.p2p_lan_peers,
            "chunks_from_peers": service.p2p_chunks,
            "bytes_from_peers": service.p2p_bytes,
            "nat": service.p2p_nat,
            "public": service.p2p_public,
            "reachable": service.p2p_reachable,
            "relays": service.p2p_relays,
            "paths": service.p2p_paths,
            "rendezvous": rendezvous_json(&engine.p2p_config(), &service.p2p_rendezvous),
            "cert_sha256": service.p2p_cert_sha256,
            "portmap": service.p2p_portmap,
            "portmap_text": service.p2p_portmap.describe(),
            }))
        }
        (Method::Post, "/api/p2p") => {
            let mut c = engine.p2p_config();
            let was = (c.enabled, c.port, c.public_addrs.clone(), c.stun.clone());
            if let Some(en) = input.get("enabled").and_then(|v| v.as_bool()) {
                c.enabled = en;
                c.user_disabled = !en;
            }
            if let Some(p) = input.get("port").and_then(|v| v.as_u64()) {
                c.port = p as u16;
            }
            if let Some(pubs) = input.get("public_addrs").and_then(|v| v.as_str()) {
                c.public_addrs = pubs.split(',').filter_map(|a| a.trim().parse().ok()).collect();
            }
            if let Some(stun) = input.get("stun").and_then(|v| v.as_str()) {
                // An empty field disables STUN on purpose.
                c.stun = stun.split(',').map(|a| a.trim().to_string()).filter(|a| !a.is_empty()).collect();
            }
            // Router port mapping takes effect at once (the service's loop
            // reads the setting every half second).
            if let Some(pm) = input.get("port_mapping").and_then(|v| v.as_bool()) {
                c.port_mapping = pm;
            }
            apply_rendezvous_input(&mut c, input)?;
            let enabled = c.enabled;
            let same_settings = was.1 == c.port && was.2 == c.public_addrs && was.3 == c.stun;
            engine.set_p2p_config(c)?;
            if enabled {
                engine.p2p_identity()?;
            }
            // Turning it on or off takes effect within a second; a new
            // port, address or STUN list when the service starts again.
            let note = if same_settings || !was.0 || !enabled {
                if enabled { "peer-to-peer is on" } else { "peer-to-peer is off" }
            } else {
                "saved; the new port, addresses or STUN servers apply when the background service starts again"
            };
            Ok(json!({"ok": true, "applied": same_settings || !was.0 || !enabled, "note": note}))
        }
        (Method::Get, "/api/policy") => Ok(json!({
            "policies": engine.folders().into_iter().map(|(r, _)| json!({"folder": r.name, "policy": r.effective_policy(), "default": r.policy.is_none(), "text": r.effective_policy().map(|p| p.describe())})).collect::<Vec<_>>(),
            "reports": engine.policy_check()?,
        })),
        (Method::Post, "/api/policy") => {
            let folder = s(input, "folder")?;
            if input.get("clear").and_then(|c| c.as_bool()).unwrap_or(false) {
                engine.set_policy(&folder, None)?;
            } else {
                let mut policy = varsto_core::policy::Policy {
                    min_copies: input.get("min_copies").and_then(|v| v.as_u64()).unwrap_or(0) as u32,
                    verified_within_days: input.get("verified_within_days").and_then(|v| v.as_u64()).filter(|d| *d > 0).map(|d| d as u32),
                    ..Default::default()
                };
                if let Some(obj) = input.get("places").and_then(|p| p.as_object()) {
                    for (k, v) in obj {
                        if let Some(n) = v.as_u64().filter(|n| *n > 0) {
                            policy.min_per_place.insert(k.clone(), n as u32);
                        }
                    }
                }
                engine.set_policy(&folder, Some(policy))?;
            }
            service.request_sync();
            Ok(json!({"ok": true}))
        }
        (Method::Post, "/api/mkdir") => {
            engine.mkdir(&s(input, "folder")?, &s(input, "path")?)?;
            Ok(json!({"ok": true}))
        }
        // New files only: nothing is overwritten.
        (Method::Post, "/api/write") => Ok(serde_json::to_value(engine.create_file(
            &s(input, "folder")?,
            &s(input, "path")?,
            s(input, "text")?.as_bytes(),
        )?)?),
        (Method::Post, "/api/move") => Ok(serde_json::to_value(engine.move_file(
            &s(input, "folder")?,
            &s(input, "from")?,
            &s(input, "to")?,
        )?)?),
        // File analyses (`engine::notes`): what a file contains, recorded by the user.
        (Method::Get, "/api/analysis") => {
            let folder = query_param(query, "folder")
                .ok_or_else(|| anyhow!("folder query parameter required"))?;
            let path = query_param(query, "path")
                .ok_or_else(|| anyhow!("path query parameter required"))?;
            Ok(json!({"analysis": engine.analysis(&folder, &path)?}))
        }
        (Method::Get, "/api/analyses") => {
            let folder = query_param(query, "folder")
                .ok_or_else(|| anyhow!("folder query parameter required"))?;
            Ok(serde_json::to_value(engine.analyses(&folder)?)?)
        }
        (Method::Post, "/api/analysis") => {
            let text = input
                .get("analysis")
                .and_then(|v| v.as_str())
                .ok_or_else(|| anyhow!("missing field analysis"))?;
            Ok(serde_json::to_value(engine.set_analysis(
                &s(input, "folder")?,
                &s(input, "path")?,
                text,
                &str_list(input, "tags"),
                opt(input, "by").as_deref(),
            )?)?)
        }
        (Method::Post, "/api/analysis/clear") => Ok(json!({
            "cleared": engine.clear_analysis(&s(input, "folder")?, &s(input, "path")?)?
        })),
        (Method::Post, "/api/analysis/search") => {
            let query = input.get("query").and_then(|v| v.as_str()).unwrap_or("");
            Ok(serde_json::to_value(engine.search_analyses(
                &s(input, "folder")?,
                query,
                &str_list(input, "tags"),
            )?)?)
        }
        (Method::Get, "/api/advice") => {
            let idle_days = query_param(query, "idle_days")
                .and_then(|d| d.parse().ok())
                .unwrap_or(90);
            let mut a = engine.placement_advice(idle_days, varsto_core::util::now_utc())?;
            if let Some(f) = query_param(query, "folder") {
                a.idle_files.retain(|x| x.folder == f);
                a.folders.retain(|x| x.folder == f);
                a.suggestions.retain(|x| x.folder == f);
            }
            Ok(serde_json::to_value(a)?)
        }
        (Method::Post, "/api/advice/apply") => {
            let idle_days = input.get("idle_days").and_then(|v| v.as_i64()).unwrap_or(90);
            let r = engine.apply_suggestion(&s(input, "id")?, idle_days)?;
            service.folders_changed = true;
            Ok(serde_json::to_value(r)?)
        }
        // Data placement: where each folder is written, moving blocks, disk groups.
        (Method::Get, "/api/placement") => {
            let mut out = Vec::new();
            for (r, _) in engine.folders() {
                out.push(serde_json::to_value(engine.placement(r.folder_id.as_str())?)?);
            }
            Ok(json!({
                "folders": out,
                "storages": engine.storages().iter().map(|s| json!({
                    "name": s.name(), "place": s.place(), "cold": s.is_cold(), "carrier": s.is_carrier(),
                })).collect::<Vec<_>>(),
            }))
        }
        (Method::Post, "/api/placement") => {
            let folder = s(input, "folder")?;
            let storages = string_list(input, "storages");
            let places = string_list(input, "places");
            let every = input.get("every").and_then(|v| v.as_bool()).unwrap_or(false);
            let info = if every || (storages.is_empty() && places.is_empty()) {
                engine.set_placement(&folder, None)?
            } else {
                engine.set_placement(
                    &folder,
                    Some(varsto_core::placement::Placement {
                        storages,
                        places,
                        ..Default::default()
                    }),
                )?
            };
            service.request_sync();
            Ok(serde_json::to_value(info)?)
        }
        (Method::Post, "/api/data/move") => {
            let req = varsto_core::placement::MoveRequest {
                folder: s(input, "folder")?,
                from: s(input, "from")?,
                to: s(input, "to")?,
                idle_days: input.get("idle_days").and_then(|v| v.as_i64()),
                dry_run: input.get("dry_run").and_then(|v| v.as_bool()).unwrap_or(false),
                confirm_cold_read: input
                    .get("confirm_cold_read")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false),
            };
            let r = engine.move_data(&req)?;
            if !req.dry_run {
                service.request_sync();
            }
            Ok(serde_json::to_value(r)?)
        }
        // Staged moves to disk pools: the open jobs, and pause/resume/cancel.
        (Method::Get, "/api/moves") => Ok(json!({"jobs": engine.move_jobs()})),
        (Method::Post, "/api/move/state") => {
            use varsto_core::staged_move::JobState;
            let state = match s(input, "action")?.as_str() {
                "pause" => JobState::Paused,
                "resume" => JobState::Open,
                "cancel" => JobState::Cancelled,
                other => bail!("unknown action {other}: use pause, resume or cancel"),
            };
            let job = engine.move_job_set_state(&s(input, "id")?, state)?;
            service.move_jobs = engine.move_jobs();
            service.move_jobs.retain(|j| j.state.is_open() || j.state == JobState::Paused);
            service.suggest_disks(engine);
            Ok(json!({"ok": true, "job": job}))
        }
        (Method::Get, "/api/disk/groups") => Ok(serde_json::to_value(engine.disk_groups()?)?),
        (Method::Post, "/api/disk/group") => {
            let copies = input
                .get("copies")
                .and_then(|c| c.as_u64().or_else(|| c.as_str()?.trim().parse().ok()))
                .ok_or_else(|| anyhow!("copies is required"))?;
            engine.set_pool_copies(&s(input, "pool")?, copies.min(16) as u32)?;
            Ok(serde_json::to_value(engine.disk_groups()?)?)
        }
        (Method::Post, "/api/disk/place") => {
            engine.set_disk_place(&s(input, "label")?, &opt(input, "place").unwrap_or_default())?;
            Ok(serde_json::to_value(engine.disk_groups()?)?)
        }
        (Method::Get, "/api/data/locations") => Ok(serde_json::to_value(engine.data_locations()?)?),
        // Every storage of the vault: configured here or only known from other devices.
        (Method::Get, "/api/storage/known") => {
            Ok(serde_json::to_value(engine.storage_directory()?)?)
        }
        // Giving a storage to another device (`varsto storage share|request|approve`).
        // Answers carry words and names, never a secret.
        (Method::Get, "/api/storage/share") => Ok(serde_json::to_value(
            engine.storage_share_overview(query_param(query, "all").is_some())?,
        )?),
        (Method::Post, "/api/storage/share/request") => Ok(serde_json::to_value(
            engine.storage_request(
                &s(input, "storage")?,
                opt(input, "from").as_deref().filter(|f| !f.is_empty()),
                input.get("valid_secs").and_then(|v| v.as_i64()),
                input.get("refresh").and_then(|v| v.as_bool()).unwrap_or(false),
            )?,
        )?),
        (Method::Post, "/api/storage/share/request/cancel") => {
            Ok(serde_json::to_value(engine.storage_request_cancel(&s(input, "id")?)?)?)
        }
        // approve: true with the six words typed from the asking device; false declines.
        (Method::Post, "/api/storage/share/answer") => {
            let id = s(input, "id")?;
            // Only a real boolean answers: a decline marks the request id answered
            // for good, so a missing or mistyped field must never count as one.
            let approve = match input.get("approve") {
                Some(Value::Bool(b)) => *b,
                _ => bail!("\"approve\" must be true (with the typed words) or false (decline)"),
            };
            if approve {
                // The words the person typed from the asking device's screen; the
                // engine compares them. The page is never given the expected words.
                let words = opt(input, "words").unwrap_or_default();
                if words.trim().is_empty() {
                    bail!("type the six words the asking device shows");
                }
                Ok(serde_json::to_value(engine.storage_approve(&id, &words)?)?)
            } else {
                Ok(serde_json::to_value(engine.storage_deny(&id)?)?)
            }
        }
        (Method::Post, "/api/storage/share/invite") => Ok(serde_json::to_value(
            engine.storage_invite(
                &s(input, "storage")?,
                &s(input, "to")?,
                input.get("valid_secs").and_then(|v| v.as_i64()),
            )?,
        )?),
        (Method::Post, "/api/storage/share/invite/cancel") => {
            engine.storage_invite_cancel(&s(input, "id")?)?;
            Ok(json!({"ok": true}))
        }
        (Method::Post, "/api/storage/share/invite/accept") => {
            Ok(serde_json::to_value(engine.storage_invite_accept(&s(input, "id")?)?)?)
        }
        (Method::Post, "/api/storage/share/invite/decline") => {
            engine.storage_invite_decline(&s(input, "id")?)?;
            Ok(json!({"ok": true}))
        }
        // The user replaced the credentials of a storage at the provider after a
        // device was removed: clear its mark (`varsto storage mark-rotated`).
        (Method::Post, "/api/storage/mark-rotated") => {
            engine.mark_credentials_rotated(&s(input, "name")?)?;
            Ok(json!({"ok": true, "credentials_to_rotate": engine.credentials_to_rotate()}))
        }
        (Method::Get, "/api/storage/costs") => Ok(serde_json::to_value(engine.storage_estimates()?)?),
        (Method::Post, "/api/storage/price") => {
            let name = s(input, "name")?;
            let num = |k: &str| input.get(k).and_then(|v| v.as_f64().or_else(|| v.as_str().and_then(|t| t.trim().parse().ok())));
            if input.get("clear").and_then(|c| c.as_bool()).unwrap_or(false) {
                engine.set_storage_price(&name, None)?;
            } else {
                engine.set_storage_price(
                    &name,
                    Some(varsto_core::price::StoragePrice {
                        storage_per_gb_month: num("gb_month"),
                        egress_per_gb: num("egress"),
                        retrieval_per_gb: num("retrieval"),
                        minimum_storage_days: num("min_days").map(|d| d as u32),
                        currency: opt(input, "currency").unwrap_or_default(),
                        source: String::new(),
                    }),
                )?;
            }
            Ok(json!({"ok": true, "price": engine.storage_price(&name)}))
        }
        // Forwarding other devices' blocks to this device's storages (section 70).
        (Method::Get, "/api/forward") => Ok(serde_json::to_value(engine.forward_status())?),
        (Method::Post, "/api/forward") => {
            if let Some(on) = input.get("enabled").and_then(|v| v.as_bool()) {
                engine.set_forwarding(on)?;
            }
            service.forward = Some(engine.forward_status());
            Ok(serde_json::to_value(engine.forward_status())?)
        }
        (Method::Post, "/api/forward/run") => {
            let r = engine.forward(&varsto_core::engine::ForwardOptions::manual())?;
            service.forward = Some(engine.forward_status());
            Ok(serde_json::to_value(r)?)
        }
        // Letters sealed to this device, or sent from it (messages).
        (Method::Get, "/api/messages/contacts") => {
            Ok(serde_json::to_value(engine.message_contacts()?)?)
        }
        (Method::Get, "/api/messages") => {
            if let Some(id) = query_param(query, "id") {
                Ok(serde_json::to_value(engine.message_show(&id)?)?)
            } else {
                Ok(serde_json::to_value(engine.message_list()?)?)
            }
        }
        (Method::Post, "/api/messages") => Ok(serde_json::to_value(engine.message_send(
            &s(input, "to")?,
            &s(input, "text")?,
        )?)?),
        (Method::Post, "/api/messages/delete") => {
            Ok(serde_json::to_value(engine.message_delete(&s(input, "id")?)?)?)
        }
        // The mailbox for offline pool disks (section 78).
        (Method::Get, "/api/mailbox") => Ok(serde_json::to_value(engine.mailbox_status())?),
        (Method::Post, "/api/mailbox") => {
            let mut s = engine.mailbox_settings();
            if let Some(on) = input.get("enabled").and_then(|v| v.as_bool()) {
                s.enabled = on;
            }
            match input.get("keep_free") {
                Some(Value::Array(list)) => {
                    s.keep_free = list
                        .iter()
                        .filter_map(|v| v.as_str())
                        .filter(|v| !v.trim().is_empty())
                        .map(varsto_core::freespace::MinFree::parse)
                        .collect::<Result<_>>()?;
                }
                Some(Value::String(one)) if one.trim().is_empty() || one == "default" => {
                    s.keep_free.clear();
                }
                Some(Value::String(one)) => {
                    s.keep_free = vec![varsto_core::freespace::MinFree::parse(one)?];
                }
                _ => {}
            }
            engine.set_mailbox_settings(s)?;
            service.mailbox = Some(engine.mailbox_status());
            Ok(serde_json::to_value(engine.mailbox_status())?)
        }
        (Method::Post, "/api/mailbox/run") => {
            let r = engine.mailbox_run(&varsto_core::engine::MailboxOptions::manual())?;
            service.mailbox = Some(engine.mailbox_status());
            Ok(serde_json::to_value(r)?)
        }
        (Method::Get, "/api/verify") => Ok(serde_json::to_value(engine.verify_status())?),
        (Method::Post, "/api/verify") => {
            let mut sched = engine.verify_schedule().clone();
            if let Some(v) = input.get("enabled").and_then(|v| v.as_bool()) {
                sched.enabled = v;
            }
            if let Some(v) = input.get("interval_hours").and_then(|v| v.as_u64()) {
                sched.interval_hours = v as u32;
            }
            if let Some(v) = input.get("max_mib").and_then(|v| v.as_u64()) {
                sched.max_bytes = v.saturating_mul(1024 * 1024);
            }
            if let Some(v) = input.get("max_blocks").and_then(|v| v.as_u64()) {
                sched.max_blocks = v;
            }
            engine.set_verify_schedule(sched)?;
            service.auto_verify = Some(engine.verify_status());
            Ok(serde_json::to_value(engine.verify_status())?)
        }
        (Method::Post, "/api/verify/run") => {
            let r = engine.auto_verify()?;
            service.auto_verify = Some(engine.verify_status());
            service.repair_if_due(engine);
            if let Ok(reps) = engine.policy_check() {
                service.record_policies(reps);
            }
            Ok(json!({"report": r, "status": engine.verify_status()}))
        }
        (Method::Get, "/api/restic") => {
            let quick = varsto_core::engine::CheckOptions {
                quick: true,
                ..Default::default()
            };
            let c = engine.restic_check(&quick);
            varsto_core::restic::status_value(engine.home(), Some(c))
        }
        (Method::Post, "/api/restic/setup") => {
            let cfg: varsto_core::restic::ResticConfig = serde_json::from_value(
                input
                    .get("config")
                    .cloned()
                    .ok_or_else(|| anyhow!("config missing"))?,
            )?;
            let names: Option<Vec<String>> =
                serde_json::from_value(input.get("folders").cloned().unwrap_or(Value::Null))?;
            let mv = input.get("move").and_then(|v| v.as_bool()).unwrap_or(false);
            let r = engine.restic_setup(cfg, names.as_deref(), mv)?;
            service.folders_changed = true;
            service.request_sync();
            Ok(serde_json::to_value(r)?)
        }
        (Method::Post, "/api/restic/hold") => {
            // Taken while this request holds the engine: no sync of the
            // mirror is under way once it answers.
            let token = opt(input, "token").ok_or_else(|| anyhow!("token missing"))?;
            let pid = input
                .get("pid")
                .and_then(|v| v.as_u64())
                .ok_or_else(|| anyhow!("pid missing"))? as u32;
            Ok(json!({"held": engine.restic_hold(&token, pid)?}))
        }
        (Method::Post, "/api/restic/check") => {
            let opts: varsto_core::engine::CheckOptions = serde_json::from_value(input.clone())?;
            Ok(serde_json::to_value(engine.restic_check(&opts)?)?)
        }
        (Method::Get, "/api/scrub") => Ok(serde_json::to_value(engine.scrub_status())?),
        (Method::Post, "/api/scrub") => {
            let mut sched = engine.scrub_schedule().clone();
            let num = |k: &str| input.get(k).and_then(|v| v.as_u64());
            if let Some(v) = input.get("enabled").and_then(|v| v.as_bool()) {
                sched.enabled = v;
            }
            if let Some(v) = num("interval_hours") {
                sched.interval_hours = v as u32;
            }
            if let Some(v) = num("scrub_days") {
                sched.scrub_days = v as u32;
            }
            if let Some(v) = num("local_mib") {
                sched.max_local_bytes = v.saturating_mul(1024 * 1024);
            }
            if let Some(v) = num("remote_mib") {
                sched.max_remote_bytes = v.saturating_mul(1024 * 1024);
            }
            engine.set_scrub_schedule(sched)?;
            // {"cold": {"deep": true}} with "confirm_cold_read": true.
            if let Some(cold) = input.get("cold").and_then(|c| c.as_object()) {
                let confirmed = input
                    .get("confirm_cold_read")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                for (name, on) in cold {
                    engine.set_scrub_cold(name, on.as_bool().unwrap_or(false), confirmed)?;
                }
            }
            service.scrub = Some(engine.scrub_status());
            Ok(serde_json::to_value(engine.scrub_status())?)
        }
        (Method::Post, "/api/scrub/run") => {
            let flag = |k: &str| input.get(k).and_then(|v| v.as_bool()).unwrap_or(false);
            let opts = varsto_core::engine::ScrubOptions {
                storages: input
                    .get("storages")
                    .and_then(|v| v.as_array())
                    .map(|a| {
                        a.iter()
                            .filter_map(|x| x.as_str().map(str::to_string))
                            .collect()
                    })
                    .unwrap_or_default(),
                local: flag("local"),
                full: flag("full"),
                include_cold: flag("include_cold") && flag("confirm_cold_read"),
                scheduled: false,
            };
            let r = engine.scrub(&opts)?;
            service.scrub = Some(engine.scrub_status());
            service.repair_if_due(engine);
            Ok(json!({"report": r, "status": engine.scrub_status()}))
        }
        (Method::Post, "/api/paths") => {
            // Finder and other file managers: act on absolute paths, one result each.
            let action = s(input, "action")?;
            let paths: Vec<String> = input
                .get("paths")
                .and_then(|p| p.as_array())
                .map(|a| a.iter().filter_map(|v| v.as_str().map(str::to_string)).collect())
                .unwrap_or_default();
            // One ledger batch for the whole selection.
            let results = crate::filemanager::act(engine, &action, paths)?;
            Ok(json!({"results": results}))
        }
        (Method::Post, "/api/free") => {
            // Without a path: every fetched file of the folder.
            match opt(input, "path") {
                Some(p) => {
                    engine.free_file(&s(input, "folder")?, &p)?;
                    Ok(json!({"ok": true}))
                }
                None => {
                    let (freed, kept) = engine.free_folder(&s(input, "folder")?)?;
                    Ok(json!({"ok": true, "freed": freed, "kept": kept}))
                }
            }
        }
        (Method::Post, "/api/folder/safety") => {
            let action = s(input, "action")?;
            let out = folder_safety_action(engine, input)?;
            if action != "pending" {
                service.folders_changed = true;
                service.request_sync();
            }
            Ok(out)
        }
        (Method::Post, "/api/folder/network") => {
            // Whole (`network`: "any", "wifi", "default", "ssid:<names>", ...) or in
            // parts: `mobile` (bool), `wifi` ("any", "only", "except") and `ssids`
            // (an array of names, so that no name needs escaping).
            let folder = s(input, "folder")?;
            let ssids = match input.get("ssids") {
                None | Some(Value::Null) => None,
                Some(Value::Array(a)) => Some(
                    a.iter()
                        .map(|n| {
                            n.as_str()
                                .map(str::to_string)
                                .ok_or_else(|| anyhow!("ssids must be names (text)"))
                        })
                        .collect::<Result<Vec<_>>>()?,
                ),
                Some(_) => bail!("ssids must be a list of network names"),
            };
            let edit = varsto_core::conditions::RuleEdit {
                network: opt(input, "network"),
                mobile: input.get("mobile").and_then(|v| v.as_bool()),
                wifi: opt(input, "wifi"),
                ssids,
            };
            let rule = edit.apply(&engine.folder_network_of(&folder)?)?;
            let now = engine.set_folder_network(&folder, rule)?;
            service.request_sync();
            let (mode, names) = now.parts();
            Ok(json!({
                "ok": true,
                "network": now.setting(),
                "text": now.describe(),
                "mobile": now.mobile,
                "wifi": mode,
                "ssids": names,
            }))
        }
        (Method::Post, "/api/folder/min-free") => {
            let m = min_free_input(input)?;
            engine.set_folder_min_free(&s(input, "folder")?, m)?;
            // Space may be enough now: try what waits.
            service.request_sync();
            Ok(json!({"ok": true, "min_free": m.map(|m| m.setting())}))
        }
        (Method::Post, "/api/storage/min-free") => {
            let m = min_free_input(input)?;
            engine.set_storage_min_free(&s(input, "name")?, m)?;
            service.request_sync();
            Ok(json!({"ok": true, "min_free": m.map(|m| m.setting())}))
        }
        (Method::Post, "/api/selective") => {
            engine.set_selective(
                &s(input, "folder")?,
                input.get("on").and_then(|b| b.as_bool()).unwrap_or(true),
            )?;
            service.folders_changed = true;
            // Turned off: the next sync downloads the placeholders.
            service.request_sync();
            Ok(json!({"ok": true}))
        }
        (Method::Get, "/api/folder/ignore") => {
            let folder = query_param(query, "folder")
                .ok_or_else(|| anyhow!("folder query parameter required"))?;
            Ok(serde_json::to_value(engine.folder_ignore(&folder)?)?)
        }
        (Method::Post, "/api/folder/ignore") => {
            // `synced`: the root .varstoignore as text; `local`: this
            // device's own patterns. Either may be left out.
            let local = input.get("local").and_then(|v| v.as_array()).map(|a| {
                a.iter()
                    .filter_map(|p| p.as_str())
                    .map(str::trim_end)
                    .filter(|p| !p.trim().is_empty())
                    .map(str::to_string)
                    .collect::<Vec<_>>()
            });
            let synced = opt(input, "synced");
            engine.set_folder_ignore(&s(input, "folder")?, synced.as_deref(), local)?;
            service.request_sync();
            Ok(json!({"ok": true}))
        }
        (Method::Post, "/api/folder/check-ignore") => {
            // A preview: the texts being edited stand for the saved rules.
            let local: Option<Vec<String>> =
                input.get("local").and_then(|v| v.as_array()).map(|a| {
                    a.iter()
                        .filter_map(|p| p.as_str().map(str::to_string))
                        .collect()
                });
            Ok(serde_json::to_value(engine.check_ignore(
                &s(input, "folder")?,
                &s(input, "path")?,
                opt(input, "synced").as_deref(),
                local.as_deref(),
            )?)?)
        }
        (Method::Get, "/api/folder/settings") => {
            let folder = query_param(query, "folder")
                .ok_or_else(|| anyhow!("folder query parameter required"))?;
            Ok(json!({
                "settings": engine.folder_settings(&folder)?,
                "caps": engine.meta_caps(),
            }))
        }
        (Method::Post, "/api/folder/settings") => {
            let folder = s(input, "folder")?;
            let mut st = engine.folder_settings(&folder)?;
            let flag = |k: &str, cur: bool| input.get(k).and_then(|v| v.as_bool()).unwrap_or(cur);
            st.permissions = flag("permissions", st.permissions);
            st.symlinks = flag("symlinks", st.symlinks);
            st.xattrs = flag("xattrs", st.xattrs);
            st.ownership = flag("ownership", st.ownership);
            engine.set_folder_settings(&folder, st)?;
            service.request_sync();
            Ok(json!({"ok": true, "settings": st}))
        }
        (Method::Get, "/api/dupes") => {
            let folder = query_param(query, "folder")
                .ok_or_else(|| anyhow!("folder query parameter required"))?;
            Ok(serde_json::to_value(engine.dupes(&folder)?)?)
        }
        _ => Err(anyhow!("unknown API endpoint {path}")),
    }
    .with_context(|| path.to_string())
}

pub(crate) use f3_api::{grant_joined, PairGrant};

/// Folder membership of storage format 3 in the local API (work package
/// 8b): requests, approval, roles, removal, recovery copies and the pairing
/// question.
mod f3_api {
    use super::*;

    pub use real::*;

    mod real {
        use super::*;
        use std::sync::{Condvar, Mutex as StdMutex};
        use varsto_core::pair::v3::Joiner;

        /// The folders-changed event and a sync request: other devices
        /// fetch the new records at once.
        fn changed(service: &mut ServiceState, folder: &str, what: &str) {
            service.request_sync();
            varsto_core::events::publish("folder.changed", json!({"folder": folder, "what": what}));
        }

        pub fn route(
            engine: &mut Engine,
            service: &mut ServiceState,
            method: Method,
            path: &str,
            query: &str,
            input: &Value,
        ) -> Result<Value> {
            match (method, path) {
                (Method::Get, "/api/folder/requests") => {
                    let folder = query_param(query, "folder");
                    Ok(json!({ "requests": engine.f3_requests(folder.as_deref())? }))
                }
                (Method::Post, "/api/folder/request") => {
                    let role = opt(input, "role").unwrap_or_else(|| "editor".into());
                    let r = engine.f3_folder_request(&s(input, "folder")?, &role)?;
                    changed(service, &r.folder_id, "request");
                    Ok(serde_json::to_value(r)?)
                }
                (Method::Post, "/api/folder/approve") => {
                    // The person compared the six words with the requesting
                    // device; a call that does not say so grants nothing.
                    if input.get("fingerprint_confirmed").and_then(|v| v.as_bool()) != Some(true) {
                        bail!("approving needs \"fingerprint_confirmed\": true, after the six words were compared with the requesting device");
                    }
                    let m = engine.f3_approve(
                        &s(input, "folder")?,
                        &s(input, "device")?,
                        opt(input, "role").as_deref(),
                        opt(input, "fingerprint").as_deref(),
                    )?;
                    changed(service, &m.folder_id, "approve");
                    Ok(serde_json::to_value(m)?)
                }
                (Method::Post, "/api/folder/deny") => {
                    let m = engine.f3_deny(&s(input, "folder")?, &s(input, "device")?)?;
                    changed(service, &m.folder_id, "deny");
                    Ok(serde_json::to_value(m)?)
                }
                (Method::Get, "/api/folder/members") => match query_param(query, "folder") {
                    Some(folder) => Ok(serde_json::to_value(engine.f3_members(&folder)?)?),
                    // No folder named: every folder of the membership records.
                    None => Ok(json!({ "folders": engine.f3_folders()? })),
                },
                (Method::Post, "/api/folder/role") => {
                    let m = engine.f3_set_role(
                        &s(input, "folder")?,
                        &s(input, "device")?,
                        &s(input, "role")?,
                    )?;
                    changed(service, &m.folder_id, "role");
                    Ok(serde_json::to_value(m)?)
                }
                (Method::Post, "/api/folder/resolve-epoch") => {
                    let epoch = input
                        .get("epoch")
                        .and_then(|e| e.as_u64())
                        .and_then(|e| u32::try_from(e).ok())
                        .ok_or_else(|| anyhow!("missing field epoch"))?;
                    let m =
                        engine.f3_resolve_epoch(&s(input, "folder")?, epoch, &s(input, "keep")?)?;
                    changed(service, &m.folder_id, "resolve-epoch");
                    Ok(serde_json::to_value(m)?)
                }
                (Method::Get, "/api/recovery/escrow") => {
                    Ok(json!({ "missing": engine.f3_missing_escrows()? }))
                }
                (Method::Post, "/api/recovery/escrow") => {
                    let words = s(input, "words")?;
                    varsto_core::logging::register_secret(&words);
                    let k1 = varsto_core::membership3::RecoveryKey::from_words(&words)?;
                    let written = engine.f3_write_escrows(opt(input, "folder").as_deref(), &k1)?;
                    if !written.is_empty() {
                        changed(service, "", "escrow");
                    }
                    Ok(json!({ "written": written }))
                }
                (Method::Post, "/api/pair/answer") => answer_pair(engine, service, input),
                _ => bail!("unknown route {path}"),
            }
        }

        /// Remove a device from a folder: a new folder epoch. The call must
        /// say it was confirmed.
        pub fn remove_device(
            engine: &mut Engine,
            service: &mut ServiceState,
            input: &Value,
        ) -> Result<Value> {
            if input.get("confirm").and_then(|v| v.as_bool()) != Some(true) {
                bail!("removing a device from a folder needs \"confirm\": true; it starts a new folder epoch and the device keeps what it already read");
            }
            let name = opt(input, "folder")
                .or_else(|| opt(input, "name"))
                .ok_or_else(|| anyhow!("missing field folder"))?;
            let r = engine.f3_remove(&name, &s(input, "device")?, None)?;
            changed(service, &r.folder_id, "remove");
            Ok(serde_json::to_value(r)?)
        }

        // ----- pairing: the offering device asks its person --------------

        /// The joining device waiting for the person at this device.
        struct Gate {
            state: StdMutex<GateState>,
            cv: Condvar,
        }

        #[derive(Default)]
        struct GateState {
            ask: Option<Joiner>,
            answer: Option<bool>,
        }

        static GATE: StdMutex<Option<std::sync::Arc<Gate>>> = StdMutex::new(None);

        /// How long the person has to answer.
        const ANSWER_WITHIN: std::time::Duration = std::time::Duration::from_secs(300);

        fn gate() -> Option<std::sync::Arc<Gate>> {
            GATE.lock().unwrap_or_else(|e| e.into_inner()).clone()
        }

        /// Open a format-3 pairing offer: the joining device's name and
        /// six words are held for the page (`ask` in the status) until the
        /// person answers with `POST /api/pair/answer`; nothing is sent
        /// before.
        pub fn start_offer(e: &Engine) -> Result<varsto_core::pair::Offer> {
            let mut bundle = e.pairing_bundle()?;
            let key = varsto_core::crypto::SecretKey::from_hex(&e.export_vault_key()?)?;
            bundle.vault_key = String::new();
            let g = std::sync::Arc::new(Gate {
                state: StdMutex::new(GateState::default()),
                cv: Condvar::new(),
            });
            *GATE.lock().unwrap_or_else(|e| e.into_inner()) = Some(g.clone());
            let approve: varsto_core::pair::v3::Approve = std::sync::Arc::new(move |j: &Joiner| {
                let mut st = g.state.lock().unwrap_or_else(|e| e.into_inner());
                st.ask = Some(j.clone());
                st.answer = None;
                varsto_core::events::publish(
                    "pair.ask",
                    json!({"name": j.name, "fingerprint": j.fingerprint}),
                );
                // The person has five minutes to answer: tell their phone.
                crate::service::push_only(
                    varsto_core::notify::Category::Requests,
                    "Varsto pairing request",
                    &format!(
                        "{} asks to pair with this device. Open Varsto to answer.",
                        j.name
                    ),
                );
                let deadline = std::time::Instant::now() + ANSWER_WITHIN;
                let answer = loop {
                    if let Some(a) = st.answer {
                        break a;
                    }
                    let left = deadline.saturating_duration_since(std::time::Instant::now());
                    if left.is_zero() {
                        break false;
                    }
                    st =
                        g.cv.wait_timeout(st, left)
                            .unwrap_or_else(|e| e.into_inner())
                            .0;
                };
                st.ask = None;
                answer
            });
            // Registered at the rendezvous too (spec 83.9), in the
            // background; unit tests never reach a real one.
            let rendezvous = if cfg!(test) {
                None
            } else {
                varsto_core::rendezvous::configured(&e.p2p_config())
            };
            varsto_core::pair::Offer::start_v3_with(bundle, key, approve, rendezvous.as_deref())
        }

        /// The words of the joining device that waits for an answer (tests).
        #[cfg(test)]
        pub fn pending_words() -> Option<String> {
            let g = gate()?;
            let st = g.state.lock().unwrap_or_else(|e| e.into_inner());
            st.ask.as_ref().map(|a| a.fingerprint.clone())
        }

        /// What the pairing dialog shows: the joining device's name and
        /// words, and the folders this device owns (to tick).
        pub fn add_pair_ask(v: &mut Value, engine: Option<&mut Engine>) {
            let Some(g) = gate() else { return };
            let ask = g
                .state
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .ask
                .clone();
            let Some(j) = ask else { return };
            // From this device's copy of the records: the page asks every
            // second, and the pairing must not wait on a storage.
            let folders: Vec<Value> = engine
                .and_then(|e| e.f3_folders_local().ok())
                .unwrap_or_default()
                .into_iter()
                .filter(|f| f.your_role.as_deref() == Some("owner"))
                .map(|f| json!({"id": f.folder_id, "name": f.folder}))
                .collect();
            // The words are not sent to the page: the person types the ones the
            // joining device shows and `answer_pair` compares them.
            v["ask"] = json!({"name": j.name, "folders": folders});
        }

        /// The person's answer: with `allow`, the vault key is sent;
        /// without, the joining device is declined. The grants for the
        /// ticked folders (by default none) are not made here: they wait
        /// until the joining device is in (`grant_joined`).
        fn answer_pair(
            engine: &mut Engine,
            service: &mut ServiceState,
            input: &Value,
        ) -> Result<Value> {
            let g = gate().ok_or_else(|| anyhow!("no pairing offer is open"))?;
            let ask = g
                .state
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .ask
                .clone()
                .ok_or_else(|| anyhow!("no device is waiting for an answer"))?;
            let allow = input.get("allow").and_then(|v| v.as_bool()) == Some(true);
            let mut wanted = None;
            if allow {
                // The person must have typed the words the joining device
                // displays; they are compared here, not in the page.
                let typed = opt(input, "words").unwrap_or_default();
                if typed.trim().is_empty() {
                    bail!(
                        "type the six words the joining device shows; nothing is sent without them"
                    );
                }
                if !varsto_core::pair::v3::words_match(&ask.fingerprint, &typed) {
                    bail!("the words you typed are not the joining device's words; compare again");
                }
                let folders: Vec<String> = input
                    .get("folders")
                    .and_then(|f| f.as_array())
                    .map(|a| {
                        a.iter()
                            .filter_map(|x| x.as_str().map(str::to_string))
                            .collect()
                    })
                    .unwrap_or_default();
                if !folders.is_empty() {
                    let role = opt(input, "role").unwrap_or_else(|| "editor".into());
                    engine.f3_pair_check(&folders, &role)?;
                    wanted = Some(PairGrant {
                        joiner: ask,
                        folders,
                        role,
                        until: std::time::Instant::now() + GRANT_WITHIN,
                    });
                }
            }
            let pending = wanted.as_ref().map(|w| w.folders.clone());
            {
                let mut st = g.state.lock().unwrap_or_else(|e| e.into_inner());
                // The question timed out meanwhile: nothing was sent.
                if st.ask.is_none() {
                    bail!("no device is waiting for an answer");
                }
                st.answer = Some(allow);
                g.cv.notify_all();
            }
            if let Some(w) = wanted {
                service
                    .pair_grants
                    .retain(|p| p.joiner.signing_pub != w.joiner.signing_pub);
                service.pair_grants.push(w);
            }
            Ok(json!({"ok": true, "allowed": allow, "pending": pending.unwrap_or_default()}))
        }

        /// How long an approved joining device has to finish joining.
        const GRANT_WITHIN: std::time::Duration = std::time::Duration::from_secs(3600);

        /// Folders ticked at a pairing, waiting for the joining device.
        pub struct PairGrant {
            joiner: Joiner,
            folders: Vec<String>,
            role: String,
            until: std::time::Instant,
        }

        /// Make the grants of the pairings whose joining device is in by now
        /// (the service calls this with its check for new devices). One that
        /// does not finish joining in time gets none. Kept in memory: a
        /// restart of the service drops them, and the device then asks for
        /// its folders (`folder request`).
        pub fn grant_joined(engine: &mut Engine, service: &mut ServiceState) {
            let mut granted = false;
            service.pair_grants.retain(|p| {
                match engine.f3_pair_grants(
                    &p.joiner.signing_pub,
                    &p.joiner.kem_pub,
                    &p.folders,
                    &p.role,
                ) {
                    Ok(Some(_)) => {
                        granted = true;
                        return false;
                    }
                    Ok(None) => {}
                    Err(e) => log::warn!("pairing: folders not granted yet: {e:#}"),
                }
                let keep = std::time::Instant::now() < p.until;
                if !keep {
                    log::warn!(
                        "pairing: {} did not finish joining: no folders were granted",
                        p.joiner.name
                    );
                }
                keep
            });
            if granted {
                service.request_sync();
                varsto_core::events::publish("folder.changed", json!({"what": "pair-grant"}));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn standing_polls_answered_at_once_stay_out_of_the_debug_log() {
        use super::routine_poll;
        assert!(routine_poll("GET", "/api/state", 200, 0));
        assert!(routine_poll("GET", "/api/service/busy?held_ms=0", 200, 3));
        assert!(routine_poll("GET", "/api/thumbnails/wanted", 200, 1));
        // Slow, refused, changing or other requests are logged as before.
        assert!(!routine_poll("GET", "/api/state", 200, super::POLL_SLOW_MS));
        assert!(!routine_poll("GET", "/api/state", 503, 0));
        assert!(!routine_poll("POST", "/api/state", 200, 0));
        assert!(!routine_poll("GET", "/api/status", 200, 0));
        assert!(!routine_poll("GET", "/api/state/other", 200, 0));
    }

    #[test]
    fn phones_accept_only_s3_and_rclone_storages() {
        for k in ["s3", "rclone"] {
            assert!(super::storage_kind_allowed(k, true).is_ok());
        }
        for k in ["local-dir", "pool", "anything"] {
            assert!(super::storage_kind_allowed(k, true).is_err(), "{k}");
            assert!(super::storage_kind_allowed(k, false).is_ok(), "{k}");
        }
    }

    use super::*;

    /// The attach dialog's choices reach the mount: selective sync and the
    /// direction; a receive-only folder kept encrypted is refused before
    /// anything is attached.
    #[test]
    fn attaching_takes_selective_sync_and_the_direction() {
        let tmp = tempfile::tempdir().unwrap();
        let t = tmp.path();
        let storage = StorageSpec::LocalDir {
            name: "box".into(),
            path: t.join("box"),
            cold: false,
            carrier: false,
            place: String::new(),
            min_free: None,
        };
        std::fs::create_dir_all(t.join("box")).unwrap();
        let pass = "correct horse battery staple";
        let (mut a, key) = Engine::init(&t.join("a"), "phone", pass).unwrap();
        a.add_storage(storage.clone()).unwrap();
        a.add_folder("camera", &t.join("a-camera")).unwrap();
        a.add_folder("notes", &t.join("a-notes")).unwrap();
        a.sync(None).unwrap();
        let mut b = Engine::join(&t.join("b"), "laptop", pass, &key, storage).unwrap();
        // Content comes with an owner's approval of each folder.
        for f in ["camera", "notes"] {
            let req = b.f3_folder_request(f, "editor").unwrap();
            a.f3_approve(f, "laptop", None, Some(&req.fingerprint))
                .unwrap();
        }

        let refused = attach_request(
            &mut b,
            &json!({"name_or_id": "notes", "path": t.join("b-notes"), "plain": false, "mode": "receive-only"}),
        );
        assert!(refused.is_err());
        assert!(
            attach_request(&mut b, &json!({"name_or_id": "notes", "mode": "sideways"})).is_err()
        );

        attach_request(
            &mut b,
            &json!({"name_or_id": "camera", "path": t.join("b-camera"), "plain": true, "selective": true, "mode": "send-only"}),
        )
        .unwrap();
        attach_request(
            &mut b,
            &json!({"name_or_id": "notes", "path": t.join("b-notes"), "plain": true}),
        )
        .unwrap();
        let st = b.status().unwrap();
        let of = |n: &str| st.folders.iter().find(|f| f.name == n).unwrap();
        assert!(of("camera").selective);
        assert_eq!(of("camera").mode, varsto_core::vault::FolderMode::SendOnly);
        assert!(!of("notes").selective);
        assert_eq!(of("notes").mode, varsto_core::vault::FolderMode::Normal);
    }

    /// `/api/p2p` shows the paths of the peer table in use, not the copy the
    /// service took at the end of its last round: a sync run on request
    /// (the copy travels with the state it took out) reached a peer over a
    /// relay, and the page still said "unreachable".
    #[test]
    fn the_peers_page_shows_the_table_in_use() {
        let tmp = tempfile::tempdir().unwrap();
        let t = tmp.path();
        let storage = StorageSpec::LocalDir {
            name: "box".into(),
            path: t.join("box"),
            cold: false,
            carrier: false,
            place: String::new(),
            min_free: None,
        };
        std::fs::create_dir_all(t.join("box")).unwrap();
        let pass = "correct horse battery staple";
        let (mut a, key) = Engine::init(&t.join("a"), "laptop", pass).unwrap();
        a.add_storage(storage.clone()).unwrap();
        a.sync(None).unwrap();
        let mut b = Engine::join(&t.join("b"), "office", pass, &key, storage).unwrap();
        // The laptop's peer record (no listener: nothing is dialled here).
        a.p2p_identity().unwrap();
        let mut body = a.peer_body(17893);
        body.lan_addrs = vec!["127.0.0.1".parse().unwrap()];
        body.udp_local = Vec::new();
        a.publish_peer_body(&mut body).unwrap();
        b.p2p_identity().unwrap();
        b.refresh_devices().unwrap();
        let peers = b.p2p_peers_tcp().expect("a table with the laptop");
        b.set_peers(Some(std::sync::Arc::new(peers)));
        let live = b.p2p_paths_now().unwrap();
        let laptop = live.iter().find(|p| &p.device == a.device_id()).unwrap();
        assert_eq!(laptop.path, "untried");

        // The service's copy, from before the table learnt anything new.
        let mut sb = ServiceState::default();
        let mut stale = laptop.clone();
        stale.path = "unreachable".into();
        stale.tried = vec!["no route to try".into()];
        sb.p2p_paths = vec![stale];
        let v = api_unlocked(&mut b, &mut sb, Method::Get, "/api/p2p", "", &json!({})).unwrap();
        let shown: Vec<varsto_core::p2p::PeerStatus> =
            serde_json::from_value(v["paths"].clone()).unwrap();
        assert_eq!(shown, live, "{v}");
        assert_eq!(sb.p2p_paths, live, "the service's copy follows");
    }

    /// A device that joined with the vault words sees a folder's name and
    /// holds no key of it: the status row says so, whether it has asked and
    /// the six words, and the refusal to attach points at the page as well
    /// as at the command line.
    #[test]
    fn status_rows_say_whether_the_folder_key_is_held() {
        let tmp = tempfile::tempdir().unwrap();
        let t = tmp.path();
        let storage = StorageSpec::LocalDir {
            name: "box".into(),
            path: t.join("box"),
            cold: false,
            carrier: false,
            place: String::new(),
            min_free: None,
        };
        std::fs::create_dir_all(t.join("box")).unwrap();
        let pass = "correct horse battery staple";
        let (mut a, key) = Engine::init(&t.join("a"), "laptop", pass).unwrap();
        a.add_storage(storage.clone()).unwrap();
        a.add_folder("camera", &t.join("a-camera")).unwrap();
        a.sync(None).unwrap();
        let mut b = Engine::join(&t.join("b"), "phone", pass, &key, storage).unwrap();
        let mut sb = ServiceState::default();
        let row = |e: &mut Engine, s: &mut ServiceState| -> Value {
            let v = api_unlocked(e, s, Method::Get, "/api/status", "", &json!({})).unwrap();
            let rows = v["folders"].as_array().unwrap();
            rows.iter().find(|f| f["name"] == "camera").unwrap().clone()
        };

        // The owner holds the key; the other device sees the name only.
        let mut sa = ServiceState::default();
        let own = row(&mut a, &mut sa);
        assert_eq!(own["has_key"], true);
        assert_eq!(own["access"], "member");
        let before = row(&mut b, &mut sb);
        assert_eq!(before["has_key"], false);
        assert_eq!(before["access"], "none");
        let err = attach_request(
            &mut b,
            &json!({"name_or_id": "camera", "path": t.join("b-camera"), "plain": true}),
        )
        .unwrap_err();
        let msg = format!("{err:#}");
        assert!(msg.contains("holds no key of folder camera"), "{msg}");
        assert!(msg.contains("varsto folder request camera"), "{msg}");
        assert!(msg.contains("Request access"), "{msg}");

        // Asking changes the row and keeps the words the owner compares.
        let asked = f3_call(
            &mut b,
            &mut sb,
            Method::Post,
            "/api/folder/request",
            "",
            json!({"folder": before["folder_id"]}),
        )
        .unwrap();
        let waiting = row(&mut b, &mut sb);
        assert_eq!(waiting["has_key"], false);
        assert_eq!(waiting["access"], "requested");
        assert_eq!(waiting["access_words"], asked["fingerprint"]);

        // After the owner's approval and the next sync the key is held.
        a.f3_approve(
            "camera",
            "phone",
            None,
            Some(asked["fingerprint"].as_str().unwrap()),
        )
        .unwrap();
        b.sync(None).unwrap();
        let after = row(&mut b, &mut sb);
        assert_eq!(after["has_key"], true);
        assert_eq!(after["access"], "member");
    }

    /// A real server on a free port with a locked (engine-less) state.
    fn test_server() -> (u16, String, tempfile::TempDir) {
        let (port, token, tmp, _) = test_server_state();
        (port, token, tmp)
    }

    /// [`test_server`] and its state, for a test that holds it.
    fn test_server_state() -> (u16, String, tempfile::TempDir, Shared) {
        let tmp = tempfile::tempdir().unwrap();
        let (server, bound) = bind(0).unwrap();
        let token = random_hex();
        let state: Shared = Arc::new(Mutex::new(State {
            home: tmp.path().to_path_buf(),
            engine: None,
            token: token.clone(),
            bound: bound.clone(),
            traffic: Arc::default(),
            service: ServiceState::default(),
            pair: None,
            link: None,
            busy: None,
        }));
        let server = Arc::new(server);
        let kept = state.clone();
        std::thread::spawn(move || serve_arc(server, state));
        (
            bound.rsplit(':').next().unwrap().parse().unwrap(),
            token,
            tmp,
            kept,
        )
    }

    #[test]
    fn reads_are_answered_while_a_long_operation_holds_the_state() {
        let (port, token, _tmp, state) = test_server_state();
        let h = [("X-Varsto-Token", token.as_str())];
        // Once answered fresh, the service summary is kept.
        let (st, head, fresh) = raw(port, "GET", "/api/service", &h, "");
        assert_eq!(st, 200);
        assert!(!head.contains("x-varsto-stale"));
        // A sync (here: the test) holds the state for two seconds.
        let (held_tx, held_rx) = std::sync::mpsc::channel();
        let holder = {
            let state = state.clone();
            std::thread::spawn(move || {
                let _g = state.lock().unwrap();
                held_tx.send(()).unwrap();
                std::thread::sleep(std::time::Duration::from_secs(2));
            })
        };
        held_rx.recv().unwrap();
        let t = std::time::Instant::now();
        let (st, head, body) = raw(port, "GET", "/api/service", &h, "");
        let took = t.elapsed();
        assert_eq!(st, 200);
        assert!(
            took < std::time::Duration::from_millis(1000),
            "took {took:?}"
        );
        assert!(head.contains("x-varsto-stale: 1"), "{head}");
        assert!(head.contains("x-varsto-age-ms:"));
        let v: Value = serde_json::from_str(&body).unwrap();
        let f: Value = serde_json::from_str(&fresh).unwrap();
        assert_eq!(v["stale"], true);
        assert!(v["stale_ms"].as_u64().is_some());
        assert_eq!(v["running"], f["running"]);
        // Several reads at once do not queue behind each other either.
        let many: Vec<_> = (0..4)
            .map(|_| {
                let token = token.clone();
                std::thread::spawn(move || {
                    let t = std::time::Instant::now();
                    let h = [("X-Varsto-Token", token.as_str())];
                    let st = raw(port, "GET", "/api/service", &h, "").0;
                    (st, t.elapsed())
                })
            })
            .collect();
        for m in many {
            let (st, took) = m.join().unwrap();
            assert_eq!(st, 200);
            assert!(
                took < std::time::Duration::from_millis(1000),
                "took {took:?}"
            );
        }
        // The page's assets and the activity are not held up meanwhile.
        let t = std::time::Instant::now();
        assert_eq!(raw(port, "GET", "/app.js", &[], "").0, 200);
        assert_eq!(raw(port, "GET", "/api/activity?mine=1", &h, "").0, 200);
        assert!(t.elapsed() < std::time::Duration::from_millis(1000));
        holder.join().unwrap();
        // Free again: fresh.
        let (st, head, _) = raw(port, "GET", "/api/service", &h, "");
        assert_eq!(st, 200);
        assert!(!head.contains("x-varsto-stale"));
    }

    #[test]
    fn gopro_jobs_are_rows_and_the_settings_are_served() {
        let (port, token, tmp, _state) = test_server_state();
        let dir = tmp.path().join("state").join("gopro");
        std::fs::create_dir_all(&dir).unwrap();
        let job = json!({
            "id": "0123456789abcdef",
            "ssid": "GP12345678",
            "folder": "gopro-gp12345678",
            "free_min": "15%",
            "spool_dir": "/tmp/spool/0123456789abcdef",
            "folder_parent": "/tmp/folders",
            "created_utc": 1_790_000_000i64,
            "updated_utc": 1_790_000_100i64,
            "state": "downloading",
            "text": "Downloading 2 of 2 \u{b7} GX010002.MP4",
            "files": [
                {"dir": "100GOPRO", "name": "GX010001.MP4", "size": 1000, "mtime": 5, "path": "100GOPRO/GX010001.MP4", "status": "stored"},
                {"dir": "100GOPRO", "name": "GX010002.MP4", "size": 3000, "mtime": 6, "path": "100GOPRO/GX010002.MP4", "status": "pending", "got_bytes": 500},
            ],
            "blockers": ["GX010002.MP4 is not copied yet"],
        });
        std::fs::write(dir.join("0123456789abcdef.json"), job.to_string()).unwrap();
        let h = [("X-Varsto-Token", token.as_str())];
        assert_eq!(raw(port, "GET", "/api/gopro/settings", &[], "").0, 401);
        let (st, _, body) = raw(port, "GET", "/api/import/jobs", &h, "");
        assert_eq!(st, 200, "{body}");
        let v: Value = serde_json::from_str(&body).unwrap();
        let g = v["jobs"]
            .as_array()
            .unwrap()
            .iter()
            .find(|j| j["kind"] == "gopro")
            .expect("a gopro row")
            .clone();
        assert_eq!(g["id"], "gopro:0123456789abcdef");
        assert_eq!(g["unit"], "files");
        assert_eq!(
            (g["done"].as_u64(), g["total"].as_u64()),
            (Some(1), Some(2))
        );
        assert_eq!(
            (g["bytes_done"].as_u64(), g["bytes_total"].as_u64()),
            (Some(1500), Some(4000))
        );
        assert_eq!(g["current"], "GX010002.MP4");
        assert_eq!(g["actions"], json!(["pause", "retry", "remove"]));
        assert_eq!(g["gopro"]["erase"], "not_yet");
        assert_eq!(g["gopro"]["file_no"], 2);
        assert_eq!(g["gopro"]["blockers"][0], "GX010002.MP4 is not copied yet");
        assert!(v["platform"]["gopro"].is_boolean());
        assert!(v["gopro"]["camera_url"]
            .as_str()
            .unwrap()
            .starts_with("http://"));
        assert!(v["defaults"]["gopro_spool_dir"].is_string());
        // The settings are served on their own, and checked before they are queued.
        let (st, _, body) = raw(port, "GET", "/api/gopro/settings", &h, "");
        assert_eq!(st, 200, "{body}");
        assert_eq!(
            serde_json::from_str::<Value>(&body).unwrap()["connect_for_me"],
            false
        );
        let post = |path: &str, body: &str| raw(port, "POST", path, &h, body).0;
        assert_eq!(
            post("/api/gopro/settings", r#"{"base_url":"ftp://x"}"#),
            400
        );
        assert_eq!(post("/api/import/start", r#"{"kind":"gopro"}"#), 400);
        // What only a GoPro job can do.
        assert_eq!(
            post("/api/import/jobs/gopro%3A0123456789abcdef/explode", "{}"),
            404
        );
    }

    #[test]
    fn import_jobs_are_one_list_answered_without_the_state() {
        let (port, token, tmp, state) = test_server_state();
        let (hash, yid) = crate::import_jobs::tests::write_jobs(tmp.path());
        let h = [("X-Varsto-Token", token.as_str())];
        assert_eq!(raw(port, "GET", "/api/import/jobs", &[], "").0, 401);
        assert_eq!(raw(port, "POST", "/api/import/start", &[], "{}").0, 401);
        // A sync or an import holds the state: the list and the requests to
        // change it are answered at once all the same.
        let (held_tx, held_rx) = std::sync::mpsc::channel();
        let holder = {
            let state = state.clone();
            std::thread::spawn(move || {
                let _g = state.lock().unwrap();
                held_tx.send(()).unwrap();
                std::thread::sleep(std::time::Duration::from_secs(2));
            })
        };
        held_rx.recv().unwrap();
        let t = std::time::Instant::now();
        let (st, _, body) = raw(port, "GET", "/api/import/jobs", &h, "");
        assert!(t.elapsed() < std::time::Duration::from_millis(1000));
        assert_eq!(st, 200, "{body}");
        let v: Value = serde_json::from_str(&body).unwrap();
        let jobs = v["jobs"].as_array().unwrap();
        // One uniform shape for every kind.
        for j in jobs {
            for k in [
                "id",
                "kind",
                "folder",
                "title",
                "state",
                "done",
                "total",
                "bytes_done",
                "bytes_total",
                "current",
                "last_error",
                "actions",
                "finished",
                "failed",
            ] {
                assert!(j.get(k).is_some(), "{k} missing in {j}");
            }
        }
        let t = jobs.iter().find(|j| j["kind"] == "torrent").unwrap();
        assert_eq!(t["id"], format!("torrent:{hash}"));
        assert_eq!(t["state"], "downloading");
        assert_eq!(
            (t["done"].as_u64(), t["total"].as_u64()),
            (Some(2), Some(3))
        );
        assert_eq!(t["bytes_total"], 1000);
        assert_eq!(t["current"], "Example set/c.bin");
        assert_eq!(t["actions"], json!(["pause", "remove"]));
        let y = jobs.iter().find(|j| j["kind"] == "youtube").unwrap();
        assert_eq!(y["id"], format!("youtube:{yid}"));
        assert_eq!(y["unit"], "videos");
        assert_eq!(y["already_stored"], 1);
        assert_eq!(y["failed"].as_array().unwrap().len(), 2);
        assert_eq!(y["failed"][0]["reason"], "Private video");
        assert_eq!(y["actions"], json!(["pause", "retry", "remove"]));
        assert!(v["platform"]["mobile"].is_boolean());
        assert_eq!(v["defaults"]["rate"], "600K");
        assert_eq!(v["defaults"]["sleep"], "25-65");
        // An action is queued at once and shows on its row meanwhile.
        let (st, _, body) = raw(
            port,
            "POST",
            &format!("/api/import/jobs/youtube%3A{yid}/pause"),
            &h,
            "{}",
        );
        assert_eq!(st, 202, "{body}");
        let v: Value =
            serde_json::from_str(&raw(port, "GET", "/api/import/jobs", &h, "").2).unwrap();
        let y = v["jobs"]
            .as_array()
            .unwrap()
            .iter()
            .find(|j| j["kind"] == "youtube")
            .unwrap()
            .clone();
        assert_eq!(y["pending"], "pause", "{y}");
        // Unknown jobs and actions, and what a torrent cannot do.
        let post = |path: &str, body: &str| raw(port, "POST", path, &h, body).0;
        assert_eq!(post("/api/import/jobs/torrent%3A00ff00ff/pause", "{}"), 404);
        assert_eq!(
            post(&format!("/api/import/jobs/torrent%3A{hash}/explode"), "{}"),
            404
        );
        assert_eq!(
            post(&format!("/api/import/jobs/torrent%3A{hash}/retry"), "{}"),
            400
        );
        assert_eq!(post("/api/import/jobs/run%3A999999/remove", "{}"), 404);
        // Starting checks what it can before anything is queued.
        assert_eq!(post("/api/import/start", r#"{"kind":"nothing"}"#), 400);
        assert_eq!(post("/api/import/start", r#"{"kind":"dir"}"#), 400);
        assert_eq!(
            post(
                "/api/import/start",
                r#"{"kind":"youtube","url":"https://example.com/x"}"#
            ),
            400
        );
        assert_eq!(
            post(
                "/api/import/start",
                r#"{"kind":"cloud","source":"no colon"}"#
            ),
            400
        );
        holder.join().unwrap();
        // Once the state is free the action runs; this vault is locked, so it
        // waits for the unlock (it is not a failure) and the list says so.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        loop {
            let v: Value =
                serde_json::from_str(&raw(port, "GET", "/api/import/jobs", &h, "").2).unwrap();
            // The action stays pending on its job's row; no run failed.
            let jobs = v["jobs"].as_array().unwrap();
            assert!(jobs.iter().all(|j| j["state"] != "failed"), "{v:#}");
            let failed = jobs.iter().any(|j| j["pending"].is_string());
            if failed {
                break;
            }
            assert!(std::time::Instant::now() < deadline, "{v:#}");
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
    }

    #[test]
    fn a_change_through_the_api_drops_the_cached_reads() {
        let (port, token, _tmp, state) = test_server_state();
        let h = [("X-Varsto-Token", token.as_str())];
        assert_eq!(raw(port, "GET", "/api/state", &h, "").0, 200);
        // Any request that is not a GET may have changed something (this
        // one is refused, which does not matter).
        assert_eq!(raw(port, "POST", "/api/no-such-change", &h, "{}").0, 400);
        let (held_tx, held_rx) = std::sync::mpsc::channel();
        let holder = {
            let state = state.clone();
            std::thread::spawn(move || {
                let _g = state.lock().unwrap();
                held_tx.send(()).unwrap();
                std::thread::sleep(std::time::Duration::from_millis(800));
            })
        };
        held_rx.recv().unwrap();
        // Nothing cached any more: the read waits for the state, and its
        // answer is fresh.
        let t = std::time::Instant::now();
        let (st, head, _) = raw(port, "GET", "/api/state", &h, "");
        assert_eq!(st, 200);
        assert!(!head.contains("x-varsto-stale"));
        assert!(t.elapsed() >= std::time::Duration::from_millis(500));
        holder.join().unwrap();
    }

    /// Getting the logs out must work when the service is stuck: a job has
    /// the engine, something holds the state lock, and the API worker is
    /// busy waiting for the engine. The bundle is still answered at once.
    #[test]
    fn the_log_bundle_is_answered_while_the_engine_and_the_state_are_held() {
        let (port, token, tmp, state) = test_server_state();
        std::fs::write(tmp.path().join("service.log"), "service says hello\n").unwrap();
        let h = [("X-Varsto-Token", token.as_str())];
        let (out_tx, out_rx) = std::sync::mpsc::channel();
        let (go_tx, go_rx) = std::sync::mpsc::channel::<()>();
        let job = {
            let state = state.clone();
            std::thread::spawn(move || {
                let w = checkout(&state, "sync");
                out_tx.send(()).unwrap();
                go_rx.recv().unwrap();
                drop(w);
            })
        };
        out_rx.recv().unwrap();
        // The single API worker waits for the engine behind this request.
        let queued = std::thread::spawn(move || {
            let h = [("X-Varsto-Token", "x")];
            let _ = raw(port, "GET", "/api/folders", &h, "");
        });
        std::thread::sleep(std::time::Duration::from_millis(300));
        let (held_tx, held_rx) = std::sync::mpsc::channel();
        let (free_tx, free_rx) = std::sync::mpsc::channel::<()>();
        let holder = {
            let state = state.clone();
            std::thread::spawn(move || {
                let _g = state.lock().unwrap();
                held_tx.send(()).unwrap();
                free_rx.recv().unwrap();
            })
        };
        held_rx.recv().unwrap();
        for body in ["", "{\"save\": true}"] {
            let t = std::time::Instant::now();
            let (st, _, resp) = raw(port, "POST", "/api/logs/bundle", &h, body);
            let took = t.elapsed();
            assert_eq!(st, 200, "{resp}");
            assert!(
                took < std::time::Duration::from_secs(2),
                "the bundle took {took:?}"
            );
            if body.is_empty() {
                assert!(!resp.is_empty());
            } else {
                let v: Value = serde_json::from_str(&resp).unwrap();
                let path = std::path::PathBuf::from(v["path"].as_str().unwrap());
                assert!(path.is_file());
                assert!(path.starts_with(tmp.path()));
            }
        }
        free_tx.send(()).unwrap();
        holder.join().unwrap();
        go_tx.send(()).unwrap();
        job.join().unwrap();
        let _ = queued.join();
    }

    /// The phone posts its conditions while a sync holds the engine and the
    /// single API worker waits for it: the post is answered at once and
    /// takes effect (own thread, no engine, no state lock).
    #[test]
    fn device_conditions_are_posted_while_the_engine_and_the_state_are_held() {
        let (port, token, _tmp, state) = test_server_state();
        let h = [("X-Varsto-Token", token.as_str())];
        let (out_tx, out_rx) = std::sync::mpsc::channel();
        let (go_tx, go_rx) = std::sync::mpsc::channel::<()>();
        let job = {
            let state = state.clone();
            std::thread::spawn(move || {
                let w = checkout(&state, "sync");
                out_tx.send(()).unwrap();
                go_rx.recv().unwrap();
                drop(w);
            })
        };
        out_rx.recv().unwrap();
        let queued = std::thread::spawn(move || {
            let h = [("X-Varsto-Token", "x")];
            let _ = raw(port, "GET", "/api/folders", &h, "");
        });
        std::thread::sleep(std::time::Duration::from_millis(300));
        let (held_tx, held_rx) = std::sync::mpsc::channel();
        let (free_tx, free_rx) = std::sync::mpsc::channel::<()>();
        let holder = {
            let state = state.clone();
            std::thread::spawn(move || {
                let _g = state.lock().unwrap();
                held_tx.send(()).unwrap();
                free_rx.recv().unwrap();
            })
        };
        held_rx.recv().unwrap();
        let quick = std::time::Duration::from_millis(1500);
        let body = json!({"network": "wifi", "charging": true, "camera_link": true}).to_string();
        let t = std::time::Instant::now();
        let (st, _, resp) = raw(port, "POST", "/api/device/conditions", &h, &body);
        assert_eq!(st, 200, "{resp}");
        assert!(t.elapsed() < quick, "the post took {:?}", t.elapsed());
        let t = std::time::Instant::now();
        let (st, _, resp) = raw(port, "GET", "/api/device/conditions", &h, "");
        assert_eq!(st, 200, "{resp}");
        assert!(t.elapsed() < quick, "the read took {:?}", t.elapsed());
        let v: Value = serde_json::from_str(&resp).unwrap();
        assert_eq!(v["conditions"]["camera_link"], true, "{v}");
        assert_eq!(v["conditions"]["network"], "wifi", "{v}");
        let (st, _, _) = raw(
            port,
            "POST",
            "/api/device/conditions",
            &h,
            "{\"clear\": true}",
        );
        assert_eq!(st, 200);
        free_tx.send(()).unwrap();
        holder.join().unwrap();
        go_tx.send(()).unwrap();
        job.join().unwrap();
        let _ = queued.join();
    }

    /// `GET /api/service/busy` (the Android shell holds a wake lock only
    /// while it says busy): answered at once while a job has the engine,
    /// idle once it is handed back.
    #[test]
    fn the_busy_route_follows_the_job_that_has_the_engine() {
        let (port, token, _tmp, state) = test_server_state();
        let h = [("X-Varsto-Token", token.as_str())];
        let (st, _, resp) = raw(port, "GET", "/api/service/busy", &h, "");
        assert_eq!(st, 200, "{resp}");
        let v: Value = serde_json::from_str(&resp).unwrap();
        assert_eq!(v["busy"], false, "{v}");
        let (out_tx, out_rx) = std::sync::mpsc::channel();
        let (go_tx, go_rx) = std::sync::mpsc::channel::<()>();
        let job = {
            let state = state.clone();
            std::thread::spawn(move || {
                let w = checkout(&state, "sync");
                out_tx.send(()).unwrap();
                go_rx.recv().unwrap();
                drop(w);
            })
        };
        out_rx.recv().unwrap();
        let (st, _, resp) = raw(port, "GET", "/api/service/busy", &h, "");
        assert_eq!(st, 200, "{resp}");
        let v: Value = serde_json::from_str(&resp).unwrap();
        assert_eq!(
            (v["busy"].clone(), v["job"].clone()),
            (json!(true), json!("sync")),
            "{v}"
        );
        go_tx.send(()).unwrap();
        job.join().unwrap();
        let (_, _, resp) = raw(port, "GET", "/api/service/busy", &h, "");
        let v: Value = serde_json::from_str(&resp).unwrap();
        assert_eq!(v["busy"], false, "{v}");
    }

    /// Offline (spec section 79.3): a sync on a dead link has the engine out
    /// of the state for minutes. The summary, pause, lock, the settings and
    /// the liveness probe answer at once meanwhile; a read with nothing kept
    /// is answered "busy" instead of hanging; pause and lock take effect
    /// when the job hands the engine back.
    #[test]
    fn a_job_with_the_engine_out_leaves_the_interface_answering() {
        let (port, token, _tmp, state) = test_server_state();
        let h = [("X-Varsto-Token", token.as_str())];
        let (out_tx, out_rx) = std::sync::mpsc::channel();
        let (go_tx, go_rx) = std::sync::mpsc::channel::<()>();
        let job = {
            let state = state.clone();
            std::thread::spawn(move || {
                let w = checkout(&state, "sync");
                out_tx.send(()).unwrap();
                go_rx.recv().unwrap();
                drop(w);
            })
        };
        out_rx.recv().unwrap();
        let quick = std::time::Duration::from_millis(1500);
        let timed = |method: &str, target: &str, body: &str| {
            let t = std::time::Instant::now();
            let (st, _, b) = raw(port, method, target, &h, body);
            let took = t.elapsed();
            assert!(took < quick, "{method} {target} took {took:?}");
            (st, serde_json::from_str::<Value>(&b).unwrap_or(Value::Null))
        };
        let (st, v) = timed("GET", "/api/service", "");
        assert_eq!(st, 200);
        assert_eq!(v["busy"], "sync");
        let (st, v) = timed("GET", "/api/state", "");
        assert_eq!(st, 200);
        assert_eq!(v["busy"], "sync");
        let (st, v) = timed("GET", "/api/alive", "");
        assert_eq!(st, 200);
        assert_eq!(v["busy"], "sync");
        assert_eq!(v["pid"], std::process::id());
        let (st, v) = timed("POST", "/api/service/pause", "{\"paused\": true}");
        assert_eq!(st, 200);
        assert_eq!(v["paused"], true);
        let (st, _) = timed("POST", "/api/ui-language", "{\"language\": \"fi\"}");
        assert_eq!(st, 200);
        let (st, _) = timed("GET", "/api/update/settings", "");
        assert_eq!(st, 200);
        let (st, v) = timed("POST", "/api/lock", "{}");
        assert_eq!(st, 200);
        assert_eq!(v["pending"], true);
        // A read that needs the engine, with nothing kept: busy, not a hang.
        let t = std::time::Instant::now();
        let (st, _, body) = raw(port, "GET", "/api/folders", &h, "");
        assert_eq!(st, 503, "{body}");
        assert!(t.elapsed() < std::time::Duration::from_secs(10));
        let v: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(v["busy"], "sync");
        go_tx.send(()).unwrap();
        job.join().unwrap();
        let st = state.lock().unwrap();
        assert!(st.busy.is_none());
        assert!(
            st.service.paused,
            "the pause asked for meanwhile is applied"
        );
        assert!(st.engine.is_none());
    }

    /// Right after a start a sync takes the engine before any page has asked
    /// for anything: the folder list (and the summary an earlier run left on
    /// disk) is still answered at once, marked stale, never as "busy".
    #[test]
    fn folders_and_status_are_answered_while_a_job_holds_the_engine_after_start() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().join("v");
        let (mut e, _) = Engine::init(&home, "dev", "correct horse battery staple").unwrap();
        let dir = tmp.path().join("files");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::create_dir_all(tmp.path().join("box")).unwrap();
        e.add_storage(StorageSpec::LocalDir {
            name: "box".into(),
            path: tmp.path().join("box"),
            cold: false,
            carrier: false,
            place: String::new(),
            min_free: None,
        })
        .unwrap();
        e.add_folder("Photos", &dir).unwrap();
        let id = e.folders()[0].0.folder_id.to_string();
        // What an earlier run left on disk: its status, listing this folder.
        let kept = home.join("state").join("readcache");
        let mut old = crate::readcache::ReadCache::with_disk(kept.clone());
        let g = old.generation();
        assert!(old.store(
            "/api/status",
            g,
            Arc::new(
                json!({"device_name": "dev", "folders": [{"folder_id": id, "name": "Photos"}]})
                    .to_string()
            ),
            std::time::Instant::now(),
        ));
        let (server, bound) = bind(0).unwrap();
        let token = random_hex();
        let state: Shared = Arc::new(Mutex::new(State {
            home: home.clone(),
            engine: Some(e),
            token: token.clone(),
            bound: bound.clone(),
            traffic: Arc::default(),
            service: ServiceState::default(),
            pair: None,
            link: None,
            busy: None,
        }));
        let server = Arc::new(server);
        let served = state.clone();
        std::thread::spawn(move || serve_arc(server, served));
        let port: u16 = bound.rsplit(':').next().unwrap().parse().unwrap();
        let h = [("X-Varsto-Token", token.as_str())];
        // The sync holds the engine from the start; no read was ever answered.
        let (out_tx, out_rx) = std::sync::mpsc::channel();
        let (go_tx, go_rx) = std::sync::mpsc::channel::<()>();
        let job = {
            let state = state.clone();
            std::thread::spawn(move || {
                let w = checkout(&state, "sync");
                out_tx.send(()).unwrap();
                go_rx.recv().unwrap();
                drop(w);
            })
        };
        out_rx.recv().unwrap();
        let t = std::time::Instant::now();
        let (st, head, body) = raw(port, "GET", "/api/folders", &h, "");
        assert!(
            t.elapsed() < std::time::Duration::from_secs(1),
            "{:?}",
            t.elapsed()
        );
        assert_eq!(st, 200, "{body}");
        assert!(head.contains("x-varsto-stale"), "{head}");
        let v: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(v.as_array().unwrap().len(), 1, "{v}");
        assert_eq!(v[0]["name"], "Photos");
        assert_eq!(v[0]["id"], id.as_str());
        // The summary of the earlier run, stale, while it lists the same folders.
        let (st, head, body) = raw(port, "GET", "/api/status", &h, "");
        assert_eq!(st, 200, "{body}");
        assert!(head.contains("x-varsto-stale"), "{head}");
        let v: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(v["stale"], true);
        assert_eq!(v["folders"][0]["name"], "Photos");
        // Something with nothing kept anywhere stays "busy" (the page says so).
        let (st, _, body) = raw(port, "GET", "/api/files?folder=Photos", &h, "");
        assert_eq!(st, 503, "{body}");
        go_tx.send(()).unwrap();
        job.join().unwrap();
        // A change drops the answers kept on disk.
        assert!(kept.exists());
        let _ = raw(port, "POST", "/api/folder/settings", &h, "{}");
        assert!(!kept.exists(), "a change empties the kept answers");
    }

    /// Nothing was ever asked for and nothing is on disk: the job keeps a
    /// status before it starts, so the page is not blank meanwhile.
    #[test]
    fn a_job_keeps_a_status_before_it_starts() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().join("v");
        let (e, _) = Engine::init(&home, "dev", "correct horse battery staple").unwrap();
        let (server, bound) = bind(0).unwrap();
        let token = random_hex();
        let state: Shared = Arc::new(Mutex::new(State {
            home,
            engine: Some(e),
            token: token.clone(),
            bound: bound.clone(),
            traffic: Arc::default(),
            service: ServiceState::default(),
            pair: None,
            link: None,
            busy: None,
        }));
        let server = Arc::new(server);
        let served = state.clone();
        std::thread::spawn(move || serve_arc(server, served));
        let port: u16 = bound.rsplit(':').next().unwrap().parse().unwrap();
        let h = [("X-Varsto-Token", token.as_str())];
        // Answered only once the server is set up.
        assert_eq!(raw(port, "GET", "/api/alive", &h, "").0, 200);
        let w = checkout(&state, "sync");
        let (st, head, body) = raw(port, "GET", "/api/status", &h, "");
        drop(w);
        assert_eq!(st, 200, "{body}");
        assert!(head.contains("x-varsto-stale"), "{head}");
        let v: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(v["device_name"], "dev", "{v}");
    }

    /// Another process (the command line) adds a storage and a folder: the
    /// status kept for the next job includes them, not the one from before.
    #[test]
    fn the_kept_status_follows_changes_of_another_process() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().join("v");
        let pass = "correct horse battery staple";
        let (e, _) = Engine::init(&home, "dev", pass).unwrap();
        let (server, bound) = bind(0).unwrap();
        let token = random_hex();
        let state: Shared = Arc::new(Mutex::new(State {
            home: home.clone(),
            engine: Some(e),
            token: token.clone(),
            bound: bound.clone(),
            traffic: Arc::default(),
            service: ServiceState::default(),
            pair: None,
            link: None,
            busy: None,
        }));
        let server = Arc::new(server);
        let served = state.clone();
        std::thread::spawn(move || serve_arc(server, served));
        let port: u16 = bound.rsplit(':').next().unwrap().parse().unwrap();
        let h = [("X-Varsto-Token", token.as_str())];
        assert_eq!(raw(port, "GET", "/api/alive", &h, "").0, 200);
        let during_a_job = || {
            let w = checkout(&state, "sync");
            let (st, head, body) = raw(port, "GET", "/api/status", &h, "");
            drop(w);
            assert_eq!(st, 200, "{body}");
            assert!(head.contains("x-varsto-stale"), "{head}");
            serde_json::from_str::<Value>(&body).unwrap()
        };
        assert_eq!(during_a_job()["storages"].as_array().unwrap().len(), 0);
        std::fs::create_dir_all(tmp.path().join("box")).unwrap();
        let mut other = Engine::open(&home, pass).unwrap();
        other
            .add_storage(StorageSpec::LocalDir {
                name: "box".into(),
                path: tmp.path().join("box"),
                cold: false,
                carrier: false,
                place: String::new(),
                min_free: None,
            })
            .unwrap();
        let v = during_a_job();
        assert_eq!(v["storages"].as_array().unwrap().len(), 1, "{v}");
    }

    /// The phone's camera upload while a sync round (or an upkeep step) has
    /// the engine out: answered 503 with `Retry-After` within the short
    /// upload wait, not held for minutes and answered 400; and served when
    /// the engine comes back within the wait.
    #[test]
    fn an_upload_while_a_job_has_the_engine_gets_a_quick_503_or_is_served() {
        let (port, token, _tmp, state) = test_server_state();
        let h = [("X-Varsto-Token", token.as_str())];
        let target = "/api/upload?folder=Camera&path=2026%2F12%2Fa.jpg";
        let (out_tx, out_rx) = std::sync::mpsc::channel();
        let (go_tx, go_rx) = std::sync::mpsc::channel::<()>();
        let job = {
            let state = state.clone();
            std::thread::spawn(move || {
                let w = checkout(&state, "scrub");
                out_tx.send(()).unwrap();
                go_rx.recv().unwrap();
                drop(w);
            })
        };
        out_rx.recv().unwrap();
        let t = std::time::Instant::now();
        let (st, head, body) = raw(port, "POST", target, &h, "jpeg bytes");
        assert!(
            t.elapsed() < std::time::Duration::from_secs(10),
            "{:?}",
            t.elapsed()
        );
        assert_eq!(st, 503, "{body}");
        assert!(head.contains("retry-after: 15"), "{head}");
        let v: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(v["busy"], "scrub");
        assert!(v["error"].as_str().unwrap().contains("busy"), "{body}");
        // The engine back before the wait is up: the request gets its turn
        // (this state has no vault open, so it is told so, not "busy").
        let giver = std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(100));
            go_tx.send(()).unwrap();
        });
        let (st, _, body) = raw(port, "POST", target, &h, "jpeg bytes");
        assert_eq!(st, 400, "{body}");
        assert!(body.contains("vault is locked"), "{body}");
        giver.join().unwrap();
        job.join().unwrap();
    }

    /// A vault of records format 3 (0.0.1-alpha.16 and .17): `/api/state`
    /// carries the message for the interface, unlocking gives the same
    /// message, and a current vault has no `old_format`.
    #[test]
    fn the_state_of_an_old_records_vault_carries_the_message() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().join("v");
        let (e, _) = Engine::init(&home, "dev", "correct horse battery staple").unwrap();
        drop(e);
        let mut st = State {
            home: home.clone(),
            engine: None,
            token: "t".into(),
            bound: "127.0.0.1:1".into(),
            traffic: Arc::default(),
            service: ServiceState::default(),
            pair: None,
            link: None,
            busy: None,
        };
        let v = api(&mut st, Method::Get, "/api/state", "", &json!({})).unwrap();
        assert!(v["old_format"].is_null(), "{v}");
        for dir in std::fs::read_dir(home.join("ledger")).unwrap() {
            let dir = dir.unwrap().path();
            if !dir.is_dir() {
                continue;
            }
            for f in std::fs::read_dir(&dir).unwrap() {
                let f = f.unwrap().path();
                let mut b = std::fs::read(&f).unwrap();
                b[4] = 3;
                std::fs::write(&f, b).unwrap();
            }
        }
        let message = varsto_core::old_records::old_records_message(3);
        let v = api(&mut st, Method::Get, "/api/state", "", &json!({})).unwrap();
        assert_eq!(v["old_format"], message.as_str());
        assert_eq!(v["unlocked"], false);
        let err = api(
            &mut st,
            Method::Post,
            "/api/unlock",
            "",
            &json!({"passphrase": "correct horse battery staple"}),
        )
        .unwrap_err();
        assert_eq!(format!("{err:#}"), message);
        assert!(st.engine.is_none());
    }

    /// The engine taken out and handed back: what was asked for meanwhile
    /// (a lock, a restart by the automatic update) is applied then, and the
    /// work's own changes to the service's state are kept.
    #[test]
    fn a_lock_asked_for_while_a_job_has_the_engine_takes_effect_when_it_is_back() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().join("v");
        let (e, _) = Engine::init(&home, "dev", "correct horse battery staple").unwrap();
        let state: Shared = Arc::new(Mutex::new(State {
            home: home.clone(),
            engine: Some(e),
            token: "t".into(),
            bound: "127.0.0.1:1".into(),
            traffic: Arc::default(),
            service: ServiceState::default(),
            pair: None,
            link: None,
            busy: None,
        }));
        let mut w = checkout(&state, "sync");
        assert!(w.engine.is_some());
        {
            let mut st = state.lock().unwrap();
            assert!(st.engine.is_none());
            let v = api(&mut st, Method::Get, "/api/state", "", &json!({})).unwrap();
            assert_eq!(v["unlocked"], true, "the vault is open, only busy");
            assert_eq!(v["busy"], "sync");
            let v = api(&mut st, Method::Post, "/api/lock", "", &json!({})).unwrap();
            assert_eq!(v["pending"], true);
            let v = api(&mut st, Method::Get, "/api/state", "", &json!({})).unwrap();
            assert_eq!(v["unlocked"], false);
            // The automatic update asks for a restart meanwhile.
            st.service.restart_requested = true;
        }
        // Another job does not get the engine meanwhile.
        assert!(try_checkout(&state, "other").is_none());
        assert!(checkout_within(&state, "other", std::time::Duration::from_millis(50)).is_err());
        assert!(lock_idle_within(&state, std::time::Duration::from_millis(50)).is_err());
        w.service.syncs = 7;
        drop(w);
        let st = state.lock().unwrap();
        assert!(st.busy.is_none());
        assert!(st.engine.is_none(), "locked once handed back");
        assert_eq!(st.service.syncs, 7);
        assert!(st.service.restart_requested);
        drop(st);
        // Free again: the next job gets it at once.
        assert!(try_checkout(&state, "next").is_some());
    }

    /// One raw request; returns (status, lowercase head, body).
    fn raw(
        port: u16,
        method: &str,
        target: &str,
        headers: &[(&str, &str)],
        body: &str,
    ) -> (u16, String, String) {
        use std::io::{Read, Write};
        let mut c = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
        c.set_read_timeout(Some(std::time::Duration::from_secs(20)))
            .unwrap();
        let mut req = format!("{method} {target} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\nContent-Length: {}\r\n", body.len());
        for (k, v) in headers {
            req.push_str(&format!("{k}: {v}\r\n"));
        }
        req.push_str("\r\n");
        req.push_str(body);
        c.write_all(req.as_bytes()).unwrap();
        let mut out = Vec::new();
        let _ = c.read_to_end(&mut out);
        let text = String::from_utf8_lossy(&out).to_string();
        let (head, body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
        let status = head
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
        (status, head.to_lowercase(), body.to_string())
    }

    /// A sync round of the service stops at its next safe point when the
    /// service's look for new devices and peers is due, after its slice,
    /// also with no request waiting (a device that joined during a long
    /// upload is then noticed between the parts); a request does not stop
    /// for it.
    #[test]
    fn a_long_round_stops_for_the_peer_check() {
        let me = std::thread::current().id();
        let due = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let d = due.clone();
        // Only this test's thread sees it due (other tests run beside it).
        set_peer_check_due(std::sync::Arc::new(move || {
            std::thread::current().id() == me && d.load(std::sync::atomic::Ordering::SeqCst)
        }));
        HOLDING.with(|h| h.set(Some(true)));
        let long = SERVICE_SLICE + std::time::Duration::from_secs(1);
        // Requests and status polls of tests beside this one stop it too.
        let others = || {
            REQUESTS_WAITING.load(std::sync::atomic::Ordering::SeqCst) > 0
                || STATUS_WANTED.load(std::sync::atomic::Ordering::SeqCst)
        };
        assert_eq!(others_waiting(long), others(), "nothing is due");
        due.store(true, std::sync::atomic::Ordering::SeqCst);
        assert!(
            !others_waiting(std::time::Duration::from_millis(10)),
            "before the slice"
        );
        assert!(
            others_waiting(long),
            "the round must stop for the peer check"
        );
        // A request (an upload's push) stops only for others waiting for
        // the engine, never for the peer check.
        HOLDING.with(|h| h.set(Some(false)));
        let others = REQUESTS_WAITING.load(std::sync::atomic::Ordering::SeqCst) > 0
            || SERVICE_WAITING.load(std::sync::atomic::Ordering::SeqCst) > 0;
        assert_eq!(others_waiting(long), others);
        HOLDING.with(|h| h.set(None));
        set_peer_check_due(std::sync::Arc::new(|| false));
    }

    #[test]
    fn boot_code_opens_the_session_once() {
        let (port, token, _tmp) = test_server();
        let h = [("X-Varsto-Token", token.as_str())];
        let (st, _, body) = raw(port, "POST", "/api/session/boot", &h, "{}");
        assert_eq!(st, 200);
        let code = serde_json::from_str::<Value>(&body).unwrap()["boot"]
            .as_str()
            .unwrap()
            .to_string();
        assert_eq!(code.len(), 64);
        let ask = json!({"boot": code}).to_string();
        let (st, head, body) = raw(port, "POST", "/api/session", &[], &ask);
        assert_eq!(st, 200);
        assert!(head.contains("cache-control: no-store"));
        assert_eq!(
            serde_json::from_str::<Value>(&body).unwrap()["token"],
            token.as_str()
        );
        // The second use, a wrong code and no code are refused.
        assert_eq!(raw(port, "POST", "/api/session", &[], &ask).0, 401);
        assert_eq!(
            raw(port, "POST", "/api/session", &[], r#"{"boot":"00"}"#).0,
            401
        );
        assert_eq!(raw(port, "POST", "/api/session", &[], "{}").0, 401);
        // Asking for a code needs the token.
        assert_eq!(raw(port, "POST", "/api/session/boot", &[], "{}").0, 401);
    }

    /// A local process that opens `POST /api/session` (no token) and never
    /// sends the body, or that asks for a large asset and never reads it,
    /// must not stop the liveness probe. The body is larger than tiny_http's
    /// own 1 KiB buffer, so the read really waits on the socket.
    #[test]
    fn a_stalled_peer_does_not_freeze_the_api() {
        use std::io::{Read, Write};
        use std::time::{Duration, Instant};
        let (port, token, _tmp) = test_server();
        let started = Instant::now();
        let stall_one = |path: &str| {
            let mut c = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
            let req = format!(
                "POST {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Length: 8192\r\nConnection: close\r\n\r\n"
            );
            c.write_all(req.as_bytes()).unwrap();
            c
        };
        // Two at once: a single I/O thread would still freeze the probe.
        let mut stalls = vec![stall_one("/api/session"), stall_one("/api/session")];
        std::thread::sleep(Duration::from_millis(200));
        let h = [("X-Varsto-Token", token.as_str())];
        let alive = |what: &str| {
            let t = Instant::now();
            let (st, _, body) = raw(port, "GET", "/api/alive", &h, "");
            let took = t.elapsed();
            assert_eq!(st, 200, "{what}: {body}");
            assert!(
                took < Duration::from_secs(2),
                "{what}: /api/alive took {took:?}"
            );
        };
        alive("while a session body is withheld");
        // The page script is a few hundred kilobytes. A tiny receive
        // window, set before connect so it is advertised, and a client
        // that stops reading, fills the socket. That write used to block
        // the dispatch thread.
        let mut slow = connect_small_window(port);
        slow.write_all(
            format!("GET /app.js HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n")
                .as_bytes(),
        )
        .unwrap();
        // Read the start, then stop. Draining it would open the window and
        // the rest of the script would go out; left unread, the write blocks.
        slow.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let mut partial = [0u8; 1024];
        let n = slow.read(&mut partial).unwrap();
        assert!(
            partial[..n].starts_with(b"HTTP/"),
            "asset response did not start: {}",
            String::from_utf8_lossy(&partial[..n])
        );
        // Linux shrinks the receive window, so one read cannot hold the
        // script. macOS uses a normal connect; a full buffer there is the
        // start of the script, not proof that the dispatch thread is stuck.
        #[cfg(target_os = "linux")]
        assert!(n < partial.len(), "the whole asset fit in one read");
        std::thread::sleep(Duration::from_millis(200));
        alive("while an asset write is stalled");
        // The withheld bodies must end with the socket timeout, not stay open.
        let limit = tiny_http::SOCKET_IO_TIMEOUT + Duration::from_secs(15);
        for c in &mut stalls {
            c.set_read_timeout(Some(limit)).unwrap();
            let mut buf = Vec::new();
            let _ = c.read_to_end(&mut buf);
            let text = String::from_utf8_lossy(&buf);
            assert!(
                text.contains("401") || text.contains("408") || text.is_empty(),
                "stalled session answered unexpectedly: {text}"
            );
        }
        let took = started.elapsed();
        assert!(
            took < limit,
            "stalled session bodies were not timed out ({took:?})"
        );
        assert!(
            took + Duration::from_secs(5) >= tiny_http::SOCKET_IO_TIMEOUT,
            "stalled session bodies failed at once ({took:?}), not on the socket timeout"
        );
        alive("after the stalled peers were dropped");
        drop(slow);
    }

    /// A connected socket whose receive window was shrunk before connect,
    /// so a large response cannot hide in the buffer. Plain `connect` on
    /// other systems, where the stall is only best-effort. `SOCK_CLOEXEC`
    /// and `sockaddr_in` without `sin_len` are Linux; macOS is the other path.
    fn connect_small_window(port: u16) -> std::net::TcpStream {
        #[cfg(target_os = "linux")]
        {
            use std::os::fd::FromRawFd;
            unsafe {
                let fd = libc::socket(libc::AF_INET, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0);
                assert!(fd >= 0, "{}", std::io::Error::last_os_error());
                let n: libc::c_int = 1024;
                let rc = libc::setsockopt(
                    fd,
                    libc::SOL_SOCKET,
                    libc::SO_RCVBUF,
                    &n as *const libc::c_int as *const libc::c_void,
                    std::mem::size_of_val(&n) as libc::socklen_t,
                );
                assert_eq!(rc, 0, "{}", std::io::Error::last_os_error());
                let addr = libc::sockaddr_in {
                    sin_family: libc::AF_INET as libc::sa_family_t,
                    sin_port: port.to_be(),
                    sin_addr: libc::in_addr {
                        s_addr: u32::from(std::net::Ipv4Addr::LOCALHOST).to_be(),
                    },
                    sin_zero: [0; 8],
                };
                let rc = libc::connect(
                    fd,
                    &addr as *const libc::sockaddr_in as *const libc::sockaddr,
                    std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
                );
                if rc != 0 {
                    let err = std::io::Error::last_os_error();
                    libc::close(fd);
                    panic!("connect: {err}");
                }
                std::net::TcpStream::from_raw_fd(fd)
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            std::net::TcpStream::connect(("127.0.0.1", port)).unwrap()
        }
    }

    #[test]
    fn expired_boot_code_is_refused() {
        // A store of its own: redeeming "in the future" purges every code
        // that would have expired by then, which must not touch the codes
        // other tests are using at the same time.
        let grants = Mutex::new(Grants {
            boot: std::collections::BTreeMap::new(),
            tickets: std::collections::BTreeMap::new(),
        });
        let now = std::time::Instant::now();
        let code = mint_boot_code_in(&grants, now);
        assert!(!redeem_boot_code_in(
            &grants,
            &code,
            now + BOOT_TTL + std::time::Duration::from_secs(1)
        ));
        let code = mint_boot_code_in(&grants, now);
        assert!(redeem_boot_code_in(
            &grants,
            &code,
            now + std::time::Duration::from_secs(30)
        ));
        assert!(!redeem_boot_code_in(
            &grants,
            &code,
            now + std::time::Duration::from_secs(31)
        ));
    }

    #[test]
    fn the_token_is_never_accepted_in_the_address() {
        let (port, token, _tmp) = test_server();
        for route in [
            "/api/thumb",
            "/api/open",
            "/api/view",
            "/api/events",
            "/api/state",
        ] {
            let target = format!("{route}?folder=a&path=b&token={token}");
            assert_eq!(raw(port, "GET", &target, &[], "").0, 401, "{route}");
        }
        // The header forms work: the locked vault has no thumbnail (404).
        let t = "/api/thumb?folder=a&path=b";
        assert_eq!(
            raw(port, "GET", t, &[("X-Varsto-Token", &token)], "").0,
            404
        );
        let bearer = format!("Bearer {token}");
        let (st, head, _) = raw(port, "GET", t, &[("Authorization", &bearer)], "");
        assert_eq!(st, 404);
        assert!(head.contains("cache-control: no-store"));
        assert_eq!(
            raw(port, "GET", t, &[("Authorization", "Bearer nope")], "").0,
            401
        );
        // Malformed escapes in a query do not stop the server.
        assert_eq!(
            raw(
                port,
                "GET",
                "/api/thumb?folder=%a%C3%A9&path=%&token=%a%C3%A9",
                &[],
                ""
            )
            .0,
            401
        );
        assert_eq!(
            raw(port, "GET", t, &[("X-Varsto-Token", &token)], "").0,
            404
        );
    }

    /// A GET with the token; returns (status, lowercase head, raw body).
    fn get_bytes(port: u16, token: &str, target: &str) -> (u16, String, Vec<u8>) {
        use std::io::{Read, Write};
        let mut c = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
        c.set_read_timeout(Some(std::time::Duration::from_secs(20)))
            .unwrap();
        let req = format!("GET {target} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\nX-Varsto-Token: {token}\r\n\r\n");
        c.write_all(req.as_bytes()).unwrap();
        let mut out = Vec::new();
        let _ = c.read_to_end(&mut out);
        let at = out
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .expect("a complete response");
        let head = String::from_utf8_lossy(&out[..at]).to_lowercase();
        let status = head
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
        (status, head, out[at + 4..].to_vec())
    }

    /// The page may show pictures from blob: addresses: thumbnails are fetched
    /// with the session header and shown from a blob (an `img` cannot send a
    /// header), so a policy without `blob:` in `img-src` blanks every one.
    #[test]
    fn the_page_policy_lets_thumbnail_blobs_load() {
        let (port, _token, _tmp) = test_server();
        let (st, head, _) = raw(port, "GET", "/", &[], "");
        assert_eq!(st, 200);
        let csp = head
            .lines()
            .find(|l| l.starts_with("content-security-policy:"))
            .expect("a content security policy");
        let img = csp
            .split(';')
            .map(str::trim)
            .find(|d| d.starts_with("img-src"))
            .expect("an img-src directive");
        assert!(img.split(' ').any(|s| s == "blob:"), "{img}");
        assert!(img.split(' ').any(|s| s == "'self'"), "{img}");
        // Still no remote pictures.
        assert!(!img.contains("http"), "{img}");
    }

    /// `/api/thumb` answers real JPEGs of the right size, again and again
    /// (every request reads the storage; nothing empty is ever kept).
    #[test]
    fn thumb_endpoint_serves_decodable_pictures() {
        let (port, token, tmp, state) = test_server_state();
        let root = tmp.path();
        let (mut engine, _) = Engine::init(&root.join("dev"), "laptop", "pass phrase 123").unwrap();
        engine
            .add_storage(StorageSpec::LocalDir {
                name: "box".into(),
                path: root.join("box"),
                cold: false,
                carrier: false,
                place: String::new(),
                min_free: None,
            })
            .unwrap();
        let pics = root.join("pics");
        std::fs::create_dir_all(&pics).unwrap();
        engine.add_folder("pics", &pics).unwrap();
        image::RgbImage::from_fn(640, 480, |x, y| image::Rgb([x as u8, y as u8, 40]))
            .save(pics.join("a b.png"))
            .unwrap();
        image::RgbImage::from_fn(300, 500, |x, y| image::Rgb([y as u8, x as u8, 90]))
            .save(pics.join("c.jpg"))
            .unwrap();
        engine.push("pics").unwrap();
        state.lock().unwrap().engine = Some(engine);
        for (path, w, h) in [("a%20b.png", 256, 192), ("c.jpg", 154, 256)] {
            let target = format!("/api/thumb?folder=pics&path={path}");
            for round in 0..3 {
                let (st, head, body) = get_bytes(port, &token, &target);
                assert_eq!(st, 200, "{path} round {round}");
                assert!(head.contains("content-type: image/jpeg"), "{head}");
                assert!(
                    head.contains(&format!("content-length: {}", body.len())),
                    "{head}"
                );
                assert!(body.len() > 200, "{path}: {} bytes", body.len());
                assert_eq!(&body[..2], &[0xff, 0xd8]);
                let img = image::load_from_memory(&body).unwrap().to_rgb8();
                assert!(
                    (img.width() as i64 - w).abs() <= 1 && (img.height() as i64 - h).abs() <= 1,
                    "{path}: {}x{}",
                    img.width(),
                    img.height()
                );
            }
        }
        // Not a picture: no thumbnail, and an honest 404 (the page then
        // shows its placeholder).
        assert_eq!(
            get_bytes(port, &token, "/api/thumb?folder=pics&path=nope.png").0,
            404
        );
    }

    #[test]
    fn tickets_open_exactly_one_file() {
        let (port, token, _tmp) = test_server();
        let h = [("X-Varsto-Token", token.as_str())];
        let ask = json!({"route": "/api/open", "folder": "Docs", "path": "a b.txt"}).to_string();
        let (st, _, body) = raw(port, "POST", "/api/ticket", &h, &ask);
        assert_eq!(st, 200);
        let t = serde_json::from_str::<Value>(&body).unwrap()["ticket"]
            .as_str()
            .unwrap()
            .to_string();
        // Past authentication (the locked vault answers 400), for the same
        // file only and only on the route it was made for.
        assert_eq!(
            raw(
                port,
                "GET",
                &format!("/api/open?folder=Docs&path=a%20b.txt&ticket={t}"),
                &[],
                ""
            )
            .0,
            400
        );
        assert_eq!(
            raw(
                port,
                "GET",
                &format!("/api/open?folder=Docs&path=other&ticket={t}"),
                &[],
                ""
            )
            .0,
            401
        );
        assert_eq!(
            raw(
                port,
                "GET",
                &format!("/api/view?folder=Docs&path=a%20b.txt&ticket={t}"),
                &[],
                ""
            )
            .0,
            401
        );
        assert_eq!(
            raw(port, "GET", &format!("/api/state?ticket={t}"), &[], "").0,
            401
        );
        assert_eq!(raw(port, "POST", "/api/ticket", &[], &ask).0, 401);
    }

    #[test]
    fn percent_decode_survives_malformed_escapes() {
        assert_eq!(percent_decode("%a\u{e9}"), "%a\u{e9}");
        assert_eq!(percent_decode("%"), "%");
        assert_eq!(percent_decode("%4"), "%4");
        assert_eq!(percent_decode("%zz"), "%zz");
        assert_eq!(percent_decode("%C3%A4"), "\u{e4}");
        assert_eq!(percent_decode("a+b%20c%41"), "a b cA");
        assert_eq!(percent_decode("%\u{e9}\u{e9}"), "%\u{e9}\u{e9}");
        assert_eq!(
            query_param("token=%a\u{e9}&x=1", "token").unwrap(),
            "%a\u{e9}"
        );
    }

    #[test]
    fn session_tokens_match_exactly_and_only_exactly() {
        // Correctness of the constant-time comparison; its timing is the
        // property of `crypto::ct_eq`, tested there.
        let token = "0123456789abcdef0123456789abcdef";
        assert!(token_matches(token, token));
        assert!(!token_matches("", token));
        assert!(!token_matches(token, ""));
        assert!(!token_matches(&token[..31], token));
        assert!(!token_matches(&format!("{token}0"), token));
        assert!(!token_matches("0123456789abcdef0123456789abcdeF", token));
        assert!(!token_matches("x123456789abcdef0123456789abcdef", token));
    }

    #[test]
    fn disk_api_lists_bookkeeping_and_suggests_the_next_disk() {
        use varsto_core::pool::{self, DiskSpace};
        use varsto_core::storage::StorageSpec;
        const GIB: u64 = 1 << 30;
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let mounts = root.join("mounts");
        let disk = mounts.join("blue");
        std::fs::create_dir_all(&disk).unwrap();
        pool::set_fake_space(
            &disk,
            Some(DiskSpace {
                free: 60 * GIB,
                total: 100 * GIB,
            }),
        );
        let (mut engine, _) =
            Engine::init(&root.join("home"), "laptop", "pass phrase 123").unwrap();
        engine
            .add_storage(StorageSpec::LocalDir {
                name: "box".into(),
                path: root.join("box"),
                cold: false,
                carrier: false,
                place: String::new(),
                min_free: None,
            })
            .unwrap();
        engine
            .add_storage(StorageSpec::Pool {
                name: "shelf".into(),
                place: "home".into(),
                reserve_percent: 5,
                min_reserve_bytes: 2 * GIB,
                disks: vec![],
                scan_roots: vec![mounts.clone()],
                copies: 1,
                verify_after_days: 180,
            })
            .unwrap();
        let mut service = ServiceState::default();
        let call = |engine: &mut Engine,
                    service: &mut ServiceState,
                    m: Method,
                    path: &str,
                    query: &str,
                    input: Value| {
            api_unlocked(engine, service, m, path, query, &input).unwrap()
        };
        call(
            &mut engine,
            &mut service,
            Method::Post,
            "/api/disk/add",
            "",
            json!({"mount": disk, "pool": "shelf", "label": "Blue 4TB"}),
        );
        // Adding a disk recomputes the suggestions in the service state.
        let cached = service
            .disk_suggest
            .clone()
            .expect("recomputed after the add");
        assert_eq!(cached.attached[0].label, "Blue 4TB");
        assert!(service.summary()["disk_suggest"]["attached"].is_array());

        let disks = call(
            &mut engine,
            &mut service,
            Method::Get,
            "/api/disks",
            "",
            json!({}),
        );
        let d = &disks[0];
        for k in [
            "free_bytes",
            "capacity_bytes",
            "used_bytes",
            "reserve_bytes",
            "space_measured_utc",
            "reclaimable_bytes",
            "pending_delete_bytes",
            "oldest_check_utc",
            "copies_overdue",
            "overdue_share",
            "only_copy_objects",
            "lacking_bytes",
            "fill_potential_bytes",
            "repair_objects",
            "fetch_objects",
            "fsck",
            "last_seen_utc",
            "failing",
        ] {
            assert!(d.get(k).is_some(), "/api/disks lacks {k}: {d}");
        }
        assert_eq!(d["free_bytes"], json!(60 * GIB));
        assert_eq!(d["reserve_bytes"], json!(5 * GIB));
        assert_eq!(d["only_copy_objects"], json!(0));

        let r = call(
            &mut engine,
            &mut service,
            Method::Get,
            "/api/disk/suggest",
            "",
            json!({}),
        );
        assert_eq!(r["settings"]["notify_overdue"], json!(true));
        assert!(
            r["suggestions"]["top"].is_null(),
            "an attached disk is not docked: {r}"
        );
        assert_eq!(
            r["suggestions"]["attached"][0]["command"],
            json!("varsto disk insert \"Blue 4TB\"")
        );
        let r = call(
            &mut engine,
            &mut service,
            Method::Get,
            "/api/disk/suggest",
            "pool=shelf",
            json!({}),
        );
        assert_eq!(r["suggestions"]["attached"].as_array().unwrap().len(), 1);
        assert!(api_unlocked(
            &mut engine,
            &mut service,
            Method::Get,
            "/api/disk/suggest",
            "pool=none",
            &json!({})
        )
        .is_err());
        let r = call(
            &mut engine,
            &mut service,
            Method::Post,
            "/api/disk/suggest/settings",
            "",
            json!({"notify_overdue": false}),
        );
        assert_eq!(r["settings"]["notify_overdue"], json!(false));
        assert!(!engine.disk_suggest_settings().notify_overdue);

        // Retired: listed apart with a warning.
        call(
            &mut engine,
            &mut service,
            Method::Post,
            "/api/disk/retire",
            "",
            json!({"label": "Blue 4TB"}),
        );
        let s = service.disk_suggest.clone().unwrap();
        assert!(s.attached.is_empty());
        assert!(s.excluded[0].retired);
        pool::set_fake_space(&disk, None);
    }

    #[test]
    fn help_api_answers_without_a_vault_locked_and_open() {
        use varsto_core::storage::StorageSpec;
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().join("home");
        let mut st = State {
            home: home.clone(),
            engine: None,
            token: "t".into(),
            bound: "127.0.0.1:0".into(),
            traffic: Arc::default(),
            service: ServiceState {
                running: true,
                ..Default::default()
            },
            pair: None,
            link: None,
            busy: None,
        };
        let get = |st: &mut State, query: &str| {
            api(st, Method::Get, "/api/help", query, &json!({})).unwrap()
        };

        // No vault: create one or pair, on the setup screen.
        let h = get(&mut st, "");
        assert_eq!(h["phase"], "no_vault");
        assert_eq!(h["steps"][0]["id"], "create_vault");
        assert_eq!(h["steps"][0]["action"]["page"], "setup");
        assert_eq!(h["steps"][0]["action"]["target"], "init");
        assert!(h["steps"][0]["title"]["t"].is_string());
        let t = get(&mut st, "format=text");
        assert!(t["text"].as_str().unwrap().contains("WHAT TO DO NEXT"));

        // A vault, locked.
        let (engine, _) = Engine::init(&home, "laptop", "pass phrase 123").unwrap();
        drop(engine);
        let h = get(&mut st, "");
        assert_eq!(h["phase"], "locked");
        assert_eq!(h["steps"][0]["id"], "unlock");
        assert_eq!(h["headline"]["p"]["device"], "laptop");

        // Open, no storage: add a storage; then a folder.
        st.engine = Some(Engine::open(&home, "pass phrase 123").unwrap());
        let h = get(&mut st, "");
        assert_eq!(h["phase"], "ready");
        assert_eq!(h["steps"][0]["id"], "add_storage");
        assert_eq!(h["steps"][0]["action"]["target"], "addstorage");
        assert_eq!(h["figures"]["devices"], 1);
        st.engine
            .as_mut()
            .unwrap()
            .add_storage(StorageSpec::LocalDir {
                name: "box".into(),
                path: tmp.path().join("box"),
                cold: false,
                carrier: false,
                place: String::new(),
                min_free: None,
            })
            .unwrap();
        let h = get(&mut st, "");
        assert_eq!(h["steps"][0]["id"], "add_folder");
        assert_eq!(h["storages"][0]["name"], "box");
        assert_eq!(h["summary"][1]["p"]["names"], "box");

        // Paused in the service: resume first.
        st.service.paused = true;
        let h = get(&mut st, "");
        assert_eq!(h["steps"][0]["id"], "resume");
        assert!(h["attention"]
            .as_array()
            .unwrap()
            .iter()
            .any(|a| a["id"] == "service"));
    }

    /// Every sentence the Help page can show has a Finnish and a Swedish
    /// translation (the templates are the English string literals of
    /// `help.rs` given to `t0`/`tx` and the buttons' labels).
    /// A phone on mobile data (`conditions`): "Sync on" per folder, the
    /// blocks of a Wi-Fi-only folder wait and the status says so, and "Do it
    /// now" sends them.
    #[test]
    fn folder_network_rule_waiting_line_and_do_it_now() {
        use varsto_core::conditions::{Conditions, DeviceConditions, Network};
        use varsto_core::storage::StorageSpec;
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().join("home");
        let (mut engine, _) = Engine::init(&home, "phone", "pass phrase 123").unwrap();
        let phone = Arc::new(Conditions::new(true));
        phone.post(DeviceConditions {
            network: Network::Cellular,
            metered: true,
            charging: true,
            ..Default::default()
        });
        engine.set_conditions(phone.clone());
        engine
            .add_storage(StorageSpec::LocalDir {
                name: "box".into(),
                path: tmp.path().join("box"),
                cold: false,
                carrier: false,
                place: String::new(),
                min_free: None,
            })
            .unwrap();
        let docs = tmp.path().join("docs");
        std::fs::create_dir_all(&docs).unwrap();
        engine.add_folder("docs", &docs).unwrap();
        let mut st = State {
            home,
            engine: Some(engine),
            token: "t".into(),
            bound: "127.0.0.1:0".into(),
            traffic: Arc::default(),
            service: ServiceState::default(),
            pair: None,
            link: None,
            busy: None,
        };
        let status = |st: &mut State| api(st, Method::Get, "/api/status", "", &json!({})).unwrap();
        let v = status(&mut st);
        assert_eq!(v["folders"][0]["network"], "wifi", "a phone's default");
        assert!(v.get("waiting").is_none());
        // Any network: the blocks go on mobile data.
        let r = api(
            &mut st,
            Method::Post,
            "/api/folder/network",
            "",
            &json!({"folder": "docs", "network": "any"}),
        )
        .unwrap();
        assert_eq!(r["network"], "any");
        std::fs::write(docs.join("a.bin"), vec![7u8; 50_000]).unwrap();
        let r = api(&mut st, Method::Post, "/api/sync", "", &json!({})).unwrap();
        assert!(r[0]["push"]["chunks_uploaded"].as_u64().unwrap() > 0, "{r}");
        // Back to the default: they wait, and the status says so.
        api(
            &mut st,
            Method::Post,
            "/api/folder/network",
            "",
            &json!({"folder": "docs", "network": "default"}),
        )
        .unwrap();
        assert!(api(
            &mut st,
            Method::Post,
            "/api/folder/network",
            "",
            &json!({"folder": "docs", "network": "cellular"})
        )
        .is_err());
        // Rules by Wi-Fi network name: as text, or in parts (names as a list,
        // so that a comma in a name is no problem).
        let r = api(
            &mut st,
            Method::Post,
            "/api/folder/network",
            "",
            &json!({"folder": "docs", "network": "ssid:HomeNet"}),
        )
        .unwrap();
        assert_eq!(r["network"], "ssid:HomeNet");
        assert_eq!(r["mobile"], false);
        assert_eq!(r["wifi"], "only");
        assert_eq!(r["ssids"], json!(["HomeNet"]));
        let r = api(
            &mut st,
            Method::Post,
            "/api/folder/network",
            "",
            &json!({"folder": "docs", "mobile": true, "wifi": "except", "ssids": ["Hotel, 2nd floor", "Cafe"]}),
        )
        .unwrap();
        assert_eq!(r["mobile"], true);
        assert_eq!(r["wifi"], "except");
        assert_eq!(r["ssids"], json!(["Hotel, 2nd floor", "Cafe"]));
        assert_eq!(r["network"], "any;except=Hotel\\, 2nd floor,Cafe");
        let v = status(&mut st);
        let f = &v["folders"][0];
        assert_eq!(f["network"], "any;except=Hotel\\, 2nd floor,Cafe");
        assert_eq!(f["network_mobile"], true);
        assert_eq!(f["network_wifi"], "except");
        assert_eq!(f["network_ssids"], json!(["Hotel, 2nd floor", "Cafe"]));
        // Parts that are given replace those in force; the rest stays.
        let r = api(
            &mut st,
            Method::Post,
            "/api/folder/network",
            "",
            &json!({"folder": "docs", "mobile": false}),
        )
        .unwrap();
        assert_eq!(r["mobile"], false);
        assert_eq!(r["wifi"], "except");
        // Mistakes are refused and change nothing.
        for bad in [
            json!({"folder": "docs", "wifi": "only", "ssids": []}),
            json!({"folder": "docs", "wifi": "some", "ssids": ["x"]}),
            json!({"folder": "docs", "ssids": ["x"]}),
            json!({"folder": "docs", "ssids": [1]}),
            json!({"folder": "docs", "network": "any", "mobile": true}),
        ] {
            assert!(
                api(&mut st, Method::Post, "/api/folder/network", "", &bad).is_err(),
                "{bad}"
            );
        }
        assert_eq!(status(&mut st)["folders"][0]["network_wifi"], "except");
        api(
            &mut st,
            Method::Post,
            "/api/folder/network",
            "",
            &json!({"folder": "docs", "network": "default"}),
        )
        .unwrap();
        std::fs::write(docs.join("b.bin"), vec![8u8; 50_000]).unwrap();
        let r = api(&mut st, Method::Post, "/api/sync", "", &json!({})).unwrap();
        assert_eq!(r[0]["push"]["held_by_conditions"], 1, "{r}");
        assert_eq!(r[0]["push"]["held_for"], "wifi");
        let v = status(&mut st);
        assert_eq!(v["waiting"]["reason"], "wifi");
        assert_eq!(v["waiting"]["uploads"], 1);
        assert_eq!(v["device_conditions"]["conditions"]["network"], "cellular");
        assert_eq!(st.service.summary()["waiting"]["uploads"], 1);
        // "Do it now".
        let r = api(
            &mut st,
            Method::Post,
            "/api/sync",
            "",
            &json!({"now": true}),
        )
        .unwrap();
        assert!(r[0]["push"]["chunks_uploaded"].as_u64().unwrap() > 0, "{r}");
        assert!(r[0]["push"].get("held_by_conditions").is_none());
        assert!(status(&mut st).get("waiting").is_none());
        assert!(phone.view().forced_until_utc.is_some());
    }

    #[test]
    fn status_carries_the_protection_of_each_folder() {
        use varsto_core::storage::StorageSpec;
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().join("home");
        let (mut engine, _) = Engine::init(&home, "laptop", "pass phrase 123").unwrap();
        engine
            .add_storage(StorageSpec::LocalDir {
                name: "box".into(),
                path: tmp.path().join("box"),
                cold: false,
                carrier: false,
                place: String::new(),
                min_free: None,
            })
            .unwrap();
        let docs = tmp.path().join("docs");
        std::fs::create_dir_all(&docs).unwrap();
        std::fs::write(docs.join("a.bin"), vec![7u8; 50_000]).unwrap();
        engine.add_folder("docs", &docs).unwrap();
        engine.push("docs").unwrap();
        let mut st = State {
            home,
            engine: Some(engine),
            token: "t".into(),
            bound: "127.0.0.1:0".into(),
            traffic: Arc::default(),
            service: ServiceState::default(),
            pair: None,
            link: None,
            busy: None,
        };
        let v = api(&mut st, Method::Get, "/api/status", "", &json!({})).unwrap();
        let f = &v["folders"][0];
        assert_eq!(f["name"], "docs");
        let p = &f["protection"];
        // One directory is one of the user's own disks: all there, no cloud.
        assert_eq!(p["state"], "disks");
        assert_eq!(p["pct"], json!(100.0));
        assert_eq!(p["disks"]["pct"], json!(100.0));
        assert_eq!(p["cloud"]["pct"], json!(0.0));
        assert_eq!(p["cloud"]["bytes"], json!(0));
        let (total, size) = (
            p["total_bytes"].as_u64().unwrap(),
            f["bytes"].as_u64().unwrap(),
        );
        assert!(total > 0 && total <= size, "{total} of {size}");
        assert!(p["total_blocks"].as_u64().unwrap() >= 1);
        for k in ["verified_pct", "verified_bytes", "blocks"] {
            assert!(p["disks"].get(k).is_some(), "disks lacks {k}: {p}");
        }
        assert!(f["last_change_utc"].is_i64());
        assert_eq!(
            p["policy_state"], "violated",
            "default policy wants a cloud copy: {p}"
        );
    }

    /// `/api/mailbox`: the status and the settings (section 78).
    #[test]
    fn the_mailbox_api_shows_the_status_and_changes_the_settings() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().join("home");
        let (engine, _) = Engine::init(&home, "laptop", "pass phrase 123").unwrap();
        let mut st = State {
            home,
            engine: Some(engine),
            token: "t".into(),
            bound: "127.0.0.1:0".into(),
            traffic: Arc::default(),
            service: ServiceState::default(),
            pair: None,
            link: None,
            busy: None,
        };
        let v = api(&mut st, Method::Get, "/api/mailbox", "", &json!({})).unwrap();
        assert_eq!(v["enabled"], true);
        assert_eq!(v["keep_free"], json!(["15%", "50000000000"]));
        assert_eq!(v["keep_free_text"], "15 % or 50.0 GB, whichever is more");
        assert_eq!(v["groups"], json!([]));
        let v = api(
            &mut st,
            Method::Post,
            "/api/mailbox",
            "",
            &json!({"keep_free": ["10GB", "5%"], "enabled": false}),
        )
        .unwrap();
        assert_eq!(v["enabled"], false);
        assert_eq!(v["keep_free"], json!(["10000000000", "5%"]));
        assert!(st.service.mailbox.is_some());
        assert!(api(
            &mut st,
            Method::Post,
            "/api/mailbox",
            "",
            &json!({"keep_free": ["lots"]})
        )
        .is_err());
        let v = api(
            &mut st,
            Method::Post,
            "/api/mailbox",
            "",
            &json!({"keep_free": "default", "enabled": true}),
        )
        .unwrap();
        assert_eq!(v["keep_free"], json!(["15%", "50000000000"]));
        let r = api(&mut st, Method::Post, "/api/mailbox/run", "", &json!({})).unwrap();
        assert_eq!(r["staged"], 0);
        assert_eq!(r["enabled"], true);
    }

    #[test]
    fn help_sentences_are_translated() {
        let src = include_str!("../../varsto-core/src/help.rs");
        let src = &src[..src.find("pub fn render_text").unwrap()];
        let mut found = Vec::new();
        for marker in ["t0(", "tx(", ".act("] {
            for (at, _) in src.match_indices(marker) {
                // Not the helpers' own definitions.
                if src[..at].ends_with("fn ") {
                    continue;
                }
                let rest = &src[at + marker.len()..];
                // t0/tx with a literal (not a variable): the first literal;
                // act: the last one in the call (the label).
                if !rest.trim_start().starts_with('"') {
                    continue;
                }
                let call = if marker == ".act(" {
                    let end = [rest.find("\")\n"), rest.find("\").")]
                        .into_iter()
                        .flatten()
                        .min()
                        .unwrap();
                    &rest[..end + 1]
                } else {
                    rest
                };
                let mut lits = Vec::new();
                let mut r = call;
                while let Some(q) = r.find('"') {
                    let body = &r[q + 1..];
                    let end = body.find('"').unwrap();
                    lits.push(&body[..end]);
                    r = &body[end + 1..];
                    if marker != ".act(" {
                        break;
                    }
                }
                if let Some(l) = lits.last() {
                    found.push(l.to_string());
                }
            }
        }
        assert!(found.len() > 150, "{}", found.len());
        for (lang, dict) in [
            ("fi", I18N_FI),
            ("sv", I18N_SV),
            ("da", I18N_DA),
            ("de", I18N_DE),
            ("es", I18N_ES),
            ("ru", I18N_RU),
        ] {
            let d: Value = serde_json::from_str(dict).unwrap();
            let missing: Vec<&String> = found
                .iter()
                .filter(|t| t.len() > 1 && d["strings"].get(t.as_str()).is_none())
                .collect();
            assert!(missing.is_empty(), "{lang} lacks {missing:?}");
        }
    }

    /// Double-quoted string literals of a script (escapes resolved for `\"`
    /// only), leaving out `//` comments.
    fn js_literals(src: &str) -> Vec<String> {
        let b: Vec<char> = src.chars().collect();
        let (mut out, mut i) = (Vec::new(), 0);
        while i < b.len() {
            if b[i] == '/' && b.get(i + 1) == Some(&'/') && (i == 0 || b[i - 1] != ':') {
                while i < b.len() && b[i] != '\n' {
                    i += 1;
                }
            } else if b[i] == '"' {
                let mut lit = String::new();
                i += 1;
                while i < b.len() && b[i] != '"' && b[i] != '\n' {
                    if b[i] == '\\' && i + 1 < b.len() {
                        i += 1;
                    }
                    lit.push(b[i]);
                    i += 1;
                }
                out.push(lit);
                i += 1;
            } else {
                i += 1;
            }
        }
        out
    }

    /// Visible text and `title`, `placeholder`, `aria-label` and `alt` values
    /// of the static page.
    fn html_texts(page: &str) -> Vec<String> {
        let mut page = page.to_string();
        for tag in ["script", "style"] {
            while let Some(a) = page.find(&format!("<{tag}")) {
                let end = page[a..].find(&format!("</{tag}>")).unwrap() + a + tag.len() + 3;
                page.replace_range(a..end, "");
            }
        }
        let norm = |t: &str| {
            t.replace("&amp;", "&")
                .replace("&middot;", "\u{b7}")
                .replace("&larr;", "\u{2190}")
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" ")
        };
        let mut out = Vec::new();
        for chunk in page.split('<').skip(1) {
            let (tag, text) = chunk.split_once('>').unwrap_or((chunk, ""));
            out.push(norm(text));
            for attr in ["title", "placeholder", "aria-label", "alt"] {
                if let Some(a) = tag.find(&format!(" {attr}=\"")) {
                    let rest = &tag[a + attr.len() + 3..];
                    out.push(norm(&rest[..rest.find('"').unwrap_or(rest.len())]));
                }
            }
        }
        out.retain(|t| t.chars().filter(|c| c.is_ascii_alphabetic()).count() >= 2);
        out
    }

    /// A sentence-like literal the interface might show: capitalised words
    /// with ordinary punctuation, no code or paths.
    fn looks_like_ui_text(l: &str) -> bool {
        let mut c = l.chars();
        let (a, b) = (c.next(), c.next());
        // A literal ending in a space is the start of a message the script completes.
        matches!((a, b), (Some(a), Some(b)) if a.is_ascii_uppercase() && b.is_ascii_lowercase())
            && l.contains(' ')
            && !l.ends_with(' ')
            && l.chars()
                .all(|c| c.is_ascii_alphabetic() || " ',.()-:?!".contains(c))
    }

    #[test]
    fn interface_translations_cover_the_page() {
        // Names, examples and technical terms that stay as they are, and
        // literals that are not shown (comments, fonts, browser errors) or
        // that the script completes with a pattern (a prefix before a
        // number or a name).
        const SAME: &[&str] = &[
            "*.tmp",
            "/storage/emulated/0/Download/100GOPRO",
            "https://varsto.net/rv",
            "Android",
            "App Store",
            "DEEP_ARCHIVE, GLACIER_IR, STANDARD_IA",
            "Documents",
            "Google Play",
            "Linux",
            "OK",
            "Varsto",
            "Varsto v",
            "Windows",
            "box",
            "dana",
            "data-01",
            "eu-central-1",
            "fr-par",
            "hetzner:backup/varsto",
            "iOS",
            "laptop",
            "macOS",
            "my-laptop",
            "phone",
            "reset",
            "shelf",
            "varsto",
            "No analysis yet. Write one yourself.",
            "varsto org request",
            "work-laptop",
            "Archive is almost full",
            "Attach disk C",
            "Could not reach the Varsto service (",
            "Every file in the trash (",
            "Failed to fetch",
            "Helvetica Neue",
            "Home NAS",
            "Laptop backup",
            "Load failed",
            "Segoe UI",
            "Suggested next",
            "The camera could not be opened (",
            "/Volumes/box",
            "https://s3.fr-par.scw.cloud",
            "/Users/me/Documents",
            "/media/me/data-01",
            "https://s3.eu-central-1.amazonaws.com",
            "/Users/me/Pictures",
            "/Volumes/Old drive/Photos",
            "/Volumes/Archive disk/annex",
            "GP12345678",
            "http://10.5.5.9:8080",
            "mydropbox:",
            "magnet:?xt=urn:btih:...",
            "https://www.youtube.com/@channel",
            "/Users/me/Varsto/Photos",
            "stun.example.net:3478",
            "Documents: a verification is about to age out",
            // The licence notice in Help > About (data-no-i18n): the same
            // line in every language, as LICENSE-ADDITIONAL-TERMS.md asks.
            "Based on Varsto,",
            "https://github.com/janttsu/varsto",
            "(AGPL-3.0-only)",
        ];
        // Messages put together from parts are translated by patterns (a
        // whole text) or parts (inside a text); the ones the page builds
        // from counts and names must stay covered.
        const COMPOSED: &[&str] = &[
            r"^1 file$",
            r"^(\d+) files$",
            r"^(\d+) blocks$",
            r"^(\d+) folders$",
            r"^(\d+) storages$",
            r"^(\d+) devices$",
            r"^(\d+) active$",
            "^via ([^\u{b7}]+)$",
            r"^(\d+) ledger batches$",
            r"^added ([\d.\-/: ]+)$",
            r"next in (\d+) s",
            "this device is an administrator",
            r"(\d+) people\b",
            r"(\d+) administrators\b",
            "(^|; )not on this device(?=;|$)",
            "(^|; )on this device(?=;|$)",
            r"every block of this folder is on storage ([^;]+)",
        ];
        let page_texts = html_texts(INDEX_HTML);
        assert!(page_texts.len() > 400, "{}", page_texts.len());
        let mut used: Vec<String> = page_texts;
        for src in [APP_JS, FOLDERS_JS, VIZ_JS] {
            used.extend(
                js_literals(src)
                    .into_iter()
                    .filter(|l| looks_like_ui_text(l)),
            );
        }
        assert!(used.len() > 800, "{}", used.len());
        for (lang, dict) in [
            ("fi", I18N_FI),
            ("sv", I18N_SV),
            ("da", I18N_DA),
            ("de", I18N_DE),
            ("es", I18N_ES),
            ("ru", I18N_RU),
        ] {
            let d: Value = serde_json::from_str(dict).unwrap();
            let top: Vec<&String> = d.as_object().unwrap().keys().collect();
            // i18n.js reads only these three; a string next to them is never shown.
            assert_eq!(
                top,
                ["parts", "patterns", "strings"],
                "{lang}: keys outside the known three"
            );
            let strings = d["strings"].as_object().unwrap();
            assert!(
                strings
                    .values()
                    .all(|v| v.as_str().is_some_and(|t| !t.is_empty())),
                "{lang}"
            );
            let pairs: Vec<&str> = ["patterns", "parts"]
                .iter()
                .flat_map(|k| d[*k].as_array().unwrap())
                .map(|p| {
                    let p = p.as_array().unwrap();
                    assert!(
                        p.len() == 2 && p.iter().all(Value::is_string),
                        "{lang}: {p:?}"
                    );
                    p[0].as_str().unwrap()
                })
                .collect();
            let missing: Vec<&String> = used
                .iter()
                .filter(|t| !SAME.contains(&t.as_str()) && !strings.contains_key(t.as_str()))
                // Messages with a number or name in them are matched by a pattern.
                .filter(|t| {
                    !pairs
                        .iter()
                        .any(|p| p.starts_with('^') && p.contains(t.trim_end_matches(['(', ' '])))
                })
                .collect();
            assert!(missing.is_empty(), "{lang} lacks {missing:?}");
            for c in COMPOSED {
                assert!(pairs.contains(c), "{lang} lacks the pattern {c}");
            }
        }
    }

    #[test]
    fn rendezvous_setting_input_and_status_shape() {
        let default = varsto_core::rendezvous::proto::DEFAULT_URL;
        let mut c = varsto_core::vault::P2pConfig {
            rendezvous: Some(default.to_string()),
            ..Default::default()
        };
        // Nothing asked: unchanged.
        assert!(!apply_rendezvous_input(&mut c, &json!({"port": 1})).unwrap());
        // Off, then a self-hosted address (a trailing slash is dropped).
        assert!(apply_rendezvous_input(&mut c, &json!({"rendezvous_on": false})).unwrap());
        assert_eq!(c.rendezvous, None);
        let st = varsto_core::p2p::rendezvous::RendezvousStatus::default();
        let off = rendezvous_json(&c, &st);
        assert_eq!(off["state"], "off");
        assert_eq!(off["enabled"], false);
        assert!(off["url"].is_null());
        assert_eq!(off["default_url"], default);
        assert!(apply_rendezvous_input(
            &mut c,
            &json!({"rendezvous_on": true, "rendezvous_url": "https://rv.example.org/rv/"})
        )
        .unwrap());
        assert_eq!(c.rendezvous.as_deref(), Some("https://rv.example.org/rv"));
        // Never connected yet: "connecting"; the service's own state wins.
        let on = rendezvous_json(&c, &st);
        assert_eq!(on["state"], "connecting");
        assert_eq!(on["url"], "https://rv.example.org/rv");
        let seen = varsto_core::p2p::rendezvous::RendezvousStatus {
            state: "on".into(),
            observed: Some("203.0.113.9:40000".parse().unwrap()),
            relayed_peers: 2,
            ..Default::default()
        };
        let v = rendezvous_json(&c, &seen);
        assert_eq!(v["state"], "on");
        assert_eq!(v["observed"], "203.0.113.9:40000");
        assert_eq!(v["relayed_peers"], 2);
        for k in [
            "url",
            "default_url",
            "enabled",
            "state",
            "observed",
            "last_error",
            "clock_skew",
            "relayed_peers",
            "slots_seen",
            "relay_sessions",
        ] {
            assert!(v.get(k).is_some(), "lacks {k}");
        }
        // The default by word or by empty field; a bad URL is refused and nothing changes.
        assert!(apply_rendezvous_input(&mut c, &json!({"rendezvous_url": "default"})).unwrap());
        assert_eq!(c.rendezvous.as_deref(), Some(default));
        let before = c.rendezvous.clone();
        assert!(apply_rendezvous_input(&mut c, &json!({"rendezvous_url": "ftp://x"})).is_err());
        assert!(apply_rendezvous_input(
            &mut c,
            &json!({"rendezvous_url": "http://example.org/rv"})
        )
        .is_err());
        assert_eq!(c.rendezvous, before);
    }

    #[test]
    fn providers_list_for_the_storage_form() {
        let now = 1_791_849_600; // 2026-10-13
        let v = providers_json(now);
        assert_eq!(v["stale_after_days"], 90);
        let list = v["providers"].as_array().unwrap();
        assert!(!list.is_empty());
        for p in list {
            for k in [
                "id",
                "name",
                "kind",
                "currency",
                "storage_per_gb_month",
                "egress_per_gb",
                "egress_free_gb_per_month",
                "put_per_1000",
                "get_per_1000",
                "minimum_storage_days",
                "minimum_object_kb",
                "free_tier",
                "endpoints",
                "last_verified",
                "source_url",
                "stale",
            ] {
                assert!(p.get(k).is_some(), "{} lacks {k}", p["id"]);
            }
            for e in p["endpoints"].as_array().unwrap() {
                assert!(e["endpoint"].as_str().unwrap().starts_with("http"));
                assert!(e["path_style"].is_boolean());
                assert!(e["region"].is_string());
            }
        }
        let aws = list.iter().find(|p| p["id"] == "aws-s3").unwrap();
        assert_eq!(aws["storage_per_gb_month"]["value"], 0.0245);
        assert!(aws["storage_per_gb_month"]["source_url"]
            .as_str()
            .unwrap()
            .starts_with("https://"));
        assert_eq!(aws["stale"], false);
        let later = providers_json(now + 365 * 86_400);
        let aws_later = later["providers"]
            .as_array()
            .unwrap()
            .iter()
            .find(|p| p["id"] == "aws-s3")
            .unwrap();
        assert_eq!(aws_later["stale"], true);
    }

    // ----- folder membership of storage format 3 (work package 8b) ----------

    /// A vault of two devices on one directory storage, and the folder
    /// `docs` in the membership records of the first.
    fn f3_pair(t: &std::path::Path) -> (Engine, Engine, String) {
        let storage = StorageSpec::LocalDir {
            name: "box".into(),
            path: t.join("box"),
            cold: false,
            carrier: false,
            place: String::new(),
            min_free: None,
        };
        std::fs::create_dir_all(t.join("box")).unwrap();
        let pass = "correct horse battery staple";
        let (mut a, key) = Engine::init(&t.join("a"), "alpha", pass).unwrap();
        a.add_storage(storage.clone()).unwrap();
        let b = Engine::join(&t.join("b"), "bravo", pass, &key, storage).unwrap();
        let id = a.f3_folder_create("docs", None).unwrap();
        (a, b, id)
    }

    fn f3_call(
        engine: &mut Engine,
        service: &mut ServiceState,
        m: Method,
        path: &str,
        query: &str,
        input: Value,
    ) -> Result<Value> {
        api_unlocked(engine, service, m, path, query, &input)
    }

    #[test]
    fn folder_membership_endpoints() {
        let tmp = tempfile::tempdir().unwrap();
        let (mut a, mut b, folder_id) = f3_pair(tmp.path());
        let (mut sa, mut sb) = (ServiceState::default(), ServiceState::default());
        let seen = varsto_core::events::bus().last_id();

        // The requesting device asks; the owner lists the request with the words.
        let asked = f3_call(
            &mut b,
            &mut sb,
            Method::Post,
            "/api/folder/request",
            "",
            json!({"folder": "docs", "role": "viewer"}),
        )
        .unwrap();
        let words = asked["fingerprint"].as_str().unwrap().to_string();
        let bravo = asked["device_id"].as_str().unwrap().to_string();
        let listed = f3_call(
            &mut a,
            &mut sa,
            Method::Get,
            "/api/folder/requests",
            "",
            json!({}),
        )
        .unwrap();
        assert_eq!(listed["requests"].as_array().unwrap().len(), 1);
        assert_eq!(listed["requests"][0]["device"], "bravo");
        assert_eq!(listed["requests"][0]["fingerprint"], json!(words));
        let one = f3_call(
            &mut a,
            &mut sa,
            Method::Get,
            "/api/folder/requests",
            "folder=docs",
            json!({}),
        )
        .unwrap();
        assert_eq!(one["requests"].as_array().unwrap().len(), 1);

        // Approving needs the confirmation, and the words must be the request's.
        for body in [
            json!({"folder": "docs", "device": bravo}),
            json!({"folder": "docs", "device": bravo, "fingerprint_confirmed": false}),
            json!({"folder": "docs", "device": bravo, "fingerprint_confirmed": "true"}),
        ] {
            let e = f3_call(
                &mut a,
                &mut sa,
                Method::Post,
                "/api/folder/approve",
                "",
                body,
            )
            .unwrap_err();
            assert!(format!("{e:#}").contains("fingerprint_confirmed"), "{e:#}");
        }
        let e = f3_call(
            &mut a,
            &mut sa,
            Method::Post,
            "/api/folder/approve",
            "",
            json!({"folder": "docs", "device": bravo, "fingerprint_confirmed": true, "fingerprint": "one two three four five six"}),
        )
        .unwrap_err();
        assert!(format!("{e:#}").contains("request changed"), "{e:#}");
        // Nothing was granted by the refusals.
        let m = f3_call(
            &mut a,
            &mut sa,
            Method::Get,
            "/api/folder/members",
            "folder=docs",
            json!({}),
        )
        .unwrap();
        assert_eq!(m["participants"].as_array().unwrap().len(), 1);

        let m = f3_call(
            &mut a,
            &mut sa,
            Method::Post,
            "/api/folder/approve",
            "",
            json!({"folder": "docs", "device": bravo, "role": "viewer", "fingerprint": words, "fingerprint_confirmed": true}),
        )
        .unwrap();
        assert_eq!(m["folder_id"], json!(folder_id));
        let roles: Vec<(String, String)> = m["participants"]
            .as_array()
            .unwrap()
            .iter()
            .map(|p| {
                (
                    p["device"].as_str().unwrap().to_string(),
                    p["role"].as_str().unwrap().to_string(),
                )
            })
            .collect();
        assert!(
            roles.contains(&("bravo".into(), "viewer".into())),
            "{roles:?}"
        );
        assert!(sa.sync_requested, "other devices fetch the records at once");

        // Every folder, and the role of the requesting device on its own side.
        let all = f3_call(
            &mut a,
            &mut sa,
            Method::Get,
            "/api/folder/members",
            "",
            json!({}),
        )
        .unwrap();
        assert_eq!(all["folders"].as_array().unwrap().len(), 1);
        let mine = f3_call(
            &mut b,
            &mut sb,
            Method::Get,
            "/api/folder/members",
            "folder=docs",
            json!({}),
        )
        .unwrap();
        assert_eq!(mine["your_role"], "viewer");

        // A role change, by an owner only.
        let e = f3_call(
            &mut b,
            &mut sb,
            Method::Post,
            "/api/folder/role",
            "",
            json!({"folder": "docs", "device": bravo, "role": "editor"}),
        )
        .unwrap_err();
        assert!(format!("{e:#}").contains("not an owner"), "{e:#}");
        let m = f3_call(
            &mut a,
            &mut sa,
            Method::Post,
            "/api/folder/role",
            "",
            json!({"folder": "docs", "device": bravo, "role": "editor"}),
        )
        .unwrap();
        assert!(m["participants"]
            .as_array()
            .unwrap()
            .iter()
            .any(|p| p["device"] == "bravo" && p["role"] == "editor"));
        assert!(f3_call(
            &mut a,
            &mut sa,
            Method::Post,
            "/api/folder/role",
            "",
            json!({"folder": "docs", "device": bravo, "role": "boss"})
        )
        .is_err());

        // Deny: a second request, answered with a refusal.
        let key = a.export_vault_key().unwrap();
        let mut c = Engine::join(
            &tmp.path().join("c"),
            "charlie",
            "correct horse battery staple",
            &key,
            a.storages()[0].clone(),
        )
        .unwrap();
        let mut sc = ServiceState::default();
        let asked = f3_call(
            &mut c,
            &mut sc,
            Method::Post,
            "/api/folder/request",
            "",
            json!({"folder": "docs"}),
        )
        .unwrap();
        let charlie = asked["device_id"].as_str().unwrap().to_string();
        let m = f3_call(
            &mut a,
            &mut sa,
            Method::Post,
            "/api/folder/deny",
            "",
            json!({"folder": "docs", "device": charlie}),
        )
        .unwrap();
        assert!(m["denied"]
            .as_array()
            .unwrap()
            .iter()
            .any(|d| d["device"] == "charlie"));
        assert!(m["pending"].as_array().unwrap().is_empty());

        // Removing needs "confirm"; then a new folder epoch starts.
        let e = f3_call(
            &mut a,
            &mut sa,
            Method::Post,
            "/api/folder/remove",
            "",
            json!({"folder": "docs", "device": bravo}),
        )
        .unwrap_err();
        assert!(format!("{e:#}").contains("confirm"), "{e:#}");
        let r = f3_call(
            &mut a,
            &mut sa,
            Method::Post,
            "/api/folder/remove",
            "",
            json!({"folder": "docs", "device": bravo, "confirm": true}),
        )
        .unwrap();
        assert_eq!(r["epoch"], 1);
        assert_eq!(r["removed"], "bravo");
        let m = f3_call(
            &mut a,
            &mut sa,
            Method::Get,
            "/api/folder/members",
            "folder=docs",
            json!({}),
        )
        .unwrap();
        assert_eq!(m["epoch"], 1);
        assert!(!m["participants"]
            .as_array()
            .unwrap()
            .iter()
            .any(|p| p["device"] == "bravo"));
        // The vault's own folder removal keeps working on the same path.
        assert!(f3_call(
            &mut a,
            &mut sa,
            Method::Post,
            "/api/folder/remove",
            "",
            json!({"name": "nothing"})
        )
        .is_err());

        // Nothing to resolve without two epochs under one number.
        assert!(f3_call(
            &mut a,
            &mut sa,
            Method::Post,
            "/api/folder/resolve-epoch",
            "",
            json!({"folder": "docs", "epoch": 1, "keep": "alpha"})
        )
        .is_err());
        assert!(f3_call(
            &mut a,
            &mut sa,
            Method::Post,
            "/api/folder/resolve-epoch",
            "",
            json!({"folder": "docs", "keep": "alpha"})
        )
        .is_err());

        // Recovery copies: listed, written with the words, then none left.
        let missing = f3_call(
            &mut a,
            &mut sa,
            Method::Get,
            "/api/recovery/escrow",
            "",
            json!({}),
        )
        .unwrap();
        let n = missing["missing"].as_array().unwrap().len();
        assert!(n >= 2, "epochs 0 and 1 lack a copy: {missing}");
        assert_eq!(missing["missing"][0]["folder"], "docs");
        assert!(missing["missing"][0]["warning"]
            .as_str()
            .unwrap()
            .contains("has no recovery copy: run varsto recovery escrow docs"));
        let st = f3_call(&mut a, &mut sa, Method::Get, "/api/status", "", json!({})).unwrap();
        assert_eq!(st["recovery_warnings"].as_array().unwrap().len(), n);
        assert!(f3_call(
            &mut a,
            &mut sa,
            Method::Post,
            "/api/recovery/escrow",
            "",
            json!({"words": "abandon abandon"})
        )
        .is_err());
        assert!(f3_call(
            &mut a,
            &mut sa,
            Method::Post,
            "/api/recovery/escrow",
            "",
            json!({})
        )
        .is_err());
        let words = varsto_core::membership3::RecoveryKey::generate()
            .words()
            .unwrap()
            .to_string();
        let w = f3_call(
            &mut a,
            &mut sa,
            Method::Post,
            "/api/recovery/escrow",
            "",
            json!({"words": words}),
        )
        .unwrap();
        assert_eq!(w["written"].as_array().unwrap().len(), n);
        let missing = f3_call(
            &mut a,
            &mut sa,
            Method::Get,
            "/api/recovery/escrow",
            "",
            json!({}),
        )
        .unwrap();
        assert!(missing["missing"].as_array().unwrap().is_empty());
        let st = f3_call(&mut a, &mut sa, Method::Get, "/api/status", "", json!({})).unwrap();
        assert!(st.get("recovery_warnings").is_none());

        // The page hears about it.
        let kinds: Vec<String> = match varsto_core::events::bus().since(seen) {
            varsto_core::events::Since::Events(v) => v.into_iter().map(|e| e.kind).collect(),
            other => panic!("{other:?}"),
        };
        assert!(kinds.iter().any(|k| k == "folder.changed"), "{kinds:?}");
    }

    /// The service announces requests (`folder.request`) and never answers one.
    #[test]
    fn the_service_announces_requests_once() {
        let tmp = tempfile::tempdir().unwrap();
        let (mut a, mut b, _) = f3_pair(tmp.path());
        let mut sb = ServiceState::default();
        let mut service = ServiceState::default();
        let seen = varsto_core::events::bus().last_id();
        service.watch_folder_requests(&mut a);
        f3_call(
            &mut b,
            &mut sb,
            Method::Post,
            "/api/folder/request",
            "",
            json!({"folder": "docs"}),
        )
        .unwrap();
        service.watch_folder_requests(&mut a);
        service.watch_folder_requests(&mut a);
        let n = match varsto_core::events::bus().since(seen) {
            varsto_core::events::Since::Events(v) => v
                .iter()
                .filter(|e| e.kind == "folder.request" && e.data["device"] == "bravo")
                .count(),
            other => panic!("{other:?}"),
        };
        assert_eq!(n, 1, "announced once");
        // Still pending: the service granted nothing.
        assert_eq!(a.f3_requests(None).unwrap().len(), 1);
        assert_eq!(a.f3_members("docs").unwrap().participants.len(), 1);
    }

    /// A device that joins by pairing, as the offering side sees it.
    fn f3_joiner(
        name: &'static str,
        code: String,
        port: u16,
    ) -> (std::thread::JoinHandle<Result<(), String>>, String) {
        use varsto_core::pair::v3;
        let sk = varsto_core::crypto::SigningKey::generate();
        let dk = varsto_core::kem::DecapsKey::generate();
        let eph = varsto_core::kem::DecapsKey::generate();
        let sk_pub = sk.public().to_bytes();
        let device = hex::encode(varsto_core::membership3::device_id(&sk.public()));
        let h = std::thread::spawn(move || {
            let keys = v3::JoinKeys {
                name,
                signing_pub: sk_pub,
                kem: &dk,
                eph: &eph,
            };
            let addr: std::net::SocketAddr = ([127, 0, 0, 1], port).into();
            v3::fetch(&code, &keys, addr)
                .map(|_| ())
                .map_err(|e| e.to_string())
        });
        (h, device)
    }

    /// The pairing question on the offering side: the joining device's name
    /// and words wait for the person; nothing is sent before the answer;
    /// The storage approval route takes the six words the person typed: missing,
    /// blank and echoed values are refused before the engine is asked.
    #[test]
    fn storage_approval_needs_typed_words() {
        let tmp = tempfile::tempdir().unwrap();
        let (a, _b, _) = f3_pair(tmp.path());
        let mut st = State {
            home: tmp.path().join("a"),
            engine: Some(a),
            token: String::new(),
            bound: "127.0.0.1:0".into(),
            traffic: Arc::default(),
            service: ServiceState::default(),
            pair: None,
            link: None,
            busy: None,
        };
        for body in [
            json!({"id": "00000000", "approve": true}),
            json!({"id": "00000000", "approve": true, "words": "  "}),
            json!({"id": "00000000", "approve": true, "words": ""}),
        ] {
            let e = api(
                &mut st,
                Method::Post,
                "/api/storage/share/answer",
                "",
                &body,
            )
            .unwrap_err();
            assert!(format!("{e:#}").contains("six words"), "{e:#}");
        }
    }

    /// `approve` must be a real boolean: a missing or mistyped field is refused,
    /// never read as a decline (a decline marks the request answered for good).
    #[test]
    fn storage_answer_needs_a_boolean_approve() {
        let tmp = tempfile::tempdir().unwrap();
        let (a, _b, _) = f3_pair(tmp.path());
        let mut st = State {
            home: tmp.path().join("a"),
            engine: Some(a),
            token: String::new(),
            bound: "127.0.0.1:0".into(),
            traffic: Arc::default(),
            service: ServiceState::default(),
            pair: None,
            link: None,
            busy: None,
        };
        for body in [
            json!({"id": "00000000"}),
            json!({"id": "00000000", "words": "a b c d e f"}),
            json!({"id": "00000000", "approve": null}),
            json!({"id": "00000000", "approve": "true"}),
            json!({"id": "00000000", "approve": 1}),
        ] {
            let e = api(
                &mut st,
                Method::Post,
                "/api/storage/share/answer",
                "",
                &body,
            )
            .unwrap_err();
            assert!(
                format!("{e:#}").contains("\"approve\" must be"),
                "{body}: {e:#}"
            );
        }
        // A real boolean gets past the check (and fails later: there is no such request).
        let e = api(
            &mut st,
            Method::Post,
            "/api/storage/share/answer",
            "",
            &json!({"id": "00000000", "approve": false}),
        )
        .unwrap_err();
        assert!(!format!("{e:#}").contains("must be"), "{e:#}");
    }

    /// ticked folders are granted only to a device that has joined.
    #[test]
    fn pairing_asks_the_person_and_grants_only_ticked_folders() {
        let tmp = tempfile::tempdir().unwrap();
        let (mut a, _b, _) = f3_pair(tmp.path());
        a.f3_folder_create("photos", None).unwrap();
        let mut st = State {
            home: tmp.path().join("a"),
            engine: Some(a),
            token: String::new(),
            bound: "127.0.0.1:0".into(),
            traffic: Arc::default(),
            service: ServiceState::default(),
            pair: None,
            link: None,
            busy: None,
        };
        let wait_ask = |st: &mut State| -> Value {
            for _ in 0..200 {
                let s = api(st, Method::Get, "/api/pair/status", "", &json!({})).unwrap();
                if s.get("ask").is_some() {
                    return s["ask"].clone();
                }
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
            panic!("no question");
        };
        let started = api(&mut st, Method::Post, "/api/pair/start", "", &json!({})).unwrap();
        let code = started["code"].as_str().unwrap().to_string();
        let port = started["port"].as_u64().unwrap() as u16;

        // The joining device waits; the question names it and lists the owned folders.
        let (h, device) = f3_joiner("phone", code.clone(), port);
        let ask = wait_ask(&mut st);
        assert_eq!(ask["name"], "phone");
        assert!(
            ask.get("fingerprint").is_none(),
            "the words stay on the server"
        );
        let words = f3_api::pending_words().unwrap();
        assert_eq!(words.split(' ').count(), 6);
        let mut names: Vec<&str> = ask["folders"]
            .as_array()
            .unwrap()
            .iter()
            .map(|f| f["name"].as_str().unwrap())
            .collect();
        names.sort();
        assert_eq!(names, ["docs", "photos"]);
        assert!(!h.is_finished(), "nothing is sent before the answer");
        // Words that are not the joiner's refuse the grants and leave the question open.
        let e = api(
            &mut st,
            Method::Post,
            "/api/pair/answer",
            "",
            &json!({"allow": true, "folders": ["docs"], "words": "a b c d e f"}),
        )
        .unwrap_err();
        assert!(format!("{e:#}").contains("compare again"), "{e:#}");
        assert!(!h.is_finished());
        // No words, empty words and the old echo of "fingerprint" admit nobody.
        for body in [
            json!({"allow": true, "folders": ["docs"]}),
            json!({"allow": true, "words": "  "}),
            json!({"allow": true, "fingerprint": words}),
            json!({"allow": true}),
        ] {
            let e = api(&mut st, Method::Post, "/api/pair/answer", "", &body).unwrap_err();
            assert!(format!("{e:#}").contains("six words"), "{e:#}");
            assert!(!h.is_finished());
        }
        // Ticking one folder asks for it; nothing is granted yet.
        let done = api(
            &mut st,
            Method::Post,
            "/api/pair/answer",
            "",
            &json!({"allow": true, "folders": ["docs"], "words": words.to_uppercase()}),
        )
        .unwrap();
        assert_eq!(done["pending"], json!(["docs"]));
        h.join().unwrap().unwrap();
        // It received the vault key but never joined: no grant.
        grant_joined(st.engine.as_mut().unwrap(), &mut st.service);
        let members = st.engine.as_mut().unwrap().f3_members("docs").unwrap();
        assert!(!members.participants.iter().any(|p| p.device_id == device));
        assert_eq!(st.service.pair_grants.len(), 1);

        // A device that does join gets the ticked folder once it is in.
        let started = api(&mut st, Method::Post, "/api/pair/start", "", &json!({})).unwrap();
        let code = started["code"].as_str().unwrap().to_string();
        let addr = format!("127.0.0.1:{}", started["port"].as_u64().unwrap());
        let home = tmp.path().join("laptop2");
        let h = std::thread::spawn(move || {
            let keys = varsto_core::pair::v3::PairingKeys::generate();
            let bundle =
                varsto_core::pair::receive(&code, &keys.join_keys("laptop2"), Some(&addr)).unwrap();
            let pass = "correct horse battery staple";
            let (e, _) = Engine::join_paired(&home, "laptop2", pass, &bundle, keys).unwrap();
            e.device_id().to_string()
        });
        wait_ask(&mut st);
        let words = f3_api::pending_words().unwrap();
        api(
            &mut st,
            Method::Post,
            "/api/pair/answer",
            "",
            &json!({"allow": true, "folders": ["docs"], "words": words}),
        )
        .unwrap();
        let device = h.join().unwrap();
        grant_joined(st.engine.as_mut().unwrap(), &mut st.service);
        // Only the one that never joined still waits.
        assert_eq!(st.service.pair_grants.len(), 1);
        let a = st.engine.as_mut().unwrap();
        let docs = a.f3_members("docs").unwrap();
        assert!(
            docs.participants
                .iter()
                .any(|p| p.device_id == device && p.role == "editor"),
            "{docs:?}"
        );
        let photos = a.f3_members("photos").unwrap();
        assert!(!photos.participants.iter().any(|p| p.device_id == device));

        // A second device is declined: no grants, and it learns so.
        let started = api(&mut st, Method::Post, "/api/pair/start", "", &json!({})).unwrap();
        let code2 = started["code"].as_str().unwrap().to_string();
        let port2 = started["port"].as_u64().unwrap() as u16;
        let (h2, device2) = f3_joiner("tablet", code2, port2);
        wait_ask(&mut st);
        let done = api(
            &mut st,
            Method::Post,
            "/api/pair/answer",
            "",
            &json!({"allow": false, "folders": ["docs"]}),
        )
        .unwrap();
        assert_eq!(done["allowed"], false);
        assert!(h2.join().unwrap().is_err());
        let a = st.engine.as_mut().unwrap();
        assert!(!a
            .f3_members("docs")
            .unwrap()
            .participants
            .iter()
            .any(|p| p.device_id == device2));
        // With no question open there is nothing to answer.
        assert!(api(
            &mut st,
            Method::Post,
            "/api/pair/answer",
            "",
            &json!({"allow": true})
        )
        .is_err());
    }

    /// The folder access card: every element the script reaches exists in
    /// the page, approving always goes through the confirmation box, and the
    /// pairing question is answered through the API (no browser needed).
    #[test]
    fn folder_access_page_is_wired() {
        for id in [
            "f3card",
            "f3recovery",
            "f3recovery-names",
            "f3recovery-go",
            "f3folders",
        ] {
            assert!(
                INDEX_HTML.contains(&format!("id=\"{id}\"")),
                "page lacks {id}"
            );
            assert!(
                APP_JS.contains(&format!("$(\"{id}\")")),
                "script lacks {id}"
            );
        }
        // The card starts hidden: a build or vault without membership shows nothing.
        let card = &INDEX_HTML[INDEX_HTML.find("id=\"f3card\"").unwrap()..];
        assert!(card[..card.find('>').unwrap()].contains("hidden"));
        // Approve: the box must be ticked before the button works, and the
        // request carries the confirmation the API insists on.
        assert!(APP_JS.contains("ok.disabled = true; cb.onchange"));
        assert!(APP_JS.contains("r.values.match !== \"yes\""));
        assert!(APP_JS.contains("fingerprint_confirmed: true"));
        // Removal names its consequence and sends the confirmation.
        assert!(APP_JS.contains("starts a new folder epoch"));
        assert!(APP_JS.contains("confirm: true"));
        // The events and the pairing question.
        for k in [
            "folder.request",
            "folder.changed",
            "pair.ask",
            "/api/pair/answer",
        ] {
            assert!(APP_JS.contains(k), "script lacks {k}");
        }
    }
}
