// SPDX-License-Identifier: AGPL-3.0-only
//! Where the time of a sync round goes: one collector per process that the
//! hooks (storage requests, peer transfers, engine operations, upkeep
//! steps, API requests that waited for the engine) feed while a round is
//! open, and one INFO line, `round summary`, when it closes. See
//! `docs/architecture/logging.md` ("Round summaries") for the fields.
//!
//! The collector is fed whatever the log level is. Without an open round
//! every hook returns at once (one relaxed atomic load).
//!
//! Counting is process-wide: a storage request or a transfer made by an
//! API thread or a fetch worker while the round runs counts for the round.
//! Phases (engine operations and upkeep steps) are only taken from the
//! thread that opened the round.
//!
//! The values of the compound fields hold no spaces and no `=` (so the log
//! writes them unquoted): `phases` is `name:ms,…`; `routes` is
//! `route/dir:objects:bytes:ms:mbps,…`; `storages` is
//! `name:requests:ms:retries:errors:sent:got:slowop@prefix:slowms,…`.

use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::Instant;

static ACTIVE: AtomicBool = AtomicBool::new(false);
static COLLECTOR: Mutex<Option<Collector>> = Mutex::new(None);

/// Most transfer intervals kept per route (the rest still count, only the
/// wall-clock time of the route stops growing past this).
const MAX_INTERVALS: usize = 50_000;
/// Most distinct records tracked for duplicate detection.
const MAX_READS: usize = 20_000;

/// Which way bytes went, seen from this device.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Dir {
    Down,
    Up,
}

impl Dir {
    fn name(self) -> &'static str {
        match self {
            Dir::Down => "down",
            Dir::Up => "up",
        }
    }
}

#[derive(Default)]
struct RouteAgg {
    objects: u64,
    bytes: u64,
    summed_ms: u64,
    /// `(start, end)` in ms since the round began, for the wall-clock time
    /// the route was busy; `first`/`last` for transfers with no duration.
    intervals: Vec<(u64, u64)>,
    first: Option<u64>,
    last: u64,
}

#[derive(Default)]
struct StorageAgg {
    requests: u64,
    ms: u64,
    retries: u64,
    errors: u64,
    sent: u64,
    got: u64,
    slow_ms: u64,
    slow: String,
}

/// Storage, operation, key, start-after.
type ReadKey = (String, String, String, String);

#[derive(Default)]
struct ReadAgg {
    count: u64,
    ms: u64,
}

struct Collector {
    id: u64,
    started: Instant,
    kind: String,
    why: String,
    thread: std::thread::ThreadId,
    phases: Vec<(String, u64)>,
    routes: BTreeMap<(String, Dir), RouteAgg>,
    storages: BTreeMap<String, StorageAgg>,
    reads: HashMap<ReadKey, ReadAgg>,
    waits: u64,
    wait_ms: u64,
}

/// An open round. Dropping it without [`Round::finish`] closes it silently.
pub struct Round {
    id: u64,
    owner: bool,
}

impl Drop for Round {
    fn drop(&mut self) {
        if self.owner {
            end(self.id);
        }
    }
}

static NEXT_ID: AtomicU64 = AtomicU64::new(1);

/// Close round `id`, if it is still the open one.
fn end(id: u64) -> Option<Collector> {
    let mut g = COLLECTOR.lock().unwrap_or_else(|e| e.into_inner());
    if g.as_ref().is_some_and(|c| c.id == id) {
        ACTIVE.store(false, Ordering::SeqCst);
        return g.take();
    }
    None
}

fn with<R>(f: impl FnOnce(&mut Collector) -> R) -> Option<R> {
    if !ACTIVE.load(Ordering::Relaxed) {
        return None;
    }
    let mut g = COLLECTOR.lock().unwrap_or_else(|e| e.into_inner());
    g.as_mut().map(f)
}

/// Open a round (`kind`: what runs, `sync`; `why`: what asked for it).
/// Replaces a round left open.
pub fn begin(kind: &str, why: &str) -> Round {
    let c = Collector::new(kind, why);
    let id = c.id;
    *COLLECTOR.lock().unwrap_or_else(|e| e.into_inner()) = Some(c);
    ACTIVE.store(true, Ordering::SeqCst);
    Round { id, owner: true }
}

/// Open a round unless one is open already (a command-line `sync`; the
/// service opens its own around the sync and the upkeep).
pub fn begin_if_idle(kind: &str, why: &str) -> Option<Round> {
    if ACTIVE.load(Ordering::SeqCst) {
        return None;
    }
    Some(begin(kind, why))
}

impl Round {
    /// Close the round and log its summary at INFO.
    pub fn finish(mut self, ok: bool) -> Option<String> {
        self.owner = false;
        let c = end(self.id)?;
        let s = c.summary(ok);
        log::info!(
            kind = s.kind, why = s.why, ok = ok, total_ms = s.total_ms, sync_ms = s.sync_ms,
            upkeep_ms = s.upkeep_ms, phases = s.phases, routes = s.routes, storages = s.storages,
            reads = s.reads, dup_reads = s.dup_reads, dup_keys = s.dup_keys, dup_ms = s.dup_ms,
            dup_top = s.dup_top, busy_waits = s.waits, busy_wait_ms = s.wait_ms;
            "round summary: {}", s.human
        );
        Some(s.human)
    }
}

/// Record an engine operation or upkeep step of the round's own thread.
pub fn phase_ms(name: &str, ms: u64) {
    let me = std::thread::current().id();
    with(|c| {
        if c.thread == me {
            c.phases.push((word(name), ms));
        }
    });
}

/// An engine operation (`run_op`) that took `ms`: `pull`, `push`, `sync`,
/// the engine's upkeep. Named by what it is and, for a folder, the first
/// eight characters of its id, never by a path.
pub fn op(what: &str, subject: &str, ms: u64) {
    if !ACTIVE.load(Ordering::Relaxed) {
        return;
    }
    phase_ms(&op_name(what, subject), ms);
}

/// The phase name of an operation: `pull.aaaa1111`, `sync.all`, `read file`.
pub fn op_name(what: &str, subject: &str) -> String {
    let id = subject.len() >= 16 && subject.chars().all(|c| c.is_ascii_hexdigit());
    if id {
        format!("{what}.{}", &subject[..8])
    } else if subject == "all folders" {
        format!("{what}.all")
    } else {
        what.to_string()
    }
}

/// Times a phase until dropped.
pub struct Phase {
    name: &'static str,
    t: Instant,
}

/// `let _p = perf::phase("records");`
pub fn phase(name: &'static str) -> Phase {
    Phase {
        name,
        t: Instant::now(),
    }
}

impl Drop for Phase {
    fn drop(&mut self) {
        if ACTIVE.load(Ordering::Relaxed) {
            phase_ms(self.name, self.t.elapsed().as_millis() as u64);
        }
    }
}

/// One request to a storage. `after` is the `start_after` of a paged list.
#[allow(clippy::too_many_arguments)]
pub fn storage_request(
    storage: &str,
    op: &str,
    key: &str,
    after: &str,
    sent: u64,
    got: u64,
    ms: u64,
    ok: bool,
) {
    if !ACTIVE.load(Ordering::Relaxed) {
        return;
    }
    let name = word(storage);
    with(|c| c.storage(&name, op, key, after, sent, got, ms, ok));
}

impl Collector {
    fn new(kind: &str, why: &str) -> Collector {
        Collector {
            id: NEXT_ID.fetch_add(1, Ordering::Relaxed),
            started: Instant::now(),
            kind: word(kind),
            why: word(why),
            thread: std::thread::current().id(),
            phases: Vec::new(),
            routes: BTreeMap::new(),
            storages: BTreeMap::new(),
            reads: HashMap::new(),
            waits: 0,
            wait_ms: 0,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn storage(
        &mut self,
        name: &str,
        op: &str,
        key: &str,
        after: &str,
        sent: u64,
        got: u64,
        ms: u64,
        ok: bool,
    ) {
        let block = crate::storage::is_block_key(key);
        let (mut up, mut down) = (0, 0);
        if ok && matches!(op, "get" | "get_range") {
            down = got;
        }
        if ok && op.starts_with("put") {
            up = sent;
        }
        let s = self.storages.entry(name.to_string()).or_default();
        s.requests += 1;
        s.ms += ms;
        s.sent += up;
        s.got += down;
        if !ok {
            s.errors += 1;
        }
        if ms >= s.slow_ms {
            s.slow_ms = ms;
            s.slow = format!("{op}@{}", key_prefix(key));
        }
        let at = self.started.elapsed().as_millis() as u64;
        if block && ok && (up > 0 || down > 0) {
            let (dir, bytes) = if down > 0 {
                (Dir::Down, down)
            } else {
                (Dir::Up, up)
            };
            add_transfer(self, format!("storage-{name}"), dir, bytes, ms, at, true);
        }
        if !block && matches!(op, "get" | "list" | "list_after" | "exists") {
            let k = (
                name.to_string(),
                op.to_string(),
                key.to_string(),
                after.to_string(),
            );
            if self.reads.len() < MAX_READS || self.reads.contains_key(&k) {
                let r = self.reads.entry(k).or_default();
                r.count += 1;
                r.ms += ms;
            }
        }
    }
}

/// A request of a storage tried again (a network error or a 5xx).
pub fn storage_retry(storage: &str) {
    let name = word(storage);
    with(|c| c.storages.entry(name).or_default().retries += 1);
}

/// Bytes moved with a peer. `route` is `p2p-direct`, `p2p-lan` or
/// `p2p-relay`; `ms` is 0 when the duration is not known (a served answer).
pub fn transfer(route: &str, dir: Dir, bytes: u64, ms: u64, object: bool) {
    with(|c| {
        let at = c.started.elapsed().as_millis() as u64;
        add_transfer(c, route.to_string(), dir, bytes, ms, at, object);
    });
}

/// The route label of a peer path as the traffic view names it.
pub fn p2p_route(label: &str) -> &'static str {
    if label.starts_with("direct-lan") {
        "p2p-lan"
    } else if label.starts_with("direct") {
        "p2p-direct"
    } else {
        "p2p-relay"
    }
}

fn add_transfer(
    c: &mut Collector,
    route: String,
    dir: Dir,
    bytes: u64,
    ms: u64,
    at: u64,
    object: bool,
) {
    let r = c.routes.entry((route, dir)).or_default();
    r.bytes += bytes;
    r.objects += object as u64;
    r.summed_ms += ms;
    if ms > 0 && r.intervals.len() < MAX_INTERVALS {
        r.intervals.push((at.saturating_sub(ms), at));
    }
    r.first.get_or_insert(at.saturating_sub(ms));
    r.last = r.last.max(at);
}

/// A request to the local API that waited `ms` for the engine.
pub fn busy_wait(ms: u64) {
    with(|c| {
        c.waits += 1;
        c.wait_ms += ms;
    });
}

/// Whether a round is open.
pub fn active() -> bool {
    ACTIVE.load(Ordering::Relaxed)
}

/// The top of a storage key for the log: ids, numbers and file names
/// become `*`, so a prefix like `vault/folders/*/*/*` says what was read
/// without naming anything.
pub fn key_prefix(key: &str) -> String {
    let mut out: Vec<String> = Vec::new();
    for seg in key.trim_matches('/').split('/').filter(|s| !s.is_empty()) {
        let hex = seg.len() >= 2 && seg.chars().all(|c| c.is_ascii_hexdigit());
        let numbered = seg.len() >= 8 && seg.chars().any(|c| c.is_ascii_digit());
        out.push(if hex || numbered {
            "*".into()
        } else {
            seg.replace([':', ',', ' ', '='], "_")
        });
        if out.len() == 4 {
            break;
        }
    }
    if out.is_empty() {
        "-".into()
    } else {
        out.join("/")
    }
}

/// One word for a field value: no spaces, commas, colons or `=`.
fn word(s: &str) -> String {
    let w: String = s
        .chars()
        .map(|c| {
            if c.is_whitespace() || matches!(c, ',' | ':' | '=' | '"') {
                '_'
            } else {
                c
            }
        })
        .collect();
    if w.is_empty() {
        "-".into()
    } else {
        w
    }
}

/// The numbers of a closed round, as the fields of the log line.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Summary {
    pub kind: String,
    pub why: String,
    pub total_ms: u64,
    pub sync_ms: u64,
    pub upkeep_ms: u64,
    pub phases: String,
    pub routes: String,
    pub storages: String,
    pub reads: u64,
    pub dup_reads: u64,
    pub dup_keys: u64,
    pub dup_ms: u64,
    pub dup_top: String,
    pub waits: u64,
    pub wait_ms: u64,
    pub human: String,
}

fn merged_ms(iv: &mut [(u64, u64)]) -> u64 {
    iv.sort_unstable();
    let mut total = 0;
    let mut cur: Option<(u64, u64)> = None;
    for &(s, e) in iv.iter() {
        match cur {
            Some((cs, ce)) if s <= ce => cur = Some((cs, ce.max(e))),
            Some((cs, ce)) => {
                total += ce - cs;
                cur = Some((s, e));
            }
            None => cur = Some((s, e)),
        }
    }
    total + cur.map(|(s, e)| e - s).unwrap_or(0)
}

fn mbps(bytes: u64, ms: u64) -> f64 {
    if ms == 0 {
        0.0
    } else {
        bytes as f64 / 1e6 / (ms as f64 / 1000.0)
    }
}

impl Collector {
    fn summary(mut self, ok: bool) -> Summary {
        let total_ms = self.started.elapsed().as_millis() as u64;
        // The sum of the phases of one name (a folder's pull is `pull.<id>`).
        let mut sums: Vec<(String, u64)> = Vec::new();
        for (n, ms) in &self.phases {
            match sums.iter_mut().find(|(m, _)| m == n) {
                Some((_, t)) => *t += ms,
                None => sums.push((n.clone(), *ms)),
            }
        }
        let sync_ms = sums
            .iter()
            .find(|(n, _)| n.starts_with("sync."))
            .map(|p| p.1)
            .unwrap_or(0);
        let upkeep_ms: u64 = sums
            .iter()
            .filter(|(n, _)| n.starts_with("upkeep."))
            .map(|p| p.1)
            .sum();
        let phases = if sums.is_empty() {
            "-".to_string()
        } else {
            sums.iter()
                .map(|(n, ms)| format!("{n}:{ms}"))
                .collect::<Vec<_>>()
                .join(",")
        };

        let mut routes = Vec::new();
        let mut best: Option<(String, f64)> = None;
        let (mut down, mut up) = (0u64, 0u64);
        for ((name, dir), r) in self.routes.iter_mut() {
            let busy = if r.intervals.is_empty() {
                r.last.saturating_sub(r.first.unwrap_or(0))
            } else {
                merged_ms(&mut r.intervals)
            };
            let rate = mbps(r.bytes, busy);
            routes.push(format!(
                "{name}/{}:{}:{}:{busy}:{rate:.2}",
                dir.name(),
                r.objects,
                r.bytes
            ));
            if *dir == Dir::Down {
                down += r.bytes;
                if best.as_ref().map(|b| r.bytes as f64 > b.1).unwrap_or(true) {
                    best = Some((format!("{name} {rate:.1} MB/s"), r.bytes as f64));
                }
            } else {
                up += r.bytes;
            }
        }

        let mut storages = Vec::new();
        let (mut reqs, mut req_ms) = (0, 0);
        for (name, s) in &self.storages {
            reqs += s.requests;
            req_ms += s.ms;
            storages.push(format!(
                "{name}:{}:{}:{}:{}:{}:{}:{}:{}",
                s.requests,
                s.ms,
                s.retries,
                s.errors,
                s.sent,
                s.got,
                if s.slow.is_empty() { "-" } else { &s.slow },
                s.slow_ms
            ));
        }

        let reads: u64 = self.reads.values().map(|r| r.count).sum();
        let dups: Vec<(&ReadKey, &ReadAgg)> =
            self.reads.iter().filter(|(_, r)| r.count > 1).collect();
        let dup_reads: u64 = dups.iter().map(|(_, r)| r.count - 1).sum();
        // What the repeats cost: the time of every read but the first,
        // taken as the average of its reads.
        let dup_ms: u64 = dups
            .iter()
            .map(|(_, r)| r.ms / r.count * (r.count - 1))
            .sum();
        // The repeated prefixes, most repeats first.
        let mut by_prefix: BTreeMap<String, u64> = BTreeMap::new();
        for ((_, op, key, _), r) in &dups {
            *by_prefix
                .entry(format!("{op}@{}", key_prefix(key)))
                .or_default() += r.count - 1;
        }
        let mut top: Vec<(String, u64)> = by_prefix.into_iter().collect();
        top.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
        let dup_keys = self.reads.values().filter(|r| r.count > 1).count() as u64;
        let dup_top = if top.is_empty() {
            "-".to_string()
        } else {
            top.iter()
                .take(3)
                .map(|(p, n)| format!("{p}:{n}"))
                .collect::<Vec<_>>()
                .join(",")
        };

        let mut human = format!(
            "{} ({}) {:.1} s",
            self.kind,
            self.why,
            total_ms as f64 / 1000.0
        );
        if !ok {
            human.push_str(", failed");
        }
        if down > 0 {
            human.push_str(&format!(", down {}", crate::util::human_bytes(down)));
            if let Some((r, _)) = &best {
                human.push_str(&format!(" (best {r})"));
            }
        }
        if up > 0 {
            human.push_str(&format!(", up {}", crate::util::human_bytes(up)));
        }
        if reqs > 0 {
            human.push_str(&format!(
                ", {reqs} storage requests {:.1} s summed",
                req_ms as f64 / 1000.0
            ));
        }
        if dup_reads > 0 {
            human.push_str(&format!(
                ", {dup_reads} repeated reads ~{:.1} s",
                dup_ms as f64 / 1000.0
            ));
        }
        if self.wait_ms > 0 {
            human.push_str(&format!(
                ", API waited {:.1} s",
                self.wait_ms as f64 / 1000.0
            ));
        }
        if let Some((n, ms)) = sums
            .iter()
            .filter(|(n, _)| !n.starts_with("sync."))
            .max_by_key(|p| p.1)
        {
            human.push_str(&format!(", longest step {n} {:.1} s", *ms as f64 / 1000.0));
        }

        Summary {
            kind: self.kind,
            why: self.why,
            total_ms,
            sync_ms,
            upkeep_ms,
            phases,
            routes: if routes.is_empty() {
                "-".into()
            } else {
                routes.join(",")
            },
            storages: if storages.is_empty() {
                "-".into()
            } else {
                storages.join(",")
            },
            reads,
            dup_reads,
            dup_keys,
            dup_ms,
            dup_top,
            waits: self.waits,
            wait_ms: self.wait_ms,
            human,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // The collectors here are local ones: the process-wide one is shared by
    // every test that syncs, so only `tests/perf_summary.rs` (a process of
    // its own) goes through it.
    fn at(c: &mut Collector, ms: u64) {
        c.started = Instant::now() - std::time::Duration::from_millis(ms);
    }

    #[test]
    fn a_round_adds_up_requests_transfers_and_repeats() {
        let mut c = Collector::new("sync", "requested");
        for (n, ms) in [
            ("sync.all", 900),
            ("pull.abc", 700),
            ("upkeep.trash", 40),
            ("upkeep.scrub", 10),
        ] {
            c.phases.push((n.into(), ms));
        }
        let rec = "vault/devices/0123456789abcdef/0000000000000001-0000.rec";
        // Two reads of one record and one of another; packs are not records.
        c.storage("box", "get", rec, "", 0, 69, 500, true);
        c.storage("box", "get", rec, "", 0, 69, 700, true);
        c.storage("box", "list", "vault/epochs/", "", 0, 0, 100, true);
        let pack = "packs/dd/ddef0123456789abcdef";
        c.storage("box", "get_range", pack, "", 0, 4_000_000, 800, true);
        c.storage("box", "get_range", pack, "", 0, 4_000_000, 800, true);
        c.storage("box", "put", "vault/peers/a/1.rec", "", 69, 1, 1900, false);
        c.storages.get_mut("box").unwrap().retries += 1;
        // Two fetches side by side, 1 s each: 2 s summed, 1 s of wall clock.
        at(&mut c, 2000);
        add_transfer(
            &mut c,
            "p2p-direct".into(),
            Dir::Down,
            8_000_000,
            1000,
            1500,
            true,
        );
        add_transfer(
            &mut c,
            "p2p-direct".into(),
            Dir::Down,
            8_000_000,
            1000,
            1500,
            true,
        );
        add_transfer(&mut c, "p2p-lan".into(), Dir::Up, 100, 0, 1600, false);
        c.waits = 1;
        c.wait_ms = 250;
        let s = c.summary(true);
        assert_eq!((s.reads, s.dup_reads, s.dup_keys), (3, 1, 1));
        assert_eq!(s.dup_ms, 600);
        assert_eq!(s.dup_top, "get@vault/devices/*/*:1");
        assert_eq!((s.sync_ms, s.upkeep_ms), (900, 50));
        assert!(s.phases.contains("pull.abc:700"), "{}", s.phases);
        assert!(
            s.storages
                .starts_with("box:6:4800:1:1:0:8000138:put@vault/peers/a/1.rec:1900"),
            "{}",
            s.storages
        );
        // Summed 2 s, busy 1 s: 16 MB in 1 s.
        assert!(
            s.routes.contains("p2p-direct/down:2:16000000:1000:16.00"),
            "{}",
            s.routes
        );
        assert!(
            s.routes.contains("storage-box/down:2:8000000:"),
            "{}",
            s.routes
        );
        // Served with no duration: from its first to its last event.
        assert!(s.routes.contains("p2p-lan/up:0:100:"), "{}", s.routes);
        assert_eq!((s.waits, s.wait_ms), (1, 250));
        assert!(s.human.contains("1 repeated reads"), "{}", s.human);
        assert!(!s.human.contains('='), "{}", s.human);
    }

    #[test]
    fn a_failed_round_with_nothing_else_has_empty_lists() {
        let s = Collector::new("sync", "interval").summary(false);
        assert_eq!(
            (s.phases.as_str(), s.routes.as_str(), s.storages.as_str()),
            ("-", "-", "-")
        );
        assert_eq!(s.dup_top, "-");
        assert!(s.human.contains("failed"));
    }

    #[test]
    fn overlapping_intervals_are_merged() {
        let mut v = vec![(0, 1000), (200, 1200), (3000, 3500)];
        assert_eq!(merged_ms(&mut v), 1700);
        assert_eq!(merged_ms(&mut []), 0);
    }

    #[test]
    fn operations_are_named_by_folder_prefix_and_never_by_path() {
        let names = [
            op_name("pull", "aaaa1111bbbb2222cccc3333dddd4444"),
            op_name("sync", "all folders"),
            op_name("read file", "docs/secret name.txt"),
        ];
        assert_eq!(names, ["pull.aaaa1111", "sync.all", "read file"]);
    }

    #[test]
    fn key_prefixes_name_no_ids_or_files() {
        assert_eq!(
            key_prefix(
                "vault/folders/1111222233334444aaaabbbbccccdddd/dev/0000000000000001-0000.rec"
            ),
            "vault/folders/*/dev"
        );
        assert_eq!(key_prefix("packs/dd/ddef077ada10afc732508"), "packs/*/*");
        assert_eq!(
            key_prefix("/vault/storage-id.json"),
            "vault/storage-id.json"
        );
        assert_eq!(key_prefix(""), "-");
    }

    #[test]
    fn a_stale_round_cannot_close_a_newer_one() {
        let first = Collector::new("sync", "a").id;
        let second = Collector::new("sync", "b").id;
        assert_ne!(first, second);
        // Nothing is open here: closing either is a no-op.
        assert!(end(first).is_none());
    }
}
