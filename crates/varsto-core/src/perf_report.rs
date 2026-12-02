// SPDX-License-Identifier: AGPL-3.0-only
//! `varsto log perf`: read Varsto log files and show where the time of the
//! sync rounds went. Reads the `round summary` lines of this version
//! (`perf.rs`) and, for logs of older versions, rebuilds the rounds from the
//! lines they have (`sync start`, `pull done … ms= result=`, `storage
//! request … ms=`, `p2p request … ms=`, `service sync round`, `service upkeep
//! after sync`). Everything is read as text, line by line.

use serde::Serialize;
use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};

/// One log line: `TS LEVEL component[pid/thread] target: message key=value …`.
#[derive(Debug, Default, Clone, PartialEq)]
pub struct Line {
    pub ts: String,
    pub level: String,
    pub pid: u32,
    pub thread: String,
    pub msg: String,
    pub kv: Vec<(String, String)>,
}

impl Line {
    pub fn get(&self, k: &str) -> Option<&str> {
        self.kv
            .iter()
            .find(|(n, _)| n == k)
            .map(|(_, v)| v.as_str())
    }
    pub fn num(&self, k: &str) -> Option<u64> {
        self.get(k)?.parse().ok()
    }
}

/// Split a log line; `None` for a line that is not one (a continuation).
pub fn parse_line(line: &str) -> Option<Line> {
    // Three words (`INFO` is padded with a second space), then the rest.
    let mut rest = line;
    let mut words = [""; 3];
    for w in words.iter_mut() {
        rest = rest.trim_start_matches(' ');
        let (a, b) = rest.split_once(' ')?;
        *w = a;
        rest = b;
    }
    let [ts, level, who] = words;
    let rest = rest.trim_start_matches(' ');
    if !ts.ends_with('Z') || ts.len() < 20 {
        return None;
    }
    let (comp, tail) = who.split_once('[')?;
    let _ = comp;
    let (pid, thread) = tail.trim_end_matches(']').split_once('/')?;
    // `target: message kv…`
    let rest = rest.split_once(": ").map(|(_, r)| r).unwrap_or(rest);
    let mut out = Line {
        ts: ts.to_string(),
        level: level.to_string(),
        pid: pid.parse().ok()?,
        thread: thread.to_string(),
        ..Default::default()
    };
    // Words up to the first `name=value` are the message.
    let b = rest.as_bytes();
    let mut i = 0;
    let mut msg_end = rest.len();
    let mut seen_kv = false;
    while i < b.len() {
        while i < b.len() && b[i] == b' ' {
            i += 1;
        }
        let start = i;
        let mut j = i;
        while j < b.len() && (b[j].is_ascii_alphanumeric() || b[j] == b'_' || b[j] == b'.') {
            j += 1;
        }
        let is_kv = j > start && j < b.len() && b[j] == b'=';
        if !is_kv {
            // A word of the message; a kv after it may still come.
            if seen_kv {
                // Text after the fields (not expected): ignore the rest.
                break;
            }
            while i < b.len() && b[i] != b' ' {
                i += 1;
            }
            continue;
        }
        if !seen_kv {
            msg_end = start;
            seen_kv = true;
        }
        let name = &rest[start..j];
        let (value, next) = read_value(rest, j + 1);
        out.kv.push((name.to_string(), value));
        i = next;
    }
    out.msg = rest[..msg_end].trim().to_string();
    Some(out)
}

fn read_value(s: &str, from: usize) -> (String, usize) {
    let b = s.as_bytes();
    let mut i = from;
    if i >= b.len() {
        return (String::new(), i);
    }
    match b[i] {
        b'"' => {
            let mut v = String::new();
            i += 1;
            while i < b.len() && b[i] != b'"' {
                if b[i] == b'\\' && i + 1 < b.len() {
                    i += 1;
                }
                let ch = s[i..].chars().next().unwrap_or(' ');
                v.push(ch);
                i += ch.len_utf8();
            }
            (v, (i + 1).min(b.len()))
        }
        b'{' | b'[' => {
            // JSON (possibly cut at the end of the line): to the closing bracket.
            let (mut depth, mut instr) = (0i32, false);
            while i < b.len() {
                match b[i] {
                    b'\\' if instr => i += 1,
                    b'"' => instr = !instr,
                    b'{' | b'[' if !instr => depth += 1,
                    b'}' | b']' if !instr => {
                        depth -= 1;
                        if depth == 0 {
                            i += 1;
                            break;
                        }
                    }
                    _ => {}
                }
                i += 1;
            }
            let i = i.min(b.len());
            (s[from..i].to_string(), i)
        }
        _ => {
            let mut j = i;
            while j < b.len() && b[j] != b' ' {
                j += 1;
            }
            (s[i..j].to_string(), j)
        }
    }
}

/// Milliseconds since 1970 of `2026-11-30T20:01:30.875Z`.
pub fn ts_ms(ts: &str) -> Option<i64> {
    let n = |a: usize, b: usize| ts.get(a..b)?.parse::<i64>().ok();
    let (y, m, d) = (n(0, 4)?, n(5, 7)?, n(8, 10)?);
    let (h, mi, s) = (n(11, 13)?, n(14, 16)?, n(17, 19)?);
    let ms = ts
        .get(20..23)
        .and_then(|x| x.parse::<i64>().ok())
        .unwrap_or(0);
    let (y2, m2) = if m <= 2 { (y - 1, m + 9) } else { (y, m - 3) };
    let era = y2.div_euclid(400);
    let yoe = y2 - era * 400;
    let doy = (153 * m2 + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    Some(((days * 24 + h) * 60 + mi) * 60_000 + s * 1000 + ms)
}

#[derive(Debug, Default, Clone, Serialize, PartialEq)]
pub struct RouteRep {
    pub route: String,
    pub dir: String,
    pub objects: u64,
    pub bytes: u64,
    pub ms: u64,
    pub mbps: f64,
}

#[derive(Debug, Default, Clone, Serialize, PartialEq)]
pub struct StorageRep {
    pub name: String,
    pub requests: u64,
    pub ms: u64,
    pub retries: u64,
    pub errors: u64,
    pub sent: u64,
    pub got: u64,
    pub slowest: String,
    pub slowest_ms: u64,
}

#[derive(Debug, Default, Clone, Serialize, PartialEq)]
pub struct RoundRep {
    pub pid: u32,
    pub start: String,
    pub kind: String,
    pub why: String,
    pub ok: bool,
    pub total_ms: u64,
    pub sync_ms: u64,
    pub upkeep_ms: u64,
    pub phases: Vec<(String, u64)>,
    pub routes: Vec<RouteRep>,
    pub storages: Vec<StorageRep>,
    pub reads: u64,
    pub dup_reads: u64,
    pub dup_keys: u64,
    pub dup_ms: u64,
    pub dup_top: Vec<(String, u64)>,
    pub waits: u64,
    pub wait_ms: u64,
    /// Rebuilt from an older log's lines, not read from a summary.
    pub rebuilt: bool,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct SlowRequest {
    pub ts: String,
    pub storage: String,
    pub op: String,
    pub key: String,
    pub ms: u64,
    pub bytes: u64,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Wait {
    pub ts: String,
    pub waiter: String,
    pub holder: String,
    pub ms: u64,
}

#[derive(Debug, Default, Clone, Serialize)]
pub struct Report {
    pub files: usize,
    pub lines: u64,
    pub first: String,
    pub last: String,
    pub rounds: Vec<RoundRep>,
    pub slowest_requests: Vec<SlowRequest>,
    pub waits: Vec<Wait>,
    /// `fetch: x MB/s` lines: (count, lowest, highest, mean).
    pub fetch_rates: Option<(u64, f64, f64, f64)>,
    pub notes: Vec<String>,
}

const KEEP_SLOW: usize = 40;

/// A route's totals and the `(start, end)` of each transfer.
type Timed = (RouteRep, Vec<(i64, i64)>);

#[derive(Default)]
struct Open {
    start: String,
    start_ms: i64,
    thread: String,
    why: String,
    first_pull_ms: Option<i64>,
    sync_ms: Option<u64>,
    phases: Vec<(String, u64)>,
    storages: BTreeMap<String, StorageRep>,
    reads: HashMap<(String, String, String), (u64, u64)>,
    result_routes: Vec<RouteRep>,
    raw_down: (u64, u64, i64, i64),
    timed: BTreeMap<(String, String), Timed>,
    waits: u64,
    wait_ms: u64,
    pulled_any: bool,
    failed: bool,
}

/// Reads lines in time order and builds the report.
#[derive(Default)]
pub struct Reader {
    report: Report,
    open: HashMap<u32, Open>,
    rates: Vec<f64>,
}

fn json_num(s: &str, name: &str) -> Option<u64> {
    let pat = format!("\"{name}\":");
    let i = s.find(&pat)? + pat.len();
    let digits: String = s[i..].chars().take_while(|c| c.is_ascii_digit()).collect();
    digits.parse().ok()
}

fn is_record_read(op: &str, key: &str) -> bool {
    matches!(op, "get" | "list") && !key.contains("chunks/") && !key.contains("packs/")
}

fn short(key: &str) -> String {
    crate::perf::key_prefix(key)
}

impl Reader {
    pub fn new() -> Reader {
        Reader::default()
    }

    pub fn file_done(&mut self) {
        self.report.files += 1;
    }

    pub fn push(&mut self, raw: &str) {
        self.report.lines += 1;
        let Some(l) = parse_line(raw) else { return };
        if self.report.first.is_empty() {
            self.report.first = l.ts.clone();
        }
        self.report.last = l.ts.clone();
        let msg = l.msg.as_str();
        if msg.starts_with("round summary") {
            if let Some(r) = summary_from(&l) {
                self.report.rounds.push(r);
            }
            return;
        }
        if msg == "waited for the engine" {
            self.report.waits.push(Wait {
                ts: l.ts.clone(),
                waiter: l.get("waiter").unwrap_or("").into(),
                holder: l.get("holder").unwrap_or("").into(),
                ms: l.num("ms").unwrap_or(0),
            });
            if let Some(o) = self.open.get_mut(&l.pid) {
                o.waits += 1;
                o.wait_ms += l.num("ms").unwrap_or(0);
            }
            return;
        }
        if let Some(rest) = msg.strip_prefix("fetch: ") {
            if let Some(v) = rest
                .split(" MB/s")
                .next()
                .and_then(|v| v.parse::<f64>().ok())
            {
                self.rates.push(v);
            }
            return;
        }
        if msg == "storage request" || msg.starts_with("storage request failed") {
            self.storage_line(&l);
            return;
        }
        if msg == "p2p request" {
            self.p2p_line(&l);
            return;
        }
        if msg.starts_with("s3: ") && msg.contains("trying again") {
            if let (Some(o), Some(s)) = (self.open.get_mut(&l.pid), l.get("storage")) {
                o.storages.entry(s.into()).or_default().retries += 1;
            }
            return;
        }
        if msg == "api request" && l.get("answer") == Some("busy") {
            // An older log: the request waited for the engine and gave up.
            if let Some(o) = self.open.get_mut(&l.pid) {
                o.waits += 1;
                o.wait_ms += l.num("ms").unwrap_or(0);
            }
            return;
        }
        self.legacy_round_line(&l);
    }

    fn storage_line(&mut self, l: &Line) {
        let (Some(storage), Some(op), Some(key)) = (l.get("storage"), l.get("op"), l.get("key"))
        else {
            return;
        };
        let ms = l.num("ms").unwrap_or(0);
        // The HTTP-level lines (upper case) repeat the logical ones.
        if op.chars().any(|c| c.is_ascii_uppercase()) {
            return;
        }
        let bytes = if op.starts_with("put") {
            l.num("sent")
        } else {
            l.num("result").or(l.num("got"))
        }
        .unwrap_or(0);
        let ok = !l.msg.starts_with("storage request failed");
        let slow = SlowRequest {
            ts: l.ts.clone(),
            storage: storage.into(),
            op: op.into(),
            key: short(key),
            ms,
            bytes: if matches!(op, "get" | "get_range") || op.starts_with("put") {
                bytes
            } else {
                0
            },
        };
        push_slow(&mut self.report.slowest_requests, slow.clone());
        let Some(o) = self.open.get_mut(&l.pid) else {
            return;
        };
        let s = o
            .storages
            .entry(storage.into())
            .or_insert_with(|| StorageRep {
                name: storage.into(),
                ..Default::default()
            });
        s.requests += 1;
        s.ms += ms;
        if !ok {
            s.errors += 1;
        } else if matches!(op, "get" | "get_range") {
            s.got += slow.bytes;
        } else if op.starts_with("put") {
            s.sent += slow.bytes;
        }
        if ms >= s.slowest_ms {
            s.slowest_ms = ms;
            s.slowest = format!("{op}@{}", slow.key);
        }
        if is_record_read(op, key) {
            let e = o
                .reads
                .entry((storage.into(), op.into(), key.into()))
                .or_default();
            e.0 += 1;
            e.1 += ms;
        }
    }

    fn p2p_line(&mut self, l: &Line) {
        let (Some(path), Some(bytes)) = (l.get("path"), l.num("bytes")) else {
            return;
        };
        if l.num("status") != Some(200) {
            return;
        }
        let route = crate::perf::p2p_route(l.get("route").unwrap_or("direct")).to_string();
        let ms = l.num("ms").unwrap_or(0);
        let end = ts_ms(&l.ts).unwrap_or(0);
        let Some(o) = self.open.get_mut(&l.pid) else {
            return;
        };
        let e = o
            .timed
            .entry((route.clone(), "down".into()))
            .or_insert_with(|| {
                (
                    RouteRep {
                        route,
                        dir: "down".into(),
                        ..Default::default()
                    },
                    Vec::new(),
                )
            });
        e.0.bytes += bytes;
        e.0.objects += path.starts_with("/p2p/object/") as u64;
        e.1.push((end - ms as i64, end));
    }

    fn legacy_round_line(&mut self, l: &Line) {
        let pid = l.pid;
        let msg = l.msg.as_str();
        // The raw transport line of an object: bytes only, no time.
        if msg.contains("/p2p/object/") && msg.contains(" -> ") {
            if let (Some(o), Some(n)) = (self.open.get_mut(&pid), msg.rsplit(", ").next()) {
                if let Some(b) = n.strip_suffix(" bytes").and_then(|b| b.parse::<u64>().ok()) {
                    let t = ts_ms(&l.ts).unwrap_or(0);
                    o.raw_down.0 += 1;
                    o.raw_down.1 += b;
                    if o.raw_down.2 == 0 {
                        o.raw_down.2 = t;
                    }
                    o.raw_down.3 = t;
                }
            }
            return;
        }
        if msg == "sync start" && l.thread == "main" {
            self.finish_open(pid, None);
            self.open.insert(
                pid,
                Open {
                    start: l.ts.clone(),
                    start_ms: ts_ms(&l.ts).unwrap_or(0),
                    thread: l.thread.clone(),
                    ..Default::default()
                },
            );
            return;
        }
        if msg == "sync failed" {
            if let Some(o) = self.open.get_mut(&pid) {
                o.failed = true;
            }
            return;
        }
        let Some(o) = self.open.get_mut(&pid) else {
            return;
        };
        if msg == "pull start" && o.first_pull_ms.is_none() {
            o.first_pull_ms = ts_ms(&l.ts);
            return;
        }
        if msg == "service sync round" {
            o.sync_ms = l.num("ms");
            o.why = l.get("why").unwrap_or("").into();
            return;
        }
        if msg.starts_with("service upkeep after sync") {
            let up = l.num("ms").unwrap_or(0);
            self.finish_open(pid, Some(up));
            return;
        }
        if l.thread != o.thread {
            return;
        }
        if let Some(what) = msg.strip_suffix(" done") {
            let Some(ms) = l.num("ms") else { return };
            let subject = l.get("subject").unwrap_or("");
            let name = crate::perf::op_name(&what.replace(' ', "_"), subject);
            if what == "sync" {
                o.sync_ms.get_or_insert(ms);
                return;
            }
            if what == "pull" {
                o.pulled_any = true;
                let result = l.get("result").unwrap_or("");
                if let Some(total) = json_num(result, "bytes_downloaded").filter(|b| *b > 0) {
                    let from_peers = json_num(result, "bytes_from_peers").unwrap_or(0);
                    let chunks = json_num(result, "chunks_downloaded").unwrap_or(0);
                    let peer_chunks = json_num(result, "chunks_from_peers").unwrap_or(0);
                    for (route, bytes, objects) in [
                        ("peers", from_peers, peer_chunks),
                        (
                            "storages",
                            total.saturating_sub(from_peers),
                            chunks.saturating_sub(peer_chunks),
                        ),
                    ] {
                        if bytes > 0 {
                            o.result_routes.push(RouteRep {
                                route: route.into(),
                                dir: "down".into(),
                                objects,
                                bytes,
                                ms,
                                mbps: round2(bytes as f64 / 1e6 / (ms.max(1) as f64 / 1000.0)),
                            });
                        }
                    }
                }
            }
            o.phases.push((name, ms));
        }
    }

    fn finish_open(&mut self, pid: u32, upkeep: Option<u64>) {
        let Some(mut o) = self.open.remove(&pid) else {
            return;
        };
        let Some(sync_ms) = o.sync_ms else { return };
        let upkeep_ms = upkeep.unwrap_or(0);
        let mut r = RoundRep {
            pid,
            start: o.start.clone(),
            kind: "sync".into(),
            why: if o.why.is_empty() {
                "-".into()
            } else {
                o.why.clone()
            },
            ok: !o.failed,
            sync_ms,
            upkeep_ms,
            total_ms: sync_ms + upkeep_ms,
            rebuilt: true,
            waits: o.waits,
            wait_ms: o.wait_ms,
            ..Default::default()
        };
        if let Some(p) = o.first_pull_ms {
            r.phases
                .push(("records.before_pull".into(), (p - o.start_ms).max(0) as u64));
        }
        r.phases.append(&mut o.phases);
        // Routes: the pull's own totals, else the transfers seen in the lines.
        r.routes = std::mem::take(&mut o.result_routes);
        for ((_, _), (mut rep, mut iv)) in std::mem::take(&mut o.timed) {
            if !r.routes.is_empty() {
                break;
            }
            iv.sort_unstable();
            let mut busy = 0i64;
            let mut cur: Option<(i64, i64)> = None;
            for (s, e) in iv {
                match cur {
                    Some((cs, ce)) if s <= ce => cur = Some((cs, ce.max(e))),
                    Some((cs, ce)) => {
                        busy += ce - cs;
                        cur = Some((s, e));
                    }
                    None => cur = Some((s, e)),
                }
            }
            busy += cur.map(|(s, e)| e - s).unwrap_or(0);
            rep.ms = busy.max(0) as u64;
            rep.mbps = round2(rep.bytes as f64 / 1e6 / (busy.max(1) as f64 / 1000.0));
            r.routes.push(rep);
        }
        if r.routes.is_empty() && o.raw_down.0 > 0 {
            let span = (o.raw_down.3 - o.raw_down.2).max(1) as u64;
            r.routes.push(RouteRep {
                route: "p2p".into(),
                dir: "down".into(),
                objects: o.raw_down.0,
                bytes: o.raw_down.1,
                ms: span,
                mbps: round2(o.raw_down.1 as f64 / 1e6 / (span as f64 / 1000.0)),
            });
        }
        r.storages = o.storages.into_values().collect();
        r.reads = o.reads.values().map(|v| v.0).sum();
        let mut top: BTreeMap<String, u64> = BTreeMap::new();
        for ((_, op, key), (n, ms)) in &o.reads {
            if *n > 1 {
                r.dup_keys += 1;
                r.dup_reads += n - 1;
                r.dup_ms += ms / n * (n - 1);
                *top.entry(format!("{op}@{}", short(key))).or_default() += n - 1;
            }
        }
        let mut top: Vec<(String, u64)> = top.into_iter().collect();
        top.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
        top.truncate(5);
        r.dup_top = top;
        self.report.rounds.push(r);
    }

    pub fn finish(mut self) -> Report {
        let pids: Vec<u32> = self.open.keys().copied().collect();
        for p in pids {
            self.finish_open(p, None);
        }
        let mut r = self.report;
        r.slowest_requests
            .sort_by(|a, b| b.ms.cmp(&a.ms).then(a.ts.cmp(&b.ts)));
        r.slowest_requests.truncate(KEEP_SLOW);
        r.waits.sort_by_key(|w| std::cmp::Reverse(w.ms));
        r.waits.truncate(KEEP_SLOW);
        r.rounds.sort_by(|a, b| a.start.cmp(&b.start));
        if !self.rates.is_empty() {
            let n = self.rates.len() as f64;
            let lo = self.rates.iter().cloned().fold(f64::MAX, f64::min);
            let hi = self.rates.iter().cloned().fold(0.0, f64::max);
            r.fetch_rates = Some((
                self.rates.len() as u64,
                lo,
                hi,
                self.rates.iter().sum::<f64>() / n,
            ));
        }
        if r.rounds.iter().any(|x| x.rebuilt) {
            r.notes.push(
                "Some rounds were rebuilt from the lines of an older log: routes come from the \
                 pull's totals (or the object lines), repeated reads count only `get` and `list` \
                 of the same key (a paged `list_after` has no start key in older logs), and \
                 `records.before_pull` is the time from `sync start` to the first `pull start`."
                    .into(),
            );
        }
        r
    }
}

fn round2(v: f64) -> f64 {
    (v * 100.0).round() / 100.0
}

fn push_slow(v: &mut Vec<SlowRequest>, s: SlowRequest) {
    v.push(s);
    if v.len() > KEEP_SLOW * 8 {
        v.sort_by_key(|r| std::cmp::Reverse(r.ms));
        v.truncate(KEEP_SLOW);
    }
}

fn summary_from(l: &Line) -> Option<RoundRep> {
    let mut r = RoundRep {
        pid: l.pid,
        start: l.ts.clone(),
        kind: l.get("kind")?.into(),
        why: l.get("why").unwrap_or("").into(),
        ok: l.get("ok") != Some("false"),
        total_ms: l.num("total_ms")?,
        sync_ms: l.num("sync_ms").unwrap_or(0),
        upkeep_ms: l.num("upkeep_ms").unwrap_or(0),
        reads: l.num("reads").unwrap_or(0),
        dup_reads: l.num("dup_reads").unwrap_or(0),
        dup_keys: l.num("dup_keys").unwrap_or(0),
        dup_ms: l.num("dup_ms").unwrap_or(0),
        waits: l.num("busy_waits").unwrap_or(0),
        wait_ms: l.num("busy_wait_ms").unwrap_or(0),
        ..Default::default()
    };
    // The line is written when the round ends: its start is the end less the total.
    if let Some(end) = ts_ms(&l.ts) {
        let start = end - r.total_ms as i64;
        r.start = crate::logging::rfc3339_millis(
            std::time::UNIX_EPOCH + std::time::Duration::from_millis(start.max(0) as u64),
        );
    }
    let list = |k: &str| -> Vec<String> {
        match l.get(k) {
            Some("-") | None => Vec::new(),
            Some(v) => v.split(',').map(str::to_string).collect(),
        }
    };
    for p in list("phases") {
        if let Some((n, ms)) = p.rsplit_once(':') {
            r.phases.push((n.into(), ms.parse().unwrap_or(0)));
        }
    }
    for p in list("routes") {
        let f: Vec<&str> = p.split(':').collect();
        if f.len() == 5 {
            let (route, dir) = f[0].rsplit_once('/').unwrap_or((f[0], ""));
            r.routes.push(RouteRep {
                route: route.into(),
                dir: dir.into(),
                objects: f[1].parse().unwrap_or(0),
                bytes: f[2].parse().unwrap_or(0),
                ms: f[3].parse().unwrap_or(0),
                mbps: f[4].parse().unwrap_or(0.0),
            });
        }
    }
    for p in list("storages") {
        let f: Vec<&str> = p.split(':').collect();
        if f.len() == 9 {
            r.storages.push(StorageRep {
                name: f[0].into(),
                requests: f[1].parse().unwrap_or(0),
                ms: f[2].parse().unwrap_or(0),
                retries: f[3].parse().unwrap_or(0),
                errors: f[4].parse().unwrap_or(0),
                sent: f[5].parse().unwrap_or(0),
                got: f[6].parse().unwrap_or(0),
                slowest: f[7].into(),
                slowest_ms: f[8].parse().unwrap_or(0),
            });
        }
    }
    for p in list("dup_top") {
        if let Some((n, c)) = p.rsplit_once(':') {
            r.dup_top.push((n.into(), c.parse().unwrap_or(0)));
        }
    }
    Some(r)
}

/// The log files to read, oldest first: for a directory every
/// `varsto-*.log` and `varsto-*.log.zst` (component by component, rotated
/// files before the active one), or the single file given.
pub fn files_of(path: &Path) -> std::io::Result<Vec<PathBuf>> {
    if path.is_file() {
        return Ok(vec![path.to_path_buf()]);
    }
    let mut found: Vec<(String, i64, PathBuf)> = Vec::new();
    for e in std::fs::read_dir(path)?.flatten() {
        let name = e.file_name().to_string_lossy().to_string();
        let Some(stem) = name.strip_prefix("varsto-").and_then(|n| {
            n.strip_suffix(".log.zst")
                .or_else(|| n.strip_suffix(".log"))
        }) else {
            continue;
        };
        let (comp, n) = match stem.rsplit_once('.') {
            Some((c, n)) if n.chars().all(|c| c.is_ascii_digit()) => {
                (c, n.parse::<i64>().unwrap_or(0))
            }
            Some(_) => continue, // a file being rotated
            None => (stem, 0),
        };
        // Higher numbers are older; the active file (0) is the newest.
        found.push((comp.to_string(), -n, e.path()));
    }
    found.sort();
    if found.is_empty() {
        // A bundle's `all.log` or a lone `service.log`.
        for n in ["all.log", "service.log"] {
            let p = path.join(n);
            if p.is_file() {
                return Ok(vec![p]);
            }
        }
    }
    Ok(found.into_iter().map(|f| f.2).collect())
}

/// Read every file under `path` (a file, or a log directory).
pub fn read_path(path: &Path) -> std::io::Result<Report> {
    let mut reader = Reader::new();
    for f in files_of(path)? {
        let text = crate::logging::files::read_text(&f)?;
        for line in text.lines() {
            reader.push(line);
        }
        reader.file_done();
    }
    Ok(reader.finish())
}

fn secs(ms: u64) -> String {
    if ms >= 10_000 {
        format!("{:.0} s", ms as f64 / 1000.0)
    } else if ms >= 1000 {
        format!("{:.1} s", ms as f64 / 1000.0)
    } else {
        format!("{ms} ms")
    }
}

/// The report as text: the rounds that took `min_ms` or more (the last
/// `limit` of them), one round in detail (the slowest, or the one running at
/// `at`, a time such as `2026-11-30T20:10` in UTC), and the lists after it.
pub fn render(r: &Report, min_ms: u64, limit: usize, at: Option<&str>) -> String {
    use crate::util::human_bytes as hb;
    let mut o = String::new();
    o.push_str(&format!(
        "Log performance: {} file(s), {} lines, {} to {}\n",
        r.files, r.lines, r.first, r.last
    ));
    let shown: Vec<&RoundRep> = r.rounds.iter().filter(|x| x.total_ms >= min_ms).collect();
    let skipped = r.rounds.len() - shown.len();
    o.push_str(&format!(
        "\nRounds: {} in all, {} of {} or longer{}\n",
        r.rounds.len(),
        shown.len(),
        secs(min_ms),
        if skipped > 0 {
            format!(" ({skipped} shorter left out)")
        } else {
            String::new()
        }
    ));
    if !shown.is_empty() {
        o.push_str(&format!(
            "  {:<20} {:<10} {:>8} {:>8} {:>8} {:>10} {:>10} {:>9} {:>11} {:>8}\n",
            "start (UTC)",
            "why",
            "total",
            "sync",
            "upkeep",
            "down",
            "up",
            "requests",
            "repeat reads",
            "api wait"
        ));
    }
    for x in shown.iter().skip(shown.len().saturating_sub(limit)) {
        let down: u64 = x
            .routes
            .iter()
            .filter(|r| r.dir == "down")
            .map(|r| r.bytes)
            .sum();
        let up: u64 = x
            .routes
            .iter()
            .filter(|r| r.dir == "up")
            .map(|r| r.bytes)
            .sum();
        let reqs: u64 = x.storages.iter().map(|s| s.requests).sum();
        o.push_str(&format!(
            "  {:<20} {:<10} {:>8} {:>8} {:>8} {:>10} {:>10} {:>9} {:>11} {:>8}{}\n",
            x.start.get(..19).unwrap_or(&x.start),
            x.why,
            secs(x.total_ms),
            secs(x.sync_ms),
            secs(x.upkeep_ms),
            hb(down),
            hb(up),
            reqs,
            x.dup_reads,
            secs(x.wait_ms),
            if x.ok { "" } else { "  FAILED" }
        ));
    }
    if shown.len() > limit {
        o.push_str(&format!(
            "  ({} earlier rounds left out; --limit)\n",
            shown.len() - limit
        ));
    }
    let chosen = match at {
        Some(t) => {
            // `2026-11-30T20:10` is read as 20:10:00.000.
            let full = format!("{t}{}", &"0000-00-00T00:00:00.000Z"[t.len().min(24)..]);
            let when = ts_ms(&full);
            r.rounds.iter().find(|x| {
                let s = ts_ms(&x.start).unwrap_or(0);
                when.is_some_and(|w| w >= s && w <= s + x.total_ms as i64)
            })
        }
        None => r.rounds.iter().max_by_key(|x| x.total_ms),
    };
    if at.is_some() && chosen.is_none() {
        o.push_str(&format!(
            "\nNo round was running at {}.\n",
            at.unwrap_or("")
        ));
    }
    if let Some(x) = chosen {
        o.push_str(&format!(
            "\n{} round: {} pid {} ({}), {} ({} sync, {} upkeep){}\n",
            if at.is_some() { "Chosen" } else { "Slowest" },
            x.start,
            x.pid,
            x.why,
            secs(x.total_ms),
            secs(x.sync_ms),
            secs(x.upkeep_ms),
            if x.rebuilt {
                ", rebuilt from older log lines"
            } else {
                ""
            }
        ));
        o.push_str("  Phases (a step inside another is counted in both):\n");
        let mut ph = x.phases.clone();
        ph.sort_by_key(|p| std::cmp::Reverse(p.1));
        for (n, ms) in ph.iter().take(12) {
            o.push_str(&format!("    {:<30} {:>9}\n", n, secs(*ms)));
        }
        o.push_str("  Throughput per route (bytes over the time the route was busy):\n");
        if x.routes.is_empty() {
            o.push_str("    none seen\n");
        }
        for t in &x.routes {
            o.push_str(&format!(
                "    {:<24} {:<5} {:>6} objects {:>10} in {:>8}  {:>6.2} MB/s\n",
                t.route,
                t.dir,
                t.objects,
                hb(t.bytes),
                secs(t.ms),
                t.mbps
            ));
        }
        o.push_str("  Storages:\n");
        for s in &x.storages {
            o.push_str(&format!(
                "    {:<24} {:>5} requests, {:>8} summed, {} retries, {} errors; slowest {} {}\n",
                s.name,
                s.requests,
                secs(s.ms),
                s.retries,
                s.errors,
                s.slowest,
                secs(s.slowest_ms)
            ));
        }
        o.push_str(&format!(
            "  Repeated reads: {} of {} record reads repeat {} keys, ~{} spent on the repeats\n",
            x.dup_reads,
            x.reads,
            x.dup_keys,
            secs(x.dup_ms)
        ));
        for (k, n) in &x.dup_top {
            o.push_str(&format!("    {k}  x{n}\n"));
        }
        if x.waits > 0 {
            o.push_str(&format!(
                "  API requests that waited for the engine: {} for {}\n",
                x.waits,
                secs(x.wait_ms)
            ));
        }
    }
    o.push_str("\nSlowest storage requests:\n");
    for s in r.slowest_requests.iter().take(10) {
        o.push_str(&format!(
            "  {:>8}  {}  {} {}@{}{}\n",
            secs(s.ms),
            s.ts.get(..19).unwrap_or(&s.ts),
            s.storage,
            s.op,
            s.key,
            if s.bytes > 0 {
                format!(" ({})", hb(s.bytes))
            } else {
                String::new()
            }
        ));
    }
    if let Some((n, lo, hi, mean)) = r.fetch_rates {
        o.push_str(&format!(
            "\nFetch speed samples: {n}, {lo:.1} to {hi:.1} MB/s, mean {mean:.1} MB/s\n"
        ));
    }
    if !r.waits.is_empty() {
        o.push_str("\nWaits for the engine (longest):\n");
        for w in r.waits.iter().take(10) {
            o.push_str(&format!(
                "  {:>8}  {}  {} waited for {}\n",
                secs(w.ms),
                w.ts.get(..19).unwrap_or(&w.ts),
                w.waiter,
                w.holder
            ));
        }
    }
    for n in &r.notes {
        o.push_str(&format!("\nNote: {n}\n"));
    }
    o
}

#[cfg(test)]
mod tests {
    use super::*;

    // Invented ids and names only.
    const OLD: &str = r#"2026-03-02T10:00:00.000Z DEBUG service[7/main] varsto_core::engine: sync start subject="all folders"
2026-03-02T10:00:00.500Z DEBUG service[7/main] varsto_core::storage: storage request storage=box backend=s3 op=get key=vault/devices/aaaa1111aaaa1111/0000000000000001-0000.rec sent=0 result=100 ms=500
2026-03-02T10:00:01.000Z DEBUG service[7/main] varsto_core::storage: storage request storage=box backend=s3 op=list key=vault/epochs/ sent=0 result=0 ms=400
2026-03-02T10:00:02.000Z DEBUG service[7/api] varsto::desktop: api request method=GET path=/api/ledger answer=busy ms=2001
2026-03-02T10:00:03.000Z DEBUG service[7/main] varsto_core::engine: pull start subject=ffff0000ffff0000ffff0000ffff0000
2026-03-02T10:00:03.500Z DEBUG service[7/main] varsto_core::storage: storage request storage=box backend=s3 op=get key=vault/devices/aaaa1111aaaa1111/0000000000000001-0000.rec sent=0 result=100 ms=600
2026-03-02T10:00:04.000Z DEBUG service[7/main] varsto_core::storage: storage request storage=box backend=s3 op=list_after key=vault/devices/aaaa1111aaaa1111/ sent=0 result=1 ms=300
2026-03-02T10:00:04.000Z DEBUG service[7/t9] varsto_core::p2p: quic 192.0.2.1:1 /p2p/object/0011 -> 200, 4000000 bytes
2026-03-02T10:00:09.000Z DEBUG service[7/main] varsto_core::engine: pull done subject=ffff0000ffff0000ffff0000ffff0000 ms=6000 result={"bytes_downloaded":8000000,"bytes_from_peers":6000000,"chunks_downloaded":4,"chunks_from_peers":3,"folder":"docs"}
2026-03-02T10:00:09.100Z DEBUG service[7/main] varsto_core::engine: push done subject=ffff0000ffff0000ffff0000ffff0000 ms=100 result={"files_scanned":1}
2026-03-02T10:00:09.200Z DEBUG service[7/main] varsto::service: service sync round why=requested ms=9200 pulled=2 pushed=0 folders=1
2026-03-02T10:00:09.300Z INFO  service[7/main] varsto::service: sync (requested) took 9.2 s: 2 files from other devices, 0 changed here
2026-03-02T10:00:12.200Z DEBUG service[7/main] varsto::service: service upkeep after sync (ledger, verify) ms=3000
"#;

    fn read(text: &str) -> Report {
        let mut r = Reader::new();
        for l in text.lines() {
            r.push(l);
        }
        r.finish()
    }

    #[test]
    fn a_line_is_split_into_message_and_fields() {
        let l = parse_line(r#"2026-03-02T10:00:00.250Z INFO  service[7/main] varsto::service: round summary: sync (x) 1.0 s kind=sync why=interval phases=a:1,b:2 note="two words" result={"a":"x y","b":[1,2]} tail=1"#).unwrap();
        assert_eq!(
            (l.pid, l.thread.as_str(), l.level.as_str()),
            (7, "main", "INFO")
        );
        assert_eq!(l.msg, "round summary: sync (x) 1.0 s");
        assert_eq!(l.get("phases"), Some("a:1,b:2"));
        assert_eq!(l.get("note"), Some("two words"));
        assert_eq!(l.get("result"), Some(r#"{"a":"x y","b":[1,2]}"#));
        assert_eq!(l.num("tail"), Some(1));
        assert!(parse_line("a continuation line").is_none());
        // A cut result keeps what is there.
        let cut = parse_line(r#"2026-03-02T10:00:00.250Z DEBUG service[7/main] m: pull done subject=x ms=5 result={"a":1,"b":[{"c":"#).unwrap();
        assert_eq!(cut.num("ms"), Some(5));
    }

    #[test]
    fn timestamps_become_milliseconds() {
        assert_eq!(ts_ms("1970-01-01T00:00:01.250Z"), Some(1250));
        let a = ts_ms("2026-11-30T20:01:00.000Z").unwrap();
        let b = ts_ms("2026-11-30T20:22:10.995Z").unwrap();
        assert_eq!(b - a, 1_270_995);
        assert_eq!(
            ts_ms("2026-03-01T00:00:00.000Z").unwrap() - ts_ms("2026-02-28T00:00:00.000Z").unwrap(),
            86_400_000
        );
    }

    #[test]
    fn an_older_log_is_rebuilt_into_a_round() {
        let r = read(OLD);
        assert_eq!(r.rounds.len(), 1);
        let x = &r.rounds[0];
        assert!(x.rebuilt);
        assert_eq!((x.sync_ms, x.upkeep_ms, x.total_ms), (9200, 3000, 12_200));
        assert_eq!(x.why, "requested");
        assert!(x.phases.contains(&("records.before_pull".into(), 3000)));
        assert!(x.phases.contains(&("pull.ffff0000".into(), 6000)));
        // The pull's totals: 6 MB from peers, 2 MB from storages, over 6 s.
        let peers = x.routes.iter().find(|t| t.route == "peers").unwrap();
        assert_eq!(
            (peers.bytes, peers.objects, peers.mbps),
            (6_000_000, 3, 1.0)
        );
        let st = &x.storages[0];
        assert_eq!((st.name.as_str(), st.requests, st.ms), ("box", 4, 1800));
        // The record read twice (once before the pull, once in it); the
        // paged list is not a repeat in an older log.
        assert_eq!((x.reads, x.dup_reads, x.dup_keys, x.dup_ms), (3, 1, 1, 550));
        assert_eq!(x.dup_top, vec![("get@vault/devices/*/*".to_string(), 1)]);
        assert_eq!((x.waits, x.wait_ms), (1, 2001));
        assert!(r.notes[0].contains("rebuilt"));
        let text = render(&r, 0, 10, None);
        assert!(text.contains("Slowest round"), "{text}");
        assert!(text.contains("pull.ffff0000"), "{text}");
    }

    #[test]
    fn a_summary_line_of_this_version_is_read_back() {
        let line = "2026-03-02T10:30:00.000Z INFO  service[7/main] varsto::perf: round summary: sync (interval) 30.0 s kind=sync why=interval ok=true total_ms=30000 sync_ms=20000 upkeep_ms=9000 phases=records:4000,pull.ffff0000:15000,upkeep.trash:700 routes=p2p-direct/down:100:1600000000:20000:80.00,storage-box/up:2:5000:900:0.01 storages=box:60:30000:3:1:5000:900:get@vault/devices/*/*:1900 reads=60 dup_reads=30 dup_keys=30 dup_ms=15000 dup_top=get@vault/devices/*/*:20,list@vault/epochs/:10 busy_waits=2 busy_wait_ms=300";
        let r = read(line);
        let x = &r.rounds[0];
        assert!(!x.rebuilt);
        assert_eq!(
            (x.total_ms, x.sync_ms, x.upkeep_ms, x.why.as_str()),
            (30_000, 20_000, 9000, "interval")
        );
        assert_eq!(x.start, "2026-03-02T10:29:30.000Z");
        assert_eq!(x.phases[1], ("pull.ffff0000".into(), 15_000));
        assert_eq!(x.routes[0].mbps, 80.0);
        assert_eq!(x.routes[1].dir, "up");
        assert_eq!(
            (
                x.storages[0].retries,
                x.storages[0].errors,
                x.storages[0].slowest_ms
            ),
            (3, 1, 1900)
        );
        assert_eq!(x.dup_top.len(), 2);
        assert_eq!((x.waits, x.wait_ms), (2, 300));
        assert!(render(&r, 0, 5, None).contains("80.00 MB/s"));
        // Short rounds are left out of the table.
        assert!(render(&r, 60_000, 5, None).contains("shorter left out"));
    }

    #[test]
    fn a_log_directory_is_read_oldest_file_first_and_only_varsto_files() {
        let d = tempfile::tempdir().unwrap();
        for n in [
            "varsto-service.log",
            "varsto-service.2.log",
            "varsto-service.1.log",
            "varsto-app.log",
            "all.log",
            "varsto-service.rotating-5.log",
        ] {
            std::fs::write(d.path().join(n), "").unwrap();
        }
        let names: Vec<String> = files_of(d.path())
            .unwrap()
            .iter()
            .map(|p| p.file_name().unwrap().to_string_lossy().to_string())
            .collect();
        assert_eq!(
            names,
            [
                "varsto-app.log",
                "varsto-service.2.log",
                "varsto-service.1.log",
                "varsto-service.log"
            ]
        );
        let only = tempfile::tempdir().unwrap();
        std::fs::write(only.path().join("all.log"), "").unwrap();
        assert_eq!(files_of(only.path()).unwrap().len(), 1);
    }
}
