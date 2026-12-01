// SPDX-License-Identifier: AGPL-3.0-only
//! Remote-run imports (`crate::import_remote`): a device that cannot run
//! yt-dlp or transmission queues a request, a computer of the vault runs
//! the job.
//!
//! One *round* (`Engine::import_remote_round`, an upkeep step of the
//! service after every sync):
//!
//! 1. read the newest `import-remote` record of every other device;
//! 2. as the asker: a request another device claimed leaves the outbox and
//!    is tracked with the computer's job row;
//! 3. as a runner: a request addressed to this device that it has not
//!    answered becomes a job, exactly once: the answer (a claim) is saved
//!    before anything is published, under the device directory's lock, and
//!    a job that already exists for the same address or info hash is the
//!    answer instead of a second job;
//! 4. publish this device's record when it changed.
//!
//! Everything a round learns is kept in `state/import-remote.json`, which
//! the Import page reads without the engine.

use super::*;
use crate::import_remote::{
    remote_stream, reserve_bytes, Answered, Claim, ImportRequest, Preflight, RemoteBody,
    RemoteJobRow, RemoteState, RunnerInfo, RunnerView, Tracked, KEEP_DAYS, MAX_REQUESTS, MAX_ROWS,
};
use crate::record::{Id16, Kind, RecordName, RecordsRefused};
use rand::RngCore;
use std::collections::BTreeMap;

/// A request is given up (answered with the error) after it failed this
/// many rounds over at least this long.
const REFUSE_AFTER_FAILURES: u32 = 3;
const REFUSE_AFTER_SECS: i64 = 3600;
/// A device that can run imports republishes at least this often.
const HEARTBEAT_SECS: i64 = 6 * 3600;
/// Changes are published at most this often (a request is published at once).
const MIN_PUBLISH_SECS: i64 = 30;
/// Older records of a device's own stream are deleted down to this many.
const KEEP_RECORDS: u64 = 3;

/// What a device that can run imports does, supplied by the program that
/// knows the job kinds (the command line and the service).
pub trait RemoteRunner {
    /// What this device can run now; `None`: it runs nothing for others
    /// (a phone).
    fn info(&self, engine: &Engine) -> Option<RunnerInfo>;
    /// The job this device already has for the request (the same address
    /// or info hash), `youtube:<id>` or `torrent:<hash>`.
    fn find(&self, engine: &Engine, request: &ImportRequest) -> Option<String>;
    /// Make the job: the folder, the job file, nothing downloaded yet.
    fn create(
        &self,
        engine: &mut Engine,
        request: &ImportRequest,
    ) -> Result<(String, Option<Preflight>)>;
    /// The job's row now; `None`: the job is gone.
    fn row(&self, engine: &Engine, job: &str) -> Option<RemoteJobRow>;
}

/// What a request needs from its asker.
#[derive(Clone, Debug, Default)]
pub struct RequestSpec {
    pub kind: String,
    pub url: String,
    pub magnet: String,
    pub torrent_b64: String,
    pub folder: String,
    pub storages: Vec<String>,
    pub free_min: String,
    /// 0: the vault's default policy.
    pub min_copies: u32,
    /// The device that runs it: its name or its 32-digit id.
    pub target: String,
}

/// What a round did.
#[derive(Clone, Debug, Default, Serialize)]
pub struct RemoteRound {
    /// Requests this device turned into jobs.
    pub started: u32,
    /// Requests this device refused (with the reason in the claim).
    pub refused: u32,
    /// Requests of this device that another one answered.
    pub answered: u32,
    pub published: bool,
}

impl Engine {
    /// The other full devices of the vault: (id, name).
    fn remote_devices(&self) -> Vec<(Id16, String)> {
        let me = self.me3();
        let mut out: Vec<(Id16, String)> = self
            .f3
            .members
            .devices
            .devices
            .keys()
            .filter(|d| **d != me && !self.f3.members.revoked.contains(*d))
            .map(|d| (*d, self.device_name(&DeviceId::from_bytes(d))))
            .collect();
        out.sort_by_key(|a| a.1.to_lowercase());
        out
    }

    /// A device of this vault by name or 32-digit id.
    fn import_target(&self, to: &str) -> Result<(Id16, String)> {
        let to = to.trim();
        let devices = self.remote_devices();
        if to.len() == 32 && to.bytes().all(|b| b.is_ascii_hexdigit()) {
            let id = to.to_ascii_lowercase();
            if let Some(d) = devices.iter().find(|(d, _)| hex::encode(d) == id) {
                return Ok(d.clone());
            }
        }
        let want = to.to_lowercase();
        let hits: Vec<&(Id16, String)> = devices
            .iter()
            .filter(|(_, n)| n.to_lowercase() == want)
            .collect();
        match hits.as_slice() {
            [one] => Ok((*one).clone()),
            [] if devices.is_empty() => {
                bail!("this vault has no other device to run the import")
            }
            [] => bail!(
                "no device named {to}; the devices are: {}",
                devices
                    .iter()
                    .map(|(_, n)| n.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
            _ => bail!("several devices are named {to}: give the device id instead"),
        }
    }

    /// Ask another device to run an import. The request is kept on this
    /// device first (so it works offline) and published at once when a
    /// storage answers.
    pub fn import_request_queue(&mut self, spec: RequestSpec) -> Result<ImportRequest> {
        self.ensure_active()?;
        if self.vault.member {
            bail!("only a device of the vault asks another one to import");
        }
        let _ = self.refresh_members();
        let (target, target_name) = self.import_target(&spec.target)?;
        let mut id = [0u8; 16];
        rand::rngs::OsRng.fill_bytes(&mut id);
        let me = self.me3();
        let req = ImportRequest {
            id: hex::encode(id),
            kind: spec.kind,
            url: spec.url.trim().to_string(),
            magnet: spec.magnet.trim().to_string(),
            torrent_b64: spec.torrent_b64.trim().to_string(),
            folder: spec.folder.trim().to_string(),
            storages: spec.storages,
            free_min: spec.free_min,
            min_copies: spec.min_copies,
            target: hex::encode(target),
            target_name,
            requested_by: hex::encode(me),
            requested_by_name: self.own_device_name().to_string(),
            utc: util::now_utc(),
        };
        req.validate().map_err(|e| anyhow!(e))?;
        if !req.free_min.is_empty() {
            crate::freespace::MinFree::parse(&req.free_min).with_context(|| {
                format!(
                    "the free-space reserve {:?} is not a share (15%) or an amount (20GB)",
                    req.free_min
                )
            })?;
        }
        if req.kind == crate::import_remote::KIND_YOUTUBE {
            crate::youtube::parse_source_url(&req.url)?;
        } else if !req.magnet.is_empty() {
            crate::transmission::parse_magnet(&req.magnet)?;
        } else {
            use base64::Engine as _;
            let bytes = base64::engine::general_purpose::STANDARD
                .decode(req.torrent_b64.as_bytes())
                .context("the .torrent file did not arrive whole")?;
            crate::transmission::parse_metainfo(&bytes)?;
        }
        let queued = req.clone();
        self.exclusive(|e| {
            let mut st = RemoteState::load(e.home());
            if st.outbox.len() >= MAX_REQUESTS {
                bail!("{MAX_REQUESTS} requests are waiting already; remove one first");
            }
            let held: usize = st.outbox.iter().map(|r| r.torrent_b64.len()).sum();
            if held + queued.torrent_b64.len() > crate::import_remote::MAX_TORRENT_TOTAL_B64 {
                bail!("the requests waiting hold too many .torrent files already (about 3 MB); use magnet links or wait until a computer has picked them up");
            }
            st.outbox.push(queued);
            st.save(e.home())
        })?;
        if let Err(e) = self.import_remote_publish(None, true) {
            log::info!("import request kept; it is published at the next sync: {e:#}");
        }
        Ok(req)
    }

    /// Forget a request of this device: one that waits for its computer
    /// (it is taken back) or one the computer answered (it leaves the list;
    /// the job stays on the computer).
    pub fn import_request_remove(&mut self, id: &str) -> Result<()> {
        let id = id.trim().trim_start_matches("remote:").to_string();
        self.exclusive(|e| {
            let mut st = RemoteState::load(e.home());
            let before = st.outbox.len() + st.tracked.len();
            st.outbox.retain(|r| r.id != id);
            st.tracked.retain(|t| t.request != id);
            if st.outbox.len() + st.tracked.len() == before {
                bail!("no request {id}");
            }
            st.save(e.home())
        })?;
        if let Err(e) = self.import_remote_publish(None, true) {
            log::info!("the removal is published at the next sync: {e:#}");
        }
        Ok(())
    }

    /// The computers that publish what they can run, read fresh from the
    /// storages (and kept for the page).
    pub fn import_runners(&mut self) -> Result<Vec<RunnerView>> {
        let cache = RemoteState::load(self.home()).cache;
        let bodies = self.read_remote_bodies(&cache)?;
        let names: BTreeMap<Id16, String> = self.remote_devices().into_iter().collect();
        let list = runner_views(&bodies, &names);
        let keep = list.clone();
        self.exclusive(|e| {
            let mut st = RemoteState::load(e.home());
            if st.runners != keep {
                st.runners = keep;
                st.save(e.home())?;
            }
            Ok(())
        })?;
        Ok(list)
    }

    /// The free space of the disk `dir` is on: (free, size, the smallest
    /// reserve Varsto keeps there at that size).
    pub fn download_space(&self, dir: &Path) -> Option<(u64, u64, u64)> {
        let s = crate::freespace::space_at(dir)?;
        Some((s.free, s.total, self.reserve_floor(dir, s.total)))
    }

    /// The whole-job space check of a torrent whose files are known, for a
    /// download directory of this device.
    pub fn torrent_preflight(
        &self,
        files: &[u64],
        piece: u64,
        dir: &Path,
        free_min: &str,
    ) -> Option<Preflight> {
        let (free, total, floor) = self.download_space(dir)?;
        let reserve = reserve_bytes(
            free_min,
            crate::freespace::MinFree::Basis(1500),
            total,
            floor,
        );
        Some(crate::import_remote::preflight_torrent(
            files, piece, free, reserve,
        ))
    }

    /// The newest record of every other device, over all storages. A
    /// device whose stream has no newer seq than the one in `cache` is not
    /// read again: an idle round only lists.
    fn read_remote_bodies(
        &self,
        cache: &BTreeMap<String, RemoteBody>,
    ) -> Result<BTreeMap<Id16, RemoteBody>> {
        let devices: Vec<Id16> = self.remote_devices().iter().map(|(d, _)| *d).collect();
        let mut newest: BTreeMap<Id16, RemoteBody> = BTreeMap::new();
        if devices.is_empty() {
            return Ok(newest);
        }
        // The top seq of each stream on any storage.
        let mut top: BTreeMap<Id16, u64> = BTreeMap::new();
        let mut answered = 0usize;
        self.with_records(|store| {
            let mut seen = BTreeMap::new();
            for d in &devices {
                match store.highest_seq(&remote_stream(*d)) {
                    Ok(n) => {
                        seen.insert(*d, n);
                    }
                    Err(e) => {
                        log::debug!("import requests not listed on one storage: {e:#}");
                        return Ok(());
                    }
                }
            }
            answered += 1;
            for (d, n) in seen {
                let t = top.entry(d).or_default();
                *t = (*t).max(n);
            }
            Ok(())
        })?;
        if answered == 0 {
            bail!("no storage to read import requests from");
        }
        let mut fetch = Vec::new();
        for (d, n) in &top {
            if *n == 0 {
                continue;
            }
            match cache.get(&hex::encode(d)) {
                Some(b) if b.seq == *n => {
                    newest.insert(*d, b.clone());
                }
                _ => fetch.push(remote_stream(*d)),
            }
        }
        if !fetch.is_empty() {
            self.with_records(|store| {
                let mut refused = RecordsRefused::default();
                match crate::records3::read_newest::<RemoteBody>(store, &fetch, &mut refused) {
                    Ok(list) => {
                        for b in list {
                            if newest.get(&b.device).is_none_or(|o| o.seq < b.seq) {
                                newest.insert(b.device, b);
                            }
                        }
                    }
                    Err(e) => log::debug!("import requests not read from one storage: {e:#}"),
                }
                Ok(())
            })?;
        }
        Ok(newest)
    }

    /// One round (see the module comment).
    pub fn import_remote_round(&mut self, runner: &dyn RemoteRunner) -> Result<RemoteRound> {
        let mut report = RemoteRound::default();
        if self.vault.member {
            return Ok(report);
        }
        if self.remote_devices().is_empty() {
            return Ok(report); // nobody to ask and nobody to answer
        }
        let cache = RemoteState::load(self.home()).cache;
        let bodies = match self.read_remote_bodies(&cache) {
            Ok(b) => Some(b),
            Err(e) => {
                log::debug!("import requests not read: {e:#}");
                None
            }
        };
        let names: BTreeMap<Id16, String> = self.remote_devices().into_iter().collect();
        let info = runner.info(self);
        let me_hex = hex::encode(self.me3());
        let (info2, rows) = {
            let report = &mut report;
            let info = info.clone();
            self.exclusive(move |e| {
                let mut st = RemoteState::load(e.home());
                let now = util::now_utc();
                if let Some(bodies) = &bodies {
                    report.answered += remote_asker_side(&mut st, bodies, &names);
                    st.runners = runner_views(bodies, &names);
                    if let Some(info) = &info {
                        e.remote_runner_side(&mut st, bodies, runner, info, &me_hex, now, report)?;
                    }
                    prune(&mut st, bodies, now);
                    st.cache = cache_of(&st, bodies, &me_hex);
                }
                let rows = remote_rows(e, runner, &st);
                st.save(e.home())?;
                Ok((info, rows))
            })?
        };
        match self.import_remote_publish(Some((info2, rows)), false) {
            Ok(p) => report.published = p,
            Err(e) => log::debug!("import requests not published: {e:#}"),
        }
        Ok(report)
    }

    /// Turn the requests addressed to this device into jobs.
    #[allow(clippy::too_many_arguments)]
    fn remote_runner_side(
        &mut self,
        st: &mut RemoteState,
        bodies: &BTreeMap<Id16, RemoteBody>,
        runner: &dyn RemoteRunner,
        info: &RunnerInfo,
        me_hex: &str,
        now: i64,
        report: &mut RemoteRound,
    ) -> Result<()> {
        for (dev, body) in bodies {
            for req in &body.requests {
                if req.target != me_hex
                    || req.requested_by != hex::encode(dev)
                    || st.answered.iter().any(|a| a.claim.request == req.id)
                {
                    continue;
                }
                let answer: Result<(String, Option<Preflight>), String> = if !info
                    .can_run(&req.kind)
                {
                    Err(format!(
                        "this device cannot run {} imports{}",
                        if req.kind == crate::import_remote::KIND_YOUTUBE {
                            "YouTube"
                        } else {
                            "torrent"
                        },
                        if req.kind == crate::import_remote::KIND_TORRENT && !info.transmission {
                            " (transmission-daemon was not found)"
                        } else if req.kind == crate::import_remote::KIND_YOUTUBE && !info.yt_dlp {
                            " (yt-dlp was not found)"
                        } else {
                            ""
                        }
                    ))
                } else if let Some(job) = runner.find(self, req) {
                    Ok((job, None))
                } else {
                    match runner.create(self, req) {
                        Ok(made) => Ok(made),
                        Err(e) => {
                            let a = st.attempts.entry(req.id.clone()).or_default();
                            if a.count == 0 {
                                a.first_utc = now;
                            }
                            a.count += 1;
                            log::info!("import request {} failed (try {}): {e:#}", req.id, a.count);
                            if a.count >= REFUSE_AFTER_FAILURES
                                && now - a.first_utc >= REFUSE_AFTER_SECS
                            {
                                Err(format!("{e:#}"))
                            } else {
                                continue;
                            }
                        }
                    }
                };
                st.attempts.remove(&req.id);
                let (job, error, preflight) = match answer {
                    Ok((job, pre)) => (job, String::new(), pre),
                    Err(e) => (String::new(), e, None),
                };
                if job.is_empty() {
                    report.refused += 1;
                } else {
                    report.started += 1;
                }
                // Saved at once: a crash after this never makes a second job.
                st.answered.push(Answered {
                    claim: Claim {
                        request: req.id.clone(),
                        job,
                        error,
                        utc: now,
                    },
                    kind: req.kind.clone(),
                    title: req.title(),
                    folder: req.folder.clone(),
                    requested_by: req.requested_by.clone(),
                    preflight,
                });
                st.save(self.home())?;
            }
        }
        Ok(())
    }

    /// Publish this device's record when it changed. `runner`: what this
    /// device can run and its job rows (a round); `None`: only the
    /// requests (a request was queued or removed), keeping the rest as
    /// last published. `force` skips the rate limit.
    fn import_remote_publish(
        &mut self,
        runner: Option<(Option<RunnerInfo>, Vec<RemoteJobRow>)>,
        force: bool,
    ) -> Result<bool> {
        if self.vault.member {
            return Ok(false);
        }
        let mut st = RemoteState::load(self.home());
        let now = util::now_utc();
        let (info, rows) = match runner {
            Some(r) => r,
            None => (st.runner.clone(), st.rows.clone()),
        };
        let requests = st.outbox.clone();
        let claims: Vec<Claim> = st.answered.iter().map(|a| a.claim.clone()).collect();
        let sig = signature(&requests, &claims, &info, &rows);
        let structure = signature(&requests, &claims, &info, &[]);
        let empty = requests.is_empty() && claims.is_empty() && info.is_none() && rows.is_empty();
        let heartbeat = info.is_some() && now - st.published_utc >= HEARTBEAT_SECS;
        let same = sig == st.published_sig;
        let only_rows = structure == st.published_struct;
        if (same && !heartbeat)
            || (!same && !force && only_rows && now - st.published_utc < MIN_PUBLISH_SECS)
        {
            st.runner = info;
            st.rows = rows;
            st.save(self.home())?;
            return Ok(false);
        }
        if empty && st.published_sig.is_empty() {
            return Ok(false); // never published anything: nothing to take back
        }
        let me = self.me3();
        let updated_utc = now;
        let rows3 = rows.clone();
        let (req2, claims2, info2, rows2) = (requests, claims, info.clone(), rows);
        self.publish_newest(&remote_stream(me), |seq| RemoteBody {
            device: me,
            seq,
            updated_utc,
            requests: req2.clone(),
            claims: claims2.clone(),
            runner: info2.clone(),
            jobs: rows2.clone(),
        })?;
        self.prune_remote_records(me);
        let mut st = RemoteState::load(self.home());
        st.published_sig = sig;
        st.published_struct = structure;
        st.published_utc = now;
        st.runner = info;
        st.rows = rows3;
        st.save(self.home())?;
        Ok(true)
    }

    /// Delete this device's older records, keeping the newest few (best
    /// effort).
    fn prune_remote_records(&self, me: Id16) {
        let Some(prefix) = remote_stream(me).prefix() else {
            return;
        };
        let Ok(open) = self.metadata_storages(false) else {
            return;
        };
        for (_, backend) in &open {
            let Ok(names) = backend.list(&prefix) else {
                continue;
            };
            let seqs: Vec<(u64, String)> = names
                .into_iter()
                .filter_map(|n| RecordName::parse_as(Kind::ImportRemote, &n).map(|r| (r.seq, n)))
                .collect();
            let Some(top) = seqs.iter().map(|(s, _)| *s).max() else {
                continue;
            };
            for (seq, name) in seqs {
                if seq + KEEP_RECORDS <= top {
                    let _ = backend.delete(&name);
                }
            }
        }
    }
}

/// Move the requests another device claimed out of the outbox and keep the
/// computer's rows. Returns how many were answered now.
fn remote_asker_side(
    st: &mut RemoteState,
    bodies: &BTreeMap<Id16, RemoteBody>,
    names: &BTreeMap<Id16, String>,
) -> u32 {
    let mut answered = 0;
    for (dev, body) in bodies {
        for claim in &body.claims {
            let Some(pos) = st.outbox.iter().position(|r| r.id == claim.request) else {
                continue;
            };
            let r = st.outbox.remove(pos);
            answered += 1;
            st.tracked.push(Tracked {
                request: r.id.clone(),
                kind: r.kind.clone(),
                title: r.title(),
                folder: r.folder.clone(),
                target: r.target.clone(),
                target_name: names.get(dev).cloned().unwrap_or(r.target_name.clone()),
                queued_utc: r.utc,
                claimed_utc: claim.utc,
                job: claim.job.clone(),
                error: claim.error.clone(),
                row: None,
            });
        }
    }
    for t in st.tracked.iter_mut() {
        let Some((dev, body)) = bodies.iter().find(|(d, _)| hex::encode(d) == t.target) else {
            continue;
        };
        if let Some(n) = names.get(dev) {
            t.target_name = n.clone();
        }
        if let Some(row) = body.jobs.iter().find(|j| j.request == t.request) {
            t.row = Some(row.clone());
            if t.job.is_empty() {
                t.job = row.job.clone();
            }
        }
    }
    answered
}

fn runner_views(
    bodies: &BTreeMap<Id16, RemoteBody>,
    names: &BTreeMap<Id16, String>,
) -> Vec<RunnerView> {
    let mut out: Vec<RunnerView> = bodies
        .iter()
        .filter_map(|(d, b)| {
            let info = b.runner.clone()?;
            Some(RunnerView {
                device: hex::encode(d),
                name: names.get(d).cloned().unwrap_or_else(|| hex::encode(d)),
                info,
                updated_utc: b.updated_utc,
            })
        })
        .collect();
    out.sort_by_key(|a| a.name.to_lowercase());
    out
}

/// What to keep of the records read: the .torrent bytes only of requests
/// addressed to this device that it has not answered.
fn cache_of(
    st: &RemoteState,
    bodies: &BTreeMap<Id16, RemoteBody>,
    me_hex: &str,
) -> BTreeMap<String, RemoteBody> {
    bodies
        .iter()
        .map(|(d, b)| {
            let mut b = b.clone();
            for r in b.requests.iter_mut() {
                let open =
                    r.target == me_hex && !st.answered.iter().any(|a| a.claim.request == r.id);
                if !open {
                    r.torrent_b64.clear();
                }
            }
            (hex::encode(d), b)
        })
        .collect()
}

/// The rows of the jobs this device made for others.
fn remote_rows(e: &Engine, runner: &dyn RemoteRunner, st: &RemoteState) -> Vec<RemoteJobRow> {
    let mut rows = Vec::new();
    for a in st.answered.iter().take(MAX_ROWS) {
        let mut row = if a.claim.job.is_empty() {
            RemoteJobRow {
                state: "refused".into(),
                text: a.claim.error.clone(),
                error: a.claim.error.clone(),
                finished: true,
                ..Default::default()
            }
        } else {
            match runner.row(e, &a.claim.job) {
                Some(r) => r,
                None => RemoteJobRow {
                    state: "removed".into(),
                    text: "The job was removed on this device".into(),
                    finished: true,
                    ..Default::default()
                },
            }
        };
        row.request = a.claim.request.clone();
        row.job = a.claim.job.clone();
        row.kind = a.kind.clone();
        if row.title.is_empty() {
            row.title = a.title.clone();
        }
        if row.folder.is_empty() {
            row.folder = a.folder.clone();
        }
        if row.preflight.is_none() {
            row.preflight = a.preflight.clone();
        }
        rows.push(row);
    }
    rows
}

fn prune(st: &mut RemoteState, bodies: &BTreeMap<Id16, RemoteBody>, now: i64) {
    let keep = KEEP_DAYS * 86400;
    st.tracked
        .retain(|t| !(now - t.claimed_utc > keep && t.row.as_ref().is_none_or(|r| r.finished)));
    st.answered.retain(|a| {
        // A request the asker still lists keeps its answer (otherwise a
        // late reader would make a second job of it).
        let listed = bodies
            .iter()
            .any(|(_, b)| b.requests.iter().any(|r| r.id == a.claim.request));
        listed || now - a.claim.utc <= keep
    });
    let wanted: std::collections::BTreeSet<&str> = bodies
        .values()
        .flat_map(|b| b.requests.iter().map(|r| r.id.as_str()))
        .collect();
    st.attempts.retain(|id, _| wanted.contains(id.as_str()));
}

/// A fingerprint of what a record says, without the figures that move all
/// the time.
fn signature(
    requests: &[ImportRequest],
    claims: &[Claim],
    info: &Option<RunnerInfo>,
    rows: &[RemoteJobRow],
) -> String {
    #[derive(Serialize)]
    struct Sig<'a> {
        requests: &'a [ImportRequest],
        claims: Vec<(&'a str, &'a str, &'a str)>,
        runner: Option<(bool, bool, bool, bool)>,
        rows: Vec<(&'a str, &'a str, u64, u64, &'a str, bool)>,
    }
    let sig = Sig {
        requests,
        claims: claims
            .iter()
            .map(|c| (c.request.as_str(), c.job.as_str(), c.error.as_str()))
            .collect(),
        // The free space moves all the time: it goes out with the next
        // change or the six-hourly refresh.
        runner: info
            .as_ref()
            .map(|i| (i.torrents, i.youtube, i.yt_dlp, i.transmission)),
        rows: rows
            .iter()
            .map(|r| {
                (
                    r.request.as_str(),
                    r.state.as_str(),
                    r.done,
                    r.total,
                    r.error.as_str(),
                    r.finished,
                )
            })
            .collect(),
    };
    hex::encode(crypto::hash(
        serde_json::to_vec(&sig).unwrap_or_default().as_slice(),
    ))
}
