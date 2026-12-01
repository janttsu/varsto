// SPDX-License-Identifier: AGPL-3.0-only
//! Remote-run imports for the service, the Import page and the command
//! line: a device that cannot run yt-dlp or transmission (a phone) queues a
//! request, a computer of the vault makes the job (`docs/youtube.md`,
//! `docs/torrents.md`). The rounds and the record are in
//! `varsto_core::engine` (`import_remote_round`); this file is the part that
//! knows the two job kinds of a computer. It is shared with the mobile apps
//! through varsto-ffi.

use crate::import_jobs::{self, JobRef, JobRow};
use anyhow::{anyhow, bail, Context, Result};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use varsto_core::engine::{
    youtube_jobs_at, RemoteRound, RemoteRunner, RequestSpec, TorrentAddOptions, YoutubeAddOptions,
    DEFAULT_REFRESH_HOURS,
};
use varsto_core::freespace::MinFree;
use varsto_core::import_remote::{
    reserve_bytes, ImportRequest, Preflight, RemoteJobRow, RemoteState, RunnerInfo, KIND_TORRENT,
    KIND_YOUTUBE,
};
use varsto_core::transmission::{self, AddSource, Rpc, RpcSettings};
use varsto_core::Engine;

/// A device that does not appear to be a runner for this long is shown as
/// "not seen for a while" (seconds).
pub(crate) const STALE_SECS: i64 = 7 * 86400;

/// What a computer of the vault runs for others: YouTube and torrent jobs
/// of its own, in its own download directory and with its own settings.
pub struct LocalRunner {
    pub home: PathBuf,
}

/// Where the downloads of a remote request go (and whose disk is checked).
fn downloads_dir() -> Result<PathBuf> {
    import_jobs::default_youtube_download_dir()
}

fn platform() -> (bool, bool) {
    let mobile = crate::desktop::mobile();
    (
        cfg!(target_os = "linux") && !mobile,
        !mobile && !cfg!(any(target_os = "android", target_os = "ios")),
    )
}

impl RemoteRunner for LocalRunner {
    fn info(&self, e: &Engine) -> Option<RunnerInfo> {
        let (torrents, youtube) = platform();
        if !torrents && !youtube {
            return None;
        }
        let (free, total, floor) = downloads_dir()
            .ok()
            .and_then(|d| e.download_space(&d))
            .unwrap_or_default();
        Some(RunnerInfo {
            torrents,
            youtube,
            yt_dlp: import_jobs::on_path("yt-dlp", "VARSTO_YTDLP"),
            transmission: import_jobs::on_path("transmission-daemon", "VARSTO_TRANSMISSION_URL"),
            free_bytes: free,
            total_bytes: total,
            floor_bytes: floor,
            space_utc: varsto_core::util::now_utc(),
        })
    }

    fn find(&self, _e: &Engine, r: &ImportRequest) -> Option<String> {
        match r.kind.as_str() {
            KIND_YOUTUBE => {
                let url = varsto_core::youtube::parse_source_url(&r.url)
                    .ok()?
                    .canonical;
                youtube_jobs_at(&self.home)
                    .into_iter()
                    .find(|j| j.url == url)
                    .map(|j| format!("youtube:{}", j.id))
            }
            KIND_TORRENT => {
                let (hash, _, _) = torrent_source(r).ok()?;
                varsto_core::engine::torrent_jobs_at(&self.home)
                    .into_iter()
                    .find(|j| j.hash == hash)
                    .map(|j| format!("torrent:{}", j.hash))
            }
            _ => None,
        }
    }

    fn create(&self, e: &mut Engine, r: &ImportRequest) -> Result<(String, Option<Preflight>)> {
        let free_min_text = if r.free_min.trim().is_empty() {
            "15%".to_string()
        } else {
            r.free_min.clone()
        };
        let free_min = MinFree::parse(&free_min_text)?;
        let min_copies = (r.min_copies > 0).then(|| r.min_copies.clamp(1, 16));
        let folder = Some(r.folder.clone()).filter(|f| !f.is_empty());
        let folder_parent = crate::desktop::folder_root(&self.home);
        match r.kind.as_str() {
            KIND_YOUTUBE => {
                let dir = downloads_dir()?;
                let job = e.youtube_add(&YoutubeAddOptions {
                    url: r.url.clone(),
                    folder,
                    storages: r.storages.clone(),
                    free_min,
                    download_dir: dir.clone(),
                    folder_parent,
                    min_copies,
                    throttle: varsto_core::youtube::Throttle::default(),
                    thumbnails: false,
                    subtitles: String::new(),
                    refresh_hours: DEFAULT_REFRESH_HOURS,
                    ytdlp: None,
                })?;
                let pre = e.torrent_preflight(&[], 0, &dir, &free_min_text);
                Ok((format!("youtube:{}", job.id), pre))
            }
            KIND_TORRENT => {
                if !cfg!(target_os = "linux") {
                    bail!("torrent imports run on Linux only");
                }
                let (hash, name, source) = torrent_source(r)?;
                let folder = folder.unwrap_or_else(|| varsto_core::import::folder_name_from(&name));
                let settings = RpcSettings::resolve(None, None, None);
                let rpc = Rpc::new(settings.clone());
                let job = e.torrent_add(
                    &TorrentAddOptions {
                        source,
                        folder,
                        storages: r.storages.clone(),
                        free_min,
                        download_dir: None,
                        folder_parent,
                        min_copies,
                        verify_existing: false,
                        rpc: settings,
                    },
                    &rpc,
                )?;
                debug_assert_eq!(job.hash, hash);
                let sizes: Vec<u64> = job.files.iter().map(|f| f.size).collect();
                let pre =
                    e.torrent_preflight(&sizes, job.piece_size, &job.download_dir, &free_min_text);
                Ok((format!("torrent:{}", job.hash), pre))
            }
            other => bail!("cannot import {other} for another device"),
        }
    }

    fn row(&self, _e: &Engine, job: &str) -> Option<RemoteJobRow> {
        let found = import_jobs::find(&self.home, job).ok()?;
        if found.id() != job {
            return None;
        }
        let row = match &found {
            JobRef::Torrent(j) => import_jobs::torrent_row(j),
            JobRef::Youtube(j) => import_jobs::youtube_row(j),
            // A camera import is not run for another device.
            JobRef::Gopro(_) => return None,
        };
        Some(RemoteJobRow {
            kind: row.kind,
            title: row.title,
            folder: row.folder,
            state: row.state,
            text: row.text,
            done: row.done,
            total: row.total,
            unit: row.unit.to_string(),
            bytes_done: row.bytes_done,
            bytes_total: row.bytes_total,
            finished: row.finished,
            error: row.last_error.unwrap_or_default(),
            updated_utc: row.updated_utc,
            ..Default::default()
        })
    }
}

/// The info hash, the name and the source of a torrent request.
fn torrent_source(r: &ImportRequest) -> Result<(String, String, AddSource)> {
    if r.magnet.starts_with("magnet:") {
        let (hash, name) = transmission::parse_magnet(&r.magnet)?;
        return Ok((
            hash.clone(),
            name.unwrap_or(hash),
            AddSource::Magnet(r.magnet.clone()),
        ));
    }
    use base64::Engine as _;
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(r.torrent_b64.as_bytes())
        .context("the .torrent file did not arrive whole")?;
    let m = transmission::parse_metainfo(&bytes)?;
    Ok((m.hash, m.name, AddSource::Metainfo(bytes)))
}

/// One round for the service (after a sync) or a command.
pub fn round(engine: &mut Engine, home: &Path) -> Result<RemoteRound> {
    engine.import_remote_round(&LocalRunner {
        home: home.to_path_buf(),
    })
}

// ----- the page's requests -------------------------------------------------------

/// A request from the fields of `POST /api/import/start` with `run_on`:
/// only what the plan lets travel (the address or torrent, the folder,
/// the storage, the reserve and the copies).
pub fn spec_from_input(input: &Value, run_on: &str) -> Result<(RequestSpec, String)> {
    let text = |k: &str| {
        input
            .get(k)
            .and_then(Value::as_str)
            .map(|s| s.trim().to_string())
            .unwrap_or_default()
    };
    let kind = text("kind");
    if kind != KIND_YOUTUBE && kind != KIND_TORRENT {
        bail!("only YouTube and torrent imports can run on another device");
    }
    let mut storages: Vec<String> = input
        .get("storages")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(Value::as_str)
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect()
        })
        .unwrap_or_default();
    let one = text("storage");
    if !one.is_empty() && !storages.contains(&one) {
        storages.push(one);
    }
    let keep_policy = input
        .get("keep_policy")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let min_copies = input
        .get("min_copies")
        .and_then(|x| x.as_u64().or_else(|| x.as_str()?.trim().parse().ok()))
        .unwrap_or(1)
        .clamp(1, 16) as u32;
    let spec = RequestSpec {
        kind: kind.clone(),
        url: text("url"),
        magnet: text("magnet"),
        torrent_b64: text("torrent_base64"),
        folder: text("folder"),
        storages,
        free_min: text("free_min"),
        min_copies: if keep_policy { 0 } else { min_copies },
        target: run_on.to_string(),
    };
    let title = if kind == KIND_YOUTUBE {
        spec.url.clone()
    } else if spec.magnet.is_empty() {
        "torrent file".to_string()
    } else {
        spec.magnet.clone()
    };
    Ok((spec, title))
}

/// What `GET /api/import/jobs` says about the computers that can run
/// imports (read from the state file, without the engine).
pub fn runners_json(home: &Path) -> Value {
    let now = varsto_core::util::now_utc();
    let list: Vec<Value> = RemoteState::load(home)
        .runners
        .iter()
        .filter(|r| r.info.torrents || r.info.youtube)
        .map(|r| {
            json!({
                "device_id": r.device,
                "name": r.name,
                "torrents": r.info.can_run(KIND_TORRENT),
                "youtube": r.info.can_run(KIND_YOUTUBE),
                "tools": {"yt_dlp": r.info.yt_dlp, "transmission": r.info.transmission},
                "platform": {"torrents": r.info.torrents, "youtube": r.info.youtube},
                "free_bytes": r.info.free_bytes,
                "total_bytes": r.info.total_bytes,
                "floor_bytes": r.info.floor_bytes,
                "updated_utc": r.updated_utc,
                "stale": now - r.updated_utc > STALE_SECS,
            })
        })
        .collect();
    Value::Array(list)
}

/// The requests of this device for other devices, as rows of the list.
pub fn remote_rows(home: &Path) -> Vec<JobRow> {
    let st = RemoteState::load(home);
    let mut out = Vec::new();
    for r in &st.outbox {
        let who = if r.target_name.is_empty() {
            "the device".to_string()
        } else {
            r.target_name.clone()
        };
        out.push(JobRow {
            id: format!("remote:{}", r.id),
            kind: r.kind.clone(),
            folder: r.folder.clone(),
            title: r.title(),
            source: if r.kind == KIND_YOUTUBE {
                r.url.clone()
            } else {
                r.magnet.clone()
            },
            state: "waiting_runner".into(),
            text: format!("Waiting for {who} to pick it up"),
            unit: if r.kind == KIND_YOUTUBE {
                "videos"
            } else {
                "files"
            },
            started_utc: r.utc,
            updated_utc: r.utc,
            device: Some(who),
            actions: vec!["remove"],
            ..Default::default()
        });
    }
    for t in &st.tracked {
        let mut row = JobRow {
            id: format!("remote:{}", t.request),
            kind: t.kind.clone(),
            folder: t.folder.clone(),
            title: t.title.clone(),
            unit: if t.kind == KIND_YOUTUBE {
                "videos"
            } else {
                "files"
            },
            started_utc: t.queued_utc,
            updated_utc: t.claimed_utc,
            device: Some(t.target_name.clone()),
            actions: vec!["remove"],
            ..Default::default()
        };
        match &t.row {
            Some(r) => {
                if !r.title.is_empty() {
                    row.title = r.title.clone();
                }
                if !r.folder.is_empty() {
                    row.folder = r.folder.clone();
                }
                row.state = r.state.clone();
                row.text = r.text.clone();
                row.done = r.done;
                row.total = r.total;
                row.unit = if r.unit == "videos" {
                    "videos"
                } else {
                    "files"
                };
                row.bytes_done = r.bytes_done;
                row.bytes_total = r.bytes_total;
                row.finished = r.finished;
                row.last_error = Some(r.error.clone()).filter(|e| !e.is_empty());
                row.updated_utc = r.updated_utc.max(t.claimed_utc);
                row.space = r.preflight.as_ref().map(Preflight::describe);
            }
            None if !t.error.is_empty() => {
                row.state = "refused".into();
                row.text = t.error.clone();
                row.last_error = Some(t.error.clone());
                row.finished = true;
            }
            None => {
                row.state = "claimed".into();
                row.text = format!("Started on {}", t.target_name);
            }
        }
        out.push(row);
    }
    out
}

/// A one-line description of a remote row for the command line.
pub fn describe_row(r: &JobRow) -> String {
    let who = r.device.as_deref().unwrap_or("another device");
    format!(
        "{} [{}] on {who}: {} ({})",
        r.id,
        r.kind,
        r.title,
        if r.text.is_empty() { &r.state } else { &r.text }
    )
}

// ----- the space check --------------------------------------------------------------

/// `POST /api/import/preflight`: the whole-job space check of what the
/// form holds, for this device or for the computer in `run_on`.
pub fn preflight(state: &crate::desktop::Shared, home: &Path, input: &Value) -> Result<Value> {
    let text = |k: &str| {
        input
            .get(k)
            .and_then(Value::as_str)
            .map(|s| s.trim().to_string())
            .unwrap_or_default()
    };
    let kind = text("kind");
    let free_min = Some(text("free_min"))
        .filter(|f| !f.is_empty())
        .unwrap_or_else(|| "15%".into());
    // What the job holds: the files of a .torrent file (a magnet link and
    // a YouTube address have no sizes before the job lists them).
    let (files, piece): (Vec<u64>, u64) = if kind == KIND_TORRENT {
        let b64 = text("torrent_base64");
        if b64.is_empty() {
            (Vec::new(), 0)
        } else {
            use base64::Engine as _;
            let bytes = base64::engine::general_purpose::STANDARD
                .decode(b64.as_bytes())
                .context("the .torrent file did not arrive whole")?;
            let m = transmission::parse_metainfo(&bytes)?;
            (m.files.iter().map(|(_, s)| *s).collect(), m.piece_length)
        }
    } else if kind == KIND_YOUTUBE {
        (Vec::new(), 0)
    } else {
        bail!("the space check is for YouTube and torrent imports");
    };
    let run_on = text("run_on");
    let (pre, who) = if run_on.is_empty() {
        let dir = match text("download_dir") {
            d if d.is_empty() => downloads_dir()?,
            d => PathBuf::from(d),
        };
        let pre = match state.try_lock() {
            Ok(guard) => guard
                .engine
                .as_ref()
                .and_then(|e| e.torrent_preflight(&files, piece, &dir, &free_min)),
            Err(_) => None,
        }
        .or_else(|| {
            // The engine is busy: Varsto's own minimum without the folders'.
            let s = varsto_core::freespace::space_at(&dir)?;
            let reserve = reserve_bytes(
                &free_min,
                MinFree::Basis(1500),
                s.total,
                varsto_core::freespace::DEFAULT.bytes(s.total),
            );
            Some(varsto_core::import_remote::preflight_torrent(
                &files, piece, s.free, reserve,
            ))
        })
        .ok_or_else(|| anyhow!("the free space of {} cannot be read", dir.display()))?;
        (pre, None)
    } else {
        let st = RemoteState::load(home);
        let want = run_on.to_lowercase();
        let r = st
            .runners
            .iter()
            .find(|r| r.name.to_lowercase() == want || r.device == want)
            .ok_or_else(|| anyhow!("no computer named {run_on} publishes what it can run yet"))?;
        let reserve = reserve_bytes(
            &free_min,
            MinFree::Basis(1500),
            r.info.total_bytes,
            r.info.floor_bytes,
        );
        (
            varsto_core::import_remote::preflight_torrent(
                &files,
                piece,
                r.info.free_bytes,
                reserve,
            ),
            Some(r.name.clone()),
        )
    };
    Ok(json!({
        "preflight": pre,
        "text": pre.describe(),
        "known": pre.total_bytes > 0,
        "device": who,
    }))
}
