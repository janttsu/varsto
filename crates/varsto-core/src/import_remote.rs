// SPDX-License-Identifier: AGPL-3.0-only
//! Imports one device asks another to run (`docs/youtube.md`,
//! `docs/torrents.md`, spec section 80).
//!
//! A phone cannot drive yt-dlp or transmission, so it queues an *import
//! request* and a computer of the vault runs the job. Every device keeps
//! one `import-remote` record of its own (kind 30,
//! `vault/import-remote/<device>/`, under the registry key, the newest seq
//! of a device wins):
//!
//! - **requests** this device asked for and nobody has picked up yet;
//! - **claims**: for requests addressed to this device, the job it made
//!   from each (or why it could not), so a request is run once;
//! - **runner**: what this device can run (torrents, YouTube, the programs
//!   found) and the free space of its downloads disk;
//! - **jobs**: one row per claimed job, for the asking device's list.
//!
//! This module holds what needs no engine: the wire body, the state file
//! (`state/import-remote.json`, which the page reads without the engine),
//! and the whole-job space preflight. The rounds are in `engine::import_remote`.

use crate::engine::{plan_batch, Candidate};
use crate::freespace::MinFree;
use crate::record::{Id16, Kind, RecordBody, RecordMeta, StreamRef};
use crate::util;
use serde::{Deserialize, Serialize};
use std::path::Path;

/// `<home>/state/import-remote.json`.
pub const STATE_FILE: &str = "state/import-remote.json";
/// The most requests one device keeps waiting.
pub const MAX_REQUESTS: usize = 32;
/// The most .torrent bytes (base64) a device's waiting requests hold together.
pub const MAX_TORRENT_TOTAL_B64: usize = 4_000_000;
/// The most job rows one computer publishes.
pub const MAX_ROWS: usize = 256;
/// The longest base64 `.torrent` a request carries (about 1 MiB of file).
pub const MAX_TORRENT_B64: usize = 1_400_000;
/// The most a body decompresses to.
pub const BODY_MAX_DECODED: u64 = 8 << 20;
/// Days a finished job's row and claim are kept.
pub const KEEP_DAYS: i64 = 30;

pub const KIND_YOUTUBE: &str = "youtube";
pub const KIND_TORRENT: &str = "torrent";

/// What one device asks another to import. Only these fields travel: the
/// computer that runs the job uses its own download directory, throttling
/// and tool settings.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ImportRequest {
    /// 32 hex digits, chosen by the asking device.
    pub id: String,
    /// `youtube` or `torrent`.
    pub kind: String,
    /// YouTube: the address.
    pub url: String,
    /// Torrent: a magnet link, or empty with `torrent_b64`.
    pub magnet: String,
    /// Torrent: a `.torrent` file, base64.
    pub torrent_b64: String,
    /// The folder (empty: named after the source).
    pub folder: String,
    pub storages: Vec<String>,
    /// The free-space reserve of the download disk ("15%", "20GB").
    pub free_min: String,
    /// The policy of a new folder: copies before a file leaves the disk;
    /// 0 keeps the vault's default policy.
    pub min_copies: u32,
    /// The device that runs it (32 hex digits) and its name.
    pub target: String,
    pub target_name: String,
    /// The asking device (32 hex digits) and its name.
    pub requested_by: String,
    pub requested_by_name: String,
    pub utc: i64,
}

impl ImportRequest {
    /// What the request is about, for a list.
    pub fn title(&self) -> String {
        match self.kind.as_str() {
            KIND_YOUTUBE => self.url.clone(),
            _ if !self.magnet.is_empty() => self
                .magnet
                .split('&')
                .find_map(|p| p.strip_prefix("dn="))
                .map(|n| n.replace('+', " "))
                .unwrap_or_else(|| "magnet link".to_string()),
            _ => "torrent file".to_string(),
        }
    }

    /// Whether the request is well formed (the reader's check too).
    pub fn validate(&self) -> Result<(), String> {
        if !is_id(&self.id) || !is_id(&self.target) || !is_id(&self.requested_by) {
            return Err("a request has a malformed id".into());
        }
        match self.kind.as_str() {
            KIND_YOUTUBE => {
                if self.url.is_empty() || self.url.len() > 2048 {
                    return Err("a YouTube request needs an address".into());
                }
            }
            KIND_TORRENT => {
                let sources = usize::from(!self.magnet.is_empty())
                    + usize::from(!self.torrent_b64.is_empty());
                if self.torrent_b64.len() > MAX_TORRENT_B64 {
                    return Err("the .torrent file is larger than a request can carry (about 1 MB): use its magnet link".into());
                }
                if sources != 1 || self.magnet.len() > 8192 {
                    return Err("a torrent request carries a magnet link or a .torrent file".into());
                }
            }
            _ => return Err("an import request is for youtube or torrent".into()),
        }
        if self.folder.len() > 255
            || self.free_min.len() > 32
            || self.requested_by_name.len() > 255
            || self.storages.len() > 16
            || self.storages.iter().any(|s| s.len() > 255)
        {
            return Err("a request field is too long".into());
        }
        Ok(())
    }
}

fn is_id(s: &str) -> bool {
    s.len() == 32 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// A computer's answer to a request: the job it made, or why it did not.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct Claim {
    pub request: String,
    /// `youtube:<id>` or `torrent:<hash>`; empty when `error` is set.
    pub job: String,
    pub error: String,
    pub utc: i64,
}

/// What a device can run, as it publishes it.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct RunnerInfo {
    pub torrents: bool,
    pub youtube: bool,
    /// The programs were found: yt-dlp, transmission-daemon.
    pub yt_dlp: bool,
    pub transmission: bool,
    /// The downloads disk: free bytes, size, and the smallest reserve
    /// Varsto keeps there at that size (section 53).
    pub free_bytes: u64,
    pub total_bytes: u64,
    pub floor_bytes: u64,
    pub space_utc: i64,
}

impl RunnerInfo {
    pub fn can_run(&self, kind: &str) -> bool {
        match kind {
            KIND_TORRENT => self.torrents && self.transmission,
            KIND_YOUTUBE => self.youtube && self.yt_dlp,
            _ => false,
        }
    }
}

/// The space check of a whole job (display only).
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct Preflight {
    /// The size of the whole job when it is known (a `.torrent` file), else 0.
    pub total_bytes: u64,
    pub largest_file: u64,
    pub free_bytes: u64,
    pub reserve_bytes: u64,
    /// What a batch may fill: free space above the reserve.
    pub room_bytes: u64,
    /// How many batches the job needs; 0 when the size is not known or
    /// when a file can never fit.
    pub batches: u64,
    /// The whole job fits above the reserve in one go.
    pub fits_whole: bool,
    /// One file is larger than the room: the job cannot finish without
    /// more space.
    pub never_fits: bool,
}

impl Preflight {
    /// One sentence for the page and the command line.
    pub fn describe(&self) -> String {
        let h = util::human_bytes;
        if self.total_bytes == 0 {
            return format!(
                "{} free on the download disk, {} of it is kept free; the size is known once the job has listed what it downloads",
                h(self.free_bytes),
                h(self.reserve_bytes)
            );
        }
        let head = format!(
            "{} in all; {} free on the download disk, {} of it is kept free",
            h(self.total_bytes),
            h(self.free_bytes),
            h(self.reserve_bytes)
        );
        if self.never_fits {
            format!(
                "{head}; the largest file ({}) does not fit in the {} left: free space before starting",
                h(self.largest_file),
                h(self.room_bytes)
            )
        } else if self.fits_whole {
            format!("{head}; it fits in one go")
        } else {
            format!("{head}; it is downloaded in {} batches", self.batches)
        }
    }
}

/// The reserve a download disk keeps for a job: the job's `free_min`
/// (`default` when it does not parse), never below `floor` (Varsto's own
/// minimum, section 53, already worked out for the disk's size).
pub fn reserve_bytes(free_min: &str, default: MinFree, total: u64, floor: u64) -> u64 {
    MinFree::parse(free_min)
        .unwrap_or(default)
        .bytes(total)
        .max(floor)
}

/// Whole-job check of a torrent whose files are known: the same planner
/// that cuts the batches while the job runs, with a fresh disk for every
/// batch (a batch leaves the disk once it is stored).
pub fn preflight_torrent(files: &[u64], piece: u64, free: u64, reserve: u64) -> Preflight {
    let room = free.saturating_sub(reserve);
    let total: u64 = files.iter().sum();
    let largest = files.iter().copied().max().unwrap_or(0);
    let mut p = Preflight {
        total_bytes: total,
        largest_file: largest,
        free_bytes: free,
        reserve_bytes: reserve,
        room_bytes: room,
        ..Default::default()
    };
    let mut left: Vec<Candidate> = files
        .iter()
        .enumerate()
        .filter(|(_, s)| **s > 0)
        .map(|(i, s)| Candidate {
            index: i,
            remaining: *s,
            joins_previous: i > 0 && files[i - 1] > 0,
        })
        .collect();
    // Gaps of zero-length files split a run, as in the job.
    let mut batches = 0u64;
    while !left.is_empty() {
        let plan = plan_batch(&left, room, piece);
        if plan.files.is_empty() {
            p.never_fits = true;
            p.batches = 0;
            return p;
        }
        batches += 1;
        left.retain(|c| !plan.files.contains(&c.index));
        if let Some(first) = left.first_mut() {
            first.joins_previous = false;
        }
    }
    p.batches = batches;
    p.fits_whole = batches <= 1 && total <= room;
    p
}

/// A job the computer made, for the asking device's list.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct RemoteJobRow {
    pub request: String,
    /// `youtube:<id>` or `torrent:<hash>` on the computer.
    pub job: String,
    pub kind: String,
    pub title: String,
    pub folder: String,
    pub state: String,
    pub text: String,
    pub done: u64,
    pub total: u64,
    /// `files` or `videos`.
    pub unit: String,
    pub bytes_done: u64,
    pub bytes_total: u64,
    pub finished: bool,
    pub error: String,
    pub updated_utc: i64,
    pub preflight: Option<Preflight>,
}

/// The body of an `import-remote` record (kind 30).
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct RemoteBody {
    pub device: Id16,
    pub seq: u64,
    pub updated_utc: i64,
    pub requests: Vec<ImportRequest>,
    pub claims: Vec<Claim>,
    pub runner: Option<RunnerInfo>,
    pub jobs: Vec<RemoteJobRow>,
}

impl RecordBody for RemoteBody {
    fn check(&self, meta: &RecordMeta) -> Result<(), String> {
        if meta.kind != Kind::ImportRemote {
            return Err("not an import-remote record".into());
        }
        if self.device != meta.device {
            return Err("its device is not the record's writer".into());
        }
        if self.seq != meta.seq || self.seq == 0 {
            return Err("its seq is not the record's".into());
        }
        if meta.scope != [0u8; 16] {
            return Err("an import-remote record is vault-wide".into());
        }
        if self.requests.len() > MAX_REQUESTS
            || self.claims.len() > MAX_ROWS * 2
            || self.jobs.len() > MAX_ROWS
        {
            return Err("too many import requests or jobs".into());
        }
        for r in &self.requests {
            r.validate()?;
        }
        Ok(())
    }
    fn max_decoded() -> u64 {
        BODY_MAX_DECODED
    }
}

/// The stream of `device`'s import-remote records.
pub fn remote_stream(device: Id16) -> StreamRef {
    StreamRef::new(Kind::ImportRemote, [0u8; 16], device)
}

// ----- the state file, read without the engine ------------------------------------

/// A computer that can run imports, as the page lists it.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct RunnerView {
    /// 32 hex digits.
    pub device: String,
    pub name: String,
    pub info: RunnerInfo,
    /// When it published (the record's own time).
    pub updated_utc: i64,
}

/// A request that was claimed (or refused), kept for the list.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct Tracked {
    pub request: String,
    pub kind: String,
    pub title: String,
    pub folder: String,
    pub target: String,
    pub target_name: String,
    pub queued_utc: i64,
    pub claimed_utc: i64,
    /// The job on the computer; empty when it was refused.
    pub job: String,
    pub error: String,
    /// The computer's last row for it.
    pub row: Option<RemoteJobRow>,
}

/// A request addressed to this device that it has answered, with what it
/// needs to publish the job's row.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct Answered {
    pub claim: Claim,
    pub kind: String,
    pub title: String,
    pub folder: String,
    pub requested_by: String,
    /// The space check made when the job was made.
    pub preflight: Option<Preflight>,
}

/// A request that could not be made into a job yet.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct Attempt {
    pub count: u32,
    pub first_utc: i64,
}

/// `state/import-remote.json`.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
pub struct RemoteState {
    /// Requests this device asked for that nobody answered yet.
    #[serde(default)]
    pub outbox: Vec<ImportRequest>,
    /// Requests that were answered, with the computer's last row.
    #[serde(default)]
    pub tracked: Vec<Tracked>,
    /// Requests addressed to this device that it answered.
    #[serde(default)]
    pub answered: Vec<Answered>,
    /// Failed attempts per request id, before the request is refused.
    #[serde(default)]
    pub attempts: std::collections::BTreeMap<String, Attempt>,
    /// What this device can run and the rows of its jobs, as last worked
    /// out (published when they change).
    #[serde(default)]
    pub runner: Option<RunnerInfo>,
    #[serde(default)]
    pub rows: Vec<RemoteJobRow>,
    /// The runners other devices publish.
    #[serde(default)]
    pub runners: Vec<RunnerView>,
    /// The newest record read of each other device (by device id), so a
    /// round fetches a record only when its stream has a newer seq. The
    /// bytes of a `.torrent` file are kept only for requests this device
    /// still has to answer.
    #[serde(default)]
    pub cache: std::collections::BTreeMap<String, RemoteBody>,
    /// What this device last published (to publish only changes).
    #[serde(default)]
    pub published_sig: String,
    /// The same without the job rows: a change of the requests, the claims
    /// or the runner is published at once, one of the rows rate limited.
    #[serde(default)]
    pub published_struct: String,
    #[serde(default)]
    pub published_utc: i64,
}

impl RemoteState {
    pub fn load(home: &Path) -> RemoteState {
        util::read_json_or_default(&home.join(STATE_FILE)).unwrap_or_default()
    }

    pub fn save(&self, home: &Path) -> anyhow::Result<()> {
        util::write_json(&home.join(STATE_FILE), self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const GB: u64 = 1_000_000_000;

    #[test]
    fn a_job_that_fits_is_one_batch() {
        let p = preflight_torrent(&[GB, GB, GB], 1 << 20, 100 * GB, 15 * GB);
        assert_eq!(p.total_bytes, 3 * GB);
        assert_eq!(p.room_bytes, 85 * GB);
        assert_eq!(p.batches, 1);
        assert!(p.fits_whole && !p.never_fits);
        assert!(p.describe().contains("fits in one go"));
    }

    #[test]
    fn a_large_job_is_cut_into_batches_like_the_job_does() {
        // 10 files of 30 GB into a room of 70 GB: two files and a bit per batch.
        let files = vec![30 * GB; 10];
        let p = preflight_torrent(&files, 0, 85 * GB, 15 * GB);
        assert_eq!(p.room_bytes, 70 * GB);
        assert_eq!(p.batches, 5, "two 30 GB files fit in 70 GB");
        assert!(!p.fits_whole);
        assert!(p.describe().contains("5 batches"));
    }

    #[test]
    fn a_file_larger_than_the_room_never_fits() {
        let p = preflight_torrent(&[GB, 90 * GB], 1 << 20, 100 * GB, 15 * GB);
        assert!(p.never_fits);
        assert_eq!(p.batches, 0);
        assert!(p.describe().contains("does not fit"));
    }

    #[test]
    fn the_reserve_is_never_below_the_floor() {
        let total = 1000 * GB;
        let floor = 50 * GB;
        assert_eq!(
            reserve_bytes("15%", MinFree::Basis(1500), total, floor),
            150 * GB
        );
        assert_eq!(
            reserve_bytes("1GB", MinFree::Basis(1500), total, floor),
            floor
        );
        assert_eq!(
            reserve_bytes("nonsense", MinFree::Basis(1500), total, floor),
            150 * GB,
            "an unreadable setting falls back to the default"
        );
    }

    #[test]
    fn requests_are_checked_where_they_are_read() {
        let mut r = ImportRequest {
            id: "a".repeat(32),
            kind: "youtube".into(),
            url: "https://www.youtube.com/@x".into(),
            target: "b".repeat(32),
            requested_by: "c".repeat(32),
            ..Default::default()
        };
        assert!(r.validate().is_ok());
        r.kind = "torrent".into();
        assert!(r.validate().is_err(), "a torrent needs a magnet or a file");
        r.magnet = "magnet:?xt=urn:btih:abc".into();
        assert!(r.validate().is_ok());
        r.torrent_b64 = "AAAA".into();
        assert!(r.validate().is_err(), "not both");
        r.torrent_b64.clear();
        r.kind = "git-annex".into();
        assert!(r.validate().is_err());
        r.kind = "torrent".into();
        r.id = "short".into();
        assert!(r.validate().is_err());
    }
}
