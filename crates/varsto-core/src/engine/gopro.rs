// SPDX-License-Identifier: AGPL-3.0-only
//! GoPro jobs: the media of a GoPro camera are copied over the camera's own
//! Wi-Fi into a spool directory, each finished file goes into a Varsto
//! folder (encrypted onto the storages) and leaves the spool once the
//! folder's durability policy holds, and the job says when it is safe to
//! erase the camera (`docs/gopro.md`, `docs/spec/alpha-0-format.md`
//! section "GoPro cameras").
//!
//! A job is a file, `state/gopro/<job id>.json`, in the shape of a YouTube
//! job ([`super::youtube`]): each step ([`Engine::gopro_tick`]) does one
//! thing and saves. The camera is never talked to inside a step: listing,
//! downloading, checking and deleting run on a thread of their own (the
//! counterpart of yt-dlp running between steps) that the step polls, so the
//! background service's state is never held while a camera is slow.
//!
//! 1. A task that ended is taken in: a listing is merged into the job's
//!    files (new files are added, a file whose size or time changed is
//!    another file), a download batch moves files to `Downloaded`, a check
//!    says whether the camera still holds what was copied.
//! 2. Files in the spool are imported (the import of a spool, section 42,
//!    as a `gopro` source) and removed with its rule once every block is on
//!    a storage, one copy was read back and the policy holds. With no
//!    storage reachable (a phone away from its home network) they stay in
//!    the spool and the job waits for the network.
//! 3. The next task starts: a listing, a batch of downloads that fits above
//!    the free-space reserve, a check of the camera.
//!
//! Files the owner already has are not downloaded again ([`Reuse`]): before
//! a camera file is fetched, the destination folder, the other folders of
//! the vault and an optional directory of earlier downloads are searched for
//! a file of the same name and size, and a candidate counts as the same file
//! only when the camera's first and last MiB equal its own (ranged reads, as
//! in the end-of-job check). A copy in the vault is not imported again; a
//! copy in the directory is imported from there instead of fetched.
//!
//! A job is `confirmed` only when every listed file was copied whole, the
//! camera was listed again and holds what was copied (its first and last
//! MiB equal the copy's), [`Engine::import_verify`] says the folder holds
//! every block on a storage with the policy met, and the spool is empty.
//! Nothing is ever deleted on the camera unless the owner asks, after that.

use super::*;
use crate::freespace::MinFree;
use crate::gopro::{self as gp, Camera, CameraFile};
use crate::import::youtube::SpoolSource;
use crate::import::TreeEntry;
use crate::pool::DiskSpace;
use sha2::{Digest, Sha256};
use std::any::Any;
use std::io::{Read, Seek, SeekFrom};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

/// Job files live in `state/gopro/`.
pub const GOPRO_DIR: &str = "gopro";
/// The free space kept on the download disk unless the job says otherwise.
pub const DEFAULT_GOPRO_FREE_MIN: MinFree = MinFree::Basis(1500);
/// A download task stops after about this many bytes, so that its files can
/// be imported (and leave the spool) before the next batch.
const BATCH_BYTES: u64 = 2 << 30;
const ERRORS_KEPT: usize = 20;
/// A window of a file that broke off is asked for again this many times in a
/// row inside one step (2 s apart) before the step ends with an error.
const WINDOW_RETRIES: u32 = 3;
/// The camera is tried again after this long, doubling up to the maximum.
const RETRY_BASE_SECS: i64 = 20;
const RETRY_MAX_SECS: i64 = 300;
/// Camera and secret-store names.
const SETTINGS_FILE: &str = "settings.json";

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum GoproState {
    /// The camera is not reachable (not on its network, asleep).
    Connecting,
    Listing,
    Downloading,
    Importing,
    /// No room for the next files above the reserve.
    WaitingSpace,
    /// Files wait in the spool for a storage to be reachable.
    WaitingNetwork,
    /// Files wait for the folder's policy before they leave the spool.
    WaitingPolicy,
    /// Everything is stored and checked: it is safe to erase the camera.
    Confirmed,
    /// The job cannot go on (its folder is gone).
    Failed,
    Paused,
}

impl GoproState {
    pub fn as_str(self) -> &'static str {
        match self {
            GoproState::Connecting => "connecting",
            GoproState::Listing => "listing",
            GoproState::Downloading => "downloading",
            GoproState::Importing => "importing",
            GoproState::WaitingSpace => "waiting_space",
            GoproState::WaitingNetwork => "waiting_network",
            GoproState::WaitingPolicy => "waiting_policy",
            GoproState::Confirmed => "confirmed",
            GoproState::Failed => "failed",
            GoproState::Paused => "paused",
        }
    }
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum FileStatus {
    Pending,
    /// Whole in the spool, waiting to be imported or to leave it.
    Downloaded,
    /// In the folder and gone from the spool.
    Stored,
    /// The folder had this very file (name, size, time) already.
    AlreadyStored,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ReuseKind {
    /// A file the vault holds already (not imported again).
    Vault,
    /// A file in the job's "earlier downloads" directory (imported from
    /// there instead of fetched).
    Local,
}

/// An earlier copy of a camera file that was compared with the camera: same
/// size, and the first and last MiB equal.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Reuse {
    pub kind: ReuseKind,
    /// Vault copies: the folder's name.
    #[serde(default)]
    pub folder: String,
    /// Vault copies: the path in the folder; local copies: the file.
    pub path: String,
    pub head_sha256: String,
    pub tail_sha256: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct GoproFile {
    pub dir: String,
    pub name: String,
    pub size: u64,
    pub mtime: i64,
    /// Where it is in the spool and the folder.
    pub path: String,
    pub status: FileStatus,
    #[serde(default)]
    pub got_bytes: u64,
    #[serde(default)]
    pub sha256: Option<String>,
    /// SHA-256 of the first and last MiB (the end-of-job check).
    #[serde(default)]
    pub head_sha256: Option<String>,
    #[serde(default)]
    pub tail_sha256: Option<String>,
    #[serde(default)]
    pub deleted_utc: Option<i64>,
    /// An earlier copy found and compared with the camera.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reuse: Option<Reuse>,
    /// Earlier copies were looked for (and compared) already.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub reuse_checked: bool,
}

impl GoproFile {
    fn camera(&self) -> CameraFile {
        CameraFile {
            dir: self.dir.clone(),
            name: self.name.clone(),
            size: self.size,
            mtime: self.mtime,
        }
    }

    /// The content id the import book records.
    pub fn id(&self) -> String {
        self.camera().content_id()
    }

    fn same_as(&self, f: &CameraFile) -> bool {
        self.dir == f.dir && self.name == f.name && self.size == f.size && self.mtime == f.mtime
    }

    fn here(&self) -> bool {
        matches!(self.status, FileStatus::Downloaded)
    }
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum TaskKind {
    List,
    Download,
    Check,
    /// Earlier copies compared with the camera's files.
    Match,
    Delete,
}

/// The task in flight.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Running {
    pub kind: TaskKind,
    pub started_utc: i64,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct GoproError {
    pub utc: i64,
    pub text: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct GoproJob {
    /// 16 hex digits; also the spool directory's name.
    pub id: String,
    /// The camera's Wi-Fi network name.
    pub ssid: String,
    /// Where the camera is; empty: the device's GoPro settings, else the
    /// camera's own address.
    #[serde(default)]
    pub base_url: Option<String>,
    pub folder: String,
    #[serde(default)]
    pub storages: Vec<String>,
    pub free_min: String,
    /// `<spool parent>/<job id>`.
    pub spool_dir: PathBuf,
    pub folder_parent: PathBuf,
    /// Also copy the low-resolution `.LRV` videos.
    #[serde(default)]
    pub include_lrv: bool,
    /// Delete from the camera once confirmed, without being asked again.
    #[serde(default)]
    pub delete_after: bool,
    /// Upload over mobile data for this import: the folder's "Wi-Fi only"
    /// rule (`conditions`) does not hold this job's blocks back.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub mobile_data: bool,
    /// A directory of files copied from this camera earlier (by hand): a
    /// file in it that is the camera's file is imported from there instead
    /// of downloaded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub already_in: Option<PathBuf>,
    /// Earlier copies that were found and did not match the camera.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub reuse_notes: Vec<String>,
    pub created_utc: i64,
    pub updated_utc: i64,
    pub state: GoproState,
    #[serde(default)]
    pub text: String,
    #[serde(default)]
    pub user_paused: bool,
    #[serde(default)]
    pub files: Vec<GoproFile>,
    #[serde(default)]
    pub running: Option<Running>,
    /// Which interface listed the camera last.
    #[serde(default)]
    pub via: Option<String>,
    #[serde(default)]
    pub listed_utc: Option<i64>,
    /// List the camera again at the next step.
    #[serde(default)]
    pub relist: bool,
    /// The camera was listed again after the last copy and holds what was
    /// copied.
    #[serde(default)]
    pub checked_utc: Option<i64>,
    #[serde(default)]
    pub camera_failures: u32,
    #[serde(default)]
    pub next_try_utc: i64,
    #[serde(default)]
    pub reserve_bytes: u64,
    #[serde(default)]
    pub free_bytes: Option<u64>,
    #[serde(default)]
    pub need_bytes: u64,
    /// Why it is not safe to erase the camera yet.
    #[serde(default)]
    pub blockers: Vec<String>,
    /// Stored files the camera holds differently now.
    #[serde(default)]
    pub check_problems: Vec<String>,
    #[serde(default)]
    pub confirmed_utc: Option<i64>,
    /// The confirmation was announced.
    #[serde(default)]
    pub announced: bool,
    /// Delete the copied files from the camera at the next step (asked for).
    #[serde(default)]
    pub delete_requested: bool,
    #[serde(default)]
    pub errors: Vec<GoproError>,
    #[serde(default)]
    pub last_error: Option<String>,
}

/// How many files are where.
#[derive(Clone, Debug, Default, Serialize, PartialEq, Eq)]
pub struct FileCounts {
    pub listed: u64,
    pub pending: u64,
    pub downloaded: u64,
    pub stored: u64,
    pub already_stored: u64,
    /// Of `already_stored`: found in the vault by name and size and
    /// compared with the camera.
    pub reused_vault: u64,
    /// Taken from the directory of earlier downloads instead of fetched.
    pub reused_local: u64,
    /// Fetched from the camera (copied, or copied and stored).
    pub fetched: u64,
    pub deleted_from_camera: u64,
    pub stored_bytes: u64,
    /// Bytes of the files to copy and of what is copied (or on the way).
    pub bytes_total: u64,
    pub bytes_done: u64,
    /// Whole in the spool, waiting for a storage or the policy.
    pub kept_bytes: u64,
}

impl GoproJob {
    pub fn short(&self) -> &str {
        &self.id[..self.id.len().min(8)]
    }

    pub fn counts(&self) -> FileCounts {
        let mut c = FileCounts {
            listed: self.files.len() as u64,
            ..Default::default()
        };
        for f in &self.files {
            if f.deleted_utc.is_some() {
                c.deleted_from_camera += 1;
            }
            match f.reuse.as_ref().map(|r| r.kind) {
                Some(ReuseKind::Local) => c.reused_local += 1,
                Some(ReuseKind::Vault) => c.reused_vault += 1,
                None => {
                    if matches!(f.status, FileStatus::Downloaded | FileStatus::Stored) {
                        c.fetched += 1;
                    }
                }
            }
            match f.status {
                FileStatus::Pending => {
                    c.pending += 1;
                    c.bytes_total += f.size;
                    c.bytes_done += f.got_bytes.min(f.size);
                }
                FileStatus::Downloaded => {
                    c.downloaded += 1;
                    c.kept_bytes += f.size;
                    c.bytes_total += f.size;
                    c.bytes_done += f.size;
                }
                FileStatus::Stored => {
                    c.stored += 1;
                    c.stored_bytes += f.size;
                    c.bytes_total += f.size;
                    c.bytes_done += f.size;
                }
                FileStatus::AlreadyStored => c.already_stored += 1,
            }
        }
        c
    }

    pub fn running(&self) -> bool {
        !matches!(self.state, GoproState::Confirmed | GoproState::Failed) && !self.user_paused
    }

    /// Whether the camera holds files that were copied and may be deleted.
    pub fn deletable(&self) -> u64 {
        self.files
            .iter()
            .filter(|f| {
                matches!(f.status, FileStatus::Stored | FileStatus::AlreadyStored)
                    && f.deleted_utc.is_none()
            })
            .count() as u64
    }

    fn push_error(&mut self, utc: i64, text: String) {
        if self.errors.last().is_some_and(|e| e.text == text) {
            self.last_error = Some(text);
            return;
        }
        self.errors.push(GoproError {
            utc,
            text: text.clone(),
        });
        if self.errors.len() > ERRORS_KEPT {
            let n = self.errors.len() - ERRORS_KEPT;
            self.errors.drain(..n);
        }
        self.last_error = Some(text);
    }

    /// "N already in Varsto, M taken from earlier downloads, K downloaded".
    pub fn reuse_summary(&self) -> String {
        let c = self.counts();
        format!(
            "{} already in Varsto, {} taken from earlier downloads, {} downloaded",
            c.already_stored, c.reused_local, c.fetched
        )
    }

    /// One line for `varsto import jobs status` and `varsto status`.
    pub fn line(&self) -> String {
        let c = self.counts();
        format!(
            "gopro {} {}: {}, {} of {} files stored ({}), {} already in the vault, {} taken from earlier downloads, into folder {}{}",
            self.short(),
            self.ssid,
            self.state.as_str().replace('_', " "),
            c.stored,
            c.listed,
            util::human_bytes(c.stored_bytes),
            c.already_stored,
            c.reused_local,
            self.folder,
            if self.text.is_empty() {
                String::new()
            } else {
                format!(": {}", self.text)
            }
        )
    }

    fn path_taken(&self, path: &str, except: Option<usize>) -> bool {
        self.files
            .iter()
            .enumerate()
            .any(|(i, f)| Some(i) != except && f.path == path)
    }
}

/// What a step needs from around it: free space (tests simulate a small
/// disk), the time, a hold on the background service while an import runs
/// (the command line pauses it), and whether to wait for the camera tasks.
pub trait GoproEnv {
    fn space(&mut self, dir: &Path) -> Option<DiskSpace> {
        crate::freespace::space_at(dir)
    }
    fn now(&mut self) -> i64 {
        util::now_utc()
    }
    fn before_import(&mut self) -> Option<Box<dyn Any>> {
        None
    }
    /// Called after the named point of a step; an error there ends the
    /// step as a crash would (tests).
    fn checkpoint(&mut self, _at: &str) -> Result<()> {
        Ok(())
    }
    /// Wait for each camera task within the step (the command line).
    fn blocking(&self) -> bool {
        false
    }
}

/// The background service's environment.
pub struct ServiceGoproEnv;
impl GoproEnv for ServiceGoproEnv {}

/// The command line's: every camera task is waited for.
pub struct BlockingGoproEnv;
impl GoproEnv for BlockingGoproEnv {
    fn blocking(&self) -> bool {
        true
    }
}

/// What to add.
#[derive(Clone, Debug)]
pub struct GoproAddOptions {
    /// The camera's Wi-Fi network name.
    pub ssid: String,
    /// The camera's address when it is not on the device's GoPro settings
    /// or the camera's own.
    pub base_url: Option<String>,
    pub folder: Option<String>,
    /// Storage names, or `cheapest`.
    pub storages: Vec<String>,
    pub free_min: MinFree,
    /// Where the spool goes (`<dir>/<job id>`).
    pub spool_parent: PathBuf,
    pub folder_parent: PathBuf,
    pub min_copies: Option<u32>,
    pub include_lrv: bool,
    pub delete_after: bool,
    /// Upload over mobile data for this import (see `GoproJob::mobile_data`).
    pub mobile_data: bool,
    /// A directory of files copied from this camera earlier (see
    /// `GoproJob::already_in`).
    pub already_in: Option<PathBuf>,
}

/// This device's GoPro settings (`state/gopro/settings.json`); the Wi-Fi
/// password is not here but in the device's secret store.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct GoproSettings {
    /// The camera's network the next job uses by default.
    #[serde(default)]
    pub ssid: String,
    /// The camera's address: empty for the camera's own (`10.5.5.9:8080`);
    /// the phone app sets the address of its relay here.
    #[serde(default)]
    pub base_url: String,
    /// Linux: join the camera's network with `nmcli` when it does not answer.
    #[serde(default)]
    pub connect_for_me: bool,
    /// A Wi-Fi password is kept in the secret store (the page shows only that).
    #[serde(default)]
    pub password_set: bool,
}

// ----- job files ---------------------------------------------------------------------

fn jobs_dir(home: &Path) -> PathBuf {
    home.join("state").join(GOPRO_DIR)
}

fn job_path(home: &Path, id: &str) -> PathBuf {
    jobs_dir(home).join(format!("{id}.json"))
}

/// Every GoPro job of a device directory (read without the passphrase).
pub fn gopro_jobs_at(home: &Path) -> Vec<GoproJob> {
    let mut out: Vec<GoproJob> = fs::read_dir(jobs_dir(home))
        .into_iter()
        .flatten()
        .flatten()
        .filter(|e| {
            let n = e.file_name().to_string_lossy().to_string();
            n.ends_with(".json") && n != SETTINGS_FILE
        })
        .filter_map(|e| util::read_json::<GoproJob>(&e.path()).ok())
        .collect();
    out.sort_by_key(|j| j.created_utc);
    out
}

/// The device's GoPro settings.
pub fn gopro_settings_at(home: &Path) -> GoproSettings {
    util::read_json_or_default(&jobs_dir(home).join(SETTINGS_FILE)).unwrap_or_default()
}

fn save_job(home: &Path, job: &mut GoproJob, now: i64) -> Result<()> {
    job.updated_utc = now;
    let p = job_path(home, &job.id);
    if let Some(d) = p.parent() {
        fs::create_dir_all(d)?;
    }
    util::write_json(&p, job)
}

/// A job by id (or its start, 4 characters or more), folder or network name.
pub fn find_gopro_job(home: &Path, key: &str) -> Result<GoproJob> {
    let k = key.trim().to_lowercase();
    let jobs = gopro_jobs_at(home);
    let hits: Vec<&GoproJob> = jobs
        .iter()
        .filter(|j| {
            (k.len() >= 4 && j.id.starts_with(&k))
                || j.folder.to_lowercase() == k
                || j.ssid.to_lowercase() == k
        })
        .collect();
    match hits.as_slice() {
        [one] => Ok((*one).clone()),
        [] => bail!("no GoPro job {key}: `varsto import jobs status` lists them"),
        _ => bail!("{key} names more than one GoPro job: give its id"),
    }
}

/// Holds a job while one step changes it.
struct JobLock {
    _file: fs::File,
}

fn lock_job(home: &Path, id: &str, wait: bool) -> Result<Option<JobLock>> {
    let p = jobs_dir(home).join(format!("{id}.lock"));
    fs::create_dir_all(jobs_dir(home))?;
    let file = fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(&p)?;
    #[cfg(unix)]
    {
        use std::os::unix::io::AsRawFd;
        let flags = if wait {
            libc::LOCK_EX
        } else {
            libc::LOCK_EX | libc::LOCK_NB
        };
        // SAFETY: flock on a descriptor this function owns.
        let r = unsafe { libc::flock(file.as_raw_fd(), flags) };
        if r != 0 {
            return Ok(None);
        }
    }
    #[cfg(not(unix))]
    let _ = wait;
    Ok(Some(JobLock { _file: file }))
}

// ----- camera tasks ---------------------------------------------------------------------

/// A file a download task completed.
#[derive(Clone, Debug)]
struct Completed {
    index: usize,
    sha256: String,
    head: String,
    tail: String,
    /// An earlier copy was meant to be used and could not be: the file was
    /// fetched from the camera instead.
    reuse_failed: Option<String>,
}

/// What a task reports while it works and when it ends.
#[derive(Default)]
struct TaskShared {
    done: AtomicBool,
    cancel: AtomicBool,
    /// The file being copied (index in the job's files) and its bytes.
    current: AtomicUsize,
    got: AtomicU64,
    completed: Mutex<Vec<Completed>>,
    result: Mutex<Option<TaskResult>>,
}

enum TaskResult {
    List(std::result::Result<gp::Listing, String>),
    Download {
        error: Option<String>,
        /// Stopped for want of room: bytes missing.
        no_room: Option<u64>,
    },
    Check {
        listing: std::result::Result<gp::Listing, String>,
        /// Indices of files whose first or last MiB differ on the camera.
        mismatched: Vec<usize>,
        error: Option<String>,
    },
    Match {
        /// Files whose earlier copy is the camera's file.
        matched: Vec<(usize, Reuse)>,
        /// Files with earlier copies that are not (index, why).
        rejected: Vec<(usize, String)>,
        /// Every file that was compared with the camera.
        checked: Vec<usize>,
        error: Option<String>,
    },
    Delete {
        deleted: Vec<(usize, i64)>,
        skipped: Vec<String>,
        error: Option<String>,
    },
}

struct Slot {
    shared: Arc<TaskShared>,
    handle: Option<std::thread::JoinHandle<()>>,
}

/// The camera tasks this process started, by job id.
static TASKS: Mutex<BTreeMap<String, Slot>> = Mutex::new(BTreeMap::new());

fn tasks() -> std::sync::MutexGuard<'static, BTreeMap<String, Slot>> {
    TASKS.lock().unwrap_or_else(|e| e.into_inner())
}

fn spawn_task(
    job_id: &str,
    work: impl FnOnce(&TaskShared) -> TaskResult + Send + 'static,
) -> Result<()> {
    let shared = Arc::new(TaskShared::default());
    let for_thread = shared.clone();
    let handle = std::thread::Builder::new()
        .name("gopro-task".into())
        .spawn(move || {
            let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| work(&for_thread)))
                .unwrap_or_else(|_| TaskResult::Download {
                    error: Some("the camera task stopped on an internal error".into()),
                    no_room: None,
                });
            *for_thread.result.lock().unwrap_or_else(|e| e.into_inner()) = Some(r);
            for_thread.done.store(true, Ordering::SeqCst);
        })
        .context("start the camera task")?;
    tasks().insert(
        job_id.to_string(),
        Slot {
            shared,
            handle: Some(handle),
        },
    );
    Ok(())
}

enum Poll {
    /// No task of this process (it ended with the process).
    None,
    Running(Arc<TaskShared>),
    Ended(Arc<TaskShared>, TaskResult),
}

fn poll_task(job_id: &str, wait: bool) -> Poll {
    let mut t = tasks();
    let Some(slot) = t.get_mut(job_id) else {
        return Poll::None;
    };
    if wait {
        if let Some(h) = slot.handle.take() {
            drop(t);
            let _ = h.join();
            t = tasks();
        }
    }
    let Some(slot) = t.get_mut(job_id) else {
        return Poll::None;
    };
    if !slot.shared.done.load(Ordering::SeqCst) {
        return Poll::Running(slot.shared.clone());
    }
    let slot = t.remove(job_id).expect("present");
    let result = slot
        .shared
        .result
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .take();
    match result {
        Some(r) => Poll::Ended(slot.shared, r),
        None => Poll::None,
    }
}

fn cancel_task(job_id: &str) {
    if let Some(slot) = tasks().get(job_id) {
        slot.shared.cancel.store(true, Ordering::SeqCst);
    }
}

fn sha_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// SHA-256 of the first and the last `CHECK_BYTES` of a file on disk.
fn head_tail(path: &Path, size: u64) -> Result<(String, String)> {
    let mut f = fs::File::open(path)?;
    let n = size.min(gp::CHECK_BYTES) as usize;
    let mut buf = vec![0u8; n];
    f.read_exact(&mut buf)?;
    let head = sha_hex(&buf);
    f.seek(SeekFrom::Start(size - n as u64))?;
    f.read_exact(&mut buf)?;
    Ok((head, sha_hex(&buf)))
}

/// One file to copy.
struct Item {
    index: usize,
    file: CameraFile,
    path: String,
    /// A copy in the directory of earlier downloads, compared with the
    /// camera already: it is copied instead of fetched.
    local: Option<Reuse>,
}

struct DownloadPlan {
    base_url: String,
    spool: PathBuf,
    items: Vec<Item>,
    /// Bytes the disk may still take above the reserve when the task starts.
    room: u64,
    reserve: u64,
}

fn download_task(plan: DownloadPlan, shared: &TaskShared) -> TaskResult {
    let cam = Camera::new(&plan.base_url);
    let mut written = 0u64;
    let mut last_keep = std::time::Instant::now();
    for item in &plan.items {
        if shared.cancel.load(Ordering::SeqCst) {
            break;
        }
        match download_one(&cam, &plan, item, shared, &mut written, &mut last_keep) {
            Ok(Step::Done) => {}
            Ok(Step::NoRoom(need)) => {
                return TaskResult::Download {
                    error: None,
                    no_room: Some(need),
                }
            }
            Err(e) => {
                return TaskResult::Download {
                    error: Some(format!("{}: {e:#}", item.file.key())),
                    no_room: None,
                }
            }
        }
    }
    TaskResult::Download {
        error: None,
        no_room: None,
    }
}

enum Step {
    Done,
    NoRoom(u64),
}

fn download_one(
    cam: &Camera,
    plan: &DownloadPlan,
    item: &Item,
    shared: &TaskShared,
    written: &mut u64,
    last_keep: &mut std::time::Instant,
) -> Result<Step> {
    let dest = util::safe_join(&plan.spool, &item.path)?;
    if let Some(d) = dest.parent() {
        fs::create_dir_all(d)?;
    }
    let mut part = dest.clone().into_os_string();
    part.push(".part");
    let part = PathBuf::from(part);
    let size = item.file.size;
    shared.current.store(item.index, Ordering::SeqCst);
    // A finished copy from an earlier step that died before it was taken in.
    if fs::metadata(&dest).is_ok_and(|m| m.is_file() && m.len() == size) {
        let mut h = Sha256::new();
        let mut f = fs::File::open(&dest)?;
        let mut buf = vec![0u8; 1 << 20];
        loop {
            let n = f.read(&mut buf)?;
            if n == 0 {
                break;
            }
            h.update(&buf[..n]);
        }
        let (head, tail) = head_tail(&dest, size)?;
        shared.got.store(size, Ordering::SeqCst);
        shared
            .completed
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(Completed {
                index: item.index,
                sha256: hex::encode(h.finalize()),
                head,
                tail,
                reuse_failed: None,
            });
        return Ok(Step::Done);
    }
    // A copy from an earlier download: copied here, not fetched.
    let mut reuse_failed = None;
    if let Some(r) = &item.local {
        match copy_local(r, item, &dest, &part, plan, shared, written) {
            Ok(LocalCopy::Done(c)) => {
                shared
                    .completed
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .push(c);
                return Ok(Step::Done);
            }
            Ok(LocalCopy::NoRoom(need)) => return Ok(Step::NoRoom(need)),
            Ok(LocalCopy::Stopped) => return Ok(Step::Done),
            Err(e) => {
                let _ = fs::remove_file(&part);
                reuse_failed = Some(format!(
                    "{}: the earlier copy {} could not be used ({e:#}); it is downloaded",
                    item.file.key(),
                    r.path
                ));
            }
        }
    }
    // Where an earlier try stopped: the part, hashed again.
    let mut hasher = Sha256::new();
    let mut got = 0u64;
    if let Ok(md) = fs::metadata(&part) {
        if md.is_file() && md.len() <= size {
            let mut f = fs::File::open(&part)?;
            let mut buf = vec![0u8; 1 << 20];
            loop {
                let n = f.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                hasher.update(&buf[..n]);
                got += n as u64;
            }
        } else {
            let _ = fs::remove_file(&part);
        }
    }
    shared.got.store(got, Ordering::SeqCst);
    let mut out = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&part)
        .with_context(|| format!("write {}", part.display()))?;
    let mut buf = vec![0u8; 256 << 10];
    let mut retries = 0u32;
    while got < size {
        if shared.cancel.load(Ordering::SeqCst) {
            return Ok(Step::Done);
        }
        let window = gp::WINDOW.min(size - got);
        // Room above the reserve: what the disk had when the task started
        // (less what was written since) and what it has now.
        let real = crate::freespace::space_at(&plan.spool).map_or(u64::MAX, |s| s.free);
        let avail = plan
            .room
            .saturating_sub(*written)
            .min(real.saturating_sub(plan.reserve));
        if avail < window.min(size - got) {
            return Ok(Step::NoRoom(window - avail));
        }
        if last_keep.elapsed().as_secs() >= 3 {
            cam.keep_alive();
            *last_keep = std::time::Instant::now();
        }
        let (status, mut r) = match cam.open_range(&item.file, got, window) {
            Ok(x) => x,
            Err(e) => {
                // A camera that dropped the connection (an older one does,
                // when it has been idle) is asked again before the step gives
                // up; the part file is where it was.
                retries += 1;
                if retries > WINDOW_RETRIES {
                    return Err(e);
                }
                std::thread::sleep(std::time::Duration::from_secs(2));
                cam.keep_alive();
                continue;
            }
        };
        if status != 206 && got > 0 {
            // The camera ignores ranges: start the file again.
            drop(out);
            fs::remove_file(&part)?;
            out = fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(&part)?;
            hasher = Sha256::new();
            got = 0;
            shared.got.store(0, Ordering::SeqCst);
        }
        // A camera that sent the whole file for a range is read to the end.
        let take = if status == 206 { window } else { size - got };
        let mut taken = 0u64;
        let mut cut = None;
        while taken < take {
            let want = (take - taken).min(buf.len() as u64) as usize;
            let n = match r.read(&mut buf[..want]) {
                Ok(n) => n,
                Err(e) => {
                    cut = Some(e);
                    break;
                }
            };
            if n == 0 {
                break;
            }
            out.write_all(&buf[..n])?;
            hasher.update(&buf[..n]);
            got += n as u64;
            taken += n as u64;
            *written += n as u64;
            shared.got.store(got, Ordering::SeqCst);
            if last_keep.elapsed().as_secs() >= 3 {
                cam.keep_alive();
                *last_keep = std::time::Instant::now();
            }
            if shared.cancel.load(Ordering::SeqCst) {
                out.flush()?;
                return Ok(Step::Done);
            }
        }
        if let Some(e) = cut {
            // The window broke off: what arrived is kept, the rest is asked for
            // again (a few times) before the step gives up.
            if taken > 0 {
                retries = 0;
            }
            retries += 1;
            if retries > WINDOW_RETRIES {
                return Err(anyhow::Error::new(e).context(format!(
                    "read {} from the camera at {got} bytes",
                    item.file.key()
                )));
            }
            std::thread::sleep(std::time::Duration::from_secs(2));
            cam.keep_alive();
            continue;
        }
        if taken == 0 {
            bail!("the camera sent nothing at {got} of {size} bytes");
        }
        retries = 0;
    }
    out.flush()?;
    out.sync_all()?;
    drop(out);
    fs::rename(&part, &dest)?;
    // The file keeps the camera's time.
    if item.file.mtime > 0 {
        let t = std::time::UNIX_EPOCH + std::time::Duration::from_secs(item.file.mtime as u64);
        if let Ok(f) = fs::OpenOptions::new().write(true).open(&dest) {
            let _ = f.set_modified(t);
        }
    }
    let (head, tail) = head_tail(&dest, size)?;
    shared
        .completed
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .push(Completed {
            index: item.index,
            sha256: hex::encode(hasher.finalize()),
            head,
            tail,
            reuse_failed,
        });
    Ok(Step::Done)
}

enum LocalCopy {
    Done(Completed),
    NoRoom(u64),
    Stopped,
}

/// Copy a file of the earlier-downloads directory into the spool, after
/// checking that it is still the file that was compared with the camera.
fn copy_local(
    r: &Reuse,
    item: &Item,
    dest: &Path,
    part: &Path,
    plan: &DownloadPlan,
    shared: &TaskShared,
    written: &mut u64,
) -> Result<LocalCopy> {
    let size = item.file.size;
    let src = Path::new(&r.path);
    let md = fs::metadata(src)?;
    if !md.is_file() || md.len() != size {
        bail!("it changed since it was compared with the camera");
    }
    let (head, tail) = head_tail(src, size)?;
    if head != r.head_sha256 || tail != r.tail_sha256 {
        bail!("it changed since it was compared with the camera");
    }
    let real = crate::freespace::space_at(&plan.spool).map_or(u64::MAX, |s| s.free);
    let avail = plan
        .room
        .saturating_sub(*written)
        .min(real.saturating_sub(plan.reserve));
    if avail < size {
        return Ok(LocalCopy::NoRoom(size - avail));
    }
    let _ = fs::remove_file(part);
    let mut input = fs::File::open(src)?;
    let mut out = fs::File::create(part).with_context(|| format!("write {}", part.display()))?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 1 << 20];
    let mut got = 0u64;
    shared.got.store(0, Ordering::SeqCst);
    loop {
        if shared.cancel.load(Ordering::SeqCst) {
            out.flush()?;
            return Ok(LocalCopy::Stopped);
        }
        let n = input.read(&mut buf)?;
        if n == 0 {
            break;
        }
        out.write_all(&buf[..n])?;
        hasher.update(&buf[..n]);
        got += n as u64;
        shared.got.store(got, Ordering::SeqCst);
    }
    if got != size {
        bail!("it changed while it was copied");
    }
    out.flush()?;
    out.sync_all()?;
    drop(out);
    fs::rename(part, dest)?;
    *written += size;
    if item.file.mtime > 0 {
        let t = std::time::UNIX_EPOCH + std::time::Duration::from_secs(item.file.mtime as u64);
        if let Ok(f) = fs::OpenOptions::new().write(true).open(dest) {
            let _ = f.set_modified(t);
        }
    }
    let (head, tail) = head_tail(dest, size)?;
    Ok(LocalCopy::Done(Completed {
        index: item.index,
        sha256: hex::encode(hasher.finalize()),
        head,
        tail,
        reuse_failed: None,
    }))
}

/// One file to compare with its earlier copies.
struct MatchReq {
    index: usize,
    file: CameraFile,
    cands: Vec<Reuse>,
}

/// The first and last MiB of each file are read from the camera and
/// compared with those of its earlier copies.
fn match_task(base_url: String, reqs: Vec<MatchReq>, shared: &TaskShared) -> TaskResult {
    let cam = Camera::new(&base_url);
    let mut matched = Vec::new();
    let mut rejected = Vec::new();
    let mut checked = Vec::new();
    let mut error = None;
    for r in reqs {
        if shared.cancel.load(Ordering::SeqCst) {
            break;
        }
        let n = r.file.size.min(gp::CHECK_BYTES);
        let head = cam.read_range(&r.file, 0, n);
        let tail = cam.read_range(&r.file, r.file.size - n, n);
        let (head, tail) = match (head, tail) {
            (Ok(h), Ok(t)) => (h, t),
            (Err(e), _) | (_, Err(e)) => {
                error = Some(format!("{}: {e:#}", r.file.key()));
                break;
            }
        };
        checked.push(r.index);
        let (cam_head, cam_tail) = if head.len() as u64 == n && tail.len() as u64 == n {
            (sha_hex(&head), sha_hex(&tail))
        } else {
            (String::new(), String::new())
        };
        match r
            .cands
            .iter()
            .find(|c| !cam_head.is_empty() && c.head_sha256 == cam_head && c.tail_sha256 == cam_tail)
        {
            Some(c) => matched.push((r.index, c.clone())),
            None => rejected.push((
                r.index,
                format!(
                    "{}: {} earlier copy/copies with the same name and size differ from the camera's file in the first or last MiB ({}); it is downloaded",
                    r.file.key(),
                    r.cands.len(),
                    r.cands
                        .iter()
                        .map(|c| c.path.clone())
                        .collect::<Vec<_>>()
                        .join(", ")
                ),
            )),
        }
    }
    TaskResult::Match {
        matched,
        rejected,
        checked,
        error,
    }
}

/// What the check needs to know of a file.
struct Checked {
    index: usize,
    file: CameraFile,
    head: Option<String>,
    tail: Option<String>,
}

/// A listing and the first and last MiB of what was copied, compared with
/// the camera's.
fn check_task(
    base_url: String,
    files: Vec<Checked>,
    connect: Option<ConnectCmd>,
    shared: &TaskShared,
) -> TaskResult {
    let cam = Camera::new(&base_url);
    let listing = list_with_connect(&cam, connect.as_ref());
    let mut mismatched = Vec::new();
    let mut error = None;
    if let Ok(l) = &listing {
        for c in &files {
            if shared.cancel.load(Ordering::SeqCst) {
                break;
            }
            let Some(now) = l.files.iter().find(|f| **f == c.file) else {
                continue;
            };
            let n = now.size.min(gp::CHECK_BYTES);
            let head = cam.read_range(now, 0, n);
            let tail = cam.read_range(now, now.size - n, n);
            match (head, tail) {
                (Ok(h), Ok(t)) => {
                    if c.head.as_deref().is_some_and(|x| x != sha_hex(&h))
                        || c.tail.as_deref().is_some_and(|x| x != sha_hex(&t))
                    {
                        mismatched.push(c.index);
                    }
                }
                (Err(e), _) | (_, Err(e)) => {
                    error = Some(format!("{}: {e:#}", now.key()));
                    break;
                }
            }
        }
    }
    TaskResult::Check {
        listing: listing.map_err(|e| format!("{e:#}")),
        mismatched,
        error,
    }
}

/// `nmcli` joins the camera's network (Linux, when the owner asked for it).
#[derive(Clone)]
struct ConnectCmd {
    ssid: String,
    password: String,
}

fn list_with_connect(cam: &Camera, connect: Option<&ConnectCmd>) -> Result<gp::Listing> {
    match cam.list() {
        Ok(l) => Ok(l),
        Err(first) => {
            let Some(c) = connect else {
                return Err(first);
            };
            if !cfg!(target_os = "linux") {
                return Err(first);
            }
            let out = std::process::Command::new("nmcli")
                .args(["dev", "wifi", "connect", &c.ssid, "password", &c.password])
                .stdin(std::process::Stdio::null())
                .output();
            match out {
                Ok(o) if o.status.success() => cam.list(),
                Ok(o) => Err(anyhow!(
                    "{first:#}; joining {} failed: {}",
                    c.ssid,
                    String::from_utf8_lossy(&o.stderr)
                        .trim()
                        .replace(&c.password, "***")
                )),
                Err(e) => Err(anyhow!("{first:#}; nmcli could not be run: {e}")),
            }
        }
    }
}

const NOTES_KEPT: usize = 50;

fn push_note(notes: &mut Vec<String>, text: String) {
    if notes.contains(&text) {
        return;
    }
    notes.push(text);
    if notes.len() > NOTES_KEPT {
        let n = notes.len() - NOTES_KEPT;
        notes.drain(..n);
    }
}

/// The files below `dir` (not below `skip`) whose lower-case name is wanted:
/// name -> (path, size, modification time in seconds).
fn local_files(
    dir: &Path,
    skip: &Path,
    want: &std::collections::BTreeSet<String>,
) -> BTreeMap<String, Vec<(PathBuf, u64, i64)>> {
    let mut out: BTreeMap<String, Vec<(PathBuf, u64, i64)>> = BTreeMap::new();
    let walk = walkdir::WalkDir::new(dir)
        .follow_links(false)
        .into_iter()
        .filter_entry(|e| !e.path().starts_with(skip));
    for e in walk.flatten() {
        if !e.file_type().is_file() {
            continue;
        }
        let name = e.file_name().to_string_lossy().to_lowercase();
        if !want.contains(&name) {
            continue;
        }
        let Ok(md) = e.metadata() else {
            continue;
        };
        let mtime = md
            .modified()
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map_or(0, |d| d.as_secs() as i64);
        out.entry(name)
            .or_default()
            .push((e.path().to_path_buf(), md.len(), mtime));
    }
    out
}

fn camera_backoff(failures: u32) -> i64 {
    (RETRY_BASE_SECS << failures.saturating_sub(1).min(5)).min(RETRY_MAX_SECS)
}

fn short_text(free: u64, reserve: u64, need: u64) -> String {
    format!(
        "{} free on the download disk, the reserve is {}; {} more is needed",
        util::human_bytes(free),
        util::human_bytes(reserve),
        util::human_bytes(need)
    )
}

/// What the import step found.
enum ImportWait {
    Nothing,
    /// No storage can be reached: the files stay in the spool.
    Network,
    /// Files wait for the folder's policy, for this reason.
    Policy(String),
}

impl Engine {
    fn gopro_secret_ref(ssid: &str) -> String {
        format!("gopro-wifi:{ssid}")
    }

    /// The camera's address for a job: its own, else this device's setting,
    /// else the camera's.
    fn gopro_base(&self, job: &GoproJob) -> String {
        job.base_url
            .clone()
            .filter(|u| !u.trim().is_empty())
            .or_else(|| Some(gopro_settings_at(&self.home).base_url).filter(|u| !u.is_empty()))
            .unwrap_or_else(|| gp::DEFAULT_BASE_URL.to_string())
    }

    /// The command that joins the camera's network, when this device is
    /// asked to and knows the password.
    fn gopro_connect_cmd(&self, job: &GoproJob) -> Option<ConnectCmd> {
        if !gopro_settings_at(&self.home).connect_for_me {
            return None;
        }
        let pw = self
            .secret_store()
            .ok()?
            .secrets
            .get(&Self::gopro_secret_ref(&job.ssid))
            .cloned()?;
        Some(ConnectCmd {
            ssid: job.ssid.clone(),
            password: pw,
        })
    }

    /// Set this device's GoPro settings. `password`: the camera network's
    /// Wi-Fi password, kept in the device's secret store (never synced,
    /// never in a job or a log); `Some("")` forgets it.
    pub fn gopro_set_settings(
        &mut self,
        settings: &GoproSettings,
        password: Option<&str>,
    ) -> Result<GoproSettings> {
        self.ensure_active()?;
        if !settings.base_url.is_empty() {
            let u = settings.base_url.trim();
            if !(u.starts_with("http://") || u.starts_with("https://")) {
                bail!("the camera's address starts with http://");
            }
        }
        if let Some(pw) = password {
            if settings.ssid.trim().is_empty() {
                bail!("name the camera's Wi-Fi network to keep its password");
            }
            let mut store = self.secret_store()?;
            let r = Self::gopro_secret_ref(settings.ssid.trim());
            if pw.is_empty() {
                store.secrets.remove(&r);
            } else {
                crate::logging::register_secret(pw);
                store.secrets.insert(r, pw.to_string());
            }
            store.save(
                &self.home,
                &self.keys,
                &self.vault.vault_id,
                &self.vault.device_id,
            )?;
        }
        let before = gopro_settings_at(&self.home);
        let s = GoproSettings {
            ssid: settings.ssid.trim().to_string(),
            base_url: settings.base_url.trim().trim_end_matches('/').to_string(),
            connect_for_me: settings.connect_for_me,
            password_set: match password {
                Some(pw) => !pw.is_empty(),
                None => before.password_set && before.ssid == settings.ssid.trim(),
            },
        };
        fs::create_dir_all(jobs_dir(&self.home))?;
        util::write_json(&jobs_dir(&self.home).join(SETTINGS_FILE), &s)?;
        Ok(s)
    }

    /// Whether the device keeps a password for a camera network.
    pub fn gopro_has_password(&self, ssid: &str) -> bool {
        self.secret_store()
            .ok()
            .is_some_and(|s| s.secrets.contains_key(&Self::gopro_secret_ref(ssid)))
    }

    /// Register a GoPro job: the folder is created (attached selectively,
    /// with the placement and policy asked for) and the spool directory is
    /// made; nothing is copied yet.
    pub fn gopro_add(&mut self, opts: &GoproAddOptions) -> Result<GoproJob> {
        self.ensure_active()?;
        let ssid = opts.ssid.trim().to_string();
        if ssid.is_empty() {
            bail!("name the camera's Wi-Fi network (the GoPro-... name it shows)");
        }
        if let Some(u) = &opts.base_url {
            if !u.trim().is_empty() && !u.starts_with("http://") && !u.starts_with("https://") {
                bail!("the camera's address starts with http://");
            }
        }
        for j in gopro_jobs_at(&self.home)
            .into_iter()
            .filter(|j| j.ssid == ssid)
        {
            if matches!(j.state, GoproState::Confirmed | GoproState::Failed) {
                // A finished job makes room for the next one on the same camera.
                self.gopro_remove(&j.id)?;
            } else {
                bail!(
                    "there is a GoPro job for {ssid} already: varsto import jobs status {}",
                    j.short()
                );
            }
        }
        let already_in = match opts.already_in.as_deref() {
            Some(d) if !d.as_os_str().is_empty() => {
                let d = std::path::absolute(d)?;
                if !d.is_dir() {
                    bail!(
                        "the directory of earlier downloads {} does not exist",
                        d.display()
                    );
                }
                Some(d)
            }
            _ => None,
        };
        let storages = self.youtube_storages(&opts.storages, opts.min_copies.unwrap_or(1))?;
        let id = util::random_suffix();
        let base = std::path::absolute(&opts.spool_parent)?;
        fs::create_dir_all(&base)
            .with_context(|| format!("create the download directory {}", base.display()))?;
        let spool = base.join(&id);
        fs::create_dir_all(&spool)?;
        let folder = opts
            .folder
            .clone()
            .unwrap_or_else(|| crate::import::folder_name_from(&format!("GoPro {ssid}")));
        let mut source = SpoolSource::open_gopro(&spool, &ssid, "GoPro", BTreeMap::new())?;
        let report = match self.import_run(
            &mut source,
            &ImportOptions {
                folder: Some(folder.clone()),
                selective: true,
                remove_source: true,
                default_parent: Some(opts.folder_parent.clone()),
                ..Default::default()
            },
        ) {
            Ok(r) => r,
            Err(e) => {
                let _ = fs::remove_dir(&spool);
                return Err(e);
            }
        };
        if !storages.is_empty() {
            self.set_placement(
                &report.folder,
                Some(crate::placement::Placement {
                    storages: storages.clone(),
                    ..Default::default()
                }),
            )?;
        }
        if let (true, Some(n)) = (report.created_folder, opts.min_copies) {
            self.set_policy(
                &report.folder,
                Some(crate::policy::Policy {
                    min_copies: n.max(1),
                    ..Default::default()
                }),
            )?;
        }
        let now = util::now_utc();
        let mut job = GoproJob {
            id,
            ssid,
            base_url: opts
                .base_url
                .clone()
                .map(|u| u.trim().trim_end_matches('/').to_string())
                .filter(|u| !u.is_empty()),
            folder: report.folder.clone(),
            storages,
            free_min: opts.free_min.setting(),
            spool_dir: spool,
            folder_parent: opts.folder_parent.clone(),
            include_lrv: opts.include_lrv,
            delete_after: opts.delete_after,
            mobile_data: opts.mobile_data,
            already_in: already_in.clone(),
            reuse_notes: Vec::new(),
            created_utc: now,
            updated_utc: now,
            state: GoproState::Connecting,
            text: "waiting for the first listing".into(),
            user_paused: false,
            files: Vec::new(),
            running: None,
            via: None,
            listed_utc: None,
            relist: false,
            checked_utc: None,
            camera_failures: 0,
            next_try_utc: 0,
            reserve_bytes: 0,
            free_bytes: None,
            need_bytes: 0,
            blockers: Vec::new(),
            check_problems: Vec::new(),
            confirmed_utc: None,
            announced: false,
            delete_requested: false,
            errors: Vec::new(),
            last_error: None,
        };
        save_job(&self.home, &mut job, now)?;
        Ok(job)
    }

    /// One step of a job (see the module documentation). `wait`: wait for
    /// another step of the same job to finish; otherwise `None` while one
    /// runs.
    pub fn gopro_tick(
        &mut self,
        key: &str,
        env: &mut dyn GoproEnv,
        wait: bool,
    ) -> Result<Option<GoproJob>> {
        let job = find_gopro_job(&self.home, key)?;
        let Some(_lock) = lock_job(&self.home, &job.id, wait)? else {
            return Ok(None);
        };
        let mut job: GoproJob = util::read_json(&job_path(&self.home, &job.id))?;
        match self.gopro_step(&mut job, env) {
            Ok(()) => {
                let now = env.now();
                save_job(&self.home, &mut job, now)?;
                Ok(Some(job))
            }
            Err(e) => {
                let now = env.now();
                let mut saved: GoproJob =
                    util::read_json(&job_path(&self.home, &job.id)).unwrap_or(job);
                saved.push_error(now, format!("{e:#}"));
                save_job(&self.home, &mut saved, now)?;
                Err(e)
            }
        }
    }

    fn gopro_step(&mut self, job: &mut GoproJob, env: &mut dyn GoproEnv) -> Result<()> {
        let now = env.now();
        job.last_error = None;
        if job.state == GoproState::Confirmed && job.delete_requested {
            // After the confirmation only a deletion the owner asked for runs.
            return self.gopro_delete_step(job, env, now);
        }
        if job.state == GoproState::Confirmed || job.state == GoproState::Failed {
            return Ok(());
        }
        // 1. The camera task in flight.
        if job.running.is_some() {
            match poll_task(&job.id, env.blocking()) {
                Poll::Running(shared) => {
                    self.gopro_merge_progress(job, &shared);
                    if let Some(r) = &job.running {
                        job.state = match r.kind {
                            TaskKind::List | TaskKind::Check | TaskKind::Match => {
                                GoproState::Listing
                            }
                            TaskKind::Download => GoproState::Downloading,
                            TaskKind::Delete => job.state,
                        };
                    }
                    if job.state == GoproState::Downloading {
                        job.text = self.gopro_downloading_text(job, &shared);
                    }
                    if job.user_paused {
                        job.text = "pausing".into();
                    }
                    return Ok(());
                }
                Poll::Ended(shared, result) => {
                    self.gopro_merge_progress(job, &shared);
                    job.running = None;
                    self.gopro_finish_task(job, result, now)?;
                    save_job(&self.home, job, now)?;
                    env.checkpoint("finished")?;
                }
                // The process restarted: the part files are where they were.
                Poll::None => job.running = None,
            }
        }
        let rec = match self
            .keyring
            .folders
            .values()
            .find(|r| !r.is_removed() && r.name.to_lowercase() == job.folder.to_lowercase())
            .cloned()
        {
            Some(r) => r,
            None => {
                job.state = GoproState::Failed;
                job.text = format!(
                    "the vault has no folder {} any more; remove the job",
                    job.folder
                );
                bail!("{}", job.text);
            }
        };
        // 2. Files in the spool: imported, and removed once safe.
        let wait_for = self.gopro_import_ready(job, &rec, env, now)?;
        if job.user_paused {
            job.state = GoproState::Paused;
            job.text = "paused".into();
            return Ok(());
        }
        // 3. The camera: a listing, the next files, a check.
        let camera_wait = job.next_try_utc > now;
        let space = |this: &Self, job: &mut GoproJob, env: &mut dyn GoproEnv| {
            let s = env.space(&job.spool_dir)?;
            job.reserve_bytes = this.spool_reserve(&job.spool_dir, &job.free_min, s.total);
            job.free_bytes = Some(s.free);
            Some(s)
        };
        if job.listed_utc.is_none() || job.relist {
            if camera_wait {
                self.gopro_settle(job, &wait_for, now);
                return Ok(());
            }
            job.state = GoproState::Listing;
            job.text = format!("listing the camera on {}", job.ssid);
            self.gopro_start_list(job, env, now)?;
            return Ok(());
        }
        let pending: Vec<usize> = job
            .files
            .iter()
            .enumerate()
            .filter(|(_, f)| f.status == FileStatus::Pending)
            .map(|(i, _)| i)
            .collect();
        if !pending.is_empty() {
            // Earlier copies of these files are looked for first.
            if self.gopro_reuse_step(job, env, now, camera_wait, &wait_for)? {
                return Ok(());
            }
            if camera_wait {
                self.gopro_settle(job, &wait_for, now);
                return Ok(());
            }
            let s = space(self, job, env).ok_or_else(|| {
                anyhow!(
                    "the free space of {} cannot be read",
                    job.spool_dir.display()
                )
            })?;
            let room = s.free.saturating_sub(job.reserve_bytes);
            let mut items = Vec::new();
            let mut batch = 0u64;
            for i in pending {
                let f = &job.files[i];
                let need = f.size.saturating_sub(self.gopro_partial(job, f));
                if need > room.saturating_sub(batch) {
                    if items.is_empty() {
                        job.need_bytes = need - room.saturating_sub(batch).min(need);
                        job.state = GoproState::WaitingSpace;
                        job.text = format!(
                            "Waiting for room: {}",
                            short_text(s.free, job.reserve_bytes, job.need_bytes)
                        );
                        return Ok(());
                    }
                    break;
                }
                batch += need;
                items.push(Item {
                    index: i,
                    file: f.camera(),
                    path: f.path.clone(),
                    local: f.reuse.clone().filter(|r| r.kind == ReuseKind::Local),
                });
                if batch >= BATCH_BYTES {
                    break;
                }
            }
            job.need_bytes = 0;
            job.state = GoproState::Downloading;
            let plan = DownloadPlan {
                base_url: self.gopro_base(job),
                spool: job.spool_dir.clone(),
                items,
                room,
                reserve: job.reserve_bytes,
            };
            self.gopro_start(job, TaskKind::Download, now, move |sh| {
                download_task(plan, sh)
            })?;
            let first = job
                .files
                .iter()
                .find(|f| f.status == FileStatus::Pending)
                .map(|f| self.gopro_downloading_line(job, f));
            job.text = first.unwrap_or_default();
            return self.gopro_await(job, env, now);
        }
        // Nothing left to copy: the camera is checked once, with the copies at hand.
        if job.checked_utc.is_none() {
            if camera_wait {
                self.gopro_settle(job, &wait_for, now);
                return Ok(());
            }
            job.state = GoproState::Listing;
            job.text = format!("checking the camera on {}", job.ssid);
            let base_url = self.gopro_base(job);
            let connect = self.gopro_connect_cmd(job);
            let files: Vec<Checked> = job
                .files
                .iter()
                .enumerate()
                .filter(|(_, f)| f.status != FileStatus::AlreadyStored)
                .map(|(i, f)| Checked {
                    index: i,
                    file: f.camera(),
                    head: f.head_sha256.clone(),
                    tail: f.tail_sha256.clone(),
                })
                .collect();
            self.gopro_start(job, TaskKind::Check, now, move |sh| {
                check_task(base_url, files, connect, sh)
            })?;
            return self.gopro_await(job, env, now);
        }
        // 4. Confirmed when everything holds.
        self.gopro_confirm(job, &wait_for, now)
    }

    /// Earlier copies of the files about to be fetched: found, read, and
    /// compared with the camera by a task. Returns true when a task was
    /// started (or the job waits for the camera to compare); the step then
    /// ends.
    fn gopro_reuse_step(
        &mut self,
        job: &mut GoproJob,
        env: &mut dyn GoproEnv,
        now: i64,
        camera_wait: bool,
        wait_for: &ImportWait,
    ) -> Result<bool> {
        let todo: Vec<usize> = job
            .files
            .iter()
            .enumerate()
            .filter(|(_, f)| {
                f.status == FileStatus::Pending
                    && !f.reuse_checked
                    && f.got_bytes == 0
                    && self.gopro_partial(job, f) == 0
            })
            .map(|(i, _)| i)
            .collect();
        if todo.is_empty() {
            return Ok(false);
        }
        let found = self.gopro_find_candidates(job, &todo);
        for &i in &todo {
            if !found.iter().any(|(j, _)| *j == i) {
                job.files[i].reuse_checked = true;
            }
        }
        if found.is_empty() {
            return Ok(false);
        }
        if camera_wait {
            self.gopro_settle(job, wait_for, now);
            return Ok(true);
        }
        // Read the candidates' first and last MiB (in the vault or on disk).
        let mut reqs = Vec::new();
        for (i, cands) in found {
            let f = &job.files[i];
            let mut got = Vec::new();
            for c in cands {
                match self.gopro_read_candidate(&c, f.size) {
                    Ok(r) => got.push(r),
                    Err(e) => push_note(
                        &mut job.reuse_notes,
                        format!(
                            "{}: the earlier copy {} could not be read ({e:#}); it is not used",
                            f.camera().key(),
                            c.path
                        ),
                    ),
                }
            }
            if got.is_empty() {
                job.files[i].reuse_checked = true;
            } else {
                reqs.push(MatchReq {
                    index: i,
                    file: f.camera(),
                    cands: got,
                });
            }
        }
        if reqs.is_empty() {
            return Ok(false);
        }
        job.state = GoproState::Listing;
        job.text = format!(
            "comparing {} earlier copies with the camera on {}",
            reqs.len(),
            job.ssid
        );
        let base_url = self.gopro_base(job);
        self.gopro_start(job, TaskKind::Match, now, move |sh| {
            match_task(base_url, reqs, sh)
        })?;
        self.gopro_await(job, env, now)?;
        Ok(true)
    }

    /// Where a file the camera has may be already: the destination folder at
    /// its path or under any path with the file's name, then any other
    /// folder of the vault, then the directory of earlier downloads; always
    /// the same name and the same size.
    fn gopro_find_candidates(
        &mut self,
        job: &GoproJob,
        todo: &[usize],
    ) -> Vec<(usize, Vec<Reuse>)> {
        use std::collections::BTreeSet;
        let want: BTreeSet<String> = todo
            .iter()
            .map(|&i| job.files[i].name.to_lowercase())
            .collect();
        let base = |p: &str| p.rsplit('/').next().unwrap_or(p).to_lowercase();
        // name -> (folder, path, size), destination folder first.
        let mut vault: BTreeMap<String, Vec<(String, String, u64)>> = BTreeMap::new();
        let mut folders: Vec<FolderRecord> = self
            .keyring
            .folders
            .values()
            .filter(|r| !r.is_removed())
            .cloned()
            .collect();
        folders.sort_by_key(|r| r.name.to_lowercase() != job.folder.to_lowercase());
        for rec in folders {
            let Ok(state) = self.load_state(&rec.folder_id) else {
                continue;
            };
            for (path, f) in &state.files {
                if f.deleted {
                    continue;
                }
                let n = base(path);
                if want.contains(&n) {
                    vault
                        .entry(n)
                        .or_default()
                        .push((rec.name.clone(), path.clone(), f.size));
                }
            }
        }
        let local = job
            .already_in
            .as_deref()
            .map(|d| local_files(d, &job.spool_dir, &want));
        let mut out = Vec::new();
        for &i in todo {
            let f = &job.files[i];
            let name = f.name.to_lowercase();
            let mut cands: Vec<Reuse> = Vec::new();
            let mut v: Vec<&(String, String, u64)> = vault
                .get(&name)
                .into_iter()
                .flatten()
                .filter(|(_, _, size)| *size == f.size)
                .collect();
            // The job's own path in the destination folder first, then the
            // destination folder, then the rest.
            v.sort_by_key(|(folder, path, _)| {
                (
                    folder.to_lowercase() != job.folder.to_lowercase(),
                    *path != f.path,
                )
            });
            for (folder, path, _) in v.into_iter().take(6) {
                cands.push(Reuse {
                    kind: ReuseKind::Vault,
                    folder: folder.clone(),
                    path: path.clone(),
                    head_sha256: String::new(),
                    tail_sha256: String::new(),
                });
            }
            if let Some(l) = &local {
                let mut v: Vec<&(PathBuf, u64, i64)> = l
                    .get(&name)
                    .into_iter()
                    .flatten()
                    .filter(|(_, size, _)| *size == f.size)
                    .collect();
                // The closest time first (an exact time is not required).
                v.sort_by_key(|(_, _, t)| (*t - f.mtime).abs());
                for (path, _, _) in v.into_iter().take(4) {
                    cands.push(Reuse {
                        kind: ReuseKind::Local,
                        folder: String::new(),
                        path: path.display().to_string(),
                        head_sha256: String::new(),
                        tail_sha256: String::new(),
                    });
                }
            }
            if !cands.is_empty() {
                out.push((i, cands));
            }
        }
        out
    }

    /// The candidate with the hashes of its first and last MiB.
    fn gopro_read_candidate(&self, c: &Reuse, size: u64) -> Result<Reuse> {
        let (head, tail) = match c.kind {
            ReuseKind::Local => {
                let md = fs::metadata(&c.path)?;
                if !md.is_file() || md.len() != size {
                    bail!("it is not a file of {size} bytes");
                }
                head_tail(Path::new(&c.path), size)?
            }
            ReuseKind::Vault => {
                let n = size.min(gp::CHECK_BYTES);
                let head = self.view_range(&c.folder, &c.path, 0, n)?;
                let tail = self.view_range(&c.folder, &c.path, size - n, size)?;
                if head.len() as u64 != n || tail.len() as u64 != n {
                    bail!("it is shorter than {size} bytes");
                }
                (sha_hex(&head), sha_hex(&tail))
            }
        };
        Ok(Reuse {
            head_sha256: head,
            tail_sha256: tail,
            ..c.clone()
        })
    }

    fn gopro_partial(&self, job: &GoproJob, f: &GoproFile) -> u64 {
        let Ok(p) = util::safe_join(&job.spool_dir, &f.path) else {
            return 0;
        };
        let mut part = p.into_os_string();
        part.push(".part");
        fs::metadata(PathBuf::from(part))
            .map(|m| m.len().min(f.size))
            .unwrap_or(0)
    }

    fn gopro_downloading_line(&self, job: &GoproJob, f: &GoproFile) -> String {
        let n = job.files.len();
        let at = job
            .files
            .iter()
            .position(|x| x.path == f.path)
            .map_or(1, |i| i + 1);
        format!("Downloading {at} of {n} \u{b7} {}", f.name)
    }

    fn gopro_downloading_text(&self, job: &GoproJob, shared: &TaskShared) -> String {
        let i = shared.current.load(Ordering::SeqCst);
        match job.files.get(i) {
            Some(f) => self.gopro_downloading_line(job, f),
            None => "downloading".into(),
        }
    }

    /// Progress of the task in flight and the files it completed, into the job.
    fn gopro_merge_progress(&self, job: &mut GoproJob, shared: &TaskShared) {
        let done: Vec<Completed> =
            std::mem::take(&mut *shared.completed.lock().unwrap_or_else(|e| e.into_inner()));
        for c in done {
            if let Some(f) = job.files.get_mut(c.index) {
                if let Some(why) = c.reuse_failed {
                    f.reuse = None;
                    push_note(&mut job.reuse_notes, why);
                }
                f.status = FileStatus::Downloaded;
                f.got_bytes = f.size;
                f.sha256 = Some(c.sha256);
                f.head_sha256 = Some(c.head);
                f.tail_sha256 = Some(c.tail);
            }
        }
        if matches!(
            job.running.as_ref().map(|r| r.kind),
            Some(TaskKind::Download)
        ) {
            let i = shared.current.load(Ordering::SeqCst);
            if let Some(f) = job.files.get_mut(i) {
                if f.status == FileStatus::Pending {
                    f.got_bytes = shared.got.load(Ordering::SeqCst).min(f.size);
                }
            }
        }
    }

    fn gopro_start(
        &self,
        job: &mut GoproJob,
        kind: TaskKind,
        now: i64,
        work: impl FnOnce(&TaskShared) -> TaskResult + Send + 'static,
    ) -> Result<()> {
        spawn_task(&job.id, work)?;
        job.running = Some(Running {
            kind,
            started_utc: now,
        });
        save_job(&self.home, job, now)
    }

    /// The command line waits for the task it started and takes it in.
    fn gopro_await(&mut self, job: &mut GoproJob, env: &mut dyn GoproEnv, now: i64) -> Result<()> {
        if !env.blocking() {
            return Ok(());
        }
        if let Poll::Ended(shared, result) = poll_task(&job.id, true) {
            self.gopro_merge_progress(job, &shared);
            job.running = None;
            self.gopro_finish_task(job, result, now)?;
            save_job(&self.home, job, now)?;
            env.checkpoint("task ended")?;
        }
        Ok(())
    }

    fn gopro_start_list(
        &mut self,
        job: &mut GoproJob,
        env: &mut dyn GoproEnv,
        now: i64,
    ) -> Result<()> {
        let base_url = self.gopro_base(job);
        let connect = self.gopro_connect_cmd(job);
        self.gopro_start(job, TaskKind::List, now, move |_| {
            let cam = Camera::new(&base_url);
            TaskResult::List(
                list_with_connect(&cam, connect.as_ref()).map_err(|e| format!("{e:#}")),
            )
        })?;
        self.gopro_await(job, env, now)
    }

    /// Take in a camera task that ended.
    fn gopro_finish_task(
        &mut self,
        job: &mut GoproJob,
        result: TaskResult,
        now: i64,
    ) -> Result<()> {
        match result {
            TaskResult::List(Ok(l)) => {
                self.gopro_camera_ok(job);
                job.relist = false;
                job.listed_utc = Some(now);
                job.via = Some(l.via.to_string());
                self.gopro_merge_listing(job, l.files)?;
            }
            TaskResult::List(Err(e)) => self.gopro_camera_failed(job, e, now),
            TaskResult::Download { error, no_room } => {
                if let Some(need) = no_room {
                    job.need_bytes = need;
                }
                if let Some(e) = error {
                    // Part files stay; the next step carries on from them.
                    self.gopro_camera_failed(job, e, now);
                } else {
                    self.gopro_camera_ok(job);
                }
            }
            TaskResult::Check {
                listing,
                mismatched,
                error,
            } => match (listing, error) {
                (Err(e), _) => self.gopro_camera_failed(job, e, now),
                (Ok(_), Some(e)) => self.gopro_camera_failed(job, e, now),
                (Ok(l), None) => {
                    self.gopro_camera_ok(job);
                    job.via = Some(l.via.to_string());
                    job.check_problems.clear();
                    let changed = self.gopro_reset_files(job, &mismatched)?;
                    let added = self.gopro_merge_listing(job, l.files)?;
                    if changed + added == 0 && job.check_problems.is_empty() {
                        job.checked_utc = Some(now);
                    } else if changed + added == 0 {
                        // A stored file differs on the camera: look again in an hour.
                        job.next_try_utc = now + 3600;
                    } else {
                        job.push_error(
                            now,
                            format!(
                                "the camera changed while copying ({} new or changed files); they are copied too",
                                changed + added
                            ),
                        );
                    }
                }
            },
            TaskResult::Match {
                matched,
                rejected,
                checked,
                error,
            } => {
                for i in checked {
                    if let Some(f) = job.files.get_mut(i) {
                        f.reuse_checked = true;
                    }
                }
                for (i, r) in matched {
                    let Some(f) = job.files.get_mut(i) else {
                        continue;
                    };
                    let note = match r.kind {
                        ReuseKind::Vault => {
                            f.status = FileStatus::AlreadyStored;
                            format!(
                                "{} is in Varsto already ({}/{}); it is not downloaded",
                                f.camera().key(),
                                r.folder,
                                r.path
                            )
                        }
                        ReuseKind::Local => format!(
                            "{} is taken from the earlier download {}",
                            f.camera().key(),
                            r.path
                        ),
                    };
                    f.reuse = Some(r);
                    log::info!("gopro {}: {note}", job.short());
                }
                for (_, why) in rejected {
                    log::info!("gopro {}: {why}", job.short());
                    push_note(&mut job.reuse_notes, why);
                }
                match error {
                    Some(e) => self.gopro_camera_failed(job, e, now),
                    None => self.gopro_camera_ok(job),
                }
            }
            TaskResult::Delete {
                deleted,
                skipped,
                error,
            } => {
                let deleted_none = deleted.is_empty();
                for (i, t) in deleted {
                    if let Some(f) = job.files.get_mut(i) {
                        f.deleted_utc = Some(t);
                    }
                }
                job.delete_requested = false;
                if let Some(e) = error {
                    // Nothing could be done (the camera is away): asked for
                    // again at the next try, so that a deletion the owner
                    // wanted is not dropped.
                    if deleted_none && job.delete_after {
                        job.delete_requested = true;
                        job.camera_failures += 1;
                        job.next_try_utc = now + camera_backoff(job.camera_failures);
                    }
                    job.push_error(now, format!("deleting from the camera: {e}"));
                }
                for s in skipped {
                    job.push_error(now, s);
                }
                let n = job.files.iter().filter(|f| f.deleted_utc.is_some()).count();
                job.text = format!("{n} files deleted from the camera");
            }
        }
        Ok(())
    }

    fn gopro_camera_ok(&self, job: &mut GoproJob) {
        job.camera_failures = 0;
        job.next_try_utc = 0;
    }

    fn gopro_camera_failed(&self, job: &mut GoproJob, why: String, now: i64) {
        job.camera_failures += 1;
        job.next_try_utc = now + camera_backoff(job.camera_failures);
        job.state = GoproState::Connecting;
        job.text = format!("Waiting for the camera: {why}");
        job.push_error(now, why);
    }

    /// Put a listing into the job: new files are added; a file whose size
    /// or time changed is another file. Returns how many files were added
    /// or replaced.
    fn gopro_merge_listing(&mut self, job: &mut GoproJob, files: Vec<CameraFile>) -> Result<u64> {
        let mut changed = 0u64;
        for f in files {
            if !gp::wanted(&f.name, job.include_lrv) {
                continue;
            }
            if job.files.iter().any(|x| x.same_as(&f)) {
                continue;
            }
            changed += 1;
            // The same name with other content: a copy not stored yet is
            // replaced; a stored one stays, and the new file gets a path of
            // its own (a camera reuses names after a format).
            let same_name = job
                .files
                .iter()
                .position(|x| x.dir == f.dir && x.name == f.name);
            let mut path = f.key();
            if let Some(i) = same_name {
                let old = &job.files[i];
                if matches!(old.status, FileStatus::Pending | FileStatus::Downloaded) {
                    self.gopro_forget_local(job, i);
                    job.files.remove(i);
                } else {
                    let (stem, ext) = match f.name.rsplit_once('.') {
                        Some((s, e)) => (s.to_string(), format!(".{e}")),
                        None => (f.name.clone(), String::new()),
                    };
                    path = format!("{}/{stem} ({}-{}){ext}", f.dir, f.size, f.mtime);
                }
            }
            if job.path_taken(&path, None) {
                path = format!("{}/{} ({}-{})", f.dir, f.name, f.size, f.mtime);
            }
            util::check_rel_path(&path)?;
            job.files.push(GoproFile {
                dir: f.dir,
                name: f.name,
                size: f.size,
                mtime: f.mtime,
                path,
                status: FileStatus::Pending,
                got_bytes: 0,
                sha256: None,
                head_sha256: None,
                tail_sha256: None,
                deleted_utc: None,
                reuse: None,
                reuse_checked: false,
            });
        }
        job.files
            .sort_by(|a, b| (&a.dir, &a.name, a.mtime).cmp(&(&b.dir, &b.name, b.mtime)));
        self.gopro_mark_known(job)?;
        Ok(changed)
    }

    fn gopro_forget_local(&self, job: &GoproJob, i: usize) {
        if let Ok(p) = util::safe_join(&job.spool_dir, &job.files[i].path) {
            let mut part = p.clone().into_os_string();
            part.push(".part");
            let _ = fs::remove_file(PathBuf::from(part));
            let _ = fs::remove_file(p);
        }
    }

    /// Files the camera still has but whose first or last MiB differ from
    /// the copy go back to the start; returns how many.
    fn gopro_reset_files(&mut self, job: &mut GoproJob, mismatched: &[usize]) -> Result<u64> {
        let mut n = 0;
        for &i in mismatched {
            let Some(f) = job.files.get(i).cloned() else {
                continue;
            };
            n += 1;
            if matches!(f.status, FileStatus::Downloaded) {
                self.gopro_forget_local(job, i);
            }
            let g = &mut job.files[i];
            if matches!(g.status, FileStatus::Downloaded | FileStatus::Pending) {
                g.status = FileStatus::Pending;
                // Not from an earlier copy again: the camera has the say.
                g.reuse = None;
                g.reuse_checked = true;
                g.got_bytes = 0;
                g.sha256 = None;
                g.head_sha256 = None;
                g.tail_sha256 = None;
            } else {
                // Stored: the copy in the folder stays; the camera's file is
                // another file now (its time moves it to a path of its own).
                n -= 1;
                job.check_problems.push(format!(
                    "{} on the camera differs from the stored copy",
                    f.path
                ));
            }
        }
        Ok(n)
    }

    /// Files the folder has already are not copied again.
    fn gopro_mark_known(&mut self, job: &mut GoproJob) -> Result<()> {
        let rec = self
            .keyring
            .folders
            .values()
            .find(|r| !r.is_removed() && r.name.to_lowercase() == job.folder.to_lowercase())
            .cloned();
        let Some(rec) = rec else {
            return Ok(());
        };
        let _ = self.refresh_books();
        let Some(book) = self.load_book(&rec.folder_id) else {
            return Ok(());
        };
        let state = self.load_state(&rec.folder_id)?;
        for f in job
            .files
            .iter_mut()
            .filter(|f| f.status == FileStatus::Pending && f.got_bytes == 0)
        {
            let in_folder = state.files.get(&f.path).is_some_and(|s| !s.deleted);
            if in_folder && book.imported.contains_key(&f.camera().content_id()) {
                f.status = FileStatus::AlreadyStored;
            }
        }
        Ok(())
    }

    /// Import the files in the spool and remove what is safe.
    fn gopro_import_ready(
        &mut self,
        job: &mut GoproJob,
        rec: &FolderRecord,
        env: &mut dyn GoproEnv,
        now: i64,
    ) -> Result<ImportWait> {
        let mut ids: BTreeMap<String, String> = BTreeMap::new();
        for f in job.files.iter().filter(|f| f.here()) {
            let on_disk = util::safe_join(&job.spool_dir, &f.path)
                .ok()
                .and_then(|x| fs::symlink_metadata(x).ok())
                .is_some_and(|m| m.file_type().is_file());
            if on_disk {
                ids.insert(f.path.clone(), f.id());
            }
        }
        let mut wait = ImportWait::Nothing;
        // The device's conditions (`conditions`): on mobile data a Wi-Fi-only
        // folder takes nothing in; the files stay in the spool and the job
        // waits for the network, unless this import may use mobile data. A
        // phone joined to the camera usually has mobile data as its network.
        let rule = if job.mobile_data {
            crate::conditions::FolderNetwork::Any
        } else {
            self.folder_network(&rec.folder_id)
        };
        if !ids.is_empty()
            && !self
                .conditions()
                .decide(
                    crate::conditions::WorkClass::Upload,
                    &rule,
                    Some(rec.folder_id.as_str()),
                )
                .is_go()
        {
            wait = ImportWait::Network;
            ids.clear();
        }
        if !ids.is_empty() {
            let before = job.state;
            job.state = GoproState::Importing;
            job.text = format!("importing {} file(s)", ids.len());
            save_job(&self.home, job, now)?;
            let hold = env.before_import();
            let mut src = SpoolSource::open_gopro(&job.spool_dir, &job.ssid, "GoPro", ids.clone())?;
            let run = self.import_run(
                &mut src,
                &ImportOptions {
                    folder: Some(job.folder.clone()),
                    selective: true,
                    remove_source: true,
                    default_parent: Some(job.folder_parent.clone()),
                    ..Default::default()
                },
            );
            match run {
                Ok(report) => {
                    for n in &report.failed {
                        job.push_error(now, format!("{}: {}", n.path, n.reason));
                    }
                    env.checkpoint("imported")?;
                    let entries: Vec<(String, TreeEntry)> = ids
                        .iter()
                        .filter_map(|(p, id)| {
                            let md = fs::metadata(util::safe_join(&job.spool_dir, p).ok()?).ok()?;
                            Some((
                                p.clone(),
                                TreeEntry {
                                    id: id.clone(),
                                    size: md.len(),
                                    mtime_ns: crate::import::dir::mtime_ns(&md),
                                },
                            ))
                        })
                        .collect();
                    let cleanup =
                        self.import_cleanup_at(&job.folder, Some((&job.spool_dir, entries)), true)?;
                    if let Some(w) = cleanup.waiting.first() {
                        wait = ImportWait::Policy(format!("{}: {}", w.path, w.reason));
                    }
                    drop(hold);
                    env.checkpoint("removed")?;
                }
                Err(e) => {
                    drop(hold);
                    let text = format!("{e:#}");
                    // A storage that cannot be reached is not a failure: the
                    // files stay and the job waits for the network.
                    if text.contains("no storage took the blocks")
                        || text.contains("storage")
                        || text.contains("reach")
                    {
                        wait = ImportWait::Network;
                        job.push_error(now, text);
                    } else {
                        job.state = before;
                        return Err(e);
                    }
                }
            }
        }
        // Files that left the spool and are in the folder.
        let state = self.load_state(&rec.folder_id)?;
        for f in job.files.iter_mut().filter(|f| f.here()) {
            let gone = util::safe_join(&job.spool_dir, &f.path)
                .ok()
                .is_some_and(|x| fs::symlink_metadata(x).is_err());
            let in_folder = state.files.get(&f.path).is_some_and(|s| !s.deleted);
            if gone && in_folder {
                f.status = FileStatus::Stored;
            } else if gone {
                // Removed from the spool by hand before it was stored.
                f.status = FileStatus::Pending;
                f.got_bytes = 0;
                f.sha256 = None;
                f.head_sha256 = None;
                f.tail_sha256 = None;
            }
        }
        Ok(wait)
    }

    /// Why a copy found in the vault is not safe yet: it is gone or changed,
    /// has a block on no storage, or its folder's policy is not met.
    fn gopro_vault_problem(
        &mut self,
        r: &Reuse,
        size: u64,
        policy: &mut BTreeMap<String, Option<String>>,
    ) -> Result<Option<String>> {
        let Some(rec) = self
            .keyring
            .folders
            .values()
            .find(|x| !x.is_removed() && x.name.to_lowercase() == r.folder.to_lowercase())
            .cloned()
        else {
            return Ok(Some(format!("folder {} is gone", r.folder)));
        };
        let state = self.load_state(&rec.folder_id)?;
        let Some(file) = state
            .files
            .get(&r.path)
            .filter(|f| !f.deleted && f.size == size)
        else {
            return Ok(Some(format!(
                "{} in folder {} is gone or changed",
                r.path, r.folder
            )));
        };
        let view = self.view3()?;
        let table = self.folder_table(&rec)?;
        let carriers: BTreeSet<String> = self
            .config
            .storages
            .iter()
            .filter(|s| s.is_carrier())
            .map(|s| s.name().to_string())
            .collect();
        let missing = file
            .chunks
            .iter()
            .filter(|c| {
                let (Some(t), Ok(o)) = (&table, crate::storages3::object_bin(&c.object)) else {
                    return true;
                };
                let t = t.read().unwrap_or_else(|e| e.into_inner());
                crate::storages3::safe_block_copies(&view, &*t, &o)
                    .into_iter()
                    .all(|n| carriers.contains(&n))
            })
            .count();
        if missing > 0 {
            return Ok(Some(format!(
                "{} in folder {} has {missing} block(s) on no storage yet (run a sync)",
                r.path, r.folder
            )));
        }
        if !policy.contains_key(&rec.name) {
            let why = self
                .policy_check()?
                .into_iter()
                .find(|p| p.folder == rec.name)
                .filter(|p| !p.fully_met())
                .map(|p| {
                    format!(
                        "the durability policy of folder {} is not met yet ({}): {}",
                        rec.name,
                        p.policy.describe(),
                        p.why_not_met()
                    )
                });
            policy.insert(rec.name.clone(), why);
        }
        Ok(policy.get(&rec.name).cloned().flatten())
    }

    /// The state when there is nothing to start: what the job waits for.
    fn gopro_settle(&self, job: &mut GoproJob, wait: &ImportWait, now: i64) {
        let kept = job.counts().kept_bytes;
        if let Some(p) = job.check_problems.first() {
            job.state = GoproState::WaitingPolicy;
            job.text = format!("Not safe to erase yet: {p}");
            return;
        }
        match wait {
            ImportWait::Network => {
                job.state = GoproState::WaitingNetwork;
                job.text = format!(
                    "Waiting for Wi-Fi to upload \u{b7} {} kept on this device",
                    util::human_bytes(kept)
                );
                return;
            }
            ImportWait::Policy(why) => {
                job.state = GoproState::WaitingPolicy;
                job.text = format!("Not safe to erase yet: {why}");
                return;
            }
            ImportWait::Nothing => {}
        }
        if job.files.iter().any(|f| f.here()) {
            job.state = GoproState::WaitingPolicy;
            job.text = "Not safe to erase yet: copied files wait until they can leave the download directory".into();
            return;
        }
        if job.next_try_utc > now {
            job.state = GoproState::Connecting;
            if !job.text.starts_with("Waiting for the camera") {
                job.text = "Waiting for the camera".into();
            }
        }
    }

    /// The last step: is it safe to erase the camera?
    fn gopro_confirm(&mut self, job: &mut GoproJob, wait: &ImportWait, now: i64) -> Result<()> {
        let mut blockers: Vec<String> = Vec::new();
        match wait {
            ImportWait::Network => blockers.push(
                "the files wait in the download directory for a storage to be reachable".into(),
            ),
            ImportWait::Policy(w) => blockers.push(w.clone()),
            ImportWait::Nothing => {}
        }
        for f in &job.files {
            match f.status {
                FileStatus::Pending => blockers.push(format!("{} is not copied yet", f.name)),
                FileStatus::Downloaded => blockers.push(format!("{} is not stored yet", f.name)),
                _ => {}
            }
        }
        // A copy the vault had already counts only when it is itself stored
        // and its folder's policy holds.
        let mut policy: BTreeMap<String, Option<String>> = BTreeMap::new();
        let vault: Vec<(String, Reuse, u64)> = job
            .files
            .iter()
            .filter(|f| f.status == FileStatus::AlreadyStored)
            .filter_map(|f| {
                let r = f.reuse.clone().filter(|r| r.kind == ReuseKind::Vault)?;
                Some((f.name.clone(), r, f.size))
            })
            .collect();
        for (name, r, size) in vault {
            if let Some(why) = self.gopro_vault_problem(&r, size, &mut policy)? {
                let text = format!("{name}: {why}");
                if !blockers.contains(&text) {
                    blockers.push(text);
                }
            }
        }
        blockers.extend(job.check_problems.iter().cloned());
        if job.checked_utc.is_none() {
            blockers.push("the camera was not checked after the copy".into());
        }
        if blockers.is_empty() {
            match self.import_verify(&job.folder) {
                Ok(v) if v.complete => {}
                Ok(v) => blockers.extend(v.reasons),
                Err(e) => blockers.push(format!("{e:#}")),
            }
        }
        if blockers.is_empty() {
            job.blockers.clear();
            job.state = GoproState::Confirmed;
            job.confirmed_utc = Some(now);
            job.text = "Every file is stored and checked. It is safe to erase the camera.".into();
            if job.delete_after {
                job.delete_requested = true;
            }
            return Ok(());
        }
        job.blockers = blockers;
        let first = job.blockers.first().cloned().unwrap_or_default();
        job.state = match wait {
            ImportWait::Network => GoproState::WaitingNetwork,
            _ if job.next_try_utc > now => GoproState::Connecting,
            _ => GoproState::WaitingPolicy,
        };
        job.text = match wait {
            ImportWait::Network => format!(
                "Waiting for Wi-Fi to upload \u{b7} {} kept on this device",
                util::human_bytes(job.counts().kept_bytes)
            ),
            _ => format!("Not safe to erase yet: {first}"),
        };
        Ok(())
    }

    /// Delete the copied files from the camera: only after the confirmation,
    /// only files whose name, size and time are what was copied.
    fn gopro_delete_step(
        &mut self,
        job: &mut GoproJob,
        env: &mut dyn GoproEnv,
        now: i64,
    ) -> Result<()> {
        if job.running.is_some() {
            match poll_task(&job.id, env.blocking()) {
                Poll::Running(_) => return Ok(()),
                Poll::Ended(_, result) => {
                    job.running = None;
                    self.gopro_finish_task(job, result, now)?;
                    return Ok(());
                }
                Poll::None => job.running = None,
            }
        }
        if job.next_try_utc > now {
            return Ok(());
        }
        let base_url = self.gopro_base(job);
        let connect = self.gopro_connect_cmd(job);
        let todo: Vec<(usize, CameraFile)> = job
            .files
            .iter()
            .enumerate()
            .filter(|(_, f)| {
                matches!(f.status, FileStatus::Stored | FileStatus::AlreadyStored)
                    && f.deleted_utc.is_none()
            })
            .map(|(i, f)| (i, f.camera()))
            .collect();
        self.gopro_start(job, TaskKind::Delete, now, move |sh| {
            let cam = Camera::new(&base_url);
            let listing = match list_with_connect(&cam, connect.as_ref()) {
                Ok(l) => l,
                Err(e) => {
                    return TaskResult::Delete {
                        deleted: Vec::new(),
                        skipped: Vec::new(),
                        error: Some(format!("{e:#}")),
                    }
                }
            };
            let mut deleted = Vec::new();
            let mut skipped = Vec::new();
            let mut error = None;
            for (i, f) in todo {
                if sh.cancel.load(Ordering::SeqCst) {
                    break;
                }
                // Only the file that was copied: same name, size and time.
                if !listing.files.contains(&f) {
                    if listing
                        .files
                        .iter()
                        .any(|x| x.dir == f.dir && x.name == f.name)
                    {
                        skipped.push(format!(
                            "{} changed on the camera since it was copied; it was not deleted",
                            f.key()
                        ));
                    }
                    continue;
                }
                match cam.delete(&f) {
                    Ok(()) => deleted.push((i, util::now_utc())),
                    Err(e) => {
                        error = Some(format!("{e:#}"));
                        break;
                    }
                }
            }
            TaskResult::Delete {
                deleted,
                skipped,
                error,
            }
        })?;
        job.text = "deleting the copied files from the camera".into();
        self.gopro_await(job, env, now)
    }

    /// Ask for the copied files to be deleted from the camera (only a
    /// confirmed job may; the step does it when the camera is reachable).
    pub fn gopro_request_delete(&mut self, key: &str) -> Result<GoproJob> {
        let job = find_gopro_job(&self.home, key)?;
        let _lock = lock_job(&self.home, &job.id, true)?;
        let mut job: GoproJob = util::read_json(&job_path(&self.home, &job.id))?;
        if job.state != GoproState::Confirmed {
            bail!(
                "not safe to erase the camera yet: {}",
                job.blockers
                    .first()
                    .cloned()
                    .unwrap_or_else(|| job.text.clone())
            );
        }
        job.delete_requested = true;
        job.next_try_utc = 0;
        save_job(&self.home, &mut job, util::now_utc())?;
        Ok(job)
    }

    /// Mark the confirmation as announced (a notification was sent).
    pub fn gopro_mark_announced(&mut self, key: &str) -> Result<()> {
        let job = find_gopro_job(&self.home, key)?;
        let _lock = lock_job(&self.home, &job.id, true)?;
        let mut job: GoproJob = util::read_json(&job_path(&self.home, &job.id))?;
        job.announced = true;
        save_job(&self.home, &mut job, util::now_utc())
    }

    /// Pause or resume a job.
    pub fn gopro_set_paused(&mut self, key: &str, paused: bool) -> Result<GoproJob> {
        let job = find_gopro_job(&self.home, key)?;
        let _lock = lock_job(&self.home, &job.id, true)?;
        let mut job: GoproJob = util::read_json(&job_path(&self.home, &job.id))?;
        job.user_paused = paused;
        if paused {
            cancel_task(&job.id);
            job.state = GoproState::Paused;
            job.text = "paused".into();
        } else if job.state == GoproState::Paused {
            job.state = GoproState::Connecting;
            job.text = String::new();
            job.next_try_utc = 0;
        }
        save_job(&self.home, &mut job, util::now_utc())?;
        Ok(job)
    }

    /// Try the camera again now (and list it again).
    pub fn gopro_retry(&mut self, key: &str) -> Result<GoproJob> {
        let job = find_gopro_job(&self.home, key)?;
        let _lock = lock_job(&self.home, &job.id, true)?;
        let mut job: GoproJob = util::read_json(&job_path(&self.home, &job.id))?;
        job.next_try_utc = 0;
        job.camera_failures = 0;
        if job.state != GoproState::Confirmed {
            job.relist = true;
            job.checked_utc = None;
        }
        save_job(&self.home, &mut job, util::now_utc())?;
        Ok(job)
    }

    /// Forget a job. Files in its spool that were not stored yet stay
    /// there; nothing in the folder changes, nothing on the camera.
    pub fn gopro_remove(&mut self, key: &str) -> Result<GoproJob> {
        let job = find_gopro_job(&self.home, key)?;
        let _lock = lock_job(&self.home, &job.id, true)?;
        cancel_task(&job.id);
        for ext in ["json", "lock"] {
            let _ = fs::remove_file(jobs_dir(&self.home).join(format!("{}.{ext}", job.id)));
        }
        let mut dirs: Vec<PathBuf> = walkdir::WalkDir::new(&job.spool_dir)
            .follow_links(false)
            .into_iter()
            .flatten()
            .filter(|e| e.file_type().is_dir())
            .map(|e| e.path().to_path_buf())
            .collect();
        dirs.sort_by_key(|d| std::cmp::Reverse(d.components().count()));
        for d in dirs {
            let _ = fs::remove_dir(&d);
        }
        Ok(job)
    }

    /// The jobs the background service drives: not confirmed, not paused (a
    /// confirmed job that was asked to delete from the camera is driven too).
    pub fn gopro_to_run(&self) -> Vec<GoproJob> {
        gopro_jobs_at(&self.home)
            .into_iter()
            .filter(|j| j.running() || (j.state == GoproState::Confirmed && j.delete_requested))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn camera_retries_back_off_to_five_minutes() {
        assert_eq!(camera_backoff(1), 20);
        assert_eq!(camera_backoff(2), 40);
        assert_eq!(camera_backoff(5), 300);
        assert_eq!(camera_backoff(50), 300);
    }

    #[test]
    fn file_ids_name_the_file_its_size_and_time() {
        let f = GoproFile {
            dir: "100GOPRO".into(),
            name: "GX010001.MP4".into(),
            size: 10,
            mtime: 5,
            path: "100GOPRO/GX010001.MP4".into(),
            status: FileStatus::Pending,
            got_bytes: 0,
            sha256: None,
            head_sha256: None,
            tail_sha256: None,
            deleted_utc: None,
            reuse: None,
            reuse_checked: false,
        };
        assert_eq!(f.id(), "gopro:100GOPRO/GX010001.MP4:10:5");
    }
}
