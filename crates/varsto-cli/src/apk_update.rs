// SPDX-License-Identifier: AGPL-3.0-only
//! Updates of the Android app: the service finds, downloads and verifies a
//! package, the app (`AppUpdater.kt`) installs it.
//!
//! The service never installs anything. It only prepares a file under
//! `exports/updates` in the device directory and says, through
//! `GET /api/update/status`, which build it is and which SHA-256 it was
//! verified to have. Installing is the app's job: it checks the package's
//! signing certificate against the installed app's and the SHA-256 against
//! this report, and hands it to the system's package installer.
//!
//! The user chooses the channel (`update-channel-choice` in the device
//! directory, `POST /api/update/settings {"channel": "release"|"daily"}`):
//!
//! * **release**: the signed manifest and checksum list of the newest release
//!   (release key, GitHub cross-check, as on the desktop), the package
//!   `varsto-<version>-android.apk`.
//! * **daily**: the newest of two lists signed with the daily key, each with
//!   its own freeze state: the daily list (`daily/latest/`, package
//!   `varsto-daily-android-debug.apk`, a name kept from the days of the debug
//!   APK; the bytes are the release build, signed with the release keystore,
//!   so it installs over the app) and the fast list (the rolling pre-release
//!   `fast` on GitHub, `varsto-fast-android-arm64.apk`, arm64 phones only).
//!   The signed trusted comment names the channel (`daily` or `fast`) so one
//!   list is never taken for the other.
//!
//! Never an older build than the installed one (judged by the signed build
//! id) and never a list signed before the last one seen of the same list.
//! The package manager refuses a lower version code on top of that.

use crate::update::{
    build_date, check_with_target, daily_base, daily_key, downloads_base, listed_hash, release_key,
    sha256_file, trusted_field, valid_build_id, verify_release_list, verify_signature, version_key,
    Check, Curl, Fetch, Policy, PublicKey, State, DAILY_FUTURE_SECS, DAILY_MAX_AGE_SECS,
    MIN_ACCEPTED_VERSION,
};
use anyhow::{anyhow, bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Duration;

/// The channel the user chose: `release` or `daily`.
pub const CHOICE_FILE: &str = "update-channel-choice";
/// What was found, what is ready and what is installed (device directory).
pub const STATE_FILE: &str = "update-android.json";
const DAILY_STATE: &str = "update-state-android-daily.json";
const FAST_STATE: &str = "update-state-android-fast.json";
/// Below the device directory: where a verified package waits for the app.
pub const UPDATES_DIR: &str = "exports/updates";
/// The rolling pre-release of the fast Android channel.
pub const FAST_BASE: &str = "https://github.com/janttsu/varsto/releases/download/fast/";
/// The package of the daily list (stable name; the bytes are the release build).
pub const DAILY_APK: &str = "varsto-daily-android-debug.apk";
/// The package of the fast list (arm64 only).
pub const FAST_APK: &str = "varsto-fast-android-arm64.apk";
/// Environment: the path of the installed base APK, set by the app, so that
/// the service knows which build is installed (its SHA-256 is compared with
/// the signed lists).
pub const APK_PATH_ENV: &str = "VARSTO_APK_PATH";
/// Environment: set to 1 to run the updater on a desktop (lab tests).
pub const FORCE_ENV: &str = "VARSTO_ANDROID_UPDATER";

/// How often the service looks: releases every six hours, daily builds every
/// half hour; a failed look is retried after fifteen minutes.
const RELEASE_EVERY_SECS: i64 = 6 * 3600;
const DAILY_EVERY_SECS: i64 = 30 * 60;
const RETRY_SECS: i64 = 15 * 60;
/// The app coming back to the front asks again, but not within five minutes.
const RESUME_GAP_SECS: i64 = 5 * 60;
/// A package is never bigger than this (the universal APK is about 100 MB).
const MAX_APK_BYTES: u64 = 600 << 20;
/// The signed lists are small.
const MAX_LIST_BYTES: u64 = 4 << 20;

/// Whether this process is the Android service (or a lab run that says so).
pub fn enabled() -> bool {
    cfg!(target_os = "android") || std::env::var_os(FORCE_ENV).is_some_and(|v| v == "1")
}

// ----- the in-process client (Android has no curl) -------------------------------

const USER_AGENT: &str = concat!("varsto/", env!("CARGO_PKG_VERSION"));

fn agent(max_secs: u64) -> ureq::Agent {
    ureq::Agent::config_builder()
        .timeout_resolve(Some(Duration::from_secs(5)))
        .timeout_connect(Some(Duration::from_secs(10)))
        .timeout_global(Some(Duration::from_secs(max_secs)))
        .user_agent(USER_AGENT)
        .build()
        .into()
}

/// GET a small file into memory.
pub(crate) fn http_get(url: &str, max_secs: u64) -> Result<Vec<u8>> {
    let mut resp = agent(max_secs)
        .get(url)
        .call()
        .map_err(|e| anyhow!("download failed: {e}"))?;
    resp.body_mut()
        .with_config()
        .limit(MAX_LIST_BYTES)
        .read_to_vec()
        .map_err(|e| anyhow!("download failed: {e}"))
}

/// GET a file to disk (the package), at most [`MAX_APK_BYTES`].
pub(crate) fn http_download(url: &str, dest: &Path, max_secs: u64) -> Result<()> {
    let mut resp = agent(max_secs)
        .get(url)
        .call()
        .map_err(|e| anyhow!("download failed: {e}"))?;
    let mut reader = resp.body_mut().with_config().limit(MAX_APK_BYTES).reader();
    let mut file = fs::File::create(dest).with_context(|| format!("create {}", dest.display()))?;
    std::io::copy(&mut reader, &mut file).map_err(|e| anyhow!("download failed: {e}"))?;
    file.flush()?;
    file.sync_all()?;
    Ok(())
}

// ----- the chosen channel ----------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Channel {
    Release,
    Daily,
}

impl Channel {
    pub fn as_str(self) -> &'static str {
        match self {
            Channel::Release => "release",
            Channel::Daily => "daily",
        }
    }
    pub fn parse(s: &str) -> Option<Channel> {
        match s.trim() {
            "release" => Some(Channel::Release),
            "daily" => Some(Channel::Daily),
            _ => None,
        }
    }
    /// Seconds between two automatic looks.
    pub fn every_secs(self) -> i64 {
        match self {
            Channel::Release => RELEASE_EVERY_SECS,
            Channel::Daily => DAILY_EVERY_SECS,
        }
    }
}

/// The chosen channel (release until the user picks another).
pub fn channel(home: &Path) -> Channel {
    fs::read_to_string(home.join(CHOICE_FILE))
        .ok()
        .and_then(|t| Channel::parse(&t))
        .unwrap_or(Channel::Release)
}

/// Choose the channel. What was found for the other one, and a package that
/// was fetched for it, is dropped; the next look starts afresh.
pub fn set_channel(home: &Path, c: Channel) -> Result<()> {
    if channel(home) == c && home.join(CHOICE_FILE).exists() {
        return Ok(());
    }
    varsto_core::util::private_dir(home)?;
    varsto_core::util::write_atomic(
        &home.join(CHOICE_FILE),
        format!("{}\n", c.as_str()).as_bytes(),
    )?;
    let mut p = Persist::load(home);
    p.offer = None;
    p.ready = None;
    p.checked_utc = 0;
    p.attempt_utc = 0;
    p.error = None;
    p.save(home)?;
    clear_updates_dir(home);
    Ok(())
}

// ----- what is known -----------------------------------------------------------------

/// A build the signed lists offer.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Offer {
    /// `release`, `daily` or `fast`.
    pub source: String,
    /// The release version, or the build id `YYYYMMDD-<commit>`.
    pub build: String,
    /// When the list was signed (seconds).
    pub signed_at: i64,
    /// The package's file name at the source.
    pub file: String,
    /// Its SHA-256 from the signed list.
    pub sha256: String,
    pub url: String,
}

/// A package downloaded and checked against the signed list.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Ready {
    pub offer: Offer,
    pub path: String,
    pub size: u64,
    pub downloaded_utc: i64,
}

/// The build that is installed, when the service can tell which it is: the
/// SHA-256 of the installed APK is the one of a package this service fetched.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct InstalledApk {
    pub source: String,
    pub build: String,
    pub signed_at: i64,
    pub apk_sha256: String,
}

#[derive(Serialize, Deserialize, Default, Clone, Debug, PartialEq)]
pub struct Persist {
    /// A newer build than the installed one, from the last look.
    #[serde(default)]
    pub offer: Option<Offer>,
    #[serde(default)]
    pub ready: Option<Ready>,
    #[serde(default)]
    pub installed: Option<InstalledApk>,
    /// The last look that worked, and the last one at all.
    #[serde(default)]
    pub checked_utc: i64,
    #[serde(default)]
    pub attempt_utc: i64,
    #[serde(default)]
    pub error: Option<String>,
    /// Which channel the last look was for.
    #[serde(default)]
    pub checked_channel: Option<String>,
}

impl Persist {
    pub fn load(home: &Path) -> Persist {
        varsto_core::util::read_json_or_default(&home.join(STATE_FILE)).unwrap_or_default()
    }
    pub fn save(&self, home: &Path) -> Result<()> {
        varsto_core::util::private_dir(home)?;
        varsto_core::util::write_atomic(&home.join(STATE_FILE), &serde_json::to_vec_pretty(self)?)
    }
}

pub fn updates_dir(home: &Path) -> PathBuf {
    home.join(UPDATES_DIR)
}

fn clear_updates_dir(home: &Path) {
    let _ = fs::remove_dir_all(updates_dir(home));
}

/// SHA-256 of the installed APK (the file `VARSTO_APK_PATH` names), hashed
/// once per process; `None` until [`prepare_installed_hash`] has run.
static INSTALLED_HASH: std::sync::OnceLock<Option<String>> = std::sync::OnceLock::new();

/// Hash the installed APK (a second or two); the periodic thread does it first.
pub fn prepare_installed_hash() -> Option<&'static str> {
    INSTALLED_HASH
        .get_or_init(|| {
            let p = std::env::var_os(APK_PATH_ENV)?;
            sha256_file(Path::new(&p)).ok()
        })
        .as_deref()
}

fn installed_hash_if_known() -> Option<&'static str> {
    INSTALLED_HASH.get().and_then(|h| h.as_deref())
}

// ----- the context of one look --------------------------------------------------------

/// Everything a look depends on; tests make their own.
pub struct Ctx<'a> {
    pub home: &'a Path,
    pub now: i64,
    /// `aarch64` or `x86_64` (the phone's architecture).
    pub arch: &'a str,
    /// SHA-256 of the installed APK, when known.
    pub running_apk: Option<&'a str>,
    pub release_base: String,
    pub daily_base: String,
    pub fast_base: String,
    pub release_key: PublicKey,
    pub daily_key: PublicKey,
}

impl<'a> Ctx<'a> {
    pub fn live(home: &'a Path) -> Ctx<'a> {
        Ctx {
            home,
            now: varsto_core::util::now_utc(),
            arch: std::env::consts::ARCH,
            running_apk: installed_hash_if_known(),
            release_base: downloads_base(),
            daily_base: daily_base(),
            fast_base: FAST_BASE.to_string(),
            release_key: release_key(),
            daily_key: daily_key(),
        }
    }
}

/// The target the release manifest is read for.
pub fn android_target(arch: &str) -> &'static str {
    match arch {
        "aarch64" => "aarch64-linux-android",
        "x86_64" => "x86_64-linux-android",
        _ => "unsupported-android",
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Source {
    Daily,
    Fast,
}

impl Source {
    fn name(self) -> &'static str {
        match self {
            Source::Daily => "daily",
            Source::Fast => "fast",
        }
    }
    fn state_file(self) -> &'static str {
        match self {
            Source::Daily => DAILY_STATE,
            Source::Fast => FAST_STATE,
        }
    }
}

/// The package of a daily or fast list for a phone of `arch`, in the stable
/// (signed) name; `Err` says why there is none. The daily package carries both
/// architectures, the fast one is arm64 only.
pub fn apk_file(source: Source, arch: &str) -> Result<&'static str, String> {
    match (source, arch) {
        (Source::Daily, "aarch64" | "x86_64") => Ok(DAILY_APK),
        (Source::Fast, "aarch64") => Ok(FAST_APK),
        (Source::Fast, a) => Err(format!("the fast build is for arm64 phones only, not {a}")),
        (Source::Daily, a) => Err(format!("there is no Android build for {a}")),
    }
}

// ----- one signed list ---------------------------------------------------------------

/// Verify the signed list of `source` and return its package. Checked: the
/// daily key; `channel:` the source's own, `file:SHA256SUMS`, a valid build id
/// and a signing time in the trusted comment; a signing time not older than
/// the last list of this source seen, not in the future and not stale. The
/// signing time is remembered only when all of that holds.
fn source_offer(fetch: &dyn Fetch, ctx: &Ctx, source: Source) -> Result<Offer> {
    let file = apk_file(source, ctx.arch).map_err(|e| anyhow!(e))?;
    let base = match source {
        Source::Daily => &ctx.daily_base,
        Source::Fast => &ctx.fast_base,
    };
    let name = source.name();
    let sums = fetch.get(&format!("{base}SHA256SUMS"))?;
    let sig = fetch
        .get(&format!("{base}SHA256SUMS.sig"))
        .with_context(|| {
            format!("the {name} list is not signed (no SHA256SUMS.sig); refusing to trust it")
        })?;
    let slh_sig = fetch
        .get(&format!("{base}SHA256SUMS.slh"))
        .with_context(|| {
            format!("the {name} list has no SLH-DSA signature (no SHA256SUMS.slh); refusing to trust it")
        })?;
    let trusted = verify_signature(
        &ctx.daily_key,
        &sums,
        &String::from_utf8_lossy(&sig),
        &String::from_utf8_lossy(&slh_sig),
    )
    .with_context(|| {
        format!("the {name} SHA256SUMS does not carry valid daily signatures; refusing to trust it")
    })?;
    if trusted_field(&trusted, "channel") != Some(name) {
        bail!("the signature is not for the {name} channel; refusing to trust it");
    }
    if trusted_field(&trusted, "file") != Some("SHA256SUMS") {
        bail!("the signature is for another file than SHA256SUMS; refusing to trust it");
    }
    let build = trusted_field(&trusted, "build")
        .filter(|b| valid_build_id(b))
        .ok_or_else(|| anyhow!("the signature names no valid build; refusing to trust it"))?
        .to_string();
    let timestamp: i64 = trusted_field(&trusted, "timestamp")
        .and_then(|t| t.parse().ok())
        .ok_or_else(|| anyhow!("the signature carries no signing time; refusing to trust it"))?;
    let state = State::load_file(ctx.home, source.state_file());
    if timestamp < state.last_timestamp {
        bail!(
            "the signed {name} list is older ({}) than the last one seen ({}, build {}); refusing (a rollback?)",
            varsto_core::util::format_date(timestamp),
            varsto_core::util::format_date(state.last_timestamp),
            state.last_version
        );
    }
    if timestamp > ctx.now + DAILY_FUTURE_SECS {
        bail!(
            "the {name} list is signed in the future ({}); check this phone's clock",
            varsto_core::util::format_date(timestamp)
        );
    }
    if ctx.now - timestamp > DAILY_MAX_AGE_SECS {
        bail!(
            "the newest signed {name} list is {} days old (build {build}); not offered",
            (ctx.now - timestamp) / 86_400
        );
    }
    let sums = String::from_utf8(sums).context("SHA256SUMS is not text")?;
    let sha256 = listed_hash(&sums, file)
        .ok_or_else(|| anyhow!("{file} is not listed in the signed {name} list"))?;
    // A list that passed everything moves the line, so an older one replayed
    // later is refused.
    State {
        last_timestamp: timestamp.max(state.last_timestamp),
        last_version: build.clone(),
    }
    .save_file(ctx.home, source.state_file())?;
    Ok(Offer {
        source: name.into(),
        build,
        signed_at: timestamp,
        file: file.into(),
        sha256,
        url: format!("{base}{file}"),
    })
}

/// The release's package, from the signed manifest and checksum list; `None`
/// when no newer release exists.
fn release_offer(fetch: &dyn Fetch, ctx: &Ctx) -> Result<Option<Offer>> {
    let check: Check = check_with_target(
        fetch,
        &ctx.release_base,
        &ctx.release_key,
        android_target(ctx.arch),
    )?;
    if !check.newer {
        return Ok(None);
    }
    if check.archive.is_none() {
        bail!(
            "release {} has no Android package (varsto-{}-android.apk is not in its manifest)",
            check.latest,
            check.latest
        );
    }
    let policy = Policy {
        home: Some(ctx.home),
        allow_single_source: false,
        now: ctx.now,
    };
    let list = verify_release_list(fetch, &ctx.release_base, &ctx.release_key, &check, &policy)?;
    State {
        last_timestamp: list.timestamp.max(list.state.last_timestamp),
        last_version: check.latest.clone(),
    }
    .save(ctx.home)?;
    Ok(Some(Offer {
        source: "release".into(),
        build: check.latest.clone(),
        signed_at: list.timestamp,
        url: format!("{}{}", ctx.release_base, list.archive),
        file: list.archive,
        sha256: list.expected,
    }))
}

/// Whether `o` is a build the installed one should be replaced with.
fn is_newer(o: &Offer, installed: Option<&InstalledApk>, running_apk: Option<&str>) -> bool {
    if running_apk.is_some_and(|h| h.eq_ignore_ascii_case(&o.sha256)) {
        return false;
    }
    if o.source == "release" {
        return version_key(&o.build) > version_key(env!("CARGO_PKG_VERSION"))
            && version_key(&o.build) > version_key(MIN_ACCEPTED_VERSION);
    }
    match installed {
        None => true,
        Some(i) if i.build == o.build => false,
        Some(i) if build_date(&o.build) < build_date(&i.build) => false,
        Some(i) if build_date(&o.build) == build_date(&i.build) => o.signed_at > i.signed_at,
        Some(_) => true,
    }
}

/// The newer of two offers, by build date and signing time.
fn newest(a: Option<Offer>, b: Offer) -> Offer {
    match a {
        Some(a) if (build_date(&a.build), a.signed_at) >= (build_date(&b.build), b.signed_at) => a,
        _ => b,
    }
}

/// Look for a newer build on `channel`: `Ok(None)` means up to date. A daily
/// look needs one of its two lists to answer; the other may be absent (the
/// fast pre-release does not exist yet, or the phone is not arm64).
pub fn find(
    fetch: &dyn Fetch,
    ctx: &Ctx,
    channel: Channel,
    installed: Option<&InstalledApk>,
) -> Result<Option<Offer>> {
    match channel {
        Channel::Release => {
            Ok(release_offer(fetch, ctx)?.filter(|o| is_newer(o, installed, ctx.running_apk)))
        }
        Channel::Daily => {
            let mut best: Option<Offer> = None;
            let mut errors = Vec::new();
            for source in [Source::Daily, Source::Fast] {
                match source_offer(fetch, ctx, source) {
                    Ok(o) => best = Some(newest(best, o)),
                    Err(e) => errors.push(format!("{}: {e:#}", source.name())),
                }
            }
            match best {
                Some(o) => {
                    if !errors.is_empty() {
                        log::info!("update look: {}", errors.join("; "));
                    }
                    Ok(Some(o).filter(|o| is_newer(o, installed, ctx.running_apk)))
                }
                None => bail!("{}", errors.join("; ")),
            }
        }
    }
}

// ----- downloading -----------------------------------------------------------------------

/// Download the offered package into `exports/updates`, check its SHA-256
/// against the signed list and only then give it its final name. Anything
/// else in that folder goes first.
pub fn download(fetch: &dyn Fetch, ctx: &Ctx, offer: &Offer) -> Result<Ready> {
    if !offer.file.starts_with("varsto-")
        || !offer.file.ends_with(".apk")
        || offer.file.contains(['/', '\\'])
    {
        bail!("the list names an unexpected file {}; refusing", offer.file);
    }
    let dir = updates_dir(ctx.home);
    clear_updates_dir(ctx.home);
    varsto_core::util::private_dir(ctx.home)?;
    fs::create_dir_all(&dir)?;
    let part = dir.join(format!("{}.part", offer.file));
    let fin = dir.join(&offer.file);
    if let Err(e) = fetch.download(&offer.url, &part) {
        let _ = fs::remove_file(&part);
        return Err(e);
    }
    let actual = sha256_file(&part)?;
    if !actual.eq_ignore_ascii_case(&offer.sha256) {
        let _ = fs::remove_file(&part);
        bail!(
            "checksum mismatch for {}: expected {}, got {actual}. The site may be in the middle of publishing a new build; try again in a minute",
            offer.file,
            offer.sha256
        );
    }
    fs::rename(&part, &fin)?;
    let size = fs::metadata(&fin)?.len();
    Ok(Ready {
        offer: offer.clone(),
        path: fin.display().to_string(),
        size,
        downloaded_utc: ctx.now,
    })
}

// ----- one job -----------------------------------------------------------------------------

/// What a job was asked to do.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    /// "Check now": look, and download only when allowed (unmetered).
    Check,
    /// The user tapped download: look, and download whatever the network.
    Download,
    /// The app came to the front: look when the last look is older than a few minutes.
    Resume,
    /// The periodic look: as `Check`, when it is due.
    Auto,
}

/// A phone on an unmetered network may fetch the big package by itself:
/// conditions known and fresh, Wi-Fi or Ethernet, not metered, no data saver.
pub fn unmetered(v: &varsto_core::conditions::View) -> bool {
    use varsto_core::conditions::Network;
    !v.stale
        && v.conditions.as_ref().is_some_and(|c| {
            matches!(c.network, Network::Wifi | Network::Ethernet) && !c.metered && !c.data_saver
        })
}

/// Whether the periodic look is due.
pub fn due(p: &Persist, channel: Channel, now: i64) -> bool {
    let same = p.checked_channel.as_deref() == Some(channel.as_str());
    let last_ok = if same { p.checked_utc } else { 0 };
    if now - last_ok >= channel.every_secs() {
        // A failed look is not repeated every minute.
        return now - p.attempt_utc >= RETRY_SECS.min(channel.every_secs());
    }
    false
}

/// A package that is still where it was put and as big as it was.
fn ready_intact(r: &Ready) -> bool {
    fs::metadata(&r.path).is_ok_and(|m| m.is_file() && m.len() == r.size)
}

/// Settle what the state says against what is true now: a package whose
/// SHA-256 is the installed APK's has been installed (it is now the installed
/// build and its file goes); a package that vanished is forgotten; an installed
/// build that is not the running APK any more is forgotten.
pub fn reconcile(p: &mut Persist, running_apk: Option<&str>) {
    let Some(running) = running_apk else { return };
    if let Some(i) = &p.installed {
        if !i.apk_sha256.eq_ignore_ascii_case(running) {
            p.installed = None;
        }
    }
    if let Some(r) = p.ready.clone() {
        if r.offer.sha256.eq_ignore_ascii_case(running) {
            p.installed = Some(InstalledApk {
                source: r.offer.source.clone(),
                build: r.offer.build.clone(),
                signed_at: r.offer.signed_at,
                apk_sha256: running.to_string(),
            });
            let _ = fs::remove_file(&r.path);
            p.ready = None;
            p.offer = None;
        }
    }
    if p.offer
        .as_ref()
        .is_some_and(|o| o.sha256.eq_ignore_ascii_case(running))
    {
        p.offer = None;
    }
}

/// The look and (when asked or allowed) the download, with the result kept in
/// the state file. Returns the new state.
pub fn run(
    fetch: &dyn Fetch,
    ctx: &Ctx,
    mode: Mode,
    on_unmetered: bool,
    working: &dyn Fn(&str),
) -> Result<Persist> {
    let ch = channel(ctx.home);
    let mut p = Persist::load(ctx.home);
    reconcile(&mut p, ctx.running_apk);
    if mode == Mode::Resume && ctx.now - p.attempt_utc < RESUME_GAP_SECS {
        return Ok(p);
    }
    if mode == Mode::Auto && !due(&p, ch, ctx.now) {
        return Ok(p);
    }
    p.attempt_utc = ctx.now;
    p.save(ctx.home)?;
    working("checking");
    let found = match find(fetch, ctx, ch, p.installed.as_ref()) {
        Ok(f) => f,
        Err(e) => {
            p.error = Some(format!("{e:#}"));
            p.save(ctx.home)?;
            return Err(e);
        }
    };
    p.error = None;
    p.checked_utc = ctx.now;
    p.checked_channel = Some(ch.as_str().to_string());
    match found {
        None => {
            // Up to date: nothing offered, nothing kept.
            if let Some(r) = p.ready.take() {
                let _ = fs::remove_file(r.path);
            }
            p.offer = None;
        }
        Some(o) => {
            // A package kept for another build is stale.
            if p.ready.as_ref().is_some_and(|r| r.offer != o) {
                if let Some(r) = p.ready.take() {
                    let _ = fs::remove_file(r.path);
                }
            }
            if p.ready.as_ref().is_some_and(|r| !ready_intact(r)) {
                p.ready = None;
            }
            p.offer = Some(o);
        }
    }
    p.save(ctx.home)?;
    let want = match mode {
        Mode::Download => true,
        Mode::Check | Mode::Auto | Mode::Resume => on_unmetered,
    };
    if want && p.ready.is_none() {
        if let Some(o) = p.offer.clone() {
            working("downloading");
            match download(fetch, ctx, &o) {
                Ok(r) => p.ready = Some(r),
                Err(e) => {
                    p.error = Some(format!("{e:#}"));
                    p.save(ctx.home)?;
                    return Err(e);
                }
            }
            p.save(ctx.home)?;
        }
    }
    Ok(p)
}

// ----- runtime and the answers of the API ---------------------------------------------------

#[derive(Default)]
struct Runtime {
    /// "idle", "checking", "downloading" or "failed".
    state: String,
    running: bool,
    message: Option<String>,
}

static RUNTIME: Mutex<Option<Runtime>> = Mutex::new(None);

fn set_runtime(f: impl FnOnce(&mut Runtime)) {
    let mut g = RUNTIME.lock().unwrap_or_else(|e| e.into_inner());
    f(g.get_or_insert_with(Runtime::default));
}

/// What the app and the interface read (`GET /api/update/status` on Android).
#[derive(Serialize, Debug, Clone)]
pub struct ApkStatus {
    pub android: bool,
    /// The channel the user chose.
    pub channel: String,
    /// "idle", "checking", "downloading" or "failed".
    pub state: String,
    pub running: bool,
    pub installed_version: String,
    /// The installed build, when it is one of ours that this service knows.
    pub installed_build: Option<String>,
    pub installed_source: Option<String>,
    /// A newer build exists.
    pub newer: bool,
    pub available: Option<Offer>,
    /// The package is downloaded (and still intact).
    pub downloaded: bool,
    /// ... and its SHA-256 was checked against the signed list.
    pub verified: bool,
    pub path: Option<String>,
    pub sha256: Option<String>,
    pub size: Option<u64>,
    pub checked_utc: Option<i64>,
    pub checked_channel: Option<String>,
    pub interval_secs: i64,
    /// A package waits for an unmetered network (or for a tap).
    pub waiting_for_unmetered: bool,
    pub error: Option<String>,
    pub message: Option<String>,
    pub updated: bool,
    /// Filled in by the route: the engine is busy (a sync), so not now.
    pub busy: Option<String>,
}

/// The state as the API shows it. `unmetered_now`: the phone is on an
/// unmetered network.
pub fn status(home: &Path, running_apk: Option<&str>, unmetered_now: bool) -> ApkStatus {
    let mut p = Persist::load(home);
    let before = p.clone();
    reconcile(&mut p, running_apk);
    if p.ready.as_ref().is_some_and(|r| !ready_intact(r)) {
        p.ready = None;
    }
    if p != before {
        let _ = p.save(home);
    }
    let rt = RUNTIME.lock().unwrap_or_else(|e| e.into_inner());
    let (state, running, message) = match rt.as_ref() {
        Some(r) if !r.state.is_empty() => (r.state.clone(), r.running, r.message.clone()),
        _ => ("idle".to_string(), false, None),
    };
    drop(rt);
    let ready = p.ready.as_ref();
    let channel = channel(home);
    let state = if !running && p.error.is_some() && state == "idle" {
        "failed".to_string()
    } else {
        state
    };
    ApkStatus {
        android: true,
        channel: channel.as_str().to_string(),
        state,
        running,
        installed_version: env!("CARGO_PKG_VERSION").to_string(),
        installed_build: p.installed.as_ref().map(|i| i.build.clone()),
        installed_source: p.installed.as_ref().map(|i| i.source.clone()),
        newer: p.offer.is_some(),
        available: p.offer.clone(),
        downloaded: ready.is_some(),
        verified: ready.is_some(),
        path: ready.map(|r| r.path.clone()),
        sha256: ready.map(|r| r.offer.sha256.clone()),
        size: ready.map(|r| r.size),
        checked_utc: (p.checked_utc > 0).then_some(p.checked_utc),
        checked_channel: p.checked_channel.clone(),
        interval_secs: channel.every_secs(),
        waiting_for_unmetered: p.offer.is_some() && ready.is_none() && !unmetered_now,
        error: p.error.clone(),
        message,
        updated: false,
        busy: None,
    }
}

/// The status as `GET /api/update/status` answers it.
pub fn status_now(home: &Path) -> ApkStatus {
    let v = varsto_core::conditions::process().view();
    status(home, installed_hash_if_known(), unmetered(&v))
}

/// The same facts in the shape of `GET /api/update/check` (what the
/// interface's overview card and the next-steps list read).
pub fn check_shaped(s: &ApkStatus) -> serde_json::Value {
    serde_json::json!({
        "current": s.installed_version,
        "latest": s.available.as_ref().map(|o| o.build.clone()).unwrap_or_else(|| s.installed_version.clone()),
        "available": s.newer && s.verified,
        "newer": s.newer,
        "download_page": "",
        "archive": s.available.as_ref().map(|o| o.file.clone()),
        "target": android_target(std::env::consts::ARCH),
        "apk": s,
    })
}

/// Start a job on a thread of its own and answer at once. Refused while one runs.
pub fn start(home: PathBuf, mode: Mode) -> Result<ApkStatus> {
    {
        let mut g = RUNTIME.lock().unwrap_or_else(|e| e.into_inner());
        let rt = g.get_or_insert_with(Runtime::default);
        if rt.running {
            bail!("an update check is already running");
        }
        rt.running = true;
        rt.state = "checking".into();
        rt.message = None;
    }
    let h = home.clone();
    let spawned = std::thread::Builder::new()
        .name("apk-update".into())
        .spawn(move || {
            let hash = prepare_installed_hash();
            let ctx = Ctx {
                running_apk: hash,
                ..Ctx::live(&h)
            };
            let on_unmetered = unmetered(&varsto_core::conditions::process().view());
            let result = run(&Curl, &ctx, mode, on_unmetered, &|s| {
                set_runtime(|r| r.state = s.to_string())
            });
            match result {
                Ok(_) => set_runtime(|r| {
                    r.state = "idle".into();
                    r.running = false;
                }),
                Err(e) => {
                    log::warn!("android update: {e:#}");
                    set_runtime(|r| {
                        r.state = "failed".into();
                        r.running = false;
                        r.message = Some(format!("{e:#}"));
                    });
                }
            }
        });
    if let Err(e) = spawned {
        set_runtime(|r| {
            r.running = false;
            r.state = "failed".into();
            r.message = Some(format!("cannot start the check: {e}"));
        });
        bail!("cannot start the check: {e}");
    }
    Ok(status_now(&home))
}

/// The periodic look as a background thread of the service: every six hours
/// (releases) or half hour (daily), when the `auto-update` setting is on.
/// Hashes the installed APK first so that the installed build is known.
pub fn spawn_periodic(home: PathBuf) {
    let _ = std::thread::Builder::new()
        .name("apk-update-periodic".into())
        .spawn(move || {
            std::thread::sleep(Duration::from_secs(45));
            prepare_installed_hash();
            loop {
                if crate::update::auto_update_enabled(&home) {
                    let p = Persist::load(&home);
                    if due(&p, channel(&home), varsto_core::util::now_utc()) {
                        if let Err(e) = start(home.clone(), Mode::Auto) {
                            log::debug!("android update: {e:#}");
                        }
                    }
                }
                std::thread::sleep(Duration::from_secs(60));
            }
        });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::update::tests::{put_sigs, test_key};
    use sha2::{Digest, Sha256};
    use std::cell::RefCell;
    use std::collections::HashMap;

    struct Fake {
        files: HashMap<String, Vec<u8>>,
        downloads: RefCell<Vec<String>>,
    }

    impl Fake {
        fn new() -> Fake {
            Fake {
                files: HashMap::new(),
                downloads: RefCell::new(Vec::new()),
            }
        }
    }

    impl Fetch for Fake {
        fn get(&self, url: &str) -> Result<Vec<u8>> {
            self.files
                .get(url)
                .cloned()
                .ok_or_else(|| anyhow!("404 {url}"))
        }
        fn download(&self, url: &str, dest: &Path) -> Result<()> {
            self.downloads.borrow_mut().push(url.to_string());
            fs::write(dest, self.get(url)?)?;
            Ok(())
        }
    }

    const NOW: i64 = 1_800_000_000;
    const DAILY_BASE: &str = "https://example.invalid/daily/latest/";
    const FAST_BASE_T: &str = "https://example.invalid/fast/";
    const REL_BASE: &str = "https://example.invalid/downloads/";

    fn hex_of(b: &[u8]) -> String {
        hex::encode(Sha256::digest(b))
    }

    fn ctx<'a>(home: &'a Path, arch: &'a str, running: Option<&'a str>) -> Ctx<'a> {
        Ctx {
            home,
            now: NOW,
            arch,
            running_apk: running,
            release_base: REL_BASE.into(),
            daily_base: DAILY_BASE.into(),
            fast_base: FAST_BASE_T.into(),
            release_key: test_key(7).1,
            daily_key: test_key(9).1,
        }
    }

    /// Put a signed daily-key list for `source` into the fake site.
    fn publish(f: &mut Fake, source: Source, build: &str, ts: i64, apk: &[u8]) {
        let (base, file, channel) = match source {
            Source::Daily => (DAILY_BASE, DAILY_APK, "daily"),
            Source::Fast => (FAST_BASE_T, FAST_APK, "fast"),
        };
        publish_as(f, base, file, channel, build, ts, apk, 9);
    }

    #[allow(clippy::too_many_arguments)]
    fn publish_as(
        f: &mut Fake,
        base: &str,
        file: &str,
        channel: &str,
        build: &str,
        ts: i64,
        apk: &[u8],
        seed: u8,
    ) {
        let sums = format!("{}  {file}\n", hex_of(apk));
        put_sigs(
            &mut f.files,
            &format!("{base}SHA256SUMS"),
            "sig",
            &test_key(seed).0,
            sums.as_bytes(),
            &format!("timestamp:{ts}\tfile:SHA256SUMS\tchannel:{channel}\tbuild:{build}"),
        );
        f.files
            .insert(format!("{base}SHA256SUMS"), sums.into_bytes());
        f.files.insert(format!("{base}{file}"), apk.to_vec());
    }

    fn no_status(_: &str) {}

    #[test]
    fn android_files_by_source_and_architecture() {
        assert_eq!(apk_file(Source::Daily, "aarch64"), Ok(DAILY_APK));
        assert_eq!(apk_file(Source::Daily, "x86_64"), Ok(DAILY_APK));
        assert_eq!(apk_file(Source::Fast, "aarch64"), Ok(FAST_APK));
        assert!(apk_file(Source::Fast, "x86_64").is_err());
        assert!(apk_file(Source::Daily, "riscv64").is_err());
        assert_eq!(android_target("aarch64"), "aarch64-linux-android");
        assert_eq!(android_target("x86_64"), "x86_64-linux-android");
        // The release package, and the legacy name of the same bytes.
        let new = ["varsto-1.0.0-android.apk", "varsto-1.0.0-android-debug.apk"];
        assert_eq!(
            crate::update::release_apk_name(new.into_iter(), "1.0.0").as_deref(),
            Some("varsto-1.0.0-android.apk")
        );
        let old = ["varsto-1.0.0-android-debug.apk"];
        assert_eq!(
            crate::update::release_apk_name(old.into_iter(), "1.0.0").as_deref(),
            Some("varsto-1.0.0-android-debug.apk")
        );
        assert_eq!(
            crate::update::release_apk_name(["varsto-0.9.0-android.apk"].into_iter(), "1.0.0"),
            None
        );
    }

    #[test]
    fn the_channel_defaults_to_release_and_is_kept() {
        let d = tempfile::tempdir().unwrap();
        assert_eq!(channel(d.path()), Channel::Release);
        set_channel(d.path(), Channel::Daily).unwrap();
        assert_eq!(channel(d.path()), Channel::Daily);
        assert_eq!(Channel::parse("nonsense"), None);
        assert_eq!(Channel::Daily.every_secs(), 30 * 60);
        assert_eq!(Channel::Release.every_secs(), 6 * 3600);
        // Another channel starts afresh: what was found is dropped.
        let mut p = Persist::load(d.path());
        p.offer = Some(Offer {
            source: "daily".into(),
            build: "20300101-abcdef1".into(),
            signed_at: 5,
            file: DAILY_APK.into(),
            sha256: "aa".into(),
            url: "u".into(),
        });
        p.checked_utc = 99;
        p.save(d.path()).unwrap();
        set_channel(d.path(), Channel::Release).unwrap();
        let p = Persist::load(d.path());
        assert!(p.offer.is_none());
        assert_eq!(p.checked_utc, 0);
    }

    #[test]
    fn daily_takes_the_newer_of_the_daily_and_the_fast_list() {
        let d = tempfile::tempdir().unwrap();
        let mut f = Fake::new();
        publish(
            &mut f,
            Source::Daily,
            "20301001-aaaaaaa",
            NOW - 5 * 86_400,
            b"daily apk",
        );
        publish(
            &mut f,
            Source::Fast,
            "20301004-bbbbbbb",
            NOW - 3600,
            b"fast apk",
        );
        let c = ctx(d.path(), "aarch64", None);
        let o = find(&f, &c, Channel::Daily, None).unwrap().unwrap();
        assert_eq!(o.source, "fast");
        assert_eq!(o.build, "20301004-bbbbbbb");
        assert_eq!(o.file, FAST_APK);
        assert_eq!(o.sha256, hex_of(b"fast apk"));
        assert_eq!(o.url, format!("{FAST_BASE_T}{FAST_APK}"));
        // The daily list wins when it is the newer one.
        let d2 = tempfile::tempdir().unwrap();
        let mut f = Fake::new();
        publish(
            &mut f,
            Source::Daily,
            "20301005-aaaaaaa",
            NOW - 3600,
            b"daily apk",
        );
        publish(
            &mut f,
            Source::Fast,
            "20301004-bbbbbbb",
            NOW - 86_400,
            b"fast apk",
        );
        let o = find(&f, &ctx(d2.path(), "aarch64", None), Channel::Daily, None)
            .unwrap()
            .unwrap();
        assert_eq!(o.source, "daily");
        assert_eq!(o.file, DAILY_APK);
        // On an x86_64 device only the daily list counts, whatever the fast one says.
        let d3 = tempfile::tempdir().unwrap();
        let mut f = Fake::new();
        publish(
            &mut f,
            Source::Daily,
            "20301001-aaaaaaa",
            NOW - 86_400,
            b"daily apk",
        );
        publish(
            &mut f,
            Source::Fast,
            "20301004-bbbbbbb",
            NOW - 3600,
            b"fast apk",
        );
        let o = find(&f, &ctx(d3.path(), "x86_64", None), Channel::Daily, None)
            .unwrap()
            .unwrap();
        assert_eq!(o.source, "daily");
    }

    #[test]
    fn a_missing_fast_list_is_not_an_error_but_no_list_at_all_is() {
        let d = tempfile::tempdir().unwrap();
        let mut f = Fake::new();
        publish(
            &mut f,
            Source::Daily,
            "20301001-aaaaaaa",
            NOW - 3600,
            b"daily apk",
        );
        let o = find(&f, &ctx(d.path(), "aarch64", None), Channel::Daily, None).unwrap();
        assert_eq!(o.unwrap().source, "daily");
        let e = find(
            &Fake::new(),
            &ctx(d.path(), "aarch64", None),
            Channel::Daily,
            None,
        )
        .unwrap_err();
        assert!(format!("{e:#}").contains("404"), "{e:#}");
    }

    #[test]
    fn a_list_is_taken_only_for_its_own_channel_and_key() {
        let d = tempfile::tempdir().unwrap();
        let c = ctx(d.path(), "aarch64", None);
        // A fast list served as the daily one.
        let mut f = Fake::new();
        publish_as(
            &mut f,
            DAILY_BASE,
            DAILY_APK,
            "fast",
            "20301001-aaaaaaa",
            NOW - 60,
            b"x",
            9,
        );
        let e = source_offer(&f, &c, Source::Daily).unwrap_err();
        assert!(
            format!("{e:#}").contains("not for the daily channel"),
            "{e:#}"
        );
        // A daily list served as the fast one.
        let mut f = Fake::new();
        publish_as(
            &mut f,
            FAST_BASE_T,
            FAST_APK,
            "daily",
            "20301001-aaaaaaa",
            NOW - 60,
            b"x",
            9,
        );
        let e = source_offer(&f, &c, Source::Fast).unwrap_err();
        assert!(
            format!("{e:#}").contains("not for the fast channel"),
            "{e:#}"
        );
        // The release key is not the daily key.
        let mut f = Fake::new();
        publish_as(
            &mut f,
            DAILY_BASE,
            DAILY_APK,
            "daily",
            "20301001-aaaaaaa",
            NOW - 60,
            b"x",
            7,
        );
        let e = source_offer(&f, &c, Source::Daily).unwrap_err();
        assert!(format!("{e:#}").contains("valid daily signatures"), "{e:#}");
        // Unsigned.
        let mut f = Fake::new();
        publish(&mut f, Source::Daily, "20301001-aaaaaaa", NOW - 60, b"x");
        f.files.remove(&format!("{DAILY_BASE}SHA256SUMS.sig"));
        assert!(source_offer(&f, &c, Source::Daily).is_err());
        // Only the Ed25519 half is there.
        let mut f = Fake::new();
        publish(&mut f, Source::Daily, "20301001-aaaaaaa", NOW - 60, b"x");
        f.files.remove(&format!("{DAILY_BASE}SHA256SUMS.slh"));
        let e = source_offer(&f, &c, Source::Daily).unwrap_err();
        assert!(format!("{e:#}").contains("SLH-DSA"), "{e:#}");
        // A list changed after signing.
        let mut f = Fake::new();
        publish(&mut f, Source::Daily, "20301001-aaaaaaa", NOW - 60, b"x");
        f.files.insert(
            format!("{DAILY_BASE}SHA256SUMS"),
            format!("{}  {DAILY_APK}\n", "00".repeat(32)).into_bytes(),
        );
        assert!(source_offer(&f, &c, Source::Daily).is_err());
        // A build id that is not one.
        let mut f = Fake::new();
        publish_as(
            &mut f,
            DAILY_BASE,
            DAILY_APK,
            "daily",
            "not-a-build",
            NOW - 60,
            b"x",
            9,
        );
        assert!(source_offer(&f, &c, Source::Daily).is_err());
    }

    #[test]
    fn old_future_and_replayed_lists_are_refused() {
        let d = tempfile::tempdir().unwrap();
        let c = ctx(d.path(), "aarch64", None);
        // Too old.
        let mut f = Fake::new();
        publish(
            &mut f,
            Source::Daily,
            "20301001-aaaaaaa",
            NOW - 31 * 86_400,
            b"x",
        );
        let e = source_offer(&f, &c, Source::Daily).unwrap_err();
        assert!(format!("{e:#}").contains("days old"), "{e:#}");
        // In the future.
        let mut f = Fake::new();
        publish(
            &mut f,
            Source::Daily,
            "20301001-aaaaaaa",
            NOW + 2 * 86_400,
            b"x",
        );
        let e = source_offer(&f, &c, Source::Daily).unwrap_err();
        assert!(format!("{e:#}").contains("future"), "{e:#}");
        // A list is seen, then an older one replayed: refused, and the other
        // source keeps its own line.
        let mut f = Fake::new();
        publish(
            &mut f,
            Source::Daily,
            "20301005-aaaaaaa",
            NOW - 3600,
            b"new",
        );
        source_offer(&f, &c, Source::Daily).unwrap();
        let mut old = Fake::new();
        publish(
            &mut old,
            Source::Daily,
            "20301001-bbbbbbb",
            NOW - 86_400,
            b"old",
        );
        let e = source_offer(&old, &c, Source::Daily).unwrap_err();
        assert!(format!("{e:#}").contains("rollback"), "{e:#}");
        publish(
            &mut old,
            Source::Fast,
            "20301001-bbbbbbb",
            NOW - 86_400,
            b"old fast",
        );
        source_offer(&old, &c, Source::Fast).unwrap();
        // The same list again is fine.
        source_offer(&f, &c, Source::Daily).unwrap();
    }

    #[test]
    fn never_an_older_build_than_the_installed_one() {
        let inst = |build: &str, at: i64| InstalledApk {
            source: "daily".into(),
            build: build.into(),
            signed_at: at,
            apk_sha256: "ee".into(),
        };
        let offer = |build: &str, at: i64, sha: &str| Offer {
            source: "daily".into(),
            build: build.into(),
            signed_at: at,
            file: DAILY_APK.into(),
            sha256: sha.into(),
            url: String::new(),
        };
        let i = inst("20301005-aaaaaaa", 1000);
        assert!(!is_newer(
            &offer("20301004-bbbbbbb", 9999, "x"),
            Some(&i),
            None
        ));
        assert!(!is_newer(
            &offer("20301005-aaaaaaa", 9999, "x"),
            Some(&i),
            None
        ));
        assert!(!is_newer(
            &offer("20301005-bbbbbbb", 999, "x"),
            Some(&i),
            None
        ));
        assert!(is_newer(
            &offer("20301005-bbbbbbb", 1001, "x"),
            Some(&i),
            None
        ));
        assert!(is_newer(&offer("20301006-bbbbbbb", 1, "x"), Some(&i), None));
        // Unknown installed build: offered.
        assert!(is_newer(&offer("20200101-bbbbbbb", 1, "x"), None, None));
        // The very bytes that are installed are never newer.
        assert!(!is_newer(
            &offer("20301006-bbbbbbb", 1, "AB"),
            None,
            Some("ab")
        ));
        // A release is newer by version only.
        let rel = |v: &str| Offer {
            source: "release".into(),
            build: v.into(),
            signed_at: 1,
            file: "varsto-x-android.apk".into(),
            sha256: "x".into(),
            url: String::new(),
        };
        assert!(is_newer(&rel("9.9.9"), None, None));
        assert!(!is_newer(&rel("0.0.1-alpha.1"), None, None));
        assert!(!is_newer(&rel(env!("CARGO_PKG_VERSION")), None, None));
    }

    /// A signed release of version 9.9.9 with an Android package.
    fn release_site(f: &mut Fake, with_apk: bool, apk: &[u8]) {
        let apk_name = "varsto-9.9.9-android.apk";
        let mut manifest = serde_json::json!({"_version": "9.9.9"});
        if with_apk {
            manifest[apk_name] = serde_json::json!({"platform": "Android"});
        }
        manifest["varsto-9.9.9-x86_64-unknown-linux-musl.tar.gz"] = serde_json::json!({});
        let mbytes = serde_json::to_vec(&manifest).unwrap();
        put_sigs(
            &mut f.files,
            &format!("{REL_BASE}manifest.json"),
            "minisig",
            &test_key(7).0,
            &mbytes,
            "timestamp:1790000000\tfile:manifest.json\tversion:9.9.9",
        );
        f.files.insert(format!("{REL_BASE}manifest.json"), mbytes);
        let sums = format!("{}  {apk_name}\n", hex_of(apk));
        put_sigs(
            &mut f.files,
            &format!("{REL_BASE}SHA256SUMS"),
            "sig",
            &test_key(7).0,
            sums.as_bytes(),
            "timestamp:1790000000\tfile:SHA256SUMS\tversion:9.9.9",
        );
        f.files
            .insert(format!("{REL_BASE}SHA256SUMS"), sums.clone().into_bytes());
        f.files
            .insert(format!("{REL_BASE}{apk_name}"), apk.to_vec());
        // GitHub's copy of the list.
        f.files.insert(
            format!("{}/v9.9.9/SHA256SUMS", crate::update::GITHUB_RELEASES),
            sums.into_bytes(),
        );
    }

    #[test]
    fn release_channel_offers_the_android_package_of_a_newer_release() {
        let d = tempfile::tempdir().unwrap();
        let mut f = Fake::new();
        release_site(&mut f, true, b"release apk");
        let c = ctx(d.path(), "aarch64", None);
        let o = find(&f, &c, Channel::Release, None).unwrap().unwrap();
        assert_eq!(o.source, "release");
        assert_eq!(o.build, "9.9.9");
        assert_eq!(o.file, "varsto-9.9.9-android.apk");
        assert_eq!(o.sha256, hex_of(b"release apk"));
        // The line moved: the release state remembers the signing time.
        assert_eq!(State::load(d.path()).last_timestamp, 1_790_000_000);
        // A release without an Android package is an error, not "up to date".
        let mut f = Fake::new();
        release_site(&mut f, false, b"x");
        let e = find(
            &f,
            &ctx(tempfile::tempdir().unwrap().path(), "aarch64", None),
            Channel::Release,
            None,
        )
        .unwrap_err();
        assert!(format!("{e:#}").contains("no Android package"), "{e:#}");
    }

    #[test]
    fn release_channel_needs_the_github_copy_to_agree() {
        let d = tempfile::tempdir().unwrap();
        let mut f = Fake::new();
        release_site(&mut f, true, b"release apk");
        f.files.insert(
            format!("{}/v9.9.9/SHA256SUMS", crate::update::GITHUB_RELEASES),
            format!("{}  varsto-9.9.9-android.apk\n", "00".repeat(32)).into_bytes(),
        );
        let e = find(&f, &ctx(d.path(), "aarch64", None), Channel::Release, None).unwrap_err();
        assert!(format!("{e:#}").contains("GitHub"), "{e:#}");
        // GitHub unreachable: waits, never goes on with the site alone.
        let mut f = Fake::new();
        release_site(&mut f, true, b"release apk");
        f.files.remove(&format!(
            "{}/v9.9.9/SHA256SUMS",
            crate::update::GITHUB_RELEASES
        ));
        let e = find(&f, &ctx(d.path(), "aarch64", None), Channel::Release, None).unwrap_err();
        assert!(format!("{e:#}").contains("postponed"), "{e:#}");
    }

    #[test]
    fn a_download_is_kept_only_when_its_sha256_is_the_signed_one() {
        let d = tempfile::tempdir().unwrap();
        let mut f = Fake::new();
        publish(
            &mut f,
            Source::Daily,
            "20301001-aaaaaaa",
            NOW - 60,
            b"good apk",
        );
        let c = ctx(d.path(), "aarch64", None);
        let o = source_offer(&f, &c, Source::Daily).unwrap();
        let r = download(&f, &c, &o).unwrap();
        assert_eq!(fs::read(&r.path).unwrap(), b"good apk");
        assert_eq!(r.size, 8);
        assert!(r.path.contains("exports/updates"), "{}", r.path);
        // The site serves other bytes than the signed list names.
        f.files
            .insert(format!("{DAILY_BASE}{DAILY_APK}"), b"evil apk".to_vec());
        let e = download(&f, &c, &o).unwrap_err();
        assert!(format!("{e:#}").contains("checksum mismatch"), "{e:#}");
        // Nothing of it stays, not even the partial file.
        let left: Vec<_> = fs::read_dir(updates_dir(d.path()))
            .map(|r| r.filter_map(|e| e.ok()).collect())
            .unwrap_or_default();
        assert!(left.is_empty(), "{left:?}");
        // A name that could leave the folder is refused before any download.
        let mut bad = o.clone();
        bad.file = "../varsto-x.apk".into();
        assert!(download(&f, &c, &bad).is_err());
        bad.file = "other.bin".into();
        assert!(download(&f, &c, &bad).is_err());
    }

    #[test]
    fn a_job_looks_and_downloads_only_where_allowed() {
        let d = tempfile::tempdir().unwrap();
        let mut f = Fake::new();
        publish(
            &mut f,
            Source::Daily,
            "20301001-aaaaaaa",
            NOW - 60,
            b"apk one",
        );
        set_channel(d.path(), Channel::Daily).unwrap();
        let c = ctx(d.path(), "aarch64", None);
        // On a metered network the look finds it and the file waits for a tap.
        let p = run(&f, &c, Mode::Check, false, &no_status).unwrap();
        assert!(p.offer.is_some());
        assert!(p.ready.is_none());
        assert!(f.downloads.borrow().is_empty());
        let s = status(d.path(), None, false);
        assert!(s.newer && !s.downloaded && s.waiting_for_unmetered);
        assert_eq!(s.channel, "daily");
        // The tap downloads whatever the network.
        let p = run(&f, &c, Mode::Download, false, &no_status).unwrap();
        assert!(p.ready.is_some());
        let s = status(d.path(), None, false);
        assert!(s.downloaded && s.verified && !s.waiting_for_unmetered);
        assert_eq!(s.sha256.as_deref(), Some(hex_of(b"apk one").as_str()));
        assert!(Path::new(s.path.as_deref().unwrap()).is_file());
        // The file is not fetched twice.
        let before = f.downloads.borrow().len();
        run(&f, &c, Mode::Download, true, &no_status).unwrap();
        assert_eq!(f.downloads.borrow().len(), before);
        // A package that went away (exports cleared) is not reported as ready.
        fs::remove_dir_all(updates_dir(d.path())).unwrap();
        let s = status(d.path(), None, true);
        assert!(!s.downloaded && s.newer);
        // Unmetered: the look fetches it by itself.
        let p = run(&f, &c, Mode::Check, true, &no_status).unwrap();
        assert!(p.ready.is_some());
    }

    #[test]
    fn unmetered_needs_known_fresh_wifi_without_data_saver() {
        use varsto_core::conditions::{DeviceConditions, Network, View};
        let view = |n: Network, metered: bool, saver: bool, stale: bool, known: bool| View {
            mobile: true,
            conditions: known.then(|| DeviceConditions {
                network: n,
                metered,
                data_saver: saver,
                ..Default::default()
            }),
            stale,
            forced_until_utc: None,
        };
        assert!(unmetered(&view(Network::Wifi, false, false, false, true)));
        assert!(unmetered(&view(
            Network::Ethernet,
            false,
            false,
            false,
            true
        )));
        assert!(!unmetered(&view(Network::Wifi, true, false, false, true)));
        assert!(!unmetered(&view(Network::Wifi, false, true, false, true)));
        assert!(!unmetered(&view(
            Network::Cellular,
            false,
            false,
            false,
            true
        )));
        assert!(!unmetered(&view(Network::Wifi, false, false, true, true)));
        assert!(!unmetered(&view(Network::Wifi, false, false, false, false)));
    }

    #[test]
    fn the_installed_build_is_known_by_the_sha256_of_its_apk() {
        let d = tempfile::tempdir().unwrap();
        let mut f = Fake::new();
        publish(
            &mut f,
            Source::Daily,
            "20301001-aaaaaaa",
            NOW - 60,
            b"apk one",
        );
        set_channel(d.path(), Channel::Daily).unwrap();
        let c = ctx(d.path(), "aarch64", None);
        run(&f, &c, Mode::Download, true, &no_status).unwrap();
        let ready_path = status(d.path(), None, true).path.unwrap();
        // The app installed it: the running APK now hashes to the package.
        let running = hex_of(b"apk one");
        let s = status(d.path(), Some(&running), true);
        assert!(!s.newer && !s.downloaded);
        assert_eq!(s.installed_build.as_deref(), Some("20301001-aaaaaaa"));
        assert!(!Path::new(&ready_path).exists(), "the package goes");
        // An older build is not offered over it, a newer one is.
        let mut g = Fake::new();
        publish(
            &mut g,
            Source::Fast,
            "20300930-ccccccc",
            NOW - 30,
            b"older fast",
        );
        let c2 = ctx(d.path(), "aarch64", Some(&running));
        let p = run(&g, &c2, Mode::Check, false, &no_status);
        // (the daily list is missing from this fake: only fast answers)
        assert!(p.unwrap().offer.is_none());
        let mut g = Fake::new();
        publish(
            &mut g,
            Source::Fast,
            "20301003-ddddddd",
            NOW - 20,
            b"newer fast",
        );
        let p = run(&g, &c2, Mode::Check, false, &no_status).unwrap();
        assert_eq!(p.offer.unwrap().build, "20301003-ddddddd");
        // Another APK installed over it (a release by hand): the record lapses.
        let s = status(d.path(), Some("ffff"), true);
        assert_eq!(s.installed_build, None);
    }

    #[test]
    fn looks_are_due_by_channel_and_not_hammered_after_a_failure() {
        let mut p = Persist::default();
        // Never looked.
        assert!(due(&p, Channel::Release, NOW));
        assert!(due(&p, Channel::Daily, NOW));
        p.checked_utc = NOW - 3600;
        p.attempt_utc = NOW - 3600;
        p.checked_channel = Some("release".into());
        assert!(!due(&p, Channel::Release, NOW));
        p.checked_utc = NOW - 7 * 3600;
        p.attempt_utc = NOW - 7 * 3600;
        assert!(due(&p, Channel::Release, NOW));
        // Daily: every half hour; a channel never looked at is due at once.
        p.checked_channel = Some("daily".into());
        p.checked_utc = NOW - 31 * 60;
        p.attempt_utc = NOW - 31 * 60;
        assert!(due(&p, Channel::Daily, NOW));
        p.checked_utc = NOW - 10 * 60;
        p.attempt_utc = NOW - 10 * 60;
        assert!(!due(&p, Channel::Daily, NOW));
        // Another channel than the last look is due at once (a change of channel clears the attempt).
        p.attempt_utc = 0;
        assert!(due(&p, Channel::Release, NOW));
        p.attempt_utc = NOW - 10 * 60;
        // A failed look five minutes ago: not again yet.
        p.checked_utc = NOW - 7 * 3600;
        p.attempt_utc = NOW - 5 * 60;
        p.checked_channel = Some("release".into());
        assert!(!due(&p, Channel::Release, NOW));
        p.attempt_utc = NOW - 16 * 60;
        assert!(due(&p, Channel::Release, NOW));
    }

    #[test]
    fn a_resume_looks_only_when_the_last_look_is_old() {
        let d = tempfile::tempdir().unwrap();
        let mut f = Fake::new();
        publish(&mut f, Source::Daily, "20301001-aaaaaaa", NOW - 60, b"apk");
        set_channel(d.path(), Channel::Daily).unwrap();
        let c = ctx(d.path(), "aarch64", None);
        run(&f, &c, Mode::Resume, false, &no_status).unwrap();
        let first = Persist::load(d.path()).checked_utc;
        assert_eq!(first, NOW);
        // Two minutes later: nothing new is fetched.
        f.files.clear();
        let c = Ctx {
            now: NOW + 120,
            ..ctx(d.path(), "aarch64", None)
        };
        run(&f, &c, Mode::Resume, false, &no_status).unwrap();
        assert_eq!(Persist::load(d.path()).checked_utc, first);
    }

    #[test]
    fn a_failed_look_is_kept_as_the_error_of_the_status() {
        let d = tempfile::tempdir().unwrap();
        let c = ctx(d.path(), "aarch64", None);
        assert!(run(&Fake::new(), &c, Mode::Check, true, &no_status).is_err());
        let s = status(d.path(), None, true);
        assert_eq!(s.state, "failed");
        assert!(s.error.unwrap().contains("404"));
        assert!(!s.newer);
    }
}
