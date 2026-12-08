// SPDX-License-Identifier: AGPL-3.0-only
//! `varsto import gopro`: copy the media of a GoPro camera over its own
//! Wi-Fi into a folder and say when it is safe to erase the camera; see
//! `docs/gopro.md`. The job (`varsto_core::engine::GoproJob`) is shown and
//! driven with `varsto import jobs`.

use crate::{fmt_bytes, passphrase, print, Cli};
use anyhow::{bail, Result};
use clap::Args;
use std::io::Read;
use std::path::{Path, PathBuf};
use varsto_core::engine::{
    gopro_settings_at, GoproAddOptions, GoproEnv, GoproFileStatus, GoproJob, GoproSettings,
    GoproState, DEFAULT_GOPRO_FREE_MIN,
};
use varsto_core::freespace::MinFree;
use varsto_core::Engine;

#[derive(Args)]
pub struct AddArgs {
    /// The camera's Wi-Fi network name (GP12345678). Default: the one this
    /// device used last.
    #[arg(long)]
    ssid: Option<String>,
    /// The camera's address (default http://10.5.5.9:8080, the camera's own).
    /// Join the camera's Wi-Fi first, or use --connect-for-me.
    #[arg(long, value_name = "URL")]
    base_url: Option<String>,
    /// The folder (default: GoPro <network name>).
    #[arg(long)]
    folder: Option<String>,
    /// Store the files on this storage (repeat for more); `cheapest`: the
    /// storage(s) with the lowest price per GB-month. Default: the folder's
    /// normal placement.
    #[arg(long = "storage", value_name = "NAME")]
    storages: Vec<String>,
    /// Free space the download disk always keeps: a share (15%) or an
    /// amount (20GB). Files are copied in batches that fit above it.
    #[arg(long, default_value = "15%")]
    free_min: String,
    /// Where the copies wait for import (`<dir>/<job id>`; default
    /// ~/Downloads/varsto-gopro). Not inside a Varsto folder.
    #[arg(long, value_name = "DIR")]
    download_dir: Option<PathBuf>,
    /// Also copy the low-resolution .LRV videos (thumbnails are never copied).
    #[arg(long)]
    lrv: bool,
    /// A directory of files you copied from this camera earlier (for
    /// example with wget): a file in it that is the camera's file (same name
    /// and size, first and last MiB equal) is imported from there instead of
    /// downloaded again. Files already in Varsto are never downloaded again.
    #[arg(long, value_name = "DIR")]
    already_in: Option<PathBuf>,
    /// Upload over mobile data for this import, even when the folder syncs
    /// on Wi-Fi only on this device.
    #[arg(long)]
    mobile_data: bool,
    /// The policy a new folder gets: every block on this many storages
    /// before a file leaves the download directory.
    #[arg(long, default_value_t = 1)]
    min_copies: u32,
    /// Keep the vault's default policy for a new folder instead.
    #[arg(long)]
    keep_policy: bool,
    /// Delete the copied files from the camera once everything is stored and
    /// checked. Off by default: without it nothing is ever deleted on the
    /// camera unless you run `varsto import jobs delete-from-camera`.
    #[arg(long)]
    delete_after_confirmed: bool,
    /// Linux: join the camera's Wi-Fi with nmcli when it does not answer
    /// (needs the password: --wifi-password-stdin, kept on this device only).
    #[arg(long)]
    connect_for_me: bool,
    /// Read the camera network's Wi-Fi password from standard input and keep
    /// it, sealed, on this device only.
    #[arg(long)]
    wifi_password_stdin: bool,
    /// Only register the job; the background service starts it.
    #[arg(long)]
    no_run: bool,
}

/// The command line's steps: the camera tasks are waited for, and the
/// background service is paused while files are imported.
struct Terminal {
    home: PathBuf,
}

impl GoproEnv for Terminal {
    fn before_import(&mut self) -> Option<Box<dyn std::any::Any>> {
        Some(Box::new(crate::drives::ServicePause::new(&self.home)))
    }
    fn blocking(&self) -> bool {
        true
    }
}

/// Step a job until it waits; its last state.
pub(crate) fn run_job(
    engine: &mut Engine,
    home: &Path,
    id: &str,
    progress: bool,
) -> Result<GoproJob> {
    let mut env = Terminal {
        home: home.to_path_buf(),
    };
    let mut last_text = String::new();
    let mut same = 0;
    loop {
        let Some(j) = engine.gopro_tick(id, &mut env, false)? else {
            bail!("another Varsto process is working on this job right now");
        };
        if progress && j.text != last_text {
            eprintln!("{}: {}", j.short(), j.text);
        }
        let waits = matches!(
            j.state,
            GoproState::WaitingSpace
                | GoproState::WaitingNetwork
                | GoproState::WaitingPolicy
                | GoproState::Connecting
                | GoproState::Paused
                | GoproState::Confirmed
                | GoproState::Failed
        ) && j.running.is_none();
        // A wait that does not change is the end of what a terminal can do.
        same = if j.text == last_text { same + 1 } else { 0 };
        last_text = j.text.clone();
        if (waits && same >= 1)
            || (j.state == GoproState::Confirmed && !j.delete_requested)
            || j.state == GoproState::Failed
        {
            return Ok(j);
        }
    }
}

/// `varsto import gopro`: register the job, then work on it until it waits.
pub fn add(cli: &Cli, home: &Path, a: &AddArgs) -> Result<()> {
    let mut engine = Engine::open(home, &passphrase()?)?;
    let progress = !cli.json;
    let saved = gopro_settings_at(home);
    let ssid = a
        .ssid
        .clone()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| Some(saved.ssid.clone()).filter(|s| !s.is_empty()));
    let Some(ssid) = ssid else {
        bail!("name the camera's Wi-Fi network with --ssid (the GP... name it shows)");
    };
    if a.connect_for_me || a.wifi_password_stdin || a.ssid.is_some() {
        let password = if a.wifi_password_stdin {
            let mut pw = String::new();
            std::io::stdin().read_to_string(&mut pw)?;
            Some(pw.trim_end_matches(['\n', '\r']).to_string())
        } else {
            None
        };
        engine.gopro_set_settings(
            &GoproSettings {
                ssid: ssid.clone(),
                base_url: saved.base_url.clone(),
                connect_for_me: a.connect_for_me || saved.connect_for_me,
                password_set: false,
            },
            password.as_deref(),
        )?;
    }
    let opts = GoproAddOptions {
        ssid,
        base_url: a.base_url.clone(),
        folder: a.folder.clone(),
        storages: a.storages.clone(),
        free_min: MinFree::parse(&a.free_min).unwrap_or(DEFAULT_GOPRO_FREE_MIN),
        spool_parent: match &a.download_dir {
            Some(d) => d.clone(),
            None => crate::import_jobs::default_gopro_spool_dir(home)?,
        },
        folder_parent: crate::desktop::folder_root(home),
        min_copies: (!a.keep_policy).then_some(a.min_copies.max(1)),
        include_lrv: a.lrv,
        delete_after: a.delete_after_confirmed,
        mobile_data: a.mobile_data,
        already_in: a.already_in.clone(),
    };
    let job = {
        let _pause = crate::drives::ServicePause::new(home);
        engine.gopro_add(&opts)?
    };
    if !cli.json {
        println!(
            "GoPro job {} for {} into folder {} (copies wait in {})",
            job.short(),
            job.ssid,
            job.folder,
            job.spool_dir.display()
        );
        if !job.storages.is_empty() {
            println!("  storages: {}", job.storages.join(", "));
        }
    }
    let job = if a.no_run {
        job
    } else {
        run_job(&mut engine, home, &job.id, progress)?
    };
    print(cli, &job, |j| {
        format!(
            "{}\n{}",
            j.line(),
            if j.state == GoproState::Confirmed {
                "Every file is stored and checked. It is safe to erase the camera."
            } else {
                "The background service carries on (varsto import jobs status)."
            }
        )
    })
}

pub(crate) fn describe_jobs(list: &[GoproJob], files: bool) -> String {
    if list.is_empty() {
        return "no GoPro jobs (varsto import gopro --ssid GP12345678)".into();
    }
    let mut out = Vec::new();
    for j in list {
        out.push(j.line());
        let c = j.counts();
        out.push(format!(
            "  {} listed: {} stored ({}), {} already in the vault, {} copied and waiting ({}), {} to copy\n  {}",
            c.listed,
            c.stored,
            fmt_bytes(c.stored_bytes),
            c.already_stored,
            c.downloaded,
            fmt_bytes(c.kept_bytes),
            c.pending,
            j.reuse_summary()
        ));
        for n in j.reuse_notes.iter().rev().take(3) {
            out.push(format!("  note: {n}"));
        }
        out.push(format!(
            "  camera {}, copies in {}",
            if j.base_url.as_deref().unwrap_or("").is_empty() {
                "at the address of this device's GoPro settings".to_string()
            } else {
                j.base_url.clone().unwrap_or_default()
            },
            j.spool_dir.display()
        ));
        if j.state == GoproState::Confirmed {
            out.push(format!(
                "  safe to erase the camera; {} file(s) were deleted from it, {} could be (varsto import jobs delete-from-camera {})",
                c.deleted_from_camera,
                j.deletable(),
                j.short()
            ));
        } else if !j.blockers.is_empty() {
            out.push(format!(
                "  not safe to erase yet: {}",
                j.blockers.join("; ")
            ));
        }
        if files {
            for f in &j.files {
                out.push(format!(
                    "  {} {} ({})",
                    match f.status {
                        GoproFileStatus::Pending => "to copy     ",
                        GoproFileStatus::Downloaded => "copied      ",
                        GoproFileStatus::Stored => "stored      ",
                        GoproFileStatus::AlreadyStored => "already held",
                    },
                    f.path,
                    fmt_bytes(f.size)
                ));
            }
        }
        for e in j.errors.iter().rev().take(3) {
            out.push(format!("  error: {}", e.text));
        }
    }
    out.join("\n")
}

/// Lines for `varsto status` (read without the passphrase): the jobs that are
/// not confirmed yet.
pub fn status_lines(home: &Path) -> Vec<String> {
    varsto_core::engine::gopro_jobs_at(home)
        .into_iter()
        .filter(|j| j.state != GoproState::Confirmed)
        .map(|j| j.line())
        .collect()
}
