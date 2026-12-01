// SPDX-License-Identifier: AGPL-3.0-only
//! `varsto import jobs`: the torrent, YouTube and GoPro imports of this device on
//! the command line. The list and the Import page's API are in
//! `import_jobs` (shared with the mobile apps).

use crate::import_jobs::{all_jobs, find, job_rows, JobRef};
use crate::torrent::RpcArgs;
use crate::{print, Cli};
use anyhow::{bail, Result};
use clap::Subcommand;
use std::path::Path;
use varsto_core::transmission::Rpc;
use varsto_core::Engine;

/// `varsto import jobs`: the torrent, YouTube and GoPro imports of this device.
#[derive(Subcommand)]
pub enum JobsCmd {
    /// Every import job of this device (torrents and YouTube), one line
    /// each with its kind.
    List,
    /// A job's state, files or videos and errors (every job without a name).
    Status {
        job: Option<String>,
        /// List every video of a YouTube job, or every file of a GoPro job,
        /// with its state.
        #[arg(long)]
        videos: bool,
    },
    /// Work on a job in this terminal: a torrent job until it is complete
    /// (download a batch, import it, remove it from the disk, the next
    /// batch), a YouTube job until it waits (for space, the policy, a retry,
    /// the next listing). Without a job: every YouTube job until it waits
    /// and one step of every torrent job. Stop with Ctrl-C; running it again
    /// carries on.
    Run {
        job: Option<String>,
        /// Seconds between the steps of a torrent job.
        #[arg(long, default_value_t = 5)]
        interval: u64,
        /// One step only.
        #[arg(long)]
        once: bool,
        /// YouTube: try failed and given-up videos again now, and list again.
        /// GoPro: ask the camera again at once.
        #[arg(long)]
        retry_failed: bool,
        #[command(flatten)]
        rpc: RpcArgs,
    },
    /// Stop a job's downloads; the job stays.
    Pause {
        job: String,
        #[command(flatten)]
        rpc: RpcArgs,
    },
    /// Carry on (YouTube: videos that were given up are tried again).
    Resume {
        job: String,
        #[command(flatten)]
        rpc: RpcArgs,
    },
    /// Look for import requests of other devices now, make the jobs asked
    /// of this device and publish what this device asked for and runs. The
    /// background service does this after every sync.
    Pickup,
    /// The computers of this vault that publish that they can run imports
    /// (`import youtube --on NAME`, `import torrent --on NAME`).
    Runners,
    /// GoPro: delete the copied files from the camera, once the job says it
    /// is safe to erase it (every file stored and checked). Only files that
    /// are still what was copied (name, size, time) are deleted.
    #[command(name = "delete-from-camera")]
    DeleteFromCamera { job: String },
    /// Forget a job. The folder stays; files in the download directory that
    /// were not stored yet stay there too.
    Remove {
        job: String,
        /// Torrent: leave the torrent in transmission.
        #[arg(long)]
        keep_in_transmission: bool,
        #[command(flatten)]
        rpc: RpcArgs,
    },
}

fn describe(job: &JobRef, videos: bool) -> String {
    match job {
        JobRef::Torrent(j) => crate::torrent::describe(j),
        JobRef::Youtube(j) => crate::youtube::describe_jobs(std::slice::from_ref(j), videos),
        JobRef::Gopro(j) => crate::gopro::describe_jobs(std::slice::from_ref(j), videos),
    }
}

/// `varsto import jobs ...`.
pub fn jobs(cli: &Cli, home: &Path, cmd: &JobsCmd) -> Result<()> {
    match cmd {
        JobsCmd::Runners => runners(cli, home),
        JobsCmd::Pickup => {
            let mut engine = Engine::open(home, &crate::passphrase()?)?;
            let _ = engine.refresh_devices();
            let r = crate::import_remote::round(&mut engine, home)?;
            print(cli, &r, |r| {
                format!(
                    "{} job(s) started here for other devices, {} refused, {} request(s) of this device answered",
                    r.started, r.refused, r.answered
                )
            })
        }
        JobsCmd::List => {
            let mut rows = job_rows(home);
            let remote = crate::import_remote::remote_rows(home);
            let mut lines: Vec<String> = all_jobs(home).iter().map(JobRef::line).collect();
            lines.extend(remote.iter().map(crate::import_remote::describe_row));
            rows.extend(remote);
            print(cli, &rows, |_| {
                if lines.is_empty() {
                    "no import jobs (varsto import torrent ..., varsto import youtube ..., varsto import gopro ...)".into()
                } else {
                    lines.join("\n")
                }
            })
        }
        JobsCmd::Status { job, videos } => match job {
            Some(k) => {
                let j = find(home, k)?;
                let text = describe(&j, *videos);
                print(cli, &j.value()?, |_| text)
            }
            None => {
                let list = all_jobs(home);
                let values = list.iter().map(JobRef::value).collect::<Result<Vec<_>>>()?;
                let text = if list.is_empty() {
                    "no import jobs (varsto import torrent ..., varsto import youtube ..., varsto import gopro ...)"
                        .to_string()
                } else {
                    list.iter()
                        .map(|j| describe(j, *videos))
                        .collect::<Vec<_>>()
                        .join("\n\n")
                };
                print(cli, &values, |_| text)
            }
        },
        JobsCmd::Run {
            job,
            interval,
            once,
            retry_failed,
            rpc,
        } => {
            let mut engine = Engine::open(home, &crate::passphrase()?)?;
            match job {
                Some(k) => {
                    let after = run_one(
                        cli,
                        home,
                        &mut engine,
                        find(home, k)?,
                        *interval,
                        *once,
                        *retry_failed,
                        rpc,
                    )?;
                    let text = describe(&after, false);
                    print(cli, &after.value()?, |_| text)
                }
                None => {
                    let mut out = Vec::new();
                    for j in engine.youtube_to_run() {
                        out.push(run_one(
                            cli,
                            home,
                            &mut engine,
                            JobRef::Youtube(j),
                            *interval,
                            true,
                            *retry_failed,
                            rpc,
                        )?);
                    }
                    for j in engine.gopro_to_run() {
                        out.push(run_one(
                            cli,
                            home,
                            &mut engine,
                            JobRef::Gopro(j),
                            *interval,
                            true,
                            *retry_failed,
                            rpc,
                        )?);
                    }
                    if cfg!(target_os = "linux") {
                        for j in engine.torrents_to_run() {
                            out.push(run_one(
                                cli,
                                home,
                                &mut engine,
                                JobRef::Torrent(j),
                                *interval,
                                true,
                                false,
                                rpc,
                            )?);
                        }
                    }
                    let values = out.iter().map(JobRef::value).collect::<Result<Vec<_>>>()?;
                    let text = if out.is_empty() {
                        "no import job to run".to_string()
                    } else {
                        out.iter().map(JobRef::line).collect::<Vec<_>>().join("\n")
                    };
                    print(cli, &values, |_| text)
                }
            }
        }
        JobsCmd::Pause { job, rpc } | JobsCmd::Resume { job, rpc } => {
            let paused = matches!(cmd, JobsCmd::Pause { .. });
            let j = find(home, job)?;
            let mut engine = Engine::open(home, &crate::passphrase()?)?;
            let after = match j {
                JobRef::Torrent(j) => {
                    crate::torrent::linux_only()?;
                    let client = Rpc::new(engine.torrent_rpc(&j, &rpc.given()));
                    JobRef::Torrent(engine.torrent_set_paused(&j.hash, paused, &client)?)
                }
                JobRef::Youtube(j) => JobRef::Youtube(engine.youtube_set_paused(&j.id, paused)?),
                JobRef::Gopro(j) => JobRef::Gopro(engine.gopro_set_paused(&j.id, paused)?),
            };
            let text = after.line();
            print(cli, &after.value()?, |_| text)
        }
        JobsCmd::DeleteFromCamera { job } => {
            let JobRef::Gopro(j) = find(home, job)? else {
                bail!("only a GoPro job can delete from a camera");
            };
            let mut engine = Engine::open(home, &crate::passphrase()?)?;
            engine.gopro_request_delete(&j.id)?;
            let after = crate::gopro::run_job(&mut engine, home, &j.id, !cli.json)?;
            let text = format!(
                "{}\n{} file(s) deleted from the camera so far.",
                after.line(),
                after.counts().deleted_from_camera
            );
            print(cli, &JobRef::Gopro(after).value()?, |_| text)
        }
        JobsCmd::Remove {
            job,
            keep_in_transmission,
            rpc,
        } => {
            if job.starts_with("remote:") {
                return remove(cli, home, job);
            }
            let j = find(home, job)?;
            let mut engine = Engine::open(home, &crate::passphrase()?)?;
            match j {
                JobRef::Torrent(j) => {
                    crate::torrent::linux_only()?;
                    let client = Rpc::new(engine.torrent_rpc(&j, &rpc.given()));
                    let j = engine.torrent_remove(&j.hash, *keep_in_transmission, Some(&client))?;
                    let left = std::fs::read_dir(&j.download_dir)
                        .map(|d| d.count())
                        .unwrap_or(0);
                    let text = format!(
                        "removed torrent job {} ({}); folder {} stays{}{}",
                        j.short(),
                        j.name,
                        j.folder,
                        if *keep_in_transmission {
                            "; the torrent stays in transmission"
                        } else {
                            ""
                        },
                        if left > 0 {
                            format!(
                                "; {} holds files that were not stored yet",
                                j.download_dir.display()
                            )
                        } else {
                            String::new()
                        }
                    );
                    print(cli, &JobRef::Torrent(j).value()?, |_| text)
                }
                JobRef::Gopro(j) => {
                    if *keep_in_transmission {
                        bail!("--keep-in-transmission is for torrent jobs");
                    }
                    let j = engine.gopro_remove(&j.id)?;
                    let mut text = format!(
                        "GoPro job {} removed; folder {} keeps its files; nothing was changed on the camera.",
                        j.short(),
                        j.folder
                    );
                    if j.spool_dir.exists() {
                        text += &format!(
                            "\nFiles not stored yet stay in {} (remove them yourself when you no longer need them).",
                            j.spool_dir.display()
                        );
                    }
                    print(cli, &JobRef::Gopro(j).value()?, |_| text)
                }
                JobRef::Youtube(j) => {
                    if *keep_in_transmission {
                        bail!("--keep-in-transmission is for torrent jobs");
                    }
                    let j = engine.youtube_remove(&j.id)?;
                    let mut text = format!(
                        "YouTube job {} removed; folder {} keeps its videos.",
                        j.short(),
                        j.folder
                    );
                    if j.spool_dir.exists() {
                        text += &format!(
                            "\nFiles not stored yet stay in {} (remove them yourself when you no longer need them).",
                            j.spool_dir.display()
                        );
                    }
                    print(cli, &JobRef::Youtube(j).value()?, |_| text)
                }
            }
        }
    }
}

/// Work on one job in this terminal (see [`JobsCmd::Run`]).
#[allow(clippy::too_many_arguments)]
fn run_one(
    cli: &Cli,
    home: &Path,
    engine: &mut Engine,
    job: JobRef,
    interval: u64,
    once: bool,
    retry_failed: bool,
    rpc: &RpcArgs,
) -> Result<JobRef> {
    match job {
        JobRef::Torrent(j) => {
            crate::torrent::linux_only()?;
            let client = Rpc::new(engine.torrent_rpc(&j, &rpc.given()));
            let after = crate::torrent::drive(cli, home, engine, &j.hash, &client, interval, once)?;
            Ok(JobRef::Torrent(after))
        }
        JobRef::Youtube(j) => {
            if retry_failed {
                engine.youtube_retry_failed(&j.id)?;
            }
            let after = crate::youtube::run_job(engine, home, &j.id, !cli.json)?;
            Ok(JobRef::Youtube(after))
        }
        JobRef::Gopro(j) => {
            if retry_failed {
                engine.gopro_retry(&j.id)?;
            }
            let after = crate::gopro::run_job(engine, home, &j.id, !cli.json)?;
            Ok(JobRef::Gopro(after))
        }
    }
}

// ----- remote-run imports (`import_remote`) ----------------------------------------

/// `--on DEVICE`: queue the request and say so.
pub fn queue(cli: &crate::Cli, home: &Path, spec: varsto_core::engine::RequestSpec) -> Result<()> {
    let mut engine = Engine::open(home, &crate::passphrase()?)?;
    let req = engine.import_request_queue(spec)?;
    let mut shown = req.clone();
    shown.torrent_b64 = if shown.torrent_b64.is_empty() {
        String::new()
    } else {
        "(the .torrent file)".into()
    };
    crate::print(cli, &shown, |r| {
        format!(
            "{} will import {} for this device: request {} is queued.\nIt picks the request up at its next sync; `varsto import jobs list` shows how it goes.",
            r.target_name,
            r.title(),
            &r.id[..8]
        )
    })
}

/// `varsto import jobs runners`.
pub fn runners(cli: &crate::Cli, home: &Path) -> Result<()> {
    let mut engine = Engine::open(home, &crate::passphrase()?)?;
    let list = engine.import_runners()?;
    let now = varsto_core::util::now_utc();
    crate::print(cli, &list, |l| {
        if l.is_empty() {
            return "no other device of this vault publishes that it can run imports".into();
        }
        l.iter()
            .map(|r| {
                let what: Vec<&str> = [
                    r.info
                        .can_run(varsto_core::import_remote::KIND_YOUTUBE)
                        .then_some("YouTube"),
                    r.info
                        .can_run(varsto_core::import_remote::KIND_TORRENT)
                        .then_some("torrents"),
                ]
                .into_iter()
                .flatten()
                .collect();
                format!(
                    "{}: {}; {} free{}",
                    r.name,
                    if what.is_empty() {
                        "runs nothing now (yt-dlp or transmission-daemon not found)".to_string()
                    } else {
                        what.join(", ")
                    },
                    varsto_core::util::human_bytes(r.info.free_bytes),
                    if now - r.updated_utc > crate::import_remote::STALE_SECS {
                        " (not heard from for a week)"
                    } else {
                        ""
                    }
                )
            })
            .collect::<Vec<_>>()
            .join("\n")
    })
}

/// `varsto import jobs remove remote:<id>`.
pub fn remove(cli: &crate::Cli, home: &Path, id: &str) -> Result<()> {
    let mut engine = Engine::open(home, &crate::passphrase()?)?;
    engine.import_request_remove(id)?;
    crate::print(cli, &serde_json::json!({"removed": id}), |_| {
        format!("{id} is off the list; a job already made stays on the other device")
    })
}
