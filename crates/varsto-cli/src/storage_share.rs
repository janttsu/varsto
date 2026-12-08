// SPDX-License-Identifier: AGPL-3.0-only
//! `varsto storage share | request | requests | approve | deny | cancel |
//! accept | decline`: giving an S3 storage to another device of the vault
//! (`varsto_core::storage_share`).
//!
//! Through the running service when there is one (its own copy of the
//! configuration takes the change at once), else the engine directly.
//! Nothing is released without the person typing the six words the asking
//! device shows: at the terminal, or with `--words` (as in `pair offer`).

use crate::{open_engine, print, service_call, Cli};
use anyhow::{anyhow, bail, Result};
use serde_json::{json, Value};
use std::path::Path;
use varsto_core::storage_share::{parse_valid, ShareInviteView, ShareOverview, ShareRequestView};

/// The one place that lists the subcommands of this file, for `main.rs`.
#[derive(clap::Subcommand)]
pub enum ShareCmd {
    /// Offer one of this device's S3 storages to another device of the vault.
    /// The other device must accept (`varsto storage accept`) and you then
    /// approve its request like any other. Nothing secret is published.
    Share {
        name: String,
        /// The device to offer it to (name or device id).
        #[arg(long)]
        to: String,
        /// How long the offer stays open: 30m (default), 2h, 1d (at most 24 h).
        #[arg(long)]
        valid: Option<String>,
    },
    /// Ask another device for the credentials of a storage this device lacks
    /// (listed as "not set up here"). The device you ask shows a request with
    /// six words, printed here and shown only on this device. Approve it on the
    /// other device by typing them there.
    Request {
        name: String,
        /// The device to ask; needed only when several have the storage.
        #[arg(long)]
        from: Option<String>,
        /// How long the request stays open: 30m (default), 2h, 1d (at most 24 h).
        #[arg(long)]
        valid: Option<String>,
        /// Ask for the current secret of a storage already set up here.
        #[arg(long)]
        refresh: bool,
        /// Wait until the storage was added or the request ended (exit code 1).
        #[arg(long)]
        wait: bool,
    },
    /// Requests waiting for you, requests you made, and storages offered.
    Requests {
        /// Include requests that ran out or were answered.
        #[arg(long)]
        all: bool,
    },
    /// Send a storage's credentials to the device that asked: asks you to
    /// type the six words that the asking device shows on its own screen. This
    /// device never shows or prints them.
    Approve {
        /// The request id (or at least 4 digits of it) from `storage requests`.
        id: String,
        /// The six words the asking device shows (asked for when left out).
        #[arg(long)]
        words: Option<String>,
    },
    /// Do not send. Nothing is published; the request runs out on the other device.
    Deny { id: String },
    /// Withdraw a request you made, or an offer you made.
    Cancel { id: String },
    /// Accept an offer another device made: asks that device for the storage.
    Accept {
        id: String,
        #[arg(long)]
        wait: bool,
    },
    /// Turn an offer down.
    Decline { id: String },
}

fn older(e: &anyhow::Error) -> bool {
    e.to_string().contains("answered 404")
}

/// Call the running service, or `None` when there is none (or it is older).
fn via_service(home: &Path, method: &str, path: &str, body: Value) -> Result<Option<Value>> {
    let Some(call) = service_call(home) else {
        return Ok(None);
    };
    match call(method, path, body) {
        Ok(v) => Ok(Some(v)),
        Err(e) if older(&e) => Ok(None),
        Err(e) => Err(e),
    }
}

fn overview(home: &Path, all: bool) -> Result<ShareOverview> {
    let path = if all {
        "/api/storage/share?all=1"
    } else {
        "/api/storage/share"
    };
    match via_service(home, "GET", path, Value::Null)? {
        Some(v) => Ok(serde_json::from_value(v)?),
        None => open_engine(home)?.storage_share_overview(all),
    }
}

fn minutes_left(expires: i64) -> i64 {
    ((expires - varsto_core::util::now_utc()).max(0) + 59) / 60
}

fn request_text(r: &ShareRequestView) -> String {
    let mut s = String::new();
    if r.direction == "incoming" {
        s += &format!(
            "{} asks for the credentials of {}{}   {} min left\n",
            r.device_name,
            r.storage,
            if r.kind.is_empty() {
                String::new()
            } else {
                format!(" ({}, {})", r.kind, r.detail)
            },
            minutes_left(r.expires_utc)
        );
        s += &format!("  id: {}", r.id);
        if r.state != "open" {
            s += &format!("   ({})", r.state);
        } else if !r.can_send {
            s += &format!("   cannot be sent: {}", r.reason);
        } else {
            s += &format!("   approve with `varsto storage approve {}`", &r.id[..8]);
        }
    } else {
        s += &format!(
            "you asked {} for {}   {} min left ({})\n",
            r.device_name,
            r.storage,
            minutes_left(r.expires_utc),
            r.state
        );
        s += &format!("  words: {}\n", r.words);
        s += &format!("  id: {}", r.id);
    }
    s
}

fn invite_text(i: &ShareInviteView) -> String {
    if i.direction == "incoming" {
        format!(
            "{} offers the storage {}   {} min left\n  id: {}   accept with `varsto storage accept {}`",
            i.device_name,
            i.storage,
            minutes_left(i.expires_utc),
            i.id,
            &i.id[..8]
        )
    } else {
        format!(
            "you offered {} to {}   {} min left ({})\n  id: {}",
            i.storage,
            i.device_name,
            minutes_left(i.expires_utc),
            i.state,
            i.id
        )
    }
}

fn overview_text(o: &ShareOverview) -> String {
    let mut parts: Vec<String> = Vec::new();
    parts.extend(o.requests.iter().map(request_text));
    parts.extend(o.invites.iter().map(invite_text));
    if parts.is_empty() {
        "no storage requests or offers".to_string()
    } else {
        parts.join("\n")
    }
}

fn lifetime(valid: &Option<String>) -> Result<Option<i64>> {
    valid.as_deref().map(parse_valid).transpose()
}

/// Whether `id` is no longer an open request of this device and `name` is a
/// storage here: the request was used. `Ok(false)` while it is open.
fn wait_for(home: &Path, id: &str, name: &str, secs: i64) -> Result<bool> {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(secs.max(1) as u64);
    let mut engine = if service_call(home).is_some() {
        None
    } else {
        Some(open_engine(home)?)
    };
    loop {
        if let Some(e) = engine.as_mut() {
            // Without a service nothing else reads the answer.
            let _ = e.pull_storage_grants();
            if e.storages().iter().any(|s| s.name() == name) {
                return Ok(true);
            }
        } else if let Some(v) = via_service(home, "GET", "/api/storage/known", Value::Null)? {
            let added = v.as_array().is_some_and(|l| {
                l.iter()
                    .any(|k| k["name"] == name && k["configured"] == true)
            });
            if added {
                return Ok(true);
            }
        }
        let open = overview(home, false)?
            .requests
            .iter()
            .any(|r| r.direction == "outgoing" && r.id == id);
        if !open || std::time::Instant::now() > deadline {
            return Ok(false);
        }
        std::thread::sleep(std::time::Duration::from_secs(2));
    }
}

pub fn run(cli: &Cli, home: &Path, cmd: &ShareCmd) -> Result<()> {
    match cmd {
        ShareCmd::Share { name, to, valid } => {
            let secs = lifetime(valid)?;
            let body = json!({"storage": name, "to": to, "valid_secs": secs});
            let v: ShareInviteView =
                match via_service(home, "POST", "/api/storage/share/invite", body)? {
                    Some(v) => serde_json::from_value(v)?,
                    None => open_engine(home)?.storage_invite(name, to, secs)?,
                };
            print(cli, &v, |i| {
                format!(
                    "Offered {} to {} (open {} minutes). On {}, accept it with `varsto storage accept {}` or on the Storages page; you then approve its request here.",
                    i.storage,
                    i.device_name,
                    minutes_left(i.expires_utc),
                    i.device_name,
                    &i.id[..8]
                )
            })
        }
        ShareCmd::Request {
            name,
            from,
            valid,
            refresh,
            wait,
        } => {
            let secs = lifetime(valid)?;
            let body =
                json!({"storage": name, "from": from, "valid_secs": secs, "refresh": refresh});
            let r: ShareRequestView =
                match via_service(home, "POST", "/api/storage/share/request", body)? {
                    Some(v) => serde_json::from_value(v)?,
                    None => {
                        open_engine(home)?.storage_request(name, from.as_deref(), secs, *refresh)?
                    }
                };
            print(cli, &r, |r| {
                format!(
                    "Asked {} for the credentials of {} (valid {} minutes).\nApprove it on {}, where its person must type these six words (shown only here):\n  {}",
                    r.device_name,
                    r.storage,
                    minutes_left(r.expires_utc),
                    r.device_name,
                    r.words
                )
            })?;
            if *wait {
                let left = r.expires_utc - varsto_core::util::now_utc();
                if wait_for(home, &r.id, &r.storage, left)? {
                    println!("{} was added from {}.", r.storage, r.device_name);
                } else {
                    eprintln!("The request ended without {} being added.", r.storage);
                    std::process::exit(1);
                }
            }
            Ok(())
        }
        ShareCmd::Requests { all } => {
            let o = overview(home, *all)?;
            print(cli, &o, overview_text)
        }
        ShareCmd::Approve { id, words } => {
            let o = overview(home, false)?;
            let mine: Vec<&ShareRequestView> = o
                .requests
                .iter()
                .filter(|r| r.direction == "incoming")
                .collect();
            let r = pick(&mine.iter().map(|r| r.id.as_str()).collect::<Vec<_>>(), id)
                .map(|i| mine[i])?;
            if !r.can_send {
                bail!(
                    "{} cannot be sent to {}: {}",
                    r.storage,
                    r.device_name,
                    if r.reason.is_empty() {
                        &r.state
                    } else {
                        &r.reason
                    }
                );
            }
            eprintln!(
                "{} asks for the credentials of {} ({}, {}).\n{} will be able to read, write and delete on {} until you replace the credentials at the storage provider.",
                r.device_name, r.storage, r.kind, r.detail, r.device_name, r.storage
            );
            let typed = match words {
                Some(w) => w.clone(),
                None => crate::ask_line("Type the six words the asking device shows: ")?,
            };
            // The typed words go to the service or the engine, which compares
            // them with the request's words; this side never learns the expected ones.
            let body = json!({"id": r.id, "approve": true, "words": typed});
            let done: ShareRequestView =
                match via_service(home, "POST", "/api/storage/share/answer", body)? {
                    Some(v) => serde_json::from_value(v)?,
                    None => open_engine(home)?.storage_approve(&r.id, &typed)?,
                };
            print(cli, &done, |d| {
                format!("Sent {} to {}.", d.storage, d.device_name)
            })
        }
        ShareCmd::Deny { id } => {
            let body = json!({"id": id, "approve": false});
            let done: ShareRequestView =
                match via_service(home, "POST", "/api/storage/share/answer", body)? {
                    Some(v) => serde_json::from_value(v)?,
                    None => open_engine(home)?.storage_deny(id)?,
                };
            print(cli, &done, |d| {
                format!(
                    "Declined: {} gets nothing; its request runs out.",
                    d.device_name
                )
            })
        }
        ShareCmd::Cancel { id } => {
            let o = overview(home, false)?;
            let is_invite = o
                .invites
                .iter()
                .any(|i| i.direction == "outgoing" && i.id.starts_with(&id.to_lowercase()));
            let is_request = o
                .requests
                .iter()
                .any(|r| r.direction == "outgoing" && r.id.starts_with(&id.to_lowercase()));
            if is_invite && !is_request {
                let body = json!({"id": id});
                if via_service(home, "POST", "/api/storage/share/invite/cancel", body)?.is_none() {
                    open_engine(home)?.storage_invite_cancel(id)?;
                }
                println!("Offer withdrawn.");
            } else {
                let body = json!({"id": id});
                if via_service(home, "POST", "/api/storage/share/request/cancel", body)?.is_none() {
                    open_engine(home)?.storage_request_cancel(id)?;
                }
                println!("Request withdrawn.");
            }
            Ok(())
        }
        ShareCmd::Accept { id, wait } => {
            let body = json!({"id": id});
            let r: ShareRequestView =
                match via_service(home, "POST", "/api/storage/share/invite/accept", body)? {
                    Some(v) => serde_json::from_value(v)?,
                    None => open_engine(home)?.storage_invite_accept(id)?,
                };
            print(cli, &r, |r| {
                format!(
                    "Asked {} for {}. Approve it on {}, where its person must type these six words (shown only here):\n  {}",
                    r.device_name, r.storage, r.device_name, r.words
                )
            })?;
            if *wait {
                let left = r.expires_utc - varsto_core::util::now_utc();
                if wait_for(home, &r.id, &r.storage, left)? {
                    println!("{} was added from {}.", r.storage, r.device_name);
                } else {
                    eprintln!("The request ended without {} being added.", r.storage);
                    std::process::exit(1);
                }
            }
            Ok(())
        }
        ShareCmd::Decline { id } => {
            if via_service(
                home,
                "POST",
                "/api/storage/share/invite/decline",
                json!({"id": id}),
            )?
            .is_none()
            {
                open_engine(home)?.storage_invite_decline(id)?;
            }
            println!("Offer turned down.");
            Ok(())
        }
    }
}

/// One of `ids` by exact match or a unique prefix of at least 4 digits.
fn pick(ids: &[&str], id: &str) -> Result<usize> {
    let id = id.trim().to_lowercase();
    if let Some(i) = ids.iter().position(|x| *x == id) {
        return Ok(i);
    }
    if id.len() < 4 {
        return Err(anyhow!(
            "give at least 4 digits of the request id (see `varsto storage requests`)"
        ));
    }
    let hits: Vec<usize> = ids
        .iter()
        .enumerate()
        .filter(|(_, x)| x.starts_with(&id))
        .map(|(i, _)| i)
        .collect();
    match hits.as_slice() {
        [i] => Ok(*i),
        [] => Err(anyhow!("no open request {id} waits for you")),
        _ => Err(anyhow!(
            "several requests start with {id}: give more digits"
        )),
    }
}
