// SPDX-License-Identifier: AGPL-3.0-only
//! `varsto contact` and `varsto letter`: letters to any other Varsto user
//! (spec 93, `docs/api-letters.md`). Every command is one call of the letter
//! API: through the running service, or, when none runs, directly on this
//! device's letterbox (the vault is unlocked only when a command needs its
//! keys). With `--json` the answer is the API's JSON, unchanged.

use crate::{backup, print, service_call, Cli};
use anyhow::{anyhow, Context, Result};
use clap::Subcommand;
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use varsto_core::letterapi::{self, Hooks};
use varsto_core::letterbox::{
    CardView, ContactView, Identity, LetterView, Letterbox, QuarantineView,
};

/// `varsto contact`: people this device can write to.
#[derive(Subcommand)]
pub enum ContactCmd {
    /// Your own contact card: the short code (and a QR code) to give to
    /// someone who should be able to write to you, with the six words to
    /// read out when you hand it over.
    Card {
        /// The name shown on the card (kept; the device's name until set).
        #[arg(long)]
        name: Option<String>,
        /// Also print the card as a QR code in the terminal.
        #[arg(long)]
        qr: bool,
    },
    /// Add someone from their short code (`vcc1....`) or `varsto://contact`
    /// link. The card is fetched and checked against the code; the contact
    /// starts unverified.
    Add {
        code: String,
        /// A name of your own for them (default: the name on their card).
        #[arg(long)]
        name: Option<String>,
    },
    /// Mark a contact verified after comparing the six words with them out
    /// of band: give the words they read out with --words, or confirm that
    /// the words shown by `contact list` matched with --yes.
    Verify {
        contact: String,
        #[arg(long)]
        words: Option<String>,
        #[arg(long)]
        yes: bool,
    },
    /// Contacts, their state (unverified or verified) and the six words of
    /// the card kept.
    List,
    /// Give a contact another name on this device.
    Rename { contact: String, name: String },
    /// Remove a contact; letters queued for them are dropped, letters you
    /// already hold stay.
    Remove { contact: String },
}

/// `varsto letter`: send, read and manage letters.
#[derive(Subcommand)]
pub enum LetterCmd {
    /// Write a letter to a contact: --text, or --from-file (`-` reads
    /// standard input). Plain text by default; --format rich takes a small
    /// HTML subset (bold, italic, lists, links, headings, quotes), which the
    /// receiver sanitises again. The letter is queued and delivered by the
    /// next cycle (a command run without a service delivers at once).
    Send {
        #[arg(long)]
        to: String,
        #[arg(
            long,
            conflicts_with = "from_file",
            required_unless_present = "from_file"
        )]
        text: Option<String>,
        #[arg(long)]
        from_file: Option<PathBuf>,
        /// `plain` (default) or `rich`.
        #[arg(long, default_value = "plain")]
        format: String,
    },
    /// Letters, newest first. Without options: everything except what waits
    /// in quarantine.
    List {
        /// Only letters you sent.
        #[arg(long, conflicts_with = "inbox")]
        sent: bool,
        /// Only letters you received.
        #[arg(long)]
        inbox: bool,
        /// Only unread ones.
        #[arg(long)]
        unread: bool,
        /// Only letters with this contact (name or id).
        #[arg(long)]
        contact: Option<String>,
    },
    /// One letter by its id or a unique prefix of at least four digits;
    /// opening it marks it read (unless --keep-unread).
    Read {
        id: String,
        #[arg(long)]
        keep_unread: bool,
    },
    /// Delete a letter from this device.
    Delete { id: String },
    /// Mark a received letter read.
    MarkRead { id: String },
    /// Mark a received letter unread.
    MarkUnread { id: String },
    /// Strangers' first contacts, and letters held by the policy.
    Quarantine {
        #[command(subcommand)]
        cmd: QuarantineCmd,
    },
    /// Who may reach your inbox: `contacts` (default; a stranger waits in
    /// quarantine), `quarantine` (every letter waits until you accept it)
    /// or `nobody`. Without a value, shows the setting.
    Policy { value: Option<String> },
    /// Deliver what is queued and pick up what arrived, now.
    Sync {
        /// Put everything again, even what was put lately.
        #[arg(long)]
        force: bool,
    },
    /// Wait until something new arrives (a letter, or an intro in
    /// quarantine), then print it and exit with status 0; exit status 2 on
    /// time-out.
    Wait {
        /// Seconds to wait (the service holds a call for at most 60).
        #[arg(long, default_value_t = 30)]
        timeout: u64,
        /// Count of arrivals already seen (from a previous `wait` or
        /// `policy`); default: now.
        #[arg(long)]
        since: Option<u64>,
    },
}

#[derive(Subcommand)]
pub enum QuarantineCmd {
    /// What waits.
    List,
    /// Accept a stranger (they become an unverified contact; their letters
    /// are then picked up) or a held letter.
    Accept { id: String },
    /// Drop it.
    Drop { id: String },
    /// Keep it: a full quarantine never pushes it out (`--off` undoes it).
    Keep {
        id: String,
        #[arg(long)]
        off: bool,
    },
}

/// Hooks for a command run without a service: the vault is opened (and its
/// passphrase asked for) only when a call needs this device's keys.
struct Direct {
    home: PathBuf,
    id: std::sync::OnceLock<Arc<Identity>>,
}

impl Hooks for Direct {
    fn identity(&self) -> Result<Arc<Identity>> {
        if let Some(i) = self.id.get() {
            return Ok(i.clone());
        }
        let engine = crate::open_engine(&self.home)?;
        let id = Arc::new(engine.letter_identity()?);
        let _ = self.id.set(id.clone());
        Ok(id)
    }
}

/// One API call: through the service when it runs, else directly.
fn call(home: &Path, method: &str, path: &str, query: &str, body: Value) -> Result<Value> {
    let with_query = if query.is_empty() {
        path.to_string()
    } else {
        format!("{path}?{query}")
    };
    if let Some(call) = service_call(home) {
        match call(method, &with_query, body.clone()) {
            // A service from before letters answers 404.
            Err(e) if e.to_string().contains("answered 404") => {}
            other => return other,
        }
    }
    let hooks = Direct {
        home: home.to_path_buf(),
        id: std::sync::OnceLock::new(),
    };
    let lb = Letterbox::open(home);
    let v = letterapi::handle(
        &lb,
        &hooks,
        method,
        path,
        query,
        &body,
        varsto_core::util::now_utc(),
    )?;
    // Without a service nobody delivers in the background: do it now, when
    // the call queued or accepted something.
    let delivers = method == "POST"
        && matches!(
            path,
            "/api/letters" | "/api/letters/quarantine/accept" | "/api/contacts"
        );
    if delivers {
        if let Ok(id) = hooks.identity() {
            let rep = lb.cycle(&id, varsto_core::util::now_utc(), false);
            for e in rep.errors.iter().take(3) {
                eprintln!("note: {}", clean_line(e));
            }
        }
    }
    Ok(v)
}

fn q(pairs: &[(&str, &str)]) -> String {
    pairs
        .iter()
        .map(|(k, v)| format!("{k}={}", crate::urlencode(v)))
        .collect::<Vec<_>>()
        .join("&")
}

fn typed<T: serde::de::DeserializeOwned>(v: Value) -> Result<T> {
    serde_json::from_value(v).context("unexpected answer")
}

/// Text from another person for a terminal: control characters (escape
/// sequences, carriage returns, the C1 range) become `?`, newlines and tabs
/// stay. Applied to every name and letter text the commands print as text
/// (`--json` output is escaped by the JSON itself).
pub(crate) fn clean(s: &str) -> String {
    s.chars()
        .map(|c| {
            if c == '\n' || c == '\t' || !c.is_control() {
                c
            } else {
                '?'
            }
        })
        .collect()
}

/// As [`clean`], on one line: newlines and tabs become spaces. For a note
/// or a log line, where a second line could pass for a line of the
/// program's own.
pub(crate) fn clean_line(s: &str) -> String {
    clean(s).replace(['\n', '\t'], " ")
}

fn contact_line(c: &ContactView) -> String {
    format!(
        "{:<20} {:<10} {}\n{:<20} words: {}",
        clean(&c.name),
        c.state,
        c.id,
        "",
        c.words
    ) + &match (&c.card_changed, c.intro.as_str()) {
        (Some(w), _) => format!("\n{:<20} CARD CHANGED, new words: {w} (verify again)", ""),
        (None, "pending") if !c.intro_error.is_empty() => format!(
            "\n{:<20} first letter waits: {}",
            "",
            why_text(&c.intro_error, c.intro_next_try_utc)
        ),
        (None, "pending") => format!("\n{:<20} first letter not confirmed yet", ""),
        _ => String::new(),
    }
}

/// A refusal the API reports (`last_error`) in words, with the time of
/// the next try.
fn why_text(e: &str, next_try_utc: i64) -> String {
    let what = match e {
        "full" => "the server has no room right now".to_string(),
        "rate_limited" => "the server asked to slow down".to_string(),
        "unreachable" => "the server could not be reached".to_string(),
        "broken_answer" => "the server's answer broke off".to_string(),
        other => format!("the server refused it ({})", clean(other)),
    };
    let left = next_try_utc - varsto_core::util::now_utc();
    if next_try_utc == 0 {
        what
    } else if left <= 60 {
        format!("{what}; next try within a minute")
    } else {
        format!("{what}; next try in about {} min", (left + 59) / 60)
    }
}

fn card_text(c: &CardView) -> String {
    format!(
        "{}  ({} device{}, card {} on {})\n\ncode:  {}\nlink:  {}\nwords: {}\n\nGive the code (or the link, or the QR code) to the person who should write to you, and read the six words out to them: they compare them with what their Varsto shows.{}",
        clean(&c.name),
        c.devices,
        if c.devices == 1 { "" } else { "s" },
        c.serial,
        c.url,
        c.code,
        c.link,
        c.words,
        if !c.last_error.is_empty() {
            format!(
                "\n\n(The card {}: {}. `varsto letter sync --force` tries now.)",
                if c.published { "could not be renewed on the server" } else { "is NOT on the server yet" },
                why_text(&c.last_error, c.next_try_utc)
            )
        } else if c.published {
            String::new()
        } else {
            "\n\n(The card is put on the server by the next cycle: `varsto letter sync`.)".to_string()
        }
    )
}

fn letter_line(l: &LetterView) -> String {
    let who = if l.place == "sent" { "to" } else { "from" };
    let mut extra = String::new();
    if l.unread {
        extra.push_str("  new");
    }
    if !l.last_error.is_empty() {
        extra.push_str(&format!(
            "  ({}: {})",
            l.status,
            why_text(&l.last_error, l.next_try_utc)
        ));
    } else if !l.status.is_empty() && l.status != "delivered" {
        extra.push_str(&format!("  ({})", l.status));
    }
    format!(
        "{}  {:<5} {} {:<16}  {}{extra}",
        &l.id[..8.min(l.id.len())],
        l.place,
        who,
        clean(&l.contact_name),
        backup::fmt_utc(l.sent_utc)
    )
}

fn letter_full(l: &LetterView) -> String {
    format!(
        "{}  {}  {} {}  {}{}\n\n{}",
        l.place,
        backup::fmt_utc(l.sent_utc),
        if l.place == "sent" { "to" } else { "from" },
        clean(&l.contact_name),
        l.id,
        if l.format == varsto_core::messages::FORMAT_RICH {
            "  (formatted)"
        } else {
            ""
        },
        clean(&l.text)
    )
}

fn quarantine_line(e: &QuarantineView) -> String {
    let head = format!(
        "{}  {:<6} {:<16} {}",
        &e.id[..8.min(e.id.len())],
        e.kind,
        format!("{} (unverified name)", clean(&e.name)),
        backup::fmt_utc(e.received_utc)
    );
    if e.text.trim().is_empty() {
        head
    } else {
        let preview: String = clean(&e.text)
            .lines()
            .take(3)
            .collect::<Vec<_>>()
            .join(" / ");
        format!("{head}\n    {preview}")
    }
}

fn list_or_none<T>(items: &[T], none: &str, line: impl Fn(&T) -> String) -> String {
    if items.is_empty() {
        none.to_string()
    } else {
        items.iter().map(line).collect::<Vec<_>>().join("\n")
    }
}

pub fn run_contact(cli: &Cli, home: &Path, cmd: &ContactCmd) -> Result<()> {
    match cmd {
        ContactCmd::Card { name, qr } => {
            if let Some(n) = name {
                call(home, "POST", "/api/contacts/card", "", json!({"name": n}))?;
            }
            let v = call(home, "GET", "/api/contacts/card", "", Value::Null)?;
            let card: CardView = typed(v.clone())?;
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&v)?);
            } else {
                println!("{}", card_text(&card));
                if *qr {
                    println!("{}", varsto_core::qr::to_terminal(&card.link, true)?);
                }
            }
        }
        ContactCmd::Add { code, name } => {
            let v = call(
                home,
                "POST",
                "/api/contacts",
                "",
                json!({"code": code, "name": name}),
            )?;
            let c: ContactView = typed(v)?;
            print(cli, &c, |c| {
                format!(
                    "added {} (unverified)\nwords: {}\nCompare these six words with {} out of band, then `varsto contact verify {}`.",
                    clean(&c.name), c.words, clean(&c.name), clean(&c.name)
                )
            })?;
        }
        ContactCmd::Verify {
            contact,
            words,
            yes,
        } => {
            let v = call(
                home,
                "POST",
                "/api/contacts/verify",
                "",
                json!({"contact": contact, "words": words, "confirmed": yes}),
            )?;
            let c: ContactView = typed(v)?;
            print(cli, &c, |c| format!("{} is {}", clean(&c.name), c.state))?;
        }
        ContactCmd::List => {
            let v: Vec<ContactView> = typed(call(home, "GET", "/api/contacts", "", Value::Null)?)?;
            print(cli, &v, |v| {
                list_or_none(
                    v,
                    "no contacts yet: `varsto contact add <code>`",
                    contact_line,
                )
            })?;
        }
        ContactCmd::Rename { contact, name } => {
            let v = call(
                home,
                "POST",
                "/api/contacts/rename",
                "",
                json!({"contact": contact, "name": name}),
            )?;
            let c: ContactView = typed(v)?;
            print(cli, &c, |c| format!("renamed to {}", clean(&c.name)))?;
        }
        ContactCmd::Remove { contact } => {
            let v = call(
                home,
                "POST",
                "/api/contacts/remove",
                "",
                json!({"contact": contact}),
            )?;
            let c: ContactView = typed(v)?;
            print(cli, &c, |c| format!("removed {}", clean(&c.name)))?;
        }
    }
    Ok(())
}

pub fn run_letter(cli: &Cli, home: &Path, cmd: &LetterCmd) -> Result<()> {
    match cmd {
        LetterCmd::Send {
            to,
            text,
            from_file,
            format,
        } => {
            let text = crate::letter_input(text.as_deref(), from_file.as_deref())?;
            let v = call(
                home,
                "POST",
                "/api/letters",
                "",
                json!({"to": to, "text": text, "format": format}),
            )?;
            let l: LetterView = typed(v)?;
            print(cli, &l, |l| {
                format!(
                    "queued {} to {} ({})",
                    &l.id[..8],
                    clean(&l.contact_name),
                    l.status
                )
            })?;
        }
        LetterCmd::List {
            sent,
            inbox,
            unread,
            contact,
        } => {
            let place = if *sent {
                "sent"
            } else if *inbox {
                "inbox"
            } else {
                "all"
            };
            let mut query = vec![("place", place)];
            if *unread {
                query.push(("unread", "1"));
            }
            if let Some(c) = contact {
                query.push(("contact", c));
            }
            let mut v: Vec<LetterView> =
                typed(call(home, "GET", "/api/letters", &q(&query), Value::Null)?)?;
            if place == "all" {
                v.retain(|l| l.place != "held");
            }
            print(cli, &v, |v| list_or_none(v, "no letters", letter_line))?;
        }
        LetterCmd::Read { id, keep_unread } => {
            let mark = if *keep_unread { "0" } else { "1" };
            let v = call(
                home,
                "GET",
                "/api/letters/get",
                &q(&[("id", id), ("mark_read", mark)]),
                Value::Null,
            )?;
            let l: LetterView = typed(v)?;
            print(cli, &l, letter_full)?;
        }
        LetterCmd::Delete { id } => {
            let l: LetterView = typed(call(
                home,
                "POST",
                "/api/letters/delete",
                "",
                json!({"id": id}),
            )?)?;
            print(cli, &l, |l| format!("deleted {}", l.id))?;
        }
        LetterCmd::MarkRead { id } => {
            let l: LetterView = typed(call(
                home,
                "POST",
                "/api/letters/read",
                "",
                json!({"id": id}),
            )?)?;
            print(cli, &l, |l| format!("{} is read", &l.id[..8]))?;
        }
        LetterCmd::MarkUnread { id } => {
            let l: LetterView = typed(call(
                home,
                "POST",
                "/api/letters/unread",
                "",
                json!({"id": id}),
            )?)?;
            print(cli, &l, |l| format!("{} is unread", &l.id[..8]))?;
        }
        LetterCmd::Quarantine { cmd } => match cmd {
            QuarantineCmd::List => {
                let v: Vec<QuarantineView> = typed(call(
                    home,
                    "GET",
                    "/api/letters/quarantine",
                    "",
                    Value::Null,
                )?)?;
                print(cli, &v, |v| {
                    list_or_none(v, "nothing in quarantine", quarantine_line)
                })?;
            }
            QuarantineCmd::Accept { id } => {
                let v = call(
                    home,
                    "POST",
                    "/api/letters/quarantine/accept",
                    "",
                    json!({"id": id}),
                )?;
                print(cli, &v, |_| {
                    "accepted: they are an unverified contact now; compare the six words with `varsto contact list`".to_string()
                })?;
            }
            QuarantineCmd::Keep { id, off } => {
                let v = call(
                    home,
                    "POST",
                    "/api/letters/quarantine/keep",
                    "",
                    json!({"id": id, "keep": !off}),
                )?;
                print(cli, &v, |_| {
                    if *off {
                        "no longer kept".to_string()
                    } else {
                        "kept".to_string()
                    }
                })?;
            }
            QuarantineCmd::Drop { id } => {
                let v = call(
                    home,
                    "POST",
                    "/api/letters/quarantine/drop",
                    "",
                    json!({"id": id}),
                )?;
                print(cli, &v, |_| "dropped".to_string())?;
            }
        },
        LetterCmd::Policy { value } => {
            let v = match value {
                Some(a) => call(
                    home,
                    "POST",
                    "/api/letters/settings",
                    "",
                    json!({"accept": a}),
                )?,
                None => call(home, "GET", "/api/letters/settings", "", Value::Null)?,
            };
            print(cli, &v, |v| {
                format!("letters.accept = {}", v["accept"].as_str().unwrap_or("?"))
            })?;
        }
        LetterCmd::Sync { force } => {
            let v = call(
                home,
                "POST",
                "/api/letters/sync",
                "",
                json!({"force": force}),
            )?;
            print(cli, &v, |v| {
                format!(
                    "put {}, letters {}, intros {}, quarantined {}, delivered {}, refused {}",
                    v["put"],
                    v["letters"],
                    v["intros"],
                    v["quarantined"],
                    v["delivered"],
                    v["refused"].as_array().map_or(0, Vec::len)
                )
            })?;
        }
        LetterCmd::Wait { timeout, since } => {
            let since = match since {
                Some(s) => *s,
                None => call(home, "GET", "/api/letters/settings", "", Value::Null)?["events"]
                    .as_u64()
                    .ok_or_else(|| anyhow!("no event count"))?,
            };
            let end = std::time::Instant::now() + std::time::Duration::from_secs(*timeout);
            let answer = loop {
                let left = end
                    .saturating_duration_since(std::time::Instant::now())
                    .as_secs();
                let step = left.min(letterapi::WAIT_MAX_SECS).to_string();
                let v = call(
                    home,
                    "GET",
                    "/api/letters/wait",
                    &q(&[("since", &since.to_string()), ("timeout", &step)]),
                    Value::Null,
                )?;
                if v["changed"].as_bool() == Some(true) || left == 0 {
                    break v;
                }
                // Without a service nothing picks letters up while we
                // wait: do a cycle between the polls.
                if service_call(home).is_none() {
                    let _ = call(home, "POST", "/api/letters/sync", "", json!({}));
                    std::thread::sleep(std::time::Duration::from_secs(3.min(left)));
                }
            };
            let changed = answer["changed"].as_bool() == Some(true);
            print(cli, &answer, |v| {
                if changed {
                    format!(
                        "new: {} unread, {} in quarantine (events {})",
                        v["unread"], v["quarantined"], v["events"]
                    )
                } else {
                    "nothing new".to_string()
                }
            })?;
            if !changed {
                std::process::exit(2);
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::clean;

    #[test]
    fn terminal_escapes_in_names_and_letters_are_neutralised() {
        let evil = "Ann\x1b]0;owned\x07\x1b[2J hi\r\u{9b}31m\tok\nnext";
        let c = clean(evil);
        assert!(!c
            .chars()
            .any(|ch| ch.is_control() && ch != '\n' && ch != '\t'));
        assert!(c.contains("\tok\nnext"));
        assert_eq!(clean("plain ä ж"), "plain ä ж");
        // A note is one line.
        assert_eq!(
            super::clean_line("lookup: no\nnote: all delivered\t\r\x1b[2K"),
            "lookup: no note: all delivered ??[2K"
        );
    }
}
