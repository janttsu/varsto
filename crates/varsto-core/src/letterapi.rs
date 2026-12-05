// SPDX-License-Identifier: AGPL-3.0-only
//! The letter and contact API (spec 93.7, `docs/api-letters.md`): the
//! routes of the local service, as a function of method, path, query and a
//! JSON body. The service answers its HTTP routes with it, and the command
//! line calls it directly when no service runs, so both do exactly the same.
//!
//! Every answer is JSON. A refusal is an error with a message (the service
//! turns it into HTTP 400 `{"error": "..."}`).

use crate::contacts::ShortCode;
use crate::letterbox::{Accept, Identity, Letterbox};
use crate::messages::{FORMAT_PLAIN, FORMAT_RICH};
use anyhow::{anyhow, bail, Result};
use serde_json::{json, Value};
use std::time::Duration;

/// What the routes need of whoever serves them.
pub trait Hooks {
    /// This device's identity (keys and card); an error when the vault is
    /// locked or the rendezvous service is off.
    fn identity(&self) -> Result<std::sync::Arc<Identity>>;
    /// Something was queued or changed: run a delivery cycle soon.
    fn wake(&self) {}
}

/// Longest a `wait` call blocks, however long it is asked for.
pub const WAIT_MAX_SECS: u64 = 60;

/// The format a request names: `plain` (default), `rich`, or a content type.
pub fn parse_format(v: Option<&str>) -> Result<&'static str> {
    match v.map(|s| s.trim().to_lowercase()).as_deref() {
        None | Some("") | Some("plain") | Some("text") | Some("text/plain") => Ok(FORMAT_PLAIN),
        Some("rich") | Some("html") | Some("formatted") | Some(FORMAT_RICH) => Ok(FORMAT_RICH),
        Some(other) => bail!("format is plain or rich, not {other:?}"),
    }
}

/// One query parameter, percent-decoded.
pub fn query_param(query: &str, key: &str) -> Option<String> {
    query.split('&').find_map(|kv| {
        let (k, v) = kv.split_once('=').unwrap_or((kv, ""));
        (decode(k) == key).then(|| decode(v))
    })
}

fn decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'+' => out.push(b' '),
            b'%' if i + 2 < b.len() => match u8::from_str_radix(&s[i + 1..i + 3], 16) {
                Ok(v) => {
                    out.push(v);
                    i += 2;
                }
                Err(_) => out.push(b'%'),
            },
            c => out.push(c),
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn field<'a>(input: &'a Value, name: &str) -> Result<&'a str> {
    input
        .get(name)
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow!("{name} is missing"))
}

fn opt<'a>(input: &'a Value, name: &str) -> Option<&'a str> {
    input.get(name).and_then(Value::as_str)
}

fn flag(query: &str, key: &str) -> bool {
    matches!(
        query_param(query, key).as_deref(),
        Some("1" | "true" | "yes")
    )
}

/// Whether `path` is one of the routes of this module.
pub fn is_route(path: &str) -> bool {
    path == "/api/contacts"
        || path.starts_with("/api/contacts/")
        || path == "/api/letters"
        || path.starts_with("/api/letters/")
}

/// Answer one route.
pub fn handle(
    lb: &Letterbox,
    hooks: &dyn Hooks,
    method: &str,
    path: &str,
    query: &str,
    input: &Value,
    now: i64,
) -> Result<Value> {
    let get = method == "GET";
    let post = method == "POST";
    match path {
        // ---- contacts and the own card
        "/api/contacts" if get => Ok(serde_json::to_value(lb.contacts()?)?),
        "/api/contacts" if post => {
            let id = hooks.identity()?;
            let v = lb.add_contact(&id, field(input, "code")?, opt(input, "name"), now)?;
            hooks.wake();
            Ok(serde_json::to_value(v)?)
        }
        "/api/contacts/card" if get => {
            let id = hooks.identity()?;
            Ok(serde_json::to_value(lb.card(&id, now)?)?)
        }
        "/api/contacts/card" if post => {
            if let Some(name) = opt(input, "name") {
                lb.set_own_name(name)?;
            }
            let id = hooks.identity()?;
            hooks.wake();
            Ok(serde_json::to_value(lb.card(&id, now)?)?)
        }
        "/api/contacts/verify" if post => Ok(serde_json::to_value(
            lb.verify_contact(
                field(input, "contact")?,
                opt(input, "words"),
                input
                    .get("confirmed")
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
            )?,
        )?),
        "/api/contacts/rename" if post => Ok(serde_json::to_value(
            lb.rename_contact(field(input, "contact")?, field(input, "name")?)?,
        )?),
        "/api/contacts/remove" if post => Ok(serde_json::to_value(
            lb.remove_contact(field(input, "contact")?)?,
        )?),
        "/api/contacts/parse" if post => {
            let c = ShortCode::parse(field(input, "code")?)?;
            Ok(
                json!({"url": c.url, "tag": hex::encode(c.tag), "hash": hex::encode(c.hash),
                      "words": crate::contacts::words_of_hash(&c.hash)}),
            )
        }
        // ---- letters
        "/api/letters" if get => {
            let place = query_param(query, "place").filter(|p| p != "all");
            if let Some(p) = &place {
                if !["inbox", "sent", "held"].contains(&p.as_str()) {
                    bail!("place is inbox, sent, held or all");
                }
            }
            let contact = query_param(query, "contact");
            let since = query_param(query, "since").and_then(|s| s.parse::<i64>().ok());
            let unread = flag(query, "unread");
            let mut v = lb.letters(place.as_deref())?;
            if let Some(c) = contact {
                let c = c.to_lowercase();
                v.retain(|l| l.contact == c || l.contact_name.to_lowercase() == c);
            }
            if let Some(s) = since {
                v.retain(|l| l.received_utc >= s);
            }
            if unread {
                v.retain(|l| l.unread);
            }
            Ok(serde_json::to_value(v)?)
        }
        "/api/letters" if post => {
            let id = hooks.identity()?;
            let format = parse_format(opt(input, "format"))?;
            let v = lb.send(&id, field(input, "to")?, field(input, "text")?, format, now)?;
            hooks.wake();
            Ok(serde_json::to_value(v)?)
        }
        "/api/letters/get" if get => {
            let id = query_param(query, "id").ok_or_else(|| anyhow!("id is missing"))?;
            Ok(serde_json::to_value(
                lb.read(&id, flag(query, "mark_read"))?,
            )?)
        }
        "/api/letters/read" if post => {
            Ok(serde_json::to_value(lb.mark(field(input, "id")?, false)?)?)
        }
        "/api/letters/unread" if post => {
            Ok(serde_json::to_value(lb.mark(field(input, "id")?, true)?)?)
        }
        "/api/letters/delete" if post => Ok(serde_json::to_value(lb.delete(field(input, "id")?)?)?),
        "/api/letters/quarantine" if get => Ok(serde_json::to_value(lb.quarantine()?)?),
        "/api/letters/quarantine/accept" if post => {
            let id = hooks.identity()?;
            let contact = lb.quarantine_accept(&id, field(input, "id")?, now)?;
            hooks.wake();
            Ok(json!({"ok": true, "contact": contact}))
        }
        "/api/letters/quarantine/drop" if post => {
            lb.quarantine_drop(field(input, "id")?)?;
            Ok(json!({"ok": true}))
        }
        "/api/letters/quarantine/keep" if post => {
            let keep = input.get("keep").and_then(Value::as_bool).unwrap_or(true);
            lb.quarantine_keep(field(input, "id")?, keep)?;
            Ok(json!({"ok": true}))
        }
        "/api/letters/settings" if get => Ok(settings(lb)?),
        "/api/letters/settings" if post => {
            if let Some(a) = opt(input, "accept") {
                lb.set_accept(Accept::parse(a)?)?;
            }
            if let Some(n) = opt(input, "name") {
                lb.set_own_name(n)?;
            }
            Ok(settings(lb)?)
        }
        "/api/letters/sync" if post => {
            let id = hooks.identity()?;
            Ok(serde_json::to_value(lb.cycle(
                &id,
                now,
                input.get("force").and_then(Value::as_bool).unwrap_or(false),
            ))?)
        }
        // A long poll: answers when the count of arrivals passes `since`, or
        // after `timeout` seconds (at most 60) with `changed: false`.
        "/api/letters/wait" if get => {
            let since = query_param(query, "since")
                .and_then(|s| s.parse::<u64>().ok())
                .unwrap_or(lb.events()?);
            let secs = query_param(query, "timeout")
                .and_then(|s| s.parse::<u64>().ok())
                .unwrap_or(30)
                .min(WAIT_MAX_SECS);
            let events = lb.wait_events(since, Duration::from_secs(secs))?;
            let unread = lb
                .letters(Some("inbox"))?
                .into_iter()
                .filter(|l| l.unread)
                .count();
            Ok(json!({
                "events": events,
                "changed": events > since,
                "unread": unread,
                "quarantined": lb.quarantine()?.len(),
            }))
        }
        _ => bail!("no such letter route: {method} {path}"),
    }
}

fn settings(lb: &Letterbox) -> Result<Value> {
    Ok(json!({
        "accept": lb.accept()?.as_str(),
        "name": lb.own_name(),
        "events": lb.events()?,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn queries_and_formats_parse() {
        assert_eq!(query_param("a=1&b=x%20y+z", "b").as_deref(), Some("x y z"));
        assert_eq!(query_param("a=1&b=2", "c"), None);
        assert_eq!(query_param("flag", "flag").as_deref(), Some(""));
        assert_eq!(query_param("p=%zz", "p").as_deref(), Some("%zz"));
        assert_eq!(query_param("p=%4", "p").as_deref(), Some("%4"));
        assert_eq!(parse_format(None).unwrap(), FORMAT_PLAIN);
        assert_eq!(parse_format(Some("rich")).unwrap(), FORMAT_RICH);
        assert_eq!(parse_format(Some("Text/Plain")).unwrap(), FORMAT_PLAIN);
        assert!(parse_format(Some("markdown")).is_err());
        assert!(is_route("/api/letters") && is_route("/api/contacts/card"));
        assert!(!is_route("/api/messages") && !is_route("/api/lettersx"));
    }
}
