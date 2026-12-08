// SPDX-License-Identifier: AGPL-3.0-only
//! Letters. This file holds what both kinds of letter share: the body, its
//! format and its limits.
//!
//! - Letters between devices that already share a vault or a folder (this
//!   file and `engine/messages.rs`): described below.
//! - Letters to any other Varsto user, who shares nothing with the sender
//!   (spec 93): `contacts` (cards), `letterbox` (delivery through the
//!   rendezvous service) and `sanitize` (formatted text).
//!
//! The first kind:
//!
//! A letter is one `letter` record (`record::Kind::Letter`) at
//! `vault/letters/<recipient>/<sender>/`. The body is sealed to the
//! recipient's K8 (hybrid X25519 + ML-KEM-1024, the `kem:` key of the
//! record) and signed by the sender's device key. A storage, another
//! device of the vault, and any other member of the folder can hold the
//! object and still cannot open it. Nothing is given to a Varsto user who
//! is not already one of those devices.
//!
//! The sender keeps a copy in `state/letters.json` on the device that
//! wrote it. That file is not a storage object: the sender's other devices
//! do not receive the text, because the stored letter opens only for the
//! recipient.
//!
//! Every record is one letter, in one part. A later record does not
//! replace an earlier one. Letters are not announced in the ledger. A
//! letter is deleted at once when either device deletes it (no trash), and
//! the device that deleted it remembers its id so that a later read does
//! not bring it back.
//!
//! The recipient remembers, per storage, the letter objects it has already
//! read (`seen`), so a sync fetches only new ones. The sender never reuses
//! a seq of a stream (`sent_seq`), so a name that was read once never
//! stands for another letter.

use crate::record::{Id16, KeyId, Kind, RecordBody, RecordMeta};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// Longest letter: 60 KiB of UTF-8, counted in bytes, not characters.
/// With the record's fields, zstd framing and the KEM ciphertext it still
/// fits one 64 KiB size class even when the text does not compress.
pub const TEXT_MAX_BYTES: usize = 60 * 1024;

/// The most a letter body decompresses to. A record that inflates past it
/// (a zstd bomb, or a letter longer than any Varsto writes) is refused
/// while decoding.
pub const BODY_MAX_DECODED: u64 = 64 * 1024;

/// The most bytes one letter object is read up to: one 64 KiB class of
/// body with the envelope and its signature, with room to spare.
pub const OBJECT_MAX_READ: u64 = 128 * 1024;

/// `state/letters.json`: letters this device could open, and letters it sent.
pub const STATE_FILE: &str = "state/letters.json";

/// The body format of plain text: shown as it is.
pub const FORMAT_PLAIN: &str = "text/plain";
/// The body format of formatted text: a small subset of HTML (bold,
/// italic, underline, strike-through, headings 1-3, paragraphs, line
/// breaks, lists, quotes, code and links), sanitised by the receiver
/// ([`crate::sanitize`]); never trusted from the sender.
pub const FORMAT_RICH: &str = "text/x-varsto-html";

/// Whether `format` is one a letter body may carry.
pub fn check_format(format: &str) -> Result<(), String> {
    if format == FORMAT_PLAIN || format == FORMAT_RICH {
        Ok(())
    } else {
        Err(format!(
            "unknown letter format {:?} (use {FORMAT_PLAIN} or {FORMAT_RICH})",
            format.chars().take(40).collect::<String>()
        ))
    }
}

/// The body of a `letter` record.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LetterBody {
    pub id: [u8; 16],
    pub sender: Id16,
    pub recipient: Id16,
    pub sent_utc: i64,
    /// [`FORMAT_PLAIN`] or [`FORMAT_RICH`].
    pub format: String,
    pub text: String,
}

impl RecordBody for LetterBody {
    fn check(&self, meta: &RecordMeta) -> Result<(), String> {
        if meta.kind != Kind::Letter {
            return Err("not a letter".into());
        }
        if self.sender != meta.device {
            return Err("sender is not the writer".into());
        }
        if meta.recipient != Some(self.recipient) || meta.key_id != KeyId::Kem(self.recipient) {
            return Err("recipient differs from the record's name".into());
        }
        check_format(&self.format)?;
        check_text(&self.text)
    }
    fn max_decoded() -> u64 {
        BODY_MAX_DECODED
    }
    fn max_parts() -> u16 {
        1
    }
    fn max_part_read() -> u64 {
        OBJECT_MAX_READ
    }
}

/// Reject an empty letter, a NUL, or more than [`TEXT_MAX_BYTES`].
pub fn check_text(text: &str) -> Result<(), String> {
    if text.is_empty() || text.trim().is_empty() {
        return Err("a letter needs text".into());
    }
    if text.len() > TEXT_MAX_BYTES {
        return Err(format!(
            "a letter is at most {TEXT_MAX_BYTES} bytes of UTF-8 (60 KiB); this one is {} bytes",
            text.len()
        ));
    }
    if text.bytes().any(|b| b == 0) {
        return Err("a letter cannot contain a NUL".into());
    }
    Ok(())
}

/// Someone this device can seal a letter to.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MessageContact {
    /// Device id, 32 hex digits.
    pub device: String,
    pub name: String,
    /// `this vault`, or the name of the shared folder you both belong to.
    pub via: String,
}

/// One letter as this device shows it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Letter {
    /// 32 hex digits. The same id on the sending device and the recipient.
    pub id: String,
    pub sender: String,
    pub sender_name: String,
    pub recipient: String,
    pub recipient_name: String,
    pub sent_utc: i64,
    /// `inbox` when this device is the recipient, `sent` when it wrote it.
    pub place: String,
    /// An inbox letter not opened on this device yet.
    #[serde(default)]
    pub unread: bool,
    pub text: String,
}

/// What this device remembers. The text of a sent letter is here because
/// the stored record is sealed to the recipient.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub(crate) struct LetterState {
    #[serde(default)]
    pub letters: Vec<StoredLetter>,
    /// Letters this device deleted. A later read must not bring them back,
    /// and their storage objects are removed again if they are still there.
    #[serde(default)]
    pub gone: Vec<GoneLetter>,
    /// By storage name: the letter objects addressed to this device that
    /// were already read there (accepted, or refused for good). Kept to
    /// what the storage still lists.
    #[serde(default)]
    pub seen: BTreeMap<String, BTreeSet<String>>,
    /// By recipient (32 hex digits): the highest seq this device wrote to
    /// that recipient. The next letter takes a higher one even after the
    /// earlier objects were deleted.
    #[serde(default)]
    pub sent_seq: BTreeMap<String, u64>,
}

/// A deleted letter: its id, and the storage names of its sealed record.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct GoneLetter {
    pub id: String,
    #[serde(default)]
    pub objects: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct StoredLetter {
    pub id: String,
    pub sender: String,
    pub sender_name: String,
    pub recipient: String,
    pub recipient_name: String,
    pub sent_utc: i64,
    /// True when this device wrote the letter. False when it opened one
    /// addressed to it.
    pub sent: bool,
    /// Inbox letters start unread. Opening one clears it.
    #[serde(default)]
    pub unread: bool,
    /// Storage names of the sealed record (`vault/letters/.../*.rec`).
    #[serde(default)]
    pub objects: Vec<String>,
    pub text: String,
}

impl StoredLetter {
    pub(crate) fn view(&self) -> Letter {
        Letter {
            id: self.id.clone(),
            sender: self.sender.clone(),
            sender_name: self.sender_name.clone(),
            recipient: self.recipient.clone(),
            recipient_name: self.recipient_name.clone(),
            sent_utc: self.sent_utc,
            place: if self.sent { "sent" } else { "inbox" }.into(),
            unread: self.unread,
            text: self.text.clone(),
        }
    }
}
