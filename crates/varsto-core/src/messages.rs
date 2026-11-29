// SPDX-License-Identifier: PolyForm-Shield-1.0.0
//! Letters between devices that already share a vault or a folder.
//!
//! A letter is one `letter` record (`record::Kind::Letter`) at
//! `vault/letters/<recipient>/<sender>/`. The body is sealed to the
//! recipient's K8 (hybrid X25519 + ML-KEM-768, the `kem:` key of the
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
//! Every record is one letter. A later record does not replace an earlier
//! one. Letters are not announced in the ledger and are not deleted yet.

use crate::record::{Id16, KeyId, Kind, RecordBody, RecordMeta};
use serde::{Deserialize, Serialize};

/// Longest letter, in bytes of UTF-8.
pub const TEXT_MAX_BYTES: usize = 16 * 1024;

/// `state/letters.json`: letters this device could open, and letters it sent.
pub const STATE_FILE: &str = "state/letters.json";

/// The body of a `letter` record.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LetterBody {
    pub id: [u8; 16],
    pub sender: Id16,
    pub recipient: Id16,
    pub sent_utc: i64,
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
        check_text(&self.text)
    }
}

/// Reject an empty letter, a NUL, or more than [`TEXT_MAX_BYTES`].
pub fn check_text(text: &str) -> Result<(), String> {
    if text.is_empty() || text.trim().is_empty() {
        return Err("a letter needs text".into());
    }
    if text.len() > TEXT_MAX_BYTES {
        return Err(format!("a letter is at most {TEXT_MAX_BYTES} bytes"));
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
