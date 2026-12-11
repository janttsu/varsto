// SPDX-License-Identifier: AGPL-3.0-only
//! A device directory or a storage written with an older records format.
//!
//! The storage layout number ([`crate::FORMAT_VERSION`]) stayed 3 when the
//! signed records moved from format 3 to format 4 (post-quantum parameter
//! sets, `docs/spec/format-versions.md`, "Two numbers"), so the layout check
//! of `vault.json` and `vault/meta.json` passes on a vault of 0.0.1-alpha.16
//! or 0.0.1-alpha.17 and only its records would be refused, one at a time.
//! This module finds such a vault before anything is opened, from markers
//! that need no passphrase, and gives the one message a person can act on.
//! It only reads: nothing in the directory or on the storage is changed.

use crate::record::{FORMAT, MAGIC};
use crate::storage::Storage;
use std::fs;
use std::path::Path;

/// Bytes of a device public key of records format 3: Ed25519 (32) and
/// ML-DSA-65 (1952). Format 4 keys are 32 + 2592 bytes.
const FORMAT3_PUBKEY_LEN: usize = 32 + 1952;

/// What a person reads when this build meets a vault whose records are of an
/// older format (`found`, 3 for 0.0.1-alpha.16 and 0.0.1-alpha.17). The text
/// for format 3 is fixed: the interface translates it as one string.
pub fn old_records_message(found: u16) -> String {
    format!(
        "This vault was created by an older version of Varsto (records format {found}, written by \
         0.0.1-alpha.16 and 0.0.1-alpha.17). This version uses records format {FORMAT} and cannot \
         open it; nothing in it was changed. To use this version, run `varsto reset --yes` on this \
         device (it removes this device's keys and settings of the old vault; the files in your \
         folders stay), then `varsto init`, add a storage in a new directory or bucket, and add \
         your folders again. The old vault's storages are not touched, but this version cannot \
         read them. The recovery words of the old vault still open it with Varsto 0.0.1-alpha.17."
    )
}

/// What a person reads when joining through a storage whose vault has
/// records of an older format.
pub fn old_records_storage_message(storage: &str, found: u16) -> String {
    format!(
        "storage {storage} holds a vault created by an older version of Varsto (records format \
         {found}, written by 0.0.1-alpha.16 and 0.0.1-alpha.17). This version uses records format \
         {FORMAT} and cannot join it; nothing on the storage was changed. Create a new vault with \
         `varsto init` (on a device that holds the old vault, run `varsto reset --yes` first), add \
         a storage in a new directory or bucket, and join through that. The recovery words of the old vault still open it with Varsto \
         0.0.1-alpha.17."
    )
}

/// The records format of a stored record part (`"VSR3" || postcard(..)`,
/// whose first field is `format`), without checking anything else.
pub fn peek_format(bytes: &[u8]) -> Option<u16> {
    let rest = bytes.strip_prefix(MAGIC)?;
    postcard::take_from_bytes::<u16>(rest).ok().map(|(f, _)| f)
}

/// The first `*.rec` file of a directory (by name), if any.
fn first_record(dir: &Path) -> Option<Vec<u8>> {
    let mut names: Vec<_> = fs::read_dir(dir)
        .ok()?
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|x| x == "rec") && p.is_file())
        .collect();
    names.sort();
    names.into_iter().find_map(|p| fs::read(p).ok())
}

/// The records format of the vault in this device directory when it is older
/// than this build's, read from what this device wrote itself: its own
/// ledger batches, else its ledger view, else the length of its own public
/// key in `devices.json`. `None` for a current vault, a directory without a
/// vault, a vault of another storage layout (`format_version` other than
/// [`crate::FORMAT_VERSION`]: 0.0.1-alpha.15 and earlier, refused with
/// [`crate::format_mismatch`] instead), or nothing to tell by. Reads only;
/// never asks for the passphrase.
pub fn home_records_format(home: &Path) -> Option<u16> {
    let vault: serde_json::Value =
        serde_json::from_slice(&fs::read(home.join("vault.json")).ok()?).ok()?;
    if vault.get("format_version")?.as_u64()? != u64::from(crate::FORMAT_VERSION) {
        return None;
    }
    let device = vault.get("device_id")?.as_str()?.to_string();
    let older = |f: u16| (f < FORMAT).then_some(f);
    let ledger = home.join("ledger");
    if let Some(f) = first_record(&ledger.join(&device)).and_then(|b| peek_format(&b)) {
        return older(f);
    }
    if let Some(f) = fs::read(ledger.join("view.rec"))
        .ok()
        .and_then(|b| peek_format(&b))
    {
        return older(f);
    }
    let devices: serde_json::Value =
        serde_json::from_slice(&fs::read(home.join("devices.json")).ok()?).ok()?;
    let own = devices
        .get("devices")?
        .get(&device)?
        .get("pubkey_hex")?
        .as_str()?;
    (own.len() == 2 * FORMAT3_PUBKEY_LEN).then_some(3)
}

/// Refuse a device directory whose vault has records of an older format,
/// with [`old_records_message`].
pub fn refuse_old_home(home: &Path) -> anyhow::Result<()> {
    match home_records_format(home) {
        Some(found) => anyhow::bail!("{}", old_records_message(found)),
        None => Ok(()),
    }
}

/// The records format of the vault on a storage when it is older than this
/// build's: the first device record under `vault/devices/` tells. Reads only.
pub fn storage_records_format(storage: &dyn Storage) -> anyhow::Result<Option<u16>> {
    let mut keys = storage.list("vault/devices/")?;
    keys.retain(|k| k.ends_with(".rec"));
    keys.sort();
    for key in keys.iter().take(4) {
        if let Some(f) = storage.get(key)?.as_deref().and_then(peek_format) {
            return Ok((f < FORMAT).then_some(f));
        }
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_format_field_is_read_from_the_envelope() {
        let mut b = MAGIC.to_vec();
        b.push(3);
        b.extend_from_slice(&[9, 9, 9]);
        assert_eq!(peek_format(&b), Some(3));
        b[4] = 4;
        assert_eq!(peek_format(&b), Some(4));
        assert_eq!(peek_format(b"VSR"), None);
        assert_eq!(peek_format(b"nope\x03"), None);
    }

    #[test]
    fn the_message_says_what_to_do() {
        let m = old_records_message(3);
        for part in [
            "records format 3",
            "records format 4",
            "cannot open it",
            "varsto reset --yes",
            "varsto init",
            "not touched",
            "0.0.1-alpha.17",
        ] {
            assert!(m.contains(part), "{part}: {m}");
        }
    }
}
