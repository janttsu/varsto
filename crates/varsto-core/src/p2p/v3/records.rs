// SPDX-License-Identifier: AGPL-3.0-only
//! Signed records from a peer (`alpha-0-format.md` section 77.11): a device
//! that reaches no storage reads the records it needs for a sync (the
//! membership, the folders' map and manifest records) from a full device
//! of the vault that does, over the authenticated peer connection.
//!
//! - `GET /p2p/records/list/<prefix>`: the record names under `prefix` on
//!   the answering device's storages, one per line (only names that parse
//!   as record names, `record::RecordName`).
//! - `GET /p2p/records/get/<name>`: the bytes of one record part, as the
//!   storage holds them; 404 when a storage of the answering device
//!   answered and none has it, 503 when none answered.
//!
//! Only the full devices of the vault are answered (`RecordSource::may_read`;
//! 403 for a member device of a shared folder).
//!
//! Nothing here is trusted: the asking device verifies every record
//! exactly as when it reads it from a storage (envelope, signature, trust,
//! revocation; `record::Acceptor` and the membership readers), and this
//! device's own copy of the membership is always read beside it, so a peer
//! can add records but cannot take one away. The answering device serves
//! only what its storages hold, which every device of the vault may read
//! there anyway, and answers 503 while none of its storages answers. A
//! storage it knows to be away is not asked: the answer comes from its own
//! copies at once, not after the storage's timeout.

use crate::record::RecordName;
use anyhow::Result;

pub const LIST_PREFIX: &str = "/p2p/records/list/";
pub const GET_PREFIX: &str = "/p2p/records/get/";
/// Longest prefix a list may ask for.
pub const MAX_PREFIX: usize = 512;
/// Most names in one list answer, and the bytes of the answer.
pub const MAX_NAMES: usize = 100_000;
pub const MAX_LIST_BYTES: usize = 16 * 1024 * 1024;

/// Where a device's records come from when a peer asks: its storages
/// (the engine opens them when first asked).
pub trait RecordSource: Send + Sync {
    /// Record names under `prefix` on every storage that answers, each
    /// once; an error when none answers.
    fn list(&self, prefix: &str) -> Result<Vec<String>>;
    /// One record part from the first storage that has it; an error when
    /// none answers.
    fn get(&self, name: &str) -> Result<Option<Vec<u8>>>;
    /// Whether `device` may ask: only the full devices of the vault (not a
    /// member device of a shared folder, not a removed one).
    fn may_read(&self, device: &crate::ids::DeviceId) -> bool;
}

/// Whether `prefix` may be listed: a relative path of plain name
/// characters under a record area, no `..`, not too long.
pub fn prefix_ok(prefix: &str) -> bool {
    !prefix.is_empty()
        && prefix.len() <= MAX_PREFIX
        && !prefix.starts_with('/')
        && !prefix.split('/').any(|s| s == ".." || s == ".")
        && prefix
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'-' | b'_' | b'.'))
}

/// Whether `name` is the name of a record part (strict spelling).
pub fn name_ok(name: &str) -> bool {
    name.len() <= MAX_PREFIX && RecordName::parse(name).is_some()
}

pub fn list_path(prefix: &str) -> String {
    format!("{LIST_PREFIX}{prefix}")
}

pub fn get_path(name: &str) -> String {
    format!("{GET_PREFIX}{name}")
}

/// The answer to a records path asked by `device` (authenticated already),
/// or `None` for any other path.
pub fn answer(
    source: Option<&dyn RecordSource>,
    path: &str,
    device: &crate::ids::DeviceId,
) -> Option<(u16, Vec<u8>)> {
    if !path.starts_with(LIST_PREFIX) && !path.starts_with(GET_PREFIX) {
        return None;
    }
    if source.is_some_and(|s| !s.may_read(device)) {
        return Some((403, b"records are for the vault's full devices".to_vec()));
    }
    if let Some(prefix) = path.strip_prefix(LIST_PREFIX) {
        if !prefix_ok(prefix) {
            return Some((400, b"bad prefix".to_vec()));
        }
        let Some(src) = source else {
            return Some((404, b"no records here".to_vec()));
        };
        return Some(match src.list(prefix) {
            Ok(names) => {
                let names: Vec<String> = names.into_iter().filter(|n| name_ok(n)).collect();
                if names.len() > MAX_NAMES {
                    return Some((413, b"too many names".to_vec()));
                }
                let body = names.join("\n").into_bytes();
                if body.len() > MAX_LIST_BYTES {
                    (413, b"too many names".to_vec())
                } else {
                    (200, body)
                }
            }
            Err(e) => {
                log::debug!("p2p: records under {prefix} not listed for a peer: {e:#}");
                (503, b"no storage answers".to_vec())
            }
        });
    }
    if let Some(name) = path.strip_prefix(GET_PREFIX) {
        if !name_ok(name) {
            return Some((400, b"not a record name".to_vec()));
        }
        let Some(src) = source else {
            return Some((404, b"no records here".to_vec()));
        };
        return Some(match src.get(name) {
            Ok(Some(b)) if b.len() as u64 <= crate::record::MAX_PART_READ => (200, b),
            Ok(Some(_)) => (413, b"too large".to_vec()),
            Ok(None) => (404, b"not here".to_vec()),
            Err(e) => {
                log::debug!("p2p: record {name} not read for a peer: {e:#}");
                (503, b"no storage answers".to_vec())
            }
        });
    }
    None
}

/// The names of a list answer.
pub fn parse_list(body: &[u8]) -> Vec<String> {
    String::from_utf8_lossy(body)
        .lines()
        .filter(|l| name_ok(l))
        .map(str::to_string)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    struct Mem(BTreeMap<String, Vec<u8>>);

    impl RecordSource for Mem {
        fn list(&self, prefix: &str) -> Result<Vec<String>> {
            Ok(self
                .0
                .keys()
                .filter(|k| k.starts_with(prefix))
                .cloned()
                .collect())
        }
        fn get(&self, name: &str) -> Result<Option<Vec<u8>>> {
            Ok(self.0.get(name).cloned())
        }
        fn may_read(&self, _: &crate::ids::DeviceId) -> bool {
            true
        }
    }

    const DEV: &str = "vault/devices/00112233445566778899aabbccddeeff/";

    fn rec(seq: u64) -> String {
        format!("{DEV}{seq:016}-0000.rec")
    }

    #[test]
    fn only_record_names_and_plain_prefixes_are_answered() {
        let mut m = BTreeMap::new();
        m.insert(rec(1), b"one".to_vec());
        m.insert(format!("{DEV}notes.txt"), b"not a record".to_vec());
        let src = Mem(m);
        let d = crate::ids::DeviceId::random();
        assert!(name_ok(&rec(1)), "{}", rec(1));
        let (s, body) = answer(Some(&src), &list_path("vault/"), &d).unwrap();
        assert_eq!(s, 200);
        assert_eq!(parse_list(&body), vec![rec(1)]);
        assert_eq!(
            answer(Some(&src), &get_path(&rec(1)), &d).unwrap().1,
            b"one"
        );
        assert_eq!(answer(Some(&src), &get_path(&rec(2)), &d).unwrap().0, 404);
        for bad in ["../keys", "vault/../x", "/etc", "vault/a b", ""] {
            assert_eq!(
                answer(Some(&src), &list_path(bad), &d).unwrap().0,
                400,
                "{bad}"
            );
        }
        assert_eq!(
            answer(Some(&src), &get_path(&format!("{DEV}notes.txt")), &d)
                .unwrap()
                .0,
            400
        );
        assert_eq!(answer(None, &list_path("vault/"), &d).unwrap().0, 404);
        assert!(answer(Some(&src), "/p2p/info", &d).is_none());
    }
}
