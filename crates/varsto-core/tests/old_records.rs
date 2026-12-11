// SPDX-License-Identifier: AGPL-3.0-only
//! A vault of records format 3 (0.0.1-alpha.16 and 0.0.1-alpha.17) has the
//! same storage layout number as a current one, so only its records tell it
//! apart. This build refuses it with one message that says what to do, on
//! this device and when joining through its storage, and changes nothing.
//!
//! The fixture is a vault made by this build and then given the markers an
//! alpha.17 vault has: its signed records carry `format` 3 (the byte after
//! the `VSR3` magic) and its device key is of the ML-DSA-65 size. The lab
//! scenario `upgrade-from-alpha-17` checks the same with the released
//! alpha.17 binary.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use varsto_core::old_records::{home_records_format, old_records_message, refuse_old_home};
use varsto_core::storage::StorageSpec;
use varsto_core::Engine;

const PASS: &str = "correct horse battery staple";

fn local(path: PathBuf) -> StorageSpec {
    StorageSpec::LocalDir {
        name: "box".into(),
        path,
        cold: false,
        carrier: false,
        place: String::new(),
        min_free: None,
    }
}

fn files(root: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut todo = vec![root.to_path_buf()];
    while let Some(d) = todo.pop() {
        for e in fs::read_dir(&d).unwrap() {
            let p = e.unwrap().path();
            if p.is_dir() {
                todo.push(p);
            } else {
                out.push(p);
            }
        }
    }
    out
}

/// Every file under `root` with its bytes, except the debug log, which
/// every open writes to.
fn snapshot(root: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    files(root)
        .into_iter()
        .filter(|p| !p.strip_prefix(root).unwrap().starts_with("logs"))
        .map(|p| {
            let b = fs::read(&p).unwrap();
            (p, b)
        })
        .collect()
}

/// Turn the signed records under `dir` into format 3 ones (the first byte of
/// the envelope after the magic is the format, a one-byte varint).
fn records_to_format3(dir: &Path) -> usize {
    let mut n = 0;
    for p in files(dir) {
        if p.extension().is_some_and(|x| x == "rec") {
            let mut b = fs::read(&p).unwrap();
            assert_eq!(&b[..4], b"VSR3");
            assert_eq!(b[4], 4, "{}", p.display());
            b[4] = 3;
            fs::write(&p, b).unwrap();
            n += 1;
        }
    }
    n
}

/// Give this device's entry in `devices.json` a key of the format 3 size
/// (32 + 1952 bytes instead of 32 + 2592).
fn device_key_to_format3(home: &Path) {
    let vault: serde_json::Value =
        serde_json::from_slice(&fs::read(home.join("vault.json")).unwrap()).unwrap();
    let id = vault["device_id"].as_str().unwrap();
    let path = home.join("devices.json");
    let mut d: serde_json::Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    let key = d["devices"][id]["pubkey_hex"].as_str().unwrap().to_string();
    assert_eq!(key.len(), 2 * (32 + 2592));
    d["devices"][id]["pubkey_hex"] = key[..2 * (32 + 1952)].into();
    fs::write(&path, serde_json::to_vec(&d).unwrap()).unwrap();
}

fn refused(home: &Path) -> String {
    format!(
        "{:#}",
        Engine::open(home, PASS)
            .err()
            .expect("an alpha.17 vault must be refused")
    )
}

#[test]
fn an_alpha17_vault_is_refused_with_one_message_and_left_as_it_was() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("home");
    let (mut e, _) = Engine::init(&home, "laptop", PASS).unwrap();
    e.add_storage(local(tmp.path().join("storage"))).unwrap();
    drop(e);
    // A current vault is not taken for an old one.
    assert_eq!(home_records_format(&home), None);
    Engine::open(&home, PASS).unwrap();

    assert!(records_to_format3(&home.join("ledger")) > 0);
    device_key_to_format3(&home);
    assert_eq!(home_records_format(&home), Some(3));
    let home_before = snapshot(&home);
    let storage_before = snapshot(&tmp.path().join("storage"));

    let err = refused(&home);
    assert_eq!(err, old_records_message(3));
    for part in [
        "created by an older version of Varsto (records format 3",
        "uses records format 4 and cannot open it",
        "nothing in it was changed",
        "`varsto reset --yes`",
        "`varsto init`",
        "The old vault's storages are not touched",
        "still open it with Varsto 0.0.1-alpha.17",
    ] {
        assert!(err.contains(part), "{part}: {err}");
    }
    // A wrong passphrase gets the same answer: nothing is unlocked first.
    assert_eq!(
        format!(
            "{:#}",
            Engine::open(&home, "not the passphrase").err().unwrap()
        ),
        err
    );
    // Asked again (a service that restarts), still the same and nothing moved.
    assert_eq!(refused(&home), err);
    assert!(
        snapshot(&home) == home_before,
        "the device directory changed"
    );
    assert!(
        snapshot(&tmp.path().join("storage")) == storage_before,
        "the storage changed"
    );
}

#[test]
fn each_marker_alone_is_enough() {
    // Only the records (a device whose devices.json is gone or unreadable).
    let tmp = tempfile::tempdir().unwrap();
    let a = tmp.path().join("a");
    drop(Engine::init(&a, "a", PASS).unwrap());
    records_to_format3(&a.join("ledger"));
    assert_eq!(home_records_format(&a), Some(3));
    assert_eq!(refused(&a), old_records_message(3));

    // Only the device key (no ledger batch of its own yet).
    let b = tmp.path().join("b");
    drop(Engine::init(&b, "b", PASS).unwrap());
    fs::remove_dir_all(b.join("ledger")).unwrap();
    assert_eq!(home_records_format(&b), None);
    device_key_to_format3(&b);
    assert_eq!(home_records_format(&b), Some(3));
    assert_eq!(refused(&b), old_records_message(3));

    // No vault at all: nothing to say.
    assert_eq!(home_records_format(&tmp.path().join("none")), None);
}

#[test]
fn an_alpha15_vault_gets_the_storage_format_message() {
    // A device directory of 0.0.1-alpha.15: storage layout 2 in vault.json,
    // ledger batches as `.json` files, and a device key of the ML-DSA-65
    // size, which alone would look like records format 3.
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("home");
    drop(Engine::init(&home, "laptop", PASS).unwrap());
    let vault_path = home.join("vault.json");
    let mut vault: serde_json::Value =
        serde_json::from_slice(&fs::read(&vault_path).unwrap()).unwrap();
    vault["format_version"] = 2.into();
    fs::write(&vault_path, serde_json::to_vec(&vault).unwrap()).unwrap();
    let ledger = home.join("ledger");
    let own = ledger.join(vault["device_id"].as_str().unwrap());
    fs::remove_dir_all(&ledger).unwrap();
    fs::create_dir_all(&own).unwrap();
    fs::write(own.join("00000001.json"), b"{}").unwrap();
    device_key_to_format3(&home);

    assert_eq!(home_records_format(&home), None);
    refuse_old_home(&home).unwrap();
    let err = format!(
        "{:#}",
        Engine::open(&home, PASS)
            .err()
            .expect("an alpha.15 vault must be refused")
    );
    assert_eq!(err, varsto_core::format_mismatch(2));
    for part in [
        "storage format 2",
        "does not read",
        "0.0.1-alpha.15 wrote format 2",
        "Recreate the vault",
        "varsto reset --yes",
        "varsto init",
    ] {
        assert!(err.contains(part), "{part}: {err}");
    }
    assert!(!err.contains("records format"), "{err}");
}

#[test]
fn joining_through_the_storage_of_an_alpha17_vault_is_refused() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("home");
    let (mut e, key) = Engine::init(&home, "laptop", PASS).unwrap();
    let storage = local(tmp.path().join("storage"));
    e.add_storage(storage.clone()).unwrap();
    drop(e);
    let devices = tmp.path().join("storage/vault/devices");
    assert!(records_to_format3(&devices) > 0);
    let before = snapshot(&tmp.path().join("storage"));
    let other = tmp.path().join("other");
    let err = format!(
        "{:#}",
        Engine::join(&other, "desktop", PASS, &key, storage)
            .err()
            .expect("an alpha.17 vault must not be joined")
    );
    for part in [
        "storage box holds a vault created by an older version of Varsto (records format 3",
        "cannot join it",
        "nothing on the storage was changed",
        "`varsto init`",
        "still open it with Varsto 0.0.1-alpha.17",
    ] {
        assert!(err.contains(part), "{part}: {err}");
    }
    assert!(
        snapshot(&tmp.path().join("storage")) == before,
        "the storage changed"
    );
    assert!(!other.join("vault.json").exists(), "a half-joined device");
}
