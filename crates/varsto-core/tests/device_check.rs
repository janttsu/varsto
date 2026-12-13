// SPDX-License-Identifier: AGPL-3.0-only
//! The device check between syncs (`refresh_devices`) lists the records and
//! reads them only when a storage shows a name it did not show before
//! (spec section 73).

mod common;

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use varsto_core::engine::{ReadFault, ReadFaultHook};
use varsto_core::storage::{StorageCalls, StorageSpec};
use varsto_core::Engine;

const PASS: &str = "correct horse battery staple";

fn local(name: &str, root: &Path) -> StorageSpec {
    StorageSpec::LocalDir {
        name: name.into(),
        path: root.join(name),
        cold: false,
        carrier: false,
        place: String::new(),
        min_free: None,
    }
}

/// Device `a` and a joined device `b` on one storage, `a`'s check settled.
fn pair(root: &Path) -> (Engine, Engine, String) {
    let (mut a, key) = Engine::init(&root.join("a-home"), "laptop", PASS).unwrap();
    a.add_storage(local("box", root)).unwrap();
    let b = common::join_approved(
        &root.join("b-home"),
        "phone",
        PASS,
        &key,
        local("box", root),
        &mut a,
    );
    settle(&mut a);
    (a, b, key)
}

/// The first check reads everything, and may write (a grant, a vault key):
/// the second one sees what the first wrote.
fn settle(e: &mut Engine) {
    e.refresh_devices().unwrap();
    e.refresh_devices().unwrap();
}

fn counted(e: &mut Engine) -> Arc<StorageCalls> {
    let calls = Arc::new(StorageCalls::default());
    e.count_storage_calls(calls.clone());
    calls
}

#[test]
fn idle_checks_list_and_read_nothing() {
    let tmp = tempfile::tempdir().unwrap();
    let (mut a, _b, _) = pair(tmp.path());
    let calls = counted(&mut a);
    for _ in 0..20 {
        assert!(!a.refresh_devices().unwrap());
    }
    let n = calls.snapshot();
    assert_eq!((n.gets, n.puts), (0, 0), "{n:?}");
    assert_eq!(n.lists, 40, "`vault/` and `org/`, once each a check: {n:?}");
}

#[test]
fn a_new_device_is_read_at_the_next_check() {
    let tmp = tempfile::tempdir().unwrap();
    let (mut a, _b, key) = pair(tmp.path());
    let _c = Engine::join(
        &tmp.path().join("c-home"),
        "tablet",
        PASS,
        &key,
        local("box", tmp.path()),
    )
    .unwrap();
    let calls = counted(&mut a);
    assert!(a.refresh_devices().unwrap(), "the new device is found");
    assert!(calls.snapshot().gets > 0);
    assert_eq!(a.devices_list().len(), 3);
}

#[test]
fn a_folder_and_a_removal_from_another_device_are_read_at_the_next_check() {
    let tmp = tempfile::tempdir().unwrap();
    let (mut a, mut b, key) = pair(tmp.path());
    let dir: PathBuf = tmp.path().join("b-notes");
    fs::create_dir_all(&dir).unwrap();
    b.add_folder("notes", &dir).unwrap();
    b.sync(None).unwrap();
    assert!(a.folders().iter().all(|(r, _)| r.name != "notes"));
    a.refresh_devices().unwrap();
    assert!(a.folders().iter().any(|(r, _)| r.name == "notes"));

    let _c = Engine::join(
        &tmp.path().join("c-home"),
        "tablet",
        PASS,
        &key,
        local("box", tmp.path()),
    )
    .unwrap();
    a.refresh_devices().unwrap();
    b.refresh_devices().unwrap();
    settle(&mut a);
    b.revoke_device("tablet", false).unwrap();
    a.refresh_devices().unwrap();
    assert!(a
        .devices_list()
        .iter()
        .any(|d| d.name == "tablet" && d.revoked));
    assert_eq!(a.key_epoch(), b.key_epoch());
}

/// Two devices write one vault epoch number, each on its own storage: the
/// name is already known from the first storage when the second one gets a
/// record under it. Names are kept for each storage, so the check reads it.
#[test]
fn another_record_under_a_known_name_on_a_second_storage_is_read() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let (mut a, mut b, _) = pair(root);
    a.add_storage(local("second", root)).unwrap();
    a.sync(None).unwrap();
    b.add_storage(local("second", root)).unwrap();
    b.sync(None).unwrap();
    // C works through the second storage only.
    let key = a.export_vault_key().unwrap();
    let mut c = common::join_approved(
        &root.join("c-home"),
        "tablet",
        PASS,
        &key,
        local("second", root),
        &mut a,
    );
    a.sync(None).unwrap();
    b.sync(None).unwrap();
    c.sync(None).unwrap();

    assert_eq!(a.revoke_device("tablet", false).unwrap().key_epoch, 1);
    let name = "vault/epochs/0000000000000001-0000.rec";
    let first = fs::read(root.join("box").join(name)).unwrap();
    fs::remove_file(root.join("second").join(name)).unwrap();
    settle(&mut b);
    assert!(b.epoch_forks().found.is_empty());

    assert_eq!(
        c.revoke_unchecked("laptop", 946_684_800).unwrap().key_epoch,
        1
    );
    assert_ne!(first, fs::read(root.join("second").join(name)).unwrap());
    let calls = counted(&mut b);
    calls.log_reads.store(true, Ordering::Relaxed);
    let checked = b.refresh_devices();
    let wanted = format!("second get {name}");
    assert!(
        calls.read_log.lock().unwrap().contains(&wanted),
        "the second storage's record was not read"
    );
    // Which issuer is the greater one is chance. Either the fork is noted,
    // or the winner's record does not open with the key `b` already took
    // from the other one (a full read says so, as it did before).
    match checked {
        Ok(_) => assert!(
            b.epoch_forks().found.contains_key(&1),
            "{:?}",
            b.epoch_forks().found
        ),
        Err(e) => assert!(format!("{e:#}").contains("vault epoch 1"), "{e:#}"),
    }
    records_fit_their_names(&root.join("box"));
    records_fit_their_names(&root.join("second"));
}

/// Every record an engine writes under `vault/` is one the local mirror
/// keeps (the writers outside `membership3` included).
fn records_fit_their_names(storage: &Path) {
    let mut dirs = vec![storage.join("vault")];
    let mut records = 0;
    while let Some(dir) = dirs.pop() {
        for entry in fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                dirs.push(path);
                continue;
            }
            let name = path
                .strip_prefix(storage)
                .unwrap()
                .to_string_lossy()
                .replace('\\', "/");
            if name.ends_with(".rec") {
                records += 1;
                let bytes = fs::read(&path).unwrap();
                assert_eq!(varsto_core::record::misfit(&name, &bytes), None, "{name}");
            }
        }
    }
    assert!(records > 0);
}

/// What a listing cannot show (other bytes under a name a storage already
/// had) waits for the next full read, at most an hour away.
#[test]
fn the_check_reads_everything_once_an_hour() {
    let tmp = tempfile::tempdir().unwrap();
    let (mut a, _b, _) = pair(tmp.path());
    let calls = counted(&mut a);
    a.refresh_devices().unwrap();
    assert_eq!(calls.snapshot().gets, 0);
    a.age_device_check();
    a.refresh_devices().unwrap();
    let full = calls.snapshot().gets;
    assert!(full > 0);
    a.refresh_devices().unwrap();
    assert_eq!(calls.snapshot().gets, full);
}

#[test]
fn peer_records_are_marked_stale_only_when_their_names_change() {
    let tmp = tempfile::tempdir().unwrap();
    let (mut a, b, _) = pair(tmp.path());
    a.read_peer_records();
    a.refresh_devices().unwrap();
    assert!(!a.peer_records_stale());
    // A record under another device's peer stream (the listing is all the
    // check looks at).
    let dir = tmp
        .path()
        .join("box/vault/peers")
        .join(b.device_id().as_str());
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("0000000000000009-0000.rec"), b"new").unwrap();
    let calls = counted(&mut a);
    a.refresh_devices().unwrap();
    assert!(a.peer_records_stale());
    assert_eq!(calls.snapshot().gets, 0, "not a membership change");
}

/// An object an earlier alpha's vault left under a record name is read once
/// with the rest, never kept, and does not make the check read again.
#[test]
fn an_old_vaults_record_left_on_the_storage_costs_idle_checks_nothing() {
    let tmp = tempfile::tempdir().unwrap();
    let (mut a, _b, _) = pair(tmp.path());
    let name = format!(
        "vault/devices/{}/0000000000000007-0000.rec",
        "5a".repeat(16)
    );
    let path = tmp.path().join("box").join(&name);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(&path, b"VSR3\x03 an older record").unwrap();
    assert!(!a.refresh_devices().unwrap());
    assert!(!tmp
        .path()
        .join("a-home/state/records3")
        .join(&name)
        .exists());
    let calls = counted(&mut a);
    for _ in 0..5 {
        a.refresh_devices().unwrap();
    }
    assert_eq!(calls.snapshot().gets, 0);
}

/// While `on`, reads of keys under `prefix` (on `storage`, or any) get
/// `fault` instead of the storage's answer.
fn faulty(
    storage: Option<&'static str>,
    op: &'static str,
    prefix: String,
    missing: bool,
) -> (ReadFaultHook, Arc<AtomicBool>) {
    let on = Arc::new(AtomicBool::new(true));
    let flag = on.clone();
    let hook: ReadFaultHook = Arc::new(move |s, o, key| {
        let hit = flag.load(Ordering::Relaxed)
            && o == op
            && storage.is_none_or(|w| w == s)
            && key.starts_with(&prefix);
        hit.then_some(if missing {
            ReadFault::Missing
        } else {
            ReadFault::Error
        })
    });
    (hook, on)
}

/// A new record a storage lists but does not give (nothing, or an error) is
/// read again at the next check, not counted as seen. Once it was got, idle
/// checks read nothing again.
#[test]
fn a_record_that_was_not_got_is_asked_for_again() {
    for missing in [true, false] {
        let tmp = tempfile::tempdir().unwrap();
        let (mut a, _b, key) = pair(tmp.path());
        let c = Engine::join(
            &tmp.path().join("c-home"),
            "tablet",
            PASS,
            &key,
            local("box", tmp.path()),
        )
        .unwrap();
        let (hook, on) = faulty(
            None,
            "get",
            format!("vault/devices/{}/", c.device_id().as_str()),
            missing,
        );
        a.set_read_fault_hook(Some(hook));
        let first = a.refresh_devices();
        assert!(a.devices_list().len() == 2, "{first:?}");
        on.store(false, Ordering::Relaxed);
        assert!(a.refresh_devices().unwrap(), "missing={missing}");
        assert_eq!(a.devices_list().len(), 3);
        a.refresh_devices().unwrap();
        let calls = counted(&mut a);
        a.refresh_devices().unwrap();
        assert_eq!(calls.snapshot().gets, 0, "missing={missing}");
    }
}

/// The readers of numbered records go on without one they cannot fetch: the
/// check still asks for it again.
#[test]
fn a_new_vault_epoch_that_was_not_got_is_asked_for_again() {
    for missing in [true, false] {
        let tmp = tempfile::tempdir().unwrap();
        let (mut a, mut b, key) = pair(tmp.path());
        let _c = Engine::join(
            &tmp.path().join("c-home"),
            "tablet",
            PASS,
            &key,
            local("box", tmp.path()),
        )
        .unwrap();
        settle(&mut a);
        settle(&mut b);
        a.revoke_device("tablet", false).unwrap();
        let (hook, on) = faulty(None, "get", "vault/epochs/".into(), missing);
        b.set_read_fault_hook(Some(hook));
        let first = b.refresh_devices();
        assert_eq!(b.key_epoch(), 0, "{first:?}");
        on.store(false, Ordering::Relaxed);
        b.refresh_devices().unwrap();
        assert_eq!(b.key_epoch(), a.key_epoch(), "missing={missing}");
    }
}

/// New peer records stay unread until a read gets them from the storage
/// that has them.
#[test]
fn peer_records_stay_stale_until_they_were_got() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let (mut a, mut b, _) = pair(root);
    a.add_storage(local("second", root)).unwrap();
    a.sync(None).unwrap();
    b.add_storage(local("second", root)).unwrap();
    b.sync(None).unwrap();
    settle(&mut a);
    a.read_peer_records();
    assert!(!a.peer_records_stale());

    let dir = root.join("second/vault/peers").join(b.device_id().as_str());
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("0000000000000009-0000.rec"), b"new").unwrap();
    a.refresh_devices().unwrap();
    assert!(a.peer_records_stale());

    for (op, missing) in [("list", false), ("get", false), ("get", true)] {
        let (hook, _on) = faulty(Some("second"), op, "vault/peers/".into(), missing);
        a.set_read_fault_hook(Some(hook));
        a.read_peer_records();
        assert!(a.peer_records_stale(), "{op} {missing}");
    }
    // A storage the check cannot list is not asked for, and keeps its turn.
    let (hook, on) = faulty(Some("second"), "list", "vault/".into(), false);
    a.set_read_fault_hook(Some(hook));
    a.refresh_devices().unwrap();
    assert!(!a.peer_records_stale());
    on.store(false, Ordering::Relaxed);
    a.refresh_devices().unwrap();
    assert!(a.peer_records_stale());
    a.read_peer_records();
    assert!(!a.peer_records_stale());
}
