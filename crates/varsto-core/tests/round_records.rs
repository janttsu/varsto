// SPDX-License-Identifier: AGPL-3.0-only
//! A sync round reads each vault record and listing from a storage once
//! (`round_records`): the membership, device, folder, grant and epoch
//! records are not read again for every folder's pull or by the upkeep
//! after it, unless this device wrote under their prefix in the round.

mod common;

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use varsto_core::chunking::ChunkerParams;
use varsto_core::storage::{StorageCalls, StorageSpec};
use varsto_core::Engine;

const PASS: &str = "correct horse battery staple";

fn local(root: &Path) -> StorageSpec {
    StorageSpec::LocalDir {
        name: "box".into(),
        path: root.join("box"),
        cold: false,
        carrier: false,
        place: String::new(),
        min_free: None,
    }
}

/// Device A with two folders pushed, device B joined with both attached.
fn pair(root: &Path) -> (Engine, Engine) {
    let (mut a, key) = Engine::init(&root.join("a-home"), "laptop", PASS).unwrap();
    a.chunker = ChunkerParams::SMALL;
    a.add_storage(local(root)).unwrap();
    for name in ["docs", "photos"] {
        let dir = root.join(format!("a-{name}"));
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("one.txt"), format!("{name} one")).unwrap();
        a.add_folder(name, &dir).unwrap();
    }
    a.sync(None).unwrap();
    let mut b = common::join_approved(
        &root.join("b-home"),
        "phone",
        PASS,
        &key,
        local(root),
        &mut a,
    );
    b.chunker = ChunkerParams::SMALL;
    for name in ["docs", "photos"] {
        b.attach_folder(name, &root.join(format!("b-{name}")), false)
            .unwrap();
    }
    b.sync(None).unwrap();
    // A changes both folders; B's next round pulls them.
    for name in ["docs", "photos"] {
        fs::write(
            root.join(format!("a-{name}/two.txt")),
            format!("{name} two"),
        )
        .unwrap();
    }
    a.sync(None).unwrap();
    (a, b)
}

/// The reads one sync of `e` made, by line, and the total.
fn round_reads(e: &mut Engine) -> BTreeMap<String, u64> {
    let calls = Arc::new(StorageCalls::default());
    calls.log_reads.store(true, Ordering::Relaxed);
    e.count_storage_calls(calls.clone());
    e.sync(None).unwrap();
    let mut by_line = BTreeMap::new();
    for l in calls.read_log.lock().unwrap().iter() {
        *by_line.entry(l.clone()).or_insert(0) += 1;
    }
    by_line
}

fn record_reads(m: &BTreeMap<String, u64>) -> (u64, u64) {
    let rec: Vec<_> = m
        .iter()
        // The storage's identity is asked of the storage each time.
        .filter(|(l, _)| {
            (l.contains(" vault/") || l.contains(" org/")) && !l.contains("storage-id")
        })
        .collect();
    let total = rec.iter().map(|(_, n)| **n).sum();
    let repeats = rec.iter().map(|(_, n)| **n - 1).sum();
    (total, repeats)
}

#[test]
fn a_two_folder_round_reads_each_record_once() {
    // Before: the same round with the round's kept reads switched off.
    let tmp = tempfile::tempdir().unwrap();
    let (_a, mut b) = pair(tmp.path());
    b.set_round_records_for_tests(false);
    let before = round_reads(&mut b);
    let (before_total, before_repeats) = record_reads(&before);

    let tmp = tempfile::tempdir().unwrap();
    let (_a, mut b) = pair(tmp.path());
    let after = round_reads(&mut b);
    let (after_total, after_repeats) = record_reads(&after);

    eprintln!("record reads in a two-folder round: before {before_total} ({before_repeats} repeats), after {after_total} ({after_repeats} repeats)");
    for (l, n) in after
        .iter()
        .filter(|(l, n)| **n > 1 && l.contains(" vault/"))
    {
        eprintln!("  still repeated {n}x: {l}");
    }
    assert!(before_repeats > 0, "the uncached round repeats reads");
    assert!(after_total < before_total);
    assert_eq!(after_repeats, 0, "reads repeated after the change");
}

/// Device B after a few rounds with nothing new to take in.
fn settled(root: &Path) -> (Engine, Engine) {
    let (mut a, mut b) = pair(root);
    b.sync(None).unwrap();
    a.sync(None).unwrap();
    b.sync(None).unwrap();
    (a, b)
}

/// Reads under `vault/` and listings of records in `m`. The storage's
/// identity is read fresh by design, and letters are not records.
fn vault_traffic(m: &BTreeMap<String, u64>) -> (Vec<String>, u64) {
    let gets = m
        .keys()
        .filter(|l| l.contains(" get vault/") && !l.contains("storage-id"))
        .cloned()
        .collect();
    let lists = m
        .iter()
        .filter(|(l, _)| l.contains(" list vault/") || l.contains(" list_after vault/"))
        .filter(|(l, _)| !l.contains("vault/letters/"))
        .map(|(_, n)| *n)
        .sum();
    (gets, lists)
}

/// The next round still looks for new names, but reads nothing it has read.
#[test]
fn a_round_with_nothing_new_reads_no_record_again() {
    let tmp = tempfile::tempdir().unwrap();
    let (_a, mut b) = settled(tmp.path());
    let calls = Arc::new(StorageCalls::default());
    calls.log_reads.store(true, Ordering::Relaxed);
    b.count_storage_calls(calls.clone());
    // Counting reopens the storages, which drops what was kept.
    b.sync(None).unwrap();
    let before = calls.read_log.lock().unwrap().len();
    b.sync(None).unwrap();
    let log: Vec<String> = calls.read_log.lock().unwrap()[before..].to_vec();
    let mut m = BTreeMap::new();
    for l in &log {
        *m.entry(l.clone()).or_insert(0) += 1;
    }
    let (gets, lists) = vault_traffic(&m);
    assert!(gets.is_empty(), "records read again: {gets:#?}\n{log:#?}");
    assert_eq!(lists, 1, "one listing of vault/: {log:#?}");
    // Reads and listings of the whole round, the identity reads aside.
    let requests = log.iter().filter(|l| !l.contains("storage-id")).count();
    assert!(requests <= 10, "{requests} requests: {log:#?}");
}

/// Bytes replaced under a name a storage already had are not seen by the
/// listing: the record is read again once the kept one is old enough.
#[test]
fn a_record_replaced_under_its_name_is_read_again_when_due() {
    let tmp = tempfile::tempdir().unwrap();
    let (_a, mut b) = settled(tmp.path());
    let calls = Arc::new(StorageCalls::default());
    calls.log_reads.store(true, Ordering::Relaxed);
    b.count_storage_calls(calls.clone());
    b.sync(None).unwrap();
    let name = calls
        .read_log
        .lock()
        .unwrap()
        .iter()
        .find_map(|l| {
            l.strip_prefix("box get ")
                .filter(|n| n.starts_with("vault/devices/"))
                .map(str::to_string)
        })
        .expect("a fresh cache reads the device records");
    fs::write(tmp.path().join("box").join(&name), b"replaced").unwrap();
    let read = |b: &mut Engine| {
        let from = calls.read_log.lock().unwrap().len();
        b.sync(None).unwrap();
        calls.read_log.lock().unwrap()[from..].contains(&format!("box get {name}"))
    };
    assert!(!read(&mut b), "within the interval the kept record is used");
    b.age_kept_records(varsto_core::round_records::full_read_every(false));
    assert!(read(&mut b), "{name} is read from the storage again");
}

/// A removal is a new name: the next round reads it, whatever is kept.
#[test]
fn a_revocation_is_seen_by_the_next_round_with_records_kept() {
    let tmp = tempfile::tempdir().unwrap();
    let (mut a, mut b) = settled(tmp.path());
    let c = common::join_approved(
        &tmp.path().join("c-home"),
        "tablet",
        PASS,
        &a.export_vault_key().unwrap(),
        local(tmp.path()),
        &mut a,
    );
    a.sync(None).unwrap();
    b.sync(None).unwrap();
    b.sync(None).unwrap();
    a.revoke_device("tablet", false).unwrap();
    b.sync(None).unwrap();
    assert!(b
        .status()
        .unwrap()
        .revoked
        .contains_key(c.device_id().as_str()));
    assert_eq!(b.key_epoch(), a.key_epoch());
}

/// A storage that answered early in the round and then goes down: what was
/// kept for it is not served in its place, and the cache never reports it as
/// well (the trouble stays until the storage really answers).
#[test]
fn a_storage_that_goes_down_is_not_answered_from_the_cache() {
    let tmp = tempfile::tempdir().unwrap();
    let (_a, mut b) = pair(tmp.path());
    b.sync_round(|e| {
        let s = e.open_storage("box")?;
        let keys = s.list("vault/devices/")?;
        let first = keys.first().expect("device records").clone();
        assert!(s.get(&first)?.is_some());
        // Kept: a second read is a hit (nothing is down yet).
        assert!(s.get(&first)?.is_some());
        e.set_storage_down_for_tests("box", true);
        // A call that reaches the storage fails and drops what was kept.
        assert!(s.get("chunks/zz/none").is_err());
        assert!(e.storage_health().iter().any(|h| h.down_now));
        assert!(s.get(&first).is_err(), "served from the cache while down");
        assert!(s.list("vault/devices/").is_err());
        assert!(e.storage_health().iter().any(|h| h.down_now));
        Ok(())
    })
    .unwrap();
}

/// A device removed, and the epoch rotated, by another device while a round
/// runs: the round sees both once the kept reads are old enough, and the
/// batches written under the new epoch are taken in.
#[test]
fn a_revocation_and_an_epoch_published_mid_round_are_seen() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let (mut a, key) = Engine::init(&root.join("a-home"), "a", PASS).unwrap();
    a.chunker = ChunkerParams::SMALL;
    a.add_storage(local(root)).unwrap();
    fs::create_dir_all(root.join("a-docs")).unwrap();
    a.add_folder("docs", &root.join("a-docs")).unwrap();
    fs::write(root.join("a-docs/one.txt"), b"before").unwrap();
    a.push("docs").unwrap();
    let mut others = Vec::new();
    for who in ["b", "c"] {
        let mut e = common::join_approved(
            &root.join(format!("{who}-home")),
            who,
            PASS,
            &key,
            local(root),
            &mut a,
        );
        e.chunker = ChunkerParams::SMALL;
        e.attach_folder("docs", &root.join(format!("{who}-docs")), false)
            .unwrap();
        e.sync(None).unwrap();
        others.push(e);
    }
    a.sync(None).unwrap();
    let c = others.pop().unwrap();
    let mut b = others.pop().unwrap();
    let c_id = c.device_id().clone();
    assert_eq!(b.key_epoch(), 0);

    b.sync_round(|e| {
        e.sync(None)?;
        // Another device removes C and writes under the new keys.
        a.revoke_device("c", false)?;
        fs::write(root.join("a-docs/after.txt"), b"under the new epoch")?;
        a.sync(None)?;
        // The kept reads of the round are as old as the limit allows.
        e.set_round_records_max_age_for_tests(std::time::Duration::ZERO);
        e.sync(None)?;
        Ok(())
    })
    .unwrap();
    assert_eq!(b.key_epoch(), 1, "the new vault key was read in the round");
    assert!(b.status().unwrap().revoked.contains_key(c_id.as_str()));
    // Letters arrive after the pull: the next sync takes the file in.
    b.sync(None).unwrap();
    assert_eq!(
        fs::read(root.join("b-docs/after.txt")).unwrap(),
        b"under the new epoch"
    );
    // And nothing was skipped for good: the next rounds agree.
    a.sync(None).unwrap();
    b.sync(None).unwrap();
    let seqs = |e: &Engine| {
        e.ledger_entries()
            .unwrap()
            .iter()
            .filter(|x| x.device != c_id.as_str())
            .count()
    };
    assert_eq!(seqs(&a), seqs(&b));
}
