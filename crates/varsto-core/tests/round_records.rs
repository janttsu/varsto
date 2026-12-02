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
        .filter(|(l, _)| l.contains(" vault/") || l.contains(" org/"))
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

#[test]
fn records_are_read_again_in_the_next_round() {
    let tmp = tempfile::tempdir().unwrap();
    let (_a, mut b) = pair(tmp.path());
    let first = round_reads(&mut b);
    let second = round_reads(&mut b);
    // Nothing is carried over: the second round reads the membership too.
    let key = first
        .keys()
        .find(|l| l.contains(" list vault/devices/") || l.contains(" get vault/devices/"))
        .expect("the round reads the device records")
        .clone();
    assert!(second.contains_key(&key), "{key} not read in round two");
}
