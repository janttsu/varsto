// SPDX-License-Identifier: PolyForm-Shield-1.0.0
//! A pull of several files reports real progress: the task of the pull
//! carries the bytes and the number of files the pull fetches (from the
//! manifest), the current file with its size, a percentage and a finish
//! time, and never a total of 0 that would read as "stuck". Slowed down by
//! the test hook so that a watcher thread sees the pull mid-flight (its own
//! binary: the hook is process-wide).

mod common;

use std::fs;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use varsto_core::activity::{self, TaskView};
use varsto_core::chunking::ChunkerParams;
use varsto_core::storage::StorageSpec;
use varsto_core::Engine;

const PASS: &str = "correct horse battery staple";

fn pseudo_random(len: usize, mut seed: u64) -> Vec<u8> {
    (0..len)
        .map(|_| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed as u8
        })
        .collect()
}

/// Run `op` slowed down by `ms` per counted step while a thread collects
/// the tasks listed.
fn watch_at<T>(ms: u64, op: impl FnOnce() -> T) -> (T, Vec<TaskView>) {
    let stop = Arc::new(AtomicBool::new(false));
    let s2 = stop.clone();
    let watcher = std::thread::spawn(move || {
        let mut seen = Vec::new();
        while !s2.load(Ordering::Relaxed) {
            seen.extend(activity::tasks());
            std::thread::sleep(Duration::from_millis(100));
        }
        seen
    });
    activity::set_test_delay_ms(ms);
    let out = op();
    activity::set_test_delay_ms(0);
    stop.store(true, Ordering::Relaxed);
    (out, watcher.join().unwrap())
}

#[test]
fn a_multi_file_pull_reports_file_and_folder_totals_percent_and_eta() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let storage = StorageSpec::LocalDir {
        name: "box".into(),
        path: root.join("storage"),
        cold: false,
        carrier: false,
        place: String::new(),
        min_free: None,
    };
    let (mut a, key) = Engine::init(&root.join("a"), "a", PASS).unwrap();
    a.chunker = ChunkerParams::SMALL;
    a.add_storage(storage.clone()).unwrap();
    let docs = root.join("docs-a");
    fs::create_dir_all(&docs).unwrap();
    fs::write(docs.join("readme.txt"), b"hello").unwrap();
    a.add_folder("docs", &docs).unwrap();
    a.push("docs").unwrap();

    let mut b = common::join_approved(&root.join("b"), "b", PASS, &key, storage, &mut a);
    b.attach_folder("docs", &root.join("docs-b"), false)
        .unwrap();
    b.sync(Some("docs")).unwrap();
    assert!(root.join("docs-b/readme.txt").exists());

    // Three new files of different sizes on the other device.
    let sizes = [400_000usize, 600_000, 800_000];
    let mut written = Vec::new();
    for (i, n) in sizes.iter().enumerate() {
        let data = pseudo_random(*n, 11 + i as u64);
        fs::write(docs.join(format!("video-{i}.bin")), &data).unwrap();
        written.push(data);
    }
    a.push("docs").unwrap();
    let total: u64 = sizes.iter().map(|n| *n as u64).sum();

    let (r, seen) = watch_at(12, || b.sync(Some("docs")));
    r.unwrap();
    for (i, data) in written.iter().enumerate() {
        assert_eq!(
            &fs::read(root.join(format!("docs-b/video-{i}.bin"))).unwrap(),
            data
        );
    }
    let pull: Vec<&TaskView> = seen
        .iter()
        .filter(|t| t.kind == "download" && t.phase.is_empty() && t.subject == "docs")
        .collect();
    assert!(!pull.is_empty(), "no pull task among {seen:?}");
    // Never "0 bytes in all" while it fetches: the size is known.
    assert!(pull.iter().all(|t| !t.size_unknown), "{pull:?}");
    let planned: Vec<&&TaskView> = pull.iter().filter(|t| t.files_total == Some(3)).collect();
    assert!(
        !planned.is_empty(),
        "no task with the three files: {pull:?}"
    );
    for t in &planned {
        // The whole pull's bytes match the manifest's sizes.
        assert_eq!(t.total, total, "{t:?}");
        assert!(t.files_done.unwrap() <= 3 && t.done <= t.total, "{t:?}");
        assert!(t.percent.is_some(), "{t:?}");
        assert!(t.stalled_since_utc.is_none(), "{t:?}");
        // The file being fetched carries its own size from the manifest.
        if let Some(ft) = t.file_total {
            assert!(sizes.contains(&(ft as usize)), "{t:?}");
            assert!(t.file_done.unwrap() <= ft, "{t:?}");
        }
    }
    assert!(
        planned
            .iter()
            .any(|t| t.done > 0 && t.file_total.is_some_and(|n| n > 0)),
        "{planned:?}"
    );
    // A finish time from the recent rate, while bytes are left.
    assert!(
        planned
            .iter()
            .any(|t| t.rate > 0 && t.eta_utc.is_some() && t.done < t.total),
        "{planned:?}"
    );
    // Files advance: a later look has more of them done than an earlier one.
    let first = planned.first().unwrap().files_done.unwrap();
    let last = planned.last().unwrap().files_done.unwrap();
    assert!(last > first || last == 3, "{first} then {last}");
    assert!(activity::tasks().is_empty(), "nothing is left");
}
