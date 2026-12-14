// SPDX-License-Identifier: AGPL-3.0-only
//! A slow storage does not hold up what a device tells its peers (spec
//! section 79.6): with a fast and a slow storage, a new file reaches a peer
//! before the round waits on the slow storage, and the same
//! round still reads the slow storage and writes it everything (a device
//! that reaches only the slow storage gets the file), without counting the
//! slow storage as down.

mod common;

use std::fs;
use std::path::Path;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant};
use varsto_core::chunking::ChunkerParams;
use varsto_core::engine::Fault;
use varsto_core::storage::{StorageCalls, StorageSpec};
use varsto_core::Engine;

const PASS: &str = "correct horse battery staple";

fn spec(root: &Path, name: &str) -> StorageSpec {
    StorageSpec::LocalDir {
        name: name.into(),
        path: root.join(name),
        cold: false,
        carrier: false,
        place: String::new(),
        min_free: None,
    }
}

fn slow_reads(calls: &StorageCalls) -> usize {
    let log = calls.read_log.lock().unwrap();
    log.iter().filter(|l| l.starts_with("slow ")).count()
}

#[test]
fn a_new_file_reaches_the_peer_before_the_slow_storage_is_asked() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let (mut a, key) = Engine::init(&root.join("desk"), "desk", PASS).unwrap();
    a.chunker = ChunkerParams::SMALL;
    a.add_storage(spec(root, "fast")).unwrap();
    a.add_storage(spec(root, "slow")).unwrap();
    fs::create_dir_all(root.join("desk-docs")).unwrap();
    fs::write(root.join("desk-docs/first.txt"), b"first").unwrap();
    a.add_folder("docs", &root.join("desk-docs")).unwrap();
    a.sync(None).unwrap();
    let mut b = common::join_approved(
        &root.join("phone"),
        "phone",
        PASS,
        &key,
        spec(root, "fast"),
        &mut a,
    );
    b.chunker = ChunkerParams::SMALL;
    b.attach_folder("docs", &root.join("phone-docs"), false)
        .unwrap();
    b.sync(None).unwrap();
    let mut c = common::join_approved(
        &root.join("tablet"),
        "tablet",
        PASS,
        &key,
        spec(root, "slow"),
        &mut a,
    );
    c.attach_folder("docs", &root.join("tablet-docs"), false)
        .unwrap();

    let serving = common::p2p::Serving::start(&mut a);
    common::p2p::connect(&mut a, &serving, &mut [&mut b]);
    common::p2p::meet(&mut a);
    a.set_snapshot_sink(Some(serving.sink()));
    // The second storage answers every call after 300 ms; two rounds teach
    // the desk how slow it is.
    a.set_storage_fault_for_tests("slow", Some(Fault::Slow(300)));
    a.sync(None).unwrap();
    a.sync(None).unwrap();
    let calls = Arc::new(StorageCalls::default());
    calls.log_reads.store(true, Ordering::Relaxed);
    a.count_storage_calls(calls.clone());

    let data: Vec<u8> = (0..(1u32 << 20)).map(|i| (i * 7 % 251) as u8).collect();
    fs::write(root.join("desk-docs/new.bin"), &data).unwrap();
    let calls2 = calls.clone();
    let want = data.clone();
    let phone_dir = root.join("phone-docs");
    let phone = std::thread::spawn(move || {
        let t0 = Instant::now();
        while t0.elapsed() < Duration::from_secs(120) {
            let _ = b.pull("docs");
            if fs::read(phone_dir.join("new.bin")).ok().as_deref() == Some(&want[..]) {
                return (b, Some((t0.elapsed(), slow_reads(&calls2))));
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        (b, None)
    });
    let t0 = Instant::now();
    let out = a.sync(None).unwrap();
    let round = t0.elapsed();
    let (_b, got) = phone.join().unwrap();
    let (got_after, slow_reads_then) = got.expect("the phone never got the new file");
    assert!(out[0].0.error.is_none(), "{:?}", out[0].0.error);
    assert!(out[0].1.chunks_uploaded > 0, "{:?}", out[0].1);
    // The phone polls, so it may notice the file just after the first
    // pass ended and the full pass made its first slow call or two; before
    // this change it waited for most of the round's slow calls.
    assert!(
        slow_reads_then <= 2 && got_after * 4 < round,
        "the phone got the file after {slow_reads_then} reads of the slow storage, {got_after:?} into a {round:?} round"
    );
    assert!(
        slow_reads(&calls) > 0,
        "the round never read the slow storage"
    );
    assert!(a.storage_health().is_empty(), "{:?}", a.storage_health());

    // The same round wrote everything to the slow storage too.
    drop(serving);
    c.set_storage_fault_for_tests("fast", Some(Fault::Refused));
    let pull = c.pull("docs").unwrap();
    assert!(pull.files_unavailable.is_empty(), "{pull:?}");
    assert_eq!(fs::read(root.join("tablet-docs/new.bin")).unwrap(), data);
}
