// SPDX-License-Identifier: AGPL-3.0-only
//! A device that joins during a long first upload (spec section 79.7):
//! the service's round stops at a safe point (`yielding`), the push ends
//! through its normal tail (the file list is published, the packs stored
//! so far are claimed), the service looks for new devices and peers
//! between the parts, and the next part goes on with the new device as a
//! peer: the device gets every file from the uploader while the storage
//! still takes the upload, and does not upload the same blocks again.
//!
//! The probe is process-wide, so this file holds one test.

mod common;

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use varsto_core::chunking::ChunkerParams;
use varsto_core::engine::{EarlyPublish, SyncCursor};
use varsto_core::storage::StorageSpec;
use varsto_core::Engine;

const PASS: &str = "correct horse battery staple";
const FILES: u64 = 8;

fn spec(root: &Path) -> StorageSpec {
    StorageSpec::LocalDir {
        name: "box".into(),
        path: root.join("box"),
        cold: false,
        carrier: false,
        place: String::new(),
        min_free: None,
    }
}

fn pseudo_random(len: usize, seed: u64) -> Vec<u8> {
    let mut s = seed | 1;
    (0..len)
        .map(|_| {
            s ^= s << 13;
            s ^= s >> 7;
            s ^= s << 17;
            (s & 0xff) as u8
        })
        .collect()
}

fn files_in(root: &Path) -> BTreeMap<String, Vec<u8>> {
    fs::read_dir(root)
        .map(|rd| {
            rd.filter_map(|e| e.ok())
                .filter(|e| e.file_name().to_string_lossy().ends_with(".bin"))
                .map(|e| {
                    (
                        e.file_name().to_string_lossy().into_owned(),
                        fs::read(e.path()).unwrap(),
                    )
                })
                .collect()
        })
        .unwrap_or_default()
}

#[test]
fn a_device_that_joins_during_a_long_upload_gets_the_files_from_the_uploader() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let (mut a, key) = Engine::init(&root.join("desk-home"), "desk", PASS).unwrap();
    a.chunker = ChunkerParams::SMALL;
    a.set_platform_for_tests("linux", None);
    a.add_storage(spec(root)).unwrap();
    let a_dir = root.join("desk-docs");
    a.add_folder("docs", &a_dir).unwrap();
    a.refresh_device_details().unwrap();
    a.sync(None).unwrap();

    // A slow storage: every pack takes 300 ms, so the upload of 8 MiB in
    // 256 KiB packs takes about ten seconds.
    a.set_pack_target_for_tests(Some(256 << 10));
    let written = Arc::new(AtomicUsize::new(0));
    let w = written.clone();
    a.set_pack_write_hook(Some(Arc::new(move |name: &str| {
        if name == "box" {
            std::thread::sleep(Duration::from_millis(300));
            w.fetch_add(1, Ordering::SeqCst);
        }
        Ok(())
    })));
    a.set_early_publish(EarlyPublish {
        bytes: 64 << 20,
        secs: 1,
    });
    let mut wanted = BTreeMap::new();
    for i in 0..FILES {
        let data = pseudo_random(1 << 20, 300 + i);
        fs::write(a_dir.join(format!("f{i}.bin")), &data).unwrap();
        wanted.insert(format!("f{i}.bin"), data);
    }

    // The service's probe: the round stops once the peer check is due.
    let due = Arc::new(AtomicBool::new(false));
    let d = due.clone();
    varsto_core::yielding::set_probe(Some(Arc::new(move |_| d.load(Ordering::SeqCst))));
    varsto_core::yielding::set_min_slice_for_tests(Duration::from_millis(200));

    // The first part of the round: no peer is known; it stops a moment
    // into the upload, when the check is due.
    let stopper = {
        let due = due.clone();
        let written = written.clone();
        std::thread::spawn(move || {
            let t0 = Instant::now();
            while written.load(Ordering::SeqCst) < 2 && t0.elapsed() < Duration::from_secs(60) {
                std::thread::sleep(Duration::from_millis(20));
            }
            due.store(true, Ordering::SeqCst);
        })
    };
    let mut cursor = SyncCursor::default();
    let part = a.sync_part(None, &mut cursor).unwrap();
    stopper.join().unwrap();
    due.store(false, Ordering::SeqCst);
    assert!(part.more, "the round did not stop for the peer check");
    let packs_at_stop = written.load(Ordering::SeqCst);
    let total_packs = (FILES as usize) * 4;
    assert!(
        packs_at_stop < total_packs,
        "the upload ended before the stop"
    );

    // Between the parts: a phone joins and the desk, looking for new
    // devices and peers, makes it a peer (as the service does).
    let mut b = common::join_approved(
        &root.join("phone-home"),
        "phone",
        PASS,
        &key,
        spec(root),
        &mut a,
    );
    b.chunker = ChunkerParams::SMALL;
    b.set_platform_for_tests("android", None);
    b.refresh_device_details().unwrap();
    let b_dir = root.join("phone-docs");
    b.attach_folder("docs", &b_dir, false).unwrap();
    a.refresh_devices().unwrap();
    let serving = common::p2p::Serving::start(&mut a);
    common::p2p::connect(&mut a, &serving, &mut [&mut b]);
    common::p2p::meet(&mut a);
    a.set_snapshot_sink(Some(serving.sink()));
    serving.serve_now(&a);

    // The rest of the round runs while the phone syncs.
    let w2 = written.clone();
    let rest = std::thread::spawn(move || {
        let mut more = true;
        while more {
            more = a.sync_part(None, &mut cursor).unwrap().more;
        }
        (a, w2.load(Ordering::SeqCst))
    });
    let t0 = Instant::now();
    let mut got = None;
    let mut from_peers = 0;
    while t0.elapsed() < Duration::from_secs(120) {
        let r = b.pull("docs").unwrap();
        from_peers += r.chunks_from_peers;
        if files_in(&b_dir) == wanted {
            got = Some(written.load(Ordering::SeqCst));
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    let (mut a, packs_at_end) = rest.join().unwrap();
    let got = got.expect("the phone never got the files");
    assert!(
        got < packs_at_end,
        "the phone got the files only when the upload ended ({got} of {packs_at_end} packs)"
    );
    assert!(from_peers > 0, "nothing came from the desk peer to peer");

    // Afterwards the desk holds the only upload; the phone uploads nothing.
    a.sync(None).unwrap();
    assert_eq!(
        a.status().unwrap().folders[0].chunks_without_storage_copy,
        0
    );
    let out = b.sync(None).unwrap();
    assert_eq!(out[0].1.chunks_uploaded, 0, "{:?}", out[0].1);
    varsto_core::yielding::set_probe(None);
    drop(serving);
}
