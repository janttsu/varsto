// SPDX-License-Identifier: AGPL-3.0-only
//! A published version must always have its data: a file rewritten between
//! the scan and its upload must not leave the file list naming content that
//! neither the author nor a storage can give.
//!
//! The upload is slowed with `VARSTO_TEST_UPLOAD_DELAY_MS`: while the first
//! file waits, the second (not yet read) is rewritten.

mod common;

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use varsto_core::chunking::ChunkerParams;
use varsto_core::engine::HistoryTarget;
use varsto_core::storage::StorageSpec;
use varsto_core::Engine;

const PASS: &str = "correct horse battery staple";

/// Peers: the desk fetches from the laptop, which serves as the service does.
fn connect(p: &mut Pair) -> common::p2p::Serving {
    let serving = common::p2p::Serving::start(&mut p.a);
    common::p2p::connect(&mut p.a, &serving, &mut [&mut p.b]);
    common::p2p::meet(&mut p.a);
    p.a.set_snapshot_sink(Some(serving.sink()));
    serving
}

/// A storage that refuses packs, not as a network failure.
fn refuse_packs(e: &mut Engine) {
    e.set_pack_write_hook(Some(Arc::new(|_: &str| {
        Err(anyhow::anyhow!("permission denied"))
    })));
}

/// Every test of this file sets the same delay before its first push.
fn slow_uploads() {
    std::env::set_var("VARSTO_TEST_UPLOAD_DELAY_MS", "3000");
}

/// Rewrite `file` while the upload of `a.bin` of `folder` waits: the file
/// list is out (with peers) and `file` has not been read for the upload.
fn rewrite_during_upload(
    folder: &'static str,
    file: PathBuf,
    content: &'static [u8],
) -> std::thread::JoinHandle<bool> {
    std::thread::spawn(move || {
        let t0 = Instant::now();
        while t0.elapsed() < Duration::from_secs(60) {
            if varsto_core::progress::all()
                .iter()
                .any(|p| p.kind == "upload" && p.folder == folder && p.path == "a.bin")
            {
                fs::write(&file, content).unwrap();
                return true;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        false
    })
}

struct Pair {
    _tmp: tempfile::TempDir,
    a: Engine,
    b: Engine,
    a_dir: PathBuf,
    b_dir: PathBuf,
}

/// A laptop and a desk sharing `folder`, with one directory as storage.
fn pair(folder: &str) -> Pair {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let spec = StorageSpec::LocalDir {
        name: "box".into(),
        path: root.join("box"),
        cold: false,
        carrier: false,
        place: String::new(),
        min_free: None,
    };
    let (mut a, key) = Engine::init(&root.join("a-home"), "laptop", PASS).unwrap();
    a.chunker = ChunkerParams::SMALL;
    a.add_storage(spec.clone()).unwrap();
    let a_dir = root.join("a-files");
    a.add_folder(folder, &a_dir).unwrap();
    a.sync(None).unwrap();
    let mut b = common::join_approved(&root.join("b-home"), "desk", PASS, &key, spec, &mut a);
    b.chunker = ChunkerParams::SMALL;
    let b_dir = root.join("b-files");
    b.attach_folder(folder, &b_dir, false).unwrap();
    b.sync(None).unwrap();
    Pair {
        _tmp: tmp,
        a,
        b,
        a_dir,
        b_dir,
    }
}

#[test]
fn a_version_announced_to_peers_is_uploaded_even_if_the_file_changes() {
    slow_uploads();
    let mut p = pair("docs");
    let serving = common::p2p::Serving::start(&mut p.a);
    common::p2p::connect(&mut p.a, &serving, &mut [&mut p.b]);
    common::p2p::meet(&mut p.a);
    p.a.set_snapshot_sink(Some(serving.sink()));

    fs::write(p.a_dir.join("a.bin"), b"the first file").unwrap();
    fs::write(p.a_dir.join("b.bin"), b"announced").unwrap();
    let edit = rewrite_during_upload(
        "docs",
        p.a_dir.join("b.bin"),
        b"rewritten during the upload",
    );
    let push = p.a.push("docs").unwrap();
    assert!(edit.join().unwrap(), "the upload was never seen");
    assert_eq!(push.chunks_uploaded, 2, "{push:?}");
    drop(serving);

    // From the storage alone: the version the list names is there.
    p.b.set_peers(None);
    let r = p.b.pull("docs").unwrap();
    assert!(r.files_unavailable.is_empty(), "{r:?}");
    assert_eq!(fs::read(p.b_dir.join("b.bin")).unwrap(), b"announced");

    // The rewrite follows with the next push, and the replaced version can
    // be restored.
    p.a.set_peers(None);
    p.a.push("docs").unwrap();
    let r = p.b.pull("docs").unwrap();
    assert!(r.files_unavailable.is_empty(), "{r:?}");
    assert_eq!(
        fs::read(p.b_dir.join("b.bin")).unwrap(),
        b"rewritten during the upload"
    );
    let list = p.a.history_list("docs", "b.bin").unwrap();
    assert_eq!(list.versions.len(), 1);
    p.a.history_restore(
        "docs",
        "b.bin",
        &list.versions[0].id,
        &HistoryTarget::default(),
        false,
    )
    .unwrap();
    assert_eq!(fs::read(p.a_dir.join("b.bin")).unwrap(), b"announced");
}

#[test]
fn a_file_that_changed_during_the_upload_is_not_named() {
    slow_uploads();
    let mut p = pair("notes");
    fs::write(p.a_dir.join("b.bin"), b"version one").unwrap();
    p.a.sync(None).unwrap();
    p.b.sync(None).unwrap();

    // Without peers nothing is sealed: the new content of `b.bin` is gone
    // before the upload reads it.
    fs::write(p.a_dir.join("a.bin"), b"the first file").unwrap();
    fs::write(p.a_dir.join("b.bin"), b"version two, never uploaded").unwrap();
    let edit = rewrite_during_upload("notes", p.a_dir.join("b.bin"), b"version three");
    let push = p.a.push("notes").unwrap();
    assert!(edit.join().unwrap(), "the upload was never seen");
    assert_eq!(push.files_changed, 2, "{push:?}");
    assert_eq!(push.chunks_uploaded, 1, "{push:?}");

    let r = p.b.pull("notes").unwrap();
    assert!(r.files_unavailable.is_empty(), "{r:?}");
    assert_eq!(fs::read(p.b_dir.join("a.bin")).unwrap(), b"the first file");
    assert_eq!(fs::read(p.b_dir.join("b.bin")).unwrap(), b"version one");

    p.a.push("notes").unwrap();
    let r = p.b.pull("notes").unwrap();
    assert!(r.files_unavailable.is_empty(), "{r:?}");
    assert_eq!(fs::read(p.b_dir.join("b.bin")).unwrap(), b"version three");
}

#[test]
fn peers_get_an_unsealed_file_although_the_upload_fails() {
    slow_uploads();
    let mut p = pair("big");
    let serving = connect(&mut p);
    p.a.set_stage_limit_for_tests(0);
    refuse_packs(&mut p.a);
    fs::write(p.a_dir.join("big.bin"), b"too large to seal").unwrap();
    assert!(p.a.push("big").is_err());
    let r = p.b.pull("big").unwrap();
    assert!(r.files_unavailable.is_empty(), "{r:?}");
    assert_eq!(
        fs::read(p.b_dir.join("big.bin")).unwrap(),
        b"too large to seal"
    );
    drop(serving);
}

#[test]
fn peers_get_an_unsealed_file_before_its_upload_ends() {
    slow_uploads();
    let mut p = pair("long");
    let serving = connect(&mut p);
    p.a.set_stage_limit_for_tests(0);
    // The storage holds the upload until the desk has the file.
    let got = Arc::new(AtomicBool::new(false));
    let timed_out = Arc::new(AtomicBool::new(false));
    let (g, t) = (got.clone(), timed_out.clone());
    p.a.set_pack_write_hook(Some(Arc::new(move |_: &str| {
        let t0 = Instant::now();
        while !g.load(Ordering::SeqCst) {
            if t0.elapsed() > Duration::from_secs(60) {
                t.store(true, Ordering::SeqCst);
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        Ok(())
    })));
    fs::write(p.a_dir.join("big.bin"), b"held by the storage").unwrap();
    let (mut b, b_dir) = (p.b, p.b_dir.clone());
    let desk = std::thread::spawn(move || {
        let t0 = Instant::now();
        while t0.elapsed() < Duration::from_secs(90) {
            b.pull("long").unwrap();
            if fs::read(b_dir.join("big.bin")).is_ok_and(|c| c == b"held by the storage") {
                got.store(true, Ordering::SeqCst);
                return true;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        false
    });
    p.a.push("long").unwrap();
    assert!(desk.join().unwrap(), "the desk never got the file");
    assert!(
        !timed_out.load(Ordering::SeqCst),
        "the desk got the file only after the upload"
    );
    drop(serving);
}

#[test]
fn an_unsealed_file_changed_during_its_upload_is_listed_again_at_once() {
    slow_uploads();
    let mut p = pair("again");
    let serving = connect(&mut p);
    p.a.set_stage_limit_for_tests(0);
    fs::write(p.a_dir.join("a.bin"), b"the first file").unwrap();
    fs::write(p.a_dir.join("b.bin"), b"listed early").unwrap();
    let edit = rewrite_during_upload("again", p.a_dir.join("b.bin"), b"changed before its upload");
    let push = p.a.push("again").unwrap();
    assert!(edit.join().unwrap(), "the upload was never seen");
    assert_eq!(push.chunks_uploaded, 2, "{push:?}");
    drop(serving);
    p.b.set_peers(None);
    let r = p.b.pull("again").unwrap();
    assert!(r.files_unavailable.is_empty(), "{r:?}");
    assert_eq!(
        fs::read(p.b_dir.join("b.bin")).unwrap(),
        b"changed before its upload"
    );
}

#[test]
fn a_sealed_version_is_uploaded_after_the_file_moved_on() {
    slow_uploads();
    let mut p = pair("owed");
    let serving = connect(&mut p);
    refuse_packs(&mut p.a);
    fs::write(p.a_dir.join("f.bin"), b"listed, not uploaded").unwrap();
    assert!(p.a.push("owed").is_err());
    fs::write(p.a_dir.join("f.bin"), b"the next version of it").unwrap();
    p.a.set_pack_write_hook(None);
    let push = p.a.push("owed").unwrap();
    assert_eq!(push.chunks_uploaded, 2, "{push:?}");
    drop(serving);
}

#[test]
fn a_staging_failure_keeps_the_sealed_versions() {
    slow_uploads();
    let mut p = pair("fault");
    let serving = connect(&mut p);
    refuse_packs(&mut p.a);
    fs::write(p.a_dir.join("f.bin"), b"sealed before the failure").unwrap();
    assert!(p.a.push("fault").is_err());

    // Sealing one file fails: the others are sealed, and what was sealed
    // before stays to be uploaded.
    p.a.set_stage_fault_for_tests(Some("a.bin"));
    fs::write(p.a_dir.join("a.bin"), b"cannot be sealed").unwrap();
    fs::write(p.a_dir.join("z.bin"), b"sealed after the failure").unwrap();
    assert!(p.a.push("fault").is_err());

    p.a.set_stage_fault_for_tests(None);
    p.a.set_pack_write_hook(None);
    fs::write(p.a_dir.join("f.bin"), b"f, the next version").unwrap();
    fs::write(p.a_dir.join("z.bin"), b"z, the next version").unwrap();
    let push = p.a.push("fault").unwrap();
    // a.bin, the new f and z, and the sealed versions they replaced.
    assert_eq!(push.chunks_uploaded, 5, "{push:?}");
    drop(serving);
}
