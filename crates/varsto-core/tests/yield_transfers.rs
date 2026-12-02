// SPDX-License-Identifier: AGPL-3.0-only
//! Long transfers let other requests in (`varsto_core::yielding`, spec
//! section 88): a push, a pull and a sync stop at a safe point soon after
//! the probe says someone waits for the engine, and the next run does the
//! rest without uploading or fetching anything twice and without writing
//! over a file that changed here meanwhile.
//!
//! Stopping early is opt-in (`yielding::allowing`, `Engine::sync_part`):
//! a plain `sync`, `pull` or `push`, and internal steps such as a
//! Strongroom conversion, run to their end whatever the probe says.
//!
//! The probe is process-wide, so the tests of this file run one at a time
//! (`ONE_AT_A_TIME`).

mod common;

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use varsto_core::chunking::ChunkerParams;
use varsto_core::engine::SyncCursor;
use varsto_core::storage::StorageSpec;
use varsto_core::yielding::allowing;
use varsto_core::Engine;

const PASS: &str = "correct horse battery staple";

static ONE_AT_A_TIME: Mutex<()> = Mutex::new(());
/// What the probe answers: "a request waits".
static WANTED: AtomicBool = AtomicBool::new(false);

/// The probe answers `WANTED`, at once (no minimum slice).
fn install_probe() -> std::sync::MutexGuard<'static, ()> {
    let guard = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    WANTED.store(false, Ordering::SeqCst);
    varsto_core::yielding::set_min_slice_for_tests(Duration::ZERO);
    varsto_core::yielding::set_probe(Some(Arc::new(|_| WANTED.load(Ordering::SeqCst))));
    guard
}

fn pseudo_random(len: usize, seed: u64) -> Vec<u8> {
    let mut s = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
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
    let mut out = BTreeMap::new();
    for e in walkdir::WalkDir::new(root)
        .into_iter()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_type().is_file())
    {
        let rel = e.path().strip_prefix(root).unwrap().to_string_lossy();
        if rel.starts_with(".varsto") || rel.contains("/.varsto") {
            continue;
        }
        out.insert(rel.into_owned(), fs::read(e.path()).unwrap());
    }
    out
}

struct Lab {
    _tmp: tempfile::TempDir,
    root: PathBuf,
    spec: StorageSpec,
    key: String,
    a: Engine,
}

impl Lab {
    fn storage(&self) -> PathBuf {
        self.root.join("box")
    }
    fn a_dir(&self, folder: &str) -> PathBuf {
        self.root.join(format!("a-{folder}"))
    }
    /// Device B, joined and approved, with every folder attached.
    fn join_b(&mut self) -> (Engine, PathBuf) {
        let mut b = common::join_approved(
            &self.root.join("b-home"),
            "desk",
            PASS,
            &self.key,
            self.spec.clone(),
            &mut self.a,
        );
        b.chunker = ChunkerParams::SMALL;
        let names: Vec<String> = self
            .a
            .folders()
            .into_iter()
            .map(|(r, _)| r.name.clone())
            .collect();
        for name in &names {
            b.attach_folder(name, &self.root.join(format!("b-{name}")), false)
                .unwrap();
        }
        (b, self.root.join("b-docs"))
    }
}

/// Device A with the (empty) folders synced once.
fn lab(folders: &[&str]) -> Lab {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().to_path_buf();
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
    for f in folders {
        let dir = root.join(format!("a-{f}"));
        fs::create_dir_all(&dir).unwrap();
        a.add_folder(f, &dir).unwrap();
    }
    a.sync(None).unwrap();
    Lab {
        _tmp: tmp,
        root,
        spec,
        key,
        a,
    }
}

/// `n` files of `size` bytes in `dir`, seeded by `seed`.
fn write_files(dir: &Path, n: usize, size: usize, seed: u64) {
    for i in 0..n {
        fs::write(
            dir.join(format!("f{i:03}.bin")),
            pseudo_random(size, seed + i as u64),
        )
        .unwrap();
    }
}

/// Pack writes counted; each takes `delay`; after `want_after` writes the
/// probe says a request waits (and the moment is kept).
struct SlowStorage {
    writes: Arc<AtomicUsize>,
    wanted_at: Arc<Mutex<Option<(Instant, usize)>>>,
}

fn slow_storage(e: &mut Engine, delay: Duration, want_after: Option<usize>) -> SlowStorage {
    let writes = Arc::new(AtomicUsize::new(0));
    let wanted_at = Arc::new(Mutex::new(None));
    let (w, at) = (writes.clone(), wanted_at.clone());
    e.set_pack_target_for_tests(Some(256 << 10));
    e.set_pack_write_hook(Some(Arc::new(move |_name: &str| {
        let n = w.fetch_add(1, Ordering::SeqCst) + 1;
        if want_after.is_some_and(|k| n == k) {
            *at.lock().unwrap() = Some((Instant::now(), n));
            WANTED.store(true, Ordering::SeqCst);
        }
        std::thread::sleep(delay);
        Ok(())
    })));
    SlowStorage { writes, wanted_at }
}

/// No block is stored twice on the storage.
fn assert_no_duplicates(storage: &Path) {
    let blocks = common::blocks(storage);
    let names: BTreeSet<String> = blocks.iter().map(|(o, _, _)| o.clone()).collect();
    assert_eq!(blocks.len(), names.len(), "a block was uploaded twice");
}

#[test]
fn a_push_stops_soon_for_a_request_and_the_next_push_uploads_the_rest_once() {
    let _one = install_probe();
    let mut lab = lab(&["docs"]);
    // About 8 MiB in 40 files: some 30 packs of 256 KiB, each taking
    // 150 ms to write. Without stopping, the push takes several seconds
    // after the request arrives (the writers hold many queued packs).
    write_files(&lab.a_dir("docs"), 40, 200 << 10, 1);
    let slow = slow_storage(&mut lab.a, Duration::from_millis(150), Some(3));

    let first = allowing(|| lab.a.push("docs")).unwrap();
    let returned = Instant::now();
    let (wanted, writes_then) = slow.wanted_at.lock().unwrap().expect("the probe was asked");
    let writes_first = slow.writes.load(Ordering::SeqCst);
    assert!(first.yielded, "{first:?}");
    let waited = returned.duration_since(wanted);
    assert!(
        waited < Duration::from_secs(3),
        "the request waited {waited:?}"
    );
    // Only the packs being written finished; the queued ones were dropped.
    assert!(
        writes_first - writes_then <= 9,
        "{} packs written after the request came",
        writes_first - writes_then
    );

    // The request had the engine; the next push does the rest.
    WANTED.store(false, Ordering::SeqCst);
    let second = allowing(|| lab.a.push("docs")).unwrap();
    assert!(!second.yielded, "{second:?}");
    assert!(second.chunks_uploaded > 0);
    let third = lab.a.push("docs").unwrap();
    assert_eq!(third.chunks_uploaded, 0, "everything is on the storage");
    assert_no_duplicates(&lab.storage());
    assert_eq!(
        first.chunks_uploaded + second.chunks_uploaded,
        common::object_count(&lab.storage()) as u64,
        "every block was uploaded exactly once"
    );

    // Another device gets every file.
    lab.a.set_pack_write_hook(None);
    let (mut b, b_dir) = lab.join_b();
    b.sync(None).unwrap();
    assert_eq!(files_in(&b_dir), files_in(&lab.a_dir("docs")));
}

#[test]
fn a_sync_stops_between_folders_and_goes_on_where_it_stopped() {
    let _one = install_probe();
    let mut lab = lab(&["docs", "pics"]);
    write_files(&lab.a_dir("docs"), 20, 200 << 10, 100);
    write_files(&lab.a_dir("pics"), 20, 200 << 10, 200);
    let slow = slow_storage(&mut lab.a, Duration::from_millis(50), Some(2));

    let mut cursor = SyncCursor::default();
    let first = lab.a.sync_part(None, &mut cursor).unwrap();
    assert!(first.more, "the sync stopped early");
    assert!(first
        .reports
        .last()
        .is_some_and(|(pl, ps)| pl.yielded || ps.yielded));
    assert!(cursor.done.len() < 2);
    WANTED.store(false, Ordering::SeqCst);
    let mut parts = 1;
    let mut uploaded: u64 = first.reports.iter().map(|(_, p)| p.chunks_uploaded).sum();
    loop {
        let part = lab.a.sync_part(None, &mut cursor).unwrap();
        uploaded += part
            .reports
            .iter()
            .map(|(_, p)| p.chunks_uploaded)
            .sum::<u64>();
        parts += 1;
        if !part.more {
            break;
        }
        assert!(parts < 10, "the sync never ended");
    }
    assert_eq!(cursor.done.len(), 2, "both folders synced to the end");
    assert!(slow.writes.load(Ordering::SeqCst) > 0);
    assert_no_duplicates(&lab.storage());
    assert_eq!(uploaded, common::object_count(&lab.storage()) as u64);
    for f in ["docs", "pics"] {
        assert_eq!(lab.a.push(f).unwrap().chunks_uploaded, 0, "{f}");
    }
    lab.a.set_pack_write_hook(None);
    let (mut b, _) = lab.join_b();
    b.sync(None).unwrap();
    for f in ["docs", "pics"] {
        assert_eq!(
            files_in(&lab.root.join(format!("b-{f}"))),
            files_in(&lab.a_dir(f)),
            "{f}"
        );
    }
}

#[test]
fn a_pull_stops_between_files_and_keeps_an_upload_into_the_same_folder() {
    let _one = install_probe();
    let mut lab = lab(&["docs"]);
    const FILES: usize = 30;
    const SIZE: usize = 100 << 10;
    write_files(&lab.a_dir("docs"), FILES, SIZE, 300);
    lab.a.push("docs").unwrap();
    let (mut b, b_dir) = lab.join_b();

    // Every block B fetches takes 20 ms (the whole pull some 12 s); after
    // 1.5 s a request waits.
    varsto_core::activity::set_test_delay_ms(20);
    let wanted_at = Arc::new(Mutex::new(None::<Instant>));
    let at = wanted_at.clone();
    let asker = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(1500));
        *at.lock().unwrap() = Some(Instant::now());
        WANTED.store(true, Ordering::SeqCst);
    });
    let first = allowing(|| b.pull("docs")).unwrap();
    let returned = Instant::now();
    varsto_core::activity::set_test_delay_ms(0);
    asker.join().unwrap();
    assert!(first.yielded, "{first:?}");
    let wanted = wanted_at.lock().unwrap().expect("the probe was asked");
    assert!(
        returned.duration_since(wanted) < Duration::from_secs(2),
        "the request waited {:?}",
        returned.duration_since(wanted)
    );
    let here = files_in(&b_dir);
    assert!(
        !here.is_empty() && here.len() < FILES,
        "{} of {FILES} files after the first part",
        here.len()
    );

    // The request: an upload into the same folder, at a path the pull has
    // not written yet (the phone's camera picked the same name).
    WANTED.store(false, Ordering::SeqCst);
    let theirs = files_in(&lab.a_dir("docs"));
    let path = theirs
        .keys()
        .find(|p| !here.contains_key(*p))
        .unwrap()
        .clone();
    let mine = b"taken on this device".to_vec();
    b.write_file("docs", &path, &mine).unwrap();

    // The pull goes on: the rest arrives, the upload is not written over.
    let second = allowing(|| b.pull("docs")).unwrap();
    assert!(!second.yielded, "{second:?}");
    assert!(second.conflicts >= 1, "{second:?}");
    let after = files_in(&b_dir);
    for (p, content) in &theirs {
        if p != &path {
            assert_eq!(after.get(p), Some(content), "{p}");
        }
    }
    let versions: Vec<&Vec<u8>> = after
        .iter()
        .filter(|(p, _)| {
            *p == &path || p.starts_with(path.trim_end_matches(".bin")) && p.contains("conflict")
        })
        .map(|(_, c)| c)
        .collect();
    assert!(
        versions.contains(&&mine),
        "the upload is kept: {:?}",
        after.keys().collect::<Vec<_>>()
    );
    assert!(
        versions.contains(&&theirs[&path]),
        "the other device's version is kept: {:?}",
        after.keys().collect::<Vec<_>>()
    );
    // Nothing fetched twice: the files taken in the first part were not
    // downloaded again.
    let total: u64 = theirs.values().map(|c| c.len() as u64).sum();
    assert!(
        first.bytes_downloaded + second.bytes_downloaded <= total + SIZE as u64,
        "{} + {} bytes for {total}",
        first.bytes_downloaded,
        second.bytes_downloaded
    );
    // Both devices end with the same files.
    b.sync(None).unwrap();
    lab.a.sync(None).unwrap();
    assert_eq!(files_in(&lab.a_dir("docs")), files_in(&b_dir));
}

/// Every part of a sync makes progress, however long its preamble (reading
/// the ledger, scanning) takes and however eagerly the probe asks: here it
/// asks all the time and the minimum slice is zero.
#[test]
fn every_part_of_a_sync_makes_progress_when_requests_keep_coming() {
    let _one = install_probe();
    let mut lab = lab(&["docs", "pics"]);
    write_files(&lab.a_dir("docs"), 6, 300 << 10, 400);
    write_files(&lab.a_dir("pics"), 6, 300 << 10, 500);
    let _slow = slow_storage(&mut lab.a, Duration::from_millis(20), None);
    WANTED.store(true, Ordering::SeqCst);

    let mut cursor = SyncCursor::default();
    let mut uploaded = 0u64;
    let mut parts = 0;
    loop {
        let before = cursor.done.len();
        let part = lab.a.sync_part(None, &mut cursor).unwrap();
        let up: u64 = part.reports.iter().map(|(_, p)| p.chunks_uploaded).sum();
        parts += 1;
        assert!(
            up > 0 || cursor.done.len() > before,
            "part {parts} made no progress: {:?}",
            part.reports
        );
        uploaded += up;
        if !part.more {
            break;
        }
        assert!(parts < 60, "the sync never ended");
    }
    assert!(parts > 1, "the probe asked all the time: the sync stopped");
    assert_no_duplicates(&lab.storage());
    assert_eq!(uploaded, common::object_count(&lab.storage()) as u64);

    // The other device pulls under the same pressure: every part applies
    // files or ends a folder.
    lab.a.set_pack_write_hook(None);
    WANTED.store(false, Ordering::SeqCst);
    let (mut b, _) = lab.join_b();
    WANTED.store(true, Ordering::SeqCst);
    let mut cursor = SyncCursor::default();
    let mut parts = 0;
    loop {
        let before = cursor.done.len();
        let part = b.sync_part(None, &mut cursor).unwrap();
        let got: u64 = part.reports.iter().map(|(p, _)| p.files_updated).sum();
        parts += 1;
        assert!(
            got > 0 || cursor.done.len() > before,
            "part {parts} made no progress: {:?}",
            part.reports
        );
        if !part.more {
            break;
        }
        assert!(parts < 60, "the sync never ended");
    }
    for f in ["docs", "pics"] {
        assert_eq!(
            files_in(&lab.root.join(format!("b-{f}"))),
            files_in(&lab.a_dir(f)),
            "{f}"
        );
    }
}

/// A Strongroom conversion pulls the folder before it removes the old
/// copies and trusts that pull to be complete: inside an allowed scope with
/// a request waiting all along, the pull still runs to its end and no file
/// is left behind.
#[test]
fn a_strongroom_conversion_never_stops_early_for_a_request() {
    use varsto_core::strongroom::{Method, SoftwareKey};
    let _one = install_probe();
    let mut lab = lab(&["docs"]);
    const FILES: usize = 12;
    // The other device writes files the owner has not pulled yet.
    let (mut b, b_dir) = lab.join_b();
    b.sync(None).unwrap();
    write_files(&b_dir, FILES, 50 << 10, 600);
    b.push("docs").unwrap();
    // The owner converts the folder with a request waiting all along.
    WANTED.store(true, Ordering::SeqCst);
    let sk = SoftwareKey {
        path: lab.root.join("a-home").join("software-security-key"),
    };
    let r = allowing(|| {
        lab.a
            .convert_to_strongroom("docs", Method::Software, &sk, 15)
    })
    .unwrap();
    WANTED.store(false, Ordering::SeqCst);
    assert_eq!(r.files as usize, FILES, "{r:?}");
    assert!(r.cleanup.failures.is_empty(), "{:?}", r.cleanup);
    assert_eq!(files_in(&lab.a_dir("docs")), files_in(&b_dir));
    // A plain sync of the other device (the command line, `restic`) also
    // runs to its end with the request still waiting.
    WANTED.store(true, Ordering::SeqCst);
    let reports = b.sync(None).unwrap();
    WANTED.store(false, Ordering::SeqCst);
    assert!(reports.iter().all(|(pl, ps)| !pl.yielded && !ps.yielded));
}
