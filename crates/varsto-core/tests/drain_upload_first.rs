// SPDX-License-Identifier: AGPL-3.0-only
//! A drain downloads as little as it can: devices that hold the data
//! upload the blocks the other storages lack from their own files (no read
//! from the drained storage), packs whose blocks other devices hold wait
//! for their uploads, and only packs no device can produce are copied
//! whole from a storage. A block is never left without a copy, and an
//! interrupted drain resumes (spec sections 44 and 77.9).

mod common;

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use varsto_core::chunking::ChunkerParams;
use varsto_core::engine::{DrainOptions, DrainRunLimits, DrainRunReport};
use varsto_core::placement::Placement;
use varsto_core::storage::StorageSpec;
use varsto_core::storage_settings::DrainPhase;
use varsto_core::Engine;

const PASS: &str = "correct horse battery staple";

fn dir(name: &str, path: &Path, place: &str) -> StorageSpec {
    StorageSpec::LocalDir {
        name: name.into(),
        path: path.to_path_buf(),
        cold: false,
        carrier: false,
        place: place.into(),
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

fn claimed(e: &Engine, storage: &str) -> BTreeSet<String> {
    e.objects_on_storage(storage).unwrap().into_iter().collect()
}

struct Lab {
    _t: tempfile::TempDir,
    root: PathBuf,
}

impl Lab {
    fn new() -> Lab {
        let t = tempfile::tempdir().unwrap();
        let root = t.path().to_path_buf();
        Lab { _t: t, root }
    }
    fn path(&self, n: &str) -> PathBuf {
        let p = self.root.join(n);
        fs::create_dir_all(&p).unwrap();
        p
    }
}

fn places(places: &[&str]) -> Option<Placement> {
    Some(Placement {
        places: places.iter().map(|p| p.to_string()).collect(),
        ..Default::default()
    })
}

/// A device with a cloud storage "old", a home storage and a folder of
/// files that went out one push each (one pack per file).
fn device(lab: &Lab) -> (Engine, String) {
    let (mut a, key) = Engine::init(&lab.root.join("a"), "laptop", PASS).unwrap();
    a.chunker = ChunkerParams::SMALL;
    a.add_storage(dir("old", &lab.path("old"), "cloud"))
        .unwrap();
    a.add_storage(dir("home", &lab.path("home"), "home"))
        .unwrap();
    let files = lab.path("files");
    a.add_folder("docs", &files).unwrap();
    a.set_placement("docs", places(&["cloud", "home"])).unwrap();
    for i in 0..5u64 {
        fs::write(
            files.join(format!("f{i}.bin")),
            pseudo_random(40_000 + 9_000 * i as usize, i + 1),
        )
        .unwrap();
        a.sync(None).unwrap();
    }
    (a, key)
}

/// Make every pack file of a storage unreadable, as far as the process may
/// (a test running with extra privileges still reads them: the byte counts
/// are asserted as well). Returns whether reads are really refused.
fn forbid_reads(root: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    let files = common::pack_files(root);
    for (p, _) in &files {
        fs::set_permissions(p, fs::Permissions::from_mode(0o000)).unwrap();
    }
    files.first().is_some_and(|(p, _)| fs::read(p).is_err())
}

fn run_all(a: &mut Engine, name: &str, limits: &DrainRunLimits) -> Vec<DrainRunReport> {
    let mut out = Vec::new();
    for _ in 0..40 {
        let r = a.drain_run(name, limits).unwrap();
        let done = r.drained;
        out.push(r);
        if done {
            break;
        }
    }
    out
}

#[test]
fn a_drain_with_local_data_reads_nothing_from_the_source() {
    let lab = Lab::new();
    let (mut a, _) = device(&lab);
    let blocks = claimed(&a, "old");
    assert!(blocks.len() > 8);
    a.add_storage(dir("new", &lab.path("new"), "cloud"))
        .unwrap();
    let plan = a.drain_start("old", &DrainOptions::default()).unwrap();
    assert_eq!(plan.packs_to_download, 0, "{}", plan.summary);
    assert_eq!(plan.bytes_read_here, 0);
    assert!(plan.packs_upload_first > 0);
    assert!(plan.summary.contains("no download"), "{}", plan.summary);
    // Any read of a pack on "old" now fails (or is counted below).
    let refused = forbid_reads(&lab.path("old"));

    let mut runs = 0;
    loop {
        let r = a
            .drain_run(
                "old",
                &DrainRunLimits {
                    max_items: Some(2),
                    ..Default::default()
                },
            )
            .unwrap();
        runs += 1;
        assert_eq!(r.packs_downloaded, 0, "{}", r.summary);
        assert_eq!(r.bytes_downloaded, 0, "{}", r.summary);
        assert_eq!(r.blocks_copied, 0);
        // A block is never left without a copy on the cloud storages.
        let (on_old, on_new) = (claimed(&a, "old"), claimed(&a, "new"));
        for o in &blocks {
            assert!(on_old.contains(o) || on_new.contains(o), "{o} lost");
        }
        if r.drained {
            break;
        }
        assert!(runs < 40, "{}", r.summary);
    }
    assert!(runs > 1, "dropped over several runs");
    assert!(claimed(&a, "old").is_empty());
    assert_eq!(common::object_count(&lab.path("old")), 0);
    let new = claimed(&a, "new");
    for o in &blocks {
        assert!(new.contains(o));
        assert!(common::intact(&lab.path("new"), o));
    }
    let st = &a.drain_statuses().unwrap()[0];
    assert_eq!(st.phase, "drained");
    assert_eq!((st.packs_downloaded, st.bytes_downloaded), (0, 0));
    assert!(st.packs_dropped > 0);
    assert_eq!(st.packs_waiting_upload, 0);
    // Unreadable packs prove nothing was read when the process cannot read
    // them; with extra privileges the counts above are what is asserted.
    eprintln!("reads refused by the file system: {refused}");
}

#[test]
fn a_pack_without_local_files_is_downloaded() {
    let lab = Lab::new();
    let (mut a, _) = device(&lab);
    // A second folder whose files this device frees: its blocks are in no
    // device's files.
    let pics = lab.path("pics");
    a.add_folder("pics", &pics).unwrap();
    a.set_placement("pics", places(&["cloud", "home"])).unwrap();
    fs::write(pics.join("p.bin"), pseudo_random(60_000, 99)).unwrap();
    a.sync(None).unwrap();
    let (freed, _) = a.free_folder("pics").unwrap();
    assert!(freed > 0);
    // The manifest says the device no longer holds the files.
    a.sync(None).unwrap();
    let blocks = claimed(&a, "old");
    a.add_storage(dir("new", &lab.path("new"), "cloud"))
        .unwrap();
    let old_bytes: u64 = a
        .packs_on_storage("old")
        .unwrap()
        .values()
        .map(|c| 256u64 << 10 << (2 * u64::from(*c)))
        .sum();

    let plan = a.drain_start("old", &DrainOptions::default()).unwrap();
    assert!(plan.packs_to_download > 0, "{}", plan.summary);
    assert!(plan.packs_upload_first > 0, "{}", plan.summary);
    assert!(plan.summary.contains("downloaded"), "{}", plan.summary);
    let reports = run_all(&mut a, "old", &DrainRunLimits::default());
    assert!(reports.last().unwrap().drained);
    let downloaded: u64 = reports.iter().map(|r| r.bytes_downloaded).sum();
    let packs: u64 = reports.iter().map(|r| r.packs_downloaded).sum();
    // Only the pack(s) of the freed folder were read, not everything.
    assert!(packs > 0 && downloaded > 0);
    assert!(downloaded < old_bytes, "{downloaded} < {old_bytes}");
    let new = claimed(&a, "new");
    for o in &blocks {
        assert!(new.contains(o), "{o} not on the new storage");
    }
    let st = &a.drain_statuses().unwrap()[0];
    assert_eq!(st.packs_downloaded, packs);
    assert_eq!(st.bytes_downloaded, downloaded);
}

#[test]
fn an_interrupted_drain_resumes_without_downloading() {
    let lab = Lab::new();
    let (mut a, _) = device(&lab);
    let blocks = claimed(&a, "old");
    a.add_storage(dir("new", &lab.path("new"), "cloud"))
        .unwrap();
    a.drain_start(
        "old",
        &DrainOptions {
            remove_when_empty: true,
            ..Default::default()
        },
    )
    .unwrap();
    let r = a
        .drain_run(
            "old",
            &DrainRunLimits {
                max_items: Some(1),
                ..Default::default()
            },
        )
        .unwrap();
    assert!(r.packs_dropped > 0 && !r.drained, "{}", r.summary);
    assert_eq!(r.bytes_downloaded, 0);
    drop(a);
    // The device comes back: the ledger and the local state say where the
    // drain was.
    let mut a = Engine::open(&lab.root.join("a"), PASS).unwrap();
    let st = &a.drain_statuses().unwrap()[0];
    assert!(st.packs_dropped >= r.packs_dropped);
    assert!(a.drains_to_run().contains(&"old".to_string()));
    let r = a.drain_run("old", &DrainRunLimits::default()).unwrap();
    assert!(r.drained && r.removed, "{}", r.summary);
    assert_eq!(r.bytes_downloaded, 0);
    assert!(a.storages().iter().all(|s| s.name() != "old"));
    let new = claimed(&a, "new");
    for o in &blocks {
        assert!(new.contains(o));
    }
}

/// Device A drives the drain but holds no files (freed); device B holds them
/// and has the new storage. Returns (A, B, A's home).
fn two_devices(lab: &Lab) -> (Engine, Engine) {
    let (mut a, key) = device(lab);
    a.add_storage(dir("new", &lab.path("new"), "cloud"))
        .unwrap();
    a.drain_start("old", &DrainOptions::default()).unwrap();
    let mut b = common::join_approved(
        &lab.root.join("b"),
        "phone",
        PASS,
        &key,
        dir("box", &lab.path("old"), "cloud"),
        &mut a,
    );
    b.chunker = ChunkerParams::SMALL;
    b.add_storage(dir("home", &lab.path("home"), "home"))
        .unwrap();
    let bdir = lab.path("b-files");
    b.attach_folder("docs", &bdir, false).unwrap();
    b.sync(None).unwrap();
    assert!(bdir.join("f0.bin").exists(), "B holds the files");
    // A lets go of its copies; B has not got the new storage yet.
    let (freed, _) = a.free_folder("docs").unwrap();
    assert!(freed > 0);
    a.sync(None).unwrap();
    b.sync(None).unwrap();
    a.sync(None).unwrap();
    (a, b)
}

#[test]
fn packs_wait_for_other_devices_to_upload_and_are_then_only_dropped() {
    let lab = Lab::new();
    let (mut a, mut b) = two_devices(&lab);
    let blocks = claimed(&a, "old");
    let refused = forbid_reads(&lab.path("old"));

    // A holds nothing and B has not uploaded yet: the packs wait, and A
    // does not read them from the drained storage.
    let r = a.drain_run("old", &DrainRunLimits::default()).unwrap();
    assert!(!r.drained);
    assert!(r.packs_waiting_upload > 0, "{}", r.summary);
    assert!(r.blocks_waiting_upload > 0);
    assert_eq!((r.packs_downloaded, r.bytes_downloaded), (0, 0));
    assert_eq!(r.blocks_dropped, 0);
    assert_eq!(claimed(&a, "old"), blocks);
    let st = &a.drain_statuses().unwrap()[0];
    assert!(st.packs_waiting_upload > 0);
    assert!(
        st.summary.contains("wait for devices to upload"),
        "{}",
        st.summary
    );
    assert_eq!(st.phase, "draining");

    // B's next sync round uploads what it holds to the new storage (the
    // drained one takes nothing), without touching the drained storage.
    b.add_storage(dir("new", &lab.path("new"), "cloud"))
        .unwrap();
    b.sync(None).unwrap();
    assert!(!claimed(&b, "new").is_empty());
    a.sync(None).unwrap();
    let reports = run_all(&mut a, "old", &DrainRunLimits::default());
    let last = reports.last().unwrap();
    assert!(last.drained, "{}", last.summary);
    assert_eq!(reports.iter().map(|r| r.bytes_downloaded).sum::<u64>(), 0);
    assert_eq!(reports.iter().map(|r| r.packs_downloaded).sum::<u64>(), 0);
    let new = claimed(&a, "new");
    for o in &blocks {
        assert!(new.contains(o), "{o} not on the new storage");
    }
    assert_eq!(
        a.storage_settings("old").drain.unwrap().phase,
        DrainPhase::Drained
    );
    eprintln!("reads refused by the file system: {refused}");
}

#[test]
fn packs_nobody_uploads_are_downloaded_after_the_grace_period() {
    let lab = Lab::new();
    let (mut a, _b) = two_devices(&lab);
    let blocks = claimed(&a, "old");
    let r = a.drain_run("old", &DrainRunLimits::default()).unwrap();
    assert!(r.packs_waiting_upload > 0 && r.packs_downloaded == 0);
    // No pack has left the storage for longer than the grace period: the
    // device that was to upload is away. Age the driver's progress marks.
    let path = lab.root.join("a").join("state").join("drains.json");
    let mut all: serde_json::Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    let st = all.get_mut("old").unwrap();
    st["started_utc"] = 1.into();
    st["progress_utc"] = 1.into();
    fs::write(&path, serde_json::to_vec(&all).unwrap()).unwrap();
    let reports = run_all(&mut a, "old", &DrainRunLimits::default());
    assert!(reports.last().unwrap().drained);
    assert!(reports.iter().map(|r| r.packs_downloaded).sum::<u64>() > 0);
    assert!(reports.iter().map(|r| r.bytes_downloaded).sum::<u64>() > 0);
    let new = claimed(&a, "new");
    for o in &blocks {
        assert!(new.contains(o));
    }
}
