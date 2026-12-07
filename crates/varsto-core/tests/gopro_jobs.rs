// SPDX-License-Identifier: AGPL-3.0-only
//! GoPro jobs against a fake camera (an HTTP server on the loopback
//! interface; nothing goes to a real network): a card of videos and photos
//! is copied, stored and confirmed; a download that stops halfway carries on
//! from its part; a job that is run again fetches nothing; a disk that is
//! too small is filled one batch at a time; a phone with no storage in
//! reach keeps the files and waits; the camera is not safe to erase until
//! the folder's policy holds; and only a confirmed job deletes anything on
//! the camera, and only files that are what was copied.

use std::fs;
use std::path::{Path, PathBuf};
use varsto_core::chunking::ChunkerParams;
use varsto_core::engine::{GoproAddOptions, GoproEnv, GoproFileStatus, GoproJob, GoproState};
use varsto_core::gopro::fake::{FakeCamera, ListMode};
use varsto_core::pool::DiskSpace;
use varsto_core::storage::StorageSpec;
use varsto_core::Engine;

const PASS: &str = "correct horse battery staple";
const SSID: &str = "GP12345678";

fn bytes(seed: u8, n: usize) -> Vec<u8> {
    (0..n)
        .map(|i| (i as u8).wrapping_mul(31).wrapping_add(seed))
        .collect()
}

struct TestEnv {
    now: i64,
    space: Option<DiskSpace>,
    crash_at: Option<&'static str>,
}

impl GoproEnv for TestEnv {
    fn space(&mut self, dir: &Path) -> Option<DiskSpace> {
        self.space.or_else(|| varsto_core::freespace::space_at(dir))
    }
    fn now(&mut self) -> i64 {
        self.now
    }
    fn checkpoint(&mut self, at: &str) -> anyhow::Result<()> {
        if self.crash_at == Some(at) {
            self.crash_at = None;
            anyhow::bail!("simulated crash at {at}");
        }
        Ok(())
    }
    fn blocking(&self) -> bool {
        true
    }
}

fn env() -> TestEnv {
    TestEnv {
        now: 1_800_000_000,
        space: None,
        crash_at: None,
    }
}

struct Lab {
    _tmp: tempfile::TempDir,
    root: PathBuf,
    a: Engine,
    camera: FakeCamera,
}

fn lab() -> Lab {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().to_path_buf();
    let (mut a, _key) = Engine::init(&root.join("a-home"), "phone", PASS).unwrap();
    a.chunker = ChunkerParams::SMALL;
    a.add_storage(StorageSpec::LocalDir {
        name: "box".into(),
        path: root.join("storage"),
        cold: false,
        carrier: false,
        place: String::new(),
        min_free: None,
    })
    .unwrap();
    let camera = FakeCamera::start();
    camera.add(
        "100GOPRO",
        "GX010001.MP4",
        &bytes(1, 300_000),
        1_700_000_100,
    );
    camera.add(
        "100GOPRO",
        "GX010002.MP4",
        &bytes(2, 200_000),
        1_700_000_200,
    );
    camera.add("100GOPRO", "GOPR0003.JPG", &bytes(3, 40_000), 1_700_000_300);
    // Not copied: a thumbnail, and a low-resolution video unless asked for.
    camera.add("100GOPRO", "GX010001.THM", b"thumb", 1_700_000_100);
    camera.add("100GOPRO", "GL010001.LRV", &bytes(4, 50_000), 1_700_000_100);
    Lab {
        _tmp: tmp,
        root,
        a,
        camera,
    }
}

fn options(lab: &Lab, min_copies: u32) -> GoproAddOptions {
    GoproAddOptions {
        ssid: SSID.into(),
        base_url: Some(lab.camera.url()),
        folder: Some("camera".into()),
        storages: vec!["box".into()],
        // A small reserve, independent of the disk the test runs on.
        free_min: varsto_core::freespace::MinFree::parse("1MB").unwrap(),
        spool_parent: lab.root.join("spool"),
        folder_parent: lab.root.join("folders"),
        min_copies: Some(min_copies),
        include_lrv: false,
        delete_after: false,
        mobile_data: false,
        already_in: None,
    }
}

fn add(lab: &mut Lab) -> GoproJob {
    let o = options(lab, 1);
    lab.a.gopro_add(&o).unwrap()
}

/// Step until the job is confirmed or has settled into a wait; the last state.
fn run(lab: &mut Lab, id: &str, env: &mut TestEnv) -> GoproJob {
    let mut last: Option<GoproJob> = None;
    for _ in 0..60 {
        let j = lab.a.gopro_tick(id, env, true).unwrap().unwrap();
        let settled = matches!(
            j.state,
            GoproState::Confirmed
                | GoproState::WaitingSpace
                | GoproState::WaitingNetwork
                | GoproState::WaitingPolicy
                | GoproState::Connecting
                | GoproState::Paused
                | GoproState::Failed
        ) && j.running.is_none();
        // Two equal settled steps in a row: nothing more will happen.
        let same = last
            .as_ref()
            .is_some_and(|l| l.state == j.state && l.text == j.text && l.counts() == j.counts());
        last = Some(j);
        if settled && same {
            break;
        }
    }
    last.unwrap()
}

fn spool_files(job: &GoproJob) -> Vec<String> {
    walkdir::WalkDir::new(&job.spool_dir)
        .into_iter()
        .flatten()
        .filter(|e| e.file_type().is_file())
        .map(|e| e.path().display().to_string())
        .collect()
}

#[test]
fn a_card_is_copied_stored_and_confirmed() {
    let mut lab = lab();
    let job = add(&mut lab);
    let id = job.id.clone();
    let mut env = env();
    let j = run(&mut lab, &id, &mut env);
    assert_eq!(j.state, GoproState::Confirmed, "{j:#?}");
    assert!(j.confirmed_utc.is_some() && j.checked_utc.is_some());
    // Only the media: the thumbnail and the low-resolution video stay out.
    let names: Vec<&str> = j.files.iter().map(|f| f.name.as_str()).collect();
    assert_eq!(names, ["GOPR0003.JPG", "GX010001.MP4", "GX010002.MP4"]);
    assert!(j.files.iter().all(|f| f.status == GoproFileStatus::Stored));
    assert!(spool_files(&j).is_empty(), "{:?}", spool_files(&j));
    for (path, seed, n) in [
        ("100GOPRO/GX010001.MP4", 1, 300_000),
        ("100GOPRO/GX010002.MP4", 2, 200_000),
        ("100GOPRO/GOPR0003.JPG", 3, 40_000),
    ] {
        assert_eq!(
            lab.a.read_file("camera", path).unwrap(),
            bytes(seed, n),
            "{path}"
        );
    }
    assert!(j.text.contains("safe to erase"), "{}", j.text);
    // Nothing was touched on the camera.
    assert!(lab.camera.deleted().is_empty());
    assert!(lab.a.import_verify("camera").unwrap().complete);
    // Every file was fetched once (no thumbnails, no low-resolution video).
    assert!(lab.camera.file_gets() >= 3);
    assert!(!lab
        .camera
        .requests()
        .iter()
        .any(|r| r.contains("GX010001.THM") || r.contains("GL010001.LRV")));
}

#[test]
fn a_download_that_stops_halfway_carries_on_from_its_part() {
    let mut lab = lab();
    let job = add(&mut lab);
    let id = job.id.clone();
    let mut env = env();
    // The first window of the big video ends after 100 000 bytes, the next
    // request is refused: the job keeps the part and tries again later.
    lab.camera.cut_once("GX010001.MP4", 100_000);
    // More refusals than the step retries inside itself.
    lab.camera.fail_next("GX010001.MP4", 4);
    let j = run(&mut lab, &id, &mut env);
    assert_eq!(j.state, GoproState::Connecting, "{j:#?}");
    assert!(j.last_error.is_some() || !j.errors.is_empty(), "{j:#?}");
    let part = j.spool_dir.join("100GOPRO/GX010001.MP4.part");
    assert_eq!(fs::metadata(&part).unwrap().len(), 100_000);
    // Later the camera answers again: the copy goes on from byte 100 000.
    env.now += 600;
    let j = run(&mut lab, &id, &mut env);
    assert_eq!(j.state, GoproState::Confirmed, "{j:#?}");
    assert!(
        lab.camera
            .requests()
            .iter()
            .any(|r| r.contains("GX010001.MP4") && r.contains("bytes=100000-")),
        "{:#?}",
        lab.camera.requests()
    );
    assert_eq!(
        lab.a.read_file("camera", "100GOPRO/GX010001.MP4").unwrap(),
        bytes(1, 300_000)
    );
}

#[test]
fn a_camera_that_ignores_ranges_is_read_whole() {
    let mut lab = lab();
    lab.camera.ignore_ranges(true);
    let job = add(&mut lab);
    let mut env = env();
    let j = run(&mut lab, &job.id, &mut env);
    assert_eq!(j.state, GoproState::Confirmed, "{j:#?}");
    assert_eq!(
        lab.a.read_file("camera", "100GOPRO/GX010002.MP4").unwrap(),
        bytes(2, 200_000)
    );
}

#[test]
fn a_job_run_again_fetches_nothing_it_has() {
    let mut lab = lab();
    let job = add(&mut lab);
    let mut env = env();
    let j = run(&mut lab, &job.id, &mut env);
    assert_eq!(j.state, GoproState::Confirmed);
    let gets = lab.camera.file_gets();
    // Another card's worth of the same camera: one new photo, listed the
    // old-fashioned way this time.
    lab.camera
        .add("100GOPRO", "GOPR0004.JPG", &bytes(9, 10_000), 1_700_000_400);
    lab.camera.set_mode(ListMode::GpMediaList);
    let again = add(&mut lab);
    assert_ne!(again.id, job.id, "a confirmed job makes room for the next");
    let j = run(&mut lab, &again.id, &mut env);
    assert_eq!(j.state, GoproState::Confirmed, "{j:#?}");
    let counts = j.counts();
    assert_eq!((counts.already_stored, counts.stored), (3, 1), "{j:#?}");
    assert_eq!(
        lab.camera.file_gets() - gets,
        // the new photo, plus the end-of-job check's two ranges of it
        3,
        "{:#?}",
        lab.camera.requests()
    );
    assert_eq!(
        lab.a.read_file("camera", "100GOPRO/GOPR0004.JPG").unwrap(),
        bytes(9, 10_000)
    );
    // One folder, no duplicate of the first card.
    assert!(lab.a.import_verify("camera").unwrap().complete);
}

#[test]
fn a_crash_between_download_and_import_loses_nothing() {
    let mut lab = lab();
    let job = add(&mut lab);
    let mut env = env();
    env.crash_at = Some("imported");
    let mut crashed = false;
    for _ in 0..10 {
        if lab.a.gopro_tick(&job.id, &mut env, true).is_err() {
            crashed = true;
            break;
        }
    }
    assert!(crashed, "the simulated crash happened");
    let gets = lab.camera.file_gets();
    let j = run(&mut lab, &job.id, &mut env);
    assert_eq!(j.state, GoproState::Confirmed, "{j:#?}");
    // The files in the spool were imported, not fetched again.
    assert!(
        lab.camera.file_gets() - gets <= 6,
        "{:#?}",
        lab.camera.requests()
    );
}

#[test]
fn a_small_disk_is_filled_one_batch_at_a_time() {
    let mut lab = lab();
    // The reserve is 15 % of the (injected) disk size, not of the real disk.
    let mut o = options(&lab, 1);
    o.free_min = varsto_core::freespace::MinFree::parse("15%").unwrap();
    let job = lab.a.gopro_add(&o).unwrap();
    let id = job.id.clone();
    // The reserve is 15 % of 10 MB; room for about one video above it.
    let total = 10_000_000u64;
    let reserve = total * 15 / 100;
    let mut env = env();
    env.space = Some(DiskSpace {
        free: reserve + 10_000,
        total,
    });
    // Too small for the first file: nothing is fetched.
    let j = run(&mut lab, &id, &mut env);
    assert_eq!(j.state, GoproState::WaitingSpace, "{j:#?}");
    assert!(
        j.need_bytes > 0 && j.text.starts_with("Waiting for room"),
        "{}",
        j.text
    );
    assert_eq!(lab.camera.file_gets(), 0);
    // Room for the biggest file, not for two: each is imported and leaves
    // the spool before the next comes.
    env.space = Some(DiskSpace {
        free: reserve + 320_000,
        total,
    });
    let mut most = 0;
    for _ in 0..60 {
        let j = lab.a.gopro_tick(&id, &mut env, true).unwrap().unwrap();
        most = most.max(
            spool_files(&j)
                .iter()
                .filter(|p| !p.ends_with(".part"))
                .count(),
        );
        if j.state == GoproState::Confirmed {
            break;
        }
    }
    let j = lab.a.gopro_tick(&id, &mut env, true).unwrap().unwrap();
    assert_eq!(j.state, GoproState::Confirmed, "{j:#?}");
    assert!(most <= 2, "{most} files in the spool at once");
}

#[test]
fn with_no_storage_in_reach_the_files_stay_and_the_job_waits() {
    let mut lab = lab();
    let job = add(&mut lab);
    let id = job.id.clone();
    let mut env = env();
    // The home network is away: the storage's directory cannot be used.
    let storage = lab.root.join("storage");
    let away = lab.root.join("storage-away");
    fs::rename(&storage, &away).unwrap();
    fs::write(&storage, b"not a directory").unwrap();
    let j = run(&mut lab, &id, &mut env);
    assert_eq!(j.state, GoproState::WaitingNetwork, "{j:#?}");
    assert!(
        j.text.starts_with("Waiting for Wi-Fi to upload"),
        "{}",
        j.text
    );
    assert_eq!(j.counts().downloaded, 3, "{j:#?}");
    assert_eq!(spool_files(&j).len(), 3);
    assert!(j.confirmed_utc.is_none());
    // The storage is back: everything is uploaded, then confirmed, and the
    // camera was checked on the way (it is not asked again).
    fs::remove_file(&storage).unwrap();
    fs::rename(&away, &storage).unwrap();
    let j = run(&mut lab, &id, &mut env);
    assert_eq!(j.state, GoproState::Confirmed, "{j:#?}");
    assert!(spool_files(&j).is_empty());
}

#[test]
fn it_is_not_safe_to_erase_until_the_policy_holds() {
    let mut lab = lab();
    let o = options(&lab, 2);
    let job = lab.a.gopro_add(&o).unwrap();
    let id = job.id.clone();
    let mut env = env();
    // Two copies wanted, one storage: the files wait in the spool.
    let j = run(&mut lab, &id, &mut env);
    assert_eq!(j.state, GoproState::WaitingPolicy, "{j:#?}");
    assert!(j.text.starts_with("Not safe to erase yet"), "{}", j.text);
    assert!(j.confirmed_utc.is_none());
    assert_eq!(j.counts().downloaded, 3);
    assert!(lab.a.gopro_request_delete(&id).is_err());
    assert!(lab.camera.deleted().is_empty());
    lab.a
        .set_policy(
            "camera",
            Some(varsto_core::policy::Policy {
                min_copies: 1,
                ..Default::default()
            }),
        )
        .unwrap();
    let j = run(&mut lab, &id, &mut env);
    assert_eq!(j.state, GoproState::Confirmed, "{j:#?}");
}

#[test]
fn only_a_confirmed_job_deletes_and_only_what_was_copied() {
    let mut lab = lab();
    let job = add(&mut lab);
    let id = job.id.clone();
    let mut env = env();
    assert!(
        lab.a.gopro_request_delete(&id).is_err(),
        "not confirmed yet"
    );
    let j = run(&mut lab, &id, &mut env);
    assert_eq!(j.state, GoproState::Confirmed);
    assert!(lab.camera.deleted().is_empty(), "off unless asked");
    // A file of the camera changes after the copy; one more is recorded.
    lab.camera
        .add("100GOPRO", "GX010002.MP4", &bytes(7, 5_000), 1_700_000_900);
    lab.camera
        .add("100GOPRO", "GOPR0005.JPG", &bytes(8, 5_000), 1_700_000_950);
    lab.a.gopro_request_delete(&id).unwrap();
    let j = lab.a.gopro_tick(&id, &mut env, true).unwrap().unwrap();
    assert_eq!(
        lab.camera.deleted(),
        ["100GOPRO/GOPR0003.JPG", "100GOPRO/GX010001.MP4"],
        "{j:#?}"
    );
    assert!(
        j.errors
            .iter()
            .any(|e| e.text.contains("changed on the camera")),
        "{:#?}",
        j.errors
    );
    // The changed file and the new one are still there.
    let left: Vec<String> = lab.camera.files().iter().map(|f| f.key()).collect();
    assert!(left.contains(&"100GOPRO/GX010002.MP4".to_string()));
    assert!(left.contains(&"100GOPRO/GOPR0005.JPG".to_string()));
}

#[test]
fn a_file_recorded_during_the_copy_is_copied_too() {
    let mut lab = lab();
    let job = add(&mut lab);
    let id = job.id.clone();
    let mut env = env();
    // List and download, then the camera records a clip before the check.
    for _ in 0..2 {
        lab.a.gopro_tick(&id, &mut env, true).unwrap();
    }
    lab.camera
        .add("100GOPRO", "GX010006.MP4", &bytes(6, 20_000), 1_700_001_000);
    let j = run(&mut lab, &id, &mut env);
    assert_eq!(j.state, GoproState::Confirmed, "{j:#?}");
    assert_eq!(
        lab.a.read_file("camera", "100GOPRO/GX010006.MP4").unwrap(),
        bytes(6, 20_000)
    );
}

#[test]
fn a_camera_that_does_not_answer_is_waited_for() {
    let mut lab = lab();
    let mut o = options(&lab, 1);
    o.base_url = Some("http://127.0.0.1:1".into());
    let job = lab.a.gopro_add(&o).unwrap();
    let mut env = env();
    let j = lab.a.gopro_tick(&job.id, &mut env, true).unwrap().unwrap();
    assert_eq!(j.state, GoproState::Connecting, "{j:#?}");
    assert!(j.text.starts_with("Waiting for the camera"), "{}", j.text);
    assert!(j.next_try_utc > env.now);
    // It is not asked again before the retry time.
    let j2 = lab.a.gopro_tick(&job.id, &mut env, true).unwrap().unwrap();
    assert_eq!(j2.camera_failures, 1);
    // A job for this camera exists already.
    assert!(lab.a.gopro_add(&o).is_err());
    // Paused jobs are not driven; removing one leaves nothing but its folder.
    lab.a.gopro_set_paused(&job.id, true).unwrap();
    assert!(lab.a.gopro_to_run().is_empty());
    lab.a.gopro_remove(&job.id).unwrap();
    assert!(!job.spool_dir.exists());
}

/// A phone on mobile data (`conditions`): the camera folder is Wi-Fi only,
/// so the files wait in the spool; on Wi-Fi they are stored and confirmed.
/// A job told to upload over mobile data does so at once.
#[test]
fn on_mobile_data_the_files_wait_unless_the_job_may_use_it() {
    use varsto_core::conditions::{Conditions, DeviceConditions, Network};
    let cellular = || DeviceConditions {
        network: Network::Cellular,
        metered: true,
        charging: true,
        ..Default::default()
    };
    let mut lab1 = lab();
    let phone = std::sync::Arc::new(Conditions::new(true));
    phone.post(cellular());
    lab1.a.set_conditions(phone.clone());
    let job = add(&mut lab1);
    let id = job.id.clone();
    let mut env1 = env();
    let j = run(&mut lab1, &id, &mut env1);
    assert_eq!(j.state, GoproState::WaitingNetwork, "{j:#?}");
    assert_eq!(spool_files(&j).len(), 3);
    assert!(j.confirmed_utc.is_none());
    phone.post(DeviceConditions {
        network: Network::Wifi,
        metered: false,
        ..cellular()
    });
    let j = run(&mut lab1, &id, &mut env1);
    assert_eq!(j.state, GoproState::Confirmed, "{j:#?}");
    assert!(spool_files(&j).is_empty());

    // Another card, another job that may use mobile data.
    let mut lab = lab();
    let phone = std::sync::Arc::new(Conditions::new(true));
    phone.post(cellular());
    lab.a.set_conditions(phone);
    let mut o = options(&lab, 1);
    o.mobile_data = true;
    let job = lab.a.gopro_add(&o).unwrap();
    assert!(job.mobile_data);
    let j = run(&mut lab, &job.id, &mut env());
    assert_eq!(j.state, GoproState::Confirmed, "{j:#?}");
}

// ----- earlier copies are reused, not fetched again ------------------------------------

/// Three videos of about 2.6 MiB: larger than the check's first and last MiB,
/// so a ranged check is told from a whole download by the request log.
fn big_lab() -> Lab {
    let lab = lab();
    for f in lab.camera.files() {
        lab.camera.remove(&f.dir, &f.name);
    }
    for (name, seed, n, t) in [
        ("GX010101.MP4", 11, 2_700_000, 1_700_001_100),
        ("GX010102.MP4", 12, 2_800_000, 1_700_001_200),
        ("GX010103.MP4", 13, 2_600_000, 1_700_001_300),
    ] {
        lab.camera.add("100GOPRO", name, &bytes(seed, n), t);
    }
    lab
}

fn big(name: &str) -> Vec<u8> {
    match name {
        "GX010101.MP4" => bytes(11, 2_700_000),
        "GX010102.MP4" => bytes(12, 2_800_000),
        _ => bytes(13, 2_600_000),
    }
}

/// The sizes of the ranges the camera served for a file; `None` for a
/// request without a range (a whole download).
fn ranges_of(lab: &Lab, name: &str) -> Vec<Option<u64>> {
    lab.camera
        .requests()
        .iter()
        .filter(|r| r.starts_with("GET /videos/DCIM/") && r.contains(name))
        .map(|r| {
            let spec = r.split("bytes=").nth(1)?;
            let (a, b) = spec.trim().split_once('-')?;
            Some(b.parse::<u64>().ok()? + 1 - a.parse::<u64>().ok()?)
        })
        .collect()
}

fn only_checked(lab: &Lab, name: &str) -> bool {
    let r = ranges_of(lab, name);
    !r.is_empty() && r.iter().all(|x| x.is_some_and(|n| n <= 1 << 20))
}

fn downloaded(lab: &Lab, name: &str) -> bool {
    ranges_of(lab, name)
        .iter()
        .any(|x| x.is_none_or(|n| n > 1 << 20))
}

#[test]
fn a_file_already_in_the_destination_folder_is_not_downloaded() {
    let mut lab = big_lab();
    let job = add(&mut lab);
    // Put by hand, under another path than the job would use.
    lab.a
        .write_file("camera", "by-hand/GX010101.MP4", &big("GX010101.MP4"))
        .unwrap();
    let mut env = env();
    let j = run(&mut lab, &job.id, &mut env);
    assert_eq!(j.state, GoproState::Confirmed, "{j:#?}");
    let c = j.counts();
    assert_eq!(
        (c.already_stored, c.reused_local, c.fetched),
        (1, 0, 2),
        "{j:#?}"
    );
    assert!(
        only_checked(&lab, "GX010101.MP4"),
        "{:#?}",
        lab.camera.requests()
    );
    assert!(downloaded(&lab, "GX010102.MP4") && downloaded(&lab, "GX010103.MP4"));
    assert_eq!(
        j.reuse_summary(),
        "1 already in Varsto, 0 taken from earlier downloads, 2 downloaded"
    );
    // Nothing was imported twice.
    assert!(lab.a.read_file("camera", "100GOPRO/GX010101.MP4").is_err());
    assert!(lab.a.import_verify("camera").unwrap().complete);
}

#[test]
fn earlier_downloads_are_imported_from_disk_and_a_corrupted_one_is_fetched() {
    let mut lab = big_lab();
    let dir = lab.root.join("earlier");
    fs::create_dir_all(dir.join("100GOPRO")).unwrap();
    for n in ["GX010101.MP4", "GX010102.MP4"] {
        fs::write(dir.join("100GOPRO").join(n), big(n)).unwrap();
    }
    // Same size, another tail.
    let mut bad = big("GX010103.MP4");
    let last = bad.len() - 1;
    bad[last] ^= 0xff;
    fs::write(dir.join("100GOPRO/GX010103.MP4"), &bad).unwrap();
    let mut o = options(&lab, 1);
    o.already_in = Some(dir.clone());
    let job = lab.a.gopro_add(&o).unwrap();
    let mut env = env();
    let j = run(&mut lab, &job.id, &mut env);
    assert_eq!(j.state, GoproState::Confirmed, "{j:#?}");
    let c = j.counts();
    assert_eq!(
        (c.already_stored, c.reused_local, c.fetched),
        (0, 2, 1),
        "{j:#?}"
    );
    for n in ["GX010101.MP4", "GX010102.MP4"] {
        assert!(only_checked(&lab, n), "{n}: {:#?}", lab.camera.requests());
    }
    assert!(downloaded(&lab, "GX010103.MP4"));
    assert!(
        j.reuse_notes.iter().any(|n| n.contains("GX010103.MP4")),
        "{:#?}",
        j.reuse_notes
    );
    for n in ["GX010101.MP4", "GX010102.MP4", "GX010103.MP4"] {
        assert_eq!(
            lab.a.read_file("camera", &format!("100GOPRO/{n}")).unwrap(),
            big(n),
            "{n}"
        );
    }
    // The owner's files stay where they are, the corrupted one untouched.
    assert_eq!(fs::read(dir.join("100GOPRO/GX010103.MP4")).unwrap(), bad);
    assert!(dir.join("100GOPRO/GX010101.MP4").exists());
    assert!(spool_files(&j).is_empty());
    assert!(lab.a.import_verify("camera").unwrap().complete);
}

#[test]
fn a_copy_in_another_folder_is_reused_and_must_itself_meet_its_policy() {
    let mut lab = big_lab();
    let other = lab.root.join("other-dir");
    fs::create_dir_all(&other).unwrap();
    lab.a.add_folder("other", &other).unwrap();
    lab.a
        .write_file("other", "clips/GX010102.MP4", &big("GX010102.MP4"))
        .unwrap();
    // Two copies wanted in "other", one storage: not safe to erase yet.
    lab.a
        .set_policy(
            "other",
            Some(varsto_core::policy::Policy {
                min_copies: 2,
                ..Default::default()
            }),
        )
        .unwrap();
    let job = add(&mut lab);
    let mut env = env();
    let j = run(&mut lab, &job.id, &mut env);
    assert_ne!(j.state, GoproState::Confirmed, "{j:#?}");
    assert!(
        j.blockers
            .iter()
            .any(|b| b.contains("GX010102.MP4") && b.contains("other")),
        "{:#?}",
        j.blockers
    );
    assert!(j.confirmed_utc.is_none());
    assert!(lab.a.gopro_request_delete(&job.id).is_err());
    assert!(
        only_checked(&lab, "GX010102.MP4"),
        "{:#?}",
        lab.camera.requests()
    );
    let r = j.files.iter().find(|f| f.name == "GX010102.MP4").unwrap();
    assert_eq!(r.reuse.as_ref().unwrap().folder, "other");
    lab.a
        .set_policy(
            "other",
            Some(varsto_core::policy::Policy {
                min_copies: 1,
                ..Default::default()
            }),
        )
        .unwrap();
    let j = run(&mut lab, &job.id, &mut env);
    assert_eq!(j.state, GoproState::Confirmed, "{j:#?}");
    assert_eq!(j.counts().already_stored, 1);
}

#[test]
fn a_missing_earlier_downloads_directory_is_refused() {
    let mut lab = big_lab();
    let mut o = options(&lab, 1);
    o.already_in = Some(lab.root.join("nope"));
    assert!(lab.a.gopro_add(&o).is_err());
}

#[test]
fn an_older_camera_is_listed_by_its_own_interface_and_kept_awake_by_its_status() {
    let lab = lab();
    lab.camera.set_mode(ListMode::GpMediaList);
    let cam = varsto_core::gopro::Camera::new(&lab.camera.url());
    let l = cam.list().unwrap();
    assert_eq!(l.via, "gp-media-list");
    assert_eq!(l.files.len(), 5);
    // No Open GoPro keep-alive on it: the first try is answered 404, the
    // status request follows and is used from then on.
    cam.keep_alive();
    cam.keep_alive();
    let reqs = lab.camera.requests();
    let count = |p: &str| reqs.iter().filter(|r| r.contains(p)).count();
    assert_eq!(count("/gopro/camera/keep_alive"), 1, "{reqs:#?}");
    assert_eq!(count("/gp/gpControl/status"), 2, "{reqs:#?}");
}
