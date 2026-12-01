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
    lab.camera.fail_next("GX010001.MP4", 1);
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
