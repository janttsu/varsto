// SPDX-License-Identifier: AGPL-3.0-only
//! Remote-run imports: a phone queues an import, a computer of the vault
//! makes the job exactly once, and the phone sees the computer's job row.
//! Two or three engines share one directory storage; the jobs themselves
//! are a fake (the real YouTube and torrent jobs have their own tests).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use varsto_core::engine::{RemoteRunner, RequestSpec};
use varsto_core::import_remote::{
    ImportRequest, Preflight, RemoteJobRow, RemoteState, RunnerInfo, KIND_TORRENT, KIND_YOUTUBE,
};
use varsto_core::storage::StorageCalls;
use varsto_core::storage::StorageSpec;
use varsto_core::Engine;

const PASS: &str = "correct horse battery staple";
const CHANNEL: &str = "https://www.youtube.com/@ExampleMakers";
const GB: u64 = 1_000_000_000;

/// A computer's jobs, shared by every engine opened on it.
#[derive(Clone, Default)]
struct Fake {
    can: bool,
    /// address -> job id
    jobs: Arc<Mutex<BTreeMap<String, String>>>,
    created: Arc<Mutex<u32>>,
    failing: Arc<Mutex<bool>>,
    /// Making a job takes this long (ms).
    slow_ms: u64,
    /// `find` never sees a job: only the saved answers stop a second one.
    blind: bool,
}

impl Fake {
    fn computer() -> Fake {
        Fake {
            can: true,
            ..Default::default()
        }
    }
    fn created(&self) -> u32 {
        *self.created.lock().unwrap()
    }
}

impl RemoteRunner for Fake {
    fn info(&self, _e: &Engine) -> Option<RunnerInfo> {
        self.can.then_some(RunnerInfo {
            torrents: false,
            youtube: true,
            yt_dlp: true,
            transmission: false,
            free_bytes: 100 * GB,
            total_bytes: 500 * GB,
            floor_bytes: 25 * GB,
            space_utc: 1,
        })
    }
    fn find(&self, _e: &Engine, r: &ImportRequest) -> Option<String> {
        if self.blind {
            return None;
        }
        self.jobs.lock().unwrap().get(&r.url).cloned()
    }
    fn create(
        &self,
        _e: &mut Engine,
        r: &ImportRequest,
    ) -> anyhow::Result<(String, Option<Preflight>)> {
        if *self.failing.lock().unwrap() {
            anyhow::bail!("yt-dlp could not list {}", r.url);
        }
        std::thread::sleep(std::time::Duration::from_millis(self.slow_ms));
        let mut n = self.created.lock().unwrap();
        *n += 1;
        let job = format!("youtube:job{n}");
        self.jobs.lock().unwrap().insert(r.url.clone(), job.clone());
        Ok((
            job,
            Some(Preflight {
                free_bytes: 100 * GB,
                reserve_bytes: 75 * GB,
                room_bytes: 25 * GB,
                ..Default::default()
            }),
        ))
    }
    fn row(&self, _e: &Engine, job: &str) -> Option<RemoteJobRow> {
        self.jobs
            .lock()
            .unwrap()
            .values()
            .any(|j| j == job)
            .then(|| RemoteJobRow {
                state: "downloading".into(),
                text: "3 of 5 videos".into(),
                done: 3,
                total: 5,
                unit: "videos".into(),
                title: "Example Makers".into(),
                ..Default::default()
            })
    }
}

struct Lab {
    _tmp: tempfile::TempDir,
    root: PathBuf,
    storage: StorageSpec,
    key: String,
}

impl Lab {
    fn new() -> (Lab, Engine) {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().to_path_buf();
        let storage = StorageSpec::LocalDir {
            name: "box".into(),
            path: root.join("storage"),
            cold: false,
            carrier: false,
            place: String::new(),
            min_free: None,
        };
        let (mut a, key) = Engine::init(&root.join("laptop-home"), "laptop", PASS).unwrap();
        a.add_storage(storage.clone()).unwrap();
        (
            Lab {
                _tmp: tmp,
                root,
                storage,
                key,
            },
            a,
        )
    }

    fn join(&self, name: &str) -> Engine {
        Engine::join(
            &self.home(name),
            name,
            PASS,
            &self.key,
            self.storage.clone(),
        )
        .unwrap()
    }

    fn home(&self, name: &str) -> PathBuf {
        self.root.join(format!("{name}-home"))
    }
}

fn spec(target: &str) -> RequestSpec {
    RequestSpec {
        kind: KIND_YOUTUBE.into(),
        url: CHANNEL.into(),
        folder: "Makers".into(),
        free_min: "15%".into(),
        min_copies: 2,
        target: target.into(),
        ..Default::default()
    }
}

fn state(home: &Path) -> RemoteState {
    RemoteState::load(home)
}

#[test]
fn a_phone_queues_a_computer_runs_it_once_and_the_phone_sees_the_job() {
    let (lab, mut laptop) = Lab::new();
    let mut phone = lab.join("phone");
    let mut tablet = lab.join("tablet");
    laptop.refresh_devices().unwrap();
    let computer = Fake::computer();
    let tablet_fake = Fake::computer();
    let phone_fake = Fake::default();

    // The phone names the computer by its device name; nothing is made yet.
    let req = phone.import_request_queue(spec("laptop")).unwrap();
    assert_eq!(req.target_name, "laptop");
    assert_eq!(req.requested_by_name, "phone");
    assert_eq!(state(&lab.home("phone")).outbox.len(), 1);

    // A computer that was not asked does nothing; the one asked does it.
    tablet.refresh_devices().unwrap();
    let r = tablet.import_remote_round(&tablet_fake).unwrap();
    assert_eq!(r.started, 0);
    let r = laptop.import_remote_round(&computer).unwrap();
    assert_eq!(r.started, 1);
    assert_eq!(computer.created(), 1);
    assert_eq!(tablet_fake.created(), 0);

    // Again and again: still one job.
    for _ in 0..3 {
        let r = laptop.import_remote_round(&computer).unwrap();
        assert_eq!(r.started, 0);
    }
    assert_eq!(computer.created(), 1);

    // The phone learns the answer, drops the request and keeps the row.
    let r = phone.import_remote_round(&phone_fake).unwrap();
    assert_eq!(r.answered, 1);
    let st = state(&lab.home("phone"));
    assert!(st.outbox.is_empty());
    assert_eq!(st.tracked.len(), 1);
    assert_eq!(st.tracked[0].job, "youtube:job1");
    assert_eq!(st.tracked[0].target_name, "laptop");
    // The computers that can run imports: the laptop and the tablet.
    let names: Vec<&str> = st.runners.iter().map(|r| r.name.as_str()).collect();
    assert_eq!(names, ["laptop", "tablet"]);
    assert!(st.runners[0].info.can_run(KIND_YOUTUBE));
    assert!(!st.runners[0].info.can_run(KIND_TORRENT));
    let row = st.tracked[0].row.as_ref().expect("the computer's row");
    assert_eq!(
        (row.state.as_str(), row.done, row.total),
        ("downloading", 3, 5)
    );
    assert_eq!(row.request, req.id);
    assert_eq!(row.preflight.as_ref().unwrap().room_bytes, 25 * GB);
}

#[test]
fn two_engines_on_one_computer_never_make_two_jobs() {
    let (lab, mut laptop) = Lab::new();
    let mut phone = lab.join("phone");
    laptop.refresh_devices().unwrap();
    phone.import_request_queue(spec("laptop")).unwrap();
    let computer = Fake::computer();

    // The service's engine and a command line's engine on one directory.
    let mut second = Engine::open(&lab.home("laptop"), PASS).unwrap();
    second.refresh_devices().unwrap();
    laptop.import_remote_round(&computer).unwrap();
    second.import_remote_round(&computer).unwrap();
    laptop.import_remote_round(&computer).unwrap();
    assert_eq!(computer.created(), 1);

    // A crash after the job was made and before the answer was saved: the
    // job file is there, the answer is not. The next round finds the job.
    let mut st = state(&lab.home("laptop"));
    st.answered.clear();
    st.save(&lab.home("laptop")).unwrap();
    let r = laptop.import_remote_round(&computer).unwrap();
    assert_eq!(r.started, 1, "answered again");
    assert_eq!(computer.created(), 1, "with the job that exists");
    assert_eq!(
        state(&lab.home("laptop")).answered[0].claim.job,
        "youtube:job1"
    );
}

#[test]
fn a_request_taken_back_is_never_run_and_a_device_that_cannot_run_refuses() {
    let (lab, mut laptop) = Lab::new();
    let mut phone = lab.join("phone");
    let mut tablet = lab.join("tablet");
    laptop.refresh_devices().unwrap();
    tablet.refresh_devices().unwrap();
    let computer = Fake::computer();

    let first = phone.import_request_queue(spec("laptop")).unwrap();
    phone.import_request_remove(&first.id).unwrap();
    laptop.import_remote_round(&computer).unwrap();
    assert_eq!(computer.created(), 0);
    assert!(state(&lab.home("phone")).outbox.is_empty());

    // A tablet that runs nothing for others says so.
    let mut s = spec("tablet");
    s.url = "https://www.youtube.com/@Other".into();
    let asked = phone.import_request_queue(s).unwrap();
    let nothing = Fake::default();
    let r = tablet.import_remote_round(&nothing).unwrap();
    assert_eq!(r.started, 0);
    // A tablet without yt-dlp refuses with the reason.
    let no_tool = Fake {
        can: true,
        ..Default::default()
    };
    struct NoTool(Fake);
    impl RemoteRunner for NoTool {
        fn info(&self, e: &Engine) -> Option<RunnerInfo> {
            self.0.info(e).map(|i| RunnerInfo { yt_dlp: false, ..i })
        }
        fn find(&self, e: &Engine, r: &ImportRequest) -> Option<String> {
            self.0.find(e, r)
        }
        fn create(
            &self,
            e: &mut Engine,
            r: &ImportRequest,
        ) -> anyhow::Result<(String, Option<Preflight>)> {
            self.0.create(e, r)
        }
        fn row(&self, e: &Engine, j: &str) -> Option<RemoteJobRow> {
            self.0.row(e, j)
        }
    }
    let r = tablet
        .import_remote_round(&NoTool(no_tool.clone()))
        .unwrap();
    assert_eq!(r.refused, 1);
    assert_eq!(no_tool.created(), 0);
    phone.import_remote_round(&Fake::default()).unwrap();
    let st = state(&lab.home("phone"));
    let t = st.tracked.iter().find(|t| t.request == asked.id).unwrap();
    assert!(t.job.is_empty());
    assert!(
        t.error.contains("yt-dlp") && t.error.contains("YouTube"),
        "{}",
        t.error
    );
    assert_eq!(t.row.as_ref().unwrap().state, "refused");
}

#[test]
fn a_job_that_cannot_be_made_is_tried_again_and_refused_after_an_hour() {
    let (lab, mut laptop) = Lab::new();
    let mut phone = lab.join("phone");
    laptop.refresh_devices().unwrap();
    let req = phone.import_request_queue(spec("laptop")).unwrap();
    let computer = Fake::computer();
    *computer.failing.lock().unwrap() = true;

    for _ in 0..4 {
        let r = laptop.import_remote_round(&computer).unwrap();
        assert_eq!(
            (r.started, r.refused),
            (0, 0),
            "not given up within the hour"
        );
    }
    assert_eq!(state(&lab.home("laptop")).attempts[&req.id].count, 4);

    // An hour on: the next failure is the answer.
    let mut st = state(&lab.home("laptop"));
    st.attempts.get_mut(&req.id).unwrap().first_utc -= 7200;
    st.save(&lab.home("laptop")).unwrap();
    let r = laptop.import_remote_round(&computer).unwrap();
    assert_eq!(r.refused, 1);
    let answered = &state(&lab.home("laptop")).answered[0];
    assert!(answered.claim.job.is_empty());
    assert!(answered.claim.error.contains("could not list"));
    // And it stays answered: no more tries.
    *computer.failing.lock().unwrap() = false;
    laptop.import_remote_round(&computer).unwrap();
    assert_eq!(computer.created(), 0);
}

#[test]
fn only_a_device_of_the_vault_with_a_name_can_be_asked() {
    let (lab, mut laptop) = Lab::new();
    let mut phone = lab.join("phone");
    laptop.refresh_devices().unwrap();
    let e = phone.import_request_queue(spec("nobody")).unwrap_err();
    assert!(format!("{e:#}").contains("no device named nobody"), "{e:#}");
    let e = phone.import_request_queue(spec("phone")).unwrap_err();
    assert!(format!("{e:#}").contains("no device named phone"), "{e:#}");
    let mut bad = spec("laptop");
    bad.url = "https://example.com/watch".into();
    assert!(phone.import_request_queue(bad).is_err());
    let mut bad = spec("laptop");
    bad.kind = KIND_TORRENT.into();
    bad.magnet = "not a magnet".into();
    assert!(phone.import_request_queue(bad).is_err());
    // By id too.
    let id = laptop.device_id().to_string();
    phone.import_request_queue(spec(&id)).unwrap();
}

#[test]
fn what_a_device_publishes_is_only_what_changed_and_old_records_go() {
    let (lab, mut laptop) = Lab::new();
    let mut phone = lab.join("phone");
    laptop.refresh_devices().unwrap();
    let computer = Fake::computer();
    // The computer publishes once; rounds with nothing new write nothing.
    laptop.import_remote_round(&computer).unwrap();
    let count = |root: &Path| {
        walkdir::WalkDir::new(root.join("storage").join("vault").join("import-remote"))
            .into_iter()
            .flatten()
            .filter(|e| e.file_type().is_file())
            .count()
    };
    let one = count(&lab.root);
    assert_eq!(one, 1);
    for _ in 0..3 {
        laptop.import_remote_round(&computer).unwrap();
    }
    assert_eq!(count(&lab.root), one);
    // The phone's request changes the computer's record once it is answered.
    phone.import_request_queue(spec("laptop")).unwrap();
    laptop.import_remote_round(&computer).unwrap();
    assert!(count(&lab.root) > one);
}

#[test]
fn two_processes_racing_for_one_request_make_one_job() {
    let (lab, mut laptop) = Lab::new();
    let mut phone = lab.join("phone");
    laptop.refresh_devices().unwrap();
    phone.import_request_queue(spec("laptop")).unwrap();
    drop(laptop);
    // The service and a command, both on the laptop's directory at once;
    // making a job takes a while and neither sees the other's job file.
    let computer = Fake {
        slow_ms: 400,
        blind: true,
        ..Fake::computer()
    };
    let home = lab.home("laptop");
    let threads: Vec<_> = (0..2)
        .map(|_| {
            let (home, computer) = (home.clone(), computer.clone());
            std::thread::spawn(move || {
                let mut e = Engine::open(&home, PASS).unwrap();
                e.refresh_devices().unwrap();
                e.import_remote_round(&computer).unwrap().started
            })
        })
        .collect();
    let started: u32 = threads.into_iter().map(|t| t.join().unwrap()).sum();
    assert_eq!(started, 1);
    assert_eq!(computer.created(), 1);
    assert_eq!(state(&home).answered.len(), 1);
}

#[test]
fn a_bad_reserve_or_too_many_torrent_files_are_refused_where_they_are_asked() {
    let (lab, mut laptop) = Lab::new();
    let mut phone = lab.join("phone");
    laptop.refresh_devices().unwrap();
    let mut s = spec("laptop");
    s.free_min = "lots".into();
    let e = phone.import_request_queue(s).unwrap_err();
    assert!(format!("{e:#}").contains("lots"), "{e:#}");
    assert!(state(&lab.home("phone")).outbox.is_empty());
    // A valid torrent with many small pieces (about 0.9 MB as a request),
    // queued until the outbox is full.
    let data = vec![7u8; 25_000_000];
    let meta = varsto_core::transmission::make_metainfo("Album", &[("a.flac", &data)], 1024);
    use base64::Engine as _;
    let b64 = base64::engine::general_purpose::STANDARD.encode(&meta);
    assert!(
        b64.len() > 500_000 && b64.len() < 1_400_000,
        "{}",
        b64.len()
    );
    let mut accepted = 0;
    let mut last = None;
    for i in 0..10 {
        let mut s = spec("laptop");
        s.kind = KIND_TORRENT.into();
        s.url.clear();
        s.torrent_b64 = b64.clone();
        s.folder = format!("album{i}");
        match phone.import_request_queue(s) {
            Ok(_) => accepted += 1,
            Err(e) => {
                last = Some(format!("{e:#}"));
                break;
            }
        }
    }
    assert!(accepted >= 1);
    assert!(
        last.as_deref()
            .is_some_and(|e| e.contains("too many .torrent files")),
        "{last:?}"
    );
}

#[test]
fn a_round_with_nothing_new_reads_no_record() {
    let (lab, mut laptop) = Lab::new();
    let mut phone = lab.join("phone");
    laptop.refresh_devices().unwrap();
    phone.import_request_queue(spec("laptop")).unwrap();
    let computer = Fake::computer();
    laptop.import_remote_round(&computer).unwrap();
    phone.import_remote_round(&Fake::default()).unwrap();
    // One more of each settles what the others published.
    laptop.import_remote_round(&computer).unwrap();
    phone.import_remote_round(&Fake::default()).unwrap();

    for (who, fake) in [(&mut laptop, &computer), (&mut phone, &Fake::default())] {
        let calls = Arc::new(StorageCalls::default());
        who.count_storage_calls(calls.clone());
        who.import_remote_round(fake).unwrap();
        who.import_remote_round(fake).unwrap();
        let c = calls.snapshot();
        assert_eq!(
            (c.gets, c.puts, c.deletes),
            (0, 0, 0),
            "an idle round only lists: {c:?}"
        );
        assert!(c.lists > 0);
    }
}
