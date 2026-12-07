// SPDX-License-Identifier: AGPL-3.0-only
//! Creating a folder on a slow storage link. The engine is held for the
//! whole call, so every membership record read on a slow link kept the
//! pages and the status answering "busy" for minutes. A new folder is made
//! from this device's copy of the records: no record is read from the
//! storage, only the few new ones are written. Runs against `rclone serve
//! s3` behind a delaying TCP proxy and skips when rclone 1.65+ is missing.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use varsto_core::engine::Engine;
use varsto_core::storage::StorageSpec;

const PASS: &str = "correct horse battery staple";

fn have_rclone_s3_server() -> bool {
    Command::new("rclone")
        .args(["serve", "s3", "--help"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

struct S3Server(Child);

impl Drop for S3Server {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn start_s3(root: &Path, port: u16) -> S3Server {
    let child = Command::new("rclone")
        .args([
            "serve",
            "s3",
            "--addr",
            &format!("127.0.0.1:{port}"),
            "--auth-key",
            "testkey,testsecret",
            "--force-path-style",
            root.to_str().unwrap(),
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn rclone serve s3");
    let deadline = Instant::now() + Duration::from_secs(15);
    while Instant::now() < deadline {
        if TcpStream::connect(("127.0.0.1", port)).is_ok() {
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    S3Server(child)
}

/// Delays every chunk the client sends by `delay_ms` (changeable) and
/// counts the chunks, which stands in for storage round trips.
struct SlowLink {
    delay_ms: Arc<AtomicU64>,
    chunks: Arc<AtomicU64>,
    /// The first line of every chunk that starts a request.
    lines: Arc<Mutex<Vec<String>>>,
}

fn slow_link(listen: u16, target: u16) -> SlowLink {
    let delay_ms = Arc::new(AtomicU64::new(0));
    let chunks = Arc::new(AtomicU64::new(0));
    let lines = Arc::new(Mutex::new(Vec::new()));
    let l = TcpListener::bind(("127.0.0.1", listen)).unwrap();
    let (d, c, ls) = (delay_ms.clone(), chunks.clone(), lines.clone());
    std::thread::spawn(move || {
        for client in l.incoming().flatten() {
            let Ok(server) = TcpStream::connect(("127.0.0.1", target)) else {
                continue;
            };
            let (mut cr, mut sw) = (client.try_clone().unwrap(), server.try_clone().unwrap());
            let (mut sr, mut cw) = (server, client);
            let (d, c, ls) = (d.clone(), c.clone(), ls.clone());
            std::thread::spawn(move || {
                let mut buf = [0u8; 16384];
                while let Ok(n) = cr.read(&mut buf) {
                    if n == 0 {
                        break;
                    }
                    c.fetch_add(1, Ordering::SeqCst);
                    let head = String::from_utf8_lossy(&buf[..n.min(160)]).into_owned();
                    if let Some(l) = head.lines().next() {
                        ls.lock().unwrap().push(l.to_string());
                    }
                    std::thread::sleep(Duration::from_millis(d.load(Ordering::SeqCst)));
                    if sw.write_all(&buf[..n]).is_err() {
                        break;
                    }
                }
            });
            std::thread::spawn(move || {
                let mut buf = [0u8; 16384];
                while let Ok(n) = sr.read(&mut buf) {
                    if n == 0 || cw.write_all(&buf[..n]).is_err() {
                        break;
                    }
                }
            });
        }
    });
    SlowLink {
        delay_ms,
        chunks,
        lines,
    }
}

#[test]
fn a_new_folder_reads_nothing_from_a_slow_storage() {
    if !have_rclone_s3_server() {
        eprintln!("rclone 1.65+ with `serve s3` not installed; skipping");
        return;
    }
    let data = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(data.path().join("bucket1")).unwrap();
    let (backend, front) = (free_port(), free_port());
    let _server = start_s3(data.path(), backend);
    let link = slow_link(front, backend);
    let spec = StorageSpec::S3 {
        name: "slowbox".into(),
        endpoint: format!("http://127.0.0.1:{front}"),
        region: "us-east-1".into(),
        bucket: "bucket1".into(),
        prefix: "varsto".into(),
        access_key_id: "testkey".into(),
        secret_ref: String::new(),
        path_style: true,
        storage_class: None,
        cold: false,
        place: String::new(),
        allow_insecure_http: false,
    };
    std::env::set_var("VARSTO_S3_SECRET_SLOWBOX", "testsecret");
    let root = tempfile::tempdir().unwrap();
    let (mut a, _key) = Engine::init(&root.path().join("a"), "laptop", PASS).unwrap();
    a.add_storage_with_secret(spec, Some("testsecret".into()))
        .unwrap();
    // Several folders and a second device's worth of records to read: the
    // old path read all of them again for every new folder.
    for n in ["docs", "music", "scans"] {
        a.add_folder(n, &root.path().join(n)).unwrap();
    }
    assert_eq!(a.records_waiting3(), 0);

    // The link turns slow (a phone on a bad connection).
    link.delay_ms.store(150, Ordering::SeqCst);
    let before = link.chunks.load(Ordering::SeqCst);
    link.lines.lock().unwrap().clear();
    let t = Instant::now();
    a.add_folder("photos", &root.path().join("photos")).unwrap();
    let took = t.elapsed();
    let used = link.chunks.load(Ordering::SeqCst) - before;
    // Before: dozens of reads in a row, at slow-link speed each. Now: the new
    // records are written, nothing is read.
    assert!(
        took < Duration::from_secs(20),
        "creating a folder waited {took:?} on the storage ({used} chunks)"
    );
    assert!(used < 40, "{used} chunks to the storage for one folder");
    // No record of the vault is read: no device, other folder, request or
    // grant of another folder is listed or fetched.
    let lines = link.lines.lock().unwrap().clone();
    for l in &lines {
        for other in ["devices", "requests", "epochs", "strongroom"] {
            assert!(
                !l.contains(&format!("vault/{other}")) && !l.contains(&format!("vault%2F{other}")),
                "read of {other} while creating a folder: {l}"
            );
        }
        assert!(
            !l.starts_with("GET /bucket1/varsto/vault/"),
            "record fetched while creating a folder: {l}"
        );
    }

    // The folder is complete here at once, a second one of the same name is
    // refused, and what the storage got is all there.
    assert!(a.folders().iter().any(|(r, _)| r.name == "photos"));
    assert!(root.path().join("photos").is_dir());
    assert!(a.add_folder("Photos", &root.path().join("p2")).is_err());
    assert!(a.f3_members("photos").is_ok());
    link.delay_ms.store(0, Ordering::SeqCst);
    a.flush_records3().unwrap();
    assert_eq!(a.records_waiting3(), 0);
    let names: Vec<String> = a
        .f3_folders()
        .unwrap()
        .into_iter()
        .map(|f| f.folder)
        .collect();
    for n in ["docs", "music", "scans", "photos"] {
        assert!(names.iter().any(|f| f == n), "{n} missing from {names:?}");
    }
}
