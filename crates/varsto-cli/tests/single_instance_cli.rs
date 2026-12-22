// SPDX-License-Identifier: AGPL-3.0-only
//! One service per device directory: while a service is stopped (and so
//! answers nobody), a second `service run` refuses to start and writes
//! nothing; once the first is gone, a new one starts. In a temporary
//! directory with HOME and the XDG directories pointed there.
#![cfg(unix)]

use std::collections::BTreeMap;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant, SystemTime};

fn cmd(root: &Path, home: &Path) -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_varsto"));
    c.arg("--home")
        .arg(home)
        .env("VARSTO_NO_INSTALL", "1")
        .env("VARSTO_NO_PORT_MAPPING", "1")
        .env("VARSTO_CONDITIONS", "off")
        .env("VARSTO_RENDEZVOUS", "off")
        .env("HOME", root)
        .env("XDG_DATA_HOME", root.join("xdg-data"))
        .env("XDG_CONFIG_HOME", root.join("xdg-config"))
        .env("DBUS_SESSION_BUS_ADDRESS", "disabled:")
        .env_remove("DISPLAY")
        .env_remove("WAYLAND_DISPLAY");
    c
}

/// Kills the child whatever the test outcome (also a stopped one).
struct Kill(Child);

impl Drop for Kill {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn spawn_service(root: &Path, home: &Path, stderr: Stdio) -> Kill {
    Kill(
        cmd(root, home)
            .args(["service", "run", "--port", "0", "--interval", "3600"])
            .stdout(Stdio::null())
            .stderr(stderr)
            .spawn()
            .unwrap(),
    )
}

/// Wait until the service of process `pid` has written `service.json` and
/// answers.
fn wait_up(root: &Path, home: &Path, pid: u32) {
    let t0 = Instant::now();
    loop {
        let out = cmd(root, home)
            .args(["--json", "service", "status"])
            .output()
            .unwrap();
        let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap_or_default();
        if v["pid"].as_u64() == Some(u64::from(pid)) {
            return;
        }
        assert!(
            t0.elapsed() < Duration::from_secs(60),
            "the service did not come up"
        );
        std::thread::sleep(Duration::from_millis(200));
    }
}

/// Every file of the device directory with its size and time of change,
/// except the debug logs, which every command writes.
fn snapshot(dir: &Path, out: &mut BTreeMap<PathBuf, (u64, SystemTime)>) {
    for e in fs::read_dir(dir).unwrap().flatten() {
        let md = e.metadata().unwrap();
        if md.is_dir() {
            if e.file_name() != "logs" {
                snapshot(&e.path(), out);
            }
        } else {
            out.insert(e.path(), (md.len(), md.modified().unwrap()));
        }
    }
}

#[test]
fn a_stopped_service_is_not_replaced_by_a_second_one() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let home = root.join("device");

    let first = spawn_service(root, &home, Stdio::null());
    let pid = first.0.id();
    wait_up(root, &home, pid);
    // Let its start-up writes finish, then stop it.
    std::thread::sleep(Duration::from_secs(2));
    // SAFETY: a signal to the child this test started and has not reaped.
    assert_eq!(unsafe { libc::kill(pid as libc::pid_t, libc::SIGSTOP) }, 0);
    std::thread::sleep(Duration::from_millis(200));
    let mut before = BTreeMap::new();
    snapshot(&home, &mut before);
    let service_json = fs::read(home.join("service.json")).unwrap();

    let t0 = Instant::now();
    let mut second = spawn_service(root, &home, Stdio::piped());
    let status = loop {
        if let Some(s) = second.0.try_wait().unwrap() {
            break s;
        }
        assert!(
            t0.elapsed() < Duration::from_secs(5),
            "the second service did not exit"
        );
        std::thread::sleep(Duration::from_millis(50));
    };
    let mut said = String::new();
    second
        .0
        .stderr
        .as_mut()
        .unwrap()
        .read_to_string(&mut said)
        .unwrap();
    assert_eq!(status.code(), Some(73), "{said}");
    assert!(said.contains(&format!("process {pid}")), "{said}");
    #[cfg(target_os = "linux")]
    assert!(said.contains("stopped"), "{said}");

    assert_eq!(fs::read(home.join("service.json")).unwrap(), service_json);
    let mut after = BTreeMap::new();
    snapshot(&home, &mut after);
    assert_eq!(before, after, "the second service wrote something");

    // A dead service leaves no lock behind, only its files.
    drop(first);
    assert!(home.join("service.json").exists());
    let third = spawn_service(root, &home, Stdio::null());
    wait_up(root, &home, third.0.id());
}
