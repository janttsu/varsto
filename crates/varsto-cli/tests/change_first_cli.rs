// SPDX-License-Identifier: AGPL-3.0-only
//! A file that changes syncs its own folder alone: the background service
//! remembers which folder it was until the round starts. In a temporary
//! directory with HOME and the XDG directories pointed there.
#![cfg(unix)]

use std::fs;
use std::io::{Read, Write};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

fn cmd(root: &Path, home: &Path) -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_varsto"));
    c.arg("--home")
        .arg(home)
        .env("VARSTO_PASSPHRASE", "test passphrase")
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

fn ok(root: &Path, home: &Path, args: &[&str]) -> String {
    let out = cmd(root, home).args(args).output().unwrap();
    assert!(
        out.status.success(),
        "varsto {args:?} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).to_string()
}

/// Kills the child whatever the test outcome.
struct Kill(Child);

impl Drop for Kill {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// One request to the service; returns (status, body).
fn call(port: u16, token: &str, method: &str, target: &str, body: &[u8]) -> (u16, String) {
    let mut c = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
    c.set_read_timeout(Some(Duration::from_secs(120))).unwrap();
    let head = format!(
        "{method} {target} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\nX-Varsto-Token: {token}\r\nContent-Length: {}\r\n\r\n",
        body.len()
    );
    c.write_all(head.as_bytes()).unwrap();
    c.write_all(body).unwrap();
    let mut out = String::new();
    c.read_to_string(&mut out).unwrap();
    let status = out
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let body = out.split("\r\n\r\n").nth(1).unwrap_or("").to_string();
    (status, body)
}

fn state(port: u16, token: &str) -> serde_json::Value {
    let (status, body) = call(port, token, "GET", "/api/state", b"");
    assert_eq!(status, 200, "{body}");
    serde_json::from_str(&body).unwrap()
}

/// The number of rounds and the last one's summary, once no round has run or
/// started for a few seconds.
fn settled(port: u16, token: &str) -> (u64, String) {
    let t0 = Instant::now();
    let mut seen = (0, Instant::now());
    loop {
        let v = state(port, token);
        let syncs = v["service"]["syncs"].as_u64().unwrap_or(0);
        if syncs != seen.0 || !v["busy"].is_null() {
            seen = (syncs, Instant::now());
        } else if syncs > 0 && seen.1.elapsed() > Duration::from_secs(5) {
            let result = v["service"]["last_result"].as_str().unwrap_or_default();
            return (syncs, result.to_string());
        }
        assert!(
            t0.elapsed() < Duration::from_secs(120),
            "the service never settled: {v}"
        );
        std::thread::sleep(Duration::from_millis(200));
    }
}

#[test]
fn a_changed_file_syncs_its_own_folder_alone() {
    let tmp = tempfile::tempdir().unwrap();
    // The watcher reports resolved paths (macOS: /var is a link).
    let root = &fs::canonicalize(tmp.path()).unwrap();
    let home = root.join("device");
    let (a, b) = (root.join("a"), root.join("b"));
    fs::create_dir_all(&a).unwrap();
    fs::create_dir_all(&b).unwrap();
    fs::write(a.join("one.txt"), "one").unwrap();
    fs::write(b.join("two.txt"), "two").unwrap();
    ok(root, &home, &["init", "--name", "laptop"]);
    let storage = root.join("storage");
    ok(
        root,
        &home,
        &["storage", "add-local", "box", storage.to_str().unwrap()],
    );
    ok(root, &home, &["folder", "add", "a", a.to_str().unwrap()]);
    ok(root, &home, &["folder", "add", "b", b.to_str().unwrap()]);

    let _service = Kill(
        cmd(root, &home)
            .args(["service", "run", "--port", "0", "--interval", "3600"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let t0 = Instant::now();
    let (port, token) = loop {
        if let Ok(s) = fs::read(home.join("service.json")) {
            let v: serde_json::Value = serde_json::from_slice(&s).unwrap_or_default();
            if let (Some(p), Some(t)) = (v["port"].as_u64(), v["token"].as_str()) {
                if std::net::TcpStream::connect(("127.0.0.1", p as u16)).is_ok() {
                    break (p as u16, t.to_string());
                }
            }
        }
        assert!(
            t0.elapsed() < Duration::from_secs(30),
            "the service did not come up"
        );
        std::thread::sleep(Duration::from_millis(200));
    };
    let (before, result) = settled(port, &token);
    assert!(result.starts_with("2 folders:"), "{result}");

    fs::write(b.join("new.txt"), "new").unwrap();
    let t0 = Instant::now();
    while state(port, &token)["service"]["syncs"].as_u64() <= Some(before) {
        assert!(
            t0.elapsed() < Duration::from_secs(60),
            "the change started no round"
        );
        std::thread::sleep(Duration::from_millis(100));
    }
    let (_, result) = settled(port, &token);
    assert!(result.starts_with("1 folders:"), "{result}");
}
