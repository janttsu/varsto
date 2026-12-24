// SPDX-License-Identifier: AGPL-3.0-only
//! `varsto sync` while the background service runs goes through the service
//! and never opens the vault beside it: it is run here without a passphrase,
//! which only the service has. It waits for a round that serves it, also
//! when a long one is running (`VARSTO_TEST_UPLOAD_DELAY_MS`), and reports
//! failures with its exit status. In a temporary directory with HOME and the
//! XDG directories pointed there.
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

/// `varsto sync` with no way to a passphrase.
fn sync(root: &Path, home: &Path, args: &[&str]) -> Command {
    let mut c = cmd(root, home);
    c.env_remove("VARSTO_PASSPHRASE")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .args(args);
    c
}

#[test]
fn sync_goes_through_the_running_service() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let home = root.join("device");
    let (docs, other) = (root.join("docs"), root.join("other"));
    fs::create_dir_all(&docs).unwrap();
    fs::create_dir_all(&other).unwrap();
    // 100 files of one block each; at 100 ms per block the first round's
    // upload takes about ten seconds.
    for i in 0..100u64 {
        fs::write(
            docs.join(format!("f{i:03}.bin")),
            pseudo_random(24 << 10, i + 1),
        )
        .unwrap();
    }
    fs::write(other.join("one.txt"), "one").unwrap();
    ok(root, &home, &["init", "--name", "laptop"]);
    let storage = root.join("storage");
    ok(
        root,
        &home,
        &["storage", "add-local", "box", storage.to_str().unwrap()],
    );
    ok(
        root,
        &home,
        &["folder", "add", "docs", docs.to_str().unwrap()],
    );
    ok(
        root,
        &home,
        &["folder", "add", "other", other.to_str().unwrap()],
    );

    let _service = Kill(
        cmd(root, &home)
            .args(["service", "run", "--port", "0", "--interval", "3600"])
            .env("VARSTO_TEST_UPLOAD_DELAY_MS", "100")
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
    let t0 = Instant::now();
    while state(port, &token)["busy"] != "sync" {
        assert!(
            t0.elapsed() < Duration::from_secs(60),
            "no sync round started"
        );
        std::thread::sleep(Duration::from_millis(100));
    }

    // Asked during the first round: it waits for the round after it.
    let out = sync(root, &home, &["sync"]).output().unwrap();
    let text = String::from_utf8_lossy(&out.stdout).to_string();
    let err = String::from_utf8_lossy(&out.stderr).to_string();
    assert!(out.status.success(), "{text}{err}");
    assert!(text.contains("docs: pulled"), "{text}{err}");
    assert!(text.contains("other: pulled"), "{text}{err}");
    let v = state(port, &token);
    assert!(v["service"]["syncs"].as_u64() >= Some(2), "{v}");
    assert!(v["service"]["round_done"].as_u64() >= Some(2), "{v}");

    // A named folder is the one reported, in the usual JSON shape.
    let out = sync(root, &home, &["--json", "sync", "other"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v.as_array().map(Vec::len), Some(1), "{v}");
    assert_eq!(v[0][0]["folder"], "other", "{v}");
    assert_eq!(v[0][1]["folder"], "other", "{v}");

    let out = sync(root, &home, &["sync", "nothing-here"])
        .output()
        .unwrap();
    assert!(!out.status.success());
    let err = String::from_utf8_lossy(&out.stderr).to_string();
    assert!(err.contains("unknown folder"), "{err}");

    let (status, body) = call(port, &token, "POST", "/api/service/pause", b"{}");
    assert_eq!(status, 200, "{body}");
    let out = sync(root, &home, &["sync"]).output().unwrap();
    assert!(!out.status.success());
    let err = String::from_utf8_lossy(&out.stderr).to_string();
    assert!(err.contains("paused"), "{err}");
}
