// SPDX-License-Identifier: AGPL-3.0-only
//! `varsto message send` with the letter in a file or on standard input, a
//! full 60 KiB one, first with the vault opened by the command itself, then
//! through a running service's local API (`POST /api/messages`). In a
//! temporary directory with HOME and the XDG directories pointed there.
#![cfg(unix)]

use std::fs;
use std::io::Write;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

const KEY_ENV: &str = "VARSTO_VAULT_KEY";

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

fn run(root: &Path, home: &Path, args: &[&str]) -> (bool, String, String) {
    let out = cmd(root, home).args(args).output().unwrap();
    (
        out.status.success(),
        String::from_utf8_lossy(&out.stdout).to_string(),
        String::from_utf8_lossy(&out.stderr).to_string(),
    )
}

fn ok(root: &Path, home: &Path, args: &[&str]) -> String {
    let (good, out, err) = run(root, home, args);
    assert!(good, "varsto {args:?} failed: {err}");
    out
}

struct Kill(Child);

impl Drop for Kill {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Printable ASCII from a fixed xorshift, exactly `bytes` long.
fn noisy_text(bytes: usize, seed: u64) -> String {
    let mut x = seed | 1;
    (0..bytes)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            char::from(b'!' + (x % 94) as u8)
        })
        .collect()
}

fn inbox(root: &Path, phone: &Path) -> Vec<String> {
    let v: serde_json::Value =
        serde_json::from_str(&ok(root, phone, &["--json", "message", "list"])).unwrap();
    v.as_array()
        .unwrap()
        .iter()
        .filter(|l| l["place"] == "inbox")
        .map(|l| l["text"].as_str().unwrap().to_string())
        .collect()
}

#[test]
fn message_send_takes_a_full_size_letter_from_a_file_or_standard_input() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let laptop = root.join("laptop");
    let phone = root.join("phone");
    let storage = root.join("storage");
    let init: serde_json::Value =
        serde_json::from_str(&ok(root, &laptop, &["--json", "init", "--name", "laptop"])).unwrap();
    let key = init["vault_key"].as_str().unwrap().to_string();
    ok(
        root,
        &laptop,
        &["storage", "add-local", "box", storage.to_str().unwrap()],
    );
    let joined = cmd(root, &phone)
        .env(KEY_ENV, &key)
        .args([
            "join",
            "--name",
            "phone",
            "--storage-path",
            storage.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        joined.status.success(),
        "{}",
        String::from_utf8_lossy(&joined.stderr)
    );

    // Without a service: a file of exactly 61 440 bytes, with the line
    // ending an editor adds, which is not part of the letter.
    let full = noisy_text(61_440, 1);
    let file = root.join("letter.txt");
    fs::write(&file, format!("{full}\n")).unwrap();
    let out = ok(
        root,
        &laptop,
        &[
            "message",
            "send",
            "--to",
            "phone",
            "--from-file",
            file.to_str().unwrap(),
        ],
    );
    assert!(out.contains("phone"), "{out}");
    assert_eq!(inbox(root, &phone), vec![full.clone()]);

    // Standard input.
    let piped = noisy_text(61_440, 2);
    let mut child = cmd(root, &laptop)
        .args(["message", "send", "--to", "phone", "--from-file", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(piped.as_bytes())
        .unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    // The inbox is ordered by (sent_utc, id), so two letters sent within the
    // same second may come back in either order.
    let mut got = inbox(root, &phone);
    got.sort();
    let mut want = vec![full.clone(), piped.clone()];
    want.sort();
    assert_eq!(got, want);

    // One of the two is required, and only one.
    let (good, _, err) = run(root, &laptop, &["message", "send", "--to", "phone"]);
    assert!(!good && err.contains("--text"), "{err}");

    // Through the service: bytes are counted there too.
    let _service = Kill(
        cmd(root, &laptop)
            .args(["service", "run", "--port", "0", "--interval", "3600"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let t0 = Instant::now();
    while !run(root, &laptop, &["service", "status"])
        .1
        .contains("running:")
    {
        assert!(
            t0.elapsed() < Duration::from_secs(30),
            "the service did not come up"
        );
        std::thread::sleep(Duration::from_millis(200));
    }
    // 30 721 characters of two bytes each: 61 442 bytes.
    fs::write(&file, "ä".repeat(30_721)).unwrap();
    let send = [
        "message",
        "send",
        "--to",
        "phone",
        "--from-file",
        file.to_str().unwrap(),
    ];
    let (good, _, err) = run(root, &laptop, &send);
    assert!(!good && err.contains("61442 bytes"), "{err}");
    let exact = "ä".repeat(30_720);
    fs::write(&file, &exact).unwrap();
    ok(root, &laptop, &send);
    let got = inbox(root, &phone);
    assert_eq!(got.len(), 3);
    // The inbox is listed by the second a letter was sent in, so letters sent
    // within the same second may come in either order: look for the letter.
    assert!(
        got.contains(&exact),
        "the full-size letter is not in the inbox"
    );
}
