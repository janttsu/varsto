// SPDX-License-Identifier: AGPL-3.0-only
//! Remote-run imports through the binary: a phone (a second device of the
//! vault) asks the laptop to import a YouTube channel and a torrent
//! (`--on laptop`), the laptop picks the requests up and makes the jobs
//! once, and the phone's `import jobs list` shows what the laptop says.
//! Nothing is downloaded: the jobs are only registered.
#![cfg(target_os = "linux")]

use std::path::Path;
use std::process::Command;
use varsto_core::transmission::{fake::FakeTransmission, make_metainfo};

const KEY_ENV: &str = "VARSTO_VAULT_KEY";
const CHANNEL: &str = "https://www.youtube.com/@ExampleMakers";

/// The fake transmission-daemon every command here talks to.
static RPC: std::sync::OnceLock<String> = std::sync::OnceLock::new();

fn cmd(root: &Path, home: &Path) -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_varsto"));
    c.arg("--home")
        .arg(home)
        .env("VARSTO_PASSPHRASE", "test passphrase")
        .env("VARSTO_NO_INSTALL", "1")
        .env("VARSTO_NO_PORT_MAPPING", "1")
        .env("VARSTO_RENDEZVOUS", "off")
        // The programs a computer needs are "found".
        .env("VARSTO_YTDLP", "/nonexistent/yt-dlp")
        .env(
            "VARSTO_TRANSMISSION_URL",
            RPC.get().cloned().unwrap_or_default(),
        )
        .env("VARSTO_FOLDER_ROOT", root.join("folders"))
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

fn json(root: &Path, home: &Path, args: &[&str]) -> serde_json::Value {
    let mut a = vec!["--json"];
    a.extend_from_slice(args);
    serde_json::from_str(&ok(root, home, &a)).unwrap()
}

#[test]
fn a_phone_asks_the_laptop_to_import_and_the_laptop_runs_it_once() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let fake = FakeTransmission::start(root);
    RPC.set(fake.settings().url).unwrap();
    let meta = make_metainfo("Album", &[("a.flac", &b"first file".repeat(50))], 1024);
    std::fs::write(root.join("album.torrent"), &meta).unwrap();
    let (laptop, phone) = (root.join("laptop"), root.join("phone"));
    let storage = root.join("storage");
    let init = json(root, &laptop, &["init", "--name", "laptop"]);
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

    // What cannot be asked.
    let (fine, _, err) = run(
        root,
        &phone,
        &["import", "youtube", CHANNEL, "--on", "nobody"],
    );
    assert!(!fine && err.contains("no device named nobody"), "{err}");
    let (fine, _, err) = run(
        root,
        &phone,
        &[
            "import",
            "youtube",
            CHANNEL,
            "--on",
            "laptop",
            "--download-dir",
            "/tmp/x",
        ],
    );
    assert!(
        !fine && err.contains("its own directory and settings"),
        "{err}"
    );
    let (fine, _, err) = run(
        root,
        &phone,
        &[
            "import",
            "youtube",
            "https://example.com/x",
            "--on",
            "laptop",
        ],
    );
    assert!(!fine, "{err}");

    // The requests.
    let out = ok(
        root,
        &phone,
        &[
            "import", "youtube", CHANNEL, "--on", "laptop", "--folder", "makers",
        ],
    );
    assert!(out.contains("laptop") && out.contains("queued"), "{out}");
    let torrent = json(
        root,
        &phone,
        &[
            "import",
            "torrent",
            root.join("album.torrent").to_str().unwrap(),
            "--on",
            "laptop",
        ],
    );
    assert_eq!(torrent["target_name"], "laptop");
    assert_eq!(torrent["torrent_b64"], "(the .torrent file)");
    let list = json(root, &phone, &["import", "jobs", "list"]);
    let rows = list.as_array().unwrap();
    assert_eq!(rows.len(), 2, "{list}");
    assert!(rows
        .iter()
        .all(|r| r["state"] == "waiting_runner" && r["device"] == "laptop"));
    assert!(rows[0]["text"]
        .as_str()
        .unwrap()
        .contains("Waiting for laptop"));

    // The laptop picks them up, once.
    let first = json(root, &laptop, &["import", "jobs", "pickup"]);
    assert_eq!(first["started"], 2, "{first}");
    let again = json(root, &laptop, &["import", "jobs", "pickup"]);
    assert_eq!(again["started"], 0, "{again}");
    let jobs = json(root, &laptop, &["import", "jobs", "list"]);
    let kinds: Vec<&str> = jobs
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["kind"].as_str().unwrap())
        .collect();
    assert_eq!(
        kinds.iter().filter(|k| **k == "youtube").count(),
        1,
        "{jobs}"
    );
    assert_eq!(
        kinds.iter().filter(|k| **k == "torrent").count(),
        1,
        "{jobs}"
    );

    // The phone sees them, from the laptop's rows.
    let r = json(root, &phone, &["import", "jobs", "pickup"]);
    assert_eq!(r["answered"], 2, "{r}");
    let seen = json(root, &phone, &["import", "jobs", "list"]);
    let seen = seen.as_array().unwrap();
    assert_eq!(seen.len(), 2);
    assert!(seen.iter().all(|r| r["device"] == "laptop"
        && r["id"].as_str().unwrap().starts_with("remote:")
        && r["state"] != "waiting_runner"));
    let youtube = seen.iter().find(|r| r["kind"] == "youtube").unwrap();
    assert_eq!(youtube["folder"], "makers");
    let runners = ok(root, &phone, &["import", "jobs", "runners"]);
    assert!(
        runners.contains("laptop") && runners.contains("YouTube"),
        "{runners}"
    );

    // Taken off the phone's list; the job stays on the laptop.
    let id = youtube["id"].as_str().unwrap().to_string();
    ok(root, &phone, &["import", "jobs", "remove", &id]);
    let seen = json(root, &phone, &["import", "jobs", "list"]);
    assert_eq!(seen.as_array().unwrap().len(), 1);
    let jobs = json(root, &laptop, &["import", "jobs", "list"]);
    assert_eq!(jobs.as_array().unwrap().len(), 2);
}
