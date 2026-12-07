// SPDX-License-Identifier: AGPL-3.0-only
//! `varsto storage share | request | requests | approve | deny | cancel`:
//! what the commands refuse and what they list, without a network. The
//! exchange itself (two devices over one bucket) is covered by the core
//! tests. In a temporary directory with HOME and the XDG directories
//! pointed there.
#![cfg(unix)]

use std::path::Path;
use std::process::Command;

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

fn pair(root: &Path) -> (std::path::PathBuf, std::path::PathBuf) {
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
    (laptop, phone)
}

#[test]
fn the_share_commands_refuse_what_cannot_be_given_and_list_nothing_at_first() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let (laptop, phone) = pair(root);

    // Nothing open to begin with, in both views.
    let out = ok(root, &laptop, &["storage", "requests"]);
    assert!(!out.contains("asks for"), "{out}");
    let v: serde_json::Value =
        serde_json::from_str(&ok(root, &laptop, &["--json", "storage", "requests"])).unwrap();
    assert!(v.is_object() || v.is_array(), "{v}");

    // A local folder is never given away, only an S3 bucket.
    let (good, _, err) = run(root, &laptop, &["storage", "share", "box", "--to", "phone"]);
    assert!(!good, "a local folder must not be offered");
    assert!(err.contains("cannot be given"), "{err}");

    // Unknown storage, unknown device, unknown request ids.
    let (good, _, _) = run(
        root,
        &laptop,
        &["storage", "share", "nothing", "--to", "phone"],
    );
    assert!(!good);
    let (good, _, _) = run(
        root,
        &laptop,
        &["storage", "request", "nothing", "--from", "phone"],
    );
    assert!(!good);
    for sub in ["approve", "deny", "cancel", "accept", "decline"] {
        let mut args = vec!["storage", sub, "00000000"];
        if sub == "approve" {
            args.extend(["--words", "one two three four five six"]);
        }
        let (good, _, _) = run(root, &phone, &args);
        assert!(!good, "{sub} of an unknown id must fail");
    }

    // The lifetime is capped: more than 24 hours is refused.
    let (good, _, err) = run(
        root,
        &laptop,
        &["storage", "share", "box", "--to", "phone", "--valid", "2d"],
    );
    assert!(!good, "{err}");
}
