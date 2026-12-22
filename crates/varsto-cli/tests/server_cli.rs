// SPDX-License-Identifier: AGPL-3.0-only
//! An untrusted server of the owner's through the `varsto` binary (F-045):
//! one owner command makes the invitation, one server command joins with
//! it; tokens alone go to stdout, so scripts capture them.

use std::fs;
use std::path::Path;
use std::process::Command;

fn run(home: &Path, json: bool, args: &[&str]) -> (bool, String, String) {
    let mut c = Command::new(env!("CARGO_BIN_EXE_varsto"));
    c.arg("--home").arg(home);
    if json {
        c.arg("--json");
    }
    let out = c
        .args(args)
        .env("VARSTO_PASSPHRASE", "test passphrase")
        .output()
        .expect("run varsto");
    (
        out.status.success(),
        String::from_utf8_lossy(&out.stdout).to_string(),
        String::from_utf8_lossy(&out.stderr).to_string(),
    )
}

fn ok(home: &Path, args: &[&str]) -> serde_json::Value {
    let (success, stdout, stderr) = run(home, true, args);
    assert!(success, "varsto {args:?} failed: {stderr}");
    serde_json::from_str(&stdout).unwrap_or(serde_json::Value::String(stdout))
}

/// Only the token on stdout, the explanation on stderr.
fn token(home: &Path, args: &[&str]) -> String {
    let (success, stdout, stderr) = run(home, false, args);
    assert!(success, "varsto {args:?} failed: {stderr}");
    assert_eq!(stdout.lines().count(), 1, "stdout: {stdout:?}");
    assert!(!stderr.is_empty());
    stdout.trim().to_string()
}

#[test]
fn a_server_joins_with_one_token_and_the_replica_waits_for_nothing_else() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let (owner, server) = (root.join("owner"), root.join("server"));
    let store = root.join("server-store");
    let (shared, private) = (root.join("owner-shared"), root.join("owner-private"));

    ok(&owner, &["init", "--name", "laptop"]);
    ok(
        &owner,
        &["storage", "add-local", "server", store.to_str().unwrap()],
    );
    ok(
        &owner,
        &["folder", "add", "docs-shared", shared.to_str().unwrap()],
    );
    ok(
        &owner,
        &["folder", "add", "docs-private", private.to_str().unwrap()],
    );
    fs::write(shared.join("plan.txt"), b"shared plan").unwrap();
    fs::write(private.join("diary.txt"), b"PRIVATE-LINE").unwrap();
    ok(&owner, &["sync"]);

    // `replica token`: the token alone on stdout.
    let t = token(&owner, &["replica", "token"]);
    assert_eq!(t.split('.').count(), 2, "{t}");

    let invite = token(
        &owner,
        &[
            "server",
            "invite",
            "docs-shared",
            "--storage",
            "server",
            "--replica",
        ],
    );
    assert!(invite.starts_with("vsv1."), "{invite}");

    // The token is a secret: from a file (or VARSTO_SERVER_INVITE, or stdin), never argv.
    let (refused, _, err) = run(&server, true, &["server", "join", &invite]);
    assert!(!refused);
    assert!(err.contains("unexpected argument"), "{err}");
    let invite_file = root.join("invite.txt");
    fs::write(&invite_file, format!("{invite}\n")).unwrap();
    let joined = ok(
        &server,
        &[
            "server",
            "join",
            "--token-file",
            invite_file.to_str().unwrap(),
            "--store",
            store.to_str().unwrap(),
            "--folder-dir",
            root.join("server-shared").to_str().unwrap(),
            "--replica-target",
            root.join("server-disk2").to_str().unwrap(),
        ],
    );
    assert_eq!(joined["storage"], "server");
    assert_eq!(
        fs::read(root.join("server-shared").join("plan.txt")).unwrap(),
        b"shared plan"
    );
    // A member device holds one folder's key: nothing of what it cannot
    // open makes its `fsck` fail.
    ok(&server, &["fsck"]);
    let status = ok(&server, &["replica", "status"]);
    assert_eq!(status["holds_keys"], false);
    assert!(status["storage"].as_str().unwrap().starts_with("replica:"));
    ok(&server, &["replica", "run", "--once"]);

    let list = ok(&owner, &["replica", "list"]);
    assert_eq!(list["approved"].as_array().unwrap().len(), 1, "{list}");
    assert!(list["pending"].as_array().unwrap().is_empty());
    let id = list["approved"][0]["id"].as_str().unwrap().to_string();
    ok(&owner, &["replica", "remove", &id]);
    let list = ok(&owner, &["replica", "list"]);
    assert!(list["approved"].as_array().unwrap().is_empty(), "{list}");
    assert_eq!(list["removed"].as_array().unwrap().len(), 1, "{list}");

    // Nothing of docs-private in plaintext on the server.
    for dir in [
        &server,
        &store,
        &root.join("server-disk2"),
        &root.join("server-shared"),
    ] {
        for e in walkdir::WalkDir::new(dir)
            .into_iter()
            .filter_map(|e| e.ok())
        {
            if e.file_type().is_file() {
                let d = fs::read(e.path()).unwrap();
                assert!(
                    !d.windows(12).any(|w| w == b"PRIVATE-LINE"),
                    "plaintext in {}",
                    e.path().display()
                );
            }
        }
    }
}
