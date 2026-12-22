// SPDX-License-Identifier: AGPL-3.0-only
//! Pairing through the binary (storage format 3, `pair::v3`): `pair offer
//! --folders` shows the joining device's name and six words and asks, the
//! joining side shows the same six words, the ticked folder is granted and
//! no other, and a device the person declines gets nothing.
use serde_json::Value;
use std::io::{BufRead, BufReader, Read, Write};
use std::path::Path;
use std::process::{Child, Command, Stdio};

fn cmd(home: &Path) -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_varsto"));
    c.arg("--home")
        .arg(home)
        .env("VARSTO_PASSPHRASE", "test passphrase")
        .env("VARSTO_NO_INSTALL", "1")
        .env("VARSTO_NO_PORT_MAPPING", "1")
        .env("VARSTO_CONDITIONS", "off")
        .env("VARSTO_RENDEZVOUS", "off")
        .env_remove("VARSTO_RECOVERY_WORDS");
    c
}

fn text(b: &[u8]) -> String {
    String::from_utf8_lossy(b).to_string()
}

fn ok(home: &Path, args: &[&str]) -> Value {
    let o = cmd(home).arg("--json").args(args).output().unwrap();
    assert!(o.status.success(), "varsto {args:?}: {}", text(&o.stderr));
    serde_json::from_str(&text(&o.stdout)).unwrap_or(Value::Null)
}

/// `pair offer`; returns the child (still running, its standard input
/// open for the words), and the code and port it printed.
fn offer(home: &Path, args: &[&str]) -> (Child, String, u16) {
    let mut child = cmd(home)
        .arg("--json")
        .args(["pair", "offer"])
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut out = BufReader::new(child.stdout.take().unwrap());
    let mut line = String::new();
    out.read_line(&mut line).unwrap();
    let v: Value = serde_json::from_str(line.trim()).unwrap_or_else(|e| panic!("{e}: {line}"));
    // The rest of the output is read when the child ends.
    std::thread::spawn(move || {
        let mut rest = String::new();
        let _ = out.read_to_string(&mut rest);
    });
    (
        child,
        v["code"].as_str().unwrap().to_string(),
        v["port"].as_u64().unwrap() as u16,
    )
}

/// `pair join`, running; its standard error is read up to the line with
/// this device's six words, which are returned with the reader and child.
#[allow(clippy::zombie_processes)]
fn join_start(
    home: &Path,
    name: &str,
    code: &str,
    port: u16,
) -> (Child, String, BufReader<std::process::ChildStderr>, String) {
    let mut child = cmd(home)
        .args(["pair", "join", "--name", name, "--code", code])
        .arg("--address")
        .arg(format!("127.0.0.1:{port}"))
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut err = BufReader::new(child.stderr.take().unwrap());
    let prefix = "This device's six words: ";
    let mut seen = String::new();
    loop {
        let mut line = String::new();
        assert!(err.read_line(&mut line).unwrap() > 0, "no words in {seen}");
        seen.push_str(&line);
        if let Some(w) = line.strip_prefix(prefix) {
            return (child, w.trim().to_string(), err, seen);
        }
    }
}

/// Finish a started join: the rest of its output.
fn join_end(
    child: Child,
    mut err: BufReader<std::process::ChildStderr>,
    mut seen: String,
) -> (bool, String, String) {
    let mut rest = String::new();
    let _ = err.read_to_string(&mut rest);
    seen.push_str(&rest);
    let o = child.wait_with_output().unwrap();
    (o.status.success(), seen, text(&o.stdout))
}

/// The files under the storage's grants, by path.
fn grants(storage: &Path) -> Vec<String> {
    let mut out = Vec::new();
    let mut dirs = vec![storage.join("vault").join("grants")];
    while let Some(d) = dirs.pop() {
        for e in std::fs::read_dir(d).into_iter().flatten().flatten() {
            if e.path().is_dir() {
                dirs.push(e.path());
            } else {
                out.push(e.path().display().to_string());
            }
        }
    }
    out.sort();
    out
}

#[test]
fn a_joiner_that_quits_after_the_words_gets_no_grant() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let (a, b) = (root.join("a"), root.join("b"));
    let storage = root.join("storage");
    ok(&a, &["init", "--name", "alpha"]);
    ok(
        &a,
        &["storage", "add-local", "box", storage.to_str().unwrap()],
    );
    ok(&a, &["folder", "create-f3", "docs"]);
    let before = grants(&storage);
    assert!(!before.is_empty(), "the creator's own grant");

    let (mut child, code, port) = offer(&a, &["--folders", "docs"]);
    let mut err = BufReader::new(child.stderr.take().unwrap());
    let (mut jchild, mine, _jerr, _) = join_start(&b, "phone", &code, port);
    let mut seen = String::new();
    while !seen.contains("phone asks to join.") {
        assert!(err.read_line(&mut seen).unwrap() > 0, "not asked: {seen}");
    }
    // The joining device goes away before the person answers.
    jchild.kill().unwrap();
    jchild.wait().unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(format!("{mine}\n").as_bytes())
        .unwrap();
    // The offer stays open for another try; give a wrong order time to show.
    std::thread::sleep(std::time::Duration::from_secs(5));
    let after = grants(&storage);
    child.kill().unwrap();
    child.wait().unwrap();
    assert_eq!(before, after, "no grant for a device that never joined");
    let members = ok(&a, &["folder", "members", "docs"]);
    assert_eq!(members["participants"].as_array().unwrap().len(), 1);
}

#[test]
fn pairing_asks_shows_both_sides_the_words_and_grants_only_the_named_folder() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let (a, b, c) = (root.join("a"), root.join("b"), root.join("c"));
    let storage = root.join("storage");
    ok(&a, &["init", "--name", "alpha"]);
    ok(
        &a,
        &["storage", "add-local", "box", storage.to_str().unwrap()],
    );
    ok(&a, &["folder", "create-f3", "docs"]);
    ok(&a, &["folder", "create-f3", "photos"]);

    // The person types the words the joining device shows.
    let (mut child, code, port) = offer(&a, &["--folders", "docs"]);
    let (jchild, mine, jerr_r, seen) = join_start(&b, "phone", &code, port);
    assert_eq!(mine.split(' ').count(), 6, "{mine}");
    child
        .stdin
        .take()
        .unwrap()
        .write_all(format!("{mine}\n").as_bytes())
        .unwrap();
    let offered = child.wait_with_output().unwrap();
    let (joined_ok, jerr, jout) = join_end(jchild, jerr_r, seen);
    let oerr = text(&offered.stderr);
    assert!(joined_ok, "join: {jerr}");
    assert!(offered.status.success(), "offer: {oerr}");
    // The offering device names the joiner but does not print its words.
    assert!(oerr.contains("phone asks to join."), "{oerr}");
    assert!(!oerr.contains(&mine), "{oerr}");
    assert!(oerr.contains("Type the six words"), "{oerr}");
    assert!(jout.contains("joined vault"), "{jout}");

    // The named folder is granted to the new device, the other is not.
    let has = |folder: &str| {
        ok(&a, &["folder", "members", folder])["participants"]
            .as_array()
            .unwrap()
            .iter()
            .any(|p| p["device"] == "phone")
    };
    assert!(has("docs"));
    assert!(!has("photos"));

    // Wrong words, given on the command line, admit nobody.
    let (child, code, port) = offer(
        &a,
        &[
            "--folders",
            "docs",
            "--words",
            "abandon ability able about above absent",
        ],
    );
    let (jchild, _, jerr_r, seen) = join_start(&c, "stranger", &code, port);
    let offered = child.wait_with_output().unwrap();
    let (refused_ok, refused_err, _) = join_end(jchild, jerr_r, seen);
    assert!(!refused_ok);
    assert!(
        refused_err.contains("did not let this one join"),
        "{refused_err}"
    );
    assert!(!offered.status.success(), "the offer closes declined");
    assert!(!c.join("vault.json").exists());

    // No words at all (an empty answer) admit nobody either.
    let (mut child, code, port) = offer(&a, &["--folders", "docs"]);
    let (jchild, _, jerr_r, seen) = join_start(&c, "stranger", &code, port);
    child.stdin.take().unwrap().write_all(b"\n").unwrap();
    let offered = child.wait_with_output().unwrap();
    let (refused_ok, refused_err, _) = join_end(jchild, jerr_r, seen);
    assert!(!refused_ok);
    assert!(
        refused_err.contains("did not let this one join"),
        "{refused_err}"
    );
    assert!(!offered.status.success());
    assert!(!c.join("vault.json").exists());
    let members = ok(&a, &["folder", "members", "docs"]);
    assert!(!members.to_string().contains("stranger"), "{members}");
}
