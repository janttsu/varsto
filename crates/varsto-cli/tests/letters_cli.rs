// SPDX-License-Identifier: AGPL-3.0-only
//! Letters between two vaults that share nothing, driven like a user script:
//! one vault through the `varsto contact` / `varsto letter` commands with
//! `--json`, the other through the running service's HTTP API with plain
//! requests (as `docs/api-letters.md` shows with curl), both against a
//! rendezvous server on loopback.
#![cfg(unix)]

use serde_json::{json, Value};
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

fn json_of(root: &Path, home: &Path, args: &[&str]) -> Value {
    let mut a = vec!["--json"];
    a.extend_from_slice(args);
    serde_json::from_str(&ok(root, home, &a)).unwrap()
}

struct Kill(Child);
impl Drop for Kill {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// One request to the service, as curl would send it.
fn api(home: &Path, method: &str, path: &str, body: Option<Value>) -> Value {
    let f: Value =
        serde_json::from_slice(&std::fs::read(home.join("service.json")).unwrap()).unwrap();
    let port = f["port"].as_u64().unwrap();
    let token = f["token"].as_str().unwrap();
    let body = body.map(|b| b.to_string()).unwrap_or_default();
    let mut s = std::net::TcpStream::connect(("127.0.0.1", port as u16)).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(90))).unwrap();
    write!(
        s,
        "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nX-Varsto-Token: {token}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
    .unwrap();
    let mut raw = Vec::new();
    s.read_to_end(&mut raw).unwrap();
    let text = String::from_utf8_lossy(&raw).to_string();
    let (head, payload) = text.split_once("\r\n\r\n").unwrap();
    assert!(
        head.starts_with("HTTP/1.1 200"),
        "{method} {path}: {head}\n{payload}"
    );
    serde_json::from_str(payload).unwrap_or_else(|e| panic!("{path}: {e}: {payload}"))
}

#[test]
fn two_vaults_write_to_each_other_by_cli_and_by_the_http_api() {
    let (url, _udp, _server) = varsto_rendezvous::Server::spawn_for_tests();
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let ann = root.join("ann");
    let bea = root.join("bea");
    for (home, name) in [(&ann, "ann-pc"), (&bea, "bea-pc")] {
        ok(root, home, &["init", "--name", name]);
        ok(root, home, &["p2p", "rendezvous", "set", &url]);
    }

    // Ann runs the service and scripts it.
    let _service = Kill(
        cmd(root, &ann)
            .args(["service", "run", "--port", "0", "--interval", "3600"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let t0 = Instant::now();
    while !run(root, &ann, &["service", "status"])
        .1
        .contains("running:")
    {
        assert!(
            t0.elapsed() < Duration::from_secs(30),
            "the service did not come up"
        );
        std::thread::sleep(Duration::from_millis(200));
    }
    let card = api(
        &ann,
        "POST",
        "/api/contacts/card",
        Some(json!({"name": "Ann"})),
    );
    let code = card["code"].as_str().unwrap().to_string();
    assert!(code.starts_with("vcc1."), "{code}");
    assert_eq!(card["words"].as_str().unwrap().split(' ').count(), 6);
    api(&ann, "POST", "/api/letters/sync", Some(json!({})));
    assert_eq!(
        api(&ann, "GET", "/api/letters/settings", None)["accept"],
        "contacts"
    );

    // Bea, by the command line.
    ok(root, &bea, &["contact", "card", "--name", "Bea"]);
    let added = json_of(root, &bea, &["contact", "add", &code]);
    assert_eq!(added["name"], "Ann");
    assert_eq!(added["state"], "unverified");
    assert_eq!(added["words"], card["words"]);
    let sent = json_of(
        root,
        &bea,
        &["letter", "send", "--to", "Ann", "--text", "Hello from Bea"],
    );
    assert_eq!(sent["format"], "text/plain");

    // Ann does not know her: the first contact waits in quarantine.
    let rep = api(&ann, "POST", "/api/letters/sync", Some(json!({})));
    assert!(
        rep["errors"].as_array().map_or(true, Vec::is_empty),
        "{rep}"
    );
    let q = api(&ann, "GET", "/api/letters/quarantine", None);
    assert_eq!(q.as_array().unwrap().len(), 1, "{q}");
    assert!(
        q[0]["text"].as_str().unwrap().contains("Hello from Bea") || q[0]["name"] == "Bea",
        "{q}"
    );
    assert!(api(&ann, "GET", "/api/letters?place=inbox", None)
        .as_array()
        .unwrap()
        .is_empty());

    // She accepts, and tells her words to Bea out of band.
    let qid = q[0]["id"].as_str().unwrap();
    api(
        &ann,
        "POST",
        "/api/letters/quarantine/accept",
        Some(json!({"id": qid})),
    );
    let contacts = api(&ann, "GET", "/api/contacts", None);
    assert_eq!(contacts[0]["name"], "Bea");
    assert_eq!(contacts[0]["state"], "unverified");
    let words = contacts[0]["words"].as_str().unwrap().to_string();
    let verified = api(
        &ann,
        "POST",
        "/api/contacts/verify",
        Some(json!({"contact": "Bea", "words": words})),
    );
    assert_eq!(verified["state"], "verified");

    // Bea writes again, a formatted letter with things that must go; Ann
    // waits for it with the long poll.
    let before = api(&ann, "GET", "/api/letters/settings", None)["events"]
        .as_u64()
        .unwrap();
    let waiter = {
        let ann = ann.clone();
        std::thread::spawn(move || {
            api(
                &ann,
                "GET",
                &format!("/api/letters/wait?since={before}&timeout=40"),
                None,
            )
        })
    };
    std::thread::sleep(Duration::from_millis(500));
    let rich = "<p>Hi <b>Ann</b><script>alert(1)</script><img src=\"http://x.invalid/p.png\"></p>";
    json_of(
        root,
        &bea,
        &[
            "letter", "send", "--to", "Ann", "--format", "rich", "--text", rich,
        ],
    );
    // The service's own cycle is slow in a test: nudge it like a script would.
    for _ in 0..4 {
        api(&ann, "POST", "/api/letters/sync", Some(json!({})));
        if waiter.is_finished() {
            break;
        }
        std::thread::sleep(Duration::from_millis(300));
    }
    let woke = waiter.join().unwrap();
    assert_eq!(woke["changed"], true, "{woke}");
    assert!(woke["unread"].as_u64().unwrap() >= 1, "{woke}");
    let inbox = api(&ann, "GET", "/api/letters?place=inbox&unread=1", None);
    let l = inbox
        .as_array()
        .unwrap()
        .iter()
        .find(|l| l["format"] == "text/x-varsto-html")
        .unwrap_or_else(|| panic!("no formatted letter: {inbox}"))
        .clone();
    let shown = l["body"].as_str().unwrap();
    assert_eq!(l["text"], "Hi Ann");
    assert!(shown.contains("<b>Ann</b>"), "{shown}");
    assert!(
        !shown.contains("script") && !shown.contains("alert") && !shown.contains("<img"),
        "{shown}"
    );
    let id = l["id"].as_str().unwrap();
    let read = api(
        &ann,
        "GET",
        &format!("/api/letters/get?id={id}&mark_read=1"),
        None,
    );
    assert_eq!(read["unread"], false);

    // Ann answers by the API; Bea collects with the command line.
    let reply = api(
        &ann,
        "POST",
        "/api/letters",
        Some(json!({"to": "Bea", "text": "Hello Bea"})),
    );
    assert_eq!(reply["format"], "text/plain");
    api(&ann, "POST", "/api/letters/sync", Some(json!({})));
    let mut got = false;
    for _ in 0..4 {
        json_of(root, &bea, &["letter", "sync"]);
        let inbox = json_of(root, &bea, &["letter", "list", "--inbox"]);
        if inbox
            .as_array()
            .unwrap()
            .iter()
            .any(|l| l["text"] == "Hello Bea")
        {
            got = true;
            break;
        }
    }
    assert!(got, "Bea did not get the reply");

    // Wait by the command line: nothing new gives status 2.
    let (good, _, _) = run(root, &bea, &["letter", "wait", "--timeout", "1"]);
    assert!(!good);

    // Policy, and a bad format is refused by the CLI and by the API.
    assert_eq!(
        json_of(root, &bea, &["letter", "policy", "nobody"])["accept"],
        "nobody"
    );
    let (good, _, err) = run(
        root,
        &bea,
        &[
            "letter", "send", "--to", "Ann", "--text", "x", "--format", "markdown",
        ],
    );
    assert!(!good, "{err}");
    let (good, _, _) = run(root, &bea, &["letter", "delete", "no-such-letter"]);
    assert!(!good);
}
