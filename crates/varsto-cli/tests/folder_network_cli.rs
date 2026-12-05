// SPDX-License-Identifier: AGPL-3.0-only
//! `varsto folder network` through the binary: the old texts, the parts
//! (`--mobile`, `--only`, `--except`, `--any-wifi`) and the mistakes.

use std::path::Path;
use std::process::Command;

fn run(home: &Path, args: &[&str]) -> (bool, serde_json::Value, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_varsto"))
        .arg("--home")
        .arg(home)
        .arg("--json")
        .args(args)
        .env("VARSTO_PASSPHRASE", "test passphrase")
        .output()
        .expect("run varsto");
    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    let v = serde_json::from_str(&stdout).unwrap_or(serde_json::Value::String(stdout));
    (
        out.status.success(),
        v,
        String::from_utf8_lossy(&out.stderr).to_string(),
    )
}

fn ok(home: &Path, args: &[&str]) -> serde_json::Value {
    let (success, v, err) = run(home, args);
    assert!(success, "varsto {args:?} failed: {err}");
    v
}

#[test]
fn folder_network_rules_from_the_command_line() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("a");
    let docs = tmp.path().join("docs");
    ok(&home, &["init", "--name", "laptop"]);
    ok(
        &home,
        &[
            "storage",
            "add-local",
            "box",
            tmp.path().join("storage").to_str().unwrap(),
        ],
    );
    ok(&home, &["folder", "add", "docs", docs.to_str().unwrap()]);
    let net = |args: &[&str]| -> String {
        let mut a = vec!["folder", "network", "docs"];
        a.extend_from_slice(args);
        ok(&home, &a)["network"].as_str().unwrap().to_string()
    };
    // The texts that always worked.
    assert_eq!(net(&["wifi"]), "wifi");
    assert_eq!(net(&["any"]), "any");
    assert_eq!(net(&["ssid:HomeNet,Cabin"]), "ssid:HomeNet,Cabin");
    // Parts: what is not named stays.
    assert_eq!(net(&["--mobile", "true"]), "any;only=HomeNet,Cabin");
    assert_eq!(
        net(&["--except", "Hotel", "--except", "Cafe, 2nd"]),
        "any;except=Hotel,Cafe\\, 2nd"
    );
    assert_eq!(net(&["--mobile", "false"]), "wifi;except=Hotel,Cafe\\, 2nd");
    assert_eq!(net(&["--only", "HomeNet"]), "ssid:HomeNet");
    assert_eq!(net(&["--any-wifi"]), "wifi");
    assert_eq!(net(&["any;except=Hotel"]), "any;except=Hotel");
    // The status carries the parts.
    let list = ok(&home, &["status"]);
    let f = &list["folders"][0];
    assert_eq!(f["network_mobile"], true);
    assert_eq!(f["network_wifi"], "except");
    assert_eq!(f["network_ssids"], serde_json::json!(["Hotel"]));
    // Back to the device's default.
    assert_eq!(net(&["default"]), "any");
    // Mistakes change nothing.
    assert_eq!(net(&["wifi"]), "wifi");
    for bad in [
        vec!["cellular"],
        vec![],
        vec!["any", "--mobile", "true"],
        vec!["--only", "A", "--except", "B"],
        vec!["any;only="],
    ] {
        let mut a = vec!["folder", "network", "docs"];
        a.extend(bad.iter().copied());
        let (success, _, _) = run(&home, &a);
        assert!(!success, "{bad:?}");
    }
    assert_eq!(net(&["--mobile", "false"]), "wifi");
}
