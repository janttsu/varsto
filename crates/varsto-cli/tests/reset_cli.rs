// SPDX-License-Identifier: AGPL-3.0-only
//! `reset --yes` leaves a home where a new vault can be set up again.

use std::path::Path;
use std::process::{Command, Output};

fn varsto(home: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_varsto"))
        .arg("--home")
        .arg(home)
        .arg("--json")
        .args(args)
        .env("VARSTO_PASSPHRASE", "test passphrase")
        .env("VARSTO_NO_INSTALL", "1")
        .output()
        .expect("run varsto")
}

#[test]
fn init_works_again_after_reset() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("home");

    let first = varsto(&home, &["init", "--name", "laptop"]);
    assert!(
        first.status.success(),
        "init failed: {}",
        String::from_utf8_lossy(&first.stderr)
    );
    assert!(home.join("vault.json").exists());
    // A passphrase remembered with systemd-creds for this vault (the file is
    // only a stand-in: forgetting removes it without reading it).
    #[cfg(target_os = "linux")]
    std::fs::write(home.join("passphrase.cred"), b"stand-in").unwrap();

    let reset = varsto(&home, &["reset", "--yes"]);
    assert!(
        reset.status.success(),
        "reset failed: {}",
        String::from_utf8_lossy(&reset.stderr)
    );
    #[cfg(target_os = "linux")]
    assert!(
        !home.join("passphrase.cred").exists(),
        "reset left the passphrase of the old vault, which the service would try at every start"
    );
    assert!(!home.join("vault.json").exists(), "reset left vault.json");

    let again = varsto(&home, &["init", "--name", "laptop"]);
    assert!(
        again.status.success(),
        "init after reset failed: {}",
        String::from_utf8_lossy(&again.stderr)
    );
}
