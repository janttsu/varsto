// SPDX-License-Identifier: AGPL-3.0-only
//! `varsto import gopro` and `import jobs` through the binary, against the
//! in-process fake camera (an HTTP server on the loopback interface; nothing
//! goes to a real network): the job copies the card, stores it, says it is
//! safe to erase the camera, and deletes from the camera only when asked.

use std::path::Path;
use std::process::{Command, Stdio};
use varsto_core::gopro::fake::FakeCamera;

fn run(home: &Path, root: &Path, args: &[&str]) -> (bool, serde_json::Value, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_varsto"))
        .arg("--home")
        .arg(home)
        .arg("--json")
        .args(args)
        .env("VARSTO_PASSPHRASE", "test passphrase")
        .env("VARSTO_FOLDER_ROOT", root.join("folders"))
        .stdin(Stdio::null())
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

fn ok(home: &Path, root: &Path, args: &[&str]) -> serde_json::Value {
    let (success, v, err) = run(home, root, args);
    assert!(success, "varsto {args:?} failed: {err}");
    v
}

#[test]
fn gopro_commands() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let home = root.join("a");
    let camera = FakeCamera::start();
    camera.add(
        "100GOPRO",
        "GX010001.MP4",
        &vec![5u8; 150_000],
        1_700_000_100,
    );
    camera.add("100GOPRO", "GOPR0002.JPG", b"a photo", 1_700_000_200);
    camera.add("100GOPRO", "GX010001.THM", b"thumb", 1_700_000_100);
    ok(&home, root, &["init", "--name", "phone"]);
    ok(
        &home,
        root,
        &[
            "storage",
            "add-local",
            "box",
            root.join("storage").to_str().unwrap(),
        ],
    );
    // No network name given and none kept: asked for.
    let (success, _, err) = run(
        &home,
        root,
        &["import", "gopro", "--base-url", &camera.url()],
    );
    assert!(!success && err.contains("--ssid"), "{err}");

    let job = ok(
        &home,
        root,
        &[
            "import",
            "gopro",
            "--ssid",
            "GP12345678",
            "--base-url",
            &camera.url(),
            "--folder",
            "cam",
            "--storage",
            "box",
            "--download-dir",
            root.join("dl").to_str().unwrap(),
            // The default reserve (15% of the disk) depends on how full the
            // machine running the test is.
            "--free-min",
            "1%",
        ],
    );
    assert_eq!(job["state"], "confirmed", "{job:#}");
    assert_eq!(job["folder"], "cam");
    let full = job["id"].as_str().unwrap().to_string();
    let files = ok(&home, root, &["folder", "files", "cam"]).to_string();
    assert!(files.contains("100GOPRO/GX010001.MP4") && files.contains("100GOPRO/GOPR0002.JPG"));
    assert!(!files.contains(".THM"), "{files}");

    // The same list as the other kinds: one uniform row.
    let list = ok(&home, root, &["import", "jobs", "list"]);
    let rows = list.as_array().unwrap();
    assert_eq!(rows.len(), 1, "{list:#}");
    assert_eq!(rows[0]["id"], format!("gopro:{full}"));
    assert_eq!(rows[0]["kind"], "gopro");
    assert_eq!(
        (rows[0]["done"].as_u64(), rows[0]["total"].as_u64()),
        (Some(2), Some(2))
    );
    assert_eq!(rows[0]["finished"], true);
    assert_eq!(rows[0]["gopro"]["erase"], "safe");
    assert_eq!(
        rows[0]["actions"],
        serde_json::json!(["delete-from-camera", "remove"])
    );
    // By prefixed id, by folder, by network name.
    for key in [
        format!("gopro:{}", &full[..6]),
        "cam".into(),
        "GP12345678".into(),
    ] {
        let one = ok(&home, root, &["import", "jobs", "status", &key]);
        assert_eq!(one["job"], format!("gopro:{full}"), "{key}");
        assert_eq!(one["job_kind"], "gopro");
    }
    assert!(
        camera.deleted().is_empty(),
        "nothing is deleted unless asked"
    );

    // Deleting is its own command.
    let d = ok(
        &home,
        root,
        &["import", "jobs", "delete-from-camera", &full[..8]],
    );
    assert_eq!(d["state"], "confirmed", "{d:#}");
    let mut gone = camera.deleted();
    gone.sort();
    assert_eq!(gone, ["100GOPRO/GOPR0002.JPG", "100GOPRO/GX010001.MP4"]);
    let list = ok(&home, root, &["import", "jobs", "list"]);
    assert_eq!(list[0]["gopro"]["erase"], "deleted", "{list:#}");

    // Removing the job leaves the folder.
    let r = ok(&home, root, &["import", "jobs", "remove", &full[..8]]);
    assert_eq!(r["folder"], "cam");
    assert_eq!(
        ok(&home, root, &["import", "jobs", "list"])
            .as_array()
            .unwrap()
            .len(),
        0
    );
    assert!(ok(&home, root, &["folder", "files", "cam"])
        .to_string()
        .contains("GX010001.MP4"));
}
