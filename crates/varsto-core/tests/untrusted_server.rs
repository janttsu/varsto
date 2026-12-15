// SPDX-License-Identifier: AGPL-3.0-only
//! An untrusted server of the owner's (spec F-045, "untrusted server"):
//! one home that is a member of the shared folder `docs-shared` (plaintext
//! there, two-way) and holds `docs-private` only as ciphertext, with no key
//! of it. The owner reaches a directory on the server as a storage (in the
//! real setup over rclone sftp; here the same directory under another
//! name); the server uses that directory locally. A third device of the
//! owner reaches only the owner's cloud storage: the owner's device carries
//! the server's changes there and back.

mod common;

use std::fs;
use std::path::{Path, PathBuf};
use varsto_core::chunking::ChunkerParams;
use varsto_core::replica::Replica;
use varsto_core::storage::StorageSpec;
use varsto_core::Engine;

const PASS: &str = "correct horse battery staple";

fn dir(name: &str, path: &Path) -> StorageSpec {
    fs::create_dir_all(path).unwrap();
    StorageSpec::LocalDir {
        name: name.into(),
        path: path.to_path_buf(),
        cold: false,
        carrier: false,
        place: String::new(),
        min_free: None,
    }
}

fn small(mut e: Engine) -> Engine {
    e.chunker = ChunkerParams::SMALL;
    e
}

/// Every file under `root`, for the "no plaintext here" checks.
fn files(root: &Path) -> Vec<PathBuf> {
    walkdir::WalkDir::new(root)
        .into_iter()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_type().is_file())
        .map(|e| e.into_path())
        .collect()
}

fn holds(root: &Path, needle: &[u8]) -> Option<PathBuf> {
    files(root)
        .into_iter()
        .find(|p| fs::read(p).is_ok_and(|d| d.windows(needle.len()).any(|w| w == needle)))
}

struct World {
    _tmp: tempfile::TempDir,
    root: PathBuf,
    cloud: StorageSpec,
    /// The server's directory as the owner reaches it (over sftp in the
    /// real setup).
    server: StorageSpec,
}

impl World {
    fn new() -> World {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().to_path_buf();
        World {
            cloud: dir("cloud", &root.join("cloud")),
            server: dir("server", &root.join("server-store")),
            root,
            _tmp: tmp,
        }
    }
    fn p(&self, s: &str) -> PathBuf {
        self.root.join(s)
    }
}

/// The owner's laptop with both folders on both storages, a desktop that
/// reaches only the cloud, and the server joined with one invitation.
fn setup(w: &World) -> (Engine, Engine, Engine) {
    let (a, key) = Engine::init(&w.p("a-home"), "laptop", PASS).unwrap();
    let mut a = small(a);
    a.add_storage(w.cloud.clone()).unwrap();
    a.add_storage(w.server.clone()).unwrap();
    a.add_folder("docs-private", &w.p("a-private")).unwrap();
    a.add_folder("docs-shared", &w.p("a-shared")).unwrap();
    fs::write(w.p("a-private").join("diary.txt"), b"PRIVATE-DIARY-LINE").unwrap();
    fs::write(w.p("a-shared").join("plan.txt"), b"shared plan v1").unwrap();
    a.sync(None).unwrap();

    let mut b = small(common::join_approved(
        &w.p("b-home"),
        "desktop",
        PASS,
        &key,
        w.cloud.clone(),
        &mut a,
    ));
    b.attach_folder("docs-shared", &w.p("b-shared"), false)
        .unwrap();
    b.attach_folder("docs-private", &w.p("b-private"), false)
        .unwrap();
    b.sync(None).unwrap();
    assert_eq!(
        fs::read(w.p("b-shared").join("plan.txt")).unwrap(),
        b"shared plan v1"
    );

    // One owner command, one server command.
    let token = a
        .server_invite("docs-shared", "server", "server", true)
        .unwrap();
    assert!(token.starts_with("vsv1."));
    // Copies on the server count for removing another only once read back.
    assert!(a.storage_settings("server").untrusted);
    let (s, joined) = Engine::server_join(
        &w.p("s-home"),
        PASS,
        &token,
        &w.p("server-store"),
        &w.p("s-shared"),
        Some(&w.p("server-disk2")),
    )
    .unwrap();
    assert_eq!(joined.storage, "server");
    assert!(joined
        .replica
        .as_deref()
        .is_some_and(|r| r.starts_with("replica:")));
    let mut s = small(s);
    s.sync(None).unwrap();
    assert_eq!(
        fs::read(w.p("s-shared").join("plan.txt")).unwrap(),
        b"shared plan v1"
    );
    (a, b, s)
}

#[test]
fn a_server_holds_one_folder_in_plaintext_and_another_only_as_ciphertext() {
    let w = World::new();
    let (mut a, mut b, mut s) = setup(&w);
    let s_home = w.p("s-home");

    // Server -> laptop -> desktop (which never reaches the server).
    fs::write(
        w.p("s-shared").join("from-server.txt"),
        b"written on the server",
    )
    .unwrap();
    s.sync(None).unwrap();
    a.sync(None).unwrap();
    assert_eq!(
        fs::read(w.p("a-shared").join("from-server.txt")).unwrap(),
        b"written on the server"
    );
    b.sync(None).unwrap();
    assert_eq!(
        fs::read(w.p("b-shared").join("from-server.txt")).unwrap(),
        b"written on the server",
        "the desktop gets the server's change through the laptop"
    );

    // Desktop -> laptop -> server.
    fs::write(
        w.p("b-shared").join("from-desktop.txt"),
        b"written on the desktop",
    )
    .unwrap();
    b.sync(None).unwrap();
    a.sync(None).unwrap();
    s.sync(None).unwrap();
    assert_eq!(
        fs::read(w.p("s-shared").join("from-desktop.txt")).unwrap(),
        b"written on the desktop",
        "the server gets the desktop's change through the laptop"
    );

    // The replica on the server copies the server storage to its own disk,
    // still without a key.
    let mut r = Replica::open(&s_home).unwrap();
    let rep = r.run_once().unwrap();
    assert!(rep.chunks_verified > 0, "{rep:?}");
    assert!(!w
        .p("server-disk2")
        .join("vault")
        .join("storage-id.json")
        .exists());
    a.sync(None).unwrap();
    let list = a.replica_list().unwrap();
    assert_eq!(list.approved.len(), 1, "enrolled by the invitation");
    assert!(list.pending.is_empty());
    assert_eq!(list.approved[0].storage, r.storage_name());
    // The owner sees the replica's claims on its own name, also of the
    // private folder's packs (it copies whole packs, keyless).
    let on_replica = a.packs_on_storage(&r.storage_name()).unwrap();
    assert!(!on_replica.is_empty());
    let on_server = a.packs_on_storage("server").unwrap();
    assert!(on_server.keys().all(|p| on_replica.contains_key(p)));

    // docs-private: ciphertext on the server, nothing in plaintext, no key.
    assert_eq!(
        s.folders().len(),
        1,
        "the server sees only the shared folder"
    );
    assert!(!common::pack_files(&w.p("server-store")).is_empty());
    let private_key = a
        .folders()
        .into_iter()
        .find(|(r, _)| r.name == "docs-private")
        .map(|(r, _)| r.key_hex.clone())
        .unwrap();
    for root in [
        w.p("server-store"),
        w.p("server-disk2"),
        s_home.clone(),
        w.p("s-shared"),
    ] {
        for needle in [
            &b"PRIVATE-DIARY"[..],
            b"diary.txt",
            b"docs-private",
            private_key.as_bytes(),
        ] {
            assert_eq!(
                holds(&root, needle),
                None,
                "{} found under {}",
                String::from_utf8_lossy(needle),
                root.display()
            );
        }
    }
    // The shared folder's own files are in plaintext only where attached.
    assert!(holds(&w.p("server-store"), b"written on the server").is_none());

    // A replica claim never lets the last real copy go: the laptop may not
    // free docs-private's files on the strength of the server alone.
    // (Freeing needs a copy on a storage this device keeps, which the
    // cloud and the server's directory are; the replica adds nothing.)
    let st = a.status().unwrap();
    assert_eq!(st.replicas.len(), 1);
}
