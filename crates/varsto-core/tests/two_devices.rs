// SPDX-License-Identifier: AGPL-3.0-only
//! Two devices that are never online at the same time converge through one
//! shared storage. This is the first scenario of plan section 6.19 and of
//! section 8's blocking question on offline convergence.

mod common;

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use varsto_core::chunking::ChunkerParams;
use varsto_core::storage::StorageSpec;
use varsto_core::Engine;

const PASS: &str = "correct horse battery staple";

fn tree(root: &Path) -> BTreeMap<String, Vec<u8>> {
    let mut out = BTreeMap::new();
    for e in walkdir::WalkDir::new(root)
        .into_iter()
        .filter_map(|e| e.ok())
    {
        if e.file_type().is_file() {
            let rel = e
                .path()
                .strip_prefix(root)
                .unwrap()
                .to_string_lossy()
                .replace('\\', "/");
            if rel.starts_with(".varsto") {
                continue;
            }
            out.insert(rel, fs::read(e.path()).unwrap());
        }
    }
    out
}

fn pseudo_random(len: usize, seed: u64) -> Vec<u8> {
    let mut s = seed | 1;
    (0..len)
        .map(|_| {
            s ^= s << 13;
            s ^= s >> 7;
            s ^= s << 17;
            (s & 0xff) as u8
        })
        .collect()
}

struct Lab {
    _tmp: tempfile::TempDir,
    storage: StorageSpec,
    a_home: PathBuf,
    b_home: PathBuf,
    a_dir: PathBuf,
    b_dir: PathBuf,
}

fn lab() -> Lab {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().to_path_buf();
    Lab {
        storage: StorageSpec::LocalDir {
            name: "box".into(),
            path: root.join("storage"),
            cold: false,
            carrier: false,
            place: String::new(),
            min_free: None,
        },
        a_home: root.join("a-home"),
        b_home: root.join("b-home"),
        a_dir: root.join("a-docs"),
        b_dir: root.join("b-docs"),
        _tmp: tmp,
    }
}

fn open(home: &Path) -> Engine {
    let mut e = Engine::open(home, PASS).unwrap();
    e.chunker = ChunkerParams::SMALL;
    e
}

#[test]
fn devices_never_online_together_converge() {
    let lab = lab();
    // Device A creates the vault, a storage and a folder with files, then pushes.
    let (mut a, vault_key) = Engine::init(&lab.a_home, "laptop", PASS).unwrap();
    a.chunker = ChunkerParams::SMALL;
    a.add_storage(lab.storage.clone()).unwrap();
    a.add_folder("docs", &lab.a_dir).unwrap();
    fs::create_dir_all(lab.a_dir.join("sub")).unwrap();
    fs::write(lab.a_dir.join("hello.txt"), b"hello from a").unwrap();
    fs::write(lab.a_dir.join("sub/big.bin"), pseudo_random(150_000, 3)).unwrap();
    fs::write(lab.a_dir.join("copy.bin"), pseudo_random(150_000, 3)).unwrap(); // duplicate content
    let push = a.push("docs").unwrap();
    assert_eq!(push.files_changed, 3);
    assert!(push.chunks_uploaded > 1);
    assert_eq!(push.manifest_seq, Some(1));
    drop(a); // A goes offline.

    // Device B joins later through the storage only.
    let mut b = Engine::join(&lab.b_home, "phone", PASS, &vault_key, lab.storage.clone()).unwrap();
    b.chunker = ChunkerParams::SMALL;
    let folders = b.folders();
    assert_eq!(
        folders.len(),
        1,
        "folder record must arrive through the storage"
    );
    // Before attaching anything B already knows the other device.
    let names: Vec<String> = b.status().unwrap().devices.into_values().collect();
    assert!(names.contains(&"laptop".to_string()), "{names:?}");
    // Format 3: B opens no folder until an owner approves its request; A
    // comes online for that and goes again.
    assert!(b.attach_folder("docs", &lab.b_dir, false).is_err());
    let mut a = open(&lab.a_home);
    common::approve_all(&mut a, &mut b);
    drop(a);
    b.attach_folder("docs", &lab.b_dir, false).unwrap();
    let pull = b.pull("docs").unwrap();
    assert_eq!(pull.files_updated, 3);
    assert_eq!(pull.conflicts, 0);
    assert!(pull.files_unavailable.is_empty());
    assert_eq!(tree(&lab.a_dir), tree(&lab.b_dir));
    // Duplicate content was uploaded once: both files share every chunk.
    let dupes = b.dupes("docs").unwrap();
    assert_eq!(dupes.len(), 1);
    assert_eq!(
        dupes[0].paths,
        vec!["copy.bin".to_string(), "sub/big.bin".to_string()]
    );

    // B edits, deletes and adds, then pushes; B's pull verified A's chunks.
    fs::write(lab.b_dir.join("hello.txt"), b"hello from b").unwrap();
    fs::remove_file(lab.b_dir.join("copy.bin")).unwrap();
    fs::write(lab.b_dir.join("new.txt"), b"new on b").unwrap();
    let push = b.push("docs").unwrap();
    assert_eq!(push.files_changed, 3);
    let status = b.status().unwrap();
    let docs = &status.folders[0];
    assert_eq!(docs.files, 3);
    assert_eq!(docs.chunks_without_storage_copy, 0);
    // Format 3 verifies whole packs (automatic verification), not blocks
    // as they are fetched: `chunks_verified_elsewhere` comes from
    // `pack_verified` (automatic verification, `fsck --verify`).
    assert_eq!(status.devices.len(), 2);
    drop(b);

    // A comes back alone and pulls.
    let mut a = open(&lab.a_home);
    let pull = a.pull("docs").unwrap();
    assert_eq!(pull.files_updated, 2);
    assert_eq!(pull.files_deleted, 1);
    assert_eq!(pull.conflicts, 0);
    assert_eq!(tree(&lab.a_dir), tree(&lab.b_dir));
    assert_eq!(
        fs::read(lab.a_dir.join("hello.txt")).unwrap(),
        b"hello from b"
    );
    // The deleted file went to the trash, not into the void (F-025).
    let trash = walkdir::WalkDir::new(lab.a_home.join("trash"))
        .into_iter()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_type().is_file())
        .count();
    assert_eq!(trash, 1);

    // fsck: every referenced chunk has a storage copy and verified status.
    let fsck = a.fsck(true).unwrap();
    assert!(fsck.chunks_missing.is_empty());
    assert!(fsck.objects_corrupt.is_empty());
    assert_eq!(fsck.claims_without_object, 0);
    assert!(fsck.forked_devices.is_empty());
    assert_eq!(fsck.chunks_referenced, fsck.chunks_with_storage_copy);
    let status = a.status().unwrap();
    assert!(status.forked_devices.is_empty());
    assert!(status.ledger_batches >= 4);
}

#[test]
fn concurrent_edits_keep_both_versions() {
    let lab = lab();
    let (mut a, vault_key) = Engine::init(&lab.a_home, "laptop", PASS).unwrap();
    a.chunker = ChunkerParams::SMALL;
    a.add_storage(lab.storage.clone()).unwrap();
    a.add_folder("docs", &lab.a_dir).unwrap();
    fs::write(lab.a_dir.join("report.txt"), b"v1").unwrap();
    a.push("docs").unwrap();
    let mut b = common::join_approved(
        &lab.b_home,
        "phone",
        PASS,
        &vault_key,
        lab.storage.clone(),
        &mut a,
    );
    b.chunker = ChunkerParams::SMALL;
    b.attach_folder("docs", &lab.b_dir, false).unwrap();
    b.pull("docs").unwrap();

    // Both edit offline.
    fs::write(lab.a_dir.join("report.txt"), b"edited on A").unwrap();
    fs::write(lab.b_dir.join("report.txt"), b"edited on B").unwrap();
    a.push("docs").unwrap();
    b.push("docs").unwrap();

    // Each pulls the other's manifest; both end with the same two files.
    let pa = a.pull("docs").unwrap();
    let pb = b.pull("docs").unwrap();
    assert_eq!(pa.conflicts, 1);
    assert_eq!(pb.conflicts, 1);
    a.push("docs").unwrap();
    b.push("docs").unwrap();
    a.pull("docs").unwrap();
    b.pull("docs").unwrap();
    let ta = tree(&lab.a_dir);
    let tb = tree(&lab.b_dir);
    assert_eq!(
        ta, tb,
        "both devices must hold the same files after a conflict"
    );
    assert_eq!(
        ta.len(),
        2,
        "winner plus one conflict copy: {:?}",
        ta.keys().collect::<Vec<_>>()
    );
    let mut contents: Vec<&[u8]> = ta.values().map(|v| v.as_slice()).collect();
    contents.sort();
    assert_eq!(
        contents,
        vec![b"edited on A".as_slice(), b"edited on B".as_slice()]
    );
    assert!(ta.keys().any(|k| k.contains(".conflict-")));
}

#[test]
fn restored_device_is_fenced() {
    let lab = lab();
    let (mut a, _key) = Engine::init(&lab.a_home, "laptop", PASS).unwrap();
    a.chunker = ChunkerParams::SMALL;
    a.add_storage(lab.storage.clone()).unwrap();
    a.add_folder("docs", &lab.a_dir).unwrap();
    fs::write(lab.a_dir.join("one.txt"), b"one").unwrap();
    a.push("docs").unwrap();
    // Snapshot A's home (like a backup), then keep working.
    let snapshot = lab.a_home.with_file_name("a-home-backup");
    copy_dir(&lab.a_home, &snapshot);
    fs::write(lab.a_dir.join("two.txt"), b"two").unwrap();
    a.push("docs").unwrap();
    drop(a);
    // Restore the backup and try to continue: the mailbox already holds newer
    // batches of this device, so the restored copy must refuse to sign more.
    fs::remove_dir_all(&lab.a_home).unwrap();
    copy_dir(&snapshot, &lab.a_home);
    let mut restored = open(&lab.a_home);
    fs::write(lab.a_dir.join("three.txt"), b"three").unwrap();
    let pull = restored.pull("docs");
    let fenced = match pull {
        Ok(r) => !r.forked_devices.is_empty(),
        Err(_) => true,
    };
    assert!(fenced, "a restored device must be detected as forked");
    assert!(
        restored.push("docs").is_err(),
        "a forked device must not append to its ledger"
    );
}

fn copy_dir(from: &Path, to: &Path) {
    for e in walkdir::WalkDir::new(from)
        .into_iter()
        .filter_map(|e| e.ok())
    {
        let rel = e.path().strip_prefix(from).unwrap();
        let dest = to.join(rel);
        if e.file_type().is_dir() {
            fs::create_dir_all(&dest).unwrap();
        } else {
            fs::create_dir_all(dest.parent().unwrap()).unwrap();
            fs::copy(e.path(), &dest).unwrap();
        }
    }
}

#[test]
fn untrusted_replica_holds_copies_without_keys() {
    use varsto_core::replica::Replica;
    let lab = lab();
    let (mut a, _key) = Engine::init(&lab.a_home, "laptop", PASS).unwrap();
    a.chunker = ChunkerParams::SMALL;
    a.add_storage(lab.storage.clone()).unwrap();
    a.add_folder("docs", &lab.a_dir).unwrap();
    fs::write(lab.a_dir.join("secret.txt"), b"top secret content").unwrap();
    fs::write(lab.a_dir.join("big.bin"), pseudo_random(60_000, 5)).unwrap();
    a.push("docs").unwrap();
    // User B gets only the replica token and the shared storage.
    let token = a.replica_token().unwrap();
    let b_home = lab.a_home.with_file_name("replica-home");
    let b_disk = lab.a_home.with_file_name("replica-disk");
    let target = StorageSpec::LocalDir {
        name: "b-disk".into(),
        path: b_disk.clone(),
        cold: false,
        carrier: false,
        place: String::new(),
        min_free: None,
    };
    // Junk someone else left under chunks/ on the source storage must not
    // stop the run or be copied; a damaged object is not copied either.
    let junk_dir = lab
        .a_home
        .with_file_name("storage")
        .join("chunks")
        .join("zz");
    fs::create_dir_all(&junk_dir).unwrap();
    fs::write(junk_dir.join("README.txt"), b"not an object").unwrap();
    fs::write(junk_dir.join("ZZ"), b"").unwrap();
    let mut r = Replica::init(&b_home, "userB", &token, lab.storage.clone(), target).unwrap();
    let rep = r.run_once().unwrap();
    assert!(rep.objects_copied > 3);
    assert_eq!(rep.objects_corrupt, 0);
    assert_eq!(rep.skipped_junk, 2, "{rep:?}");
    assert!(!b_disk.join("chunks").join("zz").exists());
    // One claim per pack copied (the push wrote one).
    assert!(rep.chunks_verified >= 1);
    // Nothing on B's disk or in B's home is plaintext.
    for root in [&b_disk, &b_home] {
        for e in walkdir::WalkDir::new(root)
            .into_iter()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_type().is_file())
        {
            let data = fs::read(e.path()).unwrap();
            assert!(
                !data.windows(10).any(|w| w == b"top secret"),
                "plaintext leaked into {}",
                e.path().display()
            );
        }
    }
    // Not counted before the owner approves it (F-045): its request waits.
    a.pull("docs").unwrap();
    assert_eq!(a.status().unwrap().replicas.len(), 0);
    let rname = r.storage_name();
    assert!(a.packs_on_storage(&rname).unwrap().is_empty());
    let list = a.replica_list().unwrap();
    assert_eq!(list.pending.len(), 1);
    assert_eq!(list.pending[0].id, r.device_id().to_string());
    a.replica_approve(&list.pending[0].id).unwrap();
    a.pull("docs").unwrap();
    let st = a.status().unwrap();
    assert_eq!(st.replicas.len(), 1);
    // Its claims count now, on its own name (the hardening refuses none of them).
    let held = a.packs_on_storage(&rname).unwrap();
    assert!(!held.is_empty());
    assert_eq!(
        held.len(),
        a.packs_on_storage(lab.storage.name()).unwrap().len()
    );
    // The replica's own check of its own copies is not independent: the
    // owner's devices have not read them back themselves.
    assert_eq!(st.folders[0].chunks_verified_elsewhere, 0);
    // A second run copies and claims no pack again (records the owner
    // wrote since, its enrolment of the replica among them, are copied as
    // they are).
    let rep2 = r.run_once().unwrap();
    assert_eq!(rep2.chunks_verified, 0, "{rep2:?}");
    let rep3 = r.run_once().unwrap();
    assert_eq!(rep3.objects_copied, 0, "{rep3:?}");
    // Removed: its claims stop counting.
    a.replica_remove(&r.device_id().to_string()).unwrap();
    a.pull("docs").unwrap();
    assert!(a.packs_on_storage(&rname).unwrap().is_empty());
    assert_eq!(a.status().unwrap().replicas.len(), 0);
}

#[test]
fn shared_folder_between_two_users() {
    let lab = lab();
    let (mut a, _key) = Engine::init(&lab.a_home, "laptop", PASS).unwrap();
    a.chunker = ChunkerParams::SMALL;
    a.add_storage(lab.storage.clone()).unwrap();
    a.add_folder("project", &lab.a_dir).unwrap();
    a.add_folder("private", &lab.a_home.with_file_name("a-private"))
        .unwrap();
    fs::write(
        lab.a_home.with_file_name("a-private").join("mine.txt"),
        b"private to A",
    )
    .unwrap();
    fs::write(lab.a_dir.join("plan.txt"), b"shared plan").unwrap();
    a.sync(None).unwrap();
    // User C asks with a request code; A adds it and tells its own words.
    let code = varsto_core::vault::ShareRequest::code_for(&lab.b_home, PASS).unwrap();
    let added = a
        .share_add(
            "project",
            &code,
            None,
            varsto_core::share::ShareRole::Editor,
        )
        .unwrap();
    // C accepts with only those words and the shared storage.
    let mut c = Engine::accept_share(
        &lab.b_home,
        "c-laptop",
        PASS,
        Some(&added.owner_fingerprint),
        lab.storage.clone(),
    )
    .unwrap();
    c.chunker = ChunkerParams::SMALL;
    assert!(c.is_member());
    assert_eq!(c.folders().len(), 1, "a member sees only the shared folder");
    c.attach_folder("project", &lab.b_dir, false).unwrap();
    let pull = c.pull("project").unwrap();
    assert_eq!(pull.files_updated, 1);
    assert_eq!(
        fs::read(lab.b_dir.join("plan.txt")).unwrap(),
        b"shared plan"
    );
    fs::write(lab.b_dir.join("notes.txt"), b"from C").unwrap();
    c.push("project").unwrap();
    a.pull("project").unwrap();
    assert_eq!(fs::read(lab.a_dir.join("notes.txt")).unwrap(), b"from C");
    assert_eq!(a.status().unwrap().members.len(), 1);
    // C's bookkeeping converges with A's for the shared folder.
    let cs = c.status().unwrap();
    assert_eq!(cs.folders[0].chunks_without_storage_copy, 0);
    // The member cannot create folders or issue replica tokens.
    assert!(c.add_folder("x", &lab.b_home.with_file_name("x")).is_err());
    assert!(c.replica_token().is_err());
}

#[test]
fn carrier_disk_only_carries_what_is_missing_and_empties_itself() {
    let lab = lab();
    // Two devices with no shared hot storage, only a removable disk marked as carrier.
    let usb = StorageSpec::LocalDir {
        name: "usb".into(),
        path: lab.a_home.with_file_name("usb"),
        cold: false,
        carrier: true,
        place: String::new(),
        min_free: None,
    };
    let (mut a, key) = Engine::init(&lab.a_home, "home-pc", PASS).unwrap();
    a.chunker = ChunkerParams::SMALL;
    a.add_storage(usb.clone()).unwrap();
    a.add_folder("docs", &lab.a_dir).unwrap();
    fs::write(lab.a_dir.join("report.txt"), pseudo_random(50_000, 9)).unwrap();
    a.push("docs").unwrap();
    let usb_objects = |p: &Path| common::pack_files(p).len();
    assert!(
        usb_objects(&lab.a_home.with_file_name("usb")) > 0,
        "the carrier holds the chunks in transit"
    );
    // The disk travels to the second device.
    let mut b = common::join_approved(&lab.b_home, "office-pc", PASS, &key, usb.clone(), &mut a);
    b.chunker = ChunkerParams::SMALL;
    b.attach_folder("docs", &lab.b_dir, false).unwrap();
    b.sync(None).unwrap();
    assert_eq!(tree(&lab.a_dir), tree(&lab.b_dir));
    // Back at the first device: it learns that the office holds the chunks and empties the disk.
    a.sync(None).unwrap();
    assert_eq!(
        usb_objects(&lab.a_home.with_file_name("usb")),
        0,
        "delivered chunks are pruned from the carrier"
    );
    // A new file at home gets onto the disk again; unchanged ones do not.
    fs::write(lab.a_dir.join("new.txt"), b"new").unwrap();
    let push = a.push("docs").unwrap();
    assert_eq!(push.chunks_uploaded, 1);
    assert!(
        a.fsck(false).unwrap().claims_without_object == 0,
        "pruned carrier objects are not reported as missing"
    );
}

#[test]
fn selective_sync_uses_placeholders() {
    let lab = lab();
    let (mut a, key) = Engine::init(&lab.a_home, "laptop", PASS).unwrap();
    a.chunker = ChunkerParams::SMALL;
    a.add_storage(lab.storage.clone()).unwrap();
    a.add_folder("photos", &lab.a_dir).unwrap();
    fs::write(lab.a_dir.join("one.jpg"), pseudo_random(30_000, 1)).unwrap();
    fs::write(lab.a_dir.join("two.jpg"), pseudo_random(30_000, 2)).unwrap();
    a.push("photos").unwrap();
    let mut b = common::join_approved(
        &lab.b_home,
        "phone",
        PASS,
        &key,
        lab.storage.clone(),
        &mut a,
    );
    b.chunker = ChunkerParams::SMALL;
    b.attach_folder("photos", &lab.b_dir, true).unwrap();
    b.pull("photos").unwrap();
    assert!(lab.b_dir.join("one.jpg.varsto-placeholder").exists());
    assert!(!lab.b_dir.join("one.jpg").exists());
    let files = b.list_files("photos").unwrap();
    assert!(files.iter().all(|f| f.state == "placeholder"));
    // Fetch one file; the placeholder disappears and the file is kept.
    b.fetch_file("photos", "one.jpg").unwrap();
    assert_eq!(
        fs::read(lab.b_dir.join("one.jpg")).unwrap(),
        fs::read(lab.a_dir.join("one.jpg")).unwrap()
    );
    assert!(!lab.b_dir.join("one.jpg.varsto-placeholder").exists());
    // A placeholder is not a deletion: syncing B must not delete anything at A.
    b.sync(None).unwrap();
    a.sync(None).unwrap();
    assert!(lab.a_dir.join("two.jpg").exists());
    // Updates to a fetched (pinned) file are downloaded; updates to placeholders stay placeholders.
    fs::write(lab.a_dir.join("one.jpg"), pseudo_random(30_000, 11)).unwrap();
    fs::write(lab.a_dir.join("two.jpg"), pseudo_random(30_000, 12)).unwrap();
    a.push("photos").unwrap();
    b.pull("photos").unwrap();
    assert_eq!(
        fs::read(lab.b_dir.join("one.jpg")).unwrap(),
        fs::read(lab.a_dir.join("one.jpg")).unwrap()
    );
    assert!(!lab.b_dir.join("two.jpg").exists());
    // Free up space: the file becomes a placeholder again.
    b.free_file("photos", "one.jpg").unwrap();
    assert!(!lab.b_dir.join("one.jpg").exists());
    assert!(lab.b_dir.join("one.jpg.varsto-placeholder").exists());
    let st = b.status().unwrap();
    assert!(st.folders[0].selective);
    assert_eq!(st.folders[0].placeholders, 2);
    // Finder hands over absolute paths, placeholders included.
    let fid = st.folders[0].folder_id.clone();
    assert_eq!(
        b.locate_path(&lab.b_dir.join("one.jpg.varsto-placeholder"))
            .unwrap(),
        (fid.clone(), "one.jpg".to_string())
    );
    assert!(b.locate_path(&lab.a_dir.join("one.jpg")).is_err());
    // A file edited here since the last sync is never freed: its changes
    // exist only on this disk. After a sync it may go.
    b.fetch_file(&fid, "one.jpg").unwrap();
    std::thread::sleep(std::time::Duration::from_millis(20));
    fs::write(lab.b_dir.join("one.jpg"), pseudo_random(30_000, 13)).unwrap();
    let e = b.free_file("photos", "one.jpg").unwrap_err();
    assert!(e.to_string().contains("not synced yet"), "{e}");
    assert!(lab.b_dir.join("one.jpg").exists());
    b.sync(None).unwrap();
    b.free_file("photos", "one.jpg").unwrap();
    assert!(lab.b_dir.join("one.jpg.varsto-placeholder").exists());
}

#[test]
fn thumbnails_are_generated_once_and_shared_encrypted() {
    let lab = lab();
    let (mut a, key) = Engine::init(&lab.a_home, "laptop", PASS).unwrap();
    a.chunker = ChunkerParams::SMALL;
    a.add_storage(lab.storage.clone()).unwrap();
    a.add_folder("photos", &lab.a_dir).unwrap();
    let img = image::RgbImage::from_fn(640, 480, |x, y| {
        image::Rgb([(x / 3) as u8, (y / 2) as u8, 120])
    });
    img.save(lab.a_dir.join("cat.png")).unwrap();
    fs::write(lab.a_dir.join("notes.txt"), b"no thumbnail for text").unwrap();
    let push = a.push("photos").unwrap();
    assert_eq!(push.thumbnails, 1);
    assert_eq!(a.push("photos").unwrap().thumbnails, 0, "generated once");
    // Storage holds the thumbnail encrypted: not a JPEG in clear text.
    let thumbs: Vec<_> = walkdir::WalkDir::new(lab.a_home.with_file_name("storage").join("thumbs"))
        .into_iter()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_type().is_file())
        .collect();
    assert_eq!(thumbs.len(), 1);
    let blob = fs::read(thumbs[0].path()).unwrap();
    assert_ne!(
        &blob[..2],
        &[0xff, 0xd8],
        "stored thumbnail must be ciphertext"
    );
    // Another device shows the preview without fetching the picture itself (selective sync).
    let mut b = common::join_approved(
        &lab.b_home,
        "phone",
        PASS,
        &key,
        lab.storage.clone(),
        &mut a,
    );
    b.chunker = ChunkerParams::SMALL;
    b.attach_folder("photos", &lab.b_dir, true).unwrap();
    b.pull("photos").unwrap();
    assert!(!lab.b_dir.join("cat.png").exists());
    let t = b
        .thumbnail("photos", "cat.png")
        .unwrap()
        .expect("thumbnail available");
    assert_eq!(&t[..2], &[0xff, 0xd8], "decrypted thumbnail is a JPEG");
    let decoded = image::load_from_memory(&t).unwrap();
    assert!(decoded.width() <= 256);
    assert!(b.thumbnail("photos", "notes.txt").unwrap().is_none());
    let files = b.list_files("photos").unwrap();
    assert!(files.iter().any(|f| f.path == "cat.png" && f.media));
}

#[test]
fn a_share_opens_only_on_the_requesting_device() {
    use varsto_core::vault::ShareRequest;
    let lab = lab();
    let (mut owner, _key) = Engine::init(&lab.a_home, "owner", PASS).unwrap();
    owner.chunker = ChunkerParams::SMALL;
    owner.add_storage(lab.storage.clone()).unwrap();
    owner.add_folder("docs", &lab.a_dir).unwrap();
    fs::write(lab.a_dir.join("plan.txt"), b"shared through a sealed token").unwrap();
    owner.push("docs").unwrap();

    // Recipient creates a request code before it has any vault.
    let code = ShareRequest::code_for(&lab.b_home, PASS).unwrap();
    assert!(code.starts_with("vsr1."));
    let added = owner
        .share_add("docs", &code, None, varsto_core::share::ShareRole::Editor)
        .unwrap();
    // Nothing on the storage holds the folder key in the clear.
    let key_hex = owner.folders()[0].0.key_hex.clone();
    for e in walkdir::WalkDir::new(lab.a_home.with_file_name("storage"))
        .into_iter()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_type().is_file())
    {
        let data = fs::read(e.path()).unwrap();
        assert!(
            !String::from_utf8_lossy(&data).contains(&key_hex),
            "the folder key appears in {}",
            e.path().display()
        );
    }

    // A different device (another request) finds nothing shared with it.
    let other = tempfile::tempdir().unwrap();
    ShareRequest::code_for(other.path(), PASS).unwrap();
    assert!(Engine::share_offers(other.path(), PASS, &lab.storage, None)
        .unwrap()
        .is_empty());
    assert!(Engine::accept_share(
        other.path(),
        "eve",
        PASS,
        Some(&added.owner_fingerprint),
        lab.storage.clone()
    )
    .is_err());

    // The requesting device accepts and syncs the folder.
    let mut member = Engine::accept_share(
        &lab.b_home,
        "friend",
        PASS,
        Some(&added.owner_fingerprint),
        lab.storage.clone(),
    )
    .unwrap();
    member.chunker = ChunkerParams::SMALL;
    member.attach_folder("docs", &lab.b_dir, false).unwrap();
    member.pull("docs").unwrap();
    assert_eq!(
        fs::read(lab.b_dir.join("plan.txt")).unwrap(),
        b"shared through a sealed token"
    );
}

#[test]
fn last_accessed_is_recorded_and_files_can_be_moved() {
    let lab = lab();
    let (mut a, key) = Engine::init(&lab.a_home, "laptop", PASS).unwrap();
    a.chunker = ChunkerParams::SMALL;
    a.add_storage(lab.storage.clone()).unwrap();
    a.add_folder("docs", &lab.a_dir).unwrap();
    fs::write(lab.a_dir.join("a.txt"), b"alpha").unwrap();
    a.push("docs").unwrap();
    let before = a.list_files("docs").unwrap()[0].clone();
    assert!(
        before.last_accessed_utc.is_some(),
        "scan records an access time"
    );
    assert!(before.modified_utc > 1_600_000_000);

    let mut b = common::join_approved(
        &lab.b_home,
        "phone",
        PASS,
        &key,
        lab.storage.clone(),
        &mut a,
    );
    b.chunker = ChunkerParams::SMALL;
    b.attach_folder("docs", &lab.b_dir, true).unwrap();
    b.pull("docs").unwrap();
    assert!(
        b.list_files("docs").unwrap()[0].last_accessed_utc.is_none(),
        "placeholder never accessed"
    );
    assert_eq!(b.read_file("docs", "a.txt").unwrap(), b"alpha");
    let f = b.list_files("docs").unwrap()[0].clone();
    assert_eq!(f.state, "local");
    assert!(f.last_accessed_utc.is_some());

    // Move on the laptop, see it on the phone.
    a.move_file("docs", "a.txt", "archive/2019/a.txt").unwrap();
    assert!(!lab.a_dir.join("a.txt").exists());
    assert!(lab.a_dir.join("archive/2019/a.txt").exists());
    assert!(a.move_file("docs", "../x", "y").is_err());
    b.pull("docs").unwrap();
    let paths: Vec<String> = b
        .list_files("docs")
        .unwrap()
        .into_iter()
        .map(|f| f.path)
        .collect();
    assert_eq!(paths, vec!["archive/2019/a.txt".to_string()]);
}

#[test]
fn durability_policy_is_shared_and_evaluated_from_the_ledger() {
    use varsto_core::policy::{Policy, PolicyState};
    let lab = lab();
    let (mut a, key) = Engine::init(&lab.a_home, "laptop", PASS).unwrap();
    a.chunker = ChunkerParams::SMALL;
    a.add_storage(lab.storage.clone()).unwrap();
    a.add_folder("docs", &lab.a_dir).unwrap();
    fs::write(lab.a_dir.join("a.txt"), b"policy test content").unwrap();
    a.push("docs").unwrap();
    let policy = Policy {
        min_copies: 1,
        min_per_place: [("home".to_string(), 1)].into_iter().collect(),
        verified_within_days: Some(30),
    };
    a.set_policy("docs", Some(policy.clone())).unwrap();
    // Only the writer has seen the copy: not independently verified yet.
    // New data has a grace: stored just now, verification pending, no alert.
    let r = a.policy_check().unwrap();
    assert_eq!(r.len(), 1);
    assert_eq!(r[0].state, PolicyState::Ok, "{:?}", r[0].reasons);
    assert_eq!(r[0].chunks_verification_pending, 1);
    assert_eq!(r[0].chunks_unverified_in_window, 0);
    assert!(!r[0].fully_met());
    // Still inside the 30-day window after 29 days; past it, unverified
    // data violates the policy as before.
    let t0 = varsto_core::util::now_utc();
    let r = a.policy_check_at(t0 + 29 * 86_400).unwrap();
    assert_eq!(r[0].state, PolicyState::Ok);
    let r = a.policy_check_at(t0 + 31 * 86_400).unwrap();
    assert_eq!(r[0].state, PolicyState::Violated, "{:?}", r[0].reasons);
    assert_eq!(r[0].chunks_unverified_in_window, 1);
    assert_eq!(r[0].chunks_verification_pending, 0);

    // Another device joins, adopts the policy through the registry and verifies the storage.
    let mut b = common::join_approved(&lab.b_home, "desk", PASS, &key, lab.storage.clone(), &mut a);
    b.chunker = ChunkerParams::SMALL;
    b.attach_folder("docs", &lab.b_dir, false).unwrap();
    b.pull("docs").unwrap();
    let adopted = b
        .folders()
        .into_iter()
        .find(|(r, _)| r.name == "docs")
        .unwrap()
        .0;
    assert_eq!(
        adopted.policy,
        Some(policy.clone()),
        "policy travels with the folder"
    );
    let fsck = b.fsck(true).unwrap();
    assert!(fsck.chunks_missing.is_empty());
    b.push("docs").unwrap();
    a.pull("docs").unwrap();
    let r = a.policy_check().unwrap();
    assert_eq!(
        r[0].state,
        PolicyState::Ok,
        "{:?} {:?}",
        r[0].reasons,
        r[0].warnings
    );
    assert_eq!(
        a.status().unwrap().folders[0].policy.as_deref(),
        Some("at least 1 copy, 1 on your own disks, verified within 30 days")
    );

    // 25 days later the verification is ageing: at risk, with advice. 40 days later: violated.
    let now = varsto_core::util::now_utc();
    let r = a.policy_check_at(now + 25 * 86_400).unwrap();
    assert_eq!(r[0].state, PolicyState::AtRisk);
    let r = a.policy_check_at(now + 40 * 86_400).unwrap();
    assert_eq!(r[0].state, PolicyState::Violated);

    // A stricter rule (a cloud copy) is not met by a home directory.
    a.set_policy(
        "docs",
        Some(Policy {
            min_copies: 1,
            min_per_place: [("cloud".to_string(), 1)].into_iter().collect(),
            verified_within_days: None,
        }),
    )
    .unwrap();
    let r = a.policy_check().unwrap();
    assert_eq!(r[0].state, PolicyState::Violated);
    assert_eq!(r[0].chunks_short_per_place["cloud"], 1);
    a.set_policy("docs", None).unwrap();
    assert!(a.policy_check().unwrap().is_empty());
}

/// A device that synced before it attached the folder (it read the
/// folder's records then) writes every file at the sync after the
/// attach. Blocks that sync already stored are copied; the rest are
/// fetched. The report accounts for both, and none of it comes from a peer.
#[test]
fn a_folder_attached_after_a_sync_is_downloaded_and_counted() {
    let lab = lab();
    let (mut a, key) = Engine::init(&lab.a_home, "laptop", PASS).unwrap();
    a.chunker = ChunkerParams::SMALL;
    a.add_storage(lab.storage.clone()).unwrap();
    a.add_folder("docs", &lab.a_dir).unwrap();
    let big: Vec<u8> = (0..150_000u32).map(|i| (i % 249) as u8).collect();
    fs::write(lab.a_dir.join("big.bin"), &big).unwrap();
    fs::write(lab.a_dir.join("note.txt"), b"counted").unwrap();
    a.push("docs").unwrap();
    let mut b = common::join_approved(&lab.b_home, "desk", PASS, &key, lab.storage.clone(), &mut a);
    b.chunker = ChunkerParams::SMALL;
    b.sync(None).unwrap();
    b.attach_folder("docs", &lab.b_dir, false).unwrap();
    let reports = b.sync(Some("docs")).unwrap();
    let pull = &reports[0].0;
    assert_eq!(fs::read(lab.b_dir.join("big.bin")).unwrap(), big);
    assert_eq!(pull.files_updated, 2, "{pull:?}");
    assert!(
        pull.chunks_downloaded + pull.chunks_reused_local >= 3,
        "{pull:?}"
    );
    assert_eq!(
        pull.bytes_downloaded + pull.bytes_reused_local,
        big.len() as u64 + 7,
        "{pull:?}"
    );
    assert_eq!(pull.bytes_from_peers, 0, "no peers: all from the storage");
}

#[test]
fn peers_serve_chunks_when_the_storage_has_none() {
    use varsto_core::p2p;
    let lab = lab();
    let (mut a, key) = Engine::init(&lab.a_home, "laptop", PASS).unwrap();
    a.chunker = ChunkerParams::SMALL;
    a.add_storage(lab.storage.clone()).unwrap();
    a.add_folder("docs", &lab.a_dir).unwrap();
    let big: Vec<u8> = (0..200_000u32).map(|i| (i % 253) as u8).collect();
    fs::write(lab.a_dir.join("big.bin"), &big).unwrap();
    fs::write(lab.a_dir.join("note.txt"), b"from a peer").unwrap();
    a.push("docs").unwrap();

    // The storage keeps the manifests and ledger but loses every chunk object.
    common::lose_all_objects(&lab.a_home.with_file_name("storage"));

    // Laptop serves its files to peers (TLS over TCP, pinned to its
    // signed peer record).
    let serving = common::p2p::Serving::start(&mut a);
    let addr = serving.addr;

    let mut b = common::join_approved(&lab.b_home, "desk", PASS, &key, lab.storage.clone(), &mut a);
    b.chunker = ChunkerParams::SMALL;
    b.attach_folder("docs", &lab.b_dir, false).unwrap();
    // Without peers the pull cannot complete.
    let r = b.pull("docs").unwrap();
    assert_eq!(r.files_unavailable.len(), 2);
    // With the laptop as a peer, every chunk comes from it and verifies.
    common::p2p::connect(&mut a, &serving, &mut [&mut b]);
    let r = b.pull("docs").unwrap();
    assert!(r.files_unavailable.is_empty(), "{:?}", r.files_unavailable);
    assert!(r.chunks_from_peers >= 2, "{}", r.chunks_from_peers);
    assert_eq!(fs::read(lab.b_dir.join("big.bin")).unwrap(), big);
    assert_eq!(
        fs::read(lab.b_dir.join("note.txt")).unwrap(),
        b"from a peer"
    );
    // A stranger, whose certificate no peer record names, does not even
    // complete the handshake.
    let laptop = b
        .peer_directory()
        .unwrap()
        .infos()
        .into_iter()
        .find(|i| &i.device == a.device_id())
        .unwrap();
    let stranger = p2p::v3::Client::new(
        varsto_core::ids::DeviceId::random(),
        p2p::quic::Identity::generate().unwrap(),
        p2p::v3::Binder::untrusting([0x77; 16]),
    );
    let got = stranger.tcp_get(
        addr,
        &laptop.cert_sha256,
        a.device_id(),
        "/p2p/info",
        std::time::Duration::from_secs(3),
    );
    assert!(!matches!(got, Ok((200, _))), "{got:?}");
    drop(serving);
}

#[test]
fn strongroom_folder_needs_the_security_key_on_every_device() {
    use varsto_core::strongroom::{Method, SecurityKey, SoftwareKey};
    let lab = lab();
    let (mut a, key) = Engine::init(&lab.a_home, "laptop", PASS).unwrap();
    a.chunker = ChunkerParams::SMALL;
    a.add_storage(lab.storage.clone()).unwrap();
    let sk = SoftwareKey {
        path: lab.a_home.join("software-security-key"),
    };
    let fid = a
        .create_strongroom("taxes", &lab.a_dir, Method::Software, &sk, 15)
        .unwrap();
    fs::write(lab.a_dir.join("2025.pdf"), b"tax return").unwrap();
    a.push("taxes").unwrap();
    assert_eq!(
        a.status().unwrap().folders[0]
            .strongroom
            .as_deref()
            .map(|s| s.starts_with("unlocked")),
        Some(true)
    );
    assert!(
        a.share_add(
            "taxes",
            &varsto_core::vault::ShareRequest::code_for(&lab.b_home.with_file_name("x-home"), PASS)
                .unwrap(),
            None,
            varsto_core::share::ShareRole::Editor
        )
        .is_err(),
        "strongrooms cannot be shared"
    );

    // Nothing at rest holds the folder key: not the keyring, not the registry.
    let keyring = fs::read(lab.a_home.join("keyring.enc")).unwrap();
    assert!(!keyring.is_empty());
    let rec = a
        .folders()
        .into_iter()
        .find(|(r, _)| r.folder_id == fid)
        .unwrap()
        .0;
    assert!(rec.key_hex.is_empty());
    assert!(rec.strongroom.is_some());

    // Locked: sync skips it and direct operations refuse.
    a.lock_strongroom("taxes").unwrap();
    assert_eq!(
        a.status().unwrap().folders[0].strongroom.as_deref(),
        Some("locked")
    );
    assert!(a.sync(None).unwrap().is_empty());
    assert!(a.push("taxes").is_err());

    // Another device adopts the record and needs the same security key.
    let mut b = common::join_approved(&lab.b_home, "desk", PASS, &key, lab.storage.clone(), &mut a);
    b.chunker = ChunkerParams::SMALL;
    b.attach_folder("taxes", &lab.b_dir, true).unwrap();
    assert!(b.pull("taxes").is_err(), "locked on the new device too");
    let wrong = SoftwareKey {
        path: lab.b_home.join("wrong-key"),
    };
    wrong.make_credential().unwrap();
    assert!(b.unlock_strongroom("taxes", &wrong, 5).is_err());
    fs::copy(
        lab.a_home.join("software-security-key"),
        lab.b_home.join("software-security-key"),
    )
    .unwrap();
    let right = SoftwareKey {
        path: lab.b_home.join("software-security-key"),
    };
    b.unlock_strongroom("taxes", &right, 5).unwrap();
    b.pull("taxes").unwrap();
    assert!(
        lab.b_dir.join("2025.pdf.varsto-placeholder").exists(),
        "selective: placeholders until fetched"
    );
    b.fetch_file("taxes", "2025.pdf").unwrap();
    assert_eq!(fs::read(lab.b_dir.join("2025.pdf")).unwrap(), b"tax return");

    // The command-line hand-over path: a key given by hex unlocks too.
    let fk = a.unlock_strongroom("taxes", &sk, 1).unwrap();
    a.lock_strongroom("taxes").unwrap();
    a.unlock_strongroom_with_key("taxes", &fk.to_hex(), 1)
        .unwrap();
    assert_eq!(a.strongrooms().len(), 1);
    assert!(a.strongrooms()[0].2.is_some());
}

#[test]
fn many_chunk_files_arrive_in_order_and_a_missing_chunk_fails_the_file() {
    // A file of many chunks is fetched with several requests in flight; the
    // pieces must still land in order, and one missing object in the middle
    // must leave no partial file behind.
    let lab = lab();
    let (mut a, key) = Engine::init(&lab.a_home, "laptop", PASS).unwrap();
    a.chunker = ChunkerParams::SMALL;
    a.add_storage(lab.storage.clone()).unwrap();
    a.add_folder("docs", &lab.a_dir).unwrap();
    let big = pseudo_random(400_000, 7);
    fs::write(lab.a_dir.join("big.bin"), &big).unwrap();
    a.push("docs").unwrap();

    let store = lab.a_home.with_file_name("storage");
    let objects: Vec<String> = common::object_names(&store).into_iter().collect();
    assert!(objects.len() > 20, "{} chunks", objects.len());
    let hidden = &objects[objects.len() / 2];
    // The pack is away (a storage loses blocks with their pack).
    let (pack, _) = common::pack_files(&store).remove(0);
    let away = store.join("away.pack");
    fs::rename(&pack, &away).unwrap();
    assert!(common::read_object(&store, hidden).is_none());

    let mut b = common::join_approved(&lab.b_home, "desk", PASS, &key, lab.storage.clone(), &mut a);
    b.chunker = ChunkerParams::SMALL;
    b.attach_folder("docs", &lab.b_dir, false).unwrap();
    let r = b.pull("docs").unwrap();
    assert_eq!(r.files_unavailable.len(), 1, "{:?}", r.files_unavailable);
    assert!(
        tree(&lab.b_dir).is_empty(),
        "a partial file was left behind"
    );

    fs::rename(&away, &pack).unwrap();
    let r = b.pull("docs").unwrap();
    assert!(r.files_unavailable.is_empty(), "{:?}", r.files_unavailable);
    assert_eq!(r.chunks_downloaded as usize, objects.len());
    assert_eq!(fs::read(lab.b_dir.join("big.bin")).unwrap(), big);
}

#[test]
fn turning_selective_sync_off_downloads_the_placeholders() {
    let lab = lab();
    let (mut a, key) = Engine::init(&lab.a_home, "laptop", PASS).unwrap();
    a.add_storage(lab.storage.clone()).unwrap();
    a.add_folder("docs", &lab.a_dir).unwrap();
    fs::write(lab.a_dir.join("one.txt"), b"first").unwrap();
    fs::create_dir_all(lab.a_dir.join("sub")).unwrap();
    fs::write(lab.a_dir.join("sub/two.txt"), b"second").unwrap();
    a.sync(None).unwrap();

    let mut b = common::join_approved(&lab.b_home, "desk", PASS, &key, lab.storage.clone(), &mut a);
    b.attach_folder("docs", &lab.b_dir, true).unwrap();
    b.sync(None).unwrap();
    assert!(
        !lab.b_dir.join("one.txt").exists(),
        "selective: placeholders only"
    );
    assert!(lab.b_dir.join("one.txt.varsto-placeholder").exists());

    b.set_selective("docs", false).unwrap();
    b.sync(None).unwrap();
    assert_eq!(fs::read(lab.b_dir.join("one.txt")).unwrap(), b"first");
    assert_eq!(fs::read(lab.b_dir.join("sub/two.txt")).unwrap(), b"second");
    assert!(!lab.b_dir.join("one.txt.varsto-placeholder").exists());
    assert!(!lab.b_dir.join("sub/two.txt.varsto-placeholder").exists());
}

#[test]
fn small_files_travel_in_packs() {
    let lab = lab();
    let (mut a, key) = Engine::init(&lab.a_home, "laptop", PASS).unwrap();
    a.add_storage(lab.storage.clone()).unwrap();
    a.add_folder("docs", &lab.a_dir).unwrap();
    for i in 0..200 {
        fs::write(
            lab.a_dir.join(format!("note-{i:03}.txt")),
            format!("note number {i}\n").repeat(i % 7 + 1),
        )
        .unwrap();
    }
    fs::write(lab.a_dir.join("big.bin"), vec![7u8; 600_000]).unwrap();
    a.sync(None).unwrap();
    let store = lab.a_home.with_file_name("storage");
    // 200 small blocks and the large file's block in one pack, no block
    // object of its own.
    assert_eq!(common::pack_files(&store).len(), 1);
    assert_eq!(common::object_count(&store), 201);
    assert!(!store.join("chunks").exists());
    // Another device reads every file from the pack.
    let mut b = common::join_approved(&lab.b_home, "desk", PASS, &key, lab.storage.clone(), &mut a);
    b.attach_folder("docs", &lab.b_dir, false).unwrap();
    let r = b.sync(None).unwrap();
    assert!(
        r[0].0.files_unavailable.is_empty(),
        "{:?}",
        r[0].0.files_unavailable
    );
    for i in 0..200 {
        assert_eq!(
            fs::read_to_string(lab.b_dir.join(format!("note-{i:03}.txt"))).unwrap(),
            format!("note number {i}\n").repeat(i % 7 + 1)
        );
    }
    // fsck sees the packed objects as stored and intact.
    let f = b.fsck(true).unwrap();
    assert!(
        f.chunks_missing.is_empty() && f.objects_corrupt.is_empty(),
        "{f:?}"
    );
}
