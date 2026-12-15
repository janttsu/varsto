// SPDX-License-Identifier: AGPL-3.0-only
//! Nothing removes a copy on the strength of the ledger alone: a drain and
//! freeing a local file first check, on the storage, the copies they count
//! on (present and long enough; read back and hashed where the storage is
//! marked untrusted). A storage that lost packs behind Varsto's back, cut
//! them short or changed them keeps the other copies in place.

use std::fs;
use std::path::{Path, PathBuf};

use varsto_core::chunking::ChunkerParams;
use varsto_core::engine::{DrainOptions, DrainRunLimits};
use varsto_core::policy::Policy;
use varsto_core::storage::StorageSpec;
use varsto_core::Engine;

const PASS: &str = "correct horse battery staple";

fn dir(name: &str, path: &Path) -> StorageSpec {
    StorageSpec::LocalDir {
        name: name.into(),
        path: path.to_path_buf(),
        cold: false,
        carrier: false,
        place: String::new(),
        min_free: None,
    }
}

fn noise(len: usize, seed: u64) -> Vec<u8> {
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

/// Every pack file under a storage directory.
fn pack_files(root: &Path) -> Vec<PathBuf> {
    walkdir::WalkDir::new(root.join("packs"))
        .into_iter()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_type().is_file())
        .filter(|e| !e.file_name().to_string_lossy().starts_with('.'))
        .map(|e| e.path().to_path_buf())
        .collect()
}

fn drain_all(a: &mut Engine, name: &str) -> (bool, Vec<String>, u64) {
    let mut kept = Vec::new();
    let mut dropped = 0;
    for _ in 0..10 {
        let r = a
            .drain_run(
                name,
                &DrainRunLimits {
                    max_items: None,
                    max_bytes: None,
                    skip_push: false,
                },
            )
            .unwrap();
        dropped += r.packs_dropped;
        kept.extend(r.kept.clone());
        if r.drained || r.packs_dropped == 0 {
            return (r.drained, kept, dropped);
        }
    }
    (false, kept, dropped)
}

#[test]
fn a_lost_or_changed_copy_never_lets_the_last_good_one_go() {
    let t = tempfile::tempdir().unwrap();
    let root = t.path();
    let (local, server, files) = (root.join("local"), root.join("server"), root.join("files"));
    for d in [&local, &server, &files] {
        fs::create_dir_all(d).unwrap();
    }
    let (mut a, _) = Engine::init(&root.join("home"), "laptop", PASS).unwrap();
    a.chunker = ChunkerParams::SMALL;
    a.add_storage(dir("local", &local)).unwrap();
    a.add_storage(dir("server", &server)).unwrap();
    a.add_folder("docs", &files).unwrap();
    for i in 0..3u64 {
        fs::write(files.join(format!("f{i}.bin")), noise(60_000, i + 1)).unwrap();
    }
    a.sync(None).unwrap();
    a.set_policy(
        "docs",
        Some(Policy {
            min_copies: 1,
            ..Default::default()
        }),
    )
    .unwrap();
    let packs = pack_files(&server);
    assert!(!packs.is_empty());
    let saved: Vec<(PathBuf, Vec<u8>)> = packs
        .iter()
        .map(|p| (p.clone(), fs::read(p).unwrap()))
        .collect();
    let local_before = pack_files(&local).len();

    // The server loses its packs behind Varsto's back.
    for p in &packs {
        fs::remove_file(p).unwrap();
    }
    a.drain_start("local", &DrainOptions::default()).unwrap();
    let (drained, kept, dropped) = drain_all(&mut a, "local");
    assert!(!drained && dropped == 0, "{kept:?}");
    assert!(kept.iter().any(|k| k.contains("not on server")), "{kept:?}");
    assert_eq!(pack_files(&local).len(), local_before, "no local pack went");
    // Freeing a file checks its copies too: with "local" intact it may go,
    // with "local" away as well it stays and the refusal says what helps.
    a.free_file("docs", "f0.bin").unwrap();
    let hidden = root.join("local-away");
    fs::rename(local.join("packs"), &hidden).unwrap();
    let err = a.free_file("docs", "f1.bin").unwrap_err().to_string();
    assert!(err.contains("varsto repair"), "{err}");
    assert!(files.join("f1.bin").exists());

    // Back with the right length but other bytes: a length check passes,
    // so the storage is marked untrusted and its copies are read back.
    for (p, b) in &saved {
        let mut bad = b.clone();
        for x in bad.iter_mut().skip(64).step_by(97) {
            *x ^= 0x5a;
        }
        fs::write(p, bad).unwrap();
    }
    a.set_storage_untrusted("server", true).unwrap();
    let err = a.free_file("docs", "f1.bin").unwrap_err().to_string();
    assert!(err.contains("does not match"), "{err}");
    fs::rename(&hidden, local.join("packs")).unwrap();
    let (_, kept, dropped) = drain_all(&mut a, "local");
    assert_eq!(dropped, 0, "{kept:?}");
    assert_eq!(pack_files(&local).len(), local_before);

    // The good copies are back: both go ahead, and the file reads back.
    for (p, b) in &saved {
        fs::write(p, b).unwrap();
    }
    a.free_file("docs", "f1.bin").unwrap();
    let (drained, kept, _) = drain_all(&mut a, "local");
    assert!(drained, "{kept:?}");
    for i in 0..2u64 {
        a.fetch_file("docs", &format!("f{i}.bin")).unwrap();
        assert_eq!(
            fs::read(files.join(format!("f{i}.bin"))).unwrap(),
            noise(60_000, i + 1)
        );
    }
}

fn one_storage(root: &Path) -> (Engine, PathBuf) {
    let store = root.join("box");
    fs::create_dir_all(&store).unwrap();
    let (mut a, _) = Engine::init(&root.join("home"), "laptop", PASS).unwrap();
    a.chunker = ChunkerParams::SMALL;
    a.add_storage(dir("box", &store)).unwrap();
    (a, store)
}

fn hide_packs(store: &Path) -> PathBuf {
    let away = store.with_file_name("packs-away");
    fs::rename(store.join("packs"), &away).unwrap();
    away
}

#[test]
fn cached_blocks_stay_while_their_storage_copy_is_gone() {
    let t = tempfile::tempdir().unwrap();
    let (mut a, store) = one_storage(t.path());
    let notes = t.path().join("notes");
    a.add_folder("notes", &notes).unwrap();
    a.set_encrypted_here("notes", true).unwrap();
    let text = noise(30_000, 9);
    a.write_file("notes", "draft.bin", &text).unwrap();
    a.sync(None).unwrap();
    let cache = t.path().join("home/block-cache");
    let before = pack_count(&cache);
    let away = hide_packs(&store);
    let err = a.free_file("notes", "draft.bin").unwrap_err().to_string();
    assert!(
        err.contains("not on box") && err.contains("varsto repair"),
        "{err}"
    );
    assert_eq!(pack_count(&cache), before);
    assert_eq!(a.read_file("notes", "draft.bin").unwrap(), text);
    fs::rename(&away, store.join("packs")).unwrap();
    a.free_file("notes", "draft.bin").unwrap();
    assert_eq!(a.read_file("notes", "draft.bin").unwrap(), text);
}

/// Files in a block cache.
fn pack_count(root: &Path) -> usize {
    walkdir::WalkDir::new(root)
        .into_iter()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_type().is_file())
        .count()
}

#[test]
fn an_import_source_stays_while_the_storage_copy_is_gone() {
    let t = tempfile::tempdir().unwrap();
    let (mut a, store) = one_storage(t.path());
    let src = t.path().join("old-drive");
    fs::create_dir_all(&src).unwrap();
    fs::write(src.join("a.bin"), noise(50_000, 4)).unwrap();
    let mut s = varsto_core::import::dir::DirSource::open(&src).unwrap();
    a.import_run(
        &mut s,
        &varsto_core::engine::ImportOptions {
            folder: Some("archive".into()),
            dest: Some(t.path().join("archive")),
            selective: true,
            remove_source: true,
            ..Default::default()
        },
    )
    .unwrap();
    a.set_policy(
        "archive",
        Some(Policy {
            min_copies: 1,
            ..Default::default()
        }),
    )
    .unwrap();
    let away = hide_packs(&store);
    let done = a.import_cleanup("archive", true).unwrap();
    assert!(done.removed.is_empty(), "{done:#?}");
    assert!(
        done.waiting[0].reason.contains("does not check out"),
        "{done:#?}"
    );
    assert!(src.join("a.bin").exists());
    fs::rename(&away, store.join("packs")).unwrap();
    let done = a.import_cleanup("archive", true).unwrap();
    assert_eq!(done.removed.len(), 1, "{done:#?}");
}

/// Which name the pack is claimed under when a directory has two names.
#[cfg(unix)]
#[derive(Clone, Copy, Debug, PartialEq)]
enum Claimed {
    Local,
    Mirror,
    Both,
}

/// Change the storage list in the config file (configs that adding a
/// storage would refuse).
#[cfg(unix)]
fn edit_storages(home: &Path, edit: impl FnOnce(&mut Vec<serde_json::Value>)) {
    let cfg = home.join("config.json");
    let mut v: serde_json::Value = serde_json::from_slice(&fs::read(&cfg).unwrap()).unwrap();
    edit(v["storages"].as_array_mut().unwrap());
    fs::write(&cfg, serde_json::to_vec(&v).unwrap()).unwrap();
}

/// One directory known as "local" and "mirror", one file in it, claimed as
/// `claimed` says. Syncing with both names at once would not do: which of
/// the two gets a claim then depends on which writer is first.
#[cfg(unix)]
fn two_names(root: &Path, claimed: Claimed) -> (Engine, PathBuf) {
    let (local, apart, files) = (root.join("local"), root.join("apart"), root.join("files"));
    for d in [&local, &apart, &files] {
        fs::create_dir_all(d).unwrap();
    }
    let link = root.join("mirror-link");
    std::os::unix::fs::symlink(&local, &link).unwrap();
    let home = root.join("home");
    {
        let (mut a, _) = Engine::init(&home, "laptop", PASS).unwrap();
        match claimed {
            Claimed::Local => a.add_storage(dir("local", &local)).unwrap(),
            Claimed::Mirror => a.add_storage(dir("mirror", &link)).unwrap(),
            // Two directories while syncing, so that both get the pack.
            Claimed::Both => {
                a.add_storage(dir("local", &local)).unwrap();
                a.add_storage(dir("mirror", &apart)).unwrap();
            }
        }
        a.chunker = ChunkerParams::SMALL;
        a.add_folder("docs", &files).unwrap();
        fs::write(files.join("f.bin"), noise(60_000, 7)).unwrap();
        a.sync(None).unwrap();
    }
    edit_storages(&home, |s| {
        if claimed == Claimed::Both {
            s[1]["path"] = link.display().to_string().into();
        } else {
            let mut second = s[0].clone();
            let (name, path) = match claimed {
                Claimed::Local => ("mirror", &link),
                _ => ("local", &local),
            };
            second["name"] = name.into();
            second["path"] = path.display().to_string().into();
            s.push(second);
        }
    });
    let mut a = Engine::open(&home, PASS).unwrap();
    a.set_policy(
        "docs",
        Some(Policy {
            min_copies: 1,
            ..Default::default()
        }),
    )
    .unwrap();
    let v = a.ledger_view().unwrap();
    assert_eq!(
        (
            v.packs_on("local").count() > 0,
            v.packs_on("mirror").count() > 0
        ),
        (claimed != Claimed::Mirror, claimed != Claimed::Local),
        "{claimed:?}"
    );
    (a, local)
}

fn contents(packs: &[PathBuf]) -> Vec<Vec<u8>> {
    packs.iter().map(|p| fs::read(p).unwrap()).collect()
}

#[cfg(unix)]
#[test]
fn a_second_name_for_the_same_directory_is_not_another_copy() {
    for claimed in [Claimed::Local, Claimed::Mirror, Claimed::Both] {
        for name in ["local", "mirror"] {
            let t = tempfile::tempdir().unwrap();
            let (mut a, local) = two_names(t.path(), claimed);
            let packs = pack_files(&local);
            assert!(!packs.is_empty());
            let before = contents(&packs);
            a.drain_start(name, &DrainOptions::default()).unwrap();
            let (drained, kept, dropped) = drain_all(&mut a, name);
            let what = format!("{claimed:?}, drain {name}: {kept:?}");
            assert!(!drained && dropped == 0, "{what}");
            assert_eq!(contents(&packs), before, "{what}");
            // Nor does removing that name with its data.
            let err = a.remove_storage(name, true).unwrap_err().to_string();
            assert!(err.contains("under another name"), "{what}: {err}");
            assert_eq!(contents(&packs), before, "{what}");
        }
    }
}

#[cfg(unix)]
#[test]
fn data_is_not_deleted_while_another_storage_may_be_the_same_place() {
    let t = tempfile::tempdir().unwrap();
    let root = t.path();
    let (local, server, files) = (root.join("local"), root.join("server"), root.join("files"));
    for d in [&local, &server, &files] {
        fs::create_dir_all(d).unwrap();
    }
    let home = root.join("home");
    {
        let (mut a, _) = Engine::init(&home, "laptop", PASS).unwrap();
        a.add_storage(dir("local", &local)).unwrap();
        a.add_storage(dir("server", &server)).unwrap();
        a.add_folder("docs", &files).unwrap();
        fs::write(files.join("f.bin"), noise(60_000, 7)).unwrap();
        a.sync(None).unwrap();
    }
    // "server" becomes an address that does not answer now (as an sftp
    // alias of a local directory would when the network is away).
    fs::write(root.join("not-a-directory"), b"").unwrap();
    let away = root.join("not-a-directory").join("server");
    edit_storages(&home, |s| s[1]["path"] = away.display().to_string().into());
    let refused = |why: &str| {
        let mut a = Engine::open(&home, PASS).unwrap();
        let packs = pack_files(&local);
        let before = contents(&packs);
        let err = a.remove_storage("local", true).unwrap_err().to_string();
        assert!(err.contains(why), "{err}");
        assert_eq!(contents(&packs), before, "{err}");
    };
    // Its identity kept from before says it was this very directory.
    let keys = home.join("state").join("storage-keys.json");
    let mut v: serde_json::Value = serde_json::from_slice(&fs::read(&keys).unwrap()).unwrap();
    let kept = v.clone();
    v["server"] = v["local"].clone();
    fs::write(&keys, serde_json::to_vec(&v).unwrap()).unwrap();
    refused("under another name");
    // Nothing kept: it may be.
    fs::remove_file(&keys).unwrap();
    refused("identity of server cannot be read");
    // Back and somewhere else: the data may go.
    edit_storages(&home, |s| {
        s[1]["path"] = server.display().to_string().into()
    });
    fs::write(&keys, serde_json::to_vec(&kept).unwrap()).unwrap();
    let mut a = Engine::open(&home, PASS).unwrap();
    assert!(a.remove_storage("local", true).unwrap().objects_deleted > 0);
}

#[test]
fn a_storage_is_not_emptied_without_checked_copies_elsewhere() {
    let t = tempfile::tempdir().unwrap();
    let root = t.path();
    let (local, server, files) = (root.join("local"), root.join("server"), root.join("files"));
    for d in [&local, &server, &files] {
        fs::create_dir_all(d).unwrap();
    }
    let (mut a, _) = Engine::init(&root.join("home"), "laptop", PASS).unwrap();
    a.chunker = ChunkerParams::SMALL;
    a.add_storage(dir("local", &local)).unwrap();
    a.add_storage(dir("server", &server)).unwrap();
    a.add_folder("docs", &files).unwrap();
    fs::write(files.join("f.bin"), noise(60_000, 3)).unwrap();
    a.sync(None).unwrap();
    let ours = pack_files(&local);
    let before = contents(&ours);
    let theirs = pack_files(&server);
    let saved = contents(&theirs);
    let refused = |a: &mut Engine, why: &str| {
        let err = a.remove_storage("local", true).unwrap_err().to_string();
        assert!(
            err.contains("was not deleted") && err.contains(why),
            "{err}"
        );
        assert_eq!(contents(&ours), before, "{err}");
    };
    // The server lost its packs behind Varsto's back.
    for p in &theirs {
        fs::remove_file(p).unwrap();
    }
    refused(&mut a, "not on server");
    // Other bytes of the right length: only a read-back tells.
    for (p, b) in theirs.iter().zip(&saved) {
        let mut bad = b.clone();
        bad.iter_mut().for_each(|x| *x ^= 0xff);
        fs::write(p, bad).unwrap();
    }
    a.set_storage_untrusted("server", true).unwrap();
    refused(&mut a, "server");
    // With its copies back the data may go.
    for (p, b) in theirs.iter().zip(&saved) {
        fs::write(p, b).unwrap();
    }
    assert!(a.remove_storage("local", true).unwrap().objects_deleted > 0);
    assert!(pack_files(&local).is_empty());
}
