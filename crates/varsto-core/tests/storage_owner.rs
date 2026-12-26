// SPDX-License-Identifier: AGPL-3.0-only
//! A storage belongs to one vault, and what it holds is compared with what
//! the ledger says it holds.
//!
//! - A second vault is refused on a storage that is in use.
//! - A storage that was emptied and set up again for a new vault while a
//!   device of the old vault still has it configured: that device writes
//!   and deletes nothing there, and says why.
//! - Garbage collection never deletes a pack this vault's ledger and block
//!   maps do not name, however old it is.
//! - A storage that lost its packs is noticed by the next check (one
//!   listing), status says so, and repair writes the packs again.

mod common;

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use varsto_core::engine::{RepairOptions, ScrubOptions};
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

/// A new vault `who` with the given storages and a folder "docs" holding
/// `pushes` files, each synced by itself: at least `pushes` packs on every
/// storage.
fn vault(root: &Path, who: &str, storages: &[StorageSpec], pushes: u64) -> Engine {
    let (mut e, _) = Engine::init(&root.join(format!("{who}-home")), "laptop", PASS).unwrap();
    for s in storages {
        e.add_storage(s.clone()).unwrap();
    }
    let docs = root.join(format!("{who}-docs"));
    e.add_folder("docs", &docs).unwrap();
    for i in 0..pushes {
        let seed = 1000 * (who.len() as u64 + u64::from(who.as_bytes()[0])) + i;
        fs::write(
            docs.join(format!("file-{i}.bin")),
            pseudo_random(40_000 + 1_000 * i as usize, seed),
        )
        .unwrap();
        e.sync(None).unwrap();
    }
    e
}

/// Every file under a storage directory, with its size.
fn files(root: &Path) -> BTreeSet<(PathBuf, u64)> {
    walkdir::WalkDir::new(root)
        .into_iter()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_type().is_file())
        .map(|e| {
            (
                e.path().strip_prefix(root).unwrap().to_path_buf(),
                e.metadata().unwrap().len(),
            )
        })
        .collect()
}

/// The ids of the packs in a storage directory.
fn pack_ids(root: &Path) -> BTreeSet<String> {
    common::pack_files(root)
        .into_iter()
        .map(|(_, id)| id)
        .collect()
}

#[test]
fn a_second_vault_is_refused_on_a_storage_in_use() {
    let tmp = tempfile::tempdir().unwrap();
    let store = tmp.path().join("storage");
    let _a = vault(tmp.path(), "a", &[dir("box", &store)], 1);
    let before = files(&store);

    let (mut b, _) = Engine::init(&tmp.path().join("b-home"), "desktop", PASS).unwrap();
    let e = format!("{:#}", b.add_storage(dir("box", &store)).unwrap_err());
    assert!(e.contains("belongs to another vault"), "{e}");
    assert!(b.storages().is_empty(), "the storage is not kept");
    assert_eq!(files(&store), before, "nothing was written or deleted");
}

/// The storage is emptied and given to a new vault while a device of the
/// old vault still has it configured (and its credentials still work).
/// That device once deleted the new vault's packs as "unknown" after 48
/// hours. Now it changes nothing there, whatever it runs and however late.
#[test]
fn a_device_of_another_vault_changes_nothing_on_the_storage() {
    let tmp = tempfile::tempdir().unwrap();
    let store = tmp.path().join("storage");
    let mut old = vault(tmp.path(), "a", &[dir("box", &store)], 2);
    assert!(!pack_ids(&store).is_empty());

    // Emptied and set up again: the new vault's records and packs.
    fs::remove_dir_all(&store).unwrap();
    fs::create_dir_all(&store).unwrap();
    let mut new = vault(tmp.path(), "b", &[dir("box", &store)], 3);
    let packs = pack_ids(&store);
    assert!(packs.len() >= 3, "{packs:?}");
    let before = files(&store);

    // The old device goes on: a sync with a new file ...
    fs::write(
        tmp.path().join("a-docs/later.bin"),
        pseudo_random(50_000, 77),
    )
    .unwrap();
    let _ = old.sync(None);
    // Every write and every delete through the device's storage is refused,
    // with the reason, and the storage is left out like one that is away.
    {
        let handle = old.open_storage("box").unwrap();
        let e = format!(
            "{:#}",
            handle.put_if_absent("vault/note", b"x").unwrap_err()
        );
        assert!(e.contains("belongs to another vault"), "{e}");
        let key = varsto_core::packs::pack_key(packs.iter().next().unwrap());
        let e = format!("{:#}", handle.delete(&key).unwrap_err());
        assert!(e.contains("belongs to another vault"), "{e}");
    }
    let health = old.storage_health();
    assert!(
        health
            .iter()
            .any(|h| h.storage == "box" && h.error.contains("belongs to another vault")),
        "the device says why the storage is not used: {health:?}"
    );
    // ... garbage collection now and long after the old 48 hours, the
    // checks and a full repair. None of it may touch the storage.
    let now = varsto_core::util::now_utc();
    let _ = old.gc_orphans_now();
    let _ = old.pack_upkeep();
    let _ = old.trash_upkeep_at(now + 49 * 3600);
    let _ = old.trash_upkeep_at(now + 40 * 86_400);
    let _ = old.scrub(&ScrubOptions {
        full: true,
        ..Default::default()
    });
    let _ = old.repair(&RepairOptions::manual());
    let _ = old.sync(None);
    assert_eq!(
        files(&store),
        before,
        "a device of another vault changed the storage"
    );

    // The new vault has everything, and goes on working.
    let f = new.fsck(true).unwrap();
    assert!(f.chunks_missing.is_empty(), "{f:?}");
    assert!(f.objects_corrupt.is_empty(), "{f:?}");
    assert_eq!(f.claims_without_object, 0, "{f:?}");
    fs::write(
        tmp.path().join("b-docs/more.bin"),
        pseudo_random(60_000, 78),
    )
    .unwrap();
    new.sync(None).unwrap();
    assert!(pack_ids(&store).is_superset(&packs));
    assert!(new.storage_health().is_empty());
}

/// A pack the vault does not know (another vault's old program writing to
/// the same place, a device whose claim has not arrived yet) is never
/// deleted by garbage collection, however long it has been there.
#[test]
fn garbage_collection_never_deletes_a_pack_it_does_not_know() {
    let tmp = tempfile::tempdir().unwrap();
    let store = tmp.path().join("storage");
    let mut a = vault(tmp.path(), "a", &[dir("box", &store)], 2);
    let stray_id = "ab".repeat(32);
    let stray = store.join("packs").join("ab").join(&stray_id);
    fs::create_dir_all(stray.parent().unwrap()).unwrap();
    fs::write(&stray, pseudo_random(256 << 10, 99)).unwrap();
    let own = pack_ids(&store);
    assert!(own.contains(&stray_id) && own.len() >= 3, "{own:?}");

    let (deleted, unknown) = a.gc_orphans_now().unwrap();
    assert_eq!((deleted, unknown), (0, 1));
    let r = a.pack_upkeep().unwrap();
    assert_eq!((r.orphans_deleted, r.unknown_packs), (0, 1), "{r:?}");
    let now = varsto_core::util::now_utc();
    let _ = a.trash_upkeep_at(now + 49 * 3600);
    let _ = a.trash_upkeep_at(now + 400 * 86_400);
    assert_eq!(a.gc_orphans_now().unwrap(), (0, 1));
    assert!(stray.exists(), "the unknown pack is still there");
    assert_eq!(pack_ids(&store), own, "and so is every pack of the vault");
}

/// A storage lost every pack. The next scheduled check lists it once and
/// knows: all of them go to the repair queue, status says what is missing,
/// and the service's repair writes them again in one run.
#[test]
fn an_emptied_storage_is_noticed_at_once_and_filled_again() {
    let tmp = tempfile::tempdir().unwrap();
    let (store, spare) = (tmp.path().join("storage"), tmp.path().join("spare"));
    let mut a = vault(
        tmp.path(),
        "a",
        &[dir("box", &store), dir("spare", &spare)],
        10,
    );
    let packs = pack_ids(&store);
    let total = packs.len() as u64;
    assert!(total >= 10, "{packs:?}");
    assert_eq!(pack_ids(&spare), packs, "one pack id on both storages");
    assert!(a.status().unwrap().storage_gaps.is_empty());

    common::lose_all_objects(&store);
    assert!(pack_ids(&store).is_empty());
    let r = a.scrub(&ScrubOptions::service()).unwrap();
    let of = |r: &varsto_core::scrub::ScrubReport, name: &str| {
        r.listings
            .iter()
            .find(|l| l.storage == name)
            .unwrap_or_else(|| panic!("{name} was not listed: {r:?}"))
            .clone()
    };
    assert_eq!(
        (of(&r, "box").claimed, of(&r, "box").missing),
        (total, total)
    );
    assert_eq!(
        (of(&r, "spare").claimed, of(&r, "spare").missing),
        (total, 0)
    );
    assert_eq!(r.queued_for_repair, total, "{r:?}");
    assert_eq!(a.repair_status().queued, total);
    let st = a.status().unwrap();
    assert_eq!(st.storage_gaps.len(), 1, "{:?}", st.storage_gaps);
    assert_eq!(
        (
            st.storage_gaps[0].storage.as_str(),
            st.storage_gaps[0].missing
        ),
        ("box", total)
    );
    assert!(a.scrub_status().describe().contains("are missing"));

    // More than a few copies wait: the service's run takes them all.
    let small = RepairOptions::service();
    let mass = RepairOptions::service_for(total);
    assert!(mass.max_bytes > small.max_bytes && mass.max_blocks > small.max_blocks);
    assert_eq!(RepairOptions::service_for(1).max_bytes, small.max_bytes);
    let rep = a.repair(&mass).unwrap();
    assert!(rep.unrepairable.is_empty(), "{rep:?}");
    assert_eq!(rep.left_for_next_run, 0, "{rep:?}");
    assert_eq!(pack_ids(&store), packs, "the same packs are back");
    assert_eq!(a.repair_status().queued, 0);

    let r = a.scrub(&ScrubOptions::service()).unwrap();
    assert_eq!((of(&r, "box").claimed, of(&r, "box").missing), (total, 0));
    assert!(a.status().unwrap().storage_gaps.is_empty());
    let f = a.fsck(true).unwrap();
    assert!(
        f.chunks_missing.is_empty() && f.objects_corrupt.is_empty(),
        "{f:?}"
    );
}

/// The only storage lost every pack: after the listing, status no longer
/// counts those copies, and repair rebuilds them from this device's files.
#[test]
fn status_does_not_count_copies_a_listing_showed_missing() {
    let tmp = tempfile::tempdir().unwrap();
    let store = tmp.path().join("storage");
    let mut a = vault(tmp.path(), "a", &[dir("box", &store)], 3);
    let before = a.status().unwrap();
    assert_eq!(before.folders[0].chunks_without_storage_copy, 0);
    assert!(before.folders[0].chunks >= 3);

    common::lose_all_objects(&store);
    // The ledger still places every block on the storage ...
    assert_eq!(
        a.status().unwrap().folders[0].chunks_without_storage_copy,
        0
    );
    // ... until one listing shows that the packs are gone.
    let r = a.scrub(&ScrubOptions::service()).unwrap();
    assert!(r
        .listings
        .iter()
        .any(|l| l.storage == "box" && l.missing > 0));
    let st = a.status().unwrap();
    assert_eq!(
        st.folders[0].chunks_without_storage_copy, st.folders[0].chunks,
        "{:?}",
        st.folders[0]
    );

    let queued = a.repair_status().queued;
    let rep = a.repair(&RepairOptions::service_for(queued)).unwrap();
    assert!(rep.unrepairable.is_empty(), "{rep:?}");
    let r = a.scrub(&ScrubOptions::service()).unwrap();
    assert!(r.listings.iter().all(|l| l.missing == 0), "{r:?}");
    let st = a.status().unwrap();
    assert_eq!(st.folders[0].chunks_without_storage_copy, 0);
    assert!(st.storage_gaps.is_empty());
}
