// SPDX-License-Identifier: AGPL-3.0-only
//! Device conditions (`varsto_core::conditions`): a phone on mobile data in
//! a Wi-Fi-only folder publishes its records and keeps its blocks; its pull
//! applies the records and leaves the files waiting; nothing is lost, no
//! block is claimed on a storage that does not hold it, and everything
//! moves once the phone is on Wi-Fi again.

mod common;

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use varsto_core::chunking::ChunkerParams;
use varsto_core::conditions::{Conditions, DeviceConditions, Network, Reason};
use varsto_core::storage::StorageSpec;
use varsto_core::Engine;

const PASS: &str = "correct horse battery staple";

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

/// Every file under `root` (not `.varsto*`) with its contents.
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

fn on(network: Network, metered: bool) -> DeviceConditions {
    DeviceConditions {
        network,
        metered,
        charging: true,
        battery_pct: Some(90),
        ..Default::default()
    }
}

fn wifi() -> DeviceConditions {
    on(Network::Wifi, false)
}

fn cellular() -> DeviceConditions {
    on(Network::Cellular, true)
}

struct Lab {
    _tmp: tempfile::TempDir,
    storage_dir: PathBuf,
    a: Engine,
    a_dir: PathBuf,
    b: Engine,
    b_dir: PathBuf,
    /// The phone's conditions (B).
    phone: Arc<Conditions>,
}

/// A laptop (A, no conditions: as before) with folder "docs" holding
/// `notes.bin`, and a phone (B) that joined, attached the folder and synced
/// it on Wi-Fi. B's folder has no rule of its own: Wi-Fi only on a phone.
fn lab(encrypted: bool) -> Lab {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().to_path_buf();
    let storage = StorageSpec::LocalDir {
        name: "box".into(),
        path: root.join("storage"),
        cold: false,
        carrier: false,
        place: String::new(),
        min_free: None,
    };
    let a_dir = root.join("a-docs");
    let (mut a, key) = Engine::init(&root.join("a-home"), "laptop", PASS).unwrap();
    a.chunker = ChunkerParams::SMALL;
    a.add_storage(storage.clone()).unwrap();
    a.add_folder("docs", &a_dir).unwrap();
    fs::write(a_dir.join("notes.bin"), pseudo_random(40_000, 1)).unwrap();
    a.push("docs").unwrap();
    let b_dir = root.join("b-docs");
    let mut b = common::join_approved(&root.join("b-home"), "phone", PASS, &key, storage, &mut a);
    b.chunker = ChunkerParams::SMALL;
    let phone = Arc::new(Conditions::new(true));
    phone.post(wifi());
    b.set_conditions(phone.clone());
    b.attach_folder("docs", &b_dir, false).unwrap();
    if encrypted {
        b.set_encrypted_here("docs", true).unwrap();
    }
    b.sync(None).unwrap();
    Lab {
        _tmp: tmp,
        storage_dir: root.join("storage"),
        a,
        a_dir,
        b,
        b_dir,
        phone,
    }
}

#[test]
fn on_mobile_data_records_go_and_blocks_wait_until_wifi() {
    let mut l = lab(false);
    assert_eq!(tree(&l.b_dir), tree(&l.a_dir));
    let objects_before = common::object_names(&l.storage_dir);

    l.phone.post(cellular());
    let photo = pseudo_random(300_000, 7);
    let memo = pseudo_random(5_000, 8);
    fs::create_dir_all(l.b_dir.join("camera")).unwrap();
    fs::write(l.b_dir.join("camera/photo.bin"), &photo).unwrap();
    fs::write(l.b_dir.join("memo.bin"), &memo).unwrap();
    let push = l.b.push("docs").unwrap();
    assert_eq!(push.files_changed, 2);
    assert!(push.manifest_seq.is_some(), "the file list goes out");
    assert!(push.batch_seq.is_some(), "the ledger batch goes out");
    assert_eq!(push.chunks_uploaded, 0);
    assert_eq!(push.bytes_uploaded, 0);
    assert_eq!(push.held_by_conditions, 2);
    assert_eq!(push.held_for, Some(Reason::Wifi));
    let json = serde_json::to_value(&push).unwrap();
    assert_eq!(json["held_by_conditions"], 2);
    assert_eq!(json["held_for"], "wifi");
    // Not a block more on the storage, and none claimed there.
    assert_eq!(common::object_names(&l.storage_dir), objects_before);
    let st = l.b.status().unwrap();
    let docs = st.folders.iter().find(|f| f.name == "docs").unwrap();
    assert!(docs.chunks_without_storage_copy > 0);
    // The phone's files stay as they were.
    assert_eq!(fs::read(l.b_dir.join("camera/photo.bin")).unwrap(), photo);

    // The laptop learns of the files at once; it cannot fetch them yet.
    let pulled = l.a.pull("docs").unwrap();
    assert_eq!(pulled.files_unavailable.len(), 2, "{pulled:?}");
    assert_eq!(pulled.held_by_conditions, 0);
    assert!(!l.a_dir.join("memo.bin").exists());
    // A device without conditions reports as before: no new keys.
    let json = serde_json::to_value(&pulled).unwrap();
    assert!(json.get("held_by_conditions").is_none() && json.get("held_for").is_none());

    // Another push on mobile data changes nothing.
    let again = l.b.push("docs").unwrap();
    assert_eq!((again.chunks_uploaded, again.held_by_conditions), (0, 2));
    assert_eq!(common::object_names(&l.storage_dir), objects_before);

    // Wi-Fi: a push with no new change uploads every waiting block.
    l.phone.post(wifi());
    let push = l.b.push("docs").unwrap();
    assert_eq!(push.files_changed, 0);
    assert!(push.chunks_uploaded > 0);
    assert_eq!(push.held_by_conditions, 0);
    let json = serde_json::to_value(&push).unwrap();
    assert!(json.get("held_by_conditions").is_none() && json.get("held_for").is_none());
    let st = l.b.status().unwrap();
    let docs = st.folders.iter().find(|f| f.name == "docs").unwrap();
    assert_eq!(docs.chunks_without_storage_copy, 0);

    l.a.sync(None).unwrap();
    assert_eq!(fs::read(l.a_dir.join("camera/photo.bin")).unwrap(), photo);
    assert_eq!(tree(&l.a_dir), tree(&l.b_dir));
}

#[test]
fn a_held_pull_applies_records_keeps_files_and_loses_no_edit() {
    let mut l = lab(false);
    let old_notes = fs::read(l.b_dir.join("notes.bin")).unwrap();

    // The laptop adds a file and edits notes.bin.
    let new = pseudo_random(200_000, 21);
    let a_notes = pseudo_random(45_000, 22);
    fs::write(l.a_dir.join("new.bin"), &new).unwrap();
    fs::write(l.a_dir.join("notes.bin"), &a_notes).unwrap();
    l.a.push("docs").unwrap();

    // The phone, on mobile data, edits notes.bin too and syncs.
    l.phone.post(cellular());
    let b_notes = pseudo_random(41_000, 23);
    fs::write(l.b_dir.join("notes.bin"), &b_notes).unwrap();
    let reports = l.b.sync(None).unwrap();
    let (pull, push) = &reports[0];
    assert!(pull.held_by_conditions >= 1, "{pull:?}");
    assert_eq!(pull.held_for, Some(Reason::Wifi));
    assert!(pull.files_unavailable.is_empty(), "{pull:?}");
    assert_eq!(pull.bytes_downloaded, 0);
    assert_eq!(push.chunks_uploaded, 0);
    // Nothing here changed: the new file waits, the edit stays.
    assert!(!l.b_dir.join("new.bin").exists());
    assert_eq!(fs::read(l.b_dir.join("notes.bin")).unwrap(), b_notes);
    assert_ne!(b_notes, old_notes);

    // Wi-Fi: everything comes, the concurrent edit as a conflict copy.
    l.phone.post(wifi());
    l.b.sync(None).unwrap();
    l.a.sync(None).unwrap();
    l.b.sync(None).unwrap();
    for (who, dir) in [("phone", &l.b_dir), ("laptop", &l.a_dir)] {
        let t = tree(dir);
        assert_eq!(t.get("new.bin"), Some(&new), "{who}");
        let contents: Vec<&Vec<u8>> = t.values().collect();
        assert!(contents.contains(&&a_notes), "{who} lost the laptop's edit");
        assert!(contents.contains(&&b_notes), "{who} lost the phone's edit");
    }
    assert_eq!(tree(&l.a_dir), tree(&l.b_dir));
}

#[test]
fn leaving_the_wifi_during_an_upload_keeps_what_was_stored_and_the_rest_waits() {
    let mut l = lab(false);
    let phone = l.phone.clone();
    l.b.set_pack_target_for_tests(Some(64 * 1024));
    let flipped = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let f2 = flipped.clone();
    l.b.set_pack_write_hook(Some(Arc::new(move |_name: &str| {
        if !f2.swap(true, std::sync::atomic::Ordering::SeqCst) {
            phone.post(cellular());
        }
        Ok(())
    })));
    let mut want = BTreeMap::new();
    for i in 0..30u64 {
        let bytes = pseudo_random(300_000, 100 + i);
        fs::write(l.b_dir.join(format!("f{i:02}.bin")), &bytes).unwrap();
        want.insert(format!("f{i:02}.bin"), bytes);
    }
    let push = l.b.push("docs").unwrap();
    assert!(flipped.load(std::sync::atomic::Ordering::SeqCst));
    assert!(push.chunks_uploaded > 0, "{push:?}");
    assert!(push.held_by_conditions > 0, "{push:?}");
    assert_eq!(push.held_for, Some(Reason::Wifi));
    // What was stored is claimed: the laptop gets those files already, the
    // others wait (none half written).
    l.a.sync(None).unwrap();
    let got = tree(&l.a_dir);
    let complete = want.iter().filter(|(k, v)| got.get(*k) == Some(v)).count();
    assert!(want
        .keys()
        .all(|k| got.get(k).is_none_or(|v| v == &want[k])));
    assert!(complete < want.len());

    l.b.set_pack_write_hook(None);
    l.phone.post(wifi());
    let push = l.b.push("docs").unwrap();
    assert_eq!(push.held_by_conditions, 0);
    l.a.sync(None).unwrap();
    let got = tree(&l.a_dir);
    for (k, v) in &want {
        assert_eq!(got.get(k), Some(v), "{k}");
    }
}

#[test]
fn a_phone_keeps_encrypted_blocks_it_cannot_free_until_they_are_stored() {
    let mut l = lab(true);
    l.phone.post(cellular());
    let video = pseudo_random(250_000, 31);
    let push = l.b.write_file("docs", "camera/video.bin", &video).unwrap();
    assert_eq!(push.chunks_uploaded, 0);
    assert_eq!(push.held_by_conditions, 1);
    // The only copy is the phone's: freeing it is refused.
    assert!(l.b.free_file("docs", "camera/video.bin").is_err());
    l.phone.post(wifi());
    l.b.push("docs").unwrap();
    l.b.free_file("docs", "camera/video.bin").unwrap();
    l.a.sync(None).unwrap();
    assert_eq!(fs::read(l.a_dir.join("camera/video.bin")).unwrap(), video);
}

#[test]
fn a_folder_set_to_any_network_moves_blocks_on_mobile_data() {
    let mut l = lab(false);
    l.phone.post(cellular());
    let rule =
        l.b.set_folder_network("docs", Some(varsto_core::conditions::FolderNetwork::Any))
            .unwrap();
    assert_eq!(rule, varsto_core::conditions::FolderNetwork::Any);
    fs::write(l.b_dir.join("memo.bin"), pseudo_random(9_000, 41)).unwrap();
    let push = l.b.push("docs").unwrap();
    assert!(push.chunks_uploaded > 0);
    assert_eq!(push.held_by_conditions, 0);
    // Back to the default (Wi-Fi only on a phone).
    l.b.set_folder_network("docs", None).unwrap();
    fs::write(l.b_dir.join("memo2.bin"), pseudo_random(9_000, 42)).unwrap();
    assert_eq!(l.b.push("docs").unwrap().held_by_conditions, 1);
    // "Do it now".
    l.phone.force_for(600);
    let push = l.b.push("docs").unwrap();
    assert!(push.chunks_uploaded > 0);
    assert_eq!(push.held_by_conditions, 0);
}

/// Power saving holds uploads, but a file whose only copy is the phone goes
/// after a day held, on a network its folder allows (the clock of the
/// conditions is moved on; spec section 87).
#[test]
fn an_upload_held_by_power_saving_goes_after_a_day_on_an_allowed_network() {
    let mut l = lab(false);
    let saving = |network, metered| DeviceConditions {
        power_save: true,
        charging: false,
        ..on(network, metered)
    };
    l.phone.post(saving(Network::Cellular, true));
    // Records still go under power saving: the service keeps its rounds.
    assert!(l
        .phone
        .decide(
            varsto_core::conditions::WorkClass::Metadata,
            &varsto_core::conditions::FolderNetwork::WifiOnly,
            None
        )
        .is_go());
    let only_here = pseudo_random(60_000, 51);
    fs::write(l.b_dir.join("only-here.bin"), &only_here).unwrap();
    let push = l.b.push("docs").unwrap();
    assert_eq!(
        (push.held_by_conditions, push.held_for),
        (1, Some(Reason::Battery))
    );
    // Not yet after 23 hours.
    l.phone.advance_clock_for_tests(23 * 3600);
    l.phone.post(saving(Network::Cellular, true));
    assert_eq!(l.b.push("docs").unwrap().held_by_conditions, 1);
    // A day held: power saving no longer holds it, the folder's rule does.
    l.phone.advance_clock_for_tests(2 * 3600);
    l.phone.post(saving(Network::Cellular, true));
    let push = l.b.push("docs").unwrap();
    assert_eq!(
        (push.held_by_conditions, push.held_for),
        (1, Some(Reason::Wifi))
    );
    assert_eq!(push.chunks_uploaded, 0);
    // On Wi-Fi, still saving power: it goes.
    l.phone.post(saving(Network::Wifi, false));
    let push = l.b.push("docs").unwrap();
    assert!(push.chunks_uploaded > 0, "{push:?}");
    assert_eq!(push.held_by_conditions, 0);
    // The clock starts again for the next file held.
    fs::write(l.b_dir.join("next.bin"), pseudo_random(9_000, 52)).unwrap();
    assert_eq!(l.b.push("docs").unwrap().held_for, Some(Reason::Battery));
    l.a.sync(None).unwrap();
    assert_eq!(fs::read(l.a_dir.join("only-here.bin")).unwrap(), only_here);
}

/// A phone joined to a camera's Wi-Fi has no other network (one radio): every
/// class but a person's own request pauses, even "Do it now"; a sync that
/// meets the dead link counts no failure against any storage and leaves no
/// file unavailable; the pause ends with the post that lets the camera go,
/// which asks for a round, and everything arrives.
#[test]
fn on_the_camera_link_sync_pauses_without_failing_storages_or_files() {
    use varsto_core::conditions::{FolderNetwork, WorkClass};
    let mut l = lab(false);
    fs::write(l.a_dir.join("new.bin"), pseudo_random(30_000, 5)).unwrap();
    l.a.push("docs").unwrap();

    l.phone.post(DeviceConditions {
        camera_link: true,
        ..wifi()
    });
    assert!(l.phone.camera_link());
    for class in [
        WorkClass::Metadata,
        WorkClass::Upload,
        WorkClass::Download,
        WorkClass::Upkeep,
        WorkClass::Check,
        WorkClass::P2p,
    ] {
        assert_eq!(
            l.phone.decide(class, &FolderNetwork::Any, None).reason(),
            Some(Reason::Camera),
            "{class:?}"
        );
    }
    assert!(l
        .phone
        .decide(WorkClass::Interactive, &FolderNetwork::Any, None)
        .is_go());
    // "Do it now" does not lift it: the network is not there.
    l.phone.force_for(600);
    assert_eq!(
        l.phone
            .decide(WorkClass::Metadata, &FolderNetwork::Any, None)
            .reason(),
        Some(Reason::Camera)
    );

    // The link drops the home network under a running sync.
    l.b.set_storage_down_for_tests("box", true);
    let _ = l.b.sync(None);
    let pulled = l.b.pull("docs");
    if let Ok(p) = pulled {
        assert!(p.files_unavailable.is_empty(), "{p:?}");
    }
    for h in l.b.storage_health() {
        assert_eq!(h.failures, 0, "{h:?}");
        assert_eq!(h.next_try_utc, 0, "{h:?}");
    }
    assert!(!l.b_dir.join("new.bin").exists());

    // The camera is let go; the storage answers; the held work comes at once.
    l.b.set_storage_down_for_tests("box", false);
    l.phone.post(wifi());
    assert!(l.phone.take_round_due());
    l.b.sync(None).unwrap();
    assert_eq!(tree(&l.b_dir), tree(&l.a_dir));
}
