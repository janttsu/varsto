// SPDX-License-Identifier: AGPL-3.0-only
//! A sync with no storage in reach but a full device of the vault in reach
//! over peer-to-peer (spec section 79.1, "Offline-first"): the membership
//! is read from this device's copy (records verified as when read from a
//! storage), the ledger batches and the blocks come from the peer, and the
//! storage work waits. A failed name lookup fails at once (no sleep).

mod common;

use std::fs;
use std::path::Path;
use std::time::{Duration, Instant};
use varsto_core::chunking::ChunkerParams;
use varsto_core::engine::Fault;
use varsto_core::storage::StorageSpec;
use varsto_core::Engine;

const PASS: &str = "correct horse battery staple";

fn spec(root: &Path) -> StorageSpec {
    StorageSpec::LocalDir {
        name: "box".into(),
        path: root.join("storage"),
        cold: false,
        carrier: false,
        place: String::new(),
        min_free: None,
    }
}

/// A home desk with folder "docs" and a phone that pulled it, one storage.
fn home_and_phone(root: &Path) -> (Engine, Engine, String) {
    let (mut a, key) = Engine::init(&root.join("desk"), "desk", PASS).unwrap();
    a.chunker = ChunkerParams::SMALL;
    a.add_storage(spec(root)).unwrap();
    fs::create_dir_all(root.join("desk-docs")).unwrap();
    fs::write(root.join("desk-docs/first.txt"), b"first").unwrap();
    a.add_folder("docs", &root.join("desk-docs")).unwrap();
    a.sync(None).unwrap();
    let mut b = common::join_approved(&root.join("phone"), "phone", PASS, &key, spec(root), &mut a);
    b.chunker = ChunkerParams::SMALL;
    b.attach_folder("docs", &root.join("phone-docs"), false)
        .unwrap();
    b.sync(None).unwrap();
    assert_eq!(
        fs::read(root.join("phone-docs/first.txt")).unwrap(),
        b"first"
    );
    (a, b, key)
}

#[test]
fn a_sync_without_storages_goes_on_with_the_home_device() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let (mut a, mut b, key) = home_and_phone(root);
    let serving = common::p2p::Serving::start(&mut a);
    common::p2p::connect(&mut a, &serving, &mut [&mut b]);
    let devices = b.status().unwrap().devices.len();

    // The phone loses the storage: no name lookup works any more.
    b.set_storage_fault_for_tests("box", Some(Fault::Resolve(u32::MAX)));
    // At home a laptop joins (a membership record) and the desk writes a
    // new file.
    let _c = Engine::join(&root.join("laptop"), "laptop", PASS, &key, spec(root)).unwrap();
    let text = b"written at home while the phone was away";
    fs::write(root.join("desk-docs/second.txt"), text).unwrap();
    a.sync(None).unwrap();
    serving.refresh(&mut a);

    let out = b.sync(None).expect("the sync goes on with the peer");
    let (pull, _push) = &out[0];
    assert!(pull.error.is_none(), "{:?}", pull.error);
    assert_eq!(pull.storages_down, vec!["box".to_string()]);
    assert!(pull.chunks_from_peers >= 1, "{pull:?}");
    assert_eq!(fs::read(root.join("phone-docs/second.txt")).unwrap(), text);
    // The membership was read through the desk: the laptop is known, and
    // nothing the phone knew was lost.
    assert_eq!(b.status().unwrap().devices.len(), devices + 1);

    // The next round, while the storage rests (not even opened): the same.
    fs::write(root.join("desk-docs/third.txt"), b"third").unwrap();
    a.sync(None).unwrap();
    serving.refresh(&mut a);
    let out = b.sync(None).expect("a sync while the storage rests");
    assert!(out[0].0.error.is_none(), "{:?}", out[0].0.error);
    assert_eq!(
        fs::read(root.join("phone-docs/third.txt")).unwrap(),
        b"third"
    );
    // A round with nothing new asks the peer for lists only: the records
    // it read before come from this device's copy.
    let before = b.peer_record_asks_for_tests();
    let out = b.sync(None).expect("a quiet round");
    assert!(out[0].0.error.is_none(), "{:?}", out[0].0.error);
    let after = b.peer_record_asks_for_tests();
    assert!(before.1 > 0, "{before:?}");
    assert_eq!(
        after.1, before.1,
        "records fetched again: {before:?} -> {after:?}"
    );
    assert!(
        after.0 > before.0 && after.0 - before.0 <= 40,
        "{before:?} -> {after:?}"
    );
    let health = b.storage_health();
    assert_eq!(health.len(), 1, "{health:?}");
    // A name that does not resolve rests briefly at first.
    assert!(
        health[0].next_try_utc - health[0].last_failure_utc <= 30,
        "{health:?}"
    );

    // A file written on the phone meanwhile waits for the storage, and
    // goes out once it answers.
    fs::write(root.join("phone-docs/from-phone.txt"), b"phone").unwrap();
    b.sync(None).expect("a push while the storage is away");
    b.set_storage_fault_for_tests("box", None);
    b.retry_storages_now();
    b.sync(None).unwrap();
    assert!(b.storage_health().is_empty(), "{:?}", b.storage_health());
    drop(serving);
    a.sync(None).unwrap();
    assert_eq!(
        fs::read(root.join("desk-docs/from-phone.txt")).unwrap(),
        b"phone"
    );
}

/// Without a peer that answers, the sync still does not fail: the
/// membership is this device's copy and the storage work waits.
#[test]
fn a_sync_without_storages_or_peers_does_not_fail() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let (_a, mut b, _) = home_and_phone(root);
    let devices = b.status().unwrap().devices.len();
    b.set_storage_fault_for_tests("box", Some(Fault::Resolve(u32::MAX)));
    for _ in 0..2 {
        let out = b.sync(None).expect("no storage and no peer");
        assert!(out[0].0.error.is_none(), "{:?}", out[0].0.error);
        assert_eq!(out[0].0.storages_down, vec!["box".to_string()]);
    }
    assert_eq!(b.status().unwrap().devices.len(), devices);
}

/// A name lookup that fails is not waited on or asked again inside the
/// sync: the storage is down for the round at once, the sync does not
/// sleep, and the next round after the rest sends what waited.
#[test]
fn a_failed_name_lookup_does_not_hold_up_the_sync() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let (mut a, mut b, _) = home_and_phone(root);
    b.set_storage_fault_for_tests("box", Some(Fault::Resolve(1)));
    fs::write(root.join("phone-docs/note.txt"), b"note").unwrap();
    let started = Instant::now();
    let out = b.sync(None).unwrap();
    let took = started.elapsed();
    assert!(took < Duration::from_secs(5), "the sync slept: {took:?}");
    let (pull, _) = &out[0];
    assert_eq!(pull.storages_down, vec!["box".to_string()]);
    let health = b.storage_health();
    assert_eq!(health[0].next_try_utc - health[0].last_failure_utc, 30);
    // The lookups work again and the rest is over: the note goes out.
    b.retry_storages_now();
    let out = b.sync(None).unwrap();
    assert!(out[0].0.storages_down.is_empty(), "{:?}", out[0].0);
    assert!(b.storage_health().is_empty(), "{:?}", b.storage_health());
    a.sync(None).unwrap();
    assert_eq!(fs::read(root.join("desk-docs/note.txt")).unwrap(), b"note");
}

/// Every storage out of reach for both devices: a change on either one
/// reaches the other over peer-to-peer only, both ways, and the storage
/// catches up once it answers again.
#[test]
fn changes_move_between_devices_with_every_storage_away() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let (mut a, mut b, key) = home_and_phone(root);
    // The desk reads what the phone wrote while the storage answered. A
    // device that reaches no storage serves peers only from its own copies
    // (the records it kept, its membership mirror), not from the storage
    // that is away.
    a.sync(None).unwrap();
    // Each serves the other.
    let sa = common::p2p::Serving::start(&mut a);
    let sb = common::p2p::Serving::start(&mut b);
    sa.refresh(&mut a);
    sb.refresh(&mut b);
    common::p2p::meet(&mut a);
    common::p2p::meet(&mut b);
    for e in [&mut a, &mut b] {
        e.set_storage_fault_for_tests("box", Some(Fault::Resolve(u32::MAX)));
    }

    // Phone to desk.
    fs::write(root.join("phone-docs/from-phone.txt"), b"from the phone").unwrap();
    let out = b.sync(None).expect("the phone's sync with no storage");
    assert!(out[0].0.error.is_none(), "{:?}", out[0].0.error);
    sb.serve_now(&b);
    let out = a.sync(None).expect("the desk's sync with no storage");
    assert!(out[0].0.error.is_none(), "{:?}", out[0].0.error);
    assert_eq!(
        fs::read(root.join("desk-docs/from-phone.txt")).unwrap(),
        b"from the phone"
    );
    // Desk to phone.
    fs::write(root.join("desk-docs/from-desk.txt"), b"from the desk").unwrap();
    a.sync(None).unwrap();
    sa.serve_now(&a);
    let out = b.sync(None).unwrap();
    assert!(out[0].0.error.is_none(), "{:?}", out[0].0.error);
    assert_eq!(
        fs::read(root.join("phone-docs/from-desk.txt")).unwrap(),
        b"from the desk"
    );

    // The storage answers again: both catch up, and a new device that
    // reaches only the storage gets both files.
    drop(sa);
    drop(sb);
    for e in [&mut a, &mut b] {
        e.set_storage_fault_for_tests("box", None);
        e.retry_storages_now();
        e.sync(None).unwrap();
        assert!(e.storage_health().is_empty(), "{:?}", e.storage_health());
    }
    let mut c = common::join_approved(
        &root.join("laptop"),
        "laptop",
        PASS,
        &key,
        spec(root),
        &mut a,
    );
    c.attach_folder("docs", &root.join("laptop-docs"), false)
        .unwrap();
    let pull = c.pull("docs").unwrap();
    assert!(pull.files_unavailable.is_empty(), "{pull:?}");
    assert_eq!(
        fs::read(root.join("laptop-docs/from-phone.txt")).unwrap(),
        b"from the phone"
    );
    assert_eq!(
        fs::read(root.join("laptop-docs/from-desk.txt")).unwrap(),
        b"from the desk"
    );
}

/// A record written while no storage answers, in a stream this device
/// already wrote while one did (trash settings), reaches the other device
/// once the storage answers again; also when this device did not remember
/// the number it wrote last (an older version's state), so that the
/// storage holds another record under the number given again.
#[test]
fn a_setting_changed_offline_reaches_the_other_device_later() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let (mut a, mut b, _) = home_and_phone(root);
    b.trash_set(Some(45), None, None).unwrap();
    assert_eq!(a.trash_status().unwrap().days, 45);

    // Away from every storage, the phone changes the setting again.
    b.set_storage_fault_for_tests("box", Some(Fault::Refused));
    b.trash_set(Some(50), None, None)
        .expect("a setting changed with no storage");
    assert_eq!(a.trash_status().unwrap().days, 45);
    b.set_storage_fault_for_tests("box", None);
    b.retry_storages_now();
    b.sync(None).unwrap();
    assert_eq!(a.trash_status().unwrap().days, 50);

    // The same, while the phone forgot which number it wrote last: the
    // offline record takes a number the storage holds already, and is
    // sealed again under a free one instead of being dropped.
    b.set_storage_fault_for_tests("box", Some(Fault::Refused));
    b.sync(None).unwrap();
    let health = root.join("phone/state/storage-health.json");
    let mut state: serde_json::Value = serde_json::from_slice(&fs::read(&health).unwrap()).unwrap();
    state["written"] = serde_json::json!({});
    fs::write(&health, serde_json::to_vec(&state).unwrap()).unwrap();
    b.sync(None).unwrap();
    b.trash_set(Some(70), None, None)
        .expect("a setting changed with no storage");
    b.set_storage_fault_for_tests("box", None);
    b.retry_storages_now();
    b.sync(None).unwrap();
    assert_eq!(a.trash_status().unwrap().days, 70);
    assert!(
        !root.join("phone/state/pending-records3").exists()
            || walk(&root.join("phone/state/pending-records3")).is_empty(),
        "kept records left behind"
    );
}

fn walk(dir: &Path) -> Vec<std::path::PathBuf> {
    let mut out = Vec::new();
    for e in fs::read_dir(dir).unwrap() {
        let p = e.unwrap().path();
        if p.is_dir() {
            out.extend(walk(&p));
        } else {
            out.push(p);
        }
    }
    out
}

/// A peer that hands over junk for a record: the record is refused, the
/// sync goes on with the rest, and the junk is not kept here (the good
/// record is read once the peer has it).
#[test]
fn junk_records_from_a_peer_are_refused_and_not_kept() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let (mut a, mut b, key) = home_and_phone(root);
    let serving = common::p2p::Serving::start(&mut a);
    common::p2p::connect(&mut a, &serving, &mut [&mut b]);
    let devices = b.status().unwrap().devices.len();
    b.set_storage_fault_for_tests("box", Some(Fault::Refused));

    // A laptop joins at home; the desk's copy of its records turns to junk
    // (the desk answers peers from its own copy first).
    let mirror = root.join("desk/state/records3");
    let before: std::collections::BTreeSet<_> = walk(&mirror).into_iter().collect();
    let _c = Engine::join(&root.join("laptop"), "laptop", PASS, &key, spec(root)).unwrap();
    fs::write(root.join("desk-docs/second.txt"), b"second").unwrap();
    a.sync(None).unwrap();
    let new: Vec<_> = walk(&mirror)
        .into_iter()
        .filter(|p| !before.contains(p))
        .collect();
    assert!(!new.is_empty(), "the desk kept the laptop's records");
    let good: Vec<Vec<u8>> = new.iter().map(|p| fs::read(p).unwrap()).collect();
    for p in &new {
        fs::write(p, b"VSR3 this is not a record at all").unwrap();
    }
    serving.serve_now(&a);

    let out = b
        .sync(None)
        .expect("junk from a peer does not fail the sync");
    assert!(out[0].0.error.is_none(), "{:?}", out[0].0.error);
    assert_eq!(
        fs::read(root.join("phone-docs/second.txt")).unwrap(),
        b"second"
    );
    assert_eq!(
        b.status().unwrap().devices.len(),
        devices,
        "a junk record counted"
    );

    // The desk has the good records again: the phone reads them.
    for (p, g) in new.iter().zip(&good) {
        fs::write(p, g).unwrap();
    }
    serving.serve_now(&a);
    let out = b.sync(None).unwrap();
    assert!(out[0].0.error.is_none(), "{:?}", out[0].0.error);
    assert_eq!(b.status().unwrap().devices.len(), devices + 1);
}
