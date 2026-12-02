// SPDX-License-Identifier: AGPL-3.0-only
//! A sync with no storage in reach but a full device of the vault in reach
//! over peer-to-peer (spec section 79.1, "Offline-first"): the membership
//! is read from this device's copy (records verified as when read from a
//! storage), the ledger batches and the blocks come from the peer, and the
//! storage work waits. A single failed name lookup does not rest a storage
//! for the run.

mod common;

use std::fs;
use std::path::Path;
use std::time::Duration;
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
    b.set_resolve_retry_for_tests(vec![Duration::ZERO, Duration::ZERO]);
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
    let health = b.storage_health();
    assert_eq!(health.len(), 1, "{health:?}");
    // A name that does not resolve rests only briefly.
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
    b.set_resolve_retry_for_tests(vec![Duration::ZERO, Duration::ZERO]);
    b.set_storage_fault_for_tests("box", Some(Fault::Resolve(u32::MAX)));
    for _ in 0..2 {
        let out = b.sync(None).expect("no storage and no peer");
        assert!(out[0].0.error.is_none(), "{:?}", out[0].0.error);
        assert_eq!(out[0].0.storages_down, vec!["box".to_string()]);
    }
    assert_eq!(b.status().unwrap().devices.len(), devices);
}

/// One name lookup that fails is asked again: the storage is not taken
/// out of the run and does not rest.
#[test]
fn a_single_failed_name_lookup_does_not_rest_the_storage() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let (_a, mut b, _) = home_and_phone(root);
    b.set_resolve_retry_for_tests(vec![Duration::ZERO, Duration::ZERO]);
    b.set_storage_fault_for_tests("box", Some(Fault::Resolve(1)));
    fs::write(root.join("phone-docs/note.txt"), b"note").unwrap();
    let out = b.sync(None).unwrap();
    let (pull, push) = &out[0];
    assert!(pull.storages_down.is_empty(), "{pull:?}");
    assert_eq!(push.files_changed, 1, "{push:?}");
    assert!(b.storage_health().is_empty(), "{:?}", b.storage_health());
    // Two in a row are asked again too; three are an outage.
    b.set_storage_fault_for_tests("box", Some(Fault::Resolve(2)));
    let out = b.sync(None).unwrap();
    assert!(out[0].0.storages_down.is_empty());
    b.set_storage_fault_for_tests("box", Some(Fault::Resolve(3)));
    let out = b.sync(None).unwrap();
    assert_eq!(out[0].0.storages_down, vec!["box".to_string()]);
}

/// Every storage out of reach for both devices: a change on either one
/// reaches the other over peer-to-peer only, both ways, and the storage
/// catches up once it answers again.
#[test]
fn changes_move_between_devices_with_every_storage_away() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let (mut a, mut b, key) = home_and_phone(root);
    // Each serves the other.
    let sa = common::p2p::Serving::start(&mut a);
    let sb = common::p2p::Serving::start(&mut b);
    sa.refresh(&mut a);
    sb.refresh(&mut b);
    common::p2p::meet(&mut a);
    common::p2p::meet(&mut b);
    for e in [&mut a, &mut b] {
        e.set_resolve_retry_for_tests(vec![Duration::ZERO, Duration::ZERO]);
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
