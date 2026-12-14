// SPDX-License-Identifier: AGPL-3.0-only
//! Peer-to-peer first (spec section 79.5): a new file reaches a device in
//! reach over peer-to-peer at once, while the storage cannot be reached at
//! all; blocks a peer holds are read from the peer and not from the
//! storage; the same blocks are uploaded once, by the device that goes
//! first as the uploader (a computer before a phone), not by every device
//! that holds them; and an upload left to a peer is made here when that
//! peer is gone or has not stored it in time, so nothing is lost and a
//! device that reaches only the storage gets every file.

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

/// A laptop and a phone that share folder "docs" and one storage, each
/// serving the other over peer-to-peer; each knows the other's platform.
struct Pair {
    a: Engine,
    b: Engine,
    /// A tablet that joined at the start and has no peers: it reaches
    /// only the storage.
    c: Engine,
    sa: Option<common::p2p::Serving>,
    sb: common::p2p::Serving,
}

fn pair(root: &Path) -> Pair {
    let (mut a, key) = Engine::init(&root.join("laptop"), "laptop", PASS).unwrap();
    a.chunker = ChunkerParams::SMALL;
    a.set_platform_for_tests("linux", None);
    a.add_storage(spec(root)).unwrap();
    fs::create_dir_all(root.join("laptop-docs")).unwrap();
    fs::write(root.join("laptop-docs/first.txt"), b"first").unwrap();
    a.add_folder("docs", &root.join("laptop-docs")).unwrap();
    a.sync(None).unwrap();
    let mut b = common::join_approved(&root.join("phone"), "phone", PASS, &key, spec(root), &mut a);
    b.chunker = ChunkerParams::SMALL;
    b.set_platform_for_tests("android", None);
    b.attach_folder("docs", &root.join("phone-docs"), false)
        .unwrap();
    let mut c = common::join_approved(
        &root.join("tablet"),
        "tablet",
        PASS,
        &key,
        spec(root),
        &mut a,
    );
    c.attach_folder("docs", &root.join("tablet-docs"), false)
        .unwrap();
    a.refresh_device_details().unwrap();
    b.refresh_device_details().unwrap();
    b.sync(None).unwrap();
    a.sync(None).unwrap();
    let sa = common::p2p::Serving::start(&mut a);
    let sb = common::p2p::Serving::start(&mut b);
    sa.refresh(&mut a);
    sb.refresh(&mut b);
    common::p2p::meet(&mut a);
    common::p2p::meet(&mut b);
    Pair {
        a,
        b,
        c,
        sa: Some(sa),
        sb,
    }
}

/// With no storage in reach on either device, the laptop's new file goes
/// to the phone over peer-to-peer; nothing is on the storage yet.
fn new_file_over_the_lan(root: &Path, p: &mut Pair, name: &str, seed: u64) -> Vec<u8> {
    for e in [&mut p.a, &mut p.b] {
        e.set_storage_fault_for_tests("box", Some(Fault::Resolve(u32::MAX)));
    }
    let data = pseudo_random(3 << 20, seed);
    fs::write(root.join("laptop-docs").join(name), &data).unwrap();
    let out = p.a.sync(None).expect("the laptop's sync with no storage");
    assert!(out[0].0.error.is_none(), "{:?}", out[0].0.error);
    assert_eq!(out[0].1.chunks_uploaded, 0, "{:?}", out[0].1);
    if let Some(sa) = &p.sa {
        sa.serve_now(&p.a);
    }
    let out = p.b.sync(None).expect("the phone's sync with no storage");
    let pull = &out[0].0;
    assert!(pull.error.is_none(), "{:?}", pull.error);
    assert!(pull.chunks_from_peers > 0, "{pull:?}");
    assert_eq!(fs::read(root.join("phone-docs").join(name)).unwrap(), data);
    p.sb.serve_now(&p.b);
    data
}

fn storage_back(e: &mut Engine) {
    e.set_storage_fault_for_tests("box", None);
    e.retry_storages_now();
}

/// The tablet, which reaches only the storage, reads every file there.
fn a_third_device_reads_the_storage_alone(root: &Path, p: &mut Pair, files: &[(&str, &[u8])]) {
    let pull = p.c.pull("docs").unwrap();
    assert!(pull.files_unavailable.is_empty(), "{pull:?}");
    assert_eq!(pull.chunks_from_peers, 0);
    for (name, data) in files {
        assert_eq!(
            &fs::read(root.join("tablet-docs").join(name)).unwrap(),
            data
        );
    }
}

#[test]
fn a_new_file_reaches_the_peer_without_the_storage_and_is_uploaded_once() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let mut p = pair(root);
    let packs_before = p.a.packs_on_storage("box").unwrap().len();
    let data = new_file_over_the_lan(root, &mut p, "big.bin", 7);

    // The phone reaches the storage first. The laptop holds the same
    // blocks, is in reach and goes first as the uploader: the phone
    // leaves the upload to it, and nothing counts as stored.
    storage_back(&mut p.b);
    let out = p.b.sync(None).unwrap();
    let push = &out[0].1;
    assert_eq!(push.chunks_uploaded, 0, "{push:?}");
    assert_eq!(push.files_left_to_peers, 1, "{push:?}");
    assert_eq!(p.b.packs_on_storage("box").unwrap().len(), packs_before);
    assert!(
        p.b.status().unwrap().folders[0].chunks_without_storage_copy > 0,
        "blocks left to a peer must not count as stored"
    );

    // The laptop reaches it and uploads them, once.
    storage_back(&mut p.a);
    let out = p.a.sync(None).unwrap();
    assert!(out[0].1.chunks_uploaded > 0, "{:?}", out[0].1);
    assert_eq!(
        p.a.status().unwrap().folders[0].chunks_without_storage_copy,
        0
    );
    let out = p.b.sync(None).unwrap();
    assert_eq!(out[0].1.chunks_uploaded, 0, "{:?}", out[0].1);
    assert_eq!(out[0].1.files_left_to_peers, 0, "{:?}", out[0].1);
    assert_eq!(
        p.b.status().unwrap().folders[0].chunks_without_storage_copy,
        0
    );

    // With the storage in reach and holding the blocks, a peer that holds
    // them is still asked first: nothing is read from the storage.
    let second = pseudo_random(2 << 20, 8);
    fs::write(root.join("laptop-docs/second.bin"), &second).unwrap();
    p.a.sync(None).unwrap();
    p.sa.as_ref().unwrap().serve_now(&p.a);
    let out = p.b.sync(None).unwrap();
    let pull = &out[0].0;
    assert!(pull.chunks_downloaded > 0, "{pull:?}");
    assert_eq!(pull.chunks_from_peers, pull.chunks_downloaded, "{pull:?}");
    assert_eq!(
        fs::read(root.join("phone-docs/second.bin")).unwrap(),
        second
    );

    a_third_device_reads_the_storage_alone(
        root,
        &mut p,
        &[("big.bin", &data), ("second.bin", &second)],
    );
}

#[test]
fn an_upload_left_to_a_peer_is_made_here_when_the_peer_is_gone() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let mut p = pair(root);
    let data = new_file_over_the_lan(root, &mut p, "big.bin", 9);

    // The laptop goes away before it reached the storage: the phone holds
    // the only other copy and uploads it as soon as the storage answers.
    p.sa = None;
    storage_back(&mut p.b);
    let out = p.b.sync(None).unwrap();
    let push = &out[0].1;
    assert!(push.chunks_uploaded > 0, "{push:?}");
    assert_eq!(push.files_left_to_peers, 0, "{push:?}");
    assert_eq!(
        p.b.status().unwrap().folders[0].chunks_without_storage_copy,
        0
    );
    a_third_device_reads_the_storage_alone(root, &mut p, &[("big.bin", &data)]);
}

#[test]
fn an_upload_left_to_a_peer_is_made_here_after_the_limit() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let mut p = pair(root);
    let data = new_file_over_the_lan(root, &mut p, "big.bin", 11);

    // The laptop stays in reach but never reaches the storage.
    p.b.set_left_to_peers_limit(Duration::from_secs(2));
    storage_back(&mut p.b);
    let out = p.b.sync(None).unwrap();
    assert_eq!(out[0].1.chunks_uploaded, 0, "{:?}", out[0].1);
    assert_eq!(out[0].1.files_left_to_peers, 1, "{:?}", out[0].1);
    std::thread::sleep(Duration::from_millis(2100));
    let out = p.b.sync(None).unwrap();
    assert!(out[0].1.chunks_uploaded > 0, "{:?}", out[0].1);
    assert_eq!(out[0].1.files_left_to_peers, 0, "{:?}", out[0].1);
    assert_eq!(
        p.b.status().unwrap().folders[0].chunks_without_storage_copy,
        0
    );
    a_third_device_reads_the_storage_alone(root, &mut p, &[("big.bin", &data)]);
}
