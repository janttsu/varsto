// SPDX-License-Identifier: AGPL-3.0-only
//! Device key rotation with three devices of one vault (spec 92): a device
//! replaces its K6 and K8 and keeps its id; the others accept the new keys,
//! what the old key signed still verifies (the cut-off records it, a
//! checkpoint the new key signs re-anchors the ledger), the old key signs
//! nothing new, a rotation signed by only one of the two keys is refused,
//! and a removed device cannot rotate.

mod common;

use std::fs;
use std::path::{Path, PathBuf};
use varsto_core::chunking::ChunkerParams;
use varsto_core::crypto::{self, SecretKey, SigningKey};
use varsto_core::kem::DecapsKey;
use varsto_core::membership3::{DeviceKeyRecord, KeyRing, Stamp, VaultKeys};
use varsto_core::record::{id16, DeviceSigner, Id16, KeyId, RecordWriter};
use varsto_core::storage::StorageSpec;
use varsto_core::vault::Keys;
use varsto_core::Engine;

const PASS: &str = "correct horse battery staple";

struct Lab {
    _tmp: tempfile::TempDir,
    root: PathBuf,
    storage: StorageSpec,
}

impl Lab {
    fn new() -> Lab {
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
            root,
            _tmp: tmp,
        }
    }
    fn home(&self, who: &str) -> PathBuf {
        self.root.join(format!("{who}-home"))
    }
    fn dir(&self, who: &str) -> PathBuf {
        self.root.join(format!("{who}-docs"))
    }
}

fn small(mut e: Engine) -> Engine {
    e.chunker = ChunkerParams::SMALL;
    e
}

/// A creates the vault with one file; B and C join, are approved and sync.
fn three_devices(lab: &Lab) -> (Engine, Engine, Engine, String) {
    let (a, key) = Engine::init(&lab.home("a"), "a", PASS).unwrap();
    let mut a = small(a);
    a.add_storage(lab.storage.clone()).unwrap();
    a.add_folder("docs", &lab.dir("a")).unwrap();
    fs::write(lab.dir("a").join("one.txt"), b"written by a").unwrap();
    a.push("docs").unwrap();
    let mut others = Vec::new();
    for who in ["b", "c"] {
        let mut e = small(common::join_approved(
            &lab.home(who),
            who,
            PASS,
            &key,
            lab.storage.clone(),
            &mut a,
        ));
        e.attach_folder("docs", &lab.dir(who), false).unwrap();
        e.sync(None).unwrap();
        others.push(e);
    }
    a.sync(None).unwrap();
    let c = others.pop().unwrap();
    let b = others.pop().unwrap();
    (a, b, c, key)
}

/// `b` rotates; in a vault with other devices that waits until `a`
/// endorses the rotation, then `b` finishes.
fn rotate_endorsed(b: &mut Engine, a: &mut Engine) -> varsto_core::engine::RotationReport {
    let err = b.rotate_device_keys(PASS).unwrap_err();
    assert!(format!("{err:#}").contains("endorse"), "{err:#}");
    a.endorse_device_rotation(&b.device_id().to_string(), None)
        .unwrap();
    b.rotate_device_keys(PASS).unwrap()
}

fn id_of(e: &Engine) -> Id16 {
    id16(e.device_id()).unwrap()
}

fn old_signer(home: &Path, e: &Engine) -> SigningKey {
    Keys::load(home, PASS, e.vault_id(), e.device_id())
        .unwrap()
        .signer
}

fn fingerprint(k: &SigningKey) -> String {
    hex::encode(&crypto::hash(&k.public().to_bytes())[..8])
}

/// Write a `device-key` record by hand under the registry key of epoch 0.
#[allow(clippy::too_many_arguments)]
fn forge_rotation(
    lab: &Lab,
    vault: &Id16,
    k3_0: &str,
    device: Id16,
    rotation: u64,
    old: &SigningKey,
    prev_signer: Option<&SigningKey>,
    new_sign: &SigningKey,
    envelope: &SigningKey,
) {
    let keys = VaultKeys::genesis(SecretKey::from_hex(k3_0).unwrap());
    let ring = KeyRing::vault_only(device, &keys);
    let new_kem = DecapsKey::generate();
    let mut body = DeviceKeyRecord::signed(
        vault,
        device,
        rotation,
        old,
        &new_sign.public(),
        &new_kem.public(),
        Vec::new(),
        Vec::new(),
        Stamp {
            lamport: 5_000_000,
            device,
        },
    );
    if let Some(p) = prev_signer {
        body.prev_signature = p.sign(&body.transcript(vault));
    }
    let signer = DeviceSigner {
        device,
        key: envelope,
    };
    let sealed = RecordWriter {
        vault: *vault,
        signer: &signer,
        keys: &ring,
    }
    .seal(
        &DeviceKeyRecord::stream(device),
        rotation,
        rotation,
        &KeyId::Registry(0),
        &body,
    )
    .unwrap();
    let store = lab.storage.open().unwrap();
    for (name, bytes) in &sealed.parts {
        store.put_if_absent(name, bytes).unwrap();
    }
}

fn tree(root: &Path) -> Vec<(String, Vec<u8>)> {
    let mut out: Vec<(String, Vec<u8>)> = walkdir::WalkDir::new(root)
        .into_iter()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_type().is_file())
        .filter_map(|e| {
            let rel = e
                .path()
                .strip_prefix(root)
                .unwrap()
                .to_string_lossy()
                .to_string();
            (!rel.starts_with(".varsto")).then(|| (rel, fs::read(e.path()).unwrap()))
        })
        .collect();
    out.sort();
    out
}

#[test]
fn a_rotated_device_is_accepted_by_its_peers_and_history_still_verifies() {
    let lab = Lab::new();
    let (mut a, mut b, mut c, key) = three_devices(&lab);
    let b_id = id_of(&b);
    let b_hex = b.device_id().to_string();
    // B writes before the rotation, with the key it enrolled with.
    fs::write(lab.dir("b").join("before.txt"), b"signed by the old key").unwrap();
    b.sync(None).unwrap();
    let old = old_signer(&lab.home("b"), &b);
    let old_fp = fingerprint(&old);
    assert_eq!(a.device_key_state(&b_hex), Some((0, old_fp.clone())));

    // B rotates.
    let report = rotate_endorsed(&mut b, &mut a);
    assert_eq!(report.rotation, 1);
    assert_eq!(report.device_id, b_hex, "the id does not change");
    assert!(report.ledger_checkpoint > 0, "the ledger is re-anchored");
    assert_eq!(id_of(&b), b_id);
    let new = old_signer(&lab.home("b"), &b);
    let new_fp = fingerprint(&new);
    assert_ne!(new_fp, old_fp);
    // A wrong passphrase is refused before anything is written.
    assert!(b.rotate_device_keys("not the passphrase").is_err());
    assert_eq!(fingerprint(&old_signer(&lab.home("b"), &b)), new_fp);

    // B keeps working under the new keys, and its folder keys survived.
    fs::write(lab.dir("b").join("after.txt"), b"signed by the new key").unwrap();
    b.sync(None).unwrap();
    drop(b);
    let mut b = small(Engine::open(&lab.home("b"), PASS).unwrap());
    b.sync(None).unwrap();
    assert_eq!(b.device_key_state(&b_hex), Some((1, new_fp.clone())));

    // A and C take the new keys and both files.
    for e in [&mut a, &mut c] {
        e.sync(None).unwrap();
        assert_eq!(e.device_key_state(&b_hex), Some((1, new_fp.clone())));
        assert_eq!(e.records_refused3(), 0);
    }
    for who in ["a", "c"] {
        assert_eq!(
            fs::read(lab.dir(who).join("before.txt")).unwrap(),
            b"signed by the old key"
        );
        assert_eq!(
            fs::read(lab.dir(who).join("after.txt")).unwrap(),
            b"signed by the new key"
        );
    }

    // A device that joins afterwards reads everything B wrote, under both
    // keys (the ledger through B's re-anchoring checkpoint).
    let mut d = small(common::join_approved(
        &lab.home("d"),
        "d",
        PASS,
        &key,
        lab.storage.clone(),
        &mut a,
    ));
    d.attach_folder("docs", &lab.dir("d"), false).unwrap();
    d.sync(None).unwrap();
    assert_eq!(d.device_key_state(&b_hex), Some((1, new_fp.clone())));
    assert_eq!(d.records_refused3(), 0);
    assert_eq!(tree(&lab.dir("d")), tree(&lab.dir("b")));
    assert!(d.status().unwrap().forked_devices.is_empty());
}

#[test]
fn a_rotation_signed_by_one_key_only_changes_nothing() {
    let lab = Lab::new();
    let (mut a, b, _c, key) = three_devices(&lab);
    let b_hex = b.device_id().to_string();
    let b_id = id_of(&b);
    let vault = id16(&varsto_core::ids::Id::from_hex(a.vault_id().as_str()).unwrap()).unwrap();
    let old = old_signer(&lab.home("b"), &b);
    let old_fp = fingerprint(&old);
    let attacker_new = SigningKey::generate();
    let stranger = SigningKey::generate();

    // The new key signs, the "old" signature is a stranger's.
    forge_rotation(
        &lab,
        &vault,
        &key,
        b_id,
        1,
        &old,
        Some(&stranger),
        &attacker_new,
        &attacker_new,
    );
    a.sync(None).unwrap();
    assert_eq!(a.device_key_state(&b_hex), Some((0, old_fp.clone())));
    for n in lab
        .storage
        .open()
        .unwrap()
        .list("vault/device-keys/")
        .unwrap()
    {
        lab.storage.open().unwrap().delete(&n).unwrap();
    }
    // The old key signs both the body and the envelope; the body names a
    // new key that never signed.
    forge_rotation(&lab, &vault, &key, b_id, 1, &old, None, &attacker_new, &old);
    a.sync(None).unwrap();
    assert_eq!(a.device_key_state(&b_hex), Some((0, old_fp.clone())));
    for n in lab
        .storage
        .open()
        .unwrap()
        .list("vault/device-keys/")
        .unwrap()
    {
        lab.storage.open().unwrap().delete(&n).unwrap();
    }
    // Both sign: it waits for another device's endorsement (the check that
    // the two cases above are refused for the signatures, not for the shape
    // of the record), and counts once one gives it.
    forge_rotation(
        &lab,
        &vault,
        &key,
        b_id,
        1,
        &old,
        None,
        &attacker_new,
        &attacker_new,
    );
    a.sync(None).unwrap();
    assert_eq!(a.device_key_state(&b_hex), Some((0, old_fp.clone())));
    a.endorse_device_rotation(&b_hex, None).unwrap();
    a.sync(None).unwrap();
    assert_eq!(
        a.device_key_state(&b_hex),
        Some((1, fingerprint(&attacker_new)))
    );
}

#[test]
fn a_removed_device_cannot_rotate() {
    let lab = Lab::new();
    let (mut a, mut b, mut c, key) = three_devices(&lab);
    let c_hex = c.device_id().to_string();
    let c_id = id_of(&c);
    let vault = id16(&varsto_core::ids::Id::from_hex(a.vault_id().as_str()).unwrap()).unwrap();
    let c_old = old_signer(&lab.home("c"), &c);
    let c_fp = fingerprint(&c_old);
    a.revoke_device("c", false).unwrap();
    b.sync(None).unwrap();

    // C reads its removal; its own rotation is refused.
    let _ = c.sync(None);
    let err = c.rotate_device_keys(PASS).unwrap_err();
    assert!(
        err.downcast_ref::<varsto_core::engine::DeviceRemoved>()
            .is_some()
            || format!("{err:#}").contains("removed"),
        "{err:#}"
    );
    // A modified client writes the rotation anyway (both keys sign it): the
    // devices that read the removal ignore it.
    let c_new = SigningKey::generate();
    forge_rotation(&lab, &vault, &key, c_id, 1, &c_old, None, &c_new, &c_new);
    a.sync(None).unwrap();
    b.sync(None).unwrap();
    for e in [&a, &b] {
        assert_eq!(e.device_key_state(&c_hex), Some((0, c_fp.clone())));
    }
}

#[test]
fn a_rotated_device_keeps_its_folders_across_restarts() {
    let lab = Lab::new();
    let (mut a, mut b, _c, _key) = three_devices(&lab);
    rotate_endorsed(&mut b, &mut a);
    // Close and reopen from disk twice: the folder keys come back from the
    // device's own keyring and the grant it wrote to itself, with the old
    // K8 gone.
    for round in 0..2 {
        drop(b);
        b = small(Engine::open(&lab.home("b"), PASS).unwrap());
        b.sync(None).unwrap();
        let name = format!("round{round}.txt");
        fs::write(lab.dir("a").join(&name), format!("from a, round {round}")).unwrap();
        a.sync(None).unwrap();
        b.sync(None).unwrap();
        assert_eq!(
            fs::read(lab.dir("b").join(&name)).unwrap(),
            format!("from a, round {round}").into_bytes()
        );
        fs::write(lab.dir("b").join(format!("b{round}.txt")), b"from b").unwrap();
        b.sync(None).unwrap();
        a.sync(None).unwrap();
        assert_eq!(
            fs::read(lab.dir("a").join(format!("b{round}.txt"))).unwrap(),
            b"from b"
        );
        assert_eq!(b.records_refused3(), 0);
    }
}
