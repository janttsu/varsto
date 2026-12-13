// SPDX-License-Identifier: AGPL-3.0-only
//! Tests of work package 8a (format 3 design, section 12, tests 2, 10, 11
//! as far as they concern the data model).

use super::epochs::StreamCut;
use super::store::Writer;
use super::*;
use crate::crypto::{SecretKey, SigningKey};
use crate::kem::DecapsKey;
use crate::record::envelope::decode_body;
use crate::record::{
    Acceptor, DeviceSigner, Id16, Junk, KeyId, Kind, RecordBody, RecordMeta, RecordTrust,
    RecordWriter, Refusal, StreamRef,
};
use crate::storage::Storage;
use anyhow::Result;
use rand::{Rng, RngCore, SeedableRng};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Mutex;

const VAULT: Id16 = [0x5a; 16];

#[derive(Default)]
struct Mem(Mutex<BTreeMap<String, Vec<u8>>>);

impl Storage for Mem {
    fn name(&self) -> &str {
        "mem"
    }
    fn put_if_absent(&self, key: &str, data: &[u8]) -> Result<bool> {
        let mut m = self.0.lock().unwrap();
        if m.contains_key(key) {
            return Ok(false);
        }
        m.insert(key.to_string(), data.to_vec());
        Ok(true)
    }
    fn get(&self, key: &str) -> Result<Option<Vec<u8>>> {
        Ok(self.0.lock().unwrap().get(key).cloned())
    }
    fn exists(&self, key: &str) -> Result<bool> {
        Ok(self.0.lock().unwrap().contains_key(key))
    }
    fn list(&self, prefix: &str) -> Result<Vec<String>> {
        Ok(self
            .0
            .lock()
            .unwrap()
            .keys()
            .filter(|k| k.starts_with(prefix))
            .cloned()
            .collect())
    }
    fn delete(&self, key: &str) -> Result<()> {
        self.0.lock().unwrap().remove(key);
        Ok(())
    }
}

/// A device's own keys: K6 and K8.
struct Dev {
    sign: SigningKey,
    kem: DecapsKey,
}

impl Dev {
    fn new() -> Dev {
        Dev {
            sign: SigningKey::generate(),
            kem: DecapsKey::generate(),
        }
    }
}

/// Open and enrol a device with the vault keys given.
fn device<'a>(
    st: &'a [&'a dyn Storage],
    d: &'a Dev,
    keys: &VaultKeys,
    name: &str,
) -> Membership<'a> {
    let mut m = Membership::open(VAULT, st, &d.sign, &d.kem, keys.clone()).unwrap();
    m.enrol(name).unwrap();
    m
}

/// A record of folder content (a `notes` record stands in for manifests,
/// maps and trash: the same `meta:` key opens them).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Note {
    text: String,
}
impl RecordBody for Note {}

fn seal_note(
    m: &Membership,
    d: &Dev,
    folder: Id16,
    epoch: u32,
    seq: u64,
    text: &str,
) -> Vec<(String, Vec<u8>)> {
    let signer = DeviceSigner {
        device: m.me,
        key: &d.sign,
    };
    let keys = m.record_keys();
    RecordWriter {
        vault: VAULT,
        signer: &signer,
        keys: &keys,
    }
    .seal(
        &StreamRef::new(Kind::Notes, folder, m.me),
        seq,
        seq,
        &KeyId::Meta { folder, epoch },
        &Note { text: text.into() },
    )
    .unwrap()
    .parts
}

fn open_note(m: &Membership, parts: &[(String, Vec<u8>)]) -> Result<Note, Refusal> {
    let keys = m.record_keys();
    let trust = m.record_trust();
    Acceptor {
        vault: VAULT,
        keys: &keys,
        trust: &trust,
    }
    .open::<Note>(parts)
    .map(|r| r.body)
    .map_err(|r| r.reason)
}

fn meta(folder: Id16, epoch: u32) -> KeyId {
    KeyId::Meta { folder, epoch }
}

#[test]
fn device_id_is_the_hash_of_k6() {
    let s = Mem::default();
    let st: Vec<&dyn Storage> = vec![&s];
    let keys = VaultKeys::genesis(SecretKey::random());
    let a = Dev::new();
    let m = device(&st, &a, &keys, "laptop");
    let raw = a.sign.public().to_bytes();
    assert_eq!(m.me[..], crate::crypto::hash(&raw)[..16]);
    assert_eq!(m.devices.get(&m.me).unwrap().name, "laptop");

    // A device record for an id that is not the hash of its key: refused.
    let fake: Id16 = [0x77; 16];
    let body = DeviceRecord {
        device: fake,
        name: "impostor".into(),
        sign_pub: raw.clone(),
        kem_pub: a.kem.public().to_bytes(),
        enrol_sign_pub: raw,
        stamp: Stamp {
            lamport: 9,
            device: fake,
        },
        details: None,
    };
    Writer {
        vault: VAULT,
        storages: &st,
        local: None,
        device: fake,
        key: &a.sign,
    }
    .write(
        &KeyRing::vault_only(fake, &keys),
        &DeviceRecord::stream(fake),
        None,
        &KeyId::Registry(0),
        &body,
    )
    .unwrap();
    let mut m2 = Membership::open(VAULT, &st, &a.sign, &a.kem, keys.clone()).unwrap();
    m2.refresh().unwrap();
    assert!(m2.devices.get(&fake).is_none());
    assert_eq!(m2.refused.get(Kind::Device), 1);
}

#[test]
fn a_device_with_the_vault_words_sees_names_and_no_content() {
    let s = Mem::default();
    let st: Vec<&dyn Storage> = vec![&s];
    let keys = VaultKeys::genesis(SecretKey::random());
    let (a, b) = (Dev::new(), Dev::new());
    let mut ma = device(&st, &a, &keys, "laptop");
    let f = ma.create_folder("Photos", BTreeMap::new(), None).unwrap();
    let note = seal_note(&ma, &a, f, 0, 1, "holiday.jpg");
    assert_eq!(open_note(&ma, &note).unwrap().text, "holiday.jpg");

    let mb = device(&st, &b, &keys, "phone");
    let folder = mb.registry.get(&f).expect("folder record readable with K3");
    assert_eq!(folder.name, "Photos");
    assert_eq!(folder.owners(), vec![ma.me]);
    // Sizes: the envelope of a content record is readable, its body is not.
    let env = crate::record::SignedRecord::decode(&note[0].1).unwrap();
    assert!(!env.body.is_empty());
    // No grant, so no meta key and no content.
    assert!(mb.read_my_grants().get(&f).is_none());
    assert!(crate::record::RecordKeys::symmetric(&mb.record_keys(), &meta(f, 0)).is_none());
    assert_eq!(open_note(&mb, &note), Err(Refusal::Junk(Junk::KeyNotHeld)));
}

#[test]
fn approval_on_one_owner_device_suffices() {
    let s = Mem::default();
    let st: Vec<&dyn Storage> = vec![&s];
    let keys = VaultKeys::genesis(SecretKey::random());
    let (a, a2, b) = (Dev::new(), Dev::new(), Dev::new());
    let mut ma = device(&st, &a, &keys, "laptop");
    let mut ma2 = device(&st, &a2, &keys, "desktop");
    let mut mb = device(&st, &b, &keys, "phone");
    ma.refresh().unwrap();
    let f = ma.create_folder("Docs", BTreeMap::new(), None).unwrap();
    ma.approve(&f, &ma2.me.clone(), Role::Owner).unwrap();
    ma2.refresh().unwrap();
    assert!(ma2.read_my_grants().holds(&f, 0));
    assert_eq!(ma2.role(&ma2.me, &f, 0), Some(Role::Owner));

    mb.request_folder(&f, Role::Editor).unwrap();
    // The request shows on both owner devices, with the same fingerprint.
    let fp = fingerprint(&b.sign.public().to_bytes(), &b.kem.public().to_bytes());
    for m in [&mut ma, &mut ma2] {
        m.refresh().unwrap();
        let reqs = m.list_requests(&f).unwrap();
        assert_eq!(reqs.len(), 1);
        assert_eq!(reqs[0].device, mb.me);
        assert_eq!(reqs[0].name, "phone");
        assert_eq!(reqs[0].role_wanted, Role::Editor);
        assert_eq!(reqs[0].fingerprint, fp);
    }
    // One approval is enough: the grant opens on the requester.
    ma.approve(&f, &mb.me.clone(), Role::Editor).unwrap();
    mb.refresh().unwrap();
    assert!(mb.read_my_grants().holds(&f, 0));
    assert_eq!(mb.role(&mb.me, &f, 0), Some(Role::Editor));
    let note = seal_note(&ma, &a, f, 0, 1, "plan.txt");
    assert_eq!(open_note(&mb, &note).unwrap().text, "plan.txt");
    ma2.refresh().unwrap();
    assert!(ma2.list_requests(&f).unwrap().is_empty());
    // A second owner's grant is redundant: the same keys.
    let before = mb.read_my_grants().get(&f).unwrap().clone();
    ma2.issue_grant(&f, 0, &mb.me.clone(), Role::Editor)
        .unwrap();
    mb.refresh().unwrap();
    let after = mb.read_my_grants().get(&f).unwrap();
    assert_eq!(after.epochs.len(), 1);
    assert_eq!(after.epochs[&0].0, before.epochs[&0].0);
    assert_eq!(after.k11.0, before.k11.0);
}

#[test]
fn grants_and_folder_records_from_non_owners_are_refused() {
    let s = Mem::default();
    let st: Vec<&dyn Storage> = vec![&s];
    let keys = VaultKeys::genesis(SecretKey::random());
    let (a, b, c) = (Dev::new(), Dev::new(), Dev::new());
    let mut ma = device(&st, &a, &keys, "laptop");
    let mut mb = device(&st, &b, &keys, "phone");
    let mut mc = device(&st, &c, &keys, "tablet");
    ma.refresh().unwrap();
    let f = ma.create_folder("Docs", BTreeMap::new(), None).unwrap();
    ma.approve(&f, &mc.me.clone(), Role::Editor).unwrap();
    mc.refresh().unwrap();
    assert!(mc.read_my_grants().holds(&f, 0));
    // The API refuses a non-owner...
    assert!(mc.issue_grant(&f, 0, &mb.me.clone(), Role::Editor).is_err());
    // ... and so does every reader when the editor writes one anyway: with
    // the real key, and with a key of its own making.
    for k9 in [mc.read_my_grants().get(&f).unwrap().epochs[&0].0, [9u8; 32]] {
        let body = grants::GrantRecord {
            folder: f,
            epoch: 0,
            recipient: mb.me,
            issuer: mc.me,
            role: Role::Owner,
            k9,
            k11: grants::k11_of(&f, &SecretKey(k9)).0,
            older: Vec::new(),
            directory: None,
        };
        Writer {
            vault: VAULT,
            storages: &st,
            local: None,
            device: mc.me,
            key: &c.sign,
        }
        .write(
            &mc.record_keys(),
            &body.stream(),
            None,
            &KeyId::Kem(mb.me),
            &body,
        )
        .unwrap();
    }
    mb.refresh().unwrap();
    assert!(mb.read_my_grants().get(&f).is_none());
    // A folder record by a non-owner that makes itself owner: ignored.
    let body = FolderRecord {
        id: f,
        name: "Mine now".into(),
        settings: BTreeMap::new(),
        stamp: Stamp {
            lamport: 1000,
            device: mc.me,
        },
        creation: None,
        participants: vec![Participant {
            device: mc.me,
            role: Role::Owner,
            stamp: Stamp {
                lamport: 1000,
                device: mc.me,
            },
        }],
        denied: vec![Denied {
            device: ma.me,
            stamp: Stamp {
                lamport: 1000,
                device: mc.me,
            },
        }],
        members: Vec::new(),
        removed: None,
    };
    Writer {
        vault: VAULT,
        storages: &st,
        local: None,
        device: mc.me,
        key: &c.sign,
    }
    .write(
        &mc.record_keys(),
        &FolderRegistry::stream(f, mc.me),
        None,
        &KeyId::Registry(0),
        &body,
    )
    .unwrap();
    mb.refresh().unwrap();
    let folder = mb.registry.get(&f).unwrap();
    assert_eq!(folder.name, "Docs");
    assert_eq!(folder.role(&mc.me), Some(Role::Editor));
    assert_eq!(folder.role(&ma.me), Some(Role::Owner));
    assert!(folder.entries_refused >= 3);
}

#[test]
fn a_folder_epoch_removes_a_member() {
    let s = Mem::default();
    let st: Vec<&dyn Storage> = vec![&s];
    let keys = VaultKeys::genesis(SecretKey::random());
    let (a, a2, b) = (Dev::new(), Dev::new(), Dev::new());
    let k1 = RecoveryKey::generate();
    let mut ma = device(&st, &a, &keys, "laptop");
    let mut ma2 = device(&st, &a2, &keys, "desktop");
    let mut mb = device(&st, &b, &keys, "phone");
    ma.refresh().unwrap();
    let f = ma
        .create_folder("Docs", BTreeMap::new(), Some(&k1))
        .unwrap();
    ma.approve(&f, &ma2.me.clone(), Role::Owner).unwrap();
    ma.approve(&f, &mb.me.clone(), Role::Editor).unwrap();
    let old = seal_note(&ma, &a, f, 0, 1, "old");
    let start = ma
        .start_folder_epoch(
            &f,
            &[Removed {
                device: mb.me,
                cutoff: 7,
            }],
            Some(&k1),
        )
        .unwrap();
    assert_eq!(start.epoch, 1);
    assert!(start.escrowed);
    assert!(start.granted_to.contains(&ma2.me) && !start.granted_to.contains(&mb.me));
    assert_eq!(ma.folder_epochs(&f).current(), 1);
    let new = seal_note(&ma, &a, f, 1, 2, "new");

    mb.refresh().unwrap();
    assert_eq!(open_note(&mb, &old).unwrap().text, "old");
    assert_eq!(open_note(&mb, &new), Err(Refusal::Junk(Junk::KeyNotHeld)));
    assert_eq!(mb.folder_epochs(&f).current(), 0);
    assert_eq!(mb.folder_epochs(&f).newest_seen(), 1);
    assert_eq!(mb.role(&mb.me, &f, 1), None);

    ma2.refresh().unwrap();
    assert_eq!(ma2.folder_epochs(&f).current(), 1);
    assert_eq!(open_note(&ma2, &old).unwrap().text, "old");
    assert_eq!(open_note(&ma2, &new).unwrap().text, "new");
    let rec = &ma2.folder_epochs(&f).applied[&1];
    assert_eq!(
        rec.removed,
        vec![Removed {
            device: mb.me,
            cutoff: 7
        }]
    );
    // The removed member's records under the new epoch do not count: it
    // has no key, and its role at epoch 1 is none.
    assert!(!ma2
        .record_trust()
        .may_write(&mb.me, Kind::Manifest, &f, &meta(f, 1)));
    assert!(ma2.missing_escrows().unwrap().is_empty());
}

#[test]
fn two_folder_epochs_under_one_number_wait() {
    let (s1, s2) = (Mem::default(), Mem::default());
    let both: Vec<&dyn Storage> = vec![&s1, &s2];
    let only1: Vec<&dyn Storage> = vec![&s1];
    let only2: Vec<&dyn Storage> = vec![&s2];
    let keys = VaultKeys::genesis(SecretKey::random());
    let (a, a2) = (Dev::new(), Dev::new());
    let mut ma = device(&both, &a, &keys, "laptop");
    let mut ma2 = device(&both, &a2, &keys, "desktop");
    ma.refresh().unwrap();
    let f = ma.create_folder("Docs", BTreeMap::new(), None).unwrap();
    ma.approve(&f, &ma2.me.clone(), Role::Owner).unwrap();
    ma2.refresh().unwrap();
    // Each owner starts epoch 1 through a different first storage.
    let mut ma_1 = Membership::open(VAULT, &only1, &a.sign, &a.kem, keys.clone()).unwrap();
    let mut ma2_2 = Membership::open(VAULT, &only2, &a2.sign, &a2.kem, keys.clone()).unwrap();
    let ka = ma_1.start_folder_epoch(&f, &[], None).unwrap();
    let kb = ma2_2.start_folder_epoch(&f, &[], None).unwrap();
    assert_eq!((ka.epoch, kb.epoch), (1, 1));
    assert_ne!(ka.keys.epochs[&1].0, kb.keys.epochs[&1].0);

    ma.refresh().unwrap();
    let ep = ma.folder_epochs(&f);
    // Both records are visible. The greater issuer id is applied; the
    // other stays on the storages and resolve-epoch can still name it.
    let winner = *[ma.me, ma2.me].iter().max().unwrap();
    let winner_key = if winner == ma.me {
        ka.keys.epochs[&1].0
    } else {
        kb.keys.epochs[&1].0
    };
    assert!(ep.unresolved().is_empty(), "{:?}", ep.unresolved());
    assert_eq!(ep.current(), 1);
    assert_eq!(
        ma.read_my_grants().get(&f).unwrap().epochs[&1].0,
        winner_key
    );
    // A later epoch takes the next number.
    let next = ma.start_folder_epoch(&f, &[], None).unwrap();
    assert_eq!(next.epoch, 2);
}

#[test]
fn two_vault_revocations_at_once_keep_the_greater_issuer() {
    let (s1, s2) = (Mem::default(), Mem::default());
    let both: Vec<&dyn Storage> = vec![&s1, &s2];
    let only1: Vec<&dyn Storage> = vec![&s1];
    let only2: Vec<&dyn Storage> = vec![&s2];
    let keys = VaultKeys::genesis(SecretKey::random());
    let (a, b, c) = (Dev::new(), Dev::new(), Dev::new());
    let mut ma = device(&both, &a, &keys, "laptop");
    let mb = device(&both, &b, &keys, "desktop");
    let mc = device(&both, &c, &keys, "phone");
    let k1 = RecoveryKey::generate();
    // Each remover sees only its own first storage, so both write epoch 1.
    let mut ma1 = Membership::open(VAULT, &only1, &a.sign, &a.kem, ma.vault_keys.clone()).unwrap();
    let mut mb2 = Membership::open(VAULT, &only2, &b.sign, &b.kem, mb.vault_keys.clone()).unwrap();
    ma1.remove_device(&mc.me, 1, false, Some(&k1)).unwrap();
    mb2.remove_device(&mc.me, 1, false, Some(&k1)).unwrap();
    ma.refresh().unwrap();
    assert!(
        ma.unresolved_vault_forks().is_empty(),
        "a reader that sees both records still waits: {:?}",
        ma.vault_forks
    );
    let winner = *[ma.me, mb.me].iter().max().unwrap();
    assert_eq!(ma.vault_kept.get(&1), Some(&winner));
    assert_eq!(ma.vault_keys.newest_epoch(), 1);
    assert!(ma.is_revoked(&mc.me));
}

#[test]
fn vault_words_and_recovery_words_restore_every_folder() {
    let s = Mem::default();
    let st: Vec<&dyn Storage> = vec![&s];
    let keys = VaultKeys::genesis(SecretKey::random());
    let (a, d2) = (Dev::new(), Dev::new());
    let k1 = RecoveryKey::generate();
    let mut ma = device(&st, &a, &keys, "laptop");
    let md2 = device(&st, &d2, &keys, "old phone");
    ma.refresh().unwrap();
    let f = ma
        .create_folder("Photos", BTreeMap::new(), Some(&k1))
        .unwrap();
    let g = ma
        .create_folder("Docs", BTreeMap::new(), Some(&k1))
        .unwrap();
    // A vault epoch, so K3₀ must come through the chain of epoch records.
    ma.remove_device(&md2.me.clone(), 3, false, Some(&k1))
        .unwrap();
    assert_eq!(ma.vault_keys.newest_epoch(), 1);
    ma.start_folder_epoch(&f, &[], Some(&k1)).unwrap();
    let note = seal_note(&ma, &a, f, 1, 1, "kept");
    let want: BTreeMap<Id16, FolderKeys> = ma.read_my_grants().folders.clone();
    let (newest_epoch, newest_k3) = {
        let (e, k) = ma.vault_keys.newest().unwrap();
        (e, k.clone())
    };
    assert_eq!(newest_epoch, 1);

    // Every device is lost. A new one joins with the kit's two word sets.
    let vault_words = crate::recovery::words_from_key(&newest_k3.to_hex()).unwrap();
    let recovery_words = k1.words().unwrap();
    let n = Dev::new();
    let k3 = SecretKey::from_hex(&crate::recovery::key_from_words(&vault_words).unwrap()).unwrap();
    let mut mn = Membership::join(VAULT, &st, &n.sign, &n.kem, k3).unwrap();
    mn.enrol("new laptop").unwrap();
    assert_eq!(mn.vault_keys.newest_epoch(), 1);
    assert_eq!(mn.vault_keys.k3_0().unwrap().0, keys.k3_0().unwrap().0);
    // The vault words alone: names, no content.
    assert!(mn.read_my_grants().folders.is_empty());
    assert_eq!(mn.registry.get(&g).unwrap().name, "Docs");
    assert_eq!(open_note(&mn, &note), Err(Refusal::Junk(Junk::KeyNotHeld)));
    // With the recovery words: every folder key of every epoch.
    let k1n = RecoveryKey::from_words(&recovery_words).unwrap();
    let got = mn.recover_all_folders(&k1n).unwrap();
    assert_eq!(got.folders.len(), 2);
    for (folder, keys) in &want {
        let have = mn.read_my_grants().get(folder).unwrap();
        assert_eq!(have.k11.0, keys.k11.0);
        assert_eq!(have.epochs.len(), keys.epochs.len());
        for (e, k) in &keys.epochs {
            assert_eq!(have.epochs[e].0, k.0);
        }
    }
    assert_eq!(open_note(&mn, &note).unwrap().text, "kept");
    assert_eq!(mn.folder_epochs(&f).current(), 1);
    // Shares of K1 work the same.
    let shares = k1.shares().unwrap();
    let back = RecoveryKey::from_shares(&shares[1..], Some(&k1.key_check().unwrap())).unwrap();
    assert_eq!(back.k2().0, k1.k2().0);
    // The kit prints both word sets.
    let kit = escrow::kit_text(&VAULT, newest_epoch, &newest_k3, &k1).unwrap();
    assert!(kit.contains(vault_words.split(' ').next().unwrap()));
    assert!(kit.contains("RECOVERY WORDS"));
    assert!(!kit.contains(escrow::RECOVERY_WORDS_MISSING));
    assert!(!kit.contains("Share 1:"));
    // Without the recovery words the kit says so in capitals and prints no
    // recovery word; the vault words alone never pass for a complete kit.
    let partial = escrow::kit_text_with(&VAULT, newest_epoch, &newest_k3, None, false).unwrap();
    assert!(
        partial.contains(escrow::RECOVERY_WORDS_MISSING),
        "{partial}"
    );
    assert!(partial.contains("VAULT WORDS"));
    let k1_words = k1.words().unwrap();
    for w in k1_words.split(' ') {
        assert!(
            !partial.contains(&format!(". {w}")) || vault_words.contains(w),
            "{partial}"
        );
    }
    assert!(!partial.contains(&k1.key_check().unwrap()));
    // With shares, both sets are split and either rebuilds its key.
    let shared = escrow::kit_text_with(&VAULT, newest_epoch, &newest_k3, Some(&k1), true).unwrap();
    assert!(shared.contains("Vault word shares:") && shared.contains("Recovery word shares:"));
    assert_eq!(shared.matches("Share 1:").count(), 2, "{shared}");
    let share_lines = |after: &str| -> Vec<crate::recovery::Share> {
        let text = &shared[shared.find(after).unwrap()..];
        (1..=3)
            .map(|i| {
                let start =
                    text.find(&format!("Share {i}:\n")).unwrap() + format!("Share {i}:\n").len();
                let rows: Vec<&str> = text[start..].lines().take(6).collect();
                let words: Vec<String> = rows
                    .iter()
                    .flat_map(|r| r.split_whitespace())
                    .filter(|t| !t.ends_with('.'))
                    .map(|t| t.to_string())
                    .collect();
                crate::recovery::Share::decode(&format!("{i}: {}", words.join(" "))).unwrap()
            })
            .collect()
    };
    let k3_shares = share_lines("Vault word shares:");
    assert_eq!(
        *crate::recovery::combine(&k3_shares[..2], 2, None).unwrap(),
        newest_k3.to_hex()
    );
    let k1_shares = share_lines("Recovery word shares:");
    let back = RecoveryKey::from_shares(&k1_shares[1..], Some(&k1.key_check().unwrap())).unwrap();
    assert_eq!(back.k2().0, k1.k2().0);
}

#[test]
fn recovery_words_alone_give_nothing() {
    let s = Mem::default();
    let st: Vec<&dyn Storage> = vec![&s];
    let keys = VaultKeys::genesis(SecretKey::random());
    let a = Dev::new();
    let k1 = RecoveryKey::generate();
    let mut ma = device(&st, &a, &keys, "laptop");
    let f = ma
        .create_folder("Photos", BTreeMap::new(), Some(&k1))
        .unwrap();
    // Someone with K1 and every escrow object, but not K3₀: the escrow
    // key binds K3₀, so no body opens.
    let name = s
        .list("vault/escrow/")
        .unwrap()
        .into_iter()
        .next()
        .expect("an escrow record");
    let bytes = s.get(&name).unwrap().unwrap();
    let env = crate::record::SignedRecord::decode(&bytes).unwrap();
    let wrong = VaultKeys::genesis(SecretKey::random());
    let mut ring = KeyRing::vault_only([0; 16], &wrong);
    ring.recovery = Some(k1.escrow_key(&VAULT, wrong.k3_0().unwrap()));
    assert_eq!(env.open_part(&ring), Err(Junk::BodyDoesNotOpen));
    // With the right K3₀ it opens (the test above uses that path).
    ring.recovery = Some(k1.escrow_key(&VAULT, keys.k3_0().unwrap()));
    let body: EscrowRecord = decode_body(&env.open_part(&ring).unwrap()).unwrap();
    assert_eq!(body.folder, f);
    // And the vault words with another K1 recover nothing.
    let n = Dev::new();
    let mut mn = Membership::open(VAULT, &st, &n.sign, &n.kem, keys.clone()).unwrap();
    let got = mn.recover_all_folders(&RecoveryKey::generate()).unwrap();
    assert!(got.folders.is_empty());
    assert!(mn.read_my_grants().folders.is_empty());
}

#[test]
fn a_folder_without_escrow_is_reported() {
    let s = Mem::default();
    let st: Vec<&dyn Storage> = vec![&s];
    let keys = VaultKeys::genesis(SecretKey::random());
    let a = Dev::new();
    let mut ma = device(&st, &a, &keys, "laptop");
    let f = ma.create_folder("Photos", BTreeMap::new(), None).unwrap();
    let missing = ma.missing_escrows().unwrap();
    assert_eq!(missing.len(), 1);
    assert_eq!((missing[0].folder, missing[0].epoch), (f, 0));
    assert_eq!(
        missing[0].warning(),
        "folder Photos has no recovery copy: run varsto recovery escrow Photos"
    );
    ma.escrow_folder_epoch(&f, 0, &RecoveryKey::generate())
        .unwrap();
    assert!(ma.missing_escrows().unwrap().is_empty());
}

#[test]
fn removing_a_full_device_starts_a_vault_epoch_and_folder_epochs() {
    let s = Mem::default();
    let st: Vec<&dyn Storage> = vec![&s];
    let keys = VaultKeys::genesis(SecretKey::random());
    let (a, b, c) = (Dev::new(), Dev::new(), Dev::new());
    let k1 = RecoveryKey::generate();
    let mut ma = device(&st, &a, &keys, "laptop");
    let mut mb = device(&st, &b, &keys, "lost phone");
    let mut mc = device(&st, &c, &keys, "desktop");
    ma.refresh().unwrap();
    let f = ma
        .create_folder("Docs", BTreeMap::new(), Some(&k1))
        .unwrap();
    let g = ma
        .create_folder("Other", BTreeMap::new(), Some(&k1))
        .unwrap();
    ma.approve(&f, &mb.me.clone(), Role::Editor).unwrap();
    ma.approve(&f, &mc.me.clone(), Role::Viewer).unwrap();
    let report = ma
        .remove_device(&mb.me.clone(), 11, true, Some(&k1))
        .unwrap();
    assert_eq!(report.vault_epoch, 1);
    assert_eq!(report.folder_epochs, vec![(f, 1)]);
    assert!(report.vault_keys_sent_to.contains(&mc.me));
    assert!(!report.vault_keys_sent_to.contains(&mb.me));
    assert!(ma.is_revoked(&mb.me));
    assert_eq!(ma.folder_epochs(&g).current(), 0);
    assert_eq!(ma.revocations[&mb.me].cutoff_seq, 11);
    assert!(ma.revocations[&mb.me].wipe);

    // The device that stays adopts the new vault key and the folder epoch.
    mc.refresh().unwrap();
    assert_eq!(mc.vault_keys.newest_epoch(), 1);
    assert!(mc.is_revoked(&mb.me));
    assert!(mc.read_my_grants().holds(&f, 1));
    assert_eq!(mc.role(&mc.me, &f, 1), Some(Role::Viewer));
    // The removed one gets neither.
    mb.refresh().unwrap();
    assert_eq!(mb.vault_keys.newest_epoch(), 0);
    assert!(!mb.read_my_grants().holds(&f, 1));
    // Its old vault key no longer joins.
    let n = Dev::new();
    assert!(Membership::join(VAULT, &st, &n.sign, &n.kem, keys.k3_0().unwrap().clone()).is_err());
    // A full device's snapshot is allowed; the removed device's is not.
    let backup: Id16 = [0x0b; 16];
    assert!(mc
        .record_trust()
        .may_write(&ma.me, Kind::Snapshot, &backup, &meta(f, 1)));
    assert!(!mc
        .record_trust()
        .may_write(&mb.me, Kind::Snapshot, &backup, &meta(f, 1)));
    // A viewer's manifest is refused by the role check.
    assert!(!mc
        .record_trust()
        .may_write(&mc.me, Kind::Manifest, &f, &meta(f, 1)));
    assert!(mc
        .record_trust()
        .may_write(&ma.me, Kind::Manifest, &f, &meta(f, 1)));
}

#[test]
fn fingerprint_is_stable_and_changes_with_either_key() {
    let (d, e) = (Dev::new(), Dev::new());
    let k6 = d.sign.public().to_bytes();
    let k8 = d.kem.public().to_bytes();
    let fp = fingerprint(&k6, &k8);
    assert_eq!(fp.split(' ').count(), 6);
    assert_eq!(fp, fingerprint(&k6, &k8));
    assert_ne!(fp, fingerprint(&e.sign.public().to_bytes(), &k8));
    assert_ne!(fp, fingerprint(&k6, &e.kem.public().to_bytes()));
    // Same derivation as the request fingerprint of other people's
    // devices, other context (that one covers the name too).
    let ek = d.kem.public();
    assert_ne!(fp, crate::share::fingerprint(&k6, &k8, ""));
    // The derivation itself, spelled out.
    let mut ikm = Vec::new();
    for part in [ek.to_bytes().as_slice(), b"Alice".as_slice()] {
        ikm.extend_from_slice(&(part.len() as u32).to_le_bytes());
        ikm.extend_from_slice(part);
    }
    let h = blake3::derive_key("varsto share-request fingerprint v1", &ikm);
    let words = bip39::Language::English.word_list();
    let mut bits: u128 = 0;
    for b in &h[..9] {
        bits = (bits << 8) | *b as u128;
    }
    let old: Vec<&str> = (0..6)
        .map(|i| words[((bits >> (72 - 11 * (i + 1))) & 0x7ff) as usize])
        .collect();
    assert_eq!(
        crate::share::fingerprint_words(
            "varsto share-request fingerprint v1",
            &[ek.to_bytes().as_slice(), b"Alice".as_slice()]
        ),
        old.join(" ")
    );
}

/// A meta for the body checks of the fuzz loop.
fn any_meta(kind: Kind) -> RecordMeta {
    RecordMeta {
        kind,
        vault: VAULT,
        scope: [1; 16],
        device: [2; 16],
        seq: 1,
        parts: 1,
        key_id: KeyId::Registry(0),
        body_hash: [0; 32],
        epoch: Some(1),
        recipient: Some([3; 16]),
        size: 0,
    }
}

fn fuzz_one<T: RecordBody>(rng: &mut rand::rngs::StdRng, kind: Kind, valid: &T) {
    let enc = postcard::to_stdvec(valid).unwrap();
    for _ in 0..2000 {
        let bytes: Vec<u8> = if rng.gen_bool(0.5) {
            let n = rng.gen_range(0..256);
            (0..n).map(|_| rng.gen()).collect()
        } else {
            let mut b = enc.clone();
            for _ in 0..rng.gen_range(1..8) {
                match rng.gen_range(0..3) {
                    0 if !b.is_empty() => {
                        let i = rng.gen_range(0..b.len());
                        b[i] = rng.gen();
                    }
                    1 if !b.is_empty() => {
                        b.truncate(rng.gen_range(0..b.len()));
                    }
                    _ => b.push(rng.gen()),
                }
            }
            b
        };
        let z = zstd::bulk::compress(&bytes, 1).unwrap();
        if let Ok(body) = decode_body::<T>(&z) {
            let _ = body.check(&any_meta(kind));
            let _ = body.embedded_signing_key();
        }
        let mut raw = vec![0u8; rng.gen_range(0..64)];
        rng.fill_bytes(&mut raw);
        let _ = decode_body::<T>(&raw);
    }
}

#[test]
fn body_parsers_survive_random_bytes() {
    let mut rng = rand::rngs::StdRng::seed_from_u64(0x8a);
    let d = Dev::new();
    let stamp = Stamp {
        lamport: 3,
        device: [2; 16],
    };
    let p = Participant {
        device: [4; 16],
        role: Role::Editor,
        stamp,
    };
    fuzz_one(
        &mut rng,
        Kind::Device,
        &DeviceRecord {
            device: [2; 16],
            name: "x".into(),
            sign_pub: d.sign.public().to_bytes(),
            kem_pub: d.kem.public().to_bytes()[..64].to_vec(),
            enrol_sign_pub: d.sign.public().to_bytes(),
            stamp,
            details: None,
        },
    );
    fuzz_one(
        &mut rng,
        Kind::Folder,
        &FolderRecord {
            id: [1; 16],
            name: "f".into(),
            settings: BTreeMap::from([("trash_days".into(), "30".into())]),
            stamp,
            creation: Some([5; 16]),
            participants: vec![p],
            denied: vec![Denied {
                device: [6; 16],
                stamp,
            }],
            members: Vec::new(),
            removed: None,
        },
    );
    fuzz_one(
        &mut rng,
        Kind::Grant,
        &grants::GrantRecord {
            folder: [1; 16],
            epoch: 1,
            recipient: [3; 16],
            issuer: [2; 16],
            role: Role::Viewer,
            k9: [7; 32],
            k11: [8; 32],
            older: vec![(0, [9; 32])],
            directory: None,
        },
    );
    fuzz_one(
        &mut rng,
        Kind::Grant,
        &VaultGrantRecord {
            epoch: 1,
            recipient: [3; 16],
            issuer: [2; 16],
            k3: [7; 32],
        },
    );
    fuzz_one(
        &mut rng,
        Kind::ShareEpoch,
        &FolderEpochRecord {
            folder: [1; 16],
            epoch: 1,
            issuer: [2; 16],
            participants: vec![p],
            removed: vec![Removed {
                device: [6; 16],
                cutoff: 4,
            }],
        },
    );
    fuzz_one(
        &mut rng,
        Kind::Epoch,
        &VaultEpochRecord {
            epoch: 1,
            issuer: [2; 16],
            previous_epoch: 0,
            previous_k3: [7; 32],
            members: vec![[4; 16]],
            revoked: vec![[6; 16]],
        },
    );
    fuzz_one(
        &mut rng,
        Kind::Revocation,
        &RevocationRecord {
            device: [1; 16],
            name: "n".into(),
            issuer: [2; 16],
            cutoff_seq: 4,
            wipe: true,
            new_epoch: 1,
            registry_cuts: None,
        },
    );
    fuzz_one(
        &mut rng,
        Kind::Request,
        &RequestRecord {
            device: [2; 16],
            name: "n".into(),
            kem_pub: vec![1; 32],
            role_wanted: Role::Editor,
        },
    );
    fuzz_one(
        &mut rng,
        Kind::Escrow,
        &EscrowRecord {
            folder: [1; 16],
            epoch: 1,
            k9: [7; 32],
            k11: [8; 32],
        },
    );
}

#[test]
fn folder_record_replay_converges_in_any_order() {
    // Two owners edit at once: the result does not depend on the order
    // the records are read in.
    let s = Mem::default();
    let st: Vec<&dyn Storage> = vec![&s];
    let keys = VaultKeys::genesis(SecretKey::random());
    let (a, a2, b) = (Dev::new(), Dev::new(), Dev::new());
    let mut ma = device(&st, &a, &keys, "laptop");
    let mut ma2 = device(&st, &a2, &keys, "desktop");
    let mb = device(&st, &b, &keys, "phone");
    ma.refresh().unwrap();
    let f = ma.create_folder("Docs", BTreeMap::new(), None).unwrap();
    ma.approve(&f, &ma2.me.clone(), Role::Owner).unwrap();
    ma2.refresh().unwrap();
    // Concurrent: ma2 approves C without having seen ma's last record.
    let c = Dev::new();
    let mc = device(&st, &c, &keys, "tablet");
    ma2.refresh().unwrap();
    ma.approve(&f, &mb.me.clone(), Role::Viewer).unwrap();
    ma2.approve(&f, &mc.me.clone(), Role::Editor).unwrap();
    // Causally later: ma2 has seen ma's approval of B, then denies B.
    ma2.refresh().unwrap();
    ma2.deny(&f, &mb.me.clone()).unwrap();
    let recs: Vec<crate::record::Record<FolderRecord>> = {
        let mut c = crate::record::RecordsRefused::default();
        super::store::read_all(
            &st,
            VAULT,
            Kind::Folder,
            "vault/folders/",
            &ma.record_keys(),
            &ma.record_trust(),
            &mut c,
        )
        .unwrap()
    };
    let want = FolderState::build(&recs).unwrap();
    let mut rng = rand::rngs::StdRng::seed_from_u64(7);
    for _ in 0..20 {
        let mut r = recs.clone();
        for i in (1..r.len()).rev() {
            r.swap(i, rng.gen_range(0..=i));
        }
        assert_eq!(FolderState::build(&r).unwrap(), want);
    }
    // ma2's denial came after ma's approval (larger stamp): denied wins.
    assert!(want.is_denied(&mb.me));
    assert_eq!(want.role(&mc.me), Some(Role::Editor));
}

/// The member's own K8 opens a grant sealed to it.
struct MemberKem<'a>(&'a Dev, Id16);

impl crate::record::RecordKeys for MemberKem<'_> {
    fn symmetric(&self, _: &KeyId) -> Option<SecretKey> {
        None
    }
    fn kem_decapsulate(&self, recipient: &Id16, ct: &[u8]) -> Option<Result<SecretKey>> {
        (*recipient == self.1).then(|| self.0.kem.decapsulate(ct))
    }
}

/// Section 9's member rows (work package 12): another person's devices
/// that an owner added to a folder from their request codes are trusted
/// for that folder only, an editor for manifests, maps and trash records
/// and its folder-scoped batches, a viewer for its batches alone. Every
/// owner device learns their keys from the folder record; the grant opens
/// with the member's own K8.
#[test]
fn a_member_of_another_vault_writes_by_the_member_rows() {
    let s = Mem::default();
    let st: Vec<&dyn Storage> = vec![&s];
    let keys = VaultKeys::genesis(SecretKey::random());
    let (a, a2) = (Dev::new(), Dev::new());
    let (friend, guest, stranger) = (Dev::new(), Dev::new(), Dev::new());
    let mut ma = device(&st, &a, &keys, "laptop");
    let mut ma2 = device(&st, &a2, &keys, "desktop");
    ma.refresh().unwrap();
    let f = ma.create_folder("Shared", BTreeMap::new(), None).unwrap();
    let g = ma.create_folder("Private", BTreeMap::new(), None).unwrap();
    ma.approve(&f, &ma2.me.clone(), Role::Owner).unwrap();
    let m = ma
        .add_member(
            &f,
            "friend's phone",
            &friend.sign.public().to_bytes(),
            &friend.kem.public().to_bytes(),
            Role::Editor,
        )
        .unwrap();
    let w = ma
        .add_member(
            &f,
            "guest tablet",
            &guest.sign.public().to_bytes(),
            &guest.kem.public().to_bytes(),
            Role::Viewer,
        )
        .unwrap();
    // A member is never an owner, and a device of the vault is approved.
    assert!(ma
        .add_member(
            &f,
            "x",
            &stranger.sign.public().to_bytes(),
            &stranger.kem.public().to_bytes(),
            Role::Owner
        )
        .is_err());
    assert!(ma
        .add_member(
            &f,
            "x",
            &a2.sign.public().to_bytes(),
            &a2.kem.public().to_bytes(),
            Role::Editor
        )
        .is_err());
    let s_id = device_id(&stranger.sign.public());
    ma2.refresh().unwrap();
    let trust = ma2.record_trust();
    use crate::record::WriterClass;
    assert_eq!(trust.class(&m, &f, 0), WriterClass::MemberEditor);
    assert_eq!(trust.class(&w, &f, 0), WriterClass::MemberViewer);
    assert_eq!(trust.class(&m, &g, 0), WriterClass::Untrusted);
    assert_eq!(trust.class(&s_id, &f, 0), WriterClass::Untrusted);
    assert_eq!(trust.class(&ma2.me, &f, 0), WriterClass::FullOwner);
    let ledger = KeyId::ShareLedger {
        folder: f,
        epoch: 0,
    };
    for kind in [Kind::Manifest, Kind::BlockMap, Kind::Trash] {
        assert!(trust.signer_key(&m, kind, &f).is_some());
        assert!(trust.may_write(&m, kind, &f, &meta(f, 0)), "{kind}");
        assert!(!trust.may_write(&w, kind, &f, &meta(f, 0)), "{kind}");
        assert!(trust.signer_key(&m, kind, &g).is_none());
        assert!(!trust.may_write(&m, kind, &g, &meta(g, 0)));
        assert!(trust.signer_key(&s_id, kind, &f).is_none());
    }
    assert!(trust.may_write(&m, Kind::Batch, &f, &ledger));
    assert!(trust.may_write(&w, Kind::Batch, &f, &ledger));
    assert!(!trust.may_write(&m, Kind::Batch, &[0; 16], &KeyId::Ledger(0)));
    for kind in [Kind::Notes, Kind::Access, Kind::Snapshot] {
        assert!(!trust.may_write(&m, kind, &f, &meta(f, 0)), "{kind}");
    }
    for kind in [Kind::Policy, Kind::Settings, Kind::Peer, Kind::Device] {
        assert!(
            !trust.may_write(&m, kind, &[0; 16], &KeyId::Registry(0)),
            "{kind}"
        );
        assert!(trust.signer_key(&m, kind, &[0; 16]).is_none());
    }
    // What the editor writes in the folder is accepted by an owner device;
    // the viewer's manifest is refused by the acceptance rule.
    let seal = |dev: &Dev, id: Id16, kind: Kind| {
        let signer = DeviceSigner {
            device: id,
            key: &dev.sign,
        };
        let ring = ma.record_keys();
        RecordWriter {
            vault: VAULT,
            signer: &signer,
            keys: &ring,
        }
        .seal(
            &StreamRef::new(kind, f, id),
            1,
            1,
            &meta(f, 0),
            &Note {
                text: "plan.txt".into(),
            },
        )
        .unwrap()
        .parts
    };
    let open = |parts: &[(String, Vec<u8>)]| {
        let keys = ma2.record_keys();
        let trust = ma2.record_trust();
        Acceptor {
            vault: VAULT,
            keys: &keys,
            trust: &trust,
        }
        .open::<Note>(parts)
        .map(|r| r.body.text)
        .map_err(|r| r.reason)
    };
    assert_eq!(open(&seal(&friend, m, Kind::Manifest)).unwrap(), "plan.txt");
    assert_eq!(
        open(&seal(&guest, w, Kind::Manifest)),
        Err(Refusal::Junk(Junk::NotAllowed))
    );
    assert_eq!(
        open(&seal(&stranger, s_id, Kind::Manifest)),
        Err(Refusal::Junk(Junk::UnknownSigner))
    );
    // The grant to the editor opens with its own K8 only.
    let names = s
        .list(&format!("vault/grants/{}/", hex::encode(f)))
        .unwrap();
    // (One grant per change of the folder's participants: each carries
    // the directory as it was then.)
    let to_m: Vec<&String> = names
        .iter()
        .filter(|n| n.contains(&hex::encode(m)))
        .collect();
    assert!(!to_m.is_empty());
    let newest = to_m.iter().max().unwrap();
    let env = crate::record::SignedRecord::decode(&s.get(newest).unwrap().unwrap()).unwrap();
    let body = env.open_part(&MemberKem(&friend, m)).unwrap();
    let grant: grants::GrantRecord = decode_body(&body).unwrap();
    assert_eq!(
        (grant.folder, grant.recipient, grant.role),
        (f, m, Role::Editor)
    );
    // The directory names every participant with its keys and role.
    let dir = grant
        .directory
        .clone()
        .expect("a grant to a member carries the directory");
    assert_eq!(dir.get(&m).and_then(|e| e.role()), Some(Role::Editor));
    assert_eq!(dir.get(&w).and_then(|e| e.role()), Some(Role::Viewer));
    assert!(dir
        .get(&ma.me)
        .is_some_and(|e| e.full && e.role() == Some(Role::Owner)));
    assert!(dir.entries.iter().all(|e| e.id_matches()));
    assert!(env.open_part(&MemberKem(&guest, m)).is_err());
}

#[test]
fn a_folder_removal_counts_from_an_owner_and_device_details_travel_in_the_record() {
    let s = Mem::default();
    let st: Vec<&dyn Storage> = vec![&s];
    let keys = VaultKeys::genesis(SecretKey::random());
    let (a, b) = (Dev::new(), Dev::new());
    let mut ma = device(&st, &a, &keys, "laptop");
    let mut mb = Membership::open(VAULT, &st, &b.sign, &b.kem, keys.clone()).unwrap();
    let details = devices::DeviceDetails {
        os: "Linux".into(),
        os_version: "6.11".into(),
        arch: "x86_64".into(),
        app_version: "0.0.1".into(),
        platform: "linux".into(),
        updated_utc: 1_800_000_000,
        ..Default::default()
    };
    mb.enrol_with("phone", Some(details.clone())).unwrap();
    ma.refresh().unwrap();
    assert_eq!(
        ma.devices.get(&mb.me).unwrap().details.as_ref(),
        Some(&details)
    );
    let f = ma.create_folder("Docs", BTreeMap::new(), None).unwrap();
    ma.approve(&f, &mb.me.clone(), Role::Editor).unwrap();
    mb.refresh().unwrap();
    // An editor cannot remove the folder, and a record it writes anyway
    // does not count.
    assert!(mb.remove_folder(&f).is_err());
    let stamp = Stamp {
        lamport: 500,
        device: mb.me,
    };
    let rec = FolderRecord {
        id: f,
        name: "Docs".into(),
        settings: BTreeMap::new(),
        stamp,
        creation: None,
        participants: Vec::new(),
        denied: Vec::new(),
        members: Vec::new(),
        removed: Some(stamp),
    };
    Writer {
        vault: VAULT,
        storages: &st,
        local: None,
        device: mb.me,
        key: &b.sign,
    }
    .write(
        &mb.record_keys(),
        &FolderRegistry::stream(f, mb.me),
        None,
        &KeyId::Registry(0),
        &rec,
    )
    .unwrap();
    ma.refresh().unwrap();
    assert!(!ma.registry.get(&f).unwrap().is_removed());
    // The owner's removal counts on every device.
    ma.remove_folder(&f).unwrap();
    mb.refresh().unwrap();
    assert!(mb.registry.get(&f).unwrap().is_removed());
    assert!(ma.registry.get(&f).unwrap().is_removed());
}

// ----- offline: this device's copy first, the outbox, keys first ----------

/// A storage that can be down (every call fails) or refuse writes under
/// one prefix.
#[derive(Default)]
struct Flaky {
    inner: Mem,
    down: std::sync::atomic::AtomicBool,
    refuse: Mutex<Option<String>>,
}

impl Flaky {
    fn set_down(&self, down: bool) {
        self.down.store(down, std::sync::atomic::Ordering::SeqCst);
    }
    fn refuse_puts(&self, prefix: Option<&str>) {
        *self.refuse.lock().unwrap() = prefix.map(str::to_string);
    }
    fn check(&self) -> Result<()> {
        if self.down.load(std::sync::atomic::Ordering::SeqCst) {
            anyhow::bail!("storage is unreachable");
        }
        Ok(())
    }
}

impl Storage for Flaky {
    fn name(&self) -> &str {
        "flaky"
    }
    fn put_if_absent(&self, key: &str, data: &[u8]) -> Result<bool> {
        self.check()?;
        if let Some(p) = self.refuse.lock().unwrap().as_deref() {
            if key.starts_with(p) {
                anyhow::bail!("write of {key} failed");
            }
        }
        self.inner.put_if_absent(key, data)
    }
    fn get(&self, key: &str) -> Result<Option<Vec<u8>>> {
        self.check()?;
        self.inner.get(key)
    }
    fn exists(&self, key: &str) -> Result<bool> {
        self.check()?;
        self.inner.exists(key)
    }
    fn list(&self, prefix: &str) -> Result<Vec<String>> {
        self.check()?;
        self.inner.list(prefix)
    }
    fn delete(&self, key: &str) -> Result<()> {
        self.check()?;
        self.inner.delete(key)
    }
}

#[test]
fn records_are_kept_here_first_and_wait_for_a_storage_that_is_down() {
    let s = Mem::default();
    let down = Flaky::default();
    down.set_down(true);
    let (mirror, outbox) = (Mem::default(), Mem::default());
    // Reads: the storage that answers and this device's copy; writes: the
    // storage that is down first (it used to decide alone), then the other.
    let reads: Vec<&dyn Storage> = vec![&s, &mirror];
    let remotes: Vec<&dyn Storage> = vec![&down, &s];
    let keys = VaultKeys::genesis(SecretKey::random());
    let (a, b) = (Dev::new(), Dev::new());
    let mut ma = Membership::open(VAULT, &reads, &a.sign, &a.kem, keys.clone()).unwrap();
    ma.write_through(
        &remotes,
        Local {
            mirror: &mirror,
            outbox: &outbox,
            partial: false,
        },
    );
    ma.enrol("laptop").unwrap();
    let f = ma.create_folder("Docs", BTreeMap::new(), None).unwrap();
    // Nothing failed and the folder is here at once, key included.
    assert!(ma.read_my_grants().holds(&f, 0));
    assert_eq!(ma.registry.get(&f).unwrap().name, "Docs");
    // The storage that answered has the records; the one that is down
    // gets them from the outbox later.
    assert!(!s.list("vault/folders/").unwrap().is_empty());
    let waiting = outbox_waiting(&outbox).unwrap();
    assert_eq!(waiting, 3, "the device, folder and grant records wait");
    let r = flush_outbox(&outbox, &remotes).unwrap();
    assert_eq!(
        r,
        Flushed {
            sent: 0,
            waiting,
            conflicts: 0
        }
    );
    down.set_down(false);
    let r = flush_outbox(&outbox, &remotes).unwrap();
    assert_eq!(
        r,
        Flushed {
            sent: waiting,
            waiting: 0,
            conflicts: 0
        }
    );
    assert_eq!(outbox_waiting(&outbox).unwrap(), 0);
    // The storage that was down now gives another device the folder.
    let only_down: Vec<&dyn Storage> = vec![&down];
    let mb = Membership::open(VAULT, &only_down, &b.sign, &b.kem, keys.clone()).unwrap();
    assert_eq!(mb.registry.get(&f).unwrap().name, "Docs");
    assert_eq!(mb.devices.get(&ma.me).unwrap().name, "laptop");
}

#[test]
fn without_any_storage_records_wait_and_a_flush_sends_them_once() {
    let s = Flaky::default();
    let (mirror, outbox) = (Mem::default(), Mem::default());
    let keys = VaultKeys::genesis(SecretKey::random());
    let (a, b) = (Dev::new(), Dev::new());
    let st: Vec<&dyn Storage> = vec![&s];
    let mut mb = device(&st, &b, &keys, "phone");
    let mut ma = device(&st, &a, &keys, "laptop");
    let f = ma.create_folder("Docs", BTreeMap::new(), None).unwrap();
    // The phone reads the vault once into its own copy, then goes offline.
    let phone_reads: Vec<&dyn Storage> = vec![&mirror];
    for name in s.list("vault/").unwrap() {
        mirror
            .put_if_absent(&name, &s.get(&name).unwrap().unwrap())
            .unwrap();
    }
    s.set_down(true);
    let none: Vec<&dyn Storage> = Vec::new();
    let mut offline = Membership::open(VAULT, &phone_reads, &b.sign, &b.kem, keys.clone()).unwrap();
    offline.write_through(
        &none,
        Local {
            mirror: &mirror,
            outbox: &outbox,
            partial: false,
        },
    );
    // A request made offline: kept here, nothing fails.
    offline.request_folder(&f, Role::Editor).unwrap();
    assert_eq!(outbox_waiting(&outbox).unwrap(), 1);
    // Its seq comes from this device's copy; a second request numbers on.
    offline.request_folder(&f, Role::Viewer).unwrap();
    assert_eq!(outbox_waiting(&outbox).unwrap(), 2);
    let storages: Vec<&dyn Storage> = vec![&s];
    assert_eq!(flush_outbox(&outbox, &storages).unwrap().waiting, 2);
    s.set_down(false);
    assert_eq!(flush_outbox(&outbox, &storages).unwrap().sent, 2);
    // Sent once: a second flush has nothing to do.
    assert_eq!(
        flush_outbox(&outbox, &storages).unwrap(),
        Flushed::default()
    );
    ma.refresh().unwrap();
    let reqs = ma.list_requests(&f).unwrap();
    assert_eq!(reqs.len(), 1);
    assert_eq!(reqs[0].device, mb.me);
    assert_eq!(
        reqs[0].role_wanted,
        Role::Viewer,
        "the newest request counts"
    );
    mb.refresh().unwrap();
}

#[test]
fn a_numbered_record_is_decided_by_the_first_storage_that_answers() {
    let down = Flaky::default();
    down.set_down(true);
    let s = Mem::default();
    let st: Vec<&dyn Storage> = vec![&down, &s];
    let a = Dev::new();
    let me = device_id(&a.sign.public());
    let keys = VaultKeys::genesis(SecretKey::random());
    let mut ring = KeyRing::vault_only(me, &keys);
    ring.extra.push((KeyId::Epoch(1), SecretKey::random()));
    let stream = StreamRef::new(Kind::Epoch, VAULT_SCOPE, me);
    let w = Writer {
        vault: VAULT,
        storages: &st,
        local: None,
        device: me,
        key: &a.sign,
    };
    let note = |t: &str| Note { text: t.into() };
    // The first storage is down: the second one decides, no error.
    w.write(&ring, &stream, Some(1), &KeyId::Epoch(1), &note("one"))
        .unwrap();
    assert!(!s.list("vault/epochs/").unwrap().is_empty());
    // The number is taken where it was decided: `Taken`.
    let e = w
        .write(&ring, &stream, Some(1), &KeyId::Epoch(1), &note("two"))
        .unwrap_err();
    assert!(e.downcast_ref::<Taken>().is_some(), "{e:#}");
    // No storage answers: a numbered record is not written at all.
    let only_down: Vec<&dyn Storage> = vec![&down];
    let w2 = Writer {
        vault: VAULT,
        storages: &only_down,
        local: None,
        device: me,
        key: &a.sign,
    };
    let mut ring2 = KeyRing::vault_only(me, &keys);
    ring2.extra.push((KeyId::Epoch(2), SecretKey::random()));
    let e = w2
        .write(&ring2, &stream, Some(2), &KeyId::Epoch(2), &note("three"))
        .unwrap_err();
    assert!(e.downcast_ref::<Taken>().is_none(), "{e:#}");
    down.set_down(false);
    assert!(down.list("vault/epochs/").unwrap().is_empty());
}

#[test]
fn a_removal_that_stops_after_its_epoch_record_is_finished_with_the_key_kept_first() {
    let s = Flaky::default();
    let st: Vec<&dyn Storage> = vec![&s];
    let keys = VaultKeys::genesis(SecretKey::random());
    let (a, b) = (Dev::new(), Dev::new());
    let kept: std::cell::RefCell<Vec<(PendingKey, bool)>> = Default::default();
    let hook = |k: &PendingKey, keep: bool| -> Result<()> {
        kept.borrow_mut().push((k.clone(), keep));
        Ok(())
    };
    let mut ma = device(&st, &a, &keys, "laptop");
    let mb = device(&st, &b, &keys, "phone");
    ma.refresh().unwrap();
    ma.keep_keys_with(&hook);
    // The vault grants cannot be written: the removal stops right after
    // its epoch record.
    s.refuse_puts(Some("vault/grants/vault/"));
    assert!(ma.remove_device(&mb.me, 0, false, None).is_err());
    let log = kept.borrow().clone();
    assert_eq!(log.len(), 1, "kept once, not dropped");
    assert!(log[0].1);
    assert!(matches!(&log[0].0, PendingKey::Vault { epoch: 1, .. }));
    // The key was kept before the record left, and is held.
    assert!(ma.vault_keys.keys.contains_key(&1));
    // A later open with the old keys only (the process stopped there)
    // finishes the epoch from the kept key.
    s.refuse_puts(None);
    let mut again = Membership::open(VAULT, &st, &a.sign, &a.kem, keys.clone()).unwrap();
    assert!(!again.vault_keys.keys.contains_key(&1));
    let done = again.resume_pending(&[log[0].0.clone()]).unwrap();
    assert_eq!(done.len(), 1);
    assert!(again.vault_keys.keys.contains_key(&1));
    assert!(again.is_revoked(&mb.me), "the revocation was written");
    // A pending key whose number another record holds is done with too.
    let other = PendingKey::Vault {
        epoch: 1,
        k3: [7; 32],
        targets: Vec::new(),
        wipe: false,
        cuts: None,
    };
    assert_eq!(again.resume_pending(&[other]).unwrap().len(), 1);
}

#[test]
fn a_folder_epoch_that_stops_after_its_record_is_finished_from_the_kept_key() {
    let s = Flaky::default();
    let st: Vec<&dyn Storage> = vec![&s];
    let keys = VaultKeys::genesis(SecretKey::random());
    let (a, b, c) = (Dev::new(), Dev::new(), Dev::new());
    let kept: std::cell::RefCell<Vec<(PendingKey, bool)>> = Default::default();
    let hook = |k: &PendingKey, keep: bool| -> Result<()> {
        kept.borrow_mut().push((k.clone(), keep));
        Ok(())
    };
    let mut ma = device(&st, &a, &keys, "laptop");
    let mut mb = device(&st, &b, &keys, "phone");
    let mut mc = device(&st, &c, &keys, "tablet");
    ma.refresh().unwrap();
    let f = ma.create_folder("Docs", BTreeMap::new(), None).unwrap();
    ma.approve(&f, &mb.me.clone(), Role::Editor).unwrap();
    ma.approve(&f, &mc.me.clone(), Role::Editor).unwrap();
    ma.keep_keys_with(&hook);
    // No grant of the folder can be written: the epoch stops right after
    // its record.
    s.refuse_puts(Some(&format!("vault/grants/{}/", hex::encode(f))));
    let gone = Removed {
        device: mc.me,
        cutoff: 0,
    };
    assert!(ma.start_folder_epoch(&f, &[gone], None).is_err());
    let log = kept.borrow().clone();
    assert_eq!(log.len(), 1);
    assert!(log[0].1);
    assert!(matches!(&log[0].0, PendingKey::Folder { epoch: 1, .. }));
    s.refuse_puts(None);
    let mut again = Membership::open(VAULT, &st, &a.sign, &a.kem, keys.clone()).unwrap();
    assert!(!again.read_my_grants().holds(&f, 1));
    let done = again.resume_pending(&[log[0].0.clone()]).unwrap();
    assert_eq!(done.len(), 1);
    assert!(
        again.read_my_grants().holds(&f, 1),
        "this device holds the new key"
    );
    mb.refresh().unwrap();
    assert!(
        mb.read_my_grants().holds(&f, 1),
        "the device that stays got it"
    );
    mc.refresh().unwrap();
    assert!(
        !mc.read_my_grants().holds(&f, 1),
        "the removed device did not"
    );
}

/// In an organization a roster member's vault epoch, revocation and wipe
/// are not adopted (spec 27). Without the administrator list they would be.
#[test]
fn a_non_admin_cannot_revoke_or_wipe() {
    let s = Mem::default();
    let st: Vec<&dyn Storage> = vec![&s];
    let keys = VaultKeys::genesis(SecretKey::random());
    let (a, b, c) = (Dev::new(), Dev::new(), Dev::new());
    let ma = device(&st, &a, &keys, "admin");
    let mut mb = device(&st, &b, &keys, "member");
    let _mc = device(&st, &c, &keys, "other");
    mb.refresh().unwrap();
    let admins = BTreeSet::from([ma.me]);
    mb.remove_device(&ma.me, 0, true, None)
        .expect("a modified client can write the epoch");
    let ma = Membership::open_with_admins(
        VAULT,
        &st,
        &a.sign,
        &a.kem,
        keys.clone(),
        BTreeMap::new(),
        Some(admins.clone()),
    )
    .unwrap();
    assert!(ma.own_revocation.is_none(), "a member's wipe is ignored");
    assert!(!ma.is_revoked(&ma.me));
    assert_eq!(ma.vault_keys.newest_epoch(), 0);
    let mc = Membership::open_with_admins(
        VAULT,
        &st,
        &c.sign,
        &c.kem,
        keys.clone(),
        BTreeMap::new(),
        Some(admins),
    )
    .unwrap();
    assert!(!mc.is_revoked(&ma.me));
    assert_eq!(mc.vault_keys.newest_epoch(), 0);
    let open = Membership::open(VAULT, &st, &c.sign, &c.kem, keys).unwrap();
    assert!(
        open.is_revoked(&ma.me),
        "the same records count without an organization"
    );
    assert_eq!(open.vault_keys.newest_epoch(), 1);
}

/// Joining reads the organization. A roster member's revocation is not
/// adopted when the manifest names someone else as administrator.
#[test]
fn joining_a_vault_uses_the_organization_administrators() {
    let s = Mem::default();
    let st: Vec<&dyn Storage> = vec![&s];
    let keys = VaultKeys::genesis(SecretKey::random());
    let (a, b, c) = (Dev::new(), Dev::new(), Dev::new());
    let ma = device(&st, &a, &keys, "admin");
    let mut mb = device(&st, &b, &keys, "member");
    let _mc = device(&st, &c, &keys, "other");
    mb.refresh().unwrap();
    mb.remove_device(&ma.me, 0, true, None)
        .expect("a modified client can write the epoch");
    let root = crate::org::root_signer(&SecretKey::random());
    let vault_id = crate::ids::VaultId::from_bytes(&VAULT);
    let manifest = crate::org::Manifest {
        org_id: crate::org::org_id_for(&root.public()),
        name: "Acme".into(),
        seq: 1,
        previous_hash: String::new(),
        issued_utc: 1,
        root_pubkey_hex: hex::encode(root.public().to_bytes()),
        admins: vec![crate::org::Admin {
            device: crate::ids::DeviceId::from_bytes(&ma.me),
            name: "hq".into(),
        }],
        roster_seq: 0,
    };
    let signed =
        crate::org::SignedManifest::seal(&manifest, &vault_id, 0, keys.get(0).unwrap(), &root)
            .unwrap();
    let raw = serde_json::to_vec(&signed).unwrap();
    s.put_if_absent(&crate::org::SignedManifest::storage_key(1, 0), &raw)
        .unwrap();
    let n = Dev::new();
    let joined = Membership::join_in_vault(
        VAULT,
        &vault_id,
        &st,
        &n.sign,
        &n.kem,
        keys.k3_0().unwrap().clone(),
    )
    .unwrap();
    assert!(
        !joined.is_revoked(&ma.me),
        "a member's revocation must not open an organization vault"
    );
    assert_eq!(joined.vault_keys.newest_epoch(), 0);
    // Without the organization the same records count: the member's vault
    // epoch is adopted, so the epoch-0 key is out of date and joining with
    // it is refused.
    let without = Membership::join(VAULT, &st, &n.sign, &n.kem, keys.k3_0().unwrap().clone())
        .err()
        .expect("without the organization the member's epoch counts");
    assert!(
        format!("{without:#}").contains("out of date"),
        "{without:#}"
    );
}

/// A device removed from the vault can remain a participant of a folder
/// this device could not re-key. The next folder epoch must not hand it
/// the new key through the stay set.
#[test]
fn a_revoked_device_is_not_in_the_next_folder_stay_set() {
    let s = Mem::default();
    let st: Vec<&dyn Storage> = vec![&s];
    let keys = VaultKeys::genesis(SecretKey::random());
    let (a, b, c) = (Dev::new(), Dev::new(), Dev::new());
    let mut ma = device(&st, &a, &keys, "laptop");
    let mut mb = device(&st, &b, &keys, "phone");
    let mut mc = device(&st, &c, &keys, "owner");
    let f = mc.create_folder("Docs", BTreeMap::new(), None).unwrap();
    mc.approve(&f, &mb.me, Role::Editor).unwrap();
    ma.refresh().unwrap();
    let report = ma.remove_device(&mb.me, 0, false, None).unwrap();
    assert!(report.folders_not_rotated.contains(&f));
    mc.refresh().unwrap();
    let start = mc.start_folder_epoch(&f, &[], None).unwrap();
    assert_eq!(start.epoch, 1);
    assert!(
        !start.granted_to.contains(&mb.me),
        "the revoked device was granted the new key"
    );
    let kept = &mc.folder_epochs(&f).applied[&1];
    assert!(kept.participants.iter().all(|p| p.device != mb.me));
    mb.refresh().unwrap();
    assert!(!mb.read_my_grants().holds(&f, 1));
    assert!(mc.read_my_grants().holds(&f, 1));
}

/// Junk under the next folder-epoch number must not block a removal, and a
/// name of sixteen 9s must not overflow the next vault or folder epoch.
#[test]
fn junk_epoch_names_do_not_block_removal_or_panic() {
    let s = Mem::default();
    let st: Vec<&dyn Storage> = vec![&s];
    let keys = VaultKeys::genesis(SecretKey::random());
    let (a, b, c) = (Dev::new(), Dev::new(), Dev::new());
    let mut ma = device(&st, &a, &keys, "laptop");
    let mut mb = device(&st, &b, &keys, "phone");
    let mut mc = device(&st, &c, &keys, "other");
    let f = ma.create_folder("Docs", BTreeMap::new(), None).unwrap();
    ma.approve(&f, &mb.me, Role::Editor).unwrap();
    ma.approve(&f, &mc.me, Role::Editor).unwrap();
    let folder = hex::encode(f);
    s.put_if_absent(
        &format!("vault/folder-epochs/{folder}/0000000000000001-0000.rec"),
        b"junk",
    )
    .unwrap();
    s.put_if_absent("vault/epochs/9999999999999999-0000.rec", b"junk")
        .unwrap();
    s.put_if_absent(
        &format!("vault/folder-epochs/{folder}/9999999999999999-0000.rec"),
        b"junk",
    )
    .unwrap();
    let report = ma
        .remove_device(&mb.me, 0, false, None)
        .expect("junk and a huge name do not block the removal");
    assert_eq!(report.vault_epoch, 1);
    assert_eq!(report.folder_epochs, vec![(f, 2)]);
    mc.refresh().unwrap();
    assert_eq!(mc.vault_keys.newest_epoch(), 1);
    assert_eq!(mc.folder_epochs(&f).current(), 2);
    assert_eq!(mc.role(&mb.me, &f, 2), None);
    assert_eq!(mc.role(&mc.me, &f, 2), Some(Role::Editor));
    mb.refresh().unwrap();
    assert!(!mb.read_my_grants().holds(&f, 2));
}

/// A device removed from the vault can still sign folder records and grants
/// with the keys it kept. A stamp set before the removal would, on stamp
/// order alone, deny the owners who removed it. Spec 77.20: those records
/// do not count past the sequence its streams had at removal.
#[test]
fn a_removed_owner_cannot_backdate_a_folder_over() {
    let s = Mem::default();
    let st: Vec<&dyn Storage> = vec![&s];
    let keys = VaultKeys::genesis(SecretKey::random());
    let (a, b, c) = (Dev::new(), Dev::new(), Dev::new());
    let mut mb = device(&st, &b, &keys, "phone");
    let mut ma = device(&st, &a, &keys, "laptop");
    let f = mb.create_folder("Docs", BTreeMap::new(), None).unwrap();
    mb.approve(&f, &ma.me, Role::Owner).unwrap();
    let mut mn = device(&st, &c, &keys, "new");
    mb.refresh().unwrap();
    ma.refresh().unwrap();
    ma.observe_lamport(100);
    ma.remove_device(&mb.me, 0, false, None).unwrap();
    mb.issue_grant(&f, 0, &mn.me, Role::Owner)
        .expect("the removed device still holds the old folder key");
    let stamp = Stamp {
        lamport: 50,
        device: mb.me,
    };
    let attack = FolderRecord {
        id: f,
        name: "Taken".into(),
        settings: BTreeMap::new(),
        stamp,
        creation: None,
        participants: vec![Participant {
            device: mb.me,
            role: Role::Owner,
            stamp,
        }],
        denied: vec![Denied {
            device: ma.me,
            stamp,
        }],
        members: vec![],
        removed: None,
    };
    Writer {
        vault: VAULT,
        storages: &st,
        local: None,
        device: mb.me,
        key: &b.sign,
    }
    .write(
        &mb.record_keys(),
        &FolderRegistry::stream(f, mb.me),
        None,
        &KeyId::Registry(0),
        &attack,
    )
    .unwrap();

    ma.refresh().unwrap();
    let folder = ma.registry.get(&f).expect("the folder survives");
    assert_eq!(folder.name, "Docs");
    assert_eq!(folder.role(&ma.me), Some(Role::Owner));
    assert_eq!(folder.role(&mb.me), None, "the removal stands");
    assert!(ma.refused.get(Kind::Folder) >= 1);
    mn.refresh().unwrap();
    assert!(
        !mn.read_my_grants().holds(&f, 0),
        "a grant written after the removal does not count"
    );
    assert!(mn.refused.get(Kind::Grant) >= 1);
    assert!(ma.read_my_grants().holds(&f, 0));
}

#[test]
fn an_old_revocation_without_registry_cuts_still_decodes() {
    #[derive(Serialize)]
    struct Old {
        device: Id16,
        name: String,
        issuer: Id16,
        cutoff_seq: u64,
        wipe: bool,
        new_epoch: u32,
    }
    let old = Old {
        device: [1; 16],
        name: "n".into(),
        issuer: [2; 16],
        cutoff_seq: 4,
        wipe: false,
        new_epoch: 1,
    };
    let bytes = postcard::to_stdvec(&old).unwrap();
    let (mut got, rest): (RevocationRecord, &[u8]) = postcard::take_from_bytes(&bytes).unwrap();
    got.take_tail(rest).unwrap();
    assert!(got.registry_cuts.is_none());
    let cut = StreamCut {
        kind: Kind::Folder.code(),
        scope: [9; 16],
        epoch: 0,
        recipient: [0; 16],
        seq: 3,
    };
    let fresh = RevocationRecord {
        registry_cuts: Some(vec![cut.clone()]),
        ..got
    };
    let enc = postcard::to_stdvec(&fresh).unwrap();
    let (mut back, tail): (RevocationRecord, &[u8]) = postcard::take_from_bytes(&enc).unwrap();
    back.take_tail(tail).unwrap();
    assert_eq!(back.registry_cuts, Some(vec![cut]));
}

/// The registry cut-off ends below the first number a removed device left
/// empty in a stream. Otherwise it could leave a gap below its highest seq
/// before the removal and fill it afterwards with a backdated record that
/// still lies under the cut-off.
#[test]
fn a_removed_device_cannot_fill_a_gap_below_its_cut_off() {
    let s = Mem::default();
    let st: Vec<&dyn Storage> = vec![&s];
    let keys = VaultKeys::genesis(SecretKey::random());
    let (a, b) = (Dev::new(), Dev::new());
    let mut mb = device(&st, &b, &keys, "phone");
    let mut ma = device(&st, &a, &keys, "laptop");
    let f = mb.create_folder("Docs", BTreeMap::new(), None).unwrap();
    mb.approve(&f, &ma.me, Role::Owner).unwrap();
    let writer = Writer {
        vault: VAULT,
        storages: &st,
        local: None,
        device: mb.me,
        key: &b.sign,
    };
    // Before its removal the device writes a harmless record at seq 5,
    // leaving 3 and 4 empty in its folder-record stream.
    let early = Stamp {
        lamport: 1,
        device: mb.me,
    };
    let harmless = FolderRecord {
        id: f,
        name: "Docs".into(),
        settings: mb.registry.get(&f).unwrap().settings.clone(),
        stamp: early,
        creation: None,
        participants: vec![],
        denied: vec![],
        members: vec![],
        removed: None,
    };
    writer
        .write(
            &mb.record_keys(),
            &FolderRegistry::stream(f, mb.me),
            Some(5),
            &KeyId::Registry(0),
            &harmless,
        )
        .unwrap();
    ma.refresh().unwrap();
    ma.observe_lamport(100);
    ma.remove_device(&mb.me, 0, false, None).unwrap();
    let cut = ma.revocations[&mb.me].registry_cuts.as_ref().and_then(|c| {
        c.iter()
            .find(|c| c.kind == Kind::Folder.code() && c.scope == f)
            .map(|c| c.seq)
    });
    assert_eq!(cut, Some(2), "the cut-off ends below the gap");
    // After the removal it fills seq 3 with a record stamped before it.
    let stamp = Stamp {
        lamport: 50,
        device: mb.me,
    };
    let attack = FolderRecord {
        id: f,
        name: "Taken".into(),
        settings: BTreeMap::new(),
        stamp,
        creation: None,
        participants: vec![Participant {
            device: mb.me,
            role: Role::Owner,
            stamp,
        }],
        denied: vec![Denied {
            device: ma.me,
            stamp,
        }],
        members: vec![],
        removed: None,
    };
    writer
        .write(
            &mb.record_keys(),
            &FolderRegistry::stream(f, mb.me),
            Some(3),
            &KeyId::Registry(0),
            &attack,
        )
        .unwrap();
    ma.refresh().unwrap();
    let folder = ma.registry.get(&f).expect("the folder survives");
    assert_eq!(folder.name, "Docs");
    assert_eq!(folder.role(&ma.me), Some(Role::Owner));
    assert_eq!(folder.role(&mb.me), None, "the removal stands");
    assert!(ma.refused.get(Kind::Folder) >= 1);
}

/// A member device of another vault reads no revocation, so it must take
/// the removal from the folder epoch that made it: a grant the removed
/// owner writes afterwards, with a directory under a larger stamp that
/// still names it owner, does not count.
#[test]
fn a_member_ignores_the_grants_of_an_owner_a_folder_epoch_removed() {
    let s = Mem::default();
    let st: Vec<&dyn Storage> = vec![&s];
    let keys = VaultKeys::genesis(SecretKey::random());
    let (a, d, friend) = (Dev::new(), Dev::new(), Dev::new());
    let mut ma = device(&st, &a, &keys, "laptop");
    let mut md = device(&st, &d, &keys, "desktop");
    ma.refresh().unwrap();
    let f = ma.create_folder("Shared", BTreeMap::new(), None).unwrap();
    ma.approve(&f, &md.me, Role::Owner).unwrap();
    let m = ma
        .add_member(
            &f,
            "friend's phone",
            &friend.sign.public().to_bytes(),
            &friend.kem.public().to_bytes(),
            Role::Editor,
        )
        .unwrap();
    md.refresh().unwrap();
    let report = ma.remove_device(&md.me, 0, false, None).unwrap();
    assert_eq!(report.folder_epochs, vec![(f, 1)]);
    // The removed device, still holding K9₀ and its K6, writes the member
    // a grant whose directory says it is an owner, stamped above anything
    // the remaining owner wrote.
    md.observe_lamport(1_000_000);
    md.issue_grant(&f, 0, &m, Role::Editor)
        .expect("the removed device still holds the old folder key");
    let view = MemberView::read(&st, VAULT, m, &friend.kem, f, ma.me).unwrap();
    let dir = view.directory.as_ref().expect("a directory counts");
    assert_eq!(
        dir.stamp.device, ma.me,
        "the removed owner's directory counts"
    );
    assert_eq!(dir.get(&md.me).and_then(|e| e.role()), None);
    assert!(!view.owners.contains(&md.me));
    assert_eq!(view.registry.get(&f).and_then(|s| s.role(&md.me)), None);
    assert_eq!(view.registry.epochs[&f].current(), 1);
    assert!(view.granted.holds(&f, 1));
    assert!(!view.access_lost);
}

/// A device removed from the vault by a device that is not an owner of one
/// of its folders stays a participant there. The first owner device that
/// holds the folder's key and reads the membership re-keys it, and the
/// epoch record names the device as removed with its revocation's cut-off.
#[test]
fn an_owner_re_keys_a_folder_the_remover_could_not() {
    let s = Mem::default();
    let st: Vec<&dyn Storage> = vec![&s];
    let keys = VaultKeys::genesis(SecretKey::random());
    let (a, b, c) = (Dev::new(), Dev::new(), Dev::new());
    let mut ma = device(&st, &a, &keys, "laptop");
    let mut mb = device(&st, &b, &keys, "phone");
    let mut mc = device(&st, &c, &keys, "owner");
    let f = mc.create_folder("Docs", BTreeMap::new(), None).unwrap();
    mc.approve(&f, &mb.me, Role::Editor).unwrap();
    ma.refresh().unwrap();
    let report = ma.remove_device(&mb.me, 7, false, None).unwrap();
    assert!(report.folders_not_rotated.contains(&f));
    // The remover holds no key of the folder: nothing for it to do.
    assert!(ma.rekey_after_removals(None).unwrap().is_empty());
    mc.refresh().unwrap();
    assert_eq!(mc.rekey_after_removals(None).unwrap(), vec![(f, 1)]);
    let epochs = mc.folder_epochs(&f);
    let rec = &epochs.applied[&1];
    assert!(rec.removed.contains(&Removed {
        device: mb.me,
        cutoff: 7
    }));
    assert!(rec.participants.iter().all(|p| p.device != mb.me));
    assert!(mc.registry.get(&f).unwrap().is_denied(&mb.me));
    assert!(mc.read_my_grants().holds(&f, 1));
    mb.refresh().unwrap();
    assert!(!mb.read_my_grants().holds(&f, 1));
    // Done once: the folder no longer lists the removed device.
    assert!(mc.rekey_after_removals(None).unwrap().is_empty());
}

// ----- key rotation (spec 92) ---------------------------------------------

use super::rotation::DeviceKeyRecord;

/// `mb` rotates; with another device in the vault that waits for `ma` to
/// endorse the rotation, which `ma` does, and `mb` finishes.
fn rotate_endorsed(ma: &mut Membership<'_>, mb: &mut Membership<'_>, n: &Dev) {
    let err = mb.rotate_keys(&n.sign, &n.kem).unwrap_err();
    assert!(format!("{err:#}").contains("endorse"), "{err:#}");
    ma.refresh().unwrap();
    ma.endorse_rotation(&mb.me.clone(), None).unwrap();
    mb.refresh().unwrap();
    mb.rotate_keys(&n.sign, &n.kem).unwrap();
}

/// Put the parts of a sealed note where a storage holds them.
fn put_parts(st: &dyn Storage, parts: &[(String, Vec<u8>)]) {
    for (n, b) in parts {
        assert!(st.put_if_absent(n, b).unwrap());
    }
}

/// A `device-key` record for `device` written by hand: the body signed by
/// `old` (or by whoever `prev_signer` names), the envelope by `envelope`.
#[allow(clippy::too_many_arguments)]
fn write_rotation(
    st: &[&dyn Storage],
    keys: &VaultKeys,
    device: Id16,
    rotation: u64,
    old: &SigningKey,
    prev_signer: Option<&SigningKey>,
    new: &Dev,
    envelope: &SigningKey,
) -> Result<u64> {
    let mut body = DeviceKeyRecord::signed(
        &VAULT,
        device,
        rotation,
        old,
        &new.sign.public(),
        &new.kem.public(),
        Vec::new(),
        Vec::new(),
        Stamp {
            lamport: 1_000,
            device,
        },
    );
    if let Some(p) = prev_signer {
        body.prev_signature = p.sign(&body.transcript(&VAULT));
    }
    Writer {
        vault: VAULT,
        storages: st,
        local: None,
        device,
        key: envelope,
    }
    .write(
        &KeyRing::vault_only(device, keys),
        &DeviceKeyRecord::stream(device),
        Some(rotation),
        &KeyId::Registry(keys.newest_epoch()),
        &body,
    )
}

#[test]
fn a_rotation_keeps_the_id_and_old_records_verify_up_to_the_cut_off() {
    let s = Mem::default();
    let st: Vec<&dyn Storage> = vec![&s];
    let keys = VaultKeys::genesis(SecretKey::random());
    let (a, b) = (Dev::new(), Dev::new());
    let mut ma = device(&st, &a, &keys, "laptop");
    let mut mb = device(&st, &b, &keys, "phone");
    ma.refresh().unwrap();
    let f = ma.create_folder("Docs", BTreeMap::new(), None).unwrap();
    ma.approve(&f, &mb.me.clone(), Role::Editor).unwrap();
    mb.refresh().unwrap();
    assert!(mb.read_my_grants().holds(&f, 0));
    let b_id = mb.me;
    // B (an editor, not an owner) wrote a note before the rotation.
    let before = seal_note(&mb, &b, f, 0, 1, "before");
    put_parts(&s, &before);

    // B rotates its keys.
    let n = Dev::new();
    rotate_endorsed(&mut ma, &mut mb, &n);
    assert_eq!(mb.me, b_id, "the device id does not change");
    assert_eq!(mb.devices.rotations_of(&b_id), 1);
    assert!(
        mb.read_my_grants().holds(&f, 0),
        "folder keys are re-sealed to the new K8"
    );
    assert_eq!(mb.refused.total(), 0);
    let held = mb.read_my_grants().get(&f).cloned().unwrap();

    // Another device accepts the new keys, and the record the old key
    // signed before the cut-off still verifies.
    ma.refresh().unwrap();
    assert_eq!(ma.devices.rotations_of(&b_id), 1);
    assert_eq!(
        ma.devices.signing_key(&b_id).unwrap().to_bytes(),
        n.sign.public().to_bytes()
    );
    assert_eq!(
        ma.devices.kem_key(&b_id).unwrap().to_bytes(),
        n.kem.public().to_bytes()
    );
    assert_eq!(open_note(&ma, &before).unwrap().text, "before");
    // The old key signs nothing past the cut-off; the new one does.
    let by_old = seal_note(&mb, &b, f, 0, 2, "old key, after the cut-off");
    assert!(matches!(
        open_note(&ma, &by_old),
        Err(Refusal::Junk(Junk::BadSignature))
    ));
    let by_new = seal_note(&mb, &n, f, 0, 2, "new key");
    assert_eq!(open_note(&ma, &by_new).unwrap().text, "new key");
    // Nor does the new key sign the numbers the old one signed.
    assert!(mb.devices.eras[&b_id][0]
        .cut(Kind::Notes, &f, 0, &[0u8; 16])
        .is_some_and(|c| c == 1));

    // The rotated device opens again with its new keys and still holds
    // the folder, without any refused record.
    let mb2 = Membership::open_as(
        VAULT,
        Some(b_id),
        &st,
        &n.sign,
        &n.kem,
        keys.clone(),
        BTreeMap::new(),
        None,
    )
    .unwrap();
    // A self-grant never brings keys the device did not hold: a session
    // that holds none (a restart whose keyring lost them) takes none from
    // it. The engine hands the keyring's keys to the session as held.
    assert!(!mb2.read_my_grants().holds(&f, 0));
    let mut mb2 = mb2;
    mb2.add_recovered(held.clone());
    mb2.refresh().unwrap();
    assert!(mb2.read_my_grants().holds(&f, 0));
    assert_eq!(mb2.refused.total(), 0);
    assert_eq!(mb2.role(&b_id, &f, 0), Some(Role::Editor));

    // A grant to itself that carries other keys (a thief with a key of the
    // device can write one) changes nothing.
    let bogus = FolderKeys {
        folder: f,
        epochs: BTreeMap::from([(0, SecretKey::random())]),
        k11: SecretKey::random(),
    };
    mb2.write_grant(&bogus, 0, b_id, Role::Editor).unwrap();
    mb2.refresh().unwrap();
    let after = mb2.read_my_grants().get(&f).cloned().unwrap();
    assert_eq!(after.epochs[&0].0, held.epochs[&0].0);
    assert_eq!(after.k11.0, held.k11.0);

    // A device record the OLD key signs afterwards, with another K8, is
    // not adopted: the chain is the only source of keys.
    let evil = Dev::new();
    let forged = DeviceRecord {
        device: b_id,
        name: "phone".into(),
        sign_pub: b.sign.public().to_bytes(),
        kem_pub: evil.kem.public().to_bytes(),
        enrol_sign_pub: b.sign.public().to_bytes(),
        stamp: Stamp {
            lamport: 9_999,
            device: b_id,
        },
        details: None,
    };
    Writer {
        vault: VAULT,
        storages: &st,
        local: None,
        device: b_id,
        key: &b.sign,
    }
    .write(
        &KeyRing::vault_only(b_id, &keys),
        &DeviceRecord::stream(b_id),
        None,
        &KeyId::Registry(0),
        &forged,
    )
    .unwrap();
    ma.refresh().unwrap();
    assert_eq!(
        ma.devices.kem_key(&b_id).unwrap().to_bytes(),
        n.kem.public().to_bytes()
    );
    assert_eq!(
        ma.devices.signing_key(&b_id).unwrap().to_bytes(),
        n.sign.public().to_bytes()
    );

    // A second rotation chains onto the first.
    let n2 = Dev::new();
    let mut mb3 = Membership::open_as(
        VAULT,
        Some(b_id),
        &st,
        &n.sign,
        &n.kem,
        keys.clone(),
        BTreeMap::new(),
        None,
    )
    .unwrap();
    rotate_endorsed(&mut ma, &mut mb3, &n2);
    ma.refresh().unwrap();
    assert_eq!(ma.devices.rotations_of(&b_id), 2);
    assert_eq!(open_note(&ma, &before).unwrap().text, "before");
    let by_first = seal_note(&mb, &n, f, 0, 2, "first new key, after its cut-off");
    assert!(open_note(&ma, &by_first).is_err());
    let by_second = seal_note(&mb, &n2, f, 0, 2, "second new key");
    assert_eq!(open_note(&ma, &by_second).unwrap().text, "second new key");
}

#[test]
fn a_rotation_signed_by_one_key_only_is_refused() {
    let s = Mem::default();
    let st: Vec<&dyn Storage> = vec![&s];
    let keys = VaultKeys::genesis(SecretKey::random());
    let (a, b) = (Dev::new(), Dev::new());
    let (mut ma, mb) = (
        device(&st, &a, &keys, "laptop"),
        device(&st, &b, &keys, "phone"),
    );
    let b_id = mb.me;
    let new = Dev::new();
    let stranger = SigningKey::generate();

    // Only the new key signs: the old key's signature is a stranger's.
    write_rotation(
        &st,
        &keys,
        b_id,
        1,
        &b.sign,
        Some(&stranger),
        &new,
        &new.sign,
    )
    .unwrap();
    ma.refresh().unwrap();
    assert_eq!(ma.devices.rotations_of(&b_id), 0);
    assert!(ma.refused.get(Kind::DeviceKey) > 0);
    for name in s.list("vault/device-keys/").unwrap() {
        s.delete(&name).unwrap();
    }

    // Only the old key signs: the envelope is signed by the old key while
    // the body carries the new one.
    write_rotation(&st, &keys, b_id, 1, &b.sign, None, &new, &b.sign).unwrap();
    ma.refresh().unwrap();
    assert_eq!(ma.devices.rotations_of(&b_id), 0);
    assert_eq!(
        ma.devices.signing_key(&b_id).unwrap().to_bytes(),
        b.sign.public().to_bytes()
    );
    for name in s.list("vault/device-keys/").unwrap() {
        s.delete(&name).unwrap();
    }

    // A rotation that names a key that is not the one in force.
    write_rotation(&st, &keys, b_id, 1, &stranger, None, &new, &new.sign).unwrap();
    ma.refresh().unwrap();
    assert_eq!(ma.devices.rotations_of(&b_id), 0);
    for name in s.list("vault/device-keys/").unwrap() {
        s.delete(&name).unwrap();
    }

    // Both sign: it counts once another device endorses it, not before.
    write_rotation(&st, &keys, b_id, 1, &b.sign, None, &new, &new.sign).unwrap();
    ma.refresh().unwrap();
    assert_eq!(ma.devices.rotations_of(&b_id), 0);
    assert_eq!(
        ma.devices.signing_key(&b_id).unwrap().to_bytes(),
        b.sign.public().to_bytes()
    );
    ma.endorse_rotation(&b_id, None).unwrap();
    assert_eq!(ma.devices.rotations_of(&b_id), 1);
    ma.refresh().unwrap();
    assert_eq!(ma.devices.rotations_of(&b_id), 1);
}

#[test]
fn a_removed_device_cannot_rotate_its_keys() {
    let s = Mem::default();
    let st: Vec<&dyn Storage> = vec![&s];
    let keys = VaultKeys::genesis(SecretKey::random());
    let k1 = RecoveryKey::generate();
    let (a, b, c) = (Dev::new(), Dev::new(), Dev::new());
    let mut ma = device(&st, &a, &keys, "laptop");
    let mut mb = device(&st, &b, &keys, "phone");
    let mut mc = device(&st, &c, &keys, "desktop");
    ma.refresh().unwrap();
    let f = ma
        .create_folder("Docs", BTreeMap::new(), Some(&k1))
        .unwrap();
    ma.approve(&f, &mb.me.clone(), Role::Editor).unwrap();
    ma.approve(&f, &mc.me.clone(), Role::Editor).unwrap();
    mb.refresh().unwrap();
    mc.refresh().unwrap();
    let (b_id, c_id) = (mb.me, mc.me);

    // C rotates while it belongs; then A removes B and C.
    let c_new = Dev::new();
    rotate_endorsed(&mut ma, &mut mc, &c_new);
    ma.refresh().unwrap();
    assert_eq!(ma.devices.rotations_of(&c_id), 1);
    ma.remove_device(&b_id, 11, false, Some(&k1)).unwrap();
    ma.remove_device(&c_id, 11, false, Some(&k1)).unwrap();
    // What C did before its removal stays (its cut-off lists the stream).
    ma.refresh().unwrap();
    assert!(ma.is_revoked(&c_id));
    assert_eq!(ma.devices.rotations_of(&c_id), 1);

    // B reads its removal and cannot rotate.
    mb.refresh().unwrap();
    assert!(mb.own_revocation.is_some());
    let b_new = Dev::new();
    let err = mb.rotate_keys(&b_new.sign, &b_new.kem).unwrap_err();
    assert!(format!("{err:#}").contains("removed"), "{err:#}");

    // A modified client writes the rotation anyway (both keys sign): the
    // devices that read the removal ignore it.
    write_rotation(&st, &keys, b_id, 1, &b.sign, None, &b_new, &b_new.sign).unwrap();
    ma.refresh().unwrap();
    let _ = ma.endorse_rotation(&b_id, None);
    ma.refresh().unwrap();
    assert_eq!(ma.devices.rotations_of(&b_id), 0);
    assert_eq!(
        ma.devices.signing_key(&b_id).unwrap().to_bytes(),
        b.sign.public().to_bytes()
    );
    // ... and so is a second rotation C writes after its removal.
    let c_newer = Dev::new();
    write_rotation(
        &st,
        &keys,
        c_id,
        2,
        &c_new.sign,
        None,
        &c_newer,
        &c_newer.sign,
    )
    .unwrap();
    ma.refresh().unwrap();
    let _ = ma.endorse_rotation(&c_id, None);
    ma.refresh().unwrap();
    assert_eq!(ma.devices.rotations_of(&c_id), 1);
}

#[test]
fn a_competing_rotation_freezes_the_device_until_an_endorsement_picks_one() {
    let s1 = Mem::default();
    let s2 = Mem::default();
    let st: Vec<&dyn Storage> = vec![&s1, &s2];
    let keys = VaultKeys::genesis(SecretKey::random());
    let (a, b) = (Dev::new(), Dev::new());
    let mut ma = device(&st, &a, &keys, "laptop");
    let mb = device(&st, &b, &keys, "phone");
    let b_id = mb.me;
    let real = Dev::new();
    let thief = Dev::new();
    // The real rotation reaches one storage, the thief's (made with the
    // retired key) the other.
    write_rotation(&[&s1], &keys, b_id, 1, &b.sign, None, &real, &real.sign).unwrap();
    write_rotation(&[&s2], &keys, b_id, 1, &b.sign, None, &thief, &thief.sign).unwrap();
    ma.refresh().unwrap();
    // Neither chain is trusted, and the retired key signs nothing either.
    assert!(ma.devices.signing_key(&b_id).is_none());
    assert!(ma.devices.signing_keys(&b_id).is_empty());
    let fp = |k: &SigningKey| hex::encode(&crate::crypto::hash(&k.public().to_bytes())[..8]);
    assert!(ma.endorse_rotation(&b_id, None).is_err());
    // Another device vouches for the real one.
    ma.endorse_rotation(&b_id, Some(&fp(&real.sign))).unwrap();
    ma.refresh().unwrap();
    assert_eq!(
        ma.devices.signing_key(&b_id).unwrap().to_bytes(),
        real.sign.public().to_bytes()
    );
    assert_eq!(ma.devices.rotations_of(&b_id), 1);
    // The retired key stays out.
    assert_eq!(
        ma.devices
            .signing_key_at(&b_id, Kind::Notes, &[9; 16], 1, Some(0), None)
            .unwrap()
            .to_bytes(),
        real.sign.public().to_bytes(),
        "the retired key is not the signer of anything new"
    );

    // A thief overwrites the real record on every storage with his own: a
    // device that reads only that sees an endorsement for a record that is
    // not there, and trusts no key of the device.
    for st1 in [&s1, &s2] {
        for n in st1.list("vault/device-keys/").unwrap() {
            st1.delete(&n).unwrap();
        }
    }
    write_rotation(
        &[&s1, &s2],
        &keys,
        b_id,
        1,
        &b.sign,
        None,
        &thief,
        &thief.sign,
    )
    .unwrap();
    let c = Dev::new();
    let mut late = device(&st, &c, &keys, "late");
    late.refresh().unwrap();
    assert!(late.devices.signing_key(&b_id).is_none());
    assert!(late.devices.signing_keys(&b_id).is_empty());
}

#[test]
fn a_retired_key_signs_epochs_only_up_to_the_cut_off_in_the_rotation() {
    let s = Mem::default();
    let st: Vec<&dyn Storage> = vec![&s];
    let keys = VaultKeys::genesis(SecretKey::random());
    let k1 = RecoveryKey::generate();
    let (a, b, c) = (Dev::new(), Dev::new(), Dev::new());
    let mut ma = device(&st, &a, &keys, "laptop");
    let mut mb = device(&st, &b, &keys, "phone");
    let mc = device(&st, &c, &keys, "desktop");
    ma.refresh().unwrap();
    let f = ma
        .create_folder("Docs", BTreeMap::new(), Some(&k1))
        .unwrap();
    ma.approve(&f, &mb.me.clone(), Role::Editor).unwrap();
    mb.refresh().unwrap();
    let (b_id, c_id) = (mb.me, mc.me);
    // B starts vault epoch 1 (removing C), then rotates.
    mb.remove_device(&c_id, 11, false, Some(&k1)).unwrap();
    let n = Dev::new();
    rotate_endorsed(&mut ma, &mut mb, &n);
    ma.refresh().unwrap();
    let era = &ma.devices.eras[&b_id][0];
    let cut = era
        .cut(Kind::Epoch, &VAULT_SCOPE, 0, &[0u8; 16])
        .expect("the rotation lists the highest epoch the old key signed");
    assert!(cut >= 1);
    assert_eq!(era.tips.len(), era.cuts.len(), "every cut names its record");
    let old = b.sign.public().to_bytes();
    let new = n.sign.public().to_bytes();
    let at = |seq: u64| {
        ma.devices
            .signing_key_at(&b_id, Kind::Epoch, &VAULT_SCOPE, seq, None, None)
            .map(|k| k.to_bytes())
    };
    assert_eq!(at(cut), Some(old));
    assert_eq!(at(cut + 1), Some(new.clone()));
    assert_eq!(at(cut + 7), Some(new));
}

/// An endorsement written by hand with `key` as `endorser`.
#[allow(clippy::too_many_arguments)]
fn write_endorsement(
    st: &[&dyn Storage],
    keys: &VaultKeys,
    endorser: Id16,
    key: &SigningKey,
    device: Id16,
    rotation: u64,
    hash: [u8; 32],
    seq: Option<u64>,
) -> Result<u64> {
    Writer {
        vault: VAULT,
        storages: st,
        local: None,
        device: endorser,
        key,
    }
    .write(
        &KeyRing::vault_only(endorser, keys),
        &super::rotation::EndorseRecord::stream(endorser),
        seq,
        &KeyId::Registry(keys.newest_epoch()),
        &super::rotation::EndorseRecord {
            device,
            rotation,
            hash,
        },
    )
}

#[test]
fn an_endorsement_naming_no_record_freezes_nothing() {
    let s = Mem::default();
    let st: Vec<&dyn Storage> = vec![&s];
    let keys = VaultKeys::genesis(SecretKey::random());
    let (a, b) = (Dev::new(), Dev::new());
    let mut ma = device(&st, &a, &keys, "laptop");
    let mb = device(&st, &b, &keys, "phone");
    let b_id = mb.me;
    // An endorsement of a rotation nobody wrote: nothing to apply.
    write_endorsement(&st, &keys, ma.me, &a.sign, b_id, 1, [7; 32], None).unwrap();
    ma.refresh().unwrap();
    assert!(!ma.devices.is_frozen(&b_id));
    assert_eq!(
        ma.devices.signing_key(&b_id).unwrap().to_bytes(),
        b.sign.public().to_bytes()
    );
    // A rotation arrives that the endorsement does not name: the number
    // holds a record nobody vouched for next to an endorsement of another,
    // so the device waits frozen until a real endorsement picks the record.
    let real = Dev::new();
    write_rotation(&st, &keys, b_id, 1, &b.sign, None, &real, &real.sign).unwrap();
    ma.refresh().unwrap();
    assert!(ma.devices.is_frozen(&b_id));
    ma.endorse_rotation(&b_id, None).unwrap();
    ma.refresh().unwrap();
    assert!(!ma.devices.is_frozen(&b_id));
    assert_eq!(ma.devices.rotations_of(&b_id), 1);
}

#[test]
fn endorsements_verify_under_the_endorsers_key_in_force() {
    let s = Mem::default();
    let st: Vec<&dyn Storage> = vec![&s];
    let keys = VaultKeys::genesis(SecretKey::random());
    let (a, b) = (Dev::new(), Dev::new());
    let mut ma = device(&st, &a, &keys, "laptop");
    let mut mb = device(&st, &b, &keys, "phone");
    let (a_id, b_id) = (ma.me, mb.me);
    // A rotates (B endorses), then B rotates (A endorses with its NEW key).
    let (an, bn) = (Dev::new(), Dev::new());
    rotate_endorsed(&mut mb, &mut ma, &an);
    rotate_endorsed(&mut ma, &mut mb, &bn);
    let late_dev = Dev::new();
    let mut late = device(&st, &late_dev, &keys, "late");
    for m in [&mut ma, &mut mb, &mut late] {
        m.refresh().unwrap();
        assert_eq!(m.devices.rotations_of(&a_id), 1);
        assert_eq!(m.devices.rotations_of(&b_id), 1);
        assert_eq!(
            m.devices.signing_key(&b_id).unwrap().to_bytes(),
            bn.sign.public().to_bytes()
        );
    }
    // A's retired enrolment key endorses a rotation of B's: ignored.
    let thief = Dev::new();
    write_rotation(&st, &keys, b_id, 2, &bn.sign, None, &thief, &thief.sign).unwrap();
    late.refresh().unwrap();
    let hash = late.devices.visible_rotations(&b_id, 2)[0].0;
    write_endorsement(&st, &keys, a_id, &a.sign, b_id, 2, hash, Some(2)).unwrap();
    late.refresh().unwrap();
    assert_eq!(late.devices.rotations_of(&b_id), 1);
    assert!(!late.devices.is_frozen(&b_id));
    // The new key of A does endorse.
    write_endorsement(&st, &keys, a_id, &an.sign, b_id, 2, hash, Some(3)).unwrap();
    late.refresh().unwrap();
    assert_eq!(late.devices.rotations_of(&b_id), 2);
}

#[test]
fn removing_the_endorser_keeps_the_rotation() {
    let s = Mem::default();
    let st: Vec<&dyn Storage> = vec![&s];
    let keys = VaultKeys::genesis(SecretKey::random());
    let k1 = RecoveryKey::generate();
    let (a, b, c) = (Dev::new(), Dev::new(), Dev::new());
    let mut ma = device(&st, &a, &keys, "laptop");
    let mut mb = device(&st, &b, &keys, "phone");
    let mut mc = device(&st, &c, &keys, "desktop");
    ma.refresh().unwrap();
    let f = ma
        .create_folder("Docs", BTreeMap::new(), Some(&k1))
        .unwrap();
    ma.approve(&f, &mb.me.clone(), Role::Editor).unwrap();
    ma.approve(&f, &mc.me.clone(), Role::Editor).unwrap();
    mb.refresh().unwrap();
    mc.refresh().unwrap();
    let (b_id, c_id) = (mb.me, mc.me);
    // C rotates; B (not A) endorses it. Then A removes B.
    let cn = Dev::new();
    rotate_endorsed(&mut mb, &mut mc, &cn);
    ma.remove_device(&b_id, 11, false, Some(&k1)).unwrap();
    ma.refresh().unwrap();
    assert!(ma.is_revoked(&b_id));
    assert_eq!(ma.devices.rotations_of(&c_id), 1);
    assert_eq!(
        ma.devices.signing_key(&c_id).unwrap().to_bytes(),
        cn.sign.public().to_bytes(),
        "the retired key does not come back"
    );
    // An endorsement the removed device writes afterwards does not count.
    let c2 = Dev::new();
    write_rotation(&st, &keys, c_id, 2, &cn.sign, None, &c2, &c2.sign).unwrap();
    ma.refresh().unwrap();
    let h = ma.devices.visible_rotations(&c_id, 2)[0].0;
    write_endorsement(&st, &keys, b_id, &b.sign, c_id, 2, h, None).unwrap();
    ma.refresh().unwrap();
    assert_eq!(ma.devices.rotations_of(&c_id), 1);
}

#[test]
fn a_swapped_record_at_a_cut_freezes_only_when_the_old_key_signed_it() {
    let s = Mem::default();
    let st: Vec<&dyn Storage> = vec![&s];
    let keys = VaultKeys::genesis(SecretKey::random());
    let (a, b) = (Dev::new(), Dev::new());
    let mut ma = device(&st, &a, &keys, "laptop");
    let mut mb = device(&st, &b, &keys, "phone");
    ma.refresh().unwrap();
    let f = ma.create_folder("Docs", BTreeMap::new(), None).unwrap();
    ma.approve(&f, &mb.me.clone(), Role::Editor).unwrap();
    mb.refresh().unwrap();
    let b_id = mb.me;
    let before = seal_note(&mb, &b, f, 0, 1, "before");
    put_parts(&s, &before);
    let n = Dev::new();
    rotate_endorsed(&mut ma, &mut mb, &n);
    ma.refresh().unwrap();
    assert!(!ma.devices.is_frozen(&b_id));
    let name = before[0].0.clone();

    // Bytes anyone could write: a decodable envelope with another body
    // hash and the old signature. It does not verify, so it freezes nothing.
    let mut env = crate::record::SignedRecord::decode(&before[0].1).unwrap();
    env.body_hash = [9; 32];
    s.delete(&name).unwrap();
    s.put_if_absent(&name, &env.encode()).unwrap();
    ma.refresh().unwrap();
    assert!(!ma.devices.is_frozen(&b_id));

    // The old key signs another record at the cut: that is a swap.
    let swapped = seal_note(&mb, &b, f, 0, 1, "swapped");
    s.delete(&name).unwrap();
    for (n2, bytes) in &swapped {
        if *n2 == name {
            s.put_if_absent(n2, bytes).unwrap();
        }
    }
    ma.refresh().unwrap();
    assert!(ma.devices.is_frozen(&b_id));
}

#[test]
fn a_device_removed_before_a_rotation_cannot_endorse_or_freeze_it() {
    let s = Mem::default();
    let st: Vec<&dyn Storage> = vec![&s];
    let keys = VaultKeys::genesis(SecretKey::random());
    let k1 = RecoveryKey::generate();
    let (a, b, c) = (Dev::new(), Dev::new(), Dev::new());
    let mut ma = device(&st, &a, &keys, "laptop");
    let mut mb = device(&st, &b, &keys, "phone");
    let mut mc = device(&st, &c, &keys, "desktop");
    ma.refresh().unwrap();
    let f = ma
        .create_folder("Docs", BTreeMap::new(), Some(&k1))
        .unwrap();
    ma.approve(&f, &mb.me.clone(), Role::Editor).unwrap();
    ma.approve(&f, &mc.me.clone(), Role::Editor).unwrap();
    mb.refresh().unwrap();
    mc.refresh().unwrap();
    let (b_id, c_id) = (mb.me, mc.me);
    ma.remove_device(&b_id, 11, false, Some(&k1)).unwrap();
    ma.refresh().unwrap();
    assert!(ma.is_revoked(&b_id));
    // C's rotation arrives; the removed B names a made-up record (to freeze
    // C) and then the real one (to push it through).
    let cn = Dev::new();
    write_rotation(&st, &keys, c_id, 1, &c.sign, None, &cn, &cn.sign).unwrap();
    ma.refresh().unwrap();
    let h = ma.devices.visible_rotations(&c_id, 1)[0].0;
    write_endorsement(&st, &keys, b_id, &b.sign, c_id, 1, [5; 32], None).unwrap();
    write_endorsement(&st, &keys, b_id, &b.sign, c_id, 1, h, None).unwrap();
    ma.refresh().unwrap();
    assert!(!ma.devices.is_frozen(&c_id));
    assert_eq!(
        ma.devices.rotations_of(&c_id),
        0,
        "B's endorsements do not count"
    );
    // A live device's does.
    ma.endorse_rotation(&c_id, None).unwrap();
    ma.refresh().unwrap();
    assert_eq!(ma.devices.rotations_of(&c_id), 1);
}

/// What the local mirror of the membership keeps (`engine::members3`): every
/// record every writer of `Membership` produces fits its own storage name.
#[test]
fn every_membership_record_fits_its_storage_name() {
    let s = Mem::default();
    let st: Vec<&dyn Storage> = vec![&s];
    let keys = VaultKeys::genesis(SecretKey::random());
    let (a, b, c) = (Dev::new(), Dev::new(), Dev::new());
    let k1 = RecoveryKey::generate();
    let mut ma = device(&st, &a, &keys, "laptop");
    let mut mb = device(&st, &b, &keys, "phone");
    let mc = device(&st, &c, &keys, "desktop");
    ma.refresh().unwrap();
    let f = ma
        .create_folder("Docs", BTreeMap::new(), Some(&k1))
        .unwrap();
    mb.refresh().unwrap();
    mb.request_folder(&f, Role::Editor).unwrap();
    ma.refresh().unwrap();
    ma.approve(&f, &mb.me.clone(), Role::Editor).unwrap();
    ma.approve(&f, &mc.me.clone(), Role::Viewer).unwrap();
    let k13 = SecretKey::random();
    let strong = ma.strongroom_folder_id(&k13);
    let wraps = super::strongrooms::StrongroomRecord {
        folder: strong,
        epoch: 0,
        wraps: vec![super::strongrooms::Wrap {
            method: "software".into(),
            credential: "invented".into(),
            salt_hex: "00".into(),
            wrapped_key_hex: "00".into(),
            label: "key".into(),
            added_utc: 1,
        }],
        check_hex: "00".into(),
        updated_utc: 1,
        stamp: Stamp {
            lamport: 1,
            device: ma.me,
        },
        escrow: None,
        converted_from: None,
        covered: Vec::new(),
        rekey: false,
    };
    ma.create_strongroom("Safe", &k13, wraps, &[]).unwrap();
    let new = Dev::new();
    mb.refresh().unwrap();
    rotate_endorsed(&mut ma, &mut mb, &new);
    ma.refresh().unwrap();
    ma.remove_device(&mc.me.clone(), 3, false, Some(&k1))
        .unwrap();

    let objects = s.0.lock().unwrap();
    let mut kinds = BTreeSet::new();
    for (name, bytes) in objects.iter().filter(|(n, _)| n.ends_with(".rec")) {
        assert_eq!(crate::record::misfit(name, bytes), None, "{name}");
        kinds.insert(crate::record::RecordName::parse(name).unwrap().kind.name());
    }
    eprintln!("kinds written: {kinds:?}");
    assert!(kinds.len() >= 9, "{kinds:?}");
}
