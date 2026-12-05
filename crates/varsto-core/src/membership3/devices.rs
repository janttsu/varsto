// SPDX-License-Identifier: AGPL-3.0-only
//! `device` records (format 3 design, section 5): a device's name, its K6
//! signing key and its K8 KEM key, both public. The record is signed by the
//! K6 it carries. The device id is the first 16 bytes of BLAKE3 of the K6
//! the device ENROLLED with (`enrol_sign_pub`), so a device record cannot be
//! written for someone else's id, and the id stays when the keys rotate
//! (`rotation`, spec 92): the record then carries the current keys, and the
//! registry accepts them only along the chain of `device-key` records that
//! leads from the enrolment key to them.

use super::rotation::{DeviceKeyRecord, EndorseRecord, KeyEra};
use super::{store, Stamp, MAX_NAME, VAULT_SCOPE};
use crate::crypto::{self, VerifyingKey};
use crate::kem::EncapsKey;
use crate::record::{
    Id16, KeyId, Kind, Record, RecordBody, RecordKeys, RecordMeta, RecordTrust, RecordsRefused,
};
use crate::storage::Storage;
use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// The device id of an ENROLMENT K6 public key (its encoded bytes):
/// BLAKE3[..16]. A device that rotated its keys keeps the id of the key it
/// enrolled with.
pub fn device_id(k6_public: &VerifyingKey) -> Id16 {
    device_id_of_bytes(&k6_public.to_bytes())
}

fn device_id_of_bytes(raw: &[u8]) -> Id16 {
    let mut id = [0u8; 16];
    id.copy_from_slice(&crypto::hash(raw)[..16]);
    id
}

/// The body of a `device` record (`vault/devices/<device>/`, key_id
/// `registry@<e>`, newest seq wins).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceRecord {
    pub device: Id16,
    pub name: String,
    /// The device's current K6 public key (Ed25519 + ML-DSA-87,
    /// `VerifyingKey::to_bytes`): the key that signs this record.
    pub sign_pub: Vec<u8>,
    /// The current K8 public key (X25519 + ML-KEM-1024, `EncapsKey::to_bytes`).
    pub kem_pub: Vec<u8>,
    /// The K6 public key the device enrolled with: its BLAKE3 prefix is
    /// `device`. Equal to `sign_pub` until the first rotation.
    pub enrol_sign_pub: Vec<u8>,
    pub stamp: Stamp,
    /// The system and version the device runs (shown in the device list;
    /// an organization's platform policy is checked against `platform`).
    /// A device publishes a new record when they change.
    pub details: Option<DeviceDetails>,
}

/// Longest text of one field of [`DeviceDetails`] (bytes).
pub const MAX_DETAIL: usize = 256;

/// What a device says about itself in its device record (the format-2
/// `vault/devinfo/` record folded into the device record).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceDetails {
    /// "Linux", "macOS", "Windows", "Android", "iOS".
    pub os: String,
    pub os_version: String,
    pub model: String,
    pub arch: String,
    pub app_version: String,
    /// `linux`, `macos`, `windows`, `android` or `ios` (`org::platform_id`).
    pub platform: String,
    pub updated_utc: i64,
    pub last_sync_utc: Option<i64>,
}

impl DeviceDetails {
    fn check(&self) -> Result<(), String> {
        for f in [
            &self.os,
            &self.os_version,
            &self.model,
            &self.arch,
            &self.app_version,
            &self.platform,
        ] {
            if f.len() > MAX_DETAIL {
                return Err(format!("a device detail longer than {MAX_DETAIL} bytes"));
            }
        }
        Ok(())
    }
}

impl RecordBody for DeviceRecord {
    fn embedded_signing_key(&self) -> Option<Vec<u8>> {
        Some(self.sign_pub.clone())
    }
    fn check(&self, meta: &RecordMeta) -> Result<(), String> {
        if self.device != meta.device || device_id_of_bytes(&self.enrol_sign_pub) != self.device {
            return Err("the device id is not the hash of its enrolment signing key".into());
        }
        if meta.scope != VAULT_SCOPE {
            return Err("a device record is vault-wide".into());
        }
        if self.name.len() > MAX_NAME {
            return Err("device name longer than 128 bytes".into());
        }
        for raw in [&self.sign_pub, &self.enrol_sign_pub] {
            let pk = VerifyingKey::from_bytes(raw).map_err(|e| e.to_string())?;
            if !pk.is_hybrid() {
                return Err("the signing key is not Ed25519 + ML-DSA-87".into());
            }
        }
        EncapsKey::from_bytes(&self.kem_pub).map_err(|e| e.to_string())?;
        if self.stamp.device != self.device {
            return Err("the stamp names another device".into());
        }
        if let Some(d) = &self.details {
            d.check()?;
        }
        Ok(())
    }
}

impl DeviceRecord {
    pub fn signing_key(&self) -> Option<VerifyingKey> {
        VerifyingKey::from_bytes(&self.sign_pub).ok()
    }
    pub fn kem_key(&self) -> Option<EncapsKey> {
        EncapsKey::from_bytes(&self.kem_pub).ok()
    }
    /// The stream this device's records live in.
    pub fn stream(device: Id16) -> crate::record::StreamRef {
        crate::record::StreamRef::new(Kind::Device, VAULT_SCOPE, device)
    }
}

/// Every accepted device record, newest per device (by stamp, then epoch),
/// with the vault epoch of the registry key it was written under.
///
/// `devices` is the view the rest of the engine reads: one record per device
/// whose `sign_pub` and `kem_pub` are the keys in force, as the chain of the
/// device's `device-key` records gives them (`rebuild`).
#[derive(Clone, Debug, Default)]
pub struct DeviceRegistry {
    pub devices: BTreeMap<Id16, (DeviceRecord, u32)>,
    /// Sequence cut-offs of removed devices' registry streams, from the
    /// revocations that removed them (`StreamCut`). Empty until the
    /// revocations have been read. Not part of the device records.
    #[doc(hidden)]
    pub registry_cuts: BTreeMap<Id16, Vec<super::epochs::StreamCut>>,
    /// The keys each rotated device retired, oldest first: the key of
    /// era `i` signed the streams up to `eras[i].cuts`.
    pub eras: BTreeMap<Id16, Vec<KeyEra>>,
    /// Every accepted device record and rotation, as read, for `rebuild`.
    candidates: BTreeMap<Id16, Vec<(DeviceRecord, u32)>>,
    rotations: BTreeMap<Id16, Vec<Rotation>>,
    /// Devices whose key chain forked (two different rotations under one
    /// number): no key of theirs is in force until an owner removes them.
    forked: BTreeSet<Id16>,
    /// Counter-signatures over rotations, signature-checked:
    /// (endorser, device, rotation, rotation record hash, the endorsement's
    /// own number in the endorser's stream).
    endorsements: Vec<(Id16, Id16, u64, [u8; 32], u64)>,
    /// Who may endorse (organization administrators); `None`: any other
    /// registered device.
    endorsers: Option<BTreeSet<Id16>>,
    /// Devices a record at the end of a cut-off was swapped for another
    /// one of (the rotation pinned its hash): treated like a fork.
    tampered: BTreeSet<Id16>,
    /// Devices whose keys still changed when the rounds of reading
    /// endorsements ran out: frozen.
    unsettled: BTreeSet<Id16>,
}

/// Keys in force (device, K6, rotations) and the frozen devices.
type StateKey = (Vec<(Id16, Vec<u8>, usize)>, BTreeSet<Id16>);

#[derive(Clone, Debug)]
struct Rotation {
    seq: u64,
    hash: [u8; 32],
    body: DeviceKeyRecord,
}

/// An endorsement as read once: its envelope, the stored bytes and the
/// body. Whether it counts is decided per round from the endorser's key.
struct RawEndorsement {
    endorser: Id16,
    seq: u64,
    env: crate::record::SignedRecord,
    bytes: Vec<u8>,
    body: EndorseRecord,
}

/// Read the endorsements off every storage: one object each (an
/// endorsement is small), opened with the registry keys, shape checked.
/// Signatures are checked later, per round.
fn read_endorsements(
    storages: &[&dyn Storage],
    vault: Id16,
    keys: &dyn RecordKeys,
) -> Result<Vec<RawEndorsement>> {
    let mut out: Vec<RawEndorsement> = Vec::new();
    for storage in storages {
        for name in storage.list("vault/device-key-endorsements/")? {
            let Some(n) = crate::record::RecordName::parse_as(Kind::DeviceKeyEndorse, &name) else {
                continue;
            };
            let Some(endorser) = n.device else { continue };
            if n.part != 0 {
                continue;
            }
            let Ok(Some(bytes)) = storage.get_bounded(&name, crate::record::MAX_PART_READ) else {
                continue;
            };
            let Ok(env) = crate::record::SignedRecord::decode(&bytes) else {
                continue;
            };
            if env.vault != vault
                || env.kind != Kind::DeviceKeyEndorse.code()
                || env.device != endorser
                || env.seq != n.seq
                || env.part != 0
                || env.parts != 1
                || env.scope != VAULT_SCOPE
                || !matches!(env.key(), Some(KeyId::Registry(_)))
            {
                continue;
            }
            if out.iter().any(|r| {
                r.endorser == endorser && r.seq == n.seq && r.env.body_hash == env.body_hash
            }) {
                continue;
            }
            let compressed = match env.open_part(keys) {
                Ok(c) => c,
                Err(_) => {
                    continue;
                }
            };
            let body = match crate::record::envelope::decode_body::<EndorseRecord>(&compressed) {
                Ok(c) => c,
                Err(_) => {
                    continue;
                }
            };
            if body.device == endorser || body.rotation == 0 {
                continue;
            }
            out.push(RawEndorsement {
                endorser,
                seq: n.seq,
                env,
                bytes,
                body,
            });
        }
    }
    Ok(out)
}

/// Whether `env` (the decoded `bytes`) verifies under `key`. The answer is
/// remembered per record (a signature check of a hybrid key is the costly
/// part of reading the registry again and again).
fn signed_by(key: &VerifyingKey, env: &crate::record::SignedRecord, bytes: &[u8]) -> bool {
    use std::collections::HashMap;
    use std::sync::{Mutex, OnceLock};
    static CACHE: OnceLock<Mutex<HashMap<[u8; 32], bool>>> = OnceLock::new();
    let id = crate::crypto::hash(&[key.to_bytes().as_slice(), bytes].concat());
    let mut id32 = [0u8; 32];
    id32.copy_from_slice(&id[..32]);
    let cache = CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    if let Some(v) = cache.lock().ok().and_then(|c| c.get(&id32).copied()) {
        return v;
    }
    let ok = env.verify(key).is_ok();
    if let Ok(mut c) = cache.lock() {
        if c.len() >= 4096 {
            c.clear();
        }
        c.insert(id32, ok);
    }
    ok
}

/// Device records verify themselves; any holder of the registry key may
/// write one (that is a full device of the vault).
struct SelfSigned;
impl RecordTrust for SelfSigned {
    fn signer_key(&self, _: &Id16, _: Kind, _: &Id16) -> Option<VerifyingKey> {
        None
    }
    fn may_write(&self, _: &Id16, kind: Kind, _: &Id16, _: &KeyId) -> bool {
        matches!(kind, Kind::Device | Kind::DeviceKey)
    }
}

impl DeviceRegistry {
    /// Read `vault/devices/` on every storage with the registry keys `keys`
    /// holds (any vault epoch).
    pub fn read(
        storages: &[&dyn Storage],
        vault: Id16,
        keys: &dyn RecordKeys,
        counter: &mut RecordsRefused,
    ) -> Result<DeviceRegistry> {
        let recs: Vec<Record<DeviceRecord>> = store::read_all(
            storages,
            vault,
            Kind::Device,
            "vault/devices/",
            keys,
            &SelfSigned,
            counter,
        )?;
        let rotations: Vec<Record<DeviceKeyRecord>> = store::read_all(
            storages,
            vault,
            Kind::DeviceKey,
            "vault/device-keys/",
            keys,
            &SelfSigned,
            counter,
        )?;
        let mut out = DeviceRegistry::default();
        for r in recs {
            let epoch = match r.meta.key_id {
                KeyId::Registry(e) => e,
                _ => continue,
            };
            out.candidates
                .entry(r.body.device)
                .or_default()
                .push((r.body, epoch));
        }
        for r in rotations {
            out.rotations
                .entry(r.body.device)
                .or_default()
                .push(Rotation {
                    seq: r.meta.seq,
                    hash: r.meta.body_hash,
                    body: r.body,
                });
        }
        out.rebuild(&BTreeSet::new());
        // Endorsements verify under the endorser's key in force, which the
        // chain gives, and the chain depends on the endorsements: read and
        // rebuild until nothing changes. Each round can only add links to a
        // chain, and a chain is as long as the rotations read, so a few
        // rounds end it; the bound keeps a stranger's records from looping.
        if !out.rotations.is_empty() {
            // The endorsements come off the storages once; each round only
            // verifies them again in memory under the keys that round gives.
            let raw = read_endorsements(storages, vault, keys)?;
            let rounds = out.rotations.values().map(Vec::len).sum::<usize>() + 2;
            let mut last = out.state_key();
            let mut settled = false;
            let mut moved = BTreeSet::new();
            for _ in 0..rounds {
                out.endorsements = raw
                    .iter()
                    .filter(|r| {
                        out.signing_key_at(
                            &r.endorser,
                            Kind::DeviceKeyEndorse,
                            &VAULT_SCOPE,
                            r.seq,
                            None,
                            None,
                        )
                        .is_some_and(|k| signed_by(&k, &r.env, &r.bytes))
                    })
                    .map(|r| {
                        (
                            r.endorser,
                            r.body.device,
                            r.body.rotation,
                            r.body.hash,
                            r.seq,
                        )
                    })
                    .collect();
                out.rebuild(&BTreeSet::new());
                let now = out.state_key();
                if now == last {
                    settled = true;
                    break;
                }
                // Devices whose keys moved this round.
                moved = now
                    .0
                    .iter()
                    .filter(|e| !last.0.contains(e))
                    .map(|e| e.0)
                    .chain(now.1.symmetric_difference(&last.1).copied())
                    .collect();
                last = now;
            }
            // Rounds ran out with keys still changing: freeze those devices
            // (only now, so the rounds themselves saw them as they were).
            if !settled {
                out.unsettled = moved;
            }
        }
        out.check_tips(storages);
        Ok(out)
    }

    /// The keys in force and the frozen devices, to tell when a round of
    /// endorsements changed nothing.
    fn state_key(&self) -> StateKey {
        (
            self.devices
                .iter()
                .map(|(id, (r, _))| {
                    (
                        *id,
                        r.sign_pub.clone(),
                        self.eras.get(id).map_or(0, Vec::len),
                    )
                })
                .collect(),
            self.forked.clone(),
        )
    }

    /// Who may endorse a rotation (`None`: any other registered device).
    /// Call `rebuild` afterwards.
    pub fn set_endorsers(&mut self, endorsers: Option<BTreeSet<Id16>>) {
        self.endorsers = endorsers;
    }

    /// Whether a rotation of `device` needs a counter-signature: another
    /// device that may give one is registered. A removed one still counts:
    /// removing the only other device must not let an unendorsed rotation
    /// (a thief's, with the retired key) through.
    pub fn endorsement_required(&self, device: &Id16, _revoked: &BTreeSet<Id16>) -> bool {
        self.candidates
            .keys()
            .any(|e| e != device && self.endorsers.as_ref().is_none_or(|s| s.contains(e)))
    }

    /// Whether the endorsement number `seq` of `endorser` counts: it is
    /// another registered device (an administrator, in an organization), and
    /// when it was removed the endorsement is within the cut-off its removal
    /// recorded, so removing the endorser does not undo a rotation.
    fn endorsement_counts(
        &self,
        endorser: &Id16,
        seq: u64,
        device: &Id16,
        revoked: &BTreeSet<Id16>,
    ) -> bool {
        if endorser == device || !self.candidates.contains_key(endorser) {
            return false;
        }
        if self
            .endorsers
            .as_ref()
            .is_some_and(|s| !s.contains(endorser))
        {
            return false;
        }
        if revoked.contains(endorser) {
            // Endorsements are a newer kind than any revocation without
            // cut-offs: a removal that lists no cut for the endorsement
            // stream counts none of that device's endorsements.
            return self.registry_cuts.get(endorser).is_some_and(|cuts| {
                cuts.iter()
                    .find(|c| c.kind == Kind::DeviceKeyEndorse.code())
                    .is_some_and(|c| seq <= c.seq)
            });
        }
        true
    }

    /// The rotation records of `device` under number `rotation` as read
    /// (hash, new K6), for an endorser to choose from.
    pub fn visible_rotations(&self, device: &Id16, rotation: u64) -> Vec<([u8; 32], Vec<u8>)> {
        let mut out: Vec<([u8; 32], Vec<u8>)> = self
            .rotations
            .get(device)
            .into_iter()
            .flatten()
            .filter(|r| r.seq == rotation)
            .map(|r| (r.hash, r.body.new_sign_pub.clone()))
            .collect();
        out.sort();
        out.dedup();
        out
    }

    /// Whether the rotation record with `hash` carries an endorsement.
    pub fn is_endorsed(&self, device: &Id16, rotation: u64, hash: &[u8; 32]) -> bool {
        self.endorsements
            .iter()
            .any(|(_, d, n, h, _)| d == device && *n == rotation && h == hash)
    }

    /// The record that ends each cut-off a rotation listed must still be the
    /// one the rotation pinned by hash; a device whose old key swapped one
    /// is frozen like a forked one. Only a record the key of that era signed
    /// counts as a swap: bytes anyone could write do not freeze a device. A
    /// record a storage does not hold (yet) is not a mismatch.
    fn check_tips(&mut self, storages: &[&dyn Storage]) {
        let mut bad = BTreeSet::new();
        for (device, eras) in &self.eras {
            for era in eras {
                let Ok(era_key) = VerifyingKey::from_bytes(&era.sign_pub) else {
                    continue;
                };
                for (cut, tip) in era.cuts.iter().zip(&era.tips) {
                    let Some(kind) = Kind::from_code(tip.kind) else {
                        continue;
                    };
                    let mut stream = crate::record::StreamRef::new(kind, cut.scope, *device);
                    stream.epoch = Some(cut.epoch);
                    stream.recipient = Some(cut.recipient);
                    let Some(name) = stream.part_name(cut.seq, 0) else {
                        continue;
                    };
                    for storage in storages {
                        let Ok(Some(bytes)) =
                            storage.get_bounded(&name, crate::record::MAX_PART_READ)
                        else {
                            continue;
                        };
                        let Ok(env) = crate::record::SignedRecord::decode(&bytes) else {
                            continue;
                        };
                        if env.body_hash != tip.hash && signed_by(&era_key, &env, &bytes) {
                            bad.insert(*device);
                        }
                    }
                }
            }
        }
        self.tampered = bad;
    }

    /// Whether the device's keys are frozen (a forked chain or a swapped
    /// record at a cut-off).
    pub fn is_frozen(&self, device: &Id16) -> bool {
        self.forked.contains(device)
            || self.tampered.contains(device)
            || self.unsettled.contains(device)
    }

    /// Work out the keys in force of every device from the records read:
    /// the chain of `device-key` records from the enrolment key, each link
    /// numbered after the one before, naming the key in force as the key it
    /// replaces, and signed by both keys. A gap, a fork (two different
    /// records under one number) or a link that does not fit ends the
    /// chain there. A removed device's rotations count only up to the
    /// number its revocation recorded (`registry_cuts`), so a device
    /// cannot rotate after it was removed. Of the device records, the newest
    /// one written with the key in force counts; one written with an
    /// older key of the chain counts only when there is none, and the keys
    /// in force replace the ones it names.
    pub fn rebuild(&mut self, revoked: &BTreeSet<Id16>) {
        let mut devices = BTreeMap::new();
        let mut eras = BTreeMap::new();
        let mut forked = BTreeSet::new();
        for (id, cands) in &self.candidates {
            let Some(enrol) = cands.iter().map(|(r, _)| r.enrol_sign_pub.clone()).next() else {
                continue;
            };
            let mut sign = enrol.clone();
            // The K8 of the enrolment key: from a record written with it.
            let mut kem = cands
                .iter()
                .filter(|(r, _)| r.sign_pub == enrol)
                .max_by_key(|(r, e)| (r.stamp, *e))
                .map(|(r, _)| r.kem_pub.clone())
                .unwrap_or_default();
            let mut chain: Vec<KeyEra> = Vec::new();
            let mut keys_in_chain = vec![enrol.clone()];
            let cut = revoked
                .contains(id)
                .then(|| self.rotation_cut(id).unwrap_or(0));
            let mut list: Vec<&Rotation> = self.rotations.get(id).into_iter().flatten().collect();
            list.sort_by_key(|r| (r.seq, r.hash));
            loop {
                let want = chain.len() as u64 + 1;
                let mut hashes: Vec<[u8; 32]> = list
                    .iter()
                    .filter(|r| r.seq == want)
                    .map(|r| r.hash)
                    .collect();
                hashes.dedup();
                // The hashes other devices counter-signed under this number.
                let mut endorsed: Vec<[u8; 32]> = self
                    .endorsements
                    .iter()
                    .filter(|(e, d, n, _, seq)| {
                        d == id && *n == want && self.endorsement_counts(e, *seq, id, revoked)
                    })
                    .map(|(_, _, _, h, _)| *h)
                    .collect();
                endorsed.sort();
                endorsed.dedup();
                let required = self.endorsement_required(id, revoked);
                let seen: Vec<[u8; 32]> = hashes
                    .iter()
                    .filter(|h| endorsed.contains(h))
                    .copied()
                    .collect();
                let pick = if hashes.is_empty() {
                    // Nothing to apply (an endorsement that names a record
                    // nobody holds changes nothing).
                    break;
                } else if seen.len() == 1 {
                    // The one counter-signed record the number holds counts.
                    seen[0]
                } else if seen.len() > 1 || !endorsed.is_empty() {
                    // Two counter-signed records, or counter-signed ones
                    // that are not the one held (overwritten): neither
                    // counts, and no key of the device is in force.
                    forked.insert(*id);
                    break;
                } else if hashes.len() > 1 {
                    // Two rotations under one number and nobody vouches for
                    // either: both may be a thief's (fail closed).
                    forked.insert(*id);
                    break;
                } else if required {
                    // A rotation that waits for its counter-signature: the
                    // chain stays where it is.
                    break;
                } else {
                    hashes[0]
                };
                let Some(r) = list.iter().find(|r| r.seq == want && r.hash == pick) else {
                    break;
                };
                if cut.is_some_and(|c| want > c) || r.body.prev_sign_pub != sign {
                    break;
                }
                chain.push(KeyEra {
                    sign_pub: sign.clone(),
                    kem_pub: kem.clone(),
                    cuts: r.body.cuts.clone(),
                    tips: r.body.tips.clone(),
                });
                sign = r.body.new_sign_pub.clone();
                kem = r.body.new_kem_pub.clone();
                keys_in_chain.push(sign.clone());
            }
            let pick = |only_current: bool| {
                cands
                    .iter()
                    .filter(|(r, _)| {
                        if only_current {
                            r.sign_pub == sign
                        } else {
                            keys_in_chain.contains(&r.sign_pub)
                        }
                    })
                    .max_by_key(|(r, e)| (r.stamp, *e))
            };
            let Some((rec, epoch)) = pick(true).or_else(|| pick(false)) else {
                continue;
            };
            let mut rec = rec.clone();
            rec.sign_pub = sign;
            if !kem.is_empty() {
                rec.kem_pub = kem;
            }
            devices.insert(*id, (rec, *epoch));
            if !chain.is_empty() {
                eras.insert(*id, chain);
            }
        }
        self.devices = devices;
        self.eras = eras;
        self.forked = forked;
    }

    /// The last rotation number a removed device's revocation recorded.
    fn rotation_cut(&self, device: &Id16) -> Option<u64> {
        self.registry_cuts
            .get(device)?
            .iter()
            .find(|c| c.kind == Kind::DeviceKey.code())
            .map(|c| c.seq)
    }

    /// Number of rotations the device has made (links of its chain).
    pub fn rotations_of(&self, device: &Id16) -> u64 {
        self.eras.get(device).map_or(0, |e| e.len() as u64)
    }

    /// The enrolment K6 of `device`.
    pub fn enrol_key(&self, device: &Id16) -> Option<Vec<u8>> {
        self.get(device).map(|r| r.enrol_sign_pub.clone())
    }

    /// Every K6 of the device, oldest first, the one in force last.
    pub fn signing_keys(&self, device: &Id16) -> Vec<VerifyingKey> {
        let mut out: Vec<VerifyingKey> = self
            .eras
            .get(device)
            .into_iter()
            .flatten()
            .filter_map(|e| VerifyingKey::from_bytes(&e.sign_pub).ok())
            .collect();
        out.extend(self.signing_key(device));
        out
    }

    /// The K6 that signed the record with `seq` of the stream (`kind`,
    /// `scope`, `epoch`, `recipient`): the key of the first era whose
    /// cut-off reaches it, else the key in force.
    pub fn signing_key_at(
        &self,
        device: &Id16,
        kind: Kind,
        scope: &Id16,
        seq: u64,
        epoch: Option<u32>,
        recipient: Option<Id16>,
    ) -> Option<VerifyingKey> {
        let epoch = epoch.unwrap_or(0);
        let recipient = recipient.unwrap_or([0u8; 16]);
        for era in self.eras.get(device).into_iter().flatten() {
            if era
                .cut(kind, scope, epoch, &recipient)
                .is_some_and(|c| seq <= c)
            {
                return VerifyingKey::from_bytes(&era.sign_pub).ok();
            }
        }
        self.signing_key(device)
    }

    /// The K6 that may have signed the numbered record `seq` (a vault or
    /// folder epoch) of `device`: the key in force at that number.
    pub fn numbered_signer(
        &self,
        device: &Id16,
        kind: Kind,
        scope: &Id16,
        seq: u64,
    ) -> Vec<VerifyingKey> {
        self.signing_key_at(device, kind, scope, seq, None, None)
            .into_iter()
            .collect()
    }

    pub fn get(&self, device: &Id16) -> Option<&DeviceRecord> {
        self.devices.get(device).map(|(r, _)| r)
    }

    /// The vault epoch of the registry key `device`'s record was written
    /// under.
    pub fn epoch_of(&self, device: &Id16) -> Option<u32> {
        self.devices.get(device).map(|(_, e)| *e)
    }

    pub fn signing_key(&self, device: &Id16) -> Option<VerifyingKey> {
        if self.is_frozen(device) {
            return None;
        }
        self.get(device)?.signing_key()
    }

    pub fn kem_key(&self, device: &Id16) -> Option<EncapsKey> {
        self.get(device)?.kem_key()
    }

    pub fn name(&self, device: &Id16) -> String {
        self.get(device)
            .map(|r| r.name.clone())
            .unwrap_or_else(|| hex::encode(device))
    }

    pub fn insert(&mut self, rec: DeviceRecord, epoch: u32) {
        self.candidates
            .entry(rec.device)
            .or_default()
            .push((rec.clone(), epoch));
        self.devices.insert(rec.device, (rec, epoch));
    }
}
