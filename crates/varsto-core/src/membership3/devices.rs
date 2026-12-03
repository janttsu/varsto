// SPDX-License-Identifier: AGPL-3.0-only
//! `device` records (format 3 design, section 5): a device's name, its K6
//! signing key and its K8 KEM key, both public. The record is signed by the
//! K6 it carries. The device id is the first 16 bytes of BLAKE3 of the K6
//! the device ENROLLED with (`enrol_sign_pub`), so a device record cannot be
//! written for someone else's id, and the id stays when the keys rotate
//! (`rotation`, spec 92): the record then carries the current keys, and the
//! registry accepts them only along the chain of `device-key` records that
//! leads from the enrolment key to them.

use super::rotation::{DeviceKeyRecord, KeyEra};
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
}

#[derive(Clone, Debug)]
struct Rotation {
    seq: u64,
    hash: [u8; 32],
    body: DeviceKeyRecord,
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
        Ok(out)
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
                let here: Vec<&&Rotation> = list.iter().filter(|r| r.seq == want).collect();
                let Some(r) = here.first() else { break };
                if here.iter().any(|o| o.hash != r.hash) {
                    break;
                }
                if cut.is_some_and(|c| want > c) || r.body.prev_sign_pub != sign {
                    break;
                }
                chain.push(KeyEra {
                    sign_pub: sign.clone(),
                    kem_pub: kem.clone(),
                    cuts: r.body.cuts.clone(),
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

    pub fn get(&self, device: &Id16) -> Option<&DeviceRecord> {
        self.devices.get(device).map(|(r, _)| r)
    }

    /// The vault epoch of the registry key `device`'s record was written
    /// under.
    pub fn epoch_of(&self, device: &Id16) -> Option<u32> {
        self.devices.get(device).map(|(_, e)| *e)
    }

    pub fn signing_key(&self, device: &Id16) -> Option<VerifyingKey> {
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
