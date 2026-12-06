// SPDX-License-Identifier: AGPL-3.0-only
//! `Membership`: the membership records of one vault as one device sees
//! them, and the operations that write new ones.

use super::devices::{DeviceRecord, DeviceRegistry};
use super::epochs::{
    self, FolderEpochRecord, FolderEpochs, RemovalReport, Removed, RevocationRecord, StreamCut,
    VaultEpochRecord,
};
use super::escrow::{EscrowRecord, MissingEscrow, RecoveryKey};
use super::folders::{
    folder_id, Denied, FolderRecord, FolderRegistry, FolderState, MemberKeys, Participant,
};
use super::grants::{self, k10_of, k11_of, FolderKeys, GrantRecord, GrantedKeys, VaultGrantRecord};
use super::keys::{KeyRing, VaultKeys};
use super::requests::{fingerprint, PendingRequest, RequestRecord};
use super::store::{self, Local, Taken, Writer};
use super::trust::Trust;
use super::{derive3, Role, Stamp, VAULT_SCOPE};
use crate::crypto::{self, SecretKey, SigningKey, VerifyingKey};

/// What `rotate_keys` says when the rotation waits for a counter-signature.
pub const AWAITS_ENDORSEMENT: &str = "the rotation is published but NOT in force: until another device endorses it (`varsto device endorse-rotation` there) the OLD key stays fully in force, here and on every device; run rotate-keys again after the endorsement. In a vault whose only other device was removed nobody can endorse: the current key keeps working, and recovery is to enrol a new device and endorse from it";
use crate::kem::DecapsKey;
use crate::record::{
    Id16, KeyId, Kind, Record, RecordName, RecordsRefused, SignedRecord, StreamRef,
};
use crate::storage::Storage;
use anyhow::{anyhow, bail, Result};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// A key made for a new epoch, kept on this device before the epoch record
/// leaves it, so that an epoch whose record landed always has a holder:
/// when the process stops (or a storage fails) between the epoch record
/// and the grants, `Membership::resume_pending` finishes the epoch on the
/// next open (the key, this device's own grant, the revocations and the
/// grants that are missing). It is dropped once the epoch is complete, or
/// once another device's record holds the number.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum PendingKey {
    /// A vault epoch of `remove_devices`: K3 and what the removal names.
    Vault {
        epoch: u32,
        k3: [u8; 32],
        targets: Vec<(Id16, u64)>,
        wipe: bool,
        /// Registry-stream cut-offs captured when the removal started, so
        /// finishing the epoch later does not widen them. A list, not a
        /// map: this key is stored as JSON, which cannot key a map with a
        /// device id. `None` on a key kept by a build that did not record
        /// them.
        #[serde(default)]
        cuts: Option<Vec<(Id16, Vec<StreamCut>)>>,
    },
    /// A folder epoch of `start_folder_epoch`: K9 and the folder's K11.
    Folder {
        folder: Id16,
        epoch: u32,
        k9: [u8; 32],
        k11: [u8; 32],
    },
}

impl Drop for PendingKey {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        match self {
            PendingKey::Vault { k3, .. } => k3.zeroize(),
            PendingKey::Folder { k9, k11, .. } => {
                k9.zeroize();
                k11.zeroize();
            }
        }
    }
}

/// How the engine keeps a [`PendingKey`]: `true` to keep it, `false` to
/// drop it again.
pub type KeepKey<'a> = &'a dyn Fn(&PendingKey, bool) -> Result<()>;

/// What `start_folder_epoch` did.
#[derive(Clone, Debug)]
pub struct EpochStart {
    pub folder: Id16,
    pub epoch: u32,
    pub keys: FolderKeys,
    /// Participants that stay and were granted the new key.
    pub granted_to: Vec<Id16>,
    /// Participants that stay but have no device record with a KEM key
    /// here (members of other vaults: WP8b).
    pub pending: Vec<Id16>,
    /// Whether the new epoch was escrowed (K1 was given).
    pub escrowed: bool,
}

/// The membership state of one device of one vault.
pub struct Membership<'a> {
    pub vault: Id16,
    /// Metadata storages; the first decides put-if-absent races.
    pub storages: &'a [&'a dyn Storage],
    pub me: Id16,
    sign: &'a SigningKey,
    kem: &'a DecapsKey,
    /// The keys of a rotation made through this `Membership`
    /// (`rotate_keys`): they sign and open from then on.
    swapped: Option<(SigningKey, DecapsKey)>,
    pub vault_keys: VaultKeys,
    pub devices: DeviceRegistry,
    /// Accepted revocations by removed device.
    pub revocations: BTreeMap<Id16, RevocationRecord>,
    revoked: BTreeSet<Id16>,
    /// Vault epoch numbers with two signed records.
    pub vault_forks: BTreeMap<u32, BTreeSet<Id16>>,
    /// Folder records and the folder epochs this device could read.
    pub registry: FolderRegistry,
    /// Folder keys from grants to this device (and recovery).
    pub granted: GrantedKeys,
    /// Keys from escrow (`recover_all_folders`), kept across refreshes.
    recovered: GrantedKeys,
    /// The issuer the user kept for a folder epoch number with two records.
    pub kept: BTreeMap<(Id16, u32), Id16>,
    /// Member devices of shared folders (other people's devices) this
    /// device knows, with their keys (section 9's member rows).
    pub members: super::members::MemberRegistry,
    pub refused: RecordsRefused,
    /// The issuer the user kept for a vault epoch number with two records
    /// (`varsto device resolve-epoch`): only grants whose chain passes that
    /// record are adopted.
    pub vault_kept: BTreeMap<u32, Id16>,
    /// A revocation of this device by a device of the vault (this device
    /// cannot open the epoch record that backs it: it gets no key of it).
    pub own_revocation: Option<RevocationRecord>,
    /// The newest key wraps of every Strongroom folder.
    pub strongrooms: BTreeMap<Id16, super::strongrooms::StrongroomRecord>,
    /// Devices that stay members of a new vault epoch but get its key
    /// only later (an organization's policy locks them out for now:
    /// `grant_missing_vault_keys` seals it once they are allowed).
    pub hold_grants: BTreeSet<Id16>,
    /// Vault epoch numbers that hold a record signed by a device of the
    /// vault (in an organization, by an administrator).
    vault_signed: BTreeSet<u32>,
    /// Administrators, when this vault is an organization. `None` for a
    /// vault without one: any full device may issue an epoch. Epochs,
    /// revocations and wipes from anyone else are not adopted (spec 27).
    admins: Option<BTreeSet<Id16>>,
    lamport: u64,
    /// Where records are written (`write_through`): the storages (`None`:
    /// `storages`) and this device's own copy.
    remotes: Option<&'a [&'a dyn Storage]>,
    local: Option<Local<'a>>,
    keep_key: Option<KeepKey<'a>>,
}

impl<'a> Membership<'a> {
    /// Open with the vault keys this device holds (K3₀ up to its newest
    /// epoch) and read everything.
    pub fn open(
        vault: Id16,
        storages: &'a [&'a dyn Storage],
        sign: &'a SigningKey,
        kem: &'a DecapsKey,
        vault_keys: VaultKeys,
    ) -> Result<Membership<'a>> {
        Self::open_with(vault, storages, sign, kem, vault_keys, BTreeMap::new())
    }

    /// `open` with the vault epoch records the user kept where two devices
    /// wrote one number.
    pub fn open_with(
        vault: Id16,
        storages: &'a [&'a dyn Storage],
        sign: &'a SigningKey,
        kem: &'a DecapsKey,
        vault_keys: VaultKeys,
        vault_kept: BTreeMap<u32, Id16>,
    ) -> Result<Membership<'a>> {
        Self::open_with_admins(vault, storages, sign, kem, vault_keys, vault_kept, None)
    }

    /// `open_with`, and in an organization only epochs and revocations from
    /// `admins` are adopted. `None` is a vault without an organization.
    pub fn open_with_admins(
        vault: Id16,
        storages: &'a [&'a dyn Storage],
        sign: &'a SigningKey,
        kem: &'a DecapsKey,
        vault_keys: VaultKeys,
        vault_kept: BTreeMap<u32, Id16>,
        admins: Option<BTreeSet<Id16>>,
    ) -> Result<Membership<'a>> {
        Self::open_as(
            vault, None, storages, sign, kem, vault_keys, vault_kept, admins,
        )
    }

    /// `open_with_admins` for a device whose id is `me`. A device that
    /// rotated its keys keeps the id it enrolled with, which is no longer
    /// the hash of the K6 it signs with; `None` takes the id from the
    /// signing key (a device that never rotated).
    #[allow(clippy::too_many_arguments)]
    pub fn open_as(
        vault: Id16,
        me: Option<Id16>,
        storages: &'a [&'a dyn Storage],
        sign: &'a SigningKey,
        kem: &'a DecapsKey,
        vault_keys: VaultKeys,
        vault_kept: BTreeMap<u32, Id16>,
        admins: Option<BTreeSet<Id16>>,
    ) -> Result<Membership<'a>> {
        let mut m = Membership {
            vault,
            storages,
            me: me.unwrap_or_else(|| super::devices::device_id(&sign.public())),
            sign,
            kem,
            swapped: None,
            vault_keys,
            devices: DeviceRegistry::default(),
            revocations: BTreeMap::new(),
            revoked: BTreeSet::new(),
            vault_forks: BTreeMap::new(),
            registry: FolderRegistry::default(),
            granted: GrantedKeys::default(),
            recovered: GrantedKeys::default(),
            kept: BTreeMap::new(),
            members: Default::default(),
            refused: RecordsRefused::default(),
            vault_kept,
            own_revocation: None,
            strongrooms: BTreeMap::new(),
            hold_grants: BTreeSet::new(),
            vault_signed: BTreeSet::new(),
            admins,
            lamport: 0,
            remotes: None,
            local: None,
            keep_key: None,
        };
        m.refresh()?;
        Ok(m)
    }

    /// Write through this device's own copy (`Local`) first: records are
    /// kept there, then put on `remotes` as far as they answer, and what a
    /// storage lacks waits in the outbox (`store::flush_outbox`). Reads
    /// stay on `storages` (which should hold `local.mirror` too).
    pub fn write_through(&mut self, remotes: &'a [&'a dyn Storage], local: Local<'a>) {
        self.remotes = Some(remotes);
        self.local = Some(local);
    }

    /// Keep the keys of new epochs with `keep` before their epoch record
    /// leaves this device (`PendingKey`).
    pub fn keep_keys_with(&mut self, keep: KeepKey<'a>) {
        self.keep_key = Some(keep);
    }

    fn keep(&self, key: &PendingKey, keep: bool) -> Result<()> {
        match self.keep_key {
            Some(f) => f(key, keep),
            None => Ok(()),
        }
    }

    /// Open with one vault key (the vault words): its epoch is found on
    /// the storages and the chain of vault epoch records gives every older
    /// key down to K3₀. A key from before a removal does not open the
    /// newest records: such a device sees an old vault and gets no grant.
    pub fn join(
        vault: Id16,
        storages: &'a [&'a dyn Storage],
        sign: &'a SigningKey,
        kem: &'a DecapsKey,
        k3: SecretKey,
    ) -> Result<Membership<'a>> {
        Self::join_with(vault, storages, sign, kem, k3, None)
    }

    /// `join` for a vault that may have an organization. Epochs and
    /// revocations are adopted only from the administrators named by the
    /// manifest on `storages`. A vault with no manifest is unchanged:
    /// every full device may still write them. A joining device has no
    /// administrator list of its own, so without this a roster member's
    /// revocation would open the vault.
    pub fn join_in_vault(
        vault: Id16,
        vault_id: &crate::ids::VaultId,
        storages: &'a [&'a dyn Storage],
        sign: &'a SigningKey,
        kem: &'a DecapsKey,
        k3: SecretKey,
    ) -> Result<Membership<'a>> {
        let top = epochs::epoch_of_key(storages, vault, &k3)?;
        let (keys, _) =
            epochs::walk_vault_chain(storages, vault, top, k3.clone(), &BTreeMap::new())?;
        let admins = crate::org::admins_for_join(storages, vault_id, &keys.keys)?;
        Self::join_with(vault, storages, sign, kem, k3, admins)
    }

    fn join_with(
        vault: Id16,
        storages: &'a [&'a dyn Storage],
        sign: &'a SigningKey,
        kem: &'a DecapsKey,
        k3: SecretKey,
        admins: Option<BTreeSet<Id16>>,
    ) -> Result<Membership<'a>> {
        let top = epochs::epoch_of_key(storages, vault, &k3)?;
        let (keys, _) = epochs::walk_vault_chain(storages, vault, top, k3, &BTreeMap::new())?;
        let m = Membership::open_with_admins(
            vault,
            storages,
            sign,
            kem,
            keys,
            BTreeMap::new(),
            admins,
        )?;
        // A newer vault epoch signed by a device that may write one means
        // the key is from before a removal; junk under a higher number does not.
        if m.vault_signed.iter().any(|e| *e > top) {
            bail!("this vault key is out of date: a device was removed since (the keys changed then). Use the current vault key: pair from one of your devices, or print a new recovery kit there");
        }
        Ok(m)
    }

    fn signer(&self) -> &SigningKey {
        self.swapped.as_ref().map_or(self.sign, |(s, _)| s)
    }

    fn decaps(&self) -> &DecapsKey {
        self.swapped.as_ref().map_or(self.kem, |(_, k)| k)
    }

    fn writer(&self) -> Writer<'_> {
        Writer {
            vault: self.vault,
            storages: self.remotes.unwrap_or(self.storages),
            local: self.local,
            device: self.me,
            key: self.signer(),
        }
    }

    fn ring(&self) -> KeyRing<'_> {
        KeyRing {
            me: self.me,
            vault: &self.vault_keys,
            kem: Some(self.decaps()),
            devices: Some(&self.devices),
            folders: Some(&self.granted),
            recovery: None,
            extra: Vec::new(),
            members: Some(&self.members),
        }
    }

    fn trust(&self) -> Trust<'_> {
        Trust {
            devices: &self.devices,
            revoked: &self.revoked,
            folders: Some(&self.registry),
            members: Some(&self.members),
        }
    }

    fn next_stamp(&mut self) -> Stamp {
        self.lamport += 1;
        Stamp {
            lamport: self.lamport,
            device: self.me,
        }
    }

    fn newest_registry(&self) -> KeyId {
        KeyId::Registry(self.vault_keys.newest_epoch())
    }

    /// Whether `device` was removed from the vault.
    pub fn is_revoked(&self, device: &Id16) -> bool {
        self.revoked.contains(device)
    }

    /// Every device removed from the vault (accepted revocations).
    pub fn revoked_set(&self) -> &BTreeSet<Id16> {
        &self.revoked
    }

    /// The Lamport time the next record of this device is stamped after.
    pub fn lamport(&self) -> u64 {
        self.lamport
    }

    /// Stamp the next records after `lamport` (the engine's clock), so
    /// that a role given now holds for the ledger batches that follow.
    pub fn observe_lamport(&mut self, lamport: u64) {
        self.lamport = self.lamport.max(lamport);
    }

    /// Remove `folder` from the vault: an owner's folder record whose
    /// `removed` stamp makes every device stop syncing it.
    pub fn remove_folder(&mut self, folder: &Id16) -> Result<()> {
        let epoch = self.folder_epochs(folder).current();
        if !self.registry.is_owner(&self.me, folder, epoch) {
            bail!("this device is not an owner of the folder");
        }
        let stamp = self.next_stamp();
        let st = self
            .registry
            .get(folder)
            .ok_or_else(|| anyhow!("no folder {}", hex::encode(folder)))?;
        let rec = FolderRecord {
            id: *folder,
            name: st.name.clone(),
            settings: st.settings.clone(),
            stamp,
            creation: None,
            participants: Vec::new(),
            denied: Vec::new(),
            members: Vec::new(),
            removed: Some(stamp),
        };
        let key = self.newest_registry();
        self.writer().write(
            &self.ring(),
            &FolderRegistry::stream(*folder, self.me),
            None,
            &key,
            &rec,
        )?;
        self.refresh()
    }

    // ----- reading ---------------------------------------------------------

    /// Read every membership record again.
    pub fn refresh(&mut self) -> Result<()> {
        self.refused = RecordsRefused::default();
        self.read_devices()?;
        self.find_vault_forks()?;
        if self.adopt_vault_grants()? {
            self.read_devices()?;
        }
        self.read_vault_epochs()?;
        let devices = &self.devices;
        let trust = Trust {
            devices,
            revoked: &self.revoked,
            folders: None,
            members: None,
        };
        let ring = KeyRing::vault_only(self.me, &self.vault_keys);
        self.registry = FolderRegistry::read_with(
            self.storages,
            self.vault,
            &ring,
            &trust,
            &mut self.refused,
            &self.revoked,
        )?;
        // Member devices the owners listed in the folder records.
        let mut members = super::members::MemberRegistry::default();
        for st in self.registry.folders.values() {
            for m in st.members.values() {
                members.insert(super::members::MemberDevice {
                    device: m.device,
                    folder: st.id,
                    name: m.name.clone(),
                    k6: m.k6.clone(),
                    k8: m.k8.clone(),
                });
            }
        }
        self.members = members;
        self.read_folder_keys()?;
        // Strongroom key wraps, from owners of their folders.
        {
            let ring = KeyRing::vault_only(self.me, &self.vault_keys);
            let trust = Trust {
                devices: &self.devices,
                revoked: &self.revoked,
                folders: Some(&self.registry),
                members: None,
            };
            let mut counter = std::mem::take(&mut self.refused);
            let got = super::strongrooms::read_strongrooms(
                self.storages,
                self.vault,
                &ring,
                &trust,
                &mut counter,
            );
            self.refused = counter;
            self.strongrooms = got?;
        }
        // A Strongroom converted from a folder that is still there shares
        // its name until the old one is removed: no numbering for it.
        let apart: std::collections::BTreeSet<Id16> = self
            .strongrooms
            .values()
            .filter(|r| {
                r.converted_from.is_some_and(|old| {
                    old != r.folder && self.registry.get(&old).is_some_and(|st| !st.is_removed())
                })
            })
            .map(|r| r.folder)
            .collect();
        self.registry.dedupe_names(&apart);
        let mut lamport = self.lamport;
        for st in self.registry.folders.values() {
            lamport = lamport.max(st.max_lamport);
        }
        for (d, _) in self.devices.devices.values() {
            lamport = lamport.max(d.stamp.lamport);
        }
        self.lamport = lamport;
        Ok(())
    }

    fn read_devices(&mut self) -> Result<()> {
        let ring = KeyRing::vault_only(self.me, &self.vault_keys);
        self.devices = DeviceRegistry::read(self.storages, self.vault, &ring, &mut self.refused)?;
        if self.admins.is_some() {
            self.devices.set_endorsers(self.admins.clone());
            self.devices.rebuild(&self.revoked);
        }
        Ok(())
    }

    /// Adopt newer vault keys granted to this device. A grant counts when
    /// a trusted device signed it, its key opens a chain of epoch records
    /// that leads to the keys this device holds, and the newest record
    /// keeps this device.
    fn adopt_vault_grants(&mut self) -> Result<bool> {
        let mut counter = std::mem::take(&mut self.refused);
        let mut scratch = RecordsRefused::default();
        let rotated = self.devices.rotations_of(&self.me) > 0;
        let grants = {
            let ring = self.ring();
            let trust = Trust {
                devices: &self.devices,
                revoked: &self.revoked,
                folders: None,
                members: None,
            };
            grants::read_vault_grants(
                self.storages,
                self.vault,
                &self.me,
                &ring,
                &trust,
                if rotated { &mut scratch } else { &mut counter },
            )
        };
        self.refused = counter;
        let grants = grants?;
        let mut changed = false;
        let mut sorted: Vec<&Record<VaultGrantRecord>> = grants.iter().collect();
        sorted.sort_by_key(|g| g.body.epoch);
        // Nothing at or above a number two devices wrote, until the user
        // keeps one of them.
        let stop = self.unresolved_vault_forks().first().copied();
        for g in sorted {
            if g.body.epoch <= self.vault_keys.newest_epoch()
                || stop.is_some_and(|s| g.body.epoch >= s)
            {
                continue;
            }
            let Ok((keys, opened)) = epochs::walk_vault_chain(
                self.storages,
                self.vault,
                g.body.epoch,
                SecretKey(g.body.k3),
                &self.vault_kept,
            ) else {
                continue;
            };
            let agrees = self
                .vault_keys
                .keys
                .iter()
                .all(|(e, k)| keys.get(*e).is_none_or(|n| n.0 == k.0));
            let keeps_me = opened
                .first()
                .is_some_and(|o| o.record.members.contains(&self.me));
            // A record may skip numbers only over junk (objects no device of
            // the vault signed): one that skips a signed record (a removed
            // device's modified client writing past epochs it was not
            // given) is not followed.
            let as_kept = opened.iter().all(|o| {
                self.vault_kept
                    .get(&o.record.epoch)
                    .is_none_or(|k| *k == o.record.issuer)
                    && o.record.previous_epoch.checked_add(1).is_none_or(|start| {
                        !self.vault_signed.range(start..o.record.epoch).any(|_| true)
                    })
            });
            // In an organization only an administrator's epoch is adopted.
            let by_admin = opened
                .iter()
                .all(|o| self.issuer_may_epoch(&o.record.issuer));
            if agrees && keeps_me && as_kept && by_admin {
                for (e, k) in keys.keys {
                    self.vault_keys.keys.entry(e).or_insert(k);
                }
                changed = true;
            }
        }
        Ok(changed)
    }

    /// Check the chain of vault epoch records this device holds (every
    /// record signed by a device of the vault), find numbers with two
    /// records, and accept the revocations the epochs back.
    fn read_vault_epochs(&mut self) -> Result<()> {
        self.revoked.clear();
        self.revocations.clear();
        let (top, k3) = match self.vault_keys.newest() {
            Some((e, k)) => (e, k.clone()),
            None => bail!("no vault key"),
        };
        let (_, opened) =
            epochs::walk_vault_chain(self.storages, self.vault, top, k3, &self.vault_kept)?;
        let mut backing: BTreeMap<u32, (Id16, Vec<Id16>)> = BTreeMap::new();
        for o in &opened {
            let pks = self.devices.numbered_signer(
                &o.record.issuer,
                Kind::Epoch,
                &VAULT_SCOPE,
                u64::from(o.record.epoch),
            );
            if pks.is_empty() {
                bail!(
                    "vault epoch {} is signed by an unknown device",
                    o.record.epoch
                );
            }
            if o.envelope
                .iter()
                .any(|e| !pks.iter().any(|pk| e.verify(pk).is_ok()))
            {
                bail!(
                    "the signature of vault epoch {} does not verify",
                    o.record.epoch
                );
            }
            // A key already held (adopted when its issuer was an
            // administrator, or written here) keeps backing its revocation.
            // A new epoch from anyone else does not.
            if !self.issuer_may_epoch(&o.record.issuer)
                && !self.vault_keys.keys.contains_key(&o.record.epoch)
            {
                continue;
            }
            backing.insert(o.record.epoch, (o.record.issuer, o.record.revoked.clone()));
        }
        let devices = &self.devices;
        let found = store::numbered(
            self.storages,
            self.vault,
            Kind::Epoch,
            "vault/epochs/",
            &|d, sc, n| devices.numbered_signer(d, Kind::Epoch, sc, n),
        )?;
        let revs: Vec<Record<RevocationRecord>> = {
            let ring = KeyRing::vault_only(self.me, &self.vault_keys);
            let empty = BTreeSet::new();
            let trust = Trust {
                devices: &self.devices,
                revoked: &empty,
                folders: None,
                members: None,
            };
            store::read_all(
                self.storages,
                self.vault,
                Kind::Revocation,
                "vault/revocations/",
                &ring,
                &trust,
                &mut self.refused,
            )?
        };
        let mut revs: Vec<RevocationRecord> = revs.into_iter().map(|r| r.body).collect();
        revs.sort_by_key(|r| (r.new_epoch, r.issuer));
        self.own_revocation = None;
        for r in revs {
            let backed = backing.get(&r.new_epoch).is_some_and(|(issuer, revoked)| {
                *issuer == r.issuer && revoked.contains(&r.device)
            });
            if r.device == self.me {
                // This device gets no key of the epoch that removed it, so
                // it cannot open the record that backs its revocation: a
                // signed record of the issuer under a number above the keys
                // held here stands in for it.
                let above = r.new_epoch > top
                    && found
                        .get(&u64::from(r.new_epoch))
                        .is_some_and(|l| l.iter().any(|n| n.device == r.issuer));
                if r.issuer != self.me
                    && !self.revoked.contains(&r.issuer)
                    && self.issuer_may_epoch(&r.issuer)
                    && (backed || above)
                    && self.own_revocation.is_none()
                {
                    self.own_revocation = Some(r.clone());
                }
                continue;
            }
            if !backed || self.revoked.contains(&r.issuer) {
                continue;
            }
            self.revoked.insert(r.device);
            self.revocations.entry(r.device).or_insert(r);
        }
        self.devices.registry_cuts.clear();
        for (d, r) in &self.revocations {
            if let Some(c) = &r.registry_cuts {
                self.devices.registry_cuts.insert(*d, c.clone());
            }
        }
        // A removed device's rotations count up to the revocation's cut-off.
        self.devices.rebuild(&self.revoked);
        Ok(())
    }

    /// Vault epoch numbers held by two signed records (by different
    /// issuers, or two different records of one), found before any key is
    /// adopted.
    fn find_vault_forks(&mut self) -> Result<()> {
        let devices = &self.devices;
        let found = store::numbered(
            self.storages,
            self.vault,
            Kind::Epoch,
            "vault/epochs/",
            &|d, sc, n| devices.numbered_signer(d, Kind::Epoch, sc, n),
        )?;
        self.vault_forks.clear();
        self.vault_signed.clear();
        for (seq, list) in found {
            let list: Vec<_> = list
                .into_iter()
                .filter(|n| self.issuer_may_epoch(&n.device))
                .collect();
            if list.is_empty() {
                continue;
            }
            let Ok(e) = u32::try_from(seq) else {
                continue;
            };
            self.vault_signed.insert(e);
            if list.len() > 1 {
                let issuers: BTreeSet<Id16> = list.iter().map(|n| n.device).collect();
                self.vault_forks.insert(e, issuers.clone());
                // No choice yet: the greater issuer id counts, on every device.
                if let std::collections::btree_map::Entry::Vacant(slot) = self.vault_kept.entry(e) {
                    if let Some(winner) = epochs::preferred_issuer(issuers) {
                        slot.insert(winner);
                    }
                }
            }
        }
        Ok(())
    }

    /// Whether `issuer` may start a vault epoch or a revocation. Any full
    /// device, outside an organization.
    fn issuer_may_epoch(&self, issuer: &Id16) -> bool {
        self.admins.as_ref().is_none_or(|a| a.contains(issuer))
    }

    /// Vault epoch numbers with two records and no choice made.
    pub fn unresolved_vault_forks(&self) -> Vec<u32> {
        self.vault_forks
            .keys()
            .filter(|e| !self.vault_kept.contains_key(e))
            .copied()
            .collect()
    }

    /// `e` is the next epoch after `current` when no signed record sits
    /// strictly between them. Junk names are not in `envs`.
    fn next_signed_epoch(envs: &BTreeMap<u64, Vec<store::Numbered>>, current: u32, e: u32) -> bool {
        e > current
            && !envs
                .keys()
                .any(|s| u32::try_from(*s).is_ok_and(|n| n > current && n < e))
    }

    /// The one record that counts under an epoch number: the issuer the
    /// user kept, or, with no choice, the greater issuer id.
    fn one_epoch_record<'b>(
        owners: &[&'b store::Numbered],
        kept: Option<Id16>,
    ) -> Option<&'b store::Numbered> {
        let want = kept.or_else(|| epochs::preferred_issuer(owners.iter().map(|n| n.device)))?;
        owners.iter().copied().find(|n| n.device == want)
    }

    /// Whether `d` may grant (and start epochs) in `folder` at `epoch`.
    fn owner_at(st: &FolderState, ep: &FolderEpochs, d: &Id16, epoch: u32) -> bool {
        !ep.removed_at(d, epoch)
            && (st.role(d) == Some(Role::Owner) || ep.role_kept(d, epoch) == Some(Role::Owner))
    }

    /// Read folder epochs and grants to this device, folder by folder.
    fn read_folder_keys(&mut self) -> Result<()> {
        let mut counter = std::mem::take(&mut self.refused);
        // A device that rotated its K8 cannot open the grants sealed to the
        // old one (they are re-sealed, `rotate_keys`): those are expected,
        // not junk, so they are not counted.
        let mut scratch = RecordsRefused::default();
        let rotated = self.devices.rotations_of(&self.me) > 0;
        let grants = {
            let ring = self.ring();
            let trust = Trust {
                devices: &self.devices,
                revoked: &self.revoked,
                folders: None,
                members: None,
            };
            grants::read_folder_grants(
                self.storages,
                self.vault,
                &self.me,
                &ring,
                &trust,
                if rotated { &mut scratch } else { &mut counter },
            )
        };
        self.refused = counter;
        let grants = grants?;
        let mut by_folder: BTreeMap<Id16, Vec<Record<GrantRecord>>> = BTreeMap::new();
        for g in grants {
            by_folder.entry(g.body.folder).or_default().push(g);
        }
        self.granted = GrantedKeys::default();
        self.registry.epochs.clear();
        let folders: Vec<Id16> = self.registry.folders.keys().copied().collect();
        for folder in folders {
            let list = by_folder.remove(&folder).unwrap_or_default();
            let (ep, keys) = self.load_folder(&folder, list)?;
            self.registry.epochs.insert(folder, ep);
            if let Some(k) = keys {
                self.granted.add(k);
            }
        }
        for (_, k) in self.recovered.folders.clone() {
            self.granted.add(k);
        }
        Ok(())
    }

    /// One folder: apply its epoch records in order as far as this device
    /// holds their keys, and accept the grants whose issuer was an owner at
    /// their epoch, until nothing changes.
    fn load_folder(
        &mut self,
        folder: &Id16,
        mut list: Vec<Record<GrantRecord>>,
    ) -> Result<(FolderEpochs, Option<FolderKeys>)> {
        let Some(st) = self.registry.folders.get(folder).cloned() else {
            return Ok((FolderEpochs::default(), None));
        };
        let prefix = FolderEpochRecord::stream(*folder, [0u8; 16])
            .prefix()
            .unwrap_or_default();
        let devices = &self.devices;
        let envs = store::numbered(
            self.storages,
            self.vault,
            Kind::ShareEpoch,
            &prefix,
            &|d, sc, n| devices.numbered_signer(d, Kind::ShareEpoch, sc, n),
        )?;
        // The creator's grants first: two different K9₀ cannot both be right.
        list.sort_by_key(|g| {
            (
                g.body.epoch,
                g.body.issuer != st.creator,
                g.body.issuer,
                g.meta.seq,
            )
        });
        let mut accepted = vec![false; list.len()];
        let mut keys: Option<FolderKeys> = self.recovered.get(folder).cloned();
        let kept: BTreeMap<u32, Id16> = self
            .kept
            .iter()
            .filter(|((f, _), _)| f == folder)
            .map(|((_, e), d)| (*e, *d))
            .collect();
        let mut counter = std::mem::take(&mut self.refused);
        let result = loop {
            // (a) epoch records with the keys held so far.
            let mut ep = FolderEpochs {
                kept: kept.clone(),
                ..FolderEpochs::default()
            };
            let mut stopped = false;
            for (seq, cands) in &envs {
                let Ok(e) = u32::try_from(*seq) else { continue };
                if e == 0 {
                    continue;
                }
                let owners: Vec<&store::Numbered> = cands
                    .iter()
                    .filter(|n| Self::owner_at(&st, &ep, &n.device, e - 1))
                    .collect();
                if owners.is_empty() {
                    continue;
                }
                ep.seen.insert(e, owners.iter().map(|n| n.device).collect());
                // A number with no signed record is not an epoch (junk under
                // the name). The next signed record is the next epoch.
                if stopped {
                    continue;
                }
                // The user kept one issuer, or the greater issuer id wins.
                let Some(picked) = Self::one_epoch_record(&owners, kept.get(&e).copied()) else {
                    ep.forks
                        .insert(e, owners.iter().map(|n| n.device).collect());
                    stopped = true;
                    continue;
                };
                let Some(k9) = keys.as_ref().and_then(|k| k.epochs.get(&e)) else {
                    stopped = true;
                    continue;
                };
                match self.open_epoch_record(folder, e, k9, picked, &mut counter) {
                    Some(rec) => {
                        ep.applied.insert(e, rec);
                    }
                    None => stopped = true,
                }
            }
            // (b) grants.
            let mut changed = false;
            for (i, g) in list.iter().enumerate() {
                if accepted[i] {
                    continue;
                }
                let b = &g.body;
                let e = b.epoch;
                if ep.forks.keys().any(|f| *f <= e) {
                    continue;
                }
                let k9 = SecretKey(b.k9);
                // A device that rotated its K8 re-sealed what it holds to
                // the new one: a grant to itself from itself counts without
                // an owner's say (it can only carry keys the device held,
                // and the keys already held must agree with it).
                let resealed = b.issuer == self.me
                    && b.recipient == self.me
                    && !self.revoked.contains(&self.me)
                    && self.devices.rotations_of(&self.me) > 0;
                let ok = if resealed {
                    // Only what is already held: a self-grant never brings a
                    // key this device did not have (a thief holding a
                    // retired key could plant one).
                    keys.as_ref().is_some_and(|h| {
                        h.k11.0 == b.k11
                            && h.epochs.get(&e).is_some_and(|k| k.0 == b.k9)
                            && b.older
                                .iter()
                                .all(|(oe, ok9)| h.epochs.get(oe).is_some_and(|k| k.0 == *ok9))
                    })
                } else if e == 0 {
                    Self::owner_at(&st, &ep, &b.issuer, 0)
                } else if ep.applied.contains_key(&e) {
                    Self::owner_at(&st, &ep, &b.issuer, e)
                        && keys
                            .as_ref()
                            .and_then(|k| k.epochs.get(&e))
                            .is_some_and(|held| held.0 == b.k9)
                } else if Self::next_signed_epoch(&envs, ep.current(), e) {
                    // The epoch record is not applied yet: the grant's key
                    // must open the one record of an owner under e. The
                    // number may skip names that hold no signed record.
                    let issuer_ok = Self::owner_at(&st, &ep, &b.issuer, e - 1)
                        || ep.seen.get(&e).is_some_and(|s| s.contains(&b.issuer));
                    let one = envs.get(&u64::from(e)).and_then(|c| {
                        let owners: Vec<&store::Numbered> = c
                            .iter()
                            .filter(|n| Self::owner_at(&st, &ep, &n.device, e - 1))
                            .collect();
                        Self::one_epoch_record(&owners, kept.get(&e).copied())
                    });
                    issuer_ok
                        && one.is_some_and(|n| {
                            self.open_epoch_record(folder, e, &k9, n, &mut counter)
                                .is_some()
                        })
                } else {
                    false
                };
                if !ok {
                    continue;
                }
                let mut gk = FolderKeys {
                    folder: *folder,
                    epochs: BTreeMap::from([(e, k9)]),
                    k11: SecretKey(b.k11),
                };
                for (oe, ok9) in &b.older {
                    gk.epochs.insert(*oe, SecretKey(*ok9));
                }
                // K11 must come from K9₀ when the grant carries K9₀.
                if let Some(k0) = gk.epochs.get(&0) {
                    if k11_of(folder, k0).0 != gk.k11.0 {
                        continue;
                    }
                }
                let fits = match &mut keys {
                    None => {
                        keys = Some(gk);
                        true
                    }
                    Some(have) => {
                        let agree = have.k11.0 == gk.k11.0
                            && gk
                                .epochs
                                .iter()
                                .all(|(e, k)| have.epochs.get(e).is_none_or(|h| h.0 == k.0));
                        agree && have.merge(&gk)
                    }
                };
                if fits {
                    accepted[i] = true;
                    changed = true;
                }
            }
            if !changed {
                break (ep, keys);
            }
        };
        self.refused = counter;
        Ok(result)
    }

    /// Accept a folder epoch record with the key K9ₑ.
    fn open_epoch_record(
        &self,
        folder: &Id16,
        epoch: u32,
        k9: &SecretKey,
        n: &store::Numbered,
        counter: &mut RecordsRefused,
    ) -> Option<FolderEpochRecord> {
        let mut ring = KeyRing::vault_only(self.me, &self.vault_keys);
        ring.extra.push((
            KeyId::Meta {
                folder: *folder,
                epoch,
            },
            k10_of(folder, k9),
        ));
        let trust = Trust {
            devices: &self.devices,
            revoked: &self.revoked,
            folders: None,
            members: None,
        };
        store::accept_numbered::<FolderEpochRecord>(self.vault, &ring, &trust, n, counter)
            .map(|r| r.body)
    }

    /// The role of `device` in `folder` at folder epoch `epoch`.
    pub fn role(&self, device: &Id16, folder: &Id16, epoch: u32) -> Option<Role> {
        self.registry.role(device, folder, epoch)
    }

    /// Folder keys this device holds (from grants and recovery).
    pub fn read_my_grants(&self) -> &GrantedKeys {
        &self.granted
    }

    /// `RecordKeys` of this device: registry, ledger and epoch keys of
    /// every vault epoch held, `meta:` and `share-ledger:` keys of the
    /// folder epochs held, its K8.
    pub fn record_keys(&self) -> KeyRing<'_> {
        self.ring()
    }

    /// `RecordTrust` of this device.
    pub fn record_trust(&self) -> Trust<'_> {
        self.trust()
    }

    /// The epochs of `folder` as this device sees them.
    pub fn folder_epochs(&self, folder: &Id16) -> FolderEpochs {
        self.registry
            .epochs
            .get(folder)
            .cloned()
            .unwrap_or_default()
    }

    // ----- writing ---------------------------------------------------------

    /// Publish this device's record (name, K6, K8) under the newest
    /// registry key.
    pub fn enrol(&mut self, name: &str) -> Result<()> {
        self.enrol_with(name, None)
    }

    /// `enrol` with the device's system and version in its record.
    pub fn enrol_with(
        &mut self,
        name: &str,
        details: Option<super::devices::DeviceDetails>,
    ) -> Result<()> {
        let stamp = self.next_stamp();
        // The key the device enrolled with names it for good.
        let enrol_sign_pub = self
            .devices
            .enrol_key(&self.me)
            .unwrap_or_else(|| self.signer().public().to_bytes());
        let rec = DeviceRecord {
            device: self.me,
            name: name.to_string(),
            sign_pub: self.signer().public().to_bytes(),
            kem_pub: self.decaps().public().to_bytes(),
            enrol_sign_pub,
            stamp,
            details,
        };
        let key = self.newest_registry();
        self.writer().write(
            &self.ring(),
            &DeviceRecord::stream(self.me),
            None,
            &key,
            &rec,
        )?;
        self.read_devices()
    }

    /// Replace this device's K6 and K8 (spec 92). Writes the `device-key`
    /// record (signed by the new K6, and inside by the old one, with the
    /// cut-offs of every stream the old key wrote), publishes the device
    /// record again under the new K6, and re-seals every folder key this
    /// device holds to the new K8 (a grant to itself). From here on this
    /// `Membership` signs and opens with the new keys.
    ///
    /// Refused for a removed device, and for one that is not enrolled. The
    /// caller persists the new keys (the engine keeps them as pending first).
    pub fn rotate_keys(&mut self, new_sign: &SigningKey, new_kem: &DecapsKey) -> Result<()> {
        if self.own_revocation.is_some() || self.revoked.contains(&self.me) {
            bail!("this device was removed from the vault: it cannot rotate its keys");
        }
        let Some(current) = self.devices.get(&self.me).cloned() else {
            bail!("this device has no device record: enrol it before rotating its keys");
        };
        let me = self.me;
        let already = self
            .devices
            .signing_key(&me)
            .is_some_and(|k| k.to_bytes() == new_sign.public().to_bytes());
        let held = self.granted.clone();
        // What this device holds now is what a self-grant may carry: keep it
        // as held across the refreshes below (the old K8 stops opening the
        // grants sealed to it).
        for k in held.folders.values() {
            self.recovered.add(k.clone());
        }
        let rotation = self.devices.rotations_of(&me) + 1;
        let new_pub = new_sign.public().to_bytes();
        let published = self
            .devices
            .visible_rotations(&me, rotation)
            .iter()
            .any(|(_, k)| *k == new_pub);
        if !already && !published {
            let (cuts, tips) = {
                let devices = &self.devices;
                let all = devices.signing_keys(&me);
                super::rotation::all_stream_cuts(
                    self.storages,
                    &self.vault,
                    me,
                    &|n| devices.signing_key_at(&me, n.kind, &n.scope, n.seq, n.epoch, n.recipient),
                    &all,
                )?
            };
            let stamp = self.next_stamp();
            let body = super::rotation::DeviceKeyRecord::signed(
                &self.vault,
                me,
                rotation,
                self.signer(),
                &new_sign.public(),
                &new_kem.public(),
                cuts,
                tips,
                stamp,
            );
            let key = self.newest_registry();
            // The envelope is signed by the NEW key; the old one signed inside.
            Writer {
                vault: self.vault,
                storages: self.remotes.unwrap_or(self.storages),
                local: self.local,
                device: me,
                key: new_sign,
            }
            .write(
                &self.ring(),
                &super::rotation::DeviceKeyRecord::stream(me),
                Some(rotation),
                &key,
                &body,
            )?;
        }
        self.read_devices()?;
        if self.devices.signing_key(&me).map(|k| k.to_bytes()) != Some(new_pub.clone()) {
            if self.devices.endorsement_required(&me, &self.revoked) {
                bail!("{AWAITS_ENDORSEMENT}");
            }
            bail!("the rotation record was not accepted: the registry still names the old key");
        }
        self.swapped = Some((
            SigningKey::from_bytes(&new_sign.to_bytes())?,
            DecapsKey::from_bytes(&new_kem.to_bytes())?,
        ));
        self.enrol_with(&current.name, current.details.clone())?;
        // Re-seal what this device holds to the new K8.
        for (folder, keys) in &held.folders {
            let Some((epoch, _)) = keys.newest() else {
                continue;
            };
            let Some(role) = self.registry.role(&me, folder, epoch) else {
                continue;
            };
            self.write_grant(keys, epoch, me, role)?;
        }
        self.refresh()?;
        for (folder, keys) in &held.folders {
            if let (Some(want), Some(have)) = (keys.newest(), self.granted.get(folder)) {
                if !have.holds(want.0) {
                    bail!(
                        "the folder keys of {} were not re-sealed to the new K8",
                        hex::encode(folder)
                    );
                }
            }
        }
        Ok(())
    }

    /// Counter-sign the pending rotation of another device: this device
    /// vouches that the `device-key` record naming a new K6 whose BLAKE3
    /// hash starts with `key_fingerprint` (hex, as `device keys` prints it)
    /// is the real one. Without a fingerprint the rotation must be the only
    /// one visible. Returns the fingerprint endorsed.
    pub fn endorse_rotation(
        &mut self,
        device: &Id16,
        key_fingerprint: Option<&str>,
    ) -> Result<String> {
        if *device == self.me {
            bail!("a device cannot endorse its own rotation");
        }
        if self.revoked.contains(&self.me) || self.own_revocation.is_some() {
            bail!("this device was removed from the vault");
        }
        if !self.issuer_may_epoch(&self.me) {
            bail!("only an administrator of the organization may endorse a rotation");
        }
        let number = self.devices.rotations_of(device) + 1;
        let found: Vec<([u8; 32], Vec<u8>)> = self
            .devices
            .visible_rotations(device, number)
            .into_iter()
            .filter(|(_, k)| {
                key_fingerprint.is_none_or(|f| {
                    hex::encode(&crypto::hash(k)[..8]).starts_with(&f.to_ascii_lowercase())
                })
            })
            .collect();
        let [(hash, k)] = found.as_slice() else {
            bail!(
                "{} pending rotations of this device match (new keys: {}): name the new key by its fingerprint",
                found.len(),
                found
                    .iter()
                    .map(|(_, k)| hex::encode(&crypto::hash(k)[..8]))
                    .collect::<Vec<_>>()
                    .join(", ")
            );
        };
        let key = self.newest_registry();
        let body = super::rotation::EndorseRecord {
            device: *device,
            rotation: number,
            hash: *hash,
        };
        self.writer().write(
            &self.ring(),
            &super::rotation::EndorseRecord::stream(self.me),
            None,
            &key,
            &body,
        )?;
        self.read_devices()?;
        Ok(hex::encode(&crypto::hash(k)[..8]))
    }

    fn write_folder_record(
        &mut self,
        folder: &Id16,
        creation: Option<[u8; 16]>,
        name: Option<(String, BTreeMap<String, String>)>,
        participants: Vec<Participant>,
        denied: Vec<Denied>,
    ) -> Result<()> {
        self.write_folder_record_with(folder, creation, name, participants, denied, Vec::new())
    }

    fn write_folder_record_with(
        &mut self,
        folder: &Id16,
        creation: Option<[u8; 16]>,
        name: Option<(String, BTreeMap<String, String>)>,
        participants: Vec<Participant>,
        denied: Vec<Denied>,
        members: Vec<MemberKeys>,
    ) -> Result<()> {
        let stamp = self.next_stamp();
        let (name, mut settings) = match name {
            Some(n) => n,
            None => {
                let st = self
                    .registry
                    .get(folder)
                    .ok_or_else(|| anyhow!("no folder {}", hex::encode(folder)))?;
                (st.name.clone(), st.settings.clone())
            }
        };
        if creation.is_some() {
            // Which of two folders made under one name keeps it.
            settings
                .entry(super::folders::CREATED_SETTING.to_string())
                .or_insert_with(|| crate::util::now_utc().to_string());
        }
        let rec = FolderRecord {
            id: *folder,
            name,
            settings,
            stamp,
            creation,
            participants,
            denied,
            members,
            removed: None,
        };
        let key = self.newest_registry();
        self.writer().write(
            &self.ring(),
            &FolderRegistry::stream(*folder, self.me),
            None,
            &key,
            &rec,
        )?;
        Ok(())
    }

    /// Create a folder: its first folder record (this device the owner),
    /// a random K9₀ granted to this device, and an escrow when K1 is given.
    pub fn create_folder(
        &mut self,
        name: &str,
        settings: BTreeMap<String, String>,
        k1: Option<&RecoveryKey>,
    ) -> Result<Id16> {
        let mut nonce = [0u8; 16];
        rand::rngs::OsRng.fill_bytes(&mut nonce);
        let folder = folder_id(&self.me, &nonce);
        let stamp = Stamp {
            lamport: self.lamport + 1,
            device: self.me,
        };
        let me = Participant {
            device: self.me,
            role: Role::Owner,
            stamp,
        };
        self.write_folder_record(
            &folder,
            Some(nonce),
            Some((name.to_string(), settings)),
            vec![me],
            Vec::new(),
        )?;
        let keys = FolderKeys::new_folder(folder, SecretKey::random());
        self.write_grant(&keys, 0, self.me, Role::Owner)?;
        if let Some(k1) = k1 {
            self.write_escrow(&keys, 0, k1)?;
        }
        self.refresh()?;
        Ok(folder)
    }

    /// Create a Strongroom folder: its first folder record (this device the
    /// owner, `others` taking part with their roles) and its key wraps. Its
    /// key K13 is never granted or escrowed here; the folder id comes from
    /// the key (`strongrooms::creation_nonce`), so the caller knows it
    /// before (`strongroom_folder_id`).
    pub fn create_strongroom(
        &mut self,
        name: &str,
        k13: &SecretKey,
        mut record: super::strongrooms::StrongroomRecord,
        others: &[(Id16, Role)],
    ) -> Result<Id16> {
        let nonce = super::strongrooms::creation_nonce(k13);
        let folder = folder_id(&self.me, &nonce);
        let stamp = Stamp {
            lamport: self.lamport + 1,
            device: self.me,
        };
        let mut participants = vec![Participant {
            device: self.me,
            role: Role::Owner,
            stamp,
        }];
        for (d, r) in others {
            if *d != self.me {
                participants.push(Participant {
                    device: *d,
                    role: *r,
                    stamp,
                });
            }
        }
        self.write_folder_record(
            &folder,
            Some(nonce),
            Some((name.to_string(), BTreeMap::new())),
            participants,
            Vec::new(),
        )?;
        self.refresh()?;
        record.folder = folder;
        self.write_strongroom(record)?;
        Ok(folder)
    }

    /// The id a Strongroom with key `k13` created by this device gets.
    pub fn strongroom_folder_id(&self, k13: &SecretKey) -> Id16 {
        folder_id(&self.me, &super::strongrooms::creation_nonce(k13))
    }

    /// Publish a Strongroom's key wraps (a new list of enrolled keys). Only
    /// an owner of the folder may.
    pub fn write_strongroom(
        &mut self,
        mut record: super::strongrooms::StrongroomRecord,
    ) -> Result<()> {
        let folder = record.folder;
        let epoch = self.folder_epochs(&folder).current();
        if !self.registry.is_owner(&self.me, &folder, epoch) {
            bail!("this device is not an owner of the folder");
        }
        record.stamp = self.next_stamp();
        let key = self.newest_registry();
        self.writer().write(
            &self.ring(),
            &super::strongrooms::StrongroomRecord::stream(folder, self.me),
            None,
            &key,
            &record,
        )?;
        self.refresh()
    }

    pub(super) fn write_grant(
        &mut self,
        keys: &FolderKeys,
        epoch: u32,
        recipient: Id16,
        role: Role,
    ) -> Result<()> {
        let k9 = keys
            .epochs
            .get(&epoch)
            .ok_or_else(|| anyhow!("folder epoch {epoch} is not held here"))?;
        let older = keys.epochs.range(..epoch).map(|(e, k)| (*e, k.0)).collect();
        // A member device of another vault cannot read the registry: its
        // grant carries the folder's participants with their keys, under a
        // stamp of its own (the newest directory counts).
        let directory = if self.devices.get(&recipient).is_none() {
            let stamp = self.next_stamp();
            self.directory(&keys.folder).map(|mut d| {
                d.stamp = stamp;
                d
            })
        } else {
            None
        };
        let body = GrantRecord {
            folder: keys.folder,
            epoch,
            recipient,
            issuer: self.me,
            role,
            k9: k9.0,
            k11: keys.k11.0,
            older,
            directory,
        };
        if self.devices.kem_key(&recipient).is_none()
            && !self.members.members.values().any(|m| m.device == recipient)
        {
            bail!(
                "device {} has no KEM key in its device record",
                hex::encode(recipient)
            );
        }
        self.writer().write(
            &self.ring(),
            &body.stream(),
            None,
            &KeyId::Kem(recipient),
            &body,
        )?;
        Ok(())
    }

    /// The participants of `folder` as a member device learns them (its
    /// grants carry this, section 77.6 "As built"): every device the folder
    /// records name, with its keys, its role history and, once removed from
    /// the vault or the folder, its ledger cut-off.
    pub fn directory(&self, folder: &Id16) -> Option<super::grants::Directory> {
        use super::grants::{Directory, DirectoryEntry, MAX_HISTORY};
        let st = self.registry.get(folder)?;
        let ep = self.folder_epochs(folder);
        let mut cutoffs: BTreeMap<Id16, u64> = BTreeMap::new();
        for r in ep.applied.values() {
            for x in &r.removed {
                cutoffs.insert(x.device, x.cutoff);
            }
        }
        for (d, r) in &self.revocations {
            cutoffs.insert(*d, r.cutoff_seq);
        }
        let mut entries = Vec::new();
        for (device, hist) in &st.history {
            let (name, k6, k8, full) = if let Some(rec) = self.devices.get(device) {
                (
                    rec.name.clone(),
                    rec.sign_pub.clone(),
                    rec.kem_pub.clone(),
                    true,
                )
            } else if let Some(m) = st.members.get(device) {
                (m.name.clone(), m.k6.clone(), m.k8.clone(), false)
            } else {
                continue;
            };
            let mut history = hist.clone();
            if self.revoked.contains(device) {
                history.push((
                    Stamp {
                        lamport: self.lamport + 1,
                        device: self.me,
                    },
                    None,
                ));
            }
            if history.len() > MAX_HISTORY {
                history.drain(..history.len() - MAX_HISTORY);
            }
            entries.push(DirectoryEntry {
                device: *device,
                name,
                k6,
                k8,
                full,
                history,
                cutoff: cutoffs.get(device).copied(),
            });
        }
        Some(Directory {
            stamp: Stamp {
                lamport: self.lamport + 1,
                device: self.me,
            },
            name: st.name.clone(),
            creator: st.creator,
            entries,
        })
    }

    /// Write the member devices of `folder` new grants of its current
    /// epoch (with the directory as it is now), after its participants or
    /// their roles changed. Nothing for a folder without members, or when
    /// this device is not an owner holding the current key.
    pub fn refresh_member_grants(&mut self, folder: &Id16) -> Result<()> {
        let epoch = self.folder_epochs(folder).current();
        if !self.registry.is_owner(&self.me, folder, epoch) {
            return Ok(());
        }
        let Some(keys) = self.granted.get(folder).cloned().filter(|k| k.holds(epoch)) else {
            return Ok(());
        };
        let Some(st) = self.registry.get(folder).cloned() else {
            return Ok(());
        };
        let ep = self.folder_epochs(folder);
        for p in st.participants() {
            if self.devices.get(&p.device).is_some()
                || !st.members.contains_key(&p.device)
                || ep.removed_at(&p.device, epoch)
            {
                continue;
            }
            self.write_grant(&keys, epoch, p.device, p.role)?;
        }
        Ok(())
    }

    /// Grant `folder`'s key of `epoch` (and every older one held) to
    /// `recipient`. Only an owner of the folder at that epoch may; readers
    /// refuse a grant from anyone else.
    pub fn issue_grant(
        &mut self,
        folder: &Id16,
        epoch: u32,
        recipient: &Id16,
        role: Role,
    ) -> Result<()> {
        if !self.registry.is_owner(&self.me, folder, epoch) {
            bail!("this device is not an owner of the folder");
        }
        let keys = self
            .granted
            .get(folder)
            .cloned()
            .ok_or_else(|| anyhow!("this device holds no key of the folder"))?;
        self.write_grant(&keys, epoch, *recipient, role)
    }

    /// Ask for `folder` (a device that holds K3 but not the folder).
    pub fn request_folder(&mut self, folder: &Id16, role_wanted: Role) -> Result<()> {
        let name = self.devices.name(&self.me);
        let body = RequestRecord {
            device: self.me,
            name,
            kem_pub: self.decaps().public().to_bytes(),
            role_wanted,
        };
        let key = self.newest_registry();
        self.writer().write(
            &self.ring(),
            &RequestRecord::stream(*folder, self.me),
            None,
            &key,
            &body,
        )?;
        Ok(())
    }

    /// Read every request of every folder once (a storage that keeps a
    /// local copy of what is read, the engine's mirror, then answers
    /// `list_requests` without the storages). Returns how many were read.
    pub fn read_all_requests(&self) -> Result<usize> {
        let ring = self.ring();
        let trust = self.trust();
        let mut counter = RecordsRefused::default();
        let r: Vec<Record<RequestRecord>> = store::read_all(
            self.storages,
            self.vault,
            Kind::Request,
            "vault/requests/",
            &ring,
            &trust,
            &mut counter,
        )?;
        Ok(r.len())
    }

    /// Requests for `folder` that are not answered: the requester is a
    /// device of the vault whose device record carries the request's K8,
    /// neither a participant nor denied.
    pub fn list_requests(&mut self, folder: &Id16) -> Result<Vec<PendingRequest>> {
        let prefix = format!("vault/requests/{}/", hex::encode(folder));
        let recs: Vec<Record<RequestRecord>> = {
            let ring = self.ring();
            let trust = self.trust();
            let mut counter = RecordsRefused::default();
            let r = store::read_all(
                self.storages,
                self.vault,
                Kind::Request,
                &prefix,
                &ring,
                &trust,
                &mut counter,
            )?;
            for (k, v) in counter.by_kind {
                *self.refused.by_kind.entry(k).or_insert(0) += v;
            }
            r
        };
        let st = self.registry.get(folder);
        let mut newest: BTreeMap<Id16, Record<RequestRecord>> = BTreeMap::new();
        for r in recs {
            if r.meta.scope != *folder {
                continue;
            }
            match newest.get(&r.body.device) {
                Some(o) if o.meta.seq >= r.meta.seq => {}
                _ => {
                    newest.insert(r.body.device, r);
                }
            }
        }
        let mut out = Vec::new();
        for (device, r) in newest {
            let Some(dev) = self.devices.get(&device) else {
                continue;
            };
            if dev.kem_pub != r.body.kem_pub {
                continue;
            }
            if st.is_some_and(|s| s.entries.contains_key(&device)) {
                continue;
            }
            out.push(PendingRequest {
                folder: *folder,
                device,
                name: dev.name.clone(),
                role_wanted: r.body.role_wanted,
                fingerprint: fingerprint(&dev.sign_pub, &dev.kem_pub),
            });
        }
        Ok(out)
    }

    /// Share `folder` with another person's device (section 6: its `vsr1`
    /// request code gave its name, K6 and K8 public keys): a folder record
    /// that lists the member's keys and its role, then a grant of the
    /// current epoch (and every older one) sealed to its K8. Every device
    /// of this vault learns the member's keys from the folder record and
    /// takes what it writes by section 9's member rows; the member reads
    /// its grant from the storage it was given. A member is an editor or a
    /// viewer, never an owner.
    pub fn add_member(
        &mut self,
        folder: &Id16,
        name: &str,
        k6_public: &[u8],
        k8_public: &[u8],
        role: Role,
    ) -> Result<Id16> {
        let epoch = self.folder_epochs(folder).current();
        if !self.registry.is_owner(&self.me, folder, epoch) {
            bail!("this device is not an owner of the folder");
        }
        if role == Role::Owner {
            bail!("a device of another vault can be an editor or a viewer, not an owner");
        }
        if name.len() > super::MAX_NAME {
            bail!("device name longer than {} bytes", super::MAX_NAME);
        }
        let sign_pub = VerifyingKey::from_bytes(k6_public)?;
        crate::kem::EncapsKey::from_bytes(k8_public)?;
        let device = super::devices::device_id(&sign_pub);
        if self.devices.get(&device).is_some() {
            bail!("that device belongs to this vault: approve its request instead");
        }
        let stamp = Stamp {
            lamport: self.lamport + 1,
            device: self.me,
        };
        self.write_folder_record_with(
            folder,
            None,
            None,
            vec![Participant {
                device,
                role,
                stamp,
            }],
            Vec::new(),
            vec![MemberKeys {
                device,
                name: name.to_string(),
                k6: k6_public.to_vec(),
                k8: k8_public.to_vec(),
                stamp,
            }],
        )?;
        self.refresh()?;
        self.issue_grant(folder, epoch, &device, role)?;
        self.refresh()?;
        // The other members learn the new one (and its keys).
        self.refresh_member_grants(folder)?;
        self.refresh()?;
        Ok(device)
    }

    /// Approve `device` for `folder` with `role`: a folder record that
    /// lists it and a grant of the current epoch (and every older one).
    /// One owner's approval suffices.
    pub fn approve(&mut self, folder: &Id16, device: &Id16, role: Role) -> Result<()> {
        let epoch = self.folder_epochs(folder).current();
        if !self.registry.is_owner(&self.me, folder, epoch) {
            bail!("this device is not an owner of the folder");
        }
        let stamp = Stamp {
            lamport: self.lamport + 1,
            device: self.me,
        };
        self.write_folder_record(
            folder,
            None,
            None,
            vec![Participant {
                device: *device,
                role,
                stamp,
            }],
            Vec::new(),
        )?;
        self.issue_grant(folder, epoch, device, role)?;
        self.refresh()?;
        // Member devices of the folder learn the change (a new own device,
        // or a member's new role).
        self.refresh_member_grants(folder)?;
        self.refresh()
    }

    /// Pairing (section 6): the person at this device ticked `folders` for
    /// a device that is joining right now. Its own device record comes
    /// only after it joined, so the keys of its hello (`pair::v3::Joiner`)
    /// stand in for it while the grants are sealed to its K8: for every
    /// folder a folder record that lists it with `role` and a grant of the
    /// current epoch. Needs an owner of every folder; nothing is written
    /// unless this device is an owner of all of them.
    pub fn grant_to_joiner(
        &mut self,
        name: &str,
        k6_public: &[u8],
        k8_public: &[u8],
        folders: &[Id16],
        role: Role,
    ) -> Result<Id16> {
        let sign_pub = VerifyingKey::from_bytes(k6_public)?;
        crate::kem::EncapsKey::from_bytes(k8_public)?;
        let device = super::devices::device_id(&sign_pub);
        for f in folders {
            let epoch = self.folder_epochs(f).current();
            if !self.registry.is_owner(&self.me, f, epoch) {
                bail!("this device is not an owner of the folder");
            }
        }
        if self.devices.get(&device).is_none() {
            let stamp = self.next_stamp();
            self.devices.insert(
                DeviceRecord {
                    device,
                    name: name.to_string(),
                    sign_pub: k6_public.to_vec(),
                    kem_pub: k8_public.to_vec(),
                    enrol_sign_pub: k6_public.to_vec(),
                    stamp,
                    details: None,
                },
                self.vault_keys.newest_epoch(),
            );
        }
        for f in folders {
            let epoch = self.folder_epochs(f).current();
            let stamp = self.next_stamp();
            self.write_folder_record(
                f,
                None,
                None,
                vec![Participant {
                    device,
                    role,
                    stamp,
                }],
                Vec::new(),
            )?;
            self.issue_grant(f, epoch, &device, role)?;
        }
        self.refresh()?;
        for f in folders {
            self.refresh_member_grants(f)?;
        }
        self.refresh()?;
        Ok(device)
    }

    /// Deny `device` (a `denied` entry; it is no longer listed as pending).
    pub fn deny(&mut self, folder: &Id16, device: &Id16) -> Result<()> {
        let epoch = self.folder_epochs(folder).current();
        if !self.registry.is_owner(&self.me, folder, epoch) {
            bail!("this device is not an owner of the folder");
        }
        let stamp = Stamp {
            lamport: self.lamport + 1,
            device: self.me,
        };
        self.write_folder_record(
            folder,
            None,
            None,
            Vec::new(),
            vec![Denied {
                device: *device,
                stamp,
            }],
        )?;
        self.refresh()?;
        self.refresh_member_grants(folder)?;
        self.refresh()
    }

    /// Start folder epoch e+1 of `folder`: a random K9, the epoch record
    /// (put-if-absent at the number), `denied` entries for the removed
    /// devices, grants to every participant that stays, and an escrow when
    /// K1 is given. Returns the new keys.
    pub fn start_folder_epoch(
        &mut self,
        folder: &Id16,
        remove: &[Removed],
        k1: Option<&RecoveryKey>,
    ) -> Result<EpochStart> {
        self.start_folder_epoch_at(folder, remove, k1, 0)
    }

    fn start_folder_epoch_at(
        &mut self,
        folder: &Id16,
        remove: &[Removed],
        k1: Option<&RecoveryKey>,
        attempt: u8,
    ) -> Result<EpochStart> {
        let ep = self.folder_epochs(folder);
        if let Some(e) = ep.unresolved().first() {
            bail!("two owners started folder epoch {e} at once; keep one first");
        }
        let current = ep.current();
        if ep.newest_seen() > current {
            bail!("another owner started a newer epoch of this folder; sync, then try again");
        }
        if !self.registry.is_owner(&self.me, folder, current) {
            bail!("this device is not an owner of the folder");
        }
        if remove.iter().any(|r| r.device == self.me) {
            bail!("a device cannot remove itself from a folder");
        }
        let mut keys = self
            .granted
            .get(folder)
            .cloned()
            .filter(|k| k.holds(current))
            .ok_or_else(|| anyhow!("this device does not hold the folder's current key"))?;
        let st = self
            .registry
            .get(folder)
            .cloned()
            .ok_or_else(|| anyhow!("no folder {}", hex::encode(folder)))?;
        // A device removed from the vault that still takes part (its
        // remover could not re-key this folder) is removed here as well,
        // with its revocation's cut-off: the epoch record and the denied
        // entries say so, and member devices learn it from them.
        let mut remove = remove.to_vec();
        for p in st.participants() {
            if self.revoked.contains(&p.device)
                && !ep.removed_at(&p.device, current)
                && !remove.iter().any(|r| r.device == p.device)
            {
                remove.push(Removed {
                    device: p.device,
                    cutoff: self.revocations.get(&p.device).map_or(0, |r| r.cutoff_seq),
                });
            }
        }
        let gone: BTreeSet<Id16> = remove.iter().map(|r| r.device).collect();
        let stay: Vec<Participant> = st
            .participants()
            .into_iter()
            .filter(|p| {
                !gone.contains(&p.device)
                    && !self.revoked.contains(&p.device)
                    && !ep.removed_at(&p.device, current)
            })
            .collect();
        let me = self.me;
        let prefix = FolderEpochRecord::stream(*folder, [0u8; 16])
            .prefix()
            .unwrap_or_default();
        // Junk under the next number (anyone with the storage credentials
        // can write it) is skipped, not waited for. A seq that does not
        // fit in an epoch does not count, so it cannot block the removal
        // or overflow the next number.
        let listed = epochs::highest_listed(self.storages, &prefix, Kind::ShareEpoch)?;
        let e = listed
            .max(current)
            .checked_add(1)
            .ok_or_else(|| anyhow!("no folder epoch number is left"))?;
        let k9 = SecretKey::random();
        let body = FolderEpochRecord {
            folder: *folder,
            epoch: e,
            issuer: self.me,
            participants: stay.clone(),
            removed: remove.to_vec(),
        };
        // Keys first: K9 is kept on this device before the epoch record
        // leaves it, so an epoch whose record landed always has a holder.
        let pending_key = PendingKey::Folder {
            folder: *folder,
            epoch: e,
            k9: k9.0,
            k11: keys.k11.0,
        };
        self.keep(&pending_key, true)?;
        let written = {
            let mut ring = self.ring();
            ring.extra.push((
                KeyId::Meta {
                    folder: *folder,
                    epoch: e,
                },
                k10_of(folder, &k9),
            ));
            self.writer().write(
                &ring,
                &FolderEpochRecord::stream(*folder, self.me),
                Some(u64::from(e)),
                &KeyId::Meta {
                    folder: *folder,
                    epoch: e,
                },
                &body,
            )
        };
        if let Err(err) = written {
            // Another owner holds the number: this key never counts. Any
            // other failure leaves it kept (the record may have landed).
            if err.downcast_ref::<Taken>().is_some() {
                let _ = self.keep(&pending_key, false);
                self.refresh()?;
                let now = self.folder_epochs(folder).current();
                if attempt < 3 && now > current {
                    return self.start_folder_epoch_at(folder, &remove, k1, attempt + 1);
                }
            }
            return Err(err);
        }
        keys.epochs.insert(e, k9);
        self.granted.add(keys.clone());
        let stamp = Stamp {
            lamport: self.lamport + 1,
            device: self.me,
        };
        let denied: Vec<Denied> = remove
            .iter()
            .map(|r| Denied {
                device: r.device,
                stamp,
            })
            .collect();
        let (mut granted_to, mut pending) = (Vec::new(), Vec::new());
        let mut members = Vec::new();
        // This device's own grant before anything else.
        if let Some(p) = stay.iter().find(|p| p.device == me) {
            self.write_grant(&keys, e, p.device, p.role)?;
            granted_to.push(p.device);
        }
        if !denied.is_empty() {
            self.write_folder_record(folder, None, None, Vec::new(), denied)?;
        }
        for p in stay.iter().filter(|p| p.device != me) {
            if self.devices.kem_key(&p.device).is_some() {
                self.write_grant(&keys, e, p.device, p.role)?;
                granted_to.push(p.device);
            } else if st.members.contains_key(&p.device) {
                // Member devices next, once the new epoch is read here:
                // their directory names who was removed.
                members.push(p.device);
            } else {
                pending.push(p.device);
            }
        }
        let escrowed = match k1 {
            Some(k1) => {
                self.write_escrow(&keys, e, k1)?;
                true
            }
            None => false,
        };
        self.refresh()?;
        if !members.is_empty() {
            self.refresh_member_grants(folder)?;
            granted_to.extend(members);
            self.refresh()?;
        }
        // The epoch is complete: its grants hold the key from now on.
        if let Err(err) = self.keep(&pending_key, false) {
            log::warn!("a finished folder epoch stays listed as pending: {err:#}");
        }
        Ok(EpochStart {
            folder: *folder,
            epoch: e,
            keys,
            granted_to,
            pending,
            escrowed,
        })
    }

    /// Remove own full device `target` from the vault: a vault epoch (its
    /// signed record, the revocation, vault grants to every device that
    /// stays) and a folder epoch for every folder it held. `cutoff_seq` is
    /// its newest ledger batch that stays valid (the engine's ledger head).
    pub fn remove_device(
        &mut self,
        target: &Id16,
        cutoff_seq: u64,
        wipe: bool,
        k1: Option<&RecoveryKey>,
    ) -> Result<RemovalReport> {
        self.remove_devices(&[(*target, cutoff_seq)], wipe, k1, false)
    }

    /// `remove_device` for several devices in one vault epoch (a person's
    /// devices in an organization). `unchecked` is what a modified client
    /// could do (tests): no check for newer epochs, the number after the
    /// highest one listed, chained to the newest key held here. Readers
    /// refuse such a record when it skips numbers.
    pub fn remove_devices(
        &mut self,
        targets: &[(Id16, u64)],
        wipe: bool,
        k1: Option<&RecoveryKey>,
        unchecked: bool,
    ) -> Result<RemovalReport> {
        self.remove_devices_at(targets, wipe, k1, unchecked, 0)
    }

    fn remove_devices_at(
        &mut self,
        targets: &[(Id16, u64)],
        wipe: bool,
        k1: Option<&RecoveryKey>,
        unchecked: bool,
        attempt: u8,
    ) -> Result<RemovalReport> {
        if targets.is_empty() {
            bail!("no device to remove");
        }
        let gone: BTreeSet<Id16> = targets.iter().map(|(d, _)| *d).collect();
        for target in &gone {
            if *target == self.me {
                bail!("a device cannot remove itself");
            }
            if self.devices.get(target).is_none() || self.revoked.contains(target) {
                bail!(
                    "{} is not a current device of the vault",
                    hex::encode(target)
                );
            }
        }
        if let Some(e) = self.unresolved_vault_forks().first() {
            bail!(
                "two devices wrote key epoch {e} at once; keep one first (`varsto device resolve-epoch {e} --keep <device>`)"
            );
        }
        let (old, old_k3) = match self.vault_keys.newest() {
            Some((e, k)) => (e, k.clone()),
            None => bail!("no vault key"),
        };
        let devices = &self.devices;
        let found = store::numbered(
            self.storages,
            self.vault,
            Kind::Epoch,
            "vault/epochs/",
            &|d, sc, n| devices.numbered_signer(d, Kind::Epoch, sc, n),
        )?;
        let listed = epochs::highest_number(self.storages)?;
        if !unchecked && found.keys().any(|s| *s > u64::from(old)) {
            bail!("another device changed the vault keys and this device has not received them yet; sync, then try again");
        }
        let members: Vec<Id16> = self
            .devices
            .devices
            .keys()
            .filter(|d| !gone.contains(*d) && !self.revoked.contains(*d))
            .copied()
            .collect();
        if members.is_empty() {
            bail!("cannot remove the last full device of the vault");
        }
        // Junk under the next number (anyone with the storage's credentials
        // can write it) is skipped, not waited for: readers take only a
        // signed record of a device of the vault there. `listed` never
        // includes a seq that has no successor.
        let new = listed
            .max(old)
            .checked_add(1)
            .ok_or_else(|| anyhow!("no vault epoch number is left"))?;
        let k3 = SecretKey::random();
        let record = VaultEpochRecord {
            epoch: new,
            issuer: self.me,
            previous_epoch: old,
            previous_k3: old_k3.0,
            members: members.clone(),
            revoked: gone.iter().copied().collect(),
        };
        // Keys first: K3 is kept on this device before the epoch record
        // leaves it, so an epoch whose record landed always has a holder.
        let mut cuts: Vec<(Id16, Vec<StreamCut>)> = Vec::new();
        for target in &gone {
            cuts.push((*target, self.signed_stream_cuts(*target)?));
        }
        let pending_key = PendingKey::Vault {
            epoch: new,
            k3: k3.0,
            targets: targets.to_vec(),
            wipe,
            cuts: Some(cuts.clone()),
        };
        self.keep(&pending_key, true)?;
        let written = {
            let mut ring = self.ring();
            ring.extra
                .push((KeyId::Epoch(new), derive3(&k3, "epoch-record", &[])));
            self.writer().write(
                &ring,
                &StreamRef::new(Kind::Epoch, VAULT_SCOPE, self.me),
                Some(u64::from(new)),
                &KeyId::Epoch(new),
                &record,
            )
        };
        if let Err(err) = written {
            // Another device holds the number: this key never counts. Any
            // other failure leaves it kept (the record may have landed).
            if err.downcast_ref::<Taken>().is_some() {
                let _ = self.keep(&pending_key, false);
                self.refresh()?;
                // The other epoch was adopted: write the next number on
                // top of it instead of stopping for a manual choice.
                if attempt < 3 && self.vault_keys.newest_epoch() > old {
                    return self.remove_devices_at(targets, wipe, k1, unchecked, attempt + 1);
                }
            }
            return Err(err);
        }
        // From here the engine keeps the key even when a later step fails.
        self.vault_keys.keys.insert(new, k3.clone());
        // This device's own vault grant first, then the revocations and the
        // grants to the others (each kept here first, so a storage that is
        // down only delays them).
        let mut grant_to: Vec<Id16> = members
            .iter()
            .filter(|m| self.devices.kem_key(m).is_some() && !self.hold_grants.contains(*m))
            .copied()
            .collect();
        grant_to.sort_by_key(|m| *m != self.me);
        let mut sent = Vec::new();
        if grant_to.first() == Some(&self.me) {
            self.write_vault_grant(new, &k3, self.me)?;
            sent.push(self.me);
        }
        for (target, cutoff_seq) in targets {
            self.write_revocation(
                *target,
                *cutoff_seq,
                wipe,
                new,
                Some(Self::cuts_for(&cuts, target)),
            )?;
        }
        for m in grant_to.into_iter().filter(|m| *m != self.me) {
            self.write_vault_grant(new, &k3, m)?;
            sent.push(m);
        }
        self.refresh()?;
        if let Err(err) = self.keep(&pending_key, false) {
            log::warn!("a finished vault epoch stays listed as pending: {err:#}");
        }
        // Folders this device recovered whose last owner just left.
        self.claim_recovered_folders()?;
        // A folder epoch for every folder the device took part in.
        let mut report = RemovalReport {
            vault_epoch: new,
            vault_keys_sent_to: sent,
            folder_epochs: Vec::new(),
            folders_not_rotated: Vec::new(),
        };
        let held: Vec<(Id16, Vec<Removed>)> = self
            .registry
            .folders
            .iter()
            .filter(|(_, st)| !st.is_removed())
            .map(|(f, st)| {
                let removed: Vec<Removed> = targets
                    .iter()
                    .filter(|(d, _)| st.role(d).is_some())
                    .map(|(d, c)| Removed {
                        device: *d,
                        cutoff: *c,
                    })
                    .collect();
                (*f, removed)
            })
            .filter(|(_, r)| !r.is_empty())
            .collect();
        for (folder, removed) in held {
            let current = self.folder_epochs(&folder).current();
            if !self.registry.is_owner(&self.me, &folder, current)
                || !self.granted.holds(&folder, current)
            {
                report.folders_not_rotated.push(folder);
                continue;
            }
            // The vault epoch stands whatever happens to one folder: a
            // folder that could not be rotated now is reported, not fatal.
            match self.start_folder_epoch(&folder, &removed, k1) {
                Ok(start) => report.folder_epochs.push((folder, start.epoch)),
                Err(err) => {
                    log::warn!(
                        "folder {} was not re-keyed after the removal: {err:#}",
                        hex::encode(folder)
                    );
                    report.folders_not_rotated.push(folder);
                }
            }
        }
        Ok(report)
    }

    /// Start a folder epoch in every folder that still lists a device
    /// removed from the vault, where this device is an owner holding the
    /// current key (`start_folder_epoch` removes the device there). The
    /// remover re-keys only the folders it owns and holds; any other
    /// folder of the removed device went on writing under a key that
    /// device holds until some owner started an epoch for another reason.
    /// Returns the folders re-keyed with their new epochs; one that fails
    /// is logged and tried again at the next read.
    pub fn rekey_after_removals(&mut self, k1: Option<&RecoveryKey>) -> Result<Vec<(Id16, u32)>> {
        if self.own_revocation.is_some() || !self.unresolved_vault_forks().is_empty() {
            return Ok(Vec::new());
        }
        let due: Vec<Id16> = self
            .registry
            .folders
            .iter()
            .filter(|&(f, st)| {
                let ep = self.folder_epochs(f);
                let current = ep.current();
                !st.is_removed()
                    && ep.unresolved().is_empty()
                    && ep.newest_seen() <= current
                    && self.registry.is_owner(&self.me, f, current)
                    && self.granted.holds(f, current)
                    && st.participants().iter().any(|p| {
                        self.revoked.contains(&p.device) && !ep.removed_at(&p.device, current)
                    })
            })
            .map(|(f, _)| *f)
            .collect();
        let mut done = Vec::new();
        for folder in due {
            match self.start_folder_epoch(&folder, &[], k1) {
                Ok(start) => done.push((folder, start.epoch)),
                Err(err) => log::warn!(
                    "folder {} still lists a device removed from the vault and was not re-keyed: {err:#}",
                    hex::encode(folder)
                ),
            }
        }
        Ok(done)
    }

    fn write_vault_grant(&self, epoch: u32, k3: &SecretKey, recipient: Id16) -> Result<()> {
        let body = VaultGrantRecord {
            epoch,
            recipient,
            issuer: self.me,
            k3: k3.0,
        };
        self.writer().write(
            &self.ring(),
            &StreamRef::grant(VAULT_SCOPE, epoch, recipient, self.me),
            None,
            &KeyId::Kem(recipient),
            &body,
        )?;
        Ok(())
    }

    fn cuts_for<'b>(cuts: &'b [(Id16, Vec<StreamCut>)], target: &Id16) -> &'b [StreamCut] {
        cuts.iter()
            .find(|(d, _)| d == target)
            .map(|(_, c)| c.as_slice())
            .unwrap_or(&[])
    }

    /// The cut-off of each `folder`, `grant` and `escrow` stream of
    /// `device`: the end of the run of seqs from 1 that each hold a signed
    /// record of it (junk under the name does not count). Captured at
    /// removal so a record the device writes afterwards is past the
    /// cut-off. A seq the run skips stays empty for good: the device could
    /// fill it after its removal, so the cut-off ends below the first gap
    /// and a signed record above that gap does not count either (a device
    /// numbers its streams without gaps; one appears only when a record
    /// never reached a storage, or a name above it was planted).
    fn signed_stream_cuts(&self, device: Id16) -> Result<Vec<StreamCut>> {
        if self.devices.signing_key(&device).is_none() {
            return Ok(Vec::new());
        }
        let mut found: BTreeMap<(u8, Id16, u32, Id16), BTreeSet<u64>> = BTreeMap::new();
        for storage in self.storages {
            for prefix in [
                "vault/folders/",
                "vault/grants/",
                "vault/escrow/",
                "vault/device-key-endorsements/",
            ] {
                for name in storage.list(prefix)? {
                    let Some(n) = RecordName::parse(&name) else {
                        continue;
                    };
                    if n.device != Some(device) {
                        continue;
                    }
                    if !matches!(
                        n.kind,
                        Kind::Folder | Kind::Grant | Kind::Escrow | Kind::DeviceKeyEndorse
                    ) {
                        continue;
                    }
                    if n.kind == Kind::Grant && n.scope == VAULT_SCOPE {
                        continue;
                    }
                    let Ok(Some(bytes)) = storage.get_bounded(&name, crate::record::MAX_PART_READ)
                    else {
                        continue;
                    };
                    let Ok(env) = SignedRecord::decode(&bytes) else {
                        continue;
                    };
                    // A rotation carries the key that signs it; the other
                    // streams are verified with the key in force at the number.
                    let signed = self
                        .devices
                        .signing_key_at(&device, n.kind, &n.scope, n.seq, n.epoch, n.recipient)
                        .is_some_and(|pk| env.verify(&pk).is_ok());
                    if env.device != device
                        || env.vault != self.vault
                        || env.seq != n.seq
                        || env.kind != n.kind.code()
                        || !signed
                    {
                        continue;
                    }
                    let key = (
                        n.kind.code(),
                        n.scope,
                        n.epoch.unwrap_or(0),
                        n.recipient.unwrap_or([0u8; 16]),
                    );
                    found.entry(key).or_default().insert(n.seq);
                }
            }
        }
        let mut out: Vec<StreamCut> = found
            .into_iter()
            .filter_map(|((kind, scope, epoch, recipient), seqs)| {
                // Seqs start at 1; `seq` ends the run without a gap.
                let seq = seqs
                    .iter()
                    .zip(1u64..)
                    .take_while(|(s, want)| **s == *want)
                    .count() as u64;
                (seq > 0).then_some(StreamCut {
                    kind,
                    scope,
                    epoch,
                    recipient,
                    seq,
                })
            })
            .collect();
        // Rotations count only as far as the verified chain goes: a name
        // under `vault/device-keys/` that holds junk or a record that does
        // not fit the chain cannot raise the cut.
        let rotations = self.devices.rotations_of(&device);
        if rotations > 0 {
            out.push(StreamCut {
                kind: Kind::DeviceKey.code(),
                scope: VAULT_SCOPE,
                epoch: 0,
                recipient: [0u8; 16],
                seq: rotations,
            });
        }
        Ok(out)
    }

    fn write_revocation(
        &self,
        target: Id16,
        cutoff_seq: u64,
        wipe: bool,
        epoch: u32,
        cuts: Option<&[StreamCut]>,
    ) -> Result<()> {
        let rev = RevocationRecord {
            device: target,
            name: self.devices.name(&target),
            issuer: self.me,
            cutoff_seq,
            wipe,
            new_epoch: epoch,
            registry_cuts: cuts.map(|c| c.to_vec()),
        };
        self.writer().write(
            &self.ring(),
            &RevocationRecord::stream(target, self.me),
            None,
            &KeyId::Registry(0),
            &rev,
        )?;
        Ok(())
    }

    /// Finish the epochs a process started and did not complete
    /// (`PendingKey`): an epoch record of this device under the number, which
    /// opens with the kept key, makes the key held here and gets this
    /// device's grant, the revocations and the grants that are missing.
    /// Returns the keys that are done with: finished, or their number taken
    /// by another device's record. A key whose number holds nothing stays
    /// (its record may be on a storage that does not answer now).
    pub fn resume_pending(&mut self, pending: &[PendingKey]) -> Result<Vec<PendingKey>> {
        let mut done = Vec::new();
        for p in pending {
            let finished = match p {
                PendingKey::Vault {
                    epoch,
                    k3,
                    targets,
                    wipe,
                    cuts,
                } => self.resume_vault_epoch(*epoch, &SecretKey(*k3), targets, *wipe, cuts)?,
                PendingKey::Folder {
                    folder,
                    epoch,
                    k9,
                    k11,
                } => self.resume_folder_epoch(folder, *epoch, &SecretKey(*k9), &SecretKey(*k11))?,
            };
            if finished {
                done.push(p.clone());
            }
        }
        Ok(done)
    }

    fn resume_vault_epoch(
        &mut self,
        epoch: u32,
        k3: &SecretKey,
        targets: &[(Id16, u64)],
        wipe: bool,
        cuts: &Option<Vec<(Id16, Vec<StreamCut>)>>,
    ) -> Result<bool> {
        let held = self.vault_keys.keys.get(&epoch).map(|k| k.0 == k3.0);
        if held == Some(false) {
            // Another record holds the number and this device took its key.
            return Ok(true);
        }
        if held.is_none() {
            let devices = &self.devices;
            let found = store::numbered(
                self.storages,
                self.vault,
                Kind::Epoch,
                "vault/epochs/",
                &|d, sc, n| devices.numbered_signer(d, Kind::Epoch, sc, n),
            )?;
            let Some(list) = found.get(&u64::from(epoch)) else {
                return Ok(false);
            };
            if !list.iter().any(|n| n.device == self.me) {
                return Ok(true);
            }
            let Ok((keys, opened)) = epochs::walk_vault_chain(
                self.storages,
                self.vault,
                epoch,
                k3.clone(),
                &self.vault_kept,
            ) else {
                // This device's record under the number does not open with
                // the key: a newer try took it.
                return Ok(true);
            };
            if opened.first().is_none_or(|o| o.record.issuer != self.me) {
                return Ok(true);
            }
            let agrees = self
                .vault_keys
                .keys
                .iter()
                .all(|(e, k)| keys.get(*e).is_none_or(|n| n.0 == k.0));
            if !agrees {
                return Ok(true);
            }
            log::warn!("finishing vault epoch {epoch}: it was started here and not completed");
            for (e, k) in keys.keys {
                self.vault_keys.keys.entry(e).or_insert(k);
            }
            self.write_vault_grant(epoch, k3, self.me)?;
            self.refresh()?;
        }
        for (target, cutoff) in targets {
            if !self.revocations.contains_key(target) && self.devices.get(target).is_some() {
                let mine = cuts.as_ref().map(|list| Self::cuts_for(list, target));
                self.write_revocation(*target, *cutoff, wipe, epoch, mine)?;
            }
        }
        self.grant_missing_vault_keys()?;
        self.refresh()?;
        Ok(true)
    }

    fn resume_folder_epoch(
        &mut self,
        folder: &Id16,
        epoch: u32,
        k9: &SecretKey,
        k11: &SecretKey,
    ) -> Result<bool> {
        let Some(st) = self.registry.get(folder).cloned() else {
            // The folder is gone (or not readable here): nothing to finish.
            return Ok(true);
        };
        let held = self
            .granted
            .get(folder)
            .and_then(|k| k.epochs.get(&epoch))
            .map(|k| k.0 == k9.0);
        if held == Some(false) {
            return Ok(true);
        }
        if held.is_none() {
            let prefix = FolderEpochRecord::stream(*folder, [0u8; 16])
                .prefix()
                .unwrap_or_default();
            let devices = &self.devices;
            let envs = store::numbered(
                self.storages,
                self.vault,
                Kind::ShareEpoch,
                &prefix,
                &|d, sc, n| devices.numbered_signer(d, Kind::ShareEpoch, sc, n),
            )?;
            let Some(list) = envs.get(&u64::from(epoch)) else {
                return Ok(false);
            };
            let mut counter = RecordsRefused::default();
            let mine = list.iter().filter(|n| n.device == self.me).any(|n| {
                self.open_epoch_record(folder, epoch, k9, n, &mut counter)
                    .is_some()
            });
            if !mine {
                return Ok(true);
            }
            log::warn!(
                "finishing epoch {epoch} of folder {}: it was started here and not completed",
                hex::encode(folder)
            );
            let mut keys = self.granted.get(folder).cloned().unwrap_or(FolderKeys {
                folder: *folder,
                epochs: BTreeMap::new(),
                k11: k11.clone(),
            });
            keys.epochs.insert(epoch, k9.clone());
            let role = st.role(&self.me).unwrap_or(Role::Owner);
            self.write_grant(&keys, epoch, self.me, role)?;
            self.refresh()?;
        }
        // The removed devices are denied, and every participant that stays
        // with a device record here gets its grant.
        let st = self.registry.get(folder).cloned().unwrap_or(st);
        let ep = self.folder_epochs(folder);
        let Some(rec) = ep.applied.get(&epoch).cloned() else {
            return Ok(false);
        };
        let Some(keys) = self.granted.get(folder).cloned().filter(|k| k.holds(epoch)) else {
            return Ok(false);
        };
        let stamp = Stamp {
            lamport: self.lamport + 1,
            device: self.me,
        };
        let denied: Vec<Denied> = rec
            .removed
            .iter()
            .filter(|r| st.role(&r.device).is_some())
            .map(|r| Denied {
                device: r.device,
                stamp,
            })
            .collect();
        if !denied.is_empty() {
            self.write_folder_record(folder, None, None, Vec::new(), denied)?;
        }
        let mut have: BTreeSet<Id16> = BTreeSet::new();
        let prefix = format!("vault/grants/{}/{epoch:010}/", hex::encode(folder));
        for s in self.storages {
            for name in s.list(&prefix)? {
                if let Some(n) = RecordName::parse_as(Kind::Grant, &name) {
                    if let Some(r) = n.recipient {
                        have.insert(r);
                    }
                }
            }
        }
        for p in &rec.participants {
            if p.device == self.me
                || have.contains(&p.device)
                || self.revoked.contains(&p.device)
                || self.devices.kem_key(&p.device).is_none()
            {
                continue;
            }
            self.write_grant(&keys, epoch, p.device, p.role)?;
        }
        self.refresh()?;
        if !st.members.is_empty() {
            self.refresh_member_grants(folder)?;
            self.refresh()?;
        }
        Ok(true)
    }

    /// Seal the newest vault key to every device its epoch record keeps
    /// that has no grant of it yet (one held back by `hold_grants` when
    /// the epoch started, or one whose grant was lost). Returns the
    /// devices granted now.
    pub fn grant_missing_vault_keys(&mut self) -> Result<Vec<Id16>> {
        let Some((top, k3)) = self.vault_keys.newest().map(|(e, k)| (e, k.clone())) else {
            return Ok(Vec::new());
        };
        if top == 0 {
            return Ok(Vec::new());
        }
        let (_, opened) =
            epochs::walk_vault_chain(self.storages, self.vault, top, k3.clone(), &self.vault_kept)?;
        let Some(newest) = opened.first() else {
            return Ok(Vec::new());
        };
        let mut have: BTreeSet<Id16> = BTreeSet::new();
        let prefix = format!("vault/grants/vault/{top:010}/");
        for s in self.storages {
            for name in s.list(&prefix)? {
                if let Some(n) = RecordName::parse_as(Kind::Grant, &name) {
                    if let Some(r) = n.recipient {
                        have.insert(r);
                    }
                }
            }
        }
        let mut sent = Vec::new();
        for m in newest.record.members.clone() {
            if m == self.me
                || have.contains(&m)
                || self.hold_grants.contains(&m)
                || self.revoked.contains(&m)
                || self.devices.kem_key(&m).is_none()
            {
                continue;
            }
            let body = VaultGrantRecord {
                epoch: top,
                recipient: m,
                issuer: self.me,
                k3: k3.0,
            };
            self.writer().write(
                &self.ring(),
                &StreamRef::grant(VAULT_SCOPE, top, m, self.me),
                None,
                &KeyId::Kem(m),
                &body,
            )?;
            sent.push(m);
        }
        Ok(sent)
    }

    // ----- recovery escrow --------------------------------------------------

    fn write_escrow(&self, keys: &FolderKeys, epoch: u32, k1: &RecoveryKey) -> Result<()> {
        let k3_0 = self
            .vault_keys
            .k3_0()
            .ok_or_else(|| anyhow!("K3 of vault epoch 0 is not held here"))?;
        let k9 = keys
            .epochs
            .get(&epoch)
            .ok_or_else(|| anyhow!("folder epoch {epoch} is not held here"))?;
        let body = EscrowRecord {
            folder: keys.folder,
            epoch,
            k9: k9.0,
            k11: keys.k11.0,
        };
        let mut ring = self.ring();
        ring.recovery = Some(k1.escrow_key(&self.vault, k3_0));
        self.writer().write(
            &ring,
            &EscrowRecord::stream(keys.folder, epoch, self.me),
            None,
            &KeyId::Recovery,
            &body,
        )?;
        Ok(())
    }

    /// Escrow `folder`'s key of `epoch` under the recovery key.
    pub fn escrow_folder_epoch(&self, folder: &Id16, epoch: u32, k1: &RecoveryKey) -> Result<()> {
        let keys = self
            .granted
            .get(folder)
            .ok_or_else(|| anyhow!("this device holds no key of the folder"))?;
        self.write_escrow(keys, epoch, k1)
    }

    /// Every folder key the escrow holds, opened with K1 and this device's
    /// K3₀ (so the vault words and the recovery words together). Escrows
    /// count from devices that are owners of the folder in its records.
    /// The keys are kept (and merged into `granted`) from then on.
    pub fn recover_all_folders(&mut self, k1: &RecoveryKey) -> Result<GrantedKeys> {
        let k3_0 = self
            .vault_keys
            .k3_0()
            .ok_or_else(|| anyhow!("K3 of vault epoch 0 is not held here"))?
            .clone();
        let recs: Vec<Record<EscrowRecord>> = {
            let mut ring = KeyRing::vault_only(self.me, &self.vault_keys);
            ring.recovery = Some(k1.escrow_key(&self.vault, &k3_0));
            let trust = self.trust();
            let mut counter = RecordsRefused::default();
            let r = store::read_all(
                self.storages,
                self.vault,
                Kind::Escrow,
                "vault/escrow/",
                &ring,
                &trust,
                &mut counter,
            )?;
            for (k, v) in counter.by_kind {
                *self.refused.by_kind.entry(k).or_insert(0) += v;
            }
            r
        };
        let mut out = GrantedKeys::default();
        for r in recs {
            let b = &r.body;
            let Some(st) = self.registry.get(&b.folder) else {
                continue;
            };
            if st.role(&r.meta.device) != Some(Role::Owner) && st.creator != r.meta.device {
                continue;
            }
            let fk = FolderKeys {
                folder: b.folder,
                epochs: BTreeMap::from([(b.epoch, SecretKey(b.k9))]),
                k11: SecretKey(b.k11),
            };
            if b.epoch == 0 && k11_of(&b.folder, &fk.epochs[&0]).0 != fk.k11.0 {
                continue;
            }
            out.add(fk);
        }
        for (_, k) in out.folders.clone() {
            self.recovered.add(k);
        }
        self.refresh()?;
        self.claim_recovered_folders()?;
        Ok(out)
    }

    /// Keys this device took from escrow in an earlier session (the engine
    /// keeps them in its keyring): held like granted ones.
    pub fn add_recovered(&mut self, keys: FolderKeys) {
        self.recovered.add(keys.clone());
        self.granted.add(keys);
    }

    /// A device that recovered folder keys from escrow becomes an owner of
    /// every such folder whose owners were all removed from the vault: it
    /// is the only holder left. Its folder record names itself owner, and
    /// readers take that entry because no owner remains
    /// (`FolderState::build_with`). Returns the folders claimed.
    pub fn claim_recovered_folders(&mut self) -> Result<Vec<Id16>> {
        let mut claimed = Vec::new();
        let ids: Vec<Id16> = self.recovered.folders.keys().copied().collect();
        for f in ids {
            let Some(st) = self.registry.get(&f) else {
                continue;
            };
            if st.is_removed()
                || st.role(&self.me) == Some(Role::Owner)
                || !st.owners().iter().all(|o| self.revoked.contains(o))
            {
                continue;
            }
            let stamp = Stamp {
                lamport: self.lamport + 1,
                device: self.me,
            };
            self.write_folder_record(
                &f,
                None,
                None,
                vec![Participant {
                    device: self.me,
                    role: Role::Owner,
                    stamp,
                }],
                Vec::new(),
            )?;
            claimed.push(f);
        }
        if !claimed.is_empty() {
            self.refresh()?;
        }
        Ok(claimed)
    }

    /// Folder epochs this device holds the key of with no escrow on the
    /// storages signed by an owner of the folder (the "no recovery copy"
    /// warning).
    pub fn missing_escrows(&self) -> Result<Vec<MissingEscrow>> {
        let mut out = Vec::new();
        for (folder, keys) in &self.granted.folders {
            let Some(st) = self.registry.get(folder) else {
                continue;
            };
            for epoch in keys.epochs.keys() {
                if !self.escrow_exists(st, *epoch)? {
                    out.push(MissingEscrow {
                        folder: *folder,
                        name: st.name.clone(),
                        epoch: *epoch,
                    });
                }
            }
        }
        Ok(out)
    }

    fn escrow_exists(&self, st: &FolderState, epoch: u32) -> Result<bool> {
        let prefix = format!("vault/escrow/{}/{epoch:010}/", hex::encode(st.id));
        for s in self.storages {
            for name in s.list(&prefix)? {
                let Some(n) = RecordName::parse_as(Kind::Escrow, &name) else {
                    continue;
                };
                let Some(dev) = n.device else { continue };
                if st.role(&dev) != Some(Role::Owner) && st.creator != dev {
                    continue;
                }
                let pks: Vec<VerifyingKey> = self
                    .devices
                    .signing_key_at(&dev, Kind::Escrow, &n.scope, n.seq, n.epoch, n.recipient)
                    .into_iter()
                    .collect();
                if pks.is_empty() {
                    continue;
                }
                let Ok(Some(b)) = s.get_bounded(&name, crate::record::MAX_PART_READ) else {
                    continue;
                };
                if SignedRecord::decode(&b).is_ok_and(|e| {
                    e.vault == self.vault
                        && e.device == dev
                        && pks.iter().any(|pk| e.verify(pk).is_ok())
                }) {
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }

    /// Keep `issuer`'s record of folder epoch `epoch` where two owners
    /// wrote one (the data side of WP8b's resolve command).
    pub fn resolve_folder_epoch(&mut self, folder: &Id16, epoch: u32, issuer: &Id16) -> Result<()> {
        let mut ep = self.folder_epochs(folder);
        ep.resolve(epoch, *issuer)?;
        self.kept.insert((*folder, epoch), *issuer);
        self.refresh()
    }
}
