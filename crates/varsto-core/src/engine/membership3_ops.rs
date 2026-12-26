// SPDX-License-Identifier: AGPL-3.0-only
//! The user-facing side of format-3 folder membership (design section 6,
//! work package 8b): requests, approval, roles, removal and recovery
//! copies as operations of the engine, so that the command line, the local
//! API and the pages share one implementation.
//!
//! K6 is the device's signing key, K8 its KEM key (kept in
//! `vault-keys.enc`), K3 the vault key. Every operation opens a
//! [`Membership`] over the metadata storages, enrols this device in the
//! registry when it is not there yet, and runs one step.
//!
//! Nothing here runs by itself: the background service never calls an
//! operation that approves, denies, grants or removes (a test in
//! `service.rs` checks its source). A person at a command line or a page
//! does, after comparing the six words.

use super::members3::Reach;
use super::*;
use crate::membership3::escrow::MissingEscrow;
use crate::membership3::{EpochStart, Membership, PendingRequest, RecoveryKey, Removed, Role};
use crate::record::{id16, Id16};
use std::collections::{BTreeMap, BTreeSet};

/// A request waiting for an owner's answer.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct FolderRequest {
    pub folder_id: String,
    pub folder: String,
    pub device_id: String,
    /// The requesting device's name as its device record says.
    pub device: String,
    pub role_wanted: String,
    /// Six words over the requester's K6 and K8 public keys: the requester
    /// shows the same words.
    pub fingerprint: String,
}

/// Where this device stands with a folder it holds no key of (the answer
/// of [`Engine::f3_own_access`]).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct OwnAccess {
    pub folder_id: String,
    /// `none` (nothing asked yet), `requested` (an owner has not answered)
    /// or `approved` (an owner answered; the key arrives with the next sync).
    pub access: String,
    /// The six words an owner compares with this device before approving.
    pub fingerprint: String,
}

/// One participant of a folder.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct FolderMember {
    pub device_id: String,
    pub device: String,
    pub role: String,
    pub this_device: bool,
}

/// A folder's participants, denied devices and pending requests.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct FolderMembers {
    pub folder_id: String,
    pub folder: String,
    /// The folder epoch this device sees as current.
    pub epoch: u32,
    /// This device's role (none: it is not a participant).
    pub your_role: Option<String>,
    pub participants: Vec<FolderMember>,
    /// Devices an owner denied or removed.
    pub denied: Vec<FolderMember>,
    pub pending: Vec<FolderRequest>,
    /// Epoch numbers that two owners started at once (`resolve-epoch`).
    pub unresolved_epochs: Vec<u32>,
}

/// What removing a device from a folder did.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct FolderRemoval {
    pub folder_id: String,
    pub folder: String,
    pub removed: String,
    /// The folder epoch that was started.
    pub epoch: u32,
    pub granted_to: Vec<String>,
    /// Participants that stay but have no device record here yet.
    pub pending: Vec<String>,
    pub escrowed: bool,
}

/// A folder epoch this device holds with no recovery copy.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct MissingRecoveryCopy {
    pub folder_id: String,
    pub folder: String,
    pub epoch: u32,
    /// The sentence `varsto status` prints.
    pub warning: String,
}

fn role_text(r: Role) -> String {
    r.as_str().to_string()
}

/// `owner`, `editor` or `viewer`.
pub fn parse_role(text: &str) -> Result<Role> {
    match text.trim().to_ascii_lowercase().as_str() {
        "owner" => Ok(Role::Owner),
        "editor" => Ok(Role::Editor),
        "viewer" => Ok(Role::Viewer),
        other => bail!("unknown role \"{other}\": use owner, editor or viewer"),
    }
}

fn request_view(m: &Membership<'_>, r: &PendingRequest) -> FolderRequest {
    FolderRequest {
        folder_id: hex::encode(r.folder),
        folder: m
            .registry
            .get(&r.folder)
            .map(|s| s.shown.clone())
            .unwrap_or_default(),
        device_id: hex::encode(r.device),
        device: r.name.clone(),
        role_wanted: role_text(r.role_wanted),
        fingerprint: r.fingerprint.clone(),
    }
}

fn member_view(m: &Membership<'_>, device: &Id16, role: &str) -> FolderMember {
    FolderMember {
        device_id: hex::encode(device),
        device: m.devices.name(device),
        role: role.to_string(),
        this_device: *device == m.me,
    }
}

/// A folder of the registry by name or by (a prefix of) its id.
fn find_folder(m: &Membership<'_>, text: &str) -> Result<Id16> {
    let t = text.trim();
    // The name devices show ("Photos (2)" for the newer of two folders
    // made under one name), else the name the records give.
    let named = |shown: bool| -> Vec<Id16> {
        m.registry
            .folders
            .values()
            .filter(|s| if shown { s.shown == t } else { s.name == t })
            .map(|s| s.id)
            .collect()
    };
    let mut by_name = named(true);
    if by_name.is_empty() {
        by_name = named(false);
    }
    match by_name.as_slice() {
        [one] => return Ok(*one),
        [] => {}
        _ => bail!("several folders are named {t}: give the id (varsto folder members shows it)"),
    }
    if t.len() >= 4 {
        let by_id: Vec<Id16> = m
            .registry
            .folders
            .keys()
            .filter(|id| hex::encode(id).starts_with(&t.to_ascii_lowercase()))
            .copied()
            .collect();
        match by_id.as_slice() {
            [one] => return Ok(*one),
            [] => {}
            _ => bail!("the id prefix {t} fits several folders: give more of it"),
        }
    }
    bail!("no folder {t} in this vault (format 3 folders: varsto folder members <folder>)")
}

/// A device of the registry by name or by (a prefix of) its id.
pub(super) fn find_device(m: &Membership<'_>, text: &str) -> Result<Id16> {
    let t = text.trim();
    let by_name: Vec<Id16> = m
        .devices
        .devices
        .values()
        .filter(|(d, _)| d.name == t)
        .map(|(d, _)| d.device)
        .collect();
    match by_name.as_slice() {
        [one] => return Ok(*one),
        [] => {}
        _ => bail!("several devices are named {t}: give the id"),
    }
    if t.len() >= 4 {
        let by_id: Vec<Id16> = m
            .devices
            .devices
            .keys()
            .filter(|id| hex::encode(id).starts_with(&t.to_ascii_lowercase()))
            .copied()
            .collect();
        match by_id.as_slice() {
            [one] => return Ok(*one),
            [] => {}
            _ => bail!("the id prefix {t} fits several devices: give more of it"),
        }
    }
    bail!("no device {t} in this vault")
}

impl Engine {
    /// Run `f` over this device's [`Membership`]. With `enrol`, the device
    /// first makes its K8 (when it has none) and publishes its device
    /// record if the registry lacks it; without, a device that never did
    /// that gets `None`.
    ///
    /// `reach` says how the records are read (`members3::Reach`): changes
    /// that only this device's records make (requests, approvals, roles,
    /// grants, recovery copies) work from this device's copy when the
    /// storages cannot be read, and their records wait to upload; folder
    /// epochs need a storage that answers.
    fn with_membership<R>(
        &mut self,
        reach: Reach,
        enrol: bool,
        f: impl FnOnce(&mut Membership<'_>) -> Result<R>,
    ) -> Result<Option<R>> {
        if self.vault.member {
            bail!("this device is a member of a shared folder only; it has no folder membership of its own");
        }
        if enrol {
            return self.with_enrolled_at(reach, f);
        }
        Ok(self
            .with_members3_at(reach, |m| {
                if m.devices.get(&m.me).is_none() {
                    return Ok(None);
                }
                f(m).map(Some)
            })?
            .flatten())
    }

    fn enrolled3<R>(
        &mut self,
        reach: Reach,
        f: impl FnOnce(&mut Membership<'_>) -> Result<R>,
    ) -> Result<R> {
        self.with_membership(reach, true, f)?
            .ok_or_else(|| anyhow!("this device could not be enrolled: add a storage first"))
    }

    /// Create a folder in the membership records (this device the owner).
    /// The command line's `folder add` will call this once format 3 is the
    /// format (work package 12); until then it is how a format-3 folder
    /// comes to be. Returns the folder id (hex).
    pub fn f3_folder_create(&mut self, name: &str, k1: Option<&RecoveryKey>) -> Result<String> {
        crate::names::check_display_name(name)?;
        self.enrolled3(Reach::StoragesOrLocal, |m| {
            if m.registry
                .folders
                .values()
                .any(|s| s.name == name || s.shown == name)
            {
                bail!("a folder named {name} exists already");
            }
            let id = m.create_folder(name, BTreeMap::new(), k1)?;
            Ok(hex::encode(id))
        })
    }

    /// Ask the owners for `folder` (name or id), as editor or viewer.
    /// Returns this device's fingerprint: the owner compares it.
    pub fn f3_folder_request(&mut self, folder: &str, role: &str) -> Result<FolderRequest> {
        let role = parse_role(role)?;
        if role == Role::Owner {
            bail!("a request asks for editor or viewer; an owner makes you an owner afterwards");
        }
        // Without the storages the request is kept here and sent with the
        // next sync.
        self.enrolled3(Reach::StoragesOrLocal, |m| {
            let id = find_folder(m, folder)?;
            if m.registry.get(&id).and_then(|s| s.role(&m.me)).is_some() {
                bail!("this device is a participant of the folder already");
            }
            m.request_folder(&id, role)?;
            let me = m.devices.get(&m.me).cloned().expect("enrolled");
            Ok(FolderRequest {
                folder_id: hex::encode(id),
                folder: m
                    .registry
                    .get(&id)
                    .map(|s| s.shown.clone())
                    .unwrap_or_default(),
                device_id: hex::encode(m.me),
                device: me.name.clone(),
                role_wanted: role_text(role),
                fingerprint: crate::membership3::fingerprint(&me.sign_pub, &me.kem_pub),
            })
        })
    }

    /// For each of `folders` (ids), whether this device has asked for it and
    /// whether an owner answered, from this device's copy of the records
    /// without the network (`status` asks on every poll). A device that
    /// never took part in format 3 gets nothing.
    pub fn f3_own_access(&mut self, folders: &[String]) -> Result<Vec<OwnAccess>> {
        if folders.is_empty() {
            return Ok(Vec::new());
        }
        let Some(v) = self.with_membership(Reach::Local, false, |m| {
            let me = m.devices.get(&m.me).cloned().expect("enrolled");
            let words = crate::membership3::fingerprint(&me.sign_pub, &me.kem_pub);
            let mut out = Vec::new();
            for f in folders {
                let Ok(id) = find_folder(m, f) else { continue };
                let participant = m.registry.get(&id).and_then(|s| s.role(&m.me)).is_some();
                let asked = !participant && m.list_requests(&id)?.iter().any(|r| r.device == m.me);
                out.push(OwnAccess {
                    folder_id: hex::encode(id),
                    access: if participant {
                        "approved"
                    } else if asked {
                        "requested"
                    } else {
                        "none"
                    }
                    .to_string(),
                    fingerprint: words.clone(),
                });
            }
            Ok(out)
        })?
        else {
            return Ok(Vec::new());
        };
        Ok(v)
    }

    /// This device's own fingerprint: the six words an owner compares.
    pub fn f3_own_fingerprint(&mut self) -> Result<String> {
        self.enrolled3(Reach::StoragesOrLocal, |m| {
            let me = m.devices.get(&m.me).cloned().expect("enrolled");
            Ok(crate::membership3::fingerprint(&me.sign_pub, &me.kem_pub))
        })
    }

    /// Pending requests for `folder`, or for every folder this device owns.
    pub fn f3_requests(&mut self, folder: Option<&str>) -> Result<Vec<FolderRequest>> {
        let Some(out) = self.with_membership(Reach::StoragesOrLocal, false, |m| {
            let ids: Vec<Id16> = match folder {
                Some(f) => vec![find_folder(m, f)?],
                None => m
                    .registry
                    .folders
                    .values()
                    .filter(|s| {
                        let epoch = m.folder_epochs(&s.id).current();
                        m.registry.is_owner(&m.me, &s.id, epoch)
                    })
                    .map(|s| s.id)
                    .collect(),
            };
            let mut out = Vec::new();
            for id in ids {
                for r in m.list_requests(&id)? {
                    out.push(request_view(m, &r));
                }
            }
            Ok(out)
        })?
        else {
            return Ok(Vec::new());
        };
        Ok(out)
    }

    /// Approve `device` for `folder`. The caller has shown the person the
    /// device's name and fingerprint and got a yes; `fingerprint` is the
    /// words they confirmed, and the approval is refused when the request
    /// now carries other words (its keys changed in between).
    pub fn f3_approve(
        &mut self,
        folder: &str,
        device: &str,
        role: Option<&str>,
        fingerprint: Option<&str>,
    ) -> Result<FolderMembers> {
        let role = role.map(parse_role).transpose()?;
        // Approved here at once; without the storages the folder record and
        // the grant wait to upload (a request this device has not read yet
        // cannot be approved then).
        self.enrolled3(Reach::StoragesOrLocal, |m| {
            let id = find_folder(m, folder)?;
            let dev = find_device(m, device)?;
            let pending = m.list_requests(&id)?;
            let req = pending
                .iter()
                .find(|r| r.device == dev)
                .ok_or_else(|| anyhow!("there is no pending request of that device for the folder"))?;
            if let Some(seen) = fingerprint {
                if !fingerprint_matches(&req.fingerprint, seen) {
                    bail!(
                        "the words you confirmed (\"{seen}\") are not the request's (\"{}\"): the request changed; compare again",
                        req.fingerprint
                    );
                }
            }
            let role = role.unwrap_or(req.role_wanted);
            if role == Role::Owner {
                bail!("a request is approved as editor or viewer; make an owner with `folder role` afterwards");
            }
            m.approve(&id, &dev, role)?;
            members_of(m, &id)
        })
    }

    /// Deny `device` for `folder`.
    pub fn f3_deny(&mut self, folder: &str, device: &str) -> Result<FolderMembers> {
        self.enrolled3(Reach::StoragesOrLocal, |m| {
            let id = find_folder(m, folder)?;
            let dev = find_device(m, device)?;
            m.deny(&id, &dev)?;
            members_of(m, &id)
        })
    }

    /// Participants, denied devices and pending requests of `folder`.
    pub fn f3_members(&mut self, folder: &str) -> Result<FolderMembers> {
        self.enrolled3(Reach::StoragesOrLocal, |m| {
            let id = find_folder(m, folder)?;
            members_of(m, &id)
        })
    }

    /// Every folder of the membership records this device can see.
    pub fn f3_folders(&mut self) -> Result<Vec<FolderMembers>> {
        self.f3_folders_at(Reach::StoragesOrLocal)
    }

    /// `f3_folders` from this device's copy of the records, without the
    /// network (a dialog that asks every second; the sync keeps the copy
    /// current).
    pub fn f3_folders_local(&mut self) -> Result<Vec<FolderMembers>> {
        self.f3_folders_at(Reach::Local)
    }

    fn f3_folders_at(&mut self, reach: Reach) -> Result<Vec<FolderMembers>> {
        let Some(v) = self.with_membership(reach, false, |m| {
            let ids: Vec<Id16> = m.registry.folders.keys().copied().collect();
            ids.iter().map(|id| members_of(m, id)).collect()
        })?
        else {
            return Ok(Vec::new());
        };
        Ok(v)
    }

    /// Change `device`'s role in `folder`: a folder record by an owner and
    /// a grant that carries the new role. (A lower role does not take
    /// keys back; removing the device does, with a new folder epoch.)
    pub fn f3_set_role(&mut self, folder: &str, device: &str, role: &str) -> Result<FolderMembers> {
        let role = parse_role(role)?;
        self.enrolled3(Reach::StoragesOrLocal, |m| {
            let id = find_folder(m, folder)?;
            let dev = find_device(m, device)?;
            let epoch = m.folder_epochs(&id).current();
            if !m.registry.is_owner(&m.me, &id, epoch) {
                bail!("this device is not an owner of the folder");
            }
            let st = m
                .registry
                .get(&id)
                .ok_or_else(|| anyhow!("no such folder"))?;
            if st.role(&dev).is_none() {
                bail!("that device is not a participant of the folder");
            }
            if dev == m.me && role != Role::Owner && st.owners().len() <= 1 {
                bail!("this device is the folder's only owner; make another owner first");
            }
            m.approve(&id, &dev, role)?;
            members_of(m, &id)
        })
    }

    /// Remove `device` from `folder`: starts a new folder epoch that it
    /// never gets, and denies it. What it already read it keeps.
    pub fn f3_remove(
        &mut self,
        folder: &str,
        device: &str,
        k1: Option<&RecoveryKey>,
    ) -> Result<FolderRemoval> {
        // The ledger cut-off is read before the membership borrows the engine.
        let heads: BTreeMap<Id16, u64> = self
            .devices_list()
            .into_iter()
            .filter_map(|d| {
                let dev = DeviceId::from_hex(&d.device_id).ok()?;
                let id = id16(&dev)?;
                Some((id, self.f3.ledger.head(&id).seq))
            })
            .collect();
        // A folder epoch needs a storage that answers: it decides the number.
        self.enrolled3(Reach::Storages, |m| {
            let id = find_folder(m, folder)?;
            let dev = find_device(m, device)?;
            let started: EpochStart = m.start_folder_epoch(
                &id,
                &[Removed {
                    device: dev,
                    cutoff: heads.get(&dev).copied().unwrap_or(0),
                }],
                k1,
            )?;
            Ok(FolderRemoval {
                folder_id: hex::encode(id),
                folder: m
                    .registry
                    .get(&id)
                    .map(|s| s.shown.clone())
                    .unwrap_or_default(),
                removed: m.devices.name(&dev),
                epoch: started.epoch,
                granted_to: started
                    .granted_to
                    .iter()
                    .map(|d| m.devices.name(d))
                    .collect(),
                pending: started.pending.iter().map(hex::encode).collect(),
                escrowed: started.escrowed,
            })
        })
    }

    /// Two owners started the same folder epoch: keep `keep`'s.
    pub fn f3_resolve_epoch(
        &mut self,
        folder: &str,
        epoch: u32,
        keep: &str,
    ) -> Result<FolderMembers> {
        self.enrolled3(Reach::Storages, |m| {
            let id = find_folder(m, folder)?;
            let issuer = find_device(m, keep)?;
            m.resolve_folder_epoch(&id, epoch, &issuer)?;
            members_of(m, &id)
        })
    }

    /// Folder epochs this device holds with no recovery copy (empty for a
    /// device that never took part in format 3). Answered from this
    /// device's copy of the records, without the network (`status` asks on
    /// every poll); every refresh of the membership reads the recovery
    /// copies into it, and copies written here count at once.
    pub fn f3_missing_escrows(&mut self) -> Result<Vec<MissingRecoveryCopy>> {
        let Some(v) = self.with_membership(Reach::Local, false, |m| {
            Ok(m.missing_escrows()?
                .into_iter()
                .map(|e: MissingEscrow| MissingRecoveryCopy {
                    folder_id: hex::encode(e.folder),
                    warning: e.warning(),
                    folder: e.name,
                    epoch: e.epoch,
                })
                .collect::<Vec<_>>())
        })?
        else {
            return Ok(Vec::new());
        };
        Ok(v)
    }

    /// Write the recovery copies that are missing, for `folder` or for
    /// every folder, under the recovery key from the 24 words.
    pub fn f3_write_escrows(
        &mut self,
        folder: Option<&str>,
        k1: &RecoveryKey,
    ) -> Result<Vec<MissingRecoveryCopy>> {
        // Without the storages the copies are kept here and uploaded later.
        self.enrolled3(Reach::StoragesOrLocal, |m| {
            let only = folder.map(|f| find_folder(m, f)).transpose()?;
            let mut written = Vec::new();
            for e in m.missing_escrows()? {
                if only.is_some_and(|f| f != e.folder) {
                    continue;
                }
                m.escrow_folder_epoch(&e.folder, e.epoch, k1)?;
                written.push(MissingRecoveryCopy {
                    folder_id: hex::encode(e.folder),
                    warning: e.warning(),
                    folder: e.name,
                    epoch: e.epoch,
                });
            }
            Ok(written)
        })
    }

    /// The printable kit with both word sets: the newest vault key and the
    /// recovery key.
    pub fn f3_kit_text(&self, k1: &RecoveryKey) -> Result<String> {
        self.f3_kit_text_with(Some(k1), false)
    }

    /// The printable kit with the newest vault key and, when given, the
    /// recovery key; without it the kit says in capitals that the recovery
    /// words are missing. With `shares`, each word set is also split 2 of 3.
    /// The same rule as exporting the vault key: an owner device, and the
    /// organization allows it.
    pub fn f3_kit_text_with(&self, k1: Option<&RecoveryKey>, shares: bool) -> Result<String> {
        self.may_export_vault_key()?;
        let vault = id16(&self.vault.vault_id)
            .ok_or_else(|| anyhow!("the vault id is not 16 bytes of hex"))?;
        let (epoch, k3) = self
            .epochs
            .keys
            .iter()
            .next_back()
            .map(|(e, k)| (*e, k.clone()))
            .ok_or_else(|| anyhow!("no vault key"))?;
        crate::membership3::escrow::kit_text_with(&vault, epoch, &k3, k1, shares)
    }

    /// Pairing: whether this device could grant `role` in `folders` (names or
    /// ids), checked before the joining device is let in. Nothing is written.
    pub fn f3_pair_check(&mut self, folders: &[String], role: &str) -> Result<()> {
        parse_role(role)?;
        self.enrolled3(Reach::Local, |m| {
            for f in folders {
                let id = find_folder(m, f)?;
                let epoch = m.folder_epochs(&id).current();
                if !m.registry.is_owner(&m.me, &id, epoch) {
                    bail!("this device is not an owner of the folder {f}");
                }
            }
            Ok(())
        })
    }

    /// Pairing (the offering device, after the person ticked folders for
    /// the joining device and it was let in): grants in every folder of
    /// `folders` (names or ids), made only once the joining device is in,
    /// that is once the device record it signed itself when joining is
    /// read. `None` until then: nothing is written, call again. A device that
    /// never finishes joining gets no grant. Returns its id.
    pub fn f3_pair_grants(
        &mut self,
        k6_public: &[u8],
        k8_public: &[u8],
        folders: &[String],
        role: &str,
    ) -> Result<Option<String>> {
        let role = parse_role(role)?;
        let joiner =
            crate::membership3::device_id(&crate::crypto::VerifyingKey::from_bytes(k6_public)?);
        let granted = self.enrolled3(Reach::StoragesOrLocal, |m| {
            let Some(name) = m.devices.get(&joiner).map(|d| d.name.clone()) else {
                return Ok(None);
            };
            let ids = folders
                .iter()
                .map(|f| find_folder(m, f))
                .collect::<Result<Vec<_>>>()?;
            let dev = m.grant_to_joiner(&name, k6_public, k8_public, &ids, role)?;
            Ok(Some(hex::encode(dev)))
        })?;
        if granted.is_some() {
            match self.flush_records3() {
                Ok(f) if f.waiting > 0 => log::info!(
                    "{} membership changes of the pairing wait for a storage",
                    f.waiting
                ),
                Ok(_) => {}
                Err(e) => log::warn!("the pairing's folder grants wait to upload: {e:#}"),
            }
        }
        Ok(granted)
    }

    /// Device ids that hold a role in a folder but have no device record and
    /// no name anywhere: they were granted access and never joined (an older
    /// pairing that was not completed). With the folders they are listed in.
    /// Listed only; nothing is revoked.
    pub fn never_joined(&self) -> Vec<(String, Vec<String>)> {
        let m = &self.f3.members;
        let named: BTreeSet<DeviceId> = self
            .known_device_names()
            .into_iter()
            .map(|(id, _)| id)
            .collect();
        let mut out: BTreeMap<DeviceId, Vec<String>> = BTreeMap::new();
        for (id, folder) in &m.registry.folders {
            let epoch = m.registry.epochs.get(id).map_or(0, |e| e.current());
            for p in folder.participants() {
                let dev = DeviceId::from_bytes(&p.device);
                if m.devices.get(&p.device).is_none()
                    && !m.revoked.contains(&p.device)
                    // Another person's device in a shared folder has a
                    // member entry instead of a device record.
                    && !m.members.members.keys().any(|(_, d)| *d == p.device)
                    && !named.contains(&dev)
                    && m.registry.role(&p.device, id, epoch).is_some()
                {
                    out.entry(dev).or_default().push(folder.shown.clone());
                }
            }
        }
        out.into_iter()
            .map(|(d, folders)| (d.to_string(), folders))
            .collect()
    }
}

/// The six words compared ignoring case and spacing.
fn fingerprint_matches(a: &str, b: &str) -> bool {
    let norm = |s: &str| {
        s.split_whitespace()
            .map(str::to_lowercase)
            .collect::<Vec<_>>()
            .join(" ")
    };
    norm(a) == norm(b)
}

/// The membership was read when it was opened, and every change refreshes
/// it: no second read of the storages here.
fn members_of(m: &mut Membership<'_>, id: &Id16) -> Result<FolderMembers> {
    let epochs = m.folder_epochs(id);
    let epoch = epochs.current();
    let unresolved_epochs = epochs.unresolved();
    let st = m
        .registry
        .get(id)
        .cloned()
        .ok_or_else(|| anyhow!("no such folder"))?;
    let participants = st
        .participants()
        .into_iter()
        .filter(|p| m.registry.role(&p.device, id, epoch).is_some())
        .map(|p| member_view(m, &p.device, p.role.as_str()))
        .collect();
    let denied = st
        .entries
        .iter()
        .filter(|(d, (r, _))| r.is_none() || m.registry.role(d, id, epoch).is_none())
        .map(|(d, _)| member_view(m, d, "denied"))
        .collect();
    let pending = m
        .list_requests(id)?
        .iter()
        .map(|r| request_view(m, r))
        .collect();
    Ok(FolderMembers {
        folder_id: hex::encode(id),
        folder: st.shown.clone(),
        epoch,
        your_role: m.registry.role(&m.me, id, epoch).map(role_text),
        participants,
        denied,
        pending,
        unresolved_epochs,
    })
}
