// SPDX-License-Identifier: AGPL-3.0-only
//! `record::RecordTrust` from the registries: step (2) (signer keys from
//! accepted device records, or for a member of a shared folder from what
//! this vault knows of it in that folder) and step (3) (section 9's matrix
//! with the writer's role in the folder at the epoch its key_id names).
//!
//! The row of a writer: a device of this vault's registry is a full device
//! (owner, editor, viewer or without a grant in a folder; vault-wide for
//! vault records); a device known only as a member of a folder
//! (`MemberRegistry`) is a member editor or viewer of that folder and
//! nothing anywhere else.
//!
//! Folder records, folder epochs, grants and escrow pass step (3) for any
//! device of the vault: whether their writer was an owner is decided on
//! the body (the folder record replay, the epoch the grant names), where
//! the epoch and the entries' stamps are known. A device removed from the
//! vault is cut off by sequence, not by stamp: its `folder`, `grant` and
//! `escrow` records count only through the seq each stream had at removal
//! (`DeviceRegistry::registry_cuts`, spec 77.20), and only up to the first
//! number it had left empty. A later record, or one put under such an empty
//! number, is refused whatever stamp it carries.

use super::devices::DeviceRegistry;
use super::folders::FolderRegistry;
use super::members::MemberRegistry;
use super::{Role, VAULT_SCOPE};
use crate::crypto::VerifyingKey;
use crate::record::{section9_allows, Id16, KeyId, Kind, RecordTrust, WriterClass};
use std::collections::BTreeSet;

pub struct Trust<'a> {
    pub devices: &'a DeviceRegistry,
    /// Devices removed from the vault (accepted revocations).
    pub revoked: &'a BTreeSet<Id16>,
    pub folders: Option<&'a FolderRegistry>,
    /// Member devices of shared folders (other people's devices).
    pub members: Option<&'a MemberRegistry>,
}

impl Trust<'_> {
    /// Kinds whose writer stays trusted after its removal for what it
    /// wrote before (the epoch and stamp rules cut it off).
    fn survives_removal(kind: Kind, scope: &Id16) -> bool {
        *scope != VAULT_SCOPE
            && matches!(
                kind,
                Kind::Folder | Kind::ShareEpoch | Kind::Grant | Kind::Escrow
            )
            || Self::announced(kind)
    }

    /// Kinds a batch announces: a removed device's records of them count
    /// up to its cut-off (their announcements in its batches after it do
    /// not count).
    fn announced(kind: Kind) -> bool {
        matches!(
            kind,
            Kind::Manifest | Kind::BlockMap | Kind::Trash | Kind::Snapshot
        )
    }

    /// The role a record of `device` is judged with (`writer_role`). A
    /// device removed from the vault is denied in its folders by the
    /// removal; what it wrote before is judged with the role it held
    /// (spec 77.20: its manifests, maps, trash and snapshots count up to
    /// its cut-off, which step 5 enforces through the announcements). A
    /// device that has not read the folder epoch the removal made (it
    /// joined later and is no participant of it) has only the denial to
    /// go on, so the role cannot come from the epochs.
    fn role(&self, device: &Id16, folder: &Id16, epoch: u32) -> Option<Role> {
        let f = self.folders?;
        f.writer_role(device, folder, epoch).or_else(|| {
            self.revoked
                .contains(device)
                .then(|| f.former_role(device, folder))
                .flatten()
        })
    }

    /// The section 9 row of `device` in `folder` at `epoch`.
    pub fn class(&self, device: &Id16, folder: &Id16, epoch: u32) -> WriterClass {
        if self.devices.get(device).is_none() {
            return self.member_class(device, folder, epoch);
        }
        match self.role(device, folder, epoch) {
            Some(Role::Owner) => WriterClass::FullOwner,
            Some(Role::Editor) => WriterClass::FullEditor,
            Some(Role::Viewer) => WriterClass::FullViewer,
            None => WriterClass::FullNoGrant,
        }
    }

    /// The member rows: a device known as a member of `folder` with the
    /// editor role writes as a member editor, with the viewer role as a
    /// member viewer; owners are full devices of the vault, so a member
    /// listed as owner counts as an editor. Anyone else is untrusted.
    fn member_class(&self, device: &Id16, folder: &Id16, epoch: u32) -> WriterClass {
        if self.members.and_then(|m| m.get(folder, device)).is_none() {
            return WriterClass::Untrusted;
        }
        match self.role(device, folder, epoch) {
            Some(Role::Owner | Role::Editor) => WriterClass::MemberEditor,
            Some(Role::Viewer) => WriterClass::MemberViewer,
            None => WriterClass::Untrusted,
        }
    }

    /// A letter is sealed to one device the writer already knows: another
    /// device of this vault, or someone in a folder the writer belongs to.
    /// The body opens only with that device's K8.
    fn may_send_letter(&self, device: &Id16, key_id: &KeyId) -> bool {
        if self.revoked.contains(device) {
            return false;
        }
        let KeyId::Kem(recipient) = key_id else {
            return false;
        };
        if self.devices.get(device).is_some() {
            return true;
        }
        let Some(members) = self.members else {
            return false;
        };
        let folders = members.folders_of(device);
        if folders.is_empty() {
            return false;
        }
        self.devices.get(recipient).is_some()
            || folders.iter().any(|f| members.get(f, recipient).is_some())
    }

    /// The folder a member's record belongs to: its scope for folder
    /// kinds, the folder of a `share-ledger:` key for batches.
    fn member_folder(kind: Kind, scope: &Id16, key_id: Option<&KeyId>) -> Option<Id16> {
        match (kind, key_id) {
            (Kind::Batch, Some(KeyId::ShareLedger { folder, .. })) => Some(*folder),
            (Kind::Batch, None) if *scope != VAULT_SCOPE => Some(*scope),
            (Kind::Manifest | Kind::BlockMap | Kind::Trash, _) if *scope != VAULT_SCOPE => {
                Some(*scope)
            }
            _ => None,
        }
    }
}

impl RecordTrust for Trust<'_> {
    fn signer_key(&self, device: &Id16, kind: Kind, scope: &Id16) -> Option<VerifyingKey> {
        if self.revoked.contains(device) && !Self::survives_removal(kind, scope) {
            return None;
        }
        if let Some(k) = self.devices.signing_key(device) {
            return Some(k);
        }
        if kind == Kind::Letter {
            // A member has no device record. Any folder that lists them
            // carries the same K6.
            let members = self.members?;
            for folder in members.folders_of(device) {
                if let Some(k) = members.signing_key(&folder, device) {
                    return Some(k);
                }
            }
            return None;
        }
        let folder = Self::member_folder(kind, scope, None)?;
        self.members?.signing_key(&folder, device)
    }

    fn signer_keys_at(
        &self,
        device: &Id16,
        kind: Kind,
        scope: &Id16,
        seq: u64,
        epoch: Option<u32>,
        recipient: Option<Id16>,
    ) -> Vec<VerifyingKey> {
        if self.revoked.contains(device) && !Self::survives_removal(kind, scope) {
            return Vec::new();
        }
        if self.devices.eras.contains_key(device) {
            // A rotated device: a stream named by its device is signed by
            // the key in force at that number, a numbered kind (epochs) by
            // any key the device had.
            return if kind.device_in_name() {
                self.devices
                    .signing_key_at(device, kind, scope, seq, epoch, recipient)
                    .into_iter()
                    .collect()
            } else {
                self.devices.signing_keys(device)
            };
        }
        self.signer_key(device, kind, scope).into_iter().collect()
    }

    fn may_write(&self, device: &Id16, kind: Kind, scope: &Id16, key_id: &KeyId) -> bool {
        if kind == Kind::Letter {
            return self.may_send_letter(device, key_id);
        }
        if self.devices.get(device).is_none() {
            // A member device: its folder's rows only, under that folder's keys.
            let Some(folder) = Self::member_folder(kind, scope, Some(key_id)) else {
                return false;
            };
            let epoch = match key_id {
                KeyId::Meta { folder: f, epoch } | KeyId::ShareLedger { folder: f, epoch }
                    if *f == folder =>
                {
                    *epoch
                }
                _ => return false,
            };
            if self.revoked.contains(device) {
                return false;
            }
            return section9_allows(self.member_class(device, &folder, epoch), kind);
        }
        let revoked = self.revoked.contains(device);
        match kind {
            Kind::Device | Kind::DeviceKey => !revoked,
            Kind::Folder | Kind::ShareEpoch | Kind::Escrow => true,
            Kind::Grant => *scope != VAULT_SCOPE || !revoked,
            Kind::Request | Kind::Placement => !revoked,
            // A Strongroom's key wraps are its owners' to write.
            Kind::Strongroom => {
                !revoked
                    && self
                        .folders
                        .and_then(|f| f.get(scope))
                        .and_then(|s| s.role(device))
                        == Some(Role::Owner)
            }
            Kind::Manifest
            | Kind::BlockMap
            | Kind::Trash
            | Kind::Access
            | Kind::Notes
            | Kind::Thumbs => {
                let KeyId::Meta { epoch, .. } = key_id else {
                    return false;
                };
                (!revoked || Self::announced(kind))
                    && section9_allows(self.class(device, scope, *epoch), kind)
            }
            Kind::Batch => match key_id {
                KeyId::ShareLedger { folder, epoch } => {
                    !revoked && section9_allows(self.class(device, folder, *epoch), kind)
                }
                _ => !revoked,
            },
            _ => !revoked && section9_allows(WriterClass::FullVault, kind),
        }
    }

    fn seq_allowed(
        &self,
        device: &Id16,
        kind: Kind,
        scope: &Id16,
        seq: u64,
        epoch: Option<u32>,
        recipient: Option<Id16>,
    ) -> bool {
        if !self.revoked.contains(device) {
            return true;
        }
        // Vault grants are already refused above. Folder epochs are named
        // by the epoch number, not by a per-device stream.
        if !matches!(
            kind,
            Kind::Folder | Kind::Grant | Kind::Escrow | Kind::DeviceKey
        ) {
            return true;
        }
        if kind == Kind::Grant && *scope == VAULT_SCOPE {
            return true;
        }
        // A revocation that predates the cut-off field carries none.
        let Some(cuts) = self.devices.registry_cuts.get(device) else {
            return true;
        };
        let epoch = epoch.unwrap_or(0);
        let recipient = recipient.unwrap_or([0u8; 16]);
        match cuts.iter().find(|c| {
            c.kind == kind.code()
                && c.scope == *scope
                && c.epoch == epoch
                && c.recipient == recipient
        }) {
            Some(c) => seq <= c.seq,
            None => false,
        }
    }
}
