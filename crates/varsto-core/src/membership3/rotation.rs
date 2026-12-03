// SPDX-License-Identifier: AGPL-3.0-only
//! `device-key` records (spec 92): a device replaces its K6 and K8.
//!
//! A device id is the first 16 bytes of BLAKE3 of the K6 public key the
//! device enrolled with, so it does not change when the keys do. A rotation
//! is one record of the stream `vault/device-keys/<device>/`, numbered 1, 2,
//! ... in the order of the rotations. It carries the new K6 and K8 public
//! keys with their algorithm tags (`algs`), and two signatures: the envelope
//! is signed by the NEW K6 (the key the body carries, as a `device` record
//! is), and the body holds a signature of the K6 it replaces over a
//! transcript that names the vault, the device, the number, both keys and
//! the cut-offs. A record with only one of the two valid is refused.
//!
//! The cut-offs (`cuts`, as a revocation's) end, per stream, the run of
//! numbers the old key signed: the old key still verifies those, and nothing
//! above them. A stream the old key did not write has no cut-off, so the
//! old key signs nothing new anywhere. The ledger stream is among them, and
//! a checkpoint of it signed by the new key re-anchors the history.

use super::epochs::StreamCut;
use super::{Stamp, VAULT_SCOPE};
use crate::algs;
use crate::crypto::{self, SigningKey, VerifyingKey};
use crate::kem::EncapsKey;
use crate::record::{Id16, Kind, RecordBody, RecordMeta, RecordName, SignedRecord};
use crate::storage::Storage;
use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Most stream cut-offs one rotation lists.
pub const MAX_CUTS: usize = 1 << 16;

/// The body of a `device-key` record.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceKeyRecord {
    pub device: Id16,
    /// 1 for the first rotation; equals the record's seq.
    pub rotation: u64,
    /// The K6 this rotation replaces (the enrolment key for rotation 1).
    pub prev_sign_pub: Vec<u8>,
    /// The new K6 public key (`sig_alg` names its scheme).
    pub new_sign_pub: Vec<u8>,
    /// The new K8 public key (`kem_alg` names its scheme).
    pub new_kem_pub: Vec<u8>,
    pub sig_alg: u8,
    pub kem_alg: u8,
    /// Per stream, the last number the old key signed.
    pub cuts: Vec<StreamCut>,
    pub stamp: Stamp,
    /// Signature of the old K6 over [`DeviceKeyRecord::transcript`].
    pub prev_signature: Vec<u8>,
}

impl DeviceKeyRecord {
    /// What the old key signs.
    pub fn transcript(&self, vault: &Id16) -> Vec<u8> {
        let cuts = postcard::to_allocvec(&self.cuts).unwrap_or_default();
        crypto::aad(
            "device-key-rotation",
            &[
                vault,
                &self.device,
                &self.rotation.to_be_bytes(),
                &self.prev_sign_pub,
                &self.new_sign_pub,
                &self.new_kem_pub,
                &[self.sig_alg, self.kem_alg],
                &cuts,
                &self.stamp.lamport.to_be_bytes(),
            ],
        )
    }

    /// A rotation signed by the old key. The new key signs the envelope
    /// when the record is written (`record::RecordWriter` with the new
    /// signer).
    #[allow(clippy::too_many_arguments)]
    pub fn signed(
        vault: &Id16,
        device: Id16,
        rotation: u64,
        old: &SigningKey,
        new_sign_pub: &VerifyingKey,
        new_kem_pub: &EncapsKey,
        cuts: Vec<StreamCut>,
        stamp: Stamp,
    ) -> DeviceKeyRecord {
        let mut rec = DeviceKeyRecord {
            device,
            rotation,
            prev_sign_pub: old.public().to_bytes(),
            new_sign_pub: new_sign_pub.to_bytes(),
            new_kem_pub: new_kem_pub.to_bytes(),
            sig_alg: algs::sig::ED25519_MLDSA87,
            kem_alg: algs::kem::X25519_MLKEM1024,
            cuts,
            stamp,
            prev_signature: Vec::new(),
        };
        rec.prev_signature = old.sign(&rec.transcript(vault));
        rec
    }

    pub fn stream(device: Id16) -> crate::record::StreamRef {
        crate::record::StreamRef::new(Kind::DeviceKey, VAULT_SCOPE, device)
    }
}

impl RecordBody for DeviceKeyRecord {
    fn embedded_signing_key(&self) -> Option<Vec<u8>> {
        Some(self.new_sign_pub.clone())
    }

    fn check(&self, meta: &RecordMeta) -> Result<(), String> {
        if self.device != meta.device || meta.scope != VAULT_SCOPE {
            return Err("a device-key record is vault-wide and named by its device".into());
        }
        if self.rotation != meta.seq || self.rotation == 0 {
            return Err("the rotation number differs from the record's number".into());
        }
        algs::check_sig_alg(self.sig_alg).map_err(|e| e.to_string())?;
        algs::check_kem_alg(self.kem_alg).map_err(|e| e.to_string())?;
        if self.stamp.device != self.device {
            return Err("the stamp names another device".into());
        }
        if self.cuts.len() > MAX_CUTS {
            return Err("too many cut-offs".into());
        }
        let new = VerifyingKey::from_bytes(&self.new_sign_pub).map_err(|e| e.to_string())?;
        let old = VerifyingKey::from_bytes(&self.prev_sign_pub).map_err(|e| e.to_string())?;
        if !new.is_hybrid() || !old.is_hybrid() {
            return Err("a signing key is not hybrid".into());
        }
        if self.new_sign_pub == self.prev_sign_pub {
            return Err("the new signing key is the old one".into());
        }
        EncapsKey::from_bytes(&self.new_kem_pub).map_err(|e| e.to_string())?;
        // The second signature: the key being replaced agrees.
        old.verify(
            crypto::SIG_ALG,
            &self.transcript(&meta.vault),
            &self.prev_signature,
        )
        .map_err(|_| "the old key did not sign this rotation".to_string())
    }
}

/// One K6/K8 pair of a device's history, with the cut-offs that ended it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyEra {
    pub sign_pub: Vec<u8>,
    /// Empty when the era's K8 is not known (the device never published it).
    pub kem_pub: Vec<u8>,
    /// Per stream, the last number signed with this era's K6.
    pub cuts: Vec<StreamCut>,
}

impl KeyEra {
    pub fn cut(&self, kind: Kind, scope: &Id16, epoch: u32, recipient: &Id16) -> Option<u64> {
        self.cuts
            .iter()
            .find(|c| {
                c.kind == kind.code()
                    && c.scope == *scope
                    && c.epoch == epoch
                    && c.recipient == *recipient
            })
            .map(|c| c.seq)
    }
}

/// The cut-off of every stream `device` wrote on `storages`: the end of the
/// run of numbers from 1 that each hold a record `key_at` names the signer of
/// (a name that holds junk, or a record of another key, ends the run, so the
/// old key cannot be used to fill numbers after the rotation). Streams whose
/// name has no device (vault and folder epochs) are not listed: they are one
/// record per number and verify under any key the device had.
pub fn all_stream_cuts(
    storages: &[&dyn Storage],
    vault: &Id16,
    device: Id16,
    key_at: &dyn Fn(&RecordName) -> Option<VerifyingKey>,
) -> Result<Vec<StreamCut>> {
    let mut found: BTreeMap<(u8, Id16, u32, Id16), std::collections::BTreeSet<u64>> =
        BTreeMap::new();
    for storage in storages {
        for prefix in [
            "manifests/",
            "maps/",
            "trash/",
            "snapshots/",
            "vault/",
            "access/",
            "notes/",
            "thumbs/",
            "ledger/",
        ] {
            for name in storage.list(prefix)? {
                let Some(n) = RecordName::parse(&name) else {
                    continue;
                };
                if n.device != Some(device) || n.part != 0 {
                    continue;
                }
                // A rotation's own stream counts too: a later rotation
                // replaces the key that signed the earlier ones.
                let Ok(Some(bytes)) = storage.get_bounded(&name, crate::record::MAX_PART_READ)
                else {
                    continue;
                };
                let Ok(env) = SignedRecord::decode(&bytes) else {
                    continue;
                };
                // Device and rotation records carry their own key.
                let signed_by_pk = match n.kind {
                    Kind::Device | Kind::DeviceKey => continue,
                    _ => key_at(&n).is_some_and(|pk| env.verify(&pk).is_ok()),
                };
                if env.device != device
                    || env.vault != *vault
                    || env.seq != n.seq
                    || env.kind != n.kind.code()
                    || !signed_by_pk
                {
                    continue;
                }
                found
                    .entry((
                        n.kind.code(),
                        n.scope,
                        n.epoch.unwrap_or(0),
                        n.recipient.unwrap_or([0u8; 16]),
                    ))
                    .or_default()
                    .insert(n.seq);
            }
        }
    }
    Ok(found
        .into_iter()
        .filter_map(|((kind, scope, epoch, recipient), seqs)| {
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
        .collect())
}

