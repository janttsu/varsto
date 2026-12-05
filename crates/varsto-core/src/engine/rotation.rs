// SPDX-License-Identifier: AGPL-3.0-only
//! Rotating this device's K6 and K8 (spec 92). The device id stays; peers
//! take the new keys from a `device-key` record signed by the new and the
//! old K6, and refuse the old K6 for anything past the cut-off in it.
//!
//! Order of work: the ledger and the membership records are pushed first
//! (the cut-offs are read from the storages, so what is not there when the
//! record is written would count as signed by no valid key); the new keys
//! are sealed to `rotation-pending.enc`; the records go out (`device-key`,
//! `device`, a grant to itself per folder); the new keys replace the old
//! ones in `keys.enc` and `vault-keys.enc`; the ledger is re-anchored by a
//! checkpoint the new key signs. A run that stopped between two of these
//! picks the pending keys up again and finishes.

use super::*;
use crate::crypto::SigningKey;
use crate::kem::DecapsKey;
use zeroize::Zeroizing;

const PENDING_FILE: &str = "rotation-pending.enc";

/// What `rotate_device_keys` did.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RotationReport {
    pub device_id: String,
    /// 1 for the first rotation of this device.
    pub rotation: u64,
    /// Streams of the old key that were cut off.
    pub streams_cut: usize,
    /// Folders whose keys were re-sealed to the new K8.
    pub folders_resealed: usize,
    /// The ledger batch the re-anchoring checkpoint covers.
    pub ledger_checkpoint: u64,
}

#[derive(Serialize, Deserialize)]
struct Pending {
    signing_hex: String,
    kem_hex: String,
}

impl Drop for Pending {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.signing_hex.zeroize();
        self.kem_hex.zeroize();
    }
}

impl Engine {
    fn rotation_pending_key(&self) -> SecretKey {
        self.keys.master.derive("local-rotation-pending", &[])
    }

    fn rotation_pending_aad(&self) -> Vec<u8> {
        crypto::aad(
            "local-rotation-pending",
            &[
                self.vault.vault_id.as_str().as_bytes(),
                self.vault.device_id.as_str().as_bytes(),
            ],
        )
    }

    fn load_rotation_pending(&self) -> Result<Option<(SigningKey, DecapsKey)>> {
        let p = self.home.join(PENDING_FILE);
        if !p.exists() {
            return Ok(None);
        }
        let plain = Zeroizing::new(
            crypto::decrypt(
                &self.rotation_pending_key(),
                &self.rotation_pending_aad(),
                &std::fs::read(&p)?,
            )
            .context("open rotation-pending.enc")?,
        );
        let f: Pending = serde_json::from_slice(&plain)?;
        Ok(Some((
            SigningKey::from_bytes(&hex::decode(&f.signing_hex)?)?,
            DecapsKey::from_bytes(&hex::decode(&f.kem_hex)?)?,
        )))
    }

    fn save_rotation_pending(&self, sign: &SigningKey, kem: &DecapsKey) -> Result<()> {
        let f = Pending {
            signing_hex: hex::encode(sign.to_bytes()),
            kem_hex: hex::encode(kem.to_bytes()),
        };
        let plain = Zeroizing::new(serde_json::to_vec(&f)?);
        let blob = crypto::encrypt(
            &self.rotation_pending_key(),
            &self.rotation_pending_aad(),
            &plain,
        )?;
        util::write_atomic(&self.home.join(PENDING_FILE), &blob)
    }

    /// Replace this device's K6 and K8 with new ones. `passphrase` re-seals
    /// the key file; a wrong one is refused before anything is written.
    /// A device removed from the vault cannot rotate its keys.
    pub fn rotate_device_keys(&mut self, passphrase: &str) -> Result<RotationReport> {
        let subject = self.vault.device_id.to_string();
        crate::logged_op!("rotate device keys", subject, {
            self.rotate_device_keys_inner(passphrase)
        })
    }

    fn rotate_device_keys_inner(&mut self, passphrase: &str) -> Result<RotationReport> {
        if self.vault.member {
            bail!("a member device holds no device record of the owner's vault; it has no keys to rotate there");
        }
        self.ensure_active()?;
        // The passphrase must open the key file now: it seals the new one.
        Keys::load(
            &self.home,
            passphrase,
            &self.vault.vault_id,
            &self.vault.device_id,
        )
        .context("the passphrase does not open this device's keys")?;
        let me = self.me3();
        // Everything this device wrote must be on the storages before the
        // cut-offs are read from them.
        if let Err(e) = self.pull_ledger() {
            log::warn!("rotating keys without reading the storages first: {e:#}");
        }
        self.push_own_batches3()?;
        let head = self.f3.ledger.head(&me);
        for (spec, _) in self.metadata_storages(false)? {
            if self.f3.ledger.pushed_prefix(spec.name()) < head.seq {
                bail!(
                    "storage {} does not hold all of this device's ledger yet: sync first, then rotate the keys",
                    spec.name()
                );
            }
        }
        if let Err(e) = self.flush_records3() {
            log::warn!("membership records still waiting before the rotation: {e:#}");
        }
        let (new_sign, new_kem) = match self.load_rotation_pending()? {
            Some(k) => k,
            None => {
                let k = (SigningKey::generate(), DecapsKey::generate());
                self.save_rotation_pending(&k.0, &k.1)?;
                k
            }
        };
        let before = self.f3.members.devices.rotations_of(&me);
        self.with_members3(|m| m.rotate_keys(&new_sign, &new_kem))?
            .ok_or_else(|| anyhow!("this device has no storage to publish the rotation to"))?;
        let rotation = self.f3.members.devices.rotations_of(&me);
        let streams_cut = self
            .f3
            .members
            .devices
            .eras
            .get(&me)
            .and_then(|e| e.last())
            .map_or(0, |e| e.cuts.len());
        let folders_resealed = self.f3.members.granted.folders.len();
        // The records are out: the new keys take over here.
        let keys = Keys {
            master: self.keys.master.clone(),
            signer: SigningKey::from_bytes(&new_sign.to_bytes())?,
        };
        keys.save(
            &self.home,
            passphrase,
            &self.vault.vault_id,
            &self.vault.device_id,
        )?;
        self.keys = keys;
        self.epochs.kem = Some(DecapsKey::from_bytes(&new_kem.to_bytes())?);
        self.epochs.save(
            &self.home,
            &self.keys,
            &self.vault.vault_id,
            &self.vault.device_id,
        )?;
        let _ = std::fs::remove_file(self.home.join(PENDING_FILE));
        debug_assert!(rotation >= before);
        self.reset_view();
        let ledger_checkpoint = self.reanchor_ledger3()?;
        self.republish_own_peer_record();
        Ok(RotationReport {
            device_id: self.vault.device_id.to_string(),
            rotation,
            streams_cut,
            folders_resealed,
            ledger_checkpoint,
        })
    }

    /// Counter-sign the pending key rotation of another device of this
    /// vault (`device` is its name or id; `fingerprint` names the new key
    /// when several rotation records are visible). Check the fingerprint
    /// with the owner of that device first: the endorsement is what
    /// tells a real rotation from one made with a stolen retired key.
    pub fn endorse_device_rotation(
        &mut self,
        device: &str,
        fingerprint: Option<&str>,
    ) -> Result<String> {
        self.ensure_active()?;
        let fp = fingerprint.map(str::to_owned);
        self.with_members3(|m| {
            let id = super::membership3_ops::find_device(m, device)?;
            m.endorse_rotation(&id, fp.as_deref())
        })?
        .ok_or_else(|| anyhow!("this device has no storage to publish the endorsement to"))
    }

    /// What this device knows of the keys of `device` (a name or an id):
    /// how many times it rotated them, and the first 16 hex digits of the
    /// BLAKE3 hash of the K6 in force (to tell keys apart in a listing).
    pub fn device_key_state(&self, device: &str) -> Option<(u64, String)> {
        let id = members3::bin(&DeviceId::from_hex(device).ok()?).ok()?;
        let devices = &self.f3.members.devices;
        let k = devices.signing_key(&id)?;
        Some((
            devices.rotations_of(&id),
            hex::encode(&crypto::hash(&k.to_bytes())[..8]),
        ))
    }

    /// A checkpoint of this device's own ledger up to its newest batch,
    /// signed by the K6 in force (the new one after a rotation): the
    /// batches the old key signed stay readable through it (spec 92).
    /// Returns the batch it covers (0: no batches yet).
    pub(crate) fn reanchor_ledger3(&mut self) -> Result<u64> {
        let me = self.me3();
        let head = self.f3.ledger.head(&me);
        if head.seq == 0 {
            return Ok(0);
        }
        if head.base.as_ref().is_some_and(|b| b.seq >= head.seq) {
            return Ok(head.seq);
        }
        let (key_id, key) = self.ledger_key3()?;
        let own = self
            .f3
            .ledger
            .contribution(&me, head.seq, |id| self.key_for3(id))?;
        let parts =
            self.f3
                .ledger
                .seal_checkpoint(&me, head.seq, own, &key, &key_id, &self.keys.signer)?;
        for (_, backend) in self.metadata_storages(false)? {
            for p in &parts {
                backend.put_if_absent(
                    &crate::ledger3::checkpoint::checkpoint_key(&me, p.seq, p.part),
                    &p.encode(),
                )?;
            }
        }
        Ok(head.seq)
    }
}
