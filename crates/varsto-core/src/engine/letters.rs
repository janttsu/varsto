// SPDX-License-Identifier: AGPL-3.0-only
//! Letters to any Varsto user (spec 93): what the engine gives the
//! letterbox. The letterbox itself (`crate::letterbox`) holds its own state
//! file and does its own network calls, so the engine's lock is never held
//! while the rendezvous server is used.

use super::*;
use crate::contacts::{CardDevice, MAX_CARD_DEVICES};
use crate::letterbox::{Identity, Letterbox};

impl Engine {
    /// The letterbox of this device.
    pub fn letterbox(&self) -> Letterbox {
        Letterbox::open(&self.home)
    }

    /// This device's keys and the card it publishes: the device's name (the
    /// card shows the one set with `Letterbox::set_own_name` instead, if
    /// any), the rendezvous
    /// server of this vault, a mailbox id that every device of the vault
    /// derives alike, and the vault's other full devices (at most eight in
    /// all, this one first).
    pub fn letter_identity(&self) -> Result<Identity> {
        let url = crate::rendezvous::configured(&self.config.p2p).ok_or_else(|| {
            anyhow!(
                "letters need the rendezvous service: switch it on with `varsto p2p rendezvous on`"
            )
        })?;
        crate::rendezvous::BaseUrl::parse(&url)?;
        let kem = self
            .epochs
            .kem
            .as_ref()
            .ok_or_else(|| anyhow!("this device has no KEM key yet"))?;
        let signing = crate::crypto::SigningKey::from_bytes(&self.keys.signer.to_bytes())?;
        if !signing.is_hybrid() {
            bail!("this device has an Ed25519-only signing key; create a new vault (format 4)");
        }
        let me = self.me3();
        let mine = CardDevice {
            id: me,
            sign_pub: self.keys.signer.public().to_bytes(),
            sig_alg: crate::algs::sig::ED25519_MLDSA87,
            kem_pub: kem.public().to_bytes(),
            kem_alg: crate::algs::kem::X25519_MLKEM1024,
        };
        let mut devices = vec![mine];
        for (id, (rec, _)) in &self.f3.members.devices.devices {
            if *id == me || devices.len() >= MAX_CARD_DEVICES {
                continue;
            }
            let Some(k) = rec.signing_key().filter(|k| k.is_hybrid()) else {
                continue;
            };
            if rec.kem_key().is_none() {
                continue;
            }
            devices.push(CardDevice {
                id: *id,
                sign_pub: k.to_bytes(),
                sig_alg: crate::algs::sig::ED25519_MLDSA87,
                kem_pub: rec.kem_pub.clone(),
                kem_alg: crate::algs::kem::X25519_MLKEM1024,
            });
        }
        let mut mailbox = [0u8; 16];
        mailbox.copy_from_slice(
            &blake3::derive_key("varsto letter mailbox v1", self.root_key().as_bytes())[..16],
        );
        Ok(Identity {
            device: me,
            // The name on the card is `Letterbox::set_own_name`'s, if set.
            name: self.vault.device_name.clone(),
            signing,
            kem: crate::kem::DecapsKey::from_bytes(&kem.to_bytes())?,
            mailbox,
            url,
            devices,
        })
    }
}
