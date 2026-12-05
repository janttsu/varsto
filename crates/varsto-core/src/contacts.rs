// SPDX-License-Identifier: AGPL-3.0-only
//! Contact cards and short codes (spec 93.1): how one Varsto user gives
//! another what is needed to write to them, without sharing a vault, a
//! folder or a storage.
//!
//! A card names a person (a free text name), the rendezvous server that
//! holds their mailbox, a random 16-byte mailbox id and up to eight
//! devices with their public keys (K6 signing, K8 KEM, each with its
//! algorithm tag). It is signed by one of its own devices' K6 (hybrid
//! Ed25519 + ML-DSA-87), so it proves itself but proves nothing about the
//! person: that is what the six words and the out-of-band check are for.
//!
//! A card is too large for a QR code (every device brings 4.2 KB of keys),
//! so it is published sealed in a `card` slot of the rendezvous server and
//! the person hands out a short code, `vcc1.<url>.<card tag>.<BLAKE3 of
//! the card>`, which fits a QR code or a `varsto://contact?code=` link. The
//! fetcher reads the slot, checks the hash against the code and the
//! signature against the card, and only then keeps it.

use crate::crypto::{self, SecretKey, SigningKey, VerifyingKey};
use crate::kem::EncapsKey;
use crate::record::Id16;
use crate::rendezvous::proto::{Tag, CARD_BLOB_MAX};
use anyhow::{anyhow, bail, Result};
use base64::Engine as _;
use serde::{Deserialize, Serialize};

/// The card format version.
pub const CARD_VERSION: u8 = 1;
/// Most devices on a card.
pub const MAX_CARD_DEVICES: usize = 8;
/// Longest name (bytes).
pub const MAX_NAME: usize = 64;
/// Longest rendezvous URL (bytes).
pub const MAX_URL: usize = 200;
/// Prefix of a short code.
pub const CODE_PREFIX: &str = "vcc1";
/// The link form of a short code.
pub const LINK_PREFIX: &str = "varsto://contact?code=";

/// One device of a card.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CardDevice {
    pub id: Id16,
    /// K6 public key (`VerifyingKey::to_bytes`), hybrid.
    pub sign_pub: Vec<u8>,
    /// `algs::sig` id of K6.
    pub sig_alg: u8,
    /// K8 public key (`EncapsKey::to_bytes`).
    pub kem_pub: Vec<u8>,
    /// `algs::kem` id of K8.
    pub kem_alg: u8,
}

impl CardDevice {
    pub fn verifying_key(&self) -> Result<VerifyingKey> {
        let k = VerifyingKey::from_bytes(&self.sign_pub)?;
        if !k.is_hybrid() {
            bail!("a card device key must be Ed25519 + ML-DSA-87");
        }
        Ok(k)
    }
    pub fn encaps_key(&self) -> Result<EncapsKey> {
        EncapsKey::from_bytes(&self.kem_pub)
    }
    /// Six words of this device's keys, as `fingerprint::of_keys` gives.
    pub fn words(&self) -> String {
        crate::fingerprint::of_keys(&self.sign_pub, &self.kem_pub)
    }
}

/// A contact card: signed by one of its devices.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Card {
    pub v: u8,
    pub name: String,
    /// Base URL of the rendezvous server that holds the mailbox.
    pub url: String,
    /// Random 16-byte mailbox id: the intro tag derives from it.
    pub mailbox: Id16,
    /// Rises with every change of the card.
    pub serial: u64,
    /// Unix seconds when the card was made.
    pub issued: i64,
    pub devices: Vec<CardDevice>,
    /// The device whose K6 signed the card.
    pub signer: Id16,
    pub sig: Vec<u8>,
    /// Proof of possession: for every device other than the signer, that
    /// device's own K6 signature over the same bytes the signer signed. A
    /// card cannot list a key whose holder did not agree to be on it.
    #[serde(default)]
    pub proofs: Vec<DeviceProof>,
}

/// One device's signature over the card it is listed on.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceProof {
    pub id: Id16,
    pub sig: Vec<u8>,
}

impl Card {
    /// A card for `devices`, signed by `key` (the K6 of `signer`).
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        name: &str,
        url: &str,
        mailbox: Id16,
        serial: u64,
        issued: i64,
        devices: Vec<CardDevice>,
        signer: Id16,
        key: &SigningKey,
    ) -> Result<Card> {
        let mut card = Card {
            v: CARD_VERSION,
            name: name.to_string(),
            url: url.to_string(),
            mailbox,
            serial,
            issued,
            devices,
            signer,
            sig: Vec::new(),
            proofs: Vec::new(),
        };
        card.sig = key.sign(&card.signed_bytes());
        card.check()?;
        Ok(card)
    }

    /// A card with the other devices' proofs (each `(id, signature)` made
    /// by that device's K6 over [`Card::signed_bytes`]).
    pub fn with_proofs(mut self, proofs: Vec<DeviceProof>) -> Result<Card> {
        self.proofs = proofs;
        self.check()?;
        Ok(self)
    }

    /// What the signer and every other listed device sign.
    pub fn signed_bytes(&self) -> Vec<u8> {
        let plain = (
            self.v,
            &self.name,
            &self.url,
            &self.mailbox,
            self.serial,
            self.issued,
            &self.devices,
            &self.signer,
        );
        let body = postcard::to_stdvec(&plain).unwrap_or_default();
        crypto::aad("letter-card", &[&body])
    }

    pub fn encode(&self) -> Vec<u8> {
        postcard::to_stdvec(self).unwrap_or_default()
    }

    /// Parse and check a card: sizes, algorithm ids, keys and signature.
    pub fn decode(bytes: &[u8]) -> Result<Card> {
        if bytes.len() > CARD_BLOB_MAX {
            bail!("a contact card larger than {CARD_BLOB_MAX} bytes");
        }
        let (card, tail): (Card, &[u8]) =
            postcard::take_from_bytes(bytes).map_err(|e| anyhow!("contact card: {e}"))?;
        if !tail.is_empty() {
            bail!("bytes after the contact card");
        }
        card.check()?;
        Ok(card)
    }

    /// BLAKE3 of the encoded card: what the short code pins.
    pub fn hash(&self) -> [u8; 32] {
        crypto::hash(&self.encode())
    }

    /// Everything that needs no network: version, sizes, the URL, the
    /// device list, every key and algorithm id, and the signature.
    pub fn check(&self) -> Result<()> {
        if self.v != CARD_VERSION {
            bail!("contact card version {}", self.v);
        }
        if self.name.trim().is_empty() || self.name.len() > MAX_NAME {
            bail!("a contact card needs a name of at most {MAX_NAME} bytes");
        }
        if self.name.chars().any(char::is_control) {
            bail!("a card name has no control characters");
        }
        if self.url.len() > MAX_URL {
            bail!("the card's server address is too long");
        }
        crate::rendezvous::BaseUrl::parse(&self.url)?;
        if self.devices.is_empty() || self.devices.len() > MAX_CARD_DEVICES {
            bail!("a contact card lists 1 to {MAX_CARD_DEVICES} devices");
        }
        let mut seen = std::collections::BTreeSet::new();
        for d in &self.devices {
            if !seen.insert(d.id) {
                bail!("a device twice on a contact card");
            }
            crate::algs::check_sig_alg(d.sig_alg).map_err(|e| anyhow!("{e}"))?;
            crate::algs::check_kem_alg(d.kem_alg).map_err(|e| anyhow!("{e}"))?;
            d.verifying_key()?;
            d.encaps_key()?;
        }
        let sb = self.signed_bytes();
        for d in self.devices.iter().filter(|d| d.id != self.signer) {
            let proof = self
                .proofs
                .iter()
                .find(|p| p.id == d.id)
                .ok_or_else(|| anyhow!("a device on the card did not sign it"))?;
            d.verifying_key()?
                .verify(crypto::SIG_ALG, &sb, &proof.sig)
                .map_err(|_| anyhow!("a device on the card has a bad proof of possession"))?;
        }
        if self.proofs.len() != self.devices.len().saturating_sub(1) {
            bail!("a proof on the card for a device it does not list");
        }
        let signer = self
            .device(&self.signer)
            .ok_or_else(|| anyhow!("the card is signed by a device it does not list"))?;
        signer
            .verifying_key()?
            .verify(crypto::SIG_ALG, &self.signed_bytes(), &self.sig)
            .map_err(|_| anyhow!("the contact card's signature does not verify"))
    }

    pub fn device(&self, id: &Id16) -> Option<&CardDevice> {
        self.devices.iter().find(|d| d.id == *id)
    }

    /// The six words of the card, to compare out of band: derived from the
    /// card hash, so they bind the name, the server, the mailbox and every
    /// device key.
    pub fn words(&self) -> String {
        words_of_hash(&self.hash())
    }

    /// Whether `newer` may replace this card without the person checking it
    /// again: the same mailbox, a higher serial, and signed by a device key
    /// this card already lists (the same key, not just the same device id).
    /// A card whose signer key is new (a rotated device, a stranger who
    /// found the tag) returns the reason and waits for the person.
    pub fn accepts_update(&self, newer: &Card) -> Result<(), String> {
        if newer.mailbox != self.mailbox {
            return Err("the card names another mailbox".into());
        }
        if newer.serial <= self.serial {
            return Err("the card is not newer".into());
        }
        // A verified person vouched for these keys: another set of devices
        // is a new card to compare, however it is signed.
        let keys = |c: &Card| {
            let mut v: Vec<(Id16, Vec<u8>, Vec<u8>)> = c
                .devices
                .iter()
                .map(|d| (d.id, d.sign_pub.clone(), d.kem_pub.clone()))
                .collect();
            v.sort();
            v
        };
        if keys(self) != keys(newer) {
            return Err("the devices on the card changed: compare the six words again".into());
        }
        let known = self
            .device(&newer.signer)
            .zip(newer.device(&newer.signer))
            .is_some_and(|(old, new)| old.sign_pub == new.sign_pub);
        if !known {
            return Err(
                "the card is signed by a key you have not seen: compare the six words again".into(),
            );
        }
        Ok(())
    }

    /// Seal for the `card` slot under `tag`: anyone who holds the short
    /// code (and so the tag) opens it; the server does not.
    pub fn seal(&self, tag: &Tag) -> Result<Vec<u8>> {
        let blob = crypto::encrypt(&seal_key(tag), &seal_aad(tag), &self.encode())?;
        if blob.len() > CARD_BLOB_MAX {
            bail!("the contact card is too large for the server");
        }
        Ok(blob)
    }

    /// Open a sealed slot blob and check the card.
    pub fn open(tag: &Tag, blob: &[u8]) -> Result<Card> {
        if blob.len() > CARD_BLOB_MAX {
            bail!("a contact card slot larger than {CARD_BLOB_MAX} bytes");
        }
        let plain = crypto::decrypt(&seal_key(tag), &seal_aad(tag), blob)?;
        Card::decode(&plain)
    }
}

fn seal_key(tag: &Tag) -> SecretKey {
    SecretKey(blake3::derive_key("varsto letter card seal v1", tag))
}

fn seal_aad(tag: &Tag) -> Vec<u8> {
    crypto::aad("letter-card-slot", &[tag])
}

/// Six words over a card hash.
pub fn words_of_hash(hash: &[u8; 32]) -> String {
    crate::fingerprint::words(&blake3::derive_key("varsto letter card words v1", hash))
}

/// What a short code says: where to look and what to find there.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShortCode {
    pub url: String,
    pub tag: Tag,
    pub hash: [u8; 32],
}

impl ShortCode {
    pub fn new(url: &str, tag: Tag, hash: [u8; 32]) -> ShortCode {
        ShortCode {
            url: url.to_string(),
            tag,
            hash,
        }
    }

    /// `vcc1.<base64url url>.<hex tag>.<hex hash>`.
    pub fn text(&self) -> String {
        format!(
            "{CODE_PREFIX}.{}.{}.{}",
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(self.url.as_bytes()),
            hex::encode(self.tag),
            hex::encode(self.hash)
        )
    }

    /// The `varsto://contact?code=` link form.
    pub fn link(&self) -> String {
        format!("{LINK_PREFIX}{}", self.text())
    }

    /// Parse a code or a link; white space around it is ignored.
    pub fn parse(s: &str) -> Result<ShortCode> {
        let s = s.trim();
        let s = s.strip_prefix(LINK_PREFIX).unwrap_or(s);
        let parts: Vec<&str> = s.split('.').collect();
        let [prefix, url, tag, hash] = parts.as_slice() else {
            bail!("a contact code looks like {CODE_PREFIX}.<server>.<tag>.<hash>");
        };
        if *prefix != CODE_PREFIX {
            bail!("not a contact code (it starts with {CODE_PREFIX})");
        }
        let url = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(url)
            .map_err(|_| anyhow!("the server part of the code is damaged"))?;
        let url = String::from_utf8(url).map_err(|_| anyhow!("the server part is not text"))?;
        if url.len() > MAX_URL {
            bail!("the server part of the code is too long");
        }
        crate::rendezvous::BaseUrl::parse(&url)?;
        let tag: Tag = hex::decode(tag)
            .ok()
            .and_then(|b| b.try_into().ok())
            .ok_or_else(|| anyhow!("the tag part of the code is damaged"))?;
        let hash: [u8; 32] = hex::decode(hash)
            .ok()
            .and_then(|b| b.try_into().ok())
            .ok_or_else(|| anyhow!("the hash part of the code is damaged"))?;
        Ok(ShortCode { url, tag, hash })
    }

    /// Check a fetched card against the code: the hash must match.
    pub fn check_card(&self, card: &Card) -> Result<()> {
        if !crypto::ct_eq(&card.hash(), &self.hash) {
            bail!("the card found there is not the one the code names (hash differs)");
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kem::DecapsKey;

    pub(crate) fn device(key: &SigningKey, kem: &DecapsKey) -> CardDevice {
        let sign_pub = key.public().to_bytes();
        CardDevice {
            id: {
                let mut id = [0u8; 16];
                id.copy_from_slice(&crypto::hash(&sign_pub)[..16]);
                id
            },
            sign_pub,
            sig_alg: crate::algs::sig::ED25519_MLDSA87,
            kem_pub: kem.public().to_bytes(),
            kem_alg: crate::algs::kem::X25519_MLKEM1024,
        }
    }

    fn card(name: &str, serial: u64, key: &SigningKey) -> Card {
        let kem = DecapsKey::generate();
        let d = device(key, &kem);
        Card::new(
            name,
            "http://127.0.0.1:9",
            [7; 16],
            serial,
            1_800_000_000,
            vec![d.clone()],
            d.id,
            key,
        )
        .unwrap()
    }

    #[test]
    fn a_card_round_trips_and_its_code_pins_it() {
        let key = SigningKey::generate();
        let c = card("Ann", 1, &key);
        let back = Card::decode(&c.encode()).unwrap();
        assert_eq!(back, c);
        let code = ShortCode::new(&c.url, [3; 16], c.hash());
        let parsed = ShortCode::parse(&code.text()).unwrap();
        assert_eq!(parsed, code);
        assert_eq!(ShortCode::parse(&code.link()).unwrap(), code);
        assert_eq!(
            ShortCode::parse(&format!("  {}\n", code.text())).unwrap(),
            code
        );
        parsed.check_card(&c).unwrap();
        let other = card("Ann", 1, &key);
        assert!(
            parsed.check_card(&other).is_err(),
            "another card, another hash"
        );
        assert_eq!(c.words().split(' ').count(), 6);
        assert_ne!(c.words(), other.words());
    }

    #[test]
    fn a_damaged_or_forged_card_is_refused() {
        let key = SigningKey::generate();
        let c = card("Ann", 1, &key);
        let mut bytes = c.encode();
        let n = bytes.len();
        bytes[n / 2] ^= 1;
        assert!(Card::decode(&bytes).is_err());
        // Another key's signature.
        let mut forged = c.clone();
        forged.sig = SigningKey::generate().sign(&forged.signed_bytes());
        assert!(forged.check().is_err());
        // A changed name under the old signature.
        let mut renamed = c.clone();
        renamed.name = "Bea".into();
        assert!(renamed.check().is_err());
        // A signature by a device the card does not list.
        let mut other = c.clone();
        other.signer = [9; 16];
        assert!(other.check().is_err());
        // Ed25519-only keys and signatures are not accepted.
        let legacy = SigningKey::from_bytes(&[5; 32]).unwrap();
        let kem = DecapsKey::generate();
        let d = CardDevice {
            id: [1; 16],
            sign_pub: legacy.public().to_bytes(),
            sig_alg: crate::algs::sig::ED25519,
            kem_pub: kem.public().to_bytes(),
            kem_alg: crate::algs::kem::X25519_MLKEM1024,
        };
        assert!(Card::new(
            "Ann",
            "http://127.0.0.1:9",
            [7; 16],
            1,
            0,
            vec![d],
            [1; 16],
            &legacy
        )
        .is_err());
    }

    #[test]
    fn only_a_card_signed_by_a_known_key_updates_without_asking() {
        let key = SigningKey::generate();
        let kem = DecapsKey::generate();
        let d = device(&key, &kem);
        let mk = |serial, k: &SigningKey, d: &CardDevice| {
            Card::new(
                "Ann",
                "http://127.0.0.1:9",
                [7; 16],
                serial,
                0,
                vec![d.clone()],
                d.id,
                k,
            )
            .unwrap()
        };
        let old = mk(1, &key, &d);
        assert!(old.accepts_update(&mk(2, &key, &d)).is_ok());
        assert!(old.accepts_update(&mk(1, &key, &d)).is_err(), "not newer");
        // The same device id with a new key: a rotation nobody vouched for.
        let key2 = SigningKey::generate();
        let mut d2 = device(&key2, &kem);
        d2.id = d.id;
        assert!(old.accepts_update(&mk(3, &key2, &d2)).is_err());
        // Another mailbox is never an update.
        let mut moved = mk(5, &key, &d);
        moved.mailbox = [8; 16];
        moved.sig = key.sign(&moved.signed_bytes());
        assert!(old.accepts_update(&moved).is_err());
    }

    #[test]
    fn a_sealed_card_opens_only_under_its_tag() {
        let key = SigningKey::generate();
        let c = card("Ann", 1, &key);
        let blob = c.seal(&[4; 16]).unwrap();
        assert_eq!(Card::open(&[4; 16], &blob).unwrap(), c);
        assert!(Card::open(&[5; 16], &blob).is_err());
    }

    #[test]
    fn bad_codes_are_refused() {
        for bad in [
            "",
            "vcc1",
            "vcc2.aHR0cDovLzEyNy4wLjAuMTo5.00.00",
            "vcc1.!!!.00112233445566778899aabbccddeeff.00",
            "vcc1.aHR0cDovLzEyNy4wLjAuMTo5.0011.0011",
            "vcc1.aHR0cDovL2V2aWwuZXhhbXBsZQ.00112233445566778899aabbccddeeff.00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
        ] {
            assert!(ShortCode::parse(bad).is_err(), "{bad}");
        }
    }

    /// A card for two devices: `a` signs, `b` proves possession (or not).
    fn two_device_card(a: &SigningKey, b: &SigningKey, proof_by: &SigningKey) -> Result<Card> {
        let (ka, kb) = (DecapsKey::generate(), DecapsKey::generate());
        let (da, db) = (device(a, &ka), device(b, &kb));
        let mut c = Card {
            v: CARD_VERSION,
            name: "Ann".into(),
            url: "http://127.0.0.1:9".into(),
            mailbox: [7; 16],
            serial: 1,
            issued: 1_800_000_000,
            devices: vec![da.clone(), db.clone()],
            signer: da.id,
            sig: Vec::new(),
            proofs: Vec::new(),
        };
        c.sig = a.sign(&c.signed_bytes());
        c.proofs = vec![DeviceProof {
            id: db.id,
            sig: proof_by.sign(&c.signed_bytes()),
        }];
        c.check().map(|_| c)
    }

    #[test]
    fn a_device_on_a_card_must_prove_it_holds_its_key() {
        let (a, b, other) = (
            SigningKey::generate(),
            SigningKey::generate(),
            SigningKey::generate(),
        );
        // The other device signed: fine.
        let c = two_device_card(&a, &b, &b).unwrap();
        assert_eq!(Card::decode(&c.encode()).unwrap(), c);
        // Someone else's signature in its place: refused.
        assert!(two_device_card(&a, &b, &other).is_err());
        // No proof at all: refused.
        let mut none = c.clone();
        none.proofs.clear();
        assert!(none.check().is_err());
        // A proof for a device the card does not list: refused.
        let mut extra = c.clone();
        extra.proofs.push(DeviceProof {
            id: [9; 16],
            sig: vec![0; 4],
        });
        assert!(extra.check().is_err());
    }

    #[test]
    fn a_changed_set_of_devices_is_never_a_silent_update() {
        let (a, b) = (SigningKey::generate(), SigningKey::generate());
        let one = card("Ann", 1, &a);
        // Same signing key, higher serial, but a device added.
        let mut two = two_device_card(&a, &b, &b).unwrap();
        two.mailbox = one.mailbox;
        two.serial = 2;
        assert!(one.accepts_update(&two).is_err());
    }
}
