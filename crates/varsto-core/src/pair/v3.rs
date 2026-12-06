// SPDX-License-Identifier: AGPL-3.0-only
//! Pairing of format 3 (design sections 6 and 8). The SPAKE2 exchange is
//! the one of section 68, with three changes:
//!
//! - the joining device's hello carries its K6 (signing) and K8 (KEM)
//!   public keys and its name, and both key confirmations bind them, so a
//!   device in the middle that relays SPAKE2 cannot swap them;
//! - the offering device shows that name and the six-word fingerprint of
//!   the hello (`words_of_hello`) and asks the person before it
//!   sends anything (`Approve`);
//! - (format 4) the joiner adds an ephemeral hybrid KEM key (X25519 +
//!   ML-KEM-1024) to its hello and the offerer answers with a ciphertext to
//!   it; the shared secret is mixed into the session key, so a recorded
//!   exchange together with the code (which a quantum computer turns into
//!   the SPAKE2 key) still does not open the bundle;
//! - the six words the person compares are over the joiner's name, K6, K8
//!   and ephemeral key, so a device in the middle that swaps any of them
//!   shows different words and the offerer is refused;
//! - the vault key arrives sealed to the joiner's K8 inside the
//!   SPAKE2-sealed bundle: someone who learnt the code and ran the exchange
//!   still cannot open it without that K8.
//!
//! Discovery answers to `rendezvous(code)`, a tag derived from the code
//! (`derive("pair-rendezvous", code)`), instead of the code's first digits.

use super::{
    discover_rv, field, normalize, read_line, session_key, spake_ids, write_line, Attempt, Bundle,
    Offer, PairStream, WrongCode, CONNECT_TIMEOUT, IO_TIMEOUT,
};
use crate::crypto::{self, SecretKey, VerifyingKey};
use crate::kem::{DecapsKey, EncapsKey};
use anyhow::{anyhow, Context, Result};
use serde::{Deserialize, Serialize};
use spake2::{Ed25519Group, Password, Spake2};
use std::io::BufReader;
use std::net::{SocketAddr, TcpStream};
use std::sync::Arc;
use std::time::Duration;

/// The protocol number in the hello.
pub const VERSION: u64 = 4;

/// Who asks to join, as the offering device shows it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Joiner {
    pub name: String,
    /// K6 public key (`VerifyingKey::to_bytes`).
    pub signing_pub: Vec<u8>,
    /// K8 public key (`EncapsKey::to_bytes`).
    pub kem_pub: Vec<u8>,
    /// The six words over the name, both keys and the ephemeral key
    /// (`words_of_hello`): the ones the joining device shows.
    pub fingerprint: String,
}

/// Asks the person at the offering device whether `Joiner` may join (it
/// blocks until they answer; the interface shows name and fingerprint).
pub type Approve = Arc<dyn Fn(&Joiner) -> bool + Send + Sync>;

/// The discovery tag of a code: 10 bits of `derive("pair-rendezvous",
/// code)`, as decimal. Ten bits tell concurrent offers on one network apart
/// as well as three digits did and say as little about the code (a
/// listener narrows the 10^9 codes to about a million either way, and has
/// three online tries); unlike the digits, it is no part of the password.
pub fn rendezvous(digits: &str) -> String {
    let h = blake3::derive_key("e2ee-sync-format/3/pair-rendezvous", digits.as_bytes());
    (u16::from_le_bytes([h[0], h[1]]) & 0x3ff).to_string()
}

/// The keys and name of the hello, as both confirmations bind them.
fn transcript(name: &str, signing_pub: &[u8], kem_pub: &[u8], eph_pub: &[u8]) -> [u8; 32] {
    crypto::hash(&crypto::aad_for_format(
        crate::record::FORMAT,
        "pair-hello",
        &[name.as_bytes(), signing_pub, kem_pub, eph_pub],
    ))
}

/// The six words of a joining device: over the transcript of its hello
/// (name, K6, K8, ephemeral KEM key). The joiner shows them
/// (`PairingKeys::fingerprint`), the offerer shows what it received, and the
/// person compares; any swapped key or name gives different words.
pub fn words_of_hello(name: &str, signing_pub: &[u8], kem_pub: &[u8], eph_pub: &[u8]) -> String {
    crate::fingerprint::words(&blake3::derive_key(
        "varsto format-4 pairing words v1",
        &transcript(name, signing_pub, kem_pub, eph_pub),
    ))
}

/// Whether the words a person typed (or a caller passed) are the words of
/// `expected`: case, spacing and punctuation do not matter; the comparison
/// takes the same time wherever the words differ. Empty words never match.
pub fn words_match(expected: &str, given: &str) -> bool {
    let norm = |s: &str| {
        s.split(|c: char| !c.is_ascii_alphanumeric())
            .filter(|w| !w.is_empty())
            .map(|w| w.to_ascii_lowercase())
            .collect::<Vec<_>>()
            .join(" ")
    };
    let (a, b) = (norm(expected), norm(given));
    !a.is_empty() && crypto::ct_eq(a.as_bytes(), b.as_bytes())
}

/// The session key: the SPAKE2 key mixed with the ephemeral KEM secret, its
/// ciphertext and the transcript. Without the KEM secret the SPAKE2 key
/// (and so the code) is not enough.
fn mixed_key(spake_key: &SecretKey, kem_secret: &SecretKey, ct: &[u8], tr: &[u8; 32]) -> SecretKey {
    spake_key.derive("pair-session-4", &[kem_secret.as_bytes(), ct, tr])
}

fn confirm(key: &SecretKey, side: &str, transcript: &[u8; 32]) -> String {
    let mut msg = format!("varsto-pair/4 confirm {side}").into_bytes();
    msg.extend_from_slice(transcript);
    hex::encode(crypto::keyed_hash(key, &msg))
}

fn vault_key_aad(vault_id: &str, kem_pub: &[u8]) -> Vec<u8> {
    crypto::aad_for_format(
        crate::record::FORMAT,
        "pair-vault-key",
        &[vault_id.as_bytes(), &crypto::hash(kem_pub)],
    )
}

/// The vault key sealed to a K8: KEM ciphertext, then the key under the
/// KEM secret.
pub fn seal_vault_key(vault_id: &str, kem: &EncapsKey, vault_key: &SecretKey) -> Result<Vec<u8>> {
    let (ct, secret) = kem.encapsulate()?;
    let mut out = ct;
    out.extend_from_slice(&crypto::encrypt(
        &secret,
        &vault_key_aad(vault_id, &kem.to_bytes()),
        vault_key.as_bytes(),
    )?);
    Ok(out)
}

/// Open a vault key sealed by `seal_vault_key` with this device's K8.
pub fn open_vault_key(vault_id: &str, kem: &DecapsKey, sealed: &[u8]) -> Result<SecretKey> {
    let ct = sealed
        .get(..crate::kem::CIPHERTEXT_LEN)
        .ok_or_else(|| anyhow!("sealed vault key too short"))?;
    let secret = kem.decapsulate(ct)?;
    let plain = crypto::decrypt(
        &secret,
        &vault_key_aad(vault_id, &kem.public().to_bytes()),
        &sealed[crate::kem::CIPHERTEXT_LEN..],
    )
    .context("the vault key is not sealed to this device")?;
    SecretKey::from_bytes(&plain)
}

/// What travels under the SPAKE2 key.
#[derive(Serialize, Deserialize)]
struct Payload {
    /// The bundle, its `vault_key` empty.
    bundle: Bundle,
    /// `seal_vault_key` to the joiner's K8, hex.
    vault_key: String,
    /// The same for every vault key epoch (the bundle's `vault_epochs`,
    /// which is not sent): `(epoch, sealed hex)`; absent when the sender
    /// offers no offline join.
    #[serde(default)]
    vault_epochs: Option<Vec<(u32, String)>>,
}

impl Offer {
    /// Open a format-3 offer: `bundle` (whose `vault_key` is not sent) and
    /// the vault key, which goes sealed to the joiner's K8 once `approve`
    /// said yes.
    pub fn start_v3(bundle: Bundle, vault_key: SecretKey, approve: Approve) -> Result<Offer> {
        Offer::start_v3_with(bundle, vault_key, approve, None)
    }

    /// `start_v3`, registered at the rendezvous service at `rendezvous`
    /// too (`rendezvous::configured`; section 83.9) so that a device on
    /// another network can pair through its relay.
    pub fn start_v3_with(
        bundle: Bundle,
        vault_key: SecretKey,
        approve: Approve,
        rendezvous: Option<&str>,
    ) -> Result<Offer> {
        Offer::start_with(&self::rendezvous, rendezvous, move |stream, digits| {
            offer_exchange(stream, digits, &bundle, &vault_key, &approve)
        })
    }
}

fn offer_exchange(
    stream: Box<dyn PairStream>,
    digits: &str,
    bundle: &Bundle,
    vault_key: &SecretKey,
    approve: &Approve,
) -> Result<String, Attempt> {
    let broken = |_| Attempt::Broken;
    stream
        .set_timeouts(Some(IO_TIMEOUT), Some(IO_TIMEOUT))
        .map_err(broken)?;
    let mut r = BufReader::new(stream);
    let hello = read_line(&mut r).map_err(|_| Attempt::Broken)?;
    if hello.get("v").and_then(|v| v.as_u64()) != Some(VERSION) {
        return Err(Attempt::Broken);
    }
    let name = field(&hello, "name").map_err(|_| Attempt::Broken)?;
    let hexf = |k: &str| {
        field(&hello, k)
            .ok()
            .and_then(|v| hex::decode(v).ok())
            .ok_or(Attempt::Broken)
    };
    let (msg_b, k6, k8, eph) = (hexf("spake")?, hexf("k6")?, hexf("k8")?, hexf("eph")?);
    // Keys that do not parse are no hello at all.
    VerifyingKey::from_bytes(&k6).map_err(|_| Attempt::Broken)?;
    let kem = EncapsKey::from_bytes(&k8).map_err(|_| Attempt::Broken)?;
    let eph_key = EncapsKey::from_bytes(&eph).map_err(|_| Attempt::Broken)?;
    let tr = transcript(&name, &k6, &k8, &eph);
    let (ida, idb) = spake_ids();
    let (spake, msg_a) = Spake2::<Ed25519Group>::start_a(&Password::new(digits), &ida, &idb);
    let spake_key = spake
        .finish(&msg_b)
        .ok()
        .and_then(|k| session_key(&k).ok())
        .ok_or(Attempt::Broken)?;
    let (ct, kem_secret) = eph_key.encapsulate().map_err(|_| Attempt::Broken)?;
    let key = mixed_key(&spake_key, &kem_secret, &ct, &tr);
    write_line(
        r.get_mut(),
        &serde_json::json!({
            "spake": hex::encode(msg_a),
            "kem_ct": hex::encode(&ct),
            "confirm": confirm(&key, "offer", &tr),
        }),
    )
    .map_err(|_| Attempt::Broken)?;
    let theirs = read_line(&mut r)
        .ok()
        .and_then(|reply| field(&reply, "confirm").ok());
    if !theirs
        .as_deref()
        .is_some_and(|t| crypto::ct_eq(t.as_bytes(), confirm(&key, "join", &tr).as_bytes()))
    {
        return Err(Attempt::Wrong);
    }
    let joiner = Joiner {
        fingerprint: words_of_hello(&name, &k6, &k8, &eph),
        name: name.clone(),
        signing_pub: k6,
        kem_pub: k8,
    };
    if !approve(&joiner) {
        let _ = write_line(r.get_mut(), &serde_json::json!({"error": "declined"}));
        return Err(Attempt::Declined(name));
    }
    let mut sent = bundle.clone();
    sent.vault_key = String::new();
    sent.vault_epochs = None;
    let vault_epochs = match &bundle.vault_epochs {
        None => None,
        Some(list) => {
            let mut sealed = Vec::new();
            for e in list {
                let k = SecretKey::from_hex(&e.key).map_err(|_| Attempt::Broken)?;
                let c = seal_vault_key(&bundle.vault_id, &kem, &k).map_err(|_| Attempt::Broken)?;
                sealed.push((e.epoch, hex::encode(c)));
            }
            Some(sealed)
        }
    };
    let payload = Payload {
        vault_epochs,
        vault_key: hex::encode(
            seal_vault_key(&bundle.vault_id, &kem, vault_key).map_err(|_| Attempt::Broken)?,
        ),
        bundle: sent,
    };
    let plain = serde_json::to_vec(&payload).map_err(|_| Attempt::Broken)?;
    let sealed = crypto::encrypt(
        &key.derive("pair-bundle-4", &[]),
        b"varsto-pair-bundle-4",
        &plain,
    )
    .map_err(|_| Attempt::Broken)?;
    write_line(
        r.get_mut(),
        &serde_json::json!({"bundle": hex::encode(sealed)}),
    )
    .map_err(|_| Attempt::Broken)?;
    let done = read_line(&mut r).map_err(|_| Attempt::Broken)?;
    if done.get("ok").and_then(|v| v.as_bool()) != Some(true) {
        return Err(Attempt::Broken);
    }
    Ok(name)
}

/// The keys a joining device makes before it pairs: K6 (signing) and K8
/// (KEM). Their public halves go into the hello, the person at the other
/// device compares their six words, and they become this device's keys
/// when it joins (`Engine::join_paired`).
pub struct PairingKeys {
    pub signer: crate::crypto::SigningKey,
    pub kem: DecapsKey,
    /// The ephemeral KEM key of this pairing attempt (format 4): its
    /// shared secret is mixed into the session key and never stored.
    eph: DecapsKey,
}

crate::redacted_opaque!(PairingKeys);

impl PairingKeys {
    pub fn generate() -> PairingKeys {
        PairingKeys {
            signer: crate::crypto::SigningKey::generate(),
            kem: DecapsKey::generate(),
            eph: DecapsKey::generate(),
        }
    }

    /// The six words the offering device shows for this device when it
    /// joins as `name`; the person compares them with what this device
    /// displays.
    pub fn fingerprint(&self, name: &str) -> String {
        words_of_hello(
            name,
            &self.signer.public().to_bytes(),
            &self.kem.public().to_bytes(),
            &self.eph.public().to_bytes(),
        )
    }

    /// The keys of the hello of a device called `name`.
    pub fn join_keys<'a>(&'a self, name: &'a str) -> JoinKeys<'a> {
        JoinKeys {
            name,
            signing_pub: self.signer.public().to_bytes(),
            kem: &self.kem,
            eph: &self.eph,
        }
    }
}

/// The keys a joining device brings.
pub struct JoinKeys<'a> {
    pub name: &'a str,
    /// K6 public key.
    pub signing_pub: Vec<u8>,
    /// K8, whose public half goes in the hello and which opens the vault key.
    pub kem: &'a DecapsKey,
    /// The ephemeral KEM key of this attempt, `PairingKeys`' own.
    pub eph: &'a DecapsKey,
}

/// The person at the offering device said no.
#[derive(Debug)]
pub struct Declined;

impl std::fmt::Display for Declined {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("the other device did not let this one join")
    }
}

impl std::error::Error for Declined {}

/// Run the exchange with an offering device: the bundle and the vault key.
pub fn fetch(code: &str, keys: &JoinKeys<'_>, addr: SocketAddr) -> Result<(Bundle, SecretKey)> {
    normalize(code)?;
    let stream = TcpStream::connect_timeout(&addr, CONNECT_TIMEOUT)
        .with_context(|| format!("cannot reach {addr}"))?;
    fetch_over(code, keys, Box::new(stream))
}

/// `fetch` over a connection that is open already: TCP, or a session the
/// rendezvous service relays to the offering device (section 83.7).
pub fn fetch_over(
    code: &str,
    keys: &JoinKeys<'_>,
    stream: Box<dyn PairStream>,
) -> Result<(Bundle, SecretKey)> {
    let digits = normalize(code)?;
    // The person at the other device decides; give them time.
    stream.set_timeouts(Some(Duration::from_secs(300)), Some(IO_TIMEOUT))?;
    let mut r = BufReader::new(stream);
    let k8 = keys.kem.public().to_bytes();
    let eph = keys.eph.public().to_bytes();
    let tr = transcript(keys.name, &keys.signing_pub, &k8, &eph);
    let (ida, idb) = spake_ids();
    let (spake, msg_b) = Spake2::<Ed25519Group>::start_b(&Password::new(&digits), &ida, &idb);
    write_line(
        r.get_mut(),
        &serde_json::json!({
            "v": VERSION,
            "name": keys.name,
            "spake": hex::encode(msg_b),
            "k6": hex::encode(&keys.signing_pub),
            "k8": hex::encode(&k8),
            "eph": hex::encode(&eph),
        }),
    )?;
    let answer = read_line(&mut r)?;
    let msg_a = hex::decode(field(&answer, "spake")?)?;
    let spake_key = session_key(
        &spake
            .finish(&msg_a)
            .map_err(|e| anyhow!("pairing failed: {e}"))?,
    )?;
    let ct = hex::decode(field(&answer, "kem_ct")?)?;
    let kem_secret = keys
        .eph
        .decapsulate(&ct)
        .context("the offering device's key exchange is not valid")?;
    let key = mixed_key(&spake_key, &kem_secret, &ct, &tr);
    if !crypto::ct_eq(
        field(&answer, "confirm")?.as_bytes(),
        confirm(&key, "offer", &tr).as_bytes(),
    ) {
        let _ = write_line(r.get_mut(), &serde_json::json!({"error": "wrong code"}));
        return Err(WrongCode.into());
    }
    write_line(
        r.get_mut(),
        &serde_json::json!({"confirm": confirm(&key, "join", &tr)}),
    )?;
    let reply = read_line(&mut r)?;
    if reply.get("error").and_then(|e| e.as_str()) == Some("declined") {
        return Err(Declined.into());
    }
    let sealed = hex::decode(field(&reply, "bundle")?)?;
    let plain = crypto::decrypt(
        &key.derive("pair-bundle-4", &[]),
        b"varsto-pair-bundle-4",
        &sealed,
    )?;
    let payload: Payload = serde_json::from_slice(&plain)?;
    let vault_key = open_vault_key(
        &payload.bundle.vault_id,
        keys.kem,
        &hex::decode(&payload.vault_key)?,
    )?;
    let mut bundle = payload.bundle;
    if let Some(list) = &payload.vault_epochs {
        let mut opened = Vec::new();
        for (epoch, sealed) in list {
            let k = open_vault_key(&bundle.vault_id, keys.kem, &hex::decode(sealed)?)?;
            opened.push(super::BundleEpoch {
                epoch: *epoch,
                key: k.to_hex(),
            });
        }
        bundle.vault_epochs = Some(opened);
    }
    write_line(r.get_mut(), &serde_json::json!({"ok": true}))?;
    Ok((bundle, vault_key))
}

/// Find an open format-3 offer on the LAN for this code.
pub fn discover(code: &str, timeout: Duration) -> Result<Vec<SocketAddr>> {
    let digits = normalize(code)?;
    discover_rv(code, &rendezvous(&digits), timeout)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::SigningKey;
    use std::sync::Mutex;

    fn addr(o: &Offer) -> SocketAddr {
        SocketAddr::from(([127, 0, 0, 1], o.status().port))
    }

    fn bundle() -> Bundle {
        super::super::tests::bundle()
    }

    #[test]
    fn the_hello_shows_name_and_fingerprint_and_the_vault_key_opens_only_with_k8() {
        let _port = super::super::tests::port_lock();
        let k6 = SigningKey::generate();
        let k8 = DecapsKey::generate();
        let vault_key = SecretKey::random();
        let seen: Arc<Mutex<Vec<Joiner>>> = Arc::default();
        let seen2 = seen.clone();
        let o = Offer::start_v3(
            bundle(),
            vault_key.clone(),
            Arc::new(move |j: &Joiner| {
                seen2.lock().unwrap().push(j.clone());
                true
            }),
        )
        .unwrap();
        let code = o.status().code;
        let keys = JoinKeys {
            name: "phone",
            signing_pub: k6.public().to_bytes(),
            kem: &k8,
            eph: &DecapsKey::generate(),
        };
        let (b, got) = fetch(&code, &keys, addr(&o)).unwrap();
        assert_eq!(got.as_bytes(), vault_key.as_bytes());
        assert!(
            b.vault_key.is_empty(),
            "the bundle carries no plain vault key"
        );
        assert_eq!(b.storages[0].secret.as_deref(), Some("s3cret"));
        assert!(b.vault_epochs.is_none(), "no epochs were offered");
        let j = seen.lock().unwrap()[0].clone();
        assert_eq!(j.name, "phone");
        assert_eq!(j.signing_pub, k6.public().to_bytes());
        assert_eq!(j.kem_pub, k8.public().to_bytes());
        assert_eq!(j.fingerprint.split(' ').count(), 6);
        std::thread::sleep(Duration::from_millis(300));
        assert_eq!(o.status().paired_with.as_deref(), Some("phone"));

        // The sealed key: only the joiner's K8 opens it.
        let sealed = seal_vault_key("v", &k8.public(), &vault_key).unwrap();
        assert_eq!(
            open_vault_key("v", &k8, &sealed).unwrap().as_bytes(),
            vault_key.as_bytes()
        );
        assert!(open_vault_key("v", &DecapsKey::generate(), &sealed).is_err());
        assert!(open_vault_key("other vault", &k8, &sealed).is_err());
    }

    #[test]
    fn every_vault_key_epoch_travels_sealed_and_comes_out_in_the_bundle() {
        let _port = super::super::tests::port_lock();
        let k6 = SigningKey::generate();
        let k8 = DecapsKey::generate();
        let (k0, k1) = (SecretKey::random(), SecretKey::random());
        let mut b = bundle();
        b.vault_epochs = Some(vec![
            super::super::BundleEpoch {
                epoch: 0,
                key: k0.to_hex(),
            },
            super::super::BundleEpoch {
                epoch: 1,
                key: k1.to_hex(),
            },
        ]);
        let o = Offer::start_v3(b, k1.clone(), Arc::new(|_: &Joiner| true)).unwrap();
        let code = o.status().code;
        let keys = JoinKeys {
            name: "phone",
            signing_pub: k6.public().to_bytes(),
            kem: &k8,
            eph: &DecapsKey::generate(),
        };
        let (got, _) = fetch(&code, &keys, addr(&o)).unwrap();
        let epochs = got.vault_epochs.clone().expect("epochs came along");
        assert_eq!(epochs.len(), 2);
        assert_eq!(
            (epochs[0].epoch, epochs[0].key.as_str()),
            (0, k0.to_hex().as_str())
        );
        assert_eq!(
            (epochs[1].epoch, epochs[1].key.as_str()),
            (1, k1.to_hex().as_str())
        );
    }

    #[test]
    fn a_declined_device_gets_nothing_and_the_offer_closes() {
        let _port = super::super::tests::port_lock();
        let k8 = DecapsKey::generate();
        let o =
            Offer::start_v3(bundle(), SecretKey::random(), Arc::new(|_: &Joiner| false)).unwrap();
        let keys = JoinKeys {
            name: "stranger",
            signing_pub: SigningKey::generate().public().to_bytes(),
            kem: &k8,
            eph: &DecapsKey::generate(),
        };
        let e = fetch(&o.status().code, &keys, addr(&o)).err().unwrap();
        assert!(e.downcast_ref::<Declined>().is_some(), "{e}");
        std::thread::sleep(Duration::from_millis(300));
        let s = o.status();
        assert!(!s.open && s.paired_with.is_none());
        assert_eq!(s.closed_reason.as_deref(), Some("declined stranger"));
    }

    #[test]
    fn a_wrong_code_is_refused_before_anything_is_shown() {
        let _port = super::super::tests::port_lock();
        let asked = Arc::new(Mutex::new(0));
        let asked2 = asked.clone();
        let o = Offer::start_v3(
            bundle(),
            SecretKey::random(),
            Arc::new(move |_: &Joiner| {
                *asked2.lock().unwrap() += 1;
                true
            }),
        )
        .unwrap();
        let code = o.status().code;
        let wrong = if code.starts_with('0') {
            "111-111-111"
        } else {
            "000-000-000"
        };
        let k8 = DecapsKey::generate();
        let keys = JoinKeys {
            name: "mallory",
            signing_pub: SigningKey::generate().public().to_bytes(),
            kem: &k8,
            eph: &DecapsKey::generate(),
        };
        let e = fetch(wrong, &keys, addr(&o)).err().unwrap();
        assert!(e.downcast_ref::<WrongCode>().is_some(), "{e}");
        assert_eq!(*asked.lock().unwrap(), 0);
    }

    #[test]
    fn the_joining_side_shows_the_same_words_as_the_offering_side() {
        let _port = super::super::tests::port_lock();
        let keys = PairingKeys::generate();
        let seen: Arc<Mutex<Option<String>>> = Arc::default();
        let seen2 = seen.clone();
        let o = Offer::start_v3(
            bundle(),
            SecretKey::random(),
            Arc::new(move |j: &Joiner| {
                *seen2.lock().unwrap() = Some(j.fingerprint.clone());
                true
            }),
        )
        .unwrap();
        fetch(&o.status().code, &keys.join_keys("tablet"), addr(&o)).unwrap();
        assert_eq!(
            seen.lock().unwrap().as_deref(),
            Some(keys.fingerprint("tablet").as_str())
        );
        assert_eq!(keys.fingerprint("tablet").split(' ').count(), 6);
        assert_ne!(
            PairingKeys::generate().fingerprint("tablet"),
            keys.fingerprint("tablet")
        );
        assert_ne!(keys.fingerprint("tablet"), keys.fingerprint("phone"));
    }

    #[test]
    fn typed_words_match_only_the_same_words() {
        let w = "abandon ability able about above absent";
        assert!(words_match(w, w));
        assert!(words_match(
            w,
            "  Abandon, ABILITY able about  above absent "
        ));
        assert!(!words_match(w, "abandon ability able about above"));
        assert!(!words_match(w, "abandon ability able about above abuse"));
        assert!(!words_match(w, ""));
        assert!(!words_match("", ""));
    }

    #[test]
    fn a_swapped_k8_changes_the_six_words_and_the_offerer_refuses() {
        let _port = super::super::tests::port_lock();
        // The words the person reads on the joining device.
        let honest = PairingKeys::generate();
        let shown = honest.fingerprint("tablet");
        // A device in the middle brings its own K8 under the same name.
        let other_k8 = DecapsKey::generate();
        let swapped = JoinKeys {
            name: "tablet",
            signing_pub: honest.signer.public().to_bytes(),
            kem: &other_k8,
            eph: &honest.eph,
        };
        let seen: Arc<Mutex<Vec<String>>> = Arc::default();
        let (seen2, shown2) = (seen.clone(), shown.clone());
        let o = Offer::start_v3(
            bundle(),
            SecretKey::random(),
            Arc::new(move |j: &Joiner| {
                seen2.lock().unwrap().push(j.fingerprint.clone());
                // The person compares and says no on a difference.
                j.fingerprint == shown2
            }),
        )
        .unwrap();
        let e = fetch(&o.status().code, &swapped, addr(&o)).err().unwrap();
        assert!(e.downcast_ref::<Declined>().is_some(), "{e}");
        let words = seen.lock().unwrap().clone();
        assert_eq!(words.len(), 1);
        assert_ne!(words[0], shown, "a swapped K8 shows other words");
        assert_ne!(
            words_of_hello("tablet", &[1; 32], &[2; 32], &[3; 32]),
            words_of_hello("tablet", &[1; 32], &[9; 32], &[3; 32])
        );
        assert_ne!(
            words_of_hello("tablet", &[1; 32], &[2; 32], &[3; 32]),
            words_of_hello("tablet", &[1; 32], &[2; 32], &[9; 32])
        );
        assert_ne!(
            words_of_hello("tablet", &[1; 32], &[2; 32], &[3; 32]),
            words_of_hello("phone", &[1; 32], &[2; 32], &[3; 32])
        );
    }

    #[test]
    fn the_transcript_and_the_code_without_the_kem_secret_do_not_open_the_bundle() {
        // What an attacker who learnt the code and broke SPAKE2 on a
        // recording holds: the SPAKE2 key, the transcript, the ciphertext.
        let spake_key = SecretKey::random();
        let eph = DecapsKey::generate();
        let tr = transcript("tablet", &[1; 32], &[2; 32], &eph.public().to_bytes());
        let (ct, secret) = eph.public().encapsulate().unwrap();
        let session = mixed_key(&spake_key, &secret, &ct, &tr);
        let sealed = crypto::encrypt(
            &session.derive("pair-bundle-4", &[]),
            b"varsto-pair-bundle-4",
            b"the bundle",
        )
        .unwrap();
        let open = |k: &SecretKey| {
            crypto::decrypt(
                &k.derive("pair-bundle-4", &[]),
                b"varsto-pair-bundle-4",
                &sealed,
            )
        };
        assert_eq!(open(&session).unwrap(), b"the bundle");
        // The SPAKE2 key alone, and with a guessed KEM secret, fail.
        assert!(open(&spake_key).is_err());
        let (_, wrong) = DecapsKey::generate().public().encapsulate().unwrap();
        assert!(open(&mixed_key(&spake_key, &wrong, &ct, &tr)).is_err());
        // A different transcript or ciphertext changes the key too.
        let tr2 = transcript("tablet", &[1; 32], &[9; 32], &eph.public().to_bytes());
        assert!(open(&mixed_key(&spake_key, &secret, &ct, &tr2)).is_err());
        assert!(open(&mixed_key(&spake_key, &secret, &[0u8; 8], &tr)).is_err());
    }

    #[test]
    fn a_hello_without_the_ephemeral_key_is_no_hello() {
        let _port = super::super::tests::port_lock();
        let asked = Arc::new(Mutex::new(0));
        let asked2 = asked.clone();
        let o = Offer::start_v3(
            bundle(),
            SecretKey::random(),
            Arc::new(move |_: &Joiner| {
                *asked2.lock().unwrap() += 1;
                true
            }),
        )
        .unwrap();
        let keys = PairingKeys::generate();
        let digits = normalize(&o.status().code).unwrap();
        let (ida, idb) = spake_ids();
        let (_s, msg_b) = Spake2::<Ed25519Group>::start_b(&Password::new(&digits), &ida, &idb);
        let mut stream = TcpStream::connect(addr(&o)).unwrap();
        write_line(
            &mut stream,
            &serde_json::json!({
                "v": VERSION,
                "name": "old",
                "spake": hex::encode(msg_b),
                "k6": hex::encode(keys.signer.public().to_bytes()),
                "k8": hex::encode(keys.kem.public().to_bytes()),
            }),
        )
        .unwrap();
        let mut r = BufReader::new(stream);
        assert!(read_line(&mut r).is_err(), "the offerer says nothing");
        assert_eq!(*asked.lock().unwrap(), 0);
    }

    #[test]
    fn the_rendezvous_tag_is_not_the_digits() {
        let t = rendezvous("123456789");
        assert_eq!(t, rendezvous("123456789"));
        assert!(t.parse::<u16>().unwrap() < 1024);
        // Over many codes the tags spread over the 1024 values.
        let tags: std::collections::BTreeSet<String> = (0..5000u32)
            .map(|i| rendezvous(&format!("{i:09}")))
            .collect();
        assert!(tags.len() > 900, "{}", tags.len());
    }

    #[test]
    fn discovery_finds_a_v3_offer_by_its_tag() {
        let _port = super::super::tests::port_lock();
        let o =
            Offer::start_v3(bundle(), SecretKey::random(), Arc::new(|_: &Joiner| true)).unwrap();
        let code = o.status().code;
        let found = discover(&code, Duration::from_secs(5)).unwrap();
        assert!(
            found.iter().any(|a| a.port() == o.status().port),
            "{found:?}"
        );
    }
}
