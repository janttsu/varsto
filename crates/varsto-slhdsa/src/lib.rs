// SPDX-License-Identifier: AGPL-3.0-only
//! The second signature on releases and daily builds: SLH-DSA-SHAKE-256s
//! (FIPS 205), a hash-based scheme that stays safe if both elliptic curves
//! and lattices fall. The updater accepts a checksum list only when the
//! minisign Ed25519 signature (`update.rs`) AND this signature verify against
//! public keys built into the binary. See spec section "Update verification".
//!
//! Implementation: the RustCrypto `slh-dsa` crate (pure Rust, no native
//! code). It has not been independently audited.
//!
//! What is signed (so that it can be rebuilt with `cat`):
//!
//! ```text
//! <trusted comment of the Ed25519 signature> "\n" <file bytes>
//! ```
//!
//! with the FIPS 205 context string `varsto-release-v1` or `varsto-daily-v1`.
//! The trusted comment carries the version or channel, build id and signing
//! time, so an old genuine signature cannot be paired with a fresh comment,
//! and a release signature is never valid for the daily channel or back.
//!
//! Files (text, like the minisign ones):
//!
//! ```text
//! untrusted comment: ...
//! base64( "Sp" || key id (8) || public key (64) )      key file
//! base64( "Ss" || key id (8) || signature (29792) )    signature file
//! base64( "Sk" || key id (8) || secret key (128) )     secret key file
//! ```
//!
//! The key id is the first 8 bytes of SHA-256 of the public key.
//!
//! A crate of its own so that the heavy hash code is compiled with the
//! optimisation of this crate (the root `Cargo.toml` optimises it in dev and
//! test builds; generic code would otherwise be compiled unoptimised into
//! the caller). The updater only verifies; `tools/varsto-slh` signs.
use anyhow::{anyhow, bail, Result};
use base64::Engine as _;
use sha2::{Digest, Sha256};
use slh_dsa::signature::Keypair;
use slh_dsa::{Shake256s, Signature, SigningKey, VerifyingKey};

/// The algorithm, for messages and the spec.
pub const ALGORITHM: &str = "SLH-DSA-SHAKE-256s";
const PK_LEN: usize = 64;
const SK_LEN: usize = 128;
const SIG_LEN: usize = 29_792;

/// Which pinned key family a key or signature belongs to. The context string
/// makes a signature made for one kind invalid for the other.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Release,
    Daily,
}

impl Kind {
    pub fn label(self) -> &'static str {
        match self {
            Kind::Release => "release",
            Kind::Daily => "daily",
        }
    }
    pub fn parse(s: &str) -> Result<Kind> {
        match s {
            "release" => Ok(Kind::Release),
            "daily" => Ok(Kind::Daily),
            _ => bail!("the kind must be release or daily"),
        }
    }
    fn context(self) -> &'static [u8] {
        match self {
            Kind::Release => b"varsto-release-v1",
            Kind::Daily => b"varsto-daily-v1",
        }
    }
}

/// A pinned SLH-DSA public key.
#[derive(Clone)]
pub struct SlhKey {
    pub id: [u8; 8],
    key: VerifyingKey<Shake256s>,
    pub kind: Kind,
}

impl std::fmt::Debug for SlhKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "SlhKey({} {})", self.kind.label(), self.id_hex())
    }
}

impl SlhKey {
    pub fn id_hex(&self) -> String {
        hex::encode(self.id)
    }
}

fn b64(s: &str) -> Result<Vec<u8>> {
    base64::engine::general_purpose::STANDARD
        .decode(s.trim())
        .map_err(|e| anyhow!("bad base64: {e}"))
}

fn key_id(pk: &[u8]) -> [u8; 8] {
    Sha256::digest(pk)[..8].try_into().unwrap()
}

/// The first line that is not a comment.
fn payload(text: &str) -> Result<&str> {
    text.lines()
        .map(str::trim)
        .find(|l| !l.is_empty() && !l.starts_with("untrusted comment:"))
        .ok_or_else(|| anyhow!("empty file"))
}

/// Parse a `*-key-slh.pub` file.
pub fn parse_public_key(text: &str, kind: Kind) -> Result<SlhKey> {
    let raw = b64(payload(text)?)?;
    if raw.len() != 2 + 8 + PK_LEN || &raw[..2] != b"Sp" {
        bail!("not a {ALGORITHM} public key");
    }
    if raw[2..10] != key_id(&raw[10..]) {
        bail!("the key id does not match the public key");
    }
    let key = VerifyingKey::<Shake256s>::try_from(&raw[10..])
        .map_err(|_| anyhow!("not a {ALGORITHM} public key"))?;
    Ok(SlhKey {
        id: raw[2..10].try_into().unwrap(),
        key,
        kind,
    })
}

/// The bytes that are signed: the trusted comment, a newline, the file.
pub fn signing_input(trusted: &str, data: &[u8]) -> Vec<u8> {
    let mut m = Vec::with_capacity(trusted.len() + 1 + data.len());
    m.extend_from_slice(trusted.as_bytes());
    m.push(b'\n');
    m.extend_from_slice(data);
    m
}

/// Verify `data` against an SLH-DSA signature file, bound to the trusted
/// comment of the Ed25519 signature that was already verified.
pub fn verify(key: &SlhKey, trusted: &str, data: &[u8], sig_text: &str) -> Result<()> {
    let raw = b64(payload(sig_text)?)?;
    if raw.len() != 2 + 8 + SIG_LEN || &raw[..2] != b"Ss" {
        bail!("not a {ALGORITHM} signature");
    }
    if raw[2..10] != key.id {
        bail!(
            "{ALGORITHM} signature made with key {}, not the {} key {}",
            hex::encode(&raw[2..10]),
            key.kind.label(),
            key.id_hex()
        );
    }
    let sig =
        Signature::<Shake256s>::try_from(&raw[10..]).map_err(|_| anyhow!("malformed signature"))?;
    key.key
        .try_verify_with_context(&signing_input(trusted, data), key.kind.context(), &sig)
        .map_err(|_| {
            anyhow!(
                "bad {ALGORITHM} signature: the file or its signed comment was changed, or it was not signed by the {} key",
                key.kind.label()
            )
        })
}

// ----- the signing half (used by tools/varsto-slh and the tests) -----------

/// A secret key.
pub struct SlhSecret {
    id: [u8; 8],
    key: SigningKey<Shake256s>,
}

fn file_text(comment: &str, tag: &[u8; 2], id: &[u8; 8], body: &[u8]) -> String {
    let mut raw = tag.to_vec();
    raw.extend_from_slice(id);
    raw.extend_from_slice(body);
    format!(
        "untrusted comment: {comment}\n{}\n",
        base64::engine::general_purpose::STANDARD.encode(raw)
    )
}

impl SlhSecret {
    /// A fresh key from the operating system's random number generator.
    pub fn generate() -> SlhSecret {
        use rand::RngCore;
        let mut seed = [0u8; 96];
        rand::rngs::OsRng.fill_bytes(&mut seed);
        let k = SlhSecret::from_seed(&seed);
        seed.fill(0);
        k
    }

    /// The key for `sk_seed || sk_prf || pk_seed` (3 x 32 bytes), for tests.
    pub fn from_seed(seed: &[u8; 96]) -> SlhSecret {
        let key =
            SigningKey::<Shake256s>::slh_keygen_internal(&seed[..32], &seed[32..64], &seed[64..]);
        let id = key_id(&key.verifying_key().to_bytes());
        SlhSecret { id, key }
    }

    pub fn parse(text: &str) -> Result<SlhSecret> {
        let raw = b64(payload(text)?)?;
        if raw.len() != 2 + 8 + SK_LEN || &raw[..2] != b"Sk" {
            bail!("not a {ALGORITHM} secret key file");
        }
        let key = SigningKey::<Shake256s>::try_from(&raw[10..])
            .map_err(|_| anyhow!("not a {ALGORITHM} secret key"))?;
        let id = key_id(&key.verifying_key().to_bytes());
        if raw[2..10] != id {
            bail!("the key id does not match the secret key");
        }
        Ok(SlhSecret { id, key })
    }

    pub fn secret_text(&self) -> String {
        file_text(
            &format!("{ALGORITHM} SECRET key, keep offline, never commit"),
            b"Sk",
            &self.id,
            &self.key.to_bytes(),
        )
    }

    pub fn public_text(&self, kind: Kind) -> String {
        file_text(
            &format!(
                "Varsto {ALGORITHM} {} public key {}",
                kind.label(),
                hex::encode(self.id)
            ),
            b"Sp",
            &self.id,
            &self.key.verifying_key().to_bytes(),
        )
    }

    /// The signature file for `data` bound to `trusted`.
    pub fn sign(&self, kind: Kind, trusted: &str, data: &[u8]) -> Result<String> {
        let sig = self
            .key
            .try_sign_with_context(&signing_input(trusted, data), kind.context(), None)
            .map_err(|_| anyhow!("signing failed"))?;
        Ok(file_text(
            &format!("{ALGORITHM} signature from the Varsto {} key", kind.label()),
            b"Ss",
            &self.id,
            &sig.to_bytes(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const COMMENT: &str = "timestamp:1\tfile:SHA256SUMS\tversion:9.9.9";

    #[test]
    fn keys_files_and_signatures_round_trip_and_refuse_every_change() {
        // TEST KEY ONLY: a fixed seed, nothing to do with the pinned keys.
        let sk = SlhSecret::from_seed(&[42; 96]);
        let pk = parse_public_key(&sk.public_text(Kind::Release), Kind::Release).unwrap();
        let again = SlhSecret::parse(&sk.secret_text()).unwrap();
        assert_eq!(
            again.public_text(Kind::Release),
            sk.public_text(Kind::Release)
        );

        let sig = sk.sign(Kind::Release, COMMENT, b"data").unwrap();
        verify(&pk, COMMENT, b"data", &sig).unwrap();
        // File, comment, signature bytes, the context (kind) and the key all matter.
        assert!(verify(&pk, COMMENT, b"datb", &sig).is_err());
        assert!(verify(
            &pk,
            "timestamp:2\tfile:SHA256SUMS\tversion:9.9.9",
            b"data",
            &sig
        )
        .is_err());
        let mut raw = b64(payload(&sig).unwrap()).unwrap();
        let last = raw.len() - 1;
        raw[last] ^= 1;
        let bad = file_text("x", b"Ss", &pk.id, &raw[10..]);
        assert!(verify(&pk, COMMENT, b"data", &bad).is_err());
        let daily_key = parse_public_key(&sk.public_text(Kind::Daily), Kind::Daily).unwrap();
        assert!(verify(&daily_key, COMMENT, b"data", &sig).is_err());
        let other = SlhSecret::from_seed(&[43; 96]);
        let other_pk = parse_public_key(&other.public_text(Kind::Release), Kind::Release).unwrap();
        assert!(verify(&other_pk, COMMENT, b"data", &sig).is_err());
        // Malformed inputs.
        assert!(verify(&pk, COMMENT, b"data", "").is_err());
        assert!(parse_public_key("untrusted comment: x\nAAAA\n", Kind::Release).is_err());
        // A public key file whose id was edited.
        let mut raw = b64(payload(&sk.public_text(Kind::Release)).unwrap()).unwrap();
        raw[3] ^= 1;
        assert!(
            parse_public_key(&file_text("x", b"Sp", &[0; 8], &raw[10..]), Kind::Release).is_err()
        );
        // The signing input is the comment, a newline and the file.
        assert_eq!(signing_input("c", b"d"), b"c\nd");
    }
}
