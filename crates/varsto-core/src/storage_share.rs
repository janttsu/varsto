// SPDX-License-Identifier: AGPL-3.0-only
//! Giving a storage to another device of the vault (spec section 87,
//! `docs/plans/share-storage-to-devices.md`).
//!
//! Two record kinds carry it:
//!
//! - `storage-request` (kind 40, `vault/storage-requests/<device>/`, newest
//!   seq of a device wins, registry key): what a device asks for and offers.
//!   A **request** is made by the device that wants a storage and names the
//!   one device it asks, with a one-time key made for the request. An
//!   **invite** is made by the device that has the storage and offers it to
//!   one device; it carries nothing secret and ends, when the other device
//!   accepts it, in an ordinary request.
//! - `storage-grant` (kind 41, `vault/storage-grants/<recipient>/<sender>/`,
//!   one record per grant, `kem:` key): the answer. The body is sealed to the
//!   recipient's long-term key by the record envelope, and the payload inside
//!   is sealed once more to the request's one-time key, so that after the
//!   one-time key was erased not even the recipient's later stolen key opens
//!   a copy of the record.
//!
//! The asking device shows six words computed from the public request
//! ([`request_words`]); the person at the source device types them, the
//! source computes them too and compares ([`crate::pair::v3::words_match`]),
//! and seals only after they match. The source never shows or serves them. Nothing here reads a storage or an engine:
//! the operations are in `engine::storage_share`.

use crate::algs;
use crate::crypto::{self, SecretKey};
use crate::kem::{DecapsKey, EncapsKey, CIPHERTEXT_LEN, ENCAPS_KEY_LEN};
use crate::pair::BundleStorage;
use crate::record::{Id16, KeyId, Kind, RecordBody, RecordMeta, StreamRef};
use crate::storage::StorageSpec;
use anyhow::{anyhow, bail, Result};
use serde::{Deserialize, Serialize};

/// A request or an invite lives 30 minutes unless the person says otherwise.
pub const DEFAULT_VALID_SECS: i64 = 30 * 60;
/// The longest a request or an invite may live: 24 hours.
pub const MAX_VALID_SECS: i64 = 24 * 60 * 60;
/// The shortest lifetime a person can ask for.
pub const MIN_VALID_SECS: i64 = 60;
/// How far two devices' clocks may differ before a request looks expired
/// on one of them.
pub const CLOCK_TOLERANCE_SECS: i64 = 5 * 60;
/// How far ahead of the receiver's clock a request's creation time may be.
pub const MAX_FUTURE_SECS: i64 = 10 * 60;
/// The most open requests, and invites, one device publishes.
pub const MAX_REQUESTS: usize = 8;
pub const MAX_INVITES: usize = 16;
/// The most a request record decompresses to.
pub const BODY_MAX_DECODED: u64 = 64 * 1024;
/// The most bytes of sealed payload in a grant.
pub const PAYLOAD_MAX: usize = 16 * 1024;
/// The most bytes one grant object is read up to.
pub const GRANT_OBJECT_MAX_READ: u64 = 128 * 1024;
/// Longest storage or device name a request carries (bytes).
pub const NAME_MAX: usize = 128;

/// `<home>/state/storage-requests.enc`: the one-time keys of this device's
/// open requests, sealed under `derive(master, "storage-requests")`.
pub const REQUESTS_FILE: &str = "state/storage-requests.enc";
/// `<home>/state/storage-grants.json`: requests this device answered or
/// declined, and the invites it offers. No secret.
pub const GRANTS_FILE: &str = "state/storage-grants.json";

const WORDS_CONTEXT: &str = "varsto storage-request fingerprint v1";

/// A request for the credentials of one storage, as published.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Request {
    pub id: [u8; 16],
    /// `vault/storage-id.json` of the wanted storage, as `storage-names`
    /// publishes it.
    pub storage_identity: String,
    /// What the requester calls the storage (display only).
    pub name: String,
    /// The one device asked. Never "anyone".
    pub from: Id16,
    /// One-time X25519 + ML-KEM-1024 encapsulation key made for this request.
    pub eph_kem_pub: Vec<u8>,
    pub created_utc: i64,
    pub expires_utc: i64,
    /// The requester has the storage and wants its current secret.
    pub refresh: bool,
    /// The invite this request answers, if the source started it.
    pub invite: Option<[u8; 16]>,
}

impl Request {
    /// Whether the request is still open at `now`, with clock tolerance.
    pub fn open_at(&self, now: i64) -> bool {
        now <= self.expires_utc + CLOCK_TOLERANCE_SECS
    }

    /// Whether `created_utc` is believable on the receiver's clock: at most
    /// a day in the past and a few minutes in the future. A request cannot
    /// be kept alive by publishing it again with a later creation time:
    /// see also [`GrantState::first_seen`].
    pub fn created_plausible_at(&self, now: i64) -> bool {
        self.created_utc >= now - MAX_VALID_SECS - CLOCK_TOLERANCE_SECS
            && self.created_utc <= now + MAX_FUTURE_SECS
    }

    fn validate(&self, writer: &Id16) -> Result<(), String> {
        if self.eph_kem_pub.len() != ENCAPS_KEY_LEN {
            return Err("a request's one-time key has the wrong length".into());
        }
        if self.from == *writer {
            return Err("a device cannot ask itself".into());
        }
        check_names(&self.name, &self.storage_identity)?;
        check_lifetime(self.created_utc, self.expires_utc)
    }
}

/// An offer of one storage to one device. Nothing secret.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct Invite {
    pub id: [u8; 16],
    pub storage_identity: String,
    pub name: String,
    pub to: Id16,
    pub created_utc: i64,
    pub expires_utc: i64,
}

impl Invite {
    pub fn open_at(&self, now: i64) -> bool {
        now <= self.expires_utc + CLOCK_TOLERANCE_SECS
    }
}

fn check_names(name: &str, identity: &str) -> Result<(), String> {
    if name.is_empty() || name.len() > NAME_MAX || identity.is_empty() || identity.len() > NAME_MAX
    {
        return Err("a storage name or identity is empty or too long".into());
    }
    Ok(())
}

fn check_lifetime(created: i64, expires: i64) -> Result<(), String> {
    if expires <= created || expires - created > MAX_VALID_SECS + CLOCK_TOLERANCE_SECS {
        return Err("a request or invite must live more than 0 and at most 24 hours".into());
    }
    Ok(())
}

/// The body of a `storage-request` record (kind 40).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RequestsBody {
    pub device: Id16,
    pub seq: u64,
    pub updated_utc: i64,
    pub requests: Vec<Request>,
    pub invites: Vec<Invite>,
}

impl std::fmt::Debug for Request {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Request")
            .field("id", &hex::encode(self.id))
            .field("name", &self.name)
            .field("from", &hex::encode(self.from))
            .field("expires_utc", &self.expires_utc)
            .finish_non_exhaustive()
    }
}

impl RecordBody for RequestsBody {
    fn check(&self, meta: &RecordMeta) -> Result<(), String> {
        if meta.kind != Kind::StorageRequest {
            return Err("not a storage-request record".into());
        }
        if self.device != meta.device {
            return Err("its device is not the record's writer".into());
        }
        if self.seq != meta.seq || self.seq == 0 {
            return Err("its seq is not the record's".into());
        }
        if meta.scope != [0u8; 16] {
            return Err("a storage-request record is vault-wide".into());
        }
        if self.requests.len() > MAX_REQUESTS || self.invites.len() > MAX_INVITES {
            return Err("too many storage requests or invites".into());
        }
        for r in &self.requests {
            r.validate(&meta.device)?;
        }
        for i in &self.invites {
            check_names(&i.name, &i.storage_identity)?;
            check_lifetime(i.created_utc, i.expires_utc)?;
            if i.to == meta.device {
                return Err("a device cannot invite itself".into());
            }
        }
        Ok(())
    }
    fn max_decoded() -> u64 {
        BODY_MAX_DECODED
    }
    fn max_parts() -> u16 {
        1
    }
}

/// The stream of `device`'s `storage-request` records.
pub fn request_stream(device: Id16) -> StreamRef {
    StreamRef::new(Kind::StorageRequest, [0u8; 16], device)
}

/// The stream of grants `sender` writes to `recipient`.
pub fn grant_stream(recipient: Id16, sender: Id16) -> StreamRef {
    StreamRef {
        kind: Kind::StorageGrant,
        scope: [0u8; 16],
        device: sender,
        epoch: None,
        recipient: Some(recipient),
    }
}

/// The body of a `storage-grant` record (kind 41).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GrantBody {
    /// The request this answers.
    pub request: [u8; 16],
    pub sender: Id16,
    pub recipient: Id16,
    /// The KEM ciphertext for the request's one-time key.
    pub kem_ct: Vec<u8>,
    /// The payload sealed with the key that ciphertext carries.
    pub sealed: Vec<u8>,
    pub sent_utc: i64,
}

crate::redacted_debug!(GrantBody { request, sender, recipient, sent_utc ; kem_ct, sealed });

impl RecordBody for GrantBody {
    fn check(&self, meta: &RecordMeta) -> Result<(), String> {
        if meta.kind != Kind::StorageGrant {
            return Err("not a storage-grant record".into());
        }
        if self.sender != meta.device {
            return Err("sender is not the writer".into());
        }
        if meta.recipient != Some(self.recipient) || meta.key_id != KeyId::Kem(self.recipient) {
            return Err("recipient differs from the record's name".into());
        }
        if self.kem_ct.len() != CIPHERTEXT_LEN || self.sealed.len() > PAYLOAD_MAX + 64 {
            return Err("a storage grant has the wrong size".into());
        }
        Ok(())
    }
    fn max_decoded() -> u64 {
        BODY_MAX_DECODED
    }
    fn max_parts() -> u16 {
        1
    }
    fn max_part_read() -> u64 {
        GRANT_OBJECT_MAX_READ
    }
}

/// What a grant carries inside: the storage as the sender has it, and its
/// secret.
#[derive(Clone, Serialize, Deserialize)]
pub struct GrantPayload {
    pub storage: BundleStorage,
    pub storage_identity: String,
    /// The sender still has the storage marked for credential replacement.
    #[serde(default)]
    pub rotation_pending: bool,
}

crate::redacted_debug!(GrantPayload { storage_identity, rotation_pending ; storage });

/// The six words both devices show: a function of the public request alone.
/// 66 bits, so a rogue device cannot search for a one-time key that makes a
/// look-alike request show the same words as the real one.
pub fn request_words(vault: &Id16, requester: &Id16, r: &Request) -> String {
    let mut ikm = Vec::new();
    for part in [
        &vault[..],
        &requester[..],
        &r.id[..],
        &r.eph_kem_pub[..],
        r.storage_identity.as_bytes(),
        &r.from[..],
    ] {
        ikm.extend_from_slice(&(part.len() as u32).to_le_bytes());
        ikm.extend_from_slice(part);
    }
    crate::fingerprint::words(&blake3::derive_key(WORDS_CONTEXT, &ikm))
}

fn payload_aad(vault: &Id16, request: &Request, sender: &Id16, recipient: &Id16) -> Vec<u8> {
    let eph = crypto::hash(&request.eph_kem_pub);
    crypto::aad(
        "storage-grant",
        &[
            &[algs::kem::X25519_MLKEM1024],
            vault,
            &request.id,
            sender,
            recipient,
            request.storage_identity.as_bytes(),
            &eph,
            &request.expires_utc.to_le_bytes(),
        ],
    )
}

/// Seal `payload` to the one-time key of `request` (inner layer of a grant).
/// Returns the KEM ciphertext and the sealed payload.
pub fn seal_payload(
    vault: &Id16,
    request: &Request,
    sender: &Id16,
    recipient: &Id16,
    payload: &GrantPayload,
) -> Result<(Vec<u8>, Vec<u8>)> {
    let ek = EncapsKey::from_bytes(&request.eph_kem_pub)?;
    let (ct, key) = ek.encapsulate()?;
    let mut plain = serde_json::to_vec(payload)?;
    let out = if plain.len() > PAYLOAD_MAX {
        Err(anyhow!("the storage's settings are too large to send"))
    } else {
        crypto::encrypt(
            &key,
            &payload_aad(vault, request, sender, recipient),
            &plain,
        )
        .map(|mut body| {
            // The algorithm tag leads the sealed body, like a `kem:` body.
            body.insert(0, algs::kem::X25519_MLKEM1024);
            body
        })
    };
    zeroize::Zeroize::zeroize(&mut plain);
    Ok((ct, out?))
}

/// Open a grant's payload with the one-time key of `request`.
pub fn open_payload(
    key: &DecapsKey,
    vault: &Id16,
    request: &Request,
    body: &GrantBody,
) -> Result<GrantPayload> {
    let (&tag, sealed) = body
        .sealed
        .split_first()
        .ok_or_else(|| anyhow!("the grant is empty"))?;
    algs::check_kem_alg(tag)?;
    let shared = key.decapsulate(&body.kem_ct)?;
    let aad = payload_aad(vault, request, &body.sender, &body.recipient);
    let mut plain = crypto::decrypt(&shared, &aad, sealed)
        .map_err(|_| anyhow!("the grant does not open with this request's key"))?;
    let parsed = serde_json::from_slice::<GrantPayload>(&plain);
    zeroize::Zeroize::zeroize(&mut plain);
    Ok(parsed?)
}

/// The settings of `spec` as they travel: S3 only, the secret reference
/// emptied (the receiver keeps the secret under its own reference) and the
/// plain-http choice not inherited. A loopback endpoint names a different
/// machine on the receiver and is refused.
pub fn sendable_spec(spec: &StorageSpec, allow_loopback: bool) -> Result<StorageSpec> {
    match spec {
        StorageSpec::S3 {
            name,
            endpoint,
            region,
            bucket,
            prefix,
            access_key_id,
            path_style,
            storage_class,
            cold,
            place,
            ..
        } => {
            if !allow_loopback && is_loopback_endpoint(endpoint) {
                bail!("its endpoint {endpoint} is an address of this computer; another device would reach a different machine");
            }
            Ok(StorageSpec::S3 {
                name: name.clone(),
                endpoint: endpoint.clone(),
                region: region.clone(),
                bucket: bucket.clone(),
                prefix: prefix.clone(),
                access_key_id: access_key_id.clone(),
                secret_ref: String::new(),
                path_style: *path_style,
                storage_class: storage_class.clone(),
                cold: *cold,
                place: place.clone(),
                allow_insecure_http: false,
            })
        }
        StorageSpec::LocalDir { .. } => {
            bail!("a directory belongs to one machine; add it by hand on the other device")
        }
        StorageSpec::Pool { .. } => bail!("disks of a pool are attached on each device"),
        StorageSpec::Rclone { .. } => {
            bail!("an rclone storage uses the rclone configuration of each device; Varsto holds no credentials for it")
        }
    }
}

/// Whether an endpoint URL names this computer.
pub fn is_loopback_endpoint(endpoint: &str) -> bool {
    let e = endpoint.trim().to_lowercase();
    let rest = e
        .strip_prefix("https://")
        .or_else(|| e.strip_prefix("http://"))
        .unwrap_or(&e);
    let host_port = rest.split('/').next().unwrap_or("");
    let host = if let Some(v6) = host_port.strip_prefix('[') {
        v6.split(']').next().unwrap_or("")
    } else {
        host_port.rsplit_once(':').map_or(host_port, |(h, _)| h)
    };
    host == "localhost"
        || host.ends_with(".localhost")
        || host
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback() || ip.is_unspecified())
}

// ----- local state ---------------------------------------------------------

/// A request this device made, with its one-time private key. Sealed on
/// disk; the key is zeroed when dropped.
#[derive(Clone, Serialize, Deserialize)]
pub struct OwnRequest {
    pub request: Request,
    /// The one-time `DecapsKey`, hex.
    pub key_hex: String,
    /// Name of the device asked, for display.
    pub from_name: String,
}

crate::redacted_debug!(OwnRequest { request, from_name ; key_hex });

impl Drop for OwnRequest {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.key_hex);
    }
}

impl OwnRequest {
    pub fn decaps_key(&self) -> Result<DecapsKey> {
        DecapsKey::from_bytes(&hex::decode(&self.key_hex)?)
    }
}

#[derive(Default, Serialize, Deserialize)]
pub struct OwnRequests {
    #[serde(default)]
    pub requests: Vec<OwnRequest>,
}

impl OwnRequests {
    fn key(master: &SecretKey) -> SecretKey {
        master.derive("storage-requests", &[])
    }
    fn aad(vault: &str, device: &str) -> Vec<u8> {
        crypto::aad("storage-requests", &[vault.as_bytes(), device.as_bytes()])
    }

    /// Read the sealed file; a missing file is no requests.
    pub fn load(
        home: &std::path::Path,
        master: &SecretKey,
        vault: &str,
        device: &str,
    ) -> Result<OwnRequests> {
        let p = home.join(REQUESTS_FILE);
        if !p.exists() {
            return Ok(OwnRequests::default());
        }
        let blob = std::fs::read(&p)?;
        let mut plain = crypto::decrypt(&Self::key(master), &Self::aad(vault, device), &blob)
            .map_err(|_| anyhow!("{} cannot be opened with this device's key", p.display()))?;
        let parsed = serde_json::from_slice(&plain);
        zeroize::Zeroize::zeroize(&mut plain);
        Ok(parsed?)
    }

    pub fn save(
        &self,
        home: &std::path::Path,
        master: &SecretKey,
        vault: &str,
        device: &str,
    ) -> Result<()> {
        let p = home.join(REQUESTS_FILE);
        if self.requests.is_empty() {
            return match std::fs::remove_file(&p) {
                Ok(()) => Ok(()),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
                Err(e) => Err(e.into()),
            };
        }
        let mut plain = serde_json::to_vec(self)?;
        let blob = crypto::encrypt(&Self::key(master), &Self::aad(vault, device), &plain);
        zeroize::Zeroize::zeroize(&mut plain);
        crate::util::write_atomic(&p, &blob?)
    }
}

/// A request this device answered (sent or declined). It is remembered
/// until the request could no longer be shown, so an id is never answered
/// twice.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Answered {
    /// 32 hex digits.
    pub id: String,
    pub recipient: String,
    pub recipient_name: String,
    pub storage: String,
    pub expires_utc: i64,
    pub answered_utc: i64,
    /// `sent` or `declined`.
    pub outcome: String,
}

/// An offer this device made, as kept locally.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct OwnInvite {
    pub invite: Invite,
    pub to_name: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct GrantState {
    #[serde(default)]
    pub answered: Vec<Answered>,
    #[serde(default)]
    pub invites: Vec<OwnInvite>,
    /// Request ids (hex) this device has already told the page about.
    #[serde(default)]
    pub announced: Vec<String>,
    /// What the published record last held (ids), to publish only changes.
    #[serde(default)]
    pub published_sig: String,
    /// Invites (hex ids) this device was offered and turned down.
    #[serde(default)]
    pub dismissed: Vec<String>,
    /// When this device first saw each incoming request (`<device>/<id>`,
    /// hex, unix seconds). A request is never open longer than the maximum
    /// lifetime from then, whatever its record later says.
    #[serde(default)]
    pub first_seen: std::collections::BTreeMap<String, i64>,
    /// The highest seq written per recipient (hex): a grant's name is never
    /// used twice.
    #[serde(default)]
    pub grant_seq: std::collections::BTreeMap<String, u64>,
}

impl GrantState {
    pub fn load(home: &std::path::Path) -> Result<GrantState> {
        crate::util::read_json_or_default(&home.join(GRANTS_FILE))
    }
    pub fn save(&self, home: &std::path::Path) -> Result<()> {
        crate::util::write_json(&home.join(GRANTS_FILE), self)
    }
    /// Forget answers whose request can no longer be shown.
    pub fn prune(&mut self, now: i64) {
        const KEEP_AFTER_EXPIRY: i64 = 2 * 24 * 60 * 60;
        self.answered
            .retain(|a| now <= a.expires_utc + KEEP_AFTER_EXPIRY);
        self.invites.retain(|i| i.invite.open_at(now));
        if self.first_seen.len() > 512 {
            // Oldest first; the newest are the ones that can still be open.
            let mut by_age: Vec<(i64, String)> = self
                .first_seen
                .iter()
                .map(|(k, t)| (*t, k.clone()))
                .collect();
            by_age.sort();
            for (_, k) in by_age.iter().take(self.first_seen.len() - 512) {
                self.first_seen.remove(k);
            }
        }
        for list in [&mut self.announced, &mut self.dismissed] {
            if list.len() > 256 {
                let drop = list.len() - 256;
                list.drain(..drop);
            }
        }
    }
    /// Whether the request `id` of device `device` (both hex) was answered.
    /// The device is part of the key: another device's request with the
    /// same id is a different request.
    pub fn was_answered(&self, device: &str, id: &str) -> bool {
        self.answered
            .iter()
            .any(|a| a.id == id && a.recipient == device)
    }

    /// The key of an incoming request in `announced` and `first_seen`.
    pub fn request_key(device: &str, id: &str) -> String {
        format!("{device}/{id}")
    }

    /// Whether a request first seen at `first` has lived past the maximum.
    pub fn lifetime_over(first: i64, now: i64) -> bool {
        now > first + MAX_VALID_SECS + CLOCK_TOLERANCE_SECS
    }
}

// ----- what pages and the command line show ---------------------------------

/// One request, as a page or `varsto storage requests` shows it. Never
/// carries a secret.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ShareRequestView {
    /// 32 hex digits.
    pub id: String,
    /// `incoming` (another device asks this one) or `outgoing` (this device asked).
    pub direction: String,
    /// The other device (hex id and name).
    pub device: String,
    pub device_name: String,
    /// The storage, by this device's name when it has it, else the asker's.
    pub storage: String,
    pub storage_identity: String,
    /// The six words the ASKING device shows and the approving person types.
    /// Outgoing requests only: an incoming request never carries them (the
    /// engine compares typed words with them internally), so nothing on the
    /// approving side can echo them back.
    pub words: String,
    /// What the storage is (`s3`) and where, for the person to recognise it.
    pub kind: String,
    pub detail: String,
    pub created_utc: i64,
    pub expires_utc: i64,
    /// `open`, `expired` or `answered`.
    pub state: String,
    /// Incoming only: whether this device can send it now, and if not why.
    pub can_send: bool,
    pub reason: String,
    /// The request answers an invite this side made.
    pub from_invite: bool,
    pub refresh: bool,
}

/// An offer of a storage, as shown.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ShareInviteView {
    pub id: String,
    /// `incoming` (offered to this device) or `outgoing`.
    pub direction: String,
    pub device: String,
    pub device_name: String,
    pub storage: String,
    pub storage_identity: String,
    pub expires_utc: i64,
    pub state: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ShareOverview {
    pub requests: Vec<ShareRequestView>,
    pub invites: Vec<ShareInviteView>,
}

/// A lifetime the person asked for, in seconds, checked against the limits.
pub fn check_valid_secs(secs: Option<i64>) -> Result<i64> {
    let s = secs.unwrap_or(DEFAULT_VALID_SECS);
    if !(MIN_VALID_SECS..=MAX_VALID_SECS).contains(&s) {
        bail!("a request lives at least 1 minute and at most 24 hours");
    }
    Ok(s)
}

/// `30m`, `2h`, `90s`, `1d` or a bare number of minutes, as seconds.
pub fn parse_valid(text: &str) -> Result<i64> {
    let t = text.trim().to_lowercase();
    let (num, unit) = match t.chars().last() {
        Some(c) if c.is_ascii_alphabetic() => (&t[..t.len() - 1], c),
        _ => (&t[..], 'm'),
    };
    let n: i64 = num
        .trim()
        .parse()
        .map_err(|_| anyhow!("give a lifetime like 30m, 2h or 1d"))?;
    let secs = match unit {
        's' => n,
        'm' => n * 60,
        'h' => n * 3600,
        'd' => n * 86400,
        _ => bail!("give a lifetime like 30m, 2h or 1d"),
    };
    check_valid_secs(Some(secs))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kem::DecapsKey;

    fn request(from: Id16, key: &DecapsKey) -> Request {
        Request {
            id: [7; 16],
            storage_identity: "id-box".into(),
            name: "box".into(),
            from,
            eph_kem_pub: key.public().to_bytes(),
            created_utc: 1_000,
            expires_utc: 2_800,
            refresh: false,
            invite: None,
        }
    }

    fn payload() -> GrantPayload {
        GrantPayload {
            storage: BundleStorage {
                spec: StorageSpec::S3 {
                    name: "box".into(),
                    endpoint: "https://s3.example.net".into(),
                    region: "eu".into(),
                    bucket: "example-bucket".into(),
                    prefix: String::new(),
                    access_key_id: "AKIDEXAMPLE".into(),
                    secret_ref: String::new(),
                    path_style: true,
                    storage_class: None,
                    cold: false,
                    place: String::new(),
                    allow_insecure_http: false,
                },
                secret: Some("not-a-real-secret-value".into()),
            },
            storage_identity: "id-box".into(),
            rotation_pending: false,
        }
    }

    #[test]
    fn the_words_change_with_every_bound_field() {
        let key = DecapsKey::generate();
        let (vault, me, host) = ([1u8; 16], [2u8; 16], [3u8; 16]);
        let r = request(host, &key);
        let w = request_words(&vault, &me, &r);
        assert_eq!(w.split(' ').count(), 6);
        assert_eq!(w, request_words(&vault, &me, &r.clone()));
        assert_ne!(w, request_words(&[9; 16], &me, &r));
        assert_ne!(w, request_words(&vault, &[9; 16], &r));
        for change in [
            |r: &mut Request| r.id = [8; 16],
            |r: &mut Request| r.storage_identity = "other".into(),
            |r: &mut Request| r.from = [4; 16],
            |r: &mut Request| r.eph_kem_pub = DecapsKey::generate().public().to_bytes(),
        ] {
            let mut x = r.clone();
            change(&mut x);
            assert_ne!(w, request_words(&vault, &me, &x));
        }
        // The name is display only: not bound, so a renamed request keeps its words.
        let mut named = r.clone();
        named.name = "renamed".into();
        assert_eq!(w, request_words(&vault, &me, &named));
        assert!(crate::pair::v3::words_match(
            &w,
            &format!("  {}  ", w.to_uppercase())
        ));
        assert!(!crate::pair::v3::words_match(
            &w,
            "maple orbit cedar tunnel velvet harbor"
        ));
        assert!(!crate::pair::v3::words_match(&w, ""));
    }

    #[test]
    fn the_inner_seal_opens_only_for_the_request_it_was_made_for() {
        let (vault, me, host) = ([1u8; 16], [2u8; 16], [3u8; 16]);
        let key = DecapsKey::generate();
        let r = request(host, &key);
        let (ct, sealed) = seal_payload(&vault, &r, &host, &me, &payload()).unwrap();
        let body = GrantBody {
            request: r.id,
            sender: host,
            recipient: me,
            kem_ct: ct,
            sealed,
            sent_utc: 1_100,
        };
        let opened = open_payload(&key, &vault, &r, &body).unwrap();
        assert_eq!(
            opened.storage.secret.as_deref(),
            Some("not-a-real-secret-value")
        );
        // Another one-time key, another request id, recipient, sender, vault,
        // identity or expiry: nothing opens.
        assert!(open_payload(&DecapsKey::generate(), &vault, &r, &body).is_err());
        let mut other = r.clone();
        other.id = [8; 16];
        assert!(open_payload(&key, &vault, &other, &body).is_err());
        let mut other = r.clone();
        other.storage_identity = "id-other".into();
        assert!(open_payload(&key, &vault, &other, &body).is_err());
        let mut other = r.clone();
        other.expires_utc += 1;
        assert!(open_payload(&key, &vault, &other, &body).is_err());
        assert!(open_payload(&key, &[9; 16], &r, &body).is_err());
        // The leading algorithm byte: classical-only, retired and unknown
        // ids are refused even when the rest is untouched.
        for tag in [0u8, 1, 3, 255] {
            let mut tagged = body.clone();
            tagged.sealed[0] = tag;
            assert!(open_payload(&key, &vault, &r, &tagged).is_err(), "{tag}");
        }
        assert_eq!(body.sealed[0], algs::kem::X25519_MLKEM1024);
        let mut moved = body.clone();
        moved.recipient = [5; 16];
        assert!(open_payload(&key, &vault, &r, &moved).is_err());
        let mut moved = body.clone();
        moved.sender = [5; 16];
        assert!(open_payload(&key, &vault, &r, &moved).is_err());
        let mut flipped = body.clone();
        flipped.sealed[20] ^= 1;
        assert!(open_payload(&key, &vault, &r, &flipped).is_err());
    }

    #[test]
    fn the_debug_output_hides_the_secret() {
        let p = payload();
        let shown = format!("{p:?}");
        assert!(!shown.contains("not-a-real-secret-value"), "{shown}");
        let key = DecapsKey::generate();
        let own = OwnRequest {
            request: request([3; 16], &key),
            key_hex: hex::encode(key.to_bytes()),
            from_name: "home-server".into(),
        };
        assert!(!format!("{own:?}").contains(&own.key_hex));
    }

    #[test]
    fn only_s3_is_sendable_and_the_flags_are_not_inherited() {
        let mut spec = payload().storage.spec.clone();
        if let StorageSpec::S3 {
            secret_ref,
            allow_insecure_http,
            ..
        } = &mut spec
        {
            *secret_ref = "my-ref".into();
            *allow_insecure_http = true;
        }
        let sent = sendable_spec(&spec, false).unwrap();
        match sent {
            StorageSpec::S3 {
                secret_ref,
                allow_insecure_http,
                bucket,
                ..
            } => {
                assert!(secret_ref.is_empty());
                assert!(!allow_insecure_http);
                assert_eq!(bucket, "example-bucket");
            }
            _ => unreachable!(),
        }
        let dir = StorageSpec::LocalDir {
            name: "d".into(),
            path: "/x".into(),
            cold: false,
            carrier: false,
            place: String::new(),
            min_free: None,
        };
        assert!(sendable_spec(&dir, false).is_err());
        let rclone = StorageSpec::Rclone {
            name: "r".into(),
            remote: "remote:path".into(),
            cold: false,
            place: String::new(),
        };
        assert!(sendable_spec(&rclone, false).is_err());
        for e in [
            "http://localhost:9000",
            "http://127.0.0.1:9000",
            "http://[::1]:9000",
            "https://LOCALHOST",
            "http://0.0.0.0:1",
        ] {
            assert!(is_loopback_endpoint(e), "{e}");
            let mut s = spec.clone();
            if let StorageSpec::S3 { endpoint, .. } = &mut s {
                *endpoint = e.into();
            }
            assert!(sendable_spec(&s, false).is_err(), "{e}");
            assert!(sendable_spec(&s, true).is_ok(), "{e}");
        }
        assert!(!is_loopback_endpoint("https://s3.example.net:9000/bucket"));
        assert!(!is_loopback_endpoint("http://192.168.1.5:9000"));
    }

    #[test]
    fn lifetimes_are_limited() {
        assert_eq!(check_valid_secs(None).unwrap(), 1800);
        assert_eq!(parse_valid("2h").unwrap(), 7200);
        assert_eq!(parse_valid("90s").unwrap(), 90);
        assert_eq!(parse_valid("45").unwrap(), 2700);
        assert_eq!(parse_valid("1d").unwrap(), 86400);
        assert!(parse_valid("25h").is_err());
        assert!(parse_valid("10s").is_err());
        assert!(parse_valid("soon").is_err());
    }

    #[test]
    fn the_sealed_request_file_round_trips_and_is_not_plain() {
        let tmp = tempfile::tempdir().unwrap();
        let master = SecretKey::random();
        let key = DecapsKey::generate();
        let own = OwnRequests {
            requests: vec![OwnRequest {
                request: request([3; 16], &key),
                key_hex: hex::encode(key.to_bytes()),
                from_name: "home-server".into(),
            }],
        };
        let (v, d) = ("vault-a", "device-a");
        own.save(tmp.path(), &master, v, d).unwrap();
        let raw = std::fs::read(tmp.path().join(REQUESTS_FILE)).unwrap();
        assert!(!String::from_utf8_lossy(&raw).contains("home-server"));
        let back = OwnRequests::load(tmp.path(), &master, v, d).unwrap();
        assert_eq!(back.requests.len(), 1);
        assert_eq!(back.requests[0].request, own.requests[0].request);
        assert!(OwnRequests::load(tmp.path(), &SecretKey::random(), v, d).is_err());
        assert!(OwnRequests::load(tmp.path(), &master, v, "device-b").is_err());
        OwnRequests::default()
            .save(tmp.path(), &master, v, d)
            .unwrap();
        assert!(!tmp.path().join(REQUESTS_FILE).exists());
    }

    #[test]
    fn request_bodies_are_checked_against_the_envelope() {
        let key = DecapsKey::generate();
        let writer = [1u8; 16];
        let mk = |requests: Vec<Request>| RequestsBody {
            device: writer,
            seq: 3,
            updated_utc: 1_000,
            requests,
            invites: vec![],
        };
        let meta = RecordMeta {
            kind: Kind::StorageRequest,
            vault: [0; 16],
            scope: [0; 16],
            device: writer,
            seq: 3,
            parts: 1,
            key_id: KeyId::Registry(0),
            body_hash: [0; 32],
            epoch: None,
            recipient: None,
            size: 0,
        };
        let good = request([3; 16], &key);
        assert!(mk(vec![good.clone()]).check(&meta).is_ok());
        assert!(mk(vec![good.clone(); 9]).check(&meta).is_err());
        let mut self_ask = good.clone();
        self_ask.from = writer;
        assert!(mk(vec![self_ask]).check(&meta).is_err());
        let mut short = good.clone();
        short.eph_kem_pub.pop();
        assert!(mk(vec![short]).check(&meta).is_err());
        let mut long = good.clone();
        long.expires_utc = long.created_utc + MAX_VALID_SECS + 3_600;
        assert!(mk(vec![long]).check(&meta).is_err());
        let mut b = mk(vec![good]);
        b.device = [2; 16];
        assert!(b.check(&meta).is_err());
    }
}
