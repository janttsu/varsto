// SPDX-License-Identifier: AGPL-3.0-only
//! Letters between users who share nothing (spec 93).
//!
//! Two people who have never shared a vault, a folder or a storage can
//! write to each other once one has the other's contact card
//! ([`crate::contacts`]). Everything travels through the rendezvous server
//! of the recipient's card, which only ever holds opaque, sealed blobs under
//! tags it cannot link to a person.
//!
//! **First contact.** The sender picks a random 32-byte pair secret for the
//! direction sender to recipient and puts an *intro* into the recipient's
//! public intro tag, `H("letter-intro", mailbox id)`: one slot per recipient
//! device, each sealed to that device's K8 and signed by the sender's K6. It
//! carries the sender's name and short code, the pair secret and at most
//! 2 KiB of text. A recipient who does not know the sender holds it in
//! quarantine, never as a trusted message; one who does know the sender (a
//! contact whose card lists the signing key) takes the secret at once.
//!
//! **Letters.** After the intro, letters go to a tag and under an owner key
//! both derived from the pair secret: the server accepts a write under the
//! tag only from the key whose id the tag hashes from, so nobody without the
//! secret can fill it, even knowing the tag. A letter is a `letter`
//! [`SignedRecord`](crate::record::SignedRecord) (Ed25519 + ML-DSA-87
//! signature, body sealed with `kem:<recipient device>`), one for each
//! recipient device, sealed once more under a key derived from the secret.
//! The envelope's `vault` field holds the recipient's mailbox id, so the
//! recipient is inside the signature and the AAD.
//!
//! **Receipts.** A device that took a letter (or an intro from a contact)
//! puts a signed, sealed receipt into the letter's own receipt tag. The
//! server forgets everything on a restart, so the sender puts its slots
//! again every six hours until each recipient device has a receipt, or the
//! seven days of the letter's life are over.
//!
//! **Pickup.** On the rendezvous cycle (three minutes) the service reads its
//! own intro tag and the letter tag of every secret it learned, checks
//! every blob (outer seal, hybrid signature of a device on the contact's
//! card, recipient, size, age, replay) and refuses what fails.
//!
//! The state of one device (contacts, letters, quarantine, the outbox) is
//! one JSON file, `state/letterbox.json`, and the sealed blobs waiting to be
//! put again are files in `state/letterbox-out/`. Sending only queues; the
//! cycle delivers (offline first).

use crate::contacts::{words_of_hash, Card, CardDevice, ShortCode, MAX_CARD_DEVICES, MAX_NAME};
use crate::crypto::{self, SecretKey, SigningKey, VerifyingKey};
use crate::kem::{self, DecapsKey, EncapsKey};
use crate::messages::{
    check_format, check_text, LetterBody, BODY_MAX_DECODED, FORMAT_PLAIN, FORMAT_RICH,
};
use crate::record::{
    DeviceSigner, Id16, KeyId, Kind, RecordKeys, RecordWriter, SignedRecord, StreamRef,
};
use crate::rendezvous::proto::{
    self, bound_tag, owner_id_of, DeleteSlot, PutSlot, SlotEntry, Tag, INTRO_BLOB_MAX,
    LETTER_BLOB_MAX, PAIR_SLOT,
};
use crate::rendezvous::{RvClient, RvError};
use anyhow::{anyhow, bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::{Condvar, Mutex};
use std::time::Duration;

/// How long a letter or an intro waits for its recipient: seven days.
pub const LETTER_TTL_SECS: i64 = 7 * 24 * 3600;
/// How often a sender puts its slots again (the server keeps nothing over
/// a restart), and a card is published again.
pub const REPUT_SECS: i64 = 6 * 3600;
/// A put the server refused or that did not reach it is tried again after
/// this long, then after twice as long each time it fails again, up to
/// [`RETRY_MAX_SECS`]: a server that is full or asks to slow down is not
/// asked again every cycle.
pub const RETRY_FIRST_SECS: i64 = 180;
pub const RETRY_MAX_SECS: i64 = 3600;
/// Lookups one pass of a cycle makes at most, besides the one of the own
/// intro tag. With more to look at (many contacts, a long outbox) each
/// pass goes on where the last one stopped, so every tag gets its turn and
/// the device stays inside the server's lookup budget for one address.
pub const LOOKUPS_PER_PASS: usize = 40;

/// Count a failed put and say how long to wait. A refusal of the server
/// grows the wait; a server that was not reached does not (the device may
/// just have been offline, and should send as soon as it is back).
fn wait_after(fails: &mut u32, why: &str) -> i64 {
    if why == "unreachable" {
        return RETRY_FIRST_SECS;
    }
    *fails = fails.saturating_add(1);
    retry_after(*fails)
}

/// Whether a put that failed still waits for its next try. A time further
/// away than the longest wait is not a wait this code set (a clock that
/// was wrong, a damaged state file): it counts as due.
fn waits(next_try: i64, now: i64) -> bool {
    now < next_try && next_try <= now + RETRY_MAX_SECS
}

/// The lookups of one pass: the ones that are always made, then of those
/// that take turns at most [`LOOKUPS_PER_PASS`] requests. A server that
/// still asks to slow down after a wait (`ask` answers `Ok(None)`) is not
/// asked again in this cycle (`stopped`); its lookups are passed over
/// without using up the pass, so the tags at other servers are still
/// asked for. Returns what was found and how many of the turn-takers were
/// looked at, asked or passed over: the next pass begins after them, so a
/// server that keeps refusing cannot hold the turn.
fn run_lookups(
    plan: &Plan,
    stopped: &mut BTreeSet<String>,
    rep: &mut CycleReport,
    mut ask: impl FnMut(&LookupJob) -> Result<Option<Vec<SlotEntry>>>,
) -> (Vec<Found>, usize) {
    let fixed = plan.lookups.len() - plan.turns;
    let mut found = Vec::new();
    let (mut asked, mut examined) = (0usize, 0usize);
    for (i, l) in plan.lookups.iter().enumerate() {
        let turn = i >= fixed;
        if turn && asked >= LOOKUPS_PER_PASS {
            break;
        }
        examined += usize::from(turn);
        if stopped.contains(&l.url) {
            continue;
        }
        asked += usize::from(turn);
        match ask(l) {
            Ok(Some(entries)) => found.push(Found {
                what: l.what.clone(),
                entries,
            }),
            Ok(None) => {
                stopped.insert(l.url.clone());
                rep.errors.push(format!(
                    "lookup: slow down ({}): its other tags wait for the next cycle",
                    l.url
                ));
            }
            Err(e) => rep.errors.push(format!("lookup: {e}")),
        }
    }
    (found, examined)
}

/// How long to wait after the `fails`-th failure in a row.
pub fn retry_after(fails: u32) -> i64 {
    let doubled = RETRY_FIRST_SECS << fails.saturating_sub(1).min(8);
    doubled.min(RETRY_MAX_SECS)
}
/// How often a contact's card is read again for changes.
pub const REFRESH_SECS: i64 = 24 * 3600;
/// Unknown senders held in quarantine; the oldest is dropped past this.
pub const QUARANTINE_MAX: usize = 20;
/// Most places in the quarantine for one signing key.
pub const QUARANTINE_PER_KEY: usize = 2;
/// Longest text of an intro (bytes).
pub const INTRO_TEXT_MAX: usize = 2048;
/// How long a handled blob is remembered: past the life of a letter.
pub const SEEN_KEEP_SECS: i64 = LETTER_TTL_SECS + 2 * 24 * 3600;
/// Most remembered letter ids (`L:` keys of the seen set): they come only
/// from contacts and are what stops a replayed letter.
pub const SEEN_LETTERS_MAX: usize = 20_000;
/// Most other remembered keys (blob hashes and intro ids): anyone who has
/// this person's card can make these, so past this the oldest are
/// forgotten. A forgotten one is only checked again.
pub const SEEN_OTHER_MAX: usize = 4096;
/// Most pair secrets kept for one contact's letters to this person (each
/// is one tag to look up in every cycle); the oldest makes way.
pub const RECV_MAX: usize = 8;
/// How far in the future a sent time may be (clock skew).
pub const FUTURE_SKEW_SECS: i64 = 600;
/// Most inbox and sent letters one device keeps.
pub const LETTERS_MAX: usize = 5000;
/// Most slots handled from one lookup in one cycle.
const PICKUP_PER_TAG: usize = 64;
/// The file of the state, under the home directory.
pub const STATE_FILE: &str = "state/letterbox.json";
const OUT_DIR: &str = "state/letterbox-out";

// ---------------------------------------------------------------------
// Who this device is.

/// What the letterbox needs of the engine: this device's keys and the card
/// it publishes. Built by `Engine::letter_identity`.
pub struct Identity {
    pub device: Id16,
    /// The name on this person's card.
    pub name: String,
    pub signing: SigningKey,
    pub kem: DecapsKey,
    /// The 16-byte mailbox id this person's devices share.
    pub mailbox: Id16,
    /// The rendezvous server of the mailbox (the card's URL).
    pub url: String,
    /// Every device of the person, this one included (at most eight).
    pub devices: Vec<CardDevice>,
}

impl Identity {
    /// A fresh one-device identity (tests, tools).
    pub fn generate(name: &str, url: &str) -> Identity {
        let signing = SigningKey::generate();
        let kem = DecapsKey::generate();
        let sign_pub = signing.public().to_bytes();
        let mut device = [0u8; 16];
        device.copy_from_slice(&crypto::hash(&sign_pub)[..16]);
        let mut mailbox = [0u8; 16];
        rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut mailbox);
        let me = CardDevice {
            id: device,
            sign_pub,
            sig_alg: crate::algs::sig::ED25519_MLDSA87,
            kem_pub: kem.public().to_bytes(),
            kem_alg: crate::algs::kem::X25519_MLKEM1024,
        };
        Identity {
            device,
            name: name.to_string(),
            signing,
            kem,
            mailbox,
            url: url.to_string(),
            devices: vec![me],
        }
    }

    /// This identity's own card device.
    pub fn me(&self) -> Option<&CardDevice> {
        self.devices.iter().find(|d| d.id == self.device)
    }
}

// ---------------------------------------------------------------------
// The state.

/// Who may reach the inbox (`letters.accept`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Accept {
    /// Contacts reach the inbox; a stranger's intro waits in quarantine.
    #[default]
    Contacts,
    /// Like `contacts`, but a contact's letters wait in quarantine too,
    /// until the person accepts each one.
    Quarantine,
    /// Nothing is picked up: the service does not read the intro tag or
    /// any letter tag (what waits on the server expires after seven days).
    Nobody,
}

impl Accept {
    pub fn parse(s: &str) -> Result<Accept> {
        match s.trim().to_lowercase().as_str() {
            "contacts" => Ok(Accept::Contacts),
            "quarantine" => Ok(Accept::Quarantine),
            "nobody" => Ok(Accept::Nobody),
            other => bail!("letters.accept is contacts, quarantine or nobody, not {other:?}"),
        }
    }
    pub fn as_str(self) -> &'static str {
        match self {
            Accept::Contacts => "contacts",
            Accept::Quarantine => "quarantine",
            Accept::Nobody => "nobody",
        }
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct OwnCard {
    /// Seed of the owner key of the card slot (random, kept for good so the
    /// card tag survives a key rotation).
    #[serde(default)]
    owner_seed: String,
    #[serde(default)]
    serial: u64,
    /// Hash of what the serial stands for (name, server, devices).
    #[serde(default)]
    content: String,
    #[serde(default)]
    last_put: i64,
    #[serde(default)]
    last_ts: u64,
    /// Failed puts in a row, when to try next, and why the last one failed
    /// (`full`, `rate_limited`, `unreachable` or another refusal code).
    #[serde(default)]
    fails: u32,
    #[serde(default)]
    next_try: i64,
    #[serde(default)]
    last_error: String,
    /// The hex hash of the card last made.
    #[serde(default)]
    hash: String,
    /// The card last made, postcard, hex: reused while nothing changed, so
    /// the card (signatures are not repeatable) and its short code stay the
    /// same until the name, the server or the devices change.
    #[serde(default)]
    card: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct PendingCard {
    card: String,
    hash: String,
    words: String,
    seen: i64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct ContactRec {
    /// The mailbox id, 32 hex digits.
    id: String,
    /// The label this device shows: the card's name unless renamed.
    name: String,
    url: String,
    /// The card tag, hex.
    tag: String,
    /// The hash of the card kept, hex.
    hash: String,
    /// The card, postcard, hex.
    card: String,
    #[serde(default)]
    verified: bool,
    added: i64,
    /// The pair secret of the direction this device to the contact.
    #[serde(default)]
    send_secret: Option<String>,
    /// Pair secrets the contact gave this device in their intros.
    #[serde(default)]
    recv: Vec<String>,
    #[serde(default)]
    pending: Option<PendingCard>,
    #[serde(default)]
    last_refresh: i64,
}

impl ContactRec {
    fn card(&self) -> Result<Card> {
        Card::decode(&hex::decode(&self.card)?)
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct LetterRec {
    id: String,
    /// `inbox`, `held` (waits in quarantine) or `sent`.
    place: String,
    /// The contact's mailbox id.
    contact: String,
    contact_name: String,
    sent_utc: i64,
    received_utc: i64,
    #[serde(default)]
    unread: bool,
    format: String,
    /// Plain text, or sanitised formatted text.
    text: String,
    /// Sent letters: `queued`, `delivered` or `expired`.
    #[serde(default)]
    status: String,
    /// A queued letter whose last put failed: why, and when it is tried
    /// again.
    #[serde(default)]
    last_error: String,
    #[serde(default)]
    next_try: i64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct IntroRec {
    id: String,
    received: i64,
    sender_mailbox: String,
    sender_device: String,
    name: String,
    code: String,
    text: String,
    secret: String,
    sign_pub: String,
    /// The person marked it to keep: it is never the one pushed out.
    #[serde(default)]
    flagged: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct OutTarget {
    device: String,
    slot: String,
    file: String,
    #[serde(default)]
    ts: u64,
    #[serde(default)]
    done: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct OutRec {
    id: String,
    /// `intro` or `letter`.
    kind: String,
    contact: String,
    url: String,
    created: i64,
    expires: i64,
    #[serde(default)]
    last_put: i64,
    #[serde(default)]
    fails: u32,
    #[serde(default)]
    next_try: i64,
    #[serde(default)]
    last_error: String,
    targets: Vec<OutTarget>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct ReceiptDue {
    secret: String,
    id: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct Book {
    #[serde(default)]
    accept: Accept,
    #[serde(default)]
    own: OwnCard,
    #[serde(default)]
    contacts: Vec<ContactRec>,
    #[serde(default)]
    letters: Vec<LetterRec>,
    #[serde(default)]
    quarantine: Vec<IntroRec>,
    #[serde(default)]
    outbox: Vec<OutRec>,
    #[serde(default)]
    receipts_due: Vec<ReceiptDue>,
    /// Blobs and letters already handled (key, time), kept past a letter's
    /// life so a deleted letter put back is never shown again.
    #[serde(default)]
    seen: BTreeMap<String, i64>,
    /// Hashes of blobs that were refused or are not for this device, kept
    /// to skip them next time. Bounded, oldest out: a flood of junk can
    /// neither grow the state nor hide a valid blob from its checks.
    #[serde(default)]
    invalid: std::collections::VecDeque<String>,
    #[serde(default)]
    events: u64,
    /// Where the next pass goes on in the list of lookups.
    #[serde(default)]
    lookup_cursor: usize,
    /// The name on this person's card (empty: the device's name).
    #[serde(default)]
    name: String,
}

static LOCK: Mutex<()> = Mutex::new(());
static EVENTS: (Mutex<u64>, Condvar) = (Mutex::new(0), Condvar::new());

fn rand_bytes<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut b);
    b
}

fn h16(s: &str) -> Result<Id16> {
    hex::decode(s.trim())
        .ok()
        .and_then(|b| b.try_into().ok())
        .ok_or_else(|| anyhow!("not a 32-digit id: {s}"))
}

fn h32(s: &str) -> Result<[u8; 32]> {
    hex::decode(s.trim())
        .ok()
        .and_then(|b| b.try_into().ok())
        .ok_or_else(|| anyhow!("not a 64-digit key"))
}

// ---------------------------------------------------------------------
// Pair secrets: tags, owner keys, slots, the outer seal.

/// The keys derived from one pair secret (one direction).
struct Pair {
    secret: [u8; 32],
}

impl Pair {
    fn new(secret: [u8; 32]) -> Pair {
        Pair { secret }
    }

    fn derive(&self, label: &str, parts: &[&[u8]]) -> [u8; 32] {
        let mut ikm = Vec::new();
        ikm.extend_from_slice(label.as_bytes());
        ikm.push(0);
        ikm.extend_from_slice(&self.secret);
        for p in parts {
            ikm.extend_from_slice(&(p.len() as u32).to_le_bytes());
            ikm.extend_from_slice(p);
        }
        let out = blake3::derive_key("varsto letter pair v1", &ikm);
        zeroize::Zeroize::zeroize(&mut ikm);
        out
    }

    fn owner(&self, label: &str, parts: &[&[u8]]) -> ed25519_dalek::SigningKey {
        ed25519_dalek::SigningKey::from_bytes(&self.derive(label, parts))
    }

    /// The owner key of the letter slots of this direction.
    fn letter_owner(&self) -> ed25519_dalek::SigningKey {
        self.owner("letter-owner", &[])
    }
    fn letter_tag(&self) -> Tag {
        bound_tag(&owner_id_of(&self.letter_owner()))
    }
    fn letter_slot(&self, id: &Id16, device: &Id16) -> [u8; 16] {
        first16(&self.derive("letter-slot", &[id, device]))
    }
    /// One receipt tag for each letter: a tag holds at most 16 slots, and a
    /// letter has at most eight devices.
    fn receipt_owner(&self, id: &Id16) -> ed25519_dalek::SigningKey {
        self.owner("receipt-owner", &[id])
    }
    fn receipt_tag(&self, id: &Id16) -> Tag {
        bound_tag(&owner_id_of(&self.receipt_owner(id)))
    }
    fn receipt_slot(&self, id: &Id16, device: &Id16) -> [u8; 16] {
        first16(&self.derive("receipt-slot", &[id, device]))
    }
    fn intro_owner(&self) -> ed25519_dalek::SigningKey {
        self.owner("intro-owner", &[])
    }
    fn intro_slot(&self, id: &Id16, device: &Id16) -> [u8; 16] {
        first16(&self.derive("intro-slot", &[id, device]))
    }
    fn outer(&self) -> SecretKey {
        SecretKey(self.derive("outer", &[]))
    }
    fn outer_seal(&self, tag: &Tag, slot: &[u8; 16], plain: &[u8]) -> Result<Vec<u8>> {
        crypto::encrypt(
            &self.outer(),
            &crypto::aad("letter-outer", &[tag, slot]),
            plain,
        )
    }
    fn outer_open(&self, tag: &Tag, slot: &[u8; 16], blob: &[u8]) -> Result<Vec<u8>> {
        crypto::decrypt(
            &self.outer(),
            &crypto::aad("letter-outer", &[tag, slot]),
            blob,
        )
    }
}

fn first16(h: &[u8; 32]) -> [u8; 16] {
    let mut out = [0u8; 16];
    out.copy_from_slice(&h[..16]);
    out
}

/// The public tag of a mailbox's intros.
pub fn intro_tag(mailbox: &Id16) -> Tag {
    first16(&blake3::derive_key("varsto letter intro tag v1", mailbox))
}

/// The owner key and the tag of an own card slot.
fn card_owner(seed: &[u8; 32]) -> (ed25519_dalek::SigningKey, Tag) {
    let owner = ed25519_dalek::SigningKey::from_bytes(&blake3::derive_key(
        "varsto letter card owner v1",
        seed,
    ));
    let tag = bound_tag(&owner_id_of(&owner));
    (owner, tag)
}

// ---------------------------------------------------------------------
// Intros: compact, signed, sealed to one device.

const INTRO_MAGIC: &[u8; 4] = b"VLI1";

#[derive(Clone, Serialize, Deserialize)]
struct IntroBody {
    id: Id16,
    sender_mailbox: Id16,
    sender_device: Id16,
    recipient_device: Id16,
    recipient_mailbox: Id16,
    sent: i64,
    name: String,
    code: String,
    secret: [u8; 32],
    text: String,
    sign_pub: Vec<u8>,
}

#[derive(Serialize, Deserialize)]
struct IntroInner {
    body: IntroBody,
    sig: Vec<u8>,
}

fn intro_sig_msg(body: &IntroBody) -> Vec<u8> {
    let b = postcard::to_stdvec(body).unwrap_or_default();
    crypto::aad("letter-intro-sig", &[&b])
}

fn intro_aad(alg: u8, recipient: &Id16) -> Vec<u8> {
    crypto::aad("letter-intro", &[&[alg], recipient])
}

fn seal_intro(body: &IntroBody, key: &SigningKey, to: &EncapsKey) -> Result<Vec<u8>> {
    let inner = IntroInner {
        body: body.clone(),
        sig: key.sign(&intro_sig_msg(body)),
    };
    let plain = postcard::to_stdvec(&inner)?;
    let (ct, secret) = to.encapsulate()?;
    let alg = crate::algs::kem::X25519_MLKEM1024;
    let sealed = crypto::encrypt(&secret, &intro_aad(alg, &body.recipient_device), &plain)?;
    let mut out = Vec::with_capacity(5 + ct.len() + sealed.len());
    out.extend_from_slice(INTRO_MAGIC);
    out.push(alg);
    out.extend_from_slice(&ct);
    out.extend_from_slice(&sealed);
    if out.len() > INTRO_BLOB_MAX {
        bail!("the intro is too large ({} bytes)", out.len());
    }
    Ok(out)
}

/// Why a blob was not taken.
#[derive(Debug)]
enum Refusal {
    /// Addressed to another device of this person: not an error.
    NotForMe,
    Refused(String),
}

fn refused<T>(why: impl Into<String>) -> Result<T, Refusal> {
    Err(Refusal::Refused(why.into()))
}

fn open_intro(blob: &[u8], me: &Identity, now: i64) -> Result<IntroBody, Refusal> {
    if blob.len() > INTRO_BLOB_MAX {
        return refused("an intro larger than 16 KiB");
    }
    let rest = match blob.strip_prefix(INTRO_MAGIC.as_slice()) {
        Some(r) if !r.is_empty() => r,
        _ => return refused("not an intro"),
    };
    let alg = rest[0];
    if let Err(e) = crate::algs::check_kem_alg(alg) {
        return refused(format!("intro: {e}"));
    }
    let rest = &rest[1..];
    let Some(ct) = rest.get(..kem::CIPHERTEXT_LEN) else {
        return refused("an intro with a short key ciphertext");
    };
    let secret = me.kem.decapsulate(ct).map_err(|_| Refusal::NotForMe)?;
    let plain = crypto::decrypt(
        &secret,
        &intro_aad(alg, &me.device),
        &rest[kem::CIPHERTEXT_LEN..],
    )
    .map_err(|_| Refusal::NotForMe)?;
    let (inner, tail): (IntroInner, &[u8]) = postcard::take_from_bytes(&plain)
        .map_err(|e| Refusal::Refused(format!("intro does not decode: {e}")))?;
    if !tail.is_empty() {
        return refused("bytes after the intro");
    }
    let b = &inner.body;
    if b.recipient_device != me.device || b.recipient_mailbox != me.mailbox {
        return refused("an intro for another recipient");
    }
    if b.text.len() > INTRO_TEXT_MAX || b.name.len() > MAX_NAME || b.code.len() > 600 {
        return refused("an intro with a field over its limit");
    }
    if b.text.contains('\0') || b.name.chars().any(char::is_control) {
        return refused("an intro with control characters");
    }
    if b.sent > now + FUTURE_SKEW_SECS || b.sent < now - LETTER_TTL_SECS - 86_400 {
        return refused("an intro with a sent time out of range");
    }
    let key = VerifyingKey::from_bytes(&b.sign_pub)
        .ok()
        .filter(VerifyingKey::is_hybrid);
    let Some(key) = key else {
        return refused("an intro without a hybrid signing key");
    };
    if key
        .verify(crypto::SIG_ALG, &intro_sig_msg(b), &inner.sig)
        .is_err()
    {
        return refused("the intro's signature does not verify");
    }
    Ok(inner.body)
}

// ---------------------------------------------------------------------
// Letters: SignedRecord per recipient device.

struct LetterKeys<'a> {
    me: Id16,
    kem: Option<&'a DecapsKey>,
    to: BTreeMap<Id16, EncapsKey>,
}

impl RecordKeys for LetterKeys<'_> {
    fn symmetric(&self, _: &KeyId) -> Option<SecretKey> {
        None
    }
    fn kem_public(&self, recipient: &Id16) -> Option<EncapsKey> {
        self.to.get(recipient).cloned()
    }
    fn kem_decapsulate(&self, recipient: &Id16, ct: &[u8]) -> Option<Result<SecretKey>> {
        if *recipient == self.me {
            self.kem.map(|k| k.decapsulate(ct))
        } else {
            None
        }
    }
}

/// One letter sealed for one device, as the bytes of a record.
fn seal_letter_for(
    me: &Identity,
    contact: &Card,
    device: &CardDevice,
    body: &LetterBody,
) -> Result<Vec<u8>> {
    let mut to = BTreeMap::new();
    to.insert(device.id, device.encaps_key()?);
    let keys = LetterKeys {
        me: me.device,
        kem: None,
        to,
    };
    let signer = DeviceSigner {
        device: me.device,
        key: &me.signing,
    };
    let writer = RecordWriter {
        vault: contact.mailbox,
        signer: &signer,
        keys: &keys,
    };
    let seq = u64::from_le_bytes(body.id[..8].try_into().unwrap_or([0; 8])) | 1;
    let sealed = writer.seal(
        &StreamRef::letter(device.id, me.device),
        seq,
        seq,
        &KeyId::Kem(device.id),
        body,
    )?;
    let [(_, bytes)] = <[_; 1]>::try_from(sealed.parts)
        .map_err(|_| anyhow!("a letter is one part; this one was not"))?;
    Ok(bytes)
}

/// Open and check one letter record addressed to this device. A record
/// sealed to another device of this person (`NotForMe`).
fn open_letter(
    me: &Identity,
    sender: &Card,
    bytes: &[u8],
    now: i64,
) -> Result<LetterBody, Refusal> {
    let rec = SignedRecord::decode(bytes).map_err(|j| Refusal::Refused(j.to_string()))?;
    if rec.kind != Kind::Letter.code() {
        return refused("not a letter record");
    }
    if rec.vault != me.mailbox {
        return refused("a letter for another mailbox");
    }
    if rec.parts != 1 || rec.part != 0 {
        return refused("a letter in more than one part");
    }
    match rec.key() {
        Some(KeyId::Kem(r)) if r == me.device => {}
        Some(KeyId::Kem(_)) => return Err(Refusal::NotForMe),
        _ => return refused("a letter not sealed to a device"),
    }
    let Some(dev) = sender.device(&rec.device) else {
        return refused("a letter from a device the sender's card does not list");
    };
    let key = dev
        .verifying_key()
        .map_err(|e| Refusal::Refused(e.to_string()))?;
    rec.verify(&key)
        .map_err(|j| Refusal::Refused(j.to_string()))?;
    let keys = LetterKeys {
        me: me.device,
        kem: Some(&me.kem),
        to: BTreeMap::new(),
    };
    let compressed = rec
        .open_part(&keys)
        .map_err(|j| Refusal::Refused(j.to_string()))?;
    let body: LetterBody =
        crate::record::envelope::decode_body_limited(&compressed, BODY_MAX_DECODED)
            .map_err(|j| Refusal::Refused(j.to_string()))?;
    if body.sender != rec.device || body.recipient != me.device {
        return refused("the letter's body names other devices than its envelope");
    }
    check_format(&body.format).map_err(Refusal::Refused)?;
    check_text(&body.text).map_err(Refusal::Refused)?;
    if body.sent_utc > now + FUTURE_SKEW_SECS || body.sent_utc < now - LETTER_TTL_SECS - 86_400 {
        return refused("a letter older than its time to live (or from the future)");
    }
    Ok(body)
}

// ---------------------------------------------------------------------
// Receipts.

#[derive(Serialize, Deserialize)]
struct ReceiptInner {
    id: Id16,
    device: Id16,
    ts: i64,
    sig: Vec<u8>,
}

fn receipt_msg(id: &Id16, device: &Id16, ts: i64, pair: &Pair) -> Vec<u8> {
    crypto::aad(
        "letter-receipt",
        &[
            id,
            device,
            &ts.to_le_bytes(),
            &pair.derive("receipt-bind", &[id]),
        ],
    )
}

fn seal_receipt(
    me: &Identity,
    pair: &Pair,
    id: &Id16,
    now: i64,
) -> Result<(Tag, [u8; 16], Vec<u8>)> {
    let inner = ReceiptInner {
        id: *id,
        device: me.device,
        ts: now,
        sig: me.signing.sign(&receipt_msg(id, &me.device, now, pair)),
    };
    let tag = pair.receipt_tag(id);
    let slot = pair.receipt_slot(id, &me.device);
    let blob = pair.outer_seal(&tag, &slot, &postcard::to_stdvec(&inner)?)?;
    Ok((tag, slot, blob))
}

fn open_receipt(
    pair: &Pair,
    id: &Id16,
    tag: &Tag,
    slot: &[u8; 16],
    blob: &[u8],
    card: &Card,
) -> Result<Id16> {
    if blob.len() > 16 * 1024 {
        bail!("a receipt larger than 16 KiB");
    }
    let plain = pair.outer_open(tag, slot, blob)?;
    let (inner, tail): (ReceiptInner, &[u8]) = postcard::take_from_bytes(&plain)?;
    if !tail.is_empty() || inner.id != *id {
        bail!("receipt for another letter");
    }
    if pair.receipt_slot(id, &inner.device) != *slot {
        bail!("receipt in a slot that is not its device's");
    }
    let dev = card
        .device(&inner.device)
        .ok_or_else(|| anyhow!("receipt from a device the card does not list"))?;
    dev.verifying_key()?.verify(
        crypto::SIG_ALG,
        &receipt_msg(id, &inner.device, inner.ts, pair),
        &inner.sig,
    )?;
    Ok(inner.device)
}

// ---------------------------------------------------------------------
// Views (what the CLI and the API show).

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct CardView {
    pub name: String,
    pub url: String,
    pub mailbox: String,
    pub serial: u64,
    /// The short code to hand out.
    pub code: String,
    /// The same as a `varsto://contact?code=` link (for a QR code).
    pub link: String,
    /// Six words over the card: read them out when handing the code over.
    pub words: String,
    pub devices: usize,
    /// Whether the card has been put on the server at least once.
    pub published: bool,
    /// Why the last put of the card failed (`full`: the server has no room,
    /// `rate_limited`, `unreachable`, or another refusal code); empty when
    /// it went through.
    #[serde(default)]
    pub last_error: String,
    /// When the put is tried again (0: nothing waits).
    #[serde(default)]
    pub next_try_utc: i64,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ContactView {
    /// The mailbox id of the contact, 32 hex digits.
    pub id: String,
    pub name: String,
    pub url: String,
    /// `unverified` or `verified`.
    pub state: String,
    pub devices: usize,
    /// Six words of the card kept: compare them out of band.
    pub words: String,
    pub added_utc: i64,
    /// `none` (nothing sent yet), `pending` (no device confirmed it yet) or
    /// `delivered`.
    pub intro: String,
    /// Letters from this contact can be received (their intro arrived).
    pub receiving: bool,
    /// A changed card waits for the person: its six words.
    pub card_changed: Option<String>,
    /// A pending intro whose last put failed: why (as in the card view),
    /// and when it is tried again.
    #[serde(default)]
    pub intro_error: String,
    #[serde(default)]
    pub intro_next_try_utc: i64,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct LetterView {
    pub id: String,
    /// `inbox`, `sent` or `held`.
    pub place: String,
    pub contact: String,
    pub contact_name: String,
    pub sent_utc: i64,
    pub received_utc: i64,
    pub unread: bool,
    /// `text/plain` or `text/x-varsto-html`.
    pub format: String,
    /// Plain text as written, or the sanitised formatted text (HTML subset).
    pub body: String,
    /// The text without markup, for a terminal.
    pub text: String,
    /// Sent letters: `queued`, `delivered` or `expired`.
    pub status: String,
    /// A queued letter whose last put failed: why (`full`, `rate_limited`,
    /// `unreachable` or another refusal code), and when it is tried again.
    #[serde(default)]
    pub last_error: String,
    #[serde(default)]
    pub next_try_utc: i64,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct QuarantineView {
    pub id: String,
    /// `intro` (a stranger's first contact) or `letter` (held by policy).
    pub kind: String,
    /// The name the sender wrote about itself: nothing vouches for it.
    pub name: String,
    pub code: String,
    pub text: String,
    pub received_utc: i64,
    /// Marked to keep: never pushed out by newer intros.
    #[serde(default)]
    pub kept: bool,
}

/// What one pass of [`Letterbox::cycle`] did.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct CycleReport {
    pub put: usize,
    pub put_failed: usize,
    pub intros: usize,
    pub letters: usize,
    pub quarantined: usize,
    pub delivered: usize,
    /// One line for each blob that was refused, with the reason.
    pub refused: Vec<String>,
    pub errors: Vec<String>,
}

// ---------------------------------------------------------------------
// The letterbox.

/// The letterbox of one device: its state file, and the operations on it.
#[derive(Clone, Debug)]
pub struct Letterbox {
    home: PathBuf,
}

fn find_prefix<T>(items: &[T], id: impl Fn(&T) -> &str, want: &str, what: &str) -> Result<usize> {
    let want = want.trim().to_lowercase();
    if want.len() < 4 {
        bail!("give at least 4 digits of the {what} id");
    }
    let hits: Vec<usize> = items
        .iter()
        .enumerate()
        .filter(|(_, x)| id(x).starts_with(&want))
        .map(|(i, _)| i)
        .collect();
    match hits.as_slice() {
        [one] => Ok(*one),
        [] => bail!("no {what} {want}"),
        _ => bail!("several {what}s start with {want}"),
    }
}

impl Letterbox {
    pub fn open(home: &Path) -> Letterbox {
        Letterbox {
            home: home.to_path_buf(),
        }
    }

    fn path(&self) -> PathBuf {
        self.home.join(STATE_FILE)
    }

    fn out_dir(&self) -> PathBuf {
        self.home.join(OUT_DIR)
    }

    fn load(&self) -> Result<Book> {
        crate::util::read_json_or_default(&self.path())
    }

    fn save(&self, book: &Book) -> Result<()> {
        crate::util::write_json(&self.path(), book)?;
        let mut n = EVENTS.0.lock().unwrap_or_else(|e| e.into_inner());
        if book.events > *n {
            *n = book.events;
            EVENTS.1.notify_all();
        }
        Ok(())
    }

    fn with_book<T>(&self, f: impl FnOnce(&mut Book) -> Result<T>) -> Result<T> {
        let _g = LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let mut book = self.load()?;
        let out = f(&mut book)?;
        self.save(&book)?;
        Ok(out)
    }

    // ---- name, policy, events

    /// The name on this person's card, if one was set.
    pub fn own_name(&self) -> Option<String> {
        let _g = LOCK.lock().unwrap_or_else(|e| e.into_inner());
        self.load().ok().map(|b| b.name).filter(|n| !n.is_empty())
    }

    pub fn set_own_name(&self, name: &str) -> Result<()> {
        let name = name.trim();
        if name.is_empty() || name.len() > MAX_NAME || name.chars().any(char::is_control) {
            bail!("a name is 1 to {MAX_NAME} bytes without control characters");
        }
        self.with_book(|b| {
            b.name = name.to_string();
            Ok(())
        })
    }

    pub fn accept(&self) -> Result<Accept> {
        let _g = LOCK.lock().unwrap_or_else(|e| e.into_inner());
        Ok(self.load()?.accept)
    }

    pub fn set_accept(&self, accept: Accept) -> Result<()> {
        self.with_book(|b| {
            b.accept = accept;
            Ok(())
        })
    }

    /// How many things arrived so far (letters and quarantined intros).
    pub fn events(&self) -> Result<u64> {
        let _g = LOCK.lock().unwrap_or_else(|e| e.into_inner());
        Ok(self.load()?.events)
    }

    /// Wait until the event count is above `since` (or `timeout` passes) and
    /// return it. Wakes at once when this process saves a new event; reads
    /// the state file now and then for events another process wrote.
    pub fn wait_events(&self, since: u64, timeout: Duration) -> Result<u64> {
        let end = std::time::Instant::now() + timeout;
        loop {
            let now = self.events()?;
            if now > since {
                return Ok(now);
            }
            let left = end.saturating_duration_since(std::time::Instant::now());
            if left.is_zero() {
                return Ok(now);
            }
            let g = EVENTS.0.lock().unwrap_or_else(|e| e.into_inner());
            let _ = EVENTS.1.wait_timeout(g, left.min(Duration::from_secs(2)));
        }
    }

    // ---- the own card

    fn make_card(&self, book: &mut Book, me: &Identity, now: i64) -> Result<Card> {
        if me.devices.is_empty() || me.devices.len() > MAX_CARD_DEVICES || me.me().is_none() {
            bail!("a card lists this device and at most {MAX_CARD_DEVICES} in all");
        }
        if book.own.owner_seed.is_empty() {
            book.own.owner_seed = hex::encode(rand_bytes::<32>());
        }
        // A name chosen for the card wins over the device's name.
        let name = if book.name.is_empty() {
            me.name.clone()
        } else {
            book.name.clone()
        };
        let content = hex::encode(crypto::hash(&postcard::to_stdvec(&(
            &name,
            &me.url,
            me.mailbox,
            &me.devices,
            me.device,
            me.signing.public().to_bytes(),
        ))?));
        if book.own.content == content && !book.own.card.is_empty() {
            if let Ok(card) = Card::decode(&hex::decode(&book.own.card)?) {
                return Ok(card);
            }
        }
        book.own.content = content;
        book.own.serial += 1;
        let card = Card::new(
            &name,
            &me.url,
            me.mailbox,
            book.own.serial,
            now,
            me.devices.clone(),
            me.device,
            &me.signing,
        )?;
        book.own.hash = hex::encode(card.hash());
        book.own.card = hex::encode(card.encode());
        // A new card goes out at the next cycle.
        book.own.last_put = 0;
        Ok(card)
    }

    /// This person's card and the code to hand out.
    pub fn card(&self, me: &Identity, now: i64) -> Result<CardView> {
        self.with_book(|book| {
            let card = self.make_card(book, me, now)?;
            card_view(book, &card)
        })
    }

    // ---- contacts

    fn contact_view(c: &ContactRec) -> Result<ContactView> {
        let card = c.card()?;
        Ok(ContactView {
            id: c.id.clone(),
            name: c.name.clone(),
            url: c.url.clone(),
            state: if c.verified { "verified" } else { "unverified" }.into(),
            devices: card.devices.len(),
            words: card.words(),
            added_utc: c.added,
            intro: "none".into(),
            receiving: !c.recv.is_empty(),
            card_changed: c.pending.as_ref().map(|p| p.words.clone()),
            intro_error: String::new(),
            intro_next_try_utc: 0,
        })
    }

    pub fn contacts(&self) -> Result<Vec<ContactView>> {
        let _g = LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let book = self.load()?;
        let mut out = Vec::new();
        for c in &book.contacts {
            let mut v = Self::contact_view(c)?;
            v.intro = intro_state(&book, c);
            if let Some(o) = book
                .outbox
                .iter()
                .find(|o| o.kind == "intro" && o.contact == c.id && !o.last_error.is_empty())
            {
                v.intro_error = o.last_error.clone();
                v.intro_next_try_utc = o.next_try;
            }
            out.push(v);
        }
        Ok(out)
    }

    fn contact_index(book: &Book, who: &str) -> Result<usize> {
        let want = who.trim().to_lowercase();
        if want.is_empty() {
            bail!("name a contact");
        }
        let by_name: Vec<usize> = book
            .contacts
            .iter()
            .enumerate()
            .filter(|(_, c)| c.name.to_lowercase() == want)
            .map(|(i, _)| i)
            .collect();
        match by_name.as_slice() {
            [one] => return Ok(*one),
            [] => {}
            _ => bail!("several contacts are named {who}: use the id"),
        }
        find_prefix(&book.contacts, |c| &c.id, &want, "contact")
            .map_err(|_| anyhow!("no contact {who}"))
    }

    /// Fetch the card a short code names (this reads the network) and check
    /// it against the code.
    pub fn fetch_card(code: &ShortCode) -> Result<Card> {
        let rv = RvClient::new(&code.url)?;
        let entries = rv
            .lookup(proto::Kind::Card, &code.tag)
            .map_err(|e| anyhow!("the card could not be fetched: {e}"))?;
        let mut last = anyhow!("no card is published under that code");
        for e in entries {
            match Card::open(&code.tag, &e.blob.0).and_then(|c| code.check_card(&c).map(|_| c)) {
                Ok(c) => return Ok(c),
                Err(e) => last = e,
            }
        }
        Err(last)
    }

    /// Add a contact from a short code (or link). The card is fetched and
    /// checked first; the contact starts `unverified`.
    pub fn add_contact(
        &self,
        me: &Identity,
        code: &str,
        name: Option<&str>,
        now: i64,
    ) -> Result<ContactView> {
        let code = ShortCode::parse(code)?;
        let card = Self::fetch_card(&code)?;
        self.add_card(me, &code, card, name, now)
    }

    /// `add_contact` for a card already fetched and checked against `code`.
    pub fn add_card(
        &self,
        me: &Identity,
        code: &ShortCode,
        card: Card,
        name: Option<&str>,
        now: i64,
    ) -> Result<ContactView> {
        code.check_card(&card)?;
        card.check()?;
        if card.mailbox == me.mailbox {
            bail!("that is your own card");
        }
        self.with_book(|book| {
            let id = hex::encode(card.mailbox);
            let label = name
                .map(str::trim)
                .filter(|n| !n.is_empty())
                .unwrap_or(&card.name)
                .to_string();
            if label.len() > MAX_NAME || label.chars().any(char::is_control) {
                bail!("a contact name is at most {MAX_NAME} bytes, without control characters");
            }
            if let Some(pos) = book.contacts.iter().position(|c| c.id == id) {
                let old = book.contacts[pos].card()?;
                if old.hash() == card.hash() {
                    return Self::contact_view(&book.contacts[pos]);
                }
                match old.accepts_update(&card) {
                    Ok(()) => adopt_card(&mut book.contacts[pos], &code.tag, &card),
                    Err(_) => {
                        // A card the person has not seen: it waits until
                        // they compare its words.
                        book.contacts[pos].pending = Some(PendingCard {
                            card: hex::encode(card.encode()),
                            hash: hex::encode(card.hash()),
                            words: card.words(),
                            seen: now,
                        });
                        // The contact's tag stays: a refused card must not
                        // redirect where the real one is fetched.
                    }
                }
                return Self::contact_view(&book.contacts[pos]);
            }
            if book
                .contacts
                .iter()
                .any(|c| c.name.to_lowercase() == label.to_lowercase())
            {
                bail!("a contact named {label} exists already; choose another name with --name");
            }
            let sender = id.clone();
            let rec = ContactRec {
                id,
                name: label,
                url: card.url.clone(),
                tag: hex::encode(code.tag),
                hash: hex::encode(card.hash()),
                card: hex::encode(card.encode()),
                verified: false,
                added: now,
                send_secret: None,
                recv: Vec::new(),
                pending: None,
                last_refresh: now,
            };
            let v = Self::contact_view(&rec)?;
            book.contacts.push(rec);
            adopt_quarantined(book, &sender);
            Ok(v)
        })
    }

    /// Mark a contact verified: `words` are the six words the person read
    /// out (they must match), or `confirmed` when the person compared them
    /// on screen. A changed card waiting for the person is adopted by this.
    pub fn verify_contact(
        &self,
        who: &str,
        words: Option<&str>,
        confirmed: bool,
    ) -> Result<ContactView> {
        self.with_book(|book| {
            let i = Self::contact_index(book, who)?;
            let c = &mut book.contacts[i];
            let expect = match &c.pending {
                Some(p) => p.words.clone(),
                None => c.card()?.words(),
            };
            match words {
                Some(w) => {
                    let norm = |s: &str| {
                        s.split_whitespace()
                            .collect::<Vec<_>>()
                            .join(" ")
                            .to_lowercase()
                    };
                    if norm(w) != norm(&expect) {
                        bail!(
                            "those words do not match the card ({} expected)",
                            expect.split(' ').count()
                        );
                    }
                }
                None if confirmed => {}
                None => bail!("compare the six words out of band, then give them or confirm"),
            }
            if let Some(p) = c.pending.take() {
                let card = Card::decode(&hex::decode(&p.card)?)?;
                let tag = h16(&c.tag)?;
                adopt_card(c, &tag, &card);
            }
            c.verified = true;
            Self::contact_view(c)
        })
    }

    pub fn remove_contact(&self, who: &str) -> Result<ContactView> {
        self.with_book(|book| {
            let i = Self::contact_index(book, who)?;
            let c = book.contacts.remove(i);
            // What was queued for them is dropped; letters already in the
            // inbox stay.
            let gone: Vec<OutRec> = book
                .outbox
                .iter()
                .filter(|o| o.contact == c.id)
                .cloned()
                .collect();
            book.outbox.retain(|o| o.contact != c.id);
            for o in gone {
                for t in o.targets {
                    let _ = std::fs::remove_file(self.out_dir().join(&t.file));
                }
            }
            for l in book
                .letters
                .iter_mut()
                .filter(|l| l.place == "sent" && l.contact == c.id && l.status == "queued")
            {
                l.status = "expired".into();
            }
            Self::contact_view(&c)
        })
    }

    pub fn rename_contact(&self, who: &str, name: &str) -> Result<ContactView> {
        let name = name.trim();
        if name.is_empty() || name.len() > MAX_NAME || name.chars().any(char::is_control) {
            bail!("a contact name is 1 to {MAX_NAME} bytes without control characters");
        }
        self.with_book(|book| {
            let i = Self::contact_index(book, who)?;
            if book
                .contacts
                .iter()
                .enumerate()
                .any(|(j, c)| j != i && c.name.to_lowercase() == name.to_lowercase())
            {
                bail!("a contact named {name} exists already");
            }
            book.contacts[i].name = name.to_string();
            Self::contact_view(&book.contacts[i])
        })
    }

    // ---- sending

    /// Queue a letter to a contact. Nothing goes on the network here: the
    /// next cycle (or [`Letterbox::cycle`] called by the caller) delivers.
    pub fn send(
        &self,
        me: &Identity,
        to: &str,
        text: &str,
        format: &str,
        now: i64,
    ) -> Result<LetterView> {
        check_format(format).map_err(|e| anyhow!(e))?;
        let text = if format == FORMAT_RICH {
            crate::sanitize::sanitize_html(text)
        } else {
            text.to_string()
        };
        check_text(&text).map_err(|e| anyhow!(e))?;
        if format == FORMAT_RICH && crate::sanitize::to_plain(&text).trim().is_empty() {
            bail!("a letter needs text");
        }
        self.with_book(|book| {
            let i = Self::contact_index(book, to)?;
            let contact = book.contacts[i].clone();
            let card = contact.card()?;
            let id: Id16 = rand_bytes();
            let first = book.contacts[i].send_secret.is_none();
            if first {
                let secret = rand_bytes::<32>();
                book.contacts[i].send_secret = Some(hex::encode(secret));
                let preview = intro_preview(&text, format);
                let own = self.make_card(book, me, now)?;
                let code = card_view(book, &own)?.code;
                let intro =
                    self.queue_intro(me, &contact, &card, secret, &preview, &code, &own.name, now)?;
                book.outbox.push(intro);
            }
            let secret = h32(book.contacts[i].send_secret.as_deref().unwrap_or_default())?;
            let pair = Pair::new(secret);
            let mut targets = Vec::new();
            for dev in &card.devices {
                let body = LetterBody {
                    id,
                    sender: me.device,
                    recipient: dev.id,
                    sent_utc: now,
                    format: format.to_string(),
                    text: text.clone(),
                };
                let record = seal_letter_for(me, &card, dev, &body)?;
                let tag = pair.letter_tag();
                let slot = pair.letter_slot(&id, &dev.id);
                let blob = pair.outer_seal(&tag, &slot, &record)?;
                if blob.len() > LETTER_BLOB_MAX {
                    bail!("the sealed letter is larger than the server takes");
                }
                targets.push(self.write_blob(&id, &dev.id, &blob, slot)?);
            }
            book.outbox.push(OutRec {
                id: hex::encode(id),
                kind: "letter".into(),
                contact: contact.id.clone(),
                url: contact.url.clone(),
                created: now,
                expires: now + LETTER_TTL_SECS,
                last_put: 0,
                fails: 0,
                next_try: 0,
                last_error: String::new(),
                targets,
            });
            let rec = LetterRec {
                id: hex::encode(id),
                place: "sent".into(),
                contact: contact.id.clone(),
                contact_name: contact.name.clone(),
                sent_utc: now,
                received_utc: now,
                unread: false,
                format: format.to_string(),
                text,
                status: "queued".into(),
                last_error: String::new(),
                next_try: 0,
            };
            let view = letter_view(&rec);
            push_letter(book, rec);
            Ok(view)
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn queue_intro(
        &self,
        me: &Identity,
        contact: &ContactRec,
        card: &Card,
        secret: [u8; 32],
        preview: &str,
        code: &str,
        intro_name: &str,
        now: i64,
    ) -> Result<OutRec> {
        let pair = Pair::new(secret);
        let id: Id16 = rand_bytes();
        let own = me
            .me()
            .ok_or_else(|| anyhow!("this device is not on its own card"))?;
        let mut targets = Vec::new();
        for dev in &card.devices {
            let body = IntroBody {
                id,
                sender_mailbox: me.mailbox,
                sender_device: me.device,
                recipient_device: dev.id,
                recipient_mailbox: card.mailbox,
                sent: now,
                name: intro_name.to_string(),
                code: code.to_string(),
                secret,
                text: preview.to_string(),
                sign_pub: own.sign_pub.clone(),
            };
            let blob = seal_intro(&body, &me.signing, &dev.encaps_key()?)?;
            targets.push(self.write_blob(&id, &dev.id, &blob, pair.intro_slot(&id, &dev.id))?);
        }
        Ok(OutRec {
            id: hex::encode(id),
            kind: "intro".into(),
            contact: contact.id.clone(),
            url: contact.url.clone(),
            created: now,
            expires: now + LETTER_TTL_SECS,
            last_put: 0,
            fails: 0,
            next_try: 0,
            last_error: String::new(),
            targets,
        })
    }

    fn write_blob(
        &self,
        id: &Id16,
        device: &Id16,
        blob: &[u8],
        slot: [u8; 16],
    ) -> Result<OutTarget> {
        let dir = self.out_dir();
        std::fs::create_dir_all(&dir).with_context(|| format!("create {}", dir.display()))?;
        let file = format!("{}-{}.blob", hex::encode(id), hex::encode(&device[..4]));
        crate::util::write_atomic(&dir.join(&file), blob)?;
        Ok(OutTarget {
            device: hex::encode(device),
            slot: hex::encode(slot),
            file,
            ts: 0,
            done: false,
        })
    }

    // ---- reading

    /// Letters by place (`inbox`, `sent`, `held`, or all), newest first.
    pub fn letters(&self, place: Option<&str>) -> Result<Vec<LetterView>> {
        let _g = LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let book = self.load()?;
        let mut v: Vec<LetterView> = book
            .letters
            .iter()
            .filter(|l| place.is_none_or(|p| l.place == p))
            .map(letter_view)
            .collect();
        v.sort_by(|a, b| b.sent_utc.cmp(&a.sent_utc).then(a.id.cmp(&b.id)));
        Ok(v)
    }

    /// One letter by id (or a unique prefix of at least four digits).
    /// `mark_read` clears the unread flag of an inbox letter.
    pub fn read(&self, id: &str, mark_read: bool) -> Result<LetterView> {
        self.with_book(|book| {
            let i = find_prefix(&book.letters, |l| &l.id, id, "letter")?;
            if mark_read && book.letters[i].unread {
                book.letters[i].unread = false;
            }
            Ok(letter_view(&book.letters[i]))
        })
    }

    pub fn mark(&self, id: &str, unread: bool) -> Result<LetterView> {
        self.with_book(|book| {
            let i = find_prefix(&book.letters, |l| &l.id, id, "letter")?;
            if book.letters[i].place == "sent" {
                bail!("a sent letter has no unread flag");
            }
            book.letters[i].unread = unread;
            Ok(letter_view(&book.letters[i]))
        })
    }

    /// Delete a letter from this device. A sent letter still waiting to be
    /// delivered is withdrawn; the id of a received one stays remembered, so
    /// the server's copy is never shown again.
    pub fn delete(&self, id: &str) -> Result<LetterView> {
        self.with_book(|book| {
            let i = find_prefix(&book.letters, |l| &l.id, id, "letter")?;
            let l = book.letters.remove(i);
            if let Some(pos) = book.outbox.iter().position(|o| o.id == l.id) {
                let o = book.outbox.remove(pos);
                for t in o.targets {
                    let _ = std::fs::remove_file(self.out_dir().join(&t.file));
                }
            }
            Ok(letter_view(&l))
        })
    }

    // ---- quarantine

    pub fn quarantine(&self) -> Result<Vec<QuarantineView>> {
        let _g = LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let book = self.load()?;
        let mut out: Vec<QuarantineView> = book
            .quarantine
            .iter()
            .map(|q| QuarantineView {
                id: q.id.clone(),
                kind: "intro".into(),
                name: q.name.clone(),
                code: q.code.clone(),
                text: q.text.clone(),
                received_utc: q.received,
                kept: q.flagged,
            })
            .collect();
        for l in book.letters.iter().filter(|l| l.place == "held") {
            out.push(QuarantineView {
                id: l.id.clone(),
                kind: "letter".into(),
                name: l.contact_name.clone(),
                code: String::new(),
                text: if l.format == FORMAT_RICH {
                    crate::sanitize::to_plain(&l.text)
                } else {
                    l.text.clone()
                },
                received_utc: l.received_utc,
                kept: false,
            });
        }
        out.sort_by_key(|q| std::cmp::Reverse(q.received_utc));
        Ok(out)
    }

    /// Accept a quarantined intro (the sender becomes an unverified contact;
    /// the card their code names is fetched and must list the key that
    /// signed the intro) or a held letter (it moves to the inbox).
    pub fn quarantine_accept(&self, me: &Identity, id: &str, now: i64) -> Result<String> {
        let (kind, intro) = {
            let _g = LOCK.lock().unwrap_or_else(|e| e.into_inner());
            let book = self.load()?;
            if let Ok(i) = find_prefix(&book.quarantine, |q| &q.id, id, "quarantined intro") {
                ("intro", Some(book.quarantine[i].clone()))
            } else if let Ok(i) = find_prefix(&book.letters, |l| &l.id, id, "letter") {
                if book.letters[i].place != "held" {
                    bail!("that letter is not in quarantine");
                }
                ("letter", None)
            } else {
                bail!("nothing in quarantine starts with {id}");
            }
        };
        if kind == "letter" {
            return self.with_book(|book| {
                let i = find_prefix(&book.letters, |l| &l.id, id, "letter")?;
                book.letters[i].place = "inbox".into();
                book.letters[i].unread = true;
                book.events += 1;
                Ok(book.letters[i].id.clone())
            });
        }
        let q = intro.ok_or_else(|| anyhow!("intro vanished"))?;
        let code = ShortCode::parse(&q.code).context("the intro's code")?;
        let card = Self::fetch_card(&code)?;
        if hex::encode(card.mailbox) != q.sender_mailbox {
            bail!("the card the code names belongs to another mailbox than the intro's sender");
        }
        card.device(&h16(&q.sender_device)?)
            .filter(|d| hex::encode(&d.sign_pub) == q.sign_pub)
            .ok_or_else(|| anyhow!("the card does not list the key that signed the intro"))?;
        // `add_card` takes this intro's secret (and any other intro of
        // the same sender whose key the card lists) out of quarantine.
        let view = self.add_card(me, &code, card, None, now)?;
        Ok(view.id)
    }

    /// Mark a quarantined intro to keep (or not): a full quarantine never
    /// pushes out one that is kept.
    pub fn quarantine_keep(&self, id: &str, keep: bool) -> Result<()> {
        self.with_book(|book| {
            let i = find_prefix(&book.quarantine, |q| &q.id, id, "quarantined intro")?;
            book.quarantine[i].flagged = keep;
            Ok(())
        })
    }

    pub fn quarantine_drop(&self, id: &str) -> Result<()> {
        self.with_book(|book| {
            if let Ok(i) = find_prefix(&book.quarantine, |q| &q.id, id, "quarantined intro") {
                book.quarantine.remove(i);
                return Ok(());
            }
            let i = find_prefix(&book.letters, |l| &l.id, id, "letter")?;
            if book.letters[i].place != "held" {
                bail!("that letter is not in quarantine");
            }
            book.letters.remove(i);
            Ok(())
        })
    }

    // ---- the cycle

    /// One pass: publish the card, put what is due, read the receipts, pick
    /// up intros and letters, refresh cards. `now` decides what is due;
    /// `force` puts everything again. The state lock is not held while the
    /// network is used.
    pub fn cycle(&self, me: &Identity, now: i64, force: bool) -> CycleReport {
        let mut rep = CycleReport::default();
        let mut net = Net::default();
        // Servers that go on asking this device to slow down: nothing more
        // is asked of them in this cycle.
        let mut stopped = BTreeSet::new();
        // An intro that arrives tells the way to its letters, and what is
        // taken is acknowledged: go on while a pass brings something new
        // (three passes at most).
        for pass in 0..3 {
            let picked = rep.intros + rep.letters + rep.quarantined;
            if let Err(e) = self.cycle_inner(
                me,
                now,
                force && pass == 0,
                &mut rep,
                &mut net,
                &mut stopped,
            ) {
                rep.errors.push(format!("{e:#}"));
                break;
            }
            if rep.intros + rep.letters + rep.quarantined == picked {
                break;
            }
        }
        rep
    }

    fn cycle_inner(
        &self,
        me: &Identity,
        now: i64,
        force: bool,
        rep: &mut CycleReport,
        net: &mut Net,
        stopped: &mut BTreeSet<String>,
    ) -> Result<()> {
        // ---- plan (locked)
        let plan = {
            let _g = LOCK.lock().unwrap_or_else(|e| e.into_inner());
            let mut book = self.load()?;
            let plan = self.plan(&mut book, me, now, force)?;
            self.save(&book)?;
            plan
        };
        // ---- network (not locked)
        let mut put_ok: Vec<(String, String)> = Vec::new(); // (out id, device) put
        let mut put_err: Vec<(String, String)> = Vec::new(); // (out id, why)
        for p in &plan.puts {
            match net.put(&p.url, &p.put) {
                Ok(()) => {
                    rep.put += 1;
                    put_ok.push((p.out.clone(), p.device.clone()));
                }
                Err(e) => {
                    rep.put_failed += 1;
                    rep.errors.push(format!("put: {e}"));
                    put_err.push((p.out.clone(), why(&e)));
                }
            }
        }
        let card_put = match &plan.card {
            Some(c) => match net.put(&c.url, &c.put) {
                Ok(()) => Some(Ok(())),
                Err(e) => {
                    rep.errors.push(format!("card: {e}"));
                    Some(Err(why(&e)))
                }
            },
            None => None,
        };
        let mut receipts_ok = Vec::new();
        for r in &plan.receipts {
            match net.put(&r.url, &r.put) {
                Ok(()) => receipts_ok.push(r.key.clone()),
                Err(e) => rep.errors.push(format!("receipt: {e}")),
            }
        }
        let (found, examined) = run_lookups(&plan, stopped, rep, |l| {
            net.lookup(&l.url, l.what.kind(), &l.tag)
        });
        // ---- apply (locked)
        let deletes = {
            let _g = LOCK.lock().unwrap_or_else(|e| e.into_inner());
            let mut book = self.load()?;
            let deletes = self.apply(
                &mut book,
                me,
                now,
                &plan,
                &put_ok,
                &put_err,
                card_put,
                &receipts_ok,
                found,
                rep,
            );
            if plan.turns > 0 {
                book.lookup_cursor = (plan.cursor + examined) % plan.turns;
            }
            self.save(&book)?;
            deletes
        };
        for d in deletes {
            let _ = net.delete(&d.url, &d.del);
        }
        Ok(())
    }

    fn plan(&self, book: &mut Book, me: &Identity, now: i64, force: bool) -> Result<Plan> {
        let mut plan = Plan::default();
        // Lookups that take turns when there are more than a pass makes.
        let mut turns: Vec<LookupJob> = Vec::new();
        let ts_now = crate::rendezvous::now();
        // The card: put it when it changed, was never put, or is due.
        let card = self.make_card(book, me, now)?;
        let seed = h32(&book.own.owner_seed)?;
        let (owner, tag) = card_owner(&seed);
        let card_due = book.own.last_put <= 0 || now - book.own.last_put >= REPUT_SECS;
        if force || (card_due && !waits(book.own.next_try, now)) {
            let ts = ts_now.max(book.own.last_ts + 1);
            book.own.last_ts = ts;
            let blob = card.seal(&tag)?;
            plan.card = Some(CardPut {
                url: me.url.clone(),
                put: PutSlot::sign(
                    proto::Kind::Card,
                    tag,
                    PAIR_SLOT,
                    &owner,
                    ts,
                    proto::CARD_TTL_MAX,
                    blob,
                ),
            });
        }
        // The outbox: put what is due; look for receipts of what was put.
        let mut gone: Vec<usize> = Vec::new();
        for (oi, o) in book.outbox.iter_mut().enumerate() {
            let Some(contact) = book.contacts.iter().find(|c| c.id == o.contact) else {
                gone.push(oi);
                continue;
            };
            let Some(secret) = contact.send_secret.as_deref().and_then(|s| h32(s).ok()) else {
                gone.push(oi);
                continue;
            };
            if now >= o.expires {
                gone.push(oi);
                continue;
            }
            let pair = Pair::new(secret);
            let id = h16(&o.id)?;
            let due = force
                || ((o.last_put == 0 || now - o.last_put >= REPUT_SECS) && !waits(o.next_try, now));
            if due {
                for t in o.targets.iter_mut().filter(|t| !t.done) {
                    let Ok(blob) = std::fs::read(self.out_dir().join(&t.file)) else {
                        continue;
                    };
                    let slot = h16(&t.slot)?;
                    let ts = ts_now.max(t.ts + 1);
                    t.ts = ts;
                    let put = if o.kind == "intro" {
                        PutSlot::sign(
                            proto::Kind::LetterIntro,
                            intro_tag(&h16(&contact.id)?),
                            slot,
                            &pair.intro_owner(),
                            ts,
                            proto::INTRO_TTL_MAX,
                            blob,
                        )
                    } else {
                        PutSlot::sign(
                            proto::Kind::Letter,
                            pair.letter_tag(),
                            slot,
                            &pair.letter_owner(),
                            ts,
                            proto::LETTER_TTL_MAX,
                            blob,
                        )
                    };
                    plan.puts.push(PutJob {
                        url: o.url.clone(),
                        out: o.id.clone(),
                        device: t.device.clone(),
                        put,
                    });
                }
            }
            if o.last_put > 0 || due {
                turns.push(LookupJob {
                    url: o.url.clone(),
                    tag: pair.receipt_tag(&id),
                    what: What::Receipts { out: o.id.clone() },
                });
            }
        }
        for oi in gone.into_iter().rev() {
            let o = book.outbox.remove(oi);
            for t in &o.targets {
                let _ = std::fs::remove_file(self.out_dir().join(&t.file));
            }
            if now >= o.expires {
                if let Some(l) = book
                    .letters
                    .iter_mut()
                    .find(|l| l.id == o.id && l.place == "sent" && l.status == "queued")
                {
                    l.status = "expired".into();
                }
            }
        }
        // Receipts to write.
        for r in &book.receipts_due {
            let (Ok(secret), Ok(id)) = (h32(&r.secret), h16(&r.id)) else {
                continue;
            };
            let pair = Pair::new(secret);
            let (tag, slot, blob) = seal_receipt(me, &pair, &id, now)?;
            let ts = ts_now;
            plan.receipts.push(ReceiptPut {
                key: (r.secret.clone(), r.id.clone()),
                url: me.url.clone(),
                put: PutSlot::sign(
                    proto::Kind::Letter,
                    tag,
                    slot,
                    &pair.receipt_owner(&id),
                    ts,
                    proto::LETTER_TTL_MAX,
                    blob,
                ),
            });
        }
        // Pickup.
        if book.accept != Accept::Nobody {
            plan.lookups.push(LookupJob {
                url: me.url.clone(),
                tag: intro_tag(&me.mailbox),
                what: What::Intros,
            });
            for c in &book.contacts {
                for s in &c.recv {
                    if let Ok(secret) = h32(s) {
                        turns.push(LookupJob {
                            url: me.url.clone(),
                            tag: Pair::new(secret).letter_tag(),
                            what: What::Letters {
                                contact: c.id.clone(),
                                secret: s.clone(),
                            },
                        });
                    }
                }
            }
        }
        // Cards of contacts, once a day.
        for c in book.contacts.iter() {
            if force || now - c.last_refresh >= REFRESH_SECS {
                if let Ok(tag) = h16(&c.tag) {
                    turns.push(LookupJob {
                        url: c.url.clone(),
                        tag,
                        what: What::Card {
                            contact: c.id.clone(),
                        },
                    });
                }
            }
        }
        // All of them, starting where the last pass stopped: the pass
        // asks for at most `LOOKUPS_PER_PASS` (`run_lookups`).
        if !turns.is_empty() {
            plan.cursor = book.lookup_cursor % turns.len();
            turns.rotate_left(plan.cursor);
        }
        plan.turns = turns.len();
        plan.lookups.extend(turns);
        Ok(plan)
    }

    #[allow(clippy::too_many_arguments)]
    fn apply(
        &self,
        book: &mut Book,
        me: &Identity,
        now: i64,
        plan: &Plan,
        put_ok: &[(String, String)],
        put_err: &[(String, String)],
        card_put: Option<Result<(), String>>,
        receipts_ok: &[(String, String)],
        found: Vec<Found>,
        rep: &mut CycleReport,
    ) -> Vec<DeleteJob> {
        match card_put {
            Some(Ok(())) => {
                book.own.last_put = now;
                book.own.fails = 0;
                book.own.next_try = 0;
                book.own.last_error.clear();
            }
            Some(Err(e)) => {
                book.own.next_try = now + wait_after(&mut book.own.fails, &e);
                book.own.last_error = e;
            }
            None => {}
        }
        // A record is "put" only when every put of it went out; a failed
        // one is tried again soon (`retry_after`), not in six hours.
        for o in book.outbox.iter_mut() {
            let planned: Vec<&PutJob> = plan.puts.iter().filter(|p| p.out == o.id).collect();
            if planned.is_empty() {
                continue;
            }
            let ok = planned.iter().all(|p| {
                put_ok
                    .iter()
                    .any(|(out, d)| *out == p.out && *d == p.device)
            });
            if ok {
                o.last_put = now;
                o.fails = 0;
                o.next_try = 0;
                o.last_error.clear();
            } else {
                o.last_error = put_err
                    .iter()
                    .find(|(out, _)| *out == o.id)
                    .map_or_else(|| "unreachable".to_string(), |(_, e)| e.clone());
                o.next_try = now + wait_after(&mut o.fails, &o.last_error);
            }
            if let Some(l) = book
                .letters
                .iter_mut()
                .find(|l| l.id == o.id && l.place == "sent")
            {
                l.last_error = o.last_error.clone();
                l.next_try = o.next_try;
            }
        }
        book.receipts_due
            .retain(|r| !receipts_ok.iter().any(|k| k.0 == r.secret && k.1 == r.id));
        let mut deletes = Vec::new();
        for f in found {
            match f.what {
                What::Receipts { out } => {
                    self.apply_receipts(book, &out, f.entries, now, rep, &mut deletes)
                }
                What::Intros => {
                    for e in f.entries.into_iter().take(PICKUP_PER_TAG) {
                        self.take_intro(book, me, &e, now, rep);
                    }
                }
                What::Letters { contact, secret } => {
                    for e in f.entries.into_iter().take(PICKUP_PER_TAG) {
                        self.take_letter(book, me, &contact, &secret, &e, now, rep);
                    }
                }
                What::Card { contact } => {
                    // Read: not due again for a day. A card whose lookup
                    // was not answered keeps its turn.
                    if let Some(c) = book.contacts.iter_mut().find(|c| c.id == contact) {
                        c.last_refresh = now;
                    }
                    self.take_card(book, &contact, f.entries, now)
                }
            }
        }
        // Forget what is past its time.
        book.seen.retain(|_, t| now - *t < SEEN_KEEP_SECS);
        book.cap_seen();
        for c in book.contacts.iter_mut() {
            trim_recv(&mut c.recv);
        }
        deletes
    }

    fn apply_receipts(
        &self,
        book: &mut Book,
        out: &str,
        entries: Vec<SlotEntry>,
        now: i64,
        rep: &mut CycleReport,
        deletes: &mut Vec<DeleteJob>,
    ) {
        let Some(oi) = book.outbox.iter().position(|o| o.id == out) else {
            return;
        };
        let contact = book.outbox[oi].contact.clone();
        let Some(c) = book.contacts.iter().find(|c| c.id == contact) else {
            return;
        };
        let (Some(secret), Ok(card), Ok(id)) = (
            c.send_secret.as_deref().and_then(|s| h32(s).ok()),
            c.card(),
            h16(out),
        ) else {
            return;
        };
        let pair = Pair::new(secret);
        let tag = pair.receipt_tag(&id);
        for e in entries {
            if let Ok(device) = open_receipt(&pair, &id, &tag, &e.slot.0, &e.blob.0, &card) {
                let d = hex::encode(device);
                if let Some(t) = book.outbox[oi].targets.iter_mut().find(|t| t.device == d) {
                    t.done = true;
                }
            }
        }
        if book.outbox[oi].targets.iter().all(|t| t.done) {
            let o = book.outbox.remove(oi);
            for t in &o.targets {
                let _ = std::fs::remove_file(self.out_dir().join(&t.file));
                if let Ok(slot) = h16(&t.slot) {
                    let (kind, tag, owner) = if o.kind == "intro" {
                        (
                            proto::Kind::LetterIntro,
                            intro_tag(&card.mailbox),
                            pair.intro_owner(),
                        )
                    } else {
                        (proto::Kind::Letter, pair.letter_tag(), pair.letter_owner())
                    };
                    deletes.push(DeleteJob {
                        url: o.url.clone(),
                        del: DeleteSlot::sign(
                            kind,
                            tag,
                            slot,
                            &owner,
                            t.ts.max(crate::rendezvous::now()) + 1,
                        ),
                    });
                }
            }
            if o.kind == "letter" {
                if let Some(l) = book
                    .letters
                    .iter_mut()
                    .find(|l| l.id == o.id && l.place == "sent")
                {
                    l.status = "delivered".into();
                }
                rep.delivered += 1;
            }
        }
        let _ = now;
    }

    fn take_intro(
        &self,
        book: &mut Book,
        me: &Identity,
        e: &SlotEntry,
        now: i64,
        rep: &mut CycleReport,
    ) {
        let key = format!(
            "B:{}",
            hex::encode(&blake3::hash(&e.blob.0).as_bytes()[..16])
        );
        if book.blob_known(&key) {
            return;
        }
        let body = match open_intro(&e.blob.0, me, now) {
            Ok(b) => b,
            Err(Refusal::NotForMe) => {
                book.note_invalid(key);
                return;
            }
            Err(Refusal::Refused(why)) => {
                book.note_invalid(key);
                rep.refused.push(format!("intro: {why}"));
                return;
            }
        };
        // Only a blob that validates is remembered as seen.
        book.seen.insert(key, now);
        let seen_key = format!(
            "I:{}:{}",
            hex::encode(body.sender_mailbox),
            hex::encode(body.id)
        );
        if book.seen.contains_key(&seen_key) {
            rep.refused.push("intro: replayed".into());
            return;
        }
        book.seen.insert(seen_key, now);
        let sender = hex::encode(body.sender_mailbox);
        let known = book.contacts.iter_mut().find(|c| {
            c.id == sender
                && c.card().is_ok_and(|card| {
                    card.device(&body.sender_device)
                        .is_some_and(|d| d.sign_pub == body.sign_pub)
                })
        });
        if let Some(c) = known {
            let s = hex::encode(body.secret);
            push_recv(&mut c.recv, &s);
            book.receipts_due.push(ReceiptDue {
                secret: s,
                id: hex::encode(body.id),
            });
            rep.intros += 1;
            return;
        }
        // A stranger: held, never trusted. The same key holds at most
        // `QUARANTINE_PER_KEY` places (its older intros make way for its
        // newer), so one key cannot fill the list.
        let sign_pub_hex = hex::encode(&body.sign_pub);
        let same: Vec<usize> = book
            .quarantine
            .iter()
            .enumerate()
            .filter(|(_, q)| q.sign_pub == sign_pub_hex && !q.flagged)
            .map(|(i, _)| i)
            .collect();
        if same.len() >= QUARANTINE_PER_KEY {
            book.quarantine.remove(same[0]);
        }
        // A full list pushes out the oldest intro nobody marked; when all
        // are marked the new one is refused rather than a kept one lost.
        if book.quarantine.len() >= QUARANTINE_MAX {
            match book.quarantine.iter().position(|q| !q.flagged) {
                Some(i) => {
                    book.quarantine.remove(i);
                }
                None => {
                    rep.refused
                        .push("intro: quarantine full of kept intros".into());
                    return;
                }
            }
        }
        book.quarantine.push(IntroRec {
            flagged: false,
            id: hex::encode(body.id),
            received: now,
            sender_mailbox: sender,
            sender_device: hex::encode(body.sender_device),
            name: body.name,
            code: body.code,
            text: body.text,
            secret: hex::encode(body.secret),
            sign_pub: sign_pub_hex,
        });
        book.events += 1;
        rep.quarantined += 1;
    }

    #[allow(clippy::too_many_arguments)]
    fn take_letter(
        &self,
        book: &mut Book,
        me: &Identity,
        contact: &str,
        secret: &str,
        e: &SlotEntry,
        now: i64,
        rep: &mut CycleReport,
    ) {
        let key = format!(
            "B:{}",
            hex::encode(&blake3::hash(&e.blob.0).as_bytes()[..16])
        );
        if book.blob_known(&key) {
            return;
        }
        let Some(c) = book.contacts.iter().find(|c| c.id == contact) else {
            return;
        };
        let (Ok(card), Ok(secret_b)) = (c.card(), h32(secret)) else {
            return;
        };
        let name = c.name.clone();
        let pair = Pair::new(secret_b);
        let tag = pair.letter_tag();
        if e.blob.0.len() > LETTER_BLOB_MAX {
            book.note_invalid(key);
            rep.refused.push("letter: larger than a letter slot".into());
            return;
        }
        let bytes = match pair.outer_open(&tag, &e.slot.0, &e.blob.0) {
            Ok(b) => b,
            Err(_) => {
                book.note_invalid(key);
                rep.refused
                    .push("letter: the outer seal does not open".into());
                return;
            }
        };
        let body = match open_letter(me, &card, &bytes, now) {
            Ok(b) => b,
            Err(Refusal::NotForMe) => {
                book.note_invalid(key);
                return;
            }
            Err(Refusal::Refused(why)) => {
                book.note_invalid(key);
                rep.refused.push(format!("letter: {why}"));
                return;
            }
        };
        book.seen.insert(key, now);
        let seen_key = format!("L:{}:{}", contact, hex::encode(body.id));
        if book.seen.contains_key(&seen_key) {
            rep.refused.push("letter: replayed".into());
            return;
        }
        book.seen.insert(seen_key, now);
        let text = if body.format == FORMAT_RICH {
            crate::sanitize::sanitize_html(&body.text)
        } else {
            body.text
        };
        let place = if book.accept == Accept::Quarantine {
            "held"
        } else {
            "inbox"
        };
        let rec = LetterRec {
            id: hex::encode(body.id),
            place: place.into(),
            contact: contact.to_string(),
            contact_name: name,
            sent_utc: body.sent_utc,
            received_utc: now,
            unread: true,
            format: body.format,
            text,
            status: String::new(),
            last_error: String::new(),
            next_try: 0,
        };
        push_letter(book, rec);
        book.receipts_due.push(ReceiptDue {
            secret: secret.to_string(),
            id: hex::encode(body.id),
        });
        book.events += 1;
        rep.letters += 1;
    }

    fn take_card(&self, book: &mut Book, contact: &str, entries: Vec<SlotEntry>, now: i64) {
        let Some(c) = book.contacts.iter_mut().find(|c| c.id == contact) else {
            return;
        };
        let Ok(tag) = h16(&c.tag) else { return };
        let Ok(current) = c.card() else { return };
        for e in entries {
            let Ok(card) = Card::open(&tag, &e.blob.0) else {
                continue;
            };
            if card.hash() == current.hash() || card.mailbox != current.mailbox {
                continue;
            }
            if current.accepts_update(&card).is_ok() {
                adopt_card(c, &tag, &card);
                c.pending = None;
            } else if card.serial > current.serial {
                c.pending = Some(PendingCard {
                    card: hex::encode(card.encode()),
                    hash: hex::encode(card.hash()),
                    words: card.words(),
                    seen: now,
                });
            }
        }
    }
}

/// Most refused blob hashes remembered.
const INVALID_KEEP: usize = 1024;

/// Remember a pair secret a contact chose, the newest [`RECV_MAX`] only.
fn push_recv(recv: &mut Vec<String>, secret: &str) {
    if recv.iter().any(|s| s == secret) {
        return;
    }
    recv.push(secret.to_string());
    trim_recv(recv);
}

fn trim_recv(recv: &mut Vec<String>) {
    if recv.len() > RECV_MAX {
        let extra = recv.len() - RECV_MAX;
        recv.drain(..extra);
    }
}

impl Book {
    /// Keep the seen set bounded: letter ids and the rest each to their
    /// cap, the oldest forgotten first.
    fn cap_seen(&mut self) {
        for (letters, cap) in [(true, SEEN_LETTERS_MAX), (false, SEEN_OTHER_MAX)] {
            let mut of_kind: Vec<(i64, String)> = self
                .seen
                .iter()
                .filter(|(k, _)| k.starts_with("L:") == letters)
                .map(|(k, t)| (*t, k.clone()))
                .collect();
            if of_kind.len() <= cap {
                continue;
            }
            of_kind.sort();
            let extra = of_kind.len() - cap;
            for (_, k) in of_kind.into_iter().take(extra) {
                self.seen.remove(&k);
            }
        }
    }

    fn blob_known(&self, key: &str) -> bool {
        self.seen.contains_key(key) || self.invalid.iter().any(|k| k == key)
    }
    fn note_invalid(&mut self, key: String) {
        self.invalid.push_back(key);
        while self.invalid.len() > INVALID_KEEP {
            self.invalid.pop_front();
        }
    }
}

/// Intros a stranger left in quarantine become the new contact's pair
/// secrets when the card lists the key that signed them.
fn adopt_quarantined(book: &mut Book, sender: &str) {
    let Some(ci) = book.contacts.iter().position(|c| c.id == sender) else {
        return;
    };
    let Ok(card) = book.contacts[ci].card() else {
        return;
    };
    let (mine, rest): (Vec<IntroRec>, Vec<IntroRec>) = std::mem::take(&mut book.quarantine)
        .into_iter()
        .partition(|q| {
            q.sender_mailbox == sender
                && h16(&q.sender_device).ok().and_then(|d| {
                    card.device(&d)
                        .map(|d| hex::encode(&d.sign_pub) == q.sign_pub)
                }) == Some(true)
        });
    book.quarantine = rest;
    for q in mine {
        push_recv(&mut book.contacts[ci].recv, &q.secret);
        book.receipts_due.push(ReceiptDue {
            secret: q.secret,
            id: q.id,
        });
    }
}

fn adopt_card(c: &mut ContactRec, tag: &Tag, card: &Card) {
    c.url = card.url.clone();
    c.tag = hex::encode(tag);
    c.hash = hex::encode(card.hash());
    c.card = hex::encode(card.encode());
}

fn push_letter(book: &mut Book, rec: LetterRec) {
    book.letters.push(rec);
    if book.letters.len() > LETTERS_MAX {
        // The oldest read or sent letter goes first.
        if let Some(i) = book
            .letters
            .iter()
            .position(|l| !l.unread && l.place != "held")
        {
            book.letters.remove(i);
        }
    }
}

fn intro_state(book: &Book, c: &ContactRec) -> String {
    if c.send_secret.is_none() {
        return "none".into();
    }
    let pending = book
        .outbox
        .iter()
        .any(|o| o.kind == "intro" && o.contact == c.id);
    if pending { "pending" } else { "delivered" }.into()
}

fn intro_preview(text: &str, format: &str) -> String {
    let plain = if format == FORMAT_RICH {
        crate::sanitize::to_plain(text)
    } else {
        text.to_string()
    };
    let plain: String = plain.chars().filter(|c| *c != '\0').collect();
    if plain.len() <= INTRO_TEXT_MAX {
        return plain;
    }
    let mut end = INTRO_TEXT_MAX;
    while !plain.is_char_boundary(end) {
        end -= 1;
    }
    plain[..end].to_string()
}

fn card_view(book: &Book, card: &Card) -> Result<CardView> {
    let seed = h32(&book.own.owner_seed)?;
    let (_, tag) = card_owner(&seed);
    let code = ShortCode::new(&card.url, tag, card.hash());
    Ok(CardView {
        name: card.name.clone(),
        url: card.url.clone(),
        mailbox: hex::encode(card.mailbox),
        serial: card.serial,
        code: code.text(),
        link: code.link(),
        words: card.words(),
        devices: card.devices.len(),
        published: book.own.last_put > 0,
        last_error: book.own.last_error.clone(),
        next_try_utc: if book.own.last_error.is_empty() {
            0
        } else {
            book.own.next_try
        },
    })
}

fn letter_view(l: &LetterRec) -> LetterView {
    let text = if l.format == FORMAT_RICH {
        crate::sanitize::to_plain(&l.text)
    } else {
        l.text.clone()
    };
    let queued = l.place == "sent" && l.status == "queued";
    LetterView {
        id: l.id.clone(),
        place: l.place.clone(),
        contact: l.contact.clone(),
        contact_name: l.contact_name.clone(),
        sent_utc: l.sent_utc,
        received_utc: l.received_utc,
        unread: l.unread,
        format: l.format.clone(),
        body: l.text.clone(),
        text,
        status: if l.place == "sent" {
            l.status.clone()
        } else {
            String::new()
        },
        last_error: if queued {
            l.last_error.clone()
        } else {
            String::new()
        },
        next_try_utc: if queued && !l.last_error.is_empty() {
            l.next_try
        } else {
            0
        },
    }
}

/// Words over a card hash given as hex (for tools).
pub fn words_of_hex_hash(hash: &str) -> Result<String> {
    Ok(words_of_hash(&h32(hash)?))
}

/// The plain-text default format name.
pub fn default_format() -> &'static str {
    FORMAT_PLAIN
}

// ---------------------------------------------------------------------
// The network side of a cycle.

#[derive(Default)]
struct Plan {
    card: Option<CardPut>,
    puts: Vec<PutJob>,
    receipts: Vec<ReceiptPut>,
    /// The own intro tag first, then the lookups that take turns.
    lookups: Vec<LookupJob>,
    /// How many at the end of `lookups` take turns (all there are, in
    /// the order of their turn), and where among them this pass began.
    turns: usize,
    cursor: usize,
}

struct CardPut {
    url: String,
    put: PutSlot,
}

struct PutJob {
    url: String,
    out: String,
    device: String,
    put: PutSlot,
}

struct ReceiptPut {
    key: (String, String),
    url: String,
    put: PutSlot,
}

#[derive(Clone)]
enum What {
    Receipts { out: String },
    Intros,
    Letters { contact: String, secret: String },
    Card { contact: String },
}

impl What {
    /// The kind of slot this lookup asks for: the server answers no other.
    fn kind(&self) -> proto::Kind {
        match self {
            What::Receipts { .. } | What::Letters { .. } => proto::Kind::Letter,
            What::Intros => proto::Kind::LetterIntro,
            What::Card { .. } => proto::Kind::Card,
        }
    }
}

struct LookupJob {
    url: String,
    tag: Tag,
    what: What,
}

struct Found {
    what: What,
    entries: Vec<SlotEntry>,
}

struct DeleteJob {
    url: String,
    del: DeleteSlot,
}

#[derive(Default)]
struct Net {
    clients: BTreeMap<String, std::sync::Arc<RvClient>>,
    /// Servers that asked to slow down in this cycle: lookups there wait
    /// a moment each, or stop.
    slow: BTreeMap<String, bool>,
}

/// The wait before a lookup at a server that asked to slow down: its
/// budget for one address gives two lookups a second back.
const LOOKUP_PACE: Duration = Duration::from_millis(600);

impl Net {
    fn client(&mut self, url: &str) -> Result<std::sync::Arc<RvClient>> {
        if let Some(c) = self.clients.get(url) {
            return Ok(c.clone());
        }
        let c = RvClient::new(url)?;
        self.clients.insert(url.to_string(), c.clone());
        Ok(c)
    }
    fn put(&mut self, url: &str, put: &PutSlot) -> std::result::Result<(), RvError> {
        self.client(url)
            .map_err(RvError::Transport)?
            .put(put)
            .map(|_| ())
    }
    fn delete(&mut self, url: &str, del: &DeleteSlot) -> Result<()> {
        self.client(url)?
            .delete(del)
            .map_err(|e| anyhow!("{}", rv_err(&e)))
    }
    /// `Ok(None)`: the server asked to slow down, and still did after a
    /// wait; nothing more is asked of it in this cycle.
    fn lookup(
        &mut self,
        url: &str,
        kind: proto::Kind,
        tag: &Tag,
    ) -> Result<Option<Vec<SlotEntry>>> {
        let client = self.client(url)?;
        match self.slow.get(url) {
            Some(true) => return Ok(None),
            Some(false) => std::thread::sleep(LOOKUP_PACE),
            None => {}
        }
        let limited = |e: &RvError| e.code() == Some(proto::ErrorCode::RateLimited);
        match client.lookup(kind, tag) {
            Ok(e) => Ok(Some(e)),
            Err(e) if limited(&e) => {
                // Once more after a wait, and from now on a wait before
                // every lookup there.
                self.slow.insert(url.to_string(), false);
                std::thread::sleep(LOOKUP_PACE * 2);
                match client.lookup(kind, tag) {
                    Ok(e) => Ok(Some(e)),
                    Err(e) if limited(&e) => {
                        self.slow.insert(url.to_string(), true);
                        Ok(None)
                    }
                    Err(e) => Err(anyhow!("{}", rv_err(&e))),
                }
            }
            Err(e) => Err(anyhow!("{}", rv_err(&e))),
        }
    }
}

/// Why a put failed, in a word a program can act on: the server's refusal
/// code (`full`, `rate_limited`, ...) or `unreachable`.
fn why(e: &RvError) -> String {
    match e.code() {
        Some(c) => c.as_str().to_string(),
        None => "unreachable".into(),
    }
}

fn rv_err(e: &RvError) -> String {
    e.to_string()
}

/// Helpers for tests that must put blobs the real code never writes
/// (tampered, replayed, addressed elsewhere). Not part of the stable API.
#[doc(hidden)]
pub mod craft {
    use super::*;

    /// What to break in a letter record before it is sealed for the slot.
    #[derive(Clone, Copy, Debug)]
    pub enum Tamper {
        None,
        /// Flip one bit of the sealed body.
        FlipBody,
        /// An Ed25519-only signature with the classical algorithm id.
        ClassicalSig,
        /// Name another device in the `key_id`.
        KeyIdTo(Id16),
    }

    /// The tag of the letters of one pair secret.
    pub fn letter_tag(secret: &[u8; 32]) -> Tag {
        Pair::new(*secret).letter_tag()
    }

    /// The owner key of the letter slots of one pair secret.
    pub fn letter_owner(secret: &[u8; 32]) -> ed25519_dalek::SigningKey {
        Pair::new(*secret).letter_owner()
    }

    /// A put of a letter to `device` of `recipient`, sealed for pair secret
    /// `secret`, with `vault_field` in the envelope's `vault` and `tamper`
    /// applied. The caller chooses the body, so it may be one the real
    /// sender refuses to write.
    #[allow(clippy::too_many_arguments)]
    pub fn letter_put(
        sender: &Identity,
        recipient: &Card,
        device: &CardDevice,
        secret: &[u8; 32],
        body: &LetterBody,
        vault_field: Id16,
        tamper: Tamper,
        ts: u64,
    ) -> Result<PutSlot> {
        let mut card = recipient.clone();
        card.mailbox = vault_field;
        let bytes = seal_letter_for(sender, &card, device, body)?;
        let bytes = match tamper {
            Tamper::None => bytes,
            other => {
                let mut rec = SignedRecord::decode(&bytes).map_err(|j| anyhow!("{j}"))?;
                match other {
                    Tamper::FlipBody => {
                        let n = rec.body.len();
                        rec.body[n / 2] ^= 1;
                    }
                    Tamper::ClassicalSig => {
                        rec.sig_alg = crate::algs::sig::ED25519;
                        rec.sig.truncate(64);
                    }
                    Tamper::KeyIdTo(d) => rec.key_id = format!("kem:{}", hex::encode(d)),
                    Tamper::None => {}
                }
                rec.encode()
            }
        };
        let pair = Pair::new(*secret);
        let tag = pair.letter_tag();
        let slot = pair.letter_slot(&body.id, &device.id);
        let blob = pair.outer_seal(&tag, &slot, &bytes)?;
        Ok(PutSlot::sign(
            proto::Kind::Letter,
            tag,
            slot,
            &pair.letter_owner(),
            ts,
            proto::LETTER_TTL_MAX,
            blob,
        ))
    }

    /// The pair secrets this device was given by the contact `who`
    /// (a name or id), as hex.
    pub fn received_secrets(lb: &Letterbox, who: &str) -> Result<Vec<String>> {
        let book = lb.load()?;
        let i = Letterbox::contact_index(&book, who)?;
        Ok(book.contacts[i].recv.clone())
    }

    /// The pair secret this device uses to write to `who`, as hex.
    pub fn send_secret(lb: &Letterbox, who: &str) -> Result<Option<String>> {
        let book = lb.load()?;
        let i = Letterbox::contact_index(&book, who)?;
        Ok(book.contacts[i].send_secret.clone())
    }

    /// The card of a contact as kept.
    pub fn contact_card(lb: &Letterbox, who: &str) -> Result<Card> {
        let book = lb.load()?;
        let i = Letterbox::contact_index(&book, who)?;
        book.contacts[i].card()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retries_wait_three_minutes_then_twice_as_long_up_to_an_hour() {
        let waits: Vec<i64> = (1..=8).map(retry_after).collect();
        assert_eq!(waits, [180, 360, 720, 1440, 2880, 3600, 3600, 3600]);
        assert_eq!(retry_after(0), 180);
        assert_eq!(retry_after(u32::MAX), 3600);
        // Only a refusal grows the wait: a server that was not reached is
        // asked again after the first wait every time.
        let mut fails = 0;
        assert_eq!(wait_after(&mut fails, "full"), 180);
        assert_eq!(wait_after(&mut fails, "rate_limited"), 360);
        assert_eq!(wait_after(&mut fails, "unreachable"), 180);
        assert_eq!(wait_after(&mut fails, "unreachable"), 180);
        assert_eq!(wait_after(&mut fails, "full"), 720);
    }

    #[test]
    fn lookups_take_turns_when_there_are_more_than_a_pass_makes() {
        let dir = tempfile::tempdir().unwrap();
        let lb = Letterbox::open(dir.path());
        let me = Identity::generate("Me", "https://rv.example.org");
        let now = 1_800_000_000;
        // Thirty contacts with four pair secrets each: 120 letter tags.
        let mut book = Book::default();
        for c in 0..30u8 {
            book.contacts.push(ContactRec {
                id: hex::encode([c; 16]),
                name: format!("contact {c}"),
                url: "https://rv.example.org".into(),
                tag: hex::encode([c; 16]),
                hash: String::new(),
                card: String::new(),
                verified: false,
                added: now,
                send_secret: None,
                recv: (0..4u8)
                    .map(|i| {
                        let mut s = [c; 32];
                        s[0] = i;
                        hex::encode(s)
                    })
                    .collect(),
                pending: None,
                last_refresh: now,
            });
        }
        // The real loop of a pass, with a server that answers everything.
        let mut seen: BTreeMap<Tag, usize> = BTreeMap::new();
        let mut stopped = BTreeSet::new();
        let mut rep = CycleReport::default();
        for _ in 0..3 {
            let plan = lb.plan(&mut book, &me, now, false).unwrap();
            assert!(matches!(plan.lookups[0].what, What::Intros));
            assert_eq!(plan.turns, 120);
            let mut n = 0;
            let (found, examined) = run_lookups(&plan, &mut stopped, &mut rep, |l| {
                n += 1;
                *seen.entry(l.tag).or_default() += 1;
                Ok(Some(Vec::new()))
            });
            // The own intro tag every time, and forty of the others.
            assert_eq!((n, found.len(), examined), (41, 41, LOOKUPS_PER_PASS));
            book.lookup_cursor = (plan.cursor + examined) % plan.turns;
        }
        // Three passes went round once: every tag exactly once (the own
        // intro tag three times).
        assert_eq!(seen.len(), 121);
        assert_eq!(seen.values().filter(|n| **n == 1).count(), 120);
        assert!(rep.errors.is_empty());

        // A card that is due is marked as read only when its lookup was
        // answered, never by the plan.
        for c in book.contacts.iter_mut() {
            c.last_refresh = 0;
        }
        // The cards' turn: they come after the 120 letter tags.
        book.lookup_cursor = 120;
        let plan = lb.plan(&mut book, &me, now, false).unwrap();
        assert_eq!(plan.turns, 150);
        assert!(book.contacts.iter().all(|c| c.last_refresh == 0));
        let (found, examined) = run_lookups(&plan, &mut stopped, &mut rep, |l| {
            // Cards are not answered this time; everything else is.
            match l.what {
                What::Card { .. } => Err(anyhow!("no answer")),
                _ => Ok(Some(Vec::new())),
            }
        });
        let cards_asked = rep.errors.len();
        assert!(cards_asked > 0 && examined == LOOKUPS_PER_PASS);
        lb.apply(
            &mut book,
            &me,
            now,
            &plan,
            &[],
            &[],
            None,
            &[],
            found,
            &mut rep,
        );
        assert!(book.contacts.iter().all(|c| c.last_refresh == 0));
        let plan = lb.plan(&mut book, &me, now, true).unwrap();
        let (found, _) = run_lookups(&plan, &mut stopped, &mut rep, |_| Ok(Some(Vec::new())));
        let answered = found
            .iter()
            .filter(|f| matches!(f.what, What::Card { .. }))
            .count();
        assert!(answered > 0);
        lb.apply(
            &mut book,
            &me,
            now,
            &plan,
            &[],
            &[],
            None,
            &[],
            found,
            &mut rep,
        );
        let marked = book
            .contacts
            .iter()
            .filter(|c| c.last_refresh == now)
            .count();
        assert_eq!(marked, answered);
    }

    #[test]
    fn a_server_that_keeps_refusing_lookups_does_not_hold_the_turn() {
        let dir = tempfile::tempdir().unwrap();
        let lb = Letterbox::open(dir.path());
        let me = Identity::generate("Me", "https://rv.example.org");
        let now = 1_800_000_000;
        // Sixty letters wait for receipts at a contact's server, which
        // answers every lookup with "slow down"; ten contacts on the own
        // server have a letter tag each.
        let mut book = Book::default();
        let contact = |c: u8, url: &str, send: bool| ContactRec {
            id: hex::encode([c; 16]),
            name: format!("contact {c}"),
            url: url.into(),
            tag: hex::encode([c; 16]),
            hash: String::new(),
            card: String::new(),
            verified: false,
            added: now,
            send_secret: send.then(|| hex::encode([c; 32])),
            recv: if send {
                Vec::new()
            } else {
                vec![hex::encode([c; 32])]
            },
            pending: None,
            last_refresh: now,
        };
        book.contacts
            .push(contact(200, "https://busy.example.net", true));
        for c in 0..10u8 {
            book.contacts
                .push(contact(c, "https://rv.example.org", false));
        }
        for n in 0..60u8 {
            book.outbox.push(OutRec {
                id: hex::encode([n; 16]),
                kind: "letter".into(),
                contact: hex::encode([200u8; 16]),
                url: "https://busy.example.net".into(),
                created: now,
                expires: now + LETTER_TTL_SECS,
                last_put: now,
                fails: 0,
                next_try: 0,
                last_error: String::new(),
                targets: Vec::new(),
            });
        }
        let mut asked_own: BTreeMap<Tag, usize> = BTreeMap::new();
        let mut asked_busy = 0usize;
        // Three cycles, each of one pass (nothing new arrives).
        for cycle in 0..3 {
            let mut stopped = BTreeSet::new();
            let mut rep = CycleReport::default();
            let plan = lb.plan(&mut book, &me, now, false).unwrap();
            assert_eq!(plan.turns, 70);
            let (found, examined) = run_lookups(&plan, &mut stopped, &mut rep, |l| {
                if l.url.contains("busy") {
                    asked_busy += 1;
                    return Ok(None);
                }
                if !matches!(l.what, What::Intros) {
                    *asked_own.entry(l.tag).or_default() += 1;
                }
                Ok(Some(Vec::new()))
            });
            // The busy server was asked once and then left alone; its
            // sixty lookups did not use up the pass, and the turn moved on
            // past everything that was looked at.
            assert_eq!(asked_busy, cycle + 1);
            assert_eq!(rep.errors.len(), 1, "{:?}", rep.errors);
            assert_eq!(examined, 70);
            assert_eq!(found.len(), 11);
            // What the cycle does with it.
            book.lookup_cursor = (plan.cursor + examined) % plan.turns;
        }
        // Every tag on the own server was asked for in every cycle.
        assert_eq!(asked_own.len(), 10);
        assert!(asked_own.values().all(|n| *n == 3), "{asked_own:?}");
    }

    #[test]
    fn a_next_try_too_far_away_counts_as_due() {
        let now = 1_800_000_000;
        assert!(waits(now + 1, now));
        assert!(waits(now + RETRY_MAX_SECS, now));
        assert!(!waits(now, now));
        assert!(!waits(0, now));
        assert!(!waits(now + RETRY_MAX_SECS + 1, now));
        assert!(!waits(i64::MAX, now));
        // In the plan: a card whose next try is a year away is put now.
        let dir = tempfile::tempdir().unwrap();
        let lb = Letterbox::open(dir.path());
        let me = Identity::generate("Me", "https://rv.example.org");
        let mut book = Book::default();
        book.own.next_try = now + 365 * 86_400;
        assert!(lb.plan(&mut book, &me, now, false).unwrap().card.is_some());
        book.own.next_try = now + 600;
        assert!(lb.plan(&mut book, &me, now, false).unwrap().card.is_none());
    }

    #[test]
    fn pair_derivations_are_stable_distinct_and_bound() {
        let p = Pair::new([1; 32]);
        let q = Pair::new([2; 32]);
        assert_eq!(p.letter_tag(), Pair::new([1; 32]).letter_tag());
        assert_ne!(p.letter_tag(), q.letter_tag());
        let id = [5; 16];
        assert_ne!(p.letter_tag(), p.receipt_tag(&id));
        assert_ne!(p.receipt_tag(&id), p.receipt_tag(&[6; 16]));
        // The tag is the one the server demands for the owner key.
        assert_eq!(p.letter_tag(), bound_tag(&owner_id_of(&p.letter_owner())));
        assert_ne!(p.letter_slot(&id, &[1; 16]), p.letter_slot(&id, &[2; 16]));
        assert_ne!(intro_tag(&[1; 16]), intro_tag(&[2; 16]));
    }

    #[test]
    fn the_policy_names_parse() {
        assert_eq!(Accept::parse("Contacts").unwrap(), Accept::Contacts);
        assert_eq!(Accept::parse("quarantine").unwrap(), Accept::Quarantine);
        assert_eq!(Accept::parse("nobody").unwrap(), Accept::Nobody);
        assert!(Accept::parse("everyone").is_err());
        assert_eq!(Accept::default(), Accept::Contacts);
    }

    #[test]
    fn an_intro_text_is_cut_on_a_character_boundary() {
        let long = "ä".repeat(3000);
        let p = intro_preview(&long, FORMAT_PLAIN);
        assert!(p.len() <= INTRO_TEXT_MAX);
        assert!(p.chars().all(|c| c == 'ä'));
        let rich = intro_preview("<p>Hi <b>there</b></p>", FORMAT_RICH);
        assert_eq!(rich, "Hi there");
    }
}
