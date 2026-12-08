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
/// server's tags go on where they stopped last time (`run_lookups`), so
/// every tag of a server that answers gets its turn and
/// the device stays inside the server's lookup budget for one address.
pub const LOOKUPS_PER_PASS: usize = 40;
/// A cycle starts no request after this long: what is left waits for the
/// next cycle. So a command that delivers at once returns after this and
/// one request's timeout at the worst, and within seconds when the servers
/// answer.
pub const CYCLE_TIME_SECS: u64 = 60;
/// No put of a letter or an intro is started after this long (a put that
/// was not tried is not counted as failed): the rest of the cycle's time
/// is for looking at what arrived.
pub const PUT_TIME_SECS: u64 = 30;
/// A server that took this long for the puts of a cycle gets no more of
/// them in it, so one slow server does not use up the time of the others.
pub const SERVER_PUT_SECS: u64 = 10;
/// A server with this many lookups in a cycle whose answers were still
/// arriving when their time was up is left alone for the rest of it.
pub const TOO_SLOW_MAX: u32 = 2;
/// The receipts of a cycle stop when they took this long together.
pub const RECEIPT_TIME_SECS: u64 = 10;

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

/// What a lookup came to.
enum Ask {
    Got(Vec<SlotEntry>),
    /// The server asked to slow down, and still did after a wait.
    Slow,
    /// No answer at all: no connection, a name that does not resolve, a
    /// server that hangs.
    Unreachable(String),
    /// The answer was still arriving when its time was up: this tag's
    /// trouble the first time, the server's when it happens again in the
    /// cycle.
    TooSlow(String),
    /// Another refusal of the server, or an answer that does not parse:
    /// this tag's trouble.
    Refused(String),
}

/// Servers that are left alone for the rest of a cycle, and the cycle's
/// time: when no request is started any more, and what the puts took.
#[derive(Default)]
struct Stops {
    /// Not reached, or stalled in an answer (each such request may cost a
    /// whole timeout): nothing more is sent there, so a server that hangs
    /// costs one timeout a cycle, not one for each put and lookup.
    down: BTreeSet<String>,
    /// Still asks to slow down after a wait: no more lookups there.
    slow: BTreeSet<String>,
    /// Lookups at each server whose answer was still arriving when its
    /// time was up.
    too_slow: BTreeMap<String, u32>,
    /// Tags asked in every pass (the own intro tag) whose lookup failed
    /// in this cycle.
    failed_fixed: BTreeSet<Tag>,
    /// No put of the outbox is started after this.
    put_deadline: Option<std::time::Instant>,
    /// No request at all is started after this.
    deadline: Option<std::time::Instant>,
    /// What the outbox puts to each server took, and the receipts.
    put_spent: BTreeMap<String, Duration>,
    receipt_spent: Duration,
    /// Outbox puts or receipts were left for the next cycle for time.
    cut_puts: bool,
    /// The cycle's whole time was up with work left.
    cut_all: bool,
}

impl Stops {
    fn skip(&self, url: &str) -> bool {
        self.down.contains(url) || self.slow.contains(url)
    }
    fn past(t: Option<std::time::Instant>) -> bool {
        t.is_some_and(|d| std::time::Instant::now() >= d)
    }
    /// Whether the cycle's time is up; remembered if so.
    fn out_of_time(&mut self) -> bool {
        self.cut_all |= Self::past(self.deadline);
        self.cut_all
    }
    /// Whether no more put of the outbox may go to `url` in this cycle:
    /// the time for puts is over, or this server has had its share.
    fn no_put(&mut self, url: &str) -> bool {
        let no = self.out_of_time()
            || Self::past(self.put_deadline)
            || self.put_spent.get(url).copied().unwrap_or_default()
                >= Duration::from_secs(SERVER_PUT_SECS);
        self.cut_puts |= no;
        no
    }
    /// Whether no more receipt may be put in this cycle.
    fn no_receipt(&mut self) -> bool {
        let no = self.out_of_time() || self.receipt_spent >= Duration::from_secs(RECEIPT_TIME_SECS);
        self.cut_puts |= no;
        no
    }
    /// The note for the report when something was left for time.
    fn note(&self) -> Option<String> {
        if self.cut_all {
            Some(format!(
                "stopped after {CYCLE_TIME_SECS} s on the network: the rest waits for the next cycle"
            ))
        } else if self.cut_puts {
            Some(
                "sending took too long: what was not sent yet waits for the next cycle".to_string(),
            )
        } else {
            None
        }
    }
}

/// The order of the outbox puts of a pass: grouped by server, one put of
/// each server in rounds, the first server another one each time (`turn`).
/// So the puts to one server (which may be slow, or hang) are never all
/// ahead of the puts to another.
fn put_order(puts: &[PutJob], turn: usize) -> Vec<usize> {
    let mut by: BTreeMap<&str, std::collections::VecDeque<usize>> = BTreeMap::new();
    for (i, p) in puts.iter().enumerate() {
        by.entry(p.url.as_str()).or_default().push_back(i);
    }
    let mut lists: Vec<std::collections::VecDeque<usize>> = by.into_values().collect();
    let n = lists.len().max(1);
    lists.rotate_left(turn % n);
    let mut order = Vec::with_capacity(puts.len());
    while order.len() < puts.len() {
        for l in lists.iter_mut() {
            order.extend(l.pop_front());
        }
    }
    order
}

/// What a lookup's answer or error means for the loop. An error is never
/// an empty answer: a tag whose lookup failed is not "no letter".
fn asked(r: std::result::Result<Vec<SlotEntry>, RvError>) -> Ask {
    match r {
        Ok(e) => Ask::Got(e),
        Err(e) if e.code() == Some(proto::ErrorCode::RateLimited) => Ask::Slow,
        // No answer, or one that stopped coming: the server is left
        // alone.
        Err(e) if e.server_fault() => Ask::Unreachable(rv_err(&e)),
        // A refusal, an answer that is not understood, or one that was
        // still arriving when its time was up (a full tag over a slow
        // link): this tag's trouble, the server's other tags are asked.
        Err(e @ RvError::Slow(_)) => Ask::TooSlow(rv_err(&e)),
        Err(e) => Ask::Refused(rv_err(&e)),
    }
}

/// What the lookups of a pass came to.
struct Looked {
    found: Vec<Found>,
    /// Lookups that were asked and not answered, and why (as [`why`]).
    failed: Vec<(What, &'static str)>,
    /// Where each server's tags go on next time, and which server is
    /// first.
    cursors: BTreeMap<String, usize>,
    server_turn: usize,
}

/// The lookups of one pass: the ones that are always made, then of those
/// that take turns at most [`LOOKUPS_PER_PASS`] requests.
///
/// The turn-takers are grouped by server, and each server has its own
/// place in its own list (`plan.cursors`): the servers are asked one tag
/// each in rounds, beginning with `plan.server_turn`, and a server's place
/// moves on only past the tags that were asked for. A server that still
/// asks to slow down after a wait is left alone for the rest of the cycle
/// (`stops`): the tag it refused is the first one asked next time, its
/// other tags keep their order behind it, and it uses up none of the
/// pass, so tags at other servers are still asked for. So a server that
/// answers a few lookups a cycle gets through all its tags a few at a
/// time, and one that answers none holds up nobody else. A server that
/// is not reached is left alone for the rest of the cycle too; its place
/// moves past the one tag that found out, so that no single tag can keep
/// the others at its server from ever being asked.
fn run_lookups(
    plan: &Plan,
    stops: &mut Stops,
    rep: &mut CycleReport,
    mut ask: impl FnMut(&LookupJob) -> Ask,
) -> Looked {
    let mut out = Looked {
        found: Vec::new(),
        failed: Vec::new(),
        cursors: BTreeMap::new(),
        server_turn: plan.server_turn,
    };
    // Ask for one tag; whether it had its turn.
    let mut one =
        |l: &LookupJob, stops: &mut Stops, rep: &mut CycleReport, out: &mut Looked| match ask(l) {
            Ask::Got(entries) => {
                out.found.push(Found {
                    what: l.what.clone(),
                    entries,
                });
                true
            }
            Ask::Refused(e) => {
                rep.errors.push(format!("lookup: {e}"));
                out.failed.push((l.what.clone(), "refused"));
                true
            }
            Ask::TooSlow(e) => {
                // Once it may be the tag (a full one over a slow link);
                // a server whose answers keep trickling in is left alone
                // like one that does not answer, or each of its tags
                // would cost a whole timeout.
                let n = stops.too_slow.entry(l.url.clone()).or_insert(0);
                *n += 1;
                if *n >= TOO_SLOW_MAX {
                    stops.down.insert(l.url.clone());
                    rep.errors.push(format!(
                        "lookup: {e} ({}): nothing more is sent there in this cycle",
                        l.url
                    ));
                } else {
                    rep.errors.push(format!("lookup: {e}"));
                }
                out.failed.push((l.what.clone(), "broken_answer"));
                true
            }
            Ask::Slow => {
                stops.slow.insert(l.url.clone());
                rep.errors.push(format!(
                    "lookup: slow down ({}): its other tags wait for the next cycle",
                    l.url
                ));
                out.failed.push((l.what.clone(), "rate_limited"));
                false
            }
            Ask::Unreachable(e) => {
                stops.down.insert(l.url.clone());
                rep.errors.push(format!(
                    "lookup: {e} ({}): nothing more is sent there in this cycle",
                    l.url
                ));
                out.failed.push((l.what.clone(), "unreachable"));
                // The tag has had its turn all the same: should the fault
                // be this tag's after all, the server's other tags are
                // not kept waiting behind it.
                true
            }
        };
    let fixed = plan.lookups.len() - plan.turns;
    for l in &plan.lookups[..fixed] {
        // One that failed is not asked again in the later passes of the
        // cycle: an own intro tag too large for the link costs its
        // timeout once a cycle.
        if stops.skip(&l.url) || stops.failed_fixed.contains(&l.tag) {
            continue;
        }
        if stops.out_of_time() {
            break;
        }
        let failed = out.failed.len();
        one(l, stops, rep, &mut out);
        if out.failed.len() > failed {
            stops.failed_fixed.insert(l.tag);
        }
    }
    let mut by: BTreeMap<&str, Vec<&LookupJob>> = BTreeMap::new();
    for l in &plan.lookups[fixed..] {
        by.entry(l.url.as_str()).or_default().push(l);
    }
    let urls: Vec<&str> = by.keys().copied().collect();
    let n = urls.len();
    if n == 0 {
        return out;
    }
    let place = |u: &str| plan.cursors.get(u).copied().unwrap_or(0);
    let mut served: Vec<usize> = vec![0; n];
    let start = plan.server_turn % n;
    let mut asked = 0usize;
    'pass: loop {
        let mut any = false;
        for k in 0..n {
            let i = (start + k) % n;
            let list = &by[urls[i]];
            if served[i] >= list.len() || stops.skip(urls[i]) {
                continue;
            }
            if asked >= LOOKUPS_PER_PASS {
                break 'pass;
            }
            if stops.out_of_time() {
                break 'pass;
            }
            asked += 1;
            any = true;
            out.server_turn = (i + 1) % n;
            let at = (place(urls[i]) + served[i]) % list.len();
            if one(list[at], stops, rep, &mut out) {
                served[i] += 1;
            }
        }
        if !any {
            break;
        }
    }
    for (i, u) in urls.iter().enumerate() {
        out.cursors
            .insert(u.to_string(), (place(u) + served[i]) % by[u].len());
    }
    out
}

/// What the network part of a pass came to, for [`Letterbox::apply`].
#[derive(Default)]
struct Done {
    /// (out id, device) put.
    put_ok: Vec<(String, String)>,
    /// (out id, why).
    put_err: Vec<(String, String)>,
    /// Out ids with a put that was not tried (the pass ran out of time):
    /// they stay as they were.
    put_skipped: Vec<String>,
    card_put: Option<std::result::Result<(), String>>,
    receipts_ok: Vec<(String, String)>,
    found: Vec<Found>,
    failed: Vec<(What, &'static str)>,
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
    /// Lookups of the card that failed in a row, and when to ask again.
    #[serde(default)]
    refresh_fails: u32,
    #[serde(default)]
    refresh_next: i64,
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
    /// Where the lookups go on: each server's place in its own tags, and
    /// the server that is first next time.
    #[serde(default)]
    lookup_cursors: BTreeMap<String, usize>,
    #[serde(default)]
    lookup_server: usize,
    /// Which server's outbox puts go first; another one each pass.
    #[serde(default)]
    put_turn: usize,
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
    /// The cycle left work for the next one because it took too long
    /// ([`CYCLE_TIME_SECS`], or the shares of it that puts have); the
    /// first of `errors` says which.
    #[serde(default)]
    pub late: bool,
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
                refresh_fails: 0,
                refresh_next: 0,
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
        // Servers that are not reached or go on asking this device to slow
        // down: they are left alone for the rest of this cycle.
        let start = std::time::Instant::now();
        let mut stops = Stops {
            put_deadline: Some(start + Duration::from_secs(PUT_TIME_SECS)),
            deadline: Some(start + Duration::from_secs(CYCLE_TIME_SECS)),
            ..Stops::default()
        };
        // An intro that arrives tells the way to its letters, and what is
        // taken is acknowledged: go on while a pass brings something new
        // (three passes at most).
        for pass in 0..3 {
            let picked = rep.intros + rep.letters + rep.quarantined;
            if let Err(e) =
                self.cycle_inner(me, now, force && pass == 0, &mut rep, &mut net, &mut stops)
            {
                rep.errors.push(format!("{e:#}"));
                break;
            }
            // Puts that were left for time do not end the cycle: a later
            // pass still reads what arrived and acknowledges it.
            if stops.cut_all || rep.intros + rep.letters + rep.quarantined == picked {
                break;
            }
        }
        if let Some(note) = stops.note() {
            rep.late = true;
            rep.errors.insert(0, note);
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
        stops: &mut Stops,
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
        let mut done = Done::default();
        // A put, unless its server was not reached earlier in this cycle.
        // A server that does not answer a put, or not with an answer that
        // is understood, is left alone for the rest of the cycle: every
        // such put may have cost a whole timeout.
        let mut put_at = |stops: &mut Stops, url: &str, put: &PutSlot| {
            if stops.down.contains(url) {
                return Err(("unreachable".to_string(), format!("{url} was not reached")));
            }
            net.put(url, put).map_err(|e| {
                if e.code().is_none() {
                    stops.down.insert(url.to_string());
                }
                (why(&e), e.to_string())
            })
        };
        // The own card first, then the receipts, then the outbox: what a
        // contact's server does with the puts of the outbox cannot keep
        // the card from being renewed or a letter from being acknowledged.
        if let Some(c) = &plan.card {
            if !stops.out_of_time() {
                done.card_put = Some(put_at(stops, &c.url, &c.put).map_err(|(why, e)| {
                    rep.errors.push(format!("card: {e}"));
                    why
                }));
            }
        }
        for r in &plan.receipts {
            if stops.no_receipt() {
                break;
            }
            let began = std::time::Instant::now();
            let put = put_at(stops, &r.url, &r.put);
            stops.receipt_spent += began.elapsed();
            match put {
                Ok(()) => done.receipts_ok.push(r.key.clone()),
                Err((_, e)) => rep.errors.push(format!("receipt: {e}")),
            }
        }
        for i in put_order(&plan.puts, plan.put_turn) {
            let p = &plan.puts[i];
            if !stops.down.contains(&p.url) && stops.no_put(&p.url) {
                done.put_skipped.push(p.out.clone());
                continue;
            }
            let began = std::time::Instant::now();
            let put = put_at(stops, &p.url, &p.put);
            *stops.put_spent.entry(p.url.clone()).or_default() += began.elapsed();
            match put {
                Ok(()) => {
                    rep.put += 1;
                    done.put_ok.push((p.out.clone(), p.device.clone()));
                }
                Err((why, e)) => {
                    rep.put_failed += 1;
                    rep.errors.push(format!("put: {e}"));
                    done.put_err.push((p.out.clone(), why));
                }
            }
        }
        let looked = run_lookups(&plan, stops, rep, |l| {
            net.lookup(&l.url, l.what.kind(), &l.tag)
        });
        done.found = looked.found;
        done.failed = looked.failed;
        // ---- apply (locked)
        let deletes = {
            let _g = LOCK.lock().unwrap_or_else(|e| e.into_inner());
            let mut book = self.load()?;
            let deletes = self.apply(&mut book, me, now, &plan, done, rep);
            book.lookup_cursors = looked.cursors;
            book.lookup_server = looked.server_turn;
            self.save(&book)?;
            deletes
        };
        // Slots that are no longer needed: the server drops them when
        // they expire, so these are only sent while there is time.
        for d in deletes {
            if stops.down.contains(&d.url) || stops.out_of_time() {
                continue;
            }
            if net
                .delete(&d.url, &d.del)
                .is_err_and(|e| e.code().is_none())
            {
                stops.down.insert(d.url.clone());
            }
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
            if force || (now - c.last_refresh >= REFRESH_SECS && !waits(c.refresh_next, now)) {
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
        // All of them: the pass asks for at most `LOOKUPS_PER_PASS`, each
        // server's from where it stopped last time (`run_lookups`).
        if !plan.puts.is_empty() {
            book.put_turn = book.put_turn.wrapping_add(1);
        }
        plan.put_turn = book.put_turn;
        plan.turns = turns.len();
        plan.cursors = book.lookup_cursors.clone();
        plan.server_turn = book.lookup_server;
        plan.lookups.extend(turns);
        Ok(plan)
    }

    fn apply(
        &self,
        book: &mut Book,
        me: &Identity,
        now: i64,
        plan: &Plan,
        done: Done,
        rep: &mut CycleReport,
    ) -> Vec<DeleteJob> {
        let Done {
            put_ok,
            put_err,
            put_skipped,
            card_put,
            receipts_ok,
            found,
            failed,
        } = done;
        // A contact's card that was asked for and not answered is asked
        // for again after a wait (as a put that failed), not every cycle.
        for (what, why) in &failed {
            if let What::Card { contact } = what {
                if let Some(c) = book.contacts.iter_mut().find(|c| c.id == *contact) {
                    c.refresh_next = now + wait_after(&mut c.refresh_fails, why);
                }
            }
        }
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
            if planned.is_empty() || put_skipped.contains(&o.id) {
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
                        c.refresh_fails = 0;
                        c.refresh_next = 0;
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
    /// How many at the end of `lookups` take turns (all there are), and
    /// where they go on: each server's place in its own tags, and the
    /// server that is first.
    turns: usize,
    cursors: BTreeMap<String, usize>,
    server_turn: usize,
    /// Which server's puts go first (`put_order`).
    put_turn: usize,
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
    /// a moment each.
    slow: BTreeSet<String>,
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
    fn delete(&mut self, url: &str, del: &DeleteSlot) -> std::result::Result<(), RvError> {
        self.client(url).map_err(RvError::Transport)?.delete(del)
    }
    fn lookup(&mut self, url: &str, kind: proto::Kind, tag: &Tag) -> Ask {
        let client = match self.client(url) {
            Ok(c) => c,
            Err(e) => return Ask::Unreachable(format!("{e:#}")),
        };
        if self.slow.contains(url) {
            std::thread::sleep(LOOKUP_PACE);
        }
        match asked(client.lookup(kind, tag)) {
            Ask::Slow => {
                // Once more after a wait, and from now on a wait before
                // every lookup there.
                self.slow.insert(url.to_string());
                std::thread::sleep(LOOKUP_PACE * 2);
                asked(client.lookup(kind, tag))
            }
            other => other,
        }
    }
}

/// Why a put failed, in a word a program can act on: the server's refusal
/// code (`full`, `rate_limited`, ...), `unreachable` (no answer at all) or
/// `broken_answer` (an answer that stalled, broke off or is not
/// understood: the put may or may not have been taken).
fn why(e: &RvError) -> String {
    match e {
        RvError::Refused { code, .. } => code.as_str().to_string(),
        RvError::Transport(_) => "unreachable".into(),
        RvError::Stalled(_) | RvError::Slow(_) | RvError::Answer(_) => "broken_answer".into(),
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

    const OWN: &str = "https://rv.example.org";
    const OTHER: &str = "https://busy.example.net";

    /// A contact with `recv` pair secrets to read letters with, or one to
    /// send with.
    fn contact(c: u8, url: &str, recv: u8, send: bool, now: i64) -> ContactRec {
        ContactRec {
            id: hex::encode([c; 16]),
            name: format!("contact {c}"),
            url: url.into(),
            tag: hex::encode([c; 16]),
            hash: String::new(),
            card: String::new(),
            verified: false,
            added: now,
            send_secret: send.then(|| hex::encode([c; 32])),
            recv: (0..recv)
                .map(|i| {
                    let mut s = [c; 32];
                    s[0] = i;
                    hex::encode(s)
                })
                .collect(),
            pending: None,
            last_refresh: now,
            refresh_fails: 0,
            refresh_next: 0,
        }
    }

    /// A letter to contact `c` that waits for its receipts at `url`.
    fn sent(n: u8, c: u8, url: &str, now: i64) -> OutRec {
        OutRec {
            id: hex::encode([n; 16]),
            kind: "letter".into(),
            contact: hex::encode([c; 16]),
            url: url.into(),
            created: now,
            expires: now + LETTER_TTL_SECS,
            last_put: now,
            fails: 0,
            next_try: 0,
            last_error: String::new(),
            targets: Vec::new(),
        }
    }

    /// The lookups of one pass as the cycle makes them: the plan, the real
    /// loop, and the places kept for the next pass.
    fn pass(
        lb: &Letterbox,
        book: &mut Book,
        me: &Identity,
        now: i64,
        stops: &mut Stops,
        rep: &mut CycleReport,
        ask: impl FnMut(&LookupJob) -> Ask,
    ) -> (Plan, Done) {
        let plan = lb.plan(book, me, now, false).unwrap();
        let looked = run_lookups(&plan, stops, rep, ask);
        book.lookup_cursors = looked.cursors;
        book.lookup_server = looked.server_turn;
        let done = Done {
            found: looked.found,
            failed: looked.failed,
            ..Done::default()
        };
        (plan, done)
    }

    #[test]
    fn lookups_take_turns_when_there_are_more_than_a_pass_makes() {
        let dir = tempfile::tempdir().unwrap();
        let lb = Letterbox::open(dir.path());
        let me = Identity::generate("Me", OWN);
        let now = 1_800_000_000;
        // Thirty contacts with four pair secrets each: 120 letter tags.
        let mut book = Book::default();
        for c in 0..30u8 {
            book.contacts.push(contact(c, OWN, 4, false, now));
        }
        // The real loop of a pass, with a server that answers everything.
        let mut seen: BTreeMap<Tag, usize> = BTreeMap::new();
        let mut stops = Stops::default();
        let mut rep = CycleReport::default();
        for _ in 0..3 {
            let mut n = 0;
            let (plan, done) = pass(&lb, &mut book, &me, now, &mut stops, &mut rep, |l| {
                n += 1;
                *seen.entry(l.tag).or_default() += 1;
                Ask::Got(Vec::new())
            });
            assert!(matches!(plan.lookups[0].what, What::Intros));
            assert_eq!(plan.turns, 120);
            // The own intro tag every time, and forty of the others.
            assert_eq!((n, done.found.len()), (41, 41));
        }
        // Three passes went round once: every tag exactly once (the own
        // intro tag three times).
        assert_eq!(seen.len(), 121);
        assert_eq!(seen.values().filter(|n| **n == 1).count(), 120);
        assert!(rep.errors.is_empty());

        // A card that is due is marked as read only when its lookup was
        // answered, never by the plan; one that was refused is asked for
        // again after a wait, not in the next cycle.
        for c in book.contacts.iter_mut() {
            c.last_refresh = 0;
        }
        // The cards' turn: they come after the 120 letter tags.
        book.lookup_cursors.insert(OWN.into(), 120);
        let (plan, done) = pass(
            &lb,
            &mut book,
            &me,
            now,
            &mut stops,
            &mut rep,
            |l| match l.what {
                What::Card { .. } => Ask::Refused("no answer".into()),
                _ => Ask::Got(Vec::new()),
            },
        );
        assert_eq!(plan.turns, 150);
        assert_eq!(done.failed.len(), 30);
        assert_eq!(rep.errors.len(), 30);
        // A refusal for one tag does not stop the server, and the tag has
        // had its turn.
        assert!(stops.down.is_empty() && stops.slow.is_empty());
        assert_eq!(book.lookup_cursors[OWN], (120 + 40) % 150);
        lb.apply(&mut book, &me, now, &plan, done, &mut rep);
        assert!(book.contacts.iter().all(|c| c.last_refresh == 0));
        assert!(book
            .contacts
            .iter()
            .all(|c| c.refresh_fails == 1 && c.refresh_next == now + RETRY_FIRST_SECS));
        // Until then the cards are not in the plan.
        let later = now + RETRY_FIRST_SECS;
        assert_eq!(
            lb.plan(&mut book, &me, later - 1, false).unwrap().turns,
            120
        );
        assert_eq!(lb.plan(&mut book, &me, later, false).unwrap().turns, 150);
        book.lookup_cursors.insert(OWN.into(), 120);
        let (plan, done) = pass(&lb, &mut book, &me, later, &mut stops, &mut rep, |_| {
            Ask::Got(Vec::new())
        });
        let answered = done
            .found
            .iter()
            .filter(|f| matches!(f.what, What::Card { .. }))
            .count();
        assert_eq!(answered, 30);
        lb.apply(&mut book, &me, later, &plan, done, &mut rep);
        assert!(book
            .contacts
            .iter()
            .all(|c| c.last_refresh == later && c.refresh_fails == 0 && c.refresh_next == 0));
    }

    #[test]
    fn a_server_that_answers_a_few_lookups_a_cycle_gets_through_all_its_tags() {
        let dir = tempfile::tempdir().unwrap();
        let lb = Letterbox::open(dir.path());
        let me = Identity::generate("Me", OWN);
        let now = 1_800_000_000;
        // A hundred letter tags at one server, which answers ten lookups a
        // cycle and then asks to slow down.
        let mut book = Book::default();
        for c in 0..25u8 {
            book.contacts.push(contact(c, OWN, 4, false, now));
        }
        let mut answered: BTreeMap<Tag, usize> = BTreeMap::new();
        let mut refused_last: Option<Tag> = None;
        for cycle in 0..10 {
            // A cycle: its own set of stopped servers, and up to three
            // passes (the later ones find the server stopped).
            let mut stops = Stops::default();
            let mut rep = CycleReport::default();
            let mut left = 10;
            let mut first: Option<Tag> = None;
            let mut refused: Option<Tag> = None;
            for _ in 0..3 {
                pass(&lb, &mut book, &me, now, &mut stops, &mut rep, |l| {
                    if matches!(l.what, What::Intros) {
                        return Ask::Got(Vec::new());
                    }
                    first.get_or_insert(l.tag);
                    if left == 0 {
                        assert!(refused.is_none(), "asked again after the refusal");
                        refused = Some(l.tag);
                        return Ask::Slow;
                    }
                    left -= 1;
                    *answered.entry(l.tag).or_default() += 1;
                    Ask::Got(Vec::new())
                });
            }
            assert_eq!(rep.errors.len(), 1, "{:?}", rep.errors);
            // The tag that was refused is the first one asked next time.
            if cycle > 0 {
                assert_eq!(first, refused_last);
            }
            assert_eq!(answered.len(), (cycle + 1) * 10);
            refused_last = refused;
        }
        // Ten cycles of ten: every one of the hundred tags was answered,
        // each exactly once.
        assert_eq!(answered.len(), 100);
        assert!(answered.values().all(|n| *n == 1), "{answered:?}");
    }

    #[test]
    fn a_server_that_refuses_lookups_holds_up_no_other_server() {
        let dir = tempfile::tempdir().unwrap();
        let lb = Letterbox::open(dir.path());
        let me = Identity::generate("Me", OWN);
        let now = 1_800_000_000;
        // Sixty letters wait for receipts at a contact's server; ten
        // contacts on the own server have a letter tag each.
        let mut book = Book::default();
        book.contacts.push(contact(200, OTHER, 0, true, now));
        for c in 0..10u8 {
            book.contacts.push(contact(c, OWN, 1, false, now));
        }
        for n in 0..60u8 {
            book.outbox.push(sent(n, 200, OTHER, now));
        }
        // First the contact's server answers every lookup with "slow
        // down".
        let mut asked_own: BTreeMap<Tag, usize> = BTreeMap::new();
        let mut asked_busy = 0usize;
        for cycle in 0..3 {
            let mut stops = Stops::default();
            let mut rep = CycleReport::default();
            let (plan, done) = pass(&lb, &mut book, &me, now, &mut stops, &mut rep, |l| {
                if l.url == OTHER {
                    asked_busy += 1;
                    return Ask::Slow;
                }
                if !matches!(l.what, What::Intros) {
                    *asked_own.entry(l.tag).or_default() += 1;
                }
                Ask::Got(Vec::new())
            });
            assert_eq!(plan.turns, 70);
            // The busy server was asked once and then left alone; its
            // place did not move, and its sixty lookups did not use up
            // the pass.
            assert_eq!(asked_busy, cycle + 1);
            assert_eq!(rep.errors.len(), 1, "{:?}", rep.errors);
            assert_eq!(done.found.len(), 11);
            assert_eq!(book.lookup_cursors[OTHER], 0);
        }
        // Every tag on the own server was asked for in every cycle.
        assert_eq!(asked_own.len(), 10);
        assert!(asked_own.values().all(|n| *n == 3), "{asked_own:?}");

        // Then it answers seven lookups a cycle before it refuses: all
        // sixty tags are answered in nine cycles, none of them twice
        // before all had a turn, and the own server's tags every time.
        let mut answered: BTreeMap<Tag, usize> = BTreeMap::new();
        for _ in 0..9 {
            let mut stops = Stops::default();
            let mut rep = CycleReport::default();
            let mut left = 7;
            let mut own = 0;
            pass(&lb, &mut book, &me, now, &mut stops, &mut rep, |l| {
                if l.url != OTHER {
                    own += 1;
                    return Ask::Got(Vec::new());
                }
                if left == 0 {
                    return Ask::Slow;
                }
                left -= 1;
                *answered.entry(l.tag).or_default() += 1;
                Ask::Got(Vec::new())
            });
            assert_eq!(own, 11);
            if answered.len() < 60 {
                assert!(answered.values().all(|n| *n == 1), "{answered:?}");
            }
        }
        assert_eq!(answered.len(), 60);
    }

    #[test]
    fn a_server_that_is_not_reached_is_left_alone_for_the_rest_of_the_cycle() {
        let dir = tempfile::tempdir().unwrap();
        let lb = Letterbox::open(dir.path());
        let me = Identity::generate("Me", OWN);
        let now = 1_800_000_000;
        // Twenty contacts with their cards, all due, at a server that does
        // not answer, and five on the own server; a letter tag for each
        // (those are on the own server).
        let mut book = Book::default();
        for c in 0..20u8 {
            let mut rec = contact(c, OTHER, 1, false, now);
            rec.last_refresh = 0;
            book.contacts.push(rec);
        }
        for c in 100..105u8 {
            book.contacts.push(contact(c, OWN, 1, false, now));
        }
        let mut stops = Stops::default();
        let mut rep = CycleReport::default();
        let (mut down, mut own) = (0, 0);
        let mut first: Option<What> = None;
        // Two passes of one cycle.
        for _ in 0..2 {
            let (plan, done) = pass(&lb, &mut book, &me, now, &mut stops, &mut rep, |l| {
                if l.url == OTHER {
                    down += 1;
                    first = Some(l.what.clone());
                    return Ask::Unreachable("connection timed out".into());
                }
                own += 1;
                Ask::Got(Vec::new())
            });
            lb.apply(&mut book, &me, now, &plan, done, &mut rep);
        }
        // One request there in the whole cycle (one timeout, not twenty),
        // and everything on the own server both times.
        assert_eq!(down, 1);
        assert_eq!(own, 2 * (1 + 25));
        assert!(stops.down.contains(OTHER));
        assert_eq!(rep.errors.len(), 1, "{:?}", rep.errors);
        // The tag that found out has had its turn.
        assert_eq!(book.lookup_cursors[OTHER], 1);
        // The card that was asked for waits before it is asked for again
        // (a server that was not reached does not grow the wait); the
        // others were not asked for and are still due.
        let Some(What::Card { contact: asked }) = first else {
            panic!("a card was asked for");
        };
        for c in book.contacts.iter().filter(|c| c.url == OTHER) {
            assert_eq!((c.last_refresh, c.refresh_fails), (0, 0));
            let wait = if c.id == asked {
                now + RETRY_FIRST_SECS
            } else {
                0
            };
            assert_eq!(c.refresh_next, wait);
        }
        // The next cycle asks for the nineteen others; the twentieth
        // joins them when its wait is over.
        let later = now + RETRY_FIRST_SECS;
        for (when, cards) in [(now + 1, 19), (later, 20)] {
            let mut stops = Stops::default();
            let mut n = 0;
            pass(
                &lb,
                &mut book.clone(),
                &me,
                when,
                &mut stops,
                &mut rep,
                |l| {
                    n += usize::from(l.url == OTHER);
                    Ask::Got(Vec::new())
                },
            );
            assert_eq!(n, cards);
        }

        // A tag whose lookup never comes back, at a server that answers
        // for every other tag, does not keep those from being asked: in
        // each cycle the server is left alone once that tag was asked, and
        // the next cycle goes on behind it.
        let mut book = Book::default();
        book.contacts.push(contact(200, OTHER, 0, true, now));
        for n in 0..12u8 {
            book.outbox.push(sent(n, 200, OTHER, now));
        }
        let mut bad: Option<Tag> = None;
        let mut answered: BTreeMap<Tag, usize> = BTreeMap::new();
        for _ in 0..12 {
            let mut stops = Stops::default();
            pass(&lb, &mut book, &me, now, &mut stops, &mut rep, |l| {
                if l.url != OTHER {
                    return Ask::Got(Vec::new());
                }
                if *bad.get_or_insert(l.tag) == l.tag {
                    return Ask::Unreachable("timed out".into());
                }
                *answered.entry(l.tag).or_default() += 1;
                Ask::Got(Vec::new())
            });
        }
        assert_eq!(answered.len(), 11, "{answered:?}");

        // A card lookup that is not answered gets its retry time whatever
        // the reason.
        let mut book = Book::default();
        let mut rec = contact(1, OTHER, 0, false, now);
        rec.last_refresh = 0;
        book.contacts.push(rec);
        let mut stops = Stops::default();
        let (plan, done) = pass(
            &lb,
            &mut book,
            &me,
            now,
            &mut stops,
            &mut rep,
            |l| match l.what {
                What::Card { .. } => Ask::Unreachable("connection refused".into()),
                _ => Ask::Got(Vec::new()),
            },
        );
        assert_eq!(done.failed.len(), 1);
        lb.apply(&mut book, &me, now, &plan, done, &mut rep);
        assert_eq!(book.contacts[0].refresh_next, now + RETRY_FIRST_SECS);
        assert_eq!(lb.plan(&mut book, &me, now + 1, false).unwrap().turns, 0);
        assert_eq!(lb.plan(&mut book, &me, later, false).unwrap().turns, 1);
    }

    #[test]
    fn a_cycle_that_ran_out_of_time_asks_nothing_more_and_keeps_its_places() {
        let dir = tempfile::tempdir().unwrap();
        let lb = Letterbox::open(dir.path());
        let me = Identity::generate("Me", OWN);
        let now = 1_800_000_000;
        let mut book = Book::default();
        for c in 0..5u8 {
            book.contacts.push(contact(c, OWN, 4, false, now));
        }
        book.lookup_cursors.insert(OWN.into(), 7);
        let mut stops = Stops {
            deadline: Some(std::time::Instant::now()),
            ..Stops::default()
        };
        let mut rep = CycleReport::default();
        let mut n = 0;
        pass(&lb, &mut book, &me, now, &mut stops, &mut rep, |_| {
            n += 1;
            Ask::Got(Vec::new())
        });
        assert_eq!(n, 0);
        assert!(stops.cut_all && rep.errors.is_empty());
        assert!(stops.note().unwrap().starts_with("stopped after 60 s"));
        // Puts stop earlier than lookups: with the time for puts over and
        // the cycle's not, the lookups are still made.
        let now_i = std::time::Instant::now();
        let mut stops = Stops {
            put_deadline: Some(now_i),
            deadline: Some(now_i + Duration::from_secs(3600)),
            ..Stops::default()
        };
        let mut rep = CycleReport::default();
        assert!(stops.no_put(OWN) && !stops.out_of_time());
        // Receipts have a share of their own, and the note names what
        // happened: nothing but sending was cut.
        assert!(!stops.no_receipt());
        assert!(stops.note().unwrap().starts_with("sending took too long"));
        assert!(!stops.cut_all);
        let mut n = 0;
        pass(
            &lb,
            &mut book.clone(),
            &me,
            now,
            &mut stops,
            &mut rep,
            |_| {
                n += 1;
                Ask::Got(Vec::new())
            },
        );
        assert_eq!(n, 21);
        assert_eq!(book.lookup_cursors[OWN], 7);
        // A put that was not tried stays as it was: no failure is counted.
        book.contacts.push(contact(200, OTHER, 0, true, now));
        let mut out = sent(1, 200, OTHER, now);
        out.last_put = 0;
        book.outbox.push(out);
        let mut plan = lb.plan(&mut book, &me, now, false).unwrap();
        let pair = Pair::new([200; 32]);
        plan.puts.push(PutJob {
            url: OTHER.into(),
            out: hex::encode([1u8; 16]),
            device: hex::encode([9u8; 16]),
            put: PutSlot::sign(
                proto::Kind::Letter,
                pair.letter_tag(),
                [1; 16],
                &pair.letter_owner(),
                1,
                proto::LETTER_TTL_MAX,
                vec![1],
            ),
        });
        let done = Done {
            put_skipped: vec![plan.puts[0].out.clone()],
            ..Done::default()
        };
        lb.apply(&mut book, &me, now, &plan, done, &mut rep);
        let o = &book.outbox[0];
        assert_eq!((o.fails, o.next_try, o.last_put), (0, 0, 0));
        assert!(o.last_error.is_empty());
        // One that was tried and failed is counted.
        let done = Done {
            put_err: vec![(plan.puts[0].out.clone(), "full".into())],
            ..Done::default()
        };
        lb.apply(&mut book, &me, now, &plan, done, &mut rep);
        let o = &book.outbox[0];
        assert_eq!((o.fails, o.next_try), (1, now + RETRY_FIRST_SECS));
        assert_eq!(o.last_error, "full");
    }

    #[test]
    fn puts_go_out_a_server_at_a_time_in_rounds_and_each_server_has_its_share() {
        let pair = Pair::new([1; 32]);
        let job = |url: &str, n: u8| PutJob {
            url: url.into(),
            out: hex::encode([n; 16]),
            device: String::new(),
            put: PutSlot::sign(
                proto::Kind::Letter,
                pair.letter_tag(),
                [n; 16],
                &pair.letter_owner(),
                1,
                proto::LETTER_TTL_MAX,
                vec![n],
            ),
        };
        // Three old letters to one server ahead of one each to two others.
        let puts = vec![
            job("https://a.example.org", 0),
            job("https://a.example.org", 1),
            job("https://a.example.org", 2),
            job("https://b.example.org", 3),
            job("https://c.example.org", 4),
        ];
        // One of each server before the second of any, and another server
        // first each time.
        assert_eq!(put_order(&puts, 0), [0, 3, 4, 1, 2]);
        assert_eq!(put_order(&puts, 1), [3, 4, 0, 1, 2]);
        assert_eq!(put_order(&puts, 2), [4, 0, 3, 1, 2]);
        assert_eq!(put_order(&puts, 3), [0, 3, 4, 1, 2]);
        assert!(put_order(&[], 5).is_empty());
        // A server that used up its share gets no more puts in the cycle;
        // the others do.
        let mut stops = Stops::default();
        assert!(!stops.no_put("https://a.example.org"));
        stops.put_spent.insert(
            "https://a.example.org".into(),
            Duration::from_secs(SERVER_PUT_SECS),
        );
        assert!(stops.no_put("https://a.example.org"));
        assert!(!stops.no_put("https://b.example.org"));
        assert!(stops.cut_puts && !stops.cut_all);
        // The receipts' share.
        let mut stops = Stops::default();
        assert!(!stops.no_receipt());
        stops.receipt_spent = Duration::from_secs(RECEIPT_TIME_SECS);
        assert!(stops.no_receipt() && !stops.no_put("https://a.example.org"));
        // The plan moves the first server on with every pass that puts.
        let mut book = Book::default();
        let dir = tempfile::tempdir().unwrap();
        let lb = Letterbox::open(dir.path());
        let me = Identity::generate("Me", OWN);
        let t0 = book.put_turn;
        lb.plan(&mut book, &me, 1_800_000_000, false).unwrap();
        assert_eq!(book.put_turn, t0);
    }

    #[test]
    fn a_lookup_that_failed_is_never_an_empty_answer() {
        let refused = |code| RvError::Refused {
            code,
            message: String::new(),
        };
        assert!(matches!(asked(Ok(Vec::new())), Ask::Got(e) if e.is_empty()));
        assert!(matches!(
            asked(Err(refused(proto::ErrorCode::RateLimited))),
            Ask::Slow
        ));
        // No answer, or one that stalled: the server is left alone.
        for e in [
            RvError::Transport(anyhow!("connection refused")),
            RvError::Stalled(anyhow!("timed out reading the body")),
        ] {
            assert!(e.server_fault());
            assert!(matches!(asked(Err(e)), Ask::Unreachable(_)));
        }
        // A whole answer that is not understood, or another refusal: the
        // tag's trouble, and the server is asked on.
        for e in [
            RvError::Answer(anyhow!("expected value at line 1")),
            refused(proto::ErrorCode::Full),
        ] {
            assert!(!e.server_fault());
            assert!(matches!(asked(Err(e)), Ask::Refused(_)));
        }
        // The reasons a put is remembered with.
        assert_eq!(why(&RvError::Transport(anyhow!("x"))), "unreachable");
        assert_eq!(why(&RvError::Stalled(anyhow!("x"))), "broken_answer");
        assert_eq!(why(&RvError::Answer(anyhow!("x"))), "broken_answer");
        assert_eq!(why(&refused(proto::ErrorCode::Full)), "full");
        // Only a server that was not reached keeps the wait flat.
        let mut fails = 0;
        assert_eq!(wait_after(&mut fails, "broken_answer"), 180);
        assert_eq!(wait_after(&mut fails, "broken_answer"), 360);
    }

    #[test]
    fn an_own_intro_tag_too_large_for_the_link_does_not_stop_the_own_server() {
        let dir = tempfile::tempdir().unwrap();
        let lb = Letterbox::open(dir.path());
        let me = Identity::generate("Me", OWN);
        let now = 1_800_000_000;
        // A stranger filled the own intro tag, and the link is slow: the
        // answer is still arriving when the lookup's time is up. That is
        // an answer that failed (`RvError::Answer`), not a server that
        // does not answer.
        let slow = asked(Err(RvError::Slow(anyhow!("still arriving"))));
        assert!(matches!(slow, Ask::TooSlow(_)));
        let mut book = Book::default();
        for c in 0..6u8 {
            book.contacts.push(contact(c, OWN, 1, false, now));
        }
        let mut stops = Stops::default();
        let mut rep = CycleReport::default();
        let (mut intros, mut others) = (0, 0);
        // Three passes of one cycle.
        for _ in 0..3 {
            pass(&lb, &mut book, &me, now, &mut stops, &mut rep, |l| {
                if matches!(l.what, What::Intros) {
                    intros += 1;
                    return Ask::TooSlow("still arriving".into());
                }
                others += 1;
                Ask::Got(Vec::new())
            });
        }
        // Every other tag on the own server was asked for in every pass,
        // and the intro tag cost its time once in the cycle, not thrice.
        assert_eq!(others, 3 * 6);
        assert_eq!(intros, 1);
        assert!(stops.down.is_empty() && stops.slow.is_empty());
        // The next cycle asks for it again.
        let mut stops = Stops::default();
        pass(&lb, &mut book, &me, now, &mut stops, &mut rep, |l| {
            intros += usize::from(matches!(l.what, What::Intros));
            Ask::Got(Vec::new())
        });
        assert_eq!(intros, 2);

        // A server all of whose answers trickle in (a byte now and then,
        // never done) is another matter: after the second such lookup in
        // a cycle it is left alone, so it costs two timeouts, not one
        // for each of its tags.
        let mut book = Book::default();
        book.contacts.push(contact(200, OTHER, 0, true, now));
        for n in 0..12u8 {
            book.outbox.push(sent(n, 200, OTHER, now));
        }
        for c in 0..3u8 {
            book.contacts.push(contact(c, OWN, 1, false, now));
        }
        let mut stops = Stops::default();
        let (mut trickled, mut own) = (0, 0);
        for _ in 0..2 {
            pass(&lb, &mut book, &me, now, &mut stops, &mut rep, |l| {
                if l.url == OTHER {
                    trickled += 1;
                    return Ask::TooSlow("still arriving".into());
                }
                own += 1;
                Ask::Got(Vec::new())
            });
        }
        assert_eq!(trickled, TOO_SLOW_MAX as usize);
        assert!(stops.down.contains(OTHER));
        assert_eq!(own, 2 * 4);
        // Both tags have had their turn.
        assert_eq!(book.lookup_cursors[OTHER], 2);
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
