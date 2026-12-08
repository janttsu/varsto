// SPDX-License-Identifier: AGPL-3.0-only
//! Letters between users who share nothing (spec 93), through a real
//! rendezvous server on loopback: two vaults that have never met exchange
//! letters in both directions, and the refusals the plan lists happen at the
//! pickup, not in a unit call.

use varsto_core::letterbox::craft::{self, Tamper};
use varsto_core::letterbox::{Accept, Identity, Letterbox, QUARANTINE_MAX};
use varsto_core::messages::{LetterBody, FORMAT_PLAIN, FORMAT_RICH};
use varsto_core::record::Id16;
use varsto_core::rendezvous::proto::{self, ErrorCode, Kind};
use varsto_core::rendezvous::RvClient;
use varsto_rendezvous::Server;

fn now() -> i64 {
    varsto_core::util::now_utc()
}

struct Person {
    id: Identity,
    lb: Letterbox,
    _dir: tempfile::TempDir,
}

impl Person {
    fn new(name: &str, url: &str) -> Person {
        let dir = tempfile::tempdir().unwrap();
        Person {
            id: Identity::generate(name, url),
            lb: Letterbox::open(dir.path()),
            _dir: dir,
        }
    }
    fn cycle(&self) -> varsto_core::letterbox::CycleReport {
        self.lb.cycle(&self.id, now(), false)
    }
    fn code(&self) -> String {
        self.lb.card(&self.id, now()).unwrap().code
    }
    /// Publish the card and learn the code.
    fn publish(&self) -> String {
        let code = self.code();
        let rep = self.cycle();
        assert!(rep.errors.is_empty(), "{rep:?}");
        code
    }
    fn add(&self, code: &str) -> String {
        self.lb.add_contact(&self.id, code, None, now()).unwrap().id
    }
}

/// Run cycles of both until nothing new arrives (a few rounds).
fn settle(a: &Person, b: &Person) {
    for _ in 0..4 {
        a.cycle();
        b.cycle();
    }
}

fn spawn() -> (String, varsto_rendezvous::Handle) {
    let (url, _udp, h) = Server::spawn_for_tests();
    (url, h)
}

#[test]
fn two_vaults_sharing_nothing_exchange_letters_both_ways() {
    let (url, _h) = spawn();
    let ann = Person::new("Ann", &url);
    let bea = Person::new("Bea", &url);
    let ann_code = ann.publish();
    let bea_code = bea.publish();
    // Ann has Bea's code, Bea does not have Ann's yet.
    ann.add(&bea_code);
    let sent = ann
        .lb
        .send(&ann.id, "Bea", "Hello Bea, it is Ann", FORMAT_PLAIN, now())
        .unwrap();
    assert_eq!(sent.status, "queued");
    settle(&ann, &bea);
    // Bea does not know Ann: the intro waits in quarantine, and no letter
    // reached the inbox.
    assert!(bea.lb.letters(Some("inbox")).unwrap().is_empty());
    let q = bea.lb.quarantine().unwrap();
    assert_eq!(q.len(), 1);
    assert_eq!(q[0].kind, "intro");
    assert_eq!(q[0].name, "Ann");
    assert_eq!(q[0].text, "Hello Bea, it is Ann");
    assert_eq!(q[0].code, ann_code);
    // Ann's sent letter is not delivered yet (no device confirmed).
    assert_eq!(ann.lb.letters(Some("sent")).unwrap()[0].status, "queued");

    // Bea accepts: Ann becomes an unverified contact and her letter arrives.
    bea.lb.quarantine_accept(&bea.id, &q[0].id, now()).unwrap();
    settle(&ann, &bea);
    let inbox = bea.lb.letters(Some("inbox")).unwrap();
    assert_eq!(inbox.len(), 1);
    assert_eq!(inbox[0].body, "Hello Bea, it is Ann");
    assert_eq!(inbox[0].contact_name, "Ann");
    assert!(inbox[0].unread);
    let ann_as_contact = &bea.lb.contacts().unwrap()[0];
    assert_eq!(ann_as_contact.state, "unverified");
    // The receipt came back: Ann's copy is delivered.
    assert_eq!(ann.lb.letters(Some("sent")).unwrap()[0].status, "delivered");

    // And the other way round: Bea answers. Ann has no contact for Bea
    // other than the one she added, so the intro is taken at once.
    bea.lb
        .send(&bea.id, "Ann", "Hi Ann, got it", FORMAT_PLAIN, now())
        .unwrap();
    settle(&ann, &bea);
    let got = ann.lb.letters(Some("inbox")).unwrap();
    assert_eq!(got.len(), 1, "{:?}", ann.lb.quarantine().unwrap());
    assert_eq!(got[0].body, "Hi Ann, got it");
    assert!(ann.lb.quarantine().unwrap().is_empty());
    assert_eq!(bea.lb.letters(Some("sent")).unwrap()[0].status, "delivered");
    // A second letter in each direction needs no intro.
    ann.lb
        .send(&ann.id, "Bea", "second", FORMAT_PLAIN, now())
        .unwrap();
    settle(&ann, &bea);
    assert_eq!(bea.lb.letters(Some("inbox")).unwrap().len(), 2);

    // Reading marks it read; delete removes it from this device.
    let id = got[0].id.clone();
    assert!(ann.lb.letters(Some("inbox")).unwrap()[0].unread);
    assert!(!ann.lb.read(&id[..8], true).unwrap().unread);
    assert!(!ann.lb.letters(Some("inbox")).unwrap()[0].unread);
    ann.lb.delete(&id).unwrap();
    assert!(ann.lb.letters(Some("inbox")).unwrap().is_empty());
    // The server copy (if any is left) is not shown again.
    settle(&ann, &bea);
    assert!(ann.lb.letters(Some("inbox")).unwrap().is_empty());
}

#[test]
fn a_known_contact_needs_no_quarantine_and_verification_is_explicit() {
    let (url, _h) = spawn();
    let ann = Person::new("Ann", &url);
    let bea = Person::new("Bea", &url);
    let ann_code = ann.publish();
    let bea_code = bea.publish();
    ann.add(&bea_code);
    bea.add(&ann_code);
    ann.lb
        .send(&ann.id, "Bea", "hi", FORMAT_PLAIN, now())
        .unwrap();
    settle(&ann, &bea);
    assert!(bea.lb.quarantine().unwrap().is_empty());
    assert_eq!(bea.lb.letters(Some("inbox")).unwrap().len(), 1);

    // The six words come from the card hash and bind the contact.
    let c = &bea.lb.contacts().unwrap()[0];
    assert_eq!(c.state, "unverified");
    assert_eq!(c.words.split(' ').count(), 6);
    assert_eq!(c.words, ann.lb.card(&ann.id, now()).unwrap().words);
    assert!(bea
        .lb
        .verify_contact("Ann", Some("wrong words here now ok yes"), false)
        .is_err());
    assert!(bea.lb.verify_contact("Ann", None, false).is_err());
    let v = bea
        .lb
        .verify_contact("Ann", Some(&c.words.to_uppercase()), false)
        .unwrap();
    assert_eq!(v.state, "verified");
    bea.lb.remove_contact("Ann").unwrap();
    assert!(bea.lb.contacts().unwrap().is_empty());
}

#[test]
fn unknown_senders_are_quarantined_up_to_twenty_and_the_oldest_goes() {
    let (url, _h) = spawn();
    let target = Person::new("Target", &url);
    let code = target.publish();
    let mut first_name = String::new();
    for i in 0..QUARANTINE_MAX + 2 {
        let s = Person::new(&format!("Stranger {i}"), &url);
        s.publish();
        s.add(&code);
        s.lb.send(&s.id, "Target", &format!("note {i}"), FORMAT_PLAIN, now())
            .unwrap();
        s.cycle();
        target.cycle();
        if i == 0 {
            first_name = s.id.name.clone();
        }
    }
    let q = target.lb.quarantine().unwrap();
    assert_eq!(q.len(), QUARANTINE_MAX);
    assert!(
        q.iter().all(|e| e.name != first_name),
        "the oldest is dropped"
    );
    assert!(target.lb.letters(Some("inbox")).unwrap().is_empty());
    // Dropping one removes it; a dropped intro is not put back by the
    // sender's six-hourly re-put.
    target.lb.quarantine_drop(&q[0].id).unwrap();
    assert_eq!(target.lb.quarantine().unwrap().len(), QUARANTINE_MAX - 1);
    target.lb.cycle(&target.id, now() + 7 * 3600, true);
    assert_eq!(target.lb.quarantine().unwrap().len(), QUARANTINE_MAX - 1);
}

#[test]
fn the_policy_decides_who_reaches_the_inbox() {
    let (url, _h) = spawn();
    let ann = Person::new("Ann", &url);
    let bea = Person::new("Bea", &url);
    let ann_code = ann.publish();
    let bea_code = bea.publish();
    ann.add(&bea_code);
    bea.add(&ann_code);

    // quarantine: even a contact's letter waits for the person.
    bea.lb.set_accept(Accept::Quarantine).unwrap();
    ann.lb
        .send(&ann.id, "Bea", "held", FORMAT_PLAIN, now())
        .unwrap();
    settle(&ann, &bea);
    assert!(bea.lb.letters(Some("inbox")).unwrap().is_empty());
    let q = bea.lb.quarantine().unwrap();
    assert_eq!(q.len(), 1);
    assert_eq!(q[0].kind, "letter");
    bea.lb.quarantine_accept(&bea.id, &q[0].id, now()).unwrap();
    assert_eq!(bea.lb.letters(Some("inbox")).unwrap()[0].body, "held");

    // nobody: nothing is picked up, and what waits is read once the person
    // lets contacts in again.
    bea.lb.set_accept(Accept::Nobody).unwrap();
    ann.lb
        .send(&ann.id, "Bea", "later", FORMAT_PLAIN, now())
        .unwrap();
    settle(&ann, &bea);
    assert_eq!(bea.lb.letters(Some("inbox")).unwrap().len(), 1);
    bea.lb.set_accept(Accept::Contacts).unwrap();
    settle(&ann, &bea);
    assert_eq!(bea.lb.letters(Some("inbox")).unwrap().len(), 2);
}

/// A recipient that knows the sender and holds its pair secret, for the
/// refusal tests that put blobs by hand.
struct Pair {
    ann: Person,
    bea: Person,
    secret: [u8; 32],
    url: String,
    _h: varsto_rendezvous::Handle,
}

fn pair_with_secret() -> Pair {
    let (url, h) = spawn();
    let ann = Person::new("Ann", &url);
    let bea = Person::new("Bea", &url);
    let ann_code = ann.publish();
    let bea_code = bea.publish();
    ann.add(&bea_code);
    bea.add(&ann_code);
    ann.lb
        .send(&ann.id, "Bea", "first", FORMAT_PLAIN, now())
        .unwrap();
    settle(&ann, &bea);
    assert_eq!(bea.lb.letters(Some("inbox")).unwrap().len(), 1);
    let hexs = craft::send_secret(&ann.lb, "Bea").unwrap().unwrap();
    let secret: [u8; 32] = hex::decode(hexs).unwrap().try_into().unwrap();
    Pair {
        ann,
        bea,
        secret,
        url,
        _h: h,
    }
}

fn body(p: &Pair, id: u8, text: &str, format: &str) -> LetterBody {
    let card = craft::contact_card(&p.ann.lb, "Bea").unwrap();
    LetterBody {
        id: [id; 16],
        sender: p.ann.id.device,
        recipient: card.devices[0].id,
        sent_utc: now(),
        format: format.into(),
        text: text.into(),
    }
}

fn put_by_hand(p: &Pair, vault_field: Id16, b: &LetterBody, tamper: Tamper) -> Result<(), String> {
    let card = craft::contact_card(&p.ann.lb, "Bea").unwrap();
    // Strictly increasing across calls: a slot rejects a put whose stamp is
    // not newer than the one it holds, so wall-clock seconds are not enough.
    static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    let ts =
        varsto_core::rendezvous::now() + SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let put = craft::letter_put(
        &p.ann.id,
        &card,
        &card.devices[0],
        &p.secret,
        b,
        vault_field,
        tamper,
        ts,
    )
    .map_err(|e| e.to_string())?;
    RvClient::new(&p.url)
        .unwrap()
        .put(&put)
        .map(|_| ())
        .map_err(|e| e.to_string())
}

#[test]
fn tampered_misaddressed_replayed_forged_and_oversize_letters_are_refused() {
    let p = pair_with_secret();
    let bea_box = p.bea.id.mailbox;
    let before = p.bea.lb.letters(Some("inbox")).unwrap().len();

    // A good one by hand is taken: the helpers write what the real sender does.
    put_by_hand(
        &p,
        bea_box,
        &body(&p, 10, "by hand", FORMAT_PLAIN),
        Tamper::None,
    )
    .unwrap();
    let rep = p.bea.cycle();
    assert_eq!(rep.letters, 1, "{rep:?}");
    assert!(rep.refused.is_empty(), "{rep:?}");

    // Tampered body: the signature covers the body hash.
    put_by_hand(
        &p,
        bea_box,
        &body(&p, 11, "tampered", FORMAT_PLAIN),
        Tamper::FlipBody,
    )
    .unwrap();
    // Wrong recipient: signed and sealed to the right device, but for
    // another mailbox.
    put_by_hand(
        &p,
        [0x77; 16],
        &body(&p, 12, "elsewhere", FORMAT_PLAIN),
        Tamper::None,
    )
    .unwrap();
    // The key id rewritten to name another device: signature and AAD break.
    put_by_hand(
        &p,
        bea_box,
        &body(&p, 13, "rewritten", FORMAT_PLAIN),
        Tamper::KeyIdTo([5; 16]),
    )
    .unwrap();
    // A classical-only signature with the Ed25519 algorithm id.
    put_by_hand(
        &p,
        bea_box,
        &body(&p, 14, "classical", FORMAT_PLAIN),
        Tamper::ClassicalSig,
    )
    .unwrap();
    // A body over the 60 KiB limit (the real sender refuses to write it).
    let big = "x".repeat(60 * 1024 + 1);
    put_by_hand(&p, bea_box, &body(&p, 15, &big, FORMAT_PLAIN), Tamper::None).unwrap();
    // A body in a format nobody writes.
    put_by_hand(
        &p,
        bea_box,
        &body(&p, 16, "odd", "application/x-evil"),
        Tamper::None,
    )
    .unwrap();
    // A letter dated a month ago (older than a letter lives).
    let mut old = body(&p, 17, "old", FORMAT_PLAIN);
    old.sent_utc = now() - 30 * 24 * 3600;
    put_by_hand(&p, bea_box, &old, Tamper::None).unwrap();
    let rep = p.bea.cycle();
    assert_eq!(rep.letters, 0, "{rep:?}");
    // Seven were put; the one that names another device in its key id is
    // not for this device and is left alone (it opens for nobody here).
    assert_eq!(rep.refused.len(), 6, "{rep:?}");
    let all = rep.refused.join("\n");
    for needle in [
        "another mailbox",
        "signature",
        "algorithm",
        "at most",
        "format",
        "older",
    ] {
        assert!(all.to_lowercase().contains(needle), "{needle} not in {all}");
    }
    assert_eq!(p.bea.lb.letters(Some("inbox")).unwrap().len(), before + 1);

    // A replay: the same letter id again, in a fresh blob (a new slot).
    let first = body(&p, 20, "once", FORMAT_PLAIN);
    put_by_hand(&p, bea_box, &first, Tamper::None).unwrap();
    assert_eq!(p.bea.cycle().letters, 1);
    p.bea.lb.delete(&hex::encode([20u8; 16])).unwrap();
    let mut again = first.clone();
    again.sent_utc += 1;
    put_by_hand(&p, bea_box, &again, Tamper::None).unwrap();
    let rep = p.bea.cycle();
    assert_eq!(rep.letters, 0, "{rep:?}");
    assert!(
        rep.refused.iter().any(|r| r.contains("replayed")),
        "{rep:?}"
    );
    assert!(p
        .bea
        .lb
        .letters(Some("inbox"))
        .unwrap()
        .iter()
        .all(|l| l.id != hex::encode([20u8; 16])));

    // The real sender refuses an oversize letter before anything is queued.
    assert!(p
        .ann
        .lb
        .send(&p.ann.id, "Bea", &big, FORMAT_PLAIN, now())
        .is_err());
    assert!(p
        .ann
        .lb
        .send(&p.ann.id, "Bea", "  ", FORMAT_PLAIN, now())
        .is_err());
    assert!(p
        .ann
        .lb
        .send(&p.ann.id, "Bea", "x", "text/evil", now())
        .is_err());
    // And the server refuses a blob over the letter slot cap.
    let card = craft::contact_card(&p.ann.lb, "Bea").unwrap();
    let _ = card;
    let owner = craft::letter_owner(&p.secret);
    let put = proto::PutSlot::sign(
        Kind::Letter,
        craft::letter_tag(&p.secret),
        [9; 16],
        &owner,
        varsto_core::rendezvous::now() + 5000,
        3600,
        vec![0; proto::LETTER_BLOB_MAX + 1],
    );
    let e = RvClient::new(&p.url).unwrap().put(&put).unwrap_err();
    assert_eq!(e.code(), Some(ErrorCode::TooLarge));
}

#[test]
fn a_stranger_cannot_fill_a_pairwise_tag_even_knowing_it() {
    let p = pair_with_secret();
    let tag = craft::letter_tag(&p.secret);
    let rv = RvClient::new(&p.url).unwrap();
    // A stranger signs with their own key: the server wants the tag to be
    // the one that hashes from that key's id.
    for n in 0..20u8 {
        let stranger = ed25519_dalek::SigningKey::from_bytes(&[n + 1; 32]);
        let put = proto::PutSlot::sign(
            Kind::Letter,
            tag,
            [n; 16],
            &stranger,
            varsto_core::rendezvous::now(),
            3600,
            vec![n; 64],
        );
        let e = rv.put(&put).unwrap_err();
        assert_eq!(e.code(), Some(ErrorCode::BadRequest), "write {n}");
    }
    let found = rv.lookup(Kind::Letter, &tag).unwrap();
    assert!(
        found.iter().all(|e| e.blob.0.len() > 64),
        "no stranger slot is there"
    );
    // The same holds for a card tag and for a tag nobody ever wrote.
    let stranger = ed25519_dalek::SigningKey::from_bytes(&[99; 32]);
    let put = proto::PutSlot::sign(
        Kind::Card,
        [3; 16],
        proto::PAIR_SLOT,
        &stranger,
        varsto_core::rendezvous::now(),
        3600,
        vec![1; 64],
    );
    assert_eq!(
        rv.put(&put).unwrap_err().code(),
        Some(ErrorCode::BadRequest)
    );
    // The owner can write the tag of its key: the slot is its own.
    let owner = craft::letter_owner(&p.secret);
    let put = proto::PutSlot::sign(
        Kind::Letter,
        tag,
        [200; 16],
        &owner,
        varsto_core::rendezvous::now(),
        3600,
        vec![7; 64],
    );
    rv.put(&put).unwrap();
    // A different key cannot take over that slot either.
    let put = proto::PutSlot::sign(
        Kind::Letter,
        tag,
        [200; 16],
        &stranger,
        varsto_core::rendezvous::now() + 5,
        3600,
        vec![8; 64],
    );
    assert!(rv.put(&put).is_err());
    // The recipient reads the junk slot and refuses it without trouble.
    let rep = p.bea.cycle();
    assert_eq!(rep.letters, 0);
}

#[test]
fn delivery_survives_a_server_restart_and_stops_after_the_receipt() {
    let (url, _udp, h) = Server::spawn_for_tests();
    let addr = h.http;
    let ann = Person::new("Ann", &url);
    let bea = Person::new("Bea", &url);
    let ann_code = ann.publish();
    let bea_code = bea.publish();
    ann.add(&bea_code);
    bea.add(&ann_code);
    ann.lb
        .send(&ann.id, "Bea", "before the restart", FORMAT_PLAIN, now())
        .unwrap();
    // The letter is put once, then the server loses everything.
    let t0 = now();
    let rep = ann.lb.cycle(&ann.id, t0, false);
    assert!(rep.put >= 2, "{rep:?}");
    h.stop();
    let (_u, _udp, h2) = Server::spawn_for_tests_with(|c| c.listen = addr);
    assert_eq!(h2.http, addr);
    // Nothing is there to read.
    assert_eq!(bea.cycle().letters, 0);
    assert!(bea.lb.letters(Some("inbox")).unwrap().is_empty());
    // Not due yet: nothing is put again an hour later ...
    let rep = ann.lb.cycle(&ann.id, t0 + 3600, false);
    assert_eq!(rep.put, 0, "{rep:?}");
    // ... but after six hours the sender puts it again, and it arrives.
    let rep = ann.lb.cycle(&ann.id, t0 + 6 * 3600 + 5, false);
    assert!(rep.put >= 2, "{rep:?}");
    bea.cycle();
    bea.cycle();
    let inbox = bea.lb.letters(Some("inbox")).unwrap();
    assert_eq!(inbox.len(), 1);
    assert_eq!(inbox[0].body, "before the restart");
    // The receipt arrives, and the sender stops putting it again.
    let rep = ann.lb.cycle(&ann.id, t0 + 6 * 3600 + 20, false);
    assert_eq!(rep.delivered, 1, "{rep:?}");
    assert_eq!(ann.lb.letters(Some("sent")).unwrap()[0].status, "delivered");
    let rep = ann.lb.cycle(&ann.id, t0 + 13 * 3600, false);
    assert_eq!(rep.put, 0, "{rep:?}");
    drop(h2);
}

#[test]
fn a_letter_for_a_contact_that_never_answers_expires_after_seven_days() {
    let (url, _h) = spawn();
    let ann = Person::new("Ann", &url);
    let bea = Person::new("Bea", &url);
    let bea_code = bea.publish();
    ann.publish();
    ann.add(&bea_code);
    ann.lb
        .send(&ann.id, "Bea", "into the void", FORMAT_PLAIN, now())
        .unwrap();
    let t0 = now();
    assert!(ann.lb.cycle(&ann.id, t0, false).put >= 2);
    let rep = ann.lb.cycle(&ann.id, t0 + 8 * 24 * 3600, false);
    assert_eq!(rep.put, 0, "{rep:?}");
    assert_eq!(ann.lb.letters(Some("sent")).unwrap()[0].status, "expired");
}

#[test]
fn a_formatted_letter_is_sanitised_by_the_receiver_not_trusted() {
    let p = pair_with_secret();
    let nasty = "<p onclick=\"x()\">Hi <b>there</b></p><script>alert(1)</script>\
                 <img src=\"https://tracker.example/p.gif\">\
                 <a href=\"javascript:alert(1)\">bad</a> <a href=\"https://example.org/\">ok</a>";
    put_by_hand(
        &p,
        p.bea.id.mailbox,
        &body(&p, 30, nasty, FORMAT_RICH),
        Tamper::None,
    )
    .unwrap();
    assert_eq!(p.bea.cycle().letters, 1);
    let l = p
        .bea
        .lb
        .letters(Some("inbox"))
        .unwrap()
        .into_iter()
        .find(|l| l.id == hex::encode([30u8; 16]))
        .unwrap();
    assert_eq!(l.format, FORMAT_RICH);
    for bad in ["script", "onclick", "javascript", "img", "tracker"] {
        assert!(!l.body.contains(bad), "{bad} in {}", l.body);
    }
    assert!(l.body.contains("<b>there</b>"));
    assert!(l.body.contains("https://example.org/"));
    assert!(l.text.starts_with("Hi there"));
    assert!(!l.text.contains('<'));

    // The real sender sanitises too, and a plain letter stays as written.
    p.ann
        .lb
        .send(
            &p.ann.id,
            "Bea",
            "<p>from <i>ann</i><script>x</script></p>",
            FORMAT_RICH,
            now(),
        )
        .unwrap();
    p.ann
        .lb
        .send(
            &p.ann.id,
            "Bea",
            "1 < 2 <b>not bold</b>",
            FORMAT_PLAIN,
            now(),
        )
        .unwrap();
    settle(&p.ann, &p.bea);
    let inbox = p.bea.lb.letters(Some("inbox")).unwrap();
    let rich = inbox.iter().find(|l| l.body.contains("from")).unwrap();
    assert_eq!(rich.body, "<p>from <i>ann</i></p>");
    let plain = inbox.iter().find(|l| l.body.contains("not bold")).unwrap();
    assert_eq!(plain.body, "1 < 2 <b>not bold</b>");
    assert_eq!(plain.format, FORMAT_PLAIN);
}

#[test]
fn a_card_that_changes_waits_for_the_person_unless_a_known_key_signed_it() {
    let (url, _h) = spawn();
    let mut ann = Person::new("Ann", &url);
    let bea = Person::new("Bea", &url);
    let ann_code = ann.publish();
    bea.publish();
    bea.add(&ann_code);
    // Ann renames herself: same key, new card, newer serial: taken at the
    // next refresh without asking.
    ann.id.name = "Anna".into();
    let code2 = ann.code();
    assert_ne!(code2, ann_code);
    ann.cycle();
    bea.lb.cycle(&bea.id, now() + 2 * 24 * 3600, true);
    let c = &bea.lb.contacts().unwrap()[0];
    assert_eq!(c.card_changed, None);
    // The device rotates its keys (same device id, new K6 and K8): the new
    // card is signed by a key nobody vouched for, so it waits for the
    // person, who compares the new six words.
    let fresh = Identity::generate("x", &url);
    ann.id.signing = fresh.signing;
    ann.id.kem = fresh.kem;
    let mut dev = fresh.devices[0].clone();
    dev.id = ann.id.device;
    ann.id.devices = vec![dev];
    let new_words = ann.lb.card(&ann.id, now()).unwrap().words;
    ann.cycle();
    bea.lb.cycle(&bea.id, now() + 4 * 24 * 3600, true);
    let c = &bea.lb.contacts().unwrap()[0];
    assert_eq!(c.card_changed.as_deref(), Some(new_words.as_str()));
    assert_ne!(c.words, new_words, "the card kept is still the old one");
    // Nothing sent to her goes to the unseen key: the kept card is used
    // until the person agrees.
    assert!(bea.lb.verify_contact("Ann", Some("wrong"), false).is_err());
    let v = bea
        .lb
        .verify_contact("Ann", Some(&new_words), false)
        .unwrap();
    assert_eq!(v.state, "verified");
    assert_eq!(v.card_changed, None);
    assert_eq!(v.words, new_words);
}

fn state_json(p: &Person) -> serde_json::Value {
    let raw = std::fs::read(p._dir.path().join("state/letterbox.json")).unwrap();
    serde_json::from_slice(&raw).unwrap()
}

#[test]
fn a_peer_slot_on_an_intro_tag_does_not_stop_intros() {
    let (url, _h) = spawn();
    let target = Person::new("Target", &url);
    let code = target.publish();
    // The squatter writes a peer slot under the target's public intro tag.
    let tag = varsto_core::letterbox::intro_tag(&target.id.mailbox);
    let squatter = ed25519_dalek::SigningKey::from_bytes(&[7; 32]);
    let rv = RvClient::new(&url).unwrap();
    rv.put(&proto::PutSlot::sign(
        Kind::Peer,
        tag,
        [1; 16],
        &squatter,
        varsto_core::rendezvous::now(),
        3600,
        vec![1; 32],
    ))
    .unwrap();
    let s = Person::new("Sender", &url);
    s.publish();
    s.add(&code);
    s.lb.send(&s.id, "Target", "hello", FORMAT_PLAIN, now())
        .unwrap();
    let rep = s.cycle();
    assert!(rep.errors.is_empty() && rep.put_failed == 0, "{rep:?}");
    target.cycle();
    assert_eq!(target.lb.quarantine().unwrap().len(), 1);
}

#[test]
fn a_kept_intro_survives_a_flood_of_fresh_keys() {
    let (url, _h) = spawn();
    let target = Person::new("Target", &url);
    let code = target.publish();
    let mut kept = String::new();
    for i in 0..QUARANTINE_MAX + 5 {
        let s = Person::new(&format!("Stranger {i}"), &url);
        s.publish();
        s.add(&code);
        s.lb.send(&s.id, "Target", &format!("note {i}"), FORMAT_PLAIN, now())
            .unwrap();
        s.cycle();
        target.cycle();
        if i == 0 {
            let q = target.lb.quarantine().unwrap();
            kept = q[0].id.clone();
            target.lb.quarantine_keep(&kept, true).unwrap();
        }
    }
    let q = target.lb.quarantine().unwrap();
    assert_eq!(q.len(), QUARANTINE_MAX);
    assert!(
        q.iter().any(|e| e.id == kept && e.kept),
        "the kept one stays"
    );
    // The names are what the senders wrote about themselves.
    assert!(q.iter().all(|e| e.kind == "intro"));
}

#[test]
fn refused_junk_is_remembered_in_a_bounded_list_not_as_seen_and_a_refused_card_keeps_the_tag() {
    let (url, _h) = spawn();
    let target = Person::new("Target", &url);
    target.publish();
    let tag = varsto_core::letterbox::intro_tag(&target.id.mailbox);
    let rv = RvClient::new(&url).unwrap();
    for n in 0..30u8 {
        let k = ed25519_dalek::SigningKey::from_bytes(&[n + 1; 32]);
        rv.put(&proto::PutSlot::sign(
            Kind::LetterIntro,
            tag,
            [n; 16],
            &k,
            varsto_core::rendezvous::now(),
            3600,
            vec![n; 200],
        ))
        .unwrap();
    }
    let rep = target.cycle();
    assert_eq!(rep.quarantined, 0);
    let st = state_json(&target);
    assert_eq!(st["seen"].as_object().map_or(0, |m| m.len()), 0, "{st}");
    assert_eq!(st["invalid"].as_array().unwrap().len(), 30);
    target.cycle();
    assert_eq!(state_json(&target)["invalid"].as_array().unwrap().len(), 30);

    // A second card claiming a contact's mailbox is refused and does not
    // move where the contact's own card is fetched from.
    let ann = Person::new("Ann", &url);
    let ann_code = ann.publish();
    target.add(&ann_code);
    let tag_before = state_json(&target)["contacts"][0]["tag"].clone();
    let mut imp = Person::new("Imposter", &url);
    imp.id.mailbox = ann.id.mailbox;
    let imp_code = imp.publish();
    target.add(&imp_code);
    let c = &target.lb.contacts().unwrap()[0];
    assert!(c.card_changed.is_some(), "waits for the person");
    assert_eq!(state_json(&target)["contacts"][0]["tag"], tag_before);
}

#[test]
fn an_intro_under_a_card_tag_neither_hides_the_card_nor_slips_another_in() {
    use varsto_core::contacts::{Card, ShortCode};
    let (url, _h) = spawn();
    let target = Person::new("Target", &url);
    let code = target.publish();
    let friend = Person::new("Friend", &url);
    friend.publish();
    friend.add(&code);
    // The attacker holds the code, so it knows the card's tag, and the
    // seal of a card slot is derived from the tag. It makes a card of its
    // own for the target's mailbox, with a newer serial, sealed as the
    // real one would be ...
    let tag = ShortCode::parse(&code).unwrap().tag;
    let evil = Identity::generate("Target", &url);
    let forged = Card::new(
        "Target",
        &url,
        target.id.mailbox,
        1_000,
        now(),
        evil.devices.clone(),
        evil.device,
        &evil.signing,
    )
    .unwrap();
    let blob = forged.seal(&tag).unwrap();
    assert!(blob.len() <= proto::INTRO_BLOB_MAX);
    let rv = RvClient::new(&url).unwrap();
    let key = ed25519_dalek::SigningKey::from_bytes(&[7; 32]);
    // ... and cannot write it as a card (the tag is bound to the owner),
    let as_card = proto::PutSlot::sign(
        Kind::Card,
        tag,
        proto::PAIR_SLOT,
        &key,
        varsto_core::rendezvous::now(),
        3600,
        blob.clone(),
    );
    assert_eq!(
        rv.put(&as_card).unwrap_err().code(),
        Some(ErrorCode::BadRequest)
    );
    // but may write anything as an intro under any tag, this one too.
    rv.put(&proto::PutSlot::sign(
        Kind::LetterIntro,
        tag,
        proto::PAIR_SLOT,
        &key,
        varsto_core::rendezvous::now(),
        3600,
        blob,
    ))
    .unwrap();
    // The card is still what a lookup of the card answers: someone new
    // adds the target with the code,
    let newcomer = Person::new("Newcomer", &url);
    newcomer.publish();
    newcomer.add(&code);
    let slots = rv.lookup(Kind::Card, &tag).unwrap();
    assert_eq!(slots.len(), 1);
    let real = Card::open(&tag, &slots[0].blob.0).unwrap();
    assert_eq!(real.devices[0].sign_pub, target.id.devices[0].sign_pub);
    // and a friend's daily refresh sees no "changed card" to confirm.
    let rep = friend.lb.cycle(&friend.id, now() + 2 * 24 * 3600, true);
    assert!(rep.errors.is_empty(), "{rep:?}");
    let c = &friend.lb.contacts().unwrap()[0];
    assert_eq!(c.card_changed, None);
    // The attacker cannot take the card away either.
    let del = proto::DeleteSlot::sign(
        Kind::Card,
        tag,
        proto::PAIR_SLOT,
        &key,
        varsto_core::rendezvous::now(),
    );
    assert_eq!(
        rv.delete(&del).unwrap_err().code(),
        Some(ErrorCode::NotOwner)
    );
    assert_eq!(rv.lookup(Kind::Card, &tag).unwrap().len(), 1);
    // Letters still go both ways.
    friend
        .lb
        .send(&friend.id, "Target", "still here?", FORMAT_PLAIN, now())
        .unwrap();
    settle(&friend, &target);
    assert_eq!(target.lb.quarantine().unwrap().len(), 1);
}

#[test]
fn the_seen_set_and_a_contacts_pair_secrets_are_bounded() {
    use varsto_core::letterbox::{RECV_MAX, SEEN_OTHER_MAX};
    let (url, _h) = spawn();
    let ann = Person::new("Ann", &url);
    let bea = Person::new("Bea", &url);
    let ann_code = ann.publish();
    let bea_code = bea.publish();
    ann.add(&bea_code);
    bea.add(&ann_code);
    ann.lb
        .send(&ann.id, "Bea", "one", FORMAT_PLAIN, now())
        .unwrap();
    settle(&ann, &bea);
    // Grow the state by hand past the caps (as a flood over days would),
    // then run a cycle: it comes back to the caps, oldest first.
    let path = bea._dir.path().join("state/letterbox.json");
    let mut st: serde_json::Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    let seen = st["seen"].as_object_mut().unwrap();
    let real: Vec<String> = seen.keys().cloned().collect();
    assert!(real.iter().any(|k| k.starts_with("L:")));
    for i in 0..(SEEN_OTHER_MAX + 500) {
        seen.insert(format!("B:{i:032x}"), serde_json::json!(now() - 100_000));
    }
    let recv = st["contacts"][0]["recv"].as_array_mut().unwrap();
    let newest = recv.last().unwrap().clone();
    for i in 0..(3 * RECV_MAX) {
        recv.insert(0, serde_json::json!(format!("{i:064x}")));
    }
    std::fs::write(&path, serde_json::to_vec(&st).unwrap()).unwrap();
    bea.cycle();
    let st = state_json(&bea);
    let seen = st["seen"].as_object().unwrap();
    assert_eq!(
        seen.keys().filter(|k| !k.starts_with("L:")).count(),
        SEEN_OTHER_MAX
    );
    for k in real {
        assert!(
            seen.contains_key(&k),
            "a recent or letter key was dropped: {k}"
        );
    }
    // A contact's pair secrets: the newest few are kept.
    let recv = st["contacts"][0]["recv"].as_array().unwrap();
    assert_eq!(recv.len(), RECV_MAX);
    assert_eq!(recv.last(), Some(&newest));
    // Letters under the newest secret still arrive.
    ann.lb
        .send(&ann.id, "Bea", "two", FORMAT_PLAIN, now())
        .unwrap();
    settle(&ann, &bea);
    assert_eq!(bea.lb.letters(Some("inbox")).unwrap().len(), 2);
}

#[test]
fn a_full_or_busy_server_is_reported_and_tried_again_with_growing_waits() {
    // A server whose card memory holds no card at all.
    let (url, _udp, h) = Server::spawn_for_tests_with(|c| c.max_card_bytes = 1);
    let addr = h.http;
    let ann = Person::new("Ann", &url);
    let t0 = now();
    let rep = ann.lb.cycle(&ann.id, t0, false);
    assert!(rep.errors.iter().any(|e| e.starts_with("card:")), "{rep:?}");
    let card = ann.lb.card(&ann.id, t0).unwrap();
    assert!(!card.published);
    assert_eq!(card.last_error, "full");
    assert_eq!(card.next_try_utc, t0 + 180);
    // Not asked again before its time...
    let rep = ann.lb.cycle(&ann.id, t0 + 60, false);
    assert!(
        !rep.errors.iter().any(|e| e.starts_with("card:")),
        "{rep:?}"
    );
    // ...and each failure doubles the wait, up to an hour.
    let mut t = t0;
    for wait in [180, 360, 720, 1440, 2880, 3600, 3600] {
        assert_eq!(ann.lb.card(&ann.id, t).unwrap().next_try_utc, t + wait);
        t += wait;
        let rep = ann.lb.cycle(&ann.id, t, false);
        assert!(rep.errors.iter().any(|e| e.starts_with("card:")), "{rep:?}");
    }
    // The person can ask at once (`sync --force`).
    let rep = ann.lb.cycle(&ann.id, t + 1, true);
    assert!(rep.errors.iter().any(|e| e.starts_with("card:")), "{rep:?}");
    // The server has room again: the next try goes through and the note
    // is gone.
    h.stop();
    let (_u, _udp, h) = Server::spawn_for_tests_with(|c| {
        c.listen = addr;
        c.max_letter_bytes = 1;
    });
    let t = t + 2 * 3600;
    ann.lb.cycle(&ann.id, t, false);
    let card = ann.lb.card(&ann.id, t).unwrap();
    assert!(card.published);
    assert_eq!((card.last_error.as_str(), card.next_try_utc), ("", 0));

    // No room for letters: the queued letter and the intro say why.
    let bea = Person::new("Bea", &url);
    let bea_code = bea.code();
    bea.lb.cycle(&bea.id, t, false);
    ann.add(&bea_code);
    bea.add(&ann.code());
    ann.lb
        .send(&ann.id, "Bea", "is there room?", FORMAT_PLAIN, t)
        .unwrap();
    let rep = ann.lb.cycle(&ann.id, t, false);
    assert!(rep.put_failed >= 2, "{rep:?}");
    let sent = &ann.lb.letters(Some("sent")).unwrap()[0];
    assert_eq!(sent.status, "queued");
    assert_eq!(sent.last_error, "full");
    assert_eq!(sent.next_try_utc, t + 180);
    let c = &ann.lb.contacts().unwrap()[0];
    assert_eq!(
        (c.intro.as_str(), c.intro_error.as_str()),
        ("pending", "full")
    );
    assert_eq!(c.intro_next_try_utc, t + 180);
    let rep = ann.lb.cycle(&ann.id, t + 100, false);
    assert_eq!((rep.put, rep.put_failed), (0, 0), "{rep:?}");
    // Room again: it is delivered and the note is gone.
    h.stop();
    let (_u, _udp, h) = Server::spawn_for_tests_with(|c| c.listen = addr);
    let t = t + 200;
    bea.lb.cycle(&bea.id, t, true);
    ann.lb.cycle(&ann.id, t, false);
    let sent = &ann.lb.letters(Some("sent")).unwrap()[0];
    assert_eq!((sent.last_error.as_str(), sent.next_try_utc), ("", 0));
    for _ in 0..3 {
        bea.lb.cycle(&bea.id, t, false);
        ann.lb.cycle(&ann.id, t, false);
    }
    assert_eq!(ann.lb.letters(Some("sent")).unwrap()[0].status, "delivered");
    assert!(ann.lb.contacts().unwrap()[0].intro_error.is_empty());
    h.stop();

    // A server that asks to slow down (429) is named as such.
    let (url, _udp, h) = Server::spawn_for_tests_with(|c| c.rates.put_per_ip = 1);
    let cy = Person::new("Cy", &url);
    let t0 = now();
    cy.lb.cycle(&cy.id, t0, false);
    assert!(cy.lb.card(&cy.id, t0).unwrap().published);
    cy.lb.cycle(&cy.id, t0 + 1, true);
    let card = cy.lb.card(&cy.id, t0 + 1).unwrap();
    assert!(card.published, "the card that is there stays there");
    assert_eq!(card.last_error, "rate_limited");
    assert_eq!(card.next_try_utc, t0 + 1 + 180);
    h.stop();
}

#[test]
fn a_server_that_is_not_reached_is_asked_once_a_cycle() {
    let (url, _udp, h) = Server::spawn_for_tests();
    let ann = Person::new("Ann", &url);
    let bea = Person::new("Bea", &url);
    let ann_code = ann.publish();
    let bea_code = bea.publish();
    ann.add(&bea_code);
    bea.add(&ann_code);
    settle(&ann, &bea);
    // The server goes away; three letters wait.
    h.stop();
    let t = now();
    for text in ["one", "two", "three"] {
        ann.lb.send(&ann.id, "Bea", text, FORMAT_PLAIN, t).unwrap();
    }
    let started = std::time::Instant::now();
    let rep = ann.lb.cycle(&ann.id, t, false);
    // One request found out; nothing else was sent there, puts or
    // lookups, and every letter is noted as not sent.
    let skipped = rep
        .errors
        .iter()
        .filter(|e| e.ends_with("was not reached"))
        .count();
    assert_eq!(rep.put, 0, "{rep:?}");
    assert!(rep.put_failed >= 3, "{rep:?}");
    assert_eq!(skipped, rep.put_failed - 1, "{rep:?}");
    assert_eq!(rep.errors.len(), rep.put_failed, "{rep:?}");
    assert!(!rep.late);
    assert!(started.elapsed() < std::time::Duration::from_secs(20));
    let sent = ann.lb.letters(Some("sent")).unwrap();
    let queued: Vec<_> = sent.iter().filter(|l| l.status == "queued").collect();
    assert_eq!(queued.len(), 3, "{sent:?}");
    for l in queued {
        assert_eq!(l.last_error, "unreachable");
        // Not reached is no refusal: the wait does not grow.
        assert_eq!(l.next_try_utc, t + 180);
    }
}

/// A server that takes a request, sends the head of an answer and then
/// nothing more, or with `trickle` a byte of the body every second for
/// as long as anyone listens. Counts the requests it got.
fn stalling_server(
    addr: std::net::SocketAddr,
    trickle: bool,
) -> std::sync::Arc<std::sync::atomic::AtomicUsize> {
    use std::io::{Read, Write};
    let n = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let seen = n.clone();
    let l = (0..50)
        .find_map(|_| {
            std::net::TcpListener::bind(addr).ok().or_else(|| {
                std::thread::sleep(std::time::Duration::from_millis(100));
                None
            })
        })
        .expect("the address is free again");
    std::thread::spawn(move || {
        let mut kept = Vec::new();
        for s in l.incoming() {
            let Ok(mut s) = s else { continue };
            seen.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let mut buf = [0u8; 4096];
            let _ = s.read(&mut buf);
            let _ = s.write_all(
                b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 4096\r\n\r\n{",
            );
            let _ = s.flush();
            if trickle {
                std::thread::spawn(move || {
                    for _ in 0..120 {
                        std::thread::sleep(std::time::Duration::from_secs(1));
                        if s.write_all(b" ").and_then(|_| s.flush()).is_err() {
                            break;
                        }
                    }
                });
            } else {
                kept.push(s);
            }
        }
    });
    n
}

#[test]
fn a_server_that_stalls_in_its_answers_costs_one_timeout_and_holds_up_nothing_else() {
    use std::sync::atomic::Ordering;
    // Ann and Bea on one server, Hos on another.
    let (url, _udp, h) = Server::spawn_for_tests();
    let (url2, _udp2, h2) = Server::spawn_for_tests();
    let addr2 = h2.http;
    let ann = Person::new("Ann", &url);
    let bea = Person::new("Bea", &url);
    let hos = Person::new("Hos", &url2);
    let (ann_code, bea_code, hos_code) = (ann.publish(), bea.publish(), hos.publish());
    ann.add(&bea_code);
    ann.add(&hos_code);
    bea.add(&ann_code);
    hos.add(&ann_code);
    settle(&ann, &bea);
    // A letter to Hos is put while the server still answers; Hos does not
    // read it, so its receipt is looked for from now on.
    ann.lb
        .send(&ann.id, "Hos", "early", FORMAT_PLAIN, now())
        .unwrap();
    let rep = ann.cycle();
    assert!(rep.put >= 2 && rep.errors.is_empty(), "{rep:?}");
    // Hos's server is replaced by one that begins every answer and never
    // ends it.
    h2.stop();
    let asked = stalling_server(addr2, false);
    // Two letters to Hos wait, older than the one to Bea; the card is due
    // again too (six hours later).
    let t = now() + 6 * 3600 + 60;
    for text in ["first", "second"] {
        ann.lb.send(&ann.id, "Hos", text, FORMAT_PLAIN, t).unwrap();
    }
    ann.lb
        .send(&ann.id, "Bea", "for Bea", FORMAT_PLAIN, t)
        .unwrap();
    let card_put = |p: &Person| state_json(p)["own"]["last_put"].as_i64().unwrap();
    let before = card_put(&ann);
    assert!(before > 0 && before < t - 6 * 3600);
    let started = std::time::Instant::now();
    let rep = ann.lb.cycle(&ann.id, t, false);
    let took = started.elapsed();
    // One request to the stalling server in the whole cycle: one timeout,
    // not one for each put and lookup there.
    assert_eq!(asked.load(Ordering::SeqCst), 1, "{rep:?}");
    assert!(took < std::time::Duration::from_secs(25), "{took:?}");
    assert!(!rep.late, "{rep:?}");
    // The own card was renewed and the letter to Bea went out in this
    // same cycle.
    assert!(
        !rep.errors.iter().any(|e| e.starts_with("card:")),
        "{rep:?}"
    );
    let card = ann.lb.card(&ann.id, t).unwrap();
    assert!(card.published && card.last_error.is_empty());
    assert_eq!(card_put(&ann), t, "the card was put again in this cycle");
    assert!(rep.put >= 1, "{rep:?}");
    bea.lb.cycle(&bea.id, t, false);
    bea.lb.cycle(&bea.id, t, false);
    let inbox = bea.lb.letters(Some("inbox")).unwrap();
    assert!(inbox.iter().any(|l| l.body == "for Bea"), "{inbox:?}");
    // The letters to Hos say why they wait: exactly one put was tried
    // and had a broken answer; the others were not sent at all.
    let sent = ann.lb.letters(Some("sent")).unwrap();
    let to_hos: Vec<_> = sent.iter().filter(|l| l.body != "for Bea").collect();
    assert_eq!(to_hos.len(), 3);
    let broken = to_hos
        .iter()
        .filter(|l| l.last_error == "broken_answer")
        .count();
    let not_sent = to_hos
        .iter()
        .filter(|l| l.last_error == "unreachable")
        .count();
    // (The one put that was tried is a letter's or that of the intro
    // to Hos, which is not confirmed yet and goes out with them.)
    let contacts = ann.lb.contacts().unwrap();
    let hos_view = contacts.iter().find(|c| c.name == "Hos").unwrap();
    let intro_broken = usize::from(hos_view.intro_error == "broken_answer");
    assert_eq!(broken + intro_broken, 1, "{to_hos:?} {hos_view:?}");
    assert_eq!(broken + not_sent, 3, "{to_hos:?}");
    assert!(to_hos.iter().all(|l| l.next_try_utc == t + 180));

    // A little later no put there is due, but the receipt of the early
    // letter is looked for and that lookup stalls: again one request,
    // and what is on the own server is still read. Bea writes back.
    bea.lb
        .send(&bea.id, "Ann", "from Bea", FORMAT_PLAIN, t)
        .unwrap();
    bea.lb.cycle(&bea.id, t, false);
    let t2 = t + 100;
    let n0 = asked.load(Ordering::SeqCst);
    let started = std::time::Instant::now();
    let rep = ann.lb.cycle(&ann.id, t2, false);
    assert_eq!(asked.load(Ordering::SeqCst), n0 + 1, "{rep:?}");
    assert!(started.elapsed() < std::time::Duration::from_secs(25));
    let inbox = ann.lb.letters(Some("inbox")).unwrap();
    assert!(inbox.iter().any(|l| l.body == "from Bea"), "{rep:?}");
    h.stop();
}

#[test]
fn a_server_whose_answers_trickle_in_is_left_alone_after_two_lookups() {
    use std::sync::atomic::Ordering;
    let (url, _udp, h) = Server::spawn_for_tests();
    let (url2, _udp2, h2) = Server::spawn_for_tests();
    let addr2 = h2.http;
    let ann = Person::new("Ann", &url);
    let hos = Person::new("Hos", &url2);
    let (ann_code, hos_code) = (ann.publish(), hos.publish());
    ann.add(&hos_code);
    hos.add(&ann_code);
    // Four letters to Hos are put; Hos does not read them, so four
    // receipts are looked for at Hos's server from now on.
    let t = now();
    for text in ["one", "two", "three", "four"] {
        ann.lb.send(&ann.id, "Hos", text, FORMAT_PLAIN, t).unwrap();
    }
    let rep = ann.lb.cycle(&ann.id, t, false);
    assert!(rep.put >= 4 && rep.errors.is_empty(), "{rep:?}");
    // The server is replaced by one that answers every request with a
    // byte a second: never silent for long, never done.
    h2.stop();
    let asked = stalling_server(addr2, true);
    let started = std::time::Instant::now();
    let rep = ann.lb.cycle(&ann.id, t + 100, false);
    let took = started.elapsed();
    // Two lookups ran into the time limit of a request; after the second
    // the server was left alone, though more of its tags were due.
    assert_eq!(asked.load(Ordering::SeqCst), 2, "{rep:?}");
    assert!(took < std::time::Duration::from_secs(45), "{took:?}");
    assert!(
        rep.errors
            .iter()
            .any(|e| e.contains("too slow") && e.contains("nothing more is sent there")),
        "{rep:?}"
    );
    assert!(!rep.late, "{rep:?}");
    h.stop();
}

#[test]
fn a_cycle_stays_inside_the_lookup_budget_of_a_real_server() {
    // The limits a public server runs with: an address holds four lookups
    // at a time and gets two a second back.
    let (url, _udp, h) = Server::spawn_for_tests_with(|c| {
        c.rates = varsto_rendezvous::limits::RateConfig::default();
        c.rates.put_per_ip = 0;
        c.rates.put_per_tag = 0;
    });
    let ann = Person::new("Ann", &url);
    let bea = Person::new("Bea", &url);
    let ann_code = ann.publish();
    let bea_code = bea.publish();
    ann.add(&bea_code);
    bea.add(&ann_code);
    for n in 0..3 {
        ann.lb
            .send(&ann.id, "Bea", &format!("letter {n}"), FORMAT_PLAIN, now())
            .unwrap();
    }
    // Each cycle here asks for more than four tags; the client waits
    // where the server tells it to instead of losing lookups.
    for _ in 0..2 {
        let rep = ann.cycle();
        assert!(
            !rep.errors
                .iter()
                .any(|e| e.contains("rate_limited") || e.contains("slow down")),
            "{rep:?}"
        );
        let rep = bea.cycle();
        assert!(
            !rep.errors
                .iter()
                .any(|e| e.contains("rate_limited") || e.contains("slow down")),
            "{rep:?}"
        );
    }
    // The server did tell them to slow down: the cycles asked for more
    // than an address may at once.
    assert!(h.shared.health().rate_limited > 0);
    assert_eq!(bea.lb.letters(Some("inbox")).unwrap().len(), 3);
    assert!(ann
        .lb
        .letters(Some("sent"))
        .unwrap()
        .iter()
        .all(|l| l.status == "delivered"));
    h.stop();
}
