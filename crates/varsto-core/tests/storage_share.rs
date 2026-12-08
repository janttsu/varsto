// SPDX-License-Identifier: AGPL-3.0-only
//! Giving a storage to another device (`varsto_core::storage_share`, spec
//! section 95): two or three devices of one vault in one process, a vault
//! storage in a directory that all of them reach, and an S3 bucket on a
//! local `rclone serve s3` that only `home-server` has set up. Skipped when
//! rclone cannot serve S3.
//!
//! The tests run one at a time: they share the process-wide test clock and
//! the loopback switch.

mod common;

use common::s3server::{self, S3Server, SECRET};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};
use varsto_core::engine::{allow_loopback_shares_for_tests, storage_share_clock_skew_for_tests};
use varsto_core::events::{self, Since};
use varsto_core::org::OrgRequest;
use varsto_core::storage::StorageSpec;
use varsto_core::storage_share::ShareRequestView;
use varsto_core::Engine;

const PASS: &str = "correct horse battery staple";
const WRONG_WORDS: &str = "maple orbit cedar tunnel velvet harbor";

static LOCK: Mutex<()> = Mutex::new(());

struct World {
    _guard: MutexGuard<'static, ()>,
    _tmp: tempfile::TempDir,
    root: PathBuf,
    _server: S3Server,
    key: String,
    meta: StorageSpec,
    /// The device that has the bucket.
    a: Engine,
}

impl Drop for World {
    fn drop(&mut self) {
        allow_loopback_shares_for_tests(false);
        storage_share_clock_skew_for_tests(0);
    }
}

/// The second bucket of the world's server, as a storage named `extra`.
fn w_server_spec(w: &World) -> StorageSpec {
    w._server.spec("extra", "bucket2")
}

fn lock() -> MutexGuard<'static, ()> {
    LOCK.lock().unwrap_or_else(|e| e.into_inner())
}

fn world() -> Option<World> {
    let guard = lock();
    if !s3server::available() {
        // On the Linux CI job (which installs rclone and fails if it cannot) a
        // missing rclone must not turn these tests into silent passes.
        if std::env::var_os("CI").is_some() && cfg!(target_os = "linux") {
            panic!("rclone missing: 1.65+ with `serve s3` is required on CI");
        }
        eprintln!("rclone 1.65+ with `serve s3` not installed; skipping");
        return None;
    }
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().to_path_buf();
    fs::create_dir_all(root.join("s3/bucket1")).unwrap();
    fs::create_dir_all(root.join("s3/bucket2")).unwrap();
    let server = S3Server::start(&root.join("s3"));
    let meta = StorageSpec::LocalDir {
        name: "meta".into(),
        path: root.join("meta"),
        cold: false,
        carrier: false,
        place: String::new(),
        min_free: None,
    };
    allow_loopback_shares_for_tests(true);
    storage_share_clock_skew_for_tests(0);
    let (mut a, key) = Engine::init(&root.join("a-home"), "home-server", PASS).unwrap();
    a.add_storage(meta.clone()).unwrap();
    a.add_storage_with_secret(server.spec("box", "bucket1"), Some(SECRET.into()))
        .unwrap();
    Some(World {
        _guard: guard,
        _tmp: tmp,
        root,
        _server: server,
        key,
        meta,
        a,
    })
}

impl World {
    /// A device that joined through the vault's directory storage only.
    fn join(&mut self, name: &str) -> Engine {
        let mut e = common::join_approved(
            &self.root.join(format!("{name}-home")),
            name,
            PASS,
            &self.key,
            self.meta.clone(),
            &mut self.a,
        );
        e.sync(None).unwrap();
        self.a.sync(None).unwrap();
        e
    }

    fn grant_objects(&self) -> Vec<PathBuf> {
        files_under(&self.root.join("meta/vault/storage-grants"))
    }
}

fn files_under(dir: &Path) -> Vec<PathBuf> {
    walkdir::WalkDir::new(dir)
        .into_iter()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_type().is_file())
        .map(|e| e.into_path())
        .collect()
}

fn has_storage(e: &Engine, name: &str) -> bool {
    e.storages().iter().any(|s| s.name() == name)
}

fn incoming(e: &mut Engine) -> Vec<ShareRequestView> {
    e.storage_share_overview(false)
        .unwrap()
        .requests
        .into_iter()
        .filter(|r| r.direction == "incoming")
        .collect()
}

/// No file of the device directories or the vault storage holds the secret
/// in clear (it rests only in `secrets.enc`, sealed).
fn assert_no_plain_secret(roots: &[&Path]) {
    for root in roots {
        for f in files_under(root) {
            let bytes = fs::read(&f).unwrap_or_default();
            assert!(
                !bytes.windows(SECRET.len()).any(|w| w == SECRET.as_bytes()),
                "{} holds the secret in clear",
                f.display()
            );
        }
    }
}

#[test]
fn the_phone_asks_and_the_server_approves_by_confirming_the_words() {
    let Some(mut w) = world() else { return };
    let mut phone = w.join("phone");
    let mut laptop = w.join("laptop");

    // The phone lists the bucket as not set up here and asks for it.
    let known = phone.storage_directory().unwrap();
    let k = known.iter().find(|k| k.name == "box").expect("known");
    assert!(!k.configured);
    assert_eq!(k.devices, vec!["home-server".to_string()]);
    let asked = phone.storage_request("box", None, None, false).unwrap();
    assert_eq!(asked.words.split(' ').count(), 6);
    assert_eq!(asked.device_name, "home-server");
    assert_eq!(asked.direction, "outgoing");
    assert!(
        asked.expires_utc - asked.created_utc == 30 * 60,
        "30 minutes by default"
    );
    assert!(
        phone.storage_request("box", None, None, false).is_err(),
        "already open"
    );

    // The server sees the request but never the words: the person types what the
    // phone shows, so the list cannot be echoed back. The laptop sees nothing.
    let seen = incoming(&mut w.a);
    assert_eq!(seen.len(), 1);
    assert!(
        seen[0].words.is_empty(),
        "the approving side is not given the words"
    );
    let overview = serde_json::to_string(&w.a.storage_share_overview(true).unwrap()).unwrap();
    assert!(!overview.contains(&asked.words), "{overview}");
    // The JSON that `GET /api/storage/share` serves: every incoming entry has empty words.
    let served = serde_json::to_value(w.a.storage_share_overview(true).unwrap()).unwrap();
    let entries: Vec<&serde_json::Value> = served["requests"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|r| r["direction"] == "incoming")
        .collect();
    assert!(!entries.is_empty());
    assert!(entries.iter().all(|r| r["words"] == ""), "{served}");
    assert_eq!(seen[0].device_name, "phone");
    assert!(seen[0].can_send, "{}", seen[0].reason);
    assert_eq!(seen[0].kind, "s3");
    assert!(incoming(&mut laptop).is_empty());

    // Words that are not the request's: refused, nothing is written.
    assert!(w.a.storage_approve(&seen[0].id, WRONG_WORDS).is_err());
    // Empty or blank words never match, and an empty list entry cannot be echoed.
    assert!(w.a.storage_approve(&seen[0].id, "").is_err());
    assert!(w.a.storage_approve(&seen[0].id, "   ").is_err());
    assert!(w.a.storage_approve(&seen[0].id, &seen[0].words).is_err());
    assert!(w.grant_objects().is_empty());
    assert!(!has_storage(&phone, "box"));

    // Typing the words (case and spacing do not matter) sends it; an id is answered once.
    let typed = format!("  {}  ", asked.words.to_uppercase());
    let sent = w.a.storage_approve(&seen[0].id[..8], &typed).unwrap();
    assert_eq!(sent.state, "answered");
    assert!(w.a.storage_approve(&seen[0].id, &asked.words).is_err());
    assert!(incoming(&mut w.a).is_empty());
    let objects = w.grant_objects();
    assert_eq!(objects.len(), 1, "{objects:?}");
    let copy = fs::read(&objects[0]).unwrap();
    assert!(!copy.windows(SECRET.len()).any(|x| x == SECRET.as_bytes()));

    // Another trusted device reads nothing from it and gains nothing.
    laptop.sync(None).unwrap();
    assert!(!has_storage(&laptop, "box"));
    assert!(laptop.pull_storage_grants().unwrap().is_empty());
    assert_eq!(
        w.grant_objects().len(),
        1,
        "a grant for another device stays"
    );

    // The phone adds the bucket at its next sync; the grant object is gone.
    phone.sync(None).unwrap();
    assert!(has_storage(&phone, "box"));
    assert!(w.grant_objects().is_empty());
    assert!(phone
        .storage_share_overview(true)
        .unwrap()
        .requests
        .iter()
        .all(|r| r.state != "open"));
    // It works: the phone writes through the bucket and the server reads it.
    phone.sync(None).unwrap();
    let again = phone.storage_directory().unwrap();
    assert!(again.iter().find(|k| k.name == "box").unwrap().configured);
    // The secret is not in any file in clear, on either device or storage.
    assert_no_plain_secret(&[
        &w.root.join("a-home"),
        &w.root.join("phone-home"),
        &w.root.join("meta"),
    ]);

    // The same grant object put back is deleted unread: its request is used.
    fs::create_dir_all(objects[0].parent().unwrap()).unwrap();
    fs::write(&objects[0], &copy).unwrap();
    phone.sync(None).unwrap();
    assert!(w.grant_objects().is_empty());
    assert_eq!(
        phone
            .storages()
            .iter()
            .filter(|s| s.name() == "box")
            .count(),
        1
    );
    // And a request record that is shown again is not answered twice.
    assert!(incoming(&mut w.a).is_empty());
}

#[test]
fn the_server_offers_and_the_phone_accepts_into_the_same_approval() {
    let Some(mut w) = world() else { return };
    let mut phone = w.join("phone");

    // Only S3 storages can be offered, and only to another device.
    assert!(w.a.storage_invite("meta", "phone", None).is_err());
    assert!(w.a.storage_invite("box", "home-server", None).is_err());
    assert!(w.a.storage_invite("box", "nobody", None).is_err());
    let offer = w.a.storage_invite("box", "phone", None).unwrap();
    assert_eq!(offer.direction, "outgoing");
    assert!(
        w.a.storage_invite("box", "phone", None).is_err(),
        "already offered"
    );

    // The phone sees the offer, which carries nothing secret.
    let ov = phone.storage_share_overview(false).unwrap();
    let theirs: Vec<_> = ov
        .invites
        .iter()
        .filter(|i| i.direction == "incoming")
        .collect();
    assert_eq!(theirs.len(), 1);
    assert_eq!(theirs[0].device_name, "home-server");
    assert_eq!(theirs[0].storage, "box");
    // Nothing is asked of the server until the phone accepts.
    assert!(incoming(&mut w.a).is_empty());
    assert!(w.grant_objects().is_empty());

    let asked = phone.storage_invite_accept(&theirs[0].id[..6]).unwrap();
    assert!(asked.from_invite);
    let seen = incoming(&mut w.a);
    assert_eq!(seen.len(), 1);
    assert!(seen[0].from_invite);
    assert!(seen[0].words.is_empty());
    // Accepted offers are not offered again.
    assert!(phone
        .storage_share_overview(false)
        .unwrap()
        .invites
        .iter()
        .all(|i| i.direction != "incoming"));

    assert!(w.a.storage_approve(&seen[0].id, WRONG_WORDS).is_err());
    w.a.storage_approve(&seen[0].id, &asked.words).unwrap();
    // The offer is used up on the server's side.
    assert!(w
        .a
        .storage_share_overview(true)
        .unwrap()
        .invites
        .iter()
        .all(|i| i.id != offer.id));
    phone.sync(None).unwrap();
    assert!(has_storage(&phone, "box"));

    // An offer can be turned down or withdrawn.
    let mut tablet = w.join("tablet");
    let o2 = w.a.storage_invite("box", "tablet", None).unwrap();
    let ov = tablet.storage_share_overview(false).unwrap();
    assert_eq!(
        ov.invites
            .iter()
            .filter(|i| i.direction == "incoming")
            .count(),
        1
    );
    tablet.storage_invite_decline(&o2.id).unwrap();
    assert!(tablet
        .storage_share_overview(false)
        .unwrap()
        .invites
        .iter()
        .all(|i| i.direction != "incoming"));
    // The offer still stands on the server (declining is silent); withdrawing it frees the name.
    assert!(w.a.storage_invite("box", "tablet", None).is_err());
    w.a.storage_invite_cancel(&o2.id).unwrap();
    let o3 = w.a.storage_invite("box", "tablet", Some(3600)).unwrap();
    w.a.storage_invite_cancel(&o3.id).unwrap();
    assert!(w.a.storage_invite_cancel(&o3.id).is_err());
}

#[test]
fn requests_run_out_can_be_cancelled_and_declining_is_silent() {
    let Some(mut w) = world() else { return };
    let mut phone = w.join("phone");

    // A lifetime outside 1 minute .. 24 hours is refused.
    assert!(phone.storage_request("box", None, Some(10), false).is_err());
    assert!(phone
        .storage_request("box", None, Some(25 * 3600), false)
        .is_err());

    // Cancelling withdraws it from the server's list.
    let r = phone
        .storage_request("box", None, Some(3600), false)
        .unwrap();
    assert_eq!(incoming(&mut w.a).len(), 1);
    phone.storage_request_cancel(&r.id[..6]).unwrap();
    assert!(incoming(&mut w.a).is_empty());
    assert!(phone.storage_request_cancel(&r.id).is_err());

    // Declining publishes nothing: the phone waits until the request runs out.
    let r = phone.storage_request("box", None, None, false).unwrap();
    let seen = incoming(&mut w.a);
    w.a.storage_deny(&seen[0].id).unwrap();
    assert!(incoming(&mut w.a).is_empty());
    assert!(w.a.storage_approve(&seen[0].id, &r.words).is_err());
    phone.sync(None).unwrap();
    assert!(w.grant_objects().is_empty());
    assert!(phone
        .storage_share_overview(false)
        .unwrap()
        .requests
        .iter()
        .any(|x| x.id == r.id && x.state == "open"));
    storage_share_clock_skew_for_tests(31 * 60 + 600);
    phone.sync(None).unwrap();
    assert!(phone
        .storage_share_overview(false)
        .unwrap()
        .requests
        .is_empty());
    assert!(!has_storage(&phone, "box"));
    storage_share_clock_skew_for_tests(0);

    // A request that runs out before the server looks cannot be approved.
    let r = phone
        .storage_request("box", None, Some(120), false)
        .unwrap();
    let id = incoming(&mut w.a)[0].id.clone();
    storage_share_clock_skew_for_tests(3 * 3600);
    assert!(incoming(&mut w.a).is_empty());
    assert!(w.a.storage_approve(&id, &r.words).is_err());
    storage_share_clock_skew_for_tests(0);

    // A grant that arrives after the request ran out is deleted unused.
    let id = incoming(&mut w.a)[0].id.clone();
    w.a.storage_approve(&id, &r.words).unwrap();
    assert_eq!(w.grant_objects().len(), 1);
    storage_share_clock_skew_for_tests(3 * 3600);
    phone.sync(None).unwrap();
    storage_share_clock_skew_for_tests(0);
    assert!(!has_storage(&phone, "box"));
    assert!(w.grant_objects().is_empty());
}

#[test]
fn a_loopback_address_is_not_sent_and_the_wrong_storage_is_not_added() {
    let Some(mut w) = world() else { return };
    let mut phone = w.join("phone");

    // An endpoint on 127.0.0.1 names another machine on the phone.
    allow_loopback_shares_for_tests(false);
    let r = phone.storage_request("box", None, None, false).unwrap();
    let seen = incoming(&mut w.a);
    assert!(!seen[0].can_send);
    assert!(
        seen[0].reason.contains("address of this computer"),
        "{}",
        seen[0].reason
    );
    assert!(w.a.storage_approve(&seen[0].id, &r.words).is_err());
    assert!(w.a.storage_invite("box", "phone", None).is_err());
    phone.storage_request_cancel(&r.id).unwrap();
    allow_loopback_shares_for_tests(true);

    // The bucket behind the credentials is not the one that was asked for:
    // the phone compares its identity and adds nothing.
    let r = phone.storage_request("box", None, None, false).unwrap();
    let id = incoming(&mut w.a)[0].id.clone();
    let id_file = w.root.join("s3/bucket1/vault/storage-id.json");
    assert!(id_file.exists(), "the bucket carries an identity");
    let original = fs::read(&id_file).unwrap();
    // Another bucket's identity is swapped in after the request was made.
    fs::write(
        &id_file,
        br#"{"storage_id":"00000000000000000000000000000000"}"#,
    )
    .unwrap();
    let sent = w.a.storage_approve(&id, &r.words);
    phone.sync(None).unwrap();
    assert!(!has_storage(&phone, "box"), "sent: {:?}", sent.is_ok());
    assert!(phone
        .storage_share_overview(false)
        .unwrap()
        .requests
        .iter()
        .all(|x| x.direction != "outgoing" || x.state != "open" || sent.is_err()));
    fs::write(&id_file, original).unwrap();
}

#[test]
fn an_organization_decides_who_may_give_and_take() {
    let Some(mut w) = world() else { return };
    let mut b = w.join("b");
    let mut c = w.join("c");
    let created = w.a.org_create("Acme", "alice").unwrap();
    assert_eq!(created.devices.len(), 3);
    b.sync(None).unwrap();
    c.sync(None).unwrap();
    // A device of another person, approved by the administrator.
    let code = OrgRequest::code_for(&w.root.join("d-home"), Some("d"), PASS).unwrap();
    let approved = w.a.org_approve(&code, "dana", None).unwrap();
    let (mut d, _, _) =
        Engine::org_join(&w.root.join("d-home"), "d", PASS, &approved.token).unwrap();
    d.sync(None).unwrap();
    // A device with the vault key but not in the roster.
    let mut e = common::join_approved(
        &w.root.join("e-home"),
        "e",
        PASS,
        &w.key,
        w.meta.clone(),
        &mut w.a,
    );
    e.sync(None).unwrap();
    w.a.sync(None).unwrap();
    assert!(!w.a.org_summary().unwrap().policy.members_may_add_storages);
    // dana's device came with the storages the administrator had; a storage
    // added now is one it lacks.
    w.a.add_storage_with_secret(w_server_spec(&w), Some(SECRET.into()))
        .unwrap();
    w.a.sync(None).unwrap();
    for e in [&mut b, &mut c, &mut d, &mut e] {
        e.sync(None).unwrap();
    }

    // An administrator's grant counts as the administrator's decision: dana's
    // device takes the bucket although members may not add storages.
    let r = d.storage_request("extra", None, None, false).unwrap();
    let seen = incoming(&mut w.a);
    assert!(seen[0].can_send, "{}", seen[0].reason);
    w.a.storage_approve(&seen[0].id, &r.words).unwrap();
    d.sync(None).unwrap();
    assert!(has_storage(&d, "extra"));

    // A member may not give it on while members may not add storages ...
    let r = c.storage_request("extra", Some("d"), None, false).unwrap();
    let seen = incoming(&mut d);
    assert!(!seen[0].can_send);
    assert!(
        seen[0].reason.contains("administrator"),
        "{}",
        seen[0].reason
    );
    assert!(d.storage_approve(&seen[0].id, &r.words).is_err());
    c.storage_request_cancel(&r.id).unwrap();
    assert!(d.storage_invite("extra", "c", None).is_err());

    // ... and, once they may, only between devices of the same person.
    let mut policy = w.a.org_summary().unwrap().policy;
    policy.members_may_add_storages = true;
    w.a.org_set_policy(policy).unwrap();
    d.sync(None).unwrap();
    c.sync(None).unwrap();
    let r = c.storage_request("extra", Some("d"), None, false).unwrap();
    let seen = incoming(&mut d);
    assert!(!seen[0].can_send);
    assert!(seen[0].reason.contains("same person"), "{}", seen[0].reason);
    c.storage_request_cancel(&r.id).unwrap();
    // alice's own devices: b takes it from the administrator, c from b.
    let r = b
        .storage_request("extra", Some("home-server"), None, false)
        .unwrap();
    let id = incoming(&mut w.a)[0].id.clone();
    w.a.storage_approve(&id, &r.words).unwrap();
    b.sync(None).unwrap();
    assert!(has_storage(&b, "extra"));
    let r = c.storage_request("extra", Some("b"), None, false).unwrap();
    let seen = incoming(&mut b);
    assert!(seen[0].can_send, "{}", seen[0].reason);
    b.storage_approve(&seen[0].id, &r.words).unwrap();
    c.sync(None).unwrap();
    assert!(has_storage(&c, "extra"));

    // A device outside the roster is never answered.
    let _ = e.storage_request("extra", Some("home-server"), None, false);
    assert!(
        incoming(&mut w.a)
            .iter()
            .all(|x| x.device_name != "e" || !x.can_send),
        "an unlisted device's request can not be sent"
    );
}

#[test]
fn a_removed_device_is_not_answered_and_a_device_that_got_the_bucket_marks_it() {
    let Some(mut w) = world() else { return };
    let mut phone = w.join("phone");
    let mut tablet = w.join("tablet");
    // The tablet was given the bucket.
    let r = tablet.storage_request("box", None, None, false).unwrap();
    let id = incoming(&mut w.a)[0].id.clone();
    w.a.storage_approve(&id, &r.words).unwrap();
    tablet.sync(None).unwrap();
    assert!(has_storage(&tablet, "box"));
    assert!(tablet.credentials_to_rotate().is_empty());
    // The phone asks, and is removed while its request is open: it is no
    // longer shown, and nothing can be sent to it.
    // Two devices have it now, so it must be said which to ask.
    assert!(phone.storage_request("box", None, None, false).is_err());
    let r = phone
        .storage_request("box", Some("home-server"), None, false)
        .unwrap();
    assert_eq!(incoming(&mut w.a).len(), 1);
    w.a.revoke_device("phone", false).unwrap();
    assert!(incoming(&mut w.a).is_empty());
    assert!(w.a.storage_approve(&r.id, &r.words).is_err());
    // The server marks the bucket, and so does the tablet, which did not remove anyone.
    assert_eq!(w.a.credentials_to_rotate(), vec!["box".to_string()]);
    tablet.sync(None).unwrap();
    assert_eq!(tablet.credentials_to_rotate(), vec!["box".to_string()]);
}

fn id_bytes(hex: &str) -> [u8; 16] {
    let mut out = [0u8; 16];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap();
    }
    out
}

/// The words of an incoming request never leave the engine: not in the event
/// that tells the page about it (nor in a replay of the whole ring).
#[test]
fn no_event_carries_the_words_of_an_incoming_request() {
    let Some(mut w) = world() else { return };
    let mut phone = w.join("phone");
    let before = events::bus().last_id();
    let asked = phone.storage_request("box", None, None, false).unwrap();
    w.a.sync(None).unwrap();
    w.a.sync(None).unwrap();
    let Since::Events(new) = events::bus().since(before) else {
        panic!("the ring was reset")
    };
    let requests: Vec<_> = new.iter().filter(|e| e.kind == "storage.request").collect();
    assert_eq!(requests.len(), 1, "told once: {new:?}");
    assert_eq!(requests[0].data["device"], "phone");
    assert!(requests[0].data.get("words").is_none(), "{:?}", requests[0]);
    // Replayed from the start, as `/api/events?last_id=0` serves it.
    let Since::Events(all) = events::bus().since(0) else {
        panic!("the ring was reset")
    };
    assert!(all.iter().any(|e| e.kind == "storage.request"));
    for e in &all {
        let text = e.sse().to_lowercase() + &e.data.to_string().to_lowercase();
        assert!(!text.contains(&asked.words), "{text}");
        for word in asked.words.split(' ') {
            // A request's six words are not even listed one by one.
            assert!(!text.contains(&format!("\"words\":\"{word}")), "{text}");
        }
    }
}

/// Wrong words against a real open request: an error, nothing written, the
/// request is still open and the right words still send it.
#[test]
fn wrong_words_leave_an_open_request_open() {
    let Some(mut w) = world() else { return };
    let mut phone = w.join("phone");
    let asked = phone.storage_request("box", None, None, false).unwrap();
    let id = incoming(&mut w.a)[0].id.clone();
    for bad in [
        WRONG_WORDS,
        "",
        "   ",
        "box",
        &asked.words[..asked.words.len() - 3],
    ] {
        assert!(w.a.storage_approve(&id, bad).is_err(), "{bad:?}");
    }
    assert!(w.grant_objects().is_empty(), "no grant object was written");
    let still = incoming(&mut w.a);
    assert_eq!(still.len(), 1);
    assert_eq!(still[0].state, "open");
    assert!(still[0].can_send);
    assert!(w.a.storage_approve(&id, &asked.words).is_ok());
    assert_eq!(w.grant_objects().len(), 1);
}

/// Another trusted device publishing a request with the same id is a
/// different request: it neither makes the right words fail nor marks the real
/// request answered.
#[test]
fn a_request_id_published_by_two_devices_stays_two_requests() {
    let Some(mut w) = world() else { return };
    let mut phone = w.join("phone");
    let mut laptop = w.join("laptop");
    let asked = phone.storage_request("box", None, None, false).unwrap();
    let id = id_bytes(&asked.id);
    laptop.storage_request("box", None, None, false).unwrap();
    laptop
        .republish_own_requests_for_tests(|r, _| r.id = id)
        .unwrap();
    let laptop_words = laptop
        .storage_share_overview(false)
        .unwrap()
        .requests
        .into_iter()
        .find(|r| r.direction == "outgoing")
        .unwrap()
        .words;
    assert_ne!(laptop_words, asked.words);

    let seen = incoming(&mut w.a);
    assert_eq!(seen.len(), 2, "{seen:?}");
    assert!(seen.iter().all(|r| r.id == asked.id));
    let phone_dev = seen
        .iter()
        .find(|r| r.device_name == "phone")
        .unwrap()
        .device
        .clone();
    let laptop_dev = seen
        .iter()
        .find(|r| r.device_name == "laptop")
        .unwrap()
        .device
        .clone();

    // The bare id is not guessed, and the other device's words do not fit.
    let e = w.a.storage_approve(&asked.id, &asked.words).unwrap_err();
    assert!(format!("{e:#}").contains("<device>/<id>"), "{e:#}");
    let phone_sel = format!("{}/{}", &phone_dev[..8], asked.id);
    assert!(w.a.storage_approve(&phone_sel, &laptop_words).is_err());
    assert!(w.grant_objects().is_empty());

    // The phone's request is answered with the phone's words; the laptop's is still open.
    w.a.storage_approve(&phone_sel, &asked.words).unwrap();
    let left = incoming(&mut w.a);
    assert_eq!(left.len(), 1);
    assert_eq!(left[0].device, laptop_dev);
    assert_eq!(left[0].state, "open");
    w.a.storage_approve(&format!("{}/{}", laptop_dev, asked.id), &laptop_words)
        .unwrap();
    assert_eq!(w.grant_objects().len(), 2);
}

/// A request cannot be kept alive by publishing it again with a later
/// creation time: the creation time must be near the receiver's clock, and the
/// request is never open for longer than the maximum from when it was first seen.
#[test]
fn a_republished_request_does_not_live_longer() {
    let Some(mut w) = world() else { return };
    let mut phone = w.join("phone");
    let asked = phone.storage_request("box", None, None, false).unwrap();
    w.a.sync(None).unwrap(); // first seen
    assert_eq!(incoming(&mut w.a).len(), 1);

    // A creation time in the future (beyond the clock tolerance): not shown, not sent.
    phone
        .republish_own_requests_for_tests(|r, now| {
            r.created_utc = now + 3600;
            r.expires_utc = now + 3600 + 1800;
        })
        .unwrap();
    assert!(incoming(&mut w.a).is_empty());
    assert!(w.a.storage_approve(&asked.id, &asked.words).is_err());
    // The same request with an honest creation time is open again.
    phone
        .republish_own_requests_for_tests(|r, now| {
            r.created_utc = now;
            r.expires_utc = now + 1800;
        })
        .unwrap();
    assert_eq!(incoming(&mut w.a).len(), 1);

    // Moved forward by hand, hour after hour: open while inside the first day ...
    let refresh = |phone: &mut Engine| {
        phone
            .republish_own_requests_for_tests(|r, now| {
                r.created_utc = now;
                r.expires_utc = now + 24 * 3600;
            })
            .unwrap();
    };
    storage_share_clock_skew_for_tests(23 * 3600);
    refresh(&mut phone);
    assert_eq!(
        incoming(&mut w.a).len(),
        1,
        "inside 24 hours from first seen"
    );
    // ... and refused after it, though the record itself says it is fresh.
    storage_share_clock_skew_for_tests(25 * 3600);
    refresh(&mut phone);
    assert!(incoming(&mut w.a).is_empty());
    let e = w.a.storage_approve(&asked.id, &asked.words).unwrap_err();
    assert!(w.grant_objects().is_empty(), "{e:#}");
}
