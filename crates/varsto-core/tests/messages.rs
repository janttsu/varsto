// SPDX-License-Identifier: PolyForm-Shield-1.0.0
//! Letters stay on a storage the sender and the recipient already share,
//! and open only on the recipient's device.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use varsto_core::messages::{Letter, OBJECT_MAX_READ, TEXT_MAX_BYTES};
use varsto_core::share::ShareRole;
use varsto_core::storage::{StorageCalls, StorageSpec};
use varsto_core::vault::ShareRequest;
use varsto_core::Engine;

const PASS: &str = "correct horse battery staple";
const TO_PHONE: &str = "only-the-phone-opens-this-9c2e";
const TO_ROBIN: &str = "only-robin-opens-this-4b81";
const TO_FAY: &str = "only-fay-opens-this-77aa";
const EARLY: &str = "deleted-before-the-phone-reads-1a";

struct Lab {
    _tmp: tempfile::TempDir,
    root: PathBuf,
    storage: StorageSpec,
}

impl Lab {
    fn new() -> Lab {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().to_path_buf();
        Lab {
            storage: StorageSpec::LocalDir {
                name: "box".into(),
                path: root.join("storage"),
                cold: false,
                carrier: false,
                place: String::new(),
                min_free: None,
            },
            root,
            _tmp: tmp,
        }
    }

    fn home(&self, who: &str) -> PathBuf {
        self.root.join(format!("{who}-home"))
    }

    fn dir(&self, who: &str) -> PathBuf {
        self.root.join(format!("{who}-docs"))
    }
}

fn storage_has(spec: &StorageSpec, needle: &str) -> bool {
    let StorageSpec::LocalDir { path, .. } = spec else {
        panic!("the test storage is a directory");
    };
    let bytes = needle.as_bytes();
    walkdir::WalkDir::new(path)
        .into_iter()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_type().is_file())
        .any(|e| {
            fs::read(e.path())
                .map(|b| b.windows(bytes.len()).any(|w| w == bytes))
                .unwrap_or(false)
        })
}

fn has(letters: &[Letter], place: &str, text: &str) -> bool {
    letters.iter().any(|l| l.place == place && l.text == text)
}

fn texts(letters: &[Letter]) -> Vec<&str> {
    letters.iter().map(|l| l.text.as_str()).collect()
}

#[test]
fn a_letter_between_two_devices_opens_only_for_the_recipient() {
    let lab = Lab::new();
    let (mut a, key) = Engine::init(&lab.home("a"), "laptop", PASS).unwrap();
    a.add_storage(lab.storage.clone()).unwrap();
    let mut phone = Engine::join(&lab.home("b"), "phone", PASS, &key, lab.storage.clone()).unwrap();
    let mut tablet =
        Engine::join(&lab.home("c"), "tablet", PASS, &key, lab.storage.clone()).unwrap();

    let names: Vec<String> = a
        .message_contacts()
        .unwrap()
        .into_iter()
        .map(|c| c.name)
        .collect();
    assert!(names.contains(&"phone".to_string()), "{names:?}");
    assert!(names.contains(&"tablet".to_string()), "{names:?}");

    let err = a.message_send("phone", "   ").unwrap_err();
    assert!(err.to_string().contains("text"), "{err}");
    let err = a.message_send("nobody", TO_PHONE).unwrap_err();
    assert!(err.to_string().contains("nobody"), "{err}");

    let sent = a.message_send("phone", TO_PHONE).unwrap();
    assert_eq!(sent.place, "sent");
    assert_eq!(sent.recipient_name, "phone");

    let on_laptop = a.message_list().unwrap();
    assert!(has(&on_laptop, "sent", TO_PHONE), "{:?}", texts(&on_laptop));
    assert!(!has(&on_laptop, "inbox", TO_PHONE));

    let on_phone = phone.message_list().unwrap();
    assert!(has(&on_phone, "inbox", TO_PHONE), "{:?}", texts(&on_phone));
    assert!(!has(&on_phone, "sent", TO_PHONE));
    assert!(on_phone.iter().find(|l| l.text == TO_PHONE).unwrap().unread);
    let shown = phone.message_show(&sent.id[..8]).unwrap();
    assert_eq!(shown.text, TO_PHONE);
    assert_eq!(shown.sender_name, "laptop");
    assert!(!shown.unread);
    assert!(
        !phone
            .message_list()
            .unwrap()
            .iter()
            .find(|l| l.text == TO_PHONE)
            .unwrap()
            .unread
    );

    let early = a.message_send("phone", EARLY).unwrap();
    a.message_delete(&early.id).unwrap();
    assert!(!storage_has(&lab.storage, EARLY));
    assert!(
        !texts(&phone.message_list().unwrap()).contains(&EARLY),
        "a letter deleted before it is opened must not arrive"
    );

    phone.message_delete(&sent.id).unwrap();
    assert!(
        !texts(&phone.message_list().unwrap()).contains(&TO_PHONE),
        "deleting a letter keeps it from coming back"
    );
    assert!(!storage_has(&lab.storage, TO_PHONE));
    assert!(has(&a.message_list().unwrap(), "sent", TO_PHONE));
    let huge = "x".repeat(varsto_core::messages::TEXT_MAX_BYTES + 1);
    assert!(a.message_send("phone", &huge).is_err());

    let on_tablet = tablet.message_list().unwrap();
    assert!(
        !texts(&on_tablet).contains(&TO_PHONE),
        "another device of the vault must not open the letter: {:?}",
        texts(&on_tablet)
    );
    assert!(
        !storage_has(&lab.storage, TO_PHONE),
        "the storage holds the sealed record, not the text"
    );

    drop(phone);
    let mut phone = Engine::open(&lab.home("b"), PASS).unwrap();
    assert!(
        !texts(&phone.message_list().unwrap()).contains(&TO_PHONE),
        "a deleted letter stays deleted after a restart"
    );
}

#[test]
fn a_letter_between_people_who_share_a_folder_stays_unreadable_to_the_owner_of_the_storage() {
    let lab = Lab::new();
    let (mut owner, _) = Engine::init(&lab.home("a"), "laptop", PASS).unwrap();
    owner.add_storage(lab.storage.clone()).unwrap();
    fs::create_dir_all(lab.dir("a")).unwrap();
    owner.add_folder("project", &lab.dir("a")).unwrap();
    fs::write(lab.dir("a").join("plan.txt"), b"notes").unwrap();
    owner.sync(None).unwrap();

    let mut robin = member(&lab, &mut owner, "robin");
    let mut fay = member(&lab, &mut owner, "fay");
    // Both members learn the folder's directory, including each other.
    robin.sync(None).unwrap();
    fay.sync(None).unwrap();
    owner.sync(None).unwrap();

    let robin_contacts: Vec<String> = robin
        .message_contacts()
        .unwrap()
        .into_iter()
        .map(|c| c.name)
        .collect();
    assert!(
        robin_contacts.iter().any(|n| n == "laptop"),
        "{robin_contacts:?}"
    );
    assert!(
        robin_contacts.iter().any(|n| n == "fay"),
        "{robin_contacts:?}"
    );

    robin.message_send("fay", TO_FAY).unwrap();
    let fay_in = fay.message_list().unwrap();
    assert!(has(&fay_in, "inbox", TO_FAY), "{:?}", texts(&fay_in));
    let owner_in = owner.message_list().unwrap();
    assert!(
        !texts(&owner_in).contains(&TO_FAY),
        "the owner of the storage must not open a letter addressed to someone else: {:?}",
        texts(&owner_in)
    );
    let robin_sent = robin.message_list().unwrap();
    assert!(has(&robin_sent, "sent", TO_FAY));
    assert!(
        !storage_has(&lab.storage, TO_FAY),
        "the shared storage holds the sealed record, not the text"
    );

    owner.message_send("robin", TO_ROBIN).unwrap();
    assert!(has(&robin.message_list().unwrap(), "inbox", TO_ROBIN));
    assert!(
        !texts(&fay.message_list().unwrap()).contains(&TO_ROBIN),
        "another member must not open a letter addressed to robin"
    );
    assert!(!storage_has(&lab.storage, TO_ROBIN));
}

/// `who` asks, the owner shares the project folder, and `who` accepts.
fn member(lab: &Lab, owner: &mut Engine, who: &str) -> Engine {
    let home = lab.home(who);
    let code = ShareRequest::code_for_named(&home, Some(who), PASS).unwrap();
    let words = ShareRequest::fingerprint_for(&home, PASS).unwrap();
    let added = owner
        .share_add("project", &code, Some(&words), ShareRole::Editor)
        .unwrap();
    let mut m = Engine::accept_share(
        &home,
        who,
        PASS,
        Some(&added.owner_fingerprint),
        lab.storage.clone(),
    )
    .unwrap();
    fs::create_dir_all(lab.dir(who)).unwrap();
    m.attach_folder("project", &lab.dir(who), false).unwrap();
    m.sync(None).unwrap();
    m
}

/// A laptop with the storage and a phone that joined its vault.
fn laptop_and_phone(lab: &Lab) -> (Engine, Engine) {
    let (mut a, key) = Engine::init(&lab.home("a"), "laptop", PASS).unwrap();
    a.add_storage(lab.storage.clone()).unwrap();
    let phone = Engine::join(&lab.home("b"), "phone", PASS, &key, lab.storage.clone()).unwrap();
    (a, phone)
}

fn storage_dir(lab: &Lab) -> &Path {
    let StorageSpec::LocalDir { path, .. } = &lab.storage else {
        panic!("the test storage is a directory");
    };
    path
}

/// Every letter object on the storage, by path.
fn letter_files(lab: &Lab) -> Vec<PathBuf> {
    let dir = storage_dir(lab).join("vault/letters");
    let mut out: Vec<PathBuf> = walkdir::WalkDir::new(&dir)
        .into_iter()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_type().is_file())
        .map(|e| e.path().to_path_buf())
        .collect();
    out.sort();
    out
}

/// Printable ASCII from a fixed xorshift: about as incompressible as a
/// letter of text gets, exactly `bytes` long.
fn noisy_text(bytes: usize) -> String {
    let mut x: u64 = 0x9e37_79b9_7f4a_7c15;
    (0..bytes)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            char::from(b'!' + (x % 94) as u8)
        })
        .collect()
}

/// Letter objects read from the storages while `f` runs.
fn letter_gets<T>(e: &mut Engine, f: impl FnOnce(&mut Engine) -> T) -> (T, u64) {
    let calls = Arc::new(StorageCalls::default());
    e.count_storage_calls(calls.clone());
    let out = f(e);
    e.count_storage_calls(Arc::new(StorageCalls::default()));
    (out, calls.snapshot().letter_gets)
}

fn inbox(e: &mut Engine) -> Vec<String> {
    e.message_list()
        .unwrap()
        .into_iter()
        .filter(|l| l.place == "inbox")
        .map(|l| l.text)
        .collect()
}

#[test]
fn a_full_60_kib_letter_of_noisy_text_arrives_whole_as_one_object() {
    assert_eq!(TEXT_MAX_BYTES, 61_440);
    let lab = Lab::new();
    let (mut a, mut phone) = laptop_and_phone(&lab);
    let text = noisy_text(TEXT_MAX_BYTES);
    a.message_send("phone", &text).unwrap();
    let files = letter_files(&lab);
    assert_eq!(files.len(), 1, "one letter is one object: {files:?}");
    let size = fs::metadata(&files[0]).unwrap().len();
    assert!(
        size <= OBJECT_MAX_READ,
        "the object ({size} bytes) is read whole by the recipient"
    );
    let got = inbox(&mut phone);
    assert_eq!(got.len(), 1);
    assert!(got[0] == text, "the text arrives byte for byte");
}

#[test]
fn one_byte_over_60_kib_is_refused_at_send_and_nothing_reaches_the_storage() {
    let lab = Lab::new();
    let (mut a, mut phone) = laptop_and_phone(&lab);
    let err = a
        .message_send("phone", &noisy_text(TEXT_MAX_BYTES + 1))
        .unwrap_err()
        .to_string();
    assert!(
        err.contains("61440 bytes") && err.contains("61441"),
        "{err}"
    );
    assert!(letter_files(&lab).is_empty(), "nothing was written");
    assert!(a.message_list().unwrap().is_empty(), "no sent copy either");
    assert!(inbox(&mut phone).is_empty());
}

#[test]
fn multi_byte_text_is_counted_in_bytes_not_characters() {
    let lab = Lab::new();
    let (mut a, mut phone) = laptop_and_phone(&lab);
    // 30 721 characters, far below 61 440 characters, but 61 442 bytes.
    for over in ["ä".repeat(30_721), "ж".repeat(30_721)] {
        assert!(over.chars().count() < TEXT_MAX_BYTES);
        let err = a.message_send("phone", &over).unwrap_err().to_string();
        assert!(err.contains("61442 bytes"), "{err}");
    }
    assert!(letter_files(&lab).is_empty());
    // 30 720 two-byte characters are exactly the limit.
    let full = "ж".repeat(30_720);
    assert_eq!(full.len(), TEXT_MAX_BYTES);
    a.message_send("phone", &full).unwrap();
    assert_eq!(inbox(&mut phone), vec![full]);
}

#[test]
fn a_letter_listed_in_two_parts_is_refused_unread_and_other_letters_still_arrive() {
    let lab = Lab::new();
    let (mut a, mut phone) = laptop_and_phone(&lab);
    a.message_send("phone", TO_PHONE).unwrap();
    let files = letter_files(&lab);
    assert_eq!(files.len(), 1);
    // Someone with write access to the storage plants a record of the
    // same stream in two parts.
    let real = &files[0];
    let bytes = fs::read(real).unwrap();
    let name = real.file_name().unwrap().to_str().unwrap();
    let (prefix, _) = name.split_at(name.len() - "0000000000000001-0000.rec".len());
    for part in ["0000", "0001"] {
        let planted = real.with_file_name(format!("{prefix}0000000000000900-{part}.rec"));
        fs::write(planted, &bytes).unwrap();
    }
    let (got, gets) = letter_gets(&mut phone, inbox);
    assert_eq!(got, vec![TO_PHONE.to_string()]);
    assert_eq!(
        gets, 1,
        "only the real letter is fetched, no part of the planted one"
    );
    let (got, gets) = letter_gets(&mut phone, inbox);
    assert_eq!(got.len(), 1);
    assert_eq!(gets, 0, "the planted record is not looked at again");
}

#[test]
fn a_second_read_fetches_no_letter_it_already_read() {
    let lab = Lab::new();
    let (mut a, mut phone) = laptop_and_phone(&lab);
    a.message_send("phone", "first").unwrap();
    a.message_send("phone", "second").unwrap();
    let (got, gets) = letter_gets(&mut phone, inbox);
    assert_eq!(got.len(), 2);
    assert_eq!(gets, 2);
    let (got, gets) = letter_gets(&mut phone, inbox);
    assert_eq!(got.len(), 2);
    assert_eq!(gets, 0, "nothing already read is fetched again");
    let (_, gets) = letter_gets(&mut phone, |p| p.sync(None).unwrap());
    assert_eq!(gets, 0, "a sync does not fetch them either");
    a.message_send("phone", "third").unwrap();
    let (got, gets) = letter_gets(&mut phone, inbox);
    assert_eq!(got.len(), 3);
    assert_eq!(gets, 1, "only the new letter is fetched");
    drop(phone);
    let mut phone = Engine::open(&lab.home("b"), PASS).unwrap();
    let (_, gets) = letter_gets(&mut phone, inbox);
    assert_eq!(gets, 0, "what was read is remembered across a restart");
}

#[test]
fn a_deleted_letter_stays_deleted_even_when_its_object_comes_back() {
    let lab = Lab::new();
    let (mut a, mut phone) = laptop_and_phone(&lab);
    let sent = a.message_send("phone", TO_PHONE).unwrap();
    a.message_send("phone", "keep this one").unwrap();
    assert_eq!(inbox(&mut phone).len(), 2);
    let files = letter_files(&lab);
    let kept: Vec<(PathBuf, Vec<u8>)> = files
        .iter()
        .map(|f| (f.clone(), fs::read(f).unwrap()))
        .collect();
    phone.message_delete(&sent.id).unwrap();
    assert_eq!(letter_files(&lab).len(), 1, "its object is deleted at once");
    // A storage that missed the deletion, or a copy put back from elsewhere.
    for (path, bytes) in &kept {
        if !path.exists() {
            fs::write(path, bytes).unwrap();
        }
    }
    assert_eq!(letter_files(&lab).len(), 2);
    let (got, gets) = letter_gets(&mut phone, inbox);
    assert_eq!(got, vec!["keep this one".to_string()]);
    assert_eq!(
        gets, 0,
        "the deleted letter is not fetched to be recognised"
    );
    assert_eq!(letter_files(&lab).len(), 1, "its object is deleted again");
    drop(phone);
    let mut phone = Engine::open(&lab.home("b"), PASS).unwrap();
    assert_eq!(inbox(&mut phone), vec!["keep this one".to_string()]);
}

#[test]
fn a_letter_sent_after_a_deletion_never_takes_the_deleted_letters_name() {
    let lab = Lab::new();
    let (mut a, mut phone) = laptop_and_phone(&lab);
    let first = a.message_send("phone", "first").unwrap();
    assert_eq!(inbox(&mut phone), vec!["first".to_string()]);
    let first_files = letter_files(&lab);
    // The sender deletes it: the storage no longer lists any letter.
    a.message_delete(&first.id).unwrap();
    assert!(letter_files(&lab).is_empty());
    a.message_send("phone", "second").unwrap();
    let second_files = letter_files(&lab);
    assert_eq!(second_files.len(), 1);
    assert_ne!(second_files, first_files, "a new name, not the deleted one");
    let got = inbox(&mut phone);
    assert!(got.contains(&"second".to_string()), "{got:?}");
}
