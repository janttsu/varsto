// SPDX-License-Identifier: PolyForm-Shield-1.0.0
//! Letters stay on a storage the sender and the recipient already share,
//! and open only on the recipient's device.

use std::fs;
use std::path::PathBuf;
use varsto_core::messages::Letter;
use varsto_core::share::ShareRole;
use varsto_core::storage::StorageSpec;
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
