// SPDX-License-Identifier: AGPL-3.0-only
//! Send and read letters (`crate::messages`).
//!
//! Sending writes one sealed record onto the metadata storages this device
//! already uses. For two of your own devices that is the vault's storage.
//! For someone you share a folder with, it is the storage the share already
//! uses. A sync on the recipient's device reads `vault/letters/<that
//! device>/` and opens the records with its own K8. No other device is
//! asked to carry or store the letter.

use super::*;
use crate::messages::{
    check_text, GoneLetter, Letter, LetterBody, LetterState, MessageContact, StoredLetter,
    STATE_FILE,
};
use crate::record::{
    Id16, Junk, Kind, Listed, Outcome, RecordName, RecordStore, RecordsRefused, Refusal, StreamRef,
};
use rand::RngCore;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone)]
struct Contact {
    device: Id16,
    name: String,
    via: String,
}

impl Contact {
    fn public(&self) -> MessageContact {
        MessageContact {
            device: hex::encode(self.device),
            name: self.name.clone(),
            via: self.via.clone(),
        }
    }
}

impl Engine {
    /// Devices this one can write a letter to: the other devices of the
    /// vault, and people it shares a folder with.
    pub fn message_contacts(&mut self) -> Result<Vec<MessageContact>> {
        if let Err(e) = self.refresh_members() {
            log::warn!("membership not refreshed before listing contacts: {e:#}");
        }
        Ok(self
            .letter_contacts()
            .into_iter()
            .map(|c| c.public())
            .collect())
    }

    /// Seal `text` to `to` (a device name or a 32-digit device id from
    /// [`Self::message_contacts`]) and write it to the storages. The sent
    /// copy stays on this device.
    pub fn message_send(&mut self, to: &str, text: &str) -> Result<Letter> {
        check_text(text).map_err(|e| anyhow!(e))?;
        self.refresh_members()?;
        let contact = self.resolve_contact(to)?;
        if contact.device == self.me3() {
            bail!("that is this device");
        }
        let storages = self.metadata_storages(false)?;
        if storages.is_empty() {
            bail!("no storage to leave the letter on");
        }
        let me = self.me3();
        let recipient = contact.device;
        let mut id = [0u8; 16];
        rand::rngs::OsRng.fill_bytes(&mut id);
        let sent_utc = util::now_utc();
        let text = text.to_string();
        let body = LetterBody {
            id,
            sender: me,
            recipient,
            sent_utc,
            format: crate::messages::FORMAT_PLAIN.into(),
            text: text.clone(),
        };
        // Never a seq this device already wrote to the recipient: a deleted
        // letter's name must not stand for a new one (the recipient skips
        // names it has read).
        let to = hex::encode(recipient);
        let floor = self.load_letters()?.sent_seq.get(&to).copied().unwrap_or(0);
        let published = self.write_record3_after(
            &storages,
            &StreamRef::letter(recipient, me),
            &crate::record::KeyId::Kem(recipient),
            floor,
            |_| body.clone(),
        )?;
        let stored = StoredLetter {
            id: hex::encode(id),
            sender: hex::encode(me),
            sender_name: self.letter_name(&me),
            recipient: hex::encode(recipient),
            recipient_name: contact.name,
            sent_utc,
            sent: true,
            unread: false,
            objects: letter_objects(&recipient, &me, published.seq, published.parts),
            text,
        };
        let view = stored.view();
        let mut state = self.load_letters()?;
        let last = state.sent_seq.entry(to).or_insert(0);
        *last = (*last).max(published.seq);
        if !state.letters.iter().any(|l| l.id == stored.id) {
            state.letters.push(stored);
        }
        self.save_letters(&state)?;
        Ok(view)
    }

    /// Letters this device sent and letters it could open. Reads new ones
    /// from the storages first.
    pub fn message_list(&mut self) -> Result<Vec<Letter>> {
        if let Err(e) = self.refresh_members() {
            log::warn!("membership not refreshed before reading letters: {e:#}");
        }
        self.pull_messages()?;
        Ok(self.letter_views())
    }

    /// One letter this device sent or opened, by its id (32 hex digits, or
    /// a unique prefix of at least 4). Opening an inbox letter marks it read.
    pub fn message_show(&mut self, id: &str) -> Result<Letter> {
        self.message_list()?;
        let mut state = self.load_letters()?;
        let pos = find_letter(&state.letters, id)?;
        if state.letters[pos].unread {
            state.letters[pos].unread = false;
            self.save_letters(&state)?;
        }
        Ok(state.letters[pos].view())
    }

    /// Remove a letter from this device and delete its sealed record from
    /// the storages. A later sync does not bring it back. The other
    /// device's own copy, if it already opened the letter, stays there.
    pub fn message_delete(&mut self, id: &str) -> Result<Letter> {
        let mut state = self.load_letters()?;
        let pos = find_letter(&state.letters, id)?;
        let letter = state.letters.remove(pos);
        let view = letter.view();
        remember_gone(&mut state, &letter.id, &letter.objects);
        self.save_letters(&state)?;
        self.delete_letter_objects(&letter.objects)?;
        Ok(view)
    }

    /// Read letters sealed to this device. Called from a sync as well as
    /// from [`Self::message_list`]. An error only when no storage answers.
    ///
    /// Only objects not read before on that storage are fetched (`seen`).
    /// A record listed in more than one part is refused unread, and a
    /// listed object of a letter this device deleted is deleted again
    /// without reading it.
    pub(crate) fn pull_messages(&mut self) -> Result<()> {
        let open = self.metadata_storages(false)?;
        if open.is_empty() {
            return Ok(());
        }
        let vault = members3::bin(&self.vault.vault_id)?;
        let me = self.me3();
        let vault_keys = self.vault_keys3();
        let keys = self.keys3(&vault_keys);
        let trust = self.f3.members.trust();
        let prefix = format!("vault/letters/{}/", hex::encode(me));
        let mut state = self.load_letters()?;
        let gone_names: BTreeSet<String> = state
            .gone
            .iter()
            .flat_map(|g| g.objects.iter().cloned())
            .collect();
        let mut changed = false;
        let mut refused = RecordsRefused::default();
        let mut found: Vec<Incoming> = Vec::new();
        let mut seen_ids: BTreeSet<[u8; 16]> = BTreeSet::new();
        let mut drop_again: BTreeSet<String> = BTreeSet::new();
        let mut answered = 0usize;
        for (spec, backend) in &open {
            let names = match backend.list(&prefix) {
                Ok(n) => {
                    answered += 1;
                    n
                }
                Err(e) if self.health.failed(spec.name(), &e) => continue,
                Err(e) => return Err(e),
            };
            // (sender, seq) -> part names, as listed.
            let mut records: BTreeMap<(Id16, u64), Vec<String>> = BTreeMap::new();
            for name in names {
                let Some(n) = RecordName::parse_as(Kind::Letter, &name) else {
                    continue;
                };
                if let (Some(recipient), Some(device)) = (n.recipient, n.device) {
                    if recipient == me {
                        records.entry((device, n.seq)).or_default().push(name);
                    }
                }
            }
            let listed: BTreeSet<&String> = records.values().flatten().collect();
            let seen = state.seen.entry(spec.name().to_string()).or_default();
            let before = seen.len();
            seen.retain(|n| listed.contains(n));
            changed |= seen.len() != before;
            let store = RecordStore {
                storage: backend.as_ref(),
                acceptor: crate::record::Acceptor {
                    vault,
                    keys: &keys,
                    trust: &trust,
                },
            };
            for ((_, seq), names) in records {
                if names.iter().any(|n| gone_names.contains(n)) {
                    drop_again.extend(names.into_iter().filter(|n| gone_names.contains(n)));
                    continue;
                }
                if names.iter().all(|n| seen.contains(n)) {
                    continue;
                }
                let listed = Listed {
                    seq,
                    names: names.clone(),
                };
                let outcome = match store.read::<LetterBody>(&listed) {
                    Ok(o) => o,
                    Err(e) if self.health.failed(spec.name(), &e) => break,
                    Err(e) => return Err(e),
                };
                let settled = match outcome {
                    Outcome::Accepted(rec) => {
                        if seen_ids.insert(rec.body.id) {
                            found.push(Incoming {
                                objects: letter_objects(
                                    &rec.body.recipient,
                                    &rec.body.sender,
                                    rec.meta.seq,
                                    rec.meta.parts,
                                ),
                                body: rec.body,
                            });
                        }
                        true
                    }
                    Outcome::Waiting(_) => false,
                    Outcome::Refused(r) => {
                        if refused.note(&r) {
                            log::warn!("letter not read: {r}");
                        }
                        refused_for_good(&r.reason)
                    }
                };
                if settled {
                    seen.extend(names);
                    changed = true;
                }
            }
        }
        if answered == 0 {
            bail!("no storage to read letters from");
        }
        if refused.total() > 0 {
            log::warn!("{} letter records were refused", refused.total());
        }
        let known: BTreeSet<String> = state.letters.iter().map(|l| l.id.clone()).collect();
        let mut fresh = 0u64;
        for incoming in found {
            let id = hex::encode(incoming.body.id);
            if let Some(g) = state.gone.iter_mut().find(|g| g.id == id) {
                for name in &incoming.objects {
                    if !g.objects.contains(name) {
                        g.objects.push(name.clone());
                    }
                }
                drop_again.extend(g.objects.iter().cloned());
                changed = true;
                continue;
            }
            if known.contains(&id) {
                continue;
            }
            let body = incoming.body;
            state.letters.push(StoredLetter {
                id,
                sender: hex::encode(body.sender),
                sender_name: self.letter_name(&body.sender),
                recipient: hex::encode(body.recipient),
                recipient_name: self.letter_name(&body.recipient),
                sent_utc: body.sent_utc,
                sent: false,
                unread: true,
                objects: incoming.objects,
                text: body.text,
            });
            changed = true;
            fresh += 1;
        }
        if changed {
            self.save_letters(&state)?;
        }
        if fresh > 0 {
            crate::events::publish("letters.arrived", serde_json::json!({ "count": fresh }));
        }
        if !drop_again.is_empty() {
            let names: Vec<String> = drop_again.into_iter().collect();
            self.delete_letter_objects(&names)?;
        }
        Ok(())
    }

    /// Delete sealed records. A missing object is already gone.
    fn delete_letter_objects(&self, names: &[String]) -> Result<()> {
        if names.is_empty() {
            return Ok(());
        }
        let open = self.metadata_storages(false)?;
        for (spec, backend) in &open {
            for name in names {
                if let Err(e) = backend.delete(name) {
                    if !self.health.failed(spec.name(), &e) {
                        return Err(e);
                    }
                }
            }
        }
        Ok(())
    }

    fn letter_views(&self) -> Vec<Letter> {
        let mut letters = self.load_letters().unwrap_or_default().letters;
        letters.sort_by_key(|a| (a.sent_utc, a.id.clone()));
        letters.into_iter().map(|l| l.view()).collect()
    }

    fn letter_contacts(&self) -> Vec<Contact> {
        let me = self.me3();
        let mut out: Vec<Contact> = Vec::new();
        let mut seen: BTreeSet<Id16> = BTreeSet::new();
        let vault_via = if self.vault.member {
            self.f3
                .members
                .member
                .as_ref()
                .map(|m| self.letter_via(&m.folder))
                .unwrap_or_else(|| "shared folder".into())
        } else {
            "this vault".into()
        };
        for id in self.f3.members.devices.devices.keys() {
            if *id == me || self.f3.members.revoked.contains(id) || !seen.insert(*id) {
                continue;
            }
            out.push(Contact {
                device: *id,
                name: self.letter_name(id),
                via: vault_via.clone(),
            });
        }
        for ((folder, id), member) in &self.f3.members.members.members {
            if *id == me || self.f3.members.revoked.contains(id) {
                continue;
            }
            if let Some(existing) = out.iter_mut().find(|c| c.device == *id) {
                let label = self.letter_via(folder);
                if !existing.via.split(", ").any(|v| v == label) {
                    existing.via = format!("{}, {label}", existing.via);
                }
                if existing.name == hex::encode(id) && !member.name.is_empty() {
                    existing.name = member.name.clone();
                }
                continue;
            }
            seen.insert(*id);
            out.push(Contact {
                device: *id,
                name: if member.name.is_empty() {
                    hex::encode(id)
                } else {
                    member.name.clone()
                },
                via: self.letter_via(folder),
            });
        }
        out.sort_by_key(|a| a.name.to_lowercase());
        out
    }

    fn resolve_contact(&self, to: &str) -> Result<Contact> {
        let contacts = self.letter_contacts();
        let to = to.trim();
        if to.is_empty() {
            bail!("say who the letter is for");
        }
        if to.len() == 32 && to.bytes().all(|b| b.is_ascii_hexdigit()) {
            let mut raw = [0u8; 16];
            if hex::decode_to_slice(to.to_ascii_lowercase(), &mut raw).is_ok() {
                if let Some(c) = contacts.iter().find(|c| c.device == raw) {
                    return Ok(c.clone());
                }
                bail!("no contact has device id {to}");
            }
        }
        let want = to.to_lowercase();
        let hits: Vec<&Contact> = contacts
            .iter()
            .filter(|c| c.name.to_lowercase() == want)
            .collect();
        match hits.as_slice() {
            [one] => Ok((*one).clone()),
            [] => {
                let names: Vec<String> = contacts
                    .iter()
                    .map(|c| format!("{} ({})", c.name, c.via))
                    .collect();
                if names.is_empty() {
                    bail!("there is nobody to write to yet. Another device of this vault, or someone you share a folder with, can receive a letter");
                }
                bail!("no contact named {to}. contacts: {}", names.join(", "))
            }
            many => bail!(
                "several contacts are named {to}: {}",
                many.iter()
                    .map(|c| format!("{} ({})", c.name, c.via))
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
        }
    }

    fn letter_name(&self, id: &Id16) -> String {
        if let Some(rec) = self.f3.members.devices.get(id) {
            if !rec.name.is_empty() {
                return rec.name.clone();
            }
        }
        for ((_, dev), member) in &self.f3.members.members.members {
            if dev == id && !member.name.is_empty() {
                return member.name.clone();
            }
        }
        hex::encode(id)
    }

    fn letter_via(&self, folder: &Id16) -> String {
        self.f3
            .members
            .registry
            .get(folder)
            .map(|s| s.name.clone())
            .filter(|n| !n.is_empty())
            .unwrap_or_else(|| "shared folder".into())
    }

    fn letters_path(&self) -> std::path::PathBuf {
        self.home.join(STATE_FILE)
    }

    fn load_letters(&self) -> Result<LetterState> {
        util::read_json_or_default(&self.letters_path())
    }

    fn save_letters(&self, state: &LetterState) -> Result<()> {
        util::write_json(&self.letters_path(), state)
    }
}

struct Incoming {
    body: LetterBody,
    objects: Vec<String>,
}

/// Storage names of one sealed letter. A short letter is one part.
fn letter_objects(recipient: &Id16, sender: &Id16, seq: u64, parts: u16) -> Vec<String> {
    let stream = StreamRef::letter(*recipient, *sender);
    (0..parts.max(1))
        .filter_map(|part| stream.part_name(seq, part))
        .collect()
}

/// Whether a refused letter object is refused for good, so it is not
/// fetched again. A writer this device does not trust yet, or a key it does
/// not hold yet, may change with the next membership refresh: such an
/// object is read again on a later sync.
fn refused_for_good(reason: &Refusal) -> bool {
    match reason {
        Refusal::Junk(Junk::UnknownSigner | Junk::NotAllowed | Junk::KeyNotHeld) => false,
        Refusal::Junk(_) | Refusal::Forked => true,
        Refusal::Incomplete { .. } | Refusal::Waiting => false,
    }
}

fn find_letter(letters: &[StoredLetter], id: &str) -> Result<usize> {
    if let Some(i) = letters.iter().position(|l| l.id == id) {
        return Ok(i);
    }
    if id.len() < 4 {
        bail!("give at least 4 digits of the letter id");
    }
    let hits: Vec<usize> = letters
        .iter()
        .enumerate()
        .filter(|(_, l)| l.id.starts_with(id))
        .map(|(i, _)| i)
        .collect();
    match hits.as_slice() {
        [i] => Ok(*i),
        [] => bail!("no letter {id}"),
        _ => bail!("several letters start with {id}"),
    }
}

fn remember_gone(state: &mut LetterState, id: &str, objects: &[String]) {
    if let Some(g) = state.gone.iter_mut().find(|g| g.id == id) {
        for name in objects {
            if !g.objects.contains(name) {
                g.objects.push(name.clone());
            }
        }
        return;
    }
    state.gone.push(GoneLetter {
        id: id.to_string(),
        objects: objects.to_vec(),
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::messages::LetterBody;
    use crate::record::KeyId;
    use crate::storage::{StorageCalls, StorageSpec};
    use std::sync::Arc;

    const PASS: &str = "correct horse battery staple";

    #[test]
    fn a_zstd_bomb_letter_is_refused_once_and_the_other_letters_still_arrive() {
        let tmp = tempfile::tempdir().unwrap();
        let storage = StorageSpec::LocalDir {
            name: "box".into(),
            path: tmp.path().join("storage"),
            cold: false,
            carrier: false,
            place: String::new(),
            min_free: None,
        };
        let (mut a, key) = Engine::init(&tmp.path().join("a"), "laptop", PASS).unwrap();
        a.add_storage(storage.clone()).unwrap();
        let mut phone = Engine::join(&tmp.path().join("b"), "phone", PASS, &key, storage).unwrap();
        a.refresh_members().unwrap();
        let (me, to) = (a.me3(), phone.me3());
        // A trusted sender writes what no Varsto writes: 4 MiB of text that
        // zstd packs into a few hundred bytes.
        let storages = a.metadata_storages(false).unwrap();
        let bomb = a
            .write_record3(
                &storages,
                &StreamRef::letter(to, me),
                &KeyId::Kem(to),
                |_| LetterBody {
                    id: [9; 16],
                    sender: me,
                    recipient: to,
                    sent_utc: 0,
                    format: crate::messages::FORMAT_PLAIN.into(),
                    text: "a".repeat(4 << 20),
                },
            )
            .unwrap();
        assert_eq!(bomb.parts, 1);
        drop(storages);
        a.message_send("phone", "after the bomb").unwrap();

        let calls = Arc::new(StorageCalls::default());
        phone.count_storage_calls(calls.clone());
        let texts: Vec<String> = phone
            .message_list()
            .unwrap()
            .into_iter()
            .map(|l| l.text)
            .collect();
        assert_eq!(texts, vec!["after the bomb".to_string()]);
        assert_eq!(calls.snapshot().letter_gets, 2);
        let seen = phone.load_letters().unwrap().seen;
        assert_eq!(
            seen.get("box").map(|s| s.len()),
            Some(2),
            "the bomb is remembered as refused, not read again"
        );
        let again = Arc::new(StorageCalls::default());
        phone.count_storage_calls(again.clone());
        assert_eq!(phone.message_list().unwrap().len(), 1);
        assert_eq!(again.snapshot().letter_gets, 0);
    }
}
