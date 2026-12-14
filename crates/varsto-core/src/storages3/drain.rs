// SPDX-License-Identifier: AGPL-3.0-only
//! Draining or removing a storage, and quota usage, in packs (design
//! sections 4 and 13; spec section 44). A drain works through the packs the
//! ledger shows held on the storage. For each pack it asks what the blocks
//! in it need: the copies a block keeps without this storage (live places
//! on other storages, counting the folder's other packs) must still meet
//! the folder's copy rules as far as they were met before (capped at what
//! was there), and a block is never left without a copy. Missing copies are
//! whole copies of the pack onto the folder's other storages
//! ([`super::moves::run_drain`] writes and checks them), and only then is
//! the pack dropped. A block the local file state does not list is not
//! unused: that state can be older than the block map, and so can the map
//! be older than the writer's map record. Such a pack is dropped only when
//! another readable copy is known (a copy this device has seen on another
//! storage, or a confirmed replica). A pack whose needs cannot be met
//! elsewhere is a refusal: the drain stays unfinished and says what is
//! missing.

use std::collections::{BTreeSet, HashMap, HashSet};

use anyhow::Result;

use super::moves::members_of_packs;
use crate::blockmap::MapTable;
use crate::ledger3::events::class_bytes;
use crate::ledger3::{DeviceBin, FolderBin, LedgerView, ObjectBin, PackId};
use crate::policy::{place_phrase, Policy};

/// What a storage holds, counted from the ledger: whole packs (padding
/// included, the storage holds it).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Usage {
    pub bytes: u64,
    pub packs: u64,
}

/// A storage's use against its quota: the packs claimed on it and not
/// dropped.
pub fn storage_usage(view: &LedgerView, storage: &str) -> Usage {
    let mut u = Usage::default();
    for (_, r) in view.packs_on(storage) {
        u.packs += 1;
        u.bytes += class_bytes(r.class).unwrap_or(0);
    }
    u
}

/// What a folder's blocks need, for a drain.
#[derive(Clone, Debug, Default)]
pub struct DrainNeeds {
    pub name: String,
    /// The folder's copy rules (verification left out), if it has any.
    pub rules: Option<Policy>,
    /// Storages the folder's packs may be copied to (placement, drained and
    /// full storages left out), warm ones first.
    pub targets: Vec<String>,
    /// Blocks current files and known snapshots use; `None`: unknown, all
    /// live blocks count.
    pub referenced: Option<HashSet<ObjectBin>>,
    /// Files, trash or snapshots here are older than the block map, or the
    /// map here is older than a record the ledger has announced. Blocks
    /// `referenced` omits are not unused, and a pack is not deleted on
    /// that basis.
    pub state_behind: bool,
    /// Keep the number of copies where a target can take one: a pack whose
    /// blocks keep their rules without this storage is still copied to the
    /// first target that lacks it (a drain moves data; a removal only keeps
    /// what the rules need).
    pub replace: bool,
}

/// The copies of a block (storage, place) before a drain and without the
/// draining storage.
type BlockSides = (Vec<(String, String)>, Vec<(String, String)>);

/// One pack on the draining storage, worked out.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DrainItem {
    pub pack: PackId,
    pub class: u8,
    pub folder: Option<FolderBin>,
    /// Storages to copy the whole pack to first (empty: the copies it
    /// needs are there already).
    pub copy_to: Vec<String>,
    /// Blocks in the pack that something still uses.
    pub needed_blocks: u64,
    /// Those blocks' objects, when the map explains the pack (empty when
    /// it does not: nothing can then be produced from local files).
    pub objects: Vec<ObjectBin>,
    /// Why the copies that stay do not hold even with `copy_to`.
    pub shortfall: Option<String>,
    /// The copies elsewhere this plan counted on to let the pack go (not
    /// those of `copy_to`, which the run writes and reads back): the run
    /// checks each right before the drop and keeps the pack when one does
    /// not answer ([`super::confirm`]).
    pub relies_on: Vec<super::confirm::Relied>,
    /// Per block, the copies elsewhere the plan counted and the rules they
    /// must keep: right before the drop only the copies that check out
    /// count ([`DrainItem::recheck`]).
    pub needs_after: Vec<CopyNeed>,
    /// The storages the run copies the pack to first, with their places.
    pub copy_places: Vec<(String, String)>,
    /// The folder's name, for reasons.
    pub folder_name: String,
    /// Local state is behind the block map: a copy this device has seen
    /// must check out too.
    pub seen_needed: bool,
}

/// One block's copies elsewhere as the plan counted them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CopyNeed {
    /// The block (none when the map does not explain the pack: then the
    /// whole pack is checked on each storage).
    pub object: Option<ObjectBin>,
    /// (storage, place) of each copy that stays.
    pub after: Vec<(String, String)>,
    /// The folder's rules as they apply to this block (none: one copy).
    pub rules: Option<Policy>,
}

impl DrainItem {
    /// Right before the drop: check the copies the plan counted (`check`)
    /// and count only those that check out, as one per place on disk
    /// (`same`: two names of one directory or bucket give one key, and the
    /// draining storage's own key never counts), plus the storages the run
    /// copies to first. A copy that cannot be checked here (a storage this
    /// device does not have, a disk away) is left out, not waited for.
    /// `Err` says why the pack stays.
    pub fn recheck(
        &self,
        source: &str,
        check: &dyn Fn(&super::confirm::Relied) -> Result<(), String>,
        same: &dyn Fn(&str) -> String,
    ) -> Result<(), String> {
        use super::confirm::Relied;
        let mut cache: Vec<(Relied, Result<(), String>)> = Vec::new();
        let mut failures: Vec<String> = Vec::new();
        let mut run = |r: Relied, failures: &mut Vec<String>| -> bool {
            if let Some((_, res)) = cache.iter().find(|(c, _)| *c == r) {
                return res.is_ok();
            }
            let res = check(&r);
            if let Err(why) = &res {
                if !failures.contains(why) {
                    failures.push(why.clone());
                }
            }
            let ok = res.is_ok();
            cache.push((r, res));
            ok
        };
        let own = same(source);
        let why_not = |failures: &[String]| -> String {
            if failures.is_empty() {
                String::new()
            } else {
                format!(" ({})", failures.join("; "))
            }
        };
        for need in &self.needs_after {
            let mut have: Vec<(String, String)> = Vec::new();
            let mut keys: Vec<String> = Vec::new();
            for (s, place) in &need.after {
                let key = same(s);
                if key == own {
                    let why = format!(
                        "{s} is the same storage as {source} under another name: it is not another copy"
                    );
                    if !failures.contains(&why) {
                        failures.push(why);
                    }
                    continue;
                }
                if keys.contains(&key) {
                    continue;
                }
                let ok = if self.copy_to.contains(s) {
                    true
                } else {
                    let relied = match need.object {
                        Some(o) => self
                            .relies_on
                            .iter()
                            .find(|r| {
                                matches!(r, Relied::Block { storage, object, .. } if storage == s && *object == o)
                            })
                            .cloned(),
                        None => Some(Relied::Pack {
                            storage: s.clone(),
                            pack: self.pack,
                        }),
                    };
                    match relied {
                        Some(r) => run(r, &mut failures),
                        None => false,
                    }
                };
                if ok {
                    keys.push(key);
                    have.push((s.clone(), place.clone()));
                }
            }
            for (s, place) in &self.copy_places {
                let key = same(s);
                if key != own && !keys.contains(&key) {
                    keys.push(key);
                    have.push((s.clone(), place.clone()));
                }
            }
            if have.is_empty() {
                return Err(format!(
                    "no other copy of a block of {} checks out now{}",
                    self.folder_name,
                    why_not(&failures)
                ));
            }
            if let Some(w) = shortfall(&self.folder_name, &have, need.rules.as_ref()) {
                return Err(format!(
                    "counting only the copies that check out now, {w}{}",
                    why_not(&failures)
                ));
            }
        }
        if self.seen_needed {
            let seen: Vec<Relied> = self
                .relies_on
                .iter()
                .filter(|r| matches!(r, Relied::Pack { .. }) && same(r.storage()) != own)
                .cloned()
                .collect();
            if !seen.into_iter().any(|r| run(r, &mut failures)) {
                return Err(format!(
                    "local state of {} is behind the block map and no copy this device has seen checks out now{}",
                    self.folder_name,
                    why_not(&failures)
                ));
            }
        }
        Ok(())
    }
}

/// A drain worked out from the ledger and the maps.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DrainPlan {
    pub storage: String,
    /// Packs that only have to be dropped come first, then the others.
    pub items: Vec<DrainItem>,
    pub packs_to_drop: u64,
    pub packs_to_copy: u64,
    pub bytes_to_copy: u64,
    pub packs_blocked: u64,
    pub reasons: Vec<String>,
}

impl DrainPlan {
    /// The drain cannot finish while any pack is blocked: the storage is
    /// not removed while a place is the only live one.
    pub fn refusal(&self) -> Option<String> {
        (self.packs_blocked > 0).then(|| {
            format!(
                "{} pack{} on {} cannot be moved off it: {}",
                self.packs_blocked,
                if self.packs_blocked == 1 { "" } else { "s" },
                self.storage,
                self.reasons.join("; ")
            )
        })
    }
}

const REASONS: usize = 5;

/// Why the copies that stay do not hold, or `None` when they do. `after`
/// is (storage, place) of the remaining live copies.
pub fn shortfall(
    folder: &str,
    after: &[(String, String)],
    rules: Option<&Policy>,
) -> Option<String> {
    if after.is_empty() {
        return Some(format!(
            "a block of {folder} has no other copy and no other storage can take one: add another storage"
        ));
    }
    let r = rules?;
    for (place, n) in &r.min_per_place {
        let have = after.iter().filter(|(_, p)| p == place).count() as u32;
        if have < *n {
            return Some(format!(
                "folder {folder} needs {n} cop{} {} and no other storage there can take {}: add another {place} storage or lower the policy",
                if *n == 1 { "y" } else { "ies" },
                place_phrase(place),
                if *n - have == 1 { "it" } else { "them" }
            ));
        }
    }
    if (after.len() as u32) < r.min_copies {
        return Some(format!(
            "folder {folder} needs {} copies and no other storage can take another one: add another storage or lower the policy",
            r.min_copies
        ));
    }
    None
}

/// A live block that local state does not list may be dropped only when
/// another readable copy is known and local state is not behind the block
/// map. `seen_elsewhere`: this device's block map shows a live place on
/// another storage. `confirmed_replica`: a replica verified a pack that
/// holds the block.
pub fn unreferenced_may_drop(
    state_behind: bool,
    seen_elsewhere: bool,
    confirmed_replica: bool,
) -> bool {
    !state_behind && (seen_elsewhere || confirmed_replica)
}

/// A pack the local block map does not explain (no live members, a gap in
/// them, or the writer's map record newer than the table) may be dropped
/// only when this device has claimed or verified it on another storage, or
/// a replica has confirmed it.
pub fn unexplained_may_drop(seen_elsewhere: bool, confirmed_replica: bool) -> bool {
    seen_elsewhere || confirmed_replica
}

/// The writer's map record that lists `pack` is in `table` (a claim that
/// names no record has nothing to catch up with).
fn map_caught_up(view: &LedgerView, pack: &PackId, table: &MapTable) -> bool {
    let Some(rec) = view.pack(pack) else {
        return false;
    };
    if rec.map_seq == 0 {
        return true;
    }
    let Some(writer) = view.pack_writer(pack) else {
        return false;
    };
    table
        .marker(&writer)
        .is_some_and(|m| m.applied >= rec.map_seq)
}

/// Live members follow one another from offset 0. A gap is a member the
/// table does not list.
fn members_cover(rows: &[super::moves::PackMember]) -> bool {
    if rows.is_empty() {
        return false;
    }
    let mut rows: Vec<_> = rows.iter().collect();
    rows.sort_by_key(|r| r.place.offset);
    let mut at = 0u64;
    for r in rows {
        if u64::from(r.place.offset) != at {
            return false;
        }
        at += u64::from(r.place.len);
    }
    true
}

/// Other storages where this device has claimed or verified `pack`, and
/// replica storages that confirmed it.
fn pack_copies_seen(
    view: &LedgerView,
    pack: &PackId,
    storage: &str,
    me: &DeviceBin,
) -> (Vec<String>, bool) {
    let mut seen = Vec::new();
    let mut replica = false;
    for c in view.copies(pack) {
        if c.storage == storage {
            continue;
        }
        let confirmed = c.storage.starts_with("replica:") && c.independently_verified;
        if confirmed {
            replica = true;
            seen.push(c.storage);
        } else if c.verified_by.contains(me) || c.claimed_by.contains(me) {
            seen.push(c.storage);
        }
    }
    (seen, replica)
}

/// A replica storage in `names` verified a pack that holds `object`.
fn replica_confirmed(
    view: &LedgerView,
    table: &MapTable,
    object: &ObjectBin,
    names: &[(String, String)],
) -> bool {
    let replicas: Vec<&str> = names
        .iter()
        .filter(|(s, _)| s.starts_with("replica:"))
        .map(|(s, _)| s.as_str())
        .collect();
    if replicas.is_empty() {
        return false;
    }
    view.block_places(object, table).into_iter().any(|p| {
        p.storages.iter().any(|s| replicas.contains(&s.as_str()))
            && view
                .copies(&p.place.pack)
                .into_iter()
                .any(|c| c.storage.starts_with("replica:") && c.independently_verified)
    })
}

/// The rules capped at what the copies met before.
fn capped(rules: &Policy, before: &[(String, String)]) -> Policy {
    Policy {
        min_copies: rules.min_copies.min(before.len() as u32),
        min_per_place: rules
            .min_per_place
            .iter()
            .map(|(p, n)| {
                let have = before.iter().filter(|(_, bp)| bp == p).count() as u32;
                (p.clone(), (*n).min(have))
            })
            .collect(),
        verified_within_days: None,
    }
}

/// Work out draining `storage`. `tables` are the maps of the folders
/// (folder to table), `needs` what each folder's blocks need, `place_of`
/// the place of a storage, `fallback_targets` where packs of no known
/// folder may be copied. Packs of a folder with no map here are treated as
/// packs of no folder: they need one other copy this device has seen, or
/// a confirmed replica. `me` is this device: its own claims and
/// verifications are the copies it has seen.
pub fn drain_plan(
    view: &LedgerView,
    storage: &str,
    tables: &HashMap<FolderBin, &MapTable>,
    needs: &HashMap<FolderBin, DrainNeeds>,
    place_of: &dyn Fn(&str) -> String,
    fallback_targets: &[String],
    me: &DeviceBin,
) -> Result<DrainPlan> {
    let mut plan = DrainPlan {
        storage: storage.to_string(),
        ..Default::default()
    };
    let mut on: Vec<(PackId, u8)> = view
        .packs_on(storage)
        .map(|(id, r)| (*id, r.class))
        .collect();
    on.sort_unstable();
    // Members per folder, one scan of each table.
    let mut by_folder: HashMap<FolderBin, HashSet<PackId>> = HashMap::new();
    for (id, _) in &on {
        if let Some(f) = view.pack_folder(id) {
            if tables.contains_key(&f) {
                by_folder.entry(f).or_default().insert(*id);
            }
        }
    }
    let mut members = HashMap::new();
    for (f, set) in &by_folder {
        members.extend(members_of_packs(tables[f], set)?);
    }
    let push_reason = |list: &mut Vec<String>, why: String| {
        if !list.contains(&why) && list.len() < REASONS {
            list.push(why);
        }
    };
    for (pack, class) in on {
        let folder = view.pack_folder(&pack).filter(|f| tables.contains_key(f));
        let holders: BTreeSet<String> = view.holders(&pack).into_iter().map(String::from).collect();
        let mut item = DrainItem {
            pack,
            class,
            folder,
            copy_to: Vec::new(),
            needed_blocks: 0,
            objects: Vec::new(),
            shortfall: None,
            relies_on: Vec::new(),
            needs_after: Vec::new(),
            copy_places: Vec::new(),
            folder_name: String::new(),
            seen_needed: false,
        };
        let need = folder.and_then(|f| needs.get(&f));
        let name = need.map(|n| n.name.as_str()).unwrap_or("the vault");
        item.folder_name = name.to_string();
        // The block of each entry of `afters` (none: the whole pack).
        let mut sides_of: Vec<Option<ObjectBin>> = Vec::new();
        let state_behind = need.is_some_and(|n| n.state_behind);
        let referenced = need.and_then(|n| n.referenced.as_ref());
        // The copies each needed block keeps without this storage.
        let mut afters: Vec<BlockSides> = Vec::new();
        let mut needed_objects: Vec<ObjectBin> = Vec::new();
        let rows = members.get(&pack);
        let explained = folder.is_some_and(|f| {
            map_caught_up(view, &pack, tables[&f]) && rows.is_some_and(|r| members_cover(r))
        });
        if let (true, Some(f), Some(live)) = (explained, folder, rows) {
            let table = tables[&f];
            for m in live {
                // A replica's copy that no device of the vault read back
                // itself does not count (F-045).
                let before: Vec<(String, String)> =
                    super::copies::safe_block_copies(view, table, &m.object)
                        .into_iter()
                        .map(|s| {
                            let p = place_of(&s);
                            (s, p)
                        })
                        .collect();
                let after: Vec<(String, String)> = before
                    .iter()
                    .filter(|(s, _)| s != storage)
                    .cloned()
                    .collect();
                // Every copy counted here is checked before the drop.
                for (s, _) in &after {
                    item.relies_on
                        .push(super::confirm::block_on(view, table, &m.object, s));
                }
                // Not listed by local state. That state can be older than
                // the map: omitting the block is not a reason to drop the
                // pack unless another readable copy is already known.
                let listed = referenced.is_none_or(|r| r.contains(&m.object));
                if !listed {
                    let seen = after.iter().any(|(s, _)| !s.starts_with("replica:"));
                    let replica = replica_confirmed(view, table, &m.object, &after);
                    if unreferenced_may_drop(state_behind, seen, replica) {
                        // Unused: one copy that checks out is enough.
                        item.needs_after.push(CopyNeed {
                            object: Some(m.object),
                            after,
                            rules: None,
                        });
                        continue;
                    }
                }
                afters.push((before, after));
                sides_of.push(Some(m.object));
                needed_objects.push(m.object);
            }
        } else {
            // The map does not explain the pack. A claim this device has
            // not seen is not a copy that lets the bytes go; a confirmed
            // replica is.
            // Only copies this device has claimed or verified, and
            // confirmed replicas. Anything else is not a copy that lets
            // the bytes go; the pack stays, or is copied first.
            let (seen, replica) = pack_copies_seen(view, &pack, storage, me);
            let mut names = vec![storage.to_string()];
            if unexplained_may_drop(!seen.is_empty(), replica) {
                for s in &seen {
                    if s != storage && !names.contains(s) {
                        names.push(s.clone());
                        // Its members are not known: the whole pack is
                        // read back there before this copy goes.
                        item.relies_on.push(super::confirm::Relied::Pack {
                            storage: s.clone(),
                            pack,
                        });
                    }
                }
            }
            let before: Vec<(String, String)> = names
                .into_iter()
                .map(|s| {
                    let p = place_of(&s);
                    (s, p)
                })
                .collect();
            let after = before
                .iter()
                .filter(|(s, _)| s != storage)
                .cloned()
                .collect();
            afters.push((before, after));
            sides_of.push(None);
        }
        item.needed_blocks = if folder.is_some() {
            afters.len() as u64
        } else {
            0
        };
        item.objects = needed_objects;
        if folder.is_some() && afters.is_empty() {
            // Every live block is unused and another readable copy is
            // known. The pack only has to be dropped.
            plan.items.push(item);
            plan.packs_to_drop += 1;
            continue;
        }
        let rules = need.and_then(|n| n.rules.as_ref());
        for ((before, after), object) in afters.iter().zip(&sides_of) {
            item.needs_after.push(CopyNeed {
                object: *object,
                after: after.clone(),
                rules: rules.map(|r| capped(r, before)),
            });
        }
        let candidates: &[String] = need
            .map(|n| n.targets.as_slice())
            .unwrap_or(fallback_targets);
        let mut added: Vec<(String, String)> = Vec::new();
        let lacking = |added: &[(String, String)]| -> Option<String> {
            afters.iter().find_map(|(before, after)| {
                let have: Vec<(String, String)> =
                    after.iter().chain(added.iter()).cloned().collect();
                let rules = rules.map(|r| capped(r, before));
                shortfall(name, &have, rules.as_ref())
            })
        };
        let mut why = lacking(&added);
        for t in candidates {
            if why.is_none() {
                break;
            }
            if t == storage || holders.contains(t) || added.iter().any(|(s, _)| s == t) {
                continue;
            }
            added.push((t.clone(), place_of(t)));
            item.copy_to.push(t.clone());
            why = lacking(&added);
        }
        if why.is_none()
            && item.copy_to.is_empty()
            && !afters.is_empty()
            && need.is_some_and(|n| n.replace)
        {
            // Only where some needed block has no live place yet: blocks
            // another pack (a device's upload from its files) already put
            // there need no copy of this pack.
            if let Some(t) = candidates.iter().find(|t| {
                t.as_str() != storage
                    && !holders.contains(*t)
                    && afters
                        .iter()
                        .any(|(_, after)| !after.iter().any(|(s, _)| s == *t))
            }) {
                item.copy_to.push(t.clone());
            }
        }
        // Behind the block map: do not delete on the strength of places
        // the local state has not caught up with. A copy this device has
        // claimed or verified elsewhere, or a confirmed replica, may go;
        // so may a pack this run copies first (that copy is read back).
        if state_behind && why.is_none() && item.copy_to.is_empty() {
            let (seen, replica) = pack_copies_seen(view, &pack, storage, me);
            for s in seen.iter().filter(|s| *s != storage) {
                item.relies_on.push(super::confirm::Relied::Pack {
                    storage: s.clone(),
                    pack,
                });
            }
            item.seen_needed = !replica;
            if !unexplained_may_drop(!seen.is_empty(), replica) {
                why = Some(format!(
                    "local state of {name} is behind the block map: a pack is not deleted until this device has caught up, or a copy it has seen (or a confirmed replica) holds it"
                ));
            }
        }
        item.shortfall = why;
        item.copy_places = added;
        // The pack copied there is read back by the run itself.
        let copy_to = item.copy_to.clone();
        item.relies_on
            .retain(|r| !copy_to.iter().any(|t| t == r.storage()));
        item.relies_on.dedup();
        match &item.shortfall {
            Some(w) => {
                plan.packs_blocked += 1;
                push_reason(&mut plan.reasons, w.clone());
            }
            None if item.copy_to.is_empty() => plan.packs_to_drop += 1,
            None => {
                plan.packs_to_copy += 1;
                plan.bytes_to_copy += class_bytes(class).unwrap_or(0) * item.copy_to.len() as u64;
            }
        }
        plan.items.push(item);
    }
    // Packs that need nothing first, then the rest.
    plan.items
        .sort_by_key(|i| (!i.copy_to.is_empty(), i.shortfall.is_some(), i.pack));
    Ok(plan)
}

#[cfg(test)]
mod verdict_tests {
    use super::{unexplained_may_drop, unreferenced_may_drop};

    #[test]
    fn an_unreferenced_block_is_not_dropped_without_a_copy_or_while_behind() {
        assert!(!unreferenced_may_drop(false, false, false));
        assert!(unreferenced_may_drop(false, true, false));
        assert!(unreferenced_may_drop(false, false, true));
        // Local state is behind the block map: do not delete on the
        // strength of a block it does not list, even when a place exists.
        assert!(!unreferenced_may_drop(true, true, true));
    }

    #[test]
    fn an_unexplained_pack_needs_a_seen_copy_or_a_confirmed_replica() {
        assert!(!unexplained_may_drop(false, false));
        assert!(unexplained_may_drop(true, false));
        assert!(unexplained_may_drop(false, true));
    }
}
