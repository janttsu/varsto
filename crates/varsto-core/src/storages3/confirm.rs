// SPDX-License-Identifier: AGPL-3.0-only
//! Checking, right before a copy goes, that the copies it relies on are
//! really there. The ledger says where packs were stored; a storage can
//! lose them behind Varsto's back (a full disk, a host that deletes, a
//! bucket emptied by hand). Everything that removes a copy (a drain, a
//! move, freeing a local file, dropping cached blocks, garbage collection)
//! first checks each copy it counts on with [`confirm`] and keeps its own
//! copy when one does not answer.
//!
//! How hard a storage is checked ([`Check`]):
//! - [`Check::Length`]: the pack is there and at least as long as the block's
//!   place in it says (one byte read at the place's end).
//! - [`Check::Hash`]: the block is read back and hashed against its name (a
//!   storage whose listing is not trusted, such as a server you do not
//!   trust; a pack whose places are not known is read back whole).
//! - [`Check::Presence`]: the object exists (cold storage, which cannot be
//!   read without a restore).

use crate::crypto;
use crate::ledger3::{BlockMapView, LedgerView, ObjectBin, PackId, Place};
use crate::packs::pack_key;
use crate::storage::{Storage, MAX_PACK};

/// How a copy is checked before another copy goes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Check {
    /// Present and long enough (one byte read at the end of the place).
    #[default]
    Length,
    /// Read back and hashed against its name.
    Hash,
    /// Present (cold storage).
    Presence,
}

/// A copy something relies on before it removes another.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Relied {
    /// A block on `storage`: any of `places` (in packs the ledger shows
    /// there) holds it.
    Block {
        storage: String,
        object: ObjectBin,
        places: Vec<Place>,
    },
    /// A whole pack on `storage` (its members are not known here).
    Pack { storage: String, pack: PackId },
}

impl Relied {
    pub fn storage(&self) -> &str {
        match self {
            Relied::Block { storage, .. } | Relied::Pack { storage, .. } => storage,
        }
    }
}

/// The copies of `object` on `storage` that a removal relies on: its live
/// places in packs the view shows held there.
pub fn block_on(
    view: &LedgerView,
    map: &impl BlockMapView,
    object: &ObjectBin,
    storage: &str,
) -> Relied {
    let places = view
        .block_places(object, map)
        .into_iter()
        .filter(|p| !p.marked && p.storages.iter().any(|s| s == storage))
        .map(|p| p.place)
        .collect();
    Relied::Block {
        storage: storage.to_string(),
        object: *object,
        places,
    }
}

fn short(id: &[u8; 32]) -> String {
    hex::encode(&id[..6])
}

/// Check one relied-on copy on `st` (the storage it names). `Err` says
/// why it does not count: missing, too short, damaged or unreadable.
pub fn confirm(st: &dyn Storage, relied: &Relied, check: Check) -> Result<(), String> {
    let name = relied.storage();
    match relied {
        Relied::Pack { pack, .. } => {
            let key = pack_key(&hex::encode(pack));
            if check == Check::Presence {
                return match st.exists(&key) {
                    Ok(true) => Ok(()),
                    Ok(false) => Err(format!("pack {} is not on {name}", short(pack))),
                    Err(e) => Err(format!("{name} cannot be checked: {e:#}")),
                };
            }
            match st.get_bounded(&key, MAX_PACK) {
                Ok(Some(b)) if crypto::hash(&b) == *pack => Ok(()),
                Ok(Some(_)) => Err(format!("pack {} on {name} is damaged", short(pack))),
                Ok(None) => Err(format!("pack {} is not on {name}", short(pack))),
                Err(e) => Err(format!("{name} cannot be read: {e:#}")),
            }
        }
        Relied::Block { object, places, .. } => {
            if places.is_empty() {
                return Err(format!(
                    "the ledger shows no place of block {} on {name}",
                    short(object)
                ));
            }
            let mut why = String::new();
            for p in places {
                let key = pack_key(&hex::encode(p.pack));
                let got = match check {
                    Check::Presence => st.exists(&key).map(|ok| {
                        if ok {
                            None
                        } else {
                            Some(format!("pack {} is not on {name}", short(&p.pack)))
                        }
                    }),
                    Check::Length => {
                        let end = u64::from(p.offset) + u64::from(p.len.max(1)) - 1;
                        st.get_range(&key, end, 1).map(|b| match b {
                            Some(b) if b.len() == 1 => None,
                            Some(_) => Some(format!(
                                "pack {} on {name} is shorter than the ledger says",
                                short(&p.pack)
                            )),
                            None => Some(format!("pack {} is not on {name}", short(&p.pack))),
                        })
                    }
                    Check::Hash => st
                        .get_range(&key, u64::from(p.offset), u64::from(p.len))
                        .map(|b| match b {
                            Some(b) if crypto::hash(&b) == *object => None,
                            Some(_) => Some(format!(
                                "block {} in pack {} on {name} does not match its name",
                                short(object),
                                short(&p.pack)
                            )),
                            None => Some(format!("pack {} is not on {name}", short(&p.pack))),
                        }),
                };
                match got {
                    Ok(None) => return Ok(()),
                    Ok(Some(w)) => why = w,
                    Err(e) => why = format!("{name} cannot be read: {e:#}"),
                }
            }
            Err(why)
        }
    }
}
