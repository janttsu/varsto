// SPDX-License-Identifier: AGPL-3.0-only
//! Draining a storage: emptying it onto the other storages without ever
//! weakening a folder's copies (`docs/spec/alpha-0-format.md` sections 44
//! and 77.9).
//!
//! Starting a drain publishes it with the storage's shared settings
//! (`quotas`), so no device writes new blocks there any more and the
//! folders' placement leaves it out (`data_moves::WriteTargets`); the
//! storage stays readable. The device that started it (the driver) then
//! works through the packs the ledger shows held on the storage
//! (`storages3::drain`), in runs (the service runs one after every sync),
//! within a daily budget of bytes downloaded. A drain downloads as little
//! as it can; per pack the order of preference is:
//!
//! 1. Drop only. The pack's blocks already have the copies they need
//!    elsewhere: no bytes move. These packs go first and in every run, as
//!    copies appear.
//! 2. Upload first. The blocks the other storages lack are produced from
//!    local files: a run first pushes this device's folders (the ordinary
//!    upload of a sync, which writes every block of a current file that a
//!    wanted storage lacks, the replacement storage included), and every
//!    other device's sync round does the same for what it holds (the
//!    manifests' `held` flags say who can). Nothing is downloaded. A pack
//!    whose missing blocks another device holds waits for that device
//!    ("waiting for uploads") and becomes a drop when the copies appear. The
//!    driver does not read such a pack from the storage while the wait lasts;
//!    it ends when no copy has appeared and no pack has left the storage
//!    for `UPLOAD_GRACE_SECS` (a device that is away), and the pack then
//!    takes the next way.
//! 3. Download. Only a pack with a block no device can produce (selective
//!    sync, the files gone, a version only the history or the trash keeps,
//!    a pack the block map does not explain) is copied whole: read from
//!    the cheapest holder (known egress prices, free first; without prices
//!    the old order: another storage that holds it, then this one), checked
//!    against the pack id, written to the folder's other storages and read
//!    back (a cold target is checked by name only). Bytes read are counted
//!    and bounded by the daily budget.
//!
//! For every pack the copies its blocks keep without this storage are
//! worked out the same way: the folder's placement says which storages take
//! the folder's blocks (storages being drained and storages at their quota
//! excepted), and the copies dropping this one leaves must still meet the
//! folder's policy as far as the copies met it before (its minimum count
//! and per-place minimums, capped at what was there). A block is never left
//! without a copy.
//!
//! A pack is recorded as dropped (`pack_dropped`, sealed and pushed) and
//! deleted from the storage only when those copies are there. A pack whose
//! blocks' policy cannot be met elsewhere stays, and the drain reports what
//! is missing.
//! 4. When the storage holds no pack, every record, ledger batch, manifest
//!    and thumbnail there is copied to the other storages that hold
//!    records, and the drain is published as finished ("drained"): no device
//!    writes to the storage or reads records from it any more. With
//!    "remove when empty" the driver then removes it.
//!
//! A run that stops halfway is carried on by the next one: copies already
//! made are found on their storages, drops already recorded are not made
//! twice, and packs recorded as dropped are deleted at the end.
use super::placement::fmt_size;
use super::quotas::QuotaGate;
use super::*;
use crate::advice::{add_cost, Costs};
use crate::storage_settings::{DrainPhase, DrainSetting};

/// Packs per ledger batch: their drops are sealed and pushed before any of
/// them is deleted.
const DRAIN_GROUP: usize = 16;
/// How many distinct reasons a report lists.
const REASONS: usize = 10;
/// Local progress of the drains this device drives.
const STATE_FILE: &str = "drains.json";
/// How long packs wait for other devices' uploads when nothing moves (no
/// pack leaves the storage) before they are downloaded instead.
pub const UPLOAD_GRACE_SECS: i64 = 3 * 86_400;
/// The service's share per run (the daily budget applies as well).
pub const SERVICE_RUN_BYTES: u64 = 2 << 30;
pub const SERVICE_RUN_ITEMS: usize = 4096;

/// How a drain is started.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct DrainOptions {
    pub remove_when_empty: bool,
    pub budget_bytes_per_day: Option<u64>,
    pub confirm_cold_read: bool,
}

/// How much one run may do (besides the daily budget).
#[derive(Clone, Debug, Default)]
pub struct DrainRunLimits {
    pub max_items: Option<usize>,
    pub max_bytes: Option<u64>,
    /// Do not push this device's folders first (the service has just
    /// synced them).
    pub skip_push: bool,
}

impl DrainRunLimits {
    /// What the background service does per run.
    pub fn service() -> Self {
        DrainRunLimits {
            max_items: Some(SERVICE_RUN_ITEMS),
            max_bytes: Some(SERVICE_RUN_BYTES),
            skip_push: true,
        }
    }
}

/// What draining a storage takes, worked out from the ledger.
#[derive(Clone, Debug, Default, Serialize)]
pub struct DrainPlan {
    pub storage: String,
    pub cold: bool,
    /// Blocks the ledger places on the storage, and their bytes.
    pub blocks: u64,
    pub bytes: u64,
    /// Of those, blocks whose copies elsewhere already suffice.
    pub blocks_drop_only: u64,
    /// Blocks (and their packs) that devices can upload from local files:
    /// nothing is downloaded for them.
    pub blocks_upload_first: u64,
    pub packs_upload_first: u64,
    /// Packs that have to be downloaded: some block cannot be produced
    /// from any device's files.
    pub packs_to_download: u64,
    /// Blocks copied from the storages (downloaded) first, and the bytes
    /// written for them (a block written to two storages counts twice).
    pub blocks_to_copy: u64,
    pub bytes_to_copy: u64,
    /// Bytes written per receiving storage.
    pub targets: BTreeMap<String, u64>,
    /// Bytes of the packs to download that are read from the storage
    /// itself (the rest comes from this device, its block cache or another
    /// storage).
    pub bytes_read_here: u64,
    /// Egress and retrieval of those reads, from the price data.
    pub egress_cost: Costs,
    /// What the storage still bills for its minimum storage duration.
    pub early_deletion_cost: Costs,
    pub budget_bytes_per_day: Option<u64>,
    /// Days the copies take at the daily budget.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub days_at_budget: Option<f64>,
    /// Blocks that cannot leave now, and why (distinct reasons).
    pub blocks_blocked: u64,
    pub blocked: Vec<String>,
    /// Why the records cannot be moved, if they cannot.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub records_blocked: Option<String>,
    /// "ok": every block keeps its folder's policy without this storage;
    /// "blocked": some cannot (see `blocked`).
    pub policy: String,
    pub notes: Vec<String>,
    pub summary: String,
}

/// What one run did.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
pub struct DrainRunReport {
    pub storage: String,
    pub blocks_copied: u64,
    pub bytes_copied: u64,
    pub copies_verified: u64,
    pub blocks_dropped: u64,
    pub bytes_dropped: u64,
    pub packs_dropped: u64,
    /// Packs left for other devices' uploads (not read from the storage),
    /// and their blocks.
    pub packs_waiting_upload: u64,
    pub blocks_waiting_upload: u64,
    /// Packs this run downloaded (copied whole to other storages) and the
    /// bytes read for them from any storage.
    pub packs_downloaded: u64,
    pub bytes_downloaded: u64,
    /// Objects deleted from the storage (blocks, and leftovers at the end).
    pub objects_deleted: u64,
    /// Blocks that stay for now, with a few reasons.
    pub blocks_kept: u64,
    pub kept: Vec<String>,
    /// Blocks left for later runs (budget or run limit).
    pub blocks_left_for_later: u64,
    pub records_copied: u64,
    /// The storage holds nothing Varsto needs any more.
    pub drained: bool,
    /// And was removed from this device's configuration.
    pub removed: bool,
    pub summary: String,
}

/// A drain as `storage drain status` shows it.
#[derive(Clone, Debug, Serialize)]
pub struct DrainStatus {
    pub storage: String,
    /// "draining", "blocked" (only blocks that cannot leave are left) or "drained".
    pub phase: String,
    pub started_utc: i64,
    pub driver: String,
    pub driven_here: bool,
    pub remove_when_empty: bool,
    pub budget_bytes_per_day: Option<u64>,
    pub confirm_cold_read: bool,
    pub blocks_left: u64,
    pub bytes_left: u64,
    /// Packs waiting for devices to upload their blocks (as of the last
    /// run on the driver), and those blocks.
    pub packs_waiting_upload: u64,
    pub blocks_waiting_upload: u64,
    /// Packs dropped since the drain started (the driver's count).
    pub packs_dropped: u64,
    /// Packs that needed a download and the bytes downloaded for them.
    pub packs_downloaded: u64,
    pub bytes_downloaded: u64,
    /// Bytes on the storage when the drain started (known to the driver).
    pub bytes_at_start: Option<u64>,
    /// By bytes; 100 once nothing is left.
    pub percent: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub eta_utc: Option<i64>,
    pub bytes_today: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_run_utc: Option<i64>,
    pub blocked: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
    pub summary: String,
}

/// This device's progress on a drain it drives.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct DrainState {
    started_utc: i64,
    bytes_at_start: u64,
    /// UTC day (days since the epoch) `bytes_today` counts.
    day: i64,
    bytes_today: u64,
    bytes_moved: u64,
    last_run_utc: Option<i64>,
    #[serde(default)]
    blocked: Vec<String>,
    /// The last run moved nothing because of `blocked`.
    #[serde(default)]
    stalled: bool,
    last_error: Option<String>,
    /// When a pack last left the storage (or the drain started): the wait
    /// for other devices' uploads ends `UPLOAD_GRACE_SECS` after it.
    #[serde(default)]
    progress_utc: i64,
    /// Packs the ledger placed on the storage at the end of the last run.
    #[serde(default)]
    last_left: Option<u64>,
    #[serde(default)]
    packs_waiting_upload: u64,
    #[serde(default)]
    blocks_waiting_upload: u64,
    #[serde(default)]
    packs_dropped: u64,
    #[serde(default)]
    packs_downloaded: u64,
    #[serde(default)]
    bytes_downloaded: u64,
}

/// A drain worked out from the ledger and the folders' block maps: the
/// pack-level plan (with what the quotas and the cold-read rule leave
/// out marked as blocked) and the report of it.
struct DrainWork {
    packs: crate::storages3::DrainPlan,
    plan: DrainPlan,
    /// Packs a run leaves for other devices' uploads.
    waiting: HashSet<crate::ledger3::PackId>,
}

/// How `drain_work` treats packs whose missing blocks devices may upload.
enum UploadMode {
    /// A removal: every missing copy is a copy of the pack.
    Off,
    /// The plan: any pack whose blocks some device holds counts as an
    /// upload (nothing has been pushed yet).
    Estimate,
    /// A run, after this device pushed. Blocks only this device holds and
    /// did not upload are downloaded (unless its conditions held the push
    /// back, `held`); blocks other devices hold wait for them until
    /// `grace_over`.
    Run {
        grace_over: bool,
        held: HashSet<crate::ledger3::FolderBin>,
    },
}

/// Who can produce the missing blocks of a pack from local files.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Supply {
    /// A block no device holds (or the map does not name the blocks).
    Nobody,
    /// Some block is held by this device alone.
    Mine,
    /// Every block is held by some other device.
    Others,
}

/// The pack-level drain needs of every folder: (needs, tables).
type DrainInputs = (
    HashMap<crate::ledger3::FolderBin, crate::storages3::DrainNeeds>,
    HashMap<
        crate::ledger3::FolderBin,
        std::sync::Arc<std::sync::RwLock<crate::blockmap::MapTable>>,
    >,
);
fn push_reason(list: &mut Vec<String>, why: String) {
    if !list.contains(&why) && list.len() < REASONS {
        list.push(why);
    }
}

fn fmt_costs(c: &Costs) -> String {
    c.iter()
        .map(|(cur, v)| format!("{v:.2} {cur}"))
        .collect::<Vec<_>>()
        .join(" + ")
}

impl Engine {
    // ----- local progress ------------------------------------------------------

    fn drain_states(&self) -> BTreeMap<String, DrainState> {
        util::read_json_or_default(&self.home.join("state").join(STATE_FILE)).unwrap_or_default()
    }

    fn save_drain_state(&self, name: &str, st: Option<&DrainState>) -> Result<()> {
        let mut all = self.drain_states();
        match st {
            Some(s) => {
                all.insert(name.to_string(), s.clone());
            }
            None => {
                all.remove(name);
            }
        }
        util::write_json(&self.home.join("state").join(STATE_FILE), &all)
    }

    pub(super) fn forget_drain_state(&self, name: &str) {
        let _ = self.save_drain_state(name, None);
    }

    // ----- planning -----------------------------------------------------------

    /// What every folder's blocks need for a drain of `name` (the storages
    /// the packs may go to, the copy rules, the blocks something still
    /// uses), and the folders' block map tables.
    fn drain_inputs(
        &self,
        candidates: &[&StorageSpec],
        replace: bool,
        view: &crate::ledger3::LedgerView,
    ) -> Result<DrainInputs> {
        let mut needs = HashMap::new();
        let mut tables = HashMap::new();
        for rec in self.keyring.folders.values() {
            let Ok(folder) = members3::bin(&rec.folder_id) else {
                continue;
            };
            if let Some(t) = self.folder_table(rec)? {
                tables.insert(folder, t);
            }
            let all: Vec<String> = candidates.iter().map(|s| s.name().to_string()).collect();
            if rec.is_removed() {
                // Nothing needs a removed folder's blocks any more.
                needs.insert(
                    folder,
                    crate::storages3::DrainNeeds {
                        name: rec.name.clone(),
                        rules: None,
                        targets: all,
                        referenced: Some(HashSet::new()),
                        state_behind: false,
                        replace: false,
                    },
                );
                continue;
            }
            let rules = rec
                .effective_policy()
                .filter(|p| p.min_copies > 0 || p.min_per_place.values().any(|n| *n > 0))
                .map(|p| Policy {
                    verified_within_days: None,
                    ..p
                });
            let placed = self.write_targets(rec);
            let mut targets: Vec<String> = candidates
                .iter()
                .filter(|s| placed.wants(s.name(), None))
                .map(|s| s.name().to_string())
                .collect();
            if targets.is_empty() {
                targets = all;
            }
            // Warm storages first: a cold one is written, rarely read.
            targets.sort_by_key(|n| {
                candidates
                    .iter()
                    .any(|s| s.name() == n.as_str() && s.is_cold())
            });
            // Blocks of current files, of the trash and of the snapshots
            // this device has seen. Other writers' manifests count too:
            // the folder state on disk can be older than the block map.
            // Nothing known here: every live block counts.
            let me = self.me3();
            let mut refs: HashSet<crate::ledger3::ObjectBin> = HashSet::new();
            let mut known = false;
            let manifests = self.load_manifests(&folder);
            if rec.is_backup() {
                let blocks = self.backup_blocks_known(&rec.folder_id);
                if !blocks.is_empty() {
                    known = true;
                    refs.extend(
                        blocks
                            .into_iter()
                            .filter_map(|(_, o)| crate::storages3::object_bin(&o).ok()),
                    );
                }
            } else {
                let state = self.load_state(&rec.folder_id).ok();
                let have_state = state
                    .as_ref()
                    .is_some_and(|s| !s.files.is_empty() || !s.pending_remote.is_empty());
                for (d, v) in &manifests.views {
                    // This device's folder state is newer than its own
                    // manifest when a pull applied changes no push has
                    // published yet.
                    if *d == me && have_state {
                        continue;
                    }
                    if v.files.values().any(|f| !f.deleted) {
                        known = true;
                    }
                    refs.extend(v.files.values().flat_map(|f| f.objects().copied()));
                }
                if let Some(state) = state {
                    if have_state {
                        known = true;
                        for f in state
                            .files
                            .values()
                            .chain(state.pending_remote.values())
                            .filter(|f| !f.deleted)
                        {
                            for c in &f.chunks {
                                if let Ok(o) = crate::storages3::object_bin(&c.object) {
                                    refs.insert(o);
                                }
                            }
                        }
                    }
                }
                let trash = self.trash_chunks(&rec.folder_id);
                if !trash.is_empty() {
                    known = true;
                    for c in trash {
                        if let Ok(o) = crate::storages3::object_bin(&c.object) {
                            refs.insert(o);
                        }
                    }
                }
            }
            let referenced = known.then_some(refs);
            // Announced manifests, trash or map records this device has
            // not applied: local state is behind the block map.
            let mut state_behind = false;
            if let Some(t) = tables.get(&folder) {
                let guard = t.read().unwrap_or_else(|e| e.into_inner());
                let trash_at: HashMap<crate::record::Id16, u64> =
                    self.trash_applied(&rec.folder_id).into_iter().collect();
                for s in guard.streams() {
                    if !rec.is_backup()
                        && crate::gc3::stream_behind(
                            view,
                            crate::record::Kind::Manifest,
                            &folder,
                            &s.device,
                            manifests.applied(&s.device),
                        )
                    {
                        state_behind = true;
                    }
                    if crate::gc3::stream_behind(
                        view,
                        crate::record::Kind::Trash,
                        &folder,
                        &s.device,
                        trash_at.get(&s.device).copied().unwrap_or(0),
                    ) {
                        state_behind = true;
                    }
                    if crate::gc3::stream_behind(
                        view,
                        crate::record::Kind::BlockMap,
                        &folder,
                        &s.device,
                        s.applied,
                    ) {
                        state_behind = true;
                    }
                }
                drop(guard);
            }
            needs.insert(
                folder,
                crate::storages3::DrainNeeds {
                    name: rec.name.clone(),
                    rules,
                    targets,
                    referenced,
                    state_behind,
                    replace,
                },
            );
        }
        Ok((needs, tables))
    }

    /// Work out a drain of `name` from the ledger, taking room on the
    /// receiving storages from `gate`.
    fn drain_work(
        &self,
        name: &str,
        confirm_cold_read: bool,
        replace: bool,
        gate: &QuotaGate,
        mode: &UploadMode,
    ) -> Result<DrainWork> {
        let spec = self
            .config
            .storages
            .iter()
            .find(|s| s.name() == name)
            .cloned()
            .ok_or_else(|| anyhow!("unknown storage {name}"))?;
        let view = self.view3()?;
        let closed = self.closed_storages();
        let candidates: Vec<&StorageSpec> = self
            .config
            .storages
            .iter()
            .filter(|s| s.name() != name && !s.is_carrier() && !closed.contains(s.name()))
            .collect();
        let hot: BTreeSet<&str> = self
            .config
            .storages
            .iter()
            .filter(|s| !s.is_cold() && !s.is_carrier() && s.name() != name)
            .map(|s| s.name())
            .collect();
        let place_of = |n: &str| -> String {
            if n.starts_with("replica:") {
                return "replica".to_string();
            }
            self.config
                .storages
                .iter()
                .find(|s| s.name() == n && !s.is_carrier())
                .map(|s| s.place())
                .unwrap_or_else(|| "other".to_string())
        };
        let (needs, tables) = self.drain_inputs(&candidates, replace, &view)?;
        let guards: Vec<(
            crate::ledger3::FolderBin,
            std::sync::RwLockReadGuard<'_, crate::blockmap::MapTable>,
        )> = tables
            .iter()
            .map(|(f, t)| (*f, t.read().unwrap_or_else(|e| e.into_inner())))
            .collect();
        let refs: HashMap<crate::ledger3::FolderBin, &crate::blockmap::MapTable> =
            guards.iter().map(|(f, g)| (*f, &**g)).collect();
        let fallback: Vec<String> = candidates.iter().map(|s| s.name().to_string()).collect();
        let me = self.me3();
        let mut packs =
            crate::storages3::drain_plan(&view, name, &refs, &needs, &place_of, &fallback, &me)?;
        let price = self.storage_price(name);
        let now = util::now_utc();
        let mut plan = DrainPlan {
            storage: name.to_string(),
            cold: spec.is_cold(),
            ..Default::default()
        };
        let mut early = Costs::new();
        let mut quota_refused: BTreeSet<String> = BTreeSet::new();
        let mut waiting: HashSet<crate::ledger3::PackId> = HashSet::new();
        let mut held_cache: HashMap<crate::ledger3::FolderBin, crate::manifest3::HeldIndex> =
            HashMap::new();
        for item in packs.items.iter_mut() {
            let size = crate::ledger3::events::class_bytes(item.class).unwrap_or(0);
            let blocks = item.needed_blocks;
            plan.blocks += blocks;
            plan.bytes += size;
            let other_hot = view
                .holders(&item.pack)
                .iter()
                .any(|h| *h != name && hot.contains(h));
            // Upload first: devices that hold the missing blocks upload
            // them from their files, nothing is read from here.
            let mut upload = false;
            let mut wait = false;
            if item.shortfall.is_none() && !item.copy_to.is_empty() {
                let supply = if matches!(mode, UploadMode::Off) {
                    Supply::Nobody
                } else {
                    self.pack_supply(item, &me, &mut held_cache)
                };
                match mode {
                    UploadMode::Off => {}
                    UploadMode::Estimate => upload = supply != Supply::Nobody,
                    UploadMode::Run { grace_over, held } => {
                        wait = match supply {
                            Supply::Nobody => false,
                            Supply::Mine => item.folder.is_some_and(|f| held.contains(&f)),
                            Supply::Others => !*grace_over,
                        };
                        upload = wait;
                    }
                }
            }
            if item.shortfall.is_none()
                && !item.copy_to.is_empty()
                && !upload
                && spec.is_cold()
                && !confirm_cold_read
                && !other_hot
            {
                item.shortfall = Some(format!(
                    "the only copy to read is on cold storage {name}: confirm the cold read (retrieval fees and restore delays apply)"
                ));
            }
            if item.shortfall.is_none() {
                // Room on the storages that take a copy (their quotas count
                // size classes).
                let mut taken: Vec<String> = Vec::new();
                for t in &item.copy_to {
                    if gate.take_pack(t, size) {
                        taken.push(t.clone());
                    } else {
                        quota_refused.insert(t.clone());
                        item.shortfall = Some(format!(
                            "a pack of {} needs a copy on {t}, which has no room: {}",
                            item.folder
                                .and_then(|f| needs.get(&f))
                                .map(|n| n.name.as_str())
                                .unwrap_or("the vault"),
                            gate.message(t)
                        ));
                        break;
                    }
                }
                if item.shortfall.is_some() {
                    for t in taken {
                        gate.give_back_pack(&t, size);
                    }
                }
            }
            if let Some(why) = &item.shortfall {
                plan.blocks_blocked += blocks.max(1);
                push_reason(&mut plan.blocked, why.clone());
                continue;
            }
            if wait {
                waiting.insert(item.pack);
            }
            if item.copy_to.is_empty() {
                plan.blocks_drop_only += blocks;
            } else if upload {
                plan.packs_upload_first += 1;
                plan.blocks_upload_first += blocks;
            } else {
                plan.packs_to_download += 1;
                plan.blocks_to_copy += blocks;
                for t in &item.copy_to {
                    plan.bytes_to_copy += size;
                    *plan.targets.entry(t.clone()).or_default() += size;
                }
                if !other_hot {
                    plan.bytes_read_here += size;
                }
            }
            if let (Some(p), Some(c)) = (
                &price,
                view.copies(&item.pack)
                    .into_iter()
                    .find(|c| c.storage == name),
            ) {
                let days = ((now - c.stored_utc).max(0) / 86_400) as u32;
                if let Some(c) = p.early_deletion_cost(size, days).filter(|c| *c > 0.0) {
                    add_cost(&mut early, &p.currency, c);
                }
            }
        }
        // Drops first (no egress), then the copies; blocked ones last.
        packs
            .items
            .sort_by_key(|i| (i.shortfall.is_some(), !i.copy_to.is_empty(), i.pack));
        if let Some(p) = &price {
            if let Some(c) = p.read_cost(plan.bytes_read_here).filter(|c| *c > 0.0) {
                add_cost(&mut plan.egress_cost, &p.currency, c);
            }
        }
        plan.early_deletion_cost = early;
        plan.policy = if plan.blocks_blocked == 0 {
            "ok"
        } else {
            "blocked"
        }
        .to_string();
        plan.records_blocked = self.records_blocker(name);
        if spec.is_cold() {
            plan.notes.push(if confirm_cold_read {
                format!("{name} is cold storage: reading blocks from it costs retrieval fees and may wait for restores")
            } else {
                format!("{name} is cold storage: blocks whose only readable copy is there stay until you confirm the cold read (--confirm-cold-read)")
            });
        }
        if !plan.early_deletion_cost.is_empty() {
            plan.notes.push(format!(
                "{name} bills a minimum storage duration: deleting blocks now still costs about {}",
                fmt_costs(&plan.early_deletion_cost)
            ));
        }
        for t in &quota_refused {
            plan.notes.push(gate.message(t));
        }
        for t in plan.targets.keys() {
            if candidates
                .iter()
                .any(|s| s.name() == t.as_str() && s.is_cold())
            {
                plan.notes.push(format!(
                    "{t} is cold storage: copies there are checked by name only, and reading them later needs confirmation"
                ));
            }
        }
        Ok(DrainWork {
            packs,
            plan,
            waiting,
        })
    }

    /// Who can produce the blocks of `item` from local files, by the
    /// manifests' `held` flags (a device that holds a file whole holds its
    /// blocks).
    fn pack_supply(
        &self,
        item: &crate::storages3::DrainItem,
        me: &crate::ledger3::DeviceBin,
        cache: &mut HashMap<crate::ledger3::FolderBin, crate::manifest3::HeldIndex>,
    ) -> Supply {
        let Some(folder) = item.folder else {
            return Supply::Nobody;
        };
        if item.objects.is_empty() {
            return Supply::Nobody;
        }
        let held = cache
            .entry(folder)
            .or_insert_with(|| self.load_manifests(&folder).held_index());
        let mut mine = false;
        for o in &item.objects {
            let holders = held.holders(o);
            if holders.is_empty() {
                return Supply::Nobody;
            }
            if holders.iter().all(|d| d == me) {
                mine = true;
            }
        }
        if mine {
            Supply::Mine
        } else {
            Supply::Others
        }
    }
    /// Why the records on `name` cannot be moved now, if they cannot.
    fn records_blocker(&self, name: &str) -> Option<String> {
        let spec = self.config.storages.iter().find(|s| s.name() == name)?;
        // Empty under this name says nothing about what the other holds.
        if let Some(other) = self.other_name_of(name) {
            return Some(format!(
                "{name} is the same storage as {other} under another name: it is not drained, remove one of the names instead"
            ));
        }
        if spec.is_data_only() {
            return None;
        }
        let closed = self.closed_storages();
        let others = self.config.storages.iter().any(|s| {
            s.name() != name && !s.is_data_only() && !s.is_carrier() && !closed.contains(s.name())
        });
        (!others).then(|| {
            format!("{name} is the only storage that holds the vault's records and ledger: add another storage (not a disk pool) first")
        })
    }

    fn drain_summary(&self, plan: &mut DrainPlan) {
        let mut s = format!(
            "{} holds {} block{} ({}).",
            plan.storage,
            plan.blocks,
            if plan.blocks == 1 { "" } else { "s" },
            fmt_size(plan.bytes)
        );
        if plan.blocks_drop_only > 0 {
            s += &format!(
                " {} already have the copies they need elsewhere and are only deleted.",
                plan.blocks_drop_only
            );
        }
        if plan.blocks_upload_first > 0 {
            s +=
                &format!(
                " {} ({} pack{}) are uploaded from the devices' own files first, with no download.",
                plan.blocks_upload_first,
                plan.packs_upload_first,
                if plan.packs_upload_first == 1 { "" } else { "s" }
            );
        }
        if plan.blocks_to_copy > 0 {
            s += &format!(
                " {} cannot be produced from any device's files and are downloaded and copied ({} to {}), each read back before the old copy goes.",
                plan.blocks_to_copy,
                fmt_size(plan.bytes_to_copy),
                plan.targets
                    .iter()
                    .map(|(t, b)| format!("{t} {}", fmt_size(*b)))
                    .collect::<Vec<_>>()
                    .join(", ")
            );
        }
        if plan.bytes_read_here > 0 {
            s += &format!(
                " {} is read from {}",
                fmt_size(plan.bytes_read_here),
                plan.storage
            );
            s += &if plan.egress_cost.is_empty() {
                " (no price known for its egress).".to_string()
            } else {
                format!(", about {} of egress.", fmt_costs(&plan.egress_cost))
            };
        }
        if let Some(d) = plan.days_at_budget {
            s += &format!(
                " At the daily budget this takes about {:.0} day{}.",
                d.ceil(),
                if d.ceil() == 1.0 { "" } else { "s" }
            );
        }
        if plan.blocks_blocked == 0 {
            s += " Every folder's policy holds without it.";
        } else {
            s += &format!(
                " {} block{} cannot leave: {}.",
                plan.blocks_blocked,
                if plan.blocks_blocked == 1 { "" } else { "s" },
                plan.blocked.join("; ")
            );
        }
        if let Some(r) = &plan.records_blocked {
            s += &format!(" {r}.");
        }
        plan.summary = s;
    }

    /// What draining `name` takes now (the drain dialog, `--plan`).
    pub fn drain_plan(&self, name: &str, opts: &DrainOptions) -> Result<DrainPlan> {
        self.drain_check(name)?;
        let view = self.view3()?;
        let gate = self.quota_gate(&view);
        let current = self.storage_settings(name).drain;
        let confirm =
            opts.confirm_cold_read || current.as_ref().is_some_and(|d| d.confirm_cold_read);
        let mut plan = self
            .drain_work(name, confirm, true, &gate, &UploadMode::Estimate)?
            .plan;
        plan.budget_bytes_per_day = opts
            .budget_bytes_per_day
            .or(current.and_then(|d| d.budget_bytes_per_day));
        plan.days_at_budget = plan
            .budget_bytes_per_day
            .filter(|b| *b > 0 && plan.bytes_to_copy > 0)
            .map(|b| plan.bytes_to_copy as f64 / b as f64);
        self.drain_summary(&mut plan);
        Ok(plan)
    }

    fn drain_check(&self, name: &str) -> Result<&StorageSpec> {
        let spec = self
            .config
            .storages
            .iter()
            .find(|s| s.name() == name)
            .ok_or_else(|| anyhow!("unknown storage {name}"))?;
        if spec.is_carrier() {
            bail!("{name} is a transferrer: it empties itself as devices receive what it carries");
        }
        Ok(spec)
    }

    // ----- starting and stopping ------------------------------------------------

    /// Start draining `name` (or change how an ongoing drain runs): publish
    /// it so no device writes new blocks there, and drive it from this
    /// device. Returns the plan as of now.
    pub fn drain_start(&mut self, name: &str, opts: &DrainOptions) -> Result<DrainPlan> {
        self.ensure_active()?;
        if self.vault.member {
            bail!("a member device cannot drain the owner's storages");
        }
        self.org_allows(|p| p.members_may_add_storages, "drain storages")?;
        self.drain_check(name)?;
        let closed = self.closed_storages();
        if !self
            .config
            .storages
            .iter()
            .any(|s| s.name() != name && !s.is_carrier() && !closed.contains(s.name()))
        {
            bail!("{name} is the only storage left to keep the data: add the storage it should go to first");
        }
        if opts.budget_bytes_per_day == Some(0) {
            bail!("a daily budget must be more than zero");
        }
        if self.storage_settings(name).drain.is_none() {
            let folders = self.folders_placed_on(name);
            if !folders.is_empty() {
                bail!(
                    "{name} is still where {} {} written to: change their placement first (Policies > Placement, or `varsto folder placement <folder> --storage <other>`), then drain {name}",
                    folders.join(", "),
                    if folders.len() == 1 { "is" } else { "are" }
                );
            }
        }
        let mut settings = self.storage_settings(name);
        let prev = settings.drain.clone();
        settings.drain = Some(DrainSetting {
            phase: prev.as_ref().map(|d| d.phase).unwrap_or_default(),
            started_utc: prev
                .as_ref()
                .map(|d| d.started_utc)
                .unwrap_or_else(util::now_utc),
            driver: self.vault.device_id.clone(),
            remove_when_empty: opts.remove_when_empty,
            budget_bytes_per_day: opts.budget_bytes_per_day,
            confirm_cold_read: opts.confirm_cold_read,
            drained_utc: prev.as_ref().and_then(|d| d.drained_utc),
        });
        self.publish_storage_settings(name, settings)?;
        let mut st = self.drain_states().remove(name).unwrap_or_default();
        if st.started_utc == 0 {
            st.started_utc = util::now_utc();
            st.bytes_at_start = self.claimed_bytes_on(name)?.1;
        }
        self.save_drain_state(name, Some(&st))?;
        self.drain_plan(name, opts)
    }

    /// Folders whose placement names `name` (or the only open storage of
    /// its place), so a drain would leave them with nowhere to write.
    fn folders_placed_on(&self, name: &str) -> Vec<String> {
        let Some(spec) = self.config.storages.iter().find(|s| s.name() == name) else {
            return Vec::new();
        };
        let place = spec.place();
        let closed = self.closed_storages();
        let only_in_place = !self.config.storages.iter().any(|s| {
            s.name() != name && !s.is_carrier() && s.place() == place && !closed.contains(s.name())
        });
        let mut out: Vec<String> = self
            .keyring
            .folders
            .values()
            .filter(|r| !r.is_removed())
            .filter(|r| {
                r.placement.as_ref().is_some_and(|p| {
                    p.storages.iter().any(|s| s == name)
                        || (only_in_place && p.places.contains(&place))
                })
            })
            .map(|r| r.name.clone())
            .collect();
        out.sort();
        out
    }

    /// Stop draining: the storage takes new blocks again. Copies already
    /// moved stay where they are now.
    pub fn drain_stop(&mut self, name: &str) -> Result<()> {
        self.org_allows(|p| p.members_may_add_storages, "drain storages")?;
        let mut settings = self.storage_settings(name);
        if settings.drain.is_none() {
            bail!("{name} is not being drained");
        }
        settings.drain = None;
        self.publish_storage_settings(name, settings)?;
        self.forget_drain_state(name);
        Ok(())
    }

    /// Storage identities and the other devices' names for them.
    pub(super) fn drain_resolver(&self) -> super::verify::NameResolver {
        let mut readable: BTreeMap<String, Box<dyn Storage>> = BTreeMap::new();
        for spec in &self.config.storages {
            if spec.is_cold() || spec.is_carrier() {
                continue;
            }
            if let Ok(b) = self.open_spec(spec) {
                readable.insert(spec.name().to_string(), b);
            }
        }
        self.storage_resolver(&readable)
    }

    /// Packs some claim still places on `name` (under any device's name
    /// for it: the view is localized).
    fn claims_left_on(&self, name: &str) -> Result<u64> {
        Ok(self.view3()?.packs_on(name).count() as u64)
    }

    /// (blocks, bytes) the ledger places on `name`: the live blocks in the
    /// packs held there, and the size classes of those packs.
    fn claimed_bytes_on(&self, name: &str) -> Result<(u64, u64)> {
        let blocks = self.objects_on_storage(name)?.len() as u64;
        let view = self.view3()?;
        Ok((blocks, crate::storages3::storage_usage(&view, name).bytes))
    }
    // ----- running ------------------------------------------------------------------

    /// The drains this device drives that have work left (the service runs
    /// them after a sync).
    /// A drained storage is run again only when a block arrived there
    /// after all (a device that had not synced yet) or it is still to be
    /// removed.
    pub fn drains_to_run(&self) -> Vec<String> {
        self.config
            .storage_settings
            .iter()
            .filter(|(n, e)| {
                e.settings.drain.as_ref().is_some_and(|d| {
                    d.driver == self.vault.device_id
                        && (d.phase == DrainPhase::Draining
                            || d.remove_when_empty
                            || self.claimed_bytes_on(n).is_ok_and(|(b, _)| b > 0))
                }) && self.config.storages.iter().any(|s| s.name() == n.as_str())
            })
            .map(|(n, _)| n.clone())
            .collect()
    }

    /// One run of a drain: copy, check, drop and delete as many blocks as
    /// the limits and the daily budget allow; when none is left, move the
    /// records and finish.
    pub fn drain_run(&mut self, name: &str, limits: &DrainRunLimits) -> Result<DrainRunReport> {
        let result = self.drain_run_inner(name, limits);
        // Removed with the storage: nothing to note.
        if let Some(mut st) = self.drain_states().remove(name) {
            st.last_run_utc = Some(util::now_utc());
            st.last_error = result.as_ref().err().map(|e| format!("{e:#}"));
            if let Ok(r) = &result {
                st.stalled = !r.drained
                    && r.blocks_dropped == 0
                    && r.blocks_copied == 0
                    && !st.blocked.is_empty();
            }
            self.save_drain_state(name, Some(&st))?;
        }
        result
    }

    fn drain_run_inner(&mut self, name: &str, limits: &DrainRunLimits) -> Result<DrainRunReport> {
        self.ensure_active()?;
        if self.vault.member {
            bail!("a member device cannot drain the owner's storages");
        }
        if self.forked_self {
            bail!("this device's ledger is forked; it must be re-enrolled as a new device");
        }
        let spec = self.drain_check(name)?.clone();
        let Some(setting) = self.storage_settings(name).drain else {
            bail!("{name} is not being drained (start with: varsto storage drain {name})");
        };
        self.pull_ledger_once()?;
        // Upload first: this device's own files supply the blocks the other
        // storages lack (the replacement storage included), as in a sync.
        let held = if limits.skip_push {
            HashSet::new()
        } else {
            self.drain_push_folders()
        };
        let mut st = self.drain_states().remove(name).unwrap_or_default();
        let today = util::now_utc().div_euclid(86_400);
        if st.day != today {
            st.day = today;
            st.bytes_today = 0;
        }
        let mut report = DrainRunReport {
            storage: name.to_string(),
            ..Default::default()
        };
        let view = self.view3()?;
        let gate = self.quota_gate(&view);
        let now = util::now_utc();
        let since = if st.progress_utc > 0 {
            st.progress_utc
        } else {
            st.started_utc
        };
        let mode = UploadMode::Run {
            grace_over: since > 0 && now - since > UPLOAD_GRACE_SECS,
            held,
        };
        let work = self.drain_work(name, setting.confirm_cold_read, true, &gate, &mode)?;
        st.blocked = work.plan.blocked.clone();
        report.packs_waiting_upload = work.waiting.len() as u64;
        report.blocks_waiting_upload = work.plan.blocks_upload_first;
        report.blocks_kept += work.plan.blocks_blocked;
        report.kept = work.plan.blocked.clone();
        // What this run takes: drops always, copies within the budget.
        let budget_left = setting
            .budget_bytes_per_day
            .map(|b| b.saturating_sub(st.bytes_today));
        let mut planned_copy = 0u64;
        let mut chosen: Vec<crate::storages3::DrainItem> = Vec::new();
        let ready: Vec<crate::storages3::DrainItem> = work
            .packs
            .items
            .iter()
            .filter(|i| i.shortfall.is_none() && !work.waiting.contains(&i.pack))
            .cloned()
            .collect();
        let total: u64 = ready.iter().map(|i| i.needed_blocks.max(1)).sum();
        for item in ready {
            if limits.max_items.is_some_and(|m| chosen.len() >= m) {
                break;
            }
            let cost = crate::ledger3::events::class_bytes(item.class).unwrap_or(0)
                * item.copy_to.len() as u64;
            if cost > 0 {
                // The first pack of a day goes even when larger than the budget.
                let first = planned_copy == 0 && st.bytes_today == 0;
                if !first
                    && (budget_left.is_some_and(|l| planned_copy + cost > l)
                        || limits.max_bytes.is_some_and(|m| planned_copy + cost > m))
                {
                    break;
                }
                planned_copy += cost;
            }
            chosen.push(item);
        }
        let taken: u64 = chosen.iter().map(|i| i.needed_blocks.max(1)).sum();
        report.blocks_left_for_later = total - taken;
        if !chosen.is_empty() {
            let sub = crate::storages3::DrainPlan {
                storage: name.to_string(),
                items: chosen,
                ..Default::default()
            };
            self.drain_packs(&spec, setting.confirm_cold_read, false, &sub, &mut report)?;
        }
        st.bytes_today += report.bytes_copied;
        st.bytes_moved += report.bytes_dropped;
        st.packs_dropped += report.packs_dropped;
        st.packs_downloaded += report.packs_downloaded;
        st.bytes_downloaded += report.bytes_downloaded;
        st.packs_waiting_upload = report.packs_waiting_upload;
        st.blocks_waiting_upload = report.blocks_waiting_upload;
        // Finished with the blocks: the records follow, then the drain ends.
        let left = self.claims_left_on(name)?;
        if st.last_left.is_none_or(|l| left < l) || report.packs_dropped > 0 {
            st.progress_utc = util::now_utc();
        }
        st.last_left = Some(left);
        if left == 0 {
            if let Some(why) = self.records_blocker(name) {
                push_reason(&mut report.kept, why.clone());
                push_reason(&mut st.blocked, why);
            } else {
                report.objects_deleted += self.delete_leftovers(&spec);
                report.records_copied = self.drain_records(&spec)?;
                let mut settings = self.storage_settings(name);
                if let Some(d) = settings.drain.as_mut() {
                    if d.phase != DrainPhase::Drained {
                        d.phase = DrainPhase::Drained;
                        d.drained_utc = Some(util::now_utc());
                        self.publish_storage_settings(name, settings.clone())?;
                    }
                }
                report.drained = true;
                st.blocked.clear();
                if setting.remove_when_empty {
                    self.remove_storage(name, false)?;
                    report.removed = true;
                }
            }
        }
        if !report.removed {
            self.save_drain_state(name, Some(&st))?;
        }
        report.summary = Self::run_summary(&report);
        Ok(report)
    }

    /// Push this device's folders: the ordinary upload of a sync writes the
    /// blocks of every current file that a wanted storage lacks, from the
    /// files here, so the replacement storage receives what the drained
    /// one holds without a download. Returns the folders whose upload the
    /// device's conditions held back (a phone off Wi-Fi: the blocks will
    /// go later, the packs wait for them).
    fn drain_push_folders(&mut self) -> HashSet<crate::ledger3::FolderBin> {
        let ids: Vec<crate::ids::FolderId> = self
            .config
            .folders
            .iter()
            .map(|m| m.folder_id.clone())
            .collect();
        let mut held = HashSet::new();
        for id in ids {
            match self.push(id.as_str()) {
                Ok(r) => {
                    if r.held_for.is_some() || r.upload_pending.is_some() {
                        if let Ok(f) = members3::bin(&id) {
                            held.insert(f);
                        }
                    }
                }
                Err(e) => log::debug!("drain: folder {id} not pushed first: {e:#}"),
            }
        }
        held
    }

    /// Copy whole, check, drop and delete the chosen packs, one batch per
    /// group: the copies and drops are sealed and pushed before anything is
    /// deleted. With `keep_source` (a storage being removed) the packs are
    /// copied and checked but neither dropped nor deleted.
    fn drain_packs(
        &mut self,
        spec: &StorageSpec,
        confirm_cold_read: bool,
        keep_source: bool,
        plan: &crate::storages3::DrainPlan,
        report: &mut DrainRunReport,
    ) -> Result<()> {
        let name = spec.name().to_string();
        let source = self.open_spec(spec)?;
        let source_pool: Option<PoolStorage> = spec
            .is_data_only()
            .then(|| self.open_pool(spec))
            .transpose()?;
        // The storages that take copies, pools as themselves (disk group
        // rules count their places).
        let mut dst_specs: BTreeMap<String, StorageSpec> = BTreeMap::new();
        for i in &plan.items {
            for t in &i.copy_to {
                if let Some(s) = self.config.storages.iter().find(|s| s.name() == t.as_str()) {
                    dst_specs.insert(t.clone(), s.clone());
                }
            }
        }
        let mut pools: BTreeMap<String, PoolStorage> = BTreeMap::new();
        let mut boxes: BTreeMap<String, Box<dyn Storage>> = BTreeMap::new();
        for (t, s) in &dst_specs {
            if s.is_data_only() {
                if let Ok(p) = self.open_pool(s) {
                    pools.insert(t.clone(), p);
                }
            } else {
                match self.open_spec(s) {
                    Ok(b) => {
                        boxes.insert(t.clone(), b);
                    }
                    Err(e) => push_reason(&mut report.kept, format!("{t} cannot be opened: {e:#}")),
                }
            }
        }
        // What reading a gigabyte from a storage costs (egress and
        // retrieval, from the price data); unknown counts as free.
        let read_price = |n: &str| -> f64 {
            self.storage_price(n)
                .and_then(|p| p.read_cost(1 << 30))
                .unwrap_or(0.0)
        };
        let mut readers: Vec<(String, Box<dyn Storage>, f64)> = self
            .config
            .storages
            .iter()
            .filter(|s| s.name() != name && !s.is_carrier() && !s.is_cold())
            .filter_map(|s| {
                self.open_spec(s)
                    .ok()
                    .map(|b| (s.name().to_string(), b, read_price(s.name())))
            })
            .collect();
        // The cheapest egress first; without prices the configured order.
        readers.sort_by(|a, b| a.2.total_cmp(&b.2));
        let source_price = read_price(&name);
        // Bytes read from other storages for the packs of this run.
        let other_read = std::cell::Cell::new(0u64);
        let task = activity::start(
            activity::DRAIN,
            &name,
            plan.items
                .iter()
                .map(|i| crate::ledger3::events::class_bytes(i.class).unwrap_or(0))
                .sum(),
            activity::Unit::Bytes,
        );
        task.set_phase("copy");
        let opts = crate::storages3::MoveOptions {
            keep_source,
            ..Default::default()
        };
        let read_source = !spec.is_cold() || confirm_cold_read;
        // The copies elsewhere each pack's plan counts on are checked right
        // before its drop (present and long enough, read back where the
        // storage is untrusted); a pack whose copies do not check out stays.
        let checker = std::cell::RefCell::new(super::copy_checks::Checker::removing_from(&name));
        for group in plan.items.chunks(DRAIN_GROUP) {
            let view = self.view3()?;
            let sub = crate::storages3::DrainPlan {
                storage: name.clone(),
                items: group.to_vec(),
                ..Default::default()
            };
            let run = {
                let pack_source = |p: &crate::ledger3::PackId| -> Option<Vec<u8>> {
                    let key = crate::packs::pack_key(&hex::encode(p));
                    if let Some(b) = self.mailbox_object(&key) {
                        return Some(b);
                    }
                    let holders = view.holders(p);
                    for (n, b, price) in &readers {
                        // The drained storage itself is cheaper than the
                        // rest: read it.
                        if read_source && *price > source_price {
                            break;
                        }
                        if holders.contains(&n.as_str()) {
                            if let Ok(Some(bytes)) = b.get_bounded(&key, crate::storage::MAX_PACK) {
                                if crypto::hash(&bytes) == *p {
                                    other_read.set(other_read.get() + bytes.len() as u64);
                                    return Some(bytes);
                                }
                            }
                        }
                    }
                    None
                };
                let confirm = |r: &crate::storages3::Relied| -> std::result::Result<(), String> {
                    self.check_copy(&mut checker.borrow_mut(), r)
                };
                let same = |s: &str| -> String { self.place_key(&mut checker.borrow_mut(), s) };
                let sources = crate::storages3::Sources {
                    pack: &pack_source,
                    member: &|_| None,
                    read_source,
                    confirm: &confirm,
                    same: &same,
                };
                let src = crate::storages3::Endpoint {
                    name: &name,
                    storage: source.as_ref(),
                    cold: spec.is_cold(),
                    pool: source_pool.as_ref(),
                };
                let dsts: Vec<crate::storages3::Endpoint> = dst_specs
                    .iter()
                    .filter_map(|(t, s)| {
                        let storage: &dyn Storage = match pools.get(t) {
                            Some(p) => p,
                            None => boxes.get(t)?.as_ref(),
                        };
                        Some(crate::storages3::Endpoint {
                            name: t,
                            storage,
                            cold: s.is_cold(),
                            pool: pools.get(t),
                        })
                    })
                    .collect();
                crate::storages3::run_drain_with(&view, &sub, &src, &dsts, &sources, &opts)
            };
            let r = &run.report;
            let blocks_of = |p: &crate::ledger3::PackId| {
                group
                    .iter()
                    .find(|i| i.pack == *p)
                    .map(|i| {
                        (
                            i.needed_blocks,
                            crate::ledger3::events::class_bytes(i.class).unwrap_or(0),
                        )
                    })
                    .unwrap_or((0, 0))
            };
            for i in group {
                task.advance(crate::ledger3::events::class_bytes(i.class).unwrap_or(0));
            }
            for p in &r.copied_packs {
                report.blocks_copied += blocks_of(p).0;
                report.copies_verified += 1;
            }
            report.bytes_copied += r.bytes_written;
            report.packs_downloaded += r.copied_packs.len() as u64;
            report.bytes_downloaded += r.bytes_read_source;
            report.packs_dropped += r.dropped_packs.len() as u64;
            for p in &r.dropped_packs {
                let (n, bytes) = blocks_of(p);
                report.blocks_dropped += n;
                report.bytes_dropped += bytes;
            }
            for p in r
                .corrupt
                .iter()
                .chain(&r.waiting_room)
                .chain(&r.waiting_place)
            {
                report.blocks_kept += blocks_of(p).0;
            }
            if !r.corrupt.is_empty() {
                push_reason(
                    &mut report.kept,
                    format!("a pack on {name} is damaged: the repair fixes it first"),
                );
            }
            if !r.waiting_room.is_empty() {
                push_reason(
                    &mut report.kept,
                    "a storage that takes copies has no room for a pack now".to_string(),
                );
            }
            if !r.waiting_place.is_empty() {
                push_reason(
                    &mut report.kept,
                    "a pool's disk group rule needs a copy on a disk kept in another place"
                        .to_string(),
                );
            }
            for (p, why) in &r.unavailable {
                report.blocks_kept += blocks_of(p).0;
                push_reason(&mut report.kept, why.clone());
            }
            let events = run.events.clone();
            self.f3.pending.extend(events);
            self.commit_now()?;
            let (deleted, failed) = run.delete_dropped_each(source.as_ref());
            report.objects_deleted += deleted;
            for (_, e) in failed {
                push_reason(
                    &mut report.kept,
                    format!("a pack recorded as dropped could not be deleted from {name} ({e}); the next run tries again"),
                );
            }
        }
        report.bytes_downloaded += other_read.get();
        drop(boxes);
        for (t, p) in pools {
            let disks = p.disks();
            drop(p);
            self.save_pool_disks(&t, disks)?;
        }
        Ok(())
    }

    /// The packs of a storage to be removed, worked out as a drain would
    /// (a removal reads the storage itself, cold or not).
    pub(super) fn drain_work_for_removal(
        &self,
        name: &str,
        gate: &QuotaGate,
    ) -> Result<crate::storages3::DrainPlan> {
        Ok(self
            .drain_work(name, true, false, gate, &UploadMode::Off)?
            .packs)
    }

    /// Copy the packs whose blocks need a copy elsewhere off a storage that
    /// is being removed, whole and checked, without dropping anything from
    /// it (it is retired afterwards). Returns (blocks, bytes) copied.
    pub(super) fn copy_off_for_removal(&mut self, name: &str) -> Result<(u64, u64)> {
        let spec = self
            .config
            .storages
            .iter()
            .find(|s| s.name() == name)
            .cloned()
            .ok_or_else(|| anyhow!("unknown storage {name}"))?;
        let view = self.view3()?;
        let gate = self.quota_gate(&view);
        let mut work = self.drain_work_for_removal(name, &gate)?;
        work.items
            .retain(|i| i.shortfall.is_none() && !i.copy_to.is_empty());
        let mut report = DrainRunReport::default();
        let task = activity::start(
            activity::STORAGE_REMOVAL,
            name,
            work.items.len() as u64,
            activity::Unit::Items,
        );
        task.set_phase("copy");
        self.drain_packs(&spec, true, true, &work, &mut report)?;
        Ok((report.blocks_copied, report.bytes_copied))
    }

    /// Delete the packs still on a storage that the ledger shows dropped
    /// from it (drops recorded by a run that stopped before deleting).
    fn delete_leftovers(&self, spec: &StorageSpec) -> u64 {
        let (Ok(source), Ok(view)) = (self.open_spec(spec), self.view3()) else {
            return 0;
        };
        let Ok(left) = crate::storages3::leftovers(&view, spec.name(), source.as_ref()) else {
            return 0;
        };
        let mut n = 0;
        for p in left {
            if source
                .delete(&crate::packs::pack_key(&hex::encode(p)))
                .is_ok()
            {
                n += 1;
            }
        }
        n
    }

    /// Make sure every record, ledger batch, manifest and thumbnail on
    /// `spec` is on every other storage that holds records. Returns how
    /// many objects were copied.
    fn drain_records(&self, spec: &StorageSpec) -> Result<u64> {
        if spec.is_data_only() {
            return Ok(0);
        }
        let name = spec.name();
        let closed = self.closed_storages();
        let mut others: Vec<(String, Box<dyn Storage>)> = Vec::new();
        for s in &self.config.storages {
            if s.name() == name || s.is_data_only() || s.is_carrier() || closed.contains(s.name()) {
                continue;
            }
            match self.open_spec(s) {
                Ok(b) => others.push((s.name().to_string(), b)),
                Err(e) => bail!(
                    "{} must be reachable to take the records of {name}: {e:#}",
                    s.name()
                ),
            }
        }
        if others.is_empty() {
            bail!("{name} is the only storage that holds the vault's records and ledger: add another storage (not a disk pool) first");
        }
        let source = self.open_spec(spec)?;
        let task = activity::start(activity::DRAIN, name, 0, activity::Unit::Items);
        task.set_phase("records");
        let keys: Vec<String> = source
            .list("")?
            .into_iter()
            .filter(|k| {
                !k.starts_with("chunks/")
                    && !k.starts_with(crate::packs::PREFIX)
                    && k != "vault/storage-id.json"
            })
            .collect();
        task.set_total(keys.len() as u64);
        let prefixes: BTreeSet<String> = keys
            .iter()
            .map(|k| match k.split_once('/') {
                Some((top, _)) => format!("{top}/"),
                None => k.clone(),
            })
            .collect();
        let mut theirs: Vec<HashSet<String>> = Vec::new();
        for (_, b) in &others {
            let mut set = HashSet::new();
            for p in &prefixes {
                set.extend(b.list(p)?);
            }
            theirs.push(set);
        }
        let mut copied = 0u64;
        let mut unreadable = 0u64;
        for key in &keys {
            task.advance(1);
            let missing: Vec<usize> = (0..others.len())
                .filter(|i| !theirs[*i].contains(key))
                .collect();
            if missing.is_empty() {
                continue;
            }
            let Ok(Some(bytes)) = source.get(key) else {
                unreadable += 1;
                continue;
            };
            for i in missing {
                others[i].1.put_if_absent(key, &bytes)?;
                copied += 1;
            }
        }
        if unreadable > 0 {
            bail!(
                "{unreadable} record{} could be read only from {name}{}: it is not drained yet",
                if unreadable == 1 { "" } else { "s" },
                if spec.is_cold() {
                    " (cold storage: restore them first)"
                } else {
                    ""
                }
            );
        }
        Ok(copied)
    }

    fn run_summary(r: &DrainRunReport) -> String {
        let mut s = format!(
            "{}: {} block{} moved off ({}), {} downloaded and copied ({})",
            r.storage,
            r.blocks_dropped,
            if r.blocks_dropped == 1 { "" } else { "s" },
            fmt_size(r.bytes_dropped),
            r.blocks_copied,
            fmt_size(r.bytes_copied)
        );
        if r.packs_waiting_upload > 0 {
            s += &format!(
                ", {} pack{} ({} blocks) wait for devices to upload them",
                r.packs_waiting_upload,
                if r.packs_waiting_upload == 1 { "" } else { "s" },
                r.blocks_waiting_upload
            );
        }
        if r.packs_downloaded > 0 {
            s += &format!(
                ", {} pack{} downloaded ({} read)",
                r.packs_downloaded,
                if r.packs_downloaded == 1 { "" } else { "s" },
                fmt_size(r.bytes_downloaded)
            );
        }
        if r.blocks_left_for_later > 0 {
            s += &format!(", {} left for later runs", r.blocks_left_for_later);
        }
        if r.blocks_kept > 0 {
            s += &format!(
                "; {} block{} stay: {}",
                r.blocks_kept,
                if r.blocks_kept == 1 { "" } else { "s" },
                r.kept.join("; ")
            );
        } else if !r.kept.is_empty() {
            s += &format!("; {}", r.kept.join("; "));
        }
        if r.drained {
            s += &format!(
                "; drained: it holds nothing Varsto needs ({} records copied to the other storages)",
                r.records_copied
            );
        }
        if r.removed {
            s += "; removed from this device";
        }
        s
    }

    // ----- status -------------------------------------------------------------------

    /// Every storage being drained or drained, with its progress.
    pub fn drain_statuses(&self) -> Result<Vec<DrainStatus>> {
        let states = self.drain_states();
        let mut out = Vec::new();
        let now = util::now_utc();
        for spec in &self.config.storages {
            let Some(d) = self.storage_settings(spec.name()).drain else {
                continue;
            };
            let (blocks_left, bytes_left) = self.claimed_bytes_on(spec.name())?;
            let st = states.get(spec.name());
            let here = d.driver == self.vault.device_id;
            let start = st.map(|s| s.bytes_at_start).filter(|b| *b > 0);
            let percent = match (bytes_left, start) {
                (0, _) => 100,
                (left, Some(s)) if s > left => ((s - left) as f64 / s as f64 * 100.0) as u32,
                _ => 0,
            };
            let blocked = st.map(|s| s.blocked.clone()).unwrap_or_default();
            let phase = match d.phase {
                DrainPhase::Drained => "drained",
                DrainPhase::Draining if st.is_some_and(|s| s.stalled) => "blocked",
                DrainPhase::Draining => "draining",
            };
            // Finish: at the daily budget, or at the pace so far.
            let eta = (bytes_left > 0)
                .then(|| {
                    let pace = st.and_then(|s| {
                        let secs = (now - s.started_utc).max(1);
                        (s.bytes_moved > 0).then_some(s.bytes_moved as f64 / secs as f64)
                    });
                    let budget = d.budget_bytes_per_day.map(|b| b as f64 / 86_400.0);
                    let rate = match (pace, budget) {
                        (Some(p), Some(b)) => Some(p.min(b)),
                        (p, b) => p.or(b),
                    };
                    rate.filter(|r| *r > 0.0)
                        .map(|r| now + (bytes_left as f64 / r) as i64)
                })
                .flatten();
            let driver = self
                .devices
                .devices
                .get(&d.driver)
                .map(|r| r.name.clone())
                .unwrap_or_else(|| d.driver.short().to_string());
            let mut summary = match phase {
                "drained" => format!("{} is drained: it holds nothing Varsto needs", spec.name()),
                _ => format!(
                    "{} is being drained by {}: {} block{} ({}) left, {percent} % done",
                    spec.name(),
                    if here {
                        "this device".to_string()
                    } else {
                        driver.clone()
                    },
                    blocks_left,
                    if blocks_left == 1 { "" } else { "s" },
                    fmt_size(bytes_left)
                ),
            };
            if phase != "drained" {
                if let Some(s) = st {
                    summary += &format!(
                        "; {} pack{} dropped, {} downloaded ({})",
                        s.packs_dropped,
                        if s.packs_dropped == 1 { "" } else { "s" },
                        s.packs_downloaded,
                        fmt_size(s.bytes_downloaded)
                    );
                    if s.packs_waiting_upload > 0 {
                        summary += &format!(
                            "; {} pack{} wait for devices to upload their blocks",
                            s.packs_waiting_upload,
                            if s.packs_waiting_upload == 1 { "" } else { "s" }
                        );
                    }
                }
            }
            if !blocked.is_empty() && phase != "drained" {
                summary += &format!("; waiting: {}", blocked.join("; "));
            }
            out.push(DrainStatus {
                storage: spec.name().to_string(),
                phase: phase.to_string(),
                started_utc: d.started_utc,
                driver,
                driven_here: here,
                remove_when_empty: d.remove_when_empty,
                budget_bytes_per_day: d.budget_bytes_per_day,
                confirm_cold_read: d.confirm_cold_read,
                blocks_left,
                bytes_left,
                packs_waiting_upload: st.map(|s| s.packs_waiting_upload).unwrap_or(0),
                blocks_waiting_upload: st.map(|s| s.blocks_waiting_upload).unwrap_or(0),
                packs_dropped: st.map(|s| s.packs_dropped).unwrap_or(0),
                packs_downloaded: st.map(|s| s.packs_downloaded).unwrap_or(0),
                bytes_downloaded: st.map(|s| s.bytes_downloaded).unwrap_or(0),
                bytes_at_start: start,
                percent,
                eta_utc: eta,
                bytes_today: st.map(|s| s.bytes_today).unwrap_or(0),
                last_run_utc: st.and_then(|s| s.last_run_utc),
                blocked,
                last_error: st.and_then(|s| s.last_error.clone()),
                summary,
            });
        }
        Ok(out)
    }
}
