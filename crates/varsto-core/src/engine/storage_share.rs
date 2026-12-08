// SPDX-License-Identifier: AGPL-3.0-only
//! Giving a storage to another device (`crate::storage_share`).
//!
//! Both directions end in the same request and approval:
//!
//! - **The device that wants the storage starts**: [`Engine::storage_request`]
//!   publishes a request naming one device and a one-time key; both screens
//!   show six words computed from it; the person at the source types the
//!   words shown on the asking device ([`Engine::storage_approve`]), the engine
//!   compares them with its own computation and only then is anything sealed.
//!   The expected words never leave the engine on the approving side.
//! - **The device that has the storage starts**: [`Engine::storage_invite`]
//!   publishes an offer that carries nothing secret; the other device accepts
//!   it ([`Engine::storage_invite_accept`]), which makes an ordinary request
//!   for the offering device, and the approval is the same.
//!
//! Nothing here sends a credential without that confirmation, and no
//! credential goes anywhere automatically.
//!
//! A device that cannot reach the new storage right away keeps the grant and
//! the request: the next sync tries again until the request runs out.

use super::verify::{StorageIdentity, STORAGE_ID_KEY};
use super::*;
use crate::record::{
    Acceptor, Id16, Junk, KeyId, Kind, Listed, Outcome, RecordName, RecordStore, RecordsRefused,
    Refusal,
};
use crate::storage_share::{
    check_valid_secs, grant_stream, open_payload, request_stream, request_words, seal_payload,
    sendable_spec, Answered, GrantBody, GrantPayload, GrantState, Invite, OwnInvite, OwnRequest,
    OwnRequests, Request, RequestsBody, ShareInviteView, ShareOverview, ShareRequestView,
    MAX_INVITES, MAX_REQUESTS,
};
use rand::RngCore;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};

/// Older records of a device's own request stream are deleted down to this many.
const KEEP_RECORDS: u64 = 3;

static LOOPBACK_OK: AtomicBool = AtomicBool::new(false);

/// For tests only: let a loopback S3 endpoint be sent and received (a test
/// server runs on this computer; in real use such an address names a
/// different machine on the other device).
#[doc(hidden)]
pub fn allow_loopback_shares_for_tests(on: bool) {
    LOOPBACK_OK.store(on, Ordering::SeqCst);
}

impl Engine {
    /// For tests only: what a modified client could do. Changes this
    /// device's own open requests with `f(request, now)` and publishes them
    /// again, with the same one-time key (`now` is this module's clock).
    #[doc(hidden)]
    #[cfg(feature = "software-key")]
    pub fn republish_own_requests_for_tests(
        &mut self,
        f: impl Fn(&mut Request, i64),
    ) -> Result<()> {
        self.exclusive(|e| {
            let mut own = e.load_own_requests()?;
            for o in own.requests.iter_mut() {
                f(&mut o.request, share_now());
            }
            e.save_own_requests(&own)?;
            let mut state = e.share_state()?;
            state.published_sig.clear();
            state.save(&e.home)?;
            e.share_publish()
        })
    }
}

static CLOCK_SKEW: AtomicI64 = AtomicI64::new(0);

/// For tests only: this device's clock, for storage requests, runs `secs`
/// ahead (a request is expired without waiting).
#[doc(hidden)]
pub fn storage_share_clock_skew_for_tests(secs: i64) {
    CLOCK_SKEW.store(secs, Ordering::SeqCst);
}

fn share_now() -> i64 {
    util::now_utc() + CLOCK_SKEW.load(Ordering::SeqCst)
}

fn loopback_ok() -> bool {
    LOOPBACK_OK.load(Ordering::SeqCst)
}

/// What became of a grant that arrived.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ShareArrival {
    /// The storage was added (or its secret replaced).
    Added { storage: String, from: String },
    /// Kept for the next sync: the storage cannot be reached now.
    Waiting { storage: String, reason: String },
    /// The request ended without a storage.
    Ended {
        storage: String,
        from: String,
        reason: String,
    },
}

fn hex_id(id: &[u8; 16]) -> String {
    hex::encode(id)
}

fn parse_hex_id(s: &str) -> Option<[u8; 16]> {
    let mut out = [0u8; 16];
    hex::decode_to_slice(s.trim().to_ascii_lowercase(), &mut out).ok()?;
    Some(out)
}

fn env_secret_name(name: &str) -> String {
    format!(
        "VARSTO_S3_SECRET_{}",
        name.to_uppercase()
            .replace(|c: char| !c.is_ascii_alphanumeric(), "_")
    )
}

impl Engine {
    // ----- small helpers ------------------------------------------------------

    fn share_vault(&self) -> Result<Id16> {
        members3::bin(&self.vault.vault_id)
    }

    fn share_name_of(&self, id: &Id16) -> String {
        self.device_name(&DeviceId::from_bytes(id))
    }

    /// The other full devices of the vault this one trusts now.
    fn share_devices(&self) -> BTreeMap<Id16, String> {
        let me = self.me3();
        self.f3
            .members
            .devices
            .devices
            .keys()
            .filter(|d| **d != me && !self.f3.members.revoked.contains(*d))
            .map(|d| (*d, self.share_name_of(d)))
            .collect()
    }

    /// A trusted device of the vault by name or 32-digit id.
    fn share_device(&self, who: &str) -> Result<(Id16, String)> {
        let devices = self.share_devices();
        let who = who.trim();
        if let Some(id) = parse_hex_id(who) {
            if let Some(n) = devices.get(&id) {
                return Ok((id, n.clone()));
            }
            bail!("no other device of this vault has the id {who}");
        }
        let want = who.to_lowercase();
        let hits: Vec<(&Id16, &String)> = devices
            .iter()
            .filter(|(_, n)| n.to_lowercase() == want)
            .collect();
        match hits.as_slice() {
            [(id, n)] => Ok((**id, (*n).clone())),
            [] => bail!(
                "no other device named {who}. devices: {}",
                if devices.is_empty() {
                    "none".to_string()
                } else {
                    devices.values().cloned().collect::<Vec<_>>().join(", ")
                }
            ),
            _ => bail!("several devices are named {who}: use the device id"),
        }
    }

    fn share_state(&self) -> Result<GrantState> {
        GrantState::load(&self.home)
    }

    fn load_own_requests(&self) -> Result<OwnRequests> {
        OwnRequests::load(
            &self.home,
            &self.keys.master,
            self.vault.vault_id.as_str(),
            self.vault.device_id.as_str(),
        )
    }

    fn save_own_requests(&self, own: &OwnRequests) -> Result<()> {
        own.save(
            &self.home,
            &self.keys.master,
            self.vault.vault_id.as_str(),
            self.vault.device_id.as_str(),
        )
    }

    /// This device's S3 secret for `spec`: the secret store, else the
    /// environment variable (the way pairing reads it).
    fn share_secret_of(&self, spec: &StorageSpec) -> Option<String> {
        let StorageSpec::S3 {
            name, secret_ref, ..
        } = spec
        else {
            return None;
        };
        let r = if secret_ref.is_empty() {
            name
        } else {
            secret_ref
        };
        self.secret_store()
            .ok()
            .and_then(|s| s.secrets.get(r).cloned())
            .or_else(|| std::env::var(env_secret_name(name)).ok())
    }

    /// The local storage with this identity: (name, spec).
    fn share_local_storage(&self, identity: &str) -> Option<(String, StorageSpec)> {
        let ids = self.drain_resolver().local_ids();
        let (name, _) = ids.into_iter().find(|(_, id)| id == identity)?;
        let spec = self.config.storages.iter().find(|s| s.name() == name)?;
        Some((name, spec.clone()))
    }

    /// Why this device cannot give `spec` away, if it cannot.
    fn share_sendable(&self, spec: &StorageSpec) -> Result<(), String> {
        sendable_spec(spec, loopback_ok()).map_err(|e| format!("{e:#}"))?;
        if self.share_secret_of(spec).is_none() {
            return Err(
                "this device holds no secret for it (it is not in the secret store and the VARSTO_S3_SECRET variable is not set)"
                    .into(),
            );
        }
        Ok(())
    }

    /// The organization's rules for giving a storage to `recipient`.
    fn share_org_source(&self, recipient: &Id16) -> Result<(), String> {
        let Some(o) = &self.org else {
            return Ok(());
        };
        if o.manifest().is_none() {
            return Ok(());
        }
        let me_admin = o.is_admin(&self.vault.device_id);
        if !me_admin && !o.policy().members_may_add_storages {
            return Err(format!(
                "in the organization {}, only an administrator can add storages, and so give them",
                o.name
            ));
        }
        let rid = DeviceId::from_bytes(recipient);
        if !o.lists(&rid) {
            return Err("that device is not in the organization's roster".into());
        }
        if !me_admin && o.user_of(&self.vault.device_id) != o.user_of(&rid) {
            return Err("a member can give a storage only to a device of the same person".into());
        }
        Ok(())
    }

    /// The organization's rules for taking a storage from `sender`. An
    /// administrator's grant is the administrator's decision even where
    /// members may not add storages themselves.
    fn share_org_receiver(&self, sender: &Id16) -> Result<()> {
        let Some(o) = &self.org else {
            return Ok(());
        };
        if o.manifest().is_none() {
            return Ok(());
        }
        let from = DeviceId::from_bytes(sender);
        if o.is_admin(&from) || o.is_admin(&self.vault.device_id) {
            return Ok(());
        }
        if !o.policy().members_may_add_storages {
            bail!(
                "in the organization {}, only an administrator can add storages",
                o.name
            );
        }
        if o.user_of(&from) != o.user_of(&self.vault.device_id) {
            bail!("a member's storage is accepted only from a device of the same person");
        }
        Ok(())
    }

    /// The newest `storage-request` record of every other trusted device.
    fn read_share_bodies(&self) -> Result<BTreeMap<Id16, RequestsBody>> {
        let devices: Vec<Id16> = self.share_devices().keys().copied().collect();
        let mut newest: BTreeMap<Id16, RequestsBody> = BTreeMap::new();
        if devices.is_empty() {
            return Ok(newest);
        }
        let streams: Vec<_> = devices.iter().map(|d| request_stream(*d)).collect();
        let mut answered = 0usize;
        self.with_records(|store| {
            let mut refused = RecordsRefused::default();
            match crate::records3::read_newest::<RequestsBody>(store, &streams, &mut refused) {
                Ok(list) => {
                    answered += 1;
                    for b in list {
                        if newest.get(&b.device).is_none_or(|o| o.seq < b.seq) {
                            newest.insert(b.device, b);
                        }
                    }
                }
                Err(e) => log::debug!("storage requests not read from one storage: {e:#}"),
            }
            Ok(())
        })?;
        if answered == 0 {
            bail!("no storage to read storage requests from");
        }
        Ok(newest)
    }

    // ----- what a person sees --------------------------------------------------

    fn share_detail(spec: &StorageSpec) -> (String, String) {
        match spec {
            StorageSpec::S3 {
                endpoint, bucket, ..
            } => ("s3".into(), format!("{endpoint}, bucket {bucket}")),
            other => (other.kind().to_string(), String::new()),
        }
    }

    /// Requests other devices made of this one, with whether each can be
    /// sent now. `all` includes expired and answered ones.
    fn share_incoming(&self, all: bool) -> Result<Vec<(ShareRequestView, Request)>> {
        let now = share_now();
        let me = self.me3();
        let vault = self.share_vault()?;
        let state = self.share_state()?;
        let bodies = self.read_share_bodies()?;
        let mut out = Vec::new();
        for (d, body) in &bodies {
            for r in body.requests.iter().filter(|r| r.from == me) {
                let id = hex_id(&r.id);
                let dev = hex_id(d);
                let answered = state.was_answered(&dev, &id);
                let first = state
                    .first_seen
                    .get(&GrantState::request_key(&dev, &id))
                    .copied()
                    .unwrap_or(now);
                let expired = !r.open_at(now)
                    || !r.created_plausible_at(now)
                    || GrantState::lifetime_over(first, now);
                if (answered || expired) && !all {
                    continue;
                }
                let local = self.share_local_storage(&r.storage_identity);
                let (can_send, reason) = if answered {
                    (false, "already answered".to_string())
                } else if expired {
                    (false, "the request ran out".to_string())
                } else if let Err(why) = self.share_org_source(d) {
                    (false, why)
                } else if let Some((_, spec)) = &local {
                    match self.share_sendable(spec) {
                        Ok(()) => (true, String::new()),
                        Err(why) => (false, why),
                    }
                } else {
                    (
                        false,
                        "this device has no storage with that identity".to_string(),
                    )
                };
                let (kind, detail) = local
                    .as_ref()
                    .map(|(_, s)| Self::share_detail(s))
                    .unwrap_or_default();
                out.push((
                    ShareRequestView {
                        id,
                        direction: "incoming".into(),
                        device: hex_id(d),
                        device_name: self.share_name_of(d),
                        storage: local
                            .as_ref()
                            .map(|(n, _)| n.clone())
                            .unwrap_or_else(|| r.name.clone()),
                        storage_identity: r.storage_identity.clone(),
                        words: request_words(&vault, d, r),
                        kind,
                        detail,
                        created_utc: r.created_utc,
                        expires_utc: r.expires_utc,
                        state: if answered {
                            "answered"
                        } else if expired {
                            "expired"
                        } else {
                            "open"
                        }
                        .into(),
                        can_send,
                        reason,
                        from_invite: r.invite.is_some(),
                        refresh: r.refresh,
                    },
                    r.clone(),
                ));
            }
        }
        out.sort_by_key(|a| a.0.expires_utc);
        Ok(out)
    }

    /// Requests and invites, both directions. Reads the other devices'
    /// records first. `all` includes ended ones.
    pub fn storage_share_overview(&mut self, all: bool) -> Result<ShareOverview> {
        let mut out = ShareOverview::default();
        if self.vault.member {
            return Ok(out);
        }
        if let Err(e) = self.refresh_members() {
            log::warn!("membership not refreshed before listing storage requests: {e:#}");
        }
        let now = share_now();
        let me = self.me3();
        let vault = self.share_vault()?;
        let state = self.share_state()?;
        out.requests = self
            .share_incoming(all)?
            .into_iter()
            .map(|(v, _)| without_words(v))
            .collect();
        let own = self.load_own_requests()?;
        for o in &own.requests {
            let r = &o.request;
            let expired = !r.open_at(now);
            if expired && !all {
                continue;
            }
            out.requests.push(ShareRequestView {
                id: hex_id(&r.id),
                direction: "outgoing".into(),
                device: hex_id(&r.from),
                device_name: o.from_name.clone(),
                storage: r.name.clone(),
                storage_identity: r.storage_identity.clone(),
                words: request_words(&vault, &me, r),
                kind: String::new(),
                detail: String::new(),
                created_utc: r.created_utc,
                expires_utc: r.expires_utc,
                state: if expired { "expired" } else { "open" }.into(),
                can_send: false,
                reason: String::new(),
                from_invite: r.invite.is_some(),
                refresh: r.refresh,
            });
        }
        for oi in &state.invites {
            let i = &oi.invite;
            if !i.open_at(now) && !all {
                continue;
            }
            out.invites.push(ShareInviteView {
                id: hex_id(&i.id),
                direction: "outgoing".into(),
                device: hex_id(&i.to),
                device_name: oi.to_name.clone(),
                storage: i.name.clone(),
                storage_identity: i.storage_identity.clone(),
                expires_utc: i.expires_utc,
                state: if i.open_at(now) { "open" } else { "expired" }.into(),
            });
        }
        // Offers made to this device, unless it turned them down or has
        // already asked for them.
        let asked: BTreeSet<[u8; 16]> = own
            .requests
            .iter()
            .filter_map(|o| o.request.invite)
            .collect();
        let configured: BTreeSet<String> =
            self.drain_resolver().local_ids().into_values().collect();
        if let Ok(bodies) = self.read_share_bodies() {
            for (d, body) in &bodies {
                for i in body.invites.iter().filter(|i| i.to == me) {
                    let id = hex_id(&i.id);
                    let open = i.open_at(now);
                    if state.dismissed.contains(&id)
                        || asked.contains(&i.id)
                        || configured.contains(&i.storage_identity)
                        || (!open && !all)
                    {
                        continue;
                    }
                    out.invites.push(ShareInviteView {
                        id,
                        direction: "incoming".into(),
                        device: hex_id(d),
                        device_name: self.share_name_of(d),
                        storage: i.name.clone(),
                        storage_identity: i.storage_identity.clone(),
                        expires_utc: i.expires_utc,
                        state: if open { "open" } else { "expired" }.into(),
                    });
                }
            }
        }
        Ok(out)
    }

    // ----- publishing this device's own record --------------------------------------

    /// Publish the record with this device's open requests and invites when
    /// it differs from the last one published.
    fn share_publish(&mut self) -> Result<()> {
        let me = self.me3();
        let now = share_now();
        let own = self.load_own_requests()?;
        let mut state = self.share_state()?;
        let requests: Vec<Request> = own
            .requests
            .iter()
            .filter(|o| o.request.open_at(now))
            .map(|o| o.request.clone())
            .collect();
        let invites: Vec<Invite> = state
            .invites
            .iter()
            .filter(|i| i.invite.open_at(now))
            .map(|i| i.invite.clone())
            .collect();
        let sig = format!(
            "{}|{}",
            requests
                .iter()
                .map(|r| hex_id(&r.id))
                .collect::<Vec<_>>()
                .join(","),
            invites
                .iter()
                .map(|i| hex_id(&i.id))
                .collect::<Vec<_>>()
                .join(",")
        );
        if sig == state.published_sig || (sig == "|" && state.published_sig.is_empty()) {
            return Ok(());
        }
        self.publish_newest(&request_stream(me), |seq| RequestsBody {
            device: me,
            seq,
            updated_utc: now,
            requests: requests.clone(),
            invites: invites.clone(),
        })?;
        self.share_prune_records(me);
        state.published_sig = sig;
        state.save(&self.home)
    }

    fn share_prune_records(&self, me: Id16) {
        let Some(prefix) = request_stream(me).prefix() else {
            return;
        };
        let Ok(open) = self.metadata_storages(false) else {
            return;
        };
        for (_, backend) in &open {
            let Ok(names) = backend.list(&prefix) else {
                continue;
            };
            let seqs: Vec<(u64, String)> = names
                .into_iter()
                .filter_map(|n| RecordName::parse_as(Kind::StorageRequest, &n).map(|r| (r.seq, n)))
                .collect();
            let Some(top) = seqs.iter().map(|(s, _)| *s).max() else {
                continue;
            };
            for (seq, name) in seqs {
                if seq + KEEP_RECORDS <= top {
                    let _ = backend.delete(&name);
                }
            }
        }
    }

    // ----- the device that wants the storage ----------------------------------------

    /// The identity, name, devices that have it and whether it is set up
    /// here, for a storage the person names.
    fn share_find_wanted(&self, storage: &str) -> Result<(String, String, Vec<Id16>, bool)> {
        let names = self.drain_resolver();
        let want = storage.trim().to_lowercase();
        let local = names.local_ids();
        let (identity, name, configured) =
            if let Some((n, id)) = local.iter().find(|(n, _)| n.to_lowercase() == want) {
                (id.clone(), n.clone(), true)
            } else {
                let mut found = None;
                for theirs in names.others().values() {
                    for (n, id) in theirs {
                        if n.to_lowercase() == want {
                            found = Some((id.clone(), n.clone()));
                        }
                    }
                }
                match found {
                    Some((id, n)) => (id, n, false),
                    None => bail!(
                        "no storage named {storage} is known from the other devices. Known: {}",
                        names
                            .others()
                            .values()
                            .flat_map(|m| m.keys().cloned())
                            .collect::<BTreeSet<_>>()
                            .into_iter()
                            .collect::<Vec<_>>()
                            .join(", ")
                    ),
                }
            };
        let trusted = self.share_devices();
        let mut devices: Vec<Id16> = Vec::new();
        for (dev, theirs) in names.others() {
            if theirs.values().any(|i| *i == identity) {
                if let Ok(id) = members3::bin(dev) {
                    if trusted.contains_key(&id) && !devices.contains(&id) {
                        devices.push(id);
                    }
                }
            }
        }
        Ok((identity, name, devices, configured))
    }

    /// Ask `from` (or the one device that has it) for a storage that other
    /// devices have and this one lacks. With `refresh`, for the secret of a
    /// storage already set up here.
    pub fn storage_request(
        &mut self,
        storage: &str,
        from: Option<&str>,
        valid_secs: Option<i64>,
        refresh: bool,
    ) -> Result<ShareRequestView> {
        self.exclusive(|e| e.storage_request_inner(storage, from, valid_secs, refresh))
    }

    fn storage_request_inner(
        &mut self,
        storage: &str,
        from: Option<&str>,
        valid_secs: Option<i64>,
        refresh: bool,
    ) -> Result<ShareRequestView> {
        if self.vault.member {
            bail!("a member device cannot ask for storages");
        }
        self.refresh_members()?;
        let valid = check_valid_secs(valid_secs)?;
        let (identity, name, devices, configured) = self.share_find_wanted(storage)?;
        if configured && !refresh {
            bail!("{name} is already set up on this device (to ask for its current secret again, use --refresh)");
        }
        if !configured && refresh {
            bail!("{name} is not set up on this device: ask for it without --refresh");
        }
        let (device, device_name) = match from {
            Some(who) => {
                let (id, n) = self.share_device(who)?;
                if !devices.contains(&id) {
                    bail!("{n} does not have the storage {name}");
                }
                (id, n)
            }
            None => match devices.as_slice() {
                [one] => (*one, self.share_name_of(one)),
                [] => bail!("no other device of this vault has the storage {name}"),
                many => bail!(
                    "several devices have {name}: say which with --from ({})",
                    many.iter()
                        .map(|d| self.share_name_of(d))
                        .collect::<Vec<_>>()
                        .join(", ")
                ),
            },
        };
        self.share_create_request(&identity, &name, device, &device_name, valid, refresh, None)
    }

    #[allow(clippy::too_many_arguments)]
    fn share_create_request(
        &mut self,
        identity: &str,
        name: &str,
        device: Id16,
        device_name: &str,
        valid: i64,
        refresh: bool,
        invite: Option<[u8; 16]>,
    ) -> Result<ShareRequestView> {
        let now = share_now();
        let me = self.me3();
        let vault = self.share_vault()?;
        let mut own = self.load_own_requests()?;
        own.requests.retain(|o| o.request.open_at(now));
        if own
            .requests
            .iter()
            .any(|o| o.request.storage_identity == identity && o.request.from == device)
        {
            bail!("a request for {name} to {device_name} is already open: cancel it first or wait for it to run out");
        }
        if own.requests.len() >= MAX_REQUESTS {
            bail!("{MAX_REQUESTS} requests are already open: cancel one first");
        }
        let key = crate::kem::DecapsKey::generate();
        let mut id = [0u8; 16];
        rand::rngs::OsRng.fill_bytes(&mut id);
        let request = Request {
            id,
            storage_identity: identity.to_string(),
            name: name.to_string(),
            from: device,
            eph_kem_pub: key.public().to_bytes(),
            created_utc: now,
            expires_utc: now + valid,
            refresh,
            invite,
        };
        let words = request_words(&vault, &me, &request);
        let view = ShareRequestView {
            id: hex_id(&id),
            direction: "outgoing".into(),
            device: hex_id(&device),
            device_name: device_name.to_string(),
            storage: name.to_string(),
            storage_identity: identity.to_string(),
            words,
            kind: String::new(),
            detail: String::new(),
            created_utc: request.created_utc,
            expires_utc: request.expires_utc,
            state: "open".into(),
            can_send: false,
            reason: String::new(),
            from_invite: invite.is_some(),
            refresh,
        };
        own.requests.push(OwnRequest {
            request,
            key_hex: hex::encode(key.to_bytes()),
            from_name: device_name.to_string(),
        });
        self.save_own_requests(&own)?;
        self.share_publish()?;
        Ok(view)
    }

    /// Withdraw an open request of this device (id or a unique prefix).
    pub fn storage_request_cancel(&mut self, id: &str) -> Result<ShareRequestView> {
        self.exclusive(|e| {
            let mut own = e.load_own_requests()?;
            let ids: Vec<String> = own.requests.iter().map(|o| hex_id(&o.request.id)).collect();
            let pos = find_id(&ids, id)?;
            let gone = own.requests.remove(pos);
            e.save_own_requests(&own)?;
            e.share_publish()?;
            let vault = e.share_vault()?;
            Ok(ShareRequestView {
                id: hex_id(&gone.request.id),
                direction: "outgoing".into(),
                device: hex_id(&gone.request.from),
                device_name: gone.from_name.clone(),
                storage: gone.request.name.clone(),
                storage_identity: gone.request.storage_identity.clone(),
                words: request_words(&vault, &e.me3(), &gone.request),
                kind: String::new(),
                detail: String::new(),
                created_utc: gone.request.created_utc,
                expires_utc: gone.request.expires_utc,
                state: "cancelled".into(),
                can_send: false,
                reason: String::new(),
                from_invite: gone.request.invite.is_some(),
                refresh: gone.request.refresh,
            })
        })
    }

    /// Accept an offer another device made: asks that device for the
    /// storage, with the same words and approval as any request.
    pub fn storage_invite_accept(&mut self, id: &str) -> Result<ShareRequestView> {
        self.exclusive(|e| {
            let overview = e.storage_share_overview(false)?;
            let mine: Vec<&ShareInviteView> = overview
                .invites
                .iter()
                .filter(|i| i.direction == "incoming" && i.state == "open")
                .collect();
            let ids: Vec<String> = mine.iter().map(|i| i.id.clone()).collect();
            let inv = mine[find_id(&ids, id)?].clone();
            let device = parse_hex_id(&inv.device).ok_or_else(|| anyhow!("bad device id"))?;
            let left = (inv.expires_utc - share_now()).max(crate::storage_share::MIN_VALID_SECS);
            let valid = left.min(crate::storage_share::DEFAULT_VALID_SECS);
            e.share_create_request(
                &inv.storage_identity,
                &inv.storage,
                device,
                &inv.device_name,
                valid,
                false,
                parse_hex_id(&inv.id),
            )
        })
    }

    /// Turn an offer down. The offering device is not told; the offer runs out.
    pub fn storage_invite_decline(&mut self, id: &str) -> Result<()> {
        self.exclusive(|e| {
            let overview = e.storage_share_overview(false)?;
            let mine: Vec<&ShareInviteView> = overview
                .invites
                .iter()
                .filter(|i| i.direction == "incoming")
                .collect();
            let ids: Vec<String> = mine.iter().map(|i| i.id.clone()).collect();
            let inv_id = mine[find_id(&ids, id)?].id.clone();
            let mut state = e.share_state()?;
            state.dismissed.push(inv_id);
            state.save(&e.home)
        })
    }

    // ----- the device that has the storage -------------------------------------------

    /// Offer one of this device's storages to another device. Carries
    /// nothing secret; the other device must accept and this device must
    /// then approve the words, like any request.
    pub fn storage_invite(
        &mut self,
        storage: &str,
        to: &str,
        valid_secs: Option<i64>,
    ) -> Result<ShareInviteView> {
        self.exclusive(|e| {
            if e.vault.member {
                bail!("a member device cannot give storages");
            }
            e.refresh_members()?;
            let valid = check_valid_secs(valid_secs)?;
            let (device, device_name) = e.share_device(to)?;
            let spec = e
                .config
                .storages
                .iter()
                .find(|s| s.name().eq_ignore_ascii_case(storage.trim()))
                .cloned()
                .ok_or_else(|| anyhow!("no storage named {storage} on this device"))?;
            e.share_sendable(&spec)
                .map_err(|why| anyhow!("{} cannot be given: {why}", spec.name()))?;
            e.share_org_source(&device).map_err(|why| anyhow!(why))?;
            let identity = e
                .drain_resolver()
                .local_ids()
                .remove(spec.name())
                .ok_or_else(|| {
                    anyhow!(
                        "the identity of {} is not known yet: sync first, then try again",
                        spec.name()
                    )
                })?;
            let now = share_now();
            let mut state = e.share_state()?;
            state.prune(now);
            if state
                .invites
                .iter()
                .any(|i| i.invite.to == device && i.invite.storage_identity == identity)
            {
                bail!("{} is already offered to {device_name}", spec.name());
            }
            if state.invites.len() >= MAX_INVITES {
                bail!("{MAX_INVITES} offers are already open: cancel one first");
            }
            let mut id = [0u8; 16];
            rand::rngs::OsRng.fill_bytes(&mut id);
            let invite = Invite {
                id,
                storage_identity: identity.clone(),
                name: spec.name().to_string(),
                to: device,
                created_utc: now,
                expires_utc: now + valid,
            };
            state.invites.push(OwnInvite {
                invite: invite.clone(),
                to_name: device_name.clone(),
            });
            state.save(&e.home)?;
            e.share_publish()?;
            Ok(ShareInviteView {
                id: hex_id(&id),
                direction: "outgoing".into(),
                device: hex_id(&device),
                device_name,
                storage: invite.name,
                storage_identity: identity,
                expires_utc: invite.expires_utc,
                state: "open".into(),
            })
        })
    }

    /// Withdraw an offer this device made.
    pub fn storage_invite_cancel(&mut self, id: &str) -> Result<()> {
        self.exclusive(|e| {
            let mut state = e.share_state()?;
            let ids: Vec<String> = state.invites.iter().map(|i| hex_id(&i.invite.id)).collect();
            let pos = find_id(&ids, id)?;
            state.invites.remove(pos);
            state.save(&e.home)?;
            e.share_publish()
        })
    }

    /// Approve a request: the person at this device compared the six
    /// `words` with the other device's screen and confirmed them. The
    /// words are checked against the request as it is now, so a request
    /// that changed since they were shown is refused. Seals the storage's
    /// settings and secret to the request's one-time key and writes the grant.
    pub fn storage_approve(&mut self, id: &str, words: &str) -> Result<ShareRequestView> {
        self.exclusive(|e| e.storage_approve_inner(id, words))
    }

    fn storage_approve_inner(&mut self, id: &str, words: &str) -> Result<ShareRequestView> {
        if self.vault.member {
            bail!("a member device cannot give storages");
        }
        self.refresh_members()?;
        let now = share_now();
        let incoming = self.share_incoming(true)?;
        let (view, request) = incoming[find_incoming(&incoming, id)?].clone();
        if view.state != "open" || !view.can_send {
            bail!(
                "{} cannot be sent to {}: {}",
                view.storage,
                view.device_name,
                if view.reason.is_empty() {
                    view.state.clone()
                } else {
                    view.reason.clone()
                }
            );
        }
        if !crate::pair::v3::words_match(&view.words, words) {
            bail!(
                "the words differ from the request ({}): nothing was sent",
                view.device_name
            );
        }
        let recipient = parse_hex_id(&view.device).ok_or_else(|| anyhow!("bad device id"))?;
        let (name, spec) = self
            .share_local_storage(&request.storage_identity)
            .ok_or_else(|| anyhow!("this device has no storage with that identity"))?;
        let secret = self
            .share_secret_of(&spec)
            .ok_or_else(|| anyhow!("this device holds no secret for {name}"))?;
        crate::logging::register_secret(&secret);
        let me = self.me3();
        let vault = self.share_vault()?;
        let payload = GrantPayload {
            storage: crate::pair::BundleStorage {
                spec: sendable_spec(&spec, loopback_ok())?,
                secret: Some(secret),
            },
            storage_identity: request.storage_identity.clone(),
            rotation_pending: self.config.credential_rotation.contains(&name),
        };
        let (kem_ct, sealed) = seal_payload(&vault, &request, &me, &recipient, &payload)?;
        drop(payload);
        let body = GrantBody {
            request: request.id,
            sender: me,
            recipient,
            kem_ct,
            sealed,
            sent_utc: now,
        };
        let mut state = self.share_state()?;
        state.prune(now);
        // Remembered before anything is written: an id is never answered twice.
        state.answered.push(Answered {
            id: view.id.clone(),
            recipient: view.device.clone(),
            recipient_name: view.device_name.clone(),
            storage: name.clone(),
            expires_utc: request.expires_utc,
            answered_utc: now,
            outcome: "sent".into(),
        });
        state.save(&self.home)?;
        let storages = self.metadata_storages(false)?;
        let floor = state
            .grant_seq
            .get(&hex_id(&recipient))
            .copied()
            .unwrap_or(0);
        let written = self.write_record3_after(
            &storages,
            &grant_stream(recipient, me),
            &KeyId::Kem(recipient),
            floor,
            |_| body.clone(),
        );
        let mut state = self.share_state()?;
        match written {
            Ok(p) => {
                let top = state.grant_seq.entry(hex_id(&recipient)).or_insert(0);
                *top = (*top).max(p.seq);
            }
            Err(e) => {
                state
                    .answered
                    .retain(|a| !(a.id == view.id && a.recipient == view.device));
                state.save(&self.home)?;
                return Err(e.context("the grant was not written"));
            }
        }
        // An offer that this request answers is done.
        if let Some(inv) = request.invite {
            state.invites.retain(|i| i.invite.id != inv);
        }
        state.save(&self.home)?;
        self.share_publish()?;
        crate::events::publish(
            "storage.sent",
            serde_json::json!({"storage": name, "device": view.device_name}),
        );
        Ok(without_words(ShareRequestView {
            state: "answered".into(),
            can_send: false,
            ..view
        }))
    }

    /// Decline a request: nothing is published; the other device sees it
    /// run out.
    pub fn storage_deny(&mut self, id: &str) -> Result<ShareRequestView> {
        self.exclusive(|e| {
            let incoming = e.share_incoming(false)?;
            let (view, request) = incoming[find_incoming(&incoming, id)?].clone();
            let mut state = e.share_state()?;
            state.answered.push(Answered {
                id: view.id.clone(),
                recipient: view.device.clone(),
                recipient_name: view.device_name.clone(),
                storage: view.storage.clone(),
                expires_utc: request.expires_utc,
                answered_utc: share_now(),
                outcome: "declined".into(),
            });
            state.save(&e.home)?;
            Ok(without_words(ShareRequestView {
                state: "answered".into(),
                can_send: false,
                ..view
            }))
        })
    }

    // ----- upkeep: read grants, tell the page --------------------------------------------

    /// Called after a sync: prune what ran out, read grants for this
    /// device's requests, tell the page about requests waiting for it.
    /// Failures are logged, not raised.
    pub(crate) fn storage_share_round(&mut self) {
        if self.vault.member {
            return;
        }
        if let Err(e) = self.storage_share_round_inner() {
            log::debug!("storage requests not handled: {e:#}");
        }
    }

    fn storage_share_round_inner(&mut self) -> Result<()> {
        let now = share_now();
        // What ran out leaves the published record.
        let mut own = self.load_own_requests()?;
        let before = own.requests.len();
        own.requests.retain(|o| o.request.open_at(now));
        if own.requests.len() != before {
            self.save_own_requests(&own)?;
            crate::events::publish(
                "storage.request.ended",
                serde_json::json!({"reason": "expired"}),
            );
        }
        drop(own);
        let mut state = self.share_state()?;
        let before = (state.answered.len(), state.invites.len());
        state.prune(now);
        if before != (state.answered.len(), state.invites.len()) {
            state.save(&self.home)?;
        }
        self.share_publish()?;
        self.pull_storage_grants()?;
        // Remember when each request was first seen: its lifetime counts from
        // there, however often the other device publishes it again.
        {
            let now = share_now();
            let me = self.me3();
            let mut state = self.share_state()?;
            let mut added = false;
            for (d, body) in &self.read_share_bodies()? {
                for r in body.requests.iter().filter(|r| r.from == me) {
                    let key = GrantState::request_key(&hex_id(d), &hex_id(&r.id));
                    if let std::collections::btree_map::Entry::Vacant(v) =
                        state.first_seen.entry(key)
                    {
                        v.insert(now);
                        added = true;
                    }
                }
            }
            if added {
                state.save(&self.home)?;
            }
        }
        // Requests waiting for a person at this device.
        let waiting = self.share_incoming(false)?;
        let mut state = self.share_state()?;
        let mut changed = false;
        for (v, _) in &waiting {
            let key = GrantState::request_key(&v.device, &v.id);
            if !state.announced.contains(&key) {
                state.announced.push(key);
                changed = true;
                crate::events::publish(
                    "storage.request",
                    serde_json::json!({
                        "id": v.id,
                        "device": v.device_name,
                        "storage": v.storage,
                        "can_send": v.can_send,
                        "expires_utc": v.expires_utc,
                    }),
                );
            }
        }
        if changed {
            state.save(&self.home)?;
        }
        Ok(())
    }

    /// Read the grants addressed to this device and apply those that
    /// answer an open request of it. Returns what arrived.
    pub fn pull_storage_grants(&mut self) -> Result<Vec<ShareArrival>> {
        if self.vault.member {
            return Ok(Vec::new());
        }
        self.exclusive(|e| e.pull_storage_grants_inner())
    }

    fn pull_storage_grants_inner(&mut self) -> Result<Vec<ShareArrival>> {
        let open = self.metadata_storages(false)?;
        if open.is_empty() {
            return Ok(Vec::new());
        }
        let me = self.me3();
        let vault = members3::bin(&self.vault.vault_id)?;
        let vault_keys = self.vault_keys3();
        let keys = self.keys3(&vault_keys);
        let trust = self.f3.members.trust();
        let prefix = format!("vault/storage-grants/{}/", hex::encode(me));
        let mut arrivals = Vec::new();
        // Objects to delete once handled, and grants found, by (sender, seq).
        let mut handled: BTreeSet<String> = BTreeSet::new();
        let mut found: BTreeMap<(Id16, u64), (GrantBody, Vec<String>)> = BTreeMap::new();
        let mut answered_any = 0usize;
        for (spec, backend) in &open {
            let names = match backend.list(&prefix) {
                Ok(n) => {
                    answered_any += 1;
                    n
                }
                Err(e) if self.health.failed(spec.name(), &e) => continue,
                Err(e) => return Err(e),
            };
            let mut records: BTreeMap<(Id16, u64), Vec<String>> = BTreeMap::new();
            for name in names {
                let Some(n) = RecordName::parse_as(Kind::StorageGrant, &name) else {
                    continue;
                };
                if let (Some(rcp), Some(dev)) = (n.recipient, n.device) {
                    if rcp == me {
                        records.entry((dev, n.seq)).or_default().push(name);
                    }
                }
            }
            if records.is_empty() {
                continue;
            }
            // Without an open request of this device no grant can be used.
            let any_open = !self.load_own_requests()?.requests.is_empty();
            let store = RecordStore {
                storage: backend.as_ref(),
                acceptor: Acceptor {
                    vault,
                    keys: &keys,
                    trust: &trust,
                },
            };
            for ((sender, seq), names) in records {
                if !any_open {
                    handled.extend(names);
                    continue;
                }
                if found.contains_key(&(sender, seq)) {
                    continue;
                }
                let listed = Listed {
                    seq,
                    names: names.clone(),
                };
                match store.read::<GrantBody>(&listed) {
                    Ok(Outcome::Accepted(rec)) => {
                        found.insert((sender, seq), (rec.body, names));
                    }
                    Ok(Outcome::Refused(r)) => {
                        log::debug!("storage grant not read: {r}");
                        if matches!(
                            r.reason,
                            Refusal::Junk(
                                Junk::UnknownSigner | Junk::NotAllowed | Junk::KeyNotHeld
                            ) | Refusal::Incomplete { .. }
                                | Refusal::Waiting
                        ) {
                            continue;
                        }
                        // Junk that can never be read: not kept.
                        handled.extend(names);
                    }
                    Ok(Outcome::Waiting(_)) => {}
                    Err(e) if self.health.failed(spec.name(), &e) => break,
                    Err(e) => return Err(e),
                }
            }
        }
        if answered_any == 0 {
            bail!("no storage to read storage grants from");
        }
        let now = share_now();
        for ((sender, _), (body, names)) in found {
            match self.apply_grant(&vault, &body, now) {
                GrantResult::NotMine => {
                    handled.extend(names);
                }
                GrantResult::Done(a) => {
                    handled.extend(names);
                    arrivals.push(a);
                }
                GrantResult::Waiting(a) => arrivals.push(a),
                GrantResult::Bad(reason) => {
                    log::warn!(
                        "a storage grant from {} was not usable: {reason}",
                        self.share_name_of(&sender)
                    );
                    handled.extend(names);
                }
            }
        }
        for a in &arrivals {
            let _ = match a {
                ShareArrival::Added { storage, from } => crate::events::publish(
                    "storage.granted",
                    serde_json::json!({"storage": storage, "device": from}),
                ),
                ShareArrival::Ended {
                    storage,
                    from,
                    reason,
                } => crate::events::publish(
                    "storage.request.ended",
                    serde_json::json!({"storage": storage, "device": from, "reason": reason}),
                ),
                ShareArrival::Waiting { .. } => 0,
            };
        }
        if !handled.is_empty() {
            for (spec, backend) in &open {
                for name in &handled {
                    if let Err(e) = backend.delete(name) {
                        if !self.health.failed(spec.name(), &e) {
                            log::debug!("grant object not deleted: {e:#}");
                        }
                    }
                }
            }
        }
        if arrivals
            .iter()
            .any(|a| !matches!(a, ShareArrival::Waiting { .. }))
        {
            self.share_publish()?;
        }
        Ok(arrivals)
    }

    /// Apply one grant record (section 6.5 of the plan). Takes the request
    /// out of this device's list when it is used up.
    fn apply_grant(&mut self, vault: &Id16, body: &GrantBody, now: i64) -> GrantResult {
        let mut own = match self.load_own_requests() {
            Ok(o) => o,
            Err(e) => return GrantResult::Bad(format!("{e:#}")),
        };
        let Some(pos) = own
            .requests
            .iter()
            .position(|o| o.request.id == body.request)
        else {
            return GrantResult::NotMine;
        };
        let (request, from_name, key) = {
            let o = &own.requests[pos];
            let key = match o.decaps_key() {
                Ok(k) => k,
                Err(e) => return GrantResult::Bad(format!("{e:#}")),
            };
            (o.request.clone(), o.from_name.clone(), key)
        };
        if body.sender != request.from {
            // A device that was not asked answered: ignored.
            return GrantResult::NotMine;
        }
        let end = |this: &mut Engine, own: &mut OwnRequests, reason: String| {
            own.requests.retain(|o| o.request.id != request.id);
            let _ = this.save_own_requests(own);
            GrantResult::Done(ShareArrival::Ended {
                storage: request.name.clone(),
                from: from_name.clone(),
                reason,
            })
        };
        if !request.open_at(now) {
            return end(self, &mut own, "the request ran out".into());
        }
        let payload = match open_payload(&key, vault, &request, body) {
            Ok(p) => p,
            Err(e) => return GrantResult::Bad(format!("{e:#}")),
        };
        if let Some(s) = &payload.storage.secret {
            crate::logging::register_secret(s);
        }
        if payload.storage_identity != request.storage_identity {
            return end(
                self,
                &mut own,
                "the storage sent is not the one asked for".into(),
            );
        }
        let StorageSpec::S3 { .. } = &payload.storage.spec else {
            return end(self, &mut own, "only S3 storages are accepted".into());
        };
        // Whatever the sender set, the plain-http choice is this device's own.
        let spec = match sendable_spec(&payload.storage.spec, loopback_ok()) {
            Ok(s) => s,
            Err(e) => return end(self, &mut own, format!("{e:#}")),
        };
        let Some(secret) = payload.storage.secret.clone() else {
            return end(self, &mut own, "the grant carries no secret".into());
        };
        if let Err(e) = self.share_org_receiver(&body.sender) {
            return end(self, &mut own, format!("{e:#}"));
        }
        let name = spec.name().to_string();
        // Is the storage reachable with these credentials, and is it this vault's, and this one?
        let backend = match spec.open_with(&|_| Some(secret.clone())) {
            Ok(b) => b,
            Err(e) => return end(self, &mut own, format!("{e:#}")),
        };
        match backend.get(VaultMeta::STORAGE_KEY) {
            Ok(Some(raw)) => match serde_json::from_slice::<VaultMeta>(&raw) {
                Ok(m) if m.vault_id == self.vault.vault_id => {}
                _ => return end(self, &mut own, "the storage holds another vault".into()),
            },
            Ok(None) => return end(self, &mut own, "the storage holds no vault".into()),
            Err(e) if crate::storage::is_network_error(&e) => {
                return GrantResult::Waiting(ShareArrival::Waiting {
                    storage: name,
                    reason: format!("not reachable from this device now: {e:#}"),
                });
            }
            Err(e) => {
                return end(
                    self,
                    &mut own,
                    format!("{from_name} sent credentials the storage refuses: {e:#}"),
                )
            }
        }
        match backend.get(STORAGE_ID_KEY) {
            Ok(Some(raw)) => match serde_json::from_slice::<StorageIdentity>(&raw) {
                Ok(id) if id.storage_id == request.storage_identity => {}
                _ => {
                    return end(
                        self,
                        &mut own,
                        "the storage is not the one that was asked for".into(),
                    )
                }
            },
            Ok(None) => {
                return end(
                    self,
                    &mut own,
                    "the storage has no identity to compare".into(),
                )
            }
            Err(e) if crate::storage::is_network_error(&e) => {
                return GrantResult::Waiting(ShareArrival::Waiting {
                    storage: name,
                    reason: format!("not reachable from this device now: {e:#}"),
                });
            }
            Err(e) => return end(self, &mut own, format!("{e:#}")),
        }
        drop(backend);
        let result = if request.refresh {
            self.share_replace_secret(&name, &secret, payload.rotation_pending)
        } else if self.config.storages.iter().any(|s| s.name() == name) {
            Err(anyhow!(
                "a storage named {name} already exists here: rename it, then ask again"
            ))
        } else {
            self.add_storage_checked(spec, Some(secret), true)
        };
        match result {
            Ok(()) => {
                own.requests.retain(|o| o.request.id != request.id);
                if let Err(e) = self.save_own_requests(&own) {
                    return GrantResult::Bad(format!("{e:#}"));
                }
                GrantResult::Done(ShareArrival::Added {
                    storage: name,
                    from: from_name,
                })
            }
            Err(e) if crate::storage::is_network_error(&e) => {
                GrantResult::Waiting(ShareArrival::Waiting {
                    storage: name,
                    reason: format!("{e:#}"),
                })
            }
            Err(e) => end(self, &mut own, format!("{e:#}")),
        }
    }

    /// A refresh: only the secret of a storage already here is replaced.
    /// The credential warning of that storage is cleared when the secret
    /// differs and the sender has no warning of its own.
    fn share_replace_secret(
        &mut self,
        name: &str,
        secret: &str,
        sender_pending: bool,
    ) -> Result<()> {
        let spec = self
            .config
            .storages
            .iter()
            .find(|s| s.name() == name)
            .cloned()
            .ok_or_else(|| anyhow!("{name} is not set up here"))?;
        let StorageSpec::S3 { secret_ref, .. } = &spec else {
            bail!("{name} is not an S3 storage");
        };
        let reference = if secret_ref.is_empty() {
            name.to_string()
        } else {
            secret_ref.clone()
        };
        let mut store = self.secret_store()?;
        let changed = store.secrets.get(&reference).map(String::as_str) != Some(secret);
        store.secrets.insert(reference, secret.to_string());
        self.forget_storages();
        store.save(
            &self.home,
            &self.keys,
            &self.vault.vault_id,
            &self.vault.device_id,
        )?;
        if changed && !sender_pending && self.config.credential_rotation.remove(name) {
            self.config.save(&self.home)?;
        }
        Ok(())
    }
}

enum GrantResult {
    /// Not a grant of this device's open requests: its objects are deleted.
    NotMine,
    /// Handled: the request is used up or ended.
    Done(ShareArrival),
    /// Try again at the next sync.
    Waiting(ShareArrival),
    /// Unusable: logged, its objects deleted.
    Bad(String),
}

/// One of `ids` by exact match or a unique prefix of at least 4 digits.
fn find_id(ids: &[String], id: &str) -> Result<usize> {
    let id = id.trim().to_lowercase();
    if let Some(i) = ids.iter().position(|x| *x == id) {
        return Ok(i);
    }
    if id.len() < 4 {
        bail!("give at least 4 digits of the request id (see `varsto storage requests`)");
    }
    let hits: Vec<usize> = ids
        .iter()
        .enumerate()
        .filter(|(_, x)| x.starts_with(&id))
        .map(|(i, _)| i)
        .collect();
    match hits.as_slice() {
        [i] => Ok(*i),
        [] => bail!("no open request or offer {id}"),
        _ => bail!("several start with {id}: give more digits"),
    }
}

/// The incoming request `sel` names: `<id>`, a prefix of at least 4 digits,
/// or `<device>/<id>` (both may be prefixes) when two devices published the
/// same id. An id that more than one device published is never guessed.
fn find_incoming(incoming: &[(ShareRequestView, Request)], sel: &str) -> Result<usize> {
    let sel = sel.trim().to_lowercase();
    let (dev, id) = match sel.split_once('/') {
        Some((d, i)) => (Some(d), i),
        None => (None, sel.as_str()),
    };
    let hits = |exact: bool| -> Vec<usize> {
        incoming
            .iter()
            .enumerate()
            .filter(|(_, (v, _))| {
                dev.is_none_or(|d| !d.is_empty() && v.device.starts_with(d))
                    && if exact {
                        v.id == id
                    } else {
                        id.len() >= 4 && v.id.starts_with(id)
                    }
            })
            .map(|(i, _)| i)
            .collect()
    };
    let exact = hits(true);
    let found = if exact.is_empty() { hits(false) } else { exact };
    match found.as_slice() {
        [i] => Ok(*i),
        [] if id.len() < 4 => {
            bail!("give at least 4 digits of the request id (see `varsto storage requests`)")
        }
        [] => bail!("no open request or offer {sel}"),
        _ => bail!(
            "several requests match {sel} (another device may use the same id): give <device>/<id>"
        ),
    }
}

/// An incoming request as shown to the approving side: the expected words
/// are never served to it, so nobody can echo them back. The person types
/// the words the asking device shows, and the engine compares them.
fn without_words(mut v: ShareRequestView) -> ShareRequestView {
    if v.direction == "incoming" {
        v.words.clear();
    }
    v
}
