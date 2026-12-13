// SPDX-License-Identifier: AGPL-3.0-only
//! Peers and transport of storage format 3 as the engine runs them
//! (`docs/spec/format-3-design.md` section 8, `alpha-0-format.md` sections
//! 75 and 77.8): this device's peer record (a SignedRecord of kind `peer`
//! under the registry key), the directory of the accepted records of the
//! other trusted full devices (the pins of both transports), the answering
//! and asking sides (`p2p::v3::Responder`, `p2p::v3::Client`) and the keys
//! that check LAN beacons.

use super::*;
use crate::p2p::v3::{self, peer, HeadRef, PeerBody, PeerDirectory, Pushed, SavedDirectory};
use crate::record::{Acceptor, DeviceSigner, Id16, RecordStore, RecordWriter, RecordsRefused};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

/// The peer directory kept on this device (`alpha-0-format.md` section
/// 77.8, "Offline"): the signed peer records as they were last read, checked again
/// whenever they are loaded.
pub const SAVED_PEERS: &str = "peer-records.json";

/// The highest seq this device gave its own peer record anywhere (any
/// storage, the rendezvous) and a hash of what that record said, so the
/// rendezvous copy can reuse the seq of an unchanged record and a storage
/// publish never goes below a seq used elsewhere (section 83.9).
pub const OWN_PEER_SEQ: &str = "own-peer-seq.json";

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
struct OwnPeerSeq {
    seq: u64,
    /// `peer_body_hash` of the record at `seq`, hex.
    body: String,
}

/// A hash of a peer record apart from its seq.
fn peer_body_hash(body: &PeerBody) -> String {
    let mut b = body.clone();
    b.seq = 0;
    hex::encode(crypto::hash(&serde_json::to_vec(&b).unwrap_or_default()))
}

/// How one read of the peer records over the storages went.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DirectoryRead {
    /// Hot metadata storages asked.
    pub storages: usize,
    /// Of them, the ones whose records could be listed.
    pub answered: usize,
    /// Their names.
    pub read: Vec<String>,
}

impl DirectoryRead {
    /// Nothing to ask, or at least one storage answered.
    pub fn ok(&self) -> bool {
        self.storages == 0 || self.answered > 0
    }
}

/// A storage whose identity could not be read is not asked again for this long.
const IDENTITY_RETRY: Duration = Duration::from_secs(300);

type IdentityCache = Mutex<HashMap<String, (Option<String>, Instant)>>;

/// Storage identities by location (`StorageSpec::location_key`): they never
/// change, so building the peer record does not cost a GET per storage
/// each time. A failed read is remembered too, so a dead storage costs one
/// timeout per `IDENTITY_RETRY`.
fn identity_cache() -> &'static IdentityCache {
    static CACHE: OnceLock<IdentityCache> = OnceLock::new();
    CACHE.get_or_init(Mutex::default)
}

/// The identity of `backend`, cached for every storage but a directory on
/// this device (a removable disk may be another one next time, and reading
/// it costs nothing).
fn cached_storage_identity(spec: &StorageSpec, backend: &dyn Storage) -> Option<String> {
    let key = match spec {
        StorageSpec::LocalDir { .. } => None,
        _ => spec.location_key(),
    };
    let Some(key) = key else {
        return verify::storage_identity(backend).ok();
    };
    if let Some((id, at)) = identity_cache().lock().unwrap().get(&key) {
        if id.is_some() || at.elapsed() < IDENTITY_RETRY {
            return id.clone();
        }
    }
    let id = verify::storage_identity(backend).ok();
    identity_cache()
        .lock()
        .unwrap()
        .insert(key, (id.clone(), Instant::now()));
    id
}

/// The SHA-256 of a certificate as the records carry it.
fn cert_bin(hex_sha: &str) -> [u8; 32] {
    let mut out = [0u8; 32];
    if hex::decode_to_slice(hex_sha, &mut out).is_err() {
        return [0u8; 32];
    }
    out
}

impl Engine {
    /// The certificate pin of this device (zero before `p2p enable`).
    fn own_cert3(&self) -> [u8; 32] {
        crate::p2p::quic::Identity::load(&self.home)
            .ok()
            .flatten()
            .map(|id| cert_bin(&id.sha256))
            .unwrap_or([0u8; 32])
    }

    /// The trusted full devices of the vault other than this one: whose
    /// peer records count and whose beacons are heard.
    pub(super) fn peer_devices(&self) -> Vec<Id16> {
        let me = self.me3();
        self.f3
            .members
            .devices
            .devices
            .keys()
            .filter(|d| **d != me && !self.f3.members.revoked.contains(*d))
            .filter(|d| self.trusted(&DeviceId::from_bytes(&d[..])))
            .copied()
            .collect()
    }

    /// The directory as this device saved it after its last good read
    /// (`SAVED_PEERS`), every record checked again against the membership
    /// held here: no storage is asked. A device removed or no longer
    /// trusted since drops out; nothing else changes until a storage
    /// answers. Opening the vault and starting peer-to-peer use this, so
    /// LAN peers work with every storage unreachable.
    pub fn local_peer_directory(&self) -> PeerDirectory {
        self.local_peer_directory_saved().0
    }

    /// `local_peer_directory`, with the saved form it was loaded from.
    fn local_peer_directory_saved(&self) -> (PeerDirectory, SavedDirectory) {
        let me = self.me3();
        let own = self.own_cert3();
        let empty = PeerDirectory::new(me, own);
        if self.vault.member {
            return (empty, SavedDirectory::default());
        }
        let saved: SavedDirectory = match util::read_json_or_default(&self.home.join(SAVED_PEERS)) {
            Ok(s) => s,
            Err(e) => {
                log::warn!("saved peer records not read: {e:#}");
                return (empty, SavedDirectory::default());
            }
        };
        let devices = self.peer_devices();
        if saved.records.is_empty() || devices.is_empty() {
            return (empty, saved);
        }
        let Ok(vault) = members3::bin(&self.vault.vault_id) else {
            return (empty, saved);
        };
        let vault_keys = self.vault_keys3();
        let keys = self.keys3(&vault_keys);
        let trust = self.f3.members.trust();
        let acceptor = Acceptor {
            vault,
            keys: &keys,
            trust: &trust,
        };
        let mut refused = RecordsRefused::default();
        let dir = PeerDirectory::from_saved(&saved, &acceptor, &devices, me, own, &mut refused);
        if refused.total() > 0 {
            log::info!("saved peer records refused now: {:?}", refused.by_kind);
        }
        (dir, saved)
    }

    /// The accepted peer records of the other trusted full devices, newest
    /// of each over the directory saved here and every hot metadata
    /// storage. This device, a record carrying this device's certificate
    /// and a certificate two devices claim are left out (`PeerDirectory`).
    /// A storage that does not answer changes nothing: the saved entries
    /// stay until a newer record replaces them.
    pub fn peer_directory(&self) -> Result<PeerDirectory> {
        Ok(self.peer_directory_read().0)
    }

    /// `peer_directory`, and how the listing went. The merged directory is
    /// saved here when at least one storage answered.
    pub fn peer_directory_read(&self) -> (PeerDirectory, DirectoryRead) {
        let (mut dir, saved) = self.local_peer_directory_saved();
        let mut read = DirectoryRead::default();
        if self.vault.member {
            return (dir, read);
        }
        let devices = self.peer_devices();
        if devices.is_empty() {
            return (dir, read);
        }
        let me = self.me3();
        let own = self.own_cert3();
        let Ok(vault) = members3::bin(&self.vault.vault_id) else {
            return (dir, read);
        };
        let storages = match self.record_storages() {
            Ok(s) => s,
            Err(e) => {
                log::warn!("peer records not read: {e:#}");
                // Counted as one storage that did not answer.
                read.storages = 1;
                return (dir, read);
            }
        };
        let vault_keys = self.vault_keys3();
        let keys = self.keys3(&vault_keys);
        let trust = self.f3.members.trust();
        let mut refused = RecordsRefused::default();
        for (_, backend) in storages {
            read.storages += 1;
            let store = RecordStore {
                storage: backend.as_ref(),
                acceptor: Acceptor {
                    vault,
                    keys: &keys,
                    trust: &trust,
                },
            };
            match PeerDirectory::read(&store, devices.iter().copied(), me, own, &mut refused) {
                Ok(d) => {
                    read.answered += 1;
                    read.read.push(backend.name().to_string());
                    dir.merge(d);
                }
                Err(e) => log::warn!(storage = backend.name(); "peer records not read: {e:#}"),
            }
        }
        if refused.total() > 0 {
            log::warn!("peer records refused: {:?}", refused.by_kind);
        }
        if read.answered > 0 {
            let now = dir.saved();
            if now != saved {
                if let Err(e) = util::write_json(&self.home.join(SAVED_PEERS), &now) {
                    log::warn!("peer records not saved here: {e:#}");
                }
            }
        }
        (dir, read)
    }

    /// The newest batch this device holds of every full device (its own
    /// included, also one no storage confirmed yet), as peer records and
    /// head exchanges carry it.
    pub fn head_list(&self) -> Vec<HeadRef> {
        let me = self.me3();
        let mut out = Vec::new();
        let mut devices: Vec<Id16> = self.f3.members.devices.devices.keys().copied().collect();
        if !devices.contains(&me) {
            devices.push(me);
        }
        for d in devices {
            // This device's own too, also what no storage confirmed yet:
            // while no storage answers, peers take the batches from here
            // (only this device pushes them to the storages, later).
            let seq = self.f3.ledger.head(&d).seq;
            if seq == 0 {
                continue;
            }
            let Ok(Some(hash)) = self.f3.ledger.hash_at(&d, seq) else {
                continue;
            };
            out.push(HeadRef {
                device: d,
                seq,
                hash,
            });
            if out.len() >= v3::heads::MAX_HEADS {
                break;
            }
        }
        out
    }

    /// This device's own newest batch confirmed on each hot metadata
    /// storage, by storage identity.
    fn pushed3(&self) -> Vec<Pushed> {
        let mut out = Vec::new();
        let Ok(storages) = self.record_storages() else {
            return out;
        };
        for (spec, backend) in storages {
            let seq = self.f3.ledger.pushed(spec.name());
            if seq == 0 {
                continue;
            }
            let Some(id) = cached_storage_identity(&spec, backend.as_ref()) else {
                continue;
            };
            let Some(storage) = crate::record::kinds::parse_id16(&id) else {
                continue;
            };
            out.push(Pushed { storage, seq });
            if out.len() >= peer::MAX_PUSHED {
                break;
            }
        }
        out
    }

    /// The peer record this device would publish for `port`, before the
    /// service adds what STUN, the router and the relays told it.
    pub fn peer_body(&self, port: u16) -> PeerBody {
        let mut lan: Vec<std::net::IpAddr> = crate::netif::candidates()
            .into_iter()
            .map(|c| std::net::IpAddr::V4(c.ip))
            .collect();
        if lan.is_empty() {
            lan = crate::p2p::local_ipv4_addrs();
        }
        lan.truncate(peer::MAX_ADDRS);
        let mut name = self.vault.device_name.clone();
        while name.len() > peer::MAX_NAME {
            name.pop();
        }
        let mut public = self.config.p2p.public_addrs.clone();
        public.truncate(peer::MAX_ADDRS);
        PeerBody {
            device: self.me3(),
            seq: 0,
            name,
            port,
            udp_local: lan
                .iter()
                .map(|ip| std::net::SocketAddr::new(*ip, port))
                .collect(),
            lan_addrs: lan,
            reachable: !public.is_empty(),
            public_addrs: public,
            udp_public: Vec::new(),
            mapped_tcp: Vec::new(),
            mapped_udp: Vec::new(),
            cert_sha256: self.own_cert3(),
            nat: crate::p2p::stun::Nat::Unknown,
            relay_via: Vec::new(),
            heads: self.head_list(),
            pushed: self.pushed3(),
        }
    }

    /// Publish `body` as this device's next peer record on every hot
    /// metadata storage (the stream keeps two records). Returns the seq
    /// written last.
    pub fn publish_peer_body(&self, body: &mut PeerBody) -> Result<u64> {
        self.ensure_active()?;
        if self.vault.member {
            bail!("a member device publishes no peer record");
        }
        if body.cert_sha256 == [0u8; 32] {
            bail!("no peer-to-peer certificate yet: enable peer-to-peer first");
        }
        let vault = members3::bin(&self.vault.vault_id)?;
        let vault_keys = self.vault_keys3();
        let epoch = vault_keys.newest_epoch();
        let keys = self.keys3(&vault_keys);
        let signer = DeviceSigner {
            device: self.me3(),
            key: &self.keys.signer,
        };
        let writer = RecordWriter {
            vault,
            signer: &signer,
            keys: &keys,
        };
        // Every storage is tried: one that fails does not keep the record
        // from the others. The error (some storage missed it) makes the
        // service try again later.
        let mut last = 0;
        let mut failed = Vec::new();
        let storages = self.record_storages()?;
        let total = storages.len();
        let floor = self.own_peer_seq().seq;
        for (_, backend) in storages {
            match peer::publish(backend.as_ref(), &writer, body, epoch, floor) {
                Ok(seq) => {
                    last = seq;
                    self.note_own_peer_seq(body);
                }
                Err(e) => failed.push(format!("{}: {e:#}", backend.name())),
            }
        }
        if !failed.is_empty() {
            bail!(
                "peer record not published on {} of {total} storages ({})",
                failed.len(),
                failed.join("; ")
            );
        }
        Ok(last)
    }

    /// The highest seq this device gave its peer record anywhere, and what
    /// the record said then (`OWN_PEER_SEQ`).
    fn own_peer_seq(&self) -> OwnPeerSeq {
        util::read_json_or_default(&self.home.join(OWN_PEER_SEQ)).unwrap_or_default()
    }

    /// Remember that `body` went out at its seq (when that is the highest).
    fn note_own_peer_seq(&self, body: &PeerBody) {
        let mut own = self.own_peer_seq();
        if body.seq < own.seq {
            return;
        }
        own.seq = body.seq;
        own.body = peer_body_hash(body);
        if let Err(e) = util::write_json(&self.home.join(OWN_PEER_SEQ), &own) {
            log::warn!("own peer record seq not saved: {e:#}");
        }
    }

    /// The rendezvous keys of this vault (tag, slots, the outer seal),
    /// from K3₀; `None` for a member device, which publishes no peer
    /// record (spec section 83.3).
    pub fn rendezvous_keys(&self) -> Option<crate::rendezvous::VaultKeys> {
        (!self.vault.member).then(|| {
            crate::rendezvous::VaultKeys::new(self.root_key(), self.vault.vault_id.as_str())
        })
    }

    /// This device's owner key of its slot under `tag` (from its K6 secret
    /// and the tag, section 83.3).
    pub fn rendezvous_owner(&self, tag: &crate::rendezvous::Tag) -> ed25519_dalek::SigningKey {
        crate::rendezvous::keys::owner_key(&self.keys.signer.to_bytes(), tag)
    }

    /// The signed peer record of `body` as the rendezvous slot carries it
    /// (section 83.9): the parts exactly as a storage gets them. The seq is
    /// the one the newest publish used when the body did not change since
    /// (so the rendezvous holds the same record as the storages), the next
    /// one otherwise (no storage took the change: the rendezvous copy is
    /// newer, and the next storage publish goes above it). `body.seq` is
    /// set to it.
    pub fn peer_record_parts(&self, body: &mut PeerBody) -> Result<crate::record::Parts> {
        if self.vault.member {
            bail!("a member device publishes no peer record");
        }
        if body.cert_sha256 == [0u8; 32] {
            bail!("no peer-to-peer certificate yet: enable peer-to-peer first");
        }
        let own = self.own_peer_seq();
        let hash = peer_body_hash(body);
        body.seq = if own.seq > 0 && own.body == hash {
            own.seq
        } else {
            own.seq + 1
        };
        if body.seq != own.seq {
            self.note_own_peer_seq(body);
        }
        let vault = members3::bin(&self.vault.vault_id)?;
        let vault_keys = self.vault_keys3();
        let epoch = vault_keys.newest_epoch();
        let keys = self.keys3(&vault_keys);
        let signer = DeviceSigner {
            device: self.me3(),
            key: &self.keys.signer,
        };
        let writer = RecordWriter {
            vault,
            signer: &signer,
            keys: &keys,
        };
        let sealed = writer.seal(
            &PeerBody::stream(body.device),
            body.seq,
            body.seq,
            &crate::record::KeyId::Registry(epoch),
            &*body,
        )?;
        Ok(sealed.parts)
    }

    /// Merge peer records found at the rendezvous (`(slot, parts)`, opened
    /// already) into the directory saved on this device, exactly as a
    /// storage's records are (section 77.8): each checked by the
    /// acceptance rule, of a trusted full device of the vault, in the slot
    /// of that device; the newest seq of each device wins and nothing is
    /// removed. Returns how many entries changed (the service then
    /// rebuilds its peer table); the saved file is written when any did.
    pub fn merge_rendezvous_records(
        &self,
        found: Vec<(crate::rendezvous::Slot, crate::record::Parts)>,
    ) -> usize {
        let Some(rv) = self.rendezvous_keys() else {
            return 0;
        };
        let (mut dir, saved) = self.local_peer_directory_saved();
        let devices = self.peer_devices();
        let Ok(vault) = members3::bin(&self.vault.vault_id) else {
            return 0;
        };
        let vault_keys = self.vault_keys3();
        let keys = self.keys3(&vault_keys);
        let trust = self.f3.members.trust();
        let acceptor = Acceptor {
            vault,
            keys: &keys,
            trust: &trust,
        };
        let mut refused = RecordsRefused::default();
        let mut changed = 0;
        for (slot, parts) in found {
            match acceptor.accept::<PeerBody>(&parts) {
                crate::record::Outcome::Accepted(r)
                    if devices.contains(&r.body.device) && rv.slot(&r.body.device) == slot =>
                {
                    if dir.offer_parts(r, parts) {
                        changed += 1;
                    }
                }
                crate::record::Outcome::Refused(r) => {
                    refused.note(&r);
                }
                _ => {}
            }
        }
        if refused.total() > 0 {
            log::info!("rendezvous peer records refused: {:?}", refused.by_kind);
        }
        if changed > 0 {
            let now = dir.saved();
            if now != saved {
                if let Err(e) = util::write_json(&self.home.join(SAVED_PEERS), &now) {
                    log::warn!("peer records not saved here: {e:#}");
                }
            }
        }
        changed
    }

    /// Publish this device's newest peer record again under the newest
    /// registry key (after a removal, so the removed device stops learning
    /// our addresses at once rather than at the next periodic republish).
    pub(super) fn republish_own_peer_record(&self) {
        let me = self.me3();
        let Ok(vault) = members3::bin(&self.vault.vault_id) else {
            return;
        };
        let vault_keys = self.vault_keys3();
        let keys = self.keys3(&vault_keys);
        let trust = self.f3.members.trust();
        let Ok(storages) = self.record_storages() else {
            return;
        };
        for (_, backend) in &storages {
            let store = RecordStore {
                storage: backend.as_ref(),
                acceptor: Acceptor {
                    vault,
                    keys: &keys,
                    trust: &trust,
                },
            };
            let Ok(listed) = store.list_after(&PeerBody::stream(me), 0) else {
                continue;
            };
            for l in listed.iter().rev() {
                if let Ok(crate::record::Outcome::Accepted(rec)) = store.read::<PeerBody>(l) {
                    let mut body = rec.body;
                    if let Err(e) = self.publish_peer_body(&mut body) {
                        log::warn!("peer record not published again: {e:#}");
                    }
                    return;
                }
            }
        }
    }

    /// The K6 public keys of the trusted full devices: what a signed LAN
    /// beacon and a head proof are checked against.
    pub fn full_device_keys(&self) -> BTreeMap<Id16, crate::crypto::VerifyingKey> {
        let mut out = BTreeMap::new();
        for d in self.peer_devices() {
            if let Some(k) = self.f3.members.devices.signing_key(&d) {
                out.insert(d, k);
            }
        }
        out
    }

    /// The tag LAN beacons of this vault carry.
    pub fn beacon_tag(&self) -> String {
        hex::encode(
            &crypto::keyed_hash(
                &crate::membership3::derive3(self.root_key(), "p2p-tag", &[]),
                self.vault.vault_id.as_str().as_bytes(),
            )[..12],
        )
    }

    /// The beacon key of the newest vault epoch this device holds, with
    /// that epoch (`derive(K3ₑ, "beacon")`).
    pub fn p2p_beacon_key(&self) -> Option<(u32, crypto::SecretKey)> {
        let keys = self.vault_keys3();
        keys.newest().map(|(e, k)| (e, v3::beacon::beacon_key(k)))
    }

    /// The LAN beacon of this device on `port`, MACed under `key` (kept up
    /// to date by the caller, `p2p_beacon_key`).
    pub fn p2p_beacon(&self, port: u16, key: v3::beacon::SharedKey) -> Result<v3::beacon::Beacon> {
        v3::beacon::Beacon::new(self.beacon_tag(), self.me3(), port, key)
    }

    /// This device's K6 and the trusted devices' K6 keys, which bind every
    /// p2p session to a device (`v3::bind`). Share it between the answering
    /// and the asking side and refresh its keys with `full_device_keys`.
    pub fn p2p_binder(&self) -> Result<Arc<v3::Binder>> {
        let signer = crypto::SigningKey::from_bytes(&self.keys.signer.to_bytes())?;
        v3::Binder::new(self.me3(), signer, self.full_device_keys())
    }

    /// The answering side of both transports for `identity`, with the
    /// directory saved on this device. No storage is asked, so the listener
    /// and the beacons start at once; the service merges the storages'
    /// records in before its first sync.
    pub fn p2p_responder(
        &self,
        identity: &crate::p2p::quic::Identity,
        binder: &Arc<v3::Binder>,
    ) -> Arc<v3::Responder> {
        let r = v3::Responder::new(
            self.vault.device_id.clone(),
            &identity.sha256,
            binder.clone(),
        );
        r.set_directory(self.local_peer_directory());
        r
    }

    /// The asking side for `identity`.
    pub fn p2p_client(
        &self,
        identity: crate::p2p::quic::Identity,
        binder: Arc<v3::Binder>,
    ) -> Arc<v3::Client> {
        v3::Client::new(self.vault.device_id.clone(), identity, binder)
    }

    /// A peer table over the directory, TLS over TCP only (command-line
    /// runs; the service adds LAN beacons and the QUIC node). `None`
    /// before `p2p enable` or without peers.
    pub fn p2p_peers_tcp(&self) -> Option<crate::p2p::Peers> {
        let dir = self.peer_directory().ok()?;
        self.p2p_peers_tcp_from(&dir)
    }

    /// `p2p_peers_tcp` over a directory read already.
    pub fn p2p_peers_tcp_from(&self, dir: &PeerDirectory) -> Option<crate::p2p::Peers> {
        let identity = crate::p2p::quic::Identity::load(&self.home)
            .ok()
            .flatten()?;
        if dir.infos().is_empty() {
            return None;
        }
        let binder = self.p2p_binder().ok()?;
        Some(crate::p2p::Peers::build_v3(
            self.p2p_client(identity, binder),
            dir,
            &[],
            None,
        ))
    }

    /// The peer table a vault opens with: the directory saved on this
    /// device, TLS over TCP, marked so that the first sync reads the
    /// storages' records into it (`refresh_saved_peers`). Opening asks no
    /// storage. `None` before `p2p enable`.
    pub(super) fn p2p_peers_local(&self) -> Option<crate::p2p::Peers> {
        let identity = crate::p2p::quic::Identity::load(&self.home)
            .ok()
            .flatten()?;
        let dir = self.local_peer_directory();
        let binder = self.p2p_binder().ok()?;
        Some(
            crate::p2p::Peers::build_v3(self.p2p_client(identity, binder), &dir, &[], None)
                .from_saved_directory(),
        )
    }

    /// A table built at open from the saved directory only: read the
    /// storages' records into it now (a command-line sync), keeping the
    /// saved entries when no storage answers. The service hands the engine
    /// its own table before every sync, so this does nothing there.
    pub(super) fn refresh_saved_peers(&mut self) {
        if !self.peers.as_ref().is_some_and(|p| p.is_from_saved()) {
            return;
        }
        let (dir, _) = self.peer_directory_read();
        let fresh = self.p2p_peers_tcp_from(&dir).map(Arc::new);
        if let (Some(new), Some(old)) = (&fresh, &self.peers) {
            new.inherit(old);
        }
        self.peers = fresh;
    }

    /// A pull put `remote` in place at `path` (or kept what was there):
    /// when the folder state now holds exactly that version, its blocks are
    /// served from the file from now on (`p2p::FreshPieces`), so a device
    /// pulling the same folder at the same time can take them from here
    /// instead of from the writer. Only with peers and a server (the
    /// service), for folders kept in plain form here.
    pub(super) fn note_fresh(
        &self,
        rec: &FolderRecord,
        root: &Path,
        state: &FolderState,
        path: &str,
        remote: &FileState,
    ) {
        if self.snapshot_sink.is_none() || !self.has_peers() || remote.deleted {
            return;
        }
        let Some(f) = state.files.get(path) else {
            return;
        };
        if f.deleted
            || f.chunks.is_empty()
            || f.chunks.len() != remote.chunks.len()
            || f.chunks
                .iter()
                .zip(&remote.chunks)
                .any(|(a, b)| a.object != b.object)
            || self.mount_is_encrypted(&rec.folder_id)
        {
            return;
        }
        let keys = if self.fresh.has_keys(&rec.folder_id) {
            None
        } else {
            match self.folder_keys(rec) {
                Ok(k) => Some(k),
                Err(_) => return,
            }
        };
        let disk = self.disk_of(root, state, path);
        let mut offset = 0u64;
        let pieces: Vec<_> = f
            .chunks
            .iter()
            .map(|cr| {
                let piece = crate::p2p::Piece {
                    folder: rec.folder_id.clone(),
                    chunk: cr.chunk.clone(),
                    epoch: cr.epoch,
                    path: disk.clone(),
                    offset,
                    len: cr.size,
                };
                offset += cr.size;
                (cr.object.clone(), piece)
            })
            .collect();
        self.fresh.add(&rec.folder_id, keys, pieces);
    }

    /// "Sync now": peers resting after a failure are tried again
    /// (`Peers::wake`), as `retry_storages_now` does for storages, so a
    /// sync right after a peer restarted asks it instead of giving its
    /// blocks up. Returns how many rests ended.
    pub fn retry_peers_now(&self) -> usize {
        self.peers.as_ref().map(|p| p.wake()).unwrap_or(0)
    }

    /// The path to every peer as the table in use knows it now
    /// (`Peers::status`); `None` without a table. The status pages read
    /// this rather than a copy taken at the end of the service's last
    /// round: a sync run on request reaches peers over routes that copy
    /// never saw.
    pub fn p2p_paths_now(&self) -> Option<Vec<crate::p2p::PeerStatus>> {
        self.peers.as_ref().map(|p| p.status())
    }

    /// The rendezvous service of the table in use, as it is now; `None`
    /// when the table has none.
    pub fn p2p_rendezvous_now(&self) -> Option<crate::p2p::rendezvous::RendezvousStatus> {
        self.peers
            .as_ref()
            .and_then(|p| p.rendezvous())
            .map(|r| r.status())
    }

    /// Blocks of files pulls wrote since the last snapshot (tests).
    #[doc(hidden)]
    pub fn fresh_pieces(&self) -> usize {
        self.fresh.len()
    }

    /// Where this device's peer-to-peer snapshot finds batches for heads
    /// and `/p2p/ledger/`: its head list and its ledger directory.
    pub(super) fn snapshot_heads(&self) -> (Vec<HeadRef>, Option<PathBuf>) {
        if self.vault.member || self.removal.is_some() {
            return (Vec::new(), None);
        }
        (self.head_list(), Some(self.home.join("ledger")))
    }
}
