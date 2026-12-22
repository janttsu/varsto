// SPDX-License-Identifier: AGPL-3.0-only
//! Tests of the format-3 peers and transport (design section 12, test 14,
//! and the acceptance list of work package 9).

use super::heads::{self, HeadRef, Pushed};
use super::*;
use crate::crypto::{SecretKey, SigningKey, VerifyingKey};
use crate::p2p::{self, quic, stun, Peers, Server};
use crate::record::{
    self, Acceptor, KeyId, Kind, RecordBody, RecordKeys, RecordStore, RecordTrust, RecordWriter,
    RecordsRefused, StreamRef,
};
use crate::storage::Storage;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::net::SocketAddr;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};
use std::time::Duration;

const VAULT: Id16 = [0x5a; 16];

/// A storage in memory.
#[derive(Default)]
struct Mem(Mutex<BTreeMap<String, Vec<u8>>>);

impl Storage for Mem {
    fn name(&self) -> &str {
        "mem"
    }
    fn put_if_absent(&self, key: &str, data: &[u8]) -> anyhow::Result<bool> {
        let mut m = self.0.lock().unwrap();
        if m.contains_key(key) {
            return Ok(false);
        }
        m.insert(key.to_string(), data.to_vec());
        Ok(true)
    }
    fn get(&self, key: &str) -> anyhow::Result<Option<Vec<u8>>> {
        Ok(self.0.lock().unwrap().get(key).cloned())
    }
    fn exists(&self, key: &str) -> anyhow::Result<bool> {
        Ok(self.0.lock().unwrap().contains_key(key))
    }
    fn list(&self, prefix: &str) -> anyhow::Result<Vec<String>> {
        Ok(self
            .0
            .lock()
            .unwrap()
            .keys()
            .filter(|k| k.starts_with(prefix))
            .cloned()
            .collect())
    }
    fn delete(&self, key: &str) -> anyhow::Result<()> {
        self.0.lock().unwrap().remove(key);
        Ok(())
    }
}

/// The vault's registry and ledger keys.
struct Keys {
    registry: SecretKey,
    ledger: SecretKey,
}

impl RecordKeys for Keys {
    fn symmetric(&self, key_id: &KeyId) -> Option<SecretKey> {
        match key_id {
            KeyId::Registry(0) => Some(self.registry.clone()),
            KeyId::Ledger(0) => Some(self.ledger.clone()),
            _ => None,
        }
    }
}

/// Trusted full devices and their K6 keys.
#[derive(Default)]
struct Trust {
    keys: HashMap<Id16, VerifyingKey>,
}

impl RecordTrust for Trust {
    fn signer_key(&self, device: &Id16, _kind: Kind, _scope: &Id16) -> Option<VerifyingKey> {
        self.keys.get(device).cloned()
    }
    fn may_write(&self, device: &Id16, kind: Kind, _scope: &Id16, _key_id: &KeyId) -> bool {
        self.keys.contains_key(device)
            && record::section9_allows(record::WriterClass::FullVault, kind)
    }
}

/// One device: id, K6, TLS identity.
struct Dev {
    id: Id16,
    sk: SigningKey,
    tls: quic::Identity,
}

/// K6 of test device `n`, the same in every test (a device is its number),
/// so that every device's binder knows every other device's key.
fn test_sk(n: u8) -> SigningKey {
    static KEYS: std::sync::OnceLock<Mutex<HashMap<u8, Vec<u8>>>> = std::sync::OnceLock::new();
    let mut m = KEYS.get_or_init(Default::default).lock().unwrap();
    let raw = m
        .entry(n)
        .or_insert_with(|| SigningKey::generate().to_bytes());
    SigningKey::from_bytes(raw).unwrap()
}

/// The K6 public keys of test devices 1 to 9.
fn all_test_keys() -> BTreeMap<Id16, VerifyingKey> {
    (1..=9u8).map(|n| ([n; 16], test_sk(n).public())).collect()
}

impl Dev {
    fn new(n: u8) -> Dev {
        Dev {
            id: [n; 16],
            sk: test_sk(n),
            tls: quic::Identity::generate().unwrap(),
        }
    }
    fn binder(&self) -> Arc<Binder> {
        Binder::new(
            self.id,
            SigningKey::from_bytes(&self.sk.to_bytes()).unwrap(),
            all_test_keys(),
        )
        .unwrap()
    }
    fn responder(&self) -> Arc<Responder> {
        Responder::new(self.device(), &self.tls.sha256, self.binder())
    }
    fn client(&self) -> Arc<Client> {
        Client::new(self.device(), self.tls.clone(), self.binder())
    }
    fn device(&self) -> DeviceId {
        DeviceId::from_bytes(&self.id)
    }
    fn cert(&self) -> [u8; 32] {
        let mut c = [0u8; 32];
        hex::decode_to_slice(&self.tls.sha256, &mut c).unwrap();
        c
    }
    fn body(&self, port: u16) -> PeerBody {
        PeerBody {
            device: self.id,
            seq: 0,
            name: format!("dev{}", self.id[0]),
            port,
            lan_addrs: vec!["127.0.0.1".parse().unwrap()],
            public_addrs: Vec::new(),
            udp_public: Vec::new(),
            udp_local: Vec::new(),
            mapped_tcp: Vec::new(),
            mapped_udp: Vec::new(),
            cert_sha256: self.cert(),
            nat: stun::Nat::Unknown,
            relay_via: Vec::new(),
            reachable: false,
            heads: Vec::new(),
            pushed: Vec::new(),
        }
    }
}

fn keys() -> Keys {
    Keys {
        registry: SecretKey::random(),
        ledger: SecretKey::random(),
    }
}

fn publish(storage: &dyn Storage, keys: &Keys, dev: &Dev, body: &mut PeerBody) -> u64 {
    let signer = record::DeviceSigner {
        device: dev.id,
        key: &dev.sk,
    };
    let w = RecordWriter {
        vault: VAULT,
        signer: &signer,
        keys,
    };
    peer::publish(storage, &w, body, 0, 0).unwrap()
}

fn read_dir(
    storage: &dyn Storage,
    keys: &Keys,
    trust: &Trust,
    me: &Dev,
    devices: &[Id16],
    counter: &mut RecordsRefused,
) -> PeerDirectory {
    let store = RecordStore {
        storage,
        acceptor: Acceptor {
            vault: VAULT,
            keys,
            trust,
        },
    };
    PeerDirectory::read(&store, devices.iter().copied(), me.id, me.cert(), counter).unwrap()
}

fn trust_of(devs: &[&Dev]) -> Trust {
    Trust {
        keys: devs.iter().map(|d| (d.id, d.sk.public())).collect(),
    }
}

fn snapshot(me: &Dev) -> Snapshot {
    Snapshot {
        vault_id: crate::ids::VaultId::from_bytes(&VAULT),
        device_id: me.device(),
        folder_keys: BTreeMap::new(),
        pieces: BTreeMap::new(),
        local_roots: Vec::new(),
        packed: BTreeMap::new(),
        revoked: Default::default(),
        activity_audience: None,
        heads: Vec::new(),
        ledger_dir: None,
        fresh: Default::default(),
        records: None,
    }
}

fn now() -> i64 {
    crate::util::now_utc()
}

// ----- peer records and the directory -----------------------------------------

#[test]
fn newest_peer_record_wins_and_untrusted_own_and_copied_certificates_are_left_out() {
    let (a, b, c, d) = (Dev::new(1), Dev::new(2), Dev::new(3), Dev::new(4));
    let st = Mem::default();
    let k = keys();
    let mut bb = b.body(4000);
    assert_eq!(publish(&st, &k, &b, &mut bb), 1);
    bb.port = 4001;
    assert_eq!(publish(&st, &k, &b, &mut bb), 2);
    bb.port = 4002;
    assert_eq!(publish(&st, &k, &b, &mut bb), 3);
    // The stream keeps the newest two.
    let names = st.list("vault/peers/").unwrap();
    assert_eq!(names.len(), 2, "{names:?}");
    // C is not a trusted device; D names A's own certificate.
    publish(&st, &k, &c, &mut c.body(5000));
    let mut dd = d.body(6000);
    dd.cert_sha256 = a.cert();
    publish(&st, &k, &d, &mut dd);
    publish(&st, &k, &a, &mut a.body(7000));

    let trust = trust_of(&[&a, &b, &d]);
    let mut counter = RecordsRefused::default();
    let dir = read_dir(&st, &k, &trust, &a, &[a.id, b.id, c.id, d.id], &mut counter);
    assert_eq!(dir.get(&b.id).unwrap().port, 4002, "newest seq wins");
    assert!(dir.get(&c.id).is_none(), "untrusted signer");
    assert!(counter.get(Kind::Peer) >= 1, "{counter:?}");
    assert!(
        dir.get(&d.id).is_none(),
        "a record carrying our own certificate"
    );
    assert!(dir.get(&a.id).is_none(), "never our own device");
    assert_eq!(dir.device_for_cert(&b.cert()), Some(b.id));
    assert_eq!(dir.device_for_cert(&a.cert()), None);
    assert_eq!(dir.device_for_cert(&c.cert()), None);
    let infos = dir.infos();
    assert_eq!(infos.len(), 1);
    assert_eq!(infos[0].cert_sha256, b.tls.sha256);
    assert_eq!(
        infos[0].tcp,
        vec!["127.0.0.1:4002".parse::<SocketAddr>().unwrap()]
    );

    // A record signed under another vault's registry key does not open.
    let other = keys();
    let st2 = Mem::default();
    publish(&st2, &other, &b, &mut b.body(1));
    let mut counter = RecordsRefused::default();
    let dir = read_dir(&st2, &k, &trust, &a, &[b.id], &mut counter);
    assert!(dir.get(&b.id).is_none());
    assert_eq!(counter.total(), 1);
}

#[test]
fn a_certificate_two_devices_claim_admits_neither() {
    let (a, b, c) = (Dev::new(1), Dev::new(2), Dev::new(3));
    let st = Mem::default();
    let k = keys();
    publish(&st, &k, &b, &mut b.body(1));
    let mut cc = c.body(2);
    cc.cert_sha256 = b.cert();
    publish(&st, &k, &c, &mut cc);
    let trust = trust_of(&[&a, &b, &c]);
    let dir = read_dir(
        &st,
        &k,
        &trust,
        &a,
        &[b.id, c.id],
        &mut RecordsRefused::default(),
    );
    assert_eq!(dir.device_for_cert(&b.cert()), None);
    assert!(dir.infos().is_empty());
}

// ----- the directory kept on the device -------------------------------------------

fn load(
    saved: &SavedDirectory,
    keys: &Keys,
    trust: &Trust,
    me: &Dev,
    devices: &[Id16],
) -> (PeerDirectory, RecordsRefused) {
    let acceptor = Acceptor {
        vault: VAULT,
        keys,
        trust,
    };
    let mut counter = RecordsRefused::default();
    let dir = PeerDirectory::from_saved(saved, &acceptor, devices, me.id, me.cert(), &mut counter);
    (dir, counter)
}

#[test]
fn a_saved_directory_is_checked_again_on_load() {
    let (a, b, c) = (Dev::new(1), Dev::new(2), Dev::new(3));
    let st = Mem::default();
    let k = keys();
    let mut bb = b.body(4000);
    publish(&st, &k, &b, &mut bb);
    let trust = trust_of(&[&a, &b]);
    let dir = read_dir(&st, &k, &trust, &a, &[b.id], &mut RecordsRefused::default());
    let saved = dir.saved();
    assert_eq!(saved.records.len(), 1);
    // Through the file format and back: the same entry, nothing asked of
    // any storage.
    let json = serde_json::to_vec(&saved).unwrap();
    let saved: SavedDirectory = serde_json::from_slice(&json).unwrap();
    let (back, counter) = load(&saved, &k, &trust, &a, &[b.id]);
    assert_eq!(back.get(&b.id), dir.get(&b.id));
    assert_eq!(back.device_for_cert(&b.cert()), Some(b.id));
    assert_eq!(counter.total(), 0);
    // Saved again unchanged: what was read is what is kept.
    assert_eq!(back.saved(), saved);

    // A device no longer among the trusted full devices drops out.
    let (gone, _) = load(&saved, &k, &trust, &a, &[]);
    assert!(gone.get(&b.id).is_none());
    // A signer the membership no longer trusts is refused.
    let (refused, counter) = load(&saved, &k, &trust_of(&[&a, &c]), &a, &[b.id]);
    assert!(refused.get(&b.id).is_none());
    assert!(counter.total() >= 1, "{counter:?}");
    // Without the registry key (another vault's) the record does not open.
    let (closed, _) = load(&saved, &keys(), &trust, &a, &[b.id]);
    assert!(closed.get(&b.id).is_none());
    // A changed byte in the file is refused, never trusted.
    let mut tampered = saved.clone();
    let hexed = &mut tampered.records[0].parts[0].1;
    let mid = hexed.len() / 2;
    let flip = if &hexed[mid..mid + 1] == "0" {
        "1"
    } else {
        "0"
    };
    hexed.replace_range(mid..mid + 1, flip);
    let (bad, _) = load(&tampered, &k, &trust, &a, &[b.id]);
    assert!(bad.get(&b.id).is_none());
    // Junk that is not hex is skipped.
    let mut junk = saved.clone();
    junk.records[0].parts[0].1 = "not hex".into();
    assert!(load(&junk, &k, &trust, &a, &[b.id]).0.get(&b.id).is_none());
}

#[test]
fn an_empty_or_failed_listing_keeps_the_saved_entries_and_a_newer_record_replaces_them() {
    let (a, b) = (Dev::new(1), Dev::new(2));
    let st = Mem::default();
    let k = keys();
    let trust = trust_of(&[&a, &b]);
    let mut bb = b.body(4000);
    publish(&st, &k, &b, &mut bb);
    let saved = read_dir(&st, &k, &trust, &a, &[b.id], &mut RecordsRefused::default()).saved();
    let (mut dir, _) = load(&saved, &k, &trust, &a, &[b.id]);
    // A storage that answered with nothing (an outage that lists empty).
    let empty = read_dir(
        &Mem::default(),
        &k,
        &trust,
        &a,
        &[b.id],
        &mut RecordsRefused::default(),
    );
    dir.merge(empty);
    assert_eq!(dir.get(&b.id).map(|r| r.port), Some(4000));
    assert_eq!(dir.saved(), saved, "nothing to save anew");
    // B moves: its newer record wins, and is what is saved from now on.
    bb.port = 4001;
    publish(&st, &k, &b, &mut bb);
    dir.merge(read_dir(
        &st,
        &k,
        &trust,
        &a,
        &[b.id],
        &mut RecordsRefused::default(),
    ));
    assert_eq!(dir.get(&b.id).map(|r| r.port), Some(4001));
    let (again, _) = load(&dir.saved(), &k, &trust, &a, &[b.id]);
    assert_eq!(again.get(&b.id).map(|r| r.port), Some(4001));
    // An older record read later (a lagging storage) changes nothing.
    let old = Mem::default();
    let mut stale = b.body(3999);
    publish(&old, &k, &b, &mut stale);
    dir.merge(read_dir(
        &old,
        &k,
        &trust,
        &a,
        &[b.id],
        &mut RecordsRefused::default(),
    ));
    assert_eq!(dir.get(&b.id).map(|r| r.port), Some(4001));
}

#[test]
fn routes_are_raced_so_a_dead_first_address_costs_no_timeout() {
    let (a, b) = (Dev::new(1), Dev::new(2));
    let srv = tls_server(&a, responder_for(&a, &[&b]));
    let mut body = a.body(srv.addr.port());
    body.seq = 1;
    // First a TEST-NET address that never answers (a peer's address on
    // another network), then the live one.
    body.lan_addrs = vec!["192.0.2.1".parse().unwrap(), "127.0.0.1".parse().unwrap()];
    let peers = Peers::build_v3(b.client(), &dir_with(&b, vec![body]), &[], None);
    let t = std::time::Instant::now();
    let (s, _) = peers.ask(&a.device(), "/p2p/info").unwrap();
    assert_eq!(s, 200);
    // One at a time the dead address would cost its 1.5 s timeout first.
    assert!(
        t.elapsed() < Duration::from_millis(1400),
        "{:?}",
        t.elapsed()
    );
    // The route that answered is kept: the next request goes straight to it.
    let status = peers.status();
    assert_eq!(status[0].addr, Some(srv.addr), "{status:?}");
}

// ----- tokens -------------------------------------------------------------------

fn responder_for(me: &Dev, others: &[&Dev]) -> Arc<Responder> {
    let r = me.responder();
    let mut dir = PeerDirectory::new(me.id, me.cert());
    for o in others {
        let mut body = o.body(1);
        body.seq = 1;
        dir.offer(record::Record {
            meta: record::RecordMeta {
                kind: Kind::Peer,
                vault: VAULT,
                scope: [0; 16],
                device: o.id,
                seq: 1,
                parts: 1,
                key_id: KeyId::Registry(0),
                body_hash: [0; 32],
                epoch: None,
                recipient: None,
                size: 0,
            },
            body,
        });
    }
    r.set_directory(dir);
    r
}

#[test]
fn a_token_for_another_responder_connection_device_or_path_or_a_replay_is_refused() {
    let (a, b, c) = (Dev::new(1), Dev::new(2), Dev::new(3));
    let r = responder_for(&a, &[&b, &c]);
    let snap = snapshot(&a);
    let exp = [7u8; 32];
    let ci = ConnInfo {
        cert: Some(b.cert()),
        exporter: Some(exp),
        ..ConnInfo::default()
    }
    .bound_as(b.id);
    let path = "/p2p/info";
    let ask = |ci: &ConnInfo, tok: &str| r.handle(Some(&snap), ci, path, tok, "").0;
    let good = token::make(&exp, &b.id, &a.id, path, now());
    assert_eq!(ask(&ci, &good), 200);
    assert_eq!(ask(&ci, &good), 403, "replayed");
    assert_eq!(
        ask(&ci, &token::make(&exp, &b.id, &c.id, path, now())),
        403,
        "another responder"
    );
    assert_eq!(
        ask(&ci, &token::make(&[8u8; 32], &b.id, &a.id, path, now())),
        403,
        "made for another connection"
    );
    assert_eq!(
        ask(&ci, &token::make(&exp, &c.id, &a.id, path, now())),
        403,
        "another device than the certificate"
    );
    assert_eq!(
        ask(&ci, &token::make(&exp, &b.id, &a.id, "/p2p/other", now())),
        403,
        "another path"
    );
    assert_eq!(
        ask(&ci, &token::make(&exp, &b.id, &a.id, path, now() - 3600)),
        403,
        "stale"
    );
    assert_eq!(ask(&ci, "garbage"), 403);
    // A certificate nobody named, or none at all.
    let stranger = Dev::new(9);
    let ci_s = ConnInfo {
        cert: Some(stranger.cert()),
        ..ci.clone()
    };
    assert_eq!(
        ask(&ci_s, &token::make(&exp, &stranger.id, &a.id, path, now())),
        403
    );
    let ci_none = ConnInfo {
        cert: None,
        ..ci.clone()
    };
    assert_eq!(
        ask(&ci_none, &token::make(&exp, &b.id, &a.id, path, now())),
        403
    );
    // Our own certificate is told apart (and never served).
    let ci_own = ConnInfo {
        cert: Some(a.cert()),
        ..ci.clone()
    };
    let (s, body, peer) = r.handle(
        Some(&snap),
        &ci_own,
        path,
        &token::make(&exp, &a.id, &a.id, path, now()),
        "",
    );
    assert_eq!((s, body.as_slice(), peer), (403, p2p::SELF_ANSWER, None));
    // `X-Varsto-For` counts only on a registration connection.
    let t = token::make(&exp, &b.id, &a.id, path, now());
    assert_eq!(
        r.handle(Some(&snap), &ci, path, &t, &c.device().to_string())
            .0,
        403
    );
    let reg = ConnInfo {
        registration: true,
        ..ci.clone()
    };
    let t = token::make(&exp, &b.id, &a.id, path, now());
    let (s, _, peer) = r.handle(Some(&snap), &reg, path, &t, &c.device().to_string());
    assert_eq!((s, peer), (200, Some(c.device())));
    let t = token::make(&exp, &b.id, &a.id, path, now());
    assert_eq!(
        r.handle(Some(&snap), &reg, path, &t, &stranger.device().to_string())
            .0,
        403,
        "a relay speaks only for devices of the directory"
    );
}

/// Records of the vault for full devices only.
struct Records {
    readers: Vec<crate::ids::DeviceId>,
}

impl records::RecordSource for Records {
    fn list(&self, _prefix: &str) -> anyhow::Result<Vec<String>> {
        Ok(vec![format!(
            "vault/devices/{}/{:016}-0000.rec",
            hex::encode([1u8; 16]),
            1
        )])
    }
    fn get(&self, _name: &str) -> anyhow::Result<Option<Vec<u8>>> {
        Ok(Some(b"record".to_vec()))
    }
    fn may_read(&self, device: &crate::ids::DeviceId) -> bool {
        self.readers.contains(device)
    }
}

/// `/p2p/records/*` answers only an authenticated full device of the
/// vault: not a stranger, a connection without a certificate, a removed
/// device, or a device of the directory that is not a full device (a
/// member device of a shared folder).
#[test]
fn records_are_refused_to_strangers_removed_and_member_devices() {
    let (a, b, c) = (Dev::new(1), Dev::new(2), Dev::new(3));
    let r = responder_for(&a, &[&b, &c]);
    let mut snap = snapshot(&a);
    snap.records = Some(Arc::new(Records {
        readers: vec![b.device()],
    }));
    let exp = [7u8; 32];
    let ci = |d: &Dev| {
        ConnInfo {
            cert: Some(d.cert()),
            exporter: Some(exp),
            ..ConnInfo::default()
        }
        .bound_as(d.id)
    };
    let get = records::get_path(&format!(
        "vault/devices/{}/{:016}-0000.rec",
        hex::encode([1u8; 16]),
        1
    ));
    for path in [records::list_path("vault/devices/"), get] {
        let ask = |snap: &Snapshot, ci: &ConnInfo, d: &Dev| {
            r.handle(
                Some(snap),
                ci,
                &path,
                &token::make(&exp, &d.id, &a.id, &path, now()),
                "",
            )
            .0
        };
        assert_eq!(ask(&snap, &ci(&b), &b), 200, "{path}: a full device");
        assert_eq!(ask(&snap, &ci(&c), &c), 403, "{path}: a member device");
        let stranger = Dev::new(9);
        assert_eq!(
            ask(&snap, &ci(&stranger), &stranger),
            403,
            "{path}: a stranger"
        );
        let none = ConnInfo {
            cert: None,
            ..ci(&b)
        };
        assert_eq!(ask(&snap, &none, &b), 403, "{path}: no certificate");
        let unbound = ConnInfo {
            bound: Default::default(),
            ..ci(&b)
        };
        assert_eq!(ask(&snap, &unbound, &b), 403, "{path}: session not bound");
        assert_eq!(
            r.handle(Some(&snap), &ci(&b), &path, "garbage", "").0,
            403,
            "{path}: no token"
        );
        let mut removed = snapshot(&a);
        removed.records = snap.records.clone();
        removed.revoked = [b.device()].into_iter().collect();
        assert_eq!(ask(&removed, &ci(&b), &b), 403, "{path}: a removed device");
    }
}

#[test]
fn nonces_are_spent_once_and_bounded() {
    let w = token::NonceWindow::default();
    assert!(w.spend([1; 16], 100));
    assert!(!w.spend([1; 16], 100));
    for i in 0..(token::MAX_NONCES as u32 + 10) {
        let mut n = [0u8; 16];
        n[..4].copy_from_slice(&i.to_le_bytes());
        n[15] = 9;
        w.spend(n, 100);
    }
    assert!(w.len() <= token::MAX_NONCES);
}

// ----- TLS over TCP -------------------------------------------------------------

struct TcpServer {
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
}

impl Drop for TcpServer {
    fn drop(&mut self) {
        self.stop.store(true, std::sync::atomic::Ordering::SeqCst);
    }
}

fn tls_server(me: &Dev, r: Arc<Responder>) -> TcpServer {
    let server = Server::bind(
        "127.0.0.1:0".parse().unwrap(),
        tls::TcpTls::new(&me.tls, r).unwrap(),
    )
    .unwrap();
    let addr = server.addr;
    let snap = Arc::new(Mutex::new(Some(Arc::new(snapshot(me)))));
    let stop = Arc::new(AtomicBool::new(false));
    let stop2 = stop.clone();
    std::thread::spawn(move || server.run(snap, stop2));
    TcpServer { addr, stop }
}

#[test]
fn tls_admits_only_certificates_named_by_an_accepted_peer_record() {
    let (a, b, c) = (Dev::new(1), Dev::new(2), Dev::new(3));
    let srv = tls_server(&a, responder_for(&a, &[&b]));
    let t = Duration::from_secs(3);
    let client_b = b.client();
    let (s, body) = client_b
        .tcp_get(srv.addr, &a.tls.sha256, &a.device(), "/p2p/info", t)
        .unwrap();
    assert_eq!(s, 200, "{}", String::from_utf8_lossy(&body));
    // Kept alive: a second request reuses the session.
    let (s, _) = client_b
        .tcp_get(srv.addr, &a.tls.sha256, &a.device(), "/p2p/info", t)
        .unwrap();
    assert_eq!(s, 200);
    // C's certificate is in no peer record of A's directory.
    let client_c = c.client();
    let got = client_c.tcp_get(srv.addr, &a.tls.sha256, &a.device(), "/p2p/info", t);
    assert!(!matches!(got, Ok((200, _))), "{got:?}");
    // A server that is not the pinned one is not talked to.
    let got = client_b.tcp_get(srv.addr, &c.tls.sha256, &a.device(), "/p2p/info", t);
    assert!(got.is_err());
}

#[test]
fn an_unknown_certificate_asks_for_the_records_to_be_read_again() {
    let (a, b, c) = (Dev::new(1), Dev::new(2), Dev::new(3));
    let r = responder_for(&a, &[&b]);
    let srv = tls_server(&a, r.clone());
    let t = Duration::from_secs(3);
    assert!(!r.take_unknown());
    // A device of the directory knocks: nothing to read again.
    b.client()
        .tcp_get(srv.addr, &a.tls.sha256, &a.device(), "/p2p/info", t)
        .unwrap();
    assert!(!r.take_unknown());
    // C published its record after A's last read: its knock is noted once.
    let got = c
        .client()
        .tcp_get(srv.addr, &a.tls.sha256, &a.device(), "/p2p/info", t);
    assert!(!matches!(got, Ok((200, _))));
    assert!(r.take_unknown());
    assert!(!r.take_unknown());
    // The asking side rests only briefly after such a refusal.
    let e = format!("{:#}", got.err().unwrap());
    assert!(crate::p2p::refused_us(&e), "{e}");
}

#[test]
fn a_connection_that_never_finishes_its_handshake_is_closed_at_the_deadline() {
    use std::io::{Read, Write};
    let (a, b) = (Dev::new(1), Dev::new(2));
    let srv = tls_server(&a, responder_for(&a, &[&b]));
    let mut buf = [0u8; 8];
    // A connection that never sends a byte, and one that trickles the
    // start of a handshake, are both closed at the handshake deadline.
    let mut mute = std::net::TcpStream::connect(srv.addr).unwrap();
    let mut trickle = std::net::TcpStream::connect(srv.addr).unwrap();
    trickle.write_all(&[0x16, 0x03, 0x01]).unwrap();
    for s in [&mut mute, &mut trickle] {
        s.set_read_timeout(Some(tls::HANDSHAKE_DEADLINE + Duration::from_secs(4)))
            .unwrap();
    }
    let started = std::time::Instant::now();
    assert_eq!(mute.read(&mut buf).unwrap_or(0), 0);
    let _ = trickle.read(&mut buf);
    assert!(
        started.elapsed() < tls::HANDSHAKE_DEADLINE + Duration::from_secs(3),
        "closed after {:?}",
        started.elapsed()
    );
    // Meanwhile a device of the directory is served as usual.
    let client = b.client();
    let (s, _) = client
        .tcp_get(
            srv.addr,
            &a.tls.sha256,
            &a.device(),
            "/p2p/info",
            Duration::from_secs(3),
        )
        .unwrap();
    assert_eq!(s, 200);
}

#[test]
fn a_trickle_of_bytes_does_not_stretch_the_handshake_deadline() {
    use std::io::{Read, Write};
    let (a, b) = (Dev::new(1), Dev::new(2));
    let srv = tls_server(&a, responder_for(&a, &[&b]));
    let mut sock = std::net::TcpStream::connect(srv.addr).unwrap();
    sock.set_nodelay(true).unwrap();
    sock.set_nonblocking(true).unwrap();
    // A handshake record header whose length is not filled: each new byte
    // is progress, so rustls `complete_io` stays in its loop. The deadline
    // has to be checked there, not only when that call returns.
    sock.write_all(&[0x16, 0x03, 0x01, 0x20, 0x00]).unwrap();
    let started = std::time::Instant::now();
    let mut buf = [0u8; 8];
    let limit = tls::HANDSHAKE_DEADLINE + Duration::from_secs(3);
    loop {
        let _ = sock.write(&[0]);
        match sock.read(&mut buf) {
            Ok(0) => break,
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) => {}
            Err(_) => break,
            Ok(_) => {}
        }
        assert!(
            started.elapsed() < limit,
            "still open after {:?}",
            started.elapsed()
        );
        std::thread::sleep(Duration::from_millis(50));
    }
    let elapsed = started.elapsed();
    assert!(
        elapsed > Duration::from_secs(4),
        "closed too soon ({elapsed:?}); the record should stay unfinished"
    );
    assert!(elapsed < limit, "closed after {elapsed:?}");
    let (s, _) = b
        .client()
        .tcp_get(
            srv.addr,
            &a.tls.sha256,
            &a.device(),
            "/p2p/info",
            Duration::from_secs(3),
        )
        .unwrap();
    assert_eq!(s, 200);
}

#[test]
fn one_address_cannot_hold_every_connection_before_the_handshake() {
    let (a, b) = (Dev::new(1), Dev::new(2));
    let srv = tls_server(&a, responder_for(&a, &[&b]));
    let held: Vec<_> = (0..p2p::MAX_UNAUTH_PER_IP)
        .map(|_| std::net::TcpStream::connect(srv.addr).unwrap())
        .collect();
    // The accept loop reserves a slot per connection; wait until it has.
    std::thread::sleep(Duration::from_millis(500));
    let client = b.client();
    let started = std::time::Instant::now();
    let refused = client.tcp_get(
        srv.addr,
        &a.tls.sha256,
        &a.device(),
        "/p2p/info",
        Duration::from_secs(3),
    );
    assert!(
        refused.is_err(),
        "an address at the cap is still served before it authenticates"
    );
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "the extra connection was held {:?}",
        started.elapsed()
    );
    drop(held);
    // The slots free when those handshakes end (the peer hung up).
    let until = std::time::Instant::now() + Duration::from_secs(3);
    let mut served = None;
    while std::time::Instant::now() < until {
        match client.tcp_get(
            srv.addr,
            &a.tls.sha256,
            &a.device(),
            "/p2p/info",
            Duration::from_secs(3),
        ) {
            Ok(v) => {
                served = Some(v);
                break;
            }
            Err(_) => std::thread::sleep(Duration::from_millis(50)),
        }
    }
    let (s, _) = served.expect("a directory device is served once a slot is free");
    assert_eq!(s, 200);
}

#[test]
fn a_token_of_another_tls_connection_is_refused() {
    let (a, b) = (Dev::new(1), Dev::new(2));
    let srv = tls_server(&a, responder_for(&a, &[&b]));
    let t = Duration::from_secs(3);
    let (s1, e1) = tls::connect(&b.tls, &b.binder(), &a.id, srv.addr, &a.tls.sha256, t).unwrap();
    let (s2, e2) = tls::connect(&b.tls, &b.binder(), &a.id, srv.addr, &a.tls.sha256, t).unwrap();
    assert_ne!(e1, e2);
    let path = "/p2p/info";
    let tok1 = token::make(&e1, &b.id, &a.id, path, now());
    let hdr = |t: &str| format!("X-Varsto-Auth: {t}\r\n");
    let (status, _, _) = p2p::exchange(s2, srv.addr, path, &hdr(&tok1)).unwrap();
    assert_eq!(status, 403, "token of connection 1 on connection 2");
    let (status, _, _) = p2p::exchange(s1, srv.addr, path, &hdr(&tok1)).unwrap();
    assert_eq!(status, 200);
}

#[test]
fn a_plain_tcp_client_gets_a_tls_alert_and_no_protocol_bytes() {
    let (a, b) = (Dev::new(1), Dev::new(2));
    let srv = tls_server(&a, responder_for(&a, &[&b]));
    let got = tls::plain_probe(
        srv.addr,
        b"GET /p2p/info HTTP/1.1\r\nHost: x\r\nX-Varsto-Peer: a:1:b:c\r\n\r\n",
    )
    .unwrap();
    assert!(!got.is_empty(), "the server answers with an alert");
    assert_eq!(got[0], 0x15, "a TLS alert record: {got:?}");
    assert!(!got.windows(4).any(|w| w == b"HTTP"), "{got:?}");
    assert!(!got.windows(3).any(|w| w == b"p2p"));
}

#[test]
fn the_own_certificate_is_refused_both_ways() {
    let (a, b) = (Dev::new(1), Dev::new(2));
    // Dialling: the client never pins its own certificate.
    let e = tls::client_config(&a.tls, &a.tls.sha256).err().unwrap();
    assert!(e.to_string().contains("own"), "{e}");
    // Accepting: a client presenting the server's own certificate fails the
    // handshake, however it got the key.
    let srv = tls_server(&a, responder_for(&a, &[&b]));
    let prov = quic::provider();
    let mut cfg = quinn::rustls::ClientConfig::builder_with_provider(prov.clone())
        .with_protocol_versions(&[&quinn::rustls::version::TLS13])
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(quic::PinnedServer {
            expected: a.tls.sha256.clone(),
            own: a.tls.sha256.clone(),
            algs: prov.signature_verification_algorithms,
        }))
        .with_client_auth_cert(
            vec![quinn::rustls::pki_types::CertificateDer::from(
                a.tls.cert.clone(),
            )],
            quinn::rustls::pki_types::PrivateKeyDer::Pkcs8(a.tls.key.clone().into()),
        )
        .unwrap();
    cfg.alpn_protocols = vec![ALPN.to_vec()];
    let mut sock = std::net::TcpStream::connect(srv.addr).unwrap();
    sock.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let mut conn = quinn::rustls::ClientConnection::new(
        Arc::new(cfg),
        quinn::rustls::pki_types::ServerName::try_from("varsto").unwrap(),
    )
    .unwrap();
    while conn.is_handshaking() {
        conn.complete_io(&mut sock).unwrap();
    }
    let exp = conn
        .export_keying_material([0u8; 32], EXPORTER_LABEL, Some(b""))
        .unwrap();
    let stream = quinn::rustls::StreamOwned::new(conn, sock);
    let tok = token::make(&exp, &a.id, &a.id, "/p2p/info", now());
    let got = p2p::exchange(
        stream,
        srv.addr,
        "/p2p/info",
        &format!("X-Varsto-Auth: {tok}\r\n"),
    );
    assert!(got.is_err(), "the server closed the session with an alert");
    // And over QUIC: the node does not admit or dial its own certificate.
    let ra = responder_for(&a, &[&b]);
    let node = quic::Node::start_v3(
        "127.0.0.1:0".parse().unwrap(),
        a.tls.clone(),
        ra,
        Arc::new(Mutex::new(Some(Arc::new(snapshot(&a))))),
        Arc::default(),
    )
    .unwrap();
    let e = node
        .request_with(node.local_addr, &a.tls.sha256, "/p2p/info", false, &|_| {
            String::new()
        })
        .err()
        .unwrap();
    assert!(e.to_string().contains("own"), "{e}");
    // The reachability self-probe is the one exchange its own certificate
    // may make, in format 3 as in format 2.
    assert!(node.probe_self(node.local_addr));
}

// ----- QUIC in format-3 mode ----------------------------------------------------------

fn quic_node(me: &Dev, r: Arc<Responder>) -> Arc<quic::Node> {
    quic::Node::start_v3(
        "127.0.0.1:0".parse().unwrap(),
        me.tls.clone(),
        r,
        Arc::new(Mutex::new(Some(Arc::new(snapshot(me))))),
        Arc::default(),
    )
    .unwrap()
}

fn quic_body(d: &Dev, node: &quic::Node) -> PeerBody {
    let mut b = d.body(node.local_addr.port());
    b.lan_addrs.clear();
    b.udp_local = vec![node.local_addr];
    b.seq = 1;
    b
}

fn dir_with(me: &Dev, bodies: Vec<PeerBody>) -> PeerDirectory {
    let mut dir = PeerDirectory::new(me.id, me.cert());
    for body in bodies {
        dir.offer(record::Record {
            meta: record::RecordMeta {
                kind: Kind::Peer,
                vault: VAULT,
                scope: [0; 16],
                device: body.device,
                seq: body.seq,
                parts: 1,
                key_id: KeyId::Registry(0),
                body_hash: [0; 32],
                epoch: None,
                recipient: None,
                size: 0,
            },
            body,
        });
    }
    dir
}

#[test]
fn quic_v3_serves_devices_of_the_directory_with_connection_bound_tokens() {
    let (a, b, c) = (Dev::new(1), Dev::new(2), Dev::new(3));
    let ra = a.responder();
    let rb = b.responder();
    let rc = c.responder();
    let na = quic_node(&a, ra.clone());
    let nb = quic_node(&b, rb.clone());
    let nc = quic_node(&c, rc.clone());
    ra.set_directory(dir_with(&a, vec![quic_body(&b, &nb)]));
    na.set_known(ra.directory().infos());
    let dir_b = dir_with(&b, vec![quic_body(&a, &na)]);
    rb.set_directory(dir_b.clone());
    let peers_b = Peers::build_v3(b.client(), &dir_b, &[], Some(nb.clone()));
    let (s, body) = peers_b.ask(&a.device(), "/p2p/info").unwrap();
    assert_eq!(s, 200, "{}", String::from_utf8_lossy(&body));
    // C knows A, but A's directory does not name C: the handshake fails.
    let dir_c = dir_with(&c, vec![quic_body(&a, &na)]);
    let peers_c = Peers::build_v3(c.client(), &dir_c, &[], Some(nc.clone()));
    assert!(!matches!(
        peers_c.ask(&a.device(), "/p2p/info"),
        Some((200, _))
    ));
    // A token of the right device made for another connection is refused.
    let got = nb
        .request_with(na.local_addr, &a.tls.sha256, "/p2p/info", false, &|_| {
            token::make(&[3u8; 32], &b.id, &a.id, "/p2p/info", now())
        })
        .unwrap();
    assert_eq!(got.0, 403);
}

#[test]
fn a_relay_checks_the_askers_token_and_asks_with_its_own() {
    let (a, b, r) = (Dev::new(1), Dev::new(2), Dev::new(3));
    let (ra, rb, rr) = (a.responder(), b.responder(), r.responder());
    let (na, nb, nr) = (
        quic_node(&a, ra.clone()),
        quic_node(&b, rb.clone()),
        quic_node(&r, rr.clone()),
    );
    let (ba, bb, br) = (quic_body(&a, &na), quic_body(&b, &nb), quic_body(&r, &nr));
    ra.set_directory(dir_with(&a, vec![bb.clone(), br.clone()]));
    rb.set_directory(dir_with(&b, vec![ba.clone(), br.clone()]));
    rr.set_directory(dir_with(&r, vec![ba.clone(), bb.clone()]));
    for (n, resp) in [(&na, &ra), (&nb, &rb), (&nr, &rr)] {
        n.set_known(resp.directory().infos());
    }
    na.register_with(&r.device(), &[nr.local_addr], &r.tls.sha256)
        .unwrap();
    assert_eq!(nr.registrants(), vec![a.device()]);
    // B asks A through R: its token is for R and this connection.
    let via = format!("/p2p/via/{}/p2p/info", a.device());
    let ask = |tok: &dyn Fn(&[u8; 32]) -> String| {
        nb.request_with(nr.local_addr, &r.tls.sha256, &via, false, tok)
            .unwrap()
            .0
    };
    let client_b = b.client();
    assert_eq!(ask(&|e| client_b.token(e, &r.device(), &via)), 200);
    // A token naming A (the final responder) is not one for the relay.
    assert_eq!(ask(&|e| client_b.token(e, &a.device(), &via)), 403);
    // Through the peer table: A has no address of its own, only R.
    let mut a_hidden = ba.clone();
    a_hidden.udp_local.clear();
    a_hidden.relay_via = vec![r.id];
    let peers_b = Peers::build_v3(
        client_b.clone(),
        &dir_with(&b, vec![a_hidden, br.clone()]),
        &[],
        Some(nb.clone()),
    );
    let (s, _) = peers_b.ask(&a.device(), "/p2p/info").unwrap();
    assert_eq!(s, 200);
}

/// The status of `dev` in `peers`.
fn status_for(peers: &Peers, dev: &Dev) -> p2p::PeerStatus {
    peers
        .status()
        .into_iter()
        .find(|s| s.device == dev.device())
        .unwrap()
}

#[test]
fn a_relayed_peer_goes_direct_once_its_address_answers_without_a_restart() {
    let (a, b, r) = (Dev::new(1), Dev::new(2), Dev::new(3));
    let (ra, rb, rr) = (a.responder(), b.responder(), r.responder());
    let (na, nb, nr) = (
        quic_node(&a, ra.clone()),
        quic_node(&b, rb.clone()),
        quic_node(&r, rr.clone()),
    );
    let (ba, bb, br) = (quic_body(&a, &na), quic_body(&b, &nb), quic_body(&r, &nr));
    ra.set_directory(dir_with(&a, vec![bb.clone(), br.clone()]));
    rb.set_directory(dir_with(&b, vec![ba.clone(), br.clone()]));
    rr.set_directory(dir_with(&r, vec![ba.clone(), bb.clone()]));
    for (n, resp) in [(&na, &ra), (&nb, &rb), (&nr, &rr)] {
        n.set_known(resp.directory().infos());
    }
    na.register_with(&r.device(), &[nr.local_addr], &r.tls.sha256)
        .unwrap();
    // A's record names a TCP address that does not answer yet (its
    // listener is not up: a closed port) and R as its relay.
    let closed = || {
        std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
    };
    let direct = closed();
    let a_body = |port: u16, seq: u64| {
        let mut body = ba.clone();
        body.udp_local.clear();
        // Then a TEST-NET address that never answers: its timeout ends
        // after the relay won, while the relay is in use already.
        body.lan_addrs = vec!["127.0.0.1".parse().unwrap(), "192.0.2.1".parse().unwrap()];
        body.port = port;
        body.relay_via = vec![r.id];
        body.seq = seq;
        body
    };
    let client_b = b.client();
    let table = |port: u16, seq: u64| {
        Peers::build_v3(
            client_b.clone(),
            &dir_with(&b, vec![a_body(port, seq), br.clone()]),
            &[],
            Some(nb.clone()),
        )
        .with_upgrade_every(Duration::from_millis(200))
    };
    let first = table(direct.port(), 1);
    assert_eq!(first.ask(&a.device(), "/p2p/info").unwrap().0, 200);
    assert!(status_for(&first, &a).path.starts_with("relayed via"));
    // Why the direct routes lost is kept beside the relay, in the status
    // and in its JSON (`/api/p2p`, `varsto p2p status`): the refused one
    // and the one that ran out of time after the relay had won.
    let (tcp, dead) = (
        format!("tcp {direct}: "),
        format!("tcp 192.0.2.1:{}: ", direct.port()),
    );
    let t = std::time::Instant::now();
    let mut st = status_for(&first, &a);
    while !(st.tried.iter().any(|x| x.starts_with(&tcp))
        && st.tried.iter().any(|x| x.starts_with(&dead)))
        && t.elapsed() < Duration::from_secs(15)
    {
        std::thread::sleep(Duration::from_millis(50));
        st = status_for(&first, &a);
    }
    assert!(st.path.starts_with("relayed via"), "{st:?}");
    let text = st.path_text();
    assert!(
        text.starts_with(&format!("{} (direct: ", st.path))
            && text.contains(&tcp)
            && text.contains(&dead),
        "{text}"
    );
    let json = serde_json::to_value(&st).unwrap();
    for want in [&tcp, &dead] {
        assert!(
            json["tried"]
                .as_array()
                .is_some_and(|t| t.iter().any(|x| x.as_str().unwrap().starts_with(want))),
            "{json}"
        );
    }
    // A newer record with the same addresses (it republished its heads)
    // keeps the relay; one with other addresses drops it, so the next
    // request races the new addresses first.
    let moved = table(closed().port(), 2);
    moved.inherit(&first);
    assert_eq!(status_for(&moved, &a).path, "untried");
    let later = table(direct.port(), 2);
    later.inherit(&first);
    assert!(status_for(&later, &a).path.starts_with("relayed via"));
    // A's listener comes up. Requests keep going over the relay meanwhile;
    // the direct route is tried again in the background and taken over.
    let tmp = tempfile::tempdir().unwrap();
    let _srv = object_server(&a, ra.clone(), direct, tmp.path());
    let t = std::time::Instant::now();
    let mut st = status_for(&later, &a);
    while st.path != "direct-lan" && t.elapsed() < Duration::from_secs(20) {
        assert_eq!(later.ask(&a.device(), "/p2p/info").unwrap().0, 200);
        std::thread::sleep(Duration::from_millis(50));
        st = status_for(&later, &a);
    }
    assert_eq!(st.path, "direct-lan", "{st:?}");
    assert_eq!(st.addr, Some(direct));
    assert!(st.tried.is_empty(), "{st:?}");
    assert_eq!(st.path_text(), "direct-lan");
    assert!(later.upgrade_attempts() >= 1);
    // A working direct route is not raced again.
    let n = later.upgrade_attempts();
    for _ in 0..8 {
        assert_eq!(later.ask(&a.device(), "/p2p/info").unwrap().0, 200);
        std::thread::sleep(Duration::from_millis(60));
    }
    assert_eq!(later.upgrade_attempts(), n);
    assert_eq!(status_for(&later, &a).addr, Some(direct));
}

#[test]
fn a_working_direct_route_is_never_raced_again() {
    let (a, b) = (Dev::new(1), Dev::new(2));
    let srv = tls_server(&a, responder_for(&a, &[&b]));
    let peers = Peers::build_v3(
        b.client(),
        &dir_with(&b, vec![record_at(&a, srv.addr.port(), 1)]),
        &[],
        None,
    )
    .with_upgrade_every(Duration::from_millis(1));
    for _ in 0..10 {
        assert_eq!(peers.ask(&a.device(), "/p2p/info").unwrap().0, 200);
        std::thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(peers.upgrade_attempts(), 0);
    let st = status_for(&peers, &a);
    assert_eq!((st.path.as_str(), st.addr), ("direct-lan", Some(srv.addr)));
    assert!(st.tried.is_empty());
}

#[test]
fn an_address_that_leads_back_to_this_device_is_itself_not_a_refusal() {
    let (a, b, c) = (Dev::new(1), Dev::new(2), Dev::new(3));
    // The verifier: our own certificate where B's is pinned is
    // `SelfAddress`; a stranger's is the usual rejection, which counts as
    // a refusal as before; the self-probe pins our own on purpose.
    let prov = quic::provider();
    let pinned = |expected: &Dev| quic::PinnedServer {
        expected: expected.tls.sha256.clone(),
        own: a.tls.sha256.clone(),
        algs: prov.signature_verification_algorithms,
    };
    let own = pinned(&b).check(&a.tls.sha256).unwrap_err().to_string();
    assert!(quic::is_self_address(&own), "{own}");
    assert!(!p2p::refused_us(&own), "{own}");
    let stranger = pinned(&b).check(&c.tls.sha256).unwrap_err().to_string();
    assert!(
        stranger.contains("ApplicationVerificationFailure") && !quic::is_self_address(&stranger),
        "{stranger}"
    );
    assert!(p2p::refused_us(&stranger));
    assert!(pinned(&b).check(&b.tls.sha256).is_ok());
    assert!(pinned(&a).check(&a.tls.sha256).is_ok());
    // Over the wire: B's record names addresses where A itself listens (a
    // router that sends its public port back in), over TCP and QUIC.
    let ra = responder_for(&a, &[&b]);
    let srv_a = tls_server(&a, ra.clone());
    let na = quic_node(&a, ra);
    let mut body = record_at(&b, srv_a.addr.port(), 1);
    body.udp_local = vec![na.local_addr];
    let peers = Peers::build_v3(a.client(), &dir_with(&a, vec![body]), &[], Some(na.clone()));
    assert!(peers.ask(&b.device(), "/p2p/info").is_none());
    assert!(peers.is_self_addr(srv_a.addr));
    assert!(peers.is_self_addr(na.local_addr));
    let st = status_for(&peers, &b);
    assert_eq!(st.path, "unreachable", "not a refusal: {st:?}");
    assert!(
        st.tried
            .iter()
            .any(|t| t.contains("that address is this device itself")),
        "{st:?}"
    );
    // A stranger's certificate at B's address fails as before: a refusal
    // ("connecting" while B never answered), and the address is kept.
    let srv_c = tls_server(&c, responder_for(&c, &[&a]));
    let peers = Peers::build_v3(
        a.client(),
        &dir_with(&a, vec![record_at(&b, srv_c.addr.port(), 1)]),
        &[],
        None,
    );
    assert!(peers.ask(&b.device(), "/p2p/info").is_none());
    assert!(!peers.is_self_addr(srv_c.addr));
    assert_eq!(status_for(&peers, &b).path, "connecting");
}

#[test]
fn a_beacon_only_adds_an_address_to_a_device_with_a_record() {
    let (a, b, c) = (Dev::new(1), Dev::new(2), Dev::new(3));
    let dir = dir_with(&a, vec![b.body(4000)]);
    let lan = vec![
        p2p::PeerAddr {
            device: b.device(),
            addr: "192.168.1.20:4000".parse().unwrap(),
            name: String::new(),
        },
        p2p::PeerAddr {
            device: c.device(),
            addr: "192.168.1.30:4000".parse().unwrap(),
            name: String::new(),
        },
    ];
    let peers = Peers::build_v3(a.client(), &dir, &lan, None);
    assert_eq!(peers.peers.len(), 1, "no record, no peer");
    assert_eq!(peers.peers[0].tcp[0], lan[0].addr);
    assert_eq!(peers.peers[0].cert_sha256, b.tls.sha256);
}

// ----- signed beacons ------------------------------------------------------------------

#[test]
fn forged_foreign_stale_or_replayed_beacons_are_ignored() {
    use beacon::{encode, BeaconBook, Ignored};
    let (a, b, c) = (Dev::new(1), Dev::new(2), Dev::new(3));
    let tag = "aabbccddeeff00112233aabb";
    // The vault key of epoch 2 and what the beacon key is derived from it.
    let k3 = SecretKey::random();
    let bk = beacon::beacon_key(&k3);
    let key = (2u32, bk.clone());
    let known = |d: &Id16| *d == b.id;
    let ip = "192.168.1.20".parse().unwrap();
    let mut book = BeaconBook::default();
    let m5 = encode(tag, &b.id, 4000, 5, 2, &bk);
    let got = book.accept(&m5, ip, tag, &a.id, &key, &known).unwrap();
    assert_eq!(got.device, b.device());
    assert_eq!(got.addr, "192.168.1.20:4000".parse().unwrap());
    assert_eq!(
        book.accept(&m5, ip, tag, &a.id, &key, &known),
        Err(Ignored::Replayed)
    );
    let m4 = encode(tag, &b.id, 4000, 4, 2, &bk);
    assert_eq!(
        book.accept(&m4, ip, tag, &a.id, &key, &known),
        Err(Ignored::Replayed)
    );
    let m6 = encode(tag, &b.id, 4000, 6, 2, &bk);
    assert!(book.accept(&m6, ip, tag, &a.id, &key, &known).is_ok());
    // The beacon of format 3 (a signature), a changed port, a MAC under
    // another key, a wrong epoch (even with the right key for it), C unknown.
    let old = format!(
        "VARSTO3 {tag} {} 4000 9 {}",
        hex::encode(b.id),
        "ab".repeat(64)
    );
    assert_eq!(
        book.accept(&old, ip, tag, &a.id, &key, &known),
        Err(Ignored::Malformed)
    );
    let moved = encode(tag, &b.id, 4000, 9, 2, &bk).replace(" 4000 ", " 4001 ");
    assert_eq!(
        book.accept(&moved, ip, tag, &a.id, &key, &known),
        Err(Ignored::BadMac)
    );
    let other_key = beacon::beacon_key(&SecretKey::random());
    let forged = encode(tag, &b.id, 4000, 10, 2, &other_key);
    assert_eq!(
        book.accept(&forged, ip, tag, &a.id, &key, &known),
        Err(Ignored::BadMac)
    );
    let epoch1 = encode(tag, &b.id, 4000, 10, 1, &bk);
    assert_eq!(
        book.accept(&epoch1, ip, tag, &a.id, &key, &known),
        Err(Ignored::WrongEpoch),
        "an older epoch is ignored: a removed device holds nothing newer"
    );
    // The epoch is inside the MAC: relabelling a beacon of another epoch
    // as this one does not verify.
    let relabelled = encode(tag, &b.id, 4000, 10, 1, &bk).replace(" 1 ", " 2 ");
    assert_eq!(
        book.accept(&relabelled, ip, tag, &a.id, &key, &known),
        Err(Ignored::BadMac)
    );
    let ahead = encode(tag, &b.id, 4000, 10, 3, &bk);
    assert_eq!(
        book.accept(&ahead, ip, tag, &a.id, &key, &known),
        Err(Ignored::WrongEpoch)
    );
    let unknown = encode(tag, &c.id, 4000, 1, 2, &bk);
    assert_eq!(
        book.accept(&unknown, ip, tag, &a.id, &key, &known),
        Err(Ignored::UnknownDevice)
    );
    let other_vault = encode("0011", &b.id, 4000, 11, 2, &bk);
    assert_eq!(
        book.accept(&other_vault, ip, tag, &a.id, &key, &known),
        Err(Ignored::OtherVault)
    );
    let own = encode(tag, &a.id, 4000, 1, 2, &bk);
    assert_eq!(
        book.accept(&own, ip, tag, &a.id, &key, &known),
        Err(Ignored::Own)
    );
    // A forged beacon did not raise the seq: the real next one counts.
    let m7 = encode(tag, &b.id, 4000, 7, 2, &bk);
    assert!(book.accept(&m7, ip, tag, &a.id, &key, &known).is_ok());
    assert!(m7.len() < 300, "fits a small datagram: {}", m7.len());
}

// ----- head exchange and batch fetch ---------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct TestBatch {
    n: u64,
}

impl RecordBody for TestBatch {}

/// Batches by (device, seq), encoded.
#[derive(Default)]
struct Ledger {
    batches: Mutex<BTreeMap<(Id16, u64), Vec<u8>>>,
}

impl Ledger {
    fn add(&self, dev: &Dev, keys: &Keys, seq: u64) -> [u8; 32] {
        let signer = record::DeviceSigner {
            device: dev.id,
            key: &dev.sk,
        };
        let w = RecordWriter {
            vault: VAULT,
            signer: &signer,
            keys,
        };
        let sealed = w
            .seal(
                &StreamRef::new(Kind::Batch, [0; 16], dev.id),
                seq,
                seq,
                &KeyId::Ledger(0),
                &TestBatch { n: seq },
            )
            .unwrap();
        let (_, bytes) = sealed.parts[0].clone();
        self.batches.lock().unwrap().insert((dev.id, seq), bytes);
        sealed.published.body_hash
    }
}

impl BatchSource for Ledger {
    fn heads(&self) -> Vec<HeadRef> {
        let m = self.batches.lock().unwrap();
        let mut out: BTreeMap<Id16, HeadRef> = BTreeMap::new();
        for ((d, seq), bytes) in m.iter() {
            let env = record::SignedRecord::decode(bytes).unwrap();
            out.insert(
                *d,
                HeadRef {
                    device: *d,
                    seq: *seq,
                    hash: env.body_hash,
                },
            );
        }
        out.into_values().collect()
    }
    fn batch(&self, device: &Id16, seq: u64) -> Option<Vec<u8>> {
        self.batches.lock().unwrap().get(&(*device, seq)).cloned()
    }
}

/// A sink that keeps what it is given, in order.
#[derive(Default)]
struct Sink {
    heads: BTreeMap<Id16, u64>,
    got: Vec<String>,
}

impl heads::BatchSink for Sink {
    fn head(&self, device: &Id16) -> u64 {
        self.heads.get(device).copied().unwrap_or(0)
    }
    fn ingest(&mut self, name: &str, _record: &[u8]) -> anyhow::Result<()> {
        let n = record::RecordName::parse_as(Kind::Batch, name).unwrap();
        self.heads.insert(n.device.unwrap(), n.seq);
        self.got.push(name.to_string());
        Ok(())
    }
}

/// A (serving, with batches of A up to 3) and B (asking), over TLS on TCP.
struct HeadsSetup {
    a: Dev,
    b: Dev,
    keys: Keys,
    ledger: Arc<Ledger>,
    ra: Arc<Responder>,
    _srv: TcpServer,
    peers_b: Arc<Peers>,
    trust: Trust,
}

fn heads_setup() -> HeadsSetup {
    let (a, b) = (Dev::new(1), Dev::new(2));
    let keys = keys();
    let ledger = Arc::new(Ledger::default());
    for seq in 1..=3 {
        ledger.add(&a, &keys, seq);
    }
    let ra = responder_for(&a, &[&b]);
    ra.set_batches(ledger.clone());
    let srv = tls_server(&a, ra.clone());
    let mut body_a = a.body(srv.addr.port());
    body_a.seq = 1;
    let dir_b = dir_with(&b, vec![body_a]);
    let peers_b = Arc::new(Peers::build_v3(b.client(), &dir_b, &[], None));
    let trust = trust_of(&[&a, &b]);
    HeadsSetup {
        a,
        b,
        keys,
        ledger,
        ra,
        _srv: srv,
        peers_b,
        trust,
    }
}

#[test]
fn head_exchange_proves_a_withheld_batch_and_the_peer_hands_it_over() {
    let s = heads_setup();
    let key_of = |d: &Id16| s.trust.keys.get(d).cloned();
    let acceptor = Acceptor {
        vault: VAULT,
        keys: &s.keys,
        trust: &s.trust,
    };
    // B holds A's batch 1 only (every storage withholds 2 and 3).
    let b1 = record::SignedRecord::decode(&s.ledger.batch(&s.a.id, 1).unwrap()).unwrap();
    let mine = vec![HeadRef {
        device: s.a.id,
        seq: 1,
        hash: b1.body_hash,
    }];
    let mut watch = Watch::default();
    let mut sink = Sink::default();
    sink.heads.insert(s.a.id, 1);
    let r = heads::catch_up::<TestBatch>(
        &s.peers_b, &mine, &VAULT, &acceptor, &key_of, &mut watch, &mut sink, 100,
    );
    assert_eq!(r.proofs, 1, "{r:?}");
    assert_eq!(r.fetched, 2, "{r:?}");
    assert_eq!(r.refused, 0);
    assert_eq!(sink.heads[&s.a.id], 3);
    assert_eq!(
        sink.got,
        vec![heads::batch_name(&s.a.id, 2), heads::batch_name(&s.a.id, 3)]
    );
    let p = watch.get(&s.a.id).unwrap();
    assert_eq!((p.seq, p.source.as_str()), (3, "envelope"));
    assert_eq!(p.peer, hex::encode(s.a.id));
    // A heard B's list on /p2p/heads.
    let heard = s.ra.take_heard();
    assert_eq!(heard.len(), 1);
    assert_eq!(heard[0].from, s.b.device());
    assert_eq!(heard[0].heads[0].seq, 1);
}

#[test]
fn heads_ride_on_changed_and_in_the_peer_record() {
    let s = heads_setup();
    let key_of = |d: &Id16| s.trust.keys.get(d).cloned();
    // /p2p/changed with B's list: the answer proves A's head.
    p2p::take_change_heard();
    let answers = notify_changed(&s.peers_b, &[]);
    assert_eq!(answers.len(), 1);
    assert!(p2p::take_change_heard(), "the change was heard");
    let mut watch = Watch::default();
    let proofs = heads::take_answer(&answers[0].1, &s.a.id, &VAULT, &key_of, &mut watch, 50);
    assert_eq!(proofs.len(), 1);
    assert_eq!(proofs[0].seq, 3);
    assert_eq!(answers[0].1.heads.len(), 1);
    // A proof is the envelope without its body.
    assert!(answers[0].1.proofs[0].len() < 6144);
    // The peer record: A's own head in its signed record proves it too.
    let mut body = s.a.body(1);
    body.heads = s.ledger.heads();
    body.pushed = vec![Pushed {
        storage: [9; 16],
        seq: 3,
    }];
    let mut w2 = Watch::default();
    assert!(w2.note_peer_record(&body, 60));
    assert_eq!(w2.get(&s.a.id).unwrap().source, "peer record");
    assert!(!w2.note_peer_record(&body, 61), "not newer");
    // A body naming only another device's head proves nothing about it.
    let mut other = s.b.body(1);
    other.heads = s.ledger.heads();
    assert!(!Watch::default().note_peer_record(&other, 1));
}

#[test]
fn forged_or_foreign_proofs_and_mismatched_batches_are_refused() {
    let s = heads_setup();
    let key_of = |d: &Id16| s.trust.keys.get(d).cloned();
    let rec = s.ledger.batch(&s.a.id, 3).unwrap();
    let proof = heads::strip_body(&rec).unwrap();
    assert_eq!(heads::verify_proof(&proof, &VAULT, &key_of).unwrap().seq, 3);
    // A raised seq, a changed hash, another vault, an unknown signer.
    let mut env = record::SignedRecord::decode(&proof).unwrap();
    env.seq = 4;
    assert!(heads::verify_proof(&env.encode(), &VAULT, &key_of).is_err());
    let mut env = record::SignedRecord::decode(&proof).unwrap();
    env.body_hash[0] ^= 1;
    assert!(heads::verify_proof(&env.encode(), &VAULT, &key_of).is_err());
    assert!(heads::verify_proof(&proof, &[1; 16], &key_of).is_err());
    assert!(heads::verify_proof(&proof, &VAULT, &|_| None).is_err());
    // A batch the peer hands over must be the one proved, under its name.
    let acceptor = Acceptor {
        vault: VAULT,
        keys: &s.keys,
        trust: &s.trust,
    };
    let h3 = record::SignedRecord::decode(&rec).unwrap().body_hash;
    assert!(
        heads::check_fetched::<TestBatch>(&acceptor, &s.a.id, 3, rec.clone(), Some(&h3)).is_ok()
    );
    let r2 = s.ledger.batch(&s.a.id, 2).unwrap();
    assert!(
        heads::check_fetched::<TestBatch>(&acceptor, &s.a.id, 3, r2.clone(), None).is_err(),
        "another seq than its name"
    );
    assert!(
        heads::check_fetched::<TestBatch>(&acceptor, &s.a.id, 2, r2, Some(&h3)).is_err(),
        "not the batch proved"
    );
    let mut bad = record::SignedRecord::decode(&rec).unwrap();
    let last = bad.body.len() - 1;
    bad.body[last] ^= 1;
    assert!(heads::check_fetched::<TestBatch>(&acceptor, &s.a.id, 3, bad.encode(), None).is_err());
    // Over the wire: the path, and a batch nobody holds.
    let (st, body) = s
        .peers_b
        .ask(&s.a.device(), &heads::ledger_path(&s.a.id, 2))
        .unwrap();
    assert_eq!(st, 200);
    assert_eq!(body, s.ledger.batch(&s.a.id, 2).unwrap());
    let (st, _) = s
        .peers_b
        .ask(&s.a.device(), &heads::ledger_path(&s.a.id, 9))
        .unwrap();
    assert_eq!(st, 404);
}

#[test]
fn head_lists_round_trip_in_paths_and_answers_are_bounded() {
    let list: Vec<HeadRef> = (0..256u64)
        .map(|i| HeadRef {
            device: [i as u8; 16],
            seq: i * 1000,
            hash: [7; 32],
        })
        .collect();
    let p = heads::list_path(heads::CHANGED_PREFIX, &list).unwrap();
    assert!(p.len() <= heads::MAX_PATH);
    assert_eq!(
        heads::list_of_path(&p, heads::CHANGED_PREFIX).unwrap(),
        list
    );
    assert_eq!(
        heads::list_of_path("/p2p/changed", heads::CHANGED_PREFIX),
        Some(Vec::new())
    );
    assert!(heads::list_of_path("/p2p/changed/@@", heads::CHANGED_PREFIX).is_none());
    let mut too_many = list.clone();
    too_many.push(list[0]);
    assert!(heads::list_path(heads::HEADS_PREFIX, &too_many).is_none());
    assert_eq!(
        heads::parse_ledger_path(&heads::ledger_path(&[3; 16], 42)),
        Some(([3; 16], 42))
    );
}

// ----- the rollback warning -----------------------------------------------------------

#[test]
fn rollback_warning_after_two_pulls_only_for_a_storage_the_writer_confirmed() {
    use heads::{Expectation, Proved, RollbackJudge, StorageView};
    let d: Id16 = [1; 16];
    let s1: Id16 = [0xa1; 16];
    let s2: Id16 = [0xa2; 16];
    let names = |id: &Id16| format!("dev{}", id[0]);
    let view = |s: Id16, shown: u64, reachable: bool| StorageView {
        storage: s,
        name: format!("st{:x}", s[0]),
        reachable,
        shown: [(d, shown)].into_iter().collect(),
    };
    let proofs: BTreeMap<String, Proved> = [(
        hex::encode(d),
        Proved {
            seq: 9,
            hash: String::new(),
            peer: hex::encode([2u8; 16]),
            source: "envelope".into(),
            utc: 10,
        },
    )]
    .into_iter()
    .collect();
    // D confirmed batch 8 on S1; S2 it never used.
    let expected = [Expectation {
        storage: s1,
        device: d,
        seq: 8,
    }];
    let mut j = RollbackJudge::default();
    let views = [view(s1, 5, true), view(s2, 1, true)];
    assert!(j
        .after_pull(100, &views, &expected, &proofs, &names, 100)
        .is_empty());
    let w = j.after_pull(200, &views, &expected, &proofs, &names, 200);
    assert_eq!(w.len(), 1, "{w:?}");
    assert_eq!((w[0].storage, w[0].shown, w[0].proved), (s1, 5, 8));
    assert!(w[0].notify);
    assert_eq!(
        w[0].text,
        "storage sta1 may be withholding or rolled back: it shows ledger batches of dev1 up to 5, but device dev2 proved 8"
    );
    // Once a day as a notification, every pull as a warning.
    let w = j.after_pull(300, &views, &expected, &proofs, &names, 300);
    assert!(!w[0].notify);
    // Unreachable: not judged, kept.
    let off = [view(s1, 0, false)];
    assert!(j
        .after_pull(400, &off, &expected, &proofs, &names, 400)
        .is_empty());
    assert_eq!(j.suspects.len(), 1);
    // The storage shows the batch: cleared.
    let fixed = [view(s1, 8, true)];
    assert!(j
        .after_pull(500, &fixed, &expected, &proofs, &names, 500)
        .is_empty());
    assert!(j.suspects.is_empty());
    // A proof newer than the pull does not count yet.
    let mut j = RollbackJudge::default();
    for t in [1, 2, 3] {
        assert!(j
            .after_pull(t, &views, &expected, &proofs, &names, t)
            .is_empty());
    }
    // The writer's record stops listing the storage: cleared.
    let mut j = RollbackJudge::default();
    j.after_pull(100, &views, &expected, &proofs, &names, 100);
    assert_eq!(j.suspects.len(), 1);
    j.after_pull(200, &views, &[], &proofs, &names, 200);
    assert!(j.suspects.is_empty());
}

// ----- rests, revivals and the order blocks are asked in ---------------------------

/// A TLS server of `me` on `addr` serving the objects stored under `root`
/// (as a block cache holds them), until dropped; dropping it waits until
/// the port is free again.
struct ObjectServer {
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Drop for ObjectServer {
    fn drop(&mut self) {
        self.stop.store(true, std::sync::atomic::Ordering::SeqCst);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

fn object_server(
    me: &Dev,
    r: Arc<Responder>,
    addr: SocketAddr,
    root: &std::path::Path,
) -> ObjectServer {
    let server = Server::bind(addr, tls::TcpTls::new(&me.tls, r).unwrap()).unwrap();
    let addr = server.addr;
    let mut snap = snapshot(me);
    snap.local_roots = vec![root.to_path_buf()];
    let snap = Arc::new(Mutex::new(Some(Arc::new(snap))));
    let stop = Arc::new(AtomicBool::new(false));
    let stop2 = stop.clone();
    let thread = std::thread::spawn(move || server.run(snap, stop2));
    ObjectServer {
        addr,
        stop,
        thread: Some(thread),
    }
}

/// `n` objects stored under `root` as a block cache holds them.
fn store_objects(root: &std::path::Path, n: usize) -> Vec<crate::ids::ObjectName> {
    (0..n)
        .map(|i| {
            let bytes: Vec<u8> = (0..2048u32)
                .map(|j| (j as u8) ^ (i as u8) ^ ((i >> 8) as u8))
                .chain((i as u32).to_le_bytes())
                .collect();
            let name = crate::ids::ObjectName::from_bytes(&crate::crypto::hash(&bytes));
            let dir = root.join("chunks").join(&name.as_str()[..2]);
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join(name.as_str()), &bytes).unwrap();
            name
        })
        .collect()
}

/// A record of `d` on loopback at `port`, with `seq`.
fn record_at(d: &Dev, port: u16, seq: u64) -> PeerBody {
    let mut body = d.body(port);
    body.seq = seq;
    body
}

#[test]
fn a_peer_that_was_answering_is_asked_again_a_moment_after_a_failed_request() {
    let (a, b) = (Dev::new(1), Dev::new(2));
    let tmp = tempfile::tempdir().unwrap();
    let names = store_objects(tmp.path(), 4);
    let r = responder_for(&a, &[&b]);
    let srv = object_server(&a, r.clone(), "127.0.0.1:0".parse().unwrap(), tmp.path());
    let addr = srv.addr;
    let peers = Peers::build_v3(
        b.client(),
        &dir_with(&b, vec![record_at(&a, addr.port(), 1)]),
        &[],
        None,
    );
    for n in &names[..2] {
        assert_eq!(peers.get(n).map(|(d, _)| d), Some(a.device()));
    }
    // The peer is away for a moment (it restarts, or the connection is
    // lost): the requests meanwhile fail. (Its kept connections close
    // within a second of the stop.)
    drop(srv);
    std::thread::sleep(Duration::from_millis(1500));
    assert!(peers.get(&names[2]).is_none());
    let _srv = object_server(&a, r, addr, tmp.path());
    // Back again: it is asked at once, not left out for a minute (which
    // gave up every block of a pull asked for in that minute).
    let t = std::time::Instant::now();
    assert_eq!(peers.get(&names[2]).map(|(d, _)| d), Some(a.device()));
    assert_eq!(peers.get(&names[3]).map(|(d, _)| d), Some(a.device()));
    assert!(t.elapsed() < Duration::from_secs(5), "{:?}", t.elapsed());
}

#[test]
fn a_peer_that_restarted_is_tried_again_on_a_new_record_a_sign_of_life_or_an_explicit_sync() {
    let (a, b) = (Dev::new(1), Dev::new(2));
    let tmp = tempfile::tempdir().unwrap();
    let names = store_objects(tmp.path(), 2);
    let r = responder_for(&a, &[&b]);
    // Find a free port, then leave it closed: the peer is restarting.
    let addr = object_server(&a, r.clone(), "127.0.0.1:0".parse().unwrap(), tmp.path()).addr;
    let client = b.client();
    let table = |seq| {
        Peers::build_v3(
            client.clone(),
            &dir_with(&b, vec![record_at(&a, addr.port(), seq)]),
            &[],
            None,
        )
    };
    let before = table(1);
    assert!(before.get(&names[0]).is_none());
    assert!(before.is_resting(&a.device()));
    let _srv = object_server(&a, r, addr, tmp.path());
    // It never answered this table: it keeps resting by itself.
    assert!(before.get(&names[0]).is_none());
    // Its new record (it published one as it started) ends the rest.
    let after = table(2);
    after.inherit(&before);
    assert_eq!(after.get(&names[0]).map(|(d, _)| d), Some(a.device()));
    // The same record does not; an explicit sync (`wake`) or a sign of
    // life (a LAN beacon) does.
    let same = table(1);
    same.inherit(&before);
    assert!(same.is_resting(&a.device()));
    assert_eq!(same.wake(), 1);
    assert_eq!(same.get(&names[1]).map(|(d, _)| d), Some(a.device()));
    let heard = table(1);
    heard.inherit(&before);
    assert!(heard.heard_from(&a.device()));
    assert!(!heard.is_resting(&a.device()));
    assert!(
        !heard.heard_from(&a.device()),
        "not resting: nothing to end"
    );
}

/// A port that accepts connections and never answers (a device that is
/// gone, its address taken by something that does not speak TLS).
struct BlackHole {
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
}

impl Drop for BlackHole {
    fn drop(&mut self) {
        self.stop.store(true, std::sync::atomic::Ordering::SeqCst);
    }
}

fn black_hole() -> BlackHole {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    l.set_nonblocking(true).unwrap();
    let addr = l.local_addr().unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let stop2 = stop.clone();
    std::thread::spawn(move || {
        let mut held = Vec::new();
        while !stop2.load(std::sync::atomic::Ordering::SeqCst) {
            if let Ok((s, _)) = l.accept() {
                held.push(s);
            }
            std::thread::sleep(Duration::from_millis(5));
        }
    });
    BlackHole { addr, stop }
}

#[test]
fn peers_that_are_gone_cost_one_timeout_together_and_rest_longer_each_time() {
    let b = Dev::new(2);
    let a = Dev::new(1);
    let tmp = tempfile::tempdir().unwrap();
    let names = store_objects(tmp.path(), 1);
    let gone: Vec<Dev> = (10..16).map(Dev::new).collect();
    let holes: Vec<BlackHole> = gone.iter().map(|_| black_hole()).collect();
    let srv = object_server(
        &a,
        responder_for(&a, &[&b]),
        "127.0.0.1:0".parse().unwrap(),
        tmp.path(),
    );
    let mut bodies: Vec<PeerBody> = gone
        .iter()
        .zip(&holes)
        .map(|(d, h)| record_at(d, h.addr.port(), 1))
        .collect();
    bodies.push(record_at(&a, srv.addr.port(), 1));
    let peers = Arc::new(Peers::build_v3(
        b.client(),
        &dir_with(&b, bodies),
        &[],
        None,
    ));
    // Each of the six costs a handshake timeout (3 s); in turn that was
    // 18 s before the live one was even asked.
    let t = std::time::Instant::now();
    let answered = peers.ask_each("/p2p/info");
    assert!(t.elapsed() < Duration::from_secs(8), "{:?}", t.elapsed());
    assert_eq!(
        answered
            .iter()
            .map(|(d, s, _)| (d.clone(), *s))
            .collect::<Vec<_>>(),
        vec![(a.device(), 200)]
    );
    // They rest now, the live one first in line; nothing waits on them.
    for d in &gone {
        assert!(peers.is_resting(&d.device()));
    }
    let t = std::time::Instant::now();
    assert_eq!(peers.get(&names[0]).map(|(d, _)| d), Some(a.device()));
    assert_eq!(peers.ask_each("/p2p/info").len(), 1);
    assert!(t.elapsed() < Duration::from_secs(1), "{:?}", t.elapsed());
    // An explicit sync tries a peer that never answered once or twice
    // more, then no longer: it stays resting.
    for _ in 0..crate::p2p::tests_revive_wait_failures() {
        assert_eq!(peers.wake(), gone.len());
        peers.ask_each("/p2p/info");
    }
    assert_eq!(peers.wake(), 0);
}

#[test]
fn a_peer_that_lacked_the_blocks_is_asked_again_once_it_holds_them_and_holders_share() {
    // A, the writer, holds everything; C, another reader, nothing yet.
    let (a, b, c) = (Dev::new(1), Dev::new(2), Dev::new(3));
    let (ta, tc) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let names = store_objects(ta.path(), 64);
    let any: SocketAddr = "127.0.0.1:0".parse().unwrap();
    let sa = object_server(&a, responder_for(&a, &[&b]), any, ta.path());
    let sc = object_server(&c, responder_for(&c, &[&b]), any, tc.path());
    let peers = Arc::new(Peers::build_v3(
        b.client(),
        &dir_with(
            &b,
            vec![
                record_at(&a, sa.addr.port(), 1),
                record_at(&c, sc.addr.port(), 1),
            ],
        ),
        &[],
        None,
    ));
    // Both are reached (the head exchange does that before a pull).
    assert_eq!(peers.ask_each("/p2p/info").len(), 2);
    for n in &names[..4] {
        assert_eq!(peers.get(n).map(|(d, _)| d), Some(a.device()));
    }
    // C pulls the folder meanwhile and holds the blocks now.
    for n in &names {
        let rel = format!("chunks/{}/{}", &n.as_str()[..2], n.as_str());
        std::fs::create_dir_all(tc.path().join(&rel).parent().unwrap()).unwrap();
        std::fs::copy(ta.path().join(&rel), tc.path().join(&rel)).unwrap();
    }
    // Within a few seconds it is asked again, and has them.
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    let mut i = 4;
    let mut from_c = 0;
    while from_c == 0 && std::time::Instant::now() < deadline {
        let (d, _) = peers.get(&names[i % names.len()]).unwrap();
        if d == c.device() {
            from_c += 1;
        }
        i += 1;
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(from_c > 0, "C was never asked again");
    // With requests side by side, both holders take a share.
    let counts = Mutex::new((0usize, 0usize));
    std::thread::scope(|s| {
        for t in 0..8 {
            let (peers, names, counts, a) = (&peers, &names, &counts, &a);
            s.spawn(move || {
                for k in 0..16 {
                    let (d, _) = peers.get(&names[(t * 16 + k) % names.len()]).unwrap();
                    let mut c = counts.lock().unwrap();
                    if d == a.device() {
                        c.0 += 1;
                    } else {
                        c.1 += 1;
                    }
                }
            });
        }
    });
    let (from_a, from_c) = *counts.lock().unwrap();
    assert!(from_a > 0 && from_c > 0, "A {from_a}, C {from_c}");
}

// ----- post-quantum key exchange, session binding (spec section 90) ------------------

/// A TLS 1.3 client config like the device's, but with the stock ring
/// provider (X25519, P-256, P-384 only): what a client without the private
/// hybrid group looks like.
fn stock_client_config(d: &Dev, expected: &str) -> Arc<quinn::rustls::ClientConfig> {
    let prov = Arc::new(quinn::rustls::crypto::ring::default_provider());
    let mut cfg = quinn::rustls::ClientConfig::builder_with_provider(prov.clone())
        .with_protocol_versions(&[&quinn::rustls::version::TLS13])
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(quic::PinnedServer {
            expected: expected.to_string(),
            own: d.tls.sha256.clone(),
            algs: prov.signature_verification_algorithms,
        }))
        .with_client_auth_cert(
            vec![quinn::rustls::pki_types::CertificateDer::from(
                d.tls.cert.clone(),
            )],
            quinn::rustls::pki_types::PrivateKeyDer::Pkcs8(d.tls.key.clone().into()),
        )
        .unwrap();
    cfg.alpn_protocols = vec![ALPN.to_vec()];
    Arc::new(cfg)
}

#[test]
fn a_classical_only_handshake_is_refused_over_tcp_quic_and_towards_stock_servers() {
    let (a, b) = (Dev::new(1), Dev::new(2));
    let ra = responder_for(&a, &[&b]);
    // TCP: a stock client of a directory device gets no session.
    let srv = tls_server(&a, ra.clone());
    let mut sock = std::net::TcpStream::connect(srv.addr).unwrap();
    sock.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let mut conn = quinn::rustls::ClientConnection::new(
        stock_client_config(&b, &a.tls.sha256),
        quinn::rustls::pki_types::ServerName::try_from("varsto").unwrap(),
    )
    .unwrap();
    let mut failed = false;
    while conn.is_handshaking() {
        if conn.complete_io(&mut sock).is_err() {
            failed = true;
            break;
        }
    }
    assert!(failed, "the handshake without the hybrid group fails");
    // QUIC: the same.
    let node = quic_node(&a, ra.clone());
    node.set_known(ra.directory().infos());
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let _in_rt = rt.enter();
    let ep = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    let cfg = quinn::ClientConfig::new(Arc::new(
        quinn::crypto::rustls::QuicClientConfig::try_from(stock_client_config(&b, &a.tls.sha256))
            .unwrap(),
    ));
    let got = rt.block_on(async {
        let c = ep.connect_with(cfg, node.local_addr, "varsto").unwrap();
        tokio::time::timeout(Duration::from_secs(5), c).await
    });
    assert!(
        !matches!(got, Ok(Ok(_))),
        "no QUIC session without the group"
    );
    // Towards a stock server: our client does not fall back to a classical
    // group either (a thread plays a server that has only the ring groups).
    let stock = quinn::rustls::ServerConfig::builder_with_provider(Arc::new(
        quinn::rustls::crypto::ring::default_provider(),
    ))
    .with_protocol_versions(&[&quinn::rustls::version::TLS13])
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(
        vec![quinn::rustls::pki_types::CertificateDer::from(
            a.tls.cert.clone(),
        )],
        quinn::rustls::pki_types::PrivateKeyDer::Pkcs8(a.tls.key.clone().into()),
    )
    .unwrap();
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    let stock = Arc::new(stock);
    let th = std::thread::spawn(move || {
        let (mut s, _) = l.accept().unwrap();
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let mut c = quinn::rustls::ServerConnection::new(stock).unwrap();
        while c.is_handshaking() {
            if c.complete_io(&mut s).is_err() {
                return false;
            }
        }
        true
    });
    let got = tls::connect(
        &b.tls,
        &b.binder(),
        &a.id,
        addr,
        &a.tls.sha256,
        Duration::from_secs(3),
    );
    assert!(got.is_err(), "no classical fallback towards a stock server");
    assert!(
        !th.join().unwrap(),
        "the stock server saw the handshake fail"
    );
}

/// A handshaken session of `d` to the TLS server at `addr`, with no binding
/// sent: what a client does that holds the certificate key and nothing else.
fn unbound_session(
    d: &Dev,
    addr: SocketAddr,
    expected: &str,
) -> (
    quinn::rustls::StreamOwned<quinn::rustls::ClientConnection, std::net::TcpStream>,
    [u8; 32],
    [u8; 32],
) {
    let cfg = tls::client_config(&d.tls, expected).unwrap();
    let mut sock = std::net::TcpStream::connect(addr).unwrap();
    sock.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let mut conn = quinn::rustls::ClientConnection::new(
        cfg,
        quinn::rustls::pki_types::ServerName::try_from("varsto").unwrap(),
    )
    .unwrap();
    while conn.is_handshaking() {
        conn.complete_io(&mut sock).unwrap();
    }
    let token_exp = conn
        .export_keying_material([0u8; 32], EXPORTER_LABEL, Some(b""))
        .unwrap();
    let bind_exp = conn
        .export_keying_material([0u8; 32], bind::BIND_EXPORTER_LABEL, Some(b""))
        .unwrap();
    (
        quinn::rustls::StreamOwned::new(conn, sock),
        token_exp,
        bind_exp,
    )
}

fn session_of(d: &Dev, server: &Dev, exporter: [u8; 32]) -> bind::Session {
    bind::Session {
        exporter,
        client_cert: d.cert(),
        server_cert: server.cert(),
        client_device: d.id,
        server_device: server.id,
    }
}

#[test]
fn a_peer_holding_only_the_certificate_key_is_served_nothing() {
    let (a, b) = (Dev::new(1), Dev::new(2));
    let srv = tls_server(&a, responder_for(&a, &[&b]));
    let path = "/p2p/info";
    let t = Duration::from_secs(3);
    // The thief has B's certificate and key, and a K6 of its own.
    let thief = Binder::new(b.id, SigningKey::generate(), all_test_keys()).unwrap();
    let e = tls::connect(&b.tls, &thief, &a.id, srv.addr, &a.tls.sha256, t)
        .map(|_| ())
        .expect_err("a session bound with the wrong K6 is refused");
    assert!(format!("{e:#}").contains("binding"), "{e:#}");
    // Skipping the binding: a valid token for this very connection still
    // gets nothing, and not a byte of the snapshot.
    let (s, token_exp, _) = unbound_session(&b, srv.addr, &a.tls.sha256);
    let tok = token::make(&token_exp, &b.id, &a.id, path, now());
    let (status, body, _) =
        p2p::exchange(s, srv.addr, path, &format!("X-Varsto-Auth: {tok}\r\n")).unwrap();
    assert_eq!(status, 403);
    assert!(
        String::from_utf8_lossy(&body).contains("not bound"),
        "{}",
        String::from_utf8_lossy(&body)
    );
    // The same thief towards a server holding A's certificate key only
    // (no K6 of A): the honest client B refuses to send a token to it.
    let fake_a = Responder::new(
        a.device(),
        &a.tls.sha256,
        Binder::new(a.id, SigningKey::generate(), all_test_keys()).unwrap(),
    );
    let dir = responder_for(&a, &[&b]).directory();
    fake_a.set_directory(PeerDirectory::clone(&dir));
    let fake = tls_server(&a, fake_a);
    let e = b
        .client()
        .tcp_get(fake.addr, &a.tls.sha256, &a.device(), path, t)
        .map(|_| ())
        .expect_err("an impostor server without A's K6 gets no request");
    assert!(format!("{e:#}").contains("binding"), "{e:#}");
    // A K6 without the post-quantum half cannot bind at all: neither as a
    // signer nor as a trusted key.
    let legacy = SigningKey::from_bytes(&[7u8; 32]).unwrap();
    assert!(Binder::new(
        b.id,
        SigningKey::from_bytes(&[7u8; 32]).unwrap(),
        BTreeMap::new()
    )
    .is_err());
    let session = session_of(&b, &a, [1u8; 32]);
    let classical = BTreeMap::from([(b.id, legacy.public())]);
    let binder = Binder::new(a.id, SigningKey::generate(), classical).unwrap();
    let ed_only = legacy.sign_ed25519(b"x").to_vec();
    assert!(binder
        .verify(bind::Role::Client, &session, &b.id, &ed_only)
        .is_err());
    assert!(binder
        .verify(bind::Role::Client, &session, &b.id, &legacy.sign(b"x"))
        .is_err());
}

#[test]
fn a_binding_replayed_on_another_connection_or_role_is_refused() {
    let (a, b) = (Dev::new(1), Dev::new(2));
    let srv = tls_server(&a, responder_for(&a, &[&b]));
    let (s1, _, bind1) = unbound_session(&b, srv.addr, &a.tls.sha256);
    let (s2, _, bind2) = unbound_session(&b, srv.addr, &a.tls.sha256);
    assert_ne!(bind1, bind2);
    let binder = b.binder();
    let header = |role, exp| hex::encode(binder.sign(role, &session_of(&b, &a, exp)));
    let ask = |s, h: String| {
        let (status, body, _) = p2p::exchange(
            s,
            srv.addr,
            bind::BIND_PATH,
            &format!("{}: {h}\r\n", bind::BIND_HEADER),
        )
        .unwrap();
        (status, String::from_utf8_lossy(&body).to_string())
    };
    // Connection 1's binding on connection 2: refused.
    let good1 = header(bind::Role::Client, bind1);
    let (status, why) = ask(s2, good1.clone());
    assert_eq!(status, 403, "{why}");
    // The server-role signature (what the server would send) on the
    // client's side of connection 1: refused.
    let (status, _) = ask(s1, header(bind::Role::Server, bind1));
    assert_eq!(status, 403);
    // A fresh connection accepts its own binding once, and not twice.
    let (mut s3, _, bind3) = unbound_session(&b, srv.addr, &a.tls.sha256);
    let h = header(bind::Role::Client, bind3);
    let (s, bd, kept) = p2p::exchange(
        &mut s3,
        srv.addr,
        bind::BIND_PATH,
        &format!("{}: {h}\r\n", bind::BIND_HEADER),
    )
    .unwrap();
    assert_eq!(s, 200);
    assert_eq!(bd.len(), 64 + 4627, "the server's hybrid signature");
    assert!(kept.is_some());
    let (status, _, _) = p2p::exchange(
        &mut s3,
        srv.addr,
        bind::BIND_PATH,
        &format!("{}: {h}\r\n", bind::BIND_HEADER),
    )
    .unwrap();
    assert_eq!(status, 403, "bound already");
    // Every field of the session matters: another certificate hash or
    // another peer id in the signed message does not verify.
    let sess = session_of(&b, &a, bind3);
    let sig = binder.sign(bind::Role::Client, &sess);
    let verifier = a.binder();
    verifier
        .verify(bind::Role::Client, &sess, &b.id, &sig)
        .unwrap();
    for bad in [
        bind::Session {
            client_cert: [1; 32],
            ..sess
        },
        bind::Session {
            server_cert: [1; 32],
            ..sess
        },
        bind::Session {
            exporter: [1; 32],
            ..sess
        },
        bind::Session {
            server_device: [9; 16],
            ..sess
        },
        bind::Session {
            client_device: [9; 16],
            ..sess
        },
    ] {
        assert!(verifier
            .verify(bind::Role::Client, &bad, &b.id, &sig)
            .is_err());
    }
    assert!(verifier
        .verify(bind::Role::Server, &sess, &b.id, &sig)
        .is_err());
}

#[test]
fn quic_serves_nothing_before_the_binding_and_refuses_a_replayed_one() {
    let (a, b) = (Dev::new(1), Dev::new(2));
    let (ra, rb) = (a.responder(), b.responder());
    let (na, nb) = (quic_node(&a, ra.clone()), quic_node(&b, rb.clone()));
    ra.set_directory(dir_with(&a, vec![quic_body(&b, &nb)]));
    rb.set_directory(dir_with(&b, vec![quic_body(&a, &na)]));
    for (n, r) in [(&na, &ra), (&nb, &rb)] {
        n.set_known(r.directory().infos());
    }
    let path = "/p2p/info";
    let get = |conn: &quinn::Connection, bind: Option<&str>| {
        let exp = quic::exporter(conn).unwrap();
        let tok = token::make(&exp, &b.id, &a.id, path, now());
        nb.raw_get(conn, path, &tok, bind).unwrap()
    };
    // No binding: a token valid for the connection serves nothing.
    let c1 = nb.connect_unbound(na.local_addr, &a.tls.sha256).unwrap();
    let (status, body) = get(&c1, None);
    assert_eq!(status, 403);
    assert!(String::from_utf8_lossy(&body).contains("not bound"));
    // Connection 1's binding on connection 2: refused, and nothing served.
    let (_, h1) = nb.bind_header(&c1, &a.tls.sha256).unwrap();
    let c2 = nb.connect_unbound(na.local_addr, &a.tls.sha256).unwrap();
    let (status, _) = nb.raw_get(&c2, bind::BIND_PATH, "", Some(&h1)).unwrap();
    assert_eq!(status, 403);
    assert_eq!(get(&c2, None).0, 403);
    // The binding made for connection 2 opens it, and only it.
    let (_, h2) = nb.bind_header(&c2, &a.tls.sha256).unwrap();
    let (status, answer) = nb.raw_get(&c2, bind::BIND_PATH, "", Some(&h2)).unwrap();
    assert_eq!(status, 200);
    assert_eq!(answer.len(), 64 + 4627);
    assert_eq!(get(&c2, None).0, 200);
    assert_eq!(get(&c1, None).0, 403, "connection 1 is still unbound");
    // A thief holding B's certificate key but not B's K6: its node cannot
    // bind, so a request through it fails.
    let thief = Responder::new(
        b.device(),
        &b.tls.sha256,
        Binder::new(b.id, SigningKey::generate(), all_test_keys()).unwrap(),
    );
    let nt = quic_node(&b, thief.clone());
    thief.set_directory(dir_with(&b, vec![quic_body(&a, &na)]));
    nt.set_known(thief.directory().infos());
    let e = nt
        .request_with(na.local_addr, &a.tls.sha256, path, false, &|e| {
            token::make(e, &b.id, &a.id, path, now())
        })
        .map(|_| ())
        .expect_err("a node without B's K6 is not served");
    assert!(format!("{e:#}").contains("binding"), "{e:#}");
    // The honest node is served, over a bound connection of its own.
    let (status, _) = nb
        .request_with(na.local_addr, &a.tls.sha256, path, false, &|e| {
            token::make(e, &b.id, &a.id, path, now())
        })
        .unwrap();
    assert_eq!(status, 200);
}

/// A TCP forwarder to `to` that stops passing bytes on once `frozen`, with
/// every connection left open: a peer process that hangs.
fn freezer(to: SocketAddr, frozen: Arc<AtomicBool>) -> SocketAddr {
    use std::io::{Read, Write};
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    std::thread::spawn(move || {
        for client in l.incoming().flatten() {
            let Ok(server) = std::net::TcpStream::connect(to) else {
                continue;
            };
            let ways = [
                (client.try_clone().unwrap(), server.try_clone().unwrap()),
                (server, client),
            ];
            for (mut from, mut into) in ways {
                let frozen = frozen.clone();
                std::thread::spawn(move || {
                    let mut buf = [0u8; 4096];
                    while let Ok(n @ 1..) = from.read(&mut buf) {
                        while frozen.load(std::sync::atomic::Ordering::SeqCst) {
                            std::thread::sleep(Duration::from_millis(20));
                        }
                        if into.write_all(&buf[..n]).is_err() {
                            break;
                        }
                    }
                });
            }
        }
    });
    addr
}

#[test]
fn a_peer_that_hangs_costs_the_control_deadline_once_and_then_rests() {
    // Device numbers no other test makes requests with: received requests
    // are noted process-wide.
    let (a, b) = (Dev::new(7), Dev::new(8));
    let tmp = tempfile::tempdir().unwrap();
    let srv = object_server(
        &a,
        responder_for(&a, &[&b]),
        "127.0.0.1:0".parse().unwrap(),
        tmp.path(),
    );
    let frozen = Arc::new(AtomicBool::new(false));
    let front = freezer(srv.addr, frozen.clone());
    let peers = Arc::new(Peers::build_v3(
        b.client(),
        &dir_with(&b, vec![record_at(&a, front.port(), 1)]),
        &[],
        None,
    ));
    assert_eq!(peers.ask_each("/p2p/info").len(), 1);

    frozen.store(true, std::sync::atomic::Ordering::SeqCst);
    let t = std::time::Instant::now();
    assert!(peers.ask_each("/p2p/info").is_empty());
    assert!(t.elapsed() < Duration::from_secs(8), "{:?}", t.elapsed());
    assert!(peers.is_resting(&a.device()));
    // Resting: not asked, and an explicit sync does not add a request
    // beside the one still running.
    let t = std::time::Instant::now();
    assert!(peers.ask_each("/p2p/info").is_empty());
    peers.wake();
    assert!(peers.ask_each("/p2p/info").is_empty());
    assert!(t.elapsed() < Duration::from_secs(1), "{:?}", t.elapsed());

    // A request from it ends the rest.
    peers.stall(&a.device());
    assert!(peers.is_resting(&a.device()));
    crate::p2p::note_inbound(&a.device());
    assert!(peers.ordered_devices().contains(&a.device()));
    frozen.store(false, std::sync::atomic::Ordering::SeqCst);
}
