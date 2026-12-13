// SPDX-License-Identifier: AGPL-3.0-only
//! LAN beacons of format 4 (spec section 90):
//! `VARSTO4 <tag> <device> <port> <seq> <epoch> <mac>` to the multicast
//! group, where `mac` is the BLAKE3 keyed hash (32 bytes, hex) of
//! `aad("p2p-beacon", [tag, device, port, seq, epoch])` under
//! `derive(K3ₑ, "beacon")`, the beacon key of the vault epoch `epoch`.
//!
//! A MAC instead of a signature: a beacon is only a hint where a device
//! might be, it is sent every few seconds, and a hybrid signature of 4.7 KB
//! would not fit a datagram anyway. Any device holding the epoch's vault
//! key can make one, so the MAC proves "a member of this vault at this
//! epoch", not which member: a member could forge or seq-block another
//! device's hint. That costs a LAN shortcut at worst, never trust, because
//! the address is used through a connection that pins the certificate of
//! the device's peer record and binds the session to its K6 (`bind`).
//!
//! A listener keeps the highest seq it accepted per device and ignores a
//! beacon that is not newer, not of this vault, from another epoch than its
//! newest (a removed device keeps only older keys), without a valid MAC, or
//! from a device it does not trust.

use super::Id16;
use crate::crypto::SecretKey;
use crate::ids::DeviceId;
use crate::p2p::{PeerAddr, BEACON_GROUP, BEACON_PORT};
use crate::wakeups;
use anyhow::{Context, Result};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

pub const MAGIC: &str = "VARSTO4";

/// The beacon key of the newest vault epoch this device holds, with that
/// epoch: `derive(K3ₑ, "beacon")`. Shared with the thread that announces
/// and listens, so a rotation reaches it without a restart.
pub type SharedKey = Arc<RwLock<Option<(u32, SecretKey)>>>;

/// The beacon key of `epoch` from its vault key K3ₑ.
pub fn beacon_key(k3: &SecretKey) -> SecretKey {
    crate::membership3::derive3(k3, "beacon", &[])
}

fn message(tag: &str, device: &Id16, port: u16, seq: u64, epoch: u32) -> Vec<u8> {
    crate::crypto::aad_for_format(
        crate::record::FORMAT,
        "p2p-beacon",
        &[
            tag.as_bytes(),
            device,
            &port.to_le_bytes(),
            &seq.to_le_bytes(),
            &epoch.to_le_bytes(),
        ],
    )
}

fn mac(key: &SecretKey, tag: &str, device: &Id16, port: u16, seq: u64, epoch: u32) -> [u8; 32] {
    crate::crypto::keyed_hash(key, &message(tag, device, port, seq, epoch))
}

/// One beacon line.
pub fn encode(
    tag: &str,
    device: &Id16,
    port: u16,
    seq: u64,
    epoch: u32,
    key: &SecretKey,
) -> String {
    let m = mac(key, tag, device, port, seq, epoch);
    format!(
        "{MAGIC} {tag} {} {port} {seq} {epoch} {}",
        hex::encode(device),
        hex::encode(m)
    )
}

/// Why a beacon was ignored (for tests and the debug log).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ignored {
    Malformed,
    OtherVault,
    Own,
    UnknownDevice,
    WrongEpoch,
    BadMac,
    Replayed,
}

/// The highest seq accepted per device.
#[derive(Default)]
pub struct BeaconBook {
    highest: HashMap<Id16, u64>,
}

impl BeaconBook {
    /// Check one received beacon from `ip`. `key` is the beacon key of the
    /// newest epoch this device holds, with that epoch; `known` says
    /// whether a device is a trusted full device of the vault.
    pub fn accept(
        &mut self,
        msg: &str,
        ip: IpAddr,
        tag: &str,
        me: &Id16,
        key: &(u32, SecretKey),
        known: &dyn Fn(&Id16) -> bool,
    ) -> Result<PeerAddr, Ignored> {
        let parts: Vec<&str> = msg.split_whitespace().collect();
        let [magic, t, dev, port, seq, epoch, got] = parts.as_slice() else {
            return Err(Ignored::Malformed);
        };
        if *magic != MAGIC {
            return Err(Ignored::Malformed);
        }
        if *t != tag {
            return Err(Ignored::OtherVault);
        }
        let device = crate::record::kinds::parse_id16(dev).ok_or(Ignored::Malformed)?;
        let port: u16 = port.parse().map_err(|_| Ignored::Malformed)?;
        let seq: u64 = seq.parse().map_err(|_| Ignored::Malformed)?;
        let epoch: u32 = epoch.parse().map_err(|_| Ignored::Malformed)?;
        let got = hex::decode(got).map_err(|_| Ignored::Malformed)?;
        if &device == me {
            return Err(Ignored::Own);
        }
        // Only the newest epoch counts: a device removed at a rotation
        // holds nothing newer.
        if epoch != key.0 {
            return Err(Ignored::WrongEpoch);
        }
        if !known(&device) {
            return Err(Ignored::UnknownDevice);
        }
        let want = mac(&key.1, tag, &device, port, seq, epoch);
        if !crate::crypto::ct_eq(&want, &got) {
            return Err(Ignored::BadMac);
        }
        if self.highest.get(&device).is_some_and(|h| *h >= seq) {
            return Err(Ignored::Replayed);
        }
        self.highest.insert(device, seq);
        Ok(PeerAddr {
            device: DeviceId::from_bytes(&device),
            addr: SocketAddr::new(ip, port),
            name: String::new(),
        })
    }
}

/// The beacon of one device: announces itself and listens for others.
pub struct Beacon {
    sock: UdpSocket,
    tag: String,
    device: Id16,
    port: u16,
    key: SharedKey,
    seq: AtomicU64,
    book: Mutex<BeaconBook>,
}

impl Beacon {
    pub fn new(tag: String, device: Id16, port: u16, key: SharedKey) -> Result<Beacon> {
        let sock = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, BEACON_PORT))
            .or_else(|_| UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)))
            .context("bind beacon socket")?;
        let _ = sock.join_multicast_v4(&BEACON_GROUP, &Ipv4Addr::UNSPECIFIED);
        sock.set_read_timeout(Some(Duration::from_millis(500)))?;
        // Sequence numbers rise across restarts as long as the clock does;
        // a listener that saw a higher one ignores us until we pass it,
        // which costs a LAN shortcut, never trust.
        let start = (crate::util::now_utc().max(0) as u64) << 16;
        Ok(Beacon {
            sock,
            tag,
            device,
            port,
            key,
            seq: AtomicU64::new(start),
            book: Mutex::default(),
        })
    }

    pub fn announce(&self) {
        // Without a vault key there is nothing to announce under.
        let Some((epoch, key)) = self.key.read().unwrap().clone() else {
            return;
        };
        let seq = self.seq.fetch_add(1, Ordering::Relaxed) + 1;
        let msg = encode(&self.tag, &self.device, self.port, seq, epoch, &key);
        let sent = self
            .sock
            .send_to(msg.as_bytes(), (BEACON_GROUP, BEACON_PORT));
        if sent.is_ok() {
            wakeups::udp(wakeups::Udp::Beacon);
        }
    }

    /// Peers heard for `dur` whose beacons check out (`known`: the device
    /// is a trusted full device of the vault).
    pub fn listen(&self, dur: Duration, known: &dyn Fn(&Id16) -> bool) -> Vec<PeerAddr> {
        let deadline = Instant::now() + dur;
        let mut out: Vec<PeerAddr> = Vec::new();
        let mut buf = [0u8; 512];
        while Instant::now() < deadline {
            let got = self.sock.recv_from(&mut buf);
            // A datagram or the read timeout: the thread woke either way.
            wakeups::fired(wakeups::Timer::Beacon);
            let Ok((n, from)) = got else {
                continue;
            };
            let msg = String::from_utf8_lossy(&buf[..n]).to_string();
            let Some(key) = self.key.read().unwrap().clone() else {
                continue;
            };
            let got = self.book.lock().unwrap().accept(
                &msg,
                from.ip(),
                &self.tag,
                &self.device,
                &key,
                known,
            );
            if let Ok(p) = got {
                if !out.iter().any(|o| o.addr == p.addr) {
                    out.push(p);
                }
            }
        }
        out
    }
}
