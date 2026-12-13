// SPDX-License-Identifier: AGPL-3.0-only
//! What keeps a phone busy, counted per cause: UDP datagrams sent, requests
//! and messages sent over TCP, timer fires and the wake-lock time the
//! Android app reports.
//!
//! Plain process-wide atomics, added to where the thing happens and read only
//! when somebody asks (`GET /api/service/counters`, `varsto service
//! counters`): no timer, thread, wakeup or log line of their own. The
//! causes are a fixed list; no device, peer, address or file name is kept.

use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::OnceLock;
use std::time::Instant;

macro_rules! causes {
    ($(#[$doc:meta])* $name:ident, $all:ident, $store:ident { $($variant:ident => $label:literal,)* }) => {
        $(#[$doc])*
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub enum $name {
            $($variant,)*
        }
        const $all: &[($name, &str)] = &[$(($name::$variant, $label),)*];
        static $store: [AtomicU64; $all.len()] = [const { AtomicU64::new(0) }; $all.len()];
    };
}

causes! {
    /// UDP datagrams this process handed to the kernel (one per datagram).
    Udp, UDP, UDP_SENT {
        Quic => "quic",
        KeeperPunch => "keeper_punch",
        HolePunch => "hole_punch",
        Stun => "stun",
        Observe => "rendezvous_observe",
        Beacon => "lan_beacon",
        Portmap => "portmap",
    }
}

causes! {
    /// Requests and messages written to TCP connections. Not packets: the
    /// kernel adds handshakes and acknowledgements, and may split a message.
    Tcp, TCP, TCP_SENT {
        RendezvousConnect => "rendezvous_connect",
        RendezvousControl => "rendezvous_control",
        RendezvousHttp => "rendezvous_http",
        RendezvousRelay => "rendezvous_relay",
        Storage => "storage_request",
        PeerConnect => "peer_connect",
        PeerRequest => "peer_request",
        PeerAnswer => "peer_answer",
        PortmapHttp => "portmap_http",
    }
}

causes! {
    /// Times a timer or polling loop woke, and periodic work that came due.
    Timer, TIMERS, FIRED {
        MainLoop => "main_loop",
        DiskCheck => "disk_check",
        DeviceCheck => "device_check",
        SyncRound => "sync_round",
        Heartbeat => "heartbeat",
        Beacon => "lan_beacon",
        Keeper => "keeper",
        ControlPoll => "rendezvous_control_poll",
        Ping => "rendezvous_ping",
        Worker => "rendezvous_worker",
        Observe => "rendezvous_observe",
        SlotFetch => "rendezvous_slot_fetch",
        NatStun => "nat_stun",
        NatPoll => "nat_poll",
        RelayLoop => "relay_loop",
        PortmapLoop => "portmap_loop",
        AcceptPoll => "tcp_accept_poll",
        ActivityPoll => "activity_poll",
        LogFlush => "log_flush",
        PeerConnection => "peer_connection_poll",
        SignalPoll => "signal_poll",
        EventSampler => "event_sampler",
        ImportDriver => "import_driver",
        Letters => "letters",
        AppBusyPoll => "app_busy_poll",
        AppConditions => "app_conditions_post",
    }
}

static WAKE_LOCK_MS: AtomicU64 = AtomicU64::new(0);
static STARTED: OnceLock<Instant> = OnceLock::new();

/// One UDP datagram sent.
pub fn udp(cause: Udp) {
    UDP_SENT[cause as usize].fetch_add(1, Relaxed);
}

/// One request or message written over TCP.
pub fn tcp(cause: Tcp) {
    TCP_SENT[cause as usize].fetch_add(1, Relaxed);
}

/// A timer or loop woke.
pub fn fired(timer: Timer) {
    FIRED[timer as usize].fetch_add(1, Relaxed);
}

/// Wake-lock time the app held since its last report.
pub fn wake_lock(ms: u64) {
    WAKE_LOCK_MS.fetch_add(ms, Relaxed);
}

/// Mark when counting began (the service's start).
pub fn start() {
    STARTED.get_or_init(Instant::now);
}

fn table<T>(all: &[(T, &str)], counts: &[AtomicU64]) -> serde_json::Value {
    all.iter()
        .zip(counts)
        .map(|((_, label), n)| (label.to_string(), n.load(Relaxed).into()))
        .collect::<serde_json::Map<_, _>>()
        .into()
}

/// Everything counted since [`start`]. `awake_secs` is the monotonic clock,
/// which stands still while a phone is suspended.
pub fn snapshot() -> serde_json::Value {
    serde_json::json!({
        "awake_secs": STARTED.get().map_or(0, |t| t.elapsed().as_secs()),
        "udp_packets": table(UDP, &UDP_SENT),
        "tcp_sends": table(TCP, &TCP_SENT),
        "timer_fires": table(TIMERS, &FIRED),
        "wake_lock_ms": WAKE_LOCK_MS.load(Relaxed),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counts_show_up_under_their_cause() {
        let get = |v: &serde_json::Value, a: &str, b: &str| v[a][b].as_u64().unwrap();
        start();
        let before = snapshot();
        udp(Udp::Portmap);
        tcp(Tcp::PortmapHttp);
        fired(Timer::AppConditions);
        wake_lock(1500);
        let after = snapshot();
        // Other tests of the process may count too: at least ours.
        for (a, b) in [
            ("udp_packets", "portmap"),
            ("tcp_sends", "portmap_http"),
            ("timer_fires", "app_conditions_post"),
        ] {
            assert!(get(&after, a, b) > get(&before, a, b), "{a}.{b}");
        }
        assert!(after["wake_lock_ms"].as_u64() >= Some(1500));
        // Every cause has one counter and a label of its own.
        assert_eq!(
            after["timer_fires"].as_object().unwrap().len(),
            TIMERS.len()
        );
    }
}
