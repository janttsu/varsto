// SPDX-License-Identifier: AGPL-3.0-only
//! Which addresses of a device to dial, in which order, for a connection
//! that is kept (a relay registration): the address that answered last
//! first, then the ones not known to fail, and an address that failed
//! `DEMOTE_AFTER` times in a row (an address on a VPN subnet that never
//! answers from here, an old LAN address) only now and then, so it no
//! longer costs a connect timeout and a log line on every try.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

/// Failures in a row after which an address is demoted.
pub const DEMOTE_AFTER: u32 = 3;
/// A demoted address is tried again after this long, doubling per further
/// failure up to `DEMOTED_RETRY_MAX`.
pub const DEMOTED_RETRY: Duration = Duration::from_secs(30 * 60);
pub const DEMOTED_RETRY_MAX: Duration = Duration::from_secs(6 * 60 * 60);

#[derive(Clone, Debug, Default)]
struct Stat {
    failures: u32,
    last_ok: Option<Instant>,
    next_try: Option<Instant>,
}

/// What dialling each address gave so far.
#[derive(Debug, Default)]
pub struct Candidates {
    stats: HashMap<SocketAddr, Stat>,
}

impl Candidates {
    /// `addrs` in the order to dial now: those that answered, the most
    /// recent first; then the others as given; demoted ones only when their
    /// retry is due (last). Empty when every address is demoted and none
    /// is due.
    pub fn order(&self, addrs: &[SocketAddr], now: Instant) -> Vec<SocketAddr> {
        let mut good: Vec<(Instant, SocketAddr)> = Vec::new();
        let mut rest = Vec::new();
        let mut due = Vec::new();
        for a in addrs {
            if good.iter().any(|(_, g)| g == a) || rest.contains(a) || due.contains(a) {
                continue;
            }
            let s = self.stats.get(a).cloned().unwrap_or_default();
            if s.failures >= DEMOTE_AFTER {
                if s.next_try.is_none_or(|t| now >= t) {
                    due.push(*a);
                }
            } else if let (Some(ok), 0) = (s.last_ok, s.failures) {
                good.push((ok, *a));
            } else {
                rest.push(*a);
            }
        }
        good.sort_by_key(|(ok, _)| std::cmp::Reverse(*ok));
        good.into_iter()
            .map(|(_, a)| a)
            .chain(rest)
            .chain(due)
            .collect()
    }

    /// `addr` answered.
    pub fn ok(&mut self, addr: SocketAddr, now: Instant) {
        let s = self.stats.entry(addr).or_default();
        s.failures = 0;
        s.next_try = None;
        s.last_ok = Some(now);
    }

    /// `addr` did not answer.
    pub fn failed(&mut self, addr: SocketAddr, now: Instant) {
        let s = self.stats.entry(addr).or_default();
        s.failures = s.failures.saturating_add(1);
        if s.failures >= DEMOTE_AFTER {
            let shift = (s.failures - DEMOTE_AFTER).min(8);
            let wait = (DEMOTED_RETRY * (1u32 << shift)).min(DEMOTED_RETRY_MAX);
            s.next_try = Some(now + wait);
        }
    }

    /// Another network: what failed from the old one may answer now, so
    /// every address starts afresh.
    pub fn reset(&mut self) {
        self.stats.clear();
    }

    /// Whether `addr` is demoted (failed `DEMOTE_AFTER` times in a row).
    pub fn is_demoted(&self, addr: &SocketAddr) -> bool {
        self.stats
            .get(addr)
            .is_some_and(|s| s.failures >= DEMOTE_AFTER)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn a(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    #[test]
    fn an_address_that_never_answers_is_demoted_and_the_good_one_goes_first() {
        let t0 = Instant::now();
        let vpn = a("198.51.100.7:4433");
        let public = a("192.0.2.10:4433");
        let addrs = [vpn, public];
        let mut c = Candidates::default();
        assert_eq!(c.order(&addrs, t0), vec![vpn, public], "as given at first");
        c.failed(vpn, t0);
        c.ok(public, t0);
        // The address that answered goes first.
        assert_eq!(c.order(&addrs, t0), vec![public, vpn]);
        c.failed(vpn, t0);
        assert!(!c.is_demoted(&vpn));
        c.failed(vpn, t0);
        assert!(c.is_demoted(&vpn));
        // Demoted: not dialled until its retry is due.
        assert_eq!(c.order(&addrs, t0), vec![public]);
        assert_eq!(
            c.order(&addrs, t0 + DEMOTED_RETRY - Duration::from_secs(1)),
            vec![public]
        );
        assert_eq!(c.order(&addrs, t0 + DEMOTED_RETRY), vec![public, vpn]);
        // Failing again doubles the wait.
        let t1 = t0 + DEMOTED_RETRY;
        c.failed(vpn, t1);
        assert_eq!(c.order(&addrs, t1 + DEMOTED_RETRY), vec![public]);
        assert_eq!(c.order(&addrs, t1 + DEMOTED_RETRY * 2), vec![public, vpn]);
        // An answer ends the demotion.
        c.ok(vpn, t1);
        assert!(!c.is_demoted(&vpn));
        assert_eq!(c.order(&addrs, t1), vec![vpn, public]);
        // Only demoted addresses, none due: nothing to dial.
        let mut d = Candidates::default();
        for _ in 0..DEMOTE_AFTER {
            d.failed(vpn, t0);
        }
        assert!(d.order(&[vpn], t0).is_empty());
        // Another network: the demotion ends.
        d.reset();
        assert!(!d.is_demoted(&vpn));
        assert_eq!(d.order(&[vpn], t0), vec![vpn]);
    }
}
