# Battery: what an idle phone does, and how it is measured

A phone on battery that has nothing to sync should be close to silent. Two
things measure how far from that it is: counters inside the service, and a
run on a real phone.

## Counters

The running service counts per cause, in memory, from its start:

- `udp_packets`: UDP datagrams handed to the kernel (QUIC, keeper and hole
  punches, STUN, the rendezvous observe, the LAN beacon, port mapping).
- `tcp_sends`: requests and messages written to TCP connections. These are not
  packets: handshakes and acknowledgements come on top.
- `timer_fires`: wakeups of timers and polling loops, and periodic work that
  came due. Timers inside libraries (QUIC's own, the async runtime's) are not
  seen.
- `wake_lock_ms`: how long the Android app held its wake lock, told to the
  service with the app's busy poll.
- `awake_secs`: the time counted over, on the monotonic clock, which stands
  still while a phone is suspended.

Read them with `varsto service counters` (`--json` for programs) or
`GET /api/service/counters` on the local API. They are atomics read on demand:
no timer, thread or log line exists for them, and they hold no device, peer,
address or file name.

## Lab gate

The lab scenario `phone-idle-chatter` (`scripts/test/lab/scenarios.py`) runs a
service as a phone on battery beside one peer and the rendezvous, lets it
settle, captures everything it sends with `tcpdump` and holds that against the
counters. It fails when packets are left unexplained or the rate passes the
ceiling. The ceiling is today's baseline plus headroom; the target is 12
packets an hour. Virtual machines do not suspend, so this is a regression gate
and not a battery measurement.

### Baseline

Measured when the gate was added (one 30 minute window; two shorter ones gave
7300 and 7400 in all), packets sent per hour:

| Cause | Packets per hour |
| --- | --- |
| Storage requests (about 1900 an hour, nearly all from looking for new devices once a minute) | 4700 |
| Rendezvous control channel and HTTP | 1070 |
| LAN beacon (every 5 s) | 700 |
| Peer connections (QUIC, keeper punches, TCP) | 390 |
| Rendezvous observe | 140 |
| STUN and port mapping | 25 |
| ARP, IGMP and the like (the system's) | 200 |
| All | 7200 |

The counters also show what wakes the processor without sending anything: the
TCP listener polls every 5 ms (about 700 000 wakeups an hour), the rendezvous
worker every 100 ms, the signal watcher and the control channel every 200 ms.

## On a phone

`scripts/bench/phone-battery.sh` clears and reads Android's `batterystats` over
adb, for any package. One device, one app at a time, three runs each plus a
baseline without the app:

1. `phone-battery.sh reset --serial S`, then unplug: USB power and Wi-Fi adb
   both distort the result.
2. Leave the screen off for eight hours: idle on Wi-Fi, idle on mobile data, a
   change on a peer every 30 minutes, a burst of 200 photos, or forced Doze
   (`--force-idle`).
3. Plug in and `phone-battery.sh read --serial S --out DIR`. Results go outside
   the repository.

Report mAh per hour above the baseline, wakeups per hour, radio time and sync
latency.
