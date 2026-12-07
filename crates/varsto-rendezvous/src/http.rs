// SPDX-License-Identifier: AGPL-3.0-only
//! The network front: axum HTTP + WebSocket routes, the UDP loop, and the
//! sweeper. Every route answers with and without the `/rv` prefix (Caddy
//! `handle_path /rv/*` strips it, `handle /rv/*` keeps it).

use crate::control::{Ctx, Hub, SessionId};
use crate::limits::{tag_key, Buckets, Class, RateLimit};
use crate::proto::{
    self, DeleteSlot, ErrorAnswer, ErrorCode, Health, Info, Lookup, PutSlot, ToClient, Token,
};
use crate::registry::{LookupEncoder, Registry, Source};
use crate::relay::{Caps, RelayTable, Side, SpliceLimits, TagBytes, Throttle};
use crate::udp::Observed;
use crate::Config;
use anyhow::{Context, Result};
use axum::body::{Body, Bytes};
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{ConnectInfo, DefaultBodyLimit, Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::Router;
use futures_util::stream;
use std::collections::HashMap;
use std::convert::Infallible;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
use tokio::sync::{mpsc, oneshot, watch};

/// Counters for `/health`.
#[derive(Debug, Default)]
pub struct Counters {
    pub relay_bytes: AtomicU64,
    pub udp_answered: AtomicU64,
    pub refused: AtomicU64,
    pub rate_limited: AtomicU64,
    /// Control messages dropped because the connection did not read.
    pub control_dropped: AtomicU64,
    /// Control connections closed for not reading.
    pub control_slow: AtomicU64,
    /// Relay sessions ended by a spent tag quota.
    pub quota_stopped: AtomicU64,
}

/// The state every route shares. Locks are std mutexes held for a few
/// map operations, never across an await.
pub struct Shared {
    pub cfg: Config,
    pub registry: Mutex<Registry>,
    pub hub: Mutex<Hub>,
    pub relays: Mutex<RelayTable>,
    pub observed: Mutex<Observed>,
    pub limiter: Arc<dyn RateLimit>,
    pub counters: Counters,
    /// The global relay rate, when capped.
    pub throttle: Option<Throttle>,
    /// Relay bytes per tag and window.
    pub tag_bytes: TagBytes,
    shutdown: watch::Sender<bool>,
    /// Per-process salt for the hashed addresses of debug logs.
    salt: [u8; 16],
    /// Control connections' queues, and how many messages each lost.
    senders: Mutex<HashMap<SessionId, (mpsc::Sender<ToClient>, u32)>>,
    waiting: Mutex<HashMap<u64, (Side, oneshot::Sender<DuplexStream>)>>,
    next_session: AtomicU64,
    started: Instant,
    udp_announced: Vec<String>,
    /// Whether the warning about an untrusted proxy was logged.
    proxy_warned: std::sync::atomic::AtomicBool,
    forwarded_warned: std::sync::atomic::AtomicBool,
    /// Lookup answers on their way, per source address.
    lookup_streams: Arc<Streams>,
}

/// How many lookup answers are on their way to each source address. An
/// answer holds a snapshot of its tag (the blobs of slots that may be gone
/// from the registry by now, so outside the pools' accounting) until it is
/// sent or given up: the count per address and the time limits of an
/// answer bound what all of them can hold.
#[derive(Default)]
struct Streams(Mutex<StreamCounts>);

#[derive(Default)]
struct StreamCounts {
    /// Answers on their way, per address key.
    open: HashMap<[u8; 16], usize>,
    /// Blob bytes all of them hold.
    bytes: usize,
}

/// One answer on its way; dropping it gives the place back.
struct StreamGuard {
    streams: Arc<Streams>,
    key: [u8; 16],
    bytes: usize,
}

impl Streams {
    /// A place for one more answer to `key` that holds `bytes` of blobs,
    /// unless `max` are open for that address or all answers together
    /// would hold more than `cap` bytes. An empty answer holds nothing
    /// and is never refused for `cap`.
    fn open(
        self: &Arc<Self>,
        key: [u8; 16],
        max: usize,
        bytes: usize,
        cap: usize,
    ) -> Option<StreamGuard> {
        let mut m = self.0.lock().unwrap();
        let n = m.open.get(&key).copied().unwrap_or(0);
        if n >= max || (bytes > 0 && m.bytes.saturating_add(bytes) > cap) {
            return None;
        }
        m.open.insert(key, n + 1);
        m.bytes += bytes;
        Some(StreamGuard {
            streams: self.clone(),
            key,
            bytes,
        })
    }
}

impl Drop for StreamGuard {
    fn drop(&mut self) {
        let mut m = self.streams.0.lock().unwrap();
        m.bytes = m.bytes.saturating_sub(self.bytes);
        if let Some(n) = m.open.get_mut(&self.key) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                m.open.remove(&self.key);
            }
        }
    }
}

/// Hand the chunks of a lookup answer to its reader, one at a time. Gives
/// up, ending the answer short, when a chunk is not taken within `stall`,
/// when the whole answer is not taken within `whole`, or when the reader
/// is gone. Whatever `next` holds is dropped when this returns, and with
/// it the answer's place among those of its address (`open`).
async fn feed_lookup(
    mut next: impl FnMut() -> Option<Vec<u8>>,
    tx: mpsc::Sender<Bytes>,
    stall: Duration,
    whole: Duration,
    open: StreamGuard,
) {
    let _open = open;
    let end = tokio::time::Instant::now() + whole;
    while let Some(bytes) = next() {
        let by = end.min(tokio::time::Instant::now() + stall);
        match tokio::time::timeout_at(by, tx.send(Bytes::from(bytes))).await {
            Ok(Ok(())) => {}
            _ => break,
        }
    }
}

impl std::fmt::Debug for Shared {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Shared").finish_non_exhaustive()
    }
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

impl Shared {
    /// The `/health` counters now.
    pub fn health(&self) -> Health {
        let c = self.registry.lock().unwrap().counts();
        Health {
            uptime: self.started.elapsed().as_secs(),
            tags: c.tags as u64,
            slots: c.slots as u64,
            pair_offers: c.pair_offers as u64,
            controls: self.hub.lock().unwrap().len() as u64,
            relays: self.relays.lock().unwrap().active() as u64,
            relay_bytes: self.counters.relay_bytes.load(Ordering::Relaxed),
            udp_answered: self.counters.udp_answered.load(Ordering::Relaxed),
            refused: self.counters.refused.load(Ordering::Relaxed),
            rate_limited: self.counters.rate_limited.load(Ordering::Relaxed),
        }
    }

    fn info(&self) -> Info {
        Info {
            v: proto::VERSION,
            server: concat!("varsto-rendezvous ", env!("CARGO_PKG_VERSION")).to_string(),
            udp: self.udp_announced.clone(),
            relay: self.cfg.relay,
            limits: self.cfg.limits.clone(),
            time: unix_now(),
        }
    }

    fn deliver(&self, out: Vec<(SessionId, ToClient)>) {
        let mut senders = self.senders.lock().unwrap();
        let mut slow = Vec::new();
        for (id, m) in out {
            if let Some((tx, lost)) = senders.get_mut(&id) {
                // A connection that does not read its messages loses them,
                // and is closed once it has lost too many.
                if tx.try_send(m).is_err() {
                    *lost += 1;
                    self.counters
                        .control_dropped
                        .fetch_add(1, Ordering::Relaxed);
                    if *lost > self.cfg.control_drop_max {
                        slow.push(id);
                    }
                }
            }
        }
        for id in slow {
            // Dropping the sender ends the connection's loop.
            if senders.remove(&id).is_some() {
                self.counters.control_slow.fetch_add(1, Ordering::Relaxed);
                log::debug!("control {id} closed: not reading");
            }
        }
    }

    /// A short, salted hash for debug logs (never the address itself).
    fn hash_ip(&self, ip: IpAddr) -> String {
        let mut k = [0u8; 32];
        k[..16].copy_from_slice(&self.salt);
        let mut h = blake3::Hasher::new_keyed(&k);
        h.update(&crate::limits::ip_key(ip));
        hex::encode(&h.finalize().as_bytes()[..4])
    }

    /// Ask every open connection to finish.
    pub fn begin_shutdown(&self) {
        let _ = self.shutdown.send(true);
    }

    /// The totals as one log line (no tags, no addresses).
    pub fn stats_line(&self) -> String {
        // How full the letter and card pools are: a pool that stays full
        // refuses newcomers (`full`).
        let c = self.registry.lock().unwrap().counts();
        format!(
            "stats {} dropped={} slow_closed={} quota_stopped={} letters={}/{} letter_bytes={}/{} cards={} card_bytes={}/{}",
            self.health().line(),
            self.counters.control_dropped.load(Ordering::Relaxed),
            self.counters.control_slow.load(Ordering::Relaxed),
            self.counters.quota_stopped.load(Ordering::Relaxed),
            c.letter_slots,
            self.cfg.max_letter_bytes / crate::registry::LETTER_FLOOR,
            c.letter_bytes,
            self.cfg.max_letter_bytes,
            c.card_slots,
            c.card_bytes,
            self.cfg.max_card_bytes,
        )
    }
}

/// A bound server, not yet serving.
pub struct Bound {
    pub http_addr: SocketAddr,
    pub udp_addr: Option<SocketAddr>,
    pub shared: Arc<Shared>,
    listener: tokio::net::TcpListener,
    udp: Option<Arc<tokio::net::UdpSocket>>,
}

/// Bind the TCP listener and the UDP socket.
pub async fn bind(cfg: Config) -> Result<Bound> {
    let listener = tokio::net::TcpListener::bind(cfg.listen)
        .await
        .with_context(|| format!("listen on {}", cfg.listen))?;
    let http_addr = listener.local_addr()?;
    let udp = match cfg.udp {
        Some(a) => Some(Arc::new(
            tokio::net::UdpSocket::bind(a)
                .await
                .with_context(|| format!("UDP on {a}"))?,
        )),
        None => None,
    };
    let udp_addr = match &udp {
        Some(u) => Some(u.local_addr()?),
        None => None,
    };
    let udp_announced = if !cfg.public_udp.is_empty() {
        cfg.public_udp.clone()
    } else {
        udp_addr.map(|a| vec![a.to_string()]).unwrap_or_default()
    };
    let shared = Arc::new(Shared {
        registry: Mutex::new(
            Registry::new(cfg.max_slots, cfg.max_bytes)
                .with_letter_cap(cfg.max_letter_bytes)
                .with_card_cap(cfg.max_card_bytes),
        ),
        hub: Mutex::new(Hub::default()),
        relays: Mutex::new(RelayTable::new(cfg.limits.relay_per_tag)),
        observed: Mutex::new(Observed::default()),
        limiter: Arc::new(Buckets::new(cfg.rates.clone())),
        counters: Counters::default(),
        throttle: (cfg.relay_total_rate > 0).then(|| Throttle::new(cfg.relay_total_rate)),
        tag_bytes: TagBytes::new(cfg.relay_tag_bytes, cfg.relay_tag_window),
        shutdown: watch::channel(false).0,
        salt: proto::random_token(),
        senders: Mutex::new(HashMap::new()),
        waiting: Mutex::new(HashMap::new()),
        next_session: AtomicU64::new(1),
        started: Instant::now(),
        udp_announced,
        proxy_warned: std::sync::atomic::AtomicBool::new(false),
        forwarded_warned: std::sync::atomic::AtomicBool::new(false),
        lookup_streams: Arc::new(Streams::default()),
        cfg,
    });
    Ok(Bound {
        http_addr,
        udp_addr,
        shared,
        listener,
        udp,
    })
}

impl Bound {
    /// Serve until `stop` completes.
    pub async fn run(self, stop: impl std::future::Future<Output = ()> + Send + 'static) {
        let shared = self.shared.clone();
        if let Some(udp) = self.udp.clone() {
            tokio::spawn(udp_loop(udp, shared.clone()));
        }
        tokio::spawn(sweeper(shared.clone()));
        let app = router(shared.clone());
        let mut down = shared.shutdown.subscribe();
        let serve = axum::serve(
            self.listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .with_graceful_shutdown(async move {
            let _ = down.wait_for(|v| *v).await;
        });
        // After the stop signal open connections are asked to finish and get
        // `grace` to do so; then the server stops anyway.
        let stopper = {
            let shared = shared.clone();
            async move {
                stop.await;
                log::info!("shutting down");
                shared.begin_shutdown();
                tokio::time::sleep(shared.cfg.grace).await;
            }
        };
        tokio::select! {
            r = serve => {
                if let Err(e) = r {
                    log::error!("http server: {e}");
                }
            }
            () = stopper => log::info!("grace period over, closing"),
        }
    }
}

/// The routes, at the root and under `/rv`.
pub fn router(shared: Arc<Shared>) -> Router {
    let inner = Router::new()
        .route(proto::PATH_INFO, get(info))
        .route(proto::PATH_HEALTH, get(health))
        .route(proto::PATH_PUT, post(put))
        .route(proto::PATH_DELETE, post(delete))
        .route(proto::PATH_LOOKUP, post(lookup))
        .route(proto::PATH_CONTROL, get(control))
        .route(&format!("{}/{{token}}", proto::PATH_RELAY), get(relay))
        .layer(DefaultBodyLimit::max(proto::MAX_BODY));
    Router::new()
        .merge(inner.clone())
        .nest("/rv", inner)
        .with_state(shared)
}

fn refuse(shared: &Shared, e: ErrorCode) -> Response {
    if e == ErrorCode::RateLimited {
        shared.counters.rate_limited.fetch_add(1, Ordering::Relaxed);
    } else {
        shared.counters.refused.fetch_add(1, Ordering::Relaxed);
    }
    let status = StatusCode::from_u16(e.status()).unwrap_or(StatusCode::BAD_REQUEST);
    let body = serde_json::to_string(&ErrorAnswer {
        error: e,
        message: String::new(),
    })
    .unwrap_or_default();
    (status, [("content-type", "application/json")], body).into_response()
}

fn json<T: serde::Serialize>(v: &T) -> Response {
    let body = serde_json::to_string(v).unwrap_or_default();
    (
        StatusCode::OK,
        [
            ("content-type", "application/json"),
            ("cache-control", "no-store"),
        ],
        body,
    )
        .into_response()
}

/// Whether `ip` can only be a neighbour of this server (a private,
/// unique-local or link-local address), never a client on the internet.
fn is_private(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(a) => a.is_private() || a.is_link_local(),
        IpAddr::V6(a) => match a.to_ipv4_mapped() {
            Some(a) => a.is_private() || a.is_link_local(),
            None => (a.segments()[0] & 0xfe00) == 0xfc00 || (a.segments()[0] & 0xffc0) == 0xfe80,
        },
    }
}

/// What the `X-Forwarded-For` headers of a request say.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Forwarded {
    /// No such header.
    None,
    /// The last entry of the last header line: the one the nearest proxy
    /// added.
    Ip(IpAddr),
    /// The last entry is not an address.
    Unreadable,
}

/// The address every request with an unreadable forwarded address counts
/// as.
const UNREADABLE_CLIENT: IpAddr = IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED);

/// The last entry over all `X-Forwarded-For` header lines: a client may
/// send a line of its own, and a proxy may add a second line instead of
/// extending the first.
fn forwarded_for(headers: &HeaderMap) -> Forwarded {
    let Some(last) = headers.get_all("x-forwarded-for").iter().next_back() else {
        return Forwarded::None;
    };
    // Only the last entry is read, as bytes: what a client put before it
    // (it may be anything, not even text) has no say.
    last.as_bytes()
        .rsplit(|b| *b == b',')
        .next()
        .and_then(|v| std::str::from_utf8(v).ok())
        .and_then(|v| v.trim().parse::<IpAddr>().ok())
        .map_or(Forwarded::Unreadable, Forwarded::Ip)
}

/// The client's address: the connection's, or behind a trusted proxy (one
/// on loopback, or one named in `trusted_proxies`) the last
/// `X-Forwarded-For` entry (the one the proxy added).
///
/// Every quota and rate limit counts by this address. A proxy that is not
/// trusted makes all its clients one address; that is logged once, loudly,
/// when a forwarded request arrives from a private address.
fn client_ip(shared: &Shared, peer: SocketAddr, headers: &HeaderMap) -> IpAddr {
    let forwarded = forwarded_for(headers);
    // A dual-stack listener reports an IPv4 peer as `::ffff:a.b.c.d`.
    let peer_ip = peer.ip().to_canonical();
    let trusted = (shared.cfg.trust_proxy && peer_ip.is_loopback())
        || shared
            .cfg
            .trusted_proxies
            .iter()
            .any(|p| p.to_canonical() == peer_ip);
    if trusted {
        match forwarded {
            Forwarded::Ip(ip) => return ip.to_canonical(),
            Forwarded::Unreadable => {
                // Not the proxy's own address: that would give whoever
                // sent this the budget of the proxy itself. All such
                // requests share one address of their own.
                if !shared.forwarded_warned.swap(true, Ordering::Relaxed) {
                    log::error!(
                        "the trusted proxy at {peer_ip} sent an X-Forwarded-For whose last                          entry is not an address: such requests all count as one client                          ({UNREADABLE_CLIENT}). The proxy must add the client's address as                          the last entry"
                    );
                }
                return UNREADABLE_CLIENT;
            }
            Forwarded::None => {}
        }
    } else if forwarded != Forwarded::None
        && (is_private(peer_ip) || peer_ip.is_loopback())
        && !shared.proxy_warned.swap(true, Ordering::Relaxed)
    {
        log::error!(
            "requests arrive through a reverse proxy at {} that this server does not trust: \
             every client counts as ONE address, so one client can use up the quotas and \
             rate limits of all. Start the server with --trusted-proxy {} (or run the proxy \
             on the same host and connect over loopback)",
            peer_ip,
            peer_ip
        );
    }
    peer_ip
}

fn limited(shared: &Shared, class: Class, ip: IpAddr) -> bool {
    !shared.limiter.allow_ip(class, ip, Instant::now())
}

async fn info(
    State(shared): State<Arc<Shared>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Response {
    if limited(&shared, Class::Meta, client_ip(&shared, peer, &headers)) {
        return refuse(&shared, ErrorCode::RateLimited);
    }
    json(&shared.info())
}

async fn health(
    State(shared): State<Arc<Shared>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Response {
    if limited(&shared, Class::Meta, client_ip(&shared, peer, &headers)) {
        return refuse(&shared, ErrorCode::RateLimited);
    }
    (
        StatusCode::OK,
        [
            ("content-type", "text/plain"),
            ("cache-control", "no-store"),
        ],
        format!("{}\n", shared.health().line()),
    )
        .into_response()
}

fn parse<T: serde::de::DeserializeOwned>(body: &Bytes) -> Result<T, ErrorCode> {
    if body.len() > proto::MAX_BODY {
        return Err(ErrorCode::TooLarge);
    }
    // The version first: a client of another version gets `version`, not
    // `bad_request` for a field its version does not have.
    #[derive(serde::Deserialize)]
    struct Versioned {
        v: u32,
    }
    match serde_json::from_slice::<Versioned>(body) {
        Ok(h) if h.v != proto::VERSION => return Err(ErrorCode::Version),
        Ok(_) => {}
        Err(_) => return Err(ErrorCode::BadRequest),
    }
    serde_json::from_slice(body).map_err(|_| ErrorCode::BadRequest)
}

async fn put(
    State(shared): State<Arc<Shared>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let now = Instant::now();
    if !shared
        .limiter
        .allow_ip(Class::Put, client_ip(&shared, peer, &headers), now)
    {
        return refuse(&shared, ErrorCode::RateLimited);
    }
    let p: PutSlot = match parse(&body) {
        Ok(p) => p,
        Err(e) => return refuse(&shared, e),
    };
    // The signature first: the budget of a tag is spent only by whoever
    // holds a key that may write under it, never by unsigned junk from
    // someone who merely knows the tag (a card or intro tag is public).
    if let Err(e) = p.verify(unix_now()) {
        return refuse(&shared, e);
    }
    if !shared
        .limiter
        .allow_tag(Class::Put, &tag_key(p.kind, &p.tag.0), now)
    {
        return refuse(&shared, ErrorCode::RateLimited);
    }
    let src = Source::of(client_ip(&shared, peer, &headers));
    // The copy of the blob is made before the registry is locked.
    let blob: Arc<[u8]> = Arc::from(p.blob.0.as_slice());
    let r = shared
        .registry
        .lock()
        .unwrap()
        .put_prepared(&p, blob, unix_now(), src);
    match r {
        Ok(a) => json(&a),
        Err(e) => refuse(&shared, e),
    }
}

async fn delete(
    State(shared): State<Arc<Shared>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if limited(&shared, Class::Put, client_ip(&shared, peer, &headers)) {
        return refuse(&shared, ErrorCode::RateLimited);
    }
    let d: DeleteSlot = match parse(&body) {
        Ok(d) => d,
        Err(e) => return refuse(&shared, e),
    };
    let r = shared.registry.lock().unwrap().delete(&d, unix_now());
    match r {
        Ok(()) => json(&serde_json::json!({})),
        Err(e) => refuse(&shared, e),
    }
}

async fn lookup(
    State(shared): State<Arc<Shared>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let now = Instant::now();
    let ip = client_ip(&shared, peer, &headers);
    if !shared.limiter.allow_ip(Class::Lookup, ip, now) {
        return refuse(&shared, ErrorCode::RateLimited);
    }
    let l: Lookup = match parse(&body) {
        Ok(l) => l,
        Err(e) => return refuse(&shared, e),
    };
    if let Err(e) = l.verify() {
        return refuse(&shared, e);
    }
    // A lookup needs no key, so it is budgeted by the asker's address only
    // (above): a budget per tag could be spent by anyone who knows the tag.
    // The snap shares the registry's blobs. The JSON is written as the
    // socket takes it, one small chunk at a time, so this request does not
    // allocate the whole answer (a full tag is about 11 MiB).
    let snap = shared
        .registry
        .lock()
        .unwrap()
        .lookup_snap(l.kind, &l.tag.0, unix_now());
    // Only so many answers on their way to one address, and only so many
    // bytes of blobs held by all answers together: each holds its snap
    // until it is sent or given up (below).
    let held: usize = snap.slots.iter().map(|s| s.blob.len()).sum();
    let Some(open) = shared.lookup_streams.open(
        crate::limits::ip_key(ip),
        shared.cfg.lookup_streams_per_ip,
        held,
        shared.cfg.lookup_held_bytes,
    ) else {
        return refuse(&shared, ErrorCode::RateLimited);
    };
    // A reader that stops reading, or reads slowly, must not hold the
    // snap (the blobs of slots that may be long gone) for as long as it
    // keeps the connection: a task hands the chunks over one at a time
    // and gives up, dropping the snap and ending the answer short, when
    // one is not taken in `lookup_stall` or the whole answer is not taken
    // in `lookup_time` (`feed_lookup`).
    let mut enc = LookupEncoder::from_snap(snap);
    let (tx, rx) = mpsc::channel::<Bytes>(1);
    let (stall, whole) = (shared.cfg.lookup_stall, shared.cfg.lookup_time);
    tokio::spawn(feed_lookup(
        move || enc.next_chunk(),
        tx,
        stall,
        whole,
        open,
    ));
    let stream = stream::unfold(rx, |mut rx| async move {
        rx.recv()
            .await
            .map(|bytes| (Ok::<Bytes, Infallible>(bytes), rx))
    });
    (
        StatusCode::OK,
        [
            ("content-type", "application/json"),
            ("cache-control", "no-store"),
        ],
        Body::from_stream(stream),
    )
        .into_response()
}

// ---------------------------------------------------------------------------
// Control channel.

async fn control(
    State(shared): State<Arc<Shared>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    ws: WebSocketUpgrade,
) -> Response {
    let ip = client_ip(&shared, peer, &headers);
    if limited(&shared, Class::Control, ip) {
        return refuse(&shared, ErrorCode::RateLimited);
    }
    {
        let hub = shared.hub.lock().unwrap();
        if hub.len() >= shared.cfg.max_controls {
            drop(hub);
            return refuse(&shared, ErrorCode::Unavailable);
        }
        if hub.count_ip(ip) >= shared.cfg.max_controls_per_ip {
            drop(hub);
            return refuse(&shared, ErrorCode::RateLimited);
        }
    }
    ws.max_message_size(proto::MAX_CONTROL_MSG)
        .max_frame_size(proto::MAX_CONTROL_MSG)
        .on_upgrade(move |socket| control_session(shared, ip, socket))
}

async fn control_session(shared: Arc<Shared>, ip: IpAddr, mut socket: WebSocket) {
    let id = shared.next_session.fetch_add(1, Ordering::Relaxed);
    let challenge = {
        let mut c = [0u8; 32];
        c[..16].copy_from_slice(&proto::random_token());
        c[16..].copy_from_slice(&proto::random_token());
        c
    };
    let udp_token: Token = proto::random_token();
    let first = shared
        .hub
        .lock()
        .unwrap()
        .open(id, ip, challenge, udp_token, unix_now());
    shared.observed.lock().unwrap().register(udp_token);
    let (tx, mut rx) = mpsc::channel::<ToClient>(64);
    shared.senders.lock().unwrap().insert(id, (tx, 0));
    log::debug!("control {} opened from {}", id, shared.hash_ip(ip));
    let idle = Duration::from_secs(proto::CONTROL_IDLE_SECS);
    let mut down = shared.shutdown.subscribe();
    let mut ping = tokio::time::interval(shared.cfg.control_ping.max(Duration::from_millis(50)));
    ping.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    ping.tick().await;
    if send_json(&mut socket, &first).await {
        loop {
            tokio::select! {
                _ = down.changed() => {
                    let _ = socket.send(Message::Close(None)).await;
                    break;
                }
                _ = ping.tick() => {
                    if socket.send(Message::Ping(Vec::new().into())).await.is_err() { break; }
                }
                m = tokio::time::timeout(idle, socket.recv()) => {
                    let text = match m {
                        Ok(Some(Ok(Message::Text(t)))) => t,
                        Ok(Some(Ok(Message::Ping(_) | Message::Pong(_)))) => continue,
                        Ok(Some(Ok(Message::Binary(_)))) => break,
                        _ => break,
                    };
                    let msg = match proto::parse_to_server(text.as_str()) {
                        Ok(m) => m,
                        Err(e) => {
                            shared.counters.refused.fetch_add(1, Ordering::Relaxed);
                            let _ = send_json(&mut socket, &ToClient::Error { id: None, error: e, message: String::new() }).await;
                            if e == ErrorCode::Version { break; }
                            continue;
                        }
                    };
                    let out = handle_control(&shared, id, ip, msg);
                    shared.deliver(out);
                }
                out = rx.recv() => {
                    match out {
                        Some(m) => if !send_json(&mut socket, &m).await { break },
                        None => break,
                    }
                }
            }
        }
    }
    shared.senders.lock().unwrap().remove(&id);
    // One lock at a time: `handle_control` takes them in the order
    // registry, relays, observed, hub.
    let closed = shared.hub.lock().unwrap().close(id);
    if let Some(s) = closed {
        shared.observed.lock().unwrap().unregister(&s.udp_token);
    }
    log::debug!("control {id} closed");
}

fn handle_control(
    shared: &Shared,
    id: SessionId,
    ip: IpAddr,
    msg: proto::ToServer,
) -> Vec<(SessionId, ToClient)> {
    use proto::ToServer;
    let now = Instant::now();
    if let ToServer::Punch {
        id: n, kind, tag, ..
    }
    | ToServer::Relay {
        id: n, kind, tag, ..
    } = &msg
    {
        if !shared.limiter.allow_ip(Class::Coordinate, ip, now)
            || !shared
                .limiter
                .allow_tag(Class::Coordinate, &tag_key(*kind, &tag.0), now)
        {
            shared.counters.rate_limited.fetch_add(1, Ordering::Relaxed);
            return vec![(
                id,
                ToClient::Error {
                    id: Some(*n),
                    error: ErrorCode::RateLimited,
                    message: String::new(),
                },
            )];
        }
    }
    if let ToServer::Relay {
        id: n, kind, tag, ..
    } = &msg
    {
        if shared.tag_bytes.exhausted(&tag_key(*kind, &tag.0), now) {
            shared.counters.rate_limited.fetch_add(1, Ordering::Relaxed);
            return vec![(
                id,
                ToClient::Error {
                    id: Some(*n),
                    error: ErrorCode::RateLimited,
                    message: "relay quota of this vault is used up for now".into(),
                },
            )];
        }
    }
    let relay_full = shared.relays.lock().unwrap().active() >= shared.cfg.max_relays;
    let registry = shared.registry.lock().unwrap();
    let mut relays = shared.relays.lock().unwrap();
    let observed = shared.observed.lock().unwrap();
    let mut ctx = Ctx {
        registry: &registry,
        relays: &mut relays,
        observed: &observed,
        now_unix: unix_now(),
        now,
        relay_enabled: shared.cfg.relay && shared.cfg.limits.relay_rate > 0 && !relay_full,
    };
    let out = shared.hub.lock().unwrap().handle(id, msg, &mut ctx);
    for (_, m) in &out {
        if matches!(m, ToClient::Error { .. }) {
            shared.counters.refused.fetch_add(1, Ordering::Relaxed);
        }
    }
    out
}

async fn send_json(socket: &mut WebSocket, m: &ToClient) -> bool {
    let Ok(text) = serde_json::to_string(m) else {
        return false;
    };
    socket.send(Message::Text(text.into())).await.is_ok()
}

// ---------------------------------------------------------------------------
// Relay.

async fn relay(
    State(shared): State<Arc<Shared>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(token): Path<String>,
    ws: WebSocketUpgrade,
) -> Response {
    if limited(&shared, Class::Relay, client_ip(&shared, peer, &headers)) {
        return refuse(&shared, ErrorCode::RateLimited);
    }
    let mut t: Token = [0u8; 16];
    if token.len() != 32
        || token.bytes().any(|b| b.is_ascii_uppercase())
        || hex::decode_to_slice(&token, &mut t).is_err()
    {
        return refuse(&shared, ErrorCode::NotFound);
    }
    let taken = shared.relays.lock().unwrap().take(&t, Instant::now());
    let Some((session, side)) = taken else {
        return refuse(&shared, ErrorCode::NotFound);
    };
    ws.max_message_size(proto::MAX_RELAY_FRAME)
        .max_frame_size(proto::MAX_RELAY_FRAME)
        .on_upgrade(move |socket| relay_side(shared, session, side, socket))
}

/// Pump a WebSocket's binary frames to and from a byte stream; returns the
/// other end of that stream.
fn ws_stream(mut socket: WebSocket, mut down: watch::Receiver<bool>) -> DuplexStream {
    let (mut ours, theirs) = tokio::io::duplex(proto::MAX_RELAY_FRAME * 2);
    tokio::spawn(async move {
        let mut buf = vec![0u8; proto::MAX_RELAY_FRAME];
        loop {
            tokio::select! {
                _ = down.changed() => break,
                m = socket.recv() => match m {
                    Some(Ok(Message::Binary(b))) => {
                        if ours.write_all(&b).await.is_err() { break; }
                    }
                    Some(Ok(Message::Ping(_) | Message::Pong(_))) => {}
                    _ => break,
                },
                n = ours.read(&mut buf) => match n {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if socket.send(Message::Binary(buf[..n].to_vec().into())).await.is_err() { break; }
                    }
                },
            }
        }
        let _ = ours.shutdown().await;
        let _ = socket.send(Message::Close(None)).await;
    });
    theirs
}

async fn relay_side(shared: Arc<Shared>, session: u64, side: Side, socket: WebSocket) {
    let stream = ws_stream(socket, shared.shutdown.subscribe());
    // The first side to arrive waits for the other; the second splices.
    // Looking and registering happen under one lock: two sides arriving at
    // once would otherwise both register, one overwriting the other.
    let rx = {
        let mut w = shared.waiting.lock().unwrap();
        match w.remove(&session) {
            Some((s, tx)) if s != side => {
                drop(w);
                let _ = tx.send(stream);
                return;
            }
            Some(other) => {
                w.insert(session, other);
                return;
            }
            None => {
                let (tx, rx) = oneshot::channel();
                w.insert(session, (side, tx));
                rx
            }
        }
    };
    let other = tokio::time::timeout(Duration::from_secs(proto::RELAY_JOIN_SECS), rx).await;
    shared.waiting.lock().unwrap().remove(&session);
    if let Ok(Ok(other)) = other {
        let lim = SpliceLimits {
            rate: shared.cfg.limits.relay_rate,
            idle: Duration::from_secs(shared.cfg.limits.relay_idle),
        };
        let (a, b) = if side == Side::A {
            (stream, other)
        } else {
            (other, stream)
        };
        let (tag, now) = (
            shared.relays.lock().unwrap().tag_of(session),
            Instant::now(),
        );
        let quota = tag.map(|t| shared.tag_bytes.cell(&t, now));
        let caps = Caps {
            total: shared.throttle.as_ref(),
            quota: quota.as_deref(),
        };
        let (ab, ba) =
            crate::relay::splice_with(a, b, lim, &shared.counters.relay_bytes, caps).await;
        if quota.as_deref().is_some_and(|q| q.exhausted()) {
            shared
                .counters
                .quota_stopped
                .fetch_add(1, Ordering::Relaxed);
        }
        log::debug!("relay session ended: {} bytes", ab + ba);
    }
    shared.relays.lock().unwrap().finish(session);
}

// ---------------------------------------------------------------------------
// UDP and housekeeping.

async fn udp_loop(sock: Arc<tokio::net::UdpSocket>, shared: Arc<Shared>) {
    let mut buf = [0u8; 1500];
    loop {
        let Ok((n, src)) = sock.recv_from(&mut buf).await else {
            continue;
        };
        if !shared
            .limiter
            .allow_ip(Class::Udp, src.ip(), Instant::now())
        {
            shared.counters.rate_limited.fetch_add(1, Ordering::Relaxed);
            continue;
        }
        let answer = {
            let mut obs = shared.observed.lock().unwrap();
            crate::udp::handle_datagram(&mut obs, src, &buf[..n], Instant::now())
        };
        if let Some(a) = answer {
            if sock.send_to(&a, src).await.is_ok() {
                shared.counters.udp_answered.fetch_add(1, Ordering::Relaxed);
            }
        }
    }
}

async fn sweeper(shared: Arc<Shared>) {
    let mut tick = tokio::time::interval(shared.cfg.sweep_every.max(Duration::from_millis(50)));
    let mut last_stats = Instant::now();
    loop {
        tick.tick().await;
        shared.tag_bytes.prune(Instant::now());
        let every = shared.cfg.stats_every;
        if !every.is_zero() && last_stats.elapsed() >= every {
            last_stats = Instant::now();
            log::info!("{}", shared.stats_line());
        }
        let gone = shared.registry.lock().unwrap().expire(unix_now());
        shared.relays.lock().unwrap().expire(Instant::now());
        shared.limiter.prune(Instant::now());
        if gone > 0 {
            log::debug!("{gone} slots expired");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn a_slow_reader_does_not_hold_a_lookup_answer_past_its_time() {
        // An answer of 500 chunks to a reader that takes one chunk every
        // 29 seconds: no chunk waits for the stall limit of 30 seconds,
        // but the whole answer has 120.
        let (stall, whole) = (Duration::from_secs(30), Duration::from_secs(120));
        // One answer at a time for this address.
        let streams = Arc::new(Streams::default());
        let key = [7u8; 16];
        let place = || streams.open(key, 1, 100, 1000);
        let open = place().unwrap();
        let held = Arc::new(());
        let (tx, mut rx) = mpsc::channel::<Bytes>(1);
        let mut left = 500;
        let snap = held.clone();
        let start = tokio::time::Instant::now();
        let feeder = tokio::spawn(async move {
            feed_lookup(
                move || {
                    let _held = &snap;
                    left -= 1;
                    (left > 0).then(|| vec![0u8; 16])
                },
                tx,
                stall,
                whole,
                open,
            )
            .await;
            start.elapsed()
        });
        let mut taken = 0;
        loop {
            tokio::time::sleep(Duration::from_secs(29)).await;
            // While the answer is on its way no other is begun; when its
            // time is up the place is free again.
            if start.elapsed() < whole {
                assert!(place().is_none(), "{:?}", start.elapsed());
            }
            if rx.recv().await.is_none() {
                break;
            }
            taken += 1;
        }
        assert!(place().is_some());
        // The answer ended short, and what it held was let go when its
        // time was up.
        assert_eq!(feeder.await.unwrap(), whole);
        assert!((1..10).contains(&taken), "{taken}");
        assert_eq!(Arc::strong_count(&held), 1);

        // A reader that takes nothing is given up after the stall limit.
        let (tx, rx) = mpsc::channel::<Bytes>(1);
        let start = tokio::time::Instant::now();
        feed_lookup(|| Some(vec![0u8; 16]), tx, stall, whole, place().unwrap()).await;
        assert_eq!(start.elapsed(), stall);
        assert!(place().is_some());
        drop(rx);

        // One that reads at once gets everything.
        let (tx, mut rx) = mpsc::channel::<Bytes>(1);
        let mut left = 500;
        let feeder = tokio::spawn(feed_lookup(
            move || {
                left -= 1;
                (left >= 0).then(|| vec![0u8; 16])
            },
            tx,
            stall,
            whole,
            place().unwrap(),
        ));
        let mut taken = 0;
        while rx.recv().await.is_some() {
            taken += 1;
        }
        feeder.await.unwrap();
        assert_eq!(taken, 500);
    }

    #[test]
    fn only_so_many_lookup_answers_are_open_for_one_address_and_hold_so_much() {
        let s = Arc::new(Streams::default());
        let (a, b) = ([1u8; 16], [2u8; 16]);
        let cap = 1000;
        let held: Vec<StreamGuard> = (0..8).map(|_| s.open(a, 8, 10, cap).unwrap()).collect();
        assert!(s.open(a, 8, 10, cap).is_none());
        // Another address has its own count.
        let other = s.open(b, 8, 10, cap).unwrap();
        // A place comes back when an answer ends.
        drop(held);
        assert!(!s.0.lock().unwrap().open.contains_key(&a));
        let again = s.open(a, 8, 10, cap).unwrap();
        drop((other, again));
        assert!(s.0.lock().unwrap().open.is_empty());
        assert_eq!(s.0.lock().unwrap().bytes, 0);
        // None allowed: none opened, and nothing is kept.
        assert!(s.open(a, 0, 10, cap).is_none());
        assert!(s.0.lock().unwrap().open.is_empty());

        // All answers together hold at most `cap` bytes of blobs, whoever
        // asks; an empty answer holds nothing and always has a place.
        let big: Vec<StreamGuard> = (0..4u8)
            .map(|i| s.open([i; 16], 8, 250, cap).unwrap())
            .collect();
        assert_eq!(s.0.lock().unwrap().bytes, 1000);
        assert!(s.open([9; 16], 8, 1, cap).is_none());
        let empty = s.open([9; 16], 8, 0, cap).unwrap();
        drop(big.into_iter().next());
        assert_eq!(s.0.lock().unwrap().bytes, 0);
        assert!(s.open([9; 16], 8, 1000, cap).is_some());
        assert!(s.open([9; 16], 8, 1001, cap).is_none());
        drop(empty);
        assert!(s.0.lock().unwrap().open.is_empty());
    }

    #[test]
    fn the_forwarded_address_is_the_last_entry_of_the_last_header_line() {
        let mut h = HeaderMap::new();
        assert_eq!(forwarded_for(&h), Forwarded::None);
        // What a client sent itself, then what the proxy added as a line
        // of its own.
        h.append("x-forwarded-for", "203.0.113.9".parse().unwrap());
        h.append(
            "x-forwarded-for",
            "203.0.113.10, 198.51.100.4".parse().unwrap(),
        );
        assert_eq!(
            forwarded_for(&h),
            Forwarded::Ip("198.51.100.4".parse().unwrap())
        );
        // An unreadable last entry does not fall back to an earlier one.
        h.append("x-forwarded-for", "unknown".parse().unwrap());
        assert_eq!(forwarded_for(&h), Forwarded::Unreadable);
        let mut h = HeaderMap::new();
        h.append("x-forwarded-for", "198.51.100.4,".parse().unwrap());
        assert_eq!(forwarded_for(&h), Forwarded::Unreadable);
        // A proxy that appends to the client's own line: bytes that are
        // not text in the client's part do not make the line unreadable.
        let mut h = HeaderMap::new();
        let line = axum::http::HeaderValue::from_bytes(b"\xff\xfe caf\xe9, 198.51.100.4").unwrap();
        assert!(line.to_str().is_err());
        h.append("x-forwarded-for", line);
        assert_eq!(
            forwarded_for(&h),
            Forwarded::Ip("198.51.100.4".parse().unwrap())
        );
    }
}
