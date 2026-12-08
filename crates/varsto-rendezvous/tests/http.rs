// SPDX-License-Identifier: AGPL-3.0-only
//! The server over real HTTP and UDP on loopback, with plain `ureq` and a
//! UDP socket as the client: register, lookup, a pairing offer, refusals,
//! the `/rv` prefix, `/info`, `/health`.

use ed25519_dalek::SigningKey;
use std::time::Duration;
use varsto_rendezvous::proto::{
    self, ErrorAnswer, ErrorCode, Health, Info, Kind, Lookup, LookupAnswer, PutAnswer, PutSlot,
    PAIR_SLOT,
};
use varsto_rendezvous::Server;

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn agent() -> ureq::Agent {
    ureq::Agent::config_builder()
        .http_status_as_error(false)
        .timeout_global(Some(Duration::from_secs(10)))
        .build()
        .into()
}

fn post<T: serde::Serialize>(a: &ureq::Agent, url: &str, body: &T) -> (u16, String) {
    let mut r = a
        .post(url)
        .header("Content-Type", "application/json")
        .send(serde_json::to_vec(body).unwrap().as_slice())
        .unwrap();
    let s = r.status().as_u16();
    (s, r.body_mut().read_to_string().unwrap())
}

fn get(a: &ureq::Agent, url: &str) -> (u16, String) {
    let mut r = a.get(url).call().unwrap();
    let s = r.status().as_u16();
    (s, r.body_mut().read_to_string().unwrap())
}

#[test]
fn register_lookup_pairing_and_health_over_http() {
    let (url, udp, h) = Server::spawn_for_tests();
    let a = agent();
    let k1 = SigningKey::from_bytes(&[1; 32]);
    let k2 = SigningKey::from_bytes(&[2; 32]);
    let tag = [0x11; 16];

    // Info first: the UDP endpoint comes from here.
    let (s, body) = get(&a, &format!("{url}/info"));
    assert_eq!(s, 200);
    let info: Info = serde_json::from_str(&body).unwrap();
    assert_eq!(info.v, proto::VERSION);
    assert_eq!(info.udp, vec![udp.to_string()]);
    assert!(info.relay);
    assert!(now().abs_diff(info.time) < 5);

    // Two devices register under one tag.
    for (k, slot) in [(&k1, [1u8; 16]), (&k2, [2; 16])] {
        let p = PutSlot::sign(Kind::Peer, tag, slot, k, now(), 3600, vec![slot[0]; 100]);
        let (s, body) = post(&a, &format!("{url}/v1/put"), &p);
        assert_eq!(s, 200, "{body}");
        let ans: PutAnswer = serde_json::from_str(&body).unwrap();
        assert!(ans.created);
    }
    // Another key cannot overwrite a slot; the answer names why.
    let steal = PutSlot::sign(Kind::Peer, tag, [1; 16], &k2, now() + 1, 3600, vec![0; 10]);
    let (s, body) = post(&a, &format!("{url}/v1/put"), &steal);
    assert_eq!(s, 403);
    assert_eq!(
        serde_json::from_str::<ErrorAnswer>(&body).unwrap().error,
        ErrorCode::NotOwner
    );
    // A forged body is refused.
    let mut forged = PutSlot::sign(Kind::Peer, tag, [3; 16], &k1, now(), 3600, vec![0; 10]);
    forged.blob.0[0] = 1;
    let (s, _) = post(&a, &format!("{url}/v1/put"), &forged);
    assert_eq!(s, 400);

    // Lookup, at the root and under /rv (Caddy may keep the prefix).
    for base in [url.clone(), format!("{url}/rv")] {
        let (s, body) = post(
            &a,
            &format!("{base}/v1/lookup"),
            &Lookup::new(Kind::Peer, tag),
        );
        assert_eq!(s, 200);
        let l: LookupAnswer = serde_json::from_str(&body).unwrap();
        assert_eq!(l.kind, Kind::Peer);
        assert_eq!(l.slots.len(), 2);
        assert_eq!(l.slots[0].blob.0, vec![1; 100]);
        assert!(
            !body.contains(&hex::encode(k1.verifying_key().to_bytes())),
            "owner keys are not handed out"
        );
    }
    let (s, body) = post(
        &a,
        &format!("{url}/v1/lookup"),
        &Lookup::new(Kind::Peer, [0x99; 16]),
    );
    assert_eq!(s, 200);
    assert!(serde_json::from_str::<LookupAnswer>(&body)
        .unwrap()
        .slots
        .is_empty());

    // A pairing offer: one slot, and a second holder of the code is told.
    let pk = SigningKey::from_bytes(&[7; 32]);
    let ptag = [0x22; 16];
    let offer = PutSlot::sign(Kind::Pair, ptag, PAIR_SLOT, &pk, now(), 600, vec![5; 40]);
    assert_eq!(post(&a, &format!("{url}/v1/put"), &offer).0, 200);
    let other = PutSlot::sign(Kind::Pair, ptag, PAIR_SLOT, &k1, now(), 600, vec![6; 40]);
    assert_eq!(post(&a, &format!("{url}/v1/put"), &other).0, 403);
    let (_, body) = post(
        &a,
        &format!("{url}/v1/lookup"),
        &Lookup::new(Kind::Pair, ptag),
    );
    let l: LookupAnswer = serde_json::from_str(&body).unwrap();
    assert_eq!(l.kind, Kind::Pair);
    assert_eq!(l.slots[0].blob.0, vec![5; 40]);
    let del = proto::DeleteSlot::sign(Kind::Pair, ptag, PAIR_SLOT, &pk, now());
    assert_eq!(post(&a, &format!("{url}/v1/delete"), &del).0, 200);
    let (_, body) = post(
        &a,
        &format!("{url}/v1/lookup"),
        &Lookup::new(Kind::Pair, ptag),
    );
    assert!(serde_json::from_str::<LookupAnswer>(&body)
        .unwrap()
        .slots
        .is_empty());

    // Oversize bodies never reach the parser.
    let big = vec![b'x'; proto::MAX_BODY + 10];
    let mut r = a
        .post(&format!("{url}/v1/put"))
        .header("Content-Type", "application/json")
        .send(&big[..])
        .unwrap();
    assert_eq!(r.status().as_u16(), 413);
    let _ = r.body_mut().read_to_string();

    // UDP observe: the answer is the address we sent from.
    let sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    sock.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    sock.send_to(&proto::encode_observe(&[3; 12], None), udp)
        .unwrap();
    let mut buf = [0u8; 128];
    let (n, _) = sock.recv_from(&mut buf).unwrap();
    assert_eq!(
        proto::parse_observed(&buf[..n], &[3; 12]),
        Some(sock.local_addr().unwrap())
    );
    // Junk gets nothing.
    sock.send_to(b"VARSTOPU", udp).unwrap();
    sock.set_read_timeout(Some(Duration::from_millis(300)))
        .unwrap();
    assert!(sock.recv_from(&mut buf).is_err());

    // Health: one line of counters, no per-tag detail.
    let (s, body) = get(&a, &format!("{url}/rv/health"));
    assert_eq!(s, 200);
    assert_eq!(body.lines().count(), 1);
    let hl = Health::parse(body.trim()).unwrap();
    assert_eq!(hl.tags, 1);
    assert_eq!(hl.slots, 2);
    assert_eq!(hl.udp_answered, 1);
    assert!(hl.refused >= 3);
    assert!(!body.contains(&hex::encode(tag)));
    h.stop();
}

#[test]
fn rate_limits_answer_429() {
    let (url, _udp, h) = Server::spawn_for_tests_with(|c| c.rates.lookup_per_ip = 2);
    let a = agent();
    let l = Lookup::new(Kind::Peer, [1; 16]);
    assert_eq!(post(&a, &format!("{url}/v1/lookup"), &l).0, 200);
    assert_eq!(post(&a, &format!("{url}/v1/lookup"), &l).0, 200);
    let (s, body) = post(&a, &format!("{url}/v1/lookup"), &l);
    assert_eq!(s, 429);
    assert_eq!(
        serde_json::from_str::<ErrorAnswer>(&body).unwrap().error,
        ErrorCode::RateLimited
    );
    h.stop();
}

#[test]
fn a_large_lookup_comes_back_in_bounded_chunks() {
    let (_url, _udp, h) = Server::spawn_for_tests();
    let addr = h.http;
    let a = agent();
    let k = SigningKey::from_bytes(&[4; 32]);
    let blob = vec![0xab; proto::MAX_BLOB];
    let p = PutSlot::sign(
        Kind::Peer,
        [0x44; 16],
        [1; 16],
        &k,
        now(),
        3600,
        blob.clone(),
    );
    assert_eq!(post(&a, &format!("http://{addr}/v1/put"), &p).0, 200);

    use std::io::{Read, Write};
    let mut s = std::net::TcpStream::connect(addr).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let req = serde_json::to_vec(&Lookup::new(Kind::Peer, [0x44; 16])).unwrap();
    let head = format!(
        "POST /v1/lookup HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
        req.len()
    );
    s.write_all(head.as_bytes()).unwrap();
    s.write_all(&req).unwrap();
    let mut raw = Vec::new();
    s.read_to_end(&mut raw).unwrap();
    let split = raw.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    let head = std::str::from_utf8(&raw[..split]).unwrap();
    assert!(head.lines().next().unwrap().contains(" 200 "), "{head}");
    assert!(
        head.to_ascii_lowercase().contains("chunked"),
        "lookup was buffered whole: {head}"
    );
    let mut body = &raw[split + 4..];
    let mut joined = Vec::new();
    let mut chunks = 0usize;
    let cap = varsto_rendezvous::registry::LOOKUP_JSON_CHUNK;
    while !body.is_empty() {
        let rel = body.windows(2).position(|w| w == b"\r\n").unwrap();
        let line = std::str::from_utf8(&body[..rel]).unwrap();
        let n = usize::from_str_radix(line.split(';').next().unwrap().trim(), 16).unwrap();
        body = &body[rel + 2..];
        if n == 0 {
            break;
        }
        assert!(n <= cap, "chunk of {n} bytes exceeds {cap}");
        joined.extend_from_slice(&body[..n]);
        body = &body[n + 2..];
        chunks += 1;
    }
    assert!(chunks > 1, "a max blob was sent as one piece");
    let l: LookupAnswer = serde_json::from_slice(&joined).unwrap();
    assert_eq!(l.slots.len(), 1);
    assert_eq!(l.slots[0].blob.0, blob);
    h.stop();
}

#[test]
fn a_lookup_over_the_open_answers_of_its_address_is_refused() {
    // No answer may be open at all here: the refusal is the one of a
    // spent budget, and nothing is answered.
    let (url, _udp, h) = Server::spawn_for_tests_with(|c| c.lookup_streams_per_ip = 0);
    let a = agent();
    let l = Lookup::new(Kind::Peer, [0x45; 16]);
    assert_eq!(post(&a, &format!("{url}/v1/lookup"), &l).0, 429);
    h.stop();
    // With the default every lookup of a reader that reads is answered.
    let (url, _udp, h) = Server::spawn_for_tests();
    for _ in 0..20 {
        assert_eq!(post(&a, &format!("{url}/v1/lookup"), &l).0, 200);
    }
    h.stop();
}

/// Fill a peer tag: 64 slots of the largest blob, 8 MiB in all.
fn fill_tag(url: &str, tag: [u8; 16]) {
    let a = agent();
    let k = SigningKey::from_bytes(&[5; 32]);
    for i in 0..proto::MAX_SLOTS_PER_TAG as u8 {
        let p = PutSlot::sign(
            Kind::Peer,
            tag,
            [i; 16],
            &k,
            now(),
            3600,
            vec![i; proto::MAX_BLOB],
        );
        assert_eq!(post(&a, &format!("{url}/v1/put"), &p).0, 200);
    }
}

/// Ask for a tag and read only the status of the answer, through a small
/// receive buffer: the rest of a large answer stays with the server.
fn lookup_and_stop_reading(
    addr: std::net::SocketAddr,
    tag: [u8; 16],
) -> (std::net::TcpStream, u16) {
    use std::io::{Read, Write};
    let sock = socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::STREAM, None).unwrap();
    sock.set_recv_buffer_size(4096).unwrap();
    sock.connect(&addr.into()).unwrap();
    let mut s: std::net::TcpStream = sock.into();
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let req = serde_json::to_vec(&Lookup::new(Kind::Peer, tag)).unwrap();
    let head = format!(
        "POST /v1/lookup HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
        req.len()
    );
    s.write_all(head.as_bytes()).unwrap();
    s.write_all(&req).unwrap();
    let mut line = [0u8; 12];
    s.read_exact(&mut line).unwrap();
    let status = std::str::from_utf8(&line[9..12]).unwrap().parse().unwrap();
    (s, status)
}

#[test]
fn slow_readers_hold_only_so_many_answers_of_their_address() {
    // Two answers at a time for an address, and two seconds for each.
    let (url, _udp, h) = Server::spawn_for_tests_with(|c| {
        c.lookup_streams_per_ip = 2;
        c.lookup_time = Duration::from_secs(2);
        // No answer gives way to a newer one here.
        c.lookup_fair_time = Duration::from_secs(3600);
    });
    let (big, small) = ([0x51; 16], [0x52; 16]);
    fill_tag(&url, big);
    let a = agent();
    let lookup = format!("{url}/v1/lookup");
    let held: Vec<_> = (0..2)
        .map(|_| lookup_and_stop_reading(h.http, big))
        .collect();
    assert!(held.iter().all(|(_, status)| *status == 200));
    // A third lookup from the address is refused, whatever it asks for;
    // a put is not.
    assert_eq!(post(&a, &lookup, &Lookup::new(Kind::Peer, small)).0, 429);
    assert_eq!(lookup_and_stop_reading(h.http, big).1, 429);
    let p = PutSlot::sign(
        Kind::Peer,
        small,
        [1; 16],
        &SigningKey::from_bytes(&[6; 32]),
        now(),
        3600,
        vec![1],
    );
    assert_eq!(post(&a, &format!("{url}/v1/put"), &p).0, 200);
    // When their time is up the answers are given up, read or not, and
    // the places are free.
    std::thread::sleep(Duration::from_millis(2600));
    assert_eq!(post(&a, &lookup, &Lookup::new(Kind::Peer, small)).0, 200);
    drop(held);
    h.stop();
}

#[test]
fn all_open_answers_together_hold_only_so_many_bytes_and_a_tag_counts_once() {
    // Room for one full tag (8 MiB of blobs) in all answers on their way.
    let (url, _udp, h) = Server::spawn_for_tests_with(|c| {
        c.lookup_held_bytes = 9 << 20;
        c.lookup_time = Duration::from_secs(3);
        c.lookup_fair_time = Duration::from_secs(3600);
    });
    let (big, big2, small, none) = ([0x53; 16], [0x56; 16], [0x54; 16], [0x55; 16]);
    fill_tag(&url, big);
    fill_tag(&url, big2);
    let a = agent();
    let lookup = format!("{url}/v1/lookup");
    let p = PutSlot::sign(
        Kind::Peer,
        small,
        [1; 16],
        &SigningKey::from_bytes(&[6; 32]),
        now(),
        3600,
        vec![1; 2 << 10],
    );
    assert_eq!(post(&a, &format!("{url}/v1/put"), &p).0, 200);
    // Seven slow readers of the same full tag: they hold the same 8 MiB,
    // not seven times that, so all of them are answered...
    let held: Vec<_> = (0..7)
        .map(|_| lookup_and_stop_reading(h.http, big))
        .collect();
    assert!(held.iter().all(|(_, status)| *status == 200));
    // ...and a small answer still fits, and an empty one holds nothing.
    assert_eq!(post(&a, &lookup, &Lookup::new(Kind::Peer, small)).0, 200);
    assert_eq!(post(&a, &lookup, &Lookup::new(Kind::Peer, none)).0, 200);
    // Another full tag would go over.
    assert_eq!(lookup_and_stop_reading(h.http, big2).1, 429);
    // Given up after their time, the answers hold nothing any more.
    std::thread::sleep(Duration::from_millis(3600));
    let again = lookup_and_stop_reading(h.http, big2);
    assert_eq!(again.1, 200);
    drop((held, again));
    h.stop();
}

#[test]
fn the_answer_longest_on_its_way_gives_way_to_a_new_one() {
    use std::io::Read;
    // Room for one full tag; an answer has a minute, but gives way after
    // half a second to one that would otherwise be refused.
    let (url, _udp, h) = Server::spawn_for_tests_with(|c| {
        c.lookup_held_bytes = 9 << 20;
        c.lookup_time = Duration::from_secs(60);
        c.lookup_fair_time = Duration::from_millis(500);
    });
    let (big, big2) = ([0x57; 16], [0x58; 16]);
    fill_tag(&url, big);
    fill_tag(&url, big2);
    let (mut first, status) = lookup_and_stop_reading(h.http, big);
    assert_eq!(status, 200);
    // Too early: the new one is refused.
    assert_eq!(lookup_and_stop_reading(h.http, big2).1, 429);
    std::thread::sleep(Duration::from_millis(700));
    let second = lookup_and_stop_reading(h.http, big2);
    assert_eq!(second.1, 200);
    // The first answer was ended short: its reader gets what was on the
    // way and then the end, long before the minute is over.
    let started = std::time::Instant::now();
    let mut rest = Vec::new();
    first.read_to_end(&mut rest).unwrap();
    assert!(started.elapsed() < Duration::from_secs(10));
    assert!(rest.len() < 8 << 20, "{}", rest.len());
    drop(second);
    h.stop();
}

fn post_from<T: serde::Serialize>(a: &ureq::Agent, url: &str, body: &T, client: &str) -> u16 {
    a.post(url)
        .header("Content-Type", "application/json")
        .header("X-Forwarded-For", client)
        .send(serde_json::to_vec(body).unwrap().as_slice())
        .unwrap()
        .status()
        .as_u16()
}

#[test]
fn a_tag_is_one_tag_per_kind_over_http() {
    let (url, _udp, h) = Server::spawn_for_tests();
    let a = agent();
    let put = format!("{url}/v1/put");
    let lookup = format!("{url}/v1/lookup");
    // A vault's peer slot, and a stranger's intro and pairing offer under
    // the same 16 bytes, the intro with the peer's slot id.
    let tag = [0x51; 16];
    let peer = SigningKey::from_bytes(&[1; 32]);
    let bad = SigningKey::from_bytes(&[66; 32]);
    let p = PutSlot::sign(Kind::Peer, tag, [1; 16], &peer, now(), 3600, vec![1; 40]);
    assert_eq!(post(&a, &put, &p).0, 200);
    let i = PutSlot::sign(
        Kind::LetterIntro,
        tag,
        [1; 16],
        &bad,
        now(),
        3600,
        vec![9; 40],
    );
    assert_eq!(post(&a, &put, &i).0, 200);
    let o = PutSlot::sign(Kind::Pair, tag, PAIR_SLOT, &bad, now(), 600, vec![8; 40]);
    assert_eq!(post(&a, &put, &o).0, 200);
    for (kind, blob) in [
        (Kind::Peer, vec![1u8; 40]),
        (Kind::LetterIntro, vec![9; 40]),
        (Kind::Pair, vec![8; 40]),
    ] {
        let (s, body) = post(&a, &lookup, &Lookup::new(kind, tag));
        assert_eq!(s, 200);
        let l: LookupAnswer = serde_json::from_str(&body).unwrap();
        assert_eq!(l.kind, kind);
        assert_eq!(l.slots.len(), 1, "{kind:?}");
        assert_eq!(l.slots[0].blob.0, blob, "{kind:?}");
    }
    // Kinds with nothing under the tag answer nothing, under their name.
    let (_, body) = post(&a, &lookup, &Lookup::new(Kind::Card, tag));
    let l: LookupAnswer = serde_json::from_str(&body).unwrap();
    assert_eq!((l.kind, l.slots.len()), (Kind::Card, 0));
    // A lookup that names no kind is not a lookup.
    let bare = serde_json::json!({"v": proto::VERSION, "tag": hex::encode(tag)});
    assert_eq!(post(&a, &lookup, &bare).0, 400);
    // The stranger's key deletes its own intro, not the peer slot with the
    // same id; a delete signed for one kind is not valid for another.
    let del = format!("{url}/v1/delete");
    let d = proto::DeleteSlot::sign(Kind::Peer, tag, [1; 16], &bad, now());
    assert_eq!(post(&a, &del, &d).0, 403);
    let mut d = proto::DeleteSlot::sign(Kind::LetterIntro, tag, [1; 16], &peer, now());
    d.kind = Kind::Peer;
    assert_eq!(post(&a, &del, &d).0, 400);
    let d = proto::DeleteSlot::sign(Kind::LetterIntro, tag, [1; 16], &bad, now());
    assert_eq!(post(&a, &del, &d).0, 200);
    let (_, body) = post(&a, &lookup, &Lookup::new(Kind::Peer, tag));
    let l: LookupAnswer = serde_json::from_str(&body).unwrap();
    assert_eq!(l.slots.len(), 1);
    // The old protocol version is refused.
    let old = serde_json::json!({"v": 2, "kind": "peer", "tag": hex::encode(tag)});
    assert_eq!(post(&a, &lookup, &old).0, 400);
    // A version 2 client names no kind: it is told `version`, not that its
    // request is malformed, for a lookup, a put and a delete alike.
    let old = serde_json::json!({"v": 2, "tag": hex::encode(tag)});
    for path in ["lookup", "put", "delete"] {
        let (status, body) = post(&a, &format!("{url}/v1/{path}"), &old);
        assert_eq!(status, 400);
        assert!(body.contains("\"version\""), "{path}: {body}");
    }
    h.stop();
}

#[test]
fn only_a_signed_put_spends_a_tags_budget_and_lookups_have_none() {
    let (url, _udp, h) = Server::spawn_for_tests_with(|c| c.rates.put_per_tag = 2);
    let a = agent();
    let put = format!("{url}/v1/put");
    let tag = [0x61; 16];
    let k = SigningKey::from_bytes(&[1; 32]);
    // Someone who knows the tag sends junk for it: forged signatures, and
    // puts signed by a key that may not write under a bound tag.
    for n in 0..20u8 {
        let mut forged =
            PutSlot::sign(Kind::LetterIntro, tag, [n; 16], &k, now(), 600, vec![n; 30]);
        forged.blob.0[0] ^= 1;
        assert_eq!(post(&a, &put, &forged).0, 400);
        let unbound = PutSlot::sign(Kind::Card, tag, PAIR_SLOT, &k, now(), 600, vec![n; 30]);
        assert_eq!(post(&a, &put, &unbound).0, 400);
    }
    // The tag's budget is untouched: two real writes go through, and only
    // the third is told to slow down.
    for n in 0..2u8 {
        let p = PutSlot::sign(Kind::LetterIntro, tag, [n; 16], &k, now(), 600, vec![n; 30]);
        assert_eq!(post(&a, &put, &p).0, 200, "write {n}");
    }
    let p = PutSlot::sign(Kind::LetterIntro, tag, [9; 16], &k, now(), 600, vec![9; 30]);
    assert_eq!(post(&a, &put, &p).0, 429);
    // The budget is the tag's of that kind. Intros may be written under
    // any tag by anyone, so they must not spend what a vault's devices or
    // a card have under the same sixteen bytes.
    for n in 0..2u8 {
        let p = PutSlot::sign(Kind::Peer, tag, [n; 16], &k, now(), 600, vec![n; 30]);
        assert_eq!(post(&a, &put, &p).0, 200, "peer write {n}");
    }
    let p = PutSlot::sign(Kind::Peer, tag, [9; 16], &k, now(), 600, vec![9; 30]);
    assert_eq!(post(&a, &put, &p).0, 429);
    // Lookups need no key, so nobody can spend a tag's lookups for its
    // owner: there is no budget per tag, only per asking address.
    let l = Lookup::new(Kind::LetterIntro, tag);
    for _ in 0..300 {
        assert_eq!(post(&a, &format!("{url}/v1/lookup"), &l).0, 200);
    }
    h.stop();
}

#[test]
fn the_client_address_comes_from_a_trusted_proxy_only() {
    let l = Lookup::new(Kind::Peer, [1; 16]);
    // A proxy on loopback is trusted by default: each forwarded client has
    // its own budget.
    let (url, _udp, h) = Server::spawn_for_tests_with(|c| c.rates.lookup_per_ip = 2);
    let a = agent();
    let u = format!("{url}/v1/lookup");
    assert_eq!(post_from(&a, &u, &l, "198.51.100.1"), 200);
    assert_eq!(post_from(&a, &u, &l, "198.51.100.1"), 200);
    assert_eq!(post_from(&a, &u, &l, "198.51.100.1"), 429);
    assert_eq!(post_from(&a, &u, &l, "198.51.100.2"), 200);
    // Only the entry the proxy added (the last) counts.
    assert_eq!(post_from(&a, &u, &l, "203.0.113.9, 198.51.100.1"), 429);
    // A last entry that is no address is not taken for the proxy's own
    // address: such requests share a budget of their own.
    assert_eq!(post_from(&a, &u, &l, "198.51.100.9, nonsense"), 200);
    assert_eq!(post_from(&a, &u, &l, "nonsense"), 200);
    assert_eq!(post_from(&a, &u, &l, "nonsense"), 429);
    assert_eq!(post(&a, &u, &l).0, 200, "the loopback budget is untouched");
    h.stop();
    // Not trusted: the header is ignored, and everyone behind the proxy is
    // one address (the server logs that loudly, once).
    let (url, _udp, h) = Server::spawn_for_tests_with(|c| {
        c.rates.lookup_per_ip = 2;
        c.trust_proxy = false;
    });
    let u = format!("{url}/v1/lookup");
    assert_eq!(post_from(&a, &u, &l, "198.51.100.1"), 200);
    assert_eq!(post_from(&a, &u, &l, "198.51.100.2"), 200);
    assert_eq!(post_from(&a, &u, &l, "198.51.100.3"), 429);
    h.stop();
    // Named as a trusted proxy (one that is not on loopback in real use).
    let (url, _udp, h) = Server::spawn_for_tests_with(|c| {
        c.rates.lookup_per_ip = 2;
        c.trust_proxy = false;
        c.trusted_proxies = vec!["127.0.0.1".parse().unwrap()];
    });
    let u = format!("{url}/v1/lookup");
    assert_eq!(post_from(&a, &u, &l, "198.51.100.1"), 200);
    assert_eq!(post_from(&a, &u, &l, "198.51.100.1"), 200);
    assert_eq!(post_from(&a, &u, &l, "198.51.100.1"), 429);
    assert_eq!(post_from(&a, &u, &l, "198.51.100.2"), 200);
    h.stop();
}
