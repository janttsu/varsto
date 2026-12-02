// SPDX-License-Identifier: AGPL-3.0-only
//! The round summary line written by the logger is read back by the
//! `varsto log perf` parser, and names no ids or files.

use varsto_core::logging::{self, Options};
use varsto_core::perf::{self, Dir};
use varsto_core::perf_report;

#[test]
fn the_summary_line_round_trips_through_the_log_and_the_parser() {
    let home = tempfile::tempdir().unwrap();
    std::env::remove_var("VARSTO_LOG");
    let mut o = Options::new(home.path(), "service");
    o.level = Some("debug".into());
    logging::init(o).unwrap();

    let round = perf::begin("sync", "requested");
    perf::phase_ms("sync.all", 800);
    perf::phase_ms("pull.0123abcd", 500);
    perf::phase_ms("upkeep.trash", 30);
    let rec = "vault/devices/0123456789abcdef0123456789abcdef/0000000000000001-0000.rec";
    perf::storage_request("box", "get", rec, "", 0, 69, 120, true);
    perf::storage_request("box", "get", rec, "", 0, 69, 100, true);
    perf::storage_request(
        "box",
        "get_range",
        "packs/ab/abcdef0123456789abcdef",
        "",
        0,
        3_000_000,
        900,
        true,
    );
    perf::storage_retry("box");
    perf::transfer("p2p-direct", Dir::Down, 2_000_000, 400, true);
    perf::transfer("p2p-lan", Dir::Up, 500, 0, true);
    perf::busy_wait(70);
    let human = round.finish(true).expect("a summary");
    assert!(human.contains("1 repeated reads"), "{human}");
    logging::flush();

    let text = std::fs::read_to_string(logging::files::active_path(
        &logging::dir(home.path()),
        "service",
    ))
    .unwrap();
    let line = text
        .lines()
        .find(|l| l.contains("round summary"))
        .expect("the line");
    assert!(line.contains(" INFO "), "{line}");
    // No ids, no file names.
    assert!(!line.contains("0123456789abcdef"), "{line}");
    assert!(!line.contains("0000000000000001"), "{line}");

    let report = perf_report::read_path(&logging::dir(home.path())).unwrap();
    assert_eq!(report.rounds.len(), 1);
    let r = &report.rounds[0];
    assert!(!r.rebuilt);
    assert_eq!(
        (r.kind.as_str(), r.why.as_str(), r.ok),
        ("sync", "requested", true)
    );
    assert_eq!((r.sync_ms, r.upkeep_ms), (800, 30));
    assert!(r.phases.contains(&("pull.0123abcd".to_string(), 500)));
    assert_eq!((r.reads, r.dup_reads, r.dup_keys), (2, 1, 1));
    assert_eq!((r.waits, r.wait_ms), (1, 70));
    let s = &r.storages[0];
    assert_eq!(
        (s.name.as_str(), s.requests, s.retries, s.got),
        ("box", 3, 1, 3_000_138)
    );
    assert!(r.routes.iter().any(|t| t.route == "p2p-direct"
        && t.dir == "down"
        && t.bytes == 2_000_000
        && t.objects == 1));
    assert!(r
        .routes
        .iter()
        .any(|t| t.route == "storage-box" && t.objects == 1));
    assert!(r
        .routes
        .iter()
        .any(|t| t.route == "p2p-lan" && t.dir == "up"));
}
